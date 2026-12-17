//! Linux map and programmer measurements. Use only fresh, unpinned maps.
use super::*;
use std::os::fd::AsFd;

const PEER: PeerId = PeerId(42);
const WIDTHS: [usize; 7] = [1, 2, 4, 8, 16, 32, 64];

fn programmer() -> (FibProgrammer, FibProgrammerHandle) {
    with_capacity(FIB_V4_CAP)
}

fn with_capacity(entries: u32) -> (FibProgrammer, FibProgrammerHandle) {
    let mut bpf = aya::EbpfLoader::new()
        .set_max_entries("FIB_V4", entries)
        .load(&crate::aligned_bpf_copy())
        .unwrap();
    let mut take = |name| bpf.take_map(name).unwrap();
    FibProgrammer::new_with_resolver(
        take("NEXTHOPS").try_into().unwrap(),
        take("FIB_V4").try_into().unwrap(),
        take("FIB_V6").try_into().unwrap(),
        take("ECMP_GROUPS").try_into().unwrap(),
        Some(take("FIB_CACHE_CFG").try_into().unwrap()),
        mpsc::channel(1).1,
        CancellationToken::new(),
        None,
    )
}

fn prefixes(v6: bool, count: usize) -> Vec<IpPrefix> {
    assert!(count.is_power_of_two());
    (0..count)
        .map(|i| {
            let n = (i as u32).wrapping_mul(0x9e3779b1) & (count as u32 - 1);
            if v6 {
                let mut addr = [0; 16];
                addr[..2].copy_from_slice(&[0x20, 1]);
                addr[2..6].copy_from_slice(&n.to_be_bytes());
                IpPrefix::V6 {
                    addr,
                    prefix_len: 48,
                }
            } else {
                IpPrefix::V4 {
                    addr: (n << 8).to_be_bytes(),
                    prefix_len: 24,
                }
            }
        })
        .collect()
}

fn reader(p: &FibProgrammer) -> impl Fn(IpPrefix) -> FibValue {
    let reopen = |map: &MapData| {
        Map::LpmTrie(MapData::from_fd(map.fd().as_fd().try_clone_to_owned().unwrap()).unwrap())
    };
    let v4 = LpmTrie::try_from(reopen(p.fib_v4.map())).unwrap();
    let v6 = LpmTrie::try_from(reopen(p.fib_v6.map())).unwrap();
    move |prefix| match prefix {
        IpPrefix::V4 { addr, prefix_len } => {
            v4.get(&LpmKey::new(prefix_len.into(), addr), 0).unwrap()
        }
        IpPrefix::V6 { addr, prefix_len } => {
            v6.get(&LpmKey::new(prefix_len.into(), addr), 0).unwrap()
        }
    }
}

fn map_stage(v6: bool, count: usize) {
    let (mut p, _) = programmer();
    let read = reader(&p);
    let mut writes: Vec<_> = prefixes(v6, count)
        .into_iter()
        .map(|prefix| {
            p.write_fib_entry(&prefix, FibValue::single(0)).unwrap();
            FibWrite {
                prefix,
                value: FibValue::single(0),
                allocated_ips: Arc::default(),
            }
        })
        .collect();
    for width in WIDTHS {
        let value = FibValue::single(width as u32);
        for w in &mut writes {
            w.value = value;
        }
        let start = Instant::now();
        for chunk in writes.chunks(width) {
            if width == 1 {
                p.write_fib_entry(&chunk[0].prefix, value).unwrap();
            } else {
                assert!(p.write_fib_entries(chunk.iter()).iter().all(Result::is_ok));
            }
        }
        let elapsed = start.elapsed();
        if !p.batched_fib_writes {
            eprintln!("kernel refused batch updates, using single writes");
        }
        for w in writes.iter().step_by(127) {
            assert_eq!(read(w.prefix), value);
        }
        eprintln!(
            "map {} {width} {}",
            if v6 { 6 } else { 4 },
            elapsed.as_micros()
        );
    }
}

fn add(prefix: IpPrefix, ip: IpAddr) -> RouteEvent {
    RouteEvent::Add {
        peer_id: PEER,
        prefix,
        nexthops: vec![ip],
        path_id: None,
        local_pref: Some(100),
        origin_asn: Some(64496),
    }
}

fn del(prefix: IpPrefix) -> RouteEvent {
    RouteEvent::Del {
        peer_id: PEER,
        prefix,
        path_id: None,
    }
}

async fn full(v6: bool, count: usize) {
    let (mut p, h) = programmer();
    p.set_bgp_peer(PEER);
    let read = reader(&p);
    let stop = p.shutdown.clone();
    let worker = tokio::spawn(p.run());
    let keys = prefixes(v6, count);
    let owed = AtomicBool::new(false);
    for (i, width) in std::iter::once(64).chain(WIDTHS).enumerate() {
        let ip = IpAddr::from([192, 0, 2, i as u8 + 1]);
        let start = Instant::now();
        for frame in keys.chunks(width) {
            h.apply_update(frame.iter().map(|&k| add(k, ip)), &owed, PEER)
                .await;
        }
        let elapsed = start.elapsed();
        assert_eq!(h.session_route_counts().await.unwrap().total(), keys.len());
        let expected = FibValue::single(h.register_nexthop(ip).await.unwrap());
        for &k in &keys {
            assert_eq!(read(k), expected);
        }
        if i > 0 {
            eprintln!(
                "full {} {width} {}",
                if v6 { 6 } else { 4 },
                elapsed.as_micros()
            );
        }
    }
    stop.cancel();
    worker.await.unwrap();
}

// A session reload with an uneven distribution of frame sizes, changed and
// confirmed paths, repeated announcements, withdrawals and an EOR sweep.
async fn replay(bgp: bool, count: usize) {
    let (mut p, h) = programmer();
    if bgp {
        p.set_bgp_peer(PEER);
    }
    p.set_cache_enabled(true);
    p.set_asn_table(Arc::new(packetframe_common::fib::asn::AsnTable::new()));
    let read = reader(&p);
    let stop = p.shutdown.clone();
    let worker = tokio::spawn(p.run());
    let mut frames = Vec::new();
    let mut expected = Vec::new();
    let owed = AtomicBool::new(false);
    for v6 in [false, true] {
        let keys = prefixes(v6, count);
        let a = IpAddr::from([192, 0, 2, 1]);
        let b = IpAddr::from([192, 0, 2, 2]);
        for frame in keys.chunks(64) {
            h.apply_update(frame.iter().map(|&k| add(k, a)), &owed, PEER)
                .await;
        }
        let old = FibValue::single(h.register_nexthop(a).await.unwrap());
        let new = FibValue::single(h.register_nexthop(b).await.unwrap());
        let mut rest = keys.as_slice();
        for (i, width) in [1, 2, 4, 8, 16, 32, 64, 129]
            .into_iter()
            .cycle()
            .enumerate()
        {
            if rest.is_empty() {
                break;
            }
            let (block, next) = rest.split_at(width.min(rest.len()));
            rest = next;
            let ip = if i % 3 == 0 { b } else { a };
            let mut frame = Vec::new();
            if i % 11 == 0 {
                frame.push(del(block[0]));
            }
            frame.extend(block.iter().map(|&k| add(k, ip)));
            if i % 13 == 0 {
                frame.push(add(block[0], ip));
            }
            frames.push(frame);
            let value = if ip == a { old } else { new };
            expected.extend(block.iter().map(|&k| (k, value)));
        }
    }
    h.apply_route_event(RouteEvent::Resync).await.unwrap();
    let start = Instant::now();
    for f in frames {
        h.apply_update(f.into_iter(), &owed, PEER).await;
    }
    h.apply_route_event(RouteEvent::InitiationComplete)
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(h.mirror_counts().await.unwrap(), (count, count));
    for (k, v) in expected {
        assert_eq!(read(k), v);
    }
    stop.cancel();
    worker.await.unwrap();
    eprintln!(
        "replay {} 0 {}",
        if bgp { "bgp" } else { "bmp" },
        elapsed.as_micros()
    );
}

#[tokio::test]
#[ignore = "measurement with CAP_BPF, run with --ignored --nocapture"]
async fn measure_live_fib() {
    if std::env::var_os("PACKETFRAME_BENCH_SKIP").is_some() {
        return;
    }
    let count = if std::env::var_os("PACKETFRAME_BENCH_QUICK").is_some() {
        512
    } else {
        65_536
    };
    for v6 in [false, true] {
        map_stage(v6, 2 * count);
        full(v6, count).await;
    }
    replay(true, count / 2).await;
    replay(false, count / 2).await;
}

/// Round-trip time of one accepted event, including construction and
/// the actor reply. Keep readback and percentile calculation untimed.
#[tokio::test]
#[ignore = "measurement with CAP_BPF, run with --ignored --nocapture"]
async fn measure_single_update() {
    if std::env::var_os("PACKETFRAME_BENCH_SKIP").is_some() {
        return;
    }
    let count = if std::env::var_os("PACKETFRAME_BENCH_QUICK").is_some() {
        256
    } else {
        32_768
    };
    for v6 in [false, true] {
        let (mut p, h) = programmer();
        p.set_bgp_peer(PEER);
        let read = reader(&p);
        let stop = p.shutdown.clone();
        let worker = tokio::spawn(p.run());
        let keys = prefixes(v6, count);
        let owed = AtomicBool::new(false);
        let a = IpAddr::from([192, 0, 2, 1]);
        let b = IpAddr::from([192, 0, 2, 2]);
        let mut times = Vec::with_capacity(count);
        for (stage, ip) in [
            ("insert", Some(a)),
            ("replace", Some(b)),
            ("confirm", Some(b)),
            ("cached", Some(a)),
            ("withdraw", None),
        ] {
            h.set_cache_enabled_nowait(stage == "cached");
            h.mirror_counts().await.unwrap(); // Fence the toggle before timing.
            times.clear();
            for &key in &keys {
                let start = Instant::now();
                let event = ip.map_or_else(|| del(key), |nh| add(key, nh));
                h.apply_update(std::iter::once(event), &owed, PEER).await;
                times.push(start.elapsed().as_nanos() as u64);
            }
            let expected = ip.map_or(0, |_| count);
            assert_eq!(h.session_route_counts().await.unwrap().total(), expected);
            if let Some(ip) = ip {
                let value = FibValue::single(h.register_nexthop(ip).await.unwrap());
                for &key in &keys {
                    assert_eq!(read(key), value);
                }
                h.unregister_nexthop(ip).await.unwrap();
            } else {
                assert!(!h.has_session_routes().await.unwrap());
            }
            times.sort_unstable();
            eprintln!(
                "single {} {stage} {} {} {} {}",
                if v6 { 6 } else { 4 },
                times[count / 2],
                times[count * 95 / 100],
                times[count * 99 / 100],
                times.iter().sum::<u64>() / count as u64
            );
        }
        stop.cancel();
        worker.await.unwrap();
    }
}

fn dispatch(p: &mut FibProgrammer, events: Vec<RouteEvent>) -> Vec<Result<(), ProgrammerError>> {
    let count = events.len();
    let (reply, mut rx) = oneshot::channel();
    p.on_command(Command::ApplyRouteBatch(RouteBatch { events, reply }));
    let results = rx.try_recv().unwrap();
    assert_eq!(results.len(), count);
    results
}

#[derive(Default)]
struct Sink(std::sync::Mutex<Vec<(IpPrefix, Vec<IpAddr>)>>);
impl ResolvedRouteSink for Sink {
    fn route_resolved(&self, prefix: IpPrefix, hops: &[IpAddr]) {
        self.0.lock().unwrap().push((prefix, hops.to_vec()));
    }
    fn route_withdrawn(&self, prefix: IpPrefix) {
        self.route_resolved(prefix, &[]);
    }
    fn neighbour_resolved(&self, _: IpAddr, _: [u8; 6], _: u32) {}
    fn neighbour_lost(&self, _: IpAddr) {}
}

const A: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
const B: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2));

#[test]
#[ignore = "needs CAP_BPF"]
fn ordered_commits_across_barriers() {
    let k = prefixes(false, 4);
    let v = prefixes(true, 2);
    for batched in [false, true] {
        let (mut p, _) = programmer();
        p.set_batched_fib_writes(batched);
        let sink = Arc::new(Sink::default());
        p.set_route_sink(sink.clone());
        p.set_cache_enabled(true);
        let a = p.register(A).unwrap();
        let b = p.register(B).unwrap();
        let mut path = add(k[0], A);
        let RouteEvent::Add {
            ref mut path_id, ..
        } = path
        else {
            unreachable!()
        };
        *path_id = Some(7);
        let before = p.cache_generation;
        let events = vec![
            add(k[0], A),
            add(k[1], A),
            add(k[0], B),
            add(k[2], B),
            add(v[0], B),
            add(v[1], A),
            del(k[1]),
            del(k[1]),
            add(k[1], B),
            add(k[1], B),
            path,
        ];
        assert!(dispatch(&mut p, events).iter().all(Result::is_ok));
        let read = reader(&p);
        assert_eq!(read(k[0]).kind, FIB_KIND_ECMP);
        assert_eq!(read(k[1]), FibValue::single(b));
        assert_eq!(read(k[2]), FibValue::single(b));
        assert_eq!(read(v[0]), FibValue::single(b));
        assert_eq!(read(v[1]), FibValue::single(a));
        assert_eq!(
            *sink.0.lock().unwrap(),
            vec![
                (k[0], vec![A]),
                (k[1], vec![A]),
                (k[0], vec![B]),
                (k[2], vec![B]),
                (v[0], vec![B]),
                (v[1], vec![A]),
                (k[1], vec![]),
                (k[1], vec![B]),
                (k[0], vec![A, B]),
            ]
        );
        if p.batched_fib_writes || !batched {
            assert_eq!(p.cache_generation - before, if batched { 6 } else { 9 });
        }
        assert_eq!(
            p.cache_cfg.as_ref().unwrap().get(&0, 0).unwrap().generation,
            p.cache_generation
        );
        assert_eq!(p.reclaim_queue.len(), 3);
        assert!(p.recompute_owed.is_empty());
    }
}

#[test]
#[ignore = "needs CAP_BPF"]
fn duplicate_at_the_end_of_a_full_batch_sees_the_first_replacement() {
    let (mut p, _) = programmer();
    let a = p.register(A).unwrap();
    let b = p.register(B).unwrap();
    let read = reader(&p);
    for v6 in [false, true] {
        let keys = prefixes(v6, UPDATE_BATCH);
        let initial = keys.iter().map(|&k| add(k, A)).collect();
        assert!(dispatch(&mut p, initial).iter().all(Result::is_ok));

        // A pending B must land before the duplicate reverts to A.
        // Otherwise A looks unchanged and B remains installed.
        let mut events: Vec<_> = keys[..UPDATE_BATCH - 1]
            .iter()
            .map(|&k| add(k, B))
            .collect();
        events.push(add(keys[0], A));
        let before = p.cache_generation;
        let earliest = Instant::now() + DEFAULT_ROUTE_GRACE;
        let start = p.reclaim_queue.len();
        assert!(dispatch(&mut p, events).iter().all(Result::is_ok));
        assert_eq!(p.reclaim_queue.len() - start, UPDATE_BATCH);
        let release_at = p.reclaim_queue[start].release_at;
        assert!(release_at >= earliest);
        if p.batched_fib_writes {
            assert_eq!(p.cache_generation - before, 2);
            // Only the final, repeated prefix needs a second write run.
            for pending in p.reclaim_queue.range(start..start + UPDATE_BATCH - 1) {
                assert_eq!(pending.release_at, release_at);
            }
            assert!(p.reclaim_queue.back().unwrap().release_at >= release_at);
        }
        for (i, &k) in keys.iter().enumerate() {
            let expected = if i == 0 || i == UPDATE_BATCH - 1 {
                a
            } else {
                b
            };
            let installed = read(k);
            assert_eq!(installed, FibValue::single(expected));
            assert_eq!(p.lookup_mirror(&k).unwrap().fib_value, installed);
        }
        assert!(p.recompute_owed.is_empty());
    }
}

#[tokio::test]
#[ignore = "needs CAP_BPF"]
async fn admission_and_recovery_stay_in_event_order() {
    let (mut p, _) = programmer();
    p.route_budgets[0].limit = 2;
    p.register(A).unwrap();
    let k = prefixes(false, 4);
    let results = dispatch(
        &mut p,
        vec![
            add(k[0], A),
            add(k[1], A),
            add(k[2], A),
            del(k[0]),
            add(k[2], A),
        ],
    );
    assert!(matches!(
        results.as_slice(),
        [
            Ok(()),
            Ok(()),
            Err(ProgrammerError::Admission(_)),
            Ok(()),
            Ok(())
        ]
    ));
    assert_eq!(p.route_budgets[0].session_adverts, 2);
    assert!(p.recovery.incomplete.load(Ordering::Acquire));
    assert!(p.lookup_mirror(&k[0]).is_none());
    assert_eq!(p.lookup_mirror(&k[2]).unwrap().nexthop_ips.as_ref(), &[A]);
}

#[test]
#[ignore = "needs CAP_BPF"]
fn partial_batch_retries_only_the_failed_prefix_at_eor() {
    // Hold a kernel slot outside the mirror. Only the first insert fits.
    // Some kernels reject even replacements in a full trie, so withdraw
    // before the reannouncement that must succeed after the failure.
    let (mut p, _) = with_capacity(3);
    let k = prefixes(false, 4);
    let sink = Arc::new(Sink::default());
    p.set_route_sink(sink.clone());
    let b = p.register(B).unwrap();
    p.apply_change(add(k[0], A)).unwrap();
    p.write_fib_entry(&k[3], FibValue::single(b)).unwrap();
    p.set_cache_enabled(true);
    let before = p.cache_generation;
    sink.0.lock().unwrap().clear();
    let results = dispatch(
        &mut p,
        vec![add(k[1], B), add(k[2], B), del(k[0]), add(k[0], B)],
    );
    assert!(
        matches!(
            results.as_slice(),
            [Ok(()), Err(ProgrammerError::MapWrite(_)), Ok(()), Ok(())]
        ),
        "{results:?}"
    );
    assert_eq!(p.recompute_owed, HashSet::from([k[2]]));
    assert_eq!(p.by_ip[&B].refcount, 3);
    assert!(p.lookup_mirror(&k[2]).unwrap().nexthop_ips.is_empty());
    assert_eq!(
        *sink.0.lock().unwrap(),
        vec![(k[1], vec![B]), (k[0], vec![]), (k[0], vec![B])]
    );
    assert_eq!(
        p.cache_cfg.as_ref().unwrap().get(&0, 0).unwrap().generation,
        before + 3 // partial batch, withdrawal, reannouncement
    );
    p.delete_fib_entry(&k[3]).unwrap();
    let (reply, mut rx) = oneshot::channel();
    p.on_route_event(RouteEvent::InitiationComplete, reply);
    while p.walk.is_some() {
        p.walk_chunk();
    }
    rx.try_recv().unwrap().unwrap();
    assert!(p.recompute_owed.is_empty());
    assert_eq!(sink.0.lock().unwrap().len(), 4);
    assert_eq!(p.by_ip[&B].refcount, 4);
    assert_eq!(reader(&p)(k[2]), FibValue::single(b));
    assert_eq!(sink.0.lock().unwrap().last(), Some(&(k[2], vec![B])));
}

#[test]
#[ignore = "needs CAP_BPF"]
fn failed_run_does_not_publish_or_hold_the_last_nexthop_slot() {
    let (mut p, _) = with_capacity(3);
    let k = prefixes(false, 8);
    let a = p.register(A).unwrap();
    for key in &k[3..6] {
        p.write_fib_entry(key, FibValue::single(a)).unwrap();
    }
    p.set_cache_enabled(true);
    let before = p.cache_generation;
    // A failed first use of B must return the last ID before C registers.
    p.next_id = NEXTHOPS_CAP - 1;
    let c = IpAddr::from([192, 0, 2, 3]);
    let results = dispatch(
        &mut p,
        vec![add(k[0], A), add(k[1], A), add(k[2], B), add(k[2], c)],
    );
    assert!(results
        .iter()
        .all(|r| matches!(r, Err(ProgrammerError::MapWrite(_)))));
    assert_eq!(p.by_ip.len(), 1);
    assert_eq!(p.by_ip[&A].refcount, 1);
    assert_eq!(p.free_ids, vec![NEXTHOPS_CAP - 1]);
    assert_eq!(p.cache_generation, before);
    assert!(p.reclaim_queue.is_empty());
    assert_eq!(p.recompute_owed.len(), 3);
}

#[test]
#[ignore = "needs CAP_BPF"]
fn only_a_freed_slot_requests_replay_during_repair() {
    let (mut p, _) = with_capacity(3);
    p.route_budgets[0].limit = 2;
    let k = prefixes(false, 4);
    let a = p.register(A).unwrap();
    p.write_fib_entry(&k[0], FibValue::single(a)).unwrap();
    p.undeleted[0].insert(k[0], (FibValue::single(a), Arc::from([A])));
    p.recompute_owed.insert(k[0]);
    p.apply_change(add(k[1], A)).unwrap();
    assert!(matches!(
        p.apply_change(add(k[2], A)),
        Err(ProgrammerError::Admission(_))
    ));
    p.recovery.clear_deadline();

    // No slot to release, a confirmation, then a replacement.
    p.recompute_fib_entry(k[2]).unwrap();
    p.apply_change(add(k[1], A)).unwrap();
    p.apply_change(add(k[1], B)).unwrap();
    assert!(p.recovery.deadline().is_none());

    // GC has no advertisement to withdraw here. Finishing the failed
    // delete must still make the programmer request the missed routes.
    let mut error = None;
    assert_eq!(p.gc_prefix(k[0], &mut error), (0, 0));
    assert!(error.is_none());
    assert!(p.recompute_owed.is_empty());
    assert_eq!(p.prefix_slots(&k[0]), 1);
    assert!(p.recovery.deadline().is_some());
}

#[test]
#[ignore = "needs CAP_BPF"]
fn reannouncement_clears_an_undeleted_slot_before_the_next_admission() {
    let (mut p, _) = with_capacity(3);
    let k = prefixes(false, 4);
    let a = p.register(A).unwrap();
    p.register(B).unwrap();
    p.write_fib_entry(&k[0], FibValue::single(a)).unwrap();
    p.undeleted[0].insert(k[0], (FibValue::single(a), Arc::from([A])));
    p.recompute_owed.insert(k[0]);
    let results = dispatch(&mut p, vec![add(k[1], B), add(k[0], B), add(k[2], B)]);
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(p.prefix_slots(&k[0]), 3);
    assert!(p.recompute_owed.is_empty());
    assert!(p.undeleted[0].is_empty());
    assert_eq!(p.reclaim_queue.len(), 1);
}

#[test]
#[ignore = "needs CAP_BPF"]
fn mixed_seed_keeps_outcomes_in_prefix_order_after_a_bad_key() {
    let (mut p, _) = programmer();
    let k = prefixes(false, 2);
    let v = prefixes(true, 2);
    let invalid = IpPrefix::V4 {
        addr: [0; 4],
        prefix_len: 33,
    };
    let entries: Vec<_> = [v[0], k[0], invalid, v[1], k[1]]
        .into_iter()
        .enumerate()
        .map(|(i, prefix)| FibWrite {
            prefix,
            value: FibValue::single(i as u32),
            allocated_ips: Arc::default(),
        })
        .collect();
    let before = p.cache_generation;
    let results = p.write_fib_entries(entries.iter());
    assert_eq!(p.cache_generation, before + 1);
    assert_eq!(results.len(), entries.len());
    let read = reader(&p);
    for (entry, result) in entries.iter().zip(results) {
        if entry.prefix == invalid {
            assert!(matches!(result, Err(ProgrammerError::MapWrite(_))));
        } else {
            result.unwrap();
            assert_eq!(read(entry.prefix), entry.value);
        }
    }
}
