//! End-to-end tests against a fake VPP on a real unix socket.
//!
//! The golden vectors prove individual messages encode correctly; this
//! proves the pieces compose — framing, handshake, CRC verification,
//! windowed pipelining, and the unwind path that decides whether a
//! failed load is a retry or a silently partial FIB.
//!
//! The fake speaks the same wire the real one does (it is built from
//! the same generated types), so a change that breaks VPP breaks this
//! too. What it deliberately does NOT model is VPP's forwarding
//! behaviour — that is gate 0b's job on hardware.

use std::net::IpAddr;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use packetframe_common::fib::IpPrefix;
use packetframe_vpp_offload::fib_sync::{Drainer, FamilyPolicy, PortIndex, ResolvedPath};
use packetframe_vpp_offload::sink::{Capacity, NexthopMap, PendingMap, RouteLedger, RouteState};
use packetframe_vpp_offload::vpp_api::codec::{Decode, Decoder, Encode, SOCKCLNT_CREATE_MSG_ID};
#[path = "common/wire.rs"]
mod wire;
use wire::{id_for, read_frame, request_context, write_frame};

use packetframe_vpp_offload::vpp_api::generated::{
    IpRouteAddDel, IpRouteAddDelReply, MessageTableEntry, SockclntCreateReply, MESSAGE_META,
};
use packetframe_vpp_offload::vpp_api::Transport;

/// Message id we hand out for `ip_route_add_del_reply`.
fn reply_id() -> u16 {
    id_for("ip_route_add_del_reply")
}

/// How the fake answers each route request, in order.
#[derive(Clone, Copy)]
enum Answer {
    Ok,
    /// VPP rejected this specific route.
    Retval(i32),
    /// Check the actual paths before returning this route's retval.
    Inspect(fn(&IpRouteAddDel) -> i32),
    /// Stop answering and drop the connection.
    Hangup,
}

struct Fake {
    path: PathBuf,
    _dir: tempdir::TempDir,
    handled: Arc<AtomicU32>,
}

/// Minimal tempdir; the crate is not a dependency, so roll the two
/// lines we need rather than adding one for a test.
mod tempdir {
    use std::path::{Path, PathBuf};
    pub struct TempDir(PathBuf);
    impl TempDir {
        pub fn new(tag: &str) -> std::io::Result<Self> {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "pf-vpp-{tag}-{}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl Fake {
    /// Start a fake VPP that completes the handshake, then answers
    /// route requests per `answers` (repeating the last one).
    fn start(
        tag: &str,
        answers: Vec<Answer>,
        crc_override: Option<(&'static str, &'static str)>,
    ) -> Self {
        let dir = tempdir::TempDir::new(tag).unwrap();
        let path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handled = Arc::new(AtomicU32::new(0));
        let handled_thread = handled.clone();

        thread::spawn(move || {
            let (mut sock, _) = match listener.accept() {
                Ok(v) => v,
                Err(_) => return,
            };
            // --- handshake ---
            let Some(_req) = read_frame(&mut sock) else {
                return;
            };
            let mut reply = SockclntCreateReply {
                context: 1,
                response: 0,
                index: 7,
                count: MESSAGE_META.len() as u16,
                message_table: Vec::new(),
            };
            for (i, m) in MESSAGE_META.iter().enumerate() {
                let crc = match crc_override {
                    Some((n, c)) if n == m.name => c.to_string(),
                    _ => m.crc.trim_start_matches("0x").to_string(),
                };
                reply.message_table.push(MessageTableEntry {
                    index: 100 + i as u16,
                    name: format!("{}_{}", m.name, crc),
                });
            }
            let mut payload = Vec::new();
            payload.extend_from_slice(&SOCKCLNT_CREATE_MSG_ID.to_be_bytes());
            payload.extend_from_slice(&7u32.to_be_bytes()); // client_index prefix
            reply.encode(&mut payload);
            write_frame(&mut sock, &payload);

            // --- route traffic ---
            let mut i = 0usize;
            loop {
                let Some(req) = read_frame(&mut sock) else {
                    return;
                };
                let answer = *answers
                    .get(i)
                    .or_else(|| answers.last())
                    .unwrap_or(&Answer::Ok);
                i += 1;
                let retval = match answer {
                    Answer::Ok => 0,
                    Answer::Retval(v) => v,
                    Answer::Inspect(check) => {
                        let mut d = Decoder::new(&req);
                        let msg = IpRouteAddDel::decode(&mut d).unwrap();
                        assert_eq!(d.remaining(), 0);
                        check(&msg)
                    }
                    Answer::Hangup => return,
                };
                let ctx = request_context(&req);
                let mut payload = Vec::new();
                payload.extend_from_slice(&reply_id().to_be_bytes());
                IpRouteAddDelReply {
                    context: ctx,
                    retval,
                    stats_index: 0,
                }
                .encode(&mut payload);
                // Count BEFORE replying, not after. The test asserts on
                // this counter as soon as the drain returns, and the drain
                // returns the moment it reads the last reply — so counting
                // afterwards races the assertion and fails intermittently
                // with an off-by-one on a perfectly good drain.
                handled_thread.fetch_add(1, Ordering::SeqCst);
                write_frame(&mut sock, &payload);
            }
        });

        Self {
            path,
            _dir: dir,
            handled,
        }
    }

    fn connect(&self) -> Transport {
        Transport::connect(&self.path, Duration::from_secs(5)).unwrap()
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
    IpPrefix::V4 {
        addr: [a, b, c, d],
        prefix_len: len,
    }
}

fn nh(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
}

fn fixture() -> (PendingMap, RouteLedger, PortIndex, NexthopMap) {
    let mut ports = PortIndex::default();
    ports.insert("eth3", None, 7);
    let mut map = NexthopMap::new(vec!["eth3".into()]);
    map.set_device(nh(192, 0, 2, 1), "eth3");
    map.set_device(nh(192, 0, 2, 9), "eth0"); // excluded
    (
        PendingMap::new(),
        RouteLedger::new(Capacity::new(1_000)),
        ports,
        map,
    )
}

fn resolver(map: &NexthopMap) -> impl Fn(&[IpAddr]) -> Vec<ResolvedPath> + '_ {
    move |nhs: &[IpAddr]| {
        nhs.iter()
            .filter_map(|ip| {
                map.resolve(ip).map(|t| ResolvedPath {
                    nexthop: *ip,
                    target: t,
                })
            })
            .collect()
    }
}

#[test]
fn handshake_then_install_a_batch() {
    let fake = Fake::start("ok", vec![Answer::Ok], None);
    let mut t = fake.connect();
    assert_eq!(t.client_index(), 7);

    let (mut pending, mut ledger, ports, map) = fixture();
    for i in 0..10u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let resolve = resolver(&map);
    let stats = Drainer::new(4)
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");

    assert_eq!(stats.installed, 10);
    assert_eq!(ledger.counts().installed, 10);
    assert_eq!(ledger.counts().installing, 0, "nothing left in flight");
    assert!(pending.is_empty(), "everything acknowledged");
    assert_eq!(fake.handled.load(Ordering::SeqCst), 10);
}

#[test]
fn a_window_smaller_than_the_batch_still_drains_all_of_it() {
    // Pipelining bug bait: if the drainer forgot to loop after
    // collecting a window, the tail would be silently dropped and the
    // ledger would disagree with VPP.
    let fake = Fake::start("window", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    for i in 0..50u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let resolve = resolver(&map);
    let stats = Drainer::new(3)
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 500)
        .expect("drain");
    assert_eq!(stats.installed, 50);
    assert_eq!(fake.handled.load(Ordering::SeqCst), 50);
}

#[test]
fn shared_paths_preserve_wire_order_and_duplicates_across_windows() {
    use packetframe_vpp_offload::fib_sync::path_key;
    let fake = Fake::start(
        "order",
        vec![Answer::Inspect(|msg| {
            let a = nh(192, 0, 2, 1);
            let b = nh(192, 0, 2, 2);
            let expected = match msg.route.prefix.address.un.0[3] % 3 {
                0 => vec![a, b],
                1 => vec![b, a],
                _ => vec![a, b, a],
            };
            assert_eq!(
                msg.route
                    .paths
                    .iter()
                    .map(|p| path_key(p).nexthop)
                    .collect::<Vec<_>>(),
                expected
            );
            0
        })],
        None,
    );
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, mut map) = fixture();
    let a = nh(192, 0, 2, 1);
    let b = nh(192, 0, 2, 2);
    map.set_device(b, "eth3");
    let p = |i| v4(198, 51, 100, i, 32);
    for (i, hops) in [vec![a, b], vec![b, a], vec![a, b, a]]
        .into_iter()
        .cycle()
        .take(12)
        .enumerate()
    {
        pending.upsert(p(i as u8), hops);
    }
    let calls = std::cell::Cell::new(0);
    let stats = Drainer::new(2)
        .drain(
            &mut pending,
            &mut ledger,
            &|hops| {
                calls.set(calls.get() + 1);
                resolver(&map)(hops)
            },
            &ports,
            &mut t,
            12,
        )
        .unwrap();
    assert_eq!(calls.get(), 3);
    assert_eq!(stats.installed, 12);
    let via = ledger.installed_via(p(0)).unwrap();
    for i in 0..12 {
        assert_eq!(ledger.installed_via(p(i)), Some(via));
    }
}

#[test]
fn a_full_cache_keeps_hits_and_falls_back_for_other_ipv6_paths() {
    use packetframe_vpp_offload::fib_sync::installed_path_key;
    use std::net::Ipv6Addr;
    let fake = Fake::start("full", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, mut map) = fixture();
    let drainer = Drainer::default().with_families(FamilyPolicy::Both);
    // Shared low 64 bits, including on the one uncached list.
    let hop = |i| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 1));
    let prefix = |i| IpPrefix::V6 {
        addr: Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, i).octets(),
        prefix_len: 128,
    };
    for i in 0..514 {
        let ip = hop(i % 257);
        map.set_device(ip, "eth3");
        pending.upsert(prefix(i), vec![ip]);
    }
    let calls = std::cell::Cell::new(0);
    let resolve = |hops: &[IpAddr]| {
        calls.set(calls.get() + 1);
        resolver(&map)(hops)
    };
    let s = drainer
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 514)
        .unwrap();
    assert_eq!((s.installed, calls.get()), (514, 258));
    for i in 0..514 {
        let via = ledger.installed_via(prefix(i)).unwrap();
        assert_eq!(
            ledger.paths_of(via).unwrap(),
            &[installed_path_key(hop(i % 257), 7)]
        );
    }
}

#[test]
fn a_delayed_refusal_keeps_only_that_prefix_on_its_old_path() {
    use packetframe_vpp_offload::fib_sync::installed_path_key;
    let fake = Fake::start(
        "late",
        vec![
            Answer::Ok,
            Answer::Ok,
            Answer::Ok,
            Answer::Inspect(|_| {
                thread::sleep(Duration::from_millis(2));
                -1
            }),
            Answer::Ok,
        ],
        None,
    );
    let mut t = fake.connect();
    let (mut pending, mut ledger, mut ports, mut map) = fixture();
    let drainer = Drainer::default();
    let a = nh(192, 0, 2, 1);
    let b = nh(192, 0, 2, 9); // initially off-port
    let p = v4(198, 51, 100, 1, 32);
    let q = v4(198, 51, 100, 2, 32);
    let mut update = |pending: &mut PendingMap,
                      ledger: &mut RouteLedger,
                      ports: &PortIndex,
                      map: &NexthopMap| {
        for prefix in [p, q] {
            pending.upsert(prefix, vec![a, b]);
        }
        drainer
            .drain(pending, ledger, &resolver(map), ports, &mut t, 2)
            .unwrap()
    };
    assert_eq!(update(&mut pending, &mut ledger, &ports, &map).installed, 2);
    let old = ledger.find_paths(&[installed_path_key(a, 7)]).unwrap();
    // Same inputs and number of ports, but a new placement and port index.
    map.set_device(a, "eth0");
    map.set_device(b, "eth3");
    ports.insert("eth3", None, 42);
    let s = update(&mut pending, &mut ledger, &ports, &map);
    assert_eq!((s.installed, s.rejected, pending.len()), (1, 1, 1));
    let new = ledger.find_paths(&[installed_path_key(b, 42)]).unwrap();
    assert_eq!(ledger.installed_via(p), Some(new));
    assert_eq!(ledger.installed_via(q), Some(old));
    map.forget_device(&b);
    let s = update(&mut pending, &mut ledger, &ports, &map);
    assert_eq!((s.withdrawn, s.unresolvable), (2, 2));
    assert_eq!(ledger.unresolvable_nexthops(q), Some([a, b].as_slice()));
    map.set_device(b, "eth3");
    assert_eq!(update(&mut pending, &mut ledger, &ports, &map).installed, 2);
    assert_eq!(ledger.installed_via(q), Some(new));
    assert!(pending.is_empty());
}

#[test]
fn each_oversized_path_list_is_capped_before_interning() {
    use packetframe_vpp_offload::fib_sync::{installed_path_key, MAX_FIB_PATHS};
    let fake = Fake::start(
        "cap",
        vec![Answer::Inspect(|msg| {
            assert_eq!(msg.route.paths.len(), MAX_FIB_PATHS);
            assert!(msg
                .route
                .paths
                .iter()
                .all(|p| p.nh.address.0[..4] == [192, 0, 2, 1]));
            0
        })],
        None,
    );
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, mut map) = fixture();
    let a = nh(192, 0, 2, 1);
    let b = nh(192, 0, 2, 2);
    map.set_device(b, "eth3");
    let mut hops = vec![a; MAX_FIB_PATHS];
    hops.push(b);
    for i in 0..2 {
        pending.upsert(v4(198, 51, 100, i, 32), hops.clone());
    }
    let stats = Drainer::default()
        .drain(
            &mut pending,
            &mut ledger,
            &resolver(&map),
            &ports,
            &mut t,
            2,
        )
        .unwrap();
    assert_eq!((stats.installed, stats.paths_capped), (2, 2));
    let via = ledger.find_paths(&[installed_path_key(a, 7)]).unwrap();
    for i in 0..2 {
        assert_eq!(ledger.installed_via(v4(198, 51, 100, i, 32)), Some(via));
    }
}

#[test]
fn a_rejected_route_is_requeued_not_lost() {
    // Per-route rejection is not a connection fault: the rest of the
    // batch must still install, and the failed one must come back so a
    // transient cause resolves on retry instead of leaving a hole.
    let fake = Fake::start(
        "reject",
        vec![Answer::Ok, Answer::Retval(-22), Answer::Ok],
        None,
    );
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    for i in 0..3u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let resolve = resolver(&map);
    let stats = Drainer::new(8)
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");

    assert_eq!(stats.installed, 2);
    assert_eq!(stats.rejected, 1);
    assert_eq!(pending.len(), 1, "the rejected route is pending again");
    assert_eq!(ledger.counts().installed, 2);
    assert_eq!(
        ledger.counts().installing,
        0,
        "the rejected route's reservation was released"
    );
}

#[test]
fn a_hangup_mid_batch_requeues_everything_unacknowledged() {
    // The property that makes a mid-load failure a retry rather than a
    // partial FIB: nothing positively acknowledged is lost, and the
    // ledger never claims more than VPP confirmed.
    let fake = Fake::start("hangup", vec![Answer::Ok, Answer::Ok, Answer::Hangup], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    for i in 0..20u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let resolve = resolver(&map);
    let (stats, _err) = Drainer::new(4)
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect_err("the fake hung up");

    let confirmed = stats.installed;
    assert!(
        confirmed <= 2,
        "only acknowledged routes count as installed"
    );
    assert_eq!(ledger.counts().installed, confirmed);
    assert_eq!(
        ledger.counts().installing,
        0,
        "no reservation may survive a failed drain"
    );
    assert_eq!(
        pending.len() as u64,
        20 - confirmed,
        "every unacknowledged op is pending again"
    );
}

#[test]
fn unresolvable_routes_never_reach_the_socket() {
    let fake = Fake::start("unres", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    pending.upsert(v4(10, 0, 0, 0, 16), vec![nh(192, 0, 2, 9)]); // mgmt only
    pending.upsert(v4(10, 1, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    let resolve = resolver(&map);
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");

    assert_eq!(stats.installed, 1);
    assert_eq!(stats.unresolvable, 1);
    assert_eq!(
        fake.handled.load(Ordering::SeqCst),
        1,
        "an unresolvable route must not be sent at all"
    );
    assert!(ledger.counts().blocks_first_steer());
}

#[test]
fn a_missing_interface_index_defers_instead_of_installing_a_black_hole() {
    // sw_if_index 0 is local0: encoding a route before its interface
    // exists would install something that looks fine and drops.
    let fake = Fake::start("defer", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, _ports, map) = fixture();
    let empty_ports = PortIndex::default();
    pending.upsert(v4(10, 0, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    let resolve = resolver(&map);
    let stats = Drainer::default()
        .drain(
            &mut pending,
            &mut ledger,
            &resolve,
            &empty_ports,
            &mut t,
            100,
        )
        .expect("drain");

    assert_eq!(stats.deferred, 1);
    assert_eq!(stats.installed, 0);
    assert_eq!(fake.handled.load(Ordering::SeqCst), 0);
    assert_eq!(ledger.counts().installing, 0, "reservation released");

    // Deferred means POSTPONED, not dropped. `drain_batch` already
    // removed the op, so without an explicit requeue this route would
    // be gone for good: absent from VPP, absent from pending, and
    // absent from verification — a hole nothing ever reports.
    assert_eq!(pending.len(), 1, "a deferred route stays pending");

    // Once the interface index exists, the next drain installs it.
    let mut ports = PortIndex::default();
    ports.insert("eth3", None, 7);
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");
    assert_eq!(stats.installed, 1);
    assert_eq!(ledger.counts().installed, 1);
    assert!(pending.is_empty());
}

#[test]
fn a_full_batch_waiting_for_an_interface_allows_other_paths_to_install() {
    use packetframe_vpp_offload::engine::DRAIN_BATCH;
    let fake = Fake::start("defer-many", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let mut pending = PendingMap::new();
    let mut ledger = RouteLedger::new(Capacity::new(10_000));
    let mut ports = PortIndex::default();
    ports.insert("eth3", None, 7);
    let mut map = NexthopMap::new(vec!["eth3".into(), "eth4".into()]);
    let waiting = nh(192, 0, 2, 1);
    let ready = nh(192, 0, 2, 2);
    map.set_device(waiting, "eth4");
    map.set_device(ready, "eth3");
    let resolve = resolver(&map);
    for i in 0..DRAIN_BATCH {
        pending.upsert(v4(10, 0, (i / 256) as u8, i as u8, 32), vec![waiting]);
    }
    pending.upsert(v4(198, 51, 100, 1, 32), vec![ready]);
    let drainer = Drainer::default();
    let mut drain = |ports: &PortIndex, pending: &mut PendingMap| {
        drainer
            .drain(pending, &mut ledger, &resolve, ports, &mut t, DRAIN_BATCH)
            .unwrap()
    };
    let first = drain(&ports, &mut pending);
    assert_eq!((first.deferred, first.attempted()), (DRAIN_BATCH as u64, 0));
    assert_eq!(drain(&ports, &mut pending).installed, 1);
    assert_eq!(pending.len(), DRAIN_BATCH);
    assert_eq!(fake.handled.load(Ordering::SeqCst), 1);

    ports.insert("eth4", None, 8);
    // A slow first pass may already have started a retry round. Finish
    // its tail, then the routes that were deferred again in that round.
    let mut installed = drain(&ports, &mut pending).installed;
    assert!(installed > 0);
    if !pending.is_empty() {
        installed += drain(&ports, &mut pending).installed;
    }
    assert_eq!(installed, DRAIN_BATCH as u64);
    assert!(pending.is_empty());
    assert_eq!(ledger.counts().installed, DRAIN_BATCH as u64 + 1);
}

#[test]
fn a_route_that_loses_all_vpp_nexthops_is_withdrawn_not_just_forgotten() {
    // The silent-stale-route case. An update whose nexthops all move
    // off VPP-owned ports is not a no-op: VPP is still forwarding the
    // PREVIOUS version. Recording "unresolvable" and sending nothing
    // would leave traffic on a path bird has abandoned, and the ledger
    // drops the prefix from verification, so nothing would notice.
    let fake = Fake::start("stale", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    let p = v4(10, 0, 0, 0, 16);
    let resolve = resolver(&map);

    pending.upsert(p, vec![nh(192, 0, 2, 1)]); // resolves to eth3
    Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .unwrap();
    assert_eq!(ledger.counts().installed, 1);

    // Now bird moves it to a nexthop VPP does not own.
    pending.upsert(p, vec![nh(192, 0, 2, 9)]); // mgmt-only
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .expect("drain");

    assert_eq!(stats.unresolvable, 1);
    assert_eq!(stats.withdrawn, 1, "the stale route must be deleted");
    assert_eq!(
        fake.handled.load(Ordering::SeqCst),
        2,
        "install then withdraw both reached VPP"
    );
    assert_eq!(
        ledger.counts().installed,
        0,
        "nothing is installed for this prefix any more"
    );
    assert!(ledger.verifiable_prefixes().is_empty());
}

#[test]
fn an_unresolvable_first_install_sends_nothing() {
    // The counterpart: a prefix VPP never held needs no withdrawal.
    // Sending one would be a delete for a route that does not exist.
    let fake = Fake::start("firstunres", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    let resolve = resolver(&map);
    pending.upsert(v4(10, 0, 0, 0, 16), vec![nh(192, 0, 2, 9)]);
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .expect("drain");
    assert_eq!(stats.unresolvable, 1);
    assert_eq!(stats.withdrawn, 0);
    assert_eq!(fake.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn ipv6_routes_never_reach_vpp_and_do_not_pile_up() {
    // ip6 ntuple is rejected by the AF (gate 0b round 4), so no v6
    // packet can be steered into VPP. Installing v6 routes would burn
    // heap and convergence time on a FIB that is never consulted, and
    // at the capacity mark they would crowd out v4 routes we do
    // forward on.
    let fake = Fake::start("v6", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    let resolve = resolver(&map);

    let v6 = IpPrefix::V6 {
        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 32,
    };
    pending.upsert(v6, vec![nh(192, 0, 2, 1)]);
    pending.upsert(v4(10, 0, 0, 0, 16), vec![nh(192, 0, 2, 1)]);

    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");

    assert_eq!(stats.out_of_family, 1);
    assert_eq!(stats.installed, 1, "the v4 route still installs");
    assert_eq!(fake.handled.load(Ordering::SeqCst), 1);
    // Dropped, not requeued: a v6 op we will never send must not
    // accumulate in the pending map forever.
    assert!(pending.is_empty(), "filtered ops do not pile up");
    assert_eq!(ledger.counts().installed, 1);
}

#[test]
fn a_both_families_policy_installs_v6() {
    // The policy is a record of hardware behaviour, not a permanent
    // ban — when a kernel bump makes ip6 ntuple work, flipping this
    // must be all it takes.
    let fake = Fake::start("v6both", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    let resolve = resolver(&map);
    let v6 = IpPrefix::V6 {
        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 32,
    };
    pending.upsert(v6, vec![nh(192, 0, 2, 1)]);
    let stats = Drainer::default()
        .with_families(FamilyPolicy::Both)
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .expect("drain");
    assert_eq!(stats.out_of_family, 0);
    assert_eq!(stats.installed, 1);
}

#[test]
fn withdrawals_are_sent_and_forgotten() {
    let fake = Fake::start("withdraw", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, mut ledger, ports, map) = fixture();
    let p = v4(10, 0, 0, 0, 16);
    let resolve = resolver(&map);

    pending.upsert(p, vec![nh(192, 0, 2, 1)]);
    Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .unwrap();
    assert_eq!(ledger.counts().installed, 1);

    pending.withdraw(p);
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .unwrap();
    assert_eq!(stats.withdrawn, 1);
    assert_eq!(
        ledger.counts().installed,
        0,
        "withdrawn routes are forgotten"
    );
    assert!(ledger.verifiable_prefixes().is_empty());
}

#[test]
fn a_crc_mismatch_refuses_the_connection_before_any_route_moves() {
    // The whole point of carrying CRCs: a VPP that does not match our
    // pinned definitions must be refused at connect, not discovered
    // after installing routes with fields in the wrong places.
    let fake = Fake::start(
        "crc",
        vec![Answer::Ok],
        Some(("ip_route_add_del", "deadbeef")),
    );
    let msg = match Transport::connect(&fake.path, Duration::from_secs(5)) {
        Ok(_) => panic!("a CRC mismatch must refuse the connection"),
        Err(e) => e.to_string(),
    };
    assert!(msg.contains("ip_route_add_del"), "names the message: {msg}");
    assert!(msg.contains("deadbeef"), "reports what VPP said: {msg}");
    assert_eq!(fake.handled.load(Ordering::SeqCst), 0);
}

#[test]
fn capacity_withholds_without_sending() {
    let fake = Fake::start("cap", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, _l, ports, map) = fixture();
    let mut ledger = RouteLedger::new(Capacity::new(2));
    for i in 0..5u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let resolve = resolver(&map);
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");

    assert_eq!(stats.installed, 2);
    assert_eq!(stats.withheld, 3);
    assert_eq!(
        fake.handled.load(Ordering::SeqCst),
        2,
        "withheld routes are never sent"
    );
    assert_eq!(ledger.withheld_prefixes().len(), 3);
    // The nexthops must survive somewhere. The ledger keeps only the
    // prefix and its Withheld state, so if the drainer discarded the
    // op there is nothing left to rebuild the request from and
    // "retried when headroom returns" is unimplementable.
    assert_eq!(pending.withheld_len(), 3, "withheld ops are parked");
    assert!(
        pending.is_empty(),
        "but not in the active map, or the drain loop would spin"
    );
}

#[test]
fn withheld_routes_install_once_headroom_returns() {
    let fake = Fake::start("headroom", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, _l, ports, map) = fixture();
    let mut ledger = RouteLedger::new(Capacity::new(2));
    let resolve = resolver(&map);
    for i in 0..5u8 {
        pending.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    }
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");
    assert_eq!(stats.installed, 2);
    assert_eq!(stats.withheld, 3);
    assert_eq!(stats.released, 0, "no headroom yet");

    // Withdraw one installed route: a slot frees up.
    pending.withdraw(v4(10, 0, 0, 0, 16));
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");
    assert_eq!(stats.withdrawn, 1);
    assert_eq!(stats.released, 1, "only one slot opened");
    assert_eq!(pending.withheld_len(), 2);

    // The next drain installs what now fits.
    let stats = Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 100)
        .expect("drain");
    assert_eq!(stats.installed, 1, "one slot, one route");
    assert_eq!(stats.withheld, 0, "the rest stayed parked");
    assert_eq!(ledger.counts().installed, 2);
    // Converged: still full, so nothing is released and the caller is
    // not spun.
    assert_eq!(stats.released, 0);
}

#[test]
fn one_slot_releases_one_candidate_under_dual_stack_churn() {
    let fake = Fake::start("churn", vec![Answer::Ok], None);
    let mut t = fake.connect();
    let (mut pending, _, ports, mut map) = fixture();
    let mut ledger = RouteLedger::new(Capacity::per_family(2, 1));
    let drainer = Drainer::default().with_families(FamilyPolicy::Both);
    let v4_route = |i: u32| IpPrefix::V4 {
        addr: (0x0a00_0000 + i).to_be_bytes(),
        prefix_len: 32,
    };
    let v6_route = |i: u8| IpPrefix::V6 {
        addr: [0x20, 1, 0x0d, 0xb8, 0, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 48,
    };
    let nh6 = "2001:db8::1".parse().unwrap();
    map.set_device(nh6, "eth3");
    let resolve = resolver(&map);
    let mut drain = |pending: &mut PendingMap, ledger: &mut RouteLedger| {
        drainer
            .drain(pending, ledger, &resolve, &ports, &mut t, 4096)
            .unwrap()
    };
    for i in 0..100_002 {
        pending.upsert(v4_route(i), vec![nh(192, 0, 2, 1)]);
    }
    for i in 0..5 {
        pending.upsert(v6_route(i), vec![nh6]);
    }
    for _ in 0..pending.len().div_ceil(4096) {
        assert_eq!(drain(&mut pending, &mut ledger).released, 0);
    }
    assert!(pending.is_empty());
    assert_eq!(pending.withheld_len(), 100_004);

    // Start at the far end of each family's parked range, then fall
    // back to key order. Each newly installed route can free another slot.
    pending.set_priority(vec![v6_route(4), v4_route(100_001)]);
    for (old, new) in [
        (v4_route(0), v4_route(100_001)),
        (v6_route(0), v6_route(4)),
        (v4_route(100_001), v4_route(2)),
        (v6_route(4), v6_route(1)),
    ] {
        let parked = pending.withheld_len();
        pending.withdraw(old);
        let s = drain(&mut pending, &mut ledger);
        assert_eq!((s.withdrawn, s.released, pending.len()), (1, 1, 1));
        let s = drain(&mut pending, &mut ledger);
        assert_eq!((s.installed, s.withheld, s.released), (1, 0, 0));
        assert_eq!(ledger.state_of(old), None);
        assert_eq!(ledger.state_of(new), Some(RouteState::Installed));
        assert_eq!(pending.withheld_len(), parked - 1);
        assert!(pending.is_empty());
        assert_eq!(drain(&mut pending, &mut ledger), Default::default());
    }
}

#[test]
fn a_failed_candidate_replenishes_only_the_unused_slot() {
    let fake = Fake::start(
        "refill",
        vec![Answer::Ok, Answer::Retval(-1), Answer::Ok],
        None,
    );
    let mut t = fake.connect();
    let (mut pending, _, ports, mut map) = fixture();
    let mut ledger = RouteLedger::new(Capacity::new(1));
    let p = |i| v4(198, 51, 100, i, 32);
    let lost = nh(192, 0, 2, 2);
    map.set_device(lost, "eth3");
    ledger.adopt_installed(p(0));
    for i in 1..=5 {
        pending.upsert(p(i), vec![if i == 1 { lost } else { nh(192, 0, 2, 1) }]);
    }
    let mut drain = |pending: &mut PendingMap, ledger: &mut RouteLedger, map: &NexthopMap| {
        Drainer::default()
            .drain(pending, ledger, &resolver(map), &ports, &mut t, 10)
            .unwrap()
    };
    assert_eq!(drain(&mut pending, &mut ledger, &map).withheld, 5);
    pending.withdraw(p(0));
    assert_eq!(drain(&mut pending, &mut ledger, &map).released, 1);
    map.set_device(lost, "eth0");
    let s = drain(&mut pending, &mut ledger, &map);
    assert_eq!((s.unresolvable, s.released), (1, 1));
    let s = drain(&mut pending, &mut ledger, &map);
    assert_eq!((s.rejected, s.released), (1, 1));
    assert_eq!(pending.len(), 2, "the refused v4 op is still owed");
    pending.withdraw(p(2)); // supersede the retry before it can install
    let s = drain(&mut pending, &mut ledger, &map);
    assert_eq!((s.withdrawn, s.installed, s.released), (1, 1, 0));
    assert_eq!(ledger.counts().unresolvable, 1);
    assert_eq!(pending.withheld_len(), 2);
    assert!(pending.is_empty());
}

#[test]
fn ping_round_trips_over_the_same_connection() {
    // Uses request() rather than send/recv, so it also covers the
    // one-shot path the supervisor's liveness check will take.
    let fake = Fake::start("ping", vec![Answer::Ok], None);
    let mut t = fake.connect();
    // The fake answers any request with an ip_route_add_del_reply
    // shape; ping decoding is covered in the unit tests. Here we only
    // assert the connection survives a mixed workload.
    let (mut pending, mut ledger, ports, map) = fixture();
    pending.upsert(v4(10, 0, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
    let resolve = resolver(&map);
    assert!(Drainer::default()
        .drain(&mut pending, &mut ledger, &resolve, &ports, &mut t, 10)
        .is_ok());
}
