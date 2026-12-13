//! The convergence engine against a fake VPP on a real unix socket.
//!
//! The unit tests in `engine.rs` cover its bookkeeping; this covers the
//! thing that cannot be unit-tested — that attach, resync, drain and
//! verify **compose** over one live transport, in the right order, and
//! that what reaches the wire is what the ledger claims.
//!
//! Assertions are on decoded requests, not on byte offsets. The fake
//! decodes `ip_route_add_del` with the same generated `Decode` impl the
//! client encodes with, and builds reply headers from `MESSAGE_META`
//! rather than assuming `[id][context]` — header geometry is per-message
//! (`dev_create_port_if_reply` carries a `client_index`, its sibling
//! `dev_attach_reply` does not), and a hand-assumed prefix here would
//! quietly match a hand-assumed prefix in the client and prove nothing.
//!
//! What it deliberately does NOT model is forwarding. Whether VPP
//! actually moves packets is gate 0b's job on hardware, and nothing here
//! should be read as evidence about that.

#[path = "common/fake_vpp.rs"]
mod fake_vpp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use packetframe_common::fib::IpPrefix;
use packetframe_vpp_offload::attach::{AttachMode, PortAttach};
use packetframe_vpp_offload::engine::{ConvergenceEngine, RouteSource};
use packetframe_vpp_offload::fib_sync::FamilyPolicy;

use fake_vpp::{nh, v4, Behaviour, Event, Fake, WireRoute, ASSIGNED_INDEX, MAC};

struct Mirror {
    routes: Vec<IpPrefix>,
}

impl RouteSource for Mirror {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("this source hands nothing over, so nothing can come back")
    }
    fn route_count(&self) -> u64 {
        let mut n = 0u64;
        self.for_each_route(&mut |_, _| n += 1);
        n
    }
    fn change_seq(&self) -> u64 {
        self.route_count()
    }

    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for p in &self.routes {
            visit(*p, &[nh()]);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(nh(), "eth4", MAC);
    }
}

fn mirror(n: u8) -> Mirror {
    Mirror {
        routes: (0..n).map(|i| v4(0, i)).collect(),
    }
}

fn engine_for(fake: &Fake) -> ConvergenceEngine {
    engine_at(&fake.path)
}

fn engine_at(path: &std::path::Path) -> ConvergenceEngine {
    ConvergenceEngine::new(
        path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
}

/// Drain until the pending map reports empty, with a bound so a
/// regression that never converges fails instead of hanging CI.
fn drain_to_empty(e: &mut ConvergenceEngine) -> usize {
    for pass in 1..=64 {
        let (done, stats) = e.drain_batch().expect("drain succeeds against the fake");
        if done {
            return pass;
        }
        if stats == Default::default() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    panic!("resync did not converge in 64 drains");
}

/// The composition test: one transport, the whole pipeline, in order.
#[test]
fn the_convergence_pipeline_composes_over_one_transport() {
    let fake = Fake::start("pipeline");
    let mut e = engine_for(&fake);

    assert!(e.api_ready(), "the fake must answer the handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(e.port_links().len(), 1);

    let m = mirror(10);
    let plan = e.begin_resync(&m);
    assert_eq!(plan.upserts, 10);
    drain_to_empty(&mut e);

    assert_eq!(e.counts().installed, 10, "every route acknowledged");
    assert_eq!(e.counts().installing, 0, "nothing left in flight");
    assert!(e.pending().is_empty());

    let v = e.run_verify().expect("verify");
    assert!(v.outcome.passed(), "{}", v.outcome.summary());
    assert!(v.may_steer, "a complete table may be steered into");

    // Ordering: devices attach before any route is installed. FIB paths
    // reference indices VPP has not assigned yet otherwise, and every
    // route would be deferred — correct, but a wasted cycle.
    let names: Vec<String> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Msg(n) => Some(n),
            _ => None,
        })
        .collect();
    let first_attach = names.iter().position(|n| n == "dev_attach").unwrap();
    let first_route = names.iter().position(|n| n == "ip_route_add_del").unwrap();
    assert!(
        first_attach < first_route,
        "devices must attach before routes: {names:?}"
    );
}

/// Every installed path must carry the index VPP assigned, not one the
/// module guessed. A path on the wrong index forwards nothing while
/// looking perfectly installed.
#[test]
fn routes_install_onto_the_index_vpp_assigned() {
    let fake = Fake::start("index");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    e.begin_resync(&mirror(4));
    drain_to_empty(&mut e);

    let routes: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 4);
    for r in &routes {
        assert!(r.is_add);
        assert_eq!(
            r.path_indices,
            vec![ASSIGNED_INDEX],
            "path must reference the index from dev_create_port_if_reply"
        );
    }
}

/// The diff, observed on the wire. A prefix the source dropped must
/// reach VPP as a delete — an add-only resync leaves it forwarding to a
/// nexthop nobody advertises, and readback verification cannot see it
/// because verification samples what the ledger claims.
#[test]
fn a_prefix_the_source_dropped_reaches_vpp_as_a_delete() {
    let fake = Fake::start("withdraw");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();

    e.begin_resync(&mirror(5));
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 5);
    let _ = fake.drain_events();

    // Two prefixes disappear from the source.
    let shrunk = Mirror {
        routes: mirror(5).routes[..3].to_vec(),
    };
    let plan = e.begin_resync(&shrunk);
    assert_eq!(plan.withdrawals, 2);
    drain_to_empty(&mut e);

    let deletes: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) if !r.is_add => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(deletes.len(), 2, "both dropped prefixes must be deleted");
    let mut got: Vec<(u8, u8, u8)> = deletes
        .iter()
        .map(|r| (r.addr[1], r.addr[2], r.len))
        .collect();
    got.sort_unstable();
    assert_eq!(
        got,
        vec![(0, 3, 24), (0, 4, 24)],
        "the two the source dropped, at their own prefix lengths"
    );

    // And the ledger must no longer claim them.
    assert_eq!(e.counts().installed, 3);
}

/// A connection that dies mid-drain must leave nothing claimed that VPP
/// did not acknowledge, put the unacknowledged work back, and drop the
/// socket so the next attempt reconnects rather than reusing a stream
/// whose framing may be desynchronised.
#[test]
fn a_hangup_mid_drain_requeues_and_disconnects() {
    let fake = Fake::start_with("hangup", 3);
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    e.begin_resync(&mirror(20));

    let err = loop {
        match e.drain_batch() {
            Ok((true, _)) => panic!("the fake hung up; this cannot converge"),
            Ok((false, _)) => continue,
            Err(err) => break err,
        }
    };
    let _ = err;

    assert!(
        !e.is_connected(),
        "a broken socket must be dropped, not reused"
    );
    let c = e.counts();
    assert_eq!(c.installing, 0, "nothing may be left claimed in flight");
    assert!(
        c.installed <= 3,
        "only acknowledged routes may count as installed, got {}",
        c.installed
    );
    assert!(
        !e.pending().is_empty(),
        "unacknowledged work must still be owed"
    );

    // A fresh connection can finish the job.
    assert!(e.api_ready(), "must be able to reconnect");
    e.attach_devices(AttachMode::Fresh).unwrap();
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 20);
    let v = e.run_verify().unwrap();
    assert!(v.outcome.passed());
    assert!(v.may_steer);
}

/// A mirror that still advertises the prefix but no longer resolves its
/// nexthop — the shape the rebuilt device map produces when a neighbour
/// disappears.
struct OrphanedMirror {
    routes: Vec<IpPrefix>,
}

impl RouteSource for OrphanedMirror {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("this source hands nothing over, so nothing can come back")
    }
    fn route_count(&self) -> u64 {
        let mut n = 0u64;
        self.for_each_route(&mut |_, _| n += 1);
        n
    }
    fn change_seq(&self) -> u64 {
        self.route_count()
    }

    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for p in &self.routes {
            visit(*p, &[nh()]);
        }
    }
    /// No neighbours: the nexthop is gone.
    fn for_each_neighbour(&self, _visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
}

/// When an advertised prefix loses every VPP-reachable nexthop, the stale
/// route must leave VPP **and** the prefix must be recorded as
/// unresolvable.
///
/// Recording it before the delete was acknowledged meant a successful
/// delete hit `forget`, which erased the state — so `verify` saw
/// `unresolvable == 0`, never sampled the prefix, and the supervisor
/// could steer traffic into a table with a known hole.
#[test]
fn a_prefix_that_loses_its_nexthops_is_deleted_and_recorded_unresolvable() {
    let fake = Fake::start("orphan");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();

    e.begin_resync(&mirror(3));
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 3);
    let _ = fake.drain_events();

    // Same prefixes, no reachable nexthop.
    e.begin_resync(&OrphanedMirror {
        routes: mirror(3).routes,
    });
    drain_to_empty(&mut e);

    // The stale routes actually left VPP.
    let deletes = fake
        .drain_events()
        .into_iter()
        .filter(|ev| matches!(ev, Event::Route(r) if !r.is_add))
        .count();
    assert_eq!(deletes, 3, "every stale route must be withdrawn");

    // And the hole is on the books.
    let c = e.counts();
    assert_eq!(c.installed, 0);
    assert_eq!(
        c.unresolvable, 3,
        "the prefixes are still advertised and still unreachable"
    );
    assert!(
        c.blocks_first_steer(),
        "a table with a known hole must not be steered into"
    );
    // Verification must agree, not report a clean table.
    let v = e.run_verify().unwrap();
    assert!(!v.outcome.passed(), "{}", v.outcome.summary());
    assert_eq!(v.outcome.unresolvable, 3);
    assert!(!v.may_steer);
}

/// The first keys in sort order fill a whole drain and fail twice.
/// The later half must get through before VPP accepts any deletion.
#[test]
fn refused_batches_cannot_starve_later_routes_or_report_completion() {
    use packetframe_vpp_offload::engine::DRAIN_BATCH;
    use std::time::Duration;

    let fake = Fake::start_behaving(
        "retry-batch",
        Behaviour {
            reject_deletes: 2 * DRAIN_BATCH,
            track_routes: true,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    let prefix = |i: usize| v4((i / 256) as u8, i as u8);
    e.begin_resync(&Mirror {
        routes: (0..DRAIN_BATCH).map(prefix).collect(),
    });
    assert_eq!(drain_to_empty(&mut e), 1);
    let plan = e.begin_resync(&Mirror {
        routes: (DRAIN_BATCH..2 * DRAIN_BATCH).map(prefix).collect(),
    });
    let n = DRAIN_BATCH as u64;
    assert_eq!((plan.withdrawals, plan.upserts), (n, n));

    let (done, first) = e.drain_batch().unwrap();
    assert!(!done);
    assert_eq!((first.rejected, first.installed), (n, 0));
    assert_eq!(e.pending().len(), 2 * DRAIN_BATCH);
    let (done, second) = e.drain_batch().unwrap();
    assert!(!done);
    assert!(second.installed >= n / 2, "{second:?}");
    assert_eq!(second.withdrawn, 0);
    assert_eq!(
        fake.routes.lock().unwrap().len() as u64,
        n + second.installed
    );

    let mut added = second.installed;
    let mut refused = first.rejected + second.rejected;
    let mut removed = 0;
    for _ in 0..64 {
        let (done, s) = e.drain_batch().unwrap();
        refused += s.rejected;
        added += s.installed;
        removed += s.withdrawn;
        assert!(s.attempted() <= n);
        assert_eq!(e.pending().len() as u64, 2 * n - added - removed);
        assert_eq!(done, added == n && removed == n);
        if done {
            assert_eq!(refused, 2 * n);
            assert_eq!(e.counts().installed, n);
            assert_eq!(fake.routes.lock().unwrap().len(), DRAIN_BATCH);
            return;
        }
        if s.attempted() == 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    panic!("withdrawals did not recover");
}

/// A per-route refusal of that derived delete must be retried, not
/// swallowed.
///
/// Recording `Unresolvable` before the ack left the requeued upsert
/// seeing `was_installed == false`, so it stopped re-sending the delete
/// — a transient refusal became permanent with the stale route still
/// live in VPP and verification failing forever.
#[test]
fn a_refused_derived_delete_is_retried() {
    let fake = Fake::start_behaving(
        "orphan-reject",
        Behaviour {
            hangup_after: None,
            reject_deletes: 1,
            garbage_crcs: false,
            stall_pings_after: None,
            verify_mismatch: false,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();

    e.begin_resync(&mirror(1));
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 1);
    let _ = fake.drain_events();

    // Nexthop vanishes. The first delete is refused.
    e.begin_resync(&OrphanedMirror {
        routes: mirror(1).routes,
    });
    let (done, stats) = e.drain_batch().unwrap();
    assert_eq!(stats.rejected, 1, "the fake refused the delete");
    assert!(!done, "a refused op stays owed");
    assert_eq!(
        e.counts().installed,
        1,
        "the route is still live in VPP, so the ledger must still say so \
         — otherwise nothing knows to retry the delete"
    );

    // The retry goes out and succeeds.
    drain_to_empty(&mut e);
    let deletes = fake
        .drain_events()
        .into_iter()
        .filter(|ev| matches!(ev, Event::Route(r) if !r.is_add))
        .count();
    assert_eq!(deletes, 2, "one refused delete, one successful retry");
    assert_eq!(e.counts().installed, 0);
    assert_eq!(e.counts().unresolvable, 1);
}

/// Static neighbours must be programmed, on the index VPP assigned, and
/// **before** the routes that depend on them.
///
/// VPP starts without `linux-cp` and MCAM rules match IP fields, so the
/// unicast reply to any ARP it sends lands on the kernel — VPP cannot
/// learn a nexthop's neighbour. Skip this and route installs are still acknowledged and
/// readback verification still passes (it checks a path exists on an
/// interface we own, not that the adjacency resolves) while every packet
/// is dropped on an incomplete adjacency. Nothing else in the module
/// would report a fault, which is what makes it worth a wire test.
#[test]
fn static_neighbours_are_programmed_before_the_routes_that_need_them() {
    let fake = Fake::start("nbr");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();

    let m = mirror(4);
    // The mapping has to exist before neighbours can be resolved to an
    // interface, which is what the resync's refresh does.
    e.begin_resync(&m);
    assert_eq!(e.program_neighbours(&m).unwrap(), 1);
    drain_to_empty(&mut e);

    let events = fake.drain_events();
    let neighbours: Vec<_> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Neighbour {
                sw_if_index,
                mac,
                flags,
                ..
            } => Some((*sw_if_index, *mac, *flags)),
            _ => None,
        })
        .collect();
    assert_eq!(neighbours.len(), 1, "the one reachable nexthop");
    assert_eq!(
        neighbours[0].0, ASSIGNED_INDEX,
        "the adjacency must sit on the index VPP assigned"
    );
    assert_eq!(neighbours[0].1, MAC, "the resolved link-layer address");
    assert_eq!(
        neighbours[0].2, 1,
        "STATIC: VPP cannot ARP to refresh it, so an ageing entry would \
         silently become an unresolved adjacency"
    );

    // Ordering, on the wire.
    let names: Vec<&str> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Msg(n) => Some(n.as_str()),
            _ => None,
        })
        .collect();
    let first_nbr = names.iter().position(|n| *n == "ip_neighbor_add_del");
    let first_route = names.iter().position(|n| *n == "ip_route_add_del");
    assert!(
        first_nbr.is_some() && first_nbr < first_route,
        "neighbours before routes: {names:?}"
    );
}

/// A neighbour whose device is not VPP-owned is skipped, not refused —
/// same policy the route mapping applies, for the same reason: a
/// management or tunnel neighbour is not an error, it is not ours.
#[test]
fn neighbours_on_foreign_devices_are_skipped() {
    struct MixedMirror;
    impl RouteSource for MixedMirror {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn route_count(&self) -> u64 {
            let mut n = 0u64;
            self.for_each_route(&mut |_, _| n += 1);
            n
        }
        fn change_seq(&self) -> u64 {
            self.route_count()
        }

        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            visit(v4(0, 0), &[nh()]);
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC);
            // Management: excluded by the nexthop mapping.
            visit(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)),
                "eth0",
                [0x02, 0, 0, 0, 0, 9],
            );
        }
    }

    let fake = Fake::start("fgn");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    e.begin_resync(&MixedMirror);
    assert_eq!(
        e.program_neighbours(&MixedMirror).unwrap(),
        1,
        "only the member-port neighbour"
    );
}

/// A VPP advertising different CRCs must be refused as *permanently*
/// incompatible, not as a transient not-ready-yet: the difference is
/// whether the supervisor retries forever or stops and reports.
#[test]
fn a_crc_mismatch_is_recorded_as_permanent() {
    let fake = Fake::start_behaving(
        "crc",
        Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: true,
            stall_pings_after: None,
            verify_mismatch: false,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(!e.api_ready(), "a CRC mismatch must not read as ready");
    let err = e.last_api_error().expect("the reason is recorded");
    assert!(err.contains("API mismatch"), "{err}");
    assert!(
        e.api_incompatible(),
        "retrying cannot fix a version skew: {err}"
    );
}

/// Adopting a surviving VPP withdraws what the source stopped
/// advertising — and leaves VPP's own routes alone.
///
/// The gap this closes: the resync diff derives withdrawals from the
/// ledger, and on adoption the ledger is empty while the surviving VPP's
/// FIB is not. A prefix withdrawn while packetframe was down therefore
/// stayed installed, where a stale more-specific keeps overriding the
/// live table — and verification could not see it, because it samples
/// only what the ledger knows about.
///
/// The second half is the dangerous one. VPP's FIB also holds routes VPP
/// created: drop routes, connected routes, local `/32`s. Adopting those
/// would hand them to the same diff, and the next convergence would
/// delete the infrastructure VPP needs to resolve any adjacency. So the
/// fake serves three routes and the test asserts on all three.
#[test]
fn adoption_withdraws_stale_routes_without_touching_vpps_own() {
    // 10.0.1.0/24 — ours, and the source still advertises it.
    // 10.0.9.0/24 — ours, withdrawn while we were down. Must go.
    // 10.9.9.0/24 — no nexthop: a connected route's shape. Must stay.
    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 9, 0], 24, ASSIGNED_INDEX, true),
        ([10, 9, 9, 0], 24, ASSIGNED_INDEX, false),
    ];
    let fake = Fake::start_behaving(
        "adopt-fib",
        Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.attach_devices(AttachMode::Fresh).expect("attach");

    // The source advertises only 10.0.1.0/24 now.
    let mirror = Mirror {
        routes: vec![v4(0, 1)],
    };
    let adopted = engine.adopt_vpp_fib().expect("readback");
    assert_eq!(
        adopted, 2,
        "both nexthop-bearing routes adopted; the connected-shaped one is not"
    );

    let plan = engine.begin_resync(&mirror);
    assert_eq!(
        plan.withdrawals, 1,
        "exactly the prefix the source stopped advertising: {plan:?}"
    );

    while !engine.drain_batch().expect("drain").0 {}
    let deleted: Vec<[u8; 4]> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Route(WireRoute {
                is_add: false,
                addr,
                ..
            }) => Some(addr),
            _ => None,
        })
        .collect();
    assert_eq!(
        deleted,
        vec![[10, 0, 9, 0]],
        "the stale route is withdrawn and nothing else is: {deleted:?}"
    );
}

#[test]
fn readback_writes_only_the_two_changes_in_a_hundred_routes() {
    let fake = Fake::start_behaving(
        "dump-diff",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    let path = fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1);
    {
        let mut table = fake.routes.lock().unwrap();
        for i in 0..100 {
            table.insert(([10, 0, i, 0], 24), vec![path.clone()]);
        }
        table.get_mut(&([10, 0, 98, 0], 24)).unwrap()[0]
            .nh
            .address
            .0[3] = 2;
    }
    assert_eq!(e.adopt_vpp_fib().unwrap(), 100);
    assert_eq!(e.adopt_vpp_fib().unwrap(), 0, "already populated");
    let source = mirror(99);
    let plan = e.begin_resync(&source);
    assert_eq!((plan.unchanged, plan.upserts, plan.withdrawals), (98, 1, 1));
    e.program_neighbours(&source).unwrap();
    drain_to_empty(&mut e);
    let sent = routes_of(&fake.drain_events());
    assert_eq!(sent.len(), 2);
    assert!(sent.iter().any(|r| r.is_add && r.addr == [10, 0, 98, 0]));
    assert!(sent.iter().any(|r| !r.is_add && r.addr == [10, 0, 99, 0]));
    assert!(e.run_verify().unwrap().outcome.passed());
    let table = fake.routes.lock().unwrap();
    assert_eq!(table.len(), 99);
    for i in 0..99 {
        assert_eq!(table[&([10, 0, i, 0], 24)], std::slice::from_ref(&path));
    }
}

#[test]
fn readback_requires_a_complete_supported_path_set() {
    let fake = Fake::start_behaving(
        "dump-ecmp",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    let a = fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1);
    let b = fake_vpp::table_path([192, 0, 2, 2], ASSIGNED_INDEX, 0);
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let mut source = Routed {
        routes: vec![(v4(0, 0), vec![nh(), other])],
        neighbours: vec![(nh(), "eth4"), (other, "eth4")],
    };
    {
        let mut table = fake.routes.lock().unwrap();
        // Reverse order and VPP's equivalent zero weight.
        table.insert(([10, 0, 0, 0], 24), vec![b.clone(), a.clone()]);
        let mut foreign = b.clone();
        foreign.sw_if_index += 1;
        let mut labelled = a.clone();
        labelled.n_labels = 1;
        let mut flagged = a.clone();
        flagged.flags = 1;
        let mut unknown = a.clone();
        unknown.proto = u32::MAX;
        let mut standby = a.clone();
        standby.preference = 1;
        for (i, paths) in [
            vec![a.clone(), foreign],
            vec![a.clone(), a.clone()],
            vec![labelled],
            vec![flagged],
            vec![unknown],
            vec![standby],
            vec![fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 7)],
        ]
        .into_iter()
        .enumerate()
        {
            let i = i as u8 + 1;
            table.insert(([10, 0, i, 0], 24), paths);
            source.routes.push((v4(0, i), vec![nh()]));
        }
    }
    assert_eq!(e.adopt_vpp_fib().unwrap(), 8);
    let (sets, entries) = e.preservable_ledger().unwrap();
    assert_eq!(sets.len(), 1);
    assert_eq!(sets[0].len(), 2);
    assert!(entries[1..].iter().all(|(_, via)| via.is_none()));
    let plan = e.begin_resync(&source);
    assert_eq!((plan.unchanged, plan.upserts), (1, 7));
    e.program_neighbours(&source).unwrap();
    drain_to_empty(&mut e);
    let sent = routes_of(&fake.drain_events());
    assert_eq!(sent.len(), 7);
    assert!(sent.iter().all(|r| r.is_add && r.addr != [10, 0, 0, 0]));

    // A second client changes the retained route on the same interface.
    // Independent verification must still catch a lost ECMP member.
    fake.routes
        .lock()
        .unwrap()
        .insert(([10, 0, 0, 0], 24), vec![a]);
    let outcome = e.run_verify().unwrap().outcome;
    assert!(matches!(
        outcome.mismatches.as_slice(),
        [packetframe_vpp_offload::verify::Mismatch::WrongPaths { prefix, .. }]
            if *prefix == v4(0, 0)
    ));
}

#[test]
fn duplicate_dump_rows_never_prove_a_match_in_either_order() {
    const FOREIGN: u32 = ASSIGNED_INDEX + 1;
    let fake = Fake::start_behaving(
        "dump-dup",
        Behaviour {
            existing_routes: &[
                ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
                ([10, 0, 0, 0], 24, FOREIGN, true),
                ([10, 0, 1, 0], 24, FOREIGN, true),
                ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
                ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
                ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
                ([10, 0, 3, 0], 24, FOREIGN, true),
            ],
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    assert_eq!(e.adopt_vpp_fib().unwrap(), 3, "unique, owned prefixes");
    assert!(e.preservable_ledger().unwrap().0.is_empty());
    let plan = e.begin_resync(&mirror(4));
    assert_eq!((plan.unchanged, plan.upserts), (0, 4));
    drain_to_empty(&mut e);
    let sent = routes_of(&fake.drain_events());
    assert_eq!(sent.len(), 4);
    assert!(sent
        .iter()
        .all(|r| r.is_add && r.path_indices == [ASSIGNED_INDEX]));
}

/// A judged resync is ONE walk whose plan is put to the judge before any
/// of it is queued: the steered seeded diff's guard judges the plan
/// through this, and a plan judged on one walk and committed by another
/// bounds nothing while the route source streams (review finding, PR
/// #356). A refusal leaves the pending map empty, the phase as it was and
/// the ledger untouched; an acceptance queues exactly what the judge saw.
/// Both discard the source's queued route deltas, once, before the walk.
///
/// Over a ledger whose paths VPP acknowledged, one prefix of each
/// kind: held through the same paths (unchanged), held through another
/// next hop (a replace), held and no longer advertised (a withdrawal),
/// new (an addition), and new through a next hop with no neighbour —
/// an addition too: the upsert keeps its next hops, and a neighbour
/// learned before the drain reaches it installs it.
#[test]
fn a_judged_resync_commits_only_the_plan_its_judge_saw() {
    use packetframe_vpp_offload::engine::Disturbance;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let other_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let p = |a: [u8; 4], len| IpPrefix::V4 {
        addr: a,
        prefix_len: len,
    };
    struct Source {
        routes: Vec<(IpPrefix, IpAddr)>,
        other_nh: IpAddr,
        discarded: AtomicUsize,
    }
    impl RouteSource for Source {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("nothing is handed back in this test")
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            0
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for (prefix, via) in &self.routes {
                visit(*prefix, &[*via]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC);
            visit(self.other_nh, "eth4", [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        }
        fn discard_route_deltas(&self) {
            self.discarded.fetch_add(1, Ordering::SeqCst);
        }
    }
    let source = |routes| Source {
        routes,
        other_nh,
        discarded: AtomicUsize::new(0),
    };
    let fake = Fake::start("judged-resync");
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.attach_devices(AttachMode::Fresh).expect("attach");
    // What VPP holds, acknowledged through these paths.
    let before = source(vec![
        (p([203, 0, 113, 0], 27), nh()),
        (p([203, 0, 113, 32], 27), nh()),
        (p([203, 0, 113, 64], 27), nh()),
    ]);
    let _ = engine.begin_resync(&before);
    engine.program_neighbours(&before).expect("neighbours land");
    drain_to_empty(&mut engine);
    assert_eq!(engine.counts().installed, 3);
    // Out of the resync phase, so a refusal's phase can be told apart.
    engine.abort_convergence();
    assert_eq!(engine.phase(), None);
    let _ = fake.drain_events();

    let after = source(vec![
        (p([203, 0, 113, 0], 27), nh()),
        (p([203, 0, 113, 32], 27), other_nh),
        (p([198, 51, 100, 128], 25), nh()),
        (
            p([198, 51, 100, 64], 26),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
        ),
    ]);
    let mut judged = Vec::new();
    let refused = engine
        .begin_resync_judged(&after, &mut |plan| {
            judged.push(*plan);
            false
        })
        .expect_err("the judge refused");
    assert_eq!(judged, vec![refused], "the judge saw the plan it refused");
    assert_eq!(
        (refused.unchanged, refused.upserts, refused.withdrawals),
        (1, 3, 1),
        "{refused:?}"
    );
    assert_eq!(
        refused.v4,
        Disturbance {
            withdrawals: 1,
            replaces: 1,
            additions: 2,
        },
        "the unresolved new route is an addition all the same: {refused:?}"
    );
    assert_eq!(refused.v6, Disturbance::default());
    assert_eq!(engine.pending().len(), 0, "a refusal queues nothing");
    assert_eq!(engine.phase(), None, "and leaves the phase as it was");
    assert_eq!(engine.counts().installed, 3, "and the ledger untouched");
    assert_eq!(
        after.discarded.load(Ordering::SeqCst),
        1,
        "the walk discarded the source's deltas before it began, as every walk does"
    );

    let plan = engine
        .begin_resync_judged(&after, &mut |plan| plan.v4.withdrawals <= 1)
        .expect("the judge accepted");
    assert_eq!(plan, refused, "the same mirror, the same plan");
    assert_eq!(
        engine.pending().len() as u64,
        plan.upserts + plan.withdrawals,
        "an acceptance queues exactly what the judge saw"
    );
    assert!(engine.phase().is_some(), "and starts the resync");
    assert_eq!(after.discarded.load(Ordering::SeqCst), 2);
    assert!(
        !fake
            .drain_events()
            .iter()
            .any(|e| matches!(e, Event::Route(_))),
        "neither walk sends a route to VPP: the drain does"
    );
}

/// A resync walk taken a slice at a time — what a deferral's release runs
/// on the supervision loop, handing it back between slices — finds exactly
/// the plan one call finds, and holds all of it until its finish. Between
/// slices nothing reached the pending map, the phase and the ledger are as
/// they were, and what the walk rebuilds reads the last finished walk's,
/// never a part-built one: here the link-local-refused count, one before
/// the walk and two after it, held at one through slices that visit both.
/// A judge at the finish refuses or commits the whole plan, as one call's
/// does, and every route is visited once, resumed by key.
#[test]
fn a_resync_walk_in_slices_finds_one_calls_plan_and_holds_it_until_the_finish() {
    use packetframe_vpp_offload::engine::{ResyncPlan, WalkSlice};
    use std::cell::RefCell;
    const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    const NH6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1));
    const LL: IpAddr = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
    let p4 = |last: u8| IpPrefix::V4 {
        addr: [203, 0, 113, last],
        prefix_len: 32,
    };
    let p6 = |i: u8| IpPrefix::V6 {
        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, i, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 64,
    };
    /// Routes in the order given, resumed by the position of the prefix
    /// the last call returned; every prefix each walk visits, recorded.
    struct Sliced {
        routes: Vec<(IpPrefix, IpAddr)>,
        visits: RefCell<Vec<IpPrefix>>,
    }
    impl RouteSource for Sliced {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("nothing is handed back in this test")
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            0
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            let _ = self.for_each_route_from(None, usize::MAX, visit);
        }
        fn for_each_route_from(
            &self,
            after: Option<IpPrefix>,
            max: usize,
            visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
        ) -> Option<IpPrefix> {
            let start = after.map_or(0, |a| {
                1 + self
                    .routes
                    .iter()
                    .position(|(p, _)| *p == a)
                    .expect("the cursor names a route")
            });
            let end = start.saturating_add(max).min(self.routes.len());
            for (prefix, via) in &self.routes[start..end] {
                self.visits.borrow_mut().push(*prefix);
                visit(*prefix, &[*via]);
            }
            (end < self.routes.len()).then(|| self.routes[end - 1].0)
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC);
            visit(OTHER, "eth4", [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
            visit(NH6, "eth4", [0x02, 0x00, 0x00, 0x00, 0x00, 0x06]);
        }
    }
    let source = |routes| Sliced {
        routes,
        visits: RefCell::new(Vec::new()),
    };
    let fake = Fake::start_behaving(
        "sliced-walk",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    // What VPP holds, acknowledged: four v4 and two v6 routes, and one v6
    // route refused for having only a link-local next hop.
    let before = source(vec![
        (p6(9), LL),
        (p4(1), nh()),
        (p4(2), nh()),
        (p4(3), nh()),
        (p4(4), nh()),
        (p6(1), NH6),
        (p6(2), NH6),
    ]);
    let _ = e.begin_resync(&before);
    e.program_neighbours(&before).expect("neighbours land");
    drain_to_empty(&mut e);
    // What a walk reads the engine by, between its slices.
    let held = |e: &ConvergenceEngine| {
        let c = e.counts();
        let v6 = c.v6.expect("v6 carried");
        (c.installed, v6.installed, v6.link_local_refused)
    };
    assert_eq!(held(&e), (4, 2, 1));
    // Out of the resync phase, so a commit's phase can be told apart.
    e.abort_convergence();
    let _ = fake.drain_events();

    // The source now: two routes refused for link-local next hops, one
    // replaced through another next hop, one of each family withdrawn and
    // one of each added, three unchanged.
    let after = source(vec![
        (p6(9), LL),
        (p6(10), LL),
        (p4(1), nh()),
        (p4(2), OTHER),
        (p4(4), nh()),
        (p4(5), nh()),
        (p6(1), NH6),
        (p6(3), NH6),
    ]);
    // Two prefixes a slice, the engine read between every two.
    let in_slices = |e: &mut ConvergenceEngine,
                     judge: &mut dyn FnMut(&ResyncPlan) -> bool|
     -> (Result<ResyncPlan, ResyncPlan>, usize) {
        let before = held(e);
        after.visits.borrow_mut().clear();
        let mut walk = e.start_resync_walk(&after);
        let mut slices = 1;
        let walked = loop {
            match e.walk_resync_slice(walk, &after, 2) {
                WalkSlice::More(more) => {
                    assert!(e.pending().is_empty(), "nothing queued between slices");
                    assert_eq!(e.phase(), None, "nor the resync started");
                    assert_eq!(held(e), before, "and the engine reads as before the walk");
                    walk = more;
                    slices += 1;
                }
                WalkSlice::Done(walked) => break walked,
            }
        };
        let visited: Vec<IpPrefix> = after.routes.iter().map(|(p, _)| *p).collect();
        assert_eq!(*after.visits.borrow(), visited, "each route once, in order");
        (e.finish_resync_walk(walked, Some(judge)), slices)
    };

    let (refused, slices) = in_slices(&mut e, &mut |_| false);
    let refused = refused.expect_err("the judge refused");
    assert!(
        slices >= 5,
        "four of the source's and the ledger's: {slices}"
    );
    assert_eq!(
        (
            refused.unchanged,
            refused.upserts,
            refused.withdrawals,
            refused.link_local_refused
        ),
        (3, 3, 2, 2),
        "{refused:?}"
    );
    assert!(e.pending().is_empty(), "a refusal queues nothing");
    assert_eq!(e.phase(), None);
    assert_eq!(
        held(&e),
        (4, 2, 2),
        "and leaves what the walk rebuilt in place, as one call's refusal does"
    );

    let one_call = e
        .begin_resync_judged(&after, &mut |_| false)
        .expect_err("the judge refused");
    assert_eq!(refused, one_call, "the plan one call finds");

    let (accepted, _) = in_slices(&mut e, &mut |_| true);
    let plan = accepted.expect("the judge accepted");
    assert_eq!(plan, one_call);
    assert_eq!(
        e.pending().len() as u64,
        plan.upserts + plan.withdrawals,
        "an acceptance queues the whole plan"
    );
    assert!(e.phase().is_some(), "and starts the resync");
    assert!(
        !fake
            .drain_events()
            .iter()
            .any(|ev| matches!(ev, Event::Route(_))),
        "no walk sends VPP a route: the drain does"
    );
}

/// The generated `Encode` and `Decode` must agree on a reply's
/// geometry, proven by round-tripping a ping through the fake.
///
/// `control_ping_reply` carries `client_index` mid-body (after retval —
/// schema fact, not header convention). The decoder consumed it
/// positionally; the encoder skipped it as "transport-owned", so every
/// fake-built ping reply was 4 bytes short of what the client demands.
/// Nothing in production encodes a reply — only the fakes do — which is
/// how EVERY fake-backed test ran its liveness path on a silently
/// failing ping (error, disconnect, reconnect next tick) without one
/// test noticing: they all converge inside the wedge budget. Found the
/// first time a test deliberately sat in a live state for minutes (the
/// adopted-resync deferral), which the wedge detector then "caught".
///
/// The codegen now emits a placeholder for mid-body transport-owned
/// fields, and this pins the symmetry where it was missing.
#[test]
fn a_fakes_ping_reply_is_decodable_not_just_writable() {
    const SIX: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "ping-geometry",
        Behaviour {
            existing_routes: SIX,
            ..Default::default()
        },
    );
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.ping().expect("a bare ping must decode");
    engine.attach_devices(AttachMode::Fresh).expect("attach");
    let adopted = engine.adopt_vpp_fib().expect("dump");
    assert_eq!(adopted, 3);
    engine
        .ping()
        .expect("the stream must still be clean after a populated dump");
}

/// Adoption programs only the neighbours VPP is missing or holds wrong.
///
/// Re-adding an existing static neighbour is not a no-op: VPP replaces
/// the entry and walks every dependent FIB entry — ~1M routes hang off
/// ONE adjacency on this topology — and traffic through it goes to
/// null-node for the duration. Measured on the shadow (2026-08-08):
/// 5.51 s of blackhole at the moment of an otherwise perfect adoption,
/// 21,055 blackholed packets across the three drill-(d) runs that
/// re-added it blind.
///
/// Three neighbours, three verdicts: an identical one is left
/// untouched; one whose MAC changed is re-programmed (that walk is the
/// price of correctness); one VPP lacks is programmed.
#[test]
fn adoption_programs_only_missing_or_stale_neighbours() {
    const MAC_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0xbb];
    const MAC_B_OLD: [u8; 6] = [0x02, 0, 0, 0, 0, 0xb0];
    const MAC_C: [u8; 6] = [0x02, 0, 0, 0, 0, 0xcc];
    const STATIC: u8 = 1;

    const MAC_D: [u8; 6] = [0x02, 0, 0, 0, 0, 0xdd];

    struct ThreeNeighbours;
    impl RouteSource for ThreeNeighbours {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC); // identical in VPP: keep
            visit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)), "eth4", MAC_B); // stale MAC: replace
            visit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12)), "eth4", MAC_C); // missing: add
            visit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13)), "eth4", MAC_D); // extra flags: replace
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    // nh() is 192.0.2.1 (see fake_vpp); VPP already holds it correct,
    // and holds .11 with a MAC the resolver has since replaced.
    const EXISTING_NEIGHBOURS: &[([u8; 4], u32, [u8; 6], u8)] = &[
        ([192, 0, 2, 1], ASSIGNED_INDEX, MAC, STATIC),
        ([192, 0, 2, 11], ASSIGNED_INDEX, MAC_B_OLD, STATIC),
        // Right MAC, extra flag: not the entry we would create, so it
        // must be re-programmed to exactly STATIC, not preserved.
        ([192, 0, 2, 13], ASSIGNED_INDEX, MAC_D, STATIC | 4),
    ];
    let fake = Fake::start_behaving(
        "adopt-neigh",
        Behaviour {
            existing_neighbours: EXISTING_NEIGHBOURS,
            ..Default::default()
        },
    );
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.attach_devices(AttachMode::Fresh).expect("attach");
    // The nexthop->device map is refreshed by the resync walk;
    // program_neighbours resolves against it.
    engine.begin_resync(&ThreeNeighbours);

    let programmed = engine
        .program_neighbours(&ThreeNeighbours)
        .expect("programming");
    assert_eq!(
        programmed, 3,
        "the stale-MAC, missing, and extra-flag neighbours; only the exact match is kept"
    );

    let sent_macs: Vec<[u8; 6]> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Neighbour { mac, .. } => Some(mac),
            _ => None,
        })
        .collect();
    assert!(
        !sent_macs.contains(&MAC),
        "the neighbour VPP already holds correct must not be re-added — \
         re-adding walks every dependent route: {sent_macs:?}"
    );
    assert!(
        sent_macs.contains(&MAC_B) && sent_macs.contains(&MAC_C) && sent_macs.contains(&MAC_D),
        "the stale, missing, and extra-flag neighbours must all be programmed: {sent_macs:?}"
    );
}

/// The nexthop the delta path is about to program, and the MAC it
/// carries. Shared by the two refused-neighbour tests below.
const DELTA_NH: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22));
const DELTA_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0xfe];

/// A source whose delta batches the test queues by hand, and which
/// **models the feed on a requeue**: an undelivered batch goes back on the
/// queue, so the next drain re-serves it intact.
#[derive(Default)]
struct QueuedSource {
    queue: std::sync::Mutex<Vec<packetframe_vpp_offload::engine::SourceChanges>>,
}

impl QueuedSource {
    fn with(changes: packetframe_vpp_offload::engine::SourceChanges) -> Self {
        Self {
            queue: std::sync::Mutex::new(vec![changes]),
        }
    }

    fn queued(&self) -> usize {
        self.queue.lock().unwrap().len()
    }
}

impl RouteSource for QueuedSource {
    fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
        self.queue.lock().unwrap().insert(0, changes);
    }
    fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
        self.queue.lock().unwrap().pop().unwrap_or_default()
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for i in 0..4u8 {
            visit(v4(0, i), &[nh()]);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(nh(), "eth4", MAC);
    }
    fn route_count(&self) -> u64 {
        4
    }
    fn change_seq(&self) -> u64 {
        4
    }
}

/// VPP applies a write before replying. If that reply is lost, the last
/// acknowledged paths no longer prove what it holds. Returning to those
/// paths must send a write, through both the delta and resync doors.
fn assert_lost_route_write_is_retried(withdraw: bool, resync: bool) {
    use packetframe_vpp_offload::engine::SourceChanges;

    let fake = Fake::start_behaving(
        "route-ack",
        Behaviour {
            hangup_after: Some(1),
            track_routes: true,
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).unwrap();
    e.begin_resync(&mirror(1));
    drain_to_empty(&mut e);
    let prefix = v4(0, 0);
    let key = match prefix {
        IpPrefix::V4 { addr, prefix_len } => (addr, prefix_len),
        _ => unreachable!(),
    };
    let original = fake.routes.lock().unwrap()[&key].clone();
    let changed = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let update = QueuedSource::with(SourceChanges {
        neighbours: vec![(changed, Some(("eth4".into(), MAC)))],
        routes: vec![(prefix, (!withdraw).then_some(vec![changed]))],
    });
    e.apply_changes(&update, 64).unwrap();
    e.drain_batch()
        .expect_err("VPP applied the write, then lost its reply");
    assert_ne!(fake.routes.lock().unwrap().get(&key), Some(&original));
    assert!(e.pending().owes(prefix));
    assert!(e.api_ready());

    if resync {
        e.begin_resync(&mirror(1));
    } else {
        let reverted = QueuedSource::with(SourceChanges {
            neighbours: vec![],
            routes: vec![(prefix, Some(vec![nh()]))],
        });
        e.apply_changes(&reverted, 64).unwrap();
    }
    drain_to_empty(&mut e);
    assert_eq!(
        fake.routes.lock().unwrap()[&key],
        original,
        "the current route must replace the unacknowledged write"
    );
    assert_eq!(e.counts().installed, 1);
}

#[test]
fn a_lost_replacement_reply_cannot_make_a_reverted_delta_look_unchanged() {
    assert_lost_route_write_is_retried(false, false);
}

#[test]
fn a_lost_withdrawal_reply_cannot_make_a_readvertised_route_look_unchanged() {
    assert_lost_route_write_is_retried(true, false);
}

#[test]
fn a_lost_replacement_reply_cannot_make_a_resync_look_unchanged() {
    assert_lost_route_write_is_retried(false, true);
}

/// A converged engine against a VPP that will refuse the next `n`
/// neighbour adds. Its own resync neighbour is already in VPP, so the
/// refusal lands on the DELTA's nexthop instead of being spent on setup.
fn refusing_engine(tag: &str, fake: &Fake) -> ConvergenceEngine {
    let mut e = engine_for(fake);
    assert!(e.api_ready(), "handshake for {tag}");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = QueuedSource::default();
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("programming");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 4, "the base table converges");
    let _ = fake.drain_events();
    e
}

/// VPP already holds the resync's own neighbour, correct and static.
const RESYNC_NEIGHBOUR: &[([u8; 4], u32, [u8; 6], u8)] =
    &[([192, 0, 2, 1], ASSIGNED_INDEX, MAC, 1)];

/// A refused neighbour hands the WHOLE delta batch back, routes included,
/// and the retry lands them.
///
/// `drain_changes` is destructive: the feed removes what it returns. So
/// returning early on the neighbour send left the batch's route half
/// applied nowhere — out of the feed's pending map, never into the
/// engine's, retried by nothing. An already-steered VPP went on
/// forwarding a withdrawn prefix and resolving a changed nexthop to its
/// old adjacency, with `installed`/`installing`/`withheld`/
/// `unresolvable` all unaffected, so health read fine and verify could
/// not see it: verify samples prefixes the LEDGER believes installed, and
/// the ledger never learned these existed. Only a full resync recovered.
///
/// Handing the routes BACK rather than queueing them is the load-bearing
/// half. Queued here they would install through the adjacency VPP just
/// refused, which is #115's worst finding — see the sibling test.
#[test]
fn a_refused_neighbour_hands_the_whole_delta_batch_back() {
    use packetframe_vpp_offload::engine::SourceChanges;

    // Withdrawn while steered: the delta that used to vanish.
    let withdrawn = v4(0, 3);
    // Learned through the nexthop VPP is refusing.
    let learned = v4(0, 200);

    let fake = Fake::start_behaving(
        "delta-refused",
        Behaviour {
            reject_neighbour_adds: 1,
            existing_neighbours: RESYNC_NEIGHBOUR,
            ..Default::default()
        },
    );
    let mut e = refusing_engine("delta-refused", &fake);

    let src = QueuedSource::with(SourceChanges {
        neighbours: vec![(DELTA_NH, Some(("eth4".into(), DELTA_MAC)))],
        routes: vec![(withdrawn, None), (learned, Some(vec![DELTA_NH]))],
    });

    let err = e
        .apply_changes(&src, 64)
        .expect_err("VPP refused the neighbour add");
    assert!(
        format!("{err:?}").contains("NeighbourRefused"),
        "the refusal must surface as itself: {err:?}"
    );
    assert!(
        e.pending().is_empty(),
        "the routes must NOT be queued behind a refused adjacency"
    );
    assert_eq!(
        src.queued(),
        1,
        "the batch must be back at the source, not dropped on the floor"
    );

    // The fake's refusal was count-based and is spent. The retry lands
    // the adjacency and, with it, the deltas that used to be lost.
    e.apply_changes(&src, 64)
        .expect("the retried batch applies");
    drain_to_empty(&mut e);
    assert_eq!(src.queued(), 0, "nothing owed once it lands");

    let events = fake.drain_events();
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, Event::Neighbour { mac, .. } if *mac == DELTA_MAC)),
        "the adjacency is programmed on the retry: {events:?}"
    );
    let routes: Vec<&WireRoute> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        routes.iter().any(|r| !r.is_add && r.addr == [10, 0, 3, 0]),
        "the withdrawal the batch carried must finally reach VPP: {routes:?}"
    );
    assert!(
        routes.iter().any(|r| r.is_add && r.addr == [10, 0, 200, 0]),
        "and so must the route learned through the new nexthop: {routes:?}"
    );
    assert_eq!(
        e.counts().unresolvable,
        0,
        "and the table is complete again"
    );
}

/// A nexthop VPP refused must not become resolvable.
///
/// This is why the fix cannot simply queue the batch's routes and return
/// the error. `set_device` alone makes `resolve` answer `Some`, so every
/// route through the nexthop classifies installable and installs — while
/// VPP, which runs without linux-cp and cannot resolve a nexthop
/// adjacency itself, has nothing to send them to. Readback verification checks that a route
/// exists on an interface we own, deliberately not that its adjacency
/// resolves, so it passes. That is #115's worst finding: "a route through
/// an unprogrammed adjacency installs cleanly, verifies cleanly, and drops
/// every packet".
///
/// Recording the mapping before the send left that door open even on
/// failure — the entry survived the error, so the next drain resolved
/// through an adjacency VPP had refused. `unresolvable` is the honest
/// answer, and it is loud: it blocks the first steer and fails verify.
#[test]
fn a_refused_adjacency_never_becomes_resolvable() {
    use packetframe_vpp_offload::engine::SourceChanges;

    let fake = Fake::start_behaving(
        "delta-unresolvable",
        Behaviour {
            reject_neighbour_adds: 1,
            existing_neighbours: RESYNC_NEIGHBOUR,
            ..Default::default()
        },
    );
    let mut e = refusing_engine("delta-unresolvable", &fake);

    let refused = QueuedSource::with(SourceChanges {
        neighbours: vec![(DELTA_NH, Some(("eth4".into(), DELTA_MAC)))],
        routes: Vec::new(),
    });
    e.apply_changes(&refused, 64).expect_err("refused");
    let _ = fake.drain_events();

    // A later batch — routes only, so nothing re-attempts the adjacency.
    let after = QueuedSource::with(SourceChanges {
        neighbours: Vec::new(),
        routes: vec![(v4(0, 201), Some(vec![DELTA_NH]))],
    });
    e.apply_changes(&after, 64).expect("routes alone apply");
    drain_to_empty(&mut e);

    assert_eq!(
        e.counts().unresolvable,
        1,
        "a route through an unacknowledged adjacency must read unresolvable"
    );
    assert!(
        !fake
            .drain_events()
            .iter()
            .any(|ev| matches!(ev, Event::Route(WireRoute { is_add: true, .. }))),
        "and nothing may reach VPP's FIB for it"
    );
    assert!(
        e.counts().blocks_first_steer(),
        "which is loud: the hole blocks a first steer rather than hiding"
    );
}

/// A converged engine against a VPP that applies the next neighbour op and
/// then goes silent, leaving its outcome unknowable to the client.
fn silent_after_neighbour(tag: &str, fake: &Fake) -> ConvergenceEngine {
    let mut e = engine_for(fake);
    assert!(e.api_ready(), "handshake for {tag}");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let base = QueuedSource::default();
    e.begin_resync(&base);
    // VPP already holds the neighbour, so nothing is sent here and the
    // swallow stays armed for the delta under test.
    assert_eq!(e.program_neighbours(&base).expect("programming"), 0);
    drain_to_empty(&mut e);
    let _ = fake.drain_events();
    e
}

fn silent_fake(tag: &str) -> Fake {
    Fake::start_behaving(
        tag,
        Behaviour {
            swallow_neighbour_reply: true,
            existing_neighbours: RESYNC_NEIGHBOUR,
            ..Default::default()
        },
    )
}

/// An unacknowledged neighbour ADD is not blindly re-sent.
///
/// A transport error after the write is genuinely ambiguous: VPP may have
/// applied the change. `neighbours_installed` records only
/// acknowledgements, so it comes out of this describing a table VPP may not
/// have — and re-adding an existing static neighbour is not a no-op. VPP
/// replaces the entry and walks every dependent FIB entry: ~1M routes hang
/// off one adjacency here, for a measured 5.51 s of null-node (shadow,
/// 2026-08-08). Requeueing the batch made that retry certain rather than
/// incidental, so the ledger has to be reconciled against VPP first.
///
/// The fake applies the op and then goes silent, which is the only faithful
/// model of the ambiguity: a refused retval is VPP telling us, and a hangup
/// *before* the op is unambiguous the other way.
///
/// See [`an_unacknowledged_neighbour_removal_does_not_strand_the_ledger`]
/// for the opposite direction, which fails worse.
#[test]
fn an_unacknowledged_neighbour_add_is_not_blindly_re_added() {
    use packetframe_vpp_offload::engine::SourceChanges;

    let fake = silent_fake("neigh-unacked-add");
    let mut e = silent_after_neighbour("neigh-unacked-add", &fake);

    // A MAC change on the adjacency every route resolves through — the
    // expensive one to re-add. VPP applies it and never answers.
    const MAC_CHANGED: [u8; 6] = [0x02, 0, 0, 0, 0, 0x77];
    let src = QueuedSource::with(SourceChanges {
        neighbours: vec![(nh(), Some(("eth4".into(), MAC_CHANGED)))],
        routes: Vec::new(),
    });
    e.apply_changes(&src, 64)
        .expect_err("the reply never comes");
    assert_eq!(src.queued(), 1, "the batch is owed, as ever");
    let sent = fake.drain_events();
    assert!(
        sent.iter()
            .any(|ev| matches!(ev, Event::Neighbour { mac, .. } if *mac == MAC_CHANGED)),
        "the add did reach VPP: {sent:?}"
    );

    // Reconnect and retry. The reconciling dump must find VPP already
    // holding the new MAC and absorb the re-add.
    assert!(e.api_ready(), "reconnects");
    e.apply_changes(&src, 64).expect("the retry applies");
    let after = fake.drain_events();
    assert!(
        after
            .iter()
            .any(|ev| matches!(ev, Event::Msg(m) if m == "ip_neighbor_dump")),
        "the only way to know what VPP holds is to have asked: {after:?}"
    );
    assert!(
        !after
            .iter()
            .any(|ev| matches!(ev, Event::Neighbour { mac, .. } if *mac == MAC_CHANGED)),
        "an adjacency VPP already holds must not be re-added — that walk is \
         ~1M dependent routes and 5.5 s of blackhole: {after:?}"
    );
    assert_eq!(
        after
            .iter()
            .filter(|ev| matches!(ev, Event::Msg(m) if m == "ip_neighbor_dump"))
            .count(),
        1,
        "and `V4Only` asks exactly once — the per-family loop must not cost \
         a spare round trip on the policy this NIC actually runs: {after:?}"
    );
}

/// The reconciling dump covers **every family the policy carries**.
///
/// A v4-only dump answers "not present" for a v6 neighbour, and both
/// consumers of that answer read absence as permission to send: the resync
/// walk re-adds a v6 adjacency VPP already holds, and `settle_unacked`
/// drops a v6 claim it could not verify. Either pays the dependent-FIB
/// walk this ledger exists to avoid, so under `FamilyPolicy::Both` the
/// question has to be asked twice (review finding).
///
/// The count is the assertion because that is the whole of the fix. What
/// happens to a v6 entry once found is `settle_unacked`, which the two
/// directional tests above already pin — the fake holds only v4
/// neighbours, so a v6 dump here answers empty exactly as a real v4-only
/// table would.
#[test]
fn the_reconciling_dump_covers_every_carried_family() {
    use packetframe_vpp_offload::engine::SourceChanges;

    let fake = silent_fake("neigh-unacked-v6");
    // Same wiring as `engine_for`, with the one difference under test.
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let base = QueuedSource::default();
    e.begin_resync(&base);
    e.program_neighbours(&base).expect("programming");
    drain_to_empty(&mut e);
    let _ = fake.drain_events();

    // Leave a neighbour in doubt, then let the retry reconcile.
    const MAC_CHANGED: [u8; 6] = [0x02, 0, 0, 0, 0, 0x78];
    let src = QueuedSource::with(SourceChanges {
        neighbours: vec![(nh(), Some(("eth4".into(), MAC_CHANGED)))],
        routes: Vec::new(),
    });
    e.apply_changes(&src, 64)
        .expect_err("the reply never comes");
    let _ = fake.drain_events();
    assert!(e.api_ready(), "reconnects");
    e.apply_changes(&src, 64).expect("the retry applies");

    let dumps = fake
        .drain_events()
        .into_iter()
        .filter(|ev| matches!(ev, Event::Msg(m) if m == "ip_neighbor_dump"))
        .count();
    assert_eq!(
        dumps, 2,
        "both families must be asked about; a v4-only dump reads every v6 \
         adjacency as absent and re-adds it"
    );
}

/// An unacknowledged neighbour REMOVAL must not leave the ledger claiming
/// an adjacency VPP no longer has.
///
/// The dangerous direction, and the one a "don't retransmit adds" fix would
/// miss entirely. `send_neighbour` clears `neighbours_installed` only on an
/// acknowledgement, so a removal VPP applied but never confirmed leaves the
/// ledger asserting the adjacency is installed. The delta path's skip —
/// `neighbours_installed.get(..) != Some(&mac)` — then swallows the next
/// add of that exact MAC, permanently, and every route through it
/// black-holes with the counts clean. Worse than a redundant walk, and in
/// the same silent-hole family as the delta loss this PR fixes.
#[test]
fn an_unacknowledged_neighbour_removal_does_not_strand_the_ledger() {
    use packetframe_vpp_offload::engine::SourceChanges;

    let fake = silent_fake("neigh-unacked-remove");
    let mut e = silent_after_neighbour("neigh-unacked-remove", &fake);

    // VPP applies the removal and goes silent.
    let lost = QueuedSource::with(SourceChanges {
        neighbours: vec![(nh(), None)],
        routes: Vec::new(),
    });
    e.apply_changes(&lost, 64)
        .expect_err("the removal's reply never comes");
    let _ = fake.drain_events();

    // The nexthop comes back, with the very MAC the ledger still remembers.
    assert!(e.api_ready(), "reconnects");
    let back = QueuedSource::with(SourceChanges {
        neighbours: vec![(nh(), Some(("eth4".into(), MAC)))],
        routes: Vec::new(),
    });
    e.apply_changes(&back, 64).expect("the re-add applies");
    let readded = fake.drain_events();
    assert!(
        readded.iter().any(|ev| matches!(
            ev,
            Event::Neighbour { mac, is_add: true, .. } if *mac == MAC
        )),
        "VPP applied the removal, so the adjacency must be programmed again — \
         a ledger that still claims it makes this a silent blackhole: {readded:?}"
    );
}

/// The delta path consults the same acknowledged-neighbour ledger as
/// the resync path — pinned against the second door of the 5.5 s
/// adoption blackhole (shadow, 2026-08-08).
///
/// #146 taught `program_neighbours` to skip neighbours VPP already
/// holds, and the measured gap did not move: the deltas accumulated
/// during the resync deferral re-added the very neighbour the resync
/// walk had just left untouched, through `apply_changes` — a second
/// path to the same message. Both paths now consult one ledger,
/// written only on VPP's acknowledgement or from VPP's own dump.
#[test]
fn the_delta_path_does_not_re_add_an_acknowledged_neighbour() {
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::sync::Mutex;

    const STATIC: u8 = 1;
    const MAC_NEW: [u8; 6] = [0x02, 0, 0, 0, 0, 0xee];

    /// A source whose deltas the test scripts per drain.
    struct ScriptedSource {
        changes: Mutex<Vec<SourceChanges>>,
    }
    impl RouteSource for ScriptedSource {
        fn requeue(&self, changes: SourceChanges) {
            // Back on the stack, so the next drain re-serves it — which
            // is what `RouteFeed` does, refilling its pending maps.
            self.changes.lock().unwrap().push(changes);
        }
        fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC);
        }
        fn drain_changes(&self, _max: usize) -> SourceChanges {
            self.changes.lock().unwrap().pop().unwrap_or_default()
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    // VPP already holds the neighbour, correct and static.
    const EXISTING_NEIGHBOURS: &[([u8; 4], u32, [u8; 6], u8)] =
        &[([192, 0, 2, 1], ASSIGNED_INDEX, MAC, STATIC)];
    let fake = Fake::start_behaving(
        "delta-neigh",
        Behaviour {
            existing_neighbours: EXISTING_NEIGHBOURS,
            ..Default::default()
        },
    );
    let src = ScriptedSource {
        // Popped in reverse: first drain re-announces the identical
        // neighbour (the daemon-start re-learn), second changes its MAC.
        changes: Mutex::new(vec![
            SourceChanges {
                routes: Vec::new(),
                neighbours: vec![(nh(), Some(("eth4".into(), MAC_NEW)))],
            },
            SourceChanges {
                routes: Vec::new(),
                neighbours: vec![(nh(), Some(("eth4".into(), MAC)))],
            },
        ]),
    };
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.attach_devices(AttachMode::Fresh).expect("attach");
    engine.begin_resync(&src);
    // Seeds the ledger from VPP's dump; sends nothing (kept=1).
    assert_eq!(engine.program_neighbours(&src).expect("programming"), 0);
    let _ = fake.drain_events();

    // Delta 1: identical re-announcement — the ledger must absorb it.
    engine.apply_changes(&src, 64).expect("identical delta");
    let sent: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter(|e| matches!(e, Event::Neighbour { .. }))
        .collect();
    assert!(
        sent.is_empty(),
        "an identical re-announcement must not reach VPP — re-adding walks \
         every dependent route: {sent:?}"
    );

    // Delta 2: the MAC genuinely changed — that walk is the price of
    // correctness, and the send must happen.
    engine.apply_changes(&src, 64).expect("changed delta");
    let sent: Vec<[u8; 6]> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Neighbour { mac, .. } => Some(mac),
            _ => None,
        })
        .collect();
    assert_eq!(
        sent,
        vec![MAC_NEW],
        "a genuine MAC change must be programmed"
    );
}

/// The neighbour's adj-fib is never adopted — so never withdrawn.
///
/// VPP auto-creates a host route for each neighbour (192.0.2.1/32 via
/// the member port here), and it wears the self-installed signature
/// exactly: NORMAL path, owned interface, non-zero nexthop. Adopting it
/// handed it to the diff, the source never advertises it, and every
/// adoption withdrew the neighbour's own host route — cover churn on
/// the one adjacency the whole table resolves through, a ~1M-entry
/// dependent walk, and a constant ~5.5 s blackhole that survived both
/// neighbour-send fixes because no neighbour message was involved at
/// all (shadow, 2026-08-08). The tell is exact: a host route whose
/// prefix IS its own nexthop, which this module never installs.
#[test]
fn the_neighbours_adj_fib_is_never_adopted_or_withdrawn() {
    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        // A route we really installed, still advertised.
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        // The neighbour's adj-fib: host route, prefix == its own nexthop.
        ([192, 0, 2, 1], 32, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "adopt-adjfib",
        Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    let mut engine = engine_for(&fake);
    assert!(engine.api_ready(), "handshake");
    engine.attach_devices(AttachMode::Fresh).expect("attach");

    let mirror = Mirror {
        routes: vec![v4(0, 1)],
    };
    let adopted = engine.adopt_vpp_fib().expect("readback");
    assert_eq!(
        adopted, 1,
        "the real route is adopted; the neighbour's adj-fib is VPP's, not ours"
    );

    let plan = engine.begin_resync(&mirror);
    assert_eq!(
        plan.withdrawals, 0,
        "nothing to withdraw — and above all not the host route covering the \
         adjacency every route in the table resolves through: {plan:?}"
    );

    while !engine.drain_batch().expect("drain").0 {}
    let deletes: Vec<[u8; 4]> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            Event::Route(WireRoute {
                is_add: false,
                addr,
                ..
            }) => Some(addr),
            _ => None,
        })
        .collect();
    assert!(
        deletes.is_empty(),
        "no withdrawal may reach VPP, least of all the adj-fib: {deletes:?}"
    );
}

// ------------------------------------------------------------------
// B1: local delivery. A `local-route` produces three engine behaviours
// — an attached route onto the subif at attach, shadowing of the
// mirror's view inside the prefix (resync AND deltas), and bridge
// neighbours mirrored onto the subif index. Forwarding is w26's job on
// hardware; what these prove is that the right messages, and ONLY the
// right messages, reach the wire.

use fake_vpp::{BVI_BASE, SUBIF_BASE};
use packetframe_vpp_offload::topology::{BridgeL3, DevKind, FdbSnapshot, PortVlans, Topology};
use packetframe_vpp_offload::vpp_api::generated::{
    FIB_API_PATH_NH_PROTO_IP4, FIB_API_PATH_NH_PROTO_IP6,
};
use packetframe_vpp_offload::{LocalRoute, LocalRoutePrefix};

/// A kernel view for the bridge tests: fixed device shapes, bridge
/// membership and L3 MACs, and an FDB and bridge-port VLAN table the test
/// can change under the engine.
struct Kernel {
    kinds: Vec<(&'static str, DevKind)>,
    /// `Err` = the FDB read fails, as a wedged netlink would.
    fdb: std::sync::Arc<std::sync::Mutex<Result<FdbSnapshot, String>>>,
    vlans: std::sync::Arc<std::sync::Mutex<PortVlans>>,
    /// `(port, bridge)` enslavement.
    masters: Vec<(&'static str, &'static str)>,
    /// `(bridge, vid, mac)`: the router has an L3 device on that VLAN.
    l3: Vec<(&'static str, u16, [u8; 6])>,
}

impl Topology for Kernel {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        Ok(Some(
            self.kinds
                .iter()
                .find(|(d, _)| *d == dev)
                .map_or(DevKind::Plain, |(_, k)| k.clone()),
        ))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        self.fdb.lock().unwrap().clone()
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Ok(self.vlans.lock().unwrap().clone())
    }
    fn master_of(&self, port: &str) -> Option<String> {
        self.masters
            .iter()
            .find(|(p, _)| *p == port)
            .map(|(_, b)| b.to_string())
    }
    fn bridge_l3(&self, bridge: &str, vid: u16) -> Option<BridgeL3> {
        self.l3
            .iter()
            .find(|(b, v, _)| *b == bridge && *v == vid)
            .map(|(_, _, mac)| BridgeL3 {
                mac: *mac,
                mtu: None,
            })
    }
}

/// The kernel bridge's MAC: what a BVI must send from.
const BRIDGE_MAC: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x01];

fn bridge_vlan(vid: u16) -> DevKind {
    DevKind::BridgeVlan {
        bridge: "switch0".into(),
        vid,
    }
}

fn fdb_with(entries: &[(u16, [u8; 6], &str)]) -> FdbSnapshot {
    FdbSnapshot::from_learned(
        entries
            .iter()
            .map(|(vid, mac, port)| ("switch0".to_string(), *vid, *mac, port.to_string())),
    )
}

fn local_route() -> LocalRoute {
    LocalRoute {
        prefix: LocalRoutePrefix::V4(packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(203, 0, 113, 0),
            prefix_len: 24,
        }),
        port: "eth4".into(),
        vlan: 1337,
        kernel_dev: "br1337".into(),
    }
}

/// A prefix inside the local-route's footprint.
fn svc(last: u8, len: u8) -> IpPrefix {
    IpPrefix::V4 {
        addr: [203, 0, 113, last],
        prefix_len: len,
    }
}

fn engine_with_local_route(fake: &Fake) -> ConvergenceEngine {
    ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![1337],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_local_routes(vec![local_route()])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br1337", bridge_vlan(1337))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1337, MAC, "eth4")])))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 1337, BRIDGE_MAC)],
    }))
}

/// The attached route goes out at attach, onto the SUBIF's index — a
/// path on the parent would transmit untagged and die on the trunk —
/// and the mirror's view inside the prefix never reaches the wire.
#[test]
fn a_local_route_installs_attached_and_shadows_the_mirror() {
    let fake = Fake::start("local-route");
    let mut e = engine_with_local_route(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");

    let events = fake.drain_events();
    // The bridged VLAN's domain: BVI from the kernel bridge's MAC, the
    // trunk subif a split-horizon member with its tag popped.
    let msgs: Vec<String> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Msg(m) => Some(m.clone()),
            _ => None,
        })
        .collect();
    for want in [
        "bd add=true id=1337 learn=false uu_flood=true".to_string(),
        format!("bvi loop1337 mac=02:00:00:00:b0:01 if={BVI_BASE}"),
        format!("l2 bridge if={BVI_BASE} bd=1337 type=1 shg=0"),
        format!("l2 bridge if={SUBIF_BASE} bd=1337 type=0 shg=1"),
        format!("vtr if={SUBIF_BASE} op=3"),
    ] {
        assert!(msgs.contains(&want), "missing `{want}`: {msgs:?}");
    }
    let at_attach: Vec<WireRoute> = events
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(
        at_attach.len(),
        1,
        "exactly the attached route: {at_attach:?}"
    );
    let r = &at_attach[0];
    assert!(r.is_add);
    assert_eq!((r.addr, r.len), ([203, 0, 113, 0], 24));
    assert_eq!(
        r.path_indices,
        vec![BVI_BASE],
        "the attached route lands on the BVI — hosts behind either trunk, the bridge's MAC"
    );

    // The mirror carries the poisoned host route (bird's `unreachable`
    // /32, the reference primary's shape) plus three transit routes.
    let m = Mirror {
        routes: vec![svc(7, 32), v4(0, 0), v4(0, 1), v4(0, 2)],
    };
    let plan = e.begin_resync(&m);
    assert_eq!(plan.upserts, 3);
    assert_eq!(plan.shadowed, 1);
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 3);
    assert_eq!(e.shadowed_routes(), 1);
    let after: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        after.iter().all(|r| r.addr != [203, 0, 113, 7]),
        "the shadowed host route must never reach the wire: {after:?}"
    );
}

/// `loopback-address6` reaches every interface VPP could receive
/// diverted IPv6 on — member VF, dot1q subifs (bridged and plain) and the
/// BVI — through ONE /128 on the loopback, because each of them is
/// unnumbered to it (VPP's source selection follows the borrow; see
/// `attach::ensure_loopback_address6`). Asserted as the invariant:
/// every interface carrying ip6 is unnumbered to the loopback holding the
/// address, so a new kind of owned interface that skipped the borrow
/// fails here rather than dropping its errors on hardware.
#[test]
fn loopback_address6_sources_every_owned_interface_through_the_borrow() {
    use fake_vpp::LOOPBACK_INDEX;
    let lo6: Ipv6Addr = "2001:db8:ffff::1".parse().unwrap();
    let fake = Fake::start("lo6-owned");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![1337, 100],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_local_routes(vec![local_route()])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br1337", bridge_vlan(1337))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1337, MAC, "eth4")])))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 1337, BRIDGE_MAC)],
    }))
    .with_loopback6(Some(lo6));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let events = fake.drain_events();

    assert_eq!(
        fake.addresses6.lock().unwrap().get(&LOOPBACK_INDEX),
        Some(&vec![(lo6.octets(), 128)]),
        "one /128, on the loopback — no per-interface address"
    );
    assert!(
        fake.addresses6
            .lock()
            .unwrap()
            .keys()
            .all(|k| *k == LOOPBACK_INDEX),
        "no owned interface holds a v6 address of its own"
    );
    let borrowers: std::collections::BTreeSet<u32> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Msg(m) => m
                .strip_prefix("unnumbered if=")
                .and_then(|rest| rest.strip_suffix(&format!(" to={LOOPBACK_INDEX} add=true")))
                .and_then(|idx| idx.parse().ok()),
            _ => None,
        })
        .collect();
    let owned: std::collections::BTreeSet<u32> = e.ip6_interfaces().into_iter().collect();
    // The premise: the fixture really has all three kinds.
    for idx in [ASSIGNED_INDEX, SUBIF_BASE, SUBIF_BASE + 1, BVI_BASE] {
        assert!(owned.contains(&idx), "fixture lacks {idx}: {owned:?}");
    }
    assert!(
        owned.is_subset(&borrowers),
        "owned interfaces not unnumbered to the loopback: {:?} (events {events:?})",
        owned.difference(&borrowers).collect::<Vec<_>>()
    );
    assert_eq!(e.icmp6_source(), Some(lo6));
}

/// Kernel neighbours on the backing bridge become static neighbours on
/// the subif of the port the FDB places them behind — that is what
/// turns the device name the feed reports into a subif's own index.
#[test]
fn a_bridge_neighbour_mirrors_onto_the_subif() {
    struct BridgeNeigh;
    impl RouteSource for BridgeNeigh {
        fn for_each_route(&self, _visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), "br1337", MAC);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    let fake = Fake::start("bridge-neigh");
    let mut e = engine_with_local_route(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&BridgeNeigh);
    e.program_neighbours(&BridgeNeigh).expect("neighbours");

    let events = fake.drain_events();
    let neighbours: Vec<(u32, [u8; 6], bool)> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Neighbour {
                sw_if_index,
                mac,
                is_add,
                ..
            } => Some((*sw_if_index, *mac, *is_add)),
            _ => None,
        })
        .collect();
    assert!(
        neighbours
            .iter()
            .any(|&(idx, mac, add)| idx == BVI_BASE && mac == MAC && add),
        "the bridge host's neighbour is programmed on the BVI: {neighbours:?}"
    );
    assert!(
        neighbours.iter().all(|&(idx, _, _)| idx != SUBIF_BASE),
        "never on the subif, which would send from the port's MAC: {neighbours:?}"
    );
    // Placement is the L2FIB entry: the host's MAC behind eth4's subif.
    assert!(
        events.iter().any(|ev| matches!(ev, Event::Msg(m)
            if *m == format!("l2fib add bd=1337 mac=01 if={SUBIF_BASE} static=true"))),
        "{events:?}"
    );
}

/// The delta door shadows exactly like the resync door — w-series
/// history says every filter with two entrances eventually takes a
/// finding through the second one.
#[test]
fn the_delta_path_shadows_local_prefix_routes_too() {
    use std::cell::RefCell;
    struct Deltas(RefCell<Vec<packetframe_vpp_offload::engine::RouteChange>>);
    impl RouteSource for Deltas {
        fn for_each_route(&self, _visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, _visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
        fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
            packetframe_vpp_offload::engine::SourceChanges {
                routes: self.0.borrow_mut().drain(..).collect(),
                neighbours: Vec::new(),
            }
        }
        fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
            self.0.borrow_mut().extend(changes.routes);
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    let fake = Fake::start("delta-shadow");
    let mut e = engine_with_local_route(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();

    let src = Deltas(RefCell::new(vec![
        (svc(9, 32), Some(vec![nh()])),
        (v4(1, 0), Some(vec![nh()])),
    ]));
    let n = e.apply_changes(&src, 100).expect("apply");
    assert_eq!(n, 2);
    assert_eq!(e.shadowed_routes(), 1, "the in-prefix delta is suppressed");
    assert_eq!(
        e.pending().len(),
        1,
        "only the transit route may reach the pending map"
    );

    // A withdrawal of the shadowed prefix leaves the count, not a
    // stale entry.
    src.0.borrow_mut().push((svc(9, 32), None));
    e.apply_changes(&src, 100).expect("apply withdraw");
    assert_eq!(e.shadowed_routes(), 0);
}

/// A stale install INSIDE the local prefix — a pre-local-route run's
/// leftover, arriving via adoption — is withdrawn by the resync diff:
/// shadowed prefixes are deliberately absent from `seen`, so the
/// ledger-driven withdrawal loop is what cleans VPP.
#[test]
fn a_stale_install_inside_the_local_prefix_is_withdrawn() {
    let fake = Fake::start_behaving(
        "stale-shadowed",
        Behaviour {
            existing_routes: &[([203, 0, 113, 7], 32, ASSIGNED_INDEX, true)],
            ..Default::default()
        },
    );
    let mut e = engine_with_local_route(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let adopted = e.adopt_vpp_fib().expect("adopt");
    assert_eq!(adopted, 1, "the stale route looks self-installed");

    // The mirror still carries it (bird does not stop advertising just
    // because we started shadowing) — and it must STILL be withdrawn.
    let m = Mirror {
        routes: vec![svc(7, 32)],
    };
    let plan = e.begin_resync(&m);
    assert_eq!(plan.shadowed, 1);
    assert_eq!(plan.withdrawals, 1);
    drain_to_empty(&mut e);
    let deletes: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) if !r.is_add => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        deletes.iter().any(|r| r.addr == [203, 0, 113, 7]),
        "the stale in-prefix install must be withdrawn from VPP: {deletes:?}"
    );
}

// --- local-route6: the IPv6 attached route ------------------------------

/// The customer /64 a `local-route6` delivers, as declared.
fn local_route6() -> LocalRoute {
    LocalRoute {
        prefix: LocalRoutePrefix::V6(packetframe_common::config::Ipv6Prefix {
            addr: "2001:db8:1::".parse().unwrap(),
            prefix_len: 64,
        }),
        port: "eth4".into(),
        vlan: 1337,
        kernel_dev: "br1337".into(),
    }
}

/// `2001:db8:1::<last>/<len>`: inside the `local-route6` footprint.
fn cust6(last: u8, len: u8) -> IpPrefix {
    let mut addr = [0u8; 16];
    addr[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 1]);
    addr[15] = last;
    IpPrefix::V6 {
        addr,
        prefix_len: len,
    }
}

/// A customer host on the bridged VLAN, and the MAC neigh-snoop would
/// have installed for it.
const CUST_HOST6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 7));
const CUST_MAC6: [u8; 6] = [0x02, 0, 0, 0, 0xc0, 0x07];
/// The transit next hop, on the member port.
const TRANSIT_NH6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1));

/// `2001:db8:<i>00::/40`: transit, outside every local route.
fn transit6(i: u8) -> IpPrefix {
    let mut addr = [0u8; 16];
    addr[..5].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, i]);
    IpPrefix::V6 {
        addr,
        prefix_len: 40,
    }
}

/// The worst a mirror can carry inside a customer /64: the prefix
/// itself through a foreign next hop (which would replace the attached
/// route's path) and a host route inside it (next hop: the host) — plus
/// transit, the host's neighbour on the kernel bridge, and the transit
/// neighbour on the port.
struct Customer6;

impl RouteSource for Customer6 {
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        visit(cust6(0, 64), &[TRANSIT_NH6]);
        visit(cust6(7, 128), &[CUST_HOST6]);
        visit(transit6(1), &[TRANSIT_NH6]);
        visit(transit6(2), &[TRANSIT_NH6]);
        visit(v4(0, 0), &[nh()]);
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(nh(), "eth4", MAC);
        visit(TRANSIT_NH6, "eth4", MAC);
        visit(CUST_HOST6, "br1337", CUST_MAC6);
    }
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("static source")
    }
    fn route_count(&self) -> u64 {
        5
    }
    fn change_seq(&self) -> u64 {
        0
    }
}

/// `v6 on` with a v4 and a v6 local route on the same bridged VLAN.
fn engine_with_local_route6(fake: &Fake) -> ConvergenceEngine {
    ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![1337],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_local_routes(vec![local_route(), local_route6()])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br1337", bridge_vlan(1337))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[
            (1337, MAC, "eth4"),
            (1337, CUST_MAC6, "eth4"),
        ])))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 1337, BRIDGE_MAC)],
    }))
}

fn routes_of(events: &[Event]) -> Vec<WireRoute> {
    events
        .iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn addr16_of(p: IpPrefix) -> [u8; 16] {
    match p {
        IpPrefix::V6 { addr, .. } => addr,
        IpPrefix::V4 { .. } => unreachable!("a v6 prefix"),
    }
}

/// The v6 attached route goes out at attach onto the BVI, as an IPv6
/// path with no next hop — VPP's attached route, whose glean solicits
/// hosts from the BVI's link-local — and only after ip6 is enabled
/// there, since glean drops on an interface without it. The v4 local
/// route beside it is exactly what it was.
#[test]
fn a_local_route6_installs_attached_on_the_bvi_after_ip6() {
    let fake = Fake::start("local-route6");
    let mut e = engine_with_local_route6(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let events = fake.drain_events();

    let at_attach = routes_of(&events);
    assert_eq!(
        at_attach.len(),
        2,
        "one attached route per family: {at_attach:?}"
    );
    let v4r = at_attach.iter().find(|r| !r.is_ip6).expect("the v4 one");
    assert!(v4r.is_add);
    assert_eq!((v4r.addr, v4r.len), ([203, 0, 113, 0], 24));
    assert_eq!(v4r.path_indices, vec![BVI_BASE]);
    let v6r = at_attach.iter().find(|r| r.is_ip6).expect("the v6 one");
    assert!(v6r.is_add);
    assert_eq!((v6r.addr16, v6r.len), (addr16_of(cust6(0, 64)), 64));
    assert_eq!(
        v6r.path_indices,
        vec![BVI_BASE],
        "the v6 attached route lands on the BVI too — the bridge's MAC, so \
         the NA a glean draws is addressed to the kernel bridge"
    );

    // What VPP holds: an IPv6 path, attached (no next hop), on the BVI.
    // An IPv4 next-hop protocol here would install a route VPP resolves
    // through the wrong family's adjacencies.
    let v6_table = fake.routes6.lock().unwrap();
    let paths = v6_table
        .get(&(addr16_of(cust6(0, 64)), 64))
        .expect("the attached route is in VPP's v6 FIB");
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].proto, FIB_API_PATH_NH_PROTO_IP6);
    assert_eq!(paths[0].sw_if_index, BVI_BASE);
    assert!(
        paths[0].nh.address.0.iter().all(|b| *b == 0),
        "attached: no next hop"
    );
    drop(v6_table);
    let v4_table = fake.routes.lock().unwrap();
    assert_eq!(
        v4_table
            .get(&([203, 0, 113, 0], 24))
            .expect("the v4 attached route")[0]
            .proto,
        FIB_API_PATH_NH_PROTO_IP4
    );
    drop(v4_table);

    // Ordering: ip6 on the BVI before the v6 attached route reaches it.
    let enable_bvi = events
        .iter()
        .position(|ev| matches!(ev, Event::Msg(m) if *m == format!("ip6 enable if={BVI_BASE} enable=true")))
        .expect("ip6 enabled on the BVI");
    let v6_route = events
        .iter()
        .position(|ev| matches!(ev, Event::Route(r) if r.is_ip6))
        .unwrap();
    assert!(enable_bvi < v6_route, "{events:?}");
}

/// Inside the customer /64 the mirror is shadowed — the /64 itself,
/// which would otherwise REPLACE the attached route's path, and a host
/// route — while transit v6 installs as always. The host itself
/// arrives as a static neighbour on the BVI, which under the attached
/// cover is what delivers to it.
#[test]
fn a_local_route6_shadows_the_mirror_and_carries_the_host_as_a_neighbour() {
    let fake = Fake::start("local-route6-shadow");
    let mut e = engine_with_local_route6(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();

    let plan = e.begin_resync(&Customer6);
    assert_eq!(plan.shadowed, 2, "the /64 and the /128");
    assert_eq!(plan.upserts, 3, "two transit v6, one v4");
    e.program_neighbours(&Customer6).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.shadowed_routes(), 2);
    let c = e.counts();
    assert_eq!(c.installed, 1);
    assert_eq!(c.v6.expect("v6 carried").installed, 2);

    let events = fake.drain_events();
    let sent6: Vec<WireRoute> = routes_of(&events)
        .into_iter()
        .filter(|r| r.is_ip6)
        .collect();
    let footprint = [addr16_of(cust6(0, 64)), addr16_of(cust6(7, 128))];
    assert!(
        sent6.iter().all(|r| !footprint.contains(&r.addr16)),
        "nothing inside the customer /64 may reach the wire: {sent6:?}"
    );
    assert_eq!(sent6.len(), 2, "the transit routes: {sent6:?}");
    // The attached route is still exactly the attached route.
    assert_eq!(
        fake.routes6.lock().unwrap()[&(addr16_of(cust6(0, 64)), 64)][0].sw_if_index,
        BVI_BASE
    );

    let host = events
        .iter()
        .find_map(|ev| match ev {
            Event::Neighbour {
                ip,
                sw_if_index,
                mac,
                is_add: true,
                ..
            } if *ip == CUST_HOST6 => Some((*sw_if_index, *mac)),
            _ => None,
        })
        .expect("the customer host's neighbour reaches VPP");
    assert_eq!(
        host,
        (BVI_BASE, CUST_MAC6),
        "static, on the BVI: {events:?}"
    );
}

/// A daemon restarting over a live VPP (`--keep-vpp`) re-sends the
/// attached route as an add, never adopts it into the ledger (it has no
/// next hop, so it never looks self-installed), and its resync
/// withdraws nothing of it: the route outlives the restart untouched.
/// Removing it takes a VPP restart, which the adoption record forces
/// when the `local-route6` line is gone (`restart_only`).
#[test]
fn a_local_route6_survives_adoption_without_entering_the_ledger() {
    let fake = Fake::start_behaving(
        "local-route6-adopt",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let mut first = engine_with_local_route6(&fake);
    assert!(first.api_ready());
    first.attach_devices(AttachMode::Fresh).expect("attach");
    first.begin_resync(&Customer6);
    first.program_neighbours(&Customer6).expect("neighbours");
    drain_to_empty(&mut first);
    let indices = first.attached_indices();
    drop(first);
    fake.drain_events();

    let mut second = engine_with_local_route6(&fake).with_recorded_indices(indices);
    assert!(second.api_ready());
    second
        .attach_devices(AttachMode::Adopted)
        .expect("re-attach over the live VPP");
    let resent: Vec<WireRoute> = routes_of(&fake.drain_events())
        .into_iter()
        .filter(|r| r.is_ip6)
        .collect();
    assert_eq!(resent.len(), 1, "{resent:?}");
    assert!(resent[0].is_add && resent[0].addr16 == addr16_of(cust6(0, 64)));

    // Adopted: the two transit v6 and the v4 route. Not the attached
    // routes, and not the host's adj-fib.
    assert_eq!(second.adopt_vpp_fib().expect("dump"), 3);
    let plan = second.begin_resync(&Customer6);
    assert_eq!(plan.withdrawals, 0, "nothing adopted is withdrawn");
    drain_to_empty(&mut second);
    let deletes: Vec<WireRoute> = routes_of(&fake.drain_events())
        .into_iter()
        .filter(|r| !r.is_add)
        .collect();
    assert!(deletes.is_empty(), "{deletes:?}");
    assert!(fake
        .routes6
        .lock()
        .unwrap()
        .contains_key(&(addr16_of(cust6(0, 64)), 64)));
}

// --- attached routes follow their VLAN's interface -----------------------

/// [`Kernel`], with the router's L3 device on the bridged VLAN switched on
/// and off under the engine — the BVI `ensure_bridges` skips at attach and
/// builds once the device exists.
struct LateL3 {
    kernel: Kernel,
    up: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Topology for LateL3 {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        self.kernel.classify(dev)
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        self.kernel.fdb()
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        self.kernel.port_vlans()
    }
    fn master_of(&self, port: &str) -> Option<String> {
        self.kernel.master_of(port)
    }
    fn bridge_l3(&self, bridge: &str, vid: u16) -> Option<BridgeL3> {
        if self.up.load(std::sync::atomic::Ordering::SeqCst) {
            self.kernel.bridge_l3(bridge, vid)
        } else {
            None
        }
    }
}

/// [`engine_with_local_route6`]'s engine — a v4 and a v6 local route on
/// bridged VLAN 1337 — over a kernel whose L3 device on it comes and goes
/// with `up`.
fn engine_with_late_bvi(
    fake: &Fake,
    up: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> ConvergenceEngine {
    engine_with_local_route6(fake).with_topology(Box::new(LateL3 {
        kernel: Kernel {
            kinds: vec![("br1337", bridge_vlan(1337))],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1337, MAC, "eth4")])))),
            vlans: Default::default(),
            masters: vec![("eth4", "switch0")],
            l3: vec![("switch0", 1337, BRIDGE_MAC)],
        },
        up,
    }))
}

/// The paths VPP holds for the v4 and v6 attached routes, by interface.
fn attached_paths(fake: &Fake) -> (Vec<u32>, Vec<u32>) {
    let v4 = fake.routes.lock().unwrap()[&([203, 0, 113, 0], 24)]
        .iter()
        .map(|p| p.sw_if_index)
        .collect();
    let v6 = fake.routes6.lock().unwrap()[&(addr16_of(cust6(0, 64)), 64)]
        .iter()
        .map(|p| p.sw_if_index)
        .collect();
    (v4, v6)
}

/// A bridged VLAN whose BVI could not be built at attach puts its attached
/// routes on the member subif; when the BVI appears at runtime both
/// families move onto it — one replacing add each, so VPP holds exactly
/// one path, on the BVI, and never none or two — and a refresh with
/// nothing changed sends nothing.
#[test]
fn attached_routes_move_onto_a_bvi_built_after_attach() {
    let fake = Fake::start_behaving(
        "attached-late-bvi",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut e = engine_with_late_bvi(&fake, up.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let at_attach = routes_of(&fake.drain_events());
    assert_eq!(at_attach.len(), 2, "{at_attach:?}");
    assert!(at_attach
        .iter()
        .all(|r| r.is_add && !r.is_multipath && r.path_indices == vec![SUBIF_BASE]));
    assert_eq!(
        attached_paths(&fake),
        (vec![SUBIF_BASE], vec![SUBIF_BASE]),
        "no BVI yet: the subif"
    );

    // The router's L3 device on the VLAN appears; the next placement
    // refresh builds the domain and BVI, and the routes follow.
    up.store(true, std::sync::atomic::Ordering::SeqCst);
    let none = Mirror { routes: vec![] };
    e.refresh_placement(&none).expect("refresh");
    let events = fake.drain_events();
    assert!(
        msgs_of(&events).contains(&format!("bvi loop1337 mac=02:00:00:00:b0:01 if={BVI_BASE}")),
        "{events:?}"
    );
    let moves = routes_of(&events);
    for is_ip6 in [false, true] {
        let ops: Vec<(bool, bool, Vec<u32>)> = moves
            .iter()
            .filter(|r| r.is_ip6 == is_ip6)
            .map(|r| (r.is_add, r.is_multipath, r.path_indices.clone()))
            .collect();
        assert_eq!(
            ops,
            vec![(true, false, vec![BVI_BASE])],
            "v6={is_ip6}: one replacing add onto the BVI"
        );
    }
    assert_eq!(
        attached_paths(&fake),
        (vec![BVI_BASE], vec![BVI_BASE]),
        "one path each, on the BVI"
    );
    // The v6 path lands on an interface ip6 is already enabled on.
    let enable_bvi = events
        .iter()
        .position(
            |ev| matches!(ev, Event::Msg(m) if *m == format!("ip6 enable if={BVI_BASE} enable=true")),
        )
        .expect("ip6 enabled on the new BVI");
    let v6_add = events
        .iter()
        .position(|ev| matches!(ev, Event::Route(r) if r.is_ip6 && r.is_add))
        .unwrap();
    assert!(enable_bvi < v6_add, "{events:?}");

    // Already where they belong: no churn.
    e.refresh_placement(&none).expect("refresh");
    e.refresh_placement(&none).expect("refresh");
    assert!(routes_of(&fake.drain_events()).is_empty());
}

/// A daemon adopting a VPP whose attached routes a previous run left on
/// the subif (its BVI could not be built then) puts them on the BVI this
/// attach builds — one replace per family, so no stale subif path survives
/// beside it — and has nothing left to move afterwards.
#[test]
fn adoption_corrects_attached_routes_left_on_the_wrong_interface() {
    let fake = Fake::start_behaving(
        "attached-adopt-rehome",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut first = engine_with_late_bvi(&fake, up.clone());
    assert!(first.api_ready());
    first.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(attached_paths(&fake), (vec![SUBIF_BASE], vec![SUBIF_BASE]));
    let indices = first.attached_indices();
    drop(first);
    fake.drain_events();

    up.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut second = engine_with_late_bvi(&fake, up).with_recorded_indices(indices);
    assert!(second.api_ready());
    second
        .attach_devices(AttachMode::Adopted)
        .expect("re-attach over the live VPP");
    let sent = routes_of(&fake.drain_events());
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(sent
        .iter()
        .all(|r| r.is_add && !r.is_multipath && r.path_indices == vec![BVI_BASE]));
    assert_eq!(attached_paths(&fake), (vec![BVI_BASE], vec![BVI_BASE]));

    second
        .refresh_placement(&Mirror { routes: vec![] })
        .expect("refresh");
    assert!(routes_of(&fake.drain_events()).is_empty());
}

/// The v4 local route on VLAN 1337 over a bridge with no L3 device on it
/// (never a BVI), whose port-VLAN table the test changes through `vlans`.
fn engine_without_bvi(
    fake: &Fake,
    vlans: std::sync::Arc<std::sync::Mutex<PortVlans>>,
) -> ConvergenceEngine {
    engine_with_local_route(fake).with_topology(Box::new(Kernel {
        kinds: vec![("br1337", bridge_vlan(1337))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1337, MAC, "eth4")])))),
        vlans,
        masters: vec![("eth4", "switch0")],
        l3: vec![],
    }))
}

/// The paths VPP holds for the v4 attached route, by interface.
fn attached_paths_v4(fake: &Fake) -> Vec<u32> {
    fake.routes.lock().unwrap()[&([203, 0, 113, 0], 24)]
        .iter()
        .map(|p| p.sw_if_index)
        .collect()
}

/// Every route op on the wire as `(is_add, is_multipath, interfaces)`.
fn route_ops(events: &[Event]) -> Vec<(bool, bool, Vec<u32>)> {
    routes_of(events)
        .into_iter()
        .map(|r| (r.is_add, r.is_multipath, r.path_indices))
        .collect()
}

fn set_untagged(vlans: &std::sync::Mutex<PortVlans>, untagged: bool) {
    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 1337, untagged)]);
}

/// The same rule in both directions on a VLAN with no BVI: the port starts
/// sending it untagged and the attached route moves from the subif to the
/// VF, then back when it is tagged again — one replacing add each way.
#[test]
fn an_attached_route_follows_its_vlan_between_subif_and_vf() {
    let fake = Fake::start_behaving(
        "attached-vf-subif",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let vlans: std::sync::Arc<std::sync::Mutex<PortVlans>> = Default::default();
    let mut e = engine_without_bvi(&fake, vlans.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();
    assert_eq!(attached_paths_v4(&fake), vec![SUBIF_BASE]);
    let none = Mirror { routes: vec![] };

    set_untagged(&vlans, true);
    e.refresh_placement(&none).expect("refresh");
    assert_eq!(
        route_ops(&fake.drain_events()),
        vec![(true, false, vec![ASSIGNED_INDEX])]
    );
    assert_eq!(attached_paths_v4(&fake), vec![ASSIGNED_INDEX]);

    set_untagged(&vlans, false);
    e.refresh_placement(&none).expect("refresh");
    assert_eq!(
        route_ops(&fake.drain_events()),
        vec![(true, false, vec![SUBIF_BASE])]
    );
    assert_eq!(attached_paths_v4(&fake), vec![SUBIF_BASE]);
}

/// A move VPP refuses leaves the route where it was, unconfirmed: the
/// refresh reports the refusal, and the next one sends the move again.
#[test]
fn a_refused_attached_route_move_is_retried() {
    let fake = Fake::start_behaving(
        "attached-move-refused",
        Behaviour {
            track_routes: true,
            // Op 0 is attach's install; op 1 the move.
            reject_route_add_at: Some(1),
            ..Default::default()
        },
    );
    let vlans: std::sync::Arc<std::sync::Mutex<PortVlans>> = Default::default();
    let mut e = engine_without_bvi(&fake, vlans.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();

    set_untagged(&vlans, true);
    let none = Mirror { routes: vec![] };
    // A refusal VPP answered fails nothing: it is reported, and the next
    // pass retries it (a convergence failure here would tear down a VPP
    // over one route).
    e.refresh_placement(&none)
        .expect("a refusal is retried, not a failed pass");
    assert!(
        e.fdb_unreadable()
            .is_some_and(|w| w.contains("VPP refused following the bridge")),
        "the refusal is reported: {:?}",
        e.fdb_unreadable()
    );
    assert_eq!(attached_paths_v4(&fake), vec![SUBIF_BASE], "VPP refused it");
    fake.drain_events();

    e.refresh_placement(&none).expect("retry");
    assert_eq!(
        e.fdb_unreadable(),
        None,
        "cleared by the pass that succeeded"
    );
    assert_eq!(
        route_ops(&fake.drain_events()),
        vec![(true, false, vec![ASSIGNED_INDEX])]
    );
    assert_eq!(attached_paths_v4(&fake), vec![ASSIGNED_INDEX]);
    e.refresh_placement(&none).expect("settled");
    assert!(routes_of(&fake.drain_events()).is_empty());
}

/// A move whose reply is lost may have been applied, so the route is
/// unconfirmed — and stays owed even when its VLAN flips back before the
/// retry, which puts its target back on the interface it was last
/// CONFIRMED on. Trusting that record would leave VPP holding the route on
/// the interface the lost move reached, with nothing ever correcting it.
#[test]
fn an_attached_route_move_with_a_lost_reply_is_resent_even_when_the_target_flips_back() {
    let fake = Fake::start_behaving(
        "attached-move-lost",
        Behaviour {
            track_routes: true,
            // Attach's install is answered; the move is applied and the
            // connection dropped before the reply. Counted per connection,
            // so the reconnect's sends are answered.
            hangup_after: Some(1),
            ..Default::default()
        },
    );
    let vlans: std::sync::Arc<std::sync::Mutex<PortVlans>> = Default::default();
    let mut e = engine_without_bvi(&fake, vlans.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();

    set_untagged(&vlans, true);
    let none = Mirror { routes: vec![] };
    assert!(e.refresh_placement(&none).is_err(), "the reply never came");
    assert_eq!(
        attached_paths_v4(&fake),
        vec![ASSIGNED_INDEX],
        "VPP applied the move"
    );
    fake.drain_events();

    // Tagged again before the retry: the target is the subif, where the
    // route was last confirmed.
    set_untagged(&vlans, false);
    assert!(e.api_ready(), "reconnects");
    e.refresh_placement(&none).expect("retry");
    assert_eq!(
        route_ops(&fake.drain_events()),
        vec![(true, false, vec![SUBIF_BASE])]
    );
    assert_eq!(attached_paths_v4(&fake), vec![SUBIF_BASE]);
    e.refresh_placement(&none).expect("settled");
    assert!(routes_of(&fake.drain_events()).is_empty());
}

/// Two VLAN-aware bridges reusing a vid: only the first gets a BVI
/// (`ensure_bridges`), and a local route on the SECOND bridge's port must
/// not borrow it — that would deliver its prefix into the other bridge's
/// L2 domain. It stays on its own port's subif, at attach and on every
/// refresh, while the first bridge's local route uses the BVI.
#[test]
fn a_local_route_never_borrows_another_bridges_bvi() {
    let fake = Fake::start_behaving(
        "attached-shared-vid",
        Behaviour {
            track_routes: true,
            // Sequential indices, so the second port is a port of its own.
            dark_extra_ports: true,
            ..Default::default()
        },
    );
    let port = |name: &str, n: u8| PortAttach {
        port: name.into(),
        pci_addr: format!("0002:07:00.{n}"),
        port_id: n.into(),
        num_rx_queues: 1,
        pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, n],
        accept_macs: vec![],
        mtu: None,
        vlans: vec![100],
    };
    let route = |a: u8, b: u8, c: u8, name: &str| LocalRoute {
        prefix: LocalRoutePrefix::V4(packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(a, b, c, 0),
            prefix_len: 24,
        }),
        port: name.into(),
        vlan: 100,
        kernel_dev: format!("br-{name}"),
    };
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![port("eth4", 1), port("eth5", 2)],
        vec!["eth4".into(), "eth5".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_local_routes(vec![route(192, 0, 2, "eth4"), route(203, 0, 113, "eth5")])
    .with_topology(Box::new(Kernel {
        kinds: vec![],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(FdbSnapshot::default()))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0"), ("eth5", "switch1")],
        l3: vec![("switch0", 100, BRIDGE_MAC), ("switch1", 100, BRIDGE_MAC)],
    }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fake.drain_events();
    let held = |fake: &Fake, a: [u8; 4]| -> Vec<u32> {
        fake.routes.lock().unwrap()[&(a, 24)]
            .iter()
            .map(|p| p.sw_if_index)
            .collect()
    };
    assert_eq!(held(&fake, [192, 0, 2, 0]), vec![BVI_BASE], "switch0's BVI");
    let eth5_subif = held(&fake, [203, 0, 113, 0]);
    assert_eq!(eth5_subif.len(), 1);
    assert!(
        (SUBIF_BASE..BVI_BASE).contains(&eth5_subif[0]),
        "switch1's route on eth5's subif, not switch0's BVI: {eth5_subif:?}"
    );

    e.refresh_placement(&Mirror { routes: vec![] })
        .expect("refresh");
    assert!(routes_of(&fake.drain_events()).is_empty());
    assert_eq!(held(&fake, [203, 0, 113, 0]), eth5_subif);
}

/// A port whose buffer pool never initialised: up, linked and routed,
/// so the FIB probes pass, and it forwards nothing. Verify must read the
/// queues (`show device debug`, ONE read when no send queue looks
/// full), fail, and fail restart-worthy — a fresh VPP creates the pools
/// again, and steering into the port is the outage this exists for.
#[test]
fn a_port_with_a_dead_buffer_pool_fails_verify_restart_worthy() {
    let fake = Fake::start_behaving(
        "dead-pool",
        Behaviour {
            show_device_debug: "device 'pci/0002:03:00.1':\n\
                                \x20 Port 0:\n\
                                \x20   Interface assigned, primary interface name is 'octeon1/0', RX node is 'octeon1/0-rx'\n\
                                \x20   RX queue 0:\n\
                                \x20     n_enq 1024 cq_nb_desc 1024\n\
                                \x20     aura: id 0xe count 0 limit 0 avail 0\n\
                                \x20   TX queue 0:\n\
                                \x20     n_enq 3 sq_nb_desc 1024 io_addr 0x0 lmt_addr 0x0\n",
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&mirror(10));
    drain_to_empty(&mut e);
    fake.drain_events();

    let v = e.run_verify().expect("verify");
    assert!(
        v.outcome.fib_correct(),
        "the FIB is right: {}",
        v.outcome.summary()
    );
    assert_eq!(v.outcome.queue_faults.len(), 1, "{}", v.outcome.summary());
    assert_eq!(v.outcome.queue_faults[0].interface, "octeon1/0");
    assert!(!v.outcome.passed());
    assert!(v.outcome.restart_worthy(), "a fresh VPP is the remedy");
    assert!(!v.outcome.awaits_clean_table(), "no table change clears it");
    assert_eq!(
        v.event(),
        packetframe_vpp_offload::supervisor::Event::VerifyFailed
    );
    assert!(
        v.outcome.summary().contains("PORT QUEUES DEAD")
            && v.outcome.summary().contains("octeon1/0"),
        "{}",
        v.outcome.summary()
    );
    assert_eq!(
        cli_commands(&fake)
            .iter()
            .filter(|c| *c == "show device debug")
            .count(),
        1,
        "no send queue looked full: one read"
    );

    // The inbound-first subset verify steers traffic in before the full
    // verify runs, so it reads the queues too (review finding, PR #473).
    let inbound = e.run_inbound_verify(&[v4(0, 0)]).expect("inbound verify");
    assert!(inbound.mismatches.is_empty(), "{}", inbound.summary());
    assert_eq!(inbound.queue_faults.len(), 1, "{}", inbound.summary());
}

/// A healthy box's queues fail nothing. (A send queue full on one
/// reading and drained on the next is `queue_health`'s unit tests.)
#[test]
fn healthy_port_queues_pass_verify() {
    let fake = Fake::start_behaving(
        "live-pool",
        Behaviour {
            show_device_debug: "device 'pci/0002:02:00.1':\n\
                                \x20 Port 0:\n\
                                \x20   Interface assigned, primary interface name is 'octeon0/0', RX node is 'octeon0/0-rx'\n\
                                \x20   RX queue 0:\n\
                                \x20     aura: id 0x6 count 151 limit 1024 avail 873\n\
                                \x20   TX queue 0:\n\
                                \x20     n_enq 47 sq_nb_desc 1024 io_addr 0x0 lmt_addr 0x0\n",
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&mirror(10));
    drain_to_empty(&mut e);
    let v = e.run_verify().expect("verify");
    assert!(v.outcome.passed(), "{}", v.outcome.summary());
    assert!(v.outcome.queue_faults.is_empty());
}

/// The null-drop sample end to end: `cli_inband` over the real socket,
/// VPP's text parsed, the total cached — and absent again once the
/// process the counters lived in is gone.
#[test]
fn null_drops_sample_over_cli_inband() {
    let fake = Fake::start_behaving(
        "null-drops",
        Behaviour {
            show_errors: "   Count            Node            Reason        Severity\n\
                          117015         null-node       blackholed packets   error\n\
                          52755       ethernet-input     unknown vlan         error\n",
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    assert_eq!(e.null_drops(), None, "absent until sampled");
    e.sample_error_counters();
    assert_eq!(e.null_drops(), Some(117_015));
    e.on_process_gone();
    assert_eq!(
        e.null_drops(),
        None,
        "the counters died with the process; a stale total would read as quiet"
    );
}

/// The glean and ARP-reply sample, one read per call: glean rows out of
/// `show errors` on the first, the real reply count out of
/// `show ip neighbor-stats` (summed over interfaces) on the next — and
/// all of it absent again once the process is gone.
#[test]
fn glean_counters_sample_over_cli_inband() {
    let fake = Fake::start_behaving(
        "glean",
        Behaviour {
            show_errors: "   Count            Node            Reason        Severity\n\
                          1380            ip4-glean       ARP requests sent          info\n\
                          97              ip4-glean       ARP requests throttled     info\n\
                          4               ip6-glean       neighbor solicitations sent info\n\
                          2               ip6-glean       throttled                  info\n\
                          5000            arp-reply       ARP replies sent           info\n",
            neighbor_stats: "  loop0\n\
                             \x20   arp: rx:[reply:0 request:0 gratuitous:0 ] tx:[reply:0 request:0 gratuitous:0 ]\n\
                             \x20   nd:  rx:[reply:0 request:0 gratuitous:0 ] tx:[reply:0 request:0 gratuitous:0 ]\n\
                             \x20 bvi100\n\
                             \x20   arp: rx:[reply:9 request:40 gratuitous:0 ] tx:[reply:3 request:0 gratuitous:0 ]\n\
                             \x20   nd:  rx:[reply:1 request:0 gratuitous:0 ] tx:[reply:0 request:4 gratuitous:0 ]\n",
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    assert_eq!(e.neighbour_counters(), None, "absent until sampled");
    fake.drain_events();
    e.sample_error_counters();
    assert_eq!(cli_commands(&fake), ["show errors"], "one read per call");
    let c = e.neighbour_counters().expect("sampled");
    assert_eq!(c.arp_requests_sent, 1380);
    assert_eq!(c.arp_requests_throttled, 97);
    assert_eq!(c.ns_sent, 4);
    assert_eq!(c.ns_throttled, 2);
    assert_eq!(
        c.arp_replies_sent, None,
        "not read yet: that is the next call"
    );
    e.sample_error_counters();
    assert_eq!(
        cli_commands(&fake),
        ["show ip neighbor-stats"],
        "one read per call"
    );
    assert_eq!(
        e.neighbour_counters()
            .expect("still sampled")
            .arp_replies_sent,
        Some(3),
        "the transmit counter, not arp-reply's over-counting error row"
    );
    assert_eq!(e.null_drops(), Some(0), "kept from the previous call");
    e.on_process_gone();
    assert_eq!(e.neighbour_counters(), None);
}

/// The `cli_inband` commands the fake received since the last drain.
fn cli_commands(fake: &Fake) -> Vec<String> {
    fake.drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Msg(m) => m.strip_prefix("cli ").map(str::to_owned),
            _ => None,
        })
        .collect()
}

/// A slow read must not be followed by another in the same call: the
/// sample runs on the supervision thread, and a second read after one
/// that used the whole socket deadline would double what a tick can
/// block the steering path (review finding). A stalled `show errors`
/// costs exactly that one deadline and drops every error-counter gauge
/// rather than leaving the other read's value looking current.
#[test]
fn a_stalled_error_read_is_not_followed_by_a_second_read() {
    let fake = Fake::start_behaving(
        "glean-stall",
        Behaviour {
            show_errors: "   Count            Node            Reason        Severity\n\
                          1380            ip4-glean       ARP requests sent          info\n",
            neighbor_stats: "  bvi100\n    arp: rx:[reply:0 request:0 gratuitous:0 ] \
                             tx:[reply:3 request:0 gratuitous:0 ]\n",
            // The third cli_inband: the first two calls answer, the
            // third call's `show errors` never does.
            stall_on: Some(("cli_inband", 2)),
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.sample_error_counters();
    e.sample_error_counters();
    assert_eq!(
        e.neighbour_counters().and_then(|c| c.arp_replies_sent),
        Some(3)
    );
    fake.drain_events();
    e.sample_error_counters();
    let events = fake.drain_events();
    let reads = events
        .iter()
        // Counted by message name: the stalled request never reaches
        // the handler that logs its command text.
        .filter(|ev| matches!(ev, Event::Msg(m) if m == "cli_inband"))
        .count();
    assert_eq!(reads, 1, "one read, and nothing after it: {events:?}");
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, Event::Msg(m) if m == "stalled on cli_inband")),
        "{events:?}"
    );
    assert!(!e.is_connected(), "a timed-out stream is not reused");
    assert_eq!(e.null_drops(), None);
    assert_eq!(
        e.neighbour_counters(),
        None,
        "the reply count from the last call must not survive as current"
    );
}

/// B3 v2 through a BVI: an IX peer's neighbour and routes sit on the
/// bridged VLAN's BVI (frames leave from the bridge's MAC), and the trunk
/// it is behind is an L2FIB entry. When spanning tree moves it, only that
/// entry moves — no neighbour change, no route re-programming. A peer the
/// FDB never saw still resolves and floods, as the kernel bridge would.
#[test]
fn a_bridge_neighbour_follows_the_fdb_between_trunk_ports() {
    use std::cell::RefCell;
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x55];
    const GHOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x66];

    struct Ix {
        requeued: RefCell<Vec<IpAddr>>,
    }
    impl RouteSource for Ix {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            visit(
                IpPrefix::V4 {
                    addr: [203, 0, 113, 0],
                    prefix_len: 24,
                },
                &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5))],
            );
            visit(
                IpPrefix::V4 {
                    addr: [203, 0, 113, 128],
                    prefix_len: 25,
                },
                &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6))],
            );
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)), "br3998", PEER);
            // Known to the resolver, never seen by the bridge.
            visit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6)), "br3998", GHOST);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.requeued.borrow_mut().extend_from_slice(nexthops);
        }
        fn route_count(&self) -> u64 {
            2
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    let trunk = |port: &str, n: u8| PortAttach {
        port: port.into(),
        pci_addr: format!("0002:07:00.{n}"),
        port_id: 0,
        num_rx_queues: 1,
        pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, n],
        accept_macs: vec![],
        mtu: None,
        vlans: vec![3998],
    };
    let fdb = std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(3998, PEER, "eth5")]))));
    let fake = Fake::start("placement");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![trunk("eth4", 1), trunk("eth5", 2)],
        vec!["eth4".into(), "eth5".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_topology(Box::new(Kernel {
        kinds: vec![("br3998", bridge_vlan(3998))],
        fdb: fdb.clone(),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0"), ("eth5", "switch0")],
        l3: vec![("switch0", 3998, BRIDGE_MAC)],
    }));
    // Subifs are created in port order: eth4.3998, then eth5.3998.
    let (eth4_sub, eth5_sub) = (SUBIF_BASE, SUBIF_BASE + 1);
    let src = Ix {
        requeued: RefCell::new(Vec::new()),
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let msgs = |events: &[Event]| -> Vec<String> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Msg(m) => Some(m.clone()),
                _ => None,
            })
            .collect()
    };
    let attach = msgs(&fake.drain_events());
    for sub in [eth4_sub, eth5_sub] {
        assert!(
            attach.contains(&format!("l2 bridge if={sub} bd=3998 type=0 shg=1")),
            "both trunks are split-horizon members: {attach:?}"
        );
    }
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);

    let events = fake.drain_events();
    let neighbours: Vec<u32> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Neighbour { sw_if_index, .. } => Some(*sw_if_index),
            _ => None,
        })
        .collect();
    assert!(
        !neighbours.is_empty() && neighbours.iter().all(|i| *i == BVI_BASE),
        "every bridged neighbour on the BVI: {neighbours:?}"
    );
    let routes: Vec<WireRoute> = events
        .iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r.clone()),
            _ => None,
        })
        .collect();
    assert!(
        routes.iter().all(|r| r.path_indices == vec![BVI_BASE]),
        "{routes:?}"
    );
    assert_eq!(
        e.counts().unresolvable,
        0,
        "the unplaced ghost floods, it does not drop"
    );
    let m = msgs(&events);
    assert!(
        m.contains(&format!(
            "l2fib add bd=3998 mac=55 if={eth5_sub} static=true"
        )),
        "the placed peer pinned behind eth5: {m:?}"
    );
    assert!(
        !m.iter().any(|x| x.contains("mac=66")),
        "no entry for the ghost: it floods to both trunks: {m:?}"
    );
    assert!(e.unplaced_neighbours().is_empty());
    assert_eq!(e.flooding_neighbours(), 1);

    // Spanning tree moves the peer behind eth4: the L2FIB entry moves,
    // and that is all.
    *fdb.lock().unwrap() = Ok(fdb_with(&[(3998, PEER, "eth4")]));
    e.refresh_placement(&src).expect("refresh");
    let events = fake.drain_events();
    assert!(
        events
            .iter()
            .all(|ev| !matches!(ev, Event::Neighbour { .. })),
        "no neighbour change: {events:?}"
    );
    assert!(
        msgs(&events).contains(&format!(
            "l2fib add bd=3998 mac=55 if={eth4_sub} static=true"
        )),
        "{events:?}"
    );
    assert!(src.requeued.borrow().is_empty(), "no route re-programming");
    assert_eq!(e.placement_moves(), 1);

    // The ghost speaks up behind eth5: pinned, no longer flooding.
    *fdb.lock().unwrap() = Ok(fdb_with(&[(3998, PEER, "eth4"), (3998, GHOST, "eth5")]));
    e.refresh_placement(&src).expect("refresh");
    assert!(msgs(&fake.drain_events()).contains(&format!(
        "l2fib add bd=3998 mac=66 if={eth5_sub} static=true"
    )));
    assert_eq!(e.flooding_neighbours(), 0);

    // Entries age out of the FDB: last known ports stand, nothing sent.
    *fdb.lock().unwrap() = Ok(fdb_with(&[]));
    e.refresh_placement(&src).expect("refresh");
    assert!(msgs(&fake.drain_events())
        .iter()
        .all(|m| !m.starts_with("l2fib")));

    // A failing read is surfaced, and the placements hold.
    *fdb.lock().unwrap() = Err("netlink recv: timed out".into());
    e.refresh_placement(&src).expect("refresh");
    assert_eq!(
        e.fdb_unreadable().as_deref(),
        Some("netlink recv: timed out")
    );
    *fdb.lock().unwrap() = Ok(fdb_with(&[(3998, PEER, "eth4")]));
    e.refresh_placement(&src).expect("refresh");
    assert_eq!(e.fdb_unreadable(), None, "cleared by the next good read");
}

/// Trunk mode: a `vlans all` port gains a subif when the kernel bridge
/// starts carrying a VLAN, with no restart — and a neighbour already
/// placed behind it on that VLAN, unreachable until then, is programmed
/// and its routes re-queued.
#[test]
fn a_trunk_follows_a_vlan_added_on_the_switch() {
    use std::cell::RefCell;
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x77];
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
    struct Src {
        requeued: RefCell<Vec<IpAddr>>,
    }
    impl RouteSource for Src {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            visit(
                IpPrefix::V4 {
                    addr: [203, 0, 113, 0],
                    prefix_len: 24,
                },
                &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))],
            );
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), "br200", PEER);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.requeued.borrow_mut().extend_from_slice(nexthops);
        }
        fn route_count(&self) -> u64 {
            1
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::default()));
    let fake = Fake::start("trunk-vlan");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br200", bridge_vlan(200))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(200, PEER, "eth4")])))),
        vlans: vlans.clone(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 200, BRIDGE_MAC)],
    }));
    let src = Src {
        requeued: RefCell::new(Vec::new()),
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 1, "no subif for vlan 200 yet");
    assert_eq!(
        e.unplaced_neighbours(),
        vec![(peer, "br200".to_string(), Some("eth4".to_string()))]
    );
    let _ = fake.drain_events();

    // The switch starts carrying VLAN 200 on the trunk.
    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 200, false)]);
    assert_eq!(e.refresh_placement(&src).expect("refresh"), 1);
    let events = fake.drain_events();
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, Event::Msg(m) if m.starts_with("create_vlan_subif vlan=200"))),
        "the subif is created while running: {events:?}"
    );
    assert!(
        events.iter().any(|ev| matches!(ev, Event::Msg(m)
            if *m == format!("l2 bridge if={SUBIF_BASE} bd=200 type=0 shg=1"))),
        "the new subif joins the VLAN's new bridge domain: {events:?}"
    );
    assert!(
        events.iter().any(
            |ev| matches!(ev, Event::Neighbour { sw_if_index, is_add: true, .. }
            if *sw_if_index == BVI_BASE)
        ),
        "and the neighbour is programmed on its BVI: {events:?}"
    );
    assert_eq!(*src.requeued.borrow(), vec![peer]);
    assert!(e.unplaced_neighbours().is_empty());

    // Nothing new on the next pass: no second subif, nothing re-queued.
    src.requeued.borrow_mut().clear();
    assert_eq!(e.refresh_placement(&src).expect("refresh"), 0);
    assert!(fake
        .drain_events()
        .iter()
        .all(|ev| !matches!(ev, Event::Msg(m) if m.starts_with("create_vlan_subif"))));
}

/// A `local-route` on a `vlans all` port that does not carry its VLAN at
/// attach (an HA standby: its trunks sit outside the kernel bridge until
/// it takes over) waits instead of failing attach, holds the first steer,
/// and is installed by the VLAN refresh that brings the VLAN.
#[test]
fn a_local_route_waits_for_its_vlan_on_a_trunk() {
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::default()));
    let fake = Fake::start("local-route-wait-vlan");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_local_routes(vec![LocalRoute {
        vlan: 210,
        kernel_dev: "br210".into(),
        ..local_route()
    }])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br210", bridge_vlan(210))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[])))),
        vlans: vlans.clone(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 210, BRIDGE_MAC)],
    }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh)
        .expect("attach succeeds with the VLAN absent");
    let routes = |events: Vec<Event>| -> Vec<WireRoute> {
        events
            .into_iter()
            .filter_map(|ev| match ev {
                Event::Route(r) => Some(r),
                _ => None,
            })
            .collect()
    };
    assert!(
        routes(fake.drain_events()).is_empty(),
        "nothing to put the attached route on yet"
    );
    assert_eq!(e.counts().attached_waiting, 1);
    assert_eq!(
        e.attached_routes_waiting(),
        vec!["203.0.113.0/24 on eth4 vlan 210".to_string()]
    );
    let m = Mirror {
        routes: vec![v4(0, 0)],
    };
    e.begin_resync(&m);
    drain_to_empty(&mut e);
    assert!(
        e.counts().blocks_first_steer(),
        "a waiting local-route holds the first steer"
    );

    // Takeover: the trunk joins the bridge and carries VLAN 210.
    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 210, false)]);
    let _ = fake.drain_events();
    e.refresh_placement(&m).expect("refresh");
    let installed = routes(fake.drain_events());
    assert_eq!(installed.len(), 1, "{installed:?}");
    assert!(installed[0].is_add);
    assert_eq!(
        (installed[0].addr, installed[0].len),
        ([203, 0, 113, 0], 24)
    );
    assert_eq!(
        installed[0].path_indices,
        vec![BVI_BASE],
        "onto the VLAN's new BVI"
    );
    assert_eq!(e.counts().attached_waiting, 0);
    assert!(e.attached_routes_waiting().is_empty());
    assert!(!e.counts().blocks_first_steer());

    // Installed once: the next refresh sends nothing.
    e.refresh_placement(&m).expect("refresh");
    assert!(routes(fake.drain_events()).is_empty());
}

/// A waiting `local-route` whose first install VPP refuses keeps holding
/// the first steer until a retry is acknowledged: the hold must not be
/// released by the attempt (review finding).
#[test]
fn a_refused_first_install_of_a_waiting_local_route_keeps_the_hold() {
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::default()));
    let fake = Fake::start_behaving(
        "local-route-wait-refused",
        Behaviour {
            track_routes: true,
            // Op 0 is the mirror's route; op 1 the waiting route's install.
            reject_route_add_at: Some(1),
            ..Default::default()
        },
    );
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_local_routes(vec![LocalRoute {
        vlan: 210,
        kernel_dev: "br210".into(),
        ..local_route()
    }])
    .with_topology(Box::new(Kernel {
        kinds: vec![("br210", bridge_vlan(210))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[])))),
        vlans: vlans.clone(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 210, BRIDGE_MAC)],
    }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let m = Mirror {
        routes: vec![v4(0, 0)],
    };
    e.begin_resync(&m);
    drain_to_empty(&mut e);
    assert_eq!(e.counts().attached_waiting, 1);
    fake.drain_events();

    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 210, false)]);
    e.refresh_placement(&m)
        .expect("a refusal is retried, not a failed pass");
    assert!(
        e.fdb_unreadable()
            .is_some_and(|w| w.contains("VPP refused following the bridge")),
        "the refusal is reported"
    );
    assert_eq!(
        e.counts().attached_waiting,
        1,
        "refused: still waiting, still holding the steer"
    );
    assert!(e.counts().blocks_first_steer());
    fake.drain_events();

    e.refresh_placement(&m).expect("retry");
    assert_eq!(
        e.counts().attached_waiting,
        0,
        "acknowledged: the hold goes"
    );
    assert!(!e.counts().blocks_first_steer());
}

/// A VLAN L3 device whose MAC differs from its bridge's: frames to the
/// router on that VLAN arrive with it.
const VLAN_L3_MAC: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x02];

/// A kernel whose port joins the bridge after attach: [`Kernel`] plus a
/// master MAC the test sets, as an HA standby's trunk gains one at the
/// takeover. Once a member, it receives at the bridge's MAC and at one
/// VLAN device's own.
struct Joining {
    inner: Kernel,
    master_mac: std::sync::Arc<std::sync::Mutex<Option<[u8; 6]>>>,
}

impl Topology for Joining {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        self.inner.classify(dev)
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        self.inner.fdb()
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        self.inner.port_vlans()
    }
    fn master_of(&self, port: &str) -> Option<String> {
        self.inner.master_of(port)
    }
    fn receive_macs(&self, _port: &str) -> Option<Vec<[u8; 6]>> {
        Some(match *self.master_mac.lock().unwrap() {
            Some(bridge) => vec![bridge, VLAN_L3_MAC],
            None => vec![[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]],
        })
    }
    fn bridge_l3(&self, bridge: &str, vid: u16) -> Option<BridgeL3> {
        self.inner.bridge_l3(bridge, vid)
    }
}

/// A member that joins the bridge after attach gets its VF to accept the
/// bridge's MAC at the next placement pass, once, and `vpp_holds` reads
/// the MAC as accepted only from then; a fresh attach afterwards (a
/// respawned VPP) adds it with the rest of the port's setup.
#[test]
fn a_port_joining_the_bridge_has_its_vf_accept_the_bridge_mac() {
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::default()));
    let master_mac = std::sync::Arc::new(std::sync::Mutex::new(None));
    let fake = Fake::start("join-bridge-mac");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_topology(Box::new(Joining {
        inner: Kernel {
            kinds: vec![],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[])))),
            vlans: vlans.clone(),
            masters: vec![],
            l3: vec![],
        },
        master_mac: master_mac.clone(),
    }));
    let secondaries = |events: Vec<Event>| -> Vec<String> {
        events
            .into_iter()
            .filter_map(|ev| match ev {
                Event::Msg(m) if m.starts_with("secondary mac") => Some(m),
                _ => None,
            })
            .collect()
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert!(
        secondaries(fake.drain_events()).is_empty(),
        "outside the bridge: no secondary"
    );
    let m = Mirror { routes: vec![] };
    e.refresh_placement(&m).expect("refresh");
    assert!(secondaries(fake.drain_events()).is_empty());
    assert!(
        e.vpp_holds("eth4", &[[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]], &[])
            .is_ok(),
        "its own MAC"
    );
    assert!(
        e.vpp_holds("eth4", &[BRIDGE_MAC], &[]).is_err(),
        "not the bridge's yet"
    );

    // The takeover: the trunk joins the bridge.
    *master_mac.lock().unwrap() = Some(BRIDGE_MAC);
    e.refresh_placement(&m).expect("refresh");
    assert_eq!(
        secondaries(fake.drain_events()),
        vec![
            format!("secondary mac if={ASSIGNED_INDEX} mac=02:00:00:00:b0:01 add=1"),
            format!("secondary mac if={ASSIGNED_INDEX} mac=02:00:00:00:b0:02 add=1"),
        ],
        "the VF accepts every receive MAC: the bridge's and a VLAN device's"
    );
    assert!(e.vpp_holds("eth4", &[BRIDGE_MAC, VLAN_L3_MAC], &[]).is_ok());
    e.refresh_placement(&m).expect("refresh");
    assert!(
        secondaries(fake.drain_events()).is_empty(),
        "added once, not every pass"
    );
    assert!(
        e.vpp_holds("eth4", &[BRIDGE_MAC], &[210]).is_err(),
        "and a diverted VLAN needs its subif"
    );
    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 210, false)]);
    e.refresh_placement(&m).expect("refresh");
    assert!(e.vpp_holds("eth4", &[BRIDGE_MAC], &[210]).is_ok());

    // A respawned VPP: attach adds it with the port's setup.
    e.on_process_gone();
    let _ = fake.drain_events();
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("re-attach");
    assert!(
        secondaries(fake.drain_events())
            .iter()
            .any(|s| s.contains("mac=02:00:00:00:b0:01")),
        "a fresh attach accepts the bridge MAC too"
    );
}

/// A `v6-divert` VLAN that arrives on a trunk is held as not ready while
/// VPP refuses IPv6 on its subinterface: the re-plan that would divert
/// IPv6 to it waits, and the refusal is retried rather than failing the
/// pass (review finding).
#[test]
fn a_new_vlan_without_ip6_is_not_ready_for_a_v6_divert_plan() {
    static REFUSE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::default()));
    let master_mac = std::sync::Arc::new(std::sync::Mutex::new(None));
    let fake = Fake::start_behaving(
        "vlan-ip6-refused",
        Behaviour {
            refuse_ip6_enable: Some(&REFUSE),
            ..Default::default()
        },
    );
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_topology(Box::new(Joining {
        inner: Kernel {
            kinds: vec![],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[])))),
            vlans: vlans.clone(),
            masters: vec![],
            l3: vec![],
        },
        master_mac: master_mac.clone(),
    }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let m = Mirror { routes: vec![] };
    e.refresh_placement(&m).expect("refresh");

    // The takeover, with VPP refusing IPv6 on the new subif.
    REFUSE.store(true, std::sync::atomic::Ordering::SeqCst);
    *master_mac.lock().unwrap() = Some(BRIDGE_MAC);
    *vlans.lock().unwrap() = PortVlans::from_entries([("eth4".to_string(), 210, false)]);
    e.refresh_placement(&m)
        .expect("a refusal is retried, not a failed pass");
    let why = e
        .vpp_holds("eth4", &[BRIDGE_MAC, VLAN_L3_MAC], &[210])
        .expect_err("the subif exists but has no IPv6");
    assert!(why.contains("IPv6 is not enabled"), "{why}");

    // VPP takes it at the next pass: ready.
    REFUSE.store(false, std::sync::atomic::Ordering::SeqCst);
    e.refresh_placement(&m).expect("retry");
    assert!(e
        .vpp_holds("eth4", &[BRIDGE_MAC, VLAN_L3_MAC], &[210])
        .is_ok());
}

/// A neighbour on the port's UNTAGGED VLAN (br0 over switch0.1 on a UniFi
/// box) is programmed on the VF itself, not on a tagged subif.
#[test]
fn an_untagged_vlan_neighbour_lands_on_the_vf() {
    const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x88];
    struct Src;
    impl RouteSource for Src {
        fn for_each_route(&self, _visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), "br0", HOST);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }
    let fake = Fake::start("untagged");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_topology(Box::new(Kernel {
        kinds: vec![("br0", bridge_vlan(1))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1, HOST, "eth4")])))),
        vlans: std::sync::Arc::new(std::sync::Mutex::new(PortVlans::from_entries([(
            "eth4".to_string(),
            1,
            true,
        )]))),
        masters: vec![("eth4", "switch0")],
        l3: vec![],
    }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&Src);
    e.program_neighbours(&Src).expect("neighbours");
    let events = fake.drain_events();
    assert!(
        events.iter().any(
            |ev| matches!(ev, Event::Neighbour { sw_if_index, mac, is_add: true, .. }
            if *sw_if_index == ASSIGNED_INDEX && *mac == HOST)
        ),
        "on the VF's own index, untagged: {events:?}"
    );
    assert!(e.unplaced_neighbours().is_empty());
}

/// A kernel whose only fact is a port MTU the test can change.
struct MtuKernel(std::sync::Arc<std::sync::Mutex<Option<u32>>>);

impl Topology for MtuKernel {
    fn classify(&self, _dev: &str) -> Result<Option<DevKind>, String> {
        Ok(Some(DevKind::Plain))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        Ok(FdbSnapshot::default())
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Ok(PortVlans::default())
    }
    fn mtu(&self, _dev: &str) -> Option<u32> {
        *self.0.lock().unwrap()
    }
    fn master_of(&self, _port: &str) -> Option<String> {
        None
    }
    fn bridge_l3(&self, _bridge: &str, _vid: u16) -> Option<BridgeL3> {
        None
    }
}

/// Every attach sends the kernel's MTU as it is at that attach, not as
/// it was at bring-up: the supervisor re-attaches every VPP it restarts,
/// and an MTU changed in between must reach the new one (review
/// finding). An unreadable MTU keeps the last value.
#[test]
fn each_attach_sends_the_current_kernel_mtu() {
    let fake = Fake::start("mtu-refresh");
    let mtu = std::sync::Arc::new(std::sync::Mutex::new(Some(1500)));
    let mut e = engine_for(&fake)
        .with_topology(Box::new(MtuKernel(mtu.clone())))
        .with_recorded_indices(vec![("eth4".into(), 3)]);
    assert!(e.api_ready());
    let sent = |fake: &Fake| -> Vec<String> {
        fake.drain_events()
            .into_iter()
            .filter_map(|ev| match ev {
                Event::Msg(m) if m.starts_with("mtu ") => Some(m),
                _ => None,
            })
            .collect()
    };

    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(sent(&fake), vec!["mtu if=3 l3=1500".to_string()]);

    *mtu.lock().unwrap() = Some(9000);
    e.attach_devices(AttachMode::Adopted).expect("re-attach");
    assert_eq!(sent(&fake), vec!["mtu if=3 l3=9000".to_string()]);

    *mtu.lock().unwrap() = None;
    e.attach_devices(AttachMode::Adopted).expect("re-attach");
    assert_eq!(sent(&fake), vec!["mtu if=3 l3=9000".to_string()]);
}

/// An eth4 member engine for the untagged-VLAN tests, over `kernel`.
fn untagged_engine(fake: &Fake, kernel: Kernel) -> ConvergenceEngine {
    ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_trunk_ports(vec!["eth4".into()])
    .with_topology(Box::new(kernel))
}

/// A VLAN that stops being untagged on the neighbour's port leaves it no
/// interface. Its routes are re-queued to go unresolvable, and its
/// adjacency on the VF is retired once they have — not left forwarding
/// onto a VLAN the port no longer sends bare (review finding).
#[test]
fn a_neighbour_whose_untagged_vlan_goes_is_retired() {
    use std::cell::RefCell;
    const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x88];
    let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    struct Src {
        requeued: RefCell<Vec<IpAddr>>,
    }
    impl RouteSource for Src {
        fn for_each_route(&self, _visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), "br0", HOST);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.requeued.borrow_mut().extend_from_slice(nexthops);
        }
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::from_entries([(
        "eth4".to_string(),
        1,
        true,
    )])));
    let fake = Fake::start("untagged-gone");
    let mut e = untagged_engine(
        &fake,
        Kernel {
            kinds: vec![("br0", bridge_vlan(1))],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1, HOST, "eth4")])))),
            vlans: vlans.clone(),
            masters: vec![("eth4", "switch0")],
            l3: vec![],
        },
    );
    let src = Src {
        requeued: RefCell::new(Vec::new()),
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    let _ = fake.drain_events();

    // VLAN 1 leaves eth4 altogether; the FDB entry ages out with it.
    *vlans.lock().unwrap() = PortVlans::default();
    assert_eq!(e.refresh_placement(&src).expect("refresh"), 1);
    assert_eq!(*src.requeued.borrow(), vec![host]);
    // Once, not on every pass.
    src.requeued.borrow_mut().clear();
    assert_eq!(e.refresh_placement(&src).expect("refresh"), 0);

    e.settle_moves().expect("settle");
    let events = fake.drain_events();
    assert!(
        events.iter().any(
            |ev| matches!(ev, Event::Neighbour { sw_if_index, is_add: false, .. }
            if *sw_if_index == ASSIGNED_INDEX)
        ),
        "the VF adjacency is retired: {events:?}"
    );
}

/// A `local-route` on a trunk's untagged VLAN lands on the VF: the
/// bridge sends that VLAN bare, so there is no subif to put it on, and
/// attach must not fail looking for one (review finding).
#[test]
fn a_local_route_on_an_untagged_vlan_lands_on_the_vf() {
    const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x88];
    let fake = Fake::start("untagged-local-route");
    let mut e = untagged_engine(
        &fake,
        Kernel {
            kinds: vec![("br0", bridge_vlan(1))],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1, HOST, "eth4")])))),
            vlans: std::sync::Arc::new(std::sync::Mutex::new(PortVlans::from_entries([(
                "eth4".to_string(),
                1,
                true,
            )]))),
            masters: vec![("eth4", "switch0")],
            l3: vec![],
        },
    )
    .with_local_routes(vec![LocalRoute {
        prefix: LocalRoutePrefix::V4(packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            prefix_len: 24,
        }),
        port: "eth4".into(),
        vlan: 1,
        kernel_dev: "br0".into(),
    }]);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let routes: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 1, "{routes:?}");
    assert_eq!((routes[0].addr, routes[0].len), ([192, 0, 2, 0], 24));
    assert_eq!(routes[0].path_indices, vec![ASSIGNED_INDEX]);
}

/// A kernel whose FDB reads but whose port-VLAN table does not.
struct VlansFailKernel;

impl Topology for VlansFailKernel {
    fn classify(&self, _dev: &str) -> Result<Option<DevKind>, String> {
        Ok(Some(DevKind::Plain))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        Ok(FdbSnapshot::default())
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Err("netlink recv: timed out".into())
    }
    fn master_of(&self, _port: &str) -> Option<String> {
        None
    }
    fn bridge_l3(&self, _bridge: &str, _vid: u16) -> Option<BridgeL3> {
        None
    }
}

/// The two tables are read separately, so a good FDB read must not hide
/// an unreadable VLAN table: `vlans all` stops following the switch
/// while it lasts, and health has to say so (review finding).
#[test]
fn an_unreadable_vlan_table_is_reported_despite_a_good_fdb() {
    let fake = Fake::start("vlans-fail");
    let mut e = engine_for(&fake).with_topology(Box::new(VlansFailKernel));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.refresh_placement(&Mirror { routes: vec![] })
        .expect("refresh");
    assert_eq!(
        e.fdb_unreadable().as_deref(),
        Some("port VLANs: netlink recv: timed out")
    );
}

fn msgs_of(events: &[Event]) -> Vec<String> {
    events
        .iter()
        .filter_map(|ev| match ev {
            Event::Msg(m) => Some(m.clone()),
            _ => None,
        })
        .collect()
}

/// A source with one fixed bridged neighbour and no routes.
struct OneNeighbour {
    nh: IpAddr,
    dev: &'static str,
    mac: [u8; 6],
}

impl RouteSource for OneNeighbour {
    fn for_each_route(&self, _visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(self.nh, self.dev, self.mac);
    }
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("static source")
    }
    fn route_count(&self) -> u64 {
        0
    }
    fn change_seq(&self) -> u64 {
        0
    }
}

/// A bridged VLAN a port sends UNTAGGED joins the domain with the VF
/// itself, bare — so a neighbour behind that port is pinned to the VF and
/// its frames still leave from the bridge's MAC through the BVI (review
/// finding: routed on the VF, they would leave from the port's). The VF
/// counts as the egress in use for the link gate. When the VLAN stops
/// being untagged there, the VF leaves the domain rather than flooding
/// the VLAN bare onto whatever the port's untagged VLAN is now, and the
/// pin goes with it — retried when VPP refuses the delete, not forgotten.
#[test]
fn an_untagged_port_is_a_bare_member_of_the_bridge_domain() {
    const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x88];
    let vlans = std::sync::Arc::new(std::sync::Mutex::new(PortVlans::from_entries([(
        "eth4".to_string(),
        1,
        true,
    )])));
    let fake = Fake::start_behaving(
        "untagged-member",
        Behaviour {
            reject_l2fib_deletes: 1,
            ..Default::default()
        },
    );
    let mut e = untagged_engine(
        &fake,
        Kernel {
            kinds: vec![("br0", bridge_vlan(1))],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(1, HOST, "eth4")])))),
            vlans: vlans.clone(),
            masters: vec![("eth4", "switch0")],
            l3: vec![("switch0", 1, BRIDGE_MAC)],
        },
    );
    let src = OneNeighbour {
        nh: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)),
        dev: "br0",
        mac: HOST,
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let attach = msgs_of(&fake.drain_events());
    assert!(
        attach.contains(&format!("l2 bridge if={ASSIGNED_INDEX} bd=1 type=0 shg=1")),
        "the VF joins bare: {attach:?}"
    );
    assert!(
        !attach
            .iter()
            .any(|m| m.starts_with(&format!("vtr if={ASSIGNED_INDEX} "))),
        "no tag to pop on an untagged member: {attach:?}"
    );

    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    let events = fake.drain_events();
    assert!(
        events.iter().any(
            |ev| matches!(ev, Event::Neighbour { sw_if_index, is_add: true, .. }
            if *sw_if_index == BVI_BASE)
        ),
        "the neighbour sits on the BVI: {events:?}"
    );
    let m = msgs_of(&events);
    assert!(
        m.contains(&format!(
            "l2fib add bd=1 mac=88 if={ASSIGNED_INDEX} static=true"
        )),
        "pinned to the VF: {m:?}"
    );
    assert!(e.port_links()[0].in_use, "the VF is the egress in use");

    // VLAN 1 stops being untagged on eth4.
    *vlans.lock().unwrap() = PortVlans::default();
    e.refresh_placement(&src)
        .expect_err("VPP refuses the pin's delete");
    let m = msgs_of(&fake.drain_events());
    assert!(
        m.contains(&format!("l2 leave if={ASSIGNED_INDEX} bd=1")),
        "the VF leaves the domain: {m:?}"
    );
    e.refresh_placement(&src).expect("retry");
    let m = msgs_of(&fake.drain_events());
    assert!(
        m.contains(&format!(
            "l2fib del bd=1 mac=88 if={ASSIGNED_INDEX} static=true"
        )),
        "the refused delete is retried: {m:?}"
    );
    e.refresh_placement(&src).expect("settled");
    assert!(
        !msgs_of(&fake.drain_events())
            .iter()
            .any(|m| m.starts_with("l2")),
        "nothing more once settled"
    );
}

/// A surviving VPP's bridge domain can hold members and static MACs a
/// previous daemon left. Adoption takes out the members this view does
/// not want, and the resync withdraws the static entries its books do
/// not hold — nothing else would ever remove them (review finding).
#[test]
fn a_surviving_domains_strays_are_withdrawn() {
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x55];
    const STALE: [u8; 6] = [0x02, 0, 0, 0, 0, 0xab];
    let fake = Fake::start_behaving(
        "bd-strays",
        Behaviour {
            existing_l2fib: &[(3998, PEER, SUBIF_BASE), (3998, STALE, SUBIF_BASE)],
            existing_bd_members: &[(3998, SUBIF_BASE), (3998, 999)],
            ..Default::default()
        },
    );
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![3998],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_topology(Box::new(Kernel {
        kinds: vec![("br3998", bridge_vlan(3998))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(3998, PEER, "eth4")])))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 3998, BRIDGE_MAC)],
    }));
    let src = OneNeighbour {
        nh: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
        dev: "br3998",
        mac: PEER,
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let m = msgs_of(&fake.drain_events());
    assert!(m.contains(&"l2 leave if=999 bd=3998".to_string()), "{m:?}");
    assert!(
        !m.contains(&format!("l2 leave if={SUBIF_BASE} bd=3998")),
        "a wanted member stays: {m:?}"
    );

    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    let m = msgs_of(&fake.drain_events());
    assert!(
        m.contains(&format!(
            "l2fib del bd=3998 mac=ab if={SUBIF_BASE} static=true"
        )),
        "the stale MAC is withdrawn: {m:?}"
    );
    assert!(
        !m.iter()
            .any(|x| x.starts_with("l2fib del") && x.contains("mac=55")),
        "the peer's pin is ours and stays: {m:?}"
    );
}

/// A neighbour delta that moves a nexthop onto another bridged VLAN is
/// pinned in the new domain only by a placement on THAT VLAN. Before the
/// device map moved, the old VLAN's port was used, pinning the MAC in the
/// new domain where the FDB had never seen it (review finding).
#[test]
fn a_neighbour_moved_between_vlans_floods_until_placed_there() {
    const PEER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x55];
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
    let fake = Fake::start("vlan-move");
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![3998, 3999],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_topology(Box::new(Kernel {
        kinds: vec![("br3998", bridge_vlan(3998)), ("br3999", bridge_vlan(3999))],
        fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(3998, PEER, "eth4")])))),
        vlans: Default::default(),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 3998, BRIDGE_MAC), ("switch0", 3999, BRIDGE_MAC)],
    }));
    let src = OneNeighbour {
        nh: peer,
        dev: "br3998",
        mac: PEER,
    };
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    assert!(msgs_of(&fake.drain_events()).contains(&format!(
        "l2fib add bd=3998 mac=55 if={SUBIF_BASE} static=true"
    )));

    let moved = QueuedSource::with(packetframe_vpp_offload::engine::SourceChanges {
        neighbours: vec![(peer, Some(("br3999".into(), PEER)))],
        routes: Vec::new(),
    });
    e.apply_changes(&moved, 64).expect("delta");
    let m = msgs_of(&fake.drain_events());
    assert!(
        !m.iter().any(|x| x.starts_with("l2fib add bd=3999")),
        "not pinned where the FDB has never seen it: {m:?}"
    );
    assert!(
        m.contains(&format!(
            "l2fib del bd=3998 mac=55 if={SUBIF_BASE} static=true"
        )),
        "the old domain's pin goes: {m:?}"
    );
}

/// A surviving VPP's BVI whose MAC is no longer the kernel bridge's is
/// re-asserted — and read back — rather than reused as it stands: the
/// whole point of the BVI is the bridge's MAC on the wire (review
/// finding). One already right is left alone.
#[test]
fn an_adopted_bvi_takes_the_bridges_current_mac() {
    const OLD: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x99];
    for (tag, held, expect_set) in [
        ("bvi-stale-mac", OLD, true),
        ("bvi-same-mac", BRIDGE_MAC, false),
    ] {
        let fake = Fake::start_behaving(
            tag,
            Behaviour {
                existing_bvi: Some((3998, 250, held)),
                ..Default::default()
            },
        );
        let mut e = ConvergenceEngine::new(
            &fake.path,
            vec![PortAttach {
                port: "eth4".into(),
                pci_addr: "0002:07:00.1".into(),
                port_id: 0,
                num_rx_queues: 1,
                pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                accept_macs: vec![],
                mtu: None,
                vlans: vec![3998],
            }],
            vec!["eth4".into()],
            1_000_000,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        )
        .with_topology(Box::new(Kernel {
            kinds: vec![("br3998", bridge_vlan(3998))],
            fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(FdbSnapshot::default()))),
            vlans: Default::default(),
            masters: vec![("eth4", "switch0")],
            l3: vec![("switch0", 3998, BRIDGE_MAC)],
        }));
        assert!(e.api_ready());
        e.attach_devices(AttachMode::Fresh).expect("attach");
        let m = msgs_of(&fake.drain_events());
        assert!(
            !m.iter().any(|x| x.starts_with("bvi loop3998")),
            "{tag}: reused, not recreated: {m:?}"
        );
        let set = format!("set mac if=250 mac={:02x}", BRIDGE_MAC[5]);
        assert_eq!(m.contains(&set), expect_set, "{tag}: {m:?}");
    }
}

/// A source whose routes each carry their own next hops, and whose delta
/// batches the test queues by hand.
struct NexthopSource {
    routes: Vec<(IpPrefix, Vec<IpAddr>)>,
    queue: std::sync::Mutex<Vec<packetframe_vpp_offload::engine::SourceChanges>>,
}

impl RouteSource for NexthopSource {
    fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
        self.queue.lock().unwrap().insert(0, changes);
    }
    fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
        self.queue.lock().unwrap().pop().unwrap_or_default()
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for (p, nhs) in &self.routes {
            visit(*p, nhs);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(nh(), "eth4", MAC);
    }
    fn route_count(&self) -> u64 {
        self.routes.len() as u64
    }
    fn change_seq(&self) -> u64 {
        0
    }
}

fn pfx(a: [u8; 4], len: u8) -> packetframe_common::config::Ipv4Prefix {
    packetframe_common::config::Ipv4Prefix {
        addr: Ipv4Addr::from(a),
        prefix_len: len,
    }
}

/// A routing daemon feeding packetframe over iBGP sends what it
/// originates — `redistribute connected` — with its own session address
/// as NEXT_HOP. The kernel delivers those; VPP never has an adjacency for
/// its own host. A connected subnet stays out of VPP and out of the
/// unresolvable count, which otherwise blocks the first steer forever;
/// one that changes to or from the router as next hop moves in or out,
/// withdrawn on the way out.
///
/// A self next hop alone is not enough: under `next-hop-self` a transit
/// route carries it too, and must stay unresolvable rather than be
/// withdrawn from VPP. And a connected subnet with no covering
/// `steer-exempt` blocks the first steer, since steered traffic for it
/// would find no route in VPP.
#[test]
fn connected_subnets_via_the_router_itself_stay_out_of_vpp() {
    let own = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let fake = Fake::start("self-nexthop");
    let mut e =
        engine_for(&fake).with_self_networks([pfx([198, 51, 100, 1], 30), pfx([10, 66, 1, 1], 24)]);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let connected = v4(66, 1);
    let src = NexthopSource {
        routes: vec![
            (v4(0, 0), vec![nh()]),
            (connected, vec![own]),
            // Transit, rewritten by next-hop-self: not a connected subnet.
            (v4(77, 0), vec![own]),
        ],
        queue: Default::default(),
    };
    let plan = e.begin_resync(&src);
    assert_eq!((plan.upserts, plan.kernel_delivered), (2, 1), "{plan:?}");
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 1);
    assert_eq!(
        e.counts().unresolvable,
        1,
        "only the next-hop-self transit route is unresolvable; the connected subnet is not"
    );
    assert_eq!(e.kernel_delivered_routes(), 1);
    let installed: Vec<WireRoute> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            Event::Route(r) if r.is_add => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        installed
            .iter()
            .all(|r| (r.addr, r.len) != ([10, 66, 1, 0], 24)),
        "the connected subnet never reaches VPP: {installed:?}"
    );

    // The transit route withdrawn, so only the exemption gate is left.
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(v4(77, 0), None)],
        });
    e.apply_changes(&src, 64).expect("delta");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 0);
    assert_eq!(e.counts().unexempted_local, 1);
    assert!(
        e.counts().blocks_first_steer(),
        "a connected subnet VPP lacks, with no steer-exempt, must block the first steer"
    );
    // A gateway /32 does not cover the subnet.
    e.set_steer_exempts(vec![pfx([10, 66, 1, 1], 32)]);
    assert!(e.counts().blocks_first_steer());
    e.set_steer_exempts(vec![pfx([10, 66, 1, 1], 32), pfx([10, 66, 0, 0], 16)]);
    assert_eq!(e.counts().unexempted_local, 0);
    assert!(!e.counts().blocks_first_steer(), "{:?}", e.counts());

    // The connected subnet learned through a real next hop: installed.
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(connected, Some(vec![nh()]))],
        });
    e.apply_changes(&src, 64).expect("delta");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 2);
    assert_eq!(e.kernel_delivered_routes(), 0);
    let _ = fake.drain_events();

    // And back via the router itself: withdrawn.
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(connected, Some(vec![own]))],
        });
    e.apply_changes(&src, 64).expect("delta");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 1);
    assert_eq!(e.kernel_delivered_routes(), 1);
    assert!(fake.drain_events().iter().any(
        |ev| matches!(ev, Event::Route(r) if !r.is_add && (r.addr, r.len) == ([10, 66, 1, 0], 24))
    ));
}

/// A reply that outruns the socket deadline — a starved VPP, as the
/// client sees it — surfaces from the attach as the API LOST, not as a
/// refusal; the socket that may still owe the late reply is gone; and
/// the same step, resumed over a fresh connection, completes.
///
/// A real `EAGAIN` from the real transport, not a classified string:
/// this is the leg the supervision tests fake. Steered, so the deadline
/// is the published 1.5 s and the stall costs this test that much.
#[test]
fn a_reply_that_outruns_the_socket_deadline_is_a_lost_api_and_the_attach_resumes() {
    let fake = Fake::start_behaving(
        "attach-stall",
        Behaviour {
            stall_on: Some(("dev_attach", 0)),
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    e.set_steered(true);
    assert!(e.api_ready(), "handshake");

    let err = e
        .attach_devices(AttachMode::Fresh)
        .expect_err("the reply never comes");
    assert!(
        err.api_lost(),
        "a socket deadline is the API lost, not VPP refusing: {err}"
    );
    assert!(err.to_string().contains("socket I/O"), "{err}");
    assert!(
        !e.is_connected(),
        "a socket that may still owe a late reply must not be reused"
    );

    assert!(e.api_ready(), "the reconnect");
    e.attach_devices(AttachMode::Fresh)
        .expect("the resumed attach completes");
    assert_eq!(
        e.attached_indices(),
        vec![("eth4".to_string(), ASSIGNED_INDEX)]
    );
}

/// The adoption dump is all or nothing across families.
///
/// Adopting as it went, a timeout on the v6 dump left the v4 half in the
/// ledger — and `adopt_vpp_fib` no-ops on a populated ledger, so the
/// resumed `StartResync` would read `0`, take it for an empty FIB and
/// run the diff at once: no deferral for a still-loading source, v4
/// withdrawn against it, v6 never adopted.
#[test]
fn an_adoption_dump_that_times_out_part_way_adopts_nothing() {
    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([203, 0, 113, 0], 24, ASSIGNED_INDEX, true),
        ([198, 51, 100, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "adopt-stall",
        Behaviour {
            existing_routes: EXISTING,
            // The second dump: v6, after v4 has answered in full.
            stall_on: Some(("ip_route_dump", 1)),
            ..Default::default()
        },
    );
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec!["eth4".into()],
        1_000_000,
        FamilyPolicy::Both,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    e.set_steered(true);
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");

    let err = e.adopt_vpp_fib().expect_err("the v6 dump never answers");
    assert!(err.api_lost(), "{err}");
    assert_eq!(
        e.counts().installed,
        0,
        "the v4 half must not be adopted on its own"
    );

    assert!(e.api_ready(), "the reconnect");
    let adopted = e.adopt_vpp_fib().expect("the resumed dump");
    assert!(
        adopted > 0,
        "the resume must adopt, not report an empty FIB and diff undeferred"
    );
    assert_eq!(e.counts().installed, 2);
}

/// A verify that loses the API keeps the engine in its verify phase, so
/// the reconnect and the probe that must answer before the resume run
/// under the CONVERGENCE socket deadline — the one the detector applies
/// while the supervisor is still verifying — and not the steady 1.5 s.
///
/// Clearing the phase on the transport error recreated, one step later,
/// the deadline mismatch that timed out the adoption dump on a starved
/// host (review finding, PR #272). Steered here only so the stall costs
/// the published 1.5 s; the phase, not the budget, is what is asserted.
#[test]
fn a_verify_that_loses_the_api_keeps_the_convergence_deadline_for_its_retry() {
    use packetframe_vpp_offload::engine::Phase;

    let fake = Fake::start_behaving(
        "verify-stall",
        Behaviour {
            stall_on: Some(("ip_route_lookup", 0)),
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    e.set_steered(true);
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&mirror(4));
    drain_to_empty(&mut e);

    let err = e.run_verify().expect_err("the lookup never answers");
    assert!(err.api_lost(), "{err}");
    assert_eq!(
        e.phase(),
        Some(Phase::Verify),
        "the convergence deadline must outlive the lost verify"
    );
    assert!(e.last_verify().is_none(), "and it is still not a verdict");

    assert!(e.api_ready(), "the reconnect");
    let v = e.run_verify().expect("the resumed verify");
    assert!(v.outcome.passed(), "{}", v.outcome.summary());
    assert_eq!(e.phase(), None, "a verify that completes ends the phase");
}

/// What reached VPP in each phase of [`dual_stack_ix`]: the neighbour
/// ops as `(address, is_add)`, the L2FIB messages, and what the placement
/// refresh handed back for re-programming.
struct DualStackRun {
    resync: Vec<(IpAddr, bool)>,
    resync_l2fib: Vec<String>,
    unplaced: Vec<IpAddr>,
    installed: u64,
    unresolvable: u64,
    placement: Vec<(IpAddr, bool)>,
    requeued: Vec<IpAddr>,
    delta: Vec<(IpAddr, bool)>,
    delta_l2fib: Vec<String>,
}

const DS_A4: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
const DS_A4_LATE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 51));
const DS_A4_DELTA: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 52));
const DS_B4: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
const DS_A6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x50));
const DS_B6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x60));
const DS_B6_DELTA: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x61));
const DS_MAC_A4: [u8; 6] = [0x02, 0, 0, 0, 0, 0x88];
const DS_MAC_A4_LATE: [u8; 6] = [0x02, 0, 0, 0, 0, 0x8a];
const DS_MAC_A6: [u8; 6] = [0x02, 0, 0, 0, 0, 0x89];
const DS_MAC_B4: [u8; 6] = [0x02, 0, 0, 0, 0, 0x55];
/// A MAC only v6 neighbours use, so an L2FIB entry for it can only have
/// been pinned on a v6 neighbour's behalf.
const DS_MAC_V6_ONLY: [u8; 6] = [0x02, 0, 0, 0, 0, 0x77];

/// One dual-stack IX box through every door a neighbour enters by: the
/// resync walk, a placement refresh, and a delta batch.
///
/// One trunk, `eth4`, sends VLAN 1 untagged (`br0`: a neighbour there is
/// reached through the VF once the FDB places it) and carries 3998 tagged
/// with a BVI (`br3998`: neighbours sit on the BVI, and their MACs are
/// L2FIB entries). Each VLAN has v4 and v6 neighbours, and every v6 path
/// a neighbour send or an L2FIB pin can take is exercised:
///
/// - resync: `DS_B6` on the BVI (sent regardless of placement, and its
///   v6-only MAC pinned);
/// - placement: `DS_A6`, which the FDB first learns between the resync
///   and the refresh, and so is programmed there for the first time
///   (alongside its v4 twin `DS_A4_LATE`, the control);
/// - delta: a MAC change for `DS_A6`, a new v6 neighbour on the BVI, and
///   the loss of `DS_B6` (alongside a new v4 neighbour, the control).
fn dual_stack_ix(tag: &str, families: FamilyPolicy) -> DualStackRun {
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::cell::RefCell;

    struct Ix {
        deltas: RefCell<Vec<SourceChanges>>,
        requeued: RefCell<Vec<IpAddr>>,
    }
    impl RouteSource for Ix {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            visit(
                IpPrefix::V4 {
                    addr: [203, 0, 113, 0],
                    prefix_len: 25,
                },
                &[DS_A4],
            );
            visit(
                IpPrefix::V4 {
                    addr: [203, 0, 113, 128],
                    prefix_len: 25,
                },
                &[DS_B4],
            );
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(DS_A4, "br0", DS_MAC_A4);
            visit(DS_A4_LATE, "br0", DS_MAC_A4_LATE);
            visit(DS_A6, "br0", DS_MAC_A6);
            visit(DS_B4, "br3998", DS_MAC_B4);
            visit(DS_B6, "br3998", DS_MAC_V6_ONLY);
        }
        fn drain_changes(&self, _max: usize) -> SourceChanges {
            self.deltas.borrow_mut().pop().unwrap_or_default()
        }
        fn requeue(&self, changes: SourceChanges) {
            self.deltas.borrow_mut().push(changes);
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.requeued.borrow_mut().extend_from_slice(nexthops);
        }
        fn route_count(&self) -> u64 {
            2
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    let neighbour_ops = |events: &[Event]| -> Vec<(IpAddr, bool)> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Neighbour { ip, is_add, .. } => Some((*ip, *is_add)),
                _ => None,
            })
            .collect()
    };
    let l2fib = |events: &[Event]| -> Vec<String> {
        events
            .iter()
            .filter_map(|ev| match ev {
                Event::Msg(m) if m.starts_with("l2fib") => Some(m.clone()),
                _ => None,
            })
            .collect()
    };

    let fdb = std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[
        (1, DS_MAC_A4, "eth4"),
        (3998, DS_MAC_B4, "eth4"),
        (3998, DS_MAC_V6_ONLY, "eth4"),
    ]))));
    let fake = Fake::start(tag);
    let mut e = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: "eth4".into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![3998],
        }],
        vec!["eth4".into()],
        1_000_000,
        families,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_topology(Box::new(Kernel {
        kinds: vec![("br0", bridge_vlan(1)), ("br3998", bridge_vlan(3998))],
        fdb: fdb.clone(),
        vlans: std::sync::Arc::new(std::sync::Mutex::new(PortVlans::from_entries([
            ("eth4".to_string(), 1, true),
            ("eth4".to_string(), 3998, false),
        ]))),
        masters: vec![("eth4", "switch0")],
        l3: vec![("switch0", 3998, BRIDGE_MAC)],
    }));
    let src = Ix {
        deltas: RefCell::new(vec![SourceChanges {
            neighbours: vec![
                (DS_A6, Some(("br0".into(), [0x02, 0, 0, 0, 0, 0x8b]))),
                (DS_B6_DELTA, Some(("br3998".into(), DS_MAC_V6_ONLY))),
                (DS_B6, None),
                (DS_A4_DELTA, Some(("br3998".into(), DS_MAC_B4))),
            ],
            routes: Vec::new(),
        }]),
        requeued: RefCell::new(Vec::new()),
    };
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let _ = fake.drain_events();

    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    let events = fake.drain_events();
    let mut unplaced: Vec<IpAddr> = e.unplaced_neighbours().into_iter().map(|u| u.0).collect();
    unplaced.sort();
    let (installed, unresolvable) = (e.counts().installed, e.counts().unresolvable);
    let (resync, resync_l2fib) = (neighbour_ops(&events), l2fib(&events));

    // The FDB learns the two br0 hosts it had not seen.
    *fdb.lock().unwrap() = Ok(fdb_with(&[
        (1, DS_MAC_A4, "eth4"),
        (1, DS_MAC_A4_LATE, "eth4"),
        (1, DS_MAC_A6, "eth4"),
        (3998, DS_MAC_B4, "eth4"),
        (3998, DS_MAC_V6_ONLY, "eth4"),
    ]));
    e.refresh_placement(&src).expect("placement refresh");
    let placement = neighbour_ops(&fake.drain_events());
    let requeued = src.requeued.take();

    e.apply_changes(&src, 64).expect("the delta batch applies");
    let events = fake.drain_events();

    DualStackRun {
        resync,
        resync_l2fib,
        unplaced,
        installed,
        unresolvable,
        placement,
        requeued,
        delta: neighbour_ops(&events),
        delta_l2fib: l2fib(&events),
    }
}

/// Under `V4Only`, no IPv6 neighbour reaches VPP — not at resync, not on
/// a placement change, not as a delta — and none is pinned in the L2FIB.
///
/// VPP carries no v6 route and can be steered no v6 packet, so a v6
/// adjacency there serves nothing, and it was worse than useless: the
/// neighbour dump asks only about carried families, so the "VPP already
/// holds it" skip never saw a v6 entry and every resync re-added all of
/// them blind, each a worker-barrier walk. An IX LAN carries several
/// hundred. A `detach --keep-vpp` restart over a steered, adopted VPP
/// lost 15% of probes for about two minutes to exactly that.
///
/// The v4 twin of every v6 case is the control: v4 is unchanged.
#[test]
fn under_v4_only_no_v6_neighbour_reaches_vpp_through_any_door() {
    let run = dual_stack_ix("ds-v4only", FamilyPolicy::V4Only);

    assert_eq!(
        run.resync,
        vec![(DS_A4, true), (DS_B4, true)],
        "the resync programs the v4 neighbours and only them (DS_A4_LATE is \
         not placed yet)"
    );
    assert!(
        run.resync_l2fib
            .iter()
            .any(|m| m.starts_with("l2fib add") && m.contains("mac=55")),
        "the v4 peer's MAC is pinned: {:?}",
        run.resync_l2fib
    );
    assert!(
        !run.resync_l2fib.iter().any(|m| m.contains("mac=77")),
        "a MAC only a v6 neighbour uses is never pinned: {:?}",
        run.resync_l2fib
    );
    assert_eq!(
        run.unplaced,
        vec![DS_A4_LATE],
        "the unplaced gauge counts the v4 host the FDB has not seen, and no v6 one"
    );
    assert_eq!((run.installed, run.unresolvable), (2, 0), "v4 converges");

    assert_eq!(
        run.placement,
        vec![(DS_A4_LATE, true)],
        "first placement programs the v4 host and not its v6 neighbour"
    );
    assert_eq!(
        run.requeued,
        vec![DS_A4_LATE],
        "nor re-queues routes via it"
    );

    assert_eq!(
        run.delta,
        vec![(DS_A4_DELTA, true)],
        "the delta programs its v4 neighbour; the v6 change, add and loss \
         send nothing — the loss included, because nothing ever claimed it"
    );
    assert!(
        !run.delta_l2fib.iter().any(|m| m.contains("mac=77")),
        "{:?}",
        run.delta_l2fib
    );
}

/// Under `Both` — tests only today, the planned v6 work tomorrow — the
/// very same run programs the v6 neighbours through every door: the
/// filter follows the policy, it is not a hardcoded `is_ipv4()`.
#[test]
fn under_both_families_v6_neighbours_are_still_programmed() {
    let run = dual_stack_ix("ds-both", FamilyPolicy::Both);

    assert!(
        run.resync.contains(&(DS_B6, true)),
        "the v6 BVI neighbour at resync: {:?}",
        run.resync
    );
    assert!(
        run.resync_l2fib
            .iter()
            .any(|m| m.starts_with("l2fib add") && m.contains("mac=77")),
        "and its MAC pinned: {:?}",
        run.resync_l2fib
    );
    assert_eq!(run.unplaced, vec![DS_A4_LATE, DS_A6]);
    assert_eq!((run.installed, run.unresolvable), (2, 0));
    assert!(
        run.placement.contains(&(DS_A6, true)) && run.requeued.contains(&DS_A6),
        "the v6 host on first placement: {:?} / {:?}",
        run.placement,
        run.requeued
    );
    for op in [(DS_A6, true), (DS_B6_DELTA, true), (DS_B6, false)] {
        assert!(run.delta.contains(&op), "{op:?} in {:?}", run.delta);
    }
}

/// A v4 route through a v6 next hop (RFC 8950) under `V4Only` reads
/// **unresolvable**, and nothing reaches VPP for it.
///
/// The production feed cannot produce one — the BGP listener's OPEN does
/// not offer Extended Next Hop Encoding — so this pins what happens if
/// some other source ever does: the v6 neighbour is filtered, so the
/// route has no adjacency, and the honest classification is the loud one
/// (it blocks a first steer). Never a route installed through an
/// adjacency nobody programmed.
#[test]
fn a_v4_route_via_a_v6_next_hop_is_unresolvable_under_v4_only() {
    const V6_NH: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    struct Enhe;
    impl RouteSource for Enhe {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            visit(v4(0, 1), &[nh()]);
            visit(v4(0, 2), &[V6_NH]);
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(nh(), "eth4", MAC);
            visit(V6_NH, "eth4", [0x02, 0, 0, 0, 0, 0x66]);
        }
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("static source")
        }
        fn route_count(&self) -> u64 {
            2
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    let fake = Fake::start("enhe");
    let mut e = engine_for(&fake);
    assert!(e.api_ready(), "handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");
    e.begin_resync(&Enhe);
    assert_eq!(e.program_neighbours(&Enhe).expect("neighbours"), 1);
    drain_to_empty(&mut e);

    let events = fake.drain_events();
    assert!(
        events
            .iter()
            .all(|ev| !matches!(ev, Event::Neighbour { ip, .. } if ip.is_ipv6())),
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, Event::Route(r) if r.is_add && r.addr == [10, 0, 2, 0])),
        "nothing reaches VPP's FIB for the v6-next-hop route: {events:?}"
    );
    assert_eq!((e.counts().installed, e.counts().unresolvable), (1, 1));
    assert!(e.counts().blocks_first_steer(), "and it is loud");
}

/// A source with explicit neighbours, for the kernel-delivered and
/// unresolvable-naming tests: each route carries its next hops, each
/// neighbour its device.
struct Routed {
    routes: Vec<(IpPrefix, Vec<IpAddr>)>,
    neighbours: Vec<(IpAddr, &'static str)>,
}

impl RouteSource for Routed {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("this source hands nothing over, so nothing can come back")
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for (p, nhs) in &self.routes {
            visit(*p, nhs);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        for (ip, dev) in &self.neighbours {
            visit(*ip, dev, MAC);
        }
    }
    fn route_count(&self) -> u64 {
        self.routes.len() as u64
    }
    fn change_seq(&self) -> u64 {
        0
    }
}

fn host4(a: [u8; 4]) -> IpPrefix {
    IpPrefix::V4 {
        addr: a,
        prefix_len: 32,
    }
}

/// A kernel view whose FIB answers `fib_match` from a fixed table, for
/// shape 3 of the kernel-delivered rule. Devices are plain unless listed.
struct RoutingKernel {
    fib: Vec<(IpPrefix, packetframe_vpp_offload::topology::FibMatch)>,
    kinds: Vec<(&'static str, Option<DevKind>)>,
    masters: Vec<(&'static str, &'static str)>,
    lookups: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Topology for RoutingKernel {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        Ok(self
            .kinds
            .iter()
            .find(|(d, _)| *d == dev)
            .map_or(Some(DevKind::Plain), |(_, k)| k.clone()))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        Ok(FdbSnapshot::default())
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Ok(PortVlans::default())
    }
    fn master_of(&self, port: &str) -> Option<String> {
        self.masters
            .iter()
            .find(|(p, _)| *p == port)
            .map(|(_, b)| b.to_string())
    }
    fn bridge_l3(&self, _: &str, _: u16) -> Option<BridgeL3> {
        None
    }
    fn fib_match(
        &self,
        prefix: IpPrefix,
    ) -> Result<packetframe_vpp_offload::topology::FibMatch, String> {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.fib.iter().find(|(p, _)| *p == prefix).map_or(
            packetframe_vpp_offload::topology::FibMatch::NotExact,
            |(_, m)| m.clone(),
        ))
    }
}

/// The router's own session address, the next hop a routing daemon puts
/// on what it originates.
const OWN: [u8; 4] = [198, 51, 100, 1];

/// A /32 the router holds on a device with no connected subnet around it
/// — the shape a honeypot or dummy device produces — is the router's own
/// business, not an unresolvable route, whichever way the feed carries
/// it: via the router itself (what `redistribute connected` sends), or
/// via a next hop that reaches nothing in VPP. Either way it never enters
/// VPP and never counts as unresolvable; and since it is kernel-delivered,
/// it needs a `steer-exempt` before a first steer like any other.
///
/// What the reclassification must NEVER do is pull a route VPP can carry:
/// the same /32 learned through a neighbour on a member port stays
/// installed.
#[test]
fn a_local_host_address_on_a_device_vpp_does_not_know_is_kernel_delivered() {
    let own = IpAddr::V4(Ipv4Addr::from(OWN));
    let honeypot = [203, 0, 113, 5];
    let peer_nowhere = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let fake = Fake::start("local-host");
    let mut e = engine_for(&fake)
        // The session address in its /30, and the honeypot's bare /32.
        .with_self_networks([pfx(OWN, 30), pfx(honeypot, 32)]);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = Routed {
        routes: vec![
            (v4(0, 0), vec![nh()]),
            // As FRR's `redistribute connected` sends it.
            (host4(honeypot), vec![own]),
            // Another of the router's addresses (its session address as
            // a host route), through a next hop nothing has resolved.
            (host4(OWN), vec![peer_nowhere]),
        ],
        neighbours: vec![(nh(), "eth4")],
    };
    let plan = e.begin_resync(&src);
    assert_eq!((plan.upserts, plan.kernel_delivered), (1, 2), "{plan:?}");
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 1);
    assert_eq!(
        e.counts().unresolvable,
        0,
        "{:?}",
        e.unresolvable_named(false)
    );
    assert_eq!(e.kernel_delivered_routes(), 2);
    assert!(e.unresolvable_named(false).is_empty());
    assert_eq!(e.counts().unexempted_local, 2, "both need a steer-exempt");
    let v = e.run_verify().expect("verify");
    assert_eq!(v.outcome.unresolvable, 0, "{}", v.outcome.summary());

    // The same host route through a neighbour VPP reaches: installed,
    // because a route VPP can carry is never reclassified.
    let fake = Fake::start("local-host-reachable");
    let mut e = engine_for(&fake).with_self_networks([pfx(OWN, 30), pfx(honeypot, 32)]);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = Routed {
        routes: vec![(host4(OWN), vec![nh()])],
        neighbours: vec![(nh(), "eth4")],
    };
    let plan = e.begin_resync(&src);
    assert_eq!((plan.upserts, plan.kernel_delivered), (1, 0), "{plan:?}");
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().installed, 1);
}

/// A route via the router itself whose prefix lies in no subnet the router
/// is addressed on — a static /32 via a tunnel — is kernel-delivered when
/// the kernel's own FIB entry for exactly that prefix leaves through a
/// device VPP cannot reach. The same next hop on a TRANSIT route
/// (`next-hop-self`), whose kernel entry leaves through a member port,
/// stays unresolvable: the next hop alone proves nothing (#265's review
/// finding), and neither does a kernel answer for a different prefix, a
/// drop route, or a hop into a bridge a member port is enslaved to.
#[test]
fn a_route_via_the_router_the_kernel_carries_elsewhere_is_kernel_delivered() {
    use packetframe_vpp_offload::topology::FibMatch;
    let own = IpAddr::V4(Ipv4Addr::from(OWN));
    let tunnel_peer = host4([192, 0, 2, 200]);
    let transit = v4(77, 0);
    let blackholed = v4(88, 0);
    let elsewhere = v4(99, 0);
    let bridged = v4(66, 0);
    let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start("kernel-owned");
    let mut e = engine_for(&fake)
        .with_self_networks([pfx(OWN, 30)])
        .with_topology(Box::new(RoutingKernel {
            fib: vec![
                (
                    tunnel_peer,
                    FibMatch::Unicast {
                        oifs: vec!["tun0".into()],
                    },
                ),
                (
                    transit,
                    FibMatch::Unicast {
                        oifs: vec!["eth4".into()],
                    },
                ),
                (blackholed, FibMatch::Other),
                (
                    bridged,
                    FibMatch::Unicast {
                        oifs: vec!["br0".into()],
                    },
                ),
            ],
            // `br0`: a multi-member bridge (a shape placement cannot
            // use) with the member eth4 enslaved to it.
            kinds: vec![("br0", None)],
            masters: vec![("eth4", "br0")],
            lookups: lookups.clone(),
        }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = Routed {
        routes: vec![
            (v4(0, 0), vec![nh()]),
            (tunnel_peer, vec![own]),
            (transit, vec![own]),
            (blackholed, vec![own]),
            (elsewhere, vec![own]),
            (bridged, vec![own]),
        ],
        neighbours: vec![(nh(), "eth4")],
    };
    let plan = e.begin_resync(&src);
    assert_eq!(plan.kernel_delivered, 1, "only the tunnel route: {plan:?}");
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.kernel_delivered_routes(), 1);
    assert_eq!(
        e.counts().unresolvable,
        4,
        "transit, bridged, blackholed and the kernel-unknown prefix stay unresolvable"
    );
    // Each named with the way the kernel answered, so the operator
    // reading `unresolvable=4` knows which of these each one is.
    let named = e.unresolvable_named(false);
    let own = "via 198.51.100.1 (router's own address, no VPP adjacency; ";
    assert_eq!(
        named,
        vec![
            format!(
                "10.66.0.0/24 {own}kernel sends it out br0, which VPP can reach (transit route \
                 under next-hop-self?))"
            ),
            format!(
                "10.77.0.0/24 {own}kernel sends it out eth4, which VPP can reach (transit route \
                 under next-hop-self?))"
            ),
            format!("10.88.0.0/24 {own}kernel route drops it)"),
            format!("10.99.0.0/24 {own}no exact kernel route)"),
        ]
    );
    assert_eq!(
        lookups.load(std::sync::atomic::Ordering::SeqCst),
        5,
        "one lookup per route via the router outside its subnets, none for the rest"
    );
}

/// The kernel the readdressing test needs: the router's addresses as its
/// background read last saw them, swappable mid-test, and the kernel's
/// connected route for the new IX LAN leaving through `br-ix`, a bridge
/// member port `eth4` is enslaved to — one VPP can reach, so shape 3
/// refuses it, as it did for the 2026-10-11 incident's bridge.
struct Readdressed {
    addrs: std::sync::Arc<std::sync::Mutex<packetframe_vpp_offload::topology::SelfNetworks>>,
    fib: Vec<(IpPrefix, packetframe_vpp_offload::topology::FibMatch)>,
}

impl Topology for Readdressed {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        // A bridge placement cannot use: reachable through any member
        // port enslaved to it.
        Ok((dev != "br-ix").then_some(DevKind::Plain))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        Ok(FdbSnapshot::default())
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Ok(PortVlans::default())
    }
    fn master_of(&self, port: &str) -> Option<String> {
        (port == "eth4").then(|| "br-ix".to_string())
    }
    fn bridge_l3(&self, _: &str, _: u16) -> Option<BridgeL3> {
        None
    }
    fn fib_match(
        &self,
        prefix: IpPrefix,
    ) -> Result<packetframe_vpp_offload::topology::FibMatch, String> {
        Ok(self.fib.iter().find(|(p, _)| *p == prefix).map_or(
            packetframe_vpp_offload::topology::FibMatch::NotExact,
            |(_, m)| m.clone(),
        ))
    }
    fn self_networks(
        &self,
    ) -> Option<Result<packetframe_vpp_offload::topology::SelfNetworks, String>> {
        Some(Ok(self.addrs.lock().unwrap().clone()))
    }
}

/// A live feed's mirror for the readdressing test: the routes the engine
/// hands back (`requeue_via`, `requeue_within`) come out of the next
/// delta batch, as the route feed's pending map would serve them.
struct Requeueing {
    routes: Vec<(IpPrefix, Vec<IpAddr>)>,
    neighbours: Vec<(IpAddr, &'static str)>,
    queued: std::sync::Mutex<Vec<(IpPrefix, Option<Vec<IpAddr>>)>>,
}

impl Requeueing {
    fn queue_where(&self, hit: impl Fn(&IpPrefix, &[IpAddr]) -> bool) {
        let mut q = self.queued.lock().unwrap();
        for (p, nhs) in &self.routes {
            if hit(p, nhs) && !q.iter().any(|(queued, _)| queued == p) {
                q.push((*p, Some(nhs.clone())));
            }
        }
    }
}

impl RouteSource for Requeueing {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("no neighbour is applied here, so nothing comes back")
    }
    fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
        packetframe_vpp_offload::engine::SourceChanges {
            routes: std::mem::take(&mut *self.queued.lock().unwrap()),
            neighbours: Vec::new(),
        }
    }
    fn requeue_via(&self, nexthops: &[IpAddr]) {
        self.queue_where(|_, nhs| nhs.iter().any(|n| nexthops.contains(n)));
    }
    fn requeue_within(&self, nets: &[IpPrefix]) {
        let inside = |net: &IpPrefix, p: &IpPrefix| match (*net, *p) {
            (IpPrefix::V4 { prefix_len: n, .. }, IpPrefix::V4 { addr, prefix_len }) => {
                n <= prefix_len && net.contains(IpAddr::from(addr))
            }
            (IpPrefix::V6 { prefix_len: n, .. }, IpPrefix::V6 { addr, prefix_len }) => {
                n <= prefix_len && net.contains(IpAddr::from(addr))
            }
            _ => false,
        };
        self.queue_where(|p, _| nets.iter().any(|net| inside(net, p)));
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for (p, nhs) in &self.routes {
            visit(*p, nhs);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        for (ip, dev) in &self.neighbours {
            visit(*ip, dev, MAC);
        }
    }
    fn route_count(&self) -> u64 {
        self.routes.len() as u64
    }
    fn change_seq(&self) -> u64 {
        0
    }
}

/// A subnet the router is addressed on after attach — the 2026-10-11
/// incident's new IX LAN, whose connected route the routing daemon
/// redistributes with the router as next hop — stops being unresolvable
/// at the next address refresh, without a restart: VPP is told to delete
/// it, the unresolvable count drops to zero, its `steer-exempt` covers it,
/// so the first-steer gate opens, and verify passes where it was
/// incomplete. Removing the address sends the route back to the kernel's
/// word: unresolvable again, and named for the port VPP can reach.
#[test]
fn a_subnet_addressed_after_attach_stops_being_unresolvable_without_a_restart() {
    use packetframe_vpp_offload::topology::{FibMatch, SelfNetworks};
    let own = IpAddr::V4(Ipv4Addr::from(OWN));
    let lan = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let transit = IpPrefix::V4 {
        addr: [198, 51, 100, 128],
        prefix_len: 25,
    };
    let at_attach = SelfNetworks::new([pfx(OWN, 30)], []);
    let addrs = std::sync::Arc::new(std::sync::Mutex::new(at_attach.clone()));
    let fake = Fake::start("readdressed");
    let mut e = engine_for(&fake)
        .with_self_networks([pfx(OWN, 30)])
        .with_topology(Box::new(Readdressed {
            addrs: addrs.clone(),
            fib: vec![(
                lan,
                FibMatch::Unicast {
                    oifs: vec!["br-ix".into()],
                },
            )],
        }));
    e.set_steer_exempts(vec![pfx([203, 0, 113, 0], 24)]);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = Requeueing {
        routes: vec![(transit, vec![nh()]), (lan, vec![own])],
        neighbours: vec![(nh(), "eth4")],
        queued: Default::default(),
    };
    let plan = e.begin_resync(&src);
    assert_eq!((plan.upserts, plan.kernel_delivered), (2, 0), "{plan:?}");
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!((e.counts().installed, e.counts().unresolvable), (1, 1));
    let named = e.unresolvable_named(false);
    assert!(
        named.len() == 1 && named[0].contains("sends it out br-ix, which VPP can reach"),
        "{named:?}"
    );
    assert!(e.counts().blocks_first_steer());
    let v = e.run_verify().expect("verify");
    assert!(v.outcome.awaits_clean_table(), "{}", v.outcome.summary());

    // The LAN is addressed: 203.0.113.1/24 on the IX bridge.
    *addrs.lock().unwrap() = SelfNetworks::new([pfx(OWN, 30), pfx([203, 0, 113, 1], 24)], []);
    let _ = fake.drain_events();
    assert!(e.refresh_self_networks(&src));
    e.apply_changes(&src, 64).expect("deltas");
    drain_to_empty(&mut e);
    assert_eq!(
        (e.counts().installed, e.counts().unresolvable),
        (1, 0),
        "{:?}",
        e.unresolvable_named(false)
    );
    assert_eq!(e.kernel_delivered_routes(), 1);
    assert_eq!(e.counts().unexempted_local, 0, "its steer-exempt covers it");
    assert!(!e.counts().blocks_first_steer(), "{:?}", e.counts());
    let events = fake.drain_events();
    assert!(
        events.iter().any(|ev| matches!(
            ev,
            Event::Route(r) if !r.is_add && (r.addr, r.len) == ([203, 0, 113, 0], 24)
        )),
        "the LAN withdrawn in case anything installed it: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|ev| matches!(ev, Event::Route(r) if r.is_add)),
        "and nothing installed: {events:?}"
    );
    let v = e.run_verify().expect("verify");
    assert!(v.outcome.passed(), "{}", v.outcome.summary());

    // Removed again (the bridge deleted): the kernel's word decides.
    *addrs.lock().unwrap() = at_attach;
    assert!(e.refresh_self_networks(&src));
    e.apply_changes(&src, 64).expect("deltas");
    drain_to_empty(&mut e);
    assert_eq!((e.counts().installed, e.counts().unresolvable), (1, 1));
    assert_eq!(e.kernel_delivered_routes(), 0);
    let named = e.unresolvable_named(false);
    assert!(
        named.len() == 1 && named[0].contains("sends it out br-ix, which VPP can reach"),
        "{named:?}"
    );
}

/// A genuinely unreachable next hop on a VPP port stays unresolvable, and
/// health names it: the prefix, the next hop, the device the neighbour
/// source reported, and why it does not reach VPP. The count alone sent
/// an operator through `vppctl` and the fast-path dump for rounds.
///
/// Bounded: five names, then "+K more" from the exact count.
#[test]
fn unresolvable_routes_are_named_with_their_next_hop_device_and_reason_and_capped() {
    let missing = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let off_port = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let fake = Fake::start("named");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let mut routes = vec![(v4(0, 0), vec![nh()]), (v4(1, 0), vec![off_port])];
    for i in 0..6u8 {
        routes.push((v4(2, i), vec![missing]));
    }
    let src = Routed {
        routes,
        // `missing` has no neighbour at all; `off_port` has one, on a
        // device that is not a member.
        neighbours: vec![(nh(), "eth4"), (off_port, "eth9")],
    };
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 7);
    let named = e.unresolvable_named(false);
    assert_eq!(named.len(), 6, "five names and the remainder: {named:?}");
    assert_eq!(
        named[0], "10.1.0.0/24 via 192.0.2.50 dev eth9 (not a VPP port)",
        "{named:?}"
    );
    assert_eq!(
        named[1],
        "10.2.0.0/24 via 192.0.2.99 (no neighbour: the kernel has not resolved it)"
    );
    assert_eq!(named[5], "+2 more");
    assert!(e.unresolvable_named(true).is_empty(), "nothing v6 here");

    // The verdict carries the names too, and its summary prints them.
    let v = e.run_verify().expect("verify");
    assert_eq!(v.outcome.unresolvable_named, named);
    let summary = v.outcome.summary();
    assert!(
        summary.contains("unresolvable=7 (10.1.0.0/24 via 192.0.2.50 dev eth9"),
        "{summary}"
    );
    assert!(summary.contains("; +2 more), withheld=0"), "{summary}");

    // A name leaves with its route.
    let fake = Fake::start("named-leaves");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = NexthopSource {
        routes: vec![(v4(2, 0), vec![missing])],
        queue: Default::default(),
    };
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.unresolvable_named(false).len(), 1);
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(v4(2, 0), Some(vec![nh()]))],
        });
    e.apply_changes(&src, 64).expect("delta");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 0);
    assert!(e.unresolvable_named(false).is_empty());
}

/// A re-run refreshes the verdict once the table is clean and leaves no
/// convergence behind: no phase (which would hold `may_restart` false and
/// key the socket deadline to converging), the new outcome recorded.
#[test]
fn a_verify_re_run_refreshes_the_verdict_and_leaves_no_phase() {
    let missing = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99));
    let fake = Fake::start("reverify");
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = NexthopSource {
        routes: vec![(v4(0, 0), vec![nh()]), (v4(2, 0), vec![missing])],
        queue: Default::default(),
    };
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    let first = e.run_verify().expect("verify").outcome;
    assert!(first.awaits_clean_table(), "{}", first.summary());

    // The unresolvable route is withdrawn: the table is clean.
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(v4(2, 0), None)],
        });
    e.apply_changes(&src, 64).expect("delta");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 0);
    let again = e.refresh_verify().expect("re-run");
    assert!(again.passed(), "{}", again.summary());
    assert!(!again.awaits_clean_table());
    assert!(e.phase().is_none(), "a re-run is not a convergence");
    assert!(e.last_verify().is_some_and(|v| v.passed()));
}

/// A kernel that answers every lookup after `delay` with a tunnel route,
/// or fails every one, counting the asking.
struct FlakyKernel {
    lookups: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    fail: bool,
    delay: std::time::Duration,
}

impl Topology for FlakyKernel {
    fn classify(&self, _: &str) -> Result<Option<DevKind>, String> {
        Ok(Some(DevKind::Plain))
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        Ok(FdbSnapshot::default())
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        Ok(PortVlans::default())
    }
    fn master_of(&self, _: &str) -> Option<String> {
        None
    }
    fn bridge_l3(&self, _: &str, _: u16) -> Option<BridgeL3> {
        None
    }
    fn fib_match(
        &self,
        _: IpPrefix,
    ) -> Result<packetframe_vpp_offload::topology::FibMatch, String> {
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        std::thread::sleep(self.delay);
        if self.fail {
            return Err("netlink recv: Resource temporarily unavailable".into());
        }
        Ok(packetframe_vpp_offload::topology::FibMatch::Unicast {
            oifs: vec!["tun0".into()],
        })
    }
}

/// Six routes via the router, each outside its subnets: six kernel-lookup
/// candidates in one walk.
fn six_via_the_router() -> Routed {
    let own = IpAddr::V4(Ipv4Addr::from(OWN));
    let mut routes = vec![(v4(0, 0), vec![nh()])];
    for i in 0..6u8 {
        routes.push((host4([192, 0, 2, 200 + i]), vec![own]));
    }
    Routed {
        routes,
        neighbours: vec![(nh(), "eth4")],
    }
}

/// An unanswering `NETLINK_ROUTE` must not cost the supervision loop a
/// receive timeout per candidate: the first failure ends the walk's
/// lookups, and every remaining candidate stays unresolvable, named with
/// why. And a kernel that answers, but slowly, is asked only until the
/// walk's shared lookup time is spent (review finding: 1024 × 5 s on a
/// resync before this).
#[test]
fn kernel_lookups_stop_at_the_first_failure_and_at_the_walk_time_budget() {
    let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let fake = Fake::start("fib-match-fails");
    let mut e = engine_for(&fake)
        .with_self_networks([pfx(OWN, 30)])
        .with_topology(Box::new(FlakyKernel {
            lookups: lookups.clone(),
            fail: true,
            delay: std::time::Duration::ZERO,
        }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = six_via_the_router();
    let plan = e.begin_resync(&src);
    assert_eq!(plan.kernel_delivered, 0);
    assert_eq!(
        lookups.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one failure, and the kernel is not asked again this walk"
    );
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 6);
    let named = e.unresolvable_named(false);
    assert!(
        named[0].contains("kernel route unreadable (netlink recv"),
        "{named:?}"
    );
    assert!(
        named[1..5]
            .iter()
            .all(|n| n.contains("kernel FIB unreadable")
                && n.contains("not asked again this walk")),
        "{named:?}"
    );

    // A slow kernel: asked until the walk's lookup time is spent.
    let lookups = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let delay = std::time::Duration::from_millis(60);
    let fake = Fake::start("fib-match-slow");
    let mut e = engine_for(&fake)
        .with_self_networks([pfx(OWN, 30)])
        .with_topology(Box::new(FlakyKernel {
            lookups: lookups.clone(),
            fail: false,
            delay,
        }));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = six_via_the_router();
    let started = std::time::Instant::now();
    let plan = e.begin_resync(&src);
    let took = started.elapsed();
    let asked = lookups.load(std::sync::atomic::Ordering::SeqCst);
    let budget = packetframe_vpp_offload::engine::FIB_MATCH_WALL_BUDGET;
    assert!(
        asked < 6,
        "the time budget stops the lookups: asked {asked}"
    );
    assert_eq!(asked as u32, budget.as_millis() as u32 / 60 + 1);
    assert!(
        took < budget + delay * 2,
        "bounded by the budget plus one lookup: {took:?}"
    );
    assert_eq!(
        plan.kernel_delivered, asked as u64,
        "every answer asked was used"
    );
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    assert_eq!(e.counts().unresolvable, 6 - asked as u64);
    assert!(
        e.unresolvable_named(false)
            .iter()
            .take(6 - asked)
            .all(|n| n.contains("ms for kernel lookups was spent")),
        "{:?}",
        e.unresolvable_named(false)
    );
}

/// The member a re-run finds dark is what the ports row reports: the
/// re-run's interface dump is the newest link observation, so an older
/// clean steer-gate scan must not keep standing in for it — that is the
/// difference between a steered blackhole reading Unhealthy and Degraded.
#[test]
fn a_verify_re_run_publishes_its_link_scan() {
    static DARK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let fake = Fake::start_behaving(
        "reverify-links",
        Behaviour {
            first_port_dark: Some(&DARK),
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let src = NexthopSource {
        routes: vec![(v4(0, 0), vec![nh()])],
        queue: Default::default(),
    };
    e.begin_resync(&src);
    e.program_neighbours(&src).expect("neighbours");
    drain_to_empty(&mut e);
    // The steer gate's scan, while the cable is in: clean.
    assert!(e.dead_members().expect("scan").is_empty());
    assert!(e.port_links().iter().all(|p| p.link_up));

    // The cable comes out; a re-run sees it.
    DARK.store(true, std::sync::atomic::Ordering::SeqCst);
    let again = e.refresh_verify().expect("re-run");
    assert!(
        again.dead_interfaces.iter().any(|d| d.in_use && !d.link_up),
        "{}",
        again.summary()
    );
    let links = e.port_links();
    assert!(
        links.iter().any(|p| p.in_use && !p.link_up),
        "the ports row reads the re-run's observation: {links:?}"
    );
}

/// What the wedge detector subtracts from a gap between supervision
/// passes to tell "the loop was away" from "VPP kept it waiting": a ping
/// VPP leaves unanswered is charged its socket deadline, and the charge
/// outlives the transport the failure drops. The answer count beside it —
/// the detector's proof of life — counts the reply and not the timeout.
///
/// Read the other way, this is what stops a hung VPP excusing itself: the
/// deadline the loop spends blocked on it is VPP's silence, and only what
/// is left of a gap after this is the loop's own.
#[test]
fn an_unanswered_ping_is_charged_its_deadline_and_both_meters_survive_the_drop() {
    use packetframe_vpp_offload::liveness::PING_BUDGET;
    let fake = Fake::start_behaving(
        "api-wait",
        Behaviour {
            stall_pings_after: Some(1),
            ..Default::default()
        },
    );
    let mut e = engine_for(&fake);
    assert!(e.api_ready());
    let before = e.api_answers();
    e.ping().expect("the first ping is answered");
    let answered = e.api_wait();
    assert_eq!(e.api_answers(), before + 1, "a reply is an answer");

    let started = std::time::Instant::now();
    assert!(e.ping().is_err(), "the second goes unanswered");
    let took = started.elapsed();
    assert!(!e.is_connected(), "and the failure drops the transport");
    assert_eq!(
        e.api_answers(),
        before + 1,
        "a timeout is no answer, and the count survives the drop"
    );

    let charged = e.api_wait() - answered;
    assert!(
        charged <= took,
        "never more than the wall clock: {charged:?} > {took:?}"
    );
    assert!(
        charged >= PING_BUDGET / 2,
        "the unanswered read is VPP's time: {charged:?}"
    );
    assert!(
        charged <= PING_BUDGET + std::time::Duration::from_millis(50),
        "capped at the deadline in force: {charged:?}"
    );
}

/// A VPP that never accepts: its socket listens, but its backlog is full
/// and nothing drains it — what a hung VPP's socket looks like after a
/// few handshakes have timed out against it, each leaving its connection
/// queued (review finding, PR #322).
///
/// A plain `UnixStream::connect` there sleeps until VPP accepts, with no
/// timeout, on Linux: the supervision loop would be parked inside the
/// reconnect, and with it every ping and every wedge verdict. The connect
/// must give up at its deadline, and ALL of the time it spent must count
/// as waiting on VPP — any part left uncounted reads as the loop's own
/// stall, and a stall excuses silence.
///
/// Run on a thread with a guard, so a regression fails here instead of
/// hanging the suite.
#[test]
fn a_connect_to_a_vpp_that_never_accepts_is_bounded_and_charged_as_its_wait() {
    use packetframe_vpp_offload::engine::HANDSHAKE_TIMEOUT;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    let path = std::env::temp_dir().join(format!("pf-na-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");
    // Shrink the backlog to nothing, then fill it with one connection
    // nobody will ever accept.
    // SAFETY: listen(2) on a socket the listener owns.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let _queued = std::os::unix::net::UnixStream::connect(&path).expect("the first one queues");

    let (tx, rx) = std::sync::mpsc::channel();
    let at = path.clone();
    std::thread::spawn(move || {
        let mut e = engine_at(&at);
        let before = e.api_wait();
        let started = Instant::now();
        let ready = e.api_ready();
        let took = started.elapsed();
        let _ = tx.send((
            ready,
            took,
            e.api_wait() - before,
            e.last_api_error().map(str::to_string),
        ));
    });
    let (ready, took, charged, error) = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the connect never returned: the supervision loop would be parked in it");
    drop(listener);
    let _ = std::fs::remove_file(&path);

    assert!(!ready, "nothing accepted, so nothing is connected");
    assert!(
        took <= HANDSHAKE_TIMEOUT + Duration::from_millis(250),
        "bounded by the connect deadline: {took:?}"
    );
    assert!(
        charged + Duration::from_millis(20) >= took.min(HANDSHAKE_TIMEOUT),
        "all of it is VPP's time: {charged:?} of {took:?}"
    );
    assert!(charged <= HANDSHAKE_TIMEOUT, "{charged:?}");
    // Linux waits on a full backlog — the case that used to have no end;
    // BSD-derived kernels refuse it at once, which needs no bound.
    #[cfg(target_os = "linux")]
    {
        assert!(
            took >= HANDSHAKE_TIMEOUT / 2,
            "the premise: the connect really waited on the backlog: {took:?}"
        );
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.contains("did not accept")),
            "{error:?}"
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = error;
}

// ---- `mss-clamp vlan`: VPP's TCP MSS clamp on a VLAN's L3 interfaces.

fn clamps(ip4: Option<u16>) -> std::sync::Arc<packetframe_vpp_offload::mss_clamp::MssClamps> {
    std::sync::Arc::new(packetframe_vpp_offload::mss_clamp::MssClamps::new(vec![
        packetframe_vpp_offload::mss_clamp::VlanClamp {
            vlan: 1337,
            ip4,
            ip6: None,
        },
    ]))
}

/// At attach the clamp lands both ways on the VLAN's BVI and on the
/// trunk's subif; a reload's new value and a removed line follow at the
/// next refresh, and a clamp on an interface the module does not own is
/// never touched.
#[test]
fn an_mss_clamp_follows_its_vlan_line() {
    let fake = Fake::start("mss-clamp");
    let handle = clamps(Some(1360));
    let mut e = engine_with_local_route(&fake).with_mss_clamps(handle.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    let held = |f: &Fake| f.mss_clamps.lock().unwrap().clone();
    let both_ways = (0x3u8, 1360u16, 0u8, 0xffffu16);
    assert_eq!(
        held(&fake),
        [(SUBIF_BASE, both_ways), (BVI_BASE, both_ways)].into(),
        "the BVI routes the VLAN, and the subif is listed too"
    );
    assert_eq!(e.counts().mss_clamps_missing, 0);
    assert_eq!(e.mss_clamp_status().configured, vec![1337]);

    // Another client's clamp on an interface we do not own.
    fake.mss_clamps.lock().unwrap().insert(77, both_ways);
    fake.drain_events();
    let none = Mirror { routes: vec![] };
    // Nothing changed: nothing sent.
    e.refresh_placement(&none).expect("refresh");
    let sent = msgs_of(&fake.drain_events());
    assert!(
        !sent.iter().any(|m| m.starts_with("mss_clamp if=")),
        "an unchanged clamp is read back, not re-sent: {sent:?}"
    );

    // A reload lowers it.
    handle.publish(clamps(Some(1300)).get());
    e.refresh_placement(&none).expect("refresh");
    let lower = (0x3u8, 1300u16, 0u8, 0xffffu16);
    assert_eq!(
        held(&fake),
        [(SUBIF_BASE, lower), (BVI_BASE, lower), (77, both_ways)].into()
    );

    // A reload removes the line: ours come off, the stranger's stays.
    handle.publish(Vec::new());
    e.refresh_placement(&none).expect("refresh");
    assert_eq!(held(&fake), [(77, both_ways)].into());
    assert!(e.mss_clamp_status().configured.is_empty());
    // And with nothing configured or held, the plugin is left alone.
    fake.drain_events();
    e.refresh_placement(&none).expect("refresh");
    assert!(!msgs_of(&fake.drain_events())
        .iter()
        .any(|m| m.starts_with("mss_clamp")));
}

/// A VPP without the plugin attaches as before; a configured clamp is
/// reported missing, which holds the first steer, rather than failing
/// the attach.
#[test]
fn a_vpp_without_the_mss_clamp_plugin_holds_the_first_steer() {
    let fake = Fake::start_behaving(
        "mss-noplugin",
        Behaviour {
            no_mss_clamp_plugin: true,
            ..Default::default()
        },
    );
    // Unconfigured: nothing to say.
    let mut e = engine_with_local_route(&fake).with_mss_clamps(std::sync::Arc::default());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh)
        .expect("attach without the plugin");
    assert_eq!(e.counts().mss_clamps_missing, 0);

    let fake = Fake::start_behaving(
        "mss-noplugin2",
        Behaviour {
            no_mss_clamp_plugin: true,
            ..Default::default()
        },
    );
    let mut e = engine_with_local_route(&fake).with_mss_clamps(clamps(Some(1360)));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh)
        .expect("attach still succeeds");
    let c = e.counts();
    assert_eq!(c.mss_clamps_missing, 1);
    assert!(
        c.blocks_first_steer(),
        "a missing clamp holds the first steer"
    );
    let why = &e.mss_clamp_status().missing[0];
    assert_eq!(why.0, 1337);
    assert!(why.1.contains("plugin"), "{why:?}");
}

/// A line a reload publishes is not in place until a pass has set it, so
/// a first steer asked for in the same reload is held until then.
#[test]
fn a_reloaded_mss_clamp_holds_the_first_steer_until_set() {
    let fake = Fake::start("mss-pending");
    let handle: std::sync::Arc<packetframe_vpp_offload::mss_clamp::MssClamps> =
        std::sync::Arc::default();
    let mut e = engine_with_local_route(&fake).with_mss_clamps(handle.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(e.counts().mss_clamps_missing, 0);

    handle.publish(clamps(Some(1360)).get());
    let c = e.counts();
    assert_eq!(c.mss_clamps_missing, 1, "published, not yet set");
    assert!(c.blocks_first_steer());
    assert!(e.mss_clamp_status().missing[0].1.contains("reload"));

    e.refresh_placement(&Mirror { routes: vec![] })
        .expect("refresh");
    assert_eq!(e.counts().mss_clamps_missing, 0);
    assert_eq!(fake.mss_clamps.lock().unwrap().len(), 2);
}

/// An adopted VPP may hold a clamp a previous process set under a config
/// that has since dropped it: the first pass reads VPP even with nothing
/// configured, and takes ours off.
#[test]
fn a_stale_mss_clamp_is_cleared_with_nothing_configured() {
    let fake = Fake::start("mss-stale");
    let left = (0x3u8, 1360u16, 0u8, 0xffffu16);
    fake.mss_clamps.lock().unwrap().insert(SUBIF_BASE, left);
    fake.mss_clamps.lock().unwrap().insert(77, left);
    let mut e = engine_with_local_route(&fake).with_mss_clamps(std::sync::Arc::default());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(
        *fake.mss_clamps.lock().unwrap(),
        [(77, left)].into(),
        "ours cleared, the stranger's kept"
    );
    // Swept once: later passes leave the plugin alone.
    fake.drain_events();
    e.refresh_placement(&Mirror { routes: vec![] })
        .expect("refresh");
    assert!(!msgs_of(&fake.drain_events())
        .iter()
        .any(|m| m.starts_with("mss_clamp")));
}

/// A removed clamp VPP will not clear is reported, and retried, even
/// with nothing configured any more.
#[test]
fn a_refused_mss_clamp_removal_is_reported_and_retried() {
    let fake = Fake::start_behaving(
        "mss-noclear",
        Behaviour {
            reject_mss_clamp_clear: true,
            ..Default::default()
        },
    );
    let handle = clamps(Some(1360));
    let mut e = engine_with_local_route(&fake).with_mss_clamps(handle.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert!(e.mss_clamp_status().healthy());

    handle.publish(Vec::new());
    let none = Mirror { routes: vec![] };
    e.refresh_placement(&none).expect("refresh");
    let s = e.mss_clamp_status();
    assert!(s.in_place(), "nothing configured is missing");
    assert_eq!(s.not_cleared.len(), 2, "{s:?}");
    assert!(!s.healthy());
    assert_eq!(
        e.counts().mss_clamps_missing,
        0,
        "over-clamping holds no steer"
    );

    fake.drain_events();
    e.refresh_placement(&none).expect("refresh");
    assert!(
        msgs_of(&fake.drain_events())
            .iter()
            .any(|m| m.starts_with("mss_clamp if=")),
        "retried"
    );
    assert_eq!(e.mss_clamp_status().not_cleared.len(), 2);
}

/// [`Kernel`] whose bridge VLAN table can be made unreadable.
struct VlansFail {
    kernel: Kernel,
    fail: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Topology for VlansFail {
    fn classify(&self, dev: &str) -> Result<Option<DevKind>, String> {
        self.kernel.classify(dev)
    }
    fn fdb(&self) -> Result<FdbSnapshot, String> {
        self.kernel.fdb()
    }
    fn port_vlans(&self) -> Result<PortVlans, String> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err("bridge vlan table unreadable".into())
        } else {
            self.kernel.port_vlans()
        }
    }
    fn master_of(&self, port: &str) -> Option<String> {
        self.kernel.master_of(port)
    }
    fn bridge_l3(&self, bridge: &str, vid: u16) -> Option<BridgeL3> {
        self.kernel.bridge_l3(bridge, vid)
    }
}

/// An unreadable bridge VLAN table stops the topology work, not a
/// reload's clamp change.
#[test]
fn an_mss_clamp_reload_applies_while_the_vlan_table_is_unreadable() {
    let fake = Fake::start("mss-novlans");
    let fail = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handle = clamps(Some(1360));
    let mut e = engine_with_local_route(&fake)
        .with_topology(Box::new(VlansFail {
            kernel: Kernel {
                kinds: vec![("br1337", bridge_vlan(1337))],
                fdb: std::sync::Arc::new(std::sync::Mutex::new(Ok(fdb_with(&[(
                    1337, MAC, "eth4",
                )])))),
                vlans: Default::default(),
                masters: vec![("eth4", "switch0")],
                l3: vec![("switch0", 1337, BRIDGE_MAC)],
            },
            fail: fail.clone(),
        }))
        .with_mss_clamps(handle.clone());
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    fail.store(true, std::sync::atomic::Ordering::SeqCst);

    handle.publish(clamps(Some(1300)).get());
    let _ = e.refresh_placement(&Mirror { routes: vec![] });
    let lower = (0x3u8, 1300u16, 0u8, 0xffffu16);
    assert_eq!(
        *fake.mss_clamps.lock().unwrap(),
        [(SUBIF_BASE, lower), (BVI_BASE, lower)].into()
    );
    assert_eq!(e.counts().mss_clamps_missing, 0);
}

/// A clamp VPP refuses is missing too, and is retried at the next pass.
#[test]
fn a_refused_mss_clamp_is_reported_missing() {
    let fake = Fake::start_behaving(
        "mss-refused",
        Behaviour {
            reject_mss_clamp: true,
            ..Default::default()
        },
    );
    let mut e = engine_with_local_route(&fake).with_mss_clamps(clamps(Some(1360)));
    assert!(e.api_ready());
    e.attach_devices(AttachMode::Fresh).expect("attach");
    assert_eq!(e.counts().mss_clamps_missing, 1);
    assert!(e.mss_clamp_status().missing[0].1.contains("refused"));
    assert!(fake.mss_clamps.lock().unwrap().is_empty());
}
