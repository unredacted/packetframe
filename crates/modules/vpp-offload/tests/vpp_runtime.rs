//! The whole supervision loop against the fake VPP: `Driver` + `Runtime`
//! + a real unix socket, host CI.
//!
//! Every previous test drove one layer with the others faked. This is
//! the first composition of all of them — the driver's tick loop,
//! the runtime's delegation, the engine's transport, the drainer's
//! pipeline — with the only fake being VPP itself, and that fake speaks
//! the real wire format from the same generated types.
//!
//! The loop harness here (`run_until`) is the same shape the attach
//! wiring will use: tick, then drain `take_pending` into
//! `Driver::inject`, then honour `sleep`. If that shape cannot converge
//! a five-route table here, it cannot converge a million-route one on
//! the router.

#[path = "common/fake_vpp.rs"]
mod fake_vpp;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use fake_vpp::{Behaviour, Fake, ASSIGNED_INDEX, MAC};
use packetframe_common::fib::IpPrefix;
use packetframe_vpp_offload::attach::PortAttach;
use packetframe_vpp_offload::driver::Driver;
use packetframe_vpp_offload::engine::{ConvergenceEngine, RouteSource};
use packetframe_vpp_offload::fib_sync::FamilyPolicy;
use packetframe_vpp_offload::runtime::{NoResources, NullStore, Runtime, SteeringUnavailable};
use packetframe_vpp_offload::supervisor::{Event, State};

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
            visit(*p, &[fake_vpp::nh()]);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(fake_vpp::nh(), "eth4", MAC);
    }
}

fn runtime_custom(
    fake: &Fake,
    source: Box<dyn RouteSource>,
    steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
    capacity: u64,
) -> Runtime {
    let engine = ConvergenceEngine::new(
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
        capacity,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    Runtime::new(
        engine,
        source,
        steering,
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    )
}

fn runtime_with_source(fake: &Fake, source: Box<dyn RouteSource>) -> Runtime {
    runtime_custom(fake, source, Box::new(SteeringUnavailable), 1_000_000)
}

fn runtime_for(fake: &Fake, n_routes: u8) -> Runtime {
    let mirror = Mirror {
        routes: (0..n_routes).map(|i| fake_vpp::v4(0, i)).collect(),
    };
    runtime_with_source(fake, Box::new(mirror))
}

/// The production loop shape: tick, inject completed work, honour the
/// sleep by advancing the clock. Bounded so a loop that cannot settle
/// fails instead of hanging CI.
fn run_until(
    d: &mut Driver,
    rt: &Runtime,
    mut now: Instant,
    stop: impl Fn(&Driver) -> bool,
) -> (Instant, Vec<Event>) {
    let (mut obs, mut fx) = rt.views();
    let mut seen = Vec::new();
    for _ in 0..256 {
        if stop(d) {
            return (now, seen);
        }
        let t = d.tick(now, &mut obs, &mut fx);
        seen.extend(t.events.clone());
        for e in rt.take_pending() {
            // inject() reports the event back in its own Tick.events,
            // so extending with those alone counts each exactly once.
            let it = d.inject(now, e, &mut fx);
            seen.extend(it.events);
        }
        rt.set_steered(d.supervisor().is_steered());
        // Advance by the permitted sleep, floored so time always moves.
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }
    panic!("loop did not reach the stop condition; events: {seen:?}");
}

/// Adoption → attach → resync → verify → Ready, end to end, with the
/// verdict travelling through `take_pending` exactly as the real loop
/// will carry it.
#[test]
fn the_full_loop_converges_an_adopted_vpp_to_ready() {
    let fake = Fake::start("loop");
    let rt = runtime_for(&fake, 5);
    let mut d = Driver::new();
    let t0 = Instant::now();

    // The attach wiring connects and confirms the API answers before it
    // injects the adoption — an adopted VPP whose socket is dead is not
    // one to adopt. Mirror that here.
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    assert_eq!(d.state(), State::Syncing);
    // An adoption that found an EMPTY FIB has no withdrawal universe to
    // protect, so the source-quiescence gate must not engage — a floor
    // of zero would reduce it to a bare wait that defers an empty
    // dataplane behind a loading feed (review finding on the
    // quiescence PR).
    assert!(
        rt.status().resync_deferred.is_none(),
        "adopting nothing must start the resync immediately"
    );

    let (_, events) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);

    // The verdict must have arrived through the pending seam.
    assert!(
        events.contains(&Event::SyncComplete),
        "the drain reported completion: {events:?}"
    );
    assert!(
        events.contains(&Event::VerifyPassed),
        "the verdict was injected: {events:?}"
    );
    assert!(
        !d.supervisor().is_steered(),
        "an unsteered adoption waits for the operator's canary"
    );

    // And the table is really in the fake, on the index VPP assigned.
    let status = rt.status();
    assert_eq!(status.counts.installed, 5);
    assert!(!status.counts.blocks_first_steer());
    let routes: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert_eq!(routes.len(), 5);
    assert!(routes
        .iter()
        .all(|r| r.path_indices == vec![ASSIGNED_INDEX]));
}

/// A socket that breaks mid-resync is RESUMED on the same VPP: the engine
/// reconnects, the drainer's requeued ops go out on the new connection,
/// and the convergence reaches `Ready` without a teardown.
///
/// The inverse of what this test asserted before interruptions were
/// resumed. A lost connection is a symptom — the pidfd decides death and
/// the wedge detector silence — and treating it as a failed convergence
/// is what killed an adopted VPP over one socket-deadline `EAGAIN` on a
/// starved host, then three fresh spawns the same way. The fake's hangup
/// is one-shot, exactly as a VPP that was only slow.
#[test]
fn a_broken_socket_mid_resync_reconnects_and_converges_in_place() {
    // Hang up after 2 route ops, once; later connections behave.
    let fake = Fake::start_with("loop-hangup", 2);
    let rt = runtime_for(&fake, 8);
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }

    let (_, events) = run_until(&mut d, &rt, t0, |d| {
        d.state() == State::Ready || d.supervisor().failures() > 0
    });

    assert_eq!(
        d.state(),
        State::Ready,
        "a transient socket loss must not cost the process: {events:?}"
    );
    assert_eq!(d.supervisor().failures(), 0, "{events:?}");
    assert!(
        !events.contains(&Event::ConvergenceFailed),
        "the hangup is an interruption, not a failed pipeline: {events:?}"
    );
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");

    // Nothing was lost across the reconnect: every route is installed,
    // on the index the attach recorded.
    let status = rt.status();
    assert_eq!(status.counts.installed, 8);
    assert_eq!(status.pending_ops, 0);
    assert!(status.drain_error.is_none(), "{:?}", status.drain_error);
}

/// A VPP that stays gone after the socket breaks still reaches the
/// teardown — through the wedge detector, on its own budget, rather than
/// through the socket error.
///
/// The control for the test above: resuming in place must not become a
/// way to sit on a dead dataplane. The socket path is unlinked while the
/// first connection is still up, so the hangup leaves nothing to
/// reconnect to and every ping fails.
#[test]
fn a_vpp_that_stays_gone_mid_resync_is_still_torn_down() {
    let fake = Fake::start_with("loop-gone", 2);
    let rt = runtime_for(&fake, 8);
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    // The live connection survives the unlink; nothing new can connect.
    std::fs::remove_file(&fake.path).expect("unlink the fake's socket");
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }

    let (end, events) = run_until(&mut d, &rt, t0, |d| d.supervisor().failures() > 0);

    assert!(
        events.contains(&Event::Wedged),
        "the silence must be judged by the detector: {events:?}"
    );
    assert!(
        !events.contains(&Event::ConvergenceFailed),
        "the socket error itself decides nothing: {events:?}"
    );
    assert_eq!(d.state(), State::Backoff);
    // Unsteered and converging, so the relaxed budget governs — and it
    // does govern: well inside the convergence deadline.
    assert!(
        end.duration_since(t0) < packetframe_vpp_offload::supervisor::CONVERGENCE_BUDGET,
        "the detector, not the phase deadline, ended it: {:?}",
        end.duration_since(t0)
    );
    // The interrupted work is still owed, for whatever runs next.
    assert!(rt.status().pending_ops > 0);
}

/// Adoption with a reply that never comes: VPP goes silent on the route
/// dump that `StartResync` opens with, the socket deadline expires
/// (`EAGAIN` — a real one, from the real transport), and the step is
/// resumed on the same VPP once it answers a ping.
///
/// Steered, so the deadline is the published 1.5 s and the stall costs
/// the test that much wall time; the loop's own clock is virtual.
#[test]
fn an_adoption_whose_route_dump_times_out_is_resumed_not_torn_down() {
    let fake = Fake::start_behaving(
        "loop-dump-stall",
        Behaviour {
            stall_on: Some(("ip_route_dump", 0)),
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 5);
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    // As `adopt_process` does: the steered deadline is in force before
    // the adoption's synchronous steps run.
    rt.set_steered(true);
    let injected = {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx)
    };
    assert!(
        injected
            .outcome
            .events
            .contains(&Event::ConvergenceInterrupted {
                step: packetframe_vpp_offload::supervisor::ConvergenceStep::Resync,
            }),
        "the dump's timeout must surface as an interruption: {:?}",
        injected.outcome
    );
    assert_eq!(d.state(), State::AdoptedResyncing, "held, not torn down");
    assert!(d.supervisor().is_steered(), "and steering was not touched");

    let (_, events) = run_until(&mut d, &rt, t0, |d| {
        d.supervisor().failures() > 0 || !d.supervisor().is_converging()
    });
    assert_eq!(d.supervisor().failures(), 0, "{events:?}");
    assert!(events.contains(&Event::ApiRestored), "{events:?}");
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
    let dumps = fake
        .drain_events()
        .into_iter()
        .filter(|e| matches!(e, fake_vpp::Event::Msg(m) if m == "ip_route_dump"))
        .count();
    assert_eq!(dumps, 2, "the stalled dump, then the resumed one");
    assert_eq!(rt.status().counts.installed, 5);
}

/// The same, one step earlier: VPP goes silent mid-attach. The resync
/// queued behind it in the same batch finds the transport gone, and the
/// resume must start from the ATTACH — a resync resumed alone would
/// build a FIB on interfaces that were never attached.
#[test]
fn an_adoption_whose_attach_times_out_is_resumed_from_the_attach() {
    let fake = Fake::start_behaving(
        "loop-attach-stall",
        Behaviour {
            stall_on: Some(("dev_attach", 0)),
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 5);
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    rt.set_steered(true);
    let injected = {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx)
    };
    assert!(
        !injected.outcome.events.contains(&Event::ConvergenceFailed),
        "{:?}",
        injected.outcome
    );
    assert_eq!(d.state(), State::AdoptedResyncing);

    let (_, events) = run_until(&mut d, &rt, t0, |d| {
        d.supervisor().failures() > 0 || !d.supervisor().is_converging()
    });
    assert_eq!(d.supervisor().failures(), 0, "{events:?}");
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
    let msgs: Vec<String> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Msg(m) => Some(m),
            _ => None,
        })
        .collect();
    assert_eq!(
        msgs.iter().filter(|m| *m == "dev_attach").count(),
        2,
        "the stalled attach, then the resumed one: {msgs:?}"
    );
    // Every route references the index the RESUMED attach recorded.
    let status = rt.status();
    assert_eq!(status.counts.installed, 5);
    assert!(status
        .port_links
        .iter()
        .all(|p| p.sw_if_index == ASSIGNED_INDEX));
}

/// A persist that fails and later succeeds must stop being reported.
///
/// `last_store_error` was set on every failure and never cleared, so one
/// transient failure — a briefly read-only state dir, a full filesystem —
/// kept the module out of `nominal()` for the life of the service even
/// once the record was durable again. Clearing is safe precisely because
/// the save is whole-record: `FileStore` writes the entire
/// `ResourceState` on every observation, so any write that lands makes
/// hugepages, VFs, indices and process identity current together.
///
/// Driven through the real seam (`Effects::attach_devices` against the
/// fake VPP) rather than at the loop level: the loop only re-persists
/// during a fresh convergence, which needs a restart and therefore a real
/// process. Two calls here is the same event the loop would produce.
#[test]
fn a_persist_that_recovers_clears_the_recorded_failure() {
    use packetframe_vpp_offload::executor::Effects as _;
    use packetframe_vpp_offload::runtime::{IdentityStore, ProcessIdentity};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct Flaky(Arc<AtomicBool>);
    impl IdentityStore for Flaky {
        fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
            Ok(())
        }
        fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
            if self.0.load(Ordering::SeqCst) {
                Err("state dir is read-only".into())
            } else {
                Ok(())
            }
        }
        fn steering_changed(
            &mut self,
            _: &[(String, u32)],
            _: &[(String, u32, packetframe_vpp_offload::steer::RuleSet)],
        ) -> Result<(), String> {
            Ok(())
        }
    }

    let fake = Fake::start("store-recover");
    let failing = Arc::new(AtomicBool::new(true));
    let engine = ConvergenceEngine::new(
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
    );
    let rt = Runtime::new(
        engine,
        Box::new(Mirror {
            routes: vec![fake_vpp::v4(0, 0)],
        }),
        Box::new(SteeringUnavailable),
        Box::new(Flaky(Arc::clone(&failing))),
        Box::new(packetframe_vpp_offload::runtime::NoResources),
        "/usr/bin/vpp",
        "/dev/null",
    );
    {
        use packetframe_vpp_offload::driver::Observe as _;
        let (mut obs, _) = rt.views();
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }

    let (_, mut fx) = rt.views();
    fx.attach_devices()
        .expect("attach succeeds; only the RECORD fails");
    assert!(
        rt.status().store_error.is_some(),
        "the failed persist must be surfaced"
    );

    // The underlying problem goes away; the next successful persist makes
    // the whole record durable, so the degradation must end with it.
    failing.store(false, Ordering::SeqCst);
    fx.attach_devices().expect("attach still succeeds");
    assert!(
        rt.status().store_error.is_none(),
        "a successful persist left the earlier failure reported; health would stay \
         Degraded for the life of the service: {:?}",
        rt.status().store_error
    );
}

/// A successful SPAWN persist clears an earlier store failure too.
///
/// `spawn` kept its own direct `store.process_changed` call while
/// `note_persist`'s doc claimed to be the single recorder — so a store that
/// failed on an exit and recovered before the retry spawn went on reporting
/// "observed state is not durable" until a later device attach happened to
/// succeed, potentially for the whole API startup interval. The class is
/// exactly the one this module keeps producing: prose asserting a single
/// owner, with a writer in the same file going around it.
///
/// Linux-only because it needs a real spawn; `/bin/true` is enough — the
/// child's behaviour is irrelevant, only that a pid was recorded.
#[cfg(target_os = "linux")]
#[test]
fn a_successful_spawn_persist_clears_an_earlier_store_failure() {
    use packetframe_vpp_offload::executor::Effects as _;
    use packetframe_vpp_offload::runtime::{IdentityStore, ProcessIdentity};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct Flaky(Arc<AtomicBool>);
    impl IdentityStore for Flaky {
        fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
            if self.0.load(Ordering::SeqCst) {
                Err("state dir is read-only".into())
            } else {
                Ok(())
            }
        }
        fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
            Ok(())
        }
        fn steering_changed(
            &mut self,
            _: &[(String, u32)],
            _: &[(String, u32, packetframe_vpp_offload::steer::RuleSet)],
        ) -> Result<(), String> {
            Ok(())
        }
    }

    let fake = Fake::start("spawn-clears");
    let failing = Arc::new(AtomicBool::new(true));
    let engine = ConvergenceEngine::new(
        &fake.path,
        Vec::new(),
        vec!["eth4".into()],
        1_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    let rt = Runtime::new(
        engine,
        Box::new(Mirror { routes: vec![] }),
        Box::new(SteeringUnavailable),
        Box::new(Flaky(Arc::clone(&failing))),
        Box::new(packetframe_vpp_offload::runtime::NoResources),
        // `spawn(binary, conf)` execs `binary -c conf`; /bin/true exits
        // immediately regardless, which is all this needs.
        "/bin/true",
        "/dev/null",
    );

    // First spawn: the child starts, the record fails, and persist-or-kill
    // abandons it — with the failure recorded.
    let (_, mut fx) = rt.views();
    assert!(fx.spawn().is_err(), "persist-or-kill must refuse");
    assert!(
        rt.status().store_error.is_some(),
        "the failed persist must be surfaced"
    );

    // The store recovers, and the retry spawn persists. That success makes
    // the whole record durable again, so the degradation must end with it.
    failing.store(false, Ordering::SeqCst);
    fx.spawn().expect("the retry spawn records cleanly");
    assert!(
        rt.status().store_error.is_none(),
        "a successful spawn persist left the earlier failure reported: {:?}",
        rt.status().store_error
    );
}

fn feed_runtime(
    fake: &Fake,
    feed: std::sync::Arc<packetframe_vpp_offload::feed::RouteFeed>,
    dev: String,
) -> Runtime {
    let engine = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: dev.clone(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![dev],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    Runtime::new(
        engine,
        Box::new(feed),
        Box::new(SteeringUnavailable),
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    )
}

/// A route learned **after** convergence reaches VPP.
///
/// The regression this exists for is a silent one. `drain_batch` used to
/// be called only while a resync was in flight, so once the module
/// settled into `Ready` — where it spends its life — nothing pulled the
/// source again. VPP would forward a frozen table, report healthy, and
/// pass readback verification, because verification samples the very
/// mirror it was synced against. Nothing would have said a word.
///
/// So the assertion is deliberately about the wire, not about counters:
/// the fake must actually receive the prefix.
///
/// The port is named after a real local interface, because the feed
/// resolves a neighbour's egress device through `if_indextoname` and the
/// engine matches that name against the configured ports. Inventing
/// "eth4" here would make every route unresolvable for a reason that has
/// nothing to do with what is under test.
#[test]
fn a_route_learned_after_convergence_still_reaches_vpp() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::Arc;

    let (ifindex, dev) = local_interface();
    let fake = Fake::start("late-route");
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    feed.route_resolved(fake_vpp::v4(0, 1), &[fake_vpp::nh()]);

    let rt = feed_runtime(&fake, feed.clone(), dev);
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert_eq!(
        rt.status().counts.installed,
        1,
        "the seeded route converged before the part under test"
    );
    let _ = fake.drain_events();

    // THE POINT: a new route arrives with the module already settled.
    let late_addr = [10u8, 0, 200, 0];
    feed.route_resolved(fake_vpp::v4(0, 200), &[fake_vpp::nh()]);

    // Hand-rolled rather than `run_until`, because the stop condition has
    // to accumulate the fake's events: `drain_events` empties the channel,
    // so a closure that polled it would throw away the very sighting it
    // was waiting for.
    let mut saw_late = false;
    let mut events = Vec::new();
    for _ in 0..64 {
        let t = {
            let (mut obs, mut fx) = rt.views();
            d.tick(now, &mut obs, &mut fx)
        };
        events.extend(t.events.clone());
        // Same seam the real loop uses; without it a completed verify
        // never lands and the module eventually reports a wedge, which
        // would bury this test's actual finding under restart noise.
        for e in rt.take_pending() {
            let (_, mut fx) = rt.views();
            events.extend(d.inject(now, e, &mut fx).events);
        }
        for e in fake.drain_events() {
            if let fake_vpp::Event::Route(r) = e {
                if r.addr == late_addr && r.is_add {
                    saw_late = true;
                }
            }
        }
        if saw_late {
            break;
        }
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }

    assert!(
        saw_late,
        "a route learned after convergence never reached VPP; events: {events:?}"
    );
    assert_eq!(
        d.state(),
        State::Ready,
        "and the module stayed Ready — a live delta is ordinary work, \
         not a reason to resync, unsteer, or re-verify"
    );
}

/// Each pull exactly fits one engine drain. Both the unchanged pass
/// (no writes) and the replacements must keep the service awake until
/// the feed, too, is empty.
#[test]
fn full_feed_batches_keep_draining_even_when_the_engine_goes_idle() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::engine::DRAIN_BATCH;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::Arc;

    let (ifindex, dev) = local_interface();
    let fake = Fake::start("feed-burst");
    let feed = Arc::new(RouteFeed::new());
    let other = "192.0.2.2".parse().unwrap();
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    feed.neighbour_resolved(other, MAC, ifindex);
    let table = first_steer_hold::table(2 * DRAIN_BATCH);
    for p in &table {
        feed.route_resolved(*p, &[fake_vpp::nh()]);
    }
    let rt = feed_runtime(&fake, feed.clone(), dev);
    first_steer_hold::handshake(&rt);
    let (mut obs, mut fx) = rt.views();
    let mut d = Driver::new();
    let t0 = Instant::now();
    d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    let (mut now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    let _ = fake.drain_events();

    for replace in [false, true] {
        if replace {
            for p in &table {
                feed.route_resolved(*p, &[other]);
            }
        } else {
            feed.requeue_via(&[fake_vpp::nh()]);
        }
        assert_eq!(feed.backlog(), table.len() as u64);
        for left in [DRAIN_BATCH, 0] {
            let t = d.tick(now, &mut obs, &mut fx);
            now += Duration::from_millis(1);
            let status = rt.status();
            assert_eq!(status.source_backlog, left as u64);
            assert_eq!(status.pending_ops, 0);
            assert_eq!(status.counts.installed, table.len() as u64);
            assert_eq!(d.state(), State::Ready);
            assert_eq!(t.sleep == Some(Duration::ZERO), left > 0, "{t:?}");
            let writes = fake
                .drain_events()
                .into_iter()
                .filter(|e| matches!(e, fake_vpp::Event::Route(_)))
                .count();
            assert_eq!(writes, if replace { DRAIN_BATCH } else { 0 });
        }
        let idle = d.tick(now, &mut obs, &mut fx);
        assert_ne!(idle.sleep, Some(Duration::ZERO));
        now += Duration::from_millis(1);
    }
}

/// Isolate the two ledger transitions per write and the separate restore
/// path. Build keys and intern single hops outside the timed sections.
#[test]
#[ignore = "measurement: run measure_ledger_ in release with --ignored --nocapture --test-threads=1"]
fn measure_ledger_transitions() {
    use packetframe_vpp_offload::fib_sync::installed_path_key;
    use packetframe_vpp_offload::sink::{
        Capacity, FamilyCounts, RouteLedger, RouteState, SinkCounts,
    };
    use std::hint::black_box;

    const N: u32 = 1_000_000;
    for (case, v6, stride) in [
        ("v4", false, 1),
        ("scattered", false, 0x9e37_79b1),
        ("v6", true, 1),
    ] {
        let keys: Vec<_> = (0..N)
            .map(|i| {
                let a = i.wrapping_mul(stride);
                if v6 {
                    IpPrefix::V6 {
                        addr: ((0x2001_0db8u128 << 96) | (u128::from(a) << 64)).to_be_bytes(),
                        prefix_len: 64,
                    }
                } else {
                    IpPrefix::V4 {
                        addr: a.to_be_bytes(),
                        prefix_len: 32,
                    }
                }
            })
            .collect();
        let [a, b]: [IpAddr; 2] = if v6 {
            [
                "2001:db8::1".parse().unwrap(),
                "2001:db8::2".parse().unwrap(),
            ]
        } else {
            [fake_vpp::nh(), "192.0.2.2".parse().unwrap()]
        };
        let capacity = Capacity::new(2_000_000);
        let mut ledger = RouteLedger::new(capacity);
        for (phase, hop) in [("seed", a), ("replace", b), ("restore", a)] {
            if phase == "restore" {
                ledger = RouteLedger::new(capacity);
            }
            let id = ledger.intern_paths(&[installed_path_key(hop, ASSIGNED_INDEX)]);
            let replacing = phase == "replace";
            let start = Instant::now();
            if phase == "restore" {
                for &p in &keys {
                    ledger.adopt_recorded(black_box(p), Some(id));
                }
            } else {
                for batch in keys.chunks(256) {
                    for &p in batch {
                        assert_eq!(
                            ledger.classify_resolved(black_box(p), 1),
                            RouteState::Installing { replacing }
                        );
                    }
                    for &p in batch {
                        ledger.commit_installed_via(p, Some(id));
                    }
                }
            }
            let ms = start.elapsed().as_secs_f64() * 1e3;
            assert_eq!(
                ledger.counts(),
                SinkCounts {
                    installed: if v6 { 0 } else { N.into() },
                    ..Default::default()
                }
            );
            assert_eq!(
                ledger.v6_counts(),
                FamilyCounts {
                    installed: if v6 { N.into() } else { 0 },
                    ..Default::default()
                }
            );
            assert_eq!(
                ledger.v4_nexthops(),
                if v6 { Default::default() } else { [hop].into() }
            );
            assert!(keys.iter().all(|&p| ledger.installed_via(p) == Some(id)));
            eprintln!("ledger {case} {phase} {ms:.4} ms");
        }
    }
}

/// Include the feed drain, supervisor, socket, replies and requested sleeps.
/// Enqueue before timing, then check the fake's entire FIB after each pass.
#[test]
#[ignore = "measurement: run measure_ledger_ in release with --ignored --nocapture --test-threads=1"]
fn measure_ledger_driver() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use packetframe_vpp_offload::fib_sync::{installed_path_key, path_key};
    use packetframe_vpp_offload::sink::SinkCounts;
    use std::sync::Arc;

    const N: u32 = 200_000;
    const BASE: u32 = 0x0a00_0000;
    let (ifindex, dev) = local_interface();
    let fake = Fake::start("ledger");
    let feed = Arc::new(RouteFeed::new());
    let a = fake_vpp::nh();
    let b = "192.0.2.2".parse().unwrap();
    for hop in [a, b] {
        feed.neighbour_resolved(hop, MAC, ifindex);
    }
    let enqueue = |hop| {
        for i in BASE..BASE + N {
            feed.route_resolved(
                IpPrefix::V4 {
                    addr: i.to_be_bytes(),
                    prefix_len: 32,
                },
                &[hop],
            );
        }
    };
    enqueue(a);
    let rt = feed_runtime(&fake, feed.clone(), dev);
    let mut driver = Driver::new();
    let t0 = Instant::now();
    assert!(rt.views().0.api_ready());
    driver.inject(t0, Event::Adopted { steered: false }, &mut rt.views().1);

    for (phase, hop) in [
        ("seed", a),
        ("unchanged", a),
        ("replace", b),
        ("replace-back", a),
    ] {
        if phase != "seed" {
            if phase == "unchanged" {
                feed.requeue_via(&[hop]);
            } else {
                enqueue(hop);
            }
            assert_eq!(feed.backlog(), u64::from(N));
        }
        let mut writes = 0;
        let mut passes = 0;
        let start = Instant::now();
        loop {
            let (mut obs, mut fx) = rt.views();
            let now = Instant::now();
            let tick = driver.tick(now, &mut obs, &mut fx);
            for event in rt.take_pending() {
                driver.inject(now, event, &mut fx);
            }
            rt.set_steered(driver.supervisor().is_steered());
            for event in fake.drain_events() {
                if let fake_vpp::Event::Route(r) = event {
                    assert!(r.is_add && !r.is_ip6 && !r.is_multipath);
                    writes += 1;
                }
            }
            passes += 1;
            if feed.backlog() == 0 && driver.state() == State::Ready {
                break;
            }
            assert!(passes < 1000, "driver failed to converge");
            let max = Duration::from_millis(50);
            let delay = tick.sleep.unwrap_or(max).min(max);
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }
        let ms = start.elapsed().as_secs_f64() * 1e3;
        let status = rt.status();
        assert_eq!(status.pending_ops, 0);
        assert_eq!(status.source_backlog, 0);
        assert_eq!(
            status.counts,
            SinkCounts {
                installed: N.into(),
                ..Default::default()
            }
        );
        assert_eq!(writes, if phase == "unchanged" { 0 } else { N });
        let expected = installed_path_key(hop, ASSIGNED_INDEX);
        let routes = fake.routes.lock().unwrap();
        assert_eq!(routes.len(), N as usize);
        for (i, (key, paths)) in (BASE..).zip(routes.iter()) {
            assert_eq!(*key, (i.to_be_bytes(), 32));
            assert_eq!(paths.len(), 1);
            assert_eq!(path_key(&paths[0]), expected);
        }
        eprintln!("ledger driver {phase} {ms:.4} ms {writes} writes {passes} passes");
    }
}

/// A real (ifindex, name) pair from this host.
///
/// Scanned rather than hard-coded: `lo` on Linux is `lo0` on macOS, and
/// this test runs on both.
fn local_interface() -> (u32, String) {
    for idx in 1..=16u32 {
        let mut buf = [0u8; 16];
        // SAFETY: `buf` is IF_NAMESIZE bytes, as the call requires.
        let rc = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr() as *mut libc::c_char) };
        if rc.is_null() {
            continue;
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        if let Ok(name) = std::str::from_utf8(&buf[..end]) {
            return (idx, name.to_string());
        }
    }
    panic!("no usable interface at index 1..16");
}

/// The kernel for the readdressing test: the router's addresses as the
/// background read last saw them, swappable mid-test, and every kernel
/// route leaving through `br-ix`, a bridge the member port is enslaved to,
/// which VPP can reach.
struct Readdressed {
    addrs: std::sync::Arc<std::sync::Mutex<packetframe_vpp_offload::topology::SelfNetworks>>,
    port: String,
}

impl packetframe_vpp_offload::topology::Topology for Readdressed {
    fn classify(
        &self,
        dev: &str,
    ) -> Result<Option<packetframe_vpp_offload::topology::DevKind>, String> {
        Ok((dev != "br-ix").then_some(packetframe_vpp_offload::topology::DevKind::Plain))
    }
    fn fdb(&self) -> Result<packetframe_vpp_offload::topology::FdbSnapshot, String> {
        Ok(Default::default())
    }
    fn port_vlans(&self) -> Result<packetframe_vpp_offload::topology::PortVlans, String> {
        Ok(Default::default())
    }
    fn master_of(&self, port: &str) -> Option<String> {
        (port == self.port).then(|| "br-ix".to_string())
    }
    fn bridge_l3(&self, _: &str, _: u16) -> Option<packetframe_vpp_offload::topology::BridgeL3> {
        None
    }
    fn fib_match(
        &self,
        _: IpPrefix,
    ) -> Result<packetframe_vpp_offload::topology::FibMatch, String> {
        Ok(packetframe_vpp_offload::topology::FibMatch::Unicast {
            oifs: vec!["br-ix".into()],
        })
    }
    fn self_networks(
        &self,
    ) -> Option<Result<packetframe_vpp_offload::topology::SelfNetworks, String>> {
        Some(Ok(self.addrs.lock().unwrap().clone()))
    }
}

/// The 2026-10-11 incident through the whole loop and the real route
/// feed. A subnet addressed after convergence, whose connected route the
/// feed carries via the router itself, read unresolvable for the life of
/// the process: the verdict that parked the module in Ready stayed
/// incomplete, and with it every retry of a held steer. Now the next
/// address refresh takes it out of the unresolvable count, and the verdict
/// re-runs on its own and passes, with no restart and no resync.
#[test]
fn a_subnet_addressed_while_running_clears_the_parked_verdict() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use packetframe_vpp_offload::topology::SelfNetworks;
    use std::sync::{Arc, Mutex};

    let pfx = |a: [u8; 4], len: u8| packetframe_common::config::Ipv4Prefix {
        addr: std::net::Ipv4Addr::from(a),
        prefix_len: len,
    };
    let session = pfx([198, 51, 100, 9], 30);
    let own = IpAddr::V4(session.addr);
    let lan = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let (ifindex, dev) = local_interface();
    let fake = Fake::start("readdressed-loop");
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    feed.route_resolved(
        IpPrefix::V4 {
            addr: [198, 51, 100, 128],
            prefix_len: 25,
        },
        &[fake_vpp::nh()],
    );
    feed.route_resolved(lan, &[own]);
    let addrs = Arc::new(Mutex::new(SelfNetworks::new([session], [])));

    let mut engine = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: dev.clone(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![dev.clone()],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_self_networks([session])
    .with_topology(Box::new(Readdressed {
        addrs: addrs.clone(),
        port: dev,
    }));
    engine.set_steer_exempts(vec![pfx([203, 0, 113, 0], 24)]);
    let rt = Runtime::new(
        engine,
        Box::new(feed.clone()),
        Box::new(SteeringUnavailable),
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    );

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    let s = rt.status();
    assert_eq!((s.counts.installed, s.counts.unresolvable), (1, 1));
    assert!(
        s.unresolvable_named.len() == 1
            && s.unresolvable_named[0].contains("sends it out br-ix, which VPP can reach"),
        "{:?}",
        s.unresolvable_named
    );
    assert!(
        s.last_verify
            .as_ref()
            .is_some_and(|v| v.awaits_clean_table()),
        "parked on an incomplete verdict: {:?}",
        s.last_verify.map(|v| v.summary())
    );

    // The LAN is addressed. The refresh rides the bridge-table read,
    // which is paced on the real clock.
    *addrs.lock().unwrap() = SelfNetworks::new([session, pfx([203, 0, 113, 1], 24)], []);
    std::thread::sleep(Duration::from_millis(2_100));
    run_until(&mut d, &rt, now, |_| {
        rt.status().last_verify.is_some_and(|v| v.passed())
    });
    let s = rt.status();
    assert_eq!(
        (
            s.counts.installed,
            s.counts.unresolvable,
            s.kernel_delivered_routes
        ),
        (1, 0, 1),
        "{:?}",
        s.unresolvable_named
    );
    assert_eq!(d.state(), State::Ready, "no resync, no restart");
}

/// A refused neighbour must not cost the batch its route deltas — proved
/// through the production seam, real `RouteFeed` included.
///
/// `RouteFeed::drain_changes` is destructive: it drains `neigh_pending`
/// and removes each route key from `pending`. So a neighbour send that
/// failed mid-batch returned before the route loop and those deltas were
/// gone from both tiers at once — out of the feed's pending map, never
/// into the engine's, retried by nothing. On a STEERED offload that is a
/// stale FIB with no signal: the withdrawn prefix keeps being forwarded
/// and the changed nexthop keeps resolving to its old adjacency, while
/// `installed`/`installing`/`withheld`/`unresolvable` all stay clean and
/// verify cannot see it (it samples prefixes the LEDGER believes
/// installed, and the ledger never learned these existed). Only a full
/// resync recovered.
///
/// Asserted on the wire and on the health surface: the deltas land on the
/// retry, and while they are owed the backlog says so rather than
/// reporting a converged table.
#[test]
fn a_refused_neighbour_does_not_cost_the_batch_its_routes() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::Arc;

    // VPP already holds the base nexthop, so the one refusal below lands
    // on the delta's adjacency rather than being spent during the resync.
    const EXISTING: &[([u8; 4], u32, [u8; 6], u8)] = &[([192, 0, 2, 1], ASSIGNED_INDEX, MAC, 1)];

    let (ifindex, dev) = local_interface();
    let fake = Fake::start_behaving(
        "refused-neigh-loop",
        Behaviour {
            reject_neighbour_adds: 1,
            existing_neighbours: EXISTING,
            ..Default::default()
        },
    );
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    feed.route_resolved(fake_vpp::v4(0, 1), &[fake_vpp::nh()]);

    let engine = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: dev.clone(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![dev],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    let rt = Runtime::new(
        engine,
        Box::new(feed.clone()),
        Box::new(SteeringUnavailable),
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    );

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert_eq!(rt.status().counts.installed, 1, "the base table converged");
    let _ = fake.drain_events();

    // One batch: a nexthop VPP will refuse, the withdrawal of the live
    // prefix, and a route through the new nexthop.
    let late_nh = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 23));
    let late_mac = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x17];
    feed.neighbour_resolved(late_nh, late_mac, ifindex);
    feed.route_withdrawn(fake_vpp::v4(0, 1));
    feed.route_resolved(fake_vpp::v4(0, 202), &[late_nh]);

    let mut refusal_seen = false;
    let mut owed_while_refused = 0;
    let mut saw_withdraw = false;
    let mut saw_late_add = false;
    for _ in 0..64 {
        let t = {
            let (mut obs, mut fx) = rt.views();
            d.tick(now, &mut obs, &mut fx)
        };
        for e in rt.take_pending() {
            let (_, mut fx) = rt.views();
            d.inject(now, e, &mut fx);
        }
        let status = rt.status();
        if let Some(why) = &status.drain_error {
            assert!(
                why.contains("refused the static neighbour for 192.0.2.23"),
                "the refusal must be reported as itself: {why}"
            );
            refusal_seen = true;
            owed_while_refused = owed_while_refused.max(status.source_backlog);
        }
        for e in fake.drain_events() {
            if let fake_vpp::Event::Route(r) = e {
                if r.addr == [10, 0, 1, 0] && !r.is_add {
                    saw_withdraw = true;
                }
                if r.addr == [10, 0, 202, 0] && r.is_add {
                    saw_late_add = true;
                }
            }
        }
        if saw_withdraw && saw_late_add {
            break;
        }
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }

    assert!(refusal_seen, "the test never reached the refusal it models");
    assert!(
        owed_while_refused >= 2,
        "the undelivered routes must be visible as owed while the send is \
         failing, not silently absent: backlog peaked at {owed_while_refused}"
    );
    assert!(
        saw_withdraw,
        "the withdrawal the refused batch carried never reached VPP — a \
         steered offload would still be forwarding that prefix"
    );
    assert!(
        saw_late_add,
        "nor did the route learned through the new nexthop"
    );
    assert_eq!(
        rt.status().source_backlog,
        0,
        "and nothing is left owed once the retry lands"
    );
    assert!(
        rt.status().drain_error.is_none(),
        "a recovered delta apply must stop being reported"
    );
}

/// A nexthop first seen **after** convergence gets its static neighbour
/// programmed, not just its device mapping.
///
/// This is #115's worst finding arriving through a different door. Giving
/// the nexthop a device is enough for `NexthopMap::resolve` to return
/// `Some`, so routes through it classify as resolvable and install — and
/// VPP, which runs without linux-cp and cannot resolve a nexthop
/// adjacency itself, has nothing to send them to. Readback verification does not catch it
/// either: it checks a route exists on an interface we own, deliberately
/// not that its adjacency resolves. Route acks, verify passes, every
/// packet drops.
#[test]
fn a_nexthop_first_seen_after_convergence_gets_its_adjacency() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::Arc;

    let (ifindex, dev) = local_interface();
    let fake = Fake::start("late-nexthop");
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    feed.route_resolved(fake_vpp::v4(0, 1), &[fake_vpp::nh()]);

    let engine = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: dev.clone(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![dev],
        1_000_000,
        FamilyPolicy::V4Only,
        packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    );
    let rt = Runtime::new(
        engine,
        Box::new(feed.clone()),
        Box::new(SteeringUnavailable),
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    );

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    let _ = fake.drain_events();

    // A nexthop the engine has never seen, arriving with a route through
    // it — the order the feed delivers them in is what the fix depends on.
    let late_nh = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
    let late_mac = [0x02, 0x00, 0x5e, 0x00, 0x00, 0x09];
    feed.neighbour_resolved(late_nh, late_mac, ifindex);
    feed.route_resolved(fake_vpp::v4(0, 201), &[late_nh]);

    let mut saw_neigh = false;
    for _ in 0..64 {
        let t = {
            let (mut obs, mut fx) = rt.views();
            d.tick(now, &mut obs, &mut fx)
        };
        for e in rt.take_pending() {
            let (_, mut fx) = rt.views();
            d.inject(now, e, &mut fx);
        }
        for e in fake.drain_events() {
            if let fake_vpp::Event::Neighbour { mac, .. } = e {
                if mac == late_mac {
                    saw_neigh = true;
                }
            }
        }
        if saw_neigh {
            break;
        }
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }

    assert!(
        saw_neigh,
        "the new nexthop's static neighbour was never programmed — its routes \
         would install, verify clean, and blackhole"
    );
}

/// Drill (d) on the shadow (2026-08-07), pinned end to end.
///
/// A daemon restart adopted a steered VPP forwarding a verified table,
/// and the adopted resync ran ~6 s later — against a route source whose
/// BGP feed had just reconnected and held almost nothing. The diff read
/// "the source is authoritative" literally and queued ~1M withdrawals
/// against the live dataplane; the drain began emptying the forwarding
/// table (5.43 s of measured loss), convergence failed, and the teardown
/// killed the very VPP preserve-on-restart exists to keep.
///
/// The fix under test: the adopted diff is DEFERRED while the source
/// holds less than the floor (`adopted / ADOPTED_SOURCE_FLOOR_DIVISOR`).
/// While deferred, nothing touches VPP — no withdrawals, no upserts, no
/// phase timeout however long bird takes — and the deferral is visible
/// on the status surface. When the source crosses the floor, the diff
/// runs and withdraws exactly what is genuinely gone.
#[test]
fn an_adopted_resync_waits_for_the_source_instead_of_withdrawing_the_table() {
    use std::sync::{Arc, Mutex};

    /// A mirror the test can fill while the runtime holds it — the
    /// route feed mid-reload, as a fixture.
    struct SharedMirror(Arc<Mutex<Vec<IpPrefix>>>);
    impl RouteSource for SharedMirror {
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
            for p in self.0.lock().unwrap().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }

    // The surviving VPP forwards six routes that look self-installed.
    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 3, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 4, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 5, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "loop-defer",
        fake_vpp::Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    // The feed has delivered one route of an eventual five: well below
    // the floor of 6/2 = 3.
    let shared = Arc::new(Mutex::new(vec![fake_vpp::v4(0, 0)]));
    let rt = runtime_with_source(&fake, Box::new(SharedMirror(shared.clone())));
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        // Steered — the case whose blackhole this exists to prevent.
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    assert_eq!(d.state(), State::AdoptedResyncing);
    rt.set_steered(true);

    // Hold below the floor for far longer than CONVERGENCE_BUDGET,
    // pacing the clock by each tick's own permitted sleep — jumping it
    // in big steps would outrun the ping cadence and fabricate a wedge
    // the way no wall clock ever does. Nothing may time out and nothing
    // may reach VPP's FIB.
    let mut now = t0;
    let mut held = Vec::new();
    let past_budget = t0 + Duration::from_secs(150);
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..2_000 {
            if now >= past_budget {
                break;
            }
            let t = d.tick(now, &mut obs, &mut fx);
            held.extend(t.events.clone());
            assert!(
                !t.events.contains(&Event::PhaseTimedOut),
                "the convergence budget must time the diff, not bird's reload: {:?}",
                t.events
            );
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "a deferred resync must not report complete: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                held.extend(d.inject(now, e, &mut fx).events);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(
        now >= past_budget,
        "the loop must actually outlast CONVERGENCE_BUDGET for this to prove anything"
    );
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "still converging, still steered, still untouched; saw {held:?}"
    );
    let touched: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        touched.is_empty(),
        "no route op may reach a live table while the source loads: {touched:?}"
    );
    assert_eq!(
        rt.status().resync_deferred,
        Some((1, 3)),
        "the deferral must be visible, not silent"
    );

    // The feed finishes: five routes survive, 10.0.5.0/24 was withdrawn
    // while packetframe was down.
    *shared.lock().unwrap() = (0..5).map(|i| fake_vpp::v4(0, i)).collect();

    let mut seen: Vec<Event> = Vec::new();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..64 {
            now += Duration::from_millis(100);
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            if seen.contains(&Event::SyncComplete) {
                break;
            }
        }
    }
    assert!(
        seen.contains(&Event::SyncComplete),
        "once the source crosses the floor the resync must actually run: {seen:?}"
    );
    assert!(
        rt.status().resync_deferred.is_none(),
        "the deferral must clear when the diff runs"
    );

    // And the diff withdrew exactly the route that is genuinely gone —
    // not the table.
    let deletes: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) if !r.is_add => Some((r.addr, r.len)),
            _ => None,
        })
        .collect();
    assert_eq!(
        deletes,
        vec![([10, 0, 5, 0], 24)],
        "one withdrawal for the one prefix the source really dropped"
    );
}

/// The floor is not the release condition — quiescence is. Pinned
/// against the second drill-(d) failure (shadow, 2026-08-08): the
/// floor-only gate released the diff at have=527,557 of an eventual
/// 1.05M, withdrew the not-yet-reloaded half from the live steered
/// VPP, and the drill flow measured 12.75 s of blackhole. A loading
/// feed passes through every count on its way to full, so a source
/// that keeps growing must keep deferring — however far past the
/// floor it is.
#[test]
fn a_source_still_growing_past_the_floor_keeps_deferring() {
    use std::sync::{Arc, Mutex};

    struct SharedMirror(Arc<Mutex<Vec<IpPrefix>>>);
    impl RouteSource for SharedMirror {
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
            for p in self.0.lock().unwrap().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }

    /// A stranger prefix per index, disjoint from the adopted set.
    fn stranger(i: usize) -> IpPrefix {
        IpPrefix::V4 {
            addr: [10, 9, (i / 250) as u8, (i % 250) as u8],
            prefix_len: 32,
        }
    }

    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 3, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 4, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 5, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "loop-grow",
        fake_vpp::Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    let shared = Arc::new(Mutex::new(vec![fake_vpp::v4(0, 0)]));
    let rt = runtime_with_source(&fake, Box::new(SharedMirror(shared.clone())));
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // The feed loads in big strides: every tick adds 200 routes — far
    // past the floor of 3 within two ticks, and far above the quiet
    // threshold every single tick. The mid-load reality, as a fixture.
    let mut now = t0;
    let mut n_strangers = 0usize;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..12 {
            {
                let mut g = shared.lock().unwrap();
                for i in n_strangers..n_strangers + 200 {
                    g.push(stranger(i));
                }
            }
            n_strangers += 200;
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "a growing source must keep the diff deferred, however far past the \
                 floor: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(d.state(), State::AdoptedResyncing);
    let touched: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        touched.is_empty(),
        "no route op may reach the live table while the feed grows: {touched:?}"
    );

    // The reload finishes: the last stride lands the surviving five of
    // the six adopted prefixes, then the feed goes quiet.
    {
        let mut g = shared.lock().unwrap();
        for i in 0..5u8 {
            g.push(fake_vpp::v4(0, i));
        }
    }
    let mut seen: Vec<Event> = Vec::new();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..128 {
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            if seen.contains(&Event::SyncComplete) {
                break;
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(
        seen.contains(&Event::SyncComplete),
        "a quiet, loaded source must release the diff: {seen:?}"
    );

    // And the withdrawal set is exactly the one genuinely-gone prefix,
    // not the half of the table that happened to load late.
    let deletes: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) if !r.is_add => Some((r.addr, r.len)),
            _ => None,
        })
        .collect();
    assert_eq!(
        deletes,
        vec![([10, 0, 5, 0], 24)],
        "one withdrawal for the one prefix the source really dropped"
    );
}

/// Quiescence is a rate over elapsed time, never a per-check delta —
/// pinned at production's check cadence.
///
/// The service loop caps its sleeps at 50 ms for stop-responsiveness,
/// so `drain_batch` can be checked twenty times a second. At that
/// cadence an 18k routes/s reload adds only ~900 per check — under any
/// plausible per-check threshold — so a per-check gate calls a
/// full-speed reload "quiet" and releases the diff ~150 ms into it
/// (review finding on this PR). This drives the gate at exactly that
/// cadence with per-check growth small and the RATE unmistakably a
/// reload, and insists the diff stays shut.
#[test]
fn quiescence_is_a_rate_not_a_per_check_delta() {
    use std::sync::{Arc, Mutex};

    struct SharedMirror(Arc<Mutex<Vec<IpPrefix>>>);
    impl RouteSource for SharedMirror {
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
            for p in self.0.lock().unwrap().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }
    fn stranger(i: usize) -> IpPrefix {
        IpPrefix::V4 {
            addr: [10, 8, (i / 250) as u8, (i % 250) as u8],
            prefix_len: 32,
        }
    }

    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 3, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 4, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 5, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "loop-cadence",
        fake_vpp::Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    let shared = Arc::new(Mutex::new(vec![fake_vpp::v4(0, 0)]));
    let rt = runtime_with_source(&fake, Box::new(SharedMirror(shared.clone())));
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // 30 routes per 50 ms check: tiny per check, 600/s as a rate —
    // ten times the quiet threshold. The clock advances by the 50 ms
    // production cap regardless of the tick's requested sleep, which
    // is exactly what the service loop does.
    let mut now = t0;
    let mut n = 0usize;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..80 {
            {
                let mut g = shared.lock().unwrap();
                for i in n..n + 30 {
                    g.push(stranger(i));
                }
            }
            n += 30;
            now += Duration::from_millis(50);
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "a reload checked often enough to look small per-check must still \
                 read as loading: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
        }
    }
    assert_eq!(d.state(), State::AdoptedResyncing);
    assert!(
        fake.drain_events()
            .into_iter()
            .all(|e| !matches!(e, fake_vpp::Event::Route(_))),
        "no route op may reach the live table during the reload"
    );

    // The reload ends; the source completes and goes quiet. Release
    // needs SOURCE_QUIET_FOR of sustained quiet, then the diff runs.
    {
        let mut g = shared.lock().unwrap();
        for i in 0..5u8 {
            g.push(fake_vpp::v4(0, i));
        }
    }
    let mut seen: Vec<Event> = Vec::new();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..128 {
            now += Duration::from_millis(50);
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            if seen.contains(&Event::SyncComplete) {
                break;
            }
        }
    }
    assert!(
        seen.contains(&Event::SyncComplete),
        "a quiet, loaded source must release the diff: {seen:?}"
    );
    let deletes: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) if !r.is_add => Some((r.addr, r.len)),
            _ => None,
        })
        .collect();
    assert_eq!(
        deletes,
        vec![([10, 0, 5, 0], 24)],
        "one withdrawal for the one prefix the source really dropped"
    );
}

/// A dead source never releases a populated adoption — at any scale.
///
/// `adopted = 1` floors to zero under integer division, and a floor of
/// zero is satisfied by an EMPTY source: dead feed, perfectly quiet,
/// gate opens, diff withdraws the one route the VPP is forwarding with
/// (review finding). The floor is clamped to 1 for any populated
/// adoption; this holds a one-route survivor against an empty source
/// far past the quiet window and insists nothing moves.
#[test]
fn a_dead_source_never_releases_a_populated_adoption() {
    const ONE: &[([u8; 4], u8, u32, bool)] = &[([10, 0, 0, 0], 24, ASSIGNED_INDEX, true)];
    let fake = Fake::start_behaving(
        "loop-dead-feed",
        fake_vpp::Behaviour {
            existing_routes: ONE,
            ..Default::default()
        },
    );
    // The feed never delivers anything: the daemon restarted and its
    // route source is dead.
    let rt = runtime_with_source(&fake, Box::new(Mirror { routes: Vec::new() }));
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // Far past SOURCE_QUIET_FOR: a dead feed is perfectly quiet, so
    // only the floor stands between it and the diff.
    let mut now = t0;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..200 {
            now += Duration::from_millis(100);
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "a dead source must never satisfy the gate: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "still holding, still steered"
    );
    assert!(
        fake.drain_events()
            .into_iter()
            .all(|e| !matches!(e, fake_vpp::Event::Route(_))),
        "the sole live route must not be withdrawn"
    );
}

/// Quiescence is measured on the change counter, not on net table size.
///
/// A source churning in place — every add balanced by a withdrawal —
/// has zero net growth and is anything but quiet; releasing the diff
/// into that turbulence withdraws whatever the churn has not yet
/// restored (review finding). This holds a source whose SIZE never
/// moves while its change counter runs hot, far past the quiet window,
/// and insists the diff stays shut; when the churn stops, it releases.
#[test]
fn balanced_churn_is_not_quiescence() {
    use std::sync::{Arc, Mutex};

    /// Fixed-size route set with an explicit activity counter.
    struct ChurningMirror {
        routes: Vec<IpPrefix>,
        seq: Arc<Mutex<u64>>,
    }
    impl RouteSource for ChurningMirror {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in &self.routes {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            *self.seq.lock().unwrap()
        }
    }

    const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 3, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 4, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 5, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "loop-churn",
        fake_vpp::Behaviour {
            existing_routes: EXISTING,
            ..Default::default()
        },
    );
    let seq = Arc::new(Mutex::new(0u64));
    // Above the floor from the first check: five of the six adopted
    // prefixes. Only the churn keeps the gate shut.
    let rt = runtime_with_source(
        &fake,
        Box::new(ChurningMirror {
            routes: (0..5).map(|i| fake_vpp::v4(0, i)).collect(),
            seq: seq.clone(),
        }),
    );
    let mut d = Driver::new();
    let t0 = Instant::now();

    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // 100 mutations per 100 ms check = 1000/s, fifteen times the quiet
    // threshold — with the table size frozen throughout.
    let mut now = t0;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..60 {
            *seq.lock().unwrap() += 100;
            now += Duration::from_millis(100);
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "balanced churn has zero net growth and must still read as \
                 loading: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
        }
    }
    assert_eq!(d.state(), State::AdoptedResyncing);
    assert!(
        fake.drain_events()
            .into_iter()
            .all(|e| !matches!(e, fake_vpp::Event::Route(_))),
        "no route op may reach the live table during churn"
    );

    // The churn stops; the gate releases and the diff withdraws exactly
    // the one genuinely-gone prefix.
    let mut seen: Vec<Event> = Vec::new();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..128 {
            now += Duration::from_millis(100);
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            if seen.contains(&Event::SyncComplete) {
                break;
            }
        }
    }
    assert!(
        seen.contains(&Event::SyncComplete),
        "a genuinely quiet source must release the diff: {seen:?}"
    );
    let deletes: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) if !r.is_add => Some((r.addr, r.len)),
            _ => None,
        })
        .collect();
    assert_eq!(deletes, vec![([10, 0, 5, 0], 24)]);
}

/// Fixtures shared by the steered-adoption tests below.
mod steered {
    use super::*;
    use std::sync::{Arc, Mutex};

    pub struct SharedMirror(pub Arc<Mutex<Vec<IpPrefix>>>);
    impl RouteSource for SharedMirror {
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
            for p in self.0.lock().unwrap().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }

    /// A NIC that acknowledges both directions and remembers the order
    /// they happened in — the ordering IS the property under test.
    pub struct RecordingSteering {
        pub rules: Vec<(String, u32)>,
        pub log: Arc<Mutex<Vec<&'static str>>>,
    }
    impl packetframe_vpp_offload::runtime::Steering for RecordingSteering {
        fn installed_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn target_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn missing_from_nic(
            &self,
        ) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
            // No NIC behind this double, so nothing can be missing from one.
            Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
        }
        fn configured_ports(&self) -> usize {
            1
        }
        fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
            self.log.lock().unwrap().push("steer");
            self.rules = vec![("eth4".into(), 1)];
            Ok(packetframe_vpp_offload::runtime::SteerOutcome::Steered)
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.log.lock().unwrap().push("unsteer");
            self.rules.clear();
            Ok(())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.rules.clone()
        }
        fn retarget(
            &mut self,
            _targets: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>,
        ) {
        }
    }

    /// The surviving VPP forwards six routes.
    pub const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 2, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 3, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 4, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 5, 0], 24, ASSIGNED_INDEX, true),
    ];

    pub type Log = Arc<Mutex<Vec<&'static str>>>;
    pub type SharedRoutes = Arc<Mutex<Vec<IpPrefix>>>;
    pub type Session = Arc<packetframe_common::fib::FeedSession>;

    /// Raise the session with its new epoch already reconciled: what the
    /// BMP station does for a stream no earlier stream's routes can linger
    /// behind, and what any route source's InitiationComplete stamps. For
    /// tests of the steered release's floor and quiet legs, which would
    /// otherwise also wait for the route source to say its dump is
    /// complete — the leg its own tests cover.
    pub fn raise_reconciled(session: &packetframe_common::fib::FeedSession) {
        session.set_up(true);
        session.mark_reconciled();
    }

    /// A steered adoption over a six-route VPP, mirror starting with
    /// `initial` routes, rules already in the NIC. The pre-dump floor
    /// is `capacity / 16` — and that the floor is capacity-derived and
    /// never 6/2 = 3 is itself evidence the adopted table has not been
    /// READ, which is the stall these tests forbid.
    pub fn fixture(
        name: &str,
        initial: &[IpPrefix],
        capacity: u64,
    ) -> (Fake, SharedRoutes, Log, Runtime, Session) {
        let fake = Fake::start_behaving(
            name,
            fake_vpp::Behaviour {
                existing_routes: EXISTING,
                track_routes: true,
                ..Default::default()
            },
        );
        let shared: SharedRoutes = Arc::new(Mutex::new(initial.to_vec()));
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let rt = runtime_custom(
            &fake,
            Box::new(SharedMirror(shared.clone())),
            Box::new(RecordingSteering {
                rules: vec![("eth4".into(), 1)],
                log: log.clone(),
            }),
            capacity,
        );
        // Down until a test raises it, exactly like the real handle
        // before the listener's first Established.
        let session: Session = Arc::new(packetframe_common::fib::FeedSession::new());
        rt.feed_session(session.clone());
        (fake, shared, log, rt, session)
    }

    /// Adopt-steered, then confirm ticks below the release leave VPP
    /// exactly as found: no route op, no steering transition.
    pub fn adopt_and_hold(
        d: &mut Driver,
        rt: &Runtime,
        fake: &Fake,
        log: &Log,
        t0: Instant,
        ticks: usize,
    ) -> Instant {
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready(), "the fake must answer the handshake");
        }
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        }
        assert_eq!(d.state(), State::AdoptedResyncing);
        rt.set_steered(true);

        let mut now = t0;
        let (mut obs, mut fx) = rt.views();
        for _ in 0..ticks {
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "nothing may complete while the fallback is unproven: {:?}",
                t.events
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        assert!(
            log.lock().unwrap().is_empty(),
            "no steering transition below the release: {:?}",
            log.lock().unwrap()
        );
        let touched: Vec<_> = fake
            .drain_events()
            .into_iter()
            .filter_map(|e| match e {
                fake_vpp::Event::Route(r) => Some(r),
                _ => None,
            })
            .collect();
        assert!(
            touched.is_empty(),
            "no route op may reach a steered VPP before the unsteer: {touched:?}"
        );
        now
    }

    /// `run_until` with a caller-chosen bound, for stop conditions that
    /// legitimately need many paced ticks (long deferral holds).
    pub fn run_paced(
        d: &mut Driver,
        rt: &Runtime,
        mut now: Instant,
        max_ticks: usize,
        stop: impl Fn(&Driver) -> bool,
    ) -> (Instant, Vec<Event>) {
        let (mut obs, mut fx) = rt.views();
        let mut seen = Vec::new();
        for _ in 0..max_ticks {
            if stop(d) {
                return (now, seen);
            }
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            for e in rt.take_pending() {
                let it = d.inject(now, e, &mut fx);
                seen.extend(it.events);
            }
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        panic!("loop did not reach the stop condition; events: {seen:?}");
    }

    /// The withdrawals the fake saw, sorted for a stable comparison.
    pub fn deletes(fake: &Fake) -> Vec<([u8; 4], u8)> {
        let mut v: Vec<_> = fake
            .drain_events()
            .into_iter()
            .filter_map(|e| match e {
                fake_vpp::Event::Route(r) if !r.is_add => Some((r.addr, r.len)),
                _ => None,
            })
            .collect();
        v.sort_unstable();
        v
    }
}

/// The drill-(d10) regression (shadow, 2026-08-09): a steered adoption
/// must not read VPP's FIB while traffic is on it. `ip_route_dump` is
/// not mp-safe, so VPP parks every worker in barrier sync for the whole
/// walk — ~5.4 s at the reference table, dropped at the NIC where no
/// counter sees it, and invariant across six drill runs because every
/// one of them ran the dump at attach. The sequence under test: nothing
/// touches VPP until the source is loaded and quiet; then the
/// supervisor unsteers FIRST; the dump runs against an idle VPP; and
/// steering returns only after the verified resync.
/// An operator can take traffic OFF while an adopted resync is still
/// deferred — the rollback lever the deferral used to swallow.
///
/// A deferral can hold indefinitely: the release gate needs the feed
/// loaded and quiet, and a feed whose churn never yields that quiet
/// never releases it. For its whole length `reconfigure` answered "not
/// converged" while traffic was still going through VPP, so the only
/// way off was stopping the daemon. That is a teardown, not a rollback.
///
/// The assertion is that the removal reaches the NIC double. An
/// acknowledgement with no removal behind it is the failure this arm
/// could most easily have shipped — relaxing admission alone would have
/// produced exactly that, since `UnsteerRequested` had no transition
/// outside `Ready | Steered` and would have fallen to the catch-all.
#[test]
fn an_operator_can_unsteer_a_held_deferral() {
    let (fake, _shared, log, rt, _session) =
        steered::fixture("unsteer-held-deferral", &[fake_vpp::v4(0, 0)], 160);
    let mut d = Driver::new();
    // Holds through 40 ticks with the gate unreleased, and asserts on
    // the way that no steering transition and no route op happened.
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 40);
    assert_eq!(d.state(), State::AdoptedResyncing, "still deferred");

    {
        let (_, mut fx) = rt.views();
        d.inject(now, Event::UnsteerRequested, &mut fx);
        for e in rt.take_pending() {
            d.inject(now, e, &mut fx);
        }
    }

    assert_eq!(
        log.lock().unwrap().clone(),
        vec!["unsteer"],
        "the rules must actually leave the NIC"
    );
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "and the convergence in flight is untouched: this is a rollback, not an abort \
         — collapsing to Ready would drop a deferral that still owes a FIB dump"
    );
}

#[test]
fn a_steered_adoption_unsteers_before_reading_vpps_fib() {
    let (fake, shared, log, rt, session) =
        steered::fixture("steered-adopt", &[fake_vpp::v4(0, 0)], 160);
    steered::raise_reconciled(&session);
    let mut d = Driver::new();
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 40);
    assert_eq!(
        rt.status().resync_deferred,
        Some((1, 10)),
        "the floor must be capacity-derived (160/16), not adopted-derived (6/2) — \
         an adopted-derived floor means the FIB was read while steered"
    );

    // The feed finishes: twelve routes, two of VPP's six genuinely
    // withdrawn while packetframe was down.
    *shared.lock().unwrap() = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();

    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);

    // The order is the contract: traffic left VPP before its FIB was
    // read, and returned only through the verified path.
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "unsteer must precede the dump and the re-steer must be the last transition"
    );
    assert!(
        events.contains(&Event::SyncComplete) && events.contains(&Event::VerifyPassed),
        "the reconciliation must actually run once unsteered: {events:?}"
    );
    assert!(
        rt.status().resync_deferred.is_none(),
        "the deferral must clear when the reconciliation runs"
    );
    // And the diff withdrew exactly the prefixes the source dropped —
    // proof the dump ran and seeded the withdrawal universe.
    assert_eq!(
        steered::deletes(&fake),
        vec![([10, 0, 4, 0], 24), ([10, 0, 5, 0], 24)],
        "two withdrawals for the two prefixes the source really dropped"
    );
}

/// The floor answers SIZE and nothing else, so meeting it must not
/// release alone (review finding): a small `expected-routes` shrinks
/// the floor beneath what neighbour-synthesized local routes supply
/// with the feed dead, and unsteering onto those is the blackhole
/// every round of this gate has been about. Liveness is the session
/// handle to answer, on the floor path too — and turning the session
/// on is exactly what lets the same state release.
#[test]
fn a_met_floor_without_a_live_session_stays_deferred() {
    // Capacity 160 -> floor 10; twelve routes meet it. The session is
    // down: this mirror is a husk, however comfortably it clears the
    // floor.
    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, shared, log, rt, session) = steered::fixture("steered-floor-dead", &full, 160);
    let mut d = Driver::new();
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 400);
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a met floor with a dead session must stay deferred"
    );
    let _ = shared;

    // The session comes up. The very same mirror is now evidence — but
    // not INSTANTLY: quiet accumulated while the feed was down attests
    // nothing, so the clock restarts at the up-transition (review
    // finding: without the reset, the first OPEN after an outage
    // released on stale quiet before a single route had arrived).
    steered::raise_reconciled(&session);
    let mut now = now;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..4 {
            let _t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += Duration::from_millis(100);
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "the up-transition must restart the quiet clock, not release on stale quiet"
    );
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// The narrowed contract: a below-floor table with no authority NEVER
/// releases — deliberately. The session is up, the mirror loaded and
/// quiet for minutes, and nothing honest can say a 100-route mirror is
/// complete when the operator declared sizing for 4096-route scale.
/// The remedy lives in the health text (size expected-routes within
/// 16x of the real table, or add bird); the small-table heuristic that
/// used to guess here was deleted after ten review rounds of corner
/// cases and a fleet-path wedge (#151/#152 retrospective).
#[test]
fn a_below_floor_table_without_an_authority_defers_forever() {
    // Capacity 4096 -> floor 256. The whole table is 100 routes,
    // session up, quiet far past every window that ever existed.
    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..96).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, _shared, log, rt, session) = steered::fixture("steered-below-floor", &full, 4096);
    session.set_up(true);
    let mut d = Driver::new();
    let _ = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 2_000);
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "below the floor with no authority, the deferral is the designed terminal state"
    );
    assert_eq!(
        rt.status().resync_deferred,
        Some((100, 256)),
        "and it is visible, with the floor named"
    );
}

/// A dead source releases nothing, ever - and "dead" means the
/// SESSION is down, not any particular mirror size. Local-prefix ARP
/// scavenging can synthesize hundreds of routes with no bird behind
/// them (review finding: up to 1024 hosts), so the husk left after a
/// session death can dwarf any count threshold. With the session
/// handle down, no amount of quiet releases: unsteering onto a
/// fallback that lost its feed is the original disaster. Held deferred
/// with health degraded - stale-but-verified forwarding plus an alarm
/// beats an outage.
#[test]
fn a_dead_source_never_triggers_the_unsteer() {
    let (fake, shared, log, rt, session) = steered::fixture("steered-dead", &[], 4096);
    let mut d = Driver::new();
    // Far past every quiet window at <=250 ms a tick, empty.
    let mut now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 2_000);
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "an empty, silent source must hold the adoption deferred forever"
    );

    // The session died and left a LARGE husk: two hundred synthesized
    // local routes that never came from bird. Quiet past every window,
    // session down, still no release.
    session.set_up(false);
    *shared.lock().unwrap() = (0..200).map(|i| fake_vpp::v4(3, i)).collect();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..2_000 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a session-less husk must not count as a loaded table, whatever its size"
    );
    assert!(
        log.lock().unwrap().is_empty(),
        "no steering transition on a dead source: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(
        rt.status().resync_deferred,
        Some((200, 256)),
        "and the deferral must be visible, not silent"
    );
}

/// A configured authority that says Incomplete VETOES the proxies: a
/// met floor and a live, quiet session must not out-vote a verdict
/// that the mirror is missing more than the drift policy allows
/// (review finding: a load stalling two seconds past the floor would
/// otherwise unsteer onto a table the authority had condemned). The
/// same state releases the moment the authority agrees.
#[test]
fn an_incomplete_verdict_vetoes_every_proxy_release() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, _shared, log, rt, session) = steered::fixture("steered-veto", &full, 160);
    session.set_up(true);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    // The authority knows the world is ~1000 routes; the mirror holds
    // twelve. Floor met, session live, quiet - and condemned.
    handle.publish(CompletenessReport {
        authority_routes: 1000,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let mut d = Driver::new();
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 400);
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "an Incomplete verdict must hold every proxy release"
    );

    // The authority agrees: the ordinary release proceeds.
    handle.publish(CompletenessReport {
        authority_routes: 12,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// The veto-driven revocation: the authority turns Incomplete after
/// the unsteer landed. The restoration steer must BYPASS the
/// completeness gate - a plain steer refuses on exactly the verdict
/// that caused the revocation, which parked traffic forever on the
/// condemned fallback while the intact adoptee idled (review finding).
#[test]
fn a_condemning_verdict_cannot_block_its_own_revocations_restore() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, _shared, log, rt, session) = steered::fixture("steered-veto-restore", &full, 160);
    session.set_up(true);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    handle.publish(CompletenessReport {
        authority_routes: 12,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let mut d = Driver::new();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(Instant::now(), Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // Tick until the unsteer lands, then the authority condemns the
    // mirror before the dump tick.
    let mut now = Instant::now();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..512 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            rt.set_steered(d.supervisor().is_steered());
            let unsteer_landed = log.lock().unwrap().as_slice() == ["unsteer"];
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
            if unsteer_landed {
                break;
            }
        }
    }
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer"],
        "window reached"
    );
    handle.publish(CompletenessReport {
        authority_routes: 1000,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    // The veto revokes; the restore must go through DESPITE the
    // verdict - that is the entire point of the ungated action.
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..512 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
            if log.lock().unwrap().len() == 2 {
                break;
            }
        }
    }
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "the condemning verdict must not block the restoration it caused"
    );
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "steered again, still waiting"
    );
    let touched: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        touched.is_empty(),
        "no dump, no diff under the veto: {touched:?}"
    );
}

/// A still-valid Converged report must not carry a mirror that has
/// SINCE shrunk past the drift policy through the floor release: the
/// authority's word is recomputed against the mirror as it is now, on
/// every path, not just the completeness release (review finding: the
/// veto trusted the cached verdict while only `complete` recomputed).
#[test]
fn a_stale_convergence_cannot_carry_a_shrunken_mirror() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, shared, log, rt, session) = steered::fixture("steered-shrunk", &full, 160);
    session.set_up(true);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    // The authority saw twelve of twelve — and then the mirror lost
    // one route while the report stayed fresh and Converged. Eleven
    // still clears the floor of ten; the drift (1/12) does not clear
    // the 1% policy, and that must gate the FLOOR path too.
    handle.publish(CompletenessReport {
        authority_routes: 12,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    shared.lock().unwrap().pop();
    let mut d = Driver::new();
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 400);
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a shrunken mirror under a stale Converged must not release"
    );

    // The route returns: the authority's recomputed word agrees again.
    shared.lock().unwrap().push(fake_vpp::v4(1, 7));
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// A reconnect dump REANNOUNCES an unchanged table: the mirror never
/// moves, so a mutation counter reads quiet while the stream is at
/// full rate (review finding - the no-change early return in the
/// programmer swallows every unchanged route before the tee). The
/// session pulse counter is what keeps the gate loud: frames count,
/// changed or not.
#[test]
fn a_reannouncement_dump_holds_the_gate_loud() {
    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (_fake, _shared, log, rt, session) = steered::fixture("steered-reannounce", &full, 160);
    steered::raise_reconciled(&session);
    let mut d = Driver::new();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(Instant::now(), Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // Floor met (12 >= 10), session up, mirror frozen - and the stream
    // hammering: 200 pulses per tick stays far above the 64/s quiet
    // rate at any driver cadence. Nothing may release.
    let mut now = Instant::now();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..100 {
            for _ in 0..200 {
                session.pulse();
            }
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "an actively streaming dump must hold the gate, mirror movement or not"
    );
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());

    // The stream ends: quiet is real now, and the cycle proceeds.
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// The revocation window: the gate released, the unsteer was
/// acknowledged - and the feed dropped before the dump ran. The
/// adopted FIB is still whole, so the traffic goes BACK onto it
/// (review finding: parking here left traffic on a fallback that a
/// BMP PeerDown was simultaneously emptying). When readiness returns,
/// the ordinary cycle resumes from the top.
#[test]
fn a_revoked_fallback_re_steers_the_intact_adopted_vpp() {
    let full: Vec<IpPrefix> = (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect();
    let (fake, _shared, log, rt, session) = steered::fixture("steered-revoke", &full, 160);
    steered::raise_reconciled(&session);
    let mut d = Driver::new();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(Instant::now(), Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // Tick until the unsteer lands, then IMMEDIATELY drop the session
    // - the dump must not run on the next tick.
    let mut now = Instant::now();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..512 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            rt.set_steered(d.supervisor().is_steered());
            let unsteer_landed = log.lock().unwrap().as_slice() == ["unsteer"];
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
            if unsteer_landed {
                break;
            }
        }
    }
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer"],
        "window reached"
    );
    session.set_up(false);

    // The revocation path: traffic back on the intact VPP, no dump —
    // and IMMEDIATELY: the safety restoration must not wait out the
    // preceding unsteer request's pace window (review finding: the
    // shared throttle held it ~5 s while PeerDown emptied the
    // fallback). Three ticks is transport, not throttle.
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..3 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
            if log.lock().unwrap().len() == 2 {
                break;
            }
        }
    }
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "revoked readiness must put traffic back on the adopted VPP"
    );
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "still waiting, steered again"
    );
    let touched: Vec<_> = fake
        .drain_events()
        .into_iter()
        .filter_map(|e| match e {
            fake_vpp::Event::Route(r) => Some(r),
            _ => None,
        })
        .collect();
    assert!(
        touched.is_empty(),
        "the dump and diff must not have run against the revoked window: {touched:?}"
    );

    // Readiness returns, the new stream reconciled: the ordinary cycle
    // completes from the top.
    steered::raise_reconciled(&session);
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    // Consecutive duplicates collapse before comparing: the paced
    // RestoreSteer re-ask fires again if the wait outlasts its pace
    // window, and re-asserting a complete set is an idempotent
    // reconcile by design — the ORDER of transitions is the contract,
    // not their repeat count.
    let mut transitions = log.lock().unwrap().clone();
    transitions.dedup();
    assert_eq!(
        transitions.as_slice(),
        &["unsteer", "steer", "unsteer", "steer"],
        "the resumed cycle repeats the full sequence"
    );
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// Where a bird exists, completeness is the exact readiness signal -
/// but a report is a snapshot, so it releases only alongside CURRENT
/// session liveness (review finding: a PeerDown wipe inside the
/// report's validity window must not ride a stale Converged onto an
/// empty fallback). With both in hand it releases a table the capacity
/// floor is wrong about without waiting out the hold time.
#[test]
fn completeness_releases_a_below_floor_table_promptly() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let (fake, shared, log, rt, session) = steered::fixture("steered-complete", &[], 160);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    let mut d = Driver::new();
    let mut now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 20);

    *shared.lock().unwrap() = (0..4).map(|i| fake_vpp::v4(0, i)).collect();
    handle.publish(CompletenessReport {
        authority_routes: 4,
        mirror_routes: 4,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    // A Converged report with the session DOWN is a snapshot of a
    // world that may have ended - it must not release by itself.
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..200 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a cached Converged without current liveness must not release"
    );
    session.set_up(true);

    // The authority is the release for a below-floor table.
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// A session flap demotes the attested door, and a report published
/// after the flap restores it.
///
/// The demotion is right — a report from before the reconnect cannot
/// attest that routes belong to the current stream — but it has to
/// expire, or an ordinary bird restart during a deferral is terminal:
/// a below-floor table has no other door, so it would never release at
/// all. Both halves are asserted, because a fix that simply stopped
/// demoting would pass a test that only checked the second.
#[test]
fn a_flap_demotes_attestation_only_until_a_newer_report_arrives() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let (fake, shared, log, rt, session) = steered::fixture("steered-reflap", &[], 160);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    let mut d = Driver::new();
    let mut now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 20);

    *shared.lock().unwrap() = (0..4).map(|i| fake_vpp::v4(0, i)).collect();
    // Raise, then let the deferral OBSERVE the raise: the epoch is
    // baselined at the first live observation, so flapping before any
    // tick would baseline onto the post-flap epoch and there would be
    // no flap to see. Nothing releases in this window — with no report
    // published the authority word is a veto.
    session.set_up(true);
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..40 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "no report yet — the authority vetoes, nothing has released"
    );

    // A report lands, and THEN the session bounces, so the report
    // predates the current stream and cannot attest it.
    handle.publish(CompletenessReport {
        authority_routes: 4,
        mirror_routes: 4,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    session.set_up(false);
    session.set_up(true);
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..400 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a report older than the flap cannot attest the current stream"
    );
    assert!(
        log.lock().unwrap().is_empty(),
        "nothing may be unsteered on pre-flap evidence: {:?}",
        log.lock().unwrap()
    );

    // A NEWER REPORT IS NOT ENOUGH, and this is the half that matters:
    // the checker compares counts, and a mirror still carrying the
    // previous session's unseen routes keeps the count aligned, so a
    // positive post-flap report can sit over a half-current mirror.
    handle.publish(CompletenessReport {
        authority_routes: 4,
        mirror_routes: 4,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..400 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert_eq!(
        d.state(),
        State::AdoptedResyncing,
        "a fresher report is a count comparison, not proof the mirror is \
         this session's — it must not restore attestation"
    );

    // The stale-route GC completing for this epoch is what does.
    session.mark_reconciled();
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "the current epoch's GC restores the attested release"
    );
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// Twelve routes, over the floor of a 160-route sizing (10).
fn twelve() -> Vec<IpPrefix> {
    (0..4)
        .map(|i| fake_vpp::v4(0, i))
        .chain((0..8).map(|i| fake_vpp::v4(1, i)))
        .collect()
}

/// An unattested release waits for the route source to say its dump is
/// complete, however long the stream stays still.
///
/// On 2026-10-12 a CPU-starved FRR paused five seconds 384 UPDATEs into a
/// full-table dump. Five seconds of literal stillness was all an
/// unattested release asked for, so a pause like that past the floor
/// would release a steered deferral onto a partial mirror, and the diff
/// withdraws from VPP every route the mirror lacks. The route source's own
/// InitiationComplete is the evidence a release with no authority may not
/// undercut, and the feed session's reconciliation of its current epoch is
/// where that lands. The row says what is outstanding, because nothing
/// else on the box would.
#[test]
fn an_unattested_release_waits_for_the_route_sources_initiation_complete() {
    use first_steer_hold::{report, row};
    use packetframe_common::module::HealthState;
    use packetframe_vpp_offload::runtime::UNATTESTED_QUIET_FOR;
    use packetframe_vpp_offload::status::SUBSYS_FIB;

    // The session is up — its first UPDATE raised it — and the dump has
    // stalled past the floor. Nothing has reconciled the epoch.
    let (fake, _shared, log, rt, session) =
        steered::fixture("steered-unattested-pause", &twelve(), 160);
    session.set_up(true);
    let mut d = Driver::new();
    let t0 = Instant::now();
    // Holds, asserting on the way that nothing was unsteered and no route
    // op reached the steered VPP.
    let now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, t0, 400);
    assert!(
        now.duration_since(t0) >= 3 * UNATTESTED_QUIET_FOR,
        "the premise: the stream stayed still well past the unattested window ({:?})",
        now.duration_since(t0)
    );
    assert_eq!(d.state(), State::AdoptedResyncing);
    assert!(
        rt.status().awaiting_reconciliation,
        "the status names the reconciliation as what is outstanding"
    );
    let (state, msg) = row(&report(&d, &rt, now), SUBSYS_FIB);
    assert_eq!(state, HealthState::Degraded, "{msg}");
    assert!(
        msg.contains("(floor 10 met)")
            && msg.contains("no authority")
            && msg.contains("waits for InitiationComplete"),
        "the row names the wait and the journal line that ends it: {msg}"
    );
    assert!(
        msg.contains("adopted FIB forwarding"),
        "still steered, so the adopted FIB carries the traffic: {msg}"
    );

    // The route source fires InitiationComplete: the same mirror releases.
    session.mark_reconciled();
    assert!(!rt.status().awaiting_reconciliation);
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// A session flap demotes an attested deferral above the floor to waiting
/// for the new session's InitiationComplete, too.
///
/// The test above is why the authority's word cannot lift it: a report,
/// however fresh, compares counts, and a reannouncement mid-flight keeps
/// them aligned. The demoted posture fell back to the unattested one, whose
/// only evidence was five still seconds — the same pause the unattested
/// release would mistake for the end of a dump — so here, with the floor
/// met and a fresh report agreeing, it released. Below the floor (the test
/// above) it never could, which is why nothing caught it.
#[test]
fn a_flapped_deferral_above_the_floor_waits_for_the_new_sessions_gc() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use packetframe_vpp_offload::runtime::{AuthorityPosture, UNATTESTED_QUIET_FOR};

    let (fake, _shared, log, rt, session) =
        steered::fixture("steered-flap-above-floor", &twelve(), 160);
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    let mut d = Driver::new();
    let mut now = steered::adopt_and_hold(&mut d, &rt, &fake, &log, Instant::now(), 20);

    // Raise, and let the deferral observe it so it baselines the epoch.
    // With no report published the authority vetoes, so nothing releases
    // in this window.
    session.set_up(true);
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..40 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());

    // The session bounces, and the authority then agrees with the mirror
    // in a report taken after the reconnect.
    session.set_up(false);
    session.set_up(true);
    handle.publish(CompletenessReport {
        authority_routes: 12,
        mirror_routes: 12,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let held_from = now;
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..400 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(
        now.duration_since(held_from) >= 3 * UNATTESTED_QUIET_FOR,
        "the premise: still well past the unattested window ({:?})",
        now.duration_since(held_from)
    );
    assert!(
        log.lock().unwrap().is_empty(),
        "nothing may be unsteered before the new session's GC: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(d.state(), State::AdoptedResyncing);
    let status = rt.status();
    assert_eq!(status.authority, AuthorityPosture::DemotedByFlap);
    assert!(status.awaiting_reconciliation);
    let (_, msg) = first_steer_hold::row(
        &first_steer_hold::report(&d, &rt, now),
        packetframe_vpp_offload::status::SUBSYS_FIB,
    );
    assert!(
        msg.contains("feed reconnected") && msg.contains("waits for InitiationComplete"),
        "{msg}"
    );

    // The new session's GC lifts the demotion, and the attested release
    // follows.
    session.mark_reconciled();
    let (_, events) = steered::run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// A reconnect DURING the dump spoils the release that unsteered for it,
/// even before the new session has streamed anything: the release is
/// re-judged on the far side of the dump by every leg it rested on, and
/// the reconciliation is one. Nothing else would catch this moment. The
/// BGP listener raises a session a moment before it counts the UPDATE
/// that raised it, so a dump that returns between the two finds a new
/// epoch and no activity for its churn budget to refuse. The dump is kept,
/// and the diff runs against it once the new session reconciles.
#[test]
fn a_reconnect_during_the_dump_spoils_the_release_until_it_reconciles() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let session: steered::Session = Arc::new(packetframe_common::fib::FeedSession::new());
    let flapped: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let in_dump = session.clone();
    let on_dump: &'static (dyn Fn() + Sync) = Box::leak(Box::new(move || {
        // A new epoch and no pulse: the listener's raise, before the
        // UPDATE that raised it is counted. Once.
        if !flapped.swap(true, Ordering::SeqCst) {
            in_dump.set_up(false);
            in_dump.set_up(true);
        }
    }));
    let fake = Fake::start_behaving(
        "steered-reconnect-in-dump",
        Behaviour {
            existing_routes: steered::EXISTING,
            track_routes: true,
            on_dump: Some(on_dump),
            ..Default::default()
        },
    );
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(steered::SharedMirror(Arc::new(Mutex::new(twelve())))),
        Box::new(steered::RecordingSteering {
            rules: vec![("eth4".into(), 1)],
            log: log.clone(),
        }),
        160,
    );
    rt.feed_session(session.clone());
    // No authority; the first session reconciled, and still.
    steered::raise_reconciled(&session);
    let mut d = Driver::new();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    let t0 = Instant::now();
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);

    // Until the dump has been served, and the tick that served it is done.
    let (now, events) =
        steered::run_paced(&mut d, &rt, t0, 1024, |_| flapped.load(Ordering::SeqCst));
    assert_eq!(
        session.liveness().epoch,
        2,
        "the premise: the session reconnected during the dump"
    );
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer"],
        "unsteered for the dump, and nothing since"
    );
    assert!(
        rt.status().resync_deferred.is_some() && !events.contains(&Event::SyncComplete),
        "the diff did not run on a release the reconnect undid: {events:?}"
    );
    assert!(
        steered::deletes(&fake).is_empty(),
        "and nothing of it reached VPP"
    );
    assert!(rt.status().awaiting_reconciliation);
    // VPP was unsteered for the dump and stays so: the row must not say
    // the adopted FIB is forwarding while the eBPF tier carries it all.
    let (_, msg) = first_steer_hold::row(
        &first_steer_hold::report(&d, &rt, now),
        packetframe_vpp_offload::status::SUBSYS_FIB,
    );
    assert!(
        msg.contains("waits for InitiationComplete")
            && msg.contains("traffic on eBPF")
            && !msg.contains("FIB forwarding"),
        "{msg}"
    );

    // The new session reconciles: the diff runs against the kept dump.
    session.mark_reconciled();
    let (_, events) = steered::run_paced(&mut d, &rt, now, 1024, |d| d.state() == State::Steered);
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
}

/// The canary step refused by the completeness gate must steer itself
/// once the mirror catches up — no `packetframe reconfigure`, no
/// restart, no operator.
///
/// The whole loop, because the gap was in the seam between its layers
/// rather than in any one of them. `RuntimeEffects::steer` refuses on
/// the verdict, that becomes `SteerFailed`, and the supervisor settles
/// in `Ready` with `steer_wanted` set — read, before this, by only the
/// health text and the next `VerifyPassed`, which does not recur in
/// steady state. So every layer behaved correctly and the offload
/// stayed down until a human asked again (found reviewing #157).
#[test]
fn a_steer_refused_by_completeness_retries_when_the_mirror_catches_up() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};

    let fake = Fake::start("steer-retry");
    let log: steered::Log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Mirror {
            routes: (0..5).map(|i| fake_vpp::v4(0, i)).collect(),
        }),
        // Nothing in the NIC yet: this is the staging state a canary
        // ladder starts from.
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    // Converged at bring-up, so the fresh-resync hold releases and the
    // box reaches `Ready` the honest way (the hold is its own test;
    // this one is about the seam AT Ready).
    handle.publish(CompletenessReport {
        authority_routes: 5,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);

    // bird bounces and reloads: its count runs ahead of the mirror,
    // and the verdict turns incomplete under a box already at Ready.
    handle.publish(CompletenessReport {
        authority_routes: 1_000,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    // The operator turns the lever. The gate declines it.
    {
        let (_, mut fx) = rt.views();
        let t = d.inject(now, Event::SteerRequested, &mut fx);
        let refusal = t
            .outcome
            .failures
            .iter()
            .map(|(_, why)| why.clone())
            .collect::<Vec<_>>()
            .join("; ");
        assert!(
            refusal.contains("refusing to steer"),
            "the gate must be what declined it: {refusal:?}"
        );
    }
    assert_eq!(d.state(), State::Ready, "verified, not diverting");
    assert!(
        log.lock().unwrap().is_empty(),
        "the refusal is before the NIC: {:?}",
        log.lock().unwrap()
    );
    assert!(d.supervisor().steer_intended(), "but the want is recorded");

    // Minutes pass with the mirror still short. Nothing steers, and
    // nothing hammers the NIC either.
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..2_000 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(
        log.lock().unwrap().is_empty(),
        "an incomplete mirror must stay unsteered: {:?}",
        log.lock().unwrap()
    );
    assert_eq!(d.state(), State::Ready);

    // bird finishes its dump. Nothing else happens — no reconfigure,
    // no injected event, no restart.
    handle.publish(CompletenessReport {
        authority_routes: 5,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    // Bounded ticking rather than `run_until`, so a regression reads as
    // "it never steered" instead of "the loop did not settle".
    let mut events = Vec::new();
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..64 {
            let t = d.tick(now, &mut obs, &mut fx);
            events.extend(t.events.clone());
            for e in rt.take_pending() {
                events.extend(d.inject(now, e, &mut fx).events);
            }
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }

    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["steer"],
        "the module knew it wanted to steer and the gate now permits it — nothing \
         should be waiting on an operator"
    );
    assert!(
        events.contains(&Event::SteerUnblocked),
        "and it must be the gate clearing that drove it: {events:?}"
    );
    assert_eq!(d.state(), State::Steered);
    assert!(d.supervisor().is_steered());
}

/// ...and it must not walk past the OTHER gate on the way.
///
/// `VerifyIncomplete` reaches `Ready` with the want intact and emits no
/// steer at all, deliberately: routes are withheld or unresolvable, and
/// diverting traffic into a FIB with known holes blackholes exactly the
/// prefixes that did not fit. The retry lives in `Ready` and reads the
/// want, so a version that consulted only the completeness verdict
/// would undo that arm on the next tick — the gate is on the route
/// ledger, not on bird.
/// Run for BOTH rollback outcomes, because the discriminator between
/// them was where this gate first went wrong. A steer rolls back
/// all-or-nothing, but the rollback itself can fail to delete — so a
/// FIRST steer can leave debris, and "some rules are in the NIC" then
/// stops meaning "this port was steering happily". Reading a non-empty
/// ledger as a reconcile therefore exempted exactly the case that most
/// needs the gate: the retry would install the REST of the allowlist
/// into a holey table and widen the blackhole the debris started
/// (review finding, PR #160).
#[test]
fn the_retry_does_not_steer_into_a_table_with_known_holes() {
    /// Refuses every steer and counts the asking. The count is the
    /// assertion: the gate must stop the retry BEFORE the NIC.
    /// `debris` is what the rollback could not delete.
    struct CountingRefusal {
        asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        debris: Vec<(String, u32)>,
    }
    impl packetframe_vpp_offload::runtime::Steering for CountingRefusal {
        fn installed_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn target_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn missing_from_nic(
            &self,
        ) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
            Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
        }
        fn configured_ports(&self) -> usize {
            1
        }
        fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("the NIC would not take it".into())
        }
        fn unsteer(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            // Empty until a steer has been attempted: debris is what a
            // rollback COULD NOT DELETE, so it cannot predate the
            // attempt. Reporting it from the start would make the
            // attach look like a steered adoption and defer the resync
            // instead.
            if self.asked.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                return Vec::new();
            }
            self.debris.clone()
        }
        fn retarget(
            &mut self,
            _targets: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>,
        ) {
        }
    }

    for (name, debris) in [
        ("steer-retry-holes-clean", Vec::new()),
        ("steer-retry-holes-debris", vec![("eth4".to_string(), 1u32)]),
    ] {
        let left_behind = !debris.is_empty();
        let fake = Fake::start(name);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        // Five routes into a two-route heap: three are withheld, which
        // is what makes the verify incomplete rather than failed.
        let rt = runtime_custom(
            &fake,
            Box::new(Mirror {
                routes: (0..5).map(|i| fake_vpp::v4(0, i)).collect(),
            }),
            Box::new(CountingRefusal {
                asked: std::sync::Arc::clone(&asked),
                debris,
            }),
            2,
        );
        let mut d = Driver::new();
        let t0 = Instant::now();
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready());
        }
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        }
        let (mut now, events) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
        assert!(
            events.contains(&Event::VerifyIncomplete),
            "{name}: the table must not fit, or this test is about nothing: {events:?}"
        );
        assert!(rt.status().counts.withheld > 0, "{name}");

        // The operator turns the lever anyway and the NIC refuses,
        // leaving a want outstanding over an incomplete table.
        {
            let (_, mut fx) = rt.views();
            d.inject(now, Event::SteerRequested, &mut fx);
        }
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "{name}");
        assert_eq!(
            d.supervisor().is_steered(),
            left_behind,
            "{name}: the ledger is what says whether anything is diverted"
        );
        assert!(
            d.supervisor().steer_retry_pending(),
            "{name}: the want is outstanding — only the FIB gate may be holding it"
        );

        {
            let (mut obs, mut fx) = rt.views();
            for _ in 0..2_000 {
                let t = d.tick(now, &mut obs, &mut fx);
                for e in rt.take_pending() {
                    d.inject(now, e, &mut fx);
                }
                rt.set_steered(d.supervisor().is_steered());
                now += t
                    .sleep
                    .unwrap_or(Duration::from_millis(100))
                    .max(Duration::from_millis(1));
            }
        }
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{name}: the retry must not re-ask while routes are withheld — that is the \
             arm VerifyIncomplete exists to hold, and rules left by a failed rollback \
             are not a licence to add more"
        );
    }
}

/// The mirror image, and the reason both gates carry an exception
/// rather than being absolute: over the SAME holey table, a target with
/// no port must be permitted — because that "steer" only removes.
///
/// This is the state a `steer off` whose `unsteer` the NIC refused
/// lands in. The rules are diverting traffic for a port the operator
/// turned off; the table having holes is no reason to leave them there,
/// since the reconcile takes traffic OFF VPP rather than putting it on.
/// Held back, the retry would be the thing keeping the rollback
/// unfinished — and a convergence ending `VerifyIncomplete` emits no
/// steer of its own, so nothing else was coming.
///
/// Asserted at the gate, with counts a real engine produced. The unit
/// test beside `steer` cannot: its ledger is empty, so
/// `blocks_first_steer()` is false there and the exception it looks
/// like it exercises is never reached. The sequence that arrives here —
/// refused unsteer, death, re-armed want, reconcile, retired want — is
/// `the_retry_finishes_a_steer_off_and_then_stops` in the supervisor.
#[test]
fn an_empty_target_is_permitted_over_a_table_with_known_holes() {
    /// `configured_ports() == 0`: `steer off`, with rules a refused
    /// `unsteer` left in the NIC.
    struct EmptyTarget(Vec<(String, u32)>);
    impl packetframe_vpp_offload::runtime::Steering for EmptyTarget {
        fn installed_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn target_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
            Vec::new()
        }
        fn missing_from_nic(
            &self,
        ) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
            Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
        }
        fn configured_ports(&self) -> usize {
            0
        }
        fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
            self.0.clear();
            Ok(packetframe_vpp_offload::runtime::SteerOutcome::NothingToSteer)
        }
        fn unsteer(&mut self) -> Result<(), String> {
            Err("a rule would not come out".into())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.0.clone()
        }
        fn retarget(
            &mut self,
            _targets: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>,
        ) {
        }
    }

    let fake = Fake::start("steer-retry-empty-holes");
    let rt = runtime_custom(
        &fake,
        Box::new(Mirror {
            routes: (0..5).map(|i| fake_vpp::v4(0, i)).collect(),
        }),
        // Five routes into a two-route heap: three withheld.
        Box::new(EmptyTarget(Vec::new())),
        2,
    );
    // Converged at bring-up so the fresh-resync hold releases; the
    // condemning verdict lands AFTER Ready, which is when a rollback
    // actually happens in this weather.
    let handle = std::sync::Arc::new(packetframe_common::fib::TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    handle.publish(packetframe_common::fib::CompletenessReport {
        authority_routes: 5,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (_, events) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert!(
        events.contains(&Event::VerifyIncomplete),
        "the holey table is the premise: {events:?}"
    );
    let counts = rt.status().counts;
    assert!(
        counts.blocks_first_steer() && counts.withheld > 0,
        "and the FIB gate must really be closed, or this proves nothing: {counts:?}"
    );
    handle.publish(packetframe_common::fib::CompletenessReport {
        authority_routes: 1_000,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    let (mut obs, _) = rt.views();
    use packetframe_vpp_offload::driver::Observe as _;
    assert!(
        obs.steer_permitted(false),
        "a reconcile that only removes must not be held by gates describing a table \
         traffic would be diverted INTO — that is what leaves a rollback unfinished"
    );
}

/// The fresh-resync hold, end to end (primary w7, 2026-08-13): a fresh
/// convergence under `require-table-complete on` whose source has not
/// loaded yet must SIT in `Syncing` — installs trickling in as the feed
/// delivers — and verify exactly once, over the full table, after the
/// authority confirms it. The old behaviour was `SyncComplete` on the
/// first momentarily-empty drain, ~1 s after spawn and before bird's
/// session had even opened, then `sampled == 0` riding the
/// restart-worthy verdict: seven kill-respawn cycles in 31 s, each one
/// re-running the octeon driver's port start against the shared LMAC
/// and blacking out the switch0 bridge below the kernel.
///
/// Driven through the adopted-an-empty-FIB door because host CI cannot
/// spawn a real VPP — `adopted == 0` takes the identical fresh arm of
/// `start_resync` (the harness note on `the_full_loop` test explains
/// the constraint).
#[test]
fn a_fresh_convergence_holds_verify_until_the_authority_confirms_the_table() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A live-feed stand-in: the mirror fills over time, and new routes
    /// reach the engine through `drain_changes`, exactly like the
    /// production tee.
    struct LoadingFeed {
        mirror: Rc<RefCell<Vec<IpPrefix>>>,
        queued: Rc<RefCell<Vec<IpPrefix>>>,
    }
    impl RouteSource for LoadingFeed {
        fn requeue(&self, changes: SourceChanges) {
            // Fill-if-absent is moot here: the test never fails a send.
            self.queued
                .borrow_mut()
                .extend(changes.routes.into_iter().map(|(p, _)| p));
        }
        fn route_count(&self) -> u64 {
            self.mirror.borrow().len() as u64
        }
        fn change_seq(&self) -> u64 {
            self.mirror.borrow().len() as u64
        }
        fn backlog(&self) -> u64 {
            self.queued.borrow().len() as u64
        }
        fn drain_changes(&self, max: usize) -> SourceChanges {
            let mut q = self.queued.borrow_mut();
            let take = q.len().min(max);
            SourceChanges {
                routes: q
                    .drain(..take)
                    .map(|p| (p, Some(vec![fake_vpp::nh()])))
                    .collect(),
                neighbours: Vec::new(),
            }
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in self.mirror.borrow().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }

    let fake = Fake::start("fresh-hold");
    let mirror = Rc::new(RefCell::new(Vec::new()));
    let queued = Rc::new(RefCell::new(Vec::new()));
    let rt = runtime_with_source(
        &fake,
        Box::new(LoadingFeed {
            mirror: Rc::clone(&mirror),
            queued: Rc::clone(&queued),
        }),
    );
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    // Every check the hold asks the authority for.
    let asks = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    {
        let asks = asks.clone();
        handle.set_check_requester(move || {
            asks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
    }

    let mut d = Driver::new();
    let mut now = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(now, Event::Adopted { steered: false }, &mut fx);
    }
    assert_eq!(d.state(), State::Syncing);

    // The incident window: the source is empty and the authority has
    // published nothing. Thirty ticks was ~three teardowns' worth of
    // wall time on the primary; here the loop must go NOWHERE.
    let (mut obs, mut fx) = rt.views();
    for _ in 0..30 {
        let t = d.tick(now, &mut obs, &mut fx);
        assert!(
            !t.events.contains(&Event::SyncComplete),
            "an empty pending map is not a complete sync while the authority is silent"
        );
        for e in rt.take_pending() {
            assert!(
                !matches!(e, Event::VerifyFailed),
                "the exact verdict that kill-looped the primary"
            );
            d.inject(now, e, &mut fx);
        }
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }
    assert_eq!(
        d.state(),
        State::Syncing,
        "holding IS the fix: no verify, no teardown, VPP untouched"
    );
    // VPP held all of the (empty) mirror for the whole window: the hold
    // asked the authority once, not once a tick.
    assert_eq!(
        asks.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "one ask per state of the mirror, however many passes it lasts"
    );
    drop((obs, fx));

    // bird's dump lands (through the delta seam, like the live feed)
    // and the authority confirms it.
    let table: Vec<IpPrefix> = (0..5).map(|i| fake_vpp::v4(0, i)).collect();
    mirror.borrow_mut().extend(table.iter().copied());
    queued.borrow_mut().extend(table.iter().copied());
    handle.publish(CompletenessReport {
        authority_routes: 5,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: Instant::now(),
    });

    let (_, events) = run_until(&mut d, &rt, now, |d| d.state() == State::Ready);
    assert!(
        events.contains(&Event::SyncComplete),
        "the hold must release once the authority confirms: {events:?}"
    );
    assert!(
        events.contains(&Event::VerifyPassed),
        "and the one verify runs over the FULL table: {events:?}"
    );
    assert!(
        !events.contains(&Event::VerifyFailed),
        "no teardown anywhere in the whole convergence: {events:?}"
    );
    assert_eq!(rt.status().counts.installed, 5);
}

#[test]
fn a_fresh_hold_drains_a_feed_burst_but_waits_when_progress_stops() {
    use first_steer_hold::{handshake, table, Reload, Shared};
    use packetframe_common::fib::TableCompleteness;
    use packetframe_vpp_offload::engine::DRAIN_BATCH;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    let fake = Fake::start("fresh-burst");
    let reload = Reload::new(Vec::new());
    let rt = runtime_with_source(&fake, Box::new(Shared(reload.clone())));
    rt.require_table_complete(Arc::new(TableCompleteness::new()));
    handshake(&rt);
    let (mut obs, mut fx) = rt.views();
    let mut d = Driver::new();
    let now = Instant::now();
    d.inject(now, Event::Adopted { steered: false }, &mut fx);
    reload.announce(table(DRAIN_BATCH + 1));
    reload.allow.store(DRAIN_BATCH, Ordering::SeqCst);

    let first = d.tick(now, &mut obs, &mut fx);
    assert_eq!(rt.status().source_backlog, 1);
    assert_eq!(first.sleep, Some(Duration::ZERO));
    assert_eq!(d.state(), State::Syncing);

    let stalled = d.tick(now + Duration::from_millis(1), &mut obs, &mut fx);
    assert_eq!(rt.status().source_backlog, 1);
    assert_ne!(stalled.sleep, Some(Duration::ZERO));
    assert_eq!(d.state(), State::Syncing);

    reload.allow.store(1, Ordering::SeqCst);
    let held = d.tick(now + Duration::from_millis(2), &mut obs, &mut fx);
    assert_eq!(rt.status().source_backlog, 0);
    assert_ne!(held.sleep, Some(Duration::ZERO));
    assert_eq!(d.state(), State::Syncing, "still waiting for the authority");
}

/// The two release conditions are AND, and the verdict backstop holds
/// when the gate cannot: a converged authority word over a feed still
/// HOLDING changes must not release (the mirror-vs-bird comparison
/// cannot see them — the #160 gap), and when the release does come with
/// nothing installed, the empty sample rides `VerifyIncomplete` — reach
/// `Ready`, refuse steering — never the teardown verdict.
#[test]
fn a_backlog_blocks_the_release_and_an_empty_sample_never_tears_down() {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::cell::Cell;
    use std::rc::Rc;

    /// Claims five routes and a converged-looking count, but has never
    /// handed anything over and still holds a backlog.
    struct Withholding {
        backlog: Rc<Cell<u64>>,
    }
    impl RouteSource for Withholding {
        fn requeue(&self, _: SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn route_count(&self) -> u64 {
            5
        }
        fn change_seq(&self) -> u64 {
            5
        }
        fn backlog(&self) -> u64 {
            self.backlog.get()
        }
        fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
    }

    let fake = Fake::start("fresh-hold-backlog");
    let backlog = Rc::new(Cell::new(4_096u64));
    let rt = runtime_with_source(
        &fake,
        Box::new(Withholding {
            backlog: Rc::clone(&backlog),
        }),
    );
    let handle = std::sync::Arc::new(TableCompleteness::new());
    rt.require_table_complete(handle.clone());
    handle.publish(CompletenessReport {
        authority_routes: 5,
        mirror_routes: 5,
        unsourced_routes: 0,
        at: Instant::now(),
    });

    let mut d = Driver::new();
    let mut now = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(now, Event::Adopted { steered: false }, &mut fx);
    }

    // Authority says converged — but the feed still holds a backlog,
    // and the backlog wins.
    {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..10 {
            let t = d.tick(now, &mut obs, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "a converged word cannot vouch for changes the feed has not handed over"
            );
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        assert_eq!(d.state(), State::Syncing);
    }

    // Backlog drains; the hold releases — onto a ledger that installed
    // nothing, which is exactly the shape the verdict backstop covers.
    backlog.set(0);
    let (_, events) = run_until(&mut d, &rt, now, |d| d.state() == State::Ready);
    assert!(
        events.contains(&Event::VerifyIncomplete),
        "an empty sample holds: {events:?}"
    );
    assert!(
        !events.contains(&Event::VerifyFailed),
        "and never tears down — a restart cannot conjure routes: {events:?}"
    );
}

/// The kernel rx-mode kick runs for each member port after a fresh
/// VPP's attach pass — once, after the whole pass, because a kick in the
/// middle of it shares the PF's NIC mailbox with VPP's pool setup for
/// the later ports (`attach::MailboxReport`). A quick pass waits no
/// longer than itself.
///
/// w8 (primary, 2026-08-13) is the evidence the kick itself encodes: a
/// single stable VPP — zero `VerifyFailed`, promisc vote acknowledged —
/// and eth4's `rx_drops` froze within a second of device attach anyway,
/// with the AF's channel-default entries 2004/2005 `enabled: no` at
/// tFAIL. Only a PF-side rx-mode event re-installs them (five-for-five
/// in the w6 kick cycles), so the module must issue that event itself,
/// on every attach, or the first steer-less membership test blacks out
/// the bridge again.
#[test]
fn the_rx_mode_kick_runs_per_member_after_the_device_attach() {
    use packetframe_vpp_offload::runtime::RxModeKick;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct Recording(Rc<RefCell<Vec<String>>>);
    impl RxModeKick for Recording {
        fn kick(&mut self, port: &str) -> Result<(), String> {
            self.0.borrow_mut().push(port.to_string());
            Ok(())
        }
    }

    let fake = Fake::start("rx-kick");
    let rt = runtime_for(&fake, 2);
    let kicks = Rc::new(RefCell::new(Vec::new()));
    rt.rx_mode_kick(Box::new(Recording(Rc::clone(&kicks))));
    let slept = Rc::new(RefCell::new(Vec::new()));
    let s2 = Rc::clone(&slept);
    rt.mailbox_sleeper(Box::new(move |d| s2.borrow_mut().push(d)));

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (_, _) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert_eq!(
        kicks.borrow().as_slice(),
        ["eth4"],
        "per member port, once, after the pass: none while devices open"
    );
    assert!(
        slept.borrow().is_empty(),
        "a quick pass waits for nothing: {:?}",
        slept.borrow()
    );
}

/// A failed kick degrades and warns; it must NOT fail the attach.
///
/// A teardown cannot fix a host-side ioctl — escalating this is the
/// #180 defect with a new face. The port may be dark below the kernel,
/// which is why the warning names the by-hand remedy, but the offload
/// still converges and the operator decides.
#[test]
fn a_failed_kick_degrades_without_failing_the_attach() {
    use packetframe_vpp_offload::runtime::RxModeKick;

    struct Refusing;
    impl RxModeKick for Refusing {
        fn kick(&mut self, _port: &str) -> Result<(), String> {
            Err("SIOCSIFFLAGS on eth4: Operation not permitted".into())
        }
    }

    let fake = Fake::start("rx-kick-fail");
    let rt = runtime_for(&fake, 2);
    rt.rx_mode_kick(Box::new(Refusing));

    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (_, events) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert!(
        events.contains(&Event::VerifyPassed),
        "the convergence itself is untouched by a kick failure: {events:?}"
    );
}

/// The `--keep-vpp` restart with a preserved route ledger, and every way
/// out of it back to the dump path (2026-09-26: a restart that KEPT a
/// verified, steered VPP cost ~13 minutes unsteered because the new
/// daemon had to read VPP's FIB to learn what it held).
mod preserved {
    use super::steered::{run_paced, Log, RecordingSteering, SharedMirror};
    use super::*;
    use packetframe_vpp_offload::ledger_record::{FibFingerprint, LedgerBody, LedgerRecord};
    use packetframe_vpp_offload::runtime::IdentityStore;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    /// What a preserving stop leaves, captured — the identity half is the
    /// state file's owner's job, and `LedgerRecord::check_adoptee` is
    /// tested on its own.
    pub struct CaptureStore(pub Arc<Mutex<Option<LedgerBody>>>);
    impl IdentityStore for CaptureStore {
        fn process_changed(
            &mut self,
            _: Option<packetframe_vpp_offload::runtime::ProcessIdentity>,
        ) -> Result<(), String> {
            Ok(())
        }
        fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
            Ok(())
        }
        fn steering_changed(
            &mut self,
            _: &[(String, u32)],
            _: &[(String, u32, packetframe_vpp_offload::steer::RuleSet)],
        ) -> Result<(), String> {
            Ok(())
        }
        fn preserve_ledger(&mut self, body: LedgerBody) -> Result<(), String> {
            *self.0.lock().unwrap() = Some(body);
            Ok(())
        }
    }

    pub fn record(body: LedgerBody) -> LedgerRecord {
        LedgerRecord {
            pid: 4242,
            start_ticks: 99,
            boot_id: "boot-a".into(),
            token: 7,
            body,
        }
    }

    pub fn runtime_with(
        fake: &Fake,
        source: Box<dyn RouteSource>,
        steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
        store: Box<dyn IdentityStore>,
    ) -> Runtime {
        let engine = ConvergenceEngine::new(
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
            // Pre-dump floor 96/16 = 6: the six-route tables meet it.
            96,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        Runtime::new(
            engine,
            source,
            steering,
            store,
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        )
    }

    fn handshake(rt: &Runtime) {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }

    /// Daemon A: converge `routes` onto the fake from nothing, then stop
    /// the preserving way. Returns what it left.
    pub fn daemon_a(fake: &Fake, routes: Vec<IpPrefix>) -> LedgerBody {
        let captured = Arc::new(Mutex::new(None));
        {
            let rt = runtime_with(
                fake,
                Box::new(Mirror { routes }),
                Box::new(SteeringUnavailable),
                Box::new(CaptureStore(captured.clone())),
            );
            handshake(&rt);
            let mut d = Driver::new();
            let t0 = Instant::now();
            {
                let (_, mut fx) = rt.views();
                d.inject(t0, Event::Adopted { steered: false }, &mut fx);
            }
            run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
            rt.preserve(d.state())
                .expect("a converged ledger preserves");
            // A exits here; its connection closes with the runtime.
        }
        let body = captured
            .lock()
            .unwrap()
            .take()
            .expect("the ledger was left");
        let _ = fake.drain_events();
        body
    }

    /// Daemon B's adoption of the still-steered VPP. `seed` is what the
    /// attach wiring hands over — `None` when `consume_for_adoption`
    /// refused the record.
    pub fn daemon_b(
        fake: &Fake,
        mirror: Vec<IpPrefix>,
        seed: Option<LedgerRecord>,
        source: Option<Box<dyn RouteSource>>,
    ) -> (Runtime, Driver, Log, Instant) {
        let (rt, d, log, t0, _) = daemon_b_with_session(fake, mirror, seed, source, true);
        (rt, d, log, t0)
    }

    /// [`daemon_b`], with the feed session's starting state chosen and
    /// its handle returned — for holding a deferral open.
    pub fn daemon_b_with_session(
        fake: &Fake,
        mirror: Vec<IpPrefix>,
        seed: Option<LedgerRecord>,
        source: Option<Box<dyn RouteSource>>,
        live: bool,
    ) -> (Runtime, Driver, Log, Instant, super::steered::Session) {
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let source = source.unwrap_or_else(|| Box::new(SharedMirror(Arc::new(Mutex::new(mirror)))));
        let rt = runtime_with(
            fake,
            source,
            Box::new(RecordingSteering {
                rules: vec![("eth4".into(), 1)],
                log: log.clone(),
            }),
            Box::new(NullStore),
        );
        let session = Arc::new(packetframe_common::fib::FeedSession::new());
        if live {
            super::steered::raise_reconciled(&session);
        }
        rt.feed_session(session.clone());
        if let Some(rec) = seed {
            rt.seed_ledger(rec);
        }
        handshake(&rt);
        let mut d = Driver::new();
        let t0 = Instant::now();
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        }
        rt.set_steered(true);
        (rt, d, log, t0, session)
    }

    pub fn dumps(events: &[fake_vpp::Event]) -> usize {
        events
            .iter()
            .filter(|e| matches!(e, fake_vpp::Event::Msg(m) if m == "ip_route_dump"))
            .count()
    }

    pub fn route_ops(events: &[fake_vpp::Event]) -> Vec<(bool, [u8; 4])> {
        let mut v: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                fake_vpp::Event::Route(r) => Some((r.is_add, r.addr)),
                _ => None,
            })
            .collect();
        v.sort_unstable();
        v
    }

    fn tracked() -> Behaviour {
        Behaviour {
            track_routes: true,
            ..Default::default()
        }
    }

    fn table(n: u8) -> Vec<IpPrefix> {
        (0..n).map(|i| fake_vpp::v4(0, i)).collect()
    }

    /// The round trip the PR exists for: a keep-vpp restart with a valid
    /// preserved ledger never takes traffic off VPP, never reads its FIB,
    /// sends VPP only what changed while nobody was watching, and still
    /// verifies — paths included — before the state counts as verified.
    #[test]
    fn a_keep_vpp_restart_with_a_preserved_ledger_never_unsteers_or_dumps() {
        let fake = Fake::start_behaving("pl-round", tracked());
        let body = daemon_a(&fake, table(6));
        assert_eq!(body.entries.len(), 6);
        assert!(
            body.entries.iter().all(|(_, s)| s.is_some()),
            "every route is recorded with the paths VPP acknowledged"
        );
        assert_eq!(body.interfaces, vec![("eth4".to_string(), ASSIGNED_INDEX)]);

        // The feed moved on while nobody was looking: 10.0.0.0/24 was
        // withdrawn, 10.0.9.0/24 is new, the other five are unchanged.
        let mirror: Vec<IpPrefix> = (1..6).chain([9]).map(|i| fake_vpp::v4(0, i)).collect();
        let (rt, mut d, log, t0) = daemon_b(&fake, mirror, Some(record(body)), None);
        assert!(
            rt.status().preserved_fib,
            "the seed is in and unverified by this daemon"
        );
        let (_, events) = run_paced(&mut d, &rt, t0, 512, |d| d.state() == State::Steered);

        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["steer"],
            "steering never came down — the one transition is the post-verify re-assert"
        );
        let seen = fake.drain_events();
        assert_eq!(dumps(&seen), 0, "VPP's FIB was never read");
        assert_eq!(
            route_ops(&seen),
            vec![(false, [10, 0, 0, 0]), (true, [10, 0, 9, 0])],
            "only the delta reached VPP: the withdrawal and the new route"
        );
        assert!(
            seen.iter()
                .any(|e| matches!(e, fake_vpp::Event::Msg(m) if m == "cli show ip fib summary")),
            "VPP's route counts were checked against the record before it was trusted"
        );
        assert!(events.contains(&Event::VerifyPassed), "{events:?}");
        assert!(!events.contains(&Event::PreservedLedgerRejected));
        assert!(
            !rt.status().preserved_fib,
            "verified by this daemon now, so no longer merely preserved"
        );
        assert_eq!(rt.status().counts.installed, 6);
    }

    /// The runtime-side fallbacks: no record at all (what every refusal
    /// at bring-up — stale identity, corrupt, another version, another
    /// stop's token — hands over; `consume_for_adoption` is tested for
    /// each on its own), and a record whose route counts no longer match
    /// VPP. Both take the dump path: unsteer, read, diff, verify.
    #[test]
    fn a_missing_or_stale_ledger_falls_back_to_the_dump_path() {
        for (name, tamper) in [("missing", None), ("fib-changed", Some(()))] {
            let fake = Fake::start_behaving(&format!("pl-{name}"), tracked());
            let body = daemon_a(&fake, table(6));
            let seed = tamper.map(|()| {
                let mut b = body.clone();
                // Someone added a route by hand since the stop.
                b.fingerprint.counts[0].2 -= 1;
                record(b)
            });
            let (rt, mut d, log, t0) = daemon_b(&fake, table(6), seed, None);
            let (_, events) = run_paced(&mut d, &rt, t0, 512, |d| d.state() == State::Steered);
            assert_eq!(
                log.lock().unwrap().as_slice(),
                &["unsteer", "steer"],
                "{name}: the dump path unsteers before reading VPP's FIB"
            );
            let seen = fake.drain_events();
            assert_eq!(dumps(&seen), 1, "{name}: VPP's FIB was read");
            assert!(route_ops(&seen).is_empty(), "{name}: no rewrites");
            assert!(events.contains(&Event::VerifyPassed), "{name}: {events:?}");
        }
    }

    /// Verify disagreeing with the seed: VPP holds the routes, on the
    /// right interface and in the right number (so the counts match), but
    /// not through the paths the record says — a different nexthop, or the
    /// SAME nexthop and interface with a different weight (a replacement
    /// by another client that a where-only comparison would pass). Traffic
    /// comes off VPP, the seed is discarded, and the resync starts over
    /// from a read of VPP's FIB — on the same process, never a teardown.
    #[test]
    fn a_ledger_verify_disproves_falls_back_to_the_dump_path_without_a_teardown() {
        const VIA_ELSEWHERE: &[fake_vpp::ExistingVia] = &[
            ([10, 0, 0, 0], 24, [192, 0, 2, 2], ASSIGNED_INDEX, 1),
            ([10, 0, 1, 0], 24, [192, 0, 2, 2], ASSIGNED_INDEX, 1),
            ([10, 0, 2, 0], 24, [192, 0, 2, 2], ASSIGNED_INDEX, 1),
            ([10, 0, 3, 0], 24, [192, 0, 2, 2], ASSIGNED_INDEX, 1),
        ];
        const REWEIGHTED: &[fake_vpp::ExistingVia] = &[
            ([10, 0, 0, 0], 24, [192, 0, 2, 1], ASSIGNED_INDEX, 7),
            ([10, 0, 1, 0], 24, [192, 0, 2, 1], ASSIGNED_INDEX, 7),
            ([10, 0, 2, 0], 24, [192, 0, 2, 1], ASSIGNED_INDEX, 7),
            ([10, 0, 3, 0], 24, [192, 0, 2, 1], ASSIGNED_INDEX, 7),
        ];
        for (name, held) in [("nexthop", VIA_ELSEWHERE), ("weight", REWEIGHTED)] {
            let fake = Fake::start_behaving(
                &format!("pl-disproved-{name}"),
                Behaviour {
                    track_routes: true,
                    existing_via: held,
                    ..Default::default()
                },
            );
            // The record claims the four routes as this module installs
            // them via 192.0.2.1 — which is also what the source says, so
            // the diff has nothing to send and only verify can find the lie.
            // From the constant, not the fake's live table: the serving
            // thread fills that asynchronously.
            let mut fp = FibFingerprint::default();
            let mut t = fake_vpp::RouteTable::new();
            for &(a, l, ..) in held {
                t.insert((a, l), Vec::new());
            }
            fp.absorb(&fake_vpp::fib_summary(&t));
            let body = LedgerBody {
                fingerprint: fp,
                interfaces: vec![("eth4".into(), ASSIGNED_INDEX)],
                path_sets: vec![vec![packetframe_vpp_offload::fib_sync::installed_path_key(
                    fake_vpp::nh(),
                    ASSIGNED_INDEX,
                )]],
                entries: table(4).into_iter().map(|p| (p, Some(0))).collect(),
            };
            let (rt, mut d, log, t0) = daemon_b(&fake, table(4), Some(record(body)), None);
            let (_, events) = run_paced(&mut d, &rt, t0, 512, |d| d.state() == State::Steered);

            assert!(
                events.contains(&Event::PreservedLedgerRejected),
                "{name}: verify must have caught the seed: {events:?}"
            );
            assert!(
                !events.contains(&Event::VerifyFailed) && d.supervisor().failures() == 0,
                "{name}: a disproved RECORD is not a broken VPP — no teardown: {events:?}"
            );
            assert_eq!(
                log.lock().unwrap().as_slice(),
                &["unsteer", "steer"],
                "{name}: off VPP at the rejection, back on only after the dump path verified"
            );
            let seen = fake.drain_events();
            assert_eq!(dumps(&seen), 1, "{name}: the fallback read VPP's FIB");
            assert_eq!(
                route_ops(&seen).len(),
                4,
                "{name}: and re-sent the four routes it could not vouch for"
            );
            assert!(events.contains(&Event::VerifyPassed), "{name}: {events:?}");
        }
    }

    /// The seed was checked against VPP's route counts before the wait
    /// for the source; another client adding a route DURING that wait
    /// leaves a route the seed knows nothing about — never withdrawn by
    /// the diff, never sampled by verify. The counts are read again at
    /// the release, the seed is discarded, and the dump path reads VPP's
    /// FIB (and withdraws the stranger) instead of steering on.
    #[test]
    fn counts_that_move_during_the_seeded_deferral_fall_back_to_the_dump_path() {
        let fake = Fake::start_behaving("pl-moved", tracked());
        let body = daemon_a(&fake, table(6));
        let (rt, mut d, log, t0, session) =
            daemon_b_with_session(&fake, table(6), Some(record(body)), None, false);
        // Held: the feed is not up, so the seeded diff cannot release.
        let ticks = std::cell::Cell::new(0);
        let (now, _) = run_paced(&mut d, &rt, t0, 64, |_| {
            ticks.set(ticks.get() + 1);
            ticks.get() > 40
        });
        assert!(
            rt.status().preserved_fib,
            "the seed was accepted before the wait"
        );
        assert!(
            rt.status().resync_deferred.is_some(),
            "and the diff is held"
        );
        // Another client adds a route while we wait.
        fake.routes.lock().unwrap().insert(
            ([10, 0, 200, 0], 24),
            vec![fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1)],
        );
        let _ = fake.drain_events();
        super::steered::raise_reconciled(&session);
        let (_, events) = run_paced(&mut d, &rt, now, 512, |d| d.state() == State::Steered);

        assert!(
            !events.contains(&Event::PreservedLedgerRejected),
            "caught at the release, before any diff or verify ran on the seed: {events:?}"
        );
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["unsteer", "steer"],
            "the dump path took traffic off VPP to read it"
        );
        let seen = fake.drain_events();
        assert_eq!(dumps(&seen), 1, "VPP's FIB was read");
        assert!(
            route_ops(&seen).contains(&(false, [10, 0, 200, 0])),
            "the stranger the seed could not see is withdrawn: {:?}",
            route_ops(&seen)
        );
        assert!(events.contains(&Event::VerifyPassed), "{events:?}");
    }

    /// A mirror whose change counter moves the moment VPP's FIB is being
    /// dumped — the feed changing under the dump — once, or forever.
    pub struct ChurnOnDump {
        pub routes: Vec<IpPrefix>,
        pub dumped: &'static AtomicBool,
        pub forever: bool,
        pub ticks: AtomicU64,
    }
    impl RouteSource for ChurnOnDump {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            if !self.dumped.load(Ordering::SeqCst) {
                return 0;
            }
            if self.forever {
                // Every read after the dump sees more churn.
                1_000_000 + 10_000 * self.ticks.fetch_add(1, Ordering::SeqCst)
            } else {
                1_000_000
            }
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in &self.routes {
                if *p == fake_vpp::v4(0, 0) && self.dumped.load(Ordering::SeqCst) {
                    visit(*p, &["192.0.2.2".parse().unwrap()]);
                } else {
                    visit(*p, &[fake_vpp::nh()]);
                }
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
            visit("192.0.2.2".parse().unwrap(), "eth4", MAC);
        }
    }

    fn churning(name: &str, forever: bool) -> (Fake, Runtime, Driver, Log, Instant) {
        let dumped: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let fake = Fake::start_behaving(
            name,
            Behaviour {
                track_routes: true,
                existing_routes: super::steered::EXISTING,
                dumped: Some(dumped),
                ..Default::default()
            },
        );
        let source = ChurnOnDump {
            routes: (0..4)
                .map(|i| fake_vpp::v4(0, i))
                .chain((0..8).map(|i| fake_vpp::v4(1, i)))
                .collect(),
            dumped,
            forever,
            ticks: AtomicU64::new(0),
        };
        let (rt, d, log, t0) = daemon_b(&fake, Vec::new(), None, Some(Box::new(source)));
        (fake, rt, d, log, t0)
    }

    /// The dump the feed spoiled is retried — and the retry is cheap: the
    /// FIB it read is still exact (nothing changes VPP's FIB while a
    /// deferral holds), so the diff runs against it once the source is
    /// quiet again, with no second dump, no restore onto the stale adopted
    /// FIB (the fallback stayed fit — live and loaded, merely busy), and
    /// no teardown.
    #[test]
    fn a_churn_spoiled_dump_is_retried_not_torn_down() {
        let (fake, rt, mut d, log, t0) = churning("pl-spoil", false);
        // Until the dump has happened (the stop condition consumes the
        // fake's events, so it sees the dump exactly once).
        let (now, events) = run_paced(&mut d, &rt, t0, 1024, |_| dumps(&fake.drain_events()) > 0);
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["unsteer"],
            "unsteered for the dump"
        );
        assert!(
            rt.status().resync_deferred.is_some(),
            "the spoiled diff is held, not run: {events:?}"
        );
        assert_eq!(d.state(), State::AdoptedResyncing);

        let (_, events) = run_paced(&mut d, &rt, now, 1024, |d| d.state() == State::Steered);
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["unsteer", "steer"],
            "no restore in between: a busy fallback is the better tier to wait on"
        );
        let seen = fake.drain_events();
        assert_eq!(dumps(&seen), 0, "no second dump");
        let ops = route_ops(&seen);
        assert_eq!(ops.len(), 11, "8 new, 2 withdrawn and 1 changed");
        assert!(ops.contains(&(true, [10, 0, 0, 0])));
        assert_eq!(
            fake.routes.lock().unwrap()[&([10, 0, 0, 0], 24)],
            [fake_vpp::table_path([192, 0, 2, 2], ASSIGNED_INDEX, 1)]
        );
        assert!(events.contains(&Event::VerifyPassed), "{events:?}");
        assert!(
            !events.contains(&Event::PhaseTimedOut) && d.supervisor().failures() == 0,
            "{events:?}"
        );
    }

    /// A feed that never settles after the dump holds the deferral —
    /// unsteered, on the eBPF tier, with the existing VPP alive and
    /// untouched — for as long as it lasts: several flat convergence
    /// budgets here. A busy feed is not a broken VPP.
    #[test]
    fn a_dump_that_never_settles_stays_unsteered_and_alive() {
        let (fake, rt, mut d, log, t0) = churning("pl-never", true);
        let horizon = t0
            + packetframe_vpp_offload::supervisor::CONVERGENCE_BUDGET * 3
            + Duration::from_secs(1);
        let mut dumped = 0;
        let mut all = Vec::new();
        let mut now = t0;
        let (mut obs, mut fx) = rt.views();
        while now < horizon {
            let t = d.tick(now, &mut obs, &mut fx);
            all.extend(t.events.clone());
            for e in rt.take_pending() {
                all.extend(d.inject(now, e, &mut fx).events);
            }
            rt.set_steered(d.supervisor().is_steered());
            dumped += dumps(&fake.drain_events());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        assert_eq!(
            dumped, 1,
            "the FIB is read once; the retry never re-reads it"
        );
        assert_eq!(
            log.lock().unwrap().as_slice(),
            &["unsteer"],
            "stays unsteered on the fallback tier: {all:?}"
        );
        assert_eq!(
            d.state(),
            State::AdoptedResyncing,
            "still deferred, still alive"
        );
        assert!(
            !all.contains(&Event::PhaseTimedOut)
                && !all.iter().any(|e| matches!(e, Event::Wedged))
                && d.supervisor().failures() == 0,
            "no teardown for a busy feed: {all:?}"
        );
        assert!(rt.status().resync_deferred.is_some());
    }

    /// Only a ledger this process can vouch for is preserved: not one
    /// still converging, and not the dump-path adoption's unverified read.
    #[test]
    fn an_unverified_ledger_is_not_preserved() {
        let fake = Fake::start_behaving("pl-unverified", tracked());
        let captured = Arc::new(Mutex::new(None));
        let rt = runtime_with(
            &fake,
            Box::new(Mirror { routes: table(3) }),
            Box::new(SteeringUnavailable),
            Box::new(CaptureStore(captured.clone())),
        );
        handshake(&rt);
        let mut d = Driver::new();
        {
            let (_, mut fx) = rt.views();
            d.inject(Instant::now(), Event::Adopted { steered: false }, &mut fx);
        }
        assert_eq!(d.state(), State::Syncing);
        assert!(rt.preserve(d.state()).is_err());
        assert!(captured.lock().unwrap().is_none(), "nothing left behind");
    }
}

/// A source whose routes carry their own next hops and whose delta
/// batches the test queues by hand.
struct Deltas {
    routes: Vec<(IpPrefix, Vec<IpAddr>)>,
    queue: std::sync::Mutex<Vec<packetframe_vpp_offload::engine::SourceChanges>>,
}

impl RouteSource for Deltas {
    fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
        self.queue.lock().unwrap().insert(0, changes);
    }
    fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
        self.queue.lock().unwrap().pop().unwrap_or_default()
    }
    fn backlog(&self) -> u64 {
        self.queue.lock().unwrap().len() as u64
    }
    fn route_count(&self) -> u64 {
        self.routes.len() as u64
    }
    fn change_seq(&self) -> u64 {
        0
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for (p, nhs) in &self.routes {
            visit(*p, nhs);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(fake_vpp::nh(), "eth4", MAC);
    }
}

/// The whole loop, end to end: a verify that found one unresolvable route
/// is re-run once that route is gone and the table has stayed clean for
/// the debounce — once, not on every tick after — and the re-run reaches
/// the loop as a refreshed verdict, never as a supervisor event. The
/// module stays in the staging state it was in: a first attach is not
/// steered by a verdict, re-run or not.
#[test]
fn an_incomplete_verdict_is_re_run_once_its_unresolvable_route_is_gone() {
    let missing = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 99));
    let src = std::sync::Arc::new(Deltas {
        routes: vec![
            (fake_vpp::v4(0, 0), vec![fake_vpp::nh()]),
            (fake_vpp::v4(0, 1), vec![missing]),
        ],
        queue: Default::default(),
    });
    struct Shared(std::sync::Arc<Deltas>);
    impl RouteSource for Shared {
        fn requeue(&self, c: packetframe_vpp_offload::engine::SourceChanges) {
            self.0.requeue(c)
        }
        fn drain_changes(&self, max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
            self.0.drain_changes(max)
        }
        fn backlog(&self) -> u64 {
            self.0.backlog()
        }
        fn route_count(&self) -> u64 {
            self.0.route_count()
        }
        fn change_seq(&self) -> u64 {
            self.0.change_seq()
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            self.0.for_each_route(visit)
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            self.0.for_each_neighbour(visit)
        }
    }
    let fake = Fake::start("reverify-loop");
    let rt = runtime_with_source(&fake, Box::new(Shared(std::sync::Arc::clone(&src))));
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, events) = run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
    assert!(events.contains(&Event::VerifyIncomplete), "{events:?}");
    let stale = rt.status().last_verify.expect("a verdict");
    assert_eq!(stale.unresolvable, 1);
    assert_eq!(
        stale.unresolvable_named,
        vec!["10.0.1.0/24 via 192.0.2.99 (no neighbour: the kernel has not resolved it)"]
    );
    assert!(rt.take_refreshed_verify().is_none(), "nothing re-run yet");

    // The route goes. The re-run waits for the debounce, then fires once.
    src.queue
        .lock()
        .unwrap()
        .push(packetframe_vpp_offload::engine::SourceChanges {
            neighbours: Vec::new(),
            routes: vec![(fake_vpp::v4(0, 1), None)],
        });
    let (mut obs, mut fx) = rt.views();
    let mut refreshed = Vec::new();
    let end = now + Duration::from_secs(120);
    while now < end {
        let t = d.tick(now, &mut obs, &mut fx);
        assert!(
            !t.events.iter().any(|e| matches!(
                e,
                Event::VerifyPassed | Event::VerifyIncomplete | Event::VerifyFailed
            )),
            "a re-run is no supervisor event: {:?}",
            t.events
        );
        for e in rt.take_pending() {
            d.inject(now, e, &mut fx);
        }
        if let Some(v) = rt.take_refreshed_verify() {
            refreshed.push((now, v));
        }
        now += Duration::from_millis(500);
    }
    assert_eq!(refreshed.len(), 1, "once per clearing, not per tick");
    let (when, v) = &refreshed[0];
    assert!(v.passed(), "{}", v.summary());
    assert!(
        *when >= t0 + packetframe_vpp_offload::verify::REVERIFY_DEBOUNCE,
        "debounced"
    );
    assert_eq!(d.state(), State::Ready, "staged, not steered");
    assert!(!d.supervisor().is_steered());
    assert!(rt.status().last_verify.is_some_and(|v| v.passed()));
}

/// An UNSTEERED adoption over a mirror the fast-path seeded from its
/// route ledger: the restart this gate change exists for.
mod seeded_mirror {
    use super::*;
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, FeedSession, TableCompleteness,
    };
    use std::sync::{Arc, Mutex};

    /// The surviving VPP's table, which the previous process's mirror —
    /// and so the seed — also held.
    pub const EXISTING: &[([u8; 4], u8, u32, bool)] = &[
        ([203, 0, 113, 0], 27, ASSIGNED_INDEX, true),
        ([203, 0, 113, 32], 27, ASSIGNED_INDEX, true),
        ([203, 0, 113, 64], 27, ASSIGNED_INDEX, true),
        ([203, 0, 113, 96], 27, ASSIGNED_INDEX, true),
        ([203, 0, 113, 128], 27, ASSIGNED_INDEX, true),
        ([203, 0, 113, 160], 27, ASSIGNED_INDEX, true),
    ];

    pub fn seed() -> Vec<IpPrefix> {
        EXISTING
            .iter()
            .map(|(addr, prefix_len, _, _)| IpPrefix::V4 {
                addr: *addr,
                prefix_len: *prefix_len,
            })
            .collect()
    }

    pub struct Fixture {
        pub fake: Fake,
        pub log: steered::Log,
        pub rt: Runtime,
        pub session: Arc<FeedSession>,
        pub authority: Arc<TableCompleteness>,
    }

    /// An unsteered adoption of the six-route VPP, a frozen mirror
    /// holding the same six, `require-table-complete on`, and a feed
    /// session that is up — seeded or not as asked. Adopted and ticked
    /// once, so the dump has run and the diff is deferred.
    pub fn adopted(name: &str, seeded: bool, d: &mut Driver) -> (Fixture, Instant) {
        let fake = Fake::start_behaving(
            name,
            fake_vpp::Behaviour {
                existing_routes: EXISTING,
                track_routes: true,
                ..Default::default()
            },
        );
        let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
        let rt = runtime_custom(
            &fake,
            Box::new(steered::SharedMirror(Arc::new(Mutex::new(seed())))),
            Box::new(steered::RecordingSteering {
                rules: Vec::new(),
                log: log.clone(),
            }),
            1_000_000,
        );
        let session = Arc::new(FeedSession::new());
        if seeded {
            session.mark_mirror_seeded();
        }
        rt.feed_session(session.clone());
        let authority = Arc::new(TableCompleteness::new());
        rt.require_table_complete(authority.clone());
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready(), "the fake must answer the handshake");
        }
        let t0 = Instant::now();
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        }
        assert_eq!(d.state(), State::Syncing);
        // The route source is up and streaming, and the authority
        // agrees with the mirror's count — what the fast-path publishes
        // once the source's first route has reached a seeded mirror.
        session.set_up(true);
        authority.record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 6,
            mirror_routes: 6,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        }));
        (
            Fixture {
                fake,
                log,
                rt,
                session,
                authority,
            },
            t0,
        )
    }

    /// Tick with the route source replaying its table — 200 identical
    /// elements per tick, far above the quiet rate at any cadence, and
    /// not one of them moving the mirror — until `stop` or `ticks`.
    pub fn replay(
        d: &mut Driver,
        f: &Fixture,
        mut now: Instant,
        ticks: usize,
        stop: impl Fn(&Driver) -> bool,
    ) -> (Instant, Vec<Event>) {
        let (mut obs, mut fx) = f.rt.views();
        let mut seen = Vec::new();
        for _ in 0..ticks {
            if stop(d) {
                break;
            }
            f.session.pulse_n(200);
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            for e in f.rt.take_pending() {
                seen.extend(d.inject(now, e, &mut fx).events);
            }
            f.rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        (now, seen)
    }

    /// A static mirror whose neighbour sits on a REAL host interface, so a
    /// later daemon can read the same table out of the production
    /// `RouteFeed` (whose neighbour walk names devices with
    /// `if_indextoname`) and resolve it identically.
    pub struct DevMirror {
        pub routes: Vec<IpPrefix>,
        pub dev: String,
    }
    impl RouteSource for DevMirror {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            self.routes.len() as u64
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in &self.routes {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), &self.dev, MAC);
        }
    }

    /// A runtime whose one port is the host interface `dev`.
    pub fn runtime_on(
        fake: &Fake,
        dev: &str,
        source: Box<dyn RouteSource>,
        steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
        store: Box<dyn packetframe_vpp_offload::runtime::IdentityStore>,
    ) -> Runtime {
        let engine = ConvergenceEngine::new(
            &fake.path,
            vec![PortAttach {
                port: dev.into(),
                pci_addr: "0002:07:00.1".into(),
                port_id: 0,
                num_rx_queues: 1,
                pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                accept_macs: vec![],
                mtu: None,
                vlans: vec![],
            }],
            vec![dev.into()],
            1_000_000,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        Runtime::new(
            engine,
            source,
            steering,
            store,
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        )
    }

    /// The previous daemon: converges `routes` onto the fake through
    /// `dev`, unsteered, and preserves VPP's route ledger.
    pub fn daemon_a_on(
        fake: &Fake,
        dev: &str,
        routes: Vec<IpPrefix>,
    ) -> packetframe_vpp_offload::ledger_record::LedgerBody {
        let captured = Arc::new(Mutex::new(None));
        {
            let rt = runtime_on(
                fake,
                dev,
                Box::new(DevMirror {
                    routes,
                    dev: dev.into(),
                }),
                Box::new(SteeringUnavailable),
                Box::new(super::preserved::CaptureStore(captured.clone())),
            );
            {
                let (mut obs, _) = rt.views();
                use packetframe_vpp_offload::driver::Observe as _;
                assert!(obs.api_ready(), "the fake must answer the handshake");
            }
            let mut d = Driver::new();
            let t0 = Instant::now();
            {
                let (_, mut fx) = rt.views();
                d.inject(t0, Event::Adopted { steered: false }, &mut fx);
            }
            run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
            rt.preserve(d.state())
                .expect("a converged ledger preserves");
        }
        let body = captured
            .lock()
            .unwrap()
            .take()
            .expect("the ledger was left");
        let _ = fake.drain_events();
        body
    }
}

/// The restart this exists for: a VPP that was not steered when the
/// daemon stopped, a mirror seeded from the route ledger, and the route
/// source replaying its whole table — every element identical to what
/// the seed holds. The diff runs WHILE the replay streams, verify passes,
/// the canary rule still holds (nothing steers on its own), and the
/// operator's lever then steers at once through the completeness gate.
#[test]
fn a_seeded_mirror_releases_an_unsteered_diff_while_the_replay_streams() {
    let mut d = Driver::new();
    let (f, t0) = seeded_mirror::adopted("seeded-release", true, &mut d);
    let (now, seen) = seeded_mirror::replay(&mut d, &f, t0, 400, |d| d.state() == State::Ready);
    assert_eq!(
        d.state(),
        State::Ready,
        "the diff and verify must not wait for the replay to go quiet: {seen:?}"
    );
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert!(
        steered::deletes(&f.fake).is_empty(),
        "the seed is the table VPP holds: the diff withdraws nothing"
    );
    assert!(
        f.log.lock().unwrap().is_empty(),
        "an unsteered port never steers on its own — the first steer is the operator's"
    );

    // The lever, with the replay still streaming.
    {
        let (_, mut fx) = f.rt.views();
        d.inject(now, Event::SteerRequested, &mut fx);
    }
    let (_, seen) = seeded_mirror::replay(&mut d, &f, now, 64, |d| d.state() == State::Steered);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"]);
    assert!(f.authority.verdict().permits_steering());
}

/// #153's protection, kept for every mirror that was NOT seeded: the
/// same streaming replay over a frozen mirror holds an unsteered diff,
/// authority and all, because a cold mirror's count says nothing about
/// whether the reload has finished. Once the stream goes quiet, the
/// ordinary door releases it.
#[test]
fn an_unseeded_mirror_still_waits_for_the_replay_to_go_quiet() {
    let mut d = Driver::new();
    let (f, t0) = seeded_mirror::adopted("seeded-unseeded", false, &mut d);
    let (now, seen) = seeded_mirror::replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::Syncing, "{seen:?}");
    assert!(
        !seen.contains(&Event::SyncComplete),
        "nothing may complete while the stream is loud: {seen:?}"
    );
    assert!(f.rt.status().resync_deferred.is_some());

    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Ready);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
}

/// A seed the authority does not vouch for keeps the quiet gate: here
/// the route source holds twice what the seed does (it gained routes
/// while the daemon was down, or the seed is from the wrong table), so
/// the authority reads the mirror as short and the door stays shut
/// through the replay.
#[test]
fn a_seed_the_authority_disputes_waits_for_the_replay() {
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport};
    let mut d = Driver::new();
    let (f, t0) = seeded_mirror::adopted("seeded-disputed", true, &mut d);
    f.authority
        .record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 12,
            mirror_routes: 6,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        }));
    let (_, seen) = seeded_mirror::replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::Syncing, "{seen:?}");
    assert!(!seen.contains(&Event::SyncComplete), "{seen:?}");
}

/// A reconnect shuts the seeded door (review finding, PR #324). The
/// agreeing report was taken in the first session; after the route source
/// drops and comes back, nothing ties it — or a report taken since — to
/// the new stream, which is replaying over a mirror whose counts stay
/// aligned either way. The diff waits for the replay to go quiet, as any
/// other would, and then the ordinary door releases it.
#[test]
fn a_reconnect_shuts_the_seeded_door_until_the_replay_goes_quiet() {
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport};
    let mut d = Driver::new();
    // Seed, session up, an agreeing report: the door would open on the
    // next tick.
    let (f, t0) = seeded_mirror::adopted("seeded-reconnect", true, &mut d);
    // The route source drops and reconnects before it does.
    f.session.set_up(false);
    f.session.set_up(true);
    assert_eq!(f.session.liveness().epoch, 2);
    assert!(f.session.liveness().mirror_seeded, "no GC has run");
    // Even a report taken after the reconnect does not reopen it.
    f.authority
        .record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 6,
            mirror_routes: 6,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        }));
    let (now, seen) = seeded_mirror::replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::Syncing, "{seen:?}");
    assert!(!seen.contains(&Event::SyncComplete), "{seen:?}");

    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Ready);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
}

/// What the seeded door must not cost: re-sending the table. The
/// production `RouteFeed` queues a delta for every route the fast-path
/// seed resolved, and the deferral drains none of them; the diff then
/// classifies those routes unchanged against the preserved VPP ledger —
/// and before the resync discarded the deltas it supersedes, the next
/// ticks pulled them all back through `apply_changes` and re-sent the
/// whole table as replaces, holding the first steer behind ~1.35M route
/// ops VPP already had (review finding, PR #324).
///
/// The feed here moved while the daemon was down: one route withdrawn,
/// one new, the rest identical. VPP must see exactly that delta, the
/// feed's backlog must be empty at `Ready`, and a route learned
/// afterwards must still reach VPP.
#[test]
fn a_seeded_release_sends_vpp_only_what_changed() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport, TableCompleteness};
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::{Arc, Mutex};

    let (ifindex, dev) = local_interface();
    let fake = Fake::start_behaving(
        "seeded-delta",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let table = seeded_mirror::seed();
    let body = seeded_mirror::daemon_a_on(&fake, &dev, table.clone());

    // The fast-path seed lands in the production feed before vpp-offload
    // adopts, and the route source changed two routes meanwhile.
    let gone = table[0];
    let new = IpPrefix::V4 {
        addr: [198, 51, 100, 64],
        prefix_len: 26,
    };
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    for p in table.iter().skip(1).copied().chain([new]) {
        feed.route_resolved(p, &[fake_vpp::nh()]);
    }
    assert_eq!(feed.stats().pending, 6, "a delta per seeded route");

    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = seeded_mirror::runtime_on(
        &fake,
        &dev,
        Box::new(feed.clone()),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        Box::new(NullStore),
    );
    let session = Arc::new(packetframe_common::fib::FeedSession::new());
    session.mark_mirror_seeded();
    rt.feed_session(session.clone());
    let authority = Arc::new(TableCompleteness::new());
    rt.require_table_complete(authority.clone());
    rt.seed_ledger(preserved::record(body));
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    session.set_up(true);
    authority.record(AuthorityObservation::Clean(CompletenessReport {
        authority_routes: 6,
        mirror_routes: 6,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    }));

    let f = seeded_mirror::Fixture {
        fake,
        log,
        rt,
        session,
        authority,
    };
    let (mut now, seen) = seeded_mirror::replay(&mut d, &f, t0, 400, |d| d.state() == State::Ready);
    assert_eq!(d.state(), State::Ready, "{seen:?}");
    let events = f.fake.drain_events();
    assert_eq!(preserved::dumps(&events), 0, "VPP's FIB was never read");
    let IpPrefix::V4 {
        addr: gone_addr, ..
    } = gone
    else {
        unreachable!()
    };
    assert_eq!(
        preserved::route_ops(&events),
        vec![(false, gone_addr), (true, [198, 51, 100, 64])],
        "only what changed reached VPP, not the seeded table again"
    );
    assert_eq!(feed.stats().pending, 0, "the backlog the steer gate reads");

    // A change after the walk is an ordinary delta.
    let late = IpPrefix::V4 {
        addr: [198, 51, 100, 128],
        prefix_len: 26,
    };
    feed.route_resolved(late, &[fake_vpp::nh()]);
    let mut saw_late = false;
    {
        let (mut obs, mut fx) = f.rt.views();
        for _ in 0..64 {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in f.rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            saw_late |= f.fake.drain_events().iter().any(|e| {
                matches!(e, fake_vpp::Event::Route(r) if r.is_add && r.addr == [198, 51, 100, 128])
            });
            if saw_late {
                break;
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    assert!(
        saw_late,
        "a route learned after the release still reaches VPP"
    );
}

/// The first-steer hold (2026-10-07): a lever move is admitted only once
/// VPP has caught up with the route mirror and a verify vouches for the
/// table being steered — asserted where an operator reads it, in the
/// refusal and in the status rows `packetframe status` prints.
mod first_steer_hold {
    use super::*;
    use packetframe_common::module::{HealthReport, HealthState};
    use packetframe_vpp_offload::engine::{RouteChange, SourceChanges};
    use packetframe_vpp_offload::status::{FibSync, StatusSnapshot};
    use packetframe_vpp_offload::verify::VerifyOutcome;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// The route feed mid-reload, as VPP's side sees it: the mirror takes
    /// every announcement at once (the fast-path takes the table at feed
    /// speed), while the changes that carry it to VPP reach the engine
    /// only as fast as `allow` lets them — `allow` routes, then nothing.
    /// That is what a VPP installing slower than the feed delivers looks
    /// like to the gate: the table in the mirror, a backlog at the source,
    /// and a ledger short of both.
    pub struct Reload {
        mirror: Mutex<Vec<IpPrefix>>,
        queue: Mutex<VecDeque<RouteChange>>,
        pub allow: AtomicUsize,
        /// Re-announcements of the table's first routes that land behind
        /// EVERY drain — live churn arriving while a tick runs, so the
        /// source is never empty when anything after the drain looks.
        pub churn: AtomicUsize,
        seq: AtomicU64,
    }

    impl Reload {
        pub fn new(initial: Vec<IpPrefix>) -> Arc<Self> {
            Arc::new(Self {
                mirror: Mutex::new(initial),
                queue: Mutex::new(VecDeque::new()),
                allow: AtomicUsize::new(usize::MAX),
                churn: AtomicUsize::new(0),
                seq: AtomicU64::new(0),
            })
        }

        /// Into the mirror now, queued for VPP.
        pub fn announce(&self, routes: impl IntoIterator<Item = IpPrefix>) {
            let mut m = self.mirror.lock().unwrap();
            let mut q = self.queue.lock().unwrap();
            for p in routes {
                m.push(p);
                q.push_back((p, Some(vec![fake_vpp::nh()])));
                self.seq.fetch_add(1, Ordering::SeqCst);
            }
        }

        /// Out of the mirror now, the withdrawal queued for VPP.
        pub fn withdraw(&self, p: IpPrefix) {
            self.mirror.lock().unwrap().retain(|r| *r != p);
            self.queue.lock().unwrap().push_back((p, None));
            self.seq.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub struct Shared(pub Arc<Reload>);

    impl RouteSource for Shared {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in self.0.mirror.lock().unwrap().iter() {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(fake_vpp::nh(), "eth4", MAC);
        }
        fn drain_changes(&self, max: usize) -> SourceChanges {
            // Mirror before queue, the order `announce` takes them in.
            let churn: Vec<IpPrefix> = self
                .0
                .mirror
                .lock()
                .unwrap()
                .iter()
                .take(self.0.churn.load(Ordering::SeqCst))
                .copied()
                .collect();
            let mut q = self.0.queue.lock().unwrap();
            let allow = self.0.allow.load(Ordering::SeqCst);
            let n = max.min(q.len()).min(allow);
            if allow != usize::MAX {
                self.0.allow.fetch_sub(n, Ordering::SeqCst);
            }
            let routes = q.drain(..n).collect();
            for p in churn {
                q.push_back((p, Some(vec![fake_vpp::nh()])));
                self.0.seq.fetch_add(1, Ordering::SeqCst);
            }
            SourceChanges {
                routes,
                neighbours: Vec::new(),
            }
        }
        fn requeue(&self, changes: SourceChanges) {
            let mut q = self.0.queue.lock().unwrap();
            for r in changes.routes.into_iter().rev() {
                q.push_front(r);
            }
        }
        fn backlog(&self) -> u64 {
            self.0.queue.lock().unwrap().len() as u64
        }
        fn route_count(&self) -> u64 {
            self.0.mirror.lock().unwrap().len() as u64
        }
        fn change_seq(&self) -> u64 {
            self.0.seq.load(Ordering::SeqCst)
        }
    }

    /// `n` distinct /24s from 10.0.0.0, in order.
    pub fn table(n: usize) -> Vec<IpPrefix> {
        (0..n)
            .map(|i| fake_vpp::v4((i / 256) as u8, (i % 256) as u8))
            .collect()
    }

    /// The report `packetframe status` would print for this loop now: the
    /// service publishes through the same constructor.
    pub fn report(d: &Driver, rt: &Runtime, now: Instant) -> HealthReport {
        let rs = rt.status();
        let fib = rs.last_verify.as_ref().map_or(FibSync::NeverVerified, |v| {
            FibSync::from_outcome(v, Duration::ZERO)
        });
        StatusSnapshot::from_runtime(d.supervisor(), rs, d.api_health(now), fib).report()
    }

    /// The Prometheus textfile this loop would publish now.
    pub fn metrics(d: &Driver, rt: &Runtime, now: Instant) -> String {
        let rs = rt.status();
        let fib = rs.last_verify.as_ref().map_or(FibSync::NeverVerified, |v| {
            FibSync::from_outcome(v, Duration::ZERO)
        });
        let snap = StatusSnapshot::from_runtime(d.supervisor(), rs, d.api_health(now), fib);
        packetframe_vpp_offload::status::render_metrics(&snap, "vpp-offload")
    }

    pub fn row(r: &HealthReport, name: &str) -> (HealthState, String) {
        let s = r
            .subsystems
            .iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no {name} row: {r:?}"));
        (s.state, s.message.clone().unwrap_or_default())
    }

    /// Tick the loop for `span` of driver time, paced like `run_until`:
    /// every event, and every verify re-run with when it landed.
    pub fn run_for(
        d: &mut Driver,
        rt: &Runtime,
        mut now: Instant,
        span: Duration,
    ) -> (Instant, Vec<Event>, Vec<(Instant, VerifyOutcome)>) {
        let end = now + span;
        let (mut obs, mut fx) = rt.views();
        let mut events = Vec::new();
        let mut reruns = Vec::new();
        while now < end {
            let t = d.tick(now, &mut obs, &mut fx);
            events.extend(t.events.clone());
            for e in rt.take_pending() {
                events.extend(d.inject(now, e, &mut fx).events);
            }
            if let Some(v) = rt.take_refreshed_verify() {
                reruns.push((now, v));
            }
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        (now, events, reruns)
    }

    /// The operator's lever, as `apply_steering` delivers it once its own
    /// checks pass: the request, and the answer `reconfigure` prints —
    /// failures, or else what the hold kept back, as `apply_steering`
    /// answers it.
    pub fn lever(d: &mut Driver, rt: &Runtime, now: Instant) -> String {
        let (_, mut fx) = rt.views();
        let t = d.inject(now, Event::SteerRequested, &mut fx);
        rt.set_steered(d.supervisor().is_steered());
        let failures: Vec<String> = t.outcome.failures.iter().map(|(_, w)| w.clone()).collect();
        if failures.is_empty() {
            t.outcome.held.join("; ")
        } else {
            failures.join("; ")
        }
    }

    pub fn handshake(rt: &Runtime) {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }

    pub type Plans = Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>;

    /// A NIC that keeps plans the way the real seam does: the target is
    /// what `retarget` last set, and the installed plan is what the last
    /// successful steer installed — so "does this reconcile divert more"
    /// is asked of real rule sets. `installed` is shared for asserting.
    pub struct PlannedSteering {
        pub target: Plans,
        pub installed: Arc<Mutex<Plans>>,
        pub log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl packetframe_vpp_offload::runtime::Steering for PlannedSteering {
        fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
            self.log.lock().unwrap().push("steer");
            *self.installed.lock().unwrap() = self.target.clone();
            Ok(if self.target.is_empty() {
                packetframe_vpp_offload::runtime::SteerOutcome::NothingToSteer
            } else {
                packetframe_vpp_offload::runtime::SteerOutcome::Steered
            })
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.log.lock().unwrap().push("unsteer");
            self.installed.lock().unwrap().clear();
            Ok(())
        }
        fn missing_from_nic(
            &self,
        ) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
            Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.installed
                .lock()
                .unwrap()
                .iter()
                .flat_map(|(port, _, plan)| plan.locations().into_iter().map(|l| (port.clone(), l)))
                .collect()
        }
        fn installed_plan(&self) -> Plans {
            self.installed.lock().unwrap().clone()
        }
        fn target_plan(&self) -> Plans {
            self.target.clone()
        }
        fn retarget(&mut self, targets: Plans) {
            self.target = targets;
        }
        fn configured_ports(&self) -> usize {
            self.target.len()
        }
    }

    /// One port's plan: `allow` diverted by source, one receive MAC.
    pub fn port(
        name: &str,
        allow: &[IpPrefix],
    ) -> (String, u32, packetframe_vpp_offload::steer::RuleSet) {
        let plan = packetframe_vpp_offload::steer::RuleSet::plan(
            allow,
            &[],
            packetframe_vpp_offload::steer::McamBudget::default(),
            packetframe_common::config::VppSteerDirection::Src,
            &[[0x02, 0, 0, 0, 0, 1]],
        )
        .expect("fits");
        (name.to_string(), 0, plan)
    }
}

#[test]
fn a_refusal_keeps_its_debt_without_pacing_full_pulls_of_unchanged_routes() {
    use first_steer_hold::{handshake, table, Reload, Shared};
    use packetframe_vpp_offload::engine::DRAIN_BATCH;
    use std::sync::atomic::Ordering;

    let fake = Fake::start_behaving(
        "retry-feed",
        Behaviour {
            reject_deletes: usize::MAX,
            ..Default::default()
        },
    );
    let routes = table(DRAIN_BATCH + 2);
    let source = Reload::new(routes.clone());
    let rt = runtime_with_source(&fake, Box::new(Shared(source.clone())));
    handshake(&rt);
    let (mut obs, mut fx) = rt.views();
    let mut d = Driver::new();
    let start = Instant::now();
    d.inject(start, Event::Adopted { steered: false }, &mut fx);
    let (now, _) = run_until(&mut d, &rt, start, |d| d.state() == State::Ready);
    fake.drain_events();
    source.withdraw(routes[0]);
    // Queue a re-announcement of the remaining routes behind the refusal.
    source.churn.store(DRAIN_BATCH + 1, Ordering::SeqCst);
    d.tick(now, &mut obs, &mut fx);
    source.churn.store(0, Ordering::SeqCst);
    let burst = d.tick(now + Duration::from_millis(1), &mut obs, &mut fx);
    assert_eq!(rt.status().source_backlog, 1);
    assert_eq!(rt.status().pending_ops, 1);
    assert_eq!(burst.sleep, Some(Duration::ZERO));
    let tail = d.tick(now + Duration::from_millis(2), &mut obs, &mut fx);
    assert_eq!(rt.status().source_backlog, 0);
    assert_eq!(rt.status().pending_ops, 1);
    assert_ne!(tail.sleep, Some(Duration::ZERO));
    assert!(!fake
        .drain_events()
        .iter()
        .any(|e| matches!(e, fake_vpp::Event::Route(r) if r.is_add)));
}

/// Even an answering VPP can stall. No immediate re-tick, release to
/// verify, or deadline extension for a drain that only requeues.
#[test]
fn refused_route_alone_neither_completes_nor_extends_a_resync() {
    use first_steer_hold::{handshake, Reload, Shared};
    use packetframe_vpp_offload::supervisor::CONVERGENCE_BUDGET;

    let fake = Fake::start_behaving(
        "retry-stall",
        Behaviour {
            reject_deletes: usize::MAX,
            ..Default::default()
        },
    );
    let p = fake_vpp::v4(0, 1);
    let source = Reload::new(vec![p]);
    let rt = runtime_with_source(&fake, Box::new(Shared(source.clone())));
    handshake(&rt);
    let (mut obs, mut fx) = rt.views();
    let mut d = Driver::new();
    let now = Instant::now();
    d.inject(now, Event::Adopted { steered: false }, &mut fx);
    source.withdraw(p);
    let tick = d.tick(now, &mut obs, &mut fx);
    assert_eq!(d.state(), State::Syncing);
    assert_ne!(tick.sleep, Some(Duration::ZERO));
    assert_eq!(rt.status().pending_ops, 1);
    assert!(fake
        .drain_events()
        .iter()
        .any(|e| matches!(e, fake_vpp::Event::Route(r) if !r.is_add)));

    // Advance the driver's clock while continuing to service pings.
    for s in 1..=CONVERGENCE_BUDGET.as_secs() + 1 {
        let t = d.tick(now + Duration::from_secs(s), &mut obs, &mut fx);
        assert!(!t.events.contains(&Event::SyncComplete));
        if t.events.contains(&Event::PhaseTimedOut) {
            return;
        }
        assert_eq!(rt.status().pending_ops, 1);
        assert!(rt.status().last_verify.is_none());
    }
    panic!("unresolved debt kept the phase alive");
}

/// The 2026-10-07 sequence, end to end. A restart adopts an unsteered VPP
/// the previous daemon left mid-sync; its diff releases before the feed
/// has connected, and verify runs over ONE route. The feed then reloads
/// the table into the mirror (the authority attests it) while VPP is still
/// installing it, and the operator moves the lever.
///
/// Then: admitted on the spot, on that one-probe verdict, with VPP holding
/// ~60% of the table. Now: held, with the reason in the refusal and on both
/// status rows; nothing reaches the NIC while VPP is behind; once VPP has
/// caught up the verdict is re-run over the whole table, and only then does
/// the ordinary retry steer — nobody asks twice. And with a hold standing
/// again later, `steer off` still takes traffic off.
#[test]
fn a_lever_moved_on_a_one_probe_verdict_waits_for_vpp_and_a_verify_of_the_table() {
    use first_steer_hold::*;
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use packetframe_common::module::HealthState;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    const TABLE: usize = 300;
    // The previous daemon's VPP, stopped mid-sync: two routes in.
    const MID_SYNC: &[([u8; 4], u8, u32, bool)] = &[
        ([10, 0, 0, 0], 24, ASSIGNED_INDEX, true),
        ([10, 0, 1, 0], 24, ASSIGNED_INDEX, true),
    ];
    let fake = Fake::start_behaving(
        "first-steer-hold",
        fake_vpp::Behaviour {
            existing_routes: MID_SYNC,
            track_routes: true,
            ..Default::default()
        },
    );
    let full = table(TABLE);
    // The feed has not connected: the mirror holds one route.
    let reload = Reload::new(full[..1].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    // The authority knows the whole table, and says the mirror is short.
    let authority = Arc::new(TableCompleteness::new());
    rt.require_table_complete(authority.clone());
    authority.publish(CompletenessReport {
        authority_routes: TABLE as u64,
        mirror_routes: 1,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });

    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, events) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);

    // The one-probe verdict, and where it comes from: an unsteered
    // adoption's diff waits only for half the adopted FIB (one route here)
    // and a quiet source — which a feed that has not connected is — and
    // does not ask the authority; verify then samples what is installed.
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
    let first = rt.status().last_verify.expect("a verdict");
    assert_eq!((first.sampled, first.table), (1, 1), "{}", first.summary());
    assert!(
        !d.supervisor().steer_intended(),
        "an adoption never steered waits for the lever"
    );
    let r = report(&d, &rt, now);
    assert_eq!(
        row(&r, "fib-synced"),
        (
            HealthState::Healthy,
            "1 routes, 1/1 probes matched".to_string()
        )
    );
    assert_eq!(r.overall, HealthState::Healthy, "the baseline: {r:?}");

    // The feed reloads. The mirror holds the table and the authority
    // attests it; VPP has installed half of it, and the rest is still at
    // the source.
    reload.allow.store(TABLE / 2, Ordering::SeqCst);
    reload.announce(full[1..].iter().copied());
    authority.publish(CompletenessReport {
        authority_routes: TABLE as u64,
        mirror_routes: TABLE as u64,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
    assert!(reruns.is_empty(), "nothing re-runs while VPP is behind");
    let behind = TABLE - 1 - TABLE / 2;
    let rs = rt.status();
    assert_eq!(
        (rs.counts.installed, rs.source_backlog),
        ((1 + TABLE / 2) as u64, behind as u64),
        "the premise: VPP is half way through the reload"
    );

    // What the operator read before moving the lever — and the module's
    // overall health may not read better than its own row.
    let r = report(&d, &rt, now);
    let (state, fib) = row(&r, "fib-synced");
    assert_eq!(state, HealthState::Degraded, "{fib}");
    assert_eq!(r.overall, HealthState::Degraded, "{r:?}");
    assert!(
        fib.contains("151 routes; last verify covered 1 probes on 1 routes"),
        "{fib}"
    );
    assert!(fib.contains(&format!("({behind} at source")), "{fib}");
    let (state, steering) = row(&r, "steering");
    assert_eq!(
        state,
        HealthState::Healthy,
        "waiting for a lever: {steering}"
    );
    assert!(
        steering.contains("needs a lever move")
            && steering.contains("a lever move now is held")
            && steering.contains(&format!("VPP behind the route mirror ({behind} at source"))
            && steering.contains("last verify covered 1 probe(s) on 1 routes, 151 now"),
        "{steering}"
    );

    // The lever.
    let refusal = lever(&mut d, &rt, now);
    assert!(refusal.contains("refusing to steer"), "{refusal}");
    assert!(
        refusal.contains("VPP has not caught up with the route mirror")
            && refusal.contains("1 probe(s) against 1 routes and 151 are installed now")
            && refusal.contains("remembered"),
        "{refusal}"
    );
    assert!(log.lock().unwrap().is_empty(), "nothing reached the NIC");
    assert_eq!(d.state(), State::Ready);
    assert!(
        d.supervisor().steer_retry_pending(),
        "the ask is remembered"
    );
    let (state, steering) = row(&report(&d, &rt, now), "steering");
    assert_eq!(state, HealthState::Degraded, "{steering}");
    assert!(
        steering.contains("intended but not in place")
            && steering.contains("held: VPP behind the route mirror"),
        "{steering}"
    );

    // Minutes with VPP still behind: nothing steers, nothing re-runs.
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(180));
    assert!(reruns.is_empty());
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());

    // VPP catches up. Nobody touches anything.
    reload.allow.store(usize::MAX, Ordering::SeqCst);
    let mut events = Vec::new();
    let mut rerun = None;
    let mut steered_on_the_old_verdict = false;
    let mut now = now;
    {
        let (mut obs, mut fx) = rt.views();
        let end = now + Duration::from_secs(90);
        while now < end && !d.supervisor().is_steered() {
            let t = d.tick(now, &mut obs, &mut fx);
            events.extend(t.events.clone());
            for e in rt.take_pending() {
                events.extend(d.inject(now, e, &mut fx).events);
            }
            if let Some(v) = rt.take_refreshed_verify() {
                assert!(rerun.is_none(), "one re-run, not one per tick");
                rerun = Some(v);
            }
            steered_on_the_old_verdict |= rerun.is_none() && !log.lock().unwrap().is_empty();
            rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    let rerun = rerun.expect("the outgrown verdict is re-run once VPP has caught up");
    assert!(
        rerun.passed() && (rerun.sampled, rerun.table) == (64, TABLE as u64),
        "{}",
        rerun.summary()
    );
    assert!(
        !steered_on_the_old_verdict,
        "VPP caught up is not enough: the steer waits for a verify of the table"
    );
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
    // And the retry waited for the gate rather than asking into it: one
    // re-attempt, the one that steered. A retry that asked a narrower
    // question than the steer refuses on would have been refused in the
    // window between VPP catching up and the re-run, every 30 s, each a
    // `steer failed` in the journal and the event log.
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, Event::SteerUnblocked))
            .count(),
        1,
        "{events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::SteerFailed { .. })),
        "{events:?}"
    );
    assert_eq!(d.state(), State::Steered);
    assert_eq!(
        fake.routes.lock().unwrap().len(),
        TABLE,
        "VPP holds the whole table"
    );
    assert_eq!(
        row(&report(&d, &rt, now), "fib-synced"),
        (
            HealthState::Healthy,
            format!("{TABLE} routes, 64/64 probes matched")
        )
    );

    // Another reload leaves VPP far behind, and the operator rolls back:
    // `steer off` is never held.
    reload.allow.store(0, Ordering::SeqCst);
    reload.announce(table(TABLE + 200)[TABLE..].iter().copied());
    let (now, _, _) = run_for(&mut d, &rt, now, Duration::from_secs(5));
    assert_eq!(
        rt.status().source_backlog,
        200,
        "the premise: VPP is behind the mirror"
    );
    {
        let (_, mut fx) = rt.views();
        let t = d.inject(now, Event::UnsteerRequested, &mut fx);
        assert!(t.outcome.failures.is_empty(), "{:?}", t.outcome.failures);
    }
    assert_eq!(log.lock().unwrap().as_slice(), &["steer", "unsteer"]);
    assert!(!d.supervisor().is_steered());
    assert_eq!(d.state(), State::Ready);
}

/// The other side of the threshold: the verdict a convergence took covers
/// the table through ordinary churn, so the lever is admitted at once —
/// with a few changes in flight, as on any live feed — and nothing
/// re-verifies. A table that grows past it is re-verified ONCE, and churn
/// after that buys nothing more: verification is still not a heartbeat.
#[test]
fn ordinary_churn_neither_holds_the_lever_nor_buys_a_re_verify() {
    use first_steer_hold::*;
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    const TABLE: usize = 300;
    let fake = Fake::start_behaving(
        "first-steer-churn",
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(2_000);
    let reload = Reload::new(pool[..TABLE].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let authority = Arc::new(TableCompleteness::new());
    rt.require_table_complete(authority.clone());
    authority.publish(CompletenessReport {
        authority_routes: TABLE as u64,
        mirror_routes: TABLE as u64,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (mut now, events) =
        steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);
    assert!(events.contains(&Event::VerifyPassed), "{events:?}");
    let v = rt.status().last_verify.expect("a verdict");
    assert_eq!((v.sampled, v.table), (64, TABLE as u64));

    // Three minutes of churn: a new route every ten seconds, and an old
    // one flapping out and back in — net growth of 6%.
    let mut next = TABLE;
    for round in 0..18 {
        reload.announce([pool[next]]);
        next += 1;
        let flap = pool[round];
        reload.withdraw(flap);
        reload.announce([flap]);
        let (n, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(10));
        now = n;
        assert!(
            reruns.is_empty(),
            "round {round}: churn is not a reason to re-verify"
        );
    }
    assert_eq!(rt.status().counts.installed, (TABLE + 18) as u64);

    // The lever, with changes queued behind the last drain.
    reload.allow.store(0, Ordering::SeqCst);
    reload.announce(pool[next..next + 3].iter().copied());
    next += 3;
    assert_eq!(
        rt.status().source_backlog,
        3,
        "the premise: churn in flight"
    );
    let refusal = lever(&mut d, &rt, now);
    assert!(refusal.is_empty(), "{refusal}");
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
    assert_eq!(d.state(), State::Steered);
    reload.allow.store(usize::MAX, Ordering::SeqCst);

    // The table outgrows the verdict while steered: one re-run, which
    // decides nothing.
    let grown = TABLE * 13 / 10;
    reload.announce(pool[next..grown].iter().copied());
    next = grown;
    let (n, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(60));
    now = n;
    assert_eq!(reruns.len(), 1, "once per outgrowing");
    let (_, v) = &reruns[0];
    assert!(
        v.passed() && v.table == grown as u64,
        "{} (table {grown})",
        v.summary()
    );
    assert_eq!(d.state(), State::Steered, "a re-run decides nothing");

    // And ten more minutes of churn buys nothing more.
    for round in 0..20 {
        reload.announce([pool[next]]);
        next += 1;
        let (n, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
        now = n;
        assert!(reruns.is_empty(), "round {round}: not a heartbeat");
    }
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
}

/// The canary ladder's second rung, moved during a reload (review
/// finding, PR #333): eth4 has been steered for a while when the feed
/// reloads, and the operator adds eth5 while VPP is still installing the
/// table. eth5 is new traffic onto a VPP that is behind exactly as the
/// first rung's was, so it is held — and eth4, already steered, is left
/// exactly as it is: its rules are not removed, re-installed or touched.
/// Once VPP has caught up (and the table it grew into is re-verified),
/// eth5 lands by itself.
#[test]
fn the_next_canary_port_waits_for_a_reload_the_first_was_steered_before() {
    use first_steer_hold::*;
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use packetframe_common::module::HealthState;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    const TABLE: usize = 300;
    let fake = Fake::start_behaving(
        "first-steer-rung2",
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(1_000);
    let reload = Reload::new(pool[..TABLE].to_vec());
    let installed: Arc<Mutex<Plans>> = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(PlannedSteering {
            target: Vec::new(),
            installed: installed.clone(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let authority = Arc::new(TableCompleteness::new());
    rt.require_table_complete(authority.clone());
    authority.publish(CompletenessReport {
        authority_routes: TABLE as u64,
        mirror_routes: TABLE as u64,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, _) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);

    // Rung 1: eth4.
    let allow = [fake_vpp::v4(0, 0)];
    let eth4 = vec![port("eth4", &allow)];
    rt.retarget(eth4.clone());
    assert_eq!(lever(&mut d, &rt, now), "");
    assert_eq!(d.state(), State::Steered);
    assert_eq!(*installed.lock().unwrap(), eth4);

    // The feed reloads: the mirror takes half again as many routes and the
    // authority attests them; VPP has not taken them yet.
    reload.allow.store(0, Ordering::SeqCst);
    reload.announce(pool[TABLE..TABLE * 3 / 2].iter().copied());
    authority.publish(CompletenessReport {
        authority_routes: (TABLE * 3 / 2) as u64,
        mirror_routes: (TABLE * 3 / 2) as u64,
        unsourced_routes: 0,
        at: std::time::Instant::now(),
    });
    let (now, _, _) = run_for(&mut d, &rt, now, Duration::from_secs(5));

    // Rung 2: eth5, while VPP is behind.
    let mut both = eth4.clone();
    both.push(port("eth5", &allow));
    rt.retarget(both.clone());
    let refusal = lever(&mut d, &rt, now);
    assert!(
        refusal.contains("refusing to steer")
            && refusal.contains("VPP has not caught up with the route mirror")
            && refusal.contains("Nothing was changed: the rules already installed stay"),
        "{refusal}"
    );
    assert_eq!(
        *installed.lock().unwrap(),
        eth4,
        "eth4's rules exactly as they were, eth5's not installed"
    );
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["steer"],
        "the NIC untouched"
    );
    assert!(d.supervisor().is_steered(), "eth4 still diverting");
    // A hold is not a failure: nothing moved, so the state does not, and
    // the steered-state gauge an operator alarms on stays where it was.
    assert_eq!(d.state(), State::Steered);
    let m = first_steer_hold::metrics(&d, &rt, now);
    assert!(
        m.contains("packetframe_vpp_state{module=\"vpp-offload\",state=\"steered\"} 1"),
        "{m}"
    );
    let r = first_steer_hold::report(&d, &rt, now);
    let (state, steering) = row(&r, "steering");
    assert_eq!(state, HealthState::Degraded, "{steering}");
    assert!(
        steering.contains("addition held: VPP behind the route mirror")
            && steering.contains("installed rules keep forwarding"),
        "{steering}"
    );
    assert_eq!(r.overall, HealthState::Degraded, "{r:?}");

    // VPP catches up; eth5 lands with nobody asking again.
    reload.allow.store(usize::MAX, Ordering::SeqCst);
    let (now, events, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(90));
    assert_eq!(reruns.len(), 1, "the grown table is re-verified first");
    assert!(events.contains(&Event::SteerUnblocked), "{events:?}");
    assert_eq!(*installed.lock().unwrap(), both);
    assert_eq!(log.lock().unwrap().as_slice(), &["steer", "steer"]);
    assert_eq!(d.state(), State::Steered);
    let (state, steering) = row(&first_steer_hold::report(&d, &rt, now), "steering");
    assert_eq!(state, HealthState::Healthy, "{steering}");
}

/// A mismatch a re-run found holds every steer that would divert more,
/// says so where the operator reads it, and is never re-run away (review
/// finding, PR #333). The re-run draws a fresh sample, and a fresh sample
/// can miss the prefixes the last one caught: modelled here by VPP
/// disagreeing when the mismatch is found and agreeing again afterwards,
/// as a sample that happens to miss them would see it. However much the
/// table grows after that, the verdict stands until VPP is replaced.
#[test]
fn a_mismatch_a_re_run_found_holds_the_steer_and_is_never_re_run_away() {
    use first_steer_hold::*;
    use packetframe_common::module::HealthState;
    use std::sync::{Arc, Mutex};

    const TABLE: usize = 300;
    let fake = Fake::start_behaving(
        "first-steer-mismatch",
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(2_000);
    let reload = Reload::new(pool[..TABLE].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, _) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);

    // The table grows past its verdict, so a re-run is due; between the
    // drain and the re-run, VPP loses the routes it was told it holds.
    reload.announce(pool[TABLE..TABLE * 3 / 2].iter().copied());
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(1));
    assert!(reruns.is_empty());
    let vpp_table = fake.routes.lock().unwrap().clone();
    fake.routes.lock().unwrap().clear();
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
    assert_eq!(reruns.len(), 1);
    assert!(reruns[0].1.restart_worthy(), "{}", reruns[0].1.summary());
    assert_eq!(d.state(), State::Ready, "a re-run tears nothing down");

    // What the operator reads, and the lever.
    let r = first_steer_hold::report(&d, &rt, now);
    let (state, fib) = row(&r, "fib-synced");
    assert_eq!(state, HealthState::Unhealthy, "{fib}");
    assert!(
        fib.contains("verify FAILED")
            && fib.contains("steers adding traffic refused")
            && fib.contains("run: `systemctl restart packetframe`"),
        "{fib}"
    );
    let (_, steering) = row(&r, "steering");
    assert!(
        steering.contains("a lever move now is held")
            && steering.contains("last verify found a mismatch"),
        "{steering}"
    );
    let refusal = lever(&mut d, &rt, now);
    assert!(
        refusal.contains("disagreeing with the route ledger")
            && refusal.contains("`systemctl restart packetframe`")
            && refusal.contains("will not steer by itself"),
        "{refusal}"
    );
    assert!(log.lock().unwrap().is_empty());
    // And the remedy it names is real: a stopping daemon will not
    // preserve the ledger this verify disproved, so the next start reads
    // VPP's FIB instead of seeding the disagreement back in.
    let preserved = rt.preserve(d.state());
    assert!(
        preserved
            .as_ref()
            .is_err_and(|e| e.contains("disagreeing with the route ledger")),
        "{preserved:?}"
    );

    // VPP agrees again, as a sample missing the bad prefixes would see
    // it, and the table grows by half again: nothing re-runs, and the
    // steer stays held.
    *fake.routes.lock().unwrap() = vpp_table;
    reload.announce(pool[TABLE * 3 / 2..TABLE * 9 / 4].iter().copied());
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(120));
    assert!(
        reruns.is_empty(),
        "a mismatch is never re-run away: {}",
        reruns
            .iter()
            .map(|(_, v)| v.summary())
            .collect::<Vec<_>>()
            .join("; ")
    );
    assert!(log.lock().unwrap().is_empty(), "{:?}", log.lock().unwrap());
    assert!(lever(&mut d, &rt, now).contains("disagreeing with the route ledger"));
    assert!(log.lock().unwrap().is_empty());
}

/// A re-run taken in a lull part-way through a reload does not hold the
/// steer for the re-run's five-minute interval once the rest of the table
/// lands (review finding, PR #333): the table outgrows THAT verdict, and an
/// outgrown verdict is re-run as soon as VPP has caught up and the debounce
/// has run, however recently the last re-run was.
#[test]
fn a_re_run_in_a_lull_mid_reload_does_not_hold_the_steer_for_minutes() {
    use first_steer_hold::*;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    let fake = Fake::start_behaving(
        "first-steer-lull",
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(400);
    // The feed has delivered one route when the convergence verifies.
    let reload = Reload::new(pool[..1].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, _) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);

    // A third of the reload, then a lull long enough for a re-run.
    reload.announce(pool[1..100].iter().copied());
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(20));
    assert_eq!(reruns.len(), 1, "the premise: a re-run in the lull");
    assert_eq!(reruns[0].1.table, 100);

    // The rest arrives faster than VPP takes it, and the lever moves.
    reload.allow.store(0, Ordering::SeqCst);
    reload.announce(pool[100..].iter().copied());
    assert!(lever(&mut d, &rt, now).contains("refusing to steer"));
    reload.allow.store(usize::MAX, Ordering::SeqCst);

    // VPP catches up. The steer lands within the debounce and a retry —
    // not after the five minutes since the lull's re-run.
    let (_, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
    assert_eq!(reruns.len(), 1, "re-run at once over the grown table");
    assert_eq!(reruns[0].1.table, 400);
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
    assert_eq!(d.state(), State::Steered);
}

/// The few changes a live feed queues behind every drain do not keep the
/// re-run from ever finding its quiet moment (review finding, PR #333).
/// The debounce wants the moment clean for ten seconds unbroken; on a
/// full-table feed some churn is queued on nearly every tick, so a quiet
/// moment that demanded nothing at the source would never last that long,
/// and a steer held on an outgrown verdict would wait forever.
#[test]
fn churn_behind_every_drain_does_not_starve_the_re_run() {
    use first_steer_hold::*;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    const TABLE: usize = 300;
    let fake = Fake::start_behaving(
        "first-steer-starve",
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(1_000);
    let reload = Reload::new(pool[..TABLE].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: Vec::new(),
            log: log.clone(),
        }),
        1_000_000,
    );
    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
    }
    let (now, _) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);

    // The table outgrows its verdict, the lever is moved, and from here on
    // two re-announcements land behind every drain.
    reload.announce(pool[TABLE..TABLE * 3 / 2].iter().copied());
    reload.churn.store(2, Ordering::SeqCst);
    let (now, _, _) = run_for(&mut d, &rt, now, Duration::from_secs(1));
    assert!(
        lever(&mut d, &rt, now).contains("the last verify ran on 64 probe(s) against 300 routes")
    );
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(60));
    assert!(
        rt.status().source_backlog > 0,
        "the premise: the source is never empty"
    );
    assert_eq!(reruns.len(), 1, "the quiet moment is found under churn");
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
    assert_eq!(d.state(), State::Steered);
    let _ = now;
}

/// The third path a first steer takes: a convergence re-steering a want
/// it was handed. A steered adoption unsteers to read VPP's FIB, diffs and
/// verifies, and `VerifyPassed` asks for the steer back — at a moment when
/// the feed has changes VPP has not taken. The hold refuses that steer the
/// same as a lever's, the want survives it, and the ordinary retry puts the
/// traffic back once VPP has caught up.
#[test]
fn a_convergence_re_steer_waits_for_vpp_to_catch_up() {
    use first_steer_hold::*;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    let fake = Fake::start_behaving(
        "first-steer-resteer",
        fake_vpp::Behaviour {
            existing_routes: steered::EXISTING,
            track_routes: true,
            ..Default::default()
        },
    );
    let pool = table(400);
    // The steered pre-dump stage releases at capacity / 16 = 300 routes,
    // which is the table below; the capacity holds all of it.
    let reload = Reload::new(pool[..12].to_vec());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_custom(
        &fake,
        Box::new(Shared(reload.clone())),
        Box::new(steered::RecordingSteering {
            rules: vec![("eth4".into(), 1)],
            log: log.clone(),
        }),
        4_800,
    );
    let session = Arc::new(packetframe_common::fib::FeedSession::new());
    rt.feed_session(session.clone());
    steered::raise_reconciled(&session);
    // Changes at the source VPP has not taken, and will not until released.
    reload.allow.store(0, Ordering::SeqCst);
    reload.announce(pool[12..300].iter().copied());

    let mut d = Driver::new();
    let t0 = Instant::now();
    handshake(&rt);
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);
    let (now, events) = steered::run_paced(&mut d, &rt, t0, 4_000, |d| {
        d.state() == State::Ready || d.state() == State::Steered
    });
    assert!(
        events.contains(&Event::VerifyPassed),
        "{events:?} {} {:?}",
        rt.status()
            .last_verify
            .map(|v| v.summary())
            .unwrap_or_default(),
        rt.status().counts
    );
    assert!(
        events.contains(&Event::SteerHeld),
        "the re-steer was asked for and held: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Event::SteerFailed { .. })),
        "a hold is not a failure: {events:?}"
    );
    assert_eq!(
        log.lock().unwrap().as_slice(),
        &["unsteer"],
        "traffic left VPP for the dump and did not come back"
    );
    assert_eq!(d.state(), State::Ready);
    assert!(d.supervisor().steer_retry_pending(), "the want survives");
    let (_, steering) = row(&first_steer_hold::report(&d, &rt, now), "steering");
    assert!(
        steering.contains("held: VPP behind the route mirror"),
        "{steering}"
    );

    reload.allow.store(usize::MAX, Ordering::SeqCst);
    let (_, events, _) = run_for(&mut d, &rt, now, Duration::from_secs(60));
    assert!(events.contains(&Event::SteerUnblocked), "{events:?}");
    assert_eq!(log.lock().unwrap().as_slice(), &["unsteer", "steer"]);
    assert_eq!(d.state(), State::Steered);
}

/// Neighbour reports arriving while the loop runs, through the feed the
/// loader really boxes.
mod nud {
    use super::*;
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_vpp_offload::engine::SourceChanges;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// The live feed, with `nh` reported again after every drain — the
    /// kernel's NUD transitions for a BGP peer (REACHABLE → STALE → DELAY
    /// → REACHABLE), arriving while a tick runs. `macs` cycles: one MAC is
    /// the same report again and again, two is a real change every time.
    pub struct Nud {
        pub feed: Arc<RouteFeed>,
        pub ifindex: u32,
        pub macs: Vec<[u8; 6]>,
        n: AtomicUsize,
    }

    impl Nud {
        pub fn new(feed: Arc<RouteFeed>, ifindex: u32, macs: Vec<[u8; 6]>) -> Self {
            Self {
                feed,
                ifindex,
                macs,
                n: AtomicUsize::new(0),
            }
        }
    }

    impl RouteSource for Nud {
        fn drain_changes(&self, max: usize) -> SourceChanges {
            let c = self.feed.drain_changes(max);
            let i = self.n.fetch_add(1, Ordering::SeqCst);
            self.feed.neighbour_resolved(
                fake_vpp::nh(),
                self.macs[i % self.macs.len()],
                self.ifindex,
            );
            c
        }
        fn requeue(&self, changes: SourceChanges) {
            self.feed.requeue(changes)
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.feed.requeue_via(nexthops)
        }
        fn discard_route_deltas(&self) {
            self.feed.discard_route_deltas()
        }
        fn backlog(&self) -> u64 {
            self.feed.backlog()
        }
        fn backlog_split(&self) -> packetframe_vpp_offload::engine::SourceBacklog {
            self.feed.backlog_split()
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            self.feed.for_each_route(visit)
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            self.feed.for_each_neighbour(visit)
        }
        fn route_count(&self) -> u64 {
            self.feed.route_count()
        }
        fn change_seq(&self) -> u64 {
            self.feed.change_seq()
        }
    }

    /// A converged runtime over `table` routes via `nh`, the port named
    /// after a real local interface (the feed resolves a neighbour's
    /// device through `if_indextoname`), and the table then grown past its
    /// verdict.
    pub fn grown(
        name: &str,
        macs: Vec<[u8; 6]>,
    ) -> (Fake, Arc<RouteFeed>, steered::Log, Runtime, Driver, Instant) {
        let (ifindex, dev) = local_interface();
        let fake = Fake::start_behaving(
            name,
            fake_vpp::Behaviour {
                track_routes: true,
                ..Default::default()
            },
        );
        let feed = Arc::new(RouteFeed::new());
        feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
        let pool = first_steer_hold::table(400);
        for p in &pool[..300] {
            feed.route_resolved(*p, &[fake_vpp::nh()]);
        }
        let log: steered::Log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let engine = ConvergenceEngine::new(
            &fake.path,
            vec![PortAttach {
                port: dev.clone(),
                pci_addr: "0002:07:00.1".into(),
                port_id: 0,
                num_rx_queues: 1,
                pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                accept_macs: vec![],
                mtu: None,
                vlans: vec![],
            }],
            vec![dev],
            1_000_000,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        let rt = Runtime::new(
            engine,
            Box::new(Nud::new(feed.clone(), ifindex, macs)),
            Box::new(steered::RecordingSteering {
                rules: Vec::new(),
                log: log.clone(),
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let mut d = Driver::new();
        let t0 = Instant::now();
        first_steer_hold::handshake(&rt);
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        }
        let (now, _) = steered::run_paced(&mut d, &rt, t0, 2_000, |d| d.state() == State::Ready);
        let v = rt.status().last_verify.expect("a verdict");
        assert_eq!((v.sampled, v.table), (64, 300), "{}", v.summary());
        for p in &pool[300..] {
            feed.route_resolved(*p, &[fake_vpp::nh()]);
        }
        (fake, feed, log, rt, d, now)
    }
}

/// A BGP peer's next hop cycling REACHABLE → STALE → DELAY → REACHABLE
/// with the same MAC reports a "resolution" at every step (review finding,
/// PR #333). None of them changes anything, so none is a neighbour change
/// VPP is behind on: the outgrown verdict is re-run within its window, and
/// a lever moved between two reports is admitted.
#[test]
fn same_mac_neighbour_reports_neither_hold_the_lever_nor_starve_the_re_run() {
    use first_steer_hold::*;
    let (_fake, _feed, log, rt, mut d, now) = nud::grown("first-steer-nud-same", vec![MAC]);
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
    assert_eq!(reruns.len(), 1, "re-run within the window");
    assert_eq!(reruns[0].1.table, 400);
    assert_eq!(rt.status().source_backlog, 0, "no report was queued");
    let answer = lever(&mut d, &rt, now);
    assert!(answer.is_empty(), "{answer}");
    assert_eq!(log.lock().unwrap().as_slice(), &["steer"]);
    assert_eq!(d.state(), State::Steered);
}

/// A next hop whose MAC really does change on every tick is a neighbour
/// change each time, and a steer waits for VPP to take it — but the verify
/// re-run does not: it checks routes' paths, not where adjacencies lead,
/// and a change still queued cannot land mid-pass. So the outgrown verdict
/// is re-run anyway, and the lever, moved with one queued, says so.
#[test]
fn queued_neighbour_changes_hold_the_lever_and_not_the_re_run() {
    use first_steer_hold::*;
    let moved = [0x02, 0x00, 0x00, 0x00, 0x00, 0x99];
    let (_fake, _feed, log, rt, mut d, now) =
        nud::grown("first-steer-nud-moving", vec![MAC, moved]);
    let (now, _, reruns) = run_for(&mut d, &rt, now, Duration::from_secs(30));
    assert_eq!(reruns.len(), 1, "the re-run is not starved");
    let answer = lever(&mut d, &rt, now);
    assert!(
        answer.contains("and 1 neighbour change(s), where caught up is none"),
        "{answer}"
    );
    assert!(log.lock().unwrap().is_empty());
}

/// A STEERED keep-vpp restart over a mirror the fast-path seeded from its
/// route ledger, with VPP's preserved ledger accepted: VPP carries the
/// traffic the whole time, and the diff lands on it.
mod steered_seeded {
    use super::preserved::{record, CaptureStore};
    use super::steered::{Log, RecordingSteering};
    use super::*;
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, FeedSession, TableCompleteness,
    };
    use packetframe_vpp_offload::ledger_record::LedgerBody;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// The second next hop, for a route the mirror holds through another
    /// path than VPP does.
    pub fn other_nh() -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 2))
    }

    /// The IPv6 next hop, behind the same port.
    pub fn nh6() -> IpAddr {
        IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1,
        ))
    }

    /// `n` IPv6 /64s from the documentation prefix, via [`nh6`].
    pub fn table6(n: u16) -> Vec<(IpPrefix, IpAddr)> {
        (0..n)
            .map(|i| {
                let [hi, lo] = i.to_be_bytes();
                (
                    IpPrefix::V6 {
                        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 1, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0],
                        prefix_len: 64,
                    },
                    nh6(),
                )
            })
            .collect()
    }

    /// `n` host routes from TEST-NET-3, via the fake's next hop.
    pub fn table(n: usize) -> Vec<(IpPrefix, IpAddr)> {
        assert!(n <= 256, "one /24 of host routes");
        (0..n)
            .map(|i| {
                (
                    IpPrefix::V4 {
                        addr: [203, 0, 113, i as u8],
                        prefix_len: 32,
                    },
                    fake_vpp::nh(),
                )
            })
            .collect()
    }

    pub fn v4_of(p: IpPrefix) -> [u8; 4] {
        match p {
            IpPrefix::V4 { addr, .. } => addr,
            IpPrefix::V6 { .. } => unreachable!("a v4 table"),
        }
    }

    /// A mirror whose routes carry their own next hop, both next hops
    /// resolved behind the one port. Counting it never walks it, so a
    /// test can tell the resync's walks (`walks`) from everything else.
    /// `flap_on_walk` drops and reconnects `session` the first time the
    /// mirror is walked after it is set: the session flapping while the
    /// early door walks. With `neighbours` cleared the feed holds no
    /// neighbour at all: the resolver has not re-announced them; and only
    /// the first `neighbours_for` reads of them see any (a next hop lost
    /// after the walk read its neighbours). `replace_at_walk` becomes the
    /// table as a resync begins its walk — when it discards the source's
    /// queued deltas, after the door's legs were read: the route source
    /// changing the mirror under a door that has already opened.
    /// `learn_later` is a neighbour the source learned after the walk read
    /// its neighbours: queued as a neighbour delta (which no walk
    /// supersedes), and part of the neighbour table once handed over.
    pub struct Mirror {
        pub routes: Mutex<Vec<(IpPrefix, IpAddr)>>,
        pub walks: AtomicUsize,
        pub flap_on_walk: AtomicBool,
        pub neighbours: AtomicBool,
        pub neighbour_reads: AtomicUsize,
        pub neighbours_for: AtomicUsize,
        pub replace_at_walk: Mutex<Option<Vec<(IpPrefix, IpAddr)>>>,
        pub learn_later: Mutex<Option<(IpAddr, [u8; 6])>>,
        pub learned: Mutex<Vec<(IpAddr, [u8; 6])>>,
        pub session: Arc<FeedSession>,
    }
    impl Mirror {
        pub fn new(routes: Vec<(IpPrefix, IpAddr)>, session: Arc<FeedSession>) -> Arc<Self> {
            Arc::new(Self {
                routes: Mutex::new(routes),
                walks: AtomicUsize::new(0),
                flap_on_walk: AtomicBool::new(false),
                neighbours: AtomicBool::new(true),
                neighbour_reads: AtomicUsize::new(0),
                neighbours_for: AtomicUsize::new(usize::MAX),
                replace_at_walk: Mutex::new(None),
                learn_later: Mutex::new(None),
                learned: Mutex::new(Vec::new()),
                session,
            })
        }
    }

    /// The runtime's handle on a [`Mirror`] the test keeps too.
    pub struct Shared(pub Arc<Mirror>);
    impl RouteSource for Shared {
        fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn route_count(&self) -> u64 {
            self.0.routes.lock().unwrap().len() as u64
        }
        fn change_seq(&self) -> u64 {
            self.route_count()
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            let m = &self.0;
            m.walks.fetch_add(1, Ordering::SeqCst);
            if m.flap_on_walk.swap(false, Ordering::SeqCst) {
                m.session.set_up(false);
                m.session.set_up(true);
            }
            for (p, via) in m.routes.lock().unwrap().iter() {
                visit(*p, &[*via]);
            }
        }
        fn discard_route_deltas(&self) {
            if let Some(table) = self.0.replace_at_walk.lock().unwrap().take() {
                *self.0.routes.lock().unwrap() = table;
            }
        }
        fn drain_changes(&self, _max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
            let mut changes = packetframe_vpp_offload::engine::SourceChanges::default();
            if let Some((nh, mac)) = self.0.learn_later.lock().unwrap().take() {
                self.0.learned.lock().unwrap().push((nh, mac));
                changes.neighbours.push((nh, Some(("eth4".into(), mac))));
            }
            changes
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            let read = self.0.neighbour_reads.fetch_add(1, Ordering::SeqCst);
            if !self.0.neighbours.load(Ordering::SeqCst)
                || read >= self.0.neighbours_for.load(Ordering::SeqCst)
            {
                return;
            }
            visit(fake_vpp::nh(), "eth4", MAC);
            visit(other_nh(), "eth4", [0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
            visit(nh6(), "eth4", [0x02, 0x00, 0x00, 0x00, 0x00, 0x06]);
            for (nh, mac) in self.0.learned.lock().unwrap().iter() {
                visit(*nh, "eth4", *mac);
            }
        }
    }

    /// A runtime whose route capacity holds the largest table here whole.
    pub fn runtime_on(
        fake: &Fake,
        families: FamilyPolicy,
        source: Box<dyn RouteSource>,
        steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
        store: Box<dyn packetframe_vpp_offload::runtime::IdentityStore>,
    ) -> Runtime {
        runtime_capped(fake, families, 4096, source, steering, store)
    }

    /// [`runtime_on`], with each family's high-water mark at `capacity`.
    pub fn runtime_capped(
        fake: &Fake,
        families: FamilyPolicy,
        capacity: u64,
        source: Box<dyn RouteSource>,
        steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
        store: Box<dyn packetframe_vpp_offload::runtime::IdentityStore>,
    ) -> Runtime {
        let engine = ConvergenceEngine::new(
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
            capacity,
            families,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        Runtime::new(
            engine,
            source,
            steering,
            store,
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        )
    }

    pub fn handshake(rt: &Runtime) {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }

    /// Daemon A: converge `routes` onto the fake from nothing and stop the
    /// preserving way. Returns VPP's ledger as it left it.
    pub fn daemon_a(
        fake: &Fake,
        families: FamilyPolicy,
        routes: Vec<(IpPrefix, IpAddr)>,
    ) -> LedgerBody {
        let captured = Arc::new(Mutex::new(None));
        {
            let mirror = Mirror::new(routes, Arc::new(FeedSession::new()));
            let rt = runtime_on(
                fake,
                families,
                Box::new(Shared(mirror)),
                Box::new(SteeringUnavailable),
                Box::new(CaptureStore(captured.clone())),
            );
            handshake(&rt);
            let mut d = Driver::new();
            let t0 = Instant::now();
            {
                let (_, mut fx) = rt.views();
                d.inject(t0, Event::Adopted { steered: false }, &mut fx);
            }
            run_until(&mut d, &rt, t0, |d| d.state() == State::Ready);
            rt.preserve(d.state())
                .expect("a converged ledger preserves");
        }
        let body = captured
            .lock()
            .unwrap()
            .take()
            .expect("the ledger was left");
        let _ = fake.drain_events();
        body
    }

    /// What the restart under test has of the seeded door's legs.
    #[derive(Clone, Copy)]
    pub struct Legs {
        /// The fast-path seeded the mirror from its route ledger.
        pub seeded: bool,
        /// `require-table-complete on`.
        pub authority: bool,
        /// The route source has connected (and, with an authority, its
        /// first agreeing report is in).
        pub live: bool,
    }

    pub const ALL: Legs = Legs {
        seeded: true,
        authority: true,
        live: true,
    };

    pub struct Fixture {
        pub fake: Fake,
        pub rt: Runtime,
        pub log: Log,
        pub mirror: Arc<Mirror>,
        pub session: Arc<FeedSession>,
        pub authority: Option<Arc<TableCompleteness>>,
    }

    impl Fixture {
        /// The authority agrees with the mirror as it is now — what the
        /// fast-path publishes once the route source's first route has
        /// reached a seeded mirror.
        pub fn agree(&self) {
            let n = self.mirror.routes.lock().unwrap().len() as u64;
            self.authority
                .as_ref()
                .expect("an authority is configured")
                .record(AuthorityObservation::Clean(CompletenessReport {
                    authority_routes: n,
                    mirror_routes: n,
                    unsourced_routes: 0,
                    at: Instant::now(),
                }));
        }
    }

    /// Daemon A converges `vpp` and preserves VPP's ledger; daemon B adopts
    /// the still-steered VPP with that ledger accepted, over a mirror
    /// holding `mirror`. Adopted, so the seeded diff is deferred.
    pub fn adopted(
        name: &str,
        vpp: Vec<(IpPrefix, IpAddr)>,
        mirror: Vec<(IpPrefix, IpAddr)>,
        legs: Legs,
        d: &mut Driver,
    ) -> (Fixture, Instant) {
        adopted_in(FamilyPolicy::V4Only, name, vpp, mirror, legs, d)
    }

    /// [`adopted`], with the families VPP carries chosen.
    pub fn adopted_in(
        families: FamilyPolicy,
        name: &str,
        vpp: Vec<(IpPrefix, IpAddr)>,
        mirror: Vec<(IpPrefix, IpAddr)>,
        legs: Legs,
        d: &mut Driver,
    ) -> (Fixture, Instant) {
        adopted_capped(families, 4096, name, vpp, mirror, legs, d)
    }

    /// [`adopted_in`], with daemon B's high-water mark at `capacity`.
    pub fn adopted_capped(
        families: FamilyPolicy,
        capacity: u64,
        name: &str,
        vpp: Vec<(IpPrefix, IpAddr)>,
        mirror: Vec<(IpPrefix, IpAddr)>,
        legs: Legs,
        d: &mut Driver,
    ) -> (Fixture, Instant) {
        let fake = Fake::start_behaving(
            name,
            Behaviour {
                track_routes: true,
                ..Default::default()
            },
        );
        let body = daemon_a(&fake, families, vpp);
        let session = Arc::new(FeedSession::new());
        // Before the route source can connect, as the fast-path does.
        if legs.seeded {
            session.mark_mirror_seeded();
        }
        let mirror = Mirror::new(mirror, session.clone());
        let log: Log = Arc::new(Mutex::new(Vec::new()));
        let rt = runtime_capped(
            &fake,
            families,
            capacity,
            Box::new(Shared(mirror.clone())),
            Box::new(RecordingSteering {
                rules: vec![("eth4".into(), 1)],
                log: log.clone(),
            }),
            Box::new(NullStore),
        );
        rt.feed_session(session.clone());
        let authority = legs.authority.then(|| {
            let a = Arc::new(TableCompleteness::new());
            rt.require_table_complete(a.clone());
            a
        });
        rt.seed_ledger(record(body));
        handshake(&rt);
        let t0 = Instant::now();
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        }
        rt.set_steered(true);
        assert_eq!(d.state(), State::AdoptedResyncing);
        assert!(
            rt.status().preserved_fib,
            "the preserved ledger was accepted"
        );
        assert!(
            rt.status().resync_deferred.is_some(),
            "and its diff deferred"
        );
        let f = Fixture {
            fake,
            rt,
            log,
            mirror,
            session,
            authority,
        };
        if legs.live {
            f.session.set_up(true);
            if f.authority.is_some() {
                f.agree();
            }
        }
        (f, t0)
    }

    /// Tick with the route source replaying its table — 200 elements a
    /// tick, far above the quiet rate at any cadence, not one of them
    /// moving the mirror — until `stop` or `ticks`.
    pub fn replay(
        d: &mut Driver,
        f: &Fixture,
        mut now: Instant,
        ticks: usize,
        stop: impl Fn(&Driver) -> bool,
    ) -> (Instant, Vec<Event>) {
        let (mut obs, mut fx) = f.rt.views();
        let mut seen = Vec::new();
        for _ in 0..ticks {
            if stop(d) {
                break;
            }
            f.session.pulse_n(200);
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            for e in f.rt.take_pending() {
                seen.extend(d.inject(now, e, &mut fx).events);
            }
            f.rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        (now, seen)
    }

    /// The `fib-synced` row `packetframe status` would print now.
    pub fn fib_row(d: &Driver, f: &Fixture, now: Instant) -> String {
        let r = super::first_steer_hold::report(d, &f.rt, now);
        super::first_steer_hold::row(&r, packetframe_vpp_offload::status::SUBSYS_FIB).1
    }
}

/// The restart this exists for: a steered keep-vpp restart whose two
/// ledgers — the fast-path's mirror and VPP's FIB, written by one clean
/// stop — agree, and a route source replaying the whole table, every
/// element identical to the seed. The diff runs, verify passes and the
/// re-assert steer lands WHILE the replay streams: no unsteer, no dump,
/// and nothing sent to VPP, because the two snapshots agree.
#[test]
fn a_steered_seeded_restart_verifies_and_re_steers_while_the_replay_streams() {
    use steered_seeded::*;
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-early", table(6), table(6), ALL, &mut d);
    let (_, seen) = replay(&mut d, &f, t0, 400, |d| d.state() == State::Steered);
    assert_eq!(
        d.state(),
        State::Steered,
        "verify and the re-assert must not wait for the replay to go quiet: {seen:?}"
    );
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert!(!seen.contains(&Event::PreservedLedgerRejected), "{seen:?}");
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        &["steer"],
        "steering never came down — the one transition is the post-verify re-assert"
    );
    let events = f.fake.drain_events();
    assert_eq!(preserved::dumps(&events), 0, "VPP's FIB was never read");
    assert!(
        preserved::route_ops(&events).is_empty(),
        "one stop's two snapshots agree, so the diff sends VPP nothing"
    );
    assert!(f.rt.status().resync_deferred.is_none());
    assert!(f.rt.status().seeded_door_refused.is_none());
}

/// The production feed, over a steered VPP: a seeded release sends VPP
/// nothing it already holds, and — the point of not waiting — a route the
/// route source changes AFTER the release reaches VPP as an ordinary
/// update while the replay is still streaming, where the quiet gate froze
/// VPP's FIB for the replay's whole length. The seed is the stop's table
/// exactly: on six routes, 1% is none, so any difference at the walk
/// would shut the early door.
#[test]
fn a_steered_seeded_release_lets_changes_reach_vpp_during_the_replay() {
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport, TableCompleteness};
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::{Arc, Mutex};

    let (ifindex, dev) = local_interface();
    let fake = Fake::start_behaving(
        "ss-feed",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let table = seeded_mirror::seed();
    let body = seeded_mirror::daemon_a_on(&fake, &dev, table.clone());

    // The fast-path seed lands in the production feed before vpp-offload
    // adopts: the stop's table.
    let feed = Arc::new(RouteFeed::new());
    feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
    for p in table.iter().copied() {
        feed.route_resolved(p, &[fake_vpp::nh()]);
    }

    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = seeded_mirror::runtime_on(
        &fake,
        &dev,
        Box::new(feed.clone()),
        Box::new(steered::RecordingSteering {
            rules: vec![("eth4".into(), 1)],
            log: log.clone(),
        }),
        Box::new(NullStore),
    );
    let session = Arc::new(packetframe_common::fib::FeedSession::new());
    session.mark_mirror_seeded();
    rt.feed_session(session.clone());
    let authority = Arc::new(TableCompleteness::new());
    rt.require_table_complete(authority.clone());
    rt.seed_ledger(preserved::record(body));
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "the fake must answer the handshake");
    }
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);
    session.set_up(true);
    authority.record(AuthorityObservation::Clean(CompletenessReport {
        authority_routes: 6,
        mirror_routes: 6,
        unsourced_routes: 0,
        at: Instant::now(),
    }));

    let f = seeded_mirror::Fixture {
        fake,
        log,
        rt,
        session,
        authority,
    };
    let (mut now, seen) =
        seeded_mirror::replay(&mut d, &f, t0, 400, |d| d.state() == State::Steered);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"]);
    let events = f.fake.drain_events();
    assert_eq!(preserved::dumps(&events), 0, "VPP's FIB was never read");
    assert!(
        preserved::route_ops(&events).is_empty(),
        "nothing VPP already held was sent again: {:?}",
        preserved::route_ops(&events)
    );
    assert_eq!(feed.stats().pending, 0, "the seed's deltas were superseded");

    // The replay is still streaming, and the route source changes a route
    // and adds one.
    let gone = table[0];
    let late = IpPrefix::V4 {
        addr: [198, 51, 100, 128],
        prefix_len: 26,
    };
    feed.route_withdrawn(gone);
    feed.route_resolved(late, &[fake_vpp::nh()]);
    let mut ops = Vec::new();
    {
        let (mut obs, mut fx) = f.rt.views();
        for _ in 0..64 {
            f.session.pulse_n(200);
            let t = d.tick(now, &mut obs, &mut fx);
            for e in f.rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            ops.extend(preserved::route_ops(&f.fake.drain_events()));
            if ops.len() >= 2 {
                break;
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    }
    ops.sort_unstable();
    let IpPrefix::V4 { addr: gone, .. } = gone else {
        unreachable!()
    };
    assert_eq!(
        ops,
        vec![(false, gone), (true, [198, 51, 100, 128])],
        "changes after the release reach the steered VPP while the replay streams"
    );
    assert_eq!(d.state(), State::Steered);
}

/// Without every leg of the seeded door, a steered seeded diff waits for
/// the replay to go quiet exactly as before, and then the quiet door
/// releases it — steering up throughout, VPP untouched until then:
/// - a mirror that was not seeded (it loads from empty, and only quiet
///   says it has finished);
/// - no completeness authority (nothing vouches for the seed);
/// - an authority that does not agree with the mirror;
/// - a route source that reconnected (the first session only);
/// - a seed a route-source GC has already reconciled.
#[test]
fn a_steered_seeded_diff_without_every_leg_waits_for_the_replay_to_go_quiet() {
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport};
    use steered_seeded::*;
    /// A name, the legs the restart has, and what happens to them after
    /// adoption.
    type Case = (&'static str, Legs, fn(&Fixture));
    let cases: [Case; 5] = [
        (
            "ss-unseeded",
            Legs {
                seeded: false,
                ..ALL
            },
            |_| {},
        ),
        (
            "ss-no-authority",
            Legs {
                authority: false,
                ..ALL
            },
            |_| {},
        ),
        ("ss-disputed", ALL, |f| {
            // The source holds twice what the mirror does.
            f.authority
                .as_ref()
                .unwrap()
                .record(AuthorityObservation::Clean(CompletenessReport {
                    authority_routes: 12,
                    mirror_routes: 6,
                    unsourced_routes: 0,
                    at: Instant::now(),
                }));
        }),
        ("ss-reconnected", ALL, |f| {
            f.session.set_up(false);
            f.session.set_up(true);
            // Even a report taken since the reconnect.
            f.agree();
        }),
        ("ss-reconciled", ALL, |f| {
            f.session.mark_reconciled();
        }),
    ];
    for (name, legs, then) in cases {
        let mut d = Driver::new();
        let (f, t0) = adopted(name, table(6), table(6), legs, &mut d);
        then(&f);
        let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
        assert_eq!(d.state(), State::AdoptedResyncing, "{name}: {seen:?}");
        assert!(
            !seen.contains(&Event::SyncComplete) && !seen.contains(&Event::VerifyPassed),
            "{name}: nothing may run while the stream is loud: {seen:?}"
        );
        assert!(f.rt.status().resync_deferred.is_some(), "{name}");
        assert!(
            f.log.lock().unwrap().is_empty(),
            "{name}: and steering is untouched"
        );
        assert!(
            preserved::route_ops(&f.fake.drain_events()).is_empty(),
            "{name}: no route op reaches VPP"
        );
        assert_eq!(
            f.mirror.walks.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "{name}: not even walked"
        );

        if name == "ss-disputed" {
            // The dispute vetoes every door; once the authority agrees
            // again, the quiet one releases it as ever.
            f.agree();
        }
        // The replay is over, and the route source says so: its
        // InitiationComplete, which the quiet door needs wherever no
        // authority attests the table (no authority, or one the
        // reconnect demoted).
        f.session.mark_reconciled();
        let (_, seen) =
            steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
        assert!(seen.contains(&Event::VerifyPassed), "{name}: {seen:?}");
        assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"], "{name}");
    }
}

/// The guard, at its edge. Two hundred routes VPP forwards on allow a
/// diff that disturbs two of them (1%): one the route source withdrew
/// that the stop caught still in VPP, mid-drain, and one it added that
/// VPP had not been sent yet. That lands early, while the replay
/// streams.
#[test]
fn a_steered_seeded_diff_within_the_allowance_lands_while_the_replay_streams() {
    use steered_seeded::*;
    let vpp = table(200);
    let mut mirror: Vec<_> = vpp[1..].to_vec();
    mirror.push((
        IpPrefix::V4 {
            addr: [198, 51, 100, 128],
            prefix_len: 25,
        },
        fake_vpp::nh(),
    ));
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-within", vpp.clone(), mirror, ALL, &mut d);
    let (_, seen) = replay(&mut d, &f, t0, 400, |d| d.state() == State::Steered);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    let mut want = vec![(false, v4_of(vpp[0].0)), (true, [198, 51, 100, 128])];
    want.sort_unstable();
    assert_eq!(preserved::route_ops(&f.fake.drain_events()), want);
    assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"]);
}

/// Past the edge the early door stays shut for the restart, for
/// withdrawals, replaces or additions alike: the two ledgers disagree by
/// more than churn, so nothing of the diff lands while the replay
/// streams. Three additions count as much as three withdrawals: each is a
/// route VPP did not forward on before, and an early one stays for the
/// whole replay where the quiet door's would leave at the route source's
/// GC. The status row says why; once the replay goes quiet, the quiet
/// door releases the same diff as it always did.
#[test]
fn a_steered_seeded_diff_beyond_the_allowance_waits_for_the_replay_to_go_quiet() {
    use packetframe_vpp_offload::runtime::IpFamily;
    use steered_seeded::*;
    let vpp = table(200);
    let withdrawn: Vec<_> = vpp[3..].to_vec();
    let repathed: Vec<_> = vpp
        .iter()
        .enumerate()
        .map(|(i, (p, via))| (*p, if i < 3 { other_nh() } else { *via }))
        .collect();
    let added: Vec<_> = vpp
        .iter()
        .copied()
        .chain((0..3).map(|i| {
            (
                IpPrefix::V4 {
                    addr: [198, 51, 100, 128 + i],
                    prefix_len: 32,
                },
                fake_vpp::nh(),
            )
        }))
        .collect();
    for (name, mirror, withdrawals, replaces, additions) in [
        ("ss-beyond-withdrawn", withdrawn, 3, 0, 0),
        ("ss-beyond-repathed", repathed, 0, 3, 0),
        ("ss-beyond-added", added, 0, 0, 3),
    ] {
        let mut d = Driver::new();
        let (f, t0) = adopted(name, vpp.clone(), mirror, ALL, &mut d);
        let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
        assert_eq!(d.state(), State::AdoptedResyncing, "{name}: {seen:?}");
        assert!(!seen.contains(&Event::VerifyPassed), "{name}: {seen:?}");
        assert!(
            preserved::route_ops(&f.fake.drain_events()).is_empty(),
            "{name}: nothing of the diff lands on the steered VPP"
        );
        assert!(f.log.lock().unwrap().is_empty(), "{name}");
        let refused =
            f.rt.status()
                .seeded_door_refused
                .unwrap_or_else(|| panic!("{name}: the refusal is reported"));
        assert_eq!(
            (
                refused.family,
                refused.adopted,
                refused.withdrawals,
                refused.replaces,
                refused.additions,
                refused.allowance
            ),
            (IpFamily::V4, 200, withdrawals, replaces, additions, 2),
            "{name}"
        );
        assert_eq!(
            f.mirror.walks.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{name}: walked once, not every tick"
        );
        let row = fib_row(&d, &f, now);
        assert!(
            row.starts_with("resync deferred") && row.contains("seeded early diff refused"),
            "{name}: {row}"
        );

        let (_, seen) =
            steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
        assert!(seen.contains(&Event::VerifyPassed), "{name}: {seen:?}");
        assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"], "{name}");
        assert_eq!(
            preserved::route_ops(&f.fake.drain_events()).len(),
            3,
            "{name}: the quiet door lands the same diff"
        );
    }
}

/// The session flaps while the early door walks. The legs are read again
/// when the walk is done, before anything of it is queued, so the diff
/// does not land on the strength of a session that is no longer the one
/// that was attested — and a moved leg is not the guard's refusal, so
/// nothing is latched. The reconnect then shuts the door for good, and
/// the diff waits for the replay to go quiet.
#[test]
fn a_session_that_flaps_during_the_walk_shuts_the_door() {
    use std::sync::atomic::Ordering;
    use steered_seeded::*;
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-flap-walk", table(6), table(6), ALL, &mut d);
    f.mirror.flap_on_walk.store(true, Ordering::SeqCst);
    let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert!(
        f.mirror.walks.load(Ordering::SeqCst) >= 1 && !f.mirror.flap_on_walk.load(Ordering::SeqCst),
        "the door opened and walked"
    );
    assert_eq!(
        f.session.liveness().epoch,
        2,
        "and the session reconnected under it"
    );
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    assert!(
        f.rt.status().resync_deferred.is_some(),
        "the diff did not run on legs that no longer held"
    );
    assert_eq!(f.rt.status().pending_ops, 0, "and nothing of it was queued");
    assert!(f.rt.status().seeded_door_refused.is_none());
    assert!(f.log.lock().unwrap().is_empty());

    // The new session's replay ends with its InitiationComplete, which
    // lifts the demotion the reconnect left.
    f.session.mark_reconciled();
    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
}

/// VPP's route counts moved while the restart waited for the route
/// source (another client added a route), so at the early door the seed
/// no longer describes VPP. The door's release carries over to the dump
/// path as a quiet release always has: the unsteer goes out at once — the
/// eBPF tier forwards on the very mirror the authority just counted
/// complete — rather than leaving traffic on the misdescribed FIB for the
/// replay's length. The dump reads the idle VPP, the diff withdraws the
/// stranger, verify passes and steering returns, all while the replay
/// streams.
#[test]
fn a_seed_that_no_longer_holds_at_the_early_door_unsteers_at_once() {
    use steered_seeded::*;
    let mut d = Driver::new();
    let (f, t0) = adopted(
        "ss-moved",
        table(6),
        table(6),
        Legs { live: false, ..ALL },
        &mut d,
    );
    // Held: the route source has not connected.
    let (now, _) = replay(&mut d, &f, t0, 20, |_| false);
    assert!(f.rt.status().resync_deferred.is_some());
    f.fake.routes.lock().unwrap().insert(
        ([198, 51, 100, 0], 24),
        vec![fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1)],
    );
    let _ = f.fake.drain_events();
    f.session.set_up(true);
    f.agree();

    let (_, seen) = replay(&mut d, &f, now, 400, |d| d.state() == State::Steered);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "off VPP at once to read it, back on once the dump path verified"
    );
    let events = f.fake.drain_events();
    assert_eq!(preserved::dumps(&events), 1, "VPP's FIB was read");
    assert!(
        preserved::route_ops(&events).contains(&(false, [198, 51, 100, 0])),
        "the stranger the seed could not see is withdrawn: {:?}",
        preserved::route_ops(&events)
    );
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
}

/// The walk resolves every route through the neighbours the feed holds at
/// that moment. A next hop the fast-path's resolver has not re-announced
/// yet when the door opens resolves to nothing, and the drain would take
/// every route through it out of the steered VPP as unresolvable: the
/// guard counts them as replaced and keeps the door shut. Once the
/// neighbour is back, the quiet door's diff finds the table unchanged and
/// sends VPP nothing.
#[test]
fn a_next_hop_not_yet_relearned_keeps_the_early_door_shut() {
    use std::sync::atomic::Ordering;
    use steered_seeded::*;
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-no-neighbour", table(6), table(6), ALL, &mut d);
    f.mirror.neighbours.store(false, Ordering::SeqCst);
    let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    let refused =
        f.rt.status()
            .seeded_door_refused
            .expect("the door refused the diff it counted");
    assert_eq!(
        (refused.withdrawals, refused.replaces, refused.additions),
        (0, 6, 0)
    );
    assert!(
        preserved::route_ops(&f.fake.drain_events()).is_empty(),
        "no route left the steered VPP"
    );
    assert!(f.log.lock().unwrap().is_empty());

    f.mirror.neighbours.store(true, Ordering::SeqCst);
    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert!(
        preserved::route_ops(&f.fake.drain_events()).is_empty(),
        "with the neighbour back, every route is unchanged"
    );
    assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"]);
}

/// The door the dump path inherits never releases a diff onto traffic.
/// VPP's route counts moved before the early door opened, so the dump path
/// took over with the door's release: off VPP, and its FIB read. Then the
/// authority disputes the mirror while that dump runs, so the dump is kept
/// and the revocation puts the traffic back on the adopted VPP. When the
/// authority agrees again the door's legs hold once more — and still the
/// diff against the kept dump waits for the quiet release, steered, as it
/// always has: it is a diff onto traffic that the door's guard never
/// counted.
#[test]
fn the_inherited_door_never_diffs_onto_traffic() {
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, FeedSession, TableCompleteness,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use steered_seeded::*;

    /// The mirror, with the authority disputing it the first time it is
    /// counted after VPP's FIB was read.
    struct DisputeOnDump {
        inner: Shared,
        dumped: &'static AtomicBool,
        authority: Mutex<Option<Arc<TableCompleteness>>>,
    }
    impl RouteSource for DisputeOnDump {
        fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
            self.inner.requeue(changes)
        }
        fn route_count(&self) -> u64 {
            let n = self.inner.route_count();
            if self.dumped.load(Ordering::SeqCst) {
                if let Some(a) = self.authority.lock().unwrap().take() {
                    a.record(AuthorityObservation::Clean(CompletenessReport {
                        authority_routes: n * 2,
                        mirror_routes: n,
                        unsourced_routes: 0,
                        at: Instant::now(),
                    }));
                }
            }
            n
        }
        fn change_seq(&self) -> u64 {
            self.inner.change_seq()
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            self.inner.for_each_route(visit)
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            self.inner.for_each_neighbour(visit)
        }
    }

    let dumped: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let fake = Fake::start_behaving(
        "ss-inherited",
        Behaviour {
            track_routes: true,
            dumped: Some(dumped),
            ..Default::default()
        },
    );
    let body = daemon_a(&fake, FamilyPolicy::V4Only, table(6));
    // Daemon A's own adoption read the empty VPP.
    dumped.store(false, Ordering::SeqCst);
    let session = Arc::new(FeedSession::new());
    session.mark_mirror_seeded();
    let mirror = Mirror::new(table(6), session.clone());
    let authority = Arc::new(TableCompleteness::new());
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_on(
        &fake,
        FamilyPolicy::V4Only,
        Box::new(DisputeOnDump {
            inner: Shared(mirror.clone()),
            dumped,
            authority: Mutex::new(Some(authority.clone())),
        }),
        Box::new(steered::RecordingSteering {
            rules: vec![("eth4".into(), 1)],
            log: log.clone(),
        }),
        Box::new(NullStore),
    );
    rt.feed_session(session.clone());
    rt.require_table_complete(authority.clone());
    rt.seed_ledger(preserved::record(body));
    handshake(&rt);
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);
    // Another client adds a route before the route source connects.
    fake.routes.lock().unwrap().insert(
        ([198, 51, 100, 0], 24),
        vec![fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1)],
    );
    let _ = fake.drain_events();
    session.set_up(true);
    let f = Fixture {
        fake,
        rt,
        log,
        mirror,
        session,
        authority: Some(authority),
    };
    f.agree();

    // Until the revocation has put the traffic back on VPP.
    let watched = f.log.clone();
    let (now, seen) = replay(&mut d, &f, t0, 400, move |_| {
        watched.lock().unwrap().len() >= 2
    });
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        &["unsteer", "steer"],
        "off VPP for the dump, back on it when the authority disputed the mirror: {seen:?}"
    );
    let events = f.fake.drain_events();
    assert_eq!(preserved::dumps(&events), 1, "VPP's FIB was read, and kept");
    assert!(preserved::route_ops(&events).is_empty(), "no diff yet");

    // The authority agrees again: the door's legs hold, the traffic is on
    // VPP, and the replay streams on.
    f.agree();
    let (now, seen) = replay(&mut d, &f, now, 200, |_| false);
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    assert!(
        preserved::route_ops(&f.fake.drain_events()).is_empty(),
        "no diff lands on the steered VPP through the inherited door"
    );
    assert_eq!(f.log.lock().unwrap().as_slice(), &["unsteer", "steer"]);

    // Once the replay goes quiet, the quiet release diffs the kept dump as
    // it always has.
    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert!(
        preserved::route_ops(&f.fake.drain_events()).contains(&(false, [198, 51, 100, 0])),
        "the stranger is withdrawn"
    );
}

/// Each family against its own table. A dual-stack VPP forwards on a
/// hundred IPv4 and two hundred IPv6 routes, and the restart's IPv4
/// disagrees by three: within 1% of the three hundred together, three
/// times IPv4's own bound of one. The door refuses, naming IPv4 — and the
/// reverse, three IPv6 routes against a hundred-route IPv6 table hidden
/// in two hundred IPv4 ones, names IPv6. Nothing of either diff lands
/// while the replay streams.
#[test]
fn one_family_over_its_bound_shuts_the_door_whatever_the_other_holds() {
    use packetframe_vpp_offload::runtime::IpFamily;
    use steered_seeded::*;
    let small_v4 = table(100);
    let large_v6 = table6(200);
    let large_v4 = table(200);
    let small_v6 = table6(100);
    for (name, vpp, mirror, family, adopted) in [
        (
            "ss-v4-in-v6",
            small_v4
                .iter()
                .chain(&large_v6)
                .copied()
                .collect::<Vec<_>>(),
            small_v4[3..]
                .iter()
                .chain(&large_v6)
                .copied()
                .collect::<Vec<_>>(),
            IpFamily::V4,
            100,
        ),
        (
            "ss-v6-in-v4",
            large_v4.iter().chain(&small_v6).copied().collect(),
            large_v4.iter().chain(&small_v6[3..]).copied().collect(),
            IpFamily::V6,
            100,
        ),
    ] {
        let mut d = Driver::new();
        let (f, t0) = adopted_in(FamilyPolicy::Both, name, vpp, mirror, ALL, &mut d);
        let (_, seen) = replay(&mut d, &f, t0, 200, |_| false);
        assert_eq!(d.state(), State::AdoptedResyncing, "{name}: {seen:?}");
        assert!(!seen.contains(&Event::VerifyPassed), "{name}: {seen:?}");
        assert!(
            f.fake
                .drain_events()
                .iter()
                .all(|e| !matches!(e, fake_vpp::Event::Route(_))),
            "{name}: nothing of the diff lands on the steered VPP"
        );
        assert!(f.log.lock().unwrap().is_empty(), "{name}");
        let refused =
            f.rt.status()
                .seeded_door_refused
                .unwrap_or_else(|| panic!("{name}: the refusal is reported"));
        assert_eq!(
            (
                refused.family,
                refused.adopted,
                refused.withdrawals,
                refused.allowance
            ),
            (family, adopted, 3, 1),
            "{name}"
        );
    }
}

/// What a release records is the mirror the walk read, not the count the
/// tick began with. On the dump path the early door hands over, the
/// replay streams through a dump of seconds, so the two can differ by a
/// lot: here the mirror grows from six routes to thirteen while VPP's FIB
/// is read (the authority agreeing with each count in turn), and the
/// `resync_released` event says thirteen.
///
/// The event log is the process's own, so this installs one for the
/// test binary and looks for the one event only this scenario writes.
#[test]
fn a_release_after_a_dump_records_the_mirror_the_walk_read() {
    use packetframe_common::events;
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, FeedSession, TableCompleteness,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use steered_seeded::*;

    /// The routes the mirror gains, and the authority that then agrees.
    type Growth = (Vec<(IpPrefix, IpAddr)>, Arc<TableCompleteness>);
    /// The mirror, growing by `extra` routes (and the authority agreeing
    /// with it) the first time it is counted after VPP's FIB was read.
    struct GrowOnDump {
        inner: Shared,
        dumped: &'static AtomicBool,
        grow: Mutex<Option<Growth>>,
    }
    impl RouteSource for GrowOnDump {
        fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
            self.inner.requeue(changes)
        }
        fn route_count(&self) -> u64 {
            if self.dumped.load(Ordering::SeqCst) {
                if let Some((extra, authority)) = self.grow.lock().unwrap().take() {
                    let mut routes = self.inner.0.routes.lock().unwrap();
                    routes.extend(extra);
                    let n = routes.len() as u64;
                    authority.record(AuthorityObservation::Clean(CompletenessReport {
                        authority_routes: n,
                        mirror_routes: n,
                        unsourced_routes: 0,
                        at: Instant::now(),
                    }));
                }
            }
            self.inner.route_count()
        }
        fn change_seq(&self) -> u64 {
            self.inner.change_seq()
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            self.inner.for_each_route(visit)
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            self.inner.for_each_neighbour(visit)
        }
    }

    let dir = std::env::temp_dir().join(format!("pf-ss-events-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("event log dir");
    let log_path = dir.join("events.log");
    assert!(
        events::install(log_path.clone(), events::DEFAULT_MAX_BYTES),
        "no other test in this binary installs the event log"
    );

    let dumped: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
    let fake = Fake::start_behaving(
        "ss-count",
        Behaviour {
            track_routes: true,
            dumped: Some(dumped),
            ..Default::default()
        },
    );
    let body = daemon_a(&fake, FamilyPolicy::V4Only, table(6));
    dumped.store(false, Ordering::SeqCst);
    let session = Arc::new(FeedSession::new());
    session.mark_mirror_seeded();
    let mirror = Mirror::new(table(6), session.clone());
    let authority = Arc::new(TableCompleteness::new());
    let extra: Vec<_> = (0..7)
        .map(|i| {
            (
                IpPrefix::V4 {
                    addr: [198, 51, 100, 200 + i],
                    prefix_len: 32,
                },
                fake_vpp::nh(),
            )
        })
        .collect();
    let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
    let rt = runtime_on(
        &fake,
        FamilyPolicy::V4Only,
        Box::new(GrowOnDump {
            inner: Shared(mirror.clone()),
            dumped,
            grow: Mutex::new(Some((extra, authority.clone()))),
        }),
        Box::new(steered::RecordingSteering {
            rules: vec![("eth4".into(), 1)],
            log: log.clone(),
        }),
        Box::new(NullStore),
    );
    rt.feed_session(session.clone());
    rt.require_table_complete(authority.clone());
    rt.seed_ledger(preserved::record(body));
    handshake(&rt);
    let mut d = Driver::new();
    let t0 = Instant::now();
    {
        let (_, mut fx) = rt.views();
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
    }
    rt.set_steered(true);
    // VPP's counts move before the source connects, so the early door
    // hands the dump path over.
    fake.routes.lock().unwrap().insert(
        ([198, 51, 100, 0], 24),
        vec![fake_vpp::table_path([192, 0, 2, 1], ASSIGNED_INDEX, 1)],
    );
    let _ = fake.drain_events();
    session.set_up(true);
    let f = Fixture {
        fake,
        rt,
        log,
        mirror,
        session,
        authority: Some(authority),
    };
    f.agree();
    let (_, seen) = replay(&mut d, &f, t0, 400, |d| d.state() == State::Steered);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    assert_eq!(f.log.lock().unwrap().as_slice(), &["unsteer", "steer"]);

    assert!(events::installed().expect("installed").flush(), "flushed");
    let mut released = Vec::new();
    events::read_each(&log_path, |r| {
        if r.event == "resync_released"
            && r.fields.get("path").and_then(|v| v.as_str()) == Some("readback-deferred")
            && r.fields.get("door").and_then(|v| v.as_str()) == Some("seeded")
        {
            released.push(r.fields.get("routes").and_then(|v| v.as_u64()));
        }
    })
    .expect("the event log reads");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        released.contains(&Some(13)),
        "the release records the thirteen routes the walk read, not the six the tick \
         began with: {released:?}"
    );
}

/// The guard judges the walk it commits. The door's legs are read, it
/// opens, and as its walk begins the route source has replaced three of
/// two hundred routes with three others: the count the legs saw is
/// unchanged, the authority still agrees, and the plan the walk finds —
/// three withdrawals and three additions — is past the bound. It is that
/// plan the guard refuses, and nothing of it reaches the pending map or
/// VPP; the quiet door lands it once the replay goes quiet. A plan judged
/// on one walk and committed by another let exactly this through (review
/// finding, PR #356).
#[test]
fn routes_replaced_as_the_walk_begins_are_judged_on_that_walk() {
    use steered_seeded::*;
    let vpp = table(200);
    let mut replaced: Vec<_> = vpp[3..].to_vec();
    replaced.extend((0..3).map(|i| {
        (
            IpPrefix::V4 {
                addr: [198, 51, 100, 128 + i],
                prefix_len: 32,
            },
            fake_vpp::nh(),
        )
    }));
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-replaced", vpp.clone(), vpp.clone(), ALL, &mut d);
    *f.mirror.replace_at_walk.lock().unwrap() = Some(replaced);
    let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    assert!(
        preserved::route_ops(&f.fake.drain_events()).is_empty(),
        "nothing of the plan lands on the steered VPP"
    );
    let status = f.rt.status();
    assert_eq!(status.pending_ops, 0, "and none of it was queued");
    let refused = status
        .seeded_door_refused
        .expect("the walk's own plan was refused");
    assert_eq!(
        (refused.withdrawals, refused.replaces, refused.additions),
        (3, 0, 3)
    );
    assert_eq!(
        f.mirror.walks.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one walk, judged and refused"
    );
    assert!(f.log.lock().unwrap().is_empty());

    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert_eq!(preserved::route_ops(&f.fake.drain_events()).len(), 6);
}

/// The plan the door commits is the one its walk found, and the walk reads
/// the neighbours once. A next hop lost after that read is a change the
/// route source reports later, not a reason to re-derive the plan: here
/// every later read of the neighbours finds none, and the committed
/// table — unchanged — stays in VPP. When a second walk committed what a
/// first one had been judged on, the same loss between the two turned an
/// approved unchanged table into two hundred withdrawals on the steered
/// VPP (review finding, PR #356).
#[test]
fn a_next_hop_lost_after_the_walk_does_not_change_what_it_committed() {
    use std::sync::atomic::Ordering;
    use steered_seeded::*;
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-lost-after", table(200), table(200), ALL, &mut d);
    f.mirror.neighbours_for.store(1, Ordering::SeqCst);
    let (_, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert!(
        f.rt.status().resync_deferred.is_none(),
        "the door opened and its diff ran: {seen:?}"
    );
    let deletes: Vec<_> = preserved::route_ops(&f.fake.drain_events())
        .into_iter()
        .filter(|(add, _)| !add)
        .collect();
    assert!(
        deletes.is_empty(),
        "no route left the steered VPP: {} withdrawn",
        deletes.len()
    );
}

/// Every addition counts, whatever room the table has left. VPP holds two
/// hundred routes at a high-water mark of two hundred, and the seed has
/// two of them through a next hop no neighbour resolves plus two routes VPP
/// lacks. Counting only the room the withdrawals leave, the additions
/// looked withheld and the diff passed as two replaces. But the drain
/// withdraws a replace whose next hops resolve to nothing, freeing its
/// slot, and the two additions take them: four changes on a steered VPP
/// that allows two (review finding, PR #356). Counted whole, the door
/// refuses, and the quiet door lands exactly those four.
#[test]
fn a_full_table_counts_the_additions_its_unresolvable_replaces_make_room_for() {
    use steered_seeded::*;
    let vpp = table(200);
    let unreachable = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
    let mut mirror: Vec<_> = vpp
        .iter()
        .enumerate()
        .map(|(i, (p, via))| (*p, if i >= 198 { unreachable } else { *via }))
        .collect();
    mirror.extend((0..2).map(|i| {
        (
            IpPrefix::V4 {
                addr: [198, 51, 100, 128 + i],
                prefix_len: 32,
            },
            fake_vpp::nh(),
        )
    }));
    let mut d = Driver::new();
    let (f, t0) = adopted_capped(
        FamilyPolicy::V4Only,
        200,
        "ss-full",
        vpp.clone(),
        mirror,
        ALL,
        &mut d,
    );
    let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    assert!(preserved::route_ops(&f.fake.drain_events()).is_empty());
    let refused =
        f.rt.status()
            .seeded_door_refused
            .expect("the door counted every addition");
    assert_eq!(
        (
            refused.withdrawals,
            refused.replaces,
            refused.additions,
            refused.allowance
        ),
        (0, 2, 2, 2)
    );

    // Two routes are left unresolvable, so verify is incomplete and the
    // port settles in `Ready`: what matters here is what reached VPP.
    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| {
        matches!(d.state(), State::Ready | State::Steered)
    });
    assert!(seen.contains(&Event::VerifyIncomplete), "{seen:?}");
    let mut want = vec![
        (false, v4_of(vpp[198].0)),
        (false, v4_of(vpp[199].0)),
        (true, [198, 51, 100, 128]),
        (true, [198, 51, 100, 129]),
    ];
    want.sort_unstable();
    assert_eq!(
        preserved::route_ops(&f.fake.drain_events()),
        want,
        "the drain frees two slots and fills them: four changes"
    );
}

/// An addition is an addition whether or not its next hop resolves at the
/// walk. Fifty routes the seed holds and VPP does not go through a next
/// hop whose neighbour the source learns only after the walk has read its
/// neighbours: the walk finds them unresolvable, but each upsert keeps its
/// next hop, the neighbour's delta is not one a walk supersedes, and
/// `apply_changes` hands it to the engine before the drain resolves the
/// upserts — fifty routes installed on the steered VPP. Counted as
/// additions, the door refuses, nothing is queued, and the quiet door
/// lands the same fifty. Counted by whether they resolved at the walk,
/// they passed the guard as nothing (review finding, PR #356).
#[test]
fn an_unresolved_addition_counts_though_its_neighbour_arrives_later() {
    use steered_seeded::*;
    let late = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
    let vpp = table(200);
    let mut mirror = vpp.clone();
    mirror.extend((0..50).map(|i| {
        (
            IpPrefix::V4 {
                addr: [198, 51, 100, 150 + i],
                prefix_len: 32,
            },
            late,
        )
    }));
    let mut d = Driver::new();
    let (f, t0) = adopted("ss-learned-late", vpp, mirror, ALL, &mut d);
    *f.mirror.learn_later.lock().unwrap() = Some((late, [0x02, 0x00, 0x00, 0x00, 0x00, 0x09]));
    let (now, seen) = replay(&mut d, &f, t0, 200, |_| false);
    assert_eq!(d.state(), State::AdoptedResyncing, "{seen:?}");
    assert!(
        preserved::route_ops(&f.fake.drain_events()).is_empty(),
        "none of the fifty reaches the steered VPP"
    );
    let status = f.rt.status();
    assert_eq!(status.pending_ops, 0, "and none was queued");
    let refused = status
        .seeded_door_refused
        .expect("fifty additions are past two");
    assert_eq!(
        (refused.withdrawals, refused.replaces, refused.additions),
        (0, 0, 50)
    );

    // Once the replay goes quiet, the quiet door lands them as it always
    // did — the neighbour arrives, and all fifty install.
    let (_, seen) = steered::run_paced(&mut d, &f.rt, now, 512, |d| d.state() == State::Steered);
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    let adds = preserved::route_ops(&f.fake.drain_events())
        .into_iter()
        .filter(|(add, _)| *add)
        .count();
    assert_eq!(adds, 50, "the neighbour learned later installs every one");
}

/// A steered keep-VPP restart over a table of many resync walk slices
/// ([`RESYNC_WALK_SLICE`]), through the production feed: daemon A
/// converges a table onto the fake and stops the preserving way, and
/// daemon B adopts the still-steered VPP with that ledger over a
/// `RouteFeed` the fast-path seeded with the mirror's table — the route
/// source up and streaming, the completeness authority agreeing with the
/// mirror, so the seeded-mirror door opens on the first pass.
///
/// [`RESYNC_WALK_SLICE`]: packetframe_vpp_offload::engine::RESYNC_WALK_SLICE
mod seeded_at_scale {
    use super::*;
    use packetframe_common::fib::ResolvedRouteSink as _;
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, FeedSession, TableCompleteness,
    };
    use packetframe_vpp_offload::driver::Observe as _;
    use packetframe_vpp_offload::feed::RouteFeed;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    pub use steered_seeded::nh6;

    /// Every prefix of the IPv4 documentation /24 203.0.113.0/24, /24 to
    /// /32 (511), then IPv6 /64s from 2001:db8::/32 for the rest: RFC 5737
    /// holds no full IPv4 table, so the family split is not production's,
    /// only the size is.
    pub fn table(n: usize) -> Vec<(IpPrefix, IpAddr)> {
        let mut table = Vec::with_capacity(n);
        for len in 24..=32u8 {
            let step = 1u16 << (32 - len);
            let mut host = 0u16;
            while host < 256 && table.len() < n {
                table.push((
                    IpPrefix::V4 {
                        addr: [203, 0, 113, host as u8],
                        prefix_len: len,
                    },
                    fake_vpp::nh(),
                ));
                host += step;
            }
        }
        let mut i: u32 = 0;
        while table.len() < n {
            table.push((v6(i), nh6()));
            i += 1;
        }
        table
    }

    /// The `i`th IPv6 /64 of [`table`].
    pub fn v6(i: u32) -> IpPrefix {
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        addr[4..8].copy_from_slice(&i.to_be_bytes());
        IpPrefix::V6 {
            addr,
            prefix_len: 64,
        }
    }

    const MAC6: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x06];

    /// The production feed, counting the routes walks visit.
    pub struct Counted {
        pub feed: Arc<RouteFeed>,
        pub visited: Arc<AtomicUsize>,
    }
    impl RouteSource for Counted {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            self.feed.for_each_route(&mut |p, nhs| {
                self.visited.fetch_add(1, Ordering::SeqCst);
                visit(p, nhs)
            })
        }
        fn for_each_route_from(
            &self,
            after: Option<IpPrefix>,
            max: usize,
            visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
        ) -> Option<IpPrefix> {
            self.feed.for_each_route_from(after, max, &mut |p, nhs| {
                self.visited.fetch_add(1, Ordering::SeqCst);
                visit(p, nhs)
            })
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            self.feed.for_each_neighbour(visit)
        }
        fn drain_changes(&self, max: usize) -> packetframe_vpp_offload::engine::SourceChanges {
            self.feed.drain_changes(max)
        }
        fn requeue(&self, changes: packetframe_vpp_offload::engine::SourceChanges) {
            self.feed.requeue(changes)
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.feed.requeue_via(nexthops)
        }
        fn requeue_within(&self, nets: &[IpPrefix]) {
            self.feed.requeue_within(nets)
        }
        fn discard_route_deltas(&self) {
            self.feed.discard_route_deltas()
        }
        fn backlog(&self) -> u64 {
            self.feed.backlog()
        }
        fn backlog_split(&self) -> packetframe_vpp_offload::engine::SourceBacklog {
            self.feed.backlog_split()
        }
        fn route_count(&self) -> u64 {
            self.feed.route_count()
        }
        fn change_seq(&self) -> u64 {
            self.feed.change_seq()
        }
    }

    pub struct Fixture {
        pub fake: Fake,
        pub rt: Runtime,
        pub feed: Arc<RouteFeed>,
        /// Routes the walks have visited so far.
        pub visited: Arc<AtomicUsize>,
        pub session: Arc<FeedSession>,
        pub log: steered::Log,
        /// How long daemon A took to converge the table.
        pub converged_in: Duration,
    }

    /// Daemon A converges `vpp` and preserves VPP's ledger; daemon B
    /// adopts the steered VPP with it over a feed holding `mirror`.
    /// Adopted, so the seeded diff is deferred.
    pub fn adopted(
        name: &str,
        vpp: &[(IpPrefix, IpAddr)],
        mirror: &[(IpPrefix, IpAddr)],
        d: &mut Driver,
    ) -> Fixture {
        let (ifindex, dev) = local_interface();
        let fake = Fake::start_behaving(
            name,
            Behaviour {
                track_routes: true,
                ..Default::default()
            },
        );
        let runtime =
            |source: Box<dyn RouteSource>,
             steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
             store: Box<dyn packetframe_vpp_offload::runtime::IdentityStore>| {
                let engine = ConvergenceEngine::new(
                    &fake.path,
                    vec![PortAttach {
                        port: dev.clone(),
                        pci_addr: "0002:07:00.1".into(),
                        port_id: 0,
                        num_rx_queues: 1,
                        pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                        accept_macs: vec![],
                        mtu: None,
                        vlans: vec![],
                    }],
                    vec![dev.clone()],
                    2_000_000,
                    FamilyPolicy::Both,
                    packetframe_common::config::Ipv4Prefix {
                        addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                        prefix_len: 32,
                    },
                );
                Runtime::new(
                    engine,
                    source,
                    steering,
                    store,
                    Box::new(NoResources),
                    "/usr/bin/vpp",
                    "/tmp/startup.conf",
                )
            };
        let feed_of = |table: &[(IpPrefix, IpAddr)]| {
            let feed = Arc::new(RouteFeed::new());
            feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
            feed.neighbour_resolved(nh6(), MAC6, ifindex);
            for (p, via) in table {
                feed.route_resolved(*p, &[*via]);
            }
            feed
        };

        let started = Instant::now();
        let body = {
            let captured = Arc::new(Mutex::new(None));
            let rt = runtime(
                Box::new(feed_of(vpp)),
                Box::new(SteeringUnavailable),
                Box::new(preserved::CaptureStore(captured.clone())),
            );
            {
                let (mut obs, _) = rt.views();
                assert!(obs.api_ready(), "the fake must answer the handshake");
            }
            let mut a = Driver::new();
            let mut now = Instant::now();
            {
                let (_, mut fx) = rt.views();
                a.inject(now, Event::Adopted { steered: false }, &mut fx);
            }
            let (mut obs, mut fx) = rt.views();
            // Ready comes once IPv4 is in; IPv6 keeps loading behind it
            // (the IPv6 table gate), so wait for the drain too.
            while a.state() != State::Ready || rt.status().pending_ops > 0 {
                let t = a.tick(now, &mut obs, &mut fx);
                for e in rt.take_pending() {
                    a.inject(now, e, &mut fx);
                }
                let _ = fake.drain_events();
                now += t
                    .sleep
                    .unwrap_or(Duration::from_millis(100))
                    .max(Duration::from_millis(1));
            }
            rt.preserve(a.state())
                .expect("a converged ledger preserves");
            let body = captured
                .lock()
                .unwrap()
                .take()
                .expect("the ledger was left");
            body
        };
        assert_eq!(body.entries.len(), vpp.len(), "daemon A installed it all");
        let converged_in = started.elapsed();
        let _ = fake.drain_events();

        let feed = feed_of(mirror);
        let visited = Arc::new(AtomicUsize::new(0));
        let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
        let rt = runtime(
            Box::new(Counted {
                feed: feed.clone(),
                visited: visited.clone(),
            }),
            Box::new(steered::RecordingSteering {
                rules: vec![("eth4".into(), 1)],
                log: log.clone(),
            }),
            Box::new(NullStore),
        );
        let session = Arc::new(FeedSession::new());
        // Before the route source can connect, as the fast-path does.
        session.mark_mirror_seeded();
        rt.feed_session(session.clone());
        let authority = Arc::new(TableCompleteness::new());
        rt.require_table_complete(authority.clone());
        rt.seed_ledger(preserved::record(body));
        {
            let (mut obs, _) = rt.views();
            assert!(obs.api_ready(), "the fake must answer the handshake");
        }
        {
            let (_, mut fx) = rt.views();
            d.inject(Instant::now(), Event::Adopted { steered: true }, &mut fx);
        }
        rt.set_steered(true);
        assert_eq!(d.state(), State::AdoptedResyncing);
        assert!(rt.status().resync_deferred.is_some(), "the diff deferred");
        session.set_up(true);
        let n = mirror.len() as u64;
        authority.record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: n,
            mirror_routes: n,
            unsourced_routes: 0,
            at: Instant::now(),
        }));
        Fixture {
            fake,
            rt,
            feed,
            visited,
            session,
            log,
            converged_in,
        }
    }

    /// The v6 route ops the fake saw in `events`: (add, prefix).
    pub fn route_ops6(events: &[fake_vpp::Event]) -> Vec<(bool, [u8; 16])> {
        let mut v: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                fake_vpp::Event::Route(r) if r.is_ip6 => Some((r.is_add, r.addr16)),
                _ => None,
            })
            .collect();
        v.sort_unstable();
        v
    }

    pub fn addr16(p: IpPrefix) -> [u8; 16] {
        match p {
            IpPrefix::V6 { addr, .. } => addr,
            IpPrefix::V4 { .. } => unreachable!("a v6 route"),
        }
    }
}

/// The steered seeded release at a table of several walk slices hands the
/// supervision loop back after every slice: no pass walks more than one,
/// the walk spans the passes in between, the loop pings VPP during it, and
/// nothing of the diff reaches VPP until the walk is done — then the
/// release lands as it always has, steering up throughout. Each pass is
/// taken as a ping interval of the loop's clock — a host on which the
/// whole walk takes seconds, as the gateway's did (2026-10-13) — so the
/// loop owes VPP a ping on every one of them.
#[test]
fn a_steered_seeded_release_walks_a_slice_a_pass_and_pings_in_between() {
    use packetframe_vpp_offload::engine::RESYNC_WALK_SLICE;
    use seeded_at_scale::*;
    use std::sync::atomic::Ordering;
    let n = 3 * RESYNC_WALK_SLICE + 100;
    let vpp = table(n);
    // The source dropped a route the stop caught still in VPP, early in
    // the walk, and holds one VPP was not sent yet, at its end: two, well
    // inside the guard's allowance.
    let mut mirror = vpp.clone();
    let (gone, _) = mirror.remove(600);
    let late = v6(n as u32 + 1);
    mirror.push((late, nh6()));
    let mut d = Driver::new();
    let f = adopted("scale-slices", &vpp, &mirror, &mut d);

    /// One pass: routes walked, pings VPP answered, route ops it saw,
    /// and whether the diff was still deferred after it.
    struct Pass {
        walked: usize,
        pings: usize,
        ops: Vec<(bool, [u8; 16])>,
        deferred: bool,
    }
    let (mut obs, mut fx) = f.rt.views();
    let mut now = Instant::now();
    let mut passes: Vec<Pass> = Vec::new();
    while d.state() != State::Steered {
        assert!(passes.len() < 1_000, "no steer within a thousand passes");
        f.session.pulse_n(200);
        let walked = f.visited.load(Ordering::SeqCst);
        let t = d.tick(now, &mut obs, &mut fx);
        for e in f.rt.take_pending() {
            d.inject(now, e, &mut fx);
        }
        f.rt.set_steered(d.supervisor().is_steered());
        let events = f.fake.drain_events();
        passes.push(Pass {
            walked: f.visited.load(Ordering::SeqCst) - walked,
            pings: events
                .iter()
                .filter(|e| matches!(e, fake_vpp::Event::Msg(m) if m == "control_ping"))
                .count(),
            ops: route_ops6(&events),
            deferred: f.rt.status().resync_deferred.is_some(),
        });
        let _ = t;
        now += packetframe_vpp_offload::liveness::PING_INTERVAL;
    }

    assert!(
        passes.iter().all(|p| p.walked <= RESYNC_WALK_SLICE),
        "one slice a pass at most: {:?}",
        passes.iter().map(|p| p.walked).collect::<Vec<_>>()
    );
    let first = passes
        .iter()
        .position(|p| p.walked > 0)
        .expect("the release walked");
    let done = passes
        .iter()
        .position(|p| !p.deferred)
        .expect("the release finished");
    assert_eq!(
        passes.iter().map(|p| p.walked).sum::<usize>(),
        mirror.len(),
        "one walk of the whole mirror"
    );
    // The mirror's routes, then the ledger's prefixes, a slice's worth a
    // pass across both.
    let slices = (mirror.len() + vpp.len()).div_ceil(RESYNC_WALK_SLICE);
    assert_eq!(done - first + 1, slices, "the walk spans a pass a slice");
    // Between the pass that began the walk (whose seed re-check ends its
    // requests with pings of their own) and the one that finished it
    // (likewise the neighbours, the drain and verify), nothing but the
    // walk and the liveness probe.
    assert!(
        passes[first + 1..done].iter().all(|p| p.pings == 1),
        "the loop pings VPP on every pass the release walks: {:?}",
        passes[first..=done]
            .iter()
            .map(|p| p.pings)
            .collect::<Vec<_>>()
    );
    assert!(
        passes[..done].iter().all(|p| p.ops.is_empty()),
        "nothing of the diff reaches VPP before the walk is done"
    );
    let ops: Vec<_> = passes.iter().flat_map(|p| p.ops.clone()).collect();
    let mut want = vec![(false, addr16(gone)), (true, addr16(late))];
    want.sort_unstable();
    assert_eq!(ops, want, "the diff is what it always was");
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        &["steer"],
        "steering never came down"
    );
    assert!(f.rt.status().seeded_door_refused.is_none());
    assert_eq!(f.feed.stats().pending, 0, "the replay's deltas applied");
}

/// The seeded door's guard judges the whole walk's diff, however many
/// slices it took: a withdrawal in every slice of the route source, each
/// alone far inside the 1% allowance and together one past it, shuts the
/// door, queues nothing and leaves VPP untouched, steering up, until the
/// replay goes quiet — the guard as it was, at a table it now walks in
/// slices.
#[test]
fn the_seeded_door_guard_judges_the_diff_of_every_slice() {
    use packetframe_vpp_offload::engine::RESYNC_WALK_SLICE;
    use packetframe_vpp_offload::runtime::IpFamily;
    use seeded_at_scale::*;
    let n = 3 * RESYNC_WALK_SLICE + 100;
    let vpp = table(n);
    let adopted_v6 = (n - 511) as u64;
    let allowance = adopted_v6 / 100;
    // One past the allowance, spread evenly through the table.
    let over = allowance as usize + 1;
    let stride = (n - 511) / over;
    let gone: Vec<usize> = (0..over).map(|k| 511 + k * stride).collect();
    let mirror: Vec<_> = vpp
        .iter()
        .enumerate()
        .filter(|(i, _)| !gone.contains(i))
        .map(|(_, r)| *r)
        .collect();
    let mut d = Driver::new();
    let f = adopted("scale-guard", &vpp, &mirror, &mut d);
    let (mut obs, mut fx) = f.rt.views();
    let mut now = Instant::now();
    for _ in 0..200 {
        f.session.pulse_n(200);
        let t = d.tick(now, &mut obs, &mut fx);
        for e in f.rt.take_pending() {
            d.inject(now, e, &mut fx);
        }
        now += t
            .sleep
            .unwrap_or(Duration::from_millis(100))
            .max(Duration::from_millis(1));
    }
    let refused =
        f.rt.status()
            .seeded_door_refused
            .expect("the guard refused the walk's diff");
    assert_eq!(
        (
            refused.family,
            refused.adopted,
            refused.withdrawals,
            refused.allowance
        ),
        (IpFamily::V6, adopted_v6, over as u64, allowance)
    );
    assert_eq!(d.state(), State::AdoptedResyncing);
    assert_eq!(f.rt.status().pending_ops, 0, "nothing of it queued");
    assert!(
        route_ops6(&f.fake.drain_events()).is_empty(),
        "nothing of it reached VPP"
    );
    assert!(f.log.lock().unwrap().is_empty(), "steering untouched");
}

/// What a steered keep-VPP restart's seeded release holds the supervision
/// loop for, at full table: the restart that logged the loop-gap warning
/// right after `steering UP` on the reference gateway (2026-10-13:
/// `loop_gap_ms=4886` at 1.35M routes).
///
/// The loop runs on the REAL clock the way `service::run_loop` does: tick,
/// inject what the tick left pending, read the status (the publish), sleep
/// what the tick allows. Each pass's gap is measured as the driver
/// measures it — from the previous pass, less the time spent on VPP's
/// socket — and the longest is printed with the steps inside it.
#[test]
#[ignore = "measurement; set PF_MEASURE_SEEDED_RELEASE=1 (PF_MEASURE_ROUTES overrides 1.35M)"]
fn measure_steered_seeded_release_at_full_table() {
    use packetframe_vpp_offload::driver::{Drain, Observe};
    use packetframe_vpp_offload::executor::{Effects, StepError};
    use packetframe_vpp_offload::process::Disposition;
    use packetframe_vpp_offload::runtime::SteerOutcome;
    use std::cell::RefCell;

    if std::env::var("PF_MEASURE_SEEDED_RELEASE").is_err() {
        eprintln!("skipped: set PF_MEASURE_SEEDED_RELEASE=1 to measure");
        return;
    }
    let n: usize = std::env::var("PF_MEASURE_ROUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1_350_000);
    let table = seeded_at_scale::table(n);
    let mut d = Driver::new();
    let f = seeded_at_scale::adopted("ss-scale", &table, &table, &mut d);
    drop(table);

    // The steps one pass ran, by name: wall time, and the part of it spent
    // on VPP's socket.
    type Spans = RefCell<Vec<(&'static str, Duration, Duration)>>;
    struct TimedObs<'a> {
        inner: &'a mut dyn Observe,
        spans: &'a Spans,
    }
    impl TimedObs<'_> {
        fn timed<T>(&mut self, name: &'static str, f: impl FnOnce(&mut dyn Observe) -> T) -> T {
            let (t, w) = (Instant::now(), self.inner.api_wait());
            let r = f(&mut *self.inner);
            let waited = self.inner.api_wait().saturating_sub(w);
            self.spans.borrow_mut().push((name, t.elapsed(), waited));
            r
        }
    }
    impl Observe for TimedObs<'_> {
        fn poll_exit(&mut self) -> Option<Option<i32>> {
            self.inner.poll_exit()
        }
        fn api_ready(&mut self) -> bool {
            self.timed("api_ready", |o| o.api_ready())
        }
        fn ping(&mut self) -> Result<(), String> {
            self.timed("ping", |o| o.ping())
        }
        fn api_wait(&self) -> Duration {
            self.inner.api_wait()
        }
        fn api_error(&self) -> Option<String> {
            self.inner.api_error()
        }
        fn api_answers(&self) -> u64 {
            self.inner.api_answers()
        }
        fn steer_permitted(&mut self, steered: bool) -> bool {
            self.timed("steer_permitted", |o| o.steer_permitted(steered))
        }
        fn fib_empty(&mut self) -> bool {
            self.inner.fib_empty()
        }
        fn drain_batch(&mut self, now: Instant) -> Result<Drain, StepError> {
            self.timed("drain_batch", |o| o.drain_batch(now))
        }
        fn feed_batch_ready(&self) -> bool {
            self.inner.feed_batch_ready()
        }
        fn last_drain_took(&self) -> Duration {
            self.inner.last_drain_took()
        }
        fn convergence_budget(&mut self) -> Duration {
            self.inner.convergence_budget()
        }
        fn poll_reverify(&mut self, now: Instant) {
            self.timed("poll_reverify", |o| o.poll_reverify(now))
        }
    }
    struct TimedFx<'a> {
        inner: &'a mut dyn Effects,
        obs: &'a dyn Observe,
        spans: &'a Spans,
    }
    impl TimedFx<'_> {
        fn timed<T>(&mut self, name: &'static str, f: impl FnOnce(&mut dyn Effects) -> T) -> T {
            let (t, w) = (Instant::now(), self.obs.api_wait());
            let r = f(&mut *self.inner);
            let waited = self.obs.api_wait().saturating_sub(w);
            self.spans.borrow_mut().push((name, t.elapsed(), waited));
            r
        }
    }
    impl Effects for TimedFx<'_> {
        fn spawn(&mut self) -> Result<(), String> {
            self.timed("spawn", |f| f.spawn())
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.timed("unsteer", |f| f.unsteer())
        }
        fn steer(&mut self) -> Result<SteerOutcome, String> {
            self.timed("steer", |f| f.steer())
        }
        fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
            self.timed("restore_steer", |f| f.restore_steer())
        }
        fn steering_in_place(&self) -> bool {
            self.inner.steering_in_place()
        }
        fn kill(&mut self) -> Disposition {
            self.timed("kill", |f| f.kill())
        }
        fn attach_devices(&mut self) -> Result<(), StepError> {
            self.timed("attach_devices", |f| f.attach_devices())
        }
        fn start_resync(&mut self) -> Result<(), StepError> {
            self.timed("start_resync", |f| f.start_resync())
        }
        fn start_verify(&mut self) -> Result<(), StepError> {
            self.timed("start_verify", |f| f.start_verify())
        }
        fn abort_convergence(&mut self) {
            self.timed("abort_convergence", |f| f.abort_convergence())
        }
        fn arm_backoff(&mut self, delay: Duration) {
            self.inner.arm_backoff(delay)
        }
        fn release_resources(&mut self) -> Result<(), String> {
            self.timed("release_resources", |f| f.release_resources())
        }
    }

    // One pass: when it began, how long it ran and waited on VPP, the
    // steps inside it, and what it did.
    struct Pass {
        at: Instant,
        took: Duration,
        waited: Duration,
        spans: Vec<(&'static str, Duration, Duration)>,
        events: Vec<Event>,
    }
    let (mut obs, mut fx) = f.rt.views();
    // A second view on the same runtime, for the socket clock while the
    // first is lent to the tick.
    let (probe, _) = f.rt.views();
    let spans: Spans = RefCell::new(Vec::new());
    let mut passes: Vec<Pass> = Vec::new();
    let release_started = Instant::now();
    let deadline = release_started + Duration::from_secs(600);
    // One pass past the steer: the one whose gap the driver judges.
    let mut steered_at: Option<usize> = None;
    while steered_at.is_none_or(|i| passes.len() <= i + 1) {
        assert!(Instant::now() < deadline, "no steer within ten minutes");
        // The route source replaying its table, as through the whole
        // release on the gateway.
        f.session.pulse_n(200);
        let now = Instant::now();
        let waited_before = obs.api_wait();
        let mut events = Vec::new();
        let t = {
            let mut tobs = TimedObs {
                inner: &mut obs,
                spans: &spans,
            };
            let mut tfx = TimedFx {
                inner: &mut fx,
                obs: &probe,
                spans: &spans,
            };
            d.tick(now, &mut tobs, &mut tfx)
        };
        events.extend(t.events.clone());
        for e in f.rt.take_pending() {
            let mut tfx = TimedFx {
                inner: &mut fx,
                obs: &probe,
                spans: &spans,
            };
            events.extend(d.inject(Instant::now(), e, &mut tfx).events);
        }
        f.rt.set_steered(d.supervisor().is_steered());
        let published = Instant::now();
        let _ = f.rt.status();
        spans
            .borrow_mut()
            .push(("status", published.elapsed(), Duration::ZERO));
        let _ = f.fake.drain_events();
        passes.push(Pass {
            at: now,
            took: now.elapsed(),
            waited: obs.api_wait().saturating_sub(waited_before),
            spans: std::mem::take(&mut *spans.borrow_mut()),
            events,
        });
        if steered_at.is_none() && d.state() == State::Steered {
            steered_at = Some(passes.len() - 1);
        }
        match t.sleep {
            Some(s) if s.is_zero() => {}
            Some(s) => std::thread::sleep(s.min(Duration::from_millis(50))),
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    let last = &passes[steered_at.expect("steered")];
    let total = (last.at + last.took) - release_started;
    assert_eq!(
        f.log.lock().unwrap().as_slice(),
        &["steer"],
        "never unsteered"
    );

    // The driver's own loop gap: pass to pass, less the socket's share.
    let gaps: Vec<Duration> = passes
        .windows(2)
        .map(|w| {
            w[1].at
                .saturating_duration_since(w[0].at)
                .saturating_sub(w[0].waited)
        })
        .collect();
    let worst = (0..gaps.len()).max_by_key(|&i| gaps[i]).unwrap_or(0);
    let longest = &passes[worst];
    let over_budget = gaps
        .iter()
        .filter(|g| **g > packetframe_vpp_offload::liveness::PING_BUDGET)
        .count();
    let mut sorted = gaps.clone();
    sorted.sort_unstable();
    let median = sorted.get(sorted.len() / 2).copied().unwrap_or_default();
    let mut by_step: Vec<(&'static str, Duration, Duration, usize)> = Vec::new();
    for (name, took, waited) in &longest.spans {
        match by_step.iter_mut().find(|(n, ..)| n == name) {
            Some(e) => {
                e.1 += *took;
                e.2 += *waited;
                e.3 += 1;
            }
            None => by_step.push((name, *took, *waited, 1)),
        }
    }
    println!(
        "{n} routes ({} v4), daemon A converged in {:?}; release to Steered: {total:?} over \
         {} passes, {over_budget} gap(s) past the steered budget, median gap {median:?}; \
         longest gap {:?} (pass took {:?}, {:?} of it on VPP's socket, events {:?}); its \
         steps (wall, socket, calls): {by_step:?}",
        511.min(n),
        f.converged_in,
        passes.len(),
        gaps.get(worst).copied().unwrap_or_default(),
        longest.took,
        longest.waited,
        longest.events,
    );
}

/// The seeded fresh door, end to end: a FRESH VPP (nothing to adopt, as
/// after a reboot) over a mirror the fast-path seeded from a whole route
/// ledger, while the completeness authority's only objection is upstreams
/// still loading.
mod seeded_fresh {
    use super::*;
    use packetframe_common::fib::{
        AuthorityObservation, FeedSession, Revocation, TableCompleteness,
    };
    use std::sync::{Arc, Mutex};

    pub struct Fixture {
        pub _fake: Fake,
        pub log: steered::Log,
        pub rt: Runtime,
        pub session: Arc<FeedSession>,
        pub authority: Arc<TableCompleteness>,
    }

    pub fn loading() -> AuthorityObservation {
        AuthorityObservation::Loading(Revocation::UpstreamNotReady(
            "upstream 192.0.2.1 is Established but has not sent End-of-RIB for ipv4 on this \
             session"
                .into(),
        ))
    }

    /// A fresh convergence (the fake holds no routes, so the adoption
    /// takes `start_resync`'s fresh arm) over the six-route seed,
    /// `require-table-complete on`, the feed up in its first session and
    /// the authority reading the upstreams still loading. The seed is
    /// whole or not as asked.
    pub fn fresh(name: &str, whole: bool, d: &mut Driver) -> (Fixture, Instant) {
        let fake = Fake::start(name);
        let log: steered::Log = Arc::new(Mutex::new(Vec::new()));
        let rt = runtime_custom(
            &fake,
            Box::new(steered::SharedMirror(Arc::new(Mutex::new(
                seeded_mirror::seed(),
            )))),
            Box::new(steered::RecordingSteering {
                rules: Vec::new(),
                log: log.clone(),
            }),
            1_000_000,
        );
        let session = Arc::new(FeedSession::new());
        session.mark_mirror_seeded();
        if whole {
            // A seed well within its max-age.
            let now_unix = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            session.mark_seed_whole(now_unix + 1_800);
        }
        rt.feed_session(session.clone());
        let authority = Arc::new(TableCompleteness::new());
        rt.require_table_complete(authority.clone());
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready(), "the fake must answer the handshake");
        }
        let t0 = Instant::now();
        {
            let (_, mut fx) = rt.views();
            d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        }
        assert_eq!(d.state(), State::Syncing);
        session.set_up(true);
        authority.record(loading());
        (
            Fixture {
                _fake: fake,
                log,
                rt,
                session,
                authority,
            },
            t0,
        )
    }

    /// Ask for a steer, then tick `ticks` times: whether it lands is the
    /// caller's question.
    pub fn steer(d: &mut Driver, f: &Fixture, now: Instant, ticks: usize) -> (Instant, Vec<Event>) {
        let mut seen = {
            let (_, mut fx) = f.rt.views();
            d.inject(now, Event::SteerRequested, &mut fx).events
        };
        let (now, more) = tick_for(d, f, now, ticks);
        seen.extend(more);
        (now, seen)
    }

    /// [`run_until`]'s loop for exactly `ticks` ticks, with no stop
    /// condition: for what must NOT happen, and for a steer that should.
    pub fn tick_for(
        d: &mut Driver,
        f: &Fixture,
        mut now: Instant,
        ticks: usize,
    ) -> (Instant, Vec<Event>) {
        let (mut obs, mut fx) = f.rt.views();
        let mut seen = Vec::new();
        for _ in 0..ticks {
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            for e in f.rt.take_pending() {
                seen.extend(d.inject(now, e, &mut fx).events);
            }
            f.rt.set_steered(d.supervisor().is_steered());
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        (now, seen)
    }
}

/// The reboot this door exists for: VPP is fresh, the seed is whole, the
/// route source is streaming in its first session, and the authority
/// still waits for the transits. Verify runs over the seed now rather
/// than after the upstreams' End-of-RIB, and the first steer lands
/// through the completeness gate the authority's `Ineligible` would
/// otherwise close.
#[test]
fn a_fresh_vpp_over_a_whole_seed_verifies_and_steers_while_the_upstreams_load() {
    let mut d = Driver::new();
    let (f, t0) = seeded_fresh::fresh("seeded-fresh", true, &mut d);
    let (now, seen) = run_until(&mut d, &f.rt, t0, |d| d.state() == State::Ready);
    assert_eq!(d.state(), State::Ready, "{seen:?}");
    assert!(seen.contains(&Event::SyncComplete), "{seen:?}");
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
    assert!(
        !f.authority.verdict().permits_steering(),
        "the premise: the authority still refuses, {:?}",
        f.authority.verdict()
    );
    let (_, seen) = seeded_fresh::steer(&mut d, &f, now, 64);
    assert_eq!(d.state(), State::Steered, "{seen:?}");
    assert_eq!(f.log.lock().unwrap().as_slice(), &["steer"]);
}

/// A seed nobody attested whole is not enough: the fresh hold waits for
/// the authority exactly as before the door, and the authority's word
/// releases it as it always has.
#[test]
fn a_fresh_vpp_over_a_seed_that_is_not_whole_waits_for_the_authority() {
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport};
    let mut d = Driver::new();
    let (f, t0) = seeded_fresh::fresh("seeded-fresh-partial", false, &mut d);
    let (now, seen) = seeded_fresh::tick_for(&mut d, &f, t0, 64);
    assert_eq!(d.state(), State::Syncing, "{seen:?}");
    assert!(!seen.contains(&Event::SyncComplete), "{seen:?}");

    f.authority
        .record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 6,
            mirror_routes: 6,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        }));
    let (_, seen) = run_until(&mut d, &f.rt, now, |d| d.state() == State::Ready);
    assert_eq!(d.state(), State::Ready, "{seen:?}");
    assert!(seen.contains(&Event::VerifyPassed), "{seen:?}");
}

/// The door answers one objection, "still loading", and none other. Once
/// the upstreams have loaded and the authority's count disagrees, its
/// latest reading is a count mismatch: the door is shut, and the steer is
/// refused on the authority's verdict as any steer is.
#[test]
fn a_count_mismatch_after_the_upstreams_load_shuts_the_door_on_the_steer() {
    use packetframe_common::fib::{AuthorityObservation, CompletenessReport};
    let mut d = Driver::new();
    let (f, t0) = seeded_fresh::fresh("seeded-fresh-mismatch", true, &mut d);
    let (now, _) = run_until(&mut d, &f.rt, t0, |d| d.state() == State::Ready);
    assert_eq!(d.state(), State::Ready);

    f.authority
        .record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 1_000,
            mirror_routes: 6,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        }));
    let (_, seen) = seeded_fresh::steer(&mut d, &f, now, 64);
    assert_ne!(d.state(), State::Steered, "{seen:?}");
    assert!(
        f.log.lock().unwrap().is_empty(),
        "no rule may be installed over a table the authority counts short"
    );
}

/// A reconnect shuts the door for good, as at the adopted seeded door: the
/// loading reading may predate the new stream.
#[test]
fn a_reconnect_before_the_release_shuts_the_seeded_fresh_door() {
    let mut d = Driver::new();
    let (f, t0) = seeded_fresh::fresh("seeded-fresh-reconnect", true, &mut d);
    f.session.set_up(false);
    f.session.set_up(true);
    f.authority.record(seeded_fresh::loading());
    let (_, seen) = seeded_fresh::tick_for(&mut d, &f, t0, 64);
    assert_eq!(d.state(), State::Syncing, "{seen:?}");
    assert!(!seen.contains(&Event::SyncComplete), "{seen:?}");
}

/// A neighbour that resolves AFTER the routes through it have drained
/// (2026-11-05, after a reboot): the drain classified them unresolvable,
/// and before the fix nothing handed them back when the neighbour arrived
/// on a plain port — only a bridge placement re-queued — so 486,318 routes
/// waited for the route source to change each one. The neighbour arriving
/// must re-queue them, and they install.
///
/// And the cheap half: a neighbour lost and re-learned hands back every
/// route through it again, and the ones VPP still holds through the same
/// paths must cost no route op at all.
#[test]
fn routes_through_a_neighbour_that_resolves_late_are_installed_when_it_does() {
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::cell::RefCell;
    use std::rc::Rc;

    type NeighChange = (IpAddr, Option<(String, [u8; 6])>);

    /// The production feed's shape for this: a mirror of routes via one
    /// next hop, a neighbour the kernel has not resolved yet, and
    /// `requeue_via` handing the mirror's routes back.
    struct LateNeighbour {
        routes: Vec<IpPrefix>,
        known: Rc<RefCell<bool>>,
        neigh_pending: Rc<RefCell<Vec<NeighChange>>>,
        pending: Rc<RefCell<Vec<IpPrefix>>>,
    }
    impl RouteSource for LateNeighbour {
        fn requeue(&self, changes: SourceChanges) {
            self.neigh_pending.borrow_mut().extend(changes.neighbours);
            self.pending
                .borrow_mut()
                .extend(changes.routes.into_iter().map(|(p, _)| p));
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            if nexthops.contains(&fake_vpp::nh()) {
                self.pending
                    .borrow_mut()
                    .extend(self.routes.iter().copied());
            }
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            0
        }
        fn backlog(&self) -> u64 {
            (self.pending.borrow().len() + self.neigh_pending.borrow().len()) as u64
        }
        fn drain_changes(&self, max: usize) -> SourceChanges {
            let neighbours = std::mem::take(&mut *self.neigh_pending.borrow_mut());
            let mut q = self.pending.borrow_mut();
            let take = q.len().min(max);
            SourceChanges {
                routes: q
                    .drain(..take)
                    .map(|p| (p, Some(vec![fake_vpp::nh()])))
                    .collect(),
                neighbours,
            }
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in &self.routes {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            if *self.known.borrow() {
                visit(fake_vpp::nh(), "eth4", MAC);
            }
        }
    }

    let routes: Vec<IpPrefix> = (0..6).map(|i| fake_vpp::v4(0, i)).collect();
    let known = Rc::new(RefCell::new(false));
    let neigh_pending = Rc::new(RefCell::new(Vec::new()));
    let fake = Fake::start("late-neighbour");
    let rt = runtime_with_source(
        &fake,
        Box::new(LateNeighbour {
            routes: routes.clone(),
            known: Rc::clone(&known),
            neigh_pending: Rc::clone(&neigh_pending),
            pending: Rc::new(RefCell::new(Vec::new())),
        }),
    );
    let mut d = Driver::new();
    let mut now = Instant::now();
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready());
    }
    {
        let (_, mut fx) = rt.views();
        d.inject(now, Event::Adopted { steered: false }, &mut fx);
    }
    let mut tick_for = |d: &mut Driver, ticks: usize| {
        let (mut obs, mut fx) = rt.views();
        for _ in 0..ticks {
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
    };
    let adds = |fake: &Fake| {
        fake.drain_events()
            .into_iter()
            .filter(|e| matches!(e, fake_vpp::Event::Route(r) if r.is_add))
            .count()
    };

    // The table drains with the neighbour unknown: every route
    // unresolvable — the premise.
    tick_for(&mut d, 64);
    let c = rt.status().counts;
    assert_eq!(c.unresolvable, 6, "the premise: {c:?}");
    assert_eq!(c.installed, 0, "{c:?}");

    // The kernel resolves it: a plain port, no bridge placement involved.
    *known.borrow_mut() = true;
    neigh_pending
        .borrow_mut()
        .push((fake_vpp::nh(), Some(("eth4".to_string(), MAC))));
    let _ = fake.drain_events();
    tick_for(&mut d, 64);
    let c = rt.status().counts;
    assert_eq!(
        (c.installed, c.unresolvable),
        (6, 0),
        "the neighbour arriving must re-queue the routes it makes resolvable: {c:?}"
    );
    assert_eq!(adds(&fake), 6, "one add each");

    // Lost and re-learned on the same port and MAC: VPP never stopped
    // holding the routes through it, so the re-queue sends none of them.
    neigh_pending.borrow_mut().push((fake_vpp::nh(), None));
    tick_for(&mut d, 16);
    neigh_pending
        .borrow_mut()
        .push((fake_vpp::nh(), Some(("eth4".to_string(), MAC))));
    let _ = fake.drain_events();
    tick_for(&mut d, 64);
    let c = rt.status().counts;
    assert_eq!((c.installed, c.unresolvable), (6, 0), "{c:?}");
    assert_eq!(
        adds(&fake),
        0,
        "a re-learned neighbour re-sent routes VPP already held through it"
    );
}

/// Unresolvable routes waiting on exchange members (0.6.8), end to end:
/// a fresh load whose route-server routes name an exchange next hop no
/// neighbour has been reported for, beside a default route through a
/// transit neighbour VPP can reach.
mod ix_waiting {
    use super::*;
    use packetframe_vpp_offload::engine::SourceChanges;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    type NeighChange = (IpAddr, Option<(String, [u8; 6])>);

    pub fn transit() -> IpAddr {
        "198.51.100.9".parse().unwrap()
    }

    pub fn default_route() -> IpPrefix {
        IpPrefix::V4 {
            addr: [0; 4],
            prefix_len: 0,
        }
    }

    /// The exchange LAN the fake's next hop sits in.
    pub fn ix_lan() -> Vec<packetframe_common::config::Ipv4Prefix> {
        vec![packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(192, 0, 2, 0),
            prefix_len: 24,
        }]
    }

    /// Six routes via the exchange next hop, whose neighbour arrives when
    /// the test says, and the default via a transit neighbour known from
    /// the start. `requeue_via` hands the exchange routes back, as the
    /// production feed does when their neighbour arrives.
    pub struct Exchange {
        /// Routes via the transit next hop: the default, and whatever the
        /// test adds (an allowlisted prefix).
        pub transit_routes: Vec<IpPrefix>,
        pub routes: Vec<IpPrefix>,
        pub known: Rc<RefCell<bool>>,
        pub neigh_pending: Rc<RefCell<Vec<NeighChange>>>,
        pub pending: Rc<RefCell<Vec<IpPrefix>>>,
    }
    impl RouteSource for Exchange {
        fn requeue(&self, changes: SourceChanges) {
            self.neigh_pending.borrow_mut().extend(changes.neighbours);
            self.pending
                .borrow_mut()
                .extend(changes.routes.into_iter().map(|(p, _)| p));
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            if nexthops.contains(&fake_vpp::nh()) {
                self.pending
                    .borrow_mut()
                    .extend(self.routes.iter().copied());
            }
        }
        fn route_count(&self) -> u64 {
            (self.routes.len() + self.transit_routes.len()) as u64
        }
        fn change_seq(&self) -> u64 {
            0
        }
        fn backlog(&self) -> u64 {
            (self.pending.borrow().len() + self.neigh_pending.borrow().len()) as u64
        }
        fn drain_changes(&self, max: usize) -> SourceChanges {
            let neighbours = std::mem::take(&mut *self.neigh_pending.borrow_mut());
            let mut q = self.pending.borrow_mut();
            let take = q.len().min(max);
            SourceChanges {
                routes: q
                    .drain(..take)
                    .map(|p| (p, Some(vec![fake_vpp::nh()])))
                    .collect(),
                neighbours,
            }
        }
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for p in &self.transit_routes {
                visit(*p, &[transit()]);
            }
            for p in &self.routes {
                visit(*p, &[fake_vpp::nh()]);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            visit(transit(), "eth4", [0x02, 0, 0, 0, 0, 0x09]);
            if *self.known.borrow() {
                visit(fake_vpp::nh(), "eth4", MAC);
            }
        }
    }

    pub struct Rig {
        pub fake: Fake,
        pub rt: Runtime,
        pub d: Driver,
        pub now: Instant,
        pub known: Rc<RefCell<bool>>,
        pub neigh_pending: Rc<RefCell<Vec<NeighChange>>>,
        pub log: Arc<Mutex<Vec<&'static str>>>,
    }

    /// A fresh load with `steer-at-start`, the engine given `ix_nets` as
    /// attach gives it the `ix-mode` bridges' prefixes.
    pub fn rig(tag: &str, ix_nets: Vec<packetframe_common::config::Ipv4Prefix>) -> Rig {
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        rig_with(
            tag,
            ix_nets,
            vec![default_route()],
            Box::new(steered::RecordingSteering {
                rules: Vec::new(),
                log: log.clone(),
            }),
            false,
            log,
        )
    }

    pub fn rig_with(
        tag: &str,
        ix_nets: Vec<packetframe_common::config::Ipv4Prefix>,
        transit_routes: Vec<IpPrefix>,
        steering: Box<dyn packetframe_vpp_offload::runtime::Steering>,
        inbound_first: bool,
        log: Arc<Mutex<Vec<&'static str>>>,
    ) -> Rig {
        let fake = Fake::start(tag);
        let engine = ConvergenceEngine::new(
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
        .with_ix_nets(ix_nets);
        let known = Rc::new(RefCell::new(false));
        let neigh_pending = Rc::new(RefCell::new(Vec::new()));
        let rt = Runtime::new(
            engine,
            Box::new(Exchange {
                transit_routes,
                routes: (0..6).map(|i| fake_vpp::v4(0, i)).collect(),
                known: Rc::clone(&known),
                neigh_pending: Rc::clone(&neigh_pending),
                pending: Rc::new(RefCell::new(Vec::new())),
            }),
            steering,
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.steer_inbound_first(inbound_first);
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready());
        }
        let mut d = Driver::new();
        let now = Instant::now();
        {
            let (_, mut fx) = rt.views();
            d.inject(now, Event::Adopted { steered: false }, &mut fx);
            d.inject(now, Event::SteerWantedAtStart, &mut fx);
        }
        Rig {
            fake,
            rt,
            d,
            now,
            known,
            neigh_pending,
            log,
        }
    }

    impl Rig {
        pub fn tick_for(&mut self, ticks: usize) -> Vec<Event> {
            let (mut obs, mut fx) = self.rt.views();
            let mut seen = Vec::new();
            for _ in 0..ticks {
                let t = self.d.tick(self.now, &mut obs, &mut fx);
                seen.extend(t.events.clone());
                for e in self.rt.take_pending() {
                    seen.extend(self.d.inject(self.now, e, &mut fx).events);
                }
                self.rt.set_steered(self.d.supervisor().is_steered());
                self.now += t
                    .sleep
                    .unwrap_or(Duration::from_millis(100))
                    .max(Duration::from_millis(1));
            }
            seen
        }
    }
}

/// The first steer does not wait on routes whose every next hop is an
/// exchange member not heard from yet: the default route carries their
/// steered traffic, verify passes over what is installed, and the port
/// steers. The `fib-synced` row says what waits and on whom. When the
/// member is heard, the routes join VPP through the late-neighbour
/// hand-back, with steering never taken down.
#[test]
fn routes_waiting_on_an_unheard_exchange_member_hold_no_first_steer_and_join_when_it_is_heard() {
    let mut r = ix_waiting::rig("ix-waiting-steers", ix_waiting::ix_lan());
    let seen = r.tick_for(256);
    let c = r.rt.status().counts;
    assert_eq!(
        (c.installed, c.unresolvable, c.ix_waiting),
        (1, 0, 6),
        "the default installed, the six exchange routes waiting: {c:?}"
    );
    assert_eq!(r.d.state(), State::Steered, "{seen:?}");
    assert_eq!(r.log.lock().unwrap().as_slice(), &["steer"]);
    let st = r.rt.status();
    assert_eq!(st.ix_waiting_named, ["192.0.2.1 (6 routes)"]);

    // The member speaks: its neighbour arrives, and every route through
    // it is handed back and installs. Steering stays up throughout.
    *r.known.borrow_mut() = true;
    r.neigh_pending
        .borrow_mut()
        .push((fake_vpp::nh(), Some(("eth4".to_string(), MAC))));
    let _ = r.fake.drain_events();
    r.tick_for(64);
    let c = r.rt.status().counts;
    assert_eq!(
        (c.installed, c.unresolvable, c.ix_waiting),
        (7, 0, 0),
        "the waiting routes join VPP once their next hop is heard: {c:?}"
    );
    assert_eq!(r.d.state(), State::Steered);
    assert_eq!(
        r.log.lock().unwrap().as_slice(),
        &["steer"],
        "never unsteered"
    );
    let routes_added = r
        .fake
        .drain_events()
        .into_iter()
        .filter(|e| matches!(e, fake_vpp::Event::Route(rt) if rt.is_add))
        .count();
    assert_eq!(routes_added, 6, "one add per joining route");
}

/// The same table with no exchange LAN — no `ix-mode` bridge, or
/// `unresolvable-ix block` — holds the first steer as before 0.6.8: the
/// six routes are unresolvable like any other, and nothing is steered.
#[test]
fn without_an_exchange_lan_the_same_routes_still_hold_the_first_steer() {
    let mut r = ix_waiting::rig("ix-waiting-block", Vec::new());
    let seen = r.tick_for(256);
    let c = r.rt.status().counts;
    assert_eq!(
        (c.installed, c.unresolvable, c.ix_waiting),
        (1, 6, 0),
        "{c:?}"
    );
    assert_ne!(r.d.state(), State::Steered, "{seen:?}");
    assert!(
        r.log.lock().unwrap().is_empty(),
        "no rule may be installed over unresolvable routes"
    );
}

/// With `steer-inbound-first`, routes waiting on exchange members hold
/// neither half: the `direction dst` port steers early on the routes
/// overlapping its allowlist (which the waiting routes are not), and the
/// full target, the `both` port with it, follows the verify at the end of
/// the load instead of waiting for the member. Without an exchange LAN the
/// early steer still happens, and the full one does not.
#[test]
fn routes_waiting_on_exchange_members_hold_neither_the_inbound_first_nor_the_full_steer() {
    use packetframe_common::config::VppSteerDirection;
    use packetframe_vpp_offload::runtime::{SteerOutcome, Steering, SteeringAudit};
    use packetframe_vpp_offload::steer::{inbound_targets, McamBudget, RuleSet};
    use std::sync::{Arc, Mutex};

    type Plans = Vec<(String, u32, RuleSet)>;

    /// Narrows to the inbound-first ports the way the real NIC seam does,
    /// and logs which plan each steer installed.
    struct Narrowing {
        configured: Plans,
        inbound_only: bool,
        installed: Plans,
        log: Arc<Mutex<Vec<&'static str>>>,
    }
    impl Steering for Narrowing {
        fn steer(&mut self) -> Result<SteerOutcome, String> {
            self.installed = if self.inbound_only {
                self.log.lock().unwrap().push("steer inbound-first");
                inbound_targets(&self.configured)
            } else {
                self.log.lock().unwrap().push("steer all");
                self.configured.clone()
            };
            Ok(SteerOutcome::Steered)
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.log.lock().unwrap().push("unsteer");
            self.installed.clear();
            Ok(())
        }
        fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
            Ok(SteeringAudit::clean())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.installed
                .iter()
                .flat_map(|(p, _, s)| s.locations().into_iter().map(|l| (p.clone(), l)))
                .collect()
        }
        fn installed_plan(&self) -> Plans {
            self.installed.clone()
        }
        fn target_plan(&self) -> Plans {
            if self.inbound_only {
                inbound_targets(&self.configured)
            } else {
                self.configured.clone()
            }
        }
        fn retarget(&mut self, targets: Plans) {
            self.configured = targets;
        }
        fn set_inbound_only(&mut self, on: bool) -> bool {
            self.inbound_only = on;
            true
        }
        fn configured_ports(&self) -> usize {
            self.configured.len()
        }
    }

    let allow = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let plan = |dir| {
        RuleSet::plan(
            &[allow],
            &[],
            McamBudget::default(),
            dir,
            &[[0x02, 0, 0, 0, 0, 1]],
        )
        .expect("fits")
    };
    let targets: Plans = vec![
        ("eth4".into(), 0, plan(VppSteerDirection::Dst)),
        ("eth5".into(), 0, plan(VppSteerDirection::Both)),
    ];
    // Two drain batches of transit routes, so the load spans several
    // drains and the early steer lands before its end; the allowlisted
    // prefix sorts after all of them.
    let mut transit_routes: Vec<IpPrefix> = (0..9_000usize)
        .map(|i| fake_vpp::v4(1 + (i / 256) as u8, (i % 256) as u8))
        .collect();
    transit_routes.extend([ix_waiting::default_route(), allow]);
    for (ix_nets, full) in [(ix_waiting::ix_lan(), true), (Vec::new(), false)] {
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let mut r = ix_waiting::rig_with(
            if full {
                "ix-waiting-inbound"
            } else {
                "ix-waiting-inbound-block"
            },
            ix_nets,
            transit_routes.clone(),
            Box::new(Narrowing {
                configured: targets.clone(),
                inbound_only: false,
                installed: Vec::new(),
                log: log.clone(),
            }),
            true,
            log.clone(),
        );
        let seen = r.tick_for(256);
        let c = r.rt.status().counts;
        let log = log.lock().unwrap().clone();
        if full {
            assert_eq!((c.unresolvable, c.ix_waiting), (0, 6), "{c:?}");
            assert_eq!(r.d.state(), State::Steered, "{seen:?}");
            assert_eq!(
                log,
                ["steer inbound-first", "steer all"],
                "the dst port steers early, and the full target follows the verify"
            );
        } else {
            assert_eq!((c.unresolvable, c.ix_waiting), (6, 0), "{c:?}");
            assert_eq!(
                log,
                ["steer inbound-first"],
                "the dst port steers early; the full target waits on the unresolvable routes"
            );
        }
    }
}

/// The inbound-first steer, end to end against the fake VPP
/// (`docs/runbooks/vpp-early-steer-design.md`, last section). A fresh load
/// of a table bigger than one drain batch, whose allowlisted /16 sorts
/// LAST in key order, with `steer-at-start` and `steer-inbound-first`: the
/// routes overlapping the allowlist go first, the `direction dst` port
/// steers while VPP holds a fraction of the table, and only its IPv4 rules;
/// the `both` port waits, and the verify at the end of the load steers the
/// whole target. Without `steer-inbound-first` nothing steers before the
/// load is done.
#[test]
fn a_dst_port_steers_before_the_table_is_in_and_the_rest_follows_the_verify() {
    use packetframe_common::config::VppSteerDirection;
    use packetframe_vpp_offload::runtime::{SteerOutcome, Steering, SteeringAudit};
    use packetframe_vpp_offload::steer::{inbound_targets, McamBudget, RuleSet};
    use std::sync::{Arc, Mutex};

    type Plans = Vec<(String, u32, RuleSet)>;

    /// A NIC seam that narrows the way the real one does.
    struct Narrowing {
        configured: Plans,
        inbound_only: bool,
        installed: Arc<Mutex<Plans>>,
    }
    impl Narrowing {
        fn effective(&self) -> Plans {
            if self.inbound_only {
                inbound_targets(&self.configured)
            } else {
                self.configured.clone()
            }
        }
    }
    impl Steering for Narrowing {
        fn steer(&mut self) -> Result<SteerOutcome, String> {
            *self.installed.lock().unwrap() = self.effective();
            Ok(SteerOutcome::Steered)
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.installed.lock().unwrap().clear();
            Ok(())
        }
        fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
            Ok(SteeringAudit::clean())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.installed
                .lock()
                .unwrap()
                .iter()
                .flat_map(|(p, _, s)| s.locations().into_iter().map(|l| (p.clone(), l)))
                .collect()
        }
        fn installed_plan(&self) -> Plans {
            self.installed.lock().unwrap().clone()
        }
        fn target_plan(&self) -> Plans {
            self.effective()
        }
        fn retarget(&mut self, targets: Plans) {
            self.configured = targets;
        }
        fn set_inbound_only(&mut self, on: bool) -> bool {
            self.inbound_only = on;
            true
        }
        fn configured_ports(&self) -> usize {
            self.configured.len()
        }
    }

    let allow = IpPrefix::V4 {
        addr: [10, 200, 0, 0],
        prefix_len: 16,
    };
    let plan = |dir| {
        RuleSet::plan(
            &[allow],
            &[],
            McamBudget::default(),
            dir,
            &[[0x02, 0, 0, 0, 0, 1]],
        )
        .expect("fits")
    };
    let targets: Plans = vec![
        ("eth4".into(), 0, plan(VppSteerDirection::Dst)),
        ("eth5".into(), 0, plan(VppSteerDirection::Both)),
    ];
    // Three drain batches of table, then the allowlisted /16 and two
    // routes inside it, which key order would send last.
    let mut routes: Vec<IpPrefix> = (0..9_000usize)
        .map(|i| fake_vpp::v4((i / 256) as u8, (i % 256) as u8))
        .collect();
    let inside = [
        allow,
        IpPrefix::V4 {
            addr: [10, 200, 7, 0],
            prefix_len: 24,
        },
        IpPrefix::V4 {
            addr: [10, 200, 9, 128],
            prefix_len: 25,
        },
    ];
    routes.extend(inside);
    let total = routes.len() as u64;

    for on in [true, false] {
        let fake = Fake::start_behaving(
            if on {
                "inbound-first"
            } else {
                "inbound-first-off"
            },
            fake_vpp::Behaviour {
                track_routes: true,
                ..Default::default()
            },
        );
        let installed: Arc<Mutex<Plans>> = Arc::default();
        let rt = runtime_custom(
            &fake,
            Box::new(Mirror {
                routes: routes.clone(),
            }),
            Box::new(Narrowing {
                configured: targets.clone(),
                inbound_only: false,
                installed: installed.clone(),
            }),
            1_000_000,
        );
        rt.steer_inbound_first(on);
        {
            let (mut obs, _) = rt.views();
            use packetframe_vpp_offload::driver::Observe as _;
            assert!(obs.api_ready());
        }
        let mut d = Driver::new();
        let mut now = Instant::now();
        {
            let (_, mut fx) = rt.views();
            // An empty FIB adopted: the fresh arm, as host CI reaches it.
            // The want after it, as bring-up records it.
            d.inject(now, Event::Adopted { steered: false }, &mut fx);
            d.inject(now, Event::SteerWantedAtStart, &mut fx);
        }
        assert_eq!(d.state(), State::Syncing);

        // Tick until the load is done, noting the first steer.
        let mut first_steer: Option<(State, u64, Plans)> = None;
        let mut seen = Vec::new();
        let (mut obs, mut fx) = rt.views();
        for _ in 0..256 {
            if d.state() == State::Steered {
                break;
            }
            let t = d.tick(now, &mut obs, &mut fx);
            seen.extend(t.events.clone());
            for e in rt.take_pending() {
                seen.extend(d.inject(now, e, &mut fx).events);
            }
            rt.set_steered(d.supervisor().is_steered());
            if first_steer.is_none() && d.supervisor().is_steered() {
                first_steer = Some((
                    d.state(),
                    rt.status().counts.installed,
                    installed.lock().unwrap().clone(),
                ));
            }
            now += t
                .sleep
                .unwrap_or(Duration::from_millis(100))
                .max(Duration::from_millis(1));
        }
        drop((obs, fx));
        assert_eq!(d.state(), State::Steered, "{seen:?}");
        let (state, routes_then, plans_then) = first_steer.expect("steered at some point");
        if on {
            assert!(
                seen.contains(&Event::InboundReady),
                "the gate opened: {seen:?}"
            );
            assert_eq!(
                state,
                State::Syncing,
                "the dst port steered while the table loaded"
            );
            assert!(
                routes_then <= packetframe_vpp_offload::engine::DRAIN_BATCH as u64,
                "within the first drain batch: {routes_then} of {total} routes in VPP"
            );
            let ports: Vec<&str> = plans_then.iter().map(|(p, _, _)| p.as_str()).collect();
            assert_eq!(ports, vec!["eth4"], "the both port waits");
            assert_eq!(plans_then, inbound_targets(&targets));
        } else {
            assert!(!seen.contains(&Event::InboundReady), "{seen:?}");
            assert!(
                matches!(state, State::Ready | State::Steered),
                "nothing steers before the verify: {state:?}"
            );
            assert_eq!(routes_then, total);
        }
        // Either way the load ends with the whole target steered.
        assert_eq!(*installed.lock().unwrap(), targets);
        assert_eq!(rt.status().counts.installed, total);
    }
}

/// `show device debug` with one port's send queue stuck at its size and
/// its receive pool healthy: the 2026-12-12 shape, on a VPP that had
/// forwarded for days.
const STUCK_TX: &str = "device 'pci/0002:03:00.1':\n\
                        \x20 Port 0:\n\
                        \x20   Interface assigned, primary interface name is 'octeon1/0', RX node is 'octeon1/0-rx'\n\
                        \x20   RX queue 0:\n\
                        \x20     n_enq 1008 cq_nb_desc 1024\n\
                        \x20     aura: id 0xe count 16 limit 1024 avail 1008\n\
                        \x20   TX queue 0:\n\
                        \x20     n_enq 1024 sq_nb_desc 1024 io_addr 0x0 lmt_addr 0x0\n";

fn connected(rt: &Runtime) {
    let (mut obs, _) = rt.views();
    use packetframe_vpp_offload::driver::Observe as _;
    assert!(obs.api_ready(), "the fake must answer the handshake");
}

/// A send queue that stays full under a steered VPP is read every
/// `WATCH_EVERY`, called stuck once it has been full at every scan for
/// `WATCH_PERSIST`, and asked to be replaced ONCE; inside the restart gap
/// it is reported and left alone, and taking VPP off traffic forgets it.
#[test]
fn a_send_queue_stuck_while_steered_asks_for_one_fresh_vpp() {
    use packetframe_vpp_offload::queue_health::{WATCH_EVERY, WATCH_PERSIST};
    let fake = Fake::start_behaving(
        "stuck-tx",
        Behaviour {
            show_device_debug: STUCK_TX,
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 1);
    connected(&rt);
    let t0 = Instant::now();

    assert_eq!(rt.queue_tick(t0, true), None, "one scan is not enough");
    assert!(rt.status().queues_stuck.is_empty());
    assert_eq!(
        rt.queue_tick(t0 + WATCH_EVERY / 2, true),
        None,
        "not due: nothing read"
    );
    assert_eq!(rt.queue_tick(t0 + WATCH_EVERY, true), None);
    let why = rt
        .queue_tick(t0 + WATCH_PERSIST, true)
        .expect("stuck for the persist time: replace VPP");
    assert!(
        why.contains("octeon1/0") && why.contains("tx queue 0 is full"),
        "{why}"
    );
    assert_eq!(rt.status().queues_stuck.len(), 1);

    // The fresh VPP fills it again inside the gap: reported, not
    // restarted again.
    assert_eq!(rt.queue_tick(t0 + WATCH_PERSIST + WATCH_EVERY, true), None);
    assert_eq!(rt.status().queues_stuck.len(), 1, "still on the ports row");

    // Off traffic: what was seen belonged to a VPP not forwarding.
    assert_eq!(rt.queue_tick(t0 + 2 * WATCH_PERSIST, false), None);
    assert!(rt.status().queues_stuck.is_empty());
}

/// A healthy box's queues are read and never judged.
#[test]
fn moving_queues_never_ask_for_a_restart() {
    use packetframe_vpp_offload::queue_health::WATCH_EVERY;
    let fake = Fake::start_behaving(
        "moving-tx",
        Behaviour {
            show_device_debug: "device 'pci/0002:02:00.1':\n\
                                \x20 Port 0:\n\
                                \x20   Interface assigned, primary interface name is 'octeon0/0', RX node is 'octeon0/0-rx'\n\
                                \x20   RX queue 0:\n\
                                \x20     aura: id 0x6 count 151 limit 1024 avail 873\n\
                                \x20   TX queue 0:\n\
                                \x20     n_enq 61 sq_nb_desc 1024 io_addr 0x0 lmt_addr 0x0\n",
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 1);
    connected(&rt);
    let t0 = Instant::now();
    for i in 0..6 {
        assert_eq!(rt.queue_tick(t0 + WATCH_EVERY * i, true), None);
    }
    assert!(rt.status().queues_stuck.is_empty());
}

/// A scan whose answer never comes judges nothing and leaves no reply in
/// flight: the connection is dropped and opened again at once, and the
/// next scan reads the queues on the new one (review finding, PR #483).
#[test]
fn a_queue_scan_that_loses_the_socket_reconnects_and_judges_nothing() {
    use packetframe_vpp_offload::queue_health::{WATCH_EVERY, WATCH_PERSIST};
    let fake = Fake::start_behaving(
        "scan-hangup",
        Behaviour {
            show_device_debug: STUCK_TX,
            hangup_on_device_debug: true,
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 1);
    connected(&rt);
    let t0 = Instant::now();

    assert_eq!(rt.queue_tick(t0, true), None, "no answer: no verdict");
    assert!(rt.status().queues_stuck.is_empty());
    {
        let (mut obs, _) = rt.views();
        use packetframe_vpp_offload::driver::Observe as _;
        assert!(obs.api_ready(), "reconnected, and the new stream answers");
    }
    // The failed scan started no run: the stuck queue needs its full
    // persist time from the first scan that answered.
    let t1 = t0 + WATCH_EVERY;
    assert_eq!(rt.queue_tick(t1, true), None);
    assert_eq!(rt.queue_tick(t1 + WATCH_EVERY, true), None);
    assert!(rt.queue_tick(t1 + WATCH_PERSIST, true).is_some());
}

/// Before the watch's restart, the stuck VPP is asked for its view of
/// the queues — in order, on the live connection — and the report goes
/// into the diagnostics directory, owner-only, beside VPP's own output.
/// (The kernel's half reads debugfs and `/dev/kmsg`, which a test host
/// may not have: it is best effort and may say so in the file.)
#[test]
fn a_stuck_queue_is_written_down_before_vpp_is_replaced() {
    use packetframe_vpp_offload::queue_health::WATCH_PERSIST;
    use packetframe_vpp_offload::queue_report::VPP_COMMANDS;
    let fake = Fake::start_behaving(
        "stuck-report",
        Behaviour {
            show_device_debug: STUCK_TX,
            ..Default::default()
        },
    );
    let rt = runtime_for(&fake, 1);
    let diag = std::env::temp_dir()
        .join(format!("pf-queue-report-{}", std::process::id()))
        .join("vpp-diag");
    let _ = std::fs::remove_dir_all(diag.parent().unwrap());
    rt.diagnostics_dir(diag.clone());
    connected(&rt);
    let t0 = Instant::now();
    rt.queue_tick(t0, true);
    let why = rt.queue_tick(t0 + WATCH_PERSIST, true).expect("stuck");
    fake.drain_events();

    let report = rt.queue_report(&why);

    let asked: Vec<String> = fake
        .drain_events()
        .into_iter()
        .filter_map(|ev| match ev {
            fake_vpp::Event::Msg(m) => m.strip_prefix("cli ").map(str::to_owned),
            _ => None,
        })
        .collect();
    assert_eq!(
        asked, VPP_COMMANDS,
        "VPP's view, in order, while it still runs"
    );

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = report.expect("written into the diagnostics directory");
        assert!(path.starts_with(&diag), "{}", path.display());
        let text = std::fs::read_to_string(&path).expect("readable");
        assert!(
            text.starts_with("# PacketFrame stuck port queue report\n"),
            "{text}"
        );
        assert!(text.contains("# stuck: octeon1/0 (pci/0002:03:00.1) tx queue 0 is full"));
        assert!(text.contains("===== vpp: show device debug =====\n"));
        assert!(
            text.contains("n_enq 1024 sq_nb_desc 1024"),
            "the stuck reading itself"
        );
        assert!(text.contains("===== kernel log ====="));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "owner-only, like VPP's own output");
    }
    #[cfg(not(target_os = "linux"))]
    assert!(report.is_none(), "no diagnostics directory off Linux");
    let _ = std::fs::remove_dir_all(diag.parent().unwrap());
}
