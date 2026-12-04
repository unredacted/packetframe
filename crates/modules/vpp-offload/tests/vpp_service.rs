//! The supervision service against the fake VPP: real thread, real
//! clock, the exact shape `Module::attach()` will own.
//!
//! `vpp_runtime.rs` proved the loop body composes under a synthetic
//! clock; this proves the SERVICE does — thread lifecycle, stop
//! protocol, and the published status window — with wall-clock sleeps
//! and the factory building the non-`Send` pieces on the loop thread.

#[path = "common/fake_vpp.rs"]
mod fake_vpp;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use fake_vpp::{Fake, MAC};
use packetframe_common::fib::IpPrefix;
use packetframe_common::module::HealthState;
use packetframe_vpp_offload::attach::PortAttach;
use packetframe_vpp_offload::driver::Driver;
use packetframe_vpp_offload::engine::{ConvergenceEngine, RouteSource};
use packetframe_vpp_offload::fib_sync::FamilyPolicy;
use packetframe_vpp_offload::runtime::{
    IdentityStore, NoResources, NullStore, ProcessIdentity, Runtime, SteeringUnavailable,
};
use packetframe_vpp_offload::service::{ResendAdvice, SupervisionService};
use packetframe_vpp_offload::supervisor::{Event, State};

struct Mirror(Vec<IpPrefix>);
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
        for p in &self.0 {
            visit(*p, &[fake_vpp::nh()]);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(fake_vpp::nh(), "eth4", MAC);
    }
}

#[test]
fn the_service_converges_publishes_health_and_stops_clean() {
    let fake = Fake::start("svc");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            // The attach wiring verifies the API answers before it
            // injects an adoption; the factory mirrors that.
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready(), "fake must answer the handshake");
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    // start() blocked on the first publish, so this is a guarantee,
    // not a race the test happens to win.
    assert!(svc.status().is_some(), "initial snapshot published");

    // Converge on the wall clock, bounded.
    let deadline = Instant::now() + Duration::from_secs(10);
    let ready = loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready; last state {:?}, report {:?}",
            s.state,
            s.report.overall
        );
        std::thread::sleep(Duration::from_millis(20));
    };

    // The staging state is the designed resting place: Healthy, with
    // the FIB subsystem verified and the metrics carrying the state
    // one-hot.
    assert_eq!(
        ready.report.overall,
        HealthState::Healthy,
        "{:?}",
        ready.report
    );
    assert!(
        ready
            .metrics
            .contains("packetframe_vpp_state{module=\"vpp-offload\",state=\"ready\"} 1"),
        "{}",
        ready.metrics
    );
    assert!(
        ready
            .metrics
            .contains("packetframe_vpp_fib_verified{module=\"vpp-offload\"} 1"),
        "{}",
        ready.metrics
    );
    assert!(svc.is_alive());

    // Stop: the machine is handed StopRequested, settles in Stopped,
    // and the final snapshot says so — INCLUDING the failures the stop
    // transition produced after the supervisor was already Stopped.
    // This runtime holds no resources, so its release seam refuses; that
    // refusal must reach the caller rather than vanish with a discarded
    // Tick, which is the property under test. Asserted on the ACTION,
    // not on the seam's wording: the message belongs to whichever
    // `ResourceRelease` is installed, and a test keyed to one
    // implementation's prose stops checking anything the moment a real
    // one is wired in.
    let last = svc.stop().published.expect("final status");
    assert_eq!(last.state, State::Stopped, "{:?}", last.report);
    assert!(
        last.metrics.contains("state=\"stopped\"} 1"),
        "{}",
        last.metrics
    );
    assert!(
        last.teardown_failures
            .iter()
            .any(|f| f.starts_with("ReleaseResources:")),
        "the refused resource release must be on the record: {:?}",
        last.teardown_failures
    );
    // The teardown killed the process, so the verdict it produced no longer
    // describes anything. The stopped snapshot used to carry it — the
    // invalidation lived inside the main loop, and teardown is a second exit
    // path — so `packetframe_vpp_fib_verified 1` went out for a VPP that had
    // just been killed.
    assert!(
        last.metrics
            .contains("packetframe_vpp_fib_verified{module=\"vpp-offload\"} 0"),
        "the stopped snapshot claims a verified FIB for a killed process: {}",
        last.metrics
    );
    assert!(
        !last.report.subsystems.iter().any(|s| s.name == "fib-synced"
            && s.message
                .as_deref()
                .is_some_and(|m| m.contains("verified on"))),
        "and the report must agree with the gauge: {:?}",
        last.report.subsystems
    );
}

/// A VPP speaking a different API version must fail ATTACH, with the
/// skew on the record — not be adopted into a supervision loop that
/// restarts it every 60 s while the explanation sits unread.
///
/// The check lives in the factory because that is where the real attach
/// wiring verifies the API before adopting: adoption injected against a
/// dead transport runs `attach_devices` synchronously, fails
/// `NotConnected`, and lands in backoff without ever polling
/// `api_ready` — so discovering the skew there would be too late to
/// name it. (The loop ALSO checks `api_incompatible` for a VPP that
/// becomes incompatible mid-life, e.g. a respawn into an upgraded
/// binary. That path needs a real spawn and stays hardware territory
/// with the failover drills.)
#[test]
fn an_incompatible_api_fails_attach_with_the_reason() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-crc",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: true,
            stall_pings_after: None,
            verify_mismatch: false,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();

    let err = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let mut engine = ConvergenceEngine::new(
                &sock,
                Vec::new(),
                vec!["eth4".into()],
                1_000_000,
                FamilyPolicy::V4Only,
                packetframe_common::config::Ipv4Prefix {
                    addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                    prefix_len: 32,
                },
            );
            // Exactly what the attach wiring does: confirm the API
            // answers BEFORE committing to adopt it.
            if !engine.api_ready() {
                return Err(format!(
                    "VPP's binary API did not answer usably: {}{}",
                    engine.last_api_error().unwrap_or("(no detail)"),
                    if engine.api_incompatible() {
                        " (permanently incompatible — retrying cannot fix this)"
                    } else {
                        ""
                    }
                ));
            }
            unreachable!("the fake advertises garbage CRCs; the handshake must refuse");
        }),
    )
    .err()
    .expect("attach must fail on a version-skewed VPP");

    assert!(
        err.contains("API mismatch"),
        "the CRC detail must survive: {err}"
    );
    assert!(
        err.contains("permanently incompatible"),
        "and it must be marked terminal, not retryable: {err}"
    );
}

/// A store that cannot persist the interface indices.
struct RefusingStore;
impl IdentityStore for RefusingStore {
    fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
        Ok(())
    }
    fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
        Err("state dir is read-only".into())
    }
    fn steering_changed(
        &mut self,
        _: &[(String, u32)],
        _: &[(String, u32, packetframe_vpp_offload::steer::RuleSet)],
    ) -> Result<(), String> {
        Ok(())
    }
}

/// An unpersisted interface identity must DEGRADE health, not pass
/// silently. Convergence continues by design — the interfaces work —
/// but the consequence lands at the worst moment: the next daemon
/// restart cannot adopt, and cycles VPP instead of taking it over.
#[test]
fn an_unpersisted_identity_degrades_health_and_is_named() {
    let fake = Fake::start("svc-store");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(RefusingStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    let ready = loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready: {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    };

    // Converged — the interfaces really do work.
    assert!(
        ready
            .store_error
            .as_deref()
            .is_some_and(|e| e.contains("read-only")),
        "the persistence failure must be carried, not dropped: {:?}",
        ready.store_error
    );
    assert_eq!(
        ready.report.overall,
        HealthState::Degraded,
        "Healthy over an unpersisted identity hides a restart that will fail: {:?}",
        ready.report
    );
    assert!(
        ready
            .report
            .subsystems
            .iter()
            .any(|s| s.name == "state-file"
                && s.message
                    .as_deref()
                    .is_some_and(|m| m.contains("cycle VPP"))),
        "and it must name the consequence: {:?}",
        ready.report.subsystems
    );
    // The gauge has to agree with the report. It did not, once: the
    // service patched `report` after building the snapshot, while
    // `render_metrics` rendered from the snapshot — so Prometheus kept
    // reporting healthy through the whole degradation.
    assert!(
        ready
            .metrics
            .contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1"),
        "metrics and health_check disagree: {}",
        ready.metrics
    );

    let _ = svc.stop();
}

/// A failing verify's teardown failures must reach the published
/// diagnostics — and stay there until recovery.
///
/// This is the only path in the module where an action's failure exists
/// **solely** inside an injected event. Verify verdicts arrive through
/// `runtime.take_pending()`, and `driver.inject(VerifyFailed)` runs the
/// resulting teardown (`Unsteer` → `Kill` → backoff) synchronously; the
/// loop used to discard that Tick, so `SteeringUnavailable` refusing to
/// unsteer — traffic left pointed at a VPP about to be killed — appeared
/// nowhere at all. Nothing an ordinary tick produces can substitute,
/// because no ordinary tick produces it.
///
/// `Adopted { steered: true }` is what puts an `Unsteer` in the teardown
/// at all: an unsteered VPP has nothing to tear down first.
#[test]
fn a_failing_verifys_teardown_failures_are_published_and_retained() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-verifyfail",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: false,
            // Routes install and ack; only the readback disagrees.
            stall_pings_after: None,
            verify_mismatch: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                // Refuses both directions until slice 5 builds MCAM.
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: true }],
            ))
        }),
    )
    .expect("service starts");

    // The FIRST nonempty failure set is the discriminator, and it has to
    // be: a loop that discarded the injection still reports an `Unsteer`
    // failure eventually, because the backoff's next `Spawn` fails and
    // fails again into the same teardown. What only the injected verdict
    // can produce is a refused `Unsteer` with **no `Spawn` beside it** —
    // the teardown that ran the moment verification failed, before any
    // retry existed.
    let deadline = Instant::now() + Duration::from_secs(10);
    let first = loop {
        let s = svc.status().expect("published");
        if !s.last_failures.is_empty() {
            break s.last_failures;
        }
        assert!(
            Instant::now() < deadline,
            "no failure was ever published; state {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(5));
    };
    assert!(
        first.iter().any(|f| f.starts_with("Unsteer:")),
        "the failing verify's teardown must be the first thing reported: {first:?}"
    );
    assert!(
        !first.iter().any(|f| f.starts_with("Spawn:")),
        "this is the retry cycle's teardown, not the verdict's — the injected Tick was \
         discarded and its failures lost: {first:?}"
    );

    // NOTE: the FIB subsystem's reporting of this verdict is deliberately
    // NOT asserted here. `VerifyFailed` injects `Kill`, and `kill`
    // returns early when nothing is supervised — this test has no real
    // process — so `on_process_gone` never runs and the engine's verdict
    // survives. Asserting on it would pass whether or not the loop
    // retains its own copy, which is worse than no assertion: it reads as
    // coverage. The premise the retention defends against is pinned in
    // `engine.rs` (`on_process_gone` clears `last_verify`), and the
    // loop-level consequence needs a real spawn — the failover drills.

    // And it is RETAINED. The teardown is followed by backoff ticks with
    // empty outcomes; republishing those verbatim cleared the reason
    // within one 50 ms poll while the service stayed unwell for seconds,
    // so an operator polling status would essentially always miss it.
    // Held across many times the poll cap here.
    let hold_until = Instant::now() + Duration::from_millis(400);
    while Instant::now() < hold_until {
        let s = svc.status().expect("published");
        assert!(
            !s.last_failures.is_empty(),
            "the reason was dropped by a later tick, leaving only a failure count: {:?}",
            s.state
        );
        assert_ne!(
            s.report.overall,
            HealthState::Healthy,
            "a VPP whose FIB failed verification must not read as healthy: {:?}",
            s.report
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let _ = svc.stop();
}

/// The INITIAL injection's failures must reach the first published
/// snapshot.
///
/// `attach` hands the loop a `StartRequested` (or an `Adopted`), and its
/// actions run before the first publish. Discarding that Tick meant the
/// snapshot `SupervisionService::start` guarantees to have published came
/// out with an empty `last_failures` — and if the failed spawn left an
/// undead process blocking retries, no later tick could ever reconstruct
/// the reason. The first thing an operator looks at would be blank about
/// the only thing that had happened.
///
/// `/nonexistent/vpp` fails identically on macOS (the Linux-only pidfd
/// stub) and Linux (ENOENT), so the assertion is on the action rather
/// than the platform's wording.
#[test]
fn the_initial_injections_failures_reach_the_first_snapshot() {
    let fake = Fake::start("svc-initial");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
                Vec::new(),
                vec!["eth4".into()],
                1_000_000,
                FamilyPolicy::V4Only,
                packetframe_common::config::Ipv4Prefix {
                    addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                    prefix_len: 32,
                },
            );
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror(Vec::new())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/nonexistent/vpp",
                "/tmp/startup.conf",
            );
            // StartRequested, not Adopted: the loop does the spawning,
            // exactly as the attach wiring arranges it.
            Ok((Driver::new(), runtime, vec![Event::StartRequested]))
        }),
    )
    .expect("the service starts even though the spawn cannot");

    // `start()` blocked on the first publish, so this is the FIRST
    // snapshot and not a later one that happened to catch a retry.
    let first = svc.status().expect("start guarantees a published snapshot");
    assert!(
        first.last_failures.iter().any(|f| f.starts_with("Spawn:")),
        "the initial injection's failure was discarded; the first snapshot an operator \
         reads says nothing about the only thing that happened: {:?}",
        first.last_failures
    );
    assert_ne!(
        first.report.overall,
        HealthState::Healthy,
        "a VPP that never started must not read as healthy: {:?}",
        first.report
    );

    let _ = svc.stop();
}

/// A verdict must not outlive the process it describes — in either
/// polarity — and the REASON must survive the verdict.
///
/// A passing verdict kept after the process died reported a verified FIB,
/// and `packetframe_vpp_fib_verified 1`, for something that no longer
/// existed. A failing one kept for the same reason then survived into the
/// *replacement*, describing a process it had never seen for the whole
/// startup budget. Both are fixed by tying the verdict's lifetime to
/// `has_process()`; what keeps that from losing information is that the
/// failed verify's summary moves into `last_failures`, the field that
/// exists to retain reasons.
#[test]
fn a_verdict_dies_with_its_process_but_its_reason_does_not() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-inherit",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: false,
            stall_pings_after: None,
            verify_mismatch: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/nonexistent/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let fib_msg = |p: &packetframe_vpp_offload::service::Published| {
        p.report
            .subsystems
            .iter()
            .find(|s| s.name == "fib-synced")
            .and_then(|s| s.message.clone())
            .unwrap_or_default()
    };

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let p = svc.status().expect("published");
        if p.state == State::Backoff {
            // The verdict is gone: it described a process that no longer
            // exists, and the FIB subsystem speaks for the current one.
            assert!(
                !fib_msg(&p).contains("verify FAIL"),
                "the verdict outlived its process: {:?}",
                fib_msg(&p)
            );
            // But the reason is not gone.
            assert!(
                p.last_failures
                    .iter()
                    .any(|f| f.starts_with("Verify:") && f.contains("verify FAIL")),
                "the failed verify's summary was dropped with the verdict; nothing now \
                 explains the backoff: {:?}",
                p.last_failures
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "never reached Backoff; state {:?}",
            p.state
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let _ = svc.stop();
}

/// A loop that panics AFTER its first publish must not read as a clean stop.
///
/// `is_finished()` is true for a panicked thread, so `stop()` reached its
/// success path and returned the last snapshot — which may well say
/// `Ready`/Healthy. Meanwhile the stop transition never ran, and dropping
/// `Runtime` drops the process handle rather than terminating VPP: the
/// process and its VF can still be live while detach reports success.
///
/// Timing is the whole difficulty. Everything that can fail during a SMALL
/// convergence fails inside the initial injection, before the first publish —
/// which makes `start()` return the factory-panicked error instead, a
/// different and already-handled path. So the table here is large enough that
/// the drain spans ticks: the first publish happens mid-drain, and the verify
/// and the steer that follows it land after it. `Adopted { steered: true }` is
/// what makes the machine steer at all.
#[test]
fn a_loop_that_panics_after_publishing_is_not_a_clean_stop() {
    struct PanicOnSteer;
    impl packetframe_vpp_offload::runtime::Steering for PanicOnSteer {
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
            panic!("supervision loop panic, on purpose");
        }
        fn unsteer(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn installed(&self) -> Vec<(String, u32)> {
            Vec::new()
        }
        fn retarget(&mut self, _: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>) {}
    }

    let fake = Fake::start("svc-panic");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                // Large enough that the drain spans several ticks
                // (DRAIN_BATCH bounds one tick's work), so verify and the
                // steer that follows it land AFTER the first publish.
                Box::new(Mirror(
                    (0..12_000u32)
                        .map(|i| fake_vpp::v4((i >> 8) as u8, (i & 0xff) as u8))
                        .collect(),
                )),
                Box::new(PanicOnSteer),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready(), "the fake must answer the handshake");
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: true }],
            ))
        }),
    )
    .expect("start succeeds: the panic comes later");
    assert!(
        svc.status().is_some(),
        "the first publish must have happened; that is the precondition"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    while svc.is_alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!svc.is_alive(), "the loop was expected to panic");

    let last = svc.stop().published.expect("a status, even after a panic");
    assert!(
        last.resources_leaked,
        "nothing confirmed a release, so resources must be reported as possibly held: {:?}",
        last.teardown_failures
    );
    assert!(
        last.teardown_failures
            .iter()
            .any(|f| f.contains("PANICKED")),
        "the panic must be named, not swallowed: {:?}",
        last.teardown_failures
    );
    assert_eq!(
        last.report.overall,
        HealthState::Unhealthy,
        "a panicked supervisor reported as healthy: {:?}",
        last.report
    );
    assert!(
        last.metrics.is_empty(),
        "stale gauges outlived the loop that rendered them: {}",
        last.metrics
    );
}

/// An unhealthy episode keeps its ROOT CAUSE, not just its latest symptom.
///
/// A failed verify puts VPP into backoff; the respawn then fails too. An
/// operator needs both — "the FIB did not verify" is why the restart is
/// happening, "cannot spawn" is why it is not finishing. Three writers of
/// `last_failures` used to disagree about this: the verify path appended
/// while the tick paths assigned, so which survived came down to ordering.
#[test]
fn an_episode_keeps_its_root_cause_alongside_the_latest_symptom() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-episode",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: false,
            stall_pings_after: None,
            // Verification fails, which is the root cause.
            verify_mismatch: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                // And the respawn cannot succeed, which is the symptom.
                "/nonexistent/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let p = svc.status().expect("published");
        let has_verify = p
            .last_failures
            .iter()
            .any(|f| f.starts_with("Verify:") && f.contains("verify FAIL"));
        let has_spawn = p.last_failures.iter().any(|f| f.starts_with("Spawn:"));
        if has_spawn {
            assert!(
                has_verify,
                "the spawn failure replaced the verify failure that caused the restart; \
                 the root cause is gone: {:?}",
                p.last_failures
            );
            // Bounded: a backoff loop must not grow this without limit.
            assert!(
                p.last_failures.len() <= 8,
                "episode reasons grew unbounded: {:?}",
                p.last_failures
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the respawn never failed; state {:?} failures {:?}",
            p.state,
            p.last_failures
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    let _ = svc.stop();
}

/// A teardown that outlives the detach budget stays OBSERVABLE.
///
/// `stop()`'s timeout message tells the operator to check `packetframe
/// status`. That promise was unkeepable: `stop()` consumes the service and
/// dropped the thread handle, leaving the background loop as the only owner
/// of the shared status window — so its eventual final publish, including
/// whether the release finally succeeded, went somewhere nobody could read.
///
/// The loop is held up by a fake that stops answering `control_ping` while
/// keeping the connection open, so a tick sits in its synchronous socket
/// read past the 900 ms budget.
#[test]
fn a_teardown_that_outlives_the_budget_is_still_observable() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-pending",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: false,
            stall_pings_after: Some(1),
            verify_mismatch: false,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();
    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let report = svc.stop();
    let published = report
        .published
        .clone()
        .expect("a snapshot must come back either way");

    // Whether the budget expires is a race against the stalled ping, so
    // BOTH outcomes assert something — a conditional assertion that can
    // silently do nothing is the shape this PR has produced five times.
    // Locally this takes the pending branch; the settled branch is asserted
    // in case a slower runner beats the stall.
    // When the budget expired, the CORRECTION must already be in the shared
    // window — not only in the returned value. A caller polling the handle
    // (which is what the timeout message tells the operator to do) used to
    // read the stale `Ready`/Healthy snapshot for the rest of
    // `STOP_PATIENCE`.
    if let Some(p) = &report.pending {
        assert_eq!(
            published.report.overall,
            HealthState::Unhealthy,
            "the returned snapshot must carry the correction"
        );
        let via_handle = p.status().expect("the shared window must have a snapshot");
        assert_eq!(
            via_handle.report.overall,
            HealthState::Unhealthy,
            "the shared window still advertises health: {:?}",
            via_handle.report
        );
    }

    let Some(pending) = report.pending else {
        assert_eq!(
            report.published.as_ref().map(|p| p.state),
            Some(State::Stopped),
            "no pending handle, so the teardown must have actually completed"
        );
        return;
    };
    {
        // `settle()` is called WHILE the teardown is still running — that
        // is the case the handle exists for, and waiting for
        // `is_finished()` first is what hid a defect: `settle` read the
        // shared snapshot BEFORE joining, so the loop's real final publish
        // (arriving during the join) was discarded in favour of the
        // timeout snapshot. Waiting first meant the final publish had
        // already landed, and the pre-join read happened to be correct.
        assert!(
            !pending.is_finished(),
            "the teardown finished before settle() was called; this test is not exercising \
             the case it exists for"
        );
        let final_status = pending.settle();
        assert_eq!(
            final_status.state,
            State::Stopped,
            "the FINAL word on the teardown, which used to be destroyed with the thread: \
             {:?}",
            final_status.teardown_failures
        );
    }
}

/// The timeout correction must SURVIVE the tick that was in flight.
///
/// `stop()` sets the flag and writes its corrected snapshot while a tick is
/// blocked in a socket read. When that tick returns — up to a full ping
/// budget later — the loop's ordinary publish overwrote the correction with
/// a snapshot carrying no timeout failure and `resources_leaked = false`, so
/// a caller polling the handle lost the warning until teardown finished.
///
/// Watched until the teardown settles rather than sampled once: a single
/// check right after `stop()` returns happens BEFORE the blocked tick can
/// republish, which is how the first version of this missed it entirely.
#[test]
fn the_timeout_correction_survives_the_in_flight_tick() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-window",
        fake_vpp::Behaviour {
            hangup_after: None,
            reject_deletes: 0,
            garbage_crcs: false,
            stall_pings_after: Some(1),
            verify_mismatch: false,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();
    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..3).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let report = svc.stop();
    let Some(pending) = report.pending else {
        // The loop settled inside the budget; nothing was in flight to
        // overwrite anything, which is also correct.
        return;
    };

    let deadline = Instant::now() + Duration::from_secs(20);
    while !pending.is_finished() && Instant::now() < deadline {
        let s = pending.status().expect("a snapshot");
        assert!(
            s.resources_leaked || !s.teardown_failures.is_empty(),
            "an ordinary publish overwrote the timeout correction; a poller sees no \
             warning while the teardown is still running: {:?} / {:?}",
            s.report.overall,
            s.state
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(pending.is_finished(), "the teardown never settled");
}

/// Steering that records what it was asked to do, so the request path
/// can be observed without a NIC. The ioctl half has its own tests
/// against an in-memory NIC inside the crate.
#[derive(Default)]
struct SpySteering(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl packetframe_vpp_offload::runtime::Steering for SpySteering {
    fn installed_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
        Vec::new()
    }
    fn target_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
        Vec::new()
    }
    fn missing_from_nic(&self) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
        // No NIC behind this double, so nothing can be missing from one.
        Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
    }
    fn configured_ports(&self) -> usize {
        1
    }

    fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
        self.0.lock().unwrap().push("steer".into());
        Ok(packetframe_vpp_offload::runtime::SteerOutcome::Steered)
    }
    fn unsteer(&mut self) -> Result<(), String> {
        self.0.lock().unwrap().push("unsteer".into());
        Ok(())
    }
    fn installed(&self) -> Vec<(String, u32)> {
        Vec::new()
    }
    fn retarget(&mut self, targets: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>) {
        // The rule count reads the first target's plan: every fixture
        // here retargets a uniform set, and an empty target genuinely
        // carries no rules now — the unsteer request stopped hauling a
        // plan along when targets became per-port.
        let rules = targets.first().map_or(0, |(_, _, p)| p.rules.len());
        self.0
            .lock()
            .unwrap()
            .push(format!("retarget {} ports, {} rules", targets.len(), rules));
    }
}

/// Refuses every steer until `allow` is set — the shape a completeness
/// refusal leaves behind, held open under the test's control.
///
/// Held open rather than clearing after one call, because the module
/// now re-attempts a refused steer by itself
/// (`Event::SteerUnblocked`), and a double that succeeded on the second
/// call would be steered by that retry before this test could ask —
/// which is the module working, but not what this test is about.
struct GatedSteer {
    log: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    allow: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl packetframe_vpp_offload::runtime::Steering for GatedSteer {
    fn installed_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
        Vec::new()
    }
    fn target_plan(&self) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
        Vec::new()
    }
    fn missing_from_nic(&self) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
        Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
    }
    fn configured_ports(&self) -> usize {
        1
    }
    fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
        if !self.allow.load(std::sync::atomic::Ordering::SeqCst) {
            self.log.lock().unwrap().push("steer-refused".into());
            return Err("refusing to steer: the route mirror holds 3 of 10 routes".into());
        }
        self.log.lock().unwrap().push("steer".into());
        Ok(packetframe_vpp_offload::runtime::SteerOutcome::Steered)
    }
    fn unsteer(&mut self) -> Result<(), String> {
        self.log.lock().unwrap().push("unsteer".into());
        Ok(())
    }
    fn installed(&self) -> Vec<(String, u32)> {
        Vec::new()
    }
    fn retarget(&mut self, _targets: Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>) {}
}

/// `reconfigure` must RETRY a steer that failed, not report success and
/// do nothing.
///
/// A refused steer (the completeness gate, most often) leaves the
/// supervisor in `Ready` with `steered == false` and the want
/// remembered. The guard read `is_steered()`, so an unchanged-config
/// `reconfigure` — which computes `lever_moved == false` — took the
/// staging early-return and answered `Ok` without injecting anything.
/// The retry the health line advertises reported success and left the
/// offload down (review finding).
///
/// `steer_intended()` is the predicate that separates "never steered,
/// waiting for the operator's canary" from "asked for and broken".
///
/// The module also re-attempts a refused steer on its own now, which is
/// a different mechanism on a different clock — so the guard here is
/// the ANSWER rather than the eventual outcome: with the refusal held
/// open, a `reconfigure` that injected must come back with the steer's
/// own reason, and one that took the early return cannot.
#[test]
fn a_reconfigure_retries_a_steer_that_was_refused() {
    let fake = Fake::start("svc-retry-refused");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);
    let allow = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = std::sync::Arc::clone(&allow);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(GatedSteer {
                    log: std::sync::Arc::clone(&spy),
                    allow: std::sync::Arc::clone(&gate),
                }),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if svc.status().expect("published").state == State::Ready {
            break;
        }
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }

    // The operator turns the lever; the steer is refused.
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("the refusal is the operator's answer");
    assert_eq!(
        svc.status().expect("published").state,
        State::Ready,
        "a refused steer leaves traffic on the fallback tier"
    );

    // They re-run the SAME config — no lever movement, because there is
    // nothing to move. With the refusal still held open, the answer is
    // the proof: a `reconfigure` that injected comes back carrying the
    // steer's own reason, and one that took the staging early return
    // answers Ok having done nothing at all.
    let again = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, false)
        .expect_err(
            "an unchanged-config reconfigure over a refused steer must re-attempt it; \
             reporting Ok while doing nothing is worse than refusing, because the \
             operator has no way to tell",
        );
    assert!(
        again.contains("refusing to steer"),
        "the answer must be the steer's own, not a staging no-op: {again}"
    );

    // And with the blocker gone it lands, without waiting out the
    // module's own retry interval.
    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, false)
        .expect("the retry is accepted");
    assert_eq!(
        svc.status().expect("published").state,
        State::Steered,
        "the retry must actually steer"
    );
    let seen = log.lock().unwrap().clone();
    assert!(
        seen.iter().filter(|s| *s == "steer-refused").count() >= 2,
        "both reconfigures must have reached the steer: {seen:?}"
    );
    assert_eq!(seen.last().map(String::as_str), Some("steer"), "{seen:?}");
}

/// The nudge an unchanged reload sends from a stale snapshot does what
/// the waited-for re-send would have: over a refused steer in `Ready`
/// with the want remembered, it re-attempts the steer NOW — well inside
/// the module's own retry interval, which is the delay a skipped reload
/// would otherwise have cost the operator.
#[test]
fn a_nudge_retries_a_refused_steer_without_waiting_out_the_interval() {
    let fake = Fake::start("svc-nudge-retry");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);
    let allow = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = std::sync::Arc::clone(&allow);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(GatedSteer {
                    log: std::sync::Arc::clone(&spy),
                    allow: std::sync::Arc::clone(&gate),
                }),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    while svc.status().expect("published").state != State::Ready {
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("the steer is refused, and the want remembered");

    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    let started = Instant::now();
    svc.nudge_steering(uniform1(plan_for(2)), Default::default(), true);
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "a nudge does not wait: {:?}",
        started.elapsed()
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    while svc.status().expect("published").state != State::Steered {
        assert!(
            Instant::now() < deadline,
            "the nudge must retry the steer now, not at the next interval: {:?}",
            log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        log.lock().unwrap().last().map(String::as_str),
        Some("steer")
    );
    let _ = svc.stop();
}

/// One eth4 target carrying `plan` — the uniform shape these fixtures
/// meant before targets became per-port.
fn uniform1(
    plan: packetframe_vpp_offload::steer::RuleSet,
) -> Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)> {
    vec![("eth4".into(), 0, plan)]
}

fn plan_for(count: u8) -> packetframe_vpp_offload::steer::RuleSet {
    let allow: Vec<IpPrefix> = (0..count).map(|i| fake_vpp::v4(0, i)).collect();
    packetframe_vpp_offload::steer::RuleSet::plan(
        &allow,
        &[],
        packetframe_vpp_offload::steer::McamBudget::default(),
        Default::default(),
        &[],
    )
    .expect("fits")
}

/// The canary lever, turned through the running service.
///
/// This is `Module::reconfigure`'s whole path: post a target, the loop
/// retargets and injects the event, the supervisor emits `Steer`, and
/// the answer comes back to the caller SYNCHRONOUSLY — because
/// `packetframe reconfigure` writes an OK/ERR marker an operator reads,
/// and "the rollout step succeeded" must not look like "the rollout step
/// was queued".
#[test]
fn an_operator_can_steer_and_unsteer_a_converged_service() {
    let fake = Fake::start("svc-steer");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(spy)),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready: {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect("the canary lever must turn without a restart");
    assert_eq!(
        svc.status().expect("published").state,
        State::Steered,
        "and the change is visible before the call returns, not eventually"
    );

    // Rollback: membership stays, the FIB stays synced, traffic returns
    // to the fallback tier.
    svc.apply_steering(Vec::new(), Default::default(), false, true)
        .expect("rollback");
    assert_eq!(svc.status().expect("published").state, State::Ready);

    let seen = log.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            "retarget 1 ports, 6 rules".to_string(),
            "steer".into(),
            "retarget 0 ports, 0 rules".into(),
            "unsteer".into(),
        ],
        "the target is recorded BEFORE the reconcile, or Steer installs the old rules"
    );

    svc.stop();
}

/// A steering change before convergence is refused, not queued.
///
/// A request that outlives a crash and fires against the replacement is
/// not what the operator asked for — and it is unnecessary, since a
/// replacement re-steers on its own when steering was wanted. The
/// refusal has to reach the caller, because their rollout step did not
/// happen.
#[test]
fn a_steering_change_before_convergence_is_refused() {
    let fake = Fake::start("svc-steer-early");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                // Large enough that the drain spans ticks, so the
                // request lands while the machine is still converging.
                Box::new(Mirror(
                    (0..=255u8)
                        .flat_map(|a| (0..=255u8).map(move |b| fake_vpp::v4(a, b)))
                        .collect(),
                )),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            Ok((Driver::new(), runtime, vec![Event::StartRequested]))
        }),
    )
    .expect("service starts");

    let e = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("must refuse before convergence");
    assert!(
        e.contains("not converged"),
        "must be the refusal, not the wait timing out — a timeout here would make this \
         test pass without the refusal ever running: {e}"
    );
    assert!(
        e.contains("takes effect at the next successful convergence"),
        "and it must say what happens to the config the operator just wrote: {e}"
    );

    svc.stop();
}

/// The keep-VPP restart, against a real loop: an adopted, STEERED VPP
/// resyncing a table large enough that its passes follow one another,
/// so one is nearly always in flight when a reload looks.
///
/// That is where an unchanged reload failed on hardware — fast-path's
/// `dry-run` flipped, and vpp-offload answered "AdoptedResyncing, not
/// converged". The verdict used to count only from a settled snapshot,
/// which this loop almost never offers; every look must now answer the
/// reload without waiting on the loop (skipping, or skipping and
/// nudging), because the loop itself would refuse the request untouched
/// — which the last step shows, in the loop's own words.
#[test]
fn an_adopted_resync_says_an_identical_steer_is_inert_from_every_look() {
    let fake = Fake::start("svc-adopted-inert");
    let sock = fake.path.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                // Large enough that the resync spans many passes.
                Box::new(Mirror(
                    (0..=255u8)
                        .flat_map(|a| (0..=255u8).map(move |b| fake_vpp::v4(a, b)))
                        .collect(),
                )),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: true }],
            ))
        }),
    )
    .expect("service starts");

    let mut looks = 0;
    while looks < 200 {
        let before = svc.status().expect("started").state;
        let advice = svc.resend_advice(true);
        let after = svc.status().expect("started").state;
        if before != State::AdoptedResyncing || after != State::AdoptedResyncing {
            break;
        }
        assert_ne!(
            advice,
            ResendAdvice::Send,
            "look {looks}: an adopted resync with a steered VPP must not wait on the \
             loop for an unchanged steer"
        );
        looks += 1;
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        looks >= 20,
        "the resync must last long enough to be looked at: {looks} look(s)"
    );

    // A nudge into the genuine resync returns at once and is refused by
    // the loop with nobody listening; the loop carries on.
    let started = Instant::now();
    svc.nudge_steering(uniform1(plan_for(2)), Default::default(), true);
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "a nudge does not wait: {:?}",
        started.elapsed()
    );
    std::thread::sleep(Duration::from_millis(100));
    assert!(svc.is_alive(), "the refused nudge is harmless");

    // What asking would have got: the loop's refusal, untouched.
    let e = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, false)
        .expect_err("the adopted resync refuses a steer");
    assert!(
        e.contains("AdoptedResyncing, not converged"),
        "must be the refusal, not the wait timing out: {e}"
    );

    let _ = svc.stop();
}

/// An all-off reconfigure that performs no steering action still
/// commits the staged drift scope.
///
/// `apply_steering` stages the reloaded exemptions unconditionally, and
/// on this path only a successful `unsteer` commits them — but with no
/// rules in the NIC there is no `Action::Unsteer` to run, and the
/// request clears `steer_wanted` so no later `VerifyPassed` emits a
/// `Steer` either. The scope would sit pending forever: `reconfigure`
/// returns success while the drift scan keeps judging the PREVIOUS
/// config, which is precisely the divergence the staleness machinery
/// exists to prevent.
///
/// Older than the converging-state admission that exposed it — this
/// reaches it from `Ready`.
#[test]
fn an_all_off_reconfigure_with_no_rules_still_commits_the_drift_scope() {
    struct SpyDrift(std::sync::Arc<std::sync::Mutex<usize>>);
    impl packetframe_vpp_offload::drift::DriftWatch for SpyDrift {
        fn uncovered(
            &mut self,
            _: bool,
        ) -> Result<
            packetframe_vpp_offload::drift::DriftFindings,
            packetframe_vpp_offload::drift::ScanError,
        > {
            Ok(packetframe_vpp_offload::drift::DriftFindings::default())
        }
        fn set_scope(&mut self, _scope: packetframe_vpp_offload::drift::DriftScope) {
            *self.0.lock().unwrap() += 1;
        }
    }

    let fake = Fake::start("svc-unsteer-scope");
    let sock = fake.path.clone();
    let scopes = std::sync::Arc::new(std::sync::Mutex::new(0usize));
    let spy = scopes.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(std::sync::Arc::new(std::sync::Mutex::new(
                    Vec::new(),
                )))),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            // Staging is a no-op without a scanner installed, so the
            // fixture must have one or the test cannot fail.
            runtime.drift_watch(Box::new(SpyDrift(spy)));
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready: {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let before = *scopes.lock().unwrap();

    // Nothing steered, so this emits no steering action at all.
    svc.apply_steering(
        Vec::new(),
        packetframe_vpp_offload::drift::DriftScope {
            exempts: vec![packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(192, 0, 2, 0),
                prefix_len: 24,
            }],
            ..Default::default()
        },
        false,
        true,
    )
    .expect("an all-off reconfigure is accepted");

    assert!(
        *scopes.lock().unwrap() > before,
        "the reloaded exemptions must reach the scanner, or reconfigure reported \
         success while the scan kept judging the old config"
    );

    svc.stop();
}

/// A finished drift scan's wall time reaches the published metrics.
///
/// The scan runs on its own thread and its duration crosses three
/// hand-offs — scanner to runtime, runtime status to snapshot, snapshot to
/// the rendered textfile — any of which could drop it. The scan is held
/// open by the test, so the gauge is first seen absent with no scan
/// finished, then present with at least the time it was held.
#[test]
fn a_finished_drift_scan_publishes_how_long_it_took() {
    use std::sync::mpsc;
    struct HeldDrift(mpsc::Receiver<()>);
    impl packetframe_vpp_offload::drift::DriftWatch for HeldDrift {
        fn uncovered(
            &mut self,
            _: bool,
        ) -> Result<
            packetframe_vpp_offload::drift::DriftFindings,
            packetframe_vpp_offload::drift::ScanError,
        > {
            let _ = self.0.recv();
            Ok(packetframe_vpp_offload::drift::DriftFindings::default())
        }
        fn set_scope(&mut self, _scope: packetframe_vpp_offload::drift::DriftScope) {}
    }

    let fake = Fake::start("svc-drift-ms");
    let sock = fake.path.clone();
    let (release, held) = mpsc::channel::<()>();
    let held = std::sync::Mutex::new(Some(held));

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(std::sync::Arc::new(std::sync::Mutex::new(
                    Vec::new(),
                )))),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            let rx = held.lock().unwrap().take().expect("one factory call");
            runtime.drift_watch(Box::new(HeldDrift(rx)));
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let metrics = || svc.status().map(|p| p.metrics).unwrap_or_default();
    let deadline = Instant::now() + Duration::from_secs(10);
    while svc.status().map(|p| p.state) != Some(State::Ready) {
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !metrics().contains("packetframe_vpp_drift_scan_ms"),
        "no scan has finished, so there is no duration to publish:\n{}",
        metrics()
    );

    const HELD: Duration = Duration::from_millis(150);
    std::thread::sleep(HELD);
    release.send(()).expect("the scan is waiting");

    let prefix = "packetframe_vpp_drift_scan_ms{module=\"vpp-offload\"} ";
    let deadline = Instant::now() + Duration::from_secs(10);
    let published = loop {
        if let Some(ms) = metrics()
            .lines()
            .find_map(|l| l.strip_prefix(prefix).map(|v| v.parse::<u64>().unwrap()))
        {
            break ms;
        }
        assert!(
            Instant::now() < deadline,
            "the duration never reached the metrics"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert!(
        published >= HELD.as_millis() as u64,
        "published {published} ms for a scan held {HELD:?}"
    );

    svc.stop();
}

/// A SIGHUP that did not move the lever must not divert traffic.
///
/// `steer on` in the config is not the same as the operator asking to
/// steer NOW. A port configured `steer on` that has never steered is in
/// the designed staging state — the machine never steers a first attach
/// on its own, because the canary ladder is paced by hand — so a
/// reconfigure for an unrelated reason (an added `allow-prefix`, a
/// changed global) must update the target and stop.
///
/// The assertion is that the SPY saw no steer, not merely that the call
/// returned Ok: returning Ok while quietly diverting traffic is exactly
/// the outcome under test.
#[test]
fn a_reconfigure_that_did_not_move_the_lever_does_not_steer() {
    let fake = Fake::start("svc-no-lever");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(spy)),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready: {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // `steer on` is in the config (ports is non-empty, want_steer true)
    // but the flag did not move in this reconfigure.
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, false)
        .expect("a target update is not an error");

    assert_eq!(
        svc.status().expect("published").state,
        State::Ready,
        "traffic must still be on the fallback tier"
    );
    let seen = log.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["retarget 1 ports, 6 rules".to_string()],
        "the target is updated and nothing else — a steer here would divert traffic as a \
         side effect of editing something unrelated"
    );

    // And the operator turning the lever on the very next reconfigure
    // still works, so this withholds rather than latches.
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect("the lever still turns");
    // NOT polled, deliberately: the loop publishes before it answers
    // the caller, so a returned `apply_steering` means the window
    // already shows the change. Polling here would pass just as well
    // against a loop that answered first and published a tick later,
    // which is precisely the regression an operator's
    // reconfigure-then-status sequence would hit.
    assert_eq!(svc.status().expect("published").state, State::Steered);

    svc.stop();
}

/// An allowlist change under a port that IS steering is reconciled,
/// lever or no lever.
///
/// Its traffic is diverted right now, so the rules must match the new
/// allowlist — withholding here would leave a prefix the operator just
/// removed from the allowlist still being diverted, which is the failure
/// inverted.
#[test]
fn an_allowlist_change_under_live_steering_is_always_reconciled() {
    let fake = Fake::start("svc-live-reconcile");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(spy)),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            // Adopted ALREADY steered: rules are in the NIC and traffic
            // is diverted while it converges, which is the case whose
            // reconcile must not be withheld.
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: true }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Steered {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Steered: {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // The lever did NOT move — only the allowlist did.
    log.lock().unwrap().clear();
    svc.apply_steering(uniform1(plan_for(1)), Default::default(), true, false)
        .expect("a live port must be reconciled");

    let seen = log.lock().unwrap().clone();
    assert!(
        seen.contains(&"steer".to_string()),
        "a steering port must be reconciled to the new allowlist even when the lever did \
         not move, or a withdrawn prefix keeps being diverted: {seen:?}"
    );

    svc.stop();
}

/// A table whose changes are still at the source: the mirror holds the
/// routes, and `behind` more are queued for VPP that the engine is not
/// handed — VPP installing slower than the feed delivers, as the steer
/// gate sees it.
struct Behind {
    routes: Vec<IpPrefix>,
    behind: std::sync::Arc<std::sync::atomic::AtomicU64>,
}
impl RouteSource for Behind {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {
        unreachable!("this source hands nothing over, so nothing can come back")
    }
    fn backlog(&self) -> u64 {
        self.behind.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn route_count(&self) -> u64 {
        self.routes.len() as u64
    }
    fn change_seq(&self) -> u64 {
        0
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

/// `packetframe reconfigure`'s lever, through the running service, while
/// VPP is behind the route mirror (2026-10-07): refused with the reason,
/// the ask remembered and named on the steering row — and `steer off`,
/// in the same weather, admitted. Once VPP has caught up the same lever
/// steers.
#[test]
fn a_lever_moved_while_vpp_is_behind_the_mirror_is_held_and_steer_off_is_not() {
    let fake = Fake::start("svc-first-steer-hold");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);
    let behind = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let backlog = std::sync::Arc::clone(&behind);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Behind {
                    routes: (0..6).map(|i| fake_vpp::v4(0, i)).collect(),
                    behind: backlog,
                }),
                Box::new(SpySteering(spy)),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    while svc.status().expect("published").state != State::Ready {
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    let steering_line = |s: &packetframe_vpp_offload::service::Published| {
        s.report
            .subsystems
            .iter()
            .find(|x| x.name == "steering")
            .and_then(|x| x.message.clone())
            .unwrap_or_default()
    };

    // A reload's worth arrives at the source; VPP has not taken it.
    behind.store(10_000, std::sync::atomic::Ordering::SeqCst);
    let err = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("VPP is behind the mirror");
    assert!(
        err.contains(
            "refusing to steer: VPP has not caught up with the route mirror: 10000 change(s)"
        ),
        "{err}"
    );
    assert!(err.contains("remembered"), "{err}");
    let after = svc.status().expect("published");
    let line = steering_line(&after);
    assert!(
        line.contains("intended but not in place")
            && line.contains("held: VPP behind the route mirror"),
        "{line}"
    );
    assert!(
        log.lock().unwrap().iter().all(|c| c != "steer"),
        "nothing installed: {:?}",
        log.lock().unwrap()
    );

    // The rollback lever, in the same weather: admitted, and the held ask
    // is withdrawn with it. (This double reports a configured port
    // whatever the target, so the row reads the configured staging line.)
    svc.apply_steering(Vec::new(), Default::default(), false, true)
        .expect("`steer off` is never held");
    let rolled_back = svc.status().expect("published");
    assert_eq!(rolled_back.state, State::Ready);
    let line = steering_line(&rolled_back);
    assert!(!line.contains("intended but not in place"), "{line}");

    // VPP catches up; the same lever now steers.
    behind.store(0, std::sync::atomic::Ordering::SeqCst);
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect("caught up and verified");
    assert_eq!(svc.status().expect("published").state, State::Steered);
    svc.stop();
}

/// A first steer the FIB gate refuses must leave the ask on the record,
/// so the module's own retry owns it from there.
///
/// Which gate catches an operator's lever move is an implementation
/// seam. The completeness gate refuses inside `Effects::steer`, so the
/// refusal becomes `SteerFailed` and the want survives; the FIB gate
/// refuses in `apply_steering` before anything is injected, so the
/// machine never heard of the request — same operator action, same
/// visible outcome, and one of them retried while the other waited for
/// a human (review finding, PR #160).
///
/// Asserted through the published health surface rather than by peeking
/// at the supervisor, because that is where the difference shows: the
/// designed staging state and a rollout that stalled must not print the
/// same line.
#[test]
fn a_first_steer_refused_by_the_fib_gate_is_still_remembered() {
    let fake = Fake::start("svc-fib-gate-want");
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            // Six routes into a two-route heap: four are withheld, so
            // `blocks_first_steer()` holds and the verify is incomplete.
            let engine = ConvergenceEngine::new(
                &sock,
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
                2,
                FamilyPolicy::V4Only,
                packetframe_common::config::Ipv4Prefix {
                    addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                    prefix_len: 32,
                },
            );
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SpySteering(spy)),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if svc.status().expect("published").state == State::Ready {
            break;
        }
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Before the lever, this is the designed staging state.
    let steering_line = |s: &packetframe_vpp_offload::service::Published| {
        s.report
            .subsystems
            .iter()
            .find(|x| x.name == "steering")
            .and_then(|x| x.message.clone())
            .unwrap_or_default()
    };
    let before = svc.status().expect("published");
    assert!(
        !steering_line(&before).contains("intended but not in place"),
        "nothing has been asked for yet: {}",
        steering_line(&before)
    );

    // The operator turns the lever into an incomplete table.
    let err = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("an incomplete FIB is not one to divert traffic into");
    assert!(err.contains("refusing the first steer"), "{err}");
    assert!(
        err.contains("remembered"),
        "and the answer must say the ask survives, or an operator re-runs it \
         needlessly: {err}"
    );

    // The record is what matters: `steer_intended` is the predicate the
    // retry reads, and the health line is where an operator sees it.
    let after = svc.status().expect("published");
    assert!(
        steering_line(&after).contains("intended but not in place"),
        "a refused lever move must not read as the staging state — that is the \
         distinction the retry keys on: {}",
        steering_line(&after)
    );
    assert!(
        after
            .metrics
            .contains("packetframe_vpp_steer_intended{module=\"vpp-offload\"} 1"),
        "{}",
        after.metrics
    );
    assert!(
        log.lock().unwrap().iter().all(|c| c != "steer"),
        "and nothing may have been installed: {:?}",
        log.lock().unwrap()
    );
}

/// The shadow's designed steady state, end to end: steered on one
/// member with the other member dark-and-idle — and a failure episode
/// behind it that must CLEAR.
///
/// Both halves are measured defects from the 2026-08-14 shadow chaos
/// test, not hypotheticals:
///
/// - **Severity ignored `in_use`.** A steered, verified VPP with five
///   dark-idle members read `ports UNHEALTHY` — the module's worst
///   verdict for a box forwarding everything correctly. The steer gate
///   and verify already drew the line at `DeadInterface::in_use`; the
///   status surface was the one consumer that did not.
/// - **`last-tick` never cleared.** After the storm recovered
///   unattended, `vpp-process` read healthy with zero consecutive
///   failures while `last_failures` still carried the whole storm
///   history: the release keyed on overall health returning to
///   `Healthy`, and a dark-idle member pins overall at Degraded for as
///   long as the cable is out — permanently, on this fleet. The episode
///   predicate releases on observed recovery instead.
#[test]
fn a_dark_idle_member_neither_pages_nor_pins_failure_history() {
    let fake = fake_vpp::Fake::start_behaving(
        "svc-dark-idle",
        fake_vpp::Behaviour {
            dark_extra_ports: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let spy = std::sync::Arc::clone(&log);
    let allow = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gate = std::sync::Arc::clone(&allow);

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
                vec![
                    PortAttach {
                        port: "eth4".into(),
                        pci_addr: "0002:07:00.1".into(),
                        port_id: 0,
                        num_rx_queues: 1,
                        pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                        accept_macs: vec![],
                        mtu: None,
                        vlans: vec![],
                    },
                    // The dark member: the fake reports every port after
                    // the first as admin-up but link-down, and no
                    // neighbour lives on it, so nothing can egress there.
                    PortAttach {
                        port: "eth5".into(),
                        pci_addr: "0002:07:00.2".into(),
                        port_id: 0,
                        num_rx_queues: 1,
                        pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
                        accept_macs: vec![],
                        mtu: None,
                        vlans: vec![],
                    },
                ],
                vec!["eth4".into(), "eth5".into()],
                1_000_000,
                FamilyPolicy::V4Only,
                packetframe_common::config::Ipv4Prefix {
                    addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                    prefix_len: 32,
                },
            );
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(GatedSteer {
                    log: spy,
                    allow: gate,
                }),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    // Converges to Ready despite the dark member: verify routes it
    // through the idle (non-blocking) verdict.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready; last state {:?}, report {:?}",
            s.state,
            s.report
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // Seed the failure episode: a lever move whose steer the gate
    // refuses. The refusal is remembered — `steer_intended` holds, so
    // the episode is NOT over — and stays remembered until steering
    // matches intent again.
    let err = svc
        .apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect_err("the gate is closed");
    assert!(err.contains("refusing to steer"), "{err}");
    let seeded = svc.status().expect("published");
    assert!(
        seeded
            .last_failures
            .iter()
            .any(|f| f.contains("refusing to steer")),
        "the refused steer's reason must be retained: {:?}",
        seeded.last_failures
    );

    // Recovery: the operator's retry succeeds and the module steers.
    allow.store(true, std::sync::atomic::Ordering::SeqCst);
    svc.apply_steering(uniform1(plan_for(2)), Default::default(), true, true)
        .expect("the lever turns once the gate opens");

    // The regression, both defects at once. The episode reasons must
    // clear even though the dark-idle member holds overall at Degraded
    // forever — under the old release ("wait for Healthy") this loop
    // never terminates — and the steered snapshot must read Degraded,
    // not Unhealthy, while it does.
    let deadline = Instant::now() + Duration::from_secs(10);
    let settled = loop {
        let s = svc.status().expect("published");
        if s.state == State::Steered && s.last_failures.is_empty() {
            break s;
        }
        assert!(
            Instant::now() < deadline,
            "the failure episode never cleared: state {:?}, overall {:?}, last_failures \
             {:?}",
            s.state,
            s.report.overall,
            s.last_failures
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(
        settled.report.overall,
        HealthState::Degraded,
        "steered with a dark-idle member is Degraded at most — it deliberately carries \
         nothing: {:?}",
        settled.report
    );
    let ports = settled
        .report
        .subsystems
        .iter()
        .find(|x| x.name == "ports")
        .expect("ports row");
    assert_eq!(
        ports.state,
        HealthState::Degraded,
        "{:?}",
        settled.report.subsystems
    );
    let msg = ports.message.as_deref().unwrap_or_default();
    assert!(
        msg.contains("eth5") && msg.contains("no routes use it"),
        "the row must name the dark member and say it carries nothing: {msg}"
    );
}

type Captured =
    std::sync::Arc<std::sync::Mutex<Option<packetframe_vpp_offload::ledger_record::LedgerBody>>>;

/// A converged service whose store captures a preserved ledger.
fn converged_capturing(tag: &str) -> (Fake, SupervisionService, Captured) {
    use packetframe_vpp_offload::ledger_record::LedgerBody;
    use std::sync::{Arc, Mutex};

    struct CaptureStore(Arc<Mutex<Option<LedgerBody>>>);
    impl IdentityStore for CaptureStore {
        fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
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

    let fake = Fake::start_behaving(
        tag,
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();
    let captured = Arc::new(Mutex::new(None));
    let store = captured.clone();

    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let runtime = Runtime::new(
                engine,
                Box::new(Mirror((0..6).map(|i| fake_vpp::v4(0, i)).collect())),
                Box::new(SteeringUnavailable),
                Box::new(CaptureStore(store)),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready(), "fake must answer the handshake");
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");

    let deadline = Instant::now() + Duration::from_secs(10);
    while svc.status().expect("published").state != State::Ready {
        assert!(Instant::now() < deadline, "did not reach Ready");
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = fake.drain_events();
    (fake, svc, captured)
}

/// The explicit preserving exit writes the route ledger and ends
/// supervision: the daemon's SIGTERM path calls it (through
/// `Module::exit_preserving`) just before dropping the modules, and VPP
/// stays running for the next daemon to adopt — without reading its FIB,
/// thanks to the ledger. Without this seam the ledger would be a format
/// with no writer.
#[test]
fn an_explicit_preserving_shutdown_leaves_the_ledger_and_tears_nothing_down() {
    let (fake, svc, captured) = converged_capturing("svc-preserve");

    assert!(
        svc.shutdown_preserving(),
        "the loop finished inside the budget"
    );

    let body = captured
        .lock()
        .unwrap()
        .take()
        .expect("the preserving shutdown left the route ledger");
    assert_eq!(body.entries.len(), 6);
    assert!(body.entries.iter().all(|(_, s)| s.is_some()));
    let after = fake.drain_events();
    assert!(
        !after.iter().any(|e| matches!(
            e,
            fake_vpp::Event::Route(_) | fake_vpp::Event::Neighbour { .. }
        )),
        "a preserving exit changes nothing in VPP: {after:?}"
    );
}

/// A bare drop is ambiguous — it cannot tell a process exit from a
/// caller that let go by accident — so it keeps the old contract: VPP is
/// left running AND supervised, and nothing is preserved. Ending
/// supervision here would leave VPP and its steering rules unmonitored,
/// so a death or wedge would blackhole traffic with nothing to restart it.
#[test]
fn a_bare_drop_keeps_supervising_and_preserves_nothing() {
    let (fake, svc, captured) = converged_capturing("svc-bare-drop");

    drop(svc);
    // The loop is still pinging VPP well after the drop.
    std::thread::sleep(Duration::from_millis(1_200));
    let _ = fake.drain_events();
    std::thread::sleep(Duration::from_millis(1_200));
    let after = fake.drain_events();
    assert!(
        after
            .iter()
            .any(|e| matches!(e, fake_vpp::Event::Msg(m) if m == "control_ping")),
        "supervision must survive a bare drop: {after:?}"
    );
    assert!(
        captured.lock().unwrap().is_none(),
        "a bare drop is not a shutdown; nothing is preserved"
    );
}

type Plans = Vec<(String, u32, packetframe_vpp_offload::steer::RuleSet)>;

/// The table, plus five changes outside the allowlist that never drain
/// until `released`: under the allowance, so the inbound-first gate
/// passes, and never zero, so the fresh hold keeps the load in
/// `Syncing`. Released, the source has nothing left to hand over and
/// the load completes.
struct Churning {
    table: Vec<IpPrefix>,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl Churning {
    fn released(&self) -> bool {
        self.released.load(std::sync::atomic::Ordering::SeqCst)
    }
}
impl RouteSource for Churning {
    fn requeue(&self, _: packetframe_vpp_offload::engine::SourceChanges) {}
    fn route_count(&self) -> u64 {
        self.table.len() as u64
    }
    fn change_seq(&self) -> u64 {
        1
    }
    fn backlog(&self) -> u64 {
        if self.released() {
            0
        } else {
            5
        }
    }
    fn drain_changes(&self, _: usize) -> packetframe_vpp_offload::engine::SourceChanges {
        packetframe_vpp_offload::engine::SourceChanges {
            routes: if self.released() {
                Vec::new()
            } else {
                (0..5)
                    .map(|i| (fake_vpp::v4(0, i), Some(vec![fake_vpp::nh()])))
                    .collect()
            },
            neighbours: Vec::new(),
        }
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        for p in &self.table {
            visit(*p, &[fake_vpp::nh()]);
        }
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        visit(fake_vpp::nh(), "eth4", MAC);
    }
}

/// A steering that narrows to [`inbound_targets`] while asked to, and
/// records what it installed.
///
/// [`inbound_targets`]: packetframe_vpp_offload::steer::inbound_targets
struct Narrowing {
    configured: Plans,
    inbound_only: bool,
    installed: std::sync::Arc<std::sync::Mutex<Plans>>,
    unsteers: std::sync::Arc<std::sync::Mutex<usize>>,
}
impl Narrowing {
    fn effective(&self) -> Plans {
        if self.inbound_only {
            packetframe_vpp_offload::steer::inbound_targets(&self.configured)
        } else {
            self.configured.clone()
        }
    }
}
impl packetframe_vpp_offload::runtime::Steering for Narrowing {
    fn steer(&mut self) -> Result<packetframe_vpp_offload::runtime::SteerOutcome, String> {
        *self.installed.lock().unwrap() = self.effective();
        Ok(packetframe_vpp_offload::runtime::SteerOutcome::Steered)
    }
    fn unsteer(&mut self) -> Result<(), String> {
        *self.unsteers.lock().unwrap() += 1;
        self.installed.lock().unwrap().clear();
        Ok(())
    }
    fn missing_from_nic(&self) -> Result<packetframe_vpp_offload::runtime::SteeringAudit, String> {
        Ok(packetframe_vpp_offload::runtime::SteeringAudit::clean())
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

/// One port's plan over `allow`, steering by `direction`.
fn inbound_plan_for(
    port: &str,
    allow: &[IpPrefix],
    direction: packetframe_common::config::VppSteerDirection,
) -> (String, u32, packetframe_vpp_offload::steer::RuleSet) {
    (
        port.into(),
        0,
        packetframe_vpp_offload::steer::RuleSet::plan(
            allow,
            &[],
            packetframe_vpp_offload::steer::McamBudget::default(),
            direction,
            &[[0x02, 0, 0, 0, 0, 1]],
        )
        .expect("fits"),
    )
}

/// A service with `steer-inbound-first on` and a steer wanted at start,
/// loading [`Churning`]'s table through [`Narrowing`]. Returns the fake,
/// the service, what the NIC holds and how many unsteers ran.
fn inbound_first_service(
    tag: &str,
    configured: Plans,
    released: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> (
    Fake,
    SupervisionService,
    std::sync::Arc<std::sync::Mutex<Plans>>,
    std::sync::Arc<std::sync::Mutex<usize>>,
) {
    use packetframe_common::fib::{CompletenessReport, TableCompleteness};
    use std::sync::{Arc, Mutex};

    let fake = Fake::start_behaving(
        tag,
        fake_vpp::Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let sock = fake.path.clone();
    let installed: Arc<Mutex<Plans>> = Arc::default();
    let unsteers: Arc<Mutex<usize>> = Arc::default();
    let (spy, count) = (installed.clone(), unsteers.clone());
    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let engine = ConvergenceEngine::new(
                &sock,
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
            let table: Vec<IpPrefix> = (0..32).map(|i| fake_vpp::v4(9, i)).collect();
            let n = table.len() as u64;
            let runtime = Runtime::new(
                engine,
                Box::new(Churning { table, released }),
                Box::new(Narrowing {
                    configured,
                    inbound_only: false,
                    installed: spy,
                    unsteers: count,
                }),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            let authority = Arc::new(TableCompleteness::new());
            authority.publish(CompletenessReport {
                authority_routes: n,
                mirror_routes: n,
                unsourced_routes: 0,
                at: Instant::now(),
            });
            runtime.require_table_complete(authority);
            runtime.steer_inbound_first(true);
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready());
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }, Event::SteerWantedAtStart],
            ))
        }),
    )
    .expect("service starts");
    (fake, svc, installed, unsteers)
}

fn wait_for(what: &str, done: &dyn Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A steering change under an inbound-first steer, while the load still
/// runs: refused, it would leave a prefix the operator just took out of
/// the allowlist diverted for the rest of the load. Taken instead: an
/// identical target changes nothing; a narrowed one takes the early rules
/// off and the gate steers the new target.
#[test]
fn a_steering_change_under_an_inbound_first_steer_is_taken_while_loading() {
    use packetframe_common::config::VppSteerDirection;
    use packetframe_vpp_offload::steer::inbound_targets;

    let dst = |allow: &[IpPrefix]| -> Plans {
        vec![inbound_plan_for("eth4", allow, VppSteerDirection::Dst)]
    };
    let (a, b) = (fake_vpp::v4(9, 1), fake_vpp::v4(9, 2));
    let before = dst(&[a, b]);
    let after = dst(&[a]);

    let (_fake, svc, installed, unsteers) =
        inbound_first_service("svc-inbound-retarget", before.clone(), Default::default());

    wait_for("the inbound-first steer", &|| {
        !installed.lock().unwrap().is_empty()
    });
    assert_eq!(svc.status().expect("published").state, State::Syncing);
    assert_eq!(*installed.lock().unwrap(), inbound_targets(&before));

    // The same target again: nothing to take off.
    svc.apply_steering(before.clone(), Default::default(), true, false)
        .expect("an identical target is taken");
    assert_eq!(*unsteers.lock().unwrap(), 0);

    // A prefix out of the allowlist: off at once, then the new target.
    svc.apply_steering(after.clone(), Default::default(), true, false)
        .expect("taken while loading, not refused");
    assert_eq!(*unsteers.lock().unwrap(), 1, "the early rules came off");
    wait_for("the new target steered", &|| {
        *installed.lock().unwrap() == inbound_targets(&after)
    });
    assert_eq!(svc.status().expect("published").state, State::Syncing);
    svc.stop();
}

/// Once the full verify's steer adds the other ports, the `steering` row
/// is the ordinary steered one. The inbound-first state was cleared only
/// by `restore_steer`, so the row went on reading "inbound-first: IPv4 by
/// destination steered on …; the other ports and IPv6 follow" with every
/// port steered.
#[test]
fn the_steering_row_drops_the_inbound_first_wording_after_the_full_steer() {
    use packetframe_common::config::VppSteerDirection;
    use packetframe_vpp_offload::status::SUBSYS_STEERING;
    use packetframe_vpp_offload::steer::inbound_targets;

    let allow = [fake_vpp::v4(9, 1), fake_vpp::v4(9, 2)];
    let configured: Plans = vec![
        inbound_plan_for("eth4", &allow, VppSteerDirection::Dst),
        inbound_plan_for("eth5", &allow, VppSteerDirection::Both),
    ];
    let released = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (_fake, svc, installed, _) =
        inbound_first_service("svc-inbound-full", configured.clone(), released.clone());
    let steering_row = || {
        svc.status()
            .expect("published")
            .report
            .subsystems
            .into_iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("a steering row")
    };

    // The early steer: the dst port alone, and the row says so.
    wait_for("the inbound-first steer", &|| {
        !installed.lock().unwrap().is_empty()
    });
    assert_eq!(*installed.lock().unwrap(), inbound_targets(&configured));
    assert_ne!(*installed.lock().unwrap(), configured, "eth5 waits");
    wait_for("the inbound-first row", &|| {
        steering_row()
            .message
            .is_some_and(|m| m.starts_with("inbound-first: IPv4 by destination steered on eth4"))
    });

    // The load completes, verifies, and the ordinary steer adds eth5.
    released.store(true, std::sync::atomic::Ordering::SeqCst);
    wait_for("the full steer", &|| {
        svc.status().expect("published").state == State::Steered
    });
    assert_eq!(*installed.lock().unwrap(), configured);
    let row = steering_row();
    let message = row.message.expect("a steered row is named");
    assert!(
        !message.contains("inbound-first"),
        "the full steer is in place, yet the row still reads as the early one: {message}"
    );
    assert!(
        message.starts_with("IPv4 steered"),
        "the ordinary steered wording: {message}"
    );
    assert_eq!(row.state, HealthState::Healthy, "{message}");
    svc.stop();
}
