//! The supervision service: the loop, on its own thread, with a stop
//! switch and a status window.
//!
//! `Module::attach()` cannot run the tick loop inline — `attach` must
//! return while supervision continues for the life of the attachment —
//! so this owns the thread. Everything inside is machinery that already
//! exists ([`Driver`], [`Runtime`]); the service adds exactly three
//! things: the real clock, the stop protocol, and a continuously
//! published [`HealthReport`] + metrics snapshot for
//! `health_check`/`sample_metrics` to read without touching the loop.
//!
//! ## Construction happens ON the loop thread
//!
//! [`Runtime`] is deliberately `!Send` (its two trait views share an
//! `Rc<RefCell>` core), so the service takes a **factory** and calls it
//! from inside the spawned thread. That is not a workaround; it is the
//! ownership story stated in types: the loop thread is the only thing
//! that may ever drive the runtime, and handing a built one across
//! threads would be the lie the `Rc` exists to prevent.
//!
//! ## The stop protocol
//!
//! `stop()` flips the flag; the loop then injects `StopRequested` —
//! which the supervisor turns into the full teardown ordering
//! (unsteer-if-steered → abort convergence → kill → release) — and
//! keeps ticking until the machine settles in `Stopped` or the bounded
//! patience runs out (an undead VPP can legitimately refuse to die,
//! and a detach that hangs forever on it would be worse than one that
//! reports it). The final status is published either way, so the
//! caller can see exactly what the shutdown left behind.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use packetframe_common::module::HealthReport;

use crate::driver::Driver;
use crate::runtime::Runtime;
use crate::status::{FibSync, StatusSnapshot};
use crate::supervisor::{Event, State};

/// Ceiling on any single sleep, so the stop flag is honoured promptly
/// even when the schedule would otherwise permit a long doze. This is
/// a bounded sleep, not a busy loop: at worst ~20 wakeups/second while
/// completely idle, each a flag check and nothing more.
const STOP_POLL_CAP: Duration = Duration::from_millis(50);

/// How long `stop()` waits for the teardown to settle before giving up
/// on the loop. Covers the kill path's worst honest case (SIGTERM
/// grace + bounded SIGKILL wait) with margin; past it, either the
/// machine is `Stopped` or something (an undead VPP) is refusing, and
/// the final published status says which.
const STOP_PATIENCE: Duration = Duration::from_secs(10);

/// Marker prefixed to any error meaning **a VPP may still be running and
/// holding its VF and hugepages**.
///
/// Exists so a caller can distinguish "attach failed and left nothing
/// behind" from "attach failed and may have left a live VPP holding a VF".
/// The two demand opposite handling: the first should roll back, the second
/// must NOT, because releasing a VF under a process that can still DMA
/// through it is worse than leaking it.
///
/// Two producers, and it started with only one. The pre-publish panic path
/// sets it here. But a **factory** must set it too, on any error it returns
/// after it has adopted or spawned a VPP — an adoption that fails partway
/// (an unreadable boot id, a pidfd that will not open) leaves the recorded
/// process running exactly as a panic does, and forwarding that as an
/// ordinary error let the caller roll back and unbind the VF underneath it.
/// [`may_hold_resources`] is the check; use it rather than re-spelling the
/// prefix.
pub const MAY_HOLD_RESOURCES: &str = "RESOURCES MAY BE HELD";

/// Whether an error from [`SupervisionService::start`] means resources may
/// still be held.
///
/// A function rather than leaving callers to `starts_with` by hand: the one
/// caller that must branch on this is deciding whether to unbind a VF, and
/// a check spelled slightly differently at a second call site fails open
/// into memory corruption.
pub fn may_hold_resources(e: &str) -> bool {
    e.starts_with(MAY_HOLD_RESOURCES)
}

/// Cap on distinct reasons retained for one unhealthy episode.
///
/// Enough for a cause plus a few symptoms, small enough that a backoff loop
/// cannot grow a `Vec` that is cloned into every published snapshot.
const MAX_EPISODE_REASONS: usize = 8;

/// How long `stop()` waits for the loop before returning with an
/// unfinished teardown on the record.
///
/// Sized to the `Module::detach` contract (under 1 s, SPEC.md §3.2) with
/// room for the poll granularity, NOT to the loop's internal teardown
/// budget. The distinction is the point: the loop may legitimately need
/// `STOP_PATIENCE` to outlast an undead VPP, and the caller must not be
/// blocked for it. What the caller gets instead is a snapshot that says
/// the teardown is unfinished.
///
/// **The contract this is sized against is not met on hardware, and this
/// constant is not what misses it.** `detach --all` measured **2.814 s**
/// on the shadow (2026-08-11, ONE VF, live VPP holding 1.05M routes):
/// pins came out in 1 ms, then ~2.80 s went on terminating VPP and
/// rebinding the VF and restoring hugepages — work that happens after
/// `stop()` has already returned within this budget. So `stop()` keeps
/// its 900 ms promise while the operator-visible command takes about
/// three times the published figure. Raising this would not help; the
/// cost is in VPP's exit and the resource release, and the honest
/// number is recorded in the runbook's measured table rather than
/// papered over here.
const DETACH_BUDGET: Duration = Duration::from_millis(900);

/// How long [`SupervisionService::apply_steering`] waits for the loop to
/// pick up a steering change and report what happened.
///
/// The alternative — post and return `Ok` — is what makes this worth a
/// wait at all. `packetframe reconfigure` writes an OK/ERR marker the
/// operator reads, and this is the canary lever: "the rollout step
/// succeeded" and "the rollout step was queued" must not look the same.
/// A refused MCAM insert has to come back as a failure at the moment
/// the operator is watching for one.
///
/// Sized against **one tick**, not against the poll cadence. The request
/// is picked up before the next tick, so the wait is however long the
/// tick already in progress takes — and in `Ready`/`Steered`, the only
/// states a steering change is accepted from, that is a liveness ping
/// (1.5 s budget while steered) plus a delta drain. Two seconds would
/// therefore time out on an ordinary busy tick and report a failure over
/// a change that was about to happen.
///
/// Bounded above by the CLI's own 5 s ack timeout
/// (`RECONFIGURE_TIMEOUT_MS`), which covers every module's reconfigure,
/// so this cannot simply be made generous. 3 s leaves room for
/// fast-path's reconcile alongside it. A timeout is not a lost change
/// either way: the wait withdraws the request if the loop has not taken
/// it, and says plainly which of the two happened.
pub(crate) const STEERING_BUDGET: Duration = Duration::from_secs(3);

/// How long a preserving shutdown waits for the loop to leave its route
/// ledger behind ([`crate::ledger_record`]).
///
/// The work is the tick already in progress (a steered tick's API calls
/// run under the ~1.5 s steered socket deadline), one `cli_inband` for
/// the FIB summary, and one atomic write of the record — ~11 MB at 1.1M
/// routes, `fsync`ed. Past this the process exits regardless; an
/// unfinished write leaves only a `.tmp` (the rename never ran), so the
/// next start finds no record and takes the dump path. Nothing waits on
/// this but the daemon's own exit, which systemd bounds far more loosely.
const PRESERVE_BUDGET: Duration = Duration::from_secs(5);

/// Poll granularity while waiting for the loop to answer.
const STEERING_POLL: Duration = Duration::from_millis(5);

/// How long [`SupervisionService::request_restart`] waits for the loop to
/// take an operator restart and stop the old VPP.
///
/// The tick in progress (up to a steered tick's API calls, or a resync
/// batch), the pre-flight read of the API files, the unsteer, and the
/// kill: 500 ms of SIGTERM grace plus a bounded SIGKILL wait. The fresh
/// load after it is not waited on; the event log follows it.
pub(crate) const RESTART_BUDGET: Duration = Duration::from_secs(10);

/// A steering change on its way from `Module::reconfigure` to the loop.
///
/// Carries the whole target rather than a delta. The loop applies it
/// with [`crate::runtime::Runtime::retarget`] and one supervisor event,
/// and `Action::Steer` reconciles the NIC — so there is exactly one
/// routine that decides which rules exist, and a reconfigure cannot
/// grow a second, subtly different one.
#[derive(Debug, Clone)]
pub struct SteeringRequest {
    /// Matched against the answer so a caller cannot collect the result
    /// of somebody else's request — or of its own previous one.
    seq: u64,
    /// `(PF iface, VF index, rules)` for every port now configured
    /// `steer on` — per-port rules because direction is per-port.
    pub targets: Vec<(String, u32, crate::steer::RuleSet)>,
    /// The drift tripwire's scope — the reloaded `steer-exempt` set,
    /// the diversion scope and whether the v6 half runs. It rides the
    /// steering request because it IS part of the steering config —
    /// the same directives produce both the rules and the scan's notion
    /// of what is covered, and letting them travel separately is how
    /// the watcher ended up frozen at attach. The first-steer gate reads
    /// its `exempts` too.
    pub scope: crate::drift::DriftScope,
    /// Whether traffic should be diverted once the target is in place.
    /// False is the rollback landing zone, not an error.
    pub want_steer: bool,
    /// Whether the `steer` flag itself moved in this reconfigure.
    ///
    /// The difference between "the operator just turned the lever" and
    /// "the config still says `steer on`, and this port was deliberately
    /// left unsteered". Without it, a SIGHUP for an unrelated reason —
    /// an added `allow-prefix`, a changed global — would divert traffic
    /// on every `steer on` port that had not yet been steered, because
    /// the flag is *present*. The machine never steers a first attach on
    /// its own precisely because that decision is the operator's, and a
    /// side effect of editing something else is not that decision.
    ///
    /// A port that is already steering is reconciled either way: its
    /// traffic is diverted now, so the rules must match the new
    /// allowlist whether or not the lever moved.
    pub lever_moved: bool,
    /// The config this request was planned from, when the caller has
    /// one: adopted by the loop's port watch in the same step as the
    /// target ([`crate::port_wait::PortWatch::set_config`]), so a port
    /// coming up later is planned from the config of the target the loop
    /// holds. `None` keeps the config held.
    pub cfg: Option<Arc<crate::VppOffloadConfig>>,
}

/// Builds the loop's non-`Send` pieces on the loop thread, and returns
/// the events to inject before the first tick.
///
/// `Err` is an **attach failure** — a dead API socket, a version-skewed
/// VPP, a refused adoption — surfaced synchronously by
/// [`SupervisionService::start`] rather than becoming a dead thread the
/// first health check discovers.
pub type LoopFactory = Box<dyn FnOnce() -> Result<(Driver, Runtime, Vec<Event>), String> + Send>;

/// What the loop publishes after every pass.
#[derive(Debug, Clone)]
pub struct Published {
    pub report: HealthReport,
    /// Rendered `packetframe_vpp_*` gauges, ready for the textfile
    /// exporter.
    pub metrics: String,
    /// The supervision state at publish time, for `packetframe status`.
    pub state: State,
    /// The engine's last API error, verbatim. Carried so a CRC
    /// mismatch reads as "our definitions say X, this VPP says Y"
    /// instead of a generic startup failure.
    pub api_error: Option<String>,
    /// Set when the loop ended itself: the reason supervision is over
    /// and will not resume (today: a permanently incompatible API).
    pub terminal: Option<String>,
    /// Failures collected while executing the stop transition —
    /// including a refused resource release, which produces NO event
    /// (the supervisor is already `Stopped`) and would otherwise
    /// vanish with the discarded Tick, leaving detach reporting a
    /// clean stop over still-held VFs.
    pub teardown_failures: Vec<String>,
    /// The teardown declined to release resources (unsteer failed or
    /// the process survived); they are deliberately still held.
    pub resources_leaked: bool,
    /// Why the last failure happened — a missing VPP binary, a refused
    /// device attach, a broken resync, a refused steer. The supervisor
    /// only counts these ("restarting after N failures"); the actionable
    /// reason lives here and nowhere else.
    ///
    /// **Retained until recovery**, not just for the tick that produced
    /// it. Failures are followed by backoff ticks with empty outcomes, so
    /// republishing each tick verbatim cleared this within ~50 ms while
    /// the service stayed in the same failed state for seconds — an
    /// operator polling status would essentially always miss it. Cleared
    /// when `crate::status::StatusSnapshot::failure_episode_over`
    /// observes recovery: a verified-healthy cycle (zero consecutive
    /// failures in `Ready`/`Steered`, passing verify, answering API)
    /// with steering matching intent and no live fault retained on its
    /// own row. Deliberately NOT "when health returns to `Healthy`",
    /// which this clause used to say and the code used to do: a
    /// dark-idle member port keeps the module honestly Degraded for as
    /// long as the cable is out — permanently, on the primary — and
    /// keying the clear on `Healthy` retained the full failure history
    /// of a long-recovered storm forever (measured on the shadow,
    /// 2026-08-14).
    ///
    /// Covers failures from injected events too (a `VerifyPassed` whose
    /// `Steer` was refused, a `VerifyFailed` whose teardown failed);
    /// those run synchronously inside the injection and can never appear
    /// in an ordinary tick's outcome.
    pub last_failures: Vec<String>,
    /// The runtime could not persist something it observed. Not fatal
    /// to convergence by design — but it means the next daemon restart
    /// will refuse adoption, so it degrades health rather than passing
    /// silently.
    pub store_error: Option<String>,
    /// Whether re-sending the steering request the loop already holds
    /// would change anything. See [`ResendVerdict`].
    pub resend: ResendVerdict,
}

/// Whether sending the loop the steering request it ALREADY holds would
/// change anything.
///
/// Observed at every publish from the two predicates `apply_steering`
/// branches on — the lifecycle state and `steer_intended` — so
/// `Module::reconfigure` can answer a reload that changes no steering
/// input without a round trip. The round trip is the failure being
/// avoided, twice over on hardware: a reload that edited only fast-path's
/// section failed on a request that asked the loop for nothing — once
/// timing out behind a fresh 1.09M-route convergence tick, and once
/// (keep-VPP restart, fast-path `dry-run on → off`) answered "vpp-offload
/// is AdoptedResyncing, not converged", recorded as `reconfigure_failed`
/// for a module whose configuration had not changed.
///
/// "Already holds" is the caller's half, and it rests on one fact: the
/// loop's target moves only through `apply_steering`, the sole caller of
/// `Runtime::retarget`. So a request equal to the last one that returned
/// `Ok` — or to what attach built the runtime with — is the one the loop
/// has. Any `Err` leaves the caller not knowing which target the loop
/// holds (the refusals after `retarget` keep the new one), so the caller
/// forgets and the next request goes through.
///
/// This is the loop's half: a re-send goes to the loop only where it is
/// an operator LEVER — where `apply_steering` would admit it and something
/// is steered or wanted, so it would act:
///
/// - **A steer, from `Ready`/`Steered`, with something steered or
///   wanted.** From `Ready` with a want recorded it asks immediately
///   instead of waiting out [`crate::driver::STEER_RETRY_EVERY`]. From
///   `Steered` it is the runbook's repair for rules a provisioning push
///   deleted, and the audit that would say whether any are missing can be
///   up to 30 s old, so no snapshot can vouch that the reconcile would be
///   a no-op.
/// - **A removal, from a state with a VPP to take it off (converging or
///   converged), with something steered or wanted.** It retires the want
///   and takes the rules out — the rollback's retry, admitted
///   mid-convergence precisely so a deferral cannot strand traffic on VPP
///   ([`State::accepts_steering_removal`]).
///
/// Everywhere else an identical request asks the loop for nothing:
///
/// - **Nothing steered or wanted.** A steer takes the staging path, a
///   removal has nothing to remove and no want to retire.
/// - **A state that would refuse it.** A steer outside `Ready`/`Steered`,
///   or a removal with no VPP to remove it from, is refused untouched —
///   and what that refusal promises (the configuration takes effect at
///   the next convergence) is already true of a target the loop holds.
///   Refusing a reload that changed nothing, on those grounds, reports a
///   failure about a change nobody made.
///
/// A snapshot is the state as of the last completed pass, and a pass in
/// flight may already have moved on — `Driver::apply` changes the state
/// and the want BEFORE it runs a steer that can take a while and then fail
/// (an adopted convergence publishes `Verifying`, enters `Ready` and
/// starts its automatic steer inside one pass). The two ways a re-send is
/// inert differ in whether that matters:
///
/// - **Nothing steered or wanted** holds from any snapshot. No pass sets a
///   want or steers on its own from there — every arm that does needs one
///   already set, an operator request, or attach-time inheritance — and
///   operator requests arrive only through the serial reconfigure path.
/// - **A state that would refuse it** is only as current as the snapshot.
///   From a SETTLED one — published by a pass that has finished, with no
///   new one begun — a request placed now is taken before the next tick,
///   against exactly that state, so it would be refused untouched. From
///   one a pass may be moving past, the loop may already be in `Ready`
///   with a want, where the identical request is the advertised immediate
///   retry. The reload still answers `Ok` — failing it was the hardware
///   bug, and an adopted resync's passes follow one another so closely
///   that a settled look is rare — but the caller also NUDGES the loop
///   ([`ResendAdvice::SkipAndNudge`]), so a retry that is due happens now
///   rather than [`crate::driver::STEER_RETRY_EVERY`] later.
///
/// `Default` answers "not inert": the safe verdict for a snapshot the
/// loop did not observe.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResendVerdict {
    at_rest: bool,
    steer_refused: bool,
    removal_refused: bool,
}

impl ResendVerdict {
    pub fn observe(state: State, steer_intended: bool) -> Self {
        Self {
            at_rest: !steer_intended,
            steer_refused: !state.accepts_steering_changes(),
            removal_refused: !state.accepts_steering_removal(),
        }
    }

    /// For a request whose `want_steer` is this.
    pub fn inert(self, want_steer: bool) -> bool {
        self.at_rest || self.refused(want_steer)
    }

    /// Whether the inert verdict rests on the lifecycle state alone —
    /// the half a pass in flight can overturn.
    pub fn state_dependent(self, want_steer: bool) -> bool {
        !self.at_rest && self.refused(want_steer)
    }

    fn refused(self, want_steer: bool) -> bool {
        if want_steer {
            self.steer_refused
        } else {
            self.removal_refused
        }
    }
}

/// What a reload whose steering inputs equal the loop's should do with
/// them. See [`ResendVerdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResendAdvice {
    /// A re-send would act (the repair, the "ask now" retry, the
    /// rollback's retry): send it and wait for the loop's answer.
    Send,
    /// A re-send would ask the loop for nothing: answer without it.
    Skip,
    /// Answer without the loop, and post the identical request without
    /// waiting ([`SupervisionService::nudge_steering`]): the snapshot that
    /// says the loop would refuse it may be stale.
    SkipAndNudge,
}

/// Every request a test stand-in loop took, as `(want_steer, admitted)`.
#[cfg(test)]
pub(crate) type TakenLog = Arc<Mutex<Vec<(bool, bool)>>>;

/// Shared between the loop and the module.
struct Shared {
    stop: AtomicBool,
    /// A preserving exit: leave VPP exactly as it is, write the route
    /// ledger for the next daemon, and end the loop WITHOUT the stop
    /// transition. Set only by
    /// [`SupervisionService::shutdown_preserving`] — never by a drop.
    preserve: AtomicBool,
    latest: Mutex<Option<Published>>,
    /// A steering change waiting to be applied. At most one: a second
    /// request supersedes the first, which is right — both describe the
    /// complete target, and the newer one is the config that is now on
    /// disk. The superseded caller learns it was superseded rather than
    /// waiting out its budget for an answer that will never come.
    steering_request: Mutex<Option<SteeringRequest>>,
    /// What the loop made of request `seq`.
    steering_result: Mutex<Option<(u64, Result<(), String>)>>,
    /// The inputs of the last plan the loop took on its own for a port
    /// that came up ([`crate::port_wait`]), until the module reads them
    /// ([`SupervisionService::take_auto_steering`]). Cleared when the
    /// loop takes an operator's request, which supersedes it.
    auto_steering: Mutex<Option<crate::SteeringInputs>>,
    /// Hands out request sequence numbers.
    steering_seq: AtomicU64,
    /// Odd while a loop pass is between its first possible state change
    /// and its publish — a seqlock over `latest`, read by
    /// [`SupervisionService::resend_advice`].
    pass_seq: AtomicU64,
    /// An operator restart waiting for the loop: `(seq, request id)`.
    /// At most one, like the steering slot.
    restart_request: Mutex<Option<(u64, String)>>,
    /// What the loop made of restart `seq`.
    restart_result: Mutex<Option<(u64, Result<String, String>)>>,
    restart_seq: AtomicU64,
}

impl Shared {
    fn new(latest: Option<Published>, pass_seq: u64) -> Self {
        Self {
            stop: AtomicBool::new(false),
            preserve: AtomicBool::new(false),
            latest: Mutex::new(latest),
            steering_request: Mutex::new(None),
            steering_result: Mutex::new(None),
            auto_steering: Mutex::new(None),
            steering_seq: AtomicU64::new(0),
            pass_seq: AtomicU64::new(pass_seq),
            restart_request: Mutex::new(None),
            restart_result: Mutex::new(None),
            restart_seq: AtomicU64::new(0),
        }
    }
}

/// The one place a shutdown that did not complete is turned into a snapshot.
///
/// Three callers now — the detach-budget timeout, a panicked loop, and a
/// background teardown that panics after `stop()` has already returned — and
/// they had started to diverge at two. All three need the same three things:
/// the reason on `teardown_failures`, `resources_leaked` set because nothing
/// confirmed a release, and the health snapshot corrected.
///
/// The correction matters as much as the reason. The rest of the snapshot
/// comes from the last ORDINARY publish, which may well say `Ready`/Healthy —
/// true when it was published, not true now — so returning it unchanged
/// advertised a healthy dataplane alongside "teardown unfinished, resources
/// may be held", in one object. Metrics are CLEARED rather than adjusted:
/// they were rendered from a snapshot that no longer describes anything, and
/// rewriting gauge lines by string surgery would be a second, divergent
/// renderer. No data beats stale data that reads as healthy.
///
/// A free function because `PendingTeardown` needs it too and does not own a
/// `SupervisionService`; making it a method is what made the pending path
/// grow its own, absent, version of this correction.
fn incomplete_teardown(last: Option<Published>, why: String) -> Published {
    // `status()` is `Some` for any started service — `start` blocks on
    // the first publish — so the fallback is unreachable in practice
    // and is written as a real snapshot rather than a `?` that would
    // silently discard the reason.
    let mut last = last.unwrap_or_else(|| Published {
        report: HealthReport::healthy(),
        metrics: String::new(),
        state: State::Stopped,
        api_error: None,
        terminal: None,
        teardown_failures: Vec::new(),
        resources_leaked: false,
        last_failures: Vec::new(),
        store_error: None,
        resend: ResendVerdict::default(),
    });
    last.report.overall = packetframe_common::module::HealthState::Unhealthy;
    // The verdict came from the same ordinary publish, and a machine that
    // may be anywhere vouches for nothing.
    last.resend = ResendVerdict::default();
    last.report
        .subsystems
        .push(packetframe_common::module::SubsystemHealth {
            name: "supervision".into(),
            state: packetframe_common::module::HealthState::Unhealthy,
            message: Some(why.clone()),
            last_success_age_seconds: None,
        });
    last.teardown_failures.push(why);
    last.resources_leaked = true;
    last.metrics.clear();
    // `state` is deliberately LEFT as the last observed one, and this
    // note exists because leaving it unremarked is what made the
    // metrics case a review finding.
    //
    // It cannot be corrected truthfully: the machine may be anywhere,
    // `Stopped` would claim a completed teardown that did not happen,
    // and there is no `Unknown` variant to reach for. So it stays a
    // factual record of the last publish — with `report.overall` now
    // `Unhealthy` and a named subsystem saying why, which is what a
    // reader consults. If a consumer is ever added that keys on `state`
    // rather than on the report, this is the line it will need.
    last
}

/// A teardown that outlived the detach budget, and the way to watch it.
///
/// `stop()` returns one of these instead of simply dropping the thread
/// handle. It has to: the timeout message tells the operator to check
/// `packetframe status`, and without this the background thread became the
/// only owner of the shared status window — so its eventual final publish,
/// including whether `ReleaseResources` finally succeeded or exactly which
/// VF refused to unbind, went somewhere nobody could read and was destroyed
/// when the thread exited. A promise of information with no channel behind
/// it is the defect this file has produced repeatedly; this one promised it
/// to an operator rather than to a caller.
pub struct PendingTeardown {
    shared: Arc<Shared>,
    thread: JoinHandle<()>,
}

impl PendingTeardown {
    /// The most recent snapshot the loop published, including the final one
    /// once it settles. Poll while [`Self::is_finished`] is false.
    pub fn status(&self) -> Option<Published> {
        self.shared.latest.lock().expect("status lock").clone()
    }

    /// Whether the loop has stopped running. **Not** the same as "the
    /// result is trustworthy": a thread that panicked is also finished, and
    /// published nothing after it. [`Self::settle`] is the authoritative
    /// end.
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Join the background teardown and return its FINAL snapshot.
    ///
    /// The panic case is why this exists. `is_finished()` goes true for a
    /// panicked thread just as it does for a clean one, and a panicked
    /// thread publishes nothing further — so a caller polling `status()`
    /// would take the last ordinary snapshot as the promised final result,
    /// which is the same "a panic reads as a clean stop" defect `stop()`
    /// already fixes on its own path. Same reason, same report: this routes
    /// through the one `incomplete_teardown`.
    ///
    /// Blocks until the loop exits. It is already bounded by
    /// `STOP_PATIENCE` on its own side, so this cannot wait indefinitely on
    /// anything the loop can control.
    pub fn settle(self) -> Published {
        // Read AFTER the join, not before. The loop is still running when
        // `settle` is called in the case that matters — that is the whole
        // point of the handle — and it publishes its real final status
        // during the join: whether the release finally succeeded, which VF
        // refused to unbind. A pre-join read returned the timeout snapshot
        // instead and threw that away, which is the same "promise the final
        // word, deliver a stale one" defect this handle was added to fix.
        let joined = self.thread.join();
        let last = self.shared.latest.lock().expect("status lock").clone();
        match joined {
            Ok(()) => last.unwrap_or_else(|| {
                incomplete_teardown(
                    None,
                    "the supervision loop finished without publishing a final status".into(),
                )
            }),
            Err(_) => incomplete_teardown(
                last,
                "the background teardown PANICKED after detach returned; VPP may still be \
                 running and holding its VF and hugepages — check `ip link show`, the state \
                 file and the log, and run `packetframe detach --all` before re-attaching"
                    .to_string(),
            ),
        }
    }
}

/// What `stop()` observed.
///
/// A struct rather than an enum because most callers only want
/// `published`; `pending` is `Some` exactly when the loop was still working
/// when the detach budget expired, and making it a field is what turns
/// dropping it into a deliberate act rather than an accident.
pub struct StopReport {
    /// What to report now.
    pub published: Option<Published>,
    /// `Some` when the teardown is still running in the background.
    pub pending: Option<PendingTeardown>,
}

/// Handle to a running supervision loop.
pub struct SupervisionService {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl SupervisionService {
    /// Spawn the loop. `factory` runs on the new thread and builds the
    /// non-`Send` pieces there; `initial` is injected before the first
    /// tick (a `StartRequested`, or `Adopted { steered }` when the
    /// attach wiring adopted a process — in which case it MUST also
    /// have called `Runtime::adopt_process` inside the factory).
    ///
    /// `module` labels the published metrics.
    /// Blocks until the loop has published its first snapshot, so a
    /// successful return GUARANTEES `status()` is `Some` — and a
    /// factory that dies (bad socket, failed adoption) surfaces here,
    /// synchronously, as the attach failure it is, rather than as a
    /// mysteriously dead thread discovered on the first health check.
    pub fn start(module: &'static str, factory: LoopFactory) -> Result<Self, String> {
        let shared = Arc::new(Shared::new(None, 0));
        let looped = Arc::clone(&shared);
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
        let thread = std::thread::Builder::new()
            .name("vpp-supervision".into())
            .spawn(move || run_loop(module, factory, &looped, ready_tx))
            .map_err(|e| format!("spawning the supervision thread: {e}"))?;
        // Three outcomes, all reported synchronously as the attach
        // failures they are: the factory returned an error (a dead API
        // socket, a version-skewed VPP), the factory panicked (dropped
        // sender → RecvError), or it succeeded and published.
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                shared,
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                // A panic BEFORE the first publish, which is the twin of
                // the post-publish one `stop()` handles — and it was left
                // uncovered when that one was fixed.
                //
                // There is nothing to tear down from here and no snapshot
                // to correct: the thread unwound, and unwinding dropped
                // `Runtime`, which drops the VPP process handle WITHOUT
                // terminating the process. So if the factory had already
                // adopted (or the initial injection had already spawned) a
                // VPP, it is still running, still holding its VF and
                // hugepages, and nothing left in this address space can
                // reach it. The only remedy is telling the operator, in
                // words that say what to do.
                //
                // `MAY_HOLD_RESOURCES` is a marker the caller can
                // match on: `bring_up`'s rollback must NOT release VFs and
                // hugepages after this, because releasing them under a live
                // VPP is the DMA hazard the whole `MustLeak` path exists to
                // avoid.
                Err(format!(
                    "{MAY_HOLD_RESOURCES}: the supervision loop panicked before \
                     publishing its first status (see the log). If it had already adopted \
                     or started VPP, that process is STILL RUNNING and still holds its VF \
                     and hugepages — nothing here can reach it any more. Run `packetframe \
                     detach --all` and check `ip link show` and the state file before \
                     re-attaching."
                ))
            }
        }
    }

    /// The most recent snapshot, if the loop has completed a pass.
    pub fn status(&self) -> Option<Published> {
        self.shared.latest.lock().expect("status lock").clone()
    }

    /// Request shutdown and wait for the loop to finish its teardown.
    ///
    /// Consumes the handle: there is nothing meaningful to do with a
    /// service after stopping it except read the final status, which
    /// is returned.
    pub fn stop(mut self) -> StopReport {
        self.shared.stop.store(true, Ordering::SeqCst);
        let Some(t) = self.thread.take() else {
            return StopReport {
                published: self.status(),
                pending: None,
            };
        };
        // Bounded and interruptible, NOT `join()`, and bounded by the
        // CONTRACT rather than by this module's convenience.
        //
        // An unconditional join cannot observe any deadline until the tick
        // in progress returns — and a tick can legitimately sit in a
        // synchronous API call for a full `SYNC_PING_BUDGET` (10 s
        // unsteered), with verification issuing several in a row. So the
        // honest worst case was ~20 s with no ceiling.
        //
        // The first fix bounded it at `STOP_PATIENCE` (10 s), which was
        // still wrong for a reason worth naming: `Module::detach` is
        // documented to complete in under a second, and 10 s is an order of
        // magnitude past it. Choosing the loop's internal budget as the
        // caller's bound was picking whichever of two contradicting
        // documents suited the code.
        //
        // Waiting for the whole teardown inside a second is genuinely
        // impossible here — the kill path alone budgets 500 ms of SIGTERM
        // grace plus a bounded SIGKILL wait, and VFIO/DMA can defeat
        // SIGKILL entirely. But *returning* inside a second is not: the
        // loop keeps its own `STOP_PATIENCE` and finishes the teardown in
        // the background, and the state file is what lets a later
        // `detach --all` complete anything left. So this waits only for the
        // fast path — the overwhelmingly common case, where nothing is
        // wedged and the loop settles in milliseconds — and past that
        // reports an unfinished teardown rather than blocking the loader.
        let deadline = Instant::now() + DETACH_BUDGET;
        while !t.is_finished() && Instant::now() < deadline {
            std::thread::sleep(STOP_POLL_CAP);
        }
        if !t.is_finished() {
            // Deliberately NOT joined. The thread is left to finish its own
            // teardown under `STOP_PATIENCE`, but the caller is told,
            // because a detach that reports success over a teardown still
            // in flight is exactly the lie `teardown_failures` exists to
            // prevent.
            //
            let corrected = incomplete_teardown(
                self.status(),
                format!(
                    "the supervision loop was still working after {} ms and was not waited on \
                 further; VPP and its resources may still be held — it continues tearing \
                 down in the background, but check `packetframe status` and the state file \
                 before re-attaching",
                    DETACH_BUDGET.as_millis()
                ),
            );
            // Written INTO the shared window, not just returned. The
            // correction existed only in the returned value, so a caller
            // polling `PendingTeardown::status()` — which is what the
            // message tells the operator to do — kept reading the stale
            // `Ready`/Healthy snapshot for the rest of `STOP_PATIENCE`. One
            // window, one truth.
            *self.shared.latest.lock().expect("status lock") = Some(corrected.clone());
            // The thread keeps its own `Arc<Shared>`, so handing the caller
            // one keeps the eventual final publish reachable.
            return StopReport {
                published: Some(corrected),
                pending: Some(PendingTeardown {
                    shared: Arc::clone(&self.shared),
                    thread: t,
                }),
            };
        }
        // A panic is NOT a clean stop, and discarding the join error made
        // it look like one. `is_finished()` is true for a panicked thread,
        // so this path was reached with the last snapshot possibly saying
        // `Ready`/Healthy — while the stop transition never ran at all.
        // Dropping `Runtime` drops the process handle; it does not
        // terminate VPP. So the process and its VF can still be live while
        // `stop()` reports success.
        //
        // The panic payload itself is not propagated as a second panic
        // here: the thread already printed it, and the caller needs a
        // status, not an unwind.
        let published = match t.join() {
            Ok(()) => self.status(),
            Err(_) => Some(incomplete_teardown(
                self.status(),
                "the supervision loop PANICKED; the stop transition never ran, so VPP may \
                 still be running and holding its VF and hugepages — check `ip link show`, \
                 the state file and the log, and run `packetframe detach --all` before \
                 re-attaching"
                    .to_string(),
            )),
        };
        // Settled — the loop is gone, so there is nothing left to watch.
        StopReport {
            published,
            pending: None,
        }
    }

    /// Place a steering request in the loop's slot and return its
    /// sequence number, without waiting for the answer.
    fn post_steering(
        &self,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
        lever_moved: bool,
        cfg: Option<Arc<crate::VppOffloadConfig>>,
    ) -> u64 {
        // Sequence first, so the request that lands in the slot is
        // always the one whose number its caller then waits for.
        let seq = self.shared.steering_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let displaced = self
            .shared
            .steering_request
            .lock()
            .expect("steering lock")
            .replace(SteeringRequest {
                seq,
                targets,
                scope,
                want_steer,
                lever_moved,
                cfg,
            });
        // A request still sitting in the slot never ran, and now never
        // will — the slot holds one, and this call just took it. Answer
        // it here or its caller waits out the whole budget for a verdict
        // nobody will ever publish.
        //
        // Answered at the displacement rather than inferred by the
        // waiter, which is what the first version did: it peeked at the
        // slot and treated a higher sequence as proof of being
        // superseded. That is wrong in the case that matters — the loop
        // may have taken request A and be applying it right now, so a
        // newly-arrived B makes A's waiter report "replaced before it
        // was applied" about a change that DID happen. State recorded
        // from a request rather than from an observation, in the
        // machinery built to avoid exactly that.
        //
        // From the loader this displaces only a nudge — SIGHUP handling
        // is serial, each `reconfigure` blocks for its answer, and a
        // nudge's answer has no reader — so it is about the seam being
        // honest rather than about a live race.
        if let Some(older) = displaced {
            *self.shared.steering_result.lock().expect("steering lock") = Some((
                older.seq,
                Err(
                    "a newer configuration change replaced this one before the supervision \
                     loop saw it; re-run `packetframe reconfigure` to see where the newer \
                     one landed"
                        .into(),
                ),
            ));
        }
        seq
    }

    /// Post the steering request the loop already holds and return at
    /// once — [`ResendAdvice::SkipAndNudge`]'s second half.
    ///
    /// The loop applies it as it would any request, so where a steer
    /// retry is due (`Ready` with a want) it happens now, and where the
    /// state refuses it the refusal is published for a sequence nobody is
    /// waiting on. Never a lever move: it re-sends the same inputs, so it
    /// can do nothing a plain `reconfigure` of an unchanged config could
    /// not.
    pub fn nudge_steering(
        &self,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
    ) {
        self.post_steering(targets, scope, want_steer, false, None);
    }

    /// [`Self::nudge_steering`], carrying the config the inputs were
    /// planned from ([`SteeringRequest::cfg`]).
    pub fn nudge_steering_for(
        &self,
        cfg: Arc<crate::VppOffloadConfig>,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
    ) {
        self.post_steering(targets, scope, want_steer, false, Some(cfg));
    }

    /// The inputs of a plan the loop took on its own for a port that came
    /// up, since the last call: the steering the loop now holds, for the
    /// module's record of it ([`crate::bringup::Attached::held_steering`]).
    pub fn take_auto_steering(&self) -> Option<crate::SteeringInputs> {
        self.shared
            .auto_steering
            .lock()
            .expect("steering lock")
            .take()
    }

    /// Hand the loop a new steering target and wait for its verdict.
    ///
    /// Synchronous on purpose — see [`STEERING_BUDGET`]. Returns `Err`
    /// when the loop refused the change (not converged, the FIB is
    /// incomplete, an MCAM insert failed), when a newer request
    /// superseded this one, or when the loop did not answer in time. In
    /// every one of those cases the operator's rollout step did NOT
    /// happen, which is what they need to know.
    pub fn apply_steering(
        &self,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
        lever_moved: bool,
    ) -> Result<(), String> {
        self.apply_steering_with(None, targets, scope, want_steer, lever_moved)
    }

    /// [`Self::apply_steering`], carrying the config the target was
    /// planned from ([`SteeringRequest::cfg`]).
    pub fn apply_steering_for(
        &self,
        cfg: Arc<crate::VppOffloadConfig>,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
        lever_moved: bool,
    ) -> Result<(), String> {
        self.apply_steering_with(Some(cfg), targets, scope, want_steer, lever_moved)
    }

    fn apply_steering_with(
        &self,
        cfg: Option<Arc<crate::VppOffloadConfig>>,
        targets: Vec<(String, u32, crate::steer::RuleSet)>,
        scope: crate::drift::DriftScope,
        want_steer: bool,
        lever_moved: bool,
    ) -> Result<(), String> {
        let seq = self.post_steering(targets, scope, want_steer, lever_moved, cfg);
        let deadline = Instant::now() + STEERING_BUDGET;
        loop {
            if let Some((answered, outcome)) = self
                .shared
                .steering_result
                .lock()
                .expect("steering lock")
                .clone()
            {
                if answered == seq {
                    return outcome;
                }
            }
            if Instant::now() >= deadline {
                // WITHDRAW it, if the loop has not taken it yet.
                //
                // Leaving it in the slot is how "the change was NOT
                // applied" becomes a lie: the loop takes whatever is
                // there on its next free iteration, so a rollback
                // reported as failed would quietly take effect afterwards
                // — and publish its verdict where this caller is no
                // longer listening. An operator who has just been told
                // their `steer off` failed will do something else about
                // it; the change must not also happen.
                let withdrawn = {
                    let mut slot = self.shared.steering_request.lock().expect("steering lock");
                    let ours = slot.as_ref().is_some_and(|r| r.seq == seq);
                    if ours {
                        *slot = None;
                    }
                    ours
                };
                if !withdrawn {
                    // The loop has it, so it is genuinely in flight and
                    // cannot be recalled. One last look for the verdict —
                    // it may have landed between the poll and now, and
                    // reporting a timeout over a published answer would
                    // be the same lie in the other direction.
                    if let Some((answered, outcome)) = self
                        .shared
                        .steering_result
                        .lock()
                        .expect("steering lock")
                        .clone()
                    {
                        if answered == seq {
                            return outcome;
                        }
                    }
                    return Err(format!(
                        "the supervision loop took the steering change but had not finished it \
                         within {STEERING_BUDGET:?}, so it MAY still take effect. \
                         `packetframe status` reports what the module is doing; re-run once it \
                         settles."
                    ));
                }
                return Err(format!(
                    "the supervision loop did not pick up the steering change within \
                     {STEERING_BUDGET:?} — it is busy or wedged. The steering change was \
                     withdrawn and NOT applied; `packetframe status` reports what the module is \
                     doing."
                ));
            }
            std::thread::sleep(STEERING_POLL);
        }
    }

    /// Ask the loop to replace the running VPP with a fresh process
    /// (`packetframe vpp restart`) and wait until the old one is stopped.
    ///
    /// `Ok` says steering is down and the old VPP gone, and what follows
    /// (or that the loop is still inside the request: then the events say
    /// how it ended);
    /// the fresh load is not waited on — the event log records its
    /// milestones under `id`. `Err` says nothing was changed (a refusal:
    /// no VPP to replace, an installed package whose API we cannot speak,
    /// a refused unsteer), or that the loop did not take the request in
    /// time, in which case it was withdrawn.
    pub fn request_restart(&self, id: &str) -> Result<String, String> {
        if !self.is_alive() {
            return Err("vpp-offload's supervision has ended; there is no VPP to replace".into());
        }
        let seq = self.shared.restart_seq.fetch_add(1, Ordering::SeqCst) + 1;
        let displaced = self
            .shared
            .restart_request
            .lock()
            .expect("restart lock")
            .replace((seq, id.to_string()));
        if let Some((older, _)) = displaced {
            *self.shared.restart_result.lock().expect("restart lock") = Some((
                older,
                Err("a newer restart request replaced this one before the loop saw it".into()),
            ));
        }
        let deadline = Instant::now() + RESTART_BUDGET;
        loop {
            let answer = self
                .shared
                .restart_result
                .lock()
                .expect("restart lock")
                .clone();
            if let Some((answered, outcome)) = answer {
                if answered == seq {
                    return outcome;
                }
            }
            if Instant::now() >= deadline {
                let withdrawn = {
                    let mut slot = self.shared.restart_request.lock().expect("restart lock");
                    let ours = slot.as_ref().is_some_and(|(s, _)| *s == seq);
                    if ours {
                        *slot = None;
                    }
                    ours
                };
                if withdrawn {
                    return Err(format!(
                        "the supervision loop did not pick up the restart within \
                         {RESTART_BUDGET:?}; it was withdrawn and nothing was changed. \
                         `packetframe status` reports what the module is doing"
                    ));
                }
                let answer = self
                    .shared
                    .restart_result
                    .lock()
                    .expect("restart lock")
                    .clone();
                if let Some((answered, outcome)) = answer {
                    if answered == seq {
                        return outcome;
                    }
                }
                // Taken and not yet answered: the loop is inside it, and
                // finishes it — refusals are decided before the teardown,
                // in the same synchronous step, so all that is unknown is
                // which. The events say.
                return Ok(format!(
                    "the supervision loop took the restart and had not finished stopping the \
                     old VPP after {RESTART_BUDGET:?}; it goes ahead unless refused, and \
                     `packetframe events` records which under request {id}"
                ));
            }
            std::thread::sleep(STEERING_POLL);
        }
    }

    /// What to do with a re-send of the steering request the loop holds
    /// — the loop's own [`ResendVerdict`], read so it is trusted no
    /// further than it deserves.
    ///
    /// A dead loop can act on nothing, so asking it could only time out:
    /// the request would sit in a slot no thread reads until
    /// [`STEERING_BUDGET`] ran out. That supervision has stopped is
    /// `health_check`'s to report, not an unchanged reload's.
    ///
    /// The state-dependent half needs a snapshot no pass has moved past,
    /// so `latest` is read between two loads of the pass counter — even
    /// and unchanged means no pass was running on either side of the read.
    pub fn resend_advice(&self, want_steer: bool) -> ResendAdvice {
        if !self.is_alive() {
            return ResendAdvice::Skip;
        }
        let before = self.shared.pass_seq.load(Ordering::SeqCst);
        let Some(p) = self.status() else {
            return ResendAdvice::Send;
        };
        let settled =
            before.is_multiple_of(2) && self.shared.pass_seq.load(Ordering::SeqCst) == before;
        if !p.resend.inert(want_steer) {
            ResendAdvice::Send
        } else if p.resend.state_dependent(want_steer) && !settled {
            ResendAdvice::SkipAndNudge
        } else {
            ResendAdvice::Skip
        }
    }

    /// Stand in for the loop taking a plan on its own for a port that
    /// came up.
    #[cfg(test)]
    pub(crate) fn auto_steered_for_test(&self, inputs: crate::SteeringInputs) {
        *self.shared.auto_steering.lock().expect("steering lock") = Some(inputs);
    }

    /// How many steering requests have been posted to this service —
    /// whether a reload asked the loop at all, as a count rather than as
    /// a timing.
    #[cfg(test)]
    pub(crate) fn requests_for_test(&self) -> u64 {
        self.shared.steering_seq.load(Ordering::SeqCst)
    }

    /// A service whose loop is alive and never picks up a steering
    /// request — the busy tick, held forever. It publishes `published`
    /// once and exits on `stop`.
    #[cfg(test)]
    pub(crate) fn wedged_for_test(published: Published) -> Self {
        Self::stub_for_test(published, false, None).0
    }

    /// A service whose loop answers every steering request at once, as
    /// `apply_steering`'s admission rule would from `published.state`:
    /// the loop's own refusal where the state refuses the request, `Ok`
    /// where it admits it.
    #[cfg(test)]
    pub(crate) fn answering_for_test(published: Published) -> Self {
        let state = published.state;
        Self::stub_for_test(published, false, Some(state)).0
    }

    /// The general stand-in. `mid_pass` leaves the pass counter odd, as a
    /// loop inside a pass does. `answer_as` is the state the loop is
    /// REALLY in — which may differ from the snapshot's, which is the
    /// point of a stale one — or `None` for a loop that never picks
    /// anything up. Every request it takes is recorded as `(want_steer,
    /// admitted)`.
    #[cfg(test)]
    pub(crate) fn stub_for_test(
        published: Published,
        mid_pass: bool,
        answer_as: Option<State>,
    ) -> (Self, TakenLog) {
        let shared = Arc::new(Shared::new(Some(published), u64::from(mid_pass)));
        let taken = Arc::new(Mutex::new(Vec::new()));
        let looped = Arc::clone(&shared);
        let record = Arc::clone(&taken);
        let thread = std::thread::spawn(move || {
            while !looped.stop.load(Ordering::SeqCst) && !looped.preserve.load(Ordering::SeqCst) {
                if let Some(state) = answer_as {
                    let req = looped
                        .steering_request
                        .lock()
                        .expect("steering lock")
                        .take();
                    if let Some(req) = req {
                        let outcome = match refusal(state, req.want_steer) {
                            Some(why) => Err(why),
                            None => Ok(()),
                        };
                        record
                            .lock()
                            .expect("record lock")
                            .push((req.want_steer, outcome.is_ok()));
                        *looped.steering_result.lock().expect("steering lock") =
                            Some((req.seq, outcome));
                    }
                }
                std::thread::sleep(STEERING_POLL);
            }
        });
        (
            Self {
                shared,
                thread: Some(thread),
            },
            taken,
        )
    }

    /// End supervision the PRESERVING way, for a daemon that is exiting
    /// without detaching (SPEC.md §7.3/§8.5): VPP, its resources and its
    /// steering rules stay for the next start to adopt, and the loop
    /// leaves the route ledger behind first ([`crate::ledger_record`]), so
    /// that adoption need not read VPP's FIB — which on a steered VPP
    /// means taking traffic off it (primary, 2026-09-26: ~13 minutes
    /// unsteered for a restart that kept VPP).
    ///
    /// The loop ends WITHOUT the stop transition, so nothing is unsteered,
    /// aborted or killed; the worst a slow loop costs is a missing record,
    /// which is a dump-path adoption, what every adoption was before.
    /// Bounded by [`PRESERVE_BUDGET`]; returns whether the loop finished
    /// inside it.
    ///
    /// Only for a process that is really going away — see `Drop` for why
    /// an ambiguous drop must keep supervising instead.
    pub fn shutdown_preserving(mut self) -> bool {
        let Some(t) = self.thread.take() else {
            return true;
        };
        self.shared.preserve.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + PRESERVE_BUDGET;
        while !t.is_finished() && Instant::now() < deadline {
            std::thread::sleep(STOP_POLL_CAP);
        }
        if t.is_finished() {
            let _ = t.join();
            return true;
        }
        tracing::warn!(
            budget_ms = PRESERVE_BUDGET.as_millis() as u64,
            "the supervision loop did not finish preserving the route ledger in time; \
             exiting anyway. If no ledger was written the next adoption reads VPP's FIB \
             instead (the dump path) — VPP itself is untouched either way"
        );
        false
    }

    /// Whether the loop thread is still running. `false` after `stop`,
    /// and — importantly — after a panic: a dead loop means nothing is
    /// supervising VPP, which the caller must surface rather than keep
    /// reporting the last published (now frozen) status as current.
    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl Drop for SupervisionService {
    /// **Deliberately does not tear anything down.**
    ///
    /// The loader's SIGTERM/SIGINT path is `drop(modules)`, and it means
    /// that literally: SPEC.md §7.3/§8.5 exit *without* detaching, so the
    /// dataplane survives a daemon restart. For the eBPF modules that works
    /// because bpffs pins hold the kernel references. For this one it works
    /// because VPP is a separate process that a later daemon adopts —
    /// which is drill (d) in the plan: restart packetframe with VPP alive,
    /// adopt, dirty-resync, WITHOUT unsteering, zero loss.
    ///
    /// This used to set the stop flag, which raced that: if the supervision
    /// thread got scheduled before the process exited it would unsteer and
    /// kill the very VPP the loader was preserving, and if it did not the
    /// attachment survived. Same signal, two different outcomes, decided by
    /// the scheduler — and the losing case is a blackhole plus a full
    /// reconvergence on the next start.
    ///
    /// So teardown has exactly one entrance: [`SupervisionService::stop`],
    /// which `Module::detach` calls. A drop that still holds the thread
    /// handle is by definition NOT that path, and is either a preserving
    /// exit (the thread dies with the process — correct) or a caller that
    /// dropped without detaching, which leaks one thread and is logged
    /// rather than silently converted into a teardown.
    ///
    /// Nor does it preserve the route ledger, and that is the same rule
    /// from the other side. A drop cannot tell a process exit from an
    /// accidental drop, and ending supervision on the second would leave
    /// VPP and its steering rules running unmonitored — a death or wedge
    /// then blackholes traffic with nothing to restart it (review
    /// finding). Preservation is asked for explicitly, by the one caller
    /// that knows the process is going away:
    /// [`SupervisionService::shutdown_preserving`], from the loader's
    /// SIGTERM path through `Module::exit_preserving`.
    fn drop(&mut self) {
        if self.thread.is_some() {
            tracing::info!(
                "vpp-offload supervision dropped without stop(); VPP is left running and \
                 adoptable (§8.5 preserve-on-exit). `packetframe detach` is what tears it down."
            );
        }
    }
}

/// One action failure per line, `Action: reason`, for the published
/// diagnostics. Shared so an ordinary tick, an injected event and the
/// teardown all render identically.
/// Drop a verify verdict that no longer describes a live process, keeping
/// the REASON if it was a failure.
///
/// A free function with exactly two callers — the main loop and the final
/// publish after teardown — because that is the shape the alternative kept
/// getting wrong. The rule first lived inline in the loop, which meant the
/// stopped snapshot published after `StopRequested` killed the process still
/// carried the passing verdict: `packetframe_vpp_fib_verified 1` for a VPP
/// that had just been killed. Teardown is a second exit path, and a rule
/// written at one exit is not a rule.
///
/// The verdict's lifetime is the process's, in BOTH polarities. A passing
/// one kept past the process claims a verified FIB that no longer exists; a
/// failing one kept past it survived into the *replacement* and described a
/// process it had never seen. What keeps the second case from losing
/// information is that the summary moves to `last_failures`, the field that
/// exists to retain reasons across ticks — the FIB subsystem reports on the
/// current instance, "why are we in backoff" does not.
///
/// Not keyed on any state name: `Starting` never fires (a lost process lands
/// in `Backoff`), and the false→true edge of a replacement cannot be
/// sampled at all, since `BackoffElapsed` enters `Starting` and a failed
/// spawn returns to `Backoff` inside one tick. `has_process()` is stable for
/// as long as it matters.
fn expire_verdict(
    driver: &Driver,
    last_verify: &mut Option<crate::verify::VerifyOutcome>,
    last_verify_at: &mut Option<Instant>,
    last_failures: &mut Vec<String>,
) {
    if driver.state().has_process() {
        return;
    }
    if let Some(v) = last_verify.take() {
        if !v.passed() {
            // Through `remember_failures` like every other writer. This
            // one used to append directly while the tick paths assigned,
            // so whether the verify reason survived depended on ordering.
            remember_failures(last_failures, vec![format!("Verify: {}", v.brief())]);
        }
    }
    *last_verify_at = None;
}

/// Add reasons for the CURRENT unhealthy episode, keeping the earliest as
/// well as the latest.
///
/// One operation, because there were three writers with two different
/// semantics: `expire_verdict` appended a failed verify's summary while the
/// tick paths assigned, so whether the root cause survived depended on
/// which happened last. A failed verify followed by a failed respawn would
/// report only "cannot spawn" — losing the reason the restart was happening
/// at all.
///
/// Accumulating rather than replacing is the right default here because an
/// episode has a cause and a symptom and an operator needs both, but it is
/// bounded: `MAX_EPISODE_REASONS` distinct entries, deduplicated, because a
/// long backoff loop would otherwise append the same spawn failure forever
/// into a `Vec` published on every tick. The episode ends — and the list is
/// cleared — when the published snapshot observes recovery
/// ([`crate::status::StatusSnapshot::failure_episode_over`]).
fn remember_failures(into: &mut Vec<String>, new: Vec<String>) {
    for reason in new {
        if into.len() >= MAX_EPISODE_REASONS {
            return;
        }
        if !into.contains(&reason) {
            into.push(reason);
        }
    }
}

fn fmt_failures(outcome: &crate::executor::Outcome) -> Vec<String> {
    outcome
        .failures
        .iter()
        .map(|(action, why)| format!("{action:?}: {why}"))
        .collect()
}

/// Why `apply_steering` refuses a request from `state` untouched, if it
/// does — its admission rule, apart so the test stand-in loop answers
/// with the loop's own words rather than a copy of them.
fn refusal(state: State, want_steer: bool) -> Option<String> {
    // Removal is admitted from a converging state; anything that could
    // divert traffic is not. `want_steer == false` is the whole config
    // asking for nothing steered — the rollback landing zone — so this
    // is an all-ports-off lever, never a per-port one. A request that
    // still steers SOME port is a steering change like any other and
    // waits for `Ready`.
    let admitted = if want_steer {
        state.accepts_steering_changes()
    } else {
        state.accepts_steering_removal()
    };
    if admitted {
        return None;
    }
    // Deliberately refused rather than queued. A steer request that
    // outlives a crash and fires against the replacement is not what
    // the operator asked for, and the replacement re-steers on its
    // own if steering was wanted. The new config is on disk either
    // way, so the next attach picks it up.
    //
    // A REMOVAL reaching here means there is no process to ask at
    // all (Stopped/Backoff/Starting), which is a different remedy
    // from "wait for the convergence" — the rules a record names
    // are removed by the teardown, not by this path.
    Some(if want_steer {
        format!(
            "vpp-offload is {state:?}, not converged — steering changes apply only \
             from Ready or Steered. The new configuration is on disk and takes \
             effect at the next successful convergence"
        )
    } else {
        format!(
            "vpp-offload is {state:?}: there is no running VPP to remove steering \
             from. If the NIC still holds rules, `packetframe detach --all` after \
             stopping the daemon is what clears them — it reads each recorded \
             location back before deleting it"
        )
    })
}

/// Take the plan a port coming up is owed ([`crate::port_wait`]), from
/// inside the loop: the same [`apply_steering`] a reload's plan goes
/// through, never a lever move, so the staging state stays unsteered and
/// a steer already wanted (`steer-at-start`, or one in place) takes the
/// port in.
///
/// A state that would refuse the plan untouched (VPP not converged)
/// leaves it owed, retried on the watch's pace. Once the plan is taken
/// it is no longer owed, whatever the steer then did: a refused steer
/// keeps its want and the automatic retry owns it. Returns the steer's
/// refusal, for the health surface.
fn take_port_plan(
    driver: &mut Driver,
    runtime: &Runtime,
    fx: &mut dyn crate::executor::Effects,
    shared: &Shared,
) -> Option<String> {
    let now = Instant::now();
    // VPP first holds what the plan would divert: a bridge MAC its VF
    // does not accept yet, or a diverted VLAN with no subinterface, would
    // blackhole the frames the plan sends it (the next placement pass
    // adds both, seconds away).
    if let Err(why) = runtime.port_vpp_ready() {
        runtime.port_replan_soon(now, why);
        return None;
    }
    let plan = runtime.port_plan(now)?;
    let inbound =
        plan.want_steer && driver.state() == State::Syncing && driver.supervisor().is_steered();
    if !inbound {
        if let Some(why) = refusal(driver.state(), plan.want_steer) {
            runtime.port_replan_failed(now, why);
            return None;
        }
    }
    // Taken from here on, whatever the steer does: the module's record
    // of what the loop holds follows it.
    *shared.auto_steering.lock().expect("steering lock") = Some(plan.clone());
    let req = SteeringRequest {
        seq: 0,
        targets: plan.targets,
        scope: plan.scope,
        want_steer: plan.want_steer,
        lever_moved: false,
        cfg: None,
    };
    let outcome = apply_steering(driver, runtime, fx, &req);
    runtime.port_replanned();
    runtime.set_steered(driver.supervisor().is_steered());
    match outcome {
        Ok(()) => None,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "vpp-offload: steering took the plan with the port that came up, but the steer \
                 was refused; the want holds and the steer is retried on its own"
            );
            Some(e)
        }
    }
}

/// Apply one steering change, from inside the loop.
///
/// Split out so the two halves of a steering change — the target and
/// the reconcile — happen in one place and in one order. The target is
/// recorded first, unconditionally, because `Action::Steer` reconciles
/// against whatever the target is: swapping it after the event would
/// install the OLD rules and leave the new ones for whenever the next
/// verify happened to fire.
fn apply_steering(
    driver: &mut Driver,
    runtime: &Runtime,
    fx: &mut dyn crate::executor::Effects,
    req: &SteeringRequest,
) -> Result<(), String> {
    // An inbound-first steer in place while a fresh VPP still loads
    // (`Syncing`, steered): the change cannot wait for `Ready`, or a
    // prefix just removed from the allowlist keeps being diverted for the
    // rest of the load. The target is taken now; if the early rules
    // divert exactly what the narrowed new target would, nothing changes.
    // Otherwise they come off (the want stays), and the inbound-first gate
    // re-arms for the new target and steers it once its routes are in.
    if req.want_steer && driver.state() == State::Syncing && driver.supervisor().is_steered() {
        runtime.port_sync(Instant::now(), req.cfg.as_deref().cloned());
        runtime.retarget(req.targets.clone());
        runtime.set_steer_exempts(req.scope.exempts.clone());
        runtime.stage_drift_scope(req.scope.clone());
        if runtime.steering_target_installed() {
            return Ok(());
        }
        let t = driver.inject(Instant::now(), Event::InboundRetargeted, fx);
        if let Some((_, why)) = t.outcome.failures.first() {
            return Err(format!(
                "the inbound-first steer could not be taken off for the new target: {why}"
            ));
        }
        return Ok(());
    }
    if let Some(why) = refusal(driver.state(), req.want_steer) {
        return Err(why);
    }
    // The admin state read now, and the request's config adopted, before
    // the target: a reload may have planned around a port it found down
    // before the paced check did, and its `steer` flags decide which
    // waiting ports the steering waits for ([`crate::port_wait`]).
    runtime.port_sync(Instant::now(), req.cfg.as_deref().cloned());
    runtime.retarget(req.targets.clone());
    // Beside the retarget, not the staged scope: the first-steer gate
    // judges the exemptions the steer about to happen installs.
    runtime.set_steer_exempts(req.scope.exempts.clone());
    // STAGED here, committed where a steering action succeeds. The
    // NIC has the previous rules until then — and this request may
    // never reach one synchronously: a deferred first steer is
    // retried by the driver on its own, with nobody replaying this
    // function (review finding).
    runtime.stage_drift_scope(req.scope.clone());

    let steered = driver.supervisor().is_steered();
    // INTENDED, not steered. The two differ in exactly the case an
    // operator hits after a refusal: a steer that was asked for and
    // failed leaves `steered == false` with the want remembered, so
    // guarding on `steered` sent an unchanged-config `reconfigure`
    // down the staging path — returning `Ok` without injecting
    // anything. The advertised retry reported success and did nothing
    // (review finding).
    //
    // `steer_intended()` is the predicate for this and says so: "a
    // `steer on` port that has never yet steered and never failed to
    // reads as not-wanted here. The distinction is real — one is the
    // designed staging state, the other is a rollout that broke."
    // `steer_wanted` is set only by adoption-while-steered, an explicit
    // request, a death or wedge while steered, and a failed steer —
    // never by config intent alone, so a first attach still waits for
    // the operator's canary.
    let intended = driver.supervisor().steer_intended();
    let event = if req.want_steer {
        // The config says steer, but that is not the same as the
        // operator asking for it NOW.
        //
        // A `steer on` port that has never steered is in the designed
        // staging state: the machine never steers a first attach on its
        // own, because when traffic moves is the operator's decision and
        // the canary ladder is paced by hand. So a SIGHUP that did not
        // move the lever — an added `allow-prefix`, a changed global —
        // updates the target and stops there. Diverting traffic as a side
        // effect of editing something else is precisely the decision this
        // module is not allowed to make.
        if !intended && !req.lever_moved {
            // No effect will run, so nothing will commit the staged
            // scope — and if the NIC holds no rules there are no old
            // exemptions for the scan to be describing. Committing
            // here is what keeps the tripwire PREDICTIVE before the
            // first canary: a newly allowlisted tunnel prefix should
            // be named while the port is still unsteered, which is
            // the whole point of scanning before traffic moves
            // (review finding). With rules installed, the old config
            // is what the NIC has and the scope waits for a steer.
            if !runtime.steering_rules_installed() {
                runtime.commit_drift_scope();
            }
            return Ok(());
        }
        // The same gate the automatic path uses, and applied on the same
        // terms: **first steer only**. An operator turning the lever on
        // an unsteered port is no more entitled to divert traffic into a
        // FIB with known holes than a `VerifyPassed` is, and this is the
        // likelier door — the canary ladder's shape is "steer once the
        // table has converged", which is exactly when someone is
        // impatient.
        //
        // A port that is ALREADY steered is deliberately not gated.
        // `blocks_first_steer` counts `installing`, which is nonzero
        // whenever routes are in flight — routine under a live BGP feed
        // — so gating the reconcile would make `packetframe reconfigure`
        // fail at random. And the failure would be the wrong way round:
        // refusing leaves the PREVIOUS rules installed, so a prefix the
        // operator just removed from the allowlist keeps being diverted.
        if !steered {
            let rs = runtime.status();
            let counts = rs.counts;
            if counts.blocks_first_steer() {
                // The ask is RECORDED before the refusal is returned.
                //
                // This gate sits before the injection while the
                // completeness gate sits inside the effect, and that
                // difference is an accident of where each check landed —
                // not something an operator can see or should care
                // about. Without this line the same lever move retried
                // itself or did not depending on which one caught it:
                // the completeness refusal becomes `SteerFailed` and
                // keeps the want, this one returned with the machine
                // never having heard of the request (review finding).
                //
                // Safe against the canary rule because of the early
                // return above: reaching here means the operator moved
                // the lever, or a want already existed. Config intent
                // alone never gets this far.
                driver.inject(Instant::now(), Event::SteerDeferred, fx);
                if counts.installed == 0 && counts.installing == 0 {
                    return Err(format!(
                        "refusing the first steer: VPP's FIB is empty (0 routes installed). \
                         Diverting traffic into it would drop all of it, where the eBPF \
                         tier passes it to the kernel. The route source is empty or has \
                         not loaded; `packetframe status` shows fib-integrity. The request \
                         is remembered: the module steers on its own once the table is back, \
                         at most {}s later",
                        crate::driver::STEER_RETRY_EVERY.as_secs()
                    ));
                }
                if counts.unexempted_local > 0 {
                    return Err(format!(
                        "refusing the first steer: {} kernel-delivered prefix(es) — the \
                         router's own subnets and addresses, and routes via itself the \
                         kernel carries out devices VPP cannot reach — have no \
                         steer-exempt: {}. The kernel delivers them and VPP has no route \
                         for them, so a steered packet for one would follow a less-specific \
                         route out of the box. Add a steer-exempt covering each (hot, via \
                         reconfigure). The request is remembered: the module steers on its \
                         own once they are covered, at most {}s later",
                        counts.unexempted_local,
                        runtime.unexempted_local().join(", "),
                        crate::driver::STEER_RETRY_EVERY.as_secs()
                    ));
                }
                if counts.attached_waiting > 0 {
                    return Err(format!(
                        "refusing the first steer: {} `local-route` line(s) wait for their \
                         VLAN on the port: {}. VPP has no attached route for them yet, so a \
                         steered packet for one would follow a less specific route. A \
                         `vlans all` port carries what the kernel bridge gives it; the route \
                         goes in at the VLAN refresh that brings the VLAN. The request is \
                         remembered: the module steers on its own once they are installed, at \
                         most {}s later",
                        counts.attached_waiting,
                        runtime.attached_routes_waiting().join(", "),
                        crate::driver::STEER_RETRY_EVERY.as_secs()
                    ));
                }
                if counts.mss_clamps_missing > 0 {
                    return Err(format!(
                        "refusing the first steer: {} `mss-clamp vlan` line(s) not in place \
                         in VPP: {}. A steered SYN to or from that VLAN would leave \
                         unclamped, because the fast path's clamp never sees a frame steered \
                         to VPP. `packetframe status` shows the mss-clamp row. The request is \
                         remembered: the module steers on its own once they are in place, at \
                         most {}s later",
                        counts.mss_clamps_missing,
                        runtime.mss_clamps_missing().join("; "),
                        crate::driver::STEER_RETRY_EVERY.as_secs()
                    ));
                }
                let named = runtime.unresolvable_named();
                return Err(format!(
                    "refusing the first steer: the FIB is incomplete ({} unresolvable{}, {} \
                     withheld, {} still installing). Diverting traffic into it would \
                     blackhole exactly the prefixes that are missing. `packetframe status` \
                     reports all three; they must be zero. The request is remembered: the \
                     module steers on its own once they are, at most {}s later",
                    counts.unresolvable,
                    if named.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", named.join("; "))
                    },
                    counts.withheld,
                    counts.installing,
                    crate::driver::STEER_RETRY_EVERY.as_secs()
                ));
            }
            // The counts alone are not the whole gate, because a delta
            // batch that could not be delivered is in none of them. When
            // a neighbour send fails, `apply_changes` hands the batch
            // back to the route source to be retried intact — so its
            // routes are not installed, not installing, not withheld and
            // not unresolvable, and this gate read a table with a known
            // hole as complete. It clears as soon as one update lands, so
            // the remedy is to look again, not to reconfigure something.
            if let Some(why) = &rs.drain_error {
                return Err(format!(
                    "refusing the first steer: the last route update could not be applied to \
                     VPP ({why}), so its prefixes are missing from the FIB without appearing \
                     in any of the counts. It is retried every tick — `packetframe status` \
                     stops reporting the route-feed subsystem once one lands"
                ));
            }
        }
        Event::SteerRequested
    } else {
        // With no rules in the NIC no `Action::Unsteer` will run, and
        // `unsteer` is the only thing on this path that commits a
        // staged scope. Nothing downstream would do it either: the
        // request clears `steer_wanted`, so `VerifyPassed` emits no
        // `Steer`. The scope would sit pending indefinitely and the
        // drift scan would keep predicting from the PREVIOUS config
        // while `reconfigure` reported success — the failure mode the
        // staleness machinery exists to make impossible.
        //
        // Same remedy as the no-action first-canary path above, and
        // deliberately not conditioned on the state: this hole is
        // older than the converging-state admission that exposed it,
        // and an all-off reconfigure from `Ready` with nothing steered
        // reaches it the same way.
        if !runtime.steering_rules_installed() {
            runtime.commit_drift_scope();
        }
        Event::UnsteerRequested
    };

    let tick = driver.inject(Instant::now(), event, fx);
    // The actions ran synchronously inside `inject`, and their failures
    // exist only in this Tick — the same reason the main loop keeps its
    // injected outcomes. Here they are also the operator's answer.
    let failures = fmt_failures(&tick.outcome);
    if !failures.is_empty() {
        return Err(failures.join("; "));
    }
    // A HELD steer is no failure — nothing changed, and the state says so
    // — but it is not in effect either, and "reconfigure answered OK" must
    // never mean that: the canary ladder reads this answer as "the step
    // happened" (`SteerOutcome::Held`).
    if !tick.outcome.held.is_empty() {
        return Err(tick.outcome.held.join("; "));
    }
    Ok(())
}

/// Begin an operator restart from inside the loop: refuse it untouched,
/// or take steering down, stop the old VPP, and return what follows with
/// the watch that records it.
///
/// Refused untouched where there is no process to replace and where the
/// API files the installed package ships disagree with ours — the old
/// VPP is still forwarding then, and stopping it for a VPP we cannot
/// speak to would leave nothing to forward. The supervisor refuses the
/// rest itself (a removal the NIC declined), which is read back from the
/// state: a process still there means nothing was stopped.
fn begin_restart(
    driver: &mut Driver,
    runtime: &Runtime,
    fx: &mut dyn crate::executor::Effects,
    id: &str,
) -> Result<(String, crate::restart::RestartWatch), String> {
    use crate::restart::{preflight, Preflight, RestartWatch};
    use packetframe_common::events::{kind, Event as LogEvent};

    let started = Instant::now();
    let refuse = |why: String| -> Result<(String, RestartWatch), String> {
        tracing::warn!(request = id, reason = %why, "VPP restart refused; nothing was changed");
        LogEvent::warn(crate::MODULE_NAME, kind::VPP_RESTART)
            .field("request", id.to_string())
            .field("outcome", "refused")
            .field("done", true)
            .detail(&why)
            .emit();
        Err(why)
    };
    let state = driver.state();
    if !state.has_process() {
        return refuse(match state {
            State::Backoff => "no VPP is running: the supervisor is already restarting it, and \
                               its next spawn runs the VPP binary now on disk"
                .into(),
            _ => format!("vpp-offload is {state:?}: there is no VPP to replace"),
        });
    }
    let binary = runtime.vpp_binary();
    // The spawn after the kill must be able to happen at all: a package
    // that left the binary missing or unexecutable would otherwise trade
    // a forwarding VPP for a supervisor retrying a spawn that cannot work.
    if let Err(why) = crate::bringup::binary_runnable(&binary) {
        return refuse(format!(
            "{why}. Nothing was changed: the running VPP keeps forwarding"
        ));
    }
    let check = preflight(&binary);
    if let Preflight::Mismatch(why) = &check {
        return refuse(format!(
            "{why}. Nothing was changed: the running VPP keeps forwarding. Install a VPP \
             whose API matches this PacketFrame, or upgrade PacketFrame first"
        ));
    }
    let was_steered = driver.supervisor().is_steered();
    let old_pid = runtime.vpp_pid();
    let tick = driver.inject(started, Event::RestartRequested, fx);
    if driver.state().has_process() {
        let failures = fmt_failures(&tick.outcome);
        return refuse(format!(
            "steering could not be taken off VPP ({}); VPP was not restarted and traffic \
             stays on it",
            if failures.is_empty() {
                "no detail recorded".to_string()
            } else {
                failures.join("; ")
            }
        ));
    }
    let sup = driver.supervisor();
    let will_steer = sup.steer_intended();
    let stopped_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let undead = sup.is_undead();
    let failures = sup.failures();
    tracing::info!(
        request = id,
        was_steered,
        will_steer,
        old_pid = ?old_pid,
        binary = %binary.display(),
        api_check = %check.describe(),
        stopped_ms,
        undead,
        "VPP restart begun: steering is down and the old VPP stopped; a fresh VPP spawns from \
         the binary on disk and loads from the route mirror"
    );
    LogEvent::info(crate::MODULE_NAME, kind::VPP_RESTART)
        .field("request", id.to_string())
        .field("outcome", "begun")
        .field("done", false)
        .field("was_steered", was_steered)
        .field("will_steer", will_steer)
        .field("old_pid", old_pid.map_or(-1, i64::from))
        .field("binary", binary.display().to_string())
        .field("api_check", check.describe())
        .field("stopped_ms", stopped_ms)
        .field("undead", undead)
        .emit();
    let mut message = format!(
        "steering {}; the old VPP{} is stopped and a fresh one spawns from {} ({}). It loads \
         from the route mirror{}",
        if was_steered { "is down" } else { "was not on" },
        old_pid.map(|p| format!(" (pid {p})")).unwrap_or_default(),
        binary.display(),
        check.describe(),
        if will_steer {
            ", then steering comes back once it verifies"
        } else {
            "; nothing is steered after it"
        }
    );
    if undead {
        message.push_str(
            ". The old process has not exited yet (SIGKILL did not bite); the fresh one waits \
             for it",
        );
    }
    Ok((
        message,
        RestartWatch::new(id.to_string(), started, will_steer, failures),
    ))
}

/// One restart milestone, in the event log and the journal.
fn emit_restart_milestone(
    w: &crate::restart::RestartWatch,
    m: &crate::restart::Milestone,
    now: Instant,
) {
    use crate::restart::Milestone;
    use packetframe_common::events::{kind, Event as LogEvent};

    let at = w.elapsed_ms(now);
    let mut ev = match m {
        Milestone::Failed(_) | Milestone::Incomplete | Milestone::Superseded(_) => {
            LogEvent::warn(crate::MODULE_NAME, kind::VPP_RESTART)
        }
        _ => LogEvent::info(crate::MODULE_NAME, kind::VPP_RESTART),
    }
    .field("request", w.id.clone())
    .field("outcome", m.outcome())
    .field("done", m.done());
    if let Some(v) = w.api_ms {
        ev = ev.field("api_ms", v);
    }
    if let Some(v) = w.ready_ms {
        ev = ev.field("ready_ms", v);
    }
    match m {
        Milestone::Steered => {
            ev = ev.field("steered_ms", at);
            tracing::info!(request = %w.id, steered_ms = at, "VPP restart done: steering is back on the fresh VPP");
        }
        Milestone::Loaded { done } => {
            tracing::info!(
                request = %w.id,
                ready_ms = at,
                done,
                "VPP restart: the fresh VPP verified its load"
            );
        }
        Milestone::SteerWithdrawn => {
            ev = ev.detail("steering was withdrawn during the load; nothing more to steer");
        }
        Milestone::Incomplete => {
            tracing::warn!(
                request = %w.id,
                ready_ms = at,
                "VPP restart: the fresh VPP is up but its verify was incomplete; nothing is \
                 steered onto it until a verify is clean"
            );
            ev = ev.detail(
                "the fresh VPP is up but its verify was incomplete (`packetframe status`, \
                 fib-synced); nothing is steered onto it until a verify is clean",
            );
        }
        Milestone::Superseded(by) => {
            ev = ev
                .field("superseded_by", by.clone())
                .detail(format!("replaced by restart {by} before it was done"));
        }
        Milestone::Failed(why) => {
            tracing::warn!(request = %w.id, reason = %why, "VPP restart: the fresh VPP did not come up");
            ev = ev.detail(why);
        }
    }
    ev.emit();
}

fn run_loop(
    module: &'static str,
    factory: LoopFactory,
    shared: &Shared,
    ready: std::sync::mpsc::Sender<Result<(), String>>,
) {
    let (mut driver, runtime, initial) = match factory() {
        Ok(parts) => parts,
        Err(e) => {
            // Nothing was built, so there is nothing to publish or tear
            // down; `start()` turns this into its return value.
            let _ = ready.send(Err(e));
            return;
        }
    };
    let (mut obs, mut fx) = runtime.views();
    let mut terminal: Option<String> = None;
    let mut teardown_failures: Vec<String> = Vec::new();
    let mut resources_leaked = false;
    // The most recent nonempty failure set, retained across the empty
    // backoff ticks that follow it. See the publish site for why.
    let mut last_failures: Vec<String> = Vec::new();
    // The last COMPLETED verify verdict and when it completed.
    //
    // Held here rather than read from the engine at publish time,
    // because the engine's copy is per-process state and the verdict's
    // own teardown destroys it: `VerifyFailed` injects `Kill`, `kill`
    // calls `process_gone`, and `on_process_gone` sets
    // `last_verify = None`. The publish that followed therefore paired a
    // fresh timestamp with no outcome and reported `NeverVerified` —
    // hiding a concrete failure summary behind "not yet verified",
    // which is the same disappearance an earlier round fixed for the
    // timestamp alone, arriving through the engine's state reset instead.
    //
    // `VerifyOutcome` deliberately carries no clock, hence the pair.
    let mut last_verify: Option<crate::verify::VerifyOutcome> = None;
    let mut last_verify_at: Option<Instant> = None;
    // The operator restart in progress, followed to its last milestone.
    let mut restart_watch: Option<crate::restart::RestartWatch> = None;

    // The initial injection is a real attach step, and its failures are
    // no less actionable than an ordinary tick's — a `StartRequested`
    // whose `Spawn` fails, or an `Adopted` whose `AttachDevices` is
    // refused, has its only detailed reason in this Tick. Discarding it
    // published a first snapshot with an empty `last_failures`, and if
    // the failure left an undead process blocking retries, no later tick
    // could ever reconstruct the reason.
    for e in initial {
        let now = Instant::now();
        let injected = driver.inject(now, e, &mut fx);
        remember_failures(&mut last_failures, fmt_failures(&injected.outcome));
    }

    // Returns whether the snapshot it published observed the failure
    // episode to be over, which is what decides whether a retained
    // failure reason may finally be dropped. The predicate lives on the
    // snapshot (`failure_episode_over`), beside `nominal()`, so the
    // surface that reports health and the condition that releases the
    // reasons cannot drift apart.
    let publish = |driver: &Driver,
                   runtime: &Runtime,
                   last_verify: &Option<crate::verify::VerifyOutcome>,
                   last_verify_at: &Option<Instant>,
                   terminal: &Option<String>,
                   teardown_failures: &[String],
                   resources_leaked: bool,
                   last_failures: &[String]|
     -> bool {
        let now = Instant::now();
        let rs = runtime.status();
        let fib = match (last_verify, last_verify_at) {
            (Some(outcome), Some(at)) => FibSync::from_outcome(outcome, now - *at),
            _ => FibSync::NeverVerified,
        };
        // The store failure goes INTO the snapshot, not onto the report
        // afterwards. A store failure is a real degradation — convergence
        // continues correctly, but the next daemon restart will refuse
        // adoption because the index it needs was never persisted — and
        // patching `report()` here left `render_metrics` rendering
        // `packetframe_vpp_health` from the unpatched snapshot. The health
        // check said Degraded and Prometheus said Healthy, about the same
        // instant, during exactly the failure the patch existed to
        // surface. One condition, one place: `StatusSnapshot`.
        //
        // `Published` carries these two as well, so they are taken before
        // the snapshot consumes the rest of `rs`.
        let (api_error, store_error) = (rs.api_error.clone(), rs.store_error.clone());
        let snap =
            StatusSnapshot::from_runtime(driver.supervisor(), rs, driver.api_health(now), fib);
        let report = snap.report();
        let episode_over = snap.failure_episode_over();
        let published = Published {
            report,
            metrics: crate::status::render_metrics(&snap, module),
            state: driver.state(),
            api_error,
            terminal: terminal.clone(),
            teardown_failures: teardown_failures.to_vec(),
            resources_leaked,
            last_failures: last_failures.to_vec(),
            store_error,
            resend: ResendVerdict::observe(driver.state(), driver.supervisor().steer_intended()),
        };
        *shared.latest.lock().expect("status lock") = Some(published);
        episode_over
    };

    // First snapshot before the first tick; the handshake below is
    // what makes `start()`'s "status() is Some on return" guarantee
    // actually true rather than a race the test suite happens to win.
    publish(
        &driver,
        &runtime,
        &last_verify,
        &last_verify_at,
        &None,
        &[],
        false,
        &last_failures,
    );
    let _ = ready.send(Ok(()));

    while !shared.stop.load(Ordering::SeqCst) && !shared.preserve.load(Ordering::SeqCst) {
        // Odd from here to the publish below: everything that can move
        // the state lies between them. The breaks leave it odd, which is
        // right — nothing after them publishes an ordinary snapshot.
        shared.pass_seq.fetch_add(1, Ordering::SeqCst);
        // Steering changes first, before the tick. They are the
        // operator's, they are synchronous on the far side, and a tick
        // can take a while — a resync batch, a verify sample — so
        // applying them after would spend the caller's budget waiting
        // for work that has nothing to do with the request.
        let request = shared
            .steering_request
            .lock()
            .expect("steering lock")
            .take();
        if let Some(req) = request {
            // The operator's request supersedes a plan the loop took on
            // its own; the module records this one when it answers.
            *shared.auto_steering.lock().expect("steering lock") = None;
            let outcome = apply_steering(&mut driver, &runtime, &mut fx, &req);
            if let Err(e) = &outcome {
                // Also onto the health surface. `apply_steering` answers
                // the caller, but `packetframe reconfigure` is not the
                // only way this is read: a refused canary step has to be
                // visible in `packetframe status` afterwards, the same
                // as a refused automatic steer.
                remember_failures(&mut last_failures, vec![format!("Reconfigure: {e}")]);
            }
            // The engine's socket deadline keys on whether packets are
            // on VPP, and that may have just changed. Synced here rather
            // than left to the post-tick call for the same reason
            // `adopt_process` takes `steered` as a parameter: the work
            // in between runs under the wrong budget otherwise.
            runtime.set_steered(driver.supervisor().is_steered());
            // PUBLISHED BEFORE THE CALLER IS ANSWERED, so `packetframe
            // reconfigure` returning OK means `packetframe status`
            // already shows the new state.
            //
            // Answering first left the window holding the PREVIOUS
            // state until the tick below republished it, so an operator
            // — or a rollout script — reading status immediately after
            // a lever flip could see the state it just changed away
            // from, and a canary ladder that checks its own step is
            // exactly the caller that does this. A real race, not a
            // theoretical one: two tests asserted the synchronous
            // contract and won it almost always, until CI lost the
            // toss. One extra publish per `reconfigure` costs nothing;
            // this runs once per operator action, not once per tick.
            publish(
                &driver,
                &runtime,
                &last_verify,
                &last_verify_at,
                &terminal,
                &[],
                false,
                &last_failures,
            );
            *shared.steering_result.lock().expect("steering lock") = Some((req.seq, outcome));
        }
        // An operator restart, after steering and for the same reasons:
        // the caller is waiting, and the tick has nothing to do with it.
        let restart = shared.restart_request.lock().expect("restart lock").take();
        if let Some((seq, id)) = restart {
            let outcome = match begin_restart(&mut driver, &runtime, &mut fx, &id) {
                Ok((message, watch)) => {
                    // An earlier restart still loading is replaced by this
                    // one, and its request is told so rather than left to
                    // wait out its follow.
                    if let Some(old) = restart_watch.replace(watch) {
                        emit_restart_milestone(
                            &old,
                            &crate::restart::Milestone::Superseded(id.clone()),
                            Instant::now(),
                        );
                    }
                    Ok(message)
                }
                Err(e) => Err(e),
            };
            runtime.set_steered(driver.supervisor().is_steered());
            publish(
                &driver,
                &runtime,
                &last_verify,
                &last_verify_at,
                &terminal,
                &[],
                false,
                &last_failures,
            );
            *shared.restart_result.lock().expect("restart lock") = Some((seq, outcome));
        }

        let now = Instant::now();
        let tick = driver.tick(now, &mut obs, &mut fx);
        let mut failures: Vec<String> = fmt_failures(&tick.outcome);
        for e in runtime.take_pending() {
            // Every COMPLETED verify gets the timestamp, not only a
            // pass. Stamping only `VerifyPassed` converted a first
            // failed verify into `NeverVerified` — hiding a concrete
            // failure summary behind "not yet verified" — and gave a
            // later failure the stale timestamp of the last pass.
            if matches!(
                e,
                Event::VerifyPassed | Event::VerifyFailed | Event::VerifyIncomplete
            ) {
                // BEFORE the injection, because the injection may destroy
                // it: `VerifyFailed`'s teardown runs `Kill` →
                // `process_gone` → `on_process_gone`, which clears the
                // engine's `last_verify`. Reading it afterwards yields
                // `None` and reports `NeverVerified` over a verify that
                // definitely completed and definitely failed.
                last_verify = runtime.status().last_verify;
                last_verify_at = Some(Instant::now());
                // The restart's loaded moment, before the injection that
                // may steer inside it. A failed verify is the failure
                // count's to report.
                if !matches!(e, Event::VerifyFailed) {
                    if let Some(w) = restart_watch.as_mut() {
                        let now = Instant::now();
                        let m = if matches!(e, Event::VerifyIncomplete) {
                            w.verified_incomplete(now)
                        } else {
                            w.verified(now)
                        };
                        if let Some(m) = m {
                            emit_restart_milestone(w, &m, now);
                            if m.done() {
                                restart_watch = None;
                            }
                        }
                    }
                }
            }
            // The injected event's actions run synchronously HERE, and
            // its failures exist only in this Tick. Discarding it lost a
            // whole class of diagnostic: `VerifyPassed` triggers `Steer`,
            // so a refused steer — the canary failing — never appeared
            // anywhere, and `VerifyFailed`'s teardown failures went the
            // same way. Neither can ever show up in the ordinary tick's
            // outcome, because neither is produced by one.
            let injected = driver.inject(Instant::now(), e, &mut fx);
            failures.extend(fmt_failures(&injected.outcome));
        }
        // A re-run verdict is a completed verify like any other, and gets
        // the timestamp the same way; it goes through no injection
        // because it decides nothing (`verify::ReverifySchedule`).
        if let Some(outcome) = runtime.take_refreshed_verify() {
            last_verify = Some(outcome);
            last_verify_at = Some(Instant::now());
        }
        runtime.set_steered(driver.supervisor().is_steered());
        runtime.fence_tick(driver.state(), Instant::now());
        runtime.irq_tick(Instant::now());
        // Member ports' admin state: a port that went down leaves the
        // steering's hands at once; one that came up is planned in, as a
        // reload would be, once the loop can take a plan
        // ([`crate::port_wait`]).
        runtime.port_tick(Instant::now());
        if runtime.port_replan_due(Instant::now()) {
            if let Some(e) = take_port_plan(&mut driver, &runtime, &mut fx, shared) {
                failures.push(format!("Reconfigure (port came up): {e}"));
            }
        }
        // A port whose queues stopped moving under a steered VPP
        // ([`crate::queue_health::QueueWatch`]) is replaced the way an
        // operator restart replaces it — the same refusals, the same
        // milestones, a request id that says who asked. Not while a
        // restart is already being followed: that one owns the
        // replacement, and its fresh VPP's verify reads the queues itself.
        let watching = matches!(driver.state(), State::Steered) && restart_watch.is_none();
        if let Some(why) = runtime.queue_tick(Instant::now(), watching) {
            // The evidence first: the restart replaces the VPP that holds
            // it ([`crate::queue_report`]).
            let report = runtime.queue_report(&why);
            tracing::warn!(
                report = %report
                    .as_ref()
                    .map_or_else(|| "not written".to_string(), |p| p.display().to_string()),
                "stuck port queues written down before VPP is replaced"
            );
            let id = format!(
                "queues-{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs())
            );
            match begin_restart(&mut driver, &runtime, &mut fx, &id) {
                Ok((_, watch)) => restart_watch = Some(watch),
                Err(e) => failures.push(format!("VPP restart for stuck port queues ({why}): {e}")),
            }
            runtime.set_steered(driver.supervisor().is_steered());
        }
        // Retained BEFORE the terminal check below, which `break`s.
        //
        // With the assignment after it, a tick whose failures coincided
        // with detecting a permanently-incompatible API had those failures
        // discarded — on the one path where supervision ends for good and
        // the final snapshot is all an operator has. `terminal` carries
        // the API error itself, but not the refused attach or steer beside
        // it.
        //
        // Found by re-reading rather than by review, and deliberately NOT
        // accompanied by a test: the window is a single tick's
        // coincidence, and every test I could construct for it reached the
        // assertion without ever setting `terminal`, which is coverage
        // theatre. The ordering is defensive and free; the honest note is
        // that it is unproven.
        // The supervisor counts failures; only the outcome carries WHY —
        // and the reason has to OUTLIVE the tick that produced it.
        //
        // A failing tick is followed immediately by backoff ticks whose
        // outcomes are empty, and republishing those verbatim overwrote
        // `last_failures` with nothing within one 50 ms poll while the
        // service sat in the same failed retry state for seconds. An
        // operator running `packetframe status` would essentially always
        // land in the empty window and see a bare failure count.
        //
        // So it is sticky, and the release condition is an *observation*
        // of recovery: the reason is dropped only once the published
        // snapshot reports the failure episode over. A newer failure
        // supersedes an older one.
        //
        // The obvious release condition — the supervisor's own
        // consecutive-failure count reaching zero — is WRONG, and
        // instructively so. A refused `Steer` deliberately does not count
        // as a supervisor failure (a failed canary must not cycle a VPP
        // that is forwarding fine), so `failures()` is already zero at
        // the moment the steer is refused, and keying on it wiped the
        // reason on the very next tick. The opposite pole — published
        // health returning to `Healthy` — is wrong the other way, and
        // was measured being so (shadow, 2026-08-14): a dark-idle member
        // keeps the module honestly Degraded indefinitely, so a box in
        // its designed steady state retained the failure history of a
        // fully-recovered storm forever. The condition that covers both
        // is `StatusSnapshot::failure_episode_over`, defined beside
        // `nominal()` and documented clause by clause against it.
        remember_failures(&mut last_failures, failures);

        // One call, one rule. See `expire_verdict`.
        expire_verdict(
            &driver,
            &mut last_verify,
            &mut last_verify_at,
            &mut last_failures,
        );

        // The check `api_incompatible` exists FOR, in the loop it was
        // built for. A CRC mismatch or handshake refusal fails
        // identically on every attempt: without this, the loop polls
        // out the 60 s startup budget, kills a VPP that answered its
        // socket perfectly well, restarts it, and repeats forever —
        // while the version skew that explains everything sits
        // unread in the engine. Terminal means terminal: tear down and
        // end supervision with the reason on the record.
        if runtime.api_incompatible() {
            terminal = Some(format!(
                "VPP's API is permanently incompatible: {}",
                runtime
                    .status()
                    .api_error
                    .as_deref()
                    .unwrap_or("(no detail recorded)")
            ));
            if let Some(w) = restart_watch.take() {
                emit_restart_milestone(
                    &w,
                    &crate::restart::Milestone::Failed(format!(
                        "{}; supervision ends and the eBPF tier forwards. Install a VPP whose \
                         API matches and restart PacketFrame",
                        terminal.as_deref().unwrap_or_default()
                    )),
                    Instant::now(),
                );
            }
            break;
        }
        // The stop flag is rechecked HERE, not only at the top of the loop.
        //
        // `stop()` can set it — and write its corrected, unhealthy snapshot
        // into the shared window — while this iteration is blocked inside a
        // tick. Publishing an ordinary snapshot afterwards overwrote that
        // correction with one carrying no timeout failure and
        // `resources_leaked = false`, so a caller polling
        // `PendingTeardown::status()` lost the warning again until teardown
        // finished. The teardown below publishes the real final word; this
        // iteration has nothing left to say.
        if shared.stop.load(Ordering::SeqCst) || shared.preserve.load(Ordering::SeqCst) {
            break;
        }
        let episode_over = publish(
            &driver,
            &runtime,
            &last_verify,
            &last_verify_at,
            &terminal,
            &[],
            false,
            &last_failures,
        );
        if episode_over {
            last_failures.clear();
        }
        if let Some(w) = restart_watch.as_mut() {
            let sup = driver.supervisor();
            let now = Instant::now();
            if let Some(m) = w.observe(
                sup.state(),
                sup.is_steered(),
                sup.steer_intended(),
                sup.failures(),
                now,
            ) {
                emit_restart_milestone(w, &m, now);
                if m.done() {
                    restart_watch = None;
                }
            }
        }
        shared.pass_seq.fetch_add(1, Ordering::SeqCst);

        match tick.sleep {
            Some(d) if d.is_zero() => {} // more work queued; go again
            Some(d) => std::thread::sleep(d.min(STOP_POLL_CAP)),
            // "Block on the fds" — this loop has no reactor, so the
            // bounded poll interval stands in for one. The cost is one
            // flag-check wakeup per interval while fully idle.
            None => std::thread::sleep(STOP_POLL_CAP),
        }
    }

    // A restart still loading ends with the loop; its request is told so.
    if let Some(w) = restart_watch.take() {
        emit_restart_milestone(
            &w,
            &crate::restart::Milestone::Failed(
                "supervision ended before the fresh VPP was ready".into(),
            ),
            Instant::now(),
        );
    }
    // However supervision ends, preserving or not, the rest of the box
    // gets VPP's cores back now: a fence is for a load this loop watches.
    runtime.release_core_fence("shutdown");

    // Orderly teardown: hand the machine the stop, then keep working until
    // the resources are actually released or the bounded patience expires.
    //
    // Outcomes are ACCUMULATED here, not dropped. The stop transition's
    // `ReleaseResources` can fail after the supervisor is already
    // `Stopped`, so no event will ever carry that failure — the
    // discarded Tick was the only witness, and discarding it made
    // `stop()` return a clean-looking snapshot over still-held VFs.
    // A free function rather than a closure: the retry below has to read
    // and reset `resources_leaked`, which a closure capturing it mutably
    // would forbid.
    // A preserving exit: leave VPP exactly as it is — no stop transition,
    // so nothing is unsteered, aborted or killed — and hand the next
    // daemon the route ledger, so its adoption need not read VPP's FIB.
    // The terminal (incompatible API) and stop paths tear down below as
    // they always did; a preserve request loses to either.
    if terminal.is_none()
        && !shared.stop.load(Ordering::SeqCst)
        && shared.preserve.load(Ordering::SeqCst)
    {
        use packetframe_common::events::{kind, Event};
        match runtime.preserve(driver.state()) {
            Ok(routes) => {
                tracing::info!(
                    routes,
                    state = ?driver.state(),
                    "preserved VPP's route ledger for the next daemon: a `--keep-vpp` start \
                     adopts it without reading VPP's FIB, and steering stays up across the \
                     restart"
                );
                Event::info(crate::MODULE_NAME, kind::LEDGER_PRESERVED)
                    .field("preserved", true)
                    .field("routes", routes)
                    .field("state", format!("{:?}", driver.state()))
                    .emit();
            }
            Err(e) => {
                tracing::info!(
                    reason = %e,
                    state = ?driver.state(),
                    "VPP's route ledger was not preserved; the next adoption reads VPP's FIB \
                     instead (the dump path — on a steered VPP, traffic moves to the eBPF tier \
                     while it does)"
                );
                Event::info(crate::MODULE_NAME, kind::LEDGER_PRESERVED)
                    .field("preserved", false)
                    .field("reason", e.to_string())
                    .field("state", format!("{:?}", driver.state()))
                    .detail("not preserved; the next adoption reads VPP's FIB instead")
                    .emit();
            }
        }
        return;
    }
    fn absorb(outcome: crate::executor::Outcome, failures: &mut Vec<String>, leaked: &mut bool) {
        failures.extend(fmt_failures(&outcome));
        *leaked |= outcome.resources_leaked;
    }
    let deadline = Instant::now() + STOP_PATIENCE;
    absorb(
        driver
            .inject(Instant::now(), Event::StopRequested, &mut fx)
            .outcome,
        &mut teardown_failures,
        &mut resources_leaked,
    );
    // The loop waits on the ONE condition that waiting can resolve: an
    // undead process.
    //
    // Two bugs met here. `(_, StopRequested)` assigns `Stopped`
    // unconditionally — before knowing whether `Unsteer` succeeded or
    // `Kill` reported `MustLeak` — so the old `while state != Stopped`
    // condition was false on its first evaluation and the whole patience
    // window was dead code: a VPP that exits a moment after SIGKILL, whose
    // VF could then have been released well inside the budget, produced an
    // immediate leaked-resources snapshot instead.
    //
    // But the fix must not be "retry while anything is still held". On a
    // structural refusal — `SteeringUnavailable` declining to unsteer, a VF
    // that will not unbind — nothing changes by waiting, and looping to the
    // deadline would add ten seconds to every such detach. `undead` is
    // different in kind: it means SIGKILL could not bite (VFIO/DMA), and
    // the pidfd will report the exit whenever it comes. Ticking is what
    // observes it.
    //
    // Retrying is possible because `StopRequested` is NOT a no-op on an
    // already-`Stopped` machine (the comment here used to claim it was):
    // it matches any state and re-emits Unsteer/Kill/ReleaseResources
    // against a world that has since changed.
    let was_undead = driver.supervisor().is_undead();
    while driver.supervisor().is_undead() && Instant::now() < deadline {
        let now = Instant::now();
        let tick = driver.tick(now, &mut obs, &mut fx);
        absorb(
            tick.outcome.clone(),
            &mut teardown_failures,
            &mut resources_leaked,
        );
        for e in runtime.take_pending() {
            absorb(
                driver.inject(Instant::now(), e, &mut fx).outcome,
                &mut teardown_failures,
                &mut resources_leaked,
            );
        }
        match tick.sleep {
            Some(d) if d.is_zero() => {}
            _ => std::thread::sleep(Duration::from_millis(10)),
        }
    }
    if was_undead && !driver.supervisor().is_undead() {
        // The process that survived SIGKILL has since exited, so its VF and
        // hugepages are releasable now. Clear the verdict from the attempt
        // that could not proceed before re-running the teardown, or the
        // stale `true` would outlive the condition that produced it.
        resources_leaked = false;
        teardown_failures
            .push("the process survived SIGKILL and then exited; teardown re-run".into());
        absorb(
            driver
                .inject(Instant::now(), Event::StopRequested, &mut fx)
                .outcome,
            &mut teardown_failures,
            &mut resources_leaked,
        );
    }
    // The teardown just killed the process, so the verdict it produced no
    // longer describes anything. Same rule, same function — this is the
    // second exit path the inline version missed.
    expire_verdict(
        &driver,
        &mut last_verify,
        &mut last_verify_at,
        &mut last_failures,
    );

    // The final word: whatever the teardown left behind — an undead VPP
    // that refused to die, a release that failed after `Stopped`, the
    // incompatibility that ended supervision — is on the record.
    publish(
        &driver,
        &runtime,
        &last_verify,
        &last_verify_at,
        &terminal,
        &teardown_failures,
        resources_leaked,
        &last_failures,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An identical steering request is answered without the loop exactly
    /// where it would not act: nothing steered or wanted, or a state whose
    /// admission rule would refuse it untouched.
    ///
    /// Derived from the loop's own `refusal` rather than a list of states,
    /// so a state that starts admitting a request starts going to the loop
    /// without this test being edited — and the verdict cannot drift from
    /// the rule it summarises.
    #[test]
    fn a_resend_is_inert_exactly_where_the_loop_would_not_act() {
        // Exhaustive by construction: a new variant stops this compiling.
        let all = [
            State::Stopped,
            State::Backoff,
            State::Starting,
            State::Syncing,
            State::Verifying,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ];
        let _every_variant_listed = |s: State| match s {
            State::Stopped
            | State::Backoff
            | State::Starting
            | State::Syncing
            | State::Verifying
            | State::Ready
            | State::Steered
            | State::AdoptedResyncing => (),
        };
        for state in all {
            // Nothing steered or wanted: inert both ways, in every state.
            let rest = ResendVerdict::observe(state, false);
            assert!(rest.inert(true) && rest.inert(false), "{state:?}");

            // Something steered or wanted: a lever wherever the loop would
            // admit it — the "ask now" retry and the drift repair for a
            // steer, the rollback's retry for a removal — and inert where
            // the loop would refuse it untouched.
            let intended = ResendVerdict::observe(state, true);
            for want_steer in [true, false] {
                assert_eq!(
                    intended.inert(want_steer),
                    refusal(state, want_steer).is_some(),
                    "{state:?} want_steer={want_steer}"
                );
                // With a want, that inertness rests on the state alone —
                // the half a pass in flight can overturn. At rest it
                // never does.
                assert_eq!(
                    intended.state_dependent(want_steer),
                    intended.inert(want_steer),
                    "{state:?} want_steer={want_steer}"
                );
                assert!(!rest.state_dependent(want_steer), "{state:?}");
            }
        }
        // The hardware case by name: a keep-VPP restart adopts a steered
        // VPP, so the want is recorded and the state is AdoptedResyncing.
        assert!(ResendVerdict::observe(State::AdoptedResyncing, true).inert(true));
        // And a snapshot nobody observed vouches for nothing.
        let unknown = ResendVerdict::default();
        assert!(!unknown.inert(true) && !unknown.inert(false));
    }

    fn published_with(state: State, resend: ResendVerdict) -> Published {
        Published {
            report: HealthReport::healthy(),
            metrics: String::new(),
            state,
            api_error: None,
            terminal: None,
            teardown_failures: Vec::new(),
            resources_leaked: false,
            last_failures: Vec::new(),
            store_error: None,
            resend,
        }
    }

    /// The service reads the verdict from its latest snapshot — and a loop
    /// that is not running any more can act on nothing, so its frozen
    /// `Steered` snapshot does not send a no-op reload to wait out the
    /// budget in a slot nobody reads.
    #[test]
    fn a_dead_loop_is_asked_for_nothing() {
        let steered = published_with(State::Steered, ResendVerdict::observe(State::Steered, true));
        let live = SupervisionService::wedged_for_test(steered.clone());
        assert_eq!(
            live.resend_advice(true),
            ResendAdvice::Send,
            "live and steered: the repair lever"
        );
        let _ = live.stop();

        let dead = SupervisionService {
            shared: Arc::new(Shared::new(Some(steered), 1)),
            thread: None,
        };
        assert!(!dead.is_alive());
        assert_eq!(dead.resend_advice(true), ResendAdvice::Skip);
        assert_eq!(dead.resend_advice(false), ResendAdvice::Skip);
    }

    /// A state-dependent verdict is trusted outright only from a settled
    /// snapshot. From one a pass may be moving past, the reload skips the
    /// wait but nudges; at rest, no pass can overturn it, so neither
    /// matters.
    #[test]
    fn only_a_stale_state_dependent_verdict_asks_for_a_nudge() {
        let adopted = || {
            published_with(
                State::AdoptedResyncing,
                ResendVerdict::observe(State::AdoptedResyncing, true),
            )
        };
        let (mid, _) = SupervisionService::stub_for_test(adopted(), true, None);
        assert_eq!(mid.resend_advice(true), ResendAdvice::SkipAndNudge);
        let (settled, _) = SupervisionService::stub_for_test(adopted(), false, None);
        assert_eq!(settled.resend_advice(true), ResendAdvice::Skip);
        let at_rest = published_with(
            State::Syncing,
            ResendVerdict::observe(State::Syncing, false),
        );
        let (rest, _) = SupervisionService::stub_for_test(at_rest, true, None);
        assert_eq!(rest.resend_advice(true), ResendAdvice::Skip);
        assert_eq!(rest.resend_advice(false), ResendAdvice::Skip);
        for svc in [mid, settled, rest] {
            let _ = svc.stop();
        }
    }

    /// A factory that FAILS is an attach failure carrying its own
    /// reason — this is the path a version-skewed VPP takes, since the
    /// attach wiring verifies the API before it commits to adopting.
    #[test]
    fn a_factory_error_fails_start_with_its_own_reason() {
        let result = SupervisionService::start(
            "vpp-offload",
            Box::new(|| Err("API mismatch for `ip_route_add_del`".into())),
        );
        let err = result.err().expect("start must fail");
        assert!(err.contains("API mismatch"), "{err}");
    }

    /// A factory error carrying the marker survives to the caller, so a
    /// rollback can be suppressed.
    ///
    /// The pre-publish panic is not the only way a failed attach can leave a
    /// live VPP: a factory that adopted a recorded process and THEN failed —
    /// an unreadable boot id, a pidfd that will not open — leaves it running
    /// just the same. `start` forwards factory errors verbatim, so the
    /// marker has to survive that forwarding for the distinction to reach
    /// the caller who decides whether to unbind a VF.
    #[test]
    fn a_marked_factory_error_reaches_the_caller_intact() {
        let err = SupervisionService::start(
            "vpp-offload",
            Box::new(|| {
                Err(format!(
                    "{MAY_HOLD_RESOURCES}: adopted pid 4242, then failed"
                ))
            }),
        )
        .err()
        .expect("start must fail");
        assert!(
            may_hold_resources(&err),
            "the caller cannot tell this from a clean failure and will roll back: {err}"
        );
        assert!(err.contains("adopted pid 4242"), "{err}");
    }

    /// An ordinary factory error must NOT be marked, or every failed attach
    /// would leak its VF rather than rolling back.
    #[test]
    fn an_ordinary_factory_error_is_not_marked() {
        let err = SupervisionService::start(
            "vpp-offload",
            Box::new(|| Err("API mismatch for `ip_route_add_del`".into())),
        )
        .err()
        .expect("start must fail");
        assert!(!may_hold_resources(&err), "{err}");
    }

    /// A pre-publish panic must SAY that resources may be held.
    ///
    /// The twin of the post-publish panic path, and it was left uncovered
    /// when that one was fixed. Nothing here can tear down: the thread
    /// unwound, and unwinding dropped `Runtime`, which drops the VPP
    /// process handle without terminating the process. So the only remedy
    /// is an error an operator can act on — and a marker `bring_up` can
    /// match on, because its rollback must NOT release a VF that a live VPP
    /// may still be DMAing through.
    #[test]
    fn a_pre_publish_panic_says_resources_may_be_held() {
        let err = SupervisionService::start(
            "vpp-offload",
            Box::new(|| panic!("initial injection panicked on purpose")),
        )
        .err()
        .expect("start must fail");
        assert!(
            err.starts_with(MAY_HOLD_RESOURCES),
            "the caller cannot distinguish this from a clean failure: {err}"
        );
        assert!(err.contains("STILL RUNNING"), "{err}");
        assert!(
            err.contains("detach --all"),
            "the remedy must be named: {err}"
        );
    }

    /// A factory that PANICS must not leave a dead thread behind a
    /// health check that would go on reading frozen status as current.
    #[test]
    fn a_panicking_factory_fails_start_synchronously() {
        let result = SupervisionService::start(
            "vpp-offload",
            Box::new(|| panic!("factory failed on purpose")),
        );
        let err = result
            .err()
            .expect("start must fail, not hand back a dead loop");
        assert!(err.contains("panicked"), "{err}");
    }
}
