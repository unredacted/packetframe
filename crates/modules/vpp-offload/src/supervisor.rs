//! Supervision state machine for the VPP child.
//!
//! Pure logic: no processes, no sockets, no clock reads. Everything
//! arrives as an [`Event`] and leaves as an [`Action`], which is what
//! makes the ordering rules below testable at all — the failure modes
//! that matter (a crash while steered, an adoption of a healthy VPP, a
//! restart racing a resync) are exactly the ones that are miserable to
//! reproduce against a live process.
//!
//! Four ordering rules are encoded here, each from a specific way this
//! can go wrong:
//!
//! 1. **Steering is never enabled before a verified resync.** MCAM
//!    diverts by allowlist, not by what we managed to install, so
//!    steering into an unverified FIB blackholes whatever is missing —
//!    and the diverted packet cannot fall back to the eBPF tier
//!    because the hardware already took it.
//! 2. **On process death while steered, steering dies FIRST.** That is
//!    the ≤50 ms number: until the MCAM rules are gone, every steered
//!    packet is going to a VF nothing is servicing. Restart comes
//!    after.
//! 3. **Adoption does NOT unsteer.** A packetframe restart that finds
//!    a healthy VPP still forwarding must resync and verify *while
//!    traffic keeps flowing*; tearing steering down to rebuild it
//!    would create precisely the outage adoption exists to avoid.
//! 4. **No restart while a resync is in flight.** Backoff is measured
//!    against the recovery budget, so a crash loop cannot become a
//!    resync loop that never converges.

use std::time::Duration;

/// Ceiling on restart backoff.
///
/// Deliberately below the published 90 s recovery number: a backoff
/// longer than the recovery budget would mean the *waiting* dominates
/// the outage, and the operator-visible promise would be a function of
/// this constant rather than of how long a resync actually takes.
pub const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// First retry delay. Short because the common crash is a transient
/// one and the FIB is still warm in bird's mirror.
pub const BASE_BACKOFF: Duration = Duration::from_millis(250);

/// How long VPP may take to answer its binary API after spawn before
/// we give up on it.
///
/// Without this, `Starting` is a **trap with no exit**. A VPP that
/// lives but deadlocks before opening its API socket generates no
/// event at all: `ApiUp` never arrives, the pidfd stays quiet because
/// the process is alive, and the wedge detector cannot help because it
/// only starts once the API has answered at least once. Forwarding
/// would stay down until an operator noticed.
///
/// Generous, because startup genuinely takes time on this platform:
/// VPP allocates and faults in a multi-GB main heap on 512 MiB
/// hugepages, then probes and attaches the device. Being wrong in the
/// slow direction costs a longer first attach; being wrong in the fast
/// direction restart-loops a VPP that was about to come up.
pub const API_STARTUP_BUDGET: Duration = Duration::from_secs(60);

/// How long a resync + verify cycle may take before we treat it as
/// hung.
///
/// Same failure shape as [`API_STARTUP_BUDGET`]: a resync that never
/// finishes emits neither `SyncComplete` nor a failure, so `Syncing`
/// would also be a trap. Sized above the ≤60 s convergence budget the
/// full v4 table is measured against, with room for the verify pass —
/// exceeding it means something is wrong, not merely slow.
pub const CONVERGENCE_BUDGET: Duration = Duration::from_secs(120);

/// The slowest FIB read the convergence budget is sized against, in
/// routes per second.
///
/// Conditions, named because a rate is not a constant until they are:
/// the primary on 2026-09-26, ~1.09M routes, the eBPF tier carrying all
/// traffic and the host CPU-starved — an unsteered `ip_route_dump` there
/// took under three minutes (≥ ~6k routes/s). An unloaded shadow reads
/// 1.05M in ~5.4 s, so this is the bad end by more than an order of
/// magnitude, with a third of margin on top of what was measured.
pub const DUMP_RATE_FLOOR_PER_SEC: u64 = 4_000;

/// How many table-length stalls one convergence budget covers.
///
/// A step that loses the API mid-read is resumed on the same VPP and
/// reads again from the start (the dump is all-or-nothing), and an
/// interruption never extends the deadline — so a budget that fits one
/// read on a big table ends the first retry at the deadline. Two reads is
/// one retry.
pub const CONVERGENCE_ATTEMPTS: u32 = 2;

/// Absolute ceiling on the scaled convergence budget. A stall this long
/// is not a busy host; the deadline still has to end it.
pub const CONVERGENCE_BUDGET_CAP: Duration = Duration::from_secs(600);

/// The convergence budget for a table of `routes`, given the slowest FIB
/// read observed so far (`observed_dump`, real clock).
///
/// The flat [`CONVERGENCE_BUDGET`] was sized for the resync + verify of a
/// table converging at full speed, and every progress signal extends it —
/// so what it really bounds is the gap between two of them. The widest
/// legitimate gap is one blocking call that is proportional to the table:
/// the FIB dump, which on a loaded box outran 120 s on its own. So the
/// budget covers [`CONVERGENCE_ATTEMPTS`] of the slower of the estimate
/// at [`DUMP_RATE_FLOOR_PER_SEC`] and what a dump here actually took,
/// never below the flat budget and never above
/// [`CONVERGENCE_BUDGET_CAP`]. The wedge detector's liveness budget is a
/// different question — "is VPP answering" — and is untouched by this.
pub fn convergence_budget(routes: u64, observed_dump: Option<Duration>) -> Duration {
    let estimate = Duration::from_secs(routes.div_ceil(DUMP_RATE_FLOOR_PER_SEC));
    let one = estimate.max(observed_dump.unwrap_or_default());
    one.saturating_mul(CONVERGENCE_ATTEMPTS)
        .clamp(CONVERGENCE_BUDGET, CONVERGENCE_BUDGET_CAP)
}

/// A group of states that share one deadline.
///
/// Exists so a multi-state phase is bounded as a whole rather than
/// per-state. Startup is one state today, but naming it keeps the
/// schedule from having to infer the grouping from a duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhaseKind {
    /// Spawned, waiting for the API to answer.
    Startup,
    /// Attach → resync → verify, budgeted as one cycle.
    Convergence,
}

/// One step of the attach → resync → verify pipeline, as named by an
/// interruption that must resume it.
///
/// Ordered as the pipeline is: resuming from an earlier step re-runs
/// every later one, so when a batch reports two interruptions — an
/// attach that lost the API, then the resync behind it finding the
/// transport already gone — the earlier step is the one to resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConvergenceStep {
    Attach,
    Resync,
    Verify,
}

/// Where the supervised VPP is in its lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing running; not trying to.
    Stopped,
    /// Waiting out a backoff before the next start attempt.
    Backoff,
    /// Process exists, API not yet answering.
    Starting,
    /// API answering; devices attached; FIB resync in flight.
    Syncing,
    /// Resync drained; readback verification in flight.
    Verifying,
    /// Verified. Steering may be enabled — and only from here.
    Ready,
    /// Traffic is being diverted to VPP.
    Steered,
    /// Adopted a running VPP that is still steered. Resync and verify
    /// run WITHOUT tearing steering down (rule 3), so this is
    /// deliberately distinct from `Syncing`.
    AdoptedResyncing,
}

impl State {
    /// Whether a supervised process exists that could die or wedge.
    ///
    /// `Backoff` deliberately counts as NO process: the previous one
    /// is already dead and its failure already counted. Without this,
    /// a ping timeout landing just after an exit is handled would
    /// count a second failure and double the backoff for one crash.
    pub fn has_process(self) -> bool {
        !matches!(self, State::Stopped | State::Backoff)
    }

    /// Whether a steering change can be applied from here.
    ///
    /// This is the state machine's own admission rule, not a fact about
    /// the world derived from the state — which is what the NOTE below
    /// forbids. `apply_steering` refuses anywhere else, because a steer
    /// request that outlives a crash and fires against the replacement
    /// is not what the operator asked for.
    ///
    /// It lives here because the health surface has to say the same
    /// thing: the drift line names `packetframe reconfigure` as the
    /// remedy, and during an adopted deferral that command is refused —
    /// so the message and the gate must not be able to disagree. They
    /// were two copies for one round and the message was wrong for half
    /// the states it could appear in (measured on the shadow,
    /// 2026-08-11).
    ///
    /// Deliberately NOT the same predicate as `nominal()`'s
    /// arrived-check, which happens to test the same two variants today
    /// for an unrelated reason.
    pub fn accepts_steering_changes(self) -> bool {
        matches!(self, State::Ready | State::Steered)
    }

    /// Whether traffic may be taken OFF from here — a strictly wider
    /// set than [`Self::accepts_steering_changes`].
    ///
    /// The asymmetry is deliberate. A steer that fires mid-convergence
    /// may not be what the operator asked for by the time it lands, so
    /// it is refused; a REMOVAL is always what they asked for, and
    /// refusing it is what left an adopted deferral holding traffic on
    /// VPP with no graceful way off. That deferral can hold
    /// indefinitely — a feed whose churn never yields the quiet the
    /// release gate needs never releases it — and for its whole length
    /// `steer off` answered "not converged" while the eBPF tier was
    /// NOT carrying the traffic. The blunt teardown still worked, but
    /// "stop the daemon" is not a rollback lever.
    ///
    /// Converging states only. `Stopped`/`Backoff`/`Starting` are
    /// excluded because there is no process to ask, and the teardown
    /// path emits its own `Unsteer` for the rules a record names.
    pub fn accepts_steering_removal(self) -> bool {
        self.accepts_steering_changes()
            || matches!(
                self,
                State::Syncing | State::AdoptedResyncing | State::Verifying
            )
    }
}
// NOTE: there is deliberately no `State::is_converging()`. Deriving
// "a resync is in flight" from the lifecycle state is what broke rule
// 4: `fail()` moves the state to `Backoff`, which is not a converging
// state, so the guard vanished exactly when VPP died mid-convergence.
// Ask `Supervisor::is_converging()`, which tracks the real thing.
// `State::is_steered()` is absent for the same reason.

/// Something that happened to the supervised process or its FIB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Operator or module asked for VPP to be running.
    StartRequested,
    /// A child was spawned successfully.
    Spawned,
    /// fork/exec failed — the binary is missing, not yet installed, or
    /// the mount is briefly unavailable. Distinct from
    /// `ProcessExited` because no process ever existed, so no pidfd
    /// will report anything and the retry has to be driven from here.
    SpawnFailed,
    /// A pre-existing VPP was adopted from the state file. `steered`
    /// records whether its MCAM rules are still in place, which
    /// decides whether we may keep traffic flowing through it.
    Adopted {
        steered: bool,
    },
    /// The runtime's deferred adopted reconciliation reports that the
    /// route source is loaded and quiet. The eBPF tier consumes the
    /// same mirror commits, so it is equally loaded — meaning it can
    /// carry the traffic while VPP's FIB is read. And it must:
    /// `ip_route_dump` is not mp-safe, so VPP processes it with every
    /// worker parked in barrier sync — ~5.4 s of the NIC dropping
    /// frames no counter sees, at the reference table (shadow,
    /// 2026-08-09). Meaningful only while an adopted resync is
    /// deferred; every other state ignores it as stale.
    FallbackSettled,
    /// The inverse: readiness was REVOKED after the unsteer had
    /// already been acknowledged — the feed dropped in the window
    /// between the acknowledgement and the FIB dump. The adopted
    /// VPP's FIB is still intact (nothing has touched it yet), so the
    /// safe recovery is to put traffic BACK on it and return to
    /// waiting, rather than leaving it idle while the fallback loses
    /// routes underneath the traffic (review finding). Meaningful
    /// only in `AdoptedResyncing`; elsewhere it is stale.
    FallbackRevoked,
    /// The binary API answered.
    ApiUp,
    /// The pending map drained to empty.
    SyncComplete,
    /// Readback verification finished.
    VerifyPassed,
    VerifyFailed,
    /// The verify of a ledger SEEDED from the previous process's preserved
    /// record found VPP disagreeing with it — a prefix absent, or held
    /// through other paths.
    ///
    /// Not `VerifyFailed`, because what it disproves is the record, not
    /// VPP. `VerifyFailed` is restart-worthy on the reasoning that a fresh
    /// resync rebuilds a wrong FIB (see `Verdict::event`); here the FIB
    /// may be perfectly good and only our belief about it wrong, and the
    /// remedy for a wrong belief is to read the FIB — the dump path every
    /// adoption took before the record existed. So: traffic comes off VPP
    /// first (a disproved seed is not a FIB to forward on), and the resync
    /// starts over from the dump. The runtime has already discarded the
    /// seeded ledger, so the restarted resync cannot mistake it for a
    /// completed read. A mismatch on THAT pass is an ordinary
    /// `VerifyFailed`.
    PreservedLedgerRejected,
    /// Verification found nothing *wrong*, but the FIB is **incomplete**:
    /// routes are withheld at the capacity high-water mark or
    /// unresolvable.
    ///
    /// A third outcome because collapsing it into either of the other two
    /// is wrong in a different way. As `VerifyFailed` it would cycle a
    /// perfectly healthy VPP and turn the designed response to a table
    /// that outgrew its heap into a restart loop. As `VerifyPassed` it
    /// re-steers traffic into a FIB known to be missing prefixes —
    /// `VerifyOutcome::passed()` deliberately ignores `withheld`, and
    /// `SinkCounts::blocks_first_steer()` was the intended gate but
    /// nothing consulted it, so a restart of a previously-steered VPP
    /// would divert traffic into the incomplete table and blackhole
    /// exactly the prefixes that did not fit.
    ///
    /// So: reach `Ready` without restarting, and do **not** steer. The
    /// want is preserved, so the next complete verify re-steers.
    VerifyIncomplete,
    /// A step in the attach → resync pipeline failed outright: the
    /// device would not attach, or the transport broke mid-drain.
    ///
    /// Distinct from `VerifyFailed`, which means "VPP is answering and
    /// its FIB is wrong". This means the pipeline itself did not run.
    /// Without it a deterministic attach failure would sit in `Syncing`
    /// until `CONVERGENCE_BUDGET` expired — two minutes of waiting for
    /// something already known to have failed.
    ConvergenceFailed,
    /// A pipeline step lost the binary API — a reply outran the socket
    /// deadline, or the socket closed — with nothing said about the
    /// process itself.
    ///
    /// NOT a `ConvergenceFailed`, and the difference is the most
    /// expensive one in this module. On a starved host (softirq ~60%
    /// during a daemon restart) an adoption's dump hit its socket
    /// deadline, the `EAGAIN` was reported as a failed pipeline, and
    /// `fail()` killed the adopted VPP — then did the same to three
    /// fresh spawns whose attach timed out the same way, before a
    /// fourth re-converged ~1.09M routes from nothing. VPP was slow,
    /// not dead. A teardown is the costliest recovery there is, and on
    /// a steered adoptee a dangerous one: steering must come down
    /// first, and a respawn restarts the octeon port.
    ///
    /// So the step is held for resumption on the SAME process, and the
    /// evidence that decides otherwise is the evidence that always
    /// decides: `ProcessExited` from the pidfd, `Wedged` from the
    /// detector — which keeps its published budget while steered — and
    /// `PhaseTimedOut`, whose deadline an interruption never extends.
    ConvergenceInterrupted {
        step: ConvergenceStep,
    },
    /// The binary API answers again after a [`Self::ConvergenceInterrupted`]:
    /// the driver has reconnected, VPP has answered a ping sent since,
    /// and the resume backoff has elapsed. Resumes the interrupted step
    /// and everything after it; stale anywhere nothing is interrupted.
    ApiRestored,
    /// Steering rules installed.
    Steered,
    /// A reconcile ran against a target that asks for **no port**: the
    /// NIC now holds nothing, and nothing is wanted.
    ///
    /// The third outcome of `Action::Steer`, and the one whose absence
    /// made `steer off` unrecoverable. `steer` reconciles, so a target
    /// with no port is a legitimate thing to reconcile to — but with
    /// only `Steered` and `SteerFailed` to report it in, it had to
    /// refuse, and it refused *before* the stale-rule removal. So an
    /// `unsteer` the NIC declined (rules stay in the ledger, `steered`
    /// stays true, the VF stays withheld — by design) left every later
    /// convergence re-emitting `Action::Steer` into that same refusal,
    /// with the rules still diverting traffic the operator had asked it
    /// to stop diverting. Reported, but unfixable by the module.
    ///
    /// Distinct from [`Self::Unsteered`] in exactly one respect, and it
    /// is the load-bearing one: this retires the WANT as well. An
    /// `Unsteered` on the adopted path must leave `steer_wanted` set so
    /// the next `VerifyPassed` re-steers; this one arrives from a
    /// config that asks for nothing, so leaving the want set parks the
    /// module in `steering intended but not in place` forever — the
    /// same permanent-Degraded shape the shadow hit on 2026-08-07.
    NothingToSteer,
    /// The process exited — from pidfd, not SIGCHLD, because adoption
    /// reparents the child and SIGCHLD would never arrive.
    ProcessExited {
        status: Option<i32>,
    },
    /// The API ping did not answer within its interval. The process is
    /// alive but not scheduling; treated as death because a wedged
    /// forwarder drops exactly as thoroughly as a dead one.
    Wedged,
    /// The current phase outran its budget — [`API_STARTUP_BUDGET`] in
    /// `Starting`, the convergence budget while converging
    /// ([`CONVERGENCE_BUDGET`], scaled to the table by
    /// [`convergence_budget`]).
    ///
    /// Exists because those phases are otherwise **exitless**: a VPP
    /// that is alive but not answering, or a resync that never
    /// finishes, produces no event whatsoever. The caller arms a
    /// deadline from [`Supervisor::phase_budget`] and sends this when
    /// it fires.
    PhaseTimedOut,
    /// Installing the MCAM rules failed. The dataplane is verified but
    /// traffic is not going where it was asked to go.
    ///
    /// `rules_remain` is **observed from the steering ledger**, not
    /// inferred: [`crate::ntuple::NtupleSteering::steer`] rolls back
    /// all-or-nothing, so a failure may leave the NIC empty (clean
    /// rollback) or holding rules the NIC refused to delete — and on a
    /// *reconcile* of an already-steering port the rollback removes the
    /// rules that were working a moment ago. Nothing in the lifecycle
    /// state distinguishes those, so the executor reads the ledger and
    /// says which.
    ///
    /// Guessing either way is wrong in a way that matters. Assuming
    /// rules remain reports a steered, healthy offload over an empty NIC
    /// — traffic is on the eBPF tier and every surface says otherwise.
    /// Assuming they are gone suppresses the `Unsteer` teardown owes and
    /// releases a VF that MCAM may still target.
    SteerFailed {
        rules_remain: bool,
    },
    /// The first-steer hold kept a steer that would divert more traffic
    /// onto VPP from the NIC (`runtime::SteerOutcome::Held`).
    ///
    /// NOT a failure, and the difference is the state: nothing was
    /// attempted, so nothing rolled back and nothing moved. A port in
    /// `Steered` stays there with its traffic on VPP — reported as
    /// `SteerFailed` it went to `Ready`, the steered-state gauge dropped,
    /// and the journal said traffic was on the eBPF tier while it was not
    /// (review finding, PR #333). One held from `Ready` stays in `Ready`,
    /// `steered` untouched: a convergence's re-assert over a steered
    /// adoption waits there for its acknowledgement, as every re-assert
    /// does. The want is kept, and the addition is remembered as held so
    /// the retry re-attempts it from `Steered` too
    /// ([`Supervisor::steer_retry_pending`]).
    SteerHeld,
    /// MCAM rules are confirmed removed.
    ///
    /// Steering is only believed *down* on this acknowledgement, for
    /// the same reason it is only believed *up* on `Steered`: an
    /// optimistic clear meant a later teardown saw `steered == false`,
    /// emitted no `Unsteer`, and happily released a VF that MCAM was
    /// still pointing traffic at.
    Unsteered,
    /// Removing the MCAM rules failed. Traffic is still diverted to a
    /// dataplane we are trying to stop — `steered` stays true so every
    /// later teardown keeps trying and keeps withholding the VF.
    UnsteerFailed,
    /// The process survived termination (uninterruptible sleep, most
    /// likely on a VFIO or DMA call).
    ///
    /// Blocks the restart: spawning a second VPP while the first still
    /// owns the API socket and can DMA through the VF is worse than
    /// staying down. Cleared when the pidfd finally reports the exit.
    TerminationFailed,
    /// An aborted resync or verify has actually finished unwinding.
    ///
    /// The supervisor cannot observe this itself: the work runs in the
    /// caller's task, so only the caller knows when it has stopped
    /// touching the transport. Until it arrives,
    /// [`Supervisor::may_restart`] stays false so a restart cannot
    /// stack a second load onto one VPP.
    ConvergenceStopped,
    /// Backoff elapsed.
    BackoffElapsed,
    /// This attach inherited MCAM rules with no process behind them.
    ///
    /// Steering is NIC state, so a VPP that died steered leaves its
    /// rules diverting allowlisted traffic into a VF nothing is
    /// servicing — a blackhole that started when it died and that a
    /// fresh spawn does not end, since reaching `Ready` takes a full
    /// convergence and the machine never steers a first attach on its
    /// own.
    ///
    /// Reported rather than cleaned up by the caller so the ordinary
    /// teardown ordering handles it: `Unsteer` first, and if the NIC
    /// refuses, `steered` stays true and the VF stays withheld. The
    /// *want* is recorded too — steering was established and never
    /// deliberately stopped — so the replacement re-steers once it
    /// verifies, which is what closes the blackhole.
    InheritedSteering {
        /// Does the CONFIG still ask this deployment to steer?
        ///
        /// Carried rather than assumed. Inheriting rules means the NIC
        /// holds them; it does not mean the operator still wants them.
        /// With `steer off` in the file, forcing the want on left the
        /// module permanently `steering intended but not in place` —
        /// the unsteer cleared `steered`, the target had no ports, and
        /// every retry failed with "nothing to steer" (shadow,
        /// 2026-08-07).
        still_configured: bool,
    },
    /// The config asks for steering from the start (`steer-at-start on`
    /// with a port at `steer on`): record the want before VPP is up, so
    /// the end of the first convergence steers without an operator's
    /// lever move.
    ///
    /// The want and nothing else, exactly what a lever move that a gate
    /// declined leaves ([`Self::SteerDeferred`]): every gate still
    /// applies. A verify that is not clean parks in `Ready`; the
    /// completeness or seeded door, the first-steer hold and the dark
    /// member check refuse inside the effect and keep the want; and
    /// [`Self::SteerUnblocked`] retries once nothing refuses. What changes
    /// is only who moved the lever: the config, at start, where the
    /// operator would otherwise do it once VPP is ready. Legal before the
    /// first convergence ends, never after: from `Ready` it would be a
    /// lever move by config edit, which this module refuses to make.
    SteerWantedAtStart,
    /// The operator turned the canary lever ON: a `steer on` appeared,
    /// or the allowlist changed under a port that is already steering.
    ///
    /// Distinct from `VerifyPassed`'s automatic re-steer because the
    /// machine deliberately never steers a first attach on its own —
    /// that decision is the operator's, and this is how they make it
    /// without a restart. The caller must have called
    /// [`crate::runtime::Steering::retarget`] first; `Action::Steer`
    /// reconciles the NIC to whatever the target now is.
    SteerRequested,
    /// The operator asked to steer and the caller declined **before
    /// attempting it** — the FIB gate in
    /// [`crate::service`]`::apply_steering`, which refuses a first steer
    /// while routes are withheld, unresolvable or still installing.
    ///
    /// Records the want and does nothing else. Deliberately NOT
    /// [`Self::SteerFailed`], which asserts an attempt that this path
    /// never made: `rules_remain` is documented as read from the
    /// steering ledger after a rollback, and an operator reading
    /// `SteerFailed` in a log goes looking for a NIC that refused an
    /// insert. This module has spent several rounds separating "asked
    /// for and broken" from "never attempted"; a second event is
    /// cheaper than blurring that again.
    ///
    /// Without it the same operator action retried or not depending on
    /// which gate caught it. A steer refused by the completeness gate
    /// goes through `Action::Steer`, so the refusal becomes
    /// `SteerFailed` and the want survives to be retried; one refused by
    /// the FIB gate returned before the request ever entered the
    /// machine, so nothing was recorded and the offload stayed down
    /// until a human asked a second time (review finding, PR #160).
    SteerDeferred,
    /// The gates that refused a wanted steer now permit one.
    ///
    /// The caller owns both the observation and its pacing, the same
    /// division as [`Self::FallbackSettled`]: the supervisor holds no
    /// clock and cannot read a completeness verdict or a route ledger,
    /// so it cannot notice this itself. See
    /// [`crate::driver::STEER_RETRY_EVERY`] for the pacing, which is
    /// what keeps a permanently-refusing gate from becoming a hot loop.
    ///
    /// Exists because a refused steer was otherwise never retried at
    /// all. The refusal leaves `steer_wanted` set and settles in
    /// `Ready`, and the only two things that emit [`Action::Steer`] are
    /// the verify at the end of a convergence — which does not recur in
    /// steady state — and an explicit `packetframe reconfigure`. So an
    /// operator turning the canary lever while bird's dump was behind
    /// got a refusal, the mirror caught up a minute later, and the
    /// module sat in `Ready` knowing it wanted to steer and saying so in
    /// its health line until a human asked again (found reviewing #157).
    ///
    /// Deliberately NOT a want in itself: it acts only where one is
    /// already recorded, so it can never steer a first attach on its
    /// own. [`Supervisor::steer_intended`] holds that distinction.
    SteerUnblocked,
    /// A fresh VPP still loading holds every route its `direction dst`
    /// ports' traffic can match, and steering is wanted: those ports may
    /// steer now, ahead of the rest of the table (the inbound-first steer,
    /// `docs/runbooks/vpp-early-steer-design.md`, last section).
    ///
    /// Observed by the driver, as [`Self::SteerUnblocked`] is; acts only
    /// in `Syncing`, only on a want already recorded, and only while
    /// nothing is steered. The action's acknowledgement is the ordinary
    /// `Steered`, which marks the machine steered without leaving
    /// `Syncing`: every teardown from there unsteers first, and the
    /// verify at the end of the load re-steers the whole target, as it
    /// does for any want.
    InboundReady,
    /// The steering target changed under an inbound-first steer while the
    /// load runs: the early rules come off, the want stays, and the gate
    /// re-arms for the new target ([`Self::InboundReady`] again). The
    /// caller has already retargeted.
    InboundRetargeted,
    /// VPP's FIB holds no routes while traffic is steered into it.
    ///
    /// Every steered packet is then dropped inside VPP, where the eBPF
    /// tier would have handed the same traffic to the kernel — strictly
    /// worse than the fallback the offload sits in front of. Measured on
    /// the lab rig (2026-09-24): the FRR feed's nexthop went away, all
    /// 7,830 routes withdrew, VPP held 0 installed, and every health
    /// surface stayed green with the port steered, because the verify
    /// verdict that passed 23 minutes earlier does not re-run in steady
    /// state. On a production box the same thing is an FRR session drop.
    ///
    /// Observed by the driver (the supervisor reads no ledger), only
    /// from `Steered`. An adopted deferral is not `Steered` and its
    /// ledger is legitimately empty until the dump, so it never fires
    /// there. Only a completely empty table triggers it, so ordinary
    /// churn cannot flap it.
    TableEmptied,
    /// The operator turned the canary lever OFF — the rollback landing
    /// zone. Membership stays, the FIB stays synced, traffic goes back
    /// to the fallback tier.
    UnsteerRequested,
    /// Operator asked for a clean stop.
    StopRequested,
    /// The operator asked for the running VPP to be replaced by a fresh
    /// process while the daemon keeps running (`packetframe vpp
    /// restart`): typically a newly installed VPP package.
    ///
    /// The crash path made deliberate, and different from it in two
    /// respects. It is not a failure, so the consecutive-failure count
    /// and its backoff are untouched. And the old process is alive and
    /// may be carrying traffic, so the kill waits for the unsteer to be
    /// ACKNOWLEDGED: a refused unsteer cancels the restart and leaves VPP
    /// running and steered, where the crash path kills regardless (its
    /// process is already gone). Rule 2 applies in its strict form here.
    ///
    /// The want is carried as it stands: wanted now means steered again
    /// once the fresh load verifies, through every gate a first steer
    /// passes. Unlike a crash it is never inferred from rules in place,
    /// which outlive a `steer off` the NIC refused. Legal wherever a process exists; elsewhere
    /// the supervisor is already about to spawn the binary on disk.
    RestartRequested,
}

/// What the caller must do. Ordering within a single transition is
/// significant and given as a `Vec`, because "unsteer then restart"
/// and "restart then unsteer" differ by an outage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Re-install steering for an adopted VPP whose reconciliation was
    /// revoked after the unsteer — WITHOUT the completeness gate that
    /// [`Action::Steer`] runs through. The gate protects traffic from
    /// a VPP synced off an incomplete MIRROR; the adoptee's FIB was
    /// never built from the mirror, and a condemning verdict is
    /// exactly when traffic belongs back on it (review finding: the
    /// gate blocked the restoration precisely when its verdict caused
    /// the revocation).
    RestoreSteer,
    /// Remove MCAM rules. First in any teardown.
    Unsteer,
    /// Kill the process if it is still alive.
    Kill,
    /// Spawn a new VPP.
    Spawn,
    /// Attach devices and create interfaces over the API.
    AttachDevices,
    /// Begin a full FIB resync against the authoritative mirror.
    StartResync,
    /// Begin readback verification.
    StartVerify,
    /// Install MCAM steering rules.
    Steer,
    /// Install the inbound-first steer: only the `direction dst` ports'
    /// IPv4 diversions and keeps, while the rest of the table loads. See
    /// [`Event::InboundReady`].
    SteerInbound,
    /// Stop an in-flight resync/verify. Paired with
    /// `Event::ConvergenceStopped`, which reports when it has actually
    /// wound down — the restart waits for that, not for this.
    AbortConvergence,
    /// Arm the backoff timer.
    ArmBackoff(Duration),
    /// Release VF/hugepage resources; terminal.
    ReleaseResources,
}

/// Supervision state plus the backoff schedule.
#[derive(Debug, Clone)]
pub struct Supervisor {
    state: State,
    /// Consecutive failures since the last verified-healthy moment.
    failures: u32,
    /// Whether MCAM rules are diverting traffic RIGHT NOW.
    ///
    /// A field rather than a property of [`State`], because the two are
    /// genuinely orthogonal and adoption proves it: an adopted VPP is
    /// steered while it is still syncing and verifying. Deriving this
    /// from the lifecycle state meant `AdoptedResyncing → Verifying`
    /// silently dropped it, so a verify failure — or a crash, wedge, or
    /// stop during that window — killed VPP *without* removing the
    /// steering rules first, leaving traffic diverted to a VF nothing
    /// was servicing. That is precisely the blackhole the ≤50 ms
    /// teardown rule exists to prevent.
    steered: bool,
    /// Whether steering is *wanted*, as distinct from in place.
    ///
    /// Set when steering has been established, when an adopted VPP came
    /// with rules already live, and when a steer attempt failed —
    /// remembered across a restart so `Ready` knows whether to re-steer
    /// automatically or wait for the operator's canary. Cleared only by
    /// a deliberate full stop.
    ///
    /// Named for the want rather than the past tense (it was
    /// `was_steered`) because the failed-attempt case makes the past
    /// tense wrong: a
    /// first attach whose MCAM insert failed never had steering up, yet
    /// steering is unambiguously wanted. A field whose name mis-describes
    /// its contents is how the next bug gets written.
    steer_wanted: bool,
    /// A steer that would divert more was held ([`Event::SteerHeld`]) and
    /// has not landed since. What lets the retry act from `Steered`, where
    /// nothing is otherwise outstanding. Cleared by any steer outcome that
    /// is not another hold, and by an operator's `steer off`; only read
    /// in `Steered`, which is entered only through `Event::Steered`.
    addition_held: bool,
    /// The want came from `steer-at-start`, not an operator, and steering
    /// has not been in place since. Only for the health row, which tells
    /// "holding as designed" from "intended and broken" with it. Cleared
    /// when steering lands and when the want is withdrawn.
    steer_from_start: bool,
    /// Whether a resync or verify task is still running.
    ///
    /// A field for the same reason `steered` is one: derived from the
    /// lifecycle state it was wrong in exactly the case that matters.
    /// `fail()` moves the state straight to `Backoff`, and `Backoff` is
    /// not a converging state — so `may_restart()` said yes while the
    /// resync task was still unwinding, and rule 4 ("no restart while a
    /// resync is in flight") failed precisely when VPP died *during*
    /// convergence, which is when it is most likely to.
    ///
    /// Only the caller knows when its task has truly stopped, so this
    /// is cleared by `Event::ConvergenceStopped`, not by a state change.
    converging: bool,
    /// A previous process survived termination and may still be alive.
    ///
    /// Blocks the restart. Spawning a second VPP while the first still
    /// owns the API socket and can DMA through the VF is worse than
    /// staying down — and `ArmBackoff` alone would have let
    /// `BackoffElapsed` do exactly that. Cleared only when the pidfd
    /// reports the exit.
    undead: bool,
    /// A pipeline step lost the API and waits to be resumed on this
    /// process — see [`Event::ConvergenceInterrupted`].
    ///
    /// Cleared by the resumption, by anything that ends the convergence
    /// (`fail()`, a stop, a verdict), and never by a state change alone:
    /// the interruption holds the state where it is, which is the point.
    interrupted: Option<ConvergenceStep>,
    /// An operator restart ordered the unsteer and waits for its
    /// acknowledgement before killing ([`Event::RestartRequested`]).
    /// Cleared by the acknowledgement either way, and by anything that
    /// tears the process down first.
    restart_pending: bool,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    pub fn new() -> Self {
        Self {
            state: State::Stopped,
            failures: 0,
            steered: false,
            steer_wanted: false,
            addition_held: false,
            steer_from_start: false,
            converging: false,
            undead: false,
            interrupted: None,
            restart_pending: false,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    /// Whether MCAM rules are currently diverting traffic to VPP.
    pub fn is_steered(&self) -> bool {
        self.steered
    }

    /// Whether steering is *wanted* — in place, or established once and
    /// not deliberately stopped, or attempted and failed.
    ///
    /// This is the predicate `VerifyPassed` uses to decide whether to
    /// re-steer, exposed so the health surface reports the same thing the
    /// machine acts on rather than a second guess at it.
    ///
    /// **Not** config intent: the machine deliberately never steers a
    /// first attach on its own (that is the operator's canary), so a
    /// `steer on` port that has never yet steered and never failed to
    /// reads as not-wanted here. The distinction is real — one is the
    /// designed staging state, the other is a rollout that broke.
    /// A steer wanted since the start by `steer-at-start`, not yet in
    /// place: the designed hold the health row reports as such.
    pub fn steer_from_start(&self) -> bool {
        self.steer_from_start && self.steer_wanted && !self.steered
    }

    pub fn steer_intended(&self) -> bool {
        self.steered || self.steer_wanted
    }

    /// Whether a wanted steer is outstanding and could be retried from
    /// here — the caller's half of [`Event::SteerUnblocked`].
    ///
    /// The caller decides *when* to look at the gates; this says whether
    /// looking is worth anything. It lives here, next to the arm that
    /// acts on the event, for the same reason
    /// [`State::accepts_steering_changes`] does: a predicate the caller
    /// re-derives is a copy, and copies drift apart — twice already in
    /// this file.
    ///
    /// **Not** [`Self::steer_intended`], which is the health surface's
    /// question and answers yes for a port that is steering perfectly
    /// well. This one is only true where something is missing.
    ///
    /// And from `Steered` while an addition is held ([`Event::SteerHeld`]):
    /// the rules in the NIC are the old target's, and the new one waits.
    /// Whether an inbound-first steer could be taken from here — the
    /// caller's half of [`Event::InboundReady`]: a fresh load in
    /// `Syncing`, a want recorded, nothing steered, no step interrupted.
    /// Whether the load is fresh is the caller's to know.
    pub fn inbound_steer_pending(&self) -> bool {
        self.steer_wanted
            && !self.steered
            && matches!(self.state, State::Syncing)
            && self.interrupted.is_none()
    }

    pub fn steer_retry_pending(&self) -> bool {
        self.steer_wanted
            && (matches!(self.state, State::Ready)
                || (matches!(self.state, State::Steered) && self.addition_held))
    }

    /// Whether a steering change that diverts more is held over ports
    /// already steered — the health surface's question, answered by the
    /// field the retry acts on.
    pub fn addition_held(&self) -> bool {
        self.steered && self.addition_held && matches!(self.state, State::Ready | State::Steered)
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }

    /// The pipeline step waiting to be resumed after losing the API, if
    /// any. The driver's half of [`Event::ApiRestored`]: while this is
    /// set it withholds the drain — the step before it did not finish —
    /// and paces the reconnect-and-resume.
    pub fn convergence_interrupted(&self) -> Option<ConvergenceStep> {
        self.interrupted
    }

    /// Backoff for the current failure count: exponential, capped.
    ///
    /// No jitter, deliberately — there is exactly one supervised
    /// process per box and nothing to thunder against, and a
    /// deterministic schedule is one fewer variable when reading a
    /// crash loop out of logs.
    pub fn backoff(&self) -> Duration {
        if self.failures == 0 {
            return BASE_BACKOFF;
        }
        let shift = (self.failures - 1).min(16);
        BASE_BACKOFF
            .checked_mul(1u32 << shift)
            .unwrap_or(MAX_BACKOFF)
            .min(MAX_BACKOFF)
    }

    /// Apply an event, returning the ordered actions to perform.
    pub fn on(&mut self, event: Event) -> Vec<Action> {
        use Event::*;
        use State::*;

        match (self.state, event) {
            // --- starting up ---
            (Stopped, StartRequested) => {
                self.state = Starting;
                vec![Action::Spawn]
            }
            (Backoff, BackoffElapsed) => {
                self.state = Starting;
                vec![Action::Spawn]
            }
            (Starting, Spawned) => vec![],
            // fork/exec itself failed — no process exists, so no pidfd
            // will ever report an exit. Without an explicit event the
            // supervisor would sit in `Starting` forever: `Starting`
            // ignores both StartRequested and BackoffElapsed, so the
            // retry policy it has would never run.
            (Starting, SpawnFailed) => self.fail(),
            // VPP is alive but never answered. Without this the state
            // is exitless — see API_STARTUP_BUDGET.
            (Starting, PhaseTimedOut) => self.fail(),
            (Starting, ApiUp) => {
                self.state = Syncing;
                self.converging = true;
                // Devices first: the FIB paths we are about to install
                // reference interface indices that do not exist until
                // the device is attached and its port interface
                // created.
                vec![Action::AttachDevices, Action::StartResync]
            }

            // --- adoption (rule 3) ---
            (Stopped | Backoff | Starting, Adopted { steered }) => {
                self.steered = steered;
                self.steer_wanted = steered;
                self.converging = true;
                // An adopted VPP is presumed good until proven stale:
                // mark dirty, resync, verify — but do NOT unsteer a
                // correctly-forwarding dataplane to do it.
                self.state = if steered { AdoptedResyncing } else { Syncing };
                vec![Action::AttachDevices, Action::StartResync]
            }

            // --- rule 3, refined by measurement ---
            // Adoption still never tears steering down just to resync —
            // but READING the adopted FIB stalls it: the dump holds
            // VPP's worker barrier for seconds. So once the runtime
            // reports the fallback tier loaded and quiet, unsteering
            // FIRST is what keeps packets flowing, and the dump runs
            // against a VPP carrying nothing. `steer_wanted` was set at
            // adoption and survives, so `VerifyPassed` re-steers on the
            // existing verified path; `steered` clears only on the
            // `Unsteered` acknowledgement, as everywhere else.
            (AdoptedResyncing, FallbackSettled) => {
                if self.steered {
                    vec![Action::Unsteer]
                } else {
                    vec![]
                }
            }
            // The window between the unsteer acknowledgement and the
            // dump: the fallback stopped being ready, the adopted FIB
            // is still whole — re-steer it. `steer_wanted` was set at
            // adoption; a refused steer (the completeness gate, say)
            // lands in the catch-all and the runtime re-asks, paced.
            (AdoptedResyncing, FallbackRevoked) => {
                // On `steer_wanted` alone, NOT `!steered`: a partial
                // restore leaves rules in the NIC and `steered` true —
                // and gating on unsteered-ness is what wedged half the
                // allowlist on the condemned fallback with no retry
                // (review finding). `RestoreSteer` is a reconcile, so
                // re-asking over an already-complete set is a cheap
                // idempotent re-assert, the same move the UniFi wipe
                // recovery leans on.
                if self.steer_wanted {
                    vec![Action::RestoreSteer]
                } else {
                    vec![]
                }
            }
            // A restoration that failed part-way: some rules are in
            // the NIC, some are not. Recorded exactly as reported —
            // `steered` must reflect whether ANYTHING diverts traffic,
            // or the next teardown skips the Unsteer it owes — and the
            // runtime's paced FallbackRevoked keeps re-asking until
            // the reconcile completes.
            (AdoptedResyncing, SteerFailed { rules_remain }) => {
                self.steered = rules_remain;
                vec![]
            }
            // The acknowledgement for that re-steer. Without this arm
            // the catch-all would swallow it and the machine would
            // believe traffic still on the fallback — suppressing the
            // Unsteer that the next gate release owes.
            (AdoptedResyncing, Event::Steered) => {
                self.steered = true;
                vec![]
            }

            // --- converging ---
            //
            // Not while a step is interrupted: the drain that reports
            // this is withheld then, so arriving anyway means something
            // is reporting a table whose attach or resync start never
            // finished — and verify would bless it.
            (Syncing | AdoptedResyncing, SyncComplete) if self.interrupted.is_none() => {
                self.state = Verifying;
                vec![Action::StartVerify]
            }
            // A resync or verify that never finishes is the same trap
            // as a VPP that never answers.
            (Syncing | AdoptedResyncing | Verifying, PhaseTimedOut) => self.fail(),
            // The pipeline broke rather than merely being slow.
            //
            // `converging` is deliberately NOT cleared here, unlike on
            // `VerifyFailed`. A failed verify has *finished* — the task
            // reported its own result, so nothing is in flight. A failed
            // pipeline step says nothing about the other steps: an
            // attach failure still leaves the resync that was started
            // after it running against the transport. So `fail()` emits
            // `AbortConvergence` and the restart waits for the caller's
            // `ConvergenceStopped`, which is the only thing that knows.
            (Syncing | AdoptedResyncing | Verifying, ConvergenceFailed) => self.fail(),
            // The API went away under a step. Hold — no teardown, no
            // abort, no state change — and let the driver resume the
            // step once VPP answers again. `converging` stays true, so
            // the restart guard and the relaxed budget are untouched,
            // and the phase deadline keeps running unextended, so an
            // interruption that never resolves still ends in
            // `PhaseTimedOut`.
            //
            // The earliest step wins: an attach that lost the API is
            // followed in the same batch by a resync that finds the
            // transport gone, and resuming the resync alone would build
            // a FIB on interfaces that were never attached.
            (Syncing | AdoptedResyncing | Verifying, ConvergenceInterrupted { step }) => {
                self.interrupted = Some(self.interrupted.map_or(step, |s| s.min(step)));
                vec![]
            }
            // Resume from the interrupted step, in pipeline order. Every
            // step is safe to re-run on the same process: attach reuses
            // what VPP already has on an adoption (and a fresh VPP whose
            // `dev_attach` landed refuses the second one, which is an
            // ordinary `ConvergenceFailed`), the resync start re-plans
            // from the mirror, and verify re-samples.
            (Syncing | AdoptedResyncing | Verifying, ApiRestored) => {
                match self.interrupted.take() {
                    Some(ConvergenceStep::Attach) => {
                        vec![Action::AttachDevices, Action::StartResync]
                    }
                    Some(ConvergenceStep::Resync) => vec![Action::StartResync],
                    Some(ConvergenceStep::Verify) => vec![Action::StartVerify],
                    None => vec![],
                }
            }
            (Verifying, VerifyPassed) => {
                self.failures = 0;
                self.converging = false;
                self.interrupted = None;
                // Steer if traffic was flowing before the disruption —
                // or is still flowing, in the adopted case. A first
                // attach waits for the operator's explicit canary;
                // that is the whole point of `steer on|off` being per
                // port.
                //
                // Steer is emitted even when we believe we are already
                // steered. On this platform that is not redundant: the
                // UniFi controller wipes custom classifier state on
                // provisioning and deploys, so rules we installed
                // before a restart may simply be gone. Re-asserting
                // them is the reconcile step, and it is cheap.
                //
                // The state does NOT become `Steered` here. Installing
                // MCAM rules can fail, and claiming success before the
                // action has run would report a steered dataplane whose
                // rules were never installed — failures cleared, no
                // retry, traffic quietly still on the fallback tier.
                // `Event::Steered` is the acknowledgement, exactly as
                // on the first-attach path.
                self.state = Ready;
                if self.steer_intended() {
                    vec![Action::Steer]
                } else {
                    vec![]
                }
            }
            // Correct as far as it goes, but incomplete: settle into the
            // safe staging state rather than diverting traffic into a FIB
            // with known holes. Not a failure — restarting would trade a
            // partially-working forwarder for an outage and would loop,
            // because the next resync withholds the same routes.
            (Verifying | AdoptedResyncing, VerifyIncomplete) => {
                self.converging = false;
                self.interrupted = None;
                self.failures = 0;
                self.state = Ready;
                vec![]
            }
            (Verifying, VerifyFailed) => {
                // A FIB we cannot verify is not one to divert traffic
                // into. Treat as a failure and cycle, rather than
                // steering optimistically.
                self.converging = false;
                self.fail()
            }
            // Back to the resync, on the SAME process, via the dump path.
            // Unsteer first when traffic is on VPP: the seed it was
            // steered on is now known wrong, which is the one thing rule 1
            // exists to keep traffic out of — and the eBPF tier is loaded,
            // because the seeded diff ran only after the loaded-and-quiet
            // release, or after the seeded-mirror door, whose legs are the
            // completeness authority counting complete the very mirror the
            // eBPF tier forwards on (`runtime`'s
            // `seeded_mirror_releases_diff`). `steered` clears on the
            // acknowledgement as ever; a
            // refused removal leaves the rules in the NIC, so the
            // restarted resync sees them and takes the pre-dump deferral,
            // which re-asks through `FallbackSettled`. That is also why
            // the state is chosen on `steered`: those events are only
            // heard in `AdoptedResyncing`. `steer_wanted` is untouched, so
            // the next `VerifyPassed` re-steers on the ordinary path.
            // `converging` stays true — the convergence is not over.
            (Verifying, PreservedLedgerRejected) => {
                self.interrupted = None;
                self.state = if self.steered {
                    AdoptedResyncing
                } else {
                    Syncing
                };
                let mut actions = Vec::new();
                if self.steered {
                    actions.push(Action::Unsteer);
                }
                actions.push(Action::StartResync);
                actions
            }
            // --- the inbound-first steer, while a fresh VPP loads ---
            //
            // The want is READ, never set, as for `SteerUnblocked`: only
            // a want `steer-at-start` or a steered past recorded steers
            // early. `!steered`: once anything is diverted the rest waits
            // for the verify at the end of the load.
            (Syncing, InboundReady) if self.steer_wanted && !self.steered => {
                vec![Action::SteerInbound]
            }
            // Its acknowledgements. The state stays where the load is:
            // `steered` is what every teardown reads, and `VerifyPassed`
            // re-steers the whole target on the want. `Verifying` too, in
            // case the load finished in the same pass.
            (Syncing | Verifying, Event::Steered) => {
                self.steered = true;
                vec![]
            }
            // Recorded exactly as reported, as everywhere: a rollback that
            // could not delete leaves rules diverting. The want stays.
            (Syncing | Verifying, SteerFailed { rules_remain }) => {
                self.steered = rules_remain;
                vec![]
            }
            // Held before the NIC: nothing moved.
            (Syncing | Verifying, SteerHeld) => vec![],
            // Off, want kept; `Unsteered` clears `steered`, and a refused
            // removal keeps it, as everywhere.
            (Syncing, InboundRetargeted) if self.steered => vec![Action::Unsteer],

            (Ready, Event::Steered) => {
                self.state = State::Steered;
                self.steered = true;
                self.steer_wanted = true;
                self.addition_held = false;
                self.steer_from_start = false;
                vec![]
            }
            // A reconcile of a port already steered landed — the held
            // addition included, if one was waiting.
            (State::Steered, Event::Steered) => {
                self.addition_held = false;
                vec![]
            }

            // Rules without a process. Believed steered on the strength
            // of the record, because that is the only evidence there is
            // — and believing it is what makes the teardown emit
            // `Unsteer` and withhold the VF if the removal is refused.
            //
            // Only from `Stopped`: this is an attach-time fact, injected
            // before the first `StartRequested`. Anywhere else it would
            // be describing a process that exists.
            // A want from the config, before the first convergence ends.
            // See `Event::SteerWantedAtStart`.
            (
                Stopped | Backoff | Starting | Syncing | AdoptedResyncing | Verifying,
                SteerWantedAtStart,
            ) => {
                self.steer_wanted = true;
                self.steer_from_start = true;
                vec![]
            }
            (Stopped, InheritedSteering { still_configured }) => {
                self.steered = true;
                // The *want* survives a crash — a restart nobody watched
                // should not silently leave the offload off and make an
                // operator re-walk the canary ladder — but only while
                // the config still asks for it.
                //
                // Setting it unconditionally left the module unable to
                // reach a healthy state: with `steer off` in the file
                // the unsteer cleared `steered`, the target had no ports
                // because the config says off, and every retry failed
                // "nothing to steer". Permanently Degraded, which also
                // held the failure episode open so `last-tick` showed
                // stale text beside a freshly verified FIB. Observed on
                // the shadow 2026-08-07.
                self.steer_wanted = still_configured;
                vec![Action::Unsteer]
            }

            // --- the canary lever, turned without a restart ---
            //
            // Legal only from the two converged states. Everywhere else
            // there is either no verified FIB to divert traffic into or
            // a teardown in progress, and both make an operator's steer
            // request something to decline rather than to queue: a
            // request that survives a crash and fires against the
            // replacement is not what was asked for.
            //
            // From `Ready` this is the first steer. From `Steered` it is
            // a reconcile — the target changed underneath live rules —
            // and the state deliberately does not move, because traffic
            // never stopped being diverted.
            (Ready | State::Steered, SteerRequested) => {
                self.steer_wanted = true;
                vec![Action::Steer]
            }
            // The ask, recorded without being acted on. Same states as
            // `SteerRequested`, because it IS that request — declined by
            // a gate that sits before the injection rather than inside
            // the effect. No action: the caller has already decided not
            // to steer, and the want is the whole point.
            (Ready | State::Steered, SteerDeferred) => {
                self.steer_wanted = true;
                vec![]
            }
            // The steer was held before the NIC: nothing moved, so neither
            // does the state — `Steered` stays `Steered` over traffic still
            // on VPP, and `Ready` stays `Ready` with `steered` as it was.
            // The want is kept, and the addition marked held so the retry
            // acts from `Steered` as it does from `Ready`.
            (Ready | State::Steered, SteerHeld) => {
                self.steer_wanted = true;
                self.addition_held = true;
                vec![]
            }
            // The same lever, re-pulled by the module rather than by a
            // human, once whatever refused it has cleared.
            //
            // `Ready` only. That is where a refused steer settles, and
            // from `State::Steered` there is nothing to retry — the rules
            // are in and acknowledged — so re-asserting them on a timer
            // would put an ethtool round trip on the steady-state path
            // for no fault. Drift *while* steered is the audit's
            // business, and its remedy is deliberately the operator's.
            //
            // The want is READ, never set: a port that has never asked to
            // steer stays in the staging state however complete its table
            // becomes, because the first steer is the operator's canary.
            // That is the whole reason this is not simply "steer whenever
            // the config says to".
            //
            // `steered` is deliberately not consulted. A reconcile whose
            // rollback could not delete lands here too — `Ready` with
            // `steered == true` and the want set — and that is a steer
            // that did not fully happen, so it wants the same retry.
            (Ready, SteerUnblocked) if self.steer_wanted => vec![Action::Steer],
            // ...and from `Steered` only for an addition the hold kept back
            // (`SteerHeld`): the rules in place are the old target's, so
            // there is something to retry; without one, `Steered` has
            // nothing outstanding, as above.
            (State::Steered, SteerUnblocked) if self.steer_wanted && self.addition_held => {
                vec![Action::Steer]
            }
            // The module takes steering down itself: an empty FIB drops
            // what the eBPF tier would forward. Shaped like
            // `SteerFailed` — the WANT is kept and the state returns to
            // `Ready` — so the ordinary `SteerUnblocked` retry puts it
            // back once the table is refilled and every first-steer gate
            // passes again, an empty table being one of them.
            // `steered` is left for the `Unsteered` acknowledgement, as
            // everywhere: a refused removal keeps the VF withheld.
            //
            // From `Ready` too, and only while rules remain: a refused
            // unsteer leaves `steered` set after the state has already
            // moved, and without this arm nothing would ask again — the
            // ordinary retry is blocked by the very empty table that
            // started it (review finding). The driver paces that repeat.
            (State::Steered | Ready, TableEmptied) => {
                self.steer_wanted = true;
                self.addition_held = false;
                self.state = Ready;
                if self.steered {
                    vec![Action::Unsteer]
                } else {
                    vec![]
                }
            }
            // Believed down only on `Unsteered`, exactly as everywhere
            // else. The state returns to `Ready` because that is what
            // membership-without-steering is — the designed staging
            // state — but `steered` is left for the acknowledgement, so
            // a refused removal keeps the VF withheld.
            (Ready | State::Steered, UnsteerRequested) => {
                self.steer_wanted = false;
                self.steer_from_start = false;
                self.addition_held = false;
                self.state = Ready;
                if self.steered {
                    vec![Action::Unsteer]
                } else {
                    vec![]
                }
            }
            // The same request, from a state that is still converging.
            // See [`State::accepts_steering_removal`] for why removal is
            // admitted here when nothing else is.
            //
            // **The state deliberately does not change.** Collapsing to
            // `Ready` would discard a deferral that still owes a FIB
            // dump, and would report a convergence as finished while its
            // resync task is live — the exact shape of the bug that put
            // the NOTE about `State::is_converging()` above this block.
            //
            // `steer_wanted` clears, and that is what makes the request
            // outlive the cycle already in flight: `VerifyPassed` re-steers
            // on `steer_intended()`, so without this the convergence would
            // land a few seconds later and put back exactly what the
            // operator just took off.
            //
            // `steered` is left for the `Unsteered` acknowledgement,
            // exactly as in the arm above — a refused removal must keep
            // the VF withheld and keep every later teardown trying.
            (Syncing | AdoptedResyncing | Verifying, UnsteerRequested) => {
                self.steer_wanted = false;
                self.steer_from_start = false;
                self.addition_held = false;
                if self.steered {
                    vec![Action::Unsteer]
                } else {
                    vec![]
                }
            }

            // --- death and wedging ---
            (s, ProcessExited { .. }) if s.has_process() => {
                // Proof it is gone, whatever we believed before.
                self.undead = false;
                if self.steered {
                    self.steer_wanted = true;
                }
                self.fail()
            }
            // A wedge says the process is NOT scheduling; it says
            // nothing about whether it is alive, so `undead` is left
            // alone here.
            (s, Wedged) if s.has_process() => {
                if self.steered {
                    self.steer_wanted = true;
                }
                self.fail()
            }
            // A late exit for a process we had already given up on. Not
            // a new failure — but it IS the proof the restart has been
            // waiting for.
            (s, ProcessExited { .. }) if !s.has_process() => {
                self.undead = false;
                vec![]
            }

            // Steering could not be installed. We stay verified but
            // UNSTEERED — the safe staging state, and one an operator
            // can see. Deliberately not a `fail()`: the dataplane is
            // fine, so killing and restarting VPP would trade a
            // working-but-idle forwarder for an outage. `steered` is
            // left untouched, because on the adopted path the previous
            // rules may still be live and claiming otherwise would
            // suppress the Unsteer we owe on teardown.
            //
            // But the *want* is recorded. On a first attach nothing else
            // records it — the machine never steers a first attach on
            // its own — so without this line a failed rollout is
            // indistinguishable from a deliberate `steer off`: no retry
            // on the next `VerifyPassed`, and every health surface reads
            // it as the designed staging state. Same defect shape as the
            // rest of this file: an attempt that failed left no trace.
            //
            // Reachable from `State::Steered` too, since a reconfigure
            // re-steers a live port — and that is the case where leaving
            // `steered` alone was actively wrong: the rollback empties
            // the NIC, so the machine would sit in `Steered`, report the
            // steering subsystem Healthy with no message, and publish
            // `packetframe_vpp_state{state="steered"}` while every
            // steered packet was in fact on the eBPF tier. `state`
            // returns to `Ready` because that is where "verified, not
            // diverting what we asked" belongs.
            (Ready | State::Steered, SteerFailed { rules_remain }) => {
                self.steer_wanted = true;
                self.steered = rules_remain;
                self.addition_held = false;
                self.state = Ready;
                vec![]
            }

            // --- operator restart ---
            //
            // Steering first, and the kill only on its acknowledgement:
            // the process is alive and may be carrying traffic, so a
            // removal the NIC refused must leave it running rather than
            // kill it under live rules. The want is left exactly as it
            // is — not resurrected from `steered` as a crash does — so
            // the replacement re-steers once it verifies only if steering
            // is wanted, and a refused restart changes nothing (a refused
            // `steer off` leaves rules in place with the want retired,
            // and a restart must not bring the want back).
            (s, RestartRequested) if s.has_process() => {
                if self.steered {
                    self.restart_pending = true;
                    vec![Action::Unsteer]
                } else {
                    self.replace()
                }
            }
            (s, Unsteered) if self.restart_pending && s.has_process() => {
                self.steered = false;
                self.replace()
            }
            // Refused: nothing else moves. Still steered, still running,
            // the want as it was; the caller reports the refusal.
            (_, UnsteerFailed) if self.restart_pending => {
                self.restart_pending = false;
                vec![]
            }

            // --- steering acknowledgements ---
            (_, Unsteered) => {
                self.steered = false;
                vec![]
            }
            // The reconcile found a target with no port, so the NIC
            // holds nothing — and unlike `Unsteered`, this also says
            // the CONFIG asks for nothing, which is the only thing
            // entitled to retire the want.
            //
            // Retiring it is not cosmetic. `steer_wanted` is resurrected
            // by every death or wedge that happens while `steered` is
            // true (`if self.steered { self.steer_wanted = true }`),
            // which is exactly the path a rollback takes when the NIC
            // refuses the removal — so without this the module would
            // clear the rules here and still read `steering intended
            // but not in place`, Degraded, with nothing left to do
            // about it.
            //
            // A catch-all like the other two acknowledgements: it
            // describes what the NIC now holds, and that is true from
            // whichever state asked.
            (_, NothingToSteer) => {
                self.steered = false;
                self.steer_wanted = false;
                self.steer_from_start = false;
                self.addition_held = false;
                vec![]
            }
            // Traffic is still diverted. `steered` stays true so the
            // next teardown tries again and keeps withholding the VF.
            (_, UnsteerFailed) => vec![],

            // --- convergence bookkeeping ---
            (_, ConvergenceStopped) => {
                self.converging = false;
                vec![]
            }
            (_, TerminationFailed) => {
                self.undead = true;
                vec![]
            }

            // --- clean stop ---
            (_, StopRequested) => {
                let mut actions = Vec::new();
                // Same rule as `fail()`: believed down only on the ack.
                if self.steered {
                    actions.push(Action::Unsteer);
                }
                if self.converging {
                    actions.push(Action::AbortConvergence);
                }
                actions.push(Action::Kill);
                actions.push(Action::ReleaseResources);
                self.state = Stopped;
                self.interrupted = None;
                self.restart_pending = false;
                self.steer_wanted = false;
                self.steer_from_start = false;
                self.failures = 0;
                actions
            }

            // Anything else is a no-op: events can race (a ping
            // timeout arriving just after an exit), and treating a
            // stale event as a state change is how a supervisor
            // restarts something it already restarted.
            _ => vec![],
        }
    }

    /// Common teardown for death, wedging, and failed verification.
    ///
    /// Steering comes down FIRST (rule 2) — until it does, every
    /// steered packet is going to a VF nothing is servicing.
    fn fail(&mut self) -> Vec<Action> {
        let mut actions = Vec::new();
        // A held addition belongs to the process going away, and so does
        // a restart still waiting on its unsteer.
        self.addition_held = false;
        self.restart_pending = false;
        // Unsteer FIRST and unconditionally on the current fact, not on
        // the lifecycle state: until the MCAM rules are gone, every
        // steered packet is going to a VF nothing is servicing.
        //
        // `steered` is NOT cleared here. Clearing it optimistically
        // meant a failed unsteer still recorded "not steered", so a
        // later teardown emitted no Unsteer at all and released a VF
        // that MCAM was still pointing traffic at. `Event::Unsteered`
        // is the acknowledgement, symmetric with `Steered`.
        if self.steered {
            actions.push(Action::Unsteer);
        }
        // Tell the caller to wind down any resync/verify still running.
        // `converging` stays true until it confirms with
        // `ConvergenceStopped`, which is what holds the restart back —
        // this action only asks.
        if self.converging {
            actions.push(Action::AbortConvergence);
        }
        actions.push(Action::Kill);
        // An interrupted step belonged to the process being killed.
        self.interrupted = None;
        self.failures = self.failures.saturating_add(1);
        let delay = self.backoff();
        self.state = State::Backoff;
        actions.push(Action::ArmBackoff(delay));
        actions
    }

    /// An operator restart's teardown, with steering already down: the
    /// crash path's ordering through the same backoff, so a process that
    /// survives the kill (`TerminationFailed`) and a convergence still
    /// unwinding hold the spawn back exactly as they do after a crash —
    /// but at the base delay and without counting a failure, because
    /// nothing failed.
    fn replace(&mut self) -> Vec<Action> {
        self.restart_pending = false;
        self.addition_held = false;
        self.interrupted = None;
        let mut actions = Vec::new();
        if self.converging {
            actions.push(Action::AbortConvergence);
        }
        actions.push(Action::Kill);
        self.state = State::Backoff;
        actions.push(Action::ArmBackoff(BASE_BACKOFF));
        actions
    }

    /// Whether an operator restart is waiting on its unsteer.
    pub fn restart_pending(&self) -> bool {
        self.restart_pending
    }

    /// Whether a resync or verify is still running.
    pub fn is_converging(&self) -> bool {
        self.converging
    }

    /// How long the current phase may take before the caller should
    /// send `Event::PhaseTimedOut`. `None` = no deadline applies.
    ///
    /// The caller arms this rather than the supervisor, which owns no
    /// clock — but the *budget* belongs here, next to the states it
    /// bounds.
    pub fn phase_budget(&self) -> Option<Duration> {
        self.phase().map(|(_, budget)| budget)
    }

    /// The current phase and its budget, or `None` when no deadline
    /// applies.
    ///
    /// The **kind** matters as much as the duration. `CONVERGENCE_BUDGET`
    /// is documented as covering a resync *plus* verify, but `Syncing`,
    /// `AdoptedResyncing` and `Verifying` are three distinct states —
    /// so re-arming a fresh budget on each transition would hand out
    /// 120 s for the resync and another 120 s for the verify, twice the
    /// number the constant claims to be. States that share a kind share
    /// one deadline, and only a change of kind restarts the clock.
    ///
    /// Which states share a deadline is supervisor knowledge, so it
    /// lives here rather than in [`crate::schedule::Schedule`], which
    /// only does the arithmetic.
    pub fn phase(&self) -> Option<(PhaseKind, Duration)> {
        self.phase_with(CONVERGENCE_BUDGET)
    }

    /// [`Self::phase`], with the convergence budget scaled to the table
    /// by the caller (see [`convergence_budget`]) — the supervisor holds no
    /// table size, but which states the budget bounds is still its call.
    /// Never below [`CONVERGENCE_BUDGET`].
    pub fn phase_with(&self, convergence: Duration) -> Option<(PhaseKind, Duration)> {
        match self.state {
            State::Starting => Some((PhaseKind::Startup, API_STARTUP_BUDGET)),
            State::Syncing | State::AdoptedResyncing | State::Verifying => {
                Some((PhaseKind::Convergence, convergence.max(CONVERGENCE_BUDGET)))
            }
            _ => None,
        }
    }

    /// Whether a restart may be started right now (rule 4).
    ///
    /// Gated on the `converging` FIELD, not on the lifecycle state.
    /// `fail()` sets the state to `Backoff`, which is not a converging
    /// state, so a state-derived check returned true while the resync
    /// task was still unwinding — the guard evaporated exactly when VPP
    /// died mid-convergence. The caller checks this before acting on
    /// `BackoffElapsed`; starting another attempt would stack two loads
    /// onto one VPP.
    pub fn may_restart(&self) -> bool {
        !self.converging && !self.undead
    }

    /// Whether a process we tried to kill may still be alive.
    pub fn is_undead(&self) -> bool {
        self.undead
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn running_and_steered() -> Supervisor {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
        s
    }

    /// A held steer is not a failure (review finding, PR #333): from
    /// `Steered` the state stays `Steered` with traffic on VPP, the
    /// addition is remembered so the retry re-pulls the lever
    /// from `Steered`, and every way out of steering still behaves as
    /// it does for a port that is simply steered.
    #[test]
    fn a_held_addition_stays_steered_and_is_retried() {
        let mut s = running_and_steered();
        assert!(!s.steer_retry_pending(), "steered with nothing held");
        assert_eq!(s.on(Event::SteerHeld), vec![]);
        assert_eq!(s.state(), State::Steered, "nothing moved");
        assert!(s.is_steered() && s.addition_held());
        assert!(s.steer_retry_pending());
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);
        assert_eq!(s.on(Event::Steered), vec![]);
        assert!(!s.addition_held() && !s.steer_retry_pending(), "landed");
        assert_eq!(s.on(Event::SteerUnblocked), vec![], "nothing outstanding");

        // `steer off` over a held addition takes the rules down and forgets it.
        s.on(Event::SteerHeld);
        assert_eq!(s.on(Event::UnsteerRequested), vec![Action::Unsteer]);
        assert!(!s.addition_held() && !s.steer_retry_pending());

        // An emptied table unsteers a held box like any steered one.
        let mut s = running_and_steered();
        s.on(Event::SteerHeld);
        assert_eq!(s.on(Event::TableEmptied), vec![Action::Unsteer]);
        assert!(!s.addition_held());

        // A death unsteers first, held or not.
        let mut s = running_and_steered();
        s.on(Event::SteerHeld);
        let actions = s.on(Event::ProcessExited { status: Some(139) });
        assert_eq!(actions[0], Action::Unsteer, "unsteer must come first");
        assert!(!s.addition_held());
    }

    /// `steer-at-start`: the want is the config's, recorded before VPP is
    /// up, and the end of the first convergence steers through the same
    /// gates a lever move would. A verify that is not clean parks in
    /// `Ready` with the want kept; the retry steers once it clears.
    /// The inbound-first steer: taken only in `Syncing`, only on a want,
    /// only while nothing is steered; acknowledged without leaving the
    /// load; torn down by every teardown; widened by the verify's steer.
    #[test]
    fn an_inbound_first_steer_is_steered_while_syncing() {
        let syncing = |want: bool| {
            let mut s = Supervisor::new();
            s.on(Event::StartRequested);
            s.on(Event::Spawned);
            s.on(Event::ApiUp);
            if want {
                s.on(Event::SteerWantedAtStart);
            }
            s
        };
        // No want: nothing, ever. The want is read, never set.
        let mut s = syncing(false);
        assert!(!s.inbound_steer_pending());
        assert_eq!(s.on(Event::InboundReady), vec![]);
        assert!(!s.steer_intended());

        let mut s = syncing(true);
        assert!(s.inbound_steer_pending());
        assert_eq!(s.on(Event::InboundReady), vec![Action::SteerInbound]);
        assert_eq!(s.on(Event::Steered), vec![]);
        assert_eq!(s.state(), State::Syncing, "the load goes on");
        assert!(s.is_steered());
        assert!(!s.inbound_steer_pending(), "once is enough");
        assert_eq!(s.on(Event::InboundReady), vec![], "nothing more to take");
        // The verify at the end of the load steers the whole target.
        s.on(Event::SyncComplete);
        assert_eq!(s.on(Event::VerifyPassed), vec![Action::Steer]);
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);

        // A teardown during the load unsteers first.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        let actions = s.on(Event::PhaseTimedOut);
        assert_eq!(actions.first(), Some(&Action::Unsteer), "{actions:?}");
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyFailed);
        assert_eq!(actions.first(), Some(&Action::Unsteer), "{actions:?}");

        // An incomplete verify keeps the rules and parks with the want, so
        // the retry widens them once the table is fit.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        s.on(Event::SyncComplete);
        assert_eq!(s.on(Event::VerifyIncomplete), vec![]);
        assert_eq!(s.state(), State::Ready);
        assert!(s.is_steered() && s.steer_retry_pending());
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);

        // A failed or held attempt keeps the want and moves nothing.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        assert_eq!(s.on(Event::SteerHeld), vec![]);
        assert!(s.inbound_steer_pending());
        s.on(Event::InboundReady);
        s.on(Event::SteerFailed { rules_remain: true });
        assert!(s.is_steered(), "rules a rollback left are counted");
        assert_eq!(s.state(), State::Syncing);

        // `steer off` during the load takes it off and retires the want.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        assert_eq!(s.on(Event::UnsteerRequested), vec![Action::Unsteer]);
        s.on(Event::Unsteered);
        assert!(!s.inbound_steer_pending());

        // A changed target takes the early rules off and keeps the want,
        // so the gate can steer the new target.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        assert_eq!(s.on(Event::InboundRetargeted), vec![Action::Unsteer]);
        s.on(Event::Unsteered);
        assert!(s.inbound_steer_pending(), "want kept, nothing steered");
        assert_eq!(
            s.on(Event::InboundRetargeted),
            vec![],
            "nothing to take off"
        );

        // An operator restart (`packetframe vpp restart`) mid-load takes
        // the early rules off first, keeps the want, and the replacement's
        // fresh load is gated the same way.
        let mut s = syncing(true);
        s.on(Event::InboundReady);
        s.on(Event::Steered);
        assert_eq!(s.on(Event::RestartRequested), vec![Action::Unsteer]);
        let actions = s.on(Event::Unsteered);
        assert!(actions.contains(&Action::Kill), "{actions:?}");
        s.on(Event::ConvergenceStopped);
        s.on(Event::BackoffElapsed);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        assert_eq!(s.state(), State::Syncing);
        assert!(
            s.inbound_steer_pending(),
            "the replacement's load is gated too"
        );
        assert_eq!(s.on(Event::InboundReady), vec![Action::SteerInbound]);

        // Not from an adopted resync, which has its own steering story.
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::Unsteered);
        assert_eq!(s.state(), State::AdoptedResyncing);
        assert!(!s.inbound_steer_pending());
        assert_eq!(s.on(Event::InboundReady), vec![]);
    }

    #[test]
    fn a_want_from_the_start_steers_at_the_first_clean_verify() {
        let mut s = Supervisor::new();
        assert_eq!(s.on(Event::SteerWantedAtStart), vec![]);
        assert!(s.steer_intended() && s.steer_from_start());
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(
            s.on(Event::VerifyPassed).contains(&Action::Steer),
            "the first clean verify steers"
        );
        // The completeness gate or the hold refuses inside the effect:
        // the want survives, and the retry is the next attempt.
        s.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert_eq!(s.state(), State::Ready);
        assert!(
            s.steer_from_start(),
            "still the start's want, not yet in place"
        );
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
        assert!(
            !s.steer_from_start(),
            "in place: an ordinary steered state now"
        );

        // A verify that is not clean parks in `Ready` with the want kept.
        let mut s = Supervisor::new();
        s.on(Event::SteerWantedAtStart);
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(!s.on(Event::VerifyIncomplete).contains(&Action::Steer));
        assert_eq!(s.state(), State::Ready);
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);

        // An operator's `steer off` withdraws it.
        let mut s = Supervisor::new();
        s.on(Event::SteerWantedAtStart);
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyIncomplete);
        s.on(Event::UnsteerRequested);
        assert!(!s.steer_intended() && !s.steer_from_start());
        assert_eq!(s.on(Event::SteerUnblocked), vec![]);
    }

    /// Never after the first convergence: from `Ready` it would be a lever
    /// move made by a config edit.
    #[test]
    fn a_want_from_the_start_is_ignored_once_converged() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        assert_eq!(s.state(), State::Ready);
        assert_eq!(s.on(Event::SteerWantedAtStart), vec![]);
        assert!(!s.steer_intended());
    }

    #[test]
    fn first_attach_does_not_steer_itself() {
        // Steering is the operator's canary lever; a fresh attach
        // reaching Ready must WAIT rather than divert traffic on its
        // own initiative.
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyPassed);
        assert_eq!(s.state(), State::Ready);
        assert!(
            !actions.contains(&Action::Steer),
            "a first attach must not steer without being asked"
        );
    }

    #[test]
    fn devices_are_attached_before_the_resync() {
        // FIB paths reference interface indices that do not exist
        // until the device is attached — installing first would defer
        // every route.
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        let actions = s.on(Event::ApiUp);
        assert_eq!(
            actions,
            vec![Action::AttachDevices, Action::StartResync],
            "device attach must precede the resync"
        );
    }

    /// The rollback lever works during an adopted deferral — the state
    /// this arm exists for.
    ///
    /// A deferral can hold indefinitely (a feed whose churn never yields
    /// the release gate's quiet), and for its whole length `steer off`
    /// used to answer "not converged" while traffic was still on VPP.
    #[test]
    fn an_operator_can_take_traffic_off_during_an_adopted_deferral() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        assert_eq!(s.state(), State::AdoptedResyncing);

        assert_eq!(
            s.on(Event::UnsteerRequested),
            vec![Action::Unsteer],
            "the removal is emitted, not refused"
        );
        assert_eq!(
            s.state(),
            State::AdoptedResyncing,
            "the convergence in flight is untouched — collapsing to Ready would \
             discard a deferral that still owes a FIB dump"
        );
        assert!(
            s.is_steered(),
            "steered clears only on the acknowledgement, so a refused removal keeps \
             the VF withheld"
        );
    }

    /// ...and the convergence that was already running must not put it
    /// back when it lands.
    #[test]
    fn a_released_deferral_does_not_re_steer_what_the_operator_removed() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::UnsteerRequested);
        s.on(Event::Unsteered);

        // The deferral now releases on its own and the cycle completes.
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);
        assert!(
            !s.on(Event::VerifyPassed).contains(&Action::Steer),
            "the operator pulled traffic off; a convergence landing afterwards must \
             not reinstate it"
        );
        assert!(!s.is_steered());
        assert_eq!(s.state(), State::Ready);
    }

    /// A removal the NIC refuses part-way leaves the rules recorded, so
    /// every later teardown keeps trying and keeps withholding the VF —
    /// the same contract as a refused removal from `Ready`.
    #[test]
    fn a_refused_removal_mid_deferral_keeps_the_rules_and_the_vf() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);

        assert!(s.is_steered(), "traffic is still diverted");
        assert_eq!(
            s.state(),
            State::AdoptedResyncing,
            "a refused removal does not end the convergence either"
        );
        // Re-askable: the operator runs `reconfigure` again.
        assert_eq!(s.on(Event::UnsteerRequested), vec![Action::Unsteer]);
        // And the teardown still owes an Unsteer.
        assert!(s.on(Event::StopRequested).contains(&Action::Unsteer));
    }

    /// VPP dying mid-removal re-arms the want, because rules are still
    /// in the NIC and completing them beats leaving half a diversion —
    /// the established rule for a death while steered. The operator's
    /// `steer off` is not lost, though: it is the CONFIG that decides
    /// what the replacement reconciles to, and with no port steering
    /// the reconcile removes.
    #[test]
    fn a_death_mid_removal_follows_the_death_rule_not_the_request() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        s.on(Event::ProcessExited { status: None });
        assert!(
            s.steer_intended(),
            "rules are still in the NIC, so the replacement owns finishing the job"
        );
    }

    /// Removal is admitted while converging; anything that could divert
    /// traffic is not. The asymmetry is the whole design.
    #[test]
    fn converging_states_admit_removal_but_not_steering() {
        for st in [State::Syncing, State::AdoptedResyncing, State::Verifying] {
            assert!(!st.accepts_steering_changes(), "{st:?}");
            assert!(st.accepts_steering_removal(), "{st:?}");
        }
        for st in [State::Ready, State::Steered] {
            assert!(st.accepts_steering_changes(), "{st:?}");
            assert!(st.accepts_steering_removal(), "{st:?}");
        }
        // No process to ask: the teardown owns these, not this lever.
        for st in [State::Stopped, State::Backoff, State::Starting] {
            assert!(!st.accepts_steering_removal(), "{st:?}");
        }
    }

    #[test]
    fn fallback_settled_unsteers_only_a_steered_adopted_resync() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        assert_eq!(s.state(), State::AdoptedResyncing);
        assert_eq!(
            s.on(Event::FallbackSettled),
            vec![Action::Unsteer],
            "a steered adoption is unsteered so the dump runs against an idle VPP"
        );
        // Until the acknowledgement arrives the request is re-askable,
        // and after it the same event asks for nothing.
        assert_eq!(s.on(Event::FallbackSettled), vec![Action::Unsteer]);
        s.on(Event::Unsteered);
        assert!(
            s.on(Event::FallbackSettled).is_empty(),
            "an acknowledged unsteer leaves nothing to ask for"
        );
        // The want survives for the re-steer after verify.
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        assert_eq!(s.state(), State::Ready);

        // Any state without a deferred adopted resync ignores it.
        let mut fresh = Supervisor::new();
        assert!(fresh.on(Event::FallbackSettled).is_empty());
        fresh.on(Event::StartRequested);
        assert!(fresh.on(Event::FallbackSettled).is_empty());
    }

    /// The revocation window: unsteer acknowledged, then the fallback
    /// stops being ready before the dump — the intact adopted FIB gets
    /// the traffic back.
    #[test]
    fn revoked_readiness_re_steers_the_intact_adopted_vpp() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        assert_eq!(s.on(Event::FallbackSettled), vec![Action::Unsteer]);
        s.on(Event::Unsteered);
        assert_eq!(
            s.on(Event::FallbackRevoked),
            vec![Action::RestoreSteer],
            "an unsteered adoption with a revoked fallback takes traffic back, \
             ungated — the veto that revoked it must not block the restore"
        );
        s.on(Event::Steered);
        assert_eq!(s.state(), State::AdoptedResyncing, "still converging");
        assert_eq!(
            s.on(Event::FallbackRevoked),
            vec![Action::RestoreSteer],
            "re-asking over a complete set is an idempotent re-assert — gating on \
             unsteered-ness is what wedged a PARTIAL restore forever"
        );
        // A partial failure records the truth and stays retryable.
        s.on(Event::SteerFailed { rules_remain: true });
        assert_eq!(
            s.on(Event::FallbackRevoked),
            vec![Action::RestoreSteer],
            "rules half-in must keep retrying the reconcile"
        );
        // And the next release still owes an Unsteer, because the
        // re-steer was acknowledged into `steered`.
        assert_eq!(s.on(Event::FallbackSettled), vec![Action::Unsteer]);
    }

    #[test]
    fn steering_is_never_reached_without_a_passing_verify() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);
        // A Steered event arriving out of order must not promote us.
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Verifying, "verify gates steering");
    }

    #[test]
    fn a_crash_while_steered_unsteers_before_anything_else() {
        // The 50 ms number: until MCAM is torn down, steered packets
        // go to a VF nothing services.
        let mut s = running_and_steered();
        let actions = s.on(Event::ProcessExited { status: Some(139) });
        assert_eq!(actions[0], Action::Unsteer, "unsteer must come first");
        assert!(actions.contains(&Action::Kill));
        assert!(matches!(actions.last(), Some(Action::ArmBackoff(_))));
        assert_eq!(s.state(), State::Backoff);
    }

    #[test]
    fn a_wedge_is_treated_exactly_like_a_death() {
        // A process that is alive but not scheduling drops just as
        // thoroughly as one that exited.
        let mut s = running_and_steered();
        let actions = s.on(Event::Wedged);
        assert_eq!(actions[0], Action::Unsteer);
        assert!(actions.contains(&Action::Kill));
    }

    #[test]
    fn adoption_of_a_steered_vpp_does_not_unsteer_it() {
        // Rule 3, and the reason AdoptedResyncing exists as its own
        // state: tearing steering down to rebuild it would create the
        // outage adoption exists to avoid.
        let mut s = Supervisor::new();
        let actions = s.on(Event::Adopted { steered: true });
        assert_eq!(s.state(), State::AdoptedResyncing);
        assert!(
            !actions.contains(&Action::Unsteer),
            "a correctly-forwarding VPP must keep forwarding"
        );
        assert!(s.is_steered());
        assert_eq!(actions, vec![Action::AttachDevices, Action::StartResync]);
    }

    /// The window the `steered` field exists to protect. An adopted
    /// VPP is steered while it syncs AND while it verifies; if
    /// steered-ness is derived from the lifecycle state, the
    /// `AdoptedResyncing → Verifying` step silently drops it and every
    /// teardown from there kills VPP with traffic still pointed at it.
    #[test]
    fn a_steered_adoptee_that_fails_verification_is_unsteered_first() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);
        assert!(s.is_steered(), "still forwarding while we verify");

        let actions = s.on(Event::VerifyFailed);
        assert_eq!(
            actions.first(),
            Some(&Action::Unsteer),
            "steering must come down BEFORE the kill: {actions:?}"
        );
        assert!(actions.contains(&Action::Kill));
        // Still believed steered until the removal is acknowledged —
        // clearing it optimistically is what let a later teardown skip
        // the Unsteer and release a VF MCAM still pointed at.
        assert!(s.is_steered(), "not down until confirmed down");
        s.on(Event::Unsteered);
        assert!(!s.is_steered());
    }

    /// Same window, reached by the other three exits.
    #[test]
    fn every_teardown_during_adopted_verification_unsteers_first() {
        for event in [
            Event::VerifyFailed,
            Event::ProcessExited { status: None },
            Event::Wedged,
            Event::StopRequested,
        ] {
            let mut s = Supervisor::new();
            s.on(Event::Adopted { steered: true });
            s.on(Event::SyncComplete);
            let actions = s.on(event.clone());
            assert_eq!(
                actions.first(),
                Some(&Action::Unsteer),
                "{event:?} tore down without unsteering: {actions:?}"
            );
            // Believed steered until acknowledged; the acknowledgement
            // is what clears it.
            assert!(s.is_steered(), "{event:?} cleared it optimistically");
            s.on(Event::Unsteered);
            assert!(!s.is_steered(), "{event:?} left us believing we steer");
        }
    }

    /// A spawn that never produced a process still has to retry. There
    /// is no pidfd to report an exit, and `Starting` ignores both
    /// StartRequested and BackoffElapsed, so without this the
    /// supervisor sits in `Starting` forever with its retry policy
    /// intact and unreachable.
    #[test]
    fn a_failed_spawn_backs_off_and_retries() {
        let mut s = Supervisor::new();
        assert_eq!(s.on(Event::StartRequested), vec![Action::Spawn]);
        assert_eq!(s.state(), State::Starting);

        let actions = s.on(Event::SpawnFailed);
        assert_eq!(s.state(), State::Backoff);
        assert!(
            actions.iter().any(|a| matches!(a, Action::ArmBackoff(_))),
            "a failed spawn must arm the retry: {actions:?}"
        );
        assert_eq!(s.failures(), 1);
        assert!(s.may_restart());

        // And the retry actually fires.
        assert_eq!(s.on(Event::BackoffElapsed), vec![Action::Spawn]);
        assert_eq!(s.state(), State::Starting);
    }

    /// Repeated spawn failures escalate rather than hammering.
    #[test]
    fn repeated_spawn_failures_escalate_the_backoff() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        let mut last = Duration::ZERO;
        for _ in 0..5 {
            s.on(Event::SpawnFailed);
            let d = s.backoff();
            assert!(d >= last, "backoff went backwards: {d:?} after {last:?}");
            last = d;
            s.on(Event::BackoffElapsed);
        }
        assert!(last <= MAX_BACKOFF);
    }

    /// A spawn failure while nothing was ever steered must not invent
    /// an Unsteer for rules that do not exist.
    #[test]
    fn an_unsteered_failure_does_not_emit_unsteer() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        let actions = s.on(Event::SpawnFailed);
        assert!(!actions.contains(&Action::Unsteer), "{actions:?}");
    }

    #[test]
    fn adoption_resyncs_and_verifies_then_keeps_steering() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);
        let actions = s.on(Event::VerifyPassed);
        assert!(
            actions.contains(&Action::Steer),
            "re-assert rules after adoption so ours own them"
        );
        // Pending, not done: the rules are not confirmed installed
        // until the action reports back.
        assert_eq!(s.state(), State::Ready);
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
        assert!(s.is_steered());
    }

    /// `Starting` used to be a trap with no exit: a VPP that lives but
    /// never opens its API emits nothing at all — no `ApiUp`, no pidfd
    /// exit (it is alive), and no wedge event (the detector only starts
    /// after the first answer). Forwarding stayed down until a human
    /// noticed.
    #[test]
    fn a_vpp_that_never_answers_its_api_is_not_waited_on_forever() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        assert_eq!(s.state(), State::Starting);
        assert_eq!(
            s.phase_budget(),
            Some(API_STARTUP_BUDGET),
            "the caller needs a deadline to arm"
        );

        let actions = s.on(Event::PhaseTimedOut);
        assert_eq!(s.state(), State::Backoff);
        assert!(actions.contains(&Action::Kill));
        assert!(actions.iter().any(|a| matches!(a, Action::ArmBackoff(_))));
        assert!(s.may_restart(), "nothing was converging");
        assert_eq!(s.on(Event::BackoffElapsed), vec![Action::Spawn]);
    }

    /// Same trap, one phase later: a resync that never finishes.
    #[test]
    fn a_hung_resync_times_out_instead_of_hanging_forever() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        assert_eq!(s.state(), State::Syncing);
        assert_eq!(s.phase_budget(), Some(CONVERGENCE_BUDGET));

        let actions = s.on(Event::PhaseTimedOut);
        assert_eq!(s.state(), State::Backoff);
        assert!(
            actions.contains(&Action::AbortConvergence),
            "the hung task must be told to stop: {actions:?}"
        );
    }

    /// Rule 4 through the path that actually breaks it. `fail()` sets
    /// the state to `Backoff`, which is not a converging *state* — so a
    /// state-derived `may_restart()` said yes while the resync task was
    /// still unwinding, and the guard evaporated exactly when VPP died
    /// mid-convergence.
    #[test]
    fn a_death_during_convergence_blocks_restart_until_the_task_stops() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        assert!(s.is_converging());

        let actions = s.on(Event::ProcessExited { status: None });
        assert_eq!(s.state(), State::Backoff);
        assert!(
            actions.contains(&Action::AbortConvergence),
            "must ask the resync to wind down: {actions:?}"
        );
        assert!(
            !s.may_restart(),
            "a restart here would stack two loads onto one VPP"
        );

        // The action only ASKS. Only the caller knows when its task has
        // actually stopped touching the transport.
        s.on(Event::ConvergenceStopped);
        assert!(s.may_restart());
    }

    /// A steer that fails must not be reported as success. The
    /// first-attach path always waited for an acknowledgement; the
    /// automatic-restore path assumed it.
    #[test]
    fn a_failed_steer_leaves_us_verified_but_unsteered() {
        let mut s = running_and_steered();
        s.on(Event::ProcessExited { status: None });
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyPassed);
        assert!(actions.contains(&Action::Steer));
        assert_eq!(s.state(), State::Ready);

        // Rules could not be installed.
        assert_eq!(s.on(Event::SteerFailed { rules_remain: true }), vec![]);
        assert_eq!(
            s.state(),
            State::Ready,
            "verified but not steered — the safe staging state"
        );
        // And it must NOT be reported as a running steered dataplane.
        assert_ne!(s.state(), State::Steered);
    }

    /// A steer that fails on a **first** attach must record that
    /// steering is wanted.
    ///
    /// Nothing else records it on this path — the machine deliberately
    /// never steers a first attach on its own — so without it a broken
    /// rollout is byte-for-byte identical to a deliberate `steer off`:
    /// never retried on the next convergence cycle, and reported by
    /// health as the designed staging state. Same shape as the other
    /// bugs in this file: an attempt that failed left no trace.
    #[test]
    fn a_failed_first_attach_steer_is_remembered_and_retried() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(
            !s.on(Event::VerifyPassed).contains(&Action::Steer),
            "a first attach is the operator's canary, not ours"
        );
        assert!(!s.steer_intended(), "nothing has asked for steering yet");

        // The operator's canary fires and the MCAM insert fails.
        s.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(!s.is_steered());
        assert!(
            s.steer_intended(),
            "the want must survive the failure, or it is indistinguishable \
             from `steer off`"
        );

        // The next convergence cycle retries it rather than silently
        // leaving traffic on the fallback tier forever.
        s.on(Event::ProcessExited { status: None });
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(
            s.on(Event::VerifyPassed).contains(&Action::Steer),
            "a remembered want must drive a retry"
        );
    }

    /// The inverse, so the fix above cannot quietly turn every staged
    /// box into a steering one: a port that was never asked to steer
    /// stays unsteered across restarts.
    #[test]
    fn a_never_steered_dataplane_is_never_auto_steered() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        s.on(Event::ProcessExited { status: None });
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(!s.on(Event::VerifyPassed).contains(&Action::Steer));
        assert!(!s.steer_intended());
    }

    /// An incomplete FIB settles into the staging state: no restart, no
    /// steer.
    ///
    /// Both collapses are wrong. As a failure it would cycle a healthy
    /// VPP and loop, because the next resync withholds the same routes.
    /// As a pass it would re-steer a previously-steered deployment into a
    /// FIB missing exactly the prefixes that did not fit — and
    /// `VerifyOutcome::passed()` ignores `withheld` by design, so nothing
    /// downstream would have caught it.
    #[test]
    fn an_incomplete_verify_reaches_ready_without_steering() {
        let mut s = running_and_steered();
        s.on(Event::ProcessExited { status: None });
        // The executor's acknowledgement that the MCAM rules are gone —
        // steering is only believed down on this, never optimistically.
        s.on(Event::Unsteered);
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);

        let actions = s.on(Event::VerifyIncomplete);
        assert_eq!(s.state(), State::Ready, "verified, just not complete");
        assert!(
            !actions.contains(&Action::Steer),
            "must not divert traffic into a FIB with known holes"
        );
        assert!(!s.is_steered());
        assert_eq!(s.failures(), 0, "not a failure — nothing to back off from");
        assert!(
            s.steer_intended(),
            "the want survives, so a later complete verify re-steers"
        );

        // And that is exactly what happens once the table fits again.
        s.on(Event::ProcessExited { status: None });
        s.on(Event::Unsteered);
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(s.on(Event::VerifyPassed).contains(&Action::Steer));
    }

    /// Adoption takes the same path: an adopted VPP whose table is
    /// incomplete must not have its steering re-asserted on that basis.
    #[test]
    fn an_incomplete_adopted_verify_also_declines_to_steer() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyIncomplete);
        assert!(!actions.contains(&Action::Steer));
        assert_eq!(s.state(), State::Ready);
    }

    #[test]
    fn adoption_of_an_unsteered_vpp_waits_for_the_canary() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: false });
        assert_eq!(s.state(), State::Syncing);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyPassed);
        assert_eq!(s.state(), State::Ready);
        assert!(!actions.contains(&Action::Steer));
    }

    #[test]
    fn a_restart_re_steers_only_if_traffic_was_flowing_before() {
        let mut s = running_and_steered();
        s.on(Event::ProcessExited { status: None });
        s.on(Event::BackoffElapsed);
        assert_eq!(s.state(), State::Starting);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyPassed);
        assert!(
            actions.contains(&Action::Steer),
            "traffic was flowing before the crash, so restore it"
        );
        assert_eq!(s.state(), State::Ready, "awaiting the steer ack");
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
    }

    #[test]
    fn no_restart_while_a_resync_is_in_flight() {
        // Rule 4: a crash loop must not become a resync loop.
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        assert_eq!(s.state(), State::Syncing);
        assert!(!s.may_restart(), "a draining resync blocks a restart");
        s.on(Event::SyncComplete);
        assert!(!s.may_restart(), "so does an in-flight verify");
        s.on(Event::VerifyPassed);
        assert!(s.may_restart());
    }

    #[test]
    fn a_failed_verify_cycles_rather_than_steering_optimistically() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        let actions = s.on(Event::VerifyFailed);
        assert_eq!(s.state(), State::Backoff);
        assert!(actions.contains(&Action::Kill));
        assert_eq!(s.failures(), 1);
    }

    #[test]
    fn backoff_grows_then_caps_below_the_recovery_budget() {
        let mut s = Supervisor::new();
        assert_eq!(s.backoff(), BASE_BACKOFF);
        let mut seen = Vec::new();
        for _ in 0..12 {
            s.on(Event::StartRequested);
            s.on(Event::ProcessExited { status: None });
            seen.push(s.backoff());
            s.on(Event::BackoffElapsed);
        }
        assert!(
            seen.windows(2).all(|w| w[1] >= w[0]),
            "backoff must be monotonic: {seen:?}"
        );
        assert_eq!(*seen.last().unwrap(), MAX_BACKOFF);
        assert!(
            MAX_BACKOFF < Duration::from_secs(90),
            "a backoff above the recovery budget would make the published \
             number a function of this constant rather than of resync time"
        );
    }

    #[test]
    fn a_healthy_verify_clears_the_failure_count() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ProcessExited { status: None });
        s.on(Event::ProcessExited { status: None });
        assert!(s.failures() >= 1);
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        assert_eq!(s.failures(), 0, "a healthy cycle resets the schedule");
        assert_eq!(s.backoff(), BASE_BACKOFF);
    }

    #[test]
    fn a_stale_event_is_a_no_op_not_a_second_restart() {
        // A ping timeout can land just after an exit was handled.
        // Acting on both would restart something already restarting.
        let mut s = running_and_steered();
        s.on(Event::ProcessExited { status: None });
        let failures = s.failures();
        let actions = s.on(Event::Wedged);
        assert!(actions.is_empty(), "the second event must do nothing");
        assert_eq!(s.failures(), failures, "and must not count twice");
    }

    #[test]
    fn stop_unsteers_then_kills_then_releases() {
        let mut s = running_and_steered();
        let actions = s.on(Event::StopRequested);
        assert_eq!(
            actions,
            vec![Action::Unsteer, Action::Kill, Action::ReleaseResources],
            "teardown order is steering, process, resources"
        );
        assert_eq!(s.state(), State::Stopped);
    }

    #[test]
    fn stopping_an_unsteered_supervisor_skips_the_unsteer() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        let actions = s.on(Event::StopRequested);
        assert!(!actions.contains(&Action::Unsteer));
        assert_eq!(actions, vec![Action::Kill, Action::ReleaseResources]);
    }

    #[test]
    fn events_while_stopped_do_nothing() {
        let mut s = Supervisor::new();
        assert!(s.on(Event::ProcessExited { status: None }).is_empty());
        assert!(s.on(Event::Wedged).is_empty());
        assert_eq!(s.state(), State::Stopped);
        assert_eq!(s.failures(), 0);
    }

    /// Turning the canary lever on from the staging state.
    ///
    /// The whole point of `reconfigure`: the rollout's first steer, and
    /// every step after it, must not cost a VPP restart — that is ~40 s
    /// of resync with the offload down, per step.
    fn ready_unsteered() -> Supervisor {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        s.on(Event::VerifyPassed);
        assert_eq!(s.state(), State::Ready);
        assert!(!s.is_steered());
        s
    }

    #[test]
    fn an_operator_can_steer_a_ready_vpp_without_a_restart() {
        let mut s = ready_unsteered();
        assert_eq!(s.on(Event::SteerRequested), vec![Action::Steer]);
        // The state does NOT move on the request. `Steered` is the
        // acknowledgement, exactly as on the automatic path: claiming it
        // here would report a steered dataplane whose MCAM inserts had
        // not yet been attempted.
        assert_eq!(s.state(), State::Ready);
        assert!(!s.is_steered());

        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
        assert!(s.is_steered());
    }

    /// A refused canary step leaves the *want* recorded, so the next
    /// verify retries it — the same rule the automatic path follows.
    #[test]
    fn a_refused_operator_steer_is_not_mistaken_for_steer_off() {
        let mut s = ready_unsteered();
        s.on(Event::SteerRequested);
        s.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(!s.is_steered(), "nothing was diverted");
        assert!(
            s.steer_intended(),
            "a rollout that broke must be distinguishable from the designed staging state"
        );
    }

    /// ...and the retry is what turns that remembered want back into a
    /// steer, without an operator asking a second time.
    ///
    /// The gap this arm closes: `steer_wanted` was read by exactly two
    /// things — the health text and `(Verifying, VerifyPassed)` — and a
    /// verify does not recur in steady state. So a canary step refused
    /// by the completeness gate sat in `Ready`, correctly reporting
    /// `steering intended but not in place`, until a human ran
    /// `reconfigure`.
    #[test]
    fn a_refused_steer_is_retried_when_its_blocker_clears() {
        let mut s = ready_unsteered();
        s.on(Event::SteerRequested);
        s.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(s.steer_retry_pending(), "wanted, and not in place");

        assert_eq!(
            s.on(Event::SteerUnblocked),
            vec![Action::Steer],
            "the module must ask again itself once the gate permits"
        );
        // Still only an attempt: `Steered` is the acknowledgement here
        // exactly as on every other path.
        assert_eq!(s.state(), State::Ready);
        assert!(!s.is_steered());

        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
        assert!(
            !s.steer_retry_pending(),
            "nothing is outstanding once the rules are acknowledged"
        );
        assert!(
            s.on(Event::SteerUnblocked).is_empty(),
            "and a live steered port must not be re-asserted on a timer"
        );
    }

    /// The retry also carries the reconcile-to-empty, and
    /// `NothingToSteer` is what stops it repeating.
    ///
    /// A `steer off` whose `unsteer` the NIC refused keeps its rules,
    /// and a death while steered re-arms the want — so it arrives in
    /// `Ready` looking like any other outstanding steer, and the retry
    /// picks it up without waiting for a convergence that exponential
    /// backoff can postpone. It must also STOP: the want is retired by
    /// the outcome, so a second `SteerUnblocked` asks for nothing.
    #[test]
    fn the_retry_finishes_a_steer_off_and_then_stops() {
        let mut s = running_and_steered();
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        s.on(Event::ProcessExited { status: None });
        s.on(Event::UnsteerFailed);
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        // The convergence ends INCOMPLETE, so it emits no steer at all —
        // the case where the rules used to sit there until a human came.
        assert!(!s.on(Event::VerifyIncomplete).contains(&Action::Steer));
        assert_eq!(s.state(), State::Ready);
        assert!(s.steer_retry_pending(), "the want survived the death");

        assert_eq!(
            s.on(Event::SteerUnblocked),
            vec![Action::Steer],
            "and the retry is what carries the removal now"
        );
        s.on(Event::NothingToSteer);
        assert!(!s.is_steered(), "the rules are out");
        assert!(
            !s.steer_retry_pending(),
            "and the outcome retired the want, or this would re-ask every interval \
             against a config that asks for nothing"
        );
        assert!(s.on(Event::SteerUnblocked).is_empty());
    }

    /// A refusal raised BEFORE the attempt records the want just the
    /// same, so the retry covers it.
    ///
    /// Which gate catches an operator's lever move is an implementation
    /// seam: the completeness gate refuses inside the effect and leaves
    /// a `SteerFailed` behind, the FIB gate refuses in the service
    /// before injecting anything. Only the second needed an event to
    /// say the ask happened, and without it the same action retried or
    /// did not depending on which one fired.
    #[test]
    fn a_steer_declined_before_it_was_attempted_is_still_wanted() {
        let mut s = ready_unsteered();
        assert!(
            s.on(Event::SteerDeferred).is_empty(),
            "the caller has already decided not to steer; this only records"
        );
        assert!(!s.is_steered(), "and nothing was diverted");
        assert!(
            s.steer_retry_pending(),
            "but the ask stands, so the retry owns it from here"
        );
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);
    }

    /// It is a record of a REQUEST, so it is refused where a request
    /// would be: config intent cannot reach it, and neither can a state
    /// with no verified FIB to steer into.
    #[test]
    fn a_deferred_steer_is_ignored_outside_the_converged_states() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        assert_eq!(s.state(), State::Syncing);
        assert!(s.on(Event::SteerDeferred).is_empty());
        assert!(
            !s.steer_intended(),
            "a request refused outside the converged states leaves no want, exactly \
             as SteerRequested does"
        );
    }

    /// A reconcile whose rollback could not delete lands in `Ready` with
    /// rules still in the NIC — a steer that half happened. It wants the
    /// same retry, which is why the arm reads the want rather than
    /// `steered`.
    #[test]
    fn a_partly_installed_steer_is_retried_too() {
        let mut s = running_and_steered();
        s.on(Event::SteerRequested);
        s.on(Event::SteerFailed { rules_remain: true });
        assert_eq!(s.state(), State::Ready);
        assert!(s.is_steered(), "rules are still diverting traffic");
        assert_eq!(s.on(Event::SteerUnblocked), vec![Action::Steer]);
    }

    /// The canary constraint, from the other side: an open gate is not a
    /// request. A port that has never asked to steer must stay in the
    /// staging state however complete its table becomes — otherwise this
    /// mechanism is just "steer whenever the config says to", which is
    /// the decision the module is not allowed to make.
    #[test]
    fn an_unblocked_steer_does_not_steer_a_first_attach() {
        let mut s = ready_unsteered();
        assert!(!s.steer_intended());
        assert!(!s.steer_retry_pending());
        assert!(s.on(Event::SteerUnblocked).is_empty());
        assert!(!s.steer_intended(), "and it must leave no want behind");
    }

    /// Nor may it undo a deliberate `steer off` — including the one
    /// whose removal the NIC refused, where rules are still installed
    /// and the want is deliberately clear. Reconciling THAT needs a
    /// teardown outcome meaning "reconciled to nothing steered", which
    /// is a different change.
    #[test]
    fn an_unblocked_steer_does_not_reverse_a_rollback() {
        let mut s = running_and_steered();
        s.on(Event::UnsteerRequested);
        s.on(Event::Unsteered);
        assert!(s.on(Event::SteerUnblocked).is_empty());

        let mut refused = running_and_steered();
        refused.on(Event::UnsteerRequested);
        refused.on(Event::UnsteerFailed);
        assert!(refused.is_steered(), "the rules outlived the request");
        assert!(
            refused.on(Event::SteerUnblocked).is_empty(),
            "an operator pulling traffic OFF must not have it put back"
        );
    }

    /// Outside `Ready` it is stale, like every other steering request:
    /// there is either no verified FIB to divert into or a teardown in
    /// progress. The want survives regardless, and the convergence that
    /// ends those states emits the steer itself.
    #[test]
    fn an_unblocked_steer_is_ignored_outside_the_staging_state() {
        for (label, mut s) in [
            ("converging", {
                let mut s = Supervisor::new();
                s.on(Event::StartRequested);
                s.on(Event::ApiUp);
                s
            }),
            ("adopted resync", {
                let mut s = Supervisor::new();
                s.on(Event::Adopted { steered: true });
                s
            }),
            ("backoff", {
                let mut s = running_and_steered();
                s.on(Event::ProcessExited { status: None });
                s
            }),
            ("stopped", Supervisor::new()),
        ] {
            let before = s.state();
            assert!(
                s.on(Event::SteerUnblocked).is_empty(),
                "{label}: a steer from {before:?} is not what anybody asked for"
            );
            assert_eq!(s.state(), before, "{label}: and it must not move the state");
        }
    }

    /// Turning it off is the rollback landing zone: membership stays,
    /// the FIB stays synced, traffic returns to the fallback tier.
    #[test]
    fn unsteering_on_request_returns_to_the_staging_state() {
        let mut s = running_and_steered();
        assert_eq!(s.on(Event::UnsteerRequested), vec![Action::Unsteer]);
        assert_eq!(s.state(), State::Ready);
        assert!(
            s.is_steered(),
            "still believed steered until the removal is acknowledged — releasing a VF on \
             an optimistic clear is the failure this rule exists for"
        );

        s.on(Event::Unsteered);
        assert!(!s.is_steered());
        assert!(
            !s.steer_intended(),
            "a deliberate `steer off` must not be re-steered by the next verify"
        );
    }

    /// A removal the NIC refused keeps the VF withheld.
    #[test]
    fn a_refused_operator_unsteer_keeps_the_vf_withheld() {
        let mut s = running_and_steered();
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        assert!(s.is_steered(), "traffic is still diverted");
        assert!(
            s.on(Event::StopRequested).contains(&Action::Unsteer),
            "every later teardown must keep trying, and keep withholding the VF"
        );
    }

    /// The acknowledgement that gets a refused `steer off` unstuck —
    /// and the one respect in which it differs from `Unsteered`.
    ///
    /// Both clear `steered`. Only this one clears the WANT, and it must:
    /// a death or wedge while `steered` re-arms `steer_wanted`, which is
    /// exactly the path a rollback takes when the NIC refuses the
    /// removal. Leave the want set and the module has cleared the rules
    /// and still reads `steering intended but not in place` — Degraded
    /// forever against a config that asks for nothing, which is the
    /// shape the shadow hit on 2026-08-07.
    #[test]
    fn a_reconcile_to_an_empty_target_retires_the_want_as_well() {
        let mut s = running_and_steered();
        // `steer off`, and the NIC refuses the removal.
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        // VPP dies with rules still installed, which re-arms the want.
        s.on(Event::ProcessExited { status: None });
        s.on(Event::UnsteerFailed);
        assert!(
            s.steer_intended(),
            "the premise: a death while steered re-arms the want, so the next verify \
             re-steers"
        );

        // The replacement verifies, and the reconcile finds no port.
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert_eq!(
            s.on(Event::VerifyPassed),
            vec![Action::Steer],
            "this is the steer that used to hit the refusal"
        );

        s.on(Event::NothingToSteer);
        assert!(!s.is_steered());
        assert!(
            !s.steer_intended(),
            "a config that asks for no port is the one thing entitled to retire the want"
        );
        assert!(
            s.on(Event::VerifyPassed).is_empty(),
            "and no later convergence re-enters the loop"
        );
    }

    /// The limit of that repair: only `VerifyPassed` carries it.
    ///
    /// `Action::Steer` is what runs the reconcile, and
    /// `VerifyIncomplete` deliberately emits none — diverting traffic
    /// into a FIB with known holes is the thing that arm exists to
    /// prevent. So a convergence that ends with routes withheld or
    /// unresolvable leaves the leftover rules exactly where they are.
    ///
    /// Pinned rather than fixed. Closing it would mean emitting
    /// `Action::Steer` here, and nothing the supervisor can see
    /// separates "leftover rules under a config that asks for nothing"
    /// from "rules we want and are about to re-assert": `steer_wanted`
    /// is re-armed by the very death that precedes the restart. The
    /// emptiness is only knowable in `steer` itself, which is why the
    /// outcome lives there — so for a CONFIGURED target this arm would
    /// divert traffic into the incomplete FIB, which is the regression
    /// it was written to stop. The escape is the operator's:
    /// `VerifyIncomplete` parks in `Ready`, where `reconfigure` is
    /// accepted and removes the rules, and the health line says so
    /// rather than promising a convergence that may not come.
    #[test]
    fn an_incomplete_verify_does_not_reconcile_an_empty_target() {
        let mut s = running_and_steered();
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        s.on(Event::ProcessExited { status: None });
        s.on(Event::UnsteerFailed);
        s.on(Event::BackoffElapsed);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);

        assert_eq!(
            s.on(Event::VerifyIncomplete),
            Vec::new(),
            "no steer, so no reconcile — the rules stay in the NIC"
        );
        assert!(
            s.is_steered(),
            "and the module still believes them installed, which is what keeps the VF \
             withheld"
        );
        assert_eq!(
            s.state(),
            State::Ready,
            "the way out is `reconfigure`, which this state accepts"
        );
        assert!(s.state().accepts_steering_changes());
    }

    /// `Unsteered` must NOT retire the want — the difference that makes
    /// `NothingToSteer` a separate event rather than a second call site.
    ///
    /// The adopted path unsteers deliberately, to read the adoptee's FIB
    /// without holding VPP's worker barrier for seconds. `steer_wanted`
    /// is what puts traffic back afterwards.
    #[test]
    fn a_plain_unsteer_leaves_the_want_for_the_re_steer() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::FallbackSettled);
        s.on(Event::Unsteered);
        assert!(!s.is_steered());
        assert!(
            s.steer_intended(),
            "the adopted resync unsteers to read the FIB, and the want is what re-steers \
             it once the verify passes"
        );
    }

    /// Rules inherited from a dead VPP are taken down first, and
    /// withhold the VF if they will not come down.
    ///
    /// MCAM outlives the process. Without this the record's rules were
    /// adopted into the ledger and then ignored: the supervisor believed
    /// nothing was diverted, so teardown emitted no `Unsteer` and
    /// released the VF while the NIC was still steering into it.
    #[test]
    fn inherited_steering_is_taken_down_before_anything_else() {
        let mut s = Supervisor::new();
        assert_eq!(
            s.on(Event::InheritedSteering {
                still_configured: true,
            }),
            vec![Action::Unsteer]
        );
        assert!(
            s.is_steered(),
            "the record is the only evidence there is, and believing it is what makes \
             the teardown emit Unsteer"
        );

        // Removal refused: the VF must stay withheld, on this and every
        // later teardown.
        s.on(Event::UnsteerFailed);
        assert!(s.is_steered());
        assert!(s.on(Event::StopRequested).contains(&Action::Unsteer));
    }

    /// Inheriting steering also inherits the *want*, so the replacement
    /// re-steers once it verifies.
    ///
    /// Steering was established and never deliberately stopped — and
    /// until the replacement steers, those prefixes are diverted into a
    /// VF with nothing behind them. Waiting for an operator would leave
    /// the blackhole open across a restart nobody watched.
    #[test]
    fn a_replacement_re_steers_what_the_dead_vpp_was_steering() {
        let mut s = Supervisor::new();
        s.on(Event::InheritedSteering {
            still_configured: true,
        });
        s.on(Event::Unsteered);
        assert!(!s.is_steered(), "the stale rules are gone");
        assert!(s.steer_intended(), "but the want survives them");

        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(
            s.on(Event::VerifyPassed).contains(&Action::Steer),
            "a verified replacement must restore the offload without being asked"
        );
    }

    /// Inherited rules do NOT resurrect steering the config turned off.
    ///
    /// The mirror of the test above, and the one that was missing. A
    /// deployment sitting at `steer off` must come back at `steer off`
    /// however its last run ended — otherwise the rules on the NIC, not
    /// the operator, decide where traffic goes.
    ///
    /// Getting this wrong was not a subtle degradation: with the want
    /// forced on and no ports configured to steer, the module reported
    /// `steering intended but not in place` forever and every retry
    /// failed "nothing to steer". Health never returned to Healthy, so
    /// the failure episode never closed either, and `last-tick` showed
    /// stale attach errors beside a freshly verified FIB. Observed on
    /// the shadow, 2026-08-07.
    #[test]
    fn inherited_rules_do_not_override_a_config_that_says_steer_off() {
        let mut s = Supervisor::new();
        assert_eq!(
            s.on(Event::InheritedSteering {
                still_configured: false,
            }),
            vec![Action::Unsteer],
            "the stale rules still come down — they point at a dead VF"
        );
        s.on(Event::Unsteered);

        assert!(!s.is_steered());
        assert!(
            !s.steer_intended(),
            "and nothing is left wanting: the config said off"
        );

        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert!(
            !s.on(Event::VerifyPassed).contains(&Action::Steer),
            "a verified replacement must NOT steer a deployment the operator turned off"
        );
    }

    /// Steering requests are refused outside the converged states rather
    /// than queued.
    ///
    /// A request that survives a crash and fires against the replacement
    /// is not what the operator asked for — and it is unnecessary: the
    /// replacement re-steers on its own if steering was wanted.
    #[test]
    fn a_steer_request_while_converging_does_nothing() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        assert_eq!(s.state(), State::Syncing);

        assert!(s.on(Event::SteerRequested).is_empty());
        assert_eq!(s.state(), State::Syncing);
        assert!(
            !s.steer_intended(),
            "a refused request must leave no want behind, or the next VerifyPassed acts on it"
        );
    }

    /// A failed reconcile of a LIVE steered port must not leave the
    /// machine claiming it is steering.
    ///
    /// `steer` rolls back all-or-nothing, and on a reconcile that
    /// rollback removes the rules that were working a moment ago — so a
    /// clean rollback empties the NIC. With `SteerFailed` falling through
    /// to the catch-all from `State::Steered`, the machine stayed
    /// `Steered` with `steered == true`: `steering_health()` reports
    /// Healthy with no message and the state gauge publishes
    /// `state="steered"`, while every steered packet is in fact on the
    /// eBPF tier.
    ///
    /// So the observed ledger decides, and the assertion is on
    /// `is_steered()` rather than on the state name — that is the field
    /// health and teardown both read.
    #[test]
    fn a_failed_reconcile_of_a_live_port_stops_claiming_to_steer() {
        let mut s = running_and_steered();
        s.on(Event::SteerRequested);
        s.on(Event::SteerFailed {
            rules_remain: false,
        });

        assert!(
            !s.is_steered(),
            "the rollback emptied the NIC, so nothing is diverted and nothing may say it is"
        );
        assert_eq!(s.state(), State::Ready, "verified, but not diverting");
        assert!(
            s.steer_intended(),
            "the want survives, so the next verify restores the offload"
        );
        assert!(
            !s.on(Event::StopRequested).contains(&Action::Unsteer),
            "and no Unsteer is owed for rules that are confirmed gone"
        );
    }

    /// The same failure with rules left behind keeps the VF withheld.
    ///
    /// The other polarity, and the reason this is observed rather than
    /// assumed: a rollback that could not delete leaves rules diverting
    /// traffic, so `steered` must stay true or `ReleaseResources` unbinds
    /// a VF that MCAM still targets.
    #[test]
    fn a_failed_reconcile_that_left_rules_keeps_the_vf_withheld() {
        let mut s = running_and_steered();
        s.on(Event::SteerRequested);
        s.on(Event::SteerFailed { rules_remain: true });

        assert!(s.is_steered(), "rules are still in the NIC");
        assert!(
            s.on(Event::StopRequested).contains(&Action::Unsteer),
            "so every teardown must try again and keep withholding the VF"
        );
    }

    // ---- A lost API is an interruption, not a failure ----

    /// The whole point: an adopted, steered VPP whose attach loses the API
    /// is held exactly where it is. No `Unsteer`, no `Kill`, no abort, no
    /// failure counted — the incident path emitted all four.
    #[test]
    fn an_interrupted_step_holds_a_steered_adoptee_without_touching_it() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });

        let actions = s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Attach,
        });
        assert!(actions.is_empty(), "{actions:?}");
        assert_eq!(s.state(), State::AdoptedResyncing);
        assert!(s.is_steered());
        assert!(s.is_converging(), "the restart guard and budget stand");
        assert_eq!(s.failures(), 0);
        assert_eq!(s.convergence_interrupted(), Some(ConvergenceStep::Attach));
    }

    /// The attach lost the API, and the resync behind it in the same batch
    /// then found the transport gone. Resuming the resync alone would
    /// build a FIB on interfaces that were never attached.
    #[test]
    fn the_resume_starts_from_the_earliest_interrupted_step() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Attach,
        });
        s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Resync,
        });

        assert_eq!(
            s.on(Event::ApiRestored),
            vec![Action::AttachDevices, Action::StartResync]
        );
        assert_eq!(s.convergence_interrupted(), None, "taken by the resume");
        assert!(
            s.on(Event::ApiRestored).is_empty(),
            "a second restore has nothing to resume"
        );
    }

    #[test]
    fn a_resync_or_verify_resumes_only_itself() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Resync,
        });
        assert_eq!(s.on(Event::ApiRestored), vec![Action::StartResync]);

        s.on(Event::SyncComplete);
        s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Verify,
        });
        assert_eq!(s.state(), State::Verifying);
        assert_eq!(s.on(Event::ApiRestored), vec![Action::StartVerify]);
    }

    /// A drain reporting completion while the attach is unfinished is
    /// reporting a table built on nothing; verify would bless it.
    #[test]
    fn nothing_proceeds_to_verify_while_a_step_is_interrupted() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::ApiUp);
        s.on(Event::ConvergenceInterrupted {
            step: ConvergenceStep::Attach,
        });
        assert!(s.on(Event::SyncComplete).is_empty());
        assert_eq!(s.state(), State::Syncing);
    }

    /// The evidence that always decided still decides. A death or a wedge
    /// during the interruption is the ordinary teardown — steering first —
    /// and the interruption dies with the process it belonged to, so the
    /// replacement's first `ApiRestored` cannot replay it.
    #[test]
    fn death_or_a_wedge_during_an_interruption_is_the_ordinary_teardown() {
        for end in [
            Event::Wedged,
            Event::ProcessExited { status: None },
            Event::PhaseTimedOut,
        ] {
            let mut s = Supervisor::new();
            s.on(Event::Adopted { steered: true });
            s.on(Event::ConvergenceInterrupted {
                step: ConvergenceStep::Attach,
            });
            let actions = s.on(end.clone());
            assert_eq!(
                actions.first(),
                Some(&Action::Unsteer),
                "{end:?}: {actions:?}"
            );
            assert!(actions.contains(&Action::Kill), "{end:?}");
            assert_eq!(s.state(), State::Backoff, "{end:?}");
            assert_eq!(s.convergence_interrupted(), None, "{end:?}");
        }
    }

    /// Interruptions and restores outside a convergence are stale.
    #[test]
    fn an_interruption_outside_a_convergence_is_stale() {
        let mut s = running_and_steered();
        assert!(s
            .on(Event::ConvergenceInterrupted {
                step: ConvergenceStep::Resync,
            })
            .is_empty());
        assert_eq!(s.convergence_interrupted(), None);
        assert!(s.on(Event::ApiRestored).is_empty());
        assert_eq!(s.state(), State::Steered);
    }

    /// A preserved ledger that verify disproved takes traffic off VPP and
    /// restarts the resync on the SAME process — never the teardown a
    /// `VerifyFailed` would order, because it is the record that is wrong.
    #[test]
    fn a_rejected_preserved_ledger_unsteers_and_resyncs_without_a_teardown() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        s.on(Event::SyncComplete);
        assert_eq!(s.state(), State::Verifying);

        let actions = s.on(Event::PreservedLedgerRejected);
        assert_eq!(
            actions,
            vec![Action::Unsteer, Action::StartResync],
            "steering comes off first, then the dump-path resync — no Kill"
        );
        assert_eq!(
            s.state(),
            State::AdoptedResyncing,
            "still steered until the ack, so the pre-dump deferral's events must be heard"
        );
        assert!(s.is_converging(), "the convergence is not over");
        assert_eq!(s.failures(), 0, "not a failure");
        s.on(Event::Unsteered);
        // The dump path then runs to a verified FIB, and the want the
        // adoption recorded re-steers it.
        s.on(Event::SyncComplete);
        assert!(s.on(Event::VerifyPassed).contains(&Action::Steer));

        // Unsteered adoption: nothing to take off, straight back to Syncing.
        let mut u = Supervisor::new();
        u.on(Event::Adopted { steered: false });
        u.on(Event::SyncComplete);
        assert_eq!(
            u.on(Event::PreservedLedgerRejected),
            vec![Action::StartResync]
        );
        assert_eq!(u.state(), State::Syncing);

        // Anywhere but Verifying it is stale.
        let mut r = running_and_steered();
        assert!(r.on(Event::PreservedLedgerRejected).is_empty());
        assert_eq!(r.state(), State::Steered);
    }

    /// The scaled budget's invariants, not its outputs: never below the
    /// flat budget, never above the cap, monotone in the table and in the
    /// observed dump, and always room for `CONVERGENCE_ATTEMPTS` of the
    /// slower of the estimate and the observation (below the cap).
    #[test]
    fn the_convergence_budget_scales_within_its_bounds() {
        let mut last = Duration::ZERO;
        for routes in [
            0u64,
            1_000,
            100_000,
            500_000,
            1_090_000,
            4_000_000,
            u64::MAX / 2,
        ] {
            let b = convergence_budget(routes, None);
            assert!(
                b >= CONVERGENCE_BUDGET && b <= CONVERGENCE_BUDGET_CAP,
                "{routes}: {b:?}"
            );
            assert!(b >= last, "monotone in the table: {routes}");
            last = b;
            let est = Duration::from_secs(routes.div_ceil(DUMP_RATE_FLOOR_PER_SEC));
            let wanted = est.saturating_mul(CONVERGENCE_ATTEMPTS);
            assert!(
                b >= wanted.min(CONVERGENCE_BUDGET_CAP),
                "{routes}: {b:?} must cover {CONVERGENCE_ATTEMPTS} reads at the floor rate"
            );
        }
        // The incident's table: well past the flat 120 s.
        assert!(convergence_budget(1_090_000, None) > CONVERGENCE_BUDGET);
        // An observed dump slower than the estimate wins.
        let slow = Duration::from_secs(200);
        let b = convergence_budget(1_000, Some(slow));
        assert!(
            b >= slow
                .saturating_mul(CONVERGENCE_ATTEMPTS)
                .min(CONVERGENCE_BUDGET_CAP)
        );
        assert!(
            convergence_budget(1_000, Some(Duration::from_secs(9_999))) <= CONVERGENCE_BUDGET_CAP
        );
        // And the phase takes it — but never less than the flat budget.
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        assert_eq!(
            s.phase_with(Duration::from_secs(500)),
            Some((PhaseKind::Convergence, Duration::from_secs(500)))
        );
        assert_eq!(
            s.phase_with(Duration::from_secs(1)),
            Some((PhaseKind::Convergence, CONVERGENCE_BUDGET))
        );
    }

    // --- operator restart (`packetframe vpp restart`) ---

    /// Walk a replacement from the restart's backoff to a verified FIB.
    fn converge_replacement(s: &mut Supervisor) -> Vec<Action> {
        assert_eq!(s.on(Event::BackoffElapsed), vec![Action::Spawn]);
        s.on(Event::Spawned);
        assert_eq!(
            s.on(Event::ApiUp),
            vec![Action::AttachDevices, Action::StartResync]
        );
        assert_eq!(s.on(Event::SyncComplete), vec![Action::StartVerify]);
        s.on(Event::VerifyPassed)
    }

    /// Steering comes down first, and only its acknowledgement kills:
    /// unsteer, then the crash path's kill through the base backoff, and
    /// the replacement re-steers at the end of its verified load.
    #[test]
    fn a_steered_restart_unsteers_then_replaces_and_re_steers() {
        let mut s = running_and_steered();
        assert_eq!(s.on(Event::RestartRequested), vec![Action::Unsteer]);
        assert!(s.restart_pending());
        assert_eq!(s.state(), State::Steered, "nothing moves before the ack");
        assert_eq!(
            s.on(Event::Unsteered),
            vec![Action::Kill, Action::ArmBackoff(BASE_BACKOFF)]
        );
        assert!(!s.restart_pending());
        assert!(!s.is_steered());
        assert_eq!(s.state(), State::Backoff);
        assert!(s.steer_intended(), "the want survives the replacement");
        assert_eq!(converge_replacement(&mut s), vec![Action::Steer]);
        s.on(Event::Steered);
        assert_eq!(s.state(), State::Steered);
    }

    /// A refused unsteer cancels the restart: the process keeps running
    /// with its rules, because killing it under them is the blackhole
    /// rule 2 exists to prevent.
    #[test]
    fn a_refused_unsteer_cancels_the_restart_and_kills_nothing() {
        let mut s = running_and_steered();
        s.on(Event::RestartRequested);
        assert!(s.on(Event::UnsteerFailed).is_empty());
        assert!(!s.restart_pending());
        assert_eq!(s.state(), State::Steered);
        assert!(s.is_steered());
        // A later ordinary acknowledgement is just that, not a late kill.
        assert!(s.on(Event::Unsteered).is_empty());
        assert_eq!(s.state(), State::Steered);
    }

    /// Rules left by a `steer off` the NIC refused are taken down by the
    /// restart, and the retired want stays retired: neither a refused
    /// restart nor the replacement brings it back.
    #[test]
    fn a_restart_never_resurrects_a_retired_want() {
        let mut s = running_and_steered();
        s.on(Event::UnsteerRequested);
        s.on(Event::UnsteerFailed);
        assert!(s.is_steered() && !s.steer_retry_pending());
        s.on(Event::RestartRequested);
        s.on(Event::UnsteerFailed);
        assert!(s.is_steered(), "refused: rules still in");
        assert_eq!(s.on(Event::RestartRequested), vec![Action::Unsteer]);
        s.on(Event::Unsteered);
        assert!(!s.steer_intended(), "the want stayed retired");
        assert!(
            converge_replacement(&mut s).is_empty(),
            "nothing re-steered"
        );
    }

    /// Not a failure: no count, no escalated backoff — a second restart
    /// right after the first waits the same base delay.
    #[test]
    fn a_restart_is_not_counted_as_a_failure() {
        let mut s = ready_unsteered();
        for _ in 0..3 {
            assert_eq!(
                s.on(Event::RestartRequested),
                vec![Action::Kill, Action::ArmBackoff(BASE_BACKOFF)]
            );
            assert_eq!(s.failures(), 0);
            assert!(converge_replacement(&mut s).is_empty());
            assert_eq!(s.state(), State::Ready);
        }
    }

    /// The staging state stays the staging state: a VPP nobody steered
    /// is not steered by being replaced.
    #[test]
    fn an_unsteered_restart_does_not_steer_the_replacement() {
        let mut s = ready_unsteered();
        s.on(Event::RestartRequested);
        assert!(converge_replacement(&mut s).is_empty());
        assert!(!s.steer_intended());
    }

    /// A want recorded but not yet in place (`steer-at-start`, a held
    /// steer) is carried to the replacement as it stands.
    #[test]
    fn a_pending_want_is_carried_to_the_replacement() {
        let mut s = Supervisor::new();
        s.on(Event::SteerWantedAtStart);
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        s.on(Event::SyncComplete);
        assert_eq!(s.on(Event::VerifyPassed), vec![Action::Steer]);
        s.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert_eq!(
            s.on(Event::RestartRequested),
            vec![Action::Kill, Action::ArmBackoff(BASE_BACKOFF)]
        );
        assert!(s.steer_from_start());
        assert_eq!(converge_replacement(&mut s), vec![Action::Steer]);
    }

    /// Mid-convergence the in-flight work is aborted first, and the
    /// spawn waits for it to wind down (rule 4), as after a crash.
    #[test]
    fn a_restart_mid_convergence_aborts_and_waits_for_the_unwind() {
        let mut s = Supervisor::new();
        s.on(Event::StartRequested);
        s.on(Event::Spawned);
        s.on(Event::ApiUp);
        assert_eq!(
            s.on(Event::RestartRequested),
            vec![
                Action::AbortConvergence,
                Action::Kill,
                Action::ArmBackoff(BASE_BACKOFF)
            ]
        );
        assert!(!s.may_restart(), "the resync is still unwinding");
        s.on(Event::ConvergenceStopped);
        assert!(s.may_restart());
    }

    /// A steered adoption mid-deferral unsteers first, like any steered
    /// process, before the convergence is aborted and the process killed.
    #[test]
    fn a_steered_adoptee_mid_resync_unsteers_before_the_abort() {
        let mut s = Supervisor::new();
        s.on(Event::Adopted { steered: true });
        assert_eq!(s.on(Event::RestartRequested), vec![Action::Unsteer]);
        assert_eq!(
            s.on(Event::Unsteered),
            vec![
                Action::AbortConvergence,
                Action::Kill,
                Action::ArmBackoff(BASE_BACKOFF)
            ]
        );
    }

    /// A process that survives the kill holds the spawn back until its
    /// exit is seen, exactly as after a crash.
    #[test]
    fn an_undead_old_process_blocks_the_replacement() {
        let mut s = ready_unsteered();
        s.on(Event::RestartRequested);
        s.on(Event::TerminationFailed);
        assert!(!s.may_restart());
        s.on(Event::ProcessExited { status: None });
        assert!(s.may_restart());
        assert_eq!(s.failures(), 0, "the late exit is not a new failure");
    }

    /// Nothing to replace: the request is a no-op where no process
    /// exists, so it can never spawn a second VPP beside a pending one.
    #[test]
    fn a_restart_without_a_process_does_nothing() {
        let mut s = Supervisor::new();
        assert!(s.on(Event::RestartRequested).is_empty());
        assert_eq!(s.state(), State::Stopped);
        let mut s = ready_unsteered();
        s.on(Event::ProcessExited { status: None });
        assert_eq!(s.state(), State::Backoff);
        assert!(s.on(Event::RestartRequested).is_empty());
        assert_eq!(s.failures(), 1);
    }

    /// A death between the request and its acknowledgement is a death:
    /// the pending restart goes with the process, and a later ack does
    /// not kill again.
    #[test]
    fn a_death_while_the_restart_waits_on_its_unsteer_is_the_crash_path() {
        let mut s = running_and_steered();
        s.on(Event::RestartRequested);
        let actions = s.on(Event::ProcessExited { status: Some(139) });
        assert_eq!(actions[0], Action::Unsteer);
        assert!(!s.restart_pending());
        assert!(s.on(Event::Unsteered).is_empty());
        assert_eq!(s.failures(), 1);
    }
}
