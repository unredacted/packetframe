//! The supervision loop body: one tick.
//!
//! Composes the four pieces that already exist —
//! [`Supervisor`](crate::supervisor::Supervisor) for decisions,
//! [`Schedule`](crate::schedule::Schedule) for deadlines,
//! [`WedgeDetector`](crate::liveness::WedgeDetector) for liveness, and
//! [`execute`](crate::executor::execute) for effects — into the thing
//! that actually runs.
//!
//! **Requests and observations are separate traits, deliberately.**
//! [`Effects`] does things; [`Observe`] reports what happened. That is
//! not symmetry for its own sake: eleven review findings in this
//! subsystem have been one mistake — state recorded when an effect was
//! *requested* rather than when it was *observed* — and putting the two
//! behind different traits makes the distinction hard to blur. Nothing
//! in this module may set state from an `Effects` call; only from an
//! `Observe` one.
//!
//! ## State, and what is allowed to clear it
//!
//! | Field | Set by | Cleared by |
//! |---|---|---|
//! | `detector` | the API first answering, for **any** process — spawned or adopted (for an adopted one, the attach wiring's handshake, which precedes the injection by contract) | the state no longer having a process |
//!
//! Both halves were wrong on the first attempt, in opposite directions.
//! Setting it only on the `Starting → Syncing` transition meant an
//! *adopted* VPP never got a detector at all, which is the one case
//! still carrying steered traffic while we resync it. Clearing it only
//! on an observed exit meant it outlived a `Backoff` reached by a wedge,
//! where it went on reporting the silence of something already gone.
//!
//! That is the whole table, and it is short on purpose. The process
//! handle and the transport live in the caller's [`Observe`]
//! implementation rather than here, because they have one lifetime
//! between them: the socket belongs to that process. Modelling them as
//! two fields with two clearers invites the case where a socket error
//! and a process exit both try to clear, and the second acts on a `None`
//! it did not expect — so the rule is that **a transport error reports
//! and does not clear**. The pidfd is the authoritative observer of
//! death; a broken socket is a symptom, and every later operation on it
//! simply fails and reports again until the exit arrives.

use std::time::{Duration, Instant};

/// How often to poll `api_ready` while a process exists but the API has
/// not answered yet.
///
/// Load-bearing, not a tuning nicety. In that window there is no
/// detector (it must not exist before the first pong, or startup counts
/// as silence) and the only armed deadline is the 60 s startup budget —
/// so without this cap, `Tick::sleep` says "wake me at the deadline",
/// and a loop that honours it never calls `api_ready` again. The next
/// tick then queues `PhaseTimedOut` ahead of the `ApiUp` observed on
/// the very same pass, and a perfectly healthy VPP that was merely slow
/// to fault in its heap is killed and restarted, every 60 s, forever.
/// The driver is the thing that knows polling is how progress happens
/// here, so the cadence lives in the driver, not in every caller.
pub const API_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Give other threads a turn after this much continuous feed work.
/// Every batch still returns through supervision and status publication.
const FEED_BURST_BUDGET: Duration = Duration::from_millis(50);
const FEED_YIELD: Duration = Duration::from_millis(1);

/// How often a wanted-but-absent steer may be re-attempted.
///
/// The pacing half of [`Event::SteerUnblocked`]. The trigger is the
/// gates opening, not this timer — but "the gates are open" is a level,
/// not an edge, and a steer can also fail for reasons no gate knows
/// about (the NIC refusing an insert). Without a floor between
/// attempts, a steer that keeps failing under an open gate would be
/// retried on every tick, which in steady state is every ping interval.
///
/// 30 s, matching `runtime::STEER_AUDIT_EVERY`, which paces the
/// other periodic ethtool traffic on this path for the same reason: a
/// handful of ioctls per steered interface is free at that cadence, and
/// the number is sized against how long a silently-unsteered offload
/// should be allowed to persist rather than against any hardware limit.
/// It bounds the wait only for a RE-attempt — entering the
/// wanted-but-absent state arms nothing, so the first look happens on
/// the next tick.
pub const STEER_RETRY_EVERY: Duration = Duration::from_secs(30);

/// First pause before resuming a convergence step that lost the API.
///
/// One ping interval, so a probe sent AFTER the interruption can land
/// before the resume — the resume waits for one to be answered, because
/// a reconnect alone proves only that VPP's socket server accepted us,
/// not that its main thread is scheduling requests again.
pub const RESUME_BASE: Duration = crate::liveness::PING_INTERVAL;

/// Ceiling on the resume backoff.
///
/// The backoff is what stops a step that keeps losing the API from
/// being re-issued as fast as the loop ticks — each attempt can hold
/// the loop for a full socket deadline, and on a starved host that is
/// load on the very CPU that is short. It does not bound the episode;
/// the convergence budget does, since an interruption never extends
/// the phase deadline. 8 s leaves room for many attempts inside
/// `CONVERGENCE_BUDGET` while a starvation that clears is picked up
/// within seconds.
pub const RESUME_MAX: Duration = Duration::from_secs(8);

/// Whole milliseconds, for log and event fields.
fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// A probe that could not be sent because VPP did not take a connection.
fn reconnect_error(obs: &dyn Observe) -> String {
    match obs.api_error() {
        Some(e) => format!("reconnect refused: {e}"),
        None => "reconnect refused".into(),
    }
}

fn resume_delay(attempts: u32) -> Duration {
    RESUME_BASE
        .checked_mul(1u32 << attempts.min(16))
        .unwrap_or(RESUME_MAX)
        .min(RESUME_MAX)
}

use crate::executor::{execute, Effects, Outcome, StepError};
use crate::liveness::{budget_for, LoopGap, WedgeDetector, WedgeReport};
use crate::schedule::Schedule;
use crate::supervisor::{Event, State, Supervisor};

/// What one `drain_batch` pass accomplished.
///
/// Both retry backoff and waiting on the source leave the drain on the
/// ordinary poll cadence. Only a deliberate source wait re-arms the
/// phase deadline. A VPP that keeps refusing a route can still time out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drain {
    /// Work is still owed, but the drain only retried or is backing off.
    /// Poll at the ordinary cadence without extending the phase deadline.
    Retrying,
    /// Nothing left pending.
    Idle,
    /// A batch made progress, or a slice of a deferred resync's release walk
    /// ran (`runtime`'s `ReleaseWalk`); more remains. Progress either way,
    /// and a pass asked for at once.
    More,
    /// An adopted resync is deferred or a fresh one is holding verify.
    /// The latter can still consume live changes ([`Observe::feed_batch_ready`]).
    AwaitingSource { have: u64, want: u64 },
}

pub trait Observe {
    /// Non-blocking. `Some(status)` = the process has exited.
    ///
    /// Must come from a pidfd, not `waitpid`: an adopted VPP was
    /// reparented to init and would never be reaped by us.
    fn poll_exit(&mut self) -> Option<Option<i32>>;

    /// Whether the binary API is answering, connecting it if needed.
    ///
    /// `false` is not an error — VPP takes time to open its socket while
    /// it faults in a multi-GB heap. The startup deadline, not this, is
    /// what decides when waiting has gone on too long.
    fn api_ready(&mut self) -> bool;

    /// Send a ping and read its reply.
    fn ping(&mut self) -> Result<(), String>;

    /// Wall time spent blocked on VPP's API socket so far — requests,
    /// replies and connect attempts — on the real clock. Monotonic.
    ///
    /// What lets the driver tell a stall of its OWN loop from VPP keeping
    /// it waiting: the gap between two passes, less this, is time the
    /// loop was away for reasons that are not VPP's (a kernel call on
    /// `rtnl_lock`, a starved host). Only that part excuses silence — see
    /// [`crate::liveness::WedgeDetector::on_loop_gap`]. Getting it wrong
    /// in the other direction would be the dangerous one: a ping to a
    /// hung VPP holds the loop for the whole socket deadline, and read as
    /// the loop's stall it would excuse the silence it is evidence of.
    ///
    /// The default, zero, says every gap is the loop's own — exact for a
    /// double whose calls do not block.
    fn api_wait(&self) -> Duration {
        Duration::ZERO
    }

    /// Why the last connect attempt failed, for the wedge report. `None`
    /// when unknown.
    fn api_error(&self) -> Option<String> {
        None
    }

    /// How many replies VPP has sent so far — to anything: route batches,
    /// verify probes, pings. Monotonic.
    ///
    /// Any increase is proof of life for the wedge detector
    /// ([`crate::liveness::WedgeDetector::on_answer`]): a VPP busy with
    /// work it keeps answering is not wedged, however long a ping queued
    /// behind that work takes. The default, zero, is a double that never
    /// answers anything but pings.
    fn api_answers(&self) -> u64 {
        0
    }

    /// Whether the module has any reason of its own to refuse or defer
    /// a steer right now.
    ///
    /// Read only when a wanted steer is missing (see
    /// [`Supervisor::steer_retry_pending`]) and only as often as
    /// [`STEER_RETRY_EVERY`] allows, so it may cost a lock and a count —
    /// but not an ioctl.
    ///
    /// It must answer for **every** gate the steer path applies, or the
    /// retry becomes a way around one of them. Two refuse for the same
    /// reason from opposite ends: the completeness verdict says the
    /// route mirror is not yet the table, and the ledger's counts say
    /// what we hold has not all reached VPP. Diverting traffic on either
    /// blackholes exactly the prefixes that are missing, and a steered
    /// miss is dropped rather than falling through to the eBPF tier.
    ///
    /// And the first-steer hold, which neither table gate can see: VPP
    /// still behind the route mirror — changes the engine has not pulled
    /// yet, which the ledger has not classified and the mirror already
    /// counts — and a verify that does not vouch for the table now
    /// installed. The driver's own `Drain::Idle` proof covers neither;
    /// see `Driver::poll_steer_retry`.
    ///
    /// `steered` is the supervisor in `Steered`: rules a steer that LANDED
    /// installed are in place, and what the retry wants is a held
    /// addition to them ([`Supervisor::steer_retry_pending`]). The
    /// ledger's count gate is a FIRST-steer gate, which the operator's
    /// lever does not apply to a port already steered either; asked
    /// here regardless, a persistent unresolvable route kept a held
    /// addition from ever retrying on its own while a plain `reconfigure`
    /// would admit it (review finding, PR #333). Not `is_steered`, which
    /// a failed first steer's undeletable debris also sets — the case the
    /// gate exists for on the retry (`Core::fib_fit_to_steer`).
    fn steer_permitted(&mut self, steered: bool) -> bool;

    /// Whether a fresh load's inbound-first steer is armed, not yet in
    /// place, and its gate passes — the observation behind
    /// [`Event::InboundReady`]. Asked only in `Syncing` with a want
    /// recorded, at most every [`STEER_RETRY_EVERY`] once an attempt was
    /// made. The default is never: a runtime that arms none.
    fn inbound_permitted(&mut self) -> bool {
        false
    }

    /// Whether VPP's FIB holds no installed routes right now. Read every
    /// tick while steered, so a lock and a count at most — see
    /// [`Event::TableEmptied`].
    fn fib_empty(&mut self) -> bool;

    /// Drain **one bounded batch** of pending routes.
    ///
    /// Bounded is the contract, not an implementation detail. A blocking
    /// full-table drain would hold the loop for the whole convergence
    /// budget, during which no ping is sent and no exit is noticed — so
    /// the wedge detector would either be useless or fire on a VPP that
    /// was working fine.
    /// `now` is the loop's clock, for the adopted-resync release gate:
    /// quiescence is a RATE over elapsed time, never a count of calls —
    /// the production loop caps sleeps at 50 ms for stop-responsiveness,
    /// so per-call growth shrinks with cadence and a per-call threshold
    /// would call a full-speed reload "quiet" (review finding).
    ///
    /// The error says whether the API was lost or VPP refused — see
    /// [`StepError`] — because during a resync the first is resumed in
    /// place and only the second fails the convergence.
    fn drain_batch(&mut self, now: Instant) -> Result<Drain, StepError>;

    /// The last successful drain consumed a full batch and the source
    /// still has work. A scheduling hint only: the engine can be idle
    /// or a fresh convergence still waiting for its authority.
    fn feed_batch_ready(&self) -> bool {
        false
    }

    /// How long the last [`Self::drain_batch`] call took, on the real
    /// clock.
    ///
    /// The driver's clock is the tick's `now`, read BEFORE the drain, and
    /// a drain can block for minutes: an adopted resync's FIB dump runs
    /// inside one. Extending the phase deadline from `now` after such a
    /// call armed it in the past — on the primary (2026-09-26) a ~3 minute
    /// dump returned "still waiting", the deadline was pushed to
    /// `now + 120 s`, already behind the clock, and the very next tick
    /// tore down a healthy adopted VPP with `PhaseTimedOut`. Extensions
    /// are measured from `now + took` instead. `ZERO` (the default) is
    /// exact for anything that does not block.
    fn last_drain_took(&self) -> Duration {
        Duration::ZERO
    }

    /// The convergence budget for the table this deployment is
    /// converging — see [`crate::supervisor::convergence_budget`].
    /// Read once per tick. The default is the flat
    /// [`crate::supervisor::CONVERGENCE_BUDGET`].
    fn convergence_budget(&mut self) -> Duration {
        crate::supervisor::CONVERGENCE_BUDGET
    }

    /// Re-run a stale verdict — one that failed only on what the table
    /// has since outgrown, or one taken against too little of the table
    /// now installed — if it is due ([`crate::verify::ReverifySchedule`]).
    /// Called only from a converged state (`Ready`/`Steered`), on a tick
    /// whose drain proved the engine idle, with VPP answering — the same
    /// proofs a steer retry needs, and the reason no delta can land
    /// between a probe's sample and its answer. Produces no event: the
    /// re-run decides nothing itself, and a first steer held on the old
    /// verdict reads the new one on its next retry. The default does
    /// nothing, which is every harness that does not exercise it.
    fn poll_reverify(&mut self, _now: Instant) {}

    /// A member port whose link is settling right now, if any, said for
    /// the journal ([`crate::link_watch`]). While one is, the wedge
    /// detector holds VPP's silence to the relaxed
    /// [`crate::liveness::LINK_SETTLE_PING_BUDGET`]. Read once per pass,
    /// so a few sysfs reads at most. The default, `None`, is every
    /// harness whose ports never lose their link.
    fn link_settling(&mut self, _now: Instant) -> Option<String> {
        None
    }
}

/// A convergence step that lost the API, waiting to be resumed.
#[derive(Debug, Clone, Copy)]
struct Resume {
    /// When the interruption was observed. The resume needs a pong
    /// from AFTER this — one from before proves nothing about now.
    interrupted_at: Instant,
    /// The backoff: no resume before this.
    not_before: Instant,
}

/// One tick's result.
#[derive(Debug, Clone)]
pub struct Tick {
    /// Events observed and applied, in the order they were applied.
    pub events: Vec<Event>,
    /// What executing the resulting actions produced.
    pub outcome: Outcome,
    /// How long the caller may sleep. `None` = block on the fds.
    pub sleep: Option<Duration>,
}

/// Owns the supervision state that is not the caller's.
#[derive(Debug)]
pub struct Driver {
    sup: Supervisor,
    sched: Schedule,
    /// A drain lost the socket; the next tick must reconnect before it
    /// can make progress.
    ///
    /// `api_ready` is the only thing that reconnects, and it is otherwise
    /// called just once — while `detector` is `None`. Once armed, the
    /// detector stays armed for the whole of steady state, so without
    /// this flag a transport dropped by a failed drain could never come
    /// back and every later drain would fail instantly on `NotConnected`.
    reconnect_wanted: bool,
    /// Liveness tracking, from the first pong onward.
    ///
    /// `Option` because it must NOT exist before the API has answered
    /// once: counting VPP's startup as silence would declare a wedge
    /// before it ever had a chance to reply.
    detector: Option<WedgeDetector>,
    /// When the last wanted-but-absent steer was re-attempted.
    ///
    /// Cleared the moment nothing is outstanding, so the interval bounds
    /// re-attempts *within* one outstanding steer rather than punishing
    /// the next one: a refusal that arrives a minute after the last
    /// success is looked at on the very next tick.
    last_steer_retry: Option<Instant>,
    /// When the last [`Event::InboundReady`] was injected: the pacing of
    /// the inbound-first steer's retries, as `last_steer_retry` paces the
    /// steer's.
    last_inbound_try: Option<Instant>,
    /// When the empty-table unsteer was last attempted from `Ready`, so
    /// a NIC that keeps refusing the removal is re-asked on
    /// [`STEER_RETRY_EVERY`], not every tick. See `poll_emptied`.
    last_empty_unsteer: Option<Instant>,
    /// The pending resume of an interrupted convergence step, armed when
    /// the supervisor records the interruption. See `poll_resume`.
    resume: Option<Resume>,
    /// A resync drain that lost the API, waiting for the same proof a
    /// resumed step needs before the next batch goes out — see
    /// `poll_resume`. The driver's own gate rather than a supervisor
    /// interruption, because re-issuing `StartResync` would re-plan the
    /// resync (and restart an adopted deferral) when all that is owed is
    /// the requeued batch.
    drain_gate: Option<Resume>,
    /// Resumes armed during this convergence — the backoff exponent.
    /// Reset when the convergence ends, however it ends, so one starved
    /// restart does not tax the next convergence's first interruption.
    resume_attempts: u32,
    /// The convergence budget in force, from [`Observe::convergence_budget`]
    /// at the latest tick. Kept because `inject` arms phases too and has
    /// no `Observe` to ask.
    convergence_budget: Duration,
    /// The previous tick's clock and [`Observe::api_wait`] reading — what
    /// the next tick measures the loop's own time away against. Every
    /// tick sets it, whatever the state, so a gap is always pass to pass.
    last_pass: Option<(Instant, Duration)>,
    /// When the first prompt re-tick in this feed burst was requested.
    feed_burst_since: Option<Instant>,
    /// [`Observe::api_wait`] at the last answer (or when the detector
    /// first saw a tick), so a wedge report can say how much of the
    /// silence VPP kept the loop waiting. Dropped with the detector.
    api_wait_at_answer: Option<Duration>,
    /// [`Observe::api_answers`] at its last reading, so an increase can be
    /// credited to the detector. Dropped with the detector.
    answers_seen: Option<u64>,
    /// The evidence behind the most recent `Wedged`, for the teardown's
    /// event and for tests. See [`crate::liveness::WedgeReport`].
    wedge_report: Option<WedgeReport>,
    /// [`Observe::link_settling`] at this pass: why the wedge budget is
    /// relaxed, if it is. See [`Self::budget`].
    link_settling: Option<String>,
}

impl Default for Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver {
    pub fn new() -> Self {
        Self {
            sup: Supervisor::new(),
            sched: Schedule::new(),
            reconnect_wanted: false,
            detector: None,
            last_steer_retry: None,
            last_inbound_try: None,
            last_empty_unsteer: None,
            resume: None,
            drain_gate: None,
            resume_attempts: 0,
            convergence_budget: crate::supervisor::CONVERGENCE_BUDGET,
            last_pass: None,
            feed_burst_since: None,
            api_wait_at_answer: None,
            answers_seen: None,
            wedge_report: None,
            link_settling: None,
        }
    }

    /// The evidence behind the most recent `Wedged`, if there has been
    /// one.
    pub fn last_wedge(&self) -> Option<&WedgeReport> {
        self.wedge_report.as_ref()
    }

    /// The supervisor's phase, with the convergence budget scaled to the
    /// table. Every arm and extension goes through this, so the deadline
    /// and the budget cannot disagree about which figure is in force.
    fn phase(&self) -> Option<(crate::supervisor::PhaseKind, Duration)> {
        self.sup.phase_with(self.convergence_budget)
    }

    pub fn state(&self) -> State {
        self.sup.state()
    }

    pub fn supervisor(&self) -> &Supervisor {
        &self.sup
    }

    /// The API's liveness as the health surface classifies it, from
    /// the driver's own detector and budget selection.
    ///
    /// Lives here because the detector is deliberately private: it must
    /// not exist before the first pong, and exposing it raw invites a
    /// caller to consult it in exactly that window. The budget comes
    /// from the same `budget_for` the wedge decision uses, so status
    /// can never disagree with the detector about what "too silent"
    /// means.
    pub fn api_health(&self, now: Instant) -> crate::status::ApiHealth {
        let budget = self.budget();
        crate::status::ApiHealth::observe(self.sup.state(), self.detector.as_ref(), now, budget)
    }

    /// The wedge budget in force: [`budget_for`] on the supervisor's
    /// state and whether a member port's link is settling. The one place
    /// it is chosen, so the verdict, the loop-gap excuse and the health
    /// surface cannot disagree about it.
    fn budget(&self) -> std::time::Duration {
        budget_for(
            self.sup.is_steered(),
            self.sup.is_converging(),
            self.link_settling.is_some(),
        )
    }

    /// Feed an externally-sourced event (an operator's start/stop, an
    /// adoption) and run its actions.
    pub fn inject(&mut self, now: Instant, event: Event, fx: &mut dyn Effects) -> Tick {
        let before = self.sup.state();
        let adoption = matches!(event, Event::Adopted { .. });
        let mut tick = self.apply(now, vec![event], fx);
        // An adoption is injected only after the attach wiring's handshake
        // answered (see `bringup`), so it IS the API's first answer for
        // this process and the liveness clock starts at `now` — the
        // instant of that answer, not whenever `apply`'s synchronous
        // attach returned.
        //
        // Left to the first tick's `api_ready`, as it was, the clock
        // depended on the transport still being up by then — and an
        // attach that loses the API drops it. A reconnect that then kept
        // failing left a steered adoptee with no detector at all: no
        // pings, no `Wedged`, nothing short of the 120 s convergence
        // budget, against a published 2 s bound. Before interruptions
        // were resumed, that window was unreachable only because the
        // attach failure killed the adoptee first.
        if adoption && self.sup.state().has_process() && self.detector.is_none() {
            self.detector = Some(WedgeDetector::started(now));
        }
        self.settle_after(now, before, false, &mut tick);
        tick
    }

    /// One pass: observe, decide, act, re-arm.
    ///
    /// **Observations use the state as it was at entry**, and any
    /// transition takes effect for the *next* pass. That is ordinary for
    /// an event loop, and it is why a tick that changes state asks to be
    /// called again immediately rather than sleeping — see
    /// [`Tick::sleep`].
    pub fn tick(&mut self, now: Instant, obs: &mut dyn Observe, fx: &mut dyn Effects) -> Tick {
        let before = self.sup.state();
        let mut events = Vec::new();
        let mut more_to_drain = false;
        let mut feed_batch_ready_at = None;
        // Whether THIS tick's drain proved the engine has nothing left to
        // send. The steer retry's precondition — see `poll_steer_retry`.
        // False until a drain says so, so a tick that did not drain at
        // all, or whose drain failed, cannot be read as proof.
        let mut drain_proved_idle = false;
        // Whether the API was already up **at entry**. Captured here
        // because the block below may arm the detector during this very
        // tick, and every observation in this loop reads the state as it
        // was on entry — draining on the tick that first saw the API
        // would act on a transition the supervisor has not applied yet.
        let api_up_at_entry = self.detector.is_some();
        // How long the loop was away since the last pass for reasons of
        // its own: the wall gap, less what VPP's socket kept it waiting.
        // Measured on every pass so the gap is always pass to pass; acted
        // on below only by a detector that existed at entry.
        let api_wait = obs.api_wait();
        // Before anything judges silence this pass: the loop-gap excuse
        // and the verdict both read the budget it relaxes.
        self.link_settling = obs.link_settling(now);
        let prev_pass = self.last_pass.replace((now, api_wait));
        let loop_gap = prev_pass.map(|(then, waited)| {
            now.saturating_duration_since(then)
                .saturating_sub(api_wait.saturating_sub(waited))
        });
        if api_up_at_entry && self.api_wait_at_answer.is_none() {
            // A detector armed by an injection, which has no `Observe`.
            self.api_wait_at_answer = Some(api_wait);
        }
        // Answers since the last reading came between passes: the status
        // publish's counter read, a step an injected event ran. They are
        // credited at the PREVIOUS pass's clock, which is no later than
        // they were — crediting them at `now` would claim VPP answered
        // after a stall that may have followed them.
        if api_up_at_entry {
            let answers = obs.api_answers();
            if let (Some(seen), Some((then, _))) = (self.answers_seen, prev_pass) {
                if answers > seen {
                    if let Some(d) = self.detector.as_mut() {
                        d.on_answer(then);
                    }
                }
            }
            self.answers_seen = Some(answers);
        }
        // The budget this table needs, learned before the deadline is
        // judged: a phase armed with less (the flat budget an injected
        // adoption starts from, before any dump has measured the table)
        // gets the difference. See `Schedule::widen_phase`.
        self.convergence_budget = obs.convergence_budget();
        self.sched.widen_phase(self.phase());

        // Death first, and **before the deadline events**. A pidfd is
        // level-triggered, so an exit can still be readable on the very
        // tick a backoff expires. Queued the other way round, the
        // backoff spawns a replacement, the state becomes `Starting`,
        // and the OLD process's exit is then attributed to the new one —
        // killing a VPP that just started, on every retry.
        let exited = obs.poll_exit();
        if let Some(status) = exited {
            events.push(Event::ProcessExited { status });
        }
        // `may_restart` is read before the exit is applied, which is the
        // conservative direction: a withheld backoff stays armed and
        // fires next tick rather than being lost.
        events.extend(self.sched.fired(now, self.sup.may_restart()));

        if exited.is_none() {
            // The loop's own gap goes to the detector before anything
            // this pass can block on: it is about the time BEFORE the
            // pass, and the budget in force then.
            if let Some(gap) = loop_gap.filter(|_| api_up_at_entry) {
                self.note_loop_gap(now, gap);
            }

            // Start the liveness clock at the first answer from ANY
            // process, not only a freshly spawned one. Gating this on
            // `Starting` meant an adopted VPP never got a detector at
            // all: adoption goes straight to `Syncing`/
            // `AdoptedResyncing`, so a wedged adoptee — the one case
            // that is still carrying steered traffic — could blackhole
            // forever without ever emitting `Wedged`.
            if before.has_process() && self.detector.is_none() && obs.api_ready() {
                self.detector = Some(WedgeDetector::started(now));
                self.api_wait_at_answer = Some(obs.api_wait());
                self.answers_seen = Some(obs.api_answers());
                // Only a startup transition needs announcing; an
                // adopted process is already past `ApiUp`.
                if before == State::Starting {
                    events.push(Event::ApiUp);
                }
            }

            // Drained in EVERY state with a live API, not only during a
            // resync — because `drain_batch` also pulls the source's live
            // changes, and after first convergence the module spends its
            // life in `Ready`/`Steered`. Gated on the resync states (as
            // this was) every route learned after attach would reach the
            // eBPF tier and stop there: VPP would forward a frozen table,
            // report healthy, and pass readback verification, since
            // verify samples the mirror it was synced against.
            //
            // What stays gated is the *event*. `Ok(true)` outside a
            // resync means "nothing pending", an unremarkable steady
            // state; emitting `SyncComplete` for it would ask for an
            // immediate re-tick on every pass and spin a core through
            // the whole of `Verifying`.
            //
            // `Verifying` itself stays excluded, and for a second reason
            // that outlives the spin: verify probes VPP for prefixes **the
            // ledger believes are installed**, so a withdrawal applied
            // between the sample and the probe makes VPP correctly answer
            // "no route" and verify read it as a mismatch. That failure
            // unsteers and restarts a VPP that was working. Deltas wait
            // out the verify instead — bounded, and the source's map
            // collapses per prefix, so waiting costs staleness rather
            // than depth.
            // Reconnect first, if the last drain lost the socket. The
            // engine drops its transport on any drain error, and nothing
            // else on this path would ever call `api_ready` again.
            //
            // Remembered when it fails, so the probe below does not spend
            // a second handshake deadline on the same refusal this pass.
            let mut reconnect_refused = false;
            if api_up_at_entry && self.reconnect_wanted {
                self.reconnect_wanted = !obs.api_ready();
                reconnect_refused = self.reconnect_wanted;
            }

            let resyncing = matches!(before, State::Syncing | State::AdoptedResyncing);
            // `resyncing ||` and not `api_up_at_entry` alone: an ADOPTED
            // process is already in a resync state on the very first
            // tick, before the detector has been armed, and the old guard
            // drained it there. Gating that behind `api_up_at_entry`
            // withholds the first batch for one tick — long enough for
            // the settled tick's sleep to run the resync phase deadline
            // out and fail a convergence that was fine.
            //
            // Withheld while a pipeline step is interrupted: the step
            // before the drain did not finish, so there may be no
            // interfaces to resolve onto, no plan to drain, and — on a
            // steered adoption — a deferral that would go on to unsteer
            // and dump a VPP whose attach never completed. The resumed
            // step starts all of that over.
            //
            // And while a resync drain that lost the API waits on its gate:
            // re-issuing the batch before VPP has answered anything since
            // is how one starved moment becomes a socket deadline burned
            // on every tick.
            let interrupted =
                self.sup.convergence_interrupted().is_some() || self.drain_gate.is_some();
            if (resyncing || api_up_at_entry) && before != State::Verifying && !interrupted {
                let drained = obs.drain_batch(now);
                // The instant the drain RETURNED, in this tick's clock —
                // what every extension below is measured from. See
                // `Observe::last_drain_took`.
                let done_at = now + obs.last_drain_took();
                if drained.is_ok() && obs.feed_batch_ready() {
                    feed_batch_ready_at = Some(done_at);
                }
                match drained {
                    // Empty means the resync is done — and only the
                    // drain can say so, which is why this is observed
                    // rather than assumed after issuing StartResync.
                    Ok(Drain::Idle) if resyncing => events.push(Event::SyncComplete),
                    Ok(Drain::Idle) => drain_proved_idle = true,
                    Ok(Drain::Retrying) => {}
                    // ACTIVE PROGRESS extends the deadline too, when it
                    // happens during a resync. The phase budget exists
                    // to catch a STALLED convergence, and `More` is
                    // proof of the opposite: this tick pulled changes
                    // and pushed them into VPP. Left unextended, the
                    // budget races the FEED — the fresh trickle-resync
                    // (#180) converges behind bird's multi-minute dump
                    // by design, and w10 on the primary (2026-08-13)
                    // spent its first two minutes returning `More` on
                    // every tick (the dump outran the drain, so `Idle`
                    // never came and the fresh hold never got to say
                    // "deliberately waiting") until `PhaseTimedOut`
                    // tore down a healthy, actively converging VPP at
                    // ~117 s. The respawn survived only by accident:
                    // it began from a mostly-loaded mirror and won the
                    // race to `Idle`. A deadline cannot make bird dump
                    // faster. What this does NOT weaken: a dead
                    // transport takes the `Err` arms below, a silent
                    // VPP is the wedge detector's measured job, and a
                    // drain that stops moving stops extending — the
                    // budget then runs out exactly as designed.
                    Ok(Drain::More) => {
                        if resyncing {
                            self.sched.extend_phase(done_at, self.phase());
                        }
                        more_to_drain = true;
                    }
                    // Deliberate waiting, not progress and not
                    // completion. The phase deadline is pushed forward
                    // on every deferred tick so `CONVERGENCE_BUDGET`
                    // starts when the diff actually runs — otherwise a
                    // slow feed reload spends the budget and
                    // `PhaseTimedOut` tears down a healthy adopted VPP,
                    // which is the same defect the deferral exists to
                    // prevent, arriving through the clock.
                    //
                    // From when the drain RETURNED: a deferral that just
                    // spent minutes on a dump the feed spoiled is still
                    // deliberately waiting, and a deadline armed from the
                    // tick's start would already be behind the clock.
                    Ok(Drain::AwaitingSource { .. }) => {
                        self.sched.extend_phase(done_at, self.phase());
                    }
                    // Losing the API mid-resync is NOT a convergence
                    // failure, for the reason `Event::ConvergenceInterrupted`
                    // gives: it is a symptom, and a starved host produces
                    // it from a socket deadline on a VPP that is only
                    // slow. The drainer has requeued every op it holds no
                    // acknowledgement for, so the retry is idempotent.
                    // Death is the pidfd's call, silence the detector's,
                    // and a resync that stops moving stops extending the
                    // phase deadline (an `Err` extends nothing), so the
                    // budget still ends a convergence that never recovers.
                    //
                    // The retry waits behind the same gate as a resumed
                    // step — backoff, then a pong from after the loss —
                    // rather than going out on the next tick's reconnect:
                    // under sustained starvation that re-sent a full batch
                    // into the same deadline every tick (review finding,
                    // PR #272). The steady-state arm below keeps its
                    // per-tick retry; there a batch is a handful of deltas.
                    Err(StepError::ApiLost(e)) if resyncing => {
                        let delay = resume_delay(self.resume_attempts);
                        self.resume_attempts = self.resume_attempts.saturating_add(1);
                        self.drain_gate = Some(Resume {
                            interrupted_at: now,
                            not_before: now + delay,
                        });
                        tracing::warn!(
                            error = %e,
                            attempt = self.resume_attempts,
                            retry_in = ?delay,
                            "resync drain lost the binary API; reconnecting, and resuming \
                             the drain on the same VPP once it answers a ping — not a \
                             convergence failure"
                        );
                        self.reconnect_wanted = true;
                    }
                    // A refusal mid-resync is a convergence failure: VPP
                    // answered, the table is known-incomplete, and the
                    // same batch would be refused again.
                    //
                    // Logged HERE because this event produces no failed
                    // action for the executor to log — the shadow repro
                    // (2026-08-13) had three teardowns driven from this
                    // path and the journal named the kill without its
                    // cause, which is exactly the blindness the
                    // teardown logging was added to end.
                    Err(e) if resyncing => {
                        tracing::warn!(
                            error = %e,
                            "resync drain failed; convergence failure — the supervisor \
                             will tear down and retry"
                        );
                        self.reconnect_wanted = true;
                        events.push(Event::ConvergenceFailed);
                    }
                    // Failing in steady state is NOT. The batch stays in
                    // the pending map, which is last-write-wins, so the
                    // retry is free and idempotent — and treating one bad
                    // round trip as a convergence failure would unsteer
                    // and restart a VPP that is carrying traffic, at ~40 s
                    // of resync, to fix a route that the next tick would
                    // have installed. A VPP that has genuinely stopped
                    // answering is the wedge detector's job, and it has a
                    // measured budget for exactly that.
                    //
                    // **Not** `more_to_drain`, which asks for an immediate
                    // re-tick. The engine drops its transport on a drain
                    // error, so the next call fails on `NotConnected`
                    // without touching the socket — a zero-cost failure
                    // requesting a zero-length sleep is a pegged core, and
                    // one that never reconnects, ending in the very
                    // restart this arm exists to avoid. The retry rides
                    // the ordinary schedule instead, one attempt per ping
                    // interval, after the reconnect above has had a turn.
                    Err(_) => self.reconnect_wanted = true,
                }
            }

            events.extend(self.poll_liveness(now, obs, reconnect_refused));
            events.extend(self.poll_resume(now));
            // A drain gate that opened asks for the batch at once, not a
            // ping later.
            if self.drain_gate.is_some_and(|g| self.gate_open(now, g)) {
                self.drain_gate = None;
                tracing::info!("binary API answering again; resuming the resync drain");
                more_to_drain = true;
            }
            events.extend(self.poll_emptied(now, obs));
            events.extend(self.poll_steer_retry(now, drain_proved_idle, obs));
            events.extend(self.poll_inbound(now, obs));
            self.poll_reverify(now, drain_proved_idle, obs);
        }

        let mut tick = self.apply(now, events, fx);
        self.settle_after(now, before, more_to_drain, &mut tick);
        // Only shorten an ordinary wait. A failed ping or a transition
        // (especially into backoff) keeps its own schedule. A continuous
        // feed gets a short pause at the budget, never past a nearer timer.
        let since = self.feed_burst_since.take();
        if let Some(at) = feed_batch_ready_at.filter(|_| {
            self.state() == before && !self.reconnect_wanted && tick.outcome.failures.is_empty()
        }) {
            let start = since.unwrap_or(at);
            if at.saturating_duration_since(start) < FEED_BURST_BUDGET {
                self.feed_burst_since = Some(start);
                tick.sleep = Some(Duration::ZERO);
            } else {
                tick.sleep = Some(tick.sleep.map_or(FEED_YIELD, |s| s.min(FEED_YIELD)));
            }
        }
        tick
    }

    /// Post-pass bookkeeping shared by [`Self::tick`] and
    /// [`Self::inject`]: drop a detector with no process, then decide
    /// whether the caller may sleep.
    ///
    /// `inject` needs this as much as `tick` does. Returning the phase
    /// deadline as the permitted sleep after an injected
    /// `StartRequested` would let a caller that honours `sleep` wait the
    /// whole 60 s startup budget without ever calling `api_ready` — and
    /// then `PhaseTimedOut` is queued ahead of the `ApiUp` observed on
    /// the same tick, so a perfectly healthy VPP is killed and
    /// restarted. Injected adoption had the same shape against the
    /// convergence budget.
    fn settle_after(&mut self, now: Instant, before: State, more_to_drain: bool, tick: &mut Tick) {
        // Nothing to ping once no process exists. Covers `Backoff` and
        // `Stopped` alike, and it is load-bearing rather than tidy: a
        // detector outliving its process keeps reporting the silence of
        // something already dead, and each of those `Wedged` events is
        // an applied event asking for another immediate tick.
        if !self.sup.state().has_process() {
            self.detector = None;
            self.api_wait_at_answer = None;
            self.answers_seen = None;
        }
        self.track_resume(now);

        tick.sleep = self.sleep(now);
        // An armed resume wakes the loop at its backoff, not a ping
        // later. Only while that lies ahead: once it has passed, the
        // resume waits on a pong, which the ping schedule in `sleep`
        // already wakes for — capping at zero there would spin.
        for r in [self.resume, self.drain_gate].into_iter().flatten() {
            if r.not_before > now {
                let wait = r.not_before - now;
                tick.sleep = Some(tick.sleep.map_or(wait, |s| s.min(wait)));
            }
        }
        // A process whose API has not answered yet has exactly one
        // source of progress: polling `api_ready`. Nothing wakes the
        // loop for that — no detector exists yet, and the only armed
        // deadline is the startup budget itself — so cap the sleep at
        // the poll cadence, or a sleep-honouring caller dozes to the
        // deadline and kills a VPP whose API came up in the meantime.
        if self.sup.state().has_process() && self.detector.is_none() {
            tick.sleep = Some(
                tick.sleep
                    .map_or(API_POLL_INTERVAL, |s| s.min(API_POLL_INTERVAL)),
            );
        }
        // A partly-drained table must not wait for the ping interval.
        // At ~256 routes a batch, one batch per 500 ms would take the
        // full v4 table over half an hour against a 60 s budget.
        let settled = self.sup.state();
        // A transition also warrants an immediate pass, but only into a
        // state there is something to observe IN. `Backoff` and
        // `Stopped` have no process to poll: the first is governed by
        // its timer and the second by nothing at all, so asking for a
        // re-tick there buys a wasted pass — and in `Backoff` it would
        // be one per pass until the timer elapsed.
        let opened_observations = settled != before && settled.has_process();
        if more_to_drain || opened_observations {
            tick.sleep = Some(Duration::ZERO);
        }
    }

    fn sleep(&self, now: Instant) -> Option<Duration> {
        self.sched.next_wakeup(
            now,
            self.detector.as_ref().map(|d| d.next_ping_at()),
            self.sup.may_restart(),
        )
    }

    /// Arm, or drop, the resume of an interrupted convergence step from
    /// what the supervisor now records.
    ///
    /// Armed at the first sight of an interruption: the backoff starts,
    /// and a reconnect is asked for, because every path that reports the
    /// API lost has dropped the transport and nothing else on a converging
    /// tick would reconnect it.
    fn track_resume(&mut self, now: Instant) {
        if !matches!(self.sup.state(), State::Syncing | State::AdoptedResyncing) {
            // Drains run only in these two; a gate outliving them would
            // withhold the steady-state drain.
            self.drain_gate = None;
        }
        if !matches!(
            self.sup.state(),
            State::Syncing | State::AdoptedResyncing | State::Verifying
        ) {
            self.resume = None;
            self.resume_attempts = 0;
            return;
        }
        match (self.sup.convergence_interrupted(), self.resume) {
            (Some(step), None) => {
                let delay = resume_delay(self.resume_attempts);
                self.resume_attempts = self.resume_attempts.saturating_add(1);
                self.resume = Some(Resume {
                    interrupted_at: now,
                    not_before: now + delay,
                });
                self.reconnect_wanted = true;
                tracing::warn!(
                    step = ?step,
                    attempt = self.resume_attempts,
                    retry_in = ?delay,
                    "convergence step lost the binary API; holding VPP rather than tearing it \
                     down — reconnecting, and resuming once it answers a ping. Death (pidfd), \
                     silence past the wedge budget, or the convergence deadline still end it"
                );
            }
            (None, Some(_)) => self.resume = None,
            _ => {}
        }
    }

    /// Resume an interrupted convergence step once VPP demonstrably
    /// answers again. See [`Event::ApiRestored`].
    ///
    /// Two proofs, both from the detector, read after `poll_liveness` has
    /// run this tick: a pong received since the interruption — the
    /// transport is back AND VPP's main thread is scheduling requests,
    /// which a reconnect alone does not show — and the latest probe
    /// answered, so a ping that has just failed again holds the resume.
    /// No pong, no resume; and a VPP that stays silent is exactly what
    /// the detector turns into `Wedged` on its own budget, which keeps
    /// the published bound on a steered adoptee.
    fn poll_resume(&mut self, now: Instant) -> Vec<Event> {
        let Some(r) = self.resume else {
            return Vec::new();
        };
        if !self.gate_open(now, r) {
            return Vec::new();
        }
        self.resume = None;
        tracing::info!("binary API answering again; resuming the interrupted convergence step");
        vec![Event::ApiRestored]
    }

    /// Whether a resume gate has opened: its backoff is over, VPP has
    /// answered since the loss, and the latest probe was answered.
    fn gate_open(&self, now: Instant, r: Resume) -> bool {
        now >= r.not_before
            && self
                .detector
                .as_ref()
                .is_some_and(|d| d.answered_last_probe() && d.answered_since(r.interrupted_at))
    }

    /// Hand the detector this pass's gap, and say what it made of one
    /// long enough to matter.
    ///
    /// A gap past the budget is rare and always worth a line: the loop
    /// that answers pings, steering changes and stops was unable to run
    /// for longer than VPP is allowed to stay silent.
    fn note_loop_gap(&mut self, now: Instant, gap: Duration) {
        let steered = self.sup.is_steered();
        let budget = self.budget();
        let Some(d) = self.detector.as_mut() else {
            return;
        };
        match d.on_loop_gap(now, gap, budget) {
            LoopGap::Ordinary => {}
            LoopGap::Excused => tracing::warn!(
                loop_gap_ms = ms(gap),
                budget_ms = ms(budget),
                steered,
                silent_ms = ms(d.silent_for(now)),
                "the supervision loop was away longer than the wedge budget, and not waiting \
                 on VPP — a stall of this host or of PacketFrame itself. The silence before \
                 it is not counted against VPP, which is called wedged only if it now stays \
                 silent for the full budget"
            ),
            LoopGap::Unexcused { unanswered } => tracing::warn!(
                loop_gap_ms = ms(gap),
                budget_ms = ms(budget),
                steered,
                unanswered_probes = unanswered,
                "the supervision loop was away longer than the wedge budget, but VPP had \
                 already left more probes unanswered than jitter explains before it; that \
                 silence still counts"
            ),
        }
    }

    /// Ping if due, and decide whether the silence has gone too far.
    ///
    /// `reconnect_refused`: this pass already tried to reconnect and VPP
    /// did not complete the handshake, so the probe fails on that rather
    /// than spending a second handshake deadline to learn it again.
    fn poll_liveness(
        &mut self,
        now: Instant,
        obs: &mut dyn Observe,
        reconnect_refused: bool,
    ) -> Vec<Event> {
        let Some(d) = self.detector.as_mut() else {
            return Vec::new();
        };
        // What VPP answered during this pass — the drain's route batches,
        // above all — is proof of life, credited at the pass's clock
        // (no later than the answers) and BEFORE this pass's probe, which
        // came after them: a probe that fails now is newer evidence than
        // the batch answered a moment ago, and must stay counted.
        let answers = obs.api_answers();
        if self.answers_seen.is_some_and(|seen| answers > seen) {
            d.on_answer(now);
            self.api_wait_at_answer = Some(obs.api_wait());
        }
        self.answers_seen = Some(answers);
        if d.ping_due(now) {
            // Recorded before the result is known, so an unanswered ping
            // cannot make the next one immediately due and spin.
            d.on_ping_sent(now);
            // Connected first, when the transport may have gone without
            // the driver hearing of it: the error-counter read in the
            // status publish drops it on any failure, and so can a step
            // run by an injected event. A probe over no transport fails on
            // `NotConnected` without asking VPP anything, and the detector
            // would read OUR broken socket as VPP's silence — after a
            // stall, possibly for the whole fresh budget. `api_ready` is
            // free when connected.
            //
            // Not when this pass already knows: a reconnect it tried was
            // refused (the probe fails on that, with its reason), or the
            // drain lost the API moments ago. A second handshake against
            // a VPP that just stonewalled the drain would only hold the
            // verdict back by its deadline; the next pass reconnects
            // first thing, as it always has.
            let probe = if reconnect_refused {
                Err(reconnect_error(obs))
            } else if self.reconnect_wanted || obs.api_ready() {
                obs.ping()
            } else {
                Err(reconnect_error(obs))
            };
            // The probe's own reply is the pong below, not a second
            // answer for the next pass to credit.
            self.answers_seen = Some(obs.api_answers());
            match probe {
                Ok(()) => {
                    d.on_pong(now);
                    self.api_wait_at_answer = Some(obs.api_wait());
                }
                Err(e) => {
                    d.on_probe_failed(e);
                    // A failed ping drops the engine's transport, so every
                    // later one fails on `NotConnected` without asking VPP
                    // anything — and the detector then reads OUR silence as
                    // VPP's. Something has to reconnect. A drain used to be
                    // the only thing that noticed, and neither an interrupted
                    // step (drain withheld) nor `Verifying` (drain excluded)
                    // drains: a VPP that recovered a moment after one missed
                    // probe was torn down by the wedge budget anyway (review
                    // finding, PR #272).
                    self.reconnect_wanted = true;
                }
            }
        }
        // The budget depends on whether traffic is steered, NOT on
        // whether we are resyncing: an adopted resync forwards the whole
        // time, and the published bound applies whenever packets are on
        // VPP.
        let steered = self.sup.is_steered();
        let budget = budget_for(
            steered,
            self.sup.is_converging(),
            self.link_settling.is_some(),
        );
        if !d.is_wedged(now, budget) {
            return Vec::new();
        }
        // The verdict names its evidence. The 2026-10-07 teardown left
        // only the teardown itself in the journal — no failed probe, no
        // silence figure — so whether VPP or the host had gone quiet
        // could not be told after the fact.
        let vpp_wait = obs
            .api_wait()
            .saturating_sub(self.api_wait_at_answer.unwrap_or_default());
        let r = d.report(now, budget, steered, vpp_wait, self.link_settling.clone());
        tracing::warn!(
            silent_ms = ms(r.silent_for),
            counted_ms = ms(r.counted),
            budget_ms = ms(r.budget),
            steered = r.steered,
            unanswered_probes = r.unanswered,
            last_probe_error = r.last_error.as_deref().unwrap_or("none"),
            vpp_wait_ms = ms(r.vpp_wait),
            loop_gap_ms = ms(r.worst_loop_gap),
            stalls_excused = r.stalls_excused,
            link_settling = r.link_settling.as_deref().unwrap_or("none"),
            "VPP's binary API stayed silent past the wedge budget; calling it wedged. \
             vpp_wait_ms near counted_ms: VPP kept the loop waiting. A large loop_gap_ms: \
             the loop itself was away"
        );
        self.wedge_report = Some(r);
        vec![Event::Wedged]
    }

    /// Take steering down when the table under it is empty. See
    /// [`Event::TableEmptied`].
    ///
    /// Level-triggered like the retry. From `Steered` it fires at once;
    /// the transition leaves `Steered`, so it does not repeat there. From
    /// `Ready` it fires only while rules REMAIN — an unsteer the NIC
    /// refused — and is paced on [`STEER_RETRY_EVERY`], so a NIC that
    /// keeps refusing is re-asked, not hammered (review finding: without
    /// the `Ready` half, one refused removal left traffic diverted into
    /// the empty table until it refilled).
    fn poll_emptied(&mut self, now: Instant, obs: &mut dyn Observe) -> Vec<Event> {
        let state = self.sup.state();
        if !self.sup.is_steered() || !matches!(state, State::Steered | State::Ready) {
            self.last_empty_unsteer = None;
            return Vec::new();
        }
        if !obs.fib_empty() {
            self.last_empty_unsteer = None;
            return Vec::new();
        }
        if state == State::Ready {
            if self
                .last_empty_unsteer
                .is_some_and(|t| now.duration_since(t) < STEER_RETRY_EVERY)
            {
                return Vec::new();
            }
            tracing::warn!(
                "VPP's FIB is still empty and steering rules remain after a refused removal; \
                 asking the NIC again"
            );
        } else {
            tracing::warn!(
                "VPP's FIB is empty while steered — every steered packet would be dropped \
                 there; taking steering down so the eBPF tier carries it. It returns on its \
                 own once the table is back and every steer gate passes"
            );
        }
        self.last_empty_unsteer = Some(now);
        vec![Event::TableEmptied]
    }

    /// Re-attempt a steer the module wants and does not have, once the
    /// gates that refused it permit one.
    ///
    /// The driver owns this because the supervisor owns neither a clock
    /// nor a view of the world, and the alternative — an operator
    /// re-running `packetframe reconfigure` — is not a mechanism, it is
    /// a person. The failure it closes: bird's dump is behind, the
    /// canary lever is turned, the completeness gate refuses, the mirror
    /// converges a minute later, and nothing steers.
    ///
    /// Level-triggered rather than edge-triggered, deliberately. An edge
    /// needs the driver to have observed the gate closed at the moment
    /// of the refusal, and it never does: the refusal happens inside an
    /// `Action::Steer` during `apply`, and the gate may already read open
    /// by the next tick. So the condition is the state of the world —
    /// something is wanted, nothing forbids it — and
    /// [`STEER_RETRY_EVERY`] is what stops a steer that keeps failing
    /// for its own reasons from being re-attempted every tick.
    ///
    /// `drained_idle` is this tick's proof that the ENGINE has nothing
    /// left to send, and it is a PRECONDITION, not a nicety. It is only
    /// half the currency question — the source can still be holding
    /// changes the engine has not pulled, which `steer_permitted`'s
    /// first-steer hold covers — and neither half sees work that was
    /// drained out of the source and then dropped rather than handed
    /// back. See `Core::behind` for why that last part is an
    /// invariant other code has to keep, not something checkable here. The
    /// ledger's counts are the other gate's evidence and they can be
    /// clean over deltas VPP never received: `RouteFeed::drain_changes`
    /// removes the batch from the mirror, and `Engine::apply_changes`
    /// returns on a failed `send_neighbour` **before** queuing that
    /// batch's routes — so nothing is left `installing`,
    /// `blocks_first_steer()` says fine, and a steer here would divert
    /// traffic into a FIB missing exactly those prefixes (review
    /// finding, PR #160). A drain that did not run, or ran and failed,
    /// proves nothing, so neither may pass for proof.
    ///
    /// It also subsumes the ordinary in-flight case — `Drain::More`
    /// means routes are on the wire — which the counts already covered.
    /// The error case is the one they get wrong.
    ///
    /// It also carries the reconcile-to-empty repair, which is not an
    /// accident of scope but the same mechanism: a `steer off` whose
    /// `unsteer` the NIC refused keeps its rules and, after a death
    /// while steered, its want — so it lands here like any other
    /// outstanding steer. `Action::Steer` reconciles to the empty
    /// target, removes the stale rules, and answers
    /// [`crate::runtime::SteerOutcome::NothingToSteer`], which retires
    /// the want and ends the retries. Before that outcome existed the
    /// same state was unrecoverable and this comment said so; now the
    /// repair does not have to wait for a convergence that exponential
    /// backoff can postpone indefinitely, which is when those rules are
    /// pointing at a VF whose VPP is down.
    fn poll_steer_retry(
        &mut self,
        now: Instant,
        drained_idle: bool,
        obs: &mut dyn Observe,
    ) -> Vec<Event> {
        if !self.sup.steer_retry_pending() {
            self.last_steer_retry = None;
            return Vec::new();
        }
        if !drained_idle {
            // Nothing recorded: this is a missing proof, not a spent
            // attempt, so the tick that does prove it acts immediately.
            return Vec::new();
        }
        // And VPP has to be answering. `Drain::Idle` does not say so: an
        // empty pending map sends nothing at all, so in steady state
        // that `Ok` is reached without touching the socket. The two
        // proofs are about different things — one that the FIB is
        // current, one that there is a VPP behind it — and steering
        // needs both.
        //
        // `answered_last_probe`, not `is_wedged`: the silence budget
        // tolerates two missed pings so jitter cannot cost a restart,
        // and that tolerance is exactly the window this would otherwise
        // steer into. `Wedged` has not fired yet, so nothing takes the
        // rules back off until it does (review finding, PR #160). It is
        // read after `poll_liveness` has run this tick, so a ping that
        // failed a moment ago already counts.
        if !self
            .detector
            .as_ref()
            .is_some_and(|d| d.answered_last_probe())
        {
            return Vec::new();
        }
        if self
            .last_steer_retry
            .is_some_and(|t| now.duration_since(t) < STEER_RETRY_EVERY)
        {
            return Vec::new();
        }
        if !obs.steer_permitted(matches!(self.sup.state(), State::Steered)) {
            // Still refused. Nothing is recorded, so the moment the gate
            // opens the next tick acts — the interval paces attempts,
            // not the waiting.
            return Vec::new();
        }
        self.last_steer_retry = Some(now);
        vec![Event::SteerUnblocked]
    }

    /// The inbound-first steer's trigger: while a fresh VPP loads with a
    /// steer wanted, ask the runtime whether the `direction dst` ports'
    /// routes are all in, and inject [`Event::InboundReady`] when they
    /// are (`docs/runbooks/vpp-early-steer-design.md`, last section).
    ///
    /// Level-triggered and paced like [`Self::poll_steer_retry`]: the
    /// first attempt goes the tick the gate opens, a refused one (the
    /// subset verify, a dark member) waits [`STEER_RETRY_EVERY`]. No
    /// drained-idle precondition, because the drain is never idle during
    /// the load this exists for; the runtime's gate reads what is still
    /// owed for the subset instead. VPP must have answered the last probe,
    /// for the reason `poll_steer_retry` gives.
    fn poll_inbound(&mut self, now: Instant, obs: &mut dyn Observe) -> Vec<Event> {
        if !self.sup.inbound_steer_pending() {
            self.last_inbound_try = None;
            return Vec::new();
        }
        if !self
            .detector
            .as_ref()
            .is_some_and(|d| d.answered_last_probe())
        {
            return Vec::new();
        }
        if self
            .last_inbound_try
            .is_some_and(|t| now.duration_since(t) < STEER_RETRY_EVERY)
        {
            return Vec::new();
        }
        if !obs.inbound_permitted() {
            return Vec::new();
        }
        self.last_inbound_try = Some(now);
        vec![Event::InboundReady]
    }

    /// Offer the runtime its chance to re-run a stale verdict
    /// ([`Observe::poll_reverify`]) — only where nothing is converging and
    /// this tick proved there is nothing to send and a VPP to ask.
    ///
    /// `Ready` and `Steered` only: every earlier state has its own verify
    /// still to come, and a probe during `Verifying` would be a second
    /// verify racing the first. The detector's last probe, not
    /// `is_wedged`, for the reason `poll_steer_retry` gives.
    fn poll_reverify(&mut self, now: Instant, drained_idle: bool, obs: &mut dyn Observe) {
        if !drained_idle || !matches!(self.sup.state(), State::Ready | State::Steered) {
            return;
        }
        if !self
            .detector
            .as_ref()
            .is_some_and(|d| d.answered_last_probe())
        {
            return;
        }
        obs.poll_reverify(now);
    }

    /// Apply events through the supervisor, execute what they ask for,
    /// and feed the results back until the system settles.
    fn apply(&mut self, now: Instant, events: Vec<Event>, fx: &mut dyn Effects) -> Tick {
        let mut applied = Vec::new();
        let mut outcome = Outcome::default();
        let mut queue = events;

        // Bounded: a seam that will not settle is a bug, and looping
        // forever would hang the daemon instead of reporting it.
        for _ in 0..16 {
            if queue.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for e in queue.drain(..) {
                let prior = self.sup.state();
                let actions = self.sup.on(e.clone());
                // A kill order names its cause, in the journal, at the
                // moment it is given. The supervisor SIGTERMed VPP eight
                // times during the first primary attach (2026-08-13) and
                // the journal carried only VPP's "received SIGTERM" —
                // the daemon side said nothing, so the loop had to be
                // diagnosed from process lifetimes. The event here IS
                // the reason; pairing it with the transition makes every
                // teardown self-explaining.
                if actions
                    .iter()
                    .any(|a| matches!(a, crate::supervisor::Action::Kill))
                {
                    tracing::warn!(
                        event = ?e,
                        from_state = ?prior,
                        to_state = ?self.sup.state(),
                        "supervisor ordered VPP teardown — the event is the cause"
                    );
                    let mut ev = packetframe_common::events::Event::warn(
                        crate::MODULE_NAME,
                        packetframe_common::events::kind::VPP_TEARDOWN,
                    )
                    .field("cause", format!("{e:?}"))
                    .field("from_state", format!("{prior:?}"))
                    .field("to_state", format!("{:?}", self.sup.state()));
                    // A wedge carries its evidence, so the event log alone
                    // can say whether VPP or the host went quiet.
                    if let (Event::Wedged, Some(r)) = (&e, &self.wedge_report) {
                        ev = ev
                            .field("silent_ms", ms(r.silent_for))
                            .field("counted_ms", ms(r.counted))
                            .field("budget_ms", ms(r.budget))
                            .field("steered", r.steered)
                            .field("unanswered_probes", r.unanswered)
                            .field(
                                "last_probe_error",
                                r.last_error.clone().unwrap_or_else(|| "none".into()),
                            )
                            .field("vpp_wait_ms", ms(r.vpp_wait))
                            .field("loop_gap_ms", ms(r.worst_loop_gap))
                            .field("stalls_excused", r.stalls_excused);
                        if let Some(l) = &r.link_settling {
                            ev = ev.field("link_settling", l.as_str());
                        }
                    }
                    ev.detail(
                        "the supervisor ordered VPP torn down; `cause` is the event that did it",
                    )
                    .emit();
                }
                applied.push(e);
                // Re-arm from the supervisor's own view after EVERY
                // transition, including ones with no budget — arming
                // only on entry to a timed phase would leave a deadline
                // describing a phase already left.
                self.sched.arm_phase(now, self.phase());
                for a in &actions {
                    if let crate::supervisor::Action::ArmBackoff(d) = a {
                        self.sched.arm_backoff(now, *d);
                    }
                }
                if self.sup.state() == State::Stopped {
                    self.sched.disarm();
                }
                let o = execute(&actions, fx);
                next.extend(o.events.clone());
                outcome.absorb(o);
            }
            queue = next;
        }

        Tick {
            events: applied,
            outcome,
            // Overwritten by the caller once it has finished adjusting
            // state; `apply` cannot know whether more work is queued.
            sleep: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::liveness::{
        worst_case_detection, LINK_SETTLE_PING_BUDGET, PING_BUDGET, PING_INTERVAL, SYNC_PING_BUDGET,
    };
    use crate::process::Disposition;
    use crate::runtime::SteerOutcome;
    use crate::supervisor::{Action, ConvergenceStep, CONVERGENCE_BUDGET};

    fn at(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    /// Tick until the driver stops asking to be re-run immediately.
    ///
    /// Observations use the state as it was at tick entry, so a
    /// transition takes effect on the next pass — the driver signals
    /// that by returning `sleep == ZERO`. Tests that want "run until
    /// settled" say so here rather than hand-counting ticks.
    fn settle(d: &mut Driver, now: Instant, w: &mut World, fx: &mut Fx) -> Vec<Event> {
        let mut seen = Vec::new();
        for i in 0..32 {
            let t = d.tick(at(now, i), w, fx);
            seen.extend(t.events);
            if t.sleep != Some(Duration::ZERO) {
                return seen;
            }
        }
        panic!("driver never settled: {seen:?}");
    }

    /// Reports whatever it is told to, and counts what was asked.
    #[derive(Default)]
    struct World {
        exited: Option<Option<i32>>,
        api: bool,
        /// Batches remaining before the drain reports empty.
        batches: usize,
        feed_batch_ready: bool,
        /// Drain calls that report `AwaitingSource` before any batch
        /// moves — the deferred adopted resync.
        deferred_ticks: usize,
        /// Every drain is refused — VPP answering, and saying no.
        drain_fails: bool,
        /// Drains that lose the binary API before any succeeds — the
        /// socket-deadline `EAGAIN` of a starved host.
        drains_lose_api: usize,
        /// The API never answers again: pings fail and reconnects are
        /// refused — a VPP that is genuinely gone.
        dead: bool,
        /// Upcoming pings that go unanswered.
        pings_lost: usize,
        /// Model the engine's transport: a failed ping drops it, and
        /// every ping fails on it until `api_ready` reconnects. Off by
        /// default, where a failed ping leaves nothing behind.
        model_transport: bool,
        disconnected: bool,
        ping_fails: bool,
        pings: usize,
        drains: usize,
        api_readies: usize,
        /// What the gates say about a steer. Default `false` — the
        /// interesting case is a gate that refuses, and a double that
        /// permits by omission would let a retry test pass without the
        /// gate ever being consulted.
        steer_permitted: bool,
        steer_gate_reads: usize,
        /// What the inbound-first gate says, and how often it was asked.
        inbound_permitted: bool,
        inbound_reads: usize,
        /// What each gate read was told about the supervisor's state.
        steer_gate_steered: Vec<bool>,
        /// Whether the FIB reads empty. Default `false`: a populated
        /// table is the ordinary case every other test assumes.
        fib_empty: bool,
        /// How long every drain reports having taken on the real clock —
        /// a dump blocking inside it. Default zero, which is what the
        /// trait's default answers.
        drain_took: Duration,
        /// The table-scaled convergence budget to report. `None` = the
        /// trait default, the flat budget.
        budget: Option<Duration>,
        /// Times the driver offered a verify re-run.
        reverify_polls: usize,
        /// What `api_wait` reports: real time spent blocked on VPP's
        /// socket. Zero by default — every gap is the loop's own.
        api_wait: Duration,
        /// How long each unanswered ping holds the loop, added to
        /// `api_wait` — a hung VPP keeps a probe for the socket deadline.
        ping_blocks: Duration,
        /// How long each reconnect attempt holds the loop, added to
        /// `api_wait` — a connect into a backlog a hung VPP never drains.
        /// Seen only with `model_transport`.
        connect_blocks: Duration,
        /// What `api_answers` reports: replies VPP has sent. A pong adds
        /// one, a successful drain `answers_per_drain`.
        answers: u64,
        /// Replies each successful drain brings back — a route batch VPP
        /// is getting through. Zero by default.
        answers_per_drain: u64,
        /// What `link_settling` reports: a member port losing its link.
        link_settling: Option<String>,
    }

    impl Observe for World {
        fn link_settling(&mut self, _now: Instant) -> Option<String> {
            self.link_settling.clone()
        }
        fn api_wait(&self) -> Duration {
            self.api_wait
        }
        fn api_answers(&self) -> u64 {
            self.answers
        }
        fn api_error(&self) -> Option<String> {
            (!self.api || self.dead).then(|| "connecting to the API socket: refused".into())
        }
        fn poll_reverify(&mut self, _now: Instant) {
            self.reverify_polls += 1;
        }
        fn feed_batch_ready(&self) -> bool {
            self.feed_batch_ready
        }
        fn last_drain_took(&self) -> Duration {
            self.drain_took
        }
        fn convergence_budget(&mut self) -> Duration {
            self.budget.unwrap_or(CONVERGENCE_BUDGET)
        }
        fn poll_exit(&mut self) -> Option<Option<i32>> {
            self.exited
        }
        fn api_ready(&mut self) -> bool {
            self.api_readies += 1;
            if self.model_transport && self.disconnected {
                self.api_wait += self.connect_blocks;
            }
            let up = self.api && !self.dead;
            if up {
                self.disconnected = false;
            }
            up
        }
        fn ping(&mut self) -> Result<(), String> {
            self.pings += 1;
            if self.model_transport && self.disconnected {
                return Err("binary API is not connected".into());
            }
            let lost = self
                .pings_lost
                .checked_sub(1)
                .inspect(|n| self.pings_lost = *n);
            if self.ping_fails || self.dead || lost.is_some() {
                self.disconnected = true;
                self.api_wait += self.ping_blocks;
                Err("no answer".into())
            } else {
                self.answers += 1;
                Ok(())
            }
        }
        fn steer_permitted(&mut self, steered: bool) -> bool {
            self.steer_gate_reads += 1;
            self.steer_gate_steered.push(steered);
            self.steer_permitted
        }
        fn inbound_permitted(&mut self) -> bool {
            self.inbound_reads += 1;
            self.inbound_permitted
        }
        fn fib_empty(&mut self) -> bool {
            self.fib_empty
        }
        fn drain_batch(&mut self, _now: Instant) -> Result<Drain, StepError> {
            self.drains += 1;
            if self.dead {
                return Err(StepError::ApiLost("binary API is not connected".into()));
            }
            if let Some(n) = self.drains_lose_api.checked_sub(1) {
                self.drains_lose_api = n;
                // The engine drops its transport on a lost drain
                // (`runtime::step_error`). Seen only with `model_transport`.
                self.disconnected = true;
                return Err(StepError::ApiLost(
                    "socket I/O: Resource temporarily unavailable".into(),
                ));
            }
            if self.drain_fails {
                return Err(StepError::Failed(
                    "VPP refused the static neighbour for 192.0.2.1 (retval -1)".into(),
                ));
            }
            if let Some(n) = self.deferred_ticks.checked_sub(1) {
                self.deferred_ticks = n;
                return Ok(Drain::AwaitingSource { have: 0, want: 1 });
            }
            self.batches = self.batches.saturating_sub(1);
            self.answers += self.answers_per_drain;
            Ok(if self.batches == 0 {
                Drain::Idle
            } else {
                Drain::More
            })
        }
    }

    #[derive(Default)]
    struct Fx {
        calls: Vec<&'static str>,
        kill_disposition: Option<Disposition>,
        /// The steer path refusing on its own terms — the completeness
        /// gate, or a NIC that will not take the insert.
        steer_fails: bool,
        /// The inbound-first steer held inside the effect (its subset
        /// verify, a dark member).
        inbound_held: bool,
        /// How many upcoming unsteers the NIC refuses.
        unsteer_refusals: usize,
        /// Upcoming attaches that lose the binary API. The resync behind
        /// each in the same batch then finds the transport dropped, as
        /// the engine's would.
        attaches_lose_api: usize,
        /// Upcoming resync starts that lose the binary API.
        resyncs_lose_api: usize,
        /// Upcoming verify starts that lose the binary API.
        verifies_lose_api: usize,
        /// Set by an attach that lost the API; the next step in the batch
        /// sees no transport. Cleared by the next attach attempt.
        transport_dropped: bool,
        /// Every attach is refused — VPP answering, and saying no.
        attach_refused: bool,
    }

    impl Effects for Fx {
        fn steering_in_place(&self) -> bool {
            // No ledger in this fake; the driver tests never assert on
            // `steered` after a failed steer.
            false
        }
        fn spawn(&mut self) -> Result<(), String> {
            self.calls.push("spawn");
            Ok(())
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.calls.push("unsteer");
            if let Some(n) = self.unsteer_refusals.checked_sub(1) {
                self.unsteer_refusals = n;
                return Err("ethtool: EIO".into());
            }
            Ok(())
        }
        fn steer(&mut self) -> Result<SteerOutcome, String> {
            self.calls.push("steer");
            if self.steer_fails {
                return Err("refusing to steer: the mirror is still loading".into());
            }
            Ok(SteerOutcome::Steered)
        }
        fn steer_inbound(&mut self) -> Result<SteerOutcome, String> {
            self.calls.push("steer-inbound");
            if self.inbound_held {
                return Ok(SteerOutcome::Held("the subset verify disagreed".into()));
            }
            Ok(SteerOutcome::Steered)
        }
        fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
            self.calls.push("steer");
            Ok(SteerOutcome::Steered)
        }
        fn kill(&mut self) -> Disposition {
            self.calls.push("kill");
            self.kill_disposition.unwrap_or(Disposition::SafeToRelease)
        }
        fn attach_devices(&mut self) -> Result<(), StepError> {
            self.calls.push("attach");
            self.transport_dropped = false;
            if let Some(n) = self.attaches_lose_api.checked_sub(1) {
                self.attaches_lose_api = n;
                self.transport_dropped = true;
                return Err(StepError::ApiLost(
                    "socket I/O: Resource temporarily unavailable (os error 11)".into(),
                ));
            }
            if self.attach_refused {
                return Err(StepError::Failed("dev_attach refused (retval -1)".into()));
            }
            Ok(())
        }
        fn start_resync(&mut self) -> Result<(), StepError> {
            self.calls.push("resync");
            if self.transport_dropped {
                return Err(StepError::ApiLost("binary API is not connected".into()));
            }
            if let Some(n) = self.resyncs_lose_api.checked_sub(1) {
                self.resyncs_lose_api = n;
                return Err(StepError::ApiLost(
                    "socket I/O: Resource temporarily unavailable (os error 11)".into(),
                ));
            }
            Ok(())
        }
        fn start_verify(&mut self) -> Result<(), StepError> {
            self.calls.push("verify");
            if let Some(n) = self.verifies_lose_api.checked_sub(1) {
                self.verifies_lose_api = n;
                return Err(StepError::ApiLost(
                    "socket I/O: Resource temporarily unavailable (os error 11)".into(),
                ));
            }
            Ok(())
        }
        fn abort_convergence(&mut self) {
            self.calls.push("abort");
        }
        fn arm_backoff(&mut self, _d: Duration) {
            self.calls.push("backoff");
        }
        fn release_resources(&mut self) -> Result<(), String> {
            self.calls.push("release");
            Ok(())
        }
    }

    // ---- The drain is incremental ----

    /// The 2026-09-26 teardown, reduced to its clock. An adopted
    /// deferral's release ran a FIB dump that blocked the tick for ~3
    /// minutes, the feed spoiled it, and the drain returned "still
    /// waiting" — which extended the deadline from the tick's START, a
    /// point already ~3 minutes in the past. The very next tick found the
    /// deadline behind the clock and `PhaseTimedOut` tore down a healthy,
    /// steered-before-the-restart VPP. Extensions now run from when the
    /// drain returned.
    #[test]
    fn a_drain_that_blocked_past_the_budget_does_not_time_out_on_return() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let dump = Duration::from_secs(175);
        assert!(
            dump > CONVERGENCE_BUDGET,
            "the premise: one call outlasts the budget"
        );
        let mut w = World {
            api: true,
            deferred_ticks: usize::MAX,
            drain_took: dump,
            ..Default::default()
        };
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        // The tick whose drain blocked for the whole dump.
        d.tick(t0, &mut w, &mut fx);
        // The next tick is the first the clock sees after it returned.
        let t = d.tick(t0 + dump + Duration::from_secs(1), &mut w, &mut fx);
        assert!(
            !t.events.contains(&Event::PhaseTimedOut),
            "a deferral that is still deliberately waiting must not time out on the \
             length of its own dump: {:?}",
            t.events
        );
        assert!(!fx.calls.contains(&"kill"), "{:?}", fx.calls);
        assert_eq!(d.state(), State::AdoptedResyncing);
    }

    /// An adoption is injected — and its deadline armed — before anything
    /// has measured the table, so it starts from the flat budget. The
    /// first tick's wider budget must reach the deadline already armed,
    /// or the phase is bounded by a figure its own measurements refute.
    #[test]
    fn a_budget_learned_after_the_adoption_widens_its_deadline() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let scaled = Duration::from_secs(500);
        let mut w = World {
            api: true,
            batches: 1,
            budget: Some(scaled),
            ..Default::default()
        };
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        let seen = settle(&mut d, t0, &mut w, &mut fx);
        assert!(seen.contains(&Event::SyncComplete), "{seen:?}");
        assert_eq!(d.state(), State::Verifying, "stalled: no verdict comes");
        let t = d.tick(
            t0 + CONVERGENCE_BUDGET + Duration::from_secs(10),
            &mut w,
            &mut fx,
        );
        assert!(
            !t.events.contains(&Event::PhaseTimedOut),
            "the deadline armed at injection was widened: {:?}",
            t.events
        );
        let t = d.tick(t0 + scaled + Duration::from_secs(1), &mut w, &mut fx);
        assert!(t.events.contains(&Event::PhaseTimedOut), "{:?}", t.events);
    }

    /// The deadline takes the table-scaled budget the world reports — and
    /// a stall still ends at it, not at the flat 120 s and not never.
    #[test]
    fn the_convergence_deadline_takes_the_scaled_budget() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let scaled = Duration::from_secs(500);
        let mut w = World {
            api: true,
            batches: 1,
            budget: Some(scaled),
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        let mut now = t0;
        let seen = settle(&mut d, now, &mut w, &mut fx);
        assert!(seen.contains(&Event::SyncComplete), "{seen:?}");
        assert_eq!(d.state(), State::Verifying);
        // This fake never delivers a verdict: a stalled verify.
        now += CONVERGENCE_BUDGET + Duration::from_secs(10);
        let t = d.tick(now, &mut w, &mut fx);
        assert!(
            !t.events.contains(&Event::PhaseTimedOut),
            "the flat budget no longer applies to this table: {:?}",
            t.events
        );
        now = t0 + scaled + Duration::from_secs(1);
        let t = d.tick(now, &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::PhaseTimedOut),
            "a stall still ends at the scaled deadline: {:?}",
            t.events
        );
    }

    /// Active progress must extend the phase deadline: the budget
    /// exists to catch a STALLED convergence, and `Drain::More` is
    /// proof of the opposite. w10 on the primary (2026-08-13) spent
    /// the first two minutes of its fresh trickle-resync returning
    /// `More` on every tick -- bird's dump outran the drain, `Idle`
    /// never came, and the fresh hold never got a chance to extend --
    /// so `PhaseTimedOut` tore down a healthy, actively converging
    /// VPP at ~117 s. The respawn passed the window only by accident:
    /// it restarted from a mostly-loaded mirror and won the race to
    /// `Idle`. A deadline cannot make bird dump faster.
    ///
    /// The second half is the control: once progress stops
    /// (`Verifying`, where the drain is excluded and this fake never
    /// delivers a verdict), the same deadline still fires. Extending
    /// on progress must not have disarmed the budget.
    #[test]
    fn a_resync_making_progress_outlives_the_budget_but_a_stall_does_not() {
        use crate::supervisor::CONVERGENCE_BUDGET;

        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            // `More` on every tick: the feed outruns the drain, which
            // is what the front of a full-table dump looks like.
            batches: usize::MAX,
            ..Default::default()
        };

        d.inject(t0, Event::StartRequested, &mut fx);
        let t = d.tick(t0, &mut w, &mut fx);
        assert!(t.events.contains(&Event::ApiUp));
        assert_eq!(d.state(), State::Syncing);

        // Three budgets of wall clock, every tick progressing.
        let step = Duration::from_secs(2);
        let mut now = t0;
        for _ in 0..(3 * CONVERGENCE_BUDGET.as_secs() / 2) {
            now += step;
            let t = d.tick(now, &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::PhaseTimedOut),
                "a drain reporting More is progress, not a stall: {:?}",
                t.events
            );
            assert_eq!(d.state(), State::Syncing);
        }

        // The dump ends; the drain empties; verify begins.
        w.batches = 2;
        now += step;
        d.tick(now, &mut w, &mut fx);
        now += step;
        let t = d.tick(now, &mut w, &mut fx);
        assert!(t.events.contains(&Event::SyncComplete), "{:?}", t.events);
        assert_eq!(d.state(), State::Verifying);

        // Control: no verdict arrives and nothing extends -- the
        // budget must still fire.
        now += CONVERGENCE_BUDGET + Duration::from_secs(1);
        let t = d.tick(now, &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::PhaseTimedOut),
            "the deadline must survive the extensions: {:?}",
            t.events
        );
    }

    /// The reason `drain_batch` is bounded. A blocking full-table drain
    /// would hold the loop for the entire convergence budget, sending no
    /// ping and noticing no exit — so the wedge detector would be either
    /// useless or a liar.
    #[test]
    fn a_resync_takes_several_ticks_and_reports_complete_only_when_empty() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 4,
            ..Default::default()
        };

        d.inject(t0, Event::StartRequested, &mut fx);
        // First tick brings the API up; observations use the state at
        // entry, so draining begins on the next pass.
        let t = d.tick(t0, &mut w, &mut fx);
        assert!(t.events.contains(&Event::ApiUp));
        assert_eq!(d.state(), State::Syncing);
        assert_eq!(
            t.sleep,
            Some(Duration::ZERO),
            "a transition must not wait for the ping interval"
        );

        // Batches 1..3 make progress without claiming completion.
        for i in 1..4 {
            let t = d.tick(at(t0, i * 10), &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::SyncComplete),
                "batch {i} must not claim completion: {:?}",
                t.events
            );
            assert_eq!(d.state(), State::Syncing);
            assert_eq!(
                t.sleep,
                Some(Duration::ZERO),
                "a partly-drained table must keep draining, not sleep"
            );
        }
        // The batch that empties the map reports it.
        let t = d.tick(at(t0, 40), &mut w, &mut fx);
        assert!(t.events.contains(&Event::SyncComplete), "{:?}", t.events);
        assert_eq!(d.state(), State::Verifying);
        assert_eq!(w.drains, 4, "one batch per tick, no more");
    }

    /// `is_converging()` covers `Verifying` too, so draining on it would
    /// re-report `SyncComplete` against an already-empty map every pass.
    /// The supervisor ignores the event — but "an event was applied" is
    /// what asks for an immediate re-tick, so the loop would spin a core
    /// for the whole verify.
    /// A steady-state drain failure must not peg a core, and must be
    /// able to recover.
    ///
    /// Two halves of one bug. The engine drops its transport on any drain
    /// error, so the next drain fails on `NotConnected` without touching
    /// the socket — asking for an immediate re-tick after that is a
    /// zero-cost failure requesting a zero-length sleep, i.e. a spin. And
    /// `api_ready` is the only thing that reconnects, but it is otherwise
    /// called just once, while `detector` is `None`; once armed it never
    /// runs again, so the spin could never end in anything but the wedge
    /// restart this arm exists to avoid.
    #[test]
    fn a_steady_state_drain_failure_neither_spins_nor_strands_the_socket() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        // Drive to a settled steady state.
        d.inject(t0, Event::VerifyPassed, &mut fx);
        assert_eq!(d.state(), State::Ready);

        let readies_before = w.api_readies;
        w.feed_batch_ready = true; // A previous pull cannot rush a failed drain.
        w.drain_fails = true;
        let t = d.tick(at(t0, 100), &mut w, &mut fx);

        assert!(
            !t.events.contains(&Event::ConvergenceFailed),
            "a steady-state drain failure must not escalate: {:?}",
            t.events
        );
        assert_ne!(
            t.sleep,
            Some(Duration::ZERO),
            "a failed drain must not ask to be called again immediately — the \
             next attempt fails on a dropped socket without doing any I/O, so \
             that is a pegged core"
        );

        // And the next tick tries to reconnect, which is the only way the
        // retry can ever succeed.
        let _ = d.tick(at(t0, 200), &mut w, &mut fx);
        assert!(
            w.api_readies > readies_before,
            "nothing attempted to reconnect, so the transport is stranded and \
             every later drain fails instantly on NotConnected"
        );
    }

    #[test]
    fn verification_does_not_drain_and_does_not_spin() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        assert_eq!(d.state(), State::Verifying);
        assert!(
            d.supervisor().is_converging(),
            "verify counts as converging"
        );

        let drains_before = w.drains;
        let t = d.tick(at(t0, 100), &mut w, &mut fx);
        assert_eq!(w.drains, drains_before, "no drain during verification");
        assert!(t.events.is_empty(), "nothing to report: {:?}", t.events);
        assert_ne!(
            t.sleep,
            Some(Duration::ZERO),
            "a settled verify must let the loop sleep"
        );
    }

    /// A refusal: VPP answered and said no, so the same batch would be
    /// refused again and the convergence has failed.
    #[test]
    fn a_refused_resync_drain_reports_convergence_failed() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 5,
            drain_fails: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        let seen = settle(&mut d, t0, &mut w, &mut fx);
        assert!(seen.contains(&Event::ConvergenceFailed), "{seen:?}");
        assert_eq!(d.state(), State::Backoff);
    }

    // ---- A lost API mid-convergence is resumed, not torn down ----

    /// The incident, at the driver: an adopted, steered VPP whose attach
    /// loses the API (`EAGAIN` from the socket deadline on a starved
    /// host). It must be held — steering untouched, no kill — resumed
    /// from the attach once VPP answers a ping sent after the loss, and
    /// then converge and keep its traffic.
    #[test]
    fn an_attach_that_loses_the_api_on_a_steered_adoptee_is_resumed_in_place() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            attaches_lose_api: 1,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };

        let t = d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        assert!(
            t.outcome.events.contains(&Event::ConvergenceInterrupted {
                step: ConvergenceStep::Attach
            }),
            "{:?}",
            t.outcome
        );
        assert_eq!(d.state(), State::AdoptedResyncing);
        assert_eq!(fx.calls, vec!["attach", "resync"]);

        // Before a ping has been answered since the loss: no resume, and
        // no drain on top of an unfinished attach.
        let t = d.tick(t0, &mut w, &mut fx);
        assert!(!t.events.contains(&Event::ApiRestored), "{:?}", t.events);
        assert_eq!(
            t.sleep,
            Some(RESUME_BASE),
            "waiting out the resume backoff must neither spin nor oversleep it"
        );
        assert_eq!(w.drains, 0, "nothing drains over an unfinished attach");
        assert!(w.api_readies > 0, "the dropped transport is reconnected");

        let seen = settle(&mut d, t0 + RESUME_BASE, &mut w, &mut fx);
        assert!(seen.contains(&Event::ApiRestored), "{seen:?}");
        assert_eq!(fx.calls, vec!["attach", "resync", "attach", "resync"]);

        let seen = settle(&mut d, t0 + 2 * RESUME_BASE, &mut w, &mut fx);
        assert!(seen.contains(&Event::SyncComplete), "{seen:?}");
        d.inject(t0 + 2 * RESUME_BASE, Event::VerifyPassed, &mut fx);
        assert_eq!(d.state(), State::Steered);
        assert!(
            !fx.calls.contains(&"unsteer") && !fx.calls.contains(&"kill"),
            "a slow VPP must keep its process and its traffic: {:?}",
            fx.calls
        );
        assert_eq!(d.supervisor().failures(), 0);
    }

    /// A resync start that loses the API resumes the resync alone — the
    /// attach before it finished, and re-running it on a fresh VPP would
    /// re-issue a `dev_attach` the device has already taken.
    #[test]
    fn a_resync_start_that_loses_the_api_resumes_only_the_resync() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            resyncs_lose_api: 1,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        let t = d.tick(t0, &mut w, &mut fx);
        assert!(t.events.contains(&Event::ApiUp));
        assert_eq!(d.state(), State::Syncing, "held, not in backoff");
        assert_eq!(fx.calls, vec!["spawn", "attach", "resync"]);

        let seen = settle(&mut d, t0 + RESUME_BASE, &mut w, &mut fx);
        assert!(seen.contains(&Event::ApiRestored), "{seen:?}");
        assert_eq!(fx.calls, vec!["spawn", "attach", "resync", "resync"]);

        let seen = settle(&mut d, t0 + 2 * RESUME_BASE, &mut w, &mut fx);
        assert!(seen.contains(&Event::SyncComplete), "{seen:?}");
        assert_eq!(d.state(), State::Verifying);
        assert!(!fx.calls.contains(&"kill"), "{:?}", fx.calls);
    }

    /// A verify start that loses the API resumes the verify. A transport
    /// failure is not a verdict — restart-worthy is a verify MISMATCH.
    #[test]
    fn a_verify_that_loses_the_api_resumes_the_verify() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            verifies_lose_api: 1,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        assert_eq!(d.state(), State::Verifying);
        assert_eq!(fx.calls, vec!["spawn", "attach", "resync", "verify"]);

        // The loss came a tick after the start, so its backoff ends just
        // past the first ping; the resume is the tick after both.
        let seen = settle(&mut d, t0 + 2 * RESUME_BASE, &mut w, &mut fx);
        assert!(seen.contains(&Event::ApiRestored), "{seen:?}");
        assert_eq!(
            fx.calls,
            vec!["spawn", "attach", "resync", "verify", "verify"]
        );
        assert_eq!(d.state(), State::Verifying);
        assert_eq!(d.supervisor().failures(), 0);
    }

    /// A resync DRAIN that loses the API is resumed the way the
    /// steady-state drain always was: reconnect, retry, no teardown.
    #[test]
    fn a_resync_drain_that_loses_the_api_reconnects_and_carries_on() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 3,
            drains_lose_api: 2,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);

        let mut seen = Vec::new();
        let mut now = t0;
        for _ in 0..32 {
            let losses_before = w.drains_lose_api;
            let t = d.tick(now, &mut w, &mut fx);
            seen.extend(t.events);
            if d.state() == State::Verifying {
                break;
            }
            if w.drains_lose_api < losses_before {
                assert_ne!(
                    t.sleep,
                    Some(Duration::ZERO),
                    "a lost drain must not ask for an immediate re-tick: the next \
                     attempt would fail on the dropped socket without any I/O"
                );
            }
            now += t
                .sleep
                .unwrap_or(PING_INTERVAL)
                .max(Duration::from_millis(1));
        }
        assert_eq!(d.state(), State::Verifying, "{seen:?}");
        assert!(!seen.contains(&Event::ConvergenceFailed), "{seen:?}");
        assert_eq!(d.supervisor().failures(), 0);
        assert!(w.api_readies > 1, "each loss asks for a reconnect");
    }

    /// The control: resuming in place must not become a way to sit on a
    /// dead dataplane. The API is lost and never answers again, so the
    /// detector — on the steered adoptee's published 1.5 s budget, not a
    /// relaxed one — calls the wedge, and the teardown unsteers FIRST.
    #[test]
    fn a_vpp_that_stays_silent_after_the_loss_is_still_torn_down_unsteered_first() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            attaches_lose_api: 1,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            dead: true,
            ..Default::default()
        };
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);

        let mut wedged_at = None;
        for ms in (0..4_000).step_by(250) {
            if d.tick(at(t0, ms), &mut w, &mut fx)
                .events
                .contains(&Event::Wedged)
            {
                wedged_at = Some(ms);
                break;
            }
        }
        let wedged_at = wedged_at.expect("a silent adoptee must be declared wedged");
        assert!(
            Duration::from_millis(wedged_at) <= crate::liveness::worst_case_detection(PING_BUDGET),
            "the published bound governs a steered adoptee: {wedged_at} ms"
        );
        assert_eq!(d.state(), State::Backoff);
        let pos = |c: &str| fx.calls.iter().position(|x| *x == c);
        assert!(
            pos("unsteer").expect("unsteered") < pos("kill").expect("killed"),
            "{:?}",
            fx.calls
        );
        assert_eq!(
            fx.calls.iter().filter(|c| **c == "attach").count(),
            1,
            "nothing answered, so nothing was resumed: {:?}",
            fx.calls
        );
    }

    /// A step that keeps losing the API while VPP answers pings is paced by
    /// the resume backoff and ended by the convergence deadline, which an
    /// interruption never extends. Bounded both ways: resumed more than
    /// once, never faster than the backoff allows, and not forever.
    #[test]
    fn an_interruption_that_never_resolves_is_paced_and_ends_at_the_deadline() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            attaches_lose_api: usize::MAX,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);

        let mut now = t0;
        let mut resumes = Vec::new();
        let mut timed_out = None;
        for _ in 0..2_000 {
            let t = d.tick(now, &mut w, &mut fx);
            if t.events.contains(&Event::ApiRestored) {
                resumes.push(now);
            }
            if t.events.contains(&Event::PhaseTimedOut) {
                timed_out = Some(now);
                break;
            }
            now += t
                .sleep
                .unwrap_or(PING_INTERVAL)
                .max(Duration::from_millis(1));
        }
        let timed_out = timed_out.expect("the convergence deadline must end it");
        assert!(timed_out.duration_since(t0) <= CONVERGENCE_BUDGET + PING_INTERVAL);
        assert_eq!(d.state(), State::Backoff);
        assert!(
            resumes.len() > 2,
            "resumed in place first: {}",
            resumes.len()
        );
        let gaps: Vec<Duration> = resumes.windows(2).map(|p| p[1] - p[0]).collect();
        assert!(
            gaps.windows(2).all(|g| g[1] >= g[0]),
            "the backoff never shortens: {gaps:?}"
        );
        assert!(
            gaps.last().is_some_and(|g| *g >= RESUME_MAX),
            "and reaches its ceiling: {gaps:?}"
        );
        assert!(
            gaps.iter().all(|g| *g <= RESUME_MAX + PING_INTERVAL),
            "but never waits past it by more than a ping: {gaps:?}"
        );
    }

    /// One missed probe after a loss must not strand the transport. The
    /// failed ping drops the engine's socket; with the drain withheld
    /// during the interruption nothing else would reconnect, every later
    /// ping would fail on `NotConnected`, and the detector would tear down
    /// a VPP that answered again a moment later (review finding, PR #272).
    #[test]
    fn a_resume_probe_that_fails_once_still_resumes_without_a_teardown() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            attaches_lose_api: 1,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            pings_lost: 1,
            ..Default::default()
        };
        d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        d.tick(t0, &mut w, &mut fx);

        // The first probe after the loss goes unanswered.
        let t = d.tick(t0 + RESUME_BASE, &mut w, &mut fx);
        assert!(!t.events.contains(&Event::ApiRestored), "{:?}", t.events);
        assert_eq!(w.pings, 1);

        let mut seen = Vec::new();
        for i in 2..8u32 {
            seen.extend(d.tick(t0 + RESUME_BASE * i, &mut w, &mut fx).events);
            if seen.contains(&Event::ApiRestored) {
                break;
            }
        }
        assert!(seen.contains(&Event::ApiRestored), "{seen:?}");
        assert!(!seen.contains(&Event::Wedged), "{seen:?}");
        assert_eq!(fx.calls, vec!["attach", "resync", "attach", "resync"]);
        assert!(!fx.calls.contains(&"kill"), "{:?}", fx.calls);
    }

    /// And the same in `Verifying`, which never drains: a single failed
    /// ping must be followed by a reconnect.
    #[test]
    fn a_failed_ping_while_verifying_asks_for_a_reconnect() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        assert_eq!(d.state(), State::Verifying);

        w.pings_lost = 1;
        d.tick(t0 + PING_INTERVAL, &mut w, &mut fx);
        let readies = w.api_readies;
        d.tick(t0 + 2 * PING_INTERVAL, &mut w, &mut fx);
        assert!(w.api_readies > readies, "nothing reconnected");
        assert!(!w.disconnected, "and the next probe went to VPP");
        assert_eq!(w.pings, 2);
    }

    /// A resync drain that lost the API waits for backoff AND a pong from
    /// after the loss before the next batch goes out — not the next tick's
    /// reconnect, which under starvation re-sent a full batch into the same
    /// deadline every tick (review finding, PR #272).
    #[test]
    fn a_lost_resync_drain_is_retried_only_after_a_post_loss_pong() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 3,
            drains_lose_api: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        d.tick(t0, &mut w, &mut fx); // ApiUp
        let t = d.tick(at(t0, 1), &mut w, &mut fx); // the lost drain
        assert_eq!(w.drains, 1);
        assert_ne!(t.sleep, Some(Duration::ZERO));

        // Reconnected, but nothing has answered since the loss.
        d.tick(at(t0, 2), &mut w, &mut fx);
        d.tick(at(t0, 250), &mut w, &mut fx);
        assert_eq!(w.drains, 1, "no batch before the gate opens");
        assert!(w.api_readies > 1, "the reconnect itself is not withheld");

        // The backoff ends with a ping due: pong, gate opens, and the
        // batch is asked for at once.
        let t = d.tick(at(t0, 501), &mut w, &mut fx);
        assert_eq!(w.drains, 1, "the gate opens after this tick's probe");
        assert_eq!(t.sleep, Some(Duration::ZERO), "{:?}", t.events);
        let seen = settle(&mut d, at(t0, 502), &mut w, &mut fx);
        assert!(w.drains > 1);
        assert!(!seen.contains(&Event::ConvergenceFailed), "{seen:?}");
        assert_eq!(d.supervisor().failures(), 0);
    }

    /// And a refusal is still a failure, at once.
    #[test]
    fn a_refused_attach_still_tears_down_at_once() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            attach_refused: true,
            ..Default::default()
        };
        let mut w = World {
            api: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        let t = d.tick(t0, &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::ConvergenceFailed),
            "{:?}",
            t.events
        );
        assert_eq!(d.state(), State::Backoff);
    }

    // ---- Liveness ----

    /// The detector must not exist before the API has answered, or
    /// VPP's startup would be counted as silence and a wedge declared
    /// before it ever had a chance to reply.
    #[test]
    fn liveness_starts_at_the_first_answer_not_at_the_spawn() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World::default(); // API not up yet

        d.inject(t0, Event::StartRequested, &mut fx);
        // Far beyond the wedge budget, but nothing has answered yet.
        let t = d.tick(at(t0, 30_000), &mut w, &mut fx);
        assert!(
            !t.events.contains(&Event::Wedged),
            "startup is not silence: {:?}",
            t.events
        );
        assert_eq!(w.pings, 0, "nothing to ping yet");
        assert_eq!(d.state(), State::Starting);
    }

    #[test]
    fn a_ping_goes_out_on_the_interval_and_a_pong_keeps_us_healthy() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        d.tick(t0, &mut w, &mut fx);

        // Not yet due.
        d.tick(at(t0, 100), &mut w, &mut fx);
        assert_eq!(w.pings, 0);
        // Due.
        let t = d.tick(t0 + PING_INTERVAL, &mut w, &mut fx);
        assert_eq!(w.pings, 1);
        assert!(!t.events.contains(&Event::Wedged));
    }

    /// Silence past the budget is a wedge — and the ping that goes
    /// unanswered must not suppress the next attempt.
    #[test]
    fn unanswered_pings_lead_to_a_wedge() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ping_fails: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        // Reach Ready so we are not converging (relaxed budget).
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        assert_eq!(d.state(), State::Ready);

        let mut pings_seen = 0;
        let mut wedged = false;
        for ms in (500..3_000).step_by(500) {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            pings_seen = w.pings;
            if t.events.contains(&Event::Wedged) {
                wedged = true;
                break;
            }
        }
        assert!(wedged, "silence past the budget must be a wedge");
        assert!(pings_seen >= 2, "each interval must retry: {pings_seen}");
    }

    // ---- Stalls of the loop itself (2026-10-07) ----

    /// A steered VPP that answered a ping at `t0 + 500 ms`, the last pass
    /// before whatever the test does next.
    fn steered_and_answering(t0: Instant, d: &mut Driver, w: &mut World, fx: &mut Fx) {
        d.inject(t0, Event::StartRequested, fx);
        settle(d, t0, w, fx);
        d.inject(at(t0, 20), Event::VerifyPassed, fx);
        d.inject(at(t0, 21), Event::SteerRequested, fx);
        assert_eq!(d.state(), State::Steered);
        assert_eq!(
            budget_for(
                d.supervisor().is_steered(),
                d.supervisor().is_converging(),
                false
            ),
            PING_BUDGET,
            "the published bound governs"
        );
        let pings = w.pings;
        let t = d.tick(at(t0, 500), w, fx);
        assert_eq!(w.pings, pings + 1, "a probe went out");
        assert!(t.events.is_empty(), "{:?}", t.events);
    }

    /// 2026-12-17: a far-end switch lost power, a member port lost its
    /// link, and each re-open of that dead port held VPP's API silent for
    /// up to 2.6 s behind the NIC admin function's SMQ flush. The steady
    /// budget tore a steered VPP down for it, three times. While a port
    /// settles the same silence is not a wedge; once it has settled the
    /// published budget is back.
    #[test]
    fn a_steered_vpp_silent_behind_a_settling_link_is_not_torn_down() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);
        fx.calls.clear();

        w.link_settling = Some("eth5 lost carrier 53 s ago".into());
        w.ping_fails = true;
        // 2.6 s of silence from the last pong at 500 ms, the longest
        // measured, and more: up to 9.5 s.
        for ms in (1_000..=10_000).step_by(500) {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::Wedged),
                "at {ms} ms: {:?}",
                t.events
            );
        }
        assert_eq!(d.state(), State::Steered);
        assert!(
            fx.calls.is_empty(),
            "nothing unsteered or killed: {:?}",
            fx.calls
        );
        assert!(
            !matches!(
                d.api_health(at(t0, 10_000)),
                crate::status::ApiHealth::Silent { .. }
            ),
            "the health surface uses the same relaxed budget"
        );

        // VPP answers again: the flush is over.
        w.ping_fails = false;
        let t = d.tick(at(t0, 10_500), &mut w, &mut fx);
        assert!(t.events.is_empty(), "{:?}", t.events);

        // The link has settled: the published budget governs again.
        w.link_settling = None;
        w.ping_fails = true;
        let mut wedged_at = None;
        for ms in (11_000..=14_000).step_by(500) {
            if d.tick(at(t0, ms), &mut w, &mut fx)
                .events
                .contains(&Event::Wedged)
            {
                wedged_at = Some(ms);
                break;
            }
        }
        let wedged_at = wedged_at.expect("silence past the steady budget is a wedge again");
        assert!(
            Duration::from_millis(wedged_at - 10_500) <= worst_case_detection(PING_BUDGET),
            "detected {wedged_at} ms, last pong 10500 ms"
        );
        assert_eq!(d.last_wedge().and_then(|r| r.link_settling.clone()), None);
    }

    /// A VPP that stays silent past the relaxed budget is wedged while a
    /// port settles too, and the report says why the budget was relaxed.
    #[test]
    fn silence_past_the_settling_budget_is_still_a_wedge() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);
        w.link_settling = Some("eth5 lost carrier 71 s ago".into());
        w.ping_fails = true;
        let mut wedged_at = None;
        for ms in (1_000..=12_000).step_by(500) {
            if d.tick(at(t0, ms), &mut w, &mut fx)
                .events
                .contains(&Event::Wedged)
            {
                wedged_at = Some(ms);
                break;
            }
        }
        let wedged_at = wedged_at.expect("a VPP silent past the relaxed budget is wedged");
        assert!(
            wedged_at > 10_500,
            "not before the relaxed budget: {wedged_at} ms"
        );
        assert!(
            Duration::from_millis(wedged_at - 500) <= worst_case_detection(LINK_SETTLE_PING_BUDGET),
            "{wedged_at} ms"
        );
        let r = d.last_wedge().expect("a report");
        assert_eq!(r.budget, LINK_SETTLE_PING_BUDGET);
        assert_eq!(
            r.link_settling.as_deref(),
            Some("eth5 lost carrier 71 s ago")
        );
    }

    /// The loop held in the kernel for 40 s — a bridge flushing a million
    /// routes held `rtnl_lock` that long, and the steering audit's ethtool
    /// ioctls wait on it — and VPP answers the first probe after. Nothing
    /// was wrong with VPP, and nothing may be torn down.
    #[test]
    fn a_loop_stall_followed_by_an_answered_ping_is_not_a_wedge() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);
        fx.calls.clear();

        let t = d.tick(at(t0, 40_500), &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);
        assert_eq!(d.state(), State::Steered);
        assert!(
            fx.calls.is_empty(),
            "nothing unsteered or killed: {:?}",
            fx.calls
        );
    }

    /// The 2026-10-07 teardown. The loop is away for 40 s and the first
    /// probe after it goes unanswered — under the old clock that was 40 s
    /// of "silence" and an immediate `Wedged`, with none of the two missed
    /// pings the budget promises to tolerate. Now the silence before the
    /// resume is not evidence: VPP must stay silent for the full budget
    /// from the resume, across fresh probes, and is then still caught
    /// inside the published bound measured from there.
    #[test]
    fn a_loop_stall_then_silence_wedges_only_a_full_budget_after_the_resume() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.ping_fails = true;
        let resume = at(t0, 40_500);
        let pings = w.pings;
        let t = d.tick(resume, &mut w, &mut fx);
        assert!(
            !t.events.contains(&Event::Wedged),
            "one unanswered probe after a stall is not a wedge: {:?}",
            t.events
        );
        assert_eq!(w.pings, pings + 1, "the resume probes at once");

        let mut wedged_at = None;
        for step in 1..=8u32 {
            let now = resume + PING_INTERVAL * step;
            let t = d.tick(now, &mut w, &mut fx);
            if t.events.contains(&Event::Wedged) {
                wedged_at = Some(now - resume);
                break;
            }
        }
        let wedged_at = wedged_at.expect("a VPP that stays silent is still caught");
        assert!(
            wedged_at > PING_BUDGET,
            "a full budget from the resume: {wedged_at:?}"
        );
        assert!(
            wedged_at <= crate::liveness::worst_case_detection(PING_BUDGET),
            "and inside the published bound, measured from the resume: {wedged_at:?}"
        );
        assert_eq!(d.state(), State::Backoff);
        let pos = |c: &str| fx.calls.iter().position(|x| *x == c);
        assert!(pos("unsteer").expect("unsteered") < pos("kill").expect("killed"));

        let r = d.last_wedge().expect("the verdict names its evidence");
        assert!(r.steered);
        assert_eq!(r.budget, PING_BUDGET);
        assert_eq!(r.stalls_excused, 1);
        assert!(r.worst_loop_gap >= Duration::from_secs(40), "{r:?}");
        assert!(r.silent_for > Duration::from_secs(40), "{r:?}");
        assert_eq!(r.counted, wedged_at);
        assert_eq!(r.last_error.as_deref(), Some("no answer"));
        assert!(r.unanswered >= 4, "{r:?}");
    }

    /// The control. A hung VPP holds every probe for the socket deadline,
    /// so the gap between passes is long — here past the budget — while
    /// the loop itself was away for almost none of it. That time is VPP's
    /// silence, and must not be excused as the loop's: the wedge comes on
    /// the first pass after a probe waited out the deadline, exactly as
    /// before. Without the wait accounting this pass would read as a
    /// 1.6 s stall and the verdict would slip by a whole budget.
    #[test]
    fn a_hung_vpp_that_holds_the_loop_is_not_excused_as_a_stall() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        // VPP hangs right after the pong at 500 ms.
        w.ping_fails = true;
        w.ping_blocks = PING_BUDGET;
        let t = d.tick(at(t0, 1_000), &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);

        // The probe held the loop for the deadline; 100 ms of its own on top.
        let next = at(t0, 1_000) + PING_BUDGET + Duration::from_millis(100);
        assert!(
            next - at(t0, 1_000) > PING_BUDGET,
            "the premise: a wall gap past the budget"
        );
        let t = d.tick(next, &mut w, &mut fx);
        assert!(t.events.contains(&Event::Wedged), "{:?}", t.events);
        let r = d.last_wedge().expect("report");
        assert_eq!(r.stalls_excused, 0, "{r:?}");
        assert!(
            r.vpp_wait >= PING_BUDGET,
            "VPP kept the loop waiting: {r:?}"
        );
        assert!(
            r.worst_loop_gap <= PING_INTERVAL,
            "the loop was away for no more than its cadence: {r:?}"
        );
        assert!(
            next - at(t0, 500)
                <= crate::liveness::worst_case_detection(PING_BUDGET) + Duration::from_millis(100),
            "the steady-state bound, plus only the loop's own 100 ms"
        );
    }

    /// Something the driver does not see dropped the transport while the
    /// loop was away — the status publish's error-counter read drops it
    /// on any failure. The first probe after the stall must reconnect and
    /// ask VPP, not fail on `NotConnected` and count our own broken
    /// socket as VPP's silence. Before the probe reconnected, this was an
    /// immediate `Wedged`: nothing had flagged the reconnect, and 40 s
    /// had passed since the last pong.
    #[test]
    fn a_transport_broken_during_a_stall_is_reconnected_before_the_probe() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.disconnected = true;
        let (pings, readies) = (w.pings, w.api_readies);
        let t = d.tick(at(t0, 40_500), &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);
        assert!(w.api_readies > readies, "reconnected");
        assert!(!w.disconnected, "before the probe");
        assert_eq!(w.pings, pings + 1, "and the probe reached VPP");
        assert!(
            d.detector
                .as_ref()
                .is_some_and(|det| det.answered_last_probe()),
            "and was answered"
        );
    }

    /// The same broken socket, but with deltas pending: the drain finds
    /// the transport gone before the probe does, and loses the API on it.
    /// The probe that pass does not re-handshake (see the next test); the
    /// next pass reconnects first thing, a ping interval into the fresh
    /// budget, and VPP answering there ends it.
    #[test]
    fn a_drain_that_finds_the_socket_gone_after_a_stall_costs_one_interval() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.disconnected = true;
        w.drains_lose_api = 1;
        let resume = at(t0, 40_500);
        let t = d.tick(resume, &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);
        assert!(
            d.detector
                .as_ref()
                .is_some_and(|det| !det.answered_last_probe()),
            "the probe over the dropped socket failed"
        );

        let t = d.tick(resume + PING_INTERVAL, &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);
        assert!(!w.disconnected, "reconnected");
        assert!(
            d.detector
                .as_ref()
                .is_some_and(|det| det.answered_last_probe()),
            "and VPP answered, inside the fresh budget"
        );
        assert_eq!(d.state(), State::Steered);
    }

    /// When this very pass's drain just lost the API, the probe does not
    /// spend a second handshake on it. Against a hung VPP that handshake
    /// is its full deadline, and it would hold the verdict back by that
    /// much past the published bound; the next pass reconnects anyway.
    #[test]
    fn a_probe_does_not_re_handshake_a_socket_the_drain_just_lost() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.drains_lose_api = 1;
        let (readies, pings) = (w.api_readies, w.pings);
        d.tick(at(t0, 1_000), &mut w, &mut fx);
        assert_eq!(w.api_readies, readies, "no handshake this pass");
        assert_eq!(w.pings, pings + 1, "the probe still went out, and failed");
        d.tick(at(t0, 1_500), &mut w, &mut fx);
        assert!(w.api_readies > readies, "the next pass reconnects first");
        assert!(!w.disconnected);
    }

    /// A reconnect into a hung VPP's full backlog holds the loop for
    /// however long the connect blocks, and all of it is VPP's silence,
    /// not a stall of the loop (review finding, PR #322). The connect is
    /// bounded now, but the driver must not depend on that: here it holds
    /// the loop for 3 s, twice the budget, and the pass after it is still
    /// judged rather than excused. Charged at the old 1 s cap, the other
    /// 2 s read as a loop stall, the window restarted, and repeated
    /// blocked reconnects kept a steered, unanswering VPP up for tens of
    /// seconds.
    #[test]
    fn a_reconnect_blocked_on_a_hung_vpp_counts_as_its_silence() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        // VPP hangs; the status publish's read dropped the socket.
        w.disconnected = true;
        w.api = false;
        w.ping_fails = true;
        w.connect_blocks = 2 * PING_BUDGET;
        let t = d.tick(at(t0, 1_000), &mut w, &mut fx);
        assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);

        // The pass after the blocked connect.
        let next = at(t0, 1_000) + w.connect_blocks;
        let t = d.tick(next, &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::Wedged),
            "the connect's wait is VPP's silence, not an excused stall: {:?}",
            t.events
        );
        let r = d.last_wedge().expect("report");
        assert_eq!(r.stalls_excused, 0, "{r:?}");
        assert!(r.vpp_wait >= w.connect_blocks, "{r:?}");
        assert!(
            r.last_error
                .as_deref()
                .is_some_and(|e| e.starts_with("reconnect refused")),
            "{r:?}"
        );
    }

    /// And with the connect held to its real deadline, the published
    /// bound holds while steered: a probe that has to reconnect first
    /// blocks no longer than one that does not.
    #[test]
    fn a_bounded_reconnect_keeps_the_published_bound() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.disconnected = true;
        w.api = false;
        w.ping_fails = true;
        w.connect_blocks = crate::engine::HANDSHAKE_TIMEOUT;
        let mut now = at(t0, 500);
        let wedged_after = loop {
            // Each pass is paced by the connect it blocks on.
            now += w.connect_blocks;
            if d.tick(now, &mut w, &mut fx).events.contains(&Event::Wedged) {
                break now - at(t0, 500);
            }
            assert!(now - at(t0, 500) < Duration::from_secs(10), "never wedged");
        };
        assert!(wedged_after > PING_BUDGET, "{wedged_after:?}");
        assert!(
            wedged_after <= crate::liveness::worst_case_detection(PING_BUDGET),
            "{wedged_after:?}"
        );
        assert_eq!(d.last_wedge().map(|r| r.stalls_excused), Some(0));
    }

    /// A reconnect that VPP refuses is a failed probe, not a free pass —
    /// and the pass that already tried does not spend a second handshake
    /// deadline on the same refusal.
    #[test]
    fn a_refused_reconnect_fails_the_probe_once_per_pass() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            model_transport: true,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        // The probe fails and drops the transport; then VPP stops
        // accepting connections.
        w.pings_lost = 1;
        d.tick(at(t0, 1_000), &mut w, &mut fx);
        w.api = false;
        let (pings, readies) = (w.pings, w.api_readies);
        let t = d.tick(at(t0, 1_500), &mut w, &mut fx);
        assert_eq!(w.api_readies, readies + 1, "one reconnect attempt per pass");
        assert_eq!(w.pings, pings, "no ping over a transport that is not there");
        assert!(
            !t.events.contains(&Event::Wedged),
            "inside the budget: {:?}",
            t.events
        );

        let t = d.tick(at(t0, 2_001), &mut w, &mut fx);
        assert!(t.events.contains(&Event::Wedged), "{:?}", t.events);
        let r = d.last_wedge().expect("report");
        assert_eq!(
            r.last_error.as_deref(),
            Some("reconnect refused: connecting to the API socket: refused")
        );
    }

    /// A loop that stalls on EVERY pass must not be able to postpone the
    /// verdict on a silent VPP forever by restarting the window each
    /// time. Once VPP has missed more probes than the budget tolerates as
    /// jitter, a stall no longer erases them.
    #[test]
    fn a_loop_that_stalls_every_pass_still_wedges_a_silent_vpp() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.ping_fails = true;
        let mut now = at(t0, 500);
        let mut passes = 0;
        let wedged = loop {
            now += Duration::from_secs(3);
            passes += 1;
            if d.tick(now, &mut w, &mut fx).events.contains(&Event::Wedged) {
                break true;
            }
            if passes > 10 {
                break false;
            }
        };
        assert!(wedged, "a stalling loop must not hide a silent VPP forever");
        assert_eq!(
            passes,
            crate::liveness::tolerated_misses(PING_BUDGET) + 2,
            "forgiven exactly as often as jitter would explain"
        );
        assert_eq!(
            d.last_wedge().map(|r| r.stalls_excused),
            Some(crate::liveness::tolerated_misses(PING_BUDGET) + 1)
        );
    }

    // ---- Any answer is proof of life ----

    /// The 2026-10-07 shape on the VPP side: next hops flap, every route
    /// through each re-resolved one is re-queued, and the drain pushes
    /// batch after batch that VPP keeps answering — while pings, queued
    /// behind that work, miss the deadline. VPP is busy, not wedged, and
    /// must not be torn down for it. Without proof of life this is a
    /// `Wedged` 1.5 s into the burst.
    #[test]
    fn a_vpp_that_keeps_answering_a_long_drain_is_not_wedged() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.batches = usize::MAX;
        w.answers_per_drain = 256;
        w.ping_fails = true;
        w.ping_blocks = PING_BUDGET;
        let mut now = at(t0, 500);
        let pings = w.pings;
        for _ in 0..40 {
            now += Duration::from_millis(250);
            let t = d.tick(now, &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::Wedged),
                "{:?} after {:?}",
                t.events,
                now - at(t0, 500)
            );
        }
        assert!(
            now - at(t0, 500) > 4 * PING_BUDGET,
            "the premise: long past the budget"
        );
        assert!(
            w.pings - pings >= 10,
            "and pings kept failing: {}",
            w.pings - pings
        );
        assert_eq!(d.state(), State::Steered);
        assert!(
            d.detector
                .as_ref()
                .is_some_and(|det| !det.answered_last_probe()),
            "a batch answered is not the answer to a probe: the probe gates still wait for a pong"
        );
    }

    /// The control: the same drain and the same failing pings, but VPP
    /// answers nothing. The published bound holds, measured from the
    /// last pong.
    #[test]
    fn a_vpp_that_answers_nothing_is_still_wedged_within_the_bound() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        w.batches = usize::MAX;
        w.answers_per_drain = 0;
        w.ping_fails = true;
        let mut now = at(t0, 500);
        let wedged_after = loop {
            now += Duration::from_millis(250);
            if d.tick(now, &mut w, &mut fx).events.contains(&Event::Wedged) {
                break now - at(t0, 500);
            }
            assert!(now - at(t0, 500) < Duration::from_secs(10), "never wedged");
        };
        assert!(wedged_after > PING_BUDGET, "{wedged_after:?}");
        assert!(
            wedged_after <= crate::liveness::worst_case_detection(PING_BUDGET),
            "{wedged_after:?}"
        );
    }

    /// An answer that arrived between passes is credited no later than it
    /// happened: at the previous pass's clock, not at the next pass's.
    /// Crediting it at the next pass would claim VPP answered after
    /// whatever the loop did in between, and push a real verdict back.
    #[test]
    fn an_answer_between_passes_is_credited_no_later_than_it_came() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);

        // VPP answers the status publish's counter read, then nothing.
        w.answers += 1;
        w.ping_fails = true;
        for ms in [1_000, 1_500] {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(!t.events.contains(&Event::Wedged), "{:?}", t.events);
        }
        let t = d.tick(at(t0, 2_001), &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::Wedged),
            "silence counted from the pass the answer followed (500 ms), not the one after: {:?}",
            t.events
        );
    }

    /// The budget follows steering, not resyncing — the correction from
    /// an earlier round, checked here through the loop that applies it.
    #[test]
    fn a_steered_adopted_resync_uses_the_steady_budget() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 100, // still draining
            ping_fails: true,
            ..Default::default()
        };
        // Adopt a steered VPP; it is converging AND forwarding.
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        // The detector only exists once the API answers; simulate that
        // by driving a tick from Starting is not possible here, so feed
        // ApiUp's effect directly.
        d.tick(t0, &mut w, &mut fx);
        assert!(d.supervisor().is_steered());
        assert!(d.supervisor().is_converging());

        // Just past the steady budget but far inside the sync budget.
        let probe = t0 + PING_BUDGET + Duration::from_millis(200);
        assert!(probe < t0 + SYNC_PING_BUDGET);
        // No detector was created (no ApiUp from Adopted), so this
        // asserts the budget choice rather than the wedge itself.
        assert_eq!(
            budget_for(true, true, false),
            PING_BUDGET,
            "steered means the published bound applies"
        );
    }

    // ---- Death, and the schedule ----

    /// An exit is handled before anything else: the ping and drain would
    /// both fail against a dead process and produce noise.
    #[test]
    fn an_exit_is_reported_without_a_ping_or_drain() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 5,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        d.tick(t0, &mut w, &mut fx);
        let drains_before = w.drains;

        w.exited = Some(Some(1));
        let t = d.tick(at(t0, 10), &mut w, &mut fx);
        assert!(t.events.contains(&Event::ProcessExited { status: Some(1) }));
        assert_eq!(w.drains, drains_before, "no drain against a dead process");
        assert_eq!(w.pings, 0, "no ping against a dead process");
        assert_eq!(d.state(), State::Backoff);
    }

    /// The backoff the supervisor asked for is armed, and the retry
    /// fires from it on a later tick — without the caller tracking time.
    #[test]
    fn the_backoff_is_armed_and_the_retry_fires_from_it() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);

        w.exited = Some(None);
        d.tick(at(t0, 30), &mut w, &mut fx);
        assert_eq!(d.state(), State::Backoff);

        // Not yet.
        w.exited = None;
        let t = d.tick(at(t0, 100), &mut w, &mut fx);
        assert!(!t.events.contains(&Event::BackoffElapsed));

        fx.calls.clear();
        let t = d.tick(at(t0, 5_000), &mut w, &mut fx);
        assert!(t.events.contains(&Event::BackoffElapsed), "{:?}", t.events);
        assert!(fx.calls.contains(&"spawn"), "{:?}", fx.calls);
        assert_eq!(d.state(), State::Starting);
    }

    /// A phase that never completes must not hang the loop — the
    /// startup deadline fires and the supervisor cycles.
    #[test]
    fn a_vpp_that_never_answers_times_out_through_the_loop() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World::default(); // never becomes ready

        d.inject(t0, Event::StartRequested, &mut fx);
        assert_eq!(d.state(), State::Starting);

        let t = d.tick(at(t0, 61_000), &mut w, &mut fx);
        assert!(t.events.contains(&Event::PhaseTimedOut), "{:?}", t.events);
        assert_eq!(d.state(), State::Backoff);
        assert!(fx.calls.contains(&"kill"));
    }

    /// While a process exists but the API has not answered, the sleep
    /// must be the poll cadence — never the startup deadline. A
    /// sleep-honouring loop offered the deadline would wake exactly
    /// there, queue `PhaseTimedOut` ahead of the `ApiUp` observed on
    /// the same pass, and kill a healthy VPP that was merely slow to
    /// fault in its heap — every 60 s, forever.
    #[test]
    fn starting_polls_for_the_api_instead_of_sleeping_to_the_deadline() {
        let mut d = Driver::new();
        let mut w = World::default(); // api: false
        let mut fx = Fx::default();
        let t0 = Instant::now();

        // Both entry points must cap: the injected start (whose settle
        // path had exactly this bug shape before, per its doc) and the
        // ordinary tick.
        let it = d.inject(t0, Event::StartRequested, &mut fx);
        assert!(
            it.sleep.is_some_and(|s| s <= API_POLL_INTERVAL),
            "inject offered {:?}, letting a caller doze past api_ready",
            it.sleep
        );
        let t = d.tick(at(t0, 1), &mut w, &mut fx);
        assert!(
            t.sleep.is_some_and(|s| s <= API_POLL_INTERVAL),
            "tick offered {:?}",
            t.sleep
        );

        // The API answers mid-budget; a loop honouring the advertised
        // cadence reaches ApiUp long before any timeout fires.
        w.api = true;
        let t = d.tick(at(t0, 260), &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::ApiUp),
            "the poll must observe the API coming up: {:?}",
            t.events
        );
        assert_eq!(d.state(), State::Syncing);
        // (The tick that transitioned asks for an immediate re-run —
        // that is settle behaviour, covered by its own tests. The cap
        // itself no longer applies once the detector exists.)
    }

    /// The loop must not spin. In steady state the only timer is the
    /// ping; with nothing running at all there is no timer.
    #[test]
    fn an_idle_driver_asks_to_block_rather_than_spin() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World::default();
        let t = d.tick(t0, &mut w, &mut fx);
        assert_eq!(t.sleep, None, "nothing armed: block on the fds");
    }

    #[test]
    fn a_running_driver_wakes_for_the_ping() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        // Settled: the only remaining timer is the ping.
        let t = d.tick(at(t0, 50), &mut w, &mut fx);
        assert!(t.sleep.is_some());
        assert!(t.sleep.unwrap() <= PING_INTERVAL, "{:?}", t.sleep);
    }

    /// A stop disarms everything: an idle stopped daemon must not hold a
    /// timer that wakes it for nothing.
    #[test]
    fn a_stop_disarms_the_schedule() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);

        let t = d.inject(at(t0, 20), Event::StopRequested, &mut fx);
        assert_eq!(d.state(), State::Stopped);
        assert!(fx.calls.contains(&"release"));
        assert_eq!(t.sleep, None, "a stopped driver holds no timers");
    }

    /// Teardown ordering survives composition: unsteer precedes kill all
    /// the way from an observed exit.
    #[test]
    fn an_observed_exit_while_steered_unsteers_before_killing() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        d.inject(at(t0, 21), Event::Steered, &mut fx);
        assert!(d.supervisor().is_steered());

        fx.calls.clear();
        w.exited = Some(None);
        d.tick(at(t0, 30), &mut w, &mut fx);
        let unsteer = fx.calls.iter().position(|c| *c == "unsteer");
        let kill = fx.calls.iter().position(|c| *c == "kill");
        assert!(unsteer.is_some() && kill.is_some(), "{:?}", fx.calls);
        assert!(unsteer < kill, "{:?}", fx.calls);
    }

    /// A process that survived the kill must not be replaced on the next
    /// backoff — checked here through the loop, where the block has to
    /// survive across ticks.
    #[test]
    fn an_undead_process_blocks_the_retry_across_ticks() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx {
            kill_disposition: Some(Disposition::MustLeak),
            ..Default::default()
        };
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        w.exited = Some(None);
        d.tick(at(t0, 30), &mut w, &mut fx);
        // The exit itself clears `undead`; the wedge path below is the
        // one where the process is still believed alive.
        assert_eq!(d.state(), State::Backoff);

        let mut d2 = Driver::new();
        let mut fx2 = Fx {
            kill_disposition: Some(Disposition::MustLeak),
            ..Default::default()
        };
        d2.inject(t0, Event::StartRequested, &mut fx2);
        d2.inject(at(t0, 1), Event::Wedged, &mut fx2);
        assert!(d2.supervisor().is_undead());
        assert!(!d2.supervisor().may_restart());

        // Long past the backoff, and still no spawn.
        fx2.calls.clear();
        let mut w2 = World::default();
        let t = d2.tick(at(t0, 60_000), &mut w2, &mut fx2);
        assert!(!t.events.contains(&Event::BackoffElapsed), "{:?}", t.events);
        assert!(!fx2.calls.contains(&"spawn"), "{:?}", fx2.calls);
        // And the withheld backoff must not busy-spin.
        assert_eq!(t.sleep, None, "blocked: sleep on the fds");

        // The pidfd finally reports the exit; now the retry proceeds.
        w2.exited = Some(None);
        d2.tick(at(t0, 60_100), &mut w2, &mut fx2);
        w2.exited = None;
        let t = d2.tick(at(t0, 90_000), &mut w2, &mut fx2);
        assert!(t.events.contains(&Event::BackoffElapsed), "{:?}", t.events);
    }

    /// Adoption goes straight to `Syncing`/`AdoptedResyncing`, so gating
    /// detector creation on `Starting` meant an adopted VPP never got
    /// one — and adoption is the single case still carrying steered
    /// traffic. A wedged adoptee could have blackholed forever without
    /// ever emitting `Wedged`.
    #[test]
    fn an_adopted_process_gets_a_wedge_detector() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ping_fails: true,
            ..Default::default()
        };
        d.inject(t0, Event::Adopted { steered: true }, &mut fx);
        assert_eq!(d.state(), State::AdoptedResyncing);

        // First tick must create the detector even though we never
        // passed through `Starting`.
        d.tick(t0, &mut w, &mut fx);
        assert!(w.pings > 0 || d.detector.is_some(), "detector must exist");

        // Silence past the steady budget (steered ⇒ published bound)
        // must be reported.
        let mut wedged = false;
        for ms in (500..4_000).step_by(250) {
            if d.tick(at(t0, ms), &mut w, &mut fx)
                .events
                .contains(&Event::Wedged)
            {
                wedged = true;
                break;
            }
        }
        assert!(wedged, "a wedged adoptee must be detected");
    }

    /// An injected transition must not hand back a deadline as the
    /// permitted sleep. A caller honouring it would wait the whole 60 s
    /// startup budget without ever calling `api_ready`, and
    /// `PhaseTimedOut` is then queued ahead of the `ApiUp` observed on
    /// the same tick — killing a healthy VPP on every start.
    #[test]
    fn an_injected_start_asks_to_be_ticked_immediately() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let t = d.inject(t0, Event::StartRequested, &mut fx);
        assert_eq!(d.state(), State::Starting);
        assert_eq!(
            t.sleep,
            Some(Duration::ZERO),
            "must not sleep out the startup budget before observing"
        );
    }

    #[test]
    fn an_injected_adoption_asks_to_be_ticked_immediately() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let t = d.inject(t0, Event::Adopted { steered: false }, &mut fx);
        assert_eq!(
            t.sleep,
            Some(Duration::ZERO),
            "the first batch must not wait out the convergence budget"
        );
    }

    /// A pidfd is level-triggered, so an exit can still be readable on
    /// the tick a backoff expires. Queued after `BackoffElapsed`, the
    /// replacement is spawned first and the OLD process's exit is then
    /// attributed to it — killing a VPP that just started, every retry.
    #[test]
    fn an_exit_is_attributed_before_an_elapsed_backoff_spawns() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);

        // Die, entering backoff.
        w.exited = Some(None);
        d.tick(at(t0, 30), &mut w, &mut fx);
        assert_eq!(d.state(), State::Backoff);

        // The pidfd is STILL readable when the backoff expires.
        fx.calls.clear();
        let t = d.tick(at(t0, 5_000), &mut w, &mut fx);
        let exit_at = t
            .events
            .iter()
            .position(|e| matches!(e, Event::ProcessExited { .. }));
        let backoff_at = t.events.iter().position(|e| *e == Event::BackoffElapsed);
        assert!(exit_at.is_some() && backoff_at.is_some(), "{:?}", t.events);
        assert!(
            exit_at < backoff_at,
            "the exit belongs to the process observed at entry: {:?}",
            t.events
        );
        // And the freshly spawned process is NOT killed.
        assert_eq!(d.state(), State::Starting, "{:?}", fx.calls);
        let spawn_at = fx.calls.iter().position(|c| *c == "spawn");
        assert!(spawn_at.is_some(), "{:?}", fx.calls);
        assert!(
            fx.calls
                .iter()
                .skip(spawn_at.unwrap())
                .all(|c| *c != "kill"),
            "nothing may kill the replacement: {:?}",
            fx.calls
        );
    }

    /// Actions are executed, not merely decided — the seam the whole
    /// module exists to close.
    #[test]
    fn convergence_runs_attach_then_resync_through_the_effects() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 2,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        fx.calls.clear();
        d.tick(t0, &mut w, &mut fx);
        assert_eq!(fx.calls, vec!["attach", "resync"]);
        settle(&mut d, at(t0, 10), &mut w, &mut fx);
        assert!(fx.calls.contains(&"verify"), "{:?}", fx.calls);
    }

    #[test]
    fn the_first_attach_does_not_steer_itself() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        assert_eq!(d.state(), State::Ready);
        assert!(
            !fx.calls.contains(&"steer"),
            "the canary is the operator's lever: {:?}",
            fx.calls
        );
    }

    // ---- A stale verdict, re-run ----

    #[test]
    fn a_feed_burst_yields_and_keeps_idle_reverify_and_pings() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 10), Event::VerifyPassed, &mut fx);
        w.feed_batch_ready = true;

        let start = at(t0, 20);
        let first = d.tick(start, &mut w, &mut fx);
        assert_eq!(first.sleep, Some(Duration::ZERO));
        assert_eq!(w.reverify_polls, 1, "the engine is idle");
        let pause = d.tick(start + FEED_BURST_BUDGET, &mut w, &mut fx);
        assert_eq!(pause.sleep, Some(FEED_YIELD));

        let due = t0 + PING_INTERVAL;
        let next = d.tick(due, &mut w, &mut fx);
        assert_eq!(next.sleep, Some(Duration::ZERO));
        assert_eq!(w.pings, 1);
        assert_eq!(w.reverify_polls, 3);
        w.ping_fails = true;
        let failed = d.tick(due + PING_INTERVAL, &mut w, &mut fx);
        assert_eq!(
            failed.sleep,
            Some(PING_INTERVAL),
            "reconnect at the usual pace"
        );
        assert_eq!(w.reverify_polls, 3);
    }

    /// The re-run is offered only where nothing converges — `Ready` or
    /// `Steered` — on a tick whose drain proved the engine idle, with the
    /// last ping answered. Never while syncing or verifying: every state
    /// before `Ready` has its own verify still to come. And never as an
    /// event: the supervisor's state is the same after as before.
    #[test]
    fn a_verify_re_run_is_offered_only_when_converged_idle_and_answering() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 3,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        assert_eq!(d.state(), State::Verifying);
        d.tick(at(t0, 30), &mut w, &mut fx);
        assert_eq!(w.reverify_polls, 0, "not while a verify is still to come");

        d.inject(at(t0, 40), Event::VerifyIncomplete, &mut fx);
        assert_eq!(d.state(), State::Ready);
        let t = d.tick(at(t0, 50), &mut w, &mut fx);
        assert_eq!(w.reverify_polls, 1, "converged, idle, answering");
        assert!(t.events.is_empty(), "a re-run is no event: {:?}", t.events);
        assert_eq!(d.state(), State::Ready);

        // A drain with work left proves nothing.
        w.batches = 3;
        d.tick(at(t0, 60), &mut w, &mut fx);
        assert_eq!(w.reverify_polls, 1);
        w.batches = 0;

        // A ping that went unanswered withholds it too.
        w.ping_fails = true;
        d.tick(at(t0, 5_000), &mut w, &mut fx);
        let polled = w.reverify_polls;
        d.tick(at(t0, 5_010), &mut w, &mut fx);
        assert_eq!(w.reverify_polls, polled, "no answer, no probe");
    }

    // ---- The refused steer, retried ----

    /// Drive to `Ready`, turn the canary lever, and have the steer
    /// refused — the state an operator lands in when bird's dump is
    /// behind their lever move.
    fn refused_canary(t0: Instant, d: &mut Driver, w: &mut World, fx: &mut Fx) {
        d.inject(t0, Event::StartRequested, fx);
        settle(d, t0, w, fx);
        d.inject(at(t0, 20), Event::VerifyPassed, fx);
        assert_eq!(d.state(), State::Ready);
        fx.steer_fails = true;
        d.inject(at(t0, 21), Event::SteerRequested, fx);
        assert!(fx.calls.contains(&"steer"), "{:?}", fx.calls);
        assert_eq!(d.state(), State::Ready, "refused, so still unsteered");
        assert!(
            d.supervisor().steer_retry_pending(),
            "the want must outlive the refusal"
        );
    }

    /// The gap this whole mechanism exists for: the refusal clears and
    /// the module steers, with no operator in the loop.
    ///
    /// Before it, `steer_wanted` was read by exactly two things — the
    /// health text and `(Verifying, VerifyPassed)` — and verify does not
    /// recur in steady state. So the module knew it wanted to steer,
    /// said so in `steering DEGRADED`, and waited for a human.
    #[test]
    fn a_refused_steer_is_re_attempted_once_the_gate_opens() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        refused_canary(t0, &mut d, &mut w, &mut fx);

        // While the gate refuses, nothing is attempted — but it IS asked.
        fx.calls.clear();
        for ms in (100..30_000).step_by(500) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !fx.calls.contains(&"steer"),
            "a closed gate must not be walked past: {:?}",
            fx.calls
        );
        assert!(
            w.steer_gate_reads > 0,
            "and it must actually be consulted, or the test proves nothing"
        );

        // The mirror catches up. No reconfigure, no restart.
        fx.steer_fails = false;
        w.steer_permitted = true;
        let t = d.tick(at(t0, 30_100), &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::SteerUnblocked),
            "the open gate must produce the retry: {:?}",
            t.events
        );
        assert!(fx.calls.contains(&"steer"), "{:?}", fx.calls);
        assert_eq!(d.state(), State::Steered);
        assert!(!d.supervisor().steer_retry_pending(), "nothing outstanding");
    }

    /// The inbound-first trigger: asked only in `Syncing` with a want,
    /// injected the tick the gate opens, paced like the steer retry once an
    /// attempt is made, and never asked again once the steer landed.
    #[test]
    fn the_inbound_first_steer_is_asked_only_while_a_wanted_load_runs() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 10_000,
            inbound_permitted: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        d.tick(at(t0, 0), &mut w, &mut fx);
        assert_eq!(d.state(), State::Syncing);
        // No want: the gate is never asked.
        for ms in (100..2_000).step_by(100) {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(!t.events.contains(&Event::InboundReady));
        }
        assert_eq!(w.inbound_reads, 0);

        // Wanted, and held inside the effect: one attempt, then the pace.
        d.inject(at(t0, 2_000), Event::SteerWantedAtStart, &mut fx);
        fx.inbound_held = true;
        let t = d.tick(at(t0, 2_100), &mut w, &mut fx);
        assert!(t.events.contains(&Event::InboundReady), "{:?}", t.events);
        assert_eq!(
            fx.calls.iter().filter(|c| **c == "steer-inbound").count(),
            1
        );
        for ms in (2_200..32_000).step_by(500) {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(!t.events.contains(&Event::InboundReady), "paced at {ms}");
        }
        // A closed gate is not an attempt: nothing is spent on it.
        w.inbound_permitted = false;
        d.tick(at(t0, 32_200), &mut w, &mut fx);
        assert_eq!(
            fx.calls.iter().filter(|c| **c == "steer-inbound").count(),
            1
        );
        // Open again, past the pace: the steer lands, the load goes on.
        w.inbound_permitted = true;
        fx.inbound_held = false;
        let t = d.tick(at(t0, 32_300), &mut w, &mut fx);
        assert!(t.events.contains(&Event::InboundReady));
        assert!(d.supervisor().is_steered());
        assert_eq!(d.state(), State::Syncing);
        let reads = w.inbound_reads;
        for ms in (32_400..70_000).step_by(500) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert_eq!(w.inbound_reads, reads, "steered: nothing left to ask");
    }

    /// The retry tells the gates whether a steer that LANDED is in place
    /// (review finding, PR #333): from `Steered` with an addition held,
    /// yes — the first-steer FIB gate is then not applied, as the lever
    /// does not apply it to a port already steered. From `Ready`, no:
    /// a refused first steer, and equally one whose rollback left rules
    /// it could not delete, which `is_steered` alone cannot tell apart
    /// from a port that was steering.
    #[test]
    fn the_retry_tells_the_gates_whether_a_landed_steer_is_in_place() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        refused_canary(t0, &mut d, &mut w, &mut fx);
        for ms in (100..5_000).step_by(500) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !w.steer_gate_steered.is_empty() && w.steer_gate_steered.iter().all(|s| !s),
            "a refused first steer: {:?}",
            w.steer_gate_steered
        );

        // Debris: steered as a fact, `Ready` as a state.
        d.inject(
            at(t0, 5_000),
            Event::SteerFailed { rules_remain: true },
            &mut fx,
        );
        assert!(d.supervisor().is_steered() && d.state() == State::Ready);
        w.steer_gate_steered.clear();
        for ms in (5_100..10_000).step_by(500) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !w.steer_gate_steered.is_empty() && w.steer_gate_steered.iter().all(|s| !s),
            "debris is not a steer that landed: {:?}",
            w.steer_gate_steered
        );

        // The steer lands, and a later addition is held.
        fx.steer_fails = false;
        w.steer_permitted = true;
        d.tick(at(t0, 10_000), &mut w, &mut fx);
        assert_eq!(d.state(), State::Steered);
        d.inject(at(t0, 11_000), Event::SteerHeld, &mut fx);
        assert_eq!(d.state(), State::Steered);
        w.steer_permitted = false;
        w.steer_gate_steered.clear();
        for ms in (41_000..50_000).step_by(500) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !w.steer_gate_steered.is_empty() && w.steer_gate_steered.iter().all(|s| *s),
            "a held addition over rules that landed: {:?}",
            w.steer_gate_steered
        );
    }

    /// A steer that keeps failing under an open gate must not be
    /// re-attempted every tick.
    ///
    /// The completeness verdict is a level, not an edge, and the steer
    /// can fail for reasons no gate knows about — a NIC refusing the
    /// insert. In steady state a tick happens every ping interval, so
    /// without the interval this would be two ethtool round trips a
    /// second, forever, on a fault that is not going to clear.
    #[test]
    fn a_steer_that_keeps_failing_is_paced_not_hot_looped() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        refused_canary(t0, &mut d, &mut w, &mut fx);

        // The gate opens, but the NIC keeps refusing.
        w.steer_permitted = true;
        fx.calls.clear();
        let window = Duration::from_secs(90);
        for ms in (100..window.as_millis() as u64).step_by(100) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        let attempts = fx.calls.iter().filter(|c| **c == "steer").count();
        let ceiling = (window.as_secs() / STEER_RETRY_EVERY.as_secs()) as usize + 1;
        assert!(
            attempts >= 2,
            "a repeatedly failing steer must still keep trying: {attempts}"
        );
        assert!(
            attempts <= ceiling,
            "{attempts} attempts in {window:?} — the interval is not pacing anything"
        );
        assert!(d.supervisor().steer_retry_pending(), "still outstanding");
    }

    /// A tick whose drain failed is not proof of anything, and must not
    /// be steered over.
    ///
    /// The completeness verdict and the ledger's counts are the two
    /// gates, and a failed drain can leave BOTH looking clean over
    /// deltas VPP never received: `drain_changes` takes the batch out of
    /// the mirror, and `apply_changes` returns on a failed
    /// `send_neighbour` before queuing that batch's routes, so nothing
    /// is left `installing` to notice. Steering there diverts traffic
    /// into a FIB missing exactly those prefixes — and unlike the
    /// unsteered case, a steered miss is dropped (review finding, PR
    /// #160).
    #[test]
    fn a_failed_drain_holds_the_retry_until_one_succeeds() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        refused_canary(t0, &mut d, &mut w, &mut fx);

        // Both gates now say yes — and the drain says it could not talk
        // to VPP, which is the fact that outranks them.
        w.steer_permitted = true;
        w.drain_fails = true;
        fx.steer_fails = false;
        fx.calls.clear();
        for ms in (100..10_000).step_by(250) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !fx.calls.contains(&"steer"),
            "a drain that failed cannot show the FIB is current: {:?}",
            fx.calls
        );
        assert!(
            d.supervisor().steer_retry_pending(),
            "and the want is still outstanding, not discarded"
        );

        // The transport comes back and a drain reports the queue empty.
        // That is the proof, and it is acted on at once — the withheld
        // ticks must not have counted as attempts.
        w.drain_fails = false;
        let t = d.tick(at(t0, 10_100), &mut w, &mut fx);
        assert!(
            t.events.contains(&Event::SteerUnblocked),
            "a proven-idle drain releases it immediately: {:?}",
            t.events
        );
        assert_eq!(d.state(), State::Steered);
    }

    /// Nor may it steer into a VPP that has stopped answering.
    ///
    /// The gap this closes is between the first unanswered ping and
    /// `Wedged`: the budget deliberately tolerates two missed pings so
    /// jitter cannot cost a restart, and in steady state `Drain::Idle`
    /// is reached without touching the socket — an empty pending map
    /// sends nothing — so neither the drain proof nor the wedge
    /// detector objects. Rules installed in that window put packets on
    /// a VF whose VPP is already gone, and nothing takes them off until
    /// the budget expires (review finding, PR #160).
    #[test]
    fn a_silent_api_holds_the_retry_until_it_answers_again() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        refused_canary(t0, &mut d, &mut w, &mut fx);
        w.steer_permitted = true;
        fx.steer_fails = false;

        // VPP stops answering, and the FIRST tick after the refusal is
        // one where a ping is due — otherwise the retry fires on the
        // last pong, which is at most one ping interval old and is
        // exactly as fresh as this loop can ever be.
        //
        // From there, stay INSIDE the silence budget measured from that
        // pong at ~t0. That tolerated window is the whole premise: no
        // `Wedged`, nothing torn down, and the drain still reports idle
        // because there is nothing to send.
        w.ping_fails = true;
        fx.calls.clear();
        let mut ms = PING_INTERVAL.as_millis() as u64;
        while Duration::from_millis(ms) < PING_BUDGET {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::Wedged),
                "the premise is the tolerated window, before any teardown: {:?}",
                t.events
            );
            ms += 100;
        }
        assert!(w.pings > 0, "a ping must actually have gone unanswered");
        assert!(
            !fx.calls.contains(&"steer"),
            "steering into an API that is not answering puts packets on a VF whose \
             VPP is already gone: {:?}",
            fx.calls
        );
        assert!(d.supervisor().steer_retry_pending(), "still wanted");

        // It answers again. The pong lands before the wedge check on the
        // same tick, so a recovery at the moment the next ping is due
        // both clears the silence and releases the retry.
        w.ping_fails = false;
        let mut steered = false;
        for step in 0..8 {
            let t = d.tick(at(t0, ms + step * 100), &mut w, &mut fx);
            if t.events.contains(&Event::SteerUnblocked) {
                steered = true;
                break;
            }
        }
        assert!(steered, "a recovered API must release it: {:?}", fx.calls);
        assert_eq!(d.state(), State::Steered);
    }

    /// A port that never asked to steer is not steered by a gate that
    /// happens to be open. The first steer is the operator's canary, and
    /// this mechanism must not become a way around it.
    #[test]
    fn an_open_gate_does_not_steer_a_first_attach() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            steer_permitted: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        assert_eq!(d.state(), State::Ready);

        fx.calls.clear();
        for ms in (100..120_000).step_by(1_000) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !fx.calls.contains(&"steer"),
            "the canary is the operator's lever: {:?}",
            fx.calls
        );
        assert_eq!(
            w.steer_gate_reads, 0,
            "with nothing wanted there is nothing to ask the gate about"
        );
    }

    /// And a port that IS steering is left alone: the retry is for a
    /// steer that is missing, not a periodic re-assert of one that is
    /// not. Drift under live steering is the audit's business, and its
    /// remedy is deliberately the operator's.
    #[test]
    fn a_steered_port_is_not_re_steered_on_the_interval() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            steer_permitted: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        d.inject(at(t0, 21), Event::SteerRequested, &mut fx);
        assert_eq!(d.state(), State::Steered);

        fx.calls.clear();
        w.steer_gate_reads = 0;
        for ms in (100..120_000).step_by(1_000) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            !fx.calls.contains(&"steer"),
            "steady state must not carry an ethtool round trip: {:?}",
            fx.calls
        );
        assert_eq!(w.steer_gate_reads, 0);
    }

    /// An emptied table takes steering down, and the retry puts it back
    /// only once the table is back.
    ///
    /// The double's gate refuses while the table is empty because the
    /// real one does (`blocks_first_steer` counts an empty table); a
    /// double that permitted would re-steer into nothing and hide the
    /// flap this must not have.
    #[test]
    fn an_emptied_table_unsteers_and_returns_when_refilled() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            steer_permitted: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        d.inject(at(t0, 21), Event::SteerRequested, &mut fx);
        assert_eq!(d.state(), State::Steered);

        fx.calls.clear();
        w.fib_empty = true;
        w.steer_permitted = false;
        let t = d.tick(at(t0, 1_000), &mut w, &mut fx);
        assert!(t.events.contains(&Event::TableEmptied), "{:?}", t.events);
        assert!(fx.calls.contains(&"unsteer"), "{:?}", fx.calls);
        assert!(
            !fx.calls.contains(&"kill"),
            "the dataplane is fine: {:?}",
            fx.calls
        );
        assert_eq!(d.state(), State::Ready);

        fx.calls.clear();
        for ms in (2_000..60_000).step_by(1_000) {
            let t = d.tick(at(t0, ms), &mut w, &mut fx);
            assert!(
                !t.events.contains(&Event::TableEmptied),
                "fires once, not per tick"
            );
        }
        assert!(
            !fx.calls.contains(&"steer"),
            "never back into an empty table"
        );

        w.fib_empty = false;
        w.steer_permitted = true;
        for ms in (60_000..120_000).step_by(1_000) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(
            fx.calls.contains(&"steer"),
            "the want survived: {:?}",
            fx.calls
        );
        assert_eq!(d.state(), State::Steered);
    }

    /// A refused safety unsteer is asked again, paced — not dropped.
    ///
    /// The first version moved to `Ready` and then only watched
    /// `Steered`, so one refused removal left the rules steering traffic
    /// into the empty table until it refilled (review finding).
    #[test]
    fn a_refused_empty_table_unsteer_is_retried_on_the_interval() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            steer_permitted: true,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        d.inject(at(t0, 21), Event::SteerRequested, &mut fx);
        assert_eq!(d.state(), State::Steered);

        fx.calls.clear();
        fx.unsteer_refusals = 1;
        w.fib_empty = true;
        w.steer_permitted = false;
        d.tick(at(t0, 1_000), &mut w, &mut fx);
        assert_eq!(fx.calls.iter().filter(|c| **c == "unsteer").count(), 1);

        // Within the interval: not re-asked every tick.
        for ms in (1_100..1_000 + STEER_RETRY_EVERY.as_millis() as u64).step_by(100) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert_eq!(
            fx.calls.iter().filter(|c| **c == "unsteer").count(),
            1,
            "paced: {:?}",
            fx.calls
        );

        // After it: asked again, and this time the NIC takes it.
        let after = 1_000 + STEER_RETRY_EVERY.as_millis() as u64 + 1_000;
        d.tick(at(t0, after), &mut w, &mut fx);
        assert_eq!(fx.calls.iter().filter(|c| **c == "unsteer").count(), 2);

        // And once the rules are gone it stops asking.
        fx.calls.clear();
        for ms in (after + 1_000..after + 3 * STEER_RETRY_EVERY.as_millis() as u64).step_by(1_000) {
            d.tick(at(t0, ms), &mut w, &mut fx);
        }
        assert!(!fx.calls.contains(&"unsteer"), "{:?}", fx.calls);
    }

    /// An event the supervisor ignores must not produce actions.
    #[test]
    fn a_stale_event_settles_without_acting() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let t = d.inject(t0, Event::BackoffElapsed, &mut fx);
        assert!(t.outcome.events.is_empty());
        assert!(fx.calls.is_empty(), "{:?}", fx.calls);
        assert!(!t.outcome.resources_leaked);
    }

    /// The action list is not merely run — its ordering is preserved
    /// through the driver's feedback loop.
    #[test]
    fn a_verified_restart_re_steers_only_after_verification() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        d.inject(t0, Event::StartRequested, &mut fx);
        settle(&mut d, t0, &mut w, &mut fx);
        d.inject(at(t0, 20), Event::VerifyPassed, &mut fx);
        d.inject(at(t0, 21), Event::Steered, &mut fx);

        w.exited = Some(None);
        d.tick(at(t0, 30), &mut w, &mut fx);
        w.exited = None;
        w.batches = 2;
        fx.calls.clear();

        settle(&mut d, at(t0, 5_000), &mut w, &mut fx);
        d.inject(at(t0, 6_000), Event::VerifyPassed, &mut fx);

        let pos = |n: &str| fx.calls.iter().position(|c| *c == n);
        assert!(pos("verify") < pos("steer"), "{:?}", fx.calls);
        assert!(pos("resync") < pos("verify"), "{:?}", fx.calls);
    }

    /// Actions include the arm-backoff the schedule consumed, so the
    /// caller can see what happened without inspecting internals.
    #[test]
    fn the_tick_reports_the_actions_that_ran() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World::default();
        d.inject(t0, Event::StartRequested, &mut fx);
        let t = d.tick(at(t0, 61_000), &mut w, &mut fx);
        assert!(t.events.contains(&Event::PhaseTimedOut));
        assert!(fx.calls.contains(&"backoff"));
        assert!(t.outcome.ok(), "{:?}", t.outcome);
    }

    /// `Action` is re-exported through the driver's surface so callers
    /// can match on failures without importing the supervisor.
    #[test]
    fn failures_name_the_action_that_failed() {
        struct Bad;
        impl Effects for Bad {
            fn steering_in_place(&self) -> bool {
                false
            }
            fn spawn(&mut self) -> Result<(), String> {
                Err("no binary".into())
            }
            fn unsteer(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn steer(&mut self) -> Result<SteerOutcome, String> {
                Ok(SteerOutcome::Steered)
            }
            fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
                Ok(SteerOutcome::Steered)
            }
            fn kill(&mut self) -> Disposition {
                Disposition::SafeToRelease
            }
            fn attach_devices(&mut self) -> Result<(), StepError> {
                Ok(())
            }
            fn start_resync(&mut self) -> Result<(), StepError> {
                Ok(())
            }
            fn start_verify(&mut self) -> Result<(), StepError> {
                Ok(())
            }
            fn abort_convergence(&mut self) {}
            fn arm_backoff(&mut self, _d: Duration) {}
            fn release_resources(&mut self) -> Result<(), String> {
                Ok(())
            }
        }
        let t0 = Instant::now();
        let mut d = Driver::new();
        let t = d.inject(t0, Event::StartRequested, &mut Bad);
        assert!(t.outcome.failures.iter().any(|(a, _)| *a == Action::Spawn));
        assert_eq!(d.state(), State::Backoff, "a failed spawn retries");
    }

    /// An operator restart through the loop: steering down, then the old
    /// process killed, then — one base backoff later, not a failure's —
    /// a fresh spawn whose verified load re-steers.
    #[test]
    fn an_operator_restart_unsteers_kills_and_respawns_through_the_loop() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);
        fx.calls.clear();
        let t = d.inject(at(t0, 600), Event::RestartRequested, &mut fx);
        assert_eq!(fx.calls, vec!["unsteer", "kill", "backoff"]);
        assert!(t.outcome.failures.is_empty(), "{:?}", t.outcome.failures);
        assert_eq!(d.state(), State::Backoff);
        assert_eq!(d.supervisor().failures(), 0);

        fx.calls.clear();
        let t = d.tick(at(t0, 600 + 250), &mut w, &mut fx);
        assert!(t.events.contains(&Event::BackoffElapsed), "{:?}", t.events);
        assert_eq!(fx.calls, vec!["spawn"]);
        settle(&mut d, at(t0, 900), &mut w, &mut fx);
        fx.calls.clear();
        d.inject(at(t0, 2_000), Event::VerifyPassed, &mut fx);
        assert_eq!(fx.calls, vec!["steer"]);
        assert_eq!(d.state(), State::Steered);
    }

    /// The NIC refusing the removal leaves the old VPP running and
    /// steered: no kill, no backoff, and the refusal is in the outcome
    /// for the caller to report.
    #[test]
    fn a_restart_whose_unsteer_is_refused_kills_nothing() {
        let t0 = Instant::now();
        let mut d = Driver::new();
        let mut fx = Fx::default();
        let mut w = World {
            api: true,
            batches: 1,
            ..Default::default()
        };
        steered_and_answering(t0, &mut d, &mut w, &mut fx);
        fx.calls.clear();
        fx.unsteer_refusals = 1;
        let t = d.inject(at(t0, 600), Event::RestartRequested, &mut fx);
        assert_eq!(fx.calls, vec!["unsteer"]);
        assert!(!t.outcome.failures.is_empty());
        assert_eq!(d.state(), State::Steered);
        assert!(d.supervisor().is_steered());
    }
}
