//! Turns the supervisor's [`Action`] list into real effects.
//!
//! The supervisor decides *what* must happen and in *what order*; this
//! carries it out and reports back what actually happened. Keeping the
//! two apart is what lets the decisions be tested without a process and
//! the execution be tested without a decision.
//!
//! **This module is where the ordering rules stop being advisory.** The
//! supervisor returns a `Vec<Action>` whose order encodes an outage —
//! "unsteer then kill" and "kill then unsteer" differ by however long
//! MCAM keeps pointing traffic at a dead VF. An interpreter that
//! reordered, skipped, or continued blindly past a failure would
//! silently undo every guarantee upstream of it, and nothing in the
//! supervisor's own tests could notice.
//!
//! So the effects are a trait, and the rules below are tested against a
//! recording fake rather than trusted to review:
//!
//! 1. Actions run in the order given, with none skipped.
//! 2. `ReleaseResources` is withheld unless teardown actually
//!    succeeded — see [`Outcome::resources_leaked`].
//! 3. Every action that can fail produces either a follow-up event the
//!    supervisor understands, or a recorded failure. Silence is never
//!    an outcome.

use std::sync::Mutex;
use std::time::Duration;

use packetframe_common::events::{self, kind};

use crate::process::Disposition;
use crate::runtime::SteerOutcome;
use crate::supervisor::{Action, ConvergenceStep, Event};

/// Why a convergence step — attach, resync start, verify start — did
/// not complete.
///
/// Two cases because they call for opposite responses, and a string
/// cannot say which. A refusal is VPP answering: the same request will
/// be refused again, so the pipeline has failed and the supervisor
/// cycles. A lost connection is VPP *not* answering in time — or at all
/// — and on its own that is a symptom, not a verdict: the pidfd decides
/// death and the wedge detector decides silence. Collapsing the second
/// into the first is what tore down an adopted VPP four times over one
/// starved restart, each time for an `EAGAIN` from a socket deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepError {
    /// The binary API connection went away under the step: a reply
    /// outran the socket deadline, the socket closed, or an earlier
    /// step in the same batch had already dropped it. VPP's state is
    /// unknown rather than wrong, so the step is resumable on the same
    /// process once VPP answers again.
    ApiLost(String),
    /// VPP answered and refused, or anything else a reconnect cannot
    /// change.
    Failed(String),
}

impl std::fmt::Display for StepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Says what happens next, because this lands in the journal
            // beside "supervised action failed" and the next line an
            // operator expects after that is a teardown.
            Self::ApiLost(e) => write!(
                f,
                "{e} (binary API lost; VPP is not torn down for this — the step resumes \
                 on the same process once it answers a ping)"
            ),
            Self::Failed(e) => write!(f, "{e}"),
        }
    }
}

impl From<String> for StepError {
    fn from(e: String) -> Self {
        Self::Failed(e)
    }
}

/// Everything the executor does to the world outside itself.
///
/// A trait so the ordering and failure-handling rules can be tested
/// against a recorder. `Steer`/`Unsteer` are real
/// ([`crate::ntuple::NtupleSteering`]) and must **fail loudly** rather
/// than returning `Ok(())` on any doubt — a no-op steer that reports
/// success lets the supervisor believe traffic is diverted when nothing
/// is, and a no-op unsteer releases a VF that MCAM is still pointing
/// traffic at.
pub trait Effects {
    fn spawn(&mut self) -> Result<(), String>;

    /// Remove MCAM steering rules. First in any teardown.
    fn unsteer(&mut self) -> Result<(), String>;

    /// Reconcile MCAM steering rules to the current target. `Ok` says
    /// which side of the tier boundary that left the traffic on — see
    /// [`SteerOutcome`].
    fn steer(&mut self) -> Result<SteerOutcome, String>;

    /// Re-install steering for the intact adoptee, bypassing the
    /// completeness gate — see [`Action::RestoreSteer`] for why the
    /// gate inverts on this one path.
    fn restore_steer(&mut self) -> Result<SteerOutcome, String>;

    /// Install the inbound-first steer ([`Action::SteerInbound`]): the
    /// runtime re-judges its gate, runs the subset verify and the link
    /// gate, and steers only the `direction dst` ports' IPv4 rules.
    /// Anything refused before the NIC is `Held`. The default holds, for
    /// seams that never arm one.
    fn steer_inbound(&mut self) -> Result<SteerOutcome, String> {
        Ok(SteerOutcome::Held(
            "this runtime has no inbound-first steer".to_string(),
        ))
    }

    /// Whether the steering ledger currently names any rule in the NIC.
    ///
    /// Read after a failed [`Self::steer`] so the supervisor is *told*
    /// whether traffic is still diverted rather than assuming. A steer
    /// that fails may leave the NIC empty or holding rules that would
    /// not delete, and the two demand opposite handling — see
    /// [`Event::SteerFailed`].
    fn steering_in_place(&self) -> bool;

    /// Stop the process. Returns whether its resources may be released
    /// — see [`Disposition`].
    fn kill(&mut self) -> Disposition;

    /// The three convergence steps say WHY they failed — see
    /// [`StepError`] — because the answer decides between a teardown
    /// and resuming the step on the same VPP.
    fn attach_devices(&mut self) -> Result<(), StepError>;

    /// Begin (not complete) a FIB resync. The drain proceeds across
    /// ticks so the API ping and pidfd stay serviced; `SyncComplete`
    /// comes from the loop, not from here.
    fn start_resync(&mut self) -> Result<(), StepError>;

    fn start_verify(&mut self) -> Result<(), StepError>;

    /// Stop an in-flight resync/verify. Confirmation arrives later as
    /// `Event::ConvergenceStopped`, so this cannot fail meaningfully.
    fn abort_convergence(&mut self);

    fn arm_backoff(&mut self, delay: Duration);

    /// Release VF/hugepage resources. Only ever called when teardown
    /// succeeded; see rule 2.
    fn release_resources(&mut self) -> Result<(), String>;
}

/// What executing a batch of actions produced.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Events to feed back into the supervisor, in order.
    pub events: Vec<Event>,
    /// Actions that failed, with the reason, for status and logs.
    pub failures: Vec<(Action, String)>,
    /// Steers the first-steer hold kept from the NIC, in its own words
    /// ([`crate::runtime::SteerOutcome::Held`]). Not failures — nothing
    /// was attempted and nothing changed — but not in effect either, so
    /// the caller that asked (an operator's `reconfigure`) is answered
    /// with them as a refusal.
    pub held: Vec<String>,
    /// Resources were NOT released because teardown did not fully
    /// succeed.
    ///
    /// The alternative to leaking is unbinding a VF or handing back
    /// hugepages while a process may still be DMAing into them, or
    /// while MCAM is still steering traffic at that VF. Both are memory
    /// corruption or a hard blackhole; a leaked VF is a line in
    /// `packetframe status` and a reboot's worth of inconvenience.
    pub resources_leaked: bool,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.failures.is_empty() && !self.resources_leaked
    }

    /// Fold a later batch's outcome into this one — every field, by a
    /// destructure with no `..`, so a field added later is a compile error
    /// here rather than something dropped between a batch and its tick.
    /// The field-by-field copy this replaced did exactly that to `held`,
    /// and a held lever answered `reconfigure` with OK.
    pub fn absorb(&mut self, other: Outcome) {
        let Outcome {
            events,
            failures,
            held,
            resources_leaked,
        } = other;
        self.events.extend(events);
        self.failures.extend(failures);
        self.held.extend(held);
        self.resources_leaked |= resources_leaked;
    }
}

/// The last steering event recorded, as `(kind, key)`.
///
/// A refused steer is retried every `STEER_RETRY_EVERY` for as long as
/// its gate stays shut, and each retry fails the same way; recording
/// every one would put a line in the event log twice a minute for hours.
/// An outcome is recorded when it differs from the previous one, so the
/// log carries the transitions — refused, and later steered — and the
/// journal keeps the retries.
static LAST_STEERING: Mutex<Option<(&'static str, String)>> = Mutex::new(None);

/// Record a steering event unless it repeats the previous one. `key`
/// distinguishes outcomes of the same kind (a failure's reason).
fn steering_event(ev: events::Event, key: &str) {
    let mut last = LAST_STEERING.lock().unwrap_or_else(|e| e.into_inner());
    let k = ev.kind();
    if last.as_ref().is_some_and(|(lk, lr)| *lk == k && lr == key) {
        return;
    }
    *last = Some((k, key.to_string()));
    ev.emit();
}

fn steer_failed(action: &str, why: &str, rules_remain: bool) {
    steering_event(steer_failed_event(action, why, rules_remain), why);
}

/// A steer the first-steer hold kept from the NIC: journal, event log
/// and the outcome's `held` list, then [`Event::SteerHeld`]. Its own
/// event, never `steer_failed`: nothing was attempted and nothing rolled
/// back, and where traffic is did not change — a steered port's stays on
/// VPP, an unsteered port's on the eBPF tier — which a failure record
/// would misstate (review finding, PR #333). Repeats of one hold are
/// recorded once, like failures.
fn steer_held(held: &mut Vec<String>, why: String, steered: bool) -> Event {
    tracing::info!(
        reason = %why,
        steered,
        "steer held: nothing changed in the NIC; the reason says what clears it"
    );
    steering_event(
        events::Event::info(crate::MODULE_NAME, kind::STEER_HELD)
            .field("reason", why.clone())
            .field("steered", steered)
            .detail(if steered {
                "a steering change that diverts more traffic onto VPP is held; the rules \
                 already installed are untouched and keep forwarding"
            } else {
                "a first steer is held; traffic stays on the eBPF tier"
            }),
        &why,
    );
    held.push(why);
    Event::SteerHeld
}

/// The `steer_failed` record. What it says about where traffic is
/// follows `rules_remain`: a rollback that could not delete every rule
/// leaves some traffic diverted to VPP, and "traffic stays on the eBPF
/// tier" would then be false exactly when it matters (review finding on
/// #289).
fn steer_failed_event(action: &str, why: &str, rules_remain: bool) -> events::Event {
    events::Event::warn(crate::MODULE_NAME, kind::STEER_FAILED)
        .field("action", action)
        .field("reason", why)
        .field("rules_remain", rules_remain)
        .detail(if rules_remain {
            "steering was not installed as asked, and the rollback left rules in the NIC: \
             traffic matching them is still diverted to VPP"
        } else {
            "steering was not installed as asked; traffic stays on the eBPF tier"
        })
}

/// Execute `actions` in order, in full.
///
/// Failures are recorded and execution continues, with one exception
/// that is the whole point of rule 2: a failed `Unsteer`, or a `Kill`
/// that reports [`Disposition::MustLeak`], suppresses any later
/// `ReleaseResources`.
///
/// Why continue at all after a failure? Because the remaining actions
/// are usually the ones that contain the damage. If `Unsteer` fails,
/// abandoning the batch leaves a wedged VPP running *and* traffic
/// pointed at it; carrying on at least stops the process. What must not
/// happen is handing the resources back, and that is what gets
/// suppressed.
pub fn execute(actions: &[Action], fx: &mut dyn Effects) -> Outcome {
    let mut out = Outcome::default();
    // Set by anything that makes releasing resources unsafe.
    let mut teardown_clean = true;

    for action in actions {
        match action {
            Action::Unsteer => out.events.push(match fx.unsteer() {
                // Acknowledged, so the supervisor may believe steering
                // is down. Reporting this rather than letting `fail()`
                // assume it is what stops a later teardown from
                // releasing a VF that MCAM is still pointing at.
                Ok(()) => {
                    tracing::info!("steering DOWN: traffic returned to the eBPF fast-path tier");
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_DOWN)
                            .field("cause", "unsteer")
                            .detail("traffic returned to the eBPF fast-path tier"),
                        "",
                    );
                    Event::Unsteered
                }
                Err(e) => {
                    // Traffic is still being diverted to a dataplane we
                    // are about to stop supervising. Loud, and it
                    // forfeits the right to release the VF.
                    tracing::error!(
                        error = %e,
                        "steering could NOT be removed; traffic is still diverted into a VPP \
                         that is being stopped, and the VF will be withheld"
                    );
                    steering_event(
                        events::Event::error(crate::MODULE_NAME, kind::UNSTEER_FAILED)
                            .field("reason", e.as_str())
                            .detail(
                                "steering could not be removed; traffic is still diverted into \
                                 a VPP that is being stopped, and the VF is withheld",
                            ),
                        &e,
                    );
                    out.failures.push((*action, e));
                    teardown_clean = false;
                    Event::UnsteerFailed
                }
            }),
            Action::Kill => {
                if fx.kill() == Disposition::MustLeak {
                    out.failures.push((
                        *action,
                        "process survived termination; resources must not be released".into(),
                    ));
                    teardown_clean = false;
                    // Not just a leaked VF: the restart must not spawn a
                    // second VPP while this one can still own the API
                    // socket and DMA through the VF.
                    out.events.push(Event::TerminationFailed);
                }
            }
            Action::Spawn => out.events.push(match fx.spawn() {
                Ok(()) => Event::Spawned,
                Err(e) => {
                    out.failures.push((*action, e));
                    // No process exists, so no pidfd will ever report
                    // an exit — the retry has to be driven from here.
                    Event::SpawnFailed
                }
            }),
            Action::AttachDevices => {
                if let Err(e) = fx.attach_devices() {
                    step_failed(&mut out, *action, ConvergenceStep::Attach, e);
                }
            }
            Action::StartResync => {
                if let Err(e) = fx.start_resync() {
                    step_failed(&mut out, *action, ConvergenceStep::Resync, e);
                }
            }
            Action::StartVerify => {
                if let Err(e) = fx.start_verify() {
                    step_failed(&mut out, *action, ConvergenceStep::Verify, e);
                }
            }
            Action::RestoreSteer => out.events.push(match fx.restore_steer() {
                Ok(SteerOutcome::Steered) => {
                    tracing::info!(
                        "steering RESTORED: the adopted VPP's intact FIB takes the traffic \
                         back while the fallback is not ready"
                    );
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_RESTORED).detail(
                            "the adopted VPP's intact FIB takes the traffic back while the \
                             fallback is not ready",
                        ),
                        "",
                    );
                    Event::Steered
                }
                // The config stopped asking for this port between the
                // adoption and the revocation. Nothing to restore, and
                // the reconcile has cleared the adoptee's inherited
                // rules — which is the outcome, not a failure to
                // produce the other one.
                Ok(SteerOutcome::NothingToSteer) => {
                    tracing::info!(
                        "steering DOWN: no port is configured to steer, so the restore \
                         removed the adopted rules instead of re-installing them"
                    );
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_DOWN)
                            .field("cause", "nothing-to-steer")
                            .detail(
                                "no port is configured to steer; the restore removed the \
                                 adopted rules",
                            ),
                        "",
                    );
                    Event::NothingToSteer
                }
                // `restore_steer` is ungated, so this is not reached;
                // matched the way `steer`'s is so it could not be dropped.
                Ok(SteerOutcome::Held(why)) => {
                    steer_held(&mut out.held, why, fx.steering_in_place())
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        rules_remain = fx.steering_in_place(),
                        "restore-steer failed; traffic stays on the eBPF tier"
                    );
                    steer_failed("restore-steer", &e, fx.steering_in_place());
                    out.failures.push((*action, e));
                    Event::SteerFailed {
                        rules_remain: fx.steering_in_place(),
                    }
                }
            }),
            Action::Steer => out.events.push(match fx.steer() {
                Ok(SteerOutcome::Steered) => {
                    // The one action that moves customer traffic between
                    // forwarding tiers. It had no log line at all until
                    // a shadow run came up steered with nothing in the
                    // log to say when, or by which path — the state
                    // field was the only record, and an incident
                    // reconstruction needs a timestamp.
                    tracing::info!(
                        "steering UP: allowlisted traffic is now diverted to VPP (the eBPF \
                         tier remains the failover)"
                    );
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_UP).detail(
                            "allowlisted traffic is diverted to VPP; the eBPF tier remains the \
                             failover",
                        ),
                        "",
                    );
                    Event::Steered
                }
                // A reconcile whose target asks for nothing. It is a
                // SUCCESS and it moves traffic the other way, so it
                // gets the acknowledgement that says so rather than
                // `Event::Steered` — which would report an offload
                // carrying traffic it had just stopped carrying — or an
                // error, which is what left a refused `steer off`
                // retrying a no-op while its rules kept diverting.
                Ok(SteerOutcome::NothingToSteer) => {
                    tracing::info!(
                        "steering DOWN: no port is configured to steer, so the reconcile \
                         removed what was left and installed nothing; traffic is on the \
                         eBPF fast-path tier"
                    );
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_DOWN)
                            .field("cause", "nothing-to-steer")
                            .detail(
                                "no port is configured to steer; traffic is on the eBPF \
                                 fast-path tier",
                            ),
                        "",
                    );
                    Event::NothingToSteer
                }
                // Held, not failed: nothing reached the NIC.
                Ok(SteerOutcome::Held(why)) => {
                    steer_held(&mut out.held, why, fx.steering_in_place())
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        rules_remain = fx.steering_in_place(),
                        "steer failed; traffic stays on the eBPF tier"
                    );
                    steer_failed("steer", &e, fx.steering_in_place());
                    out.failures.push((*action, e));
                    // Verified but not steered as asked: reported, not
                    // papered over, and NOT a process restart — the
                    // dataplane is fine.
                    //
                    // `rules_remain` is read from the ledger AFTER the
                    // failure, because only the ledger knows whether the
                    // rollback emptied the NIC or left rules it could
                    // not delete. See `Event::SteerFailed`.
                    Event::SteerFailed {
                        rules_remain: fx.steering_in_place(),
                    }
                }
            }),
            Action::SteerInbound => out.events.push(match fx.steer_inbound() {
                Ok(SteerOutcome::Steered) => {
                    tracing::info!(
                        "steering UP (inbound-first): the direction dst ports' allowlisted                          traffic is diverted to VPP while the rest of the table loads; the                          other ports and IPv6 follow the full verify"
                    );
                    steering_event(
                        events::Event::info(crate::MODULE_NAME, kind::STEERING_UP)
                            .field("inbound_first", true)
                            .detail(
                                "the direction dst ports' allowlisted traffic is diverted to                                  VPP while the rest of the table loads",
                            ),
                        "inbound-first",
                    );
                    Event::Steered
                }
                // The runtime never narrows to an empty target, so this
                // would be a reconcile that removed everything: reported
                // as a failure, never as `NothingToSteer`, which would
                // retire the want the full steer still needs.
                Ok(SteerOutcome::NothingToSteer) => {
                    let e = "the inbound-first steer installed nothing".to_string();
                    steer_failed("steer-inbound", &e, fx.steering_in_place());
                    out.failures.push((*action, e));
                    Event::SteerFailed {
                        rules_remain: fx.steering_in_place(),
                    }
                }
                // Recorded by the runtime (`inbound_first_held`), not in
                // `held`: that list is the full steer's.
                Ok(SteerOutcome::Held(why)) => {
                    tracing::info!(
                        reason = %why,
                        "inbound-first steer held: nothing changed in the NIC"
                    );
                    Event::SteerHeld
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        rules_remain = fx.steering_in_place(),
                        "inbound-first steer failed; traffic stays on the eBPF tier"
                    );
                    steer_failed("steer-inbound", &e, fx.steering_in_place());
                    out.failures.push((*action, e));
                    Event::SteerFailed {
                        rules_remain: fx.steering_in_place(),
                    }
                }
            }),
            Action::AbortConvergence => fx.abort_convergence(),
            Action::ArmBackoff(d) => fx.arm_backoff(*d),
            Action::ReleaseResources => {
                if !teardown_clean {
                    out.resources_leaked = true;
                    continue;
                }
                if let Err(e) = fx.release_resources() {
                    out.failures.push((*action, e));
                }
            }
        }
    }
    // Every failure goes to the JOURNAL, not only to the status
    // snapshot. `last_failures` carries these on `packetframe status`,
    // but a snapshot dies with the daemon — the first primary attach
    // (2026-08-13) restart-looped through eight teardowns whose reasons
    // existed only in status rows nobody captured, and the post-mortem
    // had to be reconstructed from the VPP side of the conversation.
    // The journal is the record that survives.
    for (action, why) in &out.failures {
        tracing::warn!(action = ?action, error = %why, "supervised action failed");
    }
    out
}

/// A convergence step failed: record it, and tell the supervisor which
/// kind of failure it was.
///
/// Recorded either way — a lost connection is still a step that did not
/// happen, and the journal is where a starved restart gets reconstructed
/// — but only a refusal is `ConvergenceFailed`. A lost connection is
/// `ConvergenceInterrupted`, which the supervisor holds rather than
/// tears down; rule 3 stands, because the interruption is itself the
/// event.
fn step_failed(out: &mut Outcome, action: Action, step: ConvergenceStep, e: StepError) {
    out.events.push(match e {
        StepError::ApiLost(_) => Event::ConvergenceInterrupted { step },
        StepError::Failed(_) => Event::ConvergenceFailed,
    });
    out.failures.push((action, e.to_string()));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record must not say traffic is on the eBPF tier when the
    /// rollback left rules diverting it.
    #[test]
    fn steer_failed_says_where_traffic_is() {
        let clean = steer_failed_event("steer", "ntuple insert refused", false).into_record();
        assert_eq!(clean.fields["rules_remain"], false);
        assert!(clean.fields["detail"]
            .as_str()
            .unwrap()
            .contains("traffic stays on the eBPF tier"));

        let left = steer_failed_event("steer", "ntuple delete refused", true).into_record();
        assert_eq!(left.fields["rules_remain"], true);
        let detail = left.fields["detail"].as_str().unwrap();
        assert!(!detail.contains("stays on the eBPF tier"), "{detail}");
        assert!(detail.contains("still diverted to VPP"), "{detail}");
    }

    /// Records calls in order and fails whichever ones it is told to.
    #[derive(Default)]
    struct Recorder {
        calls: Vec<&'static str>,
        fail_unsteer: bool,
        fail_steer: bool,
        fail_spawn: bool,
        fail_attach: bool,
        fail_resync: bool,
        fail_verify: bool,
        fail_release: bool,
        /// Attach loses the binary API — the socket-deadline `EAGAIN` a
        /// starved host produces — and the resync behind it in the same
        /// batch finds the transport dropped.
        lose_api_on_attach: bool,
        kill_disposition: Option<Disposition>,
        /// What the steering ledger reports after a failed steer.
        rules_remain: bool,
        /// The target asks for no port, so a reconcile installs nothing
        /// and removes whatever is left. Separate from `fail_steer`
        /// because it is a SUCCESS that moves traffic the other way.
        empty_target: bool,
    }

    impl Recorder {
        fn steer_result(&self) -> Result<SteerOutcome, String> {
            if self.fail_steer {
                return Err("no free MCAM loc".into());
            }
            Ok(if self.empty_target {
                SteerOutcome::NothingToSteer
            } else {
                SteerOutcome::Steered
            })
        }
    }

    impl Effects for Recorder {
        /// Whatever the test says the ledger holds after a steer.
        fn steering_in_place(&self) -> bool {
            self.rules_remain
        }
        fn spawn(&mut self) -> Result<(), String> {
            self.calls.push("spawn");
            err_if(self.fail_spawn, "no such binary")
        }
        fn unsteer(&mut self) -> Result<(), String> {
            self.calls.push("unsteer");
            err_if(self.fail_unsteer, "ioctl refused")
        }
        fn steer(&mut self) -> Result<SteerOutcome, String> {
            self.calls.push("steer");
            self.steer_result()
        }
        fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
            self.calls.push("steer");
            self.steer_result()
        }
        fn kill(&mut self) -> Disposition {
            self.calls.push("kill");
            self.kill_disposition.unwrap_or(Disposition::SafeToRelease)
        }
        fn attach_devices(&mut self) -> Result<(), StepError> {
            self.calls.push("attach");
            if self.lose_api_on_attach {
                return Err(StepError::ApiLost(
                    "socket I/O: Resource temporarily unavailable".into(),
                ));
            }
            err_if(self.fail_attach, "dev_attach refused").map_err(StepError::Failed)
        }
        fn start_resync(&mut self) -> Result<(), StepError> {
            self.calls.push("resync");
            if self.lose_api_on_attach {
                // The same batch, after attach dropped the transport.
                return Err(StepError::ApiLost("binary API is not connected".into()));
            }
            err_if(self.fail_resync, "neighbour refused").map_err(StepError::Failed)
        }
        fn start_verify(&mut self) -> Result<(), StepError> {
            self.calls.push("verify");
            err_if(self.fail_verify, "sample refused").map_err(StepError::Failed)
        }
        fn abort_convergence(&mut self) {
            self.calls.push("abort");
        }
        fn arm_backoff(&mut self, _d: Duration) {
            self.calls.push("backoff");
        }
        fn release_resources(&mut self) -> Result<(), String> {
            self.calls.push("release");
            err_if(self.fail_release, "numvfs write failed")
        }
    }

    fn err_if(cond: bool, msg: &str) -> Result<(), String> {
        if cond {
            Err(msg.to_string())
        } else {
            Ok(())
        }
    }

    // ---- Invariant 1: order is preserved, nothing is skipped ----

    /// The teardown order IS the ≤50 ms number. Reordering these two is
    /// not a style question; it is how long MCAM keeps pointing traffic
    /// at a VF nothing is servicing.
    #[test]
    fn teardown_unsteers_before_it_kills() {
        let mut r = Recorder::default();
        let out = execute(
            &[
                Action::Unsteer,
                Action::Kill,
                Action::ArmBackoff(Duration::from_millis(250)),
            ],
            &mut r,
        );
        assert_eq!(r.calls, vec!["unsteer", "kill", "backoff"]);
        assert!(out.ok());
    }

    /// Devices before routes: a FIB path references an `sw_if_index`
    /// that does not exist until the device is attached.
    #[test]
    fn convergence_attaches_before_it_resyncs() {
        let mut r = Recorder::default();
        execute(&[Action::AttachDevices, Action::StartResync], &mut r);
        assert_eq!(r.calls, vec!["attach", "resync"]);
    }

    #[test]
    fn every_action_is_executed_exactly_once() {
        let mut r = Recorder::default();
        execute(
            &[
                Action::Unsteer,
                Action::AbortConvergence,
                Action::Kill,
                Action::ArmBackoff(Duration::from_secs(1)),
            ],
            &mut r,
        );
        assert_eq!(r.calls, vec!["unsteer", "abort", "kill", "backoff"]);
    }

    // ---- Invariant 2: resources are never released under a live
    // process or live steering ----

    /// The invariant this module exists to hold. A process that
    /// survived SIGKILL may still be DMAing into the buffers we are
    /// about to hand back to the kernel.
    #[test]
    fn a_process_that_survives_kill_blocks_resource_release() {
        let mut r = Recorder {
            kill_disposition: Some(Disposition::MustLeak),
            ..Default::default()
        };
        let out = execute(&[Action::Kill, Action::ReleaseResources], &mut r);

        assert_eq!(r.calls, vec!["kill"], "release must not be attempted");
        assert!(out.resources_leaked);
        assert!(!out.ok());
    }

    /// Same invariant from the other direction: if steering is still up,
    /// the VF is still receiving diverted traffic, so it is not ours to
    /// give back.
    #[test]
    fn a_failed_unsteer_blocks_resource_release() {
        let mut r = Recorder {
            fail_unsteer: true,
            ..Default::default()
        };
        let out = execute(
            &[Action::Unsteer, Action::Kill, Action::ReleaseResources],
            &mut r,
        );

        assert_eq!(
            r.calls,
            vec!["unsteer", "kill"],
            "the kill still happens — abandoning the batch would leave a \
             wedged VPP running AND traffic pointed at it"
        );
        assert!(out.resources_leaked);
        assert!(out.failures.iter().any(|(a, _)| *a == Action::Unsteer));
    }

    /// A clean teardown does release.
    #[test]
    fn a_clean_teardown_releases_resources() {
        let mut r = Recorder::default();
        let out = execute(
            &[Action::Unsteer, Action::Kill, Action::ReleaseResources],
            &mut r,
        );
        assert_eq!(r.calls, vec!["unsteer", "kill", "release"]);
        assert!(!out.resources_leaked);
        assert!(out.ok());
    }

    /// A release that fails on its own is a failure but not a leak: we
    /// had the right to release, the write just did not land.
    #[test]
    fn a_failed_release_is_reported_without_claiming_a_leak() {
        let mut r = Recorder {
            fail_release: true,
            ..Default::default()
        };
        let out = execute(&[Action::Kill, Action::ReleaseResources], &mut r);
        assert!(!out.resources_leaked);
        assert!(out
            .failures
            .iter()
            .any(|(a, _)| *a == Action::ReleaseResources));
    }

    // ---- Invariant 3: no action fails silently ----

    #[test]
    fn a_failed_spawn_reports_an_event_the_supervisor_understands() {
        let mut r = Recorder {
            fail_spawn: true,
            ..Default::default()
        };
        let out = execute(&[Action::Spawn], &mut r);
        assert_eq!(out.events, vec![Event::SpawnFailed]);
        assert!(out.failures.iter().any(|(a, _)| *a == Action::Spawn));
    }

    #[test]
    fn a_successful_spawn_reports_spawned() {
        let mut r = Recorder::default();
        let out = execute(&[Action::Spawn], &mut r);
        assert_eq!(out.events, vec![Event::Spawned]);
        assert!(out.ok());
    }

    /// Steering that could not be installed must say so, not report
    /// success — the supervisor gates `Steered` on this acknowledgement
    /// precisely so a failed MCAM install cannot look like a steered
    /// dataplane.
    #[test]
    fn a_failed_steer_reports_steer_failed_not_steered() {
        let mut r = Recorder {
            fail_steer: true,
            ..Default::default()
        };
        let out = execute(&[Action::Steer], &mut r);
        assert_eq!(
            out.events,
            vec![Event::SteerFailed {
                rules_remain: false
            }]
        );
        assert!(!out.events.contains(&Event::Steered));
    }

    #[test]
    fn a_successful_steer_reports_steered() {
        let mut r = Recorder::default();
        let out = execute(&[Action::Steer], &mut r);
        assert_eq!(out.events, vec![Event::Steered]);
    }

    /// A reconcile against a target that asks for nothing is a success
    /// that moves traffic the OTHER way, and the acknowledgement has to
    /// say which way.
    ///
    /// `Event::Steered` here would report an offload carrying traffic
    /// the reconcile had just stopped carrying — and would set
    /// `steered`, withholding the VF for rules that are no longer
    /// there. The seam is the only place the distinction can be made:
    /// by the time the supervisor sees an event, the outcome is a word.
    #[test]
    fn a_reconcile_to_an_empty_target_reports_nothing_to_steer() {
        for action in [Action::Steer, Action::RestoreSteer] {
            let mut r = Recorder {
                empty_target: true,
                ..Default::default()
            };
            let out = execute(&[action], &mut r);
            assert_eq!(out.events, vec![Event::NothingToSteer], "{action:?}");
            assert!(
                !out.events.contains(&Event::Steered),
                "{action:?}: nothing was steered"
            );
            assert!(
                out.ok(),
                "{action:?}: a reconcile that succeeded is not a failure"
            );
        }
    }

    /// A deterministic pipeline failure must not be left for the phase
    /// timeout to notice two minutes later.
    #[test]
    fn a_failed_attach_reports_convergence_failed_immediately() {
        let mut r = Recorder {
            fail_attach: true,
            ..Default::default()
        };
        let out = execute(&[Action::AttachDevices, Action::StartResync], &mut r);
        assert!(out.events.contains(&Event::ConvergenceFailed));
        // The batch still completes; the supervisor decides what the
        // events mean, not this loop.
        assert_eq!(r.calls, vec!["attach", "resync"]);
    }

    /// A lost API is reported as what it is. Both steps are recorded —
    /// the journal is where a starved restart gets reconstructed — but
    /// neither is `ConvergenceFailed`, which is what cycled the process.
    #[test]
    fn a_lost_api_reports_an_interruption_not_a_failure() {
        let mut r = Recorder {
            lose_api_on_attach: true,
            ..Default::default()
        };
        let out = execute(&[Action::AttachDevices, Action::StartResync], &mut r);
        assert_eq!(
            out.events,
            vec![
                Event::ConvergenceInterrupted {
                    step: ConvergenceStep::Attach
                },
                Event::ConvergenceInterrupted {
                    step: ConvergenceStep::Resync
                },
            ]
        );
        assert_eq!(out.failures.len(), 2, "{:?}", out.failures);
        assert!(
            out.failures[0].1.contains("not torn down"),
            "the journal line must say what happens next: {}",
            out.failures[0].1
        );
    }

    #[test]
    fn a_failed_resync_reports_convergence_failed() {
        let mut r = Recorder {
            fail_resync: true,
            ..Default::default()
        };
        let out = execute(&[Action::StartResync], &mut r);
        assert_eq!(out.events, vec![Event::ConvergenceFailed]);
    }

    #[test]
    fn a_failed_verify_start_reports_convergence_failed() {
        let mut r = Recorder {
            fail_verify: true,
            ..Default::default()
        };
        let out = execute(&[Action::StartVerify], &mut r);
        assert_eq!(out.events, vec![Event::ConvergenceFailed]);
    }

    /// Actions with nothing to report stay silent, so the supervisor is
    /// not fed events that did not happen.
    #[test]
    fn actions_with_no_outcome_emit_no_events() {
        let mut r = Recorder::default();
        let out = execute(
            &[
                Action::AbortConvergence,
                Action::ArmBackoff(Duration::from_secs(1)),
                Action::AttachDevices,
                Action::StartResync,
                Action::StartVerify,
                Action::Kill,
            ],
            &mut r,
        );
        assert!(out.events.is_empty(), "{:?}", out.events);
        assert!(out.ok());
    }

    #[test]
    fn an_empty_batch_does_nothing() {
        let mut r = Recorder::default();
        let out = execute(&[], &mut r);
        assert!(r.calls.is_empty());
        assert_eq!(out, Outcome::default());
    }

    // ---- The two halves composed ----
    //
    // Each half is tested in isolation above and in supervisor.rs. What
    // neither can catch alone is a mistake in the seam: an event the
    // executor produces that the supervisor mishandles, or a batch whose
    // follow-up events drive the wrong next batch. These drive both
    // together, feeding executor output back in as supervisor input.

    use crate::supervisor::{State, Supervisor};

    /// Apply one event, execute what it asks for, and feed the resulting
    /// events back until the system settles.
    fn step(sup: &mut Supervisor, r: &mut Recorder, event: Event) {
        let mut pending = vec![event];
        // Bounded: a seam that will not settle is itself the bug, and an
        // unbounded loop would hang the suite instead of reporting it.
        for _ in 0..16 {
            if pending.is_empty() {
                return;
            }
            let mut next = Vec::new();
            for e in pending.drain(..) {
                let actions = sup.on(e);
                next.extend(execute(&actions, r).events);
            }
            pending = next;
        }
        panic!("the supervisor/executor seam did not settle");
    }

    fn bring_up_steered(sup: &mut Supervisor, r: &mut Recorder) {
        step(sup, r, Event::StartRequested);
        step(sup, r, Event::ApiUp);
        step(sup, r, Event::SyncComplete);
        step(sup, r, Event::VerifyPassed);
        // First attach does not steer itself — that is the operator's
        // canary lever. Do it explicitly.
        step(sup, r, Event::Steered);
        assert_eq!(sup.state(), State::Steered);
        assert!(sup.is_steered());
    }

    #[test]
    fn a_crash_while_steered_unsteers_first_then_restarts() {
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();
        bring_up_steered(&mut sup, &mut r);
        r.calls.clear();

        step(&mut sup, &mut r, Event::ProcessExited { status: None });

        assert_eq!(
            r.calls.first(),
            Some(&"unsteer"),
            "steering must come down before anything else: {:?}",
            r.calls
        );
        assert!(r.calls.contains(&"kill"));
        assert!(r.calls.contains(&"backoff"));
        assert!(!sup.is_steered());
        assert_eq!(sup.state(), State::Backoff);
        // Crucially: no resource release on a crash we intend to recover
        // from.
        assert!(!r.calls.contains(&"release"), "{:?}", r.calls);
    }

    /// The full recovery, end to end: crash while steered → restart →
    /// resync → verify → steering restored, and in that order.
    #[test]
    fn recovery_restores_steering_only_after_a_verified_resync() {
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();
        bring_up_steered(&mut sup, &mut r);

        step(&mut sup, &mut r, Event::ProcessExited { status: None });
        r.calls.clear();

        step(&mut sup, &mut r, Event::BackoffElapsed);
        step(&mut sup, &mut r, Event::ApiUp);
        step(&mut sup, &mut r, Event::SyncComplete);
        step(&mut sup, &mut r, Event::VerifyPassed);

        // The order of the recovery is the invariant: attach, then
        // routes, then verify, and only then traffic.
        let pos = |name: &str| r.calls.iter().position(|c| *c == name);
        let (attach, resync, verify, steer) = (
            pos("attach").expect("attached"),
            pos("resync").expect("resynced"),
            pos("verify").expect("verified"),
            pos("steer").expect("steered"),
        );
        assert!(attach < resync, "devices before routes: {:?}", r.calls);
        assert!(resync < verify, "routes before verification: {:?}", r.calls);
        assert!(
            verify < steer,
            "traffic must not be diverted before the FIB is verified: {:?}",
            r.calls
        );
        assert_eq!(sup.state(), State::Steered);
        assert!(sup.is_steered());
    }

    /// Adoption composed: a surviving steered VPP is resynced and
    /// verified with traffic still flowing, and `unsteer` is never
    /// called.
    #[test]
    fn adoption_never_unsteers_a_forwarding_dataplane() {
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();

        step(&mut sup, &mut r, Event::Adopted { steered: true });
        step(&mut sup, &mut r, Event::SyncComplete);
        step(&mut sup, &mut r, Event::VerifyPassed);

        assert!(
            !r.calls.contains(&"unsteer"),
            "tearing steering down to rebuild it is the outage adoption avoids: {:?}",
            r.calls
        );
        assert!(!r.calls.contains(&"spawn"), "{:?}", r.calls);
        assert_eq!(sup.state(), State::Steered);
    }

    /// A failed steer during recovery must leave the system verified but
    /// NOT steered, and must not restart the process — the dataplane is
    /// healthy, so cycling it would trade an idle forwarder for an
    /// outage.
    #[test]
    fn a_failed_steer_during_recovery_does_not_cycle_the_process() {
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();
        bring_up_steered(&mut sup, &mut r);
        step(&mut sup, &mut r, Event::ProcessExited { status: None });
        step(&mut sup, &mut r, Event::BackoffElapsed);
        step(&mut sup, &mut r, Event::ApiUp);
        step(&mut sup, &mut r, Event::SyncComplete);

        r.fail_steer = true;
        r.calls.clear();
        step(&mut sup, &mut r, Event::VerifyPassed);

        assert!(
            r.calls.contains(&"steer"),
            "it was attempted: {:?}",
            r.calls
        );
        assert_eq!(sup.state(), State::Ready, "verified but not steered");
        assert!(!sup.is_steered());
        assert!(
            !r.calls.contains(&"kill"),
            "a healthy dataplane must not be cycled for a steering failure: {:?}",
            r.calls
        );
    }

    /// A spawn that fails must land in backoff and retry, not stall —
    /// this is the seam that made `SpawnFailed` necessary.
    #[test]
    fn a_failed_spawn_reaches_backoff_through_the_seam() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            fail_spawn: true,
            ..Default::default()
        };

        step(&mut sup, &mut r, Event::StartRequested);
        assert_eq!(sup.state(), State::Backoff, "{:?}", r.calls);
        assert!(r.calls.contains(&"backoff"));
        assert!(sup.may_restart());

        // And the retry actually runs.
        r.fail_spawn = false;
        r.calls.clear();
        step(&mut sup, &mut r, Event::BackoffElapsed);
        assert_eq!(r.calls, vec!["spawn"]);
        assert_eq!(sup.state(), State::Starting);
    }

    /// A deterministic attach failure reaches backoff immediately rather
    /// than waiting out the convergence budget.
    #[test]
    fn a_failed_attach_reaches_backoff_without_waiting_for_the_timeout() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            fail_attach: true,
            ..Default::default()
        };

        step(&mut sup, &mut r, Event::StartRequested);
        step(&mut sup, &mut r, Event::ApiUp);

        assert_eq!(sup.state(), State::Backoff, "{:?}", r.calls);
        assert!(
            r.calls.contains(&"abort"),
            "the half-started convergence must be told to stop: {:?}",
            r.calls
        );
        assert!(
            !sup.may_restart(),
            "and the restart waits for it to confirm"
        );
        step(&mut sup, &mut r, Event::ConvergenceStopped);
        assert!(sup.may_restart());
    }

    /// The seam for a lost API: the supervisor holds, and nothing in the
    /// batch reaches the process or the NIC. The incident path from this
    /// same batch was unsteer (had it been steered), abort, kill, backoff.
    #[test]
    fn a_lost_api_at_attach_holds_the_process_through_the_seam() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            lose_api_on_attach: true,
            ..Default::default()
        };

        step(&mut sup, &mut r, Event::Adopted { steered: true });

        assert_eq!(r.calls, vec!["attach", "resync"]);
        assert_eq!(sup.state(), State::AdoptedResyncing);
        assert!(sup.is_steered());
        assert_eq!(sup.failures(), 0);

        // VPP answers again: the pipeline resumes from the attach.
        r.lose_api_on_attach = false;
        r.calls.clear();
        step(&mut sup, &mut r, Event::ApiRestored);
        assert_eq!(r.calls, vec!["attach", "resync"]);
        step(&mut sup, &mut r, Event::SyncComplete);
        step(&mut sup, &mut r, Event::VerifyPassed);
        assert_eq!(sup.state(), State::Steered);
        assert!(!r.calls.contains(&"unsteer"), "{:?}", r.calls);
        assert!(!r.calls.contains(&"kill"), "{:?}", r.calls);
    }

    /// The cross-batch hole. A failed `Unsteer` used to be forgotten
    /// when `execute` returned, *and* the supervisor cleared `steered`
    /// optimistically — so a later `StopRequested` emitted no `Unsteer`
    /// at all and its fresh, clean batch released a VF that MCAM was
    /// still pointing traffic at.
    #[test]
    fn a_failed_unsteer_still_withholds_the_vf_in_a_later_batch() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            fail_unsteer: true,
            ..Default::default()
        };
        bring_up_steered(&mut sup, &mut r);

        // Crash while steered. The unsteer fails.
        step(&mut sup, &mut r, Event::ProcessExited { status: None });
        assert!(
            sup.is_steered(),
            "a failed unsteer must NOT be recorded as unsteered"
        );

        // Now a clean stop, in a brand-new batch.
        r.calls.clear();
        let actions = sup.on(Event::StopRequested);
        assert!(
            actions.contains(&Action::Unsteer),
            "the retry must be attempted because we still believe we steer: {actions:?}"
        );
        let out = execute(&actions, &mut r);
        assert!(
            !r.calls.contains(&"release"),
            "the VF is still receiving diverted traffic: {:?}",
            r.calls
        );
        assert!(out.resources_leaked);
    }

    /// The same path when the unsteer eventually succeeds: the VF is
    /// then genuinely ours to release.
    #[test]
    fn an_unsteer_that_succeeds_on_retry_permits_release() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            fail_unsteer: true,
            ..Default::default()
        };
        bring_up_steered(&mut sup, &mut r);
        step(&mut sup, &mut r, Event::ProcessExited { status: None });
        assert!(sup.is_steered());

        r.fail_unsteer = false;
        r.calls.clear();
        let actions = sup.on(Event::StopRequested);
        let out = execute(&actions, &mut r);
        assert_eq!(r.calls, vec!["unsteer", "kill", "release"]);
        assert!(out.ok());
        // Feeding the ack back settles the belief.
        for e in out.events {
            sup.on(e);
        }
        assert!(!sup.is_steered());
    }

    /// A process that survived termination must not be joined by a
    /// second one. `ArmBackoff` alone would let `BackoffElapsed` spawn
    /// another VPP onto the same API socket and VF.
    #[test]
    fn a_process_that_survives_kill_blocks_the_restart() {
        let mut sup = Supervisor::new();
        let mut r = Recorder {
            kill_disposition: Some(Disposition::MustLeak),
            ..Default::default()
        };
        step(&mut sup, &mut r, Event::StartRequested);
        step(&mut sup, &mut r, Event::Wedged);

        assert_eq!(sup.state(), State::Backoff);
        assert!(sup.is_undead(), "the old process may still be alive");
        assert!(
            !sup.may_restart(),
            "a second VPP on the same VF is worse than staying down"
        );

        // The pidfd eventually reports the exit; only then may we retry.
        sup.on(Event::ProcessExited { status: None });
        assert!(!sup.is_undead());
        assert!(sup.may_restart());
        r.calls.clear();
        r.kill_disposition = None;
        step(&mut sup, &mut r, Event::BackoffElapsed);
        assert_eq!(r.calls, vec!["spawn"]);
    }

    /// A clean stop releases resources; a stop whose teardown fails does
    /// not. This is the invariant-2 path through the seam.
    #[test]
    fn a_clean_stop_releases_but_a_failed_teardown_leaks() {
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();
        bring_up_steered(&mut sup, &mut r);
        r.calls.clear();

        let actions = sup.on(Event::StopRequested);
        let out = execute(&actions, &mut r);
        assert_eq!(r.calls, vec!["unsteer", "kill", "release"]);
        assert!(out.ok());
        assert_eq!(sup.state(), State::Stopped);

        // Same stop, but the process will not die.
        let mut sup = Supervisor::new();
        let mut r = Recorder::default();
        bring_up_steered(&mut sup, &mut r);
        r.calls.clear();
        r.kill_disposition = Some(Disposition::MustLeak);

        let actions = sup.on(Event::StopRequested);
        let out = execute(&actions, &mut r);
        assert!(!r.calls.contains(&"release"), "{:?}", r.calls);
        assert!(out.resources_leaked);
    }
}
