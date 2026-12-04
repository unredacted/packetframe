//! What the integrity check *says*, and how an operator reads it.
//!
//! The comparison itself lives in [`crate::fib::integrity`], which is
//! Linux-only because it shells out to `birdc`. Everything here is the
//! result and its rendering: plain data, no syscalls, **deliberately not
//! behind the platform gate** so it compiles and its tests run on the
//! macOS dev loop rather than only inside the qemu job. The same reason
//! `crates/cli/src/health.rs` is portable — a `#[cfg(target_os =
//! "linux")]` test is invisible to every host gate.
//!
//! ## Why this module exists at all
//!
//! The checker published an [`IntegritySnapshot`] every 300 s and
//! nothing read it: `RouteController::integrity_snapshot()` had no
//! caller anywhere in the tree. A successful comparison logs at
//! **debug**, and only above-threshold drift logs at warn — so at the
//! default `log-level info` a healthy check printed *nothing*, and the
//! only way to see the verdict was to raise the log level (which costs a
//! restart: the filter is built from `RUST_LOG` at process start) and
//! grep for `integrity check OK`.
//!
//! That mattered beyond tidiness. vpp-offload's steering gate and its
//! adopted-resync release both act on this comparison — a box whose
//! authority disagrees refuses to steer and defers indefinitely — so the
//! operator's pre-flight check for a rollout was log archaeology.
//!
//! ## Silence is not agreement
//!
//! The one rule this file follows, and the defect the vpp-offload
//! runbook had to work around: **"no check has completed yet" and "a
//! check completed and they agree" must not render identically.** They
//! lead somewhere completely different — one is a startup transient that
//! clears itself within an interval, the other is positive evidence a
//! rollout can proceed on — and an absent line was equally consistent
//! with the checker never having run, `birdc` failing every time, or the
//! log having rotated.
//!
//! Same care as [`crate::fib::integrity`]'s own rule about what it
//! republishes to the second tier: a partial run publishes nothing
//! rather than a mixed report. [`IntegrityPosture`] extends that rule to
//! the reader — a comparison is either from the most recent run or is
//! labelled as history, never presented as current because it happens to
//! be the newest thing in the struct.

use std::time::{Duration, Instant};

use packetframe_common::module::{HealthState, SubsystemHealth};

/// Stable subsystem name. Append-safe, rename-unsafe: `packetframe
/// status` and operator dashboards key on this string, exactly as the
/// `stats` counter indices are append-only once shipped.
pub const SUBSYS_FIB_INTEGRITY: &str = "fib-integrity";

/// Default interval between integrity checks. Slow enough to be
/// cheap, fast enough that a drift window of "up to 5 minutes"
/// is acceptable.
///
/// Lives here rather than next to the checker so the health surface can
/// name the wait without a second copy of the number.
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(300);

/// How far the mirror is from the authority, and whether that cleared
/// the configured warn threshold.
///
/// One struct rather than a bare fraction plus a threshold the reader
/// re-applies: `above` is recorded by the same branch that decides
/// whether to emit the warn log, so the log and the health line cannot
/// disagree about the verdict. Same discipline as vpp-offload's
/// `FibSync::from_outcome` deferring to `VerifyOutcome::passed`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Drift {
    /// `|bird - mirror| / bird`, as a fraction.
    pub fraction: f64,
    /// The threshold in force for the run that produced `fraction`.
    pub threshold: f64,
    pub above: bool,
}

/// One completed comparison: **both counts from the same run**.
///
/// The counts are not stored separately on the snapshot any more, and
/// that is the point. They used to be, and they were sticky — a failed
/// `birdc` or a failed `mirror_counts` left the previous run's number in
/// place — so a drift fraction could be computed from one fresh number
/// and one five minutes old. That is tolerable for a log line nobody
/// gates on and wrong for a surface an operator reads before a rollout.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Comparison {
    /// When the run that produced it recorded its result. Shared with
    /// [`IntegritySnapshot::last_run`] for that same run, which is what
    /// lets a reader tell a current comparison from a retained one.
    pub at: Instant,
    pub authority_prefixes: usize,
    pub packetframe_prefixes: usize,
    /// `None` when bird reported zero prefixes, where a fraction of the
    /// authority's count is undefined. Not "no drift" — see
    /// [`IntegrityPosture::subsystem_health`], which reports a zero
    /// authority as its own condition.
    pub drift: Option<Drift>,
}

/// The declared upstreams' load as one readable check found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamsReading {
    /// When the first of the readings began.
    pub at: Instant,
    pub load: crate::fib::frr::UpstreamsLoad,
}

/// Snapshot of the most recent integrity-check result.
///
/// Three readers, asking different questions. The BmpStalled gate wants
/// `authority_established_peers` — "does bird still think there are peers to
/// hear from?" — before it calls a quiet feed a stall. The health
/// surface wants the comparison, via [`IntegrityPosture`]. The BGP
/// listener's GC hold wants `upstreams`: "has FRR finished learning its
/// table?". None reads a field another writes, which is why the
/// counts live inside [`Comparison`] rather than loose alongside the peer
/// count.
#[derive(Debug, Clone, Default)]
pub struct IntegritySnapshot {
    /// The most recent run, whether or not it produced a comparison.
    pub last_run: Option<Instant>,
    /// The most recent run that did. Retained across a failed run, so it
    /// can be older than `last_run`.
    pub last_comparison: Option<Comparison>,
    pub authority_established_peers: Option<usize>,
    /// Which daemon the checker is reading, for the rendering. `None`
    /// before any run.
    ///
    /// The row used to say "bird N prefixes" unconditionally, so a clean
    /// FRR attestation looked as though the daemon had queried a bird
    /// installation that may not exist — and pointed an operator at the
    /// wrong RIB when diagnosing a mismatch (review finding, PR #232).
    pub authority: Option<&'static str>,
    /// Why the authority has DISQUALIFIED the mirror, independent of the
    /// counts.
    ///
    /// Only the FRR authority sets it. Without it, a tick whose counts
    /// agreed recorded a clean comparison and no error, so `fib-integrity`
    /// reported a converged authority while `TableCompleteness` held
    /// `Ineligible` and the second tier refused every steer — with the
    /// concrete reason nowhere on the box (review finding, PR #232).
    /// Not an `error`: nothing failed to be read, and the remedy is in
    /// the operator's BGP configuration rather than in this checker.
    pub revoked: Option<packetframe_common::fib::Revocation>,
    /// When the most recent readable check found declared upstreams still
    /// loading and nothing else wrong
    /// (`packetframe_common::fib::TableCompleteness::loading_only`), or
    /// `None`. Only the FRR authority sets it.
    ///
    /// The row's one way to tell that revocation from the rest. Both read
    /// as `Ineligible`, but vpp-offload's seeded fresh door lets a fresh
    /// VPP over a whole route-ledger seed steer through this one, so a row
    /// saying "a steer would be refused" over it predicted a refusal the
    /// gate does not make.
    pub loading_at: Option<Instant>,
    /// Why the most recent run could not complete. Cleared at the start
    /// of every run, so it always describes `last_run` and never an
    /// older one.
    pub last_error: Option<String>,
    /// The declared upstreams' load at the most recent check that could
    /// read it. Only the FRR authority sets it. Retained across a check
    /// whose upstream reads failed, like `last_comparison`, so its `at`
    /// can be older than `last_run`: the reader ages it.
    pub upstreams: Option<UpstreamsReading>,
}

/// A comparison as the health surface reads it: aged, and knowing
/// whether it came from the most recent run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Sample {
    /// When the comparison was recorded, and when it was read. Both,
    /// rather than a precomputed age, because [`Self::gate_verdict`]
    /// needs to hand the real decision function the same two instants
    /// it would get in production. `age` is derived from them so the
    /// two cannot disagree.
    pub at: Instant,
    pub observed_at: Instant,
    pub authority_prefixes: usize,
    pub packetframe_prefixes: usize,
    pub drift: Option<Drift>,
    /// This comparison is the most recent run's own result, rather than
    /// one retained across a run that failed. A retained sample is
    /// history and must be labelled as such.
    pub current: bool,
}

impl Sample {
    pub fn age(&self) -> Duration {
        self.observed_at.saturating_duration_since(self.at)
    }

    /// The comparison as the second tier's steering gate receives it.
    ///
    /// Field-for-field what [`crate::fib::integrity::IntegrityChecker`]
    /// publishes to `TableCompleteness` in the same breath that it
    /// records the comparison — same counts, same `at`. Reconstructed
    /// rather than read back off the handle because the handle is
    /// `None` in every single-module deployment, and this row has to
    /// work there too.
    fn report(&self) -> packetframe_common::fib::CompletenessReport {
        packetframe_common::fib::CompletenessReport {
            authority_routes: self.authority_prefixes as u64,
            mirror_routes: self.packetframe_prefixes as u64,
            unsourced_routes: 0,
            at: self.at,
        }
    }

    /// What a steering gate would decide from this comparison —
    /// obtained by **calling the decision function**, not by
    /// reimplementing its rules.
    ///
    /// This surface exists to predict the gate, so any rule restated
    /// here is a rule that can drift out from under it. It already did,
    /// twice, and both were caught in review rather than by a test:
    /// staleness was not considered at all, and the drift comparison
    /// used the checker's configurable **warn** threshold with a `>=`
    /// where the gate uses its own fixed `STEER_MAX_DRIFT` with a `<=`.
    /// The boundary was the visible symptom; the real defect was that
    /// two different thresholds were being passed off as one, so any
    /// operator who tuned `drift-warn-fraction` away from the default
    /// got a row that advertised a rollout across a whole range the
    /// gate refuses.
    /// `revoked` is the authority's standing disqualification, and it
    /// is an ARGUMENT rather than something this reconstructs, for the
    /// same reason the thresholds are not restated above: the gate
    /// reads it, so a predictor that did not would predict the wrong
    /// thing. It did, briefly, and the rig printed the result in one
    /// line — "Steering is refused while this holds" immediately
    /// followed by "would permit a steer — this is the positive
    /// evidence a rollout needs" (2026-09-22). An operator reading the
    /// second half would have proceeded.
    ///
    /// Ordered exactly as `TableCompleteness::latest_verdict` orders
    /// it: a revocation outranks the counts, whatever they say.
    pub fn gate_verdict(
        &self,
        revoked: Option<&packetframe_common::fib::Revocation>,
    ) -> packetframe_common::fib::Completeness {
        if let Some(r) = revoked {
            return packetframe_common::fib::Completeness::Ineligible(r.clone());
        }
        packetframe_common::fib::assess(
            Some(self.report()),
            self.observed_at,
            packetframe_common::fib::STEER_MAX_DRIFT,
            packetframe_common::fib::STEER_MAX_REPORT_AGE,
        )
    }
}

/// The integrity check's standing, as `packetframe status` reports it.
///
/// Three arms because there are three genuinely different answers, and
/// the first two must never print the same line.
#[derive(Debug, Clone, PartialEq)]
pub enum IntegrityPosture {
    /// `integrity-authority none`: the operator declared this box has no
    /// local authority for the mirror (it is fed from a route source
    /// elsewhere), so no comparison runs. Informational, not an alarm —
    /// the checker is not broken, it is correctly not guessing. The
    /// second tier treats the mirror as unattested, which is why
    /// `require-table-complete on` is refused alongside this at load.
    NoAuthority,
    /// The checker is running and no check has finished yet. **Not
    /// agreement** — nothing has compared bird against the mirror.
    AwaitingFirstCheck,
    /// At least one check has run. Composed rather than matched: a run
    /// can produce a comparison, an error, or both (the route counts
    /// succeed while `birdc show protocols` fails), and each fact is
    /// reported on its own.
    Checked {
        /// Age of the most recent run.
        run_age: Duration,
        /// The most recent completed comparison, if any has ever
        /// completed.
        sample: Option<Sample>,
        /// Why the most recent run could not complete.
        error: Option<String>,
        /// Which daemon answered, for the wording.
        authority: Option<&'static str>,
        /// Why the mirror is disqualified regardless of the counts.
        ///
        /// The typed value, not a rendered string: `gate_verdict` needs
        /// it to predict the gate correctly, and a message cannot be
        /// turned back into the verdict it describes.
        revoked: Option<packetframe_common::fib::Revocation>,
        /// `revoked` is upstreams still loading and nothing else, read
        /// within `STEER_MAX_REPORT_AGE`: the window vpp-offload's seeded
        /// fresh door ages the same reading by.
        loading_only: bool,
    },
    /// The snapshot was being written at the instant status sampled it.
    ///
    /// The write happens once per interval and holds the lock for a
    /// handful of field assignments, so this is vanishingly rare — but a
    /// contended lock is a condition that *can* occur, and the two
    /// alternatives were both worse: a blocking read panics if this is
    /// ever called from an async context, and rendering it as
    /// [`Self::AwaitingFirstCheck`] would be the exact silence-as-a-state
    /// confusion this file exists to prevent.
    Unread,
}

impl IntegrityPosture {
    /// Read a snapshot. `now` is a parameter so the ages are testable.
    pub fn observe(snap: &IntegritySnapshot, now: Instant) -> Self {
        let Some(last_run) = snap.last_run else {
            // `last_run` is stamped by every run before anything else it
            // records, so its absence is the one unambiguous "nothing has
            // happened yet".
            return Self::AwaitingFirstCheck;
        };
        Self::Checked {
            run_age: now.saturating_duration_since(last_run),
            sample: snap.last_comparison.map(|c| Sample {
                at: c.at,
                observed_at: now,
                authority_prefixes: c.authority_prefixes,
                packetframe_prefixes: c.packetframe_prefixes,
                drift: c.drift,
                // Instant equality, not an age comparison: the checker
                // stamps one `Instant` per run and writes it to both
                // fields, so this is exact rather than a tolerance.
                current: c.at == last_run,
            }),
            error: snap.last_error.clone(),
            authority: snap.authority,
            revoked: snap.revoked.clone(),
            loading_only: snap.revoked.is_some()
                && snap.loading_at.is_some_and(|at| {
                    now.saturating_duration_since(at)
                        <= packetframe_common::fib::STEER_MAX_REPORT_AGE
                }),
        }
    }

    /// The row `packetframe status` prints.
    pub fn subsystem_health(&self) -> SubsystemHealth {
        let (state, message) = match self {
            // Healthy: a stated deployment fact, not a fault. The box's
            // routes come from a source elsewhere, so nothing local can
            // attest the mirror; the runbook says what that means for a
            // second tier.
            Self::NoAuthority => (
                HealthState::Healthy,
                "no authority configured; completeness not checked".to_string(),
            ),
            // Healthy: forwarding does not depend on this, and a box that
            // has not reached its first interval is not impaired. It must
            // still never read like agreement.
            Self::AwaitingFirstCheck => (
                HealthState::Healthy,
                format!(
                    "no comparison yet; the first is due within {}s",
                    DEFAULT_INTERVAL.as_secs()
                ),
            ),
            Self::Unread => (
                HealthState::Degraded,
                "snapshot busy while sampled; clears at the next poll".to_string(),
            ),
            Self::Checked {
                run_age,
                sample,
                error,
                authority,
                revoked,
                loading_only,
            } => Self::checked_health(
                *run_age,
                sample.as_ref(),
                error.as_deref(),
                *authority,
                revoked.as_ref(),
                *loading_only,
            ),
        };
        SubsystemHealth {
            name: SUBSYS_FIB_INTEGRITY.into(),
            state,
            message: Some(message),
            last_success_age_seconds: self.last_success_age(),
        }
    }

    /// Age of the last **completed comparison**, which is the only thing
    /// here that is a success. A run that could not compare is not one,
    /// and reporting its age would read as freshness on a dashboard.
    fn last_success_age(&self) -> Option<u64> {
        match self {
            Self::Checked { sample, .. } => sample.map(|s| s.age().as_secs()),
            Self::NoAuthority | Self::AwaitingFirstCheck | Self::Unread => None,
        }
    }

    /// The composed form: the verdict, then whatever the most recent run
    /// could not do. Clauses rather than a match over combinations —
    /// vpp-offload's `steering_health` arrived at the same shape after a
    /// review finding that ordering arms hid whichever fact came second.
    fn checked_health(
        run_age: Duration,
        sample: Option<&Sample>,
        error: Option<&str>,
        authority: Option<&'static str>,
        revoked: Option<&packetframe_common::fib::Revocation>,
        loading_only: bool,
    ) -> (HealthState, String) {
        use crate::health_text::{age, brief};
        let mut state = HealthState::Healthy;
        let mut clauses: Vec<String> = Vec::new();

        // FIRST, because it overrides the verdict below rather than
        // qualifying it: the counts can agree perfectly while the mirror
        // is ineligible, and a row that led with them would describe an
        // authority that is refusing every steer.
        //
        // Upstreams still loading is the one revocation a steer can pass:
        // vpp-offload's seeded fresh door lets a fresh VPP over a whole
        // route-ledger seed through it. "Would be refused" there predicted
        // a refusal the gate does not make, so it gets its own words.
        if let Some(r) = revoked {
            state = state.worse_of(HealthState::Degraded);
            clauses.push(if loading_only {
                format!(
                    "upstreams loading: {}; a steer waits unless a fresh VPP takes the \
                     seeded door",
                    brief(r.describe())
                )
            } else {
                format!(
                    "DISQUALIFIED: {}; a steer would be refused until a clean check agrees",
                    brief(r.describe())
                )
            });
        }

        match sample {
            Some(s) => {
                // A retained comparison is history: said before the
                // numbers, so they are never read as current.
                let (verdict_state, verdict) = Self::verdict(s, authority, revoked);
                state = state.worse_of(verdict_state);
                clauses.push(if s.current {
                    verdict
                } else {
                    format!("previous comparison: {verdict}")
                });
            }
            None => {
                state = state.worse_of(HealthState::Degraded);
                clauses.push("no comparison has completed".to_string());
            }
        }

        if let Some(e) = error {
            state = state.worse_of(HealthState::Degraded);
            // Whether the numbers above are current is the question: a
            // run that compared fine and then failed leaves them current;
            // a run that failed outright leaves the previous ones.
            clauses.push(match sample {
                Some(s) if s.current => format!("same run also failed: {e}"),
                _ => format!("last check ({} ago) failed: {e}", age(run_age.as_secs())),
            });
        } else if sample.is_none() {
            // Unreachable from the checker, which records an error on
            // every path that produces no comparison. Stated rather than
            // asserted: a surface that panics is worse than one that says
            // it does not understand what it read.
            clauses.push("and no error recorded (malformed snapshot)".to_string());
        }

        (state, clauses.join("; "))
    }

    /// The comparison itself, without regard to what else the run did.
    ///
    /// **Two facts, from two authorities, and neither speaks for the
    /// other.** They were one fact once, and that was the bug:
    ///
    /// - The **drift-catch diagnostic** is fast-path's own alarm,
    ///   measured against the `drift-warn-fraction` the run applied.
    ///   Configurable, and nothing outside this module acts on it.
    /// - The **rollout verdict** is what a second tier's steering gate
    ///   will decide, and it is obtained by calling
    ///   [`Sample::gate_verdict`] rather than by restating its rules.
    ///
    /// Conflating them let the row print "the positive evidence a
    /// rollout needs" from a threshold the gate does not use — exactly
    /// at the boundary where the two comparisons differ (`>=` here,
    /// `<=` there), and across the entire range between them for any
    /// operator who had tuned the warn fraction (review finding).
    fn verdict(
        s: &Sample,
        authority: Option<&'static str>,
        revoked: Option<&packetframe_common::fib::Revocation>,
    ) -> (HealthState, String) {
        use packetframe_common::fib::Completeness;
        let mut state = HealthState::Healthy;
        let mut m = format!(
            "{} {}, mirror {}",
            authority.unwrap_or("authority"),
            s.authority_prefixes,
            s.packetframe_prefixes
        );

        let gate = s.gate_verdict(revoked);

        // The drift percentage only when it is a drift. When the
        // authority is at fault (it holds far fewer than the mirror, or
        // none) `|bird - mirror| / bird` is the 6.8-million-percent
        // figure the domain code decided not to print; the refusal below
        // names the mismatch instead.
        if gate.authority_is_at_fault() {
            state = state.worse_of(HealthState::Degraded);
        } else if let Some(d) = s.drift {
            m.push_str(&format!(", drift {:.3}%", d.fraction * 100.0));
            if d.above {
                state = state.worse_of(HealthState::Degraded);
                m.push_str(&format!(" (warn at {:.3}%)", d.threshold * 100.0));
            }
        }

        // SUBJUNCTIVE: this predicts what a steer WOULD do from this
        // comparison, whether or not a gate consults it on this box. A
        // revocation already said so above.
        if gate.permits_steering() {
            if state != HealthState::Healthy {
                m.push_str("; a steer would still be permitted");
            }
        } else {
            state = state.worse_of(HealthState::Degraded);
            let why = match &gate {
                Completeness::Ineligible(_) => None,
                Completeness::Incomplete { drift, .. } => Some(format!(
                    "mirror {:.2}% short, probably still loading",
                    drift * 100.0
                )),
                Completeness::AuthorityMismatch { .. } => Some(
                    "the authority is not this mirror's feed; check `integrity-authority`, or \
                     set `require-table-complete off` and restart"
                        .to_string(),
                ),
                Completeness::Stale { .. } => Some("the comparison is too old".to_string()),
                Completeness::Unknown { why } => Some((*why).to_string()),
                Completeness::Converged { .. } => None,
            };
            if let Some(why) = why {
                m.push_str(&format!("; a steer would be refused: {why}"));
            }
        }
        (state, m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    fn drift(fraction: f64, threshold: f64) -> Option<Drift> {
        Some(Drift {
            fraction,
            threshold,
            above: fraction >= threshold,
        })
    }

    /// A snapshot as the checker leaves it after one clean run: the same
    /// `Instant` in `last_run` and in the comparison.
    fn clean_run(at: Instant, bird: usize, mirror: usize, d: Option<Drift>) -> IntegritySnapshot {
        IntegritySnapshot {
            last_run: Some(at),
            last_comparison: Some(Comparison {
                at,
                authority_prefixes: bird,
                packetframe_prefixes: mirror,
                drift: d,
            }),
            authority_established_peers: Some(2),
            last_error: None,
            authority: Some("bird"),
            revoked: None,
            upstreams: None,
            loading_at: None,
        }
    }

    #[test]
    fn no_check_yet_is_its_own_state() {
        let p = IntegrityPosture::observe(&IntegritySnapshot::default(), t0());
        assert_eq!(p, IntegrityPosture::AwaitingFirstCheck);
        let h = p.subsystem_health();
        assert_eq!(h.name, SUBSYS_FIB_INTEGRITY);
        // No comparison has happened, so there is no success to age.
        assert_eq!(h.last_success_age_seconds, None);
    }

    /// The defect the vpp-offload runbook worked around: an operator
    /// could not tell "nothing has checked" from "checked and they
    /// agree". Both are Healthy; they must not read the same.
    #[test]
    fn no_check_yet_does_not_render_like_agreement() {
        let waiting =
            IntegrityPosture::observe(&IntegritySnapshot::default(), t0()).subsystem_health();
        let at = t0();
        let agreeing = IntegrityPosture::observe(
            &clean_run(at, 1_272_306, 1_272_281, drift(0.0000196, 0.01)),
            at + Duration::from_secs(30),
        )
        .subsystem_health();

        assert_eq!(waiting.state, HealthState::Healthy);
        assert_eq!(agreeing.state, HealthState::Healthy);
        assert_ne!(waiting.message, agreeing.message);

        let waiting_msg = waiting.message.unwrap();
        assert!(waiting_msg.contains("no comparison yet"), "{waiting_msg}");
        assert!(waiting_msg.contains("300s"), "{waiting_msg}");
        // The freshness field is the other half of the distinction.
        assert_eq!(waiting.last_success_age_seconds, None);
        assert_eq!(agreeing.last_success_age_seconds, Some(30));

        let agreeing_msg = agreeing.message.unwrap();
        assert_eq!(agreeing_msg, "bird 1272306, mirror 1272281, drift 0.002%");
    }

    #[test]
    fn drift_above_threshold_degrades_and_names_both_numbers() {
        let at = t0();
        let h = IntegrityPosture::observe(
            &clean_run(at, 1_272_306, 1_100_000, drift(0.1354, 0.01)),
            at + Duration::from_secs(12),
        )
        .subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        let m = h.message.unwrap();
        assert!(m.contains("drift 13.540% (warn at 1.000%)"), "{m}");
        // Still a completed comparison, so it still has an age.
        assert_eq!(h.last_success_age_seconds, Some(12));
    }

    /// Drift exactly ON the threshold. The checker's warn fires at
    /// `>=` while the gate converges at `<=`, so this is the one drift
    /// where the diagnostic and the rollout verdict legitimately
    /// disagree — the row must report both rather than let the warn
    /// speak for the gate. Reported Degraded either way, but the text
    /// must not claim a refusal that will not happen.
    #[test]
    fn drift_exactly_on_the_threshold_does_not_claim_a_refusal() {
        use packetframe_common::fib::STEER_MAX_DRIFT;
        let at = t0();
        // bird=1000, mirror=990 → drift exactly 0.01.
        let snap = clean_run(at, 1000, 990, drift(STEER_MAX_DRIFT, STEER_MAX_DRIFT));
        let s = match IntegrityPosture::observe(&snap, at) {
            IntegrityPosture::Checked { sample, .. } => sample.expect("a comparison"),
            other => panic!("expected Checked, got {other:?}"),
        };
        // The gate permits at the boundary; the warn fires at it.
        assert!(s.gate_verdict(None).permits_steering());
        assert!(s.drift.unwrap().above);

        let m = IntegrityPosture::observe(&snap, at)
            .subsystem_health()
            .message
            .unwrap();
        assert!(m.contains("(warn at 1.000%)"), "{m}");
        assert!(
            m.contains("a steer would still be permitted"),
            "claimed a refusal the gate will not make: {m}"
        );
        assert!(!m.contains("would be refused"), "{m}");
    }

    /// A tuned `drift-warn-fraction` is the range version of the same
    /// defect, and the reason aligning the two comparison operators
    /// would not have been enough: at a 5% warn threshold, a 3% drift
    /// is "within" fast-path's alarm while the gate — which uses its
    /// own fixed `STEER_MAX_DRIFT` — refuses outright.
    #[test]
    fn a_tuned_warn_threshold_does_not_speak_for_the_gate() {
        let at = t0();
        let snap = clean_run(at, 1_000_000, 970_000, drift(0.03, 0.05));
        let h = IntegrityPosture::observe(&snap, at).subsystem_health();
        let m = h.message.clone().unwrap();
        assert!(m.contains("drift 3.000%") && !m.contains("warn at"), "{m}");
        assert!(m.contains("would be refused: mirror 3.00% short"), "{m}");
        assert_eq!(
            h.state,
            HealthState::Degraded,
            "the gate refuses, so the row cannot be healthy: {m}"
        );
    }

    /// The threshold travels with the comparison, so a non-default
    /// `drift_warn_fraction` is reported as the one actually applied
    /// rather than a constant re-read at render time.
    #[test]
    fn threshold_reported_is_the_one_the_run_applied() {
        let at = t0();
        let h = IntegrityPosture::observe(&clean_run(at, 1000, 995, drift(0.005, 0.05)), at)
            .subsystem_health();
        assert_eq!(h.state, HealthState::Healthy);
        assert!(!h.message.unwrap().contains("warn at"));
        let h = IntegrityPosture::observe(&clean_run(at, 1000, 940, drift(0.06, 0.05)), at)
            .subsystem_health();
        assert!(h.message.unwrap().contains("(warn at 5.000%)"));
    }

    /// `integrity-authority none` is informational, not an alarm, and
    /// says why so an operator does not read it as a broken checker.
    #[test]
    fn no_authority_is_healthy_and_explains_itself() {
        let h = IntegrityPosture::NoAuthority.subsystem_health();
        assert_eq!(
            h.state,
            HealthState::Healthy,
            "declaring no authority is a config fact, not a fault"
        );
        let m = h.message.unwrap();
        assert_eq!(m, "no authority configured; completeness not checked");
        // It must NOT print a comparison or a would-refuse verdict:
        // there is nothing to compare.
        assert!(!m.contains("would refuse"), "{m}");
        assert!(!m.contains("would permit"), "{m}");
    }

    /// The shadow's exact case: bird 19 prefixes against a 1.3M mirror.
    /// The `|bird-mirror|/bird` fraction is ~6.8 million percent, which
    /// the domain code decided not to print. The row must state the
    /// mismatch, not lead with that number.
    #[test]
    fn a_gross_mismatch_does_not_print_a_nonsense_percentage() {
        let at = t0();
        // A real drift was computed (bird != 0), yet the gate verdict is
        // AuthorityMismatch, so the percentage is the meaningless one.
        let d = drift((1_303_290.0 - 19.0) / 19.0, 0.01);
        let h = IntegrityPosture::observe(&clean_run(at, 19, 1_303_290, d), at).subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        let m = h.message.unwrap();
        assert!(
            m.contains("not this mirror's feed"),
            "a gross mismatch states itself: {m}"
        );
        assert!(
            !m.contains("6859") && !m.contains("685916"),
            "the 6.8-million-percent figure must not appear: {m}"
        );
        assert!(m.contains("would be refused"), "{m}");
    }

    /// The runbook's measured case: bird up, carrying 13 routes against
    /// a 1.3M mirror. Here the degenerate end of it — a bird with none.
    #[test]
    fn zero_authority_is_not_zero_drift() {
        let at = t0();
        let h =
            IntegrityPosture::observe(&clean_run(at, 0, 1_300_000, None), at).subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        let m = h.message.unwrap();
        assert!(
            m.contains("the authority reports zero routes"),
            "a zero authority is a mismatch, not a drift figure: {m}"
        );
        assert!(
            !m.contains("drift 0"),
            "a zero authority must not read as agreement: {m}"
        );
    }

    /// A comparison that has aged out is not evidence, however well the
    /// two counts agreed when it was taken. Without this the row printed
    /// "the positive evidence a rollout needs" indefinitely after the
    /// checker task stopped, because nothing recorded an error and no
    /// age fed the verdict.
    #[test]
    fn stale_sample_does_not_read_as_agreement() {
        let at = t0();
        let snap = clean_run(at, 1_272_306, 1_272_281, drift(0.0000196, 0.01));
        let stale = IntegrityPosture::observe(
            &snap,
            at + packetframe_common::fib::STEER_MAX_REPORT_AGE + Duration::from_secs(1),
        )
        .subsystem_health();
        assert_eq!(stale.state, HealthState::Degraded);
        let m = stale.message.unwrap();
        assert!(
            m.contains("would be refused: the comparison is too old"),
            "{m}"
        );
        // Still a real completed comparison, so its age is still
        // reported — that number is the whole diagnosis here.
        assert_eq!(
            stale.last_success_age_seconds,
            Some(packetframe_common::fib::STEER_MAX_REPORT_AGE.as_secs() + 1)
        );
    }

    /// The row and the gate must flip at the same instant. They read the
    /// same comparison — the checker publishes it to both — so a status
    /// surface that says "proceed" while `assess` says `Stale` is worse
    /// than no surface at all. Pinned to the consumer's own constant, so
    /// changing one side without the other fails here.
    #[test]
    fn freshness_window_matches_the_steering_gate() {
        use packetframe_common::fib::{
            assess, Completeness, CompletenessReport, STEER_MAX_DRIFT, STEER_MAX_REPORT_AGE,
        };
        let at = t0();
        // Drift far below either threshold, so age is the only variable.
        let snap = clean_run(at, 1_000_000, 1_000_000, drift(0.0, 0.01));
        let report = CompletenessReport {
            authority_routes: 1_000_000,
            mirror_routes: 1_000_000,
            unsourced_routes: 0,
            at,
        };
        for offset in [
            Duration::from_secs(0),
            STEER_MAX_REPORT_AGE - Duration::from_secs(1),
            STEER_MAX_REPORT_AGE,
            STEER_MAX_REPORT_AGE + Duration::from_secs(1),
            STEER_MAX_REPORT_AGE * 3,
        ] {
            let now = at + offset;
            let row_says_go = IntegrityPosture::observe(&snap, now)
                .subsystem_health()
                .state
                == HealthState::Healthy;
            let gate_says_go = matches!(
                assess(Some(report), now, STEER_MAX_DRIFT, STEER_MAX_REPORT_AGE),
                Completeness::Converged { .. }
            );
            assert_eq!(
                row_says_go, gate_says_go,
                "row and gate disagree at age {offset:?}: status healthy={row_says_go}, \
                 gate converged={gate_says_go}"
            );
        }
    }

    #[test]
    fn failed_check_with_no_history_says_there_is_no_verdict() {
        let at = t0();
        let snap = IntegritySnapshot {
            last_run: Some(at),
            last_comparison: None,
            authority_established_peers: None,
            last_error: Some("birdc show route count: spawn /usr/sbin/birdc: No such file".into()),
            authority: None,
            revoked: None,
            upstreams: None,
            loading_at: None,
        };
        let h = IntegrityPosture::observe(&snap, at + Duration::from_secs(4)).subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        assert_eq!(h.last_success_age_seconds, None);
        let m = h.message.unwrap();
        assert!(m.contains("no comparison has completed"), "{m}");
        assert!(m.contains("No such file"), "{m}");
    }

    /// A retained comparison must be labelled history. Presenting it as
    /// current is how an operator approves a rollout on a five-minute-old
    /// number from a checker that has since gone dark.
    #[test]
    fn retained_comparison_across_a_failed_run_is_labelled_history() {
        let compared_at = t0();
        let snap = IntegritySnapshot {
            last_run: Some(compared_at + Duration::from_secs(300)),
            last_comparison: Some(Comparison {
                at: compared_at,
                authority_prefixes: 1_272_306,
                packetframe_prefixes: 1_272_281,
                drift: drift(0.0000196, 0.01),
            }),
            authority_established_peers: Some(2),
            last_error: Some("programmer mirror_counts: channel closed".into()),
            authority: Some("bird"),
            revoked: None,
            upstreams: None,
            loading_at: None,
        };
        let p = IntegrityPosture::observe(&snap, compared_at + Duration::from_secs(305));
        match &p {
            IntegrityPosture::Checked { sample, .. } => {
                assert!(!sample.expect("a retained comparison").current)
            }
            other => panic!("expected Checked, got {other:?}"),
        }
        let h = p.subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        // The age is the comparison's own, not the failed run's.
        assert_eq!(h.last_success_age_seconds, Some(305));
        let m = h.message.unwrap();
        assert!(m.starts_with("previous comparison: bird 1272306"), "{m}");
        assert!(m.contains("channel closed"), "{m}");
    }

    /// The partial case: both route counts succeeded and `birdc show
    /// protocols` did not. The comparison is current and says so, and the
    /// error is still reported.
    #[test]
    fn error_alongside_a_current_comparison_keeps_the_comparison() {
        let at = t0();
        let mut snap = clean_run(at, 1000, 1000, drift(0.0, 0.01));
        snap.authority_established_peers = None;
        snap.last_error = Some("birdc show protocols: exit 1".into());
        let p = IntegrityPosture::observe(&snap, at + Duration::from_secs(2));
        match &p {
            IntegrityPosture::Checked { sample, .. } => {
                assert!(sample.expect("a comparison").current)
            }
            other => panic!("expected Checked, got {other:?}"),
        }
        let h = p.subsystem_health();
        // An error is an error, even beside a good comparison.
        assert_eq!(h.state, HealthState::Degraded);
        let m = h.message.unwrap();
        assert!(m.contains("same run also failed"), "{m}");
        assert!(!m.contains("previous comparison"), "{m}");
        assert!(m.contains("exit 1"), "{m}");
    }

    #[test]
    fn unread_snapshot_is_not_reported_as_never_checked() {
        let h = IntegrityPosture::Unread.subsystem_health();
        assert_eq!(h.state, HealthState::Degraded);
        assert_eq!(h.last_success_age_seconds, None);
        let m = h.message.unwrap();
        assert!(m.contains("clears at the next poll"), "{m}");
        assert_ne!(
            Some(m),
            IntegrityPosture::AwaitingFirstCheck
                .subsystem_health()
                .message
        );
    }

    /// Every arm renders a message. A row with a state and no text is
    /// the silence this module was written to remove.
    #[test]
    fn every_posture_says_something() {
        let at = t0();
        for p in [
            IntegrityPosture::AwaitingFirstCheck,
            IntegrityPosture::Unread,
            IntegrityPosture::observe(&clean_run(at, 10, 10, drift(0.0, 0.01)), at),
            IntegrityPosture::observe(
                &IntegritySnapshot {
                    last_run: Some(at),
                    ..Default::default()
                },
                at,
            ),
        ] {
            let h = p.subsystem_health();
            let m = h.message.unwrap_or_default();
            assert!(!m.trim().is_empty(), "empty message for {p:?}");
            // Continuation lines in the source must not leak runs of
            // indentation into an operator's terminal — the same defect
            // vpp-offload's status arms shipped once.
            assert!(!m.contains("   "), "indentation leaked into {p:?}: {m}");
        }
    }

    /// A revoked row must not also advertise a rollout.
    ///
    /// Printed verbatim by the lab rig, 2026-09-22, in ONE line:
    ///
    /// > Steering is refused while this holds … a second-tier steering
    /// > gate reads this same comparison and would permit a steer —
    /// > this is the positive evidence a rollout needs
    ///
    /// `gate_verdict` exists to PREDICT the gate, and its own doc says
    /// any rule restated there can drift out from under it. Adding
    /// revocation to the gate without teaching the predictor is exactly
    /// that drift — and the failure is not cosmetic: an operator reading
    /// the second half proceeds with a steer the gate refuses.
    #[test]
    fn a_revoked_row_does_not_advertise_a_rollout() {
        use packetframe_common::fib::Revocation;
        let at = t0();
        let mut snap = clean_run(at, 69_155, 69_155, drift(0.0, 0.01));
        snap.revoked = Some(Revocation::UpstreamNotReady(
            "upstream 192.0.2.1 re-established since the last check (epoch 1 → 2)".into(),
        ));

        let row = IntegrityPosture::observe(&snap, at + Duration::from_secs(15)).subsystem_health();
        let msg = row.message.expect("a message");

        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            msg.contains("DISQUALIFIED") && msg.contains("epoch 1 → 2"),
            "the reason is still reported: {msg}"
        );
        assert!(
            !msg.contains("would still be permitted"),
            "and must NOT predict a steer the gate refuses: {msg}"
        );
        assert!(
            !msg.contains("positive evidence a rollout needs"),
            "nor invite one: {msg}"
        );
        assert!(
            msg.contains("would be refused"),
            "the prediction has to say what the gate would actually do: {msg}"
        );
        // The counts are still shown — an operator watching the mirror
        // refill needs them, and hiding them was never the fix.
        assert!(msg.contains("69155"), "{msg}");
    }

    /// Upstreams loading and nothing else is the one revocation
    /// vpp-offload's seeded fresh door lets a steer through, so its row
    /// must not predict a refusal. Aged as the door ages it: a loading
    /// reading older than `STEER_MAX_REPORT_AGE` no longer opens the door,
    /// and the row goes back to DISQUALIFIED.
    #[test]
    fn a_loading_only_revocation_does_not_predict_a_refusal() {
        use packetframe_common::fib::{Revocation, STEER_MAX_REPORT_AGE};
        let at = t0();
        let mut snap = clean_run(at, 1_070_000, 1_366_000, drift(0.27, 0.01));
        snap.authority = Some("FRR");
        snap.revoked = Some(Revocation::UpstreamNotReady(
            "upstream 192.0.2.1 is Established but has not sent End-of-RIB for ipv4 on this \
             session — its table is still filling, so a count taken now describes a partial RIB"
                .into(),
        ));
        snap.loading_at = Some(at);

        let row = IntegrityPosture::observe(&snap, at + Duration::from_secs(15)).subsystem_health();
        let msg = row.message.expect("a message");
        assert_eq!(
            row.state,
            HealthState::Degraded,
            "loading is still not converged"
        );
        assert!(
            msg.starts_with(
                "upstreams loading: upstream 192.0.2.1 is Established but has not sent \
                 End-of-RIB for ipv4 on this session; a steer waits unless a fresh VPP takes \
                 the seeded door"
            ),
            "{msg}"
        );
        assert!(!msg.contains("DISQUALIFIED"), "{msg}");
        assert!(!msg.contains("would be refused"), "{msg}");
        assert!(msg.contains("1070000") && msg.contains("1366000"), "{msg}");

        let late = at + STEER_MAX_REPORT_AGE + Duration::from_secs(1);
        let msg = IntegrityPosture::observe(&snap, late)
            .subsystem_health()
            .message
            .expect("a message");
        assert!(msg.starts_with("DISQUALIFIED: "), "{msg}");

        // A loading reading with no standing revocation (a converged
        // check cleared it) is no clause at all.
        snap.revoked = None;
        let msg = IntegrityPosture::observe(&snap, at + Duration::from_secs(15))
            .subsystem_health()
            .message
            .expect("a message");
        assert!(
            !msg.contains("loading") && !msg.contains("DISQUALIFIED"),
            "{msg}"
        );
    }

    /// The handle's reading drives it, and a clean check whose counts
    /// disagree ends "loading" while the revocation stands: that is a
    /// count mismatch, which the door refuses, so the row says
    /// DISQUALIFIED again.
    #[test]
    fn a_count_mismatch_after_loading_reads_as_disqualified() {
        use packetframe_common::fib::{
            AuthorityObservation, CompletenessReport, Revocation, TableCompleteness,
        };
        let h = TableCompleteness::new();
        let r = Revocation::UpstreamNotReady("upstream 192.0.2.1 is not Established".into());
        h.record(AuthorityObservation::Loading(r.clone()));
        assert!(h.loading_only().is_some());
        h.record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 1000,
            mirror_routes: 900,
            unsourced_routes: 0,
            at: Instant::now(),
        }));
        assert!(h.loading_only().is_none());

        let at = t0();
        let mut snap = clean_run(at, 1000, 900, drift(0.1, 0.01));
        snap.revoked = Some(r);
        snap.loading_at = h.loading_only();
        let msg = IntegrityPosture::observe(&snap, at + Duration::from_secs(5))
            .subsystem_health()
            .message
            .expect("a message");
        assert!(msg.starts_with("DISQUALIFIED: "), "{msg}");
    }

    /// The predictor is the decision function, not a copy of it.
    #[test]
    fn the_gate_prediction_tracks_revocation() {
        use packetframe_common::fib::{Completeness, Revocation};
        let at = t0();
        let snap = clean_run(at, 100, 100, drift(0.0, 0.01));
        let IntegrityPosture::Checked { sample, .. } =
            IntegrityPosture::observe(&snap, at + Duration::from_secs(1))
        else {
            panic!("expected Checked");
        };
        let s = sample.expect("a sample");

        assert!(s.gate_verdict(None).permits_steering());
        let r = Revocation::UnsupportedExport("neighbor 198.51.100.2 route-map OUT out".into());
        assert!(matches!(
            s.gate_verdict(Some(&r)),
            Completeness::Ineligible(_)
        ));
        assert!(
            !s.gate_verdict(Some(&r)).permits_steering(),
            "a revocation outranks agreeing counts, exactly as latest_verdict orders it"
        );
    }

    /// A revocation that survives an unreadable tick must survive it on
    /// the STATUS ROW too, not just in the gate.
    ///
    /// The second door into the contradiction fixed above, found by
    /// tracing what D3's drill 2 would print before running it: move
    /// `vtysh` aside while revoked, and the tick's own eligibility
    /// becomes `Unknown`. `TableCompleteness` correctly stays revoked —
    /// that is what sticky means, and steering stays refused — but a row
    /// derived from the tick rather than from the standing state drops
    /// the DISQUALIFIED clause and goes back to advertising the rollout.
    ///
    /// So the assertion is on the handle's verdict driving the row, and
    /// it is written against `TableCompleteness` directly because that
    /// is the thing whose stickiness the row has to inherit.
    #[test]
    fn an_unreadable_tick_does_not_lift_the_row_s_disqualification() {
        use packetframe_common::fib::{
            AuthorityObservation, Completeness, Revocation, TableCompleteness,
        };

        let h = TableCompleteness::new();
        h.record(AuthorityObservation::Disqualified(
            Revocation::UpstreamNotReady("upstream 192.0.2.1 is not Established".into()),
        ));
        // The tick after: nothing could be read at all.
        h.record(AuthorityObservation::Unreadable);

        let Completeness::Ineligible(r) = h.latest_verdict().1 else {
            panic!("an unreadable tick must not lift a revocation");
        };

        // And that is what the row renders — counts agreeing or not.
        let at = t0();
        let mut snap = clean_run(at, 100, 100, drift(0.0, 0.01));
        snap.revoked = Some(r);
        let msg = IntegrityPosture::observe(&snap, at + Duration::from_secs(5))
            .subsystem_health()
            .message
            .expect("a message");
        assert!(msg.contains("DISQUALIFIED"), "{msg}");
        assert!(
            !msg.contains("would still be permitted"),
            "the row must not advertise a steer the gate refuses, whichever door it \
             arrives through: {msg}"
        );
    }

    /// The counterpart: a genuinely clean, agreeing tick DOES lift it,
    /// or the row would latch on the first flap and never recover.
    #[test]
    fn a_clean_agreeing_tick_lifts_it_again() {
        use packetframe_common::fib::{
            AuthorityObservation, CompletenessReport, Revocation, TableCompleteness,
        };
        use std::time::Instant;

        let h = TableCompleteness::new();
        h.record(AuthorityObservation::Disqualified(
            Revocation::UpstreamNotReady("upstream 192.0.2.1 is not Established".into()),
        ));
        h.record(AuthorityObservation::Clean(CompletenessReport {
            authority_routes: 69_155,
            mirror_routes: 69_155,
            unsourced_routes: 0,
            at: Instant::now(),
        }));
        assert!(
            h.latest_verdict().1.permits_steering(),
            "one clean agreeing check is exactly what re-eligibility costs"
        );
    }
}
