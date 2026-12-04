//! `rearm-failed`: when the kernel fails a learned neighbour on an
//! `ix-mode` bridge, put the learned MAC back as `NUD_STALE`, within a
//! bound. Portable and pure: the engine reports kernel failures and
//! sightings, and asks [`RearmState::verdict`] whether to install now.
//!
//! Why: a seeded STALE entry that the kernel probes while the fabric
//! path is not yet forwarding (ports still settling after a boot, a
//! port bounce under a bridge that keeps carrier) fails its unicast
//! probes and goes FAILED. On a fabric that drops our broadcasts nothing
//! repairs it until the peer happens to ARP or solicit on its own, which
//! for some routers is tens of minutes. A re-arm hands the kernel the
//! same unicast-only confirmation path the seed did, once the path is
//! back. Bounded because a peer that is really gone, or whose MAC
//! changed while we were not listening, would otherwise be re-armed
//! forever: by the age of the last sighting (`rearm-failed <N>s`) and by
//! [`MAX_ATTEMPTS`] per episode with doubling gaps. An episode ends when
//! the peer is heard (a frame) or the kernel confirms it (REACHABLE).
//!
//! Runbook: `docs/runbooks/neigh-snoop.md`, "Re-arming failed
//! neighbours".

use std::time::{Duration, Instant, SystemTime};

/// Re-arms per address per episode.
pub const MAX_ATTEMPTS: u32 = 6;
/// The gap before the second re-arm; each later gap doubles. With
/// [`MAX_ATTEMPTS`] = 6 the re-arms land 0, 30, 90, 210, 450 and 930 s
/// after the first failure: about fifteen minutes of cover for a fabric
/// path that comes back late, and at most two gaps longer than the FRR
/// gate's default 180 s `remove-after` (so a peer that never answers
/// leaves the gate's list and comes back at most twice per episode).
pub const FIRST_GAP: Duration = Duration::from_secs(30);

/// The minimum time between re-arm `n` (1-based) and re-arm `n + 1`.
pub fn gap_after(n: u32) -> Duration {
    FIRST_GAP * 2u32.saturating_pow(n.saturating_sub(1).min(16))
}

/// What to do with a kernel failure of a learned address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Install the learned MAC as STALE now.
    Now,
    /// The address was re-armed recently; not before this instant.
    Later(Instant),
    /// Not heard within `rearm-failed`: left to the kernel and to the
    /// next sighting.
    TooOld,
    /// [`MAX_ATTEMPTS`] spent this episode: left to the next sighting.
    Exhausted,
}

/// One address's re-arm episode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RearmState {
    /// Re-arms issued this episode.
    pub attempts: u32,
    /// When the last one was issued.
    pub last: Option<Instant>,
    /// A failure arrived inside a gap; retry when it ends if the
    /// kernel still holds the address unresolved.
    pub waiting: bool,
    /// A `TooOld` or `Exhausted` verdict was counted this episode, so
    /// repeated kernel notifications (INCOMPLETE, then FAILED) count once.
    pub declined: bool,
}

impl RearmState {
    /// `last_seen` is the learned entry's wall-clock sighting (persisted,
    /// so time spent down counts against it, as it should: the longer
    /// we were not listening, the less the cached MAC is worth). A
    /// sighting in the future (a clock step) counts as just heard.
    pub fn verdict(
        &self,
        last_seen: SystemTime,
        wall: SystemTime,
        max_age: Duration,
        now: Instant,
    ) -> Verdict {
        let heard_ago = wall.duration_since(last_seen).unwrap_or(Duration::ZERO);
        if heard_ago > max_age {
            return Verdict::TooOld;
        }
        if self.attempts >= MAX_ATTEMPTS {
            return Verdict::Exhausted;
        }
        match self.last {
            Some(last) => {
                let due = last + gap_after(self.attempts);
                if now >= due {
                    Verdict::Now
                } else {
                    Verdict::Later(due)
                }
            }
            None => Verdict::Now,
        }
    }

    /// Record a re-arm issued at `now`.
    pub fn issued(&mut self, now: Instant) {
        self.attempts += 1;
        self.last = Some(now);
        self.waiting = false;
    }

    /// A waiting retry whose gap has passed (or that never had one: a
    /// failure seen while an install for the address was still queued
    /// or in flight).
    pub fn is_due(&self, now: Instant) -> bool {
        self.waiting
            && self
                .last
                .is_none_or(|last| now >= last + gap_after(self.attempts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn gaps_double_from_thirty_seconds() {
        let gaps: Vec<u64> = (1..MAX_ATTEMPTS).map(|n| gap_after(n).as_secs()).collect();
        assert_eq!(gaps, vec![30, 60, 120, 240, 480]);
        let schedule: Vec<u64> = (0..MAX_ATTEMPTS)
            .scan(0u64, |t, n| {
                let at = *t;
                *t += gap_after(n + 1).as_secs();
                Some(at)
            })
            .collect();
        assert_eq!(schedule, vec![0, 30, 90, 210, 450, 930]);
        // No overflow however large the count.
        assert!(gap_after(u32::MAX) >= gap_after(17));
    }

    #[test]
    fn first_failure_rearms_at_once_then_backs_off() {
        let wall = SystemTime::now();
        let t0 = Instant::now();
        let mut st = RearmState::default();
        assert_eq!(st.verdict(wall, wall, HOUR, t0), Verdict::Now);
        st.issued(t0);
        assert_eq!(
            st.verdict(wall, wall, HOUR, t0 + Duration::from_secs(10)),
            Verdict::Later(t0 + Duration::from_secs(30))
        );
        assert_eq!(
            st.verdict(wall, wall, HOUR, t0 + Duration::from_secs(30)),
            Verdict::Now
        );
        st.issued(t0 + Duration::from_secs(30));
        assert_eq!(
            st.verdict(wall, wall, HOUR, t0 + Duration::from_secs(60)),
            Verdict::Later(t0 + Duration::from_secs(90))
        );
    }

    #[test]
    fn budget_is_spent_after_max_attempts() {
        let wall = SystemTime::now();
        let mut now = Instant::now();
        let mut st = RearmState::default();
        for _ in 0..MAX_ATTEMPTS {
            assert_eq!(st.verdict(wall, wall, HOUR, now), Verdict::Now);
            st.issued(now);
            now += gap_after(st.attempts);
        }
        assert_eq!(st.verdict(wall, wall, HOUR, now), Verdict::Exhausted);
        assert_eq!(
            st.verdict(wall, wall, HOUR, now + HOUR),
            Verdict::Exhausted,
            "time alone never refills the budget; a sighting or a REACHABLE does"
        );
    }

    #[test]
    fn age_is_checked_first_and_is_inclusive() {
        let wall = SystemTime::now();
        let now = Instant::now();
        let st = RearmState::default();
        assert_eq!(st.verdict(wall - HOUR, wall, HOUR, now), Verdict::Now);
        assert_eq!(
            st.verdict(wall - HOUR - Duration::from_secs(1), wall, HOUR, now),
            Verdict::TooOld
        );
        let spent = RearmState {
            attempts: MAX_ATTEMPTS,
            ..Default::default()
        };
        assert_eq!(
            spent.verdict(wall - 2 * HOUR, wall, HOUR, now),
            Verdict::TooOld
        );
        // A sighting stamped in the future (clock stepped back) is fresh.
        assert_eq!(st.verdict(wall + HOUR, wall, HOUR, now), Verdict::Now);
    }

    #[test]
    fn due_only_while_waiting_and_past_the_gap() {
        let t0 = Instant::now();
        let mut st = RearmState {
            waiting: true,
            ..Default::default()
        };
        assert!(st.is_due(t0), "no re-arm yet: due at once");
        st.issued(t0);
        assert!(!st.waiting, "issuing clears the wait");
        assert!(!st.is_due(t0 + FIRST_GAP), "not waiting");
        st.waiting = true;
        assert!(!st.is_due(t0 + FIRST_GAP - Duration::from_secs(1)));
        assert!(st.is_due(t0 + FIRST_GAP));
    }
}
