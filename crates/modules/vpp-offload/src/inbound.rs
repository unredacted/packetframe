//! The inbound-first steer: a fresh VPP steers its `direction dst` ports
//! as soon as it holds every route their traffic can match, before the
//! rest of the table is in. The design, the gate and its risks are the
//! last section of `docs/runbooks/vpp-early-steer-design.md`.
//!
//! This module holds the state one fresh load carries ([`InboundFirst`])
//! and the gate as a pure function of what the runtime reads
//! ([`judge`]). The runtime arms the state in `start_resync`'s fresh arm,
//! asks the gate every pass, and drops the state when the full verify
//! runs; the supervisor counts the steer like any other, so every
//! teardown removes it.

use std::time::{Duration, Instant};

use packetframe_common::fib::IpPrefix;

use crate::sink::SubsetCounts;

/// One fresh load's inbound-first state, from `start_resync` to the full
/// verify.
#[derive(Debug, Clone)]
pub struct InboundFirst {
    /// When the fresh load began.
    pub began: Instant,
    /// The allowlisted prefixes the inbound-first ports divert by
    /// ([`crate::steer::inbound_destinations`]).
    pub destinations: Vec<IpPrefix>,
    /// Those ports, for the events and status.
    pub ports: Vec<String>,
    /// The first moment the gate found nothing holding the steer.
    pub ready: Option<Milestone>,
    /// The inbound-first steer landed.
    pub steered: Option<Milestone>,
    /// What held the steer at the last look, while it waits.
    pub waiting: Option<InboundHold>,
    /// The last subset verify or link gate that refused the steer, while
    /// it waits.
    pub refused: Option<String>,
    /// The full verify ran (its event is written once). The state outlives
    /// it while the early rules are what the NIC holds: after a
    /// `VerifyIncomplete` they stay, and their subset is still re-read.
    pub verified: bool,
}

/// A point in the load, with how far it had got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Milestone {
    pub at: Instant,
    /// IPv4 routes VPP held, the whole table.
    pub routes: u64,
    /// Of those, the routes overlapping an inbound destination.
    pub inbound_routes: u64,
}

impl InboundFirst {
    pub fn new(began: Instant, destinations: Vec<IpPrefix>, ports: Vec<String>) -> Self {
        Self {
            began,
            destinations,
            ports,
            ready: None,
            steered: None,
            waiting: None,
            refused: None,
            verified: false,
        }
    }

    /// Time from the load's start to `m`.
    pub fn since_began(&self, m: &Milestone) -> Duration {
        m.at.saturating_duration_since(self.began)
    }

    /// The status row's view.
    pub fn status(&self, now: Instant) -> InboundFirstStatus {
        InboundFirstStatus {
            ports: self.ports.clone(),
            destinations: self.destinations.len(),
            loading_for: now.saturating_duration_since(self.began),
            ready_after: self.ready.as_ref().map(|m| self.since_began(m)),
            steered: self
                .steered
                .as_ref()
                .map(|m| (self.since_began(m), m.inbound_routes)),
            // One short line: a refusal's first sentence (the event
            // carries the whole of it).
            waiting: self
                .refused
                .as_deref()
                .map(|r| r.split(". ").next().unwrap_or(r).to_string())
                .or_else(|| self.waiting.as_ref().map(InboundHold::brief)),
            holes: None,
        }
    }
}

/// What `packetframe status` shows of an inbound-first load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundFirstStatus {
    pub ports: Vec<String>,
    pub destinations: usize,
    pub loading_for: Duration,
    pub ready_after: Option<Duration>,
    /// Steered this far into the load, over this many inbound routes.
    pub steered: Option<(Duration, u64)>,
    pub waiting: Option<String>,
    /// Once steered: what the subset lacks NOW, read at every publish
    /// ([`judge_holes`]). The gate passed at the steer; this is what keeps
    /// the status from vouching for the subset after it stopped holding.
    pub holes: Option<String>,
}

/// Why the inbound-first steer must wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundHold {
    /// The completeness authority has not attested the route mirror, and
    /// the seeded fresh door is not open.
    Unattested,
    /// The route source holds changes the engine has not taken: any
    /// neighbour change, or more route changes than the first-steer
    /// hold allows.
    SourceBehind {
        routes: u64,
        neighbours: u64,
        allowance: u64,
    },
    /// The last attempt to send route updates to VPP failed.
    DrainFailing,
    /// Routes overlapping an inbound destination are still owed to VPP
    /// or in flight.
    Loading { owed: u64, installing: u64 },
    /// Routes overlapping an inbound destination that VPP cannot hold:
    /// traffic for them would follow a covering route the wrong way.
    Holes { unresolvable: u64, withheld: u64 },
    /// A kernel-delivered connected subnet with no `steer-exempt`
    /// overlaps an inbound destination.
    UnexemptedLocal(Vec<IpPrefix>),
    /// A configured `mss-clamp vlan` is not in place.
    MssClampMissing(u64),
    /// A `local-route` waits for its VLAN on its port, so VPP has no
    /// attached route for it yet.
    AttachedRouteWaiting(u64),
}

impl InboundHold {
    /// One line for the status row and the journal.
    pub fn brief(&self) -> String {
        match self {
            Self::Unattested => "the completeness authority has not attested the route \
                                 mirror"
                .to_string(),
            Self::SourceBehind {
                routes,
                neighbours,
                allowance,
            } => format!(
                "the route source holds {routes} route and {neighbours} neighbour change(s) \
                 not yet taken (allowed: {allowance} route, 0 neighbour)"
            ),
            Self::DrainFailing => "the last route update to VPP failed".to_string(),
            Self::Loading { owed, installing } => format!(
                "{owed} route(s) overlapping the allowlist still to send, {installing} in flight"
            ),
            Self::Holes {
                unresolvable,
                withheld,
            } => format!(
                "{unresolvable} unresolvable and {withheld} withheld route(s) overlap the \
                 allowlist"
            ),
            Self::UnexemptedLocal(p) => format!(
                "kernel-delivered subnet(s) with no steer-exempt overlap the allowlist: {}",
                p.iter()
                    .map(|p| format!("{p:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Self::MssClampMissing(n) => format!("{n} configured mss-clamp vlan(s) not in place"),
            Self::AttachedRouteWaiting(n) => {
                format!("{n} local-route(s) wait for their VLAN on the port")
            }
        }
    }

    /// Whether waiting clears it by itself.
    pub fn clears_itself(&self) -> bool {
        !matches!(self, Self::Holes { .. } | Self::UnexemptedLocal(_))
    }
}

impl std::fmt::Display for InboundHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.brief())
    }
}

/// What the gate reads, gathered by the runtime in one pass.
#[derive(Debug, Clone, Default)]
pub struct GateInputs {
    /// The completeness authority attests the mirror, the seeded fresh
    /// door is open, or no authority is configured.
    pub attested: bool,
    pub source_routes: u64,
    pub source_neighbours: u64,
    /// The first-steer hold's route allowance for this mirror.
    pub allowance: u64,
    pub drain_failing: bool,
    /// Ops owed for the subset, active or parked.
    pub owed: u64,
    pub subset: SubsetCounts,
    /// Unexempted kernel-delivered subnets overlapping the subset.
    pub unexempted: Vec<IpPrefix>,
    pub mss_clamps_missing: u64,
    pub attached_waiting: u64,
}

/// The inbound-first gate: `None` when the inbound subset is ready to
/// steer, else the first thing holding it, in the order an operator
/// would fix them: [`judge_source`], then [`judge_subset`].
pub fn judge(i: &GateInputs) -> Option<InboundHold> {
    judge_source(i).or_else(|| judge_subset(i))
}

/// The gate's legs that read no per-prefix state: the authority, the
/// route source, the drain. The runtime asks these first and reads the
/// subset only when they pass.
pub fn judge_source(i: &GateInputs) -> Option<InboundHold> {
    if !i.attested {
        return Some(InboundHold::Unattested);
    }
    if i.source_neighbours > 0 || i.source_routes > i.allowance {
        return Some(InboundHold::SourceBehind {
            routes: i.source_routes,
            neighbours: i.source_neighbours,
            allowance: i.allowance,
        });
    }
    if i.drain_failing {
        return Some(InboundHold::DrainFailing);
    }
    None
}

/// What makes a steered subset unsound after the steer: a route in it
/// unresolvable or withheld, or an unexempted kernel-delivered subnet in
/// it. Not what is owed or in flight, which ordinary churn produces and
/// the next drain takes.
pub fn judge_holes(i: &GateInputs) -> Option<InboundHold> {
    let settled = GateInputs {
        owed: 0,
        subset: SubsetCounts {
            installing: 0,
            ..i.subset
        },
        mss_clamps_missing: 0,
        attached_waiting: 0,
        ..i.clone()
    };
    judge_subset(&settled)
}

/// The gate's legs over the routes overlapping the allowlist.
pub fn judge_subset(i: &GateInputs) -> Option<InboundHold> {
    if i.subset.unresolvable > 0 || i.subset.withheld > 0 {
        return Some(InboundHold::Holes {
            unresolvable: i.subset.unresolvable,
            withheld: i.subset.withheld,
        });
    }
    if i.owed > 0 || i.subset.installing > 0 {
        return Some(InboundHold::Loading {
            owed: i.owed,
            installing: i.subset.installing,
        });
    }
    if !i.unexempted.is_empty() {
        return Some(InboundHold::UnexemptedLocal(i.unexempted.clone()));
    }
    if i.mss_clamps_missing > 0 {
        return Some(InboundHold::MssClampMissing(i.mss_clamps_missing));
    }
    if i.attached_waiting > 0 {
        return Some(InboundHold::AttachedRouteWaiting(i.attached_waiting));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ready() -> GateInputs {
        GateInputs {
            attested: true,
            allowance: 10,
            subset: SubsetCounts {
                installed: 5,
                ..SubsetCounts::default()
            },
            ..GateInputs::default()
        }
    }

    #[test]
    fn a_ready_subset_passes() {
        assert_eq!(judge(&ready()), None);
        // Nothing overlapping the allowlist in the table at all is ready
        // too: the local routes VPP holds from attach deliver it.
        let mut empty = ready();
        empty.subset = SubsetCounts::default();
        assert_eq!(judge(&empty), None);
    }

    #[test]
    fn each_leg_holds_on_its_own() {
        let mut i = ready();
        i.attested = false;
        assert_eq!(judge(&i), Some(InboundHold::Unattested));

        let mut i = ready();
        i.source_neighbours = 1;
        assert!(matches!(judge(&i), Some(InboundHold::SourceBehind { .. })));
        let mut i = ready();
        i.source_routes = 11;
        assert!(matches!(judge(&i), Some(InboundHold::SourceBehind { .. })));
        let mut i = ready();
        i.source_routes = 10;
        assert_eq!(judge(&i), None, "within the allowance");

        let mut i = ready();
        i.drain_failing = true;
        assert_eq!(judge(&i), Some(InboundHold::DrainFailing));

        let mut i = ready();
        i.owed = 3;
        assert_eq!(
            judge(&i),
            Some(InboundHold::Loading {
                owed: 3,
                installing: 0
            })
        );
        let mut i = ready();
        i.subset.installing = 2;
        assert!(matches!(judge(&i), Some(InboundHold::Loading { .. })));

        let mut i = ready();
        i.subset.unresolvable = 1;
        let h = judge(&i).expect("held");
        assert!(matches!(h, InboundHold::Holes { .. }));
        assert!(!h.clears_itself());

        let mut i = ready();
        i.unexempted = vec![IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        }];
        assert!(matches!(judge(&i), Some(InboundHold::UnexemptedLocal(_))));

        let mut i = ready();
        i.mss_clamps_missing = 1;
        assert_eq!(judge(&i), Some(InboundHold::MssClampMissing(1)));

        let mut i = ready();
        i.attached_waiting = 1;
        let h = judge(&i).expect("a waiting local-route holds the steer");
        assert_eq!(h, InboundHold::AttachedRouteWaiting(1));
        assert!(h.clears_itself(), "a VLAN refresh installs it");
        assert!(judge_holes(&i).is_none(), "a first-steer hold, not a hole");
    }

    #[test]
    fn holes_ignore_churn_but_not_what_cannot_forward() {
        let mut i = ready();
        i.owed = 7;
        i.subset.installing = 3;
        assert_eq!(judge_holes(&i), None, "churn the next drain takes");
        i.subset.unresolvable = 1;
        assert!(matches!(judge_holes(&i), Some(InboundHold::Holes { .. })));
        let mut i = ready();
        i.unexempted = vec![IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        }];
        assert!(judge_holes(&i).is_some());
    }

    #[test]
    fn status_reads_the_milestones() {
        let t0 = Instant::now();
        let mut s = InboundFirst::new(t0, vec![], vec!["eth2".into()]);
        s.waiting = Some(InboundHold::Unattested);
        let st = s.status(t0 + Duration::from_secs(5));
        assert_eq!(st.ready_after, None);
        assert!(st.waiting.unwrap().contains("attested"));
        s.refused = Some("refusing to steer: eth3 is dark. A steered packet dies. Retried".into());
        let st = s.status(t0 + Duration::from_secs(5));
        assert_eq!(
            st.waiting.as_deref(),
            Some("refusing to steer: eth3 is dark")
        );
        s.refused = None;
        s.ready = Some(Milestone {
            at: t0 + Duration::from_secs(2),
            routes: 100,
            inbound_routes: 3,
        });
        s.steered = s.ready;
        s.waiting = None;
        let st = s.status(t0 + Duration::from_secs(5));
        assert_eq!(st.ready_after, Some(Duration::from_secs(2)));
        assert_eq!(st.steered, Some((Duration::from_secs(2), 3)));
        assert_eq!(st.waiting, None);
    }
}
