//! Health, status and metrics: what an operator sees.
//!
//! The one principle everything here follows: **overall health tracks
//! whether packets are being forwarded correctly, not whether the
//! offload is working.** The eBPF fast-path on the PFs is a permanent
//! failover tier, not a bootstrap crutch — so a dead, unsteered VPP is a
//! degradation (the box forwards, just slower), while a *steered* VPP
//! that cannot forward is the worst state in the system. Reporting a
//! crash-looping-but-unsteered VPP as `Unhealthy` would page someone at
//! 03:00 for a box that is serving traffic correctly, and that is how
//! alerts get muted.
//!
//! The same principle will set the ceiling on the metrics path when it
//! lands: a stats segment we cannot read must degrade *metrics*, never
//! forwarding, which means it needs a subsystem of its own rather than a
//! contribution to any dataplane one. See the note at the bottom on why
//! it is not here yet.
//!
//! ## Nothing here derives an observation from an intention
//!
//! Slices 3 and 4 spent ~31 review findings on one defect shape: state
//! recorded when an effect was *requested* rather than *observed*. A
//! health surface is the most tempting place in the module to repeat it,
//! because every input is a `bool` and a plausible-looking one is always
//! within reach. Two structural defences:
//!
//! - [`StatusSnapshot`] has **no `Default`**. A defaulted health
//!   snapshot reads as healthy, so a field added later would silently
//!   report "fine" at every call site that had not been updated. Adding
//!   a field must break the build instead.
//! - The four fields most likely to be filled from intent — lifecycle
//!   state, steering, undead, failure count — are not parameters of
//!   [`StatusSnapshot::observe`]. They are read out of the
//!   [`Supervisor`], which is the only thing that knows them.
//!
//! What is *not* here: stats-segment gauges. The plan assigns VPP's
//! statseg to metrics-only, but reading it needs a shared-memory parser
//! that does not exist yet. A placeholder field reporting "unavailable"
//! forever would be a shim for a hypothetical state, so the segment is
//! simply absent until something can read it.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use packetframe_common::module::{HealthReport, HealthState, SubsystemHealth};

use crate::liveness::WedgeDetector;
use crate::sink::{PendingMap, SinkCounts};
use crate::supervisor::{State, Supervisor};
use crate::verify::VerifyOutcome;

/// Stable subsystem names. Append-safe, rename-unsafe: operator
/// dashboards and `packetframe status` key on these strings, exactly as
/// the `stats` counter indices are append-only once shipped.
pub const SUBSYS_PROCESS: &str = "vpp-process";
pub const SUBSYS_API: &str = "api-ping";
pub const SUBSYS_FIB: &str = "fib-synced";
pub const SUBSYS_STEERING: &str = "steering";
pub const SUBSYS_PORTS: &str = "ports";
/// Reported only when a persist failed; see
/// [`StatusSnapshot::store_error`].
pub const SUBSYS_STATE_FILE: &str = "state-file";
/// Only present when the bridge-FDB tripwire has findings.
pub const SUBSYS_FDB: &str = "fdb";
/// Only present when the exemption tripwire has findings.
pub const SUBSYS_EXEMPT_DRIFT: &str = "exempt-drift";
/// The tripwire's IPv6 half, only present while some port diverts IPv6
/// and the half has something to say. Its own row because its remedies
/// are not `exempt-drift`'s: no v6 exemption exists.
pub const SUBSYS_EXEMPT_DRIFT_V6: &str = "exempt-drift-v6";
/// Subsystem name for the cross-tier route feed.
pub const SUBSYS_ROUTE_FEED: &str = "route-feed";
/// The IPv6 table, present only under `v6 on`. Its own row because every
/// count on `fib-synced` is IPv4's — the family steering diverts (see
/// [`SinkCounts`]).
pub const SUBSYS_FIB_V6: &str = "fib-v6";
/// The IPv6 hand-back path ([`crate::handback`]), present only while it
/// is wanted or built.
pub const SUBSYS_HANDBACK: &str = "v6-handback";
/// Present only while some port diverts IPv6 and VPP has no global
/// IPv6 address to source ICMPv6 errors from (`loopback-address6`
/// unset). See [`StatusSnapshot::v6_errors_unsourced`].
pub const SUBSYS_ICMP6_SOURCE: &str = "icmp6-source";
/// The kernel path a steered port's exempt traffic takes
/// ([`crate::kernel_path`]): present while any port has rules in the
/// ledger, Degraded when it drops.
pub const SUBSYS_KERNEL_PATH: &str = "kernel-path";
/// VPP's TCP MSS clamp ([`crate::mss_clamp`]), present only while some
/// `mss-clamp vlan` line is configured.
pub const SUBSYS_MSS_CLAMP: &str = "mss-clamp";

/// Liveness of the binary API, as observed from ping/pong timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiHealth {
    /// No supervised process, so there is nothing to ping. Distinct from
    /// silence: an absent process is the `vpp-process` subsystem's story
    /// to tell, and duplicating it as an API fault would double-report
    /// one failure.
    NoProcess,
    /// A process exists but the API has not answered yet. Bounded by
    /// `API_STARTUP_BUDGET`, not by the ping budget — VPP takes real
    /// time to open its socket, and counting that as silence would
    /// declare a wedge before it could possibly reply.
    Starting,
    /// Answering. `silent_for` is the age of the last pong, which is a
    /// genuine freshness signal even while healthy.
    Answering { silent_for: Duration },
    /// Silent past its budget. Carries the budget that was in force,
    /// because which one applies (steady-state 1.5 s vs resync 10 s) is
    /// the single most confusing thing about this detector in a log.
    Silent {
        silent_for: Duration,
        budget: Duration,
    },
}

impl ApiHealth {
    /// Derive from the detector the driver holds. `det` is `None`
    /// exactly when the API has not answered since this process
    /// started — the detector is created on `ApiUp`, not on spawn.
    pub fn observe(
        state: State,
        det: Option<&WedgeDetector>,
        now: Instant,
        budget: Duration,
    ) -> Self {
        if !state.has_process() {
            return Self::NoProcess;
        }
        match det {
            None => Self::Starting,
            Some(d) => {
                let silent_for = d.silent_for(now);
                if d.is_wedged(now, budget) {
                    Self::Silent { silent_for, budget }
                } else {
                    Self::Answering { silent_for }
                }
            }
        }
    }

    fn state(self) -> HealthState {
        match self {
            // Not this subsystem's failure to report.
            Self::NoProcess => HealthState::Healthy,
            Self::Starting => HealthState::Degraded,
            Self::Answering { .. } => HealthState::Healthy,
            Self::Silent { .. } => HealthState::Unhealthy,
        }
    }

    fn message(self) -> Option<String> {
        match self {
            Self::NoProcess => Some("no process".into()),
            Self::Starting => Some("API not open yet".into()),
            Self::Answering { .. } => None,
            Self::Silent { silent_for, budget } => Some(format!(
                "silent {:.1}s (budget {:.1}s); wedged",
                silent_for.as_secs_f64(),
                budget.as_secs_f64()
            )),
        }
    }

    /// Age of the last successful round trip, where that notion applies.
    fn last_success_age(self) -> Option<u64> {
        match self {
            Self::Answering { silent_for } | Self::Silent { silent_for, .. } => {
                Some(silent_for.as_secs())
            }
            Self::NoProcess | Self::Starting => None,
        }
    }
}

/// Whether VPP's FIB is known to mirror the route source.
///
/// "Known" is load-bearing. This reports the last **completed readback
/// verification**, never the fact that a resync finished — a drained
/// pending map means we sent everything, which is exactly the kind of
/// requested-not-observed claim that has bitten this module repeatedly.
///
/// **Verification is a convergence-time gate, not a heartbeat**, and the
/// `age` here is how an operator sees that. It runs on first attach and
/// after every resync, and then not again: a periodic verify would have
/// to sample the ledger and probe VPP while deltas are in flight, and a
/// withdrawal landing between sample and probe reads as a mismatch —
/// which is why `drain_batch` is excluded during `Verifying` in the
/// first place. Steady-state divergence is meant to surface as drain
/// errors and a rising outstanding count instead.
///
/// The consequence is real and worth knowing before reading a
/// dashboard: on a long-lived steered daemon this can legitimately say
/// `last ok 18966s ago` (measured, 2026-08-06), and nothing would notice
/// VPP's FIB drifting for a reason other than our own deltas. Making it
/// a heartbeat is a design change, not a tweak — it needs an answer for
/// the in-flight-delta race first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FibSync {
    /// No verify has completed for the current process.
    NeverVerified,
    Verified {
        /// How long ago the passing verify finished.
        age: Duration,
        sampled: usize,
        /// The IPv4 routes installed when it ran — what its probes were
        /// drawn from ([`VerifyOutcome::table`]). The row prints it beside
        /// the live count, and judges the two with
        /// [`crate::verify::covers`], the rule the first steer is held on.
        table: u64,
    },
    /// A verify that finished, found the FIB unfit to take traffic, and
    /// named a condition a teardown cannot change: the source has not
    /// delivered the table yet, the nexthop mapping has holes, or a
    /// member carrying routes is dark.
    ///
    /// Separate from [`Self::Failed`] because the supervisor has always
    /// treated the two differently — these ride `VerifyIncomplete` to a
    /// hold, mismatches ride `VerifyFailed` to a teardown — and the
    /// health surface did not, which made it page for conditions whose
    /// own summary line says "no restart". See
    /// [`VerifyOutcome::restart_worthy`].
    ///
    /// **This is the variant that goes stale.** Verification is a
    /// convergence-time gate, and the live steering gates judge the
    /// conditions it failed on as they stand now rather than off this
    /// snapshot (`Verdict::event` spells out why), so this verdict can
    /// still describe the window before the feed landed after the table
    /// has recovered. What the first steer does read off it — coverage,
    /// and a mismatch ([`crate::verify::unvouched`]) — has a verdict
    /// taken before the feed landed re-run before a steer is admitted.
    /// Anything rendering it must say how old it is — and whether it
    /// will be looked at again: `reruns` is
    /// [`VerifyOutcome::awaits_clean_table`], the verdicts
    /// [`crate::verify::ReverifySchedule`] re-runs once the table is
    /// clean.
    Unfit {
        age: Duration,
        summary: String,
        reruns: bool,
        /// The pass's probe count and the table they were drawn from, as
        /// on [`Self::Verified`]: a verdict the table has outgrown is
        /// re-run too, whatever it failed on.
        sampled: usize,
        table: u64,
    },
    /// VPP answered a probe and disagreed with the ledger. The one
    /// verify outcome a restart remedies.
    Failed { age: Duration, summary: String },
}

impl FibSync {
    /// Build from a verify pass and how long ago it completed.
    /// [`VerifyOutcome::passed`] decides pass/fail — this must not
    /// re-derive the criteria, or the gate that governs steering and the
    /// gate that reports health could disagree.
    ///
    /// The row carries the verdict's short form ([`VerifyOutcome::brief`]);
    /// IPv6's routes are named by the `fib-v6` row from the live ledger.
    pub fn from_outcome(outcome: &VerifyOutcome, age: Duration) -> Self {
        if outcome.passed() {
            Self::Verified {
                age,
                sampled: outcome.sampled,
                table: outcome.table,
            }
        } else if outcome.restart_worthy() {
            Self::Failed {
                age,
                summary: outcome.brief(),
            }
        } else {
            Self::Unfit {
                age,
                summary: outcome.brief(),
                reruns: outcome.awaits_clean_table(),
                sampled: outcome.sampled,
                table: outcome.table,
            }
        }
    }

    fn verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    fn last_success_age(&self) -> Option<u64> {
        match self {
            Self::Verified { age, .. } => Some(age.as_secs()),
            // A failed verify is not a success, and reporting its age
            // here would read as freshness on a dashboard.
            Self::NeverVerified | Self::Unfit { .. } | Self::Failed { .. } => None,
        }
    }
}

/// One member port's forwarding fitness inside VPP, from the same
/// `sw_interface_dump` the verify pass reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortLink {
    pub port: String,
    pub sw_if_index: u32,
    pub admin_up: bool,
    pub link_up: bool,
    /// Whether any installed route can egress here — the engine's
    /// **current** neighbour bookkeeping, deliberately fresher than the
    /// verify-time flags above. See [`crate::verify::DeadInterface`] for
    /// the distinction this carries: a dark member nothing routes
    /// through deliberately carries nothing (the primary's uncabled eth5
    /// is permanent, by discipline), while a dark member with routes
    /// egressing it is a blackhole the moment anything is steered.
    /// Verify does not re-run in steady state, so keying this to the
    /// last verify would miss routes shifting ONTO a dark member
    /// afterwards — the direction that turns green gauges into a
    /// blackhole.
    pub in_use: bool,
}

impl PortLink {
    fn forwards(&self) -> bool {
        self.admin_up && self.link_up
    }

    /// Cannot forward, yet installed routes egress here: dropping
    /// traffic if steered, one steer away from dropping it if not.
    fn blackhole(&self) -> bool {
        !self.forwards() && self.in_use
    }
}

/// Everything the health and metrics surfaces report on, observed once
/// so both agree. **Deliberately not `Default`** — see the module docs.
#[derive(Debug, Clone)]
pub struct StatusSnapshot {
    pub state: State,
    pub steered: bool,
    /// Steering is *meant* to be up but is not. Distinguishes a failed
    /// or lost steer from the deliberate all-members-steer-off staging
    /// state, which is the designed rollback landing zone rather than a
    /// fault.
    pub steer_intended: bool,
    /// The want is `steer-at-start`'s and steering has not been in place
    /// since ([`crate::supervisor::Supervisor::steer_from_start`]): the
    /// designed hold, reported as such rather than as a broken steer.
    pub steer_from_start: bool,
    /// The config asks at least one port to steer.
    ///
    /// Separate from `steer_intended`, which is the supervisor's belief
    /// about whether traffic is or should be diverted *right now*. The
    /// machine never steers a first attach on its own — when traffic
    /// moves is an operator decision, paced by hand up the canary ladder
    /// — so a port configured `steer on` that has never steered sits in
    /// the designed staging state. Without this the surface reported the
    /// identical line for that and for `steer off`, and an operator who
    /// had just written `steer on` could not tell the config had been
    /// read at all.
    pub steer_configured: bool,
    /// Rules the ledger names that the NIC no longer holds. See
    /// [`crate::runtime::RuntimeStatus::steer_missing`].
    pub steer_missing: usize,
    /// Rules still steering a port the config leaves unsteered. See
    /// [`crate::runtime::SteeringAudit::stray`]. Its own count because
    /// it points the other way: `steer_missing` says install, this says
    /// remove.
    pub steer_stray: usize,
    /// Why the last steering audit could not read the NIC, if so. See
    /// [`crate::runtime::RuntimeStatus::steer_audit_error`].
    pub steer_audit_unreadable: Option<String>,
    /// Where the installed rules divert IPv6. See
    /// [`crate::runtime::RuntimeStatus::steer_v6_divert`].
    pub steer_v6_divert: Vec<String>,
    /// The installed rules divert IPv6 and no IPv4. See
    /// [`crate::runtime::RuntimeStatus::steer_v6_only`].
    pub steer_v6_only: bool,
    /// [`crate::runtime::RuntimeStatus::v6_half_held`].
    pub v6_half_held: Option<String>,
    /// [`crate::runtime::RuntimeStatus::v6_half_fault`].
    pub v6_half_fault: bool,
    /// [`crate::runtime::RuntimeStatus::v4_only_steered_secs`].
    pub v4_only_steered_secs: Option<u64>,
    /// The IPv6 hand-back path, while it is wanted or built. See
    /// [`crate::runtime::RuntimeStatus::handback`].
    pub handback: Option<crate::handback::HandbackStatus>,
    /// Where VPP's ICMPv6 errors come from. See
    /// [`crate::runtime::RuntimeStatus::icmp6_source`] and
    /// [`Self::v6_errors_unsourced`].
    pub icmp6_source: Option<std::net::Ipv6Addr>,
    /// The `mss-clamp vlan` lines and which are not in place. See
    /// [`Self::mss_clamp_health`].
    pub mss_clamp: crate::mss_clamp::ClampStatus,
    pub undead: bool,
    pub failures: u32,
    pub counts: SinkCounts,
    /// Ops the sink still owes VPP. Bounded by table size, so a large
    /// value during convergence is normal and a large value at rest is
    /// not.
    pub pending_ops: u64,
    /// Ops parked because the table is at its high-water mark.
    pub parked_ops: u64,
    pub api: ApiHealth,
    pub fib: FibSync,
    /// `Some((have, want))` while an adopted resync waits for the route
    /// source to finish loading. See `Runtime`'s deferral: the adopted
    /// FIB is deliberately left forwarding, so this reads as Degraded
    /// with the reason, never as steered-but-broken.
    pub resync_deferred: Option<(u64, u64)>,
    /// `Some((have, want))` while a FRESH convergence holds verify until
    /// the completeness authority confirms the table: `have` is the
    /// mirror's count now, `want` the authority's own count (`0` until
    /// its first report). Routes install as the source loads — nothing
    /// is being protected, unlike the adopted deferral — and on a
    /// full-table feed this holds for the length of bird's dump
    /// (~5 minutes on the primary, measured twice on 2026-08-13). An
    /// operator watching `Syncing` for minutes needs the row to say
    /// that is the designed path. See `runtime`'s `FreshHold`.
    pub fresh_hold: Option<(u64, u64)>,
    /// The fresh load's inbound-first steer, while one is armed
    /// ([`crate::inbound`]): what it waits for, or how far into the load
    /// the `direction dst` ports steered.
    pub inbound_first: Option<crate::inbound::InboundFirstStatus>,
    /// The FIB being converged was adopted from the previous process's
    /// preserved route ledger and this process has not verified it yet —
    /// steered on purpose, since keeping traffic on VPP across the
    /// restart is what preserving it is for. Past the deferral (which
    /// `resync_deferred` reports) this is the window where the diff
    /// lands and verify runs; the steered-into-unverified alarm is wrong
    /// for it the same way it is wrong for the deferral, unless the table
    /// is empty.
    pub preserved_fib: bool,
    /// The steered seeded diff's early door refused its diff, so the
    /// deferral `resync_deferred` reports waits for the replay to go quiet
    /// instead. Named on the deferral row, because an operator who expected
    /// a steered restart to verify within seconds is looking at a wait of
    /// minutes and needs the reason. See
    /// [`crate::runtime::SeededDiffRefusal`].
    pub seeded_door_refused: Option<crate::runtime::SeededDiffRefusal>,
    /// See [`crate::runtime::RuntimeStatus::authority`].
    pub authority: crate::runtime::AuthorityPosture,
    /// The deferral `resync_deferred` reports waits for the route source's
    /// InitiationComplete. See
    /// [`crate::runtime::RuntimeStatus::awaiting_reconciliation`].
    pub awaiting_reconciliation: bool,
    pub ports: Vec<PortLink>,
    /// See [`crate::runtime::RuntimeStatus::ports_waiting`].
    pub ports_waiting: Vec<String>,
    /// See [`crate::runtime::RuntimeStatus::local_routes_waiting`].
    pub local_routes_waiting: Vec<String>,
    /// See [`crate::runtime::RuntimeStatus::v6_divert_waiting`].
    pub v6_divert_waiting: Vec<String>,
    /// See [`crate::runtime::RuntimeStatus::port_replan_pending`].
    pub port_replan_pending: Option<String>,
    /// The runtime could not persist something it observed.
    ///
    /// Part of the **snapshot**, not something a caller layers on top of
    /// the report afterwards. It was that at first, in the supervision
    /// service — and the consequence was precise: `report()` was patched
    /// to `Degraded` while [`render_metrics`] rendered its health gauge
    /// from the unpatched snapshot, so `packetframe_vpp_health` went on
    /// reporting `healthy` during exactly the persistence failure the
    /// patch existed to surface. Two surfaces, one condition, one place
    /// to encode it.
    pub store_error: Option<String>,
    /// Why the last drain failed, or `None` if the last one succeeded.
    ///
    /// Its own field rather than folded into `api_error`, because the
    /// two fail differently and only one of them is silent. An API error
    /// already shows up as a ping failure and eventually a wedge; a drain
    /// failure in steady state is deliberately *not* escalated — the
    /// batch is retried — so without this the module would degrade with
    /// nothing saying why.
    pub drain_error: Option<String>,
    /// Changes the route source is holding that the engine has not
    /// pulled. Separate from `pending_ops`: a backlog here means the
    /// engine is not draining, a backlog there means VPP is not
    /// accepting.
    pub source_backlog: u64,
    /// Why a first steer would be held right now, as the steer and its
    /// retry decide it ([`crate::runtime::RuntimeStatus::steer_hold`]) —
    /// carried, never recomputed here, so the steering row says exactly
    /// what the gate is waiting for. Not an `observe_parts` argument;
    /// [`Self::from_runtime`] sets it, as it does `neighbour_counters`.
    pub steer_hold: Option<crate::runtime::SteerHold>,
    /// A steering change that diverts more is held over ports already
    /// steered — the supervisor's own record ([`Supervisor::addition_held`]),
    /// the one its retry acts on.
    pub steer_addition_held: bool,
    /// Mirror prefixes a `local-route` is currently suppressing —
    /// routes the mirror carries that VPP deliberately does not,
    /// because local delivery owns their footprint. Informational, not
    /// a degradation: non-zero is the DESIGNED state on a service edge
    /// (the reference primary expects exactly its poisoned host
    /// route). Surfaced so a mirror change inside a local prefix is
    /// visible rather than silently absorbed.
    pub shadowed_routes: u64,
    /// Mirror prefixes that are the router's own business — its
    /// connected subnets and addresses, and routes via itself the kernel
    /// carries out devices VPP cannot reach
    /// ([`crate::engine::ConvergenceEngine`]'s kernel-delivered rule) —
    /// which VPP leaves to the kernel. Informational: a steady non-zero
    /// count is the designed state on a feed with `redistribute
    /// connected`. Never counted as unresolvable, and never a verify
    /// failure by itself; a v4 one without a `steer-exempt` is, through
    /// `SinkCounts::unexempted_local`.
    pub kernel_delivered_routes: u64,
    /// The IPv4 unresolvable routes by name, as
    /// [`crate::engine::ConvergenceEngine::unresolvable_named`] renders
    /// them (a handful, then "+K more"). Empty when none. Not an
    /// `observe_parts` argument; the service sets it on the snapshot, as
    /// it does `neighbour_counters`, before anything renders from it.
    pub unresolvable_named: Vec<String>,
    /// The next hops the IPv4 routes waiting on exchange members wait
    /// on ([`crate::engine::ConvergenceEngine::ix_waiting_named`]); their
    /// count is `counts.ix_waiting`. Set like `unresolvable_named`.
    pub ix_waiting_named: Vec<String>,
    /// The same for IPv6, under `v6 on` — less the routes an
    /// `unresolvable-accept6` names, which are the next field.
    pub unresolvable_named_v6: Vec<String>,
    /// The IPv6 unresolvable routes an `unresolvable-accept6` names, as
    /// [`crate::engine::ConvergenceEngine::unresolvable_accepted_named`]
    /// renders them. Set like `unresolvable_named`.
    pub unresolvable_accepted_v6: Vec<String>,
    /// `unresolvable-accept6` prefixes naming no unresolvable route,
    /// `addr/len`. Set like `unresolvable_named`.
    pub unresolvable_accepts_unmatched_v6: Vec<String>,
    /// Cumulative null-node drops from VPP's own error counters,
    /// sampled over `cli_inband`. `None` until a sample succeeds —
    /// absent rather than 0, so a broken read path cannot impersonate
    /// a quiet dataplane.
    ///
    /// A CHANGE in its rate is the signal; the steady floor is
    /// traffic undeliverable on any path (measured by destination
    /// profile on the reference primary, w26b 2026-08-17: ~155 pps of
    /// misdirected VPN/overlay, multicast and junk the kernel also
    /// forwards-to-die upstream). This gauge's first week earned its
    /// keep the hard way: the floor had been misread as harmless for
    /// three windows while ~a third of it was tunnel-bound inter-site
    /// traffic missing its `steer-exempt` — profile the destinations
    /// before declaring any floor benign (runbook, "The null-drop
    /// gauge").
    pub null_drops: Option<u64>,
    /// VPP's glean and ARP-reply transmit counters, absent until
    /// sampled. Metrics only: rendered as gauges, never a health input —
    /// a glean burst is a scan or a new host, not a fault. Not an
    /// `observe_parts` argument; the service sets it on the snapshot.
    pub neighbour_counters: Option<crate::engine::NeighbourCounters>,
    /// The kernel path each port with rules in the ledger hands its
    /// exempt traffic to ([`crate::kernel_path`]): keep form, queue-0
    /// IRQ placement, receive and drop rates. Degraded, port named, when
    /// it drops at [`crate::kernel_path::DROPS_DEGRADED_PER_SEC`]. Not an
    /// `observe_parts` argument; the service sets it on the snapshot, as
    /// it does `neighbour_counters`. Empty means nothing was observed,
    /// which renders no row and no gauge.
    pub kernel_path: Vec<crate::kernel_path::PortReport>,
    /// Port queues a steered VPP has had stopped long enough to call
    /// stuck ([`crate::queue_health::QueueWatch`]). Set by the service,
    /// like `kernel_path`; the `ports` row reports them.
    pub queues_stuck: Vec<String>,
    /// Bridge neighbours the FDB has never placed behind a member port
    /// (`"<nexthop> on <device>"`): VPP cannot reach them, so their
    /// routes are unresolvable. Degraded, neighbour named.
    pub neighbours_unplaced: Vec<String>,
    /// Neighbours moved behind another bridge port since start — each
    /// one a spanning-tree change VPP followed.
    pub neighbour_moves: u64,
    /// Bridged neighbours reached through a BVI but not placed by the
    /// FDB, so flooded to every trunk member — what the kernel bridge does
    /// for an unknown MAC. Informational; a persistently high count means
    /// silent neighbours, or an FDB that is not being read.
    pub neighbours_flooded: u64,
    /// Why the bridge FDB cannot be read, if it cannot. Degraded: the
    /// placements stand at the last good read, and a spanning-tree move
    /// made while blind would leave routes on the old trunk unnoticed.
    pub fdb_unreadable: Option<String>,
    /// Kernel paths VPP cannot take (tunnels, and the router's own
    /// addresses) that no `steer-exempt` covers — steered traffic for
    /// them dies at VPP's default route where the kernel would have
    /// delivered it. Degraded, path named: this is the shape that
    /// blackholed inter-site traffic for three weeks before anything
    /// looked (w26), and the sets that produce it are edited by
    /// routing daemons, so it is watched rather than validated once.
    pub drift_uncovered: Vec<String>,
    /// How many kernel routes the findings stand for — what the gauge
    /// publishes. Distinct from `drift_uncovered.len()`, since the
    /// nexthop-object summary is one line for many routes.
    pub drift_routes: usize,
    /// A scan is outstanding for the CURRENT configuration: the
    /// tripwire has no verdict yet, which must not be rendered as a
    /// clean one — a full route dump takes seconds, and an operator
    /// can reach the first steer inside that window believing the
    /// predictive scan already ran. False when no tripwire is
    /// installed, since nothing is being waited for.
    pub drift_pending: bool,
    /// Why the drift scan could not read the kernel, if it could not.
    /// Degraded on its own: a safety check that cannot run must not
    /// be indistinguishable from one that ran and found nothing.
    pub drift_unreadable: Option<String>,
    /// Why the scan cannot say which exemptions the NIC holds — a
    /// steering change that failed partway and left rules installed.
    /// Degraded for the same reason an unreadable scan is: neither
    /// answer it could give would be true.
    pub drift_scope_stale: Option<String>,
    /// How long the latest finished drift scan took, ms. Every chunk of a
    /// route dump holds the kernel's routing lock, so this is how long the
    /// scan contended with route and link changes. `None` until one
    /// finishes; set after construction, like `neighbour_counters`.
    pub drift_scan_ms: Option<u64>,
    /// The tripwire's IPv6 half: kernel v6 paths VPP cannot take while
    /// some port diverts IPv6. Degraded when it has findings or cannot
    /// read, and silent — no row, no gauge — while inactive. Pending and
    /// scope staleness are the whole tripwire's and speak through the v4
    /// fields above.
    pub drift_v6: crate::drift::V6DriftState,
}

/// The steering audit, as the health surface consumes it.
///
/// One parameter rather than three, because two of them are `usize`
/// that point OPPOSITE ways — install versus remove — and adjacent
/// positional counts of the same type are a transposition nothing would
/// catch.
///
/// Also carries what the installed rules divert beyond allowlisted IPv4 —
/// [`crate::runtime::RuntimeStatus::steer_v6_divert`] — because the
/// steering row names it and it is a fact about the same installed set.
#[derive(Debug, Default, Clone)]
pub struct SteerAudit {
    pub missing: usize,
    pub stray: usize,
    pub unreadable: Option<String>,
    pub v6_divert: Vec<String>,
    /// See [`crate::runtime::RuntimeStatus::steer_v6_only`].
    pub v6_only: bool,
    /// See [`crate::runtime::RuntimeStatus::v6_half_held`]. Carried here
    /// because it is the v6 half of the same installed set, held back.
    pub v6_half_held: Option<String>,
    /// See [`crate::runtime::RuntimeStatus::v6_half_fault`].
    pub v6_half_fault: bool,
    /// See [`crate::runtime::RuntimeStatus::v4_only_steered_secs`].
    pub v4_only_steered_secs: Option<u64>,
    /// See [`crate::runtime::RuntimeStatus::handback`]. Carried here
    /// because it gates the v6 half of the same installed set.
    pub handback: Option<crate::handback::HandbackStatus>,
    /// See [`crate::runtime::RuntimeStatus::icmp6_source`]. Carried here
    /// because it only matters for the diverted IPv6 above — the
    /// `icmp6-source` row judges the two together.
    pub icmp6_source: Option<std::net::Ipv6Addr>,
    /// See [`crate::runtime::RuntimeStatus::mss_clamp`]. Carried here
    /// because a missing clamp holds the first steer.
    pub mss_clamp: crate::mss_clamp::ClampStatus,
}

impl StatusSnapshot {
    /// Observe live state.
    ///
    /// Lifecycle state, steering, undead and the failure count come from
    /// `sup` rather than from parameters, so a caller cannot pass what it
    /// *believes* about them.
    pub fn observe(
        sup: &Supervisor,
        counts: SinkCounts,
        pending: &PendingMap,
        api: ApiHealth,
        fib: FibSync,
        ports: Vec<PortLink>,
        steer_configured: bool,
    ) -> Self {
        Self::observe_parts(
            sup,
            counts,
            pending.len() as u64,
            pending.withheld_len() as u64,
            api,
            fib,
            None,
            None,
            false,
            // No deferral in this shorthand, so the posture is unread;
            // Absent is the honest default rather than a claim.
            crate::runtime::AuthorityPosture::Absent,
            ports,
            None,
            None,
            0,
            steer_configured,
            // The shorthand has no NIC audit behind it; claiming zero
            // drift would be a claim. Zero here means "not observed",
            // and every caller of this form is a path with no steering
            // ledger to audit against.
            SteerAudit::default(),
            0,
            0,
            None,
            Vec::new(),
            0,
            0,
            None,
            Vec::new(),
            0,
            // The shorthand has no scanner behind it, so nothing is
            // outstanding.
            false,
            None,
            None,
            crate::drift::V6DriftState::default(),
        )
    }

    /// Same observation, from already-extracted pending counts — for
    /// the supervision service, which reads them out of the runtime's
    /// [`crate::runtime::RuntimeStatus`] rather than holding the
    /// `PendingMap` itself. Every supervisor-derived field still comes
    /// from `sup`, never from a caller's belief.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_parts(
        sup: &Supervisor,
        counts: SinkCounts,
        pending_ops: u64,
        parked_ops: u64,
        api: ApiHealth,
        fib: FibSync,
        resync_deferred: Option<(u64, u64)>,
        fresh_hold: Option<(u64, u64)>,
        preserved_fib: bool,
        authority: crate::runtime::AuthorityPosture,
        ports: Vec<PortLink>,
        store_error: Option<String>,
        drain_error: Option<String>,
        source_backlog: u64,
        steer_configured: bool,
        audit: SteerAudit,
        shadowed_routes: u64,
        kernel_delivered_routes: u64,
        null_drops: Option<u64>,
        neighbours_unplaced: Vec<String>,
        neighbour_moves: u64,
        neighbours_flooded: u64,
        fdb_unreadable: Option<String>,
        drift_uncovered: Vec<String>,
        drift_routes: usize,
        drift_pending: bool,
        drift_unreadable: Option<String>,
        drift_scope_stale: Option<String>,
        drift_v6: crate::drift::V6DriftState,
    ) -> Self {
        Self {
            state: sup.state(),
            steered: sup.is_steered(),
            steer_intended: sup.steer_intended(),
            steer_from_start: sup.steer_from_start(),
            steer_configured,
            steer_missing: audit.missing,
            steer_stray: audit.stray,
            steer_audit_unreadable: audit.unreadable,
            steer_v6_divert: audit.v6_divert,
            steer_v6_only: audit.v6_only,
            v6_half_held: audit.v6_half_held,
            v6_half_fault: audit.v6_half_fault,
            v4_only_steered_secs: audit.v4_only_steered_secs,
            handback: audit.handback,
            icmp6_source: audit.icmp6_source,
            mss_clamp: audit.mss_clamp,
            undead: sup.is_undead(),
            failures: sup.failures(),
            counts,
            pending_ops,
            parked_ops,
            api,
            fib,
            resync_deferred,
            fresh_hold,
            inbound_first: None,
            preserved_fib,
            seeded_door_refused: None,
            authority,
            awaiting_reconciliation: false,
            ports,
            ports_waiting: Vec::new(),
            local_routes_waiting: Vec::new(),
            v6_divert_waiting: Vec::new(),
            port_replan_pending: None,
            store_error,
            drain_error,
            source_backlog,
            steer_hold: None,
            steer_addition_held: sup.addition_held(),
            shadowed_routes,
            kernel_delivered_routes,
            unresolvable_named: Vec::new(),
            ix_waiting_named: Vec::new(),
            unresolvable_named_v6: Vec::new(),
            unresolvable_accepted_v6: Vec::new(),
            unresolvable_accepts_unmatched_v6: Vec::new(),
            null_drops,
            neighbour_counters: None,
            kernel_path: Vec::new(),
            queues_stuck: Vec::new(),
            neighbours_unplaced,
            neighbour_moves,
            neighbours_flooded,
            fdb_unreadable,
            drift_uncovered,
            drift_routes,
            drift_pending,
            drift_unreadable,
            drift_scope_stale,
            drift_scan_ms: None,
            drift_v6,
        }
    }

    /// The snapshot the supervision service publishes: every field from
    /// the supervisor and ONE [`crate::runtime::RuntimeStatus`], plus the
    /// two the runtime cannot know — API health, which the driver's
    /// detector owns, and the verdict, which the service keeps across the
    /// teardown that would erase the engine's copy.
    ///
    /// One constructor so that a test driving the loop by hand renders
    /// exactly what `packetframe status` would, rather than a hand-picked
    /// subset of it.
    pub fn from_runtime(
        sup: &Supervisor,
        rs: crate::runtime::RuntimeStatus,
        api: ApiHealth,
        fib: FibSync,
    ) -> Self {
        let mut snap = Self::observe_parts(
            sup,
            rs.counts,
            rs.pending_ops,
            rs.parked_ops,
            api,
            fib,
            rs.resync_deferred,
            rs.fresh_hold,
            rs.preserved_fib,
            rs.authority,
            rs.port_links,
            rs.store_error,
            rs.drain_error,
            rs.source_backlog,
            rs.steer_configured_ports > 0,
            SteerAudit {
                missing: rs.steer_missing,
                stray: rs.steer_stray,
                unreadable: rs.steer_audit_error,
                v6_divert: rs.steer_v6_divert,
                v6_only: rs.steer_v6_only,
                v6_half_held: rs.v6_half_held,
                v6_half_fault: rs.v6_half_fault,
                v4_only_steered_secs: rs.v4_only_steered_secs,
                handback: rs.handback,
                icmp6_source: rs.icmp6_source,
                mss_clamp: rs.mss_clamp,
            },
            rs.shadowed_routes,
            rs.kernel_delivered_routes,
            rs.null_drops,
            rs.neighbours_unplaced,
            rs.neighbour_moves,
            rs.neighbours_flooded,
            rs.fdb_unreadable,
            rs.drift_uncovered,
            rs.drift_routes,
            rs.drift_pending,
            rs.drift_unreadable,
            rs.drift_scope_stale,
            rs.drift_v6,
        );
        snap.steer_hold = rs.steer_hold;
        snap.ports_waiting = rs.ports_waiting;
        snap.local_routes_waiting = rs.local_routes_waiting;
        snap.v6_divert_waiting = rs.v6_divert_waiting;
        snap.port_replan_pending = rs.port_replan_pending;
        snap.inbound_first = rs.inbound_first;
        snap.seeded_door_refused = rs.seeded_door_refused;
        snap.awaiting_reconciliation = rs.awaiting_reconciliation;
        snap.neighbour_counters = rs.neighbour_counters;
        snap.kernel_path = rs.kernel_path;
        snap.queues_stuck = rs.queues_stuck;
        snap.drift_scan_ms = rs.drift_scan_ms;
        snap.unresolvable_named = rs.unresolvable_named;
        snap.ix_waiting_named = rs.ix_waiting_named;
        snap.unresolvable_named_v6 = rs.unresolvable_named_v6;
        snap.unresolvable_accepted_v6 = rs.unresolvable_accepted_v6;
        snap.unresolvable_accepts_unmatched_v6 = rs.unresolvable_accepts_unmatched_v6;
        snap
    }

    /// `Some((sampled, table))` when the verdict the `fib-synced` row
    /// reports was taken against too little of the IPv4 table installed
    /// now to vouch for it — [`crate::verify::covers`], the rule the
    /// first steer is held on and the verify re-run fires on, asked of
    /// the same numbers. One reading for the row and for `nominal`, so
    /// overall health cannot outrank the row.
    fn verify_outgrown(&self) -> Option<(usize, u64)> {
        let (sampled, table) = match &self.fib {
            FibSync::Verified { sampled, table, .. } | FibSync::Unfit { sampled, table, .. } => {
                (*sampled, *table)
            }
            FibSync::NeverVerified | FibSync::Failed { .. } => return None,
        };
        (!crate::verify::covers(sampled, table, self.counts.installed)).then_some((sampled, table))
    }

    /// The first-steer hold standing over a change to ports ALREADY
    /// steered: the supervisor recorded the addition as held
    /// (`Event::SteerHeld`, state left where it was), and the hold still
    /// answers for it. One reading for the steering row and `nominal`.
    fn held_addition(&self) -> Option<&crate::runtime::SteerHold> {
        self.steer_addition_held
            .then_some(self.steer_hold.as_ref())
            .flatten()
    }

    /// Ports that cannot forward.
    fn dead_ports(&self) -> Vec<&PortLink> {
        self.ports.iter().filter(|p| !p.forwards()).collect()
    }

    /// Ports that cannot forward AND that installed routes egress.
    fn blackhole_ports(&self) -> Vec<&PortLink> {
        self.ports.iter().filter(|p| p.blackhole()).collect()
    }

    /// Whether traffic is diverted into a VPP that cannot forward it
    /// correctly. The worst condition the module can be in, and the
    /// reason `overall` is not simply the max of the subsystems.
    ///
    /// Every arm is a live blackhole: no process behind the MCAM rules,
    /// a wedged one, a FIB never verified or known wrong, or a port
    /// whose link is down under paths that resolve through it.
    fn steered_but_broken(&self) -> bool {
        // A deferred adopted resync is steered with `fib` unverified BY
        // THIS DAEMON — deliberately: the table it forwards with was
        // verified by the previous daemon, and preserving it untouched is
        // the protection. Counting that as "steered but broken" would
        // report the safeguard as the module's worst fault for as long
        // as bird takes to reload.
        //
        // `Unfit` asks the LIVE counts instead of the verdict, because
        // that verdict is the one that outlives its condition. The
        // steering gates judge what it failed on from current counts, so
        // a box can be steered correctly with one still standing — an
        // unresolvable route that resolved, a steer made before the
        // re-run's debounce ran out — and treating that as a blackhole
        // paged for a dataplane forwarding 69k routes (rig, 2026-09-21;
        // then the verdict was an empty sample, which the first-steer
        // hold now has re-run before it admits a steer). What would
        // make it a real blackhole now is a hole in the table or no
        // table at all, and both of those are readable right here.
        // `withheld` deliberately does not count: withholding is the
        // designed response to a table that outgrew the heap, it has
        // never been "steered but broken", and `fib_health` already
        // reports it as Degraded.
        //
        // An EMPTY table counts whatever the verdict says. A verify that
        // passed stays `Verified` for good, and a table that drains to
        // nothing afterwards — an FRR session drop — read as healthy
        // while steered traffic died in VPP (rig, 2026-09-24).
        let table_empty = self.counts.installed == 0;
        let fib_broken = match &self.fib {
            FibSync::Unfit { .. } => self.counts.unresolvable > 0 || table_empty,
            other => !other.verified() || table_empty,
        };
        // A preserved FIB past its deferral gets the same exemption for
        // the same reason — verified by the previous process, kept on
        // purpose — but only while it holds routes: an empty one is a
        // blackhole whoever verified it.
        let preserved = self.preserved_fib && !table_empty;
        // An inbound-first steer is steered before the full verify by
        // design, over a subset its own verify vouched for, while the load
        // runs: its `direction dst` ports need only the routes that subset
        // holds (or the `local-route` VPP holds from attach), and the gate
        // admitted it only with every one of them installed.
        let inbound = self.inbound_steered().is_some();
        let fib_unverified = fib_broken && self.resync_deferred.is_none() && !preserved && !inbound;
        // BLACKHOLE ports, not dead ones — "under paths that resolve
        // through it" was this comment's claim all along, and the code
        // read every dark member as one. On the shadow (2026-08-14) a
        // steered, verified VPP with five deliberately-idle dark members
        // paged as the worst state in the system while forwarding
        // everything correctly; verify itself already draws the line at
        // `DeadInterface::in_use`.
        self.steered
            && (!self.state.has_process()
                || matches!(self.api, ApiHealth::Silent { .. })
                || fib_unverified
                // Early rules whose subset lost a route since they
                // landed, whatever the full verify said: what they divert
                // follows a covering route the wrong way.
                || self.inbound_holes().is_some()
                || !self.blackhole_ports().is_empty()
                // A port whose queues stopped: link up, routes right,
                // and everything routed out of it dropped at enqueue
                // (`crate::queue_health`, "While steered").
                || !self.queues_stuck.is_empty())
    }

    /// Structured report for `packetframe status`, circuit breakers and
    /// the Prometheus surface.
    pub fn report(&self) -> HealthReport {
        let mut subsystems = vec![
            self.process_health(),
            self.api_health(),
            self.fib_health(),
            self.steering_health(),
            self.ports_health(),
        ];
        subsystems.extend(self.fib_v6_health());
        subsystems.extend(self.handback_health());
        subsystems.extend(self.kernel_path_health());
        // Only present when the runtime actually failed to persist
        // something, so the subsystem list does not carry a permanent
        // "state-file: fine" row nobody reads.
        // Same shape and the same reason as the state-file row below:
        // present only when it actually failed, so there is no permanent
        // "route-feed: fine" line for an operator to learn to ignore.
        if let Some(e) = &self.drain_error {
            subsystems.push(SubsystemHealth {
                name: SUBSYS_ROUTE_FEED.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "route updates to VPP failing ({e}); {} at source, {} queued; retried \
                     every tick",
                    self.source_backlog, self.pending_ops
                )),
                last_success_age_seconds: None,
            });
        }
        if let Some(why) = &self.drift_scope_stale {
            subsystems.push(SubsystemHealth {
                name: SUBSYS_EXEMPT_DRIFT.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "{why}; exemptions cannot be judged; run: `packetframe reconfigure`"
                )),
                last_success_age_seconds: None,
            });
        } else if !self.drift_uncovered.is_empty() {
            // The read failure travels WITH the findings when both
            // exist. The runtime deliberately retains findings across
            // a failed scan (an unreadable kernel is not evidence the
            // routes went away), and presenting them alone reads as
            // current — while a route added since could be invisible
            // and a named one already gone (review finding).
            let stale = self
                .drift_unreadable
                .as_ref()
                .map(|why| format!("; last scan failed ({why}), list may be stale"));
            let (verb, them) = if self.drift_uncovered.len() == 1 {
                ("has", "it")
            } else {
                ("have", "them")
            };
            subsystems.push(SubsystemHealth {
                name: SUBSYS_EXEMPT_DRIFT.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "{} {verb} no steer-exempt; steered traffic to {them} drops in VPP{}",
                    capped(&self.drift_uncovered, "; "),
                    stale.unwrap_or_default()
                )),
                last_success_age_seconds: None,
            });
        } else if let Some(why) = &self.drift_unreadable {
            subsystems.push(SubsystemHealth {
                name: SUBSYS_EXEMPT_DRIFT.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "cannot read kernel routes ({why}); not watching; retried every minute"
                )),
                last_success_age_seconds: None,
            });
        } else if self.drift_pending {
            subsystems.push(SubsystemHealth {
                name: SUBSYS_EXEMPT_DRIFT.into(),
                state: HealthState::Degraded,
                message: Some(
                    "first scan of this config not finished; hold a first steer until it is".into(),
                ),
                last_success_age_seconds: None,
            });
        }
        subsystems.extend(self.drift_v6_health());
        subsystems.extend(self.icmp6_source_health());
        subsystems.extend(self.mss_clamp_health());
        if !self.neighbours_unplaced.is_empty() || self.fdb_unreadable.is_some() {
            let mut parts = Vec::new();
            if !self.neighbours_unplaced.is_empty() {
                parts.push(format!(
                    "VPP cannot reach {}; routes via them unresolvable; declare the VLAN on \
                     each member port the bridge spans (port … vlans)",
                    capped(&self.neighbours_unplaced, "; ")
                ));
            }
            if let Some(e) = &self.fdb_unreadable {
                parts.push(format!(
                    "bridge tables unreadable ({e}); placements frozen at the last read"
                ));
            }
            subsystems.push(SubsystemHealth {
                name: SUBSYS_FDB.into(),
                state: HealthState::Degraded,
                message: Some(parts.join("; ")),
                last_success_age_seconds: None,
            });
        }
        if let Some(e) = &self.store_error {
            subsystems.push(SubsystemHealth {
                name: SUBSYS_STATE_FILE.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "cannot persist state ({e}); a restart will cycle VPP, not adopt it"
                )),
                last_success_age_seconds: None,
            });
        }
        HealthReport {
            overall: self.overall(),
            subsystems,
        }
    }

    /// Overall state.
    ///
    /// **Not** the max of the subsystems, deliberately. A dead VPP is an
    /// `Unhealthy` *process* and simultaneously a correctly-forwarding
    /// *box*, because the eBPF tier has the traffic — so the maximum
    /// would report an outage that is not happening, on the module whose
    /// entire design premise is that its failure is survivable. What
    /// escalates to `Unhealthy` is either traffic diverted into
    /// something that cannot forward it, or a state that blocks recovery.
    fn overall(&self) -> HealthState {
        // Undead first: a process that survived SIGKILL may still be
        // DMAing through a VF we cannot release and blocks any restart.
        // Nothing recovers on its own from here.
        if self.undead {
            return HealthState::Unhealthy;
        }
        if self.steered_but_broken() {
            return HealthState::Unhealthy;
        }
        // Everything else is Degraded unless it is *positively* nominal.
        if self.nominal() {
            HealthState::Healthy
        } else {
            HealthState::Degraded
        }
    }

    /// The narrow set of conditions under which this module is doing its
    /// job. Stated as a whitelist on purpose.
    ///
    /// The first cut of `overall` enumerated the ways things go wrong and
    /// fell through to `Healthy`, which meant every condition nobody had
    /// thought of read as fine. Concretely: a first start sitting in
    /// `Starting`, `Syncing` or `Verifying` has a live process, no
    /// failures, an empty port list and clean route counts — so it
    /// reported `Healthy` while the API was still opening and the FIB had
    /// never been verified, and it *disagreed with its own subsystems*,
    /// which were reporting `Degraded` for exactly those reasons.
    ///
    /// Inverting it makes the default safe: a lifecycle state, port
    /// condition or ledger state that nothing here anticipates lands in
    /// `Degraded`, which is an honest "this module is impaired" rather
    /// than a false all-clear. Same discipline as [`StatusSnapshot`]
    /// having no `Default`.
    ///
    /// Note `Ready` counts as arrived: it is the deliberate
    /// all-members-verified-nothing-steered staging state, which is a
    /// designed resting place rather than an impairment. Every state
    /// short of it — including the whole of a first convergence — is a
    /// module that is not yet forwarding anything, and says so.
    fn nominal(&self) -> bool {
        // Arrived: verified and either steered or deliberately staged.
        matches!(self.state, State::Ready | State::Steered)
            && self.fib.verified()
            // ...over the table that is there now, not a fraction of it:
            // the `fib-synced` row says Degraded for a verdict the table
            // has outgrown, from the same reading.
            && self.verify_outgrown().is_none()
            && matches!(self.api, ApiHealth::Answering { .. })
            && self.failures == 0
            // A complete table. Withheld and unresolvable are real
            // degradation even when everything else is clean.
            && !self.counts.degraded()
            // And a table at all. An empty one offloads nothing, and
            // `fib_health` says Degraded for it — `overall` must not
            // outrank its own subsystems (rig, 2026-09-24: a drained
            // feed read Healthy on a verify 23 minutes old).
            && self.counts.installed > 0
            // Under `v6 on`, an incomplete v6 table too: the operator
            // asked for it, and the `fib-v6` row says Degraded for it —
            // the same don't-outrank-the-subsystems rule. It gates no
            // steering (see `SinkCounts`); this is honesty, not a gate.
            && !self.counts.v6.is_some_and(|v| v.degraded())
            // Membership is all-or-nothing, so "no ports" is not a
            // vacuous pass — it means nothing was ever attached.
            && !self.ports.is_empty()
            // ALL dead ports, idle ones included — deliberately stricter
            // than `steered_but_broken`, which only counts blackholes. A
            // dark-idle member is lost redundancy: real degradation, an
            // honest Degraded, and the ports row says so — `overall`
            // must not outrank its own subsystems. What a dark-idle
            // member must NOT do is page (severity, above) or retain
            // failure history forever ([`Self::failure_episode_over`]).
            && self.dead_ports().is_empty()
            // Steering wanted but absent: a broken rollout, not staging.
            && (self.steered || !self.steer_intended)
            // ...or partly absent: an addition held over ports already
            // steered, which the steering row says Degraded for.
            && self.held_addition().is_none()
            // Convergence is fine and the interfaces work, but the next
            // daemon restart will refuse adoption and cycle a VPP that
            // was forwarding. Nominal has to mean "and it will survive a
            // restart", or the whitelist quietly stops covering the one
            // failure whose consequence is deferred.
            && self.store_error.is_none()
            // A drain that is failing means VPP's FIB is drifting away
            // from bird's with every update it misses. Nothing restarts
            // over it by design, which is exactly why it must not read as
            // nominal.
            && self.drain_error.is_none()
            // A host the FDB places behind an undeclared port is being
            // delivered to the wrong wire by VPP right now. Detection
            // only — the remedy is the operator's — but it must not
            // read as healthy while it stands.
            && self.neighbours_unplaced.is_empty()
            && self.fdb_unreadable.is_none()
            // An uncovered kernel path is traffic that will vanish the
            // moment the port steers — and did, for three weeks,
            // under a health surface that said Healthy throughout.
            && self.drift_uncovered.is_empty()
            // And a tripwire that cannot read the kernel is not a
            // quiet tripwire.
            && self.drift_unreadable.is_none()
            // Nor is one that cannot tell which config the NIC holds,
            // nor one that has not yet looked at this config at all.
            && self.drift_scope_stale.is_none()
            && !self.drift_pending
            // The IPv6 half, the same way — while it runs at all, which
            // is only while some port diverts IPv6.
            && self.drift_v6.quiet()
            // Diverted IPv6 that gets no Time Exceeded and no Packet Too
            // Big from VPP: a PMTUD black hole for any flow whose path
            // MTU shrinks at VPP, and a `*` hop in every traceroute. The
            // `icmp6-source` row says so, from the same predicate.
            && !self.v6_errors_unsourced()
            // A configured MSS clamp VPP does not apply: steered SYNs to
            // or from that VLAN leave unclamped (the `mss-clamp` row).
            && self.mss_clamp.healthy()
            // A v6 diversion held back for the hand-back path is traffic
            // the operator asked to divert and the module is not — the
            // `v6-handback` row says Degraded, and overall must not
            // outrank it.
            && !self.handback_withholding()
            // Exempt traffic dying in a steered port's kernel receive:
            // the 2026-10-07 signature. The `kernel-path` row says
            // Degraded for it, so overall must too.
            && !self.kernel_path.iter().any(crate::kernel_path::PortReport::dropping)
            // Kernel receive queues that drop every frame hashed to them.
            // The row says Unhealthy, as it is a blackhole for those
            // flows; overall stays at Degraded, because it is the
            // kernel's queues and not a steered VPP that cannot forward
            // (the module docs' principle), and unsteering would not
            // help.
            && !self.kernel_path.iter().any(crate::kernel_path::PortReport::dead)
            // Dead queues taken out of RSS lose no flow, and the port
            // still needs a re-open: the row says Degraded, so does
            // overall, until the queues are seen repaired.
            && !self
                .kernel_path
                .iter()
                .any(crate::kernel_path::PortReport::worked_around)
    }

    /// `"; N kernel-delivered"` for the `fib-synced` row when any
    /// mirror prefix is left to the kernel, so a count that moved out of
    /// `unresolvable` is seen to have gone somewhere.
    fn kernel_delivered_note(&self) -> String {
        let mut s = if self.kernel_delivered_routes == 0 {
            String::new()
        } else {
            format!("; {} kernel-delivered", self.kernel_delivered_routes)
        };
        s.push_str(&self.ix_waiting_note());
        s
    }

    /// The routes waiting on exchange members, on every form of the
    /// `fib-synced` row: a designed state that degrades nothing, said
    /// because those routes are out of VPP all the same.
    fn ix_waiting_note(&self) -> String {
        if self.counts.ix_waiting == 0 {
            return String::new();
        }
        format!(
            "; {}",
            crate::verify::ix_waiting_clause(self.counts.ix_waiting, &self.ix_waiting_named)
        )
    }

    /// The `kernel-path` row: present while any port has rules in the
    /// ledger, one clause per port.
    ///
    /// DEGRADED, port named, when a port's PF drops at
    /// [`crate::kernel_path::DROPS_DEGRADED_PER_SEC`]: that is exempt
    /// traffic — NAT return paths, LAN, IX — dying in the kernel's
    /// receive, the 2026-10-07 incident's signature, which ran a week
    /// with no surface saying anything until BGP fell. Every other
    /// finding is said, not degraded: a queue-0 fallback with its IRQ on
    /// a CPU of its own is the designed answer to a driver without RSS,
    /// and forwards correctly until it is outrun — at which point the
    /// drop arm fires.
    ///
    /// UNHEALTHY, port and queues named, when a port has dead receive
    /// queues ([`crate::kernel_path::DeadQueueWatch`]) still in its RSS
    /// spread: every flow RSS hashes onto them is lost however lightly
    /// the port is loaded, and no restart of PacketFrame or VPP brings
    /// them back. Also when queues taken out of RSS still get frames.
    ///
    /// DEGRADED while PacketFrame holds dead queues out of RSS
    /// ([`crate::rss_avoid`]): nothing is lost, and the queues stay
    /// broken until the port is re-opened. Never Healthy before that,
    /// however long the evidence has been quiet.
    fn kernel_path_health(&self) -> Option<SubsystemHealth> {
        if self.kernel_path.is_empty() {
            return None;
        }
        let mut clauses = Vec::new();
        let mut dropping = Vec::new();
        for p in &self.kernel_path {
            // Facts only where they differ from the designed shape: RSS
            // keeps with nothing pinned say nothing.
            let mut notes: Vec<String> = Vec::new();
            match (&p.verdict, p.observed_rss, p.observed_queue0) {
                (Some(v), _, q0) if v.form == crate::ntuple::KeepForm::Rss => {
                    if q0 > 0 {
                        notes.push(format!(
                            "{q0} keep(s) pinned to queue 0; run: `packetframe reconfigure`"
                        ));
                    }
                }
                (Some(v), _, _) => notes.push(format!(
                    "keeps on queue 0 ({})",
                    v.why.as_deref().unwrap_or("driver declined RSS")
                )),
                (None, 0, 0) => notes.push("no keep rules".to_string()),
                (None, rss, q0) => notes.push(format!(
                    "keeps inherited ({rss} RSS, {q0} queue 0); next steer rewrites them"
                )),
            }
            match &p.irq {
                Some(crate::kernel_path::Queue0Irq::Placed { irq, cpu, .. }) => {
                    match &p.irq_delivered_on {
                        Some(on) if *on != cpu.to_string() => notes.push(format!(
                            "queue-0 IRQ {irq} on cpu {on}, not {cpu}; next steer re-places it"
                        )),
                        _ => notes.push(format!("queue-0 IRQ {irq} on cpu {cpu}")),
                    }
                }
                Some(crate::kernel_path::Queue0Irq::Unplaced { why }) => notes.push(format!(
                    "queue-0 IRQ not moved ({why}){}",
                    p.irq_delivered_on
                        .as_ref()
                        .map(|on| format!(", on cpu {on}"))
                        .unwrap_or_default()
                )),
                None => {}
            }
            let traffic = match (&p.rates, &p.unreadable) {
                (Some(r), _) => format!(
                    "{} fps{}, {}",
                    thousands(r.rx_fps.round() as u64),
                    r.queue0_share()
                        .map(|s| format!(", queue 0 at {:.0}%", s * 100.0))
                        .unwrap_or_default(),
                    if r.drops_ps.round() == 0.0 {
                        "no drops".to_string()
                    } else {
                        format!("{} drops/s", thousands(r.drops_ps.round() as u64))
                    }
                ),
                (None, Some(e)) => format!("counters unreadable ({e})"),
                (None, None) => "counters pending".to_string(),
            };
            if p.dropping() {
                dropping.push(p);
            }
            // The one thing no readback can prove: that the driver
            // programs the RSS action it echoes back.
            if p.rss_suspect() {
                notes.push(
                    "queue 0 takes most receive despite RSS keeps; compare rxq frames in \
                     ethtool -S"
                        .to_string(),
                );
            }
            if let Some(why) = &p.dead_unconfirmed {
                notes.push(why.clone());
            }
            let mut clause = format!("{} {traffic}", p.iface);
            for n in notes {
                clause.push_str("; ");
                clause.push_str(&n);
            }
            clauses.push(clause);
        }
        let queues_word = |n: usize| if n > 1 { "queues" } else { "queue" };
        let mut dead: Vec<String> = Vec::new();
        for p in self.kernel_path.iter().filter(|p| p.dead()) {
            let unavoided = p.dead_unavoided();
            if !unavoided.is_empty() {
                let many = unavoided.len() > 1;
                let fix = p.counters.as_ref().map_or_else(String::new, |c| {
                    format!(
                        "; until then take {} out of RSS: `{}`",
                        if many { "them" } else { "it" },
                        crate::kernel_path::rss_avoid_command(
                            &p.iface,
                            c.queues,
                            &p.dead_or_avoided()
                        )
                    )
                });
                let not_done = p
                    .avoid_failed
                    .as_ref()
                    .map(|why| format!(" (not done automatically: {why})"))
                    .unwrap_or_default();
                dead.push(format!(
                    "{} rx {} {} take{} no frames and the NIC drops every frame hashed to \
                     {}; a fresh VPP does not fix this, re-opening the port does{fix}{not_done}",
                    p.iface,
                    queues_word(unavoided.len()),
                    crate::kernel_path::queue_list(&unavoided),
                    if many { "" } else { "s" },
                    if many { "them" } else { "it" },
                ));
            }
            let leaking = p.leaking();
            if !leaking.is_empty() {
                dead.push(format!(
                    "{} rx {} {} taken out of RSS still get frames: the NIC did not take the \
                     table; re-open the port",
                    p.iface,
                    queues_word(leaking.len()),
                    crate::kernel_path::queue_list(leaking),
                ));
            }
        }
        let worked: Vec<String> = self
            .kernel_path
            .iter()
            .filter_map(|p| {
                let a = p.avoided.as_ref()?;
                let healthy: Vec<u32> = a
                    .queues
                    .iter()
                    .copied()
                    .filter(|q| !a.leaking.contains(q))
                    .collect();
                if healthy.is_empty() {
                    return None;
                }
                Some(format!(
                    "{} rx {} {} dead, worked around (out of RSS); port needs re-open{}",
                    p.iface,
                    queues_word(healthy.len()),
                    crate::kernel_path::queue_list(&healthy),
                    a.unchecked
                        .as_ref()
                        .map(|u| format!(" (repair not checkable: {u})"))
                        .unwrap_or_default()
                ))
            })
            .collect();
        if !dead.is_empty() {
            let also = if worked.is_empty() {
                String::new()
            } else {
                format!("{}. ", worked.join(". "))
            };
            return Some(SubsystemHealth {
                name: SUBSYS_KERNEL_PATH.into(),
                state: HealthState::Unhealthy,
                message: Some(format!(
                    "KERNEL QUEUES DEAD: {}. Exempt traffic RSS puts on those queues is lost. \
                     {also}{}",
                    dead.join(". "),
                    clauses.join(". ")
                )),
                last_success_age_seconds: None,
            });
        }
        if !worked.is_empty() {
            let drops: Vec<String> = dropping
                .iter()
                .map(|p| {
                    format!(
                        "{} dropping {} frames/s in kernel receive",
                        p.iface,
                        thousands(p.rates.map_or(0.0, |r| r.drops_ps).round() as u64)
                    )
                })
                .collect();
            let drops = if drops.is_empty() {
                String::new()
            } else {
                format!("{}. ", drops.join(". "))
            };
            return Some(SubsystemHealth {
                name: SUBSYS_KERNEL_PATH.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "KERNEL QUEUES WORKED AROUND: {}. {drops}{}",
                    worked.join(". "),
                    clauses.join(". ")
                )),
                last_success_age_seconds: None,
            });
        }
        if dropping.is_empty() {
            return Some(SubsystemHealth {
                name: SUBSYS_KERNEL_PATH.into(),
                state: HealthState::Healthy,
                message: Some(clauses.join(". ")),
                last_success_age_seconds: None,
            });
        }
        let named: Vec<String> = dropping
            .iter()
            .map(|p| {
                let r = p.rates.expect("dropping() requires rates");
                let fix = if p.pins_queue0() {
                    format!(
                        "fix: pin the {}-rxtx-0 IRQ to an idle CPU outside VPP's cores",
                        p.iface
                    )
                } else {
                    format!(
                        "RSS queues outrun; check per-queue load with `ethtool -S {}`",
                        p.iface
                    )
                };
                format!(
                    "{} dropping {} frames/s in kernel receive{}; {fix}",
                    p.iface,
                    thousands(r.drops_ps.round() as u64),
                    r.queue0_share()
                        .map(|s| format!(" (queue 0 at {:.0}%)", s * 100.0))
                        .unwrap_or_default()
                )
            })
            .collect();
        Some(SubsystemHealth {
            name: SUBSYS_KERNEL_PATH.into(),
            state: HealthState::Degraded,
            message: Some(format!(
                "{}; exempt traffic (BGP, NAT return, steer-exempt) is being lost",
                named.join(". ")
            )),
            last_success_age_seconds: None,
        })
    }

    /// The target diverts IPv6 and the hand-back path is not ready, so the
    /// v6 half of steering is held back.
    fn handback_withholding(&self) -> bool {
        self.handback.as_ref().is_some_and(|h| h.wanted && !h.ready)
    }

    /// The `v6-handback` row: absent unless the path is wanted or built.
    fn handback_health(&self) -> Option<SubsystemHealth> {
        let h = self.handback.as_ref()?;
        let routes = match h.owned {
            Some(n) if n != h.routes => format!("{} of {n} /128s handed back", h.routes),
            _ => format!("{} /128s handed back", h.routes),
        };
        let (state, message) = if h.wanted && !h.ready {
            // Only the pieces that are wrong: those are what to look at.
            let mut faults: Vec<String> = Vec::new();
            if !h.veth {
                faults.push(format!(
                    "veth {} missing or down",
                    crate::handback::KERNEL_IF
                ));
            }
            if !h.guard {
                faults.push("guard ACL missing or drifted".to_string());
            }
            match (&h.vpp_if, h.vpp_up) {
                (Some(name), false) => faults.push(format!("VPP interface {name} down")),
                (None, _) => faults.push("VPP interface absent".to_string()),
                (Some(_), true) => {}
            }
            if faults.is_empty() {
                faults.push(routes.clone());
            }
            (
                HealthState::Degraded,
                format!(
                    "IPv6 diversion held: {}{}; IPv4 unaffected; retried every {}s",
                    faults.join(", "),
                    h.error
                        .as_ref()
                        .map(|e| format!("; last error: {e}"))
                        .unwrap_or_default(),
                    crate::handback::RETRY_EVERY.as_secs()
                ),
            )
        } else if h.wanted {
            (
                HealthState::Healthy,
                format!(
                    "{routes}{}",
                    h.tx_packets
                        .map(|n| format!(", {n} packets to the kernel"))
                        .unwrap_or_default()
                ),
            )
        } else {
            (
                HealthState::Healthy,
                format!("built, unused (no port has v6-divert); {routes}"),
            )
        };
        Some(SubsystemHealth {
            name: SUBSYS_HANDBACK.into(),
            state,
            message: Some(message),
            last_success_age_seconds: None,
        })
    }

    /// Some port diverts IPv6 into VPP (the INSTALLED rules say so, not
    /// the config) and VPP holds no global IPv6 address to source ICMPv6
    /// errors from, so it drops every one it would originate —
    /// `ip6-icmp-error` sends to error-drop when source selection finds
    /// nothing (VPP v26.06 `src/vnet/ip/icmp6.c`; see
    /// [`crate::attach::ensure_loopback_address6`]).
    ///
    /// One predicate for the row and for [`Self::nominal`], so the two
    /// cannot disagree about it.
    fn v6_errors_unsourced(&self) -> bool {
        !self.steer_v6_divert.is_empty() && self.icmp6_source.is_none()
    }

    /// The `icmp6-source` row: present only while
    /// [`Self::v6_errors_unsourced`], like `exempt-drift-v6` — no
    /// permanent "fine" line.
    ///
    /// Degraded rather than informational, on the precedent of the rows
    /// beside it: `nominal` refuses every condition under which traffic
    /// VPP carries is silently lost (an uncovered kernel path, an unplaced
    /// neighbour), and a lost Packet Too Big is that — the sender never
    /// learns to shrink, so its large packets vanish at VPP, visible only
    /// in VPP's own error counters. It pages nothing (only `steered_but_broken` and an
    /// undead process are Unhealthy) and gates no steering; the remedy is
    /// one restart-only directive.
    fn icmp6_source_health(&self) -> Option<SubsystemHealth> {
        if !self.v6_errors_unsourced() {
            return None;
        }
        Some(SubsystemHealth {
            name: SUBSYS_ICMP6_SOURCE.into(),
            state: HealthState::Degraded,
            message: Some(format!(
                "IPv6 diverted on {} but VPP has no global IPv6 to source ICMPv6 errors; \
                 traceroute and PMTUD break; set: `loopback-address6 <address>` (restart)",
                self.steer_v6_divert.join(", ")
            )),
            last_success_age_seconds: None,
        })
    }

    /// The `mss-clamp` row: present only while some `mss-clamp vlan` line
    /// is configured. Healthy when every one is in place in VPP, Degraded
    /// while any is not, which also holds the first steer
    /// ([`SinkCounts::mss_clamps_missing`]).
    fn mss_clamp_health(&self) -> Option<SubsystemHealth> {
        if self.mss_clamp.configured.is_empty() && self.mss_clamp.not_cleared.is_empty() {
            return None;
        }
        let vlans = |v: &[u16]| {
            v.iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        Some(if self.mss_clamp.healthy() {
            SubsystemHealth {
                name: SUBSYS_MSS_CLAMP.into(),
                state: HealthState::Healthy,
                message: Some(format!(
                    "vlan {} clamped",
                    vlans(&self.mss_clamp.configured)
                )),
                last_success_age_seconds: None,
            }
        } else if !self.mss_clamp.in_place() {
            SubsystemHealth {
                name: SUBSYS_MSS_CLAMP.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "not in place: {}; first steer held until it is",
                    self.mss_clamp
                        .missing
                        .iter()
                        .map(|(v, why)| format!("vlan {v}: {why}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                )),
                last_success_age_seconds: None,
            }
        } else {
            SubsystemHealth {
                name: SUBSYS_MSS_CLAMP.into(),
                state: HealthState::Degraded,
                message: Some(format!(
                    "removed clamp still set: {}; retried each VLAN refresh",
                    self.mss_clamp
                        .not_cleared
                        .iter()
                        .map(|(_, why)| why.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                )),
                last_success_age_seconds: None,
            }
        })
    }

    /// The `exempt-drift-v6` row, when the IPv6 half has something to say.
    ///
    /// Silent while inactive: no port diverts v6, so no v6 destination
    /// can reach VPP and there is no v6 verdict to give. Silent too while
    /// the whole tripwire is pending or cannot tell which config the NIC
    /// holds — the `exempt-drift` row already says so, for both halves,
    /// and a second row repeating it would only double the noise.
    ///
    /// Findings a `drift-accept6` covers are named AFTER the unaccepted
    /// ones and degrade nothing: with only those (or only an accept that
    /// matches nothing) the row is Healthy and carries them as a note, so
    /// a decision already made stays visible without keeping the row red
    /// and hiding the next real finding behind it.
    fn drift_v6_health(&self) -> Option<SubsystemHealth> {
        let v6 = &self.drift_v6;
        if !v6.active || self.drift_scope_stale.is_some() || self.drift_pending {
            return None;
        }
        let degraded = if !v6.lines.is_empty() {
            // Retained across a failed read, so the failure travels with
            // them — the same rule, and the same reason, as the v4 row.
            let stale = v6
                .unreadable
                .as_ref()
                .map(|why| format!("; last scan failed ({why}), list may be stale"));
            Some(format!(
                "{}: VPP cannot take these; diverted IPv6 to them drops; fix: the feed or port \
                 vlans, steer-keep6, drop v6-divert, or drift-accept6 <prefix>{}",
                capped(&v6.lines, "; "),
                stale.unwrap_or_default()
            ))
        } else {
            v6.unreadable.as_ref().map(|why| {
                format!(
                    "cannot read kernel IPv6 routes ({why}); not watching; retried every minute"
                )
            })
        };
        let (state, message) = match (degraded, drift_v6_acceptance_note(v6)) {
            (Some(d), Some(note)) => (HealthState::Degraded, format!("{d}; {note}")),
            (Some(d), None) => (HealthState::Degraded, d),
            (None, Some(note)) => (HealthState::Healthy, note),
            (None, None) => return None,
        };
        Some(SubsystemHealth {
            name: SUBSYS_EXEMPT_DRIFT_V6.into(),
            state,
            message: Some(message),
            last_success_age_seconds: None,
        })
    }

    /// Whether the CURRENT failure episode is over — the release
    /// condition for the retained failure reasons
    /// ([`crate::service::Published::last_failures`], the `last-tick`
    /// row).
    ///
    /// NOT [`Self::nominal`], deliberately, though it is nominal's
    /// clauses minus the conditions that are not failures. Nominal is
    /// "this module is doing its job with nothing worth a look"; this is
    /// "the machinery that was failing has been observed working again".
    /// The difference is the degradations that are designed, and
    /// possibly permanent: a dark-idle member (the primary's uncabled
    /// eth5 never comes up, by discipline) and a table withheld at
    /// capacity keep the module honestly Degraded for as long as they
    /// hold. The clear used to key on published health returning to
    /// `Healthy`, and on the shadow (2026-08-14, post-storm) that meant
    /// `vpp-process` read healthy with zero failures while `last-tick`
    /// still carried the entire storm history — five dark-idle members
    /// pinned overall at not-Healthy, so the clear could never fire on
    /// the very posture the box is designed to hold.
    ///
    /// Every clause here is the recovery observation for a class of
    /// retained reason:
    /// - `Ready`/`Steered` with zero failures: the supervisor completed
    ///   a verified-healthy cycle, releasing spawn/attach/teardown
    ///   reasons. (`failures == 0` alone is NOT sufficient — a refused
    ///   steer never increments it, which is why the next clause
    ///   exists.)
    /// - a passing verify and an answering API: verify summaries and
    ///   wedge reasons describe a condition that is gone.
    /// - steering matching intent: a refused steer's reason lives
    ///   exactly as long as the want it left behind.
    /// - no blackhole member: an in-use dark port is a live fault even
    ///   when everything above recovered. Idle dark ports deliberately
    ///   do not hold the episode open.
    /// - no store or drain error: both are active failures with their
    ///   own retained rows, and an episode that "ends" while they
    ///   persist would drop reasons that may share their cause.
    ///
    /// What is deliberately absent: `counts.degraded()`. Withholding is
    /// the designed response to a table that outgrew the box, not a
    /// failure, and unresolvable routes cannot coexist with the passing
    /// verify required above (`fib_correct` fails on them).
    pub(crate) fn failure_episode_over(&self) -> bool {
        !self.undead
            && matches!(self.state, State::Ready | State::Steered)
            && self.failures == 0
            && self.fib.verified()
            && matches!(self.api, ApiHealth::Answering { .. })
            && (self.steered || !self.steer_intended)
            && self.blackhole_ports().is_empty()
            && self.store_error.is_none()
            && self.drain_error.is_none()
    }

    fn process_health(&self) -> SubsystemHealth {
        let (state, message) = if self.undead {
            (
                HealthState::Unhealthy,
                Some("survived SIGKILL; VFs and hugepages held, restart blocked".into()),
            )
        } else {
            match self.state {
                State::Stopped => (HealthState::Degraded, Some("stopped".into())),
                State::Backoff => (
                    HealthState::Degraded,
                    Some(format!("restarting after {} failure(s)", self.failures)),
                ),
                State::Starting => (HealthState::Degraded, Some("starting".into())),
                s => {
                    let msg = (self.failures > 0)
                        .then(|| format!("{} failure(s) since last healthy", self.failures));
                    // A running process with a clean history is the only
                    // healthy case; everything else says why.
                    let st = if self.failures > 0 {
                        HealthState::Degraded
                    } else {
                        HealthState::Healthy
                    };
                    let _ = s;
                    (st, msg)
                }
            }
        };
        SubsystemHealth {
            name: SUBSYS_PROCESS.into(),
            state,
            message,
            // "Last successful operation" has no meaning for a process
            // that is either running or not; inventing one would put a
            // number on a dashboard that nothing can act on.
            last_success_age_seconds: None,
        }
    }

    fn api_health(&self) -> SubsystemHealth {
        SubsystemHealth {
            name: SUBSYS_API.into(),
            state: self.api.state(),
            message: self.api.message(),
            last_success_age_seconds: self.api.last_success_age(),
        }
    }

    fn fib_health(&self) -> SubsystemHealth {
        let (state, message) = match &self.fib {
            // Checked before the steered arm below, deliberately: a
            // deferred adopted resync IS steered — the whole point of the
            // deferral is leaving a forwarding VPP alone — and the
            // steered arm's "traffic steered into an unverified FIB"
            // would report the designed protection as the worst fault
            // the module has. The FIB in question was verified by the
            // previous daemon and is being deliberately preserved; what
            // the operator needs is the reason convergence has not
            // started, not an alarm that invites them to restart it.
            FibSync::NeverVerified if self.resync_deferred.is_some() => {
                let (have, want) = self.resync_deferred.expect("checked above");
                // Two phases, two messages: below the floor the source
                // is plainly still loading; at or above it the gate is
                // waiting for the growth to stop, because a loading
                // feed passes through every count on its way to full
                // and only quiescence says "done".
                use crate::runtime::AuthorityPosture;
                // ORDER MATTERS, and every arm names its posture. The
                // veto arm goes FIRST because it is the one case where
                // the floor is irrelevant — the authority blocks release
                // at any table size — and when it sat after the
                // unconditional below-floor arm, a vetoing box below the
                // floor was told it had "no authority" and should enable
                // `require-table-complete`, which was already enabled and
                // was the thing blocking it (review finding).
                //
                // What carries the traffic meanwhile is the supervisor's
                // belief about the NIC (`steered`), not the deferral's. A
                // steered adoption is what defers, so it is usually the
                // adopted FIB. Not always: the dump path takes the traffic
                // off VPP before it reads the FIB, and leaves it off when
                // the feed spoils that release (a reconnect or a burst
                // during the dump) until the diff runs; `steer off` takes
                // it off too. Then the eBPF tier carries everything, and
                // naming the adopted FIB sends an operator to the idle tier.
                let forwarding = if self.steered {
                    "adopted FIB forwarding"
                } else {
                    "traffic on eBPF"
                };
                let msg = if self.authority == AuthorityPosture::Vetoing {
                    // Persistent by construction, in BOTH senses now:
                    // `Vetoing` is only `AuthorityMismatch` (the one
                    // verdict waiting cannot fix), and only after two
                    // distinct samples have reported it. So this text no
                    // longer has to hedge its remedy — the confirmation
                    // it used to ask the operator to perform is what
                    // produced the posture. See
                    // `authority_fault_confirmed`.
                    format!(
                        "resync deferred: authority vetoes release, its count cannot describe \
                         the {have}-route mirror (2 checks); waiting won't clear it; check \
                         integrity-authority, or set `require-table-complete off` and restart; \
                         {forwarding}, only steer off accepted"
                    )
                } else if self.authority == AuthorityPosture::AwaitingAuthority {
                    // Blocked, but self-clearing: no report yet, one that
                    // aged out, or a mirror still short. Deliberately
                    // does NOT tell the operator to go looking — the next
                    // check releases it, and sending someone after a
                    // startup transient is how a healthy box gets
                    // "fixed" into a broken one.
                    format!(
                        "resync deferred: authority has not attested yet ({have} routes, \
                         floor {want}); releases itself; {forwarding}"
                    )
                } else if have < want && self.authority == AuthorityPosture::Attesting {
                    format!(
                        "resync deferred: {have} routes, below floor {want}; the authority \
                         releases it within one interval; {forwarding}"
                    )
                } else if have < want && self.authority == AuthorityPosture::DemotedByFlap {
                    format!(
                        "resync deferred: {have} routes, below floor {want}; feed reconnected, \
                         waits for InitiationComplete; {forwarding}"
                    )
                } else if have < want {
                    // Reachable only with NO authority now: every other
                    // posture is claimed by an arm above, which is what
                    // makes this text's "with no authority" accurate
                    // rather than an assumption.
                    format!(
                        "resync deferred: {have} routes, below floor {want}; if that is the \
                         whole table, set expected-routes within 16x of it or configure \
                         integrity-authority; {forwarding}"
                    )
                } else if self.awaiting_reconciliation {
                    // The floor is met, and what is outstanding is the
                    // door's own evidence that the dump is complete. Only
                    // the unattested and demoted postures reach this: an
                    // attesting authority is that evidence.
                    let why = if self.authority == AuthorityPosture::DemotedByFlap {
                        "feed reconnected"
                    } else {
                        "no authority"
                    };
                    format!(
                        "resync deferred: {have} routes (floor {want} met); {why}, waits for \
                         InitiationComplete; {forwarding}"
                    )
                } else {
                    format!(
                        "resync deferred: {have} routes (floor {want} met); diff runs once the \
                         source goes quiet; {forwarding}"
                    )
                };
                // Whichever posture is reported: the refusal is a fact about
                // the two ledgers, not about the authority or the floor, and
                // it explains why a steered restart that would otherwise
                // have verified within seconds is waiting out the replay.
                let msg = match &self.seeded_door_refused {
                    Some(refused) => format!("{msg}; {}", refused.brief()),
                    None => msg,
                };
                (HealthState::Degraded, Some(msg))
            }
            // Past the preserved-ledger deferral and before this
            // process's verify: steered by design, on a FIB the previous
            // process verified. Checked before the steered arm for the
            // same reason the deferral arm is — and only over a table
            // that holds routes, as `steered_but_broken` decides.
            FibSync::NeverVerified if self.preserved_fib && self.counts.installed > 0 => (
                HealthState::Degraded,
                Some(format!(
                    "resyncing the preserved FIB ({} routes); verify next",
                    self.counts.installed
                )),
            ),
            // An inbound-first steer: the `direction dst` ports steered
            // over a subset that its own verify vouched for, while the
            // rest loads. Before the alarm below, which it is not.
            FibSync::NeverVerified if self.steered && self.inbound_steered().is_some() => {
                let (after, routes) = self.inbound_steered().expect("checked above");
                (
                    HealthState::Degraded,
                    Some(format!(
                        "fresh convergence: {} routes; direction dst ports steered {}s in over \
                         {routes} verified route(s) overlapping the allowlist; the full verify \
                         follows the load",
                        self.counts.installed,
                        after.as_secs()
                    )),
                )
            }
            FibSync::NeverVerified if self.steered && self.inbound_holes().is_some() => (
                HealthState::Unhealthy,
                Some(format!(
                    "direction dst ports steered inbound-first, and the allowlist's routes no \
                     longer hold: {}",
                    self.inbound_holes().expect("checked above")
                )),
            ),
            FibSync::NeverVerified if self.steered => (
                HealthState::Unhealthy,
                Some("traffic steered into an unverified FIB".into()),
            ),
            // The FRESH counterpart of the deferral arm above, and
            // AFTER the steered arm deliberately: a fresh hold is never
            // steered (fresh spawns cannot be), so if the two ever
            // coexist something upstream broke and the steered alarm is
            // the one that must win. Unlike the adopted deferral nothing
            // here is being protected — routes install as they arrive —
            // so the row answers what an operator watching minutes of
            // `Syncing` actually needs: this is the designed path, and
            // here is what releases it (w10, 2026-08-13: ~5 minutes of
            // hold behind bird's dump on the primary).
            FibSync::NeverVerified if self.fresh_hold.is_some() => {
                let (have, want) = self.fresh_hold.expect("checked above");
                let msg = if want == 0 {
                    format!(
                        "fresh convergence: {have} routes; verify waits for the authority's \
                         first report (require-table-complete)"
                    )
                } else {
                    format!(
                        "fresh convergence: {have} of {want} routes; verify waits for the \
                         authority (require-table-complete)"
                    )
                };
                (HealthState::Degraded, Some(msg))
            }
            FibSync::NeverVerified => (HealthState::Degraded, Some("not yet verified".into())),
            // Degraded, not Unhealthy. The supervisor routed this to a
            // hold rather than a teardown, and the summary it carries
            // says so in its own words ("steering refused, no restart").
            // Paging on it contradicted the line it was paging with.
            //
            // The age and the LIVE counts ride along because this is the
            // verdict that outlives its condition: verification is a
            // convergence-time gate, and the steering gates judge what it
            // failed on from current counts, not from this snapshot.
            // Reading `INCOMPLETE ... sampled=0` against 69k installed
            // routes and no way to tell which is current is the shape
            // this row is answering for. (A verdict that old is also one
            // the table has outgrown, so it is re-run before a first
            // steer is admitted — and the row says so.)
            // Same escalation as the `Verified` arm: steered into an
            // empty table is the fault now, whatever the stale verdict
            // says, and the row must agree with `overall` (review
            // finding).
            FibSync::Unfit { .. } if self.counts.installed == 0 && self.steered => (
                HealthState::Unhealthy,
                Some(
                    "0 routes installed while steered; steered traffic drops in VPP until \
                     steering comes down"
                        .into(),
                ),
            ),
            FibSync::Unfit {
                summary,
                age,
                reruns,
                table,
                ..
            } => {
                let c = self.counts;
                // Both re-run triggers, as `verify::ReverifySchedule` has
                // them: one that failed only on what the table outgrows,
                // and one the table has outgrown, whatever it failed on.
                let when = if *reruns {
                    "re-runs once no route is unresolvable"
                } else if self.verify_outgrown().is_some() {
                    "table outgrew it; re-runs once VPP catches up"
                } else {
                    "not re-run"
                };
                // The table's counts only when they add something: a route
                // still withheld or unresolvable, or a table that changed
                // since the verify (which may have resolved what it
                // caught). The same all-clear table again is noise.
                let now = if c.withheld > 0 || c.unresolvable > 0 || c.installed != *table {
                    format!(
                        "; now {} installed, {} withheld, {} unresolvable{}",
                        c.installed,
                        c.withheld,
                        c.unresolvable,
                        named(&self.unresolvable_named),
                    )
                } else {
                    String::new()
                };
                (
                    HealthState::Degraded,
                    Some(format!(
                        "{summary} ({} ago){now}{}; {when}",
                        ago(*age),
                        self.kernel_delivered_note(),
                    )),
                )
            }
            // From `Ready` or `Steered` this is a re-run's verdict — a
            // convergence's tears the process down and is expired with it
            // — and nothing will tear down for it, so the row names what
            // it holds and what clears it. It is not re-run: a new sample
            // can miss the prefix this one caught (`Unvouched::Mismatch`).
            FibSync::Failed { summary, age }
                if matches!(self.state, State::Ready | State::Steered) =>
            {
                (
                    HealthState::Unhealthy,
                    Some(format!(
                        "{summary} ({} ago); steers adding traffic refused; {}",
                        ago(*age),
                        crate::verify::MISMATCH_FIX
                    )),
                )
            }
            FibSync::Failed { summary, age } => (
                HealthState::Unhealthy,
                Some(format!("{summary} ({} ago)", ago(*age))),
            ),
            FibSync::Verified { sampled, table, .. } => {
                let c = self.counts;
                if c.installed == 0 && self.steered {
                    // Transient by construction: the driver takes
                    // steering down on the next tick. Said anyway, since
                    // a refused unsteer would leave exactly this.
                    (
                        HealthState::Unhealthy,
                        Some(
                            "0 routes installed while steered; steered traffic drops in VPP \
                             until steering comes down"
                                .to_string(),
                        ),
                    )
                } else if c.installed == 0 {
                    // The route source emptied (a feed session drop, a
                    // lost nexthop). Degraded, not a fault here: nothing
                    // is steered into it, and the steering row says
                    // whether a steer is waiting to come back.
                    (
                        HealthState::Degraded,
                        Some(
                            "0 routes installed; route source empty, steer refused until it \
                             refills"
                                .to_string(),
                        ),
                    )
                } else if c.degraded() {
                    // Both counts, always, and named: "table outgrew the
                    // box" and "nexthop mapping is wrong" are different
                    // pages, and collapsing them hides whichever is
                    // rarer.
                    (
                        HealthState::Degraded,
                        Some(format!(
                            "{} routes; {} withheld (at capacity), {} unresolvable \
                             (mapping){}{}",
                            c.installed,
                            c.withheld,
                            c.unresolvable,
                            named(&self.unresolvable_named),
                            self.kernel_delivered_note(),
                        )),
                    )
                } else if self.verify_outgrown().is_some() {
                    // A pass, but over a table the one installed now has
                    // outgrown: the probes were drawn from what was there
                    // when it ran, and nothing since has been sampled. The
                    // 2026-10-07 restart read `healthy — 666382 routes
                    // installed; last verified on 1 probes` here, and a
                    // lever move was admitted on it. Degraded, because the
                    // FIB being reported on has not been verified, and
                    // that is what a first steer waits for; it clears
                    // itself through the re-run. The backlog rides along
                    // because "VPP has caught up" is the re-run's
                    // precondition, and it is the number an operator can
                    // watch fall.
                    (
                        HealthState::Degraded,
                        Some(format!(
                            "{} routes; last verify covered {sampled} probes on {table} routes; \
                             re-runs once VPP catches up ({} at source, {} queued){}",
                            c.installed,
                            self.source_backlog,
                            self.pending_ops,
                            self.ix_waiting_note(),
                        )),
                    )
                } else {
                    // "verified AT" rather than "verified", because
                    // nothing re-runs verification in steady state and
                    // this line is read hours later. See `FibSync`. The
                    // table it ran against rides along so its coverage of
                    // the table now can be read at a glance.
                    (
                        HealthState::Healthy,
                        Some(format!(
                            "{} routes, {sampled}/{sampled} probes matched{}{}",
                            c.installed,
                            if *table == c.installed {
                                String::new()
                            } else {
                                format!(" on {table}")
                            },
                            self.ix_waiting_note(),
                        )),
                    )
                }
            }
        };
        SubsystemHealth {
            name: SUBSYS_FIB.into(),
            state,
            message,
            last_success_age_seconds: self.fib.last_success_age(),
        }
    }

    /// The `fib-v6` row, under `v6 on` only.
    ///
    /// Healthy while the v6 table is whole, Degraded with both counts
    /// named when it is not — withheld (the v6 pool outgrew its budget)
    /// and unresolvable (a v6 next hop VPP cannot reach) page differently,
    /// as on the v4 row. What an incomplete table COSTS depends on whether
    /// the installed rules divert IPv6 (`v6-divert`): unsteered, nothing
    /// v6 reaches VPP and nothing is dropped; diverted, a packet whose
    /// prefix VPP lacks follows a less specific VPP route or is dropped,
    /// and the row says so — and an empty v6 table under a live diversion
    /// is Degraded, since every diverted packet dies. Never Unhealthy: the
    /// v4 table and its steering are unaffected either way. Verification's
    /// v6 probes are in the verify summary (`VerifyOutcome::summary`),
    /// logged with every verdict.
    ///
    /// Unresolvable routes an `unresolvable-accept6` names degrade
    /// nothing ([`crate::sink::FamilyCounts::degraded`]): they are listed
    /// after everything else as accepted, in whichever state the row is
    /// in, so the decision stays visible without keeping the row red and
    /// hiding the next real route behind it — `exempt-drift-v6`'s rule
    /// for `drift-accept6`.
    fn fib_v6_health(&self) -> Option<SubsystemHealth> {
        let v6 = self.counts.v6?;
        // Read from the installed plan, like the steering row: what the
        // NIC diverts, not what the config wants.
        let diverted = (!self.steer_v6_divert.is_empty()).then(|| self.steer_v6_divert.join(", "));
        let (state, message) = if v6.degraded() {
            // Every condition that holds, each named, because each has a
            // different remedy; the counts that are zero stay out of the
            // line so the one that matters is readable.
            let mut parts = vec![format!("{} installed", v6.installed)];
            let v6_unresolvable = format!(
                "unresolvable (next hop not on a VPP port){}",
                named(&self.unresolvable_named_v6)
            );
            for (n, what) in [
                (v6.withheld, "withheld (v6 pool full)"),
                (v6.unresolvable_unaccepted(), v6_unresolvable.as_str()),
                (v6.rejected, "refused by VPP (retried)"),
                (v6.link_local_refused, "with only link-local next hops"),
                (v6.verify_mismatches, "probe mismatch(es) at last verify"),
                (v6.dark_egress, "dark member(s) with v6 adjacencies"),
            ] {
                if n > 0 {
                    parts.push(format!("{n} {what}"));
                }
            }
            let cost = match &diverted {
                None => "not steered, nothing drops".to_string(),
                Some(on) => format!(
                    "diverted on {on}, so their traffic drops or takes a less specific route"
                ),
            };
            (
                HealthState::Degraded,
                format!("{}; {cost}", parts.join(", ")),
            )
        } else if v6.installed == 0 {
            match &diverted {
                None => (
                    HealthState::Healthy,
                    format!("no routes yet ({} in flight), not steered", v6.installing),
                ),
                Some(on) => (
                    HealthState::Degraded,
                    format!(
                        "no routes yet ({} in flight) while diverted on {on}; diverted IPv6 \
                         drops; fix: drop v6-divert, run `packetframe reconfigure`",
                        v6.installing
                    ),
                ),
            }
        } else {
            (
                HealthState::Healthy,
                match &diverted {
                    None => format!("{} routes, not steered", v6.installed),
                    Some(on) => format!("{} routes, diverted on {on}", v6.installed),
                },
            )
        };
        let message = match self.unresolvable_v6_acceptance_note() {
            Some(note) => format!("{message}; {note}"),
            None => message,
        };
        Some(SubsystemHealth {
            name: SUBSYS_FIB_V6.into(),
            state,
            message: Some(message),
            last_success_age_seconds: None,
        })
    }

    /// The `unresolvable-accept6` part of the `fib-v6` row: the accepted
    /// routes, then each accept that names no unresolvable route. `None`
    /// when there is neither.
    ///
    /// A stale accept is named only once the module has arrived (`Ready`
    /// or `Steered`): before that the table is still loading, and an
    /// accept for a route not yet received is not stale. Named, never
    /// degrading, as `exempt-drift-v6` names a `drift-accept6` that
    /// matches nothing: left in the file it would accept the same prefix
    /// unseen the next time it goes unresolvable, possibly for a
    /// different reason.
    fn unresolvable_v6_acceptance_note(&self) -> Option<String> {
        let mut parts = Vec::new();
        if !self.unresolvable_accepted_v6.is_empty() {
            parts.push(format!(
                "accepted: {} (unresolvable-accept6; still out of VPP)",
                capped(&self.unresolvable_accepted_v6, "; ")
            ));
        }
        if matches!(self.state, State::Ready | State::Steered) {
            parts.extend(self.unresolvable_accepts_unmatched_v6.iter().map(|p| {
                format!("unresolvable-accept6 {p} matches no unresolvable route; remove it")
            }));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    fn steering_health(&self) -> SubsystemHealth {
        // Checked before the steered arm: "steered" is a fact about
        // what we asked for, and this is a fact about what the NIC
        // actually holds. A provisioning push can strip rules with
        // nothing else noticing — measured on the shadow 2026-08-11,
        // still missing two minutes later with `steering healthy` —
        // and the answer an operator needs is not "steered" but "part
        // of it is gone, and here is the one command that fixes it".
        //
        // DEGRADED, not Unhealthy: the stripped traffic falls back to
        // the eBPF tier, which is where it belongs. Nothing is
        // dropping; the offload is smaller than it claims.
        //
        // A NIC that will not answer is not healthy either, and the two
        // facts are INDEPENDENT: `Runtime::status` retains the last count
        // when a readback fails, so a nonzero count and an unreadable
        // audit can both hold. Ordering them could not fix that —
        // whichever arm ran first hid the other, and the first version
        // published the retained count as though it were current while
        // further drift had become invisible (review finding). So one
        // arm, and the message carries whichever facts are true.
        //
        // Three facts now, composed rather than matched. The third
        // points the OTHER way: rules still steering a port the config
        // asks to leave unsteered. It is named first when present,
        // because that is the rollback lever failing — an operator
        // pulling traffic OFF a port is the one case where "steering
        // healthy" is the most expensive possible answer (review
        // finding).
        //
        // The remedy depends on the lifecycle state, and saying so is
        // the point. `packetframe reconfigure` reconciles steering only
        // from a state that accepts steering changes; during an adopted
        // resync it is refused. That is not a corner — a held deferral
        // is the state this audit was written for, and on a box with no
        // completeness authority it can hold indefinitely, so the line
        // shipped promising a command that answers "not converged" in
        // exactly the case it appears most (measured on the shadow,
        // 2026-08-11). The repair does arrive on its own: the verify
        // that ends the resync re-emits the steer, and `steer` is a
        // reconcile.
        // Four answers, because there are four situations and giving
        // the wrong one sends an operator somewhere useless.
        // No shared cleanup string: the two arms below differ in
        // whether the daemon is still running, and that is exactly what
        // decides which command works. `loader::detach` refuses outright
        // while a `packetframe run` pid exists — the daemon holds the
        // bpf_link FDs — so telling a live module to run it is a second
        // refusal (review finding). Factoring these together was a DRY
        // move that erased the distinguishing fact.
        let remedy = if self.state.accepts_steering_changes() {
            // NAMES the repair; does not promise it will succeed. The
            // state gate this arm reads is not the only one — the steer
            // path refuses again if the table is not complete enough to
            // steer into — and predicting a command's outcome by
            // re-deriving its preconditions here is a copy that drifts.
            // It found a new precondition on each of four review rounds.
            // What is always true, and all an operator needs: this is
            // the command, and it reports its own reason when it
            // refuses (review finding).
            "run: `packetframe reconfigure`".to_string()
        } else if matches!(self.state, State::Stopped) {
            // Nothing is running and nothing is trying to. Reachable and
            // nasty: `StopRequested` assigns `Stopped` before knowing
            // whether `Unsteer` succeeded, a refused removal keeps the
            // rules in the ledger, and the final status is published
            // either way — so this is precisely the snapshot reporting
            // rules that still divert traffic into a VF whose VPP has
            // just been killed (review finding).
            "supervision stopped; once the daemon has exited, run `packetframe detach --all`, \
             or remove by hand: `ethtool -N <iface> delete <loc>`"
                .to_string()
        } else if !self.steer_configured {
            // A convergence CAN clear these now, and for a while none
            // could. `VerifyPassed` re-steers while `steered ||
            // steer_wanted`, and a refused `unsteer` deliberately keeps
            // `steered` true — so a `steer off` whose removal the NIC
            // declined re-emitted `Action::Steer` on every convergence.
            // `steer` used to refuse an empty target outright, before
            // reaching its stale-rule removal, because `Ok` had no way
            // to say "nothing is steered" and would have become
            // `Event::Steered`. The refusal repeated forever while the
            // rules kept diverting. `SteerOutcome::NothingToSteer` is
            // the vocabulary that was missing.
            //
            // CAN, not will, and the qualifier is the same one the arm
            // below carries: only `VerifyPassed` emits the steer that
            // carries the reconcile. `VerifyIncomplete` parks in `Ready`
            // with no action at all, so a convergence that ends with
            // routes withheld or unresolvable leaves these exactly where
            // they are — and the promise this line made in its first
            // draft was the very thing #157 was written to stop it
            // doing (review finding). The state is not stuck: `Ready`
            // takes the `reconfigure` arm above, and with no port asking
            // to steer that reconcile removes rather than reinstalls.
            //
            // The manual removals stay named anyway. This arm is also
            // reached from `Backoff`, where the next convergence is
            // however long the exponential schedule says, and a stray
            // rule is diverting traffic into a VF whose VPP is not
            // running — that is not something to wait out.
            //
            // Deliberately NOT claiming the steer retry here, though it
            // does cover part of this. From `Ready` with a want still
            // recorded — a death while those rules were installed
            // re-arms one — `Event::SteerUnblocked` reconciles to the
            // empty target within `STEER_RETRY_EVERY` and
            // `NothingToSteer` retires the want. But with no want there
            // is nothing for it to act on, and this line cannot see
            // which case it is in: `steer_intended` is on the snapshot,
            // yet inferring "and therefore the module will fix it" from
            // it is precisely the re-derivation that has made this arm
            // wrong four times. Understating costs an operator one
            // unnecessary `reconfigure`; overstating costs them the
            // rules.
            "no port steers, so a clean convergence removes them; now: `ethtool -N <iface> \
             delete <loc>`, or `packetframe detach --all` once this daemon has exited"
                .to_string()
        } else {
            // A convergence is in flight or is coming (`Backoff` has no
            // resync running yet, which is why this does not say "this
            // resync"), and the target it will reconcile to is non-empty,
            // so its stale-rule removal covers whatever is left over.
            //
            // This arm ends by saying `reconfigure` will NOT help, which
            // is the opposite of what it shipped saying. Every state that
            // reaches it — `Starting`, `Syncing`, `Verifying`,
            // `AdoptedResyncing`, `Backoff` — fails
            // `accepts_steering_changes()`, since the two that pass it
            // took the first arm. So the promise that reconfigure "asks
            // immediately" was wrong on every line it ever printed, not
            // in a corner: measured on the shadow 2026-08-12, where an
            // adopted resync deferred for 23 hours printed it and the
            // reconfigure it named answered "not converged" and changed
            // nothing. The comment at the top of this selection had
            // already written down the rule; the last sentence of this
            // arm broke it, and no test compared the two.
            //
            // The last sentence is state-dependent for the same reason
            // the rest of this arm is careful: since removal became
            // admissible from a converging state, "changes no steering"
            // is true of `Starting`/`Backoff` and false of the three
            // that are actually converging. One sentence for both would
            // be wrong somewhere, and this line's history is entirely
            // about being wrong somewhere.
            let tail = if self.state.accepts_steering_removal() {
                "until then only an all-ports steer off is accepted"
            } else {
                // What it CHANGES is the promise; what it ANSWERS is not.
                // A reload that edits no steering input is answered without
                // the loop (`service::ResendVerdict`) — or, after a failed
                // request left the loop's target unknown, goes to it and is
                // refused like any other.
                // Naming only the answer that does not vary keeps this line
                // true of both (review finding).
                "nothing to run until it converges"
            };
            format!("re-applied once a convergence verifies clean; {tail}")
        };
        // Stray rules do NOT share that remedy, and sharing it was a
        // P1. The two complaints differ in what waiting costs: a
        // MISSING rule means its prefix is on the eBPF tier, which
        // forwards, so waiting out a convergence is free. A STRAY rule
        // is diverting traffic INTO VPP — and `fail()` unsteers before
        // it kills, precisely because "until the MCAM rules are gone,
        // every steered packet is going to a VF nothing is servicing".
        // When that unsteer is refused the rules stay and VPP dies
        // anyway, so in `Backoff` the affected prefixes are being
        // dropped while this line says to wait for a convergence that
        // exponential backoff can push out indefinitely.
        //
        // So it names the removal that works from anywhere, always,
        // and never defers to a convergence.
        let mut clauses: Vec<String> = Vec::new();
        if self.steer_stray > 0 {
            // "Still occupied", not "still ours". Where the outgoing
            // target is known the audit proves ownership field by
            // field; after a restart that dropped the port there is
            // nothing to check against, and claiming the traffic is
            // ours would be the ownership guess this audit keeps
            // getting wrong. `ethtool -n` settles it either way.
            clauses.push(format!(
                "{} stray rule(s) may still divert traffic this config does not steer; \
                 `packetframe reconfigure` removes them by ledger location; where it is \
                 refused, remove by hand: `ethtool -n <iface>`, then `ethtool -N <iface> \
                 delete <loc>`",
                self.steer_stray
            ));
        }
        if self.steer_missing > 0 {
            clauses.push(format!(
                "{} rule(s) missing from the NIC, that traffic is on eBPF; {remedy}",
                self.steer_missing
            ));
        }
        if let Some(why) = &self.steer_audit_unreadable {
            clauses.push(if clauses.is_empty() {
                format!("cannot verify steering: NIC readback failed ({why})")
            } else {
                // The counts above are real but STALE, and saying so is
                // the whole point — an operator reading a count as
                // current will fix that many rules and stop looking.
                format!("counts are stale: NIC readback failed ({why})")
            });
        }
        // Last, so the readback clause's "the count(s) above" still means
        // the audit's counts. A held addition on ports already steered —
        // the canary ladder's next rung during a reload — is steering
        // asked for and not in place, which the arms below would print as
        // plain `steered`.
        if let Some(h) = self.held_addition() {
            clauses.push(format!(
                "addition held: {}; installed rules keep forwarding{}",
                h.brief(),
                if h.clears_itself() {
                    ""
                } else {
                    "; waiting will not clear it"
                }
            ));
        }
        let message = (!clauses.is_empty()).then(|| clauses.join("; "));
        if let Some(message) = message {
            return SubsystemHealth {
                name: SUBSYS_STEERING.into(),
                state: HealthState::Degraded,
                message: Some(message),
                last_success_age_seconds: None,
            };
        }
        let (state, message) = match (self.steered, self.steer_intended) {
            // Named, like every other arm. It printed a bare `healthy`,
            // so the one state that moves traffic was the one row that
            // did not say what it was: the rig's first steer
            // (2026-09-23) read `steering healthy` beside four rules in
            // the NIC, and only `ethtool -n` said traffic was diverted.
            //
            // The IPv6 clause says what the installed plan does with v6,
            // per port and VLAN, because "IPv4 only" stopped being a
            // constant the day `v6-divert` shipped — and a row that
            // still claimed it would hide exactly the traffic an operator
            // just moved. The IPv4 clause is read from the same installed
            // rules: a v6-only allowlist beside `v6-divert` diverts no
            // IPv4, and the row must not say it does.
            (true, _) if self.inbound_holes().is_some() => (
                HealthState::Unhealthy,
                Some(format!(
                    "inbound-first rules divert traffic whose routes no longer hold: {}",
                    self.inbound_holes().expect("checked above")
                )),
            ),
            (true, _) if self.inbound_steered().is_some() => {
                let ports = self
                    .inbound_first
                    .as_ref()
                    .map(|i| i.ports.join(", "))
                    .unwrap_or_default();
                (
                    HealthState::Healthy,
                    Some(format!(
                        "inbound-first: IPv4 by destination steered on {ports}; the other \
                         ports and IPv6 follow once the full table verifies"
                    )),
                )
            }
            // The IPv6 table failed its check, yet v6 rules are still in
            // the NIC: their removal did not complete, and they divert into
            // the table the gate rejected (review finding, PR #443).
            (true, _) if self.v6_half_fault && !self.steer_v6_divert.is_empty() => (
                HealthState::Degraded,
                Some(format!(
                    "IPv6 half held: {}; its rules could not all be removed and still divert \
                     on {}",
                    self.v6_half_held.as_deref().unwrap_or_default(),
                    self.steer_v6_divert.join(", ")
                )),
            ),
            // The v6 half held back by the IPv6 table while a fresh VPP
            // loads it: the designed path, not a fault, unless its check
            // found mismatches.
            (true, _) if self.steer_v6_divert.is_empty() && self.v6_half_held.is_some() => (
                if self.v6_half_fault {
                    HealthState::Degraded
                } else {
                    HealthState::Healthy
                },
                Some(format!(
                    "IPv4 steered; IPv6 half held{}: {}",
                    self.v4_only_steered_secs
                        .map(|s| format!(" for {s}s"))
                        .unwrap_or_default(),
                    self.v6_half_held.as_deref().unwrap_or_default()
                )),
            ),
            (true, _) => (
                HealthState::Healthy,
                Some(if self.steer_v6_divert.is_empty() {
                    if self.counts.v6.is_some() {
                        "IPv4 steered; IPv6 not steered".to_string()
                    } else {
                        "IPv4 steered".to_string()
                    }
                } else if self.steer_v6_only {
                    format!(
                        "IPv6 steered on {}; no IPv4",
                        self.steer_v6_divert.join(", ")
                    )
                } else {
                    format!("IPv4 steered; IPv6 on {}", self.steer_v6_divert.join(", "))
                }),
            ),
            // Intended but absent: a failed steer, or steering torn down
            // by trouble and not yet restored.
            //
            // The self-repair is named only from `Ready`, which is where
            // it is actually armed: a refused steer settles there and
            // the module re-attempts it (`Event::SteerUnblocked`).
            // Everywhere else the repair is the convergence, on its own
            // schedule — and predicting a paced retry that is not
            // running is exactly how the lines in this file have gone
            // wrong before.
            //
            // From `Ready` the row also names the first-steer hold when one
            // stands, because that is the refusal the retry is waiting out
            // and the one whose cause changes while the operator watches
            // (VPP catching up with the mirror, the verify re-run). Carried
            // from the runtime, never re-derived: it is the accessor the
            // steer and the retry refuse on (`Core::steer_hold`).
            // `steer-at-start`: wanted since the start, never in place yet.
            // Healthy while it waits on something that clears by itself,
            // with what that is, so a reader can tell holding as designed
            // from stuck; Degraded only for what waiting will not clear.
            (false, true) if self.steer_from_start => self.steering_wanted_at_start(),
            (false, true) => (
                HealthState::Degraded,
                Some(if matches!(self.state, State::Ready) {
                    format!(
                        "intended but not in place, traffic on eBPF; retried every {}s, or \
                         run: `packetframe reconfigure`{}",
                        crate::driver::STEER_RETRY_EVERY.as_secs(),
                        self.steer_hold
                            .as_ref()
                            .map(|h| format!(
                                "; held: {}{}",
                                h.brief(),
                                if h.clears_itself() {
                                    ""
                                } else {
                                    "; waiting will not clear it"
                                }
                            ))
                            .unwrap_or_default()
                    )
                } else {
                    "intended but not in place, traffic on eBPF".to_string()
                }),
            ),
            // The deliberate staging state: all members up, FIB synced
            // and verified, nothing diverted. Every canary's waypoint
            // and every rollback's landing zone, so it is not a fault.
            //
            // Split by what the CONFIG says, because the two ways to be
            // here read very differently to whoever is holding the
            // rollout. Both are Healthy — waiting for a lever is not a
            // fault — but "I asked for this" and "the machine is waiting
            // for me" must not print the same line.
            //
            // When a lever move made now would be held, the row says so
            // and why — the 2026-10-07 lever was moved on this line while
            // VPP was ~430k routes behind and its verify covered one
            // route, and nothing here said either. Still Healthy: waiting
            // for a lever is not a fault, and the `fib-synced` row is
            // where an outgrown verdict degrades.
            (false, false) if self.steer_configured => (
                HealthState::Healthy,
                // The continuations are load-bearing: without the
                // trailing `\` the source indentation is part of the
                // string, and this arm shipped two twenty-space runs in
                // an operator's line for exactly that reason. It went
                // unnoticed because the guard test rendered only the
                // arms an already-steering port reaches; it covers
                // these now.
                Some(format!(
                    "`steer on` set, not yet steered; first steer needs a lever move: `steer \
                     off`, reconfigure, `steer on`, reconfigure{}",
                    self.steer_hold
                        .as_ref()
                        .map(|h| format!("; a lever move now is held: {}", h.brief()))
                        .unwrap_or_default()
                )),
            ),
            (false, false) => (HealthState::Healthy, Some("not steered (steer off)".into())),
        };
        SubsystemHealth {
            name: SUBSYS_STEERING.into(),
            state,
            message,
            last_success_age_seconds: None,
        }
    }

    /// The steering row for a want `steer-at-start` made, not yet in
    /// place. Every message starts `steer-at-start: wanted` so a parser
    /// keys on it, then says what it is waiting for.
    /// How far into the load an inbound-first steer landed, and over how
    /// many inbound routes, while the load it belongs to runs.
    ///
    /// `None` once the subset has a hole: the steer was sound when it
    /// landed, and stops being vouched for the moment it is not.
    fn inbound_steered(&self) -> Option<(std::time::Duration, u64)> {
        self.inbound_first
            .as_ref()
            .filter(|i| i.holes.is_none())
            .and_then(|i| i.steered)
    }

    /// What a landed inbound-first steer's subset lacks now, if anything.
    fn inbound_holes(&self) -> Option<&str> {
        self.inbound_first
            .as_ref()
            .filter(|i| i.steered.is_some())
            .and_then(|i| i.holes.as_deref())
    }

    fn steering_wanted_at_start(&self) -> (HealthState, Option<String>) {
        const HEAD: &str = "steer-at-start: wanted, not in place";
        let waiting = |what: String| {
            (
                HealthState::Healthy,
                Some(format!("{HEAD}; waiting for {what}")),
            )
        };
        match self.state {
            State::Stopped | State::Backoff => (
                HealthState::Degraded,
                Some(format!(
                    "{HEAD}; VPP not running, steers after the next clean convergence"
                )),
            ),
            State::Syncing if self.inbound_first.is_some() => {
                let i = self.inbound_first.as_ref().expect("checked above");
                waiting(match &i.waiting {
                    Some(w) => format!("first convergence; inbound-first: {w}"),
                    None => "first convergence; inbound-first: steering next".to_string(),
                })
            }
            State::Starting | State::Syncing | State::AdoptedResyncing => {
                waiting("first convergence".into())
            }
            State::Verifying => waiting("verify".into()),
            _ => {
                let dead: Vec<&str> = self
                    .ports
                    .iter()
                    .filter(|p| p.blackhole())
                    .map(|p| p.port.as_str())
                    .collect();
                if !dead.is_empty() {
                    return (
                        HealthState::Degraded,
                        Some(format!(
                            "{HEAD}; refused: {} down with routes; bring the link up",
                            dead.join(", ")
                        )),
                    );
                }
                match &self.steer_hold {
                    Some(h) if h.clears_itself() => waiting(h.brief()),
                    Some(h) => (
                        HealthState::Degraded,
                        Some(format!(
                            "{HEAD}; held: {}; waiting will not clear it",
                            h.brief()
                        )),
                    ),
                    None => waiting(format!(
                        "the next retry (every {}s)",
                        crate::driver::STEER_RETRY_EVERY.as_secs()
                    )),
                }
            }
        }
    }

    /// The `ports` row: VPP's view of every member ([`Self::vpp_ports_health`]),
    /// then the ports out of the ntuple work while admin-down
    /// ([`crate::port_wait`]). A waiting port is at least Degraded: it
    /// forwards nothing and takes no steering until it comes up, which
    /// is a fact about the box an operator reading the row should see,
    /// whatever VPP says about its VF. Likewise a `local-route` waiting
    /// for its VLAN on a `vlans all` port, which holds the first steer.
    fn ports_health(&self) -> SubsystemHealth {
        let mut row = self.vpp_ports_health();
        let mut notes = Vec::new();
        if !self.ports_waiting.is_empty() {
            notes.push(
                self.ports_waiting
                    .iter()
                    .map(|p| format!("{p} admin-down, waiting"))
                    .collect::<Vec<_>>()
                    .join(", "),
            );
        }
        if !self.local_routes_waiting.is_empty() {
            notes.push(format!(
                "local-route {} waiting for the VLAN on the port; first steer held until installed",
                self.local_routes_waiting.join(", ")
            ));
        }
        if !self.v6_divert_waiting.is_empty() {
            notes.push(format!(
                "v6-divert {} waiting for the VLAN on the port (IPv6 there stays on the kernel \
                 path until it is carried)",
                self.v6_divert_waiting.join(", ")
            ));
        }
        if let Some(why) = self
            .port_replan_pending
            .as_deref()
            .filter(|w| *w != "planning")
        {
            notes.push(format!(
                "steering not yet planned with a port that came up ({why}); retried every {}s",
                crate::port_wait::REPLAN_EVERY.as_secs()
            ));
        }
        if !notes.is_empty() {
            if row.state == HealthState::Healthy {
                row.state = HealthState::Degraded;
            }
            let note = notes.join("; ");
            row.message = Some(match row.message.take() {
                Some(m) => format!("{m}; {note}"),
                None => note,
            });
        }
        row
    }

    fn vpp_ports_health(&self) -> SubsystemHealth {
        let dead = self.dead_ports();
        let (state, message) = if self.ports.is_empty() {
            (HealthState::Degraded, Some("no ports attached".into()))
        } else if dead.is_empty() {
            (
                HealthState::Healthy,
                Some(format!("{} up", self.ports.len())),
            )
        } else {
            // Severity consults BOTH facts about a dead member: whether
            // it can forward, and whether anything routes through it.
            // Membership is all-or-nothing, so every possible egress
            // holds a VF — including ports that deliberately carry
            // nothing (under `steer-direction src` an idle uplink's VF
            // is permanently dark; the primary's eth5 is the motivating
            // case). A dark member is a blackhole only when installed
            // routes egress it, which is the same line verify draws at
            // `DeadInterface::in_use`. The first cut escalated on
            // link-down alone: the shadow steered healthy with five
            // dark-idle members and read `ports UNHEALTHY` (2026-08-14)
            // — a page for a box forwarding everything correctly, which
            // is how alerts get muted.
            let name = |p: &&PortLink| {
                if p.admin_up {
                    p.port.clone()
                } else {
                    format!("{} (admin down)", p.port)
                }
            };
            let busy: Vec<String> = dead.iter().filter(|p| p.in_use).map(name).collect();
            let idle: Vec<String> = dead.iter().filter(|p| !p.in_use).map(name).collect();
            let idle_note = (!idle.is_empty()).then(|| format!("{} down, idle", idle.join(", ")));
            let it = |n: &[String]| if n.len() == 1 { "it" } else { "them" };
            let (st, msg) = match (busy.is_empty(), self.steered) {
                (false, true) => (
                    HealthState::Unhealthy,
                    format!(
                        "{} down, routes egress {it}; steered traffic via {it} drops",
                        busy.join(", "),
                        it = it(&busy)
                    ),
                ),
                (false, false) => (
                    HealthState::Degraded,
                    format!(
                        "{} down, routes egress {}; steering refused until the link is up",
                        busy.join(", "),
                        it(&busy)
                    ),
                ),
                (true, _) => (
                    HealthState::Degraded,
                    format!("{} down; no routes use {}", idle.join(", "), it(&idle)),
                ),
            };
            let msg = match (busy.is_empty(), idle_note) {
                (false, Some(n)) => format!("{msg}; {n}"),
                _ => msg,
            };
            (st, Some(msg))
        };
        // Queues that stopped moving outrank everything above: a port
        // whose send queue is stuck drops every packet routed out of it
        // while its link reads up and every route is right
        // (`crate::queue_health`, "While steered").
        let (state, message) = if self.queues_stuck.is_empty() {
            (state, message)
        } else {
            let stuck = format!(
                "PORT QUEUES STUCK: {}; packets routed out of them are dropped",
                self.queues_stuck.join("; ")
            );
            (
                HealthState::Unhealthy,
                Some(match message {
                    Some(m) => format!("{stuck}; {m}"),
                    None => stuck,
                }),
            )
        };
        SubsystemHealth {
            name: SUBSYS_PORTS.into(),
            state,
            message,
            last_success_age_seconds: None,
        }
    }
}

/// Stable metric label for a lifecycle state. One-hot rendering needs
/// the full set, so this is exhaustive by construction rather than a
/// `Debug` string that would silently rename a series on a refactor.
const STATE_LABELS: [(State, &str); 8] = [
    (State::Stopped, "stopped"),
    (State::Backoff, "backoff"),
    (State::Starting, "starting"),
    (State::Syncing, "syncing"),
    (State::Verifying, "verifying"),
    (State::Ready, "ready"),
    (State::Steered, "steered"),
    (State::AdoptedResyncing, "adopted_resyncing"),
];

const HEALTH_LABELS: [(HealthState, &str); 3] = [
    (HealthState::Healthy, "healthy"),
    (HealthState::Degraded, "degraded"),
    (HealthState::Unhealthy, "unhealthy"),
];

fn gauge(out: &mut String, name: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
}

/// Escape a dynamic Prometheus label value (text exposition format:
/// backslash, double quote, newline).
///
/// Needed because interface names reach the label set from config, and
/// `validate_iface_name` mirrors the kernel's `dev_valid_name()` — it
/// rejects `/`, `\`, NUL and whitespace but permits `"`. A port named
/// `eth"0` therefore parses, and would emit `port="eth"0"`.
///
/// The blast radius is what makes this worth handling rather than
/// asserting away: a single malformed line makes the textfile collector
/// reject the **whole file**, so one odd interface name would take out
/// every metric on the host, fast-path's included. Escaping at the point
/// of emission is also the right layer — the renderer owes valid
/// exposition for whatever name it is handed, whatever the source.
fn label(value: &str) -> String {
    if !value.contains(['\\', '"', '\n']) {
        return value.to_string();
    }
    let mut out = String::with_capacity(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// The gauges for a vpp-offload that did not come up at startup and
/// whose failure the loader degraded around.
///
/// There is no supervision loop, so no snapshot and nothing for
/// [`render_metrics`] to read — and emitting nothing would make the
/// runbook's `packetframe_vpp_health{state="healthy"}` alert see no
/// series at all rather than a zero. So the health one-hot is emitted
/// as Degraded (the same verdict the health row carries), plus
/// `steered 0`: the loader releases any persisted steering before it
/// degrades, so that is a fact rather than a default. The rest are
/// omitted rather than zeroed — a zero `unresolvable` would read as a
/// healthy, converged table.
pub fn render_not_attached_metrics(module: &str) -> String {
    let mut out = String::with_capacity(512);
    gauge(
        &mut out,
        "packetframe_vpp_health",
        "1 for the current overall health state, 0 otherwise",
    );
    for (hs, label) in HEALTH_LABELS {
        let _ = writeln!(
            out,
            "packetframe_vpp_health{{module=\"{module}\",state=\"{label}\"}} {}",
            u8::from(hs == HealthState::Degraded)
        );
    }
    gauge(
        &mut out,
        "packetframe_vpp_steered",
        "1 when MCAM rules are diverting traffic to VPP",
    );
    let _ = writeln!(out, "packetframe_vpp_steered{{module=\"{module}\"}} 0");
    out
}

/// The `drift-accept6` part of the `exempt-drift-v6` row: the accepted
/// findings, then each accept that matched nothing. `None` when there is
/// neither.
fn drift_v6_acceptance_note(v6: &crate::drift::V6DriftState) -> Option<String> {
    let mut parts = Vec::new();
    if !v6.accepted.is_empty() {
        parts.push(format!(
            "accepted: {} (drift-accept6; still drops in VPP)",
            capped(&v6.accepted, "; ")
        ));
    }
    parts.extend(
        v6.unmatched_accepts
            .iter()
            .map(|p| format!("drift-accept6 {p} matches nothing; remove it")),
    );
    (!parts.is_empty()).then(|| parts.join("; "))
}

/// `": a; b; +K more"` for a non-empty list of named unresolvable
/// routes, nothing for an empty one.
fn named(names: &[String]) -> String {
    if names.is_empty() {
        String::new()
    } else {
        format!(": {}", names.join("; "))
    }
}

/// An age as the status renderer prints one: a single unit, rounded
/// down — `45s` under a minute, `12m` under an hour, `37h` under two
/// days, then `4d`.
pub(crate) fn ago(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=172_799 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// `41452` as `41,452`.
pub(crate) fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// How many items a row lists before it summarises the rest.
const LISTED: usize = 5;

/// The first [`LISTED`] of `items` joined by `sep`, then `+N more`.
fn capped(items: &[String], sep: &str) -> String {
    if items.len() <= LISTED {
        return items.join(sep);
    }
    format!(
        "{}{sep}+{} more",
        items[..LISTED].join(sep),
        items.len() - LISTED
    )
}

/// Render `packetframe_vpp_*` gauges for the Prometheus textfile
/// collector.
///
/// Gauges throughout: every value here is a current level, not an
/// accumulation. `failures` is a *consecutive* count that resets on a
/// healthy start, so exporting it as a counter would make `rate()`
/// nonsense.
///
/// Enums render one-hot (`{state="ready"} 1`) following the established
/// `packetframe_fib_forwarding_mode` pattern: a numeric encoding cannot
/// be aggregated or alerted on without a lookup table living in the
/// alert rule.
pub fn render_metrics(snap: &StatusSnapshot, module: &str) -> String {
    let mut out = String::with_capacity(2048);

    gauge(
        &mut out,
        "packetframe_vpp_state",
        "1 for the current supervision state, 0 otherwise",
    );
    for (st, label) in STATE_LABELS {
        let _ = writeln!(
            out,
            "packetframe_vpp_state{{module=\"{module}\",state=\"{label}\"}} {}",
            u8::from(snap.state == st)
        );
    }

    let overall = snap.report().overall;
    gauge(
        &mut out,
        "packetframe_vpp_health",
        "1 for the current overall health state, 0 otherwise",
    );
    for (hs, label) in HEALTH_LABELS {
        let _ = writeln!(
            out,
            "packetframe_vpp_health{{module=\"{module}\",state=\"{label}\"}} {}",
            u8::from(overall == hs)
        );
    }

    gauge(
        &mut out,
        "packetframe_vpp_steered",
        "1 when MCAM rules are diverting traffic to VPP",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_steered{{module=\"{module}\"}} {}",
        u8::from(snap.steered)
    );

    gauge(
        &mut out,
        "packetframe_vpp_steer_intended",
        "1 when steering is meant to be up, whether or not it is",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_steer_intended{{module=\"{module}\"}} {}",
        u8::from(snap.steer_intended)
    );

    gauge(
        &mut out,
        "packetframe_vpp_undead",
        "1 when a terminated VPP survived SIGKILL and blocks restart",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_undead{{module=\"{module}\"}} {}",
        u8::from(snap.undead)
    );

    gauge(
        &mut out,
        "packetframe_vpp_consecutive_failures",
        "supervision failures since the last verified-healthy state",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_consecutive_failures{{module=\"{module}\"}} {}",
        snap.failures
    );

    gauge(
        &mut out,
        "packetframe_vpp_routes",
        "route-ledger entries per state",
    );
    let c = snap.counts;
    for (label, value) in [
        ("installed", c.installed),
        ("installing", c.installing),
        ("withheld", c.withheld),
        ("unresolvable", c.unresolvable),
        ("ix_waiting", c.ix_waiting),
    ] {
        let _ = writeln!(
            out,
            "packetframe_vpp_routes{{module=\"{module}\",state=\"{label}\"}} {value}"
        );
    }

    // Per family, under `v6 on` only — so a `v6 off` box's metrics are
    // exactly what they were, and `packetframe_vpp_routes` above keeps
    // meaning IPv4 for every dashboard built on it. Both families are
    // emitted here, so a panel can sum or split by `family` without
    // mixing gauge names.
    if let Some(v6) = c.v6 {
        gauge(
            &mut out,
            "packetframe_vpp_family_routes",
            "route-ledger entries per address family and state (v6 on only)",
        );
        for (family, f) in [
            (
                "ipv4",
                crate::sink::FamilyCounts {
                    installed: c.installed,
                    installing: c.installing,
                    withheld: c.withheld,
                    unresolvable: c.unresolvable,
                    ..Default::default()
                },
            ),
            ("ipv6", v6),
        ] {
            // The non-gating family's extra states (see `FamilyCounts`)
            // exist only for it; IPv4's refusals are requeued, not parked.
            let ix_waiting = [("ix_waiting", c.ix_waiting)];
            let extra: &[(&str, u64)] = if family == "ipv6" {
                &[
                    // Beside `unresolvable`, which counts only what no
                    // accept names, so the two sum to the ledger's count
                    // — `exempt_drift_v6`'s rule for its accepted twin.
                    ("unresolvable_accepted", f.unresolvable_accepted),
                    ("rejected", f.rejected),
                    ("link_local_refused", f.link_local_refused),
                    ("verify_mismatch", f.verify_mismatches),
                    ("dark_egress", f.dark_egress),
                ]
            } else {
                // Beside `unresolvable`, which no longer counts them, so
                // IPv4's states still sum to its ledger.
                &ix_waiting
            };
            for &(label, value) in [
                ("installed", f.installed),
                ("installing", f.installing),
                ("withheld", f.withheld),
                ("unresolvable", f.unresolvable_unaccepted()),
            ]
            .iter()
            .chain(extra)
            {
                let _ = writeln!(
                    out,
                    "packetframe_vpp_family_routes{{module=\"{module}\",family=\"{family}\",state=\"{label}\"}} {value}"
                );
            }
        }
    }

    if let Some(h) = &snap.handback {
        gauge(
            &mut out,
            "packetframe_vpp_handback_ready",
            "1 when the IPv6 hand-back path is complete and in sync (the v6 half of steering may be installed)",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_handback_ready{{module=\"{module}\"}} {}",
            u8::from(h.ready)
        );
        gauge(
            &mut out,
            "packetframe_vpp_handback_routes",
            "router-owned IPv6 /128s VPP hands back to the kernel",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_handback_routes{{module=\"{module}\"}} {}",
            h.routes
        );
        // ABSENT until sampled, never zero — the null-drop rule.
        if let Some(n) = h.tx_packets {
            gauge(
                &mut out,
                "packetframe_vpp_handback_tx_packets",
                "cumulative packets VPP has sent the kernel over the hand-back path (absent until sampled)",
            );
            let _ = writeln!(
                out,
                "packetframe_vpp_handback_tx_packets{{module=\"{module}\"}} {n}"
            );
        }
    }

    if let Some(n) = snap.null_drops {
        gauge(
            &mut out,
            "packetframe_vpp_null_drops",
            "cumulative VPP null-node drops (undeliverable traffic; absent until sampled)",
        );
        let _ = writeln!(out, "packetframe_vpp_null_drops{{module=\"{module}\"}} {n}");
    }

    // Cumulative, ABSENT until sampled — the null-drop rule. The
    // family label mirrors `packetframe_vpp_family_routes`.
    if let Some(c) = &snap.neighbour_counters {
        gauge(
            &mut out,
            "packetframe_vpp_glean_sent",
            "cumulative ARP requests (ipv4) / neighbour solicitations (ipv6) VPP's glean sent for local-route hosts it holds no neighbour for (absent until sampled)",
        );
        for (family, n) in [("ipv4", c.arp_requests_sent), ("ipv6", c.ns_sent)] {
            let _ = writeln!(
                out,
                "packetframe_vpp_glean_sent{{module=\"{module}\",family=\"{family}\"}} {n}"
            );
        }
        gauge(
            &mut out,
            "packetframe_vpp_glean_throttled",
            "cumulative glean requests VPP's per-destination 1 ms throttle suppressed (absent until sampled)",
        );
        for (family, n) in [("ipv4", c.arp_requests_throttled), ("ipv6", c.ns_throttled)] {
            let _ = writeln!(
                out,
                "packetframe_vpp_glean_throttled{{module=\"{module}\",family=\"{family}\"}} {n}"
            );
        }
        if let Some(n) = c.arp_replies_sent {
            gauge(
                &mut out,
                "packetframe_vpp_arp_replies_sent",
                "cumulative ARP replies VPP transmitted, all for its loopback-address (absent until sampled)",
            );
            let _ = writeln!(
                out,
                "packetframe_vpp_arp_replies_sent{{module=\"{module}\"}} {n}"
            );
        }
    }

    // ABSENT while the scan cannot read the kernel, never zero — the
    // same rule as the freshness gauges and the null-drop counter. A
    // dashboard alarming on `> 0` would read a retained (or
    // never-populated) count as proof of health while the check was
    // blind, which is the failure this whole module exists to catch
    // (review finding). `absent()` is the alarm for that case; the
    // health report carries the reason.
    if snap.drift_unreadable.is_none() && snap.drift_scope_stale.is_none() && !snap.drift_pending {
        gauge(
            &mut out,
            "packetframe_vpp_exempt_drift",
            "kernel paths VPP cannot take that no steer-exempt covers (steered = blackholed)",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_exempt_drift{{module=\"{module}\"}} {}",
            snap.drift_routes
        );
    }
    // The IPv6 half as its own series, not a `family` label on the one
    // above: that series stays the only one of its metric, so every query
    // and alert written against it returns exactly what it did. Absent by
    // the same rule — never zeroed — and absent while no port diverts v6,
    // since a scan that did not run has no count to publish.
    let v6 = &snap.drift_v6;
    if v6.active
        && v6.unreadable.is_none()
        && snap.drift_scope_stale.is_none()
        && !snap.drift_pending
    {
        gauge(
            &mut out,
            "packetframe_vpp_exempt_drift_v6",
            "IPv6 kernel paths VPP cannot take while a port diverts IPv6 (diverted = blackholed)",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_exempt_drift_v6{{module=\"{module}\"}} {}",
            v6.routes
        );
        // Beside it, by the same presence rule, so `drift_v6 +
        // drift_v6_accepted` is every v6 finding and a dashboard can tell
        // an accept that silenced a count from a count that went away.
        gauge(
            &mut out,
            "packetframe_vpp_exempt_drift_v6_accepted",
            "IPv6 kernel paths VPP cannot take that a drift-accept6 covers (acknowledged, still blackholed if diverted)",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_exempt_drift_v6_accepted{{module=\"{module}\"}} {}",
            v6.accepted_routes
        );
    }

    // Present whatever the verdict: a scan that failed or judged a
    // superseded scope still held the routing lock for this long.
    if let Some(ms) = snap.drift_scan_ms {
        gauge(
            &mut out,
            "packetframe_vpp_drift_scan_ms",
            "wall time of the latest exemption-drift scan (rule and route dumps, both families), ms",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_drift_scan_ms{{module=\"{module}\"}} {ms}"
        );
    }

    gauge(
        &mut out,
        "packetframe_vpp_neighbours_unplaced",
        "bridge neighbours the FDB has not placed behind a member port (routes through them are unresolvable)",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_neighbours_unplaced{{module=\"{module}\"}} {}",
        snap.neighbours_unplaced.len()
    );
    gauge(
        &mut out,
        "packetframe_vpp_neighbour_moves",
        "neighbours moved behind another bridge port since start (spanning-tree changes followed)",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_neighbour_moves{{module=\"{module}\"}} {}",
        snap.neighbour_moves
    );
    gauge(
        &mut out,
        "packetframe_vpp_neighbours_flooded",
        "bridged neighbours with no FDB placement, flooded to every trunk member through their BVI",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_neighbours_flooded{{module=\"{module}\"}} {}",
        snap.neighbours_flooded
    );

    gauge(
        &mut out,
        "packetframe_vpp_kernel_delivered_routes",
        "mirror prefixes that are the router's own (connected subnets, addresses, routes via itself out devices VPP cannot reach), left to the kernel",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_kernel_delivered_routes{{module=\"{module}\"}} {}",
        snap.kernel_delivered_routes
    );

    gauge(
        &mut out,
        "packetframe_vpp_shadowed_routes",
        "mirror prefixes a local-route currently suppresses (local delivery owns them)",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_shadowed_routes{{module=\"{module}\"}} {}",
        snap.shadowed_routes
    );

    gauge(
        &mut out,
        "packetframe_vpp_pending_ops",
        "route ops the sink still owes VPP",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_pending_ops{{module=\"{module}\"}} {}",
        snap.pending_ops
    );

    gauge(
        &mut out,
        "packetframe_vpp_source_backlog",
        "route and neighbour changes the feed holds that the engine has not pulled",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_source_backlog{{module=\"{module}\"}} {}",
        snap.source_backlog
    );

    gauge(
        &mut out,
        "packetframe_vpp_drain_failing",
        "1 when the last attempt to push route updates to VPP failed",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_drain_failing{{module=\"{module}\"}} {}",
        u8::from(snap.drain_error.is_some())
    );

    gauge(
        &mut out,
        "packetframe_vpp_parked_ops",
        "route ops parked at the capacity high-water mark",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_parked_ops{{module=\"{module}\"}} {}",
        snap.parked_ops
    );

    // Only emitted when the API has actually answered at least once.
    // Emitting 0 for "never answered" would be indistinguishable from a
    // perfectly fresh pong, which is the opposite of the truth.
    if let Some(age) = snap.api.last_success_age() {
        gauge(
            &mut out,
            "packetframe_vpp_api_silent_seconds",
            "seconds since the binary API last answered",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_api_silent_seconds{{module=\"{module}\"}} {age}"
        );
    }

    gauge(
        &mut out,
        "packetframe_vpp_fib_verified",
        "1 when the last readback verification passed",
    );
    let _ = writeln!(
        out,
        "packetframe_vpp_fib_verified{{module=\"{module}\"}} {}",
        u8::from(snap.fib.verified())
    );

    // Same reasoning as the API age: absent rather than zero when no
    // verify has passed.
    if let Some(age) = snap.fib.last_success_age() {
        gauge(
            &mut out,
            "packetframe_vpp_fib_verify_age_seconds",
            "seconds since the last passing readback verification",
        );
        let _ = writeln!(
            out,
            "packetframe_vpp_fib_verify_age_seconds{{module=\"{module}\"}} {age}"
        );
    }

    if !snap.ports.is_empty() {
        gauge(
            &mut out,
            "packetframe_vpp_port_up",
            "1 when a member port is both admin-up and link-up inside VPP",
        );
        for p in &snap.ports {
            let _ = writeln!(
                out,
                "packetframe_vpp_port_up{{module=\"{module}\",port=\"{}\",sw_if_index=\"{}\"}} {}",
                label(&p.port),
                p.sw_if_index,
                u8::from(p.forwards())
            );
        }
    }

    render_kernel_path(&mut out, &snap.kernel_path, module);
    out
}

/// The `kernel-path` gauges, per port with rules in the ledger; nothing
/// at all when no port has any. Each family is emitted only for the
/// ports that have the fact — absent rather than zero, so a counter
/// that could not be read cannot impersonate a quiet port.
fn render_kernel_path(out: &mut String, ports: &[crate::kernel_path::PortReport], module: &str) {
    if ports.is_empty() {
        return;
    }
    let decided: Vec<(&str, bool)> = ports
        .iter()
        .filter_map(|p| {
            p.verdict
                .as_ref()
                .map(|v| (p.iface.as_str(), v.form == crate::ntuple::KeepForm::Rss))
        })
        .collect();
    if !decided.is_empty() {
        gauge(
            out,
            "packetframe_vpp_keep_rss",
            "1 when this port's keep rules spread over RSS, 0 when they pin to PF queue 0",
        );
        for (port, rss) in decided {
            let _ = writeln!(
                out,
                "packetframe_vpp_keep_rss{{module=\"{module}\",port=\"{}\"}} {}",
                label(port),
                u8::from(rss)
            );
        }
    }
    gauge(
        out,
        "packetframe_vpp_keeps_observed",
        "keep rules the last steering audit read back, per delivery form",
    );
    for p in ports {
        for (form, n) in [("rss", p.observed_rss), ("queue0", p.observed_queue0)] {
            let _ = writeln!(
                out,
                "packetframe_vpp_keeps_observed{{module=\"{module}\",port=\"{}\",form=\"{form}\"}} \
                 {n}",
                label(&p.iface)
            );
        }
    }
    let placed: Vec<(&str, u32, u16)> = ports
        .iter()
        .filter_map(|p| match &p.irq {
            Some(crate::kernel_path::Queue0Irq::Placed { irq, cpu, .. }) => {
                Some((p.iface.as_str(), *irq, *cpu))
            }
            _ => None,
        })
        .collect();
    if !placed.is_empty() {
        gauge(
            out,
            "packetframe_vpp_queue0_irq_cpu",
            "the CPU a port's queue-0 IRQ was placed on while its keeps pin to queue 0",
        );
        for (port, irq, cpu) in placed {
            let _ = writeln!(
                out,
                "packetframe_vpp_queue0_irq_cpu{{module=\"{module}\",port=\"{}\",irq=\"{irq}\"}} \
                 {cpu}",
                label(port)
            );
        }
    }
    let sampled: Vec<(&str, &crate::kernel_path::QueueCounters)> = ports
        .iter()
        .filter_map(|p| p.counters.as_ref().map(|c| (p.iface.as_str(), c)))
        .collect();
    if !sampled.is_empty() {
        gauge(
            out,
            "packetframe_vpp_kernel_rx_frames",
            "frames the PF's kernel receive has taken, cumulative (driver counters), on queue \
             0 and on all queues",
        );
        for (port, c) in &sampled {
            for (queue, n) in [("0", c.queue0_frames), ("all", c.rx_frames)] {
                let _ = writeln!(
                    out,
                    "packetframe_vpp_kernel_rx_frames{{module=\"{module}\",port=\"{}\",queue=\"{queue}\"}} {n}",
                    label(port)
                );
            }
        }
        gauge(
            out,
            "packetframe_vpp_kernel_rx_drops",
            "frames the PF's kernel receive dropped, cumulative (`rx_drops`)",
        );
        for (port, c) in &sampled {
            let _ = writeln!(
                out,
                "packetframe_vpp_kernel_rx_drops{{module=\"{module}\",port=\"{}\"}} {}",
                label(port),
                c.rx_drops
            );
        }
        gauge(
            out,
            "packetframe_vpp_kernel_rx_queues_dead",
            "kernel receive queues that take no frames while the NIC drops every frame RSS \
             hashes to them, or that PacketFrame took out of RSS for that and has not seen \
             repaired",
        );
        for (port, _) in &sampled {
            let dead = ports
                .iter()
                .find(|p| p.iface == *port)
                .map_or(0, |p| p.dead_or_avoided().len());
            let _ = writeln!(
                out,
                "packetframe_vpp_kernel_rx_queues_dead{{module=\"{module}\",port=\"{}\"}} {dead}",
                label(port)
            );
        }
        gauge(
            out,
            "packetframe_vpp_kernel_rx_queues_avoided",
            "dead kernel receive queues PacketFrame took out of the port's RSS table \
             (dead-queue-avoid); back to 0 when the table is put back",
        );
        for (port, _) in &sampled {
            let avoided = ports
                .iter()
                .find(|p| p.iface == *port)
                .and_then(|p| p.avoided.as_ref())
                .map_or(0, |a| a.queues.len());
            let _ = writeln!(
                out,
                "packetframe_vpp_kernel_rx_queues_avoided{{module=\"{module}\",port=\"{}\"}} \
                 {avoided}",
                label(port)
            );
        }
    }
    let rated: Vec<(&str, crate::kernel_path::Rates, bool)> = ports
        .iter()
        .filter_map(|p| p.rates.map(|r| (p.iface.as_str(), r, p.dropping())))
        .collect();
    if !rated.is_empty() {
        gauge(
            out,
            "packetframe_vpp_kernel_rx_fps",
            "frames per second the PF's kernel receive took over the last sample window",
        );
        for (port, r, _) in &rated {
            for (queue, v) in [("0", r.queue0_fps), ("all", r.rx_fps)] {
                let _ = writeln!(
                    out,
                    "packetframe_vpp_kernel_rx_fps{{module=\"{module}\",port=\"{}\",queue=\"{queue}\"}} {v:.1}",
                    label(port)
                );
            }
        }
        gauge(
            out,
            "packetframe_vpp_kernel_rx_drops_per_second",
            "frames per second the PF's kernel receive dropped over the last sample window",
        );
        for (port, r, _) in &rated {
            let _ = writeln!(
                out,
                "packetframe_vpp_kernel_rx_drops_per_second{{module=\"{module}\",port=\"{}\"}} {:.1}",
                label(port),
                r.drops_ps
            );
        }
        gauge(
            out,
            "packetframe_vpp_kernel_path_dropping",
            "1 when a port's kernel path drops at the rate that degrades the kernel-path row",
        );
        for (port, _, dropping) in &rated {
            let _ = writeln!(
                out,
                "packetframe_vpp_kernel_path_dropping{{module=\"{module}\",port=\"{}\"}} {}",
                label(port),
                u8::from(*dropping)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::supervisor::Event;
    use packetframe_common::fib::IpPrefix;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::sink::{Capacity, NexthopMap, RouteLedger};

    /// A vpp-offload that never came up still answers the health alert:
    /// exactly one health series is 1 and it is `degraded`, so an alert
    /// on the healthy series dropping to zero fires instead of seeing
    /// no series at all.
    #[test]
    fn a_module_that_did_not_come_up_emits_degraded_not_nothing() {
        let m = render_not_attached_metrics("vpp-offload");
        let hot: Vec<&str> = m
            .lines()
            .filter(|l| l.starts_with("packetframe_vpp_health{") && l.ends_with(" 1"))
            .collect();
        assert_eq!(
            hot,
            vec!["packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1"],
            "{m}"
        );
        assert!(
            m.contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"healthy\"} 0"),
            "the healthy series is present at zero, not absent: {m}"
        );
        assert!(
            m.contains("packetframe_vpp_steered{module=\"vpp-offload\"} 0"),
            "{m}"
        );
        assert!(
            !m.contains("packetframe_vpp_routes"),
            "no zeroed table gauges that would read as converged: {m}"
        );
    }

    fn ledger_with(installed: u64, withheld: u64, unresolvable: u64) -> RouteLedger {
        let mut map = NexthopMap::new(vec!["eth4".into()]);
        let good = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let bad = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        map.set_device(good, "eth4");
        map.set_device(bad, "eth0"); // excluded

        let mut led = RouteLedger::new(Capacity::new(installed));
        let mut n = 0u32;
        let mut next = || {
            n += 1;
            IpPrefix::V4 {
                addr: [10, (n >> 8) as u8, (n & 0xff) as u8, 0],
                prefix_len: 24,
            }
        };
        for _ in 0..installed {
            let p = next();
            led.classify_upsert(p, &[good], &map);
            led.commit_installed(p);
        }
        for _ in 0..withheld {
            let p = next();
            led.classify_upsert(p, &[good], &map);
        }
        for _ in 0..unresolvable {
            let p = next();
            led.classify_upsert(p, &[bad], &map);
        }
        led
    }

    fn ports_up() -> Vec<PortLink> {
        vec![PortLink {
            port: "eth4".into(),
            sw_if_index: 3,
            admin_up: true,
            link_up: true,
            in_use: true,
        }]
    }

    /// A dark member nothing routes through — the common shape on this
    /// fleet (the primary's uncabled eth5, the shadow's five idle
    /// members under `steer-direction src`).
    fn port_down() -> Vec<PortLink> {
        vec![PortLink {
            port: "eth4".into(),
            sw_if_index: 3,
            admin_up: true,
            link_up: false,
            in_use: false,
        }]
    }

    /// A dark member that installed routes egress: the blackhole shape.
    fn port_down_in_use() -> Vec<PortLink> {
        vec![PortLink {
            port: "eth4".into(),
            sw_if_index: 3,
            admin_up: true,
            link_up: false,
            in_use: true,
        }]
    }

    /// A passing verdict that covers every table these tests install —
    /// taken against more routes than any of them holds, so coverage is
    /// never what they are about. The tests that are about it build their
    /// own (`an_outgrown_verdict_degrades_the_row_and_overall`).
    fn verified(secs: u64) -> FibSync {
        FibSync::Verified {
            age: Duration::from_secs(secs),
            sampled: 64,
            table: 1_000_000,
        }
    }

    /// A supervisor driven to steered-and-healthy through real events,
    /// rather than a hand-built struct — the states have invariants and
    /// constructing them by hand would test a shape the machine cannot
    /// actually reach.
    fn steered_supervisor() -> Supervisor {
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ApiUp);
        sup.on(Event::SyncComplete);
        sup.on(Event::VerifyPassed);
        sup.on(Event::Steered);
        assert!(sup.is_steered());
        sup
    }

    fn ready_supervisor() -> Supervisor {
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ApiUp);
        sup.on(Event::SyncComplete);
        sup.on(Event::VerifyPassed);
        assert_eq!(sup.state(), State::Ready);
        sup
    }

    /// Every `(steered, steer_intended)` a snapshot can carry.
    ///
    /// The steering health match has four arms and a `steered` snapshot
    /// reaches exactly one of them, so a matrix built from
    /// `steered_supervisor()` alone renders a quarter of the lines it
    /// looks like it renders — which is how a twenty-space run shipped
    /// in the awaiting-a-lever line under two class guards.
    fn steering_postures() -> [(bool, bool); 4] {
        [(true, true), (false, true), (false, false), (true, false)]
    }

    /// Every first-steer hold shape, beside the verdict that goes with it,
    /// for the text guards: the hold rides into the steering row and an
    /// outgrown verdict changes the `fib-synced` row, so a matrix without
    /// them renders neither.
    fn hold_postures() -> Vec<(Option<crate::runtime::SteerHold>, FibSync)> {
        use crate::runtime::{Behind, SteerHold};
        use crate::verify::Unvouched;
        // A neighbour change with the failing posture's drain, so both
        // wordings of the neighbour count render.
        let behind = |failing| Behind {
            backlog: 149,
            neighbours: if failing { 0 } else { 2 },
            pending: 3,
            allowance: 64,
            failing,
        };
        vec![
            (None, verified(3)),
            (
                Some(SteerHold {
                    behind: Some(behind(false)),
                    unvouched: Some(Unvouched::Outgrown {
                        sampled: 1,
                        table: 1,
                        installed: 10,
                    }),
                }),
                FibSync::Verified {
                    age: Duration::from_secs(3),
                    sampled: 1,
                    table: 1,
                },
            ),
            (
                Some(SteerHold {
                    behind: Some(behind(true)),
                    unvouched: Some(Unvouched::Mismatch),
                }),
                verified(3),
            ),
            (
                Some(SteerHold {
                    behind: None,
                    unvouched: Some(Unvouched::NoVerdict),
                }),
                verified(3),
            ),
        ]
    }

    fn snap_of(
        sup: &Supervisor,
        led: &RouteLedger,
        api: ApiHealth,
        fib: FibSync,
        ports: Vec<PortLink>,
    ) -> StatusSnapshot {
        StatusSnapshot::observe(
            sup,
            led.counts(),
            &PendingMap::new(),
            api,
            fib,
            ports,
            false,
        )
    }

    /// Rules missing from the NIC degrade steering, even while steered.
    ///
    /// The arm is checked BEFORE `steered`, because "steered" says what
    /// we asked for and this says what the NIC actually holds. On the
    /// shadow (2026-08-11) a rule deleted out of band left `steering
    /// healthy` for two minutes with three of four rules installed; an
    /// operator reading that line had no way to know.
    ///
    /// Degraded rather than Unhealthy on purpose: the stripped traffic
    /// falls back to the eBPF tier, so nothing is dropping — the offload
    /// is just smaller than it claims.
    /// A NIC that will not answer is not a healthy NIC.
    ///
    /// The audit keeps its previous count when a readback fails, which
    /// is right — an unreadable NIC is not a wrong one. But publishing
    /// only that count meant a persistently unreadable NIC kept
    /// reporting the last clean answer forever, so steering read
    /// Healthy while drift had become undetectable (review finding).
    /// "Cannot check" and "checked, fine" must not print the same line.
    #[test]
    fn an_unreadable_steering_audit_is_not_healthy() {
        let led = ledger_with(10, 0, 0);
        let mut snap = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(3),
            ports_up(),
        );
        // Zero missing — the last audit that SUCCEEDED found nothing.
        snap.steer_missing = 0;
        snap.steer_audit_unreadable = Some("EIO: readback failed".into());

        let rep = snap.report();
        let steering = rep
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("steering row");
        assert_eq!(
            steering.state,
            HealthState::Degraded,
            "an audit that could not read the NIC must not present the previous \
             clean count as current: {steering:?}"
        );
        let msg = steering.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains("cannot verify") && msg.contains("EIO"),
            "the line must say it could not check, and why: {msg}"
        );
    }

    /// The remedy the drift line names must be one the module accepts.
    ///
    /// Measured on the shadow 2026-08-11: an out-of-band `ethtool -N
    /// eth1 delete 12` was detected in under 20 s and reported
    /// `steering DEGRADED ... packetframe reconfigure reconciles either
    /// way`. Running that command answered *"vpp-offload is
    /// AdoptedResyncing, not converged — steering changes apply only
    /// from Ready or Steered"*. The line pointed an operator at a wall,
    /// in the very state the audit exists to report: an adopted
    /// deferral, which on a box with no completeness authority holds
    /// indefinitely.
    ///
    /// Asserted as an INVARIANT over every state rather than for the one
    /// that bit us. The message and `apply_steering`'s gate now read the
    /// same predicate, and this is what keeps them from drifting apart
    /// again.
    #[test]
    fn the_drift_remedy_matches_the_gate_that_governs_it() {
        let states = [
            State::Stopped,
            State::Backoff,
            State::Starting,
            State::Syncing,
            State::Verifying,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ];
        // Tripwire: a new variant makes this match non-exhaustive, so it
        // cannot be added without deciding what its drift line should
        // tell an operator to do.
        for s in states {
            match s {
                State::Stopped
                | State::Backoff
                | State::Starting
                | State::Syncing
                | State::Verifying
                | State::Ready
                | State::Steered
                | State::AdoptedResyncing => {}
            }
        }

        for state in states {
            for steer_configured in [true, false] {
                let led = ledger_with(10, 0, 0);
                let mut snap = snap_of(
                    &steered_supervisor(),
                    &led,
                    ApiHealth::Answering {
                        silent_for: Duration::from_millis(200),
                    },
                    verified(3),
                    ports_up(),
                );
                snap.state = state;
                snap.steer_configured = steer_configured;
                // MISSING only. Stray carries its own remedy now — a
                // stray rule can be dropping traffic, so it never defers
                // to a convergence — and mixing the two here would let
                // either string satisfy the assertions below.
                snap.steer_missing = 1;
                snap.steer_stray = 0;

                let rep = snap.report();
                let steering = rep
                    .subsystems
                    .iter()
                    .find(|s| s.name == SUBSYS_STEERING)
                    .expect("steering row");
                let msg = steering.message.as_deref().unwrap_or_default();

                // Exactly one of the four may appear. Asserting the
                // other three ABSENT is what makes this a
                // classification rather than four independent
                // contains() that could all drift true.
                let expected = if state.accepts_steering_changes() {
                    "run: `packetframe reconfigure`"
                } else if matches!(state, State::Stopped) {
                    "supervision stopped"
                } else if !steer_configured {
                    "no port steers"
                } else {
                    "verifies clean"
                };
                for marker in [
                    "run: `packetframe reconfigure`",
                    "supervision stopped",
                    "no port steers",
                    "verifies clean",
                ] {
                    assert_eq!(
                        msg.contains(marker),
                        marker == expected,
                        "state {state:?}, steer_configured={steer_configured}: the line \
                         must offer exactly the remedy this situation admits. \
                         `reconfigure` is refused outside Ready/Steered; a stopped \
                         daemon reconciles nothing; and with no port configured to \
                         steer, the convergence reconciles to an empty target, which \
                         is a different promise from the one the general arm makes: \
                         {msg}"
                    );
                }
                // This arm names a convergence, but it is reached from
                // `Backoff` too — where the next one is however long
                // the exponential schedule says, and VPP is not
                // forwarding meanwhile. So it must ALSO name a removal
                // that works right now, and must not point at `detach`
                // without saying that a live daemon refuses it.
                if expected == "no port steers" {
                    assert!(
                        msg.contains("ethtool -N") && msg.contains("once this daemon has exited"),
                        "state {state:?}: waiting out a convergence is not always an \
                         option here, and `loader::detach` is refused while this \
                         daemon holds the bpf_link FDs: {msg}"
                    );
                }
            }
        }
    }

    /// Every backticked command in a health message is well-formed.
    ///
    /// Twice in one PR a scripted edit shipped a broken operator
    /// command — first a literal with thirty spaces in it, then
    /// `` `ethtool -n reconfigure` `` where `` `packetframe
    /// reconfigure` `` was meant — and both times every assertion
    /// passed, because they all match short fragments and none spans
    /// the damage. Matching fragments cannot show a command is intact.
    ///
    /// So: collect every backticked span these messages render and
    /// require it to be one this module means to print. A new one has
    /// to be added here deliberately, which is the point.
    #[test]
    fn every_backticked_command_is_one_we_meant_to_print() {
        const ALLOWED: &[&str] = &[
            "packetframe reconfigure",
            "packetframe detach --all",
            // The mismatch remedy (`verify::MISMATCH_REMEDY`), rendered
            // through the first-steer hold.
            "systemctl restart packetframe",
            "detach --keep-vpp",
            "ethtool -n <iface>",
            "ethtool -N <iface> delete <loc>",
            "steer",
            "require-table-complete off",
            // Config directives rather than commands, but they go
            // through the same check for the same reason: an operator
            // types what the line prints, and a mangled one sends them
            // to edit something that does not exist. Rendered by the
            // awaiting-a-lever arm, which nothing exercised until the
            // matrix covered the unsteered postures.
            "steer on",
            "steer off",
            // The steered row names the v6 directives: whether any port
            // diverts v6, and what stays kept when one does.
            "v6-divert",
            "steer-keep6",
        ];
        let mut seen: Vec<String> = Vec::new();
        for state in [
            State::Stopped,
            State::Backoff,
            State::Starting,
            State::Syncing,
            State::Verifying,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ] {
            for steer_configured in [true, false] {
                // Both sides of the steering match, not just the arms an
                // already-steering port reaches. A `steered` snapshot
                // returns None from three of the four, so the matrix was
                // silently rendering one of them — and the awaiting-a-
                // lever line sat mangled underneath.
                for steering in steering_postures() {
                    for (missing, stray, unreadable) in [
                        (1usize, 0usize, None),
                        (0, 1, None),
                        (1, 1, Some("EIO: readback failed".to_string())),
                        (0, 0, Some("EIO: readback failed".to_string())),
                        (0, 0, None),
                    ] {
                        for (hold, fib) in hold_postures() {
                            let led = ledger_with(10, 0, 0);
                            let mut snap = snap_of(
                                &steered_supervisor(),
                                &led,
                                ApiHealth::Answering {
                                    silent_for: Duration::from_millis(200),
                                },
                                fib,
                                ports_up(),
                            );
                            snap.state = state;
                            snap.steer_configured = steer_configured;
                            (snap.steered, snap.steer_intended) = steering;
                            snap.steer_missing = missing;
                            snap.steer_stray = stray;
                            snap.steer_audit_unreadable = unreadable.clone();
                            snap.steer_hold = hold;
                            snap.steer_addition_held = snap.steered && snap.steer_hold.is_some();

                            for sub in snap.report().subsystems {
                                let Some(msg) = sub.message else { continue };
                                let mut rest = msg.as_str();
                                while let Some(open) = rest.find('`') {
                                    rest = &rest[open + 1..];
                                    let Some(close) = rest.find('`') else { break };
                                    let span = &rest[..close];
                                    rest = &rest[close + 1..];
                                    if !seen.iter().any(|s| s == span) {
                                        seen.push(span.to_string());
                                    }
                                    assert!(
                                        ALLOWED.contains(&span),
                                        "{} in {state:?} prints `{span}`, which is not a \
                                     command this module means to emit. Either it is \
                                     mangled — the way `ethtool -n reconfigure` was — or \
                                     it is new and belongs in ALLOWED. Full line: {msg}",
                                        sub.name
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        assert!(
            seen.len() >= 4,
            "the matrix must actually render commands, or this proves nothing: {seen:?}"
        );
    }

    /// A remedy may not present `packetframe reconfigure` as something
    /// to run NOW from a state that refuses it.
    ///
    /// The rule, not the case. #157 split the remedy four ways for
    /// exactly this reason and wrote the rule into the comment above
    /// the selection — and the convergence arm's last sentence then
    /// broke it, saying reconfigure "asks immediately rather than
    /// waiting" from the only states that reach that arm, all of which
    /// fail `accepts_steering_changes()`. It printed on the shadow for
    /// 23 hours under an adopted resync, and the reconfigure it named
    /// answered "not converged" (2026-08-12, hardware). No test
    /// compared the message against the gate the module actually
    /// applies, so this one does: the assertion is derived from
    /// `accepts_steering_changes()` rather than from a list of states I
    /// thought of, and it fails if a future arm regresses the same way.
    #[test]
    fn no_remedy_offers_reconfigure_where_the_module_refuses_it() {
        for state in [
            State::Stopped,
            State::Backoff,
            State::Starting,
            State::Syncing,
            State::Verifying,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ] {
            if state.accepts_steering_changes() {
                continue;
            }
            for steer_configured in [true, false] {
                for steering in steering_postures() {
                    for (missing, stray) in [(1usize, 0usize), (0, 1), (1, 1)] {
                        let led = ledger_with(10, 0, 0);
                        let mut snap = snap_of(
                            &steered_supervisor(),
                            &led,
                            ApiHealth::Answering {
                                silent_for: Duration::from_millis(200),
                            },
                            verified(3),
                            ports_up(),
                        );
                        snap.state = state;
                        snap.steer_configured = steer_configured;
                        (snap.steered, snap.steer_intended) = steering;
                        snap.steer_missing = missing;
                        snap.steer_stray = stray;

                        for sub in snap.report().subsystems {
                            let Some(msg) = sub.message else { continue };
                            // The exact phrasing that was wrong, plus the
                            // generic form of the same promise. A remedy
                            // may still NAME reconfigure — the stray arm
                            // does, hedged with "where reconfigure will
                            // not run" — but it may not say it works now.
                            for banned in ["asks immediately", "run: `packetframe reconfigure`"] {
                                assert!(
                                    !msg.contains(banned),
                                    "{} in {state:?} (steer_configured={steer_configured}, \
                                     missing={missing}, stray={stray}) offers reconfigure \
                                     as an immediate remedy, but \
                                     accepts_steering_changes() is false there, so the \
                                     module answers \"not converged\" and changes nothing. \
                                     Full line: {msg}",
                                    sub.name
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// No health message contains a run of whitespace.
    ///
    /// Cheap guard for a class rather than an instance: `dfdc9b8`
    /// shipped a remedy bound as `let x = "... \` + continuation`,
    /// which rustfmt joined onto one line while KEEPING the source
    /// indentation inside the literal — so the operator's line read
    /// "rather than" followed by thirty spaces. Every assertion in
    /// these tests matches a short fragment, and no fragment spanned
    /// the gap, so all of them passed over it.
    #[test]
    fn no_health_message_carries_mangled_whitespace() {
        for state in [
            State::Backoff,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ] {
            // Both values of `steer_configured` and every steering
            // posture, because the arms a steered snapshot never reaches
            // are exactly where the second instance of this defect was
            // sitting — the awaiting-a-lever line, unrendered by this
            // guard and by the backtick one.
            for steer_configured in [true, false] {
                for steering in steering_postures() {
                    for (missing, stray, unreadable) in [
                        (1usize, 0usize, None),
                        (0, 1, None),
                        (1, 1, Some("EIO: readback failed".to_string())),
                        (0, 0, Some("EIO: readback failed".to_string())),
                        (0, 0, None),
                    ] {
                        for (hold, fib) in hold_postures() {
                            let led = ledger_with(10, 0, 0);
                            let mut snap = snap_of(
                                &steered_supervisor(),
                                &led,
                                ApiHealth::Answering {
                                    silent_for: Duration::from_millis(200),
                                },
                                fib,
                                ports_up(),
                            );
                            snap.state = state;
                            snap.steer_configured = steer_configured;
                            (snap.steered, snap.steer_intended) = steering;
                            snap.steer_missing = missing;
                            snap.steer_stray = stray;
                            snap.steer_audit_unreadable = unreadable.clone();
                            snap.steer_hold = hold;
                            snap.steer_addition_held = snap.steered && snap.steer_hold.is_some();

                            for sub in snap.report().subsystems {
                                let Some(msg) = sub.message else { continue };
                                assert!(
                                    !msg.contains("   "),
                                    "{} in {state:?} renders a whitespace run — a line an \
                                 operator reads at 3am, mangled by a source-formatting \
                                 artefact: {msg:?}",
                                    sub.name
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// A stray rule never gets told to wait, in any state.
    ///
    /// The two complaints differ in what waiting costs. A MISSING rule
    /// means its prefix is on the eBPF tier, which forwards — waiting
    /// out a convergence is free. A STRAY rule is diverting traffic
    /// INTO VPP, and `Supervisor::fail` unsteers before it kills for
    /// exactly that reason: "until the MCAM rules are gone, every
    /// steered packet is going to a VF nothing is servicing". A refused
    /// unsteer leaves them installed and VPP dies anyway, so in
    /// `Backoff` those prefixes are being dropped — while the shared
    /// remedy told the operator to wait for a convergence that
    /// exponential backoff can postpone indefinitely (review finding,
    /// P1).
    #[test]
    fn a_stray_rule_is_never_told_to_wait() {
        for state in [
            State::Stopped,
            State::Backoff,
            State::Starting,
            State::Syncing,
            State::Verifying,
            State::Ready,
            State::Steered,
            State::AdoptedResyncing,
        ] {
            for steer_configured in [true, false] {
                let led = ledger_with(10, 0, 0);
                let mut snap = snap_of(
                    &steered_supervisor(),
                    &led,
                    ApiHealth::Answering {
                        silent_for: Duration::from_millis(200),
                    },
                    verified(3),
                    ports_up(),
                );
                snap.state = state;
                snap.steer_configured = steer_configured;
                snap.steer_stray = 1;
                snap.steer_missing = 0;

                let rep = snap.report();
                let steering = rep
                    .subsystems
                    .iter()
                    .find(|s| s.name == SUBSYS_STEERING)
                    .expect("steering row");
                let msg = steering.message.as_deref().unwrap_or_default();
                assert!(
                    msg.contains("ethtool -N <iface> delete <loc>"),
                    "state {state:?}: the hand removal must still be named — it is the \
                     fallback wherever `reconfigure` cannot run: {msg}"
                );
                assert!(
                    !msg.contains("verifies clean"),
                    "state {state:?}: and must never defer to a convergence — with a \
                     refused unsteer the rules outlive the process, so waiting means \
                     dropping that prefix, not merely losing the offload: {msg}"
                );
                assert!(
                    msg.contains("by ledger location") && msg.contains("ethtool -n <iface>"),
                    "state {state:?}: lead with the repair that needs no identification, \
                     and warn about the trap in the one that does — a rule for a prefix \
                     just removed from the allowlist cannot match the current config, \
                     which is exactly the stray an allowlist shrink produces: {msg}"
                );
            }
        }
    }

    /// Rules still steering a port the config turned OFF degrade it.
    ///
    /// The opposite complaint to drift, and the one an operator is
    /// least able to afford being wrong about: it means the rollback
    /// lever did not take. Named first in the message for that reason,
    /// and counted separately because a single number would have to
    /// pick one story — install or remove — and this one says remove.
    #[test]
    fn rules_left_on_a_port_the_config_unsteered_degrade_it() {
        let led = ledger_with(10, 0, 0);
        let mut snap = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(3),
            ports_up(),
        );
        snap.steer_missing = 0;
        snap.steer_stray = 2;

        let rep = snap.report();
        let steering = rep
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("steering row");
        assert_eq!(
            steering.state,
            HealthState::Degraded,
            "a port the config leaves unsteered that is still steering is not \
             healthy, whatever the drift count says: {steering:?}"
        );
        let msg = steering.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains('2') && msg.contains("may still divert"),
            "and the line must say which way the problem points — these rules \
             need REMOVING, not reinstalling: {msg}"
        );
        assert!(
            !msg.contains("are still diverting"),
            "without claiming ownership it cannot always prove: after a restart \
             that dropped the port there is nothing left to check the readback \
             against, and `ethtool -n` is what settles it: {msg}"
        );
    }

    /// A RETAINED drift count must say it can no longer be checked.
    ///
    /// The two facts are independent — `Runtime::status` keeps the last
    /// count when a readback fails — so this combination is reachable and
    /// was the one the previous fix left behind: proven drift returned
    /// first and the unreadable audit went unmentioned, so an operator
    /// read "1 rule missing, reconfigure fixes it", fixed one rule, and
    /// had no way to know the audit had stopped being able to find the
    /// rest. Ordering cannot fix it; whichever arm runs first hides the
    /// other (review finding).
    #[test]
    fn a_retained_drift_count_says_it_is_no_longer_current() {
        let led = ledger_with(10, 0, 0);
        let mut snap = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(3),
            ports_up(),
        );
        // Drift was proven by an earlier audit; the NIC has since stopped
        // answering, so the count stands but nothing can add to it.
        snap.steer_missing = 1;
        snap.steer_audit_unreadable = Some("EIO: readback failed".into());

        let rep = snap.report();
        let steering = rep
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("steering row");
        assert_eq!(steering.state, HealthState::Degraded);
        let msg = steering.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains('1') && msg.contains("on eBPF"),
            "the proven drift must still be reported: {msg}"
        );
        assert!(
            msg.contains("EIO") && msg.contains("counts are stale"),
            "and so must the fact that the count is stale and further drift is \
             invisible — reporting only the count sends an operator to fix that \
             many rules and stop looking: {msg}"
        );
    }

    #[test]
    fn steering_rules_missing_from_the_nic_degrade_it() {
        let led = ledger_with(10, 0, 0);
        let mut snap = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(3),
            ports_up(),
        );
        // Baseline: a NIC that agrees is healthy.
        let base = snap.report();
        let steering = base
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("steering row");
        assert_eq!(steering.state, HealthState::Healthy, "{steering:?}");

        snap.steer_missing = 1;
        let rep = snap.report();
        let steering = rep
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_STEERING)
            .expect("steering row");
        assert_eq!(
            steering.state,
            HealthState::Degraded,
            "a NIC missing a rule the ledger names must not read healthy"
        );
        let msg = steering.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains("reconfigure"),
            "the line has to name the one command that fixes it: {msg}"
        );
    }

    #[test]
    fn steered_and_clean_is_healthy() {
        let led = ledger_with(10, 0, 0);
        let s = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(3),
            ports_up(),
        );
        let r = s.report();
        assert_eq!(r.overall, HealthState::Healthy);
        assert!(r.subsystems.iter().all(|x| x.state == HealthState::Healthy));
    }

    /// A verdict the table has outgrown degrades the `fib-synced` row and
    /// overall with it, naming both tables — and only degrades: on a
    /// steered box it is growth since the verify, not a blackhole, and it
    /// must not page. One that still covers the table is healthy and says
    /// what it covered; an incomplete one the table has outgrown says it
    /// will be re-run, where before it said it would not.
    #[test]
    fn an_outgrown_verdict_degrades_the_row_and_overall() {
        let led = ledger_with(5_000, 0, 0);
        let api = ApiHealth::Answering {
            silent_for: Duration::ZERO,
        };
        let fib_row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_FIB)
                .map(|x| (x.state, x.message.unwrap_or_default()))
                .unwrap()
        };
        let pass = |table| FibSync::Verified {
            age: Duration::from_secs(30),
            sampled: 64,
            table,
        };

        for sup in [ready_supervisor(), steered_supervisor()] {
            let s = snap_of(&sup, &led, api, pass(1_000), ports_up());
            let (state, msg) = fib_row(&s);
            assert_eq!(state, HealthState::Degraded, "{msg}");
            assert!(
                msg.contains("5000 routes; last verify covered 64 probes on 1000 routes"),
                "{msg}"
            );
            assert_eq!(s.report().overall, HealthState::Degraded, "{msg}");
        }

        // Within the threshold: healthy, and the row says what it covered.
        let s = snap_of(&ready_supervisor(), &led, api, pass(4_600), ports_up());
        assert_eq!(
            fib_row(&s),
            (
                HealthState::Healthy,
                "5000 routes, 64/64 probes matched on 4600".into()
            )
        );
        assert_eq!(s.report().overall, HealthState::Healthy);

        // Incomplete for a reason that does not re-run it, but outgrown.
        let s = snap_of(
            &ready_supervisor(),
            &led,
            api,
            FibSync::Unfit {
                age: Duration::from_secs(30),
                summary: "verify FIB OK, IN-USE MEMBER(S) DARK".into(),
                reruns: false,
                sampled: 64,
                table: 1_000,
            },
            ports_up(),
        );
        let (_, msg) = fib_row(&s);
        assert!(
            msg.contains("table outgrew it; re-runs once VPP catches up"),
            "{msg}"
        );
        assert!(!msg.contains("not re-run"), "{msg}");
    }

    /// A verify that passed does not make a later empty table healthy.
    ///
    /// The rig (2026-09-24): FRR's nexthop went away, all 7,830 routes
    /// withdrew, and a steered VPP with 0 installed read `fib-synced
    /// healthy — 0 routes installed` on the strength of a verify 23
    /// minutes old. Every steered packet was being dropped in VPP.
    #[test]
    fn steered_over_an_emptied_verified_table_is_unhealthy() {
        let led = ledger_with(0, 0, 0);
        let r = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(1395),
            ports_up(),
        )
        .report();
        assert_eq!(r.overall, HealthState::Unhealthy, "steered into nothing");
        let fib = r.subsystems.iter().find(|x| x.name == SUBSYS_FIB).unwrap();
        assert_eq!(fib.state, HealthState::Unhealthy);
        let msg = fib.message.as_deref().unwrap();
        assert!(msg.contains("0 routes installed while steered"), "{msg}");
    }

    /// Once steering is down the same empty table is Degraded, not a
    /// page: nothing is diverted into it, and the eBPF tier carries the
    /// traffic.
    #[test]
    fn an_emptied_table_unsteered_is_degraded_not_unhealthy() {
        let led = ledger_with(0, 0, 0);
        let r = snap_of(
            &ready_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            verified(1395),
            ports_up(),
        )
        .report();
        assert_eq!(r.overall, HealthState::Degraded);
        let fib = r.subsystems.iter().find(|x| x.name == SUBSYS_FIB).unwrap();
        assert_eq!(fib.state, HealthState::Degraded);
        assert!(
            fib.message
                .as_deref()
                .unwrap()
                .contains("route source empty"),
            "{:?}",
            fib.message
        );
    }

    /// The module's whole premise: the eBPF fast-path is a permanent
    /// failover tier, so a dead-and-unsteered VPP means the box is
    /// forwarding correctly. Reporting that as Unhealthy would page for
    /// a healthy router — which is how alerts get muted.
    #[test]
    fn a_crash_looping_but_unsteered_vpp_is_degraded_not_unhealthy() {
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ProcessExited { status: Some(139) });
        assert!(!sup.is_steered());

        let led = ledger_with(0, 0, 0);
        let s = snap_of(
            &sup,
            &led,
            ApiHealth::NoProcess,
            FibSync::NeverVerified,
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Degraded);
        // ...and the process subsystem still says plainly what is wrong,
        // so the degradation is not silent.
        let proc = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_PROCESS)
            .unwrap();
        assert_ne!(proc.state, HealthState::Healthy);
    }

    /// A verify that outlived its own condition must not page, and must
    /// say how old it is.
    ///
    /// The lab rig, 2026-09-21: the first resync completed before BGP
    /// had delivered anything, verify sampled an empty mirror, and the
    /// verdict read `INCOMPLETE — steering refused, no restart`. The
    /// live gates then did their job — the mirror filled, the retry
    /// noticed, the box steered 69k routes — and `fib-synced` went on
    /// quoting that verdict as **UNHEALTHY** while traffic flowed. Two
    /// separate wrongs in one row: paging for a condition whose own
    /// summary says no restart, and presenting a snapshot from before
    /// the feed landed with no hint that it was stale.
    ///
    /// So: `Degraded`, the age, and the CURRENT counts beside the
    /// summary, which is what lets an operator see the contradiction
    /// resolve itself rather than chase it.
    /// The same stale `Unfit` verdict over a table that has since
    /// drained to nothing, while steered: the row escalates with
    /// `overall` instead of quoting the old verdict (review finding).
    #[test]
    fn a_stale_unfit_row_over_an_emptied_steered_table_is_unhealthy() {
        let stale = FibSync::Unfit {
            age: Duration::from_secs(1847),
            summary: VerifyOutcome::default().brief(),
            reruns: true,
            sampled: 0,
            table: 0,
        };
        let r = snap_of(
            &steered_supervisor(),
            &ledger_with(0, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            stale,
            ports_up(),
        )
        .report();
        assert_eq!(r.overall, HealthState::Unhealthy);
        let fib = r.subsystems.iter().find(|x| x.name == SUBSYS_FIB).unwrap();
        assert_eq!(
            fib.state,
            HealthState::Unhealthy,
            "the row agrees with overall"
        );
        assert!(
            fib.message
                .as_deref()
                .unwrap()
                .contains("0 routes installed while steered"),
            "{:?}",
            fib.message
        );
    }

    #[test]
    fn a_verify_that_its_own_recovery_outran_is_degraded_and_dated() {
        let stale = FibSync::Unfit {
            age: Duration::from_secs(1847),
            summary: VerifyOutcome::default().brief(),
            reruns: true,
            sampled: 0,
            table: 0,
        };
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(5_000, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            stale,
            ports_up(),
        );

        let fib = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_FIB)
            .expect("the fib row");
        assert_eq!(
            fib.state,
            HealthState::Degraded,
            "the supervisor held rather than tore down; health must not page over it"
        );
        let msg = fib.message.expect("a message");
        assert!(
            msg.contains("incomplete"),
            "the verdict is still reported, not hidden: {msg}"
        );
        assert!(
            msg.contains("(30m ago)"),
            "with its age, because nothing re-verifies: {msg}"
        );
        assert!(
            msg.contains("5000 installed"),
            "and the live table beside it, so the contradiction reads as resolved: {msg}"
        );
        assert_eq!(
            fib.last_success_age_seconds, None,
            "and it is not a success, so it must not fill the freshness field"
        );
    }

    /// The other half: a MISMATCH still pages. It is the one verify
    /// outcome a fresh resync rebuilds, so softening it would mute the
    /// alarm this split exists to keep.
    #[test]
    fn a_mismatch_verdict_still_pages() {
        let wrong = FibSync::Failed {
            age: Duration::from_secs(4),
            summary: "verify FAIL: 63/64 probes matched".into(),
        };
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            wrong,
            ports_up(),
        );
        let fib = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_FIB)
            .expect("the fib row");
        assert_eq!(fib.state, HealthState::Unhealthy);
        assert!(fib.message.expect("a message").contains("(4s ago)"));
    }

    /// The row is not the alert. **`overall` must come down too.**
    ///
    /// My own test for the stale verdict asserted `fib.state` and
    /// stopped there, which is the defect this repo keeps producing:
    /// the mechanism was right and the operator-visible behaviour was
    /// untouched. `overall()` does not take the max of the subsystems —
    /// `steered_but_broken()` reads `fib.verified()` directly — so
    /// `packetframe_vpp_health{state="unhealthy"}` stayed 1 and the page
    /// still fired while the `fib-synced` row said Degraded (review
    /// finding, PR #231).
    #[test]
    fn a_recovered_unfit_verdict_does_not_page_at_the_top_level() {
        let stale = FibSync::Unfit {
            age: Duration::from_secs(1847),
            summary: VerifyOutcome::default().brief(),
            reruns: true,
            sampled: 0,
            table: 0,
        };
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(5_000, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            stale,
            ports_up(),
        );
        assert!(s.steered, "the case only exists while steering");
        assert_eq!(
            s.report().overall,
            HealthState::Degraded,
            "the whole point: a verdict its own recovery outran must not page"
        );
    }

    /// But the live counts still can, and they are what decides.
    ///
    /// The verdict is stale; a hole in the table is not. Steered with
    /// `unresolvable > 0` is a real blackhole and pages — otherwise this
    /// change would have swapped a false alarm for a missing one, which
    /// is the worse trade.
    #[test]
    fn an_unfit_verdict_over_a_table_that_is_still_holed_pages() {
        for led in [ledger_with(5_000, 0, 3), ledger_with(0, 0, 0)] {
            let s = snap_of(
                &steered_supervisor(),
                &led,
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                FibSync::Unfit {
                    age: Duration::from_secs(30),
                    summary: VerifyOutcome::default().brief(),
                    reruns: true,
                    sampled: 0,
                    table: 0,
                },
                ports_up(),
            );
            assert_eq!(
                s.report().overall,
                HealthState::Unhealthy,
                "unresolvable routes, or no routes at all, under steering IS a blackhole"
            );
        }
    }

    /// `withheld` is not a blackhole, here as everywhere else.
    ///
    /// Withholding is the designed response to a table that outgrew the
    /// heap. A `Verified` verdict with withheld routes has never paged;
    /// an `Unfit` one must not start.
    #[test]
    fn withheld_routes_under_an_unfit_verdict_do_not_page() {
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(5_000, 12, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::Unfit {
                age: Duration::from_secs(30),
                summary: VerifyOutcome::default().brief(),
                reruns: true,
                sampled: 0,
                table: 0,
            },
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Degraded);
    }

    /// A mismatch still pages at the top level, not just in its row.
    #[test]
    fn a_mismatch_verdict_pages_at_the_top_level() {
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(5_000, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::Failed {
                age: Duration::from_secs(4),
                summary: "verify FAIL: 63/64 probes matched".into(),
            },
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Unhealthy);
    }

    /// The inverse, and the worst state in the system: MCAM is diverting
    /// traffic to a process that is gone.
    #[test]
    fn steered_with_a_dead_process_is_unhealthy() {
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::NoProcess,
            verified(1),
            ports_up(),
        );
        // Force the pairing the supervisor tears down within 50 ms, but
        // which is exactly what must page while it exists.
        s.state = State::Stopped;
        assert!(s.steered);
        assert_eq!(s.report().overall, HealthState::Unhealthy);
    }

    #[test]
    fn steered_into_a_wedged_api_is_unhealthy() {
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Silent {
                silent_for: Duration::from_secs(3),
                budget: Duration::from_millis(1500),
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Unhealthy);
    }

    /// Rule 1, expressed as health: never steer into an unverified FIB.
    #[test]
    fn steered_without_a_passing_verify_is_unhealthy() {
        for fib in [
            FibSync::NeverVerified,
            FibSync::Failed {
                age: Duration::from_secs(1),
                summary: "verify FAIL: 60/64 probes matched".into(),
            },
        ] {
            let s = snap_of(
                &steered_supervisor(),
                &ledger_with(10, 0, 0),
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                fib.clone(),
                ports_up(),
            );
            assert_eq!(
                s.report().overall,
                HealthState::Unhealthy,
                "steered with {fib:?} must page"
            );
        }
    }

    /// An incomplete-but-mostly-right table must NOT read as an outage:
    /// unsteering a mostly-correct VPP is worse than the holes, so this
    /// has to stay Degraded or the circuit breaker would do exactly the
    /// wrong thing.
    #[test]
    fn steered_with_an_incomplete_table_is_degraded_not_unhealthy() {
        let led = ledger_with(10, 3, 2);
        assert!(led.counts().degraded());
        let s = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(2),
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Degraded);
    }

    /// The two degraded counts page differently, so both must appear by
    /// name — collapsing them into one "incomplete" number hides
    /// whichever is rarer.
    #[test]
    fn withheld_and_unresolvable_are_reported_separately() {
        let led = ledger_with(10, 3, 2);
        let s = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(2),
            ports_up(),
        );
        let fib = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_FIB)
            .unwrap();
        let msg = fib.message.unwrap();
        assert!(msg.contains("3 withheld"), "{msg}");
        assert!(msg.contains("2 unresolvable"), "{msg}");
    }

    /// All members up, FIB verified, nothing diverted. The plan calls
    /// this every canary's waypoint and every rollback's landing zone —
    /// it is the designed safe state, so it must not read as a fault or
    /// operators learn to ignore the signal during every rollout.
    #[test]
    fn the_staging_state_is_healthy() {
        let sup = ready_supervisor();
        assert!(!sup.is_steered());
        assert!(!sup.steer_intended());
        let s = snap_of(
            &sup,
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Healthy);
    }

    /// But steering that was *supposed* to be up and is not is a real
    /// degradation — otherwise a failed steer looks identical to the
    /// deliberate staging state and a rollout could silently do nothing.
    ///
    /// Both routes to that state are checked: a steer that failed on
    /// first attach, and steering lost to a restart and not restored.
    #[test]
    fn a_failed_steer_is_distinguishable_from_deliberate_steer_off() {
        // First attach: the operator asked, the MCAM insert failed.
        let mut first = ready_supervisor();
        first.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(!first.is_steered());
        assert!(
            first.steer_intended(),
            "a failed first-attach steer must record the want, or it is \
             indistinguishable from `steer off` and never retried"
        );

        // Restart path: was steered, crashed, came back, re-steer failed.
        let mut sup = steered_supervisor();
        sup.on(Event::ProcessExited { status: None });
        sup.on(Event::BackoffElapsed);
        sup.on(Event::ApiUp);
        sup.on(Event::SyncComplete);
        sup.on(Event::VerifyPassed);
        sup.on(Event::Unsteered); // rules torn down on the way through
        sup.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(!sup.is_steered());
        assert!(sup.steer_intended());

        let s = snap_of(
            &sup,
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Degraded);
        let steer = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_STEERING)
            .unwrap();
        assert_eq!(steer.state, HealthState::Degraded);
    }

    /// The intended-but-absent line names the module's own retry only
    /// where that retry is armed.
    ///
    /// From `Ready` a refused steer is re-attempted on the driver's
    /// interval, so telling the operator to run `reconfigure` is telling
    /// them to do by hand what is already happening. From anywhere else
    /// nothing is armed and the repair rides the next convergence —
    /// promising a paced retry there would be the same overclaim this
    /// file has now made four times.
    /// `steer-at-start`'s want is a designed hold, and its row says so:
    /// Healthy while it waits on something that clears by itself, with
    /// what that is, and Degraded only for a dark member routes egress,
    /// which the steer refuses for and waiting does not clear. Every line
    /// starts the same way so a parser can key on it.
    #[test]
    fn a_want_from_the_start_reads_as_a_hold_not_a_fault() {
        let mut sup = Supervisor::new();
        sup.on(Event::SteerWantedAtStart);
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ApiUp);
        let row = |sup: &Supervisor, state: Option<State>, ports: Vec<PortLink>| {
            let mut snap = snap_of(
                sup,
                &ledger_with(10, 0, 0),
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                verified(1),
                ports,
            );
            snap.steer_configured = true;
            if let Some(st) = state {
                snap.state = st;
            }
            snap.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_STEERING)
                .expect("steering row")
        };

        let syncing = row(&sup, None, ports_up());
        assert_eq!(syncing.state, HealthState::Healthy, "{:?}", syncing.message);
        let msg = syncing.message.unwrap_or_default();
        assert!(msg.starts_with("steer-at-start: wanted"), "{msg}");
        assert!(msg.contains("first convergence"), "{msg}");

        sup.on(Event::SyncComplete);
        sup.on(Event::VerifyPassed);
        sup.on(Event::SteerFailed {
            rules_remain: false,
        });
        let ready = row(&sup, None, ports_up());
        assert_eq!(ready.state, HealthState::Healthy, "{:?}", ready.message);
        let msg = ready.message.unwrap_or_default();
        assert!(
            msg.starts_with("steer-at-start: wanted") && msg.contains("waiting for"),
            "{msg}"
        );
        assert!(!msg.contains("intended but not in place"), "{msg}");

        let dark = row(&sup, None, port_down_in_use());
        assert_eq!(dark.state, HealthState::Degraded, "{:?}", dark.message);
        let msg = dark.message.unwrap_or_default();
        assert!(
            msg.contains("eth4") && msg.contains("bring the link up"),
            "{msg}"
        );

        // A dark member nothing routes through refuses nothing.
        let idle = row(&sup, None, port_down());
        assert_eq!(idle.state, HealthState::Healthy, "{:?}", idle.message);

        // Without `steer-at-start`, the same want is the old complaint.
        let mut lever = ready_supervisor();
        lever.on(Event::SteerFailed {
            rules_remain: false,
        });
        let msg = row(&lever, None, ports_up()).message.unwrap_or_default();
        assert!(msg.contains("intended but not in place"), "{msg}");
    }

    #[test]
    fn the_retry_is_named_only_where_it_is_armed() {
        let mut sup = ready_supervisor();
        sup.on(Event::SteerFailed {
            rules_remain: false,
        });
        assert!(sup.steer_retry_pending());

        let line = |state: State| {
            let mut snap = snap_of(
                &sup,
                &ledger_with(10, 0, 0),
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                verified(1),
                ports_up(),
            );
            snap.state = state;
            snap.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_STEERING)
                .and_then(|x| x.message)
                .unwrap_or_default()
        };

        let ready = line(State::Ready);
        assert!(
            ready.contains("retried every"),
            "from Ready the module is already retrying, and the line must say so: {ready}"
        );
        assert!(
            ready.contains(&format!("{}s", crate::driver::STEER_RETRY_EVERY.as_secs())),
            "and name the interval from the constant that governs it: {ready}"
        );
        for state in [State::Backoff, State::Syncing, State::AdoptedResyncing] {
            let msg = line(state);
            assert!(
                msg.contains("intended but not in place"),
                "{state:?}: still the same complaint: {msg}"
            );
            assert!(
                !msg.contains("retried every"),
                "{state:?}: nothing is armed here — the repair is the convergence: {msg}"
            );
        }
    }

    /// Steered says so: it was the one steering state with no message.
    #[test]
    fn a_steered_row_names_the_state() {
        let led = ledger_with(10, 0, 0);
        let sup = ready_supervisor();
        let mut snap = StatusSnapshot::observe(
            &sup,
            led.counts(),
            &PendingMap::new(),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
            true,
        );
        snap.steered = true;
        let row = snap
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_STEERING)
            .unwrap();
        assert_eq!(row.state, HealthState::Healthy);
        let msg = row.message.expect("a message, not a bare healthy");
        // Scoped to what steering covers: `RuleSet::plan` skips every v6
        // prefix, so "steered" alone would overstate it.
        assert_eq!(msg, "IPv4 steered");

        // With v6 diverted, the row says where — port and VLANs.
        snap.steer_v6_divert = vec!["eth4 vlan 100,200".into(), "eth5 untagged".into()];
        let msg = snap
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_STEERING)
            .unwrap()
            .message
            .unwrap();
        assert!(
            msg.contains("IPv6 on eth4 vlan 100,200, eth5 untagged"),
            "{msg}"
        );
        assert!(msg.starts_with("IPv4 steered"), "both families: {msg}");

        // v6 only: the row stops claiming IPv4 is diverted.
        snap.steer_v6_only = true;
        let msg = snap
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_STEERING)
            .unwrap()
            .message
            .unwrap();
        assert!(msg.contains("IPv6 steered on eth4 vlan 100,200"), "{msg}");
        assert!(!msg.contains("IPv4 steered"), "{msg}");
        assert!(msg.contains("no IPv4"), "{msg}");
    }

    /// The `mss-clamp` row: absent with nothing configured, Healthy with
    /// every clamp in place, Degraded (overall too) naming the VLAN and
    /// why while one is not.
    #[test]
    fn an_mss_clamp_not_in_place_is_degraded_and_named() {
        let led = ledger_with(10, 0, 0);
        let sup = ready_supervisor();
        let mut snap = StatusSnapshot::observe(
            &sup,
            led.counts(),
            &PendingMap::new(),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
            true,
        );
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_MSS_CLAMP)
        };
        assert_eq!(
            snap.report().overall,
            HealthState::Healthy,
            "fixture must be nominal"
        );
        assert!(row(&snap).is_none(), "nothing configured, no row");

        snap.mss_clamp = crate::mss_clamp::ClampStatus {
            configured: vec![1337],
            ..Default::default()
        };
        let r = row(&snap).unwrap();
        assert_eq!(r.state, HealthState::Healthy);
        assert!(r.message.unwrap().contains("vlan 1337"));
        assert_eq!(snap.report().overall, HealthState::Healthy);

        snap.mss_clamp.missing = vec![(1337, "VPP cannot clamp: no plugin".into())];
        let r = row(&snap).unwrap();
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap();
        assert!(msg.contains("vlan 1337: VPP cannot clamp"), "{msg}");
        assert_eq!(snap.report().overall, HealthState::Degraded);

        // A removed clamp VPP would not clear: the row stays, Degraded,
        // with nothing configured.
        snap.mss_clamp = crate::mss_clamp::ClampStatus {
            not_cleared: vec![(
                7,
                "VPP refused to clear a removed clamp on interface 7".into(),
            )],
            ..Default::default()
        };
        let r = row(&snap).unwrap();
        assert_eq!(r.state, HealthState::Degraded);
        assert!(r.message.unwrap().contains("interface 7"));
        assert_eq!(snap.report().overall, HealthState::Degraded);
    }

    /// Diverted IPv6 with no `loopback-address6` behind it gets an
    /// `icmp6-source` row naming the directive, and the module is
    /// Degraded overall — asserted at the boundary the operator reads
    /// (`overall` and the metric), not only on the row. A read-back
    /// source clears both; no v6 diverted means no row at all.
    #[test]
    fn diverted_v6_without_an_error_source_is_degraded_and_names_the_directive() {
        let led = ledger_with(10, 0, 0);
        let sup = ready_supervisor();
        let mut snap = StatusSnapshot::observe(
            &sup,
            led.counts(),
            &PendingMap::new(),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
            true,
        );
        snap.steered = true;
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_ICMP6_SOURCE)
        };
        let gauge = |s: &StatusSnapshot| {
            render_metrics(s, "vpp-offload")
                .lines()
                .find(|l| {
                    l.starts_with("packetframe_vpp_health{") && l.contains("state=\"degraded\"")
                })
                .map(str::to_string)
                .expect("a degraded health gauge line")
        };
        // The premise: without the condition this snapshot is nominal, so
        // whatever changes below is the condition's doing.
        assert_eq!(
            snap.report().overall,
            HealthState::Healthy,
            "fixture must be nominal"
        );
        assert!(row(&snap).is_none(), "no v6 diverted, no row");
        assert!(gauge(&snap).ends_with(" 0"), "{}", gauge(&snap));

        snap.steer_v6_divert = vec!["eth4 vlan 100".into()];
        let r = row(&snap).expect("diverted v6 with no source must be reported");
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap();
        assert!(msg.contains("eth4 vlan 100"), "{msg}");
        assert!(msg.contains("`loopback-address6"), "{msg}");
        assert!(msg.contains("PMTUD"), "{msg}");
        assert_eq!(snap.report().overall, HealthState::Degraded);
        assert!(gauge(&snap).ends_with(" 1"), "{}", gauge(&snap));

        snap.icmp6_source = Some("2001:db8::1".parse().unwrap());
        assert!(row(&snap).is_none(), "a read-back source clears the row");
        assert_eq!(snap.report().overall, HealthState::Healthy);
    }

    /// Which families the installed rules divert, read from the rules
    /// themselves: v4 only, v6 only, or both.
    #[test]
    fn the_families_diverted_are_read_from_the_installed_rules() {
        use crate::runtime::{installs_v4_diversion, v6_divert_summary};
        use crate::steer::{McamBudget, RuleSet, V6Steering};
        let plan = |allow: Vec<packetframe_common::fib::IpPrefix>, vlans| {
            let set = RuleSet::plan_with_v6(
                &allow,
                &[],
                McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1]],
                &V6Steering {
                    vlans,
                    keeps: vec![],
                },
            )
            .unwrap();
            vec![("eth4".to_string(), 0, set)]
        };
        let v4 = || {
            vec![packetframe_common::fib::IpPrefix::V4 {
                addr: [192, 0, 2, 0],
                prefix_len: 24,
            }]
        };
        let v6_prefix = vec![packetframe_common::fib::IpPrefix::V6 {
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 48,
        }];
        let v4_only = plan(v4(), vec![]);
        let both = plan(v4(), vec![Some(100)]);
        let v6_only = plan(v6_prefix, vec![Some(100)]);
        assert!(installs_v4_diversion(&v4_only) && v6_divert_summary(&v4_only).is_empty());
        assert!(installs_v4_diversion(&both) && !v6_divert_summary(&both).is_empty());
        assert!(!installs_v4_diversion(&v6_only) && !v6_divert_summary(&v6_only).is_empty());
    }

    /// The summary the row prints comes from the INSTALLED plan's v6
    /// diversions, per port, and says nothing for a v4-only port.
    #[test]
    fn the_v6_summary_names_each_port_and_its_vlans() {
        use crate::steer::{McamBudget, RuleSet, V6Steering};
        let plan = |vlans: Vec<Option<u16>>| {
            RuleSet::plan_with_v6(
                &[packetframe_common::fib::IpPrefix::V4 {
                    addr: [192, 0, 2, 0],
                    prefix_len: 24,
                }],
                &[],
                McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2]],
                &V6Steering {
                    vlans,
                    keeps: vec![],
                },
            )
            .unwrap()
        };
        let plans = vec![
            ("eth3".to_string(), 0, plan(vec![])),
            ("eth4".to_string(), 0, plan(vec![Some(100), Some(200)])),
            ("eth5".to_string(), 0, plan(vec![None])),
        ];
        assert_eq!(
            crate::runtime::v6_divert_summary(&plans),
            vec!["eth4 vlan 100,200".to_string(), "eth5 untagged".to_string()]
        );
    }

    /// The two ways to be unsteered must not print the same line.
    ///
    /// Both are Healthy — a first attach never steers by itself, so
    /// `steer on` waiting for a lever is the designed staging state, not
    /// a fault. But an operator who has just written `steer on` and
    /// restarted needs to see that the config was read. Reporting
    /// `steer off (staging state)` at them says the opposite, and this
    /// bit us directly on the shadow: the first steer needed a lever
    /// round-trip that nothing in the output suggested.
    ///
    /// Asserts the DISTINCTION rather than either message's wording — a
    /// test pinning one string passes just as well when both arms print
    /// it.
    #[test]
    fn configured_steer_on_reads_differently_from_steer_off() {
        let led = ledger_with(10, 0, 0);
        let sup = ready_supervisor();
        assert!(!sup.is_steered() && !sup.steer_intended());

        let msg = |configured: bool| {
            StatusSnapshot::observe(
                &sup,
                led.counts(),
                &PendingMap::new(),
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                verified(1),
                ports_up(),
                configured,
            )
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_STEERING)
            .map(|x| (x.state, x.message.unwrap_or_default()))
            .unwrap()
        };

        let (off_state, off_msg) = msg(false);
        let (on_state, on_msg) = msg(true);

        assert_eq!(off_state, HealthState::Healthy, "steer off is not a fault");
        assert_eq!(
            on_state,
            HealthState::Healthy,
            "and neither is waiting for the lever"
        );
        assert_ne!(
            off_msg, on_msg,
            "a config asking to steer must not report as one that is not"
        );
        assert!(
            on_msg.contains("lever"),
            "the waiting case must say what unblocks it: {on_msg}"
        );
    }

    /// Undead outranks everything: the VF cannot be released and no
    /// restart can proceed, so nothing recovers without an operator.
    #[test]
    fn undead_is_unhealthy_even_unsteered() {
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ApiUp);
        sup.on(Event::TerminationFailed);
        assert!(sup.is_undead());
        assert!(!sup.is_steered());

        let s = snap_of(
            &sup,
            &ledger_with(0, 0, 0),
            ApiHealth::NoProcess,
            FibSync::NeverVerified,
            ports_up(),
        );
        assert_eq!(s.report().overall, HealthState::Unhealthy);
    }

    /// A down member port blackholes every prefix whose best path
    /// egresses it — so the escalation to Unhealthy needs BOTH facts:
    /// routes actually egress it (`in_use`) and traffic is steered.
    /// Severity ignoring `in_use` is a measured defect, not a
    /// hypothetical: the shadow steered healthy with five dark-idle
    /// members (fib-synced verified, zero teardowns) and read `ports
    /// UNHEALTHY` (2026-08-14) — a page for a box forwarding everything
    /// correctly. A dark-idle member deliberately carries nothing;
    /// verify already draws this exact line at `DeadInterface::in_use`.
    /// A send queue stuck on a steered VPP (the 2026-12-12 shape): every
    /// link up, every route right, and the port drops all it is given.
    /// The `ports` row is the one place that says so.
    #[test]
    fn stuck_port_queues_make_the_ports_row_unhealthy_and_name_them() {
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|r| r.name == SUBSYS_PORTS)
                .expect("ports row")
        };
        assert_eq!(row(&s).state, HealthState::Healthy);
        s.queues_stuck = vec![
            "octeon1/0 (pci/0002:03:00.1) tx queue 0 is full and not draining (1024/1024 \
             descriptors, twice 250 ms apart)"
                .into(),
        ];
        let r = row(&s);
        assert_eq!(r.state, HealthState::Unhealthy);
        let msg = r.message.unwrap_or_default();
        assert!(
            msg.starts_with("PORT QUEUES STUCK: octeon1/0") && msg.contains("dropped"),
            "{msg}"
        );
        assert_eq!(s.report().overall, HealthState::Unhealthy);
    }

    #[test]
    fn a_down_member_port_escalates_only_when_steered_and_in_use() {
        let api = || ApiHealth::Answering {
            silent_for: Duration::ZERO,
        };
        // The blackhole: steered, and installed routes egress the dark
        // member. The one shape that pages.
        let steered_blackhole = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            api(),
            verified(1),
            port_down_in_use(),
        );
        assert_eq!(steered_blackhole.report().overall, HealthState::Unhealthy);

        // Steered with the dark member idle: the shadow's designed
        // steady state under `steer-direction src`. Degraded at most.
        let steered_idle = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            api(),
            verified(1),
            port_down(),
        );
        let r = steered_idle.report();
        assert_eq!(
            r.overall,
            HealthState::Degraded,
            "a dark-idle member deliberately carries nothing; steered traffic is unaffected"
        );
        let ports = r
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_PORTS)
            .expect("ports row");
        assert_eq!(ports.state, HealthState::Degraded);
        let msg = ports.message.as_deref().unwrap_or_default();
        assert!(
            msg == "eth4 down; no routes use it",
            "the row must say the dark member carries nothing: {msg}"
        );

        // Unsteered, either way: a staging problem, not an outage.
        for ports in [port_down(), port_down_in_use()] {
            let staged = snap_of(
                &ready_supervisor(),
                &ledger_with(10, 0, 0),
                api(),
                verified(1),
                ports,
            );
            assert_eq!(staged.report().overall, HealthState::Degraded);
        }

        // An in-use dark member names the risk even before a steer.
        let staged_blackhole = snap_of(
            &ready_supervisor(),
            &ledger_with(10, 0, 0),
            api(),
            verified(1),
            port_down_in_use(),
        );
        let r = staged_blackhole.report();
        let ports = r
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_PORTS)
            .expect("ports row");
        let msg = ports.message.as_deref().unwrap_or_default();
        assert!(
            msg.contains("routes egress it"),
            "an in-use dark member must be distinguishable from an idle one: {msg}"
        );
    }

    /// A member port out of the ntuple work while admin-down
    /// ([`crate::port_wait`]) is named on the `ports` row, and the row is
    /// at least Degraded however VPP sees its VF. A plan owed to a port
    /// that came up, and not yet taken, is named with its reason.
    #[test]
    fn the_ports_row_names_a_port_waiting_while_admin_down() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|r| r.name == SUBSYS_PORTS)
                .expect("ports row")
        };
        assert_eq!(row(&s).state, HealthState::Healthy);

        s.local_routes_waiting = vec!["192.0.2.0/24 on eth4 vlan 210".into()];
        let r = row(&s);
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap_or_default();
        assert!(
            msg.contains("local-route 192.0.2.0/24 on eth4 vlan 210 waiting for the VLAN"),
            "{msg}"
        );
        s.local_routes_waiting.clear();
        assert_eq!(row(&s).state, HealthState::Healthy);

        s.ports_waiting = vec!["eth2".into()];
        let r = row(&s);
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap_or_default();
        assert!(msg.contains("eth2 admin-down, waiting"), "{msg}");
        assert!(msg.starts_with("1 up"), "VPP's view comes first: {msg}");

        // Up, but its plan could not be taken yet: said, with why.
        s.ports_waiting.clear();
        s.port_replan_pending = Some("vpp-offload is Syncing, not converged".into());
        let r = row(&s);
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap_or_default();
        assert!(
            msg.contains("not yet planned") && msg.contains("Syncing"),
            "{msg}"
        );

        // Merely owed (the loop has not got to it): not a complaint.
        s.port_replan_pending = Some("planning".into());
        assert_eq!(row(&s).state, HealthState::Healthy);
    }

    /// The regression behind the stuck `last-tick` row (shadow,
    /// 2026-08-14): after the L2-loop storm recovered unattended —
    /// eleven teardowns, then Ready+steered with a verified FIB and
    /// `failures == 0` — the retained failure reasons never cleared,
    /// because the release keyed on published health returning to
    /// `Healthy` and five dark-idle members pin overall at Degraded
    /// indefinitely. That posture is the box's DESIGNED steady state
    /// under `steer-direction src`, so "wait for Healthy" meant "never".
    ///
    /// The episode predicate must release exactly there, while the
    /// overall verdict honestly stays Degraded.
    #[test]
    fn the_failure_episode_ends_despite_dark_idle_members() {
        let mut ports = vec![PortLink {
            port: "eth1".into(),
            sw_if_index: 1,
            admin_up: true,
            link_up: true,
            in_use: true,
        }];
        for (i, name) in ["eth0", "eth2", "eth3", "eth4", "eth5"].iter().enumerate() {
            ports.push(PortLink {
                port: (*name).into(),
                sw_if_index: 2 + i as u32,
                admin_up: true,
                link_up: false,
                in_use: false,
            });
        }
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(3),
            ports,
        );
        // The old release condition, shown never to fire here: the
        // dark-idle members keep the module honestly Degraded for as
        // long as the cables are out.
        assert_eq!(s.report().overall, HealthState::Degraded);
        assert!(
            s.failure_episode_over(),
            "a verified-healthy steered cycle must release retained failure reasons \
             even though dark-idle members hold overall at Degraded"
        );
    }

    /// The other pole, which is why the release was never simply
    /// `failures() == 0`: a refused steer does not count as a supervisor
    /// failure (a failed canary must not cycle a forwarding VPP), so the
    /// count is already zero while the refusal is the live problem. The
    /// episode stays open until steering matches intent.
    #[test]
    fn a_refused_steer_keeps_the_episode_open() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(s.failures, 0);
        // Steering wanted but absent — the posture a refused steer
        // leaves behind.
        s.steer_intended = true;
        assert!(!s.steered);
        assert!(
            !s.failure_episode_over(),
            "the refused steer's reason must outlive the tick while the want is unmet"
        );

        // ...and an in-use dark member is a live fault that holds it
        // open even with everything else recovered.
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            port_down_in_use(),
        );
        assert!(!s.failure_episode_over());
        // The same shape with the member idle releases.
        s.ports = port_down();
        assert!(s.failure_episode_over());
    }

    /// `failure_episode_over` is `nominal()` minus the non-failure
    /// degradations, so nominal must always imply it — a snapshot that
    /// reads Healthy while still retaining failure reasons would mean
    /// the two whitelists drifted apart.
    #[test]
    fn nominal_implies_the_episode_is_over() {
        for state in STATE_LABELS.map(|(s, _)| s) {
            for ports in [ports_up(), port_down(), port_down_in_use(), Vec::new()] {
                for fib in [FibSync::NeverVerified, verified(1)] {
                    for sup in [steered_supervisor(), ready_supervisor()] {
                        let mut s = snap_of(
                            &sup,
                            &ledger_with(4, 0, 0),
                            ApiHealth::Answering {
                                silent_for: Duration::ZERO,
                            },
                            fib.clone(),
                            ports.clone(),
                        );
                        s.state = state;
                        assert!(
                            !s.nominal() || s.failure_episode_over(),
                            "nominal but episode not over: state={state:?} fib={fib:?} \
                             ports={:?}",
                            s.ports
                        );
                    }
                }
            }
        }
    }

    /// `FibSync` must not re-derive the verify criteria — either of
    /// them.
    ///
    /// Two criteria, because a verify that does not pass can still be
    /// one a teardown cannot remedy, and the two audiences disagreed
    /// about that for as long as this mapping collapsed them. The
    /// supervisor read [`VerifyOutcome::restart_worthy`] and routed an
    /// incomplete verify to a hold; health folded everything non-passing
    /// into one `Failed` and paged. `sampled == 0` is where that showed:
    /// the ordinary state of a fresh attach before the feed lands, and
    /// the summary line for it literally reads "no restart".
    #[test]
    fn fib_sync_defers_to_the_verify_outcome() {
        let empty = VerifyOutcome::default();
        assert!(!empty.passed(), "sampled == 0 must fail");
        assert!(
            !empty.restart_worthy(),
            "but a restart cannot make the source dump faster"
        );
        assert!(matches!(
            FibSync::from_outcome(&empty, Duration::ZERO),
            FibSync::Unfit { .. }
        ));

        // A mapping hole is the same shape: unfit, not restart-worthy.
        let holes = VerifyOutcome {
            sampled: 64,
            unresolvable: 3,
            ..Default::default()
        };
        assert!(!holes.passed() && !holes.restart_worthy());
        assert!(matches!(
            FibSync::from_outcome(&holes, Duration::ZERO),
            FibSync::Unfit { .. }
        ));

        // A mismatch is the one a fresh resync rebuilds.
        let wrong = VerifyOutcome {
            sampled: 64,
            mismatches: vec![crate::verify::Mismatch::NoPaths {
                prefix: packetframe_common::fib::IpPrefix::V4 {
                    addr: [198, 51, 100, 0],
                    prefix_len: 24,
                },
            }],
            ..Default::default()
        };
        assert!(wrong.restart_worthy());
        assert!(matches!(
            FibSync::from_outcome(&wrong, Duration::ZERO),
            FibSync::Failed { .. }
        ));

        let good = VerifyOutcome {
            sampled: 64,
            ..Default::default()
        };
        assert!(good.passed());
        assert!(matches!(
            FibSync::from_outcome(&good, Duration::ZERO),
            FibSync::Verified { sampled: 64, .. }
        ));
    }

    /// The fresh hold reads as the designed path, not a fault.
    ///
    /// w10 (primary, 2026-08-13): five minutes of `Syncing` while the
    /// #180 hold waited out bird's dump, with `packetframe status`
    /// saying only "not yet verified" — the row an operator watches
    /// during every fresh attach said nothing about WHY, for HOW LONG,
    /// or that anything was progressing. The next shift babysits this
    /// exact state; the row must carry the counts and name the release
    /// condition, at Degraded, without paging.
    /// An inbound-first steer while the table loads: the FIB row says
    /// what is steered over what, Degraded as the fresh load is, never
    /// the "steered into an unverified FIB" page; the steering row names
    /// the ports. Before it lands, the steer-at-start row says what it
    /// waits for.
    #[test]
    fn an_inbound_first_steer_reads_as_designed_not_as_a_page() {
        let led = ledger_with(4_096, 0, 0);
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);
        sup.on(Event::ApiUp);
        sup.on(Event::SteerWantedAtStart);
        let api = ApiHealth::Answering {
            silent_for: Duration::from_millis(200),
        };
        let waiting = crate::inbound::InboundFirstStatus {
            ports: vec!["eth2".into(), "eth3".into()],
            destinations: 4,
            loading_for: Duration::from_secs(20),
            ready_after: None,
            steered: None,
            waiting: Some(
                "12 route(s) overlapping the allowlist still to send, 0 in flight".into(),
            ),
            holes: None,
        };
        let mut snap = snap_of(&sup, &led, api, FibSync::NeverVerified, ports_up());
        snap.inbound_first = Some(waiting.clone());
        let row = |snap: &StatusSnapshot, name: &str| {
            snap.report()
                .subsystems
                .into_iter()
                .find(|s| s.name == name)
                .expect("row exists")
        };
        let steering = row(&snap, SUBSYS_STEERING);
        let msg = steering.message.expect("explains itself");
        assert!(
            msg.contains("inbound-first") && msg.contains("still to send"),
            "{msg}"
        );
        assert_eq!(steering.state, HealthState::Healthy, "clears by itself");

        sup.on(Event::InboundReady);
        sup.on(Event::Steered);
        let mut snap = snap_of(&sup, &led, api, FibSync::NeverVerified, ports_up());
        snap.fresh_hold = Some((4_096, 1_000_000));
        snap.inbound_first = Some(crate::inbound::InboundFirstStatus {
            ready_after: Some(Duration::from_secs(9)),
            steered: Some((Duration::from_secs(9), 37)),
            waiting: None,
            ..waiting
        });
        let fib = row(&snap, SUBSYS_FIB);
        assert_eq!(fib.state, HealthState::Degraded);
        let msg = fib.message.expect("explains itself");
        assert!(
            msg.contains("direction dst") && msg.contains("37") && msg.contains("9s"),
            "{msg}"
        );
        assert_ne!(snap.report().overall, HealthState::Unhealthy);
        let steering = row(&snap, SUBSYS_STEERING);
        assert_eq!(steering.state, HealthState::Healthy);
        let msg = steering.message.expect("explains itself");
        assert!(
            msg.contains("eth2, eth3") && msg.contains("full table verifies"),
            "{msg}"
        );

        // A hole in the subset after the steer revokes the exemption,
        // and the row names it.
        let mut holed = snap.clone();
        if let Some(i) = holed.inbound_first.as_mut() {
            i.holes = Some("1 unresolvable and 0 withheld route(s) overlap the allowlist".into());
        }
        let fib = row(&holed, SUBSYS_FIB);
        assert_eq!(fib.state, HealthState::Unhealthy);
        assert!(fib.message.unwrap().contains("unresolvable"));
        assert_eq!(holed.report().overall, HealthState::Unhealthy);

        // After an incomplete full verify the early rules stay, and a hole
        // in their subset still pages, whatever the verdict.
        let mut incomplete = holed.clone();
        incomplete.state = State::Ready;
        incomplete.fib = FibSync::Unfit {
            age: Duration::from_secs(1),
            summary: "withheld=1".into(),
            reruns: false,
            sampled: 64,
            table: 4_096,
        };
        assert_eq!(incomplete.report().overall, HealthState::Unhealthy);
        let steering = row(&incomplete, SUBSYS_STEERING);
        assert_eq!(steering.state, HealthState::Unhealthy);
        assert!(steering.message.unwrap().contains("no longer hold"));

        // Steered before a verify WITHOUT an inbound-first steer is still
        // the page it always was.
        snap.inbound_first = None;
        assert_eq!(row(&snap, SUBSYS_FIB).state, HealthState::Unhealthy);
        assert_eq!(snap.report().overall, HealthState::Unhealthy);
    }

    #[test]
    fn a_fresh_hold_names_the_designed_path_and_its_release() {
        let led = ledger_with(23_107, 0, 0);
        let mut snap = snap_of(
            &ready_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            FibSync::NeverVerified,
            ports_up(),
        );
        snap.fresh_hold = Some((23_107, 1_054_898));

        let report = snap.report();
        let fib = report
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_FIB)
            .expect("the fib row always exists");
        assert_eq!(
            fib.state,
            HealthState::Degraded,
            "designed path, not a page"
        );
        let msg = fib.message.as_deref().expect("the hold explains itself");
        assert!(
            msg.contains("fresh convergence") && msg.contains("23107"),
            "the row must say what is happening and how far along: {msg}"
        );
        assert!(
            msg.contains("1054898") && msg.contains("require-table-complete"),
            "and name the target and the release condition: {msg}"
        );
        assert_ne!(
            report.overall,
            HealthState::Unhealthy,
            "a fresh attach converging behind a dump must never page"
        );

        // Before the authority's first report there is no honest
        // target; the row must not print "of the authority's 0".
        snap.fresh_hold = Some((23_107, 0));
        let msg = snap
            .report()
            .subsystems
            .into_iter()
            .find(|s| s.name == SUBSYS_FIB)
            .and_then(|s| s.message)
            .expect("still explains itself");
        assert!(
            msg.contains("first report") && !msg.contains("authority's 0"),
            "no report yet is its own message, not a zero target: {msg}"
        );
    }

    /// A vetoed deferral must not be described as waiting for quiet.
    ///
    /// Measured, not hypothesised: on the shadow (2026-08-12) a box
    /// whose local bird held 13 routes against a 1.3M-route mirror sat
    /// deferred for 23 hours printing "the diff runs once the source is
    /// live and has gone quiet". The source going quiet could never
    /// have released it — `authority_current` was returning false, which
    /// vetoes the release outright — and no surface said so, because
    /// `AuthorityPosture` had no variant for a veto and the snapshot
    /// therefore read `Attesting`.
    ///
    /// The assertion is on the DIFFERENCE the operator acts on: the
    /// vetoed message must not send them to watch quiescence, and must
    /// name the authority as the blocker.
    #[test]
    fn a_vetoed_deferral_does_not_blame_quiescence() {
        use crate::runtime::AuthorityPosture;
        let led = ledger_with(10, 0, 0);
        let deferred = |authority| {
            let mut snap = snap_of(
                &steered_supervisor(),
                &led,
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(200),
                },
                FibSync::NeverVerified,
                ports_up(),
            );
            // Floor MET — so the only thing that can be holding this is
            // quiescence or the authority.
            snap.resync_deferred = Some((1_303_920, 156_734));
            snap.authority = authority;
            snap.report()
                .subsystems
                .into_iter()
                .find(|s| s.name == SUBSYS_FIB)
                .and_then(|s| s.message)
                .expect("a deferral always explains itself")
        };

        let vetoed = deferred(AuthorityPosture::Vetoing);
        assert!(
            !vetoed.contains("goes quiet"),
            "a vetoed deferral must not point at quiescence, which cannot release it: \
             {vetoed}"
        );
        assert!(
            vetoed.contains("authority vetoes release"),
            "and it must name the authority as the blocker: {vetoed}"
        );
        assert!(
            vetoed.contains("waiting won't clear it"),
            "and say plainly that waiting for quiet is not the remedy: {vetoed}"
        );
        // One sample is still not proof of permanence — but that is now
        // enforced where it belongs, in the classification: `Vetoing`
        // needs the same fault in two distinct samples
        // (`one_mismatching_sample_is_not_yet_a_veto`). So this text no
        // longer asks the operator to do the confirming, and must not:
        // a caution that repeats on a reading already confirmed twice
        // trains people to discount it.
        assert!(
            !vetoed.contains("CONFIRM BEFORE ACTING"),
            "the persistence is a property of the data now, not a caution in prose: \
             {vetoed}"
        );
        assert!(
            vetoed.contains("2 checks"),
            "and the line must say what makes it trustworthy: {vetoed}"
        );
        // The opt-out it recommends is read once at bring-up, and
        // `reconfigure` never installs or removes the completeness
        // handle — so recommending it without saying RESTART sent an
        // operator to edit a file and reload into no change at all
        // (review finding). The reload now refuses the change by name
        // (`VppOffloadConfig::restart_only_delta`), which is why the
        // line can promise there is nothing to try first; if that
        // refusal is ever removed, this text becomes a lie and this
        // assertion is the tripwire.
        assert!(
            vetoed.contains("`require-table-complete off` and restart"),
            "recommending `require-table-complete off` without saying it needs a restart \
             is a remedy that silently does nothing: {vetoed}"
        );

        // The permitting posture keeps the quiescence wording, so this
        // test cannot pass by making every deferral message identical.
        let attesting = deferred(AuthorityPosture::Attesting);
        assert!(
            attesting.contains("goes quiet"),
            "a non-vetoed deferral above the floor IS waiting for quiet: {attesting}"
        );

        // A blocked-but-self-clearing authority must NOT inherit the
        // veto's "waiting will not clear it" — that fires at every
        // startup before the first integrity check lands (review
        // finding).
        let awaiting = deferred(AuthorityPosture::AwaitingAuthority);
        assert!(
            !awaiting.contains("won't clear"),
            "an authority that has merely not reported yet clears itself: {awaiting}"
        );
        assert!(
            awaiting.contains("releases itself"),
            "and the line must say so, or an operator goes looking for a fault that is a \
             startup transient: {awaiting}"
        );
    }

    /// A vetoing authority below the release floor must not be told it
    /// has no authority.
    ///
    /// The below-floor arm was unconditional, so it consumed the
    /// snapshot before the veto arm could be reached: a box that HAD
    /// `require-table-complete` enabled and was being vetoed by it read
    /// "with no authority ... give this box a bird and enable
    /// `require-table-complete`" (review finding). Both halves of that
    /// advice were already true and neither was the problem.
    #[test]
    fn a_vetoed_deferral_below_the_floor_is_not_an_absent_authority() {
        use crate::runtime::AuthorityPosture;
        let led = ledger_with(10, 0, 0);
        let mut snap = snap_of(
            &steered_supervisor(),
            &led,
            ApiHealth::Answering {
                silent_for: Duration::from_millis(200),
            },
            FibSync::NeverVerified,
            ports_up(),
        );
        // BELOW the floor and vetoing — the ordering trap.
        snap.resync_deferred = Some((40_000, 156_734));
        snap.authority = AuthorityPosture::Vetoing;
        let msg = snap
            .report()
            .subsystems
            .into_iter()
            .find(|s| s.name == SUBSYS_FIB)
            .and_then(|s| s.message)
            .expect("a deferral always explains itself");

        assert!(
            !msg.contains("with no authority"),
            "the authority is configured and is the thing blocking release: {msg}"
        );
        assert!(
            !msg.contains("give this box a bird and enable"),
            "and telling the operator to enable what is already enabled sends them \
             nowhere: {msg}"
        );
        assert!(
            msg.contains("authority vetoes release"),
            "it must name the real blocker instead: {msg}"
        );
    }

    /// A steered seeded deferral whose early door refused its diff says so
    /// on the deferral row, whatever else the row reports: an operator who
    /// expected a steered restart to verify within seconds is looking at a
    /// wait of minutes, and the reason is the two ledgers, not the
    /// authority or the floor. Without a refusal the row is unchanged.
    #[test]
    fn a_refused_seeded_door_explains_the_wait_on_the_deferral_row() {
        use crate::runtime::{AuthorityPosture, IpFamily, SeededDiffRefusal};
        let led = ledger_with(10, 0, 0);
        let row = |authority, have, refused| {
            let mut snap = snap_of(
                &steered_supervisor(),
                &led,
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(200),
                },
                FibSync::NeverVerified,
                ports_up(),
            );
            snap.resync_deferred = Some((have, 100));
            snap.authority = authority;
            snap.seeded_door_refused = refused;
            snap.report()
                .subsystems
                .into_iter()
                .find(|s| s.name == SUBSYS_FIB)
                .and_then(|s| s.message)
                .expect("a deferral always explains itself")
        };
        let refused = SeededDiffRefusal {
            family: IpFamily::V6,
            adopted: 200,
            withdrawals: 3,
            replaces: 1,
            additions: 2,
            allowance: 2,
        };
        for authority in [
            AuthorityPosture::Absent,
            AuthorityPosture::Attesting,
            AuthorityPosture::AwaitingAuthority,
            AuthorityPosture::DemotedByFlap,
            AuthorityPosture::Vetoing,
        ] {
            for have in [50, 196] {
                let plain = row(authority, have, None);
                let msg = row(authority, have, Some(refused));
                assert!(
                    !plain.contains("early diff"),
                    "{authority:?} {have}: {plain}"
                );
                assert!(
                    msg.starts_with(&plain)
                        && msg.contains("IPv6 diff -3 ~1 +2 of 200 routes, over the 2 allowed")
                        && msg.contains("waits for the replay to go quiet"),
                    "{authority:?} {have}: {msg}"
                );
            }
        }
    }

    /// A deferral whose floor door waits for the route source's
    /// InitiationComplete says so once the floor is met, naming why for
    /// the posture it is in — and only there. Below the floor the floor is
    /// the first thing to explain, a veto outranks it (the authority blocks
    /// at any table size, and a demoted deferral can be vetoing too), and
    /// a deferral that is not waiting on it keeps the plain quiet line.
    #[test]
    fn a_deferral_waiting_for_initiation_complete_names_it_above_the_floor() {
        use crate::runtime::AuthorityPosture;
        let led = ledger_with(10, 0, 0);
        let row = |authority, have, awaiting| {
            let mut snap = snap_of(
                &steered_supervisor(),
                &led,
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(200),
                },
                FibSync::NeverVerified,
                ports_up(),
            );
            snap.resync_deferred = Some((have, 100));
            snap.authority = authority;
            snap.awaiting_reconciliation = awaiting;
            snap.report()
                .subsystems
                .into_iter()
                .find(|s| s.name == SUBSYS_FIB)
                .and_then(|s| s.message)
                .expect("a deferral always explains itself")
        };
        let waiting = "waits for InitiationComplete";

        let absent = row(AuthorityPosture::Absent, 196, true);
        assert!(
            absent.contains(waiting) && absent.contains("no authority"),
            "{absent}"
        );
        let demoted = row(AuthorityPosture::DemotedByFlap, 196, true);
        assert!(
            demoted.contains(waiting) && demoted.contains("feed reconnected"),
            "{demoted}"
        );
        for authority in [AuthorityPosture::Absent, AuthorityPosture::DemotedByFlap] {
            let plain = row(authority, 196, false);
            assert!(
                !plain.contains("InitiationComplete") && plain.contains("goes quiet"),
                "{authority:?}: {plain}"
            );
            let below = row(authority, 50, true);
            assert!(
                below.contains("below floor 100") && !below.contains("(floor 100 met)"),
                "{authority:?}: {below}"
            );
        }
        let vetoed = row(AuthorityPosture::Vetoing, 196, true);
        assert!(
            vetoed.contains("authority vetoes release") && !vetoed.contains(waiting),
            "{vetoed}"
        );
    }

    /// Every deferral line names the tier carrying the traffic, from the
    /// supervisor's belief about the NIC, in every posture and phase.
    ///
    /// A deferral is a steered adoption's, but the dump path takes the
    /// traffic off VPP before it reads the FIB and leaves it off when the
    /// feed spoils that release, and `steer off` takes it off too. Then
    /// the eBPF tier carries everything, and a line saying the adopted FIB
    /// keeps forwarding sends an operator to the idle tier. The veto line
    /// also no longer says every steering change is refused: `steer off`
    /// is admitted throughout a deferral (`accepts_steering_removal`).
    #[test]
    fn every_deferral_line_names_the_tier_carrying_the_traffic() {
        use crate::runtime::AuthorityPosture;
        let led = ledger_with(10, 0, 0);
        let on_vpp = "adopted FIB forwarding";
        let on_ebpf = "traffic on eBPF";
        for authority in [
            AuthorityPosture::Absent,
            AuthorityPosture::Attesting,
            AuthorityPosture::DemotedByFlap,
            AuthorityPosture::Vetoing,
            AuthorityPosture::AwaitingAuthority,
        ] {
            for have in [50, 196] {
                for awaiting in [false, true] {
                    for steered in [true, false] {
                        let mut snap = snap_of(
                            &steered_supervisor(),
                            &led,
                            ApiHealth::Answering {
                                silent_for: Duration::from_millis(200),
                            },
                            FibSync::NeverVerified,
                            ports_up(),
                        );
                        snap.resync_deferred = Some((have, 100));
                        snap.authority = authority;
                        snap.awaiting_reconciliation = awaiting;
                        snap.steered = steered;
                        let msg = snap
                            .report()
                            .subsystems
                            .into_iter()
                            .find(|s| s.name == SUBSYS_FIB)
                            .and_then(|s| s.message)
                            .expect("a deferral always explains itself");
                        let case = format!("{authority:?} have={have} awaiting={awaiting}");
                        if steered {
                            assert!(
                                msg.contains(on_vpp) && !msg.contains("eBPF"),
                                "{case}, steered: {msg}"
                            );
                        } else {
                            assert!(
                                msg.contains(on_ebpf) && !msg.contains("FIB forwarding"),
                                "{case}, unsteered: {msg}"
                            );
                        }
                        assert!(
                            !msg.contains("every steering change is refused"),
                            "{case}: `steer off` is admitted during a deferral: {msg}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn api_health_distinguishes_absent_from_silent() {
        let now = Instant::now();
        assert_eq!(
            ApiHealth::observe(State::Stopped, None, now, Duration::from_secs(1)),
            ApiHealth::NoProcess
        );
        // A process exists but has never answered: not a wedge.
        assert_eq!(
            ApiHealth::observe(State::Starting, None, now, Duration::from_secs(1)),
            ApiHealth::Starting
        );

        let det = WedgeDetector::started(now);
        assert!(matches!(
            ApiHealth::observe(State::Steered, Some(&det), now, Duration::from_secs(1)),
            ApiHealth::Answering { .. }
        ));
        assert!(matches!(
            ApiHealth::observe(
                State::Steered,
                Some(&det),
                now + Duration::from_secs(5),
                Duration::from_secs(1)
            ),
            ApiHealth::Silent { .. }
        ));
    }

    /// The freshness gauges must be absent rather than zero when there
    /// is no success to age: a `0` is indistinguishable from a pong that
    /// just landed, which inverts the meaning on every dashboard.
    #[test]
    fn freshness_gauges_are_absent_rather_than_zero_when_never_successful() {
        let s = snap_of(
            &Supervisor::new(),
            &ledger_with(0, 0, 0),
            ApiHealth::NoProcess,
            FibSync::NeverVerified,
            Vec::new(),
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_api_silent_seconds"), "{m}");
        assert!(!m.contains("packetframe_vpp_fib_verify_age_seconds"), "{m}");
        // The boolean is still emitted — "not verified" is a fact worth
        // scraping.
        assert!(m.contains("packetframe_vpp_fib_verified{module=\"vpp-offload\"} 0"));
    }

    /// The `v6-handback` row exists only while the path is wanted or
    /// built; a target whose v6 half is held back for it is Degraded, row
    /// and overall alike, naming what is missing; a ready path is Healthy
    /// and says what it carries. The gauges follow, the tx counter absent
    /// until sampled.
    #[test]
    fn the_handback_row_reports_the_path_and_a_held_back_v6_half_degrades() {
        use crate::handback::HandbackStatus;
        let mut s = StatusSnapshot::observe(
            &steered_supervisor(),
            ledger_with(5, 0, 0).counts(),
            &PendingMap::new(),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
            true,
        );
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_HANDBACK)
        };
        // No path (v6 off, or never wanted): no row, no gauge.
        assert!(row(&s).is_none());
        assert!(!render_metrics(&s, "vpp-offload").contains("handback"));
        assert_eq!(s.report().overall, HealthState::Healthy);

        // Wanted and not ready: Degraded, named, and overall follows.
        s.handback = Some(HandbackStatus {
            wanted: true,
            veth: true,
            guard: false,
            error: Some("VPP refused acl_add_replace (retval -1)".into()),
            ..Default::default()
        });
        let r = row(&s).expect("row");
        assert_eq!(r.state, HealthState::Degraded);
        let msg = r.message.unwrap();
        assert!(
            msg.contains("IPv6 diversion held")
                && msg.contains("guard ACL missing or drifted")
                && msg.contains("acl_add_replace")
                && msg.contains("IPv4 unaffected"),
            "{msg}"
        );
        assert_eq!(s.report().overall, HealthState::Degraded);
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_handback_ready{module=\"vpp-offload\"} 0"),
            "{m}"
        );
        assert!(
            !m.contains("packetframe_vpp_handback_tx_packets"),
            "absent until sampled"
        );

        // Ready: Healthy, with what it is carrying.
        s.handback = Some(HandbackStatus {
            wanted: true,
            ready: true,
            veth: true,
            guard: true,
            vpp_if: Some("host-pfpunt0-vpp".into()),
            vpp_up: true,
            routes: 4,
            owned: Some(4),
            tx_packets: Some(1234),
            error: None,
        });
        let r = row(&s).expect("row");
        assert_eq!(r.state, HealthState::Healthy);
        let msg = r.message.unwrap();
        assert!(
            msg == "4 /128s handed back, 1234 packets to the kernel",
            "{msg}"
        );
        assert_eq!(s.report().overall, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        for want in [
            "packetframe_vpp_handback_ready{module=\"vpp-offload\"} 1",
            "packetframe_vpp_handback_routes{module=\"vpp-offload\"} 4",
            "packetframe_vpp_handback_tx_packets{module=\"vpp-offload\"} 1234",
        ] {
            assert!(m.contains(want), "missing {want}: {m}");
        }
    }

    /// `v6 off` renders exactly what it always did — no `fib-v6` row, no
    /// family gauge, the old steering line — and `v6 on` adds a row and a
    /// per-family gauge that say v6 is loaded and NOT steered, while every
    /// v4 surface keeps meaning v4. An incomplete v6 table degrades its
    /// own row and the overall, and never reads as steered-but-broken.
    #[test]
    fn v6_is_reported_on_its_own_surfaces_and_only_under_v6_on() {
        let steered = |counts: SinkCounts| {
            StatusSnapshot::observe(
                &steered_supervisor(),
                counts,
                &PendingMap::new(),
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(1),
                },
                verified(1),
                ports_up(),
                true,
            )
        };
        let steering_line = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .iter()
                .find(|x| x.name == SUBSYS_STEERING)
                .and_then(|x| x.message.clone())
                .unwrap_or_default()
        };
        let v4 = ledger_with(5, 0, 0).counts();

        let off = steered(v4);
        let r = off.report();
        assert!(!r.subsystems.iter().any(|x| x.name == SUBSYS_FIB_V6));
        assert_eq!(r.overall, HealthState::Healthy);
        let m = render_metrics(&off, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_family_routes"), "{m}");
        assert_eq!(steering_line(&off), "IPv4 steered");

        let mut on = v4;
        on.v6 = Some(crate::sink::FamilyCounts {
            installed: 250,
            ..Default::default()
        });
        let s = steered(on);
        let r = s.report();
        let row = r
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_FIB_V6)
            .expect("row");
        assert_eq!(row.state, HealthState::Healthy);
        let msg = row.message.as_deref().unwrap_or("");
        assert!(msg == "250 routes, not steered", "{msg}");
        assert_eq!(r.overall, HealthState::Healthy);
        let line = steering_line(&s);
        assert_eq!(line, "IPv4 steered; IPv6 not steered");

        // A config that diverts IPv6, with the v6 half held back while the
        // IPv6 table loads: the designed path, said as such, not a fault.
        let mut held = steered(on);
        held.v6_half_held = Some("loading".into());
        assert_eq!(
            steering_line(&held),
            "IPv4 steered; IPv6 half held: loading"
        );
        let row_state = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .iter()
                .find(|x| x.name == SUBSYS_STEERING)
                .map(|x| x.state)
        };
        assert_eq!(row_state(&held), Some(HealthState::Healthy));
        held.v4_only_steered_secs = Some(42);
        assert_eq!(
            steering_line(&held),
            "IPv4 steered; IPv6 half held for 42s: loading"
        );
        held.v6_half_fault = true;
        assert_eq!(
            row_state(&held),
            Some(HealthState::Degraded),
            "a failed IPv6 table check is a fault"
        );
        // ... and still one when its v6 rules would not all come out.
        held.steer_v6_divert = vec!["eth4 vlan 100".into()];
        assert_eq!(row_state(&held), Some(HealthState::Degraded));
        let line = steering_line(&held);
        assert!(
            line.contains("could not all be removed") && line.contains("eth4 vlan 100"),
            "{line}"
        );
        let m = render_metrics(&s, "vpp-offload");
        for want in [
            "packetframe_vpp_routes{module=\"vpp-offload\",state=\"installed\"} 5",
            "packetframe_vpp_family_routes{module=\"vpp-offload\",family=\"ipv4\",state=\"installed\"} 5",
            "packetframe_vpp_family_routes{module=\"vpp-offload\",family=\"ipv6\",state=\"installed\"} 250",
        ] {
            assert!(m.contains(want), "missing {want}: {m}");
        }

        let mut holes = on;
        holes.v6 = Some(crate::sink::FamilyCounts {
            installed: 200,
            withheld: 7,
            unresolvable: 3,
            ..Default::default()
        });
        let s = steered(holes);
        let r = s.report();
        let row = r
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_FIB_V6)
            .expect("row");
        assert_eq!(row.state, HealthState::Degraded);
        let msg = row.message.as_deref().unwrap_or("");
        assert!(
            msg.contains("7 withheld") && msg.contains("3 unresolvable"),
            "{msg}"
        );
        assert_eq!(
            r.overall,
            HealthState::Degraded,
            "not Unhealthy: nothing v6 is steered"
        );
        let fib = r.subsystems.iter().find(|x| x.name == SUBSYS_FIB).unwrap();
        assert_eq!(fib.state, HealthState::Healthy, "the v4 row is v4's");

        // A complete v6 table VPP disagrees with, a refused route, a
        // link-local refusal and a dark v6 egress: each named, each
        // Degraded on `fib-v6` alone.
        let mut odd = on;
        odd.v6 = Some(crate::sink::FamilyCounts {
            installed: 250,
            rejected: 1,
            link_local_refused: 2,
            verify_mismatches: 3,
            dark_egress: 1,
            ..Default::default()
        });
        let s = steered(odd);
        let r = s.report();
        let row = r
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_FIB_V6)
            .expect("row");
        assert_eq!(row.state, HealthState::Degraded);
        let msg = row.message.as_deref().unwrap_or("");
        for want in [
            "1 refused by VPP",
            "2 with only link-local next hops",
            "3 probe mismatch(es)",
            "1 dark member(s)",
        ] {
            assert!(msg.contains(want), "missing {want}: {msg}");
        }
        assert!(!msg.contains("withheld"), "zero counts stay out: {msg}");
        assert_eq!(r.overall, HealthState::Degraded);
        let fib = r.subsystems.iter().find(|x| x.name == SUBSYS_FIB).unwrap();
        assert_eq!(fib.state, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains(
                "packetframe_vpp_family_routes{module=\"vpp-offload\",family=\"ipv6\",state=\"verify_mismatch\"} 3"
            ),
            "{m}"
        );
        assert!(!m.contains("family=\"ipv4\",state=\"rejected\""), "{m}");
    }

    /// Once the installed rules divert IPv6, the `fib-v6` row stops
    /// claiming nothing is steered: holes cost diverted packets and it
    /// says so, an empty v6 table under a live diversion drops every
    /// diverted packet and is Degraded, and a whole table names where v6
    /// is diverted. Never "No IPv6 is steered" while it is.
    #[test]
    fn the_fib_v6_row_tells_the_truth_while_ipv6_is_diverted() {
        let row = |v6: crate::sink::FamilyCounts| {
            let mut counts = ledger_with(5, 0, 0).counts();
            counts.v6 = Some(v6);
            let mut s = StatusSnapshot::observe(
                &steered_supervisor(),
                counts,
                &PendingMap::new(),
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(1),
                },
                verified(1),
                ports_up(),
                true,
            );
            s.steer_v6_divert = vec!["eth4 vlan 100".into()];
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_FIB_V6)
                .expect("row")
        };

        let holes = row(crate::sink::FamilyCounts {
            installed: 200,
            withheld: 7,
            ..Default::default()
        });
        let msg = holes.message.unwrap_or_default();
        assert_eq!(holes.state, HealthState::Degraded);
        assert!(!msg.contains("not steered"), "{msg}");
        assert!(
            msg.contains("diverted on eth4 vlan 100") && msg.contains("drops"),
            "{msg}"
        );

        let empty = row(crate::sink::FamilyCounts {
            installing: 40,
            ..Default::default()
        });
        assert_eq!(empty.state, HealthState::Degraded, "{empty:?}");
        let msg = empty.message.unwrap_or_default();
        assert!(!msg.contains("not steered"), "{msg}");
        assert!(msg.contains("diverted IPv6 drops"), "{msg}");

        let whole = row(crate::sink::FamilyCounts {
            installed: 250,
            ..Default::default()
        });
        assert_eq!(whole.state, HealthState::Healthy);
        let msg = whole.message.unwrap_or_default();
        assert!(!msg.contains("not steered"), "{msg}");
        assert_eq!(msg, "250 routes, diverted on eth4 vlan 100");
    }

    /// `unresolvable-accept6` on the `fib-v6` row and its gauges. An
    /// accepted route alone leaves the row and overall Healthy, listed as
    /// accepted and counted on its own gauge — `unresolvable` reads 0 and
    /// the two still sum to the ledger's count. With another unresolvable
    /// route the row is Degraded and names only the other in the
    /// degrading list, the accepted one after. An accept naming no
    /// unresolvable route is named once the module has arrived, never
    /// while the table loads, and degrades nothing.
    #[test]
    fn an_accepted_unresolvable_v6_route_is_listed_and_degrades_nothing() {
        use crate::sink::FamilyCounts;
        const AGGREGATE: &str = "2001:db8::/48 via 2001:db8::1 (router's own address, no VPP \
                                 adjacency; …)";
        const OTHER: &str = "2001:db8:0:5::/64 via 2001:db8::1 (router's own address, no VPP \
                             adjacency; …)";
        let snap = |sup: &Supervisor,
                    v6: FamilyCounts,
                    open: &[&str],
                    accepted: &[&str],
                    stale: &[&str]| {
            let mut counts = ledger_with(5, 0, 0).counts();
            counts.v6 = Some(v6);
            let mut s = StatusSnapshot::observe(
                sup,
                counts,
                &PendingMap::new(),
                ApiHealth::Answering {
                    silent_for: Duration::from_millis(1),
                },
                verified(1),
                ports_up(),
                true,
            );
            let owned = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
            s.unresolvable_named_v6 = owned(open);
            s.unresolvable_accepted_v6 = owned(accepted);
            s.unresolvable_accepts_unmatched_v6 = owned(stale);
            s
        };
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_FIB_V6)
                .expect("row")
        };
        let gauge = |s: &StatusSnapshot, state: &str| {
            let want = format!(
                "packetframe_vpp_family_routes{{module=\"vpp-offload\",family=\"ipv6\",\
                 state=\"{state}\"}} "
            );
            let m = render_metrics(s, "vpp-offload");
            m.lines()
                .find_map(|l| l.strip_prefix(want.as_str()).map(str::to_string))
                .unwrap_or_else(|| panic!("no {want}: {m}"))
        };

        // Accepted alone.
        let alone = snap(
            &steered_supervisor(),
            FamilyCounts {
                installed: 250,
                unresolvable: 1,
                unresolvable_accepted: 1,
                ..Default::default()
            },
            &[],
            &[AGGREGATE],
            &[],
        );
        let r = row(&alone);
        let msg = r.message.unwrap_or_default();
        assert_eq!(r.state, HealthState::Healthy, "{msg}");
        assert!(msg.starts_with("250 routes, "), "{msg}");
        assert!(
            msg.contains(
                "accepted: 2001:db8::/48 via 2001:db8::1 (router's own address, no VPP \
                 adjacency; …) (unresolvable-accept6; still out of VPP)"
            ),
            "{msg}"
        );
        assert_eq!(alone.report().overall, HealthState::Healthy);
        assert_eq!(gauge(&alone, "unresolvable"), "0");
        assert_eq!(gauge(&alone, "unresolvable_accepted"), "1");

        // Accepted plus another: Degraded over the other alone.
        let both = snap(
            &steered_supervisor(),
            FamilyCounts {
                installed: 250,
                unresolvable: 2,
                unresolvable_accepted: 1,
                ..Default::default()
            },
            &[OTHER],
            &[AGGREGATE],
            &[],
        );
        let r = row(&both);
        let msg = r.message.unwrap_or_default();
        assert_eq!(r.state, HealthState::Degraded, "{msg}");
        let (impaired, note) = msg.split_once("; accepted: ").expect("an accepted clause");
        assert!(
            impaired.contains("1 unresolvable (next hop not on a VPP port): 2001:db8:0:5::/64"),
            "{msg}"
        );
        assert!(!impaired.contains("2001:db8::/48"), "{msg}");
        assert!(note.starts_with("2001:db8::/48 via"), "{msg}");
        assert_eq!(both.report().overall, HealthState::Degraded);
        assert_eq!(gauge(&both, "unresolvable"), "1");
        assert_eq!(gauge(&both, "unresolvable_accepted"), "1");

        // An accept that names no unresolvable route: named once arrived,
        // degrading nothing.
        let stale = snap(
            &steered_supervisor(),
            FamilyCounts {
                installed: 250,
                ..Default::default()
            },
            &[],
            &[],
            &["2001:db8::/48"],
        );
        let r = row(&stale);
        let msg = r.message.unwrap_or_default();
        assert_eq!(r.state, HealthState::Healthy, "{msg}");
        assert!(
            msg.contains("unresolvable-accept6 2001:db8::/48 matches no unresolvable route"),
            "{msg}"
        );
        assert!(!msg.contains("accepted:"), "nothing is accepted: {msg}");
        assert_eq!(stale.report().overall, HealthState::Healthy);
        assert_eq!(gauge(&stale, "unresolvable_accepted"), "0");

        // ...but not while the table is still loading.
        let mut syncing = Supervisor::new();
        syncing.on(Event::StartRequested);
        syncing.on(Event::Spawned);
        syncing.on(Event::ApiUp);
        assert_eq!(syncing.state(), State::Syncing);
        let loading = snap(
            &syncing,
            FamilyCounts {
                installing: 40,
                ..Default::default()
            },
            &[],
            &[],
            &["2001:db8::/48"],
        );
        let msg = row(&loading).message.unwrap_or_default();
        assert!(!msg.contains("matches no unresolvable route"), "{msg}");
    }

    /// The exemption tripwire: quiet = no row, firing = Degraded with
    /// the path named on the report AND counted on the gauge. Both
    /// surfaces or neither — a Degraded report beside a healthy gauge
    /// is how the store-error bug hid, and this is the same shape.
    #[test]
    fn an_uncovered_kernel_path_degrades_and_is_named_on_both_surfaces() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        );
        assert!(
            !s.report()
                .subsystems
                .iter()
                .any(|x| x.name == SUBSYS_EXEMPT_DRIFT),
            "a quiet tripwire adds no row"
        );
        assert!(render_metrics(&s, "vpp-offload")
            .contains("packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 0"));

        s.drift_uncovered = vec!["203.0.113.0/24 via vti64 (table 100)".into()];
        s.drift_routes = 1;
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .expect("the tripwire row");
        assert_eq!(row.state, HealthState::Degraded);
        let msg = row.message.as_deref().unwrap_or("");
        assert!(msg.contains("vti64"), "{msg}");
        assert!(msg.contains("steer-exempt"), "and names the remedy: {msg}");
        assert_ne!(report.overall, HealthState::Healthy);
        assert!(render_metrics(&s, "vpp-offload")
            .contains("packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 1"));

        // The gauge counts ROUTES, not lines. The nexthop-object
        // summary is ONE line standing for many routes, and deriving
        // the gauge from the line count published `1` however much of
        // the table the scan could not see — undercounting exactly
        // the blind portion it exists to report (review finding).
        s.drift_uncovered = vec!["7 route(s) use nexthop objects ...".into()];
        s.drift_routes = 7;
        assert!(
            render_metrics(&s, "vpp-offload")
                .contains("packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 7"),
            "one line standing for seven routes must publish 7"
        );
    }

    /// A scan that has not finished is not a clean scan.
    ///
    /// The route dump moved off the supervision loop, which created a
    /// window: attached, scanner still walking a million prefixes,
    /// findings empty. Rendering that as a quiet tripwire would let an
    /// operator take the first steer believing the predictive scan
    /// already ran (review finding). A deployment with NO tripwire is
    /// a different thing and must not degrade.
    #[test]
    fn a_scan_that_has_not_finished_is_not_a_clean_one() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        );
        // No tripwire installed: nothing outstanding, nothing to say.
        assert!(!s.drift_pending);
        assert_eq!(s.report().overall, HealthState::Healthy);

        s.drift_pending = true;
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .expect("a pending scan must be visible");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message
                .as_deref()
                .unwrap_or("")
                .contains("first scan of this config not finished"),
            "{row:?}"
        );
        assert_ne!(report.overall, HealthState::Healthy);
        assert!(
            !render_metrics(&s, "vpp-offload").contains("packetframe_vpp_exempt_drift"),
            "and publishes no count it has not earned"
        );
    }

    /// A steering change that failed partway leaves the NIC holding
    /// some of one config and some of another, so the tripwire says
    /// it cannot judge rather than answering from either set — a
    /// surviving divert rule may be blackholing a prefix the new
    /// config exempts (review finding).
    #[test]
    fn a_partial_steer_makes_the_tripwire_say_it_cannot_judge() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        );
        s.drift_scope_stale =
            Some("a steering change failed partway and left rules installed".into());
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .expect("the tripwire must say something");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message.as_deref().unwrap_or("").contains("reconfigure"),
            "and name the remedy: {row:?}"
        );
        assert_ne!(report.overall, HealthState::Healthy);
        assert!(
            !render_metrics(&s, "vpp-offload").contains("packetframe_vpp_exempt_drift"),
            "a count from either config would be a claim the scan cannot make"
        );
    }

    /// A tripwire that cannot read the kernel is Degraded, not quiet.
    /// Same rule as the null-drop gauge's absent-not-zero: a check
    /// that never ran must not be indistinguishable from one that ran
    /// and found nothing (review finding).
    #[test]
    fn a_drift_scan_that_cannot_read_the_kernel_is_not_a_clean_one() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        );
        // Findings RETAINED across a failed scan must say they are
        // stale — presenting the last good list as current hides both
        // a route added since and one already gone (review finding).
        let mut both = s.clone();
        both.drift_uncovered = vec!["203.0.113.0/24 via vti64 (table 100)".into()];
        both.drift_routes = 1;
        both.drift_unreadable = Some("netlink recv: EIO".into());
        let msg = both
            .report()
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .and_then(|r| r.message.clone())
            .unwrap_or_default();
        assert!(msg.contains("vti64"), "the findings are still named: {msg}");
        assert!(msg.contains("may be stale"), "and marked stale: {msg}");

        s.drift_unreadable = Some("netlink socket: permission denied".into());
        assert!(
            !render_metrics(&s, "vpp-offload").contains("packetframe_vpp_exempt_drift"),
            "a blind scan must not publish a count a dashboard would read as clean"
        );
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .expect("an unreadable scan must still say something");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message
                .as_deref()
                .unwrap_or("")
                .contains("cannot read kernel routes"),
            "{row:?}"
        );
        assert_ne!(report.overall, HealthState::Healthy);

        // Findings outrank the read failure: when the scan DID run and
        // found something, that is the more actionable line.
        s.drift_uncovered = vec!["203.0.113.0/24 via vti64 (table 100)".into()];
        let report = s.report();
        let rows: Vec<_> = report
            .subsystems
            .iter()
            .filter(|x| x.name == SUBSYS_EXEMPT_DRIFT)
            .collect();
        assert_eq!(rows.len(), 1, "one row, not two: {rows:?}");
        assert!(rows[0].message.as_deref().unwrap_or("").contains("vti64"));
    }

    fn quiet_snap() -> StatusSnapshot {
        snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        )
    }

    fn v6_row(s: &StatusSnapshot) -> Option<SubsystemHealth> {
        s.report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_EXEMPT_DRIFT_V6)
    }

    /// With no port diverting IPv6 the v6 half says nothing at all — no
    /// row, no gauge, not even a zero — and the v4 series is exactly what
    /// it was before the half existed: same HELP, same single series, no
    /// `family` label. Dashboards key on that line.
    #[test]
    fn the_v6_half_is_silent_while_no_port_diverts_v6_and_v4_is_unchanged() {
        let s = quiet_snap();
        assert!(v6_row(&s).is_none());
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_exempt_drift_v6"), "{m}");
        let v4: Vec<&str> = m
            .lines()
            .filter(|l| l.contains("packetframe_vpp_exempt_drift"))
            .collect();
        assert_eq!(
            v4,
            [
                "# HELP packetframe_vpp_exempt_drift kernel paths VPP cannot take that no \
                 steer-exempt covers (steered = blackholed)",
                "# TYPE packetframe_vpp_exempt_drift gauge",
                "packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 0",
            ]
        );
        assert_eq!(s.report().overall, HealthState::Healthy);
    }

    /// v6 findings degrade health on their OWN row — whose remedies are
    /// not `steer-exempt`, which has no v6 form — and are counted on their
    /// own gauge, while the v4 row stays absent and the v4 gauge reads 0.
    /// Both surfaces or neither, as for v4.
    #[test]
    fn v6_findings_degrade_on_their_own_row_and_gauge() {
        let mut s = quiet_snap();
        s.drift_v6 = crate::drift::V6DriftState {
            active: true,
            lines: vec!["2001:db8:100::/48 via tun0 (table 52)".into()],
            routes: 1,
            unreadable: None,
            ..Default::default()
        };
        let report = s.report();
        assert!(!report
            .subsystems
            .iter()
            .any(|x| x.name == SUBSYS_EXEMPT_DRIFT));
        let row = v6_row(&s).expect("the v6 row");
        assert_eq!(row.state, HealthState::Degraded);
        let msg = row.message.unwrap_or_default();
        assert!(msg.contains("2001:db8:100::/48 via tun0"), "{msg}");
        assert!(
            msg.contains("steer-keep6") && msg.contains("v6-divert") && msg.contains("feed"),
            "names the remedies: {msg}"
        );
        assert_ne!(report.overall, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        assert!(m.contains("packetframe_vpp_exempt_drift_v6{module=\"vpp-offload\"} 1"));
        assert!(m.contains("packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 0"));

        // Active and clean: a zero it earned, no row, healthy.
        s.drift_v6.lines.clear();
        s.drift_v6.routes = 0;
        assert!(v6_row(&s).is_none());
        assert!(render_metrics(&s, "vpp-offload")
            .contains("packetframe_vpp_exempt_drift_v6{module=\"vpp-offload\"} 0"));
        assert_eq!(s.report().overall, HealthState::Healthy);
    }

    /// A v6 scan that cannot read is Degraded and publishes NO v6 count —
    /// omitted, never zeroed — while the v4 count it did not affect stays.
    /// Retained v6 findings say they are stale.
    #[test]
    fn an_unreadable_v6_scan_omits_its_gauge_and_degrades() {
        let mut s = quiet_snap();
        s.drift_v6 = crate::drift::V6DriftState {
            active: true,
            unreadable: Some("netlink recv: EIO".into()),
            ..Default::default()
        };
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_exempt_drift_v6"), "{m}");
        assert!(m.contains("packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 0"));
        let row = v6_row(&s).expect("a blind half still says so");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message
                .as_deref()
                .unwrap_or("")
                .contains("cannot read kernel IPv6 routes"),
            "{row:?}"
        );
        assert_ne!(s.report().overall, HealthState::Healthy);

        s.drift_v6.lines = vec!["2001:db8:100::/48 via tun0 (table 52)".into()];
        s.drift_v6.routes = 1;
        let msg = v6_row(&s).and_then(|r| r.message).unwrap_or_default();
        assert!(
            msg.contains("tun0") && msg.contains("may be stale"),
            "{msg}"
        );
        assert!(!render_metrics(&s, "vpp-offload").contains("packetframe_vpp_exempt_drift_v6"));
    }

    /// Pending and scope-stale belong to the whole tripwire: the
    /// `exempt-drift` row speaks for both halves, the v6 row stays out of
    /// it, and neither gauge is published.
    #[test]
    fn a_pending_or_stale_tripwire_publishes_no_v6_verdict() {
        for stale in [false, true] {
            let mut s = quiet_snap();
            s.drift_v6 = crate::drift::V6DriftState {
                active: true,
                lines: vec!["2001:db8:100::/48 via tun0 (table 52)".into()],
                routes: 1,
                unreadable: None,
                ..Default::default()
            };
            if stale {
                s.drift_scope_stale = Some("a steering change failed partway".into());
            } else {
                s.drift_pending = true;
            }
            assert!(v6_row(&s).is_none(), "stale={stale}");
            assert!(s
                .report()
                .subsystems
                .iter()
                .any(|x| x.name == SUBSYS_EXEMPT_DRIFT));
            assert!(!render_metrics(&s, "vpp-offload").contains("packetframe_vpp_exempt_drift"));
        }
    }

    /// Only accepted v6 findings: the row stays, Healthy, carrying them as
    /// an `accepted:` note that says the traffic still dies; overall is
    /// Healthy; the degrading gauge reads 0 and the accepted one counts
    /// them. The v4 series is untouched.
    #[test]
    fn only_accepted_v6_findings_leave_a_healthy_row_with_a_note() {
        let mut s = quiet_snap();
        s.drift_v6 = crate::drift::V6DriftState {
            active: true,
            accepted: vec!["2001:db8:100::/48 via tun0 (table 52)".into()],
            accepted_routes: 1,
            ..Default::default()
        };
        let row = v6_row(&s).expect("accepted findings stay visible");
        assert_eq!(row.state, HealthState::Healthy);
        let msg = row.message.unwrap_or_default();
        assert!(
            msg.starts_with("accepted: 2001:db8:100::/48 via tun0 (table 52)"),
            "{msg}"
        );
        assert!(msg.contains("still drops in VPP"), "{msg}");
        assert_eq!(s.report().overall, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        assert!(m.contains("packetframe_vpp_exempt_drift_v6{module=\"vpp-offload\"} 0"));
        assert!(m.contains("packetframe_vpp_exempt_drift_v6_accepted{module=\"vpp-offload\"} 1"));
        let v4: Vec<&str> = m
            .lines()
            .filter(|l| l.contains("packetframe_vpp_exempt_drift") && !l.contains("drift_v6"))
            .collect();
        assert_eq!(
            v4,
            [
                "# HELP packetframe_vpp_exempt_drift kernel paths VPP cannot take that no \
                 steer-exempt covers (steered = blackholed)",
                "# TYPE packetframe_vpp_exempt_drift gauge",
                "packetframe_vpp_exempt_drift{module=\"vpp-offload\"} 0",
            ]
        );
    }

    /// Unaccepted and accepted together: Degraded, the unaccepted named
    /// first with the remedies, the accepted after; each gauge counts its
    /// own. A blind read omits both gauges.
    #[test]
    fn mixed_v6_findings_degrade_naming_the_unaccepted_first() {
        let mut s = quiet_snap();
        s.drift_v6 = crate::drift::V6DriftState {
            active: true,
            lines: vec!["2001:db8:200::/48 via wg0 (table 254)".into()],
            routes: 1,
            accepted: vec![
                "2001:db8:100::/48 via tun0 (table 52)".into(),
                "3 route(s) via nexthop objects".into(),
            ],
            accepted_routes: 4,
            ..Default::default()
        };
        let row = v6_row(&s).expect("the v6 row");
        assert_eq!(row.state, HealthState::Degraded);
        let msg = row.message.unwrap_or_default();
        let open = msg
            .find("2001:db8:200::/48 via wg0")
            .expect("unaccepted named");
        let accepted = msg
            .find("accepted: 2001:db8:100::/48")
            .expect("accepted named");
        assert!(open < accepted, "{msg}");
        assert!(msg.contains("3 route(s) via nexthop objects"), "{msg}");
        assert_ne!(s.report().overall, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        assert!(m.contains("packetframe_vpp_exempt_drift_v6{module=\"vpp-offload\"} 1"));
        assert!(m.contains("packetframe_vpp_exempt_drift_v6_accepted{module=\"vpp-offload\"} 4"));

        s.drift_v6.unreadable = Some("netlink recv: EIO".into());
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_exempt_drift_v6"), "{m}");
    }

    /// An accept that matches nothing is an informational line on a
    /// Healthy row — never a degradation — so a stale accept is seen
    /// before it silently accepts whatever appears under it next.
    #[test]
    fn an_unmatched_accept_is_named_without_degrading() {
        let mut s = quiet_snap();
        s.drift_v6 = crate::drift::V6DriftState {
            active: true,
            unmatched_accepts: vec!["2001:db8:900::/48".into()],
            ..Default::default()
        };
        let row = v6_row(&s).expect("a stale accept is reported");
        assert_eq!(row.state, HealthState::Healthy);
        let msg = row.message.unwrap_or_default();
        assert!(
            msg.contains("drift-accept6 2001:db8:900::/48 matches nothing"),
            "{msg}"
        );
        assert_eq!(s.report().overall, HealthState::Healthy);
        assert!(render_metrics(&s, "vpp-offload")
            .contains("packetframe_vpp_exempt_drift_v6_accepted{module=\"vpp-offload\"} 0"));
    }

    /// Placement: all placed = no subsystem row (nothing for an operator
    /// to learn to ignore); an unplaced neighbour = Degraded with it
    /// named on the report AND the gauge counting it, together.
    #[test]
    fn an_unplaced_bridge_neighbour_degrades_and_is_named_on_both_surfaces() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(1, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_millis(1),
            },
            verified(1),
            ports_up(),
        );
        assert!(
            !s.report().subsystems.iter().any(|x| x.name == SUBSYS_FDB),
            "nothing unplaced must add no row"
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_neighbours_unplaced{module=\"vpp-offload\"} 0"),
            "{m}"
        );

        s.neighbours_unplaced = vec!["192.0.2.7 on br3998".into()];
        s.neighbour_moves = 3;
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_FDB)
            .expect("the placement row");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message
                .as_deref()
                .unwrap_or("")
                .contains("192.0.2.7 on br3998"),
            "{row:?}"
        );
        assert_ne!(report.overall, HealthState::Healthy);
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_neighbours_unplaced{module=\"vpp-offload\"} 1"),
            "{m}"
        );
        assert!(
            m.contains("packetframe_vpp_neighbour_moves{module=\"vpp-offload\"} 3"),
            "{m}"
        );

        // A blind FDB degrades on its own, even with nothing unplaced.
        s.neighbours_unplaced.clear();
        s.fdb_unreadable = Some("netlink recv: timed out".into());
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_FDB)
            .expect("the placement row");
        assert_eq!(row.state, HealthState::Degraded);
        assert!(
            row.message
                .as_deref()
                .unwrap_or("")
                .contains("bridge tables unreadable"),
            "{row:?}"
        );
    }

    /// Same convention for the null-drop counter: absent until a
    /// sample succeeded, so a broken read path cannot impersonate a
    /// quiet dataplane — and present with the sampled total after.
    #[test]
    fn the_null_drop_gauge_is_absent_until_sampled() {
        let mut s = snap_of(
            &Supervisor::new(),
            &ledger_with(0, 0, 0),
            ApiHealth::NoProcess,
            FibSync::NeverVerified,
            Vec::new(),
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_null_drops"), "{m}");
        s.null_drops = Some(117_015);
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_null_drops{module=\"vpp-offload\"} 117015"),
            "{m}"
        );
    }

    /// The glean gauges: absent until sampled, one series per family,
    /// the reply gauge absent on its own when only its read failed —
    /// and never a health input.
    #[test]
    fn the_glean_gauges_are_absent_until_sampled_and_informational() {
        let mut s = snap_of(
            &Supervisor::new(),
            &ledger_with(0, 0, 0),
            ApiHealth::NoProcess,
            FibSync::NeverVerified,
            Vec::new(),
        );
        let before = format!("{:?}", s.report());
        let m = render_metrics(&s, "vpp-offload");
        assert!(!m.contains("packetframe_vpp_glean"), "{m}");
        assert!(!m.contains("packetframe_vpp_arp_replies_sent"), "{m}");
        s.neighbour_counters = Some(crate::engine::NeighbourCounters {
            arp_requests_sent: 1380,
            arp_requests_throttled: 97,
            ns_sent: 4,
            ns_throttled: 2,
            arp_replies_sent: None,
        });
        let m = render_metrics(&s, "vpp-offload");
        for line in [
            "packetframe_vpp_glean_sent{module=\"vpp-offload\",family=\"ipv4\"} 1380",
            "packetframe_vpp_glean_sent{module=\"vpp-offload\",family=\"ipv6\"} 4",
            "packetframe_vpp_glean_throttled{module=\"vpp-offload\",family=\"ipv4\"} 97",
            "packetframe_vpp_glean_throttled{module=\"vpp-offload\",family=\"ipv6\"} 2",
        ] {
            assert!(m.contains(line), "missing {line}:\n{m}");
        }
        assert!(!m.contains("packetframe_vpp_arp_replies_sent"), "{m}");
        assert_eq!(
            format!("{:?}", s.report()),
            before,
            "metrics only, never a health input"
        );
        s.neighbour_counters.as_mut().unwrap().arp_replies_sent = Some(3);
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_arp_replies_sent{module=\"vpp-offload\"} 3"),
            "{m}"
        );
    }

    #[test]
    fn every_state_renders_exactly_one_hot() {
        // Guards the pairing between STATE_LABELS and State: a state
        // added without a label would silently render all-zero, which
        // reads as "no data" rather than "new state".
        for (st, label) in STATE_LABELS {
            let mut s = snap_of(
                &Supervisor::new(),
                &ledger_with(0, 0, 0),
                ApiHealth::NoProcess,
                FibSync::NeverVerified,
                ports_up(),
            );
            s.state = st;
            let m = render_metrics(&s, "vpp-offload");
            let ones = m
                .lines()
                .filter(|l| l.starts_with("packetframe_vpp_state{") && l.ends_with(" 1"))
                .count();
            assert_eq!(ones, 1, "state {label} must be exactly one-hot:\n{m}");
            assert!(m.contains(&format!("state=\"{label}\"}} 1")), "{m}");
        }
    }

    /// A drain that keeps failing degrades health, names itself, and
    /// says so on both surfaces.
    ///
    /// The policy is that a steady-state drain failure is retried rather
    /// than escalated — nothing restarts, nothing unsteers. That is the
    /// right call for a VPP carrying traffic, and it is exactly why this
    /// has to be loud: the only thing distinguishing "retrying, will be
    /// fine" from "VPP's FIB has been drifting from bird's for an hour"
    /// is that somebody is told.
    #[test]
    fn a_failing_drain_degrades_and_is_named_on_both_surfaces() {
        let clean = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(
            clean.report().overall,
            HealthState::Healthy,
            "the control must be healthy or this proves nothing"
        );

        let mut degraded = clean.clone();
        degraded.drain_error = Some("socket closed".into());
        degraded.source_backlog = 12;
        degraded.pending_ops = 34;

        assert_eq!(degraded.report().overall, HealthState::Degraded);
        assert!(
            !degraded.nominal(),
            "a drifting FIB must not read as nominal just because nothing restarted"
        );

        // Named, with both backlogs, because they point at different
        // faults and the operator needs to know which one is stuck.
        let sub = degraded
            .report()
            .subsystems
            .into_iter()
            .find(|s| s.name == SUBSYS_ROUTE_FEED)
            .expect("the route feed must appear as its own subsystem");
        assert_eq!(sub.state, HealthState::Degraded);
        let msg = sub.message.unwrap_or_default();
        assert!(msg.contains("socket closed"), "{msg}");
        assert!(msg.contains("12"), "the source backlog is named: {msg}");
        assert!(msg.contains("34"), "the queued count is named: {msg}");

        // And Prometheus agrees. This is the pairing that `store_error`
        // got wrong once: the report said Degraded while the gauge, built
        // from a different input, went on saying healthy.
        let m = render_metrics(&degraded, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1"),
            "the gauge disagrees with the report: {m}"
        );
        assert!(
            m.contains("packetframe_vpp_drain_failing{module=\"vpp-offload\"} 1"),
            "{m}"
        );
        assert!(
            m.contains("packetframe_vpp_source_backlog{module=\"vpp-offload\"} 12"),
            "{m}"
        );

        // A recovered drain stops degrading — the clearing observation,
        // without which a fault that healed reports forever.
        let mut recovered = degraded.clone();
        recovered.drain_error = None;
        assert_eq!(recovered.report().overall, HealthState::Healthy);
        assert!(!render_metrics(&recovered, "vpp-offload")
            .contains("packetframe_vpp_drain_failing{module=\"vpp-offload\"} 1"));
    }

    #[test]
    fn health_renders_exactly_one_hot_and_agrees_with_the_report() {
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 3, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        let m = render_metrics(&s, "vpp-offload");
        let ones = m
            .lines()
            .filter(|l| l.starts_with("packetframe_vpp_health{") && l.ends_with(" 1"))
            .count();
        assert_eq!(ones, 1, "{m}");
        // The gauge and the structured report must never disagree.
        assert_eq!(s.report().overall, HealthState::Degraded);
        assert!(m.contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1"));
    }

    /// The agreement above must hold for **every** condition, including
    /// the ones added last. A store failure used to be layered onto the
    /// report by the supervision service *after* the snapshot, so
    /// `health_check` said Degraded while `packetframe_vpp_health` — which
    /// renders from `report()` on the unmodified snapshot — went on saying
    /// healthy, during exactly the failure the layering existed to
    /// surface. Asserted here rather than at the service, because this is
    /// where the two surfaces have to come from one input.
    #[test]
    fn a_store_failure_degrades_the_report_and_the_gauge_together() {
        let clean = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        assert_eq!(
            clean.report().overall,
            HealthState::Healthy,
            "the control must be healthy or this proves nothing"
        );

        let mut degraded = clean.clone();
        degraded.store_error = Some("state dir is read-only".into());
        assert_eq!(degraded.report().overall, HealthState::Degraded);
        let m = render_metrics(&degraded, "vpp-offload");
        assert!(
            m.contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1"),
            "the gauge disagrees with the report: {m}"
        );
        assert!(
            m.contains("packetframe_vpp_health{module=\"vpp-offload\",state=\"healthy\"} 0"),
            "{m}"
        );
        // And it is NAMED, with the consequence spelled out — the
        // degradation is invisible until a restart, so the message has to
        // say what that restart will do.
        let sub = degraded
            .report()
            .subsystems
            .into_iter()
            .find(|s| s.name == SUBSYS_STATE_FILE)
            .expect("the state-file subsystem must be present");
        let msg = sub.message.unwrap_or_default();
        assert!(msg.contains("read-only"), "{msg}");
        assert!(msg.contains("cycle VPP"), "{msg}");

        // No row at all when nothing failed, rather than a permanent
        // "state-file: fine" nobody reads.
        assert!(
            !clean
                .report()
                .subsystems
                .iter()
                .any(|s| s.name == SUBSYS_STATE_FILE),
            "a healthy snapshot grew a state-file row"
        );
    }

    #[test]
    fn every_metric_carries_help_and_type() {
        let s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 1, 1),
            ApiHealth::Answering {
                silent_for: Duration::from_secs(1),
            },
            verified(5),
            ports_up(),
        );
        let m = render_metrics(&s, "vpp-offload");
        let mut declared = std::collections::BTreeSet::new();
        for line in m.lines() {
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                declared.insert(rest.split_whitespace().next().unwrap().to_string());
            }
        }
        assert!(!declared.is_empty());
        for line in m.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let name = line
                .split(['{', ' '])
                .next()
                .expect("sample line has a name");
            assert!(
                declared.contains(name),
                "sample {name} has no # TYPE header:\n{m}"
            );
            // Prometheus rejects a gauge whose sample has no value.
            assert!(
                line.split_whitespace().count() >= 2,
                "sample line missing a value: {line}"
            );
        }
    }

    /// A first convergence is not healthy. Every state short of `Ready`
    /// means this module is not forwarding anything yet — and reporting
    /// otherwise made `overall` contradict its own subsystems, which were
    /// already saying "API still opening" and "never verified".
    #[test]
    fn a_first_convergence_is_degraded_at_every_step() {
        let mut sup = Supervisor::new();
        sup.on(Event::StartRequested);
        sup.on(Event::Spawned);

        // Starting: process alive, API not yet open, nothing verified.
        let starting = snap_of(
            &sup,
            &ledger_with(0, 0, 0),
            ApiHealth::Starting,
            FibSync::NeverVerified,
            ports_up(),
        );
        assert_eq!(starting.report().overall, HealthState::Degraded);

        // Syncing: API up, resync in flight.
        sup.on(Event::ApiUp);
        assert_eq!(sup.state(), State::Syncing);
        let syncing = snap_of(
            &sup,
            &ledger_with(5, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::NeverVerified,
            ports_up(),
        );
        assert_eq!(syncing.report().overall, HealthState::Degraded);

        // Verifying: drained, verification in flight.
        sup.on(Event::SyncComplete);
        assert_eq!(sup.state(), State::Verifying);
        let verifying = snap_of(
            &sup,
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::NeverVerified,
            ports_up(),
        );
        assert_eq!(verifying.report().overall, HealthState::Degraded);

        // Only a verified Ready is healthy.
        sup.on(Event::VerifyPassed);
        let ready = snap_of(
            &sup,
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(0),
            ports_up(),
        );
        assert_eq!(ready.report().overall, HealthState::Healthy);
    }

    /// `overall` must never be a cheerier verdict than its own
    /// subsystems. A whitelist makes that structural; the enumerate-the-
    /// failures version violated it during every first convergence.
    #[test]
    fn overall_is_never_better_than_its_worst_subsystem() {
        let rank = |h: HealthState| match h {
            HealthState::Healthy => 0,
            HealthState::Degraded => 1,
            HealthState::Unhealthy => 2,
        };
        // Sweep the lifecycle against both port conditions and a
        // never-verified FIB, which is the shape that regressed.
        for state in STATE_LABELS.map(|(s, _)| s) {
            for ports in [ports_up(), port_down(), port_down_in_use(), Vec::new()] {
                for fib in [FibSync::NeverVerified, verified(1)] {
                    for api in [
                        ApiHealth::NoProcess,
                        ApiHealth::Starting,
                        ApiHealth::Answering {
                            silent_for: Duration::ZERO,
                        },
                    ] {
                        let mut s = snap_of(
                            &Supervisor::new(),
                            &ledger_with(4, 0, 0),
                            api,
                            fib.clone(),
                            ports.clone(),
                        );
                        s.state = state;
                        let r = s.report();
                        let worst = r.subsystems.iter().map(|x| rank(x.state)).max().unwrap();
                        assert!(
                            rank(r.overall) >= worst,
                            "overall {:?} is cheerier than the worst subsystem in \
                             state={state:?} fib={fib:?} api={api:?}:\n{:#?}",
                            r.overall,
                            r.subsystems
                        );
                    }
                }
            }
        }
    }

    /// A port name can reach the label set with a `"` in it:
    /// `validate_iface_name` mirrors the kernel's `dev_valid_name()`,
    /// which rejects `/`, `\`, NUL and whitespace but not quotes. One
    /// malformed line makes the textfile collector reject the entire
    /// file, so this would take out every metric on the host.
    #[test]
    fn dynamic_label_values_are_escaped() {
        assert_eq!(label("eth4"), "eth4");
        assert_eq!(label("eth\"0"), "eth\\\"0");
        assert_eq!(label("a\\b"), "a\\\\b");

        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            vec![PortLink {
                port: "eth\"0".into(),
                sw_if_index: 3,
                admin_up: true,
                link_up: true,
                in_use: true,
            }],
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(m.contains(r#"port="eth\"0""#), "{m}");
        // Every label set must still be balanced: an unescaped quote
        // closes the value early and leaves a stray `"` before the `}`.
        for line in m.lines().filter(|l| !l.starts_with('#')) {
            let unescaped = line
                .char_indices()
                .filter(|(i, c)| *c == '"' && (*i == 0 || line.as_bytes()[i - 1] != b'\\'))
                .count();
            assert_eq!(unescaped % 2, 0, "unbalanced quotes in: {line}");
        }
        s.ports.clear();
        assert!(!render_metrics(&s, "vpp-offload").contains("packetframe_vpp_port_up"));
    }

    #[test]
    fn port_gauges_label_every_member() {
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            verified(1),
            ports_up(),
        );
        s.ports.push(PortLink {
            port: "eth5".into(),
            sw_if_index: 4,
            admin_up: true,
            link_up: false,
            in_use: false,
        });
        let m = render_metrics(&s, "vpp-offload");
        assert!(m.contains("port=\"eth4\",sw_if_index=\"3\"} 1"), "{m}");
        assert!(m.contains("port=\"eth5\",sw_if_index=\"4\"} 0"), "{m}");
    }

    /// A preserved-ledger adoption past its deferral is steered into a FIB
    /// THIS daemon has not verified yet — by design, since keeping traffic
    /// on VPP across the restart is the point — and must read as the
    /// designed path, not the module's worst fault. Unless the table is
    /// empty: an empty FIB is a blackhole whoever verified it.
    #[test]
    fn a_preserved_fib_awaiting_verify_is_degraded_not_steered_but_broken() {
        let mut sup = Supervisor::new();
        sup.on(Event::Adopted { steered: true });
        assert!(sup.is_steered());
        let api = ApiHealth::Answering {
            silent_for: Duration::from_millis(200),
        };
        let led = ledger_with(5_000, 0, 0);
        let mut snap = snap_of(&sup, &led, api, FibSync::NeverVerified, ports_up());
        assert!(
            snap.steered_but_broken(),
            "the premise: without the flag this is the steered alarm"
        );
        snap.preserved_fib = true;
        assert!(!snap.steered_but_broken());
        let report = snap.report();
        let fib = report
            .subsystems
            .iter()
            .find(|s| s.name == SUBSYS_FIB)
            .expect("the fib row always exists");
        assert_eq!(fib.state, HealthState::Degraded);
        let msg = fib.message.as_deref().expect("it explains itself");
        assert!(
            msg.contains("preserved") && msg.contains("5000 routes"),
            "{msg}"
        );
        assert_ne!(report.overall, HealthState::Unhealthy);

        let empty = ledger_with(0, 0, 0);
        let mut snap = snap_of(&sup, &empty, api, FibSync::NeverVerified, ports_up());
        snap.preserved_fib = true;
        assert!(
            snap.steered_but_broken(),
            "an empty preserved table is still steered into nothing"
        );
    }

    /// Routes waiting on exchange members leave the `fib-synced` row
    /// Healthy and are said on it with the next hops they wait on; the
    /// gauge counts them on their own state, apart from `unresolvable`.
    #[test]
    fn routes_waiting_on_exchange_members_are_said_on_a_healthy_row_and_counted_apart() {
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(5_000, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::Verified {
                age: Duration::from_secs(30),
                sampled: 64,
                table: 5_000,
            },
            ports_up(),
        );
        s.counts.ix_waiting = 12;
        s.ix_waiting_named = vec![
            "192.0.2.10 (9 routes)".to_string(),
            "192.0.2.11 (3 routes)".to_string(),
        ];
        let fib = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_FIB)
            .expect("fib row");
        assert_eq!(fib.state, HealthState::Healthy, "{fib:?}");
        let msg = fib.message.unwrap_or_default();
        assert!(
            msg.ends_with(
                "; 12 waiting on IX next hops not yet heard (192.0.2.10 (9 routes); \
                 192.0.2.11 (3 routes)); out of VPP, their steered traffic follows the default \
                 route"
            ),
            "{msg}"
        );
        let metrics = render_metrics(&s, "vpp-offload");
        assert!(
            metrics
                .contains("packetframe_vpp_routes{module=\"vpp-offload\",state=\"ix_waiting\"} 12"),
            "{metrics}"
        );
        assert!(
            metrics.contains(
                "packetframe_vpp_routes{module=\"vpp-offload\",state=\"unresolvable\"} 0"
            ),
            "{metrics}"
        );
        // Under `v6 on`, the per-family gauge carries it for IPv4 too, so
        // IPv4's states still sum to its ledger.
        s.counts.v6 = Some(crate::sink::FamilyCounts::default());
        let metrics = render_metrics(&s, "vpp-offload");
        assert!(
            metrics.contains(
                "packetframe_vpp_family_routes{module=\"vpp-offload\",family=\"ipv4\",\
                 state=\"ix_waiting\"} 12"
            ),
            "{metrics}"
        );
        assert!(
            !metrics.contains("family=\"ipv6\",state=\"ix_waiting\""),
            "{metrics}"
        );
    }

    /// The rows that report an unresolvable count name the routes it
    /// counts — the live list, from the snapshot — and say where the
    /// kernel-delivered ones went; a stale verdict says whether it will be
    /// looked at again.
    #[test]
    fn the_fib_rows_name_unresolvable_routes_and_say_when_verify_re_runs() {
        let named = vec![
            "198.51.100.0/24 via 192.0.2.9 dev eth0 (not a VPP port)".to_string(),
            "+2 more".to_string(),
        ];
        let row = |s: &StatusSnapshot, name: &str| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == name)
                .and_then(|x| x.message)
                .unwrap_or_default()
        };
        for reruns in [true, false] {
            let mut s = snap_of(
                &ready_supervisor(),
                &ledger_with(5_000, 0, 3),
                ApiHealth::Answering {
                    silent_for: Duration::ZERO,
                },
                FibSync::Unfit {
                    age: Duration::from_secs(30),
                    summary: "verify incomplete".into(),
                    reruns,
                    // Covering the table, so `reruns` alone decides
                    // whether it is looked at again.
                    sampled: 64,
                    table: 5_000,
                },
                ports_up(),
            );
            s.unresolvable_named = named.clone();
            s.kernel_delivered_routes = 4;
            let msg = row(&s, SUBSYS_FIB);
            assert!(
                msg.contains(
                    "3 unresolvable: 198.51.100.0/24 via 192.0.2.9 dev eth0 (not a VPP port); \
                     +2 more"
                ),
                "{msg}"
            );
            assert!(msg.contains("4 kernel-delivered"), "{msg}");
            assert_eq!(
                msg.contains("re-runs once no route is unresolvable"),
                reruns,
                "{msg}"
            );
            assert_eq!(msg.contains("not re-run"), !reruns, "{msg}");
        }

        // Verified, then a route went unresolvable: named there too.
        let mut s = snap_of(
            &ready_supervisor(),
            &ledger_with(5_000, 0, 3),
            ApiHealth::Answering {
                silent_for: Duration::ZERO,
            },
            FibSync::Verified {
                age: Duration::from_secs(30),
                sampled: 64,
                table: 5_000,
            },
            ports_up(),
        );
        s.unresolvable_named = named.clone();
        let msg = row(&s, SUBSYS_FIB);
        assert!(
            msg.contains("3 unresolvable (mapping): 198.51.100.0/24"),
            "{msg}"
        );
        assert!(
            !msg.contains("kernel-delivered"),
            "none, so not mentioned: {msg}"
        );

        // And the v6 row, from its own list.
        s.counts.v6 = Some(crate::sink::FamilyCounts {
            installed: 10,
            unresolvable: 1,
            ..Default::default()
        });
        s.unresolvable_named_v6 = vec!["2001:db8:1::/48 via 2001:db8::1 (the router's own \
                                        address: …)"
            .to_string()];
        let msg = row(&s, SUBSYS_FIB_V6);
        assert!(
            msg.contains("1 unresolvable (next hop not on a VPP port): 2001:db8:1::/48 via"),
            "{msg}"
        );
    }

    fn kernel_port(
        iface: &str,
        form: crate::ntuple::KeepForm,
        drops_ps: f64,
    ) -> crate::kernel_path::PortReport {
        use crate::kernel_path::{PortReport, Queue0Irq, QueueCounters, Rates};
        let queue0 = form == crate::ntuple::KeepForm::Queue0;
        PortReport {
            iface: iface.into(),
            verdict: Some(crate::ntuple::KeepVerdict {
                form,
                why: queue0.then(|| "the driver refused an RSS-action rule (EINVAL)".into()),
            }),
            observed_rss: if queue0 { 0 } else { 5 },
            observed_queue0: if queue0 { 5 } else { 0 },
            irq: queue0.then(|| Queue0Irq::Placed {
                irq: 140,
                cpu: 6,
                prior: "0".into(),
            }),
            irq_delivered_on: queue0.then(|| "6".into()),
            counters: Some(QueueCounters {
                queue0_frames: 1_000,
                rx_frames: 2_000,
                rx_drops: 50,
                queues: 18,
                per_queue: Vec::new(),
            }),
            rates: Some(Rates {
                queue0_fps: 5_800.0,
                rx_fps: 6_000.0,
                drops_ps,
            }),
            unreadable: None,
            dead_queues: Vec::new(),
            dead_unconfirmed: None,
            avoided: None,
            avoid_failed: None,
        }
    }

    /// Dead kernel receive queues turn the row Unhealthy and overall
    /// health Degraded, name the port and queues, and hand over the command
    /// that takes them out of RSS, at a drop rate that would not even
    /// degrade the row.
    #[test]
    fn dead_kernel_queues_are_unhealthy_and_name_the_workaround() {
        use crate::ntuple::KeepForm;
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_secs(1),
            },
            verified(5),
            ports_up(),
        );
        s.kernel_path = vec![kernel_port("eth4", KeepForm::Rss, 32.0)];
        s.kernel_path[0].dead_queues = vec![11, 13];
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_KERNEL_PATH)
            .expect("present");
        assert_eq!(row.state, HealthState::Unhealthy);
        let msg = row.message.as_deref().unwrap();
        assert!(
            msg.starts_with("KERNEL QUEUES DEAD: eth4 rx queues 11, 13 take no frames"),
            "{msg}"
        );
        assert!(
            msg.contains("`ethtool -X eth4 weight 1 1 1 1 1 1 1 1 1 1 1 0 1 0 1 1 1 1`"),
            "{msg}"
        );
        assert!(
            msg.contains("eth4 6,000 fps"),
            "the port's usual clause follows: {msg}"
        );
        assert_eq!(
            report.overall,
            HealthState::Degraded,
            "not a steered VPP that cannot forward, so not the module's worst state"
        );

        s.kernel_path[0].dead_queues = vec![11];
        let report = s.report();
        let msg = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_KERNEL_PATH)
            .and_then(|x| x.message.clone())
            .unwrap();
        assert!(msg.contains("eth4 rx queue 11 takes no frames"), "{msg}");
        assert!(msg.contains("take it out of RSS"), "{msg}");

        s.kernel_path[0].dead_queues.clear();
        s.kernel_path[0].dead_unconfirmed = Some("rx queue 11 took no frames …".into());
        let report = s.report();
        let row = report
            .subsystems
            .iter()
            .find(|x| x.name == SUBSYS_KERNEL_PATH)
            .unwrap();
        assert_eq!(
            row.state,
            HealthState::Healthy,
            "unconfirmed is said, not judged"
        );
        assert!(row
            .message
            .as_deref()
            .unwrap()
            .contains("rx queue 11 took no frames"));
    }

    /// Dead queues PacketFrame took out of RSS: Degraded, not Healthy,
    /// for as long as the record holds them, evidence or none; Unhealthy
    /// again when frames still reach them or another queue dies; and the
    /// gauges keep counting them dead.
    #[test]
    fn worked_around_dead_queues_are_degraded_until_the_port_is_reopened() {
        use crate::ntuple::KeepForm;
        use crate::rss_avoid::Avoided;
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_secs(1),
            },
            verified(5),
            ports_up(),
        );
        s.kernel_path = vec![kernel_port("eth4", KeepForm::Rss, 0.0)];
        // Past the evidence TTL: the watch reports nothing dead.
        s.kernel_path[0].avoided = Some(Avoided {
            iface: "eth4".into(),
            queues: vec![11, 13],
            since: 0,
            leaking: Vec::new(),
            unchecked: None,
        });
        let row = |s: &StatusSnapshot| {
            let r = s.report();
            let row = r
                .subsystems
                .iter()
                .find(|x| x.name == SUBSYS_KERNEL_PATH)
                .cloned()
                .expect("present");
            (r.overall, row.state, row.message.unwrap())
        };
        let (overall, state, msg) = row(&s);
        assert_eq!(state, HealthState::Degraded);
        assert_eq!(overall, HealthState::Degraded);
        assert!(
            msg.starts_with(
                "KERNEL QUEUES WORKED AROUND: eth4 rx queues 11, 13 dead, worked around (out \
                 of RSS); port needs re-open"
            ),
            "{msg}"
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            m.contains(
                "packetframe_vpp_kernel_rx_queues_dead{module=\"vpp-offload\",port=\"eth4\"} 2"
            ),
            "{m}"
        );
        assert!(
            m.contains(
                "packetframe_vpp_kernel_rx_queues_avoided{module=\"vpp-offload\",port=\"eth4\"} 2"
            ),
            "{m}"
        );

        // The repair check could not run: said, still Degraded.
        s.kernel_path[0].avoided.as_mut().unwrap().unchecked =
            Some("receive-queue contexts unreadable (no debugfs)".into());
        let (_, state, msg) = row(&s);
        assert_eq!(state, HealthState::Degraded);
        assert!(msg.contains("repair not checkable"), "{msg}");

        // Frames still reach one: the table did not take.
        s.kernel_path[0].avoided.as_mut().unwrap().leaking = vec![13];
        let (_, state, msg) = row(&s);
        assert_eq!(state, HealthState::Unhealthy);
        assert!(
            msg.contains("eth4 rx queue 13 taken out of RSS still get frames"),
            "{msg}"
        );
        assert!(
            msg.contains("eth4 rx queue 11 dead, worked around"),
            "{msg}"
        );

        // Another queue found dead and not (yet) out of RSS: Unhealthy,
        // naming only it, and the command covers every dead queue.
        s.kernel_path[0].avoided.as_mut().unwrap().leaking.clear();
        s.kernel_path[0].dead_queues = vec![11, 13, 15];
        s.kernel_path[0].avoid_failed = Some("dead-queue-avoid is off".into());
        let (_, state, msg) = row(&s);
        assert_eq!(state, HealthState::Unhealthy);
        assert!(
            msg.starts_with("KERNEL QUEUES DEAD: eth4 rx queue 15 takes no frames"),
            "{msg}"
        );
        assert!(
            msg.contains("`ethtool -X eth4 weight 1 1 1 1 1 1 1 1 1 1 1 0 1 0 1 0 1 1`"),
            "{msg}"
        );
        assert!(
            msg.contains("(not done automatically: dead-queue-avoid is off)"),
            "{msg}"
        );

        // Put back: the row is the plain one again.
        s.kernel_path[0].dead_queues.clear();
        s.kernel_path[0].avoided = None;
        s.kernel_path[0].avoid_failed = None;
        let (overall, state, _) = row(&s);
        assert_eq!(state, HealthState::Healthy);
        assert_eq!(overall, HealthState::Healthy);
    }

    /// The incident's signature — a steered port's PF dropping exempt
    /// traffic by the thousand — degrades the module on BOTH surfaces,
    /// names the port, the rate and queue 0's share, and points at the
    /// remedy for the form its keeps are in. A fallback that is keeping
    /// up is said, not degraded.
    #[test]
    fn a_dropping_kernel_path_degrades_and_is_named_on_both_surfaces() {
        use crate::ntuple::KeepForm;
        let row = |s: &StatusSnapshot| {
            s.report()
                .subsystems
                .into_iter()
                .find(|x| x.name == SUBSYS_KERNEL_PATH)
        };
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_secs(1),
            },
            verified(5),
            ports_up(),
        );
        assert!(
            row(&s).is_none(),
            "nothing steered into the kernel path, no row"
        );
        assert_eq!(s.report().overall, HealthState::Healthy);

        s.kernel_path = vec![
            kernel_port("eth2", KeepForm::Queue0, 0.0),
            kernel_port("eth3", KeepForm::Rss, 0.0),
        ];
        let calm = row(&s).expect("present while steered");
        assert_eq!(calm.state, HealthState::Healthy, "{:?}", calm.message);
        let msg = calm.message.unwrap();
        assert!(
            msg.contains(
                "eth2 6,000 fps, queue 0 at 97%, no drops; keeps on queue 0 (the driver refused"
            ),
            "{msg}"
        );
        assert!(msg.contains("queue-0 IRQ 140 on cpu 6"), "{msg}");
        assert!(msg.contains("eth3 6,000 fps"), "{msg}");
        assert_eq!(
            msg.matches("despite RSS keeps").count(),
            1,
            "said for the RSS port whose queue 0 takes 97% of a busy receive, and only \
             for it: {msg}"
        );
        assert_eq!(s.report().overall, HealthState::Healthy);

        s.kernel_path[0].rates.as_mut().unwrap().drops_ps = 3_900.0;
        let bad = row(&s).expect("present");
        assert_eq!(bad.state, HealthState::Degraded);
        let msg = bad.message.unwrap();
        assert!(msg.contains("eth2 dropping 3,900 frames/s"), "{msg}");
        assert!(msg.contains("queue 0 at 97%"), "{msg}");
        assert!(msg.contains("eth2-rxtx-0 IRQ"), "{msg}");
        assert!(!msg.contains("eth3 dropping"), "{msg}");
        assert_eq!(s.report().overall, HealthState::Degraded);

        let m = render_metrics(&s, "vpp-offload");
        for line in [
            "packetframe_vpp_health{module=\"vpp-offload\",state=\"degraded\"} 1",
            "packetframe_vpp_kernel_path_dropping{module=\"vpp-offload\",port=\"eth2\"} 1",
            "packetframe_vpp_kernel_path_dropping{module=\"vpp-offload\",port=\"eth3\"} 0",
            "packetframe_vpp_keep_rss{module=\"vpp-offload\",port=\"eth2\"} 0",
            "packetframe_vpp_keep_rss{module=\"vpp-offload\",port=\"eth3\"} 1",
            "packetframe_vpp_keeps_observed{module=\"vpp-offload\",port=\"eth2\",form=\"queue0\"} 5",
            "packetframe_vpp_queue0_irq_cpu{module=\"vpp-offload\",port=\"eth2\",irq=\"140\"} 6",
            "packetframe_vpp_kernel_rx_frames{module=\"vpp-offload\",port=\"eth2\",queue=\"0\"} 1000",
            "packetframe_vpp_kernel_rx_drops{module=\"vpp-offload\",port=\"eth2\"} 50",
            "packetframe_vpp_kernel_rx_drops_per_second{module=\"vpp-offload\",port=\"eth2\"} 3900.0",
            "packetframe_vpp_kernel_rx_fps{module=\"vpp-offload\",port=\"eth2\",queue=\"0\"} 5800.0",
        ] {
            assert!(m.contains(line), "missing {line}:\n{m}");
        }
        // Every sample under a TYPE header.
        let declared: Vec<&str> = m
            .lines()
            .filter_map(|l| l.strip_prefix("# TYPE "))
            .filter_map(|l| l.split_whitespace().next())
            .collect();
        for line in m.lines().filter(|l| !l.starts_with('#')) {
            let name = line.split(['{', ' ']).next().unwrap();
            assert!(declared.contains(&name), "{name} undeclared");
        }

        // An RSS port dropping gets the RSS remedy.
        s.kernel_path[0] = kernel_port("eth2", KeepForm::Rss, 3_900.0);
        let msg = row(&s).unwrap().message.unwrap();
        assert!(msg.contains("`ethtool -S eth2`"), "{msg}");
    }

    /// Inherited keeps of unknown form, and a counter read that failed,
    /// are said as such rather than read as a verdict or as zero.
    #[test]
    fn inherited_keeps_and_unreadable_counters_are_said_not_guessed() {
        use crate::kernel_path::PortReport;
        let mut s = snap_of(
            &steered_supervisor(),
            &ledger_with(10, 0, 0),
            ApiHealth::Answering {
                silent_for: Duration::from_secs(1),
            },
            verified(5),
            ports_up(),
        );
        s.kernel_path = vec![PortReport {
            iface: "eth4".into(),
            verdict: None,
            observed_rss: 0,
            observed_queue0: 3,
            irq: None,
            irq_delivered_on: None,
            counters: None,
            rates: None,
            unreadable: Some("the driver exports no `rxq0: frames` statistic".into()),
            dead_queues: Vec::new(),
            dead_unconfirmed: None,
            avoided: None,
            avoid_failed: None,
        }];
        let r = s
            .report()
            .subsystems
            .into_iter()
            .find(|x| x.name == SUBSYS_KERNEL_PATH)
            .unwrap();
        assert_eq!(r.state, HealthState::Healthy);
        let msg = r.message.unwrap();
        assert!(msg.contains("keeps inherited (0 RSS, 3 queue 0)"), "{msg}");
        assert!(
            msg.contains("counters unreadable (the driver exports no"),
            "{msg}"
        );
        let m = render_metrics(&s, "vpp-offload");
        assert!(
            !m.contains("packetframe_vpp_kernel_rx_frames"),
            "absent, not zero"
        );
        assert!(
            !m.contains("packetframe_vpp_keep_rss"),
            "no verdict, no gauge"
        );
        assert!(m.contains(
            "packetframe_vpp_keeps_observed{module=\"vpp-offload\",port=\"eth4\",form=\"queue0\"} 3"
        ));
    }
}
