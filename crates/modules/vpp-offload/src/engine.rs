//! The convergence engine: everything that talks to VPP's binary API on
//! the supervisor's behalf.
//!
//! [`crate::supervisor`] decides *what* should happen and
//! [`crate::driver`] decides *when*; this is the half that actually
//! does it. It owns the transport, the route ledger, the pending map and
//! the port-index mapping, and exposes the operations the supervision
//! loop's `Effects`/`Observe` seams are defined in terms of: connect,
//! ping, attach devices, resync, verify.
//!
//! Split out from the process and resource lifecycle deliberately.
//! Everything here is reachable over a unix socket, which means all of
//! it is testable on host CI against a fake VPP speaking the real wire
//! format — and the pieces that are *not* (fork/exec, pidfd, sysfs VF
//! writes) are Linux-only and untestable on a dev laptop. Keeping the
//! two apart is what lets the interesting logic be tested at all.
//!
//! ## The resync is a diff, not a replay
//!
//! `begin_resync` walks the route source and also computes
//! **withdrawals**: prefixes the ledger holds that the source no longer
//! advertises. An add-only resync is the failure the plan calls out by
//! name — a route withdrawn while VPP (or packetframe) was down stays in
//! VPP's FIB, forwarding to a nexthop nobody advertises, and readback
//! verification cannot catch it because verification samples what the
//! ledger claims and the ledger claims that route is fine.
//!
//! ## Nothing is claimed before VPP acknowledges it
//!
//! The engine never marks a route installed, an interface attached, or a
//! FIB verified on its own authority; every one of those comes back from
//! the transport. That is not a style preference — it is the single
//! defect shape that produced most of this phase's review findings, and
//! the ledger's four-valued state exists precisely so the
//! not-yet-acknowledged case has somewhere honest to live.

mod seen;

use seen::SeenPrefixes;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use packetframe_common::fib::IpPrefix;

use crate::attach::{
    attach_ports_with, AttachError, AttachMode, AttachedPort, MailboxReport, PortAttach,
};
use crate::fib_sync::{
    build_paths, cap_paths, installed_path_key, path_set_of, DrainStats, Drainer, FamilyPolicy,
    PortIndex, ResolvedPath, DEFAULT_WINDOW,
};
use crate::fib_sync::{from_prefix, to_address};
use crate::sink::{
    Capacity, NexthopMap, PathSetId, PendingMap, PrefixKey, RouteLedger, SinkCounts,
};
use crate::status::PortLink;
use crate::verify::{verify_paths, VerifyOutcome, DEFAULT_SAMPLE};
use crate::vpp_api::generated::{
    CliInband, CliInbandReply, FibPath, IpNeighbor, IpNeighborAddDel, IpNeighborAddDelReply,
    IpNeighborDetails, IpNeighborDump, IpRoute, IpRouteAddDel, IpRouteAddDelReply, IpRouteDetails,
    IpRouteDump, IpTable, ADDRESS_IP4, ADDRESS_IP6, FIB_API_PATH_FLAG_NONE,
    FIB_API_PATH_NH_PROTO_IP4, FIB_API_PATH_NH_PROTO_IP6, FIB_API_PATH_TYPE_NORMAL,
};
use crate::vpp_api::{Transport, TransportError};

/// `IP_API_NEIGHBOR_FLAG_STATIC` from ip_neighbor.api.
///
/// Static because VPP cannot refresh a neighbour on this platform. It
/// can SEND a probe, but the answer is a unicast ARP reply or NA to the
/// MAC it sent from — the kernel bridge's (on a BVI) or the kernel
/// port's — and MCAM rules match IP fields and never divert ICMPv6, so
/// that answer lands on the kernel, not in VPP. (VPP does receive
/// broadcast ARP — every VF on the LMAC gets a copy — but nothing in
/// that stream answers a probe.) An ageing dynamic entry would silently
/// become an unresolved adjacency and blackhole every route through
/// that nexthop.
pub const IP_NEIGHBOR_STATIC: u8 = 1;

/// How long one connect attempt may take, end to end: the socket's
/// connect and the handshake together (`Transport::connect` holds the
/// whole call to it).
///
/// Short on purpose: `api_ready` is polled from the supervision loop and
/// a long blocking connect would stall the tick that also services the
/// pidfd and the wedge ping. A timeout here just means the next tick
/// tries again; the *overall* patience for a slow start is
/// `API_STARTUP_BUDGET`, which is the loop's business, not this call's.
///
/// Inside the steady wedge budget, which is what keeps the published
/// bound: a probe that has to reconnect first blocks no longer than one
/// that does not.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(500);

/// Socket timeout for requests after the handshake: **exactly the
/// liveness budget in force**.
///
/// `Transport::connect` installs its timeout with `set_read_timeout`, so
/// it governs every subsequent reply, not just the handshake. Two wrong
/// answers were tried before this one and both are instructive:
///
/// - Reusing the short handshake value (500 ms) made the transport error
///   during a full-table load, when VPP legitimately takes seconds to
///   answer because it services the API on the same main thread that is
///   executing our route batch. That silently defeats
///   `SYNC_PING_BUDGET`, whose entire purpose is letting a resync be slow
///   without being declared dead.
/// - Using the *largest* budget globally (12 s) fixed that and broke the
///   other end: `Driver` calls `ping()` synchronously, so a wedged API
///   parks the whole loop inside one socket read. The loop cannot
///   evaluate the detector or emit `Wedged` while blocked, so the
///   published **blackhole-wedge ≤ 2 s** number became ~12 s. The
///   reasoning that led there — "the socket is only a backstop, the
///   detector owns wedge decisions" — is wrong, because the detector
///   only gets to decide if the loop regains control.
///
/// So the socket enforces the same deadline the detector would, with no
/// margin: a reply that takes longer than the budget *is* a wedge by the
/// detector's own definition, and erroring at precisely that point is the
/// only value that contradicts neither side.
///
/// The one budget that does NOT reach the socket is the relaxed one for a
/// settling link ([`crate::liveness::LINK_SETTLE_PING_BUDGET`]). That
/// silence is waited out by the detector, pass after pass, not inside one
/// read: a probe into it fails at the steady deadline, the loop keeps its
/// cadence (pings, exits, steering), and only the detector's verdict
/// waits longer. Drains failing meanwhile are retried, as any steady-state
/// drain failure is.
fn op_timeout(steered: bool, converging: bool) -> Duration {
    crate::liveness::budget_for(steered, converging, false)
}

/// Route ops handed to VPP per drain call.
///
/// Bounds one tick's work, not the resync: the loop calls back
/// immediately while there is more pending. Sized well above the
/// pipeline window so a drain amortises its syscalls, and well below the
/// full table so a tick cannot monopolise the loop and starve the ping.
pub const DRAIN_BATCH: usize = 4_096;

/// Routes, or ledger prefixes, one slice of a resync walk visits
/// ([`ConvergenceEngine::walk_resync_slice`]).
///
/// Bounds what a deferral's release holds the supervision loop for, the
/// loop that pings VPP: the walk hands the loop back after every slice.
/// On the reference gateway one whole-table walk of a steered seeded
/// release held it ~4.2 s at 1.35M routes (2026-10-13), about 3 µs a
/// route on its cores; this many routes is then ~50 ms, a tenth of the
/// ping interval, and a full table ~165 slices, each a pass the loop
/// runs anyway. A ledger prefix (the withdrawal half of the walk) costs a
/// set lookup, a fraction of a route.
pub const RESYNC_WALK_SLICE: usize = 16_384;

/// Kernel FIB lookups one resync walk may make for routes whose every
/// next hop is the router ([`ConvergenceEngine::kernel_owns`]). A
/// production feed has tens of those (what the routing daemon originates
/// itself); a `next-hop-self` feed has the whole table, and past this
/// many the rest stay unresolvable — which is what that feed is.
pub const FIB_MATCH_BUDGET_RESYNC: usize = 1_024;

/// The same, per delta batch.
pub const FIB_MATCH_BUDGET_DELTA: usize = 64;

/// Wall-clock time one walk may spend in kernel FIB lookups, shared by
/// every lookup in it — a tenth of the steady socket deadline
/// ([`crate::liveness`]'s 1.5 s), so a slow kernel costs the supervision
/// loop a bounded slice however many candidates the walk holds. A lookup
/// is tens of microseconds normally; past this the rest stay unresolvable
/// and are named so.
pub const FIB_MATCH_WALL_BUDGET: Duration = Duration::from_millis(150);

/// How many kernel refusals the engine keeps the reason of
/// ([`ConvergenceEngine`]'s `kernel_refused`). Past it a route still
/// classifies the same; only its name is less specific.
pub const KERNEL_REFUSALS_CAP: usize = 4_096;

/// How many unresolvable prefixes per family health names, with each
/// one's next hops and why they do not reach VPP
/// ([`ConvergenceEngine::unresolvable_named`]). The rest are "+K more".
pub const NAMED_UNRESOLVABLE: usize = 5;

/// The IPv4 prefixes among `nets`, as the exchange LANs the engine takes
/// ([`ConvergenceEngine::with_ix_nets`]). The loader publishes them as
/// [`IpPrefix`]es, the form its shared prefix handle carries.
pub fn ix_nets_v4(nets: &[IpPrefix]) -> Vec<packetframe_common::config::Ipv4Prefix> {
    nets.iter()
        .filter_map(|p| match p {
            IpPrefix::V4 { addr, prefix_len } => Some(packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::from(*addr),
                prefix_len: *prefix_len,
            }),
            IpPrefix::V6 { .. } => None,
        })
        .collect()
}

/// The unresolvable IPv4 routes waiting aside on exchange members
/// ([`ConvergenceEngine::ix_waiting`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IxWaiting {
    pub routes: u64,
    /// The next hops they wait on, each with how many indexed routes name
    /// it, most routes first.
    pub nexthops: Vec<(IpAddr, u64)>,
}

/// The `unresolvable-accept6` set, shared between the module, which
/// replaces it on every accepted reconfigure, and the supervision loop,
/// which hands it to the engine each time it publishes status or writes
/// the unresolvable routes to the event log
/// ([`ConvergenceEngine::set_unresolvable_accepts6`]).
///
/// A handle for [`crate::drift::DriftAccepts6`]'s reason: an accept
/// changes what `fib-v6` reports and nothing VPP or the NIC holds, so a
/// reload that edits only it must not wait on the loop or a steer.
///
/// Each accept matches one ledger prefix EXACTLY, never what lies inside
/// it. The route it is written for is an aggregate the operator
/// announces with the router as next hop and no kernel route behind it,
/// whose unused space dropping in VPP is the outcome a blackhole anchor
/// would give. A more specific route inside the aggregate that goes
/// unresolvable is a different route, with its own next hop and its own
/// remedy (a subnet just addressed, a transit route under
/// `next-hop-self`); a covering match would accept it unseen, which is
/// how the one red row an operator watches goes quiet over a real fault.
#[derive(Debug, Default)]
pub struct UnresolvableAccepts6(std::sync::RwLock<Vec<packetframe_common::config::Ipv6Prefix>>);

impl UnresolvableAccepts6 {
    pub fn new(accepts: Vec<packetframe_common::config::Ipv6Prefix>) -> Self {
        Self(std::sync::RwLock::new(accepts))
    }

    /// Replace the whole set. The module is the only writer.
    pub fn publish(&self, accepts: Vec<packetframe_common::config::Ipv6Prefix>) {
        *self.0.write().expect("unresolvable-accept6 lock") = accepts;
    }

    pub fn get(&self) -> Vec<packetframe_common::config::Ipv6Prefix> {
        self.0.read().expect("unresolvable-accept6 lock").clone()
    }
}

/// Where routes and nexthop devices come from.
///
/// A trait because the real source is the fast-path crate's
/// RouteController mirror, and reaching across to it is a separate
/// concern from getting the FIB into VPP — one that touches the live
/// forwarding path's control plane and deserves its own review.
///
/// Both methods are visitors rather than `Vec` returns. At 1.05M routes
/// a materialised `Vec<(IpPrefix, Vec<IpAddr>)>` is on the order of a
/// hundred MB of transient allocation and a million small `Vec`s, paid
/// on every resync — inside the ≤60 s convergence budget this engine
/// exists to meet.
pub trait RouteSource {
    /// Visit every route in the authoritative mirror, best-path
    /// nexthops included. Multipath routes present all their nexthops.
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr]));

    /// Visit at most `max` routes of [`Self::for_each_route`]'s, in the
    /// source's own key order after `after` (from the first when `None`),
    /// and return the last one visited for the next call to resume after,
    /// or `None` once the routes are exhausted.
    ///
    /// What lets a resync walk hand the supervision loop back between
    /// slices ([`ConvergenceEngine::walk_resync_slice`]). The cursor is a
    /// key, never a position, so a resumed walk skips no route that is
    /// there throughout it however the table changes between calls.
    ///
    /// The default ignores both bounds and visits everything in one call:
    /// right for the static fixtures, whose walks are small. The live feed
    /// overrides it, and the delegating `Arc<RouteFeed>` forwards it by
    /// hand, as every defaulted method here (`requeue`'s doc says why); a
    /// test pins that.
    fn for_each_route_from(
        &self,
        after: Option<IpPrefix>,
        max: usize,
        visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
    ) -> Option<IpPrefix> {
        let _ = max;
        if after.is_none() {
            self.for_each_route(visit);
        }
        None
    }

    /// Visit each resolved neighbour: nexthop address, egress device, and
    /// **link-layer address**.
    ///
    /// The MAC is not optional here. VPP is started without `linux-cp`
    /// (it cannot pair kernel-owned PFs), so it begins with an empty
    /// neighbour table, and it cannot fill it for nexthops: it only sends
    /// ARP from its glean nodes, inside a `local-route` attached prefix,
    /// and even there the unicast reply goes to a kernel-owned MAC — MCAM
    /// rules match IP fields, so a unicast ARP frame is never steered to
    /// VPP. The broadcast ARP it does receive (its VF gets a copy of
    /// every broadcast) teaches it nothing it could forward with.
    /// Every adjacency has to be programmed statically from this
    /// snapshot.
    ///
    /// Getting this wrong is a silent blackhole of the worst kind: route
    /// installs are acknowledged, readback verification passes (it checks
    /// a path exists on an interface we own, not that the adjacency
    /// resolves), and traffic is dropped on the floor by an incomplete
    /// adjacency. Nothing in the module would report a fault.
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6]));

    /// Changes since the last call, bounded by `max` routes.
    ///
    /// The default is "none", which is correct for a static snapshot: a
    /// fixture mirror does not change under the engine, and every
    /// in-tree implementation but the live feed is one of those. A source
    /// that *does* change must override this, or its updates reach the
    /// engine only at the next full resync.
    ///
    /// Both kinds come back from one call because they must be applied
    /// together and in order — see [`SourceChanges`].
    fn drain_changes(&self, _max: usize) -> SourceChanges {
        SourceChanges::default()
    }

    /// Like [`Self::drain_changes`], but let sources with immutable
    /// storage pass the very same lists on to the pending map.
    fn drain_shared_changes(&self, max: usize) -> SharedChanges {
        self.drain_changes(max).map_nexthops(Arc::from)
    }

    /// Take back the part of a [`Self::drain_changes`] batch that could
    /// not be applied, so it is retried intact.
    ///
    /// Handed **everything still owed**, routes included — that is the
    /// whole point. `drain_changes` is destructive on the live feed, so
    /// a batch whose neighbours failed partway used to lose its route
    /// half outright: out of the source's queue, never into the engine's,
    /// and nothing retried it. VPP then forwarded a stale FIB — a
    /// withdrawn prefix still forwarded, a changed nexthop still on the
    /// old adjacency — with `installed`/`installing`/`withheld`/
    /// `unresolvable` all unaffected, and readback verification blind to
    /// it, since verify samples prefixes the LEDGER believes installed
    /// and the ledger never learned these existed.
    ///
    /// Implementations must treat this as **fill-if-absent**. An entry
    /// already queued for the same prefix or nexthop was written after
    /// this batch was drained, so it is the newer intent and has to win;
    /// re-inserting the batch's older value would resurrect a state the
    /// source has already replaced.
    ///
    /// **No default body**, and not because a no-op would be wrong for
    /// the static sources — they hand nothing over, so this is never
    /// called with work to lose. It is the delegating wrapper:
    /// `route_count` had a default, the production loader's
    /// `Arc<RouteFeed>` inherited it while forwarding every other
    /// method, and a `requeue` that silently does not delegate is
    /// exactly the bug above, back again.
    fn requeue(&self, changes: SourceChanges);

    /// Return the unapplied part of [`Self::drain_shared_changes`].
    /// Keep the same fill-if-absent contract for owned sources.
    fn requeue_shared(&self, changes: SharedChanges) {
        self.requeue(changes.map_nexthops(|hops| hops.to_vec()))
    }

    /// Queue every route through any of `nexthops` for re-programming.
    ///
    /// For a neighbour that moved behind another bridge port: its routes
    /// were installed on the old port's subif, VPP paths name their
    /// interface explicitly, and nothing about the ROUTE changed — so the
    /// source would never re-announce them. Fill-if-absent, like
    /// [`Self::requeue`]: a route already queued is newer and wins.
    ///
    /// A default no-op, because only the live feed can answer and every
    /// static fixture has nothing to queue. The delegating
    /// `Arc<RouteFeed>` forwards it explicitly, and a test pins that —
    /// the no-default rule on `requeue` exists because that wrapper once
    /// inherited a default and silently dropped work.
    fn requeue_via(&self, _nexthops: &[IpAddr]) {}

    /// [`Self::requeue_via`], leaving out every prefix `skip` names: the
    /// engine passes the prefixes it already owes, which it will judge
    /// against the new mapping when it drains them anyway. Without it a
    /// neighbour arriving in the same batch as its own routes queued each
    /// of them twice.
    ///
    /// Defaults to [`Self::requeue_via`] unfiltered, which is correct and
    /// only less frugal. `Arc<RouteFeed>` forwards it explicitly, for the
    /// reason `requeue` has no default.
    fn requeue_via_except(&self, nexthops: &[IpAddr], skip: &dyn Fn(IpPrefix) -> bool) {
        let _ = skip;
        self.requeue_via(nexthops)
    }

    /// Queue every route whose prefix lies inside any of `nets` (equal to
    /// one included) to be judged again.
    ///
    /// For the router's own subnets changing under a running daemon
    /// ([`ConvergenceEngine::refresh_self_networks`]): whether a route is
    /// kernel-delivered depends on them, nothing about the route changed,
    /// and the source would never re-announce it. Fill-if-absent, and a
    /// default no-op the delegating `Arc<RouteFeed>` forwards, exactly as
    /// [`Self::requeue_via`].
    fn requeue_within(&self, _nets: &[IpPrefix]) {}

    /// Drop every queued ROUTE delta, because a resync walk is about to
    /// read the whole mirror and supersedes them.
    ///
    /// [`ConvergenceEngine::begin_resync`] calls this immediately before
    /// its walk. Everything queued until then describes a state the walk
    /// reads — an updated prefix holds its latest nexthops in the mirror —
    /// or one the diff derives: a withdrawn prefix is absent from the
    /// mirror, and the diff withdraws whatever the ledger knows and the
    /// walk does not see. Left queued, those deltas came back through
    /// `apply_changes` on the ticks after the diff and re-sent every
    /// route the diff had just classified unchanged, as a replace, which
    /// is the whole table when the mirror filled while a deferral held
    /// the drain (a ledger seed, or a full reload): ~1.35M route ops VPP
    /// already held, and a first-steer gate that waits for them (review
    /// finding, PR #324).
    ///
    /// Deltas written AFTER this call stay queued, including those for
    /// prefixes the walk reads after they change: the walk is not a
    /// coherent snapshot, and a change landing behind its cursor is caught
    /// only as a delta. Neighbour deltas are kept — a handful, and
    /// `apply_neighbour` skips one VPP already holds.
    ///
    /// A default no-op, because only the live feed queues anything. The
    /// delegating `Arc<RouteFeed>` forwards it explicitly and a test pins
    /// that, as for [`Self::requeue_via`].
    fn discard_route_deltas(&self) {}

    /// How many changes are queued but not yet handed over.
    ///
    /// Reported so a source that is filling faster than the engine drains
    /// is visible as its own fault, rather than as an unexplained gap
    /// between what bird advertises and what VPP holds. Default `0` for
    /// the static sources, which never queue anything.
    fn backlog(&self) -> u64 {
        0
    }

    /// [`Self::backlog`] split into ROUTE and NEIGHBOUR changes — a next
    /// hop resolved, lost, or moved to another MAC or device — read as
    /// ONE snapshot.
    ///
    /// Counted apart because a neighbour change is not churn-sized. A
    /// route delta moves one prefix; a neighbour delta moves the
    /// adjacency of every route through that next hop, and verify cannot
    /// see a stale one (it checks that a probed route has paths on owned
    /// interfaces, not where the adjacency points). The first-steer hold
    /// therefore tolerates a little route churn at the source and no
    /// neighbour work at all (`Runtime`'s caught-up test).
    ///
    /// One snapshot, because the feed takes neighbour reports on another
    /// thread: read as two counts under two locks, a neighbour change
    /// landing between the reads was counted in the total and not in the
    /// neighbours, and so passed as an allowed route delta — a steer
    /// admitted ahead of the adjacency it moved (review finding,
    /// PR #333).
    ///
    /// Default: all of [`Self::backlog`] is route work, true of every
    /// source that queues no neighbour changes. The live feed answers
    /// under its one lock, and the delegating `Arc<RouteFeed>` forwards
    /// it explicitly, as it must every defaulted method.
    fn backlog_split(&self) -> SourceBacklog {
        SourceBacklog {
            routes: self.backlog(),
            neighbours: 0,
        }
    }

    /// Of the ROUTE changes the source holds, how many are of one family,
    /// counted no further than `cap`.
    ///
    /// What lets a fresh load finish with IPv4 while IPv6 still loads, and
    /// the IPv6 half of steering wait for its own table (`runtime`'s
    /// `V6TableGate`).
    ///
    /// Default: every route change counts for EITHER family, which can
    /// only over-count — IPv4 then never looks finished before the whole
    /// backlog is, and IPv6 waits for the same, today's behaviour. The
    /// live feed answers from its ordered map, and the delegating
    /// `Arc<RouteFeed>` forwards it explicitly, as it must every
    /// defaulted method.
    fn route_backlog_family(&self, _v6: bool, _cap: u64) -> u64 {
        self.backlog_split().routes
    }

    /// How many routes the source currently holds.
    ///
    /// Read every tick by two consumers: the adopted-resync deferral,
    /// and the convergence budget's table size
    /// ([`crate::supervisor::convergence_budget`]). The first is why it
    /// exists. A resync is
    /// a diff whose withdrawals are "everything the ledger holds that the
    /// source does not" — which is only meaningful when the source is
    /// COMPLETE. A daemon restart is precisely when it is not: the BGP
    /// feed reconnects at startup and takes tens of seconds to reload,
    /// and an adopted ledger diffed against that window queues mass
    /// withdrawals against a live, possibly steered VPP. Observed on the
    /// shadow (drill (d), 2026-08-07): ~1M withdrawals began draining a
    /// verified forwarding table, convergence failed, and the teardown
    /// killed the adopted VPP that preserve-on-restart exists to keep.
    ///
    /// Deliberately **no default body**, and it used to have one (a
    /// full-table walk "fine for fixtures"): a defaulted method lets a
    /// delegating wrapper silently not-delegate, and that is not a
    /// hypothetical — the production loader's `Arc<RouteFeed>` wrapper
    /// forwarded every explicit method and inherited the default for
    /// this one, so the gate that polls it every ~50 ms was walking a
    /// 1.05M-entry mirror instead of reading a length (review finding).
    /// The compiler now makes every implementor answer; a fixture's
    /// answer is one line.
    fn route_count(&self) -> u64;

    /// Mutations ever applied to this source — a monotonic activity
    /// counter, NOT the table size. The adopted-resync gate's
    /// quiescence signal: net size hides balanced churn and reads a
    /// shrinking source as quiet, and both of those mid-reload would
    /// release a diff against an incomplete mirror (review finding). A
    /// static fixture may return any constant (including its length);
    /// what matters is that it changes exactly when the source does.
    /// No default body, same reason as `route_count`: a defaulted
    /// method lets a delegating wrapper silently not-delegate.
    fn change_seq(&self) -> u64;
}

/// One route change: the prefix, and its new nexthop set — or `None`
/// if it was withdrawn.
pub type RouteChange<H = Vec<IpAddr>> = (IpPrefix, Option<H>);

/// Deltas that can outlive the feed lock and the feed itself.
pub type SharedChanges = SourceChanges<Arc<[IpAddr]>>;

/// One neighbour change: the nexthop, and its (egress device, MAC) —
/// or `None` if it is no longer resolved.
pub type NeighbourChange = (IpAddr, Option<(String, [u8; 6])>);

/// What a route source still holds for VPP, by kind
/// ([`RouteSource::backlog_split`]).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SourceBacklog {
    /// Route changes: prefixes announced, changed or withdrawn.
    pub routes: u64,
    /// Neighbour changes: next hops resolved, lost or moved.
    pub neighbours: u64,
}

/// What changed at the source since it was last asked.
///
/// One struct rather than two calls so a tick cannot take the routes and
/// leave the neighbours behind. The order they are applied in is not
/// cosmetic: a route whose nexthop the engine's map has never seen is
/// classified **unresolvable**, so neighbours must land first or a
/// genuinely new nexthop black-holes its own routes until the next full
/// resync.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SourceChanges<H = Vec<IpAddr>> {
    /// Prefix → new nexthop set, or `None` for withdrawn.
    pub routes: Vec<RouteChange<H>>,
    /// Nexthop → (egress device, MAC), or `None` for lost.
    pub neighbours: Vec<NeighbourChange>,
}

impl<H> SourceChanges<H> {
    pub(crate) fn map_nexthops<T>(self, convert: impl Fn(H) -> T) -> SourceChanges<T> {
        SourceChanges {
            routes: self
                .routes
                .into_iter()
                .map(|(prefix, hops)| (prefix, hops.map(&convert)))
                .collect(),
            neighbours: self.neighbours,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.neighbours.is_empty()
    }

    pub fn len(&self) -> usize {
        self.routes.len() + self.neighbours.len()
    }
}

/// What a full-table resync queued.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResyncPlan {
    pub upserts: u64,
    /// Prefixes the ledger holds that the source no longer advertises.
    /// Non-zero after any outage during which routes were withdrawn.
    pub withdrawals: u64,
    /// Mirror prefixes suppressed by a `local-route` this walk. Logged
    /// so an operator reading the resync line can see the shadowing
    /// working (the reference primary expects exactly its poisoned
    /// host route here).
    pub shadowed: u64,
    /// Mirror prefixes left out because they route via the router itself
    /// ([`ConvergenceEngine::kernel_delivered_routes`]).
    pub kernel_delivered: u64,
    /// Source routes NOT queued because VPP is recorded holding them
    /// through exactly the paths they resolve to now. On a
    /// preserved-ledger adoption this is nearly the whole table — the
    /// point of preserving it; on a fresh resync it is zero.
    pub unchanged: u64,
    /// What the plan does to VPP's IPv4 table: withdrawals, replaces and
    /// additions under the traffic VPP forwards ([`Disturbance`]). Per
    /// family, because the steered seeded diff's early door bounds each
    /// family against its own table (`runtime`'s `seeded_diff_refusal`).
    pub v4: Disturbance,
    /// The same for IPv6.
    pub v6: Disturbance,
    /// IPv6 source routes left out of VPP because every next hop is
    /// link-local (see [`ConvergenceEngine`]'s link-local refusal).
    pub link_local_refused: u64,
    /// Source routes of a family VPP does not carry, left out of the diff
    /// at its entry ([`ConvergenceEngine::begin_resync`]) — every v6
    /// route under `V4Only`. Counted rather than folded into `upserts`,
    /// which used to report ~252k v6 "upserts" on a full-table box only
    /// for the drainer to discard each one.
    pub out_of_family: u64,
}

impl ResyncPlan {
    /// Prefixes VPP holds that the plan re-sends, both families.
    pub fn replaces(&self) -> u64 {
        self.v4.replaces + self.v6.replaces
    }

    /// Prefixes VPP does not hold that the plan sends through paths that
    /// resolve, both families.
    pub fn additions(&self) -> u64 {
        self.v4.additions + self.v6.additions
    }

    fn family_mut(&mut self, prefix: &IpPrefix) -> &mut Disturbance {
        match prefix {
            IpPrefix::V4 { .. } => &mut self.v4,
            IpPrefix::V6 { .. } => &mut self.v6,
        }
    }
}

/// What a resync plan does to one address family of VPP's table, counted
/// against the routes VPP forwards on when it is made.
///
/// Every upsert of the plan is a replace or an addition, by whether the
/// ledger records VPP holding the prefix — never by whether its next hops
/// resolve during the walk. The upsert keeps its next hops, and the drain
/// resolves them only when it reaches the route: a neighbour learned in
/// between (its delta is not one a walk supersedes, and `apply_changes`
/// applies it before the drain) turns an upsert that resolved to nothing
/// at the walk into a route VPP installs (review finding, PR #356).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Disturbance {
    /// Prefixes VPP holds that the plan withdraws.
    pub withdrawals: u64,
    /// Prefixes VPP is recorded holding (installed, or handed to the
    /// transport) that the plan re-sends: through other paths than VPP
    /// holds, or through none it can resolve now, which the drain then
    /// removes from VPP as unresolvable.
    pub replaces: u64,
    /// Prefixes the ledger does not record VPP holding that the plan
    /// sends: routes VPP may forward on that it did not before. All of
    /// them, whether their next hops resolve at the walk or not, and
    /// including any a table at its high-water mark would withhold.
    pub additions: u64,
}

/// Desired path IDs for one route loop. Placement, port indices and the
/// ledger are stable after the batch's neighbours land and within one
/// resync slice. Never carry these IDs across either boundary.
#[derive(Default)]
struct BatchPaths {
    // Exact scoped input, including order and repeats: the wire cap
    // applies to resolved paths BEFORE the ledger sorts and deduplicates.
    ids: std::collections::HashMap<Box<[IpAddr]>, Option<PathSetId>>,
    // Walks lend slices and filtering can create new ones. Share those
    // within this slice only, without displacing cached path IDs.
    pending: HashSet<Arc<[IpAddr]>>,
    // A clear bit rules out a hit without hashing the whole list.
    // Collisions only cost an exact lookup in `ids`.
    bitmap: [u64; 32],
}

impl BatchPaths {
    // Bound both the number and size of owned keys. A full cache still
    // serves hits, including negative results, for the rest of the batch.
    const MAX_SETS: usize = 256;
    const MAX_HOPS: usize = 16;

    // Unfiltered deltas already own a feed handle and bypass this.
    fn share(&mut self, nexthops: &[IpAddr]) -> Arc<[IpAddr]> {
        if self.pending.len() >= Self::MAX_SETS || nexthops.len() > Self::MAX_HOPS {
            return nexthops.into();
        }
        if let Some(hops) = self.pending.get(nexthops) {
            return Arc::clone(hops);
        }
        let hops: Arc<[IpAddr]> = nexthops.into();
        self.pending.insert(Arc::clone(&hops));
        hops
    }

    fn bitmap_slot(nexthops: &[IpAddr]) -> usize {
        const SLOT_BITS: u32 = 11; // 2,048 bitmap slots

        // Gateways on different IPv6 subnets often share a host ID.
        let fold = |ip: &IpAddr| match ip {
            IpAddr::V4(ip) => u64::from(ip.to_bits()),
            IpAddr::V6(ip) => {
                let bits = ip.to_bits();
                (bits ^ (bits >> 64)) as u64
            }
        };
        // Either end can be shared. Rotate one so equal changes to
        // both ends don't cancel. Middle hops still count in `ids`.
        let key = match nexthops {
            [] => 0,
            [one] => fold(one),
            [first, .., last] => fold(first).rotate_left(SLOT_BITS) ^ fold(last),
        };
        // Fibonacci hashing spreads changes in any address bit.
        (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - SLOT_BITS)) as usize
    }

    fn lookup(
        &mut self,
        nexthops: &[IpAddr],
        compute: impl FnOnce() -> Option<PathSetId>,
    ) -> Option<PathSetId> {
        if nexthops.len() > Self::MAX_HOPS {
            return compute();
        }
        let slot = Self::bitmap_slot(nexthops);
        let word = slot / 64;
        let bit = 1u64 << (slot % 64);
        if self.bitmap[word] & bit != 0 {
            if let Some(&id) = self.ids.get(nexthops) {
                return id;
            }
        }
        let id = compute();
        if self.ids.len() < Self::MAX_SETS {
            self.bitmap[word] |= bit;
            self.ids.insert(nexthops.into(), id);
        }
        id
    }
}

/// One op a resync walk owes the pending map.
enum WalkOp {
    /// An older intent for a prefix VPP already holds as the walk found
    /// it ([`crate::sink::PendingMap::discard`]).
    Discard(IpPrefix),
    Upsert(IpPrefix, Arc<[IpAddr]>),
    Withdraw(IpPrefix),
}

impl WalkOp {
    fn apply(self, pending: &mut crate::sink::PendingMap) {
        match self {
            WalkOp::Discard(p) => pending.discard(p),
            WalkOp::Upsert(p, nexthops) => pending.upsert(p, nexthops),
            WalkOp::Withdraw(p) => pending.withdraw(p),
        }
    }
}

/// Where a resync walk's ops go: into the pending map as the walk finds
/// them ([`ConvergenceEngine::begin_resync`]), or held until a judge has
/// seen the finished plan ([`ConvergenceEngine::begin_resync_judged`]).
/// Applied later in the order they were found, the held ops leave the
/// pending map exactly as applying them at once would — nothing the walk
/// classifies by reads the pending map.
enum WalkOps {
    Pending,
    Held(Vec<WalkOp>),
}

impl WalkOps {
    fn put(&mut self, pending: &mut crate::sink::PendingMap, op: WalkOp) {
        match self {
            WalkOps::Pending => op.apply(pending),
            // A discard of a prefix the map owes nothing for is a no-op,
            // and on a seeded table nearly every route is one: not held,
            // or the held list is the whole table.
            WalkOps::Held(_) if matches!(&op, WalkOp::Discard(p) if !pending.owes(*p)) => {}
            WalkOps::Held(ops) => ops.push(op),
        }
    }
}

/// A resync walk spread over as many calls as its caller likes: begun by
/// [`ConvergenceEngine::start_resync_walk`], advanced a slice at a time by
/// [`ConvergenceEngine::walk_resync_slice`], and judged and committed by
/// [`ConvergenceEngine::finish_resync_walk`] once every slice is done.
/// The walk [`ConvergenceEngine::begin_resync`] runs in one call, for a
/// caller that must not be held for all of it: a deferral's release runs
/// on the supervision loop, which pings VPP between its passes, and at
/// full table one walk kept the loop from pinging a steered VPP for
/// seconds (2026-10-13).
///
/// It HOLDS what it finds until it finishes — the ops it owes the pending
/// map, and the shadowed, kernel-delivered, link-local-refused and
/// kernel-refused sets it rebuilds — so between two slices the engine
/// reads as it did before the walk began, apart from what the walk's
/// start refreshed about the kernel and the route source (the nexthop
/// map, the FDB and bridge-port VLAN reads, the router's own addresses),
/// which describes the world as it is. A judge can then refuse the whole
/// of it, exactly as [`ConvergenceEngine::begin_resync_judged`]'s.
///
/// Dropping one unfinished queues nothing. The route source's queued
/// deltas were discarded when it started
/// ([`RouteSource::discard_route_deltas`]), so, as after a refused judge,
/// its caller must not apply deltas until another full walk has
/// superseded them.
pub struct ResyncWalk {
    stage: WalkStage,
    plan: ResyncPlan,
    /// The source's prefixes this walk has visited, so the ledger half can
    /// withdraw everything else. Absent only on a pristine immediate load.
    seen: Option<SeenPrefixes>,
    ops: WalkOps,
    /// What the walk rebuilds of the engine's own view, kept here between
    /// slices and swapped in while one runs ([`Rebuilt`]).
    rebuilt: Rebuilt,
    rows: ResyncRows,
}

/// Read ahead only within one source slice. The live feed usually follows
/// ledger order, but the source owns its cursor and can visit in any order.
/// Keep the allocation across slices, never the answers.
#[derive(Default)]
struct ResyncRows {
    window: Vec<(PrefixKey, crate::sink::RouteState, Option<PathSetId>)>,
    next: usize,
    hits: usize,
    budget: usize,
}

impl ResyncRows {
    fn begin_slice(&mut self, max: usize) {
        self.window.clear();
        self.next = 0;
        self.hits = 0;
        self.budget = max;
    }

    fn refill(&mut self, ledger: &RouteLedger, key: PrefixKey) {
        // Probe 32 rows first, even for an unlimited walk. Expand only
        // when most of the last block helped. A sparse or disjoint source
        // then falls back to point lookups for the rest of this slice.
        let limit = if self.window.is_empty() {
            32
        } else if self.hits * 2 > self.window.len() {
            256
        } else {
            self.budget = 0;
            return;
        };
        let count = limit.min(self.budget);
        self.window.clear();
        self.window.reserve_exact(count);
        self.window.extend(ledger.resync_rows(key).take(count));
        self.next = 0;
        self.hits = 0;
        self.budget = if self.window.len() < count {
            0 // End of ledger. Later out-of-order keys still get a lookup.
        } else {
            self.budget - count
        };
    }

    fn lookup(
        &mut self,
        ledger: &RouteLedger,
        key: PrefixKey,
    ) -> Option<(crate::sink::RouteState, Option<PathSetId>)> {
        if self.next == self.window.len() && self.budget > 1 {
            self.refill(ledger, key);
        }
        while let Some(&(candidate, state, via)) = self.window.get(self.next) {
            if candidate == key {
                self.next += 1;
                self.hits += 1;
                return Some((state, via));
            }
            if candidate > key {
                break;
            }
            self.next += 1;
        }
        ledger.resync_row(key)
    }
}

/// A [`ResyncWalk`] every slice of which is done: the only kind
/// [`ConvergenceEngine::finish_resync_walk`] takes, so no plan can be
/// judged or committed from part of the table — a part-walked source
/// makes every prefix it has not reached yet a withdrawal.
pub struct WalkedResync(ResyncWalk);

/// What one slice of a resync walk left. See
/// [`ConvergenceEngine::walk_resync_slice`].
pub enum WalkSlice {
    /// More to visit: the walk, for another slice.
    More(ResyncWalk),
    /// Everything visited: the walk, ready to finish.
    Done(WalkedResync),
}

/// Where a [`ResyncWalk`] resumes.
#[derive(Debug, Clone, Copy)]
enum WalkStage {
    /// In the route source, after this prefix (from its first when
    /// `None`): [`RouteSource::for_each_route_from`].
    Source(Option<IpPrefix>),
    /// In the ledger, after this prefix (from its first when `None`),
    /// withdrawing what the source did not hold.
    Ledger(Option<PrefixKey>),
}

/// The engine state a resync walk rebuilds from scratch rather than
/// refreshes in place: cleared as the walk starts, filled as it visits
/// the source. A [`ResyncWalk`] keeps its own copy and swaps it in only
/// for the length of a slice ([`ConvergenceEngine::swap_rebuilt`]), so a
/// reader between slices sees the last finished walk's, never a part-built
/// one; the finish swaps it in for good.
#[derive(Default)]
struct Rebuilt {
    shadowed: HashSet<IpPrefix>,
    kernel_delivered: HashSet<IpPrefix>,
    link_local_refused: HashSet<IpPrefix>,
    kernel_refused: std::collections::HashMap<IpPrefix, String>,
    fib_match_budget: usize,
    fib_match_spent: Duration,
    fib_match_halted: Option<String>,
}

/// What a verify pass concluded, and whether traffic may be diverted
/// into the result.
///
/// Two fields because they answer different questions and collapsing
/// them is a bug in either direction. `VerifyOutcome::passed()`
/// deliberately ignores `withheld` — withholding is the designed
/// response to a table that outgrew its heap, and failing verification
/// on it would turn graceful degradation into a restart loop. But a FIB
/// missing prefixes is still not one to divert traffic into.
///
/// `#[must_use]` because ignoring `may_steer` is exactly the mistake:
/// `SinkCounts::blocks_first_steer()` existed as the intended gate and
/// nothing consulted it, so a restart of a previously-steered VPP would
/// have re-steered into an incomplete table.
#[must_use]
#[derive(Debug, Clone)]
pub struct Verdict {
    pub outcome: VerifyOutcome,
    /// False when the ledger holds routes it could not install, or when
    /// route intent is outstanding somewhere the ledger cannot see it —
    /// the runtime narrows it for the second case, which the counts
    /// cannot express (a delta batch handed back to the source after a
    /// failed neighbour send is not `installing`, not `withheld` and not
    /// `unresolvable`; it is simply not there yet).
    pub may_steer: bool,
}

impl Verdict {
    /// The supervisor event this verdict implies. Keeps the mapping in
    /// one place so a caller cannot pick `VerifyPassed` for an
    /// incomplete table.
    ///
    /// `VerifyFailed` — the restart-worthy verdict — fires only on
    /// **mismatches**: VPP answered a probe and disagreed with the
    /// ledger. That is the one condition a teardown remedies, because
    /// a fresh resync rebuilds a wrong FIB. Everything else that fails
    /// [`VerifyOutcome::fib_correct`] is a condition a restart cannot
    /// change, and each has produced a kill-respawn loop by riding
    /// this verdict:
    ///
    /// - `sampled == 0` — the source has not delivered the table yet.
    ///   On a fresh attach the feed connects AFTER the module (bird
    ///   dials the passive listener), so the first verify can run with
    ///   the sink legitimately empty. The primary's w7 window
    ///   (2026-08-13) took SEVEN teardowns in 31 s through this arm —
    ///   the first before bird's session had even opened — and every
    ///   respawn re-ran the octeon driver's port start against the
    ///   shared LMAC, blacking out the switch0 bridge below the
    ///   kernel. A restart cannot make bird dump faster. (The
    ///   fresh-resync hold in `runtime.rs` keeps verify from running
    ///   this early at all when a completeness authority is
    ///   configured; this arm is the backstop for deployments
    ///   without one.)
    /// - `unresolvable > 0` — the nexthop-device mapping has holes: a
    ///   nexthop egresses a port VPP does not own, or a neighbour has
    ///   not resolved yet. A restart cannot make eth3 a member. The
    ///   single-member bisection configs are the standing case: the
    ///   full table's nexthops egress non-member ports, permanently.
    /// - Dark member interfaces that CARRY ROUTES — a restart cannot
    ///   plug in a cable. Three uncabled shadow ports turned exactly
    ///   this into an infinite kill-respawn loop over a flawless FIB
    ///   (repro 2026-08-13).
    ///
    /// All of those ride `VerifyIncomplete`: reach `Ready`, keep the
    /// want, do NOT steer. Steering stays refused by the LIVE gates —
    /// `steer_permitted` re-reads the authority verdict, how far VPP is
    /// behind the mirror and `blocks_first_steer` on every retry, none of
    /// which consult this verdict's failure reasons — so recovery is the
    /// retry loop noticing conditions changed, not a verdict going stale
    /// in either direction. What the retry does read off the verdict is
    /// only what no live count can say: whether its probes found a
    /// mismatch, and whether it was drawn from enough of the table now
    /// installed to vouch for it (`verify::unvouched`). A verdict taken
    /// before the feed landed fails the second, and is re-run
    /// (`verify::ReverifySchedule`) before the first steer is admitted.
    ///
    /// A dark member that is IDLE — no installed route can egress it,
    /// which is the normal state of a dark port, since the BGP session
    /// that would produce its routes died with the link — blocks
    /// nothing: it shows in the summary and the ports row, and the
    /// verdict is whatever the rest of the outcome earns. Refusing to
    /// steer five live ports over one uncabled one would hold the
    /// whole offload hostage to a port that poses no risk (the
    /// primary's eth5 is the motivating case).
    pub fn event(&self) -> crate::supervisor::Event {
        let blocking_dark = self.outcome.dead_interfaces.iter().any(|d| d.in_use);
        if self.outcome.restart_worthy() {
            crate::supervisor::Event::VerifyFailed
        } else if self.outcome.fib_correct() && self.may_steer && !blocking_dark {
            crate::supervisor::Event::VerifyPassed
        } else {
            crate::supervisor::Event::VerifyIncomplete
        }
    }
}

/// Which convergence step is in flight, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Devices attaching, or attached with the resync not yet planned —
    /// the adoption dump runs here, and an adopted resync deferred until
    /// the fallback settles stays here until its diff is planned.
    ///
    /// A phase of its own because the supervisor counts all of it as
    /// converging, and the socket deadline keys on this field. Without
    /// it an UNSTEERED attach and the adoption's `ip_route_dump` (7 s at
    /// the reference table, streamed) ran under the steady 1.5 s
    /// deadline while the wedge detector allowed 10 s — the socket
    /// vetoing a decision `op_timeout` says belongs to the detector. A
    /// starved host (softirq ~60% during a restart) turned that into an
    /// EAGAIN on the adoption's dump, and the teardown that followed
    /// killed the VPP adoption exists to keep.
    Attach,
    Resync,
    Verify,
}

#[derive(Debug)]
pub enum EngineError {
    /// No transport. Either the API has not answered yet or the previous
    /// connection broke; the loop's job, not an operation's, to decide
    /// what that means.
    NotConnected,
    Transport(TransportError),
    Attach(AttachError),
    /// VPP refused a static neighbour. Fatal to convergence rather than
    /// skippable: every route through that nexthop would install cleanly
    /// and then drop traffic on an unresolved adjacency.
    NeighbourRefused {
        nexthop: IpAddr,
        retval: i32,
    },
    /// A `local-route` attached route could not be installed. Fatal to
    /// the attach rather than skippable: this prefix's delivery is the
    /// declared reason the config steers at all, and dst steering may
    /// be counting on it.
    AttachedRouteFailed {
        prefix: String,
        detail: String,
    },
}

/// Sum the `Count` column of `show errors` rows whose node is
/// `null-node` — VPP's "matched a drop route / nothing to deliver to"
/// counter. The w26 destination profile split its steady rate into
/// tunnel-bound traffic missing a `steer-exempt` (real loss — fixed
/// by exempting) and a floor of traffic undeliverable on any path;
/// the runbook's null-drop section carries the numbers. Column
/// positions only (count, node, reason...), so a reason with spaces
/// parses fine; any line that does not shape up is skipped rather
/// than guessed at.
pub fn parse_null_drops(text: &str) -> u64 {
    text.lines()
        .filter_map(|line| {
            let mut tok = line.split_whitespace();
            let count = tok.next()?.parse::<u64>().ok()?;
            (tok.next()? == "null-node").then_some(count)
        })
        .sum()
}

/// VPP's own neighbour-discovery transmit counters: what its glean
/// nodes and its `arp-reply` node have put on the wire, cumulative since
/// the process started. Metrics only — informational, never a health
/// input (runbook, "Glean and ARP counters").
///
/// Glean is VPP resolving a host inside a `local-route` /
/// `local-route6` attached prefix that it holds no static neighbour
/// for: `ip4-glean` broadcasts an ARP request (sourced from the
/// loopback's address — the attached path has no connected prefix),
/// `ip6-glean` multicasts a neighbour solicitation from the interface's
/// link-local. Both leave through the BVI, flood every member on that
/// VLAN, and bypass the kernel-side `guard` policer entirely.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NeighbourCounters {
    /// `ip4-glean` "ARP requests sent".
    pub arp_requests_sent: u64,
    /// `ip4-glean` "ARP requests throttled" — suppressed by VPP's
    /// per-destination, per-worker 1 ms throttle.
    pub arp_requests_throttled: u64,
    /// `ip6-glean` "neighbor solicitations sent".
    pub ns_sent: u64,
    /// `ip6-glean` "throttled".
    pub ns_throttled: u64,
    /// ARP replies actually transmitted, summed over every interface's
    /// `show ip neighbor-stats` `arp: tx:[reply:N]`. NOT `arp-reply`'s
    /// "ARP replies sent" error row: in v26.06 a request dropped before
    /// its error code is reassigned is booked under that same row, so it
    /// over-counts by every such drop. `None` until that read's tick
    /// has come round, or when it failed or did not parse.
    pub arp_replies_sent: Option<u64>,
}

/// The glean rows of `show errors` (non-verbose, so VPP has already
/// summed each counter across workers). The node is column two and the
/// reason is everything after it, matched exactly or followed by the
/// severity column — the reason strings are v26.06's, from the
/// vendored `ip_neighbor.api.json` counter definitions. Malformed rows
/// are skipped, the null-drop parser's rule.
pub fn parse_glean_counters(text: &str) -> NeighbourCounters {
    let mut c = NeighbourCounters::default();
    for line in text.lines() {
        let mut tok = line.split_whitespace();
        let Some(count) = tok.next().and_then(|t| t.parse::<u64>().ok()) else {
            continue;
        };
        let Some(node) = tok.next() else { continue };
        let reason = tok.collect::<Vec<_>>().join(" ");
        let is = |want: &str| {
            reason == want
                || reason
                    .strip_prefix(want)
                    .is_some_and(|rest| rest.starts_with(' '))
        };
        match node {
            "ip4-glean" if is("ARP requests sent") => c.arp_requests_sent += count,
            "ip4-glean" if is("ARP requests throttled") => c.arp_requests_throttled += count,
            "ip6-glean" if is("neighbor solicitations sent") => c.ns_sent += count,
            "ip6-glean" if is("throttled") => c.ns_throttled += count,
            _ => {}
        }
    }
    c
}

/// Sum the transmitted ARP replies out of `show ip neighbor-stats`,
/// whose per-interface line in v26.06 is
/// `    arp: rx:[reply:N request:N gratuitous:N ] tx:[reply:N ...]`
/// (`format_ip_neighbor_counters`). `None` when no `arp:` line parsed —
/// an answer that is not this shape is unknown, not zero.
pub fn parse_arp_replies_sent(text: &str) -> Option<u64> {
    let mut total = None;
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("arp:") else {
            continue;
        };
        let Some((_, tx)) = rest.split_once("tx:[") else {
            continue;
        };
        let tx = tx.split(']').next().unwrap_or("");
        let reply = tx
            .split_whitespace()
            .find_map(|t| t.strip_prefix("reply:"))
            .and_then(|n| n.parse::<u64>().ok());
        if let Some(n) = reply {
            *total.get_or_insert(0) += n;
        }
    }
    total
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotConnected => write!(f, "binary API is not connected"),
            Self::Transport(e) => write!(f, "{e}"),
            Self::Attach(e) => write!(f, "{e}"),
            Self::NeighbourRefused { nexthop, retval } => write!(
                f,
                "VPP refused the static neighbour for {nexthop} (retval {retval}); \
                 every route through it would blackhole"
            ),
            Self::AttachedRouteFailed { prefix, detail } => write!(
                f,
                "the attached route for local-route {prefix} could not be installed \
                 ({detail}); steered traffic to it would die at null-node"
            ),
        }
    }
}

impl EngineError {
    /// Whether this failure is the binary API connection going away —
    /// a reply that outran the socket deadline, a socket that closed, or
    /// a transport an earlier failure already dropped — rather than VPP
    /// answering and refusing.
    ///
    /// Says nothing about whether VPP is alive: that is the pidfd's word
    /// (death) and the wedge detector's (silence), and the driver module
    /// doc's rule is that a broken socket is a symptom, never the
    /// verdict. So this is what makes a failed convergence step
    /// resumable on the same VPP instead of a teardown.
    ///
    /// Socket I/O only. A malformed frame, a context mismatch on a fresh
    /// connection or a CRC refusal would fail identically after a
    /// reconnect, so those stay ordinary failures.
    pub fn api_lost(&self) -> bool {
        match self {
            Self::NotConnected => true,
            Self::Transport(e) | Self::Attach(AttachError::Transport(e)) => {
                matches!(e, TransportError::Io(_) | TransportError::Connect { .. })
            }
            _ => false,
        }
    }
}

impl From<TransportError> for EngineError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

impl From<AttachError> for EngineError {
    fn from(e: AttachError) -> Self {
        Self::Attach(e)
    }
}

/// Owns the API-side half of the supervised dataplane.
pub struct ConvergenceEngine {
    api_socket: std::path::PathBuf,
    transport: Option<Transport>,
    /// Time spent blocked on VPP's API socket by connections already
    /// dropped, and by connect attempts. See [`Self::api_wait`].
    api_waited: Duration,
    /// Frames VPP sent on connections already dropped. See
    /// [`Self::api_answers`].
    api_answered: u64,

    ports: Vec<PortAttach>,
    /// Locally terminated prefixes VPP delivers itself: an attached
    /// route onto the named port's dot1q subif, kernel neighbours on
    /// the backing bridge mirrored as static neighbours, and the BGP
    /// mirror's view INSIDE each prefix shadowed (skipped at resync
    /// and in deltas). Restart-only config, resolved by the loader
    /// against fast-path's `local-prefix` (`local-prefix6` for a
    /// `local-route6`) for the kernel device. Both families.
    local_routes: Vec<crate::LocalRoute>,
    /// Where each local route's attached route sits in THIS VPP, keyed by
    /// the prefix as sent: the interface VPP acknowledged it on, or
    /// `None` once a send for it failed without an answer VPP can be
    /// trusted on. Absent until attach first sends it; cleared with the
    /// process. What [`Self::rehome_attached_routes`] compares against the
    /// interface the route belongs on now.
    attached_at: std::collections::HashMap<IpPrefix, Option<u32>>,
    /// Local routes on a `vlans all` port whose VLAN the port does not
    /// carry yet, keyed by the prefix as sent: attach had nowhere to put
    /// them. An HA standby's trunks sit outside the kernel bridge until
    /// it takes over, so they carry no VLAN at all then. Installed by
    /// [`Self::rehome_attached_routes`] once a VLAN refresh gives the
    /// VLAN its interface; until then each holds the first steer
    /// ([`SinkCounts::attached_waiting`]). Cleared with the process.
    attached_waiting: HashSet<IpPrefix>,
    /// Mirror prefixes currently suppressed by a `local-route` — kept
    /// as a set so health can report a count that means "routes the
    /// mirror carries that VPP deliberately does not", not a
    /// monotonically growing skip tally. Entries leave when the mirror
    /// withdraws them. Survives reconnects: it describes the mirror,
    /// not the process.
    shadowed: HashSet<IpPrefix>,
    /// The router's own addresses ([`Self::with_self_networks`]), kept
    /// current by [`Self::refresh_self_networks`].
    self_addrs: HashSet<IpAddr>,
    /// The router's connected subnets, one per address.
    self_nets: Vec<packetframe_common::config::Ipv4Prefix>,
    /// The router's connected IPv6 subnets, `(network, length)`, one per
    /// global address ([`Self::with_self_networks_v6`]).
    self_nets6: Vec<(std::net::Ipv6Addr, u8)>,
    /// Why the latest re-read of the router's addresses failed, until one
    /// succeeds: the three sets above are then the last good read's, and
    /// the reason a route via the router is unresolvable says so
    /// ([`Self::why_unresolved`]).
    self_nets_error: Option<String>,
    /// Mirror prefixes left out of VPP as the router's own connected
    /// subnets ([`Self::kernel_delivered_route`]). Kept apart from
    /// `shadowed` (a `local-route` footprint) so each gauge says one
    /// thing.
    kernel_delivered: HashSet<IpPrefix>,
    /// IPv6 mirror prefixes left out of VPP because every next hop is
    /// link-local ([`scope_nexthops`]). Rebuilt by each resync walk and
    /// kept by the deltas, like `kernel_delivered`, so the count is the
    /// mirror's current state rather than a tally.
    link_local_refused: HashSet<IpPrefix>,
    /// The configured `steer-exempt` set, which must cover every
    /// `kernel_delivered` prefix before a first steer
    /// ([`Self::unexempted_local`]).
    steer_exempts: Vec<packetframe_common::config::Ipv4Prefix>,
    /// The `unresolvable-accept6` set as the loop last handed it over
    /// ([`Self::set_unresolvable_accepts6`]): IPv6 routes, matched
    /// exactly, whose unresolvability is acknowledged and so named and
    /// counted apart ([`Self::unresolvable_accepted_named`]). A copy
    /// rather than the handle, so every count and name one status read
    /// takes is judged against the same set.
    unresolvable_accepts6: Vec<packetframe_common::config::Ipv6Prefix>,
    /// The `mss-clamp vlan` set, read afresh on each pass
    /// ([`Self::ensure_mss_clamps`]). `None` until a builder sets it,
    /// which reads as no clamp configured.
    mss_clamps: Option<std::sync::Arc<crate::mss_clamp::MssClamps>>,
    /// Whether the configured clamps are in place, from the last pass
    /// ([`Self::mss_clamp_status`]).
    mss_clamp_status: crate::mss_clamp::ClampStatus,
    /// Whether this VPP connection has had its clamps read once. Until
    /// then a pass reads them even with nothing configured, so a clamp a
    /// previous process left on an adopted VPP is cleared.
    mss_clamps_swept: bool,
    /// Kernel FIB lookups the current walk may still make
    /// ([`Self::kernel_owns`]). Reset to [`FIB_MATCH_BUDGET_RESYNC`] by
    /// each resync and to [`FIB_MATCH_BUDGET_DELTA`] by each delta
    /// batch, so a feed whose every route names the router — the
    /// `next-hop-self` misconfiguration — costs a bounded number of
    /// netlink round trips on the supervision loop, not a million.
    fib_match_budget: usize,
    /// Time the current walk has spent in kernel FIB lookups, against
    /// [`FIB_MATCH_WALL_BUDGET`].
    fib_match_spent: Duration,
    /// Why the current walk stopped asking the kernel, once it has: the
    /// FIB could not be read, or the walk's lookup time is spent. Every
    /// later candidate in the walk is refused with this reason instead of
    /// waiting out the same failure again — on an unanswering
    /// `NETLINK_ROUTE` that was a receive timeout per candidate, up to the
    /// whole count budget, on the supervision loop (review finding).
    fib_match_halted: Option<String>,
    /// Why the kernel did not prove a route via the router its own
    /// ([`Self::kernel_owns`]), per prefix, for the name an unresolvable
    /// route gets ([`Self::unresolvable_named`]): the likeliest lone
    /// unresolvable route on a production feed is one of these, and
    /// "the router's own address" alone does not say which way the kernel
    /// answered. Cleared by each resync, an entry dropped when its route
    /// is withdrawn, and bounded at [`KERNEL_REFUSALS_CAP`].
    kernel_refused: std::collections::HashMap<IpPrefix, String>,
    /// The address the loopback holds; every member is unnumbered to it.
    loopback: packetframe_common::config::Ipv4Prefix,
    /// The loopback's index once created. `None` until the first attach
    /// pass — and reset with the transport, because an index from a VPP
    /// that has since died names nothing.
    loop_index: Option<u32>,
    /// `loopback-address6`: the /128 the loopback must hold, sourcing
    /// VPP's ICMPv6 errors. `None` when unset, which leaves VPP with no
    /// global v6 source.
    loopback6: Option<std::net::Ipv6Addr>,
    /// The address `ensure_loopback_address6` last READ BACK on this
    /// VPP's loopback — the observation behind the status row, never the
    /// configured value. Cleared at the start of every attach pass and
    /// with the process, whose loopback it describes.
    icmp6_source: Option<std::net::Ipv6Addr>,
    /// `(port, sw_if_index)` recorded from a previous run, for adoption.
    recorded_indices: Vec<(String, u32)>,
    attached: Vec<AttachedPort>,
    port_index: PortIndex,

    pending: PendingMap,
    full_pull_progress: bool,
    retry_only: bool,
    ledger: RouteLedger,
    nexthops: NexthopMap,
    /// Where kernel devices lead and which bridge port a MAC is behind
    /// ([`crate::topology`]). [`NoTopology`](crate::topology::NoTopology)
    /// unless bring-up installs the kernel's.
    topology: Box<dyn crate::topology::Topology>,
    /// The last good FDB. Placement consults it; a failed read keeps it.
    fdb: crate::topology::FdbSnapshot,
    /// Why the latest FDB read failed, until one succeeds — health says
    /// placements are running on a stale table, because a spanning-tree
    /// move made while blind would otherwise leave routes on the old
    /// trunk with every surface clean.
    fdb_error: Option<String>,
    /// Why the latest bridge-port VLAN read failed, until one succeeds.
    /// Read separately from the FDB, so a good FDB read says nothing
    /// about it: `vlans all` stops following new VLANs and untagged
    /// changes while it stands, and health says so.
    vlans_error: Option<String>,
    /// What VPP refused at the last placement pass's VLAN follow, if it
    /// refused anything ([`Self::refresh_placement`]).
    reconcile_error: Option<String>,
    /// Old adjacencies of moved neighbours, `(sw_if_index, nexthop)`,
    /// removed only once the routes naming them have been re-programmed
    /// ([`Self::settle_moves`]). Deleting first would leave every route
    /// still on the old subif without an adjacency for as long as the
    /// re-programming takes; kept, the old trunk forwards where it still
    /// can until nothing uses it.
    moved_from: Vec<(u32, IpAddr)>,
    /// Ports declared `vlans all`, whose subifs follow the kernel bridge.
    trunk_ports: Vec<String>,
    /// Static L2FIB entries programmed into bridged VLANs' domains, keyed
    /// `(vid, mac)` → the member subif, with the nexthops that share the
    /// MAC (one router, several addresses): the entry goes only when the
    /// last of them does.
    l2fib: std::collections::HashMap<(u16, [u8; 6]), (u32, std::collections::BTreeSet<IpAddr>)>,
    /// Which `(vid, mac)` entry each bridged nexthop holds a share of.
    l2fib_of: std::collections::HashMap<IpAddr, (u16, [u8; 6])>,
    /// Per BVI'd VLAN, the member interfaces joined to its bridge domain
    /// (not the BVI). Reconciled against what the kernel bridge says the
    /// members carry on every VLAN refresh ([`Self::ensure_bridges`]).
    bd_members: std::collections::BTreeMap<u16, std::collections::BTreeSet<u32>>,
    /// Neighbours moved behind a different bridge port since start.
    placement_moves: u64,
    /// Next hops the delta path just made reach a VPP interface they did
    /// not reach before — for the first time, again after a loss, through
    /// another interface, or (bridge neighbours) behind another port — for
    /// `apply_changes` to hand to [`RouteSource::requeue_via`]: every route
    /// through one was judged against the old answer.
    requeue_nexthops: Vec<IpAddr>,
    /// Static neighbours VPP has ACKNOWLEDGED holding, keyed by
    /// `(sw_if_index, nexthop)` with the MAC as the value.
    ///
    /// The single ledger both neighbour-programming paths consult
    /// before sending, because a re-add of an identical static
    /// neighbour is not a no-op: VPP replaces the entry and walks every
    /// dependent FIB entry — ~1M routes hang off ONE adjacency on this
    /// topology — null-noding traffic through it for the duration.
    /// #146 taught `program_neighbours` to skip via a dump and the
    /// 5.5 s blackhole did not move, because `apply_changes` is a
    /// second path to the same message: the deltas accumulated during
    /// the resync deferral re-added the very neighbour the resync walk
    /// had just left untouched. Two paths, one ledger, one skip.
    ///
    /// Written only on VPP's acknowledgement (in `send_neighbour`) or
    /// from VPP's own dump (in `program_neighbours`); cleared with the
    /// process, because it describes a table that died with it.
    neighbours_installed: std::collections::HashMap<(u32, IpAddr), [u8; 6]>,
    /// Neighbours whose last message reached the socket but whose reply
    /// never came back, so `neighbours_installed` cannot be trusted for
    /// them until VPP is asked again.
    ///
    /// A transport error after the write is genuinely ambiguous — VPP may
    /// have applied the change — and the ledger records only
    /// acknowledgements, so both directions are left describing the wrong
    /// table. They fail in opposite ways and the second is the dangerous
    /// one:
    ///
    /// - An unacknowledged **add** VPP did apply gets sent again on the
    ///   retry, and re-adding an existing static neighbour walks every
    ///   dependent FIB entry: ~1M routes hang off one adjacency here, for
    ///   a measured 5.51 s blackhole (shadow, 2026-08-08).
    /// - An unacknowledged **remove** VPP did apply leaves the ledger
    ///   claiming an adjacency VPP no longer has, and the delta path's
    ///   skip then absorbs the next add of that exact MAC — silently,
    ///   permanently, with every route through it black-holed. Strictly
    ///   worse than a redundant walk.
    ///
    /// Both are settled by asking VPP, so these keys are reconciled
    /// against a fresh `ip_neighbor_dump` before either send path
    /// consults the ledger again. Keyed, not a flag, so the dump corrects
    /// exactly what is in doubt — a wholesale rebuild would drop what the
    /// v4-only dump cannot see.
    neighbours_unacked: std::collections::HashSet<(u32, IpAddr)>,
    /// Owned interfaces this VPP has IPv6 enabled on, with router
    /// advertisements suppressed ([`Self::ensure_ip6`]). Empty and unused
    /// under `V4Only`.
    ///
    /// Written only once VPP has acknowledged both halves, and cleared
    /// with the process — the ip6 state it records died with it — so the
    /// next VPP, and an adopted one, is asked afresh; both halves are
    /// idempotent in VPP, which is what makes asking an adopted VPP
    /// again free of consequence.
    ip6_ready: std::collections::BTreeSet<u32>,
    /// The IPv6 hand-back path ([`crate::handback`]): `Some` under `v6 on`
    /// only. Its VPP interface is deliberately NOT in `port_index`, which
    /// is what keeps its /128s out of adoption's readback, the ledger,
    /// verify and every egress scan.
    handback: Option<crate::handback::Handback>,
    drainer: Drainer,

    /// Whether MCAM rules are diverting traffic right now.
    ///
    /// Not the engine's to decide — the supervisor owns it — but the
    /// engine needs it because the socket timeout must track the liveness
    /// budget in force, and `budget_for` keys on steered.
    steered: bool,

    phase: Option<Phase>,
    last_verify: Option<VerifyOutcome>,
    /// A dump can leave routes in place without a write acknowledgement.
    /// Compare paths on the following convergence verify, across retries.
    verify_readback: bool,
    /// A verify of THIS ledger found VPP disagreeing with it, in either
    /// family ([`VerifyOutcome::any_mismatch`]) — sticky until the ledger
    /// is rebuilt from VPP or from scratch (`begin_resync`,
    /// `discard_ledger`, `on_process_gone`).
    ///
    /// Not read off `last_verify`, which a re-run replaces: an IPv6-only
    /// mismatch does not stop an outgrown IPv4 verdict being re-run, and
    /// a fresh v6 sample can miss the prefix the last one caught — after
    /// which the disproved ledger would be preserved and seeded again,
    /// and the diff would skip exactly the route VPP has wrong (review
    /// finding, PR #333). [`Self::ledger_disproved`].
    disproved: bool,
    /// The most recent FRESH dead-member scan, from whenever the steer
    /// gate last ran one.
    ///
    /// `last_verify`'s `dead_interfaces` is a RECORDING, and verify does
    /// not re-run in steady state — so on a box whose member went dark,
    /// failed verify, then had its cable restored and steered on the
    /// strength of the gate's own fresh scan, the recording still said
    /// the port was down. `port_links` read the link flags from it while
    /// reading `in_use` live, and the pair made a restored port look
    /// like a live blackhole for as long as the process ran (review
    /// finding, PR #231).
    ///
    /// Cleared with `last_verify` on process change: it describes a VPP,
    /// not a box.
    last_dead_scan: Option<Vec<crate::verify::DeadInterface>>,
    /// Unit-test seam for [`Self::dead_members`]: the real scan needs a
    /// live transport, which in-crate unit tests of the steer gate do
    /// not have (the fake VPP lives in the integration-test crate).
    /// `None` — the only production value — means "run the real scan".
    #[cfg(test)]
    pub(crate) test_dead_members: Option<Vec<crate::verify::DeadInterface>>,
    /// The last handshake failure, and whether it can ever succeed.
    ///
    /// `api_ready` returns a bool, which collapses "VPP has not opened
    /// its socket yet" together with "this VPP speaks a different API
    /// than the one we generated against". The second is permanent: the
    /// supervisor would wait out `API_STARTUP_BUDGET` and restart-loop
    /// forever without anything reporting the version skew that makes
    /// every attempt fail. CRC mismatch is meant to be a loud refusal by
    /// construction; a silent retry loop is the opposite.
    last_api_error: Option<String>,
    api_incompatible: bool,

    /// Cumulative null-node drops as VPP last reported them over
    /// `cli_inband "show errors"`. `None` until the first successful
    /// sample and after any trouble — absent rather than 0, like the
    /// freshness gauges, because a gauge that reads 0 while the read
    /// path is broken hides exactly the change it exists to surface.
    /// Metrics only; nothing here feeds a forwarding or supervision
    /// decision.
    null_drops: Option<u64>,
    /// VPP's glean counters from the same `show errors` sample, absent
    /// by the same rule. `arp_replies_sent` inside it is always `None`
    /// here; the accessor fills it from [`Self::arp_replies_sent`].
    /// Metrics only.
    neighbour_counters: Option<NeighbourCounters>,
    /// Transmitted ARP replies from `show ip neighbor-stats`, read on
    /// the OTHER sample ticks (see [`Self::sample_error_counters`]).
    arp_replies_sent: Option<u64>,
    /// Which read the next [`Self::sample_error_counters`] call makes.
    sample_neighbor_stats_next: bool,

    /// Advanced once per verify so each pass samples a different set.
    ///
    /// Counter-derived rather than drawn from the OS, for the reason
    /// [`crate::verify::sample`] takes a seed at all: a failing verify
    /// has to be replayable, and a probe set nobody can reproduce is a
    /// bug report nobody can act on. Varying per pass is what matters —
    /// fixed probes pass forever once installed.
    verify_seed: u64,
}

impl ConvergenceEngine {
    pub fn new(
        api_socket: impl Into<std::path::PathBuf>,
        ports: Vec<PortAttach>,
        members: Vec<String>,
        high_water_routes: u64,
        families: FamilyPolicy,
        loopback: packetframe_common::config::Ipv4Prefix,
    ) -> Self {
        let port_vlans: Vec<(String, Vec<u16>)> = ports
            .iter()
            .map(|p| (p.port.clone(), p.vlans.clone()))
            .collect();
        Self {
            api_socket: api_socket.into(),
            transport: None,
            api_waited: Duration::ZERO,
            api_answered: 0,
            ports,
            local_routes: Vec::new(),
            attached_at: std::collections::HashMap::new(),
            attached_waiting: HashSet::new(),
            shadowed: HashSet::new(),
            self_addrs: HashSet::new(),
            self_nets: Vec::new(),
            self_nets6: Vec::new(),
            self_nets_error: None,
            kernel_delivered: HashSet::new(),
            fib_match_budget: 0,
            fib_match_spent: Duration::ZERO,
            fib_match_halted: None,
            kernel_refused: std::collections::HashMap::new(),
            link_local_refused: HashSet::new(),
            steer_exempts: Vec::new(),
            unresolvable_accepts6: Vec::new(),
            mss_clamps: None,
            mss_clamp_status: Default::default(),
            mss_clamps_swept: false,
            loopback,
            loop_index: None,
            loopback6: None,
            icmp6_source: None,
            recorded_indices: Vec::new(),
            attached: Vec::new(),
            port_index: PortIndex::default(),
            pending: PendingMap::new(),
            full_pull_progress: false,
            retry_only: false,
            ledger: RouteLedger::new(Capacity::new(high_water_routes)),
            nexthops: NexthopMap::new(members).with_port_vlans(port_vlans),
            topology: Box::new(crate::topology::NoTopology),
            fdb: crate::topology::FdbSnapshot::default(),
            fdb_error: None,
            vlans_error: None,
            reconcile_error: None,
            moved_from: Vec::new(),
            trunk_ports: Vec::new(),
            l2fib: std::collections::HashMap::new(),
            l2fib_of: std::collections::HashMap::new(),
            bd_members: std::collections::BTreeMap::new(),
            placement_moves: 0,
            requeue_nexthops: Vec::new(),
            neighbours_installed: std::collections::HashMap::new(),
            neighbours_unacked: std::collections::HashSet::new(),
            ip6_ready: std::collections::BTreeSet::new(),
            handback: None,
            drainer: Drainer::new(DEFAULT_WINDOW).with_families(families),
            steered: false,
            last_api_error: None,
            api_incompatible: false,
            phase: None,
            last_verify: None,
            verify_readback: false,
            disproved: false,
            last_dead_scan: None,
            #[cfg(test)]
            test_dead_members: None,
            null_drops: None,
            neighbour_counters: None,
            arp_replies_sent: None,
            sample_neighbor_stats_next: false,
            verify_seed: 0,
        }
    }

    /// The IPv6 pool's high-water mark ([`Capacity::per_family`]); the v4
    /// mark stays the one [`Self::new`] was given. For bring-up, which
    /// sizes the pools separately; before any route is classified.
    pub fn with_v6_capacity(mut self, high_water_v6: u64) -> Self {
        debug_assert!(
            self.ledger.is_empty(),
            "capacity is set before the ledger fills"
        );
        let v4 = self.ledger.capacity().high_water();
        let nets = self.ledger.ix_nets();
        self.ledger = RouteLedger::new(Capacity::per_family(v4, high_water_v6));
        self.ledger.set_ix_nets(nets);
        self
    }

    /// The exchange LANs: the v4 `prefix` ranges of neigh-snoop's
    /// `ix-mode` bridges, which the loader hands vpp-offload. An
    /// unresolvable IPv4 route whose every next hop sits in one, none of
    /// them heard from yet, waits aside instead of blocking
    /// ([`Self::ix_waiting`]). Empty — no `ix-mode` bridge, or
    /// `unresolvable-ix block` — and every unresolvable route blocks as
    /// before. A reload's change arrives through [`Self::set_ix_nets`].
    pub fn with_ix_nets(mut self, nets: Vec<packetframe_common::config::Ipv4Prefix>) -> Self {
        self.ledger.set_ix_nets(nets);
        self
    }

    /// Seed the port→index map from the state file so an adopted VPP's
    /// existing interfaces are reused rather than duplicated.
    pub fn with_recorded_indices(mut self, known: Vec<(String, u32)>) -> Self {
        self.recorded_indices = known;
        self
    }

    /// Give the engine the IPv6 hand-back path's kernel half. Bring-up
    /// does so under `v6 on` only: a v4-only VPP diverts no IPv6, so it
    /// has nothing to hand back.
    pub fn with_handback(mut self, host: Box<dyn crate::handback::HostSide>) -> Self {
        self.handback = Some(crate::handback::Handback::new(host));
        self
    }

    /// Whether the steering target diverts IPv6 — the hand-back path's
    /// want. See [`crate::handback::Handback::set_wanted`].
    pub fn set_handback_wanted(&mut self, wanted: bool) {
        if let Some(hb) = self.handback.as_mut() {
            hb.set_wanted(wanted);
        }
    }

    /// One pass over the hand-back path: build what is missing, re-check
    /// what is built, and with `sync` bring its /128s to the host's
    /// addresses. Only a transport failure is an error — it drops the
    /// socket like every other; a refusal leaves the path not ready and is
    /// on its status.
    pub fn service_handback(&mut self, sync: bool) -> Result<(), EngineError> {
        self.service_handback_at(sync, std::time::Instant::now())
    }

    /// [`Self::service_handback`] against a given clock: the path's check
    /// and retry cadences are measured on it, so a test can reach the
    /// next check without waiting it out.
    pub fn service_handback_at(
        &mut self,
        sync: bool,
        now: std::time::Instant,
    ) -> Result<(), EngineError> {
        if self.handback.is_none() {
            return Ok(());
        }
        self.arm_timeout();
        let hb = self.handback.as_mut().expect("checked just above");
        match hb.service(self.transport.as_mut(), now, sync) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.disconnect();
                Err(EngineError::Transport(e))
            }
        }
    }

    /// Whether the hand-back path is whole and in sync — the gate on the
    /// IPv6 half of steering. `false` with no path at all.
    pub fn handback_ready(&self) -> bool {
        self.handback
            .as_ref()
            .is_some_and(crate::handback::Handback::ready)
    }

    /// Whether the steering target diverts IPv6 (and so needs the path).
    pub fn handback_wanted(&self) -> bool {
        self.handback
            .as_ref()
            .is_some_and(crate::handback::Handback::wanted)
    }

    /// The path for status: `None` when there is none, or it is neither
    /// wanted nor built.
    pub fn handback_status(&self) -> Option<crate::handback::HandbackStatus> {
        self.handback
            .as_ref()
            .filter(|hb| hb.wanted() || hb.built())
            .map(crate::handback::Handback::status)
    }

    /// Tear the hand-back path down — the module's stop. VPP's half is
    /// asked for only while there is a transport (after the kill there
    /// is none, and it died with the process); the kernel's always.
    pub fn teardown_handback(&mut self) -> Result<(), String> {
        let Some(hb) = self.handback.as_mut() else {
            return Ok(());
        };
        hb.teardown(self.transport.as_mut())
    }

    /// Declare the locally terminated prefixes this engine delivers:
    /// the attached route and the shadowing. Their hosts' neighbours are
    /// placed like any other bridge neighbour — per host, from the FDB —
    /// through [`Self::with_topology`].
    pub fn with_local_routes(mut self, routes: Vec<crate::LocalRoute>) -> Self {
        self.local_routes = routes;
        self
    }

    /// Declare the `mss-clamp vlan` set's handle, which `reconfigure`
    /// publishes into ([`crate::mss_clamp::MssClamps`]).
    pub fn with_mss_clamps(mut self, clamps: std::sync::Arc<crate::mss_clamp::MssClamps>) -> Self {
        self.mss_clamps = Some(clamps);
        self
    }

    /// Whether the configured `mss-clamp vlan` lines are in place in VPP:
    /// the last pass's answer, with any line published since counted as
    /// not yet in place ([`crate::mss_clamp::ClampStatus::with_pending`]).
    pub fn mss_clamp_status(&self) -> crate::mss_clamp::ClampStatus {
        match &self.mss_clamps {
            Some(h) => self.mss_clamp_status.clone().with_pending(&h.get()),
            None => self.mss_clamp_status.clone(),
        }
    }

    /// Put the configured `mss-clamp vlan` lines in place on each VLAN's
    /// L3 interfaces, and take a removed line's clamp off ours
    /// ([`crate::mss_clamp`]). Run at attach and on every VLAN refresh, so
    /// an adopted VPP, a BVI built later, a trunk's new subif and a
    /// reload all converge on the next pass. Reads VPP's clamps back each
    /// time rather than trusting a record: another client can change
    /// them, and a fresh VPP holds none.
    ///
    /// Never fails the pass for a clamp VPP will not take, or a VPP
    /// without the plugin: those are recorded as missing, which holds the
    /// first steer and shows on the status row. Only a broken connection
    /// is an error, as everywhere else.
    fn ensure_mss_clamps(&mut self) -> Result<(), EngineError> {
        use crate::mss_clamp::{self, ClampStatus};
        let configured = self
            .mss_clamps
            .as_ref()
            .map(|h| h.get())
            .unwrap_or_default();
        let owned = self.port_index.indices();
        let Some(t) = self.transport.as_mut() else {
            return Ok(());
        };
        let mut status = ClampStatus {
            configured: configured.iter().map(|c| c.vlan).collect(),
            applied: configured.clone(),
            ..Default::default()
        };
        // Nothing configured, nothing of ours to clear, and this VPP
        // already read once: never touch the plugin, so a VPP without it
        // is no different from before. The first pass on a connection
        // reads regardless — an adopted VPP may hold a clamp a previous
        // process set under a config that has since dropped it.
        if configured.is_empty() && !self.mss_clamp_status.had_any() && self.mss_clamps_swept {
            self.mss_clamp_status = status;
            return Ok(());
        }
        if let Some(why) = t.unavailable(mss_clamp::MESSAGES) {
            status.missing = configured
                .iter()
                .map(|c| (c.vlan, format!("VPP cannot clamp: {why}")))
                .collect();
            self.mss_clamp_status = status;
            self.mss_clamps_swept = true;
            return Ok(());
        }
        let targets: mss_clamp::Targets = configured
            .iter()
            .map(|c| (*c, self.vlan_l3_interfaces(c.vlan)))
            .collect();
        for (c, ifs) in &targets {
            if ifs.is_empty() {
                status
                    .missing
                    .push((c.vlan, "no VPP interface on this VLAN yet".into()));
            }
        }
        let want = mss_clamp::desired(&targets);
        let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
        let held = match mss_clamp::read(t) {
            Ok(h) => h,
            Err(e) => {
                self.disconnect();
                return Err(e.into());
            }
        };
        for (sw_if_index, clamp) in mss_clamp::plan(&want, &held, &owned) {
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            match mss_clamp::set(t, sw_if_index, clamp) {
                Ok(Ok(())) => tracing::info!(
                    sw_if_index,
                    ipv4_mss = clamp.mss4,
                    ipv6_mss = clamp.mss6,
                    on = clamp != mss_clamp::Clamp::OFF,
                    "vpp-offload: TCP MSS clamp set on a VLAN interface"
                ),
                Ok(Err(retval)) if !want.contains_key(&sw_if_index) => {
                    status.not_cleared.push((
                        sw_if_index,
                        format!("interface {sw_if_index} refused the clear (retval {retval})"),
                    ));
                }
                Ok(Err(retval)) => {
                    for (c, ifs) in &targets {
                        if ifs.contains(&sw_if_index) {
                            status.missing.push((
                                c.vlan,
                                format!("interface {sw_if_index} refused it (retval {retval})"),
                            ));
                        }
                    }
                }
                Err(e) => {
                    self.disconnect();
                    return Err(e.into());
                }
            }
        }
        status.missing.sort();
        status.missing.dedup_by_key(|(v, _)| *v);
        if status.missing != self.mss_clamp_status.missing {
            for (vlan, why) in &status.missing {
                tracing::warn!(vlan, reason = %why, "vpp-offload: TCP MSS clamp not in place");
            }
        }
        if status.not_cleared != self.mss_clamp_status.not_cleared {
            for (sw_if_index, why) in &status.not_cleared {
                tracing::warn!(sw_if_index, reason = %why, "vpp-offload: removed TCP MSS clamp still set");
            }
        }
        self.mss_clamp_status = status;
        self.mss_clamps_swept = true;
        Ok(())
    }

    /// The VPP interfaces a VLAN is routed through: its BVI when bridged,
    /// every member's subinterface on it, and the VF of a port that sends
    /// it untagged. A subinterface that is only an L2 member of the
    /// bridge sees no routed traffic, so clamping it too is harmless, and
    /// listing it keeps the answer right whichever way the VLAN is wired.
    fn vlan_l3_interfaces(&self, vlan: u16) -> Vec<u32> {
        use crate::sink::NexthopTarget;
        let mut out = Vec::new();
        if let Some(i) = self.port_index.get(&NexthopTarget::Bvi { vlan }) {
            out.push(i);
        }
        for p in &self.ports {
            if let Some(i) = self.port_index.get(&NexthopTarget::Subif {
                port: p.port.clone(),
                vlan,
            }) {
                out.push(i);
            }
            if self.nexthops.is_untagged(&p.port, vlan) {
                if let Some(i) = self.port_index.get(&NexthopTarget::Vf {
                    port: p.port.clone(),
                }) {
                    out.push(i);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Declare the `vlans all` ports ([`crate::VppOffloadConfig::trunk_ports`]).
    pub fn with_trunk_ports(mut self, ports: Vec<String>) -> Self {
        self.trunk_ports = ports;
        self
    }

    /// The local routes waiting for their VLAN
    /// ([`Self::attached_waiting`]), in config order, one line each.
    pub fn attached_routes_waiting(&self) -> Vec<String> {
        self.local_routes
            .iter()
            .filter(|lr| self.attached_waiting.contains(&lr.prefix.network()))
            .map(|lr| format!("{} on {} vlan {}", lr.prefix, lr.port, lr.vlan))
            .collect()
    }

    /// Declare `loopback-address6`
    /// ([`crate::VppOffloadConfig::loopback_address6`]): every attach pass
    /// puts it on the loopback and reads it back.
    pub fn with_loopback6(mut self, addr: Option<std::net::Ipv6Addr>) -> Self {
        self.loopback6 = addr;
        self
    }

    /// Bring VLAN facts in step with the kernel bridge: every member's
    /// untagged VLANs, a subif on each `vlans all` trunk for every tagged
    /// VLAN it now carries, and the bridge domains' members. Subifs are
    /// add-only: a VLAN removed on the switch leaves an idle subif until
    /// the next restart, which costs nothing — nothing can be placed on a
    /// VLAN the FDB no longer has.
    fn reconcile_vlans(&mut self) -> Result<(), EngineError> {
        // A member that joined the bridge since attach: its VF accepts the
        // bridge's MAC before any plan diverts frames addressed to it.
        self.ensure_accept_macs()?;
        // An unreadable bridge or no loopback yet stops the topology work,
        // not the clamps: a reload's clamp change is applied against the
        // interfaces already known.
        let Some(pv) = self.refresh_untagged() else {
            return self.ensure_mss_clamps();
        };
        let Some(loop_idx) = self.loop_index else {
            return self.ensure_mss_clamps();
        };
        for port in self.trunk_ports.clone() {
            let missing: Vec<u16> = pv
                .tagged(&port)
                .into_iter()
                .filter(|v| {
                    self.port_index
                        .get(&crate::sink::NexthopTarget::Subif {
                            port: port.clone(),
                            vlan: *v,
                        })
                        .is_none()
                })
                .collect();
            if missing.is_empty() {
                continue;
            }
            let Some(p) = self.ports.iter().find(|p| p.port == port).cloned() else {
                continue;
            };
            let Some(parent) = self
                .port_index
                .get(&crate::sink::NexthopTarget::Vf { port: port.clone() })
            else {
                continue;
            };
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            let added = match crate::attach::add_vlan_subifs(t, &p, parent, loop_idx, &missing) {
                Ok(a) => a,
                Err(e) => {
                    if matches!(e, AttachError::Transport(_)) {
                        self.disconnect();
                    }
                    return Err(e.into());
                }
            };
            tracing::info!(port = %port, vlans = ?missing, "trunk carries new VLAN(s); subinterfaces added");
            let vids: Vec<u16> = added.iter().map(|(v, _)| *v).collect();
            for &(vid, idx) in &added {
                self.port_index.insert(port.clone(), Some(vid), idx);
            }
            self.nexthops.add_port_vlans(&port, &vids);
            if let Some(a) = self.attached.iter_mut().find(|a| a.port == port) {
                a.subifs.extend(added);
            }
        }
        // A new bridged VLAN gets its domain and BVI, a domain gains the
        // trunks and untagged ports now carrying it, and a port that
        // stopped carrying it leaves. Sends nothing when nothing changed.
        self.ensure_bridges()?;
        // And a new subif or BVI gets ip6 before any v6 neighbour or route
        // is placed on it — also nothing sent when nothing is new.
        self.ensure_ip6()?;
        // A BVI built just now, or a VLAN that turned untagged or tagged,
        // changes where a local route's attached route belongs. After
        // ip6, which a v6 attached route's new interface needs first.
        self.rehome_attached_routes()?;
        // And the same new interfaces get their VLAN's MSS clamp, as does
        // a clamp a reload added or removed.
        self.ensure_mss_clamps()
    }

    /// Take the members' untagged VLANs from the kernel bridge, and hand
    /// back the snapshot. `None` when it is unreadable — kept, like an
    /// unreadable FDB: nothing is evidence the VLANs changed. Reported
    /// through [`Self::fdb_unreadable`] until a read succeeds.
    fn refresh_untagged(&mut self) -> Option<crate::topology::PortVlans> {
        let pv = match self.topology.port_vlans() {
            Ok(pv) => {
                self.vlans_error = None;
                pv
            }
            Err(e) => {
                if self.vlans_error.is_none() {
                    tracing::warn!(error = %e, "bridge port VLANs unreadable; keeping what we had");
                }
                self.vlans_error = Some(e);
                return None;
            }
        };
        for p in &self.ports {
            self.nexthops
                .set_port_untagged(&p.port, pv.untagged(&p.port));
        }
        Some(pv)
    }

    /// Declare the router's own IPv4 addresses with their prefix
    /// lengths, so the connected subnets its routing daemon redistributes
    /// stay out of VPP ([`Self::kernel_delivered_route`]). The attach-time
    /// read; a topology that reads the kernel's addresses replaces it as
    /// they change ([`Self::refresh_self_networks`]).
    pub fn with_self_networks(
        mut self,
        nets: impl IntoIterator<Item = packetframe_common::config::Ipv4Prefix>,
    ) -> Self {
        for n in nets {
            self.self_addrs.insert(IpAddr::V4(n.addr));
            self.self_nets.push(v4_network(n));
        }
        self
    }

    /// Declare the router's own IPv6 addresses with their prefix lengths —
    /// the v6 half of [`Self::with_self_networks`], for the same reason:
    /// a routing daemon's `redistribute connected` sends the box's own v6
    /// subnets with itself as next hop, and VPP has no adjacency for its
    /// own host.
    ///
    /// Link-local addresses count as the router's own (a v6 route's next
    /// hop is as often the peer-facing link-local as a global address)
    /// but never as a subnet: `fe80::/64` is on every link and is no
    /// routed prefix, so a mirror route inside it is not "connected".
    pub fn with_self_networks_v6(
        mut self,
        nets: impl IntoIterator<Item = (std::net::Ipv6Addr, u8)>,
    ) -> Self {
        for (addr, len) in nets {
            self.self_addrs.insert(IpAddr::V6(addr));
            self.self_nets6.extend(v6_network(addr, len));
        }
        self
    }

    /// Take the router's own addresses from the kernel again
    /// ([`crate::topology::Topology::self_networks`]) and hand back to the
    /// source every route whose judgement they decide, to be judged again
    /// on the delta path. Returns whether they changed.
    ///
    /// Without this the sets were the ones read at attach, for the life of
    /// the process. A subnet addressed afterwards (a new IX LAN on a new
    /// bridge) that the routing daemon redistributes with the router as
    /// next hop fell to shape 3 of [`Self::kernel_delivered_route`], whose
    /// kernel lookup finds the connected route out a bridge VPP can reach
    /// and refuses it. The route read unresolvable until a restart:
    /// `fib-synced` Degraded, every verify incomplete, and the first-steer
    /// gate, which a held steer's retry also passes, refusing.
    ///
    /// Which routes: every route through an address that came or went
    /// (shapes 1 and 3 need every next hop the router's), and every route
    /// inside a subnet that came or went or naming such an address (shapes
    /// 1 and 2), through [`RouteSource::requeue_via`] and
    /// [`RouteSource::requeue_within`]. Nothing about the routes changed,
    /// so the source would never re-announce them. [`Self::apply_changes`]
    /// then judges each with the new sets either way: kernel-delivered
    /// (and withdrawn), or back to resolution and the kernel's word. A
    /// route inside the subnet through a real next hop goes out again
    /// unchanged, one replace each; a router's subnet holds few.
    ///
    /// A failed read keeps the sets in force, since an unreadable table is
    /// not evidence an address went, and is named in the reason a route
    /// via the router is unresolvable until a read succeeds.
    pub fn refresh_self_networks(&mut self, src: &dyn RouteSource) -> bool {
        let Some(changed) = self.reread_self_networks() else {
            return false;
        };
        src.requeue_via(&changed.addrs);
        src.requeue_within(&changed.nets);
        true
    }

    /// The half of [`Self::refresh_self_networks`] that reads and replaces
    /// the sets: what changed, or `None` when nothing did, the topology
    /// does not read addresses, or the read failed. IPv6 only under `v6
    /// on`, as at bring-up.
    fn reread_self_networks(&mut self) -> Option<SelfNetsChange> {
        let read = match self.topology.self_networks()? {
            Ok(read) => {
                if let Some(was) = self.self_nets_error.take() {
                    tracing::info!(was = %was, "the router's own addresses are readable again");
                }
                read
            }
            Err(e) => {
                if self.self_nets_error.is_none() {
                    tracing::warn!(
                        error = %e,
                        "the router's own addresses are unreadable; routes keep being judged \
                         against the last good read"
                    );
                }
                self.self_nets_error = Some(e);
                return None;
            }
        };
        let v6: &[(std::net::Ipv6Addr, u8)] = if self.drainer.families().carries_v6() {
            &read.v6
        } else {
            &[]
        };
        let addrs: HashSet<IpAddr> = read
            .v4
            .iter()
            .map(|n| IpAddr::V4(n.addr))
            .chain(v6.iter().map(|(a, _)| IpAddr::V6(*a)))
            .collect();
        let mut nets: Vec<packetframe_common::config::Ipv4Prefix> =
            read.v4.iter().map(|n| v4_network(*n)).collect();
        nets.sort_unstable_by_key(|n| (u32::from(n.addr), n.prefix_len));
        nets.dedup();
        let mut nets6: Vec<(std::net::Ipv6Addr, u8)> = v6
            .iter()
            .filter_map(|(a, len)| v6_network(*a, *len))
            .collect();
        nets6.sort_unstable();
        nets6.dedup();

        let as_prefixes = |v4: &[packetframe_common::config::Ipv4Prefix],
                           v6: &[(std::net::Ipv6Addr, u8)]|
         -> HashSet<IpPrefix> {
            v4.iter()
                .map(|n| IpPrefix::V4 {
                    addr: n.addr.octets(),
                    prefix_len: n.prefix_len,
                })
                .chain(v6.iter().map(|(a, len)| IpPrefix::V6 {
                    addr: a.octets(),
                    prefix_len: *len,
                }))
                .collect()
        };
        let (old_nets, new_nets) = (
            as_prefixes(&self.self_nets, &self.self_nets6),
            as_prefixes(&nets, &nets6),
        );
        let mut changed_addrs: Vec<IpAddr> = self
            .self_addrs
            .symmetric_difference(&addrs)
            .copied()
            .collect();
        changed_addrs.sort_unstable();
        let mut changed_nets: Vec<IpPrefix> = old_nets
            .symmetric_difference(&new_nets)
            .copied()
            .chain(changed_addrs.iter().map(|a| match *a {
                IpAddr::V4(a) => IpPrefix::V4 {
                    addr: a.octets(),
                    prefix_len: 32,
                },
                IpAddr::V6(a) => IpPrefix::V6 {
                    addr: a.octets(),
                    prefix_len: 128,
                },
            }))
            .collect();
        if changed_nets.is_empty() {
            // Every changed address adds its host prefix, so this is
            // nothing changed at all.
            return None;
        }
        changed_nets.sort_unstable_by_key(|p| crate::sink::PrefixKey::from(*p));
        changed_nets.dedup();
        let added: Vec<String> = addrs
            .difference(&self.self_addrs)
            .map(ToString::to_string)
            .collect();
        let removed: Vec<String> = self
            .self_addrs
            .difference(&addrs)
            .map(ToString::to_string)
            .collect();
        let within: Vec<String> = changed_nets.iter().map(cidr).collect();
        tracing::info!(
            added = ?added,
            removed = ?removed,
            within = ?within,
            "the router's own addresses changed; the routes they decide are judged again"
        );
        self.self_addrs = addrs;
        self.self_nets = nets;
        self.self_nets6 = nets6;
        Some(SelfNetsChange {
            addrs: changed_addrs,
            nets: changed_nets,
        })
    }

    /// The configured `steer-exempt` set. Replaced on every reload, from
    /// the same place steering is retargeted, because the first-steer
    /// gate judges the exemptions the steer about to happen installs.
    pub fn set_steer_exempts(&mut self, exempts: Vec<packetframe_common::config::Ipv4Prefix>) {
        self.steer_exempts = exempts;
    }

    /// The `unresolvable-accept6` set ([`UnresolvableAccepts6`]), as the
    /// loop read it from the module's handle. Classification never reads
    /// it: an accepted route is unresolvable exactly as before, only
    /// named and counted apart.
    pub fn set_unresolvable_accepts6(
        &mut self,
        accepts: Vec<packetframe_common::config::Ipv6Prefix>,
    ) {
        self.unresolvable_accepts6 = accepts;
    }

    /// Whether a route is the router's own business — delivered, or
    /// carried, by the kernel through nothing VPP has — and so left out
    /// of VPP and counted as kernel-delivered rather than unresolvable.
    ///
    /// Three shapes, every one PROVEN from the router's own state, never
    /// inferred from the next hop alone:
    ///
    /// 1. **A connected subnet via the router itself** (#265). A routing
    ///    daemon feeding packetframe over iBGP sends what it originates —
    ///    `redistribute connected` above all — with NEXT_HOP set to its
    ///    own session address. VPP has no adjacency for its own host and
    ///    never will: left in, each such route reads as unresolvable,
    ///    which blocks the first steer by design, and on a production
    ///    feed with a dozen connected subnets steering could never start.
    ///    Every next hop the router's, AND the prefix inside a subnet the
    ///    router is itself addressed on.
    /// 2. **One of the router's own addresses**: a /32 or /128 the kernel
    ///    holds on any device, which its local table delivers ahead of
    ///    anything in main. The shape the subnet test cannot see when the
    ///    address sits on a device with no connected subnet around it (a
    ///    /32 on a dummy or honeypot device). Only when NO next hop reaches
    ///    VPP: a route VPP could install is never withdrawn by this, so
    ///    the reclassification only ever relabels a route that was going
    ///    to be missing from VPP anyway.
    /// 3. **An IPv4 route via the router itself that the kernel carries
    ///    through devices VPP cannot reach** (a static /32 via a tunnel, a
    ///    connected route on a device that is neither a member port nor
    ///    bridged into one) **or delivers itself**. Every next hop the
    ///    router's, AND the kernel's own FIB entry for exactly this prefix
    ///    says so ([`Self::kernel_owns`]).
    ///
    /// Never the next hop alone (the review finding on #265):
    /// `next-hop-self` on the packetframe session puts the router's
    /// address on every TRANSIT route too. Those leave through member
    /// ports in the kernel, so shape 3 refuses them and they stay
    /// unresolvable — loud, blocking the first steer — rather than
    /// reading as the designed state. Anything not proven here stays
    /// unresolvable, and a genuinely unreachable next hop on a VPP port
    /// is none of the three.
    ///
    /// Leaving a prefix out of VPP is only safe while steered traffic for
    /// it never arrives there, so every v4 prefix counted here must be
    /// covered by a `steer-exempt` before a first steer
    /// ([`Self::unexempted_local`]): one gate for all three shapes. The
    /// exemption tripwire (`exempt-drift`) independently names the kernel
    /// paths behind shapes 2 and 3 — the router's own addresses, and
    /// routes out devices VPP does not take — so neither needs a second
    /// report of its own.
    ///
    /// **IPv6** (`v6 on`) takes shapes 1 and 2 only: next hops all the
    /// router's own (global or link-local) and the prefix inside one of
    /// its global v6 subnets, or one of its addresses — whose /128 the
    /// hand-back path returns to the kernel when IPv6 is diverted
    /// ([`crate::handback::router_owned`]: every global address). Such a
    /// route is left out of VPP and withdrawn if installed, exactly as for
    /// v4 — left in, it would read unresolvable forever. It is NOT a
    /// first-steer blocker the way a v4 one is; see
    /// [`Self::unexempted_local`] for why it need not be. Shape 3 is
    /// refused for v6: nothing would keep diverted traffic for such a
    /// prefix off VPP.
    fn kernel_delivered_route(&mut self, prefix: &IpPrefix, nexthops: &[IpAddr]) -> bool {
        if nexthops.is_empty() {
            return false;
        }
        let all_self = nexthops.iter().all(|n| self.self_addrs.contains(n));
        if all_self
            && (self.self_nets.iter().any(|net| v4_covers(net, prefix))
                || self
                    .self_nets6
                    .iter()
                    .any(|(net, len)| v6_covers(*net, *len, prefix)))
        {
            return true;
        }
        if self.own_address(prefix) && self.nexthops.resolve_all(nexthops).is_empty() {
            return true;
        }
        // IPv4 only (review finding). A v6 diversion takes TCP/UDP to the
        // router's MAC whatever the destination, there is no v6
        // `steer-exempt` to keep a prefix's traffic on the kernel, and the
        // hand-back path returns only the router's own /128s — so a v6
        // route the kernel carries elsewhere, left out of VPP, is diverted
        // traffic dropped in VPP. It stays unresolvable, impaired on
        // `fib-v6`, and its name says why ([`Self::why_unresolved`]).
        all_self && matches!(prefix, IpPrefix::V4 { .. }) && self.kernel_owns(prefix)
    }

    /// Whether `prefix` is a host prefix naming one of the router's own
    /// addresses.
    fn own_address(&self, prefix: &IpPrefix) -> bool {
        match *prefix {
            IpPrefix::V4 {
                addr,
                prefix_len: 32,
            } => self
                .self_addrs
                .contains(&IpAddr::V4(std::net::Ipv4Addr::from(addr))),
            IpPrefix::V6 {
                addr,
                prefix_len: 128,
            } => self
                .self_addrs
                .contains(&IpAddr::V6(std::net::Ipv6Addr::from(addr))),
            _ => false,
        }
    }

    /// Whether the kernel's own FIB entry for exactly `prefix` delivers it
    /// locally, or carries it only through devices VPP cannot reach —
    /// shape 3 of [`Self::kernel_delivered_route`]. One lookup, charged to
    /// the walk's budget. A spent budget, an unreadable kernel, an entry
    /// for a different prefix, a drop route, or any hop VPP might take
    /// all answer `false`, which leaves the route unresolvable.
    fn kernel_owns(&mut self, prefix: &IpPrefix) -> bool {
        use crate::topology::FibMatch;
        let refused: String = if let Some(why) = &self.fib_match_halted {
            why.clone()
        } else if self.fib_match_budget == 0 {
            "kernel was not asked (this walk's lookup budget was spent)".into()
        } else {
            self.fib_match_budget -= 1;
            let asked = std::time::Instant::now();
            let answer = self.topology.fib_match(*prefix);
            self.fib_match_spent += asked.elapsed();
            if self.fib_match_spent >= FIB_MATCH_WALL_BUDGET && self.fib_match_halted.is_none() {
                self.fib_match_halted = Some(format!(
                    "kernel was not asked (this walk's {} ms for kernel lookups was spent)",
                    FIB_MATCH_WALL_BUDGET.as_millis()
                ));
            }
            match answer {
                Ok(FibMatch::Local) => {
                    self.kernel_refused.remove(prefix);
                    return true;
                }
                Ok(FibMatch::Unicast { oifs }) if oifs.is_empty() => {
                    "kernel route names no device".into()
                }
                Ok(FibMatch::Unicast { oifs }) => {
                    match oifs.iter().find(|d| !self.vpp_cannot_reach(d)) {
                        None => {
                            self.kernel_refused.remove(prefix);
                            return true;
                        }
                        Some(dev) => format!(
                            "kernel sends it out {dev}, which VPP can reach (transit route under \
                         next-hop-self?)"
                        ),
                    }
                }
                Ok(FibMatch::Other) => "kernel route drops it".into(),
                Ok(FibMatch::NotExact) => "no exact kernel route".into(),
                // The first failure ends the walk's lookups: a facility
                // that did not answer once is not asked again for every
                // remaining candidate.
                Err(e) => {
                    tracing::warn!(
                        prefix = ?prefix,
                        error = %e,
                        "kernel FIB lookup failed; routes via the router stay unresolvable for \
                         the rest of this walk"
                    );
                    self.fib_match_halted = Some(format!(
                        "kernel FIB unreadable ({e}); not asked again this walk"
                    ));
                    format!("kernel route unreadable ({e})")
                }
            }
        };
        if self.kernel_refused.len() < KERNEL_REFUSALS_CAP
            || self.kernel_refused.contains_key(prefix)
        {
            self.kernel_refused.insert(*prefix, refused);
        }
        false
    }

    /// Whether VPP provably has no way out through kernel device `dev`:
    /// not a member port, not a VLAN of one, not a bridge a member port
    /// is enslaved to nor a VLAN of such a bridge, not a `local-route`
    /// device. An unreadable classification is not proof.
    fn vpp_cannot_reach(&self, dev: &str) -> bool {
        let member = |d: &str| self.ports.iter().any(|p| p.port == d);
        let member_under = |bridge: &str| {
            self.ports
                .iter()
                .any(|p| self.topology.master_of(&p.port).as_deref() == Some(bridge))
        };
        if member(dev) || self.local_routes.iter().any(|l| l.kernel_dev == dev) {
            return false;
        }
        match self.topology.classify(dev) {
            Ok(Some(crate::topology::DevKind::Plain)) => true,
            Ok(Some(crate::topology::DevKind::PortVlan { port, .. })) => !member(&port),
            Ok(Some(crate::topology::DevKind::BridgeVlan { bridge, .. })) => !member_under(&bridge),
            // A bridge shape placement cannot use: reachable if any
            // member port is enslaved to it.
            Ok(None) => !member_under(dev),
            Err(_) => false,
        }
    }

    /// How many mirror prefixes are the router's own business
    /// ([`Self::kernel_delivered_route`]) and so are left out of VPP.
    pub fn kernel_delivered_routes(&self) -> u64 {
        self.kernel_delivered.len() as u64
    }

    /// Up to [`NAMED_UNRESOLVABLE`] of one family's unresolvable routes
    /// (`v6`, or v4), each as `"<prefix> via <nexthop> [dev <device>]
    /// (<why>)"` — the device the neighbour source reported, when it
    /// reported one — then `"+K more"` when the count is larger. Empty
    /// when nothing is unresolvable.
    ///
    /// For IPv6, only the routes no `unresolvable-accept6` names: the
    /// accepted ones are [`Self::unresolvable_accepted_named`], so a
    /// surface listing what degrades it never lists what does not, and an
    /// accepted route never takes one of the few name slots from a route
    /// that is news. `+K more` counts the unaccepted only.
    ///
    /// The names the count never had: `unresolvable=1` on its own sent an
    /// operator through `vppctl show ip fib` and the fast-path dump for
    /// rounds, and the fast-path dump cannot even show it — a route whose
    /// next hop the kernel HAS resolved, on a device VPP does not own, is
    /// resolved there and unresolvable here. Same pattern as the unplaced
    /// neighbours ([`Self::unplaced_neighbours`]): bounded, and read off
    /// state already held — the ledger's per-prefix detail and the
    /// mapping's own reasons ([`NexthopMap::why_unresolved`]), so a name
    /// cannot describe a different decision from the one that was made.
    pub fn unresolvable_named(&self, v6: bool) -> Vec<String> {
        let accepted = if v6 {
            self.accepted_unresolvable()
        } else {
            Vec::new()
        };
        let waiting = if v6 { 0 } else { self.ix_waiting_routes() };
        let total = if v6 {
            self.ledger.v6_counts().unresolvable
        } else {
            self.ledger.counts().unresolvable
        }
        .saturating_sub(accepted.len() as u64)
        .saturating_sub(waiting);
        if total == 0 {
            return Vec::new();
        }
        // Over-asked by the accepted count, which are then skipped: of the
        // first N + k entries at most k are accepted, so the first N
        // unaccepted ones are among them.
        let mut candidates: Vec<(IpPrefix, Vec<IpAddr>)> = self
            .ledger
            .unresolvable_detail(v6, NAMED_UNRESOLVABLE + accepted.len())
            .into_iter()
            .filter(|(prefix, _)| !accepted.contains(prefix))
            .collect();
        // For IPv4, the exchange routes are filed apart from that detail
        // (so waiting ones never use up its cap); the ones that block are
        // named from there, in the same key order.
        if !v6 {
            let blocking = self.ix_blocking_nexthops();
            candidates.extend(
                self.ledger
                    .ix_entries()
                    .filter(|(_, nhs)| match &blocking {
                        None => true,
                        Some(b) => nhs.iter().any(|nh| b.contains(nh)),
                    })
                    .take(NAMED_UNRESOLVABLE)
                    .map(|(p, nhs)| (p, nhs.to_vec())),
            );
            candidates.sort_by_key(|(p, _)| crate::sink::PrefixKey::from(*p));
        }
        let mut out: Vec<String> = candidates
            .into_iter()
            .take(NAMED_UNRESOLVABLE)
            .map(|(prefix, nhs)| self.unresolvable_name(&prefix, &nhs))
            .collect();
        let named = out.len() as u64;
        if total > named {
            out.push(format!("+{} more", total - named));
        }
        out
    }

    /// The IPv6 routes an `unresolvable-accept6` names that are
    /// unresolvable now, in config order, each named as
    /// [`Self::unresolvable_named`] names one — the reason included, so a
    /// route accepted for one reason that is now unresolvable for another
    /// says so. Not capped: there is one at most per accept line. A route
    /// past the ledger's detail cap is named by its prefix alone.
    pub fn unresolvable_accepted_named(&self) -> Vec<String> {
        self.accepted_unresolvable()
            .iter()
            .map(|p| match self.ledger.unresolvable_nexthops(*p) {
                Some(nhs) => self.unresolvable_name(p, nhs),
                None => cidr(p),
            })
            .collect()
    }

    /// IPv6's ledger state as the `fib-v6` row reads it, for a verify
    /// summary rendered now ([`crate::verify::V6Ledger`]). `None` unless
    /// VPP carries IPv6.
    pub fn v6_ledger(&self) -> Option<crate::verify::V6Ledger> {
        let v6 = self.counts().v6?;
        Some(crate::verify::V6Ledger {
            unresolvable: v6.unresolvable,
            withheld: v6.withheld,
            named: self.unresolvable_named(true),
            accepted: self.unresolvable_accepted_named(),
        })
    }

    /// The `unresolvable-accept6` prefixes that name no unresolvable
    /// route right now, `addr/len`, in config order: the route resolved,
    /// or is not in the table. Empty unless VPP carries IPv6.
    pub fn unresolvable_accepts_unmatched(&self) -> Vec<String> {
        if !self.drainer.families().carries_v6() {
            return Vec::new();
        }
        self.unresolvable_accepts6
            .iter()
            .filter(|a| !self.is_unresolvable(accept_key(a)))
            .map(|a| format!("{}/{}", a.addr, a.prefix_len))
            .collect()
    }

    /// The ledger prefixes of the accepted unresolvable routes, in config
    /// order: every `unresolvable-accept6` whose prefix is EXACTLY an
    /// unresolvable IPv6 route ([`UnresolvableAccepts6`] says why exact).
    /// A lookup per accept line, never a walk of the table. Empty unless
    /// VPP carries IPv6. Validation refuses a duplicate line, so no route
    /// is counted twice.
    fn accepted_unresolvable(&self) -> Vec<IpPrefix> {
        if !self.drainer.families().carries_v6() {
            return Vec::new();
        }
        self.unresolvable_accepts6
            .iter()
            .map(accept_key)
            .filter(|p| self.is_unresolvable(*p))
            .collect()
    }

    fn is_unresolvable(&self, p: IpPrefix) -> bool {
        self.ledger.state_of(p)
            == Some(crate::sink::RouteState::NotInstalled(
                crate::sink::NotInstalled::Unresolvable,
            ))
    }

    /// One unresolvable route's name: `"<prefix> via <nexthop> [dev
    /// <device>] (<why>)"`, the first few paths of an ECMP set.
    fn unresolvable_name(&self, prefix: &IpPrefix, nhs: &[IpAddr]) -> String {
        if nhs.is_empty() {
            return format!("{} (no next hop)", cidr(prefix));
        }
        // An ECMP set is named by its first few paths: the reason is
        // usually shared, and a line per path would bury the other
        // prefixes.
        const PATHS_NAMED: usize = 3;
        let mut paths: Vec<String> = nhs
            .iter()
            .take(PATHS_NAMED)
            .map(|nh| match self.nexthops.device_of(nh) {
                Some(dev) => format!("{nh} dev {dev} ({})", self.why_unresolved(prefix, nh)),
                None => format!("{nh} ({})", self.why_unresolved(prefix, nh)),
            })
            .collect();
        if nhs.len() > PATHS_NAMED {
            paths.push(format!("+{} more path(s)", nhs.len() - PATHS_NAMED));
        }
        format!("{} via {}", cidr(prefix), paths.join(", "))
    }

    /// Why one next hop does not reach VPP. The engine's own refusals
    /// come first — the router's own address, a link-local or uncarried
    /// address never admitted as a neighbour
    /// ([`Self::carries_neighbour`]) — then the mapping's.
    fn why_unresolved(&self, prefix: &IpPrefix, nh: &IpAddr) -> String {
        // The subnets these judgements read may be stale, and a route via
        // the router reads unresolvable exactly when a subnet it sits in
        // is unknown.
        let stale = self.self_nets_error.as_ref().map_or(String::new(), |e| {
            format!("; router addresses unreadable ({e})")
        });
        if self.self_addrs.contains(nh) && matches!(prefix, IpPrefix::V6 { .. }) {
            return format!(
                "router's own address, no VPP adjacency; in no router subnet, and IPv6 has no \
                 steer-exempt{stale}"
            );
        }
        if self.self_addrs.contains(nh) {
            // Which way the kernel answered, when it was asked: a route via
            // the router is kernel-delivered only on the kernel's word
            // ([`Self::kernel_delivered_route`]), so its absence is the
            // reason.
            return format!(
                "router's own address, no VPP adjacency; {}{stale}",
                self.kernel_refused
                    .get(prefix)
                    .map_or("in no router subnet", String::as_str)
            );
        }
        if is_link_local(nh) {
            return "link-local; the feed carries no interface".into();
        }
        if !self.drainer.families().carries_address(*nh) {
            return "IPv6 next hop under v6 off".into();
        }
        self.nexthops.why_unresolved(nh)
    }

    /// The kernel-delivered prefixes no `steer-exempt` covers, sorted.
    ///
    /// Leaving a connected subnet out of VPP is only safe while steered
    /// traffic for it never arrives there: a diverted packet whose route
    /// is absent follows a less-specific one out of the box. The
    /// exemption tripwire reports such paths, but asynchronously and
    /// without refusing anything, so these block a first steer through
    /// [`SinkCounts::unexempted_local`] (review finding).
    ///
    /// **Only IPv4**, and not merely because `steer-exempt` (an MCAM
    /// exemption) is v4-only. The v4 gate exists because v4 steering
    /// diverts by destination PREFIX and a v4 table always has somewhere
    /// less specific to send a packet — a steered packet for a connected
    /// subnet VPP lacks follows a covering route, up to the default, OUT
    /// of the box: a silent misroute. Neither half holds for v6:
    ///
    /// - Phase A diverts IPv6 by ethertype, destination MAC and ingress
    ///   VLAN — traffic addressed to the router's MAC — never
    ///   by destination prefix, so there is no prefix set for an
    ///   exemption to carve a hole in. What that slice owes instead is
    ///   that VPP never routes to a destination only the kernel can
    ///   deliver.
    /// - For a v6 kernel-delivered prefix VPP holds no route, and there
    ///   is no v6 default to fall through to: this box carries no v6
    ///   default route, so neither does the mirror nor VPP. A packet for
    ///   one reaching VPP is dropped — the answer the kernel itself gives
    ///   any v6 destination absent from its table — never carried out of
    ///   the box. (A less-specific route the mirror does carry would be
    ///   followed, as in v4; that is a property of the table, visible in
    ///   it, and the same on the eBPF tier.)
    ///
    /// At rung 0 nothing v6 is steered at all, so none of this is
    /// reachable yet; it is recorded here because this is where the v4
    /// gate is, and the v6 one must not be assumed to exist.
    pub fn unexempted_local(&self) -> Vec<IpPrefix> {
        let mut out: Vec<IpPrefix> = self
            .kernel_delivered
            .iter()
            .filter(|p| matches!(p, IpPrefix::V4 { .. }))
            .filter(|p| !self.steer_exempts.iter().any(|e| v4_covers(e, p)))
            .copied()
            .collect();
        out.sort_by_key(|p| match p {
            IpPrefix::V4 { addr, prefix_len } => (*addr, *prefix_len),
            IpPrefix::V6 { .. } => ([0; 4], 0),
        });
        out
    }

    /// The unresolvable IPv4 routes that wait aside on exchange members
    /// instead of blocking, and the next hops they wait on.
    ///
    /// A route waits when all of these hold:
    ///
    /// - every next hop lies in an exchange LAN ([`Self::with_ix_nets`]),
    ///   so the ledger files it in its [`crate::sink::IxIndex`];
    /// - none of them has been heard: no neighbour reported, a bridge
    ///   neighbour the FDB has not placed yet, or one that resolves now
    ///   ([`crate::sink::NexthopMap::not_yet_heard`]), and none is the
    ///   router's own address. One next hop that IS known and still maps
    ///   to nothing VPP owns (not a VPP port, a VLAN not declared) is a
    ///   mapping fault, and every route naming it blocks as before;
    /// - VPP holds an installed IPv4 default route (`fallback-default`, or
    ///   a learned one). That is what carries the route's steered traffic
    ///   while it waits: out of the box toward the default's next hop,
    ///   never dropped in VPP. Without it nothing waits.
    ///
    /// At an exchange PacketFrame never asks for a member's address, so a
    /// member is heard when it speaks (neigh-snoop learns its ARP or ND).
    /// After a reboot that took up to half an hour for the last of a route
    /// server's next hops, and every first steer waited on it. Once
    /// steered, a member going quiet has always left its routes in this
    /// state; waiting aside makes the first steer accept what the steered
    /// VPP already does. A waiting route joins VPP the moment its next hop
    /// is heard, through the same hand-back every late neighbour takes.
    pub fn ix_waiting(&self) -> IxWaiting {
        let Some(blocking) = self.ix_blocking_nexthops() else {
            return IxWaiting::default();
        };
        // Counted over the routes that wait, never over every indexed one:
        // a next hop shared with a route that blocks must not be reported
        // for it.
        let (routes, mut nexthops) = if blocking.is_empty() {
            (
                self.ledger.ix_routes(),
                self.ledger.ix_nexthops().collect::<Vec<_>>(),
            )
        } else {
            let mut by: std::collections::BTreeMap<IpAddr, u64> = std::collections::BTreeMap::new();
            let mut routes = 0u64;
            for (_, nhs) in self.ledger.ix_entries() {
                if nhs.iter().any(|nh| blocking.contains(nh)) {
                    continue;
                }
                routes += 1;
                for nh in nhs {
                    *by.entry(*nh).or_default() += 1;
                }
            }
            (routes, by.into_iter().collect())
        };
        nexthops.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        IxWaiting { routes, nexthops }
    }

    /// Replace the exchange LANs ([`Self::with_ix_nets`]) under a running
    /// engine: a reload that changed an `ix-mode` bridge's `prefix` lines.
    /// The ledger re-files what it holds ([`RouteLedger::set_ix_nets`]),
    /// so a removed range blocks again at once. Returns whether they
    /// changed.
    pub fn set_ix_nets(&mut self, nets: Vec<packetframe_common::config::Ipv4Prefix>) -> bool {
        let before = self.ledger.ix_nets();
        if !self.ledger.set_ix_nets(nets) {
            return false;
        }
        tracing::info!(
            before = ?before,
            now = ?self.ledger.ix_nets(),
            "the exchange LANs changed: unresolvable routes are filed again under them"
        );
        true
    }

    /// Up to [`NAMED_UNRESOLVABLE`] of the next hops waiting routes wait
    /// on, most routes first, each `"<nexthop> (<n> route(s))"`, then
    /// `"+K more"` next hops. Empty when nothing waits.
    pub fn ix_waiting_named(&self) -> Vec<String> {
        let w = self.ix_waiting();
        let mut out: Vec<String> = w
            .nexthops
            .iter()
            .take(NAMED_UNRESOLVABLE)
            .map(|(nh, n)| format!("{nh} ({n} route{})", if *n == 1 { "" } else { "s" }))
            .collect();
        if w.nexthops.len() > NAMED_UNRESOLVABLE {
            out.push(format!(
                "+{} more next hop(s)",
                w.nexthops.len() - NAMED_UNRESOLVABLE
            ));
        }
        out
    }

    /// The indexed exchange next hops that are known and still map to
    /// nothing VPP owns: every route naming one blocks. `None` when no
    /// route may wait at all — none indexed, or no installed default.
    fn ix_blocking_nexthops(&self) -> Option<Vec<IpAddr>> {
        if self.ledger.ix_routes() == 0 {
            return None;
        }
        let default = IpPrefix::V4 {
            addr: [0; 4],
            prefix_len: 0,
        };
        if self.ledger.state_of(default) != Some(crate::sink::RouteState::Installed) {
            return None;
        }
        Some(
            self.ledger
                .ix_nexthops()
                .map(|(nh, _)| nh)
                .filter(|nh| !self.ix_unheard(nh))
                .collect(),
        )
    }

    /// How many routes wait ([`Self::ix_waiting`]), without naming them.
    /// A pass over the distinct next hops, plus one over the indexed
    /// routes only when a known next hop blocks some of them.
    fn ix_waiting_routes(&self) -> u64 {
        match self.ix_blocking_nexthops() {
            Some(blocking) => self.ix_waiting_routes_given(&blocking),
            None => 0,
        }
    }

    fn ix_waiting_routes_given(&self, blocking: &[IpAddr]) -> u64 {
        if blocking.is_empty() {
            return self.ledger.ix_routes();
        }
        self.ledger
            .ix_entries()
            .filter(|(_, nhs)| !nhs.iter().any(|nh| blocking.contains(nh)))
            .count() as u64
    }

    /// Whether an exchange next hop has yet to be heard
    /// ([`crate::sink::NexthopMap::not_yet_heard`]). The router's own
    /// address on the LAN is never waited for: a route through it is the
    /// kernel-delivered classification's to judge.
    fn ix_unheard(&self, nh: &IpAddr) -> bool {
        !self.self_addrs.contains(nh) && self.nexthops.not_yet_heard(nh)
    }

    /// Install the kernel view placement reads ([`crate::topology`]).
    pub fn with_topology(mut self, topology: Box<dyn crate::topology::Topology>) -> Self {
        self.topology = topology;
        self
    }

    /// Whether `nh`'s neighbour belongs in VPP at all
    /// ([`FamilyPolicy::carries_address`]).
    ///
    /// Asked at the two doors neighbours enter by — the full walk
    /// ([`Self::carried_neighbours`]) and the delta batch
    /// ([`Self::apply_changes`]) — so nothing downstream ever sees one it
    /// should not program. That makes every downstream agree without
    /// each needing its own check: a neighbour never let in is never
    /// mapped to a device, so no route resolves through it and
    /// [`NexthopMap::resolve`] answers `None`; never placed, so it never
    /// holds an L2FIB share; never sent, so the acknowledged ledger never
    /// claims it, and neither `settle_moves` nor the unacked
    /// reconciliation has anything of its family to act on.
    ///
    /// Filtered where it enters rather than where it is sent because
    /// "sent" is five places (the resync walk, deltas, placement moves,
    /// same-port refreshes, L2FIB sync) and a filter at five places is
    /// how one of them comes to disagree.
    ///
    /// Dropping v6 under `V4Only` costs no v4 route its next hop, because
    /// no v4 route names a v6 one: the BGP listener's OPEN does not offer
    /// Extended Next Hop Encoding (RFC 8950's capability 5), so a
    /// compliant peer cannot send it v4 NLRI with a v6 next hop. If one
    /// ever arrived anyway — a BMP emitter whose own sessions use it —
    /// the route classifies **unresolvable**, which blocks a first steer
    /// and shows in health: loud, never a route installed through an
    /// adjacency nobody programmed.
    ///
    /// **Link-local neighbours are never admitted**, under any policy.
    /// A link-local address is scoped to its link, and the same `fe80::`
    /// address legitimately exists on several (IX and transit LANs reuse
    /// them freely) — but the feed keys neighbours by address alone
    /// (`RouteFeed`, and upstream of it the fast path's own resolver and
    /// programmer), and a route's next hop carries no interface. One
    /// link's neighbour overwrites another's, and a route through it
    /// would install on whichever interface won, with verify none the
    /// wiser (it checks the interface is owned, not that it is the right
    /// one). Refused, a v6 route through one is counted
    /// ([`scope_nexthops`]); a v4 route through one (RFC 8950) reads
    /// unresolvable, exactly as it does under `V4Only`.
    fn carries_neighbour(&self, nh: IpAddr) -> bool {
        self.drainer.families().carries_address(nh) && !is_link_local(&nh)
    }

    /// The source's neighbours, less the families VPP does not carry.
    /// The only reader of [`RouteSource::for_each_neighbour`] — see
    /// [`Self::carries_neighbour`] for why there must be one.
    ///
    /// Under [`FamilyPolicy::V4Only`] this drops every IPv6 neighbour:
    /// an IX LAN carries several hundred, none of which can serve a route
    /// in a VPP that holds no v6 routes and can be steered no v6 packet.
    /// Programmed anyway, each resync re-added all of them blind — the
    /// neighbour dump asks only about carried families, so the "VPP
    /// already holds it" skip never saw them — and every add takes the
    /// worker barrier for a dependent-FIB walk. A `detach --keep-vpp`
    /// restart over a steered, adopted VPP lost 15% of probes for about
    /// two minutes while VPP still held its old, complete FIB.
    fn carried_neighbours(&self, src: &dyn RouteSource) -> Vec<(IpAddr, String, [u8; 6])> {
        let mut out = Vec::new();
        src.for_each_neighbour(&mut |nh, dev, mac| {
            if self.carries_neighbour(nh) {
                out.push((nh, dev.to_string(), mac));
            }
        });
        out
    }

    /// Classify `dev` on first sight. A failed read is NOT cached: the
    /// device stays unclassified, and the next sighting — every placement
    /// refresh walks the neighbours — asks again.
    fn classify(&mut self, dev: &str) {
        if self.nexthops.classified(dev) {
            return;
        }
        match self.topology.classify(dev) {
            Ok(kind) => self.nexthops.set_kind(dev, kind),
            Err(e) => {
                tracing::debug!(device = %dev, error = %e, "device classification unreadable; will retry")
            }
        }
    }

    /// Take the latest FDB. A failed read keeps the last snapshot — an
    /// unreadable kernel is not evidence anything moved — and is kept as
    /// [`Self::fdb_unreadable`] until a read succeeds.
    fn read_fdb(&mut self) {
        match self.topology.fdb() {
            Ok(fdb) => {
                self.fdb = fdb;
                self.fdb_error = None;
            }
            Err(e) => {
                if self.fdb_error.is_none() {
                    tracing::warn!(error = %e, "bridge FDB unreadable; placements hold at the last good read");
                }
                self.fdb_error = Some(e);
            }
        }
    }

    /// Why the bridge tables — the FDB, or the port VLANs — cannot be
    /// read right now, if they cannot; or why VPP refused following them
    /// at the last pass.
    pub fn fdb_unreadable(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(f) = &self.fdb_error {
            parts.push(f.clone());
        }
        if let Some(v) = &self.vlans_error {
            parts.push(format!("port VLANs: {v}"));
        }
        if let Some(r) = &self.reconcile_error {
            parts.push(format!(
                "VPP refused following the bridge (retried each pass): {r}"
            ));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// Have each member's VF accept every MAC frames to the router arrive
    /// with on it ([`Topology::receive_macs`]: the bridge's, and its VLANs'
    /// L3 devices'), for a port that joined the bridge or gained a VLAN
    /// since attach. The same set the steering plans rules for, so a plan
    /// [`Self::vpp_holds`] admits never diverts a frame the VF punts. Each
    /// is recorded on the port so every later attach (a respawned VPP)
    /// adds it too. A MAC already held, or the port's own, sends nothing;
    /// a port without a VF yet, or whose MACs cannot be read, waits.
    ///
    /// [`Topology::receive_macs`]: crate::topology::Topology::receive_macs
    fn ensure_accept_macs(&mut self) -> Result<(), EngineError> {
        for i in 0..self.ports.len() {
            let port = self.ports[i].port.clone();
            let Some(macs) = self.topology.receive_macs(&port) else {
                continue;
            };
            let Some(vf) = self
                .port_index
                .get(&crate::sink::NexthopTarget::Vf { port: port.clone() })
            else {
                continue;
            };
            for mac in macs {
                if mac == self.ports[i].pf_mac || self.ports[i].accept_macs.contains(&mac) {
                    continue;
                }
                let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
                if let Err(e) = crate::attach::add_accept_mac(t, &port, vf, mac) {
                    if matches!(e, AttachError::Transport(_)) {
                        self.disconnect();
                    }
                    return Err(e.into());
                }
                self.ports[i].accept_macs.push(mac);
                tracing::info!(
                    port = %port,
                    mac = %crate::attach::hex_mac(&mac),
                    "member receives frames to the router at a new MAC (it joined the bridge, \
                     or carries a new VLAN); its VF now accepts it as a secondary address, \
                     before any steering diverts frames addressed to it"
                );
            }
        }
        Ok(())
    }

    /// Whether VPP can take what a plan for `port` diverts: its VF accepts
    /// every receive MAC (its own, or one added as a secondary), and each
    /// of `vlans` (its `v6-divert` VLANs) has its subinterface with IPv6
    /// enabled, and its BVI too when the VLAN is bridged: a frame diverted
    /// to an interface without ip6 is dropped. `Err` says what is missing.
    pub fn vpp_holds(&self, port: &str, macs: &[[u8; 6]], vlans: &[u16]) -> Result<(), String> {
        if self.transport.is_none() {
            return Err("VPP is not connected".into());
        }
        let Some(p) = self.ports.iter().find(|p| p.port == port) else {
            return Ok(());
        };
        if let Some(mac) = macs
            .iter()
            .find(|m| **m != p.pf_mac && !p.accept_macs.contains(m))
        {
            return Err(format!(
                "{port}'s VF does not accept {} yet",
                crate::attach::hex_mac(mac)
            ));
        }
        if let Some(v) = vlans.iter().find(|v| {
            self.port_index
                .get(&crate::sink::NexthopTarget::Subif {
                    port: port.to_string(),
                    vlan: **v,
                })
                .is_none()
        }) {
            return Err(format!("VPP has no subinterface for {port} vlan {v} yet"));
        }
        if self.drainer.families().carries_v6() {
            for v in vlans {
                let sub = self.port_index.get(&crate::sink::NexthopTarget::Subif {
                    port: port.to_string(),
                    vlan: *v,
                });
                let bridged = sub.is_some_and(|s| {
                    self.bd_members
                        .get(v)
                        .is_some_and(|members| members.contains(&s))
                });
                let bvi = self
                    .port_index
                    .bvis()
                    .find(|(vid, _)| vid == v)
                    .map(|(_, i)| i)
                    .filter(|_| bridged);
                for idx in sub.into_iter().chain(bvi) {
                    if !self.ip6_ready.contains(&idx) {
                        return Err(format!(
                            "IPv6 is not enabled yet on the interface {port} vlan {v} is \
                             received on (index {idx})"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Where the FDB puts `(dev, mac)`, for a `BridgeVlan` device — or
    /// `nh`'s existing placement on the same bridge and VLAN when the FDB
    /// has no entry (aged out, flushed by a spanning-tree change): the
    /// last known port.
    ///
    /// `reread` takes the latest FDB on a miss, for the delta path, where
    /// a neighbour can be learned between refreshes. Cheap: the live
    /// topology serves a snapshot its own thread keeps fresh.
    fn placement_for(
        &mut self,
        nh: IpAddr,
        dev: &str,
        mac: [u8; 6],
        reread: bool,
    ) -> Option<crate::sink::Placement> {
        let Some(crate::topology::DevKind::BridgeVlan { bridge, vid }) =
            self.nexthops.kind(dev).cloned()
        else {
            return None;
        };
        let at = |port: &str| crate::sink::Placement {
            bridge: bridge.clone(),
            vid,
            port: port.to_string(),
        };
        if let Some(p) = self.fdb.port_of(&bridge, vid, mac) {
            return Some(at(p));
        }
        if reread {
            self.read_fdb();
            if let Some(p) = self.fdb.port_of(&bridge, vid, mac) {
                return Some(at(p));
            }
        }
        self.nexthops.placement_on(&nh, &bridge, vid).map(at)
    }

    /// Follow neighbours that moved behind a different bridge port.
    ///
    /// Takes the latest FDB and bridge-port VLANs ([`Self::reconcile_vlans`])
    /// and re-places every `BridgeVlan` neighbour: the adjacency is added
    /// on the new port's interface, every route through the neighbour is
    /// handed back to the source for re-programming — its VPP paths name
    /// the old interface, and nothing about the route itself changed, so
    /// nothing else would move them — and the old adjacency is removed by
    /// [`Self::settle_moves`] once they have. A neighbour seen in the FDB
    /// for the first time, or reachable now where it was not (a trunk
    /// gained its VLAN's subif), is programmed the same way: its routes
    /// were unresolvable until now.
    ///
    /// Returns how many neighbours were (re)placed. A neighbour missing
    /// from the FDB keeps its last port.
    pub fn refresh_placement(&mut self, src: &dyn RouteSource) -> Result<usize, EngineError> {
        // Disconnected: nothing can be programmed, and recording a move
        // whose adjacency never landed would make every later refresh see
        // it as done. Reconnection resyncs, which places from scratch.
        if self.transport.is_none() {
            return Ok(0);
        }
        self.read_fdb();
        // A refusal VPP answered is retried at the next pass, in every
        // state: a VLAN or MAC that arrives mid-resync (an HA standby
        // taking over while it loads) must not turn into a convergence
        // failure that tears down the VPP and loads it again. A lost API
        // still fails the step.
        match self.reconcile_vlans() {
            Ok(()) => self.reconcile_error = None,
            Err(e) if e.api_lost() || self.transport.is_none() => return Err(e),
            Err(e) => {
                let e = e.to_string();
                if self.reconcile_error.as_deref() != Some(e.as_str()) {
                    tracing::warn!(
                        error = %e,
                        "VPP refused following a bridge change (a VLAN's interface, a \
                         bridge domain, an attached route or the bridge MAC); retried at \
                         the next placement pass"
                    );
                }
                self.reconcile_error = Some(e);
            }
        }
        let mut changed = Vec::new();
        for (ip, dev, mac) in self.carried_neighbours(src) {
            // Retries a classification an earlier read could not make.
            self.classify(&dev);
            if self.nexthops.bridge_vlan(&ip).is_none() {
                continue;
            }
            let Some(placed) = self.placement_for(ip, &dev, mac, false) else {
                continue;
            };
            let before = self.nexthops.placement(&ip).map(str::to_string);
            if before.as_deref() != Some(placed.port.as_str()) {
                let to = placed.port.clone();
                let rerouted = self.move_neighbour(ip, &dev, mac, placed)?;
                if let Some(from) = before {
                    self.placement_moves += 1;
                    tracing::info!(
                        nexthop = %ip, device = %dev, from = %from, to = %to,
                        "neighbour moved behind another bridge port"
                    );
                }
                if rerouted {
                    changed.push(ip);
                }
                continue;
            }
            // Same port: keep the L2FIB entry in step (a BVI created since,
            // an entry lost with a reconnect).
            self.sync_l2fib(ip, &dev, mac)?;
            // Same port, but the interface that reaches it may have
            // changed under it: a subif that did not exist, or a VLAN
            // that became untagged (VF) or tagged (subif).
            let Some(idx) = self
                .nexthops
                .resolve(&ip)
                .and_then(|t| self.port_index.get(&t))
            else {
                // The interface that reached it is gone — an untagged
                // VLAN removed from its port, say. Its routes are
                // re-queued to go unresolvable, and the adjacency is
                // retired once they have (review finding).
                let stale: Vec<(u32, IpAddr)> = self
                    .neighbours_installed
                    .keys()
                    .filter(|(i, n)| *n == ip && self.port_index.owns(*i))
                    .filter(|k| !self.moved_from.contains(k))
                    .copied()
                    .collect();
                if !stale.is_empty() {
                    self.moved_from.extend(stale);
                    changed.push(ip);
                }
                continue;
            };
            if self.neighbours_installed.get(&(idx, ip)) != Some(&mac) {
                self.send_neighbour(ip, idx, mac, true)?;
                let stale: Vec<(u32, IpAddr)> = self
                    .neighbours_installed
                    .keys()
                    .filter(|(i, n)| *n == ip && *i != idx && self.port_index.owns(*i))
                    .copied()
                    .collect();
                self.moved_from.extend(stale);
                changed.push(ip);
            }
        }
        if !changed.is_empty() {
            src.requeue_via(&changed);
        }
        Ok(changed.len())
    }

    /// Put `ip`'s adjacency behind its new port. Through a BVI the
    /// adjacency does not move at all — only the L2FIB entry does
    /// ([`Self::sync_l2fib`]) — so nothing is re-queued. Otherwise: add it
    /// on the new interface, record the placement once VPP acknowledged,
    /// and leave the old adjacency for [`Self::settle_moves`] to remove
    /// once the routes have moved. Returns whether the interface routes
    /// name changed, i.e. whether those routes need re-programming.
    fn move_neighbour(
        &mut self,
        ip: IpAddr,
        dev: &str,
        mac: [u8; 6],
        placed: crate::sink::Placement,
    ) -> Result<bool, EngineError> {
        let old = self
            .nexthops
            .resolve(&ip)
            .and_then(|t| self.port_index.get(&t));
        let new = self
            .nexthops
            .target(dev, Some(&placed.port))
            .and_then(|t| self.port_index.get(&t));
        if let Some(idx) = new {
            if self.neighbours_installed.get(&(idx, ip)) != Some(&mac) {
                self.send_neighbour(ip, idx, mac, true)?;
            }
        }
        if let Some(idx) = old.filter(|o| Some(*o) != new) {
            self.moved_from.push((idx, ip));
        }
        self.nexthops.place(ip, placed);
        self.sync_l2fib(ip, dev, mac)?;
        Ok(old != new)
    }

    /// Bring every bridged VLAN's domain in step with the kernel bridge:
    /// a bridge domain + BVI for each VLAN a member carries — tagged
    /// (its subif joins) or untagged (its VF joins, bare) — that the
    /// router has an L3 device on ([`crate::attach::BridgeSpec`] says
    /// why), and each domain's members joined or taken out as the
    /// kernel's VLANs change. Taking an untagged VF out matters: left in,
    /// it would flood this VLAN's frames bare onto a port whose untagged
    /// VLAN is now another. Cheap when nothing changed — no request is
    /// sent.
    ///
    /// Keyed by vid, because VPP's bridge domain id is: two VLAN-aware
    /// bridges sharing a vid are not supported, only the first gets a
    /// BVI, and the sink resolves a device to it only on that bridge
    /// ([`crate::sink::NexthopMap::set_bvi`]).
    fn ensure_bridges(&mut self) -> Result<(), EngineError> {
        use crate::attach::BridgeMember;
        let Some(loop_idx) = self.loop_index else {
            return Ok(());
        };
        let mut specs: std::collections::BTreeMap<u16, (String, Vec<BridgeMember>)> =
            std::collections::BTreeMap::new();
        for a in &self.attached {
            let Some(master) = self.topology.master_of(&a.port) else {
                continue;
            };
            let tagged = a.subifs.iter().map(|&(vid, idx)| (vid, idx, true));
            let untagged = self
                .nexthops
                .untagged_of(&a.port)
                .into_iter()
                .map(|vid| (vid, a.sw_if_index, false));
            for (vid, sw_if_index, tagged) in tagged.chain(untagged) {
                let entry = specs
                    .entry(vid)
                    .or_insert_with(|| (master.clone(), Vec::new()));
                if entry.0 != master {
                    tracing::debug!(vlan = vid, port = %a.port, bridge = %master, first = %entry.0,
                        "vlan carried by two different bridges; only the first gets a BVI");
                    continue;
                }
                entry.1.push(BridgeMember {
                    port: a.port.clone(),
                    sw_if_index,
                    tagged,
                });
            }
        }
        // A domain whose VLAN no member carries any more keeps its BVI —
        // the kernel can reach nothing on it either — but loses every
        // member.
        let emptied: Vec<u16> = self
            .bd_members
            .iter()
            .filter(|(vid, m)| !m.is_empty() && !specs.contains_key(vid))
            .map(|(vid, _)| *vid)
            .collect();
        for vid in emptied {
            if let Some(bridge) = self.nexthops.bvi_bridge(vid).map(str::to_string) {
                specs.insert(vid, (bridge, Vec::new()));
            }
        }
        for (vid, (bridge, members)) in specs {
            let want: std::collections::BTreeSet<u32> =
                members.iter().map(|m| m.sw_if_index).collect();
            if self
                .port_index
                .get(&crate::sink::NexthopTarget::Bvi { vlan: vid })
                .is_none()
            {
                let Some(l3) = self.topology.bridge_l3(&bridge, vid) else {
                    continue;
                };
                let spec = crate::attach::BridgeSpec {
                    vid,
                    mac: l3.mac,
                    mtu: l3.mtu,
                    members,
                };
                let bvi = match self.transport.as_mut() {
                    None => return Err(EngineError::NotConnected),
                    Some(t) => {
                        crate::attach::ensure_bridge_domain(t, &spec, loop_idx).and_then(|bvi| {
                            // A surviving VPP's domain may hold members a
                            // previous daemon joined that this view does
                            // not want.
                            let held = crate::attach::bridge_members(t, vid)?;
                            for stray in held.into_iter().filter(|i| !want.contains(i)) {
                                crate::attach::bridge_leave(t, vid, stray)?;
                            }
                            Ok(bvi)
                        })
                    }
                };
                let bvi = match bvi {
                    Ok(b) => b,
                    Err(e) => {
                        if matches!(e, AttachError::Transport(_)) {
                            self.disconnect();
                        }
                        return Err(e.into());
                    }
                };
                self.port_index.insert_bvi(vid, bvi);
                self.nexthops.set_bvi(vid, &bridge);
                self.bd_members.insert(vid, want);
                continue;
            }
            let have = self.bd_members.get(&vid).cloned().unwrap_or_default();
            let joins: Vec<BridgeMember> = members
                .into_iter()
                .filter(|m| !have.contains(&m.sw_if_index))
                .collect();
            let leaves: Vec<u32> = have.difference(&want).copied().collect();
            if joins.is_empty() && leaves.is_empty() {
                continue;
            }
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            let result = joins
                .iter()
                .try_for_each(|m| crate::attach::bridge_join(t, vid, m))
                .and_then(|()| {
                    leaves
                        .iter()
                        .try_for_each(|i| crate::attach::bridge_leave(t, vid, *i))
                });
            if let Err(e) = result {
                if matches!(e, AttachError::Transport(_)) {
                    self.disconnect();
                }
                return Err(e.into());
            }
            tracing::info!(vlan = vid, joined = ?joins.iter().map(|m| &m.port).collect::<Vec<_>>(),
                left = ?leaves, "bridge domain members follow the kernel bridge's VLANs");
            self.bd_members.insert(vid, want);
        }
        Ok(())
    }

    /// Point a bridged nexthop's MAC at the member subif it is placed
    /// behind — or, unplaced, remove the entry so it floods to every
    /// member as the kernel bridge would. No-op outside a BVI.
    fn sync_l2fib(&mut self, nh: IpAddr, dev: &str, mac: [u8; 6]) -> Result<(), EngineError> {
        let Some(crate::topology::DevKind::BridgeVlan { bridge, vid }) =
            self.nexthops.kind(dev).cloned()
        else {
            return Ok(());
        };
        if self.nexthops.bvi_bridge(vid) != Some(bridge.as_str())
            || self
                .port_index
                .get(&crate::sink::NexthopTarget::Bvi { vlan: vid })
                .is_none()
        {
            return Ok(());
        }
        // A share moved to a different entry (a new MAC) leaves the old.
        if self.l2fib_of.get(&nh).is_some_and(|k| *k != (vid, mac)) {
            self.release_l2fib(nh)?;
        }
        // Placement on THIS device's bridge and VLAN, not whatever the
        // neighbour's recorded device was: a delta moving it between
        // VLANs reaches here before the device map does, and the old
        // VLAN's port must not be pinned in the new domain (review
        // finding). The member it lands on is that port's subif — or its
        // VF, where the port sends the VLAN untagged.
        let members = self.bd_members.get(&vid);
        let want = self
            .nexthops
            .placement_on(&nh, &bridge, vid)
            .and_then(|port| {
                let subif = self.port_index.get(&crate::sink::NexthopTarget::Subif {
                    port: port.to_string(),
                    vlan: vid,
                });
                let vf = self
                    .nexthops
                    .is_untagged(port, vid)
                    .then(|| {
                        self.port_index.get(&crate::sink::NexthopTarget::Vf {
                            port: port.to_string(),
                        })
                    })
                    .flatten();
                subif.or(vf)
            })
            .filter(|idx| members.is_some_and(|m| m.contains(idx)));
        let have = self.l2fib.get(&(vid, mac)).map(|(idx, _)| *idx);
        match want {
            Some(idx) => {
                if have != Some(idx) {
                    let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
                    crate::attach::l2fib_set(t, vid, mac, idx, true)?;
                }
                let entry = self
                    .l2fib
                    .entry((vid, mac))
                    .or_insert_with(|| (idx, Default::default()));
                entry.0 = idx;
                entry.1.insert(nh);
                self.l2fib_of.insert(nh, (vid, mac));
            }
            None => self.release_l2fib(nh)?,
        }
        Ok(())
    }

    /// Drop `nh`'s share of its L2FIB entry, deleting the entry with the
    /// last share so the MAC floods again.
    ///
    /// The books change only once VPP has acknowledged the delete: a
    /// refused or unanswered one keeps the share, so the next pass
    /// retries rather than finding nothing to withdraw while VPP keeps
    /// the MAC pinned to the old member (review finding).
    fn release_l2fib(&mut self, nh: IpAddr) -> Result<(), EngineError> {
        let Some(key) = self.l2fib_of.get(&nh).copied() else {
            return Ok(());
        };
        let last = match self.l2fib.get(&key) {
            None => None,
            Some((idx, sharers)) => sharers.iter().all(|s| *s == nh).then_some(*idx),
        };
        if let Some(idx) = last {
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            if let Err(e) = crate::attach::l2fib_set(t, key.0, key.1, idx, false) {
                if matches!(e, AttachError::Transport(_)) {
                    self.disconnect();
                }
                return Err(e.into());
            }
            self.l2fib.remove(&key);
        } else if let Some((_, sharers)) = self.l2fib.get_mut(&key) {
            sharers.remove(&nh);
        }
        self.l2fib_of.remove(&nh);
        Ok(())
    }

    /// Withdraw every static L2FIB entry our BVI domains hold that the
    /// books do not — a surviving VPP's entries from a previous daemon,
    /// which nothing else would ever remove (review finding). Run at the
    /// end of an authoritative resync, once the books are complete.
    fn withdraw_stale_l2fib(&mut self) -> Result<(), EngineError> {
        let vids: Vec<u16> = self.bd_members.keys().copied().collect();
        let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
        let mut withdrawn = 0usize;
        let result = vids.iter().try_for_each(|&vid| {
            for (mac, idx) in crate::attach::l2fib_statics(t, vid)? {
                if self.l2fib.get(&(vid, mac)).map(|(i, _)| *i) != Some(idx) {
                    crate::attach::l2fib_set(t, vid, mac, idx, false)?;
                    withdrawn += 1;
                }
            }
            Ok::<(), AttachError>(())
        });
        if let Err(e) = result {
            if matches!(e, AttachError::Transport(_)) {
                self.disconnect();
            }
            return Err(e.into());
        }
        if withdrawn > 0 {
            tracing::info!(
                withdrawn,
                "stale L2FIB entries a previous run left in the bridge domains withdrawn"
            );
        }
        Ok(())
    }

    /// Remove the old adjacencies of moved neighbours, now that the
    /// routes naming them have been re-programmed. The runtime calls
    /// this when the drain is idle and the source has nothing queued —
    /// the moment every re-queued route has gone out. An entry whose
    /// neighbour has since moved BACK to that subif is kept.
    pub fn settle_moves(&mut self) -> Result<(), EngineError> {
        while let Some((idx, ip)) = self.moved_from.pop() {
            let current = self
                .nexthops
                .resolve(&ip)
                .and_then(|t| self.port_index.get(&t));
            if current == Some(idx) || !self.neighbours_installed.contains_key(&(idx, ip)) {
                continue;
            }
            if let Err(e) = self.send_neighbour(ip, idx, [0; 6], false) {
                self.moved_from.push((idx, ip));
                return Err(e);
            }
        }
        Ok(())
    }

    /// Bridge neighbours VPP cannot reach, as `(nexthop, device, port)`:
    /// never seen in the FDB (`port` `None`), or seen behind a port that
    /// is not a member or does not carry the VLAN (`port` named). Either
    /// way routes through them are unresolvable.
    pub fn unplaced_neighbours(&self) -> Vec<(IpAddr, String, Option<String>)> {
        self.nexthops
            .bridge_nexthops()
            .into_iter()
            .filter(|(nh, _)| self.nexthops.resolve(nh).is_none())
            .map(|(nh, dev)| {
                let port = self.nexthops.placement(&nh).map(str::to_string);
                (nh, dev, port)
            })
            .collect()
    }

    /// Bridged neighbours reached through a BVI with no L2FIB entry —
    /// the FDB has not placed them, so their frames flood to every trunk
    /// member, as the kernel bridge floods an unknown MAC.
    pub fn flooding_neighbours(&self) -> usize {
        self.nexthops
            .bridge_nexthops()
            .iter()
            .filter(|(nh, _)| {
                matches!(
                    self.nexthops.resolve(nh),
                    Some(crate::sink::NexthopTarget::Bvi { .. })
                ) && !self.l2fib_of.contains_key(nh)
            })
            .count()
    }

    /// Neighbours moved behind another bridge port since start.
    pub fn placement_moves(&self) -> u64 {
        self.placement_moves
    }

    /// Whether the mirror's view of `p` is suppressed by a local-route.
    ///
    /// The kernel tier delivers to bridge hosts BEFORE its FIB lookup,
    /// so a mirrored route inside a locally delivered prefix describes
    /// what bird would do, not what the box does — the reference
    /// primary carries a service host route as `unreachable` in bird,
    /// which the kernel path never consults and VPP would faithfully
    /// blackhole with. Local delivery comes from the attached route +
    /// neighbour mirror instead.
    ///
    /// A `local-route6` shadows the same way, and has a second reason
    /// to: a mirror route for the customer prefix itself, if the feed
    /// carries one through a next hop that is not the router's own,
    /// would be sent through the same API as the attached route, and a
    /// route add for an existing prefix REPLACES its paths — the attached
    /// route would be gone the next resync. Hosts inside it are delivered
    /// by their static neighbours' adj-fibs, active under the attached
    /// cover on their interface — exactly the v4 shape.
    fn shadows(&self, p: &IpPrefix) -> bool {
        self.local_routes.iter().any(|lr| lr.prefix.covers(p))
    }

    /// Whether VPP holds a route for exactly this v6 prefix: installed,
    /// or handed to the transport. What the drift tripwire settles a
    /// kernel route with only link-local next hops against
    /// ([`crate::drift::V6Scan::settle`]): the kernel's hops say nothing
    /// about VPP's here — zebra installs the `fe80::` hop while the feed
    /// also carries the global one, and the engine installs through that
    /// — so only the ledger can say whether VPP lacks the prefix. Refused
    /// as link-local-only, withheld, unresolvable, left out as a
    /// connected subnet, or never in the feed: all not held.
    pub fn holds_v6(&self, prefix: &packetframe_common::config::Ipv6Prefix) -> bool {
        matches!(
            self.ledger.state_of(IpPrefix::V6 {
                addr: prefix.addr.octets(),
                prefix_len: prefix.prefix_len,
            }),
            Some(crate::sink::RouteState::Installed | crate::sink::RouteState::Installing { .. })
        )
    }

    /// How many mirror prefixes a `local-route` is currently shadowing.
    pub fn shadowed_routes(&self) -> u64 {
        self.shadowed.len() as u64
    }

    /// The last sampled null-node drop total, if any.
    pub fn null_drops(&self) -> Option<u64> {
        self.null_drops
    }

    /// The last sampled glean / ARP-reply counters, if any. Present once
    /// `show errors` has answered; `arp_replies_sent` inside it fills in
    /// from the next tick's `show ip neighbor-stats`.
    pub fn neighbour_counters(&self) -> Option<NeighbourCounters> {
        self.neighbour_counters.map(|c| NeighbourCounters {
            arp_replies_sent: self.arp_replies_sent,
            ..c
        })
    }

    /// Sample VPP's error counters — exactly ONE `cli_inband` round trip
    /// per call, alternating: `show errors` (the null-node total and the
    /// glean rows) on one call, `show ip neighbor-stats` (the real
    /// ARP-reply count) on the next.
    ///
    /// One read, never two, because this runs on the supervision thread
    /// inside `Runtime::status()`, and each read may take the whole
    /// socket deadline. Two back to back could cost twice that — enough
    /// to exhaust the steering budget and have a valid reconfigure
    /// withdrawn as timed out (review finding). Alternating keeps the
    /// worst case this call adds to a tick at what the null-drop sample
    /// alone cost; the runtime ticks it twice as often so each read
    /// keeps its old cadence.
    ///
    /// Metrics only, so every failure degrades the gauges to absent and
    /// none escalates: a counter read must not be able to restart a
    /// forwarding VPP. A transport error still drops the socket — the
    /// reply may be partly read, and every other path here refuses to
    /// leave a poisoned stream looking healthy to `api_ready`.
    pub fn sample_error_counters(&mut self) {
        let neighbor_stats = self.sample_neighbor_stats_next;
        self.sample_neighbor_stats_next = !neighbor_stats;
        self.arm_timeout();
        let Some(t) = self.transport.as_mut() else {
            self.null_drops = None;
            self.neighbour_counters = None;
            self.arp_replies_sent = None;
            return;
        };
        let cmd = if neighbor_stats {
            "show ip neighbor-stats"
        } else {
            "show errors"
        };
        let reply = match t.request::<CliInband, CliInbandReply>(CliInband {
            context: 0,
            cmd: cmd.into(),
        }) {
            Ok(r) if r.retval == 0 => Some(r.reply),
            Ok(r) => {
                tracing::debug!(
                    retval = r.retval,
                    "`{cmd}` refused; the gauges it feeds go absent"
                );
                None
            }
            Err(e) => {
                tracing::debug!(error = %e, "`{cmd}` failed; the error-counter gauges go absent");
                self.disconnect();
                // All of them, not just this read's: the runtime samples
                // only while connected, so the other read's last value
                // would otherwise sit there looking current.
                self.null_drops = None;
                self.neighbour_counters = None;
                self.arp_replies_sent = None;
                return;
            }
        };
        if neighbor_stats {
            self.arp_replies_sent = reply.as_deref().and_then(parse_arp_replies_sent);
        } else {
            self.null_drops = reply.as_deref().map(parse_null_drops);
            self.neighbour_counters = reply.as_deref().map(parse_glean_counters);
        }
    }

    /// The ledger's counts, plus the one first-steer blocker the ledger
    /// cannot see because those routes never enter it
    /// ([`Self::unexempted_local`]), plus IPv6's when VPP carries it —
    /// the one place the family policy meets the counts, so `None` in
    /// [`SinkCounts::v6`] always means "not loaded", never "empty".
    pub fn counts(&self) -> SinkCounts {
        let mut c = self.ledger.counts();
        c.ix_waiting = self.ix_waiting_routes();
        c.unresolvable = c.unresolvable.saturating_sub(c.ix_waiting);
        c.unexempted_local = self.unexempted_local().len() as u64;
        c.mss_clamps_missing = self.mss_clamp_status().missing.len() as u64;
        c.attached_waiting = self.attached_waiting.len() as u64;
        if self.drainer.families().carries_v6() {
            let mut v6 = self.ledger.v6_counts();
            v6.unresolvable_accepted = self.accepted_unresolvable().len() as u64;
            // Only IPv6 ops are ever parked as refused.
            v6.rejected = self.pending.rejected_len() as u64;
            v6.link_local_refused = self.link_local_refused.len() as u64;
            v6.verify_mismatches = self
                .last_verify
                .as_ref()
                .and_then(|v| v.v6.as_ref())
                .map_or(0, |v| v.mismatches.len() as u64);
            let v6_egress = self.egress_indices(|nh| nh.is_ipv6());
            v6.dark_egress = self
                .latest_dead()
                .iter()
                .filter(|d| v6_egress.contains(&d.sw_if_index))
                .count() as u64;
            c.v6 = Some(v6);
        }
        c
    }

    /// Which families VPP carries (`v6 on|off`).
    pub fn families(&self) -> FamilyPolicy {
        self.drainer.families()
    }

    /// The IPv6 pool's high-water mark ([`crate::sink::Capacity`]).
    pub fn route_capacity_v6(&self) -> u64 {
        self.ledger.capacity().high_water_v6()
    }

    /// For fixtures that need a table in a given shape without driving a
    /// resync against a VPP.
    #[cfg(test)]
    pub(crate) fn ledger_mut(&mut self) -> &mut RouteLedger {
        &mut self.ledger
    }

    pub fn pending(&self) -> &PendingMap {
        &self.pending
    }

    pub fn phase(&self) -> Option<Phase> {
        self.phase
    }

    pub fn last_verify(&self) -> Option<&VerifyOutcome> {
        self.last_verify.as_ref()
    }

    /// Whether any verify since the ledger was last rebuilt found VPP
    /// disagreeing with it, in either family — what a stop must not
    /// preserve (`Runtime::preserve`).
    pub fn ledger_disproved(&self) -> bool {
        self.disproved
    }

    /// For in-crate unit tests: record `outcome` as a verify pass would.
    #[cfg(test)]
    pub(crate) fn record_verdict_for_test(&mut self, outcome: VerifyOutcome) {
        self.disproved |= outcome.any_mismatch();
        self.last_verify = Some(outcome);
    }

    /// For in-crate unit tests of the steer gates, which have no VPP to
    /// verify against: record a passing verdict over the ledger as it
    /// stands NOW — the standard sample, or all of a smaller table — as a
    /// clean verify of it would. A test that grows the ledger afterwards
    /// has outgrown it, exactly as the real thing would.
    #[cfg(test)]
    pub(crate) fn verified_for_test(&mut self) {
        let table = self.ledger.counts().installed;
        self.last_verify = Some(VerifyOutcome {
            sampled: (table as usize).min(DEFAULT_SAMPLE),
            table,
            ..Default::default()
        });
    }

    pub fn is_connected(&self) -> bool {
        self.transport.is_some()
    }

    /// Interface state for the health surface.
    ///
    /// Flags come from the most recent **observation**, which is the
    /// verify pass's interface dump — `VerifyOutcome::dead_interfaces`
    /// names every owned interface that is not both admin- and link-up,
    /// including ones absent from VPP entirely.
    ///
    /// An earlier version hard-coded both flags true and rationalised it
    /// as "the attach-time observation". It was not one: `attach_ports`
    /// asserts the admin flag but never checks carrier, so link state was
    /// pure fabrication — and it persisted, so a port that verify had
    /// just found dead still reported as forwarding. That is exactly the
    /// defect this module's docs claim to defend against, in the health
    /// surface, written by the same hand that wrote the claim.
    ///
    /// Before the first verify there is genuinely no link observation.
    /// Reporting up there cannot cause a false all-clear, because
    /// `status::StatusSnapshot::nominal` requires a *passing verify*
    /// independently — so the window is bounded by something that does
    /// not trust this value.
    ///
    /// `in_use` is deliberately NOT the verify-time
    /// [`crate::verify::DeadInterface::in_use`]: verify does not re-run
    /// in steady state, so that copy ages exactly like the link flags —
    /// but in the dangerous direction. Routes shifting ONTO a dark
    /// member after the last verify are what turn "idle, carries
    /// nothing" into a blackhole, and the neighbour ledger here is the
    /// engine's own current bookkeeping (the same `active_egress_indices`
    /// read that feeds the steer gate), so the health surface reads it
    /// live rather than as a recording.
    pub fn port_links(&self) -> Vec<PortLink> {
        let dead = self.latest_dead();
        let active = self.active_egress_indices();
        self.attached
            .iter()
            .map(|p| {
                let in_use = active.contains(&p.sw_if_index);
                match dead.iter().find(|d| d.sw_if_index == p.sw_if_index) {
                    Some(d) => PortLink {
                        port: p.port.clone(),
                        sw_if_index: p.sw_if_index,
                        admin_up: d.admin_up,
                        link_up: d.link_up,
                        in_use,
                    },
                    None => PortLink {
                        port: p.port.clone(),
                        sw_if_index: p.sw_if_index,
                        admin_up: true,
                        link_up: true,
                        in_use,
                    },
                }
            })
            .collect()
    }

    /// Re-judge each scanned interface's `in_use` from the egress set as
    /// the scan just recorded in `last_dead_scan` decides it.
    fn rejudge_in_use(&self, scan: &mut [crate::verify::DeadInterface]) {
        let active = self.active_egress_indices();
        for d in scan.iter_mut() {
            d.in_use = active.contains(&d.sw_if_index);
        }
    }

    /// The freshest dark-interface observation available. Both the steer
    /// gate's scan and every completed verify (a re-run included) write the
    /// cache, so it is whichever looked last: a port restored between the
    /// last verify and the last steer reads as restored, and a member gone
    /// dark at a re-run reads as dark. Falling back to the verify's
    /// recording covers a cache cleared with the process.
    fn latest_dead(&self) -> &[crate::verify::DeadInterface] {
        self.last_dead_scan
            .as_deref()
            .or_else(|| {
                self.last_verify
                    .as_ref()
                    .map(|v| v.dead_interfaces.as_slice())
            })
            .unwrap_or_default()
    }

    /// Whether the supervisor last said traffic is steered.
    pub fn steered(&self) -> bool {
        self.steered
    }

    /// Tell the engine whether traffic is currently steered.
    ///
    /// Only affects the socket timeout, which must match the liveness
    /// budget in force — a steered dataplane gets the short budget even
    /// mid-resync, because an adopted resync forwards the whole time and
    /// a 10 s blind window on live traffic is not affordable.
    pub fn set_steered(&mut self, steered: bool) {
        self.steered = steered;
        // Re-arm immediately: the state can change between operations,
        // and a stale timeout is the bug this whole mechanism exists to
        // avoid.
        self.arm_timeout();
    }

    /// Re-arm the socket deadline from the budget currently in force.
    ///
    /// Called before every request rather than once at connect: two
    /// `setsockopt` calls per operation (not per route) is nothing, and
    /// it makes drift structurally impossible.
    fn arm_timeout(&mut self) {
        let d = op_timeout(self.steered, self.phase.is_some());
        if let Some(t) = self.transport.as_mut() {
            // A socket that will not take a timeout is not one to keep.
            if t.set_timeout(d).is_err() {
                self.drop_transport();
            }
        }
    }

    /// Wall time spent blocked on VPP's binary-API socket, ever: every
    /// request and reply on every connection this engine has held, and
    /// every connect attempt. Monotonic.
    ///
    /// The supervision loop subtracts it from the gap between two of its
    /// passes to learn how long it was away for reasons of its OWN — a
    /// kernel call waiting on `rtnl_lock`, a starved host — as opposed
    /// to VPP keeping it waiting. Only the first kind excuses silence;
    /// see `liveness::WedgeDetector::on_loop_gap`.
    pub fn api_wait(&self) -> Duration {
        self.api_waited
            + self
                .transport
                .as_ref()
                .map_or(Duration::ZERO, Transport::waited)
    }

    /// Frames VPP has answered with, ever, across every connection this
    /// engine has held. Monotonic. The wedge detector counts any increase
    /// as proof of life; see `Transport::answers`.
    pub fn api_answers(&self) -> u64 {
        self.api_answered + self.transport.as_ref().map_or(0, Transport::answers)
    }

    /// Drop the connection, keeping what it waited and answered on the
    /// books.
    fn drop_transport(&mut self) {
        if let Some(t) = self.transport.take() {
            self.api_waited += t.waited();
            self.api_answered += t.answers();
        }
    }

    /// Attempt to connect, reporting whether the API is answering.
    ///
    /// A failure is not an error: VPP takes real time to open its socket
    /// while it faults in a multi-GB heap on 512 MiB hugepages. The
    /// startup deadline decides when that has gone on too long.
    pub fn api_ready(&mut self) -> bool {
        if self.transport.is_some() {
            return true;
        }
        let started = std::time::Instant::now();
        let connected = Transport::connect(&self.api_socket, HANDSHAKE_TIMEOUT);
        // A connect is time spent waiting on VPP whatever its outcome: a
        // backlog VPP is not accepting from, a handshake it does not
        // answer. ALL of it is charged, up to the connect's own deadline,
        // which bounds the whole call (`Transport::connect`). Charging
        // less is the dangerous direction: the rest would read as the
        // loop's own stall and could excuse the very silence a hung VPP
        // is showing (review finding, PR #322). Past the deadline is only
        // this thread not being scheduled, the host's time.
        self.api_waited += started.elapsed().min(HANDSHAKE_TIMEOUT);
        match connected {
            Ok(mut t) => {
                // Re-arm off the handshake value. It is deliberately short
                // so a failed connect costs the loop one tick, but
                // `connect` installs it as the socket's persistent
                // read/write timeout — leaving it in force would make
                // every drain reply time out at 500 ms during a
                // full-table load and defeat SYNC_PING_BUDGET.
                if t.set_timeout(op_timeout(self.steered, self.phase.is_some()))
                    .is_err()
                {
                    return false;
                }
                self.transport = Some(t);
                self.last_api_error = None;
                self.api_incompatible = false;
                true
            }
            Err(e) => {
                // A version-skew or refusal will fail identically every
                // time; a missing socket will not. Recording which is
                // which is what lets the supervisor stop retrying and the
                // status surface name the actual fault.
                self.api_incompatible = matches!(
                    e,
                    TransportError::CrcMismatch { .. }
                        | TransportError::MessageUnknown(_)
                        | TransportError::HandshakeRefused(_)
                );
                self.last_api_error = Some(e.to_string());
                false
            }
        }
    }

    /// The last handshake failure, if the API is not up.
    pub fn last_api_error(&self) -> Option<&str> {
        self.last_api_error.as_deref()
    }

    /// Whether the failure is permanent — this VPP cannot ever speak to
    /// us. Retrying wastes the startup budget and restarting produces the
    /// same VPP; the fault has to reach an operator instead.
    pub fn api_incompatible(&self) -> bool {
        self.api_incompatible
    }

    /// Drop the connection. Called when a round trip fails, so the next
    /// `api_ready` reconnects rather than reusing a socket whose framing
    /// may be desynchronised — a half-read reply would corrupt every
    /// subsequent context match.
    pub fn disconnect(&mut self) {
        self.drop_transport();
    }

    fn transport(&mut self) -> Result<&mut Transport, EngineError> {
        self.transport.as_mut().ok_or(EngineError::NotConnected)
    }

    /// One liveness round trip.
    pub fn ping(&mut self) -> Result<(), EngineError> {
        self.arm_timeout();
        let t = self.transport()?;
        match t.ping() {
            Ok(_) => Ok(()),
            Err(e) => {
                // A failed ping means this socket is no longer usable.
                self.disconnect();
                Err(EngineError::Transport(e))
            }
        }
    }

    /// Attach the member ports' devices and record the indices FIB paths
    /// must reference.
    ///
    /// Runs before any route is installed. The indices do not exist
    /// until VPP assigns them, so a resync that ran first would defer
    /// every single route — which the drainer handles correctly but
    /// which would burn a whole convergence cycle doing nothing.
    pub fn attach_devices(&mut self, mode: AttachMode) -> Result<(), EngineError> {
        self.attach_devices_with(mode, &mut |_| {}, &mut MailboxReport::default())
    }

    /// [`Self::attach_devices`], calling `vf_settled` with each port as
    /// soon as its kernel PF may be kicked and filling `report` with what
    /// the pass did through the NIC mailbox (see
    /// [`crate::attach::attach_ports_with`]): where the runtime restores
    /// the kernel PF's receive.
    pub fn attach_devices_with(
        &mut self,
        mode: AttachMode,
        vf_settled: &mut dyn FnMut(&str),
        report: &mut MailboxReport,
    ) -> Result<(), EngineError> {
        // Converging from here, not from `begin_resync`: see
        // `Phase::Attach` for the deadline this sets.
        self.phase = Some(Phase::Attach);
        self.arm_timeout();
        let mut ports = std::mem::take(&mut self.ports);
        // The MTU as the kernel has it now, not as it was at bring-up:
        // this runs again for every VPP the supervisor restarts, and an
        // MTU changed in between would otherwise reach VPP only at the
        // next daemon restart. Unreadable keeps the last value.
        for p in &mut ports {
            if let Some(mtu) = self.topology.mtu(&p.port) {
                p.mtu = Some(mtu);
            }
            // Likewise the receive MACs: a port that joined the bridge after
            // bring-up (an HA standby's trunk at the takeover) has its VF
            // accept the bridge's MAC, and those of its VLANs' L3 devices,
            // on every later attach too.
            for mac in self.topology.receive_macs(&p.port).unwrap_or_default() {
                if mac != p.pf_mac && !p.accept_macs.contains(&mac) {
                    p.accept_macs.push(mac);
                }
            }
        }
        let known = std::mem::take(&mut self.recorded_indices);
        let t = match self.transport.as_mut() {
            Some(t) => t,
            None => {
                self.ports = ports;
                self.recorded_indices = known;
                return Err(EngineError::NotConnected);
            }
        };
        // The loopback comes first and exists once per VPP: members are
        // unnumbered to it, so there is nothing to borrow an address
        // from until it does. Re-created after a restart because the
        // index died with the process.
        let loop_index = match self.loop_index {
            Some(idx) => Ok(idx),
            // Adopt before creating. A surviving VPP already has the
            // loopback and its address; creating a second one and
            // assigning the same address fails ADDRESS_IN_USE, and the
            // attach step never completes.
            //
            // Adoption re-asserts admin-up and trusts the v4 address.
            // Re-adding it cannot probe it: that answers -105 on every
            // healthy adoption (hardware, 2026-08-08). See
            // `adopt_loopback` for the full argument and the accepted
            // crash window. The v6 address (`loopback-address6`) is not
            // trusted: it is read back below, on every path.
            None => match crate::attach::find_loopback(t) {
                Ok(Some(idx)) => {
                    tracing::info!(
                        sw_if_index = idx,
                        "reusing the loopback this VPP already has rather than creating another"
                    );
                    crate::attach::adopt_loopback(t, idx).map(|()| idx)
                }
                Ok(None) => crate::attach::create_loopback(t, self.loopback),
                Err(e) => Err(e.into()),
            },
        };
        // `loopback-address6`, on the loopback just created, adopted or
        // already known: one routine for all three, because it reads the
        // loopback back rather than assuming what a path left there — an
        // adopted VPP whose previous daemon died between creating the
        // loopback and adding the /128 is repaired here, not trusted.
        // Before the ports: an owned interface sources its ICMPv6 errors
        // from whatever the loopback holds from the moment it is
        // unnumbered to it.
        // `icmp6_source` is written only once the readback has seen the
        // address, and cleared first so a failed pass cannot leave an
        // earlier one standing.
        self.icmp6_source = None;
        let loop_index = loop_index.and_then(|idx| {
            if let Some(addr) = self.loopback6 {
                crate::attach::ensure_loopback_address6(t, idx, addr)?;
                self.icmp6_source = Some(addr);
            }
            Ok(idx)
        });
        let result = match loop_index {
            Ok(idx) => {
                self.loop_index = Some(idx);
                attach_ports_with(t, &ports, &known, mode, idx, vf_settled, report)
            }
            Err(e) => Err(e),
        };
        self.ports = ports;
        self.recorded_indices = known;
        let attached = match result {
            Ok(a) => a,
            Err(e) => {
                // A transport failure may have left an unread or partial
                // reply on the stream, so the socket has to go — reusing
                // it would match a later reply against the wrong context.
                // Ping, drain and verify all do this; attach must not be
                // the one path that leaves a poisoned socket looking
                // healthy to `api_ready`.
                //
                // A plain refusal (`Refused`, `LocalZero`, `StaleIndex`,
                // `UnknownIndexOnAdopt`) is VPP answering us correctly, so
                // the connection stays.
                if matches!(e, AttachError::Transport(_)) {
                    self.disconnect();
                }
                return Err(e.into());
            }
        };

        // Only now, with VPP's own indices in hand.
        for p in &attached {
            self.port_index.insert(p.port.clone(), None, p.sw_if_index);
            for &(vid, idx) in &p.subifs {
                self.port_index.insert(p.port.clone(), Some(vid), idx);
            }
        }
        self.attached = attached;
        // Which VLANs are untagged decides the bridge domains' members
        // and where a `local-route` on a trunk lands, so it is read
        // before either.
        self.refresh_untagged();
        self.ensure_bridges()?;
        // Before `program_neighbours` and every drain, which the
        // supervisor orders after this step: a v6 adjacency or route on an
        // interface without ip6 has nothing to leave by.
        self.ensure_ip6()?;
        self.install_attached_routes()?;
        // Before any steer can happen: a VLAN whose clamp is not in place
        // holds the first one ([`SinkCounts::mss_clamps_missing`]). A new
        // connection reads VPP's clamps at least once, configured or not.
        self.mss_clamps_swept = false;
        self.ensure_mss_clamps()?;
        // The hand-back interface, created or adopted with every device
        // attach — a new VPP needs a new one — but its /128s are left for
        // the next tick: an adopted FIB must reach the preserved ledger's
        // fingerprint check unchanged.
        self.service_handback(false)
    }

    /// Enable IPv6, with router advertisements suppressed, on every owned
    /// interface that does not have it yet — the members' VFs, their
    /// dot1q subifs and the BVIs ([`crate::attach::enable_ip6`] says what
    /// that does and does not give an interface). A no-op under
    /// `V4Only`, where VPP carries no v6 and nothing here is sent.
    ///
    /// Every owned interface rather than only those a v6 neighbour sits
    /// on, because which interface a neighbour lands on moves with the
    /// FDB and the kernel bridge's VLANs while VPP runs, and an interface
    /// found missing ip6 at that moment would mean a neighbour sent before
    /// its interface could carry it. Including L2 bridge members, which
    /// route nothing while they are members: membership changes at
    /// runtime too, and ip6 on an L2 port costs one MLD report.
    fn ensure_ip6(&mut self) -> Result<(), EngineError> {
        if !self.drainer.families().carries_v6() {
            return Ok(());
        }
        let mut wanted: Vec<u32> = self
            .port_index
            .indices()
            .into_iter()
            .filter(|i| !self.ip6_ready.contains(i))
            .collect();
        if wanted.is_empty() {
            return Ok(());
        }
        wanted.sort_unstable();
        for idx in wanted {
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            if let Err(e) = crate::attach::enable_ip6(t, "egress interface", idx) {
                if matches!(e, AttachError::Transport(_)) {
                    self.disconnect();
                }
                return Err(e.into());
            }
            self.ip6_ready.insert(idx);
        }
        tracing::info!(
            interfaces = self.ip6_ready.len(),
            "IPv6 enabled on VPP's egress interfaces (link-local only, router \
             advertisements suppressed)"
        );
        Ok(())
    }

    /// The owned interfaces IPv6 is enabled on, ascending — empty under
    /// `V4Only`.
    pub fn ip6_interfaces(&self) -> Vec<u32> {
        self.ip6_ready.iter().copied().collect()
    }

    /// The global address VPP sources its ICMPv6 errors from, as read
    /// back on this VPP's loopback — `None` without `loopback-address6`,
    /// before the first attach pass completes it, and after the process
    /// is gone.
    pub fn icmp6_source(&self) -> Option<std::net::Ipv6Addr> {
        self.icmp6_source
    }

    /// Install one attached route per `local-route` and `local-route6`,
    /// straight onto the interface its VLAN is delivered through
    /// ([`Self::attached_target`]) — deliberately OUTSIDE the
    /// pending/ledger path. That interface can change while VPP runs;
    /// [`Self::rehome_attached_routes`] follows it.
    ///
    /// These are module-owned topology, not mirror state: the resync
    /// diff withdraws whatever the ledger holds that the source no
    /// longer advertises, and an attached route is never advertised by
    /// the source, so entering the ledger would get it withdrawn on
    /// the very next resync. Not entering it is also what exempts it
    /// from adoption's shape test (a nexthop-less route never looks
    /// self-installed) — a restart over a live VPP re-sends it, and
    /// VPP treats the identical add as an update.
    ///
    /// The nexthop-less NORMAL path on the subif is VPP's attached
    /// route: dst inside the prefix resolves via the interface, with
    /// per-host adjacencies coming from the mirrored static
    /// neighbours.
    ///
    /// **A host VPP holds no neighbour for is gleaned, in both
    /// families.** The packet takes the attached route's glean
    /// adjacency and is dropped (glean does not queue — where the
    /// kernel would ARP-queue it), and VPP resolves the host itself.
    ///
    /// IPv4: `ip4-glean` broadcasts an ARP request. Its sender address
    /// is the loopback's (`loopback-address`), because the attached
    /// path is nexthop-less on an unnumbered interface with no
    /// connected prefix to pick a source from; its sender MAC is the
    /// interface's — the kernel bridge's on a BVI. So the host's
    /// unicast reply lands on the kernel bridge (MCAM steers IP, never
    /// 0x0806), where neigh-snoop learns it, fast-path's `local-prefix`
    /// registers it, and it comes back here as a static neighbour.
    ///
    /// IPv6: VPP v26.06's `ip6-glean` solicits the host.
    /// The NS is sourced from the interface's LINK-LOCAL, unconditionally
    /// (`ip6_discover_neighbor_inline`), so no global address or
    /// connected prefix is needed and none is configured — only ip6
    /// enabled on the interface, which [`Self::ensure_ip6`] did before
    /// this runs. On a BVI, which carries the kernel bridge's MAC, that
    /// link-local and the NS's source link-layer option are the bridge's
    /// own, so the host's reply — a unicast NA, ICMPv6, which is never
    /// diverted — lands on the kernel bridge. There neigh-snoop learns it
    /// and installs it `STALE`, fast-path's `local-prefix6` registers it,
    /// and it comes back here as a static neighbour.
    ///
    /// VPP rate-limits glean itself (`arp_throttle` / `nd_throttle`): at
    /// most one request per (destination, interface) per millisecond per
    /// worker, the rest counted as `throttled`. A stream to a silent
    /// address therefore gleans up to ~1000 times a second PER WORKER —
    /// the throttle state is per worker and RSS spreads one address's
    /// flows across them, so ~workers x 1000/s in aggregate, far above
    /// the kernel's ~3/s — out the BVI, flooding every member
    /// of that VLAN, and past the kernel-side `guard` policer, which
    /// only sees frames the kernel transmits. The counters are exported
    /// ([`NeighbourCounters`]); the runbook says what normal looks like.
    fn install_attached_routes(&mut self) -> Result<(), EngineError> {
        for lr in self.local_routes.clone() {
            let Some(sw_if_index) = self.attached_target(&lr) else {
                // A `vlans all` port carries what the kernel bridge gives
                // it, which may not include this VLAN yet: an HA
                // standby's trunks are outside the bridge until it takes
                // over. The route waits for the VLAN refresh that brings
                // the VLAN ([`Self::rehome_attached_routes`]), and holds
                // the first steer meanwhile, since steered traffic for
                // the prefix would follow a less specific route.
                if self.trunk_ports.contains(&lr.port) {
                    if self.attached_waiting.insert(lr.prefix.network()) {
                        tracing::warn!(
                            prefix = %lr.prefix,
                            port = %lr.port,
                            vlan = lr.vlan,
                            "local-route waits: the port does not carry its VLAN yet; installed \
                             when a VLAN refresh brings it, and the first steer waits for it"
                        );
                    }
                    continue;
                }
                // A port with declared VLANs: config guarantees the port
                // declares this vlan, and attach just created every
                // subif — a miss here is an ordering bug, not an operator
                // error, and installing onto index 0 would route the
                // prefix to local0.
                return Err(EngineError::AttachedRouteFailed {
                    prefix: lr.prefix.to_string(),
                    detail: format!("no subif index for {}.{}", lr.port, lr.vlan),
                });
            };
            // A REPLACE: whatever this prefix held — an adopted VPP's
            // route on an interface it no longer belongs on — leaves as
            // the one path lands, in one message.
            self.send_attached(&lr, sw_if_index)?;
            self.attached_waiting.remove(&lr.prefix.network());
            tracing::info!(
                prefix = %lr.prefix,
                port = %lr.port,
                vlan = lr.vlan,
                sw_if_index,
                "attached route installed — VPP delivers this prefix itself"
            );
        }
        Ok(())
    }

    /// The interface `lr`'s attached route belongs on as things stand: a
    /// bridged VLAN delivers through its BVI (the bridge's MAC, hosts
    /// behind any member); a trunk's untagged VLAN with no BVI through the
    /// VF, which the bridge sends it bare on; a plain port's VLAN through
    /// the subif. `None` when that interface does not exist.
    ///
    /// The BVI only when it is the BVI of `lr`'s own bridge — the one its
    /// port is enslaved to, which is how [`Self::ensure_bridges`] assigns
    /// domains. A second VLAN-aware bridge reusing the vid gets no BVI of
    /// its own, and borrowing the first bridge's would deliver its prefix
    /// into another L2 domain; it stays on its subif or VF, exactly as the
    /// resolver keeps its neighbours off that BVI
    /// ([`crate::sink::NexthopMap::set_bvi`]).
    fn attached_target(&self, lr: &crate::LocalRoute) -> Option<u32> {
        let bvi = crate::sink::NexthopTarget::Bvi { vlan: lr.vlan };
        let own_bvi = self.port_index.get(&bvi).is_some()
            && self
                .nexthops
                .bvi_bridge(lr.vlan)
                .is_some_and(|owner| self.topology.master_of(&lr.port).as_deref() == Some(owner));
        let target = if own_bvi {
            bvi
        } else if self.nexthops.is_untagged(&lr.port, lr.vlan) {
            crate::sink::NexthopTarget::Vf {
                port: lr.port.clone(),
            }
        } else {
            crate::sink::NexthopTarget::Subif {
                port: lr.port.clone(),
                vlan: lr.vlan,
            }
        };
        self.port_index.get(&target)
    }

    /// Put every attached route whose interface has changed since it was
    /// installed onto the one it belongs on now
    /// ([`Self::attached_target`]).
    ///
    /// Attach places each route on the interface that exists at that
    /// moment, and a bridged VLAN's BVI may not: [`Self::ensure_bridges`]
    /// skips a VLAN the router has no L3 device on yet, or whose members
    /// are not enslaved to the bridge yet. Its route then lands on the
    /// member's subif, and when the domain and BVI appear at runtime the
    /// connected subnet would stay bound to that one trunk — hosts behind
    /// every other member, and the glean that finds them, sent the wrong
    /// way — until a restart. The same holds for a VLAN that turns
    /// untagged or tagged under a route on the VF or subif.
    ///
    /// A move is the replacing add attach sends: VPP swaps the prefix's
    /// whole path set for the one path in one update, so the prefix is
    /// never pathless and never holds two. A send that fails in any way —
    /// refused, or its reply lost with VPP perhaps having applied it —
    /// leaves the route recorded as unconfirmed, and the next refresh
    /// sends it again wherever it belongs then, even if that is where it
    /// was last confirmed. Nothing is sent for a confirmed route already
    /// where it belongs, one attach has not installed on this VPP yet
    /// (attach owns the first install), or one whose right interface does
    /// not exist.
    ///
    /// Except a route attach left waiting for its VLAN
    /// ([`Self::attached_waiting`]): its first install is made here, by
    /// the refresh that gave the VLAN its interface. It stays waiting,
    /// and holding the first steer, until VPP acknowledges an install: a
    /// refused or unanswered first send is retried like an unconfirmed
    /// move, and only its success releases the hold.
    fn rehome_attached_routes(&mut self) -> Result<(), EngineError> {
        for lr in self.local_routes.clone() {
            let prefix = lr.prefix.network();
            let Some(&from) = self.attached_at.get(&prefix) else {
                if !self.attached_waiting.contains(&prefix) {
                    continue;
                }
                let Some(to) = self.attached_target(&lr) else {
                    continue;
                };
                // A failed send leaves it unconfirmed in `attached_at`,
                // which the next refresh sends again below, and still
                // waiting: the steer stays held until an install is
                // acknowledged.
                self.send_attached(&lr, to)?;
                self.attached_waiting.remove(&prefix);
                tracing::info!(
                    prefix = %lr.prefix,
                    port = %lr.port,
                    vlan = lr.vlan,
                    sw_if_index = to,
                    "attached route installed now that the port carries its VLAN"
                );
                continue;
            };
            let Some(to) = self.attached_target(&lr) else {
                continue;
            };
            if from == Some(to) {
                continue;
            }
            self.send_attached(&lr, to)?;
            // The retry of a refused or unanswered first install: only
            // now is the route in, and the steer it held free to go.
            self.attached_waiting.remove(&prefix);
            tracing::info!(
                prefix = %lr.prefix,
                port = %lr.port,
                vlan = lr.vlan,
                from_sw_if_index = ?from,
                to_sw_if_index = to,
                "attached route moved to the interface its VLAN is delivered through now"
            );
        }
        Ok(())
    }

    /// Put `lr`'s attached route on `sw_if_index` alone: one nexthop-less
    /// NORMAL path, which VPP resolves via the interface, sent as a
    /// REPLACING add (`is_multipath` false) so whatever paths the prefix
    /// held go in the same update. Recorded in `attached_at` — the
    /// interface once acknowledged, unconfirmed on any failure.
    fn send_attached(
        &mut self,
        lr: &crate::LocalRoute,
        sw_if_index: u32,
    ) -> Result<(), EngineError> {
        let prefix = lr.prefix.network();
        let path = FibPath {
            sw_if_index,
            table_id: 0,
            rpf_id: 0,
            weight: 1,
            preference: 0,
            r#type: FIB_API_PATH_TYPE_NORMAL,
            flags: FIB_API_PATH_FLAG_NONE,
            proto: if lr.prefix.is_v6() {
                FIB_API_PATH_NH_PROTO_IP6
            } else {
                FIB_API_PATH_NH_PROTO_IP4
            },
            // Zero nexthop = attached: resolve via the interface.
            nh: Default::default(),
            n_labels: 0,
            label_stack: Default::default(),
        };
        let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
        // In doubt from the moment it is written: a lost reply may still
        // have been applied.
        self.attached_at.insert(prefix, None);
        let reply: IpRouteAddDelReply = match t.request(IpRouteAddDel {
            context: 0,
            is_add: true,
            is_multipath: false,
            route: IpRoute {
                table_id: 0,
                stats_index: 0,
                prefix: crate::fib_sync::to_prefix(prefix),
                n_paths: 1,
                paths: vec![path],
            },
        }) {
            Ok(r) => r,
            Err(e) => {
                // The reply may still be on the stream; see `attach_devices`.
                self.disconnect();
                return Err(e.into());
            }
        };
        if reply.retval != 0 {
            return Err(EngineError::AttachedRouteFailed {
                prefix: lr.prefix.to_string(),
                detail: format!("on sw_if_index {sw_if_index}: retval {}", reply.retval),
            });
        }
        self.attached_at.insert(prefix, Some(sw_if_index));
        Ok(())
    }

    /// Every attached port's `(name, sw_if_index)`, for persisting to
    /// the state file so the next run can adopt rather than re-attach.
    /// The ports the last attach left in place.
    pub fn attached_ports(&self) -> &[AttachedPort] {
        &self.attached
    }

    /// What an attach would leave, for tests outside this module.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn set_attached_for_test(&mut self, attached: Vec<AttachedPort>) {
        self.attached = attached;
    }

    pub fn attached_indices(&self) -> Vec<(String, u32)> {
        self.attached
            .iter()
            .map(|p| (p.port.clone(), p.sw_if_index))
            .collect()
    }

    /// Program the static neighbours the resolved routes will depend on.
    ///
    /// Runs after `attach_devices` (the adjacency needs the interface
    /// index) and **before** any route drains: a route installed against
    /// an unresolved adjacency is acknowledged by VPP and then drops
    /// every packet, and neither the ledger nor readback verification can
    /// see it.
    ///
    /// Neighbours whose device is not VPP-owned are skipped rather than
    /// refused — the same policy the nexthop mapping applies to routes,
    /// and for the same reason: a management or tunnel neighbour is not
    /// an error, it is simply not ours.
    ///
    /// Returns how many were programmed. Sized by the neighbour table
    /// (~129 nexthops on the reference fleet), not the route table, so
    /// this is not a batched pipeline like the drainer.
    ///
    /// Neighbours of a family the policy does not carry are not wanted
    /// at all ([`Self::carried_neighbours`]). Static v6 neighbours an
    /// earlier build programmed into a VPP that is now adopted are **left
    /// in place**, deliberately. Nothing can use them: no v6 route is
    /// installed (the drainer skips the family, and adoption dumps only
    /// carried families), and no v6 packet can be steered in. They do
    /// not age (static), are invisible to every ledger and gauge here
    /// (none of which dumps the family), and die with the process at the
    /// next VPP restart. Deleting them is the same message the filter
    /// exists to stop sending — several hundred barrier walks on a VPP
    /// that may already be steered — spent to reclaim a few hundred
    /// entries of heap. And when the policy becomes `Both`, the dump
    /// covers v6 and they are adopted like any other: kept if still
    /// right, replaced if not.
    pub fn program_neighbours(&mut self, src: &dyn RouteSource) -> Result<u64, EngineError> {
        self.arm_timeout();
        if self.transport.is_none() {
            return Err(EngineError::NotConnected);
        }

        // What VPP already holds — so nothing it has is re-added.
        //
        // Re-adding an existing static neighbour is NOT a no-op: VPP
        // replaces the entry (the dump's own `age` field resets), and
        // the replacement walks every dependent FIB entry. On this
        // topology ~1M routes resolve through ONE adjacency, and while
        // that walk runs, traffic through it goes to null-node.
        // Measured on the shadow (2026-08-08): a 5.51 s blackhole at
        // the moment of an otherwise perfect adoption, 21,055
        // `null-node blackholed` across the three drill-(d) runs that
        // re-added blind. Discover, don't recreate — the same rule as
        // ports and the loopback, one object further down.
        //
        // Skipped only on an EXACT match (interface, MAC, and the
        // static flag): an entry with a stale MAC must be replaced —
        // that walk is the price of correctness — and a dynamic entry
        // must be replaced with a static one, because VPP can never
        // refresh it here (a probe's unicast reply lands on the kernel).
        let existing = self.dump_static_neighbours()?;
        // Seed the acknowledged ledger from VPP's own answer, so the
        // DELTA path's skip covers adopted entries too — not only ones
        // this process sent.
        for &(idx, ip, mac) in &existing {
            self.neighbours_installed.insert((idx, ip), mac);
        }
        // Insert-only above, so a key VPP no longer holds keeps its stale
        // entry — harmless for the general case (the walk below re-sends
        // anything whose MAC differs) but not for one left in doubt,
        // where a stale "installed" is what makes the skip permanent.
        // Those are corrected against the same dump.
        self.settle_unacked(&existing);

        // Only the carried families: the dump above asked about no
        // others, so a neighbour of any other family would read as
        // missing on every resync and be re-added blind
        // ([`Self::carried_neighbours`]).
        let seen = self.carried_neighbours(src);
        let wanted: Vec<(IpAddr, u32, [u8; 6])> = seen
            .iter()
            .filter_map(|(ip, _dev, mac)| {
                let idx = self.port_index.get(&self.nexthops.resolve(ip)?)?;
                Some((*ip, idx, *mac))
            })
            .collect();

        // A neighbour VPP holds on one of our interfaces other than the
        // one it is placed behind now — it moved while nobody was
        // programming. Left, VPP would hold it on two subifs.
        let placed_on: std::collections::HashMap<IpAddr, u32> =
            wanted.iter().map(|(ip, idx, _)| (*ip, *idx)).collect();
        let moved_away: Vec<(u32, IpAddr)> = existing
            .iter()
            .filter(|(idx, ip, _)| {
                placed_on.get(ip).is_some_and(|w| w != idx) && self.port_index.owns(*idx)
            })
            .map(|(idx, ip, _)| (*idx, *ip))
            .collect();

        let mut programmed = 0u64;
        let mut kept = 0u64;
        for (ip, sw_if_index, mac_address) in wanted {
            if existing.contains(&(sw_if_index, ip, mac_address)) {
                kept += 1;
                continue;
            }
            self.send_neighbour(ip, sw_if_index, mac_address, true)?;
            programmed += 1;
        }
        // Removed once the resync's routes are out, like any move.
        self.moved_from.extend(moved_away);
        // Bridged neighbours: their MACs' L2FIB entries, from placement.
        // The same carried set: a v6-only MAC is pinned for no traffic
        // VPP can forward, and an entry an earlier build pinned for one
        // is withdrawn below as stale, once.
        for (ip, dev, mac) in seen {
            self.sync_l2fib(ip, &dev, mac)?;
        }
        self.withdraw_stale_l2fib()?;
        if kept > 0 {
            tracing::info!(
                kept,
                programmed,
                "neighbours VPP already holds correct were left untouched; re-adding one \
                 walks every dependent route"
            );
        }
        Ok(programmed)
    }

    /// Every static neighbour VPP currently holds, as
    /// `(sw_if_index, address, MAC)`.
    ///
    /// One dump, two consumers — the resync walk's skip and
    /// [`Self::reconcile_unacked_neighbours`] — because a second
    /// hand-written copy of the flag filter is how the two would come to
    /// disagree about what "an entry we would have created" means.
    ///
    /// Asked **once per family the policy carries**, from the same
    /// `dump_families` the FIB readback uses. A v4-only dump answers "not
    /// present" for every v6 neighbour, and both consumers read absence as
    /// permission to send: the resync walk re-adds a v6 adjacency VPP
    /// already holds, and `settle_unacked` drops a v6 claim it cannot
    /// verify — each paying the dependent-FIB walk this ledger exists to
    /// avoid (review finding). Under `V4Only` this is exactly the single
    /// dump it was before.
    ///
    /// That only holds if the senders agree about families too, and for
    /// a while they did not: under `V4Only` every v6 neighbour was still
    /// sent, so a dump that never asks about v6 read every one of them as
    /// absent on every resync. [`Self::carried_neighbours`] is the other
    /// half — both halves derive from the one policy, so the dump covers
    /// exactly the families anything may send.
    fn dump_static_neighbours(&mut self) -> Result<HashSet<(u32, IpAddr, [u8; 6])>, EngineError> {
        let mut out = HashSet::new();
        for &is_ip6 in self.drainer.families().dump_families() {
            let af = if is_ip6 { ADDRESS_IP6 } else { ADDRESS_IP4 };
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            let details: Vec<IpNeighborDetails> = match t.dump(IpNeighborDump {
                context: 0,
                sw_if_index: u32::MAX,
                af,
            }) {
                Ok(d) => d,
                Err(e) => {
                    self.disconnect();
                    return Err(EngineError::Transport(e));
                }
            };
            for d in details {
                // EXACT flags, not a bit test: `send_neighbour` programs
                // precisely IP_NEIGHBOR_STATIC, so an entry carrying any
                // extra flag (STATIC|NO_FIB_ENTRY, say) is not the entry
                // we would create, and skipping it would silently
                // preserve the difference forever (review finding).
                if d.neighbor.flags != IP_NEIGHBOR_STATIC {
                    continue;
                }
                if let Some(ip) = crate::fib_sync::from_address(&d.neighbor.ip_address) {
                    out.insert((d.neighbor.sw_if_index, ip, d.neighbor.mac_address));
                }
            }
        }
        Ok(out)
    }

    /// Ask VPP what became of the neighbours whose replies never arrived,
    /// and make the ledger say that.
    ///
    /// Called before either send path consults `neighbours_installed`, so
    /// the skip decides against what VPP holds rather than against what we
    /// last managed to hear. See [`Self::neighbours_unacked`] for why both
    /// directions need it and why the remove case is the dangerous one.
    ///
    /// A no-op with nothing in doubt, which is every ordinary tick — the
    /// dump only happens after a transport error mid-neighbour.
    fn reconcile_unacked_neighbours(&mut self) -> Result<(), EngineError> {
        if self.neighbours_unacked.is_empty() {
            return Ok(());
        }
        let existing = self.dump_static_neighbours()?;
        self.settle_unacked(&existing);
        Ok(())
    }

    /// Apply a dump's answer to the in-doubt keys, then consider them
    /// settled. Split from the dump so the resync walk, which has already
    /// paid for one, does not issue a second.
    fn settle_unacked(&mut self, existing: &HashSet<(u32, IpAddr, [u8; 6])>) {
        if self.neighbours_unacked.is_empty() {
            return;
        }
        for (idx, ip) in std::mem::take(&mut self.neighbours_unacked) {
            match existing
                .iter()
                .find(|(i, a, _)| *i == idx && *a == ip)
                .map(|(_, _, mac)| *mac)
            {
                // VPP has it: record the MAC it actually holds, which is
                // what stops the retry re-adding it and walking ~1M
                // dependent routes. Not necessarily the MAC we sent —
                // if the add never landed, this is the older entry, and
                // recording it truthfully is what makes the delta path
                // re-send.
                Some(mac) => {
                    self.neighbours_installed.insert((idx, ip), mac);
                }
                // VPP does not: drop the claim. An unacknowledged remove
                // that did land would otherwise leave the ledger
                // asserting an adjacency that is gone, and the skip would
                // swallow every later add of that MAC.
                None => {
                    self.neighbours_installed.remove(&(idx, ip));
                }
            }
        }
    }

    /// One `ip_neighbor_add_del`, the single place this message is built.
    ///
    /// Extracted because there are now two callers — the resync walk and
    /// the steady-state delta path — and a second hand-written copy of
    /// this is how the tiers end up disagreeing about a flag. The static
    /// bit especially: VPP must never age these out and never ARP to
    /// refresh them, because the unicast reply goes to a kernel-owned MAC
    /// and never reaches VPP.
    fn send_neighbour(
        &mut self,
        ip: IpAddr,
        sw_if_index: u32,
        mac_address: [u8; 6],
        is_add: bool,
    ) -> Result<(), EngineError> {
        debug_assert!(
            self.carries_neighbour(ip),
            "{ip}: a neighbour of an uncarried family got past the filter at the door"
        );
        let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
        let reply = match t.request::<IpNeighborAddDel, IpNeighborAddDelReply>(IpNeighborAddDel {
            context: 0,
            is_add,
            neighbor: IpNeighbor {
                sw_if_index,
                flags: IP_NEIGHBOR_STATIC,
                mac_address,
                ip_address: to_address(ip),
            },
        }) {
            Ok(r) => r,
            Err(e) => {
                // The message was written; the answer never came. VPP may
                // have applied it, so the ledger is not entitled to an
                // opinion about this neighbour until VPP is asked again.
                // See `neighbours_unacked` — both directions fail here,
                // and silently.
                self.neighbours_unacked.insert((sw_if_index, ip));
                self.disconnect();
                return Err(EngineError::Transport(e));
            }
        };
        if reply.retval != 0 {
            // A removal VPP does not recognise is not a fault: the
            // adjacency we wanted gone is gone. An *add* it refuses is,
            // because every route through that nexthop would install
            // cleanly and then blackhole.
            if !is_add {
                self.neighbours_installed.remove(&(sw_if_index, ip));
                return Ok(());
            }
            return Err(EngineError::NeighbourRefused {
                nexthop: ip,
                retval: reply.retval,
            });
        }
        // Recorded on the acknowledgement, in the one function both
        // callers share — the ledger the skip consults must have a
        // single writer, or the two paths drift apart again.
        if is_add {
            self.neighbours_installed
                .insert((sw_if_index, ip), mac_address);
        } else {
            self.neighbours_installed.remove(&(sw_if_index, ip));
        }
        Ok(())
    }

    /// Seed the ledger from VPP's own FIB, so an adoption can compute
    /// withdrawals.
    ///
    /// Only acts when the ledger is **empty**, which is the condition
    /// rather than an adoption flag: an empty ledger means this process
    /// has no record of what VPP holds, whether because it just adopted
    /// a survivor or because it is starting fresh. A freshly spawned VPP
    /// answers with its own infrastructure routes and none of them pass
    /// the filter below, so the fresh case seeds nothing and costs one
    /// round trip.
    ///
    /// ## What it deliberately does NOT adopt, and why that matters
    ///
    /// VPP's FIB is not only ours. A fresh instance already holds drop
    /// routes, connected routes for interface subnets, and local `/32`s
    /// for interface addresses — all created by VPP itself. Seeding
    /// those would hand them to the resync diff, which withdraws
    /// everything the route source does not advertise, and the next
    /// convergence would delete the infrastructure VPP needs to resolve
    /// any adjacency at all.
    ///
    /// So a dumped route is adopted only if it looks like something this
    /// module installed: at least one path that is
    /// `FIB_API_PATH_TYPE_NORMAL`, egresses an interface **we** own, and
    /// carries a **non-zero nexthop address**. That last clause is what
    /// excludes connected routes, which are attached and therefore have
    /// no nexthop; type excludes local and drop. Anything else is left
    /// alone — an unadopted route is one we will not withdraw, which is
    /// the safe direction.
    pub fn adopt_vpp_fib(&mut self) -> Result<u64, EngineError> {
        if !self.ledger_is_empty() {
            return Ok(0);
        }
        self.arm_timeout();
        if self.transport.is_none() {
            return Err(EngineError::NotConnected);
        }

        // Every family is read before ANY is adopted. Adopting as it
        // went, a dump that failed after the v4 half left v4 in the
        // ledger, and the early return above would turn a resumed
        // `StartResync` into a no-op reporting `0` — which the caller
        // reads as "nothing to adopt" and answers with an immediate,
        // undeferred diff: v4 withdrawn against a source that may still
        // be loading, v6 never adopted at all. All or nothing makes the
        // resumed step exactly the first attempt again.
        // Stream into the ledger we will publish, including its own path
        // interner. Neither decoded families nor a second copy of their
        // prefixes need to survive the dump.
        let mut staged = self.fresh_ledger();
        let ports = &self.port_index;
        for &is_ip6 in self.drainer.families().dump_families() {
            let t = self.transport.as_mut().expect("checked just above");
            let dump = IpRouteDump {
                context: 0,
                table: IpTable {
                    table_id: 0,
                    is_ip6,
                    name: String::new(),
                },
            };
            let mut excluded = HashSet::new();
            if let Err(e) = t.dump_each(dump, |d: IpRouteDetails| {
                Self::stage_dump_route(&mut staged, &mut excluded, ports, is_ip6, &d.route);
            }) {
                self.disconnect();
                return Err(EngineError::Transport(e));
            }
        }
        let adopted = staged.counts().installed + staged.v6_counts().installed;
        self.ledger = staged;
        self.verify_readback = adopted != 0;
        Ok(adopted)
    }

    /// One matching path establishes withdrawal ownership. Skipping a
    /// replace needs the entire row, unambiguously.
    fn stage_dump_route(
        staged: &mut RouteLedger,
        excluded: &mut HashSet<IpPrefix>,
        ports: &PortIndex,
        is_ip6: bool,
        route: &IpRoute,
    ) {
        let Some(prefix) = from_prefix(&route.prefix) else {
            return;
        };
        if route.table_id != 0 || is_ip6 != matches!(prefix, IpPrefix::V6 { .. }) {
            return;
        }
        let owned = route
            .paths
            .iter()
            .filter(|p| Self::looks_self_installed(ports, route, p))
            .count();
        if owned == 0 {
            // A foreign row can precede OR follow a conflicting owned
            // one. Remember just these exceptions separately.
            excluded.insert(prefix);
            if staged.state_of(prefix).is_some() {
                staged.stage_dumped(prefix, None);
            }
            return;
        }
        if owned != route.paths.len() || excluded.contains(&prefix) {
            staged.stage_dumped(prefix, None);
            return;
        }

        // Compare against the drainer's own template after the same
        // normalization as verify. Canonicalization deduplicates, so
        // separately reject repeated paths, even equivalent ones.
        let keys = path_set_of(&route.paths);
        let exact = keys.len() == route.paths.len()
            && keys.iter().all(|k| {
                !k.nexthop.is_unspecified() && *k == installed_path_key(k.nexthop, k.sw_if_index)
            });
        staged.stage_dumped(prefix, exact.then_some(&keys));
    }

    /// Whether a path read back from VPP looks like one this module installed.
    /// See [`Self::adopt_vpp_fib`] for why the answer must be
    /// conservative.
    ///
    /// The adj-fib exclusion is the hard-won clause. VPP auto-creates a
    /// host route for every neighbour — `169.254.254.2/32` via the
    /// member port here — and it wears our exact signature: NORMAL
    /// path, owned interface, non-zero nexthop. Adopting it hands it to
    /// the diff, the route source never advertises it, and every
    /// adoption withdrew the neighbour's own host route: cover churn on
    /// the adjacency every route in the table resolves through, a
    /// dependent walk over ~1M entries, and a constant ~5.5 s blackhole
    /// that survived BOTH neighbour-send fixes because nothing here
    /// sent a neighbour message at all — the withdrawal recreated the
    /// entry from the route side (neighbour age reset at the release
    /// instant with both senders provably silent, shadow 2026-08-08).
    /// The tell is exact: a host route whose prefix IS its own nexthop,
    /// which this module never installs — our prefixes are the DFZ and
    /// our nexthops are the interconnect.
    fn looks_self_installed(ports: &PortIndex, route: &IpRoute, p: &FibPath) -> bool {
        p.r#type == FIB_API_PATH_TYPE_NORMAL
            && ports.owns(p.sw_if_index)
            && p.nh.address.0.iter().any(|b| *b != 0)
            && !is_neighbour_adj_fib(route, &p.nh.address.0)
    }

    /// Queue a full-table resync as a **diff** against the route source.
    ///
    /// ## Adoption withdrawals: closed by the FIB readback
    ///
    /// The diff derives deletions from `ledger.known_prefixes()`, and on
    /// **adoption** the ledger starts empty while VPP's FIB does not — so
    /// a prefix withdrawn while packetframe was down used to stay
    /// installed in the surviving VPP, where a stale more-specific keeps
    /// overriding the live table, invisible to verification because it
    /// samples only what the ledger knows.
    ///
    /// [`Self::adopt_vpp_fib`] now seeds the ledger from `ip_route_dump`
    /// before this runs, so the diff below sees what VPP actually holds
    /// and withdraws accordingly. Callers must invoke it first;
    /// `Runtime::start_resync` does. Persisting the installed prefix set
    /// to the state file CONTINUOUSLY was the alternative and is still
    /// not one (1.05M prefixes rewritten on every change); what exists
    /// instead is a one-shot record written by a clean preserving stop
    /// ([`crate::ledger_record`]), which [`Self::seed_ledger`] loads in
    /// place of the dump when every check on it passes.
    ///
    /// A route the ledger records VPP holding through exactly the paths
    /// it resolves to now is NOT queued ([`ResyncPlan::unchanged`]): the
    /// diff pushes differences, not the table. Only paths the ledger
    /// OBSERVED count. Mixed or uncertain dump rows still get re-sent.
    ///
    /// Refreshes the nexthop→device mapping first: a route's
    /// resolvability depends on it, and resolving against a stale map
    /// would classify routes unresolvable for a neighbour that has since
    /// been learned.
    /// Pull live changes from the source into the pending map.
    ///
    /// Returns how many were taken. This only *queues* — sending is
    /// `drain_batch`'s job, exactly as it is for a resync, so there is one
    /// path to VPP rather than a steady-state one and a convergence one
    /// that can disagree.
    ///
    /// **Neighbours before routes**, and the order is load-bearing: a
    /// route whose nexthop the map has never seen is classified
    /// unresolvable, so a new nexthop arriving in the same batch as the
    /// routes that use it would black-hole them for a full resync cycle
    /// if applied the other way round.
    ///
    /// A neighbour that fails hands the **whole remainder** back to the
    /// source — the neighbour that failed, the ones not tried, and every
    /// route in the batch — and only then returns the error.
    /// `drain_changes` is destructive, so returning early with the route
    /// loop unreached dropped that batch's deltas: out of the feed's
    /// pending map, never into ours, retried by nothing. An already-
    /// steered VPP went on forwarding a withdrawn prefix and resolving a
    /// changed nexthop to its old adjacency, with every count clean and
    /// verify unable to see it (verify samples what the ledger believes
    /// installed, and the ledger never learned these existed).
    ///
    /// Handing the routes BACK rather than queueing them here is what
    /// keeps the ordering intact. Queued now, they would install through
    /// an adjacency VPP has just refused — #115's worst finding arriving
    /// through the delta door, which is the trap the note in
    /// [`Self::apply_neighbour`] describes.
    pub fn apply_changes(&mut self, src: &dyn RouteSource, max: usize) -> Result<u64, EngineError> {
        // Before the drain, so a failure here costs nothing: nothing has
        // been taken from the source yet. The skip below consults
        // `neighbours_installed`, and after a transport error mid-neighbour
        // that ledger describes a table VPP may not have — so VPP is asked
        // first. Ordinary ticks have nothing in doubt and this is free.
        if self.transport.is_some() {
            self.reconcile_unacked_neighbours()?;
        }
        let mut changes = src.drain_shared_changes(max);
        self.full_pull_progress = false;
        if changes.is_empty() {
            return Ok(0);
        }
        // A full pull can settle changes without a route write. Keep
        // those distinguishable from a batch of nothing but refusals.
        let mut settled = !changes.neighbours.is_empty();
        let n = changes.len() as u64;
        // The delta door's half of the family filter
        // ([`Self::carries_neighbour`]). Dropped, not handed back: a
        // requeue would only re-serve what this drops again, and the
        // full walk filters the same family.
        changes
            .neighbours
            .retain(|(nh, _)| self.carries_neighbour(*nh));
        // Popped from the back, which reorders nothing that has an order:
        // the feed holds neighbour deltas in a `HashMap`, so the batch
        // arrives in an arbitrary order already, and each entry names a
        // distinct nexthop. What matters is that whatever has not been
        // applied is still in the vec when a failure hands it back.
        while let Some((nh, state)) = changes.neighbours.pop() {
            if let Err(e) = self.apply_neighbour(nh, state.clone()) {
                changes.neighbours.push((nh, state));
                src.requeue_shared(changes);
                return Err(e);
            }
        }
        let families = self.drainer.families();
        self.fib_match_budget = FIB_MATCH_BUDGET_DELTA;
        self.fib_match_spent = Duration::ZERO;
        self.fib_match_halted = None;
        let mut paths = BatchPaths::default();
        for (prefix, nhs) in changes.routes {
            // The delta door's half of the route family filter (see
            // `begin_resync`): never queued, so never pending.
            if !families.carries(prefix) {
                settled = true;
                continue;
            }
            // Shadowed by a local-route: the mirror's view inside a
            // locally delivered prefix never reaches the pending map,
            // on the delta path exactly as at resync. The set tracks
            // presence so health can count what is being suppressed.
            if self.shadows(&prefix) {
                settled = true;
                match nhs {
                    Some(_) => self.shadowed.insert(prefix),
                    None => self.shadowed.remove(&prefix),
                };
                continue;
            }
            match nhs {
                // The router's own connected subnet: out of VPP, and
                // withdrawn in case an earlier update installed it through
                // a real next hop.
                Some(v) if self.kernel_delivered_route(&prefix, &v) => {
                    self.kernel_delivered.insert(prefix);
                    self.pending.withdraw(prefix);
                }
                Some(v) => {
                    self.kernel_delivered.remove(&prefix);
                    match scope_nexthops(prefix, &v) {
                        // VPP holds it through exactly these paths already:
                        // the delta is a replace with itself, and anything
                        // owed from before is an older intent. Skipped as
                        // the resync walk skips it, which is what keeps a
                        // re-queue cheap: a neighbour re-learned after a
                        // loss hands back every route through it, and the
                        // ones VPP never stopped holding cost this check,
                        // not an API call each.
                        Some(scoped) if self.installed_unchanged(prefix, &scoped, &mut paths) => {
                            self.link_local_refused.remove(&prefix);
                            self.pending.discard(prefix);
                            settled = true;
                        }
                        Some(scoped) => {
                            self.link_local_refused.remove(&prefix);
                            let hops = match scoped {
                                std::borrow::Cow::Borrowed(_) => v,
                                std::borrow::Cow::Owned(global) => paths.share(&global),
                            };
                            self.pending.upsert(prefix, hops);
                        }
                        // Only link-local next hops: refused, and withdrawn
                        // in case an earlier update installed it.
                        None => {
                            self.link_local_refused.insert(prefix);
                            self.pending.withdraw(prefix);
                        }
                    }
                }
                None => {
                    self.kernel_delivered.remove(&prefix);
                    self.link_local_refused.remove(&prefix);
                    self.kernel_refused.remove(&prefix);
                    self.pending.withdraw(prefix);
                }
            }
        }
        // After the batch's routes, so the ones it carried are already
        // owed here and are not handed back a second time.
        if !self.requeue_nexthops.is_empty() {
            let nexthops = std::mem::take(&mut self.requeue_nexthops);
            let pending = &self.pending;
            src.requeue_via_except(&nexthops, &|p| pending.owes(p));
        }
        self.full_pull_progress = settled && n >= max as u64;
        Ok(n)
    }

    /// Apply one neighbour delta: program the adjacency in VPP, then
    /// record the mapping that makes routes through it resolvable.
    fn apply_neighbour(
        &mut self,
        nh: IpAddr,
        state: Option<(String, [u8; 6])>,
    ) -> Result<(), EngineError> {
        match state {
            Some((dev, mac)) => {
                // Resolved through the device the delta names, WITHOUT
                // recording it yet — the send comes first and the mapping
                // second.
                //
                // `set_device` alone makes `resolve` return `Some`, so
                // routes through this nexthop classify as resolvable and
                // install — while VPP, which runs without linux-cp and
                // cannot resolve a nexthop adjacency itself, has nothing to send
                // them to. Verification would not catch it either: it
                // checks a route exists on an interface we own,
                // deliberately not that its adjacency resolves. That is
                // #115's worst finding exactly, arriving through the
                // delta door instead of the resync one.
                //
                // Recording it before the send left that door open even
                // when the send FAILED: the mapping survived the error,
                // so the next drain resolved every pending route through
                // an adjacency VPP had refused and installed them clean.
                self.classify(&dev);
                let placed = self.placement_for(nh, &dev, mac, true);
                let old = self
                    .nexthops
                    .resolve(&nh)
                    .and_then(|t| self.port_index.get(&t));
                let new = self
                    .nexthops
                    .target(&dev, placed.as_ref().map(|p| p.port.as_str()))
                    .and_then(|t| self.port_index.get(&t));
                if let Some(idx) = new {
                    // Identical to what VPP acknowledged: nothing to
                    // send. The delta path re-learning a neighbour at
                    // daemon start is routine — the resolver re-reads
                    // the kernel table — and re-adding it walks every
                    // dependent route (the second door of the 5.5 s
                    // adoption blackhole; the first was
                    // `program_neighbours`).
                    if self.neighbours_installed.get(&(idx, nh)) != Some(&mac) {
                        self.send_neighbour(nh, idx, mac, true)?;
                    }
                }
                // Behind a different port than before: the old adjacency
                // goes once its routes have moved (`settle_moves`), or VPP
                // would hold the neighbour on two subifs.
                if let Some(idx) = old.filter(|o| Some(*o) != new) {
                    self.moved_from.push((idx, nh));
                }
                // Reaching a VPP interface it did not reach before: for the
                // first time, again after a loss, through another
                // interface, or (a bridge neighbour) behind another port.
                // Every route through it was judged against the old
                // answer — classified unresolvable, or installed on the old
                // interface — and nothing about the routes themselves
                // changed, so the route source would never re-announce
                // them. They are handed back to be judged again.
                //
                // Every kind of device, not only bridge placements. Until
                // 2026-11-05 only a placement re-queued, so a plain port's
                // next hop that resolved after its routes had drained left
                // them unresolvable until the route source happened to
                // change each one: 486,318 routes via a transit whose
                // neighbour arrived seconds late, after a reboot, recovered
                // at the pace of the BGP replay's churn (tens to hundreds a
                // second) and held the first steer for twenty minutes.
                // Routes VPP already holds through the same paths (a
                // neighbour re-learned after a loss) cost a map pass and no
                // VPP op (`apply_changes`).
                if new.is_some() && old != new {
                    self.requeue_nexthops.push(nh);
                }
                if let Some(port) = placed {
                    if new.is_some() && old != new && old.is_some() {
                        self.placement_moves += 1;
                    }
                    self.nexthops.place(nh, port);
                }
                self.sync_l2fib(nh, &dev, mac)?;
                // Recorded even for a device VPP does not own, where the
                // send above never happened: `resolve` answers `None` for
                // an excluded device either way, so the entry cannot make
                // such a route installable, and leaving it out would make
                // a later loss for the same nexthop look like a mapping
                // that was never learned.
                self.nexthops.set_device(nh, dev);
                Ok(())
            }
            // Forgotten rather than left at its last known device —
            // see `NexthopMap::forget_device`. The routes through it
            // become unresolvable, which is the honest answer and the
            // one health reports.
            //
            // The adjacency is withdrawn from VPP first, while the
            // mapping that names its interface is still there to
            // withdraw it *with*.
            None => {
                if let Some(idx) = self
                    .nexthops
                    .resolve(&nh)
                    .and_then(|t| self.port_index.get(&t))
                {
                    self.send_neighbour(nh, idx, [0; 6], false)?;
                }
                self.release_l2fib(nh)?;
                self.nexthops.forget_device(&nh);
                Ok(())
            }
        }
    }

    pub fn begin_resync(&mut self, src: &dyn RouteSource) -> ResyncPlan {
        // With no judge the walk always commits, so nothing is held: its
        // ops go to the pending map as it finds them.
        let walk = self.start_walk(src, WalkOps::Pending);
        let walked = self.walk_to_end(walk, src);
        self.finish_resync_walk(walked, None)
            .unwrap_or_else(|plan| plan)
    }

    /// [`Self::begin_resync`], with the plan it found put to `judge` before
    /// any of it is committed: `Ok` with the plan if the judge accepted it
    /// and it was queued, `Err` with the plan if it refused and nothing
    /// was.
    ///
    /// ONE walk, judged and committed. For a caller that must bound a diff
    /// before it lands — the steered seeded diff's early door
    /// (`runtime`'s `seeded_diff_refusal`) — the plan the judge accepts is
    /// the plan that reaches the drain. A judge reading one walk and a
    /// second walk committing another was the first version, and the
    /// route source mutates the mirror concurrently while it streams: a
    /// route replaced at constant count, or a next hop lost between the
    /// two, made the committed plan whatever it was, judged or not (review
    /// finding, PR #356).
    ///
    /// On refusal: nothing reached the pending map, and the phase, the
    /// ledger and its `disproved` mark are untouched. What the walk
    /// refreshes about the kernel and the mirror (the nexthop map, the FDB
    /// and bridge-port VLAN reads, the shadowed, kernel-delivered and
    /// link-local-refused sets, the kernel lookups' budget and refusals)
    /// stays refreshed: it describes the world as it is, the status rows
    /// read it, and the next walk rebuilds it from scratch. And the
    /// source's queued route deltas are gone, discarded immediately before
    /// the walk as for every walk (`RouteSource::discard_route_deltas`):
    /// a caller that refuses must not apply deltas until another full
    /// walk has superseded them.
    ///
    /// The same walk, a slice at a time: [`Self::start_resync_walk`].
    pub fn begin_resync_judged(
        &mut self,
        src: &dyn RouteSource,
        judge: &mut dyn FnMut(&ResyncPlan) -> bool,
    ) -> Result<ResyncPlan, ResyncPlan> {
        let walk = self.start_resync_walk(src);
        let walked = self.walk_to_end(walk, src);
        self.finish_resync_walk(walked, Some(judge))
    }

    /// Begin a [`ResyncWalk`]: everything [`Self::begin_resync`] does
    /// before it reads the first route, and nothing after. The walk holds
    /// its ops until [`Self::finish_resync_walk`], judged or not, so a
    /// judge may refuse it there.
    pub fn start_resync_walk(&mut self, src: &dyn RouteSource) -> ResyncWalk {
        self.start_walk(src, WalkOps::Held(Vec::new()))
    }

    /// The start of every resync walk, with its ops queued as found
    /// (`Pending`) or held for the finish (`Held`).
    fn start_walk(&mut self, src: &dyn RouteSource, ops: WalkOps) -> ResyncWalk {
        // Rebuild, not merge. An insert-only refresh leaves a nexthop the
        // source has stopped reporting mapped to its last known device,
        // so a route still naming it resolves as reachable through a
        // stale interface rather than being classified unresolvable —
        // traffic aimed at a neighbour that is gone, invisible to
        // readback verification because verification checks that the
        // route exists on an interface we own, not that its nexthop is
        // the one we meant.
        //
        // The source is authoritative, so an empty snapshot means every
        // route is unresolvable. That is loud by construction — verify
        // fails on `unresolvable > 0` and first-attach steering is
        // blocked — which is the right direction to fail if the
        // neighbour source is broken. Silently keeping stale mappings
        // would forward into the hole instead.
        self.nexthops.forget_devices();
        // Re-read from the kernel: interfaces can be recreated under a
        // running daemon, and a resync starts from what is true now.
        self.nexthops.forget_kinds();
        self.read_fdb();
        self.refresh_untagged();
        // And the router's own addresses. Nothing is handed back to the
        // source: the walk below judges every route against them.
        self.reread_self_networks();
        // Carried families only, so an uncarried neighbour is never
        // mapped: no route can resolve through an adjacency that is
        // never programmed.
        for (nh, dev, mac) in self.carried_neighbours(src) {
            self.classify(&dev);
            if let Some(port) = self.placement_for(nh, &dev, mac, false) {
                self.nexthops.place(nh, port);
            }
            self.nexthops.set_device(nh, dev);
        }
        // A fresh, synchronous walk can only add its own upserts. There
        // is no ledger to diff and no older work for retain to prune.
        // Held walks can yield to the caller, so always keep their diff.
        let pristine = matches!(ops, WalkOps::Pending)
            && self.ledger.is_empty()
            && self.pending.is_empty()
            && self.pending.withheld_len() == 0
            && self.pending.rejected_len() == 0;
        let walk = ResyncWalk {
            stage: WalkStage::Source(None),
            plan: ResyncPlan::default(),
            seen: (!pristine).then(|| SeenPrefixes::new(src.route_count())),
            ops,
            rows: ResyncRows::default(),
            // Rebuilt from this walk, so a prefix the mirror dropped while
            // we were not looking leaves the count too.
            rebuilt: Rebuilt {
                fib_match_budget: FIB_MATCH_BUDGET_RESYNC,
                ..Rebuilt::default()
            },
        };
        // Immediately before the walk, never earlier: what is queued now
        // is what the walk supersedes, and anything written from here on
        // stays a delta. See `RouteSource::discard_route_deltas`. Judged
        // walks too, refused or not: a refusing caller applies no delta
        // until another full walk supersedes them (`begin_resync_judged`).
        src.discard_route_deltas();
        walk
    }

    /// Visit up to `max` more of `walk` (at least one): the route source's
    /// routes in its own order, resuming where the last slice stopped
    /// ([`RouteSource::for_each_route_from`]), then the ledger's prefixes
    /// in key order, withdrawing each the source did not hold. `Done` once
    /// both are exhausted.
    ///
    /// Both cursors are keys, never positions, so neither half skips an
    /// entry present throughout the walk however the source changes
    /// between slices; a route changed behind the source cursor is caught
    /// as a delta, exactly as within one call (the walk has never been a
    /// coherent snapshot of a live source: `RouteSource::for_each_route`).
    /// Nothing between two slices changes the ledger: a deferral holds
    /// every drain while its release walks.
    pub fn walk_resync_slice(
        &mut self,
        mut walk: ResyncWalk,
        src: &dyn RouteSource,
        max: usize,
    ) -> WalkSlice {
        self.swap_rebuilt(&mut walk.rebuilt);
        let mut left = max.max(1);
        walk.rows
            .begin_slice(if self.ledger.is_empty() { 0 } else { left });
        let done = loop {
            if left == 0 {
                break false;
            }
            match walk.stage {
                WalkStage::Source(after) => {
                    let mut paths = BatchPaths::default();
                    let mut visited = 0usize;
                    let next = src.for_each_route_from(after, left, &mut |prefix, nexthops| {
                        visited += 1;
                        self.walk_route(&mut walk, &mut paths, prefix, nexthops);
                    });
                    left = left.saturating_sub(visited);
                    walk.stage = match next {
                        Some(last) => WalkStage::Source(Some(last)),
                        None => WalkStage::Ledger(None),
                    };
                }
                WalkStage::Ledger(after) => {
                    let Some(seen) = &mut walk.seen else {
                        break true;
                    };
                    let mut last = after;
                    for key in self.ledger.known_keys_after(after, left) {
                        left -= 1;
                        last = Some(key);
                        if !seen.contains(&key) {
                            let prefix = key.into();
                            walk.ops.put(&mut self.pending, WalkOp::Withdraw(prefix));
                            walk.plan.withdrawals += 1;
                            walk.plan.family_mut(&prefix).withdrawals += 1;
                        }
                    }
                    if left > 0 {
                        break true;
                    }
                    walk.stage = WalkStage::Ledger(last);
                }
            }
        };
        self.swap_rebuilt(&mut walk.rebuilt);
        if done {
            WalkSlice::Done(WalkedResync(walk))
        } else {
            WalkSlice::More(walk)
        }
    }

    /// Every slice of `walk` at once.
    fn walk_to_end(&mut self, mut walk: ResyncWalk, src: &dyn RouteSource) -> WalkedResync {
        loop {
            match self.walk_resync_slice(walk, src, usize::MAX) {
                WalkSlice::More(more) => walk = more,
                WalkSlice::Done(walked) => return walked,
            }
        }
    }

    /// Judge and commit a walk every slice of which is done: the end of
    /// [`Self::begin_resync`], and with a judge of
    /// [`Self::begin_resync_judged`], whose contract this keeps. `Ok` with
    /// the plan when there is no judge or it accepted, and the walk's ops
    /// are queued; `Err` with the plan when it refused, and nothing was.
    /// Either way what the walk rebuilt replaces the engine's.
    pub fn finish_resync_walk(
        &mut self,
        walk: WalkedResync,
        judge: Option<&mut dyn FnMut(&ResyncPlan) -> bool>,
    ) -> Result<ResyncPlan, ResyncPlan> {
        let WalkedResync(ResyncWalk {
            plan,
            seen,
            ops,
            mut rebuilt,
            ..
        }) = walk;
        self.swap_rebuilt(&mut rebuilt);
        if let Some(judge) = judge {
            if !judge(&plan) {
                return Err(plan);
            }
        }

        // The commit point. The ledger is rebuilt from here, so no verify
        // has disproved the one it becomes (`disproved`).
        self.phase = Some(Phase::Resync);
        self.disproved = false;
        if let WalkOps::Held(held) = ops {
            for op in held {
                op.apply(&mut self.pending);
            }
        }

        // Drop leftovers from an aborted resync. Those prefixes live only
        // in the pending map — never classified, so the ledger cannot see
        // them and the withdrawal loop above cannot reach them. Without
        // this, a prefix the source dropped between an aborted resync and
        // this one keeps its stale upsert and gets installed later,
        // against a snapshot that no longer advertises it.
        //
        // Dropped rather than withdrawn: the ledger never knew them, so
        // VPP never received them, and a withdrawal for a route that was
        // never installed is a wasted round trip inside the convergence
        // budget.
        if let Some(mut seen) = seen {
            let ledger = &self.ledger;
            self.pending
                .retain_keys(|key| seen.contains(key) || ledger.contains_key(key));
        }

        // Anything parked at the high-water mark gets another chance:
        // withdrawals in this same plan may have freed the headroom.
        self.pending.release_withheld();
        if plan.shadowed > 0 {
            // The operator-visible proof the shadowing is doing its
            // job — the reference primary expects exactly its poisoned
            // host route here, and a jump in this number is a mirror
            // change worth reading about in `packetframe status`.
            tracing::info!(
                shadowed = plan.shadowed,
                "local-route shadowing suppressed mirror routes this resync"
            );
        }
        Ok(plan)
    }

    /// Exchange what a resync walk rebuilds ([`Rebuilt`]) with the
    /// engine's own: in for a slice and out after it, in for good at the
    /// finish.
    fn swap_rebuilt(&mut self, r: &mut Rebuilt) {
        std::mem::swap(&mut self.shadowed, &mut r.shadowed);
        std::mem::swap(&mut self.kernel_delivered, &mut r.kernel_delivered);
        std::mem::swap(&mut self.link_local_refused, &mut r.link_local_refused);
        std::mem::swap(&mut self.kernel_refused, &mut r.kernel_refused);
        std::mem::swap(&mut self.fib_match_budget, &mut r.fib_match_budget);
        std::mem::swap(&mut self.fib_match_spent, &mut r.fib_match_spent);
        std::mem::swap(&mut self.fib_match_halted, &mut r.fib_match_halted);
    }

    /// One route of a resync walk's source half.
    fn walk_route(
        &mut self,
        walk: &mut ResyncWalk,
        paths: &mut BatchPaths,
        prefix: IpPrefix,
        nexthops: &[IpAddr],
    ) {
        let ResyncWalk {
            plan, seen, ops, ..
        } = walk;
        // A family VPP does not carry never enters the diff — the
        // route-side twin of the neighbour filter
        // ([`Self::carried_neighbours`]). Dropped by the drainer
        // anyway, but only after being counted as an upsert and held
        // in the pending map, so the plan's numbers and the map's size
        // described a table VPP was never going to hold. Not in `seen`
        // either, which is harmless because the ledger never holds an
        // uncarried prefix (the drainer, the dump and the seed all
        // filter it) and so no withdrawal can be derived for one.
        if !self.drainer.families().carries(prefix) {
            plan.out_of_family += 1;
            return;
        }
        if self.shadows(&prefix) {
            // Deliberately NOT in `seen`: if the ledger holds a
            // stale install of a shadowed prefix (a pre-local-route
            // run, or adoption), the withdrawal loop below is what
            // cleans it out of VPP.
            self.shadowed.insert(prefix);
            plan.shadowed += 1;
            return;
        }
        // Same reasoning: not in `seen`, so a stale install goes.
        if self.kernel_delivered_route(&prefix, nexthops) {
            self.kernel_delivered.insert(prefix);
            plan.kernel_delivered += 1;
            return;
        }
        // Link-local next hops dropped; with none left the route is
        // refused — not in `seen` either, so a stale install goes.
        let Some(scoped) = scope_nexthops(prefix, nexthops) else {
            self.link_local_refused.insert(prefix);
            plan.link_local_refused += 1;
            return;
        };
        if let Some(seen) = seen {
            seen.insert(prefix.into());
        }
        // Unchanged: VPP holds this prefix through exactly the paths
        // it resolves to now, so re-sending it would replace a route
        // with itself. Anything owed for it from before this walk is
        // an OLDER intent, and goes.
        let row = walk.rows.lookup(&self.ledger, prefix.into());
        if row
            .and_then(|(_, via)| via)
            .is_some_and(|via| self.matches_paths(via, &scoped, paths))
        {
            ops.put(&mut self.pending, WalkOp::Discard(prefix));
            plan.unchanged += 1;
            return;
        }
        // A route VPP holds (or has been handed) through other paths,
        // or through none it can resolve now: the upsert replaces, or
        // removes, one it forwards on. Otherwise it adds one, whether
        // or not a next hop resolves at this moment: see
        // [`Disturbance`].
        if matches!(
            row.map(|(state, _)| state),
            Some(crate::sink::RouteState::Installed | crate::sink::RouteState::Installing { .. })
        ) {
            plan.family_mut(&prefix).replaces += 1;
        } else {
            plan.family_mut(&prefix).additions += 1;
        }
        ops.put(
            &mut self.pending,
            WalkOp::Upsert(prefix, paths.share(&scoped)),
        );
        plan.upserts += 1;
    }

    /// Whether VPP is recorded holding `prefix` through exactly the wire
    /// paths `nexthops` would be installed through right now.
    ///
    /// The same resolution, encoding and cap the drainer applies, and the
    /// same canonical form it records on acknowledgement
    /// ([`crate::fib_sync::path_set_of`]), so "unchanged" here means
    /// "the drainer would send what VPP already has". Any doubt — an
    /// unresolvable nexthop, an interface without an index yet, paths the
    /// ledger never observed — answers no, which costs a re-send and
    /// nothing else.
    fn installed_unchanged(
        &self,
        prefix: IpPrefix,
        nexthops: &[IpAddr],
        paths: &mut BatchPaths,
    ) -> bool {
        let Some(via) = self.ledger.installed_via(prefix) else {
            return false;
        };
        self.matches_paths(via, nexthops, paths)
    }

    fn matches_paths(&self, via: PathSetId, nexthops: &[IpAddr], paths: &mut BatchPaths) -> bool {
        paths.lookup(nexthops, || self.desired_path_id(nexthops)) == Some(via)
    }

    fn desired_path_id(&self, nexthops: &[IpAddr]) -> Option<PathSetId> {
        // A singleton is already canonical and below the cap. Use the
        // same wire key without allocating three intermediate vectors.
        if let &[nh] = nexthops {
            let target = self.nexthops.resolve(&nh)?;
            let index = self.port_index.get(&target)?;
            return self
                .ledger
                .find_paths(&[crate::fib_sync::installed_path_key(nh, index)]);
        }
        self.ledger
            .find_paths(&path_set_of(&self.wire_paths(nexthops)?))
    }

    /// The wire paths `nexthops` would be installed through right now, or
    /// `None` when none resolves or an interface has no index yet. The
    /// same resolution, encoding and cap the drainer applies, for
    /// [`Self::installed_unchanged`] to compare with what VPP acknowledged.
    fn wire_paths(&self, nexthops: &[IpAddr]) -> Option<Vec<FibPath>> {
        let resolved: Vec<ResolvedPath> = nexthops
            .iter()
            .filter_map(|nh| {
                self.nexthops.resolve(nh).map(|target| ResolvedPath {
                    nexthop: *nh,
                    target,
                })
            })
            .collect();
        if resolved.is_empty() {
            return None;
        }
        let mut paths = build_paths(&resolved, &self.port_index)?;
        cap_paths(&mut paths);
        Some(paths)
    }

    /// Pace a stalled drain unless the source just advanced a full
    /// batch without writes and there is still more to pull.
    pub(crate) fn retry_only(&self, source: &dyn RouteSource) -> bool {
        self.retry_only && !(self.full_pull_progress && source.backlog() > 0)
    }

    /// Push one bounded batch. `Ok(true)` = nothing left pending.
    pub fn drain_batch(&mut self) -> Result<(bool, DrainStats), EngineError> {
        self.arm_timeout();
        // Resolve through the current map. Captured by reference so the
        // drainer sees the same mapping the ledger was classified
        // against.
        let nexthops = &self.nexthops;
        let resolve = move |addrs: &[IpAddr]| -> Vec<ResolvedPath> {
            addrs
                .iter()
                .filter_map(|nh| {
                    nexthops.resolve(nh).map(|target| ResolvedPath {
                        nexthop: *nh,
                        target,
                    })
                })
                .collect()
        };

        let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
        // Count after importing live changes. A refusal or a missing
        // interface merely moves the same debt between maps. Acknowledged
        // work can release parked routes and increase the pending count.
        let before = self.pending.len();
        match self.drainer.drain(
            &mut self.pending,
            &mut self.ledger,
            &resolve,
            &self.port_index,
            t,
            DRAIN_BATCH,
        ) {
            Ok(stats) => {
                let done = self.pending.is_empty();
                self.retry_only =
                    !done && stats.installed + stats.withdrawn == 0 && self.pending.len() >= before;
                Ok((done, stats))
            }
            Err((_, e)) => {
                // The drainer has already requeued everything it did not
                // get an acknowledgement for; the socket is what is
                // broken.
                self.disconnect();
                Err(EngineError::Transport(e))
            }
        }
    }

    /// Drain the routes overlapping `destinations` before every other:
    /// the inbound-first steer's order
    /// ([`crate::sink::PendingMap::set_priority`]). Empty restores key
    /// order.
    pub fn set_inbound_first(&mut self, destinations: Vec<IpPrefix>) {
        self.pending.set_priority(destinations);
    }

    /// Route ops still owed for prefixes overlapping `destinations`,
    /// active or parked.
    pub fn owed_within(&self, destinations: &[IpPrefix]) -> u64 {
        self.pending.owed_within(destinations)
    }

    /// The ledger's routes overlapping `destinations`, by state.
    pub fn subset_counts(&self, destinations: &[IpPrefix]) -> crate::sink::SubsetCounts {
        self.ledger.subset_counts(destinations)
    }

    /// The inbound-first steer's subset verify
    /// ([`crate::verify::verify_inbound`]). Kept out of `last_verify`: it
    /// vouches for the subset only, and the first-steer hold reads that
    /// record for the whole table.
    pub fn run_inbound_verify(
        &mut self,
        destinations: &[IpPrefix],
    ) -> Result<VerifyOutcome, EngineError> {
        self.arm_timeout();
        self.verify_seed = next_seed(self.verify_seed);
        let seed = self.verify_seed;
        let Some(t) = self.transport.as_mut() else {
            return Err(EngineError::NotConnected);
        };
        match crate::verify::verify_inbound(
            t,
            &self.ledger,
            &self.port_index,
            destinations,
            DEFAULT_SAMPLE,
            seed,
        ) {
            Ok(mut outcome) => {
                // The inbound-first steer diverts traffic into VPP before
                // the full verify runs, so it needs the port-queue check
                // as much as the full steer does: a dead buffer pool
                // passes every probe here too (`crate::queue_health`).
                match self.queue_fault_scan(&[], false) {
                    Ok(scan) => outcome.queue_faults = scan.faults,
                    Err(e) => {
                        self.disconnect();
                        return Err(EngineError::Transport(e));
                    }
                }
                Ok(outcome)
            }
            Err(e) => {
                self.disconnect();
                Err(EngineError::Transport(e))
            }
        }
    }

    /// Verify a fresh random sample, comparing paths after dump adoption.
    pub fn run_verify(&mut self) -> Result<Verdict, EngineError> {
        self.run_verify_paths(false)
    }

    /// [`Self::run_verify`], optionally comparing each probe's paths with
    /// the ledger's record of them — for a ledger seeded from a preserved
    /// record, where those paths are the claim being tested (see
    /// [`crate::verify::verify_paths`]).
    pub fn run_verify_paths(&mut self, check_paths: bool) -> Result<Verdict, EngineError> {
        // Transport first. Setting the phase before this check leaves it
        // stuck on `Verify` when the early return fires, and a phase
        // that never clears is a convergence the loop believes is still
        // running — so `may_restart` stays false and the supervisor can
        // never recover. Own test caught it; keep the order.
        if self.transport.is_none() {
            return Err(EngineError::NotConnected);
        }
        self.phase = Some(Phase::Verify);
        // On a transport failure the phase is KEPT. The supervisor is
        // still converging — a lost connection resumes the verify, a
        // protocol fault aborts it (`abort_convergence` clears this) — and
        // the socket deadline keys on the phase. Cleared here, the
        // reconnect and the post-loss probe of an unsteered verify ran
        // under the steady 1.5 s while the detector allowed 10 s: the
        // mismatch `Phase::Attach` removes, recreated one step later
        // (review finding, PR #272).
        let verdict = self.verify_pass(check_paths || self.verify_readback)?;
        self.verify_readback = false;
        Ok(verdict)
    }

    /// Re-run verify outside a convergence, to refresh a verdict the
    /// table has outgrown ([`crate::verify::ReverifySchedule`]). The same
    /// pass as [`Self::run_verify`] and the same recorded outcome; what
    /// differs is that this is not a convergence step. No phase is set, so
    /// the socket deadline is the steady one the wedge detector judges this
    /// state by — a converging deadline here would let one slow reply hold
    /// the loop past the budget the detector publishes — and a failure
    /// leaves nothing behind for an abort to clear. The caller hands the
    /// verdict to no supervisor. Paths are never compared: a seeded ledger
    /// is judged once, by the convergence that seeded it.
    pub fn refresh_verify(&mut self) -> Result<VerifyOutcome, EngineError> {
        if self.transport.is_none() {
            return Err(EngineError::NotConnected);
        }
        self.verify_pass(false).map(|v| v.outcome)
    }

    /// One verify pass over a connected transport, under whatever phase
    /// the caller set.
    fn verify_pass(&mut self, check_paths: bool) -> Result<Verdict, EngineError> {
        self.arm_timeout();
        self.verify_seed = next_seed(self.verify_seed);
        let seed = self.verify_seed;

        let active = self.active_egress_indices();
        let Some(t) = self.transport.as_mut() else {
            return Err(EngineError::NotConnected);
        };
        match verify_paths(
            t,
            &self.ledger,
            &self.port_index,
            &active,
            DEFAULT_SAMPLE,
            seed,
            check_paths,
            self.drainer.families(),
        ) {
            Ok(mut outcome) => {
                // `in_use` judged against the links this pass just read,
                // as the steer gate's own scan does ([`Self::dead_members`]).
                self.last_dead_scan = Some(outcome.dead_interfaces.clone());
                let mut dead = std::mem::take(&mut outcome.dead_interfaces);
                self.rejudge_in_use(&mut dead);
                outcome.dead_interfaces = dead;
                // The FIB can be right and a port still pass nothing: a
                // buffer pool that never initialised leaves it up, linked
                // and routed (`crate::queue_health`).
                match self.queue_fault_scan(&[], false) {
                    Ok(scan) => outcome.queue_faults = scan.faults,
                    Err(e) => {
                        // As below: "could not ask", not a verdict.
                        self.disconnect();
                        return Err(EngineError::Transport(e));
                    }
                }
                let counts = self.counts();
                outcome.unexempted_local = counts.unexempted_local;
                // The pass read the ledger's count, which holds the routes
                // waiting on exchange members too; those fail nothing.
                outcome.unresolvable = counts.unresolvable;
                outcome.ix_waiting = counts.ix_waiting;
                // IPv4's only: IPv6's are named from the live ledger when
                // the verdict is rendered (`verify::V6Ledger`).
                outcome.unresolvable_named = self.unresolvable_named(false);
                outcome.ix_waiting_named = self.ix_waiting_named();
                self.disproved |= outcome.any_mismatch();
                self.last_verify = Some(outcome.clone());
                // The pass dumped the interfaces too, and that is now the
                // newest link observation: `latest_dead` prefers the cache,
                // so leaving an older steer-gate scan there kept the ports
                // row and `steered_but_broken` on it while this verdict
                // named a member gone dark (review finding).
                self.last_dead_scan = Some(outcome.dead_interfaces.clone());
                self.phase = None;
                // The gate the ledger has always been able to answer and
                // nothing asked.
                let may_steer = !self.counts().blocks_first_steer();
                Ok(Verdict { outcome, may_steer })
            }
            Err(e) => {
                self.disconnect();
                // Deliberately does NOT record a `last_verify`: a
                // transport failure is not a verdict on the FIB, and
                // storing it as a failed verify would report "FIB is
                // wrong" for what is actually "we could not ask".
                Err(EngineError::Transport(e))
            }
        }
    }

    /// The queues of VPP's ports that cannot pass traffic
    /// ([`crate::queue_health`]): ONE `show device debug`, and a second
    /// [`crate::queue_health::TX_RECHECK`] later only when a send queue
    /// reads full, since one full reading can be a burst; with `buffers`,
    /// ONE `show buffers`; and `sq_errors`, the send-queue errors VPP's
    /// NIC library has logged in this VPP's life
    /// ([`crate::queue_health::nic_sq_errors`]). A VPP that refuses a
    /// command judges nothing from it. Verify's read (without the pool:
    /// one reading of it during a burst is not a fault, and verify has no
    /// persistence to tell the two apart), and the steady-state watch's
    /// ([`crate::queue_health::QueueWatch`]).
    pub(crate) fn queue_fault_scan(
        &mut self,
        sq_errors: &[crate::queue_health::SqError],
        buffers: bool,
    ) -> Result<crate::queue_health::QueueScan, TransportError> {
        use crate::queue_health;
        let mut scan = queue_health::QueueScan::default();
        if let Some(first) = self.device_debug()? {
            let first = queue_health::parse(&first);
            let second = if queue_health::tx_suspect(&first) {
                std::thread::sleep(queue_health::TX_RECHECK);
                self.device_debug()?.map(|t| queue_health::parse(&t))
            } else {
                None
            };
            scan.faults = queue_health::faults(&first, second.as_deref());
            if !sq_errors.is_empty() {
                let disabled = queue_health::sq_disabled_faults(&first, sq_errors);
                // A disabled queue the full-queue check also caught is
                // one fault: the NIC's reason is the better one.
                scan.faults.retain(|f| {
                    !disabled
                        .iter()
                        .any(|d| d.device == f.device && d.queue == f.queue)
                });
                scan.faults.extend(disabled);
            }
            scan.negative = queue_health::negative_counts(&first);
        }
        if !buffers {
            return Ok(scan);
        }
        if let Some(text) = self.cli_text(queue_health::BUFFERS_COMMAND)? {
            scan.faults
                .extend(queue_health::buffer_faults(&queue_health::parse_buffers(
                    &text,
                )));
        }
        Ok(scan)
    }

    /// `show device debug` over `cli_inband`; `None` when there is no
    /// transport or VPP refused the command.
    fn device_debug(&mut self) -> Result<Option<String>, TransportError> {
        let r = self.cli_text(crate::queue_health::COMMAND)?;
        if r.is_none() {
            tracing::debug!(
                "`{}` refused; port queues are not checked",
                crate::queue_health::COMMAND
            );
        }
        Ok(r)
    }

    /// One CLI command's output over `cli_inband`; `None` when there is
    /// no transport or VPP refused the command. For reads only: the
    /// queue scan, and the report written before a stuck-queue restart
    /// ([`crate::queue_report`]).
    pub(crate) fn cli_text(&mut self, cmd: &str) -> Result<Option<String>, TransportError> {
        let Some(t) = self.transport.as_mut() else {
            return Ok(None);
        };
        let r = t.request::<CliInband, CliInbandReply>(CliInband {
            context: 0,
            cmd: cmd.into(),
        })?;
        Ok((r.retval == 0).then_some(r.reply))
    }

    /// Every owned member interface that cannot forward right now,
    /// from a fresh `sw_interface_dump`. The steer gate's read — see
    /// [`crate::verify::dead_interface_scan`] for why it must be fresh
    /// rather than the last verify's recorded outcome.
    pub fn dead_members(&mut self) -> Result<Vec<crate::verify::DeadInterface>, EngineError> {
        #[cfg(test)]
        if let Some(dead) = self.test_dead_members.clone() {
            // Caches like the real path, or a test would exercise a
            // `port_links` that never sees a scan.
            self.last_dead_scan = Some(dead.clone());
            return Ok(dead);
        }
        let active = self.active_egress_indices();
        let Some(t) = self.transport.as_mut() else {
            return Err(EngineError::NotConnected);
        };
        let mut scan = crate::verify::dead_interface_scan(t, &self.port_index.indices(), &active)
            .map_err(EngineError::Transport)?;
        // Kept for the health surface. A FAILED scan deliberately leaves
        // the previous one standing rather than clearing it: "we could
        // not look" is not evidence a dark port came back, and the
        // steer gate refuses on that error anyway.
        self.last_dead_scan = Some(scan.clone());
        // `in_use` again against THIS scan's links: a flooding
        // neighbour's domain counts only when all its members are dark,
        // which the set computed before the scan judged from an older one.
        self.rejudge_in_use(&mut scan);
        self.last_dead_scan = Some(scan.clone());
        Ok(scan)
    }

    /// Interfaces at least one static neighbour lives on — the set of
    /// egresses the FIB can actually choose, since every route the sink
    /// installs resolves through a neighbour it installed. Unacked
    /// neighbours count too: "VPP might hold an adjacency here" is
    /// enough to treat the interface as in use, in the direction that
    /// over-blocks rather than under-blocks a steer.
    ///
    /// A BVI is always up, so through one the egress is the member the
    /// neighbour's L2FIB entry pins — or, for one that floods, every
    /// member. Those are what the link gate must see as in use; the BVI
    /// alone would let a steer start over a dark trunk (review finding).
    ///
    /// Except that a flooding neighbour is reached through any live member
    /// of the domain: VPP floods every member, so a dark one only drops
    /// its own copy. Its members count as in use only when none of them
    /// is live, by the freshest link observation ([`Self::latest_dead`]).
    /// Otherwise a just-promoted HA standby, whose FDB is cold and whose
    /// neighbours all flood, could not steer while one trunk is dark,
    /// until every bridged host had been heard on a live one.
    ///
    /// **IPv4's gate, under `v6 on`.** Only adjacencies an IPv4 route can
    /// use count: every v4 neighbour, plus any v6 neighbour an installed
    /// v4 route is recorded going through (RFC 8950 — no production feed
    /// sends one, but the gate must not miss it if one appears). A member
    /// whose only adjacencies are the unsteered v6 table's is idle to
    /// IPv4: dark, it degrades `fib-v6` ([`FamilyCounts::dark_egress`])
    /// and never refuses a v4 steer. A v4 route adopted from a dump whose
    /// paths were never observed contributes no v6 next hop here; the
    /// adoption's resync re-sends it through observed paths before any
    /// steer, and verify's probes still see its interface. Under `V4Only`
    /// every neighbour is v4, so this is exactly the set it always was.
    ///
    /// [`FamilyCounts::dark_egress`]: crate::sink::FamilyCounts::dark_egress
    fn active_egress_indices(&self) -> std::collections::HashSet<u32> {
        if !self.drainer.families().carries_v6() {
            return self.egress_indices(|_| true);
        }
        let v6_via_v4: HashSet<IpAddr> = self
            .ledger
            .v4_nexthops()
            .into_iter()
            .filter(IpAddr::is_ipv6)
            .collect();
        self.egress_indices(|nh| nh.is_ipv4() || v6_via_v4.contains(nh))
    }

    /// Interfaces the admitted neighbours' adjacencies egress, with BVIs
    /// expanded to their members (see [`Self::active_egress_indices`]).
    fn egress_indices(&self, admit: impl Fn(&IpAddr) -> bool) -> std::collections::HashSet<u32> {
        let on: Vec<(u32, IpAddr)> = self
            .neighbours_installed
            .keys()
            .copied()
            .chain(self.neighbours_unacked.iter().copied())
            .filter(|(_, nh)| admit(nh))
            .collect();
        let mut active: std::collections::HashSet<u32> = on.iter().map(|(i, _)| *i).collect();
        let dead: std::collections::HashSet<u32> = self
            .latest_dead()
            .iter()
            .filter(|d| !(d.admin_up && d.link_up))
            .map(|d| d.sw_if_index)
            .collect();
        for (vid, bvi) in self.port_index.bvis() {
            for (_, nh) in on.iter().filter(|(i, _)| *i == bvi) {
                match self.l2fib_of.get(nh).and_then(|k| self.l2fib.get(k)) {
                    Some((member, _)) => {
                        active.insert(*member);
                    }
                    None => {
                        let members = self.bd_members.get(&vid).into_iter().flatten();
                        let all_dark = self
                            .bd_members
                            .get(&vid)
                            .into_iter()
                            .flatten()
                            .all(|m| dead.contains(m));
                        if all_dark {
                            active.extend(members);
                        }
                    }
                }
            }
        }
        active
    }

    /// Abandon whatever convergence step is in flight.
    ///
    /// Only clears the engine's own view. The pending map is left
    /// exactly as it is — those routes are still owed, and dropping them
    /// would make an aborted resync silently lose work that no later
    /// event would restore.
    pub fn abort_convergence(&mut self) {
        self.phase = None;
    }

    /// Forget everything learned from a VPP that is gone.
    ///
    /// Called when the process dies, and load-bearing for correctness on
    /// restart: interface indices are per-VPP-instance, so reusing them
    /// against a fresh process would install every route onto whatever
    /// interface happened to land on that index. The ledger is cleared
    /// for the same reason — a new VPP's FIB is empty, and claiming
    /// otherwise would let readback verification sample routes that were
    /// never installed and, worse, let `blocks_first_steer` read as
    /// clean.
    pub fn on_process_gone(&mut self) {
        self.disconnect();
        self.attached.clear();
        // The counters died with the process; a stale total would read
        // as "no new drops" across a restart that reset it to zero.
        self.null_drops = None;
        self.neighbour_counters = None;
        self.arp_replies_sent = None;
        self.sample_neighbor_stats_next = false;
        self.port_index = PortIndex::default();
        // The state file's recorded indices belong to the dead instance
        // too. Keeping them meant the replacement process was handed
        // indices its interface dump cannot contain, so `attach_ports`
        // answered `StaleIndex` — correctly, it cannot tell whether a
        // live FIB still references them — and every recovery after an
        // adopted-process failure was driven straight back into teardown.
        self.recorded_indices.clear();
        // Same reasoning, one interface further: the loopback belonged
        // to the dead process. Keeping its index would have the next
        // attach unnumber every member to an interface that no longer
        // exists — which VPP would refuse, or worse accept.
        self.loop_index = None;
        // And the address read back on it.
        self.icmp6_source = None;
        // The attached routes died with the FIB they sat in, and the next
        // attach decides afresh which wait.
        self.attached_at.clear();
        self.attached_waiting.clear();
        // The neighbour ledger describes the dead instance's table.
        self.neighbours_installed.clear();
        self.moved_from.clear();
        self.l2fib.clear();
        self.l2fib_of.clear();
        self.bd_members.clear();
        self.nexthops.forget_bvis();
        // And so does the doubt about it: whatever the dead VPP did or did
        // not apply is moot, and carrying the keys over would make the
        // replacement's first delta pay for a dump that can only confirm
        // an empty table.
        self.neighbours_unacked.clear();
        // The ip6 state belonged to the dead process too.
        self.ip6_ready.clear();
        // And the hand-back path's VPP half; the kernel half stays.
        if let Some(hb) = self.handback.as_mut() {
            hb.vpp_gone();
        }
        self.pending = PendingMap::new();
        self.ledger = self.fresh_ledger();
        self.verify_readback = false;
        self.phase = None;
        self.last_verify = None;
        self.disproved = false;
        self.last_dead_scan = None;
    }

    /// Whether the ledger holds an opinion about any prefix — the
    /// adopted paths' "VPP's FIB has been learned" test.
    pub fn ledger_is_empty(&self) -> bool {
        self.ledger.is_empty()
    }

    /// Forget the route ledger without touching VPP: a seeded ledger that
    /// verify disproved describes nothing, and the dump that follows
    /// needs an empty ledger to read into (it no-ops on a populated one).
    /// Owed work in the pending map stays owed.
    pub fn discard_ledger(&mut self) {
        self.ledger = self.fresh_ledger();
        self.verify_readback = false;
        // What the dump reads in is VPP's own FIB, which no verify of the
        // discarded ledger says anything about (`disproved`).
        self.disproved = false;
    }

    /// Seed an EMPTY ledger from a preserved record: every entry
    /// installed, through the paths the record names.
    ///
    /// Refuses — seeding nothing — when the ledger is not empty (this is
    /// adoption only, and a populated ledger means VPP was already
    /// learned another way), and when a recorded path names an interface
    /// this attach does not own: the record then describes a different
    /// set of interfaces than the one just attached, and seeding it would
    /// hand the diff paths that point nowhere. Entries of a family VPP
    /// does not carry are skipped, exactly as the dump skips them.
    pub fn seed_ledger(&mut self, body: &crate::ledger_record::LedgerBody) -> Result<u64, String> {
        if !self.ledger_is_empty() {
            return Err("the route ledger is already populated".into());
        }
        if let Some(p) = body
            .path_sets
            .iter()
            .flatten()
            .find(|p| !self.port_index.owns(p.sw_if_index))
        {
            return Err(format!(
                "a recorded path via {} egresses sw_if_index {}, which this attach does not \
                 own",
                p.nexthop, p.sw_if_index
            ));
        }
        let ids: Vec<crate::sink::PathSetId> = body
            .path_sets
            .iter()
            .map(|set| {
                self.ledger
                    .intern_paths(&crate::sink::canonical_paths(set.clone()))
            })
            .collect();
        let mut seeded = 0u64;
        for (prefix, set) in &body.entries {
            if !self.drainer.families().carries(*prefix) {
                continue;
            }
            self.ledger
                .adopt_recorded(*prefix, set.map(|i| ids[i as usize]));
            seeded += 1;
        }
        Ok(seeded)
    }

    /// The ledger as a preserving stop records it: every installed prefix
    /// with the path set acknowledged by VPP or observed on readback.
    ///
    /// Refused while anything is `Installing` — a request whose answer
    /// never came back is exactly what a record cannot describe, since VPP
    /// may or may not hold it.
    #[allow(clippy::type_complexity)]
    pub fn preservable_ledger(
        &self,
    ) -> Result<(Vec<Vec<crate::sink::PathKey>>, Vec<(IpPrefix, Option<u32>)>), String> {
        let c = self.ledger.counts();
        let v6 = self.ledger.v6_counts();
        if c.installing + v6.installing > 0 {
            return Err(format!(
                "{} route(s) are still awaiting VPP's acknowledgement",
                c.installing + v6.installing
            ));
        }
        let mut dense: std::collections::HashMap<crate::sink::PathSetId, u32> =
            std::collections::HashMap::new();
        let mut sets: Vec<Vec<crate::sink::PathKey>> = Vec::new();
        let mut entries = Vec::with_capacity((c.installed + v6.installed) as usize);
        for (prefix, via) in self.ledger.installed_entries() {
            let set = via.map(|id| {
                *dense.entry(id).or_insert_with(|| {
                    sets.push(self.ledger.paths_of(id).unwrap_or_default().to_vec());
                    (sets.len() - 1) as u32
                })
            });
            entries.push((prefix, set));
        }
        Ok((sets, entries))
    }

    /// VPP's per-length route counts for every family it carries — the
    /// preserved ledger's "nothing changed since" check (see
    /// [`crate::ledger_record::FibFingerprint`]).
    ///
    /// `Ok(None)` when VPP answered but not with something readable: a
    /// refused command or an output with no table in it. That is "cannot
    /// establish", and the caller must treat it as a mismatch, never as
    /// an empty table that happens to match an empty record.
    pub fn fib_fingerprint(
        &mut self,
    ) -> Result<Option<crate::ledger_record::FibFingerprint>, EngineError> {
        self.arm_timeout();
        let mut fp = crate::ledger_record::FibFingerprint::default();
        for &is_ip6 in self.drainer.families().dump_families() {
            let t = self.transport.as_mut().ok_or(EngineError::NotConnected)?;
            let reply = match t.request::<CliInband, CliInbandReply>(CliInband {
                context: 0,
                cmd: crate::ledger_record::FibFingerprint::command(is_ip6).into(),
            }) {
                Ok(r) => r,
                Err(e) => {
                    self.disconnect();
                    return Err(EngineError::Transport(e));
                }
            };
            if reply.retval != 0 || fp.absorb(&reply.reply) == 0 {
                return Ok(None);
            }
        }
        Ok(Some(fp))
    }

    fn ledger_capacity(&self) -> Capacity {
        // Capacity is a policy, not observed state, so it survives the
        // process it was applied to.
        self.ledger.capacity()
    }

    /// An empty ledger under the same policies as this one: its capacity
    /// and its exchange LANs, which are config, not observed state.
    fn fresh_ledger(&self) -> RouteLedger {
        let mut ledger = RouteLedger::new(self.ledger_capacity());
        ledger.set_ix_nets(self.ledger.ix_nets());
        ledger
    }

    /// The route capacity in force — the high-water policy derived from
    /// the operator's `expected-routes`. The pre-dump deferral floor is
    /// computed from this, because at that point the adopted table's
    /// size is unknowable: reading it is exactly the thing being
    /// deferred.
    pub fn route_capacity(&self) -> u64 {
        self.ledger.capacity().high_water()
    }
}

/// splitmix64. Deterministic successor so verify samples differ per pass
/// while staying replayable from the recorded seed.
/// The adj-fib signature: a HOST route whose prefix is its own nexthop.
///
/// `nh` is the path's 16-byte wire address (v4 in the first four bytes,
/// zero-padded — the same layout `Prefix.address.un` uses), so equality
/// over the whole union plus the host length is the exact test. See
/// [`ConvergenceEngine::looks_self_installed`] for why this exists.
fn is_neighbour_adj_fib(route: &IpRoute, nh: &[u8; 16]) -> bool {
    let host = match route.prefix.address.af {
        crate::vpp_api::generated::ADDRESS_IP4 => route.prefix.len == 32,
        _ => route.prefix.len == 128,
    };
    host && route.prefix.address.un.0 == *nh
}

/// An `unresolvable-accept6` prefix as the ledger keys a route. Host
/// bits are refused at parse, so the network is the prefix as written.
fn accept_key(a: &packetframe_common::config::Ipv6Prefix) -> IpPrefix {
    IpPrefix::V6 {
        addr: a.network().octets(),
        prefix_len: a.prefix_len,
    }
}

/// `addr/len`, as `ip route` prints it.
fn cidr(p: &IpPrefix) -> String {
    match *p {
        IpPrefix::V4 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv4Addr::from(addr))
        }
        IpPrefix::V6 { addr, prefix_len } => {
            format!("{}/{prefix_len}", std::net::Ipv6Addr::from(addr))
        }
    }
}

/// `fe80::/10`: scoped to one link, so meaningless without an interface.
fn is_link_local(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

/// A route's next hops with link-local ones dropped, for an IPv6 route —
/// or `None` when that leaves none, and the route is refused
/// ([`ConvergenceEngine`]'s `link_local_refused`). IPv4 routes, and v6
/// routes without a link-local next hop, pass through untouched.
///
/// Why refuse rather than resolve: see `carries_neighbour`. The feed has
/// already collapsed each link-local address to one interface by the
/// time it reaches here, so "exactly one member carries it" is not
/// observable, and the only safe answer VPP can be given for a scoped
/// next hop without its scope is none. A route that ALSO names a global
/// next hop keeps it and installs through that alone. The follow-up that
/// would admit them — carrying `(address, ifindex)` for link-local next
/// hops from the fast path's resolver, through `ResolvedRouteSink` and
/// the feed, into `NexthopMap` — needs the route's next hop to carry its
/// interface too, which the BGP feed does not provide today.
fn scope_nexthops(prefix: IpPrefix, nexthops: &[IpAddr]) -> Option<std::borrow::Cow<'_, [IpAddr]>> {
    if matches!(prefix, IpPrefix::V4 { .. }) || !nexthops.iter().any(is_link_local) {
        return Some(std::borrow::Cow::Borrowed(nexthops));
    }
    let global: Vec<IpAddr> = nexthops
        .iter()
        .copied()
        .filter(|n| !is_link_local(n))
        .collect();
    (!global.is_empty()).then_some(std::borrow::Cow::Owned(global))
}

/// Whether the v6 network `net/len` covers all of `p`. A v4 `p` is never
/// covered.
fn v6_covers(net: std::net::Ipv6Addr, len: u8, p: &IpPrefix) -> bool {
    let IpPrefix::V6 { addr, prefix_len } = p else {
        return false;
    };
    if len > *prefix_len {
        return false;
    }
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    u128::from_be_bytes(*addr) & mask == u128::from(net) & mask
}

/// What one re-read of the router's addresses changed
/// ([`ConvergenceEngine::refresh_self_networks`]): the addresses that came
/// or went, and the subnets that came or went with the host prefix of
/// every such address.
struct SelfNetsChange {
    addrs: Vec<IpAddr>,
    nets: Vec<IpPrefix>,
}

/// The subnet `n` (an address with its prefix length) sits in.
fn v4_network(n: packetframe_common::config::Ipv4Prefix) -> packetframe_common::config::Ipv4Prefix {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(n.prefix_len.min(32)))
        .unwrap_or(0);
    packetframe_common::config::Ipv4Prefix {
        addr: std::net::Ipv4Addr::from(u32::from(n.addr) & mask),
        prefix_len: n.prefix_len,
    }
}

/// The subnet `addr/len` sits in, or `None` for a link-local address:
/// `fe80::/64` is on every link and no routed prefix
/// ([`ConvergenceEngine::with_self_networks_v6`]).
fn v6_network(addr: std::net::Ipv6Addr, len: u8) -> Option<(std::net::Ipv6Addr, u8)> {
    if addr.segments()[0] & 0xffc0 == 0xfe80 {
        return None;
    }
    let len = len.min(128);
    let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
    Some((std::net::Ipv6Addr::from(u128::from(addr) & mask), len))
}

/// Whether `net` covers all of `p`. An IPv6 `p` is never covered.
fn v4_covers(net: &packetframe_common::config::Ipv4Prefix, p: &IpPrefix) -> bool {
    let IpPrefix::V4 { addr, prefix_len } = p else {
        return false;
    };
    net.prefix_len <= *prefix_len && net.contains_addr(std::net::Ipv4Addr::from(*addr))
}

fn next_seed(prev: u64) -> u64 {
    let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    mod resync;
    mod resync_bench;

    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4 {
            addr: [a, b, c, d],
            prefix_len: len,
        }
    }

    fn nh(d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, d))
    }

    /// A mirror we can mutate between resyncs, which is the whole point
    /// of testing the diff.
    struct Mirror {
        routes: Vec<(IpPrefix, Vec<IpAddr>)>,
        devices: Vec<(IpAddr, String)>,
    }

    impl RouteSource for Mirror {
        fn requeue(&self, _: SourceChanges) {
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
            for (p, nhs) in &self.routes {
                visit(*p, nhs);
            }
        }
        fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
            for (a, d) in &self.devices {
                visit(*a, d, [0x02, 0, 0, 0, 0, 1]);
            }
        }
    }

    fn engine() -> ConvergenceEngine {
        engine_carrying(FamilyPolicy::V4Only)
    }

    fn engine_carrying(families: FamilyPolicy) -> ConvergenceEngine {
        ConvergenceEngine::new(
            "/nonexistent/api.sock",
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
            families,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        )
    }

    /// What the drift tripwire settles a link-local kernel route against:
    /// installed or in flight is held; unresolvable (and so refused, and
    /// never seen) is not — whatever the kernel's own hops say.
    #[test]
    fn holds_v6_reads_the_ledger_not_the_kernel() {
        let p = |a: &str| packetframe_common::config::Ipv6Prefix {
            addr: a.parse().unwrap(),
            prefix_len: 48,
        };
        let key = |q: &packetframe_common::config::Ipv6Prefix| IpPrefix::V6 {
            addr: q.addr.octets(),
            prefix_len: q.prefix_len,
        };
        let (installed, installing, unresolvable, absent) = (
            p("2001:db8:1::"),
            p("2001:db8:2::"),
            p("2001:db8:3::"),
            p("2001:db8:4::"),
        );
        let mut e = engine();
        e.ledger_mut().adopt_installed(key(&installed));
        e.ledger_mut().adopt_installed(key(&installing));
        e.ledger_mut().classify_resolved(key(&installing), 1);
        e.ledger_mut().classify_resolved(key(&unresolvable), 0);
        assert!(e.holds_v6(&installed));
        assert!(e.holds_v6(&installing), "a replacement in flight is held");
        assert!(!e.holds_v6(&unresolvable));
        assert!(!e.holds_v6(&absent));
    }

    fn mirror(n: u8) -> Mirror {
        Mirror {
            routes: (0..n).map(|i| (v4(10, i, 0, 0, 16), vec![nh(1)])).collect(),
            devices: vec![(nh(1), "eth4".into())],
        }
    }

    /// A ledger a verify disproved — in either family — stays disproved
    /// whatever verdict replaces that one, until the ledger is rebuilt:
    /// a resync, a discard ahead of the dump, or a VPP gone (review
    /// finding, PR #333). Cleared by
    /// neither, a process that had once seen a mismatch would never
    /// preserve a ledger again, and every restart would pay for the dump.
    #[test]
    fn a_disproved_ledger_stays_disproved_until_it_is_rebuilt() {
        use crate::verify::{FamilyVerify, Mismatch, VerifyOutcome};
        let mismatch = VerifyOutcome {
            v6: Some(FamilyVerify {
                mismatches: vec![Mismatch::NoPaths {
                    prefix: IpPrefix::V6 {
                        addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        prefix_len: 32,
                    },
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut e = engine();
        assert!(!e.ledger_disproved());
        e.record_verdict_for_test(mismatch.clone());
        e.record_verdict_for_test(VerifyOutcome::default());
        assert!(
            e.ledger_disproved(),
            "a clean verdict after it is no rebuild"
        );
        e.begin_resync(&mirror(5));
        assert!(!e.ledger_disproved(), "a resync rebuilds the ledger");
        e.record_verdict_for_test(mismatch.clone());
        e.discard_ledger();
        assert!(
            !e.ledger_disproved(),
            "a discarded ledger is read from VPP again"
        );
        e.record_verdict_for_test(mismatch);
        e.on_process_gone();
        assert!(!e.ledger_disproved(), "and so is a VPP that is gone");
    }

    #[test]
    fn a_resync_queues_every_route_from_the_source() {
        let mut e = engine();
        let plan = e.begin_resync(&mirror(5));
        assert_eq!(plan.upserts, 5);
        assert_eq!(plan.withdrawals, 0);
        assert_eq!(e.pending().len(), 5);
        assert_eq!(e.phase(), Some(Phase::Resync));
    }

    #[test]
    fn only_a_pristine_immediate_walk_can_omit_the_diff() {
        use crate::sink::PendingOp;
        let mut e = engine();
        let src = mirror(0);
        let p = v4(192, 0, 2, 0, 24);
        let needs_diff =
            |e: &mut ConvergenceEngine| e.start_walk(&src, WalkOps::Pending).seen.is_some();
        assert!(!needs_diff(&mut e));
        assert!(e.start_resync_walk(&src).seen.is_some());
        e.pending.withhold(p, PendingOp::Withdraw);
        assert!(needs_diff(&mut e));
        e.pending.discard(p);
        let refused = v6("2001:db8::", 32);
        e.pending.reject(refused, PendingOp::Withdraw);
        assert!(needs_diff(&mut e));
        e.begin_resync(&src);
        assert!(!e.pending.owes(refused), "prune a stale refusal");
        e.pending.withdraw(p);
        assert!(needs_diff(&mut e));
        e.pending.discard(p);
        e.ledger.adopt_installed(p);
        assert!(needs_diff(&mut e));
        assert_eq!(e.begin_resync(&src).withdrawals, 1);
    }

    /// The failure the plan names: an add-only resync leaves a withdrawn
    /// route installed, forwarding to a nexthop nobody advertises — and
    /// readback verification cannot see it, because verification samples
    /// what the ledger claims and the ledger claims it is fine.
    #[test]
    fn a_resync_withdraws_what_the_source_dropped() {
        let mut e = engine();
        // Pretend a previous run installed five routes.
        let m = mirror(5);
        e.begin_resync(&m);
        for (p, nhs) in &m.routes {
            e.ledger.classify_upsert(*p, nhs, &e.nexthops.clone());
            e.ledger.commit_installed(*p);
        }
        assert_eq!(e.counts().installed, 5);

        // Two prefixes go away while we were not looking.
        let mut shrunk = mirror(5);
        shrunk.routes.truncate(3);
        let plan = e.begin_resync(&shrunk);
        assert_eq!(plan.upserts, 3);
        assert_eq!(
            plan.withdrawals, 2,
            "the two dropped prefixes must be queued for withdrawal"
        );
    }

    #[test]
    fn a_resync_refreshes_the_nexthop_map_before_resolving() {
        let mut e = engine();
        // Nothing known yet, so this nexthop is unresolvable.
        assert!(e.nexthops.resolve(&nh(7)).is_none());
        let m = Mirror {
            routes: vec![(v4(10, 0, 0, 0, 8), vec![nh(7)])],
            devices: vec![(nh(7), "eth4".into())],
        };
        e.begin_resync(&m);
        assert!(
            e.nexthops.resolve(&nh(7)).is_some(),
            "the neighbour learned since last time must be usable now, or \
             the route is misclassified unresolvable"
        );
    }

    /// Interface indices are per-VPP-instance. Reusing them against a
    /// fresh process would install every route onto whatever interface
    /// happened to take that index.
    #[test]
    fn a_dead_process_invalidates_everything_learned_from_it() {
        let mut e = engine();
        e.port_index.insert("eth4", None, 3);
        e.attached.push(AttachedPort {
            port: "eth4".into(),
            dev_index: Some(0),
            sw_if_index: 3,
            vpp_name: "octeon0/0".into(),
            subifs: vec![],
        });
        let m = mirror(4);
        e.begin_resync(&m);
        for (p, nhs) in &m.routes {
            e.ledger.classify_upsert(*p, nhs, &e.nexthops.clone());
            e.ledger.commit_installed(*p);
        }
        e.last_verify = Some(VerifyOutcome {
            sampled: 64,
            ..Default::default()
        });
        assert!(e.counts().installed > 0);

        e.on_process_gone();

        assert_eq!(e.counts(), SinkCounts::default(), "ledger must be empty");
        assert!(e.port_links().is_empty(), "indices are per-instance");
        assert!(e.pending().is_empty());
        assert!(e.last_verify().is_none(), "a dead VPP has no verdict");
        assert_eq!(e.phase(), None);
        assert!(!e.is_connected());
        // And the empty ledger must not read as a clean table: nothing
        // is installed, so nothing is verified, so steering stays
        // blocked until a fresh resync says otherwise. (This asserted
        // the opposite of its own comment until an empty table became
        // a steer gate.)
        assert!(e.counts().blocks_first_steer());
        assert!(e.last_verify().is_none());
    }

    /// Capacity is policy, not observed state, so it has to survive the
    /// process it was applied to — otherwise a restart would rebuild the
    /// ledger with an unbounded high-water mark and install past the
    /// heap.
    #[test]
    fn capacity_policy_survives_a_restart() {
        let mut e = ConvergenceEngine::new(
            "/nonexistent/api.sock",
            Vec::new(),
            vec!["eth4".into()],
            2,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        e.nexthops.set_device(nh(1), "eth4");
        for i in 0..4u8 {
            let p = v4(10, i, 0, 0, 16);
            e.ledger.classify_upsert(p, &[nh(1)], &e.nexthops.clone());
            e.ledger.commit_installed(p);
        }
        assert_eq!(e.counts().installed, 2);
        assert_eq!(e.counts().withheld, 2);

        e.on_process_gone();
        for i in 0..4u8 {
            let p = v4(10, i, 0, 0, 16);
            e.ledger.classify_upsert(p, &[nh(1)], &e.nexthops.clone());
            e.ledger.commit_installed(p);
        }
        assert_eq!(
            e.counts().installed,
            2,
            "the high-water mark must still bind after a restart"
        );
    }

    /// `on_process_gone` clears the last verify verdict, and it must —
    /// the verdict describes a FIB that died with the instance.
    ///
    /// Pinned because the supervision loop depends on it in the awkward
    /// direction: `VerifyFailed`'s own teardown kills the process, so the
    /// engine erases the verdict as a side effect of acting on it. The
    /// loop therefore keeps its own copy, captured before the injection
    /// (see `service::run_loop`), and without that a completed, failed
    /// verification was reported as "never verified" — a concrete failure
    /// summary replaced by something indistinguishable from a VPP still
    /// converging. If this clearing is ever removed, the retention in the
    /// loop becomes redundant rather than load-bearing; this test is where
    /// that shows up.
    #[test]
    fn a_dead_process_takes_its_verify_verdict_with_it() {
        let mut e = ConvergenceEngine::new(
            "/nonexistent/api.sock",
            Vec::new(),
            vec!["eth4".into()],
            1_000,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        );
        e.last_verify = Some(crate::verify::VerifyOutcome {
            queue_faults: Vec::new(),
            sampled: 4,
            table: 4,
            mismatches: vec![],
            unresolvable: 0,
            unresolvable_named: vec![],
            ix_waiting: 0,
            ix_waiting_named: vec![],
            withheld: 0,
            unexempted_local: 0,
            dead_interfaces: vec![],
            v6: None,
        });
        assert!(e.last_verify().is_some());
        e.on_process_gone();
        assert!(
            e.last_verify().is_none(),
            "the verdict outlived the instance it describes"
        );
    }

    /// Every operation must refuse rather than pretend when there is no
    /// socket. An engine that silently no-ops would report a converged
    /// FIB it never sent.
    #[test]
    fn nothing_succeeds_without_a_transport() {
        let mut e = engine();
        assert!(!e.is_connected());
        assert!(matches!(e.ping(), Err(EngineError::NotConnected)));
        assert!(matches!(e.drain_batch(), Err(EngineError::NotConnected)));
        assert!(matches!(e.run_verify(), Err(EngineError::NotConnected)));
        assert!(matches!(
            e.attach_devices(AttachMode::Fresh),
            Err(EngineError::NotConnected)
        ));
        // A refused attach must not have consumed the port list — the
        // next attempt needs it.
        assert!(matches!(
            e.attach_devices(AttachMode::Fresh),
            Err(EngineError::NotConnected)
        ));
    }

    /// Only a lost connection is resumable. A refusal is VPP answering,
    /// and a protocol fault would fail the same way on a new socket, so
    /// resuming either would retry into the same answer until the
    /// convergence deadline — two minutes of waiting for something
    /// already known.
    #[test]
    fn only_a_lost_connection_counts_as_the_api_lost() {
        let timeout = || {
            TransportError::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "Resource temporarily unavailable",
            ))
        };
        assert!(EngineError::NotConnected.api_lost());
        assert!(EngineError::Transport(timeout()).api_lost());
        assert!(EngineError::Attach(AttachError::Transport(timeout())).api_lost());

        assert!(!EngineError::Attach(AttachError::Refused {
            step: "dev_attach",
            port: "eth4".into(),
            retval: -1,
            detail: String::new(),
        })
        .api_lost());
        assert!(!EngineError::Transport(TransportError::ContextMismatch {
            expected: 1,
            got: 2
        })
        .api_lost());
        assert!(!EngineError::NeighbourRefused {
            nexthop: "192.0.2.1".parse().unwrap(),
            retval: -1,
        }
        .api_lost());
    }

    /// A transport failure during verify is not a verdict on the FIB.
    /// Recording it as a failed verify would report "the FIB is wrong"
    /// for what is actually "we could not ask", and that difference
    /// decides whether the supervisor cycles a healthy VPP.
    #[test]
    fn a_transport_failure_is_not_a_verify_verdict() {
        let mut e = engine();
        assert!(e.run_verify().is_err());
        assert!(e.last_verify().is_none());
        assert_eq!(e.phase(), None, "the phase must not stay stuck");
    }

    #[test]
    fn verify_seeds_differ_per_pass_but_are_reproducible() {
        let a = next_seed(0);
        let b = next_seed(a);
        assert_ne!(a, b);
        assert_ne!(a, 0);
        // Deterministic: the same predecessor always gives the same
        // successor, which is what makes a failing pass replayable.
        assert_eq!(next_seed(0), a);
    }

    /// A nexthop the source stops reporting must become unresolvable, not
    /// keep its last known device. Otherwise a route naming a vanished
    /// neighbour resolves as reachable through a stale interface, and
    /// readback verification cannot see it — verification checks the
    /// route exists on an interface we own, deliberately not that its
    /// nexthop is the one we meant.
    #[test]
    fn a_nexthop_the_source_dropped_becomes_unresolvable() {
        let mut e = engine();
        let p = v4(10, 0, 0, 0, 8);

        let with_nh = Mirror {
            routes: vec![(p, vec![nh(1)])],
            devices: vec![(nh(1), "eth4".into())],
        };
        e.begin_resync(&with_nh);
        assert!(e.nexthops.resolve(&nh(1)).is_some());

        // The neighbour goes away; the route still names it.
        let without_nh = Mirror {
            routes: vec![(p, vec![nh(1)])],
            devices: Vec::new(),
        };
        e.begin_resync(&without_nh);
        assert!(
            e.nexthops.resolve(&nh(1)).is_none(),
            "a dropped nexthop must not keep its stale device"
        );
        // And classification now says so, rather than pointing a path at
        // an interface the neighbour no longer lives on.
        let st = e
            .ledger
            .classify_resolved(p, e.nexthops.resolve_all(&[nh(1)]).len());
        assert_eq!(
            st,
            crate::sink::RouteState::NotInstalled(crate::sink::NotInstalled::Unresolvable)
        );
    }

    /// The state file's indices belong to the instance that is gone.
    /// Keeping them handed the replacement process indices its dump
    /// cannot contain, so attach answered `StaleIndex` and every recovery
    /// after an adopted-process failure went straight back to teardown.
    #[test]
    fn a_dead_process_invalidates_the_recorded_indices_too() {
        let mut e = engine().with_recorded_indices(vec![("eth4".into(), 9)]);
        assert!(!e.recorded_indices.is_empty());
        e.on_process_gone();
        assert!(
            e.recorded_indices.is_empty(),
            "recorded indices belong to the dead instance"
        );
    }

    /// `HANDSHAKE_TIMEOUT` bounds a whole connect, and a probe that has
    /// to reconnect first must block no longer than a ping, or the
    /// published bound stretches by the difference on every reconnecting
    /// probe.
    #[test]
    fn a_reconnect_fits_inside_the_steady_wedge_budget() {
        assert!(HANDSHAKE_TIMEOUT <= crate::liveness::PING_BUDGET);
    }

    /// The socket deadline must equal the budget in force — not the
    /// largest one.
    ///
    /// Too short and the transport errors during a legitimate full-table
    /// load, defeating SYNC_PING_BUDGET. Too long and `Driver`'s
    /// synchronous `ping()` parks the whole loop inside one socket read,
    /// so the detector never gets to emit `Wedged` and the published
    /// blackhole-wedge <= 2 s number becomes whatever the timeout is.
    /// Both were shipped, in that order.
    #[test]
    fn the_socket_deadline_tracks_the_budget_in_force() {
        for steered in [false, true] {
            for converging in [false, true] {
                assert_eq!(
                    op_timeout(steered, converging),
                    crate::liveness::budget_for(steered, converging, false),
                    "steered={steered} converging={converging}"
                );
            }
        }
        // The worst case must still leave the published wedge bound
        // intact: a blocked ping returns within the budget, so detection
        // is budget + interval exactly as `worst_case_detection` says.
        let steady = op_timeout(true, false);
        assert!(
            crate::liveness::worst_case_detection(steady) <= Duration::from_secs(2),
            "a blocked ping must not push detection past the published 2s"
        );
        // A resync that is not forwarding may take much longer.
        assert!(op_timeout(false, true) > steady);
    }

    /// The deadline follows the state rather than being fixed at connect,
    /// because the state changes between operations.
    #[test]
    fn arming_follows_steered_and_converging() {
        let mut e = engine();
        assert_eq!(
            op_timeout(e.steered, e.phase.is_some()),
            crate::liveness::PING_BUDGET
        );
        e.begin_resync(&mirror(1));
        assert_eq!(
            op_timeout(e.steered, e.phase.is_some()),
            crate::liveness::SYNC_PING_BUDGET,
            "an unsteered resync gets the long budget"
        );
        e.set_steered(true);
        assert_eq!(
            op_timeout(e.steered, e.phase.is_some()),
            crate::liveness::PING_BUDGET,
            "a steered resync forwards the whole time and cannot afford it"
        );
    }

    /// The `show errors` parser: column-positional, null-node rows
    /// summed, everything malformed skipped rather than guessed at.
    /// The sample text is the w24 forensics shape.
    #[test]
    fn null_drop_parsing_sums_null_node_rows_only() {
        let text =
            "   Count                    Node                  Reason               Severity\n\
                    117015               null-node             blackholed packets         error\n\
                    12                   null-node             blackholed packets         error\n\
                    52755             ethernet-input           unknown vlan               error\n\
                    not-a-count          null-node             garbage                    error\n";
        assert_eq!(parse_null_drops(text), 117_027);
        assert_eq!(parse_null_drops(""), 0);
    }

    /// Glean rows by node AND exact reason: `ip4-arp` shares the
    /// counter set and must not be summed in, `ip6-glean`'s bare
    /// "throttled" must not match a longer reason, and the severity
    /// column (or its absence) must not matter.
    #[test]
    fn glean_parsing_matches_node_and_reason() {
        let text =
            "   Count                    Node                  Reason               Severity\n\
                    1380                 ip4-glean       ARP requests sent              info\n\
                    20                   ip4-glean       ARP requests sent\n\
                    97                   ip4-glean       ARP requests throttled         info\n\
                    555                  ip4-arp         ARP requests sent              info\n\
                    4                    ip6-glean       neighbor solicitations sent    info\n\
                    2                    ip6-glean       throttled                      info\n\
                    9                    ip6-glean       throttled-ish                  info\n\
                    7                    ip6-glean       no buffers                     error\n\
                    117015               null-node       blackholed packets             error\n";
        assert_eq!(
            parse_glean_counters(text),
            NeighbourCounters {
                arp_requests_sent: 1400,
                arp_requests_throttled: 97,
                ns_sent: 4,
                ns_throttled: 2,
                arp_replies_sent: None,
            }
        );
        assert_eq!(parse_glean_counters(""), NeighbourCounters::default());
    }

    /// `show ip neighbor-stats`: tx replies summed over interfaces, the
    /// rx half and the `nd:` lines ignored, and an answer with no
    /// `arp:` line unknown rather than zero.
    #[test]
    fn arp_reply_parsing_sums_tx_replies() {
        let text = "  loop0\n    arp: rx:[reply:0 request:0 gratuitous:0 ] tx:[reply:2 request:0 gratuitous:0 ]\n    \
                    nd:  rx:[reply:0 request:0 gratuitous:0 ] tx:[reply:50 request:0 gratuitous:0 ]\n  \
                    bvi100\n    arp: rx:[reply:70 request:900 gratuitous:1 ] tx:[reply:5 request:0 gratuitous:0 ]\n";
        assert_eq!(parse_arp_replies_sent(text), Some(7));
        assert_eq!(parse_arp_replies_sent(""), None);
        assert_eq!(
            parse_arp_replies_sent("unknown input `neighbor-stats'"),
            None
        );
    }

    /// A restored cable must not read as dark forever.
    ///
    /// `last_verify.dead_interfaces` is a RECORDING and verify does not
    /// re-run in steady state, so the sequence — member goes dark,
    /// verify fails on it, cable restored, steer gate's own FRESH scan
    /// says the port is up and permits the steer — left `port_links`
    /// reporting the recorded down flags beside a live `in_use`. That
    /// pair is `blackhole()`, which `steered_but_broken()` reads, so the
    /// box paged as the worst state in the system over a port that had
    /// been working since before it was steered (review finding, PR
    /// #231).
    ///
    /// The gate's scan is the freshest thing there is, and now it is
    /// what the health surface reads.
    #[test]
    fn a_fresh_dead_scan_supersedes_the_recorded_verify() {
        use crate::verify::DeadInterface;
        let mut e = engine();
        e.attached.push(AttachedPort {
            port: "eth4".into(),
            dev_index: Some(0),
            sw_if_index: 3,
            vpp_name: "octeon0/0".into(),
            subifs: vec![],
        });

        // Verify recorded it dark.
        e.last_verify = Some(VerifyOutcome {
            sampled: 64,
            dead_interfaces: vec![DeadInterface {
                sw_if_index: 3,
                name: "eth4".into(),
                admin_up: true,
                link_up: false,
                in_use: true,
            }],
            ..Default::default()
        });
        assert!(
            !e.port_links()[0].link_up,
            "the recording is used until a scan runs"
        );

        // The cable goes back in, and the steer gate looks: no dark
        // members. That scan is what it acted on, so it is what health
        // must report.
        e.test_dead_members = Some(Vec::new());
        e.dead_members().expect("scan");
        assert!(
            e.port_links()[0].link_up,
            "a port the gate just proved forwarding must not still read dark"
        );

        // And the scan is authoritative in the other direction too — a
        // port that goes dark AFTER the last verify shows up without
        // waiting for a verify that never comes.
        e.test_dead_members = Some(vec![DeadInterface {
            sw_if_index: 3,
            name: "eth4".into(),
            admin_up: false,
            link_up: false,
            in_use: true,
        }]);
        e.dead_members().expect("scan");
        assert!(!e.port_links()[0].link_up);
    }

    /// A flooding neighbour on a BVI makes its domain's members in use
    /// only when every member is dark: through any live member VPP's
    /// flood reaches it. A neighbour the L2FIB pins still makes exactly
    /// its member in use, dark or not.
    #[test]
    fn a_flooding_neighbour_holds_dark_members_only_when_none_is_live() {
        use crate::verify::DeadInterface;
        let mut e = engine();
        const BVI: u32 = 200;
        const A: u32 = 100;
        const B: u32 = 101;
        e.port_index.insert("eth4", Some(3998), A);
        e.port_index.insert("eth5", Some(3998), B);
        e.port_index.insert_bvi(3998, BVI);
        e.bd_members.insert(3998, [A, B].into_iter().collect());
        let ghost = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 6));
        e.neighbours_installed
            .insert((BVI, ghost), [0x02, 0, 0, 0, 0, 0x66]);
        let dark = |idx: u32| DeadInterface {
            sw_if_index: idx,
            name: format!("idx{idx}"),
            admin_up: true,
            link_up: false,
            in_use: false,
        };

        // A dark, B live: the flood reaches the ghost through B.
        e.last_dead_scan = Some(vec![dark(A)]);
        let active = e.active_egress_indices();
        assert!(
            !active.contains(&A),
            "a dark member is not held by a flood a live one carries"
        );
        assert!(!active.contains(&B));

        // Both dark: nothing reaches it, and both are in use.
        e.last_dead_scan = Some(vec![dark(A), dark(B)]);
        let active = e.active_egress_indices();
        assert!(active.contains(&A) && active.contains(&B));

        // Pinned behind A: A is in use whatever B does.
        let mac = [0x02, 0, 0, 0, 0, 0x66];
        e.l2fib
            .insert((3998, mac), (A, [ghost].into_iter().collect()));
        e.l2fib_of.insert(ghost, (3998, mac));
        e.last_dead_scan = Some(vec![dark(A)]);
        let active = e.active_egress_indices();
        assert!(active.contains(&A) && !active.contains(&B));

        // `rejudge_in_use` marks a scan against itself.
        let mut scan = vec![dark(A), dark(B)];
        e.l2fib.clear();
        e.l2fib_of.clear();
        e.last_dead_scan = Some(vec![dark(A)]);
        e.rejudge_in_use(&mut scan);
        assert!(
            scan.iter().all(|d| !d.in_use),
            "judged by the recorded scan: B live"
        );
    }

    /// A scan that FAILED leaves the previous observation standing.
    ///
    /// "We could not look" is not evidence a dark port came back, and
    /// the steer gate refuses on that error anyway — so clearing the
    /// cache here would turn an unreadable transport into a health
    /// surface claiming every port forwards.
    #[test]
    fn a_failed_scan_does_not_clear_what_the_last_one_saw() {
        use crate::verify::DeadInterface;
        let mut e = engine();
        e.attached.push(AttachedPort {
            port: "eth4".into(),
            dev_index: Some(0),
            sw_if_index: 3,
            vpp_name: "octeon0/0".into(),
            subifs: vec![],
        });
        e.test_dead_members = Some(vec![DeadInterface {
            sw_if_index: 3,
            name: "eth4".into(),
            admin_up: false,
            link_up: false,
            in_use: true,
        }]);
        e.dead_members().expect("scan");
        assert!(!e.port_links()[0].link_up);

        // No transport: the scan errors.
        e.test_dead_members = None;
        e.dead_members().expect_err("no transport");
        assert!(
            !e.port_links()[0].link_up,
            "the last real observation stands"
        );
    }

    /// Link state must come from an observation. An earlier version
    /// hard-coded both flags true, so a port verify had just found dead
    /// still reported as forwarding.
    #[test]
    fn port_links_report_what_verify_observed() {
        let mut e = engine();
        e.attached.push(AttachedPort {
            port: "eth4".into(),
            dev_index: Some(0),
            sw_if_index: 3,
            vpp_name: "octeon0/0".into(),
            subifs: vec![],
        });
        // No verify yet: nothing contradicts, so it reads up — bounded by
        // `nominal()` independently requiring a passing verify.
        assert!(e.port_links()[0].link_up);

        e.last_verify = Some(VerifyOutcome {
            sampled: 64,
            dead_interfaces: vec![crate::verify::DeadInterface {
                in_use: true,
                sw_if_index: 3,
                name: "octeon0/0".into(),
                admin_up: true,
                link_up: false,
            }],
            ..Default::default()
        });
        let links = e.port_links();
        assert_eq!(links.len(), 1);
        assert!(links[0].admin_up);
        assert!(
            !links[0].link_up,
            "a port verify found dead must not report as forwarding"
        );
        // `in_use` is the CURRENT neighbour ledger, not the verify-time
        // recording — the dead entry above claims in_use and must not be
        // believed while no neighbour lives on the port. Verify never
        // re-runs in steady state, so a recording would miss routes
        // shifting onto a dark member afterwards.
        assert!(
            !links[0].in_use,
            "no neighbour lives on idx 3, so nothing can egress there now"
        );
        e.neighbours_installed
            .insert((3, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))), [0; 6]);
        assert!(
            e.port_links()[0].in_use,
            "a neighbour on the port means installed routes can egress it"
        );
    }

    /// A withheld route must not re-steer traffic into the FIB.
    ///
    /// `VerifyOutcome::passed()` deliberately ignores `withheld` — failing
    /// on it would turn the designed response to a table that outgrew its
    /// heap into a restart loop — so the gate has to live somewhere else.
    /// It lived in `blocks_first_steer()`, which nothing consulted, so a
    /// restart of a previously-steered VPP would have diverted traffic
    /// into a FIB missing exactly the prefixes that did not fit.
    #[test]
    fn an_incomplete_table_verifies_without_permitting_a_steer() {
        use crate::supervisor::Event;

        let clean = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                ..Default::default()
            },
            may_steer: true,
        };
        assert_eq!(clean.event(), Event::VerifyPassed);

        // Incomplete: correct as far as it goes, so NOT a failure — but
        // not steerable either.
        let incomplete = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                withheld: 12,
                ..Default::default()
            },
            may_steer: false,
        };
        assert!(
            incomplete.outcome.passed(),
            "withheld must not fail verification, or a full table \
             restart-loops"
        );
        assert_eq!(
            incomplete.event(),
            Event::VerifyIncomplete,
            "and must not re-steer either"
        );

        // A genuinely wrong FIB still fails, regardless of steerability
        // — and "wrong" means MISMATCHES: VPP answered a probe and
        // disagreed. That is the only condition a teardown repairs.
        let wrong = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                mismatches: vec![crate::verify::Mismatch::NoPaths {
                    prefix: IpPrefix::V4 {
                        addr: [192, 0, 2, 0],
                        prefix_len: 24,
                    },
                }],
                ..Default::default()
            },
            may_steer: true,
        };
        assert!(!wrong.outcome.passed());
        assert_eq!(wrong.event(), Event::VerifyFailed);
    }

    /// A table the source has not delivered yet is not a wrong FIB,
    /// and neither is a nexthop-device mapping with holes. Both fail
    /// `fib_correct` — steering must refuse them — but neither is
    /// restart-worthy: a teardown cannot make bird dump faster, and it
    /// cannot make a non-member port a member.
    ///
    /// The primary's w7 window (2026-08-13) is the repro for the first
    /// arm: verify ran ~1 s after spawn, before bird's session opened,
    /// sampled nothing, and `sampled == 0` rode the restart-worthy
    /// verdict — seven kill-respawn cycles in 31 s, each one re-running
    /// the octeon driver's port start against the shared LMAC and
    /// blacking out the switch0 bridge. The eth4-only bisection config
    /// is the repro for the second: the full table's nexthops egress
    /// eth2/eth3, which are not members, so `unresolvable` is
    /// structurally nonzero and the old mapping could never converge.
    #[test]
    fn an_undelivered_or_unmappable_table_holds_rather_than_restarts() {
        use crate::supervisor::Event;

        let empty = Verdict {
            outcome: VerifyOutcome::default(),
            may_steer: false,
        };
        assert!(!empty.outcome.fib_correct(), "empty is still not correct");
        assert_eq!(
            empty.event(),
            Event::VerifyIncomplete,
            "an empty sample must hold, not tear down"
        );

        let holes = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                unresolvable: 3,
                ..Default::default()
            },
            may_steer: false,
        };
        assert!(!holes.outcome.fib_correct(), "holes still refuse steering");
        assert_eq!(
            holes.event(),
            Event::VerifyIncomplete,
            "unresolvable routes must hold, not tear down"
        );
    }

    /// A dark member interface is not a wrong FIB, and must not reach
    /// the restart-worthy verdict — a restart cannot plug in a cable.
    /// Three uncabled shadow ports turned exactly this mapping into an
    /// infinite kill-respawn loop over a flawless FIB (repro
    /// 2026-08-13). It rides the `VerifyIncomplete` arm instead: reach
    /// `Ready`, keep the want, do not steer — the steer path re-checks
    /// link state fresh at steer time.
    #[test]
    fn a_dark_member_is_incomplete_not_failed() {
        use crate::supervisor::Event;
        use crate::verify::DeadInterface;

        let dark = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                dead_interfaces: vec![DeadInterface {
                    sw_if_index: 2,
                    name: "octeon0/0".into(),
                    admin_up: true,
                    link_up: false,
                    in_use: true,
                }],
                ..Default::default()
            },
            may_steer: true,
        };
        assert!(dark.outcome.fib_correct(), "the FIB itself is flawless");
        assert!(
            !dark.outcome.passed(),
            "but an in-use dark member must still block a steering pass"
        );
        assert_eq!(
            dark.event(),
            Event::VerifyIncomplete,
            "in-use dark members must not restart-loop a healthy VPP"
        );

        // An IDLE dark member — no route can egress it — blocks
        // nothing: the whole offload must not be held hostage to an
        // uncabled port with no routes (the primary's eth5).
        let idle_dark = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                dead_interfaces: vec![DeadInterface {
                    sw_if_index: 5,
                    name: "octeon5/0".into(),
                    admin_up: true,
                    link_up: false,
                    in_use: false,
                }],
                ..Default::default()
            },
            may_steer: true,
        };
        assert!(
            idle_dark.outcome.passed(),
            "{}",
            idle_dark.outcome.summary()
        );
        assert_eq!(
            idle_dark.event(),
            Event::VerifyPassed,
            "an idle dark member must not block the offload"
        );
        assert!(
            idle_dark.outcome.summary().contains("idle"),
            "but it must still be visible: {}",
            idle_dark.outcome.summary()
        );

        // Both at once: a wrong FIB wins — teardown IS the remedy for
        // that half, whatever the cabling looks like. "Wrong" means a
        // probe mismatch; an empty sample alongside a dark member is
        // two hold conditions, not a failure (the old `sampled: 0`
        // fixture here asserted the exact mapping that kill-looped the
        // primary's w7 window, 2026-08-13).
        let dark_and_wrong = Verdict {
            outcome: VerifyOutcome {
                sampled: 64,
                mismatches: vec![crate::verify::Mismatch::NoPaths {
                    prefix: IpPrefix::V4 {
                        addr: [192, 0, 2, 0],
                        prefix_len: 24,
                    },
                }],
                dead_interfaces: vec![DeadInterface {
                    sw_if_index: 2,
                    name: "octeon0/0".into(),
                    admin_up: true,
                    link_up: false,
                    in_use: true,
                }],
                ..Default::default()
            },
            may_steer: false,
        };
        assert_eq!(dark_and_wrong.event(), Event::VerifyFailed);
    }

    /// Leftovers from an aborted resync live only in the pending map —
    /// never classified, so the ledger cannot see them and the withdrawal
    /// loop cannot reach them. A prefix the source drops in between would
    /// otherwise keep its stale upsert and install later.
    #[test]
    fn an_aborted_resyncs_leftovers_do_not_survive_the_next_one() {
        let mut e = engine();
        e.begin_resync(&mirror(5));
        assert_eq!(e.pending().len(), 5);
        // Aborted before anything was classified.
        e.abort_convergence();
        assert_eq!(e.counts(), SinkCounts::default(), "nothing classified");

        // The source drops two prefixes while we were not draining.
        let mut shrunk = mirror(5);
        shrunk.routes.truncate(3);
        e.begin_resync(&shrunk);
        assert_eq!(
            e.pending().len(),
            3,
            "the two dropped prefixes must not still be queued for install"
        );
    }

    /// A permanent handshake failure must be distinguishable from a slow
    /// start, or the supervisor waits out the startup budget and
    /// restart-loops forever without anything naming the version skew.
    #[test]
    fn a_permanent_handshake_failure_is_named_as_such() {
        let mut e = engine();
        // Nothing listening: transient, and retrying is right.
        assert!(!e.api_ready());
        assert!(e.last_api_error().is_some(), "the reason must be recorded");
        assert!(
            !e.api_incompatible(),
            "a missing socket is not a version skew"
        );
    }

    #[test]
    fn aborting_convergence_keeps_the_work_owed() {
        let mut e = engine();
        e.begin_resync(&mirror(6));
        assert_eq!(e.pending().len(), 6);
        e.abort_convergence();
        assert_eq!(e.phase(), None);
        assert_eq!(
            e.pending().len(),
            6,
            "aborting must not drop routes that are still owed"
        );
    }

    /// A preserved ledger seeds only an EMPTY ledger, only onto interfaces
    /// this attach owns, and only the families VPP carries.
    #[test]
    fn a_preserved_ledger_seeds_an_empty_ledger_on_owned_interfaces_only() {
        use crate::ledger_record::LedgerBody;
        let mut e = engine();
        e.port_index.insert("eth4", None, 3);
        let v6 = IpPrefix::V6 {
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 32,
        };
        let foreign = LedgerBody {
            path_sets: vec![vec![crate::fib_sync::installed_path_key(nh(1), 99)]],
            entries: vec![(v4(10, 0, 0, 0, 16), Some(0))],
            ..Default::default()
        };
        assert!(
            e.seed_ledger(&foreign).is_err(),
            "sw_if_index 99 is not an interface this attach owns"
        );
        assert!(e.ledger_is_empty(), "a refused seed seeds nothing");

        let body = LedgerBody {
            path_sets: vec![vec![crate::fib_sync::installed_path_key(nh(1), 3)]],
            entries: vec![
                (v4(10, 0, 0, 0, 16), Some(0)),
                (v4(10, 1, 0, 0, 16), None),
                (v6, Some(0)),
            ],
            ..Default::default()
        };
        assert_eq!(e.seed_ledger(&body), Ok(2), "the v6 entry is out of family");
        assert_eq!(e.counts().installed, 2);
        assert!(e.ledger.installed_via(v4(10, 0, 0, 0, 16)).is_some());
        assert!(e.ledger.installed_via(v4(10, 1, 0, 0, 16)).is_none());
        assert!(
            e.seed_ledger(&body).is_err(),
            "a populated ledger is not an adoption"
        );
    }

    /// The resync pushes differences, not the table: a route recorded
    /// installed through exactly the paths it resolves to now is not
    /// queued — and anything still owed for it from before the walk is
    /// dropped as the older intent — while a changed nexthop, a route
    /// whose paths were never observed, and a new route all go out.
    #[test]
    fn a_resync_skips_what_vpp_already_holds_through_the_same_paths() {
        use crate::ledger_record::LedgerBody;
        let mut e = engine();
        e.port_index.insert("eth4", None, 3);
        let same = v4(10, 0, 0, 0, 16);
        let moved = v4(10, 1, 0, 0, 16);
        let unknown = v4(10, 2, 0, 0, 16);
        let new = v4(10, 3, 0, 0, 16);
        e.seed_ledger(&LedgerBody {
            path_sets: vec![vec![crate::fib_sync::installed_path_key(nh(1), 3)]],
            entries: vec![(same, Some(0)), (moved, Some(0)), (unknown, None)],
            ..Default::default()
        })
        .unwrap();
        // A stale op owed for `same` from before this walk.
        e.pending.upsert(same, vec![nh(9)]);
        let m = Mirror {
            routes: vec![
                (same, vec![nh(1)]),
                (moved, vec![nh(2)]),
                (unknown, vec![nh(1)]),
                (new, vec![nh(1)]),
            ],
            devices: vec![(nh(1), "eth4".into()), (nh(2), "eth4".into())],
        };
        let plan = e.begin_resync(&m);
        assert_eq!(plan.unchanged, 1);
        assert_eq!(plan.upserts, 3);
        assert_eq!(plan.withdrawals, 0);
        let owed: Vec<IpPrefix> = e
            .pending
            .drain_batch(16)
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(
            owed,
            vec![moved, unknown, new],
            "`same` owes nothing, stale op included"
        );
    }

    #[test]
    fn shared_deltas_survive_requeue_and_disconnect_without_reviving_old_intent() {
        use crate::feed::RouteFeed;
        use crate::sink::PendingOp;
        use packetframe_common::fib::ResolvedRouteSink;

        let feed = Arc::new(RouteFeed::new());
        let src: &dyn RouteSource = &feed; // The loader's delegating wrapper.
        let mut e = engine();
        let p = |i| v4(198, 51, 100, i, 32);
        let hops = [nh(2), nh(1), nh(2)];
        for i in 1..=3 {
            feed.route_resolved(p(i), &hops);
        }
        let batch = src.drain_shared_changes(3);
        let original = Arc::downgrade(batch.routes[0].1.as_ref().unwrap());
        feed.route_withdrawn(p(2));
        feed.route_resolved(p(3), &[nh(1), nh(2)]);
        src.requeue_shared(batch);
        assert_eq!(e.apply_changes(src, 3).unwrap(), 3);
        feed.disconnect();

        let batch = e.pending.drain_batch(3);
        let PendingOp::Upsert { nexthops } = &batch[0].1 else {
            panic!()
        };
        assert!(Arc::ptr_eq(nexthops, &original.upgrade().unwrap()));
        assert_eq!(nexthops.as_ref(), hops);
        assert_eq!(batch[1], (p(2), PendingOp::Withdraw));
        assert_eq!(
            batch[2],
            (
                p(3),
                PendingOp::Upsert {
                    nexthops: Arc::from([nh(1), nh(2)])
                }
            )
        );
        drop(batch);
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn scoping_a_delta_leaves_the_interned_list_intact() {
        use crate::feed::RouteFeed;
        use crate::sink::PendingOp;
        use packetframe_common::fib::ResolvedRouteSink;

        let mut e = engine_carrying(FamilyPolicy::Both);
        let feed = RouteFeed::new();
        let a = "2001:db8::1".parse().unwrap();
        let b = "2001:db8::2".parse().unwrap();
        let local = "fe80::1".parse().unwrap();
        let hops = [b, local, a, b];
        let p = v6("2001:db8:1::", 64);
        let q = v6("2001:db8:2::", 64);
        feed.route_resolved(p, &hops);
        feed.route_resolved(q, &[local]);
        e.apply_changes(&feed, 2).unwrap();
        assert_eq!(
            e.pending.drain_batch(2),
            [
                (
                    p,
                    PendingOp::Upsert {
                        nexthops: Arc::from([b, a, b])
                    }
                ),
                (q, PendingOp::Withdraw)
            ]
        );
        feed.requeue_via(&[local]);
        let batch = feed.drain_shared_changes(2);
        assert_eq!(batch.routes[0].1.as_deref(), Some(&hops[..]));
    }

    #[test]
    fn batch_paths_reuse_exact_lists_up_to_the_width_limit() {
        let mut paths = BatchPaths::default();
        let pair = [nh(1), nh(2)];
        assert_eq!(paths.lookup(&pair, || Some(3)), Some(3));
        assert_eq!(paths.lookup(&pair, || unreachable!()), Some(3));
        assert_eq!(paths.lookup(&[nh(2), nh(1)], || Some(4)), Some(4));
        // Same endpoints and bitmap bit as `pair`, different exact key.
        assert_eq!(paths.lookup(&[nh(1), nh(1), nh(2)], || None), None);
        assert_eq!(paths.lookup(&pair, || unreachable!()), Some(3));
        assert_eq!(
            paths.lookup(&[nh(1), nh(1), nh(2)], || unreachable!()),
            None
        );
        let widest = [nh(1); BatchPaths::MAX_HOPS];
        assert_eq!(paths.lookup(&widest, || Some(5)), Some(5));
        assert_eq!(paths.lookup(&widest, || unreachable!()), Some(5));
        let wide = [nh(1); BatchPaths::MAX_HOPS + 1];
        assert_eq!(paths.lookup(&wide, || None), None);
        assert_eq!(paths.lookup(&wide, || Some(6)), Some(6));
        assert_eq!(paths.ids.len(), 4);
    }

    #[test]
    fn batch_bitmap_spreads_ipv6_subnets_and_lists_with_a_shared_endpoint() {
        use std::net::Ipv6Addr;
        let mut subnets = HashSet::new();
        let mut first = HashSet::new();
        let mut last = HashSet::new();
        let addr = |net, host| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, net, 0, 0, 0, host));
        let shared = addr(0, 1);
        for i in 0..BatchPaths::MAX_SETS as u16 {
            subnets.insert(BatchPaths::bitmap_slot(&[addr(i, 1)]));
            first.insert(BatchPaths::bitmap_slot(&[addr(1, i), shared]));
            last.insert(BatchPaths::bitmap_slot(&[shared, addr(1, i)]));
        }
        // Allow collisions without pinning any address to a specific bit.
        for slots in [subnets, first, last] {
            assert!(slots.len() >= BatchPaths::MAX_SETS / 2);
        }
    }

    #[test]
    fn full_batch_paths_still_serve_hits_and_never_admit_another_key() {
        let mut paths = BatchPaths::default();
        let key = |i: usize| [IpAddr::from(Ipv4Addr::from(i as u32))];
        for i in 0..BatchPaths::MAX_SETS - 1 {
            assert_eq!(paths.lookup(&key(i), || Some(i as u32)), Some(i as u32));
        }
        let last = key(BatchPaths::MAX_SETS - 1);
        assert_eq!(paths.lookup(&last, || None), None);
        assert_eq!(paths.lookup(&key(0), || unreachable!()), Some(0));
        assert_eq!(paths.lookup(&last, || unreachable!()), None);

        // Same final hop as the cached negative result, different list.
        let pair = [nh(1), last[0]];
        assert_eq!(paths.lookup(&pair, || Some(9)), Some(9));
        assert_eq!(paths.lookup(&pair, || None), None);

        // Repeated misses beyond capacity must neither grow the cache
        // nor evict the positive or negative results already in it.
        for result in [None, Some(7)] {
            for i in BatchPaths::MAX_SETS..4096 {
                assert_eq!(paths.lookup(&key(i), || result), result);
            }
        }
        assert_eq!(paths.ids.len(), BatchPaths::MAX_SETS);
        assert_eq!(paths.lookup(&key(0), || unreachable!()), Some(0));
        assert_eq!(paths.lookup(&last, || unreachable!()), None);

        let shared = paths.share(&pair);
        assert!(Arc::ptr_eq(&shared, &paths.share(&pair)));
        paths.share(&[nh(1); BatchPaths::MAX_HOPS + 1]);
        assert_eq!(paths.pending.len(), 1);
        for i in 0..BatchPaths::MAX_SETS {
            paths.share(&[IpAddr::from(Ipv4Addr::from(i as u32))]);
        }
        assert_eq!(paths.pending.len(), BatchPaths::MAX_SETS);
        assert!(!Arc::ptr_eq(&shared, &paths.share(&pair)));
    }

    #[test]
    fn unchanged_uses_resolved_order_before_the_cap_and_checks_every_index() {
        use crate::fib_sync::{installed_path_key, MAX_FIB_PATHS};
        let mut e = engine();
        e.nexthops = NexthopMap::new(vec!["eth4".into(), "eth5".into()]);
        e.port_index.insert("eth4", None, 3);
        e.nexthops.set_device(nh(1), "eth4");
        e.nexthops.set_device(nh(2), "eth4");
        e.nexthops.set_device(nh(3), "eth5"); // missing index
        let p = v4(192, 0, 2, 0, 24);
        let via = e.ledger.intern_paths(&[installed_path_key(nh(1), 3)]);
        e.ledger.adopt_recorded(p, Some(via));
        let mut paths = BatchPaths::default();
        let mut unchanged = |hops: &[IpAddr]| e.installed_unchanged(p, hops, &mut paths);
        assert!(unchanged(&[nh(9), nh(1), nh(1)]), "partial resolution");
        assert!(!unchanged(&[nh(9)]));
        assert!(!unchanged(&[nh(3)]));
        let mut long = vec![nh(1); MAX_FIB_PATHS];
        long.push(nh(2));
        assert!(unchanged(&long));
        long.swap(0, MAX_FIB_PATHS);
        assert!(!unchanged(&long));
        long.swap(0, MAX_FIB_PATHS);
        long[MAX_FIB_PATHS] = nh(3);
        assert!(!unchanged(&long), "even a truncated path needs an index");
    }

    #[test]
    fn deltas_recheck_placement_policy_neighbours_and_ledger_each_batch() {
        use crate::fib_sync::installed_path_key;
        use crate::sink::Placement;
        use crate::topology::DevKind;
        let p = v4(192, 0, 2, 0, 24);
        let mut e = engine();
        e.port_index.insert("eth4", None, 3);
        let via = e.ledger.intern_paths(&[installed_path_key(nh(1), 3)]);
        e.ledger.adopt_recorded(p, Some(via));
        let feed = Feed::of(vec![(p, vec![nh(1)])]);
        let unchanged = |e: &mut ConvergenceEngine| {
            feed.queue_where(|_, _| true);
            assert_eq!(e.apply_changes(&feed, 1).unwrap(), 1);
            !e.pending.owes(p)
        };
        e.nexthops.set_kind(
            "br0",
            Some(DevKind::BridgeVlan {
                bridge: "br0".into(),
                vid: 1,
            }),
        );
        e.nexthops.set_device(nh(1), "br0");
        e.nexthops.set_port_untagged("eth4", vec![1]);
        assert!(!unchanged(&mut e));
        e.nexthops.place(
            nh(1),
            Placement {
                bridge: "br0".into(),
                vid: 1,
                port: "eth4".into(),
            },
        );
        assert!(unchanged(&mut e));
        e.nexthops.set_port_untagged("eth4", vec![]);
        assert!(!unchanged(&mut e));
        e.nexthops.set_device(nh(1), "eth4");
        assert!(unchanged(&mut e));
        e.nexthops.forget_device(&nh(1));
        assert!(!unchanged(&mut e));
        e.nexthops.set_device(nh(1), "eth4");
        assert!(unchanged(&mut e));
        e.discard_ledger();
        let other = e.ledger.intern_paths(&[installed_path_key(nh(2), 3)]);
        assert_eq!(other, via, "new ledger reused the numeric ID");
        e.ledger.adopt_recorded(p, Some(other));
        assert!(!unchanged(&mut e));
    }

    #[test]
    fn resync_rows_bound_read_ahead_and_forget_it_between_slices() {
        use crate::sink::RouteState;
        let mut e = engine();
        let p = |i| v4(192, 0, 2, i, 32);
        let via = e.ledger.intern_paths(&[installed_path_key(nh(1), 3)]);
        for i in 0..=255 {
            e.ledger.adopt_recorded(p(i), Some(via));
        }
        let mut rows = ResyncRows::default();
        let installed = Some((RouteState::Installed, Some(via)));
        rows.begin_slice(40);
        for i in 0..33 {
            assert_eq!(rows.lookup(&e.ledger, p(i).into()), installed);
        }
        assert_eq!((rows.window.len(), rows.budget), (8, 0));
        // This key was read ahead, but the old paths no longer prove a match.
        e.ledger.classify_resolved(p(33), 1);
        rows.begin_slice(usize::MAX);
        assert_eq!(
            rows.lookup(&e.ledger, p(33).into()),
            Some((RouteState::Installing { replacing: true }, None))
        );
        // Jump after half the probe. Even an unbounded walk stops reading
        // ahead, and a late key below the window still gets its own answer.
        for i in (34..49).chain([200, 201, 2]) {
            assert_eq!(rows.lookup(&e.ledger, p(i).into()), installed);
        }
        assert_eq!((rows.window.len(), rows.budget), (32, 0));
        rows.begin_slice(1);
        assert_eq!(rows.lookup(&e.ledger, p(9).into()), installed);
        assert!(rows.window.is_empty());
    }

    #[test]
    fn resync_rows_distinguish_in_flight_unknown_and_out_of_order_routes() {
        use crate::sink::{NotInstalled, PendingOp, RouteState};
        let mut e = engine_carrying(FamilyPolicy::Both).with_v6_capacity(0);
        e.port_index.insert("eth4", None, 3);
        let via = e.ledger.intern_paths(&[installed_path_key(nh(1), 3)]);
        let p = |len| v4(192, 0, 2, 0, len);
        let q = v6("2001:db8::", 64);
        for len in [24, 25, 27, 31] {
            e.ledger.adopt_recorded(p(len), Some(via));
        }
        e.ledger.classify_resolved(p(25), 1); // replacing, still has the old paths
        e.ledger.adopt_installed(p(26)); // unknown paths
        e.ledger.classify_resolved(p(29), 0);
        e.ledger.classify_resolved(p(30), 1); // first install
        assert_eq!(
            e.ledger.classify_resolved(q, 1),
            RouteState::NotInstalled(NotInstalled::Withheld)
        );
        let upsert = |i| PendingOp::Upsert {
            nexthops: vec![nh(i)].into(),
        };
        e.pending.withhold(q, upsert(9));
        e.pending.reject(v6("2001:db8::", 65), upsert(9));
        e.pending.withdraw(p(31));
        let src = Mirror {
            routes: [p(24), p(25), p(26), p(28), p(29), p(30), q, p(31)]
                .into_iter()
                .map(|p| (p, vec![nh(1)]))
                .collect(),
            devices: vec![(nh(1), "eth4".into())],
        };
        let expected = ResyncPlan {
            upserts: 6,
            unchanged: 2,
            withdrawals: 1,
            v4: Disturbance {
                withdrawals: 1,
                replaces: 3,
                additions: 2,
            },
            v6: Disturbance {
                additions: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(e.begin_resync_judged(&src, &mut |_| false), Err(expected));
        assert_eq!(e.pending.withheld_len(), 1);
        assert_eq!(e.pending.rejected_len(), 1);
        assert!(e.pending.owes(p(31)));
        assert_eq!(e.begin_resync_judged(&src, &mut |_| true), Ok(expected));
        assert_eq!(e.pending.withheld_len(), 0);
        assert_eq!(e.pending.rejected_len(), 0);
        assert_eq!(
            e.pending.drain_batch(16),
            vec![
                (p(25), upsert(1)),
                (p(26), upsert(1)),
                (p(27), PendingOp::Withdraw),
                (p(28), upsert(1)),
                (p(29), upsert(1)),
                (p(30), upsert(1)),
                (q, upsert(1))
            ]
        );
    }

    #[test]
    fn sliced_walk_rechecks_the_port_index_and_each_recorded_path_set() {
        use crate::fib_sync::installed_path_key;
        use packetframe_common::fib::ResolvedRouteSink;
        let mut e = engine_carrying(FamilyPolicy::Both);
        let feed = crate::feed::RouteFeed::new();
        let hop = "2001:db8::1".parse().unwrap();
        let link_local = "fe80::1".parse().unwrap();
        let via = e.ledger.intern_paths(&[installed_path_key(hop, 3)]);
        let other = e.ledger.intern_paths(&[installed_path_key(hop, 4)]);
        for (i, id) in [via, other, via].into_iter().enumerate() {
            let p = v6(&format!("2001:db8:{}::", i + 1), 64);
            feed.route_resolved(p, &[link_local, hop]);
            e.ledger.adopt_recorded(p, Some(id));
        }
        let walk = e.start_resync_walk(&feed);
        e.nexthops.set_device(hop, "eth4");
        e.nexthops.set_device(link_local, "eth4");
        e.port_index.insert("eth4", None, 3);
        let WalkSlice::More(walk) = e.walk_resync_slice(walk, &feed, 2) else {
            panic!("the third route must be in the next slice");
        };
        assert_eq!((walk.plan.unchanged, walk.plan.upserts), (1, 1));
        e.port_index.insert("eth4", None, 4);
        let walked = e.walk_to_end(walk, &feed);
        let plan = e.finish_resync_walk(walked, None).unwrap();
        assert_eq!((plan.unchanged, plan.upserts), (1, 2));
        let upsert = || crate::sink::PendingOp::Upsert {
            nexthops: Arc::from([hop]),
        };
        assert_eq!(
            e.pending.drain_batch(3),
            vec![
                (v6("2001:db8:2::", 64), upsert()),
                (v6("2001:db8:3::", 64), upsert())
            ]
        );
    }

    /// Time the delta loop, including prefix lookups, with no transport or
    /// producer cost. Each batch starts with the same installed routes.
    #[test]
    #[ignore = "run in release mode with --ignored --nocapture"]
    fn unchanged_batch_bench() {
        use crate::fib_sync::installed_path_key;
        use std::net::Ipv6Addr;
        use std::time::Instant;

        const BATCH: usize = 4096;
        const ROUNDS: usize = 330;
        #[derive(Clone, Copy, Debug)]
        enum Layout {
            Sequential,
            SharedSuffix,
            SharedLast,
        }
        for width in [1, 2] {
            let counts = [1, 129, 255, 256, 257, 512, 1024, 2048, 3072, BATCH];
            let mut cases = counts.map(|n| (n, Layout::Sequential)).to_vec();
            cases.push((BATCH, Layout::SharedSuffix));
            if width == 2 {
                cases.push((BATCH, Layout::SharedLast));
            }
            for (distinct, layout) in cases {
                let mut e = engine_carrying(FamilyPolicy::Both);
                e.port_index.insert("eth4", None, 3);
                let mut routes = Vec::new();
                for i in 0..BATCH {
                    let addr = |net, n| Ipv6Addr::new(0x2001, 0xdb8, net, 0, 0, 0, 0, n);
                    let p = IpPrefix::V6 {
                        addr: addr(1, i as u16).octets(),
                        prefix_len: 128,
                    };
                    let index = (i % distinct) as u16;
                    let hops: Vec<_> = (0..width)
                        .map(|j| {
                            IpAddr::V6(match layout {
                                Layout::SharedSuffix => {
                                    Ipv6Addr::new(0x2001, 0xdb8, 2 + j, index, 0, 0, 0, 1)
                                }
                                Layout::SharedLast if j == 1 => addr(2 + j, 1),
                                _ => addr(2 + j, index),
                            })
                        })
                        .collect();
                    let mut keys = Vec::new();
                    for &hop in &hops {
                        e.nexthops.set_device(hop, "eth4");
                        keys.push(installed_path_key(hop, 3));
                    }
                    let via = e.ledger.intern_paths(&keys);
                    e.ledger.adopt_recorded(p, Some(via));
                    routes.push((p, Some(hops)));
                }
                let feed = Feed::default();
                let mut elapsed = Duration::ZERO;
                for _ in 0..ROUNDS {
                    feed.queued.replace(routes.clone());
                    let start = Instant::now();
                    let taken = e.apply_changes(&feed, BATCH).unwrap();
                    elapsed += start.elapsed();
                    assert_eq!(taken, BATCH as u64);
                    assert!(e.pending.is_empty());
                }
                eprintln!(
                    "{layout:?}, {ROUNDS} x {BATCH}, {width} hops, {distinct} sets: {elapsed:?}"
                );
            }
        }
    }

    fn p4(a: u8, b: u8, c: u8, d: u8, len: u8) -> packetframe_common::config::Ipv4Prefix {
        packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(a, b, c, d),
            prefix_len: len,
        }
    }

    fn v6(addr: &str, len: u8) -> IpPrefix {
        IpPrefix::V6 {
            addr: addr.parse::<std::net::Ipv6Addr>().unwrap().octets(),
            prefix_len: len,
        }
    }

    type KernelAddrs =
        std::rc::Rc<std::cell::RefCell<Result<crate::topology::SelfNetworks, String>>>;

    /// The kernel as the self-network tests need it: the router's
    /// addresses as the topology last read them, swappable mid-test, and
    /// the kernel's own route for any prefix leaving through member port
    /// `eth4`, which VPP reaches — as the new IX LAN's connected route out
    /// its bridge did — so shape 3 refuses every route and only the
    /// router's subnets decide.
    struct Addressed(KernelAddrs);

    impl crate::topology::Topology for Addressed {
        fn classify(&self, _dev: &str) -> Result<Option<crate::topology::DevKind>, String> {
            Ok(Some(crate::topology::DevKind::Plain))
        }
        fn fdb(&self) -> Result<crate::topology::FdbSnapshot, String> {
            Ok(Default::default())
        }
        fn port_vlans(&self) -> Result<crate::topology::PortVlans, String> {
            Ok(Default::default())
        }
        fn master_of(&self, _port: &str) -> Option<String> {
            None
        }
        fn bridge_l3(&self, _bridge: &str, _vid: u16) -> Option<crate::topology::BridgeL3> {
            None
        }
        fn fib_match(&self, _prefix: IpPrefix) -> Result<crate::topology::FibMatch, String> {
            Ok(crate::topology::FibMatch::Unicast {
                oifs: vec!["eth4".into()],
            })
        }
        fn self_networks(&self) -> Option<Result<crate::topology::SelfNetworks, String>> {
            Some(self.0.borrow().clone())
        }
    }

    fn addressed(
        v4: &[packetframe_common::config::Ipv4Prefix],
        v6: &[(std::net::Ipv6Addr, u8)],
    ) -> Result<crate::topology::SelfNetworks, String> {
        Ok(crate::topology::SelfNetworks::new(
            v4.iter().copied(),
            v6.iter().copied(),
        ))
    }

    /// A live feed as the self-network tests need it: what the engine
    /// hands back through `requeue_via` and `requeue_within` comes out of
    /// the next `drain_changes`, once per prefix as the feed's map would
    /// have it, and what was asked is kept to assert on.
    #[derive(Default)]
    struct Feed {
        routes: Vec<(IpPrefix, Vec<IpAddr>)>,
        queued: std::cell::RefCell<Vec<RouteChange>>,
        via: std::cell::RefCell<Vec<IpAddr>>,
        within: std::cell::RefCell<Vec<IpPrefix>>,
    }

    impl Feed {
        fn of(routes: Vec<(IpPrefix, Vec<IpAddr>)>) -> Self {
            Self {
                routes,
                ..Self::default()
            }
        }

        fn queue_where(&self, hit: impl Fn(&IpPrefix, &[IpAddr]) -> bool) {
            let mut q = self.queued.borrow_mut();
            for (p, nhs) in &self.routes {
                if hit(p, nhs) && !q.iter().any(|(queued, _)| queued == p) {
                    q.push((*p, Some(nhs.clone())));
                }
            }
        }
    }

    impl RouteSource for Feed {
        fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
            for (p, nhs) in &self.routes {
                visit(*p, nhs);
            }
        }
        fn for_each_neighbour(&self, _visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
        fn drain_changes(&self, _max: usize) -> SourceChanges {
            SourceChanges {
                routes: std::mem::take(&mut *self.queued.borrow_mut()),
                neighbours: Vec::new(),
            }
        }
        fn requeue(&self, _: SourceChanges) {
            unreachable!("no neighbour is applied here, so nothing comes back")
        }
        fn requeue_via(&self, nexthops: &[IpAddr]) {
            self.via.borrow_mut().extend_from_slice(nexthops);
            self.queue_where(|_, nhs| nhs.iter().any(|n| nexthops.contains(n)));
        }
        fn requeue_within(&self, nets: &[IpPrefix]) {
            self.within.borrow_mut().extend_from_slice(nets);
            let inside = |net: &IpPrefix, p: &IpPrefix| match (*net, *p) {
                (IpPrefix::V4 { prefix_len: n, .. }, IpPrefix::V4 { addr, prefix_len }) => {
                    n <= prefix_len && net.contains(IpAddr::from(addr))
                }
                (IpPrefix::V6 { prefix_len: n, .. }, IpPrefix::V6 { addr, prefix_len }) => {
                    n <= prefix_len && net.contains(IpAddr::from(addr))
                }
                _ => false,
            };
            self.queue_where(|p, _| nets.iter().any(|net| inside(net, p)));
        }
        fn route_count(&self) -> u64 {
            self.routes.len() as u64
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    /// The router's session address, the next hop of everything it
    /// originates, on a /30 toward the routing daemon.
    const OWN: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
    /// An address the router gains after attach: a new IX LAN's.
    const LAN_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    /// A subnet addressed after attach — a new IX LAN, whose connected
    /// route the routing daemon redistributes with the router as next hop
    /// — becomes kernel-delivered at the next refresh, without a restart.
    /// Until then it is unresolvable and its name says the kernel sends it
    /// out a port VPP can reach. The refresh hands back the routes the new
    /// address and subnet decide, and only those, and the delta path
    /// queues the withdrawal whose acknowledgement clears the unresolvable
    /// entry (proved against the fake VPP in `tests/vpp_engine.rs`).
    #[test]
    fn an_address_added_after_attach_makes_its_subnet_kernel_delivered() {
        let own = IpAddr::V4(OWN);
        let lan = v4(203, 0, 113, 0, 24);
        let transit = v4(198, 51, 100, 128, 25);
        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(
            &[p4(198, 51, 100, 9, 30)],
            &[],
        )));
        let mut e = engine()
            .with_self_networks([p4(198, 51, 100, 9, 30)])
            .with_topology(Box::new(Addressed(kernel.clone())));
        let src = Feed::of(vec![(lan, vec![own]), (transit, vec![nh(1)])]);

        let plan = e.begin_resync(&src);
        assert_eq!((plan.upserts, plan.kernel_delivered), (2, 0), "{plan:?}");
        assert!(
            e.why_unresolved(&lan, &own)
                .contains("sends it out eth4, which VPP can reach"),
            "{}",
            e.why_unresolved(&lan, &own)
        );
        // What the drain makes of it: no next hop reaches VPP.
        let _ = e.pending.drain_batch(64);
        e.ledger.classify_resolved(lan, 0);
        e.ledger.note_unresolvable(lan, &[own]);
        assert_eq!(e.counts().unresolvable, 1);

        assert!(
            !e.refresh_self_networks(&src),
            "the kernel holds what attach read"
        );
        assert!(src.via.borrow().is_empty() && src.within.borrow().is_empty());

        *kernel.borrow_mut() = addressed(&[p4(198, 51, 100, 9, 30), p4(203, 0, 113, 1, 24)], &[]);
        assert!(e.refresh_self_networks(&src));
        assert_eq!(*src.via.borrow(), vec![IpAddr::V4(LAN_ADDR)]);
        assert_eq!(*src.within.borrow(), vec![lan, v4(203, 0, 113, 1, 32)]);
        e.apply_changes(&src, 64).expect("deltas");
        assert_eq!(e.kernel_delivered_routes(), 1);
        assert_eq!(
            e.pending.drain_batch(64),
            vec![(lan, crate::sink::PendingOp::Withdraw)],
            "the LAN withdrawn in case anything installed it, the transit route not handed back"
        );
        assert!(
            !e.refresh_self_networks(&src),
            "read again, nothing changed"
        );
    }

    /// A resync judges against the addresses the kernel holds when it
    /// starts, not the ones attach read: a process whose VPP restarted
    /// after the router gained a subnet starts its walk from what is true.
    #[test]
    fn a_resync_judges_against_the_addresses_held_now() {
        let own = IpAddr::V4(OWN);
        let lan = v4(203, 0, 113, 0, 24);
        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(
            &[p4(198, 51, 100, 9, 30), p4(203, 0, 113, 1, 24)],
            &[],
        )));
        let mut e = engine()
            .with_self_networks([p4(198, 51, 100, 9, 30)])
            .with_topology(Box::new(Addressed(kernel)));
        let plan = e.begin_resync(&Feed::of(vec![(lan, vec![own])]));
        assert_eq!((plan.upserts, plan.kernel_delivered), (0, 1), "{plan:?}");
    }

    /// The reverse: an address the router loses takes its subnet's routes
    /// back to resolution and the kernel's word — here unresolvable again,
    /// out a port VPP reaches — rather than leaving them kernel-delivered
    /// for the life of the process.
    #[test]
    fn an_address_removed_sends_its_subnet_back_to_the_kernels_word() {
        let own = IpAddr::V4(OWN);
        let lan = v4(203, 0, 113, 0, 24);
        let both = [p4(198, 51, 100, 9, 30), p4(203, 0, 113, 1, 24)];
        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(&both, &[])));
        let mut e = engine()
            .with_self_networks(both)
            .with_topology(Box::new(Addressed(kernel.clone())));
        let src = Feed::of(vec![(lan, vec![own])]);
        let plan = e.begin_resync(&src);
        assert_eq!((plan.upserts, plan.kernel_delivered), (0, 1), "{plan:?}");

        *kernel.borrow_mut() = addressed(&[p4(198, 51, 100, 9, 30)], &[]);
        assert!(e.refresh_self_networks(&src));
        assert_eq!(*src.via.borrow(), vec![IpAddr::V4(LAN_ADDR)]);
        assert_eq!(*src.within.borrow(), vec![lan, v4(203, 0, 113, 1, 32)]);
        e.apply_changes(&src, 64).expect("deltas");
        assert_eq!(e.kernel_delivered_routes(), 0);
        assert_eq!(
            e.pending.drain_batch(64),
            vec![(
                lan,
                crate::sink::PendingOp::Upsert {
                    nexthops: Arc::from([own])
                }
            )]
        );
        assert!(
            e.why_unresolved(&lan, &own)
                .contains("sends it out eth4, which VPP can reach"),
            "{}",
            e.why_unresolved(&lan, &own)
        );
    }

    /// A failed read is not every address gone: the last good sets stay in
    /// force, for the delta path and a resync alike, and the reason a
    /// route via the router reads unresolvable names the failure until a
    /// read succeeds.
    #[test]
    fn a_failed_address_read_keeps_the_last_good_sets_and_says_so() {
        let own = IpAddr::V4(OWN);
        let lan = v4(203, 0, 113, 0, 24);
        let elsewhere = v4(198, 51, 100, 128, 25);
        let both = [p4(198, 51, 100, 9, 30), p4(203, 0, 113, 1, 24)];
        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(&both, &[])));
        let mut e = engine()
            .with_self_networks(both)
            .with_topology(Box::new(Addressed(kernel.clone())));
        let src = Feed::of(vec![(lan, vec![own]), (elsewhere, vec![own])]);
        e.begin_resync(&src);

        *kernel.borrow_mut() = Err("getifaddrs: Cannot allocate memory".into());
        assert!(!e.refresh_self_networks(&src));
        assert!(src.via.borrow().is_empty() && src.within.borrow().is_empty());
        let plan = e.begin_resync(&src);
        assert_eq!((plan.upserts, plan.kernel_delivered), (1, 1), "{plan:?}");
        assert!(
            e.why_unresolved(&elsewhere, &own)
                .contains("router addresses unreadable (getifaddrs: Cannot allocate memory)"),
            "{}",
            e.why_unresolved(&elsewhere, &own)
        );

        *kernel.borrow_mut() = addressed(&both, &[]);
        assert!(!e.refresh_self_networks(&src), "readable again, unchanged");
        assert!(
            !e.why_unresolved(&elsewhere, &own)
                .contains("could not be re-read"),
            "{}",
            e.why_unresolved(&elsewhere, &own)
        );
    }

    /// IPv6 follows the same way under `v6 on` — a global subnet added
    /// makes its connected route via the router's global address
    /// kernel-delivered, and a link-local is the router's but never a
    /// subnet — and not at all under `v6 off`, where no v6 route reaches
    /// the engine for the sets to decide.
    #[test]
    fn the_v6_half_follows_under_v6_on_only() {
        let own6: std::net::Ipv6Addr = "2001:db8::9".parse().unwrap();
        let lan6_addr: std::net::Ipv6Addr = "2001:db8:113::1".parse().unwrap();
        let ll: std::net::Ipv6Addr = "fe80::9".parse().unwrap();
        let lan6 = v6("2001:db8:113::", 64);
        let before = [(own6, 64), (ll, 64)];
        let after = [(own6, 64), (ll, 64), (lan6_addr, 64)];
        let src = Feed::of(vec![(lan6, vec![IpAddr::V6(own6)])]);

        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(
            &[p4(198, 51, 100, 9, 30)],
            &before,
        )));
        let mut e = engine_carrying(FamilyPolicy::Both)
            .with_self_networks([p4(198, 51, 100, 9, 30)])
            .with_self_networks_v6(before)
            .with_topology(Box::new(Addressed(kernel.clone())));
        let plan = e.begin_resync(&src);
        assert_eq!((plan.upserts, plan.kernel_delivered), (1, 0), "{plan:?}");
        let _ = e.pending.drain_batch(64);
        assert!(!e.refresh_self_networks(&src), "{:?}", src.within.borrow());

        *kernel.borrow_mut() = addressed(&[p4(198, 51, 100, 9, 30)], &after);
        assert!(e.refresh_self_networks(&src));
        assert_eq!(*src.via.borrow(), vec![IpAddr::V6(lan6_addr)]);
        assert_eq!(*src.within.borrow(), vec![lan6, v6("2001:db8:113::1", 128)]);
        e.apply_changes(&src, 64).expect("deltas");
        assert_eq!(e.kernel_delivered_routes(), 1);
        assert_eq!(
            e.pending.drain_batch(64),
            vec![(lan6, crate::sink::PendingOp::Withdraw)]
        );

        // `v6 off`: the v6 addresses are not the engine's business.
        let src = Feed::of(vec![(lan6, vec![IpAddr::V6(own6)])]);
        let kernel: KernelAddrs = std::rc::Rc::new(std::cell::RefCell::new(addressed(
            &[p4(198, 51, 100, 9, 30)],
            &before,
        )));
        let mut e = engine()
            .with_self_networks([p4(198, 51, 100, 9, 30)])
            .with_topology(Box::new(Addressed(kernel.clone())));
        assert!(!e.refresh_self_networks(&src));
        *kernel.borrow_mut() = addressed(&[p4(198, 51, 100, 9, 30)], &after);
        assert!(!e.refresh_self_networks(&src));
        assert!(src.via.borrow().is_empty() && src.within.borrow().is_empty());
    }

    fn accept6(addr: &str, len: u8) -> packetframe_common::config::Ipv6Prefix {
        packetframe_common::config::Ipv6Prefix {
            addr: addr.parse().unwrap(),
            prefix_len: len,
        }
    }

    /// Classify `p` unresolvable through `nh`, as the drain leaves it.
    fn unresolvable_via(e: &mut ConvergenceEngine, p: IpPrefix, nh: IpAddr) {
        e.ledger_mut().classify_resolved(p, 0);
        e.ledger_mut().note_unresolvable(p, &[nh]);
    }

    /// An `unresolvable-accept6` names its route EXACTLY. The operator's
    /// aggregate is accepted: counted apart, named apart, no longer
    /// degrading. A /64 inside it that goes unresolvable is not covered —
    /// it degrades and is the only name on the degrading list — and an
    /// accept whose route is installed, or not in the table at all, is
    /// reported unmatched. The ledger's count is untouched throughout:
    /// the accepted route is still unresolvable, only acknowledged.
    #[test]
    fn an_unresolvable_accept6_matches_its_route_exactly_and_nothing_inside_it() {
        let own: IpAddr = "2001:db8::1".parse().unwrap();
        let aggregate = v6("2001:db8::", 48);
        let inside = v6("2001:db8:0:5::", 64);
        let installed = v6("2001:db8:100::", 48);
        let mut e = engine_carrying(FamilyPolicy::Both);
        unresolvable_via(&mut e, aggregate, own);
        unresolvable_via(&mut e, inside, own);
        e.ledger_mut().adopt_installed(installed);

        // No accept: both degrade, both named.
        let v6c = e.counts().v6.expect("v6 on");
        assert_eq!((v6c.unresolvable, v6c.unresolvable_accepted), (2, 0));
        assert!(v6c.degraded());
        assert_eq!(e.unresolvable_named(true).len(), 2);
        assert!(e.unresolvable_accepted_named().is_empty());

        e.set_unresolvable_accepts6(vec![
            accept6("2001:db8::", 48),
            accept6("2001:db8:100::", 48),
            accept6("2001:db8:200::", 56),
        ]);
        let v6c = e.counts().v6.expect("v6 on");
        assert_eq!(
            (
                v6c.unresolvable,
                v6c.unresolvable_accepted,
                v6c.unresolvable_unaccepted()
            ),
            (2, 1, 1),
            "the ledger's count stays every unresolvable route"
        );
        assert!(
            v6c.degraded(),
            "the /64 inside the aggregate is not accepted"
        );
        let named = e.unresolvable_named(true);
        assert_eq!(named.len(), 1, "{named:?}");
        assert!(
            named[0].starts_with("2001:db8:0:5::/64 via 2001:db8::1 ("),
            "{named:?}"
        );
        let accepted = e.unresolvable_accepted_named();
        assert_eq!(accepted.len(), 1, "{accepted:?}");
        assert!(
            accepted[0].starts_with("2001:db8::/48 via 2001:db8::1 ("),
            "named with its reason, as an unaccepted route is: {accepted:?}"
        );
        assert_eq!(
            e.unresolvable_accepts_unmatched(),
            ["2001:db8:100::/48", "2001:db8:200::/56"],
            "installed, and not in the table"
        );

        // The /64 resolves: only the accepted route is left, and nothing
        // degrades.
        e.ledger_mut().classify_resolved(inside, 1);
        let v6c = e.counts().v6.expect("v6 on");
        assert_eq!((v6c.unresolvable, v6c.unresolvable_accepted), (1, 1));
        assert!(!v6c.degraded());
        assert!(e.unresolvable_named(true).is_empty());
        assert_eq!(e.unresolvable_accepted_named().len(), 1);

        // The accept withdrawn: the aggregate degrades again.
        e.set_unresolvable_accepts6(Vec::new());
        let v6c = e.counts().v6.expect("v6 on");
        assert_eq!((v6c.unresolvable, v6c.unresolvable_accepted), (1, 0));
        assert!(v6c.degraded());
        assert_eq!(e.unresolvable_named(true).len(), 1);
    }

    /// Accepted routes never take a name slot from one that is news:
    /// with accepted prefixes sorting first, the degrading list still
    /// names [`NAMED_UNRESOLVABLE`] unaccepted routes, and its `+K more`
    /// counts only unaccepted ones. Under `v6 off` an accept is inert —
    /// VPP carries no IPv6 route for it to name.
    #[test]
    fn accepted_routes_take_no_name_slot_and_are_inert_under_v6_off() {
        let own: IpAddr = "2001:db8::1".parse().unwrap();
        let mut e = engine_carrying(FamilyPolicy::Both);
        // Two accepted, sorting before six unaccepted.
        for i in 0..8u16 {
            unresolvable_via(&mut e, v6(&format!("2001:db8:{i:x}::"), 48), own);
        }
        e.set_unresolvable_accepts6(vec![accept6("2001:db8:1::", 48), accept6("2001:db8::", 48)]);
        let named = e.unresolvable_named(true);
        assert_eq!(named.len(), NAMED_UNRESOLVABLE + 1, "{named:?}");
        assert!(
            named[..NAMED_UNRESOLVABLE]
                .iter()
                .all(|n| !n.starts_with("2001:db8::/48") && !n.starts_with("2001:db8:1::/48")),
            "{named:?}"
        );
        assert_eq!(named[NAMED_UNRESOLVABLE], "+1 more", "{named:?}");
        let accepted = e.unresolvable_accepted_named();
        assert!(
            accepted[0].starts_with("2001:db8:1::/48") && accepted[1].starts_with("2001:db8::/48"),
            "config order: {accepted:?}"
        );

        let mut off = engine();
        off.set_unresolvable_accepts6(vec![accept6("2001:db8::", 48)]);
        assert!(off.counts().v6.is_none());
        assert!(off.unresolvable_accepted_named().is_empty());
        assert!(
            off.unresolvable_accepts_unmatched().is_empty(),
            "nothing to be stale against"
        );
    }

    fn ix_lan() -> Vec<packetframe_common::config::Ipv4Prefix> {
        vec![packetframe_common::config::Ipv4Prefix {
            addr: std::net::Ipv4Addr::new(192, 0, 2, 0),
            prefix_len: 24,
        }]
    }

    /// Unresolvable IPv4 routes whose every next hop is an exchange member
    /// not heard from yet wait aside while VPP holds a default route:
    /// counted apart, out of `unresolvable`, so they block no first steer
    /// and degrade nothing, and named by the next hops they wait on.
    /// Everything else still blocks: no default to carry their traffic, a
    /// transit next hop, a mix of the two, an exchange next hop that IS
    /// known and maps to no VPP port, the router's own address, and every
    /// one of them under `unresolvable-ix block` (no exchange LAN). A
    /// waiting route that resolves leaves the count as it installs.
    #[test]
    fn routes_waiting_on_unheard_exchange_members_block_nothing_while_a_default_carries_them() {
        let default = v4(0, 0, 0, 0, 0);
        let waiting = [
            v4(198, 51, 100, 0, 26),
            v4(198, 51, 100, 64, 26),
            v4(198, 51, 100, 128, 26),
        ];
        let quiet = v4(198, 51, 100, 192, 26);
        let mut e = engine_carrying(FamilyPolicy::V4Only).with_ix_nets(ix_lan());
        for p in waiting {
            unresolvable_via(&mut e, p, nh(10));
        }
        unresolvable_via(&mut e, quiet, nh(11));
        e.ledger_mut().adopt_installed(v4(203, 0, 113, 0, 25));

        // No default route in VPP: their steered traffic would die there,
        // so they block as any unresolvable route does.
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (4, 0), "{c:?}");
        assert!(c.blocks_first_steer());
        assert!(e.ix_waiting_named().is_empty());

        // The default installed: they wait aside.
        e.ledger_mut().adopt_installed(default);
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (0, 4), "{c:?}");
        assert!(!c.blocks_first_steer(), "{c:?}");
        assert!(!c.degraded());
        assert!(e.unresolvable_named(false).is_empty());
        assert_eq!(
            e.ix_waiting_named(),
            ["192.0.2.10 (3 routes)", "192.0.2.11 (1 route)"]
        );

        // A transit next hop blocks, and is the only route named.
        let transit = v4(203, 0, 113, 128, 26);
        let via_transit: IpAddr = "203.0.113.1".parse().unwrap();
        unresolvable_via(&mut e, transit, via_transit);
        // So does a route with one exchange path and one transit path:
        // the transit one is unresolvable too.
        let mixed = v4(203, 0, 113, 192, 26);
        e.ledger_mut().classify_resolved(mixed, 0);
        e.ledger_mut()
            .note_unresolvable(mixed, &[nh(10), via_transit]);
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (2, 4), "{c:?}");
        assert!(c.blocks_first_steer());
        let named = e.unresolvable_named(false);
        assert_eq!(named.len(), 2, "{named:?}");
        assert!(
            named[0].starts_with("203.0.113.128/26 via 203.0.113.1"),
            "{named:?}"
        );
        assert!(
            named[1].starts_with("203.0.113.192/26 via 192.0.2.10"),
            "{named:?}"
        );
        e.ledger_mut().forget(transit);
        e.ledger_mut().forget(mixed);

        // An exchange next hop heard on a device that is not a VPP port:
        // a mapping fault waiting does not clear, so its route blocks.
        e.nexthops.set_device(nh(11), "br-other");
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (1, 3), "{c:?}");
        let named = e.unresolvable_named(false);
        assert!(
            named.len() == 1 && named[0].contains("not a VPP port"),
            "{named:?}"
        );
        assert_eq!(e.ix_waiting_named(), ["192.0.2.10 (3 routes)"]);
        e.nexthops.forget_device(&nh(11));

        // The router's own address on the LAN is never waited for.
        e.self_addrs.insert(nh(11));
        assert_eq!(e.counts().unresolvable, 1);
        e.self_addrs.remove(&nh(11));

        // One waiting route resolves: it leaves the count as it installs.
        e.ledger_mut().classify_resolved(waiting[0], 1);
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (0, 3), "{c:?}");
        assert_eq!(
            e.ix_waiting_named(),
            ["192.0.2.10 (2 routes)", "192.0.2.11 (1 route)"]
        );

        // The default lost: everything blocks again.
        e.ledger_mut().forget(default);
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (3, 0), "{c:?}");

        // `unresolvable-ix block`, which attach turns into no exchange LAN.
        let mut off = engine_carrying(FamilyPolicy::V4Only);
        off.ledger_mut().adopt_installed(default);
        unresolvable_via(&mut off, waiting[0], nh(10));
        let c = off.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (1, 0), "{c:?}");
        assert!(c.blocks_first_steer());
    }

    /// A next hop shared between a waiting route and one that blocks is
    /// reported for the waiting route alone: the counts come from the
    /// routes that wait, so an ECMP route held by a known, unmapped next
    /// hop never shows up as waiting, and nothing waits at all when it is
    /// the only route.
    #[test]
    fn waiting_next_hops_are_counted_over_the_routes_that_wait() {
        let mut e = engine_carrying(FamilyPolicy::V4Only).with_ix_nets(ix_lan());
        e.ledger_mut().adopt_installed(v4(0, 0, 0, 0, 0));
        let ecmp = v4(198, 51, 100, 0, 25);
        e.ledger_mut().classify_resolved(ecmp, 0);
        e.ledger_mut().note_unresolvable(ecmp, &[nh(10), nh(11)]);
        // .11 heard on a device that is no VPP port: the route blocks.
        e.nexthops.set_device(nh(11), "br-other");
        assert_eq!(e.counts().ix_waiting, 0);
        assert!(e.ix_waiting_named().is_empty(), "{:?}", e.ix_waiting());
        // A second route via .10 alone waits, and only it is counted.
        unresolvable_via(&mut e, v4(198, 51, 100, 128, 25), nh(10));
        let w = e.ix_waiting();
        assert_eq!(w.routes, 1);
        assert_eq!(w.nexthops, [(nh(10), 1)]);
        let named = e.unresolvable_named(false);
        assert!(
            named.len() == 1 && named[0].starts_with("198.51.100.0/25 via"),
            "{named:?}"
        );
    }

    /// Waiting routes never fill the capped pool the unresolvable names
    /// come from: past the cap's worth of them, a transit route and an
    /// exchange route held by a mapping fault are both still named.
    #[test]
    fn thousands_of_waiting_routes_leave_a_blocking_route_named() {
        let mut e = engine_carrying(FamilyPolicy::V4Only).with_ix_nets(ix_lan());
        e.ledger_mut().adopt_installed(v4(0, 0, 0, 0, 0));
        let n = crate::sink::UNRESOLVABLE_DETAIL_CAP as u32 + 100;
        for i in 0..n {
            let a = (10u32 << 24) | (i << 8);
            let [w, x, y, z] = a.to_be_bytes();
            unresolvable_via(&mut e, v4(w, x, y, z, 24), nh(10));
        }
        let transit: IpAddr = "203.0.113.1".parse().unwrap();
        unresolvable_via(&mut e, v4(203, 0, 113, 128, 26), transit);
        unresolvable_via(&mut e, v4(198, 51, 100, 0, 24), nh(11));
        e.nexthops.set_device(nh(11), "br-other");
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (2, u64::from(n)), "{c:?}");
        let named = e.unresolvable_named(false);
        assert_eq!(named.len(), 2, "{named:?}");
        assert!(
            named[0].starts_with("198.51.100.0/24 via 192.0.2.11"),
            "{named:?}"
        );
        assert!(
            named[1].starts_with("203.0.113.128/26 via 203.0.113.1"),
            "{named:?}"
        );
    }

    /// A reload that changes the exchange LANs re-files what the ledger
    /// holds: a removed range blocks again at once, and a range added back
    /// lets the same routes wait again.
    #[test]
    fn replacing_the_exchange_lans_re_files_the_unresolvable_routes() {
        let mut e = engine_carrying(FamilyPolicy::V4Only).with_ix_nets(ix_lan());
        e.ledger_mut().adopt_installed(v4(0, 0, 0, 0, 0));
        unresolvable_via(&mut e, v4(198, 51, 100, 0, 24), nh(10));
        unresolvable_via(&mut e, v4(203, 0, 113, 0, 24), nh(11));
        assert_eq!(e.counts().ix_waiting, 2);
        assert!(!e.set_ix_nets(ix_lan()), "unchanged");

        assert!(e.set_ix_nets(Vec::new()));
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (2, 0), "{c:?}");
        assert!(c.blocks_first_steer());
        assert_eq!(e.unresolvable_named(false).len(), 2);

        assert!(e.set_ix_nets(ix_lan()));
        let c = e.counts();
        assert_eq!((c.unresolvable, c.ix_waiting), (0, 2), "{c:?}");
        assert!(e.unresolvable_named(false).is_empty());
    }

    /// A ledger rebuilt for a new VPP keeps its exchange LANs: they are
    /// config, like its capacity.
    #[test]
    fn a_fresh_ledger_keeps_the_exchange_lans() {
        let mut e = engine_carrying(FamilyPolicy::V4Only)
            .with_ix_nets(ix_lan())
            .with_v6_capacity(1_000);
        e.on_process_gone();
        e.ledger_mut().adopt_installed(v4(0, 0, 0, 0, 0));
        unresolvable_via(&mut e, v4(198, 51, 100, 0, 24), nh(10));
        assert_eq!(e.counts().ix_waiting, 1);
        e.discard_ledger();
        e.ledger_mut().adopt_installed(v4(0, 0, 0, 0, 0));
        unresolvable_via(&mut e, v4(198, 51, 100, 0, 24), nh(10));
        assert_eq!(e.counts().ix_waiting, 1);
    }
}
