//! VppSink route-state core: the pieces that decide *what* should be in
//! VPP's FIB, independent of *how* it gets there.
//!
//! Deliberately wire-format-free — no binary-API types appear here. The
//! transport lands in slice 3 and is blocked on the gate-0b version pin
//! (generated structs must come from the VPP that will actually run);
//! this module is the half that pin does not gate, so it is built and
//! tested on host CI ahead of it.
//!
//! Two decisions from the plan drive the whole design:
//!
//! **Not a delta FIFO.** Under a peering flap a FIFO overflows, and the
//! overflow response — full resync — races the very churn that caused
//! it, so it never converges. Instead a **prefix-keyed pending map with
//! last-write-wins**: repeated churn on one prefix collapses to a single
//! entry, so the backlog is bounded by *table size*, not by event rate.
//! "Resync in progress + live deltas arriving" stops being a special
//! case, because events simply update the same map the drainer walks.
//!
//! **Route state is three-valued**, not installed/absent: a route can be
//! `Installed`, `Withheld` (deliberately, above the capacity high-water
//! mark), or `Unresolvable` (its nexthop device maps to nothing VPP
//! owns). The two degraded counts page differently — `Unresolvable` is a
//! misconfigured mapping, `Withheld` is the table outgrowing the box —
//! and conflating them would hide whichever is rarer. Both, however,
//! mean the FIB is incomplete, so both block *first-attach* steering:
//! MCAM diverts by allowlist, not by what the ledger managed to install,
//! and a diverted packet can no longer fall back to the eBPF tier.
//!
//! **Nothing is recorded as installed until VPP says so.** A fourth,
//! transient `Installing` state covers the window between handing an op
//! to the transport and hearing back. It holds a capacity slot — so one
//! drained batch cannot oversubscribe the table — but is excluded from
//! readback verification, and a rejection unwinds it to whatever is
//! genuinely still in VPP.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use packetframe_common::fib::IpPrefix;

/// Ordered, round-trippable form of [`IpPrefix`].
///
/// `IpPrefix` derives `Hash`/`Eq` but not `Ord`, and the pending map
/// wants a `BTreeMap` for the same reason the FibProgrammer's
/// per-advertisement state does: stable iteration order across process
/// runs, so a drained batch is reproducible and tests don't depend on
/// hash seed. Keyed on `(family, addr, len)`; v4 addresses occupy the
/// low 4 bytes with the rest zeroed, so v4 and v6 never collide.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixKey {
    family: u8,
    addr: [u8; 16],
    len: u8,
}

impl PrefixKey {
    /// The lowest IPv6 key: every IPv4 key orders before it, every IPv6
    /// key at or after it.
    pub const FIRST_V6: PrefixKey = PrefixKey {
        family: 6,
        addr: [0; 16],
        len: 0,
    };
}

/// How many of `map`'s keys are of one family, counting no further than
/// `cap`: a range over the ordered keys, so the cost is the answer (at
/// most `cap` + 1), never the map. For a caller that asks "none?" or
/// "within an allowance?" every tick of a million-route load.
pub fn family_len_capped<V>(map: &BTreeMap<PrefixKey, V>, v6: bool, cap: usize) -> usize {
    let take = cap.saturating_add(1);
    if v6 {
        map.range(PrefixKey::FIRST_V6..).take(take).count()
    } else {
        map.range(..PrefixKey::FIRST_V6).take(take).count()
    }
}

impl From<IpPrefix> for PrefixKey {
    fn from(p: IpPrefix) -> Self {
        match p {
            IpPrefix::V4 { addr, prefix_len } => {
                let mut wide = [0u8; 16];
                wide[..4].copy_from_slice(&addr);
                Self {
                    family: 4,
                    addr: wide,
                    len: prefix_len,
                }
            }
            IpPrefix::V6 { addr, prefix_len } => Self {
                family: 6,
                addr,
                len: prefix_len,
            },
        }
    }
}

impl From<PrefixKey> for IpPrefix {
    fn from(k: PrefixKey) -> Self {
        if k.family == 4 {
            let mut addr = [0u8; 4];
            addr.copy_from_slice(&k.addr[..4]);
            IpPrefix::V4 {
                addr,
                prefix_len: k.len,
            }
        } else {
            IpPrefix::V6 {
                addr: k.addr,
                prefix_len: k.len,
            }
        }
    }
}

impl PrefixKey {
    /// The address width of this key's family, in bits.
    fn width(&self) -> u8 {
        if self.family == 4 {
            32
        } else {
            128
        }
    }

    /// The address as an integer, in the low `width` bits.
    fn addr_int(&self) -> u128 {
        let bytes = usize::from(self.width() / 8);
        self.addr[..bytes]
            .iter()
            .fold(0u128, |x, b| (x << 8) | u128::from(*b))
    }

    /// A key of this family at address `x` (low `width` bits) and `len`.
    fn at(&self, x: u128, len: u8) -> Self {
        let bytes = usize::from(self.width() / 8);
        let mut addr = [0u8; 16];
        for (i, slot) in addr[..bytes].iter_mut().enumerate() {
            *slot = (x >> (8 * (bytes - 1 - i))) as u8;
        }
        Self {
            family: self.family,
            addr,
            len,
        }
    }

    /// The network mask of `len` bits, in the low `width` bits.
    fn mask(&self, len: u8) -> u128 {
        let width = self.width();
        let len = len.min(width);
        if len == 0 {
            return 0;
        }
        let all = if width == 128 {
            u128::MAX
        } else {
            (1u128 << width) - 1
        };
        (u128::MAX << (width - len)) & all
    }

    /// Whether the two prefixes share an address: one contains the other.
    pub fn overlaps(&self, other: &Self) -> bool {
        if self.family != other.family {
            return false;
        }
        let m = self.mask(self.len.min(other.len));
        self.addr_int() & m == other.addr_int() & m
    }
}

/// Every key in `map` whose prefix overlaps `p`: inside it (equal
/// included) or covering it.
///
/// Keys sort by `(family, addr, len)`, so the routes inside `p` are one
/// range, from `p`'s first address to its last; the covering routes are
/// looked up one per shorter length. At most `len(p)` point lookups and
/// one range walk, whatever the map's size.
///
/// What a destination inside `p` can match: whatever else a table holds
/// cannot contain such an address (the inbound-first steer,
/// `docs/runbooks/vpp-early-steer-design.md`).
pub fn overlapping<'a, V>(
    map: &'a BTreeMap<PrefixKey, V>,
    p: IpPrefix,
) -> impl Iterator<Item = (&'a PrefixKey, &'a V)> + 'a {
    let k = PrefixKey::from(p);
    let len = k.len.min(k.width());
    let net = k.addr_int() & k.mask(len);
    let first = k.at(net, 0);
    let last = k.at(net | !k.mask(len) & k.mask(k.width()), u8::MAX);
    // Shorter prefixes whose network address is before `p`'s first: the
    // range below cannot reach them.
    let covering: Vec<PrefixKey> = (0..len)
        .map(|l| k.at(net & k.mask(l), l))
        .filter(|c| *c < first)
        .collect();
    covering
        .into_iter()
        .filter_map(move |c| map.get_key_value(&c))
        .chain(map.range(first..=last))
        // The range also holds shorter keys at an address inside `p`;
        // those contain `p` only when canonical, which is checked rather
        // than assumed.
        .filter(move |(key, _)| key.overlaps(&k))
}

/// `prefixes` without any contained in another (equal ones once): the
/// same overlap set, with the routes inside each left disjoint, so a walk
/// of [`overlapping`] over them meets a route twice only as a COVERING
/// route of two of them.
pub fn outermost(prefixes: &[IpPrefix]) -> Vec<IpPrefix> {
    let keys: Vec<PrefixKey> = prefixes.iter().map(|p| PrefixKey::from(*p)).collect();
    let mut out: Vec<IpPrefix> = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let inside_another = keys
            .iter()
            .enumerate()
            .any(|(j, o)| j != i && o.overlaps(k) && (o.len < k.len || (o.len == k.len && j < i)));
        if !inside_another {
            out.push(prefixes[i]);
        }
    }
    out
}

/// Visit each key overlapping any of `within` once: the routes inside the
/// [`outermost`] prefixes are disjoint, so only covering routes (shorter
/// than the prefix they were found for) need remembering.
fn for_each_overlapping<V>(
    map: &BTreeMap<PrefixKey, V>,
    within: &[IpPrefix],
    mut visit: impl FnMut(&PrefixKey, &V),
) {
    let mut covering: std::collections::HashSet<PrefixKey> = std::collections::HashSet::new();
    for p in outermost(within) {
        let len = PrefixKey::from(p).len;
        for (k, v) in overlapping(map, p) {
            if k.len < len && !covering.insert(*k) {
                continue;
            }
            visit(k, v);
        }
    }
}

/// Whether `p` overlaps any of `within`: one contains the other.
pub fn overlaps_any(p: IpPrefix, within: &[IpPrefix]) -> bool {
    let k = PrefixKey::from(p);
    within.iter().any(|w| k.overlaps(&PrefixKey::from(*w)))
}

/// What the sink still owes VPP for one prefix. Last-write-wins: a
/// `Withdraw` landing on a pending `Upsert` replaces it outright rather
/// than queueing behind it, which is what makes churn collapse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingOp {
    /// Install or replace. Keep the exact ordered list, including
    /// duplicates, across scheduling, retries and capacity holds.
    Upsert { nexthops: Arc<[IpAddr]> },
    /// Withdraw. Always honored regardless of capacity — a withdrawal
    /// frees table space, so refusing one under pressure would be
    /// exactly backwards, and a withdrawn route left installed
    /// black-holes.
    Withdraw,
}

/// Why a route is not in VPP's FIB. Kept separate from "installed" so
/// health can distinguish a mapping bug from a capacity ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotInstalled {
    /// Above the capacity high-water mark. Retried when headroom
    /// returns; excluded from resync retry until then, so a full table
    /// doesn't spin the drainer against a wall.
    Withheld,
    /// No nexthop resolved to a VPP-owned interface. Not retried on
    /// capacity changes — nothing about headroom fixes a mapping.
    Unresolvable,
}

/// Route state. See the module docs for the three terminal values;
/// `Installing` is the transient added so the ledger never claims a
/// route is in VPP before the transport says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteState {
    /// VPP has acknowledged this route.
    Installed,
    /// Handed to the transport, not yet acknowledged. Holds a capacity
    /// slot (so a batch in flight cannot oversubscribe the table) but is
    /// **not** eligible for readback verification.
    ///
    /// `replacing` records whether a previous version of this route is
    /// still live in VPP, which is what a failed install has to fall
    /// back to: a rejected *replacement* leaves the old route
    /// forwarding, while a rejected *first* install leaves nothing.
    Installing {
        replacing: bool,
    },
    NotInstalled(NotInstalled),
}

/// Per-state totals, exported as `packetframe_vpp_*` gauges and folded
/// into the readback-verify pass criteria.
///
/// Maintained incrementally by [`RouteLedger`] rather than recomputed:
/// a full-table load runs ~1.3M classifications, so an O(n) recount per
/// route would be quadratic — on the order of 10^12 state visits before
/// steering could be enabled.
///
/// **The top-level counts are IPv4's**, and every gate and gauge that
/// reads them — the first-steer refusal, verify's pass criteria, the
/// empty-table alarms, `packetframe_vpp_routes` — means IPv4 by them.
/// That is not an accident of history: steering diverts IPv4 and nothing
/// else, so what decides whether traffic may be diverted is whether the
/// v4 table is whole. A v6 route withheld or unresolvable says nothing
/// about a steered v4 packet, and letting it block a v4 steer would make
/// `v6 on` — rung 0, which steers no v6 at all — a way to take v4 off
/// VPP. IPv6 is counted beside it in [`Self::v6`], reported on its own
/// rows and gauges, and gates only what diverts v6 (nothing, yet).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SinkCounts {
    pub installed: u64,
    pub installing: u64,
    pub withheld: u64,
    /// Unresolvable IPv4 routes, less [`Self::ix_waiting`]: the ones that
    /// block a first steer and fail verify. The ledger's own count is
    /// every unresolvable route; the engine takes the waiting ones out
    /// ([`crate::engine::ConvergenceEngine::counts`]).
    pub unresolvable: u64,
    /// Unresolvable IPv4 routes that wait aside instead
    /// ([`crate::engine::ConvergenceEngine::ix_waiting`]): every next hop
    /// is an exchange member not heard from yet, and VPP holds a default
    /// route to carry their steered traffic meanwhile. Not in
    /// `unresolvable`, so they block nothing and degrade nothing. The
    /// ledger leaves this zero and the engine fills it in.
    pub ix_waiting: u64,
    /// The router's own connected subnets, left out of VPP, that no
    /// `steer-exempt` covers. Never tallied by the ledger — those routes
    /// never enter it — the engine fills it in
    /// ([`crate::engine::ConvergenceEngine::unexempted_local`]).
    pub unexempted_local: u64,
    /// Configured `mss-clamp vlan` lines not in place in VPP
    /// ([`crate::mss_clamp`]): a steered SYN to or from that VLAN would
    /// leave unclamped, the fast path's clamp being out of its reach. The
    /// engine fills it in.
    pub mss_clamps_missing: u64,
    /// `local-route` lines on a `vlans all` port that does not carry
    /// their VLAN yet, so VPP has no attached route for them
    /// ([`crate::engine::ConvergenceEngine::attached_routes_waiting`]): a
    /// steered packet for the prefix would follow a less specific route.
    /// The engine fills it in.
    pub attached_waiting: u64,
    /// IPv6's counts, when VPP carries the family (`v6 on`); `None`
    /// under [`crate::fib_sync::FamilyPolicy::V4Only`], which is how
    /// every surface tells "v6 is not loaded" from "v6 is loaded and
    /// empty". The ledger does not know the policy, so it reports `None`
    /// and the engine fills this in
    /// ([`crate::engine::ConvergenceEngine::counts`]).
    pub v6: Option<FamilyCounts>,
}

/// One address family's route-ledger totals. See [`SinkCounts`].
///
/// The first four are the ledger's. The rest are conditions only a
/// NON-GATING family has — IPv6 under `v6 on`, which every surface
/// reports and nothing lets block, stall or tear down IPv4 — so the
/// ledger leaves them zero and the engine fills them in
/// ([`crate::engine::ConvergenceEngine::counts`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FamilyCounts {
    pub installed: u64,
    pub installing: u64,
    pub withheld: u64,
    pub unresolvable: u64,
    /// Ops VPP refused (a non-zero `ip_route_add_del` retval), parked out
    /// of the active queue ([`PendingMap::reject`]) rather than retried
    /// on every drain — a retry loop that kept the drain from ever going
    /// idle would hold IPv4's convergence hostage.
    pub rejected: u64,
    /// Routes left out of VPP because every next hop is link-local, whose
    /// interface scope the route feed does not carry
    /// ([`crate::engine::ConvergenceEngine`]'s link-local refusal).
    pub link_local_refused: u64,
    /// Probes of this family the last verify found VPP disagreeing on —
    /// retained here because the family cannot fail the pass, so
    /// nothing else would keep it.
    pub verify_mismatches: u64,
    /// Member interfaces that cannot forward and that this family's
    /// adjacencies use. Reported here and nowhere that gates: IPv4's link
    /// gate counts only interfaces IPv4 routes use.
    pub dark_egress: u64,
    /// Of `unresolvable`, the routes an `unresolvable-accept6` names
    /// exactly ([`crate::engine::UnresolvableAccepts6`]). Inside the
    /// ledger's count, which stays every unresolvable route; left out of
    /// [`Self::degraded`] and of the `unresolvable` gauge, which carry
    /// [`Self::unresolvable_unaccepted`].
    pub unresolvable_accepted: u64,
}

impl FamilyCounts {
    /// The unresolvable routes no accept names: the ones that degrade.
    pub fn unresolvable_unaccepted(&self) -> u64 {
        self.unresolvable.saturating_sub(self.unresolvable_accepted)
    }

    /// Whether this family's table is incomplete or disagrees with VPP —
    /// the per-family twin of [`SinkCounts::degraded`], wider because a
    /// non-gating family has more ways to be impaired without blocking
    /// anything. An accepted unresolvable route is not: the operator has
    /// examined it and decided to live with it.
    pub fn degraded(&self) -> bool {
        self.unresolvable_unaccepted() > 0
            || self.withheld > 0
            || self.rejected > 0
            || self.link_local_refused > 0
            || self.verify_mismatches > 0
            || self.dark_egress > 0
    }
}

impl SinkCounts {
    /// Whether first-attach steering must be blocked.
    ///
    /// **Any** route we know about but have not installed blocks it.
    /// MCAM steering inherits the fast-path *allowlist*, not this
    /// ledger's installed subset — so a steered packet whose route is
    /// missing from VPP's FIB is dropped or follows a less-specific
    /// covering route, and it can no longer fall back to the eBPF tier
    /// because the hardware already diverted it. That is true whether
    /// the route is missing because its nexthop device is unmapped
    /// (`unresolvable`) or because the table outgrew its heap
    /// (`withheld`); an earlier revision treated withheld as merely
    /// alarming, which would have blackholed exactly the prefixes that
    /// did not fit.
    ///
    /// `installing` counts too: a table still in flight is an
    /// incomplete table. In the normal pipeline (resync → verify →
    /// steer) it has drained to zero by the time steering is
    /// considered.
    ///
    /// And an EMPTY table: diverting traffic into a FIB with no routes
    /// drops every packet of it, while the eBPF tier would have passed
    /// the same traffic to the kernel. Verify already refused one
    /// (`sampled == 0`), but the lever and the retry read these counts,
    /// not a verdict — so without this a retry could steer straight back
    /// into the table whose emptiness just took steering down (see
    /// [`crate::supervisor::Event::TableEmptied`]).
    ///
    /// And a kernel-delivered connected subnet with no `steer-exempt`
    /// (`unexempted_local`): absent from VPP by design, so a steered
    /// packet for it would follow a less-specific route out of the box.
    ///
    /// And a configured `mss-clamp vlan` not in place
    /// (`mss_clamps_missing`): config validation let the steer through
    /// because VPP was to clamp that VLAN.
    ///
    /// And a `local-route` still waiting for its VLAN
    /// (`attached_waiting`): VPP would send its prefix's steered traffic
    /// along a less specific route instead of delivering it.
    ///
    /// Not an unresolvable route that waits on an exchange member
    /// ([`Self::ix_waiting`]): its steered traffic follows VPP's default
    /// route out of the box rather than dying in VPP, which is the state
    /// a steered VPP already lives in whenever an exchange neighbour goes
    /// quiet after the steer.
    ///
    /// This deliberately governs only **first-attach**. Once traffic is
    /// steered, a single later withheld route must not tear steering
    /// down — unsteering a mostly-correct VPP is worse than the gap. An
    /// empty one is not mostly-correct, and has its own event.
    pub fn blocks_first_steer(&self) -> bool {
        self.unresolvable > 0
            || self.withheld > 0
            || self.unexempted_local > 0
            || self.mss_clamps_missing > 0
            || self.attached_waiting > 0
            || self.installing > 0
            || self.installed == 0
    }

    /// Health signal. Coincides with [`Self::blocks_first_steer`] on the
    /// terminal states by design — both mean "the FIB is incomplete" —
    /// but the two are reported separately because they answer different
    /// questions, and because `withheld` and `unresolvable` page
    /// differently: table-outgrew-the-box versus misconfigured mapping.
    pub fn degraded(&self) -> bool {
        self.unresolvable > 0 || self.withheld > 0
    }

    /// Routes VPP holds in every family it carries: the size of the table
    /// a convergence moves, for budgets — never a gate (see the type docs).
    pub fn installed_all(&self) -> u64 {
        self.installed + self.v6.map_or(0, |v| v.installed)
    }
}

/// Capacity policy. The high-water mark is derived from the **measured**
/// VPP heap gauge, never from the configured `expected-routes` — that
/// number is a sizing input, and reusing it as a runtime ceiling would
/// be the same static guess wearing a second hat. Above the mark the
/// sink withholds rather than installing, so DFZ growth (~100k
/// routes/yr) degrades to "table-incomplete + alarming" instead of a
/// heap-exhaustion crash loop.
///
/// **One pool per address family.** VPP's segments are sized additively
/// — the v4 table from `expected-routes`, the v6 table from its own
/// budget on top (`startup_conf::derive_sizing`) — and the ledger
/// enforces the same split: a v6 route can only ever take a v6 slot. A
/// shared pool would let the ~250k-route v6 table, loaded first by
/// nothing more than key order, withhold v4 routes that steered traffic
/// depends on, which is the one degradation `v6 on` must never cause.
/// Under `V4Only` the v6 pool is never touched.
#[derive(Debug, Clone, Copy)]
pub struct Capacity {
    high_water_routes: u64,
    high_water_v6: u64,
}

impl Capacity {
    /// The same mark for each family's own pool. For callers that size
    /// one family (every `V4Only` path) or do not care how the split
    /// falls (fixtures); bring-up states both with [`Self::per_family`].
    pub fn new(high_water_routes: u64) -> Self {
        Self::per_family(high_water_routes, high_water_routes)
    }

    /// Separate marks for the v4 and v6 pools.
    pub fn per_family(v4: u64, v6: u64) -> Self {
        Self {
            high_water_routes: v4,
            high_water_v6: v6,
        }
    }

    /// The IPv4 high-water route count this policy enforces. Exposed for
    /// the pre-dump deferral floor, which needs a table-scale number at a
    /// moment when the adopted table itself cannot yet be read — and
    /// which is compared against the v4-sized `expected-routes` contract,
    /// so it stays v4's.
    pub fn high_water(&self) -> u64 {
        self.high_water_routes
    }

    /// The IPv6 pool's mark.
    pub fn high_water_v6(&self) -> u64 {
        self.high_water_v6
    }
}

/// Where a nexthop's egress device lands in VPP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NexthopTarget {
    /// A member port's VF — the ordinary case.
    Vf { port: String },
    /// A VLAN nexthop → VPP sub-interface on the member VF: fixed by the
    /// device for [`DevKind::PortVlan`], chosen per neighbour from the
    /// bridge FDB for [`DevKind::BridgeVlan`] (see [`crate::topology`]).
    Subif { port: String, vlan: u16 },
    /// A bridged VLAN's BVI ([`crate::attach::BridgeSpec`]): routes and
    /// neighbours land on it whichever trunk the neighbour is behind, and
    /// frames leave from the kernel bridge's MAC. Placement decides the
    /// L2FIB entry, not the target.
    Bvi { vlan: u16 },
}

use crate::topology::DevKind;

/// Kernel-device → VPP-interface policy. Devices that are neither a
/// member port nor reachable through one (management, tunnels, a bridge
/// of unknown shape) are **explicitly excluded** rather than guessed at,
/// and every route resolving only through them counts as `Unresolvable`.
#[derive(Debug, Clone, Default)]
pub struct NexthopMap {
    /// Nexthop address → egress device, learned from the NeighborResolver.
    device_of: BTreeMap<IpAddr, String>,
    /// Member ports (the `port` config lines).
    members: Vec<String>,
    /// Each member's declared `vlans`: the only subifs attach creates, so
    /// the only VLAN targets that can resolve.
    port_vlans: BTreeMap<String, Vec<u16>>,
    /// VLANs each member sends UNTAGGED (its bridge PVID, typically 1):
    /// a neighbour placed behind the port on one of these is reached
    /// through the port's own VF, since a tagged subif would put a tag
    /// on a frame the wire expects bare.
    port_untagged: BTreeMap<String, Vec<u16>>,
    /// Bridged VLANs that have a BVI. A tagged bridged VLAN resolves ONLY
    /// through one: the per-port subif path would send from the port's
    /// own MAC, which an IX drops or answers by shutting the port.
    /// BVI'd VLAN → the bridge whose BVI it is.
    bvis: BTreeMap<u16, String>,
    /// Devices classified by [`crate::topology::classify`]. `Some(None)`
    /// is a shape VPP cannot reach through; a device with no entry at all
    /// is treated as [`DevKind::Plain`], which is what every device was
    /// before placement existed.
    kinds: BTreeMap<String, Option<DevKind>>,
    /// `BridgeVlan` neighbour → the member port its MAC was last learned
    /// behind, and on which bridge and VLAN. Kept across an FDB entry
    /// ageing out or a spanning-tree flush — the last known port beats
    /// no port, and the host's own traffic re-teaches the bridge within a
    /// moment — and replaced only by a fresh sighting elsewhere. Scoped
    /// to the bridge and VLAN it was seen on: a nexthop that reappears on
    /// a different one has no last known port there.
    placed: BTreeMap<IpAddr, Placement>,
}

/// Where a bridge neighbour was last seen: `port`, in `bridge`'s FDB for
/// `vid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    pub bridge: String,
    pub vid: u16,
    pub port: String,
}

impl NexthopMap {
    pub fn new(members: Vec<String>) -> Self {
        Self {
            members,
            ..Default::default()
        }
    }

    /// Declare which VLAN subifs each member carries (its `vlans`).
    pub fn with_port_vlans(mut self, vlans: impl IntoIterator<Item = (String, Vec<u16>)>) -> Self {
        self.port_vlans = vlans.into_iter().collect();
        self
    }

    /// Add subifs a `vlans all` trunk gained while running.
    pub fn add_port_vlans(&mut self, port: &str, vlans: &[u16]) {
        let have = self.port_vlans.entry(port.to_string()).or_default();
        for v in vlans {
            if !have.contains(v) {
                have.push(*v);
            }
        }
    }

    /// Record that bridged VLAN `vid` has a BVI.
    /// Record that `vid` on `bridge` has a BVI. Only devices on that
    /// bridge resolve to it: a second VLAN-aware bridge reusing the vid
    /// is a different L2 domain, and resolving it to this BVI would
    /// flood its traffic into the first (review finding).
    pub fn set_bvi(&mut self, vid: u16, bridge: &str) {
        self.bvis.insert(vid, bridge.to_string());
    }

    /// The bridge `vid`'s BVI belongs to, if it has one.
    pub fn bvi_bridge(&self, vid: u16) -> Option<&str> {
        self.bvis.get(&vid).map(String::as_str)
    }

    /// Forget every BVI — they died with the VPP process.
    pub fn forget_bvis(&mut self) {
        self.bvis.clear();
    }

    /// Replace the VLANs `port` sends untagged, from the kernel bridge.
    pub fn set_port_untagged(&mut self, port: &str, vlans: Vec<u16>) {
        self.port_untagged.insert(port.to_string(), vlans);
    }

    /// The VLANs the kernel bridge sends out of `port` untagged.
    pub fn untagged_of(&self, port: &str) -> Vec<u16> {
        self.port_untagged.get(port).cloned().unwrap_or_default()
    }

    /// Whether the kernel bridge sends `vid` out of `port` untagged —
    /// reached through the VF itself, with no subif.
    pub fn is_untagged(&self, port: &str, vid: u16) -> bool {
        self.port_untagged
            .get(port)
            .is_some_and(|v| v.contains(&vid))
    }

    /// Record what a device is. See [`Self::kinds`].
    pub fn set_kind(&mut self, dev: impl Into<String>, kind: Option<DevKind>) {
        self.kinds.insert(dev.into(), kind);
    }

    /// Whether `dev` has been classified.
    pub fn classified(&self, dev: &str) -> bool {
        self.kinds.contains_key(dev)
    }

    /// Forget every classification, so the next sighting re-reads the
    /// kernel: UniFi provisioning can recreate interfaces, and a resync
    /// is where the engine starts from what is true now.
    pub fn forget_kinds(&mut self) {
        self.kinds.clear();
    }

    /// Record which device a nexthop address egresses through. Fed by
    /// the NeighborResolver, the same source that supplies VPP's static
    /// neighbors.
    pub fn set_device(&mut self, nexthop: IpAddr, dev: impl Into<String>) {
        self.device_of.insert(nexthop, dev.into());
    }

    /// Record where a `BridgeVlan` neighbour was seen.
    pub fn place(&mut self, nexthop: IpAddr, placement: Placement) {
        self.placed.insert(nexthop, placement);
    }

    /// The port a neighbour was last seen behind on `bridge`/`vid` — the
    /// scope check that keeps a nexthop moved to another bridge from
    /// inheriting its old trunk.
    pub fn placement_on(&self, nexthop: &IpAddr, bridge: &str, vid: u16) -> Option<&str> {
        self.placed
            .get(nexthop)
            .filter(|p| p.bridge == bridge && p.vid == vid)
            .map(|p| p.port.as_str())
    }

    /// The port a neighbour is placed behind on its CURRENT device's
    /// bridge and VLAN, if any.
    pub fn placement(&self, nexthop: &IpAddr) -> Option<&str> {
        let (bridge, vid) = self.bridge_vlan(nexthop)?;
        self.placement_on(nexthop, bridge, vid)
    }

    /// `(bridge, vid)` when `nexthop`'s device is a [`DevKind::BridgeVlan`].
    pub fn bridge_vlan(&self, nexthop: &IpAddr) -> Option<(&str, u16)> {
        match self.kind_of(self.device_of.get(nexthop)?)? {
            DevKind::BridgeVlan { bridge, vid } => Some((bridge.as_str(), *vid)),
            _ => None,
        }
    }

    /// Every known nexthop on a `BridgeVlan` device, with that device.
    pub fn bridge_nexthops(&self) -> Vec<(IpAddr, String)> {
        self.device_of
            .iter()
            .filter(|(nh, _)| self.bridge_vlan(nh).is_some())
            .map(|(nh, dev)| (*nh, dev.clone()))
            .collect()
    }

    /// Forget every learned nexthop→device pair, keeping the members and
    /// VLAN policy.
    ///
    /// Called before repopulating from an authoritative snapshot. Without
    /// it the map is insert-only, so a nexthop the source has stopped
    /// reporting keeps its last known device forever — and a route still
    /// naming that nexthop resolves as *reachable* through a stale
    /// interface instead of being classified unresolvable. Traffic then
    /// keeps pointing at a neighbour that is gone, and readback
    /// verification cannot catch it: verification checks that a route
    /// exists on an interface we own, deliberately not that its nexthop
    /// is still the one we intended.
    ///
    /// Placements survive: they describe where a MAC was last seen, not
    /// whether the source still reports the neighbour, and a resync that
    /// re-learns it re-reads the FDB anyway.
    pub fn forget_devices(&mut self) {
        self.device_of.clear();
    }

    /// Forget one nexthop's device, for a live loss between resyncs.
    ///
    /// The incremental half of [`Self::forget_devices`], and it exists
    /// for exactly the failure that one describes: without it the delta
    /// path is insert-only, so a nexthop the source reports as lost keeps
    /// its last known device until the next full resync, and routes
    /// naming it resolve as reachable through a stale interface rather
    /// than being classified unresolvable. A lost neighbour's placement
    /// goes with it.
    pub fn forget_device(&mut self, nexthop: &IpAddr) {
        self.device_of.remove(nexthop);
        self.placed.remove(nexthop);
    }

    /// Resolve one nexthop, or `None` if its device is excluded or, for
    /// a bridge neighbour, not yet placed behind a member.
    pub fn resolve(&self, nexthop: &IpAddr) -> Option<NexthopTarget> {
        let dev = self.device_of.get(nexthop)?;
        self.target(dev, self.placement(nexthop))
    }

    /// The same mapping policy for a device and candidate placement this
    /// map has not been told about yet.
    ///
    /// Exists so the delta path can ask "where would this nexthop land?"
    /// before committing the nexthop→device pair. Programming the
    /// adjacency has to happen first, and recording the mapping in order
    /// to look the interface up would make every route through the
    /// nexthop installable before VPP had acknowledged anything.
    pub fn target(&self, dev: &str, placed: Option<&str>) -> Option<NexthopTarget> {
        let subif = |port: &str, vlan: u16| {
            (self.is_member(port) && self.port_vlans.get(port).is_some_and(|v| v.contains(&vlan)))
                .then(|| NexthopTarget::Subif {
                    port: port.to_string(),
                    vlan,
                })
        };
        match self.kind_of(dev)? {
            DevKind::Plain => self.is_member(dev).then(|| NexthopTarget::Vf {
                port: dev.to_string(),
            }),
            // A VLAN whose port was never made a member, or never given
            // that vid, is still excluded: the subif has nothing to sit on.
            DevKind::PortVlan { port, vid } => subif(port, *vid),
            // A bridged VLAN with a BVI resolves to it regardless of
            // placement; a neighbour placed on the port's UNTAGGED VLAN
            // goes through the VF. A tagged bridged VLAN with no BVI does
            // not resolve at all — deliberately never to a subif, which
            // would send from the port's MAC instead of the bridge's.
            DevKind::BridgeVlan { bridge, vid } => {
                if self.bvis.get(vid) == Some(bridge) {
                    return Some(NexthopTarget::Bvi { vlan: *vid });
                }
                let port = placed?;
                let bare = self
                    .port_untagged
                    .get(port)
                    .is_some_and(|v| v.contains(vid));
                (bare && self.is_member(port)).then(|| NexthopTarget::Vf {
                    port: port.to_string(),
                })
            }
        }
    }

    /// What `dev` is, treating an unclassified device as
    /// [`DevKind::Plain`]; `None` for a shape VPP cannot reach through.
    pub fn kind(&self, dev: &str) -> Option<&DevKind> {
        self.kind_of(dev)
    }

    fn kind_of(&self, dev: &str) -> Option<&DevKind> {
        const PLAIN: DevKind = DevKind::Plain;
        match self.kinds.get(dev) {
            Some(k) => k.as_ref(),
            None => Some(&PLAIN),
        }
    }

    fn is_member(&self, port: &str) -> bool {
        self.members.iter().any(|m| m == port)
    }

    /// Resolve a whole nexthop set. Returns only the resolvable targets;
    /// an empty result means the route is `Unresolvable`.
    ///
    /// Partial resolution is deliberately *not* a failure: on a
    /// multipath route whose paths exit a mix of member and excluded
    /// devices, installing the member-side paths forwards correctly and
    /// is strictly better than withholding the prefix entirely. The
    /// alternative — all-or-nothing — would black-hole a prefix that had
    /// a perfectly good path available.
    pub fn resolve_all(&self, nexthops: &[IpAddr]) -> Vec<NexthopTarget> {
        nexthops.iter().filter_map(|nh| self.resolve(nh)).collect()
    }

    /// The egress device the neighbour source reported for `nexthop`,
    /// if any.
    pub fn device_of(&self, nexthop: &IpAddr) -> Option<&str> {
        self.device_of.get(nexthop).map(String::as_str)
    }

    /// Whether `nexthop` is still waiting to be heard rather than mapped
    /// wrong: nothing has reported a neighbour for it, or it is a bridge
    /// neighbour the FDB has not placed behind any port yet, or it
    /// resolves now (its routes are on their way back to the drain).
    /// `false` for every reason [`Self::why_unresolved`] gives that is a
    /// mapping the operator must fix — a device that is not a VPP port, a
    /// VLAN not declared, a neighbour placed behind a non-member or on a
    /// tagged VLAN with no BVI — because waiting does not clear those.
    pub fn not_yet_heard(&self, nexthop: &IpAddr) -> bool {
        let Some(dev) = self.device_of.get(nexthop) else {
            return true;
        };
        if self.resolve(nexthop).is_some() {
            return true;
        }
        match self.kind_of(dev) {
            Some(DevKind::BridgeVlan { .. }) => self.placement(nexthop).is_none(),
            _ => false,
        }
    }

    /// Why `nexthop` does not resolve, in the operator's terms — the
    /// reason half of an unresolvable route's name, printed after the
    /// nexthop and its [`Self::device_of`]. Walks the same policy as
    /// [`Self::target`], arm for arm, so the words cannot describe a
    /// different decision from the one that was made. A nexthop that DOES
    /// resolve now (its neighbour arrived after the route was classified)
    /// says so: naming it by a reason that no longer holds would send an
    /// operator after a fault that has cleared.
    pub fn why_unresolved(&self, nexthop: &IpAddr) -> String {
        const NOW: &str = "reachable now; the route is re-programmed with its neighbour";
        let Some(dev) = self.device_of.get(nexthop) else {
            return "no neighbour: the kernel has not resolved it".into();
        };
        match self.kind_of(dev) {
            None => "a bridge shape VPP cannot reach through".into(),
            Some(DevKind::Plain) if self.is_member(dev) => NOW.into(),
            Some(DevKind::Plain) => "not a VPP port".into(),
            Some(DevKind::PortVlan { port, vid }) => {
                if !self.is_member(port) {
                    format!("VLAN {vid} on {port}, which is not a VPP port")
                } else if !self.port_vlans.get(port).is_some_and(|v| v.contains(vid)) {
                    format!("VLAN {vid} is not declared on port {port} (`port … vlans`)")
                } else {
                    NOW.into()
                }
            }
            Some(DevKind::BridgeVlan { bridge, vid }) => {
                if self.bvis.get(vid) == Some(bridge) {
                    return NOW.into();
                }
                match self.placement(nexthop) {
                    None => "bridge neighbour not placed behind a VPP port yet \
                             (`bridge fdb show`)"
                        .into(),
                    Some(port) if !self.is_member(port) => {
                        format!("bridge neighbour behind {port}, which is not a VPP port")
                    }
                    Some(port) if !self.is_untagged(port, *vid) => format!(
                        "bridge neighbour behind {port} on tagged VLAN {vid}, which has no BVI"
                    ),
                    Some(_) => NOW.into(),
                }
            }
        }
    }
}

/// Time between retry rounds. Two service polls, independent of how
/// quickly the sender is draining a full table.
const RETRY_DELAY: Duration = Duration::from_millis(100);

/// The pending map: what the sink still owes VPP.
///
/// Bounded by table size rather than event rate. Not a queue — a second
/// event for the same prefix overwrites the first.
#[derive(Debug, Default)]
pub struct PendingMap {
    ops: BTreeMap<PrefixKey, PendingOp>,
    /// One fixed round of previously refused or deferred operations.
    /// Failures go into `waiting`, never back in front of the remainder
    /// of this round. Both maps are active debt, even during backoff.
    retries: BTreeMap<PrefixKey, PendingOp>,
    waiting: BTreeMap<PrefixKey, PendingOp>,
    retry_at: Option<Instant>,
    interfaces: usize,
    retry_turn: bool,
    /// Ops parked because the table is at its high-water mark.
    ///
    /// Held outside the active maps for a specific reason: the caller
    /// drains until they are empty, so leaving withheld work there
    /// would spin — every pass would re-classify routes that cannot
    /// possibly install yet. Held here rather than dropped for a
    /// stronger one: the ledger records only the prefix and its
    /// `Withheld` state, so the nexthops are the only copy of what the
    /// route should become. Discard them and "retried when headroom
    /// returns" is unimplementable — the route stays missing until an
    /// unrelated source event happens to touch the same prefix.
    withheld: BTreeMap<PrefixKey, PendingOp>,
    /// Released for the next drain, but still waiting in `ops` (e.g.
    /// behind higher-priority work). Count these against the release
    /// budget until taken, or successive drains can spend one slot
    /// repeatedly. Only classification reserves a real ledger slot.
    released: [BTreeSet<PrefixKey>; 2],
    /// IPv6 ops VPP refused, parked out of `ops` ([`Self::reject`]).
    rejected: BTreeMap<PrefixKey, PendingOp>,
    /// Prefixes whose overlapping ops drain before every other
    /// ([`Self::set_priority`]). Empty: key order alone.
    priority: Vec<IpPrefix>,
}

impl PendingMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.ops.len() + self.retries.len() + self.waiting.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Active ops of one family, counted no further than `cap`
    /// ([`family_len_capped`]).
    pub fn family_len_capped(&self, v6: bool, cap: usize) -> usize {
        let mut n = 0;
        for map in [&self.ops, &self.retries, &self.waiting] {
            n += family_len_capped(map, v6, cap - n);
            if n > cap {
                break;
            }
        }
        n
    }

    pub fn withheld_len(&self) -> usize {
        self.withheld.len()
    }

    /// Park an op that capacity refused. A newer intent for the same
    /// prefix in the active map always wins, so parking never
    /// resurrects stale state.
    pub fn withhold(&mut self, prefix: IpPrefix, op: PendingOp) {
        let k = PrefixKey::from(prefix);
        if !self.ops.contains_key(&k) {
            self.withheld.insert(k, op);
        }
    }

    /// Reconcile every parked op on a full resync. Uses the same
    /// don't-clobber-newer-intent rule as [`Self::requeue`].
    ///
    /// Returns how many were released.
    pub fn release_withheld(&mut self) -> usize {
        let n = self.withheld.len();
        for (k, op) in std::mem::take(&mut self.withheld) {
            self.ops.entry(k).or_insert(op);
        }
        n
    }

    /// Fill this family's free slots in drain order. Leave the rest
    /// parked, including the other family even if it sorts first.
    pub fn release_withheld_family(&mut self, v6: bool, slots: usize) -> usize {
        let waiting = &mut self.released[usize::from(v6)];
        let limit = slots.saturating_sub(waiting.len());
        if limit == 0 || self.withheld.is_empty() {
            return 0;
        }
        let before = waiting.len();
        for k in Self::first_keys(&self.withheld, &self.priority, Some(v6), limit) {
            let op = self.withheld.remove(&k).expect("key came from this map");
            if let Entry::Vacant(entry) = self.ops.entry(k) {
                entry.insert(op);
                waiting.insert(k);
            }
        }
        waiting.len() - before
    }

    /// Record an install/replace. Overwrites any pending op for this
    /// prefix, including a pending withdrawal (the newer intent wins).
    pub fn upsert(&mut self, prefix: IpPrefix, nexthops: impl Into<Arc<[IpAddr]>>) {
        let k = PrefixKey::from(prefix);
        // A newer intent supersedes a parked one outright. Otherwise a
        // later release could restore old paths after the new op drains.
        self.withheld.remove(&k);
        self.rejected.remove(&k);
        self.cancel_retry(&k);
        self.ops.insert(
            k,
            PendingOp::Upsert {
                nexthops: nexthops.into(),
            },
        );
    }

    /// Record a withdrawal, overwriting any pending upsert.
    pub fn withdraw(&mut self, prefix: IpPrefix) {
        let k = PrefixKey::from(prefix);
        self.withheld.remove(&k);
        self.released[usize::from(k.family == 6)].remove(&k);
        self.rejected.remove(&k);
        self.cancel_retry(&k);
        self.ops.insert(k, PendingOp::Withdraw);
    }

    /// Park an IPv6 op VPP refused, out of the active map.
    ///
    /// IPv4's refusals stay pending through retry backoff, so a permanent
    /// one keeps the drain from reporting idle and holds first steer back.
    /// IPv6 gates nothing, so the same requeue would make one refused v6
    /// route keep the drain from ever reporting idle, and with it hold
    /// back `SyncComplete`, verify and every IPv4 steer. Parked here it is
    /// counted ([`FamilyCounts::rejected`]) and retried when anything
    /// newer arrives for the prefix — a source update, or the next resync,
    /// which re-queues every route VPP is not recorded holding.
    pub fn reject(&mut self, prefix: IpPrefix, op: PendingOp) {
        self.rejected.insert(prefix.into(), op);
    }

    /// How many refused ops are parked.
    pub fn rejected_len(&self) -> usize {
        self.rejected.len()
    }

    /// Drain the ops overlapping any of `prefixes` first (the inbound-first
    /// steer). Retries still have a budget so a refused priority batch
    /// cannot prevent other routes from getting their first attempt.
    ///
    /// Order only: what is owed, and what each op becomes, is unchanged.
    pub fn set_priority(&mut self, prefixes: Vec<IpPrefix>) {
        self.priority = prefixes;
    }

    /// How many ops are owed, active or parked, for prefixes overlapping
    /// any of `within`.
    pub fn owed_within(&self, within: &[IpPrefix]) -> u64 {
        // One prefix can be owed in more than one map only transiently
        // (an active op over a parked one), so each map is counted alone
        // and the active map wins.
        let mut n = 0u64;
        for map in [&self.ops, &self.retries, &self.waiting] {
            for_each_overlapping(map, within, |_, _| n += 1);
        }
        for parked in [&self.withheld, &self.rejected] {
            for_each_overlapping(parked, within, |k, _| {
                if !self.active(k) {
                    n += 1;
                }
            });
        }
        n
    }

    fn cancel_retry(&mut self, k: &PrefixKey) {
        self.retries.remove(k);
        self.waiting.remove(k);
    }

    fn active(&self, k: &PrefixKey) -> bool {
        self.ops.contains_key(k) || self.retries.contains_key(k) || self.waiting.contains_key(k)
    }

    /// Keep the original intent for reclassification. The first failure
    /// starts the timer. Later failures cannot keep pushing it out.
    pub(crate) fn retry_later(&mut self, prefix: IpPrefix, op: PendingOp) {
        let k = prefix.into();
        if !self.active(&k) {
            if self.waiting.is_empty() {
                self.retry_at = Some(Instant::now() + RETRY_DELAY);
            }
            // A released capacity slot must never resurrect an older
            // intent over this retry.
            self.withheld.remove(&k);
            self.waiting.insert(k, op);
        }
    }

    /// PortIndex only grows between resets. A newly mapped interface can
    /// unblock deferred paths immediately, still within the batch budget.
    pub(crate) fn note_interfaces(&mut self, count: usize) {
        if count > self.interfaces {
            self.retry_at = None;
        }
        self.interfaces = count;
    }

    /// A due retry round shares the batch with fresh work. Keep fresh
    /// selection in drain_batch, including its priority order.
    pub(crate) fn scheduled_batch(
        &mut self,
        max: usize,
        now: Instant,
    ) -> Vec<(IpPrefix, PendingOp)> {
        if self.retries.is_empty()
            && !self.waiting.is_empty()
            && self.retry_at.is_none_or(|at| now >= at)
        {
            self.retries = std::mem::take(&mut self.waiting);
        }
        if self.retries.is_empty() {
            return self.drain_batch(max);
        }
        let share = if max == 1 && !self.ops.is_empty() {
            let retry = self.retry_turn;
            self.retry_turn = !self.retry_turn;
            usize::from(retry)
        } else {
            max / 2
        };
        let retry = self
            .retries
            .len()
            .min(share.max(max.saturating_sub(self.ops.len())));
        let fresh = self.ops.len().min(max - retry);
        let mut batch = Vec::with_capacity(fresh + retry);
        // Priority retries go first within their share.
        for p in &self.priority {
            if batch.len() == retry {
                break;
            }
            let keys: Vec<_> = overlapping(&self.retries, *p)
                .take(retry - batch.len())
                .map(|(k, _)| *k)
                .collect();
            for k in keys {
                batch.push((
                    k.into(),
                    self.retries.remove(&k).expect("key came from this map"),
                ));
            }
        }
        // Fresh inbound routes can also take slots from ordinary retries.
        // Count only as far as this batch can reach, deduplicating covers.
        let mut seen = std::collections::HashSet::new();
        let priority = self
            .priority
            .iter()
            .flat_map(|p| overlapping(&self.ops, *p))
            .filter(|(k, _)| seen.insert(**k))
            .take(fresh + retry - batch.len())
            .count();
        batch.extend(self.drain_batch(fresh.max(priority)));
        while batch.len() < fresh + retry {
            let (k, op) = self.retries.pop_first().expect("bounded by retry share");
            batch.push((k.into(), op));
        }
        batch
    }

    /// Take up to `max` fresh ops, removing them from the map: those
    /// overlapping a priority prefix ([`Self::set_priority`]) first, then
    /// the rest in key order. The caller re-queues anything the transport
    /// rejects, so a failed batch is not lost.
    pub fn drain_batch(&mut self, max: usize) -> Vec<(IpPrefix, PendingOp)> {
        Self::first_keys(&self.ops, &self.priority, None, max)
            .into_iter()
            .map(|k| {
                self.released[usize::from(k.family == 6)].remove(&k);
                let op = self.ops.remove(&k).expect("key came from this map");
                (k.into(), op)
            })
            .collect()
    }

    /// The same priority and tie-breaking order for active work and
    /// capacity retries. Seek directly to the requested family.
    fn first_keys(
        map: &BTreeMap<PrefixKey, PendingOp>,
        priority: &[IpPrefix],
        v6: Option<bool>,
        max: usize,
    ) -> Vec<PrefixKey> {
        use std::ops::Bound::{Excluded, Included, Unbounded};

        let mut keys: Vec<PrefixKey> = Vec::new();
        let mut first: std::collections::HashSet<PrefixKey> = std::collections::HashSet::new();
        'priority: for p in priority {
            if v6.is_some_and(|v6| v6 != matches!(p, IpPrefix::V6 { .. })) {
                continue;
            }
            for (k, _) in overlapping(map, *p) {
                if keys.len() >= max {
                    break 'priority;
                }
                if first.insert(*k) {
                    keys.push(*k);
                }
            }
        }
        if keys.len() < max {
            let bounds = match v6 {
                Some(true) => (Included(PrefixKey::FIRST_V6), Unbounded),
                Some(false) => (Unbounded, Excluded(PrefixKey::FIRST_V6)),
                None => (Unbounded, Unbounded),
            };
            let rest = map
                .range(bounds)
                .map(|(k, _)| k)
                .filter(|k| !first.contains(k))
                .copied()
                .take(max - keys.len());
            keys.extend(rest);
        }
        keys
    }

    /// Drop every active op whose prefix fails `keep`.
    ///
    /// Used by the full-table resync to discard ops left over from an
    /// aborted one. Those prefixes live only here — they were never
    /// classified, so `RouteLedger::known_prefixes` cannot see them, and
    /// the resync's withdrawal loop walks the ledger. Without this, a
    /// prefix the source dropped between an aborted resync and the next
    /// one keeps its stale pending upsert and is installed later, even
    /// though the current snapshot does not advertise it.
    ///
    /// Parked (withheld) ops keep their own
    /// lifecycle, and the resync releases them separately.
    pub fn retain(&mut self, keep: impl Fn(&IpPrefix) -> bool) {
        self.retain_keys(|key| keep(&IpPrefix::from(*key)));
    }

    /// Resync already compares PrefixKeys. Keep that representation
    /// across all queues and let the caller reuse its search position.
    pub(crate) fn retain_keys(&mut self, mut keep: impl FnMut(&PrefixKey) -> bool) {
        self.retries.retain(|k, _| keep(k));
        self.waiting.retain(|k, _| keep(k));
        self.ops.retain(|k, _| keep(k));
        for waiting in &mut self.released {
            waiting.retain(|k| self.ops.contains_key(k));
        }
        // Refused ops too: one for a prefix the source has since dropped
        // is owed nothing, and left parked would keep counting.
        self.rejected.retain(|k, _| keep(k));
    }

    /// Re-queue an op the transport could not apply — but only if the
    /// prefix has not been superseded in the meantime. A newer event
    /// that arrived while the batch was in flight is the current intent
    /// and must not be clobbered by the stale retry.
    pub fn requeue(&mut self, prefix: IpPrefix, op: PendingOp) {
        let k = prefix.into();
        if !self.active(&k) {
            self.ops.insert(k, op);
        }
    }

    /// Forget whatever is owed for `prefix`, active or parked.
    ///
    /// For the resync walk's skip of a route VPP is recorded holding
    /// exactly as the source describes it: an op left here from an
    /// aborted resync or an earlier delta is an OLDER intent than the
    /// walk just read, and draining it after the skip would install
    /// yesterday's nexthops over today's.
    pub fn discard(&mut self, prefix: IpPrefix) {
        let k = PrefixKey::from(prefix);
        self.cancel_retry(&k);
        self.ops.remove(&k);
        self.released[usize::from(k.family == 6)].remove(&k);
        self.withheld.remove(&k);
        self.rejected.remove(&k);
    }

    /// Whether anything is owed for `prefix`, active or parked: whether
    /// [`Self::discard`] would change anything.
    pub fn owes(&self, prefix: IpPrefix) -> bool {
        let k = PrefixKey::from(prefix);
        self.active(&k) || self.withheld.contains_key(&k) || self.rejected.contains_key(&k)
    }
}

/// One FIB path as VPP holds it — every attribute of it that decides
/// forwarding, not just where it goes. What a route was installed
/// THROUGH, which is what a restart compares to decide whether re-sending
/// it would change anything, and what verify compares against a seeded
/// ledger.
///
/// Where-it-goes alone was the first version and it was not enough
/// (review finding): another client replacing a route with the same
/// nexthop and interface but a different weight, preference, type, flags
/// or label stack keeps every per-length count and every
/// `(nexthop, interface)` pair, so neither the fingerprint nor a
/// where-only verify would notice, and the resync would skip restoring
/// it. Built only by `fib_sync::path_key` from a wire path — the one
/// decoding the drainer, the resync and verify share — which also
/// normalizes the defaults VPP echoes differently from what was sent.
///
/// Deliberately NOT here: `table_id` (the lookup table of a recursive or
/// deag path), `rpf_id` (multicast), and the `via_label` / `obj_id` /
/// `classify_table_index` members of the nexthop union — none is
/// consulted for the NORMAL attached-nexthop paths this module installs,
/// and a path that became one of the kinds that does consult them has
/// changed `kind`, which is compared.
///
/// Interned with the rest of its set (see [`PathSets`]), so the wider key
/// costs per distinct path set, not per route: the ledger still holds a
/// 4-byte id a route.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathKey {
    pub nexthop: IpAddr,
    pub sw_if_index: u32,
    /// Normalized: VPP installs a weight of 0 as 1.
    pub weight: u8,
    pub preference: u8,
    /// `FIB_API_PATH_TYPE_*`.
    pub kind: u32,
    /// `FIB_API_PATH_FLAG_*`.
    pub flags: u32,
    /// `FIB_API_PATH_NH_PROTO_*`.
    pub proto: u32,
    /// The MPLS label stack as `(label, ttl, exp, is_uniform)` — only the
    /// `n_labels` entries that exist, never the zero padding behind them.
    pub labels: Vec<(u32, u8, u8, u8)>,
}

/// An interned path set. See [`RouteLedger::intern_paths`].
pub type PathSetId = u32;

/// Sentinel for "the paths VPP holds for this prefix are not known" — a
/// prefix ambiguous in a FIB dump, or one whose live version predates
/// the tracking. Never skipped by a resync and never path-verified.
const UNKNOWN_PATHS: PathSetId = PathSetId::MAX;

/// Distinct path sets, interned.
///
/// A full table is ~1.1M prefixes over a few dozen nexthops, so storing
/// each route's paths inline would be a `Vec` per route — the memory the
/// ledger has always refused to spend (see `verify`'s module docs). Sets
/// are shared instead, and the ledger holds a 4-byte id per route.
///
/// Never shrinks within a process: a set some route stopped using stays
/// interned. The population is bounded by the distinct nexthop
/// combinations the feed has produced, and the whole table is rebuilt
/// with the ledger when the process it describes dies.
#[derive(Debug, Default)]
struct PathSets {
    // Both directions share the paths, including any label stacks.
    sets: Vec<Arc<[PathKey]>>,
    index: std::collections::HashMap<Arc<[PathKey]>, PathSetId>,
}

impl PathSets {
    fn intern(&mut self, paths: &[PathKey]) -> PathSetId {
        if let Some(id) = self.index.get(paths) {
            return *id;
        }
        let id = self.sets.len() as PathSetId;
        // `UNKNOWN_PATHS` is the one id that must never be issued. Four
        // billion distinct nexthop combinations is not a table, it is a
        // bug upstream — and the safe answer to it is "unknown", which
        // costs a re-send, never a skip.
        if id == UNKNOWN_PATHS {
            return UNKNOWN_PATHS;
        }
        let set: Arc<[PathKey]> = paths.into();
        self.sets.push(Arc::clone(&set));
        self.index.insert(set, id);
        id
    }

    fn find(&self, paths: &[PathKey]) -> Option<PathSetId> {
        self.index.get(paths).copied()
    }

    fn get(&self, id: PathSetId) -> Option<&[PathKey]> {
        self.sets.get(id as usize).map(|b| &b[..])
    }
}

/// Put a path set in the one order every comparison uses. VPP keeps a
/// route's paths as a set, so two installs of the same paths in a
/// different order are the same route and must intern as one.
pub fn canonical_paths(mut paths: Vec<PathKey>) -> Vec<PathKey> {
    paths.sort_unstable();
    paths.dedup();
    paths
}

/// One ledger entry: the route's state and, while VPP holds a live
/// version of it, the paths that version was installed through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slot {
    state: RouteState,
    /// [`UNKNOWN_PATHS`] unless VPP was OBSERVED to hold this prefix
    /// through a known path set — its acknowledgement of our own write,
    /// a complete readback, or the previous process's record. Kept across an
    /// in-flight replacement (the old version is still what forwards)
    /// and cleared if its reply is lost or nothing live remains.
    via: PathSetId,
}

impl Slot {
    fn installed_via(self) -> Option<PathSetId> {
        (self.state == RouteState::Installed && self.via != UNKNOWN_PATHS).then_some(self.via)
    }

    fn installed(via: Option<PathSetId>) -> Self {
        Self {
            state: RouteState::Installed,
            via: via.unwrap_or(UNKNOWN_PATHS),
        }
    }
}

/// A subset of the ledger by state ([`RouteLedger::subset_counts`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SubsetCounts {
    pub installed: u64,
    pub installing: u64,
    pub withheld: u64,
    pub unresolvable: u64,
}

/// Tracks per-prefix state and decides what each pending op becomes.
///
/// **Two-phase by construction.** [`Self::classify_upsert`] decides and
/// *reserves*, but only [`Self::commit_installed`] may record a route as
/// present in VPP. Nothing else is honest: `PendingMap` exists precisely
/// because the transport can reject an op, and a ledger that marked
/// routes installed at classification time would report a FIB it never
/// confirmed, feed unconfirmed prefixes to readback verification, and
/// hold capacity slots for routes VPP never accepted — so one
/// path-specific rejection loop could leave VPP nearly empty while
/// unrelated valid routes were withheld for lack of headroom.
///
/// Counters are maintained incrementally. Recomputing them per
/// classification made a full-table load quadratic.
#[derive(Debug)]
pub struct RouteLedger {
    state: BTreeMap<PrefixKey, Slot>,
    /// IPv4's totals (the top-level fields; `v6` stays `None` here).
    counts: SinkCounts,
    /// IPv6's, kept apart for the same reason [`SinkCounts`] reports them
    /// apart, and so each family's pool is judged against its own
    /// occupancy ([`Capacity`]).
    v6: FamilyCounts,
    capacity: Capacity,
    paths: PathSets,
    /// How many IPv4 prefixes are recorded holding each path set — so
    /// the IPv4 link gate can ask which next hops IPv4 routes actually
    /// use ([`Self::v4_nexthops`]) without walking a million routes.
    v4_via_refs: std::collections::HashMap<PathSetId, u64>,
    /// The next hops each `Unresolvable` prefix was classified through,
    /// per family (`[v4, v6]`), so health can NAME what the count
    /// counts ([`Self::unresolvable_detail`]). The slot itself keeps
    /// only a path-set id, and an unresolvable route has no paths, so
    /// without this the count had no way back to a prefix: an operator
    /// saw `unresolvable=1` and went spelunking through `vppctl` and
    /// the fast-path dump to guess which.
    ///
    /// Bounded at [`UNRESOLVABLE_DETAIL_CAP`] per family, because the
    /// single-member bisection configs hold the whole table
    /// unresolvable by design and a second copy of a million routes'
    /// next hops would buy nothing a handful of names does not. Past
    /// the cap the count stays exact and the names are a subset.
    /// Entries leave the moment their prefix leaves `Unresolvable`
    /// ([`Self::update_slot`]), so a name is never older than the state
    /// it explains.
    unresolvable_nh: [BTreeMap<PrefixKey, Vec<IpAddr>>; 2],
    /// The unresolvable IPv4 routes whose every next hop is on an
    /// exchange LAN ([`IxIndex`]). Uncapped, unlike the detail above:
    /// what decides whether a route may wait aside cannot be a sample.
    /// A route filed here is NOT in the detail too, so thousands of
    /// waiting routes cannot fill the capped pool before a route that
    /// blocks arrives and leave it unnamed; the engine names the ones
    /// here that block from this index.
    ix: IxIndex,
}

/// The unresolvable IPv4 routes whose every next hop lies inside an
/// exchange LAN — the v4 `prefix` ranges of neigh-snoop's `ix-mode`
/// bridges — with the next hops each was classified through, so the
/// engine can tell which of them wait only on members it has not heard
/// from yet ([`crate::engine::ConvergenceEngine::ix_waiting`]) without
/// walking a million-route table.
///
/// Keyed by address alone, never by why the route is unresolvable: the
/// reason belongs to the next hop's current state, which the engine reads
/// live. Entries come and go with the route's `Unresolvable` state, as the
/// detail does ([`RouteLedger::update_slot`]). A route server's table at
/// a large exchange is tens of thousands of routes, which is what bounds
/// this.
#[derive(Debug, Default)]
pub struct IxIndex {
    nets: Vec<packetframe_common::config::Ipv4Prefix>,
    routes: BTreeMap<PrefixKey, Vec<IpAddr>>,
    /// How many indexed routes name each next hop.
    via: BTreeMap<IpAddr, u64>,
}

impl IxIndex {
    /// Whether every one of `nexthops` lies on an exchange LAN (and there
    /// is at least one).
    fn all_on_ix(&self, nexthops: &[IpAddr]) -> bool {
        !nexthops.is_empty()
            && nexthops.iter().all(|nh| match nh {
                IpAddr::V4(a) => self.nets.iter().any(|n| v4_net_contains(n, *a)),
                IpAddr::V6(_) => false,
            })
    }

    fn insert(&mut self, key: PrefixKey, nexthops: &[IpAddr]) {
        self.remove(&key);
        for nh in nexthops {
            *self.via.entry(*nh).or_default() += 1;
        }
        self.routes.insert(key, nexthops.to_vec());
    }

    fn remove(&mut self, key: &PrefixKey) {
        let Some(old) = self.routes.remove(key) else {
            return;
        };
        for nh in old {
            if let Some(n) = self.via.get_mut(&nh) {
                *n -= 1;
                if *n == 0 {
                    self.via.remove(&nh);
                }
            }
        }
    }
}

/// Whether `net` holds `a`.
fn v4_net_contains(net: &packetframe_common::config::Ipv4Prefix, a: std::net::Ipv4Addr) -> bool {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(net.prefix_len))
        .unwrap_or(0);
    u32::from(a) & mask == u32::from(net.addr) & mask
}

/// How many unresolvable prefixes per family the ledger remembers the
/// next hops of. See [`RouteLedger::unresolvable_nh`].
pub const UNRESOLVABLE_DETAIL_CAP: usize = 4096;

impl RouteLedger {
    pub fn new(capacity: Capacity) -> Self {
        Self {
            state: BTreeMap::new(),
            counts: SinkCounts::default(),
            v6: FamilyCounts::default(),
            capacity,
            paths: PathSets::default(),
            v4_via_refs: std::collections::HashMap::new(),
            unresolvable_nh: [BTreeMap::new(), BTreeMap::new()],
            ix: IxIndex::default(),
        }
    }

    /// The exchange LANs [`IxIndex`] files routes under: the v4 `prefix`
    /// ranges of neigh-snoop's `ix-mode` bridges. Returns whether they
    /// changed.
    ///
    /// A change re-files every unresolvable IPv4 route the ledger holds
    /// next hops for, both ways: one whose range was removed goes back to
    /// the detail (under its cap), and so blocks again at once; one a new
    /// range covers moves into the index. A route past the detail's cap
    /// was never noted with its next hops, so a range added under it
    /// files it only when it is next classified — until then it blocks,
    /// the safe direction.
    pub fn set_ix_nets(&mut self, nets: Vec<packetframe_common::config::Ipv4Prefix>) -> bool {
        if nets == self.ix.nets {
            return false;
        }
        let mut noted: Vec<(PrefixKey, Vec<IpAddr>)> = std::mem::take(&mut self.unresolvable_nh[0])
            .into_iter()
            .collect();
        noted.extend(std::mem::take(&mut self.ix.routes));
        noted.sort_by_key(|(k, _)| *k);
        self.ix = IxIndex {
            nets,
            ..Default::default()
        };
        for (key, nhs) in noted {
            self.file_v4(key, &nhs);
        }
        true
    }

    /// File an unresolvable IPv4 route's next hops: in the exchange index
    /// when every one is on an exchange LAN, otherwise in the detail
    /// under its cap. Never both.
    fn file_v4(&mut self, key: PrefixKey, nexthops: &[IpAddr]) {
        if self.ix.all_on_ix(nexthops) {
            self.unresolvable_nh[0].remove(&key);
            self.ix.insert(key, nexthops);
            return;
        }
        self.ix.remove(&key);
        let held = &mut self.unresolvable_nh[0];
        if let Some(nhs) = held.get_mut(&key) {
            *nhs = nexthops.to_vec();
        } else if held.len() < UNRESOLVABLE_DETAIL_CAP {
            held.insert(key, nexthops.to_vec());
        }
    }

    /// The exchange LANs set by [`Self::set_ix_nets`], for a caller
    /// rebuilding the ledger to carry across.
    pub fn ix_nets(&self) -> Vec<packetframe_common::config::Ipv4Prefix> {
        self.ix.nets.clone()
    }

    /// How many unresolvable IPv4 routes have every next hop on an
    /// exchange LAN ([`IxIndex`]).
    pub fn ix_routes(&self) -> u64 {
        self.ix.routes.len() as u64
    }

    /// Each next hop those routes name, with how many name it, in
    /// address order.
    pub fn ix_nexthops(&self) -> impl Iterator<Item = (IpAddr, u64)> + '_ {
        self.ix.via.iter().map(|(nh, n)| (*nh, *n))
    }

    /// Those routes, in key order, each with its next hops.
    pub fn ix_entries(&self) -> impl Iterator<Item = (IpPrefix, &[IpAddr])> + '_ {
        self.ix
            .routes
            .iter()
            .map(|(k, nhs)| ((*k).into(), nhs.as_slice()))
    }

    /// One prefix's next hops, if it is one of those routes.
    pub fn ix_nexthops_of(&self, prefix: IpPrefix) -> Option<&[IpAddr]> {
        self.ix
            .routes
            .get(&PrefixKey::from(prefix))
            .map(Vec::as_slice)
    }

    /// Remember the next hops an `Unresolvable` prefix was classified
    /// through, for [`Self::unresolvable_detail`]. A no-op unless the
    /// prefix IS unresolvable right now — the caller names what it just
    /// classified, and a stale call cannot resurrect a name. Updates an
    /// entry already held; adds one only under the per-family cap.
    pub fn note_unresolvable(&mut self, prefix: IpPrefix, nexthops: &[IpAddr]) {
        let key = PrefixKey::from(prefix);
        if self.state.get(&key).map(|s| s.state)
            != Some(RouteState::NotInstalled(NotInstalled::Unresolvable))
        {
            return;
        }
        if key.family == 4 {
            self.file_v4(key, nexthops);
            return;
        }
        let held = &mut self.unresolvable_nh[1];
        if let Some(nhs) = held.get_mut(&key) {
            *nhs = nexthops.to_vec();
        } else if held.len() < UNRESOLVABLE_DETAIL_CAP {
            held.insert(key, nexthops.to_vec());
        }
    }

    /// Up to `n` unresolvable prefixes of one family (`v6`, or v4), in
    /// key order, each with the next hops it was classified through —
    /// for IPv4, never one filed in the exchange index
    /// ([`Self::ix_entries`] has those).
    /// Fewer than the family's count when the cap overflowed or a
    /// prefix was classified without its next hops being noted; the
    /// caller reports the difference as "+K more" from the exact count.
    pub fn unresolvable_detail(&self, v6: bool, n: usize) -> Vec<(IpPrefix, Vec<IpAddr>)> {
        self.unresolvable_nh[usize::from(v6)]
            .iter()
            .take(n)
            .map(|(k, nhs)| ((*k).into(), nhs.clone()))
            .collect()
    }

    /// The next hops one unresolvable prefix was classified through, if
    /// they were noted ([`Self::note_unresolvable`]).
    pub fn unresolvable_nexthops(&self, prefix: IpPrefix) -> Option<&[IpAddr]> {
        let key = PrefixKey::from(prefix);
        self.unresolvable_nh[usize::from(key.family == 6)]
            .get(&key)
            .or_else(|| self.ix.routes.get(&key))
            .map(Vec::as_slice)
    }

    pub fn state_of(&self, prefix: IpPrefix) -> Option<RouteState> {
        self.state.get(&prefix.into()).map(|s| s.state)
    }

    /// Intern a canonical path set (see [`canonical_paths`]).
    pub fn intern_paths(&mut self, paths: &[PathKey]) -> PathSetId {
        self.paths.intern(paths)
    }

    /// The id of an already-interned path set, without interning it.
    pub fn find_paths(&self, paths: &[PathKey]) -> Option<PathSetId> {
        self.paths.find(paths)
    }

    /// The paths a set id stands for.
    pub fn paths_of(&self, id: PathSetId) -> Option<&[PathKey]> {
        self.paths.get(id)
    }

    /// The paths VPP is recorded holding for an INSTALLED prefix, if
    /// they are known. `None` for anything not `Installed`, and for an
    /// installed prefix whose paths are uncertain (e.g. a mixed dump
    /// row) — the caller must then assume nothing about them.
    pub fn installed_via(&self, prefix: IpPrefix) -> Option<PathSetId> {
        self.state.get(&prefix.into())?.installed_via()
    }

    /// Both facts a resync needs, from a single lookup even on a replacement.
    pub(crate) fn resync_row(&self, key: PrefixKey) -> Option<(RouteState, Option<PathSetId>)> {
        self.state.get(&key).map(|s| (s.state, s.installed_via()))
    }

    /// The same facts in ledger order, starting at or above `from`.
    pub(crate) fn resync_rows(
        &self,
        from: PrefixKey,
    ) -> impl Iterator<Item = (PrefixKey, RouteState, Option<PathSetId>)> + '_ {
        self.state
            .range(from..)
            .map(|(&k, s)| (k, s.state, s.installed_via()))
    }

    /// Every `Installed` prefix with the path set VPP is recorded
    /// holding it through (`None` = unknown), in key order.
    pub fn installed_entries(&self) -> impl Iterator<Item = (IpPrefix, Option<PathSetId>)> + '_ {
        self.state
            .iter()
            .filter(|(_, s)| s.state == RouteState::Installed)
            .map(|(k, s)| ((*k).into(), (s.via != UNKNOWN_PATHS).then_some(s.via)))
    }

    /// IPv4's totals, O(1) — see the type docs. `v6` is `None`: the
    /// ledger does not know whether the family is carried, so the engine
    /// fills it in from [`Self::v6_counts`].
    pub fn counts(&self) -> SinkCounts {
        self.counts
    }

    /// IPv6's totals, O(1).
    pub fn v6_counts(&self) -> FamilyCounts {
        self.v6
    }

    /// The capacity policy this ledger enforces.
    ///
    /// Exposed so a caller rebuilding the ledger — on restart, when the
    /// old VPP's FIB is gone and every recorded install is void — can
    /// carry the policy across. Capacity is derived from the measured
    /// heap gauge, not from the process that happened to be running, so
    /// losing it on restart would rebuild an unbounded ledger and
    /// install straight past the high-water mark.
    pub fn capacity(&self) -> Capacity {
        self.capacity
    }

    fn tally(
        counts: &mut SinkCounts,
        v6: &mut FamilyCounts,
        key: &PrefixKey,
        st: RouteState,
        add: bool,
    ) {
        let slot = match (key.family == 6, st) {
            (false, RouteState::Installed) => &mut counts.installed,
            (false, RouteState::Installing { .. }) => &mut counts.installing,
            (false, RouteState::NotInstalled(NotInstalled::Withheld)) => &mut counts.withheld,
            (false, RouteState::NotInstalled(NotInstalled::Unresolvable)) => {
                &mut counts.unresolvable
            }
            (true, RouteState::Installed) => &mut v6.installed,
            (true, RouteState::Installing { .. }) => &mut v6.installing,
            (true, RouteState::NotInstalled(NotInstalled::Withheld)) => &mut v6.withheld,
            (true, RouteState::NotInstalled(NotInstalled::Unresolvable)) => &mut v6.unresolvable,
        };
        // Only ever decrements a state just read out of the map, so it
        // cannot underflow; debug_assert makes a future refactor that
        // breaks that pairing fail loudly instead of wrapping.
        if add {
            *slot += 1;
        } else {
            debug_assert!(*slot > 0, "counter underflow for {st:?}");
            *slot -= 1;
        }
    }

    /// Decide and apply one transition in a single tree descent. Returning
    /// the old slot leaves it untouched. Returning `None` removes it.
    fn update_slot(
        &mut self,
        key: PrefixKey,
        change: impl FnOnce(Option<Slot>) -> Option<Slot>,
    ) -> Option<Slot> {
        let (old, new) = match self.state.entry(key) {
            Entry::Vacant(e) => {
                let new = change(None)?;
                e.insert(new);
                (None, Some(new))
            }
            Entry::Occupied(mut e) => {
                let old = *e.get();
                let new = change(Some(old));
                if new == Some(old) {
                    return new;
                }
                if let Some(slot) = new {
                    e.insert(slot);
                } else {
                    e.remove();
                }
                (Some(old), new)
            }
        };

        if let Some(old) = old {
            Self::tally(&mut self.counts, &mut self.v6, &key, old.state, false);
            // Only unresolvable routes can have detail. Reclassifying
            // one as unresolvable again returned the same slot above.
            if old.state == RouteState::NotInstalled(NotInstalled::Unresolvable) {
                self.unresolvable_nh[usize::from(key.family == 6)].remove(&key);
                self.ix.remove(&key);
            }
        }
        if let Some(new) = new {
            Self::tally(&mut self.counts, &mut self.v6, &key, new.state, true);
        }
        // A replacement keeps the old forwarding paths until its reply.
        let before = old.map_or(UNKNOWN_PATHS, |s| s.via);
        let after = new.map_or(UNKNOWN_PATHS, |s| s.via);
        if before != after {
            self.via_ref(&key, before, false);
            self.via_ref(&key, after, true);
        }
        new
    }

    /// Keep [`Self::v4_via_refs`] in step with one v4 slot's recorded
    /// paths. A known path set is recorded only while VPP holds a live
    /// version (see [`Slot::via`]), so counting known ids counts live routes.
    fn via_ref(&mut self, key: &PrefixKey, via: PathSetId, add: bool) {
        if key.family != 4 || via == UNKNOWN_PATHS {
            return;
        }
        if add {
            *self.v4_via_refs.entry(via).or_default() += 1;
        } else if let Some(n) = self.v4_via_refs.get_mut(&via) {
            *n -= 1;
            if *n == 0 {
                self.v4_via_refs.remove(&via);
            }
        }
    }

    /// Every next hop an IPv4 route is recorded installed through. Routes
    /// whose paths were never observed (a dump adoption not yet re-sent)
    /// contribute nothing; see the link gate for why that is safe.
    pub fn v4_nexthops(&self) -> std::collections::HashSet<IpAddr> {
        self.v4_via_refs
            .keys()
            .filter_map(|id| self.paths.get(*id))
            .flatten()
            .map(|p| p.nexthop)
            .collect()
    }

    /// Capacity slots in use in one family's pool: installed plus
    /// in-flight. Counting in-flight routes is what stops a single
    /// drained batch from oversubscribing the table before any of it is
    /// acknowledged.
    fn occupied(&self, v6: bool) -> u64 {
        if v6 {
            self.v6.installed + self.v6.installing
        } else {
            self.counts.installed + self.counts.installing
        }
    }

    /// Free slots after reservations. An adopted table can already be
    /// above the configured mark.
    pub fn headroom(&self, v6: bool) -> u64 {
        let mark = if v6 {
            self.capacity.high_water_v6()
        } else {
            self.capacity.high_water()
        };
        mark.saturating_sub(self.occupied(v6))
    }

    /// Whether a new install in this family can reserve a slot.
    pub fn has_headroom(&self, v6: bool) -> bool {
        self.headroom(v6) > 0
    }

    /// Decide the outcome of an upsert and reserve a slot for it.
    ///
    /// Resolution is checked *before* capacity: a route with no
    /// VPP-reachable nexthop is unresolvable whether or not there is
    /// headroom, and calling it `Withheld` would make it retry forever
    /// on every capacity change.
    ///
    /// A resolvable route lands in [`RouteState::Installing`]; the
    /// caller must follow the transport's answer with
    /// [`Self::commit_installed`] or [`Self::fail_install`].
    pub fn classify_upsert(
        &mut self,
        prefix: IpPrefix,
        nexthops: &[IpAddr],
        map: &NexthopMap,
    ) -> (RouteState, Vec<NexthopTarget>) {
        let targets = map.resolve_all(nexthops);
        let st = self.classify_resolved(prefix, targets.len());
        (st, targets)
    }

    /// Same decision, for a caller that has already resolved the
    /// nexthops.
    ///
    /// The drainer resolves once and needs the addresses alongside the
    /// targets to encode FIB paths; making it re-resolve through
    /// [`Self::classify_upsert`] would run the mapping policy twice per
    /// route — a million times over on a full-table load — and risk
    /// the two answers diverging if the map changed in between.
    pub fn classify_resolved(&mut self, prefix: IpPrefix, n_resolved: usize) -> RouteState {
        let key = PrefixKey::from(prefix);
        let room = self.has_headroom(key.family == 6);
        self.update_slot(key, |old| {
            // Resolve before capacity. An existing reservation or live
            // route keeps its slot even at or above the family mark.
            let state = match old {
                _ if n_resolved == 0 => RouteState::NotInstalled(NotInstalled::Unresolvable),
                Some(slot) if slot.state == RouteState::Installed => {
                    return Some(Slot {
                        state: RouteState::Installing { replacing: true },
                        via: slot.via,
                    });
                }
                Some(slot) if matches!(slot.state, RouteState::Installing { .. }) => return old,
                _ if room => RouteState::Installing { replacing: false },
                _ => RouteState::NotInstalled(NotInstalled::Withheld),
            };
            Some(Slot {
                state,
                via: UNKNOWN_PATHS,
            })
        })
        .expect("classification always records a slot")
        .state
    }

    /// Record a prefix VPP is **observed** to already hold, with no
    /// reliable path information.
    ///
    /// For adoption, and only for adoption: the ledger starts empty
    /// while a surviving VPP's FIB does not, so without this the resync
    /// diff — which derives withdrawals from what the ledger knows —
    /// cannot see a prefix that was withdrawn while packetframe was
    /// down, and it stays installed where a stale more-specific keeps
    /// overriding the live table.
    ///
    /// `Installed` is honest here rather than optimistic: the caller
    /// read it out of VPP with `ip_route_dump`. That is a stronger
    /// observation than the one `commit_installed` acts on, which is an
    /// acknowledgement of our own write.
    ///
    /// Refuses to overwrite a prefix the ledger already tracks — a
    /// readback must not stomp an in-flight `Installing`, and a
    /// non-empty ledger means this is not an adoption.
    pub fn adopt_installed(&mut self, prefix: IpPrefix) {
        self.adopt_recorded(prefix, None);
    }

    /// Only on the private ledger being built from a dump. Two rows
    /// for one prefix leave its paths uncertain, in either order. Keep
    /// it installed for withdrawals and drop any earlier path reference.
    pub(crate) fn stage_dumped(&mut self, prefix: IpPrefix, paths: Option<&[PathKey]>) {
        let key = PrefixKey::from(prefix);
        // One descent per detail. The staging ledger only ever contains
        // Installed slots, so a duplicate changes no state or count.
        match self.state.entry(key) {
            Entry::Vacant(e) => {
                let via = paths.map_or(UNKNOWN_PATHS, |set| self.paths.intern(set));
                let state = RouteState::Installed;
                e.insert(Slot { state, via });
                Self::tally(&mut self.counts, &mut self.v6, &key, state, true);
                self.via_ref(&key, via, true);
            }
            Entry::Occupied(mut e) => {
                let prior = std::mem::replace(&mut e.get_mut().via, UNKNOWN_PATHS);
                self.via_ref(&key, prior, false);
            }
        }
    }

    /// Record a prefix the previous process's preserved ledger says VPP
    /// holds, through the paths it recorded.
    ///
    /// Adoption only, with the same refusal as [`Self::adopt_installed`].
    /// `Installed` here rests on that record rather than on a readback,
    /// which is why the caller verifies VPP against it — paths included —
    /// before the state counts as verified (see `runtime`'s
    /// preserved-ledger path).
    pub fn adopt_recorded(&mut self, prefix: IpPrefix, via: Option<PathSetId>) {
        let key = PrefixKey::from(prefix);
        self.update_slot(key, |old| old.or(Some(Slot::installed(via))));
    }

    pub fn commit_installed(&mut self, prefix: IpPrefix) {
        self.commit_installed_via(prefix, None);
    }

    /// VPP acknowledged the route, installed through `via` — the path set
    /// the acknowledged request carried. `None` records the paths as
    /// unknown, which only ever costs a later re-send.
    pub fn commit_installed_via(&mut self, prefix: IpPrefix, via: Option<PathSetId>) {
        let key = PrefixKey::from(prefix);
        self.update_slot(key, |old| match old?.state {
            RouteState::Installing { .. } => Some(Slot::installed(via)),
            _ => old,
        });
    }

    /// The transport rejected the route.
    ///
    /// A rejected **replacement** falls back to `Installed`: the prior
    /// version is still live in VPP, so claiming otherwise would drop a
    /// forwarding route out of the verify pool. A rejected **first**
    /// install is forgotten outright, releasing its slot so the headroom
    /// it reserved becomes available to routes that can use it. The
    /// retry intent lives in [`PendingMap`], not here.
    pub fn fail_install(&mut self, prefix: IpPrefix) {
        let key = PrefixKey::from(prefix);
        self.update_slot(key, |old| {
            let slot = old?;
            match slot.state {
                RouteState::Installing { replacing: true } => Some(Slot::installed(Some(slot.via))),
                RouteState::Installing { replacing: false } => None,
                _ => old,
            }
        });
    }

    /// A write lost its acknowledgement: VPP may have applied it before
    /// the connection failed. Keep an existing route in the verify pool,
    /// but forget its old paths so neither a delta nor a resync can skip
    /// the retry based on the last acknowledged version. This includes a
    /// withdrawal, which leaves the slot `Installed` until its reply.
    pub fn unacknowledged(&mut self, prefix: IpPrefix) {
        let key = PrefixKey::from(prefix);
        self.update_slot(key, |old| match old?.state {
            RouteState::Installed | RouteState::Installing { replacing: true } => {
                Some(Slot::installed(None))
            }
            RouteState::Installing { replacing: false } => None,
            _ => old,
        });
    }

    /// Forget a prefix on withdrawal.
    pub fn forget(&mut self, prefix: IpPrefix) {
        self.update_slot(prefix.into(), |_| None);
    }

    /// Prefixes eligible for retry once headroom returns. Excludes
    /// `Unresolvable` — no amount of capacity fixes a mapping — so the
    /// retry set stays proportional to real headroom.
    pub fn withheld_prefixes(&self) -> Vec<IpPrefix> {
        self.state
            .iter()
            .filter(|(_, s)| s.state == RouteState::NotInstalled(NotInstalled::Withheld))
            .map(|(k, _)| (*k).into())
            .collect()
    }

    /// Whether the ledger holds an opinion about any prefix. O(1), where
    /// asking [`Self::known_prefixes`] would materialise the table.
    pub fn is_empty(&self) -> bool {
        self.state.is_empty()
    }

    /// Every prefix the ledger holds an opinion about, in any state.
    ///
    /// The full-table resync needs this to compute **withdrawals**. A
    /// prefix that left the route source while VPP was down, or while
    /// packetframe was, is still installed in VPP's FIB — an add-only
    /// resync would leave it forwarding to a nexthop the source no
    /// longer advertises, which is a black hole that readback
    /// verification cannot see (it samples what the ledger claims, and
    /// the ledger claims that route is fine).
    pub fn known_prefixes(&self) -> Vec<IpPrefix> {
        self.state.keys().map(|k| (*k).into()).collect()
    }

    /// Up to `max` of [`Self::known_prefixes`], in key order, after
    /// `after` (from the first when `None`): a resync walk's withdrawal
    /// half, a slice at a time
    /// ([`crate::engine::ConvergenceEngine::walk_resync_slice`]).
    pub fn known_prefixes_after(&self, after: Option<IpPrefix>, max: usize) -> Vec<IpPrefix> {
        self.known_keys_after(after.map(PrefixKey::from), max)
            .map(IpPrefix::from)
            .collect()
    }

    pub(crate) fn contains_key(&self, key: &PrefixKey) -> bool {
        self.state.contains_key(key)
    }

    /// Walk all states in place, including routes still installing and
    /// those withheld or unresolvable. Only withdrawals need decoding.
    pub(crate) fn known_keys_after(
        &self,
        after: Option<PrefixKey>,
        max: usize,
    ) -> impl Iterator<Item = PrefixKey> + '_ {
        use std::ops::Bound::{Excluded, Unbounded};
        self.state
            .range((after.map_or(Unbounded, Excluded), Unbounded))
            .take(max)
            .map(|(key, _)| *key)
    }

    /// The ledger's routes overlapping any of `within`, by state: what
    /// the inbound-first gate reads (`docs/runbooks/vpp-early-steer-design.md`).
    pub fn subset_counts(&self, within: &[IpPrefix]) -> SubsetCounts {
        let mut c = SubsetCounts::default();
        for_each_overlapping(&self.state, within, |_, slot| match slot.state {
            RouteState::Installed => c.installed += 1,
            RouteState::Installing { .. } => c.installing += 1,
            RouteState::NotInstalled(NotInstalled::Withheld) => c.withheld += 1,
            RouteState::NotInstalled(NotInstalled::Unresolvable) => c.unresolvable += 1,
        });
        c
    }

    /// [`Self::verifiable_prefixes`] overlapping any of `within`: the
    /// inbound-first subset verify's sampling pool.
    pub fn verifiable_within(&self, within: &[IpPrefix]) -> Vec<IpPrefix> {
        let mut out = Vec::new();
        for_each_overlapping(&self.state, within, |k, slot| {
            if slot.state == RouteState::Installed {
                out.push(IpPrefix::from(*k));
            }
        });
        out
    }

    /// Sampling pool for readback verification: only prefixes VPP has
    /// **confirmed**. Withheld and unresolvable prefixes would fail by
    /// design; in-flight ones would race the transport.
    pub fn verifiable_prefixes(&self) -> Vec<IpPrefix> {
        self.state
            .iter()
            .filter(|(_, s)| s.state == RouteState::Installed)
            .map(|(k, _)| (*k).into())
            .collect()
    }

    /// Recompute counts by scanning. Test-only cross-check against the
    /// incrementally maintained figures.
    #[cfg(test)]
    fn counts_by_scan(&self) -> (SinkCounts, FamilyCounts) {
        let mut c = SinkCounts::default();
        let mut v6 = FamilyCounts::default();
        for (k, s) in &self.state {
            Self::tally(&mut c, &mut v6, k, s.state, true);
        }
        (c, v6)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8, len: u8) -> IpPrefix {
        IpPrefix::V4 {
            addr: [a, b, c, d],
            prefix_len: len,
        }
    }

    fn nh(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn member_map() -> NexthopMap {
        let mut m = NexthopMap::new(vec!["eth4".into(), "eth5".into()]);
        m.set_device(nh(192, 0, 2, 1), "eth4");
        m.set_device(nh(192, 0, 2, 2), "eth5");
        m.set_device(nh(192, 0, 2, 9), "eth0"); // excluded (mgmt)
        m
    }

    #[test]
    fn prefix_key_round_trips_both_families() {
        let p4 = v4(10, 0, 0, 0, 8);
        assert_eq!(IpPrefix::from(PrefixKey::from(p4)), p4);
        let p6 = IpPrefix::V6 {
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            prefix_len: 48,
        };
        assert_eq!(IpPrefix::from(PrefixKey::from(p6)), p6);
    }

    #[test]
    fn v4_and_v6_keys_never_collide() {
        // A v6 prefix whose leading bytes match a v4 address must not
        // share a key with it.
        let p4 = v4(0x20, 0x01, 0x0d, 0xb8, 32);
        let mut wide = [0u8; 16];
        wide[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        let p6 = IpPrefix::V6 {
            addr: wide,
            prefix_len: 32,
        };
        assert_ne!(PrefixKey::from(p4), PrefixKey::from(p6));
    }

    /// The overlap set is everything inside the prefix and everything
    /// covering it, and nothing beside it — for both families, and for
    /// covering routes whose network address is before the prefix's.
    #[test]
    fn overlapping_finds_inside_and_covering_and_nothing_beside() {
        let mut m: BTreeMap<PrefixKey, ()> = BTreeMap::new();
        for p in [
            v4(0, 0, 0, 0, 0),         // default: covers
            v4(198, 51, 0, 0, 16),     // covers, network before the /24
            v4(198, 51, 100, 0, 22),   // covers, network equal to the /24's
            v4(198, 51, 100, 0, 24),   // the prefix itself
            v4(198, 51, 100, 128, 25), // inside
            v4(198, 51, 100, 7, 32),   // inside
            v4(198, 51, 101, 0, 24),   // beside
            v4(198, 51, 99, 0, 24),    // beside
            v4(198, 52, 0, 0, 16),     // beside
        ] {
            m.insert(PrefixKey::from(p), ());
        }
        let got: Vec<IpPrefix> = overlapping(&m, v4(198, 51, 100, 0, 24))
            .map(|(k, _)| IpPrefix::from(*k))
            .collect();
        let mut got_sorted = got.clone();
        got_sorted.sort_by_key(|p| PrefixKey::from(*p));
        got_sorted.dedup();
        assert_eq!(got.len(), got_sorted.len(), "no duplicates: {got:?}");
        for want in [
            v4(0, 0, 0, 0, 0),
            v4(198, 51, 0, 0, 16),
            v4(198, 51, 100, 0, 22),
            v4(198, 51, 100, 0, 24),
            v4(198, 51, 100, 128, 25),
            v4(198, 51, 100, 7, 32),
        ] {
            assert!(got.contains(&want), "{want:?} missing from {got:?}");
        }
        assert_eq!(got.len(), 6, "{got:?}");

        let v6 = |b: [u8; 4], len: u8| {
            let mut addr = [0u8; 16];
            addr[..4].copy_from_slice(&b);
            IpPrefix::V6 {
                addr,
                prefix_len: len,
            }
        };
        let mut m6: BTreeMap<PrefixKey, ()> = BTreeMap::new();
        for p in [
            v6([0x20, 0x01, 0x0d, 0xb8], 32),
            v6([0x20, 0x01, 0x0d, 0xb8], 48),
            v6([0x20, 0x01, 0x0d, 0xb9], 32),
            v6([0, 0, 0, 0], 0),
        ] {
            m6.insert(PrefixKey::from(p), ());
        }
        m6.insert(PrefixKey::from(v4(0, 0, 0, 0, 0)), ());
        let got6: Vec<IpPrefix> = overlapping(&m6, v6([0x20, 0x01, 0x0d, 0xb8], 40))
            .map(|(k, _)| IpPrefix::from(*k))
            .collect();
        assert_eq!(got6.len(), 3, "the /32, the /48 inside and ::/0: {got6:?}");
        assert!(!got6.contains(&v4(0, 0, 0, 0, 0)), "never the other family");
    }

    /// The inbound-first order: ops overlapping a priority prefix drain
    /// before everything else, the rest in key order, nothing twice.
    #[test]
    fn priority_prefixes_drain_first() {
        let mut pm = PendingMap::new();
        for p in [
            v4(10, 0, 0, 0, 8),
            v4(10, 1, 0, 0, 16),
            v4(198, 51, 100, 0, 24),
            v4(198, 51, 100, 9, 32),
            v4(0, 0, 0, 0, 0),
            v4(203, 0, 113, 0, 24),
        ] {
            pm.upsert(p, vec![nh(192, 0, 2, 1)]);
        }
        pm.set_priority(vec![v4(198, 51, 100, 0, 24)]);
        assert_eq!(pm.owed_within(&[v4(198, 51, 100, 0, 24)]), 3);
        let first: Vec<IpPrefix> = pm.drain_batch(3).into_iter().map(|(p, _)| p).collect();
        for want in [
            v4(0, 0, 0, 0, 0),
            v4(198, 51, 100, 0, 24),
            v4(198, 51, 100, 9, 32),
        ] {
            assert!(first.contains(&want), "{want:?} not first: {first:?}");
        }
        assert_eq!(pm.owed_within(&[v4(198, 51, 100, 0, 24)]), 0);
        let rest: Vec<IpPrefix> = pm.drain_batch(10).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            rest,
            vec![
                v4(10, 0, 0, 0, 8),
                v4(10, 1, 0, 0, 16),
                v4(203, 0, 113, 0, 24)
            ],
            "the rest in key order"
        );
        assert!(pm.is_empty());

        // A batch smaller than the priority set takes only priority ops.
        let mut pm = PendingMap::new();
        for i in 0..10u8 {
            pm.upsert(v4(198, 51, 100, i, 32), vec![nh(192, 0, 2, 1)]);
            pm.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
        }
        pm.set_priority(vec![v4(198, 51, 100, 0, 24)]);
        let batch = pm.drain_batch(4);
        assert_eq!(batch.len(), 4);
        assert!(batch
            .iter()
            .all(|(p, _)| overlaps_any(*p, &[v4(198, 51, 100, 0, 24)])));
        // Parked ops count as owed.
        pm.withhold(v4(198, 51, 100, 200, 32), PendingOp::Withdraw);
        assert_eq!(pm.owed_within(&[v4(198, 51, 100, 0, 24)]), 7);
    }

    #[test]
    fn subset_counts_and_pool_read_only_the_overlap() {
        let mut l = RouteLedger::new(Capacity::new(100));
        l.adopt_installed(v4(198, 51, 100, 0, 24));
        l.adopt_installed(v4(10, 0, 0, 0, 8));
        l.adopt_installed(v4(0, 0, 0, 0, 0));
        let c = l.subset_counts(&[v4(198, 51, 100, 0, 24)]);
        assert_eq!(c.installed, 2, "the /24 and the default: {c:?}");
        let mut pool = l.verifiable_within(&[v4(198, 51, 100, 0, 24)]);
        pool.sort_by_key(|p| PrefixKey::from(*p));
        assert_eq!(pool, vec![v4(0, 0, 0, 0, 0), v4(198, 51, 100, 0, 24)]);
        // Nested and repeated destinations: the outermost once each.
        assert_eq!(
            outermost(&[
                v4(198, 51, 100, 0, 25),
                v4(198, 51, 100, 0, 24),
                v4(203, 0, 113, 0, 24),
                v4(203, 0, 113, 0, 24),
            ]),
            vec![v4(198, 51, 100, 0, 24), v4(203, 0, 113, 0, 24)]
        );
        // Two sibling destinations share the default: counted once.
        let c = l.subset_counts(&[v4(198, 51, 100, 0, 24), v4(10, 9, 0, 0, 16)]);
        assert_eq!(
            c.installed, 3,
            "the /24, the default, and 10/8 covering 10.9/16"
        );
        // Two overlapping inbound prefixes count a shared route once.
        let c = l.subset_counts(&[v4(198, 51, 100, 0, 24), v4(198, 51, 100, 0, 25)]);
        assert_eq!(c.installed, 2);
    }

    #[test]
    fn churn_on_one_prefix_collapses_to_one_entry() {
        // The whole reason this is a map and not a FIFO: a flapping
        // prefix must not grow the backlog.
        let mut pm = PendingMap::new();
        for i in 0..1000u32 {
            pm.upsert(v4(10, 0, 0, 0, 8), vec![nh(192, 0, 2, (i % 2) as u8 + 1)]);
        }
        assert_eq!(pm.len(), 1);
    }

    #[test]
    fn withdraw_overwrites_pending_upsert_and_vice_versa() {
        let mut pm = PendingMap::new();
        let p = v4(10, 0, 0, 0, 8);
        pm.upsert(p, vec![nh(192, 0, 2, 1)]);
        pm.withdraw(p);
        assert_eq!(pm.drain_batch(10), vec![(p, PendingOp::Withdraw)]);

        pm.withdraw(p);
        pm.upsert(p, vec![nh(192, 0, 2, 1)]);
        assert_eq!(
            pm.drain_batch(10),
            vec![(
                p,
                PendingOp::Upsert {
                    nexthops: Arc::from([nh(192, 0, 2, 1)])
                }
            )]
        );
    }

    #[test]
    fn drain_batch_is_bounded_and_removes_what_it_returns() {
        let mut pm = PendingMap::new();
        for i in 0..10u8 {
            pm.upsert(v4(10, i, 0, 0, 16), vec![nh(192, 0, 2, 1)]);
        }
        assert_eq!(pm.drain_batch(4).len(), 4);
        assert_eq!(pm.len(), 6);
        assert_eq!(pm.drain_batch(100).len(), 6);
        assert!(pm.is_empty());
    }

    #[test]
    fn retries_wait_without_disappearing_and_newer_intents_win() {
        let mut m = PendingMap::new();
        let p = |i| v4(198, 51, 100, i, 32);
        let within = [v4(198, 51, 100, 0, 24)];
        let now = Instant::now();
        for i in 0..6 {
            m.retry_later(p(i), PendingOp::Withdraw);
        }
        let due = m.retry_at.unwrap();
        assert!(m.scheduled_batch(6, now).is_empty());
        assert!(!m.is_empty());
        assert!(m.owes(p(0)));
        assert_eq!(m.owed_within(&within), 6);
        assert_eq!(m.family_len_capped(false, 0), 1);
        assert_eq!(m.family_len_capped(true, 0), 0);

        let via = vec![nh(192, 0, 2, 1)];
        m.upsert(p(0), via.clone());
        m.retry_later(p(0), PendingOp::Withdraw); // stale in-flight reply
        m.discard(p(1));
        m.retain(|k| *k != p(2));
        assert_eq!(m.len(), 4);
        assert_eq!(
            m.scheduled_batch(1, now),
            vec![(
                p(0),
                PendingOp::Upsert {
                    nexthops: via.into()
                }
            )]
        );
        let first = m.scheduled_batch(1, due);
        assert_eq!(first, vec![(p(3), PendingOp::Withdraw)]);
        m.retry_later(p(3), PendingOp::Withdraw);
        m.upsert(p(4), vec![]);
        m.withdraw(p(4));
        assert_eq!(m.family_len_capped(false, 1), 2);
        assert_eq!(m.family_len_capped(false, usize::MAX), 3);
        assert_eq!(m.owed_within(&within), 3);
        m.discard(p(5));
        m.retain(|k| *k != p(3));
        assert_eq!(
            m.scheduled_batch(6, due + RETRY_DELAY),
            vec![(p(4), PendingOp::Withdraw)]
        );
        assert!(m.is_empty());
    }

    #[test]
    fn ordinary_retries_do_not_displace_fresh_inbound_routes() {
        let mut m = PendingMap::new();
        let inbound = v4(198, 51, 100, 0, 24);
        m.set_priority(vec![inbound]);
        for i in 0..4 {
            m.retry_later(v4(10, i, 0, 0, 16), PendingOp::Withdraw);
            m.withdraw(v4(198, 51, 100, i, 32));
        }
        let due = m.retry_at.unwrap();
        let batch = m.scheduled_batch(4, due);
        assert_eq!(batch.len(), 4);
        assert!(batch.iter().all(|(p, _)| overlaps_any(*p, &[inbound])));
        assert_eq!(m.scheduled_batch(4, due).len(), 4);
    }

    #[test]
    fn each_retry_gets_a_turn_despite_repeated_refusal_and_continuous_fresh_work() {
        let mut m = PendingMap::new();
        let p = |i| v4(198, 51, 100, i, 32);
        for i in 0..6 {
            m.retry_later(p(i), PendingOp::Withdraw);
        }
        m.set_priority(vec![p(5), p(10), p(5)]);
        let mut seen = Vec::new();
        for _ in 0..3 {
            for i in 7..=10 {
                m.upsert(p(i), vec![]);
            }
            let batch = m.scheduled_batch(4, m.retry_at.unwrap());
            assert_eq!(batch.len(), 4);
            if seen.is_empty() {
                assert_eq!((batch[0].0, batch[1].0), (p(5), p(10)));
            }
            for (k, op) in batch {
                if op == PendingOp::Withdraw {
                    seen.push(k);
                    m.retry_later(k, op);
                }
            }
        }
        assert_eq!(seen, vec![p(5), p(0), p(1), p(2), p(3), p(4)]);
        assert_eq!(m.owed_within(&[p(5)]), 1);
        let due = m.retry_at.unwrap();
        m.upsert(p(10), vec![]);
        assert_eq!(m.scheduled_batch(1, due)[0].0, p(10));
        m.upsert(p(10), vec![]);
        assert_eq!(m.scheduled_batch(1, due)[0].0, p(5));
    }

    #[test]
    fn requeue_does_not_clobber_a_newer_event() {
        // A batch fails in flight while a fresher event lands for the
        // same prefix. The retry must lose.
        let mut pm = PendingMap::new();
        let p = v4(10, 0, 0, 0, 8);
        pm.upsert(p, vec![nh(192, 0, 2, 1)]);
        let batch = pm.drain_batch(10);
        pm.withdraw(p); // newer intent arrives
        for (prefix, op) in batch {
            pm.requeue(prefix, op);
        }
        assert_eq!(pm.drain_batch(10), vec![(p, PendingOp::Withdraw)]);
    }

    #[test]
    fn nexthop_map_excludes_non_member_devices() {
        let m = member_map();
        assert_eq!(
            m.resolve(&nh(192, 0, 2, 1)),
            Some(NexthopTarget::Vf {
                port: "eth4".into()
            })
        );
        assert_eq!(m.resolve(&nh(192, 0, 2, 9)), None, "mgmt must be excluded");
        assert_eq!(m.resolve(&nh(198, 51, 100, 1)), None, "unknown nexthop");
    }

    #[test]
    fn vlan_nexthop_maps_to_subif_only_when_port_is_a_member() {
        let port_vlan = Some(DevKind::PortVlan {
            port: "eth4".into(),
            vid: 1337,
        });
        let mut m = member_map().with_port_vlans([("eth4".to_string(), vec![1337])]);
        m.set_kind("br1337", port_vlan.clone());
        m.set_device(nh(192, 0, 2, 20), "br1337");
        assert_eq!(
            m.resolve(&nh(192, 0, 2, 20)),
            Some(NexthopTarget::Subif {
                port: "eth4".into(),
                vlan: 1337
            })
        );

        // Same VLAN over a non-member port: the subif has nothing to sit
        // on, so it must be excluded rather than silently invented.
        let mut orphan = NexthopMap::new(vec!["eth5".into()])
            .with_port_vlans([("eth4".to_string(), vec![1337])]);
        orphan.set_kind("br1337", port_vlan.clone());
        orphan.set_device(nh(192, 0, 2, 20), "br1337");
        assert_eq!(orphan.resolve(&nh(192, 0, 2, 20)), None);

        // A member that does not carry the vid has no subif for it.
        let mut undeclared = member_map();
        undeclared.set_kind("br1337", port_vlan);
        undeclared.set_device(nh(192, 0, 2, 20), "br1337");
        assert_eq!(undeclared.resolve(&nh(192, 0, 2, 20)), None);
    }

    /// The trunk case: one bridge VLAN, neighbours behind either port.
    /// With a BVI every one of them resolves to it — placement only
    /// decides the L2FIB entry — and WITHOUT one a tagged bridged VLAN
    /// resolves to nothing at all, never to a port's subif: that path
    /// would send from the port's MAC, which an IX drops or answers by
    /// shutting the port.
    #[test]
    fn bridge_vlan_neighbours_resolve_through_the_bvi_only() {
        let bridge = Some(DevKind::BridgeVlan {
            bridge: "switch0".into(),
            vid: 3998,
        });
        let mut m = member_map().with_port_vlans([
            ("eth4".to_string(), vec![3998]),
            ("eth5".to_string(), vec![3998]),
        ]);
        m.set_kind("br3998", bridge);
        let (a, b, c) = (nh(192, 0, 2, 31), nh(192, 0, 2, 32), nh(192, 0, 2, 33));
        for n in [a, b, c] {
            m.set_device(n, "br3998");
        }
        let at = |port: &str| Placement {
            bridge: "switch0".into(),
            vid: 3998,
            port: port.into(),
        };
        m.place(a, at("eth4"));
        m.place(b, at("eth5"));
        // No BVI: nothing resolves, placed or not — the subifs exist and
        // are deliberately not used.
        for n in [a, b, c] {
            assert_eq!(m.resolve(&n), None, "{n}");
        }
        // A BVI on another bridge reusing the vid is a different L2
        // domain: nothing here resolves to it.
        m.set_bvi(3998, "switch1");
        for n in [a, b, c] {
            assert_eq!(m.resolve(&n), None, "{n}");
        }
        m.set_bvi(3998, "switch0");
        let bvi = Some(NexthopTarget::Bvi { vlan: 3998 });
        assert_eq!(m.resolve(&a), bvi);
        assert_eq!(m.resolve(&b), bvi);
        assert_eq!(m.resolve(&c), bvi, "unplaced still resolves: it floods");
        assert_eq!(m.bridge_nexthops().len(), 3);

        // A move changes the placement, not the target.
        m.place(a, at("eth5"));
        assert_eq!(m.placement(&a), Some("eth5"));
        assert_eq!(m.resolve(&a), bvi);

        // Reappearing on another bridge VLAN, the old trunk does not
        // follow it there.
        m.set_kind(
            "br3999",
            Some(DevKind::BridgeVlan {
                bridge: "switch0".into(),
                vid: 3999,
            }),
        );
        m.set_device(a, "br3999");
        assert_eq!(m.placement(&a), None);
        m.set_device(a, "br3998");

        // A lost neighbour loses its placement.
        m.forget_device(&a);
        assert_eq!(m.placement(&a), None);
    }

    /// A neighbour on the port's untagged VLAN (the PVID, br0 on a UniFi
    /// box) is reached through the VF itself — no subif, no tag.
    #[test]
    fn an_untagged_vlan_resolves_to_the_port_itself() {
        let mut m = member_map();
        m.set_kind(
            "br0",
            Some(DevKind::BridgeVlan {
                bridge: "switch0".into(),
                vid: 1,
            }),
        );
        m.set_port_untagged("eth4", vec![1]);
        let n = nh(192, 0, 2, 50);
        m.set_device(n, "br0");
        m.place(
            n,
            Placement {
                bridge: "switch0".into(),
                vid: 1,
                port: "eth4".into(),
            },
        );
        assert_eq!(
            m.resolve(&n),
            Some(NexthopTarget::Vf {
                port: "eth4".into()
            })
        );
        // Without the untagged fact it is a tagged bridged VLAN: only a
        // BVI reaches it, never the port's subif.
        m.set_port_untagged("eth4", vec![]);
        assert_eq!(m.resolve(&n), None);
        m.add_port_vlans("eth4", &[1]);
        assert_eq!(m.resolve(&n), None, "a subif alone is not enough");
        m.set_bvi(1, "switch0");
        assert_eq!(m.resolve(&n), Some(NexthopTarget::Bvi { vlan: 1 }));
    }

    #[test]
    fn an_unreachable_shape_is_excluded() {
        let mut m = member_map();
        m.set_kind("brwide", None);
        m.set_device(nh(192, 0, 2, 40), "brwide");
        assert_eq!(m.resolve(&nh(192, 0, 2, 40)), None);
    }

    #[test]
    fn multipath_keeps_resolvable_paths_and_drops_excluded_ones() {
        let m = member_map();
        let targets = m.resolve_all(&[nh(192, 0, 2, 1), nh(192, 0, 2, 9), nh(192, 0, 2, 2)]);
        assert_eq!(
            targets,
            vec![
                NexthopTarget::Vf {
                    port: "eth4".into()
                },
                NexthopTarget::Vf {
                    port: "eth5".into()
                }
            ],
            "a usable path must not be discarded because a sibling is excluded"
        );
    }

    #[test]
    fn route_with_no_reachable_nexthop_is_unresolvable_not_withheld() {
        let mut led = RouteLedger::new(Capacity::new(100));
        let (st, targets) =
            led.classify_upsert(v4(10, 0, 0, 0, 8), &[nh(192, 0, 2, 9)], &member_map());
        assert_eq!(st, RouteState::NotInstalled(NotInstalled::Unresolvable));
        assert!(targets.is_empty());
        assert_eq!(led.counts().unresolvable, 1);
        assert_eq!(led.counts().withheld, 0);
        // Not retried on headroom: unresolvable is a mapping problem.
        assert!(led.withheld_prefixes().is_empty());
    }

    /// classify + acknowledge, the ordinary success path.
    fn install(led: &mut RouteLedger, p: IpPrefix, nexthops: &[IpAddr], map: &NexthopMap) {
        led.classify_upsert(p, nexthops, map);
        led.commit_installed(p);
    }

    #[test]
    fn installs_are_withheld_above_the_high_water_mark() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(2));
        for i in 0..4u8 {
            install(&mut led, v4(10, i, 0, 0, 16), &[nh(192, 0, 2, 1)], &map);
        }
        let c = led.counts();
        assert_eq!(c.installed, 2);
        assert_eq!(c.withheld, 2);
        assert_eq!(led.withheld_prefixes().len(), 2);
    }

    #[test]
    fn in_flight_routes_hold_capacity_slots() {
        // A drained batch must not oversubscribe the table before any of
        // it is acknowledged: classification alone consumes headroom.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(2));
        for i in 0..4u8 {
            led.classify_upsert(v4(10, i, 0, 0, 16), &[nh(192, 0, 2, 1)], &map);
        }
        let c = led.counts();
        assert_eq!(c.installing, 2, "only two slots exist");
        assert_eq!(c.installed, 0, "nothing acknowledged yet");
        assert_eq!(c.withheld, 2);
    }

    #[test]
    fn classification_alone_never_reports_installed() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(10));
        let p = v4(10, 0, 0, 0, 8);
        let (st, _) = led.classify_upsert(p, &[nh(192, 0, 2, 1)], &map);
        assert_eq!(st, RouteState::Installing { replacing: false });
        assert_eq!(led.counts().installed, 0);
        assert!(
            led.verifiable_prefixes().is_empty(),
            "in-flight routes must not be verified — that races the transport"
        );

        led.commit_installed(p);
        assert_eq!(led.state_of(p), Some(RouteState::Installed));
        assert_eq!(led.verifiable_prefixes(), vec![p]);
    }

    #[test]
    fn rejected_first_install_releases_its_slot() {
        // Otherwise a persistent path-specific failure would hold
        // capacity hostage and withhold unrelated valid routes.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(1));
        let bad = v4(10, 0, 0, 0, 8);
        let good = v4(10, 1, 0, 0, 16);
        led.classify_upsert(bad, &[nh(192, 0, 2, 1)], &map);
        led.fail_install(bad);
        assert_eq!(led.state_of(bad), None);
        assert_eq!(led.counts(), SinkCounts::default());

        install(&mut led, good, &[nh(192, 0, 2, 1)], &map);
        assert_eq!(led.counts().installed, 1);
    }

    #[test]
    fn rejected_replacement_falls_back_to_the_live_route() {
        // VPP still holds the previous version, so dropping the prefix
        // would take a forwarding route out of the verify pool.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(10));
        let p = v4(10, 0, 0, 0, 8);
        install(&mut led, p, &[nh(192, 0, 2, 1)], &map);

        let (st, _) = led.classify_upsert(p, &[nh(192, 0, 2, 2)], &map);
        assert_eq!(st, RouteState::Installing { replacing: true });
        led.fail_install(p);
        assert_eq!(led.state_of(p), Some(RouteState::Installed));
        assert_eq!(led.counts().installed, 1);
        assert_eq!(led.verifiable_prefixes(), vec![p]);
    }

    #[test]
    fn replacing_an_installed_route_at_the_mark_keeps_it_installed() {
        // Steady-state churn at capacity must not erode the installed
        // set — a route update is not a new allocation.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(1));
        let p = v4(10, 0, 0, 0, 8);
        install(&mut led, p, &[nh(192, 0, 2, 1)], &map);
        install(&mut led, p, &[nh(192, 0, 2, 2)], &map);
        assert_eq!(led.state_of(p), Some(RouteState::Installed));
        assert_eq!(led.counts().installed, 1);
    }

    #[test]
    fn withdrawal_frees_headroom_for_a_withheld_route() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(1));
        let a = v4(10, 0, 0, 0, 8);
        let b = v4(10, 1, 0, 0, 16);
        install(&mut led, a, &[nh(192, 0, 2, 1)], &map);
        install(&mut led, b, &[nh(192, 0, 2, 1)], &map);
        assert_eq!(led.counts().withheld, 1);

        led.forget(a);
        install(&mut led, b, &[nh(192, 0, 2, 1)], &map);
        assert_eq!(led.counts().installed, 1);
        assert_eq!(led.counts().withheld, 0);
    }

    #[test]
    fn any_uninstalled_route_blocks_first_steer() {
        // Steering inherits the fast-path ALLOWLIST, not the installed
        // subset, so a steered packet whose route is missing from VPP is
        // dropped or takes a covering route — and cannot fall back to
        // the eBPF tier, because the hardware already diverted it. That
        // holds for withheld exactly as for unresolvable.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(1));
        install(&mut led, v4(10, 0, 0, 0, 8), &[nh(192, 0, 2, 1)], &map);
        assert!(!led.counts().blocks_first_steer(), "complete table is fine");

        install(&mut led, v4(10, 1, 0, 0, 16), &[nh(192, 0, 2, 1)], &map);
        let c = led.counts();
        assert_eq!(c.withheld, 1);
        assert!(c.blocks_first_steer(), "withheld blackholes those prefixes");
        assert!(c.degraded());

        install(&mut led, v4(10, 2, 0, 0, 16), &[nh(192, 0, 2, 9)], &map);
        assert!(led.counts().blocks_first_steer());
    }

    /// An empty table blocks a first steer: every diverted packet would
    /// be dropped in VPP. And a table that has drained back to empty
    /// blocks again — the retry after `TableEmptied` reads this.
    #[test]
    fn an_empty_table_blocks_first_steer() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(10));
        assert!(led.counts().blocks_first_steer(), "nothing installed");

        let p = v4(10, 0, 0, 0, 8);
        install(&mut led, p, &[nh(192, 0, 2, 1)], &map);
        assert!(!led.counts().blocks_first_steer());

        led.forget(p);
        assert_eq!(led.counts().installed, 0);
        assert!(led.counts().blocks_first_steer(), "drained back to empty");
    }

    #[test]
    fn in_flight_table_blocks_first_steer() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(10));
        let p = v4(10, 0, 0, 0, 8);
        led.classify_upsert(p, &[nh(192, 0, 2, 1)], &map);
        assert!(
            led.counts().blocks_first_steer(),
            "a table still in flight is an incomplete table"
        );
        led.commit_installed(p);
        assert!(!led.counts().blocks_first_steer());
    }

    #[test]
    fn verify_pool_contains_only_confirmed_prefixes() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(2));
        let good = v4(10, 0, 0, 0, 8);
        install(&mut led, good, &[nh(192, 0, 2, 1)], &map);
        led.classify_upsert(v4(10, 3, 0, 0, 16), &[nh(192, 0, 2, 1)], &map); // in flight
        install(&mut led, v4(10, 1, 0, 0, 16), &[nh(192, 0, 2, 1)], &map); // withheld
        install(&mut led, v4(10, 2, 0, 0, 16), &[nh(192, 0, 2, 9)], &map); // unresolvable
        assert_eq!(led.verifiable_prefixes(), vec![good]);
    }

    #[test]
    fn counters_track_a_long_mixed_transition_sequence() {
        // The incremental counters replaced an O(n) rescan per
        // classification. This checks they stay identical to a full
        // scan across every transition the ledger supports — and the
        // 20k loop would crawl if the quadratic recount came back.
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(8_000));
        for i in 0..20_000u32 {
            let p = v4(10, (i >> 8) as u8, (i & 0xff) as u8, 0, 24);
            // Rotate through reachable, unreachable, commit, reject and
            // withdraw so no state is left untouched.
            match i % 5 {
                0 => install(&mut led, p, &[nh(192, 0, 2, 1)], &map),
                1 => install(&mut led, p, &[nh(192, 0, 2, 9)], &map),
                2 => {
                    led.classify_upsert(p, &[nh(192, 0, 2, 1)], &map);
                    led.fail_install(p);
                }
                3 => {
                    install(&mut led, p, &[nh(192, 0, 2, 1)], &map);
                    led.forget(p);
                }
                _ => {
                    led.classify_upsert(p, &[nh(192, 0, 2, 2)], &map);
                }
            }
        }
        assert_eq!(
            (led.counts(), led.v6_counts()),
            led.counts_by_scan(),
            "incremental counters drifted from the ledger contents"
        );
        let c = led.counts();
        assert_eq!(
            c.installed + c.installing + c.withheld + c.unresolvable,
            led.state.len() as u64
        );
    }

    fn pk(d: u8, idx: u32) -> PathKey {
        crate::fib_sync::installed_path_key(nh(192, 0, 2, d), idx)
    }

    /// The paths a route is recorded holding are VPP's acknowledgement,
    /// kept exactly as long as the version they describe is what VPP
    /// forwards — the property the resync skip and the preserved ledger
    /// both stand on.
    #[test]
    fn recorded_paths_follow_what_vpp_acknowledged_and_nothing_else() {
        let mut led = RouteLedger::new(Capacity::new(100));
        let p = v4(10, 0, 0, 0, 24);
        let a = led.intern_paths(&[pk(1, 3)]);
        let b = led.intern_paths(&[pk(2, 3)]);
        assert_eq!(led.intern_paths(&[pk(1, 3)]), a, "interned once");

        led.classify_resolved(p, 1);
        assert_eq!(
            led.installed_via(p),
            None,
            "nothing is recorded before the ack"
        );
        led.commit_installed_via(p, Some(a));
        assert_eq!(led.installed_via(p), Some(a));

        // A replacement in flight, then refused: the old version is still
        // what VPP forwards, so its paths come back with it.
        led.classify_resolved(p, 1);
        led.fail_install(p);
        assert_eq!(led.installed_via(p), Some(a));

        // Accepted: the new paths.
        led.classify_resolved(p, 1);
        led.commit_installed_via(p, Some(b));
        assert_eq!(led.installed_via(p), Some(b));

        // A hole — the derived withdrawal VPP acknowledged — holds nothing.
        led.classify_resolved(p, 0);
        assert_eq!(led.installed_via(p), None);
        // Re-installed without known paths: unknown, never the stale set.
        led.classify_resolved(p, 1);
        led.commit_installed(p);
        assert_eq!(led.installed_via(p), None);

        // A prefix-only adoption and one with recorded paths.
        let dumped = v4(10, 0, 1, 0, 24);
        let kept = v4(10, 0, 2, 0, 24);
        led.adopt_installed(dumped);
        led.adopt_recorded(kept, Some(a));
        assert_eq!(led.installed_via(dumped), None);
        assert_eq!(led.installed_via(kept), Some(a));
        let entries: Vec<_> = led.installed_entries().collect();
        assert_eq!(entries, vec![(p, None), (dumped, None), (kept, Some(a))]);
        assert_eq!(led.paths_of(a), Some(&[pk(1, 3)][..]));
    }

    #[test]
    fn repeated_classification_and_late_replies_preserve_live_references() {
        let mut led = RouteLedger::new(Capacity::per_family(2, 1));
        let a = led.intern_paths(&[pk(1, 3)]);
        let b = led.intern_paths(&[pk(2, 3)]);
        let p = v4(10, 0, 0, 0, 24);
        let q = v4(10, 0, 1, 0, 24);
        let first = RouteState::Installing { replacing: false };
        let replace = RouteState::Installing { replacing: true };

        led.adopt_recorded(p, Some(a));
        led.adopt_recorded(v6p(0), Some(a));
        assert_eq!(led.classify_resolved(q, 1), first);
        assert_eq!(led.headroom(false), 0);
        assert_eq!(led.classify_resolved(q, 1), first);
        led.adopt_recorded(q, Some(b));
        assert_eq!(led.state_of(q), Some(first));
        led.commit_installed_via(q, Some(a));
        assert_eq!(led.v4_via_refs, [(a, 2)].into());

        for _ in 0..2 {
            assert_eq!(led.classify_resolved(p, 1), replace);
            assert_eq!(led.installed_via(p), None);
            assert_eq!(led.v4_via_refs, [(a, 2)].into());
        }
        led.adopt_recorded(p, Some(b));
        led.fail_install(p);
        led.commit_installed_via(p, Some(b)); // no longer in flight
        assert_eq!(led.installed_via(p), Some(a));
        led.classify_resolved(p, 1);
        led.commit_installed_via(p, Some(a));
        assert_eq!(led.v4_via_refs, [(a, 2)].into());

        led.classify_resolved(p, 1);
        led.unacknowledged(p);
        assert_eq!(led.state_of(p), Some(RouteState::Installed));
        assert_eq!(led.installed_via(p), None);
        assert_eq!(led.v4_via_refs, [(a, 1)].into());
        assert_eq!(led.classify_resolved(p, 1), replace);
        led.commit_installed_via(p, Some(b));
        led.forget(q);
        led.commit_installed_via(q, Some(a));
        assert_eq!(led.state_of(q), None);
        assert_eq!(led.v4_via_refs, [(b, 1)].into());
        assert_eq!((led.counts(), led.v6_counts()), led.counts_by_scan());
    }

    #[test]
    fn unresolvable_detail_survives_repeats_and_leaves_on_withholding() {
        let mut led = RouteLedger::new(Capacity::per_family(1, 1));
        led.set_ix_nets(vec![packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            prefix_len: 24,
        }]);
        let hop = nh(192, 0, 2, 1);
        let p = v4(10, 0, 0, 0, 24);
        let q = v6p(0);
        let reserved = v4(10, 0, 1, 0, 24);
        led.classify_resolved(reserved, 1);
        led.classify_resolved(v6p(1), 1);
        for prefix in [p, q] {
            led.classify_resolved(prefix, 0);
            led.note_unresolvable(prefix, &[hop]);
            led.classify_resolved(prefix, 0);
            led.adopt_installed(prefix);
            led.commit_installed(prefix);
            assert_eq!(led.unresolvable_nexthops(prefix), Some(&[hop][..]));
        }
        assert_eq!(led.ix_nexthops().collect::<Vec<_>>(), [(hop, 1)]);
        for prefix in [p, q] {
            assert_eq!(
                led.classify_resolved(prefix, 1),
                RouteState::NotInstalled(NotInstalled::Withheld)
            );
            assert_eq!(led.unresolvable_nexthops(prefix), None);
        }
        assert_eq!(led.ix_nexthops().count(), 0);
        led.unacknowledged(reserved);
        assert_eq!(
            led.classify_resolved(p, 1),
            RouteState::Installing { replacing: false }
        );
        assert_eq!(led.withheld_prefixes(), vec![q]);
        assert_eq!((led.counts(), led.v6_counts()), led.counts_by_scan());
    }

    #[test]
    fn canonical_paths_ignore_order_and_repeats() {
        let x = pk(1, 3);
        let y = pk(2, 4);
        assert_eq!(
            canonical_paths(vec![y.clone(), x.clone(), y.clone()]),
            canonical_paths(vec![x, y])
        );
    }

    #[test]
    fn both_path_indexes_share_the_complete_canonical_set() {
        let mut led = RouteLedger::new(Capacity::new(100));
        let mut x = pk(1, 3);
        x.labels.push((42, 64, 1, 0));
        let y = pk(2, 4);
        let paths = canonical_paths(vec![y.clone(), x.clone(), y.clone()]);
        let id = led.intern_paths(&paths);
        let (key, &found) = led.paths.index.get_key_value(&paths[..]).unwrap();
        assert_eq!(found, id);
        assert!(Arc::ptr_eq(key, &led.paths.sets[id as usize]));

        x.labels[0].0 += 1;
        let changed = canonical_paths(vec![x, y]);
        assert_eq!(led.find_paths(&changed), None);
        assert_ne!(led.intern_paths(&changed), id);
        assert_eq!(led.intern_paths(&paths), id);
        assert_eq!(led.paths_of(id), Some(paths.as_slice()));
        assert_eq!(led.paths_of(UNKNOWN_PATHS), None);
    }

    fn v6p(i: u8) -> IpPrefix {
        IpPrefix::V6 {
            addr: [0x20, 0x01, 0x0d, 0xb8, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 32,
        }
    }

    /// Each family fills its own pool: a v6 table at its mark leaves every
    /// v4 slot free, and the v4 counts — the ones every steering gate
    /// reads — never see a v6 route.
    #[test]
    fn a_full_v6_pool_leaves_v4_its_own() {
        let mut led = RouteLedger::new(Capacity::per_family(2, 3));
        for i in 0..5 {
            led.classify_resolved(v6p(i), 1);
            led.commit_installed(v6p(i));
        }
        let v6 = led.v6_counts();
        assert_eq!((v6.installed, v6.withheld), (3, 2));
        assert_eq!(led.counts(), SinkCounts::default(), "v4 saw nothing");
        assert!(!led.has_headroom(true));
        assert!(led.has_headroom(false));
        for i in 0..3u8 {
            led.classify_resolved(v4(10, i, 0, 0, 24), 1);
            led.commit_installed(v4(10, i, 0, 0, 24));
        }
        let c = led.counts();
        assert_eq!((c.installed, c.withheld), (2, 1), "v4 stops at ITS mark");
        assert_eq!(led.v6_counts(), v6, "and v6 is untouched by it");
        assert_eq!((led.counts(), led.v6_counts()), led.counts_by_scan());
    }

    /// The v4 next-hop index the IPv4 link gate reads follows exactly the
    /// paths v4 routes are recorded holding — replaced, forgotten, and
    /// never a v6 route's.
    #[test]
    fn v4_nexthops_follow_the_recorded_v4_paths() {
        let mut led = RouteLedger::new(Capacity::new(100));
        let v6nh = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let a = led.intern_paths(&[pk(1, 3)]);
        let b = led.intern_paths(&[crate::fib_sync::installed_path_key(v6nh, 3)]);
        let p = v4(10, 0, 0, 0, 24);
        led.classify_resolved(p, 1);
        led.commit_installed_via(p, Some(a));
        led.classify_resolved(v6p(0), 1);
        led.commit_installed_via(v6p(0), Some(b));
        assert_eq!(led.v4_nexthops(), [nh(192, 0, 2, 1)].into_iter().collect());
        // Replaced through a v6 next hop (RFC 8950): the index moves.
        led.classify_resolved(p, 1);
        led.commit_installed_via(p, Some(b));
        assert_eq!(led.v4_nexthops(), [v6nh].into_iter().collect());
        led.forget(p);
        assert!(led.v4_nexthops().is_empty(), "the v6 route never counted");
        assert!(led.v4_via_refs.is_empty());
    }

    /// Only the family with headroom has its parked ops released.
    #[test]
    fn release_is_per_family() {
        let mut led = RouteLedger::new(Capacity::per_family(10, 1));
        led.classify_resolved(v6p(0), 1);
        led.commit_installed(v6p(0));
        let mut m = PendingMap::new();
        m.withhold(v6p(1), PendingOp::Withdraw);
        m.withhold(v4(10, 0, 0, 0, 24), PendingOp::Withdraw);
        assert!(led.has_headroom(false) && !led.has_headroom(true));
        assert_eq!(m.release_withheld_family(false, 10), 1);
        assert_eq!(m.withheld_len(), 1, "the v6 op stays parked");
        assert_eq!(
            m.drain_batch(10),
            vec![(v4(10, 0, 0, 0, 24), PendingOp::Withdraw)]
        );
        led.forget(v6p(0));
        assert_eq!(m.release_withheld_family(true, 1), 1);
        assert_eq!(m.withheld_len(), 0);
        assert_eq!(m.drain_batch(10), vec![(v6p(1), PendingOp::Withdraw)]);
    }

    #[test]
    fn headroom_counts_in_flight_slots_and_saturates_on_adoption() {
        let mut led = RouteLedger::new(Capacity::per_family(1, 3));
        led.adopt_installed(v6p(0));
        led.classify_resolved(v6p(0), 1); // replacement keeps its slot
        led.classify_resolved(v6p(1), 1); // reserved, no reply yet
        assert_eq!(led.headroom(true), 1);
        led.fail_install(v6p(1));
        assert_eq!(led.headroom(true), 2);
        assert_eq!(led.headroom(false), 1);
        led.adopt_installed(v4(10, 1, 0, 0, 16));
        led.adopt_installed(v4(10, 2, 0, 0, 16));
        assert_eq!(led.headroom(false), 0);
    }

    #[test]
    fn capacity_holds_share_the_list_until_the_last_release_is_replaced() {
        let mut m = PendingMap::new();
        let p = |i| v4(198, 51, 100, i, 32);
        let hops: Arc<[IpAddr]> = Arc::from([nh(192, 0, 2, 1)]);
        let original = Arc::downgrade(&hops);
        for i in 1..=2 {
            m.upsert(p(i), Arc::clone(&hops));
        }
        drop(hops);
        for (prefix, op) in m.drain_batch(2) {
            m.withhold(prefix, op);
        }
        assert_eq!(m.release_withheld_family(false, 1), 1);
        assert_eq!(original.strong_count(), 2);
        m.upsert(p(1), vec![nh(192, 0, 2, 2)]);
        assert_eq!(original.strong_count(), 1);
        assert_eq!(m.release_withheld_family(false, 1), 0);
        m.withdraw(p(1));
        assert_eq!(m.release_withheld_family(false, 1), 1);
        m.discard(p(2));
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn waiting_candidates_share_the_budget_until_taken_or_superseded() {
        let mut m = PendingMap::new();
        let p = |i| v4(198, 51, 100, i, 32);
        let op = PendingOp::Upsert {
            nexthops: Arc::from([nh(192, 0, 2, 1)]),
        };
        for i in 1..=6 {
            m.withhold(p(i), op.clone());
        }
        m.set_priority(vec![p(6), p(6), p(5)]);
        assert_eq!(m.release_withheld_family(false, 2), 2);
        m.set_priority(vec![p(0)]);
        m.withdraw(p(0));
        assert_eq!(m.drain_batch(1), vec![(p(0), PendingOp::Withdraw)]);
        assert_eq!(m.release_withheld_family(false, 2), 0);
        assert_eq!(m.drain_batch(1), vec![(p(5), op.clone())]);
        assert_eq!(m.release_withheld_family(false, 2), 1);
        m.discard(p(6));
        m.retain(|prefix| *prefix != p(1));
        assert_eq!(m.release_withheld_family(false, 2), 2);
        assert_eq!(m.drain_batch(2), vec![(p(2), op.clone()), (p(3), op)]);
    }

    #[test]
    fn a_parked_op_cannot_outlive_a_newer_intent() {
        let mut m = PendingMap::new();
        let p = v4(198, 51, 100, 1, 32);
        let q = v4(198, 51, 100, 2, 32);
        let old = PendingOp::Upsert {
            nexthops: Arc::from([nh(192, 0, 2, 1)]),
        };
        m.withhold(p, old.clone());
        m.withhold(q, old.clone());
        m.withdraw(p);
        m.upsert(q, vec![nh(192, 0, 2, 2)]);
        m.withhold(p, old); // even a late parking cannot revive it
        assert_eq!(
            m.drain_batch(2),
            vec![
                (p, PendingOp::Withdraw),
                (
                    q,
                    PendingOp::Upsert {
                        nexthops: Arc::from([nh(192, 0, 2, 2)])
                    }
                ),
            ]
        );
        assert_eq!(m.release_withheld(), 0);
        assert!(m.is_empty());
    }

    /// The resync skip must be able to drop an older owed op outright.
    #[test]
    fn discard_forgets_active_and_parked_ops() {
        let mut m = PendingMap::new();
        let p = v4(10, 0, 0, 0, 24);
        m.upsert(p, vec![nh(192, 0, 2, 1)]);
        m.discard(p);
        assert!(m.is_empty());
        m.withhold(p, PendingOp::Withdraw);
        assert_eq!(m.withheld_len(), 1);
        m.discard(p);
        assert_eq!(m.withheld_len(), 0);
    }
    /// The ledger remembers the next hops of an unresolvable prefix only
    /// while it IS unresolvable — a name never outlives its state — and
    /// only up to the cap per family, past which the count stays exact
    /// and the names are a subset.
    #[test]
    fn unresolvable_detail_follows_the_state_and_is_capped() {
        let map = member_map();
        let mut led = RouteLedger::new(Capacity::new(1_000_000));
        let p = v4(10, 0, 0, 0, 16);
        let bad = nh(192, 0, 2, 9);
        // Not unresolvable: nothing noted.
        led.note_unresolvable(p, &[bad]);
        assert!(led.unresolvable_detail(false, 5).is_empty());
        let (st, _) = led.classify_upsert(p, &[bad], &map);
        assert_eq!(st, RouteState::NotInstalled(NotInstalled::Unresolvable));
        led.note_unresolvable(p, &[bad]);
        assert_eq!(led.unresolvable_detail(false, 5), vec![(p, vec![bad])]);
        assert!(led.unresolvable_detail(true, 5).is_empty(), "per family");
        // Resolvable now: the name goes with the state.
        led.classify_upsert(p, &[nh(192, 0, 2, 1)], &map);
        assert!(led.unresolvable_detail(false, 5).is_empty());
        // And with a withdrawal.
        led.classify_upsert(p, &[bad], &map);
        led.note_unresolvable(p, &[bad]);
        led.forget(p);
        assert!(led.unresolvable_detail(false, 5).is_empty());

        for i in 0..(UNRESOLVABLE_DETAIL_CAP + 10) {
            let q = v4(10, (i >> 8) as u8, i as u8, 0, 24);
            led.classify_upsert(q, &[bad], &map);
            led.note_unresolvable(q, &[bad]);
        }
        assert_eq!(
            led.counts().unresolvable as usize,
            UNRESOLVABLE_DETAIL_CAP + 10,
            "the count is exact"
        );
        assert_eq!(
            led.unresolvable_detail(false, usize::MAX).len(),
            UNRESOLVABLE_DETAIL_CAP,
            "the names are bounded"
        );
    }

    /// Each reason names the decision `target` made, arm for arm.
    #[test]
    fn why_unresolved_names_the_mapping_decision() {
        let mut m = NexthopMap::new(vec!["eth4".into()])
            .with_port_vlans([("eth4".to_string(), vec![100u16])]);
        let (none, mgmt, vlan_off, vlan_undeclared, bridged, member) = (
            nh(192, 0, 2, 10),
            nh(192, 0, 2, 11),
            nh(192, 0, 2, 12),
            nh(192, 0, 2, 13),
            nh(192, 0, 2, 14),
            nh(192, 0, 2, 15),
        );
        m.set_device(mgmt, "eth0");
        m.set_device(vlan_off, "eth9.100");
        m.set_kind(
            "eth9.100",
            Some(DevKind::PortVlan {
                port: "eth9".into(),
                vid: 100,
            }),
        );
        m.set_device(vlan_undeclared, "eth4.200");
        m.set_kind(
            "eth4.200",
            Some(DevKind::PortVlan {
                port: "eth4".into(),
                vid: 200,
            }),
        );
        m.set_device(bridged, "br3998");
        m.set_kind(
            "br3998",
            Some(DevKind::BridgeVlan {
                bridge: "switch0".into(),
                vid: 3998,
            }),
        );
        m.set_device(member, "eth4");
        assert_eq!(
            m.why_unresolved(&none),
            "no neighbour: the kernel has not resolved it"
        );
        assert_eq!(m.why_unresolved(&mgmt), "not a VPP port");
        assert_eq!(m.device_of(&mgmt), Some("eth0"));
        assert_eq!(
            m.why_unresolved(&vlan_off),
            "VLAN 100 on eth9, which is not a VPP port"
        );
        assert_eq!(
            m.why_unresolved(&vlan_undeclared),
            "VLAN 200 is not declared on port eth4 (`port … vlans`)"
        );
        assert!(
            m.why_unresolved(&bridged)
                .starts_with("bridge neighbour not placed"),
            "{}",
            m.why_unresolved(&bridged)
        );
        assert!(
            m.why_unresolved(&member).starts_with("reachable now"),
            "a reason that no longer holds is not reported as one"
        );
    }

    /// A family count is a range over the ordered keys, capped: IPv4 and
    /// IPv6 apart, and never past the cap however many there are.
    #[test]
    fn family_counts_split_at_the_first_v6_key_and_stop_at_the_cap() {
        let mut m = PendingMap::new();
        for i in 0..5u8 {
            m.upsert(
                IpPrefix::V4 {
                    addr: [198, 51, 100, i],
                    prefix_len: 32,
                },
                vec![],
            );
        }
        for i in 0..3u8 {
            m.upsert(
                IpPrefix::V6 {
                    addr: [0x20, 0x01, 0x0d, 0xb8, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    prefix_len: 48,
                },
                vec![],
            );
        }
        // A v4 default route and a v6 one: the edges of each range.
        m.upsert(
            IpPrefix::V4 {
                addr: [0; 4],
                prefix_len: 0,
            },
            vec![],
        );
        m.upsert(
            IpPrefix::V6 {
                addr: [0; 16],
                prefix_len: 0,
            },
            vec![],
        );
        assert_eq!(m.family_len_capped(false, usize::MAX), 6);
        assert_eq!(m.family_len_capped(true, usize::MAX), 4);
        assert_eq!(
            m.family_len_capped(false, 2),
            3,
            "cap + 1: enough to say 'over'"
        );
        assert_eq!(m.family_len_capped(true, 0), 1, "'none?' costs one key");
    }
}
