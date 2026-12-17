//! Bridges the sink's route state ([`crate::sink`]) to VPP's binary
//! API ([`crate::vpp_api`]).
//!
//! Everything here is the *translation and pacing* layer: turning a
//! prefix plus resolved nexthops into `ip_route_add_del`, pipelining
//! those onto the socket, and feeding VPP's answers back into the
//! ledger. It owns no policy — what should be installed is the sink's
//! question, and how bytes reach VPP is the transport's.
//!
//! **Pipelining is the point.** VPP answers every request, so a naive
//! loop pays a round trip per route: at ~1.05M v4 routes that is tens
//! of seconds of pure latency against a 60 s convergence budget which
//! also has to cover VPP installing them. [`Drainer`] keeps a window
//! of requests in flight and reconciles replies afterwards, so the
//! latency is paid once per window.
//!
//! **A failed drain leaves nothing lost.** Any op that was not
//! positively acknowledged goes back into the pending map, and the
//! ledger unwinds to what VPP is actually known to hold. That is what
//! makes a mid-load transport failure a retry rather than a silently
//! partial FIB.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;

use packetframe_common::fib::IpPrefix;

use crate::sink::{
    canonical_paths, NexthopTarget, PathKey, PathSetId, PendingMap, PendingOp, RouteLedger,
    RouteState,
};
use crate::vpp_api::generated::{
    Address, AddressUnion, FibPath, IpRoute, IpRouteAddDel, IpRouteAddDelReply, Prefix,
    ADDRESS_IP4, ADDRESS_IP6, FIB_API_PATH_FLAG_NONE, FIB_API_PATH_NH_PROTO_IP4,
    FIB_API_PATH_NH_PROTO_IP6, FIB_API_PATH_TYPE_NORMAL,
};
use crate::vpp_api::{Transport, TransportError};

/// How many requests may be in flight before we stop and read.
///
/// Bounded for backpressure: without a cap, a full-table load would
/// queue a million requests into the socket buffer and VPP's input
/// queue, turning a bounded memory cost into an unbounded one on both
/// sides. 256 keeps the syscall amortisation while capping the
/// unacknowledged work — and, more importantly, caps how much has to
/// be requeued when a drain fails mid-window.
pub const DEFAULT_WINDOW: usize = 256;

/// Below this many requests in flight the drainer blocks on the next reply
/// instead of napping ([`Nap`]): the tail of a batch, where a nap would
/// only wait.
pub const NAP_FLOOR: usize = 64;

/// How long the drainer sleeps, with requests in flight and no reply to
/// read, before reading every reply that came in meanwhile
/// ([`Transport::nap`]).
///
/// Fitted to VPP's pace, from what each wake found: fewer than
/// [`Nap::FEW`] replies and the nap doubles, more than [`Nap::MANY`] and it
/// halves, to nothing when replies keep up on their own (as from a fast
/// VPP, or one far behind the drain). Bounded by [`Nap::MAX`], short
/// against the work it leaves VPP: a nap needs [`NAP_FLOOR`] requests in
/// flight, a millisecond's work or more at the 20–30 µs a route VPP's main
/// thread takes on a gateway, so it cannot leave VPP idle there, and on a
/// faster VPP it shrinks before it would.
#[derive(Debug, Clone, Copy, Default)]
struct Nap {
    len: std::time::Duration,
    /// Replies read since the drainer last found none waiting.
    found: usize,
}

impl Nap {
    const FIRST: std::time::Duration = std::time::Duration::from_micros(100);
    const MAX: std::time::Duration = std::time::Duration::from_millis(1);
    const FEW: usize = 8;
    const MANY: usize = 64;

    /// The drainer found no reply waiting: judge the last wake, and say
    /// how long to sleep before the next read (zero: block on it).
    fn next(&mut self) -> std::time::Duration {
        if self.found < Self::FEW {
            self.len = (self.len * 2).clamp(Self::FIRST, Self::MAX);
        } else if self.found > Self::MANY {
            self.len /= 2;
            if self.len < Self::FIRST {
                self.len = std::time::Duration::ZERO;
            }
        }
        self.found = 0;
        self.len
    }
}

/// Wire limit on paths per route: `n_paths` is a `u8`.
///
/// Load-bearing rather than theoretical. The encoder writes
/// `paths.len() as u8` while still serialising every element, so a set
/// larger than this puts a **wrapped count** on the wire followed by more
/// path records than it declares — VPP either rejects the route or
/// installs a truncated set, and a surviving owned path would still pass
/// readback verification. Silent wire corruption is not a shape to leave
/// reachable, however unlikely the input.
pub const MAX_FIB_PATHS: usize = u8::MAX as usize;

/// VPP interface indices for the ports the module owns.
///
/// Populated at attach from `dev_create_port_if_reply`, which is where
/// VPP assigns them — they are not derivable from the PCI address or
/// the port name, so this map is the only link between the sink's
/// device-name view and the FIB paths it has to encode.
#[derive(Debug, Default, Clone)]
pub struct PortIndex {
    /// `(port, vlan)` → sw_if_index. A VLAN nexthop resolves to a VPP
    /// sub-interface, which carries its OWN index — using the parent
    /// port's would install every VLAN route onto the untagged
    /// interface.
    idx: HashMap<(String, Option<u16>), u32>,
    /// Bridged VLAN → its BVI's index ([`crate::attach::ensure_bridge_domain`]).
    bvis: HashMap<u16, u32>,
}

impl PortIndex {
    pub fn insert(&mut self, port: impl Into<String>, vlan: Option<u16>, sw_if_index: u32) {
        self.idx.insert((port.into(), vlan), sw_if_index);
    }

    pub fn insert_bvi(&mut self, vlan: u16, sw_if_index: u32) {
        self.bvis.insert(vlan, sw_if_index);
    }

    pub fn get(&self, target: &NexthopTarget) -> Option<u32> {
        let key = match target {
            NexthopTarget::Vf { port } => (port.clone(), None),
            NexthopTarget::Subif { port, vlan } => (port.clone(), Some(*vlan)),
            NexthopTarget::Bvi { vlan } => return self.bvis.get(vlan).copied(),
        };
        self.idx.get(&key).copied()
    }

    pub fn is_empty(&self) -> bool {
        self.idx.is_empty()
    }

    /// Every `(vlan, BVI index)`.
    pub fn bvis(&self) -> impl Iterator<Item = (u16, u32)> + '_ {
        self.bvis.iter().map(|(v, i)| (*v, *i))
    }

    /// Every interface index we own.
    ///
    /// Readback verification uses this to reject a FIB path pointing
    /// anywhere else — most importantly index 0, `local0`, which
    /// forwards nothing while looking installed.
    pub fn indices(&self) -> std::collections::HashSet<u32> {
        self.idx
            .values()
            .chain(self.bvis.values())
            .copied()
            .collect()
    }

    /// Whether `sw_if_index` is one of ours. Same source of truth as
    /// [`Self::indices`], without materialising the set for one lookup.
    pub fn owns(&self, sw_if_index: u32) -> bool {
        self.idx
            .values()
            .chain(self.bvis.values())
            .any(|v| *v == sw_if_index)
    }
}

/// Wire form of an address, family tag and all.
pub fn to_address(ip: IpAddr) -> Address {
    let mut un = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            un[..4].copy_from_slice(&v4.octets());
            Address {
                af: ADDRESS_IP4,
                un: AddressUnion(un),
            }
        }
        IpAddr::V6(v6) => {
            un.copy_from_slice(&v6.octets());
            Address {
                af: ADDRESS_IP6,
                un: AddressUnion(un),
            }
        }
    }
}

/// The inverse of [`to_address`], for reading VPP's neighbour table
/// back. `None` for an address family the wire can carry but this
/// module does not speak.
pub fn from_address(a: &Address) -> Option<IpAddr> {
    match a.af {
        ADDRESS_IP4 => {
            let mut o = [0u8; 4];
            o.copy_from_slice(&a.un.0[..4]);
            Some(IpAddr::V4(o.into()))
        }
        ADDRESS_IP6 => Some(IpAddr::V6(a.un.0.into())),
        _ => None,
    }
}

/// A delete for `prefix`. VPP matches deletes on the prefix alone, so
/// no paths are needed — and sending them would only invite a mismatch
/// against whatever was actually installed.
fn withdraw_msg(prefix: IpPrefix) -> IpRouteAddDel {
    IpRouteAddDel {
        context: 0,
        is_add: false,
        is_multipath: false,
        route: IpRoute {
            table_id: 0,
            stats_index: 0,
            prefix: to_prefix(prefix),
            n_paths: 0,
            paths: Vec::new(),
        },
    }
}

/// Wire form of a prefix.
/// `Prefix` back into an `IpPrefix`, for routes read out of VPP.
///
/// `None` for an address family we do not carry, rather than a guess:
/// the caller uses this to decide what to withdraw, and inventing a
/// prefix there deletes a route.
pub fn from_prefix(p: &Prefix) -> Option<IpPrefix> {
    match p.address.af {
        ADDRESS_IP4 => {
            let mut addr = [0u8; 4];
            addr.copy_from_slice(&p.address.un.0[..4]);
            Some(IpPrefix::V4 {
                addr,
                prefix_len: p.len,
            })
        }
        ADDRESS_IP6 => Some(IpPrefix::V6 {
            addr: p.address.un.0,
            prefix_len: p.len,
        }),
        _ => None,
    }
}

pub fn to_prefix(p: IpPrefix) -> Prefix {
    match p {
        IpPrefix::V4 { addr, prefix_len } => {
            let mut un = [0u8; 16];
            un[..4].copy_from_slice(&addr);
            Prefix {
                address: Address {
                    af: ADDRESS_IP4,
                    un: AddressUnion(un),
                },
                len: prefix_len,
            }
        }
        IpPrefix::V6 { addr, prefix_len } => Prefix {
            address: Address {
                af: ADDRESS_IP6,
                un: AddressUnion(addr),
            },
            len: prefix_len,
        },
    }
}

/// One resolved path: where it exits and via which neighbor.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedPath {
    pub nexthop: IpAddr,
    pub target: NexthopTarget,
}

/// Build the FIB paths for a route.
///
/// Returns `None` when a target has no interface index yet — that is
/// an attach-ordering fault (routes arriving before the device's
/// interface exists), and installing the route with index 0 would
/// silently point it at `local0`.
pub fn build_paths(paths: &[ResolvedPath], ports: &PortIndex) -> Option<Vec<FibPath>> {
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        let sw_if_index = ports.get(&p.target)?;
        out.push(wire_path(p.nexthop, sw_if_index));
    }
    Some(out)
}

/// The wire path this module installs for one resolved nexthop — the
/// single place every attribute of it is chosen.
pub(crate) fn wire_path(nexthop: IpAddr, sw_if_index: u32) -> FibPath {
    {
        let proto = match nexthop {
            IpAddr::V4(_) => FIB_API_PATH_NH_PROTO_IP4,
            IpAddr::V6(_) => FIB_API_PATH_NH_PROTO_IP6,
        };
        let mut fp = FibPath {
            sw_if_index,
            table_id: 0,
            rpf_id: 0,
            // Equal weight: ECMP share is VPP's to compute, and this
            // fleet runs no unequal-cost groups. Preference 0 keeps
            // every path in the same tier — the sink has already
            // filtered to the winning local-pref tier upstream.
            weight: 1,
            preference: 0,
            r#type: FIB_API_PATH_TYPE_NORMAL,
            flags: FIB_API_PATH_FLAG_NONE,
            proto,
            nh: Default::default(),
            n_labels: 0,
            label_stack: Default::default(),
        };
        // The nexthop address goes in the path's own union, which is
        // the bare address — no family tag, since `proto` above
        // already carries it.
        match nexthop {
            IpAddr::V4(v4) => fp.nh.address.0[..4].copy_from_slice(&v4.octets()),
            IpAddr::V6(v6) => fp.nh.address.0.copy_from_slice(&v6.octets()),
        }
        fp
    }
}

/// The key of the path this module installs for `nexthop` on
/// `sw_if_index` — what a route the drainer sent is recorded as.
pub fn installed_path_key(nexthop: IpAddr, sw_if_index: u32) -> PathKey {
    path_key(&wire_path(nexthop, sw_if_index))
}

/// Every forwarding-relevant attribute a wire path carries (see
/// [`PathKey`] for which, and why the rest are left out).
///
/// The one decoding every path comparison goes through — the drainer
/// recording what it installed, the resync deciding what it may skip, and
/// verify reading VPP's answer back — so the three cannot disagree about
/// what "the same path" means. Normalized the way VPP echoes a path back:
/// a weight of 0 is installed as 1, and only the `n_labels` label entries
/// that exist are meaningful.
pub fn path_key(p: &FibPath) -> PathKey {
    let nexthop = if p.proto == FIB_API_PATH_NH_PROTO_IP6 {
        IpAddr::V6(std::net::Ipv6Addr::from(p.nh.address.0))
    } else {
        let mut v4 = [0u8; 4];
        v4.copy_from_slice(&p.nh.address.0[..4]);
        IpAddr::V4(std::net::Ipv4Addr::from(v4))
    };
    let n = usize::from(p.n_labels).min(p.label_stack.len());
    PathKey {
        nexthop,
        sw_if_index: p.sw_if_index,
        weight: p.weight.max(1),
        preference: p.preference,
        kind: p.r#type,
        flags: p.flags,
        proto: p.proto,
        labels: p.label_stack[..n]
            .iter()
            .map(|l| (l.label, l.ttl, l.exp, l.is_uniform))
            .collect(),
    }
}

/// A route's wire paths as the canonical set the ledger records.
pub fn path_set_of(paths: &[FibPath]) -> Vec<PathKey> {
    canonical_paths(paths.iter().map(path_key).collect())
}

/// What one drain accomplished.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DrainStats {
    /// Routes VPP acknowledged as installed.
    pub installed: u64,
    /// Routes VPP acknowledged as withdrawn.
    pub withdrawn: u64,
    /// Held back by capacity — retried when headroom returns.
    pub withheld: u64,
    /// No nexthop resolved to a VPP-owned device.
    pub unresolvable: u64,
    /// VPP returned a non-zero retval. Requeued, not dropped — IPv4's
    /// into the active map, IPv6's into the refused lot
    /// (`PendingMap::reject`).
    pub rejected: u64,
    /// Not attempted because a target had no interface index yet.
    /// **Requeued**, so a later drain installs it once attach
    /// completes — a deferred route is postponed, never dropped.
    pub deferred: u64,
    /// Skipped because the prefix's address family is not carried by
    /// VPP on this platform. See [`FamilyPolicy`].
    pub out_of_family: u64,
    /// Previously-withheld ops moved back into the active map because
    /// headroom returned. The next drain can attempt them.
    pub released: u64,
    /// Routes whose resolved path set exceeded [`MAX_FIB_PATHS`] and was
    /// truncated to fit the wire's `u8` count.
    ///
    /// Capped rather than refused: 255 of 300 paths still forwards
    /// correctly, just with less spread, while refusing the route
    /// blackholes the prefix outright. Counted because a non-zero value
    /// means the route source is producing ECMP sets nobody designed
    /// for — the reference fleet measured **zero** ECMP groups.
    pub paths_capped: u64,
}

impl DrainStats {
    pub fn attempted(&self) -> u64 {
        self.installed + self.withdrawn + self.rejected
    }
}

/// Which address families VPP carries — the module's `v6 on|off`.
///
/// `V4Only` (the default) is what VPP always carried. Gate 0b round 4
/// established that `ip6` ntuple rules are rejected by the AF (error
/// 710: the vendor NPC profile has no v6 extraction), so no IPv6 packet
/// can be steered into VPP **by prefix**, and a v6 route in a FIB that
/// is never consulted costs heap and convergence time for nothing.
///
/// `Both` is phase A of the IPv6 offload, which steers by what the NIC
/// CAN match — ethertype, destination MAC and VLAN — rather than by v6
/// prefix. Its rung 0 is this policy alone: the v6 table loaded into VPP
/// (routes, static neighbours, ip6 on every egress interface with RAs
/// suppressed) and nothing v6 steered, so the table's cost can be
/// measured before any traffic depends on it. The v6 routes cannot crowd
/// out v4 ones: each family has its own capacity pool
/// (`sink::Capacity`), and the v4 gates read v4 counts only
/// (`sink::SinkCounts`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FamilyPolicy {
    /// v4 only — `v6 off`, the default.
    #[default]
    V4Only,
    /// Both families — `v6 on`.
    Both,
}

impl FamilyPolicy {
    /// The `is_ip6` flags to issue an `ip_route_dump` for.
    ///
    /// Derived from the same policy that decides what gets installed, so
    /// a readback can never cover a family the sink does not carry —
    /// adopting v6 routes under `V4Only` would hand the resync diff a set
    /// it will never re-install and therefore withdraw wholesale.
    pub fn dump_families(self) -> &'static [bool] {
        match self {
            FamilyPolicy::Both => &[false, true],
            FamilyPolicy::V4Only => &[false],
        }
    }

    pub fn carries(self, prefix: IpPrefix) -> bool {
        match self {
            FamilyPolicy::Both => true,
            FamilyPolicy::V4Only => matches!(prefix, IpPrefix::V4 { .. }),
        }
    }

    /// Whether a neighbour at `addr` belongs in VPP: the neighbour-side
    /// twin of [`Self::carries`].
    ///
    /// A neighbour of a family VPP does not carry serves no route there,
    /// so programming it is pure cost — and not a small one: every static
    /// add takes VPP's worker barrier for the dependent-FIB walk. It is
    /// also a cost the resync paid over and over, because
    /// [`Self::dump_families`] never asks about that family, so the
    /// "already holds it" skip could never see the entry and re-added it
    /// blind on every resync.
    pub fn carries_address(self, addr: IpAddr) -> bool {
        match self {
            FamilyPolicy::Both => true,
            FamilyPolicy::V4Only => addr.is_ipv4(),
        }
    }

    /// Whether IPv6 is carried at all (`v6 on`).
    pub fn carries_v6(self) -> bool {
        matches!(self, FamilyPolicy::Both)
    }
}

/// Truncate a path set to what the wire can describe, reporting whether
/// it had to.
///
/// See [`MAX_FIB_PATHS`]: past 255 the declared count wraps while every
/// element is still serialised, so VPP reads a wrapped count followed by
/// more path records than it was told about — the route is rejected or
/// installed with a truncated set, and a surviving owned path would still
/// pass readback verification.
///
/// Capped rather than refused because 255 of 300 paths still forwards
/// correctly, just with less spread, whereas refusing blackholes the
/// prefix outright. Deterministic (a plain prefix of the resolved order)
/// so the same input always produces the same FIB.
pub fn cap_paths(paths: &mut Vec<FibPath>) -> bool {
    if paths.len() <= MAX_FIB_PATHS {
        return false;
    }
    paths.truncate(MAX_FIB_PATHS);
    true
}

/// Pipelines pending route operations onto a [`Transport`].
pub struct Drainer {
    window: usize,
    families: FamilyPolicy,
}

/// Successful preparations for one drain. The resolver's placement,
/// interface indices and ledger interner are stable only within that call.
struct PreparedPaths<'a> {
    resolve: &'a dyn Fn(&[IpAddr]) -> Vec<ResolvedPath>,
    ports: &'a PortIndex,
    // Keep wire order and duplicates. The canonical ID alone loses both.
    sets: HashMap<Arc<[IpAddr]>, (Vec<FibPath>, PathSetId)>,
    enabled: bool,
}

impl<'a> PreparedPaths<'a> {
    const MAX_SETS: usize = 256;
    const MAX_HOPS: usize = 16;

    fn new(
        batch: &[(IpPrefix, PendingOp)],
        resolve: &'a dyn Fn(&[IpAddr]) -> Vec<ResolvedPath>,
        ports: &'a PortIndex,
    ) -> Self {
        // Before allocating or hashing, sample one small list per chunk.
        // Give it room to recur even with a full cache's worth of other
        // keys. Missing a repeat here only costs an opportunity to reuse.
        let enabled = batch.chunks(2 * Self::MAX_SETS).any(|chunk| {
            let mut keys = chunk.iter().filter_map(|(_, op)| match op {
                PendingOp::Upsert { nexthops } if nexthops.len() <= Self::MAX_HOPS => {
                    Some(nexthops)
                }
                _ => None,
            });
            keys.next()
                .is_some_and(|first| keys.any(|key| key == first))
        });
        Self {
            resolve,
            ports,
            sets: HashMap::new(),
            enabled,
        }
    }
}

/// What [`Drainer::begin`] decided to do with one pending op.
enum Begun {
    /// The installed path ID identifies an upsert. A withdrawal has
    /// no paths, whether requested by the source or derived locally.
    Sent {
        context: u32,
        via: Option<PathSetId>,
    },
    /// Resolved without touching the socket; already counted.
    Done,
    /// Cannot be attempted yet. Must go back into the pending map.
    Defer,
    /// Refused by capacity. Parked until headroom returns — NOT put
    /// back in the active map, which the caller drains to empty.
    Withhold,
}

/// One request awaiting its reply.
struct InFlight {
    context: u32,
    prefix: IpPrefix,
    /// Keep the sole copy of the intent for retry or transport unwind.
    /// A withdrawal sent for an upsert is derived: the route is still
    /// advertised but its next hops were unresolvable.
    original: PendingOp,
    /// The path ID sent for an upsert, or None for either withdrawal.
    via: Option<PathSetId>,
}

impl Default for Drainer {
    fn default() -> Self {
        Self::new(DEFAULT_WINDOW)
    }
}

impl Drainer {
    pub fn new(window: usize) -> Self {
        Self {
            window: window.max(1),
            families: FamilyPolicy::default(),
        }
    }

    /// Which families reach VPP, for callers that must apply the same
    /// policy outside the drain path — the FIB readback especially.
    pub fn families(&self) -> FamilyPolicy {
        self.families
    }

    /// Override which families reach VPP. See [`FamilyPolicy`].
    pub fn with_families(mut self, families: FamilyPolicy) -> Self {
        self.families = families;
        self
    }

    /// Drain up to `max_ops` pending operations.
    ///
    /// `resolve` must use a stable placement for the duration of the
    /// call. Equal ordered next-hop lists can share a prepared path.
    ///
    /// On transport failure, everything not positively acknowledged is
    /// put back: in-flight ops are requeued and their ledger
    /// reservations unwound, and the untouched tail of the batch goes
    /// back too. The caller may retry against a fresh connection
    /// without having lost or double-counted anything.
    // The Err variant carries partial `DrainStats` alongside the
    // transport error, which is the point: the caller needs to know what
    // did land before the socket broke. That tuple crosses clippy's
    // 128-byte threshold now that `DrainStats` has ten counters.
    //
    // Not boxed. This returns **once per drain batch** (4096 routes), not
    // per route, so the copy is noise — and boxing would put a heap
    // allocation on the failure path, at the exact moment the transport
    // is already failing and we are unwinding a window of in-flight
    // requests.
    #[allow(clippy::result_large_err)]
    pub fn drain(
        &self,
        pending: &mut PendingMap,
        ledger: &mut RouteLedger,
        resolve: &dyn Fn(&[IpAddr]) -> Vec<ResolvedPath>,
        ports: &PortIndex,
        transport: &mut Transport,
        max_ops: usize,
    ) -> Result<DrainStats, (DrainStats, TransportError)> {
        let mut stats = DrainStats::default();
        pending.note_interfaces(ports.idx.len() + ports.bvis.len());
        let batch = pending.scheduled_batch(max_ops, std::time::Instant::now());
        let mut prepared = PreparedPaths::new(&batch, resolve, ports);
        let mut inflight: VecDeque<InFlight> = VecDeque::with_capacity(self.window);
        let mut iter = batch.into_iter();
        // Topped up once half the window is answered, not when all of it
        // is: refilled only when empty, VPP's queue ran dry at every
        // window boundary while this thread read the last replies and
        // classified the next window. The requests a top-up queues go out
        // in one write, at the read that follows it.
        let low = self.window / 2;
        let mut nap = Nap::default();

        loop {
            if inflight.len() <= low {
                while inflight.len() < self.window {
                    let Some((prefix, op)) = iter.next() else {
                        break;
                    };
                    match self.begin(prefix, &op, ledger, &mut prepared, transport, &mut stats) {
                        Ok(Begun::Sent { context, via }) => inflight.push_back(InFlight {
                            context,
                            prefix,
                            original: op,
                            via,
                        }),
                        // Nothing to send (withheld, unresolvable,
                        // out-of-family): already counted, ledger already
                        // updated.
                        Ok(Begun::Done) => {}
                        // `drain_batch` already removed this op, so
                        // "leave it pending" has to be an explicit
                        // requeue. Without it a route that arrives before
                        // its interface index does would vanish for good:
                        // absent from VPP, absent from the pending map,
                        // and absent from verification — a silent hole
                        // that nothing ever reports.
                        Ok(Begun::Defer) => pending.retry_later(prefix, op),
                        // Parked, not dropped: the ledger keeps only the
                        // prefix and its Withheld state, so these nexthops
                        // are the only record of what the route should
                        // become when headroom returns.
                        Ok(Begun::Withhold) => pending.withhold(prefix, op),
                        Err(e) => {
                            self.unwind(pending, ledger, inflight, Some((prefix, op)), iter);
                            return Err((stats, e));
                        }
                    }
                }
            }
            if inflight.len() >= NAP_FLOOR {
                match transport.reply_ready() {
                    Ok(true) => {}
                    Ok(false) => {
                        let d = nap.next();
                        if !d.is_zero() {
                            transport.nap(d);
                        }
                    }
                    Err(e) => {
                        self.unwind(pending, ledger, inflight, None, iter);
                        return Err((stats, e));
                    }
                }
            }
            let Some(f) = inflight.pop_front() else {
                break;
            };

            // One reply, applied as it arrives. Contexts are issued in
            // send order and VPP replies in order, so a mismatch means the
            // stream desynchronised — not something to paper over by
            // scanning ahead. A failure unwinds everything not yet
            // answered, the request it failed on included: the rest of the
            // window keeps its reservations otherwise and is never
            // requeued, a silently partial FIB, which is the failure this
            // whole unwind path exists to prevent.
            let e = match transport.recv::<IpRouteAddDelReply>() {
                Ok((context, reply)) if context == f.context => {
                    self.finish(f, reply.retval, pending, ledger, &mut stats);
                    nap.found += 1;
                    continue;
                }
                Ok((got, _)) => TransportError::ContextMismatch {
                    expected: f.context,
                    got,
                },
                Err(e) => e,
            };
            inflight.push_front(f);
            self.unwind(pending, ledger, inflight, None, iter);
            return Err((stats, e));
        }

        // Recompute after every batch, even without a withdrawal: a
        // previous candidate may no longer resolve or may have failed.
        // Only prepare up to a batch per family for the NEXT pass.
        if pending.withheld_len() > 0 {
            for v6 in [false, true] {
                let slots = ledger.headroom(v6).min(max_ops as u64) as usize;
                stats.released += pending.release_withheld_family(v6, slots) as u64;
            }
        }
        Ok(stats)
    }

    /// Classify and send one op. `Ok(None)` means there was nothing to
    /// send and the outcome is already recorded.
    fn begin(
        &self,
        prefix: IpPrefix,
        op: &PendingOp,
        ledger: &mut RouteLedger,
        prepared: &mut PreparedPaths<'_>,
        transport: &mut Transport,
        stats: &mut DrainStats,
    ) -> Result<Begun, TransportError> {
        // Families VPP cannot be steered cannot benefit from a route
        // in its FIB. Dropping here (rather than requeueing) is
        // deliberate: the op was already removed from the pending map,
        // and requeueing something we will never send would grow that
        // map without bound.
        if !self.families.carries(prefix) {
            stats.out_of_family += 1;
            return Ok(Begun::Done);
        }
        match op {
            PendingOp::Upsert { nexthops } => {
                let cacheable = prepared.enabled && nexthops.len() <= PreparedPaths::MAX_HOPS;
                let cached = if cacheable {
                    prepared.sets.get(&nexthops[..])
                } else {
                    None
                };
                let mut resolved = Vec::new();
                let n_resolved = if let Some((paths, _)) = cached {
                    paths.len()
                } else {
                    resolved = (prepared.resolve)(nexthops);
                    resolved.len()
                };

                // A live route whose nexthops all left VPP's ports.
                //
                // Withdrawn, not left alone: VPP is still forwarding the
                // PREVIOUS version, so leaving it keeps traffic on a path
                // the route source has abandoned.
                //
                // Sent BEFORE reclassifying, which is the subtle part.
                // Reclassifying first recorded `Unresolvable` immediately,
                // and that lost the prefix twice over: a *successful*
                // delete then hit `forget`, erasing the Unresolvable
                // state, so `verify` saw `unresolvable == 0`, never
                // sampled the prefix, and the supervisor could steer into
                // a table with a known hole; and a *rejected* delete left
                // the state Unresolvable, so the requeued upsert saw
                // `was_installed == false` and silently stopped retrying,
                // making a transient refusal permanent with the stale
                // route still live. Leaving the prefix `Installed` until
                // VPP confirms the delete fixes both: rejection retries,
                // success records the hole.
                if n_resolved == 0
                    && matches!(
                        ledger.state_of(prefix),
                        Some(RouteState::Installed)
                            | Some(RouteState::Installing { replacing: true })
                    )
                {
                    let ctx = transport.queue(withdraw_msg(prefix))?;
                    return Ok(Begun::Sent {
                        context: ctx,
                        via: None,
                    });
                }

                // Ledger decides installable / withheld / unresolvable
                // and reserves the capacity slot. It takes the count
                // because we already resolved — running the mapping
                // policy twice per route is a million redundant passes
                // on a full-table load.
                let state = ledger.classify_resolved(prefix, n_resolved);
                match state {
                    RouteState::Installing { .. } => {}
                    RouteState::NotInstalled(nf) => {
                        match nf {
                            crate::sink::NotInstalled::Withheld => {
                                stats.withheld += 1;
                                return Ok(Begun::Withhold);
                            }
                            crate::sink::NotInstalled::Unresolvable => {
                                // Nothing live to withdraw — the
                                // was-installed case was handled above,
                                // before classification.
                                stats.unresolvable += 1;
                                // So health can name it, not only count it.
                                ledger.note_unresolvable(prefix, nexthops);
                            }
                        }
                        return Ok(Begun::Done);
                    }
                    RouteState::Installed => return Ok(Begun::Done),
                }
                let (paths, via) = if let Some(hit) = cached {
                    hit.clone()
                } else {
                    let Some(mut paths) = build_paths(&resolved, prepared.ports) else {
                        // Missing interface index: unwind the reservation
                        // and retry instead of pointing at local0.
                        ledger.fail_install(prefix);
                        stats.deferred += 1;
                        return Ok(Begun::Defer);
                    };
                    if cap_paths(&mut paths) {
                        stats.paths_capped += 1;
                    }
                    // Intern only what went on the wire, after the cap.
                    // A singleton is already canonical. Keep its key on
                    // the stack even when the batch has no reuse.
                    let via = if let [path] = paths.as_slice() {
                        ledger.intern_paths(&[path_key(path)])
                    } else {
                        ledger.intern_paths(&path_set_of(&paths))
                    };
                    if cacheable
                        && prepared.sets.len() < PreparedPaths::MAX_SETS
                        && paths.len() <= PreparedPaths::MAX_HOPS
                    {
                        prepared
                            .sets
                            .insert(Arc::clone(nexthops), (paths.clone(), via));
                    }
                    (paths, via)
                };
                let msg = IpRouteAddDel {
                    context: 0,
                    is_add: true,
                    is_multipath: false,
                    route: IpRoute {
                        table_id: 0,
                        stats_index: 0,
                        prefix: to_prefix(prefix),
                        // Cannot wrap: truncated above.
                        n_paths: paths.len() as u8,
                        paths,
                    },
                };
                Ok(Begun::Sent {
                    context: transport.queue(msg)?,
                    via: Some(via),
                })
            }
            // An authoritative withdrawal: the route source no longer
            // advertises this prefix at all.
            PendingOp::Withdraw => Ok(Begun::Sent {
                context: transport.queue(withdraw_msg(prefix))?,
                via: None,
            }),
        }
    }

    /// Apply VPP's answer to one op.
    fn finish(
        &self,
        f: InFlight,
        retval: i32,
        pending: &mut PendingMap,
        ledger: &mut RouteLedger,
        stats: &mut DrainStats,
    ) {
        // Keyed on what was SENT, not on what was pending: an upsert
        // whose nexthops left VPP's ports goes out as a withdrawal,
        // and applying it as an install would record a route VPP just
        // deleted.
        match (f.via, &f.original, retval) {
            (Some(via), _, 0) => {
                ledger.commit_installed_via(f.prefix, Some(via));
                stats.installed += 1;
            }
            // Authoritative: the source dropped the prefix, so the
            // ledger should hold no opinion about it any more.
            (None, PendingOp::Withdraw, 0) => {
                ledger.forget(f.prefix);
                stats.withdrawn += 1;
            }
            // Derived: the prefix is still advertised, we simply cannot
            // reach any of its nexthops. The stale route is gone from
            // VPP — record the hole NOW, not before, so it survives into
            // verification. `forget` here would erase it and let the
            // supervisor steer traffic into a table it knows is
            // incomplete.
            (None, PendingOp::Upsert { nexthops }, 0) => {
                ledger.classify_resolved(f.prefix, 0);
                ledger.note_unresolvable(f.prefix, nexthops);
                stats.withdrawn += 1;
                stats.unresolvable += 1;
            }
            // IPv6, refused: unwound the same way, but PARKED rather than
            // requeued. IPv6 gates nothing, and a requeued op that VPP
            // refuses every time would keep the drain from ever going
            // idle — holding back `SyncComplete`, verify and every IPv4
            // steer for a family that must never block IPv4. Parked, it
            // is counted and retried on the next newer intent for the
            // prefix (see `PendingMap::reject`).
            _ if matches!(f.prefix, IpPrefix::V6 { .. }) => {
                ledger.fail_install(f.prefix);
                pending.reject(f.prefix, f.original);
                stats.rejected += 1;
            }
            // A per-route rejection is NOT a connection fault: the
            // stream is fine and other routes will succeed. Unwind
            // this one and requeue it so a transient cause (a nexthop
            // whose interface is still coming up) resolves on retry
            // instead of leaving a hole nobody notices.
            _ => {
                ledger.fail_install(f.prefix);
                pending.retry_later(f.prefix, f.original);
                stats.rejected += 1;
            }
        }
    }

    /// Put back everything not positively acknowledged.
    fn unwind(
        &self,
        pending: &mut PendingMap,
        ledger: &mut RouteLedger,
        inflight: impl IntoIterator<Item = InFlight>,
        current: Option<(IpPrefix, PendingOp)>,
        rest: impl Iterator<Item = (IpPrefix, PendingOp)>,
    ) {
        for f in inflight {
            ledger.unacknowledged(f.prefix);
            // The ORIGINAL op, so a retry re-classifies from bird's
            // intent rather than replaying a withdrawal we derived
            // from resolution state that may since have changed back.
            pending.requeue(f.prefix, f.original);
        }
        if let Some((prefix, op)) = current {
            ledger.unacknowledged(prefix);
            pending.requeue(prefix, op);
        }
        for (prefix, op) in rest {
            pending.requeue(prefix, op);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::{Capacity, NexthopMap};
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

    #[test]
    fn an_unacknowledged_replacement_keeps_its_original_list_unless_superseded() {
        use std::sync::Arc;

        let p = v4(198, 51, 100, 1, 32);
        let mut ledger = RouteLedger::new(Capacity::new(1));
        let mut pending = PendingMap::new();
        let drainer = Drainer::default();
        let next = nh(192, 0, 2, 2);
        let via = ledger.intern_paths(&[installed_path_key(next, 3)]);
        let old = ledger.intern_paths(&[installed_path_key(nh(192, 0, 2, 1), 3)]);
        ledger.adopt_recorded(p, Some(old));
        let hops: Arc<[IpAddr]> = Arc::from([next, next]);
        let original = Arc::downgrade(&hops);
        pending.upsert(p, hops);
        for superseded in [false, true] {
            let (_, op) = pending.drain_batch(1).pop().unwrap();
            let PendingOp::Upsert { nexthops } = &op else {
                panic!()
            };
            assert!(Arc::ptr_eq(nexthops, &original.upgrade().unwrap()));
            ledger.classify_resolved(p, 2);
            let sent = InFlight {
                context: 1,
                prefix: p,
                original: op,
                via: Some(via),
            };
            if superseded {
                pending.withdraw(p);
            }
            drainer.unwind(&mut pending, &mut ledger, [sent], None, std::iter::empty());
            assert_eq!(ledger.state_of(p), Some(RouteState::Installed));
            assert_eq!(ledger.installed_via(p), None);
        }
        assert!(original.upgrade().is_none());
        assert_eq!(pending.drain_batch(1), [(p, PendingOp::Withdraw)]);
    }

    #[test]
    fn refused_derived_withdrawals_keep_the_upsert_for_retry_or_rejection() {
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let mut ledger = RouteLedger::new(Capacity::new(1));
        let mut pending = PendingMap::new();
        let mut stats = DrainStats::default();
        let drainer = Drainer::default().with_families(FamilyPolicy::Both);
        let p = v4(198, 51, 100, 1, 32);
        let q = IpPrefix::V6 {
            addr: "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            prefix_len: 128,
        };
        let hops: Arc<[IpAddr]> = Arc::from([nh(192, 0, 2, 1)]);
        let original = Arc::downgrade(&hops);
        for prefix in [p, q] {
            ledger.adopt_installed(prefix);
            let sent = InFlight {
                context: 1,
                prefix,
                via: None,
                original: PendingOp::Upsert {
                    nexthops: Arc::clone(&hops),
                },
            };
            drainer.finish(sent, -1, &mut pending, &mut ledger, &mut stats);
        }
        drop(hops);
        assert_eq!(stats.rejected, 2);
        assert_eq!(pending.rejected_len(), 1);
        assert_eq!(original.strong_count(), 2);
        pending.withdraw(q);
        assert_eq!(pending.drain_batch(1), [(q, PendingOp::Withdraw)]);
        let retry = pending.scheduled_batch(1, Instant::now() + Duration::from_secs(1));
        let [(key, PendingOp::Upsert { nexthops })] = &retry[..] else {
            panic!()
        };
        assert_eq!(*key, p);
        assert!(Arc::ptr_eq(nexthops, &original.upgrade().unwrap()));
        drop(retry);
        assert!(original.upgrade().is_none());
    }

    #[test]
    fn the_nap_grows_while_wakes_find_little_and_shrinks_to_nothing_when_replies_keep_up() {
        use std::time::Duration;
        let mut nap = Nap::default();
        // An empty socket on the first look: the shortest nap.
        assert_eq!(nap.next(), Nap::FIRST);
        // Wakes that find a handful each double it, up to the cap.
        let mut last = Nap::FIRST;
        for _ in 0..10 {
            nap.found = Nap::FEW - 1;
            let d = nap.next();
            assert!(d >= last && d <= Nap::MAX);
            last = d;
        }
        assert_eq!(last, Nap::MAX);
        // A wake in the band between FEW and MANY keeps the length.
        nap.found = Nap::FEW;
        assert_eq!(nap.next(), Nap::MAX);
        // Wakes that find a crowd halve it, to zero below FIRST: the
        // drainer then blocks on the next reply instead of sleeping.
        let mut steps = 0;
        loop {
            nap.found = Nap::MANY + 1;
            let d = nap.next();
            steps += 1;
            if d == Duration::ZERO {
                break;
            }
            assert!(d >= Nap::FIRST);
            assert!(steps < 10, "the nap never reached zero");
        }
        // And from zero, a wake that finds little starts it again.
        nap.found = 0;
        assert_eq!(nap.next(), Nap::FIRST);
    }

    fn ports() -> PortIndex {
        let mut p = PortIndex::default();
        p.insert("eth3", None, 7);
        p.insert("eth2", None, 9);
        p.insert("eth3", Some(1337), 11);
        p
    }

    #[test]
    fn prefix_encodes_family_and_length() {
        let p = to_prefix(v4(198, 51, 100, 0, 24));
        assert_eq!(p.len, 24);
        assert_eq!(p.address.af, ADDRESS_IP4);
        assert_eq!(&p.address.un.0[..4], &[198, 51, 100, 0]);
        assert!(
            p.address.un.0[4..].iter().all(|&b| b == 0),
            "v4 must zero-fill the union tail"
        );
    }

    #[test]
    fn v6_prefix_uses_the_whole_union() {
        let addr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let p = to_prefix(IpPrefix::V6 {
            addr,
            prefix_len: 48,
        });
        assert_eq!(p.address.af, ADDRESS_IP6);
        assert_eq!(p.address.un.0, addr);
    }

    #[test]
    fn paths_carry_the_interface_index_and_nexthop() {
        let paths = build_paths(
            &[ResolvedPath {
                nexthop: nh(192, 0, 2, 1),
                target: NexthopTarget::Vf {
                    port: "eth3".into(),
                },
            }],
            &ports(),
        )
        .unwrap();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].sw_if_index, 7);
        assert_eq!(paths[0].proto, FIB_API_PATH_NH_PROTO_IP4);
        assert_eq!(paths[0].r#type, FIB_API_PATH_TYPE_NORMAL);
        assert_eq!(paths[0].weight, 1);
        assert_eq!(&paths[0].nh.address.0[..4], &[192, 0, 2, 1]);
    }

    #[test]
    fn a_vlan_target_uses_the_subinterface_index_not_the_ports() {
        // Installing a VLAN route on the parent port's index would
        // send tagged traffic out untagged, which forwards to the
        // wrong place rather than failing.
        let paths = build_paths(
            &[ResolvedPath {
                nexthop: nh(192, 0, 2, 20),
                target: NexthopTarget::Subif {
                    port: "eth3".into(),
                    vlan: 1337,
                },
            }],
            &ports(),
        )
        .unwrap();
        assert_eq!(paths[0].sw_if_index, 11);
    }

    #[test]
    fn an_unknown_target_defers_rather_than_pointing_at_local0() {
        // sw_if_index 0 is local0. Encoding a route with a missing
        // index would install a black hole that looks installed.
        let out = build_paths(
            &[ResolvedPath {
                nexthop: nh(192, 0, 2, 1),
                target: NexthopTarget::Vf {
                    port: "eth9".into(),
                },
            }],
            &ports(),
        );
        assert!(out.is_none());
    }

    #[test]
    fn multipath_encodes_one_path_per_resolved_nexthop() {
        let paths = build_paths(
            &[
                ResolvedPath {
                    nexthop: nh(192, 0, 2, 1),
                    target: NexthopTarget::Vf {
                        port: "eth3".into(),
                    },
                },
                ResolvedPath {
                    nexthop: nh(192, 0, 2, 2),
                    target: NexthopTarget::Vf {
                        port: "eth2".into(),
                    },
                },
            ],
            &ports(),
        )
        .unwrap();
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].sw_if_index, 7);
        assert_eq!(paths[1].sw_if_index, 9);
        assert!(
            paths.iter().all(|p| p.weight == 1 && p.preference == 0),
            "ECMP members share weight and tier"
        );
    }

    #[test]
    fn port_index_distinguishes_tagged_from_untagged() {
        let p = ports();
        assert_eq!(
            p.get(&NexthopTarget::Vf {
                port: "eth3".into()
            }),
            Some(7)
        );
        assert_eq!(
            p.get(&NexthopTarget::Subif {
                port: "eth3".into(),
                vlan: 1337
            }),
            Some(11)
        );
    }

    /// `n_paths` is a `u8` and the encoder writes `paths.len() as u8`
    /// independently of it, so an oversized set puts a wrapped count on
    /// the wire followed by more records than it declares.
    #[test]
    fn a_path_set_never_exceeds_what_the_wire_can_count() {
        let one = FibPath {
            sw_if_index: 3,
            table_id: 0,
            rpf_id: 0,
            weight: 1,
            preference: 0,
            r#type: 0,
            flags: 0,
            proto: 0,
            nh: Default::default(),
            n_labels: 0,
            label_stack: Default::default(),
        };

        // The realistic case is untouched: the reference fleet measured
        // ZERO ECMP groups, so this must not disturb ordinary routes.
        let mut small = vec![one.clone(); 4];
        assert!(!cap_paths(&mut small));
        assert_eq!(small.len(), 4);

        // Exactly at the limit still fits.
        let mut exact = vec![one.clone(); MAX_FIB_PATHS];
        assert!(!cap_paths(&mut exact));
        assert_eq!(exact.len(), MAX_FIB_PATHS);
        assert_eq!(exact.len() as u8 as usize, exact.len(), "no wrap");

        // One past it wraps to 0 without the cap — which is the whole
        // point: a declared count of 0 followed by 256 records.
        let mut over = vec![one; MAX_FIB_PATHS + 1];
        assert_eq!((MAX_FIB_PATHS + 1) as u8, 0, "this is the corruption");
        assert!(cap_paths(&mut over));
        assert_eq!(over.len(), MAX_FIB_PATHS);
        assert_eq!(over.len() as u8 as usize, over.len());
    }

    #[test]
    fn drain_stats_count_only_what_reached_vpp() {
        let s = DrainStats {
            installed: 3,
            withdrawn: 2,
            withheld: 5,
            unresolvable: 1,
            rejected: 1,
            deferred: 4,
            out_of_family: 7,
            released: 9,
            paths_capped: 0,
        };
        // Withheld/unresolvable/deferred/out-of-family never left the
        // process.
        assert_eq!(s.attempted(), 6);
    }

    #[test]
    fn a_nexthop_map_feeds_resolved_paths() {
        // The resolve closure the drainer takes is exactly the sink's
        // mapping policy, re-paired with the addresses the FIB needs.
        let mut m = NexthopMap::new(vec!["eth3".into()]);
        m.set_device(nh(192, 0, 2, 1), "eth3");
        m.set_device(nh(192, 0, 2, 9), "eth0"); // excluded
        let resolve = |nhs: &[IpAddr]| -> Vec<ResolvedPath> {
            nhs.iter()
                .filter_map(|ip| {
                    m.resolve(ip).map(|t| ResolvedPath {
                        nexthop: *ip,
                        target: t,
                    })
                })
                .collect()
        };
        let out = resolve(&[nh(192, 0, 2, 1), nh(192, 0, 2, 9)]);
        assert_eq!(out.len(), 1, "excluded devices drop out of the path set");
        assert_eq!(out[0].nexthop, nh(192, 0, 2, 1));

        let _ = RouteLedger::new(Capacity::new(10));
    }

    /// Every forwarding-relevant attribute distinguishes a path; the
    /// defaults VPP echoes differently from what was sent do not.
    #[test]
    fn a_path_key_compares_every_forwarding_attribute() {
        let base = wire_path(nh(192, 0, 2, 1), 3);
        let key = path_key(&base);
        assert_eq!(key, installed_path_key(nh(192, 0, 2, 1), 3));
        type Change = (&'static str, fn(&mut FibPath));
        let differs: [Change; 7] = [
            ("nexthop", |p| p.nh.address.0[3] = 2),
            ("interface", |p| p.sw_if_index = 4),
            ("weight", |p| p.weight = 5),
            ("preference", |p| p.preference = 1),
            ("type", |p| p.r#type = FIB_API_PATH_TYPE_NORMAL + 1),
            ("flags", |p| p.flags = 1),
            ("labels", |p| {
                p.n_labels = 1;
                p.label_stack[0].label = 16;
            }),
        ];
        for (what, change) in differs {
            let mut p = base.clone();
            change(&mut p);
            assert_ne!(path_key(&p), key, "{what} must distinguish a path");
        }
        // Echoed differently, forwarding identically.
        let mut p = base.clone();
        p.weight = 0;
        assert_eq!(path_key(&p), key, "VPP installs weight 0 as 1");
        let mut p = base.clone();
        p.label_stack[5].label = 99;
        assert_eq!(path_key(&p), key, "padding past n_labels is not a label");
        let mut p = base;
        p.table_id = 7;
        p.rpf_id = u32::MAX;
        assert_eq!(
            path_key(&p),
            key,
            "not consulted for a NORMAL attached path"
        );
    }
}
