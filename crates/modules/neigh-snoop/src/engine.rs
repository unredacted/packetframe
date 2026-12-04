//! The engine: one `select!` loop owning every piece of mutable state,
//! fed by I/O pumps over bounded channels.
//!
//! Tasks on the module's own tokio runtime:
//! - the **engine loop** (this file): netlink multicast events, frames,
//!   the paced installer feed, housekeeping, reconfiguration;
//! - one **capture** pump per bridge with a bound socket
//!   ([`crate::capture::pump`]);
//! - the **installer**: its own unicast rtnetlink connection, one write
//!   per job, errors reported back — success is *not* reported, the
//!   kernel's `RTM_NEWNEIGH` echo on the multicast group is the
//!   confirmation;
//! - the **persister**: write-then-rename on the blocking pool;
//! - the **coverage** sampler on its own strict-check connection;
//! - the FRR **gate** reconciler and the **route-server** dumps, which
//!   take turns on one `vtysh` queue (`FrrQueue`).
//!
//! Every counter that claims an effect is recorded when the effect is
//! *observed* (the echo, the persist result), not when it is requested.
//!
//! Every netlink request is bounded ([`netlink::REQUEST_TIMEOUT`]) on a
//! connection its task owns and replaces after a timeout, and the
//! multicast subscription's lost notifications (an overrun) are made
//! good by re-reading what they feed ([`Engine::resync`]).

#![cfg(target_os = "linux")]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use futures::StreamExt;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
use netlink_packet_route::RouteNetlinkMessage;
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::capture;
use crate::cfg::{BridgeCfg, GateCfg, HotConfig, SnoopConfig};
use crate::coverage::{self, CoverageSample};
use crate::frame::{self, Reject};
use crate::frr_gate::{self, GateInput, RealVtysh, Vtysh};
use crate::netlink::{self, LinkInfo, Messages, RequestError, Requests, REQUEST_TIMEOUT};
use crate::persist::{self, LoadOutcome};
use crate::rearm::{RearmState, Verdict};
use crate::resync::Resync;
use crate::rs_coverage;
use crate::snapshot::{
    Counters, Coverage, CoverageState, GateSnapshot, IfaceSnapshot, InstallOutcome, LearnOutcome,
    LinkEvent, LinkState, PersistOutcome, RearmOutcome, RsCoverageSnapshot, SeedOutcome, Snapshot,
};
use crate::table::{
    admit, install_decision, Decision, FilterReject, InstallMode, InstallReason, KernelMirror,
    LearnedTable, MirrorEntry, NudState, Observe, SkipReason, DEFAULT_HOLDDOWN,
};

pub type SharedSnapshot = Arc<RwLock<Snapshot>>;

const FRAME_CHANNEL: usize = 1024;
const INSTALL_CHANNEL: usize = 256;
const PERSIST_CHANNEL: usize = 16;
/// First change to a table starts this timer; the write happens when
/// it expires, coalescing everything in between.
const PERSIST_DEBOUNCE: Duration = Duration::from_secs(3);
/// An install with no echo after this long counts as unconfirmed.
const CONFIRM_WINDOW: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_secs(1);
const STATS_EVERY_TICKS: u64 = 10;
const UNRESOLVED_SAMPLE_MAX: usize = 32;
/// The per-message log budget before a noisy class drops to debug.
const LOG_BUDGET: u64 = 20;
/// `Module::detach` must *return* within 1 s; joins get this much.
const SHUTDOWN_JOIN: Duration = Duration::from_millis(700);
/// One route-coverage sample: a nexthop-object dump and two route dumps
/// filtered to one bridge. Filtered or not, the kernel walks the whole
/// table, and on an IX bridge the routes it returns run to hundreds of
/// thousands, so a sample legitimately takes far longer than one small
/// request ([`REQUEST_TIMEOUT`]). The bound only keeps a lost reply from
/// ending sampling for good.
const COVERAGE_SAMPLE_TIMEOUT: Duration = Duration::from_secs(120);
/// `sll_pkttype` for frames we sent.
const PACKET_OUTGOING: u8 = 4;

/// Everything the engine loop reacts to besides netlink.
#[derive(Debug)]
pub enum EngineMsg {
    Frame {
        bridge_idx: usize,
        ifindex: u32,
        pkt_type: u8,
        bytes: Vec<u8>,
    },
    /// A capture pump exited; `error` is `None` on cancellation.
    CaptureEnded {
        bridge_idx: usize,
        ifindex: u32,
        error: Option<String>,
    },
    InstallFailed {
        bridge_idx: usize,
        ip: IpAddr,
        error: String,
    },
    PersistDone {
        bridge_idx: usize,
        result: Result<(), String>,
    },
    Coverage {
        bridge_idx: usize,
        ifindex: u32,
        result: Result<CoverageSample, String>,
    },
    /// The FRR gate reconciler's verdict for one tick.
    Gate(GateSnapshot),
    /// One route server's received routes, `(prefix, next-hop)` pairs
    /// plus the dump's wall time.
    RsRoutes {
        bridge_idx: usize,
        rs: IpAddr,
        result: Result<(rs_coverage::ReceivedRoutes, u64), String>,
    },
    Reconfigure(SnoopConfig),
}

/// What the engine publishes to the route-server coverage task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RsInput {
    /// `(bridge index, route-server address)` for bridges that are up.
    targets: Vec<(usize, IpAddr)>,
    interval: Duration,
}

/// `vtysh` calls are bounded so a wedged bgpd cannot hang a task. The
/// gate's calls read and write two short prefix-lists.
const GATE_VTYSH_TIMEOUT: Duration = Duration::from_secs(60);

/// A received-routes dump is a whole route-server table (70k–150k
/// paths): bgpd runs the inbound policy over every one of them and
/// builds the whole table's JSON before writing it. On a loaded router
/// that overran the gate's 60 s, and a timed-out dump is no observation
/// at all, so it gets its own, larger bound.
const RS_DUMP_TIMEOUT: Duration = Duration::from_secs(300);

/// One queue for every `vtysh` call this module makes. bgpd executes
/// a show command to completion on its main thread, so a gate command
/// issued mid-dump waits inside bgpd behind it anyway; run in
/// parallel, the two overran together (a dump timeout and a reconcile
/// timeout in the same minute) while adding load to a busy bgpd. Queued
/// here, the wait happens before the call's timeout starts, and the
/// mutex's FIFO order hands the gate the next turn after the dump in
/// flight — the dumps themselves already run one at a time. A dump
/// takes a turn per call (it is one call); the gate takes the same
/// mutex for its whole reconcile in `frr_gate::gate_task`.
struct FrrQueue {
    inner: RealVtysh,
    turn: Arc<tokio::sync::Mutex<()>>,
}

impl Vtysh for FrrQueue {
    fn run<'a>(
        &'a self,
        commands: &'a [String],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let _turn = self.turn.lock().await;
            self.inner.run(commands).await
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    Learn,
    Seed,
    /// `rearm-failed`: the kernel failed a learned address ([`crate::rearm`]).
    Rearm,
    Derived(IpAddr),
}

/// An enqueued target can have both direct and sibling evidence. Preserve
/// its original counter attribution and the most recently observed sibling.
/// No age applies here: `seed-max-age` filters the persisted file at load,
/// and a bridge back from an outage longer than that re-seeds its
/// retained table.
#[derive(Clone, Copy)]
struct PendingInstall {
    /// The attribution of direct evidence: `Learn`, `Seed` or `Rearm`.
    direct: Origin,
    sibling: Option<IpAddr>,
}

impl PendingInstall {
    fn new(origin: Origin) -> Self {
        Self {
            direct: match origin {
                Origin::Seed | Origin::Rearm => origin,
                Origin::Learn | Origin::Derived(_) => Origin::Learn,
            },
            sibling: match origin {
                Origin::Derived(ip) => Some(ip),
                _ => None,
            },
        }
    }

    fn resolve(
        self,
        ip: IpAddr,
        table: &LearnedTable,
    ) -> Option<(Origin, &crate::table::LearnedEntry)> {
        if let Some(entry) = table.get(&ip) {
            return Some((self.direct, entry));
        }
        let source = self.sibling?;
        Some((Origin::Derived(source), table.get(&source)?))
    }
}

/// One FIFO slot per destination. The reverse index lets eviction cancel
/// work without walking or leaving tombstones in a large bridge queue.
#[derive(Default)]
struct PendingInstalls {
    order: BTreeMap<u64, (IpAddr, PendingInstall)>,
    slots: HashMap<IpAddr, u64>,
}

impl PendingInstalls {
    fn len(&self) -> usize {
        self.order.len()
    }

    fn refresh(&mut self, ip: IpAddr, new: PendingInstall) -> Option<PendingInstall> {
        let slot = self.slots.get(&ip)?;
        let (_, existing) = self.order.get_mut(slot).expect("indexed pending install");
        if new.sibling.is_some() {
            existing.sibling = new.sibling;
        }
        // A live sighting of the address itself outranks a queued re-arm:
        // the job is a learn now, with a learn's rules (a re-arm only
        // fills an unresolved row).
        if new.sibling.is_none() && new.direct == Origin::Learn && existing.direct == Origin::Rearm
        {
            existing.direct = Origin::Learn;
        }
        Some(*existing)
    }

    fn enqueue(&mut self, ip: IpAddr, intent: PendingInstall, cap: usize) -> bool {
        if self.len() >= cap {
            return false;
        }
        let slot = self.order.last_key_value().map_or(0, |(last, _)| last + 1);
        self.order.insert(slot, (ip, intent));
        self.slots.insert(ip, slot);
        true
    }

    fn remove(&mut self, ip: &IpAddr) {
        if let Some(slot) = self.slots.remove(ip) {
            self.order.remove(&slot);
        }
    }

    fn remove_evidence(&mut self, target: IpAddr, lost: IpAddr, table: &LearnedTable) -> bool {
        let Some(slot) = self.slots.get(&target) else {
            return false;
        };
        let (_, intent) = self.order.get_mut(slot).expect("indexed pending install");
        if intent.sibling == Some(lost) {
            intent.sibling = None;
        }
        if table.get(&target).is_some() || intent.sibling.is_some_and(|ip| table.get(&ip).is_some())
        {
            return false;
        }
        self.remove(&target);
        true
    }

    fn retain(&mut self, mut keep: impl FnMut(IpAddr, PendingInstall) -> bool) {
        self.order.retain(|_, (ip, origin)| {
            if keep(*ip, *origin) {
                true
            } else {
                self.slots.remove(ip);
                false
            }
        });
    }
}

#[derive(Debug, Clone)]
struct InstallJob {
    bridge_idx: usize,
    ifindex: u32,
    ip: IpAddr,
    mac: [u8; 6],
    origin: Origin,
    /// From the install decision taken at dispatch
    /// ([`crate::table::InstallReason::mode`]).
    mode: InstallMode,
}

struct PersistJob {
    bridge_idx: usize,
    path: PathBuf,
    json: String,
}

#[derive(Debug, Clone, Default)]
struct CoverageParams {
    /// `(bridge index, ifindex)` for every bridge that is up.
    bridges: Vec<(usize, u32)>,
    interval: Duration,
}

struct InFlight {
    mac: [u8; 6],
    origin: Origin,
    since: Instant,
}

struct IfaceState {
    cfg: BridgeCfg,
    ifindex: Option<u32>,
    up: bool,
    own_mac: Option<[u8; 6]>,
    own_addrs: HashSet<IpAddr>,
    table: LearnedTable,
    capture: Option<(u32, AbortHandle)>,
    socket_error: Option<String>,
    promisc_confirmed: bool,
    heard_peers: HashSet<IpAddr>,
    pending: PendingInstalls,
    in_flight: HashMap<IpAddr, InFlight>,
    /// Holddown bookkeeping for addresses installed by derivation,
    /// which are not in the learned table.
    derived_last_install: HashMap<IpAddr, Instant>,
    dirty_since: Option<Instant>,
    last_frame: Option<Instant>,
    up_since: Option<Instant>,
    route_coverage: CoverageState,
    coverage_at: Option<Instant>,
    counters: Counters,
    backpressure: Arc<AtomicU64>,
    mac_mismatch_logged: u64,
    install_failures_logged: u64,
    /// `rearm-failed` episodes by address ([`crate::rearm`]). Cleared on
    /// bring-up, whose seed starts every address afresh.
    rearms: HashMap<IpAddr, RearmState>,
    rearm_logged: u64,
}

impl IfaceState {
    fn new(cfg: BridgeCfg, cap: usize) -> Self {
        Self {
            cfg,
            ifindex: None,
            up: false,
            own_mac: None,
            own_addrs: HashSet::new(),
            table: LearnedTable::new(cap),
            capture: None,
            socket_error: None,
            promisc_confirmed: false,
            heard_peers: HashSet::new(),
            pending: PendingInstalls::default(),
            in_flight: HashMap::new(),
            derived_last_install: HashMap::new(),
            dirty_since: None,
            last_frame: None,
            up_since: None,
            route_coverage: CoverageState::Pending,
            coverage_at: None,
            counters: Counters::default(),
            backpressure: Arc::new(AtomicU64::new(0)),
            mac_mismatch_logged: 0,
            install_failures_logged: 0,
            rearms: HashMap::new(),
            rearm_logged: 0,
        }
    }

    /// A matching protected direct row establishes this address independently.
    /// Otherwise the observation must agree with the declared router's bindings.
    fn conflict(&self, mirror: &KernelMirror, ip: IpAddr, mac: [u8; 6]) -> Option<SkipReason> {
        let ifindex = self.ifindex?;
        let protected = |ip| {
            let row = mirror.get(ifindex, &ip)?;
            Some((row.mac, row.protection()?))
        };
        if let Some((held, reason)) = protected(ip) {
            return (held != Some(mac)).then_some(reason);
        }
        self.cfg.siblings_of(&ip)?.iter().find_map(|&sibling| {
            let (held, reason) = protected(sibling)?;
            (held != Some(mac)).then_some(reason)
        })
    }

    fn retire_conflict(&mut self, ip: IpAddr, reason: SkipReason, now: Instant) {
        self.table.remove(&ip);
        self.forget_evidence(ip);
        self.mark_dirty(now);
        self.counters.install(InstallOutcome::Skipped(reason));
    }

    fn purge_conflicts(&mut self, mirror: &KernelMirror, now: Instant) {
        let rejected: Vec<_> = self
            .table
            .iter()
            .filter_map(|(&ip, e)| self.conflict(mirror, ip, e.mac).map(|why| (ip, why)))
            .collect();
        for (ip, why) in rejected {
            self.retire_conflict(ip, why, now);
        }
    }

    /// A binding change can invalidate evidence for this address and its peers.
    fn reconcile_binding(&mut self, mirror: &KernelMirror, ip: IpAddr, now: Instant) {
        let affected = self
            .cfg
            .siblings_of(&ip)
            .unwrap_or(std::slice::from_ref(&ip));
        let rejected: Vec<_> = affected
            .iter()
            .filter_map(|&addr| {
                self.table
                    .get(&addr)
                    .and_then(|e| self.conflict(mirror, addr, e.mac))
                    .map(|why| (addr, why))
            })
            .collect();
        for (addr, why) in rejected {
            self.retire_conflict(addr, why, now);
        }
    }

    fn observe(&mut self, learned: frame::Learned, wall: SystemTime, now: Instant) -> Observe {
        let (outcome, evicted) =
            self.table
                .observe(learned.ip, learned.mac, learned.source, wall, now);
        if let Some(ip) = evicted {
            self.forget_evidence(ip);
            self.counters.learn(LearnOutcome::Evicted);
        }
        outcome
    }

    fn forget_evidence(&mut self, ip: IpAddr) {
        if self.pending.remove_evidence(ip, ip, &self.table) {
            self.counters.install(InstallOutcome::QueueDropped);
        }
        if let Some(siblings) = self.cfg.siblings_of(&ip) {
            for &target in siblings {
                if self.pending.remove_evidence(target, ip, &self.table) {
                    self.counters.install(InstallOutcome::QueueDropped);
                }
            }
        }
    }

    fn prune_pending(&mut self) {
        let before = self.pending.len();
        self.pending
            .retain(|ip, intent| intent.resolve(ip, &self.table).is_some());
        while self.pending.len() > self.table.cap() {
            let (_, &(ip, _)) = self.pending.order.last_key_value().unwrap();
            self.pending.remove(&ip);
        }
        self.counters.installs[InstallOutcome::QueueDropped.index()] +=
            (before - self.pending.len()) as u64;
    }

    /// Resolve the current MAC at both admission and handoff. A live row
    /// for the destination takes precedence over a declared sibling.
    fn install_job(
        &mut self,
        ip: IpAddr,
        intent: PendingInstall,
        mirror: &KernelMirror,
        now: Instant,
    ) -> Option<(Origin, u32, [u8; 6], InstallMode)> {
        let ifindex = self.ifindex.filter(|_| self.up)?;
        let Some((origin, evidence)) = intent.resolve(ip, &self.table) else {
            self.counters.install(InstallOutcome::QueueDropped);
            return None;
        };
        let last_install = match origin {
            Origin::Derived(_) => self.derived_last_install.get(&ip).copied(),
            _ => evidence.last_install,
        };
        // A seed from a persisted entry not heard since this start, and
        // a re-arm, only fill a row the kernel holds unresolved or not at
        // all: a MAC the kernel holds was learned since, and is newer.
        let fill_only = origin == Origin::Rearm || (origin == Origin::Seed && evidence.restored);
        match install_decision(
            mirror.get(ifindex, &ip),
            evidence.mac,
            last_install,
            now,
            DEFAULT_HOLDDOWN,
        ) {
            Decision::Install(InstallReason::MacDiffers) if fill_only => {
                self.counters
                    .install(InstallOutcome::Skipped(SkipReason::KernelMac));
                None
            }
            Decision::Install(reason) => Some((origin, ifindex, evidence.mac, reason.mode())),
            Decision::Skip(reason) => {
                self.counters.install(InstallOutcome::Skipped(reason));
                None
            }
        }
    }

    fn consider_install(
        &mut self,
        ip: IpAddr,
        origin: Origin,
        mirror: &KernelMirror,
        now: Instant,
    ) -> bool {
        let intent = PendingInstall::new(origin);
        if let Some(existing) = self.pending.refresh(ip, intent) {
            // A duplicate keeps its turn. Mirror state and holddown can
            // change again before the paced installer takes it.
            return self.install_job(ip, existing, mirror, now).is_some();
        }
        if self.install_job(ip, intent, mirror, now).is_none() {
            return false;
        }
        if self.pending.enqueue(ip, intent, self.table.cap()) {
            true
        } else {
            self.counters.install(InstallOutcome::QueueDropped);
            false
        }
    }

    fn next_install(
        &mut self,
        bridge_idx: usize,
        mirror: &KernelMirror,
        now: Instant,
    ) -> Option<InstallJob> {
        while let Some((_, &(ip, intent))) = self.pending.order.first_key_value() {
            if let Some((origin, ifindex, mac, mode)) = self.install_job(ip, intent, mirror, now) {
                let conflict = match origin {
                    Origin::Derived(source) => self.conflict(mirror, source, mac),
                    _ => None,
                }
                .or_else(|| self.conflict(mirror, ip, mac));
                if let Some(why) = conflict {
                    self.counters.install(InstallOutcome::Skipped(why));
                    self.pending.remove(&ip);
                    continue;
                }
                return Some(InstallJob {
                    bridge_idx,
                    ifindex,
                    ip,
                    mac,
                    origin,
                    mode,
                });
            }
            self.pending.remove(&ip);
        }
        None
    }

    fn learn_observations(
        &mut self,
        pairs: &[frame::Learned],
        mirror: &KernelMirror,
        deny_macs: &[[u8; 6]],
        wall: SystemTime,
        now: Instant,
    ) {
        self.last_frame = Some(now);
        self.counters.frame(pairs[0].source);
        // An NA can assert both a target and a source with one MAC.
        // Decide on the frame before either pair reaches the learning table.
        if let Some(why) = pairs
            .iter()
            .find_map(|l| self.conflict(mirror, l.ip, l.mac))
        {
            self.counters.install(InstallOutcome::Skipped(why));
            return;
        }
        for &l in pairs {
            if let Err(why) = admit(
                l.ip,
                l.mac,
                &self.cfg.prefixes,
                &self.own_addrs,
                self.own_mac,
                deny_macs,
            ) {
                self.counters.filter_reject(why);
                continue;
            }
            let from_persisted = self.table.get(&l.ip).is_some_and(|e| e.restored);
            let outcome = self.observe(l, wall, now);
            // Heard: a later kernel failure is a new re-arm episode.
            self.rearms.remove(&l.ip);
            // Any admitted observation counts as hearing a peer: a peer
            // restored from disk refreshes rather than appears, and a
            // peer added by hot reload may already be in the table.
            if self.cfg.peer_addrs().any(|a| a == l.ip) && self.heard_peers.insert(l.ip) {
                info!(bridge = %self.cfg.name, ip = %l.ip, "configured peer first heard");
            }
            match outcome {
                Observe::New => {
                    self.counters.learn(LearnOutcome::New);
                    self.mark_dirty(now);
                }
                Observe::Refreshed => {
                    self.counters.learn(LearnOutcome::Refreshed);
                    self.mark_dirty(now);
                }
                Observe::MacChanged { old } => {
                    self.counters.learn(LearnOutcome::MacChanged);
                    if from_persisted {
                        self.counters.seed(SeedOutcome::Replaced);
                    }
                    self.mark_dirty(now);
                    info!(
                        bridge = %self.cfg.name,
                        ip = %l.ip,
                        old = %packetframe_common::config::format_mac(old),
                        new = %packetframe_common::config::format_mac(l.mac),
                        from_persisted,
                        "learned MAC changed"
                    );
                }
            }
            self.consider_install(l.ip, Origin::Learn, mirror, now);
            // One MAC per member port: a MAC learned for one address of
            // a declared router applies to its other addresses too.
            let Some(peers) = self.cfg.siblings_of(&l.ip) else {
                continue;
            };
            // Direct bindings may legitimately differ. Derive only when every
            // protected address of this router agrees with the observation.
            if let Some(why) = peers.iter().find_map(|peer| {
                let row = mirror.get(self.ifindex?, peer)?;
                (row.mac != Some(l.mac)).then(|| row.protection()).flatten()
            }) {
                self.counters.install(InstallOutcome::Skipped(why));
                continue;
            }
            let siblings: Vec<_> = peers.iter().copied().filter(|ip| *ip != l.ip).collect();
            for s in siblings {
                if self.consider_install(s, Origin::Derived(l.ip), mirror, now) {
                    self.counters.learn(LearnOutcome::Derived);
                }
            }
        }
    }

    fn mark_dirty(&mut self, now: Instant) {
        if self.dirty_since.is_none() {
            self.dirty_since = Some(now);
        }
    }

    /// The kernel was seen holding the MAC an in-flight install wrote:
    /// by its echo, or by a re-read that found it.
    fn confirmed(&mut self, origin: Origin) {
        match origin {
            Origin::Seed => self.counters.seed(SeedOutcome::Confirmed),
            Origin::Rearm => self.counters.rearm(RearmOutcome::Confirmed),
            Origin::Learn | Origin::Derived(_) => self.counters.install(InstallOutcome::Confirmed),
        }
    }

    /// A re-arm write was refused or never echoed. The kernel may still
    /// hold the row FAILED with no further notification to come, so the
    /// address waits for its next deadline; housekeeping re-checks the
    /// row then.
    fn rearm_write_lost(&mut self, ip: IpAddr) {
        if let Some(st) = self.rearms.get_mut(&ip) {
            st.waiting = true;
        }
    }

    /// `rearm-failed` was enabled or its age raised: failures the kernel
    /// reported before are not reported again, so every learned address
    /// it holds INCOMPLETE or FAILED now waits for housekeeping to judge
    /// it under the new setting. An episode whose budget is spent stays
    /// spent; one declined as too old is judged again.
    fn rearm_rescan(&mut self, mirror: &KernelMirror) {
        let Some(ifindex) = self.ifindex.filter(|_| self.up && self.cfg.ix_mode) else {
            return;
        };
        let failed: Vec<IpAddr> = self
            .table
            .iter()
            .map(|(ip, _)| *ip)
            .filter(|ip| {
                mirror
                    .get(ifindex, ip)
                    .is_some_and(|e| matches!(e.state, NudState::Incomplete | NudState::Failed))
            })
            .collect();
        for ip in failed {
            let st = self.rearms.entry(ip).or_default();
            if st.attempts < crate::rearm::MAX_ATTEMPTS {
                st.declined = false;
                st.waiting = true;
            }
        }
    }

    /// `rearm-failed`: the kernel holds learned `ip` unresolved, or
    /// no longer holds it after failing it. Put the learned MAC back as
    /// STALE if [`RearmState::verdict`] allows; otherwise wait out the
    /// gap (housekeeping retries) or leave it to the next sighting. Only
    /// on `ix-mode` bridges, only for learned addresses, and never a
    /// second job for an address already queued or in flight. The
    /// install goes through the same dispatch-time decision as every
    /// other: a MAC the kernel confirmed meanwhile is never overridden.
    fn rearm_failed(
        &mut self,
        ip: IpAddr,
        mirror: &KernelMirror,
        max_age: Duration,
        wall: SystemTime,
        now: Instant,
    ) {
        if !self.cfg.ix_mode || !self.up {
            return;
        }
        let Some(entry) = self.table.get(&ip) else {
            return;
        };
        let (last_seen, mac) = (entry.last_seen, entry.mac);
        if self.pending.slots.contains_key(&ip) || self.in_flight.contains_key(&ip) {
            // Its own job may still land; if the kernel holds it
            // unresolved after that, housekeeping comes back to it.
            self.rearms.entry(ip).or_default().waiting = true;
            return;
        }
        let st = *self.rearms.entry(ip).or_default();
        match st.verdict(last_seen, wall, max_age, now) {
            Verdict::Now => {
                if !self.consider_install(ip, Origin::Rearm, mirror, now) {
                    // Skipped by the install decision (counted there).
                    if let Some(st) = self.rearms.get_mut(&ip) {
                        st.waiting = false;
                    }
                    return;
                }
                let st = self.rearms.entry(ip).or_default();
                st.issued(now);
                st.declined = false;
                let attempt = st.attempts;
                self.rearm_logged += 1;
                let heard_secs_ago = wall.duration_since(last_seen).unwrap_or_default().as_secs();
                let mac = packetframe_common::config::format_mac(mac);
                if self.rearm_logged <= LOG_BUDGET {
                    info!(bridge = %self.cfg.name, %ip, %mac, attempt, heard_secs_ago,
                        "kernel failed a learned neighbour; re-armed as STALE with the learned MAC");
                } else {
                    debug!(bridge = %self.cfg.name, %ip, %mac, attempt, heard_secs_ago,
                        "kernel failed a learned neighbour; re-armed as STALE with the learned MAC");
                }
            }
            Verdict::Later(_) => {
                if let Some(st) = self.rearms.get_mut(&ip) {
                    st.waiting = true;
                }
            }
            v @ (Verdict::TooOld | Verdict::Exhausted) => {
                let Some(st) = self.rearms.get_mut(&ip) else {
                    return;
                };
                st.waiting = false;
                if std::mem::replace(&mut st.declined, true) {
                    return;
                }
                let heard_secs_ago = wall.duration_since(last_seen).unwrap_or_default().as_secs();
                if v == Verdict::TooOld {
                    self.counters.rearm(RearmOutcome::TooOld);
                    debug!(bridge = %self.cfg.name, %ip, heard_secs_ago,
                        "kernel failed a learned neighbour not heard within rearm-failed; left to the next sighting");
                } else {
                    self.counters.rearm(RearmOutcome::Exhausted);
                    self.rearm_logged += 1;
                    if self.rearm_logged <= LOG_BUDGET {
                        info!(bridge = %self.cfg.name, %ip, heard_secs_ago,
                            "re-arms for this neighbour spent; left to the next sighting");
                    }
                }
            }
        }
    }
}

struct Engine {
    persist_dir: PathBuf,
    deny_macs: Vec<[u8; 6]>,
    hot: HotConfig,
    gate_cfg: Option<GateCfg>,
    bridges: Vec<IfaceState>,
    mirror: KernelMirror,
    /// The engine loop's own request connection: dumps only (the
    /// installer and the coverage sampler each own theirs).
    requests: Requests,
    /// Lost multicast notifications and the re-reads that make them good.
    resync: Resync,
    /// What each subscription asks for as its receive buffer; a re-read
    /// opens a fresh one ([`Self::resync`]).
    multicast_rcvbuf: usize,
    frame_tx: mpsc::Sender<EngineMsg>,
    install_tx: mpsc::Sender<InstallJob>,
    persist_tx: mpsc::Sender<PersistJob>,
    cov_tx: watch::Sender<CoverageParams>,
    gate_tx: watch::Sender<GateInput>,
    rs_tx: watch::Sender<RsInput>,
    gate: Option<(GateSnapshot, Instant)>,
    rs: HashMap<IpAddr, (RsCoverageSnapshot, Instant)>,
    snapshot: SharedSnapshot,
    cancel: CancellationToken,
    rr: usize,
    ticks: u64,
}

/// The running engine, as the module sees it.
pub struct EngineHandle {
    runtime: Option<Runtime>,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    snapshot: SharedSnapshot,
    ctl_tx: mpsc::UnboundedSender<EngineMsg>,
}

impl EngineHandle {
    /// Build the runtime, run the startup sequence to completion (so a
    /// netlink or socket failure is an attach error, not a log line),
    /// then spawn the pumps and the loop.
    pub fn start(config: SnoopConfig, persist_dir: PathBuf) -> Result<Self, String> {
        Self::start_with_multicast_rcvbuf(config, persist_dir, netlink::MULTICAST_RCVBUF)
    }

    /// [`Self::start`] with the multicast subscription's receive buffer
    /// chosen by the caller. For tests, which shrink it to force an
    /// overrun on demand.
    #[doc(hidden)]
    pub fn start_with_multicast_rcvbuf(
        config: SnoopConfig,
        persist_dir: PathBuf,
        multicast_rcvbuf: usize,
    ) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("packetframe-snoop")
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        let cancel = CancellationToken::new();
        let snapshot: SharedSnapshot = Arc::new(RwLock::new(Snapshot::default()));
        let (frame_tx, frame_rx) = mpsc::channel(FRAME_CHANNEL);
        let (ctl_tx, ctl_rx) = mpsc::unbounded_channel();
        let (install_tx, install_rx) = mpsc::channel(INSTALL_CHANNEL);
        let (persist_tx, persist_rx) = mpsc::channel(PERSIST_CHANNEL);
        let (cov_tx, cov_rx) = watch::channel(CoverageParams {
            bridges: Vec::new(),
            interval: config.hot.coverage_interval,
        });
        let (gate_tx, gate_rx) = watch::channel(GateInput::default());
        let (rs_tx, rs_rx) = watch::channel(RsInput::default());

        let (engine, messages, install_requests) = runtime.block_on(Engine::init(
            config,
            persist_dir,
            snapshot.clone(),
            Pumps {
                frame_tx,
                install_tx,
                persist_tx,
                cov_tx,
                gate_tx,
                rs_tx,
            },
            cancel.clone(),
            multicast_rcvbuf,
        ))?;
        let turn = Arc::new(tokio::sync::Mutex::new(()));
        // The gate takes its turn per reconcile, not per call (see
        // `gate_task`), so its runner is the bare one. It talks to bgpd
        // only (see `frr_gate::GATE_DAEMON`).
        let gate_vtysh: Arc<dyn Vtysh> =
            Arc::new(RealVtysh::from_env(GATE_VTYSH_TIMEOUT).only(frr_gate::GATE_DAEMON));
        let rs_vtysh: Arc<dyn Vtysh> = Arc::new(FrrQueue {
            inner: RealVtysh::from_env(RS_DUMP_TIMEOUT),
            turn: turn.clone(),
        });
        let tasks = vec![
            runtime.spawn(installer(install_requests, install_rx, ctl_tx.clone())),
            runtime.spawn(persister(persist_rx, ctl_tx.clone())),
            runtime.spawn(coverage_task(cov_rx, ctl_tx.clone(), cancel.clone())),
            runtime.spawn(frr_gate::gate_task(
                gate_vtysh,
                turn,
                gate_rx,
                ctl_tx.clone(),
                cancel.clone(),
            )),
            runtime.spawn(rs_task(rs_vtysh, rs_rx, ctl_tx.clone(), cancel.clone())),
            runtime.spawn(engine.run(messages, frame_rx, ctl_rx)),
        ];
        Ok(Self {
            runtime: Some(runtime),
            cancel,
            tasks,
            snapshot,
            ctl_tx,
        })
    }

    /// The last published snapshot (published every housekeeping tick).
    /// If the engine task has exited while the handle is still live
    /// (a panic, or an exit path that published nothing), every bridge
    /// is reported with a terminal error rather than the frozen last
    /// tick: nothing is being captured, installed or re-seeded.
    pub fn snapshot(&self) -> Snapshot {
        let mut s = self.snapshot.read().map(|s| s.clone()).unwrap_or_default();
        if self.runtime.is_some() && !self.cancel.is_cancelled() && self.engine_task_finished() {
            for b in &mut s.bridges {
                b.socket_error
                    .get_or_insert_with(|| "engine task exited unexpectedly".to_string());
            }
        }
        s
    }

    fn engine_task_finished(&self) -> bool {
        // The engine loop is the last task spawned in `start`.
        self.tasks.last().is_some_and(JoinHandle::is_finished)
    }

    /// Apply the hot-reloadable parts of a new configuration.
    pub fn reconfigure(&self, new: SnoopConfig) {
        let _ = self.ctl_tx.send(EngineMsg::Reconfigure(new));
    }

    /// Stop everything within the detach budget. Kernel STALE entries
    /// and the JSON cache are left in place by design.
    pub fn shutdown(mut self) {
        self.stop(SHUTDOWN_JOIN);
    }

    fn stop(&mut self, join_budget: Duration) {
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        self.cancel.cancel();
        let deadline = Instant::now() + join_budget;
        runtime.block_on(async {
            for t in self.tasks.drain(..) {
                let left = deadline.saturating_duration_since(Instant::now());
                if tokio::time::timeout(left, t).await.is_err() {
                    warn!("neigh-snoop task did not finish inside the detach budget");
                }
            }
        });
        runtime.shutdown_timeout(Duration::from_millis(200));
    }
}

/// The preserve-attach exit (SIGTERM) drops modules without `detach`,
/// so the final persist and the socket close must happen here too.
impl Drop for EngineHandle {
    fn drop(&mut self) {
        if self.runtime.is_some() {
            self.stop(Duration::from_millis(500));
        }
    }
}

/// The senders the engine loop feeds; bundled so `init` stays under
/// the argument-count lint.
struct Pumps {
    frame_tx: mpsc::Sender<EngineMsg>,
    install_tx: mpsc::Sender<InstallJob>,
    persist_tx: mpsc::Sender<PersistJob>,
    cov_tx: watch::Sender<CoverageParams>,
    gate_tx: watch::Sender<GateInput>,
    rs_tx: watch::Sender<RsInput>,
}

impl Engine {
    /// Also returns the installer's request connection, opened here so
    /// that failing to open it fails attach like every other socket.
    async fn init(
        config: SnoopConfig,
        persist_dir: PathBuf,
        snapshot: SharedSnapshot,
        pumps: Pumps,
        cancel: CancellationToken,
        multicast_rcvbuf: usize,
    ) -> Result<(Self, Messages, Requests), String> {
        let Pumps {
            frame_tx,
            install_tx,
            persist_tx,
            cov_tx,
            gate_tx,
            rs_tx,
        } = pumps;
        let now = Instant::now();
        let wall = SystemTime::now();
        let cap = config.hot.table_max as usize;
        let bridges: Vec<IfaceState> = config
            .bridges
            .iter()
            .cloned()
            .map(|b| IfaceState::new(b, cap))
            .collect();

        // Subscribe BEFORE dumping: events raised during the dumps
        //    queue on the socket and replay through the loop, and every
        //    handler is last-write-wins, so nothing is lost in between.
        let messages = netlink::subscribe(multicast_rcvbuf)
            .map_err(|e| format!("netlink multicast subscription: {e}"))?;
        let requests = Requests::new().map_err(|e| format!("netlink unicast connection: {e}"))?;
        let install_requests =
            Requests::new().map_err(|e| format!("netlink unicast connection (installer): {e}"))?;

        let mut engine = Engine {
            persist_dir,
            deny_macs: config.deny_macs.clone(),
            hot: config.hot.clone(),
            gate_cfg: config.gate.clone(),
            bridges,
            mirror: KernelMirror::default(),
            requests,
            resync: Resync::default(),
            multicast_rcvbuf,
            frame_tx,
            install_tx,
            persist_tx,
            cov_tx,
            gate_tx,
            rs_tx,
            gate: None,
            rs: HashMap::new(),
            snapshot,
            cancel,
            rr: 0,
            ticks: 0,
        };

        // Links: which configured bridges exist, their MACs, state.
        let links = engine.dump_links().await?;
        let mut present: Vec<(usize, LinkInfo)> = Vec::new();
        for l in links {
            if let Some(name) = &l.name {
                if let Some(bi) = engine.bridges.iter().position(|b| b.cfg.name == *name) {
                    let b = &mut engine.bridges[bi];
                    b.ifindex = Some(l.ifindex);
                    b.own_mac = l.mac;
                    b.promisc_confirmed = l.promisc;
                    present.push((bi, l));
                }
            }
        }
        // Own addresses and neighbours for the tracked ifindexes.
        engine.refresh_addrs_and_neighs(None).await?;

        // Legacy records need independent corroboration from the initial dump.
        for b in &mut engine.bridges {
            let path = persist::file_path(&engine.persist_dir, &b.cfg.name);
            match persist::load_with_legacy_check(
                &path,
                &b.cfg.name,
                wall,
                now,
                engine.hot.seed_max_age,
                |ip, mac| {
                    b.ifindex
                        .and_then(|i| engine.mirror.get(i, &ip))
                        .is_some_and(|e| e.corroborates_legacy(mac))
                },
            ) {
                LoadOutcome::Loaded {
                    entries,
                    expired,
                    bad_entries,
                    written_at,
                    unconfirmed_legacy,
                } => {
                    let n = entries.len();
                    for (ip, e) in entries {
                        if b.table.insert_restored(ip, e).is_some() {
                            b.counters.learn(LearnOutcome::Evicted);
                        }
                    }
                    for _ in 0..expired {
                        b.counters.seed(SeedOutcome::Expired);
                    }
                    for _ in 0..bad_entries {
                        b.counters.seed(SeedOutcome::BadEntry);
                    }
                    b.purge_conflicts(&engine.mirror, now);
                    if unconfirmed_legacy.is_some() || expired > 0 || bad_entries > 0 {
                        b.mark_dirty(now);
                    }
                    info!(
                        bridge = %b.cfg.name,
                        entries = n,
                        ?unconfirmed_legacy,
                        expired,
                        bad_entries,
                        age_secs = wall.duration_since(written_at).map(|d| d.as_secs()).unwrap_or(0),
                        "persisted neighbour table loaded"
                    );
                }
                LoadOutcome::Missing => {
                    info!(bridge = %b.cfg.name, "no persisted neighbour table; starting empty");
                }
                LoadOutcome::Unusable(why) => {
                    warn!(bridge = %b.cfg.name, %why, "persisted neighbour table ignored");
                }
            }
        }

        // Capture + seed for every bridge that is up.
        for (bi, l) in present {
            if l.up {
                engine.bring_up(bi, now).await;
            } else {
                info!(bridge = %l.name.unwrap_or_default(), "bridge present but down; waiting");
            }
        }
        for b in &engine.bridges {
            if b.ifindex.is_none() {
                info!(bridge = %b.cfg.name, "bridge absent; waiting for RTM_NEWLINK by name");
            }
        }
        // A bridge that is present and up but has no capture socket is
        // an attach failure (missing CAP_NET_RAW, membership refused),
        // not a health row: the startup contract is "attached means
        // capturing". Failures after attach keep the retry path.
        if let Some(b) = engine.bridges.iter().find(|b| b.up && b.capture.is_none()) {
            return Err(format!(
                "capture socket on {}: {}",
                b.cfg.name,
                b.socket_error.as_deref().unwrap_or("not open")
            ));
        }
        engine.publish_coverage_params();
        engine.publish_gate_input();
        engine.publish_snapshot(now);
        Ok((engine, messages, install_requests))
    }

    /// The resolved participant set for the gate (addresses on up
    /// bridges whose kernel entry resolves, link-locals excluded) and
    /// the route-server targets. Published every housekeeping tick and
    /// on link changes; the tasks idle while unconfigured.
    fn publish_gate_input(&self) {
        let mut resolved_now: HashSet<IpAddr> = HashSet::new();
        let mut targets: Vec<(usize, IpAddr)> = Vec::new();
        for (bi, b) in self.bridges.iter().enumerate() {
            let Some(ifindex) = b.ifindex.filter(|_| b.up) else {
                continue;
            };
            for (ip, e) in self.mirror.iter_ifindex(ifindex) {
                // Participants only: unicast, not link-local, and in a
                // state the kernel reached through ARP/ND (REACHABLE,
                // STALE, DELAY, PROBE). The kernel's own NOARP rows —
                // multicast groups, point-to-point peers — resolve too
                // and must never become gate entries.
                let link_local = matches!(ip, IpAddr::V6(v) if v.is_unicast_link_local());
                let participant_state = matches!(
                    e.state,
                    crate::table::NudState::Reachable
                        | crate::table::NudState::Stale
                        | crate::table::NudState::Delay
                        | crate::table::NudState::Probe
                );
                if participant_state && e.mac.is_some() && !link_local && !ip.is_multicast() {
                    resolved_now.insert(*ip);
                }
            }
            for p in b.cfg.peers.iter().filter(|p| p.route_server) {
                for a in &p.addrs {
                    targets.push((bi, *a));
                }
            }
        }
        self.gate_tx.send_replace(GateInput {
            cfg: self.gate_cfg.clone(),
            resolved_now,
        });
        self.rs_tx.send_replace(RsInput {
            targets: if self.gate_cfg.is_some() {
                targets
            } else {
                Vec::new()
            },
            interval: self.hot.rs_coverage_interval,
        });
    }

    /// Re-dump addresses and neighbours; `only` restricts the refresh
    /// to one ifindex (a recreated or newly-up bridge).
    async fn refresh_addrs_and_neighs(&mut self, only: Option<u32>) -> Result<(), String> {
        let tracked: HashMap<u32, usize> = self
            .bridges
            .iter()
            .enumerate()
            .filter_map(|(i, b)| b.ifindex.map(|ifi| (ifi, i)))
            .filter(|(ifi, _)| only.is_none_or(|o| o == *ifi))
            .collect();
        if tracked.is_empty() {
            return Ok(());
        }
        for (ifindex, ip) in self.dump_addrs().await? {
            if let Some(&bi) = tracked.get(&ifindex) {
                self.bridges[bi].own_addrs.insert(ip);
            }
        }
        for (ifindex, ip, entry) in self.dump_neighs().await? {
            if tracked.contains_key(&ifindex) {
                self.mirror.upsert(ifindex, ip, entry);
            }
        }
        for &bi in tracked.values() {
            self.bridges[bi].purge_conflicts(&self.mirror, Instant::now());
        }
        Ok(())
    }

    async fn dump_links(&mut self) -> Result<Vec<LinkInfo>, RequestError> {
        self.requests
            .run("link dump", REQUEST_TIMEOUT, |h| async move {
                netlink::dump_links(&h).await
            })
            .await
    }

    async fn dump_addrs(&mut self) -> Result<Vec<(u32, IpAddr)>, RequestError> {
        self.requests
            .run("address dump", REQUEST_TIMEOUT, |h| async move {
                netlink::dump_addrs(&h).await
            })
            .await
    }

    async fn dump_neighs(&mut self) -> Result<Vec<(u32, IpAddr, MirrorEntry)>, RequestError> {
        self.requests
            .run("neighbour dump", REQUEST_TIMEOUT, |h| async move {
                netlink::dump_neighs(&h).await
            })
            .await
    }

    /// Re-read everything the multicast groups feed, after the kernel
    /// reported notifications lost: which configured bridges exist and
    /// in what state (by name, as the events are read), then each
    /// tracked bridge's own addresses and neighbour rows, *replacing*
    /// what is held — the lost message may have been a delete. The link
    /// pass goes through the handlers the events use, so a bridge
    /// recreated, brought up or deleted while nobody was listening gets
    /// what the event would have given it (capture moved, kernel state
    /// refreshed, re-seed).
    ///
    /// An install whose echo was lost is confirmed here when the dump
    /// shows our MAC in a usable state; one the dump does not show stays
    /// in flight, for its echo or its confirmation window, as before.
    ///
    /// A bridge any of whose rows changed unheard — dropped, changed, or
    /// appeared — is re-seeded, as a bring-up would be: a bounce whose
    /// down *and* up were both lost flushed its neighbours with no event
    /// left to say so, a row that appeared unheard may be a learned
    /// address the kernel holds FAILED or with another MAC, and on a
    /// fabric that drops our broadcasts nothing else repairs either until
    /// each participant happens to speak again. The seed applies the
    /// install decision to every learned address on the bridge: a row
    /// already holding the learned MAC is left alone, a confirmed
    /// (REACHABLE/DELAY/PROBE) MAC is never overridden, and a STALE row
    /// holding another MAC is replaced once out of its holddown.
    ///
    /// The re-read opens a fresh subscription *before* its dumps and
    /// returns it, for the caller to swap in and drop the old one. After
    /// an overflow the kernel reports ENOBUFS first and then delivers what
    /// was queued before the loss, so the old socket can still hold
    /// messages older than the ones it dropped; replayed after the dumps
    /// they would undo them (a NEWNEIGH older than a lost DELNEIGH puts a
    /// flushed entry back as resolved, for good). Everything the old
    /// socket still holds predates the dumps, and everything since the
    /// new subscription began is on the new one.
    ///
    /// A dump taken during churn can skip a live entry (dumps resume by
    /// position, and a deletion ahead of the cursor moves an entry back
    /// past it), so absence is confirmed before it is acted on: a
    /// configured bridge missing from the link dump is gone only if its
    /// name no longer resolves, and a row is dropped from the mirror only
    /// if neither of two dumps holds it. A row deleted between the two is
    /// kept until its delete, which the fresh subscription carries,
    /// replays after the swap.
    async fn resync(&mut self) -> Result<Messages, String> {
        let messages = netlink::subscribe(self.multicast_rcvbuf)
            .map_err(|e| format!("fresh netlink subscription: {e}"))?;
        let links = self.dump_links().await?;
        for bi in 0..self.bridges.len() {
            let name = self.bridges[bi].cfg.name.clone();
            match links
                .iter()
                .find(|l| l.name.as_deref() == Some(name.as_str()))
            {
                Some(l) => self.on_link(l.clone()).await,
                None => match (self.bridges[bi].ifindex, netlink::ifindex_of(&name)) {
                    (Some(ifindex), None) => self.on_link_gone(ifindex),
                    (Some(_), Some(_)) => {
                        debug!(bridge = %name, "bridge missing from the link dump but present; kept");
                    }
                    (None, _) => {}
                },
            }
        }
        let tracked: Vec<(usize, u32)> = self
            .bridges
            .iter()
            .enumerate()
            .filter_map(|(bi, b)| b.ifindex.map(|ifi| (bi, ifi)))
            .collect();
        if tracked.is_empty() {
            return Ok(messages);
        }
        let mut addrs = self.dump_addrs().await?;
        addrs.extend(self.dump_addrs().await?);
        let mut neighs: HashMap<(u32, IpAddr), MirrorEntry> = HashMap::new();
        for (ifindex, ip, e) in self.dump_neighs().await? {
            neighs.insert((ifindex, ip), e);
        }
        // The later dump wins where both hold a row.
        for (ifindex, ip, e) in self.dump_neighs().await? {
            neighs.insert((ifindex, ip), e);
        }
        for (bi, ifindex) in tracked {
            self.bridges[bi].own_addrs = addrs
                .iter()
                .filter(|(i, _)| *i == ifindex)
                .map(|(_, ip)| *ip)
                .collect();
            let delta = self.mirror.replace_ifindex(
                ifindex,
                neighs
                    .iter()
                    .filter(|((i, _), _)| *i == ifindex)
                    .map(|((_, ip), e)| (*ip, *e)),
            );
            // Only a usable entry holding our MAC confirms: an install
            // still queued can find the kernel holding that MAC in FAILED,
            // the very state it was sent to repair.
            let b = &mut self.bridges[bi];
            b.purge_conflicts(&self.mirror, Instant::now());
            let heard: Vec<IpAddr> = b
                .in_flight
                .iter()
                .filter(|(ip, p)| {
                    self.mirror
                        .get(ifindex, ip)
                        .is_some_and(|e| e.resolves() && e.mac == Some(p.mac))
                })
                .map(|(ip, _)| *ip)
                .collect();
            for ip in &heard {
                if let Some(p) = b.in_flight.remove(ip) {
                    b.confirmed(p.origin);
                }
            }
            if !delta.is_empty() || !heard.is_empty() {
                info!(
                    bridge = %b.cfg.name,
                    removed = delta.removed,
                    added = delta.added,
                    changed = delta.changed,
                    confirmed = heard.len(),
                    "neighbour mirror re-read after lost notifications"
                );
            }
            if b.up && !delta.is_empty() {
                self.seed(bi, Instant::now());
            }
        }
        Ok(messages)
    }

    fn publish_coverage_params(&self) {
        // Link changes also change the gate's participant set and the
        // route-server targets.
        self.publish_gate_input();
        let bridges = self
            .bridges
            .iter()
            .enumerate()
            .filter(|(_, b)| b.up)
            .filter_map(|(i, b)| b.ifindex.map(|ifi| (i, ifi)))
            .collect();
        self.cov_tx.send_replace(CoverageParams {
            bridges,
            interval: self.hot.coverage_interval,
        });
    }

    async fn run(
        mut self,
        mut messages: Messages,
        mut frame_rx: mpsc::Receiver<EngineMsg>,
        mut ctl_rx: mpsc::UnboundedReceiver<EngineMsg>,
    ) {
        let mut install_tick = tokio::time::interval(self.hot.install_period());
        install_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut housekeeping = tokio::time::interval(HOUSEKEEPING);
        housekeeping.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    self.shutdown();
                    return;
                }
                // The two handlers that await netlink race the cancel:
                // a dump in flight (bounded, but at 30 s) must not keep
                // detach past its budget, nor the final persist on the
                // way out from running. Cut short, the loop comes round
                // to the cancel arm above.
                next = messages.next() => match next {
                    Some((pkt, _)) => {
                        let cancel = self.cancel.clone();
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => {}
                            _ = self.on_netlink(pkt) => {}
                        }
                    }
                    None => {
                        warn!("netlink multicast stream closed; neigh-snoop engine stopping");
                        self.fail_terminal("netlink multicast stream closed; engine stopped");
                        self.shutdown();
                        return;
                    }
                },
                Some(msg) = frame_rx.recv() => self.on_msg(msg).await,
                Some(msg) = ctl_rx.recv() => {
                    let before = self.hot.install_period();
                    self.on_msg(msg).await;
                    if self.hot.install_period() != before {
                        install_tick = tokio::time::interval(self.hot.install_period());
                        install_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
                    }
                }
                _ = install_tick.tick() => self.install_one(),
                _ = housekeeping.tick() => {
                    let cancel = self.cancel.clone();
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => {}
                        fresh = self.housekeeping() => {
                            // A completed re-read's subscription replaces
                            // the old one, and whatever the old one still
                            // held goes with it (see `resync`).
                            if let Some(fresh) = fresh {
                                messages = fresh;
                            }
                        }
                    }
                }
            }
        }
    }

    // --- netlink events --------------------------------------------------

    async fn on_netlink(&mut self, pkt: NetlinkMessage<RouteNetlinkMessage>) {
        match pkt.payload {
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(m)) => {
                self.on_link(netlink::link_info(&m)).await;
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(m)) => {
                self.on_link_gone(m.header.index);
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(m)) => {
                if let Some((ifindex, ip, entry)) = netlink::neigh_of(&m) {
                    self.on_neigh(ifindex, ip, Some(entry));
                }
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelNeighbour(m)) => {
                if let Some((ifindex, ip, _)) = netlink::neigh_of(&m) {
                    self.on_neigh(ifindex, ip, None);
                }
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewAddress(m)) => {
                if let Some((ifindex, ip)) = netlink::addr_of(&m) {
                    if let Some(b) = self.bridges.iter_mut().find(|b| b.ifindex == Some(ifindex)) {
                        b.own_addrs.insert(ip);
                    }
                }
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelAddress(m)) => {
                if let Some((ifindex, ip)) = netlink::addr_of(&m) {
                    if let Some(b) = self.bridges.iter_mut().find(|b| b.ifindex == Some(ifindex)) {
                        b.own_addrs.remove(&ip);
                    }
                }
            }
            NetlinkPayload::Error(e) => warn!(?e, "netlink error on the multicast socket"),
            NetlinkPayload::Overrun(_) => self.on_overrun(),
            _ => {}
        }
    }

    /// The receive buffer overflowed and the kernel dropped notifications
    /// (netlink-proto's rendering of ENOBUFS). Which ones is unknowable
    /// and none is resent, so a re-read is owed; housekeeping runs it,
    /// which coalesces a burst of these into one.
    fn on_overrun(&mut self) {
        if self.resync.overrun() {
            warn!(
                "netlink notifications lost (receive buffer overrun); re-reading links, \
                 addresses and neighbours"
            );
            // Say so now, not at the next housekeeping tick: a message
            // storm can hold that off for as long as it lasts. Once per
            // episode, so a burst of overruns costs one publish.
            self.publish_snapshot(Instant::now());
        }
    }

    async fn on_link(&mut self, info: LinkInfo) {
        let Some(name) = info.name.as_deref() else {
            return;
        };
        let Some(bi) = self.bridges.iter().position(|b| b.cfg.name == name) else {
            return;
        };
        let now = Instant::now();
        let b = &mut self.bridges[bi];
        match b.ifindex {
            Some(old) if old != info.ifindex => {
                // Destroyed and recreated under the same name: the old
                // socket receives nothing, and every kernel row for the
                // old ifindex is gone.
                info!(bridge = %name, old, new = info.ifindex, "bridge recreated");
                b.counters.link_event(LinkEvent::Recreated);
                self.close_capture(bi);
                self.mirror.purge_ifindex(old);
                let b = &mut self.bridges[bi];
                b.own_addrs.clear();
                b.in_flight.clear();
                // Rate-limited jobs still queued target the dead ifindex
                // and would also block the re-seed's enqueue by dedup.
                b.pending = PendingInstalls::default();
                b.ifindex = Some(info.ifindex);
                b.own_mac = info.mac;
                b.promisc_confirmed = info.promisc;
                b.up = false;
                b.up_since = None;
                if info.up {
                    self.bring_up(bi, now).await;
                }
                self.publish_coverage_params();
            }
            Some(_) => {
                if info.mac.is_some() {
                    b.own_mac = info.mac;
                }
                b.promisc_confirmed = info.promisc;
                if !b.up && info.up {
                    self.bring_up(bi, now).await;
                    self.publish_coverage_params();
                } else if b.up && !info.up {
                    // Down or without carrier (see `LinkInfo::up`); a
                    // carrier loss has flushed its neighbours already.
                    info!(bridge = %name, "bridge down or without carrier");
                    b.up = false;
                    b.up_since = None;
                    b.counters.link_event(LinkEvent::Down);
                    self.publish_coverage_params();
                }
            }
            None => {
                info!(bridge = %name, ifindex = info.ifindex, "bridge appeared");
                b.ifindex = Some(info.ifindex);
                b.own_mac = info.mac;
                b.promisc_confirmed = info.promisc;
                if info.up {
                    self.bring_up(bi, now).await;
                    self.publish_coverage_params();
                }
            }
        }
    }

    fn on_link_gone(&mut self, ifindex: u32) {
        let Some(bi) = self.bridges.iter().position(|b| b.ifindex == Some(ifindex)) else {
            return;
        };
        info!(bridge = %self.bridges[bi].cfg.name, ifindex, "bridge deleted; keeping the learned table");
        self.close_capture(bi);
        self.mirror.purge_ifindex(ifindex);
        let b = &mut self.bridges[bi];
        b.ifindex = None;
        b.up = false;
        b.up_since = None;
        b.own_addrs.clear();
        b.in_flight.clear();
        b.pending = PendingInstalls::default();
        b.counters.link_event(LinkEvent::Down);
        self.publish_coverage_params();
    }

    /// The bridge is (now) up: refresh its kernel state, open the
    /// capture if none is bound to this ifindex, seed from the table.
    async fn bring_up(&mut self, bi: usize, now: Instant) {
        let ifindex = match self.bridges[bi].ifindex {
            Some(i) => i,
            None => return,
        };
        {
            let b = &mut self.bridges[bi];
            b.up = true;
            b.up_since = Some(now);
            b.counters.link_event(LinkEvent::Up);
        }
        if let Err(e) = self.refresh_addrs_and_neighs(Some(ifindex)).await {
            warn!(bridge = %self.bridges[bi].cfg.name, error = %e, "kernel state refresh failed");
        }
        self.open_capture(bi);
        // The seed below covers every learned address; re-arm budgets
        // start afresh from it.
        self.bridges[bi].rearms.clear();
        self.seed(bi, now);
        info!(
            bridge = %self.bridges[bi].cfg.name,
            ifindex,
            entries = self.bridges[bi].table.len(),
            queued = self.bridges[bi].pending.len(),
            "bridge up; capture open and seed queued"
        );
    }

    fn open_capture(&mut self, bi: usize) {
        let Some(ifindex) = self.bridges[bi].ifindex else {
            return;
        };
        if matches!(self.bridges[bi].capture, Some((i, _)) if i == ifindex) {
            return;
        }
        self.close_capture(bi);
        match capture::open_capture(ifindex) {
            Ok(fd) => {
                let b = &mut self.bridges[bi];
                let task = tokio::spawn(run_pump(
                    fd,
                    bi,
                    ifindex,
                    self.frame_tx.clone(),
                    b.backpressure.clone(),
                    self.cancel.clone(),
                ));
                b.capture = Some((ifindex, task.abort_handle()));
                b.socket_error = None;
            }
            Err(e) => {
                let b = &mut self.bridges[bi];
                let msg = e.to_string();
                if b.socket_error.as_deref() != Some(&msg) {
                    warn!(bridge = %b.cfg.name, ifindex, error = %msg, "capture socket failed");
                }
                b.socket_error = Some(msg);
                b.counters.socket_errors += 1;
            }
        }
    }

    fn close_capture(&mut self, bi: usize) {
        if let Some((_, abort)) = self.bridges[bi].capture.take() {
            abort.abort();
        }
    }

    fn seed(&mut self, bi: usize, now: Instant) {
        self.purge_inadmissible(bi, now);
        let b = &mut self.bridges[bi];
        let entries: Vec<_> = b.table.iter().map(|(ip, _)| *ip).collect();
        for ip in entries {
            b.consider_install(ip, Origin::Seed, &self.mirror, now);
        }
    }

    /// Drop learned entries the current admission policy rejects. The
    /// table outlives the policy (persisted across restarts, kept across
    /// hot reloads), so a narrowed prefix or a new deny-mac must apply
    /// to what is already held before any of it is re-seeded.
    fn purge_inadmissible(&mut self, bi: usize, now: Instant) {
        let b = &mut self.bridges[bi];
        let rejected: Vec<(IpAddr, FilterReject)> = b
            .table
            .iter()
            .filter_map(|(ip, e)| {
                admit(
                    *ip,
                    e.mac,
                    &b.cfg.prefixes,
                    &b.own_addrs,
                    b.own_mac,
                    &self.deny_macs,
                )
                .err()
                .map(|why| (*ip, why))
            })
            .collect();
        if rejected.is_empty() {
            return;
        }
        for (ip, why) in &rejected {
            b.table.remove(ip);
            b.forget_evidence(*ip);
            b.counters.filter_reject(*why);
        }
        b.mark_dirty(now);
        info!(
            bridge = %b.cfg.name,
            dropped = rejected.len(),
            "learned entries outside the current admission policy dropped"
        );
    }

    fn on_neigh(&mut self, ifindex: u32, ip: IpAddr, entry: Option<MirrorEntry>) {
        let Some(bi) = self.bridges.iter().position(|b| b.ifindex == Some(ifindex)) else {
            return;
        };
        let protected_mac = |row: MirrorEntry| row.protection().map(|_| row.mac);
        let old = self
            .mirror
            .get(ifindex, &ip)
            .copied()
            .and_then(protected_mac);
        let new = entry.and_then(protected_mac);
        match entry {
            None => {
                self.mirror.remove(ifindex, &ip);
            }
            Some(e) => {
                self.mirror.upsert(ifindex, ip, e);
                let b = &mut self.bridges[bi];
                if let Some(p) = b.in_flight.remove(&ip) {
                    match e.mac {
                        Some(m) if m == p.mac => b.confirmed(p.origin),
                        Some(_) => b.counters.install(InstallOutcome::Overridden),
                        // An echo without a link-layer address: not ours;
                        // keep waiting for the real one.
                        None => {
                            b.in_flight.insert(ip, p);
                        }
                    }
                }
            }
        }
        if old != new {
            self.bridges[bi].reconcile_binding(&self.mirror, ip, Instant::now());
        }
        match entry.map(|e| e.state) {
            // The kernel confirmed it: a later failure is a new episode.
            Some(NudState::Reachable) => {
                self.bridges[bi].rearms.remove(&ip);
            }
            Some(NudState::Incomplete | NudState::Failed) => {
                if let Some(max_age) = self.hot.rearm_failed {
                    self.bridges[bi].rearm_failed(
                        ip,
                        &self.mirror,
                        max_age,
                        SystemTime::now(),
                        Instant::now(),
                    );
                }
            }
            _ => {}
        }
    }

    // --- engine messages -------------------------------------------------

    async fn on_msg(&mut self, msg: EngineMsg) {
        match msg {
            EngineMsg::Frame {
                bridge_idx,
                ifindex,
                pkt_type,
                bytes,
            } => self.on_frame(bridge_idx, ifindex, pkt_type, &bytes),
            EngineMsg::CaptureEnded {
                bridge_idx,
                ifindex,
                error,
            } => {
                let Some(b) = self.bridges.get_mut(bridge_idx) else {
                    return;
                };
                if !matches!(b.capture, Some((i, _)) if i == ifindex) {
                    return; // an old pump; already replaced
                }
                b.capture = None;
                if let Some(e) = error {
                    warn!(bridge = %b.cfg.name, ifindex, error = %e, "capture ended with error");
                    b.socket_error = Some(e);
                    b.counters.socket_errors += 1;
                }
            }
            EngineMsg::InstallFailed {
                bridge_idx,
                ip,
                error,
            } => {
                let Some(b) = self.bridges.get_mut(bridge_idx) else {
                    return;
                };
                match b.in_flight.remove(&ip).map(|p| p.origin) {
                    Some(Origin::Seed) => b.counters.seed(SeedOutcome::Failed),
                    Some(Origin::Rearm) => {
                        b.counters.rearm(RearmOutcome::Failed);
                        b.rearm_write_lost(ip);
                    }
                    _ => b.counters.install(InstallOutcome::Failed),
                }
                b.install_failures_logged += 1;
                if b.install_failures_logged <= LOG_BUDGET {
                    warn!(bridge = %b.cfg.name, %ip, error = %error, "neighbour install failed");
                } else {
                    debug!(bridge = %b.cfg.name, %ip, error = %error, "neighbour install failed");
                }
            }
            EngineMsg::PersistDone { bridge_idx, result } => {
                let Some(b) = self.bridges.get_mut(bridge_idx) else {
                    return;
                };
                match result {
                    Ok(()) => b.counters.persist(PersistOutcome::Written),
                    Err(e) => {
                        b.counters.persist(PersistOutcome::Failed);
                        warn!(bridge = %b.cfg.name, error = %e, "persist failed; will retry on next change");
                        b.mark_dirty(Instant::now());
                    }
                }
            }
            EngineMsg::Coverage {
                bridge_idx,
                ifindex,
                result,
            } => {
                let Some(b) = self.bridges.get(bridge_idx) else {
                    return;
                };
                if b.ifindex != Some(ifindex) {
                    return; // sampled a device that has since gone
                }
                let now = Instant::now();
                let state = match result {
                    // A route naming a nexthop id the object dump did not
                    // return means the two dumps raced; reporting the
                    // remaining set as coverage would read as complete.
                    Ok(sample) if sample.unknown_ids > 0 => CoverageState::Unavailable(format!(
                        "{} routes reference nexthop ids missing from the object dump; retrying next tick",
                        sample.unknown_ids
                    )),
                    Ok(sample) => {
                        let (ratio, unresolved) = coverage::join_coverage(
                            &sample.nexthops,
                            ifindex,
                            &self.mirror,
                            UNRESOLVED_SAMPLE_MAX,
                        );
                        debug!(
                            bridge = %b.cfg.name,
                            nexthops = ratio.total,
                            resolved = ratio.resolved,
                            objects = sample.nexthop_objects,
                            routes = sample.routes_seen,
                            unknown_ids = sample.unknown_ids,
                            dump_ms = sample.dump_ms,
                            "coverage sample"
                        );
                        CoverageState::Measured(Coverage {
                            nexthops: ratio,
                            unresolved_sample: unresolved,
                            nexthop_objects: sample.nexthop_objects,
                            routes_seen: sample.routes_seen,
                            dump_ms: sample.dump_ms,
                            age_secs: 0,
                        })
                    }
                    Err(e) => CoverageState::Unavailable(e),
                };
                let b = &mut self.bridges[bridge_idx];
                b.route_coverage = state;
                b.coverage_at = Some(now);
            }
            EngineMsg::Gate(snap) => {
                self.gate = Some((snap, Instant::now()));
            }
            EngineMsg::RsRoutes {
                bridge_idx,
                rs,
                result,
            } => {
                let Some(b) = self.bridges.get(bridge_idx) else {
                    return;
                };
                // A dump can outlive a hot reload that removed or moved
                // this route server; `reconfigure` already dropped its
                // row, and a late result must not resurrect it.
                if !b
                    .cfg
                    .peers
                    .iter()
                    .any(|p| p.route_server && p.addrs.contains(&rs))
                {
                    debug!(%rs, "route-server result for a peer no longer configured; dropped");
                    return;
                }
                let now = Instant::now();
                let snap = match (result, b.ifindex) {
                    (Ok((received, dump_ms)), Some(ifindex)) => {
                        let j = rs_coverage::join(
                            &received.routes,
                            &b.cfg,
                            ifindex,
                            &self.mirror,
                            UNRESOLVED_SAMPLE_MAX,
                        );
                        debug!(
                            %rs,
                            received = j.received_prefixes,
                            nexthops = j.nexthops.total,
                            resolved = j.nexthops.resolved,
                            demoted = j.demoted_prefixes,
                            dump_ms,
                            "route-server coverage sample"
                        );
                        RsCoverageSnapshot {
                            rs,
                            bridge: b.cfg.name.clone(),
                            received_prefixes: j.received_prefixes + received.unparsed,
                            unparsed_prefixes: received.unparsed,
                            nexthops: j.nexthops,
                            unresolved_nexthops: j.unresolved_nexthops,
                            demoted_prefixes: j.demoted_prefixes,
                            dump_ms,
                            age_secs: 0,
                            error: None,
                        }
                    }
                    (Ok(_), None) => return,
                    (Err(e), _) => {
                        let prev = self.rs.get(&rs).map(|(s, _)| s.clone());
                        let mut snap = prev.unwrap_or(RsCoverageSnapshot {
                            rs,
                            bridge: b.cfg.name.clone(),
                            received_prefixes: 0,
                            unparsed_prefixes: 0,
                            nexthops: crate::snapshot::Ratio::default(),
                            unresolved_nexthops: Vec::new(),
                            demoted_prefixes: 0,
                            dump_ms: 0,
                            age_secs: 0,
                            error: None,
                        });
                        warn!(%rs, error = %e, "route-server received-routes dump failed");
                        snap.error = Some(e);
                        snap
                    }
                };
                self.rs.insert(rs, (snap, now));
            }
            EngineMsg::Reconfigure(new) => self.reconfigure(new),
        }
    }

    fn on_frame(&mut self, bi: usize, ifindex: u32, pkt_type: u8, bytes: &[u8]) {
        let now = Instant::now();
        let wall = SystemTime::now();
        let Some(b) = self.bridges.get_mut(bi) else {
            return;
        };
        if b.ifindex != Some(ifindex) {
            return; // from a socket bound to a device that is gone
        }
        if pkt_type == PACKET_OUTGOING {
            b.counters.frames_outgoing_dropped += 1;
            return;
        }
        let pairs = match frame::parse_frame(bytes) {
            Ok(p) => p,
            Err(r) => {
                b.counters.parse_reject(&r);
                // Both are the spoof-shaped reject: the one field a
                // participant can forge past the fabric's source-MAC
                // port security. Worth a bounded WARN, not just a counter.
                let which = match r {
                    Reject::ShaMismatch => Some("ARP sender MAC"),
                    Reject::LlaoMismatch => Some("ND link-layer option"),
                    _ => None,
                };
                if let Some(which) = which {
                    b.mac_mismatch_logged += 1;
                    if b.mac_mismatch_logged <= LOG_BUDGET {
                        warn!(bridge = %b.cfg.name, "{which} disagrees with the Ethernet source; frame dropped");
                    }
                }
                return;
            }
        };
        b.learn_observations(&pairs, &self.mirror, &self.deny_macs, wall, now);
    }

    /// One paced install: round-robin across bridges so a seed on one
    /// bridge cannot starve live learns on another.
    ///
    /// A job can sit in `pending` for a while under the rate limit, so
    /// the decision is taken again at dispatch against the *current*
    /// table MAC and mirror state: a MAC learned after the enqueue
    /// replaces the queued one, and a kernel entry that became
    /// REACHABLE, PERMANENT or NOARP meanwhile is left alone. Jobs whose
    /// device is gone are dropped. Skipped jobs cost no netlink write,
    /// so the scan continues to the next dispatchable job.
    fn install_one(&mut self) {
        let n = self.bridges.len();
        if n == 0 {
            return;
        }
        let now = Instant::now();
        for k in 0..n {
            let bi = (self.rr + k) % n;
            let job = self.bridges[bi].next_install(bi, &self.mirror, now);
            let Some(job) = job else {
                continue;
            };
            self.rr = (bi + 1) % n;
            match self.install_tx.try_send(job.clone()) {
                Ok(()) => {
                    let b = &mut self.bridges[bi];
                    b.pending.remove(&job.ip);
                    b.in_flight.insert(
                        job.ip,
                        InFlight {
                            mac: job.mac,
                            origin: job.origin,
                            since: now,
                        },
                    );
                    match job.origin {
                        Origin::Seed => b.counters.seed(SeedOutcome::Requested),
                        Origin::Rearm => b.counters.rearm(RearmOutcome::Requested),
                        Origin::Learn | Origin::Derived(_) => {
                            b.counters.install(InstallOutcome::Requested)
                        }
                    }
                    match job.origin {
                        Origin::Derived(_) => {
                            b.derived_last_install.insert(job.ip, now);
                        }
                        _ => {
                            if let Some(e) = b.table.get_mut(&job.ip) {
                                e.last_install = Some(now);
                            }
                        }
                    }
                }
                // A full handoff keeps the same FIFO slot for the next tick.
                Err(mpsc::error::TrySendError::Full(_)) => {}
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.bridges[bi].pending.remove(&job.ip);
                }
            }
            return;
        }
    }

    // --- housekeeping ----------------------------------------------------

    /// Returns the fresh subscription of a re-read that completed, for the
    /// run loop to swap in.
    async fn housekeeping(&mut self) -> Option<Messages> {
        let mut fresh = None;
        // First, so an install whose echo was lost is confirmed from the
        // re-read before the expiry below calls it unconfirmed.
        if self.resync.due(Instant::now()) {
            self.resync.start(Instant::now());
            // Published before the dumps, which can take several bounded
            // waits: until the re-read ends, health and metrics say the
            // mirror is owed one, not the last state before the loss.
            self.publish_snapshot(Instant::now());
            match self.resync().await {
                Ok(messages) => {
                    info!("netlink re-read complete; kernel mirror current");
                    fresh = Some(messages);
                    self.resync.finish(Ok(()));
                }
                Err(e) => {
                    warn!(error = %e, "netlink re-read failed; retrying");
                    self.resync.finish(Err(e));
                }
            }
        }
        let now = Instant::now();
        self.ticks += 1;
        for bi in 0..self.bridges.len() {
            let b = &mut self.bridges[bi];
            b.prune_pending();
            let expired: Vec<IpAddr> = b
                .in_flight
                .iter()
                .filter(|(_, p)| now.duration_since(p.since) > CONFIRM_WINDOW)
                .map(|(ip, _)| *ip)
                .collect();
            for ip in expired {
                if let Some(p) = b.in_flight.remove(&ip) {
                    match p.origin {
                        Origin::Seed => b.counters.seed(SeedOutcome::Unconfirmed),
                        Origin::Rearm => {
                            b.counters.rearm(RearmOutcome::Unconfirmed);
                            b.rearm_write_lost(ip);
                        }
                        Origin::Learn | Origin::Derived(_) => {
                            b.counters.install(InstallOutcome::Unconfirmed)
                        }
                    }
                }
            }
            self.rearm_due(bi, now);
            let b = &self.bridges[bi];
            if b.dirty_since
                .is_some_and(|t| now.duration_since(t) >= PERSIST_DEBOUNCE)
            {
                self.request_persist(bi, now);
            }
            let b = &self.bridges[bi];
            if b.up && b.capture.is_none() && b.ifindex.is_some() {
                self.open_capture(bi);
            }
        }
        // Raising promiscuity through a socket membership changes the
        // device flags without an RTM_NEWLINK, so the echo never comes;
        // confirm it from a link dump instead, once per bridge until seen.
        if self
            .bridges
            .iter()
            .any(|b| b.up && b.capture.is_some() && !b.promisc_confirmed)
        {
            if let Ok(links) = self.dump_links().await {
                for l in links {
                    if let Some(b) = self
                        .bridges
                        .iter_mut()
                        .find(|b| b.ifindex == Some(l.ifindex))
                    {
                        b.promisc_confirmed = l.promisc;
                    }
                }
            }
        }
        self.publish_gate_input();
        self.publish_snapshot(now);
        if self.ticks.is_multiple_of(STATS_EVERY_TICKS) {
            for b in &self.bridges {
                let confirmed = b.counters.installs[InstallOutcome::Confirmed.index()]
                    + b.counters.seeds[SeedOutcome::Confirmed.index()];
                info!(
                    bridge = %b.cfg.name,
                    link = b.link_state().label(),
                    entries = b.table.len(),
                    installs_confirmed = confirmed,
                    mac_conflicts = b.counters.installs
                        [InstallOutcome::Skipped(crate::table::SkipReason::MacConflict).index()],
                    backlog = b.pending.len(),
                    in_flight = b.in_flight.len(),
                    never_heard = b.cfg.peer_addrs().filter(|a| !b.heard_peers.contains(a)).count(),
                    "neigh-snoop stats"
                );
            }
        }
        fresh
    }

    /// Re-arms that waited out their gap: due now, and the kernel still
    /// holds the address unresolved or not at all. Episodes of addresses
    /// that left the table are dropped; with `rearm-failed` off, all are.
    fn rearm_due(&mut self, bi: usize, now: Instant) {
        let b = &mut self.bridges[bi];
        let Some(max_age) = self.hot.rearm_failed else {
            b.rearms.clear();
            return;
        };
        let table = &b.table;
        b.rearms.retain(|ip, _| table.get(ip).is_some());
        let Some(ifindex) = b.ifindex.filter(|_| b.up && b.cfg.ix_mode) else {
            return;
        };
        let due: Vec<IpAddr> = b
            .rearms
            .iter()
            .filter(|(_, st)| st.is_due(now))
            .map(|(ip, _)| *ip)
            .collect();
        let wall = SystemTime::now();
        for ip in due {
            let unresolved = self
                .mirror
                .get(ifindex, &ip)
                .is_none_or(|e| matches!(e.state, NudState::Incomplete | NudState::Failed));
            if unresolved {
                b.rearm_failed(ip, &self.mirror, max_age, wall, now);
            } else if let Some(st) = b.rearms.get_mut(&ip) {
                st.waiting = false;
            }
        }
    }

    fn request_persist(&mut self, bi: usize, now: Instant) {
        let b = &mut self.bridges[bi];
        let json = persist::to_json(&b.table, &b.cfg.name, SystemTime::now());
        let job = PersistJob {
            bridge_idx: bi,
            path: persist::file_path(&self.persist_dir, &b.cfg.name),
            json,
        };
        match self.persist_tx.try_send(job) {
            Ok(()) => b.dirty_since = None,
            Err(mpsc::error::TrySendError::Full(_)) => b.dirty_since = Some(now),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                b.counters.persist(PersistOutcome::Failed);
                b.dirty_since = None;
            }
        }
    }

    fn reconfigure(&mut self, new: SnoopConfig) {
        let now = Instant::now();
        for nb in &new.bridges {
            if let Some(b) = self.bridges.iter_mut().find(|b| b.cfg.name == nb.name) {
                b.cfg.prefixes = nb.prefixes.clone();
                b.cfg.peers = nb.peers.clone();
            }
        }
        self.deny_macs = new.deny_macs.clone();
        for bi in 0..self.bridges.len() {
            self.purge_inadmissible(bi, now);
            let b = &mut self.bridges[bi];
            b.purge_conflicts(&self.mirror, now);
            // A regrouped peer no longer vouches for a former sibling.
            // Keep any independent evidence for the target itself.
            for (target, intent) in b.pending.order.values_mut() {
                if intent.sibling.is_some_and(|source| {
                    !b.cfg
                        .siblings_of(&source)
                        .is_some_and(|group| group.contains(target))
                }) {
                    intent.sibling = None;
                }
            }
        }
        if new.hot.table_max != self.hot.table_max {
            for b in &mut self.bridges {
                let evicted = b.table.set_cap(new.hot.table_max as usize);
                for _ in &evicted {
                    b.counters.learn(LearnOutcome::Evicted);
                }
                if !evicted.is_empty() {
                    b.mark_dirty(now);
                }
            }
        }
        for b in &mut self.bridges {
            b.prune_pending();
        }
        let rearm_widened = match (self.hot.rearm_failed, new.hot.rearm_failed) {
            (None, Some(_)) => true,
            (Some(old), Some(new)) => new > old,
            _ => false,
        };
        self.hot = new.hot.clone();
        if rearm_widened {
            for b in &mut self.bridges {
                b.rearm_rescan(&self.mirror);
            }
        }
        // Presence and list names are restart-only (refused upstream);
        // interval and remove-after are hot.
        self.gate_cfg = new.gate.clone();
        // Route servers that disappeared from config leave the report.
        let still: HashSet<IpAddr> = new
            .bridges
            .iter()
            .flat_map(|b| b.peers.iter().filter(|p| p.route_server))
            .flat_map(|p| p.addrs.iter().copied())
            .collect();
        self.rs.retain(|rs, _| still.contains(rs));
        self.publish_coverage_params();
        info!("neigh-snoop hot configuration applied");
    }

    fn publish_snapshot(&mut self, now: Instant) {
        let bridges = self
            .bridges
            .iter()
            .map(|b| {
                let mut counters = b.counters.clone();
                counters.frames_backpressure_dropped = b.backpressure.load(Ordering::Relaxed);
                // Silence is measured from the later of the last frame
                // and the last bring-up, so time spent down does not
                // count against a bridge that just came back.
                let silent_secs = if b.up {
                    match (b.last_frame, b.up_since) {
                        (Some(f), Some(u)) => Some(f.max(u)),
                        (f, u) => f.or(u),
                    }
                    .map(|t| now.duration_since(t).as_secs())
                } else {
                    None
                };
                let mut route_coverage = b.route_coverage.clone();
                if let (CoverageState::Measured(c), Some(at)) = (&mut route_coverage, b.coverage_at)
                {
                    c.age_secs = now.duration_since(at).as_secs();
                }
                let participant_coverage = match b.ifindex {
                    Some(ifi) => coverage::participant_coverage(&b.table, ifi, &self.mirror),
                    None => crate::snapshot::Ratio {
                        resolved: 0,
                        total: b.table.len() as u64,
                    },
                };
                let mut never_heard: Vec<IpAddr> = b
                    .cfg
                    .peer_addrs()
                    .filter(|a| !b.heard_peers.contains(a))
                    .collect();
                never_heard.sort();
                IfaceSnapshot {
                    name: b.cfg.name.clone(),
                    ifindex: b.ifindex,
                    link: b.link_state(),
                    promisc_confirmed: b.promisc_confirmed,
                    socket_error: b.socket_error.clone(),
                    silent_secs,
                    table_entries: b.table.len() as u64,
                    install_backlog: b.pending.len() as u64,
                    peers_total: b.cfg.peer_addrs().count() as u64,
                    never_heard,
                    route_coverage,
                    participant_coverage,
                    counters,
                }
            })
            .collect();
        let gate = self.gate.as_ref().map(|(g, at)| {
            let mut g = g.clone();
            g.age_secs = now.duration_since(*at).as_secs();
            g
        });
        let mut rs: Vec<RsCoverageSnapshot> = self
            .rs
            .values()
            .map(|(r, at)| {
                let mut r = r.clone();
                r.age_secs = now.duration_since(*at).as_secs();
                r
            })
            .collect();
        rs.sort_by_key(|r| r.rs);
        if let Ok(mut s) = self.snapshot.write() {
            *s = Snapshot {
                bridges,
                gate,
                rs,
                netlink: self.resync.snapshot(),
            };
        }
    }

    /// The engine is exiting for a reason other than detach: stamp
    /// every bridge with the error so the last published snapshot reads
    /// Unhealthy instead of freezing on "capturing".
    fn fail_terminal(&mut self, why: &str) {
        for b in &mut self.bridges {
            b.socket_error = Some(why.to_string());
            b.counters.socket_errors += 1;
        }
    }

    /// Cancelled: close every socket, write every dirty table now
    /// (synchronously; shutdown is cold), publish the last snapshot.
    fn shutdown(&mut self) {
        for bi in 0..self.bridges.len() {
            self.close_capture(bi);
        }
        for b in &mut self.bridges {
            if b.dirty_since.is_some() {
                let path = persist::file_path(&self.persist_dir, &b.cfg.name);
                let json = persist::to_json(&b.table, &b.cfg.name, SystemTime::now());
                match persist::save(&path, &json) {
                    Ok(()) => b.counters.persist(PersistOutcome::Written),
                    Err(e) => {
                        b.counters.persist(PersistOutcome::Failed);
                        warn!(bridge = %b.cfg.name, error = %e, "final persist failed");
                    }
                }
                b.dirty_since = None;
            }
        }
        self.publish_snapshot(Instant::now());
        info!("neigh-snoop engine stopped; kernel STALE entries and the cache are left in place");
    }
}

impl IfaceState {
    fn link_state(&self) -> LinkState {
        match (self.ifindex, self.up) {
            (None, _) => LinkState::Absent,
            (Some(_), false) => LinkState::Down,
            (Some(_), true) => LinkState::Up,
        }
    }
}

/// Wrapper so the pump's exit reaches the engine as a message.
async fn run_pump(
    fd: std::os::fd::OwnedFd,
    bridge_idx: usize,
    ifindex: u32,
    tx: mpsc::Sender<EngineMsg>,
    dropped: Arc<AtomicU64>,
    cancel: CancellationToken,
) {
    let result = capture::pump(fd, bridge_idx, ifindex, tx.clone(), dropped, cancel).await;
    let _ = tx
        .send(EngineMsg::CaptureEnded {
            bridge_idx,
            ifindex,
            error: result.err(),
        })
        .await;
}

/// One write per job on the installer's own connection. A refused write
/// is reported as failed. A write that went unanswered is NOT: it may
/// have landed with only its ACK lost, so it stays in flight and its
/// echo, or the confirmation window, decides — and the connection behind
/// it has been replaced, so the next job does not queue behind a reply
/// that will never come.
async fn installer(
    mut requests: Requests,
    mut rx: mpsc::Receiver<InstallJob>,
    ctl: mpsc::UnboundedSender<EngineMsg>,
) {
    while let Some(job) = rx.recv().await {
        let InstallJob {
            bridge_idx,
            ifindex,
            ip,
            mac,
            mode,
            ..
        } = job;
        let result = requests
            .run("neighbour install", REQUEST_TIMEOUT, |h| async move {
                netlink::install_stale(&h, ifindex, ip, mac, mode).await
            })
            .await;
        match result {
            Ok(()) => {}
            Err(RequestError::Failed(error)) => {
                let _ = ctl.send(EngineMsg::InstallFailed {
                    bridge_idx,
                    ip,
                    error,
                });
            }
            Err(RequestError::TimedOut(e)) => {
                warn!(%ip, error = %e, "neighbour install unanswered; its echo decides");
            }
        }
    }
}

async fn persister(mut rx: mpsc::Receiver<PersistJob>, ctl: mpsc::UnboundedSender<EngineMsg>) {
    while let Some(job) = rx.recv().await {
        let PersistJob {
            bridge_idx,
            path,
            json,
        } = job;
        let result = tokio::task::spawn_blocking(move || persist::save(&path, &json))
            .await
            .map_err(|e| format!("persist task: {e}"))
            .and_then(|r| r.map_err(|e| e.to_string()));
        let _ = ctl.send(EngineMsg::PersistDone { bridge_idx, result });
    }
}

async fn coverage_task(
    mut params: watch::Receiver<CoverageParams>,
    ctl: mpsc::UnboundedSender<EngineMsg>,
    cancel: CancellationToken,
) {
    // Strict check is what makes the RTA_OIF filter real. Without it
    // the dump is the whole table, so refuse to sample rather than
    // dump a million routes every tick.
    let mut strict = match Requests::new_strict() {
        Ok(requests) => Ok(requests),
        Err(e) => {
            warn!(error = %e, "strict-check netlink unavailable; route coverage disabled");
            Err(format!("strict-check netlink unavailable: {e}"))
        }
    };
    loop {
        let p = params.borrow_and_update().clone();
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(p.interval) => {}
            changed = params.changed() => {
                if changed.is_err() {
                    return;
                }
                continue;
            }
        }
        for (bi, ifindex) in p.bridges {
            let result = match &mut strict {
                Ok(requests) => requests
                    .run(
                        "route coverage sample",
                        COVERAGE_SAMPLE_TIMEOUT,
                        |h| async move { coverage::sample(&h, ifindex).await },
                    )
                    .await
                    .map_err(String::from),
                Err(e) => Err(e.clone()),
            };
            if ctl
                .send(EngineMsg::Coverage {
                    bridge_idx: bi,
                    ifindex,
                    result,
                })
                .is_err()
            {
                return;
            }
        }
    }
}

/// Route-server coverage: dump each configured route server's received
/// routes every `interval` and hand the pairs to the engine for the
/// join against the kernel mirror, one route server at a time. Idles
/// while no target is configured. A failed dump is reported as that
/// route server's error, never as an empty table.
async fn rs_task(
    vtysh: Arc<dyn Vtysh>,
    mut input: watch::Receiver<RsInput>,
    ctl: mpsc::UnboundedSender<EngineMsg>,
    cancel: CancellationToken,
) {
    loop {
        let inp = input.borrow_and_update().clone();
        if inp.targets.is_empty() {
            tokio::select! {
                _ = cancel.cancelled() => return,
                r = input.changed() => {
                    if r.is_err() {
                        return;
                    }
                    continue;
                }
            }
        }
        // The engine republishes this input every housekeeping tick, so
        // `changed()` fires constantly; only a different target set or
        // interval (a hot reload) restarts the wait, instead of finishing
        // the old, possibly hour-long one first.
        let deadline = tokio::time::Instant::now() + inp.interval;
        let mut restart = false;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep_until(deadline) => break,
                r = input.changed() => {
                    if r.is_err() {
                        return;
                    }
                    if *input.borrow() != inp {
                        restart = true;
                        break;
                    }
                }
            }
        }
        if restart {
            continue;
        }
        let inp = input.borrow_and_update().clone();
        for (bridge_idx, rs) in inp.targets {
            // `dump_ms` includes a gate call queued ahead of the dump;
            // it is short beside the dump.
            let started = Instant::now();
            let result = match vtysh.run(&[rs_coverage::received_routes_command(rs)]).await {
                Ok(json) => {
                    let dump_ms = started.elapsed().as_millis() as u64;
                    // Tens of megabytes of JSON: off the runtime's two
                    // workers, which also carry the capture pumps.
                    tokio::task::spawn_blocking(move || {
                        rs_coverage::parse_received_routes(&json).map(|r| (r, dump_ms))
                    })
                    .await
                    .map_err(|e| format!("received-routes parse task: {e}"))
                    .and_then(|r| r)
                }
                Err(e) => Err(e),
            };
            if ctl
                .send(EngineMsg::RsRoutes {
                    bridge_idx,
                    rs,
                    result,
                })
                .is_err()
            {
                return;
            }
        }
    }
}

#[cfg(test)]
mod pending_tests {
    use super::*;
    use crate::cfg::PeerCfg;
    use crate::frame::{Learned, Source};
    use std::net::Ipv4Addr;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const NEW_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];

    fn ip(n: u8) -> IpAddr {
        Ipv4Addr::new(192, 0, 2, n).into()
    }

    fn bridge(cap: usize, peers: &[u8]) -> IfaceState {
        let cfg = BridgeCfg {
            name: "br0".into(),
            ix_mode: false,
            prefixes: vec!["192.0.2.0/24".parse().unwrap()],
            peers: vec![PeerCfg {
                addrs: peers.iter().copied().map(ip).collect(),
                route_server: false,
            }],
        };
        let mut b = IfaceState::new(cfg, cap);
        b.ifindex = Some(1);
        b.up = true;
        b
    }

    fn observe(b: &mut IfaceState, n: u8, mac: [u8; 6], now: Instant) {
        b.observe(
            Learned {
                ip: ip(n),
                mac,
                source: Source::ArpReply,
            },
            SystemTime::now(),
            now,
        );
    }

    mod conflicts {
        use super::*;
        use crate::table::NudState;

        fn observation(n: u8, mac: [u8; 6]) -> Learned {
            Learned {
                ip: ip(n),
                mac,
                source: Source::ArpReply,
            }
        }

        fn row(state: NudState, mac: [u8; 6]) -> MirrorEntry {
            MirrorEntry {
                state,
                mac: Some(mac),
            }
        }

        #[test]
        fn rejected_observation_preserves_sibling_and_next_seed() {
            let now = Instant::now();
            let wall = SystemTime::now();
            for state in [
                NudState::Reachable,
                NudState::Delay,
                NudState::Probe,
                NudState::Permanent,
                NudState::Noarp,
            ] {
                let mut b = bridge(4, &[1, 2]);
                let mut mirror = KernelMirror::default();
                mirror.upsert(1, ip(1), row(state, MAC));
                b.learn_observations(&[observation(1, MAC)], &mirror, &[], wall, now);
                let before = persist::to_json(&b.table, "br0", wall);
                let later = now + Duration::from_secs(1);
                for addr in [1, 2] {
                    b.learn_observations(
                        &[observation(addr, NEW_MAC)],
                        &mirror,
                        &[],
                        wall + Duration::from_secs(1),
                        later,
                    );
                }
                assert_eq!(persist::to_json(&b.table, "br0", wall), before);
                assert_eq!(b.heard_peers, HashSet::from([ip(1)]));
                let sibling = b.next_install(0, &mirror, later).unwrap();
                assert_eq!(
                    (sibling.ip, sibling.mac, sibling.origin),
                    (ip(2), MAC, Origin::Derived(ip(1)))
                );
                b.pending.remove(&sibling.ip);
                assert!(b.next_install(0, &mirror, later).is_none());
                mirror.remove(1, &ip(1));
                assert!(b.consider_install(ip(1), Origin::Seed, &mirror, later));
                assert_eq!(b.next_install(0, &mirror, later).unwrap().mac, MAC);
            }
        }

        #[test]
        fn paired_observations_are_admitted_together() {
            let mut b = bridge(4, &[]);
            b.cfg.prefixes.push("2001:db8::/64".parse().unwrap());
            let mut mirror = KernelMirror::default();
            let claim = |ip: &str| Learned {
                ip: ip.parse().unwrap(),
                mac: NEW_MAC,
                source: Source::NeighborAdvertisement,
            };
            let a = claim("2001:db8::1");
            let b2 = claim("2001:db8::2");
            mirror.upsert(1, a.ip, row(NudState::Reachable, MAC));
            for pairs in [[a, b2], [b2, a]] {
                b.learn_observations(&pairs, &mirror, &[], SystemTime::now(), Instant::now());
                assert!(b.table.is_empty());
                assert_eq!(b.pending.len(), 0);
                assert!(b.dirty_since.is_none());
            }
        }

        #[test]
        fn binding_change_retires_evidence_until_a_fresh_observation() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = bridge(4, &[1, 2]);
            let mut mirror = KernelMirror::default();
            b.learn_observations(&[observation(1, MAC)], &mirror, &[], wall, now);
            mirror.upsert(1, ip(2), row(NudState::Reachable, NEW_MAC));
            assert!(b.next_install(0, &mirror, now).is_none());
            b.reconcile_binding(&mirror, ip(2), now);
            assert!(b.table.is_empty());
            mirror.upsert(1, ip(2), row(NudState::Failed, NEW_MAC));
            assert!(!b.consider_install(ip(1), Origin::Seed, &mirror, now));
            b.learn_observations(&[observation(1, MAC)], &mirror, &[], wall, now);
            assert_eq!(b.table.get(&ip(1)).unwrap().mac, MAC);
            assert_eq!(b.pending.len(), 2);
        }

        #[test]
        fn legacy_requires_positive_direct_corroboration() {
            for state in [NudState::Reachable, NudState::Permanent, NudState::Noarp] {
                assert!(row(state, MAC).corroborates_legacy(MAC));
                assert!(!row(state, NEW_MAC).corroborates_legacy(MAC));
                assert!(!MirrorEntry { state, mac: None }.corroborates_legacy(MAC));
            }
            for state in [
                NudState::Delay,
                NudState::Probe,
                NudState::Stale,
                NudState::Failed,
                NudState::Incomplete,
                NudState::None,
            ] {
                assert!(!row(state, MAC).corroborates_legacy(MAC));
            }
        }
    }

    #[test]
    fn table_evictions_bound_the_fifo_and_index_and_keep_current_work() {
        let mut b = bridge(3, &[]);
        let mirror = KernelMirror::default();
        let start = Instant::now();
        for n in 1..=9 {
            let now = start + Duration::from_millis(n.into());
            observe(&mut b, n, MAC, now);
            assert!(b.consider_install(ip(n), Origin::Learn, &mirror, now));
            assert!(b.consider_install(ip(n), Origin::Learn, &mirror, now));
            assert_eq!(b.pending.len(), b.table.len());
            assert_eq!(b.pending.slots.len(), b.pending.len());
            assert!(b.pending.slots.keys().all(|ip| b.table.get(ip).is_some()));
        }
        assert_eq!(b.counters.installs[InstallOutcome::QueueDropped.index()], 6);
        let now = start + Duration::from_secs(1);
        observe(&mut b, 7, NEW_MAC, now);
        for n in 7..=9 {
            let job = b.next_install(0, &mirror, now).unwrap();
            assert_eq!(job.ip, ip(n));
            assert_eq!(job.mac, if n == 7 { NEW_MAC } else { MAC });
            // Until the installer accepts the handoff the head stays queued.
            assert_eq!(b.next_install(0, &mirror, now).unwrap().ip, job.ip);
            b.pending.remove(&job.ip);
        }
        assert!(b.next_install(0, &mirror, now).is_none());
    }

    #[test]
    fn derived_work_tracks_its_source_and_shares_the_cap_with_seeds() {
        let mut b = bridge(3, &[1, 2, 3]);
        let mirror = KernelMirror::default();
        let start = Instant::now();
        observe(&mut b, 1, MAC, start);
        assert!(b.consider_install(ip(1), Origin::Seed, &mirror, start));
        for n in [2, 3] {
            assert!(b.consider_install(ip(n), Origin::Derived(ip(1)), &mirror, start));
        }
        let now = start + Duration::from_secs(1);
        observe(&mut b, 4, MAC, now);
        assert!(!b.consider_install(ip(4), Origin::Learn, &mirror, now));
        assert_eq!(b.pending.len(), 3);
        observe(&mut b, 2, NEW_MAC, now);
        assert!(b.consider_install(ip(2), Origin::Learn, &mirror, now));
        assert!(b.consider_install(ip(3), Origin::Derived(ip(2)), &mirror, now));
        observe(&mut b, 5, MAC, now);
        assert!(b.table.get(&ip(1)).is_none());
        let first = b.next_install(0, &mirror, now).unwrap();
        assert_eq!(
            (first.ip, first.mac, first.origin),
            (ip(2), NEW_MAC, Origin::Learn)
        );
        b.pending.remove(&first.ip);
        let sibling = b.next_install(0, &mirror, now).unwrap();
        assert_eq!(
            (sibling.ip, sibling.mac, sibling.origin),
            (ip(3), NEW_MAC, Origin::Derived(ip(2)))
        );
        assert!(b.consider_install(ip(4), Origin::Learn, &mirror, now));
        b.table.set_cap(1);
        b.prune_pending();
        assert!(b.pending.len() <= 1);
        assert_eq!(b.pending.len(), b.pending.slots.len());
        assert!(b
            .pending
            .order
            .values()
            .all(|&(ip, intent)| intent.resolve(ip, &b.table).is_some()));
    }

    /// `seed-max-age` filters the persisted file at load and nothing else:
    /// a bridge back from an outage longer than that re-seeds the table it
    /// kept, so its queued seed work never expires with age.
    #[test]
    fn queued_seeds_do_not_expire_with_seed_max_age() {
        let mut b = bridge(2, &[]);
        let mirror = KernelMirror::default();
        let start = Instant::now();
        observe(&mut b, 1, MAC, start);
        let later = start + Duration::from_secs(30 * 86_400);
        assert!(b.consider_install(ip(1), Origin::Seed, &mirror, later));
        b.prune_pending();
        let job = b.next_install(0, &mirror, later).unwrap();
        assert_eq!((job.ip, job.mac, job.origin), (ip(1), MAC, Origin::Seed));
        assert_eq!(b.counters.installs[InstallOutcome::QueueDropped.index()], 0);
    }

    #[test]
    fn live_refresh_keeps_a_seeds_turn_through_a_transient_skip() {
        let mut b = bridge(2, &[]);
        let mut mirror = KernelMirror::default();
        let start = Instant::now();
        observe(&mut b, 1, MAC, start);
        assert!(b.consider_install(ip(1), Origin::Seed, &mirror, start));
        mirror.upsert(
            1,
            ip(1),
            MirrorEntry {
                state: crate::table::NudState::Reachable,
                mac: Some(MAC),
            },
        );
        let refreshed = start + Duration::from_secs(1);
        observe(&mut b, 1, MAC, refreshed);
        assert!(!b.consider_install(ip(1), Origin::Learn, &mirror, refreshed));
        assert_eq!(b.pending.len(), 1);
        mirror.remove(1, &ip(1));
        let later = refreshed + Duration::from_secs(61);
        b.prune_pending();
        let job = b.next_install(0, &mirror, later).unwrap();
        assert_eq!((job.ip, job.mac, job.origin), (ip(1), MAC, Origin::Seed));
    }

    #[test]
    fn queued_target_keeps_its_independent_sibling_observation() {
        let mut b = bridge(2, &[1, 2]);
        let mirror = KernelMirror::default();
        let first = Instant::now();
        let later = first + Duration::from_secs(1);
        observe(&mut b, 1, MAC, first);
        assert!(b.consider_install(ip(1), Origin::Learn, &mirror, first));
        observe(&mut b, 2, NEW_MAC, later);
        assert!(b.consider_install(ip(1), Origin::Derived(ip(2)), &mirror, later));
        let direct = b.next_install(0, &mirror, later).unwrap();
        assert_eq!((direct.mac, direct.origin), (MAC, Origin::Learn));
        observe(&mut b, 3, MAC, later + Duration::from_secs(1));
        let sibling = b.next_install(0, &mirror, later).unwrap();
        assert_eq!(
            (sibling.ip, sibling.mac, sibling.origin),
            (ip(1), NEW_MAC, Origin::Derived(ip(2)))
        );
        observe(&mut b, 4, MAC, later + Duration::from_secs(2));
        assert!(b.pending.slots.is_empty());
        assert!(b.next_install(0, &mirror, later).is_none());
    }
    mod rearm {
        use super::*;
        use crate::rearm::{gap_after, MAX_ATTEMPTS};
        use crate::table::{LearnedEntry, NudState};

        const HOUR: Duration = Duration::from_secs(3600);

        fn ix_bridge() -> IfaceState {
            let mut b = bridge(8, &[]);
            b.cfg.ix_mode = true;
            b
        }

        fn row(state: NudState, mac: Option<[u8; 6]>) -> MirrorEntry {
            MirrorEntry { state, mac }
        }

        fn restore(b: &mut IfaceState, n: u8, mac: [u8; 6], heard: SystemTime, now: Instant) {
            b.table.insert_restored(
                ip(n),
                LearnedEntry {
                    mac,
                    first_seen: heard,
                    last_seen: heard,
                    last_seen_mono: now,
                    source: Source::ArpReply,
                    last_install: None,
                    restored: true,
                },
            );
        }

        fn rearms(b: &IfaceState, o: RearmOutcome) -> u64 {
            b.counters.rearms[o.index()]
        }

        /// Whatever the kernel learned since this start is newer than a
        /// persisted MAC nobody has repeated: a restored seed fills only
        /// an absent or unresolved row. Once the address is heard live,
        /// the usual rule (replace a STALE row holding another MAC) is back.
        #[test]
        fn a_restored_seed_never_replaces_a_mac_the_kernel_holds() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Stale, Some(NEW_MAC)));
            assert!(!b.consider_install(ip(1), Origin::Seed, &mirror, now));
            assert_eq!(
                b.counters.installs[InstallOutcome::Skipped(SkipReason::KernelMac).index()],
                1
            );
            for state in [NudState::Failed, NudState::Incomplete] {
                mirror.upsert(1, ip(1), row(state, None));
                assert!(b.consider_install(ip(1), Origin::Seed, &mirror, now));
                let job = b.next_install(0, &mirror, now).unwrap();
                assert_eq!((job.mac, job.mode), (MAC, InstallMode::NoOverride));
            }
            mirror.remove(1, &ip(1));
            assert!(b.consider_install(ip(1), Origin::Seed, &mirror, now));
            b.pending = PendingInstalls::default();
            // Heard live with the same MAC: no longer restored.
            mirror.upsert(1, ip(1), row(NudState::Stale, Some(NEW_MAC)));
            observe(&mut b, 1, MAC, now);
            assert!(b.consider_install(ip(1), Origin::Seed, &mirror, now));
            let job = b.next_install(0, &mirror, now).unwrap();
            assert_eq!(job.mode, InstallMode::Replace);
        }

        #[test]
        fn a_failure_rearms_at_once_then_waits_out_the_gap() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall - Duration::from_secs(120), now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            let job = b.next_install(0, &mirror, now).unwrap();
            assert_eq!((job.ip, job.mac, job.origin), (ip(1), MAC, Origin::Rearm));
            assert_eq!(job.mode, InstallMode::NoOverride);
            b.pending.remove(&ip(1));
            assert_eq!(b.rearms[&ip(1)].attempts, 1);
            // Failed again inside the gap: waits, nothing queued.
            let soon = now + Duration::from_secs(5);
            b.rearm_failed(ip(1), &mirror, HOUR, wall, soon);
            assert!(b.pending.slots.is_empty());
            assert!(b.rearms[&ip(1)].waiting);
            assert!(!b.rearms[&ip(1)].is_due(soon));
            let due = now + gap_after(1);
            assert!(b.rearms[&ip(1)].is_due(due));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, due);
            assert_eq!(b.pending.len(), 1);
            assert_eq!(b.rearms[&ip(1)].attempts, 2);
        }

        #[test]
        fn budget_and_age_bound_it_and_count_once_per_episode() {
            let mut now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            restore(&mut b, 2, NEW_MAC, wall - 2 * HOUR, now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            mirror.upsert(1, ip(2), row(NudState::Failed, None));
            for _ in 0..MAX_ATTEMPTS {
                b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
                b.pending = PendingInstalls::default();
                now += gap_after(b.rearms[&ip(1)].attempts);
            }
            assert_eq!(b.rearms[&ip(1)].attempts, MAX_ATTEMPTS);
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            assert!(b.pending.slots.is_empty());
            assert_eq!(rearms(&b, RearmOutcome::Exhausted), 1, "once per episode");
            // INCOMPLETE then FAILED for an address heard too long ago.
            b.rearm_failed(ip(2), &mirror, HOUR, wall, now);
            b.rearm_failed(ip(2), &mirror, HOUR, wall, now);
            assert!(b.pending.slots.is_empty());
            assert_eq!(rearms(&b, RearmOutcome::TooOld), 1, "once per episode");
            // A sighting starts a new episode with a fresh budget.
            b.learn_observations(
                &[Learned {
                    ip: ip(1),
                    mac: MAC,
                    source: Source::ArpRequest,
                }],
                &mirror,
                &[],
                wall,
                now,
            );
            assert!(!b.rearms.contains_key(&ip(1)));
        }

        #[test]
        fn only_ix_mode_bridges_and_learned_addresses() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut mirror = KernelMirror::default();
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            mirror.upsert(1, ip(9), row(NudState::Failed, None));
            let mut plain = bridge(8, &[]);
            restore(&mut plain, 1, MAC, wall, now);
            plain.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            assert!(plain.pending.slots.is_empty());
            assert!(plain.rearms.is_empty());
            let mut b = ix_bridge();
            b.rearm_failed(ip(9), &mirror, HOUR, wall, now);
            assert!(
                b.pending.slots.is_empty(),
                "never learned: nothing to re-arm"
            );
            assert!(b.rearms.is_empty());
        }

        /// A re-arm only fills: if the kernel came to hold another MAC
        /// in STALE before the paced job left, it is skipped.
        #[test]
        fn a_rearm_never_replaces_a_mac_the_kernel_holds() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            observe(&mut b, 1, MAC, now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Stale, Some(NEW_MAC)));
            assert!(b.next_install(0, &mirror, now).is_none());
            assert_eq!(
                b.counters.installs[InstallOutcome::Skipped(SkipReason::KernelMac).index()],
                1
            );
        }

        /// A live sighting while a re-arm is queued makes it a learn: the
        /// fill-only rule no longer applies to the MAC just heard.
        #[test]
        fn a_live_sighting_promotes_a_queued_rearm() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Stale, Some(MAC)));
            b.learn_observations(
                &[Learned {
                    ip: ip(1),
                    mac: NEW_MAC,
                    source: Source::ArpRequest,
                }],
                &mirror,
                &[],
                wall,
                now,
            );
            let job = b.next_install(0, &mirror, now).unwrap();
            assert_eq!(
                (job.mac, job.origin, job.mode),
                (NEW_MAC, Origin::Learn, InstallMode::Replace)
            );
        }

        /// A refused or unechoed re-arm write leaves the address waiting
        /// for its next deadline instead of ending the episode.
        #[test]
        fn a_lost_rearm_write_waits_for_the_next_deadline() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            assert!(!b.rearms[&ip(1)].waiting);
            b.rearm_write_lost(ip(1));
            assert!(!b.rearms[&ip(1)].is_due(now));
            assert!(b.rearms[&ip(1)].is_due(now + gap_after(1)));
        }

        /// Enabling the option, or raising its age, picks up neighbours
        /// the kernel already holds failed; a spent budget stays spent.
        #[test]
        fn a_widened_setting_rescans_failed_rows() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            restore(&mut b, 2, MAC, wall, now);
            restore(&mut b, 3, MAC, wall, now);
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            mirror.upsert(1, ip(2), row(NudState::Stale, Some(MAC)));
            mirror.upsert(1, ip(3), row(NudState::Incomplete, None));
            b.rearms.insert(
                ip(3),
                RearmState {
                    attempts: MAX_ATTEMPTS,
                    declined: true,
                    ..Default::default()
                },
            );
            b.rearm_rescan(&mirror);
            assert!(b.rearms[&ip(1)].is_due(now));
            assert!(
                !b.rearms.contains_key(&ip(2)),
                "resolved rows are left alone"
            );
            assert!(!b.rearms[&ip(3)].waiting, "a spent budget stays spent");
        }

        /// A failure seen while the address's own job is still queued
        /// waits for housekeeping rather than being dropped.
        #[test]
        fn a_failure_while_queued_waits() {
            let now = Instant::now();
            let wall = SystemTime::now();
            let mut b = ix_bridge();
            let mut mirror = KernelMirror::default();
            restore(&mut b, 1, MAC, wall, now);
            assert!(b.consider_install(ip(1), Origin::Seed, &mirror, now));
            mirror.upsert(1, ip(1), row(NudState::Failed, None));
            b.rearm_failed(ip(1), &mirror, HOUR, wall, now);
            assert_eq!(b.pending.len(), 1, "the seed keeps its slot");
            assert!(b.rearms[&ip(1)].is_due(now));
            assert_eq!(b.rearms[&ip(1)].attempts, 0);
        }
    }
}
