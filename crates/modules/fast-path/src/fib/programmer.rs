//! FibProgrammer, owns the BPF FIB write path (NEXTHOPS seqlock,
//! FIB_V4 / FIB_V6 LPM tries, ECMP_GROUPS dedup) and the userspace
//! mirror state.
//!
//! **Phase 3 scope: full route ingestion.** Phase 2 built the
//! neighbor side: register nexthop IPs, seqlock-write `NEXTHOPS[id]`
//! on `NeighEvent`. Phase 3 adds route ingestion from
//! [`RouteEvent`]s:
//!   - `Add` / `Del`: write / remove FIB_V4 / FIB_V6 entries,
//!     allocating nexthop IDs and ECMP groups as needed.
//!   - `PeerUp` / `PeerDown`: track which peer announced which
//!     routes; withdraw everything on `PeerDown`.
//!   - `Resync`: mark every route-source advertisement
//!     "not-seen-this-session"; live `Add` events clear the mark as
//!     they re-arrive. The resolver's `local_arp` routes are never
//!     marked (see [`is_session_peer`]).
//!   - `InitiationComplete`: GC every still-marked advertisement
//!     (they were in the BPF maps from before the reconnect but
//!     bird didn't re-announce → stale).
//!
//! `Resync` and a GC with unseen routes walk the whole mirror, and
//! `PeerDown` the departed peer's prefixes, a [`WALK_CHUNK`] at a time,
//! with commands held until the walk is done. A shutdown finishes a GC
//! or a `PeerDown` still under way in one go.
//!
//! ECMP groups are deduplicated by a sorted-NH-id signature so one
//! set of upstream transits announcing 200K prefixes allocates one
//! group, not 200K.
//!
//! Default-route (0.0.0.0/0 and ::/0) replacement is handled specially:
//! allocate the new value first, atomically overwrite the trie entry
//! (8 bytes, single `Array::set` syscall), then reclaim the old
//! nexthop / group IDs after a 100 ms grace period that covers any
//! in-flight XDP program invocation holding a stale pointer.
//!
//! Lifecycle:
//!   1. [`FibProgrammer::open_nexthops`] etc. open each map from its
//!      bpffs pin (independent kernel-map references from the
//!      loader's `aya::Ebpf` instance; both point at the same
//!      kernel objects).
//!   2. [`FibProgrammer::new`] constructs the programmer with all
//!      three map handles + the NeighEvent input channel, returns a
//!      [`FibProgrammerHandle`] for out-of-band commands.
//!   3. [`FibProgrammer::run`] is the async task: `select!`s over
//!      NeighEvents, Commands, the default-route reclaim tick, and
//!      shutdown.
//!
//! All mirror state lives inside the run task, no mutex on the hot
//! path. Commands are serialized through a command mpsc; replies
//! travel back via oneshot channels.

#![cfg(target_os = "linux")]

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aya::maps::{lpm_trie::Key as LpmKey, Array, IterableMap, LpmTrie, Map, MapData};
use tokio::sync::{mpsc, oneshot};
use tokio::time::interval;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use packetframe_common::fib::{IpPrefix, NeighEvent, PeerId, ResolvedRouteSink, RouteEvent};

use crate::fib::advertisements::{Advertisement, Advertisements, NexthopCache, Nexthops};
use crate::fib::local_nexthops::{
    awaiting_summary, kernel_local_addrs, LocalNexthops, NeighVerdict, SlotAction,
};
use crate::fib::netlink_neigh::NeighborResolveHandle;
use crate::fib::resolve_watch::{self, ifname, Budget, Cause, Episode, Report};
use crate::fib::route_ledger::{
    AdvertRef, LedgerAdvert, LedgerCounts, LedgerEncoder, LedgerMeta, RouteLedger, SeedCursor,
    SeedReport, SharedLedgerStatus, StartReport,
};
use crate::fib::types::{
    EcmpGroup, FibCacheCfg, FibValue, NexthopEntry, ECMP_NH_UNUSED, FIB_KIND_ECMP, MAX_ECMP_PATHS,
    NH_FAMILY_V4, NH_FAMILY_V6, NH_STATE_FAILED, NH_STATE_INCOMPLETE, NH_STATE_RESOLVED,
};
use crate::pin;

/// Command queue capacity. Route events dominate: one per prefix
/// add/del during a BGP convergence storm. 8192 absorbs 8 K-route
/// bursts without backpressure; sustained bursts apply backpressure
/// to the BMP reader which is correct.
const COMMAND_CAPACITY: usize = 8_192;

/// Neighbour events applied between two seed or walk chunks, at most.
/// Each is a hash lookup and at most a few map writes, so 4,096 cost a
/// few milliseconds, against a chunk's ~0.1 s under load.
const NEIGH_EVENTS_PER_CHUNK: usize = 4_096;

// The map capacities live with the other BPF mirrors in `types` (the
// route ledger's size bound reads them on every platform); re-exported
// here, where their users have always found them.
pub use crate::fib::types::{ECMP_GROUPS_CAP, FIB_V4_CAP, FIB_V6_CAP, NEXTHOPS_CAP};

/// Default-route (0.0.0.0/0 and ::/0) ID-reclaim grace period. An
/// atomic `FibValue` overwrite is instantaneous from the BPF
/// program's perspective, but a program invocation in flight at the
/// overwrite moment may still be reading the old nexthop / ECMP
/// group. 100 ms is 4 orders of magnitude longer than any realistic
/// XDP pass, short enough that the free-list doesn't starve under
/// flap. Enforced via the reclaim queue drained every tick inside
/// the run loop.
pub const DEFAULT_ROUTE_GRACE: Duration = Duration::from_millis(100);

/// How often the run loop checks the reclaim queue. Tight enough
/// to free IDs promptly after the grace period; loose enough not to
/// burn CPU. The select!'s other arms will still drive progress;
/// this is just a backstop.
///
/// Public, with [`REPROBE_TICK`], so the integration tests can bound how
/// often an idle programmer is polled.
pub const RECLAIM_TICK: Duration = Duration::from_millis(50);

/// Re-probe cadence for nexthops that are allocated but not
/// `Resolved`.
///
/// Resolution used to be requested exactly once, at allocation. After
/// that the only way back to `Resolved` was the kernel volunteering an
/// `RTM_NEWNEIGH` with a MAC, which it does only when *it* sends to the
/// neighbour. XDP-redirected traffic never touches the kernel neighbour
/// entry, so for a nexthop the kernel itself has no reason to talk to
/// (a route-server-learned IX peer is the common case) the entry ages
/// REACHABLE → STALE → garbage-collected; the `Gone` put the slot at
/// `Incomplete`, and recovery then depended on the kernel forwarding
/// the fallen-through packets to the *same* neighbour and ARPing it.
/// When its own FIB disagreed with the mirror, or the packets were
/// dropped before reaching it, the slot stayed unresolved until the
/// daemon restarted. On 2026-09-15 that was a third of the traffic
/// taking the kernel path.
///
/// The programmer now owns recovery: every unresolved slot with a live
/// refcount has a re-probe due, fired through `request_resolve` with
/// exponential backoff from `REPROBE_INITIAL` to `REPROBE_MAX`, and
/// disarmed by the next `Learned`. A dead neighbour therefore costs one
/// kernel probe cycle per minute; a live one recovers on the first
/// probe.
pub const REPROBE_TICK: Duration = Duration::from_secs(1);
const REPROBE_INITIAL: Duration = Duration::from_secs(1);
const REPROBE_MAX: Duration = Duration::from_secs(60);
/// Requests issued per tick, so a mass loss (link flap over hundreds
/// of nexthops) cannot saturate the resolver queue in one burst; what
/// does not fit stays due and goes next tick.
const REPROBE_BATCH: usize = 256;
/// Ledger routes applied per pass of the run loop while a seed is going
/// in. Between passes the loop gives its worker back to the runtime and
/// serves neighbour events and its timers — so nexthops the seed
/// registers resolve while it is still running — but never a command:
/// every route event, and every question about the mirror, waits until
/// the seed is whole. That ordering is the seed's correctness: a live
/// advertisement applied first and then overwritten by its stale seeded
/// copy would be garbage-collected as unseen at the next
/// `InitiationComplete`, deleting a route the source still has.
const SEED_CHUNK: usize = 2048;

/// One UPDATE can carry thousands of changes. Bound the time before
/// neighbour events and other commands get another turn, and the work
/// already queued if the peer disconnects while the sender is waiting.
pub(super) const UPDATE_BATCH: usize = 64;

/// Prefixes a `Resync` mark walk, an `InitiationComplete` GC or a
/// `PeerDown` visits per pass of the run loop, giving the worker back to
/// the runtime between passes as the seed does. Each was one synchronous
/// call, over the whole mirror or, for a `PeerDown`, over every prefix
/// of the departed peer (a whole table for a full-table BMP peer), which
/// starved every other task on the control-plane runtime (the neighbour
/// resolver, the integrity checker, the BGP listener) for its length: on
/// 2026-10-12 a reconnect's GC removed ~1.25M advertisements in one call
/// on a CPU-saturated router.
///
/// Commands wait for a walk as they wait for the seed, and its reply is
/// sent when the last chunk is done. A route event served between chunks
/// would land in a half-marked or half-drained mirror: an `Add` behind
/// an unfinished `Resync` could be marked unseen by a later chunk and
/// collected though its session just announced it, and one behind an
/// unfinished `PeerDown`, from the peer coming back, drained by a later
/// chunk while its prefix was still ahead of the cursor. The route
/// source treats the `InitiationComplete` reply as the GC having been
/// applied, and the BMP station counts the mirror after the last
/// `PeerDown`'s reply to learn whether the wipe left anything.
///
/// Public so the integration tests can size a mirror in chunks.
pub const WALK_CHUNK: usize = 2048;

/// How often the pending re-probe set is summarised at info while it
/// is non-empty. One line a minute at most, so a chronic loss is
/// visible in the journal without a flapping neighbour flooding it.
/// Also how often the router's own addresses are re-read for the
/// `local` classification ([`super::local_nexthops`]).
const REPROBE_STATS_INTERVAL: Duration = Duration::from_secs(60);

/// `NexthopId` is an index into the `NEXTHOPS` BPF array. Stable
/// once assigned (via refcount/free-list recycling) so FIB_V4 / FIB_V6
/// LPM trie values can reference it without cascading updates on
/// neighbor changes.
pub type NexthopId = u32;

/// `EcmpGroupId` is an index into the `ECMP_GROUPS` BPF array.
/// Allocated with refcount + free-list + signature-based dedup so
/// N prefixes sharing the same nexthop set + hash mode all point
/// at one group.
pub type EcmpGroupId = u32;

/// Errors surfaced through the programmer's command replies.
#[derive(Debug, thiserror::Error)]
pub enum ProgrammerError {
    #[error("nexthop table full (cap {0}); cannot allocate")]
    Full(u32),
    #[error("ECMP group table full (cap {0}); dropping multi-path route")]
    EcmpGroupsFull(u32),
    #[error("ECMP group would exceed MAX_ECMP_PATHS ({0})")]
    EcmpGroupTooWide(usize),
    #[error("BPF map write failed: {0}")]
    MapWrite(String),
    #[error("BPF map open failed: {0}")]
    MapOpen(String),
    #[error("route admission refused: {0}")]
    Admission(&'static str),
    #[error("route admission requires a full feed replay: {0}")]
    ReplayRequired(&'static str),
    #[error("programmer task has shut down")]
    Shutdown,
}

/// Coalesce replay requests across the actor and its single session owner.
#[derive(Default)]
struct FeedRecovery {
    incomplete: AtomicBool,
    retry_at: std::sync::Mutex<Option<tokio::time::Instant>>,
}

impl FeedRecovery {
    fn request(&self) {
        self.retry_at
            .lock()
            .unwrap()
            .get_or_insert_with(|| tokio::time::Instant::now() + Duration::from_secs(60));
    }

    fn clear_deadline(&self) {
        *self.retry_at.lock().unwrap() = None;
    }

    fn take_if_due(&self, now: tokio::time::Instant) -> bool {
        if !self.incomplete.load(Ordering::Acquire) {
            return false;
        }
        let mut at = self.retry_at.lock().unwrap();
        if at.is_some_and(|deadline| deadline <= now) {
            *at = None;
            return true;
        }
        false
    }

    fn deadline(&self) -> Option<tokio::time::Instant> {
        if !self.incomplete.load(Ordering::Acquire) {
            return None;
        }
        *self.retry_at.lock().unwrap()
    }
}

/// A refused key is never retained. Only a complete later replay can vouch
/// for the table again. A sweep of the incomplete replay can still free room.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
enum ReplayState {
    #[default]
    Complete,
    Missed,
    Replaying,
}

impl ReplayState {
    fn begin(&mut self) {
        if *self != Self::Complete {
            *self = Self::Replaying;
        }
    }

    fn finish(&mut self, repaired: bool) -> Result<(), ProgrammerError> {
        if *self == Self::Missed {
            return Err(ProgrammerError::ReplayRequired(
                "routes were refused during this replay",
            ));
        }
        if repaired {
            *self = Self::Complete;
        }
        Ok(())
    }
}

// Allow alternate peers and preference tiers beyond the installed ECMP width.
const MAX_ADVERTS_PER_PREFIX: usize = 256;

fn family_index(prefix: &IpPrefix) -> usize {
    usize::from(matches!(prefix, IpPrefix::V6 { .. }))
}

/// Per-family admission limits. The prefix count is not kept here: it is
/// read where it lives, from the mirror and the undeleted withdrawals
/// ([`FibProgrammer::prefix_slots`]), because a counter kept beside them
/// is what once released a slot whose kernel entry was still installed.
struct FamilyBudget {
    limit: usize,
    adverts: usize,
    /// Live route-source advertisements, including unseen ones until GC.
    /// Counts paths, not distinct prefixes. FIB repair debt is separate.
    session_adverts: usize,
}

impl FamilyBudget {
    fn new(limit: u32) -> Self {
        Self {
            limit: limit as usize,
            adverts: 0,
            session_adverts: 0,
        }
    }

    fn has_advert_space(&self) -> bool {
        self.adverts < self.limit.saturating_mul(MAX_ECMP_PATHS)
    }

    /// Reserve only growth: a prefix that already holds a slot (`slots`
    /// counts it) and an advertisement that already exists cost nothing.
    /// `new_advert` is the owner of a new path, or `None` for a refresh.
    fn reserve(
        &mut self,
        slots: usize,
        new_prefix: bool,
        new_advert: Option<PeerId>,
        paths: usize,
    ) -> Result<(), &'static str> {
        if new_prefix && slots >= self.limit {
            return Err("prefix budget exhausted");
        }
        if let Some(peer) = new_advert {
            if !self.has_advert_space() || paths >= MAX_ADVERTS_PER_PREFIX {
                return Err("advertisement budget exhausted");
            }
            self.adverts += 1;
            if is_session_peer(peer) {
                self.session_adverts += 1;
            }
        }
        Ok(())
    }

    fn release(&mut self, peer: PeerId, paths: usize) {
        self.adverts -= paths;
        if is_session_peer(peer) {
            self.session_adverts -= paths;
        }
    }
}

#[cfg(test)]
mod admission_tests {
    use super::*;

    #[test]
    fn a_prefix_that_holds_a_slot_is_never_refused_one() {
        let peer = Some(PeerId(1));
        let mut budget = FamilyBudget::new(2);
        budget.reserve(0, true, peer, 0).unwrap();
        budget.reserve(1, true, peer, 0).unwrap();
        assert!(budget.reserve(2, true, peer, 0).is_err());
        // A refresh, and a new path on a prefix that holds a slot.
        budget.reserve(2, false, None, 1).unwrap();
        budget.reserve(2, false, peer, 1).unwrap();
        assert_eq!(budget.adverts, 3);
        assert_eq!(budget.session_adverts, 3);
    }

    #[test]
    fn add_path_and_backup_tiers_have_finite_ownership() {
        let peer = Some(PeerId(1));
        let mut budget = FamilyBudget::new(1);
        for count in 0..MAX_ECMP_PATHS {
            budget
                .reserve(usize::from(count > 0), count == 0, peer, count)
                .unwrap();
        }
        assert!(budget.reserve(1, false, peer, MAX_ECMP_PATHS).is_err());
        assert!(budget.reserve(1, false, None, MAX_ECMP_PATHS).is_ok());
        assert_eq!(budget.adverts, MAX_ECMP_PATHS);
        assert_eq!(budget.session_adverts, MAX_ECMP_PATHS);
        let mut larger = FamilyBudget::new(500);
        for count in 0..MAX_ADVERTS_PER_PREFIX {
            larger
                .reserve(usize::from(count > 0), count == 0, peer, count)
                .unwrap();
        }
        assert!(larger
            .reserve(1, false, peer, MAX_ADVERTS_PER_PREFIX)
            .is_err());
        // Room for another prefix even though this prefix reached its own cap.
        assert!(larger.reserve(1, true, peer, 0).is_ok());
    }

    #[test]
    fn only_live_session_paths_count_toward_family_presence() {
        let mut budget = FamilyBudget::new(1);
        let local = PeerId::local_arp(33);
        let peer = PeerId(1);
        budget.reserve(0, true, Some(local), 0).unwrap();
        assert_eq!(budget.session_adverts, 0);
        for paths in 1..=3 {
            budget.reserve(1, false, Some(peer), paths).unwrap();
        }
        budget.reserve(1, false, None, 4).unwrap();
        budget.release(peer, 1);
        assert_eq!(budget.session_adverts, 2);
        budget.release(peer, 2);
        assert_eq!((budget.adverts, budget.session_adverts), (1, 0));
        budget.release(local, 1);
        assert_eq!((budget.adverts, budget.session_adverts), (0, 0));
    }

    #[test]
    fn one_replay_deadline_is_shared_across_connections() {
        let recovery = FeedRecovery::default();
        recovery.incomplete.store(true, Ordering::Release);
        recovery.request();
        let at = recovery.deadline().unwrap();
        recovery.request();
        assert_eq!(recovery.deadline(), Some(at));
        assert!(!recovery.take_if_due(at - Duration::from_secs(1)));
        assert!(recovery.take_if_due(at));
        assert!(!recovery.take_if_due(at));
        recovery.request();
        recovery.clear_deadline();
        assert_eq!(recovery.deadline(), None);
    }

    #[test]
    fn a_sweep_frees_space_but_only_a_clean_replay_restores_completeness() {
        let mut state = ReplayState::Missed;
        assert!(state.finish(true).is_err());
        state.begin();
        assert_eq!(state, ReplayState::Replaying);
        state = ReplayState::Missed;
        assert!(state.finish(true).is_err());
        state.begin();
        state.finish(false).unwrap();
        assert_eq!(state, ReplayState::Replaying);
        state.finish(true).unwrap();
        assert_eq!(state, ReplayState::Complete);
    }
}

/// Cloneable handle for issuing commands to a running programmer.
/// Held by test harnesses in Phase 2 and by the RouteSource +
/// RouteController in Phase 3+.
#[derive(Clone)]
pub struct FibProgrammerHandle {
    recovery: Arc<FeedRecovery>,
    tx: mpsc::Sender<Command>,
}

impl FibProgrammerHandle {
    pub(crate) fn admission_incomplete(&self) -> bool {
        self.recovery.incomplete.load(Ordering::Acquire)
    }

    pub(crate) fn replay_deadline(&self) -> Option<tokio::time::Instant> {
        self.recovery.deadline()
    }

    pub(crate) fn take_replay_if_due(&self) -> bool {
        self.recovery.take_if_due(tokio::time::Instant::now())
    }

    /// Register a nexthop IP. Returns the [`NexthopId`] the FIB
    /// trie should point at. If the same IP is already registered,
    /// returns the existing ID and bumps its refcount so the caller
    /// can `unregister` at its own cadence.
    ///
    /// Non-`Send` callers use the blocking `_sync` variant below.
    /// Flip the destination cache. Synchronous and runtime-agnostic
    /// (`try_send`): safe from both tokio (SIGHUP reconcile runs on
    /// the signal thread) and non-tokio contexts, unlike
    /// `blocking_send`, which panics inside a runtime. The command
    /// queue holds 8192 entries; if it is genuinely full the flip is
    /// dropped with a warning and the next reconcile retries.
    pub fn set_cache_enabled_nowait(&self, on: bool) {
        if let Err(e) = self.tx.try_send(Command::SetCacheEnabled { on }) {
            warn!(on, error = %e, "fib-cache toggle dropped (command queue full or shut down)");
        }
    }

    /// v0.2.9 FDB-pin: set (`Some((port_ifindex, vid))`) or clear
    /// (`None`) the pinned egress for a nexthop IP. Same `try_send`
    /// posture as [`Self::set_cache_enabled_nowait`]: the sender is
    /// the resolver's event loop, which must never block on the
    /// programmer. A dropped pin command is self-healing — the
    /// resolver re-derives and re-sends pin state on every kernel
    /// neighbour or FDB event for the affected entry.
    /// Returns `false` when the command could not be queued, so the
    /// caller can retain it for retry. **Unpins must not be lost**: an
    /// FDB age-out or delete is a one-shot `None` transition with no
    /// later event to re-derive it, so a dropped clear would leave the
    /// live NEXTHOPS entry pinned to an expired port instead of
    /// falling back to the bridge path. The resolver keeps the latest
    /// desired state per IP and re-sends on its stats tick.
    #[must_use]
    pub fn set_nexthop_pin_nowait(&self, ip: IpAddr, pin: Option<(u32, u16)>) -> bool {
        match self.tx.try_send(Command::SetNexthopPin { ip, pin }) {
            Ok(()) => true,
            Err(e) => {
                warn!(?ip, ?pin, error = %e, "FDB-pin update queue full; will retry");
                false
            }
        }
    }

    /// Re-probe every nexthop that is not `Resolved` now, instead of when
    /// its backoff says (up to
    /// `REPROBE_MAX`, a minute away).
    ///
    /// The neighbour resolver sends this after it re-reads the kernel —
    /// a resync after lost notifications, or a restarted resolver — when
    /// the kernel may hold usable entries for nexthops this programmer
    /// still has `Incomplete`: their re-probes hit the fresh cache and
    /// resolve within a tick, and the ones the kernel has not resolved
    /// get a solicitation now. Same `try_send` posture as
    /// [`Self::set_nexthop_pin_nowait`]; `false` when the queue is full,
    /// so the caller can re-send.
    #[must_use]
    pub fn reprobe_unresolved_now(&self) -> bool {
        match self.tx.try_send(Command::ReprobeNow) {
            Ok(()) => true,
            Err(e) => {
                warn!(error = %e, "re-probe nudge not queued (command queue full); will retry");
                false
            }
        }
    }

    pub async fn register_nexthop(&self, ip: IpAddr) -> Result<NexthopId, ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::RegisterNexthop { ip, reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)?
    }

    /// Blocking variant for callers not already on the tokio runtime
    /// (e.g., integration tests driving the programmer from a sync
    /// thread). Panics if called from within a tokio context, use
    /// `register_nexthop` there instead.
    pub fn register_nexthop_blocking(&self, ip: IpAddr) -> Result<NexthopId, ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .blocking_send(Command::RegisterNexthop { ip, reply: tx })
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.blocking_recv().map_err(|_| ProgrammerError::Shutdown)?
    }

    /// Decrement the refcount on `ip`. Frees the ID when refcount
    /// hits zero (marked `Failed` in the BPF map so any stale
    /// lookups bail out with `FibNoNeigh`).
    pub async fn unregister_nexthop(&self, ip: IpAddr) -> Result<(), ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::UnregisterNexthop { ip, reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)?
    }

    /// Apply a [`RouteEvent`] from the RouteSource. Issues the
    /// corresponding writes to FIB_V4 / FIB_V6 / NEXTHOPS /
    /// ECMP_GROUPS and updates the userspace mirror. Awaits
    /// completion; errors surface through the reply channel.
    pub async fn apply_route_event(&self, event: RouteEvent) -> Result<(), ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::ApplyRouteEvent { event, reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)?
    }

    /// Dispatch one accepted BGP UPDATE or BMP RouteMonitoring frame.
    /// Only Add/Del belong here. Await each chunk before constructing the
    /// next, so neither a later frame nor End-of-RIB can get ahead of it.
    /// An interrupted wait can still have changed the mirror.
    pub(super) async fn apply_update(
        &self,
        mut changes: impl Iterator<Item = RouteEvent>,
        resync_owed: &AtomicBool,
        peer_id: PeerId,
    ) {
        let report = |outcome: Result<(), ProgrammerError>| {
            if let Err(e) = outcome {
                if !matches!(e, ProgrammerError::Admission(_)) {
                    warn!(?peer_id, error = %e, "route event dispatch failed");
                }
            }
        };
        while let Some(first) = changes.next() {
            resync_owed.store(true, Ordering::Release);
            let Some(second) = changes.next() else {
                // Avoid batch allocations for a one-prefix UPDATE.
                report(self.apply_route_event(first).await);
                return;
            };
            let rest = changes.by_ref().take(UPDATE_BATCH - 2);
            let mut events = Vec::with_capacity(2 + rest.size_hint().1.unwrap_or(UPDATE_BATCH - 2));
            events.extend([first, second]);
            events.extend(rest);
            let count = events.len();
            let (reply, rx) = oneshot::channel();
            let cmd = Command::ApplyRouteBatch(RouteBatch { events, reply });
            if self.tx.send(cmd).await.is_ok() {
                if let Ok(outcomes) = rx.await {
                    outcomes.into_iter().for_each(report);
                    continue;
                }
            }
            // Same outcome as a failed single send or dropped reply for
            // each change. Still consume the UPDATE for family tracking.
            for _ in 0..count {
                report(Err(ProgrammerError::Shutdown));
            }
        }
    }

    /// [`Self::apply_route_event`] without waiting for the event to be
    /// applied: it is queued behind every command sent before it, which
    /// is all the ordering either method gives, and its outcome is not
    /// reported. For a sender that must not wait out the programmer's
    /// current work, such as the BGP listener's `Resync` between
    /// sessions, which would otherwise hold the next handshake behind it.
    pub async fn queue_route_event(&self, event: RouteEvent) -> Result<(), ProgrammerError> {
        let (tx, _) = oneshot::channel();
        self.tx
            .send(Command::ApplyRouteEvent { event, reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)
    }

    /// Return the current `(v4, v6)` route mirror counts: every record,
    /// the resolver's `local-prefix` host routes included. A completeness
    /// authority compares against [`Self::session_route_counts`] instead.
    /// Reads the programmer's in-memory mirror, not the BPF maps
    /// the mirror is the authoritative record of what the programmer
    /// believes it has written.
    pub async fn mirror_counts(&self) -> Result<(usize, usize), ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::MirrorCounts { reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)
    }

    /// How many prefixes ROUTE-SOURCE peers have in the mirror, per
    /// family, and how many routes the second tier is fed that no route
    /// source delivered. What a completeness authority's count is
    /// compared against.
    ///
    /// Narrower than [`Self::mirror_counts`] for the reason
    /// [`Self::session_families`] is: the mirror also holds the
    /// neighbour resolver's synthetic `local-prefix` /32s and /128s
    /// (and any `fallback-default`) under [`PeerId::local_arp`], and no
    /// authority counts those. On a full table they are noise; on a box
    /// whose feed carries 22 prefixes, 50 of them read the mirror as
    /// 70 — "far more than the authority reports" — and the steering
    /// gate refused for good.
    pub async fn session_route_counts(&self) -> Result<SessionRouteCounts, ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::SessionRouteCounts { reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)
    }

    /// Whether any advertisement from a ROUTE-SOURCE peer is still in
    /// the mirror.
    ///
    /// Deliberately narrower than [`Self::mirror_counts`], which counts
    /// the whole shared mirror — including the synthetic `local-prefix`
    /// /32s and /128s the neighbour resolver injects through this same
    /// handle under [`PeerId::local_arp`]. Those are resident for the
    /// daemon's life and belong to no session, so a caller asking "did
    /// the previous stream leave anything behind" gets a permanent
    /// `true` from them and never sees a clean slate (review finding).
    pub async fn has_session_routes(&self) -> Result<bool, ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::HasSessionRoutes { reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)
    }

    /// `(any v4, any v6)` among ROUTE-SOURCE routes — which address
    /// families the feed is actually delivering.
    ///
    /// Narrower than [`Self::mirror_counts`] for the reason
    /// [`Self::has_session_routes`] is: the synthetic `local-prefix`
    /// routes live in the same mirror under [`PeerId::local_arp`] and
    /// belong to no session. Asked of the whole mirror, one
    /// `local-prefix6` /128 answers "the feed carries v6" on a box
    /// whose upstreams carry nothing but v4 — and the FRR authority
    /// then revokes, stickily, for a family nobody forgot to declare
    /// (review finding, PR #234).
    ///
    /// Each path counts toward presence. For distinct prefixes across
    /// paths and peers use [`Self::session_route_counts`].
    pub async fn session_families(&self) -> Result<(bool, bool), ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::SessionFamilies { reply: tx })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)
    }

    /// The route source's session is established (BGP: OPEN exchanged;
    /// BMP: Initiation received), before any route of it is dispatched:
    /// with `route-ledger-replica listen`, the first such connect of the
    /// process to a mirror holding no route-source route seeds the mirror
    /// from the kept replica, exactly as a start seeds from its own ledger.
    /// Queued, not awaited: every route event the session sends after
    /// this is applied after the seed, as at a start. Without a replica
    /// adopter, and at every later connect, it does nothing.
    pub async fn queue_adopt_replica(&self) -> Result<(), ProgrammerError> {
        self.tx
            .send(Command::AdoptReplica { reply: None })
            .await
            .map_err(|_| ProgrammerError::Shutdown)
    }

    /// [`Self::queue_adopt_replica`], answered: for tests.
    pub async fn adopt_replica(&self) -> Result<AdoptOutcome, ProgrammerError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::AdoptReplica { reply: Some(tx) })
            .await
            .map_err(|_| ProgrammerError::Shutdown)?;
        rx.await.map_err(|_| ProgrammerError::Shutdown)
    }

    /// Snapshot the mirror's route-source advertisements as a route
    /// ledger record for `identity` (the configured route source),
    /// stamped `written_at_unix`. Queued behind every command already
    /// sent, so it describes the mirror after them. `Err` with nothing to
    /// preserve, or with the programmer gone.
    pub async fn encode_ledger(
        &self,
        identity: String,
        written_at_unix: u64,
    ) -> Result<EncodedLedger, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::EncodeLedger {
                identity,
                written_at_unix,
                reply: tx,
            })
            .await
            .map_err(|_| ProgrammerError::Shutdown.to_string())?;
        rx.await
            .map_err(|_| ProgrammerError::Shutdown.to_string())?
    }

    /// [`Self::encode_ledger`] for `route-ledger-replica push`, taken only
    /// while this box is the one being fed: `Ok(Err(why))` when the mirror
    /// holds no route-source routes, or when some are unconfirmed since
    /// the route source's session went down (a box that was primary keeps
    /// its last session's routes for the next one; pushing them would
    /// hand the standby a table nobody feeds) or since a seed.
    pub async fn replica_snapshot(
        &self,
        identity: String,
        written_at_unix: u64,
    ) -> Result<Result<EncodedLedger, &'static str>, String> {
        self.replica_snapshot_until(
            identity,
            written_at_unix,
            Instant::now() + super::replica::SNAPSHOT_BUDGET,
        )
        .await
    }

    /// The periodic pusher starts its budget before spawning the task
    /// that queues this request. Don't start encoding past that deadline.
    pub async fn replica_snapshot_until(
        &self,
        identity: String,
        written_at_unix: u64,
        deadline: Instant,
    ) -> Result<Result<EncodedLedger, &'static str>, String> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::ReplicaSnapshot {
                identity,
                written_at_unix,
                deadline,
                reply: tx,
            })
            .await
            .map_err(|_| ProgrammerError::Shutdown.to_string())?;
        rx.await
            .map_err(|_| ProgrammerError::Shutdown.to_string())?
    }
}

/// Shared log of every [`RouteEvent`] a [`recording_handle`] observed,
/// in dispatch order, how many re-probe nudges it was sent, and how many
/// times it was asked whether the mirror holds session routes.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct RouteEventLog {
    events: std::sync::Arc<std::sync::Mutex<Vec<RouteEvent>>>,
    reprobe_nudges: std::sync::Arc<std::sync::atomic::AtomicU64>,
    session_route_queries: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

#[doc(hidden)]
impl RouteEventLog {
    /// Snapshot the events recorded so far.
    pub fn events(&self) -> Vec<RouteEvent> {
        self.events.lock().expect("RouteEventLog poisoned").clone()
    }

    pub fn len(&self) -> usize {
        self.events.lock().expect("RouteEventLog poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// [`FibProgrammerHandle::reprobe_unresolved_now`] calls received.
    pub fn reprobe_nudges(&self) -> u64 {
        self.reprobe_nudges
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// [`FibProgrammerHandle::has_session_routes`] calls received: the BMP
    /// station makes one at the end of every connection it admitted.
    pub fn session_route_queries(&self) -> u64 {
        self.session_route_queries
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The mirror as a completeness authority sees it
/// ([`FibProgrammerHandle::session_route_counts`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionRouteCounts {
    /// v4 prefixes with at least one route-source advertisement.
    pub v4: usize,
    /// v6 prefixes with at least one route-source advertisement.
    pub v6: usize,
    /// Prefixes the second tier is fed that no route source delivered:
    /// a `fallback-default` with no session default under it. Not in
    /// `v4`/`v6`, because no authority counts them, but a consumer that
    /// counts what it was fed holds them.
    pub unsourced: usize,
}

impl SessionRouteCounts {
    /// Both families' route-source prefixes.
    pub fn total(&self) -> usize {
        self.v4 + self.v6
    }
}

/// Build a [`FibProgrammerHandle`] that records `RouteEvent`s instead of
/// writing BPF maps, plus the log to inspect.
///
/// Exists so the neighbour resolver's `local-prefix` emission path can
/// be tested against a real kernel neighbour table without also needing
/// CAP_BPF, a bpffs mount, and a loaded ELF. That combination is why
/// `with_local_prefixes` had no integration coverage at either family:
/// the netns harness and the bpffs harness live in separate test crates
/// that cannot import each other.
///
/// Replies `Ok` to everything. `Command` stays private; only the
/// recorded events are observable.
#[doc(hidden)]
pub fn recording_handle() -> (FibProgrammerHandle, RouteEventLog) {
    recording_handle_reporting((0, 0))
}

/// [`recording_handle`], answering `mirror_counts` with `counts` — for
/// the authority tests, which need a mirror that can agree with the
/// authority's count.
#[doc(hidden)]
pub fn recording_handle_reporting(counts: (usize, usize)) -> (FibProgrammerHandle, RouteEventLog) {
    let (tx, rx) = mpsc::channel::<Command>(256);
    (
        FibProgrammerHandle {
            tx,
            recovery: Arc::default(),
        },
        spawn_recorder(rx, counts, None),
    )
}

/// Holds a [`gated_recording_handle`]'s applies until opened.
#[cfg(test)]
pub(crate) struct ApplyGate {
    open: tokio::sync::watch::Sender<bool>,
    arrived: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
impl ApplyGate {
    /// Release the held apply and every one after it.
    pub(crate) fn open(&self) {
        self.open.send_replace(true);
    }

    /// How many apply commands (single or batch) have reached the actor.
    pub(crate) fn arrived(&self) -> usize {
        self.arrived.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// [`recording_handle`] whose actor holds the first route apply
/// until the gate opens: a programmer stalled mid-ingest. Serial like
/// the real actor, so nothing queued behind the held apply is answered
/// either — the route source's await on it simply does not return.
#[cfg(test)]
pub(crate) fn gated_recording_handle() -> (FibProgrammerHandle, RouteEventLog, ApplyGate) {
    let (open, open_rx) = tokio::sync::watch::channel(false);
    let arrived = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (tx, rx) = mpsc::channel::<Command>(256);
    let log = spawn_recorder(rx, (0, 0), Some((open_rx, arrived.clone())));
    (
        FibProgrammerHandle {
            tx,
            recovery: Arc::default(),
        },
        log,
        ApplyGate { open, arrived },
    )
}

/// A [`recording_handle`] whose commands nobody answers until
/// [`HeldCommands::release`] — a programmer that is busy, as during a
/// route-ledger seed or a full-table load. For the resolver test that a
/// long wait on the programmer is not mistaken for a stuck resolver.
#[doc(hidden)]
pub fn held_handle() -> (FibProgrammerHandle, HeldCommands) {
    let (tx, rx) = mpsc::channel::<Command>(256);
    (
        FibProgrammerHandle {
            tx,
            recovery: Arc::default(),
        },
        HeldCommands(rx),
    )
}

/// See [`held_handle`].
#[doc(hidden)]
pub struct HeldCommands(mpsc::Receiver<Command>);

#[doc(hidden)]
impl HeldCommands {
    /// Start answering, as [`recording_handle`] does, from the first
    /// command held. Call inside a tokio runtime.
    pub fn release(self) -> RouteEventLog {
        spawn_recorder(self.0, (0, 0), None)
    }
}

type RecorderGate = (
    tokio::sync::watch::Receiver<bool>,
    Arc<std::sync::atomic::AtomicUsize>,
);

fn spawn_recorder(
    mut rx: mpsc::Receiver<Command>,
    counts: (usize, usize),
    mut gate: Option<RecorderGate>,
) -> RouteEventLog {
    let log = RouteEventLog::default();
    let sink = log.clone();
    tokio::spawn(async move {
        let mut next_id: NexthopId = 1;
        while let Some(cmd) = rx.recv().await {
            if matches!(
                cmd,
                Command::ApplyRouteEvent { .. } | Command::ApplyRouteBatch(_)
            ) {
                if let Some((open, arrived)) = gate.as_mut() {
                    arrived.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    // A dropped gate releases too: the test is over.
                    let _ = open.wait_for(|open| *open).await;
                }
            }
            match cmd {
                Command::ApplyRouteEvent { event, reply } => {
                    sink.events
                        .lock()
                        .expect("RouteEventLog poisoned")
                        .push(event);
                    let _ = reply.send(Ok(()));
                }
                Command::ApplyRouteBatch(batch) => {
                    let mut events = sink.events.lock().expect("RouteEventLog poisoned");
                    batch.apply(|event| {
                        events.push(event);
                        Ok(())
                    });
                }
                Command::ReprobeNow => {
                    sink.reprobe_nudges
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Command::RegisterNexthop { reply, .. } => {
                    let id = next_id;
                    next_id = next_id.wrapping_add(1);
                    let _ = reply.send(Ok(id));
                }
                Command::UnregisterNexthop { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Command::MirrorCounts { reply } => {
                    let _ = reply.send(counts);
                }
                Command::SessionRouteCounts { reply } => {
                    let _ = reply.send(SessionRouteCounts {
                        v4: counts.0,
                        v6: counts.1,
                        unsourced: 0,
                    });
                }
                Command::HasSessionRoutes { reply } => {
                    sink.session_route_queries
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let _ = reply.send(false);
                }
                Command::SessionFamilies { reply } => {
                    let _ = reply.send((false, false));
                }
                Command::EncodeLedger { reply, .. } => {
                    let _ = reply.send(Err("a recording handle holds no mirror".into()));
                }
                Command::ReplicaSnapshot { reply, .. } => {
                    let _ = reply.send(Err("a recording handle holds no mirror".into()));
                }
                Command::AdoptReplica { reply } => {
                    if let Some(r) = reply {
                        let _ = r.send(AdoptOutcome::NotConfigured);
                    }
                }
                // Fire-and-forget; nothing to record or reply to.
                Command::SetCacheEnabled { .. } | Command::SetNexthopPin { .. } => {}
            }
        }
    });
    log
}

struct RouteBatch {
    events: Vec<RouteEvent>,
    reply: oneshot::Sender<Vec<Result<(), ProgrammerError>>>,
}

impl RouteBatch {
    fn apply(self, change: impl FnMut(RouteEvent) -> Result<(), ProgrammerError>) {
        // Collect each outcome, including those after an error. Never
        // coalesce even adjacent changes to the same path.
        let _ = self
            .reply
            .send(self.events.into_iter().map(change).collect());
    }
}

enum Command {
    RegisterNexthop {
        ip: IpAddr,
        reply: oneshot::Sender<Result<NexthopId, ProgrammerError>>,
    },
    UnregisterNexthop {
        ip: IpAddr,
        reply: oneshot::Sender<Result<(), ProgrammerError>>,
    },
    /// Apply a [`RouteEvent`] from the RouteSource. The reply fires
    /// after the FIB / NEXTHOPS / ECMP_GROUPS writes complete; on
    /// capacity / map-write failures the error surfaces through it.
    ApplyRouteEvent {
        event: RouteEvent,
        reply: oneshot::Sender<Result<(), ProgrammerError>>,
    },
    ApplyRouteBatch(RouteBatch),
    /// Report `(routes_v4.len(), routes_v6.len())` from the
    /// programmer's mirror state. Used by the integrity checker.
    MirrorCounts {
        reply: oneshot::Sender<(usize, usize)>,
    },
    /// See [`FibProgrammerHandle::session_route_counts`].
    SessionRouteCounts {
        reply: oneshot::Sender<SessionRouteCounts>,
    },
    /// Report whether any route-source peer still holds an
    /// advertisement. See [`FibProgrammerHandle::has_session_routes`].
    HasSessionRoutes {
        reply: oneshot::Sender<bool>,
    },
    /// Report which families route-source routes occupy. See
    /// [`FibProgrammerHandle::session_families`].
    SessionFamilies {
        reply: oneshot::Sender<(bool, bool)>,
    },
    /// Flip the destination cache on or off. Fire-and-forget: config
    /// apply and SIGHUP reconcile send this instead of touching
    /// FIB_CACHE_CFG themselves — the programmer is the map's sole
    /// writer, which serializes enable flips against generation bumps
    /// by construction.
    SetCacheEnabled {
        on: bool,
    },
    /// v0.2.9 FDB-pin: set or clear a nexthop's pinned egress
    /// `(port_ifindex, vid)`. Fire-and-forget from the
    /// NeighborResolver (the only sender), which owns the AF_BRIDGE
    /// FDB view; the programmer stays the sole NEXTHOPS writer and
    /// applies the pin under the same seqlock as every other entry
    /// write. Idempotent: repeats with an unchanged pin are absorbed
    /// by the stored-state comparison.
    SetNexthopPin {
        ip: IpAddr,
        pin: Option<(u32, u16)>,
    },
    /// Re-probe every unresolved nexthop now. Fire-and-forget. See
    /// [`FibProgrammerHandle::reprobe_unresolved_now`].
    ReprobeNow,
    /// Snapshot the mirror's route-source advertisements as a route
    /// ledger record. See [`FibProgrammerHandle::encode_ledger`].
    EncodeLedger {
        identity: String,
        written_at_unix: u64,
        reply: oneshot::Sender<Result<EncodedLedger, String>>,
    },
    /// [`Command::EncodeLedger`] only while this box is fed. See
    /// [`FibProgrammerHandle::replica_snapshot`].
    ReplicaSnapshot {
        identity: String,
        written_at_unix: u64,
        deadline: Instant,
        reply: oneshot::Sender<Result<Result<EncodedLedger, &'static str>, String>>,
    },
    /// The route source has connected: seed from the standby's replica if
    /// this is the first connect to an empty mirror. See
    /// [`FibProgrammerHandle::queue_adopt_replica`].
    AdoptReplica {
        reply: Option<oneshot::Sender<AdoptOutcome>>,
    },
}

/// What [`FibProgrammerHandle::adopt_replica`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdoptOutcome {
    /// The replica passed; the mirror seeds from it ahead of every route
    /// event queued after this.
    Adopted,
    /// Not adopted, by the code the event and the status row carry.
    NotAdopted(&'static str),
    /// No `route-ledger-replica listen`, or this process already decided
    /// at an earlier connect.
    NotConfigured,
}

/// Per-nexthop state tracked in userspace. Refcount lets multiple
/// routes share a single NexthopId without duplicating BPF-map slots.
struct NexthopRecord {
    id: NexthopId,
    refcount: u32,
    /// Latest known MAC + ifindex from the kernel. `None` until the
    /// first `NeighEvent::Learned` arrives for `ip`.
    resolved: Option<(u32, [u8; 6])>,
    /// Full data of the last `Learned` event **iff the entry is
    /// currently written Resolved** (v0.2.9): `(ifindex, mac,
    /// src_mac)`. Cleared on `Failed`/`Gone`, unlike `resolved`, which
    /// deliberately keeps last-known-good for diagnostics. A pin
    /// arriving via `SetNexthopPin` may only rewrite a live entry —
    /// rewriting from `resolved` could resurrect a dead nexthop.
    live: Option<(u32, [u8; 6], [u8; 6])>,
}

/// Whether `peer`'s advertisements belong to the route source's session
/// rather than to the neighbour resolver, which injects the
/// `local-prefix` host routes and the `fallback-default` 0/0 under
/// [`PeerId::local_arp`].
///
/// The one answer for every caller that asks: Resync marking, and with
/// it the GC, plus [`FibProgrammerHandle::has_session_routes`] and
/// [`FibProgrammerHandle::session_families`]. Resync once marked the
/// whole mirror. The resolver seeds its routes once and re-adds a host
/// route only on a kernel neighbour update, so no session re-announced
/// them, and every reconnect's GC deleted them: the fallback default in
/// both tiers.
///
/// Sound only because route sources build their ids with
/// [`PeerId::route_source`], which cannot produce a local-ARP id. Were a
/// feed id hashed straight from sender-chosen fields, a sender could
/// land one in that namespace and exempt its routes from the GC.
fn is_session_peer(peer: PeerId) -> bool {
    peer.as_local_arp_ifindex().is_none()
}

/// Whether a mirror record is a local-delivery host route, which stays
/// off the second tier (the announce site in `recompute_fib_entry_inner`).
///
/// Every advertisement must come from the local-ARP namespace AND every
/// nexthop must be the route's own address: `local-prefix` seeds each
/// neighbour as a /32 or /128 whose nexthop is the host itself. The
/// peer namespace alone is not enough, because `fallback-default`
/// injects its 0.0.0.0/0 under a local-ARP peer too — so it scopes like
/// the /32s and never counts as a session route — yet it is a gatewayed
/// route via a real upstream. Filtered with the /32s, it never reached
/// the second tier, whose FIB then dropped every destination only the
/// default covers, all of which this tier forwards upstream: measured
/// on the primary at 167 pps once steering went live (2026-09-26).
fn is_local_delivery(
    prefix: &IpPrefix,
    peers: impl Iterator<Item = PeerId>,
    nexthops: &[IpAddr],
) -> bool {
    let mut peers = peers.peekable();
    if peers.peek().is_none() || !peers.all(|p| p.as_local_arp_ifindex().is_some()) {
        return false;
    }
    nexthops.iter().all(|nh| match (prefix, nh) {
        (
            IpPrefix::V4 {
                addr,
                prefix_len: 32,
            },
            IpAddr::V4(a),
        ) => a.octets() == *addr,
        (
            IpPrefix::V6 {
                addr,
                prefix_len: 128,
            },
            IpAddr::V6(a),
        ) => a.octets() == *addr,
        _ => false,
    })
}

/// Advertisements change before recompute. Keep the last successful
/// installation separately so a failed write can be retried and the
/// right kernel IDs released when a replacement or withdrawal lands.
#[derive(Debug)]
struct RouteRecord {
    /// Per-advertisement nexthop, keyed by `(peer_id, path_id)`. A
    /// non-ADD-PATH source contributes one entry with `path_id =
    /// None`; an ADD-PATH-negotiated source contributes one entry
    /// per `path_id` the peer transmitted, in stable key order.
    advertisements: Advertisements,
    /// Currently-installed FibValue in the BPF FIB map; mirrors
    /// what the data plane is reading.
    fib_value: FibValue,
    /// Currently-installed nexthop IPs (sorted, deduplicated).
    /// Mirrors what `fib_value` points at. Used to release refcounts
    /// when the union changes or the prefix is torn down.
    nexthop_ips: Nexthops,
}

/// RFC 4271 §5.1.5: when LOCAL_PREF is absent, treat as the
/// implementation-defined default. Bird (and most others) use 100.
/// PacketFrame matches that for advertisements where the source did
/// not supply a value (non-BGP sources, malformed UPDATEs, etc.).
const DEFAULT_LOCAL_PREF: u32 = 100;

/// The nexthops a prefix installs, sorted and deduplicated, and its
/// origin AS, from its advertisements and `ecmp-max-local-pref` (`cap`).
///
/// Only the maximum local-pref tier counts. This preserves
/// operator-encoded BGP preferences (e.g., IX peers at LP 150 vs transit
/// at LP 100) under ADD-PATH aggregation: ECMP forms within a tier, not
/// across tiers, and a lower tier is promoted only when the top one is
/// withdrawn. Advertisements with no `local_pref` are normalized to
/// DEFAULT_LOCAL_PREF (RFC 4271 §5.1.5).
///
/// At or below `cap` (or with no `cap`) the whole tier is the set. Above
/// it the set is the tier's **lowest nexthop address** alone. Lowest
/// address, not lowest `(peer, path id)`, because it is a function of
/// the tier's nexthops only: ADD-PATH path ids are the sender's per-prefix
/// numbering, reassigned when its session or daemon restarts, so a choice
/// keyed on them could move on a reconnect with no routing change, and a
/// seed or a standby's replica (which keep nexthops and local-pref) would
/// not be guaranteed to land where the live session puts it. Lower tiers,
/// other prefixes and arrival order cannot move it; it changes only when
/// the chosen nexthop leaves the top tier or a lower address joins it.
///
/// The origin AS comes from the same selection: the first advertisement,
/// in (peer, path) order, that names one, among those carrying the chosen
/// nexthop when there is one path, else in the tier.
fn select_nexthops(
    advertisements: &Advertisements,
    cap: Option<u32>,
) -> (Vec<IpAddr>, Option<u32>) {
    let lp = |adv: &Advertisement| adv.local_pref.unwrap_or(DEFAULT_LOCAL_PREF);
    let Some(max_lp) = advertisements.values().map(lp).max() else {
        return (Vec::new(), None);
    };
    let tier = || advertisements.values().filter(move |a| lp(a) == max_lp);
    let tier_origin = || tier().find_map(|a| a.origin_asn);
    if cap.is_some_and(|cap| max_lp > cap) {
        let Some(chosen) = tier().flat_map(|a| a.nexthops.iter().copied()).min() else {
            return (Vec::new(), None);
        };
        let origin = tier()
            .filter(|a| a.nexthops.contains(&chosen))
            .find_map(|a| a.origin_asn)
            .or_else(tier_origin);
        return (vec![chosen], origin);
    }
    let mut set: Vec<IpAddr> = tier().flat_map(|a| a.nexthops.iter().copied()).collect();
    set.sort_unstable();
    set.dedup();
    (set, tier_origin())
}

/// Per-ECMP-group state. Refcount lets many prefixes share one
/// group. The `id` is always the HashMap key we found this record
/// under; no separate `id` field since we only ever look it up by
/// that key.
#[derive(Debug)]
struct EcmpRecord {
    refcount: u32,
    /// Sorted `NexthopId`s + hash_mode. Sorting gives a canonical
    /// signature so `{NH1, NH2}` and `{NH2, NH1}` dedup to the same
    /// group regardless of BGP announcement order.
    nh_ids_sorted: Vec<NexthopId>,
    hash_mode: u8,
}

/// Canonical ECMP dedup key. `Vec<NexthopId>` is already sorted
/// by construction in `compute_signature`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EcmpSignature {
    nh_ids_sorted: Vec<NexthopId>,
    hash_mode: u8,
}

/// Reclaim queue entry for the default-route replace-by-swap path.
/// `release_at` is the earliest instant at which it's safe to free
/// the ID, an in-flight XDP program invocation may have read the
/// old FibValue and be about to dereference this nexthop / group.
#[derive(Debug)]
struct PendingReclaim {
    release_at: Instant,
    kind: ReclaimKind,
}

#[derive(Debug)]
enum ReclaimKind {
    /// Free a nexthop ID. Triggers `unregister` logic (refcount
    /// decrement; slot tombstoned + ID freed when refcount hits 0).
    Nexthop(IpAddr),
    /// Free an ECMP group ID. Decrements refcount; frees slot when 0.
    Ecmp(EcmpGroupId),
}

pub struct FibProgrammer {
    nexthops: Array<MapData, NexthopEntry>,
    fib_v4: LpmTrie<MapData, [u8; 4], FibValue>,
    fib_v6: LpmTrie<MapData, [u8; 16], FibValue>,
    ecmp_groups: Array<MapData, EcmpGroup>,

    events_rx: mpsc::Receiver<NeighEvent>,
    cmd_rx: mpsc::Receiver<Command>,
    shutdown: CancellationToken,

    // --- Nexthop state (Phase 2) ---
    by_ip: HashMap<IpAddr, NexthopRecord>,
    /// v0.2.9 FDB-pin decisions from the resolver, keyed by nexthop
    /// IP: `(bridge-member port ifindex, egress VID)`. Consulted on
    /// every `Learned` write; a `SetNexthopPin` on a live entry
    /// rewrites it immediately. Stored independently of `by_ip` so a
    /// pin arriving before nexthop registration isn't lost.
    pins: HashMap<IpAddr, (u32, u16)>,
    /// Reverse index: NexthopId → IpAddr. Held separately so
    /// NeighEvent → NexthopId lookup is O(1) instead of scanning
    /// every record.
    by_id: HashMap<NexthopId, IpAddr>,
    /// Latest seq value written per ID. Seqlock discipline requires
    /// each write to go odd-then-even from the current value.
    seq_by_id: HashMap<NexthopId, u32>,
    free_ids: Vec<NexthopId>,
    next_id: NexthopId,

    // --- Route state (Phase 3) ---
    /// Prefix → route record. Separate v4 / v6 maps so the key is
    /// the raw `(addr, prefix_len)` tuple (which is `Hash`) rather
    /// than the enum wrapper.
    routes_v4: HashMap<([u8; 4], u8), RouteRecord>,
    routes_v6: HashMap<([u8; 16], u8), RouteRecord>,
    nexthop_lists: NexthopCache,
    /// `ecmp-max-local-pref`: above this LOCAL_PREF a prefix's top tier
    /// installs one nexthop instead of an ECMP group ([`select_nexthops`]).
    /// `None` (the directive absent) forms ECMP at every tier. Fixed for
    /// the process's life ([`Self::set_ecmp_max_local_pref`]).
    ecmp_max_local_pref: Option<u32>,
    /// The one listener peer that disconnects with Resync, never PeerDown.
    /// Its prefixes need no reverse index, even during a ledger seed.
    bgp_peer: Option<PeerId>,
    /// PeerDown index for every other peer, including the resolver's.
    /// Values are keys into `routes_v4` / `routes_v6` (`true` = v4).
    routes_by_peer: HashMap<PeerId, HashSet<(bool, [u8; 16], u8)>>,

    /// Indexed by address family (v4 first). No retry key for a refused prefix.
    route_budgets: [FamilyBudget; 2],
    replay: ReplayState,
    recovery: Arc<FeedRecovery>,
    // Local synth routes are replayed from the kernel at daemon startup.
    local_admission_incomplete: bool,

    // --- ECMP state (Phase 3) ---
    /// Dedup map: signature → group ID.
    ecmp_by_signature: HashMap<EcmpSignature, EcmpGroupId>,
    /// Per-group record: refcount, canonical NH set, hash mode.
    ecmp_by_id: HashMap<EcmpGroupId, EcmpRecord>,
    free_ecmp_ids: Vec<EcmpGroupId>,
    next_ecmp_id: EcmpGroupId,

    // --- Default-route reclaim queue (Phase 3) ---
    reclaim_queue: VecDeque<PendingReclaim>,

    /// Prefixes whose recompute failed and has not since succeeded.
    ///
    /// Every producer changes the advertisements BEFORE recomputing, so
    /// no failure is retryable by re-running the operation that caused
    /// it:
    ///
    /// - `gc_prefix` removes the unseen advertisements first, so the
    ///   next GC collects no victims and would report a vacuous `Ok`
    ///   over a prefix still installed with the withdrawn stream's
    ///   nexthops — which a second tier reads as "the GC finished, the
    ///   mirror is current".
    /// - a `PeerDown` drains the peer's advertisements before
    ///   recomputing, so after a failure nothing else
    ///   records that the prefix may still forward over the departed
    ///   peer's nexthops — which it does whenever another
    ///   advertisement (a `local_arp` /32) keeps the record alive and
    ///   the mirror keeps its pre-failure `nexthop_ips`.
    ///
    /// - an `Add` or `Del` (or a seeded route): the mirror holds the new
    ///   advertisements and the FIB the old entry, or none, and the route
    ///   source will not send the route again. Owed so the next GC
    ///   retries it, and so `dry-run until-seeded` does not call the
    ///   mirror whole over it (review finding on #398).
    ///
    /// All are review findings, and they are one shape: the mirror says
    /// one thing while the installed state says otherwise. Retried at the next GC, cleared by any successful
    /// recompute of the prefix. While non-empty the GC is not complete
    /// and says so, and [`FibProgrammerHandle::has_session_routes`]
    /// answers yes.
    ///
    /// A withdrawal whose LPM delete failed is owed as well, and is the
    /// one debt whose record is already gone: what its retry deletes is
    /// in [`Self::undeleted`].
    recompute_owed: HashSet<IpPrefix>,

    /// Withdrawn prefixes whose LPM delete failed, by family (v4 first):
    /// the value the kernel entry still holds and the nexthops it pins.
    ///
    /// The record leaves the mirror before the delete (see
    /// `withdraw_from_mirror`), so without this a retry found no record,
    /// answered `Ok` without touching the map, cleared the debt and freed
    /// the prefix's slot while the kernel kept forwarding the withdrawn
    /// route (Codex Security finding occ_26038f66's verification). Each
    /// entry is cleared only by an observed outcome: a delete that
    /// succeeds, or a write of a re-announced value over it. Both reclaim
    /// what it holds, which is unsafe to free while the entry exists.
    ///
    /// Each entry holds a prefix slot ([`Self::prefix_slots`]).
    undeleted: [HashMap<IpPrefix, (FibValue, Nexthops)>; 2],

    // --- Second tier (Phase 4) ---
    /// Where the resolved FIB is announced, when a second forwarding
    /// tier is configured. `None` in every harness and in any run
    /// without `module vpp-offload`, and the notification sites are
    /// `if let Some(..)` — so an absent sink costs one branch per
    /// mirror commit and nothing else.
    ///
    /// See [`ResolvedRouteSink`] for why this carries the *resolved*
    /// union rather than the events that produced it, and why it cannot
    /// report failure back to this task.
    route_sink: Option<Arc<dyn ResolvedRouteSink>>,
    /// Where each prefix's origin AS is published, when flow export
    /// needs AS numbers. `None` otherwise, and the publishing site is an
    /// `if let Some(..)`.
    asn_table: Option<Arc<packetframe_common::fib::asn::AsnTable>>,

    // --- Destination cache (v0.2.8, default-off experiment) ---
    /// FIB_CACHE_CFG handle. `None` in harnesses that don't exercise
    /// the cache; production (RouteController) always passes `Some`.
    /// This task is the map's SOLE writer.
    cache_cfg: Option<Array<MapData, FibCacheCfg>>,
    /// Mirrors FIB_CACHE_CFG.enabled. Toggled only via
    /// `Command::SetCacheEnabled`.
    cache_enabled: bool,
    /// Current generation. Starts at 1; 0 is the reserved never-valid
    /// generation that makes kernel-zeroed cache slots unable to
    /// false-hit. u64: wrap (and therefore stamp reuse against
    /// never-cleared slots) is unreachable in any deployment lifetime.
    cache_generation: u64,
    /// True while a generation publish has failed and no later write
    /// has succeeded. While wedged (and enabled), the reclaim queue is
    /// frozen: the kernel may still be validating cached entries
    /// against the last published generation, so freeing the nexthop /
    /// ECMP slots those entries reference would convert an unpublished
    /// bump into a use-after-reclaim misroute. Slots leak (bounded by
    /// churn during the wedge) instead — strictly the safer failure.
    cache_publish_wedged: bool,
    /// Whether seed and live FIB writes can be batched. Cleared for
    /// good the first time the kernel refuses a batch outright (a kernel
    /// without `BPF_MAP_UPDATE_BATCH` for LPM tries), after which it
    /// writes one entry per syscall, as every write did before.
    batched_fib_writes: bool,

    // --- Proactive resolve (Phase 3.9 fix) ---
    /// Handle to the NeighborResolver. Every newly-allocated nexthop
    /// fires `request_resolve(ip)`. The resolver consults its seeded
    /// kernel-ARP cache and either emits a synthetic Learned event
    /// (typical case post-rc2) or falls through to an
    /// `RTM_NEWNEIGH NUD_NONE` proactive probe.
    ///
    /// Without this call, nexthops only resolve when the kernel
    /// happens to multicast a state transition, which doesn't fire
    /// for stable REACHABLE entries. That bug left ~95 % of BGP
    /// nexthops stuck in `incomplete` in pre-rc4 builds.
    /// `Option` so test harnesses can pass `None`.
    neigh_handle: Option<NeighborResolveHandle>,
    /// Nexthops owed a re-probe: every allocated slot that is not
    /// `Resolved`, keyed by IP. Armed at allocation and on
    /// `Failed`/`Gone`, disarmed by `Learned` and by the slot being
    /// freed. See `REPROBE_TICK` for why this exists.
    reprobe: HashMap<IpAddr, Reprobe>,
    /// Lifetime counters behind the periodic re-probe summary.
    reprobe_losses: u64,
    reprobe_recoveries: u64,
    reprobe_last_stats: Instant,
    /// Rate limit on `nexthop_resolve_slow` events ([`resolve_watch`]).
    slow_budget: Budget,
    /// How long a nexthop stays unresolved before it is reported slow:
    /// [`resolve_watch::SLOW_AFTER`] ([`Self::set_slow_resolve_after`]).
    slow_after: Duration,
    /// Registered nexthops that are the router's own addresses, which
    /// the kernel never resolves and nothing re-probes
    /// ([`super::local_nexthops`]). Re-read with every re-probe summary.
    local: LocalNexthops,
    /// Where the connected routes the fast path hands to the kernel are
    /// reported, to be judged for a one-way fast path
    /// ([`crate::fib::one_way`]). Read with every re-probe summary. `None`
    /// in harnesses.
    one_way: Option<crate::fib::one_way::SharedOneWay>,

    // --- Route ledger ---
    /// A ledger to seed the mirror from, handed over before `run` (see
    /// [`Self::set_seed`]) and applied in [`SEED_CHUNK`]s at the top of
    /// the run loop. `None` once applied.
    seed: Option<PendingSeed>,
    /// True while [`Self::seed_chunk`] runs, so a nexthop it registers is
    /// known to be one the last stop saved (the pending seed is taken out
    /// of `seed` for the chunk's length).
    seeding: bool,
    /// Route-source advertisements currently `seen_this_session = false`:
    /// seeded and not yet re-advertised, or inherited across a `Resync`.
    /// Maintained at every site that inserts, replaces or removes an
    /// advertisement, and recounted at `Resync` and `InitiationComplete`.
    unseen_session: u64,
    /// Wall-clock seconds at which the oldest still-unseen route-source
    /// advertisement was last confirmed by a live session: the session
    /// loss a `Resync` reports, or a seed's own confirmation time. `None`
    /// once a GC has removed every unseen one. Written into the ledger at
    /// a stop, so a route nobody re-confirmed cannot be carried forward
    /// as fresh by restarts that never reconcile it.
    unconfirmed_since: Option<u64>,
    /// A `Resync` mark walk, an `InitiationComplete` GC or a `PeerDown`
    /// under way, applied in [`WALK_CHUNK`]s at the top of the run loop.
    /// `None` once done and answered.
    walk: Option<PendingWalk>,
    /// Where the seed's progress is reported. `None` in harnesses.
    ledger_status: Option<SharedLedgerStatus>,
    /// `dry-run`'s gate and a handle on the pinned CFG map, to let an
    /// `until-seeded` hold go when the mirror is whole
    /// ([`Self::mirror_whole`]).
    dry_run: Option<(
        crate::dry_run_gate::DryRunGate,
        Array<MapData, crate::linux_impl::FpCfg>,
    )>,
    /// A completeness authority runs and publishes: its attestation, not
    /// the route source's End-of-RIB, says the mirror is whole. False
    /// under `integrity-authority none`, where nothing would ever attest.
    dry_run_authority: bool,
    /// A trigger that fired while the mirror still owed repairs
    /// ([`Self::recompute_owed`]), or whose `CFG` write failed: retried on
    /// the reprobe tick ([`Self::check_whole`]).
    whole_retry: Option<crate::dry_run_gate::Trigger>,
    /// A seed was applied and the first `InitiationComplete` after it has
    /// not run yet: its progress is still worth reporting.
    seed_open: bool,
    /// The live route source has delivered its first route since the
    /// seed.
    seed_stream_started: bool,
    /// The completeness handle the second tier steers by, when there is
    /// one: a preserving stop's ledger records whether its word was yes
    /// for the mirror written ([`LedgerMeta::attested_for`]). `None` in
    /// harnesses and without a second tier.
    completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
    /// The configured authority's attestation scope, which an attested
    /// ledger records
    /// ([`packetframe_common::config::IntegrityAuthoritySpec::attestation_scope`]).
    attestation_scope: Option<String>,
    /// The feed session the second tier reads, told when a seed is whole
    /// ([`packetframe_common::fib::FeedSession::mark_seed_whole`]). `None`
    /// in harnesses and without a second tier.
    feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
    /// `route-ledger-replica listen`: reads the kept replica back at the
    /// route source's first connect ([`Self::adopt_replica`]). Taken by
    /// that connect, so the decision is made once per process.
    replica: Option<crate::fib::replica::Adopter>,
    /// A seed was handed over, at the start or by an adoption.
    seed_ever: bool,
    /// A route source has dispatched an event other than `PeerUp`: its
    /// first connect is behind us.
    session_event_seen: bool,
    /// The route source's current session has delivered its whole table:
    /// an `InitiationComplete` GC has finished since this programmer
    /// started or since the last `Resync`. Until then the mirror is only
    /// as much of the table as has streamed in so far, which is no
    /// replica for a standby ([`Command::ReplicaSnapshot`]).
    session_loaded: bool,
}

/// A recompute's FIB write, between [`FibProgrammer::recompute_prepare`]
/// and [`FibProgrammer::recompute_finish`].
struct FibWrite {
    prefix: IpPrefix,
    value: FibValue,
    /// The nexthops `value` holds references to, to release if the write
    /// fails.
    allocated_ips: Nexthops,
}

/// What [`FibProgrammer::recompute_prepare`] left to do.
enum Prepared {
    /// Nothing to write; the recompute's outcome.
    Settled(Result<(), ProgrammerError>),
    Write(FibWrite),
}

/// One route of a seed chunk, between its advertisements going in and its
/// FIB write landing ([`FibProgrammer::flush_seed_writes`]).
struct SeededRoute {
    prefix: IpPrefix,
    /// The first error its advertisements, or a recompute that needed no
    /// write, met.
    error: Option<ProgrammerError>,
    /// It queued a FIB write.
    writes_fib: bool,
}

/// A seed being applied: the validated ledger, how far in, and what it
/// has cost so far.
struct PendingSeed {
    ledger: RouteLedger,
    cursor: SeedCursor,
    started: Instant,
    cpu: super::seed_cpu::SeedCpu,
    advertisements: u64,
    failed: u64,
    first_error: Option<String>,
    /// An adopted replica, not this box's own ledger.
    from_replica: bool,
}

/// A `Resync` mark walk, an `InitiationComplete` GC or a `PeerDown` being
/// applied: what it visits, how far in, and the reply owed when it is
/// done.
struct PendingWalk {
    /// Every prefix the walk visits, fixed when it began: the mirror for
    /// a `Resync` or a GC with unseen advertisements, plus every owed
    /// prefix at GC (the only work on a fully confirmed mirror); for
    /// a `PeerDown` the departed peer's, out of `routes_by_peer`. Commands
    /// wait for the walk and nothing served between its chunks adds or
    /// removes a record, so the list stays current: a walk removes
    /// records only at its own cursor.
    ///
    /// An explicit PeerDown for the unindexed BGP peer can also visit
    /// unrelated prefixes. Only matching advertisements are drained.
    prefixes: Vec<IpPrefix>,
    next: usize,
    started: Instant,
    kind: WalkKind,
    reply: oneshot::Sender<Result<(), ProgrammerError>>,
}

enum WalkKind {
    /// `Resync`: route-source advertisements marked unseen so far.
    Mark { marked: usize },
    /// `InitiationComplete`.
    Gc {
        /// Advertisements removed so far.
        removed: usize,
        /// Route-source advertisements still unseen on the prefixes
        /// visited: the GC's recount of `unseen_session`.
        unseen: u64,
        /// The first failed recompute. The GC still visits every prefix.
        first_err: Option<ProgrammerError>,
    },
    /// `PeerDown`: prefixes that lost one or more of the peer's paths.
    PeerDown { peer_id: PeerId, removed: usize },
}

/// A snapshot of the mirror as a ledger, ready to write.
#[derive(Debug)]
pub struct EncodedLedger {
    pub bytes: Vec<u8>,
    pub counts: LedgerCounts,
    /// See [`LedgerMeta::confirmed_at_unix`].
    pub confirmed_at_unix: u64,
    /// The record is attested ([`LedgerMeta::attested_for`] is not empty).
    pub attested: bool,
    /// Some of its route-source routes are unconfirmed since the route
    /// source's session went down or since a seed: this box is not the
    /// one being fed, and the record is no replica for a standby.
    pub unconfirmed: bool,
    /// The route source's current session has not delivered its whole
    /// table yet (no `InitiationComplete` since the start or the last
    /// `Resync`): the record is a partial table, and no replica either.
    pub loading: bool,
    /// Time the programmer spent building it.
    pub took: Duration,
}

/// One pending re-probe. `attempts` drives the backoff; `episode` is the
/// unresolved stretch it belongs to, for the slow-resolution events
/// ([`resolve_watch`]).
#[derive(Debug, Clone)]
struct Reprobe {
    due: Instant,
    attempts: u32,
    episode: Episode,
}

impl FibProgrammer {
    /// Open the `NEXTHOPS` map from the bpffs pin and return a
    /// typed `Array` handle. Must be called after the loader has
    /// attached and pinned the map.
    pub fn open_nexthops(
        bpffs_root: &Path,
    ) -> Result<Array<MapData, NexthopEntry>, ProgrammerError> {
        let pin_path = pin::map_path(bpffs_root, "NEXTHOPS");
        let map_data = MapData::from_pin(&pin_path)
            .map_err(|e| ProgrammerError::MapOpen(format!("NEXTHOPS pin open: {e}")))?;
        let map = Map::Array(map_data);
        Array::try_from(map)
            .map_err(|e| ProgrammerError::MapOpen(format!("Array::try_from(NEXTHOPS): {e}")))
    }

    /// Open the `FIB_V4` LPM trie from its bpffs pin.
    pub fn open_fib_v4(
        bpffs_root: &Path,
    ) -> Result<LpmTrie<MapData, [u8; 4], FibValue>, ProgrammerError> {
        let pin_path = pin::map_path(bpffs_root, "FIB_V4");
        let map_data = MapData::from_pin(&pin_path)
            .map_err(|e| ProgrammerError::MapOpen(format!("FIB_V4 pin open: {e}")))?;
        let map = Map::LpmTrie(map_data);
        LpmTrie::try_from(map)
            .map_err(|e| ProgrammerError::MapOpen(format!("LpmTrie::try_from(FIB_V4): {e}")))
    }

    /// Open the `FIB_V6` LPM trie from its bpffs pin.
    pub fn open_fib_v6(
        bpffs_root: &Path,
    ) -> Result<LpmTrie<MapData, [u8; 16], FibValue>, ProgrammerError> {
        let pin_path = pin::map_path(bpffs_root, "FIB_V6");
        let map_data = MapData::from_pin(&pin_path)
            .map_err(|e| ProgrammerError::MapOpen(format!("FIB_V6 pin open: {e}")))?;
        let map = Map::LpmTrie(map_data);
        LpmTrie::try_from(map)
            .map_err(|e| ProgrammerError::MapOpen(format!("LpmTrie::try_from(FIB_V6): {e}")))
    }

    /// Open the `ECMP_GROUPS` array from its bpffs pin.
    pub fn open_ecmp_groups(
        bpffs_root: &Path,
    ) -> Result<Array<MapData, EcmpGroup>, ProgrammerError> {
        let pin_path = pin::map_path(bpffs_root, "ECMP_GROUPS");
        let map_data = MapData::from_pin(&pin_path)
            .map_err(|e| ProgrammerError::MapOpen(format!("ECMP_GROUPS pin open: {e}")))?;
        let map = Map::Array(map_data);
        Array::try_from(map)
            .map_err(|e| ProgrammerError::MapOpen(format!("Array::try_from(ECMP_GROUPS): {e}")))
    }

    /// Open the `FIB_CACHE_CFG` single-entry array from its bpffs pin.
    pub fn open_fib_cache_cfg(
        bpffs_root: &Path,
    ) -> Result<Array<MapData, FibCacheCfg>, ProgrammerError> {
        let pin_path = pin::map_path(bpffs_root, "FIB_CACHE_CFG");
        let map_data = MapData::from_pin(&pin_path)
            .map_err(|e| ProgrammerError::MapOpen(format!("FIB_CACHE_CFG pin open: {e}")))?;
        let map = Map::Array(map_data);
        Array::try_from(map)
            .map_err(|e| ProgrammerError::MapOpen(format!("Array::try_from(FIB_CACHE_CFG): {e}")))
    }

    /// Construct the programmer with all four BPF map handles. Opens
    /// are done by the caller (via [`open_nexthops`](Self::open_nexthops) etc.)
    /// so test harnesses can pass synthetic maps. `events_rx` is the
    /// NeighborResolver's output channel.
    pub fn new(
        nexthops: Array<MapData, NexthopEntry>,
        fib_v4: LpmTrie<MapData, [u8; 4], FibValue>,
        fib_v6: LpmTrie<MapData, [u8; 16], FibValue>,
        ecmp_groups: Array<MapData, EcmpGroup>,
        events_rx: mpsc::Receiver<NeighEvent>,
        shutdown: CancellationToken,
    ) -> (Self, FibProgrammerHandle) {
        Self::new_with_resolver(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            None,
            events_rx,
            shutdown,
            None,
        )
    }

    /// Variant that wires in a [`NeighborResolveHandle`] so each
    /// newly-allocated nexthop triggers proactive resolution. The
    /// `new()` shortcut above (which test harnesses use) defers to
    /// this with `None`, leaving resolution to multicast events
    /// only. Production callers (RouteController) MUST pass `Some`
    /// or BGP nexthops will not resolve cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_resolver(
        nexthops: Array<MapData, NexthopEntry>,
        fib_v4: LpmTrie<MapData, [u8; 4], FibValue>,
        fib_v6: LpmTrie<MapData, [u8; 16], FibValue>,
        ecmp_groups: Array<MapData, EcmpGroup>,
        cache_cfg: Option<Array<MapData, FibCacheCfg>>,
        events_rx: mpsc::Receiver<NeighEvent>,
        shutdown: CancellationToken,
        neigh_handle: Option<NeighborResolveHandle>,
    ) -> (Self, FibProgrammerHandle) {
        // The pinned tries may be smaller than the compiled maxima.
        let capacity = |map: &MapData, ceiling| match map.info() {
            Ok(info) => info.max_entries().min(ceiling),
            Err(error) => {
                warn!(%error, "cannot read FIB map capacity; disabling new prefixes for this family");
                0
            }
        };
        let recovery = Arc::new(FeedRecovery::default());
        let route_budgets = [
            FamilyBudget::new(capacity(fib_v4.map(), FIB_V4_CAP)),
            FamilyBudget::new(capacity(fib_v6.map(), FIB_V6_CAP)),
        ];
        let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CAPACITY);
        (
            Self {
                nexthops,
                fib_v4,
                fib_v6,
                ecmp_groups,
                events_rx,
                cmd_rx,
                shutdown,
                by_ip: HashMap::new(),
                pins: HashMap::new(),
                by_id: HashMap::new(),
                seq_by_id: HashMap::new(),
                free_ids: Vec::new(),
                next_id: 0,
                routes_v4: HashMap::new(),
                routes_v6: HashMap::new(),
                nexthop_lists: NexthopCache::default(),
                ecmp_max_local_pref: None,
                bgp_peer: None,
                routes_by_peer: HashMap::new(),
                route_budgets,
                replay: ReplayState::Complete,
                recovery: recovery.clone(),
                local_admission_incomplete: false,
                ecmp_by_signature: HashMap::new(),
                ecmp_by_id: HashMap::new(),
                free_ecmp_ids: Vec::new(),
                next_ecmp_id: 0,
                reclaim_queue: VecDeque::new(),
                recompute_owed: HashSet::new(),
                undeleted: [HashMap::new(), HashMap::new()],
                route_sink: None,
                asn_table: None,
                cache_cfg,
                cache_enabled: false,
                cache_generation: 1,
                cache_publish_wedged: false,
                batched_fib_writes: true,
                neigh_handle,
                reprobe: HashMap::new(),
                reprobe_losses: 0,
                reprobe_recoveries: 0,
                reprobe_last_stats: Instant::now(),
                slow_budget: Budget::default(),
                slow_after: resolve_watch::SLOW_AFTER,
                local: LocalNexthops::new(kernel_local_addrs()),
                one_way: None,
                seed: None,
                seeding: false,
                unseen_session: 0,
                unconfirmed_since: None,
                walk: None,
                ledger_status: None,
                dry_run: None,
                dry_run_authority: false,
                whole_retry: None,
                seed_open: false,
                seed_stream_started: false,
                completeness: None,
                attestation_scope: None,
                feed_session: None,
                replica: None,
                seed_ever: false,
                session_event_seen: false,
                session_loaded: false,
            },
            FibProgrammerHandle {
                tx: cmd_tx,
                recovery,
            },
        )
    }

    /// Before [`Self::run`], identify the configured BGP listener's
    /// stable peer across seed, replay and reconnect. Never infer it
    /// from the first route: a BMP station can also have just one peer.
    pub fn set_bgp_peer(&mut self, peer: PeerId) {
        assert!(is_session_peer(peer));
        self.bgp_peer = Some(peer);
    }

    /// Seed the mirror from a route ledger before serving anything else.
    ///
    /// Same window as [`Self::set_route_sink`], for a stronger reason: the
    /// seed must be in the mirror before the first route event is
    /// applied, or a stale seeded advertisement could replace a live one
    /// (see [`SEED_CHUNK`]). `run` applies it first; commands queue
    /// behind it.
    ///
    /// Every advertisement goes in `seen_this_session = false`, exactly
    /// as a `Resync` would leave it: the live session's re-advertisements
    /// mark them seen, and its `InitiationComplete` GCs the rest.
    pub fn set_seed(&mut self, ledger: RouteLedger) {
        // Room for the whole table up front, rather than rehashing the
        // mirror over and over as it grows a route at a time.
        self.routes_v4.reserve(ledger.counts.v4.prefixes as usize);
        self.routes_v6.reserve(ledger.counts.v6.prefixes as usize);
        self.seed_ever = true;
        self.seed = Some(PendingSeed {
            cursor: ledger.seed_cursor(),
            ledger,
            started: Instant::now(),
            cpu: super::seed_cpu::SeedCpu::new(),
            advertisements: 0,
            failed: 0,
            first_error: None,
            from_replica: false,
        });
    }

    /// Adopt the standby's replica at the route source's first connect
    /// (`route-ledger-replica listen`). Same window as [`Self::set_seed`].
    pub fn set_replica_adopter(&mut self, adopter: crate::fib::replica::Adopter) {
        self.replica = Some(adopter);
    }

    /// [`FibProgrammerHandle::queue_adopt_replica`]. Once per process, at
    /// the first connect: the adopter is taken whatever the outcome.
    ///
    /// Only into a mirror no route source has spoken to. A seed from the
    /// start is this box's own table and fresher than any replica; routes
    /// a session already sent are fresher still, and a seed may never
    /// land over them (see [`SEED_CHUNK`]). The resolver's own routes
    /// (`local-prefix`, `fallback-default`) are not route-source routes and
    /// do not count.
    fn adopt_replica(&mut self) -> AdoptOutcome {
        let Some(adopter) = self.replica.take() else {
            return AdoptOutcome::NotConfigured;
        };
        let refused = if self.seed_ever {
            Some((
                "seeded-at-start",
                "this start seeded the route mirror from its own route ledger",
            ))
        } else if self.session_event_seen || self.has_session_advertisements() {
            Some((
                "mirror-not-empty",
                "the route source had already sent this process routes",
            ))
        } else {
            None
        };
        if let Some((code, detail)) = refused {
            adopter.not_adopted(code, detail.into());
            return AdoptOutcome::NotAdopted(code);
        }
        let ledger = match adopter.adopt() {
            Ok(l) => l,
            Err(r) => return AdoptOutcome::NotAdopted(r.code()),
        };
        // As a start reports its seed before handing it over, so a
        // completeness check or a held GC that looks while it applies
        // sees one.
        if let Some(status) = &self.ledger_status {
            let mut st = status.lock().expect("ledger status lock");
            let max_age_secs = st.max_age_secs;
            st.start = StartReport::Seeded;
            st.seed = Some(SeedReport {
                writer_version: ledger.meta.writer_version.clone(),
                written_at_unix: ledger.meta.written_at_unix,
                confirmed_at_unix: ledger.meta.confirmed_at_unix,
                attested: ledger.attested,
                max_age_secs,
                counts: ledger.counts,
                applied_at: None,
                apply_took: None,
                failed: 0,
                unconfirmed: ledger.counts.advertisements(),
                stream_started_at: None,
                reconciled: None,
                from_replica: true,
            });
        }
        // Before the session's first UPDATE raises it, through the handle
        // the second tier's gates read, as a start does before the route
        // source can connect.
        if let Some(h) = &self.feed_session {
            h.mark_mirror_seeded();
        }
        self.set_seed(ledger);
        if let Some(p) = self.seed.as_mut() {
            p.from_replica = true;
        }
        AdoptOutcome::Adopted
    }

    /// Write each FIB entry with its own syscall instead of in
    /// batches, as on a kernel without batched LPM updates. For harnesses,
    /// which check both ways write the same FIB.
    pub fn set_batched_fib_writes(&mut self, on: bool) {
        self.batched_fib_writes = on;
    }

    /// Report the seed's progress (and the start's outcome, which the
    /// caller has already recorded there) through `status`.
    pub fn set_ledger_status(&mut self, status: SharedLedgerStatus) {
        self.ledger_status = Some(status);
    }

    /// See [`Self::mirror_whole`]. `authority`: a completeness authority
    /// will publish (vpp-offload's handle is wired and the integrity
    /// authority is not `none`); call after [`Self::set_second_tier`].
    pub fn set_dry_run_gate(
        &mut self,
        gate: crate::dry_run_gate::DryRunGate,
        cfg: Array<MapData, crate::linux_impl::FpCfg>,
        authority: bool,
    ) {
        self.dry_run_authority = authority && self.completeness.is_some();
        gate.set_authority(self.dry_run_authority);
        self.dry_run = Some((gate, cfg));
    }

    fn outstanding_repairs(&self) -> usize {
        self.recompute_owed.len()
            + usize::from(self.replay != ReplayState::Complete || self.local_admission_incomplete)
    }

    /// Each reprobe tick, until the mirror has been whole once
    /// (`dry-run until-seeded`), and never while a seed or walk is half
    /// applied: retry a trigger that was deferred, and with a completeness
    /// authority, release the first time it attests the mirror.
    fn check_whole(&mut self) {
        let Some((gate, _)) = self.dry_run.as_ref() else {
            return;
        };
        if gate.is_ready() || self.mid_chunked_work() {
            return;
        }
        gate.set_repairs_owed(self.outstanding_repairs());
        match self.whole_retry.take() {
            // The authority's word is read afresh below, not replayed.
            Some(crate::dry_run_gate::Trigger::AuthorityAttested) | None => {}
            Some(t) => return self.mirror_whole(t),
        }
        if !self.dry_run_authority {
            return;
        }
        // Route-source prefixes: what the authority's report compared.
        let mirror = self.session_route_counts().total() as u64;
        if self
            .completeness
            .as_ref()
            .is_some_and(|h| h.attests(mirror))
        {
            self.mirror_whole(crate::dry_run_gate::Trigger::AuthorityAttested);
        }
    }

    /// The mirror is whole: latch it on the gate, and if that ends a
    /// `dry-run until-seeded` hold, write `CFG.dry_run = 0` and record it.
    /// One-shot; a later call changes nothing.
    ///
    /// Not while any route is owed a repair: the mirror may be whole, but
    /// the FIB the XDP program reads is not. The trigger is kept and
    /// retried on the reprobe tick once the debt is paid, as it is when
    /// the `CFG` write fails (the gate is put back then, see
    /// `set_cfg_dry_run_in`).
    fn mirror_whole(&mut self, trigger: crate::dry_run_gate::Trigger) {
        let owed = self.outstanding_repairs();
        let Some((gate, cfg)) = self.dry_run.as_mut() else {
            return;
        };
        if gate.is_ready() {
            return;
        }
        gate.set_repairs_owed(owed);
        if owed > 0 {
            // Said once, and only where it holds traffic: in `on` and
            // `off` the latch is bookkeeping for a later reload.
            if self.whole_retry.is_none()
                && gate.mode() == crate::dry_run_gate::DryRunMode::UntilSeeded
            {
                info!(
                    trigger = trigger.as_str(),
                    owed,
                    "dry-run: the mirror is whole but routes are owed a repair; holding until \
                     they are repaired"
                );
            }
            self.whole_retry = Some(trigger);
            return;
        }
        match crate::linux_impl::set_cfg_dry_run_in(cfg, gate, |g| g.mark_ready(trigger)) {
            Ok(Some(r)) => crate::dry_run_gate::report(r),
            Ok(None) => {}
            Err(e) => {
                warn!(
                    error = %e,
                    trigger = trigger.as_str(),
                    "dry-run: the mirror is whole but CFG could not be written; still holding, \
                     retried on the next tick"
                );
                self.whole_retry = Some(trigger);
            }
        }
    }

    /// The second tier's handles: what a preserving stop consults to
    /// record whether the authority vouched for the mirror it writes, and
    /// under which authority (`attestation_scope`), and where a whole seed
    /// is reported. Same window as [`Self::set_route_sink`], so a seed
    /// already applied cannot have gone unreported.
    pub fn set_second_tier(
        &mut self,
        completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
        feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
        attestation_scope: Option<String>,
    ) {
        self.completeness = completeness;
        self.feed_session = feed_session;
        self.attestation_scope = attestation_scope;
    }

    /// Register the second forwarding tier's sink.
    ///
    /// Deliberately a setter taking `&mut self` rather than a
    /// constructor argument, which pins it to the only window where it
    /// is sound: `run` consumes `self` into the task, so a sink can only
    /// be attached before the programmer starts. Registering one
    /// mid-flight would hand it a mirror whose earlier commits it never
    /// saw — a second tier silently missing every prefix resolved before
    /// it arrived, which is the shape of bug that reports healthy and
    /// black-holes.
    ///
    /// A consumer that needs to attach later must therefore do its own
    /// full-table resync; it cannot get here.
    pub fn set_route_sink(&mut self, sink: Arc<dyn ResolvedRouteSink>) {
        self.route_sink = Some(sink);
    }

    /// Publish each prefix's origin AS through `table`. Same window as
    /// [`Self::set_route_sink`]: a table attached mid-flight would lack
    /// every origin programmed before it.
    pub fn set_asn_table(&mut self, table: Arc<packetframe_common::fib::asn::AsnTable>) {
        self.asn_table = Some(table);
    }

    /// Report the mirror's kernel-only connected routes to `watch` once a
    /// minute ([`Self::check_one_way`]).
    pub fn set_one_way_watch(&mut self, watch: crate::fib::one_way::SharedOneWay) {
        self.one_way = Some(watch);
    }

    /// Install one nexthop, not an ECMP group, for every prefix whose top
    /// local-pref tier is above `cap` (`ecmp-max-local-pref`). Before
    /// `run`, like the seed: every prefix is computed under one rule, and
    /// no walk exists to move installed ones onto another, which is why
    /// the directive is restart-only.
    pub fn set_ecmp_max_local_pref(&mut self, cap: Option<u32>) {
        self.ecmp_max_local_pref = cap;
    }

    /// How long a nexthop may stay unresolved before it is reported as
    /// `nexthop_resolve_slow`. Production keeps
    /// [`resolve_watch::SLOW_AFTER`]; the integration tests shorten it
    /// rather than wait half a minute.
    pub fn set_slow_resolve_after(&mut self, after: Duration) {
        self.slow_after = after;
    }

    /// Main event loop. Drains NeighEvents + Commands + the reclaim
    /// queue tick until shutdown.
    pub async fn run(mut self) {
        info!("FibProgrammer running");
        let mut reclaim_tick = interval(RECLAIM_TICK);
        // `interval`'s first tick fires immediately; skip it so the
        // first reclaim check lands one full period after startup.
        reclaim_tick.tick().await;
        let mut reprobe_tick = interval(REPROBE_TICK);
        reprobe_tick.tick().await;
        // A closed channel's `recv` is always ready, and `select!` gives
        // the worker back only once the task's coop budget is spent, so an
        // arm left on one spins this task on its worker. Each arm is
        // switched off at its close, as the resolver does with its resolve
        // queue. Neither close is a fault to report from here. The event
        // sender belongs to the resolver's supervisor, which keeps it
        // until shutdown (a panic aborts the release build). A resolver
        // that stops working is the `neigh-resolver` row's to report. The
        // controller holds a command handle until shutdown.
        let mut events_open = true;
        let mut commands_open = true;

        // A singleton goes through select once per prefix. Reuse the
        // shutdown waiter instead of registering it again on every command.
        let cancelled = self.shutdown.clone().cancelled_owned();
        tokio::pin!(cancelled);

        loop {
            tokio::select! {
                _ = &mut cancelled => {
                    info!("FibProgrammer shutdown requested");
                    self.settle_walk_for_shutdown();
                    return;
                }
                // The seed or a walk, a chunk at a time, while commands
                // wait: see SEED_CHUNK and WALK_CHUNK for why no route
                // event may overtake either. Only a command starts a walk,
                // so one never begins under a seed.
                () = std::future::ready(()), if self.mid_chunked_work() => {
                    if self.seed.is_some() {
                        self.seed_chunk();
                    } else {
                        self.walk_chunk();
                    }
                    // Every neighbour event already queued, not one per
                    // chunk. `select!` picks among ready branches at
                    // random and the chunk branch is always ready, so
                    // left to it a queued `Learned` waited about a chunk
                    // per event ahead of it: under boot load a chunk is
                    // ~0.1 s, and a transit next hop carrying a million
                    // routes stayed unresolved behind the IX neighbours
                    // learned before it. Events never had to wait for a
                    // seed (only commands do); this only stops them
                    // queueing behind it. Bounded per chunk so a storm
                    // cannot starve the seed.
                    for _ in 0..NEIGH_EVENTS_PER_CHUNK {
                        match self.events_rx.try_recv() {
                            Ok(e) => self.on_neigh_event(e),
                            Err(_) => break,
                        }
                    }
                    // Give the worker back between chunks. This branch is
                    // always ready, so `select!` itself returns `Pending`
                    // only once the task's coop budget is spent, and only
                    // the other branches spend it: without this the whole
                    // seed or walk ran in one poll of the task.
                    tokio::task::yield_now().await;
                }
                _ = reprobe_tick.tick() => {
                    self.check_whole();
                    self.fire_due_reprobes();
                }
                evt = self.events_rx.recv(), if events_open => {
                    match evt {
                        Some(e) => self.on_neigh_event(e),
                        None => {
                            debug!("NeighEvent channel closed");
                            events_open = false;
                        }
                    }
                }
                cmd = self.cmd_rx.recv(), if commands_open && !self.mid_chunked_work() => {
                    match cmd {
                        Some(c) => self.on_command(c),
                        None => {
                            debug!("Command channel closed");
                            commands_open = false;
                        }
                    }
                }
                _ = reclaim_tick.tick() => {
                    self.drain_reclaim_queue();
                }
            }
        }
    }

    /// A seed or a walk is being applied, and commands wait for it.
    fn mid_chunked_work(&self) -> bool {
        self.seed.is_some() || self.walk.is_some()
    }

    /// Settle a walk still under way at shutdown: finish a GC or a
    /// `PeerDown` in one go, drop a `Resync`.
    ///
    /// A preserving stop leaves the dataplane forwarding on the BPF maps
    /// as this task last wrote them (SPEC.md §8.5), so a GC or `PeerDown`
    /// dropped between chunks would leave in them every route its cursor
    /// had not reached yet: advertisements the new session did not
    /// re-announce, or a departed peer's routes. Before the walks were
    /// chunked each was one synchronous call, which a cancellation could
    /// not cut short. No yields here: nothing else on the runtime is owed
    /// the worker any more.
    ///
    /// Bounded by what is left of this one walk. Its list was fixed when
    /// it began, and nothing can start another, because the task returns
    /// next: at most the whole mirror (or the departed peer's prefixes)
    /// plus the owed ones, the work of the single call this replaced. How
    /// long a stop waits for it is the controller's (`SHUTDOWN_TIMEOUT`).
    ///
    /// A `Resync`'s marks touch only this task's mirror, with no map write
    /// and no second-tier call. They die with it, the maps hold what they
    /// held before the `Resync`, and the next start loads or seeds afresh.
    /// No ledger can hold a half-marked mirror either: a stop's
    /// `EncodeLedger` is a command, and commands wait for the walk. The
    /// reply is dropped, which its sender reads as the programmer gone.
    fn settle_walk_for_shutdown(&mut self) {
        let Some(w) = &self.walk else {
            return;
        };
        let left = w.prefixes.len() - w.next;
        if matches!(w.kind, WalkKind::Mark { .. }) {
            info!(
                left,
                "shutdown: dropping the Resync's unfinished walk (its marks were in this \
                 process's mirror only)"
            );
            self.walk = None;
            return;
        }
        info!(
            left,
            "shutdown: finishing the walk in one go, so the FIB left forwarding keeps none of \
             the routes it was removing"
        );
        while self.walk.is_some() {
            self.walk_chunk();
        }
    }

    fn on_command(&mut self, cmd: Command) {
        match cmd {
            Command::RegisterNexthop { ip, reply } => {
                let _ = reply.send(self.register(ip));
            }
            Command::UnregisterNexthop { ip, reply } => {
                let _ = reply.send(self.unregister(ip));
            }
            Command::ApplyRouteEvent { event, reply } => self.on_route_event(event, reply),
            Command::ApplyRouteBatch(batch) => self.apply_route_batch(batch),
            Command::MirrorCounts { reply } => {
                let _ = reply.send((self.routes_v4.len(), self.routes_v6.len()));
            }
            Command::SessionRouteCounts { reply } => {
                let _ = reply.send(self.session_route_counts());
            }
            Command::HasSessionRoutes { reply } => {
                let _ = reply.send(self.has_session_routes());
            }
            Command::SessionFamilies { reply } => {
                let [v4, v6] = &self.route_budgets;
                let _ = reply.send((v4.session_adverts != 0, v6.session_adverts != 0));
            }
            Command::SetCacheEnabled { on } => self.set_cache_enabled(on),
            Command::SetNexthopPin { ip, pin } => self.set_nexthop_pin(ip, pin),
            Command::ReprobeNow => self.reprobe_now(),
            Command::EncodeLedger {
                identity,
                written_at_unix,
                reply,
            } => {
                let _ = reply.send(self.encode_ledger(identity, written_at_unix));
            }
            Command::ReplicaSnapshot {
                identity,
                written_at_unix,
                deadline,
                reply,
            } => {
                use crate::fib::replica::{
                    NOTHING_LOADING, NOTHING_NO_ROUTES, NOTHING_UNCONFIRMED,
                };
                // The pusher can time out while its spawned task still
                // holds the receiver. Check here, after any seed or walk.
                // A stop's EncodeLedger above has no such deadline.
                if reply.is_closed() {
                    return;
                }
                let r = if Instant::now() >= deadline {
                    Err("replica snapshot deadline expired in the programmer queue".into())
                } else if !self.has_session_routes() {
                    Ok(Err(NOTHING_NO_ROUTES))
                } else if self.unseen_session > 0 {
                    // Before loading: after a `Resync` both hold, and
                    // "down or not yet reconciled" says more until every
                    // old route is re-confirmed.
                    Ok(Err(NOTHING_UNCONFIRMED))
                } else if !self.session_loaded {
                    Ok(Err(NOTHING_LOADING))
                } else {
                    self.encode_ledger(identity, written_at_unix).map(Ok)
                };
                let _ = reply.send(r);
            }
            Command::AdoptReplica { reply } => {
                let outcome = self.adopt_replica();
                if let Some(r) = reply {
                    let _ = r.send(outcome);
                }
            }
        }
    }

    fn has_session_advertisements(&self) -> bool {
        self.route_budgets.iter().any(|b| b.session_adverts != 0)
    }

    /// A failed recompute can leave the departed session's nexthops
    /// installed after its last advertisement went away. Count that
    /// debt until the repair lands, even with neither family present.
    fn has_session_routes(&self) -> bool {
        self.replay != ReplayState::Complete
            || !self.recompute_owed.is_empty()
            || self.has_session_advertisements()
    }

    // --- Route ledger ---

    /// Apply the next [`SEED_CHUNK`] routes of the pending seed, finishing
    /// it when the ledger runs out.
    fn seed_chunk(&mut self) {
        self.seeding = true;
        self.seed_chunk_inner();
        self.seeding = false;
    }

    /// Each route is applied as a route event's recompute would apply it,
    /// except that its FIB write waits for the chunk's others and they go
    /// to the kernel together ([`Self::write_fib_entries`]): one syscall
    /// per family per chunk instead of one per route, which was half of a
    /// full-table seed's time. Nothing reads the mirror between a route's
    /// write being prepared and committed but the chunk itself, and
    /// commits, second-tier announcements and failure accounting keep
    /// seed order.
    fn seed_chunk_inner(&mut self) {
        let Some(mut p) = self.seed.take() else {
            return;
        };
        let chunk = p.cpu.begin();
        let mut routes: Vec<SeededRoute> = Vec::with_capacity(SEED_CHUNK);
        let mut writes: Vec<(FibWrite, bool)> = Vec::with_capacity(SEED_CHUNK);
        let mut queued: HashSet<IpPrefix> = HashSet::with_capacity(SEED_CHUNK);
        let mut whole = false;
        for _ in 0..SEED_CHUNK {
            let Some(route) = p.ledger.next_seed_route(&mut p.cursor) else {
                whole = true;
                break;
            };
            let prefix = route.prefix;
            if queued.contains(&prefix) {
                // A prefix the record names twice: its first write lands and
                // is committed before the second is prepared over it, as one
                // after the other they always were.
                self.flush_seed_writes(&mut p, &mut routes, &mut writes);
                queued.clear();
            }
            let mut error = None;
            for a in route.adverts {
                match self.seed_advertisement(prefix, a) {
                    Ok(true) => p.advertisements += 1,
                    Ok(false) => {}
                    Err(e) => {
                        error.get_or_insert(e);
                    }
                }
            }
            let mut writes_fib = false;
            if self.lookup_mirror(&prefix).is_some() {
                let held = self.holds_slot(&prefix);
                match self.recompute_prepare(prefix) {
                    Prepared::Settled(outcome) => {
                        if let Err(e) = self.recompute_done(prefix, held, outcome) {
                            error.get_or_insert(e);
                        }
                    }
                    Prepared::Write(w) => {
                        queued.insert(prefix);
                        writes.push((w, held));
                        writes_fib = true;
                    }
                }
            }
            routes.push(SeededRoute {
                prefix,
                error,
                writes_fib,
            });
        }
        self.flush_seed_writes(&mut p, &mut routes, &mut writes);
        p.cpu.end(chunk);
        if whole {
            self.finish_seed(p);
        } else {
            self.seed = Some(p);
        }
    }

    /// Write the FIB entries `writes` holds, then finish each route of
    /// `routes` in seed order: commit or unwind its write, and count it
    /// failed if anything it needed failed. Empties both.
    fn flush_seed_writes(
        &mut self,
        p: &mut PendingSeed,
        routes: &mut Vec<SeededRoute>,
        writes: &mut Vec<(FibWrite, bool)>,
    ) {
        let mut wrote = self
            .write_fib_entries(writes.iter().map(|(w, _)| w))
            .into_iter();
        let mut writes = writes.drain(..);
        for r in routes.drain(..) {
            let mut error = r.error;
            if r.writes_fib {
                let (w, held) = writes.next().expect("one write per route that queued one");
                let wrote = wrote.next().expect("one outcome per write");
                let outcome = self.recompute_finish(w, wrote, Instant::now());
                if let Err(e) = self.recompute_done(r.prefix, held, outcome) {
                    error.get_or_insert(e);
                }
            }
            if let Some(e) = error {
                p.failed += 1;
                p.first_error
                    .get_or_insert_with(|| format!("{:?}: {e}", r.prefix));
            }
        }
    }

    /// Insert one seeded advertisement, unseen. Never over an existing
    /// one: nothing can precede the seed today (commands wait for it),
    /// and if anything ever did it would be fresher than the ledger.
    fn seed_advertisement(
        &mut self,
        prefix: IpPrefix,
        a: LedgerAdvert,
    ) -> Result<bool, ProgrammerError> {
        let key = (a.peer, a.path_id);
        if self
            .lookup_mirror(&prefix)
            .and_then(|r| r.advertisements.get(&key))
            .is_some()
        {
            return Ok(false);
        }
        let nexthops = self.admit_advertisement(prefix, a.peer, a.path_id, a.nexthops)?;
        self.upsert_empty_record(prefix).advertisements.insert(
            key,
            Advertisement {
                nexthops,
                local_pref: a.local_pref,
                origin_asn: None,
                seen_this_session: false,
            },
        );
        self.index_new_advertisement(a.peer, &prefix);
        self.unseen_session += 1;
        Ok(true)
    }

    fn finish_seed(&mut self, p: PendingSeed) {
        let took = p.started.elapsed();
        let meta = &p.ledger.meta;
        let counts = p.ledger.counts;
        // The seed's routes were last confirmed when the ledger says;
        // anything already unconfirmed (nothing, at a start) keeps the
        // older time.
        self.unconfirmed_since = Some(
            self.unconfirmed_since
                .map_or(meta.confirmed_at_unix, |t| t.min(meta.confirmed_at_unix)),
        );
        // Open until the first GC, whatever was inserted: the status
        // reports a seed from here, and it is the stream's first route
        // that lifts its attestation block — which only an open seed
        // records.
        self.seed_open = true;
        if p.advertisements < counts.advertisements() {
            // A larger ledger, an incomplete read or a repeated key can
            // leave the seed partial. Its recorded count cannot attest it.
            warn!(
                seeded = p.advertisements,
                recorded = counts.advertisements(),
                "route ledger seed stopped short of the record"
            );
        }
        let age = super::route_ledger::now_unix().saturating_sub(meta.written_at_unix);
        let origin = if p.from_replica { "replica" } else { "ledger" };
        info!(
            prefixes_v4 = counts.v4.prefixes,
            prefixes_v6 = counts.v6.prefixes,
            advertisements = p.advertisements,
            written_ago_secs = age,
            took_ms = took.as_millis() as u64,
            failed = p.failed,
            first_error = p.first_error.as_deref().unwrap_or(""),
            origin,
            "route mirror seeded from the route ledger: forwarding on the previous process's \
             table (or, for a replica, the primary's) while the route source replays it; its \
             re-advertisements confirm each route and its InitiationComplete removes what it no \
             longer has"
        );
        // The start recorded the max-age it judged the ledger against; the
        // programmer does not know it. Without a start's report (harnesses)
        // the default stands in.
        let max_age_secs = self
            .ledger_status
            .as_ref()
            .and_then(|st| {
                st.lock()
                    .expect("ledger status lock")
                    .seed
                    .as_ref()
                    .map(|s| s.max_age_secs)
            })
            .unwrap_or(packetframe_common::config::ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS);
        // Whole: the start found its writer's attestation good for this
        // daemon's authority (`RouteLedger::attested`), and every
        // advertisement went in and installed. Only then may it stand in
        // for the authority's count while the authority cannot count (a
        // fresh VPP's seeded door), and only until it reaches max-age. A
        // seed that stopped short or failed an install is the table it was
        // minus what is missing, and the door waits for the authority
        // instead.
        let attested = p.ledger.attested;
        let whole = attested && p.advertisements >= counts.advertisements() && p.failed == 0;
        if whole {
            self.mirror_whole(crate::dry_run_gate::Trigger::SeedWhole);
            if let Some(h) = &self.feed_session {
                let expires = meta
                    .confirmed_at_unix
                    .min(meta.written_at_unix)
                    .saturating_add(max_age_secs);
                h.mark_seed_whole(expires);
            }
        }
        let mut ev = packetframe_common::events::Event::info(
            crate::MODULE_NAME,
            packetframe_common::events::kind::ROUTE_LEDGER_SEEDED,
        )
        .field("routes_v4", u64::from(counts.v4.prefixes))
        .field("routes_v6", u64::from(counts.v6.prefixes))
        .field("advertisements", p.advertisements)
        .field("age_secs", age)
        .field("writer_version", meta.writer_version.clone())
        .field("took_ms", took.as_millis() as u64)
        .field("attested", attested)
        .field("origin", origin);
        if p.failed > 0 {
            ev = ev.field("failed", p.failed);
        }
        p.cpu.report(ev).emit();
        if let Some(status) = &self.ledger_status {
            let mut st = status.lock().expect("ledger status lock");
            st.start = StartReport::Seeded;
            st.seed = Some(SeedReport {
                writer_version: meta.writer_version.clone(),
                written_at_unix: meta.written_at_unix,
                confirmed_at_unix: meta.confirmed_at_unix,
                attested,
                max_age_secs,
                counts,
                applied_at: Some(Instant::now()),
                apply_took: Some(took),
                failed: p.failed,
                unconfirmed: self.unseen_session,
                stream_started_at: None,
                reconciled: None,
                from_replica: p.from_replica,
            });
        }
    }

    /// Bookkeeping for a route-source advertisement or withdrawal having
    /// reached the mirror: the first one after a seed is the live session
    /// speaking.
    fn note_session_route(&mut self, peer: PeerId) {
        if !self.seed_open || self.seed_stream_started || !is_session_peer(peer) {
            return;
        }
        self.seed_stream_started = true;
        info!(
            unconfirmed = self.unseen_session,
            "the route source's first route after the ledger seed arrived; its replay now \
             confirms the seeded routes"
        );
        if let Some(status) = &self.ledger_status {
            if let Some(s) = status.lock().expect("ledger status lock").seed.as_mut() {
                s.stream_started_at = Some(Instant::now());
            }
        }
    }

    /// A route-source advertisement that was unseen is gone or now seen.
    fn note_unseen_cleared(&mut self, peer: PeerId, prior_unseen: bool) {
        if !prior_unseen || !is_session_peer(peer) {
            return;
        }
        self.unseen_session = self.unseen_session.saturating_sub(1);
        self.publish_unconfirmed();
    }

    fn publish_unconfirmed(&self) {
        if !self.seed_open {
            return;
        }
        if let Some(status) = &self.ledger_status {
            if let Some(s) = status.lock().expect("ledger status lock").seed.as_mut() {
                s.unconfirmed = self.unseen_session;
            }
        }
    }

    /// After a `Resync` marked the route source's advertisements unseen:
    /// they are unconfirmed from now — or from earlier, if a seed or a
    /// previous loss is still unreconciled. `unseen` is the mark walk's
    /// count, a recount of the whole mirror: it visited every record.
    fn after_resync(&mut self, unseen: u64) {
        self.unseen_session = unseen;
        if self.unseen_session > 0 {
            let now = super::route_ledger::now_unix();
            self.unconfirmed_since = Some(self.unconfirmed_since.map_or(now, |t| t.min(now)));
        }
        self.publish_unconfirmed();
    }

    /// After an `InitiationComplete` GC: nothing unseen is left, so
    /// nothing is unconfirmed. The first such GC after a seed closes it.
    /// `unseen` is the GC's recount over every record it visited. A
    /// repairs-only pass starts with no unseen advertisements.
    fn after_gc(&mut self, removed: Option<usize>, unseen: u64) {
        // The first `InitiationComplete` GC, seed or no seed, when nothing
        // better can say the mirror is whole: with a completeness authority
        // the authority's attestation decides instead (`check_whole`),
        // because an End-of-RIB can come while the routing daemon is still
        // loading its upstream. A GC whose recompute failed left the prefix
        // owed, and `mirror_whole` holds until it is repaired. Latched once.
        if !self.dry_run_authority {
            self.mirror_whole(crate::dry_run_gate::Trigger::InitiationComplete);
        }
        self.unseen_session = unseen;
        if self.unseen_session == 0 {
            self.unconfirmed_since = None;
        }
        if !self.seed_open {
            return;
        }
        self.seed_open = false;
        // Told to the second tier HERE, whatever the GC's outcome, and not
        // left to the session owner's `mark_reconciled`: that follows only
        // a dispatch that succeeded, and a GC whose recompute failed has
        // removed the seeded routes all the same. A whole seed reported
        // past its GC is what a fresh VPP's seeded door would verify and
        // steer on (review finding, PR #375).
        if let Some(h) = &self.feed_session {
            h.mark_seed_ended();
        }
        // The reconciliation is itself proof that a live session spoke:
        // only a route source dispatches `InitiationComplete`, and only
        // after a stream of its own. A session whose only UPDATE was an
        // empty End-of-RIB (or a BMP stream whose route monitoring
        // carried no route) gets here with no Add or Del, so
        // `note_session_route` never ran; without this its seed stayed
        // "not yet spoken to" and blocked attestation for good.
        self.seed_stream_started = true;
        let removed = removed.unwrap_or(0) as u64;
        info!(
            gc_removed = removed,
            "route ledger seed reconciled: the route source re-advertised the rest of the \
             seeded table"
        );
        packetframe_common::events::Event::info(
            crate::MODULE_NAME,
            packetframe_common::events::kind::ROUTE_LEDGER_RECONCILED,
        )
        .field("gc_removed", removed)
        .emit();
        if let Some(status) = &self.ledger_status {
            if let Some(s) = status.lock().expect("ledger status lock").seed.as_mut() {
                let now = Instant::now();
                s.unconfirmed = self.unseen_session;
                s.reconciled = Some((now, removed));
                s.stream_started_at.get_or_insert(now);
            }
        }
    }

    /// [`FibProgrammerHandle::session_route_counts`].
    ///
    /// The whole mirror less the prefixes only local-ARP peers hold, so
    /// it costs O(local routes), not O(mirror): a full table is a
    /// million records, the local ones a few dozen. A prefix with a
    /// session advertisement beside a local one is a session route.
    fn session_route_counts(&self) -> SessionRouteCounts {
        let mut local_only: HashSet<(bool, [u8; 16], u8)> = HashSet::new();
        for (peer, keys) in &self.routes_by_peer {
            if is_session_peer(*peer) {
                continue;
            }
            local_only.extend(keys.iter().copied());
        }
        let (mut local_v4, mut local_v6, mut unsourced) = (0usize, 0usize, 0usize);
        for key in local_only {
            let prefix = peer_key_prefix(key);
            let Some(rec) = self.lookup_mirror(&prefix) else {
                continue;
            };
            if rec.advertisements.keys().any(|(p, _)| is_session_peer(*p)) {
                continue;
            }
            if key.0 {
                local_v4 += 1;
            } else {
                local_v6 += 1;
            }
            // Fed to the second tier all the same: the announce site
            // withholds only local delivery.
            if !is_local_delivery(
                &prefix,
                rec.advertisements.keys().map(|(p, _)| *p),
                &rec.nexthop_ips,
            ) {
                unsourced += 1;
            }
        }
        SessionRouteCounts {
            v4: self.routes_v4.len().saturating_sub(local_v4),
            v6: self.routes_v6.len().saturating_sub(local_v6),
            unsourced,
        }
    }

    /// The mirror's route-source advertisements as a ledger record.
    ///
    /// Two passes over the mirror: the first interns peers and nexthops
    /// and counts, so the header is written once and exactly; the second
    /// writes the routes straight out of the mirror without copying them.
    /// The neighbour resolver's `local_arp` advertisements are left out —
    /// it re-injects them at every start from the live kernel.
    fn encode_ledger(
        &self,
        identity: String,
        written_at_unix: u64,
    ) -> Result<EncodedLedger, String> {
        if self.replay != ReplayState::Complete || self.local_admission_incomplete {
            return Err(
                "route admission lost an advertisement; waiting for a complete replay".into(),
            );
        }
        let started = Instant::now();
        let session = |p: &PeerId, a: &Advertisement| is_session_peer(*p) && !a.nexthops.is_empty();
        let mut peers: Vec<PeerId> = Vec::new();
        let mut peer_set: HashSet<PeerId> = HashSet::new();
        let mut nexthops: Vec<IpAddr> = Vec::new();
        let mut nh_set: HashSet<IpAddr> = HashSet::new();
        let mut counts = LedgerCounts::default();
        let mut any_unseen = false;
        let mut tally = |recs: &mut dyn Iterator<Item = &RouteRecord>,
                         fam: &mut super::route_ledger::FamilyCounts| {
            for rec in recs {
                let mut n = 0u32;
                for ((peer, _), adv) in rec.advertisements.iter() {
                    if !session(peer, adv) {
                        continue;
                    }
                    n += 1;
                    any_unseen |= !adv.seen_this_session;
                    if peer_set.insert(*peer) {
                        peers.push(*peer);
                    }
                    for nh in adv.nexthops.iter() {
                        if nh_set.insert(*nh) {
                            nexthops.push(*nh);
                        }
                    }
                }
                if n > 0 {
                    fam.prefixes += 1;
                    fam.advertisements += n;
                }
            }
        };
        tally(&mut self.routes_v4.values(), &mut counts.v4);
        tally(&mut self.routes_v6.values(), &mut counts.v6);
        if counts.prefixes() == 0 {
            return Err("the route mirror holds no route-source advertisements".into());
        }
        // A route nobody has re-confirmed carries the time it was last
        // confirmed; with no such time on record (which no path produces)
        // the epoch, so the next start refuses it as too old rather than
        // trusting it as fresh.
        let confirmed_at_unix = if any_unseen {
            self.unconfirmed_since.unwrap_or(0).min(written_at_unix)
        } else {
            written_at_unix
        };
        // Against the route-source prefixes, which is what the authority's
        // report compared: its `mirror_routes` is `SessionRouteCounts`. A report
        // retained across the stop's own session loss still counts (the
        // mirror keeps every route a `Resync` marks); one that no longer
        // describes the mirror's size — a GC since removed much of it —
        // does not.
        // Recorded with the scope it was made under, which the next start
        // must share for it to count; with no scope there is nothing it
        // could be honoured under, so nothing is recorded.
        let attested_for = match (&self.completeness, &self.attestation_scope) {
            (Some(h), Some(scope)) if h.attests(self.session_route_counts().total() as u64) => {
                scope.clone()
            }
            _ => String::new(),
        };
        let attested = !attested_for.is_empty();
        let meta = LedgerMeta {
            writer_version: env!("CARGO_PKG_VERSION").to_string(),
            written_at_unix,
            confirmed_at_unix,
            attested_for,
            identity,
        };
        let mut enc = LedgerEncoder::new(&meta, counts, &peers, &nexthops);
        let mut scratch: Vec<AdvertRef<'_>> = Vec::new();
        for ((addr, prefix_len), rec) in &self.routes_v4 {
            scratch.clear();
            scratch.extend(
                rec.advertisements
                    .iter()
                    .filter(|((p, _), a)| session(p, a))
                    .map(|((peer, path_id), a)| AdvertRef {
                        peer: *peer,
                        path_id: *path_id,
                        local_pref: a.local_pref,
                        nexthops: &a.nexthops,
                    }),
            );
            if !scratch.is_empty() {
                enc.route(
                    IpPrefix::V4 {
                        addr: *addr,
                        prefix_len: *prefix_len,
                    },
                    &scratch,
                )?;
            }
        }
        for ((addr, prefix_len), rec) in &self.routes_v6 {
            scratch.clear();
            scratch.extend(
                rec.advertisements
                    .iter()
                    .filter(|((p, _), a)| session(p, a))
                    .map(|((peer, path_id), a)| AdvertRef {
                        peer: *peer,
                        path_id: *path_id,
                        local_pref: a.local_pref,
                        nexthops: &a.nexthops,
                    }),
            );
            if !scratch.is_empty() {
                enc.route(
                    IpPrefix::V6 {
                        addr: *addr,
                        prefix_len: *prefix_len,
                    },
                    &scratch,
                )?;
            }
        }
        let bytes = enc.finish()?;
        Ok(EncodedLedger {
            bytes,
            counts,
            confirmed_at_unix,
            attested,
            unconfirmed: self.unseen_session > 0,
            loading: !self.session_loaded,
            took: started.elapsed(),
        })
    }

    /// v0.2.9 FDB-pin: record the resolver's pin decision for `ip`
    /// and, when the entry is live-Resolved, rewrite it in place so
    /// the datapath picks the new egress up on the next packet. For
    /// entries that aren't currently Resolved the pin is stored only —
    /// the next `Learned` write applies it (`on_neigh_event` consults
    /// `self.pins`), and rewriting from stale data here could
    /// resurrect a dead nexthop.
    fn set_nexthop_pin(&mut self, ip: IpAddr, pin: Option<(u32, u16)>) {
        let changed = match pin {
            Some(p) => self.pins.insert(ip, p) != Some(p),
            None => self.pins.remove(&ip).is_some(),
        };
        if !changed {
            return; // Resolver re-sends are expected; absorb no-ops.
        }
        let Some(rec) = self.by_ip.get(&ip) else {
            return; // Pin for an IP we haven't registered; keep it stored.
        };
        let Some((ifindex, mac, src_mac)) = rec.live else {
            return; // Not currently Resolved; applied on next Learned.
        };
        let id = rec.id;
        let family = match ip {
            IpAddr::V4(_) => NH_FAMILY_V4,
            IpAddr::V6(_) => NH_FAMILY_V6,
        };
        let (ifindex, pin_vid) = match pin {
            Some((port, vid)) => (port, vid),
            None => (ifindex, 0),
        };
        let entry = NexthopEntry {
            seq: 0,
            ifindex,
            dst_mac: mac,
            pin_vid,
            src_mac,
            _pad1: [0; 2],
            state: NH_STATE_RESOLVED,
            family,
            bmp_peer_hint: [0; 2],
        };
        if let Err(e) = self.write_seqlock(id, entry) {
            warn!(?ip, id, error = %e, "FDB-pin NEXTHOPS rewrite failed");
        } else {
            debug!(?ip, id, ?pin, "FDB-pin applied to live nexthop");
        }
    }

    // --- Destination cache control ---
    //
    // Invariant: `self.cache_enabled` must mirror what a SUCCESSFUL
    // write last put in the kernel map, because it gates whether
    // generation bumps are published. If internal state said
    // "disabled" while the map still said "enabled" (a failed disable
    // write), route mutations would stop publishing generations and
    // stale cached FibValues would stay valid past nexthop reclaim —
    // the exact hazard the generation exists to prevent. Hence:
    // toggle transitions only commit internal state after the write
    // succeeds, and a failed publish during a bump is retried once
    // then escalated loudly (an 8-byte Array::set on a pinned map has
    // no expected failure mode; if it fails persistently the map is
    // unwritable and the operator must restart).

    /// Write the (enabled, generation) pair to FIB_CACHE_CFG. Returns
    /// whether the write succeeded (vacuously true with no handle —
    /// harness-only construction, where there is no kernel state to
    /// diverge from).
    fn write_cache_cfg(&mut self) -> bool {
        let value = FibCacheCfg {
            enabled: u32::from(self.cache_enabled),
            _pad: 0,
            generation: self.cache_generation,
        };
        match &mut self.cache_cfg {
            Some(map) => match map.set(0, value, 0) {
                Ok(()) => true,
                Err(e) => {
                    warn!(error = %e, "FIB_CACHE_CFG write failed");
                    false
                }
            },
            None => true,
        }
    }

    /// Advance the generation, skipping the reserved 0.
    fn advance_generation(&mut self) {
        self.cache_generation = self.cache_generation.wrapping_add(1);
        if self.cache_generation == 0 {
            self.cache_generation = 1;
        }
    }

    /// Advance the generation and, when the cache is live, publish it
    /// — logically flushing every cached entry. Called on every
    /// successful FIB LPM mutation; skipping the syscall while
    /// disabled keeps route churn free when the experiment is off.
    /// A failed publish is retried once, then escalated: an
    /// unpublished bump leaves previously cached FibValues validating
    /// against the old generation until the next successful publish,
    /// which reopens the reclaim window the generation closes.
    fn bump_cache_generation(&mut self) {
        self.advance_generation();
        if !self.cache_enabled {
            return;
        }
        if self.write_cache_cfg() || self.write_cache_cfg() {
            if self.cache_publish_wedged {
                info!(
                    generation = self.cache_generation,
                    "FIB_CACHE_CFG publish recovered; resuming reclamation"
                );
                self.cache_publish_wedged = false;
            }
            return;
        }
        // Publish failed twice: the kernel keeps validating cached
        // entries against the LAST PUBLISHED generation, so entries
        // stamped with it stay live. Freeze reclamation (see
        // drain_reclaim_queue) until a later publish succeeds —
        // generations are monotonic, so any successful publish
        // invalidates everything stamped earlier and the queue becomes
        // safe to drain again.
        self.cache_publish_wedged = true;
        tracing::error!(
            generation = self.cache_generation,
            "FIB_CACHE_CFG generation publish failed twice; cached FIB entries cannot \
             be invalidated — reclamation FROZEN (slots will not be reused) until a \
             publish succeeds. Disable fib-cache and restart packetframe if this persists"
        );
    }

    /// Handle a `SetCacheEnabled` transition. Same-value commands are
    /// no-ops. A transition always advances the generation before
    /// publishing, so disable→enable can never resurrect entries
    /// filled under an earlier enable epoch; disable publishes
    /// `enabled = 0`, stopping the BPF probe on the next packet.
    ///
    /// Internal state commits ONLY on a successful map write: on
    /// failure the kernel map is unchanged (map array updates are
    /// atomic), so keeping the previous `cache_enabled` keeps the
    /// generation-publication policy consistent with what the BPF
    /// side actually sees, and the next SIGHUP reconcile (which
    /// resends the directive unconditionally) retries the toggle.
    fn set_cache_enabled(&mut self, on: bool) {
        if on == self.cache_enabled {
            // Same-value commands arrive on every SIGHUP reconcile,
            // which makes them the natural retry hook for a wedged
            // publication: if the LAST route mutation was the one
            // whose publish failed and churn then stopped, nothing
            // else would ever retry, and the frozen reclaim queue
            // would hold its slots forever while reconcile claimed
            // convergence. Publishing the current (enabled,
            // generation) pair is idempotent; success unfreezes.
            if self.cache_publish_wedged && self.cache_enabled && self.write_cache_cfg() {
                info!(
                    generation = self.cache_generation,
                    "FIB_CACHE_CFG publish recovered on reconcile retry; resuming reclamation"
                );
                self.cache_publish_wedged = false;
            }
            return;
        }
        self.advance_generation();
        let prev = self.cache_enabled;
        self.cache_enabled = on;
        if self.write_cache_cfg() {
            info!(
                enabled = on,
                generation = self.cache_generation,
                "fib-cache toggled"
            );
        } else {
            self.cache_enabled = prev;
            warn!(
                requested = on,
                "fib-cache toggle NOT applied (map write failed); kernel state \
                 unchanged, will retry on next reconcile"
            );
        }
    }

    fn register(&mut self, ip: IpAddr) -> Result<NexthopId, ProgrammerError> {
        if let Some(rec) = self.by_ip.get_mut(&ip) {
            rec.refcount += 1;
            return Ok(rec.id);
        }
        let id = match self.free_ids.pop() {
            Some(id) => id,
            None => {
                if self.next_id >= NEXTHOPS_CAP {
                    return Err(ProgrammerError::Full(NEXTHOPS_CAP));
                }
                let id = self.next_id;
                self.next_id += 1;
                id
            }
        };

        // Seed the BPF slot with an Incomplete entry so XDP returning
        // NoNeigh is deterministic until the kernel resolves.
        let family = match ip {
            IpAddr::V4(_) => NH_FAMILY_V4,
            IpAddr::V6(_) => NH_FAMILY_V6,
        };
        let seed = NexthopEntry {
            seq: 0,
            ifindex: 0,
            dst_mac: [0; 6],
            pin_vid: 0,
            src_mac: [0; 6],
            _pad1: [0; 2],
            state: NH_STATE_INCOMPLETE,
            family,
            bmp_peer_hint: [0; 2],
        };
        if let Err(e) = self.write_seqlock(id, seed) {
            warn!(?ip, id, error = %e, "NEXTHOPS seed write failed");
            // Keep the ID reserved so we don't hand the same one to
            // another IP; reclaim on a later explicit unregister.
            self.free_ids.push(id);
            return Err(e);
        }

        self.by_ip.insert(
            ip,
            NexthopRecord {
                id,
                refcount: 1,
                resolved: None,
                live: None,
            },
        );
        self.by_id.insert(id, ip);
        debug!(?ip, id, "NexthopId allocated");

        // The router's own address: the kernel delivers what routes
        // through it and will never resolve a neighbour for it, so there
        // is nothing to ask the resolver and nothing to re-probe. The
        // slot stays seeded Incomplete — XDP PASSes the traffic to the
        // kernel either way — and only the reporting changes.
        if self.local.register(ip) {
            info!(
                ?ip,
                nh_id = id,
                "nexthop is the router's own address (local): routes through it are \
                 delivered by the kernel (fib_no_neigh) by design, and it is not awaiting \
                 resolution"
            );
            return Ok(id);
        }

        // Phase 3.9 fix: kick the NeighborResolver so this nexthop
        // gets resolved promptly. The resolver consults its kernel-
        // ARP cache (seeded at startup); on hit it synthesizes a
        // Learned event and our `events_rx` arm flips state to
        // Resolved. On miss it falls back to RTM_NEWNEIGH NUD_NONE
        // (proactive probe). Without this call, the only thing that
        // resolves a nexthop is a kernel ARP state-transition
        // multicast, which never fires for entries that are
        // already-stable REACHABLE. Pre-fix, ~95 % of BGP nexthops
        // stayed `incomplete` forever and forwarding silently fell
        // back to XDP_PASS for those routes.
        let enqueued = self.neigh_handle.as_ref().map(|h| h.request_resolve(ip));
        // And keep asking until the kernel answers. The kick above can
        // land on nothing (no route yet, IX-mode egress, resolver queue
        // full) and the kernel never volunteers a resolution for an
        // address it has no reason to send to.
        let cause = if self.seeding {
            Cause::Seed
        } else {
            Cause::New
        };
        self.arm_reprobe(ip, cause);
        if let (Some(enqueued), Some(r)) = (enqueued, self.reprobe.get_mut(&ip)) {
            r.episode.requested(enqueued);
        }

        Ok(id)
    }

    /// Put `ip` on the re-probe schedule if it is not already there. An
    /// existing entry keeps its backoff: a neighbour that flaps
    /// `Failed`→`Incomplete`→`Failed` must not have its timer reset by
    /// each transition, or a dead one would be probed as fast as the
    /// kernel can report failures. It keeps its episode too, so `cause`
    /// only names a stretch that starts here.
    fn arm_reprobe(&mut self, ip: IpAddr, cause: Cause) {
        // Never for the router's own address: nothing will answer, and
        // the summary would count it as chronic forever.
        if self.local.is_local(&ip) {
            return;
        }
        let now = Instant::now();
        self.reprobe.entry(ip).or_insert(Reprobe {
            due: now + REPROBE_INITIAL,
            attempts: 0,
            episode: Episode::new(now, cause),
        });
    }

    /// Make every pending re-probe due now
    /// ([`FibProgrammerHandle::reprobe_unresolved_now`]). The next
    /// `REPROBE_TICK` fires them, `REPROBE_BATCH` at a time.
    ///
    /// Only the next probe moves; the backoff keeps its count, so the one
    /// after follows the schedule the nexthop had already earned. The
    /// resolver may send this every few seconds through a sustained
    /// overflow (once per resync), and restarting every backoff each time
    /// would kick a dead neighbour every few seconds — a solicitation, a
    /// pass through `rtnl_lock`, and more notifications into the very
    /// socket that is overflowing. A live neighbour needs only the one
    /// probe brought forward.
    fn reprobe_now(&mut self) {
        let now = Instant::now();
        for r in self.reprobe.values_mut() {
            r.due = now;
        }
        if !self.reprobe.is_empty() {
            info!(
                pending = self.reprobe.len(),
                "the neighbour resolver re-read the kernel; re-probing every unresolved nexthop \
                 now"
            );
        }
    }

    /// Issue `request_resolve` for every due re-probe (up to
    /// `REPROBE_BATCH`), push each one's next due time out by its
    /// backoff, and summarise the pending set once a minute while it
    /// is non-empty. Called from the `REPROBE_TICK` arm of `run`.
    fn fire_due_reprobes(&mut self) {
        let now = Instant::now();
        let due: Vec<IpAddr> = self
            .reprobe
            .iter()
            .filter(|(_, r)| r.due <= now)
            .map(|(ip, _)| *ip)
            .take(REPROBE_BATCH)
            .collect();
        for ip in due {
            // Only a request that actually reached the resolver counts
            // as an attempt. When its bounded queue is full — a mass
            // loss, or the resolver blocked on netlink — the entry
            // stays due at its current backoff and the rest of the
            // batch waits for the next tick; advancing the backoff on
            // a probe that was never issued would push exactly the
            // mass-loss case out to the 60 s cap (review finding).
            let enqueued = match &self.neigh_handle {
                Some(h) => h.request_resolve(ip),
                None => true,
            };
            if !enqueued {
                if let Some(r) = self.reprobe.get_mut(&ip) {
                    r.episode.requested(false);
                }
                debug!(
                    ?ip,
                    "resolver queue full; remaining re-probes stay due for the next tick"
                );
                break;
            }
            if let Some(r) = self.reprobe.get_mut(&ip) {
                r.episode.requested(true);
                r.attempts = r.attempts.saturating_add(1);
                // 1, 2, 4, … s, capped: `min(6)` keeps the shift in
                // range and 64 s already exceeds the cap.
                let backoff = REPROBE_INITIAL
                    .saturating_mul(1u32 << r.attempts.min(6))
                    .min(REPROBE_MAX);
                r.due = now + backoff;
                debug!(
                    ?ip,
                    attempts = r.attempts,
                    next_in_secs = backoff.as_secs(),
                    "nexthop re-probe issued"
                );
            }
        }
        self.report_slow(now);
        // Once a minute: re-read which nexthops are the router's own, then
        // summarise the ones genuinely awaiting resolution. Local ones are
        // not among them — the line used to fire every minute forever on
        // a healthy box, counting the router's own addresses as chronic.
        if now.duration_since(self.reprobe_last_stats) >= REPROBE_STATS_INTERVAL {
            self.reprobe_last_stats = now;
            self.refresh_local();
            self.check_one_way();
            // A request the resolver served after the nexthop resolved or
            // went leaves a tally nothing will take. Only unresolved
            // nexthops need one.
            if let Some(h) = &self.neigh_handle {
                h.probe_log().retain(|ip| self.reprobe.contains_key(ip));
            }
            let (pending, chronic) = awaiting_summary(
                self.reprobe.iter().map(|(ip, r)| (ip, r.attempts)),
                &self.local,
                6,
            );
            if pending > 0 {
                info!(
                    pending,
                    chronic_over_1min = chronic,
                    local = self.local.len(),
                    losses_total = self.reprobe_losses,
                    recoveries_total = self.reprobe_recoveries,
                    "nexthops awaiting resolution; their traffic is taking the kernel path \
                     (fib_no_neigh). `packetframe fib dump-v4 --unresolved` lists the routes"
                );
            }
        }
    }

    /// Report nexthops unresolved for `slow_after` ([`resolve_watch::SLOW_AFTER`]) as
    /// `nexthop_resolve_slow`, those carrying the most routes first, within
    /// the event budget. Each is reported once per unresolved stretch; one
    /// the budget held back is reported when it allows, with its wait so
    /// far. See [`resolve_watch`].
    fn report_slow(&mut self, now: Instant) {
        if !self.slow_budget.available(now) {
            return;
        }
        let mut slow_now = 0usize;
        let mut candidates = Vec::new();
        for (ip, r) in &self.reprobe {
            // An unspecified next hop (`0.0.0.0`, `::`: a self-originated
            // route) has no neighbour to resolve; the resolver answers its
            // requests with nothing, by design.
            if ip.is_unspecified() || r.episode.waited(now) < self.slow_after {
                continue;
            }
            slow_now += 1;
            if r.episode.is_slow(now, self.slow_after) {
                candidates.push((*ip, self.by_ip.get(ip).map_or(0, |rec| rec.refcount)));
            }
        }
        for (ip, routes) in resolve_watch::by_routes(candidates) {
            if !self.slow_budget.admit(now) {
                break;
            }
            let tally = self
                .neigh_handle
                .as_ref()
                .and_then(|h| h.probe_log().get(&ip));
            let link = tally
                .as_ref()
                .and_then(|t| t.dev.as_deref())
                .map(resolve_watch::read_link);
            let Some(r) = self.reprobe.get_mut(&ip) else {
                continue;
            };
            r.episode.reported = true;
            let report = Report {
                nexthop: ip,
                routes,
                episode: &r.episode,
                tally: tally.as_ref(),
                link: link.as_ref(),
                now,
                resolved: false,
            };
            let reading = report.reading();
            warn!(
                nexthop = %ip,
                routes,
                waited_secs = r.episode.waited(now).as_secs(),
                reading = reading.code(),
                dev = tally.as_ref().and_then(|t| t.dev.as_deref()).unwrap_or("none"),
                slow_nexthops = slow_now,
                "nexthop slow to resolve: {}; recorded as nexthop_resolve_slow",
                reading.sentence(tally.as_ref().and_then(|t| t.dev.as_deref()).unwrap_or("none")),
            );
            report.slow_event(crate::MODULE_NAME, slow_now).emit();
        }
    }

    /// `nexthop_resolved_late` for a nexthop whose stretch was reported
    /// slow, now resolved on `ifindex`.
    fn report_resolved(
        &self,
        ip: IpAddr,
        episode: &Episode,
        tally: Option<&resolve_watch::ProbeTally>,
        ifindex: u32,
    ) {
        let now = Instant::now();
        let routes = self.by_ip.get(&ip).map_or(0, |rec| rec.refcount);
        let link = tally
            .and_then(|t| t.dev.as_deref())
            .map(resolve_watch::read_link);
        let dev = ifname(ifindex);
        let report = Report {
            nexthop: ip,
            routes,
            episode,
            tally,
            link: link.as_ref(),
            now,
            resolved: true,
        };
        info!(
            nexthop = %ip,
            routes,
            waited_secs = episode.waited(now).as_secs(),
            reading = report.reading().code(),
            dev = %dev,
            "a nexthop reported slow resolved; recorded as nexthop_resolved_late"
        );
        report.resolved_event(crate::MODULE_NAME, &dev).emit();
    }

    /// Take the resolver's tally for `ip`: its unresolved stretch ended.
    fn take_tally(&self, ip: &IpAddr) -> Option<resolve_watch::ProbeTally> {
        self.neigh_handle
            .as_ref()
            .and_then(|h| h.probe_log().take(ip))
    }

    /// Re-read the router's addresses and move nexthops in or out of
    /// `local` ([`LocalNexthops::set_addrs`]): an address added after its
    /// nexthop registered stops being re-probed, and one taken off the box
    /// is handed to the resolver like any other nexthop. Named in the
    /// journal when the set changes, never otherwise.
    fn refresh_local(&mut self) {
        // A box always holds at least its loopback address, so an empty
        // read is a failed one, and acting on it would hand every local
        // nexthop back to the resolver for a minute. Keep the last read.
        let addrs = kernel_local_addrs();
        if addrs.is_empty() {
            return;
        }
        let change = self.local.set_addrs(addrs, self.by_ip.keys().copied());
        if change.is_empty() {
            return;
        }
        for action in change.actions() {
            match action {
                SlotAction::ForgetResolution(ip) => self.forget_resolution(ip),
                SlotAction::Resolve(ip) => {
                    let enqueued = self.neigh_handle.as_ref().map(|h| h.request_resolve(ip));
                    self.arm_reprobe(ip, Cause::New);
                    if let (Some(enqueued), Some(r)) = (enqueued, self.reprobe.get_mut(&ip)) {
                        r.episode.requested(enqueued);
                    }
                }
            }
        }
        let named: Vec<String> = self
            .local
            .local()
            .map(|ip| match self.by_ip.get(ip) {
                Some(rec) => format!("{ip} (nh_id={})", rec.id),
                None => ip.to_string(),
            })
            .collect();
        info!(
            local = ?named,
            became_local = ?change.became_local,
            stopped_local = ?change.stopped_local,
            "nexthops that are the router's own addresses changed; local ones are delivered \
             by the kernel and are not awaiting resolution"
        );
    }

    /// Tell the one-way watch which of the kernel's connected prefixes
    /// the mirror holds over next hops the fast path never resolves
    /// (unspecified, or the router's own): XDP passes traffic to them to
    /// the kernel. One lookup per connected prefix, never a walk of the
    /// mirror. Right after [`Self::refresh_local`], so `local` is current.
    fn check_one_way(&self) {
        let Some(watch) = &self.one_way else {
            return;
        };
        // A failed read keeps the last findings; an empty one (no subnet
        // left on the box) clears them.
        let Some(connected) = crate::fib::one_way::kernel_connected_routes() else {
            return;
        };
        // Only subnets whose hosts reach the router through an attached
        // interface: the others' traffic enters the kernel both ways.
        let attached = watch.attached();
        let routes = connected
            .into_iter()
            .filter(|r| {
                crate::fib::one_way::on_datapath(
                    &r.iface,
                    &attached,
                    crate::fib::one_way::sysfs_lowers,
                )
            })
            .filter(|r| {
                self.lookup_mirror(&r.prefix).is_some_and(|rec| {
                    crate::fib::one_way::kernel_only(&rec.nexthop_ips, |ip| self.local.is_local(ip))
                })
            })
            .collect();
        for w in watch.observe(routes) {
            warn!("{w}");
        }
    }

    /// Put a nexthop that just became the router's own back on the kernel
    /// path ([`SlotAction::ForgetResolution`]): its slot may still hold a
    /// resolved neighbour from before the address moved onto the box, and
    /// XDP would go on redirecting to it. Written `Incomplete` with the
    /// cached live state cleared, so a pin rewrite cannot resurrect it, and
    /// the second tier hears it lost, as on `Gone`.
    fn forget_resolution(&mut self, ip: IpAddr) {
        self.reprobe.remove(&ip);
        self.take_tally(&ip);
        let Some(rec) = self.by_ip.get_mut(&ip) else {
            return;
        };
        rec.live = None;
        let id = rec.id;
        let family = match ip {
            IpAddr::V4(_) => NH_FAMILY_V4,
            IpAddr::V6(_) => NH_FAMILY_V6,
        };
        let entry = NexthopEntry {
            seq: 0,
            ifindex: 0,
            dst_mac: [0; 6],
            pin_vid: 0,
            src_mac: [0; 6],
            _pad1: [0; 2],
            state: NH_STATE_INCOMPLETE,
            family,
            bmp_peer_hint: [0; 2],
        };
        if let Err(e) = self.write_seqlock(id, entry) {
            warn!(
                ?ip,
                id,
                error = %e,
                "NEXTHOPS reset of a nexthop that became the router's own failed; it may \
                 still redirect to the former neighbour until the next write"
            );
        }
        if let Some(sink) = self.route_sink.as_deref() {
            sink.neighbour_lost(ip);
        }
    }

    fn unregister(&mut self, ip: IpAddr) -> Result<(), ProgrammerError> {
        let rec = match self.by_ip.get_mut(&ip) {
            Some(r) => r,
            None => return Ok(()), // idempotent: unknown IP is already gone
        };
        rec.refcount = rec.refcount.saturating_sub(1);
        if rec.refcount > 0 {
            return Ok(());
        }
        let id = rec.id;
        self.by_ip.remove(&ip);
        self.by_id.remove(&id);
        self.seq_by_id.remove(&id);
        self.free_ids.push(id);
        // Nothing routes through it any more, so nothing to recover. A
        // stretch reported slow ends without `nexthop_resolved_late`.
        self.reprobe.remove(&ip);
        self.take_tally(&ip);
        self.local.unregister(&ip);

        // The second tier's LAST chance to hear about this address.
        //
        // `on_neigh_event` ignores events for IPs absent from `by_ip`, so
        // the line above makes every future `Gone`/`Failed` for `ip`
        // unreachable — without this the other tier would hold the
        // adjacency until its process restarted.
        //
        // The case that needs it is a route REWRITE, not a withdrawal. On
        // withdrawal every referencing route was announced withdrawn
        // first, so nothing there points at this adjacency anyway. But a
        // prefix re-advertised from NH-A to NH-B releases NH-A through
        // the grace queue while the prefix itself stays up: the sink is
        // correctly told `route_resolved(P, [NH-B])` and, without this,
        // is never told NH-A is gone. Those accumulate for every nexthop
        // the box has ever used, and a consumer programming static
        // neighbours re-installs the whole stale set on every resync —
        // adjacency slots spent, and resync time spent, inside a budget
        // that has one.
        //
        // Refcount zero means no route in THIS tier references it, and
        // the two tiers cannot disagree in the direction that matters
        // (a prefix refused here is never announced), so nothing on the
        // other side is still forwarding through it.
        if let Some(sink) = self.route_sink.as_deref() {
            sink.neighbour_lost(ip);
        }

        // Leave the NEXTHOPS slot marked Failed so any stale FIB
        // pointer still producing lookups gets FibNoNeigh
        // rather than forwarding to a recycled MAC. `family: 0` is
        // what tells every reader (`NexthopSlotClass`) this is a
        // tombstone and not a live nexthop the kernel gave up on; keep
        // it zero.
        let marker = NexthopEntry {
            seq: 0,
            ifindex: 0,
            dst_mac: [0; 6],
            pin_vid: 0,
            src_mac: [0; 6],
            _pad1: [0; 2],
            state: NH_STATE_FAILED,
            family: 0,
            bmp_peer_hint: [0; 2],
        };
        if let Err(e) = self.write_seqlock(id, marker) {
            warn!(?ip, id, error = %e, "NEXTHOPS tombstone write failed");
            // Non-fatal; the BPF program will skip this slot on the
            // state check anyway.
        }
        debug!(?ip, id, "NexthopId freed");
        Ok(())
    }

    fn on_neigh_event(&mut self, evt: NeighEvent) {
        let ip = match &evt {
            NeighEvent::Learned { ip, .. } => *ip,
            NeighEvent::Failed { ip, .. } => *ip,
            NeighEvent::Gone { ip, .. } => *ip,
        };
        // We only care about neigh events for IPs we've actually
        // registered as nexthops. Every other kernel neighbor update
        // is noise at this layer.
        let (id, family, live_before) = match self.by_ip.get(&ip) {
            Some(rec) => (
                rec.id,
                match ip {
                    IpAddr::V4(_) => NH_FAMILY_V4,
                    IpAddr::V6(_) => NH_FAMILY_V6,
                },
                rec.live,
            ),
            None => return,
        };

        // The router's own address: nothing the kernel says about a
        // neighbour there may touch the slot. A `Learned` already in flight
        // when the address moved onto the box would otherwise put the
        // redirect back into the slot `forget_resolution` just reset.
        if self.local.neigh_event(&ip) == NeighVerdict::IgnoreLocal {
            debug!(
                ?ip,
                "neighbour event for the router's own address ignored (local)"
            );
            return;
        }

        // The kernel keys neighbours `(device, address)`; we key
        // nexthops by address. A `Failed`/`Gone` for this address on a
        // device other than the one we are forwarding out of is a
        // statement about a different entry — the same IX peer probed
        // through a second bridge, a stray entry on a management
        // interface — and must not take a working nexthop off the fast
        // path. Only checked while the entry is live: an unresolved
        // slot has no device to disagree with.
        if let NeighEvent::Failed { ifindex, .. } | NeighEvent::Gone { ifindex, .. } = &evt {
            if let Some((live_if, _, _)) = live_before {
                if live_if != *ifindex {
                    debug!(
                        ?ip,
                        event_ifindex = ifindex,
                        live_ifindex = live_if,
                        "neighbour lost on another interface; nexthop stays resolved where it is"
                    );
                    return;
                }
            }
        }

        // Captured before the match consumes `evt`, and captured
        // **pre-pin**: the FDB-pin rewrite below swaps `ifindex` for a
        // bridge-member port so the XDP path can skip the bridge stack,
        // which is a fact about this tier's datapath shortcut, not about
        // where the neighbour lives. A second tier maps its own ports
        // from the kernel egress device, so handing it the pinned port
        // would name an interface it has no VF for.
        let learned = match &evt {
            NeighEvent::Learned { mac, ifindex, .. } => Some((*mac, *ifindex)),
            NeighEvent::Failed { .. } | NeighEvent::Gone { .. } => None,
        };
        let kernel_failed = matches!(evt, NeighEvent::Failed { .. });
        let event_ifindex = match &evt {
            NeighEvent::Failed { ifindex, .. } | NeighEvent::Gone { ifindex, .. } => Some(*ifindex),
            NeighEvent::Learned { .. } => None,
        };

        let entry = match evt {
            NeighEvent::Learned {
                mac,
                ifindex,
                src_mac,
                ..
            } => {
                // Remember the MAC so later Failed/Gone → revert-to-Incomplete
                // preserves the last-known-good for diagnostic use if we
                // ever expose it. Actual forwarding uses the live state only.
                // `live` additionally records the full pre-pin Learned data
                // (v0.2.9) so `SetNexthopPin` can rewrite or un-pin a live
                // entry without waiting for the next kernel neigh event.
                if let Some(rec) = self.by_ip.get_mut(&ip) {
                    rec.resolved = Some((ifindex, mac));
                    rec.live = Some((ifindex, mac, src_mac));
                }
                // FDB-pin (v0.2.9): the resolver proved this nexthop's
                // MAC sits behind a specific bridge-member port; write
                // the port + VID so the datapath skips the bridge stack
                // AND the VLAN_RESOLVE lookup. `live` above keeps the
                // original ifindex for un-pinning.
                let (ifindex, pin_vid) = match self.pins.get(&ip) {
                    Some(&(port, vid)) => (port, vid),
                    None => (ifindex, 0),
                };
                NexthopEntry {
                    seq: 0,
                    ifindex,
                    dst_mac: mac,
                    pin_vid,
                    // src_mac is now provided by the resolver (Phase 3.6).
                    // Falls back to [0; 6] if the resolver hasn't yet
                    // cached the egress iface's MAC (link came up after
                    // startup and we haven't seen its RTM_NEWLINK).
                    src_mac,
                    _pad1: [0; 2],
                    state: NH_STATE_RESOLVED,
                    family,
                    bmp_peer_hint: [0; 2],
                }
            }
            NeighEvent::Failed { .. } => {
                if let Some(rec) = self.by_ip.get_mut(&ip) {
                    rec.live = None;
                }
                NexthopEntry {
                    seq: 0,
                    ifindex: 0,
                    dst_mac: [0; 6],
                    pin_vid: 0,
                    src_mac: [0; 6],
                    _pad1: [0; 2],
                    state: NH_STATE_FAILED,
                    family,
                    bmp_peer_hint: [0; 2],
                }
            }
            NeighEvent::Gone { .. } => {
                if let Some(rec) = self.by_ip.get_mut(&ip) {
                    rec.live = None;
                }
                NexthopEntry {
                    seq: 0,
                    ifindex: 0,
                    dst_mac: [0; 6],
                    pin_vid: 0,
                    src_mac: [0; 6],
                    _pad1: [0; 2],
                    state: NH_STATE_INCOMPLETE,
                    family,
                    bmp_peer_hint: [0; 2],
                }
            }
        };

        let written = match self.write_seqlock(id, entry) {
            Ok(()) => true,
            Err(e) => {
                warn!(?ip, id, error = %e, "NEXTHOPS update failed");
                false
            }
        };

        // Recovery bookkeeping. A `Learned` that reached the map settles
        // the slot and disarms the schedule; `Failed`/`Gone` arm it (an
        // existing entry keeps its backoff). The two info lines are
        // rate-limited to the first 20 losses and recoveries that took
        // real waiting, so a GC-cycling neighbour shows up in the
        // journal without owning it; the once-a-minute summary in
        // `fire_due_reprobes` carries the totals.
        if let Some((_, learned_on)) = learned {
            if written {
                // The unresolved stretch ends here, and with it the
                // resolver's tally of it; one reported slow is reported
                // resolved.
                let tally = self.take_tally(&ip);
                if let Some(r) = self.reprobe.remove(&ip) {
                    if r.attempts > 0 {
                        self.reprobe_recoveries += 1;
                        if r.attempts >= 2 || self.reprobe_recoveries <= 20 {
                            info!(
                                ?ip,
                                attempts = r.attempts,
                                "nexthop re-resolved after re-probing; back on the fast path"
                            );
                        }
                    }
                    if r.episode.reported {
                        self.report_resolved(ip, &r.episode, tally.as_ref(), learned_on);
                    }
                }
            } else {
                // The kernel's answer never reached the slot: it still
                // reads Incomplete/Failed and the traffic is still on the
                // kernel path. Disarming here would end recovery on a
                // transient map-write failure — an already-reachable
                // neighbour emits no further event on its own (review
                // finding). Keep `live` honest and keep asking; the next
                // probe's read-back or cache hit re-delivers the Learned
                // and retries the write.
                if let Some(rec) = self.by_ip.get_mut(&ip) {
                    rec.live = None;
                }
                self.arm_reprobe(ip, Cause::Lost);
            }
        } else {
            let cause = if live_before.is_some() {
                self.reprobe_losses += 1;
                if self.reprobe_losses <= 20 {
                    info!(
                        ?ip,
                        id,
                        "nexthop lost resolution; its traffic takes the kernel path until \
                         a re-probe succeeds (backoff 1 s → 60 s)"
                    );
                }
                // A new stretch starts: whatever the resolver counted
                // before the last `Learned` is not this one's.
                self.take_tally(&ip);
                Cause::Lost
            } else {
                Cause::New
            };
            self.arm_reprobe(ip, cause);
            // Counted only for the device the requests are probing. An
            // unresolved slot has no live device for the guard above to
            // compare, so a failure for the same address on another
            // interface (a second bridge, a management port) would
            // otherwise read as this next hop going unanswered. Before
            // any probe named an egress, there is nothing to tell them
            // apart by, and it counts.
            let probed = self
                .neigh_handle
                .as_ref()
                .and_then(|h| h.probe_log().oif(&ip));
            let elsewhere = live_before.is_none()
                && matches!((probed, event_ifindex), (Some(p), Some(e)) if p != e);
            if let Some(r) = self.reprobe.get_mut(&ip).filter(|_| !elsewhere) {
                let n = if kernel_failed {
                    &mut r.episode.kernel_failed
                } else {
                    &mut r.episode.kernel_gone
                };
                *n = n.saturating_add(1);
            }
        }

        // Announced regardless of whether that write landed, which is the
        // opposite of the rule the route path follows — and the asymmetry
        // is the point. A route's nexthop union is *computed here*, so
        // this tier's commit is what makes it true. A neighbour's
        // resolution is the **kernel's**, and both tiers are downstream
        // consumers of it; our own map write failing says nothing about
        // the kernel's answer. Withholding it would turn one tier's map
        // failure into an incomplete adjacency in the other tier as well,
        // which is precisely the single-point-of-failure the second tier
        // exists to avoid.
        if let Some(sink) = self.route_sink.as_deref() {
            match learned {
                Some((mac, ifindex)) => sink.neighbour_resolved(ip, mac, ifindex),
                None => sink.neighbour_lost(ip),
            }
        }
    }

    /// Write `entry` into `NEXTHOPS[id]` under the seqlock discipline:
    /// bump seq to odd (write in progress), push entry, bump to even
    /// (stable). The XDP reader retries on odd-seq observations and
    /// on `seq_before != seq_after` mismatches.
    ///
    /// Each call performs two `Array::set` syscalls. At Phase 3's
    /// target of ~tens of neigh updates/sec this is inexpensive; the
    /// hot path is reading, not writing.
    fn write_seqlock(
        &mut self,
        id: NexthopId,
        mut entry: NexthopEntry,
    ) -> Result<(), ProgrammerError> {
        let prev = *self.seq_by_id.get(&id).unwrap_or(&0);
        // From even `prev`, go to `prev+1` (odd, in progress) then
        // `prev+2` (even, stable). If `prev` is odd (shouldn't happen
        // from our own writes; robustness against external pokes), go
        // to `prev+0` would collide; force-round to the next odd.
        let odd = if prev & 1 == 0 {
            prev.wrapping_add(1)
        } else {
            prev.wrapping_add(2)
        };
        let even = odd.wrapping_add(1);

        entry.seq = odd;
        self.nexthops
            .set(id, entry, 0)
            .map_err(|e| ProgrammerError::MapWrite(format!("seqlock odd-phase id={id}: {e}")))?;
        entry.seq = even;
        self.nexthops
            .set(id, entry, 0)
            .map_err(|e| ProgrammerError::MapWrite(format!("seqlock even-phase id={id}: {e}")))?;
        self.seq_by_id.insert(id, even);
        Ok(())
    }

    // --- Route event handling (Phase 3, RFC 7911 aggregation) ----------

    /// Apply `event` and answer `reply` with the outcome: at once, except
    /// for `Resync` and `InitiationComplete`, which can walk the whole mirror,
    /// and a `PeerDown`, which walks the peer's prefixes, all answered
    /// when the walk is done (see [`WALK_CHUNK`]).
    fn on_route_event(
        &mut self,
        event: RouteEvent,
        reply: oneshot::Sender<Result<(), ProgrammerError>>,
    ) {
        let outcome = match event {
            RouteEvent::PeerUp { peer_id, .. } => {
                // Informational. Per-peer state is initialized lazily
                // when the first advertisement from `peer_id` arrives.
                debug!(?peer_id, "PeerUp received");
                Ok(())
            }
            RouteEvent::PeerDown { peer_id } => {
                self.session_event_seen |= is_session_peer(peer_id);
                if self.replay == ReplayState::Missed {
                    self.recovery.request();
                }
                return self.start_walk(
                    WalkKind::PeerDown {
                        peer_id,
                        removed: 0,
                    },
                    reply,
                );
            }
            RouteEvent::Add { .. } | RouteEvent::Del { .. } => self.apply_change(event),
            RouteEvent::Resync => {
                // The session went down: the next one streams its table
                // again, and until its `InitiationComplete` the mirror is
                // not that table.
                self.session_event_seen = true;
                self.session_loaded = false;
                return self.start_walk(WalkKind::Mark { marked: 0 }, reply);
            }
            RouteEvent::InitiationComplete => {
                self.session_event_seen = true;
                let gc = WalkKind::Gc {
                    removed: 0,
                    unseen: 0,
                    first_err: None,
                };
                return self.start_walk(gc, reply);
            }
        };
        let _ = reply.send(outcome);
    }

    /// A failed write must only drop its own extra reference. A new
    /// nexthop could release an ID on failure, and a reannouncement
    /// clearing an undeleted entry can change the next admission.
    /// Both must finish before we start the next event.
    fn batchable_add(
        &self,
        event: &RouteEvent,
        previous: Option<&FibWrite>,
    ) -> Option<(IpPrefix, bool)> {
        let RouteEvent::Add {
            prefix,
            peer_id,
            path_id,
            nexthops,
            ..
        } = event
        else {
            return None;
        };
        let [ip] = nexthops.as_slice() else {
            return None;
        };
        let family = family_index(prefix);
        if !self.batched_fib_writes || self.undeleted[family].contains_key(prefix) {
            return None;
        }
        // Adjacent prefixes often share a nexthop. A pending write
        // already holds an extra reference, so the same IP is registered.
        // Each write still acquires and unwinds its own reference.
        let same_hop = previous.is_some_and(|w| w.allocated_ips.as_ref() == nexthops);
        if !same_hop && !self.by_ip.contains_key(ip) {
            return None;
        }
        // LPM ignores host bits. Only canonical addresses make equality
        // of mirror keys equivalent to equality of map keys.
        let canonical = match prefix {
            IpPrefix::V4 { addr, prefix_len } => {
                u32::from_be_bytes(*addr).trailing_zeros() + u32::from(*prefix_len) >= 32
                    && *prefix_len <= 32
            }
            IpPrefix::V6 { addr, prefix_len } => {
                u128::from_be_bytes(*addr).trailing_zeros() + u32::from(*prefix_len) >= 128
                    && *prefix_len <= 128
            }
        };
        if !canonical {
            return None;
        }

        // A competing path can allocate an ECMP group or select a
        // different nexthop. Leave it and admission boundaries serial.
        let budget = &self.route_budgets[family];
        let maybe_pending = match self.lookup_mirror(prefix) {
            Some(r) if r.advertisements.len() == 1 => {
                let prior = r.advertisements.get(&(*peer_id, *path_id))?;
                // Preparation only queues a changed list. The installed list
                // stays in the mirror until commit, so a shared allocation
                // rules out a pending write. Distinct allocations alone do
                // not prove one (e.g. a failed write).
                !Arc::ptr_eq(&prior.nexthops, &r.nexthop_ips)
            }
            None if self.prefix_slots(prefix) < budget.limit && budget.has_advert_space() => false,
            _ => return None,
        };
        Some((*prefix, maybe_pending))
    }

    /// No waiting for more events. Only adjacent independent writes in
    /// this command share a syscall, never a result or a mirror commit.
    fn apply_route_batch(&mut self, batch: RouteBatch) {
        if !self.batched_fib_writes {
            return batch.apply(|event| self.apply_change(event));
        }
        let count = batch.events.len();
        let mut results = Vec::with_capacity(count);
        let mut writes: Vec<FibWrite> = Vec::new();
        for event in batch.events {
            let Some((prefix, maybe_pending)) = self.batchable_add(&event, writes.last()) else {
                self.flush_live_writes(&mut writes, &mut results);
                results.push(self.apply_change(event));
                continue;
            };
            if writes
                .first()
                .is_some_and(|w| family_index(&w.prefix) != family_index(&prefix))
                || (maybe_pending && writes.iter().any(|w| w.prefix == prefix))
            {
                self.flush_live_writes(&mut writes, &mut results);
            }

            match self.change_advertisements(event) {
                Ok(Some(prefix)) => match self.recompute_prepare(prefix) {
                    Prepared::Write(w) => {
                        if writes.is_empty() {
                            writes.reserve_exact(count);
                        }
                        writes.push(w);
                    }
                    Prepared::Settled(outcome) => {
                        self.flush_live_writes(&mut writes, &mut results);
                        results.push(self.recompute_done(prefix, true, outcome));
                    }
                },
                other => {
                    self.flush_live_writes(&mut writes, &mut results);
                    results.push(other.map(|_| ()));
                }
            }
        }
        self.flush_live_writes(&mut writes, &mut results);
        let _ = batch.reply.send(results);
    }

    fn flush_live_writes(
        &mut self,
        writes: &mut Vec<FibWrite>,
        results: &mut Vec<Result<(), ProgrammerError>>,
    ) {
        match writes.len() {
            0 => (),
            1 => {
                let w = writes.pop().unwrap();
                let wrote = self.write_fib_entry(&w.prefix, w.value);
                results.push(self.finish_live_write(w, wrote, Instant::now()));
            }
            _ => {
                let outcomes = self.write_fib_entries(writes.iter());
                // Every successful replacement is already in the kernel.
                // Start grace once, after the last write and its generation
                // bump. Failed writes keep their installed references.
                let retired_at = Instant::now();
                for (w, wrote) in writes.drain(..).zip(outcomes) {
                    results.push(self.finish_live_write(w, wrote, retired_at));
                }
            }
        }
    }

    fn finish_live_write(
        &mut self,
        w: FibWrite,
        wrote: Result<(), ProgrammerError>,
        retired_at: Instant,
    ) -> Result<(), ProgrammerError> {
        let prefix = w.prefix;
        let outcome = self.recompute_finish(w, wrote, retired_at);
        // Every admitted Add holds a mirror slot before recompute.
        self.recompute_done(prefix, true, outcome)
    }

    fn apply_change(&mut self, event: RouteEvent) -> Result<(), ProgrammerError> {
        if let Some(prefix) = self.change_advertisements(event)? {
            self.recompute_fib_entry(prefix)?;
        }
        Ok(())
    }

    /// Apply admission and advertisement changes in dispatch order. Return
    /// the prefix to recompute, if any. The resolver's own Add and Del do
    /// not close the replica adoption window.
    fn change_advertisements(
        &mut self,
        event: RouteEvent,
    ) -> Result<Option<IpPrefix>, ProgrammerError> {
        match event {
            RouteEvent::Add {
                peer_id,
                prefix,
                nexthops,
                path_id,
                local_pref,
                origin_asn,
            } => {
                self.session_event_seen |= is_session_peer(peer_id);
                if nexthops.is_empty() {
                    return Ok(None);
                }
                let nexthops = self.admit_advertisement(prefix, peer_id, path_id, nexthops)?;
                self.note_session_route(peer_id);
                self.upsert_advertisement(
                    peer_id,
                    prefix,
                    path_id,
                    nexthops,
                    (local_pref, origin_asn),
                );
                Ok(Some(prefix))
            }
            RouteEvent::Del {
                peer_id,
                prefix,
                path_id,
            } => {
                self.session_event_seen |= is_session_peer(peer_id);
                self.note_session_route(peer_id);
                // A withdrawal can retire an omitted key. Only a replay can confirm it.
                if self.replay == ReplayState::Missed {
                    self.recovery.request();
                }
                Ok(self
                    .remove_advertisement(peer_id, &prefix, path_id)
                    .then_some(prefix))
            }
            _ => unreachable!("UPDATEs carry only Add and Del"),
        }
    }

    // --- Resync, InitiationComplete and PeerDown walks ---

    /// Begin a walk, owing `reply` until it is done: over the mirror for a
    /// `Resync` or a GC, over the departed peer's prefixes for an
    /// indexed `PeerDown`, with a mirror walk for the BGP peer.
    ///
    /// The prefixes are copied out up front because a `HashMap` or
    /// `HashSet` walk cannot be resumed across the run loop's passes. That
    /// copy is the one pass left unchunked: keys only, no syscall, no
    /// second-tier call, no allocation per prefix.
    fn start_walk(&mut self, kind: WalkKind, reply: oneshot::Sender<Result<(), ProgrammerError>>) {
        let prefixes = match &kind {
            // A seed counts each unseen advertisement, Resync recounts
            // them and every replacement, withdrawal and peer drain
            // clears its own marks. With none left, only repairs can
            // require a recompute, including failed deletes whose record
            // is gone. Even an empty GC must run finish_walk for admission
            // recovery, seed reconciliation and replica readiness.
            WalkKind::Gc { .. } if self.unseen_session == 0 => {
                self.recompute_owed.iter().copied().collect()
            }
            WalkKind::Mark { .. } | WalkKind::Gc { .. } => {
                let mut all = Vec::with_capacity(self.routes_v4.len() + self.routes_v6.len());
                all.extend(
                    self.routes_v4
                        .keys()
                        .map(|&(addr, prefix_len)| IpPrefix::V4 { addr, prefix_len }),
                );
                all.extend(
                    self.routes_v6
                        .keys()
                        .map(|&(addr, prefix_len)| IpPrefix::V6 { addr, prefix_len }),
                );
                if matches!(kind, WalkKind::Gc { .. }) {
                    all.extend(
                        self.recompute_owed
                            .iter()
                            .filter(|p| self.lookup_mirror(p).is_none())
                            .copied(),
                    );
                }
                all
            }
            WalkKind::PeerDown { peer_id, .. } if Some(*peer_id) == self.bgp_peer => {
                self.bgp_peer_down_prefixes()
            }
            // The peer's whole index entry goes here rather than prefix by
            // prefix: `drain_peer_advertisements` leaves it to the caller.
            WalkKind::PeerDown { peer_id, .. } => match self.routes_by_peer.remove(peer_id) {
                Some(keys) => keys.into_iter().map(peer_key_prefix).collect(),
                None => {
                    let _ = reply.send(Ok(()));
                    return;
                }
            },
        };
        let walk = PendingWalk {
            prefixes,
            next: 0,
            started: Instant::now(),
            kind,
            reply,
        };
        if walk.prefixes.is_empty() {
            self.finish_walk(walk);
        } else {
            self.walk = Some(walk);
        }
    }

    /// Apply the next [`WALK_CHUNK`] prefixes of the pending walk,
    /// finishing it when they run out.
    fn walk_chunk(&mut self) {
        let Some(mut w) = self.walk.take() else {
            return;
        };
        let end = w.prefixes.len().min(w.next + WALK_CHUNK);
        for &prefix in &w.prefixes[w.next..end] {
            match &mut w.kind {
                WalkKind::Mark { marked } => *marked += self.mark_unseen(&prefix),
                WalkKind::Gc {
                    removed,
                    unseen,
                    first_err,
                } => {
                    let (gone, left) = self.gc_prefix(prefix, first_err);
                    *removed += gone;
                    *unseen += left;
                }
                WalkKind::PeerDown { peer_id, removed } => {
                    *removed += usize::from(self.drop_peer_prefix(*peer_id, prefix));
                }
            }
        }
        w.next = end;
        if w.next == w.prefixes.len() {
            self.finish_walk(w);
        } else {
            self.walk = Some(w);
        }
    }

    /// Mark `prefix`'s route-source advertisements `seen_this_session =
    /// false` and return how many. Live `Add` events clear the mark;
    /// `InitiationComplete` GCs what's left.
    ///
    /// Scoped by [`is_session_peer`], per advertisement rather than per
    /// record: a 0/0 carrying both the fallback default and a BGP
    /// default loses only the BGP path when the next session stops
    /// announcing it. This is the only place an advertisement becomes
    /// unseen, so it is also the GC's scope.
    fn mark_unseen(&mut self, prefix: &IpPrefix) -> usize {
        let Some(rec) = self.lookup_mirror_mut(prefix) else {
            return 0;
        };
        let mut marked = 0;
        for ((peer, _), adv) in rec.advertisements.iter_mut() {
            if is_session_peer(*peer) {
                adv.seen_this_session = false;
                marked += 1;
            }
        }
        marked
    }

    /// GC `prefix`: remove its advertisements still marked
    /// `seen_this_session = false`, which can only be route-source ones
    /// (see [`Self::mark_unseen`]), and recompute it when any went or a
    /// previous GC left it owed; a prefix whose every advertisement was
    /// unseen is torn down entirely. Returns the advertisements removed
    /// and the route-source ones still unseen on it.
    ///
    /// Every prefix gets its attempt, so a failure is recorded in
    /// `first_err` rather than returned. A `?` here once abandoned the
    /// rest of the sweep with their advertisements already drained, and
    /// *which* prefixes were abandoned depended on iteration order (review
    /// finding).
    fn gc_prefix(
        &mut self,
        prefix: IpPrefix,
        first_err: &mut Option<ProgrammerError>,
    ) -> (usize, u64) {
        let victims: Vec<(PeerId, Option<u32>)> = match self.lookup_mirror(&prefix) {
            Some(rec) => rec
                .advertisements
                .iter()
                .filter(|(_, adv)| !adv.seen_this_session)
                .map(|(key, _)| *key)
                .collect(),
            None => Vec::new(),
        };
        let mut removed = 0;
        for (peer_id, path_id) in victims {
            if self.remove_advertisement(peer_id, &prefix, path_id) {
                removed += 1;
            }
        }
        let unseen = self.lookup_mirror(&prefix).map_or(0, |rec| {
            rec.advertisements
                .iter()
                .filter(|((p, _), adv)| is_session_peer(*p) && !adv.seen_this_session)
                .count() as u64
        });
        if removed > 0 || self.recompute_owed.contains(&prefix) {
            if let Err(e) = self.recompute_fib_entry(prefix) {
                first_err.get_or_insert(e);
            }
        }
        (removed, unseen)
    }

    /// BGP disconnects with Resync. For an explicit PeerDown from a
    /// generic caller, snapshot keys only in families with session paths.
    /// Leave the ownership check to the chunked drain.
    fn bgp_peer_down_prefixes(&self) -> Vec<IpPrefix> {
        debug_assert!(self
            .bgp_peer
            .is_none_or(|p| !self.routes_by_peer.contains_key(&p)));
        let [v4, v6] = &self.route_budgets;
        let mut prefixes = Vec::new();
        if v4.session_adverts != 0 {
            prefixes.extend(
                self.routes_v4
                    .keys()
                    .map(|&(addr, prefix_len)| IpPrefix::V4 { addr, prefix_len }),
            );
        }
        if v6.session_adverts != 0 {
            prefixes.extend(
                self.routes_v6
                    .keys()
                    .map(|&(addr, prefix_len)| IpPrefix::V6 { addr, prefix_len }),
            );
        }
        prefixes
    }

    /// Drop every advertisement `peer_id` contributed to `prefix` and
    /// recompute it: torn down when they were its only ones, otherwise
    /// kept, possibly with a narrower nexthop set, for the other peers'.
    fn drop_peer_prefix(&mut self, peer_id: PeerId, prefix: IpPrefix) -> bool {
        if self.drain_peer_advertisements(peer_id, &prefix) == 0 {
            return false;
        }
        if let Err(e) = self.recompute_fib_entry(prefix) {
            // Owed, not merely logged. The advertisements are gone,
            // so nothing else records that this prefix
            // may still be forwarding over the departed peer's
            // nexthops — and it does, whenever another advertisement
            // (a `local_arp` /32) keeps the record alive and the
            // mirror keeps its pre-failure `nexthop_ips`.
            warn!(?peer_id, ?prefix, error = %e, "recompute after PeerDown failed");
        }
        true
    }

    /// The walk's last chunk is done: its bookkeeping, its log line and
    /// its reply, each once.
    fn finish_walk(&mut self, w: PendingWalk) {
        let took_ms = w.started.elapsed().as_millis() as u64;
        let outcome = match w.kind {
            WalkKind::Mark { marked } => {
                self.replay.begin();
                self.recovery.clear_deadline();
                self.after_resync(marked as u64);
                info!(
                    marked,
                    took_ms, "Resync: route-source advertisements marked not-seen-this-session"
                );
                Ok(())
            }
            WalkKind::Gc {
                removed,
                unseen,
                first_err,
            } => {
                if let Some(e) = &first_err {
                    warn!(
                        owed = self.recompute_owed.len(),
                        error = %e,
                        "GC recompute failed; prefixes retained for the next GC"
                    );
                }
                // The bookkeeping runs whatever the GC's outcome: a failed
                // recompute leaves the prefix owed, but the unseen
                // advertisements are already out of the mirror.
                let replay = self.replay.finish(first_err.is_none());
                if replay.is_err() && removed > 0 {
                    self.recovery.request();
                } else if self.replay == ReplayState::Complete {
                    self.recovery.clear_deadline();
                    if let Some(session) = &self.feed_session {
                        session.set_admission_blocked(self.local_admission_incomplete);
                    }
                }
                self.recovery
                    .incomplete
                    .store(self.replay != ReplayState::Complete, Ordering::Release);
                let error = replay.err().or(first_err);
                // The route source has said its table is in, and what it
                // did not re-send is gone: whatever a recompute still owes
                // is a FIB write, not a missing route.
                self.session_loaded = true;
                self.after_gc(error.is_none().then_some(removed), unseen);
                match error {
                    Some(e) => Err(e),
                    None => {
                        info!(
                            gc_count = removed,
                            took_ms, "InitiationComplete: garbage-collected unseen advertisements"
                        );
                        Ok(())
                    }
                }
            }
            // `Ok` whatever a recompute did: a failed one is owed, and the
            // BMP station asks the mirror rather than this reply whether
            // the wipe left anything.
            WalkKind::PeerDown { peer_id, removed } => {
                info!(
                    ?peer_id,
                    prefix_count = removed,
                    took_ms,
                    "PeerDown: withdrew peer's advertisements"
                );
                Ok(())
            }
        };
        let _ = w.reply.send(outcome);
    }

    // --- Advertisement bookkeeping (slice 4) ---

    // Replacements and ledger restoration enter by the same admission rule.
    fn admit_advertisement(
        &mut self,
        prefix: IpPrefix,
        peer: PeerId,
        path: Option<u32>,
        mut nexthops: Vec<IpAddr>,
    ) -> Result<Nexthops, ProgrammerError> {
        if nexthops.len() > MAX_ECMP_PATHS {
            nexthops.sort_unstable();
            nexthops.dedup();
        }
        let slots = self.prefix_slots(&prefix);
        let record = self.lookup_mirror(&prefix);
        let new_prefix =
            record.is_none() && !self.undeleted[family_index(&prefix)].contains_key(&prefix);
        let paths = record.map_or(0, |r| r.advertisements.len());
        let previous = record.and_then(|r| r.advertisements.get(&(peer, path)));
        // Unchanged replay can reuse the exact allocation even if other
        // prefixes have evicted it from the sharing cache.
        let reuse = previous
            .filter(|a| a.nexthops.as_ref() == nexthops)
            .map(|a| Arc::clone(&a.nexthops));
        let new_advert = previous.is_none();
        let budget = &mut self.route_budgets[family_index(&prefix)];
        let admitted = if nexthops.is_empty() {
            Err("advertisement has no nexthops")
        } else if nexthops.len() > MAX_ECMP_PATHS {
            Err("advertisement exceeds the supported nexthop width")
        } else {
            budget.reserve(slots, new_prefix, new_advert.then_some(peer), paths)
        };
        if let Err(reason) = admitted {
            // A replacement confirms the key still exists, even if its new
            // value cannot be represented. Keep its last accepted value at GC.
            if let Some(a) = self
                .lookup_mirror_mut(&prefix)
                .and_then(|r| r.advertisements.get_mut(&(peer, path)))
            {
                let was_unseen = !a.seen_this_session;
                a.seen_this_session = true;
                self.note_unseen_cleared(peer, was_unseen);
            }
            if is_session_peer(peer) {
                // A seed is followed by a fresh stream without an intervening
                // Resync. Its first complete live pass can therefore recover it.
                if self.replay == ReplayState::Complete && !self.seeding {
                    self.recovery.request();
                }
                self.replay = if self.seeding {
                    ReplayState::Replaying
                } else {
                    ReplayState::Missed
                };
                if !self.recovery.incomplete.swap(true, Ordering::AcqRel) {
                    warn!(
                        reason,
                        "route admission limit reached; awaiting a complete feed replay"
                    );
                }
            } else {
                self.local_admission_incomplete = true;
            }
            if let Some(session) = &self.feed_session {
                session.set_admission_blocked(true);
            }
            return Err(ProgrammerError::Admission(reason));
        }
        Ok(reuse.unwrap_or_else(|| self.nexthop_lists.share(&nexthops)))
    }

    /// Insert or replace `advertisements[(peer_id, path_id)]` on
    /// `prefix`'s record after admission. Recompute is the caller's
    /// responsibility.
    fn upsert_advertisement(
        &mut self,
        peer_id: PeerId,
        prefix: IpPrefix,
        path_id: Option<u32>,
        nexthops: Nexthops,
        (local_pref, origin_asn): (Option<u32>, Option<u32>),
    ) {
        let key = (peer_id, path_id);
        let adv = Advertisement {
            nexthops,
            local_pref,
            origin_asn,
            seen_this_session: true,
        };
        let rec = self.upsert_empty_record(prefix);
        let prior = rec.advertisements.insert(key, adv);
        if prior.is_none() {
            self.index_new_advertisement(peer_id, &prefix);
        }
        self.note_unseen_cleared(peer_id, prior.is_some_and(|p| !p.seen_this_session));
    }

    /// Remove a single advertisement. Returns `true` when an entry
    /// existed. Clears the per-peer index if the peer has no more
    /// advertisements on this prefix. Recompute is the caller's
    /// responsibility.
    fn remove_advertisement(
        &mut self,
        peer_id: PeerId,
        prefix: &IpPrefix,
        path_id: Option<u32>,
    ) -> bool {
        let removed = match self.lookup_mirror_mut(prefix) {
            Some(rec) => rec.advertisements.remove(&(peer_id, path_id)),
            None => None,
        };
        let Some(removed) = removed else {
            return false;
        };
        self.route_budgets[family_index(prefix)].release(peer_id, 1);
        if Some(peer_id) != self.bgp_peer {
            self.maybe_clear_peer_index(peer_id, prefix);
        }
        self.note_unseen_cleared(peer_id, !removed.seen_this_session);
        true
    }

    /// Remove every advertisement on `prefix` that originated from
    /// `peer_id`. Returns the number removed. `routes_by_peer`
    /// cleanup is the caller's responsibility (a `PeerDown` takes an
    /// indexed peer's whole entry when its walk begins).
    fn drain_peer_advertisements(&mut self, peer_id: PeerId, prefix: &IpPrefix) -> usize {
        let (drained, unseen) = match self.lookup_mirror_mut(prefix) {
            Some(rec) => {
                let before = rec.advertisements.len();
                let mut unseen = 0usize;
                rec.advertisements.retain(|(p, _), a| {
                    let drop = *p == peer_id;
                    if drop && !a.seen_this_session {
                        unseen += 1;
                    }
                    !drop
                });
                (before - rec.advertisements.len(), unseen)
            }
            None => (0, 0),
        };
        self.route_budgets[family_index(prefix)].release(peer_id, drained);
        if unseen > 0 && is_session_peer(peer_id) {
            self.unseen_session = self.unseen_session.saturating_sub(unseen as u64);
            self.publish_unconfirmed();
        }
        drained
    }

    /// Seed and live inserts share this index. A replacement already
    /// owns its prefix, including on replay.
    fn index_new_advertisement(&mut self, peer: PeerId, prefix: &IpPrefix) {
        if Some(peer) != self.bgp_peer {
            self.routes_by_peer
                .entry(peer)
                .or_default()
                .insert(prefix_peer_key(prefix));
        }
    }

    /// Drop `prefix` from `routes_by_peer[peer_id]` when the peer has
    /// no remaining advertisements for it; also drops the per-peer
    /// entry when the peer's set is empty.
    fn maybe_clear_peer_index(&mut self, peer_id: PeerId, prefix: &IpPrefix) {
        let peer_still_has_prefix = self
            .lookup_mirror(prefix)
            .map(|r| r.advertisements.keys().any(|(p, _)| *p == peer_id))
            .unwrap_or(false);
        if peer_still_has_prefix {
            return;
        }
        self.remove_peer_key(peer_id, prefix_peer_key(prefix));
    }

    fn remove_peer_key(&mut self, peer_id: PeerId, key: (bool, [u8; 16], u8)) {
        if let Some(set) = self.routes_by_peer.get_mut(&peer_id) {
            set.remove(&key);
            if set.is_empty() {
                self.routes_by_peer.remove(&peer_id);
            } else if set.capacity() / 4 > set.len().max(8) {
                // Sparse peers must not keep every peer's historical peak.
                set.shrink_to(set.len() * 2);
            }
        }
    }

    /// Recompute the FIB entry for `prefix` from its current
    /// advertisements. Empty advertisements tear the prefix down.
    /// Otherwise the union of next-hops across all advertisements
    /// determines the new FibValue (single when one NH, ECMP when
    /// many); writes through to the BPF FIB map only when the
    /// installed NH set actually changes. Prior resources are
    /// reclaimed via the grace-deferred queue so concurrent XDP reads
    /// stay safe across the transition; full tear-downs free
    /// immediately because the BPF LPM entry is gone and no new
    /// lookup can land on the prior IDs.
    ///
    /// Success clears any GC debt on `prefix` — see
    /// [`Self::recompute_owed`]. That is wrapped around every exit
    /// rather than written at the one the GC takes, because the
    /// no-change shortcut is also a reconciliation: it can only fire
    /// when the mirror already holds the desired set, and the mirror
    /// commit and the sink announcement have no fallible call between
    /// them, so the second tier is current whenever it does.
    ///
    /// Failure owes it, whichever caller asked: no producer can retry by
    /// repeating what it did (see [`Self::recompute_owed`]).
    fn recompute_fib_entry(&mut self, prefix: IpPrefix) -> Result<(), ProgrammerError> {
        // No admission can intervene during a scalar recompute. Only a
        // missed replay needs to know whether we freed a prefix slot.
        let check_release = self.replay == ReplayState::Missed && self.holds_slot(&prefix);
        let outcome = self.recompute_fib_entry_inner(prefix);
        self.recompute_done(prefix, check_release, outcome)
    }

    /// Record repair debt and check for a released slot when a replay
    /// could recover a refused route. An admitted batch can defer the
    /// replay check until commit because every prefix already holds a slot.
    fn recompute_done(
        &mut self,
        prefix: IpPrefix,
        check_release: bool,
        outcome: Result<(), ProgrammerError>,
    ) -> Result<(), ProgrammerError> {
        if outcome.is_ok() {
            self.recompute_owed.remove(&prefix);
        } else {
            self.recompute_owed.insert(prefix);
        }
        if check_release && self.replay == ReplayState::Missed && !self.holds_slot(&prefix) {
            // A freed slot may admit what was refused, and only a replay
            // sends that again. This includes a GC retrying an undeleted
            // withdrawal, which removes no advertisement.
            self.recovery.request();
        }
        outcome
    }

    /// Whether `prefix` holds a slot in its family's FIB: it is in the
    /// mirror, or withdrawn while its kernel entry could not be deleted.
    fn holds_slot(&self, prefix: &IpPrefix) -> bool {
        self.lookup_mirror(prefix).is_some()
            || self.undeleted[family_index(prefix)].contains_key(prefix)
    }

    /// Slots held in `prefix`'s family: every kernel entry the programmer
    /// wrote is one of these (a slot is held from admission, before the
    /// write). A re-announced prefix whose delete is still owed counts
    /// twice until its write lands, which errs toward refusing.
    fn prefix_slots(&self, prefix: &IpPrefix) -> usize {
        let mirror = match prefix {
            IpPrefix::V4 { .. } => self.routes_v4.len(),
            IpPrefix::V6 { .. } => self.routes_v6.len(),
        };
        mirror + self.undeleted[family_index(prefix)].len()
    }

    fn recompute_fib_entry_inner(&mut self, prefix: IpPrefix) -> Result<(), ProgrammerError> {
        match self.recompute_prepare(prefix) {
            Prepared::Settled(outcome) => outcome,
            Prepared::Write(w) => {
                let wrote = self.write_fib_entry(&w.prefix, w.value);
                self.recompute_finish(w, wrote, Instant::now())
            }
        }
    }

    /// A recompute up to its FIB write (steps 1–4): the write it needs, or
    /// its outcome when it needs none (a teardown, an unchanged set, or a
    /// failed allocation). Nothing is committed to the mirror until
    /// [`Self::recompute_finish`], so callers can batch the writes of many
    /// prefixes between the two.
    fn recompute_prepare(&mut self, prefix: IpPrefix) -> Prepared {
        // 1. The desired sorted, deduplicated NH set and the origin AS:
        // the prefix's top local-pref tier, whole or narrowed to one path
        // by `ecmp-max-local-pref` ([`select_nexthops`]).
        // A single path is already canonical, even above the cap.
        // Only build a union for multiple advertisements or multiple
        // hops. Compare by value before acquiring an installed reference.
        let record = self.lookup_mirror(&prefix);
        let single = record.and_then(|r| r.advertisements.single_path());
        let (union, origin) = match (single, record) {
            (Some(a), _) => (Vec::new(), a.origin_asn),
            (_, Some(r)) => select_nexthops(&r.advertisements, self.ecmp_max_local_pref),
            _ => (Vec::new(), None),
        };
        let desired = single.map_or(union.as_slice(), |a| a.nexthops.as_ref());
        // Published whatever becomes of the FIB write below: it is a fact
        // about the routes, and an origin that changed with no nexthop
        // change still has to reach flow export.
        if let Some(table) = &self.asn_table {
            if desired.is_empty() {
                table.remove(prefix);
            } else {
                table.set(prefix, origin);
            }
        }

        // 2. Empty desired set: tear the prefix down.
        if desired.is_empty() {
            // Removal and withdrawal are one step — see
            // `withdraw_from_mirror`. In particular the `?` below can
            // no longer strand the second tier.
            //
            // What the kernel entry holds: the record's installed value,
            // or, retrying a delete that failed, the one kept for it. A
            // record beside an undeleted value is a re-announcement whose
            // write never landed (a landed write clears the undeleted
            // value), so the undeleted one is what is installed.
            let withdrawn = self.withdraw_from_mirror(&prefix);
            let installed = match (
                self.undeleted[family_index(&prefix)].remove(&prefix),
                withdrawn,
            ) {
                (Some(kept), _) => kept,
                (None, Some(rec)) => (rec.fib_value, rec.nexthop_ips),
                (None, None) => return Prepared::Settled(Ok(())),
            };
            if let Err(e) = self.delete_fib_entry(&prefix) {
                // Still installed, so still holding its slot, its debt
                // (the caller owes it) and the IDs it points at.
                self.undeleted[family_index(&prefix)].insert(prefix, installed);
                return Prepared::Settled(Err(e));
            }
            // Grace-deferred even though the LPM entry is gone: with
            // the destination cache, an in-flight invocation that
            // passed its generation check microseconds before the
            // delete's bump can still dereference the cached FibValue.
            // Freeing the IDs instantly would let `register` reuse the
            // slot for a different neighbor inside that window
            // (misroute); 100 ms of slot residency is the entire cost
            // of closing it, so the deferral is unconditional rather
            // than cache-gated — one lifecycle, strictly safer.
            let (fib_value, nexthop_ips) = installed;
            self.reclaim_prior(fib_value, nexthop_ips, Instant::now());
            // The only place a prefix leaves the mirror — `desired`
            // empty covers an explicit Withdraw, the last advertisement
            // going away, and PeerDown, because all three arrive here by
            // recomputing the union. `withdraw_from_mirror` has exactly
            // one caller (this one), which is what makes that claim
            // checkable rather than hopeful: a second removal path would
            // be a route the second tier keeps forwarding after this one
            // stopped.
            return Prepared::Settled(Ok(()));
        }

        // 3. No-change shortcut: identical NH set already installed.
        if record.is_some_and(|r| r.nexthop_ips.as_ref() == desired) {
            return Prepared::Settled(Ok(()));
        }
        let desired_nhs = match single {
            Some(a) => Arc::clone(&a.nexthops),
            None => self.nexthop_lists.share(&union),
        };

        // 4. Allocate the new FibValue. Only the registered prefix of
        // the immutable list needs unwinding on a partial failure.
        // The live batch path only needs one existing reference per
        // write. Do not allocate a temporary ID list for each of them.
        let new_fib_value = if let [ip] = desired_nhs.as_ref() {
            match self.register(*ip) {
                Ok(id) => FibValue::single(id),
                Err(e) => return Prepared::Settled(Err(e)),
            }
        } else {
            let mut nh_ids: Vec<NexthopId> = Vec::with_capacity(desired_nhs.len());
            for (i, &ip) in desired_nhs.iter().enumerate() {
                match self.register(ip) {
                    Ok(id) => nh_ids.push(id),
                    Err(e) => {
                        for &done in &desired_nhs[..i] {
                            let _ = self.unregister(done);
                        }
                        return Prepared::Settled(Err(e));
                    }
                }
            }
            // Mode 5 (5-tuple), the default from FIB_CONFIG.
            // Per-group override is a future refinement.
            let hash_mode = 5;
            match self.alloc_ecmp_group(&nh_ids, hash_mode) {
                Ok(id) => FibValue::ecmp(id),
                Err(e) => {
                    for ip in desired_nhs.iter() {
                        let _ = self.unregister(*ip);
                    }
                    return Prepared::Settled(Err(e));
                }
            }
        };
        Prepared::Write(FibWrite {
            prefix,
            value: new_fib_value,
            allocated_ips: desired_nhs,
        })
    }

    /// A recompute from its FIB write's outcome on (steps 5–6): unwind the
    /// allocation if `wrote` failed, else commit the mirror and tell the
    /// second tier.
    fn recompute_finish(
        &mut self,
        w: FibWrite,
        wrote: Result<(), ProgrammerError>,
        retired_at: Instant,
    ) -> Result<(), ProgrammerError> {
        let FibWrite {
            prefix,
            value: new_fib_value,
            allocated_ips,
        } = w;
        // 5. Unwind the new allocation if the write failed, so the error
        // path leaves no lingering refcounts.
        if let Err(e) = wrote {
            if new_fib_value.kind == FIB_KIND_ECMP {
                self.free_ecmp_group(new_fib_value.idx);
            }
            for ip in allocated_ips.iter() {
                let _ = self.unregister(*ip);
            }
            return Err(e);
        }

        // 6. Commit the swap in the mirror and reclaim prior
        // resources with the grace queue.
        // Both batch paths flush before a duplicate. Move the old list
        // out only on success.
        let rec = self
            .lookup_mirror_mut(&prefix)
            .expect("record present after upsert");
        let prior_fib = std::mem::replace(&mut rec.fib_value, new_fib_value);
        let prior_nh_ips = std::mem::replace(&mut rec.nexthop_ips, allocated_ips);
        self.reclaim_prior(prior_fib, prior_nh_ips, retired_at);
        // The write replaced an entry whose delete had failed: the IDs it
        // pinned are unreferenced now, and its slot is this record's.
        if let Some((fib_value, nexthop_ips)) =
            self.undeleted[family_index(&prefix)].remove(&prefix)
        {
            self.reclaim_prior(fib_value, nexthop_ips, retired_at);
        }
        // After the mirror commit, never before. The second tier is told
        // what this one *installed*, so the announcement has to follow
        // the write it describes — announcing the intent would republish
        // a set that a later failure in this function had abandoned, and
        // every `?` above returns before reaching here.
        if let Some(sink) = self.route_sink.as_deref() {
            if let Some(rec) = self.lookup_mirror(&prefix) {
                // Local-ARP /32s stay OFF the second tier. They
                // describe LOCAL delivery — hosts behind the switch0
                // bridges — which VPP deliberately does not do (no
                // VLAN subifs; this tier's FDB-pin owns that path).
                // Announcing them hands the sink routes whose nexthop
                // device is a bridge: permanently `unresolvable`,
                // which fails every readback verify — on exactly the
                // boxes that use `local-prefix`. The shadow has none,
                // so no shadow run could ever have caught it; found by
                // tracing the primary's config (2026-08-14) before the
                // second attach window rather than during it.
                //
                // Judged by what the route IS, not only by the peer
                // namespace it arrived under — see
                // [`is_local_delivery`] for the `fallback-default`
                // that shares the namespace and must reach the sink.
                //
                // Filtered here, at the single announce site, because
                // this is also the only writer of the feed's mirror
                // copy — so the resync diff inherits the same
                // exclusion and the two paths cannot disagree.
                let local_only = is_local_delivery(
                    &prefix,
                    rec.advertisements.keys().map(|(p, _)| *p),
                    &rec.nexthop_ips,
                );
                if local_only {
                    // A withdrawal, not silence. In the ordinary case
                    // (a record that was local-ARP from birth) this is
                    // a cheap no-op — the feed queues withdrawals for
                    // prefixes it never saw, by design. But a record
                    // whose BGP owners left while a local-ARP one
                    // remained has been ANNOUNCED before, and going
                    // quiet here would leave the second tier holding
                    // its last BGP-era state forever.
                    sink.route_withdrawn(prefix);
                } else {
                    sink.route_resolved(prefix, &rec.nexthop_ips);
                }
            }
        }
        Ok(())
    }

    /// Reclaim the prior FibValue and NH set after a FIB-entry
    /// in-place rewrite. Routes through the grace queue so
    /// concurrent XDP reads can finish dereferencing the old IDs.
    fn reclaim_prior(&mut self, prior_fib: FibValue, prior_nh_ips: Nexthops, retired_at: Instant) {
        let release_at = retired_at + DEFAULT_ROUTE_GRACE;
        if prior_fib.kind == FIB_KIND_ECMP {
            self.reclaim_queue.push_back(PendingReclaim {
                release_at,
                kind: ReclaimKind::Ecmp(prior_fib.idx),
            });
        }
        for &ip in prior_nh_ips.iter() {
            self.reclaim_queue.push_back(PendingReclaim {
                release_at,
                kind: ReclaimKind::Nexthop(ip),
            });
        }
    }

    // --- Mirror ops ---

    fn lookup_mirror(&self, prefix: &IpPrefix) -> Option<&RouteRecord> {
        match prefix {
            IpPrefix::V4 { addr, prefix_len } => self.routes_v4.get(&(*addr, *prefix_len)),
            IpPrefix::V6 { addr, prefix_len } => self.routes_v6.get(&(*addr, *prefix_len)),
        }
    }

    fn lookup_mirror_mut(&mut self, prefix: &IpPrefix) -> Option<&mut RouteRecord> {
        match prefix {
            IpPrefix::V4 { addr, prefix_len } => self.routes_v4.get_mut(&(*addr, *prefix_len)),
            IpPrefix::V6 { addr, prefix_len } => self.routes_v6.get_mut(&(*addr, *prefix_len)),
        }
    }

    /// Get-or-insert an empty record for `prefix`. The placeholder
    /// FibValue and `nexthop_ips` are populated by the subsequent
    /// `recompute_fib_entry`; nothing reads them between insertion
    /// and recompute.
    fn upsert_empty_record(&mut self, prefix: IpPrefix) -> &mut RouteRecord {
        match prefix {
            IpPrefix::V4 { addr, prefix_len } => self
                .routes_v4
                .entry((addr, prefix_len))
                .or_insert_with(|| RouteRecord {
                    advertisements: Advertisements::default(),
                    fib_value: FibValue::single(0),
                    nexthop_ips: Arc::default(),
                }),
            IpPrefix::V6 { addr, prefix_len } => self
                .routes_v6
                .entry((addr, prefix_len))
                .or_insert_with(|| RouteRecord {
                    advertisements: Advertisements::default(),
                    fib_value: FibValue::single(0),
                    nexthop_ips: Arc::default(),
                }),
        }
    }

    /// Drop `prefix` from the mirror AND tell the second tier, as one
    /// step. Nothing else may call [`Self::remove_mirror_direct`].
    ///
    /// The two used to be separate statements with a `?` between them
    /// — the LPM delete — and that gap was a real divergence: a failed
    /// `delete_fib_entry` returned before the notification, so the
    /// prefix left this tier's mirror while the second tier kept
    /// forwarding it, with no retry and nothing to notice (review
    /// finding). A withdrawal is not conditional on our own map write
    /// succeeding: the route is gone upstream either way, and the
    /// consumer's question is only "may I still forward this". Leaving
    /// the STEERED tier forwarding a withdrawn prefix because the
    /// FALLBACK tier's delete failed inverts which tier the failure
    /// hurts. The stuck LPM entry stays this tier's problem, and it
    /// already reports it.
    fn withdraw_from_mirror(&mut self, prefix: &IpPrefix) -> Option<RouteRecord> {
        let rec = self.remove_mirror_direct(prefix)?;
        if let Some(sink) = self.route_sink.as_deref() {
            sink.route_withdrawn(*prefix);
        }
        Some(rec)
    }

    fn remove_mirror_direct(&mut self, prefix: &IpPrefix) -> Option<RouteRecord> {
        let rec = match prefix {
            IpPrefix::V4 { addr, prefix_len } => self.routes_v4.remove(&(*addr, *prefix_len))?,
            IpPrefix::V6 { addr, prefix_len } => self.routes_v6.remove(&(*addr, *prefix_len))?,
        };
        // Clean the per-peer index for every peer that contributed to
        // this prefix. Dedup by peer with a BTreeSet so we touch each
        // peer's bucket once.
        let peers: BTreeSet<PeerId> = rec.advertisements.keys().map(|(p, _)| *p).collect();
        let key = prefix_peer_key(prefix);
        for peer in peers {
            self.remove_peer_key(peer, key);
        }
        Some(rec)
    }

    // --- FIB map ops ---

    // The three functions below are the ONLY places the FIB LPM tries
    // are mutated, which makes them the destination cache's generation
    // choke points: every successful insert/remove bumps the global
    // generation (invalidating all cached entries) BEFORE any caller
    // reclaims nexthop IDs. recompute_fib_entry's no-change shortcut
    // returns before reaching either, so no-op recomputes during BGP
    // churn don't flush the cache.

    fn write_fib_entry(
        &mut self,
        prefix: &IpPrefix,
        value: FibValue,
    ) -> Result<(), ProgrammerError> {
        let result = match prefix {
            IpPrefix::V4 { addr, prefix_len } => {
                let key = LpmKey::new(u32::from(*prefix_len), *addr);
                self.fib_v4
                    .insert(&key, value, 0)
                    .map_err(|e| ProgrammerError::MapWrite(format!("FIB_V4 insert: {e}")))
            }
            IpPrefix::V6 { addr, prefix_len } => {
                let key = LpmKey::new(u32::from(*prefix_len), *addr);
                self.fib_v6
                    .insert(&key, value, 0)
                    .map_err(|e| ProgrammerError::MapWrite(format!("FIB_V6 insert: {e}")))
            }
        };
        if result.is_ok() {
            self.bump_cache_generation();
        }
        result
    }

    /// Live runs are single-family and in frame order. A seed may mix
    /// families, so interleave the two sets of outcomes in seed order.
    /// In either case, invalidate the cache once if any write landed,
    /// before the caller can reclaim even the first entry's old IDs.
    fn write_fib_entries<'a>(
        &mut self,
        entries: impl ExactSizeIterator<Item = &'a FibWrite> + Clone,
    ) -> Vec<Result<(), ProgrammerError>> {
        let mut keys4 = Vec::new();
        let mut vals4 = Vec::new();
        let mut keys6 = Vec::new();
        let mut vals6 = Vec::new();
        for w in entries.clone() {
            match w.prefix {
                IpPrefix::V4 { addr, prefix_len } => {
                    if keys4.is_empty() {
                        keys4.reserve_exact(entries.len());
                        vals4.reserve_exact(entries.len());
                    }
                    keys4.push(LpmKey::new(prefix_len.into(), addr));
                    vals4.push(w.value);
                }
                IpPrefix::V6 { addr, prefix_len } => {
                    if keys6.is_empty() {
                        keys6.reserve_exact(entries.len());
                        vals6.reserve_exact(entries.len());
                    }
                    keys6.push(LpmKey::new(prefix_len.into(), addr));
                    vals6.push(w.value);
                }
            }
        }
        let wrote4 = insert_all(
            &mut self.fib_v4,
            &mut self.batched_fib_writes,
            &keys4,
            &vals4,
            "FIB_V4",
        );
        let wrote6 = insert_all(
            &mut self.fib_v6,
            &mut self.batched_fib_writes,
            &keys6,
            &vals6,
            "FIB_V6",
        );
        if wrote4.iter().chain(&wrote6).any(Result::is_ok) {
            self.bump_cache_generation();
        }
        if wrote6.is_empty() {
            return wrote4;
        }
        if wrote4.is_empty() {
            return wrote6;
        }
        let mut results = [wrote4.into_iter(), wrote6.into_iter()];
        entries
            .map(|w| {
                results[family_index(&w.prefix)]
                    .next()
                    .expect("one outcome per write")
            })
            .collect()
    }

    /// Remove `prefix` from the FIB trie.
    ///
    /// **ENOENT is success.** The goal of a delete is "no such entry",
    /// so reaching it by another route — a mirror and map that
    /// disagree, a removal from outside this process — is the outcome,
    /// not a fault. Reporting it as a map failure made that
    /// disagreement look like a broken map, and left the caller
    /// propagating an error over a prefix that was already gone. Same
    /// rule and reasoning as [`crate::steer`]'s `Removal::AlreadyAbsent`.
    /// ENOENT only: EPERM, EINVAL and the rest keep failing loudly,
    /// because they say nothing about whether the entry survived.
    ///
    /// **Known gap, deliberately not closed here.** A failure that is
    /// NOT ENOENT leaves a stale entry that nothing retries: the
    /// withdrawal branch removes the mirror record before this call (so
    /// the second tier hears the withdrawal even when our own map write
    /// fails — see `withdraw_from_mirror`), which leaves nothing to
    /// drive a repair, and this tier forwards a withdrawn prefix until
    /// the next full resync. A retry mechanism for it was written and
    /// removed: it needs state that survives the record, and every
    /// version of that state was itself a source of blackholes,
    /// misroutes and refcount leaks under reannouncement races — worse
    /// faults, and more reachable ones, than the condition it repaired.
    /// The residual is genuinely rare (on an LPM trie, a non-ENOENT
    /// delete failure means EPERM or a kernel fault, not load), it is
    /// logged by the caller, and a resync corrects it. Closing it wants
    /// a design that can be tested, which this harness cannot do: the
    /// only injectable delete failure is ENOENT.
    fn delete_fib_entry(&mut self, prefix: &IpPrefix) -> Result<(), ProgrammerError> {
        let raw = match prefix {
            IpPrefix::V4 { addr, prefix_len } => {
                let key = LpmKey::new(u32::from(*prefix_len), *addr);
                self.fib_v4.remove(&key).map_err(|e| ("FIB_V4", e))
            }
            IpPrefix::V6 { addr, prefix_len } => {
                let key = LpmKey::new(u32::from(*prefix_len), *addr);
                self.fib_v6.remove(&key).map_err(|e| ("FIB_V6", e))
            }
        };
        match raw {
            Ok(()) => {
                self.bump_cache_generation();
                Ok(())
            }
            Err((map, aya::maps::MapError::SyscallError(e)))
                if e.io_error.raw_os_error() == Some(libc::ENOENT) =>
            {
                // BUMPED HERE TOO, and not as bookkeeping: the caller
                // reclaims this prefix's nexthop and ECMP slots once
                // this returns Ok, and the grace queue that makes that
                // safe assumes a generation bump has invalidated every
                // cached `FibValue` first. Without one, a cache entry
                // stamped before the trie lost the prefix stays valid
                // indefinitely — 100 ms of grace buys nothing against a
                // cache that was never told — and packets dereference
                // freed or reused slots.
                self.bump_cache_generation();
                debug!(
                    ?prefix,
                    map, "FIB delete found no entry; the mirror and the map disagreed"
                );
                Ok(())
            }
            Err((map, e)) => Err(ProgrammerError::MapWrite(format!("{map} remove: {e}"))),
        }
    }

    // --- ECMP group ops ---

    fn alloc_ecmp_group(
        &mut self,
        nh_ids: &[NexthopId],
        hash_mode: u8,
    ) -> Result<EcmpGroupId, ProgrammerError> {
        if nh_ids.len() > MAX_ECMP_PATHS {
            return Err(ProgrammerError::EcmpGroupTooWide(nh_ids.len()));
        }
        let signature = Self::compute_signature(nh_ids, hash_mode);
        if let Some(existing) = self.ecmp_by_signature.get(&signature) {
            let id = *existing;
            if let Some(rec) = self.ecmp_by_id.get_mut(&id) {
                rec.refcount += 1;
            }
            return Ok(id);
        }
        // Allocate a fresh group ID.
        let id = match self.free_ecmp_ids.pop() {
            Some(id) => id,
            None => {
                if self.next_ecmp_id >= ECMP_GROUPS_CAP {
                    return Err(ProgrammerError::EcmpGroupsFull(ECMP_GROUPS_CAP));
                }
                let id = self.next_ecmp_id;
                self.next_ecmp_id += 1;
                id
            }
        };
        // Write into the BPF map.
        let mut nh_idx = [ECMP_NH_UNUSED; MAX_ECMP_PATHS];
        for (i, nh_id) in signature.nh_ids_sorted.iter().enumerate() {
            nh_idx[i] = *nh_id;
        }
        let group = EcmpGroup {
            hash_mode,
            nh_count: signature.nh_ids_sorted.len() as u8,
            _pad: [0; 2],
            nh_idx,
        };
        if let Err(e) = self.ecmp_groups.set(id, group, 0) {
            // Return ID to free-list and surface the error.
            self.free_ecmp_ids.push(id);
            return Err(ProgrammerError::MapWrite(format!(
                "ECMP_GROUPS set id={id}: {e}"
            )));
        }
        // Record in mirror.
        self.ecmp_by_signature.insert(signature.clone(), id);
        self.ecmp_by_id.insert(
            id,
            EcmpRecord {
                refcount: 1,
                nh_ids_sorted: signature.nh_ids_sorted,
                hash_mode,
            },
        );
        Ok(id)
    }

    fn free_ecmp_group(&mut self, id: EcmpGroupId) {
        let rec = match self.ecmp_by_id.get_mut(&id) {
            Some(r) => r,
            None => return,
        };
        rec.refcount = rec.refcount.saturating_sub(1);
        if rec.refcount > 0 {
            return;
        }
        // Fully freed, remove from mirror, push ID to free-list,
        // tombstone the BPF slot.
        let signature = EcmpSignature {
            nh_ids_sorted: rec.nh_ids_sorted.clone(),
            hash_mode: rec.hash_mode,
        };
        self.ecmp_by_signature.remove(&signature);
        self.ecmp_by_id.remove(&id);
        self.free_ecmp_ids.push(id);
        let tombstone = EcmpGroup {
            hash_mode: 0,
            nh_count: 0,
            _pad: [0; 2],
            nh_idx: [ECMP_NH_UNUSED; MAX_ECMP_PATHS],
        };
        if let Err(e) = self.ecmp_groups.set(id, tombstone, 0) {
            warn!(id, error = %e, "ECMP_GROUPS tombstone write failed");
        }
    }

    fn compute_signature(nh_ids: &[NexthopId], hash_mode: u8) -> EcmpSignature {
        let mut sorted = nh_ids.to_vec();
        sorted.sort_unstable();
        EcmpSignature {
            nh_ids_sorted: sorted,
            hash_mode,
        }
    }

    // --- Reclaim queue drain (grace-period release) ---

    fn drain_reclaim_queue(&mut self) {
        // While a generation publish is wedged, cached entries stamped
        // with the last published generation are still being honored by
        // the BPF side; releasing the slots they point at would be a
        // use-after-reclaim. Hold everything until a publish succeeds.
        if self.cache_publish_wedged && self.cache_enabled {
            return;
        }
        let now = Instant::now();
        while let Some(entry) = self.reclaim_queue.front() {
            if entry.release_at > now {
                break;
            }
            let entry = self.reclaim_queue.pop_front().unwrap();
            match entry.kind {
                ReclaimKind::Nexthop(ip) => {
                    let _ = self.unregister(ip);
                }
                ReclaimKind::Ecmp(id) => {
                    self.free_ecmp_group(id);
                }
            }
        }
    }
}

/// Insert `keys[i] → values[i]` into `trie` for every `i`, in order, as
/// few syscalls as the kernel allows: one batch, while `*batched` holds,
/// and one entry at a time after the kernel refuses a batch outright. One
/// outcome per key. An entry a batch stops at is written alone, which
/// gives it its own outcome and tells a bad entry from a kernel without
/// batches.
fn insert_all<K: aya::Pod>(
    trie: &mut LpmTrie<MapData, K, FibValue>,
    batched: &mut bool,
    keys: &[LpmKey<K>],
    values: &[FibValue],
    map: &'static str,
) -> Vec<Result<(), ProgrammerError>> {
    use std::os::fd::AsFd;
    let single = |trie: &mut LpmTrie<MapData, K, FibValue>, i: usize| {
        trie.insert(&keys[i], values[i], 0)
            .map_err(|e| ProgrammerError::MapWrite(format!("{map} insert: {e}")))
    };
    let mut out = Vec::with_capacity(keys.len());
    let mut i = 0;
    while i < keys.len() {
        if !*batched {
            out.extend((i..keys.len()).map(|j| single(trie, j)));
            break;
        }
        let fd = trie.map().fd().as_fd();
        match crate::fib::map_batch::update(fd, &keys[i..], &values[i..]) {
            Ok(()) => {
                out.extend((i..keys.len()).map(|_| Ok(())));
                break;
            }
            Err((n, e)) => {
                out.extend((0..n).map(|_| Ok(())));
                i += n;
                let alone = single(trie, i);
                if n == 0 && alone.is_ok() && crate::fib::map_batch::maybe_unsupported(&e) {
                    *batched = false;
                    info!(
                        map,
                        error = %e,
                        "the kernel refuses batched FIB writes; writing one entry per syscall"
                    );
                }
                out.push(alone);
                i += 1;
            }
        }
    }
    out
}

/// Encode an `IpPrefix` to the `(is_v4, addr-padded-to-16, plen)`
/// shape used by `routes_by_peer`. The 16-byte addr buffer holds the
/// 4-byte v4 address in the low octets (high 12 are zero) so both
/// families share the same `HashSet` key type.
fn prefix_peer_key(prefix: &IpPrefix) -> (bool, [u8; 16], u8) {
    match prefix {
        IpPrefix::V4 { addr, prefix_len } => {
            let mut padded = [0u8; 16];
            padded[..4].copy_from_slice(addr);
            (true, padded, *prefix_len)
        }
        IpPrefix::V6 { addr, prefix_len } => (false, *addr, *prefix_len),
    }
}

/// The `IpPrefix` a [`prefix_peer_key`] was made from.
fn peer_key_prefix((is_v4, addr, prefix_len): (bool, [u8; 16], u8)) -> IpPrefix {
    if is_v4 {
        let mut a = [0u8; 4];
        a.copy_from_slice(&addr[..4]);
        IpPrefix::V4 {
            addr: a,
            prefix_len,
        }
    } else {
        IpPrefix::V6 { addr, prefix_len }
    }
}

#[cfg(test)]
mod live_writes;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const HOST: IpPrefix = IpPrefix::V4 {
        addr: [192, 0, 2, 50],
        prefix_len: 32,
    };
    const DEFAULT: IpPrefix = IpPrefix::V4 {
        addr: [0, 0, 0, 0],
        prefix_len: 0,
    };

    fn v4(a: [u8; 4]) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(a))
    }

    /// Advertisements keyed as the mirror keys them: `(peer, path id,
    /// nexthop last octet, local-pref, origin)`.
    fn advs(list: &[(u32, u32, u8, u32, Option<u32>)]) -> Advertisements {
        let mut ads = Advertisements::default();
        for &(peer, path, nh, lp, origin_asn) in list {
            ads.insert(
                (PeerId(u64::from(peer)), Some(path)),
                Advertisement {
                    nexthops: Arc::from([v4([192, 0, 2, nh])]),
                    local_pref: Some(lp),
                    origin_asn,
                    seen_this_session: true,
                },
            );
        }
        ads
    }

    /// The reference shape: transits at 100, exchange members at 150.
    const TRANSITS: [(u32, u32, u8, u32, Option<u32>); 2] =
        [(1, 1, 20, 100, Some(64510)), (1, 2, 21, 100, Some(64511))];

    #[test]
    fn without_a_cap_every_tier_forms_ecmp() {
        let mut list = TRANSITS.to_vec();
        list.extend([(1, 3, 12, 150, None), (1, 4, 11, 150, Some(64500))]);
        assert_eq!(
            select_nexthops(&advs(&list), None),
            (vec![v4([192, 0, 2, 11]), v4([192, 0, 2, 12])], Some(64500)),
            "the top tier whole, as before the directive"
        );
        assert_eq!(
            select_nexthops(&advs(&TRANSITS), None),
            (vec![v4([192, 0, 2, 20]), v4([192, 0, 2, 21])], Some(64510))
        );
    }

    #[test]
    fn at_or_below_the_cap_the_tier_forms_ecmp() {
        for cap in [100, 140, u32::MAX] {
            assert_eq!(
                select_nexthops(&advs(&TRANSITS), Some(cap)).0,
                vec![v4([192, 0, 2, 20]), v4([192, 0, 2, 21])],
                "cap {cap}"
            );
        }
    }

    #[test]
    fn above_the_cap_the_lowest_address_is_the_one_path() {
        let mut list = TRANSITS.to_vec();
        // Two exchange members tie at 150; the lower address is on the
        // higher (peer, path) key, so this tells the two rules apart.
        list.extend([(1, 3, 12, 150, Some(64502)), (1, 9, 11, 150, Some(64501))]);
        assert_eq!(
            select_nexthops(&advs(&list), Some(100)),
            (vec![v4([192, 0, 2, 11])], Some(64501)),
            "the lowest address, with its own origin"
        );
        // A cap just under the top tier still single-paths it.
        assert_eq!(select_nexthops(&advs(&list), Some(149)).0.len(), 1);
        // A cap at the top tier lets it form ECMP.
        assert_eq!(select_nexthops(&advs(&list), Some(150)).0.len(), 2);
    }

    #[test]
    fn the_choice_holds_while_unrelated_advertisements_change() {
        let base = [(1, 3, 12, 150, None), (1, 4, 11, 150, None)];
        let chosen = vec![v4([192, 0, 2, 11])];
        let mut list = base.to_vec();
        assert_eq!(select_nexthops(&advs(&list), Some(100)).0, chosen);
        // Lower-tier churn, a higher address joining the tier, and the
        // sender renumbering its path ids leave it where it is.
        list.extend(TRANSITS);
        list.push((1, 5, 30, 120, None));
        list.push((1, 6, 13, 150, None));
        assert_eq!(select_nexthops(&advs(&list), Some(100)).0, chosen);
        let renumbered: Vec<_> = list
            .iter()
            .map(|&(peer, path, nh, lp, o)| (peer, 100 - path, nh, lp, o))
            .collect();
        assert_eq!(select_nexthops(&advs(&renumbered), Some(100)).0, chosen);
    }

    #[test]
    fn withdrawing_the_chosen_path_promotes_within_the_tier_then_below() {
        let mut list = TRANSITS.to_vec();
        list.extend([(1, 3, 12, 150, None), (1, 4, 11, 150, None)]);
        list.retain(|a| a.2 != 11);
        assert_eq!(
            select_nexthops(&advs(&list), Some(100)).0,
            vec![v4([192, 0, 2, 12])],
            "the tier's next-lowest address"
        );
        list.retain(|a| a.2 != 12);
        assert_eq!(
            select_nexthops(&advs(&list), Some(100)).0,
            vec![v4([192, 0, 2, 20]), v4([192, 0, 2, 21])],
            "the transit tier, at the cap, as an ECMP group"
        );
        list.clear();
        assert_eq!(select_nexthops(&advs(&list), Some(100)), (Vec::new(), None));
    }

    #[test]
    fn an_absent_local_pref_counts_as_100_against_the_cap() {
        let mut a = advs(&[(1, 1, 20, 100, None), (1, 2, 21, 100, None)]);
        for (_, adv) in a.iter_mut() {
            adv.local_pref = None;
        }
        assert_eq!(select_nexthops(&a, Some(100)).0.len(), 2);
        assert_eq!(select_nexthops(&a, Some(99)).0, vec![v4([192, 0, 2, 20])]);
    }

    #[test]
    fn a_local_prefix_host_route_is_local_delivery() {
        let local = [PeerId::local_arp(33)];
        assert!(is_local_delivery(
            &HOST,
            local.into_iter(),
            &[v4([192, 0, 2, 50])]
        ));
        let host6 = IpPrefix::V6 {
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5).octets(),
            prefix_len: 128,
        };
        assert!(is_local_delivery(
            &host6,
            local.into_iter(),
            &[IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 5))]
        ));
    }

    #[test]
    fn the_fallback_default_is_not_local_delivery() {
        assert!(!is_local_delivery(
            &DEFAULT,
            [PeerId::local_arp(33)].into_iter(),
            &[v4([198, 51, 100, 1])]
        ));
        // Nor is any local-ARP route through a nexthop other than itself.
        assert!(!is_local_delivery(
            &HOST,
            [PeerId::local_arp(33)].into_iter(),
            &[v4([198, 51, 100, 1])]
        ));
    }

    #[test]
    fn a_route_source_advertisement_is_never_local_delivery() {
        assert!(!is_local_delivery(
            &HOST,
            [PeerId(0x2222)].into_iter(),
            &[v4([192, 0, 2, 50])]
        ));
        assert!(!is_local_delivery(
            &HOST,
            [PeerId::local_arp(33), PeerId(0x2222)].into_iter(),
            &[v4([192, 0, 2, 50])]
        ));
        assert!(!is_local_delivery(&HOST, std::iter::empty(), &[]));
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;

    const PEER: PeerId = PeerId(1);

    fn withdrawal(i: usize) -> RouteEvent {
        RouteEvent::Del {
            peer_id: PEER,
            prefix: IpPrefix::V4 {
                addr: [192, 0, 2, 0],
                prefix_len: 24,
            },
            path_id: Some(i as u32),
        }
    }

    #[tokio::test]
    async fn one_outcome_per_change_even_after_failures() {
        let (reply, rx) = oneshot::channel();
        let batch = RouteBatch {
            events: (0..4).map(withdrawal).collect(),
            reply,
        };
        batch.apply(|event| match event {
            RouteEvent::Del {
                path_id: Some(0), ..
            } => Err(ProgrammerError::Admission("full")),
            RouteEvent::Del {
                path_id: Some(2), ..
            } => Err(ProgrammerError::MapWrite("failed".into())),
            _ => Ok(()),
        });
        assert!(matches!(
            rx.await.unwrap().as_slice(),
            [
                Err(ProgrammerError::Admission(_)),
                Ok(()),
                Err(ProgrammerError::MapWrite(_)),
                Ok(())
            ]
        ));
    }

    #[tokio::test]
    async fn a_cancelled_update_leaves_at_most_one_chunk_before_resync() {
        let (prog, HeldCommands(mut rx)) = held_handle();
        let owed = AtomicBool::new(false);
        prog.apply_update(std::iter::empty(), &owed, PEER).await;
        assert!(!owed.load(Ordering::Acquire));
        let mut update =
            Box::pin(prog.apply_update((0..3 * UPDATE_BATCH).map(withdrawal), &owed, PEER));
        assert!(futures::poll!(&mut update).is_pending());
        assert!(owed.load(Ordering::Acquire));
        let Command::ApplyRouteBatch(first) = rx.try_recv().unwrap() else {
            panic!("expected a batch");
        };
        assert_eq!(first.events.len(), UPDATE_BATCH);
        assert!(futures::poll!(&mut update).is_pending());
        assert!(rx.is_empty(), "must wait for the first reply");
        drop(update);
        prog.queue_route_event(RouteEvent::Resync).await.unwrap();
        first.apply(|_| Ok(()));
        assert!(matches!(
            rx.try_recv().unwrap(),
            Command::ApplyRouteEvent {
                event: RouteEvent::Resync,
                ..
            }
        ));
    }

    /// Time the actual command and reply paths on a single Tokio thread,
    /// with no parser, map writes or mirror. Assert counts, never timing.
    #[tokio::test]
    #[ignore = "measurement: run with --ignored --nocapture"]
    async fn measure_replay_coordination() {
        const ROUTES: usize = 65_536;
        async fn run(width: usize, batched: bool) -> Duration {
            let (prog, HeldCommands(mut rx)) = held_handle();
            let actor = tokio::spawn(async move {
                let (mut commands, mut routes) = (0, 0);
                let mut consume = |event| {
                    std::hint::black_box(event);
                    routes += 1;
                    Ok(())
                };
                while let Some(cmd) = rx.recv().await {
                    commands += 1;
                    match cmd {
                        Command::ApplyRouteEvent { event, reply } => {
                            reply.send(consume(event)).unwrap()
                        }
                        Command::ApplyRouteBatch(batch) => batch.apply(&mut consume),
                        _ => unreachable!(),
                    }
                }
                (commands, routes)
            });
            let owed = AtomicBool::new(false);
            let started = Instant::now();
            for _ in 0..ROUTES / width {
                let changes = (0..width).map(withdrawal);
                if batched {
                    prog.apply_update(changes, &owed, PEER).await;
                } else {
                    for event in changes {
                        owed.store(true, Ordering::Release);
                        prog.apply_route_event(event).await.unwrap();
                    }
                }
            }
            let took = started.elapsed();
            drop(prog);
            let expected = if batched {
                ROUTES / width * width.div_ceil(UPDATE_BATCH)
            } else {
                ROUTES
            };
            assert_eq!(actor.await.unwrap(), (expected, ROUTES));
            took
        }
        for width in [1, 2, 8, 64, 128] {
            let mut times = [Vec::new(), Vec::new()];
            for i in 0..5 {
                for mode in [i % 2, 1 - i % 2] {
                    times[mode].push(run(width, mode == 1).await);
                }
            }
            for t in &mut times {
                t.sort_unstable();
            }
            eprintln!(
                "{ROUTES} withdrawals, {width}/UPDATE, median of 5: single {:?}, batched {:?}",
                times[0][2], times[1][2]
            );
        }
    }
}
