//! The route feed: what the fast-path tier resolved, held for this one.
//!
//! One structure sits between the two tiers, written by the
//! FibProgrammer's tokio task through [`ResolvedRouteSink`] and read by
//! the supervision thread through [`crate::engine::RouteSource`]. It
//! answers both of the engine's questions from the same state:
//!
//! - **"What is the whole table?"** — a resync walk, on first attach and
//!   after every VPP restart.
//! - **"What changed since I last asked?"** — the steady-state delta,
//!   which before this had no entry point at all: the engine's pending
//!   map was written only by resync, so a route learned after convergence
//!   reached the eBPF tier and stopped there.
//!
//! ## Why deltas are a map and not a queue
//!
//! [`Inner::pending`] is keyed by prefix, so churn on one prefix collapses
//! to one entry and the structure is bounded by **table size, not event
//! rate**. A queue is the tempting shape and it fails exactly when it
//! matters: under a peering flap it grows without bound, and the usual
//! answer — drop the overflow and schedule a full resync — turns a flap
//! into a resync loop that never converges, while the tier that is
//! actually carrying traffic waits.
//!
//! `Option<SetId>` rather than two sets (changed + withdrawn), because
//! two sets can hold the same prefix and then the answer depends on which
//! one is read first. `None` is a withdrawal, and an insert overwrites,
//! so last-write-wins is the structure's behaviour rather than a rule
//! written next to it.
//!
//! ## Why nexthop sets are interned
//!
//! At the full table this holds ~1.05M prefixes. Storing a `Vec<IpAddr>`
//! per prefix is a million small heap allocations and ~100 MB; storing a
//! `u32` index into a table of distinct sets is ~40 MB and no per-route
//! allocation. The table is small because the number of distinct nexthop
//! sets is a property of the topology rather than of the table: the
//! 2026-08-02 histogram of the live table found **129 nexthops across two
//! egress devices** and zero ECMP groups.
//!
//! IDs are append-only. Both indexes, any outstanding deltas and any
//! walk in progress share one immutable slice per set. Even sets no
//! longer named by a route stay interned until disconnect or drop, so
//! [`RouteFeed::stats`] reports the number of distinct sets seen over
//! the feed's lifetime.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::Bound::{self, Excluded, Included, Unbounded};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};

use packetframe_common::fib::{IpPrefix, ResolvedRouteSink};

use crate::engine::{RouteSource, SharedChanges, SourceChanges};
use crate::sink::PrefixKey;

/// Index into [`Inner::sets`].
type SetId = u32;

/// A neighbour change as the feed stores it, before device names are
/// resolved: the nexthop, and its (MAC, kernel ifindex) or `None`.
type RawNeighChange = (IpAddr, Option<([u8; 6], u32)>);

/// How many prefixes one lock acquisition copies out during a full-table
/// walk.
///
/// The walk cannot hold the lock throughout: the writer is the
/// FibProgrammer's task, i.e. the control plane of the tier carrying
/// production traffic, and a full-table copy takes long enough to be a
/// visible stall in BGP convergence. Chunking bounds what a writer can
/// ever wait for to one chunk's copy.
///
/// The cost of chunking is that the walk is not a coherent snapshot — a
/// prefix can change after its chunk was copied. That is already the
/// engine's normal condition (resync queues into the same prefix-keyed
/// pending map that live deltas write, so the newer intent wins), which
/// is what makes chunking free here rather than a correctness trade.
const WALK_CHUNK: usize = 8192;

/// A requeue also inserts into a B-tree, so give it a smaller slice.
/// Bound keys *examined*, even if only the very last route matches.
const REQUEUE_CHUNK: usize = 1024;

/// Observable size of the feed, for health and metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeedStats {
    pub routes: u64,
    /// Deltas the engine has not drained yet. Steady state is ~0; a
    /// sustained non-zero means the engine is not keeping up with the
    /// route source, which is a different fault from VPP being slow.
    /// A conservative upper bound during a synchronous requeue.
    pub pending: u64,
    pub neighbours: u64,
    /// Neighbour changes the engine has not drained yet.
    pub pending_neighbours: u64,
    /// Distinct nexthop sets interned. Expected to sit near the
    /// topology's shape (129 nexthops / 2 devices as measured); an
    /// order-of-magnitude departure means the assumption behind
    /// never-evicting has stopped holding.
    pub nexthop_sets: u64,
}

#[derive(Default)]
struct Inner {
    /// Mutations ever applied, monotonic. The adopted-resync gate's
    /// quiescence signal: net table size hides churn (adds balanced by
    /// withdrawals read as zero growth) and reads a shrinking source as
    /// quiet, and both of those mid-reload would release a diff against
    /// an incomplete mirror (review finding). Every mutator bumps this.
    seq: u64,
    /// The authoritative mirror: every prefix the other tier resolved.
    routes: BTreeMap<PrefixKey, SetId>,
    /// Interned nexthop sets, indexed by [`SetId`]. Append-only.
    sets: Vec<Arc<[IpAddr]>>,
    /// Reverse index for interning. Keyed by the set itself, which is
    /// already sorted and deduplicated by the programmer — so equal sets
    /// are equal slices and no canonicalisation is needed here.
    set_ids: HashMap<Arc<[IpAddr]>, SetId>,
    /// Prefix → new state, or `None` for withdrawn. See the module docs.
    /// Separate trees in key order (IPv4 then IPv6) so even an uncapped
    /// family backlog query never needs to walk the tree under the lock.
    pending: [BTreeMap<PrefixKey, Option<SetId>>; 2],
    /// Synchronous topology walks still discovering route work.
    requeues: usize,
    /// Nexthop → (MAC, kernel egress ifindex). Names are resolved on the
    /// read path, not here: `if_indextoname` is a socket-and-ioctl on
    /// glibc, and this runs on the other tier's task.
    neighbours: HashMap<IpAddr, ([u8; 6], u32)>,
    /// Neighbour → new state, or `None` for lost. Same shape and the same
    /// reason as `pending`.
    ///
    /// Carried as deltas rather than re-walked, because the alternative
    /// is a full neighbour refresh on every tick that has route changes —
    /// ~129 entries and an `if_indextoname` each, repeatedly, to discover
    /// that nothing moved. And it cannot simply be skipped: a route delta
    /// naming a nexthop the engine's map has never seen classifies
    /// **unresolvable**, so without this a genuinely new nexthop would
    /// black-hole its routes until the next full resync.
    neigh_pending: HashMap<IpAddr, Option<([u8; 6], u32)>>,
    /// Set by [`RouteFeed::disconnect`]: the consumer is gone for the
    /// life of the process, so the writer's calls become no-ops.
    disconnected: bool,
}

impl Inner {
    fn pending_for(&mut self, key: PrefixKey) -> &mut BTreeMap<PrefixKey, Option<SetId>> {
        &mut self.pending[usize::from(key >= PrefixKey::FIRST_V6)]
    }

    fn route_backlog(&self, family: Option<bool>) -> u64 {
        // The supervisor only sees the final counts: it calls requeue
        // synchronously. A concurrent observer must not mistake a partly
        // scanned table for convergence. Until the last slice commits,
        // allow for every mirrored route, in either family.
        let queued = match family {
            Some(v6) => self.pending[usize::from(v6)].len(),
            None => self.pending[0].len() + self.pending[1].len(),
        };
        let unknown = if self.requeues > 0 {
            self.routes.len()
        } else {
            0
        };
        (queued + unknown) as u64
    }

    fn intern(&mut self, nexthops: &[IpAddr]) -> SetId {
        if let Some(id) = self.set_ids.get(nexthops) {
            return *id;
        }
        let id = self.sets.len() as SetId;
        let set: Arc<[IpAddr]> = nexthops.into();
        self.sets.push(Arc::clone(&set));
        self.set_ids.insert(set, id);
        id
    }
}

/// Shared between the two tiers. Cheap to clone the `Arc`; the lock is
/// held only for map operations and bounded copies.
#[derive(Default)]
pub struct RouteFeed {
    inner: Mutex<Inner>,
    /// A contended writer holds this while waiting for `inner`. Once it
    /// holds the turn, the next slice must let it through.
    /// When both are needed, always take this lock first.
    turn: Mutex<()>,
}

impl RouteFeed {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn stats(&self) -> FeedStats {
        let g = self.lock();
        FeedStats {
            routes: g.routes.len() as u64,
            pending: g.route_backlog(None),
            neighbours: g.neighbours.len() as u64,
            pending_neighbours: g.neigh_pending.len() as u64,
            nexthop_sets: g.sets.len() as u64,
        }
    }

    /// Stop mirroring, for good, and free what the mirror holds.
    ///
    /// For the loader's degrade path: vpp-offload failed to come up, the
    /// fast-path it shares this feed with keeps running, and nothing will
    /// ever drain the feed again in this process. Left connected, the
    /// fast-path's programmer would go on maintaining a second copy of
    /// the whole table — `routes` plus an undrained `pending` of the same
    /// size, ~1.05M prefixes each at full scale — for a consumer that
    /// cannot return until a restart. One-way: there is no reconnect,
    /// because a feed that missed deltas cannot be trusted as a mirror.
    pub fn disconnect(&self) {
        // Detach under the lock, free the trees after releasing it.
        let old = std::mem::replace(
            &mut *self.lock(),
            Inner {
                disconnected: true,
                ..Inner::default()
            },
        );
        drop(old);
    }

    fn return_changes(&self, changes: SourceChanges<impl AsRef<[IpAddr]>>) {
        let mut g = self.lock();
        if g.disconnected {
            return;
        }
        for (nh, state) in changes.neighbours {
            if g.neigh_pending.contains_key(&nh) {
                continue;
            }
            // Re-derived from the mirror rather than by converting the
            // device NAME in the batch back to an ifindex. The mirror is
            // authoritative and current, so a neighbour that moved links
            // while the batch was out comes back pointing where it is
            // now; one the mirror no longer holds comes back as a loss,
            // which is the honest delta and a no-op in the engine for a
            // nexthop it never managed to program.
            let raw = match state {
                Some(_) => g.neighbours.get(&nh).copied(),
                None => None,
            };
            g.neigh_pending.insert(nh, raw);
        }
        for (prefix, nhs) in changes.routes {
            let key = PrefixKey::from(prefix);
            if g.pending_for(key).contains_key(&key) {
                continue;
            }
            let id = nhs.map(|v| g.intern(v.as_ref()));
            g.pending_for(key).insert(key, id);
        }
    }

    /// A mutex need not be fair. Without this handoff a scan can win
    /// the race to reacquire it for slice after slice. An uncontended
    /// writer still takes just one lock.
    fn writer_lock(&self) -> MutexGuard<'_, Inner> {
        match self.inner.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            Err(TryLockError::WouldBlock) => self.slice_lock(),
        }
    }

    // Hold the turn only until we acquire the data lock. A writer can
    // then claim the next turn while this slice is still running.
    fn slice_lock(&self) -> MutexGuard<'_, Inner> {
        let _turn = self.turn.lock().unwrap_or_else(|e| e.into_inner());
        self.lock()
    }

    /// Critical sections have no user callbacks or fallible I/O.
    /// Recover a poisoned lock so a bug in this feed cannot take down
    /// the other tier's control plane.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// A requeue finishes before returning to the supervisor. Only the
/// writer lock is yielded, never the engine's turn. Bound the walk by
/// its initial last key so a growing table cannot extend it indefinitely.
struct Requeue<'a> {
    feed: &'a RouteFeed,
    last: PrefixKey,
    set_count: usize,
    chunk: Vec<(PrefixKey, SetId)>,
}

impl<'a> Requeue<'a> {
    fn begin(feed: &'a RouteFeed) -> Option<Self> {
        let mut g = feed.lock();
        let last = *g.routes.last_key_value()?.0;
        g.requeues += 1;
        Some(Self {
            feed,
            last,
            set_count: g.sets.len(),
            chunk: Vec::new(),
        })
    }

    fn range(
        &mut self,
        mut lower: Bound<PrefixKey>,
        last: PrefixKey,
        keep: impl Fn(PrefixKey, SetId) -> bool,
    ) {
        // Reuse the scratch space across subnet ranges.
        let chunk = &mut self.chunk;
        chunk.clear();
        chunk.reserve(REQUEUE_CHUNK);
        loop {
            let seq = {
                let g = self.feed.slice_lock();
                chunk.extend(
                    g.routes
                        .range((lower, Included(last)))
                        .take(REQUEUE_CHUNK)
                        .map(|(&key, &id)| (key, id)),
                );
                g.seq
            };
            let Some(&(cursor, _)) = chunk.last() else {
                return;
            };
            let done = chunk.len() < REQUEUE_CHUNK || cursor == last;
            lower = Excluded(cursor);

            // Run even the engine's pending-map lookup outside the lock.
            chunk.retain(|&(key, id)| keep(key, id));
            if !chunk.is_empty() {
                let mut g = self.feed.slice_lock();
                if g.disconnected {
                    return;
                }
                for (key, id) in chunk.drain(..) {
                    // New writes on either side of the cursor queue their
                    // own deltas. If a copied route changed, never revive
                    // it, even if its newer delta has already been taken.
                    if g.seq != seq && g.routes.get(&key) != Some(&id) {
                        continue;
                    }
                    g.pending_for(key).entry(key).or_insert(Some(id));
                }
            }
            if done {
                return;
            }
        }
    }
}

impl Drop for Requeue<'_> {
    fn drop(&mut self) {
        let mut g = self.feed.lock();
        if !g.disconnected {
            g.requeues -= 1;
        }
    }
}

impl ResolvedRouteSink for RouteFeed {
    fn route_resolved(&self, prefix: IpPrefix, nexthops: &[IpAddr]) {
        let mut g = self.writer_lock();
        if g.disconnected {
            return;
        }
        g.seq += 1;
        let id = g.intern(nexthops);
        let key = PrefixKey::from(prefix);
        g.routes.insert(key, id);
        g.pending_for(key).insert(key, Some(id));
    }

    fn route_withdrawn(&self, prefix: IpPrefix) {
        let mut g = self.writer_lock();
        if g.disconnected {
            return;
        }
        g.seq += 1;
        let key = PrefixKey::from(prefix);
        g.routes.remove(&key);
        // Queued even when the mirror held nothing. A withdrawal for a
        // prefix this feed never saw still has to reach the engine: the
        // engine's ledger is populated by resync as well as by these
        // deltas, so it can hold prefixes the mirror has already lost, and
        // swallowing the withdrawal here would leave one installed in VPP
        // with nothing left to withdraw it.
        g.pending_for(key).insert(key, None);
    }

    fn neighbour_resolved(&self, nh: IpAddr, mac: [u8; 6], ifindex: u32) {
        let mut g = self.writer_lock();
        if g.disconnected {
            return;
        }
        // A report of what the mirror already holds, with nothing queued
        // for that next hop, changes nothing and is not queued or counted.
        // The kernel reports every NUD transition (REACHABLE → STALE →
        // DELAY → REACHABLE, same MAC) as a resolution, and each one queued
        // read as a neighbour change waiting for VPP — which the
        // first-steer hold allows none of — so a BGP peer cycling its
        // neighbour state refused levers for nothing (review finding,
        // PR #333). Anything queued for the next hop (a loss, another MAC)
        // still has this newer word written over it, and a changed MAC or
        // device is queued as before.
        if g.neighbours.get(&nh) == Some(&(mac, ifindex)) && !g.neigh_pending.contains_key(&nh) {
            return;
        }
        g.seq += 1;
        g.neighbours.insert(nh, (mac, ifindex));
        g.neigh_pending.insert(nh, Some((mac, ifindex)));
    }

    fn neighbour_lost(&self, nh: IpAddr) {
        let mut g = self.writer_lock();
        if g.disconnected {
            return;
        }
        g.seq += 1;
        g.neighbours.remove(&nh);
        // Queued even if the map held nothing, for the same reason a
        // withdrawal is: the engine's nexthop map is filled by resync too,
        // so it can know a mapping this feed has already dropped.
        g.neigh_pending.insert(nh, None);
    }
}

impl RouteSource for RouteFeed {
    fn drain_changes(&self, max: usize) -> SourceChanges {
        self.drain_shared_changes(max)
            .map_nexthops(|hops| hops.to_vec())
    }

    fn drain_shared_changes(&self, max: usize) -> SharedChanges {
        // Neighbours are taken whole rather than bounded: there are ~129
        // of them against ~1.05M routes, so a cap would add a resumption
        // path for a set that cannot produce a batch worth resuming.
        let (neigh_raw, routes) = {
            let mut g = self.lock();
            let neigh: Vec<RawNeighChange> = g.neigh_pending.drain().collect();
            let Inner { pending, sets, .. } = &mut *g;
            let mut routes = Vec::with_capacity(max.min(pending[0].len() + pending[1].len()));
            for family in pending {
                while routes.len() < max {
                    let Some((k, state)) = family.pop_first() else {
                        break;
                    };
                    let nhs = state.map(|id| Arc::clone(&sets[id as usize]));
                    routes.push((IpPrefix::from(k), nhs));
                }
            }
            (neigh, routes)
        };
        // Names resolved after the lock is dropped: `if_indextoname` is a
        // syscall, and the writer is the other tier's task.
        let neighbours = neigh_raw
            .into_iter()
            .map(|(ip, state)| {
                let resolved = state.and_then(|(mac, idx)| {
                    // A link that vanished between the notification and
                    // here reads as a loss, not as a name we invented.
                    if_indextoname(idx).map(|dev| (dev, mac))
                });
                (ip, resolved)
            })
            .collect();
        SourceChanges { routes, neighbours }
    }

    /// Every mirrored route whose nexthop set names any of `nexthops`,
    /// back into `pending` — fill-if-absent, and `seq` untouched, for the
    /// reasons [`Self::requeue`] gives: nothing about the source changed.
    /// One pass over the interned sets, then one over the mirror if
    /// any set matches. It runs only when a next hop starts reaching
    /// a VPP interface it did not reach before (first resolution, a
    /// return after a loss, a bridge neighbour placed somewhere new)
    /// or the router's own addresses change.
    fn requeue_via(&self, nexthops: &[IpAddr]) {
        self.requeue_via_except(nexthops, &|_| false)
    }

    /// [`Self::requeue_via`], leaving out what `skip` names.
    fn requeue_via_except(&self, nexthops: &[IpAddr], skip: &dyn Fn(IpPrefix) -> bool) {
        if nexthops.is_empty() {
            return;
        }
        let Some(mut scan) = Requeue::begin(self) else {
            return;
        };
        let hops: HashSet<_> = nexthops.iter().copied().collect();
        // Set IDs are dense and append-only. A route with a later ID
        // arrived during the scan and already has its own delta.
        let mut matches = Vec::with_capacity(scan.set_count);
        while matches.len() < scan.set_count {
            let g = self.slice_lock();
            if g.disconnected {
                return;
            }
            matches.extend(
                g.sets[matches.len()..scan.set_count]
                    .iter()
                    .take(REQUEUE_CHUNK)
                    .map(|set| set.iter().any(|nh| hops.contains(nh))),
            );
        }
        if matches.contains(&true) {
            scan.range(Unbounded, scan.last, |k, id| {
                matches.get(id as usize) == Some(&true) && !skip(k.into())
            });
        }
    }

    /// Every mirrored route inside any of `nets`, back into `pending` —
    /// fill-if-absent, `seq` untouched, as [`Self::requeue_via`]. A range
    /// of the ordered mirror per net, `(family, address, length)` being
    /// the key order, so the walk is the routes inside it rather than the
    /// table; it runs only when the router's own addresses change.
    fn requeue_within(&self, nets: &[IpPrefix]) {
        if nets.is_empty() {
            return;
        }
        let Some(mut scan) = Requeue::begin(self) else {
            return;
        };
        for net in nets {
            let (first, last) = span(net);
            if PrefixKey::from(first) <= scan.last {
                scan.range(
                    Included(first.into()),
                    scan.last.min(last.into()),
                    |key, _| covers(net, &key.into()),
                );
            }
        }
    }

    /// Put an undelivered batch back into the pending maps.
    ///
    /// **Fill-if-absent** in both, which is what makes this safe against
    /// the churn that ran while the batch was out: an entry already
    /// queued for the same prefix or nexthop was written by the other
    /// tier AFTER this batch was drained, so it is the newer intent and
    /// last-write-wins says it must survive. Re-inserting the batch's
    /// older value would resurrect a withdrawal the source has since
    /// replaced with a live route.
    ///
    /// `seq` is deliberately NOT bumped. It counts mutations of the
    /// SOURCE, and the adopted-resync gate reads it as "the feed is still
    /// loading, do not diff against it yet". Our own undelivered work
    /// coming back is not source activity, and counting it would hold the
    /// deferral open for as long as VPP kept refusing — an adopted VPP
    /// left forwarding an unreconciled table by the very mechanism that
    /// exists to protect it.
    fn requeue(&self, changes: SourceChanges) {
        self.return_changes(changes)
    }

    fn requeue_shared(&self, changes: SharedChanges) {
        self.return_changes(changes)
    }

    /// Route deltas only, under the same lock every writer takes: a
    /// `route_resolved` that lands after this re-queues its prefix, so
    /// nothing written after the resync walk began is lost.
    fn discard_route_deltas(&self) {
        let old = std::mem::take(&mut self.lock().pending);
        drop(old);
    }

    fn backlog(&self) -> u64 {
        let g = self.lock();
        g.route_backlog(None) + g.neigh_pending.len() as u64
    }

    /// Both counts under the ONE lock every writer takes, so a neighbour
    /// report cannot land between them (`RouteSource::backlog_split`).
    fn backlog_split(&self) -> crate::engine::SourceBacklog {
        let g = self.lock();
        crate::engine::SourceBacklog {
            routes: g.route_backlog(None),
            neighbours: g.neigh_pending.len() as u64,
        }
    }

    fn route_backlog_family(&self, v6: bool, cap: u64) -> u64 {
        self.lock()
            .route_backlog(Some(v6))
            .min(cap.saturating_add(1))
    }

    fn route_count(&self) -> u64 {
        // The mirror's own length — O(1), safe to poll every tick while
        // an adopted resync waits for the feed to finish loading.
        self.lock().routes.len() as u64
    }

    fn change_seq(&self) -> u64 {
        self.lock().seq
    }

    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        let _ = self.for_each_route_from(None, usize::MAX, visit);
    }

    fn for_each_route_from(
        &self,
        after: Option<IpPrefix>,
        max: usize,
        visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
    ) -> Option<IpPrefix> {
        // Chunked so the writer never waits for more than `WALK_CHUNK`
        // copies. `after` is the resume cursor; a prefix inserted below it
        // mid-walk is missed by this pass and picked up as a pending
        // delta, which is the same path every other live change takes.
        let mut after: Option<PrefixKey> = after.map(PrefixKey::from);
        let mut left = max;
        // Reuse the buffer. Each handle keeps its slice alive outside
        // the lock even if a visitor disconnects the feed mid-chunk.
        let mut chunk = Vec::new();
        while left > 0 {
            {
                let g = self.slice_lock();
                let limit = WALK_CHUNK.min(left).min(g.routes.len());
                chunk.reserve(limit);
                chunk.extend(
                    g.routes
                        .range((after.map_or(Unbounded, Excluded), Unbounded))
                        .take(limit)
                        .map(|(&k, &id)| (k, Arc::clone(&g.sets[id as usize]))),
                );
            }
            if chunk.is_empty() {
                return None;
            }
            left -= chunk.len();
            after = Some(chunk[chunk.len() - 1].0);
            for (k, nhs) in chunk.drain(..) {
                visit(k.into(), &nhs);
            }
        }
        after.map(IpPrefix::from)
    }

    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        // Copied out first, then resolved: `if_indextoname` is a syscall,
        // and doing it under the lock would hold the other tier's task
        // behind one per neighbour for no reason.
        let snapshot: Vec<(IpAddr, [u8; 6], u32)> = {
            let g = self.lock();
            g.neighbours
                .iter()
                .map(|(ip, (mac, idx))| (*ip, *mac, *idx))
                .collect()
        };
        for (ip, mac, ifindex) in snapshot {
            // A vanished link is skipped rather than reported with a
            // placeholder name: the caller matches the device against the
            // configured ports, and an unresolvable name can only produce
            // a wrong match or a confusing one. The neighbour is unusable
            // either way, and its loss arrives as `neighbour_lost`.
            if let Some(dev) = if_indextoname(ifindex) {
                visit(ip, &dev, mac);
            }
        }
    }
}

/// So the loader can hand the *same* feed to both tiers.
///
/// The programmer needs an `Arc<dyn ResolvedRouteSink>` and the engine
/// needs a `Box<dyn RouteSource>`; without this the second one would have
/// to be a separate object, and two objects is two mirrors — the engine
/// would resync from a table nothing was writing to.
impl RouteSource for Arc<RouteFeed> {
    fn drain_shared_changes(&self, max: usize) -> SharedChanges {
        (**self).drain_shared_changes(max)
    }
    fn requeue_shared(&self, changes: SharedChanges) {
        (**self).requeue_shared(changes)
    }
    fn drain_changes(&self, max: usize) -> SourceChanges {
        (**self).drain_changes(max)
    }
    fn requeue(&self, changes: SourceChanges) {
        (**self).requeue(changes)
    }
    fn requeue_via(&self, nexthops: &[IpAddr]) {
        (**self).requeue_via(nexthops)
    }
    fn requeue_via_except(&self, nexthops: &[IpAddr], skip: &dyn Fn(IpPrefix) -> bool) {
        (**self).requeue_via_except(nexthops, skip)
    }
    fn requeue_within(&self, nets: &[IpPrefix]) {
        (**self).requeue_within(nets)
    }
    fn discard_route_deltas(&self) {
        (**self).discard_route_deltas()
    }
    fn backlog(&self) -> u64 {
        (**self).backlog()
    }
    fn backlog_split(&self) -> crate::engine::SourceBacklog {
        (**self).backlog_split()
    }
    fn route_backlog_family(&self, v6: bool, cap: u64) -> u64 {
        (**self).route_backlog_family(v6, cap)
    }
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        (**self).for_each_route(visit)
    }
    fn for_each_route_from(
        &self,
        after: Option<IpPrefix>,
        max: usize,
        visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
    ) -> Option<IpPrefix> {
        (**self).for_each_route_from(after, max, visit)
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        (**self).for_each_neighbour(visit)
    }
    // EVERY method with a default body must be forwarded here by hand,
    // because a default hides its own omission: this delegation compiled
    // cleanly while routing `route_count` — polled every ~50 ms by the
    // adopted-resync gate, and this Arc is exactly what the production
    // loader boxes — to the default full-mirror walk instead of the
    // O(1) length one deref away (review finding).
    fn route_count(&self) -> u64 {
        (**self).route_count()
    }
    fn change_seq(&self) -> u64 {
        (**self).change_seq()
    }
}

/// The lowest and highest keys inside `net`: its network address at
/// length 0, and its last address at the family's full length.
fn span(net: &IpPrefix) -> (IpPrefix, IpPrefix) {
    match *net {
        IpPrefix::V4 { addr, prefix_len } => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(prefix_len.min(32)))
                .unwrap_or(0);
            let base = u32::from_be_bytes(addr) & mask;
            (
                IpPrefix::V4 {
                    addr: base.to_be_bytes(),
                    prefix_len: 0,
                },
                IpPrefix::V4 {
                    addr: (base | !mask).to_be_bytes(),
                    prefix_len: 32,
                },
            )
        }
        IpPrefix::V6 { addr, prefix_len } => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(prefix_len.min(128)))
                .unwrap_or(0);
            let base = u128::from_be_bytes(addr) & mask;
            (
                IpPrefix::V6 {
                    addr: base.to_be_bytes(),
                    prefix_len: 0,
                },
                IpPrefix::V6 {
                    addr: (base | !mask).to_be_bytes(),
                    prefix_len: 128,
                },
            )
        }
    }
}

/// Whether `net` covers all of `p`: the same family, no longer, and `p`'s
/// address inside it.
fn covers(net: &IpPrefix, p: &IpPrefix) -> bool {
    match (*net, *p) {
        (IpPrefix::V4 { prefix_len: n, .. }, IpPrefix::V4 { addr, prefix_len }) => {
            n <= prefix_len && net.contains(IpAddr::from(addr))
        }
        (IpPrefix::V6 { prefix_len: n, .. }, IpPrefix::V6 { addr, prefix_len }) => {
            n <= prefix_len && net.contains(IpAddr::from(addr))
        }
        _ => false,
    }
}

/// Kernel interface name for `ifindex`, or `None` if the link is gone.
fn if_indextoname(ifindex: u32) -> Option<String> {
    // IF_NAMESIZE, which `if_indextoname` requires the buffer to be.
    let mut buf = [0u8; 16];
    // SAFETY: `buf` is IF_NAMESIZE bytes as the call requires, and it
    // writes a NUL-terminated name or returns null.
    let rc = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr() as *mut libc::c_char) };
    if rc.is_null() {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).ok().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8) -> IpPrefix {
        IpPrefix::V4 {
            addr: [a, b, 0, 0],
            prefix_len: 16,
        }
    }

    fn nh(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, last))
    }

    /// Churn on one prefix collapses to one delta. This is the property
    /// that makes the feed bounded by table size instead of event rate,
    /// so it is asserted as a count rather than inferred from the shape.
    #[test]
    fn churn_on_one_prefix_collapses_to_one_delta() {
        let f = RouteFeed::new();
        for i in 0..100u8 {
            f.route_resolved(v4(192, 0), &[nh(i)]);
        }
        assert_eq!(f.stats().pending, 1, "100 updates, one pending delta");
        let drained = f.drain_changes(64).routes;
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0], (v4(192, 0), Some(vec![nh(99)])), "newest wins");
        assert_eq!(f.stats().pending, 0, "drain removes what it returned");
    }

    /// A disconnected feed frees the mirror and ignores the writer from
    /// then on — the loader's degrade path, where the fast-path keeps
    /// writing and nothing will ever drain.
    #[test]
    fn a_disconnected_feed_holds_nothing_and_stays_empty() {
        let f = RouteFeed::new();
        f.route_resolved(v4(192, 0), &[nh(1)]);
        f.neighbour_resolved(nh(1), [0x02, 0, 0, 0, 0, 1], 7);

        f.disconnect();
        assert_eq!(f.stats(), FeedStats::default(), "the mirror is freed");

        f.route_resolved(v4(198, 18), &[nh(2)]);
        f.route_withdrawn(v4(198, 19));
        f.neighbour_resolved(nh(2), [0x02, 0, 0, 0, 0, 2], 7);
        f.neighbour_lost(nh(1));
        assert_eq!(
            f.stats(),
            FeedStats::default(),
            "and later writes are dropped, not queued for a consumer that is gone"
        );
    }

    /// A withdrawal after an upsert replaces it, and vice versa — the
    /// direction that is easy to get backwards is the second one, where a
    /// stale withdrawal must not survive a fresh install.
    #[test]
    fn the_newest_intent_wins_in_both_directions() {
        let f = RouteFeed::new();

        f.route_resolved(v4(198, 18), &[nh(1)]);
        f.route_withdrawn(v4(198, 18));
        assert_eq!(
            f.drain_changes(64).routes,
            vec![(v4(198, 18), None)],
            "withdraw wins"
        );
        assert_eq!(f.stats().routes, 0, "and leaves the mirror");

        f.route_withdrawn(v4(198, 19));
        f.route_resolved(v4(198, 19), &[nh(2)]);
        assert_eq!(
            f.drain_changes(64).routes,
            vec![(v4(198, 19), Some(vec![nh(2)]))],
            "a fresh install must displace a queued withdrawal"
        );
        assert_eq!(f.stats().routes, 1);
    }

    /// A withdrawal for a prefix the feed never held is still queued.
    ///
    /// The engine's ledger is filled by resync as well as by deltas, so it
    /// can hold prefixes this mirror has already dropped. Swallowing the
    /// withdrawal as "nothing to do" would leave that one installed in
    /// VPP with nothing left to remove it.
    #[test]
    fn a_withdrawal_for_an_unknown_prefix_still_reaches_the_engine() {
        let f = RouteFeed::new();
        f.route_withdrawn(v4(203, 0));
        assert_eq!(f.drain_changes(64).routes, vec![(v4(203, 0), None)]);
    }

    /// An undelivered batch comes back whole, so the engine can retry it.
    ///
    /// The engine hands back everything it could not apply — including the
    /// ROUTE half of a batch whose neighbour programming failed, which is
    /// the half that used to be dropped. `drain_changes` had already
    /// removed those prefixes from `pending`, so they were gone from both
    /// tiers at once: VPP kept forwarding a withdrawn prefix, the counts
    /// stayed clean, and only a full resync could recover.
    #[test]
    fn an_undelivered_batch_comes_back_whole() {
        let f = RouteFeed::new();
        let lo = some_real_ifindex();
        f.route_resolved(v4(198, 51), &[nh(1)]);
        f.route_withdrawn(v4(203, 0));
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 1], lo);

        let batch = f.drain_changes(64);
        assert_eq!(batch.len(), 3);
        assert_eq!(f.stats().pending, 0, "the drain emptied both maps");
        assert_eq!(f.stats().pending_neighbours, 0);

        f.requeue(batch);
        assert_eq!(f.stats().pending, 2, "both routes are queued again");
        assert_eq!(f.stats().pending_neighbours, 1);

        let again = f.drain_changes(64);
        assert_eq!(
            again.routes,
            vec![(v4(198, 51), Some(vec![nh(1)])), (v4(203, 0), None)],
            "the upsert and the withdrawal both survive, unchanged"
        );
        assert_eq!(again.neighbours.len(), 1);
        assert_eq!(again.neighbours[0].0, nh(1));
        assert_eq!(
            again.neighbours[0].1.as_ref().map(|(_, mac)| *mac),
            Some([2, 0, 0, 0, 0, 1]),
            "with the MAC the engine still owes VPP"
        );
    }

    /// A requeue must not overwrite what arrived while the batch was out.
    ///
    /// The batch is older than anything queued since it was drained, so
    /// fill-if-absent is the only correct rule: re-inserting its value
    /// would resurrect a withdrawal the source has already replaced with
    /// a live route, and the engine would delete a prefix bird is
    /// advertising.
    #[test]
    fn a_requeue_never_displaces_newer_intent() {
        let f = RouteFeed::new();
        let lo = some_real_ifindex();
        f.route_withdrawn(v4(198, 51));
        f.neighbour_lost(nh(1));
        let stale = f.drain_changes(64);

        // The other tier moves on while the batch is undelivered.
        f.route_resolved(v4(198, 51), &[nh(2)]);
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 9], lo);

        f.requeue(stale);
        let out = f.drain_changes(64);
        assert_eq!(
            out.routes,
            vec![(v4(198, 51), Some(vec![nh(2)]))],
            "the stale withdrawal must not displace the live route"
        );
        assert_eq!(
            out.neighbours[0].1.as_ref().map(|(_, mac)| *mac),
            Some([2, 0, 0, 0, 0, 9]),
            "nor the stale loss displace the re-learned neighbour"
        );
    }

    /// A requeue is not source activity, so it must not bump `seq`.
    ///
    /// The adopted-resync gate reads `seq` as "the feed is still loading,
    /// do not diff against it yet". Counting our own undelivered work as
    /// churn would hold that deferral open for as long as VPP kept
    /// refusing — leaving an adopted VPP forwarding an unreconciled table
    /// by way of the mechanism that exists to protect it.
    #[test]
    fn a_requeue_does_not_read_as_source_churn() {
        let f = RouteFeed::new();
        f.route_resolved(v4(198, 51), &[nh(1)]);
        let batch = f.drain_changes(64);
        let before = f.change_seq();
        f.requeue(batch);
        assert_eq!(f.change_seq(), before);
    }

    /// A neighbour comes back pointing where the mirror says it is NOW.
    ///
    /// The batch carries a resolved device *name*; the requeue re-derives
    /// the `(MAC, ifindex)` pair from the mirror instead of converting
    /// that name back. A neighbour the mirror has since dropped therefore
    /// comes back as a loss rather than as an add for an adjacency that no
    /// longer exists.
    #[test]
    fn a_requeued_neighbour_the_mirror_dropped_comes_back_as_a_loss() {
        let f = RouteFeed::new();
        let lo = some_real_ifindex();
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 1], lo);
        let batch = f.drain_changes(64);
        assert!(batch.neighbours[0].1.is_some(), "drained as an add");

        // Gone from the mirror, and its own loss delta already drained.
        f.neighbour_lost(nh(1));
        let _ = f.drain_changes(64);

        f.requeue(batch);
        let out = f.drain_changes(64);
        assert_eq!(
            out.neighbours,
            vec![(nh(1), None)],
            "an add for a neighbour that is gone must come back as a loss"
        );
    }

    /// `drain` is bounded and resumes in key order.
    #[test]
    fn drain_is_bounded_and_ordered() {
        let f = RouteFeed::new();
        for i in 0..10u8 {
            f.route_resolved(v4(10, i), &[nh(1)]);
        }
        let first = f.drain_changes(4).routes;
        assert_eq!(first.len(), 4);
        assert_eq!(first[0].0, v4(10, 0), "key order, lowest first");
        assert_eq!(f.stats().pending, 6, "the rest stay queued");
        assert_eq!(f.drain_changes(100).routes.len(), 6);
        assert!(f.drain_changes(100).routes.is_empty());
    }

    /// Equal nexthop sets share one intern entry; distinct ones do not.
    /// The count is the assertion because the memory argument for the
    /// whole design rests on it.
    #[test]
    fn equal_nexthop_sets_are_interned_once() {
        let f = RouteFeed::new();
        for i in 0..50u8 {
            f.route_resolved(v4(172, i), &[nh(1), nh(2)]);
        }
        assert_eq!(
            f.stats().nexthop_sets,
            1,
            "50 prefixes over the same pair of nexthops is one set"
        );
        f.route_resolved(v4(172, 200), &[nh(1)]);
        assert_eq!(f.stats().nexthop_sets, 2, "a different set is a new entry");
        // Order matters for identity, and that is correct rather than a
        // gap: the programmer hands over sorted, deduplicated unions, so
        // two orderings of the same addresses cannot both arrive.
        f.route_resolved(v4(172, 201), &[nh(2), nh(1)]);
        assert_eq!(f.stats().nexthop_sets, 3);
        assert_eq!(f.stats().routes, 52);
    }

    #[test]
    fn a_walk_shares_the_interned_slice_even_across_disconnect() {
        let f = RouteFeed::new();
        let pair = [nh(1), nh(2)];
        for i in 0..=WALK_CHUNK {
            f.route_resolved(host(i), &pair);
        }
        let set = {
            let g = f.lock();
            let (key, &id) = g.set_ids.get_key_value(&pair[..]).unwrap();
            assert!(Arc::ptr_eq(key, &g.sets[id as usize]));
            Arc::downgrade(key)
        };
        let mut count = 0;
        f.for_each_route(&mut |p, hops| {
            assert!(f.inner.try_lock().is_ok(), "visitor outside the lock");
            if count == 0 {
                f.disconnect();
            }
            assert_eq!(p, host(count));
            assert_eq!(hops, pair);
            assert!(std::ptr::eq(hops, set.as_ptr()));
            count += 1;
        });
        assert_eq!(count, WALK_CHUNK, "only the copied chunk survives");
        assert!(set.upgrade().is_none());
        assert_eq!(f.stats(), FeedStats::default());
    }

    #[test]
    fn a_walk_sees_writes_in_the_next_chunk_and_leaves_the_deltas_queued() {
        let f = RouteFeed::new();
        for i in 0..=WALK_CHUNK {
            f.route_resolved(host(i), &[nh(1)]);
        }
        f.discard_route_deltas();
        let mut count = 0;
        let last = f.for_each_route_from(None, WALK_CHUNK + 1, &mut |p, hops| {
            if count == 0 {
                f.route_resolved(host(1), &[nh(2)]);
                f.route_withdrawn(host(2));
                f.route_resolved(host(WALK_CHUNK), &[nh(3)]);
            }
            assert_eq!(p, host(count));
            assert_eq!(hops, [if count == WALK_CHUNK { nh(3) } else { nh(1) }]);
            count += 1;
        });
        assert_eq!(last, Some(host(WALK_CHUNK)));
        assert_eq!(count, WALK_CHUNK + 1);
        assert_eq!(
            f.drain_changes(4).routes,
            [
                (host(1), Some(vec![nh(2)])),
                (host(2), None),
                (host(WALK_CHUNK), Some(vec![nh(3)])),
            ]
        );
    }

    /// The full-table walk visits every prefix exactly once, across more
    /// chunks than one.
    #[test]
    fn the_walk_covers_the_table_across_chunk_boundaries() {
        let f = RouteFeed::new();
        let total = WALK_CHUNK * 2 + 7;
        for i in 0..total {
            f.route_resolved(
                IpPrefix::V4 {
                    addr: (i as u32).to_be_bytes(),
                    prefix_len: 32,
                },
                &[nh(1)],
            );
        }
        let mut seen = std::collections::HashSet::new();
        let mut count = 0usize;
        f.for_each_route(&mut |p, nhs| {
            assert_eq!(nhs, [nh(1)]);
            assert!(seen.insert(p), "{p:?} visited twice");
            count += 1;
        });
        assert_eq!(count, total, "every prefix visited once");
    }

    /// A walk taken `max` routes a call resumes after the last key it
    /// returned and visits every prefix exactly once, through the `Arc`
    /// the loader boxes — whose default would visit everything in one
    /// call and hand a resync release's whole table to one pass. The
    /// cursor is a key: a prefix removed ahead of it, or the one it names,
    /// costs nothing, and one inserted behind it is missed by this walk and
    /// queued as the delta the walk leaves for it.
    #[test]
    fn a_walk_resumes_after_its_last_key_across_calls() {
        let p = |i: u16| {
            let [hi, lo] = i.to_be_bytes();
            IpPrefix::V6 {
                addr: [0x20, 0x01, 0x0d, 0xb8, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                prefix_len: 32,
            }
        };
        let via = [IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 1,
        ))];
        let f = std::sync::Arc::new(RouteFeed::new());
        for i in (2..=40).step_by(2) {
            f.route_resolved(p(i), &via);
        }
        let src: &dyn RouteSource = &f;
        let mut visited = Vec::new();
        let mut calls = 0;
        let mut after = None;
        loop {
            calls += 1;
            let mut this_call = 0;
            after = src.for_each_route_from(after, 3, &mut |prefix, nhs| {
                assert_eq!(nhs, via);
                visited.push(prefix);
                this_call += 1;
            });
            assert!(this_call <= 3, "at most `max` a call");
            if calls == 2 {
                // Behind the cursor (p(2) was visited), at it, and ahead.
                f.route_resolved(p(3), &via);
                f.route_withdrawn(after.expect("more to come"));
                f.route_withdrawn(p(40));
            }
            if after.is_none() {
                break;
            }
        }
        let want: Vec<IpPrefix> = (2..=38).step_by(2).map(p).collect();
        assert_eq!(visited, want, "each once, in key order, none skipped");
        assert!(calls > 6, "{calls} calls of three");
        assert!(
            f.drain_changes(64)
                .routes
                .iter()
                .any(|(prefix, nhs)| *prefix == p(3) && nhs.is_some()),
            "the prefix behind the cursor is a delta"
        );
    }

    /// The walk terminates on an empty table rather than spinning on the
    /// resume cursor.
    #[test]
    fn the_walk_terminates_on_an_empty_table() {
        let f = RouteFeed::new();
        let mut count = 0;
        f.for_each_route(&mut |_, _| count += 1);
        assert_eq!(count, 0);
    }

    /// Neighbour resolution and loss are reflected in what the walk
    /// reports. Loopback is used because it is the one ifindex a test can
    /// rely on existing.
    #[test]
    fn neighbours_appear_and_disappear() {
        let f = RouteFeed::new();
        let lo = some_real_ifindex();
        let mac = [2, 0, 0, 0, 0, 1];
        f.neighbour_resolved(nh(1), mac, lo);
        let mut seen = Vec::new();
        f.for_each_neighbour(&mut |ip, dev, m| seen.push((ip, dev.to_string(), m)));
        assert_eq!(seen.len(), 1, "the resolved neighbour is reported");
        assert_eq!(seen[0].0, nh(1));
        assert_eq!(seen[0].2, mac);
        assert!(!seen[0].1.is_empty(), "with a device name");

        f.neighbour_lost(nh(1));
        let mut after = 0;
        f.for_each_neighbour(&mut |_, _, _| after += 1);
        assert_eq!(after, 0);
    }

    /// A moved neighbour's routes come back for re-programming — every
    /// route whose nexthop set names it, and only those — without
    /// clobbering a newer queued change, and through the `Arc` the
    /// loader actually boxes.
    #[test]
    fn requeue_via_queues_exactly_the_routes_through_those_nexthops() {
        let f = std::sync::Arc::new(RouteFeed::new());
        f.route_resolved(v4(192, 0), &[nh(1)]);
        f.route_resolved(v4(192, 1), &[nh(1), nh(2)]);
        f.route_resolved(v4(192, 2), &[nh(2)]);
        f.route_resolved(v4(192, 3), &[nh(3)]);
        let _ = f.drain_changes(64);
        let seq = f.change_seq();

        // A newer withdrawal is already queued for one of them.
        f.route_withdrawn(v4(192, 1));
        let src: &dyn RouteSource = &f;
        src.requeue_via(&[nh(1)]);
        let mut got = f.drain_changes(64).routes;
        got.sort_by_key(|(p, _)| format!("{p:?}"));
        assert_eq!(
            got,
            vec![(v4(192, 0), Some(vec![nh(1)])), (v4(192, 1), None)],
            "192.0 requeued; 192.1's newer withdrawal wins; 192.2/192.3 untouched"
        );
        assert_eq!(
            f.change_seq(),
            seq + 1,
            "only the withdrawal is source activity"
        );
    }

    /// The filtered form leaves out what the engine already owes, and the
    /// `Arc` the loader boxes forwards it rather than falling back to the
    /// unfiltered default.
    #[test]
    fn requeue_via_except_leaves_out_what_is_already_owed() {
        let f = std::sync::Arc::new(RouteFeed::new());
        f.route_resolved(v4(192, 0), &[nh(1)]);
        f.route_resolved(v4(192, 1), &[nh(1)]);
        let _ = f.drain_changes(64);
        let src: &dyn RouteSource = &f;
        src.requeue_via_except(&[nh(1)], &|p| p == v4(192, 1));
        assert_eq!(
            f.drain_changes(64).routes,
            vec![(v4(192, 0), Some(vec![nh(1)]))]
        );
    }

    fn host(i: usize) -> IpPrefix {
        IpPrefix::V4 {
            addr: (i as u32).to_be_bytes(),
            prefix_len: 32,
        }
    }

    #[test]
    fn a_waiting_writer_gets_through_before_the_next_slice() {
        let f = RouteFeed::new();
        std::thread::scope(|s| {
            let first = f.slice_lock();
            s.spawn(|| f.route_withdrawn(host(1)));

            // Once the writer holds the turn it is waiting for exactly
            // this slice. The deadline only guards against a broken test.
            let start = std::time::Instant::now();
            while f.turn.try_lock().is_ok() {
                assert!(start.elapsed() < std::time::Duration::from_secs(10));
                std::thread::yield_now();
            }
            drop(first);
            let second = f.slice_lock();
            assert_eq!(second.pending[0].get(&host(1).into()), Some(&None));
        });
    }

    #[test]
    fn requeue_yields_to_writes_behind_at_and_ahead_of_the_cursor() {
        let f = std::sync::Arc::new(RouteFeed::new());
        let n = REQUEUE_CHUNK;
        // Leave a hole behind the cursor for a later insert.
        for i in 1..=2 * n + 1 {
            f.route_resolved(host(i), &[nh(1)]);
        }
        f.discard_route_deltas();
        let seq = f.change_seq();
        let src: &dyn RouteSource = &f;
        src.requeue_via_except(&[nh(1)], &|p| {
            if p == host(1) {
                assert!(f.inner.try_lock().is_ok(), "skip runs outside the mutex");
                // No matches queued yet, but the scan is visible.
                assert!(src.backlog() > 0);
                assert!(src.backlog_split().routes > 0);
                assert_eq!(src.route_backlog_family(false, 0), 1);
                assert_eq!(src.backlog_split().neighbours, 0);
                // Remove the copied cursor itself and consume the newer
                // withdrawal. No pending entry remains to mask a stale copy.
                f.route_withdrawn(host(n));
                assert_eq!(f.drain_changes(1).routes, [(host(n), None)]);
            }
            if p == host(n + 1) {
                assert_eq!(f.lock().pending[0].len(), n - 1, "first slice committed");
                f.route_resolved(host(0), &[nh(2)]);
                f.route_withdrawn(host(1));
                f.route_resolved(host(2), &[nh(3)]);
                f.route_withdrawn(host(n + 1));
                f.route_resolved(host(n + 2), &[nh(2)]);
                f.route_withdrawn(host(2 * n + 1));
                f.route_resolved(host(2 * n + 1), &[nh(1), nh(4)]);
            }
            p == host(n + 3) // already owed by the engine
        });
        assert_eq!(f.change_seq(), seq + 8, "only writer mutations count");
        let expected: Vec<_> = (0..=2 * n + 1)
            .filter(|&i| i != n && i != n + 3)
            .map(|i| {
                let state = if i == 1 || i == n + 1 {
                    None
                } else if i == 0 || i == n + 2 {
                    Some(vec![nh(2)])
                } else if i == 2 {
                    Some(vec![nh(3)])
                } else if i == 2 * n + 1 {
                    Some(vec![nh(1), nh(4)])
                } else {
                    Some(vec![nh(1)])
                };
                (host(i), state)
            })
            .collect();
        assert_eq!(src.backlog(), expected.len() as u64);
        assert_eq!(src.drain_changes(usize::MAX).routes, expected);
        assert_eq!(src.backlog(), 0);
    }

    #[test]
    fn sparse_requeue_crosses_empty_slices_and_intern_table_boundaries() {
        let f = RouteFeed::new();
        let last = 3 * REQUEUE_CHUNK;
        for i in 0..=last {
            let hop = IpAddr::V4(Ipv4Addr::from(i as u32));
            f.route_resolved(host(i), &[hop]);
        }
        f.discard_route_deltas();
        let seq = f.change_seq();
        let hop = IpAddr::V4(Ipv4Addr::from(last as u32));
        f.requeue_via(&[hop, hop]);
        assert_eq!(f.drain_changes(2).routes, [(host(last), Some(vec![hop]))]);
        f.requeue_via(&[nh(1)]);
        assert_eq!(f.backlog(), 0);
        assert_eq!(f.change_seq(), seq);
    }

    #[test]
    fn disconnect_during_requeue_drops_copied_and_queued_work() {
        let f = RouteFeed::new();
        for i in 0..=REQUEUE_CHUNK {
            f.route_resolved(host(i), &[nh(1)]);
        }
        let old = f.drain_changes(1);
        f.discard_route_deltas();
        f.requeue_via_except(&[nh(1)], &|p| {
            if p == host(REQUEUE_CHUNK) {
                f.disconnect();
            }
            false
        });
        f.requeue(old);
        assert_eq!(f.stats(), FeedStats::default());
        assert_eq!(f.backlog(), 0);
        assert!(f.drain_changes(1).is_empty());
    }

    #[test]
    fn overlapping_subnet_slices_keep_family_counts_and_drain_order() {
        let f = RouteFeed::new();
        let v6 = IpPrefix::V6 {
            addr: "2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
            prefix_len: 128,
        };
        f.route_resolved(v6, &[nh(1)]);
        let n = REQUEUE_CHUNK + 1;
        for i in 0..n {
            f.route_resolved(host(i), &[nh(1)]);
        }
        f.discard_route_deltas();
        f.route_withdrawn(host(n - 1));
        let seq = f.change_seq();
        f.requeue_within(&[v4(0, 0), host(3), v6]);
        assert_eq!(f.change_seq(), seq);
        assert_eq!(f.route_backlog_family(false, u64::MAX), n as u64);
        assert_eq!(f.route_backlog_family(false, 2), 3);
        assert_eq!(f.route_backlog_family(true, u64::MAX), 1);
        let first = f.drain_changes(n - 1);
        assert_eq!(first.routes.len(), n - 1);
        let tail = f.drain_changes(2);
        assert_eq!(tail.routes, [(host(n - 1), None), (v6, Some(vec![nh(1)]))]);
        f.requeue(tail);
        assert_eq!(f.route_backlog_family(true, 0), 1);
        f.discard_route_deltas();
        assert_eq!(f.route_backlog_family(true, u64::MAX), 0);
        assert_eq!(f.backlog(), 0);
    }

    /// The routes inside a subnet the router gained or lost come back to
    /// be judged again — every one inside it, the subnet's own route
    /// included, in either family, and nothing outside it — without
    /// clobbering a newer queued change, and through the `Arc` the loader
    /// actually boxes.
    #[test]
    fn requeue_within_queues_exactly_the_routes_inside_those_nets() {
        let p = |a: [u8; 4], len: u8| IpPrefix::V4 {
            addr: a,
            prefix_len: len,
        };
        let p6 = |a: &str, len: u8| IpPrefix::V6 {
            addr: a.parse::<std::net::Ipv6Addr>().unwrap().octets(),
            prefix_len: len,
        };
        let f = std::sync::Arc::new(RouteFeed::new());
        for prefix in [
            p([203, 0, 113, 0], 24),
            p([203, 0, 113, 128], 25),
            p([203, 0, 113, 7], 32),
            // Outside: the covering /16, a neighbour /24, the next /24.
            p([203, 0, 0, 0], 16),
            p([203, 0, 112, 0], 24),
            p([203, 0, 114, 0], 24),
            p6("2001:db8:1::", 64),
            p6("2001:db8:1::1", 128),
            p6("2001:db8:2::", 64),
        ] {
            f.route_resolved(prefix, &[nh(1)]);
        }
        let _ = f.drain_changes(64);
        let seq = f.change_seq();

        f.route_withdrawn(p([203, 0, 113, 128], 25));
        let src: &dyn RouteSource = &f;
        src.requeue_within(&[p([203, 0, 113, 0], 24), p6("2001:db8:1::", 64)]);
        let mut got = f.drain_changes(64).routes;
        got.sort_by_key(|(p, _)| crate::sink::PrefixKey::from(*p));
        assert_eq!(
            got,
            vec![
                (p([203, 0, 113, 0], 24), Some(vec![nh(1)])),
                (p([203, 0, 113, 7], 32), Some(vec![nh(1)])),
                (p([203, 0, 113, 128], 25), None),
                (p6("2001:db8:1::", 64), Some(vec![nh(1)])),
                (p6("2001:db8:1::1", 128), Some(vec![nh(1)])),
            ],
            "the /24 and everything inside it; the /25's newer withdrawal wins; nothing outside"
        );
        assert_eq!(
            f.change_seq(),
            seq + 1,
            "only the withdrawal is source activity"
        );
    }

    /// A resync walk supersedes the route deltas queued before it, and
    /// only those: route deltas go, a neighbour delta stays, a change
    /// written afterwards is queued as usual, the mirror and the activity
    /// counter are untouched — through the `Arc` the loader boxes.
    #[test]
    fn a_resync_discards_only_the_route_deltas_queued_before_it() {
        let f = std::sync::Arc::new(RouteFeed::new());
        f.route_resolved(v4(192, 0), &[nh(1)]);
        f.route_resolved(v4(192, 1), &[nh(1)]);
        f.route_withdrawn(v4(192, 1));
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 1], u32::MAX);
        let seq = f.change_seq();
        let src: &dyn RouteSource = &f;

        src.discard_route_deltas();
        assert_eq!(f.stats().pending, 0, "route deltas superseded by the walk");
        assert_eq!(f.stats().pending_neighbours, 1, "neighbour deltas kept");
        assert_eq!(f.stats().routes, 1, "the mirror itself is untouched");
        assert_eq!(f.change_seq(), seq, "and so is the activity counter");

        // Written after the walk began: an ordinary delta.
        f.route_resolved(v4(192, 2), &[nh(1)]);
        let got = f.drain_changes(64).routes;
        assert_eq!(got, vec![(v4(192, 2), Some(vec![nh(1)]))]);
    }

    /// The backlog split into route and neighbour work — the first-steer
    /// hold allows route churn and no neighbour work — in one snapshot,
    /// reaching the engine through the `Arc` the loader boxes, which has
    /// to forward it by hand (the default would call every change route
    /// work).
    #[test]
    fn the_neighbour_backlog_is_counted_apart_through_the_arc() {
        let f = std::sync::Arc::new(RouteFeed::new());
        let src: &dyn RouteSource = &f;
        let split = |s: &dyn RouteSource| {
            let b = s.backlog_split();
            (b.routes, b.neighbours)
        };
        f.route_resolved(v4(192, 0), &[nh(1)]);
        f.route_resolved(v4(192, 1), &[nh(1)]);
        assert_eq!(split(src), (2, 0));
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 1], u32::MAX);
        assert_eq!(split(src), (2, 1));
        assert_eq!(src.backlog(), 3, "the total is still both");
        let _ = f.drain_changes(64);
        assert_eq!(split(src), (0, 0));
    }

    /// A NUD transition that changes nothing — the same MAC on the same
    /// device, reported again — is not a neighbour change: not queued,
    /// not counted as activity. A changed MAC, a loss, and a re-resolve
    /// over a queued loss all still are.
    #[test]
    fn a_same_mac_report_is_not_a_neighbour_change() {
        let f = RouteFeed::new();
        let (m1, m2) = ([2, 0, 0, 0, 0, 1], [2, 0, 0, 0, 0, 2]);
        f.neighbour_resolved(nh(1), m1, 7);
        assert_eq!(f.backlog_split().neighbours, 1, "a first resolution is one");
        let _ = f.drain_changes(64);
        let seq = f.change_seq();
        for _ in 0..5 {
            f.neighbour_resolved(nh(1), m1, 7);
        }
        assert_eq!(
            f.backlog_split().neighbours,
            0,
            "REACHABLE/STALE/DELAY, same MAC"
        );
        assert_eq!(f.change_seq(), seq, "and no source activity");
        f.neighbour_resolved(nh(1), m2, 7);
        assert_eq!(f.backlog_split().neighbours, 1, "a moved MAC is a change");
        let _ = f.drain_changes(64);
        f.neighbour_resolved(nh(1), m2, 8);
        assert_eq!(f.backlog_split().neighbours, 1, "so is a moved device");
        let _ = f.drain_changes(64);
        f.neighbour_resolved(nh(1), m2, some_real_ifindex());
        let _ = f.drain_changes(64);
        f.neighbour_lost(nh(1));
        f.neighbour_resolved(nh(1), m2, some_real_ifindex());
        let got = f.drain_changes(64).neighbours;
        assert_eq!(got.len(), 1, "a re-resolve over a queued loss is queued");
        assert!(got[0].1.is_some(), "and is the newer word: {got:?}");
    }

    /// A neighbour whose link is gone is skipped, not reported with a
    /// placeholder device.
    #[test]
    fn a_neighbour_on_a_vanished_link_is_skipped() {
        let f = RouteFeed::new();
        // No kernel assigns this ifindex; `if_indextoname` fails.
        f.neighbour_resolved(nh(1), [2, 0, 0, 0, 0, 1], u32::MAX);
        let mut seen = 0;
        f.for_each_neighbour(&mut |_, _, _| seen += 1);
        assert_eq!(seen, 0, "an unresolvable device name is not guessed at");
        assert_eq!(
            f.stats().neighbours,
            1,
            "but it stays recorded — the walk skipping it is not a delete"
        );
    }

    /// Any ifindex this host will resolve to a name.
    ///
    /// Found by scanning rather than by naming loopback: `lo` on Linux is
    /// `lo0` on macOS, and this file is not Linux-gated, so hard-coding
    /// either one makes the test pass on one dev box and fail on the
    /// other. Index 1 is loopback on both by convention, but scanning
    /// does not need the convention to hold.
    fn some_real_ifindex() -> u32 {
        (1..=16)
            .find(|i| if_indextoname(*i).is_some())
            .expect("a host with no interfaces at index 1..16")
    }
}
