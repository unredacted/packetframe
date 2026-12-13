//! RouteController, owns the tokio runtime, spawns the
//! NeighborResolver and FibProgrammer tasks, and exposes a clean
//! `start()` / `shutdown()` lifecycle that mirrors the
//! `BreakerSampler` and `MetricsExporter` pattern in
//! `crates/cli/src/loader.rs:172-194`.
//!
//! **Phase 2 scope.** Starts the netlink resolver + the programmer
//! (neigh-side). The RouteSource (BMP station) and its integration
//! into this controller land in Phase 3, the tokio runtime shape
//! here accommodates that expansion without rework: spawning a
//! third long-lived task is an additive change.
//!
//! Runtime choice: the controller owns its own dedicated multi-thread
//! tokio runtime with 2 worker threads. The main binary's signal loop
//! is sync (signal-hook blocking iterator, pre-existing), so we can't
//! share a runtime without rearchitecting that. Two workers is enough
//! for the resolver's netlink reader + the programmer's event loop,
//! with headroom for Phase 3's BMP task.

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};

use crate::fib::integrity::{
    shared_snapshot, IntegrityChecker, IntegrityConfig, IntegrityPosture, SharedSnapshot,
    DEFAULT_INTERVAL,
};
use crate::fib::local_peer::LocalPeers;
use crate::fib::neigh_supervision::{ResolverStatus, SharedResolverStatus};
use crate::fib::netlink_neigh::{
    FallbackDefaultSpec, LocalPrefixSpec, NeighborResolveHandle, NetlinkNeighborResolver,
};
use crate::fib::programmer::{FibProgrammer, FibProgrammerHandle, ProgrammerError};
use crate::fib::route_ledger::{RouteLedger, SharedLedgerStatus};
use crate::fib::route_source_bgp::{session_peer_id, BgpListener, BgpListenerConfig, FeedGcHold};
use crate::fib::route_source_bmp::BmpStation;
use packetframe_common::config::IntegrityAuthoritySpec;

use crate::fib::frr_authority::{FrrAuthorityChecker, FrrAuthorityConfig};

/// Spawn the completeness authority the config names, if any.
///
/// One function for both route sources. It was the same twenty lines
/// twice — which was survivable with one authority and is not with two:
/// the third copy is where a `with_completeness` gets forgotten on one
/// path only, and the symptom would be a second tier that never receives
/// an attestation and defers its first steer forever, on one feed type,
/// silently.
///
/// `integrity-authority none` spawns nothing but still allocates the
/// snapshot (the BMP stall gate reads it). That is not an omission: a
/// mirror fed from a route source elsewhere has no local RIB that is its
/// authority, and comparing against the wrong one produced the
/// 6.8-million-percent "drift" the shadow reported for months.
///
/// `pf_peer` is packetframe's own listen address, which the FRR
/// authority needs and the `birdc` one does not. `None` where the feed
/// has no such session; config validation refuses the FRR authority
/// there, so the arm cannot be reached with a `None`. `check_now` is how
/// the BGP listener's GC hold asks the FRR authority for a check before
/// its interval; under the FRR authority the second tier asks through the
/// same one, installed on `completeness`
/// ([`TableCompleteness::request_check`]).
///
/// Only FRR answers such requests. `birdc` has no upstream-readiness
/// reading: while bird and packetframe cold-start together, a partly
/// loaded bird and the mirror filling from it can agree on a count, and a
/// check asked for the moment VPP catches up would attest that
/// (review finding, PR #438). FRR's check refuses until every declared
/// upstream has loaded, so an early one can only say no.
///
/// [`TableCompleteness::request_check`]: packetframe_common::fib::TableCompleteness::request_check
#[allow(clippy::too_many_arguments)]
fn spawn_authority(
    spec: &IntegrityAuthoritySpec,
    pf_peer: Option<IpAddr>,
    check_now: Option<&std::sync::Arc<tokio::sync::Notify>>,
    snapshot: &SharedSnapshot,
    prog: &FibProgrammerHandle,
    completeness: &Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
    ledger_status: &SharedLedgerStatus,
    shutdown: &CancellationToken,
    runtime: &Runtime,
    tasks: &mut Vec<JoinHandle<()>>,
) {
    match spec {
        IntegrityAuthoritySpec::None => {}
        IntegrityAuthoritySpec::Birdc { path } => {
            let mut icfg = IntegrityConfig::default();
            if let Some(p) = path {
                icfg.birdc_path = p.clone();
            }
            // Both authorities read the ledger status: a seeded mirror
            // agrees with the route source's count before any session has
            // spoken to this daemon, and must not be attested on that.
            let mut checker =
                IntegrityChecker::new(icfg, snapshot.clone(), prog.clone(), shutdown.clone())
                    .with_ledger_status(ledger_status.clone());
            // The second tier's steering gate reads what this
            // publishes; see `TableCompleteness`.
            if let Some(h) = completeness.clone() {
                checker = checker.with_completeness(h);
            }
            tasks.push(runtime.spawn(async move { checker.run().await }));
        }
        IntegrityAuthoritySpec::Frr {
            vtysh,
            upstreams,
            interval_secs,
        } => {
            let Some(peer) = pf_peer else {
                // Unreachable through config validation, and an
                // `expect` here would be a panic in a loader path. A
                // refused attach with the reason named is the right
                // failure for a combination that should have been
                // caught earlier.
                error!(
                    "internal: `integrity-authority frr` reached a route source with no \
                     BGP session of its own; no authority will run and a first steer \
                     will defer. This combination is supposed to be refused at config \
                     validation"
                );
                return;
            };
            let cfg = FrrAuthorityConfig::new(
                interval_secs
                    .map(Duration::from_secs)
                    .unwrap_or(DEFAULT_INTERVAL),
                vtysh.clone(),
                upstreams.clone(),
                peer,
            );
            let mut checker =
                FrrAuthorityChecker::new(cfg, snapshot.clone(), prog.clone(), shutdown.clone())
                    .with_ledger_status(ledger_status.clone());
            if let Some(h) = completeness.clone() {
                checker = checker.with_completeness(h);
            }
            let requests = check_now
                .cloned()
                .unwrap_or_else(|| std::sync::Arc::new(tokio::sync::Notify::new()));
            // The second tier's requests reach the same channel; `notify_one`
            // is a plain call, so vpp-offload's synchronous loop can make it.
            if let Some(h) = completeness {
                let n = requests.clone();
                h.set_check_requester(move || n.notify_one());
            }
            checker = checker.with_check_requests(requests);
            tasks.push(runtime.spawn(async move { checker.run().await }));
        }
    }
}

/// Forwarding-feed source. The controller spawns at most one route
/// source: operators pick `bmp` or `bgp` via `route-source ...`.
/// `Bgp` is the recommended choice today because bird lacks RFC 9069
/// Loc-RIB BMP, see `route_source_bgp.rs` module docs.
///
/// The `peer_acl` / `expected_peer_ip` fields carry the
/// authorization opt-in declared in the operator config. The config
/// parser already enforces "loopback default-allow, non-loopback
/// requires opt-in"; the controller passes the parsed ACL into the
/// listener so the runtime `accept()` filter can reject sources
/// outside the declared CIDRs before any BMP/BGP framing starts.
#[derive(Debug, Clone)]
pub enum RouteSourceConfig {
    Bmp {
        listen: SocketAddr,
        /// When true, the BmpStation rejects any RouteMonitoring
        /// frame whose peer_type is not `LocalRib` (RFC 9069 peer
        /// type 3). Required for safe forwarding use against
        /// emitters that send pre/post-policy streams.
        require_loc_rib: bool,
        /// CIDR ACL applied to the source IP of every accepted TCP
        /// connection. Empty means "loopback-only" (the config
        /// parser only permits empty when the listen address is
        /// itself loopback).
        peer_acl: Vec<ipnet::IpNet>,
        /// The accounts whose sockets on this host may connect, resolved
        /// by the caller before anything is attached, since the
        /// resolution can fail. See [`crate::fib::local_peer`].
        local_peers: LocalPeers,
    },
    Bgp {
        listen: SocketAddr,
        local_as: u32,
        peer_as: u32,
        router_id: Ipv4Addr,
        /// CIDR ACL, same semantics as the BMP variant.
        peer_acl: Vec<ipnet::IpNet>,
        /// Optional pin on the peer's source IP. When set, an
        /// accepted connection whose source IP differs is closed
        /// before the BGP OPEN exchange.
        expected_peer_ip: Option<IpAddr>,
        /// Same as the BMP variant's.
        local_peers: LocalPeers,
        /// Install a `local <listen>/32 dev lo` kernel route (AnyIP)
        /// before binding, remove it on shutdown. See the `anyip`
        /// module docs for the FRR pairing this exists for.
        anyip: bool,
    },
}

/// Grace period for tasks to drain after `cancel()` fires. Netlink
/// reader and programmer should both unwind well within this.
///
/// The programmer's unwind includes the rest of a GC or `PeerDown` it
/// was partway through (`FibProgrammer::run`), at most one walk: a whole
/// 1M-route `PeerDown` took 1.7-2.0 s in one call in a Linux VM on Apple
/// silicon, and slower cores take longer. What does not fit is left
/// undone, as it would have been had the old single call outrun the
/// runtime's own shutdown.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// v0.2.2: starting backoff between route-source listener restart
/// attempts. Doubles up to [`LISTENER_BACKOFF_MAX`] then plateaus.
const LISTENER_BACKOFF_INITIAL: Duration = Duration::from_secs(1);

/// v0.2.2: ceiling on the listener restart backoff. After a transient
/// bind failure (TIME_WAIT, port held by orphan, etc.), we want to
/// retry promptly. After a sustained failure (real port conflict), we
/// don't want to spam the kernel, 60 s is operator-readable in the
/// log without being too loud.
const LISTENER_BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Cadence of the AnyIP reconcile task. The per-retry ensure in the
/// listener loop only runs when `BgpListener::run` *exits*, and a
/// flushed route doesn't make a bound listener exit — the socket
/// stays bound, SYNs silently stop being delivered locally, and the
/// session dies on hold-timer with nothing to restart the loop
/// (review finding, PR #196). A periodic replace is the signal-free
/// fix: one netlink round-trip every 30 s, idempotent, and the feed
/// heals within one FRR connect-retry of the route coming back.
const ANYIP_RECONCILE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum ControllerError {
    #[error("tokio runtime build failed: {0}")]
    Runtime(#[from] std::io::Error),
    #[error("programmer setup failed: {0}")]
    Programmer(#[from] ProgrammerError),
    #[error("anyip listen-address setup failed: {0}")]
    Anyip(#[from] crate::fib::anyip::AnyipError),
}

pub struct RouteController {
    /// `Option` so we can take it out and drop it deliberately in
    /// `shutdown()`. `Runtime::drop` on a running runtime panics if
    /// we're inside one of its own tasks, so we explicitly
    /// `shutdown_timeout` rather than rely on Drop.
    runtime: Option<Runtime>,
    shutdown_token: CancellationToken,
    /// Apart from `tasks` because the preserving stop (`Drop`) waits for
    /// it too, not only `shutdown()`: at shutdown it finishes a GC or
    /// `PeerDown` it is partway through, and that stop leaves the
    /// dataplane forwarding on what it wrote.
    programmer_task: Option<JoinHandle<()>>,
    tasks: Vec<JoinHandle<()>>,

    neigh_handle: NeighborResolveHandle,
    prog_handle: FibProgrammerHandle,
    /// Shared snapshot from the integrity checker. `None` when the
    /// checker isn't enabled (no route source → no bird to ask, or
    /// `integrity-authority none` → nothing local to ask).
    integrity: Option<SharedSnapshot>,
    /// The operator declared `integrity-authority none`: there is a
    /// route source but no local authority for the mirror, so no
    /// comparison runs. Distinct from `integrity: None` with no route
    /// source, because the health surface says something different —
    /// "not attested by choice" versus "nothing to attest".
    authority_declared_none: bool,
    /// `Some` when this controller installed an AnyIP local route for
    /// the BGP listener; removed during `shutdown()` so the route's
    /// lifetime never exceeds the daemon's.
    anyip_addr: Option<Ipv4Addr>,
    /// The route ledger's status, shared with the programmer and the
    /// authorities; read by the health and metrics surfaces.
    ledger_status: SharedLedgerStatus,
    /// The configured route source's ledger identity, which a preserving
    /// stop writes into the ledger. `None` with no route source: there is
    /// nothing a ledger could be matched against.
    ledger_identity: Option<String>,
    /// What the neighbour resolver publishes about itself; read by the
    /// `neigh-resolver` health row and the metrics.
    neigh_status: SharedResolverStatus,
    /// `route-ledger-replica`'s threads: stopped before the runtime goes.
    replica_workers: Vec<crate::fib::replica::Worker>,
    /// `route-ledger-replica push`, for the push a clean stop makes, and
    /// the gate it closes on the periodic pusher first.
    replica_push: Option<(
        crate::fib::replica::PushConfig,
        crate::fib::replica::SharedReplicaStatus,
        std::sync::Arc<crate::fib::replica::PushGate>,
    )>,
}

/// The route ledger, for [`RouteController::start`]: the seed a start
/// accepted, and where its status is reported.
pub struct LedgerWiring {
    /// Seed the mirror from this before serving any route event.
    pub seed: Option<RouteLedger>,
    pub status: SharedLedgerStatus,
    /// See [`RouteController::preserve_route_ledger`].
    pub identity: Option<String>,
    /// `dry-run`'s gate: the programmer lets an `until-seeded` hold go when
    /// the mirror is whole ([`crate::dry_run_gate`]). `None` in harnesses.
    pub dry_run: Option<crate::dry_run_gate::DryRunGate>,
    /// `route-ledger-replica`. Default: neither role.
    pub replica: ReplicaWiring,
}

/// `route-ledger-replica`, for [`RouteController::start`]
/// ([`crate::fib::replica`]).
#[derive(Default)]
pub struct ReplicaWiring {
    /// `push`: snapshot the mirror every interval and push it.
    pub push: Option<crate::fib::replica::PushConfig>,
    /// `listen`: keep pushes, and adopt the kept one at the route
    /// source's first connect.
    pub listen: Option<crate::fib::replica::ListenConfig>,
    pub status: Option<crate::fib::replica::SharedReplicaStatus>,
}

/// What a preserving stop did with the ledger, for the caller's log and
/// event.
#[derive(Debug)]
pub enum Preserved {
    Written {
        counts: crate::fib::route_ledger::LedgerCounts,
        bytes: usize,
        /// Routes in it that no live session had re-confirmed by the stop
        /// carry an older confirmation time than the write.
        confirmed_at_unix: u64,
        written_at_unix: u64,
        /// See [`crate::fib::route_ledger::LedgerMeta::attested`].
        attested: bool,
        encode: Duration,
        write: Duration,
    },
    NotWritten(String),
}

/// The external route feed and the authority the integrity checker
/// validates the resulting mirror against. One struct because they are
/// two halves of one decision — where the routes come from, and what
/// counts as the truth to check them against — and pairing them keeps
/// `start()` under the argument-count lint (which only the cross-clippy
/// job sees, since this file is `cfg(target_os = "linux")`).
pub struct RouteFeed {
    /// `Some(...)` when `route-source bmp|bgp ...` was configured;
    /// `None` runs without a live feed (test harnesses).
    pub source: Option<RouteSourceConfig>,
    /// Which authority the integrity checker cross-checks against. See
    /// [`IntegrityAuthoritySpec`]; absent in config ⇒ `Birdc` default,
    /// resolved by the caller.
    pub integrity_authority: IntegrityAuthoritySpec,
    /// Where the programmer publishes each prefix's origin AS, when flow
    /// export needs AS numbers.
    pub asn_table: Option<std::sync::Arc<packetframe_common::fib::asn::AsnTable>>,
    /// `ecmp-max-local-pref`: above it a prefix installs one path, not an
    /// ECMP group. `None` when the directive is absent.
    pub ecmp_max_local_pref: Option<u32>,
}

/// The operator's instructions to the neighbour resolver: which
/// connected prefixes to fast-path, whether to synthesize a default
/// route, and which interfaces are in IX mode (no proactive probes).
/// One struct for the same reason as [`RouteFeed`]: they are all
/// resolver policy, and folding them keeps `start()` under the
/// argument-count lint the cross-clippy job enforces on this
/// Linux-only file.
#[derive(Default)]
pub struct ResolverPolicy {
    pub local_prefixes: Vec<LocalPrefixSpec>,
    pub fallback_default: Option<FallbackDefaultSpec>,
    /// Interface names (not ifindexes; the platform recreates bridges)
    /// on which the resolver must never issue its `NUD_NONE` kick.
    pub ix_interfaces: Vec<String>,
    /// Where the programmer reports the connected routes it hands to the
    /// kernel, to be judged for a one-way fast path
    /// ([`crate::fib::one_way`]).
    pub one_way: Option<crate::fib::one_way::SharedOneWay>,
}

/// The handles a second forwarding tier registers before attach — how
/// complete the mirror is, and whether the feed's transport session is
/// up. One struct because they are created together (the loader),
/// stored together (both modules), and consumed together (here).
#[derive(Default)]
pub struct SecondTierSignals {
    pub completeness: Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
    pub feed_session: Option<std::sync::Arc<packetframe_common::fib::FeedSession>>,
}

impl RouteController {
    /// Build and start the controller. `bpffs_root` is the same
    /// `global.bpffs_root` path the loader pins maps under; the
    /// programmer opens each map from its corresponding pin.
    ///
    /// `route_source` is `Some(...)` when the operator configured
    /// `route-source bmp ...` or `route-source bgp ...`; the
    /// controller then spawns the matching listener as a third task
    /// alongside the resolver + programmer. `None` runs without a
    /// live route source, useful for test harnesses that drive the
    /// programmer directly via its `FibProgrammerHandle`.
    pub fn start(
        bpffs_root: &Path,
        feed: RouteFeed,
        policy: ResolverPolicy,
        fdb_pin_chains: std::collections::HashMap<u32, (u32, u16)>,
        route_sink: Option<std::sync::Arc<dyn packetframe_common::fib::ResolvedRouteSink>>,
        signals: SecondTierSignals,
        ledger: LedgerWiring,
    ) -> Result<Self, ControllerError> {
        let LedgerWiring {
            seed,
            status: ledger_status,
            identity: ledger_identity,
            dry_run,
            replica,
        } = ledger;
        let RouteFeed {
            source: route_source,
            integrity_authority,
            asn_table,
            ecmp_max_local_pref,
        } = feed;
        let ResolverPolicy {
            local_prefixes,
            fallback_default,
            ix_interfaces,
            one_way,
        } = policy;
        let SecondTierSignals {
            completeness,
            feed_session,
        } = signals;
        // Dedicated runtime. `worker_threads(2)` keeps task count to
        // what Phase 3 actually needs; the resolver, programmer, and
        // BMP station are all I/O-bound so CPU is never the limit.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("packetframe-fib")
            // A no-op for the workers, which start here, before
            // vpp-offload has derived a set (its publish finds them by
            // name); it is what places a blocking-pool thread started
            // afterwards, whichever thread asked for it.
            .on_thread_start(packetframe_common::placement::join)
            .build()
            .map_err(ControllerError::Runtime)?;

        let shutdown_token = CancellationToken::new();
        let nexthops = FibProgrammer::open_nexthops(bpffs_root)?;
        let fib_v4 = FibProgrammer::open_fib_v4(bpffs_root)?;
        let fib_v6 = FibProgrammer::open_fib_v6(bpffs_root)?;
        let ecmp_groups = FibProgrammer::open_ecmp_groups(bpffs_root)?;
        let cache_cfg = FibProgrammer::open_fib_cache_cfg(bpffs_root)?;

        let (resolver, events_rx, neigh_handle) =
            NetlinkNeighborResolver::new(shutdown_token.clone());
        // Phase 3.9 fix: pass the resolve handle through so
        // FibProgrammer::register() can kick proactive resolution on
        // every newly-allocated nexthop. Pre-fix this was wired but
        // never called, leaving nexthops dependent on multicast events
        // that don't fire for stable REACHABLE kernel entries.
        let (mut programmer, prog_handle) = FibProgrammer::new_with_resolver(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            Some(cache_cfg),
            events_rx,
            shutdown_token.clone(),
            Some(neigh_handle.clone()),
        );
        // Registered before the programmer is spawned, which is the only
        // window `set_route_sink` accepts: a sink attached afterwards
        // would have missed every route resolved in the meantime, and a
        // second tier silently short those prefixes is the shape of bug
        // that reports healthy and black-holes.
        if let Some(sink) = route_sink {
            programmer.set_route_sink(sink);
            info!("second-tier route sink registered with the FibProgrammer");
        }
        // Same window: a table attached later would lack every origin
        // programmed before it.
        if let Some(table) = asn_table {
            programmer.set_asn_table(table);
            info!("origin-AS table registered with the FibProgrammer (flow export)");
        }
        if let Some(watch) = one_way {
            programmer.set_one_way_watch(watch);
        }
        // Apply the same indexing and ECMP rules to seed and live routes.
        if let Some(RouteSourceConfig::Bgp {
            listen, peer_as, ..
        }) = &route_source
        {
            programmer.set_bgp_peer(session_peer_id(*listen, *peer_as));
        }
        programmer.set_ecmp_max_local_pref(ecmp_max_local_pref);
        if let Some(cap) = ecmp_max_local_pref {
            info!(
                cap,
                "ecmp-max-local-pref: prefixes whose top tier is above it install one path"
            );
        }
        // The seed, likewise before the programmer runs: it is applied
        // ahead of every route event, so the route source spawned below
        // can connect at once — its UPDATEs queue behind the seed rather
        // than racing it. After the sink, so the second tier hears every
        // seeded route like any other install.
        programmer.set_ledger_status(ledger_status.clone());
        programmer.set_second_tier(
            completeness.clone(),
            feed_session.clone(),
            integrity_authority.attestation_scope(),
        );
        // The gate and its own handle on the pinned CFG map. Without the
        // handle an `until-seeded` hold would never end, so a failure to
        // open it is said loudly; the reload can still let it go.
        if let Some(gate) = dry_run {
            match crate::linux_impl::open_cfg_pin(bpffs_root) {
                // `integrity-authority none` runs no checker, so nothing
                // would ever attest: the End-of-RIB decides there.
                Ok(cfg) => programmer.set_dry_run_gate(
                    gate,
                    cfg,
                    !matches!(integrity_authority, IntegrityAuthoritySpec::None),
                ),
                Err(e) => tracing::error!(
                    error = %e,
                    "dry-run: cannot open the CFG map for the programmer; an `until-seeded` \
                     hold will not end on its own (a reload with `dry-run off` ends it)"
                ),
            }
        }
        // The standby's replica, adopted at the route source's first
        // connect if the mirror is still empty then.
        if let (Some(l), Some(status)) = (&replica.listen, &replica.status) {
            programmer.set_replica_adopter(crate::fib::replica::Adopter {
                path: l.path(),
                exp: l.exp.clone(),
                status: status.clone(),
            });
        }
        if let Some(seed) = seed {
            programmer.set_seed(seed);
            // Told to the second tier before the route source can
            // connect, through the handle its gates already read: the
            // mirror is not a table loading from empty. Cleared by the
            // route source's first GC (`mark_reconciled`).
            if let Some(h) = &feed_session {
                h.mark_mirror_seeded();
            }
        }

        // v0.2.1: enable the connected fast-path when the operator
        // declared at least one `local-prefix`. The resolver gets the
        // FibProgrammer handle so it can synthesize per-/32
        // RouteEvent::Add events directly (sibling to the BgpListener
        // / BmpStation paths), reusing the existing nexthop-resolution
        // pipeline. Empty list → no-op.
        let resolver = if local_prefixes.is_empty() {
            resolver
        } else {
            resolver.with_local_prefixes(local_prefixes, prog_handle.clone())
        };
        // v0.2.1 issue #31: optional synthetic 0.0.0.0/0. Unused unless
        // the operator declared `fallback-default`.
        let resolver = match fallback_default {
            Some(spec) => resolver.with_fallback_default(spec, prog_handle.clone()),
            None => resolver,
        };
        // v0.2.9: FDB-pinned direct-to-port egress. Empty map = no-op.
        let resolver = if fdb_pin_chains.is_empty() {
            resolver
        } else {
            resolver.with_fdb_pin(fdb_pin_chains, prog_handle.clone())
        };
        // IX mode: no proactive kick on these interfaces (declared by
        // the neigh-snoop module's `bridge <x> ix-mode`). Empty = today.
        let resolver = if ix_interfaces.is_empty() {
            resolver
        } else {
            info!(
                ifaces = ?ix_interfaces,
                "ix-mode interfaces: proactive neighbour probes suppressed on them"
            );
            resolver.with_ix_interfaces(ix_interfaces)
        };

        // Every resync and every restarted incarnation tells the
        // programmer to re-probe what it holds unresolved: the kernel may
        // have resolved it while the resolver was not listening.
        let resolver = resolver.with_reprobe_target(prog_handle.clone());
        let neigh_status = resolver.status();
        // `run` supervises: it restarts an incarnation that exits or
        // stops making progress, and returns only at shutdown. Before
        // 2026-10-07 this spawned one incarnation and logged a single
        // WARN if it ended — and nothing at all if it hung.
        let resolver_task = runtime.spawn(resolver.run());
        let programmer_task = runtime.spawn(async move { programmer.run().await });

        let mut tasks = vec![resolver_task];

        // Spawn the configured route-source feed (BMP or BGP). The
        // integrity checker spawns alongside any feed because both
        // depend on a live bird to cross-check against.
        let mut integrity: Option<SharedSnapshot> = None;
        let mut anyip_installed: Option<Ipv4Addr> = None;
        match route_source {
            Some(RouteSourceConfig::Bmp {
                listen,
                require_loc_rib,
                peer_acl,
                local_peers,
            }) => {
                let snapshot = shared_snapshot();
                // Spawn the checker only when a LOCAL authority is named.
                // `integrity-authority none` still allocates the snapshot
                // (the BMP stall gate reads it) but runs no comparison:
                // there is no local RIB that is this mirror's authority,
                // so a birdc comparison would be against the wrong
                // reference — the 6.8-million-percent "drift" the shadow
                // reported for months.
                spawn_authority(
                    &integrity_authority,
                    // No BGP session feeds a BMP mirror, so there is no
                    // peer whose export policy could be validated —
                    // which is exactly why config validation refuses
                    // `integrity-authority frr` here. `None` cannot
                    // reach the FRR arm.
                    None,
                    None,
                    &snapshot,
                    &prog_handle,
                    &completeness,
                    &ledger_status,
                    &shutdown_token,
                    &runtime,
                    &mut tasks,
                );

                // v0.2.2: spawn under a retry-with-backoff loop. Pre-fix,
                // a `bind` failure (TIME_WAIT after a quick restart) would
                // exit `run()` with `Err(...)`, the JoinHandle would
                // swallow it, and packetframe would silently keep running
                // with a dead BMP feed. Now we restart on Err, capped at
                // LISTENER_BACKOFF_MAX between attempts. Clean shutdown
                // (Ok(())) returns immediately; the cancel token check in
                // the sleep arm exits promptly on operator shutdown.
                let prog = prog_handle.clone();
                let shut = shutdown_token.clone();
                let stall = snapshot.clone();
                let peer_acl_for_spawn = peer_acl.clone();
                let local_peer_uids = local_peers.uids().to_vec();
                tasks.push(runtime.spawn(async move {
                    let mut backoff = LISTENER_BACKOFF_INITIAL;
                    loop {
                        let mut station = BmpStation::new(listen, prog.clone(), shut.clone())
                            .with_feed_session(feed_session.clone())
                            .with_stall_gate(stall.clone())
                            .with_peer_acl(peer_acl_for_spawn.clone())
                            .with_local_peers(local_peers.clone());
                        if require_loc_rib {
                            station = station.with_require_loc_rib();
                        }
                        match station.run().await {
                            Ok(()) => return,
                            Err(e) => {
                                error!(
                                    error = %e,
                                    backoff_secs = backoff.as_secs(),
                                    "BmpStation task exited with error; restarting"
                                );
                            }
                        }
                        tokio::select! {
                            _ = shut.cancelled() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(LISTENER_BACKOFF_MAX);
                    }
                }));

                integrity = Some(snapshot);

                let loopback_only = listen.ip().is_loopback() && peer_acl.is_empty();
                info!(
                    bmp_addr = %listen,
                    require_loc_rib,
                    peer_acl_entries = peer_acl.len(),
                    ?local_peer_uids,
                    auth_posture = if loopback_only { "loopback-only" } else { "allow-remote (no TCP-MD5)" },
                    "RouteController started: NetlinkNeighborResolver + FibProgrammer + BmpStation + IntegrityChecker"
                );
            }
            Some(RouteSourceConfig::Bgp {
                listen,
                local_as,
                peer_as,
                router_id,
                peer_acl,
                expected_peer_ip,
                anyip,
                local_peers,
            }) => {
                let snapshot = shared_snapshot();
                // The GC hold's way of asking the FRR authority for a
                // check now; see `FeedGcHold::check_now`.
                let check_now = std::sync::Arc::new(tokio::sync::Notify::new());
                // Spawn the checker only when a LOCAL authority is named.
                // `integrity-authority none` still allocates the snapshot
                // (the BMP stall gate reads it) but runs no comparison:
                // there is no local RIB that is this mirror's authority,
                // so a birdc comparison would be against the wrong
                // reference — the 6.8-million-percent "drift" the shadow
                // reported for months.
                spawn_authority(
                    &integrity_authority,
                    // PF's own listen address IS the FRR neighbour being
                    // attested, so the export-policy check reads it from
                    // here rather than from a directive an operator
                    // could get wrong or let drift.
                    Some(listen.ip()),
                    Some(&check_now),
                    &snapshot,
                    &prog_handle,
                    &completeness,
                    &ledger_status,
                    &shutdown_token,
                    &runtime,
                    &mut tasks,
                );

                // `anyip`: claim the phantom listen address before the
                // first bind so a fresh start binds on attempt one
                // instead of eating a backoff cycle. The ownership
                // check inside `ensure_local_route` is the hard gate:
                // an interface-owned address is an operator error the
                // paired FRR would reject too, so attach fails loudly
                // here rather than converging into a feed that can
                // never establish (same shape as vpp-offload's
                // refusal of a live loopback IP, #188).
                let anyip_addr: Option<Ipv4Addr> = if anyip {
                    let IpAddr::V4(a) = listen.ip() else {
                        // Config parse rejects `anyip` on non-v4
                        // listens; reaching here means the parser and
                        // this code disagree, which is a bug, not an
                        // operator error.
                        unreachable!("config parser permits anyip on IPv4 listens only");
                    };
                    // Outcome (created vs adopted) is irrelevant here:
                    // by contract the controller owns the route either
                    // way once start() returns.
                    let _ = runtime.block_on(crate::fib::anyip::ensure_local_route(a))?;
                    Some(a)
                } else {
                    None
                };
                anyip_installed = anyip_addr;

                // v0.2.2: same retry-with-backoff pattern as BmpStation
                // above. See that comment for rationale.
                let mut cfg = BgpListenerConfig::new(listen, local_as, peer_as, router_id);
                cfg.session = feed_session.clone();
                cfg.peer_acl = peer_acl;
                cfg.expected_peer_ip = expected_peer_ip;
                let local_peer_uids = local_peers.uids().to_vec();
                cfg.local_peers = local_peers;
                // Capture the auth-posture fields before the spawn
                // moves `cfg` into the retry loop's coroutine, the
                // post-spawn `info!` reads them and can't share with
                // the move.
                let peer_acl_entries = cfg.peer_acl.len();
                let peer_ip_log = cfg.expected_peer_ip;
                let loopback_only =
                    listen.ip().is_loopback() && peer_acl_entries == 0 && peer_ip_log.is_none();
                let prog = prog_handle.clone();
                let shut = shutdown_token.clone();
                let stall = snapshot.clone();
                // Only the FRR authority reads the upstreams FRR learns its
                // table from, so only it can say when a GC over earlier
                // routes may run; with any other there is nothing to hold
                // for, and the GC runs at End-of-RIB as it always has.
                // Made once, outside the retry loop below: it records a
                // session's end for the next listener to judge by.
                let gc_hold = matches!(integrity_authority, IntegrityAuthoritySpec::Frr { .. })
                    .then(|| FeedGcHold::new(ledger_status.clone(), snapshot.clone(), check_now));
                tasks.push(runtime.spawn(async move {
                    let mut backoff = LISTENER_BACKOFF_INITIAL;
                    loop {
                        // Self-heal the AnyIP route on every listener
                        // (re)start: a route flushed at runtime comes
                        // back on the next retry instead of wedging
                        // the feed until a daemon restart. Warn-only:
                        // the bind below is the authoritative failure
                        // signal and drives the same backoff.
                        if let Some(a) = anyip_addr {
                            if let Err(e) = crate::fib::anyip::ensure_local_route(a).await {
                                warn!(error = %e, addr = %a, "anyip: re-ensure failed");
                            }
                        }
                        let mut listener =
                            BgpListener::new(cfg.clone(), prog.clone(), shut.clone())
                                .with_stall_gate(stall.clone());
                        if let Some(hold) = &gc_hold {
                            listener = listener.with_gc_hold(hold.clone());
                        }
                        // (The flushed-while-BOUND case is covered by
                        // the reconcile task spawned below, not this
                        // loop — a bound listener gives no exit signal
                        // when the route disappears.)
                        match listener.run().await {
                            Ok(()) => return,
                            Err(e) => {
                                error!(
                                    error = %e,
                                    backoff_secs = backoff.as_secs(),
                                    "BgpListener task exited with error; restarting"
                                );
                            }
                        }
                        tokio::select! {
                            _ = shut.cancelled() => return,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(LISTENER_BACKOFF_MAX);
                    }
                }));

                // AnyIP reconcile: heal the route while the listener
                // is bound and healthy, which the retry loop above
                // structurally cannot (see ANYIP_RECONCILE_INTERVAL).
                // First tick fires immediately and is a no-op replace.
                if let Some(a) = anyip_addr {
                    let shut = shutdown_token.clone();
                    tasks.push(runtime.spawn(async move {
                        let mut tick = tokio::time::interval(ANYIP_RECONCILE_INTERVAL);
                        // One reconcile is a netlink round trip that can
                        // wait on `rtnl_lock` for longer than the interval.
                        // After one that ran late, the next is due a full
                        // interval on, not at once: the default `Burst`
                        // would replay every missed tick back to back,
                        // into the same contended lock.
                        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        loop {
                            tokio::select! {
                                _ = shut.cancelled() => return,
                                _ = tick.tick() => {
                                    if let Err(e) = crate::fib::anyip::ensure_local_route(a).await {
                                        warn!(error = %e, addr = %a, "anyip: reconcile failed");
                                    }
                                }
                            }
                        }
                    }));
                }
                integrity = Some(snapshot);

                info!(
                    bgp_addr = %listen,
                    local_as,
                    peer_as,
                    peer_acl_entries,
                    peer_ip = ?peer_ip_log,
                    ?local_peer_uids,
                    auth_posture = if loopback_only { "loopback-only" } else { "allow-remote (no TCP-MD5)" },
                    "RouteController started: NetlinkNeighborResolver + FibProgrammer + BgpListener + IntegrityChecker"
                );
            }
            None => {
                // No external feed means no session that could be down:
                // the mirror's content — local-prefix and neighbour
                // state — IS this deployment's whole world, and it is
                // resident the moment the resolver runs. Raised once
                // and never lowered, deliberately: leaving the handle
                // at its default "down" made every release clause
                // unsatisfiable after a daemon restart, parking a
                // steered adoption forever (review finding).
                if let Some(h) = &feed_session {
                    h.set_up(true);
                    // ...and reconciled by definition: with no external
                    // feed there is no prior session whose routes could
                    // linger, so there is no GC to wait for. Without
                    // this the gate would treat a feedless deployment
                    // as permanently un-attestable.
                    h.mark_reconciled();
                }
                info!(
                    "RouteController started: NetlinkNeighborResolver + FibProgrammer \
                     (no route source, `route-source` not configured)"
                );
            }
        }

        let mut replica_workers = Vec::new();
        if let (Some(l), Some(status)) = (replica.listen, &replica.status) {
            match crate::fib::replica::spawn_listener(l, status.clone()) {
                Ok(w) => replica_workers.push(w),
                Err(e) => {
                    tracing::error!(error = %e, "route-ledger replica listener thread could not start")
                }
            }
        }
        let mut replica_push = None;
        if let (Some(p), Some(status), Some(identity)) =
            (replica.push, &replica.status, ledger_identity.clone())
        {
            let snapshot =
                replica_snapshotter(runtime.handle().clone(), prog_handle.clone(), identity);
            let gate = crate::fib::replica::PushGate::new();
            match crate::fib::replica::spawn_pusher(
                p.clone(),
                status.clone(),
                gate.clone(),
                snapshot,
            ) {
                Ok(w) => {
                    replica_workers.push(w);
                    replica_push = Some((p, status.clone(), gate));
                }
                Err(e) => {
                    tracing::error!(error = %e, "route-ledger replica pusher thread could not start")
                }
            }
        }

        Ok(Self {
            runtime: Some(runtime),
            shutdown_token,
            programmer_task: Some(programmer_task),
            tasks,
            neigh_handle,
            prog_handle,
            integrity,
            authority_declared_none: matches!(
                integrity_authority,
                packetframe_common::config::IntegrityAuthoritySpec::None
            ),
            anyip_addr: anyip_installed,
            ledger_status,
            ledger_identity,
            neigh_status,
            replica_workers,
            replica_push,
        })
    }

    /// The route ledger's status, for the health and metrics surfaces.
    pub fn ledger_status(&self) -> &SharedLedgerStatus {
        &self.ledger_status
    }

    /// The neighbour resolver's status, for the health and metrics
    /// surfaces. A snapshot: one read, so the row and the gauges agree.
    pub fn neigh_resolver_status(&self) -> ResolverStatus {
        self.neigh_status.snapshot()
    }

    /// Write the mirror's route-source advertisements to `state_dir` as
    /// the route ledger, for the next start to seed from.
    ///
    /// Only on the preserving exit (`Module::exit_preserving`), before the
    /// controller is dropped. The programmer snapshots the mirror on its
    /// own task, so the record is one consistent moment. The snapshot and
    /// the write (temp file, fsync, rename) share one deadline,
    /// [`crate::fib::route_ledger::PRESERVE_BUDGET`] from the call: this
    /// is the loader's signal thread, and neither a wedged programmer nor
    /// a wedged filesystem may hold the exit past it. Past it nothing is
    /// renamed into place ([`crate::fib::route_ledger::write_within`]) and
    /// the next start loads cold, which is what every start did before; a
    /// stop that dies mid-write likewise leaves no record rather than half
    /// of one.
    ///
    /// A walk under way (a `Resync`, a GC, a `PeerDown`) is done before the
    /// snapshot is taken, never midway: the snapshot is a command, and
    /// commands wait for walks. A walk that outlasts the budget leaves no
    /// ledger, and the drop that follows lets the programmer finish a GC
    /// or `PeerDown` before the runtime goes (see the `Drop` impl).
    pub fn preserve_route_ledger(&self, state_dir: &Path) -> Preserved {
        use crate::fib::route_ledger::{now_unix, write_within, PRESERVE_BUDGET};
        let Some(identity) = self.ledger_identity.clone() else {
            return Preserved::NotWritten(
                "no route source is configured, so no start could ever match a ledger".into(),
            );
        };
        let Some(runtime) = self.runtime.as_ref() else {
            return Preserved::NotWritten("the control plane has already shut down".into());
        };
        // No periodic push after this one's snapshot: it would be older.
        if let Some((_, _, gate)) = &self.replica_push {
            gate.close();
        }
        let prog = self.prog_handle.clone();
        let written_at_unix = now_unix();
        let started = Instant::now();
        let deadline = started + PRESERVE_BUDGET;
        let encoded = runtime.block_on(async move {
            tokio::time::timeout(
                PRESERVE_BUDGET,
                prog.encode_ledger(identity, written_at_unix),
            )
            .await
        });
        let encoded = match encoded {
            Err(_) => {
                return Preserved::NotWritten(format!(
                    "the programmer did not snapshot the mirror within {} s",
                    PRESERVE_BUDGET.as_secs()
                ))
            }
            Ok(Err(why)) => return Preserved::NotWritten(why),
            Ok(Ok(e)) => e,
        };
        let encode = started.elapsed();
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Preserved::NotWritten(format!(
                "the snapshot used the whole {} s budget, leaving none for the write",
                PRESERVE_BUDGET.as_secs()
            ));
        }
        let (counts, bytes, confirmed_at_unix, attested) = (
            encoded.counts,
            encoded.bytes.len(),
            encoded.confirmed_at_unix,
            encoded.attested,
        );
        // The standby gets this one too, the freshest it can have, unless
        // this box is not the one being fed or is still loading its table
        // (see `replica_snapshot`): the standby keeps the replica it has.
        let replica = self
            .replica_push
            .as_ref()
            .filter(|_| !encoded.unconfirmed && !encoded.loading)
            .map(|_| crate::fib::replica::Snapshot {
                bytes: encoded.bytes.clone(),
                counts,
                written_at_unix,
                confirmed_at_unix,
                attested,
                took: encode,
            });
        let started = Instant::now();
        if let Err(e) = write_within(state_dir, encoded.bytes, remaining) {
            return Preserved::NotWritten(e);
        }
        let write = started.elapsed();
        if let (Some(snap), Some((cfg, status, gate))) = (replica, &self.replica_push) {
            final_replica_push(cfg, status, gate, snap);
        }
        Preserved::Written {
            counts,
            bytes,
            confirmed_at_unix,
            written_at_unix,
            attested,
            encode,
            write,
        }
    }

    /// The last integrity check, for the module's health surface.
    ///
    /// `None` when no checker is running — no route source is
    /// configured, so there is no bird to cross-check against and no
    /// verdict to report. That is the one case the health surface
    /// prints no row for; every other case has something to say,
    /// including "nothing has compared yet".
    ///
    /// Replaces an `integrity_snapshot()` getter that had no caller
    /// anywhere in the tree: the checker compared bird against the
    /// mirror every 300 s and threw the result away, leaving a debug
    /// log as the only way to see it.
    ///
    /// `try_read` rather than a blocking one. This is called from the
    /// daemon's sync signal loop today, where blocking would be safe,
    /// but `Module::health_check` is a public surface and a blocking
    /// tokio read panics inside an async context. The writer holds this
    /// lock for a handful of field assignments once per interval, so
    /// losing the race is vanishingly rare and says so when it happens
    /// rather than being mistaken for "no check yet".
    pub fn integrity_posture(&self) -> Option<IntegrityPosture> {
        // `integrity-authority none`: a route source exists but no local
        // authority attests it, so there is a checker-shaped hole to
        // explain rather than a comparison to read. Reported as its own
        // posture — informational, not an alarm — because silence here
        // would read as "checker crashed", and a birdc comparison would
        // be against the wrong RIB.
        if self.authority_declared_none {
            return Some(IntegrityPosture::NoAuthority);
        }
        let snapshot = self.integrity.as_ref()?;
        Some(match snapshot.try_read() {
            Ok(snap) => IntegrityPosture::observe(&snap, Instant::now()),
            Err(_) => IntegrityPosture::Unread,
        })
    }

    /// Cooperative shutdown. Signals the cancellation token, awaits
    /// each task up to [`SHUTDOWN_TIMEOUT`], then tears down the
    /// runtime. Drops any tasks that blow past the timeout, they'd
    /// leak otherwise when the runtime finalizes.
    pub fn shutdown(mut self) {
        for w in &mut self.replica_workers {
            w.stop();
        }
        self.shutdown_token.cancel();
        if let Some(runtime) = self.runtime.take() {
            let anyip_addr = self.anyip_addr.take();
            let programmer = self.programmer_task.take();
            runtime.block_on(async {
                for task in programmer.into_iter().chain(self.tasks.drain(..)) {
                    drain_task(task).await;
                }
                // After the listener has drained: remove the AnyIP
                // route this controller installed. Best-effort — an
                // already-absent route is success — so shutdown never
                // wedges on kernel state someone else cleaned up.
                if let Some(a) = anyip_addr {
                    if let Err(e) = crate::fib::anyip::remove_local_route(a).await {
                        warn!(error = %e, addr = %a, "anyip: route removal failed during shutdown");
                    }
                }
            });
            runtime.shutdown_timeout(Duration::from_secs(2));
        }
        info!("RouteController shut down");
    }

    /// Handle for proactive neighbor resolution. Clone freely; each
    /// clone posts to the same underlying queue.
    pub fn neighbor_handle(&self) -> NeighborResolveHandle {
        self.neigh_handle.clone()
    }

    /// Handle for nexthop registration + future route commands. Clone
    /// freely.
    pub fn programmer_handle(&self) -> FibProgrammerHandle {
        self.prog_handle.clone()
    }
}

/// The pusher's snapshot: the record a clean stop would write, taken on
/// the programmer. Spawned on the runtime and waited for over a std
/// channel, not with a tokio timer: the pusher is a std thread, and a
/// timer polled from it after the runtime has shut down panics (an abort
/// in the release build).
fn replica_snapshotter(
    rt: tokio::runtime::Handle,
    prog: FibProgrammerHandle,
    identity: String,
) -> impl FnMut() -> Result<crate::fib::replica::Pushable, String> + Send + 'static {
    use crate::fib::replica::SNAPSHOT_BUDGET;
    move || {
        let deadline = Instant::now() + SNAPSHOT_BUDGET;
        let written_at_unix = crate::fib::route_ledger::now_unix();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let prog = prog.clone();
        let identity = identity.clone();
        // A box not being fed has nothing to push, which is not a failure.
        rt.spawn(async move {
            let _ = tx.send(
                prog.replica_snapshot_until(identity, written_at_unix, deadline)
                    .await,
            );
        });
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Ok(Err(nothing))) => Ok(Err(nothing)),
            Ok(Ok(Ok(e))) => Ok(Ok(crate::fib::replica::Snapshot {
                bytes: e.bytes,
                counts: e.counts,
                written_at_unix,
                confirmed_at_unix: e.confirmed_at_unix,
                attested: e.attested,
                took: e.took,
            })),
            Ok(Err(why)) => Err(format!("no snapshot: {why}")),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Err(format!(
                "the programmer did not snapshot the mirror within {} s (a walk under way?)",
                SNAPSHOT_BUDGET.as_secs()
            )),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("the programmer has shut down".into())
            }
        }
    }
}

/// A clean stop's push of the ledger it just wrote, bounded by
/// [`crate::fib::replica::FINAL_PUSH_BUDGET`] on a helper thread: past it
/// the stop goes on, and the standby keeps the replica it had. It waits
/// its turn behind a periodic push already under way, so that older one
/// cannot land after it.
fn final_replica_push(
    cfg: &crate::fib::replica::PushConfig,
    status: &crate::fib::replica::SharedReplicaStatus,
    gate: &std::sync::Arc<crate::fib::replica::PushGate>,
    snap: crate::fib::replica::Snapshot,
) {
    use crate::fib::replica::{push_final, record_push, FINAL_PUSH_BUDGET};
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let spawned = {
        let cfg = cfg.clone();
        let gate = gate.clone();
        std::thread::Builder::new()
            .name("pf-ledger-replica-fin".into())
            .spawn(move || {
                let r = push_final(&cfg, &gate, &snap).map(|t| Ok((snap, t)));
                let _ = tx.send(r);
            })
    };
    let outcome = match spawned {
        Err(e) => Err(format!("could not start the push thread: {e}")),
        Ok(_) => match rx.recv_timeout(FINAL_PUSH_BUDGET + Duration::from_millis(500)) {
            Ok(r) => r,
            Err(_) => Err(format!(
                "did not finish within its {} s budget at the stop",
                FINAL_PUSH_BUDGET.as_secs()
            )),
        },
    };
    record_push(status, outcome);
}

/// Wait up to [`SHUTDOWN_TIMEOUT`] for a cancelled controller task to
/// return, and say so if it does not or if it panicked.
async fn drain_task(task: JoinHandle<()>) {
    match tokio::time::timeout(SHUTDOWN_TIMEOUT, task).await {
        Ok(Ok(())) => {}
        Ok(Err(join_err)) => {
            warn!(error = %join_err, "controller task panicked during shutdown");
        }
        Err(_) => {
            warn!(
                "controller task did not drain within {} s; forcing drop",
                SHUTDOWN_TIMEOUT.as_secs()
            );
        }
    }
}

/// The §8.5 preserve-attach exit (SIGTERM/SIGINT) drops modules
/// without calling `detach`, so [`RouteController::shutdown`] never
/// runs on the *normal* stop path — and the AnyIP route survived
/// every ordinary `systemctl stop` (review finding, PR #196). The
/// pins are meant to outlive the process; the AnyIP route is not: it
/// serves only this daemon's listener, a dead listener answers
/// nothing on the phantom address anyway, and the next start with
/// `anyip` re-installs it before the first bind. So Drop removes it.
///
/// Ordering matters: the runtime is torn down FIRST so the reconcile
/// task cannot re-install the route between our removal and process
/// exit; the removal then runs on a throwaway current-thread runtime.
/// After an explicit `shutdown()` both fields are already `None` and
/// this is a no-op. Drop runs on the daemon's signal-loop thread,
/// never inside a tokio context, so `shutdown_timeout`/`block_on`
/// here cannot panic on nested-runtime rules.
///
/// Before the runtime goes, the programmer is given up to
/// [`SHUTDOWN_TIMEOUT`] to return, as `shutdown()` gives every task.
/// This is the stop that leaves the dataplane forwarding on the FIB
/// the programmer wrote, and a GC or `PeerDown` it is partway through is
/// finished before it returns. `shutdown_timeout` alone would not wait
/// for that: once a worker sees the runtime shutting down it drops every
/// task not being polled at that moment, and a walk between its chunks
/// is not, so the programmer might never see its cancellation. Nor are
/// its two seconds much room for the rest of a full-table walk, which
/// took about that long whole on Apple-silicon cores.
impl Drop for RouteController {
    fn drop(&mut self) {
        let Some(runtime) = self.runtime.take() else {
            return; // explicit shutdown() already ran
        };
        for w in &mut self.replica_workers {
            w.stop();
        }
        self.shutdown_token.cancel();
        if let Some(task) = self.programmer_task.take() {
            runtime.block_on(drain_task(task));
        }
        runtime.shutdown_timeout(Duration::from_secs(2));
        if let Some(addr) = self.anyip_addr.take() {
            match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => {
                    if let Err(e) = rt.block_on(crate::fib::anyip::remove_local_route(addr)) {
                        warn!(error = %e, %addr, "anyip: route removal failed during drop");
                    }
                }
                Err(e) => {
                    warn!(error = %e, %addr, "anyip: no runtime for route removal during drop");
                }
            }
        }
    }
}
