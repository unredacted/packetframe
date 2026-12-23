//! FibProgrammer integration test (Option F, Phase 3.7 Slice B).
//!
//! Exercises the programmer's route-side write path end-to-end
//! against real BPF maps: Add / Del / PeerDown / ECMP dedup /
//! refcounted nexthop recycling. Not a "BMP mock test" as originally
//! scoped, constructing valid BMP byte streams from scratch is its
//! own sub-project, and the real value is proving the programmer
//! writes the right bits into the BPF maps when fed RouteEvents,
//! which is exactly what the `apply_route_event` handle does.
//!
//! **Map-handle duplication.** The programmer takes ownership of
//! `Array<MapData, _>` handles via `Ebpf::take_map`, after which
//! the test can't read those maps via the same `Ebpf`. Solution:
//! pin each map to a bpffs tempdir first, then have both the
//! programmer and the test open independent `MapData::from_pin`
//! handles for the same pin path. Both FDs reference the same
//! kernel map; writes from one are visible to the other.
//!
//! Runs under CAP_BPF + CAP_NET_ADMIN. `#[ignore]`-gated; CI qemu
//! job runs it via `sudo -E cargo test -- --ignored`.

#![cfg(target_os = "linux")]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll};
use std::time::Duration;

use aya::maps::lpm_trie::Key as LpmKey;
use aya::maps::{Array, LpmTrie, Map, MapData};
use aya::Ebpf;
use packetframe_common::events;
use packetframe_common::fib::{IpPrefix, NeighEvent, PeerId, ResolvedRouteSink, RouteEvent};
use packetframe_fast_path::aligned_bpf_copy;
use packetframe_fast_path::fib::netlink_neigh::NeighborResolveHandle;
use packetframe_fast_path::fib::programmer::{
    FibProgrammer, ProgrammerError, SessionRouteCounts, ECMP_GROUPS_CAP, RECLAIM_TICK,
    REPROBE_TICK, WALK_CHUNK,
};
use packetframe_fast_path::fib::resolve_watch::Probe;
use packetframe_fast_path::fib::types::{
    EcmpGroup, FibCacheCfg, FibValue, NexthopEntry, NexthopSlotClass, FIB_KIND_ECMP,
    FIB_KIND_SINGLE, NH_FAMILY_V4, NH_FAMILY_V6, NH_STATE_FAILED, NH_STATE_INCOMPLETE,
    NH_STATE_RESOLVED,
};
use tokio_util::sync::CancellationToken;

const BPFFS_ROOT: &str = "/sys/fs/bpf";
const TEST_PREFIX: &str = "pftestprog";

struct PinDirs {
    dir: PathBuf,
}

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);
static BPFFS_MOUNT: Once = Once::new();

/// bpffs superblock magic (`include/uapi/linux/magic.h`).
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

fn bpffs_already_mounted() -> bool {
    let path = match std::ffi::CString::new(BPFFS_ROOT) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut st) } != 0 {
        return false;
    }
    // `f_type` differs in width and signedness across libc/arch.
    #[allow(clippy::unnecessary_cast)]
    let f_type = st.f_type as i64;
    f_type == BPF_FS_MAGIC
}

/// Ensure `/sys/fs/bpf` exists and has bpffs mounted on it. GitHub's
/// hosted Ubuntu runner already has this; virtme-ng's VM does not, so
/// we mount it ourselves. Best-effort: errors are tolerated, the
/// subsequent `create_dir_all` / `pin` call will surface the real
/// problem with a clearer message.
///
/// Only mounts when bpffs genuinely isn't there. Linux stacks mounts on
/// the same mountpoint, so mounting unconditionally would shadow a live
/// packetframe's pinned maps with an empty instance for the rest of the
/// boot — this test binary ships in the on-router bundle, where that
/// would be a production incident rather than a test failure. Same guard
/// in `fib_comparison.rs` and `route_source_bgp_addpath.rs`; each
/// `tests/*.rs` is its own crate, so the helper can't be shared without
/// the `tests/common/` refactor noted below.
fn ensure_bpffs_mounted() {
    BPFFS_MOUNT.call_once(|| {
        if bpffs_already_mounted() {
            return;
        }
        let _ = std::fs::create_dir_all(BPFFS_ROOT);
        let _ = std::process::Command::new("mount")
            .args(["-t", "bpf", "bpf", BPFFS_ROOT])
            .status();
    });
}

impl PinDirs {
    fn setup() -> Self {
        ensure_bpffs_mounted();
        // Unique per-invocation subdir under bpffs. The test binary PID
        // is shared across parallel #[test] fns, so include an atomic
        // counter to disambiguate concurrent harness instances.
        let unique = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(BPFFS_ROOT).join(format!(
            "{TEST_PREFIX}-{}-{}",
            std::process::id(),
            unique
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir bpffs subdir");
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for PinDirs {
    fn drop(&mut self) {
        // Unpin every map, then the directories. Recursive: the tests that
        // pin the production layout (`fast-path/maps/<NAME>`) nest theirs,
        // and a flat sweep left each of them and its maps pinned (three a
        // run on the lab EFG, 2026-11-04).
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Load the fast-path ELF, pin the four PacketFrame FIB maps under the
/// test's bpffs subdir, and return the pinned `Ebpf` so the maps
/// stay alive after `take_map` hands them to the programmer.
fn load_and_pin(pins: &PinDirs) -> Ebpf {
    let bytes = aligned_bpf_copy();
    pin_fib_maps(pins, Ebpf::load(&bytes).expect("Ebpf::load"))
}

/// [`load_and_pin`] with FIB_V4 created at `entries` slots rather than
/// the compiled maximum, so a test can reach its capacity.
fn load_and_pin_fib_v4_sized(pins: &PinDirs, entries: u32) -> Ebpf {
    let bytes = aligned_bpf_copy();
    let ebpf = aya::EbpfLoader::new()
        .set_max_entries("FIB_V4", entries)
        .load(&bytes)
        .expect("EbpfLoader::load");
    pin_fib_maps(pins, ebpf)
}

fn pin_fib_maps(pins: &PinDirs, ebpf: Ebpf) -> Ebpf {
    for name in [
        "NEXTHOPS",
        "FIB_V4",
        "FIB_V6",
        "ECMP_GROUPS",
        "FIB_CACHE_CFG",
    ] {
        let path = pins.path(name);
        ebpf.map(name)
            .unwrap_or_else(|| panic!("{name} map missing from ELF"))
            .pin(&path)
            .unwrap_or_else(|e| panic!("pin {name} at {}: {e}", path.display()));
    }
    ebpf
}

/// Open a typed `Array<MapData, T>` handle by re-opening the pinned
/// map. Each call produces a fresh FD pointing at the same kernel
/// map as every other handle (including the one held by the
/// programmer).
fn open_array<T: aya::Pod>(path: &Path) -> Array<MapData, T> {
    let map_data = MapData::from_pin(path)
        .unwrap_or_else(|e| panic!("MapData::from_pin({}): {e}", path.display()));
    Array::try_from(Map::Array(map_data))
        .unwrap_or_else(|e| panic!("Array::try_from({}): {e}", path.display()))
}

fn open_lpm_v4(path: &Path) -> LpmTrie<MapData, [u8; 4], FibValue> {
    let map_data = MapData::from_pin(path).expect("LpmTrie from_pin");
    LpmTrie::try_from(Map::LpmTrie(map_data)).expect("LpmTrie try_from")
}

/// FIB_V4 through a descriptor without write access (`BPF_OBJ_GET` with
/// `BPF_F_RDONLY`), so every write the programmer makes through it, one
/// entry or a batch, fails in the kernel with `EPERM` while its other
/// maps take writes as usual.
fn open_lpm_v4_read_only(path: &Path) -> LpmTrie<MapData, [u8; 4], FibValue> {
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    #[repr(C)]
    struct ObjGet {
        pathname: u64,
        bpf_fd: u32,
        file_flags: u32,
    }
    const BPF_OBJ_GET: libc::c_long = 7;
    const BPF_F_RDONLY: u32 = 1 << 3;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("pin path");
    let attr = ObjGet {
        pathname: c.as_ptr() as u64,
        bpf_fd: 0,
        file_flags: BPF_F_RDONLY,
    };
    // SAFETY: a valid `bpf_attr` for BPF_OBJ_GET; `c` outlives the call.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_OBJ_GET,
            &attr as *const ObjGet,
            std::mem::size_of::<ObjGet>(),
        )
    };
    assert!(
        fd >= 0,
        "BPF_OBJ_GET read-only: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: a descriptor the kernel just returned, owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    LpmTrie::try_from(Map::LpmTrie(MapData::from_fd(fd).expect("from_fd"))).expect("LpmTrie")
}

/// How [`ProgrammerHarness::seeded_with`]'s programmer writes a seed's FIB
/// entries.
#[derive(Debug, Clone, Copy)]
enum SeedWrites {
    /// In batches, as the daemon does.
    Batched,
    /// One syscall per entry, as on a kernel without batched updates.
    OneAtATime,
    /// Batched or not, into a FIB_V4 that refuses every write
    /// ([`open_lpm_v4_read_only`]).
    V4Refused { batched: bool },
}

fn open_lpm_v6(path: &Path) -> LpmTrie<MapData, [u8; 16], FibValue> {
    let map_data = MapData::from_pin(path).expect("LpmTrie from_pin");
    LpmTrie::try_from(Map::LpmTrie(map_data)).expect("LpmTrie try_from")
}

/// What the second tier was told, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SinkCall {
    Resolved(IpPrefix, Vec<IpAddr>),
    Withdrawn(IpPrefix),
    NeighResolved(IpAddr, [u8; 6], u32),
    NeighLost(IpAddr),
}

/// A [`ResolvedRouteSink`] that records rather than forwards.
///
/// Ordering matters as much as content here — a withdrawal announced
/// before the mirror commit that produced it, or a resolve announced for
/// a set the programmer then failed to install, are the two bugs this
/// seam can have — so the recording is a `Vec`, not a map.
#[derive(Default)]
struct RecordingSink {
    calls: std::sync::Mutex<Vec<SinkCall>>,
}

impl RecordingSink {
    fn calls(&self) -> Vec<SinkCall> {
        self.calls.lock().expect("sink mutex").clone()
    }
}

impl ResolvedRouteSink for RecordingSink {
    fn route_resolved(&self, prefix: IpPrefix, nexthops: &[IpAddr]) {
        self.calls
            .lock()
            .expect("sink mutex")
            .push(SinkCall::Resolved(prefix, nexthops.to_vec()));
    }
    fn route_withdrawn(&self, prefix: IpPrefix) {
        self.calls
            .lock()
            .expect("sink mutex")
            .push(SinkCall::Withdrawn(prefix));
    }
    fn neighbour_resolved(&self, nh: IpAddr, mac: [u8; 6], ifindex: u32) {
        self.calls
            .lock()
            .expect("sink mutex")
            .push(SinkCall::NeighResolved(nh, mac, ifindex));
    }
    fn neighbour_lost(&self, nh: IpAddr) {
        self.calls
            .lock()
            .expect("sink mutex")
            .push(SinkCall::NeighLost(nh));
    }
}

/// Construct a FibProgrammer with handles to the pinned maps, spawn
/// it on a fresh current-thread tokio runtime, return the handle +
/// a shutdown token + a task join handle.
struct ProgrammerHarness {
    pins: PinDirs,
    _ebpf: Ebpf,
    rt: tokio::runtime::Runtime,
    shutdown: CancellationToken,
    handle: packetframe_fast_path::fib::programmer::FibProgrammerHandle,
    task: Option<tokio::task::JoinHandle<()>>,
    /// Kept for the programmer's whole life, as the resolver's supervisor
    /// keeps it in production, whether or not the test injects
    /// `NeighEvent`s: dropping it would run every test on a closed channel.
    events_tx: tokio::sync::mpsc::Sender<NeighEvent>,
}

impl ProgrammerHarness {
    fn new() -> Self {
        Self::with_asn(None)
    }

    /// `new()`, publishing origin ASes through `asn` when it is `Some`.
    fn with_asn(asn: Option<Arc<packetframe_common::fib::asn::AsnTable>>) -> Self {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        Self::over(pins, ebpf, asn)
    }

    /// `new()` over a FIB_V4 of `entries` slots: the programmer reads its
    /// prefix budget from the map it is handed.
    fn with_fib_v4_entries(entries: u32) -> Self {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin_fib_v4_sized(&pins, entries);
        Self::over(pins, ebpf, None)
    }

    fn over(
        pins: PinDirs,
        ebpf: Ebpf,
        asn: Option<Arc<packetframe_common::fib::asn::AsnTable>>,
    ) -> Self {
        // Programmer opens the maps via from_pin. `FibProgrammer::open_*`
        // hard-codes the production pin layout
        // (`<bpffs>/fast-path/maps/<NAME>`); we pin flat under
        // `<bpffs>/pftestprog-<pid>-<n>/<NAME>` for test isolation, so
        // construct the typed handles directly here.
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = open_lpm_v4(&pins.path("FIB_V4"));
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));

        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (mut programmer, handle) = FibProgrammer::new(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            events_rx,
            shutdown.clone(),
        );
        if let Some(table) = asn {
            programmer.set_asn_table(table);
        }

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let task = rt.spawn(programmer.run());

        Self {
            pins,
            _ebpf: ebpf,
            rt,
            shutdown,
            handle,
            task: Some(task),
            events_tx,
        }
    }

    /// Variant wiring the FIB_CACHE_CFG handle into the programmer,
    /// for the destination-cache generation tests. Kept separate so
    /// the existing tests keep exercising the `new()` shortcut
    /// (cache-less construction must stay supported for harnesses).
    fn new_with_cache() -> Self {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = open_lpm_v4(&pins.path("FIB_V4"));
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));
        let cache_cfg: Array<MapData, FibCacheCfg> = open_array(&pins.path("FIB_CACHE_CFG"));
        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (programmer, handle) = FibProgrammer::new_with_resolver(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            Some(cache_cfg),
            events_rx,
            shutdown.clone(),
            None,
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let task = rt.spawn(programmer.run());
        Self {
            pins,
            _ebpf: ebpf,
            rt,
            shutdown,
            handle,
            task: Some(task),
            events_tx,
        }
    }

    /// Variant with a second-tier sink registered.
    fn with_sink() -> (Self, Arc<RecordingSink>) {
        Self::with_sink_capped(None)
    }

    /// [`Self::with_sink`], under `ecmp-max-local-pref` `cap`.
    fn with_sink_capped(cap: Option<u32>) -> (Self, Arc<RecordingSink>) {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = open_lpm_v4(&pins.path("FIB_V4"));
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));
        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (mut programmer, handle) = FibProgrammer::new(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            events_rx,
            shutdown.clone(),
        );
        let sink = Arc::new(RecordingSink::default());
        programmer.set_route_sink(sink.clone());
        programmer.set_ecmp_max_local_pref(cap);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let task = rt.spawn(programmer.run());
        (
            Self {
                pins,
                _ebpf: ebpf,
                rt,
                shutdown,
                handle,
                task: Some(task),
                events_tx,
            },
            sink,
        )
    }

    /// `with_sink`, plus a route-ledger status handle and, when given, a
    /// seed applied before the programmer serves anything — the way the
    /// controller starts it.
    fn with_seed(
        seed: Option<packetframe_fast_path::fib::route_ledger::RouteLedger>,
    ) -> (
        Self,
        Arc<RecordingSink>,
        packetframe_fast_path::fib::route_ledger::SharedLedgerStatus,
    ) {
        Self::with_seed_and_tier(seed, None, None)
    }

    /// [`Self::with_seed`], with the second tier's completeness and feed
    /// session handles registered as the controller registers them.
    fn with_seed_and_tier(
        seed: Option<packetframe_fast_path::fib::route_ledger::RouteLedger>,
        completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
        feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
    ) -> (
        Self,
        Arc<RecordingSink>,
        packetframe_fast_path::fib::route_ledger::SharedLedgerStatus,
    ) {
        Self::seeded_with(seed, completeness, feed_session, SeedWrites::Batched, None)
    }

    /// [`Self::with_seed_and_tier`], writing the seed's FIB entries as
    /// `writes` says.
    fn seeded_with(
        seed: Option<packetframe_fast_path::fib::route_ledger::RouteLedger>,
        completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
        feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
        writes: SeedWrites,
        adopter: Option<packetframe_fast_path::fib::replica::Adopter>,
    ) -> (
        Self,
        Arc<RecordingSink>,
        packetframe_fast_path::fib::route_ledger::SharedLedgerStatus,
    ) {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = match writes {
            SeedWrites::Batched | SeedWrites::OneAtATime => open_lpm_v4(&pins.path("FIB_V4")),
            SeedWrites::V4Refused { .. } => open_lpm_v4_read_only(&pins.path("FIB_V4")),
        };
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));
        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (mut programmer, handle) = FibProgrammer::new(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            events_rx,
            shutdown.clone(),
        );
        let sink = Arc::new(RecordingSink::default());
        programmer.set_route_sink(sink.clone());
        let status = packetframe_fast_path::fib::route_ledger::shared_status();
        // This harness seeds and replays a single BGP session.
        programmer.set_bgp_peer(ledger::PEER);
        programmer.set_ledger_status(status.clone());
        // The scope the harness's authority attests under, when it has one.
        let scope = completeness.as_ref().map(|_| ledger::SCOPE.to_string());
        programmer.set_second_tier(completeness, feed_session.clone(), scope);
        programmer.set_batched_fib_writes(match writes {
            SeedWrites::Batched => true,
            SeedWrites::OneAtATime => false,
            SeedWrites::V4Refused { batched } => batched,
        });
        if let Some(seed) = seed {
            programmer.set_seed(seed);
            if let Some(h) = &feed_session {
                h.mark_mirror_seeded();
            }
        }
        if let Some(a) = adopter {
            programmer.set_replica_adopter(a);
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let task = rt.spawn(programmer.run());
        (
            Self {
                pins,
                _ebpf: ebpf,
                rt,
                shutdown,
                handle,
                task: Some(task),
                events_tx,
            },
            sink,
            status,
        )
    }

    /// `with_sink` plus a detached resolver handle, so a test can watch
    /// the programmer's `request_resolve` traffic: what it asks to have
    /// resolved and when. Nothing answers those requests — the test
    /// plays the resolver by feeding `NeighEvent`s itself.
    fn with_sink_and_resolver() -> (
        Self,
        Arc<RecordingSink>,
        tokio::sync::mpsc::Receiver<IpAddr>,
    ) {
        let (h, sink, resolves, _) = Self::with_resolver_and_slow_after(None);
        (h, sink, resolves)
    }

    /// [`Self::with_sink_and_resolver`], plus the resolver's handle, whose
    /// probe log the test fills as the resolver would, and the threshold for
    /// `nexthop_resolve_slow` set to `slow_after` when given.
    fn with_resolver_and_slow_after(
        slow_after: Option<Duration>,
    ) -> (
        Self,
        Arc<RecordingSink>,
        tokio::sync::mpsc::Receiver<IpAddr>,
        NeighborResolveHandle,
    ) {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = open_lpm_v4(&pins.path("FIB_V4"));
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));
        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (resolver, resolve_rx) = NeighborResolveHandle::detached();
        let (mut programmer, handle) = FibProgrammer::new_with_resolver(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            None,
            events_rx,
            shutdown.clone(),
            Some(resolver.clone()),
        );
        let sink = Arc::new(RecordingSink::default());
        programmer.set_route_sink(sink.clone());
        if let Some(after) = slow_after {
            programmer.set_slow_resolve_after(after);
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let task = rt.spawn(programmer.run());
        (
            Self {
                pins,
                _ebpf: ebpf,
                rt,
                shutdown,
                handle,
                task: Some(task),
                events_tx,
            },
            sink,
            resolve_rx,
            resolver,
        )
    }

    /// Let the programmer run for `wait`, then return every resolve
    /// request it issued that is sitting in the detached queue. The
    /// wait happens on the harness runtime so the programmer's timers
    /// (`REPROBE_TICK`) actually fire.
    fn drain_resolves(
        &self,
        rx: &mut tokio::sync::mpsc::Receiver<IpAddr>,
        wait: Duration,
    ) -> Vec<IpAddr> {
        self.run(async move {
            tokio::time::sleep(wait).await;
            let mut out = Vec::new();
            while let Ok(ip) = rx.try_recv() {
                out.push(ip);
            }
            out
        })
    }

    /// Push a `NeighEvent` into the programmer and let it drain.
    ///
    /// The settle is a yield-and-wait rather than an ack: neigh events
    /// are a fire-and-forget channel with no reply, so there is nothing
    /// to await. 200 ms against a current-thread runtime whose only other
    /// work is this event is generous by three orders of magnitude.
    fn feed_neigh(&self, evt: NeighEvent) {
        let tx = self.events_tx.clone();
        self.run(async move {
            tx.send(evt).await.expect("neigh channel open");
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
    }

    /// Read FIB_CACHE_CFG via a fresh handle.
    fn read_cache_cfg(&self) -> FibCacheCfg {
        let arr: Array<MapData, FibCacheCfg> = open_array(&self.pins.path("FIB_CACHE_CFG"));
        arr.get(&0, 0).expect("FIB_CACHE_CFG get")
    }

    /// Block on an async call against the programmer from sync test code.
    fn run<F, T>(&self, f: F) -> T
    where
        F: std::future::Future<Output = T>,
    {
        self.rt.block_on(f)
    }

    /// Run `f` on a thread whose FIB deletes fail in the kernel (see
    /// [`fail_bpf_map_deletes_on_this_thread`]); `f` drives the programmer
    /// through [`Self::run`] like any test body. Deletes driven from any
    /// other thread, before and after, succeed.
    fn with_deletes_failing<T: Send>(&self, f: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|s| {
            s.spawn(|| {
                fail_bpf_map_deletes_on_this_thread();
                // Pin the premise: a delete from this thread fails in the
                // kernel, and not as an absent key, which the programmer
                // rightly treats as done.
                let mut probe = open_lpm_v4(&self.pins.path("FIB_V4"));
                let err = probe
                    .remove(&LpmKey::new(32, [203, 0, 113, 255]))
                    .expect_err("this thread's deletes must fail");
                assert!(
                    matches!(&err, aya::maps::MapError::SyscallError(e)
                        if e.io_error.raw_os_error() == Some(libc::EPERM)),
                    "the filter must fail deletes with EPERM, got {err:?}"
                );
                f()
            })
            .join()
            .expect("the thread whose deletes fail")
        })
    }

    /// Read FIB_V4 entry via a fresh parallel handle so we don't
    /// contend with the programmer's handle.
    fn read_fib_v4(&self, addr: [u8; 4], prefix_len: u8) -> Option<FibValue> {
        let trie = open_lpm_v4(&self.pins.path("FIB_V4"));
        let key = LpmKey::new(u32::from(prefix_len), addr);
        trie.get(&key, 0).ok()
    }

    /// FIB_V6 counterpart of [`Self::read_fib_v4`]. `open_lpm_v6` and
    /// the `fib_v6` handle were already wired for the programmer; this
    /// is the missing reader that lets tests assert on the v6 half.
    fn read_fib_v6(&self, addr: [u8; 16], prefix_len: u8) -> Option<FibValue> {
        let trie = open_lpm_v6(&self.pins.path("FIB_V6"));
        let key = LpmKey::new(u32::from(prefix_len), addr);
        trie.get(&key, 0).ok()
    }

    /// Whether FIB_V4 holds exactly `addr/prefix_len`.
    ///
    /// [`Self::read_fib_v4`] is the kernel's longest-prefix lookup, so
    /// once a covering route is installed (a default above all) it
    /// answers for every address and cannot tell whether a
    /// more-specific entry is present. This walks the keys instead.
    fn fib_v4_has(&self, addr: [u8; 4], prefix_len: u8) -> bool {
        let trie = open_lpm_v4(&self.pins.path("FIB_V4"));
        trie.keys()
            .map(|k| k.expect("FIB_V4 key walk"))
            .any(|k| k.prefix_len() == u32::from(prefix_len) && k.data() == addr)
    }

    /// FIB_V6 counterpart of [`Self::fib_v4_has`].
    fn fib_v6_has(&self, addr: [u8; 16], prefix_len: u8) -> bool {
        let trie = open_lpm_v6(&self.pins.path("FIB_V6"));
        trie.keys()
            .map(|k| k.expect("FIB_V6 key walk"))
            .any(|k| k.prefix_len() == u32::from(prefix_len) && k.data() == addr)
    }

    fn read_nexthop(&self, id: u32) -> NexthopEntry {
        let arr: Array<MapData, NexthopEntry> = open_array(&self.pins.path("NEXTHOPS"));
        arr.get(&id, 0).expect("NEXTHOPS read")
    }

    fn read_ecmp_group(&self, id: u32) -> EcmpGroup {
        let arr: Array<MapData, EcmpGroup> = open_array(&self.pins.path("ECMP_GROUPS"));
        arr.get(&id, 0).expect("ECMP_GROUPS read")
    }
}

impl Drop for ProgrammerHarness {
    fn drop(&mut self) {
        self.shutdown.cancel();
        if let Some(task) = self.task.take() {
            // Construct the timeout future *inside* the runtime context
            // so the timer's reactor lookup succeeds.
            let _ = self
                .rt
                .block_on(async { tokio::time::timeout(Duration::from_secs(2), task).await });
        }
    }
}

/// A [`ResolvedRouteSink`] that only counts, so a task can watch a walk's
/// progress through it without copying a log of every call.
#[derive(Default)]
struct CountingSink {
    resolved: AtomicUsize,
    withdrawn: AtomicUsize,
    /// One more than `withdrawn` when the first neighbour resolution was
    /// announced, so 0 means none has been: how far a walk was when the
    /// programmer served a neighbour event.
    first_neighbour_at: AtomicUsize,
}

impl ResolvedRouteSink for CountingSink {
    fn route_resolved(&self, _: IpPrefix, _: &[IpAddr]) {
        self.resolved.fetch_add(1, Ordering::SeqCst);
    }
    fn route_withdrawn(&self, _: IpPrefix) {
        self.withdrawn.fetch_add(1, Ordering::SeqCst);
    }
    fn neighbour_resolved(&self, _: IpAddr, _: [u8; 6], _: u32) {
        let at = self.withdrawn.load(Ordering::SeqCst) + 1;
        let _ = self
            .first_neighbour_at
            .compare_exchange(0, at, Ordering::SeqCst, Ordering::SeqCst);
    }
    fn neighbour_lost(&self, _: IpAddr) {}
}

/// One worker of a multi-thread runtime, held by a task blocked in a
/// synchronous wait until this is dropped: busy as far as the scheduler
/// can tell, without using any CPU.
struct HeldWorker {
    _release: std::sync::mpsc::Sender<()>,
}

impl HeldWorker {
    fn hold(rt: &tokio::runtime::Runtime) -> Self {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        rt.spawn(async move {
            let _ = held_tx.send(());
            // Returns once the sender is dropped.
            let _ = release_rx.recv();
        });
        held_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("a worker took the hold");
        Self { _release: release }
    }
}

/// Counts the polls of the future it wraps, and times the longest. A task
/// polled again has returned `Pending` in between: given its worker back
/// to the runtime.
struct CountPolls<F> {
    inner: Pin<Box<F>>,
    polls: PollCount,
    longest_ns: Arc<AtomicU64>,
}

impl<F: Future> Future for CountPolls<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        self.polls.begin();
        let started = std::time::Instant::now();
        let out = self.inner.as_mut().poll(cx);
        let took = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.longest_ns.fetch_max(took, Ordering::SeqCst);
        self.polls.end();
        out
    }
}

/// [`CountPolls`]'s count: twice the polls begun, plus one while a poll is
/// under way. One atomic, so a reader learns both at a single instant.
#[derive(Clone, Default)]
struct PollCount(Arc<AtomicUsize>);

impl PollCount {
    fn begin(&self) {
        self.0.fetch_add(3, Ordering::SeqCst);
    }

    fn end(&self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }

    /// The polls begun so far, and whether one is under way now.
    fn read(&self) -> (usize, bool) {
        let v = self.0.load(Ordering::SeqCst);
        (v / 2, v % 2 == 1)
    }

    fn polls(&self) -> usize {
        self.read().0
    }
}

/// A programmer on the controller's runtime shape, `worker_threads(2)`,
/// with one worker held ([`HeldWorker`]) before it starts. Every task a
/// test spawns then shares the programmer's worker and runs only when the
/// programmer gives it back: what the control plane's other tasks (the
/// neighbour resolver, the integrity checker, the BGP listener) see when
/// the other worker is busy too.
///
/// Field order is drop order: the held worker goes first, or the
/// runtime's shutdown would wait on it for good.
struct OneFreeWorker {
    _held: HeldWorker,
    h: ProgrammerHarness,
    sink: Arc<CountingSink>,
    status: packetframe_fast_path::fib::route_ledger::SharedLedgerStatus,
    /// Polls of the programmer's task ([`CountPolls`]).
    polls: PollCount,
    /// The longest of them, in nanoseconds.
    longest_poll_ns: Arc<AtomicU64>,
}

impl OneFreeWorker {
    fn new(seed: Option<packetframe_fast_path::fib::route_ledger::RouteLedger>) -> Self {
        let pins = PinDirs::setup();
        let ebpf = load_and_pin(&pins);
        let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
        let fib_v4 = open_lpm_v4(&pins.path("FIB_V4"));
        let fib_v6 = open_lpm_v6(&pins.path("FIB_V6"));
        let ecmp_groups: Array<MapData, EcmpGroup> = open_array(&pins.path("ECMP_GROUPS"));
        let shutdown = CancellationToken::new();
        let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
        let (mut programmer, handle) = FibProgrammer::new(
            nexthops,
            fib_v4,
            fib_v6,
            ecmp_groups,
            events_rx,
            shutdown.clone(),
        );
        let sink = Arc::new(CountingSink::default());
        programmer.set_route_sink(sink.clone());
        let status = packetframe_fast_path::fib::route_ledger::shared_status();
        programmer.set_ledger_status(status.clone());
        if let Some(seed) = seed {
            programmer.set_seed(seed);
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let held = HeldWorker::hold(&rt);
        let polls = PollCount::default();
        let longest_poll_ns = Arc::new(AtomicU64::new(0));
        let task = rt.spawn(CountPolls {
            inner: Box::pin(programmer.run()),
            polls: polls.clone(),
            longest_ns: longest_poll_ns.clone(),
        });
        Self {
            _held: held,
            h: ProgrammerHarness {
                pins,
                _ebpf: ebpf,
                rt,
                shutdown,
                handle,
                task: Some(task),
                events_tx,
            },
            sink,
            status,
            polls,
            longest_poll_ns,
        }
    }

    /// The seed's route-source advertisements not yet re-advertised or
    /// removed, as the ledger status publishes them.
    fn unconfirmed(&self) -> u64 {
        let st = self.status.lock().expect("ledger status lock");
        st.seed.as_ref().expect("a seed was applied").unconfirmed
    }

    /// The longest single poll of the programmer's task since the last
    /// call: the longest it held its worker in one go.
    ///
    /// Asks the programmer a question first. The poll that finishes a walk
    /// sends the walk's reply and goes on running, and its length is
    /// recorded only when it ends, so read straight after the reply the
    /// longest poll could still be running. A command is served in a later
    /// poll, so by its answer that one has been recorded.
    fn take_longest_poll(&self) -> Duration {
        self.mirror_counts();
        Duration::from_nanos(self.longest_poll_ns.swap(0, Ordering::SeqCst))
    }

    /// Spawn a task that returns the first non-zero value of `count` it
    /// sees. Sharing a worker with the programmer, it can see a value
    /// short of a walk's total only if the programmer gave the worker back
    /// partway through.
    fn first_sight(&self, count: fn(&CountingSink) -> usize) -> tokio::task::JoinHandle<usize> {
        let sink = self.sink.clone();
        self.h.rt.spawn(async move {
            loop {
                let n = count(&sink);
                if n > 0 {
                    return n;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    }

    fn mirror_counts(&self) -> (usize, usize) {
        self.h
            .run(async { self.h.handle.mirror_counts().await })
            .expect("counts")
    }
}

// ========== Tests ==========

/// Exercise the production loader without attaching to a device. The
/// same pin paths must work across both full and reduced allocations.
#[test]
#[ignore = "needs CAP_BPF + bpffs"]
fn unused_cache_and_sampler_capacity_follows_the_startup_config() {
    use aya::maps::MapType;
    use packetframe_common::{
        config::Config,
        module::{LoaderCtx, ModuleConfig},
    };
    use packetframe_fast_path::{linux_impl, pin, reconcile, sample_ring::SampleRing};

    let pins = PinDirs::setup();
    let ctx = LoaderCtx {
        bpffs_root: &pins.dir,
        state_dir: &pins.dir,
    };
    // SAFETY: sysconf takes only the selector and returns a scalar.
    let page = u32::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    let compare = Config::parse("module fast-path\n  forwarding-mode compare\n").unwrap();
    let compare_cfg = ModuleConfig::new(&compare.modules[0], &compare.global);

    for (directives, kernel_only) in [
        ("", true),
        ("forwarding-mode kernel-fib\n  fib-cache on", true),
        ("forwarding-mode compare\n  fib-cache off", false),
        ("forwarding-mode compare\n  fib-cache on", false),
        ("forwarding-mode packetframe-fib\n  fib-cache off", false),
        ("forwarding-mode packetframe-fib\n  fib-cache on", false),
    ] {
        let config = Config::parse(&format!("module fast-path\n  {directives}\n")).unwrap();
        let cfg = ModuleConfig::new(&config.modules[0], &config.global);
        for export in [false, true] {
            let mut state = linux_impl::load_with_flow_export(&cfg, &ctx, export).unwrap();
            if kernel_only && !export {
                // Verify the program against the small maps. A reload
                // must not be able to start using them as full caches.
                let xdp: &mut aya::programs::Xdp = state
                    .ebpf
                    .program_mut(pin::PROGRAM_NAME)
                    .unwrap()
                    .try_into()
                    .unwrap();
                xdp.load().unwrap();
                let err = reconcile::reconcile(&mut state, &compare_cfg).unwrap_err();
                assert!(err.to_string().contains("restart required"), "{err}");
            }
            for name in pin::MAP_NAMES {
                state
                    .ebpf
                    .map(name)
                    .unwrap()
                    .pin(pin::map_path(&pins.dir, name))
                    .unwrap();
            }
            drop(state);

            for (name, bytes, full) in [("FIB_CACHE_V4", 24, 65_536), ("FIB_CACHE_V6", 32, 16_384)]
            {
                let map = MapData::from_pin(pin::map_path(&pins.dir, name)).unwrap();
                let info = map.info().unwrap();
                assert_eq!(info.map_type().unwrap(), MapType::PerCpuArray);
                assert_eq!(info.value_size(), bytes);
                assert_eq!(
                    info.max_entries(),
                    if kernel_only { 1 } else { full },
                    "{name}: {directives}"
                );
            }
            let ring = MapData::from_pin(pin::map_path(&pins.dir, "SAMPLES")).unwrap();
            assert_eq!(
                ring.info().unwrap().max_entries(),
                if export { 16 << 20 } else { page }
            );
            SampleRing::new(ring).unwrap();

            // A restart cannot silently adopt differently sized pins.
            let err = linux_impl::load_with_flow_export(&compare_cfg, &ctx, !export)
                .err()
                .expect("stale pins");
            assert!(err.to_string().contains("existing pins"), "{err}");
            pin::remove_all(&pins.dir).unwrap();
            assert!(!pin::has_existing_pins(&pins.dir));
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn register_nexthop_seeds_incomplete_entry() {
    let h = ProgrammerHarness::new();
    let id = h
        .run(async {
            h.handle
                .register_nexthop(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))
                .await
        })
        .expect("register_nexthop");

    let entry = h.read_nexthop(id);
    assert_eq!(
        entry.state, NH_STATE_INCOMPLETE,
        "fresh nexthop should be Incomplete until neigh resolves"
    );
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_single_nexthop_route_writes_fib_v4() {
    let h = ProgrammerHarness::new();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let prefix = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0xaaaa),
                prefix,
                nexthops: vec![nh],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply Add");

    let fib = h
        .read_fib_v4([192, 0, 2, 0], 24)
        .expect("FIB_V4[192.0.2.0/24]");
    assert_eq!(fib.kind, FIB_KIND_SINGLE, "single-nexthop route");
    // idx is whatever NexthopId the programmer allocated; read back
    // NEXTHOPS[idx] to confirm it's our IP's seeded entry.
    let entry = h.read_nexthop(fib.idx);
    assert_eq!(
        entry.state, NH_STATE_INCOMPLETE,
        "nexthop seeded Incomplete; NeighEvent::Learned would flip it"
    );
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_multi_nexthop_route_allocates_ecmp_group() {
    let h = ProgrammerHarness::new();
    let nhs: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
    ];
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0xbbbb),
                prefix,
                nexthops: nhs.clone(),
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply Add multi-NH");

    let fib = h
        .read_fib_v4([198, 51, 100, 0], 24)
        .expect("FIB_V4[198.51.100.0/24]");
    assert_eq!(fib.kind, FIB_KIND_ECMP, "multi-nexthop route is ECMP");

    let group = h.read_ecmp_group(fib.idx);
    assert_eq!(
        group.nh_count as usize,
        nhs.len(),
        "ECMP group's nh_count matches nexthop count"
    );
    // Per Phase 3B's `compute_signature`, the nh_idx slots are
    // sorted ascending. Check the slots we populated are non-sentinel.
    let populated: Vec<u32> = group.nh_idx.iter().take(nhs.len()).copied().collect();
    assert!(
        populated.iter().all(|&idx| idx != u32::MAX),
        "populated slots should not be ECMP_NH_UNUSED"
    );
    // Sorted ascending.
    for w in populated.windows(2) {
        assert!(w[0] < w[1], "nh_idx slots not sorted: {populated:?}");
    }
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn del_removes_fib_entry() {
    let h = ProgrammerHarness::new();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    let prefix = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let peer = PeerId(0xcccc);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply Add");

    assert!(
        h.read_fib_v4([203, 0, 113, 0], 24).is_some(),
        "FIB_V4 populated after Add"
    );

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: None,
            })
            .await
    })
    .expect("apply Del");

    assert!(
        h.read_fib_v4([203, 0, 113, 0], 24).is_none(),
        "FIB_V4 entry gone after Del"
    );
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn peer_down_withdraws_all_peer_routes() {
    let h = ProgrammerHarness::new();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
    let peer = PeerId(0xdddd);

    h.run(async {
        // Add three distinct prefixes from the same peer.
        for addr in [[192, 0, 2, 0], [198, 51, 100, 0], [203, 0, 113, 0]] {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix: IpPrefix::V4 {
                        addr,
                        prefix_len: 24,
                    },
                    nexthops: vec![nh],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply Add");
        }
    });

    // All three present.
    assert!(h.read_fib_v4([192, 0, 2, 0], 24).is_some());
    assert!(h.read_fib_v4([198, 51, 100, 0], 24).is_some());
    assert!(h.read_fib_v4([203, 0, 113, 0], 24).is_some());

    // PeerDown sweeps the whole peer's routes.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: peer })
            .await
    })
    .expect("apply PeerDown");

    assert!(h.read_fib_v4([192, 0, 2, 0], 24).is_none());
    assert!(h.read_fib_v4([198, 51, 100, 0], 24).is_none());
    assert!(h.read_fib_v4([203, 0, 113, 0], 24).is_none());
}

// ========== IPv6 / local-prefix6 ==========
//
// The programmer's v6 write path had no integration coverage at all
// before this, despite `open_lpm_v6` and the `fib_v6` handle being wired.

fn v6(s: &str) -> [u8; 16] {
    s.parse::<std::net::Ipv6Addr>().unwrap().octets()
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_single_nexthop_route_writes_fib_v6() {
    let h = ProgrammerHarness::new();
    let nh = IpAddr::V6("2001:db8::1".parse().unwrap());
    let prefix = IpPrefix::V6 {
        addr: v6("2001:db8:1::"),
        prefix_len: 48,
    };

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0xbbbb),
                prefix,
                nexthops: vec![nh],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply Add");

    let fib = h
        .read_fib_v6(v6("2001:db8:1::"), 48)
        .expect("FIB_V6[2001:db8:1::/48]");
    assert_eq!(fib.kind, FIB_KIND_SINGLE, "single-nexthop route");
    let entry = h.read_nexthop(fib.idx);
    assert_eq!(entry.state, NH_STATE_INCOMPLETE);
    // The family tag is set by the programmer but asserted nowhere else.
    // XDP treats it as diagnostic-only, so a regression here would be
    // invisible without this check.
    assert_eq!(
        entry.family, NH_FAMILY_V6,
        "v6 nexthop must be tagged NH_FAMILY_V6"
    );
}

/// The exact event shape `local-prefix6` emits: a /128 whose nexthop is
/// the destination itself. Nexthop-equals-destination is unique to the
/// connected fast-path and was untested at either family.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_slash128_self_nexthop_round_trips() {
    let h = ProgrammerHarness::new();
    let host: std::net::Ipv6Addr = "2001:db8:0:1337::7".parse().unwrap();
    let peer = PeerId::local_arp(33);
    let prefix = IpPrefix::V6 {
        addr: host.octets(),
        prefix_len: 128,
    };

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![IpAddr::V6(host)],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply Add");

    let fib = h
        .read_fib_v6(host.octets(), 128)
        .expect("FIB_V6 /128 present");
    assert_eq!(fib.kind, FIB_KIND_SINGLE);
    let idx = fib.idx;
    assert_eq!(h.read_nexthop(idx).family, NH_FAMILY_V6);

    // A repeated Add for an unchanged nexthop set must be a no-op
    // rather than churning the map or leaking a slot. The resolver hits
    // this constantly as v6 neighbours go stale and get re-probed.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![IpAddr::V6(host)],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
    })
    .expect("apply duplicate Add");
    let fib_again = h
        .read_fib_v6(host.octets(), 128)
        .expect("FIB_V6 /128 still present");
    assert_eq!(fib_again.idx, idx, "duplicate Add must not reallocate");

    // Withdrawal releases the entry.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: None,
            })
            .await
    })
    .expect("apply Del");
    assert!(
        h.read_fib_v6(host.octets(), 128).is_none(),
        "Del must remove the /128"
    );
}

/// One `PeerId::local_arp(ifindex)` covers both families, so a single
/// PeerDown on RTM_DELLINK must sweep the v4 /32s and the v6 /128s
/// together. This is the only exercise of that design decision.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn peer_down_withdraws_both_families_under_one_local_arp_peer_id() {
    let h = ProgrammerHarness::new();
    let peer = PeerId::local_arp(33);

    let v4_hosts = [[192, 0, 2, 7], [192, 0, 2, 8], [192, 0, 2, 9]];
    let v6_hosts = [
        "2001:db8:0:1337::7",
        "2001:db8:0:1337::8",
        "2001:db8:0:1337::9",
    ];

    h.run(async {
        for octets in v4_hosts {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix: IpPrefix::V4 {
                        addr: octets,
                        prefix_len: 32,
                    },
                    nexthops: vec![IpAddr::V4(Ipv4Addr::from(octets))],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply v4 Add");
        }
        for s in v6_hosts {
            let a: std::net::Ipv6Addr = s.parse().unwrap();
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix: IpPrefix::V6 {
                        addr: a.octets(),
                        prefix_len: 128,
                    },
                    nexthops: vec![IpAddr::V6(a)],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply v6 Add");
        }
    });

    for octets in v4_hosts {
        assert!(
            h.read_fib_v4(octets, 32).is_some(),
            "{octets:?} /32 present"
        );
    }
    for s in v6_hosts {
        assert!(h.read_fib_v6(v6(s), 128).is_some(), "{s} /128 present");
    }

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: peer })
            .await
    })
    .expect("apply PeerDown");

    for octets in v4_hosts {
        assert!(
            h.read_fib_v4(octets, 32).is_none(),
            "{octets:?} /32 must be withdrawn"
        );
    }
    for s in v6_hosts {
        assert!(
            h.read_fib_v6(v6(s), 128).is_none(),
            "{s} /128 must be withdrawn by the same PeerDown"
        );
    }
}

/// The 8192-entry NEXTHOPS pool is shared across families and every BGP
/// nexthop, and `local-prefix6` consumes one slot per connected host
/// because nexthop == destination. Documents the single-pool invariant
/// that capacity planning rests on.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn nexthop_pool_is_shared_across_families() {
    let h = ProgrammerHarness::new();
    let peer = PeerId(0xcccc);

    h.run(async {
        for i in 0..3u8 {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix: IpPrefix::V4 {
                        addr: [192, 0, 2, i],
                        prefix_len: 32,
                    },
                    nexthops: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, i))],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("v4 Add");
            let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16);
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix: IpPrefix::V6 {
                        addr: a.octets(),
                        prefix_len: 128,
                    },
                    nexthops: vec![IpAddr::V6(a)],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("v6 Add");
        }
    });

    // Six distinct nexthops from one pool: no family partitioning, no
    // id reuse across families.
    let mut ids = Vec::new();
    for i in 0..3u8 {
        ids.push(h.read_fib_v4([192, 0, 2, i], 32).expect("v4 fib").idx);
        let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16);
        ids.push(h.read_fib_v6(a.octets(), 128).expect("v6 fib").idx);
    }
    let unique: std::collections::HashSet<u32> = ids.iter().copied().collect();
    assert_eq!(unique.len(), 6, "each host consumes its own slot: {ids:?}");

    // Family tags still discriminate even though the pool is shared.
    for i in 0..3u8 {
        let v4_idx = h.read_fib_v4([192, 0, 2, i], 32).unwrap().idx;
        assert_eq!(h.read_nexthop(v4_idx).family, NH_FAMILY_V4);
        let a = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16);
        let v6_idx = h.read_fib_v6(a.octets(), 128).unwrap().idx;
        assert_eq!(h.read_nexthop(v6_idx).family, NH_FAMILY_V6);
    }
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn ecmp_groups_dedup_by_signature() {
    let h = ProgrammerHarness::new();
    let nhs: Vec<IpAddr> = vec![
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12)),
    ];

    h.run(async {
        for addr in [[192, 0, 2, 0], [198, 51, 100, 0]] {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: PeerId(0xeeee),
                    prefix: IpPrefix::V4 {
                        addr,
                        prefix_len: 24,
                    },
                    nexthops: nhs.clone(),
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply Add");
        }
    });

    // Both prefixes should point at the same ECMP group ID.
    let fib_a = h.read_fib_v4([192, 0, 2, 0], 24).expect("first prefix");
    let fib_b = h.read_fib_v4([198, 51, 100, 0], 24).expect("second prefix");
    assert_eq!(fib_a.kind, FIB_KIND_ECMP);
    assert_eq!(fib_b.kind, FIB_KIND_ECMP);
    assert_eq!(
        fib_a.idx, fib_b.idx,
        "prefixes sharing nexthop set should dedup to same ECMP group"
    );
}

// --- RFC 7911 ADD-PATH aggregation (slice 4) -----------------------

/// Two `RouteEvent::Add`s for the same prefix with distinct
/// `(peer_id, path_id)` and different next-hops should aggregate
/// into one ECMP group on that prefix. The data plane writes a
/// `FIB_KIND_ECMP` entry whose group contains both next-hops; the
/// new path_id-keyed aggregation in `FibProgrammer` is what surfaces
/// this from independent BGP UPDATEs.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_two_paths_one_prefix_yields_ecmp() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };
    let nh_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let nh_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer = PeerId(0x1111);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_a],
                path_id: Some(1),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add path 1");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_b],
                path_id: Some(2),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add path 2");
    });

    let fib = h.read_fib_v4([192, 0, 2, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_ECMP,
        "two distinct (peer, path_id) advertisements should yield ECMP"
    );
    let group = h.read_ecmp_group(fib.idx);
    assert_eq!(group.nh_count, 2);
}

/// Add two ADD-PATH advertisements that result in an ECMP group;
/// withdrawing one should collapse the FIB entry back to a single-NH
/// `FIB_KIND_SINGLE` entry. The ECMP group's slot is freed for reuse.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_withdrawal_collapses_to_single_nh() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let nh_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 11));
    let nh_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 12));
    let peer = PeerId(0x2222);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_a],
                path_id: Some(1),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add A");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_b],
                path_id: Some(2),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add B");
    });

    let fib_ecmp = h
        .read_fib_v4([198, 51, 100, 0], 24)
        .expect("FIB after both Adds");
    assert_eq!(fib_ecmp.kind, FIB_KIND_ECMP);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: Some(2),
            })
            .await
            .expect("apply Del B");
    });

    let fib_single = h
        .read_fib_v4([198, 51, 100, 0], 24)
        .expect("FIB after one withdrawal");
    assert_eq!(
        fib_single.kind, FIB_KIND_SINGLE,
        "collapsing to one advertisement should produce single-NH"
    );
}

/// ADD-PATH-style advertisements from two distinct peers contributing
/// one next-hop each should merge into a single ECMP group on the
/// shared prefix. This is the multi-transit aggregation scenario
/// that motivates RFC 7911 in PacketFrame: bird emits separate
/// UPDATEs per upstream peer, each tagged with its own path_id;
/// the programmer composes them into one multi-NH FIB entry.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_two_peers_two_paths_merge() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let nh_a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));
    let nh_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 22));
    let peer_a = PeerId(0x3333);
    let peer_b = PeerId(0x4444);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_a,
                prefix,
                nexthops: vec![nh_a],
                path_id: Some(1),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add peer_a");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_b,
                prefix,
                nexthops: vec![nh_b],
                path_id: Some(1),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add peer_b");
    });

    let fib = h.read_fib_v4([203, 0, 113, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_ECMP,
        "advertisements from two peers should merge into ECMP"
    );
    let group = h.read_ecmp_group(fib.idx);
    assert_eq!(group.nh_count, 2);
}

/// `PeerDown` for a peer that contributed multiple ADD-PATH
/// advertisements to a prefix should drop only that peer's
/// contributions. The prefix survives if any other peer still
/// advertises it, with a recomputed NH set; the prefix is torn
/// down only when no advertisements remain.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_peer_down_clears_all_paths_for_peer() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };
    let nh_a1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 31));
    let nh_a2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 32));
    let nh_b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 33));
    let peer_a = PeerId(0x5555);
    let peer_b = PeerId(0x6666);

    h.run(async {
        // peer_a contributes two advertisements; peer_b contributes one.
        for (path_id, nh) in [(Some(1), nh_a1), (Some(2), nh_a2)] {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer_a,
                    prefix,
                    nexthops: vec![nh],
                    path_id,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply Add peer_a");
        }
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_b,
                prefix,
                nexthops: vec![nh_b],
                path_id: Some(1),
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add peer_b");
    });

    // Three contributing advertisements; FIB should be a 3-NH ECMP.
    let fib_before = h.read_fib_v4([192, 0, 2, 0], 24).expect("FIB after Adds");
    assert_eq!(fib_before.kind, FIB_KIND_ECMP);
    let group_before = h.read_ecmp_group(fib_before.idx);
    assert_eq!(group_before.nh_count, 3);

    // PeerDown peer_a sweeps both of its advertisements. peer_b's
    // single advertisement survives, so the prefix collapses to
    // single-NH.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: peer_a })
            .await
            .expect("apply PeerDown peer_a");
    });

    let fib_after = h
        .read_fib_v4([192, 0, 2, 0], 24)
        .expect("FIB survives with peer_b's advertisement");
    assert_eq!(
        fib_after.kind, FIB_KIND_SINGLE,
        "remaining single advertisement should be single-NH"
    );
}

/// Back-compat guard: a non-ADD-PATH session emits `path_id: None`
/// on every Add. Two such Adds from the same peer for the same
/// prefix must REPLACE rather than aggregate. This preserves the
/// pre-ADD-PATH semantics for BMP, netlink, and any iBGP session
/// where capability 69 was not mutually negotiated.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn non_add_path_session_still_replaces() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let nh_first = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 41));
    let nh_second = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));
    let peer = PeerId(0x7777);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_first],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply first Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh_second],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply second Add");
    });

    let fib = h.read_fib_v4([198, 51, 100, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_SINGLE,
        "two Adds with path_id=None from same peer must replace, not aggregate"
    );

    // A single Del under the same (peer, None) key should remove the
    // prefix entirely. If the second Add had aggregated instead of
    // replaced, the prefix would still hold the first advertisement
    // after this withdrawal.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: None,
            })
            .await
            .expect("apply Del");
    });

    assert!(
        h.read_fib_v4([198, 51, 100, 0], 24).is_none(),
        "Del under same (peer, None) key removes the prefix; \
         confirms only one advertisement existed after the replace"
    );

    // Silence unused-binding warnings; the literal values are part
    // of the test's intent even though we no longer read them back
    // from NEXTHOPS to verify identity.
    let _ = (nh_first, nh_second);
}

// --- Local-pref-tier filtering (slice 6) ---------------------------

/// Two advertisements for the same prefix at different local-pref
/// tiers (e.g., an IX peer at 150 and a transit at 100): only the
/// higher-LP advertisement contributes to the installed FIB entry.
/// Lower-tier advertisements stay in the per-prefix mirror so that a
/// subsequent withdrawal of the higher-tier path promotes them
/// without a fresh announce, but they do not affect forwarding while
/// a higher tier is present.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_higher_lp_tier_wins_over_lower() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };
    let nh_ix = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
    let nh_transit = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
    let peer_ix = PeerId(0x8001);
    let peer_transit = PeerId(0x8002);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_ix,
                prefix,
                nexthops: vec![nh_ix],
                path_id: Some(1),
                local_pref: Some(150),
                origin_asn: None,
            })
            .await
            .expect("apply IX-tier Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_transit,
                prefix,
                nexthops: vec![nh_transit],
                path_id: Some(1),
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .expect("apply transit-tier Add");
    });

    let fib = h.read_fib_v4([192, 0, 2, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_SINGLE,
        "higher LP-tier (150) wins; transit (100) suppressed under LP filter"
    );
    // Read the NH that's actually installed: the entry's idx points at
    // NEXTHOPS[idx] which we can spot-check is a resolved-state slot.
    let entry = h.read_nexthop(fib.idx);
    assert_eq!(
        entry.state, NH_STATE_INCOMPLETE,
        "single-NH installed (LP filter selected the IX path)"
    );
}

/// Each prefix's origin AS reaches flow export's table from the tier
/// its nexthops come from, follows a change of origin alone, and goes
/// with the prefix.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn the_winning_tiers_origin_is_published() {
    let table = Arc::new(packetframe_common::fib::asn::AsnTable::new());
    let h = ProgrammerHarness::with_asn(Some(table.clone()));
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let (high, low) = (PeerId(0xa001), PeerId(0xa002));
    let add = |peer, last: u8, lp, origin| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))],
        path_id: Some(1),
        local_pref: Some(lp),
        origin_asn: Some(origin),
    };
    let del = |peer| RouteEvent::Del {
        peer_id: peer,
        prefix,
        path_id: Some(1),
    };
    let at = || table.lookup("198.51.100.7".parse().unwrap());
    h.run(async {
        h.handle
            .apply_route_event(add(low, 2, 100, 64501))
            .await
            .unwrap();
        h.handle
            .apply_route_event(add(high, 1, 150, 64500))
            .await
            .unwrap();
    });
    assert_eq!(at(), Some(64500), "the higher tier's");
    // The same nexthop, a new origin: no FIB change, but a new AS.
    h.run(async {
        h.handle
            .apply_route_event(add(high, 1, 150, 64510))
            .await
            .unwrap();
    });
    assert_eq!(at(), Some(64510));
    h.run(async { h.handle.apply_route_event(del(high)).await.unwrap() });
    assert_eq!(at(), Some(64501), "the tier left");
    h.run(async { h.handle.apply_route_event(del(low)).await.unwrap() });
    assert_eq!(at(), None, "withdrawn");

    // A more-specific route with no known origin (an aggregate's AS set)
    // under a covering one with an origin: its traffic is not the
    // cover's AS.
    let cover = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 22,
    };
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: high,
                prefix: cover,
                nexthops: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
                path_id: Some(2),
                local_pref: Some(100),
                origin_asn: Some(64520),
            })
            .await
            .unwrap();
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: low,
                prefix,
                nexthops: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))],
                path_id: Some(1),
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .unwrap();
    });
    assert_eq!(at(), None, "the /24's origin is unknown");
    assert_eq!(
        table.lookup("198.51.101.7".parse().unwrap()),
        Some(64520),
        "outside the /24, the /22's"
    );
}

/// Three advertisements: two at the top tier (LP 150) and one at a
/// lower tier (LP 100). The FIB entry must ECMP across the two LP-150
/// next-hops only; the LP-100 path stays masked while the IX tier has
/// any path present.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_ecmp_within_top_lp_tier() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let nh_ix_a = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
    let nh_ix_b = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2));
    let nh_transit = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
    let peer_ix_a = PeerId(0x9001);
    let peer_ix_b = PeerId(0x9002);
    let peer_transit = PeerId(0x9003);

    h.run(async {
        for (peer, nh, lp) in [
            (peer_ix_a, nh_ix_a, 150),
            (peer_ix_b, nh_ix_b, 150),
            (peer_transit, nh_transit, 100),
        ] {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix,
                    nexthops: vec![nh],
                    path_id: Some(1),
                    local_pref: Some(lp),
                    origin_asn: None,
                })
                .await
                .expect("apply Add");
        }
    });

    let fib = h.read_fib_v4([198, 51, 100, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_ECMP,
        "two LP-150 advertisements ECMP; LP-100 advertisement does not contribute"
    );
    let group = h.read_ecmp_group(fib.idx);
    assert_eq!(
        group.nh_count, 2,
        "ECMP group spans only the top-LP-tier paths (2 of 3)"
    );
}

/// LP demotion: when the top-tier advertisement is withdrawn, the
/// next-best tier's advertisements promote into the FIB entry. The
/// LP-100 path that was masked behind LP-150 takes over without
/// requiring a fresh announce; its advertisement record was retained
/// throughout.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_lp_demotion_promotes_lower_tier_on_top_tier_withdrawal() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let nh_ix = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));
    let nh_transit = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1));
    let peer_ix = PeerId(0xa001);
    let peer_transit = PeerId(0xa002);

    h.run(async {
        // Both tiers present; top tier wins.
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_ix,
                prefix,
                nexthops: vec![nh_ix],
                path_id: Some(1),
                local_pref: Some(150),
                origin_asn: None,
            })
            .await
            .expect("apply IX Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_transit,
                prefix,
                nexthops: vec![nh_transit],
                path_id: Some(1),
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .expect("apply transit Add");
    });

    let fib_with_ix = h
        .read_fib_v4([203, 0, 113, 0], 24)
        .expect("FIB after both Adds");
    assert_eq!(fib_with_ix.kind, FIB_KIND_SINGLE);

    h.run(async {
        // Withdraw the IX advertisement. The transit advertisement
        // stays in the mirror and now becomes the top tier.
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer_ix,
                prefix,
                path_id: Some(1),
            })
            .await
            .expect("apply IX Del");
    });

    let fib_after_demotion = h
        .read_fib_v4([203, 0, 113, 0], 24)
        .expect("FIB still present via transit");
    assert_eq!(
        fib_after_demotion.kind, FIB_KIND_SINGLE,
        "transit advertisement promotes to top tier when IX path is withdrawn"
    );
}

/// `ecmp-max-local-pref 100`: two exchange members tied at LP 150 install
/// one path, the lower address, in the FIB and at the second tier alike;
/// a higher address joining the tier changes nothing; withdrawing the
/// chosen path promotes the tier's next address, and withdrawing the tier
/// promotes the transits at LP 100 as an ECMP group.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn ecmp_max_local_pref_single_paths_the_tier_above_it() {
    let (h, sink) = ProgrammerHarness::with_sink_capped(Some(100));
    let prefix = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let nh = |last: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, last));
    // One ADD-PATH session, as from FRR: paths told apart by id. The
    // lower exchange address arrives second and on the higher path id.
    let feed = PeerId(0xc001);
    let add = |path: u32, last: u8, lp: u32| RouteEvent::Add {
        peer_id: feed,
        prefix,
        nexthops: vec![nh(last)],
        path_id: Some(path),
        local_pref: Some(lp),
        origin_asn: None,
    };
    let del = |path: u32| RouteEvent::Del {
        peer_id: feed,
        prefix,
        path_id: Some(path),
    };
    let last_resolved = |sink: &RecordingSink| {
        sink.calls().into_iter().rev().find_map(|c| match c {
            SinkCall::Resolved(p, nhs) if p == prefix => Some(nhs),
            _ => None,
        })
    };
    let installed_single = |h: &ProgrammerHarness, want: IpAddr| {
        let fib = h.read_fib_v4([198, 51, 100, 0], 24).expect("FIB entry");
        assert_eq!(fib.kind, FIB_KIND_SINGLE, "one path, not a group");
        assert_eq!(last_resolved(&sink), Some(vec![want]), "the sink agrees");
    };

    h.run(async {
        for ev in [
            add(1, 20, 100),
            add(2, 21, 100),
            add(3, 12, 150),
            add(4, 11, 150),
        ] {
            h.handle.apply_route_event(ev).await.expect("apply Add");
        }
    });
    installed_single(&h, nh(11));

    let calls = sink.calls().len();
    h.run(async { h.handle.apply_route_event(add(5, 13, 150)).await.unwrap() });
    installed_single(&h, nh(11));
    assert_eq!(sink.calls().len(), calls, "a higher address moved nothing");

    h.run(async { h.handle.apply_route_event(del(4)).await.unwrap() });
    installed_single(&h, nh(12));

    h.run(async {
        h.handle.apply_route_event(del(3)).await.unwrap();
        h.handle.apply_route_event(del(5)).await.unwrap();
    });
    let fib = h.read_fib_v4([198, 51, 100, 0], 24).expect("FIB entry");
    assert_eq!(fib.kind, FIB_KIND_ECMP, "the transit tier, at the cap");
    assert_eq!(h.read_ecmp_group(fib.idx).nh_count, 2);
    assert_eq!(last_resolved(&sink), Some(vec![nh(20), nh(21)]));
}

/// Back-compat: `local_pref: None` is treated as the RFC 4271 default
/// of 100. An advertisement with explicit LP 100 and an advertisement
/// with `None` are at the same tier and ECMP together. This guards
/// non-BGP sources (netlink seeding, BMP elements without LOCAL_PREF)
/// from being inadvertently suppressed by the LP filter.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn add_path_lp_none_treated_as_default_100() {
    let h = ProgrammerHarness::new();
    let prefix = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };
    let nh_explicit = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let nh_implicit = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let peer_explicit = PeerId(0xb001);
    let peer_implicit = PeerId(0xb002);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_explicit,
                prefix,
                nexthops: vec![nh_explicit],
                path_id: None,
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .expect("apply explicit-100 Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer_implicit,
                prefix,
                nexthops: vec![nh_implicit],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply None-LP Add");
    });

    let fib = h.read_fib_v4([192, 0, 2, 0], 24).expect("FIB entry");
    assert_eq!(
        fib.kind, FIB_KIND_ECMP,
        "LP=None defaults to 100 and ECMPs with explicit-LP=100 advertisement"
    );
    let group = h.read_ecmp_group(fib.idx);
    assert_eq!(group.nh_count, 2);
}

/// Destination-cache generation ownership: every real LPM mutation
/// bumps FIB_CACHE_CFG.generation, no-op recomputes don't, enable /
/// disable transitions bump and publish, and torn-down nexthop slots
/// are grace-deferred (never tombstoned instantly) so a cached
/// FibValue can't observe a freed-and-reused slot.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn fib_cache_generation_semantics() {
    let h = ProgrammerHarness::new_with_cache();
    let prefix = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));
    let peer = PeerId(0x3333);
    let add = RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![nh],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };
    // Awaited no-op used as an ordering barrier behind the
    // fire-and-forget toggle command (the loop is single-threaded, so
    // a replied command proves everything queued before it ran).
    let barrier = RouteEvent::Del {
        peer_id: PeerId(0x9999),
        prefix: IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        },
        path_id: None,
    };

    // Before enable: map is kernel-zeroed (off).
    let cfg0 = h.read_cache_cfg();
    assert_eq!(cfg0.enabled, 0);
    assert_eq!(cfg0.generation, 0);

    // Enable: transition bumps (1 → 2) and publishes.
    h.handle.set_cache_enabled_nowait(true);
    h.run(async {
        h.handle.apply_route_event(barrier.clone()).await.unwrap();
    });
    let cfg1 = h.read_cache_cfg();
    assert_eq!(cfg1.enabled, 1);
    assert_eq!(
        cfg1.generation, 2,
        "enable transition bumps past the initial 1"
    );

    // Real Add → write_fib_entry bumps.
    h.run(async {
        h.handle.apply_route_event(add.clone()).await.unwrap();
    });
    let cfg2 = h.read_cache_cfg();
    assert_eq!(cfg2.generation, 3, "LPM insert bumps");

    // Identical re-Add → no-change shortcut, no bump.
    h.run(async {
        h.handle.apply_route_event(add.clone()).await.unwrap();
    });
    assert_eq!(
        h.read_cache_cfg().generation,
        3,
        "no-op recompute must not flush the cache"
    );

    // Capture the nexthop slot before withdrawal.
    let nexthops: Array<MapData, NexthopEntry> = open_array(&h.pins.path("NEXTHOPS"));
    let entry_before: NexthopEntry = nexthops.get(&0, 0).expect("NEXTHOPS[0]");
    assert_ne!(
        entry_before.state,
        packetframe_fast_path::fib::types::NH_STATE_FAILED
    );

    // Del → delete_fib_entry bumps, and the slot is grace-deferred:
    // immediately after the (awaited) Del it must NOT be tombstoned.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: None,
            })
            .await
            .unwrap();
    });
    assert_eq!(h.read_cache_cfg().generation, 4, "LPM remove bumps");
    let entry_now: NexthopEntry = nexthops.get(&0, 0).expect("NEXTHOPS[0]");
    assert_ne!(
        entry_now.state,
        packetframe_fast_path::fib::types::NH_STATE_FAILED,
        "reclaim must be grace-deferred, not immediate"
    );
    // After the 100 ms grace + a few 50 ms reclaim ticks, the slot is
    // tombstoned.
    h.run(async {
        tokio::time::sleep(Duration::from_millis(350)).await;
    });
    let entry_later: NexthopEntry = nexthops.get(&0, 0).expect("NEXTHOPS[0]");
    assert_eq!(
        entry_later.state,
        packetframe_fast_path::fib::types::NH_STATE_FAILED,
        "grace elapsed → slot tombstoned"
    );

    // Disable: transition bumps and publishes enabled = 0.
    h.handle.set_cache_enabled_nowait(false);
    h.run(async {
        h.handle.apply_route_event(barrier).await.unwrap();
    });
    let cfg_off = h.read_cache_cfg();
    assert_eq!(cfg_off.enabled, 0);
    assert_eq!(cfg_off.generation, 5, "disable transition bumps");

    // Same-value command is a no-op.
    h.handle.set_cache_enabled_nowait(false);
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: PeerId(0x9998),
                prefix: IpPrefix::V4 {
                    addr: [192, 0, 2, 0],
                    prefix_len: 25,
                },
                path_id: None,
            })
            .await
            .unwrap();
    });
    assert_eq!(
        h.read_cache_cfg().generation,
        5,
        "same-value toggle is a no-op"
    );
}

// ========== Second-tier sink (Phase 4) ==========

/// The announcement carries the **resolved** union, not the union of
/// what peers advertised.
///
/// This is the test that pins the seam to the right layer. Two peers
/// advertise the same prefix at different LOCAL_PREF; the programmer's
/// tiering keeps only the winning tier, and the second tier must be told
/// that — not both nexthops. Teeing `RouteEvent`s where they enter the
/// controller would pass this prefix along with `10.0.0.2` included, and
/// the two forwarding tiers would then disagree about where the traffic
/// goes, discovered during a failover.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn the_sink_is_told_the_resolved_union_not_the_advertisements() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let prefix = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let winner = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let loser = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

    h.run(async {
        // Low tier first, so the second Add must *displace* it rather
        // than merely fail to add to it.
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0x1111),
                prefix,
                nexthops: vec![loser],
                path_id: None,
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .expect("apply low-pref Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0x2222),
                prefix,
                nexthops: vec![winner],
                path_id: None,
                local_pref: Some(150),
                origin_asn: None,
            })
            .await
            .expect("apply high-pref Add");
    });

    let calls = sink.calls();
    assert_eq!(
        calls.last(),
        Some(&SinkCall::Resolved(prefix, vec![winner])),
        "the latest announcement must be the winning tier alone; got {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| matches!(c, SinkCall::Resolved(_, nhs) if nhs.contains(&loser) && nhs.contains(&winner))),
        "no announcement may ever have merged the two local-pref tiers: {calls:?}"
    );
}

/// Local-ARP routes never reach the second tier as installs.
///
/// They describe LOCAL delivery — hosts behind the switch0 bridges —
/// which VPP deliberately does not do (no VLAN subifs; this tier's
/// FDB-pin owns that path). Announced, they would sit in the sink as
/// routes whose nexthop device is a bridge: permanently unresolvable,
/// failing every readback verify on exactly the boxes that use
/// `local-prefix`. The shadow has none, so only this test and the
/// primary can catch a regression.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn local_arp_routes_do_not_reach_the_sink_as_installs() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let local = IpPrefix::V4 {
        addr: [192, 0, 2, 50],
        prefix_len: 32,
    };
    let transit = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let host = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId::local_arp(33),
                prefix: local,
                nexthops: vec![host],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply local-arp Add");
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId(0x2222),
                prefix: transit,
                nexthops: vec![nh],
                path_id: None,
                local_pref: Some(100),
                origin_asn: None,
            })
            .await
            .expect("apply BGP Add");
    });

    let calls = sink.calls();
    assert!(
        !calls
            .iter()
            .any(|c| matches!(c, SinkCall::Resolved(p, _) if *p == local)),
        "a local-arp /32 must never be announced as installable: {calls:?}"
    );
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, SinkCall::Resolved(p, _) if *p == transit)),
        "the filter must not eat ordinary BGP routes: {calls:?}"
    );
    // The local-only commit announces as a WITHDRAWAL rather than
    // going quiet — transition safety: a record whose BGP owners left
    // while a local-ARP one remained has been announced before, and
    // silence would leave the second tier holding its last BGP-era
    // state forever. For a from-birth local record it is a designed
    // no-op at the feed.
    assert!(
        calls
            .iter()
            .any(|c| matches!(c, SinkCall::Withdrawn(p) if *p == local)),
        "the local-only commit must withdraw, not go quiet: {calls:?}"
    );
}

/// The `fallback-default` reaches the second tier.
///
/// It is injected under a local-ARP peer like the `local-prefix` /32s,
/// so it scopes with them and never counts as a session route — but it
/// is a gatewayed route via a real upstream, not local delivery.
/// Filtered with the /32s, the second tier's FIB lacked it and dropped
/// every destination only the default covers, which this tier forwards
/// (the primary, 2026-09-26, 167 pps once steering went live).
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn the_fallback_default_reaches_the_sink() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let default = IpPrefix::V4 {
        addr: [0, 0, 0, 0],
        prefix_len: 0,
    };
    let upstream = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId::local_arp(33),
                prefix: default,
                nexthops: vec![upstream],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply fallback-default Add");
    });

    let calls = sink.calls();
    assert!(
        calls.iter().any(
            |c| matches!(c, SinkCall::Resolved(p, nhs) if *p == default && nhs == &vec![upstream])
        ),
        "the fallback default must be announced via its upstream: {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| matches!(c, SinkCall::Withdrawn(p) if *p == default)),
        "and never withdrawn as if it were local delivery: {calls:?}"
    );
}

/// A route-source reconnect garbage-collects the route source's
/// advertisements and nothing else.
///
/// The neighbour resolver injects `fallback-default` and `local-prefix`
/// routes under `PeerId::local_arp`: the 0/0 once at startup, each host
/// route when its neighbour is learned. No session ever re-announces
/// them. `Resync` used to mark every advertisement in the mirror, so the
/// GC at the next `InitiationComplete` deleted the 0/0 and every host
/// route not refreshed in between. That happened after each BGP
/// reconnect, and every FRR config upload restarts bgpd. The same GC
/// withdrew the default from the second tier, whose only view of the
/// FIB is this sink.
///
/// The 0/0 also carries a BGP advertisement that the second session
/// does not repeat. The GC must therefore act on advertisements, not
/// records: it drops the BGP path and keeps the fallback.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_reconnect_gc_spares_the_fallback_default_and_local_prefix_routes() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let bgp = PeerId(0x7070);
    let default = IpPrefix::V4 {
        addr: [0, 0, 0, 0],
        prefix_len: 0,
    };
    let fallback_nh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let bgp_default_nh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));
    let bgp_nh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let host = IpPrefix::V4 {
        addr: [192, 0, 2, 50],
        prefix_len: 32,
    };
    let host_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let host6 = IpPrefix::V6 {
        addr: v6("2001:db8::50"),
        prefix_len: 128,
    };
    let host6_nh = IpAddr::V6("2001:db8::50".parse().unwrap());
    // Announced by both sessions, by the first only, by the second only.
    let kept = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let stale = IpPrefix::V4 {
        addr: [192, 0, 2, 128],
        prefix_len: 25,
    };
    let fresh = IpPrefix::V4 {
        addr: [203, 0, 113, 128],
        prefix_len: 25,
    };

    let add = |peer_id: PeerId, prefix: IpPrefix, nh: IpAddr| RouteEvent::Add {
        peer_id,
        prefix,
        nexthops: vec![nh],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };

    // Startup: the resolver's seeds, then the first session's table.
    h.run(async {
        for event in [
            add(PeerId::local_arp(33), default, fallback_nh),
            add(PeerId::local_arp(34), host, host_nh),
            add(PeerId::local_arp(34), host6, host6_nh),
            add(bgp, default, bgp_default_nh),
            add(bgp, kept, bgp_nh),
            add(bgp, stale, bgp_nh),
        ] {
            h.handle
                .apply_route_event(event)
                .await
                .expect("apply first-session Add");
        }
    });

    // The session drops and a new one dumps its table, without `stale`
    // and without its default this time. The resolver sends nothing:
    // no neighbour changed.
    let gc = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("apply Resync");
        for prefix in [kept, fresh] {
            h.handle
                .apply_route_event(add(bgp, prefix, bgp_nh))
                .await
                .expect("apply second-session Add");
        }
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(gc.is_ok(), "the GC must complete: {gc:?}");

    // Presence below is checked by exact key: with the default
    // installed, a longest-prefix lookup finds something for every
    // address and would pass for a deleted route.
    let calls = sink.calls();
    // The premise: the GC really ran over this session. Without it every
    // survival below would hold vacuously.
    assert!(
        !h.fib_v4_has([192, 0, 2, 128], 25) && calls.contains(&SinkCall::Withdrawn(stale)),
        "the first session's unrepeated route must be collected: {calls:?}"
    );
    assert!(
        h.fib_v4_has([198, 51, 100, 0], 24) && h.fib_v4_has([203, 0, 113, 128], 25),
        "the second session's routes must be installed"
    );

    // The fallback default survives, in both tiers, through its own
    // upstream alone.
    assert!(
        h.fib_v4_has([0, 0, 0, 0], 0),
        "the GC deleted the fallback default from FIB_V4; sink calls: {calls:?}"
    );
    // A /0 lookup can only match the /0 itself.
    assert_eq!(
        h.read_fib_v4([0, 0, 0, 0], 0).map(|fv| fv.kind),
        Some(FIB_KIND_SINGLE),
        "the default must narrow to the fallback alone once the BGP path is collected"
    );
    assert!(
        !calls.contains(&SinkCall::Withdrawn(default)),
        "the second tier was told to withdraw its default: {calls:?}"
    );
    assert_eq!(
        calls.iter().rev().find(
            |c| matches!(c, SinkCall::Resolved(p, _) | SinkCall::Withdrawn(p) if *p == default)
        ),
        Some(&SinkCall::Resolved(default, vec![fallback_nh])),
        "the second tier's last word on the default must be the fallback upstream: {calls:?}"
    );

    // The local-prefix host routes survive, at both families.
    assert!(
        h.fib_v4_has([192, 0, 2, 50], 32),
        "the GC deleted a local-prefix /32"
    );
    assert!(
        h.fib_v6_has(v6("2001:db8::50"), 128),
        "the GC deleted a local-prefix6 /128"
    );
}

/// A withdrawal reaches the sink, and by the same path for every way a
/// prefix can stop forwarding.
///
/// `Del` and `PeerDown` are asserted together because the claim in the
/// programmer is that they *share* the removal site — that is what makes
/// "one notification site covers every withdrawal" true rather than
/// hopeful. If they ever stop sharing it, one of these two halves fails.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn every_way_a_prefix_stops_forwarding_reaches_the_sink() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let by_del = IpPrefix::V4 {
        addr: [198, 18, 0, 0],
        prefix_len: 24,
    };
    let by_peer_down = IpPrefix::V4 {
        addr: [198, 18, 1, 0],
        prefix_len: 24,
    };
    let peer = PeerId(0x3333);

    h.run(async {
        for prefix in [by_del, by_peer_down] {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: peer,
                    prefix,
                    nexthops: vec![nh],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply Add");
        }
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix: by_del,
                path_id: None,
            })
            .await
            .expect("apply Del");
        h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: peer })
            .await
            .expect("apply PeerDown");
    });

    let calls = sink.calls();
    assert!(
        calls.contains(&SinkCall::Withdrawn(by_del)),
        "an explicit Del must be announced: {calls:?}"
    );
    assert!(
        calls.contains(&SinkCall::Withdrawn(by_peer_down)),
        "a PeerDown's routes must be announced as withdrawn too — if this \
         fails, PeerDown no longer shares the mirror-removal site: {calls:?}"
    );
    // Ordering, not just presence: a withdrawal announced before its
    // install would leave the second tier forwarding a dead prefix.
    let install = calls
        .iter()
        .position(|c| matches!(c, SinkCall::Resolved(p, _) if *p == by_del))
        .expect("install announced");
    let withdraw = calls
        .iter()
        .position(|c| *c == SinkCall::Withdrawn(by_del))
        .expect("withdrawal announced");
    assert!(install < withdraw, "install must precede withdrawal");
}

/// An entry that has already left the map is a completed withdrawal,
/// not a failure — and the sink hears it either way.
///
/// The mirror and the LPM trie can disagree (a delete that landed while
/// its reply was lost, an out-of-band removal), and the delete's GOAL is
/// "no such entry". Reporting ENOENT as a map fault made that
/// disagreement look like a broken map, and — now that
/// `has_session_routes` counts unrepaired deletions — would hold a
/// second tier's deferral open over a prefix that is already gone. Same
/// rule and reasoning as `ntuple::Removal::AlreadyAbsent`; every other
/// errno still fails loudly.
///
/// The withdrawal reaching the sink is asserted alongside it because the
/// two travel together: `withdraw_from_mirror` removes and notifies as
/// one step, before the fallible delete, precisely so the second tier is
/// never stranded by whatever the map does next.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn an_entry_already_gone_from_the_map_is_a_completed_withdrawal() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let prefix = IpPrefix::V4 {
        addr: [198, 18, 9, 0],
        prefix_len: 24,
    };
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let peer = PeerId(0x4444);

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: peer,
                prefix,
                nexthops: vec![nh],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply Add");
    });

    // Remove the entry behind the programmer's back through a second
    // handle to the same pin (see the module docstring), so its own
    // delete meets ENOENT.
    let mut fib_v4 = open_lpm_v4(&h.pins.path("FIB_V4"));
    fib_v4
        .remove(&LpmKey::new(24, [198, 18, 9, 0]))
        .expect("out-of-band delete of the entry the programmer installed");

    let del = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix,
                path_id: None,
            })
            .await
    });

    assert!(
        del.is_ok(),
        "an entry that is already gone is the outcome a delete wanted: {del:?}"
    );
    let calls = sink.calls();
    assert!(
        calls.contains(&SinkCall::Withdrawn(prefix)),
        "the second tier must hear the withdrawal regardless of what the \
         map did: {calls:?}"
    );
    // Nothing owed either, so a second tier asking whether this session
    // left anything behind gets a clean answer rather than a deferral
    // held open over a prefix that is already gone.
    assert!(
        !h.run(async { h.handle.has_session_routes().await.expect("query") }),
        "an already-absent entry leaves no repair outstanding"
    );
}

/// A GC whose recompute failed keeps reporting failure until it
/// actually reconciles — and then announces the corrected set.
///
/// The GC drains the unseen advertisements before recomputing, so
/// its failure is not retryable by re-running the sweep: the victims
/// are gone and the next GC collects none. Reporting `Ok(0)` there is
/// the dangerous answer, because the prefix is still installed with the
/// *withdrawn* stream's nexthops and the second tier reads a successful
/// GC as "the mirror is current" — which is exactly the evidence the
/// BMP station clears its stale-state suspicion on.
///
/// The failure is injected by exhausting the ECMP group pool: after the
/// GC drops one of the target's two advertisements, the remaining
/// nexthop set is a new signature and has nowhere to allocate. Freeing
/// a group afterwards proves the debt clears on reconciliation rather
/// than latching.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_failed_gc_recompute_is_owed_until_it_reconciles() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let peer_old = PeerId(0x5150);
    let peer_new = PeerId(0x5151);
    let target = IpPrefix::V4 {
        addr: [198, 18, 20, 0],
        prefix_len: 24,
    };
    let nh_old = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
    let nh_a = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
    let nh_b = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 3));

    let add = |peer: PeerId, prefix: IpPrefix, nexthops: Vec<IpAddr>| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops,
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };

    // The target takes a group of its own first, so exhausting the pool
    // below cannot deny it the set it is already installed with.
    h.run(async {
        h.handle
            .apply_route_event(add(peer_old, target, vec![nh_old]))
            .await
            .expect("target via the old stream");
        h.handle
            .apply_route_event(add(peer_new, target, vec![nh_a, nh_b]))
            .await
            .expect("target via the new stream");
    });

    // Fill the ECMP pool with distinct pairs until allocation refuses.
    // Discovered rather than hard-coded: a capacity change must not
    // turn this into a test that exercises the ordinary path.
    let mut filler: Vec<IpPrefix> = Vec::new();
    let exhausted = h.run(async {
        for i in 0..(ECMP_GROUPS_CAP + 8) {
            let prefix = IpPrefix::V4 {
                addr: [100, 64, (i >> 8) as u8, (i & 0xff) as u8],
                prefix_len: 32,
            };
            let n1 = IpAddr::V4(Ipv4Addr::from(0x0a80_0000 + i * 2));
            let n2 = IpAddr::V4(Ipv4Addr::from(0x0a80_0000 + i * 2 + 1));
            if h.handle
                .apply_route_event(add(peer_new, prefix, vec![n1, n2]))
                .await
                .is_err()
            {
                // The refused Add is owed a repair of its own; withdraw
                // it so the target is the only debt this test watches.
                h.handle
                    .apply_route_event(RouteEvent::Del {
                        peer_id: peer_new,
                        prefix,
                        path_id: None,
                    })
                    .await
                    .expect("withdraw the refused filler");
                return true;
            }
            filler.push(prefix);
        }
        false
    });
    assert!(
        exhausted,
        "the ECMP pool never filled — this test cannot inject its failure"
    );

    // New session: everything is re-announced except the target's old
    // advertisement, which is what the GC must withdraw.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("resync");
        for (i, prefix) in filler.iter().enumerate() {
            let n1 = IpAddr::V4(Ipv4Addr::from(0x0a80_0000 + (i as u32) * 2));
            let n2 = IpAddr::V4(Ipv4Addr::from(0x0a80_0000 + (i as u32) * 2 + 1));
            h.handle
                .apply_route_event(add(peer_new, *prefix, vec![n1, n2]))
                .await
                .expect("re-announce filler");
        }
        h.handle
            .apply_route_event(add(peer_new, target, vec![nh_a, nh_b]))
            .await
            .expect("re-announce target");
    });

    let first = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        first.is_err(),
        "the GC recompute was supposed to fail on an exhausted pool"
    );
    assert!(
        !sink
            .calls()
            .contains(&SinkCall::Resolved(target, vec![nh_a, nh_b])),
        "the corrected set cannot have been announced — the recompute failed"
    );

    // The regression: the sweep finds no victims this time, and used to
    // report success over a prefix still carrying the withdrawn
    // stream's nexthop.
    let retry = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        retry.is_err(),
        "a GC that collected no victims must not report success while a \
         previous GC's recompute is still owed"
    );

    // Free a group and let the grace queue release it, then the debt
    // must clear and the second tier must hear the corrected set.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer_new,
                prefix: filler[0],
                path_id: None,
            })
            .await
            .expect("free one filler");
        tokio::time::sleep(Duration::from_millis(750)).await;
    });
    let settled = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        settled.is_ok(),
        "with a group free the owed recompute must succeed: {settled:?}"
    );
    assert!(
        sink.calls()
            .contains(&SinkCall::Resolved(target, vec![nh_a, nh_b])),
        "the second tier must end up with the post-GC nexthop set: {:?}",
        sink.calls()
    );
}

/// An `Add` whose install failed is owed until it reconciles: the route
/// source will not send it again, so without the debt the mirror would
/// hold the route while the FIB never did, and the GC after End-of-RIB
/// would report success over it (and let `dry-run until-seeded` go).
/// Same failure injection as the GC's test above.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_failed_add_is_owed_until_it_reconciles() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let peer = PeerId(0x5350);
    let add = |prefix: IpPrefix, nexthops: Vec<IpAddr>| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops,
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };
    let pair = |i: u32| {
        (
            IpAddr::V4(Ipv4Addr::from(0x0a90_0000 + i * 2)),
            IpAddr::V4(Ipv4Addr::from(0x0a90_0000 + i * 2 + 1)),
        )
    };
    let prefix_of = |i: u32| IpPrefix::V4 {
        addr: [100, 65, (i >> 8) as u8, (i & 0xff) as u8],
        prefix_len: 32,
    };

    let refused = h.run(async {
        for i in 0..(ECMP_GROUPS_CAP + 8) {
            let (n1, n2) = pair(i);
            if h.handle
                .apply_route_event(add(prefix_of(i), vec![n1, n2]))
                .await
                .is_err()
            {
                return Some(i);
            }
        }
        None
    });
    let refused =
        refused.expect("the ECMP pool never filled — this test cannot inject its failure");

    let first = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        first.is_err(),
        "the GC retries the owed Add, which still has nowhere to allocate"
    );

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: peer,
                prefix: prefix_of(0),
                path_id: None,
            })
            .await
            .expect("free one filler");
        tokio::time::sleep(Duration::from_millis(750)).await;
    });
    let settled = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        settled.is_ok(),
        "with a group free the owed Add must install: {settled:?}"
    );
    let (n1, n2) = pair(refused);
    assert!(
        sink.calls()
            .contains(&SinkCall::Resolved(prefix_of(refused), vec![n1, n2])),
        "the second tier must hear the repaired route: {:?}",
        sink.calls()
    );
}

/// A `PeerDown` whose recompute failed leaves the prefix owed, so the
/// departed session still counts until the prefix reconciles.
///
/// The PeerDown takes the peer out of `routes_by_peer` before it
/// recomputes anything. When another advertisement keeps the record alive
/// (a `local_arp` one here) and the recompute fails, the prefix is still
/// installed over the departed peer's nexthop, and the debt is all that
/// says so: `has_session_routes` is what a second tier holds its deferral
/// open on. Same failure injection as the GC's test above.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_failed_peer_down_recompute_is_owed_until_it_reconciles() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let session = PeerId(0x5250);
    let local = PeerId::local_arp(33);
    let target = IpPrefix::V6 {
        addr: v6("2001:db8:21::"),
        prefix_len: 48,
    };
    let nh = |i: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, i));
    let (nh_session, nh_a, nh_b) = (nh(1), nh(2), nh(3));

    let add = |peer: PeerId, prefix: IpPrefix, nexthops: Vec<IpAddr>| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops,
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };

    h.run(async {
        h.handle
            .apply_route_event(add(session, target, vec![nh_session]))
            .await
            .expect("target via the session");
        h.handle
            .apply_route_event(add(local, target, vec![nh_a, nh_b]))
            .await
            .expect("target via the local peer");
    });

    // Fill the ECMP pool under the local peer, so no session route is
    // left to answer `has_session_routes` once the session is down.
    let mut filler: Vec<IpPrefix> = Vec::new();
    let exhausted = h.run(async {
        for i in 0..u16::try_from(ECMP_GROUPS_CAP + 8).expect("fits") {
            let mut addr = v6("2001:db8:f::");
            addr[6..8].copy_from_slice(&i.to_be_bytes());
            let prefix = IpPrefix::V6 {
                addr,
                prefix_len: 64,
            };
            let pair =
                |k: u16| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0xe, 0, 0, 0, i, k));
            let (n1, n2) = (pair(1), pair(2));
            if h.handle
                .apply_route_event(add(local, prefix, vec![n1, n2]))
                .await
                .is_err()
            {
                // As in the GC's test: the refused Add is owed too.
                h.handle
                    .apply_route_event(RouteEvent::Del {
                        peer_id: local,
                        prefix,
                        path_id: None,
                    })
                    .await
                    .expect("withdraw the refused filler");
                return true;
            }
            filler.push(prefix);
        }
        false
    });
    assert!(
        exhausted,
        "the ECMP pool never filled — this test cannot inject its failure"
    );

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: session })
            .await
            .expect("PeerDown answers Ok whatever its recomputes did");
    });
    assert!(
        !sink
            .calls()
            .contains(&SinkCall::Resolved(target, vec![nh_a, nh_b])),
        "the narrowed set cannot have been announced — the recompute failed"
    );
    assert_eq!(
        h.run(async { h.handle.session_families().await.unwrap() }),
        (false, false),
        "the remaining debt is not a live advertisement"
    );
    assert!(
        h.run(async { h.handle.has_session_routes().await.expect("query") }),
        "the target still forwards over the departed session's nexthop, so the session \
         must still count"
    );

    // Free a group and let the grace queue release it; the next GC retries
    // the owed prefix, and the debt must clear rather than latch.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: local,
                prefix: filler[0],
                path_id: None,
            })
            .await
            .expect("free one filler");
        tokio::time::sleep(Duration::from_millis(750)).await;
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("with a group free the owed recompute must succeed");
    });
    assert!(
        sink.calls()
            .contains(&SinkCall::Resolved(target, vec![nh_a, nh_b])),
        "the second tier must end up with the narrowed set: {:?}",
        sink.calls()
    );
    assert!(
        !h.run(async { h.handle.has_session_routes().await.expect("query") }),
        "reconciled, the departed session leaves nothing behind"
    );
}

/// Make this thread's `bpf(BPF_MAP_DELETE_ELEM, …)` fail with EPERM, and
/// leave every other syscall, and every other thread, alone.
///
/// A seccomp filter is per thread and cannot be removed, so a test runs
/// the programmer's current-thread runtime from a thread that has one
/// while deletes are meant to fail, and from its own thread once they
/// are meant to succeed. Little-endian only: `args[0]`'s low word is at
/// offset 16 of `seccomp_data`, which holds on both CI architectures.
fn fail_bpf_map_deletes_on_this_thread() {
    const BPF_MAP_DELETE_ELEM: u32 = 3;
    fail_bpf_cmd_on_this_thread(BPF_MAP_DELETE_ELEM, libc::EPERM);
}

/// Make every `bpf(cmd, ...)` this thread makes fail with `errno` (see
/// [`fail_bpf_map_deletes_on_this_thread`]). Filters stack: each call
/// adds a command, and none can be lifted.
fn fail_bpf_cmd_on_this_thread(cmd: u32, errno: i32) {
    const OFF_NR: u32 = 0;
    const OFF_ARG0_LO: u32 = 16;
    let stmt = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let jeq = |k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    };
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let mut filter = [
        stmt(load, OFF_NR),
        jeq(libc::SYS_bpf as u32, 0, 3),
        stmt(load, OFF_ARG0_LO),
        jeq(cmd, 0, 1),
        stmt(
            libc::BPF_RET | libc::BPF_K,
            libc::SECCOMP_RET_ERRNO | errno as u32,
        ),
        stmt(libc::BPF_RET | libc::BPF_K, libc::SECCOMP_RET_ALLOW),
    ];
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: plain prctls; `prog` and `filter` outlive the call, which
    // copies them into the kernel.
    unsafe {
        assert_eq!(
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0),
            0,
            "PR_SET_NO_NEW_PRIVS: {}",
            std::io::Error::last_os_error()
        );
        assert_eq!(
            libc::prctl(
                libc::PR_SET_SECCOMP,
                libc::SECCOMP_MODE_FILTER,
                &prog as *const libc::sock_fprog,
                0,
                0
            ),
            0,
            "PR_SET_SECCOMP: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A withdrawal whose kernel delete failed keeps everything that says the
/// route is still installed, because it is: the entry, its debt, its
/// prefix slot and a GC that reports failure, which is what withholds the
/// route source's readiness. All of it lifts only when a retried delete
/// really succeeds.
///
/// The record leaves the mirror before the delete, and the retry once
/// found no record and answered `Ok` without touching the map: the debt
/// cleared, the slot was freed and the feed reported ready while the
/// kernel kept forwarding the withdrawn route (Codex Security finding
/// occ_26038f66's verification; its own regression test handed the slot
/// accounting a successful result directly, so it could not see this).
/// Here the delete fails in the kernel, from a seccomp filter on the
/// thread driving the programmer.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_failed_withdrawal_delete_keeps_its_slot_and_debt_until_it_lands() {
    // Two slots: the withdrawn prefix and one survivor fill the family,
    // so a held slot shows as a refused third prefix.
    let h = ProgrammerHarness::with_fib_v4_entries(2);
    let peer = PeerId(0x0c0f_fee0);
    let withdrawn = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 25,
    };
    let survivor = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let newcomer = IpPrefix::V4 {
        addr: [203, 0, 113, 0],
        prefix_len: 24,
    };
    let nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 129));
    let add = |prefix: IpPrefix| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![nh],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };

    h.run(async {
        for prefix in [withdrawn, survivor] {
            h.handle
                .apply_route_event(add(prefix))
                .await
                .expect("install within capacity");
        }
        // A new session re-announces everything but `withdrawn`.
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("resync");
        h.handle
            .apply_route_event(add(survivor))
            .await
            .expect("re-announce the survivor");
    });
    assert!(h.read_fib_v4([192, 0, 2, 0], 25).is_some());

    // Two GCs on a thread whose deletes fail: the sweep's own, then the
    // retry of its debt. The second is the regression.
    let (first, retry) = h.with_deletes_failing(|| {
        h.run(async {
            let first = h
                .handle
                .apply_route_event(RouteEvent::InitiationComplete)
                .await;
            let retry = h
                .handle
                .apply_route_event(RouteEvent::InitiationComplete)
                .await;
            (first, retry)
        })
    });
    assert!(first.is_err(), "the GC's delete failed: {first:?}");
    assert!(
        matches!(&retry, Err(ProgrammerError::MapWrite(_))),
        "a retried delete that fails again must fail the GC again, not \
         report a reconciled mirror: {retry:?}"
    );
    assert!(
        h.read_fib_v4([192, 0, 2, 0], 25).is_some(),
        "the withdrawn route is still installed"
    );
    assert!(
        h.run(async { h.handle.has_session_routes().await.expect("query") }),
        "an installed withdrawal is session state until its delete lands"
    );
    let refused = h.run(async { h.handle.apply_route_event(add(newcomer)).await });
    assert!(
        matches!(&refused, Err(ProgrammerError::Admission(_))),
        "the undeleted withdrawal still holds its slot: {refused:?}"
    );
    assert!(h.read_fib_v4([203, 0, 113, 0], 24).is_none());

    // From this thread the delete succeeds. The GC reports only that the
    // refusal above needs a replay, not a failed delete.
    let landed = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        matches!(&landed, Err(ProgrammerError::ReplayRequired(_))),
        "the retried delete lands; only the refusal is outstanding: {landed:?}"
    );
    assert!(
        h.read_fib_v4([192, 0, 2, 0], 25).is_none(),
        "the retried delete removed the withdrawn route"
    );

    // The replay is admitted into the freed slot, and the GC is clean.
    let replayed = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("resync");
        for prefix in [survivor, newcomer] {
            h.handle
                .apply_route_event(add(prefix))
                .await
                .expect("the freed slot admits the newcomer");
        }
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(
        replayed.is_ok(),
        "a complete replay reconciles: {replayed:?}"
    );
    assert!(h.read_fib_v4([203, 0, 113, 0], 24).is_some());
    assert!(h.read_fib_v4([198, 51, 100, 0], 24).is_some());
}

/// `has_session_routes` answers for route-source peers only.
///
/// The mirror is shared with the neighbour resolver's `local-prefix`
/// /32s, which are resident for the daemon's life and belong to no
/// session. A caller asking "did the previous stream leave anything
/// behind" — the BMP station, at every stream boundary — must see a
/// clean slate when the session's own routes are gone, or no stream
/// ever earns its first-frame liveness raise.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn only_route_source_peers_count_as_session_routes() {
    let h = ProgrammerHarness::new();
    let session_peer = PeerId(0x6060);
    let local_peer = PeerId::local_arp(33);
    let nh = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));
    let session_prefix = IpPrefix::V4 {
        addr: [198, 18, 30, 0],
        prefix_len: 24,
    };
    let local_prefix = IpPrefix::V4 {
        addr: [10, 3, 0, 9],
        prefix_len: 32,
    };

    let add = |peer: PeerId, prefix: IpPrefix| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![nh],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };

    h.run(async {
        assert!(
            !h.handle.has_session_routes().await.expect("query"),
            "a fresh programmer holds no session routes"
        );
        h.handle
            .apply_route_event(add(session_peer, session_prefix))
            .await
            .expect("session route");
        assert!(
            h.handle.has_session_routes().await.expect("query"),
            "a route-source advertisement counts"
        );
        h.handle
            .apply_route_event(RouteEvent::Del {
                peer_id: session_peer,
                prefix: session_prefix,
                path_id: None,
            })
            .await
            .expect("withdraw session route");
        assert!(
            !h.handle.has_session_routes().await.expect("query"),
            "withdrawing the session's last route leaves a clean slate"
        );
        // The local /32 arrives and must not resurrect the answer.
        h.handle
            .apply_route_event(add(local_peer, local_prefix))
            .await
            .expect("local-prefix route");
        assert!(
            !h.handle.has_session_routes().await.expect("query"),
            "a local-prefix /32 belongs to no session — counting it denies \
             every future stream its first-frame raise"
        );
        // ...and does not mask a real one either.
        h.handle
            .apply_route_event(add(session_peer, session_prefix))
            .await
            .expect("session route again");
        assert!(
            h.handle.has_session_routes().await.expect("query"),
            "a session route alongside a local one still counts"
        );
    });
}

/// `session_families` reports what the FEED delivers, not what the
/// mirror holds.
///
/// The FRR authority revokes when the feed carries a family no
/// declared upstream does. It first took that evidence from
/// `mirror_counts()`, which includes the resolver's synthetic
/// `local-prefix` routes — so a single `local-prefix6` /128 on a v4-only
/// box read as "the feed carries v6" and revoked, stickily, a valid
/// deployment (review finding, PR #234). The synthetic route here is
/// v6 and the session route is v4 on purpose: that is exactly the shape
/// that tripped it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn session_families_ignore_local_prefix_routes() {
    let h = ProgrammerHarness::new();
    let session_peer = PeerId(0x7070);
    let local_peer = PeerId::local_arp(34);
    let nh4 = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));
    let nh6 = IpAddr::V6("2001:db8::1".parse().expect("v6"));

    h.run(async {
        assert_eq!(
            h.handle.session_families().await.expect("query"),
            (false, false),
            "a fresh programmer carries no family"
        );

        // A synthetic local-prefix6 /128 — no session owns it.
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: local_peer,
                prefix: IpPrefix::V6 {
                    addr: "2001:db8::9"
                        .parse::<std::net::Ipv6Addr>()
                        .expect("v6")
                        .octets(),
                    prefix_len: 128,
                },
                nexthops: vec![nh6],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("local-prefix6 route");
        assert_eq!(
            h.handle.session_families().await.expect("query"),
            (false, false),
            "a local-prefix /128 is not a v6 feed"
        );
        let (_, mirror_v6) = h.handle.mirror_counts().await.expect("counts");
        assert_eq!(
            mirror_v6, 1,
            "while the whole mirror DOES count it — which is the difference that matters"
        );

        // The session delivers v4 only.
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: session_peer,
                prefix: IpPrefix::V4 {
                    addr: [198, 18, 31, 0],
                    prefix_len: 24,
                },
                nexthops: vec![nh4],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("session v4 route");
        assert_eq!(
            h.handle.session_families().await.expect("query"),
            (true, false),
            "v4 from the session, and still no v6 feed despite the synthetic /128"
        );
    });
}

/// `session_route_counts` counts what the authority can count: the
/// prefixes a route source delivered.
///
/// A completeness authority compares its prefix count against this. It
/// used `mirror_counts()`, which includes the resolver's `local-prefix`
/// host routes, and on a box whose feed carried 22 prefixes about 50 of
/// them made the mirror read 70: `AuthorityMismatch`, and a steering
/// gate that refused for good. The `fallback-default` is not counted
/// either (no authority holds it), but it is reported as unsourced,
/// because the second tier is fed it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn session_route_counts_leave_out_local_routes() {
    let h = ProgrammerHarness::new();
    let bgp = PeerId(0x7070);
    let default = IpPrefix::V4 {
        addr: [0, 0, 0, 0],
        prefix_len: 0,
    };
    let host = IpPrefix::V4 {
        addr: [192, 0, 2, 50],
        prefix_len: 32,
    };
    let host_nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50));
    let host6 = IpPrefix::V6 {
        addr: v6("2001:db8::50"),
        prefix_len: 128,
    };
    let host6_nh = IpAddr::V6("2001:db8::50".parse().unwrap());
    let fallback_nh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
    let bgp_nh = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
    let routed = IpPrefix::V4 {
        addr: [198, 51, 100, 0],
        prefix_len: 24,
    };
    let add = |peer_id: PeerId, prefix: IpPrefix, nh: IpAddr| RouteEvent::Add {
        peer_id,
        prefix,
        nexthops: vec![nh],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };
    let counts = |v4, v6, unsourced| SessionRouteCounts { v4, v6, unsourced };

    h.run(async {
        for event in [
            add(PeerId::local_arp(34), host, host_nh),
            add(PeerId::local_arp(34), host6, host6_nh),
        ] {
            h.handle.apply_route_event(event).await.expect("local Add");
        }
        assert_eq!(h.handle.mirror_counts().await.expect("counts"), (1, 1));
        assert_eq!(
            h.handle.session_route_counts().await.expect("counts"),
            counts(0, 0, 0),
            "local-prefix host routes belong to no session, and the second tier is not fed them"
        );

        h.handle
            .apply_route_event(add(PeerId::local_arp(33), default, fallback_nh))
            .await
            .expect("fallback-default Add");
        h.handle
            .apply_route_event(add(bgp, routed, bgp_nh))
            .await
            .expect("session Add");
        assert_eq!(
            h.handle.session_route_counts().await.expect("counts"),
            counts(1, 0, 1),
            "the session's route counts; the fallback default is fed but no source's"
        );

        // A session default lands on the fallback's record: now a session
        // route like any other.
        h.handle
            .apply_route_event(add(bgp, default, bgp_nh))
            .await
            .expect("session default Add");
        // And a session advertising a host a local-prefix also covers.
        h.handle
            .apply_route_event(add(bgp, host, bgp_nh))
            .await
            .expect("session host Add");
        assert_eq!(h.handle.mirror_counts().await.expect("counts"), (3, 1));
        assert_eq!(
            h.handle.session_route_counts().await.expect("counts"),
            counts(3, 0, 0),
            "a prefix a session advertises counts, whatever else holds it"
        );
    });
}

/// Re-advertising an identical nexthop set announces nothing.
///
/// Not an optimisation: under a peering flap the same prefix is
/// re-advertised repeatedly with an unchanged union, and a sink that
/// re-queued each one would turn churn into work for the second tier
/// with nothing to show for it. The programmer already short-circuits
/// this for its own maps; the sink must inherit that, not sit upstream
/// of it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn an_unchanged_nexthop_set_is_announced_once() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let prefix = IpPrefix::V4 {
        addr: [198, 18, 2, 0],
        prefix_len: 24,
    };
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

    h.run(async {
        for _ in 0..3 {
            h.handle
                .apply_route_event(RouteEvent::Add {
                    peer_id: PeerId(0x4444),
                    prefix,
                    nexthops: vec![nh],
                    path_id: None,
                    local_pref: None,
                    origin_asn: None,
                })
                .await
                .expect("apply Add");
        }
    });

    let announcements = sink
        .calls()
        .iter()
        .filter(|c| matches!(c, SinkCall::Resolved(p, _) if *p == prefix))
        .count();
    assert_eq!(
        announcements, 1,
        "three identical Adds must announce once, not three times"
    );
}

/// Neighbour resolution and loss both reach the sink, with the egress
/// ifindex the kernel reported.
///
/// The nexthop has to be registered first: the programmer ignores neigh
/// events for IPs it holds no nexthop for, and that filter is upstream of
/// the announcement — a sink told about every neighbour on the box would
/// be told about ones it has no route through.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn neighbour_resolution_and_loss_reach_the_sink() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
    let mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x07];
    let ifindex = 4242;

    h.run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    h.feed_neigh(NeighEvent::Learned {
        ip: nh,
        mac,
        ifindex,
        src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
    });
    h.feed_neigh(NeighEvent::Gone {
        ip: nh,
        ifindex: 4242,
    });

    let calls = sink.calls();
    assert_eq!(
        calls,
        vec![
            SinkCall::NeighResolved(nh, mac, ifindex),
            SinkCall::NeighLost(nh),
        ],
        "resolution then loss, in that order and nothing else"
    );

    // An unregistered neighbour is not announced — the programmer's own
    // filter, inherited rather than duplicated.
    let stranger = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 8));
    h.feed_neigh(NeighEvent::Gone {
        ip: stranger,
        ifindex: 4242,
    });
    assert_eq!(
        sink.calls().len(),
        2,
        "a neighbour we hold no nexthop for must not be announced"
    );
}

/// A customer host registered by `local-prefix6` reaches the second
/// tier as a neighbour — never as a route.
///
/// The chain a vpp-offload `local-route6` depends on: neigh-snoop writes
/// a STALE entry for a host VPP's glean solicited, the resolver turns it
/// into this `/128` Add (host as its own next hop, which is what
/// registers the host) plus a `Learned` (STALE carries a usable MAC, so
/// it parses as one), and the programmer announces the neighbour. VPP
/// takes it as a static neighbour on the BVI, where the attached `/64`
/// makes it a usable host route; the `/128` itself stays a local-ARP
/// route and is not announced as installable.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_local_prefix6_host_reaches_the_sink_as_a_neighbour() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let host = IpAddr::V6("2001:db8:1::51".parse().unwrap());
    let host128 = IpPrefix::V6 {
        addr: [
            0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x51,
        ],
        prefix_len: 128,
    };
    let mac = [0x02, 0, 0, 0, 0xc0, 0x51];
    let ifindex = 1337;

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId::local_arp(ifindex),
                prefix: host128,
                nexthops: vec![host],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .expect("apply local-arp /128 Add");
    });
    h.feed_neigh(NeighEvent::Learned {
        ip: host,
        mac,
        ifindex,
        src_mac: [0x02, 0, 0, 0, 0xb0, 0x01],
    });

    let calls = sink.calls();
    assert!(
        calls.contains(&SinkCall::NeighResolved(host, mac, ifindex)),
        "the snooped host must reach the second tier as a neighbour: {calls:?}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| matches!(c, SinkCall::Resolved(p, _) if *p == host128)),
        "and its /128 never as an installable route: {calls:?}"
    );
}

/// Unregistering a nexthop tells the second tier it is gone.
///
/// This is the seam's only exit for an address, and the reason is a
/// filter rather than a policy: `on_neigh_event` ignores events for IPs
/// absent from `by_ip`, so once `unregister` removes the record no
/// future `Gone` can reach the sink. Without a notification here the
/// other tier keeps the adjacency for the life of the process.
///
/// Driven through `unregister_nexthop` rather than through the
/// motivating scenario — a prefix re-advertised from NH-A to NH-B, which
/// releases NH-A through the 100 ms grace queue — because both reach the
/// same notification site and only one of them is deterministic.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn unregistering_a_nexthop_tells_the_sink_it_is_gone() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
    let mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x09];

    h.run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    h.feed_neigh(NeighEvent::Learned {
        ip: nh,
        mac,
        ifindex: 4242,
        src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
    });
    assert_eq!(
        sink.calls(),
        vec![SinkCall::NeighResolved(nh, mac, 4242)],
        "resolution reaches the sink first"
    );

    h.run(async { h.handle.unregister_nexthop(nh).await })
        .expect("unregister_nexthop");
    assert_eq!(
        sink.calls().last(),
        Some(&SinkCall::NeighLost(nh)),
        "and its removal must too — nothing else can report it afterwards"
    );

    // The filter really is closed behind it: a kernel event arriving
    // after the unregister is dropped, which is what makes the
    // notification above the only one there will ever be.
    let before = sink.calls().len();
    h.feed_neigh(NeighEvent::Gone {
        ip: nh,
        ifindex: 4242,
    });
    assert_eq!(
        sink.calls().len(),
        before,
        "a post-unregister event is filtered, so it cannot substitute"
    );
}

// ========== Neighbour loss: interface filter, re-probe, tombstones ==========
//
// Background (2026-09-15): a third of the primary's traffic was taking
// the kernel path because nexthops that lost resolution were never
// re-probed, and `status` could not show it because tombstones and
// live failures shared a bucket. These pin the three behaviours that
// fix that.

/// The kernel keys neighbours `(device, address)`. A `Gone` for the
/// nexthop's address on some *other* device is a fact about a different
/// entry and must not take the nexthop off the fast path; the same
/// event on the device it is forwarding out of must.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn neighbour_loss_on_another_interface_is_ignored() {
    let (h, sink) = ProgrammerHarness::with_sink();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));
    let mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x21];
    let live_if = 4242;

    let id = h
        .run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    h.feed_neigh(NeighEvent::Learned {
        ip: nh,
        mac,
        ifindex: live_if,
        src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
    });
    assert_eq!(h.read_nexthop(id).state, NH_STATE_RESOLVED);

    // Same address deleted on a device we never resolved it through.
    h.feed_neigh(NeighEvent::Gone {
        ip: nh,
        ifindex: live_if + 1,
    });
    let entry = h.read_nexthop(id);
    assert_eq!(
        entry.state, NH_STATE_RESOLVED,
        "foreign-device Gone must not demote"
    );
    assert_eq!(entry.dst_mac, mac);
    assert_eq!(entry.ifindex, live_if);
    assert_eq!(
        sink.calls(),
        vec![SinkCall::NeighResolved(nh, mac, live_if)],
        "and the second tier must not be told the neighbour is lost"
    );

    // A NUD_FAILED on the foreign device is filtered the same way.
    h.feed_neigh(NeighEvent::Failed {
        ip: nh,
        ifindex: live_if + 1,
        reason: "test".into(),
    });
    assert_eq!(h.read_nexthop(id).state, NH_STATE_RESOLVED);

    // On the live device it is the real thing.
    h.feed_neigh(NeighEvent::Gone {
        ip: nh,
        ifindex: live_if,
    });
    assert_eq!(h.read_nexthop(id).state, NH_STATE_INCOMPLETE);
    assert_eq!(sink.calls().last(), Some(&SinkCall::NeighLost(nh)));
}

/// The resolver keeps the bridge entries of the nexthops some route goes
/// through (`fib::fdb_refresh`), so the programmer must say which those
/// are: from the first reference to the last.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_nexthop_is_in_use_from_its_first_reference_to_its_last() {
    let (h, _sink, _resolves, resolver) = ProgrammerHarness::with_resolver_and_slow_after(None);
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 21));
    let register = || h.run(async { h.handle.register_nexthop(nh).await });
    let unregister = || h.run(async { h.handle.unregister_nexthop(nh).await });

    assert!(!resolver.is_in_use(&nh));
    register().expect("register_nexthop");
    register().expect("register_nexthop");
    assert!(resolver.is_in_use(&nh));
    unregister().expect("unregister_nexthop");
    assert!(resolver.is_in_use(&nh), "one reference is left");
    unregister().expect("unregister_nexthop");
    assert!(!resolver.is_in_use(&nh));
}

/// A nexthop that loses resolution is asked about again, with backoff,
/// until the kernel answers — and stops being asked about once it does.
/// Before this the only request ever made was the one at allocation.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn lost_nexthop_is_reprobed_until_it_resolves() {
    let (h, _sink, mut resolves) = ProgrammerHarness::with_sink_and_resolver();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 22));
    let mac = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x22];
    let learned = NeighEvent::Learned {
        ip: nh,
        mac,
        ifindex: 4242,
        src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
    };

    h.run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    // Allocation kicks once immediately (pre-existing behaviour).
    let first = h.drain_resolves(&mut resolves, Duration::from_millis(200));
    assert_eq!(
        first,
        vec![nh],
        "allocation issues exactly one immediate request"
    );

    // Resolved promptly: the schedule armed at allocation is cancelled,
    // so nothing further is asked over several ticks.
    h.feed_neigh(learned.clone());
    let quiet = h.drain_resolves(&mut resolves, Duration::from_millis(3500));
    assert!(
        quiet.is_empty(),
        "a resolved nexthop is not re-probed: {quiet:?}"
    );

    // Lost on the live device: the re-probe fires within the first
    // backoff step plus one tick (1 s + 1 s), generous for a TCG guest.
    h.feed_neigh(NeighEvent::Gone {
        ip: nh,
        ifindex: 4242,
    });
    let after_loss = h.drain_resolves(&mut resolves, Duration::from_millis(3500));
    assert!(
        !after_loss.is_empty() && after_loss.iter().all(|ip| *ip == nh),
        "a lost nexthop must be re-probed (got {after_loss:?})"
    );

    // Answered: the schedule is disarmed again. A request already due
    // when the Learned landed may still fire on the same tick; discard
    // that edge before asserting silence over several further ticks.
    h.feed_neigh(learned);
    let _ = h.drain_resolves(&mut resolves, Duration::from_millis(300));
    let settled = h.drain_resolves(&mut resolves, Duration::from_millis(3500));
    assert!(
        settled.is_empty(),
        "re-resolution stops the re-probes: {settled:?}"
    );
}

/// After the neighbour resolver re-reads the kernel — a resync after an
/// overrun, or a restarted resolver (2026-10-07) — the nexthops the
/// programmer still holds unresolved are asked about again at once, not
/// when a backoff that may have reached a minute says so.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_reprobe_nudge_asks_again_now_instead_of_at_the_backoff() {
    let (h, _sink, mut resolves) = ProgrammerHarness::with_sink_and_resolver();
    let nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 24));
    h.run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");

    // Nothing answers, so the backoff climbs: the allocation's request,
    // then re-probes 1, 2 and 4 s apart. Wait for the fourth request
    // rather than for a fixed time, so the next one is known to be a full
    // 8 s backoff away however slow the guest is.
    let mut early = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while early.len() < 4 {
        assert!(
            std::time::Instant::now() < deadline,
            "the fixture must back off before the nudge: {early:?}"
        );
        early.extend(h.drain_resolves(&mut resolves, Duration::from_millis(250)));
    }
    assert!(early.iter().all(|ip| *ip == nh), "{early:?}");

    // The nudge brings the next request forward to the next tick (1 s at
    // most), and the window allows for a slow guest while staying well
    // inside the 8 s backoff still to run. The nudged probe itself counts
    // as an attempt, so nothing else is due inside the window either.
    assert!(h.handle.reprobe_unresolved_now(), "nudge queued");
    let nudged = h.drain_resolves(&mut resolves, Duration::from_millis(4000));
    assert_eq!(
        nudged,
        vec![nh],
        "a nudged re-probe must fire on the next tick, once"
    );

    // Only that probe moved: the backoff kept its count, so the next one
    // is 16 s out, not the 2 s a restarted backoff would give. A resolver
    // nudging every few seconds through an overflow must not turn a dead
    // neighbour into a probe every few seconds.
    let after = h.drain_resolves(&mut resolves, Duration::from_millis(3000));
    assert!(
        after.is_empty(),
        "the nudge must not restart the backoff (got {after:?})"
    );
}

/// This test binary's event log, installed once in a temp dir. Tests
/// tell their own events apart by next hop.
fn event_log() -> &'static Path {
    static PATH: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("{TEST_PREFIX}-events-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("event log dir");
        let path = dir.join("events.log");
        let _ = std::fs::remove_file(&path);
        assert!(
            events::install(path.clone(), events::DEFAULT_MAX_BYTES),
            "nothing else in this binary installs an event log"
        );
        path
    })
}

/// The recorded events of `kind` about next hop `nh`, oldest first.
fn nexthop_events(kind: &str, nh: IpAddr) -> Vec<events::Record> {
    let path = event_log();
    assert!(
        events::installed().expect("installed").flush(),
        "the event log's writer answered"
    );
    let want = nh.to_string();
    let mut out = Vec::new();
    events::read_each(path, |r| {
        if r.event == kind && r.fields.get("nexthop").and_then(|v| v.as_str()) == Some(&want) {
            out.push(r);
        }
    })
    .expect("read the event log");
    out
}

/// A next hop the kernel does not answer is recorded once it has waited
/// past the threshold, with what was asked, what the resolver did and
/// what the kernel reported; and again when it resolves, with where. A
/// stretch that resolves in time is never recorded. Why: on 2026-11-05 a
/// transit next hop stayed unresolved for minutes after a reboot, and
/// nothing that said why outlived the RAM journal.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_slow_nexthop_is_recorded_with_its_probes_and_again_when_it_resolves() {
    event_log();
    let (h, _sink, mut resolves, resolver) =
        ProgrammerHarness::with_resolver_and_slow_after(Some(Duration::from_secs(2)));
    let probes = resolver.probe_log();
    let nh = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 31));
    // The loopback is ifindex 1 in every network namespace.
    let learned = NeighEvent::Learned {
        ip: nh,
        mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x31],
        ifindex: 1,
        src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
    };
    // A self-originated route's unspecified next hop has no neighbour, so
    // it is never reported, however long it stays unresolved.
    let unspecified = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    h.run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    h.run(async { h.handle.register_nexthop(unspecified).await })
        .expect("register_nexthop 0.0.0.0");
    let mut first = h.drain_resolves(&mut resolves, Duration::from_millis(200));
    first.sort();
    assert_eq!(first, vec![unspecified, nh], "allocation kicks each once");

    // Play the resolver and the kernel: the kick went out on `lo`, and the
    // kernel gave up on the solicitation twice. A failure for the same
    // address on another interface is not this next hop's.
    probes.record(nh, Probe::Kicked, std::time::Instant::now());
    probes.egress(nh, 1, "lo", Some(0));
    probes.kernel_answer(nh, "incomplete");
    for ifindex in [1, 1, 4242] {
        h.feed_neigh(NeighEvent::Failed {
            ip: nh,
            ifindex,
            reason: "kernel marked NUD_FAILED".into(),
        });
    }

    // Past the threshold, and several ticks more: reported exactly once.
    let _ = h.drain_resolves(&mut resolves, Duration::from_millis(3500));
    let _ = h.drain_resolves(&mut resolves, Duration::from_millis(1500));
    let slow = nexthop_events(events::kind::NEXTHOP_RESOLVE_SLOW, nh);
    assert_eq!(slow.len(), 1, "{slow:?}");
    assert_eq!(slow[0].level, events::Level::Warn);
    let f = &slow[0].fields;
    assert_eq!(f["routes"], 1, "{f:?}");
    assert_eq!(f["cause"], "new", "{f:?}");
    assert_eq!(f["reading"], "unanswered", "{f:?}");
    assert_eq!(f["kicked"], 1, "{f:?}");
    assert_eq!(f["kernel_failed"], 2, "{f:?}");
    assert_eq!(f["kernel"], "incomplete", "{f:?}");
    assert_eq!(f["dev"], "lo", "{f:?}");
    // The kick at allocation, and the re-probe due a second later.
    assert!(f["asked"].as_u64().unwrap() >= 2, "{f:?}");
    assert!(f["waited_secs"].as_u64().unwrap() >= 2, "{f:?}");

    // Resolved: recorded with the device, and the tally is ended.
    h.feed_neigh(learned.clone());
    let resolved = nexthop_events(events::kind::NEXTHOP_RESOLVED_LATE, nh);
    assert_eq!(resolved.len(), 1, "{resolved:?}");
    assert_eq!(resolved[0].fields["resolved_dev"], "lo");
    assert_eq!(resolved[0].fields["kernel_failed"], 2);
    assert!(probes.get(&nh).is_none(), "the tally ends with the stretch");
    assert!(
        nexthop_events(events::kind::NEXTHOP_RESOLVE_SLOW, unspecified).is_empty(),
        "an unspecified next hop is never reported"
    );

    // Lost and re-learned well inside the threshold: nothing more.
    h.feed_neigh(NeighEvent::Gone { ip: nh, ifindex: 1 });
    h.feed_neigh(learned);
    let _ = h.drain_resolves(&mut resolves, Duration::from_millis(3000));
    assert_eq!(
        nexthop_events(events::kind::NEXTHOP_RESOLVE_SLOW, nh).len(),
        1,
        "a stretch that resolved in time is not reported"
    );
}

/// A freed slot and a live nexthop the kernel gave up on both carry
/// `state = FAILED`; `family` is what tells them apart, and the shared
/// classifier is what `status`, the exporter and `fib dump` all read.
/// Pins the write-side half of that contract: the tombstone clears
/// `family`, a live failure keeps it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn freed_slot_reads_as_tombstone_not_as_failed_nexthop() {
    let (h, _sink) = ProgrammerHarness::with_sink();
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 23));

    let id = h
        .run(async { h.handle.register_nexthop(nh).await })
        .expect("register_nexthop");
    let seeded = h.read_nexthop(id);
    assert_eq!(
        NexthopSlotClass::from_entry(seeded.state, seeded.family),
        NexthopSlotClass::Incomplete,
        "the allocation seed is a live, unresolved slot — not untouched capacity"
    );

    h.feed_neigh(NeighEvent::Failed {
        ip: nh,
        ifindex: 4242,
        reason: "test".into(),
    });
    let failed = h.read_nexthop(id);
    assert_eq!(failed.state, NH_STATE_FAILED);
    assert_eq!(
        NexthopSlotClass::from_entry(failed.state, failed.family),
        NexthopSlotClass::Failed,
        "a kernel NUD_FAILED on a referenced nexthop is a live failure"
    );

    h.run(async { h.handle.unregister_nexthop(nh).await })
        .expect("unregister_nexthop");
    let freed = h.read_nexthop(id);
    assert_eq!(
        freed.state, NH_STATE_FAILED,
        "tombstone keeps the fail-closed state"
    );
    assert_eq!(
        NexthopSlotClass::from_entry(freed.state, freed.family),
        NexthopSlotClass::Freed,
        "but reads as a tombstone, so status never counts it as a failed nexthop"
    );
}

// ========== Route ledger ==========
//
// The seed a clean stop leaves for the next start, applied before any
// route event and reconciled by the live session exactly as a `Resync`
// is: re-advertisements confirm, `InitiationComplete` collects the rest.

mod ledger {
    use super::*;
    use packetframe_fast_path::fib::route_ledger::{
        encode, LedgerAdvert, LedgerMeta, LedgerRoute, RouteLedger, SharedLedgerStatus, StartReport,
    };

    pub const PEER: PeerId = PeerId(0x1ed9_e400_0000_0001);
    pub const IDENTITY: &str =
        "bgp listen 192.0.2.10 port 179 local-as 64512 peer-as 64512 peer-ip any";
    /// The attestation scope the harness's authority attests under.
    pub const SCOPE: &str = "frr 192.0.2.1=ipv4";

    pub fn nh_a() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    }

    pub fn nh_b() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))
    }

    pub fn nh6() -> IpAddr {
        IpAddr::V6("2001:db8::1".parse().unwrap())
    }

    pub fn quarter(i: u8) -> IpPrefix {
        IpPrefix::V4 {
            addr: [203, 0, 113, i * 64],
            prefix_len: 26,
        }
    }

    pub fn v6_48() -> IpPrefix {
        IpPrefix::V6 {
            addr: v6("2001:db8:a::"),
            prefix_len: 48,
        }
    }

    pub fn now_unix() -> u64 {
        packetframe_fast_path::fib::route_ledger::now_unix()
    }

    /// One advertisement from [`PEER`].
    pub fn advert(path_id: Option<u32>, local_pref: u32, nexthops: &[IpAddr]) -> LedgerAdvert {
        LedgerAdvert {
            peer: PEER,
            path_id,
            local_pref: Some(local_pref),
            nexthops: nexthops.to_vec(),
        }
    }

    /// A record wider than one seed chunk: every IPv4 prefix from /24 to
    /// /32 in the three documentation /24s, nested inside one another, and
    /// 3,000 IPv6 /48s, with single nexthops, an ECMP pair in one
    /// advertisement, and two local-pref tiers across two; plus one prefix
    /// the record names twice.
    pub fn seed_table() -> Vec<LedgerRoute> {
        let nh6b = IpAddr::V6("2001:db8::2".parse().unwrap());
        let mut out = Vec::new();
        for base in [[192, 0, 2], [198, 51, 100], [203, 0, 113]] {
            for len in 24..=32u8 {
                let step = 1u32 << (32 - len);
                for (n, a) in (0..256u32).step_by(step as usize).enumerate() {
                    let prefix = IpPrefix::V4 {
                        addr: [base[0], base[1], base[2], a as u8],
                        prefix_len: len,
                    };
                    let adverts = match (n + usize::from(len)) % 4 {
                        0 => vec![advert(None, 100, &[nh_a()])],
                        1 => vec![advert(None, 100, &[nh_a(), nh_b()])],
                        2 => vec![
                            advert(None, 100, &[nh_a()]),
                            advert(Some(1), 200, &[nh_b()]),
                        ],
                        _ => vec![
                            advert(None, 100, &[nh_b()]),
                            advert(Some(1), 100, &[nh_a()]),
                        ],
                    };
                    out.push(LedgerRoute { prefix, adverts });
                }
            }
        }
        for i in 0..3000u16 {
            let mut addr = super::v6("2001:db8::");
            addr[4..6].copy_from_slice(&i.to_be_bytes());
            let nhs = if i % 3 == 0 {
                vec![nh6(), nh6b]
            } else {
                vec![nh6()]
            };
            out.push(LedgerRoute {
                prefix: IpPrefix::V6 {
                    addr,
                    prefix_len: 48,
                },
                adverts: vec![advert(None, 100, &nhs)],
            });
        }
        out.push(LedgerRoute {
            prefix: IpPrefix::V4 {
                addr: [192, 0, 2, 0],
                prefix_len: 24,
            },
            adverts: vec![advert(Some(7), 100, &[nh_b()])],
        });
        out
    }

    pub fn route(prefix: IpPrefix, nh: IpAddr) -> LedgerRoute {
        LedgerRoute {
            prefix,
            adverts: vec![LedgerAdvert {
                peer: PEER,
                path_id: None,
                local_pref: Some(100),
                nexthops: vec![nh],
            }],
        }
    }

    pub fn ledger(routes: &[LedgerRoute], confirmed_at_unix: u64) -> RouteLedger {
        ledger_attested(routes, confirmed_at_unix, false)
    }

    /// [`ledger`], with its writer's attestation as given.
    pub fn ledger_attested(
        routes: &[LedgerRoute],
        confirmed_at_unix: u64,
        attested: bool,
    ) -> RouteLedger {
        let meta = LedgerMeta {
            writer_version: "test".into(),
            written_at_unix: now_unix(),
            confirmed_at_unix,
            attested_for: if attested {
                SCOPE.into()
            } else {
                String::new()
            },
            identity: IDENTITY.into(),
        };
        let mut ledger =
            RouteLedger::decode(encode(&meta, routes).expect("encode")).expect("decode");
        // As a start under `SCOPE` judges it.
        ledger.attested = attested;
        ledger
    }

    pub fn add(prefix: IpPrefix, nh: IpAddr) -> RouteEvent {
        RouteEvent::Add {
            peer_id: PEER,
            prefix,
            nexthops: vec![nh],
            path_id: None,
            local_pref: Some(100),
            origin_asn: None,
        }
    }

    pub fn fib_value(h: &ProgrammerHarness, p: IpPrefix) -> Option<FibValue> {
        match p {
            IpPrefix::V4 { addr, prefix_len } => h.read_fib_v4(addr, prefix_len),
            IpPrefix::V6 { addr, prefix_len } => h.read_fib_v6(addr, prefix_len),
        }
    }

    pub fn has(h: &ProgrammerHarness, p: IpPrefix) -> bool {
        fib_value(h, p).is_some()
    }

    pub fn seeded(st: &SharedLedgerStatus) -> bool {
        let st = st.lock().unwrap();
        st.start == StartReport::Seeded && st.seed.as_ref().is_some_and(|s| s.applied_at.is_some())
    }
}

/// Different advertisements can install the same ECMP group. Sharing
/// that group must preserve the ledger and each path's replay flag.
#[test]
#[ignore = "needs CAP_BPF + bpffs"]
fn shared_ecmp_keeps_the_advertised_lists_and_replay_state_separate() {
    use ledger::*;
    use packetframe_fast_path::fib::route_ledger::{LedgerRoute, RouteLedger};

    let mut paths = LedgerRoute {
        prefix: quarter(0),
        adverts: vec![
            advert(Some(0), 100, &[nh_b()]),
            advert(None, 100, &[nh_a()]),
        ],
    };
    let multi = LedgerRoute {
        prefix: quarter(1),
        adverts: vec![advert(None, 100, &[nh_b(), nh_a(), nh_b()])],
    };
    let seed = ledger(&[paths.clone(), multi.clone()], now_unix());
    let (h, sink, status) = ProgrammerHarness::with_seed(Some(seed));
    let encoded = h.run(async {
        h.handle
            .encode_ledger(IDENTITY.into(), now_unix())
            .await
            .unwrap()
    });
    let installed = fib_value(&h, paths.prefix).unwrap();
    assert_eq!(installed.kind, FIB_KIND_ECMP);
    assert_eq!(fib_value(&h, multi.prefix), Some(installed));
    let snapshot = RouteLedger::decode(encoded.bytes).unwrap();
    paths.adverts.reverse(); // (peer, None) sorts before (peer, Some(0))
    let routes: Vec<_> = snapshot.routes().collect();
    assert!(routes.contains(&paths));
    assert!(routes.contains(&multi));

    // Confirm just one path. The other path and the other prefix leave
    // at End-of-RIB, even though they shared the same installed list.
    h.run(async {
        h.handle
            .apply_route_event(add(paths.prefix, nh_a()))
            .await
            .unwrap();
        assert_eq!(status.lock().unwrap().seed.as_ref().unwrap().unconfirmed, 2);
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    assert_eq!(fib_value(&h, paths.prefix).unwrap().kind, FIB_KIND_SINGLE);
    assert!(sink
        .calls()
        .contains(&SinkCall::Resolved(paths.prefix, vec![nh_a()])));
    assert!(!has(&h, multi.prefix));
}

/// The whole life of a seed: installed and announced before any route
/// event; an identical re-advertisement changes nothing anywhere (no FIB
/// write, no second-tier delta — the replay of a full table must read
/// as quiet to everything but the stream counter); a changed one is an
/// ordinary update; and the first `InitiationComplete` removes exactly
/// what the replay did not confirm.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_seed_is_confirmed_by_the_replay_and_collected_by_the_gc() {
    use ledger::*;
    let seed = ledger(
        &[
            route(quarter(0), nh_a()),
            route(quarter(1), nh_a()),
            route(quarter(2), nh_a()),
            route(quarter(3), nh_a()),
            route(v6_48(), nh6()),
        ],
        now_unix(),
    );
    let (h, sink, status) = ProgrammerHarness::with_seed(Some(seed));

    // Queued behind the seed, so this observes it whole.
    let counts = h
        .run(async { h.handle.mirror_counts().await })
        .expect("counts");
    assert_eq!(counts, (4, 1));
    // The controller records the start's outcome; here the programmer's
    // own report is what is under test.
    assert!(seeded(&status));
    for p in [quarter(0), quarter(1), quarter(2), quarter(3), v6_48()] {
        assert!(has(&h, p), "{p:?} is in the FIB from the seed alone");
    }
    {
        let st = status.lock().unwrap();
        let s = st.seed.as_ref().unwrap();
        assert_eq!(s.unconfirmed, 5);
        assert!(s.stream_started_at.is_none());
        assert!(
            st.attestation_blocker().is_some(),
            "a seed no session has spoken to is not attestable"
        );
    }
    let after_seed = sink.calls();
    assert_eq!(
        after_seed
            .iter()
            .filter(|c| matches!(c, SinkCall::Resolved(..)))
            .count(),
        5,
        "the second tier hears every seeded route like any install: {after_seed:?}"
    );
    let before = [fib_value(&h, quarter(0)), fib_value(&h, quarter(1))];

    // The replay begins: two routes come back unchanged.
    h.run(async {
        for p in [quarter(0), quarter(1)] {
            h.handle
                .apply_route_event(add(p, nh_a()))
                .await
                .expect("replay");
        }
    });
    assert_eq!(
        sink.calls(),
        after_seed,
        "an identical re-advertisement is no delta for the second tier"
    );
    assert_eq!(
        [fib_value(&h, quarter(0)), fib_value(&h, quarter(1))],
        before,
        "nor a FIB write"
    );
    {
        let st = status.lock().unwrap();
        let s = st.seed.as_ref().unwrap();
        assert_eq!(s.unconfirmed, 3);
        assert!(s.stream_started_at.is_some());
        assert!(st.attestation_blocker().is_none());
    }

    // A route that changed while the daemon was down is an ordinary
    // update.
    h.run(async {
        h.handle
            .apply_route_event(add(quarter(2), nh_b()))
            .await
            .expect("changed route")
    });
    assert_eq!(
        sink.calls().last(),
        Some(&SinkCall::Resolved(quarter(2), vec![nh_b()]))
    );
    assert_eq!(status.lock().unwrap().seed.as_ref().unwrap().unconfirmed, 2);

    // The dump ends: what it never re-advertised is gone.
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("InitiationComplete")
    });
    let counts = h
        .run(async { h.handle.mirror_counts().await })
        .expect("counts");
    assert_eq!(counts, (3, 0));
    assert!(!has(&h, quarter(3)));
    assert!(!has(&h, v6_48()));
    for p in [quarter(0), quarter(1), quarter(2)] {
        assert!(has(&h, p), "{p:?} was confirmed and stays");
    }
    let tail: Vec<_> = sink.calls().split_off(after_seed.len());
    assert!(tail.contains(&SinkCall::Withdrawn(quarter(3))), "{tail:?}");
    assert!(tail.contains(&SinkCall::Withdrawn(v6_48())), "{tail:?}");
    let st = status.lock().unwrap();
    let s = st.seed.as_ref().unwrap();
    assert_eq!(s.unconfirmed, 0);
    assert_eq!(s.reconciled.map(|(_, removed)| removed), Some(2));
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn bgp_families_follow_paths_through_seed_replay_and_last_withdrawal() {
    use ledger::*;
    let local = PeerId::local_arp(33);
    let default = IpPrefix::V4 {
        addr: [0; 4],
        prefix_len: 0,
    };
    let mut v4 = route(default, nh_a());
    v4.adverts.push(advert(Some(1), 100, &[nh_b()]));
    let seed = ledger(&[v4, route(v6_48(), nh6())], now_unix());
    let (h, _, _) = ProgrammerHarness::with_seed(Some(seed));
    let apply = |event| h.run(h.handle.apply_route_event(event)).expect("apply");
    let families = || h.run(h.handle.session_families()).unwrap();
    let counts = || h.run(h.handle.session_route_counts()).unwrap();
    let path = |peer_id, path_id| RouteEvent::Add {
        peer_id,
        prefix: default,
        nexthops: vec![nh_b()],
        path_id,
        local_pref: None,
        origin_asn: None,
    };
    assert_eq!(families(), (true, true));
    assert!(h.run(h.handle.has_session_routes()).unwrap());
    apply(path(local, None));
    apply(add(default, nh_a()));
    apply(path(PEER, Some(1)));
    apply(RouteEvent::InitiationComplete);
    assert_eq!(families(), (true, false), "GC collected the seeded v6 path");
    assert_eq!(
        counts(),
        SessionRouteCounts {
            v4: 1,
            v6: 0,
            unsourced: 0
        }
    );

    apply(RouteEvent::Resync);
    assert_eq!(families(), (true, false), "unseen paths still count");
    apply(path(PEER, Some(1)));
    apply(path(PEER, Some(2)));
    apply(RouteEvent::InitiationComplete); // retire the old path without an id
    for id in [1, 1] {
        apply(RouteEvent::Del {
            peer_id: PEER,
            prefix: default,
            path_id: Some(id),
        });
        assert_eq!(families(), (true, false), "the second path remains");
    }
    apply(RouteEvent::Del {
        peer_id: PEER,
        prefix: default,
        path_id: Some(2),
    });
    assert_eq!(families(), (false, false));
    assert!(!h.run(h.handle.has_session_routes()).unwrap());
    assert_eq!(
        counts(),
        SessionRouteCounts {
            v4: 0,
            v6: 0,
            unsourced: 1
        }
    );
    assert!(has(&h, default), "local fallback remains");
    apply(RouteEvent::PeerDown { peer_id: local });
    assert!(!has(&h, default));
}

#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn peer_down_for_the_bgp_peer_drains_only_its_paths() {
    use ledger::*;
    let mut shared = route(quarter(0), nh_a());
    shared.adverts.push(advert(Some(1), 100, &[nh_b()]));
    let seed = ledger(&[shared, route(v6_48(), nh6())], now_unix());
    let (h, _, _) = ProgrammerHarness::with_seed(Some(seed));
    let apply = |event| h.run(h.handle.apply_route_event(event)).expect("apply");
    let other = PeerId(42);
    for prefix in [quarter(0), quarter(1)] {
        apply(RouteEvent::Add {
            peer_id: other,
            prefix,
            nexthops: vec![nh_a()],
            path_id: None,
            local_pref: None,
            origin_asn: None,
        });
    }
    apply(RouteEvent::PeerDown { peer_id: PEER });
    assert_eq!(h.run(h.handle.session_families()).unwrap(), (true, false));
    assert_eq!(h.run(h.handle.mirror_counts()).unwrap(), (2, 0));
    assert!(has(&h, quarter(0)) && has(&h, quarter(1)));
    assert!(!has(&h, v6_48()));
    apply(RouteEvent::PeerDown { peer_id: other });
    assert_eq!(h.run(h.handle.mirror_counts()).unwrap(), (0, 0));
    assert!(!h.run(h.handle.has_session_routes()).unwrap());
}

/// A live session whose only UPDATE is an empty End-of-RIB — or a BMP
/// stream whose route monitoring carried no route — fires
/// `InitiationComplete` without a single Add or Del. That reconciles the
/// seed (the GC takes all of it: the source has nothing) and is proof the
/// session spoke, so the seed must stop blocking attestation, and the
/// authority's early check must be due, rather than both waiting forever
/// on a first route that never comes.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn an_empty_end_of_rib_reconciles_the_seed_and_releases_attestation() {
    use ledger::*;
    let seed = ledger(
        &[route(quarter(0), nh_a()), route(v6_48(), nh6())],
        now_unix(),
    );
    let (h, _sink, status) = ProgrammerHarness::with_seed(Some(seed));
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await })
            .expect("counts"),
        (1, 1)
    );
    assert!(status.lock().unwrap().attestation_blocker().is_some());

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("InitiationComplete")
    });
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await })
            .expect("counts"),
        (0, 0),
        "the source re-advertised nothing, so the GC took the whole seed"
    );
    let st = status.lock().unwrap();
    let s = st.seed.as_ref().unwrap();
    assert_eq!(s.reconciled.map(|(_, removed)| removed), Some(2));
    assert!(
        s.stream_started_at.is_some(),
        "the reconciliation is the session speaking: {s:?}"
    );
    assert!(
        st.attestation_blocker().is_none(),
        "a reconciled seed blocks nothing: {:?}",
        st.attestation_blocker()
    );
    assert!(st.stream_started(), "and the early check is due");
}

/// No route event overtakes the seed. The seed goes in a chunk at a time
/// and the run loop keeps serving neighbour events between chunks, but
/// never a command — so a live advertisement sent while the seed is
/// still going in lands AFTER it. Were it the other way round, the stale
/// seeded copy would replace the live one, and the GC would then delete a
/// route the source still has.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_route_event_never_overtakes_the_seed() {
    use ledger::*;
    // Several chunks' worth, so the seed is still going in when the
    // live advertisement is sent.
    let prefixes: Vec<IpPrefix> = (0..10_000u32)
        .map(|i| {
            let mut a = v6("2001:db8:b::");
            a[6..8].copy_from_slice(&(i as u16).to_be_bytes());
            IpPrefix::V6 {
                addr: a,
                prefix_len: 64,
            }
        })
        .collect();
    let routes: Vec<_> = prefixes.iter().map(|p| route(*p, nh6())).collect();
    let last = *prefixes.last().unwrap();
    let live_nh = IpAddr::V6("2001:db8::2".parse().unwrap());
    let (h, sink, _status) = ProgrammerHarness::with_seed(Some(ledger(&routes, now_unix())));

    h.run(async {
        // The first command sent sees the seed whole — not a count from
        // partway through it.
        assert_eq!(
            h.handle.mirror_counts().await.expect("counts"),
            (0, prefixes.len()),
            "a command was served while the seed was still going in"
        );
        h.handle
            .apply_route_event(add(last, live_nh))
            .await
            .expect("live advertisement");
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("InitiationComplete");
    });
    let counts = h
        .run(async { h.handle.mirror_counts().await })
        .expect("counts");
    assert_eq!(
        counts,
        (0, 1),
        "the GC took every seeded route but the one the live session re-advertised"
    );
    assert!(has(&h, last));
    let last_word = sink
        .calls()
        .into_iter()
        .rev()
        .find(|c| matches!(c, SinkCall::Resolved(p, _) | SinkCall::Withdrawn(p) if *p == last));
    assert_eq!(
        last_word,
        Some(SinkCall::Resolved(last, vec![live_nh])),
        "the live nexthop, not the seeded one"
    );
}

/// `n` distinct /64s, `2001:db8:c:<i>::/64`: a mirror many chunks long.
fn many_v6_64s(n: usize) -> Vec<IpPrefix> {
    (0..u16::try_from(n).expect("fits the group"))
        .map(|i| {
            let mut a = v6("2001:db8:c::");
            a[6..8].copy_from_slice(&i.to_be_bytes());
            IpPrefix::V6 {
                addr: a,
                prefix_len: 64,
            }
        })
        .collect()
}

/// Long enough that a seed or walk takes many chunks.
const MANY_CHUNKS: usize = 16 * WALK_CHUNK;

/// A seed gives the runtime back between chunks.
///
/// It is up to a full table at every start, applied on the programmer's
/// task. With one of the runtime's two workers held, a task spawned beside
/// the programmer runs only when the programmer gives its worker back, so
/// it sees the seed partway — some routes announced, not all — only if
/// that happens between chunks. A seed applied in one poll shows it
/// everything at once.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_seed_gives_the_runtime_back_between_chunks() {
    use ledger::*;
    let routes: Vec<_> = many_v6_64s(MANY_CHUNKS)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));

    let watcher = t.first_sight(|s| s.resolved.load(Ordering::SeqCst));
    let seen = t.h.run(watcher).expect("watcher");
    assert!(
        seen < MANY_CHUNKS,
        "a task sharing the programmer's worker first ran when the seed had announced \
         {seen} of {MANY_CHUNKS} routes: the seed never gave the worker back"
    );
    assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));
    assert_eq!(t.sink.resolved.load(Ordering::SeqCst), MANY_CHUNKS);
}

/// A reconnect's `Resync` and its `InitiationComplete` GC give the runtime
/// back between chunks.
///
/// On 2026-10-12 a reconnect's GC removed ~1.25M advertisements in one
/// synchronous call on the control-plane runtime, and every other task on
/// it waited that long. Here the mirror spans many chunks and one of the
/// runtime's two workers is held, so a task spawned beside the programmer
/// sees the GC partway — some routes withdrawn, not all — only if the
/// programmer gives its worker back between chunks. A Resync's marks show
/// nothing outside until it answers, so its yields are counted on the
/// programmer's task instead.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_resync_and_its_gc_give_the_runtime_back_between_chunks() {
    use ledger::*;
    let routes: Vec<_> = many_v6_64s(MANY_CHUNKS)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    // Queued behind the seed, so the mirror is whole from here.
    assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));

    // Every chunk of the walk ends by returning `Pending`, so the task is
    // polled once more per chunk. In one call the walk takes one poll.
    // A poll already under way when the baseline is read (one of the
    // programmer's timers woke the task, and its loop finds the command)
    // can be the one that runs the first chunk, and it is not counted: 15
    // of 16 on the lab EFG under the whole binary's load, 2026-11-04. Only
    // then is one fewer allowed, so a skipped yield from a clean baseline
    // still fails.
    let (before, in_flight) = t.polls.read();
    t.h.run(async { t.h.handle.apply_route_event(RouteEvent::Resync).await })
        .expect("Resync");
    let polls = t.polls.polls() - before;
    let chunks = MANY_CHUNKS / WALK_CHUNK;
    assert!(
        polls >= chunks - usize::from(in_flight),
        "the Resync's walk over {MANY_CHUNKS} routes took {polls} polls of the programmer's \
         task (a poll under way at the baseline: {in_flight}): it did not give the worker back \
         between chunks"
    );

    let watcher = t.first_sight(|s| s.withdrawn.load(Ordering::SeqCst));
    let gc = t.h.run(async {
        t.h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    // Read before anything else can move it: the route source marks the
    // session reconciled on this reply, so it must follow the whole GC.
    let withdrawn_at_reply = t.sink.withdrawn.load(Ordering::SeqCst);
    assert!(gc.is_ok(), "the GC must complete: {gc:?}");
    assert_eq!(
        withdrawn_at_reply, MANY_CHUNKS,
        "the InitiationComplete reply came before the GC was whole"
    );
    let seen = t.h.run(watcher).expect("watcher");
    assert!(
        seen < MANY_CHUNKS,
        "a task sharing the programmer's worker first ran when the GC had withdrawn \
         {seen} of {MANY_CHUNKS} routes: the GC never gave the worker back"
    );
    assert_eq!(t.mirror_counts(), (0, 0));
}

/// A fully confirmed mirror needs no sweep, but the GC still closes
/// the seed and marks the session loaded for the replica pusher.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_fully_confirmed_replay_skips_the_mirror_walk() {
    use ledger::*;
    let routes: Vec<_> = many_v6_64s(MANY_CHUNKS)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    t.h.run(async {
        for r in &routes {
            t.h.handle
                .apply_route_event(add(r.prefix, nh6()))
                .await
                .unwrap();
        }
        assert_eq!(t.unconfirmed(), 0);
        let before = t.polls.polls();
        t.h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
        assert!(t.polls.polls() - before < MANY_CHUNKS / WALK_CHUNK - 1);
        let snap =
            t.h.handle
                .replica_snapshot(IDENTITY.into(), now_unix())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(snap.counts.prefixes() as usize, MANY_CHUNKS);
    });
    let status = t.status.lock().unwrap();
    assert_eq!(status.seed.as_ref().unwrap().reconciled.unwrap().1, 0);
}

/// No command overtakes a `Resync` or an `InitiationComplete`. Both walk
/// the mirror a chunk at a time and the run loop serves neighbour events
/// and its timers between chunks, but never a command:
///
/// - an `Add` sent behind a `Resync` is the new session's. Served partway
///   through the walk, a later chunk would mark it unseen and the GC would
///   delete a route the session had just announced;
/// - a question sent behind an `InitiationComplete` sees the mirror the
///   whole GC left, not one from partway through it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn no_command_overtakes_a_resync_or_its_gc() {
    use ledger::*;
    let prefixes = many_v6_64s(MANY_CHUNKS);
    let routes: Vec<_> = prefixes.iter().map(|p| route(*p, nh6())).collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));

    // Spread over the table, so a walk that let them in early would have
    // most of them still ahead of its cursor.
    let readvertised: Vec<IpPrefix> = prefixes.iter().step_by(MANY_CHUNKS / 64).copied().collect();
    t.h.run(async {
        let (resync, ()) = tokio::join!(t.h.handle.apply_route_event(RouteEvent::Resync), async {
            for p in &readvertised {
                t.h.handle
                    .apply_route_event(add(*p, nh6()))
                    .await
                    .expect("re-advertisement");
            }
        });
        resync.expect("Resync");
    });

    let (gc, counts) = t.h.run(async {
        tokio::join!(
            t.h.handle.apply_route_event(RouteEvent::InitiationComplete),
            t.h.handle.mirror_counts(),
        )
    });
    gc.expect("InitiationComplete");
    assert_eq!(
        counts.expect("counts"),
        (0, readvertised.len()),
        "a question sent behind the InitiationComplete saw the mirror partway through the GC"
    );
    for p in &readvertised {
        assert!(
            has(&t.h, *p),
            "{p:?} was re-advertised behind the Resync, and the GC deleted it"
        );
    }
    assert_eq!(
        t.sink.withdrawn.load(Ordering::SeqCst),
        MANY_CHUNKS - readvertised.len()
    );
}

/// A closed channel is not polled again, and the programmer serves on.
///
/// A closed channel's `recv` is always ready, and `select!` returns
/// `Pending` only once the task's coop budget is spent, so a loop that
/// keeps polling one spins its worker; every harness that dropped its event
/// sender ran that way. Each channel is closed in turn here, and the
/// programmer's polls over an idle interval are held to its timer ticks, a
/// few dozen a second, where a spinning loop is polled thousands of times.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_closed_channel_does_not_spin_the_programmer() {
    const IDLE: Duration = Duration::from_millis(500);
    let pins = PinDirs::setup();
    let _ebpf = load_and_pin(&pins);
    let shutdown = CancellationToken::new();
    let (events_tx, events_rx) = tokio::sync::mpsc::channel(16);
    let (programmer, handle) = FibProgrammer::new(
        open_array(&pins.path("NEXTHOPS")),
        open_lpm_v4(&pins.path("FIB_V4")),
        open_lpm_v6(&pins.path("FIB_V6")),
        open_array(&pins.path("ECMP_GROUPS")),
        events_rx,
        shutdown.clone(),
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let polls = PollCount::default();
    let task = rt.spawn(CountPolls {
        inner: Box::pin(programmer.run()),
        polls: polls.clone(),
        longest_ns: Arc::new(AtomicU64::new(0)),
    });
    let polls_while_idle = || {
        let before = polls.polls();
        rt.block_on(async { tokio::time::sleep(IDLE).await });
        polls.polls() - before
    };
    // An idle programmer is polled once per timer tick, plus once to see a
    // close. A window can hold one more tick than its length divided by the
    // period, depending on where it falls. Missed ticks burst into a single
    // poll, so a stalled runtime polls it less, never more. Doubled for
    // slack, the bound is still far below a spinning loop's thousands.
    let ticks = |period: Duration| (IDLE.as_millis() / period.as_millis()) as usize + 1;
    let bound = 2 * (ticks(RECLAIM_TICK) + ticks(REPROBE_TICK) + 1);
    let open = polls_while_idle();
    assert!(
        open <= bound,
        "premise: {open} polls in {IDLE:?} with both channels open, over the bound of {bound}"
    );

    drop(events_tx);
    let events_closed = polls_while_idle();
    assert!(
        events_closed <= bound,
        "{events_closed} polls in {IDLE:?} with the event channel closed, against {open} with \
         it open: the loop is spinning on the closed channel"
    );
    assert!(!task.is_finished(), "the programmer stopped at the close");
    let nh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let id = rt
        .block_on(handle.register_nexthop(nh))
        .expect("register_nexthop after the event channel closed");
    let nexthops: Array<MapData, NexthopEntry> = open_array(&pins.path("NEXTHOPS"));
    assert_eq!(
        nexthops.get(&id, 0).expect("NEXTHOPS read").state,
        NH_STATE_INCOMPLETE
    );
    assert_eq!(rt.block_on(handle.mirror_counts()).expect("counts"), (0, 0));

    drop(handle);
    let commands_closed = polls_while_idle();
    assert!(
        commands_closed <= bound,
        "{commands_closed} polls in {IDLE:?} with the command channel closed too, against \
         {open} with both open: the loop is spinning on the closed channel"
    );
    assert!(!task.is_finished(), "the programmer stopped at the close");

    shutdown.cancel();
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), task).await })
        .expect("the programmer stops at shutdown")
        .expect("the programmer's task did not panic");
}

/// A `PeerDown` gives the runtime back between chunks.
///
/// A full-table BMP peer's PeerDownNotification withdraws a whole table,
/// and that was one synchronous call on the control-plane runtime, the
/// shape the GC had before it was chunked. As there, a task sharing the
/// programmer's worker sees the withdrawal partway only if the programmer
/// gives the worker back between chunks. The reply must still follow the
/// last withdrawal: the BMP station counts the mirror behind it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_peer_down_gives_the_runtime_back_between_chunks() {
    use ledger::*;
    let routes: Vec<_> = many_v6_64s(MANY_CHUNKS)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    // Queued behind the seed, so the mirror is whole from here.
    assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));
    assert_eq!(t.unconfirmed(), MANY_CHUNKS as u64);

    let watcher = t.first_sight(|s| s.withdrawn.load(Ordering::SeqCst));
    let down = t.h.run(async {
        t.h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: PEER })
            .await
    });
    let withdrawn_at_reply = t.sink.withdrawn.load(Ordering::SeqCst);
    assert!(down.is_ok(), "the PeerDown must complete: {down:?}");
    assert_eq!(
        withdrawn_at_reply, MANY_CHUNKS,
        "the PeerDown reply came before the peer's routes were all withdrawn"
    );
    let seen = t.h.run(watcher).expect("watcher");
    assert!(
        seen < MANY_CHUNKS,
        "a task sharing the programmer's worker first ran when the PeerDown had withdrawn \
         {seen} of {MANY_CHUNKS} routes: the PeerDown never gave the worker back"
    );
    assert_eq!(t.mirror_counts(), (0, 0));
    assert_eq!(
        t.unconfirmed(),
        0,
        "the seeded routes were unseen, and the PeerDown removed every one"
    );
}

/// No command overtakes a `PeerDown`. It walks the departed peer's
/// prefixes a chunk at a time and the run loop serves neighbour events and
/// its timers between chunks, but never a command:
///
/// - an `Add` sent behind it is the peer coming back (a BMP PeerUp and its
///   route monitoring). Served partway through the walk, it could land on
///   a prefix still ahead of the cursor, and a later chunk would delete a
///   route the peer had just announced;
/// - a question sent behind it sees the mirror the whole walk left, which
///   is what the BMP station asks after a last peer's PeerDown, to learn
///   whether the wipe left anything behind.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn no_command_overtakes_a_peer_down() {
    use ledger::*;
    let prefixes = many_v6_64s(MANY_CHUNKS);
    let routes: Vec<_> = prefixes.iter().map(|p| route(*p, nh6())).collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));

    // Spread over the table, so a walk that let them in early would have
    // most of them still ahead of its cursor.
    let readvertised: Vec<IpPrefix> = prefixes.iter().step_by(MANY_CHUNKS / 64).copied().collect();
    let (down, counts, ()) = t.h.run(async {
        tokio::join!(
            t.h.handle
                .apply_route_event(RouteEvent::PeerDown { peer_id: PEER }),
            t.h.handle.mirror_counts(),
            async {
                for p in &readvertised {
                    t.h.handle
                        .apply_route_event(add(*p, nh6()))
                        .await
                        .expect("re-advertisement");
                }
            },
        )
    });
    down.expect("PeerDown");
    assert_eq!(
        counts.expect("counts"),
        (0, 0),
        "a question sent behind the PeerDown saw the mirror partway through it"
    );
    for p in &readvertised {
        assert!(
            has(&t.h, *p),
            "{p:?} was re-advertised behind the PeerDown, and the PeerDown deleted it"
        );
    }
    assert_eq!(t.mirror_counts(), (0, readvertised.len()));
    assert_eq!(t.sink.withdrawn.load(Ordering::SeqCst), MANY_CHUNKS);
}

/// Every key in FIB_V6, through a handle of its own.
fn fib_v6_len(pin: &Path) -> usize {
    let mut n = 0;
    for key in open_lpm_v6(pin).keys() {
        key.expect("FIB_V6 key walk");
        n += 1;
    }
    n
}

/// A shutdown partway through a GC or a `PeerDown` finishes it before the
/// programmer's task ends.
///
/// A preserving stop (`systemctl stop`) leaves XDP forwarding on the maps
/// as the programmer last wrote them. While each walk was one synchronous
/// call no cancellation could cut it short. Chunked, a cancellation seen
/// between chunks dropped the rest, and every stale or departed route the
/// cursor had not reached stayed in the maps. Here a task sharing the
/// programmer's worker cancels it once the walk has withdrawn its first
/// routes, which that task can see only between chunks.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_shutdown_mid_walk_finishes_a_gc_or_a_peer_down() {
    use ledger::*;
    for (what, event) in [
        ("GC", RouteEvent::InitiationComplete),
        ("PeerDown", RouteEvent::PeerDown { peer_id: PEER }),
    ] {
        let routes: Vec<_> = many_v6_64s(MANY_CHUNKS)
            .into_iter()
            .map(|p| route(p, nh6()))
            .collect();
        // Seeded routes are unseen, so the GC removes every one, as the
        // PeerDown does.
        let mut t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
        assert_eq!(t.mirror_counts(), (0, MANY_CHUNKS));

        let (sink, shutdown) = (t.sink.clone(), t.h.shutdown.clone());
        let cancel = t.h.rt.spawn(async move {
            loop {
                let withdrawn = sink.withdrawn.load(Ordering::SeqCst);
                if withdrawn > 0 {
                    shutdown.cancel();
                    return withdrawn;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        let handle = t.h.handle.clone();
        let reply =
            t.h.rt
                .spawn(async move { handle.apply_route_event(event).await });
        let at_cancel = t.h.run(cancel).expect("canceller");
        assert!(
            at_cancel < MANY_CHUNKS,
            "{what}: the premise, a shutdown partway through the walk: it came with \
             {at_cancel} of {MANY_CHUNKS} routes withdrawn"
        );
        let task = t.h.task.take().expect("the programmer's task");
        t.h.run(async { tokio::time::timeout(Duration::from_secs(10), task).await })
            .unwrap_or_else(|_| panic!("{what}: the programmer's task must end at shutdown"))
            .unwrap_or_else(|e| panic!("{what}: the programmer's task panicked: {e}"));

        assert_eq!(
            fib_v6_len(&t.h.pins.path("FIB_V6")),
            0,
            "{what}: routes the walk had not reached when the shutdown came are still in the \
             FIB the dataplane goes on forwarding with"
        );
        assert_eq!(
            t.sink.withdrawn.load(Ordering::SeqCst),
            MANY_CHUNKS,
            "{what}"
        );
        let answered = t.h.run(reply).expect("the sender's task");
        assert!(
            answered.is_ok(),
            "{what}: the walk, finished, is answered as one: {answered:?}"
        );
    }
}

/// Long enough that a neighbour event sent after the walk's first chunk is
/// all but certain to be served before its last, where the loop serves
/// events between chunks at all. Each pass picks the event over the next
/// chunk one time in three (`select!` starts at a random one of its six
/// arms, and usually only those two are ready), so it is passed over for all 29
/// remaining chunks about once in 10^5 runs.
const MORE_CHUNKS: usize = 30 * WALK_CHUNK;

/// Neighbour events are served between a walk's chunks.
///
/// Commands wait for a walk ([`no_command_overtakes_a_resync_or_its_gc`]),
/// but a neighbour event moves no route. Held behind a full-table GC, a
/// nexthop the kernel has just resolved would stay unresolved in the maps,
/// its traffic on the kernel path, for the length of the walk. A task
/// sharing the programmer's worker sends a `Learned` once the GC has
/// withdrawn its first routes, and the sink notes how far the GC had got
/// when the programmer applied it.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn neighbour_events_are_served_between_a_walks_chunks() {
    use ledger::*;
    let routes: Vec<_> = many_v6_64s(MORE_CHUNKS)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let t = OneFreeWorker::new(Some(ledger(&routes, now_unix())));
    assert_eq!(t.mirror_counts(), (0, MORE_CHUNKS));
    let neighbour = IpAddr::V6("2001:db8::2".parse().unwrap());
    t.h.run(async { t.h.handle.register_nexthop(neighbour).await })
        .expect("register_nexthop");

    let (sink, events) = (t.sink.clone(), t.h.events_tx.clone());
    let sender = t.h.rt.spawn(async move {
        while sink.withdrawn.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        events
            .send(NeighEvent::Learned {
                ip: neighbour,
                mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x02],
                ifindex: 4242,
                src_mac: [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01],
            })
            .await
            .expect("the event channel is open");
    });
    t.h.run(async {
        t.h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    })
    .expect("InitiationComplete");
    t.h.run(sender).expect("the sender's task");
    // Applied by now if it was served mid-walk. A version that holds events
    // behind the walk applies it just after, so wait for it either way.
    let at = t.h.run(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match t.sink.first_neighbour_at.load(Ordering::SeqCst) {
                    0 => tokio::time::sleep(Duration::from_millis(1)).await,
                    at => return at - 1,
                }
            }
        })
        .await
        .expect("the Learned is applied")
    });
    assert!(
        at < MORE_CHUNKS,
        "a Learned sent once the GC had begun was applied only when it had withdrawn {at} of \
         {MORE_CHUNKS} routes: neighbour events waited behind the walk"
    );
}

/// An owed prefix the mirror no longer holds is visited by the next GC,
/// and its debt clears once the retried delete lands.
///
/// A record leaves the mirror with its recompute still owed only through a
/// tear-down whose map delete failed, because the record goes first
/// (`withdraw_from_mirror`). A GC's walk lists the mirror, so it would
/// never reach that prefix again, and the debt would hold
/// `has_session_routes`, which a second tier keeps its deferral open on,
/// true for good. Here the mirror still holds two chunks of local routes
/// but no unseen advertisements, so the retry walks only the owed keys.
///
/// The delete fails in the kernel, on a thread whose deletes a seccomp
/// filter refuses, and lands from the test's own thread. This test once
/// injected the failure with a v4 /33, which the trie refuses on delete
/// as on insert, and expected the retry to succeed: it did only because
/// the retry never touched the map (Codex Security finding occ_26038f66).
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn an_owed_prefix_the_mirror_no_longer_holds_is_reconciled_by_the_next_gc() {
    let h = ProgrammerHarness::new();
    let session = PeerId(0x5350);
    let local = PeerId::local_arp(34);
    let withdrawn = IpPrefix::V4 {
        addr: [192, 0, 2, 0],
        prefix_len: 24,
    };
    let add = |peer: PeerId, prefix: IpPrefix, nexthop: IpAddr| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![nexthop],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };
    let local_routes = many_v6_64s(2 * WALK_CHUNK);
    h.run(async {
        for p in &local_routes {
            h.handle
                .apply_route_event(add(local, *p, ledger::nh6()))
                .await
                .expect("a local route");
        }
        h.handle
            .apply_route_event(add(session, withdrawn, ledger::nh_a()))
            .await
            .expect("the session's route");
    });
    let counts = || h.run(async { h.handle.mirror_counts().await.expect("counts") });
    let session_state = || h.run(async { h.handle.has_session_routes().await.expect("query") });
    assert!(h.read_fib_v4([192, 0, 2, 0], 24).is_some());

    // The session goes, and its route's tear-down fails at the map delete.
    let failed = h.with_deletes_failing(|| {
        h.run(async {
            h.handle
                .apply_route_event(RouteEvent::Resync)
                .await
                .expect("Resync");
            h.handle
                .apply_route_event(RouteEvent::InitiationComplete)
                .await
        })
    });
    assert!(
        failed.is_err(),
        "the premise: the GC's tear-down fails: {failed:?}"
    );
    assert_eq!(
        counts(),
        (0, local_routes.len()),
        "the premise: the record has left the mirror"
    );
    assert!(
        session_state(),
        "the premise: the owed prefix counts as session state"
    );
    assert!(
        h.read_fib_v4([192, 0, 2, 0], 24).is_some(),
        "the premise: the withdrawn route is still installed"
    );

    let retry = h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    });
    assert!(retry.is_ok(), "{retry:?}");
    assert!(
        h.read_fib_v4([192, 0, 2, 0], 24).is_none(),
        "the next GC must visit the owed prefix the mirror no longer holds and delete it"
    );
    assert!(!session_state(), "and its debt clears");
    assert_eq!(counts(), (0, local_routes.len()), "local routes stay");
}

/// A reconnect's walks judge each advertisement by its owner in every
/// chunk: the session's go, a local route stays, and a prefix carrying both
/// keeps the local one.
///
/// The prefixes alternate by thirds, so every chunk of the walk holds all
/// three shapes.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_gc_over_many_chunks_keeps_local_advertisements_and_removes_the_sessions() {
    let h = ProgrammerHarness::new();
    let session = PeerId(0x5450);
    let local = PeerId::local_arp(35);
    let nh_session = IpAddr::V6("2001:db8::5:1".parse().unwrap());
    let nh_local = IpAddr::V6("2001:db8::5:2".parse().unwrap());
    let add = |peer: PeerId, prefix: IpPrefix, nexthop: IpAddr| RouteEvent::Add {
        peer_id: peer,
        prefix,
        nexthops: vec![nexthop],
        path_id: None,
        local_pref: None,
        origin_asn: None,
    };
    let prefixes = many_v6_64s(3 * WALK_CHUNK);
    h.run(async {
        for (i, p) in prefixes.iter().enumerate() {
            if i % 3 != 1 {
                h.handle
                    .apply_route_event(add(session, *p, nh_session))
                    .await
                    .expect("a session route");
            }
            if i % 3 != 0 {
                h.handle
                    .apply_route_event(add(local, *p, nh_local))
                    .await
                    .expect("a local route");
            }
        }
    });
    let fib = |p: IpPrefix| ledger::fib_value(&h, p);
    assert_eq!(
        fib(prefixes[2]).map(|v| v.kind),
        Some(FIB_KIND_ECMP),
        "the premise: a prefix both own forwards over both nexthops"
    );
    let local_id = h
        .run(async { h.handle.register_nexthop(nh_local).await })
        .expect("the local nexthop's id");

    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("Resync");
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("InitiationComplete");
    });
    for (i, p) in prefixes.iter().enumerate() {
        let got = fib(*p);
        if i % 3 == 0 {
            assert_eq!(got, None, "{p:?} was the session's alone");
        } else {
            assert_eq!(
                got,
                Some(FibValue::single(local_id)),
                "{p:?} keeps its local advertisement, and only that"
            );
        }
    }
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await.expect("counts") }),
        (0, prefixes.len() - prefixes.len().div_ceil(3))
    );
    assert!(!h.run(async { h.handle.has_session_routes().await.expect("query") }));
}

/// What a stop writes: the route source's advertisements, and nothing
/// the neighbour resolver injected — not its `local-prefix` host routes,
/// not its `fallback-default`, not even where the fallback shares a
/// prefix with a route-source default.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn the_ledger_holds_route_source_advertisements_only() {
    use ledger::*;
    use packetframe_fast_path::fib::route_ledger::RouteLedger;
    let (h, _sink, _status) = ProgrammerHarness::with_seed(None);
    let resolver = PeerId::local_arp(7);
    let default = IpPrefix::V4 {
        addr: [0, 0, 0, 0],
        prefix_len: 0,
    };
    let host = IpPrefix::V4 {
        addr: [203, 0, 113, 200],
        prefix_len: 32,
    };
    let fallback_nh = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let encoded = h.run(async {
        for ev in [
            add(quarter(0), nh_a()),
            add(default, nh_b()),
            RouteEvent::Add {
                peer_id: resolver,
                prefix: default,
                nexthops: vec![fallback_nh],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            },
            RouteEvent::Add {
                peer_id: resolver,
                prefix: host,
                nexthops: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200))],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            },
        ] {
            h.handle.apply_route_event(ev).await.expect("add");
        }
        h.handle
            .encode_ledger(IDENTITY.into(), now_unix())
            .await
            .expect("encode")
    });
    let ledger = RouteLedger::decode(encoded.bytes).expect("decode");
    assert_eq!(ledger.peers(), &[PEER], "no resolver peer is recorded");
    let mut routes: Vec<_> = ledger.routes().collect();
    routes.sort_by_key(|r| format!("{:?}", r.prefix));
    let mut want = vec![route(quarter(0), nh_a()), route(default, nh_b())];
    want.sort_by_key(|r| format!("{:?}", r.prefix));
    assert_eq!(
        routes, want,
        "the default keeps only its route-source advertisement; the host route is absent"
    );
    assert_eq!(ledger.meta.identity, IDENTITY);
}

/// A stop records whether the authority vouched for the mirror it
/// writes: its current word, judged against the mirror as it is at the
/// stop. No authority, a disqualified one, and a converged report the
/// mirror has since shrunk away from (a GC removed most of it) all write
/// `attested: false`.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_stop_records_whether_the_authority_vouched_for_the_mirror() {
    use ledger::*;
    use packetframe_common::fib::{
        AuthorityObservation, CompletenessReport, Revocation, TableCompleteness,
    };
    let attested = |h: &ProgrammerHarness| {
        h.run(async { h.handle.encode_ledger(IDENTITY.into(), now_unix()).await })
            .expect("encode")
            .attested
    };
    let report = |authority, mirror| {
        AuthorityObservation::Clean(CompletenessReport {
            authority_routes: authority,
            mirror_routes: mirror,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        })
    };
    let fill = |h: &ProgrammerHarness| {
        h.run(async {
            for i in 0..4 {
                h.handle
                    .apply_route_event(add(quarter(i), nh_a()))
                    .await
                    .expect("add");
            }
        })
    };

    let (h, _sink, _status) = ProgrammerHarness::with_seed(None);
    fill(&h);
    assert!(!attested(&h), "no authority, no word");

    let authority = Arc::new(TableCompleteness::new());
    let (h, _sink, _status) =
        ProgrammerHarness::with_seed_and_tier(None, Some(authority.clone()), None);
    fill(&h);
    authority.record(report(4, 4));
    assert!(attested(&h), "the current word is yes for four routes");

    authority.record(AuthorityObservation::Disqualified(
        Revocation::UpstreamNotReady("upstream 192.0.2.1 is not Established".into()),
    ));
    assert!(!attested(&h), "disqualified");

    authority.record(report(400, 400));
    assert!(
        !attested(&h),
        "a converged report for 400 routes does not vouch for the four the mirror holds"
    );
}

/// A seed is whole only when its writer attested it and every route of
/// it went in: then, and only then, the second tier hears so. An
/// unattested seed seeds exactly as before.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn only_an_attested_seed_applied_in_full_is_reported_whole() {
    use ledger::*;
    use packetframe_common::fib::FeedSession;
    let routes = [route(quarter(0), nh_a()), route(quarter(1), nh_a())];
    for attested in [true, false] {
        let session = Arc::new(FeedSession::new());
        let (h, _sink, status) = ProgrammerHarness::with_seed_and_tier(
            Some(ledger_attested(&routes, now_unix(), attested)),
            None,
            Some(session.clone()),
        );
        // Queued behind the seed, so it has been applied.
        let counts = h
            .run(async { h.handle.mirror_counts().await })
            .expect("counts");
        assert_eq!(counts, (2, 0));
        assert!(seeded(&status));
        let l = session.liveness();
        assert!(l.mirror_seeded, "{l:?}");
        assert_eq!(l.seed_whole, attested, "attested {attested}: {l:?}");
        assert_eq!(
            status.lock().unwrap().seed.as_ref().map(|s| s.attested),
            Some(attested)
        );

        // The first GC ends the seed on the second tier itself, with no
        // session owner here to `mark_reconciled` (review finding, PR
        // #375: a dispatch that fails skips that, and the seed outlived
        // its GC).
        h.run(async {
            h.handle
                .apply_route_event(RouteEvent::InitiationComplete)
                .await
                .expect("InitiationComplete")
        });
        let l = session.liveness();
        assert!(
            !l.mirror_seeded && !l.seed_whole && !l.reconciled,
            "attested {attested}: {l:?}"
        );
    }
}

/// The confirmation time a stop records is the OLDEST unconfirmed
/// route's, so a stale route cannot ride from ledger to ledger.
///
/// - every route confirmed by the session that is up: the write time;
/// - the session lost (`Resync`) and nothing re-advertised: the loss;
/// - re-advertised again: the write time;
/// - a seed nobody replayed yet: the seed's own confirmation time, not
///   this stop's.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_stop_records_when_its_oldest_route_was_last_confirmed() {
    use ledger::*;
    let later = now_unix() + 100;
    let confirmed = |h: &ProgrammerHarness| {
        h.run(async { h.handle.encode_ledger(IDENTITY.into(), later).await })
            .expect("encode")
            .confirmed_at_unix
    };
    let (h, _sink, _status) = ProgrammerHarness::with_seed(None);
    h.run(async {
        for p in [quarter(0), quarter(1)] {
            h.handle
                .apply_route_event(add(p, nh_a()))
                .await
                .expect("add");
        }
    });
    assert_eq!(confirmed(&h), later);

    let lost_at = now_unix();
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Resync)
            .await
            .expect("Resync")
    });
    let c = confirmed(&h);
    assert!(
        (lost_at..lost_at + 5).contains(&c),
        "the session loss ({lost_at}), not the write ({later}): {c}"
    );

    h.run(async {
        for p in [quarter(0), quarter(1)] {
            h.handle
                .apply_route_event(add(p, nh_a()))
                .await
                .expect("re-add");
        }
    });
    assert_eq!(confirmed(&h), later, "all re-advertised: confirmed now");
    drop(h);

    let old = now_unix() - 600;
    let (h, _sink, _status) =
        ProgrammerHarness::with_seed(Some(ledger(&[route(quarter(0), nh_a())], old)));
    assert_eq!(
        confirmed(&h),
        old,
        "a stop before the replay reached the seed carries the seed's age forward"
    );
}

/// The maps a `RouteController` opens, pinned in the production layout
/// (`<bpffs>/fast-path/maps/<NAME>`) under a private bpffs directory.
fn pin_production_layout(pins: &PinDirs) -> Ebpf {
    let bytes = aligned_bpf_copy();
    let ebpf = Ebpf::load(&bytes).expect("Ebpf::load");
    let maps = pins.dir.join("fast-path").join("maps");
    std::fs::create_dir_all(&maps).expect("maps dir");
    for name in [
        "NEXTHOPS",
        "FIB_V4",
        "FIB_V6",
        "ECMP_GROUPS",
        "FIB_CACHE_CFG",
    ] {
        ebpf.map(name)
            .unwrap_or_else(|| panic!("{name} map missing from ELF"))
            .pin(maps.join(name))
            .unwrap_or_else(|e| panic!("pin {name}: {e}"));
    }
    ebpf
}

/// A restart, end to end through the control plane — minus only the
/// process boundary and the route source: a start seeds from a ledger,
/// the preserving stop writes the mirror back out, and the next start's
/// consume hands back the same routes for the same route source.
///
/// The `RouteController` is the production wiring (its own runtime, the
/// netlink resolver, the programmer opened from production pin paths), so
/// this is the one place the seed hand-over and `preserve_route_ledger`
/// are exercised together rather than piece by piece.
#[test]
#[ignore = "needs CAP_BPF + bpffs + netlink; run via sudo -E cargo test -- --ignored"]
fn a_preserving_stop_and_the_next_start_round_trip_the_mirror() {
    use ledger::*;
    use packetframe_fast_path::fib::controller::{
        LedgerWiring, Preserved, ResolverPolicy, RouteController, RouteFeed, SecondTierSignals,
    };
    use packetframe_fast_path::fib::route_ledger::{
        consume, shared_status, Consumed, Expectations,
    };

    let pins = PinDirs::setup();
    let ebpf = pin_production_layout(&pins);
    let state_dir = std::env::temp_dir().join(format!("pf-ledger-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();
    // Pinned, not left to the umask: the reader refuses a state-dir
    // group or others can write.
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let routes = vec![
        route(quarter(0), nh_a()),
        route(quarter(1), nh_b()),
        route(v6_48(), nh6()),
    ];
    let status = shared_status();
    let session = Arc::new(packetframe_common::fib::FeedSession::new());
    let ctrl = RouteController::start(
        &pins.dir,
        RouteFeed {
            // A real listener nothing will dial: with no route source at
            // all the controller declares the feed reconciled by
            // definition, which is not the restart under test.
            source: Some(
                packetframe_fast_path::fib::controller::RouteSourceConfig::Bgp {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    local_as: 64512,
                    peer_as: 64512,
                    router_id: Ipv4Addr::new(192, 0, 2, 10),
                    peer_acl: Vec::new(),
                    expected_peer_ip: None,
                    anyip: false,
                    local_peers: packetframe_fast_path::fib::local_peer::LocalPeers::root_only(),
                },
            ),
            integrity_authority: packetframe_common::config::IntegrityAuthoritySpec::None,
            asn_table: None,
            ecmp_max_local_pref: None,
        },
        ResolverPolicy::default(),
        std::collections::HashMap::new(),
        None,
        SecondTierSignals {
            completeness: None,
            feed_session: Some(session.clone()),
        },
        LedgerWiring {
            seed: Some(ledger(&routes, now_unix())),
            status: status.clone(),
            identity: Some(IDENTITY.into()),
            dry_run: None,
            replica: Default::default(),
        },
    )
    .expect("RouteController::start");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let prog = ctrl.programmer_handle();
    assert_eq!(
        rt.block_on(prog.mirror_counts()).expect("counts"),
        (2, 1),
        "the seed is in before the first command is served"
    );
    let seen = session.liveness();
    assert!(
        seen.mirror_seeded && !seen.up,
        "the second tier is told the mirror is a seed, not a table loading from empty, \
         before any route source has spoken: {seen:?}"
    );

    let written = ctrl.preserve_route_ledger(&state_dir);
    match &written {
        Preserved::Written { counts, .. } => assert_eq!(counts.prefixes(), 3),
        other => panic!("{other:?}"),
    }
    ctrl.shutdown();

    let exp = Expectations {
        spec: packetframe_common::config::RouteLedgerSpec::default(),
        forwarding_mode: packetframe_common::config::ForwardingMode::PacketframeFib,
        identity: Some(IDENTITY),
        single_peer: None,
        attestation_scope: None,
        now_unix: now_unix(),
    };
    let again = match consume(&state_dir, &exp) {
        Consumed::Seed(l) => l,
        other => panic!("{other:?}"),
    };
    let mut got: Vec<_> = again.routes().collect();
    got.sort_by_key(|r| format!("{:?}", r.prefix));
    let mut want = routes;
    want.sort_by_key(|r| format!("{:?}", r.prefix));
    assert_eq!(
        got, want,
        "the next start gets back exactly what was seeded"
    );
    assert!(
        !packetframe_fast_path::fib::route_ledger::path_in(&state_dir).exists(),
        "and consumed it"
    );
    let _ = std::fs::remove_dir_all(&state_dir);
    drop(ebpf);
}

/// Three chunks for the stop test: it holds the walk in its second, and
/// the rest stays small enough to finish inside the stop's wait under
/// emulation too.
const STOP_ROUTES: usize = 3 * WALK_CHUNK;

/// A sink that holds the programmer for `hold` in the first withdrawal of
/// a walk's second chunk, so the walk's rest outlasts the runtime's own
/// two-second shutdown, as a full table's can on a gateway's cores.
struct HoldingSink {
    withdrawn: AtomicUsize,
    holding: std::sync::atomic::AtomicBool,
    hold: Duration,
}

impl ResolvedRouteSink for HoldingSink {
    fn route_resolved(&self, _: IpPrefix, _: &[IpAddr]) {}
    fn route_withdrawn(&self, _: IpPrefix) {
        if self.withdrawn.fetch_add(1, Ordering::SeqCst) == WALK_CHUNK {
            self.holding.store(true, Ordering::SeqCst);
            std::thread::sleep(self.hold);
        }
    }
    fn neighbour_resolved(&self, _: IpAddr, _: [u8; 6], _: u32) {}
    fn neighbour_lost(&self, _: IpAddr) {}
}

/// The preserving stop finishes a GC the programmer is partway through.
///
/// `systemctl stop` drops the controller without `shutdown()` and leaves
/// XDP forwarding on the maps (SPEC.md §8.5). The runtime's own shutdown
/// waits two seconds for its workers and drops every task it does not
/// find being polled, so the stop has to wait for the programmer itself.
/// The walk is held three seconds in the sink when the stop comes, and the
/// stop must still return with every route the GC was removing gone from
/// the maps.
#[test]
#[ignore = "needs CAP_BPF + bpffs + netlink; run via sudo -E cargo test -- --ignored"]
fn a_preserving_stop_finishes_a_gc_under_way() {
    use ledger::*;
    use packetframe_fast_path::fib::controller::{
        LedgerWiring, ResolverPolicy, RouteController, RouteFeed, SecondTierSignals,
    };

    let pins = PinDirs::setup();
    let ebpf = pin_production_layout(&pins);
    let routes: Vec<_> = many_v6_64s(STOP_ROUTES)
        .into_iter()
        .map(|p| route(p, nh6()))
        .collect();
    let sink = Arc::new(HoldingSink {
        withdrawn: AtomicUsize::new(0),
        holding: std::sync::atomic::AtomicBool::new(false),
        hold: Duration::from_secs(3),
    });
    let ctrl = RouteController::start(
        &pins.dir,
        RouteFeed {
            // A listener nothing dials, as in the round trip above.
            source: Some(
                packetframe_fast_path::fib::controller::RouteSourceConfig::Bgp {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    local_as: 64512,
                    peer_as: 64512,
                    router_id: Ipv4Addr::new(192, 0, 2, 10),
                    peer_acl: Vec::new(),
                    expected_peer_ip: None,
                    anyip: false,
                    local_peers: packetframe_fast_path::fib::local_peer::LocalPeers::root_only(),
                },
            ),
            integrity_authority: packetframe_common::config::IntegrityAuthoritySpec::None,
            asn_table: None,
            ecmp_max_local_pref: None,
        },
        ResolverPolicy::default(),
        std::collections::HashMap::new(),
        Some(sink.clone()),
        SecondTierSignals {
            completeness: None,
            feed_session: None,
        },
        LedgerWiring {
            // Seeded routes are unseen: the GC removes every one.
            seed: Some(ledger(&routes, now_unix())),
            status: packetframe_fast_path::fib::route_ledger::shared_status(),
            identity: Some(IDENTITY.into()),
            dry_run: None,
            replica: Default::default(),
        },
    )
    .expect("RouteController::start");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let prog = ctrl.programmer_handle();
    assert_eq!(
        rt.block_on(prog.mirror_counts()).expect("counts"),
        (0, STOP_ROUTES)
    );
    rt.block_on(prog.queue_route_event(RouteEvent::InitiationComplete))
        .expect("InitiationComplete queued");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !sink.holding.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "the GC never reached its second chunk"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    drop(ctrl);
    assert_eq!(
        fib_v6_len(&pins.dir.join("fast-path").join("maps").join("FIB_V6")),
        0,
        "the stop returned with routes the GC had not reached still in the FIB the \
         dataplane goes on forwarding with"
    );
    assert_eq!(sink.withdrawn.load(Ordering::SeqCst), STOP_ROUTES);
    drop(ebpf);
}

/// A preserving stop that lands mid-GC writes the mirror the GC leaves,
/// never one from partway through it.
///
/// The ledger is the next start's seed. Taken mid-walk it would carry
/// every stale route the GC had not reached yet into that start, to be
/// forwarded on until its first GC. The snapshot is a command, and commands
/// wait for a walk, so it is taken once the GC is done. The walk is held in
/// the sink when the stop begins.
#[test]
#[ignore = "needs CAP_BPF + bpffs + netlink; run via sudo -E cargo test -- --ignored"]
fn a_preserving_stop_mid_gc_writes_the_mirror_the_gc_leaves() {
    use ledger::*;
    use packetframe_fast_path::fib::controller::{
        LedgerWiring, Preserved, ResolverPolicy, RouteController, RouteFeed, SecondTierSignals,
    };
    use packetframe_fast_path::fib::route_ledger::{consume, Consumed, Expectations};

    let pins = PinDirs::setup();
    let ebpf = pin_production_layout(&pins);
    let state_dir = std::env::temp_dir().join(format!(
        "pf-ledger-mid-gc-{}-{}",
        std::process::id(),
        TEST_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&state_dir);
    std::fs::create_dir_all(&state_dir).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // Many chunks, so a loop that let the snapshot in mid-walk would
    // nearly always take it with chunks still to go.
    let prefixes = many_v6_64s(MANY_CHUNKS);
    let routes: Vec<_> = prefixes.iter().map(|p| route(*p, nh6())).collect();
    let sink = Arc::new(HoldingSink {
        withdrawn: AtomicUsize::new(0),
        holding: std::sync::atomic::AtomicBool::new(false),
        hold: Duration::from_secs(1),
    });
    let ctrl = RouteController::start(
        &pins.dir,
        RouteFeed {
            source: Some(
                packetframe_fast_path::fib::controller::RouteSourceConfig::Bgp {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    local_as: 64512,
                    peer_as: 64512,
                    router_id: Ipv4Addr::new(192, 0, 2, 10),
                    peer_acl: Vec::new(),
                    expected_peer_ip: None,
                    anyip: false,
                    local_peers: packetframe_fast_path::fib::local_peer::LocalPeers::root_only(),
                },
            ),
            integrity_authority: packetframe_common::config::IntegrityAuthoritySpec::None,
            asn_table: None,
            ecmp_max_local_pref: None,
        },
        ResolverPolicy::default(),
        std::collections::HashMap::new(),
        Some(sink.clone()),
        SecondTierSignals {
            completeness: None,
            feed_session: None,
        },
        LedgerWiring {
            seed: Some(ledger(&routes, now_unix())),
            status: packetframe_fast_path::fib::route_ledger::shared_status(),
            identity: Some(IDENTITY.into()),
            dry_run: None,
            replica: Default::default(),
        },
    )
    .expect("RouteController::start");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let prog = ctrl.programmer_handle();
    // The live session re-advertises a few of the seeded routes; the GC
    // removes the rest.
    let kept: Vec<IpPrefix> = prefixes.iter().step_by(MANY_CHUNKS / 64).copied().collect();
    rt.block_on(async {
        for p in &kept {
            prog.apply_route_event(add(*p, nh6()))
                .await
                .expect("re-advertisement");
        }
        prog.queue_route_event(RouteEvent::InitiationComplete)
            .await
            .expect("InitiationComplete queued");
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !sink.holding.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "the GC never reached its second chunk"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    let written = ctrl.preserve_route_ledger(&state_dir);
    match &written {
        Preserved::Written { counts, .. } => assert_eq!(
            counts.prefixes() as usize,
            kept.len(),
            "the ledger holds routes the GC was removing when the stop began"
        ),
        other => panic!("{other:?}"),
    }
    drop(ctrl);

    let exp = Expectations {
        spec: packetframe_common::config::RouteLedgerSpec::default(),
        forwarding_mode: packetframe_common::config::ForwardingMode::PacketframeFib,
        identity: Some(IDENTITY),
        single_peer: None,
        attestation_scope: None,
        now_unix: now_unix(),
    };
    let again = match consume(&state_dir, &exp) {
        Consumed::Seed(l) => l,
        other => panic!("{other:?}"),
    };
    let mut got: Vec<IpPrefix> = again.routes().map(|r| r.prefix).collect();
    got.sort_by_key(|p| format!("{p:?}"));
    let mut want = kept;
    want.sort_by_key(|p| format!("{p:?}"));
    assert_eq!(got, want, "the next start seeds exactly what the GC left");
    let _ = std::fs::remove_dir_all(&state_dir);
    drop(ebpf);
}

/// Every FIB entry, both families, as the kernel holds them.
fn fib_dump(h: &ProgrammerHarness) -> Vec<(u32, Vec<u8>, FibValue)> {
    let mut out: Vec<(u32, Vec<u8>, FibValue)> = Vec::new();
    for e in open_lpm_v4(&h.pins.path("FIB_V4")).iter() {
        let (k, v) = e.expect("FIB_V4 walk");
        out.push((k.prefix_len(), k.data().to_vec(), v));
    }
    for e in open_lpm_v6(&h.pins.path("FIB_V6")).iter() {
        let (k, v) = e.expect("FIB_V6 walk");
        out.push((k.prefix_len(), k.data().to_vec(), v));
    }
    out.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    out
}

/// What a seed left: the FIB, the second tier's calls in order, the
/// mirror's counts, and how many routes the seed counted failed.
type SeedOutcome = (
    Vec<(u32, Vec<u8>, FibValue)>,
    Vec<SinkCall>,
    (usize, usize),
    u64,
);

/// Seed [`ledger::seed_table`] with `writes`, from a thread on which
/// `bpf(cmd)` fails with `errno` for each of `failing`.
fn seed_outcome(writes: SeedWrites, failing: &[(u32, i32)]) -> SeedOutcome {
    use ledger::*;
    let routes = seed_table();
    let (h, sink, status) =
        ProgrammerHarness::seeded_with(Some(ledger(&routes, now_unix())), None, None, writes, None);
    // The seed runs when the current-thread runtime is first driven, so on
    // the thread driving it here.
    let counts = std::thread::scope(|s| {
        s.spawn(|| {
            for (cmd, errno) in failing {
                fail_bpf_cmd_on_this_thread(*cmd, *errno);
            }
            h.run(async { h.handle.mirror_counts().await })
                .expect("counts")
        })
        .join()
        .expect("the seeding thread")
    });
    let st = status.lock().unwrap();
    let seed = st.seed.as_ref().expect("the seed's report");
    let failed = seed.failed;
    drop(st);
    (fib_dump(&h), sink.calls(), counts, failed)
}

const BPF_MAP_UPDATE_BATCH: u32 = 26;

/// A seed's FIB writes go to the kernel a chunk at a time in one batch,
/// and leave exactly what one write per route left: the same entries
/// with the same values, the same second-tier announcements in the same
/// order, and the same mirror. Over a record wider than a chunk, with
/// nested prefixes, ECMP sets, local-pref tiers and a prefix named twice.
#[test]
#[ignore = "needs CAP_BPF + bpffs"]
fn a_batched_seed_writes_what_one_write_per_route_does() {
    let batched = seed_outcome(SeedWrites::Batched, &[]);
    let single = seed_outcome(SeedWrites::OneAtATime, &[]);
    let routes = ledger::seed_table();
    let v6 = routes
        .iter()
        .filter(|r| matches!(r.prefix, IpPrefix::V6 { .. }))
        .count();
    // The repeated prefix is one entry.
    let v4 = routes.len() - v6 - 1;
    assert!(routes.len() > 2048, "wider than one seed chunk");
    assert_eq!(batched.2, (v4, v6), "every route in the mirror");
    assert_eq!(batched.0.len(), v4 + v6, "every route in the FIB");
    assert_eq!(batched.3, 0, "nothing failed");
    assert!(
        batched.0.iter().any(|(_, _, v)| v.kind == FIB_KIND_ECMP),
        "the table exercises ECMP groups"
    );
    assert_eq!(batched, single);
}

/// A kernel without batched LPM updates, which refuses the command
/// (`EINVAL` before 5.6, `ENOTSUPP` for a map type without them), and one
/// that fails each batch for another reason, still get every route of the
/// seed, and the same FIB and announcements as one write per route.
#[test]
#[ignore = "needs CAP_BPF + bpffs"]
fn a_kernel_that_refuses_batches_still_gets_every_seeded_route() {
    let single = seed_outcome(SeedWrites::OneAtATime, &[]);
    for errno in [libc::EINVAL, 524, libc::EPERM] {
        let refused = seed_outcome(SeedWrites::Batched, &[(BPF_MAP_UPDATE_BATCH, errno)]);
        assert_eq!(refused, single, "batches failing with errno {errno}");
    }
}

/// A FIB write the kernel refuses fails its route the same way whether it
/// went out in a batch or alone: the route stays in the mirror unannounced,
/// counts as failed, and the IPv6 routes beside it install as usual.
#[test]
#[ignore = "needs CAP_BPF + bpffs"]
fn a_refused_seed_write_fails_its_route_alike_batched_or_not() {
    let batched = seed_outcome(SeedWrites::V4Refused { batched: true }, &[]);
    let single = seed_outcome(SeedWrites::V4Refused { batched: false }, &[]);
    let routes = ledger::seed_table();
    let v4_routes = routes
        .iter()
        .filter(|r| matches!(r.prefix, IpPrefix::V4 { .. }))
        .count();
    let v6 = routes.len() - v4_routes;
    assert_eq!(
        batched.3, v4_routes as u64,
        "each IPv4 route failed, the repeat too"
    );
    assert_eq!(
        batched.2,
        (v4_routes - 1, v6),
        "failed routes stay in the mirror"
    );
    assert_eq!(batched.0.len(), v6, "only IPv6 reached the FIB");
    // The second tier hears the IPv6 routes and nothing of the IPv4 ones.
    // It also hears each nexthop a failed write released lost, once per
    // failed route when each is written alone and once per chunk when
    // they are batched, so those are left out of the comparison.
    let routes_told = |o: &SeedOutcome| -> Vec<SinkCall> {
        o.1.iter()
            .filter(|c| matches!(c, SinkCall::Resolved(..) | SinkCall::Withdrawn(_)))
            .cloned()
            .collect()
    };
    assert!(
        routes_told(&batched)
            .iter()
            .all(|c| matches!(c, SinkCall::Resolved(IpPrefix::V6 { .. }, _))),
        "no failed route was announced"
    );
    // The same entries. Not the same nexthop slot numbers: a failed write
    // releases its nexthops when its chunk is flushed rather than at once,
    // so a later route can be handed a different free slot.
    let keys = |o: &SeedOutcome| -> Vec<(u32, Vec<u8>)> {
        o.0.iter().map(|(l, a, _)| (*l, a.clone())).collect()
    };
    assert_eq!(keys(&batched), keys(&single));
    assert_eq!(routes_told(&batched), routes_told(&single));
    assert_eq!((batched.2, batched.3), (single.2, single.3));
}

/// One measured run of a seed at the production table's size, against
/// real BPF maps: how long a start spends putting 1.35M routes into the
/// FIB before the route source's first route is served, and how long a
/// stop spends snapshotting them. IPv6 /64s from 2001:db8::/32 only
/// (documentation space has no 1.1M distinct IPv4 prefixes), which makes
/// it an upper bound: the v6 trie insert is the dearer one.
///
/// Gated on `PF_MEASURE_LEDGER_SEED=1` as well as `--ignored`, so the qemu
/// job's `--ignored` run does not spend minutes on it. Runs on the
/// daemon's allocator setting ([`production_malloc`]).
#[test]
#[ignore = "needs CAP_BPF + bpffs; measurement, also needs PF_MEASURE_LEDGER_SEED=1"]
fn measure_a_full_table_seed() {
    use ledger::*;
    if std::env::var("PF_MEASURE_LEDGER_SEED").is_err() {
        eprintln!("skipped: set PF_MEASURE_LEDGER_SEED=1 to measure");
        return;
    }
    let malloc = production_malloc();
    const N: u32 = 1_350_000;
    let nhs: Vec<IpAddr> = (1..=768u16)
        .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
        .collect();
    let routes: Vec<_> = (0..N)
        .map(|i| {
            let mut a = v6("2001:db8::");
            a[4..8].copy_from_slice(&i.to_be_bytes());
            route(
                IpPrefix::V6 {
                    addr: a,
                    prefix_len: 64,
                },
                nhs[i as usize % nhs.len()],
            )
        })
        .collect();
    let seed = ledger(&routes, now_unix());
    drop(routes);
    let started = std::time::Instant::now();
    let (h, _sink, status) = ProgrammerHarness::with_seed(Some(seed));
    let counts = h
        .run(async { h.handle.mirror_counts().await })
        .expect("counts");
    let seed_took = started.elapsed();
    assert_eq!(counts, (0, N as usize));
    let applied = status.lock().unwrap().seed.as_ref().unwrap().apply_took;
    let started = std::time::Instant::now();
    let enc = h
        .run(async { h.handle.encode_ledger(IDENTITY.into(), now_unix()).await })
        .expect("encode");
    let encode_took = started.elapsed();
    println!(
        "seed of {N} routes into real BPF maps, malloc {malloc:?}: {seed_took:?} until the \
         first command was served (programmer's own figure {applied:?}); stop-side snapshot \
         {encode_took:?} ({} bytes)",
        enc.bytes.len()
    );
}

/// The allocator setting `packetframe run` starts with, through the same
/// call, so a measurement times what the daemon runs. It is
/// process-wide: every test in this binary runs on it from here on.
/// `PACKETFRAME_MALLOC_FASTBINS=on` measures glibc's default instead,
/// as the same variable would give the daemon.
fn production_malloc() -> packetframe_common::malloc::Fastbins {
    packetframe_common::malloc::disable_fastbins()
}

/// This process's resident set and its peak so far, in MiB
/// (`/proc/self/status`).
fn rss_mib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
    let mib = |key: &str| -> u64 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.trim().strip_suffix(" kB"))
            .and_then(|kb| kb.trim().parse::<u64>().ok())
            .map(|kb| kb / 1024)
            .unwrap_or_else(|| panic!("{key} in /proc/self/status"))
    };
    (mib("VmRSS:"), mib("VmHWM:"))
}

/// What a seed, a `Resync` and its GC, and a `PeerDown` take over a full
/// table, and the longest the programmer held its worker in one poll
/// during each: the bound the chunking buys the rest of the control-plane
/// runtime. The walks' longest poll includes the one unchunked step, the
/// copy of the prefixes at the start of the walk, and, with glibc's
/// fastbins on, the consolidation that freeing a full table's routes sets
/// off. Runs on the daemon's allocator setting ([`production_malloc`]),
/// and prints this process's resident set after each phase; the test's
/// own copy of the second seed is in it, alike in both settings.
#[test]
#[ignore = "needs CAP_BPF + bpffs; measurement, also needs PF_MEASURE_LEDGER_SEED=1"]
fn measure_full_table_walks() {
    use ledger::*;
    if std::env::var("PF_MEASURE_LEDGER_SEED").is_err() {
        eprintln!("skipped: set PF_MEASURE_LEDGER_SEED=1 to measure");
        return;
    }
    let malloc = production_malloc();
    // Under FIB_V6_CAP, so every route installs and the GC withdraws each.
    const N: u32 = 1_000_000;
    let nhs: Vec<IpAddr> = (1..=768u16)
        .map(|i| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)))
        .collect();
    let routes: Vec<_> = (0..N)
        .map(|i| {
            let mut a = v6("2001:db8::");
            a[4..8].copy_from_slice(&i.to_be_bytes());
            route(
                IpPrefix::V6 {
                    addr: a,
                    prefix_len: 64,
                },
                nhs[i as usize % nhs.len()],
            )
        })
        .collect();
    let seed = ledger(&routes, now_unix());
    // The GC leaves nothing for a PeerDown, which gets a seed of its own.
    let peer_down_seed = ledger(&routes, now_unix());
    drop(routes);

    let started = std::time::Instant::now();
    let t = OneFreeWorker::new(Some(seed));
    assert_eq!(t.mirror_counts(), (0, N as usize));
    let seed_took = (started.elapsed(), t.take_longest_poll());
    let rss_seeded = rss_mib().0;

    let started = std::time::Instant::now();
    t.h.run(async { t.h.handle.apply_route_event(RouteEvent::Resync).await })
        .expect("Resync");
    let resync_took = (started.elapsed(), t.take_longest_poll());

    let started = std::time::Instant::now();
    t.h.run(async {
        t.h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
    })
    .expect("InitiationComplete");
    let gc_took = (started.elapsed(), t.take_longest_poll());
    assert_eq!(t.sink.withdrawn.load(Ordering::SeqCst), N as usize);
    let rss_gc = rss_mib().0;
    drop(t);

    let t = OneFreeWorker::new(Some(peer_down_seed));
    assert_eq!(t.mirror_counts(), (0, N as usize));
    t.take_longest_poll();
    let started = std::time::Instant::now();
    t.h.run(async {
        t.h.handle
            .apply_route_event(RouteEvent::PeerDown { peer_id: PEER })
            .await
    })
    .expect("PeerDown");
    let peer_down_took = (started.elapsed(), t.take_longest_poll());
    assert_eq!(t.sink.withdrawn.load(Ordering::SeqCst), N as usize);
    let (rss_peer_down, rss_peak) = rss_mib();

    println!(
        "{N} routes into real BPF maps, one of two workers held, malloc {malloc:?}; \
         (whole, longest poll): seed {seed_took:?}, Resync {resync_took:?}, GC {gc_took:?}, \
         PeerDown {peer_down_took:?}; RSS MiB: seeded {rss_seeded}, after GC {rss_gc}, \
         after PeerDown {rss_peer_down}, peak {rss_peak}"
    );
}

// --- route-ledger-replica ----------------------------------------------------

mod replica_support {
    use super::ledger::*;
    use super::*;
    use packetframe_fast_path::fib::replica::{shared_status, Adopter, SharedReplicaStatus};
    use packetframe_fast_path::fib::route_ledger::{
        encode, LedgerMeta, LedgerRoute, OwnedExpectations,
    };

    pub fn standby_dir(tag: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("pf-replica-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    /// What the standby judges a replica against: this harness's route
    /// source, under the harness authority's scope.
    pub fn exp() -> OwnedExpectations {
        OwnedExpectations {
            spec: packetframe_common::config::RouteLedgerSpec::default(),
            forwarding_mode: packetframe_common::config::ForwardingMode::PacketframeFib,
            identity: Some(IDENTITY.into()),
            single_peer: None,
            attestation_scope: Some(SCOPE.into()),
        }
    }

    pub fn adopter(dir: &std::path::Path) -> (Adopter, SharedReplicaStatus) {
        let status = shared_status();
        (
            Adopter {
                path: dir.join(packetframe_fast_path::fib::replica::REPLICA_FILE_NAME),
                exp: packetframe_fast_path::fib::replica::shared_expectations(exp()),
                status: status.clone(),
            },
            status,
        )
    }

    /// An attested replica of `routes`, kept in `dir` as the listener keeps one.
    pub fn place(dir: &std::path::Path, routes: &[LedgerRoute], confirmed_at_unix: u64) {
        let meta = LedgerMeta {
            writer_version: "test".into(),
            written_at_unix: now_unix(),
            confirmed_at_unix,
            attested_for: SCOPE.into(),
            identity: IDENTITY.into(),
        };
        packetframe_fast_path::fib::route_ledger::write_file(
            &dir.join(packetframe_fast_path::fib::replica::REPLICA_FILE_NAME),
            &encode(&meta, routes).unwrap(),
        )
        .unwrap();
    }

    pub fn standby(
        dir: &std::path::Path,
        session: Option<Arc<packetframe_common::fib::FeedSession>>,
    ) -> (
        ProgrammerHarness,
        Arc<RecordingSink>,
        packetframe_fast_path::fib::route_ledger::SharedLedgerStatus,
        SharedReplicaStatus,
    ) {
        let (a, rstatus) = adopter(dir);
        let completeness = Some(Arc::new(packetframe_common::fib::TableCompleteness::new()));
        let (h, sink, status) = ProgrammerHarness::seeded_with(
            None,
            completeness,
            session,
            SeedWrites::Batched,
            Some(a),
        );
        (h, sink, status, rstatus)
    }
}

/// The standby's whole path with real maps on both sides: a primary's
/// programmer snapshots its mirror, the snapshot is pushed over TCP to a
/// listener that judges and keeps it, and the standby's first connect
/// seeds an empty mirror from it with every route the primary had.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_primary_snapshot_pushed_to_a_standby_seeds_it_at_the_first_connect() {
    use ledger::*;
    use packetframe_fast_path::fib::programmer::AdoptOutcome;
    use packetframe_fast_path::fib::replica::{
        push_snapshot, spawn_listener, ListenConfig, PushConfig, Snapshot,
    };
    use replica_support::*;

    // The primary: a live session's table.
    let (primary, _sink, _status) = ProgrammerHarness::with_seed(None);
    let table = [quarter(0), quarter(1), quarter(2), v6_48()];
    primary.run(async {
        for p in table {
            let nh = if matches!(p, IpPrefix::V6 { .. }) {
                nh6()
            } else {
                nh_a()
            };
            primary
                .handle
                .apply_route_event(add(p, nh))
                .await
                .expect("add");
        }
    });
    let written_at_unix = now_unix();
    let enc = primary
        .run(async {
            primary
                .handle
                .encode_ledger(IDENTITY.into(), written_at_unix)
                .await
        })
        .expect("snapshot");
    assert_eq!(enc.counts.prefixes(), 4);

    // The standby's listener.
    let dir = standby_dir("e2e");
    let key = dir.join("replica.key");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(&key, "0123456789abcdef0123456789abcdef\n").unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let on = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let rx_status = packetframe_fast_path::fib::replica::shared_status();
    let _listener = spawn_listener(
        ListenConfig {
            on,
            from: "127.0.0.1".parse().unwrap(),
            key: key.clone(),
            dir: dir.clone(),
            exp: packetframe_fast_path::fib::replica::shared_expectations(exp()),
        },
        rx_status.clone(),
    )
    .unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while rx_status
        .lock()
        .unwrap()
        .listen
        .as_ref()
        .unwrap()
        .bound
        .is_err()
    {
        assert!(std::time::Instant::now() < until, "listener never bound");
        std::thread::sleep(Duration::from_millis(20));
    }
    push_snapshot(
        &PushConfig {
            to: on,
            key,
            every: Duration::from_secs(300),
        },
        &Snapshot {
            bytes: enc.bytes,
            counts: enc.counts,
            written_at_unix,
            confirmed_at_unix: enc.confirmed_at_unix,
            attested: enc.attested,
            took: enc.took,
        },
        Duration::from_secs(10),
    )
    .expect("the standby keeps the push");

    // The standby: an empty mirror until its route source connects.
    let (standby, sink, status, rstatus) = standby(&dir, None);
    assert_eq!(
        standby
            .run(async { standby.handle.mirror_counts().await })
            .unwrap(),
        (0, 0)
    );
    assert_eq!(
        standby
            .run(async { standby.handle.adopt_replica().await })
            .unwrap(),
        AdoptOutcome::Adopted
    );
    // Queued behind the seed.
    assert_eq!(
        standby
            .run(async { standby.handle.mirror_counts().await })
            .unwrap(),
        (3, 1)
    );
    for p in table {
        assert!(
            has(&standby, p),
            "{p:?} forwards on the standby from the replica"
        );
    }
    assert_eq!(
        sink.calls()
            .iter()
            .filter(|c| matches!(c, SinkCall::Resolved(..)))
            .count(),
        4,
        "the second tier hears the adopted routes like any install"
    );
    {
        let st = status.lock().unwrap();
        let s = st.seed.as_ref().unwrap();
        assert!(s.from_replica && s.applied_at.is_some());
        assert_eq!(s.unconfirmed, 4);
        let row = st.subsystem_health(now_unix(), std::time::Instant::now());
        assert!(
            row.message
                .as_deref()
                .unwrap()
                .starts_with("seeded 3 IPv4 + 1 IPv6 (replica "),
            "{row:?}"
        );
    }
    assert!(matches!(
        rstatus.lock().unwrap().adoption,
        Some(packetframe_fast_path::fib::replica::Adoption::Adopted { .. })
    ));
    // Once per process: a later connect does nothing.
    assert_eq!(
        standby
            .run(async { standby.handle.adopt_replica().await })
            .unwrap(),
        AdoptOutcome::NotConfigured
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// An attested replica, adopted whole, opens the same legs of a fresh
/// VPP's seeded door that a start's attested seed opens: mirror seeded,
/// seed whole, expiry at the replica's oldest routes plus max-age; and the
/// session's first raise is its first epoch.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn an_adopted_attested_replica_opens_the_seeded_door_legs() {
    use ledger::*;
    use packetframe_common::fib::FeedSession;
    use packetframe_fast_path::fib::programmer::AdoptOutcome;
    use replica_support::*;
    let dir = standby_dir("door");
    let confirmed = now_unix() - 60;
    place(
        &dir,
        &[route(quarter(0), nh_a()), route(v6_48(), nh6())],
        confirmed,
    );
    let session = Arc::new(FeedSession::new());
    let (h, _sink, status, _r) = standby(&dir, Some(session.clone()));
    let before = session.liveness();
    assert!(
        !before.mirror_seeded && !before.up && before.epoch == 0,
        "{before:?}"
    );
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::Adopted
    );
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (1, 1)
    );
    // The BGP listener raises the session at its first UPDATE.
    session.set_up(true);
    let l = session.liveness();
    assert!(l.mirror_seeded && l.seed_whole && l.up, "{l:?}");
    assert_eq!(l.epoch, 1, "the first session: the door's epoch");
    let max_age = packetframe_common::config::ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS;
    assert_eq!(l.seed_expires_at_unix, confirmed + max_age);
    assert!(status.lock().unwrap().seed.as_ref().unwrap().attested);
    // The live session's first route lifts the seed's attestation block,
    // as after a start's seed.
    assert!(status.lock().unwrap().attestation_blocker().is_some());
    h.run(async {
        h.handle
            .apply_route_event(add(quarter(0), nh_a()))
            .await
            .unwrap()
    });
    assert!(status.lock().unwrap().attestation_blocker().is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Only the first connect into an empty mirror adopts: never over routes
/// a session already sent, never after a start seeded from its own
/// ledger, and with no replica held, nothing. The resolver's own routes
/// do not count as the mirror's.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_replica_is_adopted_only_at_the_first_connect_into_an_empty_mirror() {
    use ledger::*;
    use packetframe_fast_path::fib::programmer::AdoptOutcome;
    use replica_support::*;
    let replica_routes = [route(quarter(0), nh_a()), route(quarter(1), nh_a())];

    // A session already sent a route.
    let dir = standby_dir("not-empty");
    place(&dir, &replica_routes, now_unix());
    let (h, _sink, _st, rstatus) = standby(&dir, None);
    h.run(async {
        h.handle
            .apply_route_event(add(quarter(3), nh_b()))
            .await
            .unwrap()
    });
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::NotAdopted("mirror-not-empty")
    );
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (1, 0)
    );
    assert!(matches!(
        &rstatus.lock().unwrap().adoption,
        Some(packetframe_fast_path::fib::replica::Adoption::NotAdopted {
            code: "mirror-not-empty",
            ..
        })
    ));
    drop(h);

    // A session ended with a GC that left nothing: still not the first.
    let (h, _sink, _st, _r) = standby(&dir, None);
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap()
    });
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::NotAdopted("mirror-not-empty")
    );
    drop(h);

    // The start seeded from its own ledger.
    let (a, _r) = adopter(&dir);
    let (h, _sink, _st) = ProgrammerHarness::seeded_with(
        Some(ledger(&[route(quarter(2), nh_a())], now_unix())),
        None,
        None,
        SeedWrites::Batched,
        Some(a),
    );
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::NotAdopted("seeded-at-start")
    );
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (1, 0)
    );
    drop(h);

    // The resolver's local-prefix route is no session's: adopted.
    let (h, _sink, _st, _r) = standby(&dir, None);
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::Add {
                peer_id: PeerId::local_arp(1),
                prefix: IpPrefix::V4 {
                    addr: [192, 0, 2, 99],
                    prefix_len: 32,
                },
                nexthops: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))],
                path_id: None,
                local_pref: None,
                origin_asn: None,
            })
            .await
            .unwrap()
    });
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::Adopted
    );
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (3, 0)
    );
    drop(h);

    // No replica: refused by name, and the mirror loads cold.
    let empty = standby_dir("none");
    let (h, _sink, st, rstatus) = standby(&empty, None);
    assert_eq!(
        h.run(async { h.handle.adopt_replica().await }).unwrap(),
        AdoptOutcome::NotAdopted("missing")
    );
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (0, 0)
    );
    assert!(st.lock().unwrap().seed.is_none());
    assert!(rstatus.lock().unwrap().adoption.is_some());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&empty);
}

/// A replica adopted at the connect seeds ahead of every route the
/// session then sends, as a start's seed does: a live advertisement
/// queued right behind the adoption replaces the seeded copy, and the GC
/// keeps exactly what the session re-advertised.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_route_event_never_overtakes_an_adopted_replica() {
    use ledger::*;
    use replica_support::*;
    let prefixes: Vec<IpPrefix> = many_v6_64s(10_000);
    let routes: Vec<_> = prefixes.iter().map(|p| route(*p, nh6())).collect();
    let dir = standby_dir("order");
    place(&dir, &routes, now_unix());
    let (h, sink, _st, _r) = standby(&dir, None);
    let last = *prefixes.last().unwrap();
    let live_nh = IpAddr::V6("2001:db8::2".parse().unwrap());
    h.run(async {
        // As the BGP listener does at the handshake: queued, not awaited.
        h.handle.queue_adopt_replica().await.unwrap();
        h.handle
            .apply_route_event(add(last, live_nh))
            .await
            .unwrap();
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (0, 1)
    );
    let last_word = sink
        .calls()
        .into_iter()
        .rev()
        .find(|c| matches!(c, SinkCall::Resolved(p, _) | SinkCall::Withdrawn(p) if *p == last));
    assert_eq!(last_word, Some(SinkCall::Resolved(last, vec![live_nh])));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A periodic snapshot is one moment of the mirror in command order: the
/// routes queued before it are all in it, the ones queued after it none.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_replica_snapshot_is_one_moment_of_the_mirror() {
    use ledger::*;
    use packetframe_fast_path::fib::route_ledger::RouteLedger;
    let (h, _sink, _st) = ProgrammerHarness::with_seed(None);
    let before = many_v6_64s(3_000);
    let after: Vec<IpPrefix> = (0..3_000u32)
        .map(|i| {
            let mut a = v6("2001:db8:d::");
            a[6..8].copy_from_slice(&(i as u16).to_be_bytes());
            IpPrefix::V6 {
                addr: a,
                prefix_len: 64,
            }
        })
        .collect();
    let enc = h.run(async {
        for p in &before {
            h.handle.queue_route_event(add(*p, nh6())).await.unwrap();
        }
        let snap = h.handle.encode_ledger(IDENTITY.into(), now_unix());
        let later = async {
            for p in &after {
                h.handle.queue_route_event(add(*p, nh6())).await.unwrap();
            }
        };
        let (snap, ()) = tokio::join!(snap, later);
        snap.expect("snapshot")
    });
    let decoded = RouteLedger::decode(enc.bytes).unwrap();
    let mut got: Vec<IpPrefix> = decoded.routes().map(|r| r.prefix).collect();
    got.sort_by_key(|p| format!("{p:?}"));
    let mut want = before.clone();
    want.sort_by_key(|p| format!("{p:?}"));
    assert_eq!(got, want);
    assert_eq!(
        h.run(async { h.handle.mirror_counts().await }).unwrap(),
        (0, 6_000)
    );
}

/// A box pushes only while its route source feeds it: nothing from an
/// empty mirror, nothing once a `Resync` (the session went down) leaves
/// its routes unconfirmed, and its table again once a new session has
/// re-confirmed every route. The stop's ledger is still written while
/// they are unconfirmed, and says so.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_box_whose_route_source_went_down_has_nothing_to_push() {
    use ledger::*;
    use packetframe_fast_path::fib::replica::{NOTHING_NO_ROUTES, NOTHING_UNCONFIRMED};
    let (h, _sink, _st) = ProgrammerHarness::with_seed(None);
    let snap = |h: &ProgrammerHarness| {
        h.run(async { h.handle.replica_snapshot(IDENTITY.into(), now_unix()).await })
            .expect("programmer")
    };
    assert_eq!(snap(&h).unwrap_err(), NOTHING_NO_ROUTES);
    let table = [quarter(0), quarter(1)];
    h.run(async {
        for p in table {
            h.handle.apply_route_event(add(p, nh_a())).await.unwrap();
        }
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    assert_eq!(snap(&h).expect("fed").counts.prefixes(), 2);
    // The session goes down: its routes stay for the next one, unconfirmed.
    h.run(async { h.handle.apply_route_event(RouteEvent::Resync).await })
        .unwrap();
    assert_eq!(snap(&h).unwrap_err(), NOTHING_UNCONFIRMED);
    let enc = h
        .run(async { h.handle.encode_ledger(IDENTITY.into(), now_unix()).await })
        .expect("the stop's ledger");
    assert!(enc.unconfirmed);
    // A new session re-confirms them all and reaches End-of-RIB.
    h.run(async {
        for p in table {
            h.handle.apply_route_event(add(p, nh_a())).await.unwrap();
        }
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    let fed = snap(&h).expect("fed again");
    assert_eq!(fed.counts.prefixes(), 2);
    assert!(!fed.unconfirmed);
    assert!(!fed.loading);
}

/// A box whose route source is still delivering its table pushes nothing:
/// the mirror is part of a table, and pushed it would replace the
/// standby's whole replica with that part. That holds from the start
/// until the first `InitiationComplete`, and again after a `Resync` until
/// the next one, even once every route left over from the old session has
/// been re-confirmed. The stop's ledger is still written, and says so.
#[test]
#[ignore = "needs CAP_BPF + bpffs; run via sudo -E cargo test -- --ignored"]
fn a_box_still_loading_its_table_has_nothing_to_push() {
    use ledger::*;
    use packetframe_fast_path::fib::replica::{NOTHING_LOADING, NOTHING_UNCONFIRMED};
    let (h, _sink, _st) = ProgrammerHarness::with_seed(None);
    let snap = |h: &ProgrammerHarness| {
        h.run(async { h.handle.replica_snapshot(IDENTITY.into(), now_unix()).await })
            .expect("programmer")
    };
    let encode = |h: &ProgrammerHarness| {
        h.run(async { h.handle.encode_ledger(IDENTITY.into(), now_unix()).await })
            .expect("the stop's ledger")
    };
    // A cold start: part of the table has streamed in, no End-of-RIB yet.
    h.run(async {
        h.handle
            .apply_route_event(add(quarter(0), nh_a()))
            .await
            .unwrap();
    });
    assert_eq!(snap(&h).unwrap_err(), NOTHING_LOADING);
    let enc = encode(&h);
    assert!(enc.loading && !enc.unconfirmed);
    // The rest, and the source says it is all in.
    h.run(async {
        h.handle
            .apply_route_event(add(quarter(1), nh_a()))
            .await
            .unwrap();
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    assert_eq!(snap(&h).expect("loaded").counts.prefixes(), 2);
    // A periodic request that waited out its budget must not start a
    // full encoding. A stop still snapshots the same, loaded mirror.
    let expired = h.run(async {
        h.handle
            .replica_snapshot_until(IDENTITY.into(), now_unix(), std::time::Instant::now())
            .await
    });
    assert!(expired.unwrap_err().contains("deadline expired"));
    assert!(!encode(&h).loading);
    // The session drops and comes back: re-confirming the old routes is
    // not the new session's whole table.
    h.run(async { h.handle.apply_route_event(RouteEvent::Resync).await })
        .unwrap();
    assert_eq!(snap(&h).unwrap_err(), NOTHING_UNCONFIRMED);
    h.run(async {
        for p in [quarter(0), quarter(1)] {
            h.handle.apply_route_event(add(p, nh_a())).await.unwrap();
        }
    });
    assert_eq!(snap(&h).unwrap_err(), NOTHING_LOADING);
    h.run(async {
        h.handle
            .apply_route_event(RouteEvent::InitiationComplete)
            .await
            .unwrap();
    });
    assert_eq!(snap(&h).expect("loaded again").counts.prefixes(), 2);
}
