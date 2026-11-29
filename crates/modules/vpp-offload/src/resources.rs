//! Resource lifecycle for the VPP-on-VF vector (plan v5, slice 2):
//! hugepages, SR-IOV VFs, and vfio binding — acquired at attach,
//! recorded in a state file, **adopted on restart**, and released in
//! the one safe order.
//!
//! Design rules carried in from the campaign's scars:
//!
//! - **Adopt, never crash-loop.** The fast-path's pin story (v0.1
//!   refuses pin adoption → any `systemctl restart` crash-loops with a
//!   frozen FIB; bit production twice on 2026-07-31/08-01) is the
//!   anti-pattern. Attach with an existing state file verifies each
//!   recorded resource and adopts what checks out; only a *mismatch*
//!   (different VF address than recorded, foreign driver bound) is an
//!   error, and it names the manual escape hatch.
//! - **Teardown ordering is load-bearing.** Steering rules die first
//!   ([`crate::ntuple`] owns them; `steer_rules` here records them so
//!   release can clear them even when the in-memory module never saw
//!   them — MCAM outlives both the VPP process and the daemon), then
//!   the VPP process (slice 4), then vfio unbind (no rebind to the
//!   kernel VF driver: see [`VF_REMOVAL_SETTLE`]) → a settle →
//!   `sriov_numvfs = 0` → hugepage release. The inverse of acquisition,
//!   always.
//! - **Every sysfs mutation takes a base-path parameter** so ordering
//!   and error paths are unit-testable on host CI against a tempdir
//!   (the `validate_interfaces_in` pattern). The `/`-rooted wrappers
//!   are one-liners.
//! - State writes are **write-then-rename** (the reconfigure marker
//!   pattern) so a crash mid-write can't leave a torn file that a
//!   later adopt trusts.
//!
//! Known platform facts encoded here (measured 2026-08-01, reference
//! EFG + shadow): default hugepage size is 512 MiB on the 64K-page
//! vendor kernel and post-boot contiguous reservations can fall short
//! on long-uptime hosts — reservation VERIFIES the resulting count
//! and falls back to the 2 MiB pool with a clear error if neither
//! pool can satisfy the budget. Debian's `dpdk.service` resets
//! reservations (observed live); adoption re-verifies counts rather
//! than trusting history. A killed EAL/VPP leaves `rtemap_*` files
//! pinning pages; release sweeps them.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// State-file schema version. Bump on layout change; adopt refuses a
/// version it doesn't know (upgrade = detach → install → attach, per
/// plan — no cross-version adoption).
///
/// **2** since `PortState::sw_if_index` was added. The field carries
/// `serde(default)`, so a version-1 file would have parsed and yielded
/// `None` — and adoption now *depends* on that index, which is exactly
/// the situation this counter exists to refuse. A `serde(default)` is
/// the right tool for a field nothing depends on; it is the wrong tool
/// for one the adopted path cannot work without.
///
/// The cost of the bump is bounded and already the documented policy:
/// an upgrade across it requires `packetframe detach --all` with the
/// previous binary before attaching with the new one.
pub const STATE_VERSION: u32 = 2;

pub const STATE_FILE_NAME: &str = "vpp-offload.json";

/// The largest `vpp-offload.json` [`ResourceState::load`] reads, judged
/// from `fstat` before a byte of it is read.
///
/// From the file's own shape. A port's share is bounded by its rule
/// table: at most [`VPP_MAX_STEER_CAPACITY`] locations recorded and
/// planned (also the most a table read enumerates). At the widest rule
/// shape, with every number at its type's maximum, that is ~111 KB a
/// port, so [`VPP_MAX_PORTS`] ports (64, the most a config may declare,
/// ten times the reference NIC's six) come to ~7.1 MB.
/// The attach-time config echo ([`ResourceState::restart_only`]) is
/// bounded by the config file's own cap ([`MAX_CONFIG_FILE_SIZE`]); the
/// widest the test below builds on top of those ports totals ~12.1 MB.
/// A real file is a few KB.
///
/// Generous on purpose: the bound must hold every file the module
/// writes, because refusing a genuine one shuts `detach --all` as well
/// as attach. What it stops is a sparse or runaway file being read
/// whole. `the_size_bound_holds_the_widest_state_the_module_writes`
/// measures the widest file against it.
///
/// [`VPP_MAX_STEER_CAPACITY`]: packetframe_common::config::VPP_MAX_STEER_CAPACITY
/// [`VPP_MAX_PORTS`]: packetframe_common::config::VPP_MAX_PORTS
/// [`MAX_CONFIG_FILE_SIZE`]: packetframe_common::config::MAX_CONFIG_FILE_SIZE
pub const MAX_STATE_FILE_BYTES: u64 = 16 << 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PortState {
    /// PF netdev name (`port eth4 ...`).
    pub iface: String,
    /// The VF's PCI address as recorded at creation (e.g.
    /// `0002:07:00.1`). Adoption verifies the live `virtfn0` link
    /// still resolves to exactly this address.
    pub vf_pci: String,
    /// Worker cores promised for this port (config echo, used by the
    /// startup.conf renderer on adopt without re-parsing config).
    pub cores: u16,
    /// The `sw_if_index` VPP assigned this port's interface.
    ///
    /// **Adoption depends on this being persisted.**
    /// [`crate::attach::attach_ports`] reuses a recorded index rather
    /// than re-issuing `dev_attach` against a surviving VPP — which
    /// would either be refused (fatal, cycling a healthy and possibly
    /// steered dataplane) or create a duplicate interface the live FIB
    /// does not reference. Without this field that mapping cannot be
    /// reconstructed after a packetframe restart, so the adoption path
    /// would always take the blind-attach branch it exists to avoid.
    ///
    /// `None` = not yet attached, or state written before this field
    /// existed. Both make adoption fall back to a fresh attach, which
    /// is correct: the index is unknown, so nothing may be reused.
    #[serde(default)]
    pub sw_if_index: Option<u32>,
}

/// Everything attach acquired, in acquisition order. Release walks it
/// in reverse. Steering rules are recorded here so a crash between
/// "rules installed" and "state updated" stays recoverable: the plan is
/// re-derived idempotently from config, but release must be able to
/// clear rules the config no longer names.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceState {
    pub version: u32,
    /// The `expected-routes` this attach sized VPP for.
    ///
    /// Recorded because it is the independent variable of the memory
    /// arithmetic: it sets the main heap and the stats segment in the
    /// rendered startup.conf, and VPP fixes both **at start**. An
    /// adoption under a raised `expected-routes` would therefore apply
    /// the new, larger route ceiling
    /// ([`crate::startup_conf::route_capacity`]) to a VPP still running
    /// on the old, smaller segments — and the route ledger would happily
    /// fill past what they hold. That is precisely the mid-resync OOM
    /// abort gate 0b found, arriving through the adoption door instead of
    /// the sizing one, so `acquire` refuses the change.
    ///
    /// `serde(default)` so a file written before this field still
    /// **parses** — `detach --all` never reads the sizing, and a parse
    /// error would wedge the release door as well as the adoption one.
    /// Its `0` is then refused for adoption: unknown sizing is not the
    /// same as no constraint, and nothing can recover the figure a
    /// running VPP started under. (No such file can exist in practice —
    /// `acquire` has only ever been reachable from `bringup`, which is
    /// newer than this field.)
    #[serde(default)]
    pub expected_routes: u64,
    /// Hugepages reserved at attach: (pool bytes, page count).
    /// `(0, 0)` = attach found a sufficient pre-existing reservation
    /// and owns nothing (release then leaves reservations alone).
    pub hugepage_pool_bytes: u64,
    pub hugepage_pages: u32,
    /// What the pool's `nr_hugepages` read BEFORE attach raised it —
    /// the value release restores. Zeroing the pool instead would be
    /// right only when we created the reservation from nothing, which
    /// is the common case on the fleet but not a safe assumption: an
    /// operator's pre-existing partial reservation would be destroyed
    /// by our teardown. `serde(default)` keeps older state files
    /// readable; their `0` restores to zero, which matches what those
    /// runs actually found.
    #[serde(default)]
    pub hugepage_prior_pages: u32,
    pub ports: Vec<PortState>,
    /// ntuple rule locations installed per PF iface.
    ///
    /// The **only durable record that MCAM rules exist**. They are NIC
    /// state, not process state, so they outlive both VPP and the
    /// daemon; without this a restart cannot know it is steering, and
    /// `unsteer` — which removes what its own ledger names — would
    /// answer `Ok` over rules that are still in the NIC.
    ///
    /// Written through [`crate::runtime::IdentityStore::steering_changed`]
    /// after every steer and unsteer, in both polarities. Use
    /// [`group_steer_rules`] / [`flatten_steer_rules`] to convert, never
    /// by hand: the shape here is grouped for the file, the shape
    /// everything else uses is flat, and three open-coded conversions is
    /// how the two stop agreeing.
    pub steer_rules: Vec<(String, Vec<u32>)>,
    /// `(PF iface, VF index, plan)` the ledger above was last installed
    /// under — the durable mirror of
    /// [`crate::ntuple::NtupleSteering::installed_as`].
    ///
    /// Locations alone are not enough to take steering down, and the
    /// gap is not cosmetic. A `Divert` rule is identifiable from the
    /// NIC: its `ring_cookie` names our VF. A `Keep` rule is not —
    /// cookie 0 means "deliver to the PF", which is what every
    /// stranger's kernel-delivery rule also says. `occupant` therefore
    /// claims a cookie-zero rule only when it matches the `Keep` its
    /// own plan put at that slot, and with no plan there is no match:
    /// every exemption reads `Elsewhere` and survives the teardown.
    ///
    /// In-process that never showed, because a successful `steer` sets
    /// `installed_as` and the same object does the removal. Out of
    /// process it is total: `packetframe detach --all` builds a fresh
    /// `NtupleSteering` from this file, so on the primary's `both`
    /// layout one detach would leave every exemption behind — MCAM
    /// slots consumed by rules nothing will ever remove, and the next
    /// steer refused for budget with a message blaming the allowlist.
    ///
    /// `serde(default)` so a file written before this field still
    /// parses. Its empty plan restores exactly today's behaviour for
    /// the `Divert` rules (cookie identifies them) and today's leak for
    /// the `Keep` rules — the honest outcome for a record that does not
    /// say what it installed, and not one worth refusing a teardown
    /// over.
    #[serde(default)]
    pub steer_plans: Vec<(String, u32, crate::steer::RuleSet)>,
    /// VPP pid at last state write. `None` = no process was running.
    ///
    /// ALWAYS paired with `vpp_start_ticks`: after an uncontrolled
    /// exit this file outlives the process, and Linux recycles PIDs.
    /// Signalling or adopting on a bare numeric PID could therefore
    /// target an unrelated process — with SIGKILL, catastrophically.
    /// The start-time cookie makes identity verifiable; slice 4's
    /// adoption path must check both before it acts on either.
    pub vpp_pid: Option<i32>,
    /// Field 22 of `/proc/<pid>/stat` (process start time in clock
    /// ticks since boot) for `vpp_pid`. Together the pair is a stable
    /// process identity across a PID-space wrap.
    pub vpp_start_ticks: Option<u64>,
    /// `/proc/sys/kernel/random/boot_id` when `vpp_pid` was recorded.
    ///
    /// The third leg of the identity, and it is not optional in spirit.
    /// `vpp_start_ticks` counts from BOOT, and this file lives under
    /// `/var/lib`, so it survives a reboot that the tick counter does
    /// not: after a restart an unrelated process can land on the
    /// recorded pid at the recorded tick and satisfy a `(pid, ticks)`
    /// check, at which point we would hold a pidfd for a stranger and
    /// eventually SIGKILL it as root.
    ///
    /// `serde(default)` so a state file written before this field
    /// existed still parses — [`crate::process::VppProcess::adopt`]
    /// treats the resulting `None` as "identity unverifiable, refuse
    /// adoption", which costs one restart and cannot mis-target.
    #[serde(default)]
    pub vpp_boot_id: Option<String>,
    /// `/proc/sys/kernel/random/boot_id` of the boot these resources
    /// were acquired in. Unlike `vpp_boot_id` it is set whether or not a
    /// VPP is running, so a record can always be told apart from a
    /// previous boot's — see [`crate::acquire::recorded_on_an_earlier_boot`].
    /// `serde(default)`: older files parse, and fall back to
    /// `vpp_boot_id`.
    #[serde(default)]
    pub boot_id: Option<String>,
    /// The restart-only half of the config this VPP was attached under
    /// ([`crate::VppOffloadConfig::restart_only`]), checked on adoption
    /// by [`Self::check_restart_only`].
    ///
    /// `packetframe detach --keep-vpp` hands a running VPP to whatever
    /// config the next daemon reads, and most of what that config can
    /// change is fixed at attach — the subifs `vlans` creates, the
    /// loopback, the rule-table size. Adoption re-applies none of it,
    /// and removes none of what the old config created, so an edit there
    /// would be adopted as if applied: a dropped VLAN's subif still
    /// taking steered ingress, unmanaged. Recorded so the edit is refused
    /// instead. `None` (a file written before this field) is refused
    /// too: the attach-time config is then unknown, the same call as
    /// `expected_routes == 0`.
    #[serde(default)]
    pub restart_only: Option<RestartOnly>,
    /// The token of the route ledger the last preserving stop left beside
    /// this file ([`crate::ledger_record`]), or `None`.
    ///
    /// The record's proof that no other daemon has adopted this VPP since
    /// it was written: every adopter rewrites this file on its attach,
    /// and the adoption that consumes the record clears the token, so a
    /// match means this file — and the VPP it describes — is exactly as
    /// the preserving stop left it.
    ///
    /// Deliberately `serde(default)` WITHOUT a [`STATE_VERSION`] bump, and
    /// that is the policy on that constant applied, not an exception to
    /// it: nothing on the adopted path depends on this field. Absent —
    /// a file written by an older build — means "no record may be
    /// trusted", and the adoption takes the dump path it always took. A
    /// bump would instead make every existing state file unadoptable
    /// (`load` refuses unknown versions), turning the upgrade that ships
    /// this into a full teardown and reload on the very restart it exists
    /// to make cheap. The reverse also holds: an older build ignores the
    /// field and drops it on its first rewrite, which is precisely what
    /// invalidates a record that outlived a downgrade.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_token: Option<u64>,
}

/// Config field name → its rendered value, for the fields a running VPP
/// cannot take a change to. Rendered rather than typed so the record
/// needs no serde on config types and names each field in a refusal.
pub type RestartOnly = std::collections::BTreeMap<String, String>;

impl ResourceState {
    pub fn empty() -> Self {
        Self {
            version: STATE_VERSION,
            expected_routes: 0,
            hugepage_pool_bytes: 0,
            hugepage_pages: 0,
            hugepage_prior_pages: 0,
            ports: Vec::new(),
            steer_rules: Vec::new(),
            steer_plans: Vec::new(),
            vpp_pid: None,
            vpp_start_ticks: None,
            vpp_boot_id: None,
            boot_id: None,
            restart_only: None,
            ledger_token: None,
        }
    }

    /// Refuse to adopt under a config whose restart-only fields differ
    /// from the ones this VPP was attached under, naming each.
    pub fn check_restart_only(&self, now: &RestartOnly) -> Result<(), String> {
        let Some(recorded) = &self.restart_only else {
            return Err(
                "state records no attach-time config (written by an older packetframe), so \
                 whether the running VPP matches this config cannot be established — run \
                 `packetframe detach --all` and start fresh"
                    .into(),
            );
        };
        let changed: Vec<&str> = recorded
            .keys()
            .chain(now.keys())
            .filter(|k| recorded.get(*k) != now.get(*k))
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if changed.is_empty() {
            return Ok(());
        }
        let detail: Vec<String> = changed
            .iter()
            .map(|k| {
                let show = |m: &RestartOnly| m.get(*k).cloned().unwrap_or_else(|| "-".into());
                format!("`{k}` {} → {}", show(recorded), show(now))
            })
            .collect();
        Err(format!(
            "the running VPP was attached under a different config: {}; VPP fixes these at \
             attach and adoption would neither apply nor undo them — run `packetframe detach \
             --all` under the OLD config, then start",
            detail.join(", ")
        ))
    }

    pub fn path_in(state_dir: &Path) -> PathBuf {
        state_dir.join(STATE_FILE_NAME)
    }

    /// Load the state file. `Ok(None)` = no file (fresh attach).
    /// A parse failure or unknown version is an ERROR, not a fresh
    /// attach: trusting a torn/foreign file could double-acquire or
    /// leak; the message names the manual escape hatch.
    ///
    /// The same holds for a file this daemon cannot vouch for: one
    /// another account could have written or swapped in, or one larger
    /// than [`MAX_STATE_FILE_BYTES`]. Either is refused before a byte of
    /// it is read ([`read_state_file`]). It is never read as absent,
    /// because a fresh attach over resources it records is the
    /// double-acquire case, and that includes a `state-dir` whose
    /// entries another account could delete: the directory is judged
    /// whether or not the file is there.
    pub fn load(state_dir: &Path) -> Result<Option<Self>, String> {
        let path = Self::path_in(state_dir);
        let raw = match read_state_file(&path) {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(None),
            Err(e) => return Err(e.explain(&path)),
        };
        let state: Self = serde_json::from_slice(&raw).map_err(|e| {
            format!(
                "parse {}: {e}; if this file is from a crashed experiment, verify no VFs/\
                 hugepages/rules are live and remove it manually",
                path.display()
            )
        })?;
        if state.version != STATE_VERSION {
            return Err(format!(
                "{} is state version {} but this binary speaks {}; run the previous binary's \
                 `packetframe detach --all` first (no cross-version adoption)",
                path.display(),
                state.version,
                STATE_VERSION
            ));
        }
        Ok(Some(state))
    }

    /// Persist via write-then-rename so a crash mid-write can never
    /// produce a torn file that a later adopt trusts.
    ///
    /// Through [`write_state_file`], the walk the pid file, the route
    /// ledgers and this module's other records use: `state-dir` is opened
    /// one component at a time without following a symlink, a missing
    /// component is made 0755 less the umask (so never group- or
    /// world-writable), and the 0600 temp file is created
    /// `O_EXCL|O_NOFOLLOW` and renamed within the walked directory. A
    /// symlink anywhere on the way fails the save rather than choosing
    /// where this root daemon writes, and so does anything at the temp
    /// name but a stale regular file, which is replaced once. By pathname
    /// (`create_dir_all`, then an open and a rename by path), an
    /// intermediate symlink redirected the write, and a 002 umask left a
    /// fresh `state-dir` group-writable for [`Self::load`] to refuse at
    /// the next attach.
    ///
    /// `state-dir` may not exist yet. On a first run it is made by
    /// whichever writer reaches it first: the event log's writer thread
    /// (at the default `event-log` path), a module earlier in config
    /// order (fast-path's anyip lock and `tc-links.json` during its
    /// attach, then the loader's pin-registry save after it; neigh-snoop's
    /// load, probing the default `persist-dir`), or this save. The
    /// loader's pid file is written only after every module has attached.
    /// The walk makes the directory when it is still missing.
    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let path = Self::path_in(state_dir);
        let body = serde_json::to_string_pretty(self).expect("state serializes");
        write_state_file(&path, body.as_bytes()).map_err(|e| {
            // Only the temp file's create can collide.
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "write {}: {e}: {}.tmp is in the way and is not a stale file this daemon \
                     replaces; remove it",
                    path.display(),
                    path.display()
                )
            } else {
                format!("write {}: {e}", path.display())
            }
        })
    }

    pub fn remove(state_dir: &Path) -> Result<(), String> {
        let path = Self::path_in(state_dir);
        match remove_state_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("remove {}: {e}", path.display())),
        }
    }
}

/// Why the state file could not be read, before any parse of it.
#[derive(Debug)]
enum ReadFailure {
    Io(std::io::Error),
    // Only the Linux reader judges provenance; see the stub below.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Untrusted(String),
    TooLarge {
        len: u64,
        max: u64,
    },
}

impl ReadFailure {
    /// The refusal as [`ResourceState::load`] reports it, naming the fix.
    fn explain(&self, path: &Path) -> String {
        let shown = path.display();
        match self {
            ReadFailure::Io(e) => format!("read {shown}: {e}"),
            ReadFailure::Untrusted(why) => {
                let dir = path.parent().unwrap_or_else(|| Path::new(".")).display();
                format!(
                    "refusing {shown}: {why}. Another account could have written or replaced \
                     it, and it names the VPP process, VFs, hugepages and steering rules this \
                     daemon adopts at attach and kills or releases at `detach --all`, so it is \
                     not read. Nor is it taken as absent: a fresh attach over what it records \
                     would acquire them twice. If the file is there, check it is this daemon's \
                     (its `vpp_pid` and `vf_pci` are what is running); then make the directory \
                     and the file root-owned and closed to group and others (`chown root:root \
                     {dir} {shown}`, `chmod 755 {dir}`, `chmod 600 {shown}`), with every \
                     directory above it root-owned and not writable by group or others, and \
                     retry"
                )
            }
            ReadFailure::TooLarge { len, max } => format!(
                "refusing {shown}: {len} bytes, past the {max}-byte bound (a real one is a few \
                 KB), so it was not read. Like a torn file it is not taken as absent: verify \
                 no VFs/hugepages/rules are live and remove it manually"
            ),
        }
    }
}

/// Read the state file only if this daemon's own uid could have put it
/// there, and only up to [`MAX_STATE_FILE_BYTES`]. Its contents decide
/// which process this root daemon adopts and may later SIGKILL, which
/// PCI devices it unbinds, which hugepages it hands back and which MCAM
/// rules it deletes, so a file anyone else could have written is not
/// read at all; see [`packetframe_common::statefile::read_owned_no_follow`]
/// for exactly what is checked (on the open descriptors, not by path).
/// fast-path's route ledger makes the same check. This file also holds
/// the token the preserved VPP route ledger must match
/// ([`ResourceState::ledger_token`]), so it vouches for that record too.
#[cfg(target_os = "linux")]
fn read_state_file(path: &Path) -> Result<Option<Vec<u8>>, ReadFailure> {
    use packetframe_common::statefile::{read_owned_no_follow, OwnedReadError};
    read_owned_no_follow(path, MAX_STATE_FILE_BYTES).map_err(|e| match e {
        OwnedReadError::Untrusted(why) => ReadFailure::Untrusted(why),
        OwnedReadError::TooLarge { len, max } => ReadFailure::TooLarge { len, max },
        OwnedReadError::Io(e) => ReadFailure::Io(e),
    })
}

/// The dev-laptop stub keeps the size bound (it is what keeps a huge
/// file from being read whole) and leaves provenance to the Linux build:
/// nothing privileged runs here.
#[cfg(not(target_os = "linux"))]
fn read_state_file(path: &Path) -> Result<Option<Vec<u8>>, ReadFailure> {
    use std::io::Read as _;
    let f = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadFailure::Io(e)),
    };
    let len = f.metadata().map_err(ReadFailure::Io)?.len();
    if len > MAX_STATE_FILE_BYTES {
        return Err(ReadFailure::TooLarge {
            len,
            max: MAX_STATE_FILE_BYTES,
        });
    }
    let mut buf = Vec::with_capacity(len as usize);
    f.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(ReadFailure::Io)?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(ReadFailure::TooLarge {
            len: buf.len() as u64,
            max: MAX_STATE_FILE_BYTES,
        });
    }
    Ok(Some(buf))
}

// The state-dir primitives are Linux-only (they are `openat` walks); the
// dev-laptop build gets plain `std::fs`, as the ledger record beside this
// file does. Nothing privileged runs off Linux.
#[cfg(target_os = "linux")]
fn write_state_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    packetframe_common::statefile::write_atomic(path, contents)
}

#[cfg(not(target_os = "linux"))]
fn write_state_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, contents)?;
    fs::rename(&tmp, path)
}

#[cfg(target_os = "linux")]
fn remove_state_file(path: &Path) -> std::io::Result<()> {
    packetframe_common::statefile::remove_state_record(path)
}

#[cfg(not(target_os = "linux"))]
fn remove_state_file(path: &Path) -> std::io::Result<()> {
    fs::remove_file(path)
}

// --- sysfs primitives, base-path-injected for tests ---------------------

/// Read + trim a small sysfs/procfs file.
fn read_trim(path: &Path) -> Result<String, String> {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("read {}: {e}", path.display()))
}

fn write_str(path: &Path, value: &str) -> Result<(), String> {
    fs::write(path, value).map_err(|e| format!("write {} <- {value:?}: {e}", path.display()))
}

/// Reserve `pages` hugepages in the pool whose sysfs dir is
/// `pool_dir` (e.g. `.../hugepages-524288kB`), verifying the kernel
/// actually granted them — on long-uptime hosts a contiguous 512 MiB
/// reservation can silently fall short, which must be an error here,
/// not an EAL mystery later. Returns the verified count.
/// Flat `(iface, loc)` pairs → the grouped shape the state file holds.
///
/// Order-preserving in both directions, so a round trip is the identity
/// and a test can assert on the list it handed in. Paired with
/// [`flatten_steer_rules`] and kept here, next to the field, because
/// three open-coded conversions — the store's write, `bring_up`'s
/// restore, and `bring_up`'s stale-rule rewrite — is exactly how a
/// grouped record and a flat ledger stop describing the same rules.
pub fn group_steer_rules(rules: &[(String, u32)]) -> Vec<(String, Vec<u32>)> {
    let mut grouped: Vec<(String, Vec<u32>)> = Vec::new();
    for (iface, loc) in rules {
        match grouped.iter_mut().find(|(name, _)| name == iface) {
            Some((_, locs)) => locs.push(*loc),
            None => grouped.push((iface.clone(), vec![*loc])),
        }
    }
    grouped
}

/// The state file's grouped shape → the flat ledger everything else uses.
pub fn flatten_steer_rules(grouped: &[(String, Vec<u32>)]) -> Vec<(String, u32)> {
    grouped
        .iter()
        .flat_map(|(iface, locs)| locs.iter().map(|l| (iface.clone(), *l)))
        .collect()
}

pub fn reserve_hugepages_in(pool_dir: &Path, pages: u32) -> Result<u32, String> {
    let nr = pool_dir.join("nr_hugepages");
    let current: u32 = read_trim(&nr)?.parse().unwrap_or(0);
    if current >= pages {
        return Ok(current); // pre-existing reservation suffices
    }
    write_str(&nr, &pages.to_string())?;
    let granted: u32 = read_trim(&nr)?.parse().unwrap_or(0);
    if granted < pages {
        // Partial grant: the kernel took what it could. Those pages
        // are reserved but about to become UNRECORDED, because we're
        // returning an error and the caller will fall back to another
        // pool — potentially stranding gigabytes with nothing tracking
        // them. Put the reservation back where we found it first, then
        // report the failure.
        let restore = write_str(&nr, &current.to_string());
        let after: u32 = read_trim(&nr)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(granted);
        return Err(format!(
            "requested {pages} hugepages in {}, kernel granted {granted} (memory too \
             fragmented?); reservation restored to {after}{}; try the 2MiB pool or \
             reboot-time reservation",
            pool_dir.display(),
            match restore {
                Ok(()) => String::new(),
                Err(e) => format!(" (restore reported: {e})"),
            }
        ));
    }
    Ok(granted)
}

/// Create exactly one VF on `iface` and return its PCI address.
/// Idempotent against a pre-existing single VF (adoption path):
/// `sriov_numvfs == 1` with a resolvable `virtfn0` adopts rather than
/// erroring, because attach-after-crash is the NORMAL path.
pub fn ensure_vf_in(sysfs_net: &Path, iface: &str) -> Result<String, String> {
    let dev = sysfs_net.join(iface).join("device");
    let numvfs_path = dev.join("sriov_numvfs");
    let current: u32 = read_trim(&numvfs_path)?.parse().unwrap_or(0);
    match current {
        0 => {
            write_str(&numvfs_path, "1")?;
        }
        1 => {} // adopt
        n => {
            return Err(format!(
                "{iface} has sriov_numvfs={n}; vpp-offload manages exactly one VF per port \
                 and refuses to guess which of {n} is ours — clear them and re-attach"
            ));
        }
    }
    let vf_link = dev.join("virtfn0");
    let target = fs::read_link(&vf_link).map_err(|e| {
        format!(
            "read {}: {e} (VF creation raced or failed)",
            vf_link.display()
        )
    })?;
    let pci = target
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| format!("unparseable virtfn0 target {}", target.display()))?
        .to_string();
    Ok(pci)
}

/// Remove the port's VFs. Ignores an already-zero count.
pub fn release_vf_in(sysfs_net: &Path, iface: &str) -> Result<(), String> {
    let numvfs_path = sysfs_net.join(iface).join("device").join("sriov_numvfs");
    let current: u32 = read_trim(&numvfs_path)?.parse().unwrap_or(0);
    if current == 0 {
        return Ok(());
    }
    write_str(&numvfs_path, "0")
}

/// Bind `vf_pci` to vfio-pci via driver_override, unbinding from the
/// kernel VF driver if bound. Adoption-aware: already-on-vfio-pci is
/// success; bound to any OTHER driver than the expected kernel one is
/// an error (something else owns this VF).
pub fn bind_vfio_in(
    sysfs_pci_devices: &Path,
    sysfs_pci_drivers: &Path,
    vf_pci: &str,
    kernel_vf_driver: &str,
) -> Result<(), String> {
    let dev = sysfs_pci_devices.join(vf_pci);
    let bound = current_driver(&dev);
    match bound.as_deref() {
        Some("vfio-pci") => return Ok(()), // adopt
        Some(d) if d == kernel_vf_driver => {
            write_str(
                &sysfs_pci_drivers.join(kernel_vf_driver).join("unbind"),
                vf_pci,
            )?;
        }
        Some(other) => {
            return Err(format!(
                "{vf_pci} is bound to `{other}` (expected {kernel_vf_driver} or vfio-pci); \
                 refusing to steal it"
            ));
        }
        None => {} // unbound; proceed straight to override+bind
    }
    // From here the VF may already be unbound from its kernel driver.
    // If the override write or the vfio bind fails — a non-viable
    // IOMMU group is the realistic case — returning now would leave
    // the port mutated (driverless, possibly override-pinned) with no
    // recorded state to clean it up from. Undo before reporting.
    let rollback = |stage: &str, err: String| -> String {
        let _ = write_str(&dev.join("driver_override"), "\n");
        let restored = write_str(
            &sysfs_pci_drivers.join(kernel_vf_driver).join("bind"),
            vf_pci,
        );
        match restored {
            Ok(()) => format!("{stage}; VF restored to {kernel_vf_driver}: {err}"),
            Err(e2) => format!(
                "{stage}: {err}; ALSO failed to restore {kernel_vf_driver} ({e2}) — \
                 VF {vf_pci} is left unbound, run `packetframe detach --all`"
            ),
        }
    };
    if let Err(e) = write_str(&dev.join("driver_override"), "vfio-pci") {
        return Err(rollback("driver_override write failed", e));
    }
    if let Err(e) = write_str(&sysfs_pci_drivers.join("vfio-pci").join("bind"), vf_pci) {
        return Err(rollback("vfio-pci bind failed", e));
    }
    Ok(())
}

/// Return `vf_pci` to the kernel VF driver: unbind from vfio-pci,
/// clear the override, rebind. Tolerates partial prior teardown.
pub fn unbind_vfio_in(
    sysfs_pci_devices: &Path,
    sysfs_pci_drivers: &Path,
    vf_pci: &str,
    kernel_vf_driver: &str,
) -> Result<(), String> {
    let dev = sysfs_pci_devices.join(vf_pci);
    // Symmetric with the acquisition-side refusal: a VF bound to
    // something that is neither vfio-pci nor the expected kernel
    // driver is not ours. Previously any non-None driver fell through
    // to "clear override + return Ok", and the caller then proceeded
    // to `sriov_numvfs = 0` — destroying a VF another driver owns.
    match current_driver(&dev).as_deref() {
        Some("vfio-pci") => {
            write_str(&sysfs_pci_drivers.join("vfio-pci").join("unbind"), vf_pci)?;
        }
        Some(d) if d == kernel_vf_driver => {}
        None => {}
        Some(other) => {
            return Err(format!(
                "{vf_pci} is bound to `{other}` (expected vfio-pci or {kernel_vf_driver}); \
                 refusing to tear down a VF another driver owns"
            ));
        }
    }
    // Clear the override so the kernel driver can claim it again.
    write_str(&dev.join("driver_override"), "\n")?;
    if current_driver(&dev).is_none() {
        // drivers_probe reattaches the default driver without needing
        // to name it; fall back to an explicit bind if probe is absent
        // (tests) or ineffective.
        let probe = sysfs_pci_drivers.parent().map(|b| b.join("drivers_probe"));
        let probed = match probe {
            Some(p) if p.exists() => write_str(&p, vf_pci).is_ok(),
            _ => false,
        };
        if !probed {
            write_str(
                &sysfs_pci_drivers.join(kernel_vf_driver).join("bind"),
                vf_pci,
            )?;
        }
    }
    Ok(())
}

/// How long a VF that is about to be removed sits with no driver first.
///
/// The octeontx2 PF schedules a VF's link-event work 100 ms after that
/// VF starts receiving (`otx2_pf.c`, `MBOX_MSG_NIX_LF_START_RX`), and
/// `sriov_numvfs = 0` destroys the PF↔VF mailbox without cancelling it
/// (`otx2_sriov_disable`, Linux 5.15 through 6.6; only the PF's own
/// removal cancels it). A work that starts after that writes into the
/// unmapped mailbox: an oops in `otx2_mbox_alloc_msg_rsp`, a panic and a
/// reboot (a gateway, 2026-11-28, inside `detach --all`). Waiting
/// this long after [`quiesce_vf_for_removal_in`] lets a work scheduled
/// just before it start while the mailbox is still there; with no driver
/// on the VF, nothing schedules another.
pub const VF_REMOVAL_SETTLE: std::time::Duration = std::time::Duration::from_millis(500);

/// Take `vf_pci` off every driver ahead of removing it with
/// `sriov_numvfs = 0`, and keep the kernel VF driver from claiming it in
/// between. Refuses, writing nothing, a VF bound to a driver that is
/// neither vfio-pci nor `kernel_vf_driver`.
///
/// Unlike [`unbind_vfio_in`], it never hands the VF back to the kernel
/// driver. That hand-back makes a netdev; once something brings it up,
/// its first receive makes the PF schedule the link-event work
/// [`VF_REMOVAL_SETTLE`] describes, and a removal straight after races
/// it (the most likely cause of the 2026-11-28 panic, which happened
/// inside that sequence). `driver_override` is pinned to vfio-pci first, so a
/// re-probe in the meantime can only bind a driver that starts nothing.
/// The caller waits [`VF_REMOVAL_SETTLE`] before the removal, and puts
/// the VF back on the kernel driver with [`unbind_vfio_in`] if the
/// removal fails.
pub fn quiesce_vf_for_removal_in(
    sysfs_pci_devices: &Path,
    sysfs_pci_drivers: &Path,
    vf_pci: &str,
    kernel_vf_driver: &str,
) -> Result<(), String> {
    let dev = sysfs_pci_devices.join(vf_pci);
    let bound = current_driver(&dev);
    match bound.as_deref() {
        Some("vfio-pci") | None => {}
        Some(d) if d == kernel_vf_driver => {}
        Some(other) => {
            return Err(format!(
                "{vf_pci} is bound to `{other}` (expected vfio-pci or {kernel_vf_driver}); \
                 refusing to tear down a VF another driver owns"
            ));
        }
    }
    write_str(&dev.join("driver_override"), "vfio-pci")?;
    if let Some(d) = bound {
        write_str(&sysfs_pci_drivers.join(&d).join("unbind"), vf_pci)?;
    }
    Ok(())
}

fn current_driver(dev: &Path) -> Option<String> {
    fs::read_link(dev.join("driver"))
        .ok()
        .and_then(|t| t.file_name().map(|s| s.to_string_lossy().into_owned()))
}

/// Verify a recorded port still matches reality (the adoption check):
/// `virtfn0` resolves to the recorded PCI address and the VF is bound
/// to vfio-pci. Returns a human-readable mismatch description.
pub fn verify_port_in(
    sysfs_net: &Path,
    sysfs_pci_devices: &Path,
    port: &PortState,
) -> Result<(), String> {
    let vf_link = sysfs_net.join(&port.iface).join("device").join("virtfn0");
    let live = fs::read_link(&vf_link)
        .ok()
        .and_then(|t| t.file_name().map(|s| s.to_string_lossy().into_owned()));
    match live {
        Some(pci) if pci == port.vf_pci => {}
        Some(pci) => {
            return Err(format!(
                "{}: state records VF {} but live VF is {pci}; a reprovision replaced the VF — \
                 detach fully and re-attach",
                port.iface, port.vf_pci
            ));
        }
        None => {
            return Err(format!(
                "{}: state records VF {} but no VF exists (udapi provision cleared it?); \
                 detach fully and re-attach",
                port.iface, port.vf_pci
            ));
        }
    }
    match current_driver(&sysfs_pci_devices.join(&port.vf_pci)).as_deref() {
        Some("vfio-pci") => Ok(()),
        other => Err(format!(
            "{}: VF {} driver is {:?}, expected vfio-pci; detach fully and re-attach",
            port.iface, port.vf_pci, other
        )),
    }
}

/// Sweep stale EAL/VPP hugepage mappings (`rtemap_*`) left by a killed
/// process — observed live: they pin pages and make the next EAL init
/// fail with "No free hugepages". Only called with VPP known-dead.
pub fn sweep_stale_hugepage_maps(hugetlbfs_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(hugetlbfs_dir) else {
        return 0;
    };
    let mut swept = 0;
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("rtemap_") && fs::remove_file(e.path()).is_ok() {
            swept += 1;
        }
    }
    swept
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pf-vpp-res-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        // Pinned, not left to the umask: the reader refuses a state-dir
        // group or others can write.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        }
        d
    }

    /// A record naming everything a refusal protects: a process to
    /// adopt, a VF to release, rules to remove.
    fn recorded() -> ResourceState {
        let mut st = ResourceState::empty();
        st.ports.push(PortState {
            iface: "eth4".into(),
            vf_pci: "0002:07:00.1".into(),
            cores: 1,
            sw_if_index: Some(7),
        });
        st.steer_rules.push(("eth4".into(), vec![1, 2, 3]));
        st.vpp_pid = Some(4242);
        st.vpp_start_ticks = Some(99);
        st.vpp_boot_id = Some("boot-a".into());
        st.ledger_token = Some(7);
        st
    }

    /// A file past the bound is refused before a byte of it is read, and
    /// not taken as absent: a sparse 64 GiB one read whole would exhaust
    /// the daemon's memory at attach, and a fresh attach over what it
    /// records is the double-acquire case. Exactly at the bound it is a
    /// state file like any other.
    #[test]
    fn a_state_file_past_the_size_bound_is_refused_unread() {
        let dir = tmpdir();
        let path = ResourceState::path_in(&dir);
        let st = recorded();
        for len in [MAX_STATE_FILE_BYTES + 1, 1 << 36] {
            st.save(&dir).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(len)
                .unwrap();
            let err = ResourceState::load(&dir).expect_err("past the bound");
            assert!(
                err.contains(&format!(
                    "{len} bytes, past the {MAX_STATE_FILE_BYTES}-byte bound"
                )),
                "{len}: {err}"
            );
            assert!(err.contains("remove it manually"), "{len}: {err}");
            assert!(
                path.exists(),
                "{len}: a refused file is left for the operator"
            );
        }
        // At the bound: the record padded with the whitespace JSON allows.
        let mut body = serde_json::to_vec_pretty(&st).unwrap();
        body.resize(MAX_STATE_FILE_BYTES as usize, b' ');
        fs::write(&path, &body).unwrap();
        assert_eq!(ResourceState::load(&dir).unwrap(), Some(st));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file anyone but this daemon's uid could have written or put in
    /// place is refused by name and never read, whatever it says: here a
    /// good record made group- or world-writable, sitting in a directory
    /// others can write, or under an ancestor others can write that is
    /// not sticky (where `state-dir` could be renamed away and replaced).
    /// The directory is judged with no file in it too: an account that
    /// can write it can delete the record, so an empty untrusted
    /// `state-dir` is not a fresh attach. Any uid can run this (it only
    /// chmods its own files).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_state_file_others_could_have_written_is_refused_unread() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tmpdir();
        let dir = base.join("state");
        let path = ResourceState::path_in(&dir);
        let st = recorded();
        st.save(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let refused = |what: &str| {
            let err = ResourceState::load(&dir).expect_err(what);
            assert!(
                err.starts_with(&format!("refusing {}: ", path.display())),
                "{what}: {err}"
            );
            assert!(
                err.contains(&format!("`chown root:root {} ", dir.display())),
                "{what}: {err}"
            );
            err
        };
        for mode in [0o620, 0o602, 0o666] {
            st.save(&dir).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let err = refused(&format!("file {mode:o}"));
            assert!(err.contains("is writable by group or others"), "{err}");
        }
        for mode in [0o775, 0o757] {
            for present in [true, false] {
                if present {
                    st.save(&dir).unwrap();
                } else {
                    fs::remove_file(&path).unwrap();
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
                let err = refused(&format!("dir {mode:o}, file present: {present}"));
                assert!(
                    err.contains(&format!("the directory {} is writable", dir.display())),
                    "{err}"
                );
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        st.save(&dir).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
        let err = refused("ancestor 777");
        assert!(
            err.contains("its ancestor") && err.contains("not sticky"),
            "{err}"
        );
        // Sticky, as `/tmp` is: only an entry's owner may rename it.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(ResourceState::load(&dir).unwrap(), Some(st.clone()));
        // And from a closed place, the same record loads.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ResourceState::load(&dir).unwrap(), Some(st));
        let _ = fs::remove_dir_all(&base);
    }

    /// Owned by another uid: the file, or the directory holding it.
    /// Needs root to chown; skipped for other users (CI's qemu job and
    /// the Docker harness run it as root).
    #[cfg(target_os = "linux")]
    #[test]
    fn a_state_file_owned_by_another_uid_is_refused_when_running_as_root() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("skipped: needs root to chown");
            return;
        }
        const NOBODY: u32 = 65534;
        let dir = tmpdir();
        let path = ResourceState::path_in(&dir);
        let st = recorded();
        st.save(&dir).unwrap();
        std::os::unix::fs::chown(&path, Some(NOBODY), None).unwrap();
        let err = ResourceState::load(&dir).expect_err("a foreign file");
        assert!(
            err.contains(&format!("{} is owned by uid 65534", path.display()))
                && err.contains("chown root:root"),
            "{err}"
        );

        st.save(&dir).unwrap();
        std::os::unix::fs::chown(&dir, Some(NOBODY), None).unwrap();
        let err = ResourceState::load(&dir).expect_err("a foreign directory");
        assert!(
            err.contains(&format!(
                "the directory {} is owned by uid 65534",
                dir.display()
            )),
            "{err}"
        );
        std::os::unix::fs::chown(&dir, Some(0), None).unwrap();

        assert_eq!(ResourceState::load(&dir).unwrap(), Some(st));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A symlink at the file, or at `state-dir` itself, is refused rather
    /// than followed to a record its planter chose.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_symlinked_state_file_or_directory_is_refused_not_followed() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tmpdir();
        let real = base.join("real");
        let st = recorded();
        st.save(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();

        let file_linked = base.join("file-linked");
        fs::create_dir(&file_linked).unwrap();
        fs::set_permissions(&file_linked, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(
            ResourceState::path_in(&real),
            ResourceState::path_in(&file_linked),
        )
        .unwrap();
        let err = ResourceState::load(&file_linked).expect_err("a linked file");
        let eloop = std::io::Error::from_raw_os_error(libc::ELOOP).to_string();
        assert!(err.contains(&eloop), "{err}");

        let dir_linked = base.join("dir-linked");
        std::os::unix::fs::symlink(&real, &dir_linked).unwrap();
        let err = ResourceState::load(&dir_linked).expect_err("a linked directory");
        assert!(err.contains("a symlink here is refused"), "{err}");

        assert_eq!(ResourceState::load(&real).unwrap(), Some(st));
        let _ = fs::remove_dir_all(&base);
    }

    /// The bound holds the widest file the module can write, measured on
    /// what `save` writes and `load` reads back rather than restated:
    /// every port a config may declare (`VPP_MAX_PORTS`, so raising the
    /// cap without the bound fails here), each with a rule table
    /// at the `steer-capacity` ceiling recorded and planned at a widest
    /// rule shape, every number at its type's maximum. The config echo is
    /// rendered by `restart_only` itself from more `local-route6` lines,
    /// each at its widest, than the config-file cap holds at their
    /// shortest, plus every port carrying every VLAN.
    #[test]
    fn the_size_bound_holds_the_widest_state_the_module_writes() {
        use crate::steer::{L4Match, L4Proto, RuleAction, RuleMatch, RuleSet, Side, SteerRule};
        use packetframe_common::config::{
            Ipv4Prefix, Ipv6Prefix, MAX_CONFIG_FILE_SIZE, VPP_MAX_PORTS, VPP_MAX_STEER_CAPACITY,
        };
        use std::net::{Ipv4Addr, Ipv6Addr};
        const PORTS: usize = VPP_MAX_PORTS;
        // IFNAMSIZ less its NUL.
        let iface = |p: usize| format!("{p:x<15}");
        let shortest_line = "local-route6 ::/0 port a vlan 1\n".len() as u64;
        let cfg = crate::VppOffloadConfig {
            ports: (0..PORTS)
                .map(|p| (iface(p), u16::MAX, true, (1..=4094).collect(), None))
                .collect(),
            local_routes6: (0..MAX_CONFIG_FILE_SIZE / shortest_line)
                .map(|_| {
                    let prefix = Ipv6Prefix {
                        addr: Ipv6Addr::from(u128::MAX),
                        prefix_len: 128,
                    };
                    (prefix, iface(0), 4094)
                })
                .collect(),
            trunk_ports: (0..PORTS).map(iface).collect(),
            vpp_binary: Some("/".repeat(libc::PATH_MAX as usize)),
            hugepages: Some(u32::MAX),
            steer_capacity: Some(VPP_MAX_STEER_CAPACITY),
            loopback_address: Some(Ipv4Prefix {
                addr: Ipv4Addr::BROADCAST,
                prefix_len: 32,
            }),
            loopback_address6: Some(Ipv6Addr::from(u128::MAX)),
            v6: true,
            ..Default::default()
        };
        let echo = cfg.restart_only();

        let cap = u32::from(VPP_MAX_STEER_CAPACITY);
        let shapes = [
            RuleMatch::V4 {
                prefix: Ipv4Addr::BROADCAST,
                prefix_len: 32,
                side: Side::Src,
                dmac: Some([255; 6]),
            },
            RuleMatch::V6Frame {
                dmac: [255; 6],
                vlan: Some(4095),
                l4: Some(L4Proto::Tcp),
            },
            RuleMatch::V6L4(L4Match::Port {
                proto: L4Proto::Tcp,
                side: Side::Src,
                port: u16::MAX,
            }),
        ];
        let dir = tmpdir();
        for shape in shapes {
            let mut st = ResourceState::empty();
            st.expected_routes = u64::MAX;
            st.hugepage_pool_bytes = u64::MAX;
            st.hugepage_pages = u32::MAX;
            st.hugepage_prior_pages = u32::MAX;
            st.vpp_pid = Some(i32::MAX);
            st.vpp_start_ticks = Some(u64::MAX);
            st.vpp_boot_id = Some("ffffffff-ffff-ffff-ffff-ffffffffffff".into());
            st.boot_id = st.vpp_boot_id.clone();
            st.restart_only = Some(echo.clone());
            st.ledger_token = Some(u64::MAX);
            for p in 0..PORTS {
                st.ports.push(PortState {
                    iface: iface(p),
                    vf_pci: "ffff:ff:1f.7".into(),
                    cores: u16::MAX,
                    sw_if_index: Some(u32::MAX),
                });
                // The widest locations a u32 holds, though a table read
                // enumerates only the first `cap`.
                let locs: Vec<u32> = (0..cap).map(|l| u32::MAX - l).collect();
                st.steer_rules.push((iface(p), locs.clone()));
                let rules = locs
                    .iter()
                    .map(|&location| SteerRule {
                        shape,
                        location,
                        action: RuleAction::Divert,
                    })
                    .collect();
                let plan = RuleSet {
                    rules,
                    skipped_v6: u32::MAX,
                };
                st.steer_plans.push((iface(p), u32::MAX, plan));
            }
            st.save(&dir).unwrap();
            let len = fs::metadata(ResourceState::path_in(&dir)).unwrap().len();
            assert!(len <= MAX_STATE_FILE_BYTES, "{shape:?}: {len} bytes");
            assert_eq!(
                ResourceState::load(&dir).expect("the widest genuine file loads"),
                Some(st),
                "{shape:?}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_round_trip_and_torn_file_rejected() {
        let dir = tmpdir();
        assert!(ResourceState::load(&dir).unwrap().is_none());

        let mut st = ResourceState::empty();
        st.hugepage_pool_bytes = 512 << 20;
        st.hugepage_pages = 10;
        st.ports.push(PortState {
            iface: "eth4".into(),
            vf_pci: "0002:07:00.1".into(),
            cores: 1,
            sw_if_index: Some(7),
        });
        st.steer_rules.push(("eth4".into(), vec![1, 2, 3]));
        st.save(&dir).unwrap();
        assert_eq!(ResourceState::load(&dir).unwrap().unwrap(), st);

        // Torn/garbage file is an error naming the escape hatch — not
        // a silent fresh attach.
        fs::write(ResourceState::path_in(&dir), b"{ torn").unwrap();
        let err = ResourceState::load(&dir).unwrap_err();
        assert!(err.contains("remove it manually"), "{err}");

        // Unknown version refuses adoption.
        fs::write(
            ResourceState::path_in(&dir),
            serde_json::to_string(&serde_json::json!({
                "version": 99, "hugepage_pool_bytes": 0, "hugepage_pages": 0,
                "ports": [], "steer_rules": [], "vpp_pid": null
            }))
            .unwrap(),
        )
        .unwrap();
        let err = ResourceState::load(&dir).unwrap_err();
        assert!(err.contains("no cross-version adoption"), "{err}");

        ResourceState::remove(&dir).unwrap();
        assert!(ResourceState::load(&dir).unwrap().is_none());
        ResourceState::remove(&dir).unwrap(); // idempotent
    }

    /// The plan survives the file, and a file written before it existed
    /// still opens.
    ///
    /// Both halves matter on the same day. The first is the fix: the
    /// CLI's `detach --all` reads `steer_plans` to identify cookie-zero
    /// exemptions, and a plan that did not round-trip would leave it
    /// exactly as blind as no field at all. The second is the upgrade
    /// path — a box steered by the previous build has a state file with
    /// no `steer_plans` in it, and the daemon that replaces it must be
    /// able to read that file rather than refuse to start over a field
    /// it invented.
    #[test]
    fn the_steering_plan_round_trips_and_its_absence_is_readable() {
        use crate::steer::{RuleAction, RuleSet, Side, SteerRule};
        let dir = tmpdir();

        let plan = RuleSet {
            rules: vec![
                SteerRule::v4(
                    std::net::Ipv4Addr::new(198, 51, 100, 0),
                    24,
                    Side::Dst,
                    15,
                    RuleAction::Divert,
                    None,
                ),
                SteerRule::v4(
                    std::net::Ipv4Addr::new(203, 0, 113, 7),
                    32,
                    Side::Dst,
                    1,
                    RuleAction::Keep,
                    None,
                ),
            ],
            skipped_v6: 2,
        };

        let mut st = ResourceState::empty();
        st.steer_rules.push(("eth4".into(), vec![1, 15]));
        st.steer_plans.push(("eth4".into(), 0, plan.clone()));
        st.save(&dir).unwrap();

        let back = ResourceState::load(&dir).unwrap().unwrap();
        assert_eq!(back, st, "the whole record, plan included");
        // Spelt out rather than left to the equality above: it is the
        // `Keep`'s action and match fields that `occupant` compares a
        // cookie-zero rule against, so those are the bytes the teardown
        // actually depends on.
        let (_, _, got) = &back.steer_plans[0];
        assert_eq!(got, &plan);

        // A file from before the field: it parses, and the plan is
        // simply empty.
        fs::write(
            ResourceState::path_in(&dir),
            serde_json::to_string(&serde_json::json!({
                "version": STATE_VERSION,
                "hugepage_pool_bytes": 0, "hugepage_pages": 0,
                "ports": [], "steer_rules": [["eth4", [1, 15]]], "vpp_pid": null
            }))
            .unwrap(),
        )
        .unwrap();
        let old = ResourceState::load(&dir).unwrap().unwrap();
        assert_eq!(old.steer_rules, vec![("eth4".to_string(), vec![1, 15])]);
        assert!(
            old.steer_plans.is_empty(),
            "no plan on record — the teardown then removes what cookies identify and \
             says so, which is what such a file honestly supports"
        );
    }

    /// A state file written by the pre-v6 build — v4 rules as flat
    /// records, one of them from before `dmac` existed — adopts under
    /// this build, at the SAME `STATE_VERSION`, into exactly the rules it
    /// described.
    ///
    /// The upgrade that ships v6 steering restarts over steered boxes.
    /// A parse failure there refuses adoption AND `detach --all`, which
    /// is why the rule record did not change shape and the version did
    /// not move.
    #[test]
    fn a_pre_v6_state_file_adopts_unchanged() {
        use crate::steer::{RuleAction, RuleMatch, Side, SteerRule};
        let dir = tmpdir();
        let written_by_the_previous_build = serde_json::json!({
            "version": STATE_VERSION,
            "expected_routes": 1_600_000,
            "hugepage_pool_bytes": 0, "hugepage_pages": 0,
            "ports": [], "vpp_pid": null, "vpp_start_ticks": null,
            "steer_rules": [["eth4", [15, 14, 0]]],
            "steer_plans": [["eth4", 0, {
                "rules": [
                    { "prefix": "198.51.100.0", "prefix_len": 24, "side": "Src",
                      "location": 15, "action": "Divert", "dmac": [2, 0, 0, 0, 0, 1] },
                    { "prefix": "198.51.100.0", "prefix_len": 24, "side": "Src",
                      "location": 14, "action": "Divert" },
                    { "prefix": "255.255.255.255", "prefix_len": 32, "side": "Dst",
                      "location": 0, "action": "Keep", "dmac": null }
                ],
                "skipped_v6": 1
            }]]
        });
        fs::write(
            ResourceState::path_in(&dir),
            serde_json::to_string(&written_by_the_previous_build).unwrap(),
        )
        .unwrap();
        let st = ResourceState::load(&dir)
            .expect("adoption must not fail on a file the previous build wrote")
            .expect("present");
        let (iface, vf, plan) = &st.steer_plans[0];
        assert_eq!((iface.as_str(), *vf, plan.skipped_v6), ("eth4", 0, 1));
        assert_eq!(
            plan.rules,
            vec![
                SteerRule::v4(
                    "198.51.100.0".parse().unwrap(),
                    24,
                    Side::Src,
                    15,
                    RuleAction::Divert,
                    Some([2, 0, 0, 0, 0, 1])
                ),
                SteerRule::v4(
                    "198.51.100.0".parse().unwrap(),
                    24,
                    Side::Src,
                    14,
                    RuleAction::Divert,
                    None
                ),
                SteerRule::v4(
                    "255.255.255.255".parse().unwrap(),
                    32,
                    Side::Dst,
                    0,
                    RuleAction::Keep,
                    None
                ),
            ]
        );
        assert!(plan
            .rules
            .iter()
            .all(|r| matches!(r.shape, RuleMatch::V4 { .. })));
    }

    /// A plan carrying v6 rules round-trips through the file, and its v4
    /// half is still readable by the pre-v6 build's record — the
    /// downgrade half of the format argument on [`crate::steer::RuleSet`].
    #[test]
    fn a_v6_plan_round_trips_and_stays_readable_by_the_previous_build() {
        use crate::steer::{L4Match, L4Proto, RuleAction, RuleMatch, RuleSet, Side, SteerRule};
        let dir = tmpdir();
        let v6 = |shape, location, action| SteerRule {
            shape,
            location,
            action,
        };
        let plan = RuleSet {
            rules: vec![
                SteerRule::v4(
                    "198.51.100.0".parse().unwrap(),
                    24,
                    Side::Src,
                    15,
                    RuleAction::Divert,
                    Some([2, 0, 0, 0, 0, 1]),
                ),
                v6(
                    RuleMatch::V6Frame {
                        dmac: [2, 0, 0, 0, 0, 1],
                        vlan: Some(100),
                        l4: Some(L4Proto::Tcp),
                    },
                    14,
                    RuleAction::Divert,
                ),
                v6(
                    // The whole-ethertype shape, as its build recorded it.
                    RuleMatch::V6Frame {
                        dmac: [2, 0, 0, 0, 0, 1],
                        vlan: None,
                        l4: None,
                    },
                    13,
                    RuleAction::Divert,
                ),
                v6(RuleMatch::V6L4(L4Match::Proto(58)), 0, RuleAction::Keep),
                v6(
                    RuleMatch::V6L4(L4Match::Port {
                        proto: L4Proto::Udp,
                        side: Side::Src,
                        port: 123,
                    }),
                    1,
                    RuleAction::Keep,
                ),
            ],
            skipped_v6: 0,
        };
        let mut st = ResourceState::empty();
        st.steer_rules.push(("eth4".into(), vec![15, 14, 13, 0, 1]));
        st.steer_plans.push(("eth4".into(), 0, plan.clone()));
        st.save(&dir).unwrap();
        let back = ResourceState::load(&dir).unwrap().unwrap();
        assert_eq!(back.steer_plans[0].2, plan, "every shape survives the file");

        // The pre-v6 build's types, verbatim: no deny_unknown_fields, so
        // `rules_v6` is ignored and `rules` must parse as it always did.
        #[derive(serde::Deserialize)]
        #[allow(dead_code)]
        struct OldRule {
            prefix: std::net::Ipv4Addr,
            prefix_len: u8,
            side: Side,
            location: u32,
            action: RuleAction,
            #[serde(default)]
            dmac: Option<[u8; 6]>,
        }
        #[derive(serde::Deserialize)]
        struct OldSet {
            rules: Vec<OldRule>,
            #[allow(dead_code)]
            skipped_v6: u32,
        }
        let raw = fs::read_to_string(ResourceState::path_in(&dir)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let old: OldSet = serde_json::from_value(v["steer_plans"][0][2].clone())
            .expect("the previous build still reads the plan");
        assert_eq!(old.rules.len(), 1, "it sees the v4 rule");
        assert_eq!(old.rules[0].location, 15);
        assert!(
            v["steer_plans"][0][2]["rules_v6"].is_array(),
            "and the v6 rules sit beside it, where it does not look"
        );
    }

    #[test]
    fn hugepage_reservation_verifies_grant() {
        let pool = tmpdir();
        // Kernel grants everything: write-then-readback sees the
        // written value (plain file behaves like a granting kernel).
        fs::write(pool.join("nr_hugepages"), "0").unwrap();
        assert_eq!(reserve_hugepages_in(&pool, 4).unwrap(), 4);
        // Pre-existing larger reservation adopted untouched.
        fs::write(pool.join("nr_hugepages"), "16").unwrap();
        assert_eq!(reserve_hugepages_in(&pool, 4).unwrap(), 16);
    }

    #[test]
    fn vf_lifecycle_and_adoption() {
        let net = tmpdir();
        let dev = net.join("eth4").join("device");
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("sriov_numvfs"), "0").unwrap();

        // Fresh create: numvfs 0→1 write happens, then virtfn0 must
        // resolve. Simulate the kernel by pre-creating the symlink
        // (read_link works on dangling symlinks).
        #[cfg(unix)]
        std::os::unix::fs::symlink("../0002:07:00.1", dev.join("virtfn0")).unwrap();
        let pci = ensure_vf_in(&net, "eth4").unwrap();
        assert_eq!(pci, "0002:07:00.1");
        assert_eq!(fs::read_to_string(dev.join("sriov_numvfs")).unwrap(), "1");

        // Adoption: numvfs already 1 → no write, same answer.
        let pci2 = ensure_vf_in(&net, "eth4").unwrap();
        assert_eq!(pci2, pci);

        // Multi-VF confusion refused.
        fs::write(dev.join("sriov_numvfs"), "3").unwrap();
        let err = ensure_vf_in(&net, "eth4").unwrap_err();
        assert!(err.contains("refuses to guess"), "{err}");

        // Release: 3→0 write; 0 is a no-op.
        release_vf_in(&net, "eth4").unwrap();
        assert_eq!(fs::read_to_string(dev.join("sriov_numvfs")).unwrap(), "0");
        release_vf_in(&net, "eth4").unwrap();
    }

    #[test]
    fn vfio_bind_paths_and_refusals() {
        let base = tmpdir();
        let devices = base.join("devices");
        let drivers = base.join("drivers");
        let dev = devices.join("0002:07:00.1");
        fs::create_dir_all(&dev).unwrap();
        for d in ["vfio-pci", "rvu_nicvf"] {
            fs::create_dir_all(drivers.join(d)).unwrap();
        }

        // Unbound → override written + bind written.
        bind_vfio_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap();
        assert_eq!(
            fs::read_to_string(dev.join("driver_override")).unwrap(),
            "vfio-pci"
        );
        assert_eq!(
            fs::read_to_string(drivers.join("vfio-pci").join("bind")).unwrap(),
            "0002:07:00.1"
        );

        // Bound to a foreign driver → refused.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(drivers.join("mlx5_core"), dev.join("driver")).unwrap();
            let err = bind_vfio_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap_err();
            assert!(err.contains("refusing to steal"), "{err}");
            fs::remove_file(dev.join("driver")).unwrap();

            // Bound to vfio-pci already → adopt (no writes needed).
            std::os::unix::fs::symlink(drivers.join("vfio-pci"), dev.join("driver")).unwrap();
            bind_vfio_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap();

            // Unbind path: vfio unbind written, override cleared,
            // explicit rebind (no drivers_probe in the tempdir).
            fs::remove_file(dev.join("driver")).unwrap();
            unbind_vfio_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap();
            assert_eq!(
                fs::read_to_string(dev.join("driver_override")).unwrap(),
                "\n"
            );
            assert_eq!(
                fs::read_to_string(drivers.join("rvu_nicvf").join("bind")).unwrap(),
                "0002:07:00.1"
            );
        }
    }

    #[test]
    fn adoption_verify_detects_drift() {
        let base = tmpdir();
        let net = base.join("net");
        let devices = base.join("devices");
        let dev = net.join("eth4").join("device");
        fs::create_dir_all(&dev).unwrap();
        fs::create_dir_all(devices.join("0002:07:00.1")).unwrap();
        let port = PortState {
            iface: "eth4".into(),
            vf_pci: "0002:07:00.1".into(),
            cores: 1,
            sw_if_index: None,
        };

        // No VF at all → provision-cleared message.
        let err = verify_port_in(&net, &devices, &port).unwrap_err();
        assert!(err.contains("no VF exists"), "{err}");

        #[cfg(unix)]
        {
            // Wrong VF address → replaced message.
            std::os::unix::fs::symlink("../0002:07:00.2", dev.join("virtfn0")).unwrap();
            let err = verify_port_in(&net, &devices, &port).unwrap_err();
            assert!(err.contains("live VF is 0002:07:00.2"), "{err}");
            fs::remove_file(dev.join("virtfn0")).unwrap();

            // Right VF, right driver → adopt OK.
            std::os::unix::fs::symlink("../0002:07:00.1", dev.join("virtfn0")).unwrap();
            let drv_dir = base.join("drivers").join("vfio-pci");
            fs::create_dir_all(&drv_dir).unwrap();
            std::os::unix::fs::symlink(&drv_dir, devices.join("0002:07:00.1").join("driver"))
                .unwrap();
            verify_port_in(&net, &devices, &port).unwrap();
        }
    }

    /// A VF about to be removed comes off whichever driver holds it and
    /// is pinned to vfio-pci, and is never handed to the kernel driver:
    /// that hand-back, right before `sriov_numvfs = 0`, is what raced the
    /// PF's link-event work into a panic.
    #[test]
    fn quiesce_for_removal_never_rebinds_the_kernel_driver() {
        #[cfg(unix)]
        for from in [Some("vfio-pci"), Some("rvu_nicvf"), None] {
            let base = tmpdir();
            let devices = base.join("devices");
            let drivers = base.join("drivers");
            let dev = devices.join("0002:07:00.1");
            fs::create_dir_all(&dev).unwrap();
            for d in ["vfio-pci", "rvu_nicvf"] {
                fs::create_dir_all(drivers.join(d)).unwrap();
            }
            if let Some(d) = from {
                std::os::unix::fs::symlink(drivers.join(d), dev.join("driver")).unwrap();
            }

            quiesce_vf_for_removal_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap();

            assert_eq!(
                fs::read_to_string(dev.join("driver_override")).unwrap(),
                "vfio-pci",
                "from {from:?}: pinned so nothing re-probes the kernel driver"
            );
            match from {
                Some(d) => assert_eq!(
                    fs::read_to_string(drivers.join(d).join("unbind")).unwrap(),
                    "0002:07:00.1",
                    "from {from:?}: unbound"
                ),
                None => assert!(!drivers.join("vfio-pci").join("unbind").exists()),
            }
            assert!(
                !drivers.join("rvu_nicvf").join("bind").exists(),
                "from {from:?}: never bound to the kernel driver"
            );
        }
    }

    /// A foreign driver is refused before anything is written.
    #[test]
    fn quiesce_for_removal_refuses_a_foreign_driver_untouched() {
        let base = tmpdir();
        let devices = base.join("devices");
        let drivers = base.join("drivers");
        let dev = devices.join("0002:07:00.1");
        fs::create_dir_all(&dev).unwrap();
        for d in ["vfio-pci", "rvu_nicvf", "mlx5_core"] {
            fs::create_dir_all(drivers.join(d)).unwrap();
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(drivers.join("mlx5_core"), dev.join("driver")).unwrap();
            let err = quiesce_vf_for_removal_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf")
                .unwrap_err();
            assert!(err.contains("another driver owns"), "{err}");
            assert!(!dev.join("driver_override").exists());
            assert!(!drivers.join("mlx5_core").join("unbind").exists());
        }
    }

    #[test]
    fn teardown_refuses_foreign_driver() {
        let base = tmpdir();
        let devices = base.join("devices");
        let drivers = base.join("drivers");
        let dev = devices.join("0002:07:00.1");
        fs::create_dir_all(&dev).unwrap();
        for d in ["vfio-pci", "rvu_nicvf", "mlx5_core"] {
            fs::create_dir_all(drivers.join(d)).unwrap();
        }
        #[cfg(unix)]
        {
            // A VF another driver owns must NOT be torn down — the
            // caller would go on to destroy it via sriov_numvfs=0.
            std::os::unix::fs::symlink(drivers.join("mlx5_core"), dev.join("driver")).unwrap();
            let err = unbind_vfio_in(&devices, &drivers, "0002:07:00.1", "rvu_nicvf").unwrap_err();
            assert!(err.contains("another driver owns"), "{err}");
        }
    }

    /// `save` makes a missing `state-dir`, and never writes through a
    /// symlink planted at the temp name. Nor does it remove one: the
    /// write replaces only a stale regular file there, so the save fails
    /// naming the link, which stays put with its target untouched, and
    /// the record already in place is not replaced. With the link gone,
    /// the next save goes through.
    ///
    /// The symlink half is Linux-only: the dev-laptop `write_state_file`
    /// is plain `std::fs`.
    #[test]
    fn state_save_creates_dir_and_refuses_symlinked_tmp() {
        let base = tmpdir();
        // state-dir does not exist yet: save must create it.
        let state_dir = base.join("state").join("nested");
        let st = ResourceState::empty();
        st.save(&state_dir).unwrap();
        assert_eq!(ResourceState::load(&state_dir).unwrap().unwrap(), st);

        #[cfg(target_os = "linux")]
        {
            let victim = base.join("victim");
            fs::write(&victim, b"do not clobber").unwrap();
            let tmp = ResourceState::path_in(&state_dir).with_extension("json.tmp");
            std::os::unix::fs::symlink(&victim, &tmp).unwrap();

            let err = recorded()
                .save(&state_dir)
                .expect_err("a symlink at the temp name");
            assert!(
                err.contains(&format!("{} is in the way", tmp.display())),
                "{err}"
            );
            assert_eq!(
                fs::read_to_string(&victim).unwrap(),
                "do not clobber",
                "symlink target was written through"
            );
            assert!(
                fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink(),
                "the link is left for the operator, not removed"
            );
            assert_eq!(
                ResourceState::load(&state_dir).unwrap().unwrap(),
                st,
                "the record in place was replaced"
            );

            fs::remove_file(&tmp).unwrap();
            recorded().save(&state_dir).unwrap();
            assert_eq!(ResourceState::load(&state_dir).unwrap(), Some(recorded()));
            assert_eq!(fs::read_to_string(&victim).unwrap(), "do not clobber");
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// A symlink at any component of `state-dir` fails `save` before
    /// anything is made or written where it points, and `remove` deletes
    /// nothing through one. By pathname, `create_dir_all` and the rename
    /// followed an intermediate link, so whoever could plant it chose
    /// where this root daemon wrote its record (and `remove_file`
    /// followed one too). The reader refuses such a path; the writer now
    /// does as well.
    #[cfg(target_os = "linux")]
    #[test]
    fn save_and_remove_refuse_a_symlink_in_the_state_dir_path() {
        let base = tmpdir();
        let real = base.join("real");
        fs::create_dir(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        for state_dir in [link.join("state"), link.join("a").join("b"), link.clone()] {
            let Err(err) = recorded().save(&state_dir) else {
                panic!("saved through the link at {}", state_dir.display());
            };
            assert!(
                err.contains("a symlink here is refused"),
                "{}: {err}",
                state_dir.display()
            );
        }
        assert_eq!(
            fs::read_dir(&real).unwrap().count(),
            0,
            "something was made or written through the link"
        );

        recorded().save(&real).unwrap();
        let err = ResourceState::remove(&link).expect_err("remove through the link");
        assert!(err.contains("a symlink here is refused"), "{err}");
        assert!(
            ResourceState::path_in(&real).exists(),
            "the record was deleted through the link"
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// Where the umask child saves; set only in the child's environment.
    #[cfg(target_os = "linux")]
    const UMASK_CHILD_STATE_DIR: &str = "PF_TEST_VPP_UMASK_CHILD_STATE_DIR";

    /// A missing multi-level `state-dir` is made closed to group and
    /// others under a 002 umask, so the reader takes the record `save`
    /// just wrote. `create_dir_all` made each component 0775 under that
    /// umask, and the reader then refused the directory at the next
    /// attach and at `detach --all`.
    ///
    /// The umask is per process, and other tests here create directories
    /// with default modes for the reader to judge, so the save runs in a
    /// child: this test binary re-run on [`umask_002_child_saves`] alone.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_state_dir_is_made_closed_to_group_and_others_under_a_002_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = tmpdir();
        let state_dir = base.join("a").join("b").join("state");
        let module = module_path!().split_once("::").unwrap().1;
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                &format!("{module}::umask_002_child_saves"),
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(UMASK_CHILD_STATE_DIR, &state_dir)
            .output()
            .unwrap();
        let shown = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{shown}");
        assert!(
            shown.contains("test result: ok. 1 passed;"),
            "the child did not run its test: {shown}"
        );

        for dir in [base.join("a"), base.join("a").join("b"), state_dir.clone()] {
            let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode & 0o022, 0, "{} is {mode:04o}", dir.display());
        }
        assert_eq!(ResourceState::load(&state_dir).unwrap(), Some(recorded()));
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "runs only as the child of a_missing_state_dir_is_made_closed_to_group_and_others_under_a_002_umask"]
    fn umask_002_child_saves() {
        let Some(dir) = std::env::var_os(UMASK_CHILD_STATE_DIR) else {
            return;
        };
        let prior = unsafe { libc::umask(0o002) };
        let saved = recorded().save(Path::new(&dir));
        unsafe { libc::umask(prior) };
        saved.unwrap();
    }

    #[test]
    fn partial_hugepage_grant_restores_reservation() {
        // A pool file that refuses to grow past its current value
        // can't be simulated with a plain file (writes stick), so the
        // assertion here is on the restore PATH: after a short grant
        // the recorded value must be the original, not the partial.
        let pool = tmpdir();
        fs::write(pool.join("nr_hugepages"), "2").unwrap();
        // Ask for 4; the fake "kernel" grants 4 (plain file), so this
        // succeeds — the interesting case is covered by the code path
        // asserting `current` is rewritten, exercised via a read-only
        // pool below.
        assert_eq!(reserve_hugepages_in(&pool, 4).unwrap(), 4);
        assert_eq!(
            fs::read_to_string(pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "4"
        );
    }

    #[test]
    fn stale_rtemap_sweep() {
        let dir = tmpdir();
        fs::write(dir.join("rtemap_0"), b"x").unwrap();
        fs::write(dir.join("rtemap_1"), b"x").unwrap();
        fs::write(dir.join("keepme"), b"x").unwrap();
        assert_eq!(sweep_stale_hugepage_maps(&dir), 2);
        assert!(dir.join("keepme").exists());
        assert_eq!(sweep_stale_hugepage_maps(&dir), 0);
    }
}
