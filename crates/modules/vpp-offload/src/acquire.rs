//! Resource acquisition orchestration, and the state file made real.
//!
//! [`crate::resources`] holds the adoption-aware primitives (hugepage
//! reservation, VF creation, vfio binding — each path-parameterised and
//! individually rollback-safe). This module composes them into the
//! attach-time sequence the plan specifies — **hugepages → VF → vfio**,
//! per port in config order — with the two properties the primitives
//! cannot provide alone:
//!
//! - **Rollback of partial acquisition.** A failure at port N releases
//!   ports 0..N and the hugepage reservation, in reverse order, so a
//!   failed attach leaves the box as it found it — or says loudly and
//!   precisely that it could not.
//! - **A state file that never lies about what is held.** State is
//!   saved after every *observed* acquisition, not once at the end: a
//!   daemon crash mid-attach must leave a file describing exactly the
//!   resources a later `detach --all` needs to find.
//!
//! [`FileStore`] is the [`IdentityStore`] the runtime records into —
//! the process identity at spawn, the interface indices at attach —
//! each persisted at the moment it becomes true. This is the piece
//! that makes adoption after a daemon restart possible at all.

use std::path::PathBuf;

use crate::resources::{
    bind_vfio_in, ensure_vf_in, quiesce_vf_for_removal_in, release_vf_in, reserve_hugepages_in,
    sweep_stale_hugepage_maps, unbind_vfio_in, verify_port_in, PortState, ResourceState,
    RestartOnly, VF_REMOVAL_SETTLE,
};
use crate::runtime::{IdentityStore, ProcessIdentity, ResourceRelease};

/// The kernel driver that owns cnxk VFs when vfio does not.
/// Rebinding to it on release is what hands the VF back to the kernel
/// network stack instead of leaving a dead PCI function.
pub const KERNEL_VF_DRIVER: &str = "rvu_nicvf";

/// Every host path the orchestration touches, injectable so the whole
/// sequence — including rollback — runs against a tempdir in tests.
/// Production fills these with the real sysfs/procfs locations.
#[derive(Debug, Clone)]
pub struct SysPaths {
    /// `/sys/class/net`
    pub sysfs_net: PathBuf,
    /// `/proc/net/vlan/config`: the VLAN devices, for the MACs steering
    /// scopes each port's rules to. Root-only on a stock kernel, which is
    /// why it is a path here rather than a constant.
    pub vlan_config: PathBuf,
    /// `/sys/bus/pci/devices`
    pub pci_devices: PathBuf,
    /// `/sys/bus/pci/drivers`
    pub pci_drivers: PathBuf,
    /// The hugepage pool dir, e.g.
    /// `/sys/kernel/mm/hugepages/hugepages-524288kB`.
    pub hugepage_pool: PathBuf,
    /// Bytes per page in that pool (512 MiB on the fleet). Recorded in
    /// the state file so release restores the right pool.
    pub hugepage_bytes: u64,
    /// The mounted hugetlbfs (`/dev/hugepages`). Swept for stale
    /// `rtemap_*` files before the pool is released — a SIGKILLed VPP
    /// leaves them pinning pages (observed live; the cleanup runbook
    /// names this), and a release that skips the sweep reports success
    /// while the next VPP start fails on mappings nothing freed.
    pub hugetlbfs: PathBuf,
    /// Where the state file lives (`<state-dir>`).
    pub state_dir: PathBuf,
    /// This boot's `/proc/sys/kernel/random/boot_id`, or `None` when it
    /// could not be read. Compared against the state file's to tell a
    /// record of THIS boot's resources from one a reboot has already
    /// released — see [`recorded_on_an_earlier_boot`].
    pub boot_id: Option<String>,
    /// The VPP sampler's directory ([`crate::sampler`]), where its tmpfs
    /// is mounted.
    pub sampler_dir: PathBuf,
    /// How long a VF sits with no driver before its removal:
    /// [`VF_REMOVAL_SETTLE`] on a live kernel, zero against a fixture.
    pub vf_settle: std::time::Duration,
}

impl SysPaths {
    /// The real locations on a running kernel.
    ///
    /// `hugepage_bytes` is the **default** page size from
    /// `/proc/meminfo` (`crate::default_hugepage_bytes`), which selects
    /// the pool directory — the fleet's 64 K-page kernel offers a 2 MiB
    /// and a 512 MiB pool, and reserving from the wrong one is how a
    /// startup.conf asking for `default-hugepage` pages finds none.
    /// Callers must reject a `0` (unknown) page size before getting
    /// here; the pool path it would build does not exist.
    pub fn live(state_dir: impl Into<PathBuf>, hugepage_bytes: u64) -> Self {
        Self {
            sysfs_net: PathBuf::from("/sys/class/net"),
            vlan_config: PathBuf::from("/proc/net/vlan/config"),
            pci_devices: PathBuf::from("/sys/bus/pci/devices"),
            pci_drivers: PathBuf::from("/sys/bus/pci/drivers"),
            hugepage_pool: PathBuf::from(format!(
                "/sys/kernel/mm/hugepages/hugepages-{}kB",
                hugepage_bytes / 1024
            )),
            hugepage_bytes,
            hugetlbfs: PathBuf::from("/dev/hugepages"),
            state_dir: state_dir.into(),
            boot_id: crate::process::boot_id().ok(),
            sampler_dir: PathBuf::from(SAMPLER_DIR),
            vf_settle: VF_REMOVAL_SETTLE,
        }
    }
}

/// The plugin's default directory, which VPP is spawned without
/// overriding.
pub const SAMPLER_DIR: &str = "/run/packetframe/vpp/sampler";

/// Whether a state file describes resources from an EARLIER boot — and
/// so describes nothing that still exists.
///
/// Everything the record names is per-boot: the VFs (`sriov_numvfs`
/// resets to 0), their vfio bindings, the hugepage reservation
/// (`nr_hugepages` resets), the VPP process, and the MCAM rules (the
/// NIC's classifier is reprogrammed when its driver probes). The file
/// is the one thing that survives, because it lives under the
/// persistent state directory — and the daemon's ordinary SIGTERM exit,
/// which a reboot delivers, deliberately keeps it for adoption.
///
/// Reading it as live made every reboot of a box with vpp-offload
/// configured refuse at attach ("state records VF … but no VF exists"),
/// the recorded ports checked against VFs the reboot had removed (lab
/// rig, D5a, 2026-09-23). The degrade path kept the fast-path up, but
/// VPP never came back without a hand-run `detach --all`.
///
/// The record's own `boot_id` is authoritative; files written before it
/// existed fall back to `vpp_boot_id`, which is present whenever a VPP
/// was running when the file was last written — the reboot case. Only a
/// POSITIVE mismatch counts: an unknown on either side keeps the
/// adoption checks, which refuse rather than guess.
pub fn recorded_on_an_earlier_boot(state: &ResourceState, current: Option<&str>) -> bool {
    let recorded = state.boot_id.as_deref().or(state.vpp_boot_id.as_deref());
    matches!((recorded, current), (Some(r), Some(c)) if r != c)
}

/// What acquisition produced, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acquired {
    /// Resources created (or completed) by this call.
    Fresh,
    /// A prior run's resources verified live and taken over. The
    /// caller should attempt process adoption next — the state file
    /// may also name a running VPP.
    Adopted,
    /// A partial record — a daemon killed between a sysfs mutation and
    /// its save — was verified, and the missing tail was acquired
    /// fresh. Process adoption may still apply (the record can name a
    /// running VPP from before the interruption).
    Resumed,
}

/// Acquire everything the config asks for, or leave the box untouched.
///
/// If a state file exists, this is an **adoption**: every recorded port
/// is verified against live sysfs (the VF still resolves to the
/// recorded PCI address and is still on vfio-pci), and the recorded
/// ports must be a clean (iface, cores) prefix of the config — equal
/// for a completed attach, shorter for one a daemon death interrupted,
/// in which case acquisition RESUMES from the tail. Anything else is a
/// config change and is refused with `packetframe detach --all` under
/// the old config — partially adopting resources would leave the
/// unverified remainder untracked, which is how leaks become
/// permanent.
///
/// Fresh acquisition orders hugepages first (an unwindable sysctl-like
/// write) and VFs after, saving state after each observed step.
pub fn acquire(
    paths: &SysPaths,
    ports: &[(String, u16)],
    pages: u32,
    expected_routes: u64,
    restart_only: &RestartOnly,
) -> Result<(ResourceState, Acquired), String> {
    // How many leading ports are already recorded. Adoption with a
    // complete record returns early below; a PARTIAL record — a daemon
    // killed between a sysfs mutation and its save — resumes from the
    // tail instead of being rejected. Rejecting it wedged both doors:
    // this path refused the config mismatch, and `detach --all` could
    // release only the recorded prefix, so the half-acquired port's VF
    // was orphaned for good. Resumption is safe precisely because the
    // primitives are adoption-aware: re-running ensure/bind on a port
    // whose VF already exists converges on the same result.
    let mut resume_from = 0usize;

    let loaded = match ResourceState::load(&paths.state_dir)? {
        // A reboot released everything it names; the file is all that
        // is left. Discarded, and acquisition starts fresh.
        Some(prior) if recorded_on_an_earlier_boot(&prior, paths.boot_id.as_deref()) => {
            tracing::info!(
                recorded_boot = prior
                    .boot_id
                    .as_deref()
                    .or(prior.vpp_boot_id.as_deref())
                    .unwrap_or("?"),
                ports = prior.ports.len(),
                steer_rules = prior.steer_rules.len(),
                "vpp-offload state file is from an earlier boot; everything it records \
                 was released by the reboot, so it is discarded and resources are \
                 acquired fresh"
            );
            ResourceState::remove(&paths.state_dir)?;
            None
        }
        other => other,
    };
    let mut state = match loaded {
        Some(mut state) => {
            resume_from = verify_adoptable(paths, &state, ports)?;
            state.check_restart_only(restart_only)?;
            // Verified live, so these are this boot's resources. Stamped
            // for records written before the field existed; a later save
            // persists it.
            if state.boot_id.is_none() {
                state.boot_id = paths.boot_id.clone();
            }

            // Sizing identity. Checked alongside the pool identity below
            // and for the same reason: both describe memory a running
            // VPP committed to at start, and neither can be renegotiated
            // by adopting it. See `ResourceState::expected_routes`.
            //
            // A recorded `0` is refused too, rather than read as "no
            // constraint". It means the sizing this VPP started under is
            // UNKNOWN, and nothing can recover it — VPP does not report
            // the figure back, so stamping the current config's number
            // onto the record would be an observation we fabricated.
            // That is the same call made for the process identity: a pid
            // without its boot_id is refused rather than guessed. The
            // configured value cannot itself be `0` (config parse
            // requires >= 1, absence defaults to
            // `DEFAULT_EXPECTED_ROUTES`), so the sentinel is unambiguous.
            if state.expected_routes != expected_routes {
                return Err(if state.expected_routes == 0 {
                    format!(
                        "state records no `expected-routes`, so the sizing the running VPP \
                         started under cannot be established; adopting it under this run's \
                         {expected_routes} would apply a route ceiling its main heap and \
                         stats segment may not hold — run `packetframe detach --all` and \
                         start fresh"
                    )
                } else {
                    format!(
                        "state was sized for expected-routes {} but this run is configured \
                         for {expected_routes}; VPP fixes its main heap and stats segment at \
                         start, so adopting it under the new figure would let the route \
                         ledger fill past what the running instance holds — run \
                         `packetframe detach --all` and start fresh to apply the new sizing",
                        state.expected_routes
                    )
                });
            }
            // The pool identity check comes BEFORE any reservation
            // touch. Raising the currently-configured pool while the
            // state owns a reservation in a DIFFERENT one would create
            // pages nothing records — and release's own mismatch guard
            // would then refuse the teardown of either.
            if state.hugepage_pages > 0 && state.hugepage_pool_bytes != paths.hugepage_bytes {
                return Err(format!(
                    "state records a {}-byte-page hugepage pool but this run is configured \
                     for a {}-byte one; refusing to reserve into the wrong pool — run \
                     `packetframe detach --all` under the OLD configuration first",
                    state.hugepage_pool_bytes, paths.hugepage_bytes
                ));
            }
            // Re-verified, not trusted: `dpdk.service` resets
            // reservations (observed live on the fleet), so the pool
            // the state file remembers may hold nothing by now — and
            // adopting without it lets a replacement VPP spawn straight
            // into an allocation failure loop. `reserve_hugepages_in`
            // is a no-op when the pool still suffices.
            let nr_path = paths.hugepage_pool.join("nr_hugepages");
            let live: u32 = std::fs::read_to_string(&nr_path)
                .map_err(|e| format!("read {}: {e}", nr_path.display()))?
                .trim()
                .parse()
                .unwrap_or(0);
            reserve_hugepages_in(&paths.hugepage_pool, pages)
                .map_err(|e| format!("re-reserving hugepages on adoption: {e}"))?;
            if state.hugepage_pages == 0 && live < pages {
                // The original attach found a sufficient reservation
                // and owned nothing; it has since shrunk and WE just
                // raised it — ownership starts now, from the live
                // prior, durable before anything relies on it.
                state.hugepage_pool_bytes = paths.hugepage_bytes;
                state.hugepage_pages = pages;
                state.hugepage_prior_pages = live;
                state.save(&paths.state_dir)?;
            }
            if resume_from == ports.len() {
                return Ok((state, Acquired::Adopted));
            }
            // Resuming an interrupted acquisition. No sizing assignment
            // here on purpose: the check above leaves
            // `state.expected_routes == expected_routes` on every path
            // that reaches this line, so writing it would be a no-op
            // that reads like a migration.
            state
        }
        None => {
            let mut state = ResourceState::empty();
            state.expected_routes = expected_routes;
            state.restart_only = Some(restart_only.clone());
            state.boot_id = paths.boot_id.clone();
            // Hugepages first. Record the PRIOR count before touching
            // the pool: release restores this value, because zeroing
            // is only correct when the reservation was created from
            // nothing.
            let nr_path = paths.hugepage_pool.join("nr_hugepages");
            let prior: u32 = std::fs::read_to_string(&nr_path)
                .map_err(|e| format!("read {}: {e}", nr_path.display()))?
                .trim()
                .parse()
                .unwrap_or(0);
            reserve_hugepages_in(&paths.hugepage_pool, pages)?;
            if prior < pages {
                state.hugepage_pool_bytes = paths.hugepage_bytes;
                state.hugepage_pages = pages;
                state.hugepage_prior_pages = prior;
            } // else: pre-existing reservation suffices; we own nothing.
            state
        }
    };

    // Every save failure from here rolls back. A `?` instead would
    // return with resources acquired but UNRECORDED — the one
    // combination the state file exists to make impossible, since a
    // later `detach --all` can only release what the file describes.
    let save_or_rollback = |state: &ResourceState, what: &str| -> Result<(), String> {
        let Err(e) = state.save(&paths.state_dir) else {
            return Ok(());
        };
        Err(match release(paths, state.clone()) {
            Ok(()) => format!("could not record {what} ({e}); everything acquired was rolled back"),
            Err(re) => format!(
                "could not record {what} ({e}); ROLLBACK ALSO FAILED ({re}) — \
                     resources are held but NOT durably recorded; do not restart the \
                     daemon before releasing them manually"
            ),
        })
    };
    save_or_rollback(&state, "the hugepage reservation")?;

    for (iface, cores) in &ports[resume_from..] {
        // The two steps are separated because their failure cleanups
        // differ — and because `ensure_vf_in` can fail AFTER creating
        // the VF (the `virtfn0` readlink). The failed port is not yet
        // in `state`, so the shared rollback below cannot see it; it
        // has to be unwound here, or "rolled back" is a false report
        // and the box keeps a VF nothing tracks.
        let unwind = |port_cleanup: Result<(), String>, e: String| -> String {
            let mut msg = match release(paths, state.clone()) {
                Ok(()) => format!("acquiring {iface}: {e} (partial acquisition rolled back)"),
                Err(re) => format!(
                    "acquiring {iface}: {e}; ROLLBACK ALSO FAILED ({re}) — resources \
                     remain held and recorded, run `packetframe detach --all`"
                ),
            };
            if let Err(ce) = port_cleanup {
                msg.push_str(&format!(
                    "; ALSO: the failed port's own VF could not be released ({ce})"
                ));
            }
            msg
        };

        // Whether the cleanup may remove this port's VF is decided by
        // what was OBSERVED before we touched anything. `ensure_vf_in`
        // refuses a multi-VF port without mutating it, and adopts a
        // pre-existing single VF — in both cases a cleanup that writes
        // `numvfs = 0` would destroy VFs this call never created (in
        // the multi-VF case, every operator-managed VF on the PF). The
        // first version of this cleanup did exactly that. Only a
        // positively-observed `0 → 1` transition is ours to undo; an
        // unreadable count is treated as not-ours, which at worst
        // re-leaks what the failure already leaked.
        let pre_numvfs: u32 = std::fs::read_to_string(
            paths
                .sysfs_net
                .join(iface)
                .join("device")
                .join("sriov_numvfs"),
        )
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(u32::MAX);
        // A VF just created has had the kernel driver (it probes at
        // creation), so it is taken off it, when its address is known, and
        // left `vf_settle` before the removal, as `release` does.
        let cleanup_ours = |paths: &SysPaths, vf_pci: Option<&str>| -> Result<(), String> {
            if pre_numvfs != 0 {
                return Ok(()); // existed before us; not ours to delete
            }
            if let Some(pci) = vf_pci {
                quiesce_vf_for_removal_in(
                    &paths.pci_devices,
                    &paths.pci_drivers,
                    pci,
                    KERNEL_VF_DRIVER,
                )?;
            }
            std::thread::sleep(paths.vf_settle);
            release_vf_in(&paths.sysfs_net, iface)
        };

        let vf_pci = match ensure_vf_in(&paths.sysfs_net, iface) {
            Ok(p) => p,
            Err(e) => {
                // The VF may exist even though ensure failed (created,
                // then the virtfn0 readlink raced or failed) — but only
                // if WE created it just now.
                let cleanup = cleanup_ours(paths, None);
                return Err(unwind(cleanup, e));
            }
        };
        if let Err(e) = bind_vfio_in(
            &paths.pci_devices,
            &paths.pci_drivers,
            &vf_pci,
            KERNEL_VF_DRIVER,
        ) {
            // bind_vfio_in restores the kernel driver on its own
            // failure; the VF is ours to remove only if we created it.
            let cleanup = cleanup_ours(paths, Some(&vf_pci));
            return Err(unwind(cleanup, e));
        }
        state.ports.push(PortState {
            iface: iface.clone(),
            vf_pci,
            cores: *cores,
            sw_if_index: None,
        });
        // Saved per port, not once at the end: a crash between ports
        // must leave a file describing exactly what a later
        // `detach --all` has to release.
        save_or_rollback(&state, &format!("port {iface}"))?;
    }

    Ok((
        state,
        if resume_from > 0 {
            Acquired::Resumed
        } else {
            Acquired::Fresh
        },
    ))
}

/// Release everything `state` records, in reverse acquisition order.
///
/// Continues past individual failures — a port that refuses to unbind
/// must not strand the ports after it — and at the end either removes
/// the state file (everything released) or saves the remainder and
/// reports what is still held. The file tracks reality in both
/// directions: it must not claim resources that are gone, and must not
/// forget resources that are not.
pub fn release(paths: &SysPaths, state: ResourceState) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();
    let mut remaining = state.clone();

    // Every VF comes off its driver first, then one settle, then the
    // removals: no VF is removed within `vf_settle` of last having a
    // driver ([`VF_REMOVAL_SETTLE`] for why; a rebind to the kernel driver
    // right before the removal panicked the kernel).
    let mut quiesced: Vec<(&PortState, bool)> = Vec::new();
    for port in state.ports.iter().rev() {
        // A recorded VF whose PCI device no longer exists is already
        // released — PF reprovisioning (udapi cycles do this) and
        // external resets both remove it out from under the record.
        // Trying to unbind it anyway fails on the missing sysfs node,
        // and that failure used to retain the port in state FOREVER:
        // hugepages never released, every later `detach --all`
        // refailing on a device that cannot come back. Gone is
        // released; only the numvfs write below still applies.
        let vf_present = paths.pci_devices.join(&port.vf_pci).exists();
        if !vf_present {
            quiesced.push((port, false));
            continue;
        }
        match quiesce_vf_for_removal_in(
            &paths.pci_devices,
            &paths.pci_drivers,
            &port.vf_pci,
            KERNEL_VF_DRIVER,
        ) {
            Ok(()) => quiesced.push((port, true)),
            Err(e) => errors.push(format!("{}: {e}", port.iface)),
        }
    }
    if quiesced.iter().any(|(_, present)| *present) {
        std::thread::sleep(paths.vf_settle);
    }
    for (port, present) in quiesced {
        match release_vf_in(&paths.sysfs_net, &port.iface) {
            Ok(()) => remaining.ports.retain(|p| p.iface != port.iface),
            Err(e) => {
                // Still recorded, so the next `detach --all` retries it;
                // back on the kernel driver meanwhile, where it sat
                // before this order existed, rather than driverless.
                let restored = if present {
                    unbind_vfio_in(
                        &paths.pci_devices,
                        &paths.pci_drivers,
                        &port.vf_pci,
                        KERNEL_VF_DRIVER,
                    )
                    .err()
                    .map(|re| format!(" (and returning it to {KERNEL_VF_DRIVER} failed: {re})"))
                    .unwrap_or_default()
                } else {
                    String::new()
                };
                errors.push(format!("{}: {e}{restored}", port.iface));
            }
        }
    }

    // Hugepages last, and only the reservation this state owns — in
    // the pool the STATE names, not whichever pool this invocation was
    // pointed at. A daemon restarted with different pool config (the
    // 2 MiB fallback, a changed default) would otherwise leak the real
    // reservation while shrinking an unrelated pool to the recorded
    // prior count. `hugepage_pool_bytes` was recorded for exactly this
    // check and nothing consulted it.
    if remaining.ports.is_empty() && state.hugepage_pages > 0 {
        if state.hugepage_pool_bytes != paths.hugepage_bytes {
            errors.push(format!(
                "state records a {}-byte-page pool but release was pointed at a {}-byte \
                 one; refusing to touch the wrong pool — re-run detach with the original \
                 hugepage configuration",
                state.hugepage_pool_bytes, paths.hugepage_bytes
            ));
        } else {
            // Stale EAL/VPP mappings pin pages; releasing the pool
            // around them reports success while leaving the next VPP
            // start to fail on memory nothing actually freed.
            let swept = sweep_stale_hugepage_maps(&paths.hugetlbfs);
            if swept > 0 {
                // Informational, carried in the state of the world
                // rather than a log this module does not own.
            }
            let nr = paths.hugepage_pool.join("nr_hugepages");
            match std::fs::write(&nr, state.hugepage_prior_pages.to_string()) {
                Ok(()) => {
                    remaining.hugepage_pool_bytes = 0;
                    remaining.hugepage_pages = 0;
                    remaining.hugepage_prior_pages = 0;
                }
                Err(e) => errors.push(format!("restore {}: {e}", nr.display())),
            }
        }
    }

    // The sampler's tmpfs, if it is PacketFrame's. VPP is gone by now
    // (every caller releases after the kill, or before any spawn), and a
    // reader still mapping an epoch keeps only that memory, not the
    // mount. Not one of `errors`, which keep the VF and hugepage record:
    // its own record file stays when this fails, and `detach --all`
    // processes it even once the state file is gone.
    if let Err(e) = crate::sampler::release_recorded(&paths.sampler_dir, &paths.state_dir) {
        tracing::warn!(error = %e, "the VPP sampler's tmpfs was not released; `packetframe detach --all` retries it");
    }

    if errors.is_empty() {
        ResourceState::remove(&paths.state_dir)?;
        // The ledger describes a VPP that is gone with its resources.
        // It could never match another process anyway (identity and
        // token both bind it), so this is hygiene, not safety — and a
        // failure here does not un-release anything.
        if let Err(e) = crate::ledger_record::LedgerRecord::remove(&paths.state_dir) {
            tracing::warn!(error = %e, "could not remove a stale preserved route ledger");
        }
        Ok(())
    } else {
        // Keep the file accurate about what is STILL held. A save
        // failure here compounds the problem and is appended rather
        // than allowed to mask the release errors.
        if let Err(e) = remaining.save(&paths.state_dir) {
            errors.push(format!("saving remaining state: {e}"));
        }
        Err(format!(
            "release incomplete, resources still held: {}",
            errors.join("; ")
        ))
    }
}

/// Adoption checks. Returns how many leading configured ports the
/// record covers: equal to `ports.len()` for a complete record, fewer
/// for one interrupted mid-acquisition — the caller resumes from
/// there. Anything that is not a clean (iface, cores)-tuple prefix is
/// refused: reordered, renamed, resized or EXTRA recorded ports all
/// mean the config changed, and that requires a detach under the old
/// config, not a guess.
fn verify_adoptable(
    paths: &SysPaths,
    state: &ResourceState,
    ports: &[(String, u16)],
) -> Result<usize, String> {
    // The FULL (iface, cores) tuple, not just the name. `cores` is the
    // persisted value the adopted configuration is reconstructed from
    // (rx queues, worker placement), so accepting a name-only match
    // would let a config edit silently keep the OLD sizing on the next
    // restart — and the plan is explicit that port/cores changes are
    // restart-only, meaning a full detach, not a drifted adoption.
    let recorded: Vec<(&str, u16)> = state
        .ports
        .iter()
        .map(|p| (p.iface.as_str(), p.cores))
        .collect();
    let configured: Vec<(&str, u16)> = ports.iter().map(|(i, c)| (i.as_str(), *c)).collect();
    let is_prefix =
        recorded.len() <= configured.len() && recorded[..] == configured[..recorded.len()];
    if !is_prefix {
        return Err(format!(
            "state file records ports {recorded:?} but the config says {configured:?}; \
             port membership and core counts cannot change across an adoption — run \
             `packetframe detach --all` under the OLD config first"
        ));
    }
    for port in &state.ports {
        verify_port_in(&paths.sysfs_net, &paths.pci_devices, port).map_err(|e| {
            format!(
                "recorded port {} does not match reality: {e}; adopting the rest anyway \
                 would leave it untracked — run `packetframe detach --all`",
                port.iface
            )
        })?;
    }
    Ok(state.ports.len())
}

/// The [`IdentityStore`] over the real state file.
///
/// Holds the current [`ResourceState`] and persists on every recorded
/// observation. Each method writes through immediately — an identity
/// that exists only in memory is exactly as good as no identity the
/// moment the daemon dies, and the daemon dying is the scenario the
/// whole record exists for.
pub struct FileStore {
    state: ResourceState,
    state_dir: PathBuf,
}

impl FileStore {
    /// Wrap the state `acquire` produced. The store owns it from here;
    /// release goes through [`ResourceOwner`], which shares this record
    /// rather than taking it back.
    pub fn new(state: ResourceState, state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state,
            state_dir: state_dir.into(),
        }
    }

    pub fn state(&self) -> &ResourceState {
        &self.state
    }

    /// Adopt what the file now says, without writing.
    ///
    /// For [`ResourceOwner::release`], which changes the file
    /// underneath this record: a release that partially fails rewrites
    /// it with only what is still held, and an in-memory copy that kept
    /// the pre-release ports would resurrect them on the next save.
    pub fn replace_state(&mut self, state: ResourceState) {
        self.state = state;
    }
}

impl IdentityStore for FileStore {
    fn process_changed(&mut self, identity: Option<ProcessIdentity>) -> Result<(), String> {
        match identity {
            Some(id) => {
                self.state.vpp_pid = Some(id.pid);
                self.state.vpp_start_ticks = Some(id.start_ticks);
                self.state.vpp_boot_id = id.boot_id;
            }
            None => {
                self.state.vpp_pid = None;
                self.state.vpp_start_ticks = None;
                self.state.vpp_boot_id = None;
                // Interface indices are per-VPP-instance, and the
                // instance is confirmed gone. Leaving them recorded
                // would hand the next daemon indices no live dump can
                // contain: its fresh VPP would be refused as
                // `StaleIndex` — correctly — and recovery would wedge.
                // The engine clears its in-memory copy on process death
                // for the same reason; the file must agree with it.
                for port in &mut self.state.ports {
                    port.sw_if_index = None;
                }
            }
        }
        self.state.save(&self.state_dir)
    }

    fn interfaces_attached(&mut self, indices: &[(String, u32)]) -> Result<(), String> {
        for (iface, idx) in indices {
            let Some(port) = self.state.ports.iter_mut().find(|p| &p.iface == iface) else {
                // Attach reported an interface for a port acquisition
                // never recorded. Refusing keeps the file trustworthy;
                // recording it would invent a resource nothing holds.
                return Err(format!(
                    "attach reported sw_if_index {idx} for `{iface}`, which is not an \
                     acquired port — refusing to record an interface on a port we do \
                     not hold"
                ));
            };
            port.sw_if_index = Some(*idx);
        }
        self.state.save(&self.state_dir)
    }

    fn steering_changed(
        &mut self,
        rules: &[(String, u32)],
        plans: &[(String, u32, crate::steer::RuleSet)],
    ) -> Result<(), String> {
        // Grouped by interface for the file's shape, and REPLACED rather
        // than merged: the argument is the complete ledger, so an
        // interface that no longer appears has no rules left. Merging
        // would make `steer off` on one port unrecordable.
        //
        // Deliberately NOT validated against `self.ports` the way
        // `interfaces_attached` validates its interface. That check
        // exists to stop attach inventing a resource nothing holds; here
        // the rule is already in the NIC, and refusing to write it down
        // because the port record looks wrong would leave the one thing
        // a later `detach --all` needs unrecorded.
        self.state.steer_rules = crate::resources::group_steer_rules(rules);
        // Replaced for the same reason and written in the same call: the
        // plan is how the rules above come back out, and a file holding
        // one without the other is a teardown that cannot finish. An
        // empty `plans` overwrites a previous one deliberately — it means
        // no install in this process has succeeded, so nothing on record
        // describes what is in the NIC now.
        self.state.steer_plans = plans.to_vec();
        self.state.save(&self.state_dir)
    }

    /// Bind the ledger to the process this record names and leave it for
    /// the next daemon: token into the state file first, then the record
    /// carrying the same token.
    ///
    /// In that order because a crash between the two must leave nothing
    /// usable — a token with no record is inert, while a record whose
    /// token never reached the state file would be refused anyway. The
    /// identity is the record's own (`vpp_pid`, `vpp_start_ticks`,
    /// `vpp_boot_id`): refused when any leg is missing, because a record
    /// that cannot say which VPP it describes describes none. The
    /// interfaces must be the ones recorded here too, since those are what
    /// the next daemon attaches onto.
    fn preserve_ledger(&mut self, body: crate::ledger_record::LedgerBody) -> Result<(), String> {
        let (Some(pid), Some(start_ticks), Some(boot_id)) = (
            self.state.vpp_pid,
            self.state.vpp_start_ticks,
            self.state.vpp_boot_id.clone(),
        ) else {
            return Err(
                "the state file records no complete process identity to tie the ledger to".into(),
            );
        };
        let recorded: Vec<(String, u32)> = self
            .state
            .ports
            .iter()
            .filter_map(|p| p.sw_if_index.map(|i| (p.iface.clone(), i)))
            .collect();
        let (mut mine, mut theirs) = (body.interfaces.clone(), recorded);
        mine.sort();
        theirs.sort();
        if mine != theirs {
            return Err(format!(
                "the ledger was installed against {mine:?} but the state file records {theirs:?}"
            ));
        }
        let token = crate::ledger_record::fresh_token();
        self.state.ledger_token = Some(token);
        self.state.save(&self.state_dir)?;
        crate::ledger_record::LedgerRecord {
            pid,
            start_ticks,
            boot_id,
            token,
            body,
        }
        .write(&self.state_dir)
    }
}

/// The single owner of everything attach acquired: the state file and
/// the sysfs paths needed to hand the resources back.
///
/// Exists because the runtime needs two seams —
/// [`IdentityStore`] and [`ResourceRelease`] — over **one** record. The
/// obvious alternative, giving the releaser its own clone of the
/// [`ResourceState`], has a specific failure: `release` removes the
/// state file on success, and the supervision loop keeps ticking
/// afterwards (it runs until the machine settles in `Stopped`). A
/// `process_changed(None)` arriving in that window would save the
/// releaser-unaware clone straight back to disk, re-creating a file that
/// claims VFs which are already unbound — and the next daemon start
/// would then refuse to attach, or try to adopt them.
///
/// Share it with `Rc<RefCell<_>>`; the runtime is single-threaded by
/// construction (see the module docs on `!Send`), so there is no lock to
/// contend and no ordering to reason about.
pub struct ResourceOwner {
    store: FileStore,
    paths: SysPaths,
    /// Set once `release` has confirmed everything gone. A second call
    /// then answers `Ok` from this rather than re-running a teardown
    /// against an emptied record — `release` on an empty state would
    /// find no ports, skip the hugepage branch, and try to remove a
    /// state file that is already gone.
    released: bool,
}

impl ResourceOwner {
    pub fn new(state: ResourceState, paths: SysPaths) -> Self {
        let store = FileStore::new(state, paths.state_dir.clone());
        Self {
            store,
            paths,
            released: false,
        }
    }
}

impl IdentityStore for ResourceOwner {
    fn process_changed(&mut self, identity: Option<ProcessIdentity>) -> Result<(), String> {
        if self.released {
            // The resources are gone and the file with them. Recording
            // an identity now would re-create a state file describing
            // VFs nothing holds — see the type docs. The process fact
            // itself is still true, and still surfaces: the runtime
            // reports store failures rather than swallowing them.
            return Err(
                "resources were already released; refusing to re-create the state file".into(),
            );
        }
        self.store.process_changed(identity)
    }

    fn interfaces_attached(&mut self, indices: &[(String, u32)]) -> Result<(), String> {
        if self.released {
            return Err(
                "resources were already released; refusing to re-create the state file".into(),
            );
        }
        self.store.interfaces_attached(indices)
    }

    fn steering_changed(
        &mut self,
        rules: &[(String, u32)],
        plans: &[(String, u32, crate::steer::RuleSet)],
    ) -> Result<(), String> {
        if self.released {
            // Release only happens after a teardown reported clean,
            // which requires an `Unsteer` that confirmed the rules gone
            // — so the only steering change that can arrive here is one
            // recording an empty set, and the file it would re-create
            // describes VFs nothing holds. Refusing is right; a
            // NON-empty set arriving here would mean the release rules
            // were violated upstream, and that is worth the loud store
            // error rather than a silent write.
            return Err(
                "resources were already released; refusing to re-create the state file".into(),
            );
        }
        self.store.steering_changed(rules, plans)
    }

    fn preserve_ledger(&mut self, body: crate::ledger_record::LedgerBody) -> Result<(), String> {
        if self.released {
            // Nothing is held, so there is no VPP for a ledger to describe.
            return Err(
                "resources were already released; refusing to re-create the state file".into(),
            );
        }
        self.store.preserve_ledger(body)
    }
}

impl ResourceRelease for ResourceOwner {
    fn release(&mut self) -> Result<(), String> {
        if self.released {
            return Ok(());
        }
        // `release` consumes a copy of the state and, on PARTIAL
        // failure, writes back what is still held. The store's own copy
        // therefore goes stale in exactly the case that matters: a later
        // `process_changed` would save the pre-release record and
        // resurrect ports the teardown did free. So re-read the file the
        // release just wrote — that file IS the record of what remains,
        // and re-deriving the subtraction here would be a second
        // implementation of it.
        let outcome = release(&self.paths, self.store.state().clone());
        match ResourceState::load(&self.paths.state_dir) {
            // Released cleanly: the file is gone and so is the record.
            Ok(None) => self.store.replace_state(ResourceState::empty()),
            Ok(Some(remaining)) => self.store.replace_state(remaining),
            // The file cannot be read back. The in-memory copy is now of
            // unknown accuracy, so it must not be written again; treat
            // that as released-for-writing purposes regardless of the
            // release outcome below, which still reports the truth.
            Err(_) => self.released = true,
        }
        outcome?;
        self.released = true;
        Ok(())
    }
}

/// Shared handle: the same owner behind both runtime seams.
///
/// `Rc<RefCell<ResourceOwner>>` cannot implement the traits directly
/// (the borrow has to happen per call), so this thin wrapper does, and
/// two clones of it go into [`crate::runtime::Runtime::new`].
#[derive(Clone)]
pub struct SharedOwner(std::rc::Rc<std::cell::RefCell<ResourceOwner>>);

impl SharedOwner {
    pub fn new(owner: ResourceOwner) -> Self {
        Self(std::rc::Rc::new(std::cell::RefCell::new(owner)))
    }
}

impl IdentityStore for SharedOwner {
    fn process_changed(&mut self, identity: Option<ProcessIdentity>) -> Result<(), String> {
        self.0.borrow_mut().process_changed(identity)
    }
    fn interfaces_attached(&mut self, indices: &[(String, u32)]) -> Result<(), String> {
        self.0.borrow_mut().interfaces_attached(indices)
    }
    fn steering_changed(
        &mut self,
        rules: &[(String, u32)],
        plans: &[(String, u32, crate::steer::RuleSet)],
    ) -> Result<(), String> {
        self.0.borrow_mut().steering_changed(rules, plans)
    }
    fn preserve_ledger(&mut self, body: crate::ledger_record::LedgerBody) -> Result<(), String> {
        self.0.borrow_mut().preserve_ledger(body)
    }
}

impl ResourceRelease for SharedOwner {
    fn release(&mut self) -> Result<(), String> {
        self.0.borrow_mut().release()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Minimal sysfs fixture: one netdev per port, PCI device dirs,
    /// driver dirs whose bind/unbind are plain files, and a hugepage
    /// pool. Same conventions as the resources.rs tests.
    struct Fixture {
        base: PathBuf,
        paths: SysPaths,
    }

    impl Fixture {
        fn new(tag: &str, ports: &[(&str, &str)]) -> Self {
            let mut base = std::env::temp_dir();
            base.push(format!(
                "pf-acq-{tag}-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos()
            ));
            let net = base.join("net");
            let devices = base.join("devices");
            let drivers = base.join("drivers");
            let pool = base.join("hugepages-524288kB");
            for d in ["vfio-pci", KERNEL_VF_DRIVER] {
                fs::create_dir_all(drivers.join(d)).unwrap();
            }
            fs::create_dir_all(&pool).unwrap();
            fs::write(pool.join("nr_hugepages"), "0").unwrap();
            for (iface, pci) in ports {
                let dev = net.join(iface).join("device");
                fs::create_dir_all(&dev).unwrap();
                fs::write(dev.join("sriov_numvfs"), "0").unwrap();
                let pci_dev = devices.join(pci);
                fs::create_dir_all(&pci_dev).unwrap();
                // ensure_vf reads the virtfn0 symlink after writing
                // numvfs; the fixture pre-plants it (sysfs would).
                #[cfg(unix)]
                std::os::unix::fs::symlink(&pci_dev, dev.join("virtfn0")).unwrap();
            }
            let hugetlbfs = base.join("dev-hugepages");
            fs::create_dir_all(&hugetlbfs).unwrap();
            // Pinned, not left to the umask: the preserved ledger's reader
            // refuses a state-dir under an ancestor group or others can
            // write.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let paths = SysPaths {
                sysfs_net: net,
                vlan_config: base.join("proc-net-vlan-config"),
                pci_devices: devices,
                pci_drivers: drivers,
                hugepage_pool: pool,
                hugepage_bytes: 512 << 20,
                hugetlbfs,
                state_dir: base.join("state"),
                boot_id: Some(BOOT.into()),
                sampler_dir: base.join("sampler"),
                vf_settle: std::time::Duration::ZERO,
            };
            Self { base, paths }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn two_ports() -> Vec<(String, u16)> {
        vec![("eth2".into(), 1), ("eth3".into(), 1)]
    }

    /// The `expected-routes` these fixtures acquire under. Only its
    /// stability matters to most of them; the tests that care about the
    /// sizing-identity check pass their own.
    const ROUTES: u64 = 1_600_000;

    /// The boot these fixtures run in.
    const BOOT: &str = "boot-now";

    /// The D5a reboot, as a unit: a record from an earlier boot names
    /// VFs that no longer exist. It is discarded and acquisition starts
    /// fresh — not refused as a mismatch, which is what every reboot of
    /// a box with vpp-offload configured did.
    #[test]
    fn a_record_from_an_earlier_boot_is_discarded_not_refused() {
        let f = Fixture::new(
            "reboot",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let mut stale = ResourceState::empty();
        stale.expected_routes = ROUTES;
        stale.boot_id = Some("boot-before".into());
        stale.ports = vec![crate::resources::PortState {
            iface: "eth2".into(),
            cores: 1,
            vf_pci: "0002:04:00.1".into(),
            sw_if_index: Some(1),
        }];
        stale.steer_rules = vec![("eth2".into(), vec![3, 4])];
        stale.save(&f.paths.state_dir).unwrap();

        let (state, how) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Fresh);
        assert_eq!(
            state.boot_id.as_deref(),
            Some(BOOT),
            "stamped with this boot"
        );
        assert_eq!(state.ports.len(), 2);
        assert!(state.steer_rules.is_empty(), "no rules survive a reboot");
        assert!(state.vpp_pid.is_none());
    }

    /// A file from before the `boot_id` field falls back to the VPP's
    /// recorded boot — present whenever a VPP was running at shutdown.
    #[test]
    fn an_older_record_falls_back_to_the_vpp_boot_id() {
        let mut s = ResourceState::empty();
        s.vpp_boot_id = Some("boot-before".into());
        assert!(recorded_on_an_earlier_boot(&s, Some(BOOT)));
        s.vpp_boot_id = Some(BOOT.into());
        assert!(!recorded_on_an_earlier_boot(&s, Some(BOOT)));
    }

    /// Only a positive mismatch discards. Unknown on either side keeps
    /// the adoption checks, which refuse rather than guess.
    #[test]
    fn an_unknown_boot_is_not_an_earlier_one() {
        let mut s = ResourceState::empty();
        assert!(
            !recorded_on_an_earlier_boot(&s, Some(BOOT)),
            "record unknown"
        );
        s.boot_id = Some("boot-before".into());
        assert!(!recorded_on_an_earlier_boot(&s, None), "current unknown");

        // And end to end: an unknown-boot record over missing VFs is
        // still the refusal it always was.
        let f = Fixture::new("unknownboot", &[("eth2", "0002:07:00.0")]);
        let mut stale = ResourceState::empty();
        stale.expected_routes = ROUTES;
        stale.ports = vec![crate::resources::PortState {
            iface: "eth2".into(),
            cores: 1,
            vf_pci: "0002:04:00.1".into(),
            sw_if_index: None,
        }];
        stale.save(&f.paths.state_dir).unwrap();
        let err = acquire(
            &f.paths,
            &[("eth2".into(), 1)],
            8,
            ROUTES,
            &RestartOnly::new(),
        )
        .unwrap_err();
        assert!(err.contains("does not match reality"), "{err}");
    }

    /// The fixture's `bind` files are plain files; a real kernel responds
    /// to the bind write by creating the `driver` symlink that
    /// `verify_port_in` checks. Play the kernel's part so a second
    /// `acquire` can reach the adoption path.
    fn plant_vfio_links(f: &Fixture, pcis: &[&str]) {
        #[cfg(unix)]
        for pci in pcis {
            std::os::unix::fs::symlink(
                f.paths.pci_drivers.join("vfio-pci"),
                f.paths.pci_devices.join(pci).join("driver"),
            )
            .unwrap();
        }
        #[cfg(not(unix))]
        let _ = (f, pcis);
    }

    #[test]
    fn fresh_acquisition_records_everything_it_holds() {
        let f = Fixture::new(
            "fresh",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, how) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Fresh);
        assert_eq!(state.hugepage_pages, 8);
        assert_eq!(state.hugepage_prior_pages, 0);
        assert_eq!(state.ports.len(), 2);
        assert_eq!(state.ports[0].vf_pci, "0002:07:00.0");
        assert!(state.ports.iter().all(|p| p.sw_if_index.is_none()));
        // And the file on disk says the same — not a stale draft.
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(on_disk, state);
    }

    /// A failure at the second port must leave the box as acquire
    /// found it: first port's VF gone, vfio unbound, hugepages
    /// restored, no state file claiming otherwise.
    #[test]
    fn a_mid_sequence_failure_rolls_back_what_was_acquired() {
        // eth3 has no PCI fixture → ensure_vf's virtfn0 readlink fails.
        let f = Fixture::new("rollback", &[("eth2", "0002:07:00.0")]);
        let dev = f.paths.sysfs_net.join("eth3").join("device");
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("sriov_numvfs"), "0").unwrap(); // no virtfn0

        let err = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("eth3"), "{err}");
        assert!(err.contains("rolled back"), "{err}");

        // eth2's VF released...
        assert_eq!(
            fs::read_to_string(f.paths.sysfs_net.join("eth2/device/sriov_numvfs")).unwrap(),
            "0"
        );
        // ...and the FAILED port's own VF too. ensure_vf created it
        // (numvfs 0→1) before the virtfn0 readlink failed, and the
        // first version of this test never looked: the port was not in
        // `state`, the shared rollback could not see it, and "rolled
        // back" was a false report over a leaked VF.
        assert_eq!(
            fs::read_to_string(f.paths.sysfs_net.join("eth3/device/sriov_numvfs")).unwrap(),
            "0",
            "the failed port's VF must not survive the rollback"
        );
        // ...hugepages restored to the prior count...
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "0"
        );
        // ...and no state file survives to claim anything is held.
        assert!(ResourceState::load(&f.paths.state_dir).unwrap().is_none());
    }

    /// Acquire again over a live state file = adoption, verified
    /// against sysfs rather than trusted.
    #[test]
    fn a_second_acquire_adopts_and_verifies() {
        let f = Fixture::new(
            "adopt",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (first, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        plant_vfio_links(&f, &["0002:07:00.0", "0002:07:00.1"]);
        let (second, how) =
            acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Adopted);
        assert_eq!(second, first);

        // A config whose port set changed must be refused, not merged.
        let err = acquire(
            &f.paths,
            &[("eth2".into(), 1)],
            8,
            ROUTES,
            &RestartOnly::new(),
        )
        .unwrap_err();
        assert!(err.contains("cannot change across an adoption"), "{err}");
    }

    /// Release restores the PRIOR hugepage count, not zero: an
    /// operator's pre-existing partial reservation is not ours to
    /// destroy.
    #[test]
    fn release_restores_the_prior_hugepage_count() {
        let f = Fixture::new(
            "prior",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        fs::write(f.paths.hugepage_pool.join("nr_hugepages"), "3").unwrap();
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(state.hugepage_prior_pages, 3);

        release(&f.paths, state).unwrap();
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "3",
            "the operator's 3 pages were there before us and must survive us"
        );
        assert!(ResourceState::load(&f.paths.state_dir).unwrap().is_none());
    }

    /// A pre-existing sufficient reservation is not owned, and release
    /// leaves it alone entirely.
    #[test]
    fn a_sufficient_preexisting_reservation_is_never_touched() {
        let f = Fixture::new(
            "preex",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        fs::write(f.paths.hugepage_pool.join("nr_hugepages"), "10").unwrap();
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(state.hugepage_pages, 0, "we own nothing");

        release(&f.paths, state).unwrap();
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "10"
        );
    }

    /// The FileStore persists every observation at the moment it is
    /// made — the file on disk, not the memory copy, is what a daemon
    /// crash leaves behind.
    #[test]
    fn the_file_store_writes_through_on_every_observation() {
        let f = Fixture::new(
            "store",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut store = FileStore::new(state, &f.paths.state_dir);

        store
            .process_changed(Some(ProcessIdentity {
                pid: 4242,
                start_ticks: 987,
                boot_id: Some("abcd".into()),
            }))
            .unwrap();
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(on_disk.vpp_pid, Some(4242));
        assert_eq!(on_disk.vpp_start_ticks, Some(987));
        assert_eq!(on_disk.vpp_boot_id.as_deref(), Some("abcd"));

        store
            .interfaces_attached(&[("eth2".into(), 1), ("eth3".into(), 2)])
            .unwrap();
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(on_disk.ports[0].sw_if_index, Some(1));
        assert_eq!(on_disk.ports[1].sw_if_index, Some(2));

        // An interface for a port we never acquired is refused —
        // recording it would invent a resource nothing holds.
        let err = store
            .interfaces_attached(&[("eth9".into(), 7)])
            .unwrap_err();
        assert!(err.contains("not an acquired port"), "{err}");

        store.process_changed(None).unwrap();
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(on_disk.vpp_pid, None);
        assert!(on_disk.vpp_boot_id.is_none());
        // Indices are per-VPP-instance and the instance is gone —
        // recorded indices no live dump can contain would wedge the
        // next daemon's recovery on `StaleIndex`. The engine clears its
        // in-memory copy on process death; the file must agree.
        assert_eq!(on_disk.ports[0].sw_if_index, None);
        assert_eq!(on_disk.ports[1].sw_if_index, None);
    }

    /// A save failure mid-acquire must roll back, not return with
    /// resources acquired and unrecorded — the one combination the
    /// state file exists to make impossible.
    #[test]
    fn an_unrecordable_acquisition_is_rolled_back() {
        let f = Fixture::new(
            "nosave",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        // Break SAVE specifically, in a way that also fails under the
        // qemu jobs (which run as root, so permission tricks pass
        // there): a DIRECTORY squatting on the temp-file path collides
        // with save's O_EXCL create, and the retry replaces only a stale
        // regular file — root or not. Load still sees no state file, so
        // the fresh path runs and only persistence breaks.
        fs::create_dir_all(f.paths.state_dir.join("vpp-offload.json.tmp")).unwrap();

        let err = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("could not record"), "{err}");
        assert!(err.contains("rolled back"), "{err}");
        // Nothing survives: the hugepage reservation is back to prior.
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "0"
        );
    }

    /// Adoption re-verifies the hugepage pool. dpdk.service resets
    /// reservations (observed live on the fleet); trusting the record
    /// would let a replacement VPP spawn straight into an allocation
    /// failure loop.
    #[test]
    fn adoption_re_reserves_a_reset_hugepage_pool() {
        let f = Fixture::new(
            "hpadopt",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (_state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        #[cfg(unix)]
        for pci in ["0002:07:00.0", "0002:07:00.1"] {
            std::os::unix::fs::symlink(
                f.paths.pci_drivers.join("vfio-pci"),
                f.paths.pci_devices.join(pci).join("driver"),
            )
            .unwrap();
        }
        // The reset nobody asked for.
        fs::write(f.paths.hugepage_pool.join("nr_hugepages"), "0").unwrap();

        let (_, how) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Adopted);
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "8",
            "the reservation must be re-established, not trusted from the record"
        );
    }

    /// A cores change across a restart is refused, not silently kept at
    /// the old sizing — port/cores changes are restart-only by plan,
    /// and restart-only means a full detach.
    #[test]
    fn adoption_refuses_a_cores_change() {
        let f = Fixture::new(
            "cores",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let _ = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let changed = vec![("eth2".to_string(), 1u16), ("eth3".to_string(), 4u16)];
        let err = acquire(&f.paths, &changed, 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("core counts"), "{err}");
    }

    /// A raised `expected-routes` is refused for the same reason a
    /// `cores` change is: VPP fixes its main heap and stats segment at
    /// start, so the adopted instance cannot hold the larger table the
    /// new figure would let the ledger install. Accepting it would
    /// reproduce gate 0b's mid-resync OOM abort through the adoption
    /// door.
    #[test]
    fn adoption_refuses_a_sizing_change() {
        let f = Fixture::new(
            "sizing",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) =
            acquire(&f.paths, &two_ports(), 8, 1_600_000, &RestartOnly::new()).unwrap();
        assert_eq!(state.expected_routes, 1_600_000, "sizing was not recorded");
        plant_vfio_links(&f, &["0002:07:00.0", "0002:07:00.1"]);

        let err = acquire(&f.paths, &two_ports(), 8, 2_000_000, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("expected-routes 1600000"), "{err}");
        assert!(err.contains("detach --all"), "{err}");

        // The unchanged figure still adopts.
        let (_, how) = acquire(&f.paths, &two_ports(), 8, 1_600_000, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Adopted);
    }

    /// A `vlans` edit is refused on adoption, naming the field. Adoption
    /// creates subifs a config adds and removes none it drops, so a VPP
    /// handed over by `detach --keep-vpp` would keep a dropped VLAN's
    /// subif taking steered ingress, unmanaged. The same holds for every
    /// field [`crate::VppOffloadConfig::restart_only`] records.
    #[test]
    fn adoption_refuses_a_restart_only_change() {
        let f = Fixture::new(
            "restart-only",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let cfg = crate::VppOffloadConfig {
            ports: vec![
                ("eth2".into(), 1, true, vec![88, 1337], None),
                ("eth3".into(), 1, true, vec![], None),
            ],
            ..Default::default()
        };
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &cfg.restart_only()).unwrap();
        assert_eq!(state.restart_only, Some(cfg.restart_only()), "not recorded");
        plant_vfio_links(&f, &["0002:07:00.0", "0002:07:00.1"]);

        let mut dropped = cfg.clone();
        dropped.ports[0].3 = vec![1337];
        let err = acquire(&f.paths, &two_ports(), 8, ROUTES, &dropped.restart_only()).unwrap_err();
        assert!(err.contains("`port`") && err.contains("88"), "{err}");
        assert!(err.contains("detach --all"), "{err}");

        // A steering lever is not restart-only: adoption applies it.
        let mut unsteered = cfg.clone();
        unsteered.ports[0].2 = false;
        let (_, how) =
            acquire(&f.paths, &two_ports(), 8, ROUTES, &unsteered.restart_only()).unwrap();
        assert_eq!(how, Acquired::Adopted);
    }

    /// A record written before the field existed does not say what the
    /// running VPP was attached under, so it is refused rather than
    /// assumed to match.
    #[test]
    fn an_unrecorded_attach_config_refuses_adoption() {
        let f = Fixture::new(
            "restart-only-old",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (mut state, _) =
            acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        plant_vfio_links(&f, &["0002:07:00.0", "0002:07:00.1"]);
        state.restart_only = None;
        state.save(&f.paths.state_dir).unwrap();
        let err = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("no attach-time config"), "{err}");
    }

    /// A record with no sizing is refused rather than adopted under the
    /// current figure. `0` means the heap and stats segment the running
    /// VPP started under are **unknown**, not unconstrained: VPP does not
    /// report the figure back, so writing this run's number onto the
    /// record would be an observation we invented, and the adoption it
    /// permitted could then fill the ledger past what that instance
    /// holds — gate 0b's OOM abort by a longer route. It cannot happen in
    /// practice (no released build wrote such a file), which is why the
    /// answer is a clean refusal naming `detach --all` rather than a
    /// migration path.
    #[test]
    fn an_unrecorded_sizing_refuses_adoption() {
        let f = Fixture::new(
            "sizing-old",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (mut state, _) =
            acquire(&f.paths, &two_ports(), 8, 1_600_000, &RestartOnly::new()).unwrap();
        plant_vfio_links(&f, &["0002:07:00.0", "0002:07:00.1"]);
        state.expected_routes = 0;
        state.save(&f.paths.state_dir).unwrap();

        // Refused under a raised figure AND under the one that actually
        // sized it — the point is that neither can be *established*, so
        // agreeing by luck must not be the difference.
        for routes in [2_000_000, 1_600_000] {
            let err = acquire(&f.paths, &two_ports(), 8, routes, &RestartOnly::new()).unwrap_err();
            assert!(err.contains("records no `expected-routes`"), "{err}");
            assert!(err.contains("detach --all"), "{err}");
        }
        // And the refusal is inert: the record still says what it said,
        // so `detach --all` can still release against it.
        let after = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(after.expected_routes, 0);
    }

    /// Release refuses to restore into a different pool than the state
    /// records — shrinking an unrelated pool while leaking the real
    /// reservation is worse than failing loudly.
    #[test]
    fn release_refuses_the_wrong_hugepage_pool() {
        let f = Fixture::new(
            "wrongpool",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut wrong = f.paths.clone();
        wrong.hugepage_bytes = 2 << 20; // detach pointed at the 2 MiB pool
        let err = release(&wrong, state).unwrap_err();
        assert!(err.contains("wrong pool"), "{err}");
        // The pool this invocation pointed at is untouched.
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "8"
        );
    }

    /// A recorded VF whose PCI device vanished (PF reprovisioning, an
    /// external reset) is already released. Failing on it forever used
    /// to strand the port in state and block the hugepage release —
    /// every later `detach --all` refailing on a device that cannot
    /// come back.
    #[test]
    fn release_treats_a_vanished_vf_as_already_released() {
        let f = Fixture::new(
            "gonevf",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        // eth3's VF disappears out from under the record.
        fs::remove_dir_all(f.paths.pci_devices.join("0002:07:00.1")).unwrap();

        release(&f.paths, state).unwrap();
        assert!(
            ResourceState::load(&f.paths.state_dir).unwrap().is_none(),
            "everything released, nothing stranded"
        );
        assert_eq!(
            fs::read_to_string(f.paths.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "0",
            "the hugepage release must not be blocked by the vanished VF"
        );
    }
    /// Release takes every VF off vfio-pci and removes it without ever
    /// binding the kernel VF driver in between (the order that panicked
    /// a gateway: `VF_REMOVAL_SETTLE`).
    #[test]
    fn release_removes_vfs_without_rebinding_the_kernel_driver() {
        let f = Fixture::new(
            "norebind",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        #[cfg(unix)]
        for pci in ["0002:07:00.0", "0002:07:00.1"] {
            // What vfio-pci's bind would have made: the driver link.
            std::os::unix::fs::symlink(
                f.paths.pci_drivers.join("vfio-pci"),
                f.paths.pci_devices.join(pci).join("driver"),
            )
            .unwrap();
        }

        release(&f.paths, state).unwrap();

        assert!(
            !f.paths
                .pci_drivers
                .join(KERNEL_VF_DRIVER)
                .join("bind")
                .exists(),
            "no VF is handed to the kernel driver on its way out"
        );
        for (iface, pci) in [("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")] {
            assert_eq!(
                fs::read_to_string(f.paths.pci_devices.join(pci).join("driver_override")).unwrap(),
                "vfio-pci",
                "{iface}: pinned while it waited"
            );
            assert_eq!(
                fs::read_to_string(
                    f.paths
                        .sysfs_net
                        .join(iface)
                        .join("device")
                        .join("sriov_numvfs")
                )
                .unwrap(),
                "0",
                "{iface}: removed"
            );
        }
        assert!(ResourceState::load(&f.paths.state_dir).unwrap().is_none());
    }

    /// A removal that fails keeps the port recorded for the next
    /// `detach --all`, and puts its VF back on the kernel driver rather
    /// than leaving it driverless.
    #[test]
    fn a_failed_removal_returns_the_vf_to_the_kernel_driver() {
        let f = Fixture::new(
            "rmfail",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        // eth3's numvfs can no longer be read or written.
        let numvfs = f.paths.sysfs_net.join("eth3/device/sriov_numvfs");
        fs::remove_file(&numvfs).unwrap();
        fs::create_dir(&numvfs).unwrap();

        let err = release(&f.paths, state).unwrap_err();
        assert!(err.contains("eth3"), "{err}");
        let left = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(
            left.ports
                .iter()
                .map(|p| p.iface.as_str())
                .collect::<Vec<_>>(),
            ["eth3"],
            "eth2 released, eth3 still recorded"
        );
        assert_eq!(
            fs::read_to_string(f.paths.pci_drivers.join(KERNEL_VF_DRIVER).join("bind")).unwrap(),
            "0002:07:00.1",
            "eth3's VF back on the kernel driver"
        );
        assert_eq!(
            fs::read_to_string(
                f.paths
                    .pci_devices
                    .join("0002:07:00.1")
                    .join("driver_override")
            )
            .unwrap(),
            "\n",
            "and unpinned"
        );
    }

    /// A multi-VF refusal must not delete the operator's VFs: ensure_vf
    /// deliberately made no mutation, so there is nothing of OURS to
    /// clean up — the first version of the cleanup wrote numvfs=0
    /// anyway, destroying every VF on the PF.
    #[test]
    fn a_refused_multi_vf_port_keeps_the_operators_vfs() {
        let f = Fixture::new("multivf", &[("eth2", "0002:07:00.0")]);
        // eth3 carries three operator-managed VFs.
        let dev = f.paths.sysfs_net.join("eth3").join("device");
        fs::create_dir_all(&dev).unwrap();
        fs::write(dev.join("sriov_numvfs"), "3").unwrap();

        let err = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("refuses to guess"), "{err}");
        assert_eq!(
            fs::read_to_string(dev.join("sriov_numvfs")).unwrap(),
            "3",
            "VFs this call never created are not its to delete"
        );
    }

    /// A record interrupted between a port's sysfs mutation and its
    /// save is RESUMED, not rejected — rejection wedged both doors,
    /// since detach could release only the recorded prefix and the
    /// half-acquired VF was orphaned for good.
    #[test]
    fn an_interrupted_acquisition_resumes_from_the_tail() {
        let f = Fixture::new(
            "resume",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        // Simulate the interruption: acquire both, then rewrite the
        // state as if the daemon died before eth3's save — eth3's VF
        // exists and is vfio-bound, but the record stops at eth2.
        let (mut state, _) =
            acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        state.ports.truncate(1);
        state.save(&f.paths.state_dir).unwrap();
        #[cfg(unix)]
        for pci in ["0002:07:00.0", "0002:07:00.1"] {
            std::os::unix::fs::symlink(
                f.paths.pci_drivers.join("vfio-pci"),
                f.paths.pci_devices.join(pci).join("driver"),
            )
            .unwrap();
        }

        let (resumed, how) =
            acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        assert_eq!(how, Acquired::Resumed);
        assert_eq!(resumed.ports.len(), 2);
        assert_eq!(
            resumed.ports[1].vf_pci, "0002:07:00.1",
            "the half-acquired VF is adopted by the resume, not duplicated"
        );
        // And the record is whole again on disk.
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(on_disk.ports.len(), 2);
    }

    /// Adoption under a different hugepage pool config is refused
    /// BEFORE any reservation touch — raising the new pool while the
    /// state owns the old one creates pages nothing records.
    #[test]
    fn adoption_refuses_a_hugepage_pool_change_before_reserving() {
        let f = Fixture::new(
            "poolchg",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let _ = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        #[cfg(unix)]
        for pci in ["0002:07:00.0", "0002:07:00.1"] {
            std::os::unix::fs::symlink(
                f.paths.pci_drivers.join("vfio-pci"),
                f.paths.pci_devices.join(pci).join("driver"),
            )
            .unwrap();
        }
        let mut wrong = f.paths.clone();
        wrong.hugepage_bytes = 2 << 20;
        // Point the "new pool" at a fresh dir so a reservation into it
        // would be visible.
        wrong.hugepage_pool = f.base.join("hugepages-2048kB");
        fs::create_dir_all(&wrong.hugepage_pool).unwrap();
        fs::write(wrong.hugepage_pool.join("nr_hugepages"), "0").unwrap();

        let err = acquire(&wrong, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap_err();
        assert!(err.contains("wrong pool"), "{err}");
        assert_eq!(
            fs::read_to_string(wrong.hugepage_pool.join("nr_hugepages"))
                .unwrap()
                .trim(),
            "0",
            "the mismatch must be refused before anything is reserved"
        );
    }

    /// Stale rtemap files from a SIGKILLed VPP are swept before the
    /// pool is released; skipping the sweep reports success while the
    /// pages stay pinned.
    #[test]
    fn release_sweeps_stale_hugepage_maps() {
        let f = Fixture::new(
            "sweep",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        fs::write(f.paths.hugetlbfs.join("rtemap_0"), "").unwrap();
        fs::write(f.paths.hugetlbfs.join("rtemap_7"), "").unwrap();

        release(&f.paths, state).unwrap();
        assert!(
            !f.paths.hugetlbfs.join("rtemap_0").exists()
                && !f.paths.hugetlbfs.join("rtemap_7").exists(),
            "stale maps must be swept before the pool release"
        );
    }

    /// The reason [`ResourceOwner`] exists. The supervision loop keeps
    /// ticking after `ReleaseResources` — it runs until the machine
    /// settles in `Stopped` — so a `process_changed(None)` can arrive
    /// after the release. With a releaser holding its own copy of the
    /// state, that save re-creates a state file naming VFs which are
    /// already unbound, and the next daemon start then tries to adopt
    /// them.
    #[test]
    fn a_record_written_after_release_cannot_resurrect_the_state_file() {
        let f = Fixture::new(
            "owner",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut owner = SharedOwner::new(ResourceOwner::new(state, f.paths.clone()));

        // A spawn is recorded the ordinary way, while resources are held.
        owner
            .process_changed(Some(ProcessIdentity {
                pid: 4242,
                start_ticks: 99,
                boot_id: Some("boot".into()),
            }))
            .unwrap();
        assert!(ResourceState::load(&f.paths.state_dir).unwrap().is_some());

        owner.release().unwrap();
        assert!(
            ResourceState::load(&f.paths.state_dir).unwrap().is_none(),
            "a clean release must remove the state file"
        );

        // The late observation. It must be refused, and above all it
        // must not write.
        let e = owner.process_changed(None).unwrap_err();
        assert!(e.contains("already released"), "{e}");
        assert!(
            ResourceState::load(&f.paths.state_dir).unwrap().is_none(),
            "the state file was resurrected after release"
        );
        // Idempotent: a second release is not a second teardown.
        owner.release().unwrap();
    }

    /// A release that only partially succeeds leaves the file describing
    /// what is STILL held — and the owner's in-memory copy has to follow
    /// it. Keeping the pre-release copy would let a later save put the
    /// freed ports back.
    #[test]
    fn a_partial_release_leaves_the_owner_agreeing_with_the_file() {
        let f = Fixture::new(
            "owner-partial",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut owner = SharedOwner::new(ResourceOwner::new(state, f.paths.clone()));

        // Make eth2's release fail: remove the netdev dir the numvfs
        // write targets, leaving eth3 releasable.
        fs::remove_dir_all(f.paths.sysfs_net.join("eth2")).unwrap();

        let e = owner.release().unwrap_err();
        assert!(e.contains("eth2"), "{e}");

        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(
            on_disk
                .ports
                .iter()
                .map(|p| p.iface.as_str())
                .collect::<Vec<_>>(),
            vec!["eth2"],
            "the file must name only what is still held"
        );
        // And a save from that state must not put eth3 back.
        owner.process_changed(None).unwrap();
        let after = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert_eq!(after.ports.len(), 1, "eth3 was resurrected by a later save");
    }

    /// The steering ledger reaches the file, and reaches it in a shape
    /// `bring_up` can read back.
    ///
    /// This is the seam that shipped missing: `ResourceState::steer_rules`
    /// was read by `bring_up` — to decide whether an adopted VPP is
    /// diverting traffic — and written by nothing. So a daemon restart
    /// over a steered VPP believed nothing was steered, emitted no
    /// `Unsteer` on teardown, and released the VF with MCAM still
    /// pointing traffic into it.
    ///
    /// Asserted through a full round trip rather than on the field,
    /// because the field alone proves nothing: what has to hold is that
    /// the pairs written here are the pairs `NtupleSteering` gets back.
    #[test]
    fn the_steering_ledger_round_trips_through_the_state_file() {
        let f = Fixture::new(
            "owner-steer",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut owner = ResourceOwner::new(state, f.paths.clone());

        let rules = vec![
            ("eth2".to_string(), 1024u32),
            ("eth2".to_string(), 1025),
            ("eth3".to_string(), 1024),
        ];
        let plans = vec![(
            "eth2".to_string(),
            0u32,
            crate::steer::RuleSet {
                rules: vec![crate::steer::SteerRule::v4(
                    std::net::Ipv4Addr::new(198, 51, 100, 0),
                    24,
                    crate::steer::Side::Dst,
                    1024,
                    crate::steer::RuleAction::Keep,
                    None,
                )],
                skipped_v6: 0,
            },
        )];
        owner.steering_changed(&rules, &plans).unwrap();

        // The flattening `bring_up` performs, against what it was given.
        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        let restored = crate::resources::flatten_steer_rules(&on_disk.steer_rules);
        assert_eq!(restored, rules, "what goes in is what comes back");
        assert!(
            !on_disk.steer_rules.is_empty(),
            "and it is non-empty, which is what makes `Adopted {{ steered: true }}` reachable"
        );
        // The plan rides the SAME write. A file holding locations
        // without the spec they were installed under is a teardown that
        // cannot remove the exemptions — cookie 0 identifies nothing, so
        // the spec is the only thing that claims them.
        assert_eq!(
            on_disk.steer_plans, plans,
            "and the plan comes back with it"
        );
    }

    /// An empty ledger REPLACES the recorded one rather than merging.
    ///
    /// `steer off` on the last steered port produces exactly this call.
    /// Merging would leave the removed rules on the record forever, and
    /// the next daemon start would adopt them — believing itself steered,
    /// and holding locations the NIC no longer has.
    #[test]
    fn clearing_the_steering_ledger_clears_the_record() {
        let f = Fixture::new(
            "owner-unsteer",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut owner = ResourceOwner::new(state, f.paths.clone());

        owner
            .steering_changed(
                &[("eth2".to_string(), 1024)],
                &[("eth2".to_string(), 0, crate::steer::RuleSet::default())],
            )
            .unwrap();
        owner.steering_changed(&[], &[]).unwrap();

        let on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        assert!(
            on_disk.steer_rules.is_empty(),
            "an unsteer that confirmed removal must leave nothing for the next start to adopt"
        );
        assert!(
            on_disk.steer_plans.is_empty(),
            "and the plan goes with them — a plan outliving its ledger would describe \
             rules the NIC no longer has"
        );
    }

    /// A preserving stop binds its ledger to the process and the state
    /// file the store records: the token lands in `vpp-offload.json`
    /// first, the record carries the same token, and the adoption's
    /// checks pass against exactly that pair — and against nothing else.
    #[test]
    fn a_preserved_ledger_is_bound_to_the_recorded_process_and_token() {
        use crate::ledger_record::{consume_for_adoption, Adoptee, LedgerBody};
        let f = Fixture::new(
            "ledger",
            &[("eth2", "0002:07:00.0"), ("eth3", "0002:07:00.1")],
        );
        let (state, _) = acquire(&f.paths, &two_ports(), 8, ROUTES, &RestartOnly::new()).unwrap();
        let mut store = FileStore::new(state, &f.paths.state_dir);
        let body = LedgerBody {
            interfaces: vec![("eth2".into(), 1), ("eth3".into(), 2)],
            ..Default::default()
        };

        // No process recorded yet: nothing to tie the ledger to.
        assert!(store.preserve_ledger(body.clone()).is_err());
        store
            .process_changed(Some(ProcessIdentity {
                pid: 4242,
                start_ticks: 987,
                boot_id: Some("abcd".into()),
            }))
            .unwrap();
        // Interfaces the state file does not record: refused too.
        assert!(store.preserve_ledger(body.clone()).is_err());
        store
            .interfaces_attached(&[("eth2".into(), 1), ("eth3".into(), 2)])
            .unwrap();
        store.preserve_ledger(body.clone()).unwrap();

        let mut on_disk = ResourceState::load(&f.paths.state_dir).unwrap().unwrap();
        let token = on_disk.ledger_token.take();
        assert!(token.is_some(), "the token reached the state file");
        let recorded: Vec<(String, u32)> = on_disk
            .ports
            .iter()
            .filter_map(|p| p.sw_if_index.map(|i| (p.iface.clone(), i)))
            .collect();
        let me = Adoptee {
            pid: 4242,
            start_ticks: 987,
            boot_id: "abcd",
        };
        let bound = crate::ledger_record::max_ledger_bytes(ROUTES, recorded.len());
        let rec = consume_for_adoption(&f.paths.state_dir, bound, Some(me), token, &recorded)
            .expect("the matching adoption takes the record");
        assert_eq!(rec.body, body);

        // A second preserving stop mints a new token, so the first
        // stop's record could never satisfy the second's state file.
        store.preserve_ledger(body).unwrap();
        let second = ResourceState::load(&f.paths.state_dir)
            .unwrap()
            .unwrap()
            .ledger_token;
        assert_ne!(second, token);
    }
}
