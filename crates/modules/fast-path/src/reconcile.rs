//! SIGHUP reconcile: delta-only updates to the §4.5 map set
//! (SPEC.md §4.5, §8.4).
//!
//! Called when the CLI `run` loop receives SIGHUP. The caller
//! re-parses the config out of band and passes it here along with
//! live map handles; this module computes the diff against in-kernel
//! state and applies adds + removes without reloading the BPF
//! program.
//!
//! Map updates aren't transactional, if an individual insert or
//! delete fails we log it and continue. Partial-update state is
//! strictly better than halting mid-reconcile. Attach-set changes
//! (new iface or iface removed from the config) are **not** handled
//! here; operators restart the loader for those.

use std::collections::HashSet;

use aya::maps::{lpm_trie::Key as LpmKey, xdp::DevMapHash, Array, HashMap as AyaHashMap, LpmTrie};
use packetframe_common::{
    config::ModuleDirective,
    ethtool::CoalesceSpec,
    module::{ModuleConfig, ModuleError, ModuleResult, RESTART_SEQUENCE},
};
use tracing::{info, warn};

use crate::linux_impl::{
    discover_bridge_chains, feature_flags_from_config, fib_cache_enabled,
    fib_flags_from_forwarding_mode, if_nametoindex, mss_clamp_global_value, read_vlan_config,
    set_cfg_flag, sync_rx_macs, xdp_ports, ActiveState, FpCfg, MssClampValue, RxMacKey,
    VlanResolve, CFG_WRITE_LOCK, FP_CFG_FLAG_HEAD_SHIFT_128, FP_CFG_FLAG_VLAN_PRESENT,
    FP_CFG_VERSION_V2,
};
use crate::{allow, MODULE_NAME};

/// Refuse a reload that changes `integrity-authority`, by name.
///
/// The directive is consumed once, when `attach` builds the
/// `RouteController` and decides whether to spawn a checker and with
/// which `birdc`. Nothing here can move that decision under a running
/// controller: the checker is a spawned task holding its own config.
/// So a reload that edits it would return OK while the daemon kept
/// comparing against the old authority — the false drift alarm
/// persisting after the operator "fixed" it, or attestation staying
/// off after they turned it back on (review finding).
///
/// Refusing rather than reconciling, and the choice is the same one
/// `VppOffloadConfig::restart_only_delta` makes for
/// `require-table-complete`: a directive an operator edits *because a
/// health line told them to* must not silently do nothing, and the two
/// cases interact — `integrity-authority none` is exactly what the
/// mismatch remedy recommends. Wiring a live swap would mean stopping a
/// checker task, rebuilding it, and deciding what happens to the
/// completeness handle a second tier may be mid-deferral on; that is a
/// release-semantics change, not a reload.
///
/// Only when a controller exists. In `kernel-fib` mode nothing consumes
/// the directive, so there is no divergence to refuse — and reaching
/// packetframe-fib from there is itself a restart.
fn refuse_integrity_authority_change(
    state: &ActiveState,
    cfg: &ModuleConfig<'_>,
) -> ModuleResult<()> {
    if state.route_controller.is_none() {
        return Ok(());
    }
    let wanted = crate::linux_impl::integrity_authority_from_cfg(cfg);
    state
        .integrity_authority
        .restart_only_delta(&wanted)
        .map_err(|why| {
            ModuleError::other(
                MODULE_NAME,
                format!(
                    "{why}. Refused by name rather than accepted and ignored, because this \
                     is the directive the authority-mismatch remedy tells operators to edit"
                ),
            )
        })
}

/// Restart-only guard for `route-source`. The controller consumes the
/// spec once at attach; nothing about it — listen endpoint, ASNs,
/// ACLs, `anyip` — is hot-applied, so a reload that edits it must be
/// refused rather than reported OK and ignored. `anyip` is the sharp
/// edge: post-"successful" reload with the flag removed, the
/// reconcile task would keep recreating a kernel route the accepted
/// config no longer declares, and shutdown would still delete it
/// (review finding, PR #196).
fn refuse_route_source_change(state: &ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
    if state.route_controller.is_none() {
        return Ok(());
    }
    let wanted = crate::linux_impl::route_source_spec_from_cfg(cfg);
    if state.route_source_spec != wanted {
        return Err(ModuleError::other(MODULE_NAME, route_source_refusal()));
    }
    Ok(())
}

/// Restart-only guard for forwarding-mode changes that cross the
/// controller boundary. The RouteController (and with it the BGP/BMP
/// listener and any anyip route) is created only at attach, only for
/// packetframe-fib/compare. A reload crossing that boundary in either
/// direction produces runtime state a fresh start with the same
/// config would not: packetframe-fib→kernel leaves a live controller
/// recreating an anyip route the config no longer implies; kernel→
/// packetframe-fib flips the data-plane flag with no controller to feed it
/// (review finding, PR #196). Within the boundary — compare↔packetframe-fib,
/// the documented cutover flip — reload remains allowed.
fn refuse_controller_boundary_change(
    state: &ActiveState,
    cfg: &ModuleConfig<'_>,
) -> ModuleResult<()> {
    let controller_running = state.route_controller.is_some();
    let wants_controller = matches!(
        crate::linux_impl::forwarding_mode_from_cfg(cfg),
        packetframe_common::config::ForwardingMode::PacketframeFib
            | packetframe_common::config::ForwardingMode::Compare
    );
    if controller_running != wants_controller {
        return Err(ModuleError::other(
            MODULE_NAME,
            controller_boundary_refusal(),
        ));
    }
    Ok(())
}

/// Restart-only guard for `coalesce`. It is an attach-time write to
/// each attached NIC, reversed from `coalesce.json` at detach; a reload
/// that edits it would otherwise return OK with the NICs still on the
/// old values — the operator reading `ethtool -c` afterwards finds the
/// config and the hardware disagreeing. Same refuse-by-name shape as
/// `route-source`. Hot-applying was not chosen because a reload that
/// DROPS a field would also have to restore it, which is detach's job
/// and runs on detach's record; one path for that is enough.
fn refuse_coalesce_change(state: &ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
    let wanted = crate::linux_impl::coalesce_spec_from_cfg(cfg);
    if state.coalesce != wanted {
        return Err(ModuleError::other(
            MODULE_NAME,
            coalesce_refusal(&state.coalesce, &wanted),
        ));
    }
    Ok(())
}

/// Restart-only guard for `ecmp-max-local-pref`. The programmer computes
/// every prefix under it from the first route on, and there is no walk to
/// move the installed table onto another threshold; accepting a change
/// would leave old prefixes under the old rule and new ones under the new,
/// in this tier and in a second tier fed from it. A restart re-derives
/// every prefix from the route ledger under one rule. Only when a
/// controller exists, as for `route-source`: nothing else reads it.
fn refuse_ecmp_max_local_pref_change(
    state: &ActiveState,
    cfg: &ModuleConfig<'_>,
) -> ModuleResult<()> {
    if state.route_controller.is_none() {
        return Ok(());
    }
    let wanted = crate::linux_impl::ecmp_max_local_pref_from_cfg(cfg);
    if state.ecmp_max_local_pref != wanted {
        return Err(ModuleError::other(
            MODULE_NAME,
            ecmp_max_local_pref_refusal(state.ecmp_max_local_pref, wanted),
        ));
    }
    Ok(())
}

fn ecmp_max_local_pref_refusal(running: Option<u32>, wanted: Option<u32>) -> String {
    let show = |v: Option<u32>| match v {
        Some(n) => format!("`ecmp-max-local-pref {n}`"),
        None => "no `ecmp-max-local-pref`".to_string(),
    };
    format!(
        "`ecmp-max-local-pref` changed ({} -> {}); every installed prefix was computed \
         under the running value and a reload cannot recompute them — restart required: \
         {RESTART_SEQUENCE}",
        show(running),
        show(wanted)
    )
}

fn route_source_refusal() -> String {
    format!(
        "`route-source` changed; the feed listener (and any anyip route it owns) is \
         built once at attach and cannot be hot-swapped — restart required: \
         {RESTART_SEQUENCE}"
    )
}

fn controller_boundary_refusal() -> String {
    format!(
        "`forwarding-mode` change crosses the route-controller boundary (kernel-fib \
         on one side, packetframe-fib/compare on the other); the controller and any anyip \
         route it owns are built once at attach — restart required: \
         {RESTART_SEQUENCE}"
    )
}

fn coalesce_refusal(running: &Option<CoalesceSpec>, wanted: &Option<CoalesceSpec>) -> String {
    let show = |s: &Option<CoalesceSpec>| match s {
        Some(s) => format!("`coalesce {s}`"),
        None => "no `coalesce`".to_string(),
    };
    format!(
        "`coalesce` changed ({} -> {}); it is applied to the NICs once at attach and \
         reversed at detach — restart required: {RESTART_SEQUENCE}",
        show(running),
        show(wanted)
    )
}

/// Per-map count of entries added and removed during reconcile.
#[derive(Default, Debug)]
pub struct DeltaCount {
    pub added: usize,
    pub removed: usize,
}

pub fn reconcile(state: &mut ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
    refuse_integrity_authority_change(state, cfg)?;
    refuse_route_source_change(state, cfg)?;
    refuse_controller_boundary_change(state, cfg)?;
    refuse_coalesce_change(state, cfg)?;
    refuse_ecmp_max_local_pref_change(state, cfg)?;
    reconcile_cfg(state, cfg)?;
    let (v4, v6) = reconcile_allowlists(&mut state.ebpf, &cfg.section.directives)?;
    let block_v4 = reconcile_block_v4(state, cfg)?;
    let block_v6 = reconcile_block_v6(state, cfg)?;
    let mss_clamp = reconcile_mss_clamp(state, cfg)?;
    let vlan = reconcile_vlan_resolve(state, cfg)?;
    let devmap = reconcile_devmap(state)?;
    let rx_macs = reconcile_rx_macs(state)?;
    reconcile_fib_cache(state, cfg);
    // `route-ledger`: nothing to apply now — its read half ran at this
    // start — but the preserving stop writes per the setting in force
    // when it runs, so a reload that turns it off (or back on) is
    // honoured at the next stop rather than at the one after a restart.
    // Its `max-age` also bounds a held GC, which reads it from the status.
    let route_ledger = crate::linux_impl::route_ledger_spec_from_cfg(cfg);
    if route_ledger != state.route_ledger {
        info!(
            from = ?state.route_ledger,
            to = ?route_ledger,
            "route-ledger changed; the next preserving stop follows it"
        );
        state.route_ledger = route_ledger;
        state
            .ledger_status
            .lock()
            .expect("ledger status lock")
            .max_age_secs = route_ledger.max_age_secs;
    }
    // A standby judges each push and its adoption against the ledger's
    // settings in force when it does, as a start judges its own ledger.
    if let (Some(exp), Some(status)) = (&state.replica_exp, &state.replica_status) {
        crate::fib::replica::set_expectations(
            exp,
            status,
            crate::linux_impl::ledger_expectations(state, cfg),
        );
    }
    // `route-ledger-replica`: its threads and the adoption are set up at
    // start, so a change waits for the next one. Said rather than ignored.
    let replica = crate::linux_impl::replica_specs_from_cfg(cfg);
    if replica != state.replica_specs {
        warn!(
            from = ?state.replica_specs,
            to = ?replica,
            "route-ledger-replica changed; it takes effect at the next start"
        );
    }
    // The watcher derives VLAN_RESOLVE from the same directives
    // (`bridge-resolve`), so a reload that changes them must reach it
    // or its next refresh would undo this one.
    if let Some(w) = &state.redirect_watch {
        w.set_directives(cfg.section.directives.to_vec());
    }
    // The one-way check is armed by an allowlisted `local-prefix`, and the
    // allowlist is hot: re-judge the last observed routes against it
    // (`local-prefix` itself is read at start, and the watch keeps those).
    for w in state
        .one_way
        .set_directives(cfg.section.directives.to_vec())
    {
        warn!("{w}");
    }
    // Last: the one step here that writes kernel policy rather than
    // maps, so a failure in it cannot keep the map updates above (or
    // the watcher's hand-over) from landing.
    reconcile_wan_egress(state, cfg)?;

    info!(
        v4_added = v4.added,
        v4_removed = v4.removed,
        v6_added = v6.added,
        v6_removed = v6.removed,
        block_v4_added = block_v4.added,
        block_v4_removed = block_v4.removed,
        block_v6_added = block_v6.added,
        block_v6_removed = block_v6.removed,
        mss_v4_added = mss_clamp.0.added,
        mss_v4_removed = mss_clamp.0.removed,
        mss_v6_added = mss_clamp.1.added,
        mss_v6_removed = mss_clamp.1.removed,
        mss_iface_added = mss_clamp.2.added,
        mss_iface_removed = mss_clamp.2.removed,
        vlan_added = vlan.added,
        vlan_removed = vlan.removed,
        devmap_added = devmap.added,
        devmap_removed = devmap.removed,
        rx_macs_added = rx_macs.added,
        rx_macs_removed = rx_macs.removed,
        "SIGHUP reconcile applied"
    );
    Ok(())
}

/// Hot-apply `wan-egress`: start, re-spec or stop the reconciler.
///
/// The spec includes the keep set, which follows `allow-prefix` and
/// `local-prefix`, so a reload that edits only those still reaches the
/// rules. A changed spec is reconciled before this returns; its outcome
/// (including a refusal such as no `lookup main`) is on the
/// `wan-egress` status row, and the periodic pass keeps retrying, so a
/// netlink failure is a degraded row rather than a failed reload. The
/// one failure reported here is a removal that did not complete after
/// the directive was dropped: the reload would otherwise read as done
/// with rules the config no longer declares still steering traffic.
fn reconcile_wan_egress(state: &mut ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
    let wanted = crate::wan_egress::spec_from_directives(&cfg.section.directives);
    if wanted.is_some() {
        for w in
            packetframe_common::config::wan_egress_allow_overlap_warnings(&cfg.section.directives)
        {
            warn!("{w}");
        }
    }
    let io_err =
        |e: std::io::Error| ModuleError::other(MODULE_NAME, format!("wan-egress reconcile: {e}"));
    match (state.wan_egress.as_ref(), wanted) {
        (Some(running), Some(spec)) => {
            if running.spec().as_ref() != Some(&spec) {
                info!(
                    sources = spec.sources.len(),
                    keep = spec.keep.len(),
                    "wan-egress spec changed; reconciling"
                );
                running.set_spec(spec).map_err(io_err)?;
            }
        }
        (None, Some(spec)) => {
            info!(
                sources = spec.sources.len(),
                keep = spec.keep.len(),
                "wan-egress enabled by reload"
            );
            state.wan_egress = Some(crate::wan_egress::WanEgress::start(spec).map_err(io_err)?);
        }
        // Retire before dropping: if the removal does not finish, the
        // reconciler stays, keeps the status row saying so, and retries
        // every pass and on the next reload. Dropping it first (the
        // original shape) lost all three on a single transient failure,
        // and every later reload read `(None, None)` and said nothing
        // (review finding).
        (Some(running), None) => {
            let n = running.retire().map_err(|e| {
                ModuleError::other(
                    MODULE_NAME,
                    format!(
                        "wan-egress removed from the config, but its rules could not all be \
                         removed: {e}; retrying every pass (see the `wan-egress` status row)"
                    ),
                )
            })?;
            info!(removed = n, "wan-egress disabled by reload; rules removed");
            if let Some(running) = state.wan_egress.take() {
                running.stop();
            }
        }
        (None, None) => {}
    }
    Ok(())
}

fn reconcile_cfg(state: &mut ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
    let mode = crate::dry_run_gate::DryRunMode::of(&cfg.section.directives);
    let gate = state.dry_run_gate.clone();

    let forwarding = cfg
        .section
        .directives
        .iter()
        .find_map(|d| match d {
            ModuleDirective::ForwardingMode(m) => Some(*m),
            _ => None,
        })
        .unwrap_or_default();

    let map = state
        .ebpf
        .map_mut("CFG")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "CFG map missing from ELF"))?;
    let mut cfg_arr: Array<_, FpCfg> = Array::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("CFG Array::try_from: {e}")))?;

    // Preserve bit 2 (HEAD_SHIFT_128) from the current CFG. That bit
    // is set at attach time by apply_driver_quirks_cfg based on
    // driver detection; SIGHUP reconfigure must not wipe it. Without
    // this preservation, a SIGHUP on an rvu-nicpf box would silently
    // disable the head-shift workaround until the next full restart.
    //
    // Bit 6 (VLAN_PRESENT) is preserved for a related reason: it is
    // owned by VLAN *discovery*, not directives, and its only writer
    // is `reconcile_vlan_resolve`'s post-convergence RMW. Recomputing
    // it here from a fresh /proc/net/vlan/config read would clear the
    // gate whenever that read transiently fails (any error maps to
    // "no subifs") — and since the same failure then aborts
    // `reconcile_vlan_resolve` before its fixup, VLAN_RESOLVE would
    // keep its entries while the datapath stopped consulting them,
    // mistagging subif egress until the next successful reconcile.
    // (Found by review on the original recompute-on-SIGHUP version.)
    //
    // The read below and the write at the end are one RMW of the whole
    // struct; the redirect-target watcher performs its own on another
    // thread for bit 6. `CFG_WRITE_LOCK` keeps them from interleaving —
    // see its doc for what an interleaving would have lost.
    let _serialized = CFG_WRITE_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    // The mode and the latch decide the byte, under the same lock the
    // programmer's release takes: a reload of an `until-seeded` file never
    // holds again once the mirror has been whole, and an explicit `on` or
    // `off` wins as it always has. A failed read or write puts the gate
    // back as `CFG` still has it.
    let before = gate.checkpoint();
    let released = gate.set_mode(mode);
    let dry_run = gate.byte() != 0;
    let current: FpCfg = match cfg_arr.get(&0, 0) {
        Ok(c) => c,
        Err(e) => {
            gate.restore(before);
            return Err(ModuleError::other(MODULE_NAME, format!("CFG get: {e}")));
        }
    };
    let head_shift = current.flags & FP_CFG_FLAG_HEAD_SHIFT_128;
    let vlan_present = current.flags & FP_CFG_FLAG_VLAN_PRESENT;

    let mss_clamp_global = mss_clamp_global_value(&cfg.section.directives).unwrap_or(0);

    // Directive-derived presence bits (5, 7) are rebuilt through the
    // same shared helper populate_cfg uses; a bit computed inline here
    // (or forgotten) would be wiped on every SIGHUP — the
    // head-shift-bug pattern the preservation above guards against.
    // `vlan_subifs_present: false` because bit 6 is carried over from
    // the live flags instead (see comment above); OR-ing the preserved
    // bit keeps it exactly as `reconcile_vlan_resolve` last set it.
    let new_cfg = FpCfg {
        dry_run: u8::from(dry_run),
        flags: 0b11
            | head_shift
            | vlan_present
            | fib_flags_from_forwarding_mode(forwarding)
            | feature_flags_from_config(&cfg.section.directives, false),
        mss_clamp_global,
        version: FP_CFG_VERSION_V2,
    };

    if let Err(e) = cfg_arr.set(0, new_cfg, 0) {
        gate.restore(before);
        return Err(ModuleError::other(MODULE_NAME, format!("CFG set: {e}")));
    }
    info!(dry_run, forwarding = ?forwarding, "CFG reconciled");
    if let Some(r) = released {
        crate::dry_run_gate::report(r);
    }
    Ok(())
}

// SAFETY: repr(C), two arrays of four u32s, no padding or invalid bits.
unsafe impl aya::Pod for allow::Prefix {}

fn set_allow_mode(ebpf: &mut aya::Ebpf, family: u32, mode: u8) -> ModuleResult<()> {
    let map = ebpf
        .map_mut("ALLOW_MODE")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "ALLOW_MODE missing"))?;
    Array::<_, u8>::try_from(map)
        .and_then(|mut modes| modes.set(family, mode, 0))
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("ALLOW_MODE set: {e}")))
}

/// A selector can outlive any number of SIGHUPs in a running packet.
/// Intern immutable prefixes across both families until detach, using
/// the ordinary trie for a new prefix if the bounded pool fills.
fn prefix_slot(ebpf: &mut aya::Ebpf, prefix: allow::Prefix) -> ModuleResult<u8> {
    if prefix == allow::Prefix::default() {
        return Ok(allow::FIRST); // /0, permanently zero
    }
    let map = ebpf
        .map_mut("ALLOW_PREFIX")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "ALLOW_PREFIX missing"))?;
    let err = |e| ModuleError::other(MODULE_NAME, format!("ALLOW_PREFIX: {e}"));
    let mut slots = Array::<_, allow::Prefix>::try_from(map).map_err(err)?;
    for id in allow::FIRST + 1..=u8::MAX {
        let slot = slots.get(&u32::from(id), 0).map_err(err)?;
        if slot == prefix {
            return Ok(id);
        }
        if slot == allow::Prefix::default() {
            slots.set(u32::from(id), prefix, 0).map_err(err)?;
            return Ok(id);
        }
    }
    Ok(allow::TRIE)
}

fn allow_trie<'a, K: aya::Pod>(
    ebpf: &'a mut aya::Ebpf,
    name: &str,
) -> ModuleResult<LpmTrie<&'a mut aya::maps::MapData, K, u8>> {
    let map = ebpf
        .map_mut(name)
        .ok_or_else(|| ModuleError::other(MODULE_NAME, format!("{name} missing")))?;
    LpmTrie::try_from(map).map_err(|e| ModuleError::other(MODULE_NAME, format!("{name}: {e}")))
}

/// Read at most two keys from the installed trie. The delta writer can
/// log and continue on a failed insert/remove, so counting directives
/// here could bypass the actual policy. Never treat a read error as EOF.
fn publish_family<K: aya::Pod + AsRef<[u8]>>(
    ebpf: &mut aya::Ebpf,
    name: &str,
    family: u32,
) -> ModuleResult<()> {
    let only = {
        let trie = allow_trie::<K>(ebpf, name)?;
        let mut keys = trie.keys();
        let mut next = || {
            keys.next()
                .transpose()
                .map_err(|e| ModuleError::other(MODULE_NAME, format!("{name} read: {e}")))
        };
        match next()? {
            None => None,
            Some(k) if next()?.is_none() => Some(k),
            Some(_) => return Ok(()), // already in trie mode
        }
    };
    let mode = match only {
        None => allow::EMPTY,
        Some(k) => prefix_slot(ebpf, allow::Prefix::new(k.prefix_len(), k.data().as_ref()))?,
    };
    set_allow_mode(ebpf, family, mode)
}

pub(crate) fn publish_allowlists(ebpf: &mut aya::Ebpf) -> ModuleResult<()> {
    publish_family::<[u8; 4]>(ebpf, "ALLOW_V4", allow::V4)?;
    publish_family::<[u8; 16]>(ebpf, "ALLOW_V6", allow::V6)
}

/// Switch both hooks to the authoritative tries before any delta. A
/// failure at any subsequent step leaves a usable trie or a complete
/// snapshot of that family's installed state. As at load, the caller
/// owns the only writer to these maps.
pub fn reconcile_allowlists(
    ebpf: &mut aya::Ebpf,
    directives: &[ModuleDirective],
) -> ModuleResult<(DeltaCount, DeltaCount)> {
    set_allow_mode(ebpf, allow::V4, allow::TRIE)?;
    set_allow_mode(ebpf, allow::V6, allow::TRIE)?;
    let mut v4 = HashSet::new();
    let mut v6 = HashSet::new();
    for d in directives {
        match d {
            ModuleDirective::AllowPrefix4(p) => {
                v4.insert((u32::from(p.prefix_len), p.network().octets()));
            }
            ModuleDirective::AllowPrefix6(p) => {
                v6.insert((u32::from(p.prefix_len), p.network().octets()));
            }
            _ => {}
        }
    }
    let delta4 = reconcile_family(ebpf, "ALLOW_V4", &v4)?;
    let delta6 = reconcile_family(ebpf, "ALLOW_V6", &v6)?;
    publish_allowlists(ebpf)?;
    Ok((delta4, delta6))
}

fn reconcile_family<K: aya::Pod + Eq + std::hash::Hash + std::fmt::Debug>(
    ebpf: &mut aya::Ebpf,
    name: &str,
    desired: &HashSet<(u32, K)>,
) -> ModuleResult<DeltaCount> {
    let mut trie = allow_trie(ebpf, name)?;
    let current = trie
        .keys()
        .map(|k| k.map(|k| (k.prefix_len(), k.data())))
        .collect::<Result<_, _>>()
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("{name} read: {e}")))?;
    apply_prefix_delta(&mut trie, desired, &current, name)
}

/// Insert every entry in `desired \ current`, then delete every entry
/// in `current \ desired`. Adds-first ordering keeps a rename (remove+add
/// of the same prefix) from ever having a window where neither exists.
fn apply_prefix_delta<K>(
    trie: &mut LpmTrie<&mut aya::maps::MapData, K, u8>,
    desired: &HashSet<(u32, K)>,
    current: &HashSet<(u32, K)>,
    map_label: &str,
) -> ModuleResult<DeltaCount>
where
    K: aya::Pod + Eq + std::hash::Hash + std::fmt::Debug,
{
    let mut delta = DeltaCount::default();
    for (len, data) in desired.difference(current) {
        let key = LpmKey::new(*len, *data);
        match trie.insert(&key, 1u8, 0) {
            Ok(()) => delta.added += 1,
            Err(e) => warn!(map = map_label, prefix_len = *len, ?data, error = %e, "insert failed"),
        }
    }
    for (len, data) in current.difference(desired) {
        let key = LpmKey::new(*len, *data);
        match trie.remove(&key) {
            Ok(()) => delta.removed += 1,
            Err(e) => warn!(map = map_label, prefix_len = *len, ?data, error = %e, "remove failed"),
        }
    }
    Ok(delta)
}

/// The `VLAN_RESOLVE` content the host's topology calls for right now:
/// 802.1Q sub-interfaces (`/proc/net/vlan/config`) and, when
/// `bridge-resolve` is on, the bridge egress short-circuits. Shared by
/// the SIGHUP reconcile and the redirect-target watcher so both derive
/// the map from one rule.
pub(crate) struct VlanDesired {
    pub subifs: HashSet<(u32, u32, u16)>,
    pub bridges: HashSet<(u32, u32, u16)>,
    /// The bridge chains by name, for the mss-clamp scoping warning
    /// only the SIGHUP path emits.
    pub chains: Vec<(String, String, u16)>,
}

impl VlanDesired {
    pub(crate) fn union(&self) -> HashSet<(u32, u32, u16)> {
        self.subifs.union(&self.bridges).copied().collect()
    }
}

/// Read the topology and resolve it to ifindexes. A missing
/// `/proc/net/vlan/config` means no sub-interfaces; any other read
/// error is returned so the caller never clears the gate bit on a
/// transient failure while the map still holds entries.
pub(crate) fn desired_vlan_resolve(directives: &[ModuleDirective]) -> ModuleResult<VlanDesired> {
    let vlan_entries = match read_vlan_config() {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(ModuleError::other(
                MODULE_NAME,
                format!("read /proc/net/vlan/config: {e}"),
            ));
        }
    };
    let chains = discover_bridge_chains(directives)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("bridge topology read: {e}")))?;
    let subifs: HashSet<(u32, u32, u16)> = vlan_entries
        .iter()
        .filter_map(|(subif, vid, parent)| {
            // Skip entries whose ifindexes don't resolve, the proc
            // file is a snapshot; an iface may have disappeared between
            // read and here.
            let subif_idx = if_nametoindex(subif).ok()?;
            let phys_idx = if_nametoindex(parent).ok()?;
            Some((subif_idx, phys_idx, *vid))
        })
        .collect();
    let bridges: HashSet<(u32, u32, u16)> = chains
        .iter()
        .filter_map(|(bridge, phys, vid)| {
            let bridge_idx = if_nametoindex(bridge).ok()?;
            let phys_idx = if_nametoindex(phys).ok()?;
            Some((bridge_idx, phys_idx, *vid))
        })
        .collect();
    Ok(VlanDesired {
        subifs,
        bridges,
        chains,
    })
}

/// Diff `want` against the live map and apply it. Generic over the
/// handle so the SIGHUP path (an `Ebpf`-owned map) and the watcher (a
/// pinned map) run the identical add/remove logic.
///
/// Returns the delta and the set of desired keys whose entry is NOT in
/// the map after this pass (insert failed — typically the 256-entry
/// map is full). The watcher refuses to admit such a link as a redirect
/// target; redirecting to it untranslated is the failure the ordering
/// exists to prevent (review finding).
pub(crate) fn apply_vlan_resolve<T: std::borrow::BorrowMut<aya::maps::MapData>>(
    hm: &mut AyaHashMap<T, u32, VlanResolve>,
    want: &VlanDesired,
) -> (DeltaCount, HashSet<u32>) {
    // Union for the diff/removal logic; the ADD pass runs subif
    // entries before bridge aliases so that under map-capacity
    // pressure the slot that runs out is always the optional
    // optimization's, never a required subif entry (mirrors the
    // attach-time population order).
    let desired = want.union();

    // Gather current state, value is VlanResolve { phys_ifindex, vid }.
    let current: HashSet<(u32, u32, u16)> = hm
        .iter()
        .filter_map(Result::ok)
        .map(|(subif_idx, v)| (subif_idx, v.phys_ifindex, v.vid))
        .collect();

    let mut delta = DeltaCount::default();
    let mut untranslated: HashSet<u32> = HashSet::new();
    let mut to_add: Vec<&(u32, u32, u16)> = desired.difference(&current).collect();
    to_add.sort_by_key(|t| (want.bridges.contains(t) && !want.subifs.contains(t), t.0));
    for (subif_idx, phys_idx, vid) in to_add.into_iter() {
        let value = VlanResolve {
            phys_ifindex: *phys_idx,
            vid: *vid,
            _pad: 0,
        };
        match hm.insert(*subif_idx, value, 0) {
            Ok(()) => {
                delta.added += 1;
                info!(subif_idx, phys_idx, vid, "VLAN_RESOLVE added");
            }
            Err(e) => {
                warn!(subif_idx, error = %e, "VLAN_RESOLVE insert failed");
                untranslated.insert(*subif_idx);
            }
        }
    }
    // The diff is over full (key, value) tuples but the map is keyed
    // on ifindex alone, so a key whose VALUE changed (same bridge,
    // re-parented member or new VID) appears in both differences: the
    // add pass above already wrote the new value under the key, and
    // removing the old tuple here would delete that fresh entry —
    // one SIGHUP would leave the key absent until the next reconcile.
    // Skip removals for keys the desired set still contains.
    let desired_keys: HashSet<u32> = desired.iter().map(|(k, _, _)| *k).collect();
    for (subif_idx, _, _) in current.difference(&desired) {
        if desired_keys.contains(subif_idx) {
            continue; // value updated in place by the add pass
        }
        match hm.remove(subif_idx) {
            Ok(()) => {
                delta.removed += 1;
                info!(subif_idx, "VLAN_RESOLVE removed (subif gone)");
            }
            Err(e) => warn!(subif_idx, error = %e, "VLAN_RESOLVE remove failed"),
        }
    }
    (delta, untranslated)
}

pub(crate) fn reconcile_vlan_resolve(
    state: &mut ActiveState,
    cfg: &ModuleConfig<'_>,
) -> ModuleResult<DeltaCount> {
    // Bridge egress short-circuits share this map and bit 6: the
    // desired set is the UNION of both sources, and only the single
    // set_cfg_flag below writes the gate. `bridge-resolve off` yields
    // an empty chain set, which purges any previously installed bridge
    // keys via the normal diff — the SIGHUP rollback path. Read errors
    // abort before the flag RMW (never clear the gate on a transient
    // failure while the map still holds entries).
    let want = desired_vlan_resolve(&cfg.section.directives)?;

    // Same clamp-scoping warning the attach-time population emits: an
    // `mss-clamp via <bridge>` cannot match while that bridge is
    // collapsed (matching keys on the post-resolve egress ifindex).
    // A SIGHUP can introduce either half of the collision — the clamp
    // rule or the alias — so the check has to live here too.
    for (bridge_name, phys_name, _) in &want.chains {
        for d in &cfg.section.directives {
            if let ModuleDirective::MssClamp {
                iface: Some(clamp_iface),
                ..
            } = d
            {
                if clamp_iface == bridge_name {
                    warn!(
                        bridge = %bridge_name,
                        underlying = %phys_name,
                        "mss-clamp `via {bridge_name}` will NOT match while the bridge \
                         egress short-circuit is installed (clamp matching keys on the \
                         resolved egress ifindex). Scope the clamp `via {phys_name}` or \
                         set `bridge-resolve off`."
                    );
                }
            }
        }
    }

    let map = state
        .ebpf
        .map_mut("VLAN_RESOLVE")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "VLAN_RESOLVE missing from ELF"))?;
    let mut hm: AyaHashMap<_, u32, VlanResolve> = AyaHashMap::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("VLAN_RESOLVE try_from: {e}")))?;
    // Failed inserts are already warned about; on the SIGHUP path the
    // redirect maps are reconciled independently and there is no
    // admission to hold back.
    let (delta, _untranslated) = apply_vlan_resolve(&mut hm, &want);

    // Authoritative post-convergence fix of the VLAN_PRESENT gate bit:
    // set iff the map has (desired) entries. Covers subifs appearing
    // or disappearing between reconcile_cfg's proc read and here.
    set_cfg_flag(
        &mut state.ebpf,
        FP_CFG_FLAG_VLAN_PRESENT,
        !(want.subifs.is_empty() && want.bridges.is_empty()),
    )?;
    Ok(delta)
}

/// Forward the `fib-cache` directive to the FibProgrammer. The
/// programmer owns FIB_CACHE_CFG (reconcile never touches the map —
/// the writer domains stay disjoint) and treats same-value commands
/// as no-ops, so sending unconditionally on every SIGHUP is cheap and
/// converges. A toggle transition bumps the generation inside the
/// programmer, so re-enabling can't resurrect entries cached under an
/// earlier enable epoch. In kernel-fib mode there is no controller
/// and the directive is inert (warned at attach).
fn reconcile_fib_cache(state: &mut ActiveState, cfg: &ModuleConfig<'_>) {
    let want = fib_cache_enabled(&cfg.section.directives);
    if let Some(ctrl) = &state.route_controller {
        ctrl.programmer_handle().set_cache_enabled_nowait(want);
        info!(
            enabled = want,
            "fib-cache directive forwarded to FibProgrammer"
        );
    } else if want {
        warn!("fib-cache on ignored: no RouteController (kernel-fib mode)");
    }
}

/// Reconcile REDIRECT_DEVMAP against the current `/sys/class/net`
/// enumeration of viable Ethernet-type redirect targets. Adds any new
/// ifaces that came up since the last reconcile, purges any whose
/// ifindex no longer resolves via `if_indextoname`. Covers both the
/// new-iface-hot-plug case and the stale-iface-hot-unplug case.
fn reconcile_devmap(state: &mut ActiveState) -> ModuleResult<DeltaCount> {
    use std::collections::HashSet;

    let desired: HashSet<u32> = crate::linux_impl::enumerate_redirect_targets()
        .into_iter()
        .map(|(_, ifindex)| ifindex)
        .collect();

    let map = state
        .ebpf
        .map_mut("REDIRECT_DEVMAP")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "REDIRECT_DEVMAP missing from ELF"))?;
    let mut devmap: DevMapHash<_> = DevMapHash::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("REDIRECT_DEVMAP try_from: {e}")))?;

    let current: HashSet<u32> = devmap.keys().filter_map(Result::ok).collect();

    let mut delta = DeltaCount::default();
    for ifindex in desired.difference(&current) {
        // DevMapHash value is an ifindex u32; for simple forward-to-self
        // the value equals the key.
        match devmap.insert(*ifindex, *ifindex, None, 0) {
            Ok(()) => {
                delta.added += 1;
                info!(ifindex, "REDIRECT_DEVMAP added (iface came up)");
            }
            Err(e) => warn!(ifindex, error = %e, "REDIRECT_DEVMAP insert failed"),
        }
    }
    for ifindex in current.difference(&desired) {
        // Only purge ifaces that the kernel no longer knows about;
        // an iface in `current` but down at enumeration time stays.
        if ifindex_exists(*ifindex) {
            continue;
        }
        match devmap.remove(*ifindex) {
            Ok(()) => {
                delta.removed += 1;
                info!(ifindex, "REDIRECT_DEVMAP stale entry purged");
            }
            Err(e) => warn!(ifindex, error = %e, "REDIRECT_DEVMAP remove failed"),
        }
    }

    // Converge the tc datapath's membership mirror against the same
    // desired set (Phase T; devmaps are XDP-only so tc_fast_path's
    // pristine-packet pre-check reads this plain hash map instead).
    // Same stale-purge policy; deltas fold into the devmap's counts.
    {
        let map = state
            .ebpf
            .map_mut("TC_REDIRECT_TARGETS")
            .ok_or_else(|| ModuleError::other(MODULE_NAME, "TC_REDIRECT_TARGETS missing"))?;
        let mut hm: AyaHashMap<_, u32, u32> = AyaHashMap::try_from(map).map_err(|e| {
            ModuleError::other(MODULE_NAME, format!("TC_REDIRECT_TARGETS try_from: {e}"))
        })?;
        let tc_current: HashSet<u32> = hm.keys().filter_map(Result::ok).collect();
        for ifindex in desired.difference(&tc_current) {
            match hm.insert(*ifindex, *ifindex, 0) {
                Ok(()) => info!(ifindex, "TC_REDIRECT_TARGETS added (iface came up)"),
                Err(e) => warn!(ifindex, error = %e, "TC_REDIRECT_TARGETS insert failed"),
            }
        }
        for ifindex in tc_current.difference(&desired) {
            if ifindex_exists(*ifindex) {
                continue;
            }
            match hm.remove(ifindex) {
                Ok(()) => info!(ifindex, "TC_REDIRECT_TARGETS stale entry purged"),
                Err(e) => warn!(ifindex, error = %e, "TC_REDIRECT_TARGETS remove failed"),
            }
        }
    }
    Ok(delta)
}

/// `RX_MACS` to what the attached ports receive on now, through the
/// same `sync_rx_macs` the watcher uses. The fallback refresh for a
/// box whose watcher is not running (it hands the reload to the
/// watcher too, via `set_directives`).
fn reconcile_rx_macs(state: &mut ActiveState) -> ModuleResult<DeltaCount> {
    let ports = xdp_ports(state);
    let map = state
        .ebpf
        .map_mut("RX_MACS")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "RX_MACS map missing"))?;
    let mut rx: AyaHashMap<_, RxMacKey, u8> = AyaHashMap::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("RX_MACS try_from: {e}")))?;
    let sync = sync_rx_macs(&mut rx, &ports, &Default::default());
    Ok(DeltaCount {
        added: sync.added,
        removed: sync.removed,
    })
}

/// Does the kernel still know this ifindex? Wraps `if_indextoname`;
/// returns false on any error (ENXIO for an unknown index, EINVAL for
/// impossible values, etc.).
pub(crate) fn ifindex_exists(ifindex: u32) -> bool {
    let mut buf = [0u8; libc::IF_NAMESIZE];
    let ptr = unsafe { libc::if_indextoname(ifindex, buf.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return false;
    }
    let c = unsafe { std::ffi::CStr::from_ptr(ptr) };
    !c.to_bytes().is_empty()
}

// --- v0.2.4 additions: block-prefix + mss-clamp reconcile -----------------

/// IPv4 block-prefix delta. Mirrors `reconcile_family` against the
/// `BLOCK_V4` LPM trie. Closes the v0.2.1 gap where adding/removing
/// `block-prefix` lines required a full restart.
fn reconcile_block_v4(state: &mut ActiveState, cfg: &ModuleConfig<'_>) -> ModuleResult<DeltaCount> {
    let desired: HashSet<(u32, [u8; 4])> = cfg
        .section
        .directives
        .iter()
        .filter_map(|d| match d {
            ModuleDirective::BlockPrefix { cidr, .. } => {
                Some((u32::from(cidr.prefix_len), cidr.addr.octets()))
            }
            _ => None,
        })
        .collect();

    let map = state
        .ebpf
        .map_mut("BLOCK_V4")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "BLOCK_V4 map missing from ELF"))?;
    let mut trie: LpmTrie<_, [u8; 4], u8> = LpmTrie::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("BLOCK_V4 try_from: {e}")))?;

    let current: HashSet<(u32, [u8; 4])> = trie
        .keys()
        .filter_map(Result::ok)
        .map(|k| (k.prefix_len(), k.data()))
        .collect();

    apply_prefix_delta::<[u8; 4]>(&mut trie, &desired, &current, "BLOCK_V4")
}

/// IPv6 block-prefix delta. Mirrors `reconcile_family`. Currently
/// the BPF-side `BLOCK_V6` is consulted but the v0.2.1 grammar only
/// has `block-prefix` for IPv4 (no `block-prefix6` directive); this
/// path always converges to "remove anything left over" until the v6
/// directive lands. Cheap to keep wired up so the reconcile flow is
/// symmetric.
fn reconcile_block_v6(
    state: &mut ActiveState,
    _cfg: &ModuleConfig<'_>,
) -> ModuleResult<DeltaCount> {
    let desired: HashSet<(u32, [u8; 16])> = HashSet::new();

    let map = state
        .ebpf
        .map_mut("BLOCK_V6")
        .ok_or_else(|| ModuleError::other(MODULE_NAME, "BLOCK_V6 map missing from ELF"))?;
    let mut trie: LpmTrie<_, [u8; 16], u8> = LpmTrie::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("BLOCK_V6 try_from: {e}")))?;

    let current: HashSet<(u32, [u8; 16])> = trie
        .keys()
        .filter_map(Result::ok)
        .map(|k| (k.prefix_len(), k.data()))
        .collect();

    apply_prefix_delta::<[u8; 16]>(&mut trie, &desired, &current, "BLOCK_V6")
}

/// MSS-clamp delta across the three maps: `MSS_CLAMP_V4`, `MSS_CLAMP_V6`,
/// `MSS_CLAMP_BY_IFACE`. Returns three [`DeltaCount`]s for the caller's
/// log line. The value-bearing tries use re-insert-on-key semantics
/// (any change to `mss` or `iface_filter` for an existing prefix
/// re-writes the entry), then drop keys absent from the desired set.
/// The global `mss-clamp <mtu>` form is updated via `reconcile_cfg`,
/// not here.
#[allow(clippy::type_complexity)]
fn reconcile_mss_clamp(
    state: &mut ActiveState,
    cfg: &ModuleConfig<'_>,
) -> ModuleResult<(DeltaCount, DeltaCount, DeltaCount)> {
    use packetframe_common::config::MssClampPrefix;

    // Build desired sets keyed by prefix; values include both mss and
    // iface_filter so we can detect changed-MSS-on-same-prefix.
    let mut desired_v4: std::collections::HashMap<(u32, [u8; 4]), MssClampValue> =
        std::collections::HashMap::new();
    let mut desired_v6: std::collections::HashMap<(u32, [u8; 16]), MssClampValue> =
        std::collections::HashMap::new();
    let mut desired_iface: std::collections::HashMap<u32, u16> = std::collections::HashMap::new();

    for d in &cfg.section.directives {
        let ModuleDirective::MssClamp {
            prefix, iface, mss, ..
        } = d
        else {
            continue;
        };
        let iface_filter: u32 = match iface {
            Some(name) => match if_nametoindex(name) {
                Ok(idx) => idx,
                Err(e) => {
                    warn!(iface = %name, error = %e, "mss-clamp reconcile: iface lookup failed; skipping rule");
                    continue;
                }
            },
            None => 0,
        };
        match (prefix, iface) {
            (Some(MssClampPrefix::V4(p)), _) => {
                desired_v4.insert(
                    (u32::from(p.prefix_len), p.addr.octets()),
                    MssClampValue {
                        mss: *mss,
                        _pad: 0,
                        iface_filter,
                    },
                );
            }
            (Some(MssClampPrefix::V6(p)), _) => {
                desired_v6.insert(
                    (u32::from(p.prefix_len), p.addr.octets()),
                    MssClampValue {
                        mss: *mss,
                        _pad: 0,
                        iface_filter,
                    },
                );
            }
            (None, Some(_)) => {
                desired_iface.insert(iface_filter, *mss);
            }
            (None, None) => {
                // Global, handled by reconcile_cfg.
            }
        }
    }

    let v4_delta = reconcile_mss_lpm::<[u8; 4]>(state, &desired_v4, "MSS_CLAMP_V4")?;
    let v6_delta = reconcile_mss_lpm::<[u8; 16]>(state, &desired_v6, "MSS_CLAMP_V6")?;
    let iface_delta = reconcile_mss_iface(state, &desired_iface)?;

    Ok((v4_delta, v6_delta, iface_delta))
}

/// Generic LPM-trie reconcile for the mss-clamp value type. Differs
/// from `apply_prefix_delta` because the value (`MssClampValue`) is
/// part of the desired-state comparison: re-inserts entries whose
/// value changed even if the key already exists.
fn reconcile_mss_lpm<K>(
    state: &mut ActiveState,
    desired: &std::collections::HashMap<(u32, K), MssClampValue>,
    map_label: &str,
) -> ModuleResult<DeltaCount>
where
    K: aya::Pod + Eq + std::hash::Hash + std::fmt::Debug + Clone + Copy,
{
    let map = state.ebpf.map_mut(map_label).ok_or_else(|| {
        ModuleError::other(MODULE_NAME, format!("{map_label} map missing from ELF"))
    })?;
    let mut trie: LpmTrie<_, K, MssClampValue> = LpmTrie::try_from(map)
        .map_err(|e| ModuleError::other(MODULE_NAME, format!("{map_label} try_from: {e}")))?;

    let current_keys: HashSet<(u32, K)> = trie
        .keys()
        .filter_map(Result::ok)
        .map(|k| (k.prefix_len(), k.data()))
        .collect();

    let mut delta = DeltaCount::default();

    // Insert/overwrite desired entries.
    for ((len, data), value) in desired {
        let key = LpmKey::new(*len, *data);
        // Treat any insert as either an add (key not present) or an
        // update (key present, value possibly changed). The delta
        // counts adds only; updates are silent, operators see them
        // as "0 added, 0 removed" and have to look at counters to
        // confirm new values landed.
        let was_present = current_keys.contains(&(*len, *data));
        match trie.insert(&key, *value, 0) {
            Ok(()) => {
                if !was_present {
                    delta.added += 1;
                }
            }
            Err(e) => warn!(
                map = map_label,
                prefix_len = *len,
                ?data,
                error = %e,
                "mss-clamp insert failed"
            ),
        }
    }

    // Remove keys absent from desired.
    for (len, data) in &current_keys {
        if !desired.contains_key(&(*len, *data)) {
            let key = LpmKey::new(*len, *data);
            match trie.remove(&key) {
                Ok(()) => delta.removed += 1,
                Err(e) => warn!(
                    map = map_label,
                    prefix_len = *len,
                    ?data,
                    error = %e,
                    "mss-clamp remove failed"
                ),
            }
        }
    }

    Ok(delta)
}

fn reconcile_mss_iface(
    state: &mut ActiveState,
    desired: &std::collections::HashMap<u32, u16>,
) -> ModuleResult<DeltaCount> {
    let map = state.ebpf.map_mut("MSS_CLAMP_BY_IFACE").ok_or_else(|| {
        ModuleError::other(MODULE_NAME, "MSS_CLAMP_BY_IFACE map missing from ELF")
    })?;
    let mut hm: AyaHashMap<_, u32, u16> = AyaHashMap::try_from(map).map_err(|e| {
        ModuleError::other(MODULE_NAME, format!("MSS_CLAMP_BY_IFACE try_from: {e}"))
    })?;

    let current_keys: HashSet<u32> = hm.keys().filter_map(Result::ok).collect();

    let mut delta = DeltaCount::default();

    for (ifindex, mss) in desired {
        let was_present = current_keys.contains(ifindex);
        match hm.insert(ifindex, mss, 0) {
            Ok(()) => {
                if !was_present {
                    delta.added += 1;
                }
            }
            Err(e) => warn!(
                ifindex = *ifindex,
                error = %e,
                "MSS_CLAMP_BY_IFACE insert failed"
            ),
        }
    }
    for ifindex in &current_keys {
        if !desired.contains_key(ifindex) {
            match hm.remove(ifindex) {
                Ok(()) => delta.removed += 1,
                Err(e) => warn!(
                    ifindex = *ifindex,
                    error = %e,
                    "MSS_CLAMP_BY_IFACE remove failed"
                ),
            }
        }
    }

    Ok(delta)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every restart-only refusal must end with the command an operator
    /// can paste as-is, and must not carry the indentation of a string
    /// literal wrapped without `\` continuations.
    #[test]
    fn restart_refusals_end_with_full_sequence_and_no_whitespace_runs() {
        let spec = CoalesceSpec {
            rx_usecs: Some(64),
            ..Default::default()
        };
        for msg in [
            route_source_refusal(),
            controller_boundary_refusal(),
            coalesce_refusal(&None, &Some(spec)),
            ecmp_max_local_pref_refusal(None, Some(100)),
            ecmp_max_local_pref_refusal(Some(100), None),
        ] {
            assert!(msg.ends_with(RESTART_SEQUENCE), "{msg}");
            assert!(msg.ends_with("systemctl start packetframe"), "{msg}");
            assert!(!msg.contains("  "), "{msg}");
        }
    }
}
