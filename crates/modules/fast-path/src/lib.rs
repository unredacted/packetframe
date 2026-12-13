//! PacketFrame fast-path module.
//!
//! Embeds the BPF ELF produced by `bpf/` via [`build.rs`](../build.rs)
//! (SPEC.md §3.6) and exposes it as a [`Module`] whose lifecycle methods
//! drive aya's loader: `load` opens the ELF and populates the cfg /
//! allowlist maps, `attach` XDP-attaches to every configured interface
//! with the trial-attach fallback behavior from SPEC.md §2.3, `detach`
//! tears everything down. The real logic lives in [`linux_impl`] and
//! is cfg-gated to `target_os = "linux"` so macOS dev loops still
//! compile, non-Linux builds return [`ModuleError::NotImplemented`]
//! from every lifecycle method.

use packetframe_common::module::{
    Attachment, HealthCtx, HealthReport, HookType, HookUse, LoaderCtx, MetricsWriter, Module,
    ModuleConfig, ModuleError, ModuleResult,
};

pub mod probe_authority;
pub use probe_authority::run_frr_authority_probes;

#[cfg(any(target_os = "linux", test))]
#[path = "../bpf/src/allow.rs"]
mod allow;

pub mod attach_pace;
pub mod breaker;
pub mod coalesce;
pub mod dry_run_gate;
pub mod fib;
pub mod health_text;
pub mod metrics;
pub mod pin;
pub mod redirect_watch_status;
pub mod registry;
pub mod rx_macs;
pub mod sample;
pub mod sample_ring;
pub mod softnet;
pub mod tc_links;
pub mod vrrp;
pub mod wan_egress;

/// The protocol number that tags kernel routing objects as
/// PacketFrame's own: `RTPROT` on the `anyip` local route and
/// `FRA_PROTOCOL` on the `wan-egress` policy rules.
///
/// The tag is what lets one daemon adopt what a previous one left, lets
/// every write refuse to touch an object someone else owns, and scopes
/// every delete (the kernel matches a nonzero protocol on delete, so a
/// tagged delete cannot remove a foreign object). 199 is unassigned in
/// iproute2's `rt_protos` (186 bgp, 187 isis, 188 ospf, 189 rip, 192
/// eigrp are the neighbours); iproute2 renders it as `proto 199`.
pub const PACKETFRAME_RT_PROTOCOL: u8 = 199;

#[cfg(target_os = "linux")]
pub mod linux_impl;

#[cfg(target_os = "linux")]
pub mod reconcile;

#[cfg(target_os = "linux")]
pub mod redirect_watch;

#[cfg(target_os = "linux")]
pub(crate) mod netlink_bounds;

#[cfg(target_os = "linux")]
pub use linux_impl::{
    coalesce_restore_from_state_dir, enumerate_redirect_targets, fib_status_from_pin,
    stats_from_pin, tail_call_chain_from_pin, tc_attach_iface, tc_detach_from_state_dir,
    trial_attach_native, FibStatusSnapshot, TrialResult,
};

pub const MODULE_NAME: &str = "fast-path";

/// Priority the fast-path module claims in the 1000-1999 forwarding range
/// per SPEC.md §3.2. Not consulted in v0.0.1 (single-module MVP, see §3.4).
pub const FAST_PATH_PRIORITY: u16 = 1000;

/// The compiled fast-path BPF ELF, staged by `build.rs` and embedded at
/// crate-compile time. Empty (zero bytes) when the BPF toolchain isn't
/// available, see [`FAST_PATH_BPF_AVAILABLE`].
///
/// Note: `include_bytes!` returns a 1-byte-aligned slice. Passing it
/// directly to `aya::Ebpf::load` fails with "Invalid ELF header size
/// or alignment" because the `object` crate's ELF parser does
/// unaligned u32/u64 reads into the header. Callers must copy to an
/// aligned buffer, use [`FastPathModule::new`] + `Module::load`,
/// which handles this internally, or call [`aligned_bpf_copy`] to
/// get a heap-allocated 16-byte-aligned `Vec<u8>` suitable for
/// `aya::Ebpf::load`.
pub const FAST_PATH_BPF: &[u8] = include_bytes!(env!("FAST_PATH_BPF_OBJ"));

/// Allocate an aligned `Vec<u8>` containing a copy of [`FAST_PATH_BPF`].
/// The system allocator aligns to at least 16 bytes on 64-bit
/// platforms, which is enough for the `object` crate to parse the
/// ELF header without trapping on misaligned access.
pub fn aligned_bpf_copy() -> Vec<u8> {
    FAST_PATH_BPF.to_vec()
}

/// `true` when `build.rs` produced a real BPF ELF; `false` when the build
/// fell back to an empty stub (build.rs uses a stub when bpf-linker / the
/// nightly toolchain isn't available, so macOS dev loops still compile).
/// Const-evaluable so tests can early-return or be `cfg`-gated on it.
pub const FAST_PATH_BPF_AVAILABLE: bool = !FAST_PATH_BPF.is_empty();

/// Fast-path module handle. `Default` and `new` produce an unloaded
/// instance; call [`Module::load`] to bring it online.
#[derive(Default)]
pub struct FastPathModule {
    #[cfg(target_os = "linux")]
    state: Option<linux_impl::ActiveState>,
    #[cfg(target_os = "linux")]
    flow_export_configured: Option<bool>,
    /// A second forwarding tier's sink, if one is configured.
    ///
    /// Set before `attach` and consumed there: the programmer can only
    /// accept a sink before it starts, because one registered later would
    /// have missed every route resolved in the meantime.
    #[cfg(target_os = "linux")]
    route_sink: Option<std::sync::Arc<dyn packetframe_common::fib::ResolvedRouteSink>>,
    #[cfg(target_os = "linux")]
    completeness: Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
    #[cfg(target_os = "linux")]
    feed_session: Option<std::sync::Arc<packetframe_common::fib::FeedSession>>,
    /// Where the FibProgrammer publishes origin ASes, for flow export.
    /// Same window as `route_sink`: set before attach, consumed there.
    #[cfg(target_os = "linux")]
    asn_table: Option<std::sync::Arc<packetframe_common::fib::asn::AsnTable>>,
    /// Interfaces the neigh-snoop module declared `ix-mode`: the
    /// resolver never issues its proactive neighbour kick for nexthops
    /// egressing them. Names, not ifindexes. Present on every platform
    /// so the loader's wiring stays cfg-clean.
    ix_mode_ifaces: Vec<String>,
    /// Set by [`Module::breaker_tripping`]; decides whether the
    /// following `detach` is a [`wan_egress::Teardown::BreakerTrip`].
    breaker_tripped: bool,
}

impl FastPathModule {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare the presence of a `module flow-export` section before
    /// [`Module::load`], when the kernel allocates the sample ring.
    #[cfg(target_os = "linux")]
    pub fn set_flow_export_configured(&mut self, configured: bool) {
        self.flow_export_configured = Some(configured);
    }

    /// Declare the IX-mode interfaces, by name.
    ///
    /// Must be called before [`Module::attach`]: the resolver reads
    /// the set when it starts. The loader is the only caller, because
    /// it is the only place that sees both the neigh-snoop section (which
    /// owns the `ix-mode` flag) and this module. Tying the flag to the
    /// snooper's `bridge` line guarantees a feeder exists for every
    /// interface the resolver stops probing on; an ix-mode without a
    /// snooper would leave those nexthops unresolvable.
    pub fn set_ix_mode_ifaces(&mut self, ifaces: Vec<String>) {
        self.ix_mode_ifaces = ifaces;
    }

    /// What kind of teardown the next `detach` is: a breaker trip when
    /// the loader said so, otherwise a full one.
    pub fn teardown(&self) -> wan_egress::Teardown {
        if self.breaker_tripped {
            wan_egress::Teardown::BreakerTrip
        } else {
            wan_egress::Teardown::Full
        }
    }

    /// Announce the resolved FIB to a second tier.
    ///
    /// Must be called before [`Module::attach`]; after that the
    /// programmer is running and cannot take one. The loader is the only
    /// caller, because it is the only place that knows both tiers exist.
    #[cfg(target_os = "linux")]
    pub fn set_route_sink(
        &mut self,
        sink: std::sync::Arc<dyn packetframe_common::fib::ResolvedRouteSink>,
    ) {
        self.route_sink = Some(sink);
    }

    /// Publish how complete the route mirror is, for a second tier to
    /// consult before it diverts traffic.
    ///
    /// Same constraint and same reason as [`Self::set_route_sink`]: the
    /// loader is the only caller, and it must land before
    /// [`Module::attach`] spawns the integrity checker.
    #[cfg(target_os = "linux")]
    pub fn set_completeness(
        &mut self,
        handle: std::sync::Arc<packetframe_common::fib::TableCompleteness>,
    ) {
        self.completeness = Some(handle);
    }

    /// Report the route feed's session liveness through `handle`, for
    /// the second tier's release gating. Same constraint and caller as
    /// [`Self::set_completeness`].
    #[cfg(target_os = "linux")]
    pub fn set_feed_session(
        &mut self,
        handle: std::sync::Arc<packetframe_common::fib::FeedSession>,
    ) {
        self.feed_session = Some(handle);
    }

    /// Publish each prefix's origin AS through `table`, for flow export's
    /// AS fields. Same constraint and caller as [`Self::set_route_sink`].
    #[cfg(target_os = "linux")]
    pub fn set_asn_table(&mut self, table: std::sync::Arc<packetframe_common::fib::asn::AsnTable>) {
        self.asn_table = Some(table);
    }

    /// Snapshot of the current attach set for status reporting.
    /// Non-Linux always returns an empty list (no attach occurred).
    #[cfg(target_os = "linux")]
    pub fn links(&self) -> Vec<(String, u32, packetframe_common::config::AttachMode)> {
        self.state
            .as_ref()
            .map(linux_impl::snapshot_links)
            .unwrap_or_default()
    }

    #[cfg(not(target_os = "linux"))]
    pub fn links(&self) -> Vec<(String, u32, packetframe_common::config::AttachMode)> {
        Vec::new()
    }

    /// Per-CPU-aggregated stats snapshot, indexed by `StatIdx`
    /// discriminants (SPEC.md §4.6). Returns all-zeros when unloaded
    /// or on non-Linux.
    #[cfg(target_os = "linux")]
    pub fn stats(&self) -> ModuleResult<Vec<u64>> {
        match &self.state {
            Some(s) => linux_impl::snapshot_stats(s),
            // Sized from COUNTER_NAMES like every other stats surface;
            // a hardcoded length here previously drifted (32 < 38).
            None => Ok(vec![0u64; metrics::COUNTER_COUNT]),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn stats(&self) -> ModuleResult<Vec<u64>> {
        Ok(vec![0u64; metrics::COUNTER_COUNT])
    }
}

impl Module for FastPathModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn hook_spec(&self) -> Vec<HookUse> {
        vec![HookUse {
            hook: HookType::NativeXdp,
            priority: FAST_PATH_PRIORITY,
        }]
    }

    #[cfg(target_os = "linux")]
    fn load(&mut self, cfg: &ModuleConfig<'_>, ctx: &LoaderCtx<'_>) -> ModuleResult<()> {
        self.state = Some(match self.flow_export_configured {
            Some(export) => linux_impl::load_with_flow_export(cfg, ctx, export)?,
            None => linux_impl::load(cfg, ctx)?,
        });
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn load(&mut self, _cfg: &ModuleConfig<'_>, _ctx: &LoaderCtx<'_>) -> ModuleResult<()> {
        Err(ModuleError::other(
            MODULE_NAME,
            "fast-path loader is Linux-only; this build was cross-compiled for a non-Linux target",
        ))
    }

    #[cfg(target_os = "linux")]
    fn attach(&mut self, cfg: &ModuleConfig<'_>) -> ModuleResult<Vec<Attachment>> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| ModuleError::other(MODULE_NAME, "attach called before load"))?;
        linux_impl::attach(
            state,
            cfg,
            self.route_sink.clone(),
            self.completeness.clone(),
            self.feed_session.clone(),
            self.ix_mode_ifaces.clone(),
            self.asn_table.clone(),
        )
    }

    #[cfg(not(target_os = "linux"))]
    fn attach(&mut self, _cfg: &ModuleConfig<'_>) -> ModuleResult<Vec<Attachment>> {
        Err(ModuleError::not_implemented(MODULE_NAME))
    }

    #[cfg(target_os = "linux")]
    fn reconfigure(&mut self, cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
        let state = self
            .state
            .as_mut()
            .ok_or_else(|| ModuleError::other(MODULE_NAME, "reconfigure called before load"))?;
        reconcile::reconcile(state, cfg)
    }

    #[cfg(not(target_os = "linux"))]
    fn reconfigure(&mut self, _cfg: &ModuleConfig<'_>) -> ModuleResult<()> {
        Err(ModuleError::not_implemented(MODULE_NAME))
    }

    fn breaker_tripping(&mut self) {
        self.breaker_tripped = true;
    }

    /// The preserving exit: leave the route mirror for the next start as
    /// the route ledger ([`fib::route_ledger`]). Bounded, and never fails
    /// the exit — a ledger that cannot be written is a cold reload next
    /// time, which is what every start used to be.
    #[cfg(target_os = "linux")]
    fn exit_preserving(&mut self) {
        if let Some(state) = self.state.as_ref() {
            linux_impl::exit_preserving(state);
        }
    }

    #[cfg(target_os = "linux")]
    fn detach(&mut self) -> ModuleResult<()> {
        if let Some(mut state) = self.state.take() {
            linux_impl::detach(&mut state, self.teardown())?;
            // Dropping `state` drops the `Ebpf`, which unloads the
            // program and maps. PR #6 adds pin cleanup when pinning
            // exists.
            drop(state);
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn detach(&mut self) -> ModuleResult<()> {
        // Nothing to tear down; no-op is the honest answer on a stub.
        Ok(())
    }

    /// Only the gauges that live in the daemon's memory rather than in a
    /// pinned map come through here: `wan-egress`, the route ledger, the
    /// neighbour resolver, the redirect-target watcher and the one-way
    /// fast-path watch. Everything else the cli's MetricsExporter
    /// (`crates/cli/src/metrics.rs`) reads from the pins directly on its
    /// 15 s cadence.
    #[cfg(target_os = "linux")]
    fn sample_metrics(&self, out: &mut MetricsWriter<'_>) -> ModuleResult<()> {
        if let Some(w) = self.state.as_ref().and_then(|s| s.wan_egress.as_ref()) {
            w.status().render_metrics(out.out);
        }
        if let Some(w) = self.state.as_ref().and_then(|s| s.redirect_watch.as_ref()) {
            w.status().render_metrics(out.out);
        }
        if let Some(l) = self
            .state
            .as_ref()
            .and_then(linux_impl::route_ledger_status)
        {
            l.render_metrics(out.out);
        }
        if let Some(r) = self
            .state
            .as_ref()
            .and_then(linux_impl::route_ledger_replica_status)
        {
            r.render_metrics(fib::route_ledger::now_unix(), out.out);
        }
        if let Some(n) = self
            .state
            .as_ref()
            .and_then(linux_impl::neigh_resolver_status)
        {
            n.render_metrics(std::time::Instant::now(), out.out);
        }
        if let Some(w) = self.state.as_ref().and_then(linux_impl::one_way_watch) {
            w.render_metrics(out.out);
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn sample_metrics(&self, _out: &mut MetricsWriter<'_>) -> ModuleResult<()> {
        Ok(())
    }

    /// Subsystem health for the PacketFrame FIB control plane.
    ///
    /// One row so far: the integrity check's verdict, which was
    /// computed every 300 s and discarded — `packetframe status` had
    /// nothing to say about whether the mirror matches bird, and the
    /// second tier's steering gate acts on exactly that comparison.
    /// BmpStation freshness is the obvious next row; it publishes
    /// nothing readable yet, and a row that reported "fine" from an
    /// unread source would be worse than none.
    ///
    /// The row is absent only when nothing is checking (kernel-fib
    /// mode, or a control plane with no route source). Whenever a
    /// checker exists the row appears, including before its first
    /// check completes — the whole point being that silence must not
    /// be readable as agreement.
    ///
    /// A second row, `wan-egress`, whenever that directive is in force
    /// (in any forwarding mode): the policy rules in place, or why
    /// they are not.
    ///
    /// A third, `route-ledger`, whenever the PacketFrame FIB control
    /// plane runs: seeded from a ledger (and how far the route source's
    /// replay has confirmed it), or why this start loaded cold.
    ///
    /// A fourth, `neigh-resolver`, whenever the control plane runs: the
    /// NeighborResolver's progress, restarts, overruns and resyncs. It
    /// is the freshness row the paragraph above deferred until the
    /// resolver published something readable, and it is always present
    /// rather than only when failing because its `last_success_age` is
    /// the point: on 2026-10-07 the resolver hung for over 13 minutes
    /// with every nexthop's traffic on the kernel path while this module
    /// read healthy.
    ///
    /// A fifth, `redirect-watch`, whenever attached (in any forwarding
    /// mode): whether the redirect maps still follow the link table, or
    /// why not.
    ///
    /// A sixth, `one-way-fast-path`, only while it has findings: connected
    /// routes with no `local-prefix` that the fast path hands to the
    /// kernel while their hosts' traffic to an allowlisted `local-prefix`
    /// bypasses it (`fib::one_way`).
    #[cfg(target_os = "linux")]
    fn health_check(&self, _ctx: &HealthCtx) -> ModuleResult<HealthReport> {
        let mut subsystems: Vec<_> = self
            .state
            .as_ref()
            .and_then(linux_impl::integrity_posture)
            .map(|p| p.subsystem_health())
            .into_iter()
            .collect();
        if let Some(w) = self.state.as_ref().and_then(|s| s.wan_egress.as_ref()) {
            subsystems.push(w.status().subsystem_health(std::time::Instant::now()));
        }
        // `route-ledger`, whenever the PacketFrame FIB control plane runs:
        // what this start did with the ledger, and how the seed is doing.
        if let Some(l) = self
            .state
            .as_ref()
            .and_then(linux_impl::route_ledger_status)
        {
            subsystems
                .push(l.subsystem_health(fib::route_ledger::now_unix(), std::time::Instant::now()));
        }
        // `route-ledger-replica`, when configured: pushes, the replica a
        // standby holds, and what the first connect did with it.
        if let Some(r) = self
            .state
            .as_ref()
            .and_then(linux_impl::route_ledger_replica_status)
        {
            subsystems.push(r.subsystem_health(fib::route_ledger::now_unix()));
        }
        // `dry-run`, for `on` and `until-seeded`: whether the fast path is
        // forwarding, and for `until-seeded` what the hold waits for or
        // when it let go.
        if let Some(d) = self.state.as_ref().and_then(linux_impl::dry_run_health) {
            subsystems.push(d);
        }
        if let Some(n) = self
            .state
            .as_ref()
            .and_then(linux_impl::neigh_resolver_status)
        {
            subsystems.push(n.subsystem_health(std::time::Instant::now()));
        }
        if let Some(w) = self.state.as_ref().and_then(|s| s.redirect_watch.as_ref()) {
            subsystems.push(w.status().subsystem_health());
        }
        // `one-way-fast-path`, only with findings: connected routes the
        // fast path hands to the kernel while their hosts' traffic to an
        // allowlisted local-prefix bypasses it.
        if let Some(h) = self
            .state
            .as_ref()
            .and_then(linux_impl::one_way_watch)
            .and_then(|w| w.subsystem_health())
        {
            subsystems.push(h);
        }
        // `worse_of` rather than a hand-rolled escalation: a module that
        // reports Healthy over a Degraded subsystem disagrees with its
        // own report, which is the defect vpp-offload's `nominal()`
        // documents at length.
        let overall = subsystems.iter().fold(
            packetframe_common::module::HealthState::Healthy,
            |acc, s| acc.worse_of(s.state),
        );
        Ok(HealthReport {
            overall,
            subsystems,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn health_check(&self, _ctx: &HealthCtx) -> ModuleResult<HealthReport> {
        // Nothing runs here to report on: the control plane is
        // Linux-only, so there is no check whose silence could mislead.
        Ok(HealthReport::healthy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_name_matches_spec() {
        let m = FastPathModule::new();
        assert_eq!(m.name(), "fast-path");
    }

    /// The loader's breaker path calls `breaker_tripping` before
    /// `detach`; that, and only that, turns the detach into one that
    /// leaves the wan-egress rules in place.
    #[test]
    fn only_the_breaker_signal_makes_detach_a_breaker_teardown() {
        let mut m = FastPathModule::new();
        assert_eq!(m.teardown(), wan_egress::Teardown::Full);
        assert!(m.teardown().removes_wan_egress_rules());
        m.breaker_tripping();
        assert_eq!(m.teardown(), wan_egress::Teardown::BreakerTrip);
        assert!(!m.teardown().removes_wan_egress_rules());
    }

    #[test]
    fn module_claims_native_xdp_hook() {
        let m = FastPathModule::new();
        let hooks = m.hook_spec();
        assert_eq!(hooks.len(), 1);
        assert_eq!(hooks[0].hook, HookType::NativeXdp);
        assert_eq!(hooks[0].priority, FAST_PATH_PRIORITY);
    }

    #[test]
    fn lifecycle_stubs_safe_to_call() {
        let mut m = FastPathModule::new();
        // detach on an unloaded module must succeed, teardown paths
        // call it unconditionally.
        assert!(m.detach().is_ok());
        let mut buf = String::new();
        let mut w = MetricsWriter::new(&mut buf, "fast-path");
        assert!(m.sample_metrics(&mut w).is_ok());
        assert!(m.health_check(&HealthCtx::new()).is_ok());
    }

    /// With nothing loaded there is no control plane, so there is no
    /// integrity row — and its absence is deliberate rather than the
    /// old unconditional `healthy()`. Whenever a checker DOES exist the
    /// row is present even before its first comparison; that
    /// distinction is covered in `fib::integrity_status`.
    #[test]
    fn unloaded_module_reports_no_integrity_row() {
        let m = FastPathModule::new();
        let r = m.health_check(&HealthCtx::new()).unwrap();
        assert!(r.subsystems.is_empty());
        assert_eq!(
            r.overall,
            packetframe_common::module::HealthState::Healthy,
            "nothing is running, so nothing is impaired"
        );
    }

    #[test]
    fn bpf_elf_embedded_when_built() {
        if FAST_PATH_BPF_AVAILABLE {
            assert!(FAST_PATH_BPF.len() >= 4, "BPF object suspiciously small");
            assert_eq!(
                &FAST_PATH_BPF[..4],
                &[0x7f, b'E', b'L', b'F'],
                "BPF object does not start with ELF magic"
            );
        } else {
            assert!(FAST_PATH_BPF.is_empty());
        }
    }
}
