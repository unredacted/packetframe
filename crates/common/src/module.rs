//! Module trait and support types (SPEC.md §3.2).
//!
//! v0.0.1 defines the shapes without populating the runtime. Contexts
//! (`LoaderCtx`, `HealthCtx`, `MetricsWriter`) carry only what v0.0.1 needs;
//! v0.1 grows the bpffs handle, pin registry, counter snapshots, etc.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{GlobalConfig, ModuleSection};

pub type ModuleResult<T> = std::result::Result<T, ModuleError>;

/// How to bring the daemon back when a change needs a restart: the full
/// sequence, never a bare restart.
///
/// A plain `systemctl restart` sends SIGTERM, whose exit deliberately
/// PRESERVES the fast-path's pins (SPEC.md §8.5), and the next start
/// then refuses them — so the obvious remedy would turn a daemon that is
/// forwarding in a degraded state into one that is not running at all.
/// Every operator-facing message that says "restart" quotes this, so the
/// copy-pasteable command cannot drift between surfaces.
pub const RESTART_SEQUENCE: &str =
    "systemctl stop packetframe && packetframe detach --all && systemctl start packetframe";

#[derive(Debug, Error)]
pub enum ModuleError {
    #[error("module `{module}`: {message}")]
    Other { module: String, message: String },

    #[error("module `{module}`: not implemented on this platform (Linux only)")]
    NotImplemented { module: String },
}

impl ModuleError {
    pub fn other(module: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Other {
            module: module.into(),
            message: message.into(),
        }
    }

    pub fn not_implemented(module: impl Into<String>) -> Self {
        Self::NotImplemented {
            module: module.into(),
        }
    }
}

/// Hook taxonomy from SPEC.md §3.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookType {
    NativeXdp,
    GenericXdp,
    TcIngress,
    TcEgress,
}

/// A single hook use declared by a module. Priority ordering per SPEC.md §3.2
/// (lower = runs earlier under the future dispatcher). In v0.0.1 with a
/// single-module deployment, priorities are recorded but not consulted
/// SPEC.md §3.4.
#[derive(Debug, Clone, Copy)]
pub struct HookUse {
    pub hook: HookType,
    pub priority: u16,
}

/// Concrete attachment a module returns from `attach`. The loader records
/// these in the pin registry so `detach` / `detach --all` can tear them
/// down deterministically. Paths point inside `bpffs_root`.
#[derive(Debug, Clone)]
pub struct Attachment {
    pub iface: String,
    pub hook: HookType,
    pub prog_id: u32,
    pub pinned_path: PathBuf,
}

/// Slice of the parsed config relevant to a specific module. Borrows from the
/// top-level [`Config`][crate::config::Config] so the loader can pass each
/// module its directives plus the shared global block without copying.
#[derive(Debug)]
pub struct ModuleConfig<'a> {
    pub section: &'a ModuleSection,
    pub global: &'a GlobalConfig,
}

impl<'a> ModuleConfig<'a> {
    pub fn new(section: &'a ModuleSection, global: &'a GlobalConfig) -> Self {
        Self { section, global }
    }
}

/// Loader-side context available during `Module::load` / `Module::attach`.
/// v0.0.1 carries paths only; v0.1 adds an aya `Bpf` handle, pin registry
/// reference, and ringbuf-drain registration.
#[derive(Debug)]
pub struct LoaderCtx<'a> {
    pub bpffs_root: &'a Path,
    pub state_dir: &'a Path,
}

/// Context supplied to `Module::health_check` when circuit breakers evaluate.
/// v0.0.1 is empty, populated with per-counter deltas in v0.1.
#[derive(Debug, Default)]
pub struct HealthCtx {
    // Deliberately empty until v0.1 wires in counter samples.
    _private: (),
}

impl HealthCtx {
    pub fn new() -> Self {
        Self { _private: () }
    }
}

/// Overall health of a subsystem.
///
/// `Serialize`/`Deserialize` because the loader publishes a health
/// snapshot to disk for `packetframe status` to read — module health
/// needs a live daemon, and `status` runs without one. Derived here
/// rather than mirrored in the CLI: a hand-copied enum is how the
/// counter-name list drifted (see `metrics::COUNTER_NAMES`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HealthState {
    /// Subsystem is operating normally; all checks pass.
    #[default]
    Healthy,
    /// Subsystem is operational but partially impaired (e.g. stale
    /// data, backpressure, one of several redundant inputs down).
    /// Callers should continue forwarding; alert operators.
    Degraded,
    /// Subsystem is not functioning; caller should escalate (process
    /// supervisor restart, operator page, etc.).
    Unhealthy,
}

impl HealthState {
    /// The more severe of two states.
    ///
    /// `HealthState` deliberately does not derive `Ord` — the variants
    /// are a severity scale, but a derived ordering would also imply
    /// comparisons like `Degraded > Healthy` are meaningful in
    /// arithmetic, and callers writing their own `match` to escalate got
    /// it right only for the cases they thought of. This is the one
    /// operation that is actually wanted: adding a finding to a report
    /// may make it worse, never better.
    #[must_use]
    pub fn worse_of(self, other: Self) -> Self {
        let rank = |s: Self| match s {
            Self::Healthy => 0u8,
            Self::Degraded => 1,
            Self::Unhealthy => 2,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Per-subsystem health entry within a [`HealthReport`]. `name` is
/// stable for dashboards; changing it breaks operator tooling that
/// keys on the string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubsystemHealth {
    /// Stable identifier, e.g. `"bmp-station"`, `"netlink-neigh"`,
    /// `"fib-programmer"`. Append-safe (new subsystems can land);
    /// rename-unsafe (breaks dashboards).
    pub name: String,
    pub state: HealthState,
    /// Optional human-readable detail. Rendered alongside the state
    /// in `packetframe status` output and structured logging.
    pub message: Option<String>,
    /// Seconds since the subsystem's last successful operation
    /// (e.g. last ROUTE MONITORING message for the BMP station,
    /// last neighbor event for netlink). `None` when the notion
    /// doesn't apply. Operators alert on sustained-high values.
    pub last_success_age_seconds: Option<u64>,
}

/// Structured health report returned by `Module::health_check`.
///
/// Carries an overall state plus a `Vec<SubsystemHealth>` for
/// modules with internal subsystems, e.g. fast-path's
/// RouteController, which can report BMP + netlink + FibProgrammer
/// freshness independently. Modules without subsystems return
/// `HealthReport::default()` (an empty, healthy report).
///
/// Added during the Option F PacketFrame FIB rollout because the prior
/// `ModuleResult<()>` surface couldn't express partial-degraded
/// states across multiple control-plane subsystems.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthReport {
    pub overall: HealthState,
    pub subsystems: Vec<SubsystemHealth>,
}

impl HealthReport {
    /// An empty, healthy report, the default any module with no
    /// subsystems to report on can return.
    pub fn healthy() -> Self {
        Self::default()
    }
}

/// Destination for Prometheus textfile emission from
/// `Module::sample_metrics`. Wraps a `String` the loader flushes;
/// the cli's [`MetricsExporter`](../../../cli/src/metrics.rs)
/// handles labels, timestamps, and the atomic write-then-rename.
#[derive(Debug)]
pub struct MetricsWriter<'a> {
    pub out: &'a mut String,
    pub module: &'a str,
}

impl<'a> MetricsWriter<'a> {
    pub fn new(out: &'a mut String, module: &'a str) -> Self {
        Self { out, module }
    }
}

/// Every PacketFrame module implements this. The shape is stable across
/// modules so the loader can drive them polymorphically; see SPEC.md §3.2 for
/// the per-method contract (notably: `detach` must complete in under 1s, and
/// `reconfigure` must not reload programs, only mutate maps).
///
/// ## What the `detach` deadline requires
///
/// It bounds **returning**, not finishing. A module whose teardown cannot
/// complete in time must return inside the deadline and report what is
/// still held — never block the loader past it.
///
/// The distinction became load-bearing with vpp-offload, whose teardown
/// legitimately cannot fit: it supervises a process on VFIO/DMA, where
/// SIGKILL may not bite at all, and its kill path alone budgets 500 ms of
/// SIGTERM grace plus a bounded SIGKILL wait. Reading the deadline as
/// "finish within 1 s" leaves only two options for such a module, and both
/// are worse than reporting: block the loader for tens of seconds, or
/// release a VF while a live process may still be DMAing into it. Reading
/// it as "return within 1 s" keeps the loader responsive and puts the
/// incomplete teardown on the record where an operator and the next
/// `detach --all` can act on it.
///
/// This is a clarification of an existing requirement rather than a change
/// to it: no method signature moves, and a module that genuinely finishes
/// in time is unaffected.
pub trait Module: Send + Sync {
    fn name(&self) -> &'static str;

    fn hook_spec(&self) -> Vec<HookUse>;

    fn load(&mut self, cfg: &ModuleConfig<'_>, ctx: &LoaderCtx<'_>) -> ModuleResult<()>;

    fn attach(&mut self, cfg: &ModuleConfig<'_>) -> ModuleResult<Vec<Attachment>>;

    fn reconfigure(&mut self, cfg: &ModuleConfig<'_>) -> ModuleResult<()>;

    fn detach(&mut self) -> ModuleResult<()>;

    /// The daemon is exiting WITHOUT detaching (SIGTERM/SIGINT, SPEC.md
    /// §7.3/§8.5) and the attachment must survive for the next start.
    /// Called by the loader immediately before it drops the modules on
    /// that path, and from nowhere else — so a module may treat it as the
    /// one unambiguous signal that its process is going away with the
    /// dataplane preserved, which a drop alone cannot be.
    ///
    /// Additive, with a default that does nothing: the eBPF modules'
    /// bpffs pins already preserve their attachment. vpp-offload uses it
    /// to leave its route ledger for the next daemon's adoption.
    fn exit_preserving(&mut self) {}
    /// The circuit breaker tripped and [`Self::detach`] follows
    /// immediately. Called by the loader on that path only, so a module
    /// can tell a breaker teardown from every other detach, which a
    /// `detach` call alone cannot say.
    ///
    /// Additive, with a default that does nothing, like
    /// [`Self::exit_preserving`]. fast-path uses it to leave its
    /// `wan-egress` policy rules in place: they serve kernel forwarding,
    /// which the breaker hands traffic back to.
    fn breaker_tripping(&mut self) {}
    /// An operator asked for this module's dataplane process to be
    /// replaced by a fresh one while the daemon keeps running
    /// (`packetframe vpp restart`); `request` names the request in the
    /// event log. Returns once the old process is stopped, saying what
    /// follows; `Err` when nothing was changed.
    ///
    /// Additive, with a default that refuses, like
    /// [`Self::exit_preserving`]: only vpp-offload supervises a process
    /// outside the kernel.
    fn restart_dataplane(&mut self, request: &str) -> ModuleResult<String> {
        let _ = request;
        Err(ModuleError::other(
            self.name(),
            "supervises no dataplane process to restart",
        ))
    }

    fn sample_metrics(&self, out: &mut MetricsWriter<'_>) -> ModuleResult<()>;

    /// Structured health readback. Returns a [`HealthReport`] the
    /// caller can render in `packetframe status`, feed to circuit
    /// breakers, or expose via Prometheus. Modules without
    /// subsystems return `Ok(HealthReport::default())`.
    fn health_check(&self, ctx: &HealthCtx) -> ModuleResult<HealthReport>;
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyModule;

    impl Module for DummyModule {
        fn name(&self) -> &'static str {
            "dummy"
        }
        fn hook_spec(&self) -> Vec<HookUse> {
            vec![HookUse {
                hook: HookType::NativeXdp,
                priority: 1000,
            }]
        }
        fn load(&mut self, _: &ModuleConfig<'_>, _: &LoaderCtx<'_>) -> ModuleResult<()> {
            Ok(())
        }
        fn attach(&mut self, _: &ModuleConfig<'_>) -> ModuleResult<Vec<Attachment>> {
            Ok(vec![])
        }
        fn reconfigure(&mut self, _: &ModuleConfig<'_>) -> ModuleResult<()> {
            Ok(())
        }
        fn detach(&mut self) -> ModuleResult<()> {
            Ok(())
        }
        fn sample_metrics(&self, _: &mut MetricsWriter<'_>) -> ModuleResult<()> {
            Ok(())
        }
        fn health_check(&self, _: &HealthCtx) -> ModuleResult<HealthReport> {
            Ok(HealthReport::default())
        }
    }

    #[test]
    fn trait_is_object_safe() {
        let boxed: Box<dyn Module> = Box::new(DummyModule);
        assert_eq!(boxed.name(), "dummy");
        assert_eq!(boxed.hook_spec().len(), 1);
    }
}
