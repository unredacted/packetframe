//! CLI glue that drives the fast-path module lifecycle.
//!
//! - `run`: parse config, probe capabilities, load + attach fast-path,
//!   persist the pin registry, block on SIGTERM/SIGINT (SPEC.md §7.3).
//! - `detach`: read the pin registry and report what's recorded.
//!   Actual in-kernel detach without an active loader requires pinning,
//!   which lands with PR #6, this subcommand graduates then.
//! - `status`: read the pin registry and (when a loader is running with
//!   a pinned stats map) the counter values. v0.1 reports the registry
//!   alone.

use std::path::{Path, PathBuf};

use crate::scrub::scrub_for_terminal;
#[cfg(all(target_os = "linux", feature = "fast-path"))]
use std::time::{Duration, Instant};

use packetframe_common::events::{self, kind, Event, DAEMON_MODULE};
use packetframe_common::{config::Config, probe::run_probes};

#[cfg(all(target_os = "linux", feature = "fast-path"))]
use packetframe_common::module::{LoaderCtx, Module, ModuleConfig};

#[cfg(all(target_os = "linux", feature = "fast-path"))]
use packetframe_fast_path::{
    registry::{save, RegistryFile},
    FastPathModule,
};

#[cfg(feature = "fast-path")]
use packetframe_fast_path::registry::HookTypeRecord;

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// Config parse / interface-missing / capability fail, exit 1.
    #[error("{0}")]
    Startup(String),
    /// Post-attach errors or unexpected runtime failures, exit 2.
    /// Only constructed on Linux (the non-Linux path returns Startup
    /// immediately), so non-Linux builds flag this as dead code.
    #[cfg_attr(not(all(target_os = "linux", feature = "fast-path")), allow(dead_code))]
    #[error("{0}")]
    Runtime(String),
}

/// Errors from `packetframe reconfigure`. Kept separate from
/// [`RunError`] because the CLI maps each variant to a different exit
/// code + log message, distinguishing "no daemon" from "daemon
/// rejected the new config" matters for operator scripts. Most
/// variants are Linux-only since the underlying signal/PID-file flow
/// is Linux-only; the macOS dev build gates them behind a generic
/// stub.
#[derive(Debug, thiserror::Error)]
pub enum ReconfigureError {
    /// Config / pidfile / proc IO error, exit 2 (runtime).
    #[error("{0}")]
    Io(String),
    /// PID file absent or stale, exit 1 (startup-style).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[error("{0}")]
    DaemonNotRunning(String),
    /// SIGHUP delivered, daemon ack'd, but the ack reported a parse or
    /// validation error: nothing from the new config was applied.
    /// Exit 2 (runtime).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[error("{0}")]
    DaemonRejected(String),
    /// SIGHUP delivered, daemon ack'd, and one or more modules failed to
    /// apply the new config. Exit 2 (runtime), like a rejection — but NOT
    /// one: `reconfigure_from_signal` publishes the shared allowlist and
    /// then reconfigures every module in turn, recording failures without
    /// stopping and rolling nothing back, so every module the message does
    /// not name is running the new config. Reporting it as "rejected" told
    /// an operator whose fast-path edit had landed that it had not.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[error("{0}")]
    PartiallyApplied(String),
    /// SIGHUP delivered but no ack within 5s. Daemon may be wedged.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[error("daemon did not acknowledge reconfigure within 5s")]
    Timeout,
}

/// Sub-path under `state-dir` for the PID file. Written by the
/// running `run` loop after attach succeeds; removed on clean exit.
/// systemd's `PIDFile=` directive references the same path so the
/// supervisor has a clean handle (also enables `Type=forking` later
/// without protocol changes).
#[cfg(all(target_os = "linux", feature = "fast-path"))]
const PIDFILE_NAME: &str = "packetframe.pid";

/// Sidecar holding the running daemon's `(pid, start_ticks, boot_id)`.
///
/// Separate from the pid file rather than folded into it: that file's
/// format is load-bearing for CLIs we do not ship with, and older ones
/// parse it whole. A reader that does not know about this file falls
/// back to what it always did.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
const IDENTITY_NAME: &str = "packetframe.identity";

/// Sub-path under `state-dir` for the reconfigure ack marker. The
/// daemon writes one line `OK <unix_ns>` after a successful SIGHUP
/// reconcile or `ERR <unix_ns> <message>` on parse / per-module
/// failure. The `packetframe reconfigure` CLI polls this file for
/// up to 5s after sending SIGHUP and exits accordingly.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
const RECONFIGURE_MARKER_NAME: &str = "last-reconfigure.timestamp";

/// Sub-paths under `state-dir` for `packetframe vpp restart`: the CLI
/// writes the request id to the first and sends SIGUSR2; the daemon
/// removes it, asks vpp-offload, and answers in the second with one line,
/// `OK <id> <message> <unix_ns>` or `ERR <id> <message> <unix_ns>`.
#[cfg(target_os = "linux")]
const VPP_RESTART_REQUEST_NAME: &str = "vpp-restart.request";
#[cfg(target_os = "linux")]
const VPP_RESTART_MARKER_NAME: &str = "last-vpp-restart";
/// Held (`flock`, exclusive) by a `packetframe vpp restart` from before
/// its request is written until its answer is read: the request record
/// has one slot, and two SIGUSR2s pending at once coalesce into one, so a
/// second request in flight would silently replace the first.
#[cfg(target_os = "linux")]
const VPP_RESTART_LOCK_NAME: &str = "vpp-restart.lock";

/// How long the CLI waits for the daemon to answer a restart: the
/// module's own wait for the old VPP to stop
/// (`packetframe_vpp_offload::service::RESTART_BUDGET`, 10 s) plus the
/// signal loop's poll and margin.
#[cfg(target_os = "linux")]
const VPP_RESTART_ACK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Polling cadence + timeout for the CLI side of the reconfigure
/// handshake. 5s is plenty: the SIGHUP handler is synchronous and
/// finishes in ~tens of ms (mostly LPM-trie diffs).
#[cfg(target_os = "linux")]
const RECONFIGURE_POLL_INTERVAL_MS: u64 = 100;
#[cfg(target_os = "linux")]
const RECONFIGURE_TIMEOUT_MS: u64 = 5_000;

pub fn run(config_path: &Path) -> Result<(), RunError> {
    let config = Config::from_file(config_path)
        .map_err(|e| RunError::Startup(format!("config parse: {e}")))?;

    // First thing after the parse, so the level the operator asked for
    // covers the whole of startup — the feasibility gate, the attach,
    // and the route-source bring-up are where the debug lines that are
    // worth turning on actually live. A parse failure above keeps the
    // startup default, which is how its own error message got printed.
    crate::logging::apply_config_level(config.global.log_level);

    // Next, so a start that is refused below is on the record as well
    // as one that comes up: a crash loop reads as a column of
    // `process_start` / `process_stop` pairs, which is the history the
    // journal loses overnight.
    crate::events_cli::install_from(&config.global);
    Event::info(DAEMON_MODULE, kind::PROCESS_START)
        .field("version", env!("CARGO_PKG_VERSION"))
        .field("pid", std::process::id())
        .field("config", config_path.display().to_string())
        .emit();

    let result = run_with(config, config_path);
    // The clean exits record their own reason from inside the run; a
    // failure is recorded here, where its message is.
    if let Err(e) = &result {
        let (stage, e) = match e {
            RunError::Startup(m) => ("startup", m),
            RunError::Runtime(m) => ("runtime", m),
        };
        Event::error(DAEMON_MODULE, kind::PROCESS_STOP)
            .field("reason", "error")
            .field("stage", stage)
            .detail(e)
            .emit();
    }
    events::shutdown();
    result
}

fn run_with(config: Config, config_path: &Path) -> Result<(), RunError> {
    config
        .validate_interfaces()
        .map_err(|e| RunError::Startup(e.to_string()))?;
    config
        .validate_fast_path()
        .map_err(|e| RunError::Startup(e.to_string()))?;
    config
        .validate_vpp_offload()
        .map_err(|e| RunError::Startup(e.to_string()))?;
    config
        .validate_guard()
        .map_err(|e| RunError::Startup(e.to_string()))?;
    config
        .validate_neigh_snoop()
        .map_err(|e| RunError::Startup(e.to_string()))?;
    config
        .validate_flow_export()
        .map_err(|e| RunError::Startup(e.to_string()))?;

    // Fail fast if metrics-textfile can't be written, the exporter
    // would retry silently every 15s otherwise.
    if let Some(path) = &config.global.metrics_textfile {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        if !parent.exists() {
            return Err(RunError::Startup(format!(
                "metrics-textfile parent dir {} does not exist",
                parent.display()
            )));
        }
    }

    // Refuse startup if a circuit-breaker trip flag from a prior
    // invocation is still present. The flag is sticky across kernel
    // reboots, SPEC §8.3, and must be cleared by an operator.
    #[cfg(feature = "fast-path")]
    {
        let flag_path = packetframe_fast_path::breaker::trip_flag_path(&config.global.state_dir);
        if flag_path.exists() {
            return Err(RunError::Startup(format!(
                "circuit-breaker trip flag present at {}; \
                 investigate and `rm` it before restarting (SPEC §8.3 sticky detach)",
                flag_path.display()
            )));
        }
    }

    // Pins a gone daemon left behind are cleared as `detach --keep-vpp`
    // would, after the breaker check above (a trip stays sticky) and
    // before the trial attach below, which would meet the old programs.
    #[cfg(all(target_os = "linux", feature = "fast-path"))]
    clear_pins_of_a_gone_daemon(&config, config_path).map_err(RunError::Startup)?;

    // Feasibility gate: refuse to attach if any required capability is
    // missing. The per-interface trial-attach probe (§2.3) runs here
    // too, if a specific iface can't receive an XDP program at all,
    // the user finds out before we try to actually attach.
    let attach_ifaces = crate::feasibility::attach_ifaces_from_config(&config);
    let report = run_probes(&config.global.bpffs_root);
    let iface_report = trial_attach_probes(&attach_ifaces);
    if !report.passed {
        let fails: Vec<&str> = report
            .capabilities
            .iter()
            .filter(|c| c.required && c.status != packetframe_common::probe::CapabilityStatus::Pass)
            .map(|c| c.name.as_str())
            .collect();
        return Err(RunError::Startup(format!(
            "required kernel capabilities missing: {}",
            fails.join(", ")
        )));
    }
    for (iface, verdict) in &iface_report {
        tracing::info!(iface, %verdict, "per-interface trial attach");
    }

    // Dispatch to platform-specific runner. On non-Linux we'd have
    // already failed the capability probe above, so this is
    // belt-and-suspenders.
    #[cfg(all(target_os = "linux", feature = "fast-path"))]
    return run_linux(config, config_path);

    #[cfg(not(all(target_os = "linux", feature = "fast-path")))]
    {
        let _ = config_path;
        Err(RunError::Startup(
            "fast-path module is Linux-only; this build cannot run the data plane".into(),
        ))
    }
}

/// Clear the pins a daemon that is gone left behind, as `packetframe
/// detach --keep-vpp` would, so the start that follows attaches afresh
/// and adopts the running VPP.
///
/// Pins survive any exit by design (SPEC.md §8.5): XDP keeps forwarding
/// on them, and VPP keeps forwarding too. Every start used to refuse
/// them and name the teardown to run by hand, so a daemon killed with
/// `kill -9`, or one that crashed, never came back: systemd's three
/// restarts each met the same pins, and nothing supervised the
/// dataplane until someone ran `detach`. That teardown is what an
/// operator would do every time, and it runs here only when the
/// operator's own checks would let it: no daemon is running (positive
/// evidence of absence, the same test `detach` applies), no breaker
/// trip flag (checked before this), and a VPP on record that the next
/// start can adopt under this config (`--keep-vpp`'s preflight; with no
/// VPP on record there is nothing to keep, and nothing is refused). Any
/// of those failing refuses the start as before, with the reason.
///
/// The trigger is the pins or a tc attachment record: a teardown that
/// could not remove a tc filter keeps its record for a retry, and the
/// next start retries it rather than attaching over the old filter.
///
/// A crash loop stays bounded by the unit's start limit; each round
/// costs the fast path the same brief detach a restart does.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn clear_pins_of_a_gone_daemon(config: &Config, config_path: &Path) -> Result<(), String> {
    let bpffs_root = &config.global.bpffs_root;
    let state_dir = &config.global.state_dir;
    // The tc attachment records as well as the pins: a teardown that
    // could not remove a tc filter keeps its record for a retry, and a
    // start that looked only at pins would attach over the old filter
    // and overwrite the only record of it.
    let fast_path = packetframe_fast_path::pin::has_existing_pins(bpffs_root)
        || packetframe_fast_path::tc_links::file_path(state_dir).exists();
    #[cfg(feature = "guard")]
    let guard = packetframe_guard::pin::has_existing_pins(bpffs_root)
        || packetframe_guard::tc_links::file_path(state_dir).exists();
    #[cfg(not(feature = "guard"))]
    let guard = false;
    if !fast_path && !guard {
        return Ok(());
    }
    tracing::warn!(
        fast_path,
        guard,
        bpffs_root = %bpffs_root.display(),
        state_dir = %state_dir.display(),
        "pins or tc attachments from a prior invocation are still in place; clearing them as \
         `packetframe detach --keep-vpp` would, then attaching afresh"
    );
    detach_as(Some(config_path), false, true, false, DetachCaller::Start).map_err(|e| {
        format!(
            "pins or tc attachments from a prior invocation are still in place (under {} \
             and {}) and clearing them as `packetframe detach --keep-vpp` would was refused \
             or failed: {e}. Run `packetframe detach --all` (or `--keep-vpp`) by hand \
             before starting",
            bpffs_root.display(),
            state_dir.display()
        )
    })
}

/// Whether a route feed is needed, and whether the config can support one.
///
/// Pure, so the two refusals are testable off a router — `run_linux`
/// itself needs a live bpffs and real interfaces.
///
/// `Ok(true)` = build the feed and hand it to both tiers. `Ok(false)` =
/// no vpp-offload section, nothing to wire. `Err` = a config that would
/// bring VPP up against a table nobody is filling.
#[cfg(all(target_os = "linux", feature = "fast-path", feature = "vpp-offload"))]
fn feed_wiring(names: &[&str]) -> Result<bool, String> {
    let vpp = names.iter().position(|n| *n == "vpp-offload");
    let fp = names.iter().position(|n| *n == "fast-path");
    match (vpp, fp) {
        (None, _) => Ok(false),
        (Some(_), None) => Err(
            "module vpp-offload needs a `module fast-path` section: its FIB comes from the \
             fast-path route controller, and without one VPP would come up with an empty table"
                .into(),
        ),
        // Attach order is config order, and vpp-offload's first resync
        // reads whatever the feed holds at that instant. Refused rather
        // than reordered: an operator who wrote it this way should learn
        // it from the error, not from a VPP that came up short.
        (Some(v), Some(f)) if f > v => Err(
            "module fast-path must be declared before module vpp-offload: modules attach in \
             config order, and vpp-offload's first FIB resync reads what the fast-path route \
             controller has already resolved"
                .into(),
        ),
        (Some(_), Some(_)) => Ok(true),
    }
}

/// Modules whose failure to come up DEGRADES the daemon instead of
/// aborting it.
///
/// The rule everywhere else is all-or-nothing: a module that fails to
/// load or attach unwinds every module attached before it and the
/// daemon exits. That unwind exists for a real incident — a later
/// module's failure used to leave earlier ones attached with no daemon,
/// so the next start refused the orphaned pins and the box crash-looped
/// on a frozen FIB (2026-07-31/08-01) — and it is right for a module the
/// dataplane cannot run without.
///
/// It is wrong for vpp-offload, which is a SECOND tier over the eBPF
/// fast-path, and the difference is not academic. Confirmed on the lab
/// rig (2026-09-23): with one member-port IRQ on a VPP core — the state
/// every boot leaves, since IRQ affinity does not persist — vpp-offload's
/// bring-up correctly refused, the loader unwound fast-path with it, the
/// daemon exited, and systemd looped on restarts. A box with packetframe
/// enabled at boot and vpp-offload configured would come up after every
/// reboot with NO fast-path at all: the conntrack baseline packetframe
/// exists to prevent. The same for any other bring-up failure — a VPP
/// binary missing after a firmware upgrade, which has happened.
///
/// Degrading here does not reopen the orphaned-pin hole: the daemon
/// keeps running and owns everything that did attach.
///
/// Deliberately a list of names rather than a `Module` trait method: it
/// is a policy about how the tiers relate, which belongs to the loader
/// that composes them, and a defaulted trait method is the kind of seam
/// a future module inherits without anyone deciding it should.
// Only `run_linux` reads it, so a host build has no production caller
// and only the test below — cfg the lint, not the code, so the policy
// test keeps running on the macOS dev loop (the pattern `health::poll`
// uses for the same reason).
#[cfg_attr(not(all(target_os = "linux", feature = "fast-path")), allow(dead_code))]
const DEGRADE_ON_START_FAILURE: &[&str] = &["vpp-offload", "flow-export"];

/// Degrading modules whose leftovers cannot affect forwarding, so a
/// release that fails is reported instead of aborting.
///
/// The abort above exists because vpp-offload's leftovers are traffic
/// diverted into a VPP nothing supervises. flow-export's are a sampler
/// configuration in fast-path's own map with no reader: the programs
/// count samples they cannot output, and forward exactly as before.
/// Aborting the dataplane over that would make telemetry a way to stop
/// forwarding, the one thing it must never be.
#[cfg_attr(not(all(target_os = "linux", feature = "fast-path")), allow(dead_code))]
const REPORT_RESIDUAL: &[&str] = &["flow-export"];

#[cfg(test)]
mod degrade_policy_tests {
    use super::DEGRADE_ON_START_FAILURE;

    /// The two halves of the policy, pinned. vpp-offload degrades
    /// because the fast-path is its fallback; fast-path must NEVER be
    /// on this list, because it is the fallback — a fast-path that
    /// failed to attach and a daemon that kept running would report a
    /// forwarding box that forwards nothing.
    /// flow-export reads VPP's sampler where vpp-offload prepares it, and
    /// looks for the plugin where vpp-offload has VPP load it from.
    #[cfg(all(feature = "vpp-offload", feature = "flow-export"))]
    #[test]
    fn both_modules_name_one_sampler_directory() {
        assert_eq!(
            packetframe_vpp_offload::acquire::SAMPLER_DIR,
            packetframe_flow_export::VPP_SAMPLER_DIR
        );
        assert_eq!(
            packetframe_vpp_offload::bringup::DEFAULT_VPP_BINARY,
            packetframe_flow_export::feasibility::DEFAULT_VPP_BINARY
        );
        assert_eq!(
            std::path::Path::new(packetframe_flow_export::feasibility::PLUGIN_PATH).parent(),
            Some(std::path::Path::new(
                packetframe_vpp_offload::sampler::PLUGIN_DIR
            ))
        );
    }

    #[test]
    fn only_the_second_tier_degrades() {
        assert!(DEGRADE_ON_START_FAILURE.contains(&"vpp-offload"));
        assert!(DEGRADE_ON_START_FAILURE.contains(&"flow-export"));
        // A residual is reported only for a module whose leftovers cannot
        // touch forwarding, and only one that degrades at all.
        for m in super::REPORT_RESIDUAL {
            assert!(DEGRADE_ON_START_FAILURE.contains(m), "{m}");
        }
        assert!(!super::REPORT_RESIDUAL.contains(&"vpp-offload"));
        assert!(
            !DEGRADE_ON_START_FAILURE.contains(&"fast-path"),
            "fast-path is the dataplane; its failure must abort, not degrade"
        );
    }
}

/// Degrade around a module that failed to come up — or refuse to.
///
/// `Ok` = the daemon may run without it; the record keeps it visible.
/// `Err` = what the module persisted could not be proven gone, and the
/// caller must fall back to the all-or-nothing abort.
///
/// Two releases, because they cover different things:
///
/// - `Module::detach` for what THIS attempt got as far as holding. Every
///   module's `detach` of nothing is required to succeed.
/// - The module's standalone release from its state file
///   ([`release_persisted`]) for what an EARLIER process left behind.
///   A daemon's SIGTERM exit deliberately preserves VPP and its MCAM
///   steering for adoption (SPEC.md §8.5), and a bring-up that fails
///   before adopting it — the IRQ check runs before `acquire` — never
///   sets the flag `detach` consults, so `detach` is a no-op while
///   traffic is still diverted into a VPP nothing supervises, on a
///   route table nothing updates. Degrading over that would report "the
///   eBPF tier is forwarding everything" while it is not (review
///   finding, PR #237).
///
/// So degrading is conditional on the second release succeeding: the
/// steering removed, the recorded VPP confirmed dead, its VFs and
/// hugepages handed back. If any of that cannot be done, running on is
/// the one wrong answer, and aborting is what the loader did before.
///
/// Also disconnects the route feed on success: nothing will drain it
/// again in this process, and the fast-path would otherwise keep
/// mirroring the whole table into it.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn degrade_on_start_failure(
    module: &mut Box<dyn packetframe_common::module::Module>,
    name: &str,
    stage: &str,
    err: &dyn std::fmt::Display,
    persisted: Persisted<'_>,
    #[cfg(feature = "vpp-offload")] feed: Option<&packetframe_vpp_offload::feed::RouteFeed>,
) -> Result<crate::health::NotAttached, String> {
    tracing::error!(module = %name, stage, error = %err, "module failed to come up");
    if let Err(e) = module.detach() {
        tracing::error!(module = %name, error = %e, "release after a failed start also failed");
    }
    let residual = match release_persisted(name, persisted) {
        Ok(()) => None,
        Err(why) if REPORT_RESIDUAL.contains(&name) => {
            tracing::error!(
                module = %name,
                error = %why,
                "what it left could not be released; reporting it and running on, since it \
                 cannot affect forwarding — `packetframe detach --all` clears it"
            );
            Some(why)
        }
        Err(why) => return Err(why),
    };
    #[cfg(feature = "vpp-offload")]
    let metrics = if name == "vpp-offload" {
        if let Some(f) = feed {
            f.disconnect();
        }
        packetframe_vpp_offload::status::render_not_attached_metrics(name)
    } else {
        String::new()
    };
    #[cfg(not(feature = "vpp-offload"))]
    let metrics = String::new();
    tracing::error!(
        module = %name,
        "continuing WITHOUT it — the eBPF fast-path keeps forwarding (this module's \
         failure degrades, it does not abort)"
    );
    Event::error(name, kind::MODULE_START_FAILED)
        .field("stage", stage)
        .field("degraded", true)
        .detail(format!(
            "{err}; running without it, the eBPF fast-path forwards on its own"
        ))
        .emit();
    Ok(crate::health::NotAttached {
        module: name.to_string(),
        reason: match residual {
            None => err.to_string(),
            Some(why) => {
                format!("{err}; left behind: {why} (`packetframe detach --all` clears it)")
            }
        },
        metrics,
    })
}

/// Where a degrading module's persisted state lives, for its standalone
/// release.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
#[derive(Clone, Copy)]
struct Persisted<'a> {
    state_dir: &'a Path,
    bpffs_root: &'a Path,
    /// VPP's sampler directory, when vpp-offload is configured:
    /// flow-export's VPP sampling is its only then, and a lab sampler's
    /// `desired.conf` there otherwise is none of its business.
    vpp_sampler_dir: Option<&'a Path>,
}

/// A degrading module's standalone release from its persisted state —
/// the same routine `packetframe detach` runs for it.
///
/// A module on `DEGRADE_ON_START_FAILURE` with no arm here cannot prove
/// what it left behind is gone, so it is refused rather than degraded.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn release_persisted(name: &str, p: Persisted<'_>) -> Result<(), String> {
    match name {
        #[cfg(feature = "vpp-offload")]
        "vpp-offload" => detach_vpp_offload(p.state_dir),
        #[cfg(feature = "flow-export")]
        "flow-export" => {
            packetframe_flow_export::release_sampler(p.bpffs_root, p.state_dir, p.vpp_sampler_dir)
        }
        other => {
            let _ = (p.state_dir, p.bpffs_root, p.vpp_sampler_dir);
            Err(format!(
                "{other} has no standalone release, so nothing it persisted can be proven gone"
            ))
        }
    }
}

#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn run_linux(config: Config, config_path: &Path) -> Result<(), RunError> {
    // The route feed, built before either module so both can be handed
    // the SAME one.
    //
    // Two objects here would be two mirrors, and the vpp-offload engine
    // would resync from a table nothing was writing to — which converges
    // cleanly, verifies cleanly, and forwards nothing.
    //
    // Order is enforced rather than assumed. vpp-offload's first resync
    // reads whatever the feed holds at that instant, so the fast-path
    // programmer has to be running first. Config order is attach order,
    // so a config listing them the other way round is refused with the
    // reason rather than quietly reordered.
    //
    // What this does NOT guarantee, and cannot: that the table is
    // *complete* when vpp-offload attaches. bird's initial dump takes
    // time, so the first convergence may cover a fraction of it and the
    // rest arrives as deltas.
    //
    // Slice 5 has landed, so `bring_up` no longer refuses `steer on` —
    // and the guards that replaced it do NOT close this. Steering is
    // reachable only from `Ready`, i.e. after a verified resync, and
    // `blocks_first_steer` withholds it while anything is unresolvable;
    // but verification samples what the LEDGER holds, so a table that is
    // merely incomplete verifies clean. A config that steers on the
    // first attach can therefore divert traffic into a partial FIB.
    //
    // The mitigation is procedural, not enforced here: the rollout's
    // staging state is every port `steer off` until the table has
    // converged, then one port at a time. That is what the runbook's
    // canary ladder is for. Closing it in code needs a completeness
    // signal the module does not have — bird's own route count, which
    // the fast-path integrity checker already fetches for a different
    // purpose.
    #[cfg(feature = "vpp-offload")]
    let feed = {
        let names: Vec<&str> = config.modules.iter().map(|m| m.name.as_str()).collect();
        match feed_wiring(&names).map_err(RunError::Startup)? {
            true => Some(std::sync::Arc::new(
                packetframe_vpp_offload::feed::RouteFeed::new(),
            )),
            false => None,
        }
    };

    // One allowlist object, not a copy per consumer. The SIGHUP path
    // republishes into it from the SAME derivation the startup path
    // uses, which is what makes "vpp-offload steers exactly what
    // fast-path allows" survive a reconfigure — see `SharedAllowlist`.
    #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
    let allowlist = std::sync::Arc::new(packetframe_common::fib::SharedPrefixes::new(
        crate::feasibility::allowlist_from_config(&config),
    ));

    // The exchange LANs (neigh-snoop's `ix-mode` bridges' v4 `prefix`
    // lines), one object vpp-offload reads and the SIGHUP path republishes
    // into, as for the allowlist: those lines are hot in neigh-snoop, and
    // a range removed there must stop letting routes wait in vpp-offload.
    #[cfg(feature = "vpp-offload")]
    let ix_nets = std::sync::Arc::new(packetframe_common::fib::SharedPrefixes::new(
        crate::feasibility::neigh_snoop_ix_nets_from_config(&config),
    ));

    // The sampler needs the full ring even without an ASN source or
    // IPFIX collector. Only the loader sees both module sections.
    let has_flow_export = config.modules.iter().any(|m| m.name == "flow-export");

    // Origin ASes for flow export's IPFIX records, published by the
    // FibProgrammer: built when flow export runs and fast-path learns
    // routes from BGP or BMP. With or without an IPFIX collector yet,
    // since a reload can add one (and `profile as-only` with it), and the
    // programmer fills the table only as it programs routes: one built
    // later would stay empty until each route changed.
    #[cfg(feature = "flow-export")]
    let asn_table = (has_flow_export && config.has_asn_source())
        .then(|| std::sync::Arc::new(packetframe_common::fib::asn::AsnTable::new()));

    // How complete the route mirror is, published by the fast-path's
    // integrity checker and read by vpp-offload before it diverts
    // traffic. One object, both tiers, same wiring as the feed and the
    // allowlist — and only built when BOTH modules are present, because
    // an unpublished handle is what `require-table-complete on` refuses
    // at attach rather than silently treating as permission.
    #[cfg(feature = "vpp-offload")]
    let completeness = feed
        .as_ref()
        .map(|_| std::sync::Arc::new(packetframe_common::fib::TableCompleteness::new()));

    // Whether the feed's BGP/BMP session is up right now, written by
    // the session owner inside the fast-path controller and read by
    // vpp-offload's deferred-reconciliation gate. Same wiring rule as
    // completeness: one object, both tiers, built only when both exist.
    #[cfg(feature = "vpp-offload")]
    let feed_session = feed
        .as_ref()
        .map(|_| std::sync::Arc::new(packetframe_common::fib::FeedSession::new()));

    // The bridges the neigh-snoop section declares `ix-mode`: fast-path's
    // resolver must stop probing on them, and only the loader sees both
    // sections. Computed before the loop because the sections may come
    // in either order.
    #[cfg(feature = "neigh-snoop")]
    let ix_ifaces = crate::feasibility::neigh_snoop_ix_ifaces_from_config(&config);

    let mut modules: Vec<(String, Box<dyn Module>)> = Vec::new();
    // vpp-offload's per-process port snapshots, for flow-export to read
    // VPP's samples through: `validate_flow_export` put vpp-offload first.
    #[cfg(all(feature = "vpp-offload", feature = "flow-export"))]
    let mut vpp_sampler_ports = None;
    for section in &config.modules {
        match section.name.as_str() {
            "fast-path" => {
                let mut m = FastPathModule::new();
                m.set_flow_export_configured(has_flow_export);
                #[cfg(feature = "neigh-snoop")]
                if !ix_ifaces.is_empty() {
                    m.set_ix_mode_ifaces(ix_ifaces.clone());
                }
                #[cfg(feature = "vpp-offload")]
                if let Some(f) = &feed {
                    m.set_route_sink(f.clone());
                }
                #[cfg(feature = "vpp-offload")]
                if let Some(c) = &completeness {
                    m.set_completeness(c.clone());
                }
                #[cfg(feature = "vpp-offload")]
                if let Some(h) = &feed_session {
                    m.set_feed_session(h.clone());
                }
                #[cfg(feature = "flow-export")]
                if let Some(t) = &asn_table {
                    m.set_asn_table(t.clone());
                }
                modules.push((section.name.clone(), Box::new(m) as Box<dyn Module>));
            }
            #[cfg(feature = "vpp-offload")]
            "vpp-offload" => {
                let mut m = packetframe_vpp_offload::VppOffloadModule::new();
                // `feed` is `Some` whenever a vpp-offload section exists —
                // the match above returns before here otherwise.
                m.set_route_source(Box::new(
                    feed.clone().expect("a vpp-offload section implies a feed"),
                ));
                // Steering diverts the fast-path allowlist, so it comes
                // from that section. The loader is the only place that
                // sees both.
                m.set_allowlist(allowlist.clone());
                // The `local-route` ↔ `local-prefix` join — the kernel
                // device each mirrored neighbour set comes from. Only
                // the loader sees both sections; the module refuses to
                // attach if config promises local routes it was never
                // handed.
                match crate::feasibility::vpp_local_routes_from_config(&config) {
                    Ok(lr) => m.set_local_routes(lr),
                    Err(e) => return Err(RunError::Startup(e)),
                }
                // The exchange LANs, from the snooper's `ix-mode` bridges:
                // a route waiting only on members not heard from yet does
                // not hold steering. Same edge as fast-path's ix-mode.
                m.set_ix_nets(ix_nets.clone());
                if let Some(c) = &completeness {
                    m.set_completeness(c.clone());
                }
                if let Some(h) = &feed_session {
                    m.set_feed_session(h.clone());
                }
                #[cfg(feature = "flow-export")]
                if has_flow_export {
                    vpp_sampler_ports = Some(m.sampler_for_flow_export());
                }
                modules.push((section.name.clone(), Box::new(m) as Box<dyn Module>));
            }
            #[cfg(feature = "guard")]
            "guard" => {
                // No cross-module setters: the guard reads only its
                // own section plus the interface state at attach.
                modules.push((
                    section.name.clone(),
                    Box::new(packetframe_guard::GuardModule::new()) as Box<dyn Module>,
                ));
            }
            #[cfg(feature = "neigh-snoop")]
            "neigh-snoop" => {
                // The one cross-module edge points the other way: the
                // snooper's `ix-mode` bridges were handed to fast-path
                // above. The snooper itself reads only its own section.
                modules.push((
                    section.name.clone(),
                    Box::new(packetframe_neigh_snoop::NeighSnoopModule::new()) as Box<dyn Module>,
                ));
            }
            #[cfg(feature = "flow-export")]
            "flow-export" => {
                // Reads fast-path's pinned sampler maps and port registry
                // at attach, and VPP's sampler through what vpp-offload
                // prepared at its: `validate_flow_export` put both first.
                let mut m = packetframe_flow_export::FlowExportModule::new();
                #[cfg(feature = "vpp-offload")]
                if let Some(h) = &vpp_sampler_ports {
                    m.set_vpp(
                        h.clone(),
                        PathBuf::from(packetframe_flow_export::VPP_SAMPLER_DIR),
                    );
                }
                // The privacy profiles' local prefixes default to
                // fast-path's allowlist, kept current across SIGHUPs.
                m.set_local_default(allowlist.clone());
                if let Some(t) = &asn_table {
                    m.set_asn_table(t.clone());
                }
                modules.push((section.name.clone(), Box::new(m) as Box<dyn Module>));
            }
            other => {
                return Err(RunError::Startup(format!(
                    "unknown module `{other}` in {}",
                    config_path.display()
                )));
            }
        }
    }

    let ctx = LoaderCtx {
        bpffs_root: &config.global.bpffs_root,
        state_dir: &config.global.state_dir,
    };

    // Index of the last module whose `attach` succeeded, so a failure
    // partway through a multi-module config can unwind.
    //
    // Without this, module N's attach failure exits startup with
    // modules 0..N still attached — and because bpffs pins deliberately
    // survive the process (§8.5), the data plane keeps forwarding with
    // no daemon while the next start refuses the orphaned pins. That is
    // exactly the crash-loop-with-frozen-FIB failure that hit
    // production twice on 2026-07-31/08-01, arriving through a
    // different door. Multi-module configs became reachable with the
    // vpp-offload module, so the unwind is no longer hypothetical.
    let mut attached: Vec<usize> = Vec::new();
    // Modules that did not come up but whose failure DEGRADES the daemon
    // instead of aborting it. See `DEGRADE_ON_START_FAILURE`.
    let mut not_attached: Vec<crate::health::NotAttached> = Vec::new();
    macro_rules! unwind_attached {
        ($modules:expr, $attached:expr, $failed:expr) => {
            for idx in $attached.iter().rev() {
                let (n, m): &mut (String, Box<dyn Module>) = &mut $modules[*idx];
                match m.detach() {
                    Ok(()) => tracing::warn!(
                        module = %n,
                        failed_module = %$failed,
                        "rolled back attach after a later module failed"
                    ),
                    Err(e) => tracing::error!(
                        module = %n,
                        error = %e,
                        "ROLLBACK FAILED: this module is still attached with no daemon; \
                         run `packetframe detach --all` before starting again"
                    ),
                }
            }
        };
    }
    // flow-export samples VPP only beside a vpp-offload section.
    #[cfg(feature = "flow-export")]
    let vpp_sampler_dir = config
        .modules
        .iter()
        .any(|m| m.name == "vpp-offload")
        .then(|| Path::new(packetframe_flow_export::VPP_SAMPLER_DIR));
    #[cfg(not(feature = "flow-export"))]
    let vpp_sampler_dir: Option<&Path> = None;
    // A degrading module's failure: run on without it, or — when what it
    // persisted cannot be released — abort exactly as any other module's
    // failure does.
    macro_rules! degrade_or_abort {
        ($module:expr, $name:expr, $stage:expr, $err:expr, $abort:expr) => {
            match degrade_on_start_failure(
                $module,
                &$name,
                $stage,
                &$err,
                Persisted {
                    state_dir: &config.global.state_dir,
                    bpffs_root: &config.global.bpffs_root,
                    vpp_sampler_dir,
                },
                #[cfg(feature = "vpp-offload")]
                feed.as_deref(),
            ) {
                Ok(n) => {
                    not_attached.push(n);
                    continue;
                }
                Err(why) => {
                    tracing::error!(
                        module = %$name,
                        error = %why,
                        "cannot degrade: what it left running could not be released; aborting"
                    );
                    unwind_attached!(modules, attached, $name);
                    return Err($abort(format!(
                        "{}; and the daemon cannot run on without it, because what it \
                         persisted could not be released: {why}",
                        $err
                    )));
                }
            }
        };
    }

    for i in 0..modules.len() {
        let name = modules[i].0.clone();
        let section = config
            .modules
            .iter()
            .find(|m| m.name == name)
            .expect("module name resolves");
        let mcfg = ModuleConfig::new(section, &config.global);
        let module = &mut modules[i].1;
        if let Err(e) = module.load(&mcfg, &ctx) {
            if DEGRADE_ON_START_FAILURE.contains(&name.as_str()) {
                degrade_or_abort!(module, name, "load", e, RunError::Startup);
            }
            unwind_attached!(modules, attached, name);
            return Err(RunError::Startup(e.to_string()));
        }
        let attachments = match module.attach(&mcfg) {
            Ok(a) => {
                attached.push(i);
                a
            }
            Err(e) => {
                if DEGRADE_ON_START_FAILURE.contains(&name.as_str()) {
                    degrade_or_abort!(module, name, "attach", e, RunError::Runtime);
                }
                unwind_attached!(modules, attached, name);
                return Err(RunError::Runtime(e.to_string()));
            }
        };
        let module = &mut modules[i].1;

        // Persist the pin registry so `packetframe detach` has
        // something to look at post-exit. Pinning itself is PR #6.
        //
        // The registry is single-module, last writer wins. A module
        // with no attachments (guard, neigh-snoop — their teardown
        // truth lives elsewhere) must not overwrite the one that has
        // them, or `packetframe status` reports an empty attach set for
        // a forwarding daemon.
        let file = RegistryFile {
            module: module.name().to_string(),
            attachments: attachments.into_iter().map(Into::into).collect(),
        };
        if file.attachments.is_empty() {
            tracing::debug!(
                module = %name,
                "no attachments; pin registry left to the attaching module"
            );
        } else if let Err(e) = save(&config.global.state_dir, &file) {
            // A refused start, so unwind like every other one. A bare
            // `?` here left this module (and every earlier one)
            // attached with no daemon — pins in place and, since
            // fast-path's attach ends by applying `coalesce`, its NICs
            // retuned (review finding). The module's own detach undoes
            // both.
            unwind_attached!(modules, attached, name);
            return Err(RunError::Runtime(format!("pin registry save: {e}")));
        }

        tracing::info!(module = %name, attachments = file.attachments.len(), "module attached");
        Event::info(&name, kind::MODULE_ATTACHED)
            .field("attachments", file.attachments.len())
            .emit();
    }
    // Out of the running set, so nothing downstream — the health poll,
    // a SIGHUP's reconfigure, shutdown's detach — ever calls into a
    // module that never came up. They are carried in `not_attached`
    // instead, which is what keeps them visible.
    modules.retain(|(n, _)| !not_attached.iter().any(|f| &f.module == n));
    for f in &not_attached {
        tracing::warn!(
            module = %f.module,
            reason = %f.reason,
            "running DEGRADED: this module did not come up; the eBPF fast-path is \
             forwarding on its own"
        );
    }

    // Start the metrics exporter once STATS is pinned (which happens
    // in the attach loop above).
    // Shared with the exporter so the modules' gauges reach the same
    // textfile as the BPF counters, without a second writer. Created even
    // when no textfile is configured, because the health poll publishes
    // into it unconditionally and a slot nobody reads costs one
    // allocation.
    let module_gauges: crate::metrics::ModuleGauges = Default::default();
    let metrics_exporter = config.global.metrics_textfile.as_ref().map(|path| {
        crate::metrics::MetricsExporter::start(
            path.clone(),
            config.global.bpffs_root.clone(),
            module_gauges.clone(),
        )
    });

    // Start circuit-breaker sampler(s) for each module that declared
    // one. v0.1 has one module so this is at most one thread.
    let mut breaker_samplers: Vec<crate::breaker::BreakerSampler> = Vec::new();
    for section in &config.modules {
        if let Some(spec) = extract_breaker_spec(section) {
            breaker_samplers.push(crate::breaker::BreakerSampler::start(
                spec,
                config.global.bpffs_root.clone(),
                config.global.state_dir.clone(),
            ));
        }
    }

    // Write the PID file now, after attach has fully succeeded and
    // the breaker sampler is up. Doing it any earlier would expose
    // operators (and systemd's PIDFile=) to a half-attached daemon.
    // Clean-exit paths below remove it; an uncontrolled crash leaves
    // it stale, which `packetframe reconfigure` detects via the
    // /proc/<pid>/comm cross-check.
    let pid_file_path = config.global.state_dir.join(PIDFILE_NAME);
    if let Err(e) = write_pid_file(&pid_file_path) {
        tracing::warn!(
            path = %pid_file_path.display(),
            error = %e,
            "could not write PID file; `packetframe reconfigure` and `systemctl reload` will not work"
        );
    }

    // AFTER the pid file, and that order is load-bearing: a reader
    // accepts the sidecar only if it is at least as new as the pid
    // record. A rollback to a pre-sidecar daemon rewrites only the pid
    // file and cannot know to remove this one, so without the ordering
    // its stale identity would be matched to the new daemon by pid and
    // then reject it as reused (review finding).
    let identity_path = config.global.state_dir.join(IDENTITY_NAME);
    match crate::daemon_presence::DaemonIdentity::current()
        .and_then(|id| write_state_record(&identity_path, &id.encode()))
    {
        Ok(()) => {}
        // Non-fatal, but the OLD sidecar must not survive. A restart
        // handed its predecessor's pid — routine after a crash — leaves
        // a record that `read_identity` accepts by pid and whose ticks
        // then reject the live process, so `reconfigure` and current
        // health stay unavailable for that daemon's whole lifetime. The
        // comment here used to claim a failed write "falls back
        // safely"; it did not (review finding).
        Err(e) => {
            tracing::warn!(
                path = %identity_path.display(),
                error = %e,
                "could not record process identity; removing any stale one so readers fall \
                 back rather than compare against a predecessor"
            );
            if let Err(e) = remove_state_record(&identity_path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!(
                        path = %identity_path.display(),
                        error = %e,
                        "could not remove the stale identity either; `packetframe \
                         reconfigure` and current health will be unavailable for this \
                         daemon — remove the file by hand"
                    );
                }
            }
        }
    }
    tracing::info!("fast-path running, SIGHUP to reconfigure, SIGTERM/SIGINT to exit (§8.5)");

    let termination = drive_signal_loop(
        config_path,
        &config.global.state_dir,
        &mut modules,
        &not_attached,
        &module_gauges,
        #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
        &allowlist,
        #[cfg(feature = "vpp-offload")]
        &ix_nets,
    )
    .map_err(RunError::Runtime)?;

    // Stop the exporter + breaker sampler(s) first so their final
    // writes complete before we touch module state.
    if let Some(m) = metrics_exporter {
        m.shutdown();
    }
    for sampler in breaker_samplers {
        sampler.shutdown();
    }

    match termination {
        Termination::ExitPreserveAttach => {
            // SPEC.md §7.3 / §8.5: SIGTERM/SIGINT exit *without*
            // detaching. Dropping `modules` closes our userspace FDs;
            // the bpffs pins hold the kernel references, so the XDP
            // attachment survives.
            tracing::info!("termination signal received; exiting (pins hold the attach per §8.5)");
            // The explicit half of preserving: a module that must hand
            // state to the next start (vpp-offload's route ledger) is told
            // the process is going away. A drop alone cannot say that, and
            // must not be read as it.
            for (_, module) in modules.iter_mut() {
                module.exit_preserving();
            }
            drop(modules);
            Event::info(DAEMON_MODULE, kind::PROCESS_STOP)
                .field("reason", "signal")
                .detail("termination signal; exiting with the attach preserved (pins hold it)")
                .emit();
        }
        Termination::BreakerTrip => {
            // Breaker fired (SIGUSR1). Tear down pins so the kernel
            // detaches; the sticky trip flag is already on disk so
            // subsequent `run` invocations refuse to re-attach.
            tracing::error!("circuit breaker tripped, detaching every module");
            Event::error(DAEMON_MODULE, kind::CIRCUIT_BREAKER_TRIPPED)
                .detail("circuit breaker tripped; detaching every module (the trip flag is sticky)")
                .emit();
            let mut failed: Vec<String> = Vec::new();
            for (name, module) in modules.iter_mut() {
                // Tell each module why before it detaches: fast-path keeps
                // its wan-egress rules on a trip (they serve the kernel
                // path the breaker is handing traffic back to).
                module.breaker_tripping();
                if let Err(e) = module.detach() {
                    tracing::error!(module = %name, error = %e, "detach failed");
                    failed.push(format!("{name}: {e}"));
                }
            }
            drop(modules);
            let mut ev = Event::error(DAEMON_MODULE, kind::PROCESS_STOP)
                .field("reason", "breaker")
                .detail("exiting after the circuit breaker detached every module");
            if !failed.is_empty() {
                ev = ev.field("detach_failures", failed.join("; "));
            }
            ev.emit();
        }
    }
    // The health snapshot describes a *daemon*, and this one is
    // leaving. Unlike the pins — which deliberately outlive the process
    // (§8.5) — a report kept past its writer is only misleading:
    // `packetframe status` would render the last `Healthy` from a
    // process that no longer exists. Removed here on the clean paths;
    // for a crash, `status` falls back to the recorded pid, which is the
    // check that cannot be forgotten.
    crate::health::remove(&config.global.state_dir);

    // Best-effort PID file cleanup. Non-fatal, the file is harmless
    // if left behind (PID will be unrecognized on re-validate).
    // Through the walked descriptor, like every other touch of the
    // state dir by this root process — `remove_file` follows
    // intermediate symlinks (review finding on the failed-write
    // cleanup; same rule here).
    if let Err(e) = remove_state_record(&identity_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(path = %identity_path.display(), error = %e, "could not remove identity file");
        }
    }
    if let Err(e) = remove_state_record(&pid_file_path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!(
                path = %pid_file_path.display(),
                error = %e,
                "could not remove PID file on exit"
            );
        }
    }
    Ok(())
}

// The no-follow dirfd primitives moved to `packetframe_common::statefile`
// so fast-path's own state file (`coalesce.json`) writes through the
// same walk; re-exported here so every existing caller is unchanged.
#[cfg(target_os = "linux")]
pub(crate) use packetframe_common::statefile::{
    create_and_open_dir_no_follow, openat_excl_with_retry, remove_state_record, renameat_within,
};

/// Atomically write the current PID to `path`. Uses write-then-rename
/// so a half-written file is never observed; the temp file is opened
/// with `O_NOFOLLOW | O_EXCL | O_CREAT | 0600` so a pre-existing
/// symlink at `<path>.tmp` cannot redirect the write.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
/// Write a state-dir record without following a symlink.
///
/// O_EXCL|O_NOFOLLOW into a temp name, then rename. `std::fs::write`
/// would follow: `state-dir` can be a pre-existing directory an
/// unprivileged user can write, so a `packetframe.identity` symlink
/// planted before startup would have this root daemon truncate whatever
/// it pointed at (review finding, P1). The pid file has always been
/// written this way; the identity sidecar was not, until it was routed
/// through here.
fn write_state_record(path: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    // EVERYTHING below happens relative to this one descriptor,
    // obtained by a component-wise no-follow walk: the directory that
    // was verified is the directory that is chmodded, written into,
    // and renamed within. Resolving the path again for any of those
    // steps would reintroduce the symlink redirections this exists to
    // refuse (review findings, two rounds of them: first the final
    // component, then the intermediate ones).
    let dir = create_and_open_dir_no_follow(parent)?;
    // The reader trusts records only in a directory nobody else can
    // write (`dir_is_authentic`): a writable directory lets `rename`
    // relocate root-owned records whole, so per-file ownership proves
    // nothing there. `create_dir_all` inherits the umask, and a 002
    // umask would create a group-writable dir whose every record then
    // reads as untrusted — `reconfigure` refused for the daemon's whole
    // lifetime. Clear exactly the group/world-write bits and leave the
    // rest alone (an operator's deliberate 0700 stays 0700). Best
    // effort: if it fails, the reader refuses, which is the safe side.
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = dir.metadata() {
            let mode = meta.permissions().mode();
            if meta.is_dir() && mode & 0o022 != 0 {
                let _ = dir.set_permissions(std::fs::Permissions::from_mode(mode & !0o022));
            }
        }
    }
    let tmp = format!("{name}.tmp");
    {
        let mut f = openat_excl_with_retry(&dir, &tmp)?;
        writeln!(f, "{body}")?;
        f.sync_all()?;
    }
    renameat_within(&dir, &tmp, name)
}

/// A BARE PID, exactly as before. The identity lives in a sidecar
/// instead, because this file has readers we do not ship with: a CLI
/// from the previous bundle parses the whole trimmed file as one
/// integer, so widening the format broke `reconfigure` for anyone
/// rolling back or running mixed versions.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn write_pid_file(path: &Path) -> std::io::Result<()> {
    write_state_record(path, &std::process::id().to_string())
}

/// Look through a module section's directives and return its
/// `CircuitBreakerSpec`, if present. Multiple directives of the same
/// kind aren't rejected by the parser, take the last one if so.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn extract_breaker_spec(
    section: &packetframe_common::config::ModuleSection,
) -> Option<packetframe_common::config::CircuitBreakerSpec> {
    section.directives.iter().rev().find_map(|d| match d {
        packetframe_common::config::ModuleDirective::CircuitBreaker(s) => Some(*s),
        _ => None,
    })
}

#[cfg(all(target_os = "linux", feature = "fast-path"))]
enum Termination {
    /// SIGTERM/SIGINT: exit, leave pins in place.
    ExitPreserveAttach,
    /// SIGUSR1 from the breaker: detach, then exit.
    BreakerTrip,
}

/// How often the loop samples `health_check` and `sample_metrics`.
///
/// Deliberately shorter than the exporter's 15 s write interval. The
/// exporter appends whatever fragment it finds, and the two run on
/// independent phases — at equal cadences a fragment could be a whole
/// write period old, so the file would routinely pair fresh BPF counters
/// with module gauges from the previous cycle. At 5 s the pairing is off
/// by at most a third of a write.
///
/// It is also the health snapshot's cadence, which sets how stale
/// `packetframe status` can be while the daemon is healthy.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
const MODULE_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// How long the loop sleeps between checks for a pending signal.
///
/// The cost of not blocking on the signal fd: one wakeup per interval,
/// each a non-blocking drain plus two `Instant` comparisons. The same
/// 250 ms the metrics exporter already uses for its shutdown check, and
/// it bounds SIGTERM latency the same way.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
const SIGNAL_POLL: Duration = Duration::from_millis(250);

/// Drive the daemon's main loop: signals, plus the module health and
/// metrics cadence. Returns the termination reason the caller uses to
/// decide whether to detach or preserve pins on exit.
///
/// - SIGHUP → re-parse config + reconfigure each loaded module.
/// - SIGTERM/SIGINT → `Termination::ExitPreserveAttach` (keep pins).
/// - SIGUSR1 → `Termination::BreakerTrip` (breaker fired; caller
///   detaches). SIGUSR1 is raised by the breaker sampler thread on
///   trip.
/// - every [`MODULE_POLL_INTERVAL`] → sample the modules.
///
/// **This loop is where the module polling has to live**, and that is
/// what turned a blocking `signals.forever()` into a poll. `health_check`
/// and `sample_metrics` need the modules, the modules are owned here
/// alongside the `&mut` uses (reconfigure, detach), and sharing them with
/// the exporter thread would mean an `Arc<Mutex<_>>` that serialises a
/// metrics read against a reconfigure. Polling here keeps single
/// ownership and keeps the textfile single-writer; the cost is one
/// wakeup per [`SIGNAL_POLL`].
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn drive_signal_loop(
    config_path: &Path,
    state_dir: &Path,
    modules: &mut [(String, Box<dyn packetframe_common::module::Module>)],
    not_attached: &[crate::health::NotAttached],
    module_gauges: &crate::metrics::ModuleGauges,
    #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
    allowlist: &packetframe_common::fib::SharedPrefixes,
    #[cfg(feature = "vpp-offload")] ix_nets: &packetframe_common::fib::SharedPrefixes,
) -> Result<Termination, String> {
    use signal_hook::{
        consts::{SIGHUP, SIGINT, SIGTERM, SIGUSR1, SIGUSR2},
        iterator::Signals,
    };

    let mut signals = Signals::new([SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2])
        .map_err(|e| format!("signal registration: {e}"))?;

    // Sample once immediately. Waiting a full interval would leave
    // `packetframe status` reporting "no snapshot" for the first 5 s of
    // every daemon's life — which is exactly when an operator who just
    // started it is looking.
    let mut next_poll = Instant::now();

    loop {
        for sig in signals.pending() {
            match sig {
                SIGHUP => {
                    let published = reconfigure_from_signal(
                        config_path,
                        state_dir,
                        modules,
                        not_attached,
                        module_gauges,
                        #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
                        allowlist,
                        #[cfg(feature = "vpp-offload")]
                        ix_nets,
                    );
                    // Only when it actually published: a rejected
                    // reload refreshed nothing, and skipping the next
                    // poll on its behalf ages the health file.
                    if published == Published::Yes {
                        next_poll = Instant::now() + MODULE_POLL_INTERVAL;
                    }
                }
                SIGTERM | SIGINT => {
                    tracing::info!(signal = sig, "termination requested");
                    return Ok(Termination::ExitPreserveAttach);
                }
                SIGUSR1 => {
                    tracing::warn!("SIGUSR1 received, breaker-triggered shutdown");
                    return Ok(Termination::BreakerTrip);
                }
                // `packetframe vpp restart`. Blocks this loop for as long
                // as vpp-offload takes to stop the old VPP (bounded by its
                // own budget), as a SIGHUP's reconfigure does.
                SIGUSR2 => restart_dataplane_from_signal(state_dir, modules),
                _ => {}
            }
        }

        let now = Instant::now();
        if now >= next_poll {
            crate::health::poll(state_dir, modules, not_attached, module_gauges);
            next_poll = now + MODULE_POLL_INTERVAL;
        }

        std::thread::sleep(SIGNAL_POLL);
    }
}

/// SIGHUP handler. Re-parses the config from `config_path` and calls
/// `Module::reconfigure` on each loaded module. Parse failures and
/// per-module reconfigure errors are logged and swallowed, a bad
/// SIGHUP never kills the running data plane. Writes an ack marker
/// to `state_dir/last-reconfigure.timestamp` for the
/// `packetframe reconfigure` CLI to poll.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn reconfigure_from_signal(
    config_path: &Path,
    state_dir: &Path,
    modules: &mut [(String, Box<dyn packetframe_common::module::Module>)],
    not_attached: &[crate::health::NotAttached],
    module_gauges: &std::sync::Mutex<String>,
    #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
    allowlist: &packetframe_common::fib::SharedPrefixes,
    #[cfg(feature = "vpp-offload")] ix_nets: &packetframe_common::fib::SharedPrefixes,
) -> Published {
    use packetframe_common::module::ModuleConfig;

    tracing::info!(config = %config_path.display(), "SIGHUP received; reconfiguring");

    let marker_path = state_dir.join(RECONFIGURE_MARKER_NAME);

    let new_config = match Config::from_file(config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "SIGHUP config parse failed; keeping current config");
            write_reconfigure_marker(&marker_path, &format!("ERR parse: {e}"));
            reconfigure_refused("parse", &e);
            return Published::No;
        }
    };

    // The membership invariant, on THIS path as well as at startup.
    //
    // `run` validates before attaching, and that used to be the only
    // check — which left the guard enforced on the path nobody uses to
    // turn steering on, and absent from the one the rollout actually
    // follows. The canary ladder is `steer off` everywhere, then flip
    // one port and SIGHUP. Without this, that flip diverts traffic while
    // other egress ports have no `port` line, and every destination
    // whose best path leaves through one of them is blackholed: exactly
    // the failure the rule was written for, reached through the
    // documented procedure.
    //
    // A refusal here changes nothing. The daemon keeps running the
    // configuration it already had, and the operator gets the reason
    // from `packetframe reconfigure` — which is the right outcome for a
    // config that would have diverted traffic into a hole.
    if let Err(e) = new_config.validate_fast_path() {
        tracing::error!(error = %e, "SIGHUP config is unsafe to apply; keeping current config");
        write_reconfigure_marker(&marker_path, &format!("ERR validate: {e}"));
        reconfigure_refused("validate", &e);
        return Published::No;
    }
    if let Err(e) = new_config.validate_vpp_offload() {
        tracing::error!(error = %e, "SIGHUP config is unsafe to apply; keeping current config");
        write_reconfigure_marker(&marker_path, &format!("ERR validate: {e}"));
        reconfigure_refused("validate", &e);
        return Published::No;
    }
    // Same rule for the guard section: every validator that runs at
    // startup must also run at reload, or SIGHUP silently applies a
    // config startup would refuse (the incident this comment block
    // exists to prevent).
    if let Err(e) = new_config.validate_guard() {
        tracing::error!(error = %e, "SIGHUP config is unsafe to apply; keeping current config");
        write_reconfigure_marker(&marker_path, &format!("ERR validate: {e}"));
        reconfigure_refused("validate", &e);
        return Published::No;
    }
    // And the neigh-snoop and flow-export sections, for the same reason.
    if let Err(e) = new_config
        .validate_neigh_snoop()
        .and_then(|()| new_config.validate_flow_export())
    {
        tracing::error!(error = %e, "SIGHUP config is unsafe to apply; keeping current config");
        write_reconfigure_marker(&marker_path, &format!("ERR validate: {e}"));
        reconfigure_refused("validate", &e);
        return Published::No;
    }

    // After the two refusals above and before the module loop: a
    // rejected reload changes nothing, including this, and a module
    // reconcile that is about to run at debug should say so under the
    // level the operator just asked for. Hot-reloading the level is the
    // point — raising to debug to watch a canary steer, or a route
    // mirror converge, must not cost a restart of the data plane.
    crate::logging::apply_config_level(new_config.global.log_level);
    crate::events_cli::warn_if_event_log_changed(&new_config.global);

    // Before the module loop, and for the WHOLE config rather than per
    // module. vpp-offload's steering target is derived from fast-path's
    // `allow-prefix` lines, which its own `ModuleConfig` does not
    // contain — so without this its `reconfigure` would re-derive the
    // steering plan from the allowlist as it was at startup, find it
    // unchanged, and report OK for a SIGHUP that changed nothing.
    //
    // Put back if fast-path refuses the reload (a restart-only change
    // refuses it before any map is touched): the modules reconfigured
    // after it must not act on prefixes it did not take. flow-export
    // always is, and its privacy profiles keep these local addresses
    // whole; vpp-offload's steering is when listed after it.
    #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
    let allowlist_before = allowlist.get();
    #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
    allowlist.publish(crate::feasibility::allowlist_from_config(&new_config));
    // The exchange LANs the same way, put back if neigh-snoop refuses the
    // reload: vpp-offload must not let routes wait on ranges the snooper
    // did not take.
    #[cfg(feature = "vpp-offload")]
    let ix_nets_before = ix_nets.get();
    #[cfg(feature = "vpp-offload")]
    ix_nets.publish(crate::feasibility::neigh_snoop_ix_nets_from_config(
        &new_config,
    ));

    let mut failures: Vec<String> = Vec::new();
    // Every one of these reaches the marker AND the event log: they are
    // produced together, so a case cannot reach one and not the other
    // (the not-attached ones once reached only the marker — review
    // finding on #289).
    let sections: Vec<&str> = new_config.modules.iter().map(|m| m.name.as_str()).collect();
    let running: Vec<&str> = modules.iter().map(|(n, _)| n.as_str()).collect();
    for (module, line) in module_set_failures(&sections, &running, not_attached) {
        tracing::warn!(module = %module, "reconfigure: {line}");
        reconfigure_failed(&module, &line);
        failures.push(line);
    }
    for (name, module) in modules.iter_mut() {
        let section = match new_config.modules.iter().find(|m| &m.name == name) {
            Some(s) => s,
            None => {
                tracing::warn!(
                    module = %name,
                    "module removed from config; reconfigure skipped (attach-set changes require restart)"
                );
                reconfigure_failed(name, &"removed from config (restart required)");
                failures.push(format!("{name}: removed from config (restart required)"));
                continue;
            }
        };
        let mcfg = ModuleConfig::new(section, &new_config.global);
        match module.reconfigure(&mcfg) {
            Ok(()) => Event::info(name, kind::RECONFIGURE_APPLIED).emit(),
            Err(e) => {
                tracing::warn!(module = %name, error = %e, "reconfigure failed");
                reconfigure_failed(name, &e);
                failures.push(format!("{name}: {e}"));
                #[cfg(any(feature = "vpp-offload", feature = "flow-export"))]
                if name == "fast-path" {
                    allowlist.publish(allowlist_before.clone());
                }
                #[cfg(feature = "vpp-offload")]
                if name == "neigh-snoop" {
                    ix_nets.publish(ix_nets_before.clone());
                }
            }
        }
    }

    // Refresh the health file BEFORE the marker, because the marker is
    // what `packetframe reconfigure` is waiting on — so by the time it
    // returns, `packetframe status` already reflects what just changed.
    //
    // Without this the two surfaces disagreed for up to
    // MODULE_POLL_INTERVAL: on the shadow (2026-08-11) a reconfigure
    // returned OK and logged `steering UP`, `ethtool` showed the rules
    // in the NIC, and `status` still read `steer off (staging state)`
    // from a five-second-old snapshot. An operator stepping a canary
    // ladder reads `status` immediately after `reconfigure`; a rollout
    // script does it faster than a human can.
    //
    // Same shape as the service's publish-before-answer rule, one layer
    // up: publish the observation, then answer the caller.
    crate::health::poll(state_dir, modules, not_attached, module_gauges);

    if failures.is_empty() {
        write_reconfigure_marker(&marker_path, "OK");
    } else {
        write_reconfigure_marker(
            &marker_path,
            &format!("ERR module: {}", failures.join("; ")),
        );
    }
    Published::Yes
}

/// The module-set half of a reload's verdict: every configured module
/// the reload cannot reach, as `(module, failure line)`. Running modules
/// are reconciled by the caller; a running module REMOVED from the config
/// is its business too, since it must skip that module's reconfigure.
///
/// - A section whose module failed at startup: not "added to config" —
///   it was configured all along, and calling it an addition would send
///   the operator looking for an edit they never made.
/// - A section with no loaded module: an addition. The module set is
///   fixed at startup, so it cannot be constructed here; without this,
///   adding `module guard` and reloading wrote an OK marker while no
///   guard existed (review finding, PR #206).
/// - A module that failed at startup and is now gone from the config:
///   still carried, and reported Degraded, until a restart.
#[cfg(feature = "fast-path")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn module_set_failures(
    sections: &[&str],
    running: &[&str],
    not_attached: &[crate::health::NotAttached],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for section in sections {
        if let Some(f) = not_attached.iter().find(|f| f.module == *section) {
            out.push((
                f.module.clone(),
                crate::health::not_attached_reconfigure_line(f),
            ));
        } else if !running.contains(section) {
            out.push((
                section.to_string(),
                format!("{section}: added to config (restart required)"),
            ));
        }
    }
    for f in not_attached {
        if !sections.contains(&f.module.as_str()) {
            out.push((
                f.module.clone(),
                crate::health::not_attached_removed_line(f),
            ));
        }
    }
    out
}

#[cfg(all(test, feature = "fast-path"))]
mod module_set_tests {
    use super::module_set_failures;
    use crate::health::NotAttached;

    #[test]
    fn every_unreachable_module_is_named_with_its_reason() {
        let failed = NotAttached {
            module: "vpp-offload".into(),
            reason: "hugepages unavailable".into(),
            metrics: String::new(),
        };
        // Configured but never attached, and a brand-new section.
        let got = module_set_failures(
            &["fast-path", "vpp-offload", "guard"],
            &["fast-path"],
            std::slice::from_ref(&failed),
        );
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].0, "vpp-offload");
        assert!(got[0].1.contains("hugepages unavailable"), "{}", got[0].1);
        assert!(got[0].1.contains("failed to come up"), "{}", got[0].1);
        assert_eq!(got[1].0, "guard");
        assert!(got[1].1.contains("added to config"), "{}", got[1].1);

        // The failed module's section removed: still reported, by name.
        let got = module_set_failures(&["fast-path"], &["fast-path"], &[failed]);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0].0, "vpp-offload");
        assert!(got[0].1.contains("removed from config"), "{}", got[0].1);

        // Nothing unreachable: nothing reported.
        assert!(module_set_failures(&["fast-path"], &["fast-path"], &[]).is_empty());
    }
}

/// A SIGHUP whose config was refused whole: nothing from it applied.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn reconfigure_refused(stage: &str, why: &dyn std::fmt::Display) {
    Event::error(DAEMON_MODULE, kind::RECONFIGURE_REFUSED)
        .field("stage", stage)
        .detail(format!("{why}; keeping the running config"))
        .emit();
}

/// One module that did not apply a SIGHUP's config (every other module
/// did; nothing is rolled back).
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn reconfigure_failed(module: &str, why: &dyn std::fmt::Display) {
    Event::warn(module, kind::RECONFIGURE_FAILED)
        .detail(why.to_string())
        .emit();
}

/// Whether a reconfigure attempt refreshed the health file.
///
/// A rejected reload returns before publishing anything, so the caller
/// must NOT postpone its own poll on the strength of it — doing that
/// let a bad config arriving just before a scheduled poll age health by
/// nearly two intervals, and a config that kept failing suppress
/// polling for as long as it kept failing (review finding).
#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
enum Published {
    Yes,
    No,
}

/// Append a timestamp + status line to the reconfigure marker file.
/// Non-fatal on I/O error, the SIGHUP handler still completed its
/// real work; the marker is just a hint to the CLI ack-poller.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn write_reconfigure_marker(path: &Path, status: &str) {
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let body = format!("{} {}\n", crate::scrub::scrub_control_chars(status), now_ns);
    if let Err(e) = write_file_no_follow(path, &body) {
        tracing::warn!(error = %e, path = %path.display(), "could not write marker");
    }
}

/// Write `body` to `path` atomically (temp file, fsync, rename), with the
/// same dirfd discipline as `write_state_record`: this runs as root, and
/// a path resolved whole would follow an intermediate symlink to
/// wherever it points.
#[cfg(target_os = "linux")]
fn write_file_no_follow(path: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?;
    let dir = create_and_open_dir_no_follow(parent)?;
    let tmp = format!("{name}.tmp");
    {
        let mut f = openat_excl_with_retry(&dir, &tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
    }
    renameat_within(&dir, &tmp, name)
}

/// A request id as `packetframe vpp restart` writes it: short, and only
/// characters that need no escaping in a log line or a marker.
#[cfg(target_os = "linux")]
fn valid_restart_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Read and remove the restart request the CLI left in `state_dir`.
///
/// Through the descriptor-walked primitives every state record uses, so
/// no component of the path is re-resolved between the check and the
/// read or the unlink: only a root-owned file, in a directory only root
/// can write, is acted on, and at most a line's worth of it.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn take_restart_request(state_dir: &Path) -> Result<String, String> {
    use packetframe_common::statefile::{read_owned_no_follow, OwnedReadError};
    let path = state_dir.join(VPP_RESTART_REQUEST_NAME);
    let read = read_owned_no_follow(&path, 256);
    // Consumed whatever it held: a request that could not be read must
    // not be answered by the next SIGUSR2 either.
    let _ = remove_state_record(&path);
    let bytes = match read {
        Ok(Some(b)) => b,
        Ok(None) => return Err(format!("no restart request at {}", path.display())),
        Err(OwnedReadError::Untrusted(why)) => {
            return Err(format!("{} is not trusted: {why}", path.display()))
        }
        Err(OwnedReadError::TooLarge { len, max }) => {
            return Err(format!("{} is {len} bytes, over {max}", path.display()))
        }
        Err(OwnedReadError::Io(e)) => return Err(format!("reading {}: {e}", path.display())),
    };
    let id = String::from_utf8_lossy(&bytes).trim().to_string();
    if !valid_restart_id(&id) {
        return Err(format!("malformed restart request in {}", path.display()));
    }
    Ok(id)
}

/// SIGUSR2: `packetframe vpp restart`. Hands the request to vpp-offload
/// and writes its answer where the CLI waits for it. A SIGUSR2 with no
/// request on file (a stray `kill`) is logged and changes nothing.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn restart_dataplane_from_signal(
    state_dir: &Path,
    modules: &mut [(String, Box<dyn packetframe_common::module::Module>)],
) {
    let marker = state_dir.join(VPP_RESTART_MARKER_NAME);
    let id = match take_restart_request(state_dir) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(error = %e, "SIGUSR2 without a usable VPP restart request; ignored");
            return;
        }
    };
    tracing::info!(request = %id, "VPP restart requested");
    let answer = match modules.iter_mut().find(|(name, _)| name == "vpp-offload") {
        None => Err("vpp-offload is not running in this daemon".to_string()),
        Some((_, m)) => m.restart_dataplane(&id).map_err(|e| e.to_string()),
    };
    let status = match &answer {
        Ok(message) => format!("OK {id} {message}"),
        Err(e) => format!("ERR {id} {e}"),
    };
    write_reconfigure_marker(&marker, &status);
}

/// CLI entry for `packetframe reconfigure <config>`. Reads the
/// daemon's PID file from the configured `state-dir`, validates the
/// running process, sends SIGHUP, and polls the ack-marker for up to
/// 5s. See [`ReconfigureError`] for the failure axes.
#[cfg(target_os = "linux")]
pub fn reconfigure(config_path: &Path) -> Result<(), ReconfigureError> {
    let config = Config::from_file(config_path)
        .map_err(|e| ReconfigureError::Io(format!("config parse: {e}")))?;
    let state_dir = &config.global.state_dir;
    let pid_path = state_dir.join(PIDFILE_NAME);
    let marker_path = state_dir.join(RECONFIGURE_MARKER_NAME);

    // /proc/<pid>/exe cross-check defends against a stale PID file
    // pointing at a recycled PID. We previously consulted
    // /proc/<pid>/comm, but `comm` is user-settable via
    // `prctl(PR_SET_NAME)`, any local user could rename a process
    // to "packetframe" and be the target of the SIGHUP a root
    // reconfigure issues. The kernel publishes /proc/<pid>/exe as a
    // symlink to the process's executable inode and that link is not
    // user-writable; readlink-comparing it against our own
    // current_exe is a real identity check rather than a name match.
    // See the May 2026 audit Slice 4 finding.
    // The pid to signal comes FROM the check, not from a second read
    // of the same file. Reading twice let a concurrent restart swap the
    // record in between, so the check could validate the replacement
    // while the signal went to the pid the first read captured — a
    // recycled process, as root (review finding).
    let pid = match crate::daemon_presence::presence_of(
        &pid_path,
        &state_dir.join(IDENTITY_NAME),
        |p| is_daemon_process(p as libc::pid_t),
        scan_for_running_daemon,
    ) {
        crate::daemon_presence::DaemonPresence::Running { pid } => pid as libc::pid_t,
        crate::daemon_presence::DaemonPresence::Gone { why } => {
            return Err(ReconfigureError::DaemonNotRunning(format!(
                "no daemon to reconfigure: {why} (stale pidfile at {}?)",
                pid_path.display()
            )));
        }
        // A pid we cannot identify is one we must not signal. The old
        // check reported this as "not a packetframe process", which was
        // also how it read a LIVE daemon whenever this CLI ran from a
        // different path than it — so the canary lever failed during
        // exactly the upgrade it was meant to drive.
        crate::daemon_presence::DaemonPresence::Unknown { why } => {
            return Err(ReconfigureError::DaemonNotRunning(format!(
                "cannot confirm the daemon named by {} ({why}); refusing to signal it",
                pid_path.display()
            )));
        }
    };

    // Snapshot the marker mtime (or NotFound) before signaling so we
    // can detect "changed since SIGHUP."
    let pre_mtime = marker_mtime(&marker_path);

    // SIGHUP. The daemon's signal loop picks it up synchronously and
    // either reconciles or logs+writes ERR.
    let rc = unsafe { libc::kill(pid, libc::SIGHUP) };
    if rc != 0 {
        return Err(ReconfigureError::Io(format!(
            "kill -HUP {pid}: {}",
            std::io::Error::last_os_error()
        )));
    }

    // Poll for up to 5s.
    let start = std::time::Instant::now();
    let timeout = std::time::Duration::from_millis(RECONFIGURE_TIMEOUT_MS);
    let interval = std::time::Duration::from_millis(RECONFIGURE_POLL_INTERVAL_MS);
    loop {
        let now_mtime = marker_mtime(&marker_path);
        if now_mtime != pre_mtime && now_mtime.is_some() {
            // The daemon ack'd. Read the body to distinguish OK from
            // a parse-error or per-module reconcile failure.
            return match std::fs::read_to_string(&marker_path) {
                Ok(body) => parse_reconfigure_marker(&body),
                Err(e) => Err(ReconfigureError::Io(format!(
                    "read marker {}: {e}",
                    marker_path.display()
                ))),
            };
        }
        if start.elapsed() >= timeout {
            return Err(ReconfigureError::Timeout);
        }
        std::thread::sleep(interval);
    }
}

/// Non-Linux stub. The daemon can't actually run on non-Linux hosts
/// (XDP is Linux-only), so reconfigure has nothing to talk to.
#[cfg(not(target_os = "linux"))]
pub fn reconfigure(_config_path: &Path) -> Result<(), ReconfigureError> {
    Err(ReconfigureError::Io(
        "reconfigure is Linux-only, the daemon cannot run on this host".into(),
    ))
}

/// Whether `pid` catches `sig` (`SigCgt` in `/proc/<pid>/status`). A
/// daemon from before `packetframe vpp restart` leaves SIGUSR2 at its
/// default disposition, which terminates the process: sending it one
/// would stop the daemon instead of restarting VPP.
#[cfg(target_os = "linux")]
fn catches_signal(pid: libc::pid_t, sig: libc::c_int) -> Result<bool, String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("reading /proc/{pid}/status: {e}"))?;
    caught_in_status(&status, sig).ok_or_else(|| format!("no SigCgt in /proc/{pid}/status"))
}

#[cfg(target_os = "linux")]
fn caught_in_status(status: &str, sig: libc::c_int) -> Option<bool> {
    let mask = status
        .lines()
        .find_map(|l| l.strip_prefix("SigCgt:"))
        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())?;
    Some((1..=64).contains(&sig) && mask & (1u64 << (sig - 1)) != 0)
}

/// Why `packetframe vpp restart` did not get an answer that it began.
#[derive(Debug, PartialEq, Eq)]
pub enum VppRestartError {
    /// Nothing was changed: refused by the daemon, or never delivered.
    Refused(String),
    /// Delivered, and no answer came: it may have gone ahead.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Unknown(String),
}

/// CLI entry for `packetframe vpp restart`: leave request `id` for the
/// daemon named by the PID file, signal it, and wait for its answer —
/// which comes once the old VPP is stopped. `Ok` carries the daemon's
/// account of what follows.
#[cfg(target_os = "linux")]
pub fn vpp_restart(config_path: &Path, id: &str) -> Result<String, VppRestartError> {
    use VppRestartError::{Refused, Unknown};
    if !valid_restart_id(id) {
        return Err(Refused(format!("malformed request id `{id}`")));
    }
    let config =
        Config::from_file(config_path).map_err(|e| Refused(format!("config parse: {e}")))?;
    let state_dir = &config.global.state_dir;
    let pid_path = state_dir.join(PIDFILE_NAME);
    let marker_path = state_dir.join(VPP_RESTART_MARKER_NAME);
    let pid = match crate::daemon_presence::presence_of(
        &pid_path,
        &state_dir.join(IDENTITY_NAME),
        |p| is_daemon_process(p as libc::pid_t),
        scan_for_running_daemon,
    ) {
        crate::daemon_presence::DaemonPresence::Running { pid } => pid as libc::pid_t,
        crate::daemon_presence::DaemonPresence::Gone { why } => {
            return Err(Refused(format!("no daemon is running: {why}")));
        }
        crate::daemon_presence::DaemonPresence::Unknown { why } => {
            return Err(Refused(format!(
                "cannot confirm the daemon named by {} ({why}); refusing to signal it",
                pid_path.display()
            )));
        }
    };
    // One request in flight at a time (see VPP_RESTART_LOCK_NAME). Held
    // until this function returns.
    let _serial = lock_restart_requests(state_dir).map_err(Refused)?;
    // Signalled through a pidfd, validated AFTER it is opened: the pidfd
    // pins the process, so a daemon that exited and had its pid recycled
    // since the presence check fails the check below (another process
    // behind the pid) or the send (ESRCH), never signals the newcomer.
    let pidfd = PidFd::open(pid).map_err(|e| Refused(format!("pidfd_open({pid}): {e}")))?;
    if !is_daemon_process(pid) {
        return Err(Refused(format!(
            "pid {pid} is no longer the daemon; nothing was signalled"
        )));
    }
    match catches_signal(pid, libc::SIGUSR2) {
        Ok(true) => {}
        Ok(false) => {
            return Err(Refused(format!(
                "the running daemon (pid {pid}) predates `packetframe vpp restart` and would \
                 exit on its signal; restart PacketFrame on this version first"
            )))
        }
        Err(e) => {
            return Err(Refused(format!(
                "cannot tell whether the daemon handles the request: {e}"
            )))
        }
    }
    write_file_no_follow(
        &state_dir.join(VPP_RESTART_REQUEST_NAME),
        &format!("{id}\n"),
    )
    .map_err(|e| Refused(format!("writing the restart request: {e}")))?;
    if let Err(e) = pidfd.send(libc::SIGUSR2) {
        let _ = remove_state_record(&state_dir.join(VPP_RESTART_REQUEST_NAME));
        return Err(Refused(format!("signalling the daemon (pid {pid}): {e}")));
    }
    let start = std::time::Instant::now();
    let interval = std::time::Duration::from_millis(RECONFIGURE_POLL_INTERVAL_MS);
    loop {
        if let Ok(body) = std::fs::read_to_string(&marker_path) {
            if let Some(answer) = parse_restart_marker(&body, id) {
                return answer.map_err(Refused);
            }
        }
        if start.elapsed() >= VPP_RESTART_ACK_TIMEOUT {
            return Err(Unknown(format!(
                "no answer from the daemon within {}s, so the restart may have gone ahead; \
                 `packetframe events --module vpp-offload` records what it did with request {id}",
                VPP_RESTART_ACK_TIMEOUT.as_secs()
            )));
        }
        std::thread::sleep(interval);
    }
}

/// Take the exclusive restart-request lock in `state_dir`, through the
/// descriptor walk every state record uses. Refuses rather than waits: a
/// second operator is better told than queued behind a restart they did
/// not see start.
#[cfg(target_os = "linux")]
fn lock_restart_requests(state_dir: &Path) -> Result<std::fs::File, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let dir = create_and_open_dir_no_follow(state_dir)
        .map_err(|e| format!("opening {}: {e}", state_dir.display()))?;
    let name = std::ffi::CString::new(VPP_RESTART_LOCK_NAME).expect("no NUL in a constant");
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(format!(
            "opening {}: {}",
            state_dir.join(VPP_RESTART_LOCK_NAME).display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `fd` was just returned by openat and is owned by nothing else.
    let f = unsafe { std::fs::File::from_raw_fd(fd) };
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            "another `packetframe vpp restart` is waiting for the daemon's answer; let it \
             finish, then run this again"
                .to_string()
        } else {
            format!("locking {}: {e}", VPP_RESTART_LOCK_NAME)
        });
    }
    Ok(f)
}

/// A process handle that cannot come to name another process.
#[cfg(target_os = "linux")]
struct PidFd(std::fs::File);

#[cfg(target_os = "linux")]
impl PidFd {
    fn open(pid: libc::pid_t) -> std::io::Result<Self> {
        use std::os::fd::FromRawFd;
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor from pidfd_open, owned by nothing else.
        Ok(Self(unsafe {
            std::fs::File::from_raw_fd(fd as libc::c_int)
        }))
    }

    fn send(&self, sig: libc::c_int) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.0.as_raw_fd(),
                sig,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn vpp_restart(_config_path: &Path, _id: &str) -> Result<String, VppRestartError> {
    Err(VppRestartError::Refused(
        "vpp restart is Linux-only, the daemon cannot run on this host".into(),
    ))
}

/// The daemon's answer to request `id`, or `None` while the marker holds
/// another request's (or none yet).
#[cfg(target_os = "linux")]
fn parse_restart_marker(body: &str, id: &str) -> Option<Result<String, String>> {
    let line = body.trim();
    let (ok, rest) = match line.strip_prefix("OK ") {
        Some(r) => (true, r),
        None => (false, line.strip_prefix("ERR ")?),
    };
    let (theirs, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    if theirs != id {
        return None;
    }
    let message = match rest.rsplit_once(' ') {
        Some((head, tail)) if tail.chars().all(|c| c.is_ascii_digit()) => head,
        _ if rest.chars().all(|c| c.is_ascii_digit()) => "",
        _ => rest,
    }
    .to_string();
    Some(if ok { Ok(message) } else { Err(message) })
}

/// Whether `pid`'s executable could be a packetframe daemon — this
/// build's binary, or another copy of it deployed elsewhere.
///
/// Path equality alone answers "is it MY binary", which is exactly the
/// question that made every check in this module wrong during an
/// upgrade. A daemon from the previous bundle lives at a different
/// path, so an exe-path scan cannot see it, and a scan that cannot see
/// it must not be read as proving it absent.
///
/// So the basename counts too, and ONLY for finding. A false positive
/// here refuses a `detach` and names the pid, which an operator can
/// look at and resolve; a false negative unlinks pins under a live
/// daemon, which is the 2026-04-21 outage. Those are not symmetric.
///
/// This deliberately widens what the May 2026 audit narrowed, and not
/// as far back. That finding was about `comm`, settable to anything by
/// any local process via `prctl` with no file involved. Matching
/// `/proc/<pid>/exe`'s basename requires actually controlling a binary
/// named `packetframe`, exec'ing it, and carrying `run` in argv — and
/// the worst it buys is a refusal that says which pid to look at.
#[cfg(target_os = "linux")]
fn proc_exe_looks_like_a_daemon(pid: libc::pid_t) -> bool {
    if proc_exe_matches_current(pid) {
        return true;
    }
    let Ok(target) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    // The kernel appends ` (deleted)` once the inode is unlinked, which
    // is the state an upgraded-in-place daemon is in.
    let target = target.to_string_lossy();
    let target = target.strip_suffix(" (deleted)").unwrap_or(&target);
    // Equal names, or a versioned sibling: `packetframe-v2` alongside
    // `packetframe-v1` is a real packaging shape, and the identity path
    // says elsewhere that a renamed binary is legitimate — so a scan
    // that demanded exact equality contradicted it, and missed the
    // daemon it exists to find (review finding).
    //
    // The residual limit, stated rather than papered over: a daemon
    // deployed under a name sharing no prefix with ours is NOT found
    // here. Nothing short of trusting argv could find it, and argv is
    // what the May 2026 audit rejected — any local process could then
    // block `detach` at will. The pid record is what covers that case;
    // this scan is the backstop for when there is none.
    match (Path::new(target).file_name(), current.as_path().file_name()) {
        (Some(a), Some(b)) => {
            let (a, b) = (a.to_string_lossy(), b.to_string_lossy());
            a == b || (a.starts_with("packetframe") && b.starts_with("packetframe"))
        }
        _ => false,
    }
}

/// Whether `pid` is a packetframe DAEMON: our binary (or another copy
/// of it), running the `run` subcommand.
///
/// One predicate, because the scan and the record path must ask the
/// same question. They did not: the scan filtered argv for `run`, while
/// the legacy record path took a bare executable match — so a stale
/// pid-only file whose pid had been reused by a long `packetframe
/// probe` from another bundle read as `Running`, and `reconfigure`
/// SIGHUPed the probe (review finding).
///
/// Reading argv is sound only after the executable check: a spoofed
/// `run` on its own proves nothing, which is why `comm` was rejected
/// for this to begin with.
#[cfg(target_os = "linux")]
fn is_daemon_process(pid: libc::pid_t) -> bool {
    daemon_process_verdict(pid) == Some(true)
}

/// The same question, keeping "could not tell" apart from "no".
///
/// `None` means a read failed for a reason other than the process
/// having exited: the answer is unavailable, not negative. The scan
/// needs that distinction because its negative is what licenses a
/// destructive `detach`; `is_daemon_process` does not, because there
/// an unavailable answer already falls through to `Unknown`.
#[cfg(target_os = "linux")]
fn daemon_process_verdict(pid: libc::pid_t) -> Option<bool> {
    // Not knowing our OWN path makes every comparison below vacuous, so
    // it is unavailability rather than a mismatch — for every pid at
    // once, which is why the scan cannot conclude anything at all.
    std::env::current_exe().ok()?;
    if !proc_exe_looks_like_a_daemon(pid) {
        // Distinguish "the exe link says it is something else" from
        // "the exe link could not be read at all". A process that has
        // exited takes its whole `/proc` entry with it and is a plain
        // no; anything else (EACCES on a hardened kernel, EPERM under
        // a non-root caller) is unreadable.
        return match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(_) => Some(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
            Err(_) => None,
        };
    }
    // BYTES: `read_to_string` rejects the whole cmdline if any argument
    // is not UTF-8, and a `--config` path may legally contain arbitrary
    // bytes.
    // The SUBCOMMAND SLOT, not anywhere in argv. `any` matched a probe
    // run as `packetframe probe --iface run ...` on an interface named
    // `run` — which then reads as a daemon, takes SIGHUP from
    // `reconfigure`, and blocks `detach` (review finding). `struct Cli`
    // carries nothing but the subcommand, so clap accepts no global
    // options before it and argv[1] is where `run` must be.
    match std::fs::read(format!("/proc/{pid}/cmdline")) {
        Ok(cmdline) => Some(cmdline.split(|b| *b == 0).nth(1) == Some(b"run".as_slice())),
        // Gone between the two reads: not a daemon, and not a mystery.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        // It runs our binary and its argv cannot be read. The only
        // question left is the only one unanswerable, so this is not a
        // process the scan may report as harmless.
        Err(_) => None,
    }
}

/// Search the process table for a running daemon.
///
/// This was `daemon_pid`, and its answer was read as "no daemon is
/// running" whenever it came back empty — which is false for any daemon
/// started from a different path, i.e. during every upgrade, and is how
/// `detach` walked past its own guard. Its positive is still sound and
/// still useful: a process running this binary IS a daemon worth
/// refusing to detach under, even when no pid file names it (a failed
/// record write leaves exactly that).
///
/// So it reports THREE answers rather than an `Option`. `NoneFound`
/// still is not proof of absence — a differently named daemon is
/// invisible to `proc_exe_looks_like_a_daemon` — but it does assert
/// that the table was walked and every process in it examined, which
/// is the part `Option::None` was silently standing in for.
///
/// `/proc/<pid>/exe` rather than `comm`, which is user-settable via
/// `prctl` — the May 2026 audit Slice 4 finding.
#[cfg(target_os = "linux")]
fn scan_for_running_daemon() -> crate::daemon_presence::Scan {
    use crate::daemon_presence::Scan;
    let self_pid = std::process::id();
    let dir = match std::fs::read_dir("/proc") {
        Ok(dir) => dir,
        Err(e) => return Scan::Inconclusive(format!("/proc could not be listed: {e}")),
    };
    // Counted, never skipped. Each is a process the scan cannot vouch
    // for, and this scan's NEGATIVE is what licenses `detach` to unlink
    // pins — so an unexaminable process has to reach the caller rather
    // than quietly leave the total looking complete.
    let mut unexamined = 0usize;
    for entry in dir {
        let Ok(entry) = entry else {
            unexamined += 1;
            continue;
        };
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        match daemon_process_verdict(pid as libc::pid_t) {
            Some(true) => return Scan::Found(pid as i32),
            Some(false) => {}
            None => unexamined += 1,
        }
    }
    if unexamined > 0 {
        return Scan::Inconclusive(format!(
            "{unexamined} process(es) in /proc could not be examined"
        ));
    }
    Scan::NoneFound
}

/// Read /proc/<pid>/exe as a symlink and compare against the
/// canonicalized path of the currently running `packetframe`
/// executable. The kernel sets /proc/<pid>/exe to point at the
/// process's executable inode; the link is not writable from
/// userspace, which makes this a real identity check (unlike
/// /proc/<pid>/comm which any local user can spoof via
/// `prctl(PR_SET_NAME)`).
///
/// Handles the `(deleted)` suffix the kernel appends when the
/// executable file has been unlinked after the process started
/// (rolling upgrade), we accept the match if the prefix agrees.
///
/// Returns false on any I/O error or mismatch, the caller treats
/// that as "PID is not our process."
#[cfg(target_os = "linux")]
fn proc_exe_matches_current(pid: libc::pid_t) -> bool {
    let Ok(target) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    let Ok(current) = std::env::current_exe() else {
        return false;
    };
    let current = current.canonicalize().unwrap_or(current);
    // Strip a trailing ` (deleted)` from the target, the kernel
    // appends that when the inode has been unlinked since exec, e.g.
    // during a `cargo install --force` upgrade.
    let target_str = target.to_string_lossy();
    let target_clean = target_str.strip_suffix(" (deleted)").unwrap_or(&target_str);
    Path::new(target_clean) == current.as_path()
}

/// Modified time of the marker file, in (secs, nanos). `None` if the
/// file doesn't exist, used to detect "freshly written since
/// SIGHUP." Any non-NotFound error is treated as "no observation,"
/// which causes the poller to keep waiting until timeout.
#[cfg(target_os = "linux")]
fn marker_mtime(path: &Path) -> Option<(i64, u32)> {
    let meta = std::fs::metadata(path).ok()?;
    let m = meta.modified().ok()?;
    let dur = m.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some((dur.as_secs() as i64, dur.subsec_nanos()))
}

/// Parse the marker body, `OK <ns>` or `ERR <category>: <message>`.
#[cfg(target_os = "linux")]
fn parse_reconfigure_marker(body: &str) -> Result<(), ReconfigureError> {
    let trimmed = body.trim();
    if let Some(rest) = trimmed.strip_prefix("OK ") {
        // Rest is just the timestamp; we don't use it.
        let _ = rest;
        Ok(())
    } else if let Some(rest) = trimmed.strip_prefix("ERR ") {
        // Drop the trailing nanosecond stamp the writer appends. Without
        // this every rejection an operator reads ends in a 19-digit
        // number glued to the last word of the sentence, which reads as
        // part of the diagnostic — observed on the first real reconfigure
        // refusal. Only stripped when the tail actually is a number, so a
        // truncated or hand-edited marker still shows what it holds.
        let message = match rest.rsplit_once(' ') {
            Some((head, tail)) if !head.is_empty() && tail.chars().all(|c| c.is_ascii_digit()) => {
                head
            }
            _ => rest,
        };
        // `module:` is the one category written after the module loop ran.
        Err(match message.strip_prefix("module: ") {
            Some(failed) => ReconfigureError::PartiallyApplied(failed.to_string()),
            None => ReconfigureError::DaemonRejected(message.to_string()),
        })
    } else {
        // Marker exists but doesn't match the expected format.
        Err(ReconfigureError::Io(format!(
            "unexpected marker content: {trimmed}"
        )))
    }
}

pub fn detach(
    config: Option<&Path>,
    all: bool,
    keep_vpp: bool,
    drop_ledger: bool,
) -> Result<(), String> {
    let result = detach_as(config, all, keep_vpp, drop_ledger, DetachCaller::Operator);
    events::shutdown();
    result
}

/// Who asked for a detach, as the `detach` event's `trigger` records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetachCaller {
    /// `packetframe detach`.
    Operator,
    /// A starting daemon clearing the pins of one that is gone (a crash,
    /// `kill -9`, or a stop with no detach after it), as
    /// `detach --keep-vpp` would — see `clear_pins_of_a_gone_daemon`.
    Start,
}

impl DetachCaller {
    fn label(self) -> &'static str {
        match self {
            DetachCaller::Operator => "operator",
            DetachCaller::Start => "start",
        }
    }
}

/// Whether `presence` lets a detach unlink pins: only positive evidence
/// that no daemon is running does, because unlinking pins under a live
/// daemon leaves its programs attached through its open FDs while
/// reporting success.
///
/// One exception, for a starting daemon only: a record naming
/// `self_pid` is the gone daemon's pid handed to its replacement, which
/// has written no record of its own yet. Nothing else holds that pid.
fn detach_allowed(
    presence: crate::daemon_presence::DaemonPresence,
    caller: DetachCaller,
    self_pid: i32,
) -> Result<(), String> {
    use crate::daemon_presence::DaemonPresence;
    match presence {
        DaemonPresence::Gone { .. } => Ok(()),
        DaemonPresence::Running { pid } if caller == DetachCaller::Start && pid == self_pid => {
            Ok(())
        }
        DaemonPresence::Running { pid } => Err(format!(
            "a `packetframe run` daemon is still running (pid {pid}); \
             stop it first (e.g. `kill {pid}`) before detaching. \
             Detach unlinks bpffs pins, but the kernel-side bpf_link \
             holds refs through the daemon's open FDs, both have to \
             be released for the iface to actually detach."
        )),
        DaemonPresence::Unknown { why } => Err(format!(
            "cannot confirm no `packetframe run` daemon is running ({why}); refusing to \
             detach. Unlinking pins under a live daemon leaves the program attached \
             through its open FDs while reporting success. Stop the daemon, or remove \
             a stale pid file if you have established there is none."
        )),
    }
}

#[cfg(test)]
mod detach_allowed_tests {
    use super::{detach_allowed, DetachCaller};
    use crate::daemon_presence::DaemonPresence;

    fn running(pid: i32) -> DaemonPresence {
        DaemonPresence::Running { pid }
    }

    #[test]
    fn a_gone_daemon_lets_either_caller_detach() {
        for caller in [DetachCaller::Operator, DetachCaller::Start] {
            let gone = DaemonPresence::Gone {
                why: "no such process".into(),
            };
            assert!(detach_allowed(gone, caller, 100).is_ok());
        }
    }

    #[test]
    fn a_running_daemon_refuses_either_caller() {
        for caller in [DetachCaller::Operator, DetachCaller::Start] {
            let e = detach_allowed(running(42), caller, 100).unwrap_err();
            assert!(e.contains("pid 42"), "{e}");
        }
    }

    #[test]
    fn unknown_refuses_either_caller() {
        for caller in [DetachCaller::Operator, DetachCaller::Start] {
            let unknown = DaemonPresence::Unknown {
                why: "unreadable".into(),
            };
            assert!(detach_allowed(unknown, caller, 100).is_err());
        }
    }

    #[test]
    fn only_a_start_may_pass_a_record_naming_itself() {
        assert!(detach_allowed(running(100), DetachCaller::Start, 100).is_ok());
        assert!(detach_allowed(running(100), DetachCaller::Operator, 100).is_err());
    }

    #[test]
    fn the_event_names_who_asked() {
        assert_eq!(DetachCaller::Operator.label(), "operator");
        assert_eq!(DetachCaller::Start.label(), "start");
    }
}

/// `detach` without closing the event log at the end, which a daemon
/// calling it at start still needs.
fn detach_as(
    config: Option<&Path>,
    all: bool,
    keep_vpp: bool,
    drop_ledger: bool,
    caller: DetachCaller,
) -> Result<(), String> {
    // Refuse to detach while a `packetframe run` daemon is live. The
    // daemon holds PinnedLink FDs in-process; unlinking the bpffs pin
    // paths alone doesn't drop the kernel-side bpf_link refcount, so
    // the XDP program stays attached even after `detach` claims
    // success. The operator needs to SIGTERM/kill the daemon first.
    // Confirmed outage-adjacent on the reference EFG 2026-04-21, the
    // detach ran, reported clean, but `ip link show` still had
    // `xdpgeneric` attached.
    // `config_has_vpp` decides whether a SCOPED detach may touch VPP.
    //
    // `--all` means "tear down modules beyond those in the supplied config",
    // so `detach --config fast-path-only.conf` must leave the VPP dataplane
    // alone — the first version of this teardown ran unconditionally and
    // would have terminated a VPP the operator never asked about, purely
    // because it shares the state dir.
    let parsed = config
        .map(|p| Config::from_file(p).map_err(|e| format!("config parse: {e}")))
        .transpose()?;
    let (
        bpffs_root,
        state_dir,
        settle_time,
        config_has_fast_path,
        config_has_vpp,
        config_has_guard,
        config_has_neigh_snoop,
        config_has_flow_export,
    ) = match parsed.clone() {
        Some(c) => {
            let has_fast_path = c.modules.iter().any(|m| m.name == "fast-path");
            let has_vpp = c.modules.iter().any(|m| m.name == "vpp-offload");
            let has_guard = c.modules.iter().any(|m| m.name == "guard");
            let has_neigh_snoop = c.modules.iter().any(|m| m.name == "neigh-snoop");
            let has_flow_export = c.modules.iter().any(|m| m.name == "flow-export");
            (
                c.global.bpffs_root,
                c.global.state_dir,
                c.global.attach_settle_time,
                has_fast_path,
                has_vpp,
                has_guard,
                has_neigh_snoop,
                has_flow_export,
            )
        }
        // No config at all: nothing scopes the request. fast-path is
        // torn down (the historical bare-`detach` recovery semantics);
        // only `--all` authorises reaching past it.
        None => (
            PathBuf::from(packetframe_common::config::DEFAULT_BPFFS_ROOT),
            PathBuf::from(packetframe_common::config::DEFAULT_STATE_DIR),
            packetframe_common::config::DEFAULT_ATTACH_SETTLE_TIME,
            true,
            false,
            false,
            false,
            false,
        ),
    };

    // Positive evidence of ABSENCE, not merely failure to find a
    // match. `daemon_pid()` answered by scanning /proc for a process
    // running this CLI's own executable path, so a detach run from a
    // freshly deployed bundle — the shape every upgrade has — found
    // nothing and proceeded straight past this guard, under a live
    // daemon. That is the outage this refusal exists to prevent, and
    // it was reachable exactly when someone was upgrading.
    #[cfg(target_os = "linux")]
    let presence = crate::daemon_presence::presence_of(
        &state_dir.join(PIDFILE_NAME),
        &state_dir.join(IDENTITY_NAME),
        |p| is_daemon_process(p as libc::pid_t),
        scan_for_running_daemon,
    );
    #[cfg(not(target_os = "linux"))]
    let presence = crate::daemon_presence::DaemonPresence::Gone {
        why: "no /proc on this platform; nothing could be attached".into(),
    };
    detach_allowed(presence, caller, std::process::id() as i32)?;

    // Where this detach looks, and why: every record it acts on (VPP's
    // state file, the pin registry, the route ledger) is found there.
    tracing::info!(
        state_dir = %state_dir.display(),
        bpffs_root = %bpffs_root.display(),
        config = %config.map_or_else(
            || "none (built-in defaults)".to_string(),
            |p| p.display().to_string()
        ),
        "detach: reading state from"
    );

    // Only now, with no daemon to share the file with: a teardown is one
    // of the transitions the event log exists to keep.
    let log_global = parsed.as_ref().map_or_else(
        || packetframe_common::config::GlobalConfig {
            state_dir: state_dir.clone(),
            ..Default::default()
        },
        |c| c.global.clone(),
    );
    crate::events_cli::install_from(&log_global);

    // Checked before anything is torn down, so a refusal leaves the box
    // exactly as the stop left it.
    //
    // A start clearing a gone daemon's pins skips the preflight when no
    // VPP is on record: there is nothing to keep, and the refusal ("no
    // vpp-offload record") would strand a daemon whose VPP never came up
    // (degraded mode) or was released, every start meeting the same pins.
    // An operator's `--keep-vpp` still refuses, since it promises a VPP.
    #[cfg(feature = "vpp-offload")]
    let vpp_on_record = if keep_vpp {
        let on_record = packetframe_vpp_offload::resources::ResourceState::load(&state_dir)
            .map_err(|e| format!("vpp state: {e}"))?
            .is_some();
        if on_record || caller == DetachCaller::Operator {
            keep_vpp_preflight(parsed.as_ref(), &state_dir)?;
        }
        drop_ledger_keeping_vpp(drop_ledger, on_record)?;
        on_record
    } else {
        false
    };
    // `--keep-vpp` is a restart: every other module goes, whatever the
    // config declares. Scoping it to the edited config would leave a
    // module the edit removed — a guard's egress filters, say — installed
    // and unsupervised under the new daemon.
    let all = all || keep_vpp;

    // `--all` used to be a no-op with a comment saying it would "become
    // meaningful once a second module ships". A second module has now
    // shipped, and the comment outlived its truth: every message this
    // codebase prints about held VFs — from the module, from `bring_up`'s
    // rollback, from the supervision service's timeout and panic paths —
    // tells the operator to run `packetframe detach --all`, and that command
    // touched nothing but fast-path pins. The recovery path advertised
    // everywhere did not exist.
    //
    // Every module is attempted and the failures are aggregated, rather than
    // the first `?` ending the run. These teardowns are independent, and this
    // command IS the recovery path: a corrupt fast-path registry must not be
    // the reason a supervised VPP keeps holding its VF and hugepages.
    // `mut` is unused in the build with neither module feature enabled —
    // nothing can push. Not a CI configuration (clippy runs
    // `--all-features`), but a warning is a warning.
    #[cfg_attr(
        not(any(
            feature = "fast-path",
            feature = "vpp-offload",
            feature = "guard",
            feature = "flow-export"
        )),
        allow(unused_mut)
    )]
    let mut errors: Vec<String> = Vec::new();

    // neigh-snoop has no kernel state to tear down: no BPF, no pins, no
    // tc. Its learned NUD_STALE neighbours are correct kernel state the
    // kernel owns from here, and its JSON cache is the next start's
    // seed; both are deliberately left in place. Said out loud so an
    // operator running the recovery path knows nothing was missed.
    #[cfg(feature = "neigh-snoop")]
    if all || config_has_neigh_snoop {
        tracing::info!(
            "neigh-snoop: nothing to tear down (userspace only; learned NUD_STALE \
             neighbours and the persisted tables under the persist directory are left in \
             place by design — `ip neigh flush dev <bridge> nud stale` removes the entries \
             if you mean it)"
        );
    }
    #[cfg(not(feature = "neigh-snoop"))]
    let _ = config_has_neigh_snoop;

    // fast-path follows the same scoping rule as the other modules now
    // that a config without a fast-path section is legitimate (a
    // guard-only scoping config, the fastpath-only.conf inverse): a
    // scoped detach must not interrupt forwarding the operator never
    // asked about. A bare `detach` (no config) still tears fast-path
    // down — the historical recovery semantics.
    #[cfg(feature = "fast-path")]
    if all || config_has_fast_path {
        if let Err(e) = detach_fast_path(
            &bpffs_root,
            &state_dir,
            settle_time,
            fast_path_teardown(keep_vpp),
        ) {
            errors.push(e);
        }
    } else {
        tracing::info!(
            "fast-path state left alone: this detach is scoped to the supplied config; \
             use `--all` to tear down modules it does not declare"
        );
    }
    #[cfg(not(feature = "fast-path"))]
    let _ = (config_has_fast_path, settle_time);

    // The route ledger the last clean stop preserved stays, whatever the
    // scope, unless the operator asked for a cold load. Outside the
    // fast-path block on purpose: `--drop-ledger` names one file, and a
    // detach scoped away from fast-path still means it.
    #[cfg(feature = "fast-path")]
    let route_ledger = match route_ledger_after_detach(&state_dir, drop_ledger) {
        Ok(label) => label,
        Err(e) => {
            errors.push(e);
            "remove-failed"
        }
    };
    #[cfg(not(feature = "fast-path"))]
    let route_ledger = {
        let _ = drop_ledger;
        "not-built"
    };

    // `--keep-vpp` is the restart that keeps the offload: every other
    // module's pins must go (the next daemon refuses to start over
    // them), while VPP and its steering rules stay for that daemon to
    // adopt. Until now the only way to say this was a hand-made copy of
    // the config with the vpp-offload section cut off, scoped with
    // `--config` — correct, and easy to get wrong at 3 a.m.
    #[cfg(feature = "vpp-offload")]
    let vpp_disposition = match vpp_detach(all, config_has_vpp, keep_vpp, vpp_on_record) {
        VppDetach::Keep => {
            tracing::info!(
                "vpp-offload left running (--keep-vpp): VPP, its VFs, hugepages and MCAM \
                 steering rules stay, and the next `packetframe run` adopts them"
            );
            "kept"
        }
        VppDetach::Nothing => {
            tracing::info!(
                "--keep-vpp with no VPP on record: nothing to leave running; the wan-egress \
                 rules stay for the next start"
            );
            "none"
        }
        VppDetach::TearDown => {
            let r = detach_vpp_offload(&state_dir);
            // Only here, the operator's own detach: an RSS table changed
            // to keep flows off dead receive queues is kept through every
            // restart and teardown (a start-failure release included),
            // because none of those repairs the queues.
            if caller == DetachCaller::Operator {
                restore_rss_avoids(&state_dir);
            }
            let label = vpp_teardown_label(&r);
            if let Err(e) = r {
                errors.push(e);
            }
            label
        }
        VppDetach::OutOfScope => {
            tracing::info!(
                "vpp-offload state left alone: this detach is scoped to the supplied config; \
                 use `--all` to tear down modules it does not declare"
            );
            "out-of-scope"
        }
    };
    #[cfg(not(feature = "vpp-offload"))]
    let vpp_disposition = "not-built";
    #[cfg(not(feature = "vpp-offload"))]
    let _ = (config_has_vpp, keep_vpp);

    // Same scoping rule as vpp-offload: a detach scoped to a config
    // without a guard section must leave the guard's egress filters
    // alone; `--all` is the recovery path every guard error message
    // advertises, so it must actually reach them.
    #[cfg(feature = "guard")]
    if all || config_has_guard {
        if let Err(e) = detach_guard(&bpffs_root, &state_dir) {
            errors.push(e);
        }
    } else {
        tracing::info!(
            "guard state left alone: this detach is scoped to the supplied config; \
             use `--all` to tear down modules it does not declare"
        );
    }
    #[cfg(not(feature = "guard"))]
    let _ = config_has_guard;
    // flow-export holds nothing of its own: its sampler configurations
    // are fast-path's map, zeroed here so no program keeps selecting
    // packets for a reader that is gone (a fast-path teardown above
    // removes it outright), and VPP's `desired.conf`, removed so the
    // plugin stops (an unmount of the sampler directory takes it too).
    // VPP's only in vpp-offload's scope: a scoped detach without it
    // leaves a lab sampler's file alone.
    #[cfg(feature = "flow-export")]
    if all || config_has_flow_export {
        if let Err(e) = packetframe_flow_export::release_sampler(
            &bpffs_root,
            &state_dir,
            (all || config_has_vpp).then(|| Path::new(packetframe_flow_export::VPP_SAMPLER_DIR)),
        ) {
            errors.push(format!("flow-export: {e}"));
        }
    }
    #[cfg(not(feature = "flow-export"))]
    let _ = config_has_flow_export;
    #[cfg(not(any(
        feature = "vpp-offload",
        feature = "guard",
        feature = "neigh-snoop",
        feature = "flow-export"
    )))]
    let _ = all;

    let result = if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; AND "))
    };
    let ev = match &result {
        Ok(()) => Event::info(DAEMON_MODULE, kind::DETACH).field("outcome", "ok"),
        Err(e) => Event::error(DAEMON_MODULE, kind::DETACH)
            .field("outcome", "failed")
            .detail(e),
    };
    ev.field("all", all)
        .field("keep_vpp", keep_vpp)
        .field("vpp", vpp_disposition)
        .field("route_ledger", route_ledger)
        .field("trigger", caller.label())
        .emit();
    result
}

/// What the `detach` event records for a vpp-offload teardown: only a
/// teardown that succeeded is `torn-down`. A failed one may have left
/// VPP, its VFs or its steering rules in place, and recording it as done
/// is the claim an operator would act on (review finding on #289).
#[cfg_attr(not(feature = "vpp-offload"), allow(dead_code))]
fn vpp_teardown_label(r: &Result<(), String>) -> &'static str {
    match r {
        Ok(()) => "torn-down",
        Err(_) => "teardown-failed",
    }
}

#[cfg(test)]
mod detach_event_tests {
    #[test]
    fn a_failed_vpp_teardown_is_not_recorded_as_done() {
        assert_eq!(super::vpp_teardown_label(&Ok(())), "torn-down");
        assert_eq!(
            super::vpp_teardown_label(&Err("VF still bound".into())),
            "teardown-failed"
        );
    }
}

/// Refuse a `--keep-vpp` the next start could not adopt, before any
/// teardown. A refusal after the other modules came down would be
/// harmless; a VPP the next daemon cannot adopt is not — it keeps its
/// VFs and steering rules with nothing supervising them, and the start
/// fails on resources it does not know are taken.
#[cfg(feature = "vpp-offload")]
/// `--drop-ledger` asks for a cold route load, and a VPP kept running
/// keeps every route it holds, forwards on them and hands them to the
/// next daemon, which adopts them. The fast-path ledger alone going would
/// not give the cold load asked for, so the pair is refused while a VPP
/// is on record. Without one, `--keep-vpp` is the plain restart and the
/// ledger is all there is to drop.
#[cfg(feature = "vpp-offload")]
fn drop_ledger_keeping_vpp(drop_ledger: bool, vpp_on_record: bool) -> Result<(), String> {
    if drop_ledger && vpp_on_record {
        return Err(
            "--drop-ledger with --keep-vpp: the kept VPP keeps its routes and the next \
                    start adopts them, so the load would not be cold. Use `detach --all \
                    --drop-ledger` for a cold load of both"
                .into(),
        );
    }
    Ok(())
}

fn keep_vpp_preflight(config: Option<&Config>, state_dir: &Path) -> Result<(), String> {
    use packetframe_vpp_offload::resources::ResourceState;
    use packetframe_vpp_offload::VppOffloadConfig;

    let Some(config) = config else {
        return Err(
            "--keep-vpp checks the running VPP against the config the next start reads; \
             name it with --config"
                .into(),
        );
    };
    let Some(section) = config.modules.iter().find(|m| m.name == "vpp-offload") else {
        // With no VPP on record there is nothing to strand, and this is
        // the routine restart of the modules there are: it keeps the
        // fast-path's wan-egress rules, which every other detach removes.
        // Refusing here left a box without the offload no restart that
        // seeds (found on the lab EFG, 2026-11-04), when every other
        // detach also removed the route ledger.
        return match ResourceState::load(state_dir).map_err(|e| format!("vpp state: {e}"))? {
            None => Ok(()),
            Some(_) => Err(format!(
                "--keep-vpp: a VPP is on record in {} but this config declares no vpp-offload \
                 section, so the next start would leave it unsupervised — use `detach --all`",
                state_dir.display()
            )),
        };
    };
    // Read from the directory the NEXT start will look in. A `state-dir`
    // edit moves it, and a record the new daemon cannot find is a VPP it
    // cannot adopt.
    let Some(state) = ResourceState::load(state_dir).map_err(|e| format!("vpp state: {e}"))? else {
        return Err(format!(
            "--keep-vpp: no vpp-offload record in {} — there is no running VPP to keep, or \
             `state-dir` changed and the next start would not find it. Use `detach --all` \
             (under the OLD config, if `state-dir` changed)",
            state_dir.display()
        ));
    };
    let cfg = VppOffloadConfig::from_directives(&section.directives);
    if state.expected_routes != cfg.expected_routes {
        return Err(format!(
            "--keep-vpp: the running VPP was sized for expected-routes {} and this config \
             says {}; VPP fixes that at start — use `detach --all`",
            state.expected_routes, cfg.expected_routes
        ));
    }
    state
        .check_restart_only(&cfg.restart_only())
        .map_err(|e| format!("--keep-vpp: {e}"))
}

/// What `detach` does with vpp-offload.
#[cfg(feature = "vpp-offload")]
#[derive(Debug, PartialEq, Eq)]
enum VppDetach {
    /// `--keep-vpp`: left running for the next start to adopt, whatever
    /// `--all` says.
    Keep,
    /// `--keep-vpp` with no VPP on record: a config without the offload
    /// (its preflight lets that through only with none on record), or a
    /// start clearing a gone daemon's pins whose VPP never came up or was
    /// released. Nothing to leave running.
    Nothing,
    TearDown,
    /// A scoped detach whose config does not declare the module.
    OutOfScope,
}

#[cfg(feature = "vpp-offload")]
fn vpp_detach(all: bool, config_has_vpp: bool, keep_vpp: bool, vpp_on_record: bool) -> VppDetach {
    if keep_vpp && config_has_vpp && vpp_on_record {
        VppDetach::Keep
    } else if keep_vpp {
        VppDetach::Nothing
    } else if all || config_has_vpp {
        VppDetach::TearDown
    } else {
        VppDetach::OutOfScope
    }
}

#[cfg(all(test, feature = "vpp-offload"))]
mod keep_vpp_tests {
    use super::*;

    /// A fresh state directory, its mode pinned rather than left to the
    /// umask: on Linux the state file's reader refuses a `state-dir`
    /// group or others can write, whether or not the file is in it.
    fn state_dir(tag: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        dir
    }

    /// `detach --all` removes the IPv6 hand-back path even when there is
    /// no state file left: the daemon's teardown releases the VFs (and the
    /// record) even if the veth would not go, and names this command as the
    /// remedy. A failure says what to remove by hand.
    #[test]
    fn detach_removes_the_handback_path_without_a_state_file() {
        let dir = state_dir("pf-detach-hb");
        let mut called = false;
        detach_vpp_offload_with(&dir, || {
            called = true;
            Ok(())
        })
        .expect("nothing else to do");
        assert!(called, "the hand-back teardown ran with no state file");
        let e = detach_vpp_offload_with(&dir, || Err("deleting pfpunt0: EPERM".into()))
            .expect_err("a leftover is reported");
        assert!(
            e.contains("deleting pfpunt0: EPERM") && e.contains("ip link del pfpunt0"),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no state file left, `detach --all` still processes the
    /// sampler's mount record, kept for a teardown that released everything
    /// but the tmpfs. Nothing carrying its marker is mounted here (no
    /// marker for this token exists anywhere), so it unmounts nothing and
    /// drops the record.
    #[cfg(target_os = "linux")]
    #[test]
    fn detach_processes_the_sampler_mount_record_without_a_state_file() {
        use std::os::unix::fs::OpenOptionsExt as _;
        let dir = state_dir("pf-detach-sampler");
        let rec = dir.join(packetframe_vpp_offload::sampler::MOUNT_RECORD);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&rec)
            .unwrap();
        std::io::Write::write_all(&mut f, b"00000000000000a7\n").unwrap();
        drop(f);
        detach_vpp_offload_with(&dir, || Ok(())).expect("nothing to unmount");
        assert!(!rec.exists(), "the record is processed and dropped");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--keep-vpp` wins over `--all` — it exists for exactly the restart
    /// where both are true. Without the module in the config there is no
    /// VPP to keep (its preflight passes only with none on record), and
    /// nothing is said to be left running.
    #[test]
    fn keep_vpp_overrides_all_and_the_config() {
        for all in [false, true] {
            assert_eq!(
                vpp_detach(all, true, true, true),
                VppDetach::Keep,
                "all={all}"
            );
            assert_eq!(
                vpp_detach(all, false, true, false),
                VppDetach::Nothing,
                "all={all}"
            );
            // A start clearing a gone daemon's pins whose VPP never came
            // up: configured, nothing on record, nothing claimed kept.
            assert_eq!(
                vpp_detach(all, true, true, false),
                VppDetach::Nothing,
                "all={all}"
            );
        }
        for on_record in [false, true] {
            assert_eq!(
                vpp_detach(true, false, false, on_record),
                VppDetach::TearDown
            );
            assert_eq!(
                vpp_detach(false, true, false, on_record),
                VppDetach::TearDown
            );
            assert_eq!(
                vpp_detach(false, false, false, on_record),
                VppDetach::OutOfScope
            );
        }
    }

    fn conf(vlans: &str, vpp: bool) -> Config {
        let mut c = String::from(
            "module fast-path\n  attach eth2 generic\n  allow-prefix 203.0.113.0/24\n",
        );
        if vpp {
            c.push_str(&format!(
                "\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  \
                 port eth2 cores 1 steer on{vlans}\n  require-table-complete off\n"
            ));
        }
        Config::parse(&c).expect("parses")
    }

    fn record(dir: &Path, cfg: &Config) {
        use packetframe_vpp_offload::resources::ResourceState;
        use packetframe_vpp_offload::VppOffloadConfig;
        let section = cfg
            .modules
            .iter()
            .find(|m| m.name == "vpp-offload")
            .unwrap();
        let vpp = VppOffloadConfig::from_directives(&section.directives);
        let mut state = ResourceState::empty();
        state.expected_routes = vpp.expected_routes;
        state.restart_only = Some(vpp.restart_only());
        state.save(dir).unwrap();
    }

    /// `--keep-vpp` refuses, before tearing anything down, a restart the
    /// next start could not adopt: no record where that start will look
    /// (nothing running, or `state-dir` moved), a config that dropped
    /// the section while a VPP is on record, or an attach-time field it
    /// changed. A config without the section and no VPP on record has
    /// nothing to keep, and restarts.
    #[test]
    fn keep_vpp_refuses_what_the_next_start_could_not_adopt() {
        let dir = state_dir("pf-keep-vpp");

        keep_vpp_preflight(Some(&conf("", false)), &dir)
            .expect("no offload and none on record: the routine restart");

        let steered = conf(" vlans 88,1337", true);
        let e = keep_vpp_preflight(Some(&steered), &dir).unwrap_err();
        assert!(
            e.contains("no vpp-offload record") && e.contains("state-dir"),
            "{e}"
        );

        record(&dir, &steered);
        keep_vpp_preflight(Some(&steered), &dir).expect("unchanged config adopts");

        let e = keep_vpp_preflight(Some(&conf("", false)), &dir).unwrap_err();
        assert!(
            e.contains("on record") && e.contains("no vpp-offload section"),
            "{e}"
        );

        let e = keep_vpp_preflight(Some(&conf(" vlans 1337", true)), &dir).unwrap_err();
        assert!(e.contains("`port`") && e.contains("detach --all"), "{e}");

        let e = keep_vpp_preflight(None, &dir).unwrap_err();
        assert!(e.contains("--config"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A state file the reader refuses is not "no record" to any door.
    /// `detach --all` stops before the hand-back teardown it runs when
    /// nothing is recorded, and `--keep-vpp` refuses under the file's
    /// reason instead of saying there is nothing to keep, with the
    /// offload configured or not. A sparse
    /// file past the bound stands in for the refusals every platform
    /// makes; on Linux, so does a `state-dir` others can write with no
    /// file in it, which such an account could have emptied.
    #[test]
    fn a_refused_state_file_is_not_read_as_absent() {
        use packetframe_vpp_offload::resources::{ResourceState, MAX_STATE_FILE_BYTES};
        let dir = state_dir("pf-refused-state");
        let steered = conf("", true);
        record(&dir, &steered);
        std::fs::OpenOptions::new()
            .write(true)
            .open(ResourceState::path_in(&dir))
            .unwrap()
            .set_len(MAX_STATE_FILE_BYTES + 1)
            .unwrap();
        let both_refuse = |what: &str| {
            let mut handback = false;
            let e = detach_vpp_offload_with(&dir, || {
                handback = true;
                Ok(())
            })
            .expect_err(what);
            assert!(e.starts_with("vpp state: refusing "), "{what}: {e}");
            assert!(!handback, "{what}: detach took the no-record path");
            let e = keep_vpp_preflight(Some(&steered), &dir).unwrap_err();
            assert!(e.starts_with("vpp state: refusing "), "{what}: {e}");
            // Nor to a config without the offload, which restarts only
            // when nothing is on record.
            let unconfigured = keep_vpp_preflight(Some(&conf("", false)), &dir).unwrap_err();
            assert!(
                unconfigured.starts_with("vpp state: refusing "),
                "{what}: {unconfigured}"
            );
            e
        };
        assert!(both_refuse("past the bound").contains("-byte bound"));

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::remove_file(ResourceState::path_in(&dir)).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
            let e = both_refuse("an emptied untrusted state-dir");
            assert!(e.contains("writable by group or others"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The guard half of `detach`: state-file-driven teardown of the
/// egress filters + pins (no live loader required — netlink cls_bpf
/// filters have qdisc lifetime). Same split-out rationale as
/// `detach_fast_path`: its errors aggregate rather than abort the
/// other modules' teardown.
#[cfg(all(feature = "guard", target_os = "linux"))]
fn detach_guard(bpffs_root: &Path, state_dir: &Path) -> Result<(), String> {
    match packetframe_guard::detach_from_state_dir(state_dir, bpffs_root) {
        Ok(cleared) => {
            if cleared > 0 {
                tracing::info!(cleared, "guard tc egress filters detached");
            }
            Ok(())
        }
        Err(e) => Err(format!("guard: {e}")),
    }
}

#[cfg(all(feature = "guard", not(target_os = "linux")))]
fn detach_guard(_bpffs_root: &Path, _state_dir: &Path) -> Result<(), String> {
    // Nothing can be attached on a stub platform.
    Ok(())
}

/// How a `packetframe detach` tears the fast-path down, as far as the
/// wan-egress rules care: `--keep-vpp` is the routine restart and
/// leaves them for the next daemon; every other detach is a full
/// teardown and removes them.
#[cfg(feature = "fast-path")]
fn fast_path_teardown(keep_vpp: bool) -> packetframe_fast_path::wan_egress::Teardown {
    if keep_vpp {
        packetframe_fast_path::wan_egress::Teardown::KeepVppRestart
    } else {
        packetframe_fast_path::wan_egress::Teardown::Full
    }
}

#[cfg(all(test, feature = "fast-path"))]
mod fast_path_teardown_tests {
    #[test]
    fn only_keep_vpp_leaves_the_wan_egress_rules() {
        assert!(super::fast_path_teardown(false).removes_wan_egress_rules());
        assert!(!super::fast_path_teardown(true).removes_wan_egress_rules());
    }

    fn ledger_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pf-detach-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Every detach keeps the route ledger, `--all` and a bare `detach`
    /// included: the start that reads it checks it whatever ran between.
    #[test]
    fn a_detach_keeps_the_route_ledger() {
        use packetframe_fast_path::fib::route_ledger;
        let dir = ledger_dir("ledger-kept");
        assert_eq!(super::route_ledger_after_detach(&dir, false), Ok("absent"));
        route_ledger::write(&dir, b"a ledger").unwrap();
        assert_eq!(super::route_ledger_after_detach(&dir, false), Ok("kept"));
        assert_eq!(
            std::fs::read(route_ledger::path_in(&dir)).unwrap(),
            b"a ledger"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `--drop-ledger` removes it, so the next start loads cold; nothing
    /// there is not a failure, and a removal that fails says so.
    #[test]
    fn drop_ledger_removes_the_route_ledger() {
        use packetframe_fast_path::fib::route_ledger;
        let dir = ledger_dir("ledger-dropped");
        route_ledger::write(&dir, b"a ledger").unwrap();
        assert_eq!(super::route_ledger_after_detach(&dir, true), Ok("removed"));
        assert!(!route_ledger::path_in(&dir).exists());
        assert_eq!(super::route_ledger_after_detach(&dir, true), Ok("absent"));

        // A directory under the ledger's name cannot be unlinked.
        std::fs::create_dir_all(route_ledger::path_in(&dir).join("x")).unwrap();
        let e = super::route_ledger_after_detach(&dir, true).unwrap_err();
        assert!(e.starts_with("route ledger removal: "), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only a ledger that is not there is absent: a state-dir that cannot
    /// be read is an error, never a successful `--drop-ledger`.
    #[test]
    fn a_ledger_that_cannot_be_looked_at_is_not_absent() {
        let dir = ledger_dir("ledger-unreadable");
        let not_a_dir = dir.join("file");
        std::fs::write(&not_a_dir, b"").unwrap();
        for drop in [false, true] {
            let e = super::route_ledger_after_detach(&not_a_dir, drop).unwrap_err();
            assert!(e.starts_with("route ledger "), "{e}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A kept VPP keeps its routes, so `--drop-ledger` cannot give the cold
    /// load it asks for: refused while a VPP is on record, fine without.
    #[cfg(feature = "vpp-offload")]
    #[test]
    fn drop_ledger_is_refused_while_a_vpp_is_kept() {
        assert!(super::drop_ledger_keeping_vpp(true, true).is_err());
        assert!(super::drop_ledger_keeping_vpp(true, false).is_ok());
        assert!(super::drop_ledger_keeping_vpp(false, true).is_ok());
    }
}

/// The fast-path half of `detach`, unchanged except for being callable.
///
/// Split out so its `?`s abort only its own teardown: as one inline block its
/// first error returned from `detach` entirely, which meant an unrelated
/// module's failure could strand VPP's VFs.
#[cfg(feature = "fast-path")]
fn detach_fast_path(
    bpffs_root: &Path,
    state_dir: &Path,
    settle_time: std::time::Duration,
    teardown: packetframe_fast_path::wan_egress::Teardown,
) -> Result<(), String> {
    let result = detach_fast_path_attachments(bpffs_root, state_dir, settle_time);
    // `coalesce` directive: NIC settings the daemon changed, written
    // back from their record. After the detach (the reverse of attach's
    // order), but whatever the detach's outcome: an unreadable registry
    // or a failed pin or filter teardown must not also strand the NICs
    // retuned (review finding). Warn-only, so the original error is
    // what this returns; a refused write keeps its record for the next
    // detach.
    #[cfg(target_os = "linux")]
    {
        let s = packetframe_fast_path::coalesce_restore_from_state_dir(state_dir);
        if s.restored > 0 || s.retained > 0 {
            tracing::info!(
                restored = s.restored,
                retained = s.retained,
                "NIC coalescing restored"
            );
        }
    }
    // `wan-egress` policy rules, found by their protocol tag in a fresh
    // dump: no state file is needed, and nothing without the tag can be
    // touched. Whatever the pin teardown's outcome, like the coalescing
    // restore, and a failure here joins the result rather than
    // replacing it. Only a full detach removes them: `--keep-vpp` is
    // the routine restart, and the next daemon adopts them.
    #[cfg(target_os = "linux")]
    if !teardown.removes_wan_egress_rules() {
        tracing::info!(
            ?teardown,
            "wan-egress policy rules left in place for the next start to adopt"
        );
        return result;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = teardown;
    #[cfg(target_os = "linux")]
    let result = match packetframe_fast_path::wan_egress::remove_all_owned_blocking() {
        Ok(n) => {
            if n > 0 {
                tracing::info!(count = n, "wan-egress policy rules removed");
            }
            result
        }
        Err(e) => {
            let e = format!("wan-egress rule removal: {e}");
            Err(match result {
                Ok(()) => e,
                Err(prev) => format!("{prev}; AND {e}"),
            })
        }
    };
    result
}

/// What `detach` does with the fast-path route ledger the last clean
/// stop preserved, as the `detach` event's `route_ledger` field:
/// `absent`, `kept`, or with `drop` (`--drop-ledger`) `removed`.
///
/// Every detach keeps it. It used to go on every detach but
/// `--keep-vpp`, on the view that the start after a recovery should
/// trust nothing preserved; but that start checks the ledger leg by leg
/// whatever ran between (route source identity, forwarding mode,
/// `max-age` since its routes were last confirmed, owner and mode,
/// size, format and checksum: `route_ledger`'s module docs), and a
/// crash, a `kill -9` or a breaker trip never leaves one. Removing it
/// guarded nothing those checks miss, and cost the next start a cold
/// load of the whole table through the route source: minutes on a full
/// table, against seconds for the seed. `--all` is also how VPP's
/// version is changed, and a fresh VPP over a whole seed is what the
/// seeded fresh door exists for.
#[cfg(feature = "fast-path")]
fn route_ledger_after_detach(state_dir: &Path, drop: bool) -> Result<&'static str, String> {
    use packetframe_fast_path::fib::route_ledger;
    // Only a ledger that is not there is absent. Any other error says
    // nothing about it, and calling it absent would let `--drop-ledger`
    // succeed with the ledger still in place for the next start to seed.
    let path = route_ledger::path_in(state_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok("absent"),
        Err(e) => return Err(format!("route ledger {}: {e}", path.display())),
    }
    if !drop {
        tracing::info!(
            "route ledger kept: the next start seeds the route mirror from it if it passes \
             the start's checks (route source, forwarding mode, max-age, owner, integrity); \
             `detach --drop-ledger` removes it for a cold load"
        );
        return Ok("kept");
    }
    route_ledger::remove(state_dir).map_err(|e| format!("route ledger removal: {e}"))?;
    tracing::info!(
        "route ledger removed (--drop-ledger): the next start loads the route mirror cold \
         from the route source"
    );
    Ok("removed")
}

/// Pins, tc filters and the registry: everything `detach_fast_path`
/// tears down before the coalescing restore, with `?`s that end only
/// this half.
#[cfg(feature = "fast-path")]
fn detach_fast_path_attachments(
    bpffs_root: &Path,
    state_dir: &Path,
    settle_time: std::time::Duration,
) -> Result<(), String> {
    {
        use packetframe_fast_path::registry::load as registry_load;
        match registry_load(state_dir) {
            Ok(Some(file)) => {
                tracing::info!(
                    module = %file.module,
                    count = file.attachments.len(),
                    "pin registry found; tearing down"
                );
                for a in &file.attachments {
                    tracing::info!(
                        iface = %a.iface,
                        hook = ?a.hook,
                        prog_id = a.prog_id,
                        "registered attachment"
                    );
                }
            }
            Ok(None) => {
                tracing::info!("no pin registry found, sweeping bpffs pin root anyway");
            }
            Err(e) => return Err(format!("registry read: {e}")),
        }

        // Unlink every pin under `<bpffs-root>/fast-path/`. Removing
        // link pins triggers the kernel-side XDP detach (§8.5). Pace
        // by `attach_settle_time` so bridge-member detaches don't
        // pile up inside one STP reconvergence window, that's the
        // post-rc5 fix for the EFG kernel-panic-on-detach observed
        // during Phase 4 cutover testing. Map + program pins are
        // housekeeping with no kernel-link side effects, no pacing.
        packetframe_fast_path::pin::remove_all_paced(bpffs_root, settle_time)
            .map_err(|e| format!("remove pins under {}: {e}", bpffs_root.display()))?;
        tracing::info!(
            pin_root = %packetframe_fast_path::pin::module_root(bpffs_root).display(),
            settle_secs = settle_time.as_secs_f64(),
            "pins removed; kernel detached"
        );

        // tc-datapath filters (Phase T) have qdisc lifetime rather
        // than bpffs pins; tear them down from their own persistence
        // record. No-op when tc-links.json doesn't exist.
        #[cfg(target_os = "linux")]
        {
            let n = packetframe_fast_path::tc_detach_from_state_dir(state_dir)
                .map_err(|e| format!("tc filter teardown: {e}"))?;
            if n > 0 {
                tracing::info!(count = n, "tc filters detached");
            }
        }

        packetframe_fast_path::registry::remove(state_dir)
            .map_err(|e| format!("registry remove: {e}"))?;
    }

    Ok(())
}

/// Release what vpp-offload's state file records: the supervised VPP, its
/// VFs and vfio bindings, and the hugepage reservation.
///
/// This is the standalone recovery path, and it has to exist separately from
/// `Module::detach` because the two run at different times. `Module::detach`
/// needs a live daemon holding the supervision handle; but the daemon's
/// ordinary SIGTERM exit deliberately PRESERVES VPP for adoption (SPEC.md
/// §8.5), and `packetframe detach` refuses to run while a daemon is alive.
/// So by the time an operator can invoke this, the in-memory handle is gone
/// and the state file is the only record of what is held.
///
/// **Ordering is the same discipline the module's teardown uses, for the same
/// reason.** VPP is killed first and resources are released only if it is
/// confirmed gone: unbinding a VF or handing back hugepages while a process
/// can still DMA through them is memory corruption, whereas leaking a VF is a
/// line in `packetframe status` and a reboot's worth of inconvenience.
/// **Steering comes down first**, before the kill, or traffic is left pointed
/// at a VF nothing services.
#[cfg(feature = "vpp-offload")]
fn detach_vpp_offload(state_dir: &Path) -> Result<(), String> {
    detach_vpp_offload_with(state_dir, packetframe_vpp_offload::handback::teardown_host)
}

/// The by-hand remedy for a hand-back path `detach` could not remove.
#[cfg(feature = "vpp-offload")]
fn handback_leftover(e: String) -> String {
    format!(
        "vpp-offload: the IPv6 hand-back veth could not be removed ({e}); by hand: `ip link del \
         {}`",
        packetframe_vpp_offload::handback::KERNEL_IF
    )
}

/// Put back every queue-0 IRQ affinity the daemon placed while a port's
/// keep rules pinned to queue 0 (`packetframe_vpp_offload::kernel_path`).
/// A leftover is reported, never a reason to refuse the rest of the
/// teardown: an IRQ on a CPU of its own forwards correctly.
#[cfg(feature = "vpp-offload")]
fn restore_queue0_irqs(state_dir: &Path) {
    use packetframe_vpp_offload::kernel_path::{current_boot_id, restore_recorded};
    match restore_recorded(state_dir, Path::new("/proc/irq"), &current_boot_id()) {
        Ok(0) => {}
        Ok(n) => tracing::info!(restored = n, "vpp-offload: queue-0 IRQ affinities restored"),
        Err(e) => tracing::warn!(error = %e, "vpp-offload: queue-0 IRQ affinities left placed"),
    }
}

/// Put back every RSS table the daemon changed to take a port's dead
/// receive queues out of its spread (`packetframe_vpp_offload::rss_avoid`),
/// while the table is still the one it wrote: `packetframe detach` only.
/// Each port's repair is checked first, and one not repaired is warned
/// about by queue. A leftover is reported with the command that does it
/// by hand, never a reason to refuse the rest of the teardown.
#[cfg(feature = "vpp-offload")]
fn restore_rss_avoids(state_dir: &Path) {
    use packetframe_vpp_offload::kernel_path::current_boot_id;
    use packetframe_vpp_offload::queue_report::{debugfs_rq_ctx, kernel_rq_drops, RVU_DEBUGFS};
    use packetframe_vpp_offload::rss_avoid::restore_recorded;
    let io = packetframe_common::ethtool::SiocEthtool;
    let mut read = |iface: &str, queues: &[u32]| {
        kernel_rq_drops(
            Path::new("/sys/class/net"),
            Path::new(RVU_DEBUGFS),
            iface,
            queues,
            &mut debugfs_rq_ctx,
        )
    };
    match restore_recorded(state_dir, &io, &current_boot_id(), &mut read) {
        Ok(0) => {}
        Ok(n) => tracing::info!(restored = n, "vpp-offload: RSS tables put back"),
        Err(e) => tracing::warn!(error = %e, "vpp-offload: RSS tables left changed"),
    }
}

/// Unmount the VPP sampler's tmpfs if PacketFrame's record and marker say
/// it is PacketFrame's (`packetframe_vpp_offload::sampler`).
#[cfg(feature = "vpp-offload")]
fn release_sampler_mount(state_dir: &Path) -> Result<(), String> {
    use packetframe_vpp_offload::{acquire::SAMPLER_DIR, sampler::release_recorded};
    release_recorded(Path::new(SAMPLER_DIR), state_dir)
        .map_err(|e| format!("vpp-offload: the sampler's tmpfs: {e}"))
}

/// [`detach_vpp_offload`] with the hand-back teardown as a seam.
#[cfg(feature = "vpp-offload")]
fn detach_vpp_offload_with(
    state_dir: &Path,
    teardown_handback: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    use packetframe_vpp_offload::acquire::{release, SysPaths};
    use packetframe_vpp_offload::ntuple::NtupleSteering;
    use packetframe_vpp_offload::process::{terminate_or_leak, Disposition, VppProcess};
    use packetframe_vpp_offload::resources::{
        flatten_steer_rules, group_steer_rules, ResourceState,
    };
    use packetframe_vpp_offload::runtime::{Steering as _, TERM_GRACE};

    let Some(state) = ResourceState::load(state_dir).map_err(|e| format!("vpp state: {e}"))? else {
        // Said, with the directory, because the directory is the thing
        // that can be wrong: a detach reading another `state-dir` than
        // the daemon wrote finds nothing here and would otherwise say
        // nothing at all about the VPP it left running.
        tracing::info!(
            state_dir = %state_dir.display(),
            "vpp-offload: no VPP on record in this state directory; nothing to terminate"
        );
        // Nothing acquired — but the IPv6 hand-back path can outlive the
        // record (a teardown that released the VFs and could not remove
        // the veth), and this command is the remedy the daemon names for
        // exactly that. No VPP to kill first: there is no record of one.
        // A queue-0 IRQ placement whose restore failed outlives it too.
        restore_queue0_irqs(state_dir);
        // And a core fence a daemon died holding, which needs no VPP.
        packetframe_vpp_offload::fence::release_stale_live(state_dir);
        // So can the sampler's tmpfs, when a teardown released everything
        // else but could not unmount it: its record is its own file, kept
        // for exactly this.
        let sampler = release_sampler_mount(state_dir);
        return teardown_handback().map_err(handback_leftover).and(sampler);
    };

    // Recorded MCAM rules mean traffic is DIVERTED to a VF this function is
    // about to unbind, so they come down FIRST.
    //
    // The module's teardown ordering is unsteer → abort → kill → release, and
    // the first step is not decoration: releasing a VF that MCAM still points
    // at leaves steered traffic arriving at a function nothing services — a
    // blackhole, which is the failure the whole `Disposition::MustLeak`
    // discipline exists to avoid, reached from the other direction.
    //
    // This used to be a REFUSAL, guarding a state that could not yet occur:
    // nothing wrote `steer_rules`, so it was always empty. It is live now,
    // and a refusal would be the wrong answer — `packetframe detach --all` is
    // the remedy every error in this subsystem points an operator at, and
    // refusing it whenever a steered VPP had been running would strand the
    // box with no way forward. It can do the removal, so it does.
    //
    // Through `NtupleSteering` rather than a delete loop here, so this shares
    // the module's removal routine — including the half that matters, that a
    // rule the NIC will not delete stays on the record. A second
    // implementation of "take steering down" is exactly the asymmetry that
    // produced the release-a-steered-VF bug twice already.
    if !state.steer_rules.is_empty() {
        let recorded = flatten_steer_rules(&state.steer_rules);
        // The acquired ports are handed over even though there is no
        // target to steer, because removal needs them: `remove_all`
        // reads each location back and deletes only what steers into the
        // VF this module owns, and with no port list it cannot tell — it
        // would fall back to deleting by location, which is how a
        // teardown removes somebody else's classifier rule and breaks
        // its traffic. They go in as MEMBERS, not as a steering target:
        // this path installs nothing, and the record is the only thing
        // that says what to remove.
        //
        // VF 0 for the same reason `bring_up` uses it: `acquire` creates
        // exactly one per PF and reads it back through `virtfn0`.
        let members: Vec<(String, u32)> = state
            .ports
            .iter()
            .map(|p| (p.iface.clone(), 0u32))
            .collect();
        let mut steering = NtupleSteering::new(members, Vec::new());
        // The ledger AND the plan the daemon installed it under, which
        // this process cannot otherwise know and cannot do without.
        //
        // A `Divert` rule identifies itself: its `ring_cookie` names our
        // VF. An EXEMPTION does not — `Keep` carries cookie 0, meaning
        // "deliver to the PF", which is what a stranger's classifier
        // rule says too. `occupant` claims a cookie-zero rule only when
        // it matches the `Keep` the plan put at that slot, so a teardown
        // with no plan disowns every exemption as `Elsewhere`, reports a
        // clean removal, and leaves them in the MCAM. On the primary's
        // `both` layout that is most of the table: one `detach --all`
        // would consume the port's slots with rules nothing will ever
        // remove, and the next steer would be refused for budget with a
        // message blaming the allowlist.
        steering.adopt_record(recorded, state.steer_plans.clone());
        if let Err(e) = steering.unsteer() {
            // Write back what is STILL in the NIC before refusing. The rules
            // that came out must not be retried by the operator's next
            // attempt, and the ones that did not have to stay findable —
            // this file is the only record of them.
            let mut state = state;
            state.steer_rules = group_steer_rules(&steering.installed());
            // `steer_plans` is left ALONE. It describes the rules that
            // are still in the NIC — the operator's retry needs it for
            // exactly the reason this attempt did — and narrowing it to
            // the survivors would mean re-deriving the plan here, a
            // second implementation of the thing that is supposed to be
            // recorded rather than computed.
            let _ = state.save(state_dir);
            return Err(format!(
                "vpp-offload: {e}. The VF(s) were NOT unbound, because MCAM is still \
                 diverting traffic to them — unbinding now would blackhole it. The state \
                 file records exactly which rules remain; remove them by hand \
                 (`ethtool -N <iface> delete <loc>`) and re-run."
            ));
        }
        tracing::info!("vpp-offload: MCAM steering rules removed");
    }
    // No keep rule is left to pin traffic to queue 0, so any queue-0 IRQ
    // the daemon placed for one goes back to what it was.
    restore_queue0_irqs(state_dir);
    // The rest of the box gets VPP's cores back if a daemon died while its
    // fresh VPP loaded (`packetframe_vpp_offload::fence`).
    packetframe_vpp_offload::fence::release_stale_live(state_dir);

    // Kill the recorded VPP first, if it is still the process we recorded.
    //
    // The identity must be COMPLETE — pid, start_ticks AND boot_id — before
    // either action is safe, and that is the whole of this block's caution.
    // `VppProcess::adopt` returns `Ok(None)` for two very different reasons:
    // the process is genuinely gone, or the identity could not be verified
    // and it refused to guess. Reading the second as the first is what makes
    // it dangerous — this code passed `boot_id: None` straight through and
    // then treated the refusal as "gone", releasing the VF under a VPP that
    // may well have still been running. `process.rs` has a test named
    // `adoption_without_a_recorded_boot_id_is_refused` whose doc says exactly
    // that a boot-id-less record "cannot establish identity at all, and must
    // be refused rather than trusted".
    //
    // With a complete identity, `Ok(None)` really does mean gone: the pid is
    // dead, or its start time or boot id no longer match, and in every one of
    // those cases the process we recorded does not exist.
    if let Some(pid) = state.vpp_pid {
        let (Some(ticks), Some(boot)) = (state.vpp_start_ticks, state.vpp_boot_id.clone()) else {
            let missing = match (state.vpp_start_ticks, &state.vpp_boot_id) {
                (None, None) => "start-time cookie and boot id",
                (None, Some(_)) => "start-time cookie",
                _ => "boot id",
            };
            return Err(format!(
                "vpp-offload: the state file records pid {pid} with no {missing}, so that \
                 process can neither be identified nor ruled out. It must not be signalled \
                 (that risks SIGKILLing an unrelated process as root) and its VF and \
                 hugepages must not be released (that risks unbinding under a live VPP). \
                 Confirm by hand that no VPP is running, then remove the state file."
            ));
        };
        match VppProcess::adopt(pid, ticks, Some(&boot)) {
            Ok(Some(mut p)) => {
                tracing::info!(pid, "vpp-offload: terminating the recorded VPP");
                if terminate_or_leak(&mut p, TERM_GRACE) == Disposition::MustLeak {
                    // Refuse to release. The process survived SIGKILL — most
                    // likely parked in an uninterruptible VFIO/DMA call — and
                    // the state file stays intact so a later attempt can
                    // finish the job.
                    return Err(format!(
                        "vpp-offload: VPP (pid {pid}) survived SIGKILL, so its VF and \
                         hugepages were deliberately NOT released — releasing them under a \
                         process that can still DMA through them is worse than leaking \
                         them. The state file still records everything; retry once \
                         `ps {pid}` is empty."
                    ));
                }
            }
            // Verified against a complete identity, so this is genuinely gone.
            Ok(None) => tracing::info!(
                pid,
                "vpp-offload: the recorded VPP is gone; releasing its resources"
            ),
            Err(e) => {
                return Err(format!(
                    "vpp-offload: could not establish whether the recorded VPP (pid {pid}) \
                     is still running ({e}); refusing to release its VF and hugepages while \
                     that is unknown"
                ))
            }
        }
    }

    // The IPv6 hand-back path's kernel half — the veth pair. Its VPP
    // half, guard ACL included, went with the process just killed. By name, as
    // the daemon's own teardown does, since this process has no engine
    // and no record of it; a leftover is reported, never a reason to keep
    // the VFs bound.
    let handback = teardown_handback();
    match &handback {
        Ok(()) => tracing::info!("vpp-offload: IPv6 hand-back path removed (if it existed)"),
        Err(e) => {
            tracing::warn!(error = %e, "vpp-offload: could not remove the IPv6 hand-back path")
        }
    }

    // Point release at the pool the state file RECORDS, not the pool that
    // happens to be the default now.
    //
    // `release` deliberately refuses a pool mismatch — freeing the wrong
    // pool while leaking the real reservation is worse than failing — so
    // using the current default meant that if the kernel's default page size
    // changed between attach and detach (a reboot between the fleet's 512 MiB
    // and 2 MiB defaults does it), release would free the VFs, refuse the
    // pool, keep the reservation in state, and then recompute the same wrong
    // default on every retry. The advertised recovery command could never
    // restore that pool. A recorded `0` means attach owned no reservation, so
    // there is nothing to match and the current default is fine.
    let pool_bytes = if state.hugepage_pool_bytes != 0 {
        state.hugepage_pool_bytes
    } else {
        packetframe_vpp_offload::default_hugepage_bytes()
    };
    let paths = SysPaths::live(state_dir, pool_bytes);
    release(&paths, state).map_err(|e| format!("vpp-offload: {e}"))?;
    tracing::info!("vpp-offload: VFs rebound and hugepages restored");
    handback.map_err(|e| format!("{} (VFs and hugepages were released)", handback_leftover(e)))
}

pub fn status(config_path: &Path) -> Result<(), String> {
    let config = Config::from_file(config_path).map_err(|e| format!("config parse: {e}"))?;

    #[cfg(feature = "fast-path")]
    {
        use packetframe_fast_path::registry::load as registry_load;
        match registry_load(&config.global.state_dir) {
            Ok(Some(file)) => {
                println!("module: {}", scrub_for_terminal(&file.module));
                println!("attachments ({}):", file.attachments.len());
                for a in &file.attachments {
                    let hook_name = match a.hook {
                        HookTypeRecord::NativeXdp => "xdp-native",
                        HookTypeRecord::GenericXdp => "xdp-generic",
                        HookTypeRecord::TcIngress => "tc-ingress",
                        HookTypeRecord::TcEgress => "tc-egress",
                    };
                    println!(
                        "  {} [{}] prog_id={} pinned={}",
                        a.iface,
                        hook_name,
                        a.prog_id,
                        a.pinned_path.display()
                    );
                }
            }
            Ok(None) => {
                println!("no pin registry at {}", config.global.state_dir.display());
            }
            Err(e) => return Err(format!("registry read: {e}")),
        }

        // v0.2.5+ tail-call chain summary. Confirms MUTATION_PROGS[0]
        // is populated with the `finalize` program FD; if empty,
        // fast_path's tail_call hits ErrTailCall and traffic falls
        // through to kernel slow-path. Operators see this immediately
        // in the status output rather than chasing it via err counter.
        #[cfg(target_os = "linux")]
        print_tail_call_chain(&config.global.bpffs_root);

        // Live counter readback from the pinned STATS map. Works
        // whether or not the loader is running, the pin survives
        // process exit (§8.5).
        #[cfg(target_os = "linux")]
        print_stats(&config.global.bpffs_root);

        print_module_health(&config.global.state_dir);
    }

    // After module health, which says whether vpp-offload is healthy:
    // these are what its VPP is doing. Takes a one-second sample.
    #[cfg(feature = "vpp-offload")]
    {
        let lines = crate::vpp_cli::status_lines(&config, config_path);
        if !lines.is_empty() {
            println!();
            for l in lines {
                println!("{}", scrub_for_terminal(&l));
            }
        }
    }

    #[cfg(feature = "neigh-snoop")]
    print_neigh_snoop_cache(&config);

    print_event_log(&config);

    Ok(())
}

/// Where the event log is, how full, and — from the daemon's last health
/// snapshot — whether its writer is keeping up. A writer that cannot
/// write says so only here and once in the journal, so this is the line
/// that makes a silent log visible.
fn print_event_log(config: &Config) {
    // The daemon's own account of its writer, from its health snapshot
    // (removed on a clean exit, so present means a daemon is, or was
    // until it crashed, writing).
    #[cfg(feature = "fast-path")]
    let running = crate::health::load(&config.global.state_dir)
        .ok()
        .flatten()
        .and_then(|s| s.event_log);
    #[cfg(not(feature = "fast-path"))]
    let running: Option<packetframe_common::events::Status> = None;
    let configured = config
        .global
        .event_log_path()
        .map(|p| (p, config.global.event_log_max));
    println!();
    for line in crate::events_cli::status_lines(configured, running.as_ref(), |p| {
        std::fs::metadata(p).map(|m| m.len()).ok()
    }) {
        println!("{line}");
    }
}

/// The neigh-snoop persisted tables, one line per configured bridge.
/// Read from disk, so it works without a daemon: the file is the seed
/// the next start will install from, and its age says how fresh that
/// seed is.
#[cfg(feature = "neigh-snoop")]
fn print_neigh_snoop_cache(config: &Config) {
    use packetframe_neigh_snoop::cfg::SnoopConfig;
    use packetframe_neigh_snoop::persist;
    let Some(section) = config.modules.iter().find(|m| m.name == "neigh-snoop") else {
        return;
    };
    let Ok(snoop) = SnoopConfig::from_directives(&section.directives) else {
        return; // the validators already reported it
    };
    let dir = snoop.resolve_persist_dir(&config.global.state_dir);
    println!("neigh-snoop persisted tables ({}):", dir.display());
    let now = std::time::SystemTime::now();
    for b in &snoop.bridges {
        let path = persist::file_path(&dir, &b.name);
        match persist::summarize(&path, now) {
            Some((entries, age)) => println!(
                "  {:<14} {entries} entries, written {}s ago{}",
                scrub_for_terminal(&b.name),
                age.as_secs(),
                if b.ix_mode { " [ix-mode]" } else { "" }
            ),
            None => println!(
                "  {:<14} no persisted table yet{}",
                scrub_for_terminal(&b.name),
                if b.ix_mode { " [ix-mode]" } else { "" }
            ),
        }
    }
}

/// Whether the snapshot's own publisher is the process running now.
///
/// `false` when the snapshot recorded no identity: that is "cannot
/// confirm", and for a report that will be read as current it is the
/// same class of claim this module exists to stop making.
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn snapshot_matches_live(snapshot: &crate::health::Snapshot) -> bool {
    let (Some(ticks), Some(boot)) = (snapshot.start_ticks, snapshot.boot_id.as_deref()) else {
        return false;
    };
    // ALIVE first. An unreaped exit keeps its start ticks, so matching
    // them proves the publisher is the process that once held that pid
    // — not that it can still publish. The zombie rule lives in
    // `presence_of`, and the snapshot fallback added later did not go
    // through it, so a crashed daemon whose pid record had also become
    // unreadable read as "confirmed current" (review finding).
    //
    // Checked HERE rather than at that call site, so the next caller
    // inherits it instead of having to remember.
    match crate::daemon_presence::proc_state(snapshot.pid) {
        Ok(state) if crate::daemon_presence::state_is_alive(state) => {}
        _ => return false,
    }
    matches!(
        (
            crate::daemon_presence::start_ticks(snapshot.pid),
            crate::daemon_presence::boot_id()
        ),
        (Ok(t), Ok(b)) if t == ticks && b == boot
    )
}

/// No `/proc` to compare against, so the publisher cannot be matched —
/// which reads as "cannot confirm", the same as an unidentified
/// snapshot on Linux.
#[cfg(all(not(target_os = "linux"), feature = "fast-path"))]
fn snapshot_matches_live(_snapshot: &crate::health::Snapshot) -> bool {
    false
}

/// Render the daemon's last published module health.
///
/// Everything else `status` prints is read from the kernel or from a pin
/// and is therefore *current by construction*. This is not: it is a file
/// a daemon wrote, and the daemon may be gone. So the liveness question
/// is answered first and separately — from the recorded pid, the same
/// cross-check `reconfigure` uses — and the age second. A report is only
/// presented as current when the process that wrote it still exists.
#[cfg(feature = "fast-path")]
fn print_module_health(state_dir: &Path) {
    use packetframe_common::module::HealthState;

    let snapshot = match crate::health::load(state_dir) {
        Ok(Some(s)) => s,
        Ok(None) => {
            println!();
            println!(
                "module health: no snapshot at {} — no daemon has published one (module \
                 health needs a running `packetframe run`; the counters above do not)",
                crate::health::Snapshot::path_in(state_dir).display()
            );
            return;
        }
        Err(e) => {
            // Scrubbed too: this carries a serde parse error, which can
            // quote bytes from the snapshot file. Ours to write, but a
            // corrupt or hand-edited one is exactly when this branch runs.
            eprintln!(
                "note: module health unavailable ({})",
                scrub_for_terminal(&e)
            );
            return;
        }
    };

    println!();
    // Liveness BEFORE the contents. An operator who reads "Healthy" and
    // only then learns the daemon is dead has already drawn the
    // conclusion, and it was the wrong one.
    #[cfg(target_os = "linux")]
    let presence = crate::daemon_presence::presence_of(
        &state_dir.join(PIDFILE_NAME),
        &state_dir.join(IDENTITY_NAME),
        |p| is_daemon_process(p as libc::pid_t),
        scan_for_running_daemon,
    );
    // No /proc to cross-check against, so liveness is unknown rather
    // than assumed either way.
    #[cfg(not(target_os = "linux"))]
    let presence = crate::daemon_presence::DaemonPresence::Unknown {
        why: "no /proc on this platform".into(),
    };

    let age = match crate::health::age_seconds(&snapshot) {
        Some(a) => format!("{} old", compact_age(a)),
        // The clock moved backwards since the write; saying so beats
        // printing a flattering number derived from it.
        None => "written in the future (clock skew)".to_string(),
    };

    match &presence {
        // Running AND the same process that wrote this. A crash whose
        // replacement records its own pid before publishing health
        // leaves the old report on disk under a new pid file: validating
        // the file alone presented history as current, and labelled it
        // with the replacement's pid (review finding).
        crate::daemon_presence::DaemonPresence::Running { pid }
            if *pid == snapshot.pid && snapshot_matches_live(&snapshot) =>
        {
            println!("module health (pid {pid}, {age}):")
        }
        // A LIVE daemon whose snapshot predates identity recording —
        // an older build, still publishing. Its report is almost
        // certainly current, and calling it history was this PR's own
        // motivating bug in a new shape: a new CLI declaring a running
        // old daemon dead (review finding). Cannot confirm is the
        // honest answer, and the one that does not mislead in either
        // direction.
        crate::daemon_presence::DaemonPresence::Running { pid }
            if *pid == snapshot.pid
                && (snapshot.start_ticks.is_none() || snapshot.boot_id.is_none()) =>
        {
            println!(
                "module health (pid {pid}, {age}) — CANNOT CONFIRM it is the running \
                 daemon's: an older build records no identity; restart on this build"
            )
        }
        // Same pid is not the same process. A replacement handed the
        // pid its predecessor had — routine across a reboot — made the
        // pre-crash report read as live until the replacement published
        // its own (review finding). The identity settles it, and where
        // the snapshot predates identity recording it says so rather
        // than guessing either way.
        crate::daemon_presence::DaemonPresence::Running { pid } => println!(
            "module health: STALE — written by pid {}, but pid {pid} is a different \
             process; history, {age}",
            snapshot.pid
        ),
        // The record could not answer — or answered WRONG — but the
        // SNAPSHOT can: it carries the publisher's own identity, and a
        // match against the live process proves that exact process is
        // running. This override reaches `Gone` as well as `Unknown`,
        // and has to: a daemon whose non-fatal record writes BOTH
        // failed, running under a name the scan's prefix check does not
        // admit, resolves to `Gone` — and printing STALE over its
        // freshly published report is this PR's motivating bug again,
        // surviving in the one arm the override skipped (review
        // finding; the first version guarded only `Unknown`). Saying
        // "gone" over a live daemon is what happened on the shadow,
        // 2026-08-12.
        //
        // Safe for `status` precisely because status ACTS on nothing:
        // matching identity is the strongest evidence there is, and it
        // is only being used to label a report. `detach` and
        // `reconfigure` do not read snapshots and keep their verdicts.
        // Two arms rather than one, because the operator guidance
        // differs and a single message would promise `detach` behaviour
        // one of the two paths does not deliver (the #157 class):
        // `detach` refuses on `Unknown` but proceeds on `Gone` — the
        // documented residual — so the `Gone` text must warn, not
        // reassure.
        crate::daemon_presence::DaemonPresence::Gone { .. } if snapshot_matches_live(&snapshot) => {
            println!(
                "module health (pid {}, {age}) — WARNING: no pid file or identity record, \
                 so `packetframe detach` would run under this daemon; stop it first",
                snapshot.pid
            )
        }
        crate::daemon_presence::DaemonPresence::Unknown { .. }
            if snapshot_matches_live(&snapshot) =>
        {
            println!(
                "module health (pid {}, {age}) — pid record missing or stale; \
                 `packetframe detach` refuses until it is fixed",
                snapshot.pid
            )
        }
        crate::daemon_presence::DaemonPresence::Gone { why } => println!(
            "module health: STALE — pid {} is gone ({why}); history, {age}. Its pins may \
             still forward",
            snapshot.pid
        ),
        crate::daemon_presence::DaemonPresence::Unknown { why } => println!(
            "module health (pid {}, {age}) — CANNOT CONFIRM the daemon is running ({why})",
            snapshot.pid
        ),
    }

    for m in &snapshot.modules {
        match (&m.report, &m.error) {
            // A check that could not run is not a verdict about the
            // module, and must not be rendered as one.
            (_, Some(e)) => println!(
                "  {}: health check FAILED — {}",
                scrub_for_terminal(&m.module),
                scrub_for_terminal(e)
            ),
            (Some(r), None) => {
                println!(
                    "  {}: {}",
                    scrub_for_terminal(&m.module),
                    health_word(r.overall)
                );
                // Names line up within a module, however long the
                // longest is.
                let width = r
                    .subsystems
                    .iter()
                    .map(|s| s.name.chars().count())
                    .max()
                    .unwrap_or(0)
                    .max(14);
                for sub in &r.subsystems {
                    // A current row says nothing about its age; an old
                    // one is worth a glance.
                    let age = match sub.last_success_age_seconds {
                        Some(a) if a >= 60 && sub.state == HealthState::Healthy => {
                            format!(" ({} ago)", compact_age(a))
                        }
                        Some(a) if a >= 60 => format!(" (last ok {} ago)", compact_age(a)),
                        _ => String::new(),
                    };
                    let msg = sub
                        .message
                        .as_deref()
                        .map(scrub_for_terminal)
                        .unwrap_or_default();
                    let sep = if msg.is_empty() { "" } else { " — " };
                    println!(
                        "    {:<width$} {}{sep}{msg}{age}",
                        scrub_for_terminal(&sub.name),
                        health_word(sub.state)
                    );
                }
            }
            // Neither a report nor a reason. Unreachable from
            // `health::poll`, which always sets exactly one, so it means
            // the file was written by something else or hand-edited.
            (None, None) => println!(
                "  {}: no report and no error recorded (malformed snapshot)",
                scrub_for_terminal(&m.module)
            ),
        }
    }

    /// One unit, rounded down: `45s`, `12m`, `37h`, `4d`.
    fn compact_age(secs: u64) -> String {
        match secs {
            s if s < 60 => format!("{s}s"),
            s if s < 3600 => format!("{}m", s / 60),
            s if s < 48 * 3600 => format!("{}h", s / 3600),
            s => format!("{}d", s / 86_400),
        }
    }

    fn health_word(s: HealthState) -> &'static str {
        match s {
            HealthState::Healthy => "healthy",
            HealthState::Degraded => "DEGRADED",
            HealthState::Unhealthy => "UNHEALTHY",
        }
    }
}

#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn print_tail_call_chain(bpffs_root: &Path) {
    use packetframe_fast_path::tail_call_chain_from_pin;
    println!();
    println!("tail-call chain (from {}):", bpffs_root.display());
    match tail_call_chain_from_pin(bpffs_root) {
        Ok(true) => println!(
            "  MUTATION_PROGS[0]: populated (finalize), \
             confirm prog_id via `bpftool prog show name finalize`"
        ),
        Ok(false) => println!(
            "  MUTATION_PROGS[0]: <EMPTY>, fast_path's tail_call will fail; traffic \
             falls to kernel slow-path. Restart packetframe to repopulate."
        ),
        Err(e) => eprintln!("  MUTATION_PROGS pin unavailable ({e}); loader may not be attached"),
    }
}

#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn print_stats(bpffs_root: &Path) {
    // §4.6 counter names, indexed by `StatIdx` discriminants. The
    // authoritative userspace mirror is
    // `packetframe_fast_path::metrics::COUNTER_NAMES`; this used to be
    // a third hand-copied list and drifted (see the comment there).
    let names = &packetframe_fast_path::metrics::COUNTER_NAMES;

    print_fib_status(bpffs_root);

    match packetframe_fast_path::stats_from_pin(bpffs_root) {
        Ok(values) => {
            println!();
            println!("counters (from {}):", bpffs_root.display());
            let name_w = names.iter().map(|n| n.len()).max().unwrap_or(20);
            for (name, value) in packetframe_fast_path::metrics::counters(&values) {
                println!("  {name:<name_w$}  {value}");
            }
        }
        Err(e) => {
            eprintln!("note: STATS pin unavailable ({e}); loader may not be attached");
        }
    }
}

/// Print the Option F PacketFrame FIB status, map occupancies, nexthop
/// state distribution, default hash mode. Best-effort: prints
/// whatever readable slice of the FIB pins returns. Runs regardless
/// of forwarding-mode so operators can verify pins exist and the
/// programmer has populated them (or hasn't, in kernel-fib mode).
#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn print_fib_status(bpffs_root: &Path) {
    let snap = packetframe_fast_path::fib_status_from_pin(bpffs_root);
    println!();
    println!("PacketFrame FIB status (from {}):", bpffs_root.display());
    match snap.forwarding_mode {
        Some(mode) => println!("  forwarding-mode:            {mode}"),
        None => println!("  forwarding-mode:            <CFG pin not readable>"),
    }
    if let Some(h) = snap.default_hash_mode {
        println!("  default-hash-mode:          {h}-tuple");
    }
    if snap.nh_max_entries > 0 {
        // "Used" is the live set: slots a route may forward through.
        // Tombstones are excluded — they hold no route and cost no
        // traffic — and printed on their own row so a large number
        // there reads as churn history, not as a problem.
        let used = snap.nh_resolved + snap.nh_incomplete + snap.nh_failed + snap.nh_stale;
        let pct = 100.0 * used as f64 / snap.nh_max_entries as f64;
        println!("  nexthops (resolved):        {}", snap.nh_resolved);
        println!(
            "  nexthops (incomplete):      {}   <- traffic via these takes the kernel path",
            snap.nh_incomplete
        );
        println!(
            "  nexthops (failed):          {}   <- traffic via these takes the kernel path",
            snap.nh_failed
        );
        println!("  nexthops (stale):           {}", snap.nh_stale);
        println!(
            "  nexthops (total used / max): {} / {} ({pct:.2}%)",
            used, snap.nh_max_entries
        );
        println!(
            "  nexthop slots freed (tombstones, not in use): {}",
            snap.nh_freed
        );
    } else {
        println!("  nexthops pin:               unavailable");
    }
    if snap.ecmp_max_entries > 0 {
        println!(
            "  ecmp groups (active / max): {} / {}",
            snap.ecmp_active, snap.ecmp_max_entries
        );
    } else {
        println!("  ecmp groups pin:            unavailable");
    }
    println!(
        "  FIB_V4 / FIB_V6 occupancy:  not shown (LpmTrie walk is O(N); \
         infer from fib_hit / fib_miss counters below)"
    );
}

#[cfg(all(target_os = "linux", feature = "fast-path"))]
fn trial_attach_probes(ifaces: &[String]) -> Vec<(String, String)> {
    use packetframe_fast_path::{trial_attach_native, TrialResult};
    ifaces
        .iter()
        .map(|iface| {
            let r = trial_attach_native(iface);
            let verdict = match r {
                TrialResult::NativeOk => "native OK".to_string(),
                TrialResult::GenericOnly { .. } => "native failed, generic OK".to_string(),
                TrialResult::Neither {
                    native_error,
                    generic_error,
                } => {
                    format!("native+generic both failed: {native_error}; {generic_error}")
                }
                TrialResult::NoSuchInterface(e) => format!("no such interface: {e}"),
                TrialResult::LoadFailed(e) => format!("load failed: {e}"),
                TrialResult::NoBpfBinary => "no BPF ELF embedded".to_string(),
            };
            (iface.clone(), verdict)
        })
        .collect()
}

#[cfg(not(all(target_os = "linux", feature = "fast-path")))]
fn trial_attach_probes(_ifaces: &[String]) -> Vec<(String, String)> {
    Vec::new()
}

#[cfg(all(test, feature = "vpp-offload"))]
mod vpp_detach_tests {
    use super::*;

    /// No vpp-offload section means no feed and no opinion about ordering.
    ///
    /// These three are gated exactly like `feed_wiring` itself. It is
    /// pure, but its only non-test caller is `run_linux`, so ungating it
    /// would make it dead code on a macOS build under `-D warnings`. They
    /// run in CI's Linux test job.
    #[cfg(all(target_os = "linux", feature = "vpp-offload"))]
    #[test]
    fn without_vpp_offload_there_is_nothing_to_wire() {
        assert_eq!(feed_wiring(&["fast-path"]), Ok(false));
        assert_eq!(feed_wiring(&[]), Ok(false));
    }

    /// vpp-offload alone is refused: there is no route controller to
    /// resolve a FIB, so VPP would come up against an empty table — which
    /// converges, verifies, and forwards nothing.
    #[cfg(all(target_os = "linux", feature = "vpp-offload"))]
    #[test]
    fn vpp_offload_without_fast_path_is_refused() {
        let e = feed_wiring(&["vpp-offload"]).expect_err("must refuse");
        assert!(e.contains("needs a `module fast-path` section"), "{e}");
    }

    /// Declared the wrong way round is refused rather than reordered.
    ///
    /// Modules attach in config order, and vpp-offload's first resync
    /// reads whatever the feed holds at that instant. Silently reordering
    /// would work, and would also mean the file no longer describes what
    /// the daemon did.
    #[cfg(all(target_os = "linux", feature = "vpp-offload"))]
    #[test]
    fn vpp_offload_before_fast_path_is_refused() {
        let e = feed_wiring(&["vpp-offload", "fast-path"]).expect_err("must refuse");
        assert!(e.contains("must be declared before"), "{e}");
        // The right order is accepted, so the test above is about order
        // and not about the pair being rejected outright.
        assert_eq!(feed_wiring(&["fast-path", "vpp-offload"]), Ok(true));
    }

    /// State records are never written through a symlink.
    ///
    /// `state-dir` can be a pre-existing directory an unprivileged user
    /// writes to, so a record name planted as a symlink before startup
    /// would have this root daemon truncate whatever it points at. The
    /// pid file was always written no-follow; the identity sidecar was
    /// added with `std::fs::write`, which follows (review finding, P1).
    /// Both go through one writer now, so the next record cannot get it
    /// wrong by being written somewhere else.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_planted_symlink_does_not_capture_a_state_record() {
        let dir = std::env::temp_dir().join(format!("pf-symlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "do not truncate me").unwrap();

        // The attacker's plant, at the name the daemon will write.
        let planted = dir.join("packetframe.identity");
        std::os::unix::fs::symlink(&victim, &planted).unwrap();

        // Writing succeeds — the rename replaces the symlink itself —
        // and the victim is untouched.
        write_state_record(&planted, "1 2 boot").expect("write");
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "do not truncate me",
            "the symlink target must not be written through"
        );
        assert!(
            std::fs::read_to_string(&planted)
                .unwrap()
                .starts_with("1 2 boot"),
            "and the record lands at the real path"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `detach` refuses when it cannot prove no daemon is running.
    ///
    /// The policy lives in `daemon_presence::decide` and is tested
    /// there; this asserts the WIRING, which is the half that was
    /// wrong. `detach` consulted a /proc scan for a process running its
    /// own executable path, so a detach launched from a freshly
    /// deployed bundle — every upgrade — matched nothing and walked
    /// straight past the guard while the daemon was live. Unlinking
    /// pins under it leaves the program attached through its open FDs
    /// and reports success, which is the 2026-04-21 outage.
    ///
    /// Uses a legacy record naming THIS process: a live pid whose
    /// identity cannot be established. The only safe reading is "cannot
    /// tell", and the only safe action is to stop.
    ///
    /// The record is made world-writable on purpose, so the assertion
    /// holds whether or not the suite runs as root — and so it covers
    /// the second half of the rule as well: a record anyone could have
    /// written confirms nothing about a LIVE pid, whatever the
    /// executable says, because otherwise a planted pid file picks the
    /// process root signals (review finding). The authentic legacy
    /// record, which this test cannot create without being root, is
    /// covered in `daemon_presence`'s policy table.
    #[cfg(target_os = "linux")]
    #[test]
    fn detach_refuses_a_daemon_it_cannot_rule_out() {
        use crate::daemon_presence::{presence_of, DaemonPresence};
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("pf-detach-unknown-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A legacy record — pid only — naming a process that really is
        // running. This is what an older daemon leaves behind.
        let pidfile = dir.join(PIDFILE_NAME);
        std::fs::write(&pidfile, format!("{}\n", std::process::id())).unwrap();
        std::fs::set_permissions(&pidfile, std::fs::Permissions::from_mode(0o666)).unwrap();

        // A scan that ran and found nothing, so what is under test is
        // what the RECORD alone establishes — with the exe check
        // failing, as it does whenever the CLI runs from a different
        // path than the daemon, and then passing.
        for exe in [false, true] {
            let p = presence_of(
                &pidfile,
                &dir.join(IDENTITY_NAME),
                |_| exe,
                || crate::daemon_presence::Scan::NoneFound,
            );
            assert!(
                matches!(p, DaemonPresence::Unknown { .. }),
                "exe_matches={exe}: a live pid with no verifiable identity must be Unknown, \
                 not Gone — Gone is what let detach proceed: {p:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A recorded pid with no start-time cookie must not be signalled, and
    /// its resources must not be released either.
    ///
    /// The pair `(pid, start_ticks)` is what makes a process identity
    /// verifiable across PID reuse; without the cookie we can neither
    /// confirm the recorded VPP is still running nor rule it out. Signalling
    /// would risk SIGKILLing a stranger as root; releasing would risk
    /// unbinding a VF under a live VPP. So it refuses and says what to do —
    /// and it refuses BEFORE touching sysfs, which is what makes this
    /// testable off a router.
    #[test]
    fn a_pid_without_a_start_cookie_is_refused() {
        use packetframe_vpp_offload::resources::ResourceState;

        let dir = std::env::temp_dir().join(format!("pf-detach-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = ResourceState::empty();
        state.vpp_pid = Some(4242);
        state.vpp_start_ticks = None; // the cookie is missing
        state.save(&dir).unwrap();

        let e = detach_vpp_offload(&dir).expect_err("must refuse");
        assert!(e.contains("4242"), "{e}");
        assert!(
            e.contains("must not be signalled"),
            "the reason must be stated: {e}"
        );
        // The record survives, so a later attempt can still act on it.
        assert!(ResourceState::load(&dir).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// No state file means nothing was ever acquired: a clean no-op, so
    /// `detach --all` stays idempotent for operators who run it habitually.
    /// A record with a start-time cookie but NO boot id must be refused too.
    ///
    /// `VppProcess::adopt` returns `Ok(None)` here because it cannot verify
    /// the identity, not because the process is gone — `start_ticks` counts
    /// from boot while the state file under /var/lib survives a reboot, so
    /// without the boot id an unrelated process can satisfy a (pid, ticks)
    /// check. Treating that refusal as "gone" released the VF under a VPP
    /// that may still have been running.
    #[test]
    fn a_pid_without_a_boot_id_is_refused() {
        use packetframe_vpp_offload::resources::ResourceState;

        let dir = std::env::temp_dir().join(format!("pf-detach-boot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = ResourceState::empty();
        state.vpp_pid = Some(4242);
        state.vpp_start_ticks = Some(99_999);
        state.vpp_boot_id = None; // the third leg is missing
        state.save(&dir).unwrap();

        let e = detach_vpp_offload(&dir).expect_err("must refuse");
        assert!(e.contains("boot id"), "the missing leg must be named: {e}");
        assert!(
            e.contains("must not be signalled"),
            "and the reason stated: {e}"
        );
        assert!(
            ResourceState::load(&dir).unwrap().is_some(),
            "the record must survive so a later attempt can act on it"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Steering that cannot be removed blocks the teardown, and the
    /// record keeps naming exactly what is left.
    ///
    /// Releasing a VF that MCAM still points at blackholes the traffic it
    /// diverts, so the removal comes first and a refused removal stops the
    /// release. What changed when `steer_rules` acquired a writer is the
    /// *shape* of the guard: this path used to refuse unconditionally,
    /// which was correct while the field was always empty and became wrong
    /// the moment it was not — `detach --all` is the remedy every error in
    /// this subsystem points at, and one that refuses whenever a steered
    /// VPP had been running would strand the box.
    ///
    /// The port is a name the kernel refuses to give an interface (`/` is
    /// one of the characters `dev_valid_name()` rejects), so every ethtool
    /// call fails with `ENODEV` and what is exercised is the refusal path.
    /// It was `eth5`, which CI runners lack and a gateway has: on the lab
    /// EFG the read-back found no rule at either location, the teardown went
    /// on, and the release ran against the live sysfs (2026-11-04; nothing
    /// there to release, so nothing changed). A valid name nobody uses would
    /// only be absent by luck. The assertion is on the RECORD rather than on the
    /// message, because that is the invariant: rules that would not come
    /// out must stay findable, or nothing can ever remove them.
    #[test]
    fn steering_that_will_not_come_down_blocks_the_teardown() {
        use packetframe_vpp_offload::resources::{flatten_steer_rules, ResourceState};

        const PORT: &str = "pftest/absent0";
        let dir = std::env::temp_dir().join(format!("pf-detach-steer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut state = ResourceState::empty();
        state.steer_rules = vec![(PORT.to_string(), vec![0, 1])];
        state.steer_plans = vec![(
            PORT.to_string(),
            0,
            packetframe_vpp_offload::steer::RuleSet {
                rules: vec![packetframe_vpp_offload::steer::SteerRule::v4(
                    std::net::Ipv4Addr::new(198, 51, 100, 0),
                    24,
                    packetframe_vpp_offload::steer::Side::Dst,
                    0,
                    packetframe_vpp_offload::steer::RuleAction::Keep,
                    None,
                )],
                skipped_v6: 0,
            },
        )];
        let planned = state.steer_plans.clone();
        state.save(&dir).unwrap();

        let e = detach_vpp_offload(&dir).expect_err("must refuse while rules remain");
        assert!(e.contains(PORT), "the steered port must be named: {e}");
        assert!(e.contains("blackhole"), "and the consequence stated: {e}");
        assert!(
            e.contains("ethtool -N"),
            "and the manual escape hatch, since nothing else can clear them: {e}"
        );

        let after = ResourceState::load(&dir)
            .unwrap()
            .expect("the record must survive");
        assert_eq!(
            flatten_steer_rules(&after.steer_rules),
            vec![(PORT.to_string(), 0), (PORT.to_string(), 1)],
            "every rule still in the NIC must still be on the record"
        );
        assert_eq!(
            after.steer_plans, planned,
            "and so must the plan — it is what identifies the cookie-zero exemptions \
             among them, so a retry without it would disown the rules this attempt \
             just refused to abandon"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_state_file_is_a_clean_no_op() {
        let dir = std::env::temp_dir().join(format!("pf-detach-none-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(detach_vpp_offload(&dir).is_ok());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

/// The terminal scrub. Host-runnable on purpose: this is the rule that
/// existed on one path to an operator's TTY and not on the other, which
/// is exactly the shape that gets missed.
#[cfg(all(test, feature = "fast-path"))]
mod terminal_scrub_tests {
    use super::*;

    /// An ANSI escape in module-supplied text must not reach the
    /// terminal. `scrub_control_chars` has said so since the May 2026
    /// audit; the health surface is a second path to the same TTY and
    /// was not using it.
    #[test]
    fn an_escape_sequence_cannot_reach_the_terminal() {
        let hostile = "ntuple insert failed: \x1b[2J\x1b[1;1Hgotcha";
        let clean = scrub_for_terminal(hostile);
        assert!(!clean.contains('\x1b'), "{clean:?}");
        assert!(
            clean.contains("gotcha") && clean.contains("ntuple insert failed"),
            "the actual message must survive, or the scrub costs the operator the diagnosis: \
             {clean:?}"
        );
    }

    /// A newline must not survive either — on a terminal it FORGES A ROW.
    ///
    /// This is what makes the display scrub stricter than the marker
    /// scrub rather than the same function reused: the marker file keeps
    /// newlines because lines are its record separator. Here a subsystem
    /// message ending in a fake health line would print a module verdict
    /// no module reported, and the strings carry VPP/ethtool text from
    /// outside this process.
    #[test]
    fn a_newline_cannot_forge_a_health_row() {
        let forged = "cannot reach VPP\n  vpp-offload: healthy";
        let clean = scrub_for_terminal(forged);
        assert!(!clean.contains('\n'), "{clean:?}");
        assert_eq!(clean, "cannot reach VPP   vpp-offload: healthy");
    }

    /// A per-module failure is not a rejection: the modules it does not
    /// name applied the new config, and nothing rolled them back.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_module_failure_marker_reads_as_partially_applied() {
        match parse_reconfigure_marker("ERR module: vpp-offload: busy 1700000000000000000\n") {
            Err(ReconfigureError::PartiallyApplied(m)) => assert_eq!(m, "vpp-offload: busy"),
            other => panic!("{other:?}"),
        }
        match parse_reconfigure_marker("ERR validate: unsafe 1700000000000000000\n") {
            Err(ReconfigureError::DaemonRejected(m)) => assert_eq!(m, "validate: unsafe"),
            other => panic!("{other:?}"),
        }
    }

    /// And the marker path keeps its newlines, so this did not quietly
    /// change the file format underneath `packetframe reconfigure`.
    #[test]
    fn the_marker_scrub_still_keeps_its_record_separator() {
        assert_eq!(crate::scrub::scrub_control_chars("a\nb\tc"), "a\nb\tc");
        assert_eq!(crate::scrub::scrub_control_chars("a\x1bb"), "a?b");
    }
}

#[cfg(all(test, target_os = "linux"))]
mod vpp_restart_tests {
    use super::*;

    #[test]
    fn the_answer_is_taken_only_for_this_request() {
        let ok = "OK r1-2 steering is down; the old VPP is stopped 1764331200000000000\n";
        assert_eq!(
            parse_restart_marker(ok, "r1-2"),
            Some(Ok("steering is down; the old VPP is stopped".into()))
        );
        assert_eq!(parse_restart_marker(ok, "r9-9"), None, "another request's");
        let err = "ERR r1-2 module `vpp-offload`: API mismatch 1764331200000000000";
        assert_eq!(
            parse_restart_marker(err, "r1-2"),
            Some(Err("module `vpp-offload`: API mismatch".into()))
        );
        assert_eq!(
            parse_restart_marker("OK r1-2 17643", "r1-2"),
            Some(Ok(String::new()))
        );
        assert_eq!(parse_restart_marker("garbage", "r1-2"), None);
        assert_eq!(parse_restart_marker("", "r1-2"), None);
    }

    #[test]
    fn sigcgt_says_whether_sigusr2_is_caught() {
        // SIGHUP, SIGINT, SIGUSR1, SIGUSR2 (12 → bit 11), SIGTERM.
        let new = "Name:\tpacketframe\nSigCgt:\t0000000000004a03\n";
        assert_eq!(caught_in_status(new, libc::SIGUSR2), Some(true));
        // The same daemon before SIGUSR2 was registered.
        let old = "SigCgt:\t0000000000004203\n";
        assert_eq!(caught_in_status(old, libc::SIGUSR2), Some(false));
        assert_eq!(caught_in_status(old, libc::SIGHUP), Some(true));
        assert_eq!(caught_in_status("Name:\tx\n", libc::SIGUSR2), None);
    }

    /// A second request while one waits for its answer is refused; the
    /// slot is free again once the first is done.
    #[test]
    fn restart_requests_are_serialized() {
        let dir = std::env::temp_dir().join(format!("pf-restart-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let first = lock_restart_requests(&dir).unwrap();
        let second = lock_restart_requests(&dir).unwrap_err();
        assert!(
            second.contains("another `packetframe vpp restart`"),
            "{second}"
        );
        drop(first);
        lock_restart_requests(&dir).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The handle signals the process it was opened on, and only it.
    #[test]
    fn a_pidfd_signals_its_own_process() {
        let me = PidFd::open(std::process::id() as libc::pid_t).unwrap();
        me.send(0).unwrap();
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let fd = PidFd::open(pid).unwrap();
        child.wait().unwrap();
        assert!(fd.send(0).is_err(), "a reaped process cannot be signalled");
    }

    #[test]
    fn request_ids_are_plain_and_short() {
        assert!(valid_restart_id("r1764331200000-4242"));
        assert!(!valid_restart_id(""));
        assert!(!valid_restart_id("r1 OK"));
        assert!(!valid_restart_id("r1\nOK"));
        assert!(!valid_restart_id(&"r".repeat(65)));
    }
}
