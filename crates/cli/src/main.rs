//! `packetframe`, PacketFrame CLI.
//!
//! See SPEC.md §7.4 for the subcommand surface. `run` loads + attaches
//! the fast-path module via aya, persists the pin registry, and blocks
//! on SIGTERM/SIGINT for graceful exit. `detach` and `status` read the
//! pin registry and the live stats map respectively. SIGHUP triggers a
//! delta-only reconcile (allowlists, VLAN-resolve, devmap) without
//! detaching. `fib` (Option F, Phase 3.8, see SPEC.md §4.11) opens
//! the pinned PacketFrame FIB maps directly for inspection.

mod atomic;
#[cfg(all(target_os = "linux", feature = "fast-path"))]
mod breaker;
mod daemon_presence;
mod events_cli;
mod feasibility;
#[cfg(all(target_os = "linux", feature = "fast-path"))]
mod fib_cli;
#[cfg(feature = "flow-export")]
mod flow_export_cli;
#[cfg(feature = "dev-tools")]
mod flow_synth;
#[cfg(feature = "fast-path")]
mod health;
mod loader;
pub(crate) mod logging;
#[cfg(all(target_os = "linux", feature = "fast-path"))]
mod metrics;
#[cfg(feature = "probe")]
mod probe;
#[cfg(all(target_os = "linux", feature = "vpp-offload"))]
mod sampler_cli;
mod scrub;
#[cfg(feature = "vpp-offload")]
mod vpp_cli;
#[cfg(feature = "vpp-offload")]
mod vpp_restart_cli;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use packetframe_common::config::Config;

/// Exit codes per SPEC.md §7.3.
pub(crate) const EXIT_OK: u8 = 0;
pub(crate) const EXIT_STARTUP_ERROR: u8 = 1;
pub(crate) const EXIT_RUNTIME_ERROR: u8 = 2;
/// `feasibility` only: every core requirement passed but a declared
/// module's attach gates are failing. Distinct from
/// `EXIT_STARTUP_ERROR` so automation gating fast-path work does not
/// false-negative on a box that is only missing the vpp-offload layer
/// (review finding on #200; extends the §7.3 set — spec note owed).
pub(crate) const EXIT_MODULE_BLOCKED: u8 = 3;

/// Default config path used when the caller omits `--config`. Matches
/// the systemd-unit install location in the deployment playbook so
/// `packetframe run` alone works without flags on a standard deploy.
pub(crate) const DEFAULT_CONFIG_PATH: &str = "/etc/packetframe/packetframe.conf";

/// Resolve a caller-supplied `Option<PathBuf>` against the default.
/// Returns the caller's value if `Some`; otherwise returns the default
/// path unchanged. We deliberately don't stat the path here, the
/// config parser emits a clear "I/O error reading {path}" if the
/// default file is missing, which is a more actionable error than a
/// generic "provide --config".
pub(crate) fn config_path_or_default(caller: Option<PathBuf>) -> PathBuf {
    caller.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

/// The config `detach` reads, given `--config`, `--all`, `--keep-vpp`
/// and whether the default config file exists.
///
/// A scoped detach (and `--keep-vpp`, which checks the running VPP
/// against the config the next start reads) always has one. `--all`
/// needs no config to know WHAT to tear down, but it still needs one to
/// know WHERE: `state-dir` and `bpffs-root` come from it. It used to
/// read none, so on a box whose config sets `state-dir`, `detach --all`
/// looked for VPP's state file in the default directory, found nothing,
/// and left VPP running; the next start found the recorded VPP and
/// terminated it itself. So `--all` reads the default config when there
/// is one, and falls back to the built-in defaults only when there is
/// not (a box being cleaned up after its config was removed).
fn detach_config_path(
    config: Option<PathBuf>,
    all: bool,
    keep_vpp: bool,
    default_exists: bool,
) -> Option<PathBuf> {
    config.or_else(|| {
        (!all || keep_vpp || default_exists).then(|| PathBuf::from(DEFAULT_CONFIG_PATH))
    })
}

#[derive(Parser)]
#[command(
    name = "packetframe",
    version,
    about = "Modular eBPF data plane.",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Probe the host kernel for PacketFrame's capability requirements.
    Feasibility {
        /// Optional config path. When supplied, `bpffs-root` from config is
        /// probed instead of the default, and configured interfaces are
        /// checked against /sys/class/net. Also enables the per-interface
        /// XDP trial-attach probe for every `attach`ed iface.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Emit a human-readable table instead of JSON.
        #[arg(long)]
        human: bool,
    },

    /// Run PacketFrame in the foreground: load + attach + block on signal.
    Run {
        /// Path to the config file. Defaults to
        /// `/etc/packetframe/packetframe.conf`.
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Detach attached programs by removing every pin under the
    /// module's bpffs pin root. Removing a link pin triggers the
    /// kernel-side XDP detach; removing map and program pins is
    /// housekeeping.
    Detach {
        /// Path to the config file. Defaults to
        /// `/etc/packetframe/packetframe.conf`.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Tear down every PacketFrame pin across every module, not
        /// just the one in the supplied config.
        #[arg(long)]
        all: bool,
        /// Leave vpp-offload running — VPP, its VFs, hugepages and MCAM
        /// steering rules — and tear down every other module (implies
        /// `--all` for them), so the next
        /// `packetframe run` adopts it and steered traffic keeps flowing
        /// across the restart: stop, `detach --keep-vpp`, start. Without
        /// vpp-offload (and no VPP on record) it is the same restart: it
        /// keeps the fast-path's wan-egress rules.
        #[arg(long)]
        keep_vpp: bool,
        /// Also remove the fast-path route ledger the last clean stop
        /// left in `state-dir`, so the next start loads its route table
        /// cold from the route source (minutes on a full table) instead
        /// of seeding it in seconds. Every detach keeps the ledger
        /// without this, `--all` included: the next start refuses one
        /// that is too old (`max-age`), from another route source or
        /// forwarding mode, damaged, or not root's own. Use it only when
        /// the routes in the ledger themselves are not wanted, even until
        /// the route source's replay replaces them: say the route
        /// source's own filters changed while PacketFrame was down.
        /// Refused with `--keep-vpp` while a VPP is on record: the kept
        /// VPP keeps its routes and the next start adopts them.
        #[arg(long)]
        drop_ledger: bool,
    },

    /// Show attach state and live counter values.
    Status {
        /// Path to the config file. Defaults to
        /// `/etc/packetframe/packetframe.conf`.
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Re-read config and apply hot-reloadable changes (allow-prefix,
    /// block-prefix, dry-run, forwarding-mode, mss-clamp, log-level,
    /// etc.) on the running daemon without touching attach state. Note
    /// that `log-level` does nothing while `RUST_LOG` is set in the
    /// daemon's environment: env beats file. Reads the
    /// daemon's PID file, sends SIGHUP, then polls the
    /// `last-reconfigure.timestamp` marker for confirmation.
    /// Equivalent to `systemctl reload packetframe` under systemd.
    /// Attach-set changes (interfaces added/removed) require a full
    /// restart and are silently skipped; run `packetframe status`
    /// after the reload to see what's currently attached.
    Reconfigure {
        /// Path to the config file. Defaults to
        /// `/etc/packetframe/packetframe.conf`. Used to discover the
        /// daemon's `state-dir` (and from there, the PID file).
        #[arg(long)]
        config: Option<PathBuf>,
    },

    /// Print the persistent event log: steering, verify, restarts and
    /// adoption, reconfigure outcomes, health transitions — the history
    /// the journal does not keep. Reads the current file and its rotated
    /// `.1`; works without the daemon running.
    Events(events_cli::EventsArgs),

    /// Direct BPF map ops for debugging. Not yet implemented; both
    /// this and `reconfigure` need live map handles from the running
    /// loader.
    Map {
        module: String,
        map: String,
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },

    /// Inspect the PacketFrame FIB maps. Opens the pinned LPM tries and
    /// nexthop arrays directly; works without the daemon running.
    #[cfg(all(target_os = "linux", feature = "fast-path"))]
    Fib {
        #[command(subcommand)]
        op: fib_cli::FibOp,
    },

    /// Development: send synthetic flow telemetry (sFlow v5, NetFlow v9,
    /// IPFIX flows or IPFIX packet reports) for a modelled packet stream to
    /// a collector, to check how it reads PacketFrame's export formats.
    /// Low-rate by design; built only with the `dev-tools` feature.
    #[cfg(feature = "dev-tools")]
    FlowSynth(flow_synth::FlowSynthArgs),
    /// Flow export: what its collectors need to know that its datagrams
    /// do not carry, such as the interfaces its ifIndexes name.
    #[cfg(feature = "flow-export")]
    FlowExport {
        #[command(subcommand)]
        op: flow_export_cli::FlowExportOp,
    },
    /// The VPP sampler (flow export, lab tooling): its coverage and
    /// counters, its samples, and the desired.conf it samples by.
    #[cfg(all(target_os = "linux", feature = "vpp-offload"))]
    Sampler {
        #[command(subcommand)]
        op: sampler_cli::SamplerOp,
    },

    /// VPP's statistics, read without clearing or changing anything:
    /// `summary` (the default, also in `packetframe status`),
    /// `interfaces`, `errors`, `runtime`, `buffers`, `memory`, `fib`,
    /// `mss-clamp`. Rates come from two reads `--interval` apart. And
    /// `restart`: replace the running VPP with a fresh process (say, after
    /// installing a new VPP package) without restarting the daemon.
    #[cfg(feature = "vpp-offload")]
    Vpp(vpp_cli::VppArgs),

    /// Attach a diagnostic XDP program, dump the first 16 bytes of a
    /// sample of incoming packets, detach. Built to answer "what does
    /// this driver hand to XDP?" when an interface's counters suggest
    /// the driver is delivering something other than Ethernet-shaped
    /// frames to native XDP.
    #[cfg(feature = "probe")]
    Probe {
        /// Interface to probe.
        #[arg(long)]
        iface: String,
        /// How long to sample. Accepts `30s`, `1m`, `500ms`, or a
        /// bare number of seconds. Default 10s keeps the tool quick
        /// to run while typically capturing a representative sample
        /// on live traffic.
        #[arg(long, default_value = "10s", value_parser = parse_duration)]
        duration: Duration,
        /// Attach mode. `auto` = native, fall back to generic;
        /// `native` = driver XDP; `generic` = SKB XDP. Comparing
        /// `native` vs `generic` output on the same iface is the
        /// standard way to confirm a driver-specific non-conformance.
        #[arg(long, default_value = "auto", value_parser = parse_mode)]
        mode: packetframe_probe::AttachMode,
        /// Byte offset at which the BPF program samples each packet's
        /// head. Default `0` (start of `xdp->data`). Non-zero values
        /// are for diagnosing drivers that point `xdp->data` into
        /// headroom instead of at the packet, e.g. `--offset 128`
        /// on rvu-nicpf pre-Linux-v6.8 to see the real Ethernet
        /// header. Capped at 512.
        #[arg(long, default_value_t = 0)]
        offset: u16,
    },
}

#[cfg(any(feature = "probe", feature = "dev-tools", feature = "vpp-offload"))]
fn parse_duration(s: &str) -> Result<Duration, String> {
    // Unit suffixes: `ms`, `s`, `m`, parsed in longest-match order so
    // `ms` wins over `s`. Bare integers are treated as seconds, which
    // matches the feel of most "how long" CLI flags.
    if let Some(num) = s.strip_suffix("ms") {
        num.parse::<u64>()
            .map(Duration::from_millis)
            .map_err(|e| format!("bad millisecond count in `{s}`: {e}"))
    } else if let Some(num) = s.strip_suffix('s') {
        num.parse::<u64>()
            .map(Duration::from_secs)
            .map_err(|e| format!("bad second count in `{s}`: {e}"))
    } else if let Some(num) = s.strip_suffix('m') {
        num.parse::<u64>()
            .map(|m| Duration::from_secs(m * 60))
            .map_err(|e| format!("bad minute count in `{s}`: {e}"))
    } else {
        s.parse::<u64>().map(Duration::from_secs).map_err(|e| {
            format!("expected `<n>s`, `<n>ms`, `<n>m`, or a bare second count; got `{s}`: {e}")
        })
    }
}

#[cfg(feature = "probe")]
fn parse_mode(s: &str) -> Result<packetframe_probe::AttachMode, String> {
    match s {
        "auto" => Ok(packetframe_probe::AttachMode::Auto),
        "native" => Ok(packetframe_probe::AttachMode::Native),
        "generic" => Ok(packetframe_probe::AttachMode::Generic),
        other => Err(format!(
            "expected one of `auto`, `native`, `generic`; got `{other}`"
        )),
    }
}

/// Put SIGPIPE back to the kernel default before anything prints.
///
/// Rust ignores SIGPIPE at startup, so a write to a closed pipe returns
/// EPIPE and `println!` panics on it. That turns `packetframe status |
/// head` — an entirely ordinary thing for an operator to type — into:
///
/// ```text
/// thread 'main' panicked at library/std/src/io/stdio.rs:
/// failed printing to stdout: Broken pipe (os error 32)
/// ```
///
/// which reads like packetframe broke rather than like `head` having
/// seen enough. Observed on the shadow during the first bring-up, on a
/// command whose output an operator was trying to trim.
///
/// The default disposition kills the process silently, which is what
/// every other Unix tool does and what the shell expects. `run` inherits
/// the same behaviour: a daemon whose stdout reader goes away now exits
/// on the signal instead of panicking, which is the better of the two —
/// and it cannot fire spuriously, since SIGPIPE needs the read end
/// actually closed. Under systemd stdout is the journal socket and the
/// case does not arise at all.
///
/// Not unit-tested: the behaviour is a process-level signal disposition,
/// and any test that could observe it would be re-testing libc. It is
/// verified the way it was found — by piping the output into `head`.
///
/// Gated on Linux rather than on `unix` because that is where `libc` is
/// a dependency of this crate, and where the daemon runs. A macOS dev
/// build keeps the panic; nobody operates a router from one.
#[cfg(target_os = "linux")]
fn restore_default_sigpipe() {
    // SAFETY: `signal` with SIG_DFL on SIGPIPE is async-signal-safe and
    // runs before any thread is spawned.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(target_os = "linux"))]
fn restore_default_sigpipe() {}

fn main() -> ExitCode {
    restore_default_sigpipe();

    // Reloadable, at the built-in default. `global.log-level` from the
    // config takes over once there is a config to read it from; see
    // [`logging`] for the ordering and the `RUST_LOG` precedence.
    logging::init();

    let cli = Cli::parse();
    match cli.command {
        Command::Feasibility { config, human } => run_feasibility(config, human),
        Command::Run { config } => {
            // Before the config, the runtimes and the modules, while
            // this is still the process's only thread; the daemon only.
            // Why, and the GLIBC_TUNABLES precedence, in
            // `packetframe_common::malloc`.
            packetframe_common::malloc::disable_fastbins();
            let path = config_path_or_default(config);
            match loader::run(&path) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(loader::RunError::Startup(msg)) => {
                    tracing::error!(error = %msg, "startup failed");
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
                Err(loader::RunError::Runtime(msg)) => {
                    tracing::error!(error = %msg, "runtime error");
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }
        Command::Detach {
            config,
            all,
            keep_vpp,
            drop_ledger,
        } => {
            let path = detach_config_path(
                config,
                all,
                keep_vpp,
                std::path::Path::new(DEFAULT_CONFIG_PATH).exists(),
            );
            match loader::detach(path.as_deref(), all, keep_vpp, drop_ledger) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(e) => {
                    tracing::error!(error = %e);
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }
        Command::Status { config } => {
            let path = config_path_or_default(config);
            match loader::status(&path) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(e) => {
                    tracing::error!(error = %e);
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }
        Command::Reconfigure { config } => {
            let path = config_path_or_default(config);
            match loader::reconfigure(&path) {
                Ok(()) => ExitCode::from(EXIT_OK),
                Err(loader::ReconfigureError::Io(msg)) => {
                    tracing::error!(error = %msg, "reconfigure failed");
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
                Err(loader::ReconfigureError::DaemonNotRunning(msg)) => {
                    tracing::error!(error = %msg, "reconfigure: daemon not running");
                    ExitCode::from(EXIT_STARTUP_ERROR)
                }
                Err(loader::ReconfigureError::DaemonRejected(msg)) => {
                    tracing::error!(error = %msg, "reconfigure: daemon rejected the new config");
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
                Err(loader::ReconfigureError::PartiallyApplied(msg)) => {
                    tracing::error!(
                        failed = %msg,
                        "reconfigure: the module(s) named here failed to apply the new config; \
                         every other module applied it, and nothing was rolled back"
                    );
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
                Err(loader::ReconfigureError::Timeout) => {
                    tracing::error!(
                        "reconfigure: no acknowledgment from the daemon within 5s, \
                         daemon may be wedged. Check `journalctl -u packetframe`."
                    );
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            }
        }
        Command::Events(args) => events_cli::run(args),
        Command::Map { .. } => not_implemented("map"),
        #[cfg(all(target_os = "linux", feature = "fast-path"))]
        Command::Fib { op } => fib_cli::run(op),
        #[cfg(feature = "dev-tools")]
        Command::FlowSynth(args) => flow_synth::run(args),
        #[cfg(feature = "flow-export")]
        Command::FlowExport { op } => flow_export_cli::run(op),
        #[cfg(all(target_os = "linux", feature = "vpp-offload"))]
        Command::Sampler { op } => sampler_cli::run(op),
        #[cfg(feature = "vpp-offload")]
        Command::Vpp(args) => vpp_cli::run(args),
        #[cfg(feature = "probe")]
        Command::Probe {
            iface,
            duration,
            mode,
            offset,
        } => probe::run(iface, mode, duration, offset),
    }
}

fn run_feasibility(config: Option<PathBuf>, human: bool) -> ExitCode {
    let inputs = match &config {
        Some(path) => match Config::from_file(path) {
            Ok(c) => {
                if let Err(e) = c.validate_interfaces() {
                    eprintln!("config interface check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                if let Err(e) = c.validate_fast_path() {
                    eprintln!("fast-path config check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                if let Err(e) = c.validate_vpp_offload() {
                    eprintln!("vpp-offload config check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                if let Err(e) = c.validate_guard() {
                    eprintln!("guard config check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                if let Err(e) = c.validate_neigh_snoop() {
                    eprintln!("neigh-snoop config check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                if let Err(e) = c.validate_flow_export() {
                    eprintln!("flow-export config check failed: {e}");
                    return ExitCode::from(EXIT_STARTUP_ERROR);
                }
                feasibility::FeasibilityInputs::from_config(&c)
            }
            Err(e) => {
                eprintln!("config parse error: {e}");
                return ExitCode::from(EXIT_STARTUP_ERROR);
            }
        },
        None => feasibility::FeasibilityInputs::default(),
    };

    let report = feasibility::probe_and_render(&inputs, human);
    if let Some(json) = report.json_output {
        println!("{json}");
    }
    if report.passed {
        ExitCode::from(EXIT_OK)
    } else if report.vpp_blocked_only {
        ExitCode::from(EXIT_MODULE_BLOCKED)
    } else {
        ExitCode::from(EXIT_STARTUP_ERROR)
    }
}

fn not_implemented(name: &str) -> ExitCode {
    tracing::warn!(
        subcommand = name,
        "not implemented in this release, tracked in the v0.1 plan"
    );
    ExitCode::from(EXIT_RUNTIME_ERROR)
}

#[cfg(test)]
mod detach_config_tests {
    use super::*;

    #[test]
    fn detach_all_reads_the_default_config_when_there_is_one() {
        let default = Some(PathBuf::from(DEFAULT_CONFIG_PATH));
        // `--all` still needs the config's `state-dir` to find VPP.
        assert_eq!(detach_config_path(None, true, false, true), default);
        // With no config on the box, the built-in defaults.
        assert_eq!(detach_config_path(None, true, false, false), None);
        // Scoped and `--keep-vpp` always read one.
        assert_eq!(detach_config_path(None, false, false, false), default);
        assert_eq!(detach_config_path(None, true, true, false), default);
        // `--config` wins.
        let given = Some(PathBuf::from("/tmp/other.conf"));
        assert_eq!(detach_config_path(given.clone(), true, false, true), given);
    }

    /// The route ledger stays unless `--drop-ledger` says otherwise.
    #[test]
    fn detach_keeps_the_route_ledger_unless_told_to_drop_it() {
        let drop_ledger =
            |args: &[&str]| match Cli::try_parse_from([&["packetframe", "detach"], args].concat())
                .unwrap()
                .command
            {
                Command::Detach { drop_ledger, .. } => drop_ledger,
                _ => unreachable!("parsed as detach"),
            };
        assert!(!drop_ledger(&[]));
        assert!(!drop_ledger(&["--all"]));
        assert!(!drop_ledger(&["--keep-vpp"]));
        assert!(drop_ledger(&["--all", "--drop-ledger"]));
        assert!(drop_ledger(&["--drop-ledger"]));
    }
}
