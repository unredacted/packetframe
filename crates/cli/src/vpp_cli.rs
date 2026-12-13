//! `packetframe vpp`: the statistics of the VPP vpp-offload runs, read
//! without changing anything, and the VPP lines of `packetframe status`;
//! and `restart`, the one action ([`crate::vpp_restart_cli`]).
//!
//! Sources, in order of preference:
//! - VPP's stats segment ([`packetframe_vpp_offload::statseg`]) for
//!   interfaces, errors, buffers, heaps and per-thread loop figures. It is
//!   shared memory, mapped from VPP's own descriptor in `/proc/<pid>/fd`,
//!   so reading it asks nothing of VPP and answers while VPP's main
//!   thread is busy (a table load). The stats socket is the fallback; its
//!   handshake waits on that main thread.
//! - The binary API (`cli_inband`, `mss_clamp_get`) for what the segment
//!   does not hold: per-node runtime (only in the segment under `statseg
//!   { per-node-counters on }`, which PacketFrame does not set), FIB route
//!   counts and MSS clamps. Those requests run on VPP's main thread, so
//!   they wait behind a table load.
//! - `/proc` for the main thread's CPU, and sysfs for hugepages.
//!
//! Rates come from two reads `--interval` apart. Nothing here clears a
//! VPP counter: other readers (dashboards, an operator's own `vppctl`)
//! would lose theirs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Subcommand;
use packetframe_common::config::Config;
use packetframe_vpp_offload::statseg::{self, Combined, Snapshot};
use serde::Serialize;

use crate::scrub::scrub_for_terminal;

#[derive(clap::Args)]
pub struct VppArgs {
    #[command(subcommand)]
    op: Option<VppOp>,
    /// Path to the config file. Defaults to
    /// `/etc/packetframe/packetframe.conf`.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Emit JSON instead of text.
    #[arg(long, global = true)]
    json: bool,
    /// How long to sample for rates: the counters are read twice this far
    /// apart. `500ms`, `2s`, or a bare number of seconds; 100ms to 60s.
    #[arg(long, global = true, default_value = "1s", value_parser = crate::parse_duration)]
    interval: Duration,
}

#[derive(Subcommand, Clone, Copy, Debug, PartialEq, Eq)]
pub enum VppOp {
    /// The short summary `packetframe status` prints (the default).
    Summary,
    /// Per interface: packets and bits per second each way, drops,
    /// punts, NIC ring misses and errors, with the port each belongs to.
    Interfaces {
        /// Include RX packet deltas by VPP thread (0 is main).
        #[arg(long)]
        per_thread: bool,
    },
    /// VPP's error counters that are not zero, by node, with their rate.
    Errors,
    /// Per thread: core, loops/s, vectors per call, main-thread CPU; and
    /// per node: vectors and calls per second over the interval.
    Runtime {
        /// Every node, not only those that took vectors or calls.
        #[arg(long)]
        all: bool,
    },
    /// Buffer pools: in use, cached and free.
    Buffers,
    /// VPP's heaps, its stats segment, and the hugepage pool.
    Memory,
    /// Routes per FIB table and family.
    Fib,
    /// The TCP MSS clamps VPP holds, by interface.
    MssClamp,
    /// Replace the running VPP with a fresh process while the daemon keeps
    /// running: typically after installing a new VPP package. Steering
    /// comes off VPP first (traffic moves to the eBPF fast path, which
    /// stays attached with its full FIB), the old VPP is stopped, the VPP
    /// binary now on disk is started and loaded from the daemon's route
    /// mirror, verified, and steered again if steering is wanted (it was
    /// on, or `steer-at-start` wants it), through the same gates as any
    /// first steer. NICs and VFs stay bound throughout.
    ///
    /// Refused, with nothing changed, when the API files the installed
    /// package ships disagree with this PacketFrame's, or when steering
    /// cannot be taken off. Without `--no-wait` it follows the fresh load
    /// in the event log until steering is back (or the load is verified,
    /// when nothing is to be steered) or `--timeout` passes.
    Restart {
        /// Return once the old VPP is stopped instead of following the
        /// fresh load.
        #[arg(long)]
        no_wait: bool,
        /// How long to follow the fresh load: `90s`, `10m`, or seconds.
        /// The restart carries on past it either way.
        #[arg(long, default_value = "15m", value_parser = crate::parse_duration)]
        timeout: Duration,
    },
}

const MIN_INTERVAL: Duration = Duration::from_millis(100);
const MAX_INTERVAL: Duration = Duration::from_secs(60);
/// Bounds the stats-socket handshake and every binary-API request.
const TIMEOUT: Duration = Duration::from_secs(5);
/// The sample `packetframe status` takes.
const STATUS_INTERVAL: Duration = Duration::from_secs(1);

pub fn run(args: VppArgs) -> ExitCode {
    let op = args.op.unwrap_or(VppOp::Summary);
    // An action on the daemon, not a read of VPP: it goes through the
    // daemon, and needs no VPP to be found here first.
    if let VppOp::Restart { no_wait, timeout } = op {
        return crate::vpp_restart_cli::restart(
            &crate::config_path_or_default(args.config),
            no_wait,
            timeout,
        );
    }
    let interval = args.interval.clamp(MIN_INTERVAL, MAX_INTERVAL);
    let path = crate::config_path_or_default(args.config);
    let config = match Config::from_file(&path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config parse: {e}");
            return ExitCode::from(crate::EXIT_STARTUP_ERROR);
        }
    };
    let vpp = match locate(&config, &path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(crate::EXIT_STARTUP_ERROR);
        }
    };
    match view(op, &vpp, interval, args.json) {
        Ok(out) => {
            print!("{out}");
            ExitCode::from(crate::EXIT_OK)
        }
        Err(e) => {
            eprintln!("{}", scrub_for_terminal(&e));
            ExitCode::from(crate::EXIT_RUNTIME_ERROR)
        }
    }
}

fn view(op: VppOp, vpp: &Vpp, interval: Duration, json: bool) -> Result<String, String> {
    fn out<T: Serialize>(v: &T, json: bool, text: impl Fn(&T) -> String) -> String {
        if json {
            let mut s = serde_json::to_string_pretty(v).expect("views serialize");
            s.push('\n');
            s
        } else {
            text(v)
        }
    }
    Ok(match op {
        VppOp::Summary => {
            let (a, b) = vpp.sample_pair(interval)?;
            out(&summary(vpp, &a, &b), json, render_summary)
        }
        VppOp::Interfaces { per_thread } => {
            let (a, b) = vpp.sample_pair(interval)?;
            out(
                &interfaces(vpp, &a, &b, per_thread),
                json,
                render_interfaces,
            )
        }
        VppOp::Errors => {
            let (a, b) = vpp.sample_pair(interval)?;
            out(&errors(&a, &b), json, render_errors)
        }
        VppOp::Runtime { all } => out(&vpp.runtime(interval, all)?, json, render_runtime),
        VppOp::Buffers => out(&buffers(&vpp.sample()?), json, render_buffers),
        VppOp::Memory => out(&memory(vpp, &vpp.sample()?), json, render_memory),
        VppOp::Fib => out(&vpp.fib()?, json, render_fib),
        VppOp::MssClamp => out(&vpp.mss_clamps()?, json, render_mss_clamps),
        VppOp::Restart { .. } => unreachable!("`run` hands a restart to the daemon"),
    })
}

/// The VPP lines of `packetframe status`: nothing when vpp-offload is not
/// configured, one line when VPP is not running or cannot be read.
pub fn status_lines(config: &Config, config_path: &Path) -> Vec<String> {
    if !config.modules.iter().any(|m| m.name == "vpp-offload") {
        return Vec::new();
    }
    let vpp = match locate(config, config_path) {
        Ok(v) => v,
        Err(Unavailable::NotRunning(why)) => return vec![format!("VPP: not running ({why})")],
        Err(e) => return vec![format!("VPP: {e}")],
    };
    match vpp.sample_pair(STATUS_INTERVAL) {
        Ok((a, b)) => render_summary(&summary(&vpp, &a, &b))
            .lines()
            .map(str::to_string)
            .collect(),
        Err(e) => vec![format!("VPP: pid {}, stats unreadable: {e}", vpp.pid)],
    }
}

// ---------------------------------------------------------------------
// Finding VPP
// ---------------------------------------------------------------------

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Unavailable {
    #[error("vpp-offload is not configured in {0}")]
    NotConfigured(String),
    #[error("VPP is not running: {0}")]
    NotRunning(String),
    #[error("{0}")]
    Unreadable(String),
}

/// One port vpp-offload gave VPP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Port {
    pub iface: String,
    pub sw_if_index: u32,
    pub steered: bool,
}

/// The running VPP, as vpp-offload recorded it.
pub struct Vpp {
    pub pid: i32,
    stats_socket: PathBuf,
    api_socket: PathBuf,
    ports: Vec<Port>,
    /// The hugepage size VPP's pool is in, and the pages vpp-offload
    /// reserved (0 when it took none and VPP uses what the host had).
    hugepage_bytes: u64,
    hugepages_reserved: u32,
}

fn locate(config: &Config, config_path: &Path) -> Result<Vpp, Unavailable> {
    use packetframe_vpp_offload::bringup::{API_SOCKET, STARTUP_CONF};
    use packetframe_vpp_offload::resources::ResourceState;

    if !config.modules.iter().any(|m| m.name == "vpp-offload") {
        return Err(Unavailable::NotConfigured(
            config_path.display().to_string(),
        ));
    }
    let state_dir = &config.global.state_dir;
    let state = ResourceState::load(state_dir)
        .map_err(Unavailable::Unreadable)?
        .ok_or_else(|| {
            Unavailable::NotRunning(format!("no vpp-offload state in {}", state_dir.display()))
        })?;
    let (Some(pid), Some(ticks)) = (state.vpp_pid, state.vpp_start_ticks) else {
        return Err(Unavailable::NotRunning(format!(
            "no VPP on record in {}",
            state_dir.display()
        )));
    };
    if !is_recorded_vpp(pid, ticks, state.vpp_boot_id.as_deref()) {
        return Err(Unavailable::NotRunning(format!(
            "the recorded VPP (pid {pid}) is gone"
        )));
    }
    // VPP's own record of where it listens: the startup.conf it was
    // started from, which vpp-offload renders before every spawn.
    let stats_socket = std::fs::read_to_string(STARTUP_CONF)
        .map(|c| statseg::socket_from_startup_conf(&c))
        .map_err(|e| Unavailable::Unreadable(format!("read {STARTUP_CONF}: {e}")))?;
    let steered = |iface: &str| {
        state
            .steer_rules
            .iter()
            .any(|(i, rules)| i == iface && !rules.is_empty())
    };
    Ok(Vpp {
        pid,
        stats_socket,
        api_socket: PathBuf::from(API_SOCKET),
        ports: state
            .ports
            .iter()
            .filter_map(|p| {
                Some(Port {
                    iface: p.iface.clone(),
                    sw_if_index: p.sw_if_index?,
                    steered: steered(&p.iface),
                })
            })
            .collect(),
        hugepage_bytes: if state.hugepage_pool_bytes != 0 {
            state.hugepage_pool_bytes
        } else {
            packetframe_vpp_offload::default_hugepage_bytes()
        },
        hugepages_reserved: state.hugepage_pages,
    })
}

/// Whether `pid` is still the process the state file recorded.
#[cfg(target_os = "linux")]
fn is_recorded_vpp(pid: i32, ticks: u64, boot: Option<&str>) -> bool {
    use packetframe_vpp_offload::process::{boot_id, parse_start_ticks};
    let live_ticks = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| parse_start_ticks(&s));
    let same_boot = match (boot, boot_id()) {
        (Some(b), Ok(now)) => b == now,
        // No boot id on record: the ticks alone.
        (None, _) => true,
        (Some(_), Err(_)) => false,
    };
    live_ticks == Some(ticks) && same_boot
}

#[cfg(not(target_os = "linux"))]
fn is_recorded_vpp(_pid: i32, _ticks: u64, _boot: Option<&str>) -> bool {
    false
}

// ---------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------

/// One read of the stats segment, reduced to what the views use.
#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub at: Option<Instant>,
    /// `/sys/boottime`: VPP's start, in Unix seconds. A change between two
    /// samples is a VPP restart, whose counters cannot be subtracted.
    pub boottime: Option<u64>,
    pub names: Vec<Option<String>>,
    pub rx: Vec<Combined>,
    /// Original /if/rx rows, indexed by thread then sw_if_index.
    rx_threads: Vec<Vec<Combined>>,
    pub tx: Vec<Combined>,
    /// Simple per-interface counters by their segment name (`drops`,
    /// `punt`, `rx-miss`, `rx-no-buf`, `rx-error`, `tx-error`).
    pub if_counters: BTreeMap<&'static str, Vec<u64>>,
    /// `(node, reason)` → total across threads.
    pub errors: BTreeMap<(String, String), u64>,
    /// pool → (cached, used, available).
    pub buffers: BTreeMap<String, (u64, u64, u64)>,
    /// heap → (total, used, free).
    pub heaps: BTreeMap<String, (u64, u64, u64)>,
    /// Indexed by thread, 0 being the main thread; past the last thread
    /// it holds VPP's padding, not a thread.
    pub vector_rate: Vec<u64>,
    /// `/sys/num_worker_threads`: threads 1..=workers are workers.
    pub workers: u64,
    /// The main thread's utime + stime, in clock ticks.
    pub main_cpu_ticks: Option<u64>,
}

const IF_SIMPLE: [&str; 6] = [
    "drops",
    "punt",
    "rx-miss",
    "rx-no-buf",
    "rx-error",
    "tx-error",
];

/// The entries the views read. Everything but the per-route and
/// adjacency counters (`/net/…`), which scale with the table.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn wanted(name: &str) -> bool {
    [
        "/if/",
        "/err/",
        "/node/errors",
        "/buffer-pools/",
        "/mem/",
        "/sys/",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

impl Sample {
    /// The entries every view leans on must be there with their type: a
    /// VPP that renamed or retyped one would otherwise read as no
    /// interfaces and zero traffic, not as a VPP this cannot read.
    pub fn from_snapshot(mut s: Snapshot) -> Result<Self, String> {
        let missing =
            |name: &str| format!("VPP's stats segment has no {name} in the form packetframe reads");
        let mut out = Sample {
            boottime: Some(
                s.scalar("/sys/boottime")
                    .ok_or_else(|| missing("/sys/boottime"))?,
            ),
            names: s
                .names("/if/names")
                .ok_or_else(|| missing("/if/names"))?
                .to_vec(),
            rx: s
                .combined_total("/if/rx")
                .ok_or_else(|| missing("/if/rx"))?,
            tx: s
                .combined_total("/if/tx")
                .ok_or_else(|| missing("/if/tx"))?,
            // One row indexed by thread (`vlib/stats/init.c` writes
            // `counters[0][thread]`), validated one longer than VPP has
            // threads; `workers` says how many of it are real.
            vector_rate: s
                .simple_total("/sys/vector_rate_per_worker")
                .unwrap_or_default(),
            workers: s.scalar("/sys/num_worker_threads").unwrap_or(0),
            ..Default::default()
        };
        for c in IF_SIMPLE {
            let name = format!("/if/{c}");
            let v = s.simple_total(&name).ok_or_else(|| missing(&name))?;
            out.if_counters.insert(c, v);
        }
        let mut error_totals: BTreeMap<&str, Vec<u64>> = BTreeMap::new();
        for (name, target, index) in s.symlinks() {
            let Some(rest) = name.strip_prefix("/err/") else {
                continue;
            };
            // Node names in the segment have their `/` replaced, so the
            // first `/` ends the node.
            let Some((node, reason)) = rest.split_once('/') else {
                continue;
            };
            let totals = error_totals
                .entry(target)
                .or_insert_with(|| s.simple_total(target).unwrap_or_default());
            let v = totals.get(index as usize).copied().unwrap_or(0);
            out.errors.insert((node.to_string(), reason.to_string()), v);
        }
        for (name, value) in &s.values {
            if let Some(rest) = name.strip_prefix("/buffer-pools/") {
                let (Some((pool, field)), statseg::Value::Scalar(v)) =
                    (rest.split_once('/'), value)
                else {
                    continue;
                };
                let e = out.buffers.entry(pool.to_string()).or_default();
                match field {
                    "cached" => e.0 = *v,
                    "used" => e.1 = *v,
                    "available" => e.2 = *v,
                    _ => {}
                }
            } else if let Some(heap) = name.strip_prefix("/mem/") {
                // `/mem/<heap>` is the vector; `/mem/<heap>/used` and the
                // like are symlinks into it.
                if heap.contains('/') {
                    continue;
                }
                if let statseg::Value::Simple(t) = value {
                    if let Some(v) = t.first() {
                        // STAT_MEM_TOTAL, STAT_MEM_USED, STAT_MEM_FREE.
                        let at = |i: usize| v.get(i).copied().unwrap_or(0);
                        out.heaps.insert(heap.to_string(), (at(0), at(1), at(2)));
                    }
                }
            }
        }
        // Retain the rows we already read, with no extra copy or VPP call.
        if let Some(statseg::Value::Combined(rows)) = s.values.remove("/if/rx") {
            out.rx_threads = rows;
        }
        Ok(out)
    }

    fn if_counter(&self, name: &str, i: usize) -> u64 {
        self.if_counters
            .get(name)
            .and_then(|v| v.get(i))
            .copied()
            .unwrap_or(0)
    }
}

impl Vpp {
    fn read_segment(&self) -> Result<Snapshot, String> {
        #[cfg(target_os = "linux")]
        {
            // `locate` checked `pid` is the VPP on record; a VPP that
            // restarted since has no such pid, or a new boottime.
            let m = match statseg::open_process(self.pid as u32) {
                Ok(m) => m,
                Err(direct) => statseg::connect(&self.stats_socket, TIMEOUT)
                    .map_err(|e| format!("{direct}; {e}"))?,
            };
            statseg::read(&m, wanted).map_err(|e| e.to_string())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(format!(
                "reading {} needs Linux",
                self.stats_socket.display()
            ))
        }
    }

    fn sample(&self) -> Result<Sample, String> {
        let snap = self.read_segment()?;
        let mut s = Sample::from_snapshot(snap)?;
        s.at = Some(Instant::now());
        s.main_cpu_ticks = main_thread_ticks(self.pid);
        Ok(s)
    }

    /// Two samples `interval` apart, each from its own connection. One
    /// mapping for both would outlive a VPP that restarted in between:
    /// the old segment stays mapped, frozen, and the rates would read as
    /// zero instead of as a restart.
    fn sample_pair(&self, interval: Duration) -> Result<(Sample, Sample), String> {
        let a = self.sample()?;
        std::thread::sleep(interval);
        let b = self.sample()?;
        if a.boottime != b.boottime {
            return Err("VPP restarted during the sample; run it again".into());
        }
        Ok((a, b))
    }

    fn transport(
        &self,
        names: &[&str],
    ) -> Result<packetframe_vpp_offload::vpp_api::Transport, String> {
        packetframe_vpp_offload::vpp_api::Transport::connect_speaking(
            &self.api_socket,
            TIMEOUT,
            names,
        )
        .map_err(|e| format!("VPP's API socket {}: {e}", self.api_socket.display()))
    }

    fn cli(
        t: &mut packetframe_vpp_offload::vpp_api::Transport,
        cmd: &str,
    ) -> Result<String, String> {
        use packetframe_vpp_offload::vpp_api::generated::{CliInband, CliInbandReply};
        let r: CliInbandReply = t
            .request(CliInband {
                context: 0,
                cmd: cmd.into(),
            })
            .map_err(|e| format!("`{cmd}`: {e}"))?;
        if r.retval != 0 {
            return Err(format!("`{cmd}` refused (retval {})", r.retval));
        }
        Ok(r.reply)
    }

    fn runtime(&self, interval: Duration, all: bool) -> Result<RuntimeView, String> {
        use packetframe_vpp_offload::show_runtime;
        let mut t = self.transport(&["cli_inband", "cli_inband_reply"])?;
        let a = show_runtime::parse(&Self::cli(&mut t, "show runtime")?);
        // After the first reply, not before: a busy main thread can hold
        // that request for seconds the counter delta does not cover.
        let cpu0 = main_thread_ticks(self.pid);
        let start = Instant::now();
        std::thread::sleep(interval);
        let b = show_runtime::parse(&Self::cli(&mut t, "show runtime")?);
        let secs = start.elapsed().as_secs_f64();
        let cpu1 = main_thread_ticks(self.pid);
        if b.is_empty() {
            return Err("`show runtime` answered with no thread VPP's parser recognises".into());
        }
        Ok(runtime_view(&a, &b, secs, cpu_pct(cpu0, cpu1, secs), all))
    }

    fn fib(&self) -> Result<FibView, String> {
        use packetframe_vpp_offload::ledger_record::FibFingerprint;
        let mut t = self.transport(&["cli_inband", "cli_inband_reply"])?;
        let mut fp = FibFingerprint::default();
        for v6 in [false, true] {
            let cmd = FibFingerprint::command(v6);
            // Every VPP has a default table in each family, so a reply
            // with no rows is one this cannot read, not an empty FIB (as
            // the engine's own `fib_fingerprint` treats it).
            if fp.absorb(&Self::cli(&mut t, cmd)?) == 0 {
                return Err(format!("`{cmd}`: no table rows packetframe recognises"));
            }
        }
        Ok(fib_view(&fp.counts))
    }

    fn mss_clamps(&self) -> Result<MssClampView, String> {
        use packetframe_vpp_offload::vpp_api::generated::{
            MssClampDetails, MssClampGet, MssClampGetReply,
        };
        use packetframe_vpp_offload::vpp_api::Message;
        let mut t = self
            .transport(&[
                MssClampGet::NAME,
                MssClampGetReply::NAME,
                MssClampDetails::NAME,
            ])
            .map_err(|e| format!("{e} (is VPP's mss_clamp plugin loaded?)"))?;
        let clamps = packetframe_vpp_offload::mss_clamp::read(&mut t).map_err(|e| e.to_string())?;
        let names = self.sample()?.names;
        Ok(MssClampView {
            clamps: clamps
                .into_iter()
                .map(|(i, c)| MssClampRow {
                    interface: if_name(&names, i as usize),
                    sw_if_index: i,
                    ip4: (c.dir4 != 0).then_some(c.mss4),
                    ip4_direction: direction(c.dir4),
                    ip6: (c.dir6 != 0).then_some(c.mss6),
                    ip6_direction: direction(c.dir6),
                })
                .collect(),
        })
    }
}

/// `utime + stime` of the main thread (tid = pid), in clock ticks.
fn main_thread_ticks(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/stat")).ok()?;
    thread_cpu_ticks(&stat)
}

/// Fields 14 and 15 of a `/proc/<pid>/task/<tid>/stat` line, counted
/// after the parenthesised name (which may itself hold spaces).
fn thread_cpu_ticks(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // `rest` starts at field 3 (state), so field n is f[n - 3].
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

fn clock_ticks_per_sec() -> f64 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: sysconf has no preconditions.
        let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if t > 0 {
            return t as f64;
        }
    }
    100.0
}

fn cpu_pct(a: Option<u64>, b: Option<u64>, secs: f64) -> Option<f64> {
    let (a, b) = (a?, b?);
    (secs > 0.0).then(|| b.saturating_sub(a) as f64 / clock_ticks_per_sec() / secs * 100.0)
}

fn secs_between(a: &Sample, b: &Sample) -> f64 {
    match (a.at, b.at) {
        (Some(a), Some(b)) => b.duration_since(a).as_secs_f64().max(1e-3),
        _ => 1.0,
    }
}

fn per_sec(a: u64, b: u64, secs: f64) -> f64 {
    b.saturating_sub(a) as f64 / secs
}

fn if_name(names: &[Option<String>], i: usize) -> String {
    names
        .get(i)
        .cloned()
        .flatten()
        .unwrap_or_else(|| format!("sw_if_index {i}"))
}

fn direction(d: u8) -> &'static str {
    match d {
        0 => "off",
        1 => "rx",
        2 => "tx",
        _ => "both",
    }
}

// ---------------------------------------------------------------------
// Views
// ---------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Rates {
    pub rx_pps: f64,
    pub rx_bps: f64,
    pub tx_pps: f64,
    pub tx_bps: f64,
}

fn rates(a: &Sample, b: &Sample, i: usize, secs: f64) -> Rates {
    let g = |v: &[Combined]| v.get(i).copied().unwrap_or_default();
    let (ra, rb, ta, tb) = (g(&a.rx), g(&b.rx), g(&a.tx), g(&b.tx));
    Rates {
        rx_pps: per_sec(ra.packets, rb.packets, secs),
        rx_bps: per_sec(ra.bytes, rb.bytes, secs) * 8.0,
        tx_pps: per_sec(ta.packets, tb.packets, secs),
        tx_bps: per_sec(ta.bytes, tb.bytes, secs) * 8.0,
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SummaryPort {
    pub port: String,
    pub interface: String,
    pub steered: bool,
    #[serde(flatten)]
    pub rates: Rates,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Summary {
    pub pid: i32,
    pub uptime_secs: Option<u64>,
    pub interval_secs: f64,
    pub ports: Vec<SummaryPort>,
    /// Summed over every interface.
    pub drops_per_sec: f64,
    pub rx_miss_per_sec: f64,
    pub rx_no_buf_per_sec: f64,
    pub main_thread_cpu_pct: Option<f64>,
    /// Per worker, VPP's recent vectors per call (256 is a full vector).
    pub worker_vectors_per_call: Vec<u64>,
    pub buffers_used: u64,
    pub buffers_total: u64,
    pub heap_used: Option<u64>,
    pub heap_total: Option<u64>,
}

fn total_rate(a: &Sample, b: &Sample, counter: &str, secs: f64) -> f64 {
    let sum = |s: &Sample| {
        s.if_counters
            .get(counter)
            .map(|v| v.iter().fold(0u64, |x, y| x.wrapping_add(*y)))
            .unwrap_or(0)
    };
    per_sec(sum(a), sum(b), secs)
}

fn summary(vpp: &Vpp, a: &Sample, b: &Sample) -> Summary {
    let secs = secs_between(a, b);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (used, total) = b.buffers.values().fold((0, 0), |(u, t), (c, used, avail)| {
        (u + used, t + c + used + avail)
    });
    let heap = b.heaps.get("main heap");
    Summary {
        pid: vpp.pid,
        uptime_secs: b.boottime.filter(|t| *t > 0).map(|t| now.saturating_sub(t)),
        interval_secs: secs,
        ports: vpp
            .ports
            .iter()
            .map(|p| SummaryPort {
                port: p.iface.clone(),
                interface: if_name(&b.names, p.sw_if_index as usize),
                steered: p.steered,
                rates: rates(a, b, p.sw_if_index as usize, secs),
            })
            .collect(),
        drops_per_sec: total_rate(a, b, "drops", secs),
        rx_miss_per_sec: total_rate(a, b, "rx-miss", secs),
        rx_no_buf_per_sec: total_rate(a, b, "rx-no-buf", secs),
        main_thread_cpu_pct: cpu_pct(a.main_cpu_ticks, b.main_cpu_ticks, secs),
        worker_vectors_per_call: b
            .vector_rate
            .iter()
            .skip(1)
            .take(usize::try_from(b.workers).unwrap_or(0))
            .copied()
            .collect(),
        buffers_used: used,
        buffers_total: total,
        heap_used: heap.map(|h| h.1),
        heap_total: heap.map(|h| h.0),
    }
}

fn render_summary(s: &Summary) -> String {
    let mut o = String::new();
    let up = s
        .uptime_secs
        .map(|u| format!(", up {}", compact_age(u)))
        .unwrap_or_default();
    o.push_str(&format!(
        "VPP: pid {}{up} ({} sample)\n",
        s.pid,
        secs_label(s.interval_secs)
    ));
    let w = s
        .ports
        .iter()
        .map(|p| p.port.chars().count())
        .max()
        .unwrap_or(0)
        .max(12);
    for p in &s.ports {
        o.push_str(&format!(
            "  {:<w$} {:<7}  rx {} {}  tx {} {}\n",
            scrub_for_terminal(&p.port),
            if p.steered { "steered" } else { "off" },
            pps(p.rates.rx_pps),
            bps(p.rates.rx_bps),
            pps(p.rates.tx_pps),
            bps(p.rates.tx_bps),
        ));
    }
    o.push_str(&format!(
        "  {:<w$} {}/s, rx-miss {}/s, no-buf {}/s\n",
        "drops",
        si(s.drops_per_sec),
        si(s.rx_miss_per_sec),
        si(s.rx_no_buf_per_sec)
    ));
    if let Some(c) = s.main_thread_cpu_pct {
        o.push_str(&format!("  {:<w$} {c:.0}% CPU\n", "main thread"));
    }
    if !s.worker_vectors_per_call.is_empty() {
        let v: Vec<String> = s
            .worker_vectors_per_call
            .iter()
            .map(u64::to_string)
            .collect();
        o.push_str(&format!(
            "  {:<w$} {} vectors/call\n",
            "workers",
            v.join(", ")
        ));
    }
    if s.buffers_total > 0 {
        o.push_str(&format!(
            "  {:<w$} {} of {} in use ({})\n",
            "buffers",
            s.buffers_used,
            s.buffers_total,
            pct(s.buffers_used, s.buffers_total)
        ));
    }
    if let (Some(u), Some(t)) = (s.heap_used, s.heap_total) {
        o.push_str(&format!(
            "  {:<w$} {} of {} used ({})\n",
            "main heap",
            bytes(u),
            bytes(t),
            pct(u, t)
        ));
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InterfaceRow {
    pub interface: String,
    pub sw_if_index: u32,
    /// What it is to PacketFrame: a port (`eth2 steered`), a sub-interface
    /// of one, the IPv6 hand-back path, or nothing.
    pub role: String,
    #[serde(flatten)]
    pub rates: Rates,
    pub drops_per_sec: f64,
    pub punt_per_sec: f64,
    pub rx_miss_per_sec: f64,
    pub rx_no_buf_per_sec: f64,
    pub errors_per_sec: f64,
    pub rx_packets: u64,
    /// Interval counts, including inactive workers. A missing counter or
    /// a reset is unknown, since reporting zero could suggest RX skew.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_delta_by_thread: Option<Vec<Option<u64>>>,
    pub tx_packets: u64,
    pub drops: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InterfacesView {
    pub interval_secs: f64,
    pub interfaces: Vec<InterfaceRow>,
}

fn role(vpp: &Vpp, names: &[Option<String>], i: u32, name: &str) -> String {
    if let Some(p) = vpp.ports.iter().find(|p| p.sw_if_index == i) {
        return format!("{}{}", p.iface, if p.steered { " steered" } else { "" });
    }
    if let Some((parent, _)) = name.split_once('.') {
        if let Some(p) = vpp.ports.iter().find(|p| {
            names
                .get(p.sw_if_index as usize)
                .cloned()
                .flatten()
                .as_deref()
                == Some(parent)
        }) {
            return format!("{} sub-if", p.iface);
        }
    }
    if name == format!("host-{}", packetframe_vpp_offload::handback::VPP_HOST_IF) {
        return "hand-back".into();
    }
    String::new()
}

fn rx_delta_by_thread(a: &Sample, b: &Sample, i: usize) -> Vec<Option<u64>> {
    b.rx_threads
        .iter()
        .enumerate()
        .take_while(|(thread, _)| *thread as u64 <= b.workers)
        .map(|(thread, row)| {
            if a.names.get(i) != b.names.get(i) || a.workers != b.workers {
                return None;
            }
            let before = a.rx_threads.get(thread)?.get(i)?.packets;
            row.get(i)?.packets.checked_sub(before)
        })
        .collect()
}

fn interfaces(vpp: &Vpp, a: &Sample, b: &Sample, per_thread: bool) -> InterfacesView {
    let secs = secs_between(a, b);
    let mut rows = Vec::new();
    for (i, name) in b.names.iter().enumerate() {
        let Some(name) = name else { continue };
        // local0 is VPP's placeholder; it never carries a packet.
        if i == 0 && name == "local0" {
            continue;
        }
        let d = |c: &str| per_sec(a.if_counter(c, i), b.if_counter(c, i), secs);
        rows.push(InterfaceRow {
            interface: name.clone(),
            sw_if_index: i as u32,
            role: role(vpp, &b.names, i as u32, name),
            rates: rates(a, b, i, secs),
            drops_per_sec: d("drops"),
            punt_per_sec: d("punt"),
            rx_miss_per_sec: d("rx-miss"),
            rx_no_buf_per_sec: d("rx-no-buf"),
            errors_per_sec: d("rx-error") + d("tx-error"),
            rx_delta_by_thread: per_thread.then(|| rx_delta_by_thread(a, b, i)),
            rx_packets: b.rx.get(i).map(|c| c.packets).unwrap_or(0),
            tx_packets: b.tx.get(i).map(|c| c.packets).unwrap_or(0),
            drops: b.if_counter("drops", i),
        });
    }
    InterfacesView {
        interval_secs: secs,
        interfaces: rows,
    }
}

fn render_interfaces(v: &InterfacesView) -> String {
    let w = v
        .interfaces
        .iter()
        .map(|r| r.interface.chars().count())
        .max()
        .unwrap_or(0)
        .max(9);
    let rw = v
        .interfaces
        .iter()
        .map(|r| r.role.chars().count())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut o = format!(
        "VPP interfaces ({} sample; rates per second)\n  {:<w$}  {:<rw$}  {:>8} {:>8}  {:>8} {:>8}  {:>7} {:>7} {:>7} {:>7} {:>7}\n",
        secs_label(v.interval_secs),
        "interface",
        "port",
        "rx pkt",
        "rx bit",
        "tx pkt",
        "tx bit",
        "drops",
        "punt",
        "rx-miss",
        "no-buf",
        "errors",
    );
    for r in &v.interfaces {
        o.push_str(&format!(
            "  {:<w$}  {:<rw$}  {:>8} {:>8}  {:>8} {:>8}  {:>7} {:>7} {:>7} {:>7} {:>7}\n",
            scrub_for_terminal(&r.interface),
            scrub_for_terminal(&r.role),
            si(r.rates.rx_pps),
            si(r.rates.rx_bps),
            si(r.rates.tx_pps),
            si(r.rates.tx_bps),
            si(r.drops_per_sec),
            si(r.punt_per_sec),
            si(r.rx_miss_per_sec),
            si(r.rx_no_buf_per_sec),
            si(r.errors_per_sec),
        ));
        if let Some(counts) = &r.rx_delta_by_thread {
            o.push_str("    RX packets over sample by thread");
            for (thread, count) in counts.iter().enumerate() {
                let n = count.map(|v| v.to_string()).unwrap_or_else(|| "?".into());
                o.push_str(&format!("  {thread}={n}"));
            }
            o.push('\n');
        }
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ErrorRow {
    pub node: String,
    pub reason: String,
    pub count: u64,
    pub per_sec: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ErrorsView {
    pub interval_secs: f64,
    pub errors: Vec<ErrorRow>,
}

fn errors(a: &Sample, b: &Sample) -> ErrorsView {
    let secs = secs_between(a, b);
    let mut rows: Vec<ErrorRow> = b
        .errors
        .iter()
        .filter(|(_, v)| **v != 0)
        .map(|((node, reason), v)| ErrorRow {
            node: node.clone(),
            reason: reason.clone(),
            count: *v,
            per_sec: per_sec(
                a.errors
                    .get(&(node.clone(), reason.clone()))
                    .copied()
                    .unwrap_or(0),
                *v,
                secs,
            ),
        })
        .collect();
    rows.sort_by(|x, y| {
        y.per_sec
            .total_cmp(&x.per_sec)
            .then(y.count.cmp(&x.count))
            .then(x.node.cmp(&y.node))
    });
    ErrorsView {
        interval_secs: secs,
        errors: rows,
    }
}

fn render_errors(v: &ErrorsView) -> String {
    let mut o = format!(
        "VPP errors, non-zero ({} sample; counts since VPP started)\n",
        secs_label(v.interval_secs)
    );
    if v.errors.is_empty() {
        o.push_str("  none\n");
        return o;
    }
    let nw = v
        .errors
        .iter()
        .map(|r| r.node.chars().count())
        .max()
        .unwrap_or(0);
    o.push_str(&format!(
        "  {:>12} {:>8}  {:<nw$}  reason\n",
        "count", "per sec", "node"
    ));
    for r in &v.errors {
        o.push_str(&format!(
            "  {:>12} {:>8}  {:<nw$}  {}\n",
            r.count,
            si(r.per_sec),
            scrub_for_terminal(&r.node),
            scrub_for_terminal(&r.reason)
        ));
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeNode {
    pub name: String,
    pub vectors_per_sec: f64,
    pub calls_per_sec: f64,
    /// Over the interval.
    pub vectors_per_call: f64,
    /// VPP's average since it started or its runtime was last cleared.
    pub clocks: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeThread {
    pub index: u32,
    pub name: String,
    pub core: Option<u32>,
    pub loops_per_sec: Option<f64>,
    pub vector_rate: Option<f64>,
    /// The main thread only: its CPU over the interval, from /proc.
    pub cpu_pct: Option<f64>,
    pub nodes: Vec<RuntimeNode>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuntimeView {
    pub interval_secs: f64,
    pub threads: Vec<RuntimeThread>,
}

fn runtime_view(
    a: &[packetframe_vpp_offload::show_runtime::Thread],
    b: &[packetframe_vpp_offload::show_runtime::Thread],
    secs: f64,
    main_cpu: Option<f64>,
    all: bool,
) -> RuntimeView {
    let threads = b
        .iter()
        .map(|t| {
            let before = a.iter().find(|x| x.index == t.index);
            let mut nodes: Vec<RuntimeNode> = t
                .nodes
                .iter()
                .filter_map(|n| {
                    let p = before.and_then(|x| x.nodes.iter().find(|m| m.name == n.name));
                    let (c0, v0) = p.map(|m| (m.calls, m.vectors)).unwrap_or((0, 0));
                    let calls = n.calls.saturating_sub(c0);
                    let vectors = n.vectors.saturating_sub(v0);
                    if !all && calls == 0 && vectors == 0 {
                        return None;
                    }
                    Some(RuntimeNode {
                        name: n.name.clone(),
                        vectors_per_sec: vectors as f64 / secs,
                        calls_per_sec: calls as f64 / secs,
                        vectors_per_call: if calls == 0 {
                            0.0
                        } else {
                            vectors as f64 / calls as f64
                        },
                        clocks: n.clocks,
                    })
                })
                .collect();
            nodes.sort_by(|x, y| {
                y.vectors_per_sec
                    .total_cmp(&x.vectors_per_sec)
                    .then(y.calls_per_sec.total_cmp(&x.calls_per_sec))
                    .then(x.name.cmp(&y.name))
            });
            RuntimeThread {
                index: t.index,
                name: t.name.clone(),
                core: t.core,
                loops_per_sec: t.loops_per_sec,
                vector_rate: t.vector_rate,
                cpu_pct: if t.index == 0 { main_cpu } else { None },
                nodes,
            }
        })
        .collect();
    RuntimeView {
        interval_secs: secs,
        threads,
    }
}

fn render_runtime(v: &RuntimeView) -> String {
    let mut o = format!(
        "VPP runtime ({} sample; clocks are VPP's average since it started or `clear runtime`)\n",
        secs_label(v.interval_secs)
    );
    let nw = v
        .threads
        .iter()
        .flat_map(|t| t.nodes.iter().map(|n| n.name.chars().count()))
        .max()
        .unwrap_or(0)
        .max(4);
    for t in &v.threads {
        let mut facts = Vec::new();
        if let Some(c) = t.core {
            facts.push(format!("core {c}"));
        }
        if let Some(c) = t.cpu_pct {
            facts.push(format!("{c:.0}% CPU"));
        }
        if let Some(l) = t.loops_per_sec {
            facts.push(format!("{} loops/s", si(l)));
        }
        if let Some(r) = t.vector_rate {
            facts.push(format!("{r:.2} vectors/call"));
        }
        o.push_str(&format!(
            "thread {} {}: {}\n",
            t.index,
            scrub_for_terminal(&t.name),
            facts.join(", ")
        ));
        if t.nodes.is_empty() {
            o.push_str("  no node took vectors or calls\n");
            continue;
        }
        o.push_str(&format!(
            "  {:<nw$}  {:>9} {:>9} {:>9} {:>9}\n",
            "node", "vectors/s", "calls/s", "vec/call", "clocks"
        ));
        for n in &t.nodes {
            o.push_str(&format!(
                "  {:<nw$}  {:>9} {:>9} {:>9.2} {:>9.2e}\n",
                scrub_for_terminal(&n.name),
                si(n.vectors_per_sec),
                si(n.calls_per_sec),
                n.vectors_per_call,
                n.clocks
            ));
        }
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BufferPool {
    pub pool: String,
    pub used: u64,
    pub cached: u64,
    pub available: u64,
    pub total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BuffersView {
    pub pools: Vec<BufferPool>,
}

fn buffers(s: &Sample) -> BuffersView {
    BuffersView {
        pools: s
            .buffers
            .iter()
            .map(|(pool, (cached, used, available))| BufferPool {
                pool: pool.clone(),
                used: *used,
                cached: *cached,
                available: *available,
                total: cached + used + available,
            })
            .collect(),
    }
}

fn render_buffers(v: &BuffersView) -> String {
    let mut o = String::from("VPP buffers\n");
    if v.pools.is_empty() {
        o.push_str("  no buffer pools in the stats segment\n");
    }
    for p in &v.pools {
        o.push_str(&format!(
            "  {}  {} in use of {} ({}), {} cached, {} free\n",
            scrub_for_terminal(&p.pool),
            p.used,
            p.total,
            pct(p.used, p.total),
            p.cached,
            p.available
        ));
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Heap {
    pub heap: String,
    pub total: u64,
    pub used: u64,
    pub free: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hugepages {
    pub page_bytes: u64,
    pub total: Option<u64>,
    pub free: Option<u64>,
    /// Pages vpp-offload reserved for VPP; 0 when VPP uses what the host
    /// already had.
    pub reserved_by_packetframe: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MemoryView {
    pub heaps: Vec<Heap>,
    pub hugepages: Hugepages,
}

fn memory(vpp: &Vpp, s: &Sample) -> MemoryView {
    let kb = vpp.hugepage_bytes >> 10;
    let read = |f: &str| {
        std::fs::read_to_string(format!("/sys/kernel/mm/hugepages/hugepages-{kb}kB/{f}"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
    };
    MemoryView {
        heaps: s
            .heaps
            .iter()
            .map(|(h, (total, used, free))| Heap {
                heap: h.clone(),
                total: *total,
                used: *used,
                free: *free,
            })
            .collect(),
        hugepages: Hugepages {
            page_bytes: vpp.hugepage_bytes,
            total: read("nr_hugepages"),
            free: read("free_hugepages"),
            reserved_by_packetframe: vpp.hugepages_reserved,
        },
    }
}

fn render_memory(v: &MemoryView) -> String {
    let mut o = String::from("VPP memory\n");
    let w = v
        .heaps
        .iter()
        .map(|h| h.heap.chars().count())
        .max()
        .unwrap_or(0)
        .max(9);
    for h in &v.heaps {
        o.push_str(&format!(
            "  {:<w$}  {} of {} used ({}), {} free\n",
            scrub_for_terminal(&h.heap),
            bytes(h.used),
            bytes(h.total),
            pct(h.used, h.total),
            bytes(h.free)
        ));
    }
    let hp = &v.hugepages;
    let count = |n: Option<u64>| n.map(|n| n.to_string()).unwrap_or_else(|| "?".into());
    o.push_str(&format!(
        "  {:<w$}  {} x {}, {} free{}\n",
        "hugepages",
        count(hp.total),
        bytes(hp.page_bytes),
        count(hp.free),
        if hp.reserved_by_packetframe > 0 {
            format!(", {} reserved by PacketFrame", hp.reserved_by_packetframe)
        } else {
            String::new()
        }
    ));
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FibTable {
    pub table: String,
    pub routes: u64,
    /// `(prefix length, routes)`.
    pub by_length: Vec<(u8, u64)>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FibView {
    pub tables: Vec<FibTable>,
}

fn fib_view(counts: &[(String, u8, u64)]) -> FibView {
    let mut tables: BTreeMap<&str, FibTable> = BTreeMap::new();
    for (table, len, n) in counts {
        let t = tables.entry(table).or_insert_with(|| FibTable {
            table: table.clone(),
            routes: 0,
            by_length: Vec::new(),
        });
        t.routes += n;
        t.by_length.push((*len, *n));
    }
    FibView {
        tables: tables.into_values().collect(),
    }
}

fn render_fib(v: &FibView) -> String {
    let mut o = String::from("VPP FIB (routes per table)\n");
    if v.tables.is_empty() {
        o.push_str("  no table in `show ip fib summary` / `show ip6 fib summary`\n");
    }
    let w = v
        .tables
        .iter()
        .map(|t| t.table.chars().count())
        .max()
        .unwrap_or(0);
    for t in &v.tables {
        o.push_str(&format!(
            "  {:<w$}  {:>9}\n",
            scrub_for_terminal(&t.table),
            t.routes
        ));
    }
    o
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MssClampRow {
    pub interface: String,
    pub sw_if_index: u32,
    pub ip4: Option<u16>,
    pub ip4_direction: &'static str,
    pub ip6: Option<u16>,
    pub ip6_direction: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MssClampView {
    pub clamps: Vec<MssClampRow>,
}

fn render_mss_clamps(v: &MssClampView) -> String {
    let mut o = String::from("VPP MSS clamps\n");
    if v.clamps.is_empty() {
        o.push_str("  none\n");
    }
    let fam = |mss: Option<u16>, dir: &str| match mss {
        Some(m) => format!("{m} {dir}"),
        None => "off".into(),
    };
    for c in &v.clamps {
        o.push_str(&format!(
            "  {}  ip4 {}, ip6 {}\n",
            scrub_for_terminal(&c.interface),
            fam(c.ip4, c.ip4_direction),
            fam(c.ip6, c.ip6_direction)
        ));
    }
    o
}

// ---------------------------------------------------------------------
// Formatting
// ---------------------------------------------------------------------

/// `0`, `950`, `12.3k`, `4.56M`, `9.84G`.
fn si(v: f64) -> String {
    let a = v.abs();
    if a < 1.0 {
        return if a == 0.0 {
            "0".into()
        } else {
            format!("{v:.1}")
        };
    }
    for (div, unit) in [(1e12, "T"), (1e9, "G"), (1e6, "M"), (1e3, "k")] {
        if a >= div {
            let x = v / div;
            return if x.abs() >= 100.0 {
                format!("{x:.0}{unit}")
            } else if x.abs() >= 10.0 {
                format!("{x:.1}{unit}")
            } else {
                format!("{x:.2}{unit}")
            };
        }
    }
    format!("{v:.0}")
}

fn pps(v: f64) -> String {
    format!("{}pps", spaced_unit(&si(v)))
}

fn bps(v: f64) -> String {
    format!("{}b/s", spaced_unit(&si(v)))
}

/// `1.23M` → `1.23 M`, `0` → `0 `, for `1.23 Mpps` and `0 pps`.
fn spaced_unit(s: &str) -> String {
    match s.char_indices().last() {
        Some((i, c)) if c.is_ascii_alphabetic() => format!("{} {c}", &s[..i]),
        _ => format!("{s} "),
    }
}

/// Binary sizes: `459.2M`, `1.00G`.
fn bytes(v: u64) -> String {
    let f = v as f64;
    for (div, unit) in [
        (1u64 << 40, "T"),
        (1 << 30, "G"),
        (1 << 20, "M"),
        (1 << 10, "K"),
    ] {
        if v >= div {
            let x = f / div as f64;
            return if x >= 100.0 {
                format!("{x:.0}{unit}")
            } else {
                format!("{x:.1}{unit}")
            };
        }
    }
    format!("{v}B")
}

fn pct(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "-".into();
    }
    format!("{:.0}%", part as f64 * 100.0 / whole as f64)
}

fn secs_label(s: f64) -> String {
    if s < 10.0 {
        format!("{s:.1}s")
    } else {
        format!("{s:.0}s")
    }
}

/// One unit, rounded down, as `packetframe status` prints ages.
fn compact_age(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 48 * 3600 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetframe_vpp_offload::statseg::{Combined, Value};

    fn vpp() -> Vpp {
        Vpp {
            pid: 4242,
            stats_socket: PathBuf::from("/nonexistent/stats.sock"),
            api_socket: PathBuf::from("/nonexistent/api.sock"),
            ports: vec![
                Port {
                    iface: "eth2".into(),
                    sw_if_index: 2,
                    steered: true,
                },
                Port {
                    iface: "eth3".into(),
                    sw_if_index: 3,
                    steered: false,
                },
            ],
            hugepage_bytes: 512 << 20,
            hugepages_reserved: 0,
        }
    }

    fn c(packets: u64, bytes: u64) -> Combined {
        Combined { packets, bytes }
    }

    /// A segment as VPP 26.10 lays it out for two ports, one VLAN subif
    /// and the hand-back veth: three threads, symlinked errors.
    fn snapshot(scale: u64) -> Snapshot {
        let names = vec![
            Some("local0".to_string()),
            Some("loop0".into()),
            Some("octeon0/0".into()),
            Some("octeon1/0".into()),
            Some("octeon0/0.1337".into()),
            Some("host-pfpunt0-vpp".into()),
        ];
        let mut values = BTreeMap::new();
        values.insert("/if/names".to_string(), Value::Names(names));
        // Split across worker threads, as the datapath counts them.
        values.insert(
            "/if/rx".into(),
            Value::Combined(vec![
                vec![c(0, 0); 6],
                vec![
                    c(0, 0),
                    c(0, 0),
                    c(1000 * scale, 1_000_000 * scale),
                    c(0, 0),
                    c(10 * scale, 10_000 * scale),
                    c(0, 0),
                ],
                vec![c(0, 0), c(0, 0), c(500 * scale, 500_000 * scale), c(0, 0)],
            ]),
        );
        values.insert(
            "/if/tx".into(),
            Value::Combined(vec![vec![
                c(0, 0),
                c(0, 0),
                c(0, 0),
                c(1500 * scale, 1_500_000 * scale),
                c(0, 0),
                c(3 * scale, 300 * scale),
            ]]),
        );
        values.insert(
            "/if/drops".into(),
            Value::Simple(vec![vec![0, 0, 4 * scale, 0, 0, 0]]),
        );
        values.insert(
            "/if/rx-miss".into(),
            Value::Simple(vec![vec![0, 0, scale, 0, 0, 0]]),
        );
        values.insert("/sys/boottime".into(), Value::Scalar(1_700_000_000));
        for c in ["punt", "rx-no-buf", "rx-error", "tx-error"] {
            values.insert(format!("/if/{c}"), Value::Simple(vec![vec![0; 6]]));
        }
        values.insert(
            "/sys/vector_rate_per_worker".into(),
            Value::Simple(vec![vec![0, 12, 3, 0]]),
        );
        values.insert("/sys/num_worker_threads".into(), Value::Scalar(2));
        values.insert(
            "/node/errors".into(),
            Value::Simple(vec![vec![0, 7 * scale, 0], vec![0, 3 * scale, 0]]),
        );
        values.insert(
            "/err/ip4-glean/address overflow drops".into(),
            Value::Symlink {
                target: 0,
                index: 1,
            },
        );
        values.insert(
            "/err/null-node/blackholed packets".into(),
            Value::Symlink {
                target: 0,
                index: 2,
            },
        );
        values.insert(
            "/buffer-pools/default-numa-0/used".into(),
            Value::Scalar(2048),
        );
        values.insert(
            "/buffer-pools/default-numa-0/available".into(),
            Value::Scalar(218_704),
        );
        values.insert(
            "/buffer-pools/default-numa-0/cached".into(),
            Value::Scalar(0),
        );
        values.insert(
            "/mem/main heap".into(),
            Value::Simple(vec![vec![1 << 30, 459 << 20, 565 << 20, 0, 0, 0, 0]]),
        );
        values.insert(
            "/mem/main heap/used".into(),
            Value::Symlink {
                target: 1,
                index: 1,
            },
        );
        Snapshot {
            directory: vec![Some("/node/errors".into()), Some("/mem/main heap".into())],
            values,
        }
    }

    fn pair() -> (Sample, Sample) {
        let t0 = Instant::now();
        let mut a = Sample::from_snapshot(snapshot(1)).unwrap();
        a.at = Some(t0);
        a.main_cpu_ticks = Some(1000);
        let mut b = Sample::from_snapshot(snapshot(3)).unwrap();
        b.at = Some(t0 + Duration::from_secs(2));
        b.main_cpu_ticks = Some(1010);
        (a, b)
    }

    #[test]
    fn interfaces_rate_from_two_reads_summed_over_threads() {
        let (a, b) = pair();
        let v = interfaces(&vpp(), &a, &b, false);
        let names: Vec<(&str, &str)> = v
            .interfaces
            .iter()
            .map(|r| (r.interface.as_str(), r.role.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("loop0", ""),
                ("octeon0/0", "eth2 steered"),
                ("octeon1/0", "eth3"),
                ("octeon0/0.1337", "eth2 sub-if"),
                ("host-pfpunt0-vpp", "hand-back"),
            ]
        );
        let eth2 = &v.interfaces[1];
        // (1500 × 3 − 1500) packets over 2 s, on two worker threads.
        assert_eq!(eth2.rates.rx_pps, 1500.0);
        assert_eq!(eth2.rates.rx_bps, 1_500_000.0 * 8.0);
        assert_eq!(eth2.drops_per_sec, 4.0);
        assert_eq!(eth2.rx_miss_per_sec, 1.0);
        assert_eq!(eth2.rx_packets, 4500);
        assert_eq!(v.interfaces[2].rates.tx_pps, 1500.0);
        let text = render_interfaces(&v);
        assert!(text.contains("octeon0/0"), "{text}");
        assert!(text.contains("1.50k"), "{text}");
    }

    #[test]
    fn per_thread_rx_distinguishes_skew_from_missing_counters() {
        let (a, mut b) = pair();
        let plain = interfaces(&vpp(), &a, &b, false);
        assert!(!serde_json::to_string(&plain)
            .unwrap()
            .contains("rx_delta_by_thread"));
        let view = interfaces(&vpp(), &a, &b, true);
        let row = &view.interfaces[1];
        let counts = row.rx_delta_by_thread.as_ref().unwrap();
        assert_eq!(counts, &[Some(0), Some(2000), Some(1000)]);
        assert_eq!(
            counts.iter().flatten().sum::<u64>() as f64,
            row.rates.rx_pps * view.interval_secs
        );
        assert!(render_interfaces(&view).contains("0=0  1=2000  2=1000"));
        // Worker 2 did no work, then its counter reset. A short row
        // (the VLAN) and a reused interface index are unknown too.
        b.rx_threads[2][2] = a.rx_threads[2][2];
        assert_eq!(
            rx_delta_by_thread(&a, &b, 2),
            [Some(0), Some(2000), Some(0)]
        );
        b.rx_threads[2][2].packets = 0;
        assert_eq!(rx_delta_by_thread(&a, &b, 2)[2], None);
        assert_eq!(rx_delta_by_thread(&a, &b, 4)[2], None);
        b.names[2] = Some("new".into());
        assert_eq!(rx_delta_by_thread(&a, &b, 2), [None; 3]);
    }

    #[test]
    fn errors_are_the_non_zero_symlinks_sorted_by_rate() {
        let (a, b) = pair();
        let v = errors(&a, &b);
        assert_eq!(
            v.errors,
            vec![ErrorRow {
                node: "ip4-glean".into(),
                reason: "address overflow drops".into(),
                count: 30,
                per_sec: 10.0,
            }]
        );
        assert!(render_errors(&v).contains("ip4-glean"));
        let none = errors(&a, &a);
        assert!(render_errors(&ErrorsView {
            errors: vec![],
            ..none
        })
        .contains("none"));
    }

    #[test]
    fn summary_is_short_rows() {
        let (a, b) = pair();
        let s = summary(&vpp(), &a, &b);
        assert_eq!(s.ports.len(), 2);
        assert_eq!(s.ports[0].rates.rx_pps, 1500.0);
        assert_eq!(s.worker_vectors_per_call, vec![12, 3]);
        assert_eq!(s.buffers_used, 2048);
        assert_eq!(s.buffers_total, 220_752);
        assert_eq!(s.drops_per_sec, 4.0);
        let text = render_summary(&s);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("VPP: pid 4242, up "), "{text}");
        assert!(lines[0].ends_with("(2.0s sample)"), "{text}");
        assert!(
            lines[1].contains("eth2") && lines[1].contains("steered"),
            "{text}"
        );
        assert!(lines[1].contains("rx 1.50 kpps 12.0 Mb/s"), "{text}");
        assert!(
            lines[2].contains("eth3") && lines[2].contains("off"),
            "{text}"
        );
        assert!(lines[2].contains("rx 0 pps"), "{text}");
        assert_eq!(
            lines[3], "  drops        4/s, rx-miss 1/s, no-buf 0/s",
            "{text}"
        );
        assert!(text.contains("12, 3 vectors/call"), "{text}");
        assert!(text.contains("2048 of 220752 in use (1%)"), "{text}");
        assert!(
            text.contains("main heap    459M of 1.0G used (45%)"),
            "{text}"
        );
        // One line per item, nothing wraps into prose.
        assert!(lines.iter().all(|l| l.len() < 80), "{text}");
    }

    /// A VPP that dropped or retyped an entry the views lean on is one
    /// this cannot read, not one with no interfaces or no traffic.
    #[test]
    fn a_missing_or_retyped_core_entry_is_refused() {
        let mut snap = snapshot(1);
        snap.values.remove("/if/rx");
        let e = Sample::from_snapshot(snap).unwrap_err();
        assert!(e.contains("/if/rx"), "{e}");
        let mut snap = snapshot(1);
        snap.values
            .insert("/if/names".into(), Value::Simple(vec![vec![0]]));
        let e = Sample::from_snapshot(snap).unwrap_err();
        assert!(e.contains("/if/names"), "{e}");
        let mut snap = snapshot(1);
        snap.values.remove("/if/tx-error");
        assert!(Sample::from_snapshot(snap).is_err());
    }

    /// VPP validates the per-thread row one longer than it has threads,
    /// so a VPP with no workers still has a second element: padding.
    #[test]
    fn a_vpp_without_workers_shows_no_workers_row() {
        let (mut a, mut b) = pair();
        for s in [&mut a, &mut b] {
            s.vector_rate = vec![1, 0];
            s.workers = 0;
        }
        let s = summary(&vpp(), &a, &b);
        assert!(s.worker_vectors_per_call.is_empty());
        assert!(!render_summary(&s).contains("workers"));
    }

    #[test]
    fn a_restart_between_samples_is_refused_not_subtracted() {
        let (a, mut b) = pair();
        b.boottime = Some(1_800_000_000);
        // `sample_pair` is where the check lives; the arithmetic it
        // protects would otherwise clamp to zero and read as idle.
        assert_ne!(a.boottime, b.boottime);
        assert_eq!(per_sec(10, 5, 1.0), 0.0);
    }

    #[test]
    fn buffers_and_memory_views() {
        let (_, b) = pair();
        let v = buffers(&b);
        assert_eq!(v.pools[0].total, 220_752);
        assert!(render_buffers(&v).contains("2048 in use of 220752 (1%)"));
        let m = MemoryView {
            heaps: vec![Heap {
                heap: "main heap".into(),
                total: 1 << 30,
                used: 459 << 20,
                free: 565 << 20,
            }],
            hugepages: Hugepages {
                page_bytes: 512 << 20,
                total: Some(2),
                free: Some(0),
                reserved_by_packetframe: 2,
            },
        };
        let text = render_memory(&m);
        assert!(
            text.contains("main heap  459M of 1.0G used (45%)"),
            "{text}"
        );
        assert!(
            text.contains("2 x 512M, 0 free, 2 reserved by PacketFrame"),
            "{text}"
        );
    }

    #[test]
    fn runtime_deltas_and_ordering() {
        use packetframe_vpp_offload::show_runtime::{Node, Thread};
        let node = |name: &str, calls, vectors| Node {
            name: name.into(),
            calls,
            vectors,
            suspends: 0,
            clocks: 40.0,
        };
        let t = |nodes: Vec<Node>| Thread {
            index: 1,
            name: "vpp_wk_0".into(),
            core: Some(16),
            vector_rate: Some(2.0),
            loops_per_sec: Some(1.3e6),
            nodes,
        };
        let a = vec![t(vec![
            node("ip4-lookup", 100, 200),
            node("ethernet-input", 100, 200),
            node("idle", 5, 0),
        ])];
        let b = vec![t(vec![
            node("ip4-lookup", 300, 600),
            node("ethernet-input", 300, 1000),
            node("idle", 5, 0),
        ])];
        let v = runtime_view(&a, &b, 2.0, None, false);
        let n = &v.threads[0].nodes;
        assert_eq!(n.len(), 2, "idle nodes are left out without --all");
        assert_eq!(n[0].name, "ethernet-input");
        assert_eq!(n[0].vectors_per_sec, 400.0);
        assert_eq!(n[0].vectors_per_call, 4.0);
        assert_eq!(
            runtime_view(&a, &b, 2.0, None, true).threads[0].nodes.len(),
            3
        );
        let text = render_runtime(&v);
        assert!(
            text.contains("thread 1 vpp_wk_0: core 16, 1.30M loops/s"),
            "{text}"
        );
    }

    #[test]
    fn fib_totals_per_table() {
        let v = fib_view(&[
            ("ipv4-VRF:0".into(), 24, 15104),
            ("ipv4-VRF:0".into(), 32, 4),
            ("ipv6-VRF:0".into(), 0, 1),
        ]);
        assert_eq!(v.tables[0].routes, 15108);
        assert_eq!(v.tables[1].routes, 1);
        assert!(render_fib(&v).contains("ipv4-VRF:0      15108"));
    }

    #[test]
    fn thread_cpu_from_proc_stat() {
        // The name may hold spaces and parentheses.
        let stat = "123 (vpp main) S 1 123 123 0 -1 4194560 1 0 0 0 250 50 0 0 20 0 3 0 36153635";
        assert_eq!(thread_cpu_ticks(stat), Some(300));
        assert_eq!(thread_cpu_ticks("garbage"), None);
    }

    #[test]
    fn the_route_counters_are_never_read() {
        assert!(wanted("/if/rx") && wanted("/err/ip4-glean/x") && wanted("/node/errors"));
        assert!(!wanted("/net/route/to") && !wanted("/net/adjacency"));
    }

    #[test]
    fn units() {
        assert_eq!(si(0.0), "0");
        assert_eq!(si(950.0), "950");
        assert_eq!(si(1234.0), "1.23k");
        assert_eq!(si(9_840_000_000.0), "9.84G");
        assert_eq!(pps(1_230_000.0), "1.23 Mpps");
        assert_eq!(pps(0.0), "0 pps");
        assert_eq!(bps(9_840_000_000.0), "9.84 Gb/s");
        assert_eq!(bytes(459 << 20), "459M");
        assert_eq!(bytes(3 << 20), "3.0M");
        assert_eq!(pct(1, 0), "-");
    }

    #[test]
    fn not_configured_is_its_own_answer() {
        let cfg = Config::parse("global\n  state-dir /nonexistent\n").unwrap();
        assert_eq!(
            locate(&cfg, Path::new("/etc/x.conf")).err(),
            Some(Unavailable::NotConfigured("/etc/x.conf".into()))
        );
        assert!(status_lines(&cfg, Path::new("/etc/x.conf")).is_empty());
    }

    #[test]
    fn op_defaults_to_summary_and_flags_go_anywhere() {
        #[derive(clap::Parser)]
        struct T {
            #[command(flatten)]
            a: VppArgs,
        }
        let p = |args: &[&str]| {
            <T as clap::Parser>::try_parse_from([&["vpp"], args].concat())
                .unwrap()
                .a
        };
        assert_eq!(p(&[]).op, None);
        let a = p(&["interfaces", "--json", "--interval", "500ms"]);
        assert_eq!(a.op, Some(VppOp::Interfaces { per_thread: false }));
        assert_eq!(
            p(&["interfaces", "--per-thread"]).op,
            Some(VppOp::Interfaces { per_thread: true })
        );
        assert!(a.json);
        assert_eq!(a.interval, Duration::from_millis(500));
        assert_eq!(
            p(&["--json", "runtime", "--all"]).op,
            Some(VppOp::Runtime { all: true })
        );
    }
}
