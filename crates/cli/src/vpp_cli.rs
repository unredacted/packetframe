//! `packetframe vpp`: operator actions on the running daemon's VPP.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use packetframe_common::config::Config;
use packetframe_common::events::{Follower, Record};
use serde_json::Value;

use crate::scrub::scrub_for_terminal;
use crate::{EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_STARTUP_ERROR};

#[derive(clap::Subcommand)]
pub enum VppOp {
    /// Replace the running VPP with a fresh process while the daemon keeps
    /// running: typically after installing a new VPP package. Steering
    /// comes off VPP first (traffic moves to the eBPF fast path, which
    /// stays attached with its full FIB), the old VPP is stopped, the VPP
    /// binary now on disk is started and loaded from the daemon's route
    /// mirror, verified, and steered again if it was steered before (or
    /// `steer-at-start` wants it), through the same gates as any first
    /// steer. NICs and VFs stay bound throughout.
    ///
    /// Refused, with nothing changed, when the API files the installed
    /// package ships disagree with this PacketFrame's, or when steering
    /// cannot be taken off. Without `--no-wait` it follows the fresh load
    /// in the event log until steering is back (or the load is verified,
    /// when nothing is to be steered) or `--timeout` passes.
    Restart {
        /// Path to the config file. Defaults to
        /// `/etc/packetframe/packetframe.conf`. Used for `state-dir` and
        /// `event-log`.
        #[arg(long)]
        config: Option<PathBuf>,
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

pub fn run(op: VppOp) -> ExitCode {
    match op {
        VppOp::Restart {
            config,
            no_wait,
            timeout,
        } => restart(&crate::config_path_or_default(config), no_wait, timeout),
    }
}

fn restart(config_path: &Path, no_wait: bool, timeout: Duration) -> ExitCode {
    let config = match Config::from_file(config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "config parse");
            return ExitCode::from(EXIT_STARTUP_ERROR);
        }
    };
    let event_log = running_event_log(&config);
    let id = request_id();
    // Where the log ends now: this request's events are all after it.
    let from = event_log.as_deref().map(Follower::at_end);
    match crate::loader::vpp_restart(config_path, &id) {
        Ok(message) => println!("vpp restart {id}: {}", scrub_for_terminal(&message)),
        Err(crate::loader::VppRestartError::Refused(e)) => {
            eprintln!(
                "vpp restart {id} refused, nothing changed: {}",
                scrub_for_terminal(&e)
            );
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
        Err(crate::loader::VppRestartError::Unknown(e)) => {
            eprintln!("vpp restart {id}: {}", scrub_for_terminal(&e));
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
    }
    if no_wait {
        println!("follow it with: packetframe events --module vpp-offload --since 1h");
        return ExitCode::from(EXIT_OK);
    }
    let Some(from) = from else {
        println!(
            "the event log is off (`event-log off`), so the fresh load cannot be followed here; \
             `packetframe status` shows it"
        );
        return ExitCode::from(EXIT_OK);
    };
    // From the acknowledgement: the wait for it is not the fresh load's.
    follow(from, &id, Instant::now(), timeout)
}

/// The log the running daemon writes, from its health snapshot, which
/// names the writer's own file: `event-log` is restart-only, so after an
/// edit and a reload the config names a file nobody is writing yet. The
/// config's only when no snapshot says otherwise.
fn running_event_log(config: &Config) -> Option<PathBuf> {
    #[cfg(feature = "fast-path")]
    if let Some(st) = crate::health::load(&config.global.state_dir)
        .ok()
        .flatten()
        .and_then(|s| s.event_log)
    {
        return Some(st.path);
    }
    config.global.event_log_path()
}

/// A request id: unique per invocation, and plain enough for a marker
/// line and a log field.
fn request_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("r{ms}-{}", std::process::id())
}

/// Print request `id`'s `vpp_restart` events as they land, until its last
/// one or `timeout`. [`Follower`] carries the reading across rotations,
/// with the event log's own no-follow opens and line bound.
fn follow(mut from: Follower, id: &str, started: Instant, timeout: Duration) -> ExitCode {
    loop {
        let mut done = None;
        let read = from.read_new(|r| {
            if let Some(step) = restart_step(&r, id) {
                println!("{}", scrub_for_terminal(&step.line));
                if step.done {
                    done = Some(step.failed);
                }
            }
        });
        if let Err(e) = read {
            tracing::warn!(error = %e, "reading the event log");
        }
        match done {
            Some(false) => return ExitCode::from(EXIT_OK),
            Some(true) => return ExitCode::from(EXIT_RUNTIME_ERROR),
            None => {}
        }
        if started.elapsed() >= timeout {
            println!(
                "still loading after {}s; the restart carries on. `packetframe status` shows \
                 where it is, `packetframe events --module vpp-offload` each step",
                timeout.as_secs()
            );
            return ExitCode::from(EXIT_OK);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

struct Step {
    line: String,
    done: bool,
    failed: bool,
}

/// One of request `id`'s restart events, rendered, or `None` for any
/// other record.
fn restart_step(r: &Record, id: &str) -> Option<Step> {
    if r.event != packetframe_common::events::kind::VPP_RESTART
        || r.fields.get("request").and_then(Value::as_str) != Some(id)
    {
        return None;
    }
    let outcome = r
        .fields
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let secs = |k: &str| {
        r.fields
            .get(k)
            .and_then(Value::as_u64)
            .map(|ms| format!(" {k}={:.1}s", ms as f64 / 1000.0))
            .unwrap_or_default()
    };
    let detail = r
        .fields
        .get("detail")
        .and_then(Value::as_str)
        .map(|d| format!(": {d}"))
        .unwrap_or_default();
    let line = format!(
        "{} {outcome}{}{}{}{}{detail}",
        r.ts,
        secs("stopped_ms"),
        secs("api_ms"),
        secs("ready_ms"),
        secs("steered_ms"),
    );
    Some(Step {
        line,
        done: r.fields.get("done").and_then(Value::as_bool) == Some(true),
        failed: matches!(outcome, "failed" | "refused" | "superseded"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(json: &str) -> Record {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn only_this_requests_restart_events_are_steps() {
        let mine = r#"{"ts":"2026-11-28T10:00:00.000Z","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1-2","outcome":"loaded","done":false,"api_ms":900,"ready_ms":5200}"#;
        let s = restart_step(&record(mine), "r1-2").unwrap();
        assert!(!s.done && !s.failed);
        assert!(
            s.line.contains("loaded api_ms=0.9s ready_ms=5.2s"),
            "{}",
            s.line
        );
        assert!(restart_step(&record(mine), "r9-9").is_none());
        let other = mine.replace("vpp_restart", "verify_passed");
        assert!(restart_step(&record(&other), "r1-2").is_none());
    }

    #[test]
    fn the_last_event_ends_the_wait_and_says_how() {
        let steered = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1","outcome":"steered","done":true,"steered_ms":6100}"#;
        let s = restart_step(&record(steered), "r1").unwrap();
        assert!(s.done && !s.failed);
        for outcome in ["failed", "superseded"] {
            let j = format!(
                r#"{{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"{outcome}","done":true,"detail":"why"}}"#
            );
            let s = restart_step(&record(&j), "r1").unwrap();
            assert!(s.done && s.failed, "{outcome}");
            assert!(s.line.ends_with(": why"), "{}", s.line);
        }
        let incomplete = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"incomplete","done":true}"#;
        let s = restart_step(&record(incomplete), "r1").unwrap();
        assert!(
            s.done && !s.failed,
            "VPP was replaced; status says what is missing"
        );
    }

    #[test]
    fn request_ids_are_plain() {
        let id = request_id();
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert!(id.len() <= 64);
    }

    #[test]
    fn follow_reads_only_after_its_start_and_stops_at_done() {
        let dir = std::env::temp_dir().join(format!("pf-vpp-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("events.log");
        let old = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"failed","done":true}"#;
        let new = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1","outcome":"steered","done":true}"#;
        std::fs::write(&log, format!("{old}\n")).unwrap();
        let from = Follower::at_end(&log);
        std::fs::write(&log, format!("{old}\n{new}\n")).unwrap();
        let code = follow(from, "r1", Instant::now(), Duration::from_secs(5));
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "the stale failure is skipped"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
