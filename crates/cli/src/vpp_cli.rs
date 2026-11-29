//! `packetframe vpp`: operator actions on the running daemon's VPP.

use std::io::{BufRead, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use packetframe_common::config::Config;
use packetframe_common::events::Record;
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
    let event_log = match Config::from_file(config_path) {
        Ok(c) => c.global.event_log_path(),
        Err(e) => {
            tracing::error!(error = %e, "config parse");
            return ExitCode::from(EXIT_STARTUP_ERROR);
        }
    };
    let id = request_id();
    // Where the log ends now: this request's events are all after it.
    let from = event_log
        .as_deref()
        .map_or(Cursor::default(), Cursor::at_end);
    let started = Instant::now();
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
    let Some(path) = event_log else {
        println!(
            "the event log is off (`event-log off`), so the fresh load cannot be followed here; \
             `packetframe status` shows it"
        );
        return ExitCode::from(EXIT_OK);
    };
    follow(&path, from, &id, started, timeout)
}

/// A request id: unique per invocation, and plain enough for a marker
/// line and a log field.
fn request_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    format!("r{ms}-{}", std::process::id())
}

/// Where the follow has read to: a file generation (its inode) and an
/// offset in it.
#[derive(Debug, Clone, Copy, Default)]
struct Cursor {
    ino: Option<u64>,
    offset: u64,
}

impl Cursor {
    fn at_end(path: &Path) -> Self {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).map_or(Self::default(), |m| Self {
            ino: Some(m.ino()),
            offset: m.len(),
        })
    }
}

/// Read whole lines of `path` from `offset`, handing each to `each`;
/// returns the offset after the last whole line.
fn read_lines(path: &Path, mut offset: u64, each: &mut dyn FnMut(&str)) -> u64 {
    let Ok(mut f) = std::fs::File::open(path) else {
        return offset;
    };
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return offset;
    }
    let mut reader = std::io::BufReader::new(f);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if !line.ends_with('\n') {
            // A record still being written: read it next time.
            break;
        }
        offset += line.len() as u64;
        each(&line);
        line.clear();
    }
    offset
}

/// Print request `id`'s `vpp_restart` events as they land, until its last
/// one or `timeout`.
///
/// Follows the file by generation: when the writer rotates, the
/// generation read so far is now `.1`, so its tail is read there before
/// the new file is read from its start. A length comparison cannot see a
/// rotation once the new file has grown past the old offset.
fn follow(path: &Path, mut at: Cursor, id: &str, started: Instant, timeout: Duration) -> ExitCode {
    use std::os::unix::fs::MetadataExt;
    let rotated = packetframe_common::events::rotated_path(path);
    loop {
        let mut done = None;
        let mut each = |line: &str| {
            if let Some(step) = restart_step(line, id) {
                println!("{}", scrub_for_terminal(&step.line));
                if step.done {
                    done = Some(step.failed);
                }
            }
        };
        let current = std::fs::metadata(path).ok().map(|m| m.ino());
        if current.is_some() && current != at.ino {
            if at.ino.is_some() && std::fs::metadata(&rotated).ok().map(|m| m.ino()) == at.ino {
                read_lines(&rotated, at.offset, &mut each);
            }
            at = Cursor {
                ino: current,
                offset: 0,
            };
        }
        at.offset = read_lines(path, at.offset, &mut each);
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
/// other line.
fn restart_step(line: &str, id: &str) -> Option<Step> {
    let r: Record = serde_json::from_str(line.trim()).ok()?;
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
        failed: matches!(outcome, "failed" | "refused"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_requests_restart_events_are_steps() {
        let mine = r#"{"ts":"2026-11-28T10:00:00.000Z","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1-2","outcome":"loaded","done":false,"api_ms":900,"ready_ms":5200}"#;
        let s = restart_step(mine, "r1-2").unwrap();
        assert!(!s.done && !s.failed);
        assert!(
            s.line.contains("loaded api_ms=0.9s ready_ms=5.2s"),
            "{}",
            s.line
        );
        assert!(restart_step(mine, "r9-9").is_none());
        let other = mine.replace("vpp_restart", "verify_passed");
        assert!(restart_step(&other, "r1-2").is_none());
        assert!(restart_step("not json", "r1-2").is_none());
    }

    #[test]
    fn the_last_event_ends_the_wait_and_says_how() {
        let steered = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1","outcome":"steered","done":true,"steered_ms":6100}"#;
        let s = restart_step(steered, "r1").unwrap();
        assert!(s.done && !s.failed);
        let failed = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"failed","done":true,"detail":"why"}"#;
        let s = restart_step(failed, "r1").unwrap();
        assert!(s.done && s.failed);
        assert!(s.line.ends_with(": why"), "{}", s.line);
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
    fn follow_reads_only_after_the_offset_and_stops_at_done() {
        let dir = std::env::temp_dir().join(format!("pf-vpp-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("events.log");
        let old = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"failed","done":true}"#;
        let new = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"info","request":"r1","outcome":"steered","done":true}"#;
        std::fs::write(&log, format!("{old}\n")).unwrap();
        let at = Cursor::at_end(&log);
        std::fs::write(&log, format!("{old}\n{new}\n")).unwrap();
        let code = follow(&log, at, "r1", Instant::now(), Duration::from_secs(5));
        assert_eq!(
            code,
            ExitCode::from(EXIT_OK),
            "the stale failure is skipped"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A rotation after the cursor was taken: the terminal event went to
    /// `.1`, and the new file has already grown past the old offset.
    #[test]
    fn follow_finds_the_event_in_the_rotated_generation() {
        let dir = std::env::temp_dir().join(format!("pf-vpp-cli-rot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("events.log");
        let filler = r#"{"ts":"t","module":"daemon","event":"module_health","level":"info"}"#;
        let failed = r#"{"ts":"t","module":"vpp-offload","event":"vpp_restart","level":"warn","request":"r1","outcome":"failed","done":true}"#;
        std::fs::write(&log, format!("{filler}\n")).unwrap();
        let at = Cursor::at_end(&log);
        std::fs::write(&log, format!("{filler}\n{failed}\n")).unwrap();
        std::fs::rename(&log, packetframe_common::events::rotated_path(&log)).unwrap();
        std::fs::write(&log, format!("{filler}\n{filler}\n{filler}\n")).unwrap();
        let code = follow(&log, at, "r1", Instant::now(), Duration::from_secs(5));
        assert_eq!(
            code,
            ExitCode::from(EXIT_RUNTIME_ERROR),
            "the failure was found"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
