//! `packetframe vpp restart`: replace the running VPP with a fresh
//! process while the daemon keeps running.
//!
//! The supervisor does the replacement ([`crate::supervisor::Event::RestartRequested`]);
//! this module holds the two pieces around it that are not decisions:
//!
//! - [`preflight`] reads the API definitions the VPP package installed
//!   beside its binary and compares them with ours BEFORE anything is
//!   stopped. A package whose API we cannot speak is refused while the
//!   old VPP is still forwarding, instead of being found by the fresh
//!   process's handshake with VPP already gone. Only a definite skew
//!   refuses; files that are absent or unreadable leave the decision to
//!   the handshake, which remains the authority (a CRC mismatch there
//!   ends supervision and leaves the eBPF tier forwarding, as at attach).
//! - [`RestartWatch`] follows the replacement through the published
//!   states and names its milestones for the event log, timed from the
//!   moment the request reached the loop.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::supervisor::State;
use crate::vpp_api::generated::MESSAGE_META;
use crate::vpp_api::transport::OPTIONAL_MESSAGES;

/// What the installed API definitions say about the package on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preflight {
    /// Every message the handshake requires is defined, with our CRC, in
    /// the API files under `dir`.
    Matches { dir: PathBuf, messages: usize },
    /// Not checked on disk, and why. The fresh process's handshake
    /// decides.
    Unchecked(String),
    /// The installed package defines a message we require with another
    /// CRC, or not at all: its VPP cannot be spoken to.
    Mismatch(String),
}

impl Preflight {
    /// One line for the event log and the operator.
    pub fn describe(&self) -> String {
        match self {
            Self::Matches { dir, messages } => format!(
                "{messages} messages match the API files in {}",
                dir.display()
            ),
            Self::Unchecked(why) => format!("not checked on disk ({why}); the handshake decides"),
            Self::Mismatch(why) => why.clone(),
        }
    }
}

/// Where a VPP installed as `<prefix>/bin/vpp` keeps its API files:
/// `<prefix>/share/vpp/api`, as VPP's own install rules lay it out.
/// A symlinked binary is followed first, so a `/usr/local/bin/vpp`
/// pointing into a build tree finds that tree's files.
pub fn api_dir_for(binary: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(binary).unwrap_or_else(|_| binary.to_path_buf());
    let prefix = real.parent()?.parent()?;
    Some(prefix.join("share/vpp/api"))
}

/// Compare the API files installed beside `binary` with the messages the
/// handshake requires ([`MESSAGE_META`] minus [`OPTIONAL_MESSAGES`]).
pub fn preflight(binary: &Path) -> Preflight {
    let Some(dir) = api_dir_for(binary) else {
        return Preflight::Unchecked(format!("no install prefix for {}", binary.display()));
    };
    match read_api_dir(&dir) {
        Ok(on_disk) if on_disk.is_empty() => {
            Preflight::Unchecked(format!("no .api.json files in {}", dir.display()))
        }
        Ok(on_disk) => judge(&on_disk, &dir),
        Err(e) => Preflight::Unchecked(format!("{}: {e}", dir.display())),
    }
}

/// Every `name → crc` in the `.api.json` files under `dir` and its
/// immediate subdirectories (`core/`, `plugins/`).
fn read_api_dir(dir: &Path) -> Result<HashMap<String, String>, String> {
    let mut out = HashMap::new();
    let mut dirs = vec![dir.to_path_buf()];
    let mut depth = 0;
    while !dirs.is_empty() && depth < 2 {
        let mut next = Vec::new();
        for d in dirs {
            let entries = std::fs::read_dir(&d).map_err(|e| e.to_string())?;
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    next.push(path);
                } else if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".api.json"))
                {
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    let messages =
                        messages_in(&text).map_err(|e| format!("{}: {e}", path.display()))?;
                    out.extend(messages);
                }
            }
        }
        dirs = next;
        depth += 1;
    }
    Ok(out)
}

/// The `(name, crc)` of every message one `.api.json` defines: each entry
/// of `messages` is `[name, field..., {"crc": "0x…"}]`.
pub(crate) fn messages_in(json: &str) -> Result<Vec<(String, String)>, String> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
    let Some(messages) = v.get("messages").and_then(|m| m.as_array()) else {
        return Ok(Vec::new());
    };
    Ok(messages
        .iter()
        .filter_map(|m| {
            let m = m.as_array()?;
            let name = m.first()?.as_str()?;
            let crc = m.last()?.get("crc")?.as_str()?;
            Some((name.to_string(), crc.to_string()))
        })
        .collect())
}

/// The handshake's rule, applied to the files: every required message
/// present with our CRC.
pub(crate) fn judge(on_disk: &HashMap<String, String>, dir: &Path) -> Preflight {
    let mut checked = 0;
    for meta in MESSAGE_META {
        if OPTIONAL_MESSAGES.contains(&meta.name) {
            continue;
        }
        match on_disk.get(meta.name) {
            None => {
                return Preflight::Mismatch(format!(
                    "the VPP installed now does not define `{}` in its API files ({}); \
                     PacketFrame could not speak to it",
                    meta.name,
                    dir.display()
                ))
            }
            Some(theirs) if !theirs.eq_ignore_ascii_case(meta.crc) => {
                return Preflight::Mismatch(format!(
                    "API mismatch for `{}`: our definitions say {}, the VPP installed now says \
                     {theirs} ({})",
                    meta.name,
                    meta.crc,
                    dir.display()
                ))
            }
            Some(_) => checked += 1,
        }
    }
    Preflight::Matches {
        dir: dir.to_path_buf(),
        messages: checked,
    }
}

/// A point the replacement reached, for the event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Milestone {
    /// The fresh VPP verified its load (`Ready`). `done` when nothing
    /// is to be steered after it.
    Loaded { done: bool },
    /// Steering is back on the fresh VPP.
    Steered,
    /// The fresh VPP did not come up: it died, wedged or failed its
    /// convergence, and the supervisor retries on its own schedule; or
    /// supervision stopped.
    Failed(String),
    /// Ready, but steering was wanted and is no longer (`steer off`
    /// during the load): nothing more to wait for.
    SteerWithdrawn,
    /// The fresh VPP's verify found nothing wrong but its FIB incomplete
    /// (routes withheld or unresolvable): VPP is replaced and running, not
    /// verified clean, and nothing is steered onto it until a verify is.
    Incomplete,
    /// A newer restart replaced this one before it was done.
    Superseded(String),
}

impl Milestone {
    pub fn outcome(&self) -> &'static str {
        match self {
            Self::Loaded { .. } => "loaded",
            Self::Steered => "steered",
            Self::Failed(_) => "failed",
            Self::SteerWithdrawn => "loaded",
            Self::Incomplete => "incomplete",
            Self::Superseded(_) => "superseded",
        }
    }

    /// Whether the restart is over with this milestone.
    pub fn done(&self) -> bool {
        !matches!(self, Self::Loaded { done: false })
    }
}

/// One restart, from the loop receiving it to its last milestone.
#[derive(Debug, Clone)]
pub struct RestartWatch {
    /// The operator's request id, so the CLI can find its own events.
    pub id: String,
    started: Instant,
    /// Whether steering is to come back on the fresh VPP.
    will_steer: bool,
    /// The supervisor's consecutive-failure count when the restart began.
    /// A restart counts none, so any rise is the replacement failing —
    /// observed even when the failure and the return to `Backoff` happen
    /// within one pass (a spawn that cannot exec), where no state in
    /// between is ever published.
    failures_at_start: u32,
    pub api_ms: Option<u64>,
    pub ready_ms: Option<u64>,
}

impl RestartWatch {
    pub fn new(id: String, started: Instant, will_steer: bool, failures_at_start: u32) -> Self {
        Self {
            id,
            started,
            will_steer,
            failures_at_start,
            api_ms: None,
            ready_ms: None,
        }
    }

    pub fn will_steer(&self) -> bool {
        self.will_steer
    }

    pub fn elapsed_ms(&self, now: Instant) -> u64 {
        ms(now.saturating_duration_since(self.started))
    }

    /// The fresh VPP's verify verdict arrived (passed or incomplete),
    /// reported BEFORE it is injected: a passing verify steers inside
    /// the same injection, so the loaded moment is never published as a
    /// state of its own.
    pub fn verified(&mut self, now: Instant) -> Option<Milestone> {
        if self.ready_ms.is_some() {
            return None;
        }
        let at = self.elapsed_ms(now);
        self.api_ms.get_or_insert(at);
        self.ready_ms = Some(at);
        Some(Milestone::Loaded {
            done: !self.will_steer,
        })
    }

    /// The fresh VPP's verify came back incomplete, reported before it
    /// is injected. Ends the restart: the replacement is up, and what its
    /// FIB is missing is `fib-synced`'s to say.
    pub fn verified_incomplete(&mut self, now: Instant) -> Option<Milestone> {
        if self.ready_ms.is_some() {
            return None;
        }
        let at = self.elapsed_ms(now);
        self.api_ms.get_or_insert(at);
        self.ready_ms = Some(at);
        Some(Milestone::Incomplete)
    }

    /// Fold one published state in. Returns a milestone when one was
    /// reached; the caller drops the watch once one is [`Milestone::done`].
    ///
    /// `steer_intended` is the supervisor's, read after the pass: a want
    /// withdrawn during the load ends the wait for a steer.
    pub fn observe(
        &mut self,
        state: State,
        steered: bool,
        steer_intended: bool,
        failures: u32,
        now: Instant,
    ) -> Option<Milestone> {
        let at = self.elapsed_ms(now);
        match state {
            State::Stopped => Some(Milestone::Failed("supervision stopped".into())),
            State::Backoff if failures > self.failures_at_start => Some(Milestone::Failed(
                "the new VPP did not come up; the supervisor keeps retrying with backoff".into(),
            )),
            State::Backoff | State::Starting => None,
            State::Syncing | State::AdoptedResyncing | State::Verifying => {
                self.api_ms.get_or_insert(at);
                None
            }
            State::Ready | State::Steered => {
                if self.ready_ms.is_none() {
                    // Reached without a verdict seen (an injection path
                    // the loop does not report): loaded now, then.
                    let loaded = self.verified(now);
                    if !(self.will_steer && steered && state == State::Steered) {
                        return loaded;
                    }
                }
                if self.will_steer && steered && state == State::Steered {
                    return Some(Milestone::Steered);
                }
                if self.will_steer && !steer_intended {
                    return Some(Milestone::SteerWithdrawn);
                }
                None
            }
        }
    }
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours() -> HashMap<String, String> {
        MESSAGE_META
            .iter()
            .map(|m| (m.name.to_string(), m.crc.to_string()))
            .collect()
    }

    #[test]
    fn messages_are_read_with_their_crcs() {
        let json = r#"{"module":"x","messages":[
            ["a_msg", ["u16","_vl_msg_id"], {"crc":"0x12345678","options":{}}],
            ["b_msg", {"crc":"0xdeadbeef"}],
            "not a message"
        ]}"#;
        assert_eq!(
            messages_in(json).unwrap(),
            vec![
                ("a_msg".to_string(), "0x12345678".to_string()),
                ("b_msg".to_string(), "0xdeadbeef".to_string())
            ]
        );
        assert!(messages_in(r#"{"types":[]}"#).unwrap().is_empty());
        assert!(messages_in("not json").is_err());
    }

    /// The vendored bundle is the package we speak to, so it passes.
    #[test]
    fn the_vendored_bundle_matches_itself() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vpp-api");
        // A check of the source tree: the hardware-test bundle runs this
        // binary on a router, where the tree is not there.
        if !dir.is_dir() {
            eprintln!("skipped: no source tree at {}", dir.display());
            return;
        }
        let on_disk = read_api_dir(&dir).unwrap();
        match judge(&on_disk, &dir) {
            Preflight::Matches { messages, .. } => {
                assert_eq!(messages, MESSAGE_META.len() - OPTIONAL_MESSAGES.len())
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_changed_crc_is_refused_by_name() {
        let mut on_disk = ours();
        on_disk.insert("ip_route_add_del".into(), "0x00000000".into());
        match judge(&on_disk, Path::new("/x")) {
            Preflight::Mismatch(why) => {
                assert!(why.contains("ip_route_add_del"), "{why}");
                assert!(why.contains("0x00000000"), "{why}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_missing_required_message_is_refused() {
        let mut on_disk = ours();
        on_disk.remove("ip_route_add_del");
        assert!(matches!(
            judge(&on_disk, Path::new("/x")),
            Preflight::Mismatch(_)
        ));
    }

    /// The handshake lets optional messages through absent or changed;
    /// so does the pre-flight.
    #[test]
    fn optional_messages_never_refuse() {
        let mut on_disk = ours();
        for name in OPTIONAL_MESSAGES {
            on_disk.remove(*name);
        }
        assert!(matches!(
            judge(&on_disk, Path::new("/x")),
            Preflight::Matches { .. }
        ));
    }

    #[test]
    fn crcs_compare_case_insensitively() {
        let on_disk: HashMap<_, _> = ours()
            .into_iter()
            .map(|(k, v)| (k, v.to_uppercase().replace("0X", "0x")))
            .collect();
        assert!(matches!(
            judge(&on_disk, Path::new("/x")),
            Preflight::Matches { .. }
        ));
    }

    #[test]
    fn no_api_files_leaves_it_to_the_handshake() {
        let tmp = std::env::temp_dir().join(format!("pf-restart-pre-{}", std::process::id()));
        let bin = tmp.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let vpp = bin.join("vpp");
        std::fs::write(&vpp, b"").unwrap();
        assert!(matches!(preflight(&vpp), Preflight::Unchecked(_)));
        // An empty API directory says nothing either.
        std::fs::create_dir_all(tmp.join("share/vpp/api/core")).unwrap();
        assert!(matches!(preflight(&vpp), Preflight::Unchecked(_)));
        // A vendored file with a changed CRC, installed: refused.
        // Embedded, so the test also runs where the source tree is not
        // (the hardware-test bundle on a router).
        let text = include_str!("../vpp-api/ip.api.json").replace("0xb8ecfe0d", "0x0badc0de");
        std::fs::write(tmp.join("share/vpp/api/core/ip.api.json"), text).unwrap();
        assert!(matches!(preflight(&vpp), Preflight::Mismatch(_)));
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn the_api_dir_is_beside_the_binary() {
        assert_eq!(
            api_dir_for(Path::new("/nonexistent-pf/usr/bin/vpp")),
            Some(PathBuf::from("/nonexistent-pf/usr/share/vpp/api"))
        );
    }

    fn t(base: Instant, ms: u64) -> Instant {
        base + Duration::from_millis(ms)
    }

    #[test]
    fn a_steered_restart_is_done_when_steering_is_back() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, true, 0);
        assert_eq!(w.observe(State::Backoff, false, true, 0, t(t0, 10)), None);
        assert_eq!(w.observe(State::Starting, false, true, 0, t(t0, 300)), None);
        assert_eq!(w.observe(State::Syncing, false, true, 0, t(t0, 900)), None);
        assert_eq!(
            w.observe(State::Verifying, false, true, 0, t(t0, 5_000)),
            None
        );
        // The verdict, reported before the injection that steers.
        let m = w.verified(t(t0, 5_200)).unwrap();
        assert_eq!(m, Milestone::Loaded { done: false });
        assert!(!m.done());
        assert_eq!(w.verified(t(t0, 5_201)), None, "once");
        // ...and the pass then publishes Steered directly.
        let m = w
            .observe(State::Steered, true, true, 0, t(t0, 5_400))
            .unwrap();
        assert_eq!(m, Milestone::Steered);
        assert!(m.done());
        assert_eq!((w.api_ms, w.ready_ms), (Some(900), Some(5_200)));
    }

    #[test]
    fn an_unsteered_restart_is_done_when_loaded() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, false, 0);
        w.observe(State::Starting, false, false, 0, t(t0, 300));
        assert!(w.verified(t(t0, 900)).unwrap().done());
    }

    /// Ready reached with no verdict seen still says loaded, and a steer
    /// already in place on that same sample says steered after it.
    #[test]
    fn a_state_without_a_verdict_still_counts_as_loaded() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, false, 0);
        let m = w
            .observe(State::Ready, false, false, 0, t(t0, 900))
            .unwrap();
        assert_eq!(m, Milestone::Loaded { done: true });
        let mut w = RestartWatch::new("r1".into(), t0, true, 0);
        let m = w
            .observe(State::Steered, true, true, 0, t(t0, 900))
            .unwrap();
        assert_eq!(m, Milestone::Steered);
        assert_eq!(w.ready_ms, Some(900));
    }

    /// The restart's own backoff is not a failure; a rise in the failure
    /// count is — even when nothing between was ever published (a spawn
    /// that cannot exec goes Starting → Backoff within one pass).
    #[test]
    fn a_failure_after_the_restart_is_a_failure_even_unseen() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, true, 2);
        assert_eq!(w.observe(State::Backoff, false, true, 2, t(t0, 1)), None);
        let m = w
            .observe(State::Backoff, false, true, 3, t(t0, 300))
            .unwrap();
        assert!(matches!(m, Milestone::Failed(_)));
        assert!(m.done());
    }

    /// An incomplete verify is not a load: its own outcome, and the end.
    #[test]
    fn an_incomplete_verify_ends_the_restart_as_incomplete() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, true, 0);
        let m = w.verified_incomplete(t(t0, 900)).unwrap();
        assert_eq!(m, Milestone::Incomplete);
        assert_eq!(m.outcome(), "incomplete");
        assert!(m.done());
        assert_eq!(w.verified(t(t0, 950)), None, "no loaded after it");
        assert!(Milestone::Superseded("r2".into()).done());
    }

    #[test]
    fn a_withdrawn_want_ends_the_wait_for_a_steer() {
        let t0 = Instant::now();
        let mut w = RestartWatch::new("r1".into(), t0, true, 0);
        w.verified(t(t0, 900));
        assert_eq!(w.observe(State::Ready, false, true, 0, t(t0, 1_000)), None);
        let m = w
            .observe(State::Ready, false, false, 0, t(t0, 1_900))
            .unwrap();
        assert_eq!(m, Milestone::SteerWithdrawn);
        assert!(m.done());
    }
}
