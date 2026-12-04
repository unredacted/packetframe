//! Persisted learned table: one versioned JSON file per bridge,
//! written write-then-rename. The file is a *seed*, not an authority:
//! every entry loads as a candidate for a NUD_STALE install and the
//! kernel confirms or fails it. Portable; the engine calls `save` from
//! a blocking task.
//!
//! Every field has a writer (`to_json`) and a reader (`load`) by
//! construction: `PersistFileV1` derives both `Serialize` and
//! `Deserialize`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use packetframe_common::config::{format_mac, parse_mac_literal};
#[cfg(unix)]
use packetframe_common::statefile::{
    read_owned_no_follow, remove_state_record as remove_record, write_atomic as write_record,
};

use crate::frame::Source;
use crate::table::{LearnedEntry, LearnedTable};

// Version 1 used the same wire fields but could retain rejected observations.
pub const PERSIST_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistFileV1 {
    pub version: u32,
    /// Cross-checked at load: a file copied from another bridge must
    /// not seed this one.
    pub ifname: String,
    /// Unix seconds.
    pub written_at: u64,
    pub entries: Vec<PersistEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistEntry {
    pub ip: String,
    pub mac: String,
    pub first_seen: u64,
    pub last_seen: u64,
    pub source: String,
}

/// What `load` found.
#[derive(Debug)]
pub enum LoadOutcome {
    /// Entries within `max_age`, ready to insert; plus what was dropped.
    Loaded {
        entries: Vec<(IpAddr, LearnedEntry)>,
        expired: usize,
        bad_entries: usize,
        /// For v1 input, the number of rows lacking kernel corroboration.
        unconfirmed_legacy: Option<usize>,
        written_at: SystemTime,
    },
    /// No file: a first start.
    Missing,
    /// Present but unusable (unparsable, wrong version, wrong bridge).
    /// The next save overwrites it; nothing is seeded from it.
    Unusable(String),
}

pub fn file_path(dir: &Path, ifname: &str) -> PathBuf {
    dir.join(format!("{ifname}.json"))
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serialize a table. Entries are sorted by address so two writes of
/// the same table produce byte-identical files.
pub fn to_json(table: &LearnedTable, ifname: &str, now: SystemTime) -> String {
    let mut entries: Vec<PersistEntry> = table
        .iter()
        .map(|(ip, e)| PersistEntry {
            ip: ip.to_string(),
            mac: format_mac(e.mac),
            first_seen: unix_secs(e.first_seen),
            last_seen: unix_secs(e.last_seen),
            source: e.source.label().to_string(),
        })
        .collect();
    entries.sort_by(|a, b| a.ip.cmp(&b.ip));
    let file = PersistFileV1 {
        version: PERSIST_VERSION,
        ifname: ifname.to_string(),
        written_at: unix_secs(now),
        entries,
    };
    // A struct of strings and integers cannot fail to serialize.
    serde_json::to_string_pretty(&file).unwrap_or_default()
}

/// Write-then-rename, creating the directory on first use. Mirrors
/// the guard's `tc_links::save`: through [`write_record`], so a symlink
/// at `<bridge>.json.tmp` or at any component of the persist directory
/// fails the save instead of choosing where this root daemon writes,
/// and a directory the save creates is never group- or world-writable
/// whatever the umask.
pub fn save(path: &Path, json: &str) -> std::io::Result<()> {
    write_record(path, json.as_bytes()).map_err(|e| {
        // Only the temp file's create can collide: something that is not
        // a stale regular file is at the temp name. Name it, since the
        // engine reports this error without the path.
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            let tmp = path.with_extension("json.tmp");
            std::io::Error::new(e.kind(), format!("{}: {e}", tmp.display()))
        } else {
            e
        }
    })
}

#[cfg(not(unix))]
fn write_record(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn remove_record(path: &Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

/// The largest supported bridge has 1,048,576 entries. Even with a full
/// IPv6 address and two 20-digit timestamps, a pretty-printed v1 row
/// takes less than 256 bytes, leaving room for the file header.
#[cfg(unix)]
const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;

/// Startup and daemonless status must read the same trusted snapshot.
#[cfg(unix)]
fn read_snapshot(path: &Path) -> Result<Option<PersistFileV1>, String> {
    let Some(bytes) = read_owned_no_follow(path, MAX_SNAPSHOT_BYTES)
        .map_err(|e| format!("read {}: {e}", path.display()))?
    else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("parse {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn read_snapshot(_path: &Path) -> Result<Option<PersistFileV1>, String> {
    Err("neighbour snapshot ownership checks require Unix".into())
}

/// Read and validate a file, dropping entries older than `max_age`.
/// `now_mono` anchors the restored monotonic timestamps so eviction
/// order survives a restart.
pub fn load(
    path: &Path,
    ifname: &str,
    now: SystemTime,
    now_mono: Instant,
    max_age: Duration,
) -> LoadOutcome {
    load_with_legacy_check(path, ifname, now, now_mono, max_age, |_, _| false)
}

pub(crate) fn load_with_legacy_check(
    path: &Path,
    ifname: &str,
    now: SystemTime,
    now_mono: Instant,
    max_age: Duration,
    corroborated: impl Fn(IpAddr, [u8; 6]) -> bool,
) -> LoadOutcome {
    let file = match read_snapshot(path) {
        Ok(Some(file)) => file,
        Ok(None) => return LoadOutcome::Missing,
        Err(why) => return LoadOutcome::Unusable(why),
    };
    if file.version != 1 && file.version != PERSIST_VERSION {
        return LoadOutcome::Unusable(format!(
            "unsupported persisted version {} (expected {PERSIST_VERSION}); starting empty",
            file.version
        ));
    }
    if file.ifname != ifname {
        return LoadOutcome::Unusable(format!(
            "file is for bridge `{}`, not `{ifname}`; ignored",
            file.ifname
        ));
    }
    let Some(written_at) = unix_time(file.written_at) else {
        return LoadOutcome::Unusable("written_at is out of range; ignored".into());
    };
    let now_secs = unix_secs(now);
    let cutoff = now_secs.saturating_sub(max_age.as_secs());
    let mut entries = Vec::with_capacity(file.entries.len());
    let mut expired = 0usize;
    let mut bad_entries = 0usize;
    let mut unconfirmed_legacy = (file.version == 1).then_some(0);
    for e in file.entries {
        let (Ok(ip), Ok(mac), Some(source), Some(first_seen), Some(last_seen)) = (
            e.ip.parse::<IpAddr>(),
            parse_mac_literal(&e.mac),
            Source::from_label(&e.source),
            unix_time(e.first_seen),
            unix_time(e.last_seen),
        ) else {
            bad_entries += 1;
            continue;
        };
        if e.last_seen < cutoff {
            expired += 1;
            continue;
        }
        if let Some(count) = &mut unconfirmed_legacy {
            if !corroborated(ip, mac) {
                *count += 1;
                continue;
            }
        }
        let age = Duration::from_secs(now_secs.saturating_sub(e.last_seen));
        entries.push((
            ip,
            LearnedEntry {
                mac,
                first_seen,
                last_seen,
                last_seen_mono: now_mono.checked_sub(age).unwrap_or(now_mono),
                source,
                last_install: None,
                restored: true,
            },
        ));
    }
    LoadOutcome::Loaded {
        entries,
        expired,
        bad_entries,
        unconfirmed_legacy,
        written_at,
    }
}

/// A persisted second count as a `SystemTime`, or `None` when it does
/// not fit: the file is input, and `UNIX_EPOCH + Duration` panics on
/// overflow.
fn unix_time(secs: u64) -> Option<SystemTime> {
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// `(entry count, file age)` for `packetframe status`, which runs
/// without a daemon. `None` when the file is absent or unreadable.
pub fn summarize(path: &Path, now: SystemTime) -> Option<(usize, Duration)> {
    let file = read_snapshot(path).ok()??;
    let age = Duration::from_secs(unix_secs(now).saturating_sub(file.written_at));
    Some((file.entries.len(), age))
}

/// Refuse a persist directory the daemon could not write to, at load
/// time rather than at the first debounced save minutes later.
///
/// The probe is written, renamed and removed the way [`save`] writes,
/// so a directory no save could write into fails it, a symlink anywhere
/// in the path included, and a missing directory is made as a save would
/// make it. The feasibility probe calls this too, for a directory that
/// exists, so its verdict is the load's.
pub fn ensure_dir_writable(dir: &Path) -> Result<(), String> {
    let probe = dir.join(format!(".probe-{}", std::process::id()));
    write_record(&probe, b"").map_err(|e| format!("write probe in {}: {e}", dir.display()))?;
    remove_record(&probe).map_err(|e| format!("remove probe in {}: {e}", dir.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicU64, Ordering};

    static N: AtomicU64 = AtomicU64::new(0);

    fn scratch() -> PathBuf {
        let d = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pf-neigh-snoop-persist-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    const A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[test]
    fn round_trip_and_age_drop() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        let now = SystemTime::now();
        let mono = Instant::now();
        let mut t = LearnedTable::new(16);
        t.observe(ip(1), A, Source::ArpRequest, now, mono);
        t.observe(
            ip(2),
            A,
            Source::NeighborSolicitation,
            now - Duration::from_secs(20 * 86_400),
            mono,
        );
        save(&path, &to_json(&t, "br0", now)).unwrap();
        assert!(
            !path.with_extension("json.tmp").exists(),
            "tmp renamed away"
        );

        match load(&path, "br0", now, mono, Duration::from_secs(14 * 86_400)) {
            LoadOutcome::Loaded {
                entries,
                expired,
                bad_entries,
                ..
            } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(expired, 1);
                assert_eq!(bad_entries, 0);
                let (rip, e) = &entries[0];
                assert_eq!(*rip, ip(1));
                assert_eq!(e.mac, A);
                assert_eq!(e.source, Source::ArpRequest);
                assert!(e.last_install.is_none());
            }
            other => panic!("expected Loaded, got {other:?}"),
        }
        let (count, age) = summarize(&path, now).unwrap();
        assert_eq!(count, 2);
        assert!(age < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn restore_and_status_reject_a_writable_snapshot_ancestor() {
        use std::os::unix::fs::PermissionsExt;

        let ancestor = scratch();
        let path = file_path(&ancestor.join("cache"), "br0");
        let now = SystemTime::now();
        let mono = Instant::now();
        let mut table = LearnedTable::new(16);
        table.observe(ip(1), A, Source::ArpReply, now, mono);
        save(&path, &to_json(&table, "br0", now)).unwrap();
        let restore = || load(&path, "br0", now, mono, Duration::from_secs(60));

        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(restore(), LoadOutcome::Unusable(why) if why.contains("ancestor")));
        assert_eq!(summarize(&path, now), None);

        std::fs::set_permissions(&ancestor, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(restore(), LoadOutcome::Loaded { entries, .. } if entries.len() == 1));
        assert_eq!(summarize(&path, now), Some((1, Duration::ZERO)));
        std::fs::remove_dir_all(ancestor).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn oversized_snapshot_is_refused_before_json_parsing() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        save(&path, "{}").unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_SNAPSHOT_BYTES + 1)
            .unwrap();
        let now = SystemTime::now();
        let outcome = load(&path, "br0", now, Instant::now(), Duration::from_secs(60));
        assert!(matches!(outcome, LoadOutcome::Unusable(why) if why.contains("byte bound")));
        assert_eq!(summarize(&path, now), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn deterministic_output() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mono = Instant::now();
        let mut a = LearnedTable::new(16);
        let mut b = LearnedTable::new(16);
        for i in [3u8, 1, 2] {
            a.observe(ip(i), A, Source::ArpRequest, now, mono);
        }
        for i in [1u8, 2, 3] {
            b.observe(ip(i), A, Source::ArpRequest, now, mono);
        }
        assert_eq!(to_json(&a, "br0", now), to_json(&b, "br0", now));
    }

    #[test]
    fn version_one_restores_only_independently_corroborated_entries() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        let wall = SystemTime::now();
        let now = Instant::now();
        let age = Duration::from_secs(60);
        let mut table = LearnedTable::new(4);
        for addr in [ip(1), ip(2)] {
            table.observe(addr, A, Source::ArpReply, wall, now);
        }
        let current = to_json(&table, "br0", wall);
        let mut legacy: PersistFileV1 = serde_json::from_str(&current).unwrap();
        legacy.version = 1;
        save(&path, &serde_json::to_string(&legacy).unwrap()).unwrap();
        let allowed = |addr, mac| addr == ip(1) && mac == A;
        match load_with_legacy_check(&path, "br0", wall, now, age, allowed) {
            LoadOutcome::Loaded {
                entries,
                unconfirmed_legacy: Some(1),
                ..
            } => {
                assert_eq!(entries.len(), 1);
                assert_eq!((entries[0].0, entries[0].1.mac), (ip(1), A));
            }
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(load(&path, "br0", wall, now, age), LoadOutcome::Loaded { entries, .. } if entries.is_empty())
        );
        save(&path, &current).unwrap();
        assert!(
            matches!(load(&path, "br0", wall, now, age), LoadOutcome::Loaded { entries, unconfirmed_legacy: None, .. } if entries.len() == 2)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_version_and_ifname_mismatch() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        let now = SystemTime::now();
        let mono = Instant::now();
        assert!(matches!(
            load(&path, "br0", now, mono, Duration::from_secs(1)),
            LoadOutcome::Missing
        ));
        let mut f = PersistFileV1 {
            version: PERSIST_VERSION + 1,
            ifname: "br0".into(),
            written_at: 0,
            entries: vec![],
        };
        save(&path, &serde_json::to_string(&f).unwrap()).unwrap();
        match load(&path, "br0", now, mono, Duration::from_secs(1)) {
            LoadOutcome::Unusable(m) => {
                assert!(m.contains("unsupported persisted version 3"), "{m}")
            }
            other => panic!("{other:?}"),
        }
        f.version = PERSIST_VERSION;
        f.ifname = "br9".into();
        save(&path, &serde_json::to_string(&f).unwrap()).unwrap();
        match load(&path, "br0", now, mono, Duration::from_secs(1)) {
            LoadOutcome::Unusable(m) => assert!(m.contains("for bridge `br9`"), "{m}"),
            other => panic!("{other:?}"),
        }
        save(&path, "{not json").unwrap();
        assert!(matches!(
            load(&path, "br0", now, mono, Duration::from_secs(1)),
            LoadOutcome::Unusable(_)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_entries_are_skipped_not_fatal() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        let now = SystemTime::now();
        let secs = unix_secs(now);
        let f = PersistFileV1 {
            version: PERSIST_VERSION,
            ifname: "br0".into(),
            written_at: secs,
            entries: vec![
                PersistEntry {
                    ip: "192.0.2.1".into(),
                    mac: "02:00:00:00:00:0a".into(),
                    first_seen: secs,
                    last_seen: secs,
                    source: "arp_request".into(),
                },
                PersistEntry {
                    ip: "not-an-ip".into(),
                    mac: "02:00:00:00:00:0a".into(),
                    first_seen: secs,
                    last_seen: secs,
                    source: "arp_request".into(),
                },
                PersistEntry {
                    ip: "192.0.2.2".into(),
                    mac: "zz".into(),
                    first_seen: secs,
                    last_seen: secs,
                    source: "arp_request".into(),
                },
                PersistEntry {
                    ip: "192.0.2.3".into(),
                    mac: "02:00:00:00:00:0a".into(),
                    first_seen: secs,
                    last_seen: secs,
                    source: "carrier_pigeon".into(),
                },
                PersistEntry {
                    ip: "192.0.2.4".into(),
                    mac: "02:00:00:00:00:0a".into(),
                    first_seen: u64::MAX,
                    last_seen: secs,
                    source: "arp_request".into(),
                },
            ],
        };
        save(&path, &serde_json::to_string(&f).unwrap()).unwrap();
        match load(&path, "br0", now, Instant::now(), Duration::from_secs(60)) {
            LoadOutcome::Loaded {
                entries,
                bad_entries,
                ..
            } => {
                assert_eq!(entries.len(), 1);
                assert_eq!(bad_entries, 4);
            }
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_of_range_written_at_is_unusable_not_a_panic() {
        let dir = scratch();
        let path = file_path(&dir, "br0");
        let f = PersistFileV1 {
            version: PERSIST_VERSION,
            ifname: "br0".into(),
            written_at: u64::MAX,
            entries: Vec::new(),
        };
        save(&path, &serde_json::to_string(&f).unwrap()).unwrap();
        match load(
            &path,
            "br0",
            SystemTime::now(),
            Instant::now(),
            Duration::from_secs(60),
        ) {
            LoadOutcome::Unusable(why) => assert!(why.contains("written_at"), "{why}"),
            other => panic!("{other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dir_writable_probe() {
        let dir = scratch();
        ensure_dir_writable(&dir.join("nested")).unwrap();
        assert!(dir.join("nested").is_dir());
        assert!(
            std::fs::read_dir(dir.join("nested"))
                .unwrap()
                .next()
                .is_none(),
            "probe removed"
        );
        // A file where the directory should be is refused.
        let file = dir.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_dir_writable(&file).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symlink at the temp name fails the save, naming the temp file,
    /// and nothing is written through it or renamed into place. By
    /// pathname, `fs::write` truncated the link's target and the rename
    /// then moved the link itself to `<bridge>.json`.
    #[cfg(unix)]
    #[test]
    fn save_refuses_a_symlink_at_the_temp_name() {
        let dir = scratch();
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "do not truncate me").unwrap();
        let path = file_path(&dir, "br0");
        let tmp = path.with_extension("json.tmp");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();

        let err = save(&path, "{}").expect_err("a symlink at the temp name");
        assert!(
            err.to_string().contains(&tmp.display().to_string()),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "do not truncate me"
        );
        assert!(
            std::fs::symlink_metadata(&path).is_err(),
            "something was renamed into place"
        );

        std::fs::remove_file(&tmp).unwrap();
        save(&path, "{}").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A symlink at any component of the persist directory fails both
    /// the save and the load-time probe, and nothing is made or written
    /// where it points. By pathname, `create_dir_all` and the writes
    /// followed an intermediate link, and the probe passed through one.
    #[cfg(unix)]
    #[test]
    fn save_and_the_probe_refuse_a_symlink_in_the_dir_path() {
        let base = scratch();
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        for dir in [link.join("cache"), link.join("a").join("b"), link.clone()] {
            let Err(err) = save(&file_path(&dir, "br0"), "{}") else {
                panic!("saved through the link at {}", dir.display());
            };
            assert!(
                err.to_string().contains("a symlink here is refused"),
                "{}: {err}",
                dir.display()
            );
            let Err(err) = ensure_dir_writable(&dir) else {
                panic!("probed through the link at {}", dir.display());
            };
            assert!(
                err.contains("a symlink here is refused"),
                "{}: {err}",
                dir.display()
            );
        }
        assert_eq!(
            std::fs::read_dir(&real).unwrap().count(),
            0,
            "something was made or written through the link"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
