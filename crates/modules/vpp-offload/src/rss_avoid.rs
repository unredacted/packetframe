//! Taking dead kernel receive queues out of a port's RSS spread
//! (`dead-queue-avoid`), and putting the table back.
//!
//! [`crate::kernel_path::DeadQueueWatch`] finds a PF receive queue that
//! drops every frame RSS hashes to it. Re-opening the port repairs it
//! and nothing PacketFrame can do short of that does, but the flows
//! hashed there need not wait for an operator: an RSS indirection table
//! that names no dead queue sends them to live ones. This module makes
//! that edit, the one the `kernel-path` row's `ethtool -X … weight`
//! command makes by hand, and undoes it. Nothing restarts.
//!
//! ## The edit
//!
//! Only the table's entries that name a dead queue change: each goes, in
//! turn, to the next of the live queues the table already uses
//! ([`avoid_table`]). Every other bucket keeps its queue, so flows on
//! live queues are not moved (an `ethtool -X weight` respread moves most
//! of them, reordering their packets for a moment), and an operator's own
//! table keeps its shape. Written with `ETHTOOL_SRXFHINDIR`, which has
//! no reserved bytes (see [`packetframe_common::ethtool::ETHTOOL_SRXFHINDIR`]),
//! and read back.
//!
//! ## Recorded before it is written
//!
//! The record under `state-dir` ([`RECORD_FILE`]) holds, per port, the
//! table before PacketFrame first wrote it, the table it wrote, the boot
//! id, and the NIC's drop count at each avoided queue. It is written
//! before the table is, with the no-follow file discipline of the
//! queue-0 IRQ record, and it outlives the daemon: the next daemon
//! takes the workaround over and keeps showing it, and `packetframe
//! detach` restores from it with no daemon at all.
//!
//! ## Restored only over our own table
//!
//! A restore writes the prior table back only while the port's table is
//! still exactly the one PacketFrame wrote. A table that differs was
//! changed by someone else (an operator's `ethtool -X`, a driver
//! re-probe), and the record is dropped without a write: putting back a
//! value from before that change would undo it. A prior that was the
//! driver's default spread is restored as the default (a zero-size
//! write), which also clears the kernel's "set by the user" mark, so the
//! port behaves afterwards exactly as it did before.
//!
//! ## What "repaired" means
//!
//! A queue out of RSS takes no frames, so frames cannot prove it works
//! again. Its receive-queue context can. While a queue is out of RSS no
//! frame reaches it, so the NIC's `drop_pkts` for it stops where it was
//! when the table was written. A port re-open (`ip link set <port>
//! down; up`) rewrites every receive-queue, aura and pool context of the
//! port from scratch (`NIX_AQ_INSTOP_INIT`; seen on a 5.15 otx2 PF), so
//! the count starts again from zero: a count BELOW the recorded one
//! means the context was re-created. That the count reads 0 after a
//! re-open follows from the rewrite and has not yet been read on
//! hardware. When every avoided queue's count has fallen, the port has
//! been re-opened, and the table goes back. The otx2 driver keeps a
//! user-set table across a re-open (`otx2_rss_init` skips the default
//! when the table is marked user-set; seen on the same PF), so without
//! this the workaround would outlive the fault for good.
//!
//! A new boot id is the other answer: a reboot re-creates the queues and
//! the default table, and another boot's record is dropped unrestored.
//!
//! If a re-open did not in fact repair a queue, putting the table back
//! hands it frames again, [`crate::kernel_path::DeadQueueWatch`] finds it
//! dead again after its minute of evidence, and it is taken out again.
//!
//! The same count also checks the edit took: a count that RISES after
//! the write means frames still reach the queue, so the table the driver
//! accepted did not reach the NIC (otx2 programs it over the admin
//! mailbox and does not report a failed send). That is said, Unhealthy.
//!
//! ## Kept through restarts
//!
//! Nothing else puts the table back. An unsteer, the module's teardown, a
//! `--keep-vpp` restart and a fresh start all leave it, because the
//! queues are as dead after them as before: the next daemon loads the
//! record, keeps checking for the repair, and keeps the row at "worked
//! around, port needs re-open". A port PacketFrame no longer steers is
//! still checked while it holds a record. The one other restore is an
//! explicit `packetframe detach` ([`restore_recorded`]), which checks the
//! repair first and warns, naming the queues, when it has not happened.
//! A table someone else has changed is never written over.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use packetframe_common::ethtool::{RssIndir, RssIo};

use crate::kernel_path::{queue_list, RqDropsReader};

/// The record under `state-dir`.
pub const RECORD_FILE: &str = "vpp-rss-avoid.json";

/// Every port PacketFrame has taken queues out of the RSS spread of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvoidFile {
    /// `/proc/sys/kernel/random/boot_id` when written. Empty when
    /// unreadable; treated as this boot.
    pub boot_id: String,
    pub ports: Vec<AvoidRecord>,
}

/// One port's workaround.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvoidRecord {
    pub iface: String,
    /// The queues taken out, ascending.
    pub queues: Vec<u32>,
    /// The table before PacketFrame first wrote it: kept across a
    /// widening (another queue found dead) and across daemons.
    pub prior: Vec<u32>,
    /// `prior` was the driver's default spread, so a restore puts the
    /// default back (a zero-size write) rather than writing it out.
    pub prior_default: bool,
    /// The table as the port read back after PacketFrame's write. A
    /// restore writes only while the port still holds exactly this.
    pub written: Vec<u32>,
    /// The NIC's drop count at each queue in `queues` after the write.
    /// Lower later means the queue's context was re-created.
    pub drop_pkts: Vec<(u32, u64)>,
    /// Unix seconds when the first queue was taken out.
    pub since: u64,
}

/// A port's workaround as status reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Avoided {
    pub iface: String,
    pub queues: Vec<u32>,
    pub since: u64,
    /// Frames still reach an avoided queue: the table did not take.
    pub leaking: Vec<u32>,
    /// Why the last check could not run, if it could not.
    pub unchecked: Option<String>,
}

/// What [`RssAvoid::check`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// No workaround on this port.
    None,
    /// Still in force; nothing changed.
    Holding,
    /// Still in force, and frames reach these avoided queues.
    Leaking(Vec<u32>),
    /// Every avoided queue's context was re-created; the table was put
    /// back.
    Restored(Vec<u32>),
    /// Repaired, but putting the table back failed; kept on record.
    RestoreFailed(Vec<u32>, String),
    /// The table was not ours any more; the record is dropped and
    /// nothing was written.
    Moved(Vec<u32>),
}

/// What a restore did, for one port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restore {
    /// The prior table is back.
    Restored,
    /// Nothing written: the port's table is not the one PacketFrame
    /// wrote (or cannot be read: the port is gone).
    Moved,
    /// The write failed; the record stays for the next attempt.
    Failed(String),
}

fn record_path(state_dir: &Path) -> PathBuf {
    state_dir.join(RECORD_FILE)
}

/// The most the record may hold: a few ports' tables of at most
/// [`MAX_TABLE`] entries each, with room to spare. A larger file is
/// refused unread.
pub const MAX_RECORD_BYTES: u64 = 4 << 20;

/// The longest RSS indirection table a record may name. otx2's is 256;
/// the kernel's interface allows more, never this many.
pub const MAX_TABLE: usize = 1 << 16;

/// Read the record's bytes. On Linux only a file this process can vouch
/// for: owned by its euid in a directory only it can write, up to `/`,
/// and at most [`MAX_RECORD_BYTES`]
/// ([`packetframe_common::statefile::read_owned_no_follow`]). Rejecting
/// symlinks is not enough for this record: root writes the `prior`
/// table it holds to a port with `SIOCETHTOOL`, so an account that can
/// create files in `state-dir` must not be able to choose that table.
#[cfg(target_os = "linux")]
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    packetframe_common::statefile::read_owned_no_follow(path, MAX_RECORD_BYTES)
        .map_err(|e| e.to_string())
}

#[cfg(not(target_os = "linux"))]
fn read_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    crate::kernel_path::read_record(path).map_err(|e| e.to_string())
}

/// Whether `iface` is a name a kernel interface could have.
fn plausible_iface(iface: &str) -> bool {
    !iface.is_empty()
        && iface.len() < 16
        && iface != "."
        && iface != ".."
        && !iface
            .bytes()
            .any(|b| b == b'/' || b == 0 || b.is_ascii_whitespace())
}

/// The record's own consistency, checked at load: anything that fails is
/// not a record this module wrote, and nothing is done from it.
fn check_record(rec: &AvoidRecord) -> Result<(), String> {
    let bad = |why: &str| Err(format!("{}: {why}", rec.iface));
    if !plausible_iface(&rec.iface) {
        return Err(format!("{:?} is not an interface name", rec.iface));
    }
    if rec.queues.is_empty() || rec.queues.windows(2).any(|w| w[0] >= w[1]) {
        return bad("its queues are empty or not strictly ascending");
    }
    if rec.prior.is_empty() || rec.prior.len() > MAX_TABLE || rec.written.len() != rec.prior.len() {
        return bad("its tables are empty, too long, or of different lengths");
    }
    let mut seen = Vec::new();
    for (q, _) in &rec.drop_pkts {
        if !rec.queues.contains(q) || seen.contains(q) {
            return bad("its drop counts name a queue twice or one it does not avoid");
        }
        seen.push(*q);
    }
    Ok(())
}

/// Load the record. `Ok(empty)` when there is none; `Err` for one that
/// cannot be read, is not this process's own, or is not consistent.
pub fn load(state_dir: &Path) -> Result<AvoidFile, String> {
    let path = record_path(state_dir);
    let raw = match read_file(&path) {
        Ok(None) => return Ok(AvoidFile::default()),
        Ok(Some(raw)) => raw,
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let file: AvoidFile =
        serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    for (k, rec) in file.ports.iter().enumerate() {
        check_record(rec).map_err(|e| format!("{}: {e}", path.display()))?;
        if file.ports[..k].iter().any(|r| r.iface == rec.iface) {
            return Err(format!("{}: {} is named twice", path.display(), rec.iface));
        }
    }
    Ok(file)
}

/// Save the record, or remove it when it holds nothing.
pub fn save(state_dir: &Path, file: &AvoidFile) -> Result<(), String> {
    let path = record_path(state_dir);
    if file.ports.is_empty() {
        return crate::kernel_path::remove_record(&path)
            .map_err(|e| format!("remove {}: {e}", path.display()));
    }
    let json = serde_json::to_vec_pretty(file).expect("the record serializes");
    crate::kernel_path::write_record(&path, &json)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// `prior` with every entry naming a `dead` queue moved, in turn, to the
/// next live queue the table already uses. `Err` when every queue the
/// table names is dead: there is nowhere to send the flows.
pub fn avoid_table(prior: &[u32], dead: &[u32]) -> Result<Vec<u32>, String> {
    let mut live: Vec<u32> = prior
        .iter()
        .copied()
        .filter(|q| !dead.contains(q))
        .collect();
    live.sort_unstable();
    live.dedup();
    if live.is_empty() {
        return Err(format!(
            "every queue the RSS table names is dead ({}), so there is no live queue to send \
             their flows to",
            queue_list(dead)
        ));
    }
    let mut next = 0;
    Ok(prior
        .iter()
        .map(|q| {
            if dead.contains(q) {
                let to = live[next % live.len()];
                next += 1;
                to
            } else {
                *q
            }
        })
        .collect())
}

/// Put one record's prior table back, if the port still holds ours and
/// the prior fits the port as it is: as long as its table, and naming
/// only queues it has. Anything else writes nothing.
pub fn restore_one(io: &dyn RssIo, rec: &AvoidRecord) -> Restore {
    match io.get_indir(&rec.iface) {
        Ok(now)
            if now.table == rec.written
                && rec.prior.len() == now.table.len()
                && rec.prior.iter().all(|q| *q < now.rings) => {}
        _ => return Restore::Moved,
    }
    let to = (!rec.prior_default).then_some(rec.prior.as_slice());
    match io.set_indir(&rec.iface, to) {
        Ok(()) => Restore::Restored,
        Err(e) => Restore::Failed(format!("ethtool -X {}: {e}", rec.iface)),
    }
}

fn same_boot(recorded: &str, now: &str) -> bool {
    recorded.is_empty() || now.is_empty() || recorded == now
}

/// The command that puts a record's prior table back by hand.
pub fn restore_command(rec: &AvoidRecord) -> String {
    if rec.prior_default {
        format!("ethtool -X {} default", rec.iface)
    } else {
        let mut weights = vec![0u32; rec.prior.iter().max().map_or(0, |m| *m as usize + 1)];
        for q in &rec.prior {
            weights[*q as usize] += 1;
        }
        // An arbitrary table is not expressible as weights in general;
        // the weights give the same share per queue.
        format!(
            "ethtool -X {} weight {}",
            rec.iface,
            weights
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        )
    }
}

/// Whether every avoided queue's NIC drop count is below the one recorded
/// after the write: each queue's context was re-created, the port has
/// been re-opened.
pub fn repaired(rec: &AvoidRecord, counts: &[(u32, u64)]) -> bool {
    !rec.queues.is_empty()
        && rec.queues.iter().all(|q| {
            let was = rec.drop_pkts.iter().find(|(p, _)| p == q).map(|(_, n)| *n);
            let now = counts.iter().find(|(p, _)| p == q).map(|(_, n)| *n);
            matches!((was, now), (Some(b), Some(n)) if n < b)
        })
}

/// Reads the NIC's drop count at each of a port's queues: `(port,
/// queues)` to `(queue, dropped)`. [`crate::queue_report::kernel_rq_drops`]
/// on the box.
pub type PortDropsReader<'a> = dyn FnMut(&str, &[u32]) -> Result<Vec<(u32, u64)>, String> + 'a;

/// Restore every recorded workaround: `packetframe detach`'s half, run
/// with no daemon, and the only restore that does not wait for a repair.
/// Each port's repair is checked first, and one not seen repaired is
/// warned about by queue: its flows are lost again. Returns how many
/// tables were put back; `Err` names the ones whose write failed, which
/// stay recorded for the next detach.
pub fn restore_recorded(
    state_dir: &Path,
    io: &dyn RssIo,
    boot_id: &str,
    read_drops: &mut PortDropsReader<'_>,
) -> Result<usize, String> {
    let file = load(state_dir)?;
    if file.ports.is_empty() {
        return Ok(0);
    }
    if !same_boot(&file.boot_id, boot_id) {
        tracing::info!(
            "the RSS dead-queue record is from a previous boot; the reboot already reset those \
             tables"
        );
        save(state_dir, &AvoidFile::default())?;
        return Ok(0);
    }
    let mut restored = 0;
    let mut failed = Vec::new();
    let mut kept = Vec::new();
    for rec in file.ports {
        let check = read_drops(&rec.iface, &rec.queues);
        match restore_one(io, &rec) {
            Restore::Restored => {
                match &check {
                    Ok(counts) if repaired(&rec, counts) => tracing::info!(
                        iface = %rec.iface,
                        queues = %queue_list(&rec.queues),
                        "RSS table put back; the queues were repaired (the port was re-opened)"
                    ),
                    Ok(_) => warn_reexposed(&rec, "not seen repaired"),
                    Err(e) => warn_reexposed(&rec, &format!("repair not checkable: {e}")),
                }
                emit(
                    &rec.iface,
                    Action::Restored,
                    &rec.queues,
                    "packetframe detach",
                );
                restored += 1;
            }
            Restore::Moved => {
                tracing::info!(
                    iface = %rec.iface,
                    "the RSS table is no longer the one PacketFrame wrote; left as it is"
                );
                emit(
                    &rec.iface,
                    Action::Left,
                    &rec.queues,
                    "the table is no longer the one PacketFrame wrote",
                );
            }
            Restore::Failed(e) => {
                failed.push(format!("{}: {e}", rec.iface));
                kept.push(rec);
            }
        }
    }
    let by_hand: Vec<String> = kept.iter().map(restore_command).collect();
    save(
        state_dir,
        &AvoidFile {
            boot_id: file.boot_id,
            ports: kept,
        },
    )?;
    if failed.is_empty() {
        Ok(restored)
    } else {
        Err(format!(
            "could not put back {} RSS table(s): {}; by hand: `{}`",
            failed.len(),
            failed.join(", "),
            by_hand.join("`, `")
        ))
    }
}

/// A detach that was not a repair puts the dead queues back in the
/// spread. Said, by queue, with what to do.
fn warn_reexposed(rec: &AvoidRecord, why: &str) {
    tracing::warn!(
        iface = %rec.iface,
        still_dead = %queue_list(&rec.queues),
        reason = why,
        "RSS table put back by detach with receive queues PacketFrame found dead and has not \
         seen repaired: the flows hashed to them are lost again. Re-open the port, or take them \
         out by hand (docs/runbooks/vpp-offload.md, \"Dead receive queues\")"
    );
}

/// The `kernel_queue_avoid` event's `action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Applied,
    Failed,
    Restored,
    RestoreFailed,
    Left,
    Leaking,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Applied => "applied",
            Action::Failed => "failed",
            Action::Restored => "restored",
            Action::RestoreFailed => "restore_failed",
            Action::Left => "left",
            Action::Leaking => "leaking",
        }
    }
}

/// Record a `kernel_queue_avoid` event.
pub fn emit(iface: &str, action: Action, queues: &[u32], detail: &str) {
    use packetframe_common::events::{kind, Event};
    let ev = match action {
        Action::Applied | Action::Restored | Action::Left => {
            Event::info(crate::MODULE_NAME, kind::KERNEL_QUEUE_AVOID)
        }
        Action::Failed | Action::RestoreFailed | Action::Leaking => {
            Event::warn(crate::MODULE_NAME, kind::KERNEL_QUEUE_AVOID)
        }
    };
    ev.field("port", iface)
        .field("action", action.label())
        .field("queues", queue_list(queues))
        .detail(detail)
        .emit();
}

/// Unix seconds now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The live state: the record as this boot sees it, and the ioctl seam.
pub struct RssAvoid {
    state_dir: PathBuf,
    boot_id: String,
    io: Box<dyn RssIo>,
    records: Vec<AvoidRecord>,
    /// Avoided queues frames still reach, per port, as of the last check.
    leaking: Vec<(String, Vec<u32>)>,
    /// Why the last check of a port could not run.
    unchecked: Vec<(String, String)>,
    /// Why the record could not be read, if it could not. Nothing is
    /// written then: rewriting the file would erase priors nothing else
    /// knows, and a table whose prior cannot be recorded is not changed.
    frozen: Option<String>,
    /// Unix seconds, a seam for tests.
    now: fn() -> u64,
}

impl RssAvoid {
    /// Load the record against `boot_id`: another boot's is dropped, an
    /// unreadable one freezes this daemon's changes.
    pub fn new(state_dir: PathBuf, boot_id: String, io: Box<dyn RssIo>) -> Self {
        let mut me = Self {
            state_dir,
            boot_id,
            io,
            records: Vec::new(),
            leaking: Vec::new(),
            unchecked: Vec::new(),
            frozen: None,
            now: unix_now,
        };
        match load(&me.state_dir) {
            Ok(f) if same_boot(&f.boot_id, &me.boot_id) => {
                for r in &f.ports {
                    tracing::info!(
                        iface = %r.iface,
                        queues = %queue_list(&r.queues),
                        "receive queues taken out of RSS by an earlier daemon; held until the \
                         port is re-opened"
                    );
                }
                me.records = f.ports;
            }
            Ok(f) => {
                if !f.ports.is_empty() {
                    tracing::info!(
                        "the RSS dead-queue record is from a previous boot; the reboot already \
                         reset those tables"
                    );
                    if let Err(e) = save(&me.state_dir, &AvoidFile::default()) {
                        tracing::warn!(error = %e, "could not clear the stale RSS dead-queue record");
                    }
                }
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "the RSS dead-queue record is unreadable; left for inspection, and dead \
                     receive queues are not taken out of RSS by this daemon"
                );
                me.frozen = Some(e);
            }
        }
        me
    }

    #[cfg(test)]
    fn with_clock(mut self, now: fn() -> u64) -> Self {
        self.now = now;
        self
    }

    fn persist(&self) -> Result<(), String> {
        if let Some(why) = &self.frozen {
            return Err(format!("the record is unreadable ({why})"));
        }
        save(
            &self.state_dir,
            &AvoidFile {
                boot_id: self.boot_id.clone(),
                ports: self.records.clone(),
            },
        )
    }

    fn put(&mut self, rec: Option<AvoidRecord>, iface: &str) {
        self.records.retain(|r| r.iface != iface);
        self.records.extend(rec);
    }

    /// Take `dead` (with any queues already avoided) out of `iface`'s
    /// spread. The record is written BEFORE the table; a write that does
    /// not land leaves the record as it was. Returns the queues now out.
    pub fn apply(
        &mut self,
        iface: &str,
        dead: &[u32],
        read_drops: &mut RqDropsReader<'_>,
    ) -> Result<Vec<u32>, String> {
        if let Some(why) = &self.frozen {
            return Err(format!(
                "the record {} is unreadable ({why}), so nothing is changed",
                record_path(&self.state_dir).display()
            ));
        }
        let previous = self.records.iter().find(|r| r.iface == iface).cloned();
        let mut queues: Vec<u32> = dead.to_vec();
        if let Some(p) = &previous {
            queues.extend(&p.queues);
        }
        queues.sort_unstable();
        queues.dedup();
        let now = self
            .io
            .get_indir(iface)
            .map_err(|e| format!("reading {iface}'s RSS table: {e}"))?;
        // A widening keeps the original prior, but only while the port
        // still holds our last table: a table changed since is someone
        // else's, and a prior from before that change would undo it.
        let (prior, prior_default, since) = match &previous {
            Some(p) if p.written == now.table => (p.prior.clone(), p.prior_default, p.since),
            _ => (now.table.clone(), now.is_default(), (self.now)()),
        };
        let base = if previous.as_ref().is_some_and(|p| p.written == now.table) {
            now.table.clone()
        } else {
            prior.clone()
        };
        let target = avoid_table(&base, &queues)?;
        if target == now.table {
            // The port already avoids them (an operator's table): nothing
            // of ours to record or undo.
            return Err(format!(
                "{iface}'s RSS table already names none of rx queue(s) {}; left as it is",
                queue_list(&queues)
            ));
        }
        let rec = AvoidRecord {
            iface: iface.to_string(),
            queues: queues.clone(),
            prior,
            prior_default,
            written: target.clone(),
            drop_pkts: Vec::new(),
            since,
        };
        self.put(Some(rec.clone()), iface);
        // Recorded BEFORE the write: a crash between the two would
        // otherwise leave a change nothing knows how to undo.
        if let Err(e) = self.persist() {
            self.put(previous, iface);
            return Err(format!(
                "recording the prior RSS table: {e}; a change that cannot be undone is not made"
            ));
        }
        if let Err(e) = self.io.set_indir(iface, Some(&target)) {
            self.put(previous, iface);
            if let Err(pe) = self.persist() {
                tracing::warn!(error = %pe, "could not write the RSS dead-queue record");
            }
            return Err(format!("ethtool -X {iface}: {e}"));
        }
        let back = self.io.get_indir(iface);
        let written = match back {
            Ok(RssIndir { table, .. }) => table,
            // Written and unreadable: the record keeps the table asked
            // for, which is what a restore compares against.
            Err(_) => target.clone(),
        };
        let still: Vec<u32> = queues
            .iter()
            .copied()
            .filter(|q| written.contains(q))
            .collect();
        let mut rec = rec;
        rec.written = written;
        // The baseline the repair check compares against, read AFTER the
        // write so no frame in flight before it counts as a leak.
        rec.drop_pkts = read_drops(&queues).unwrap_or_default();
        self.put(Some(rec), iface);
        if let Err(e) = self.persist() {
            tracing::warn!(error = %e, "could not write the RSS dead-queue record");
        }
        if !still.is_empty() {
            // Kept on record (the table may have partly changed) and shown
            // as a leak, which is what it is until a check says otherwise.
            self.leaking.retain(|(i, _)| i != iface);
            self.leaking.push((iface.to_string(), still.clone()));
            return Err(format!(
                "{iface} took the RSS table but reads back rx queue(s) {} still in it",
                queue_list(&still)
            ));
        }
        Ok(queues)
    }

    /// Look at one port's workaround: still ours, still holding, leaking,
    /// or repaired (and then put back).
    pub fn check(&mut self, iface: &str, read_drops: &mut RqDropsReader<'_>) -> Check {
        self.leaking.retain(|(i, _)| i != iface);
        self.unchecked.retain(|(i, _)| i != iface);
        let Some(k) = self.records.iter().position(|r| r.iface == iface) else {
            return Check::None;
        };
        let rec = self.records[k].clone();
        match self.io.get_indir(iface) {
            Ok(now) if now.table == rec.written => {}
            Ok(_) => {
                self.records.remove(k);
                if let Err(e) = self.persist() {
                    tracing::warn!(error = %e, "could not write the RSS dead-queue record");
                }
                return Check::Moved(rec.queues);
            }
            Err(e) => {
                self.unchecked
                    .push((iface.to_string(), format!("RSS table unreadable ({e})")));
                return Check::Holding;
            }
        }
        let counts = match read_drops(&rec.queues) {
            Ok(c) => c,
            Err(e) => {
                self.unchecked.push((
                    iface.to_string(),
                    format!("receive-queue contexts unreadable ({e})"),
                ));
                return Check::Holding;
            }
        };
        let was = |q: u32| rec.drop_pkts.iter().find(|(p, _)| *p == q).map(|(_, n)| *n);
        let leaking: Vec<u32> = rec
            .queues
            .iter()
            .copied()
            .filter(|q| {
                let n = counts.iter().find(|(p, _)| p == q).map(|(_, n)| *n);
                matches!((was(*q), n), (Some(b), Some(n)) if n > b)
            })
            .collect();
        if repaired(&rec, &counts) {
            return match restore_one(self.io.as_ref(), &rec) {
                Restore::Restored => {
                    self.records.remove(k);
                    if let Err(e) = self.persist() {
                        tracing::warn!(error = %e, "could not write the RSS dead-queue record");
                    }
                    Check::Restored(rec.queues)
                }
                Restore::Moved => {
                    self.records.remove(k);
                    if let Err(e) = self.persist() {
                        tracing::warn!(error = %e, "could not write the RSS dead-queue record");
                    }
                    Check::Moved(rec.queues)
                }
                Restore::Failed(e) => Check::RestoreFailed(rec.queues, e),
            };
        }
        // A rise is kept as the new baseline in memory only: a fall below
        // it still means a re-created context, and the file is not
        // rewritten every window a leak lasts. A queue with no baseline
        // (the NIC could not be read right after the write) gets this one,
        // on file, or a re-open could never be recognised.
        let mut first = false;
        for (q, n) in &counts {
            if let Some(slot) = self.records[k].drop_pkts.iter_mut().find(|(p, _)| p == q) {
                slot.1 = slot.1.max(*n);
            } else if rec.queues.contains(q) {
                self.records[k].drop_pkts.push((*q, *n));
                first = true;
            }
        }
        if first {
            if let Err(e) = self.persist() {
                tracing::warn!(error = %e, "could not write the RSS dead-queue record");
            }
        }
        if leaking.is_empty() {
            Check::Holding
        } else {
            self.leaking.push((iface.to_string(), leaking.clone()));
            Check::Leaking(leaking)
        }
    }

    /// Every workaround in force.
    pub fn avoided(&self) -> Vec<Avoided> {
        self.records
            .iter()
            .map(|r| Avoided {
                iface: r.iface.clone(),
                queues: r.queues.clone(),
                since: r.since,
                leaking: self
                    .leaking
                    .iter()
                    .find(|(i, _)| *i == r.iface)
                    .map(|(_, q)| q.clone())
                    .unwrap_or_default(),
                unchecked: self
                    .unchecked
                    .iter()
                    .find(|(i, _)| *i == r.iface)
                    .map(|(_, e)| e.clone()),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetframe_common::ethtool::default_indir;
    use std::cell::RefCell;
    use std::io;
    use std::rc::Rc;

    /// A port's table, and what the fake ioctl is told to do. Shared so a
    /// test can look at it after handing the fake to [`RssAvoid`].
    #[derive(Default)]
    struct Port {
        rings: u32,
        table: Vec<u32>,
        refuse_set: Option<i32>,
        refuse_get: bool,
        /// A driver that takes the write and keeps its old table.
        ignore_set: bool,
        writes: Vec<Option<Vec<u32>>>,
        /// The record file's contents at each write, to prove the record
        /// came first.
        record_at_write: Vec<Option<String>>,
        state_dir: Option<PathBuf>,
    }

    #[derive(Clone)]
    struct Fake(Rc<RefCell<Port>>);

    impl Fake {
        fn new(rings: u32, size: usize) -> Self {
            Fake(Rc::new(RefCell::new(Port {
                rings,
                table: default_indir(size, rings),
                ..Default::default()
            })))
        }
    }

    impl RssIo for Fake {
        fn get_indir(&self, _iface: &str) -> io::Result<RssIndir> {
            let p = self.0.borrow();
            if p.refuse_get {
                return Err(io::Error::from_raw_os_error(libc::ENODEV));
            }
            Ok(RssIndir {
                rings: p.rings,
                table: p.table.clone(),
            })
        }
        fn set_indir(&self, _iface: &str, table: Option<&[u32]>) -> io::Result<()> {
            let mut p = self.0.borrow_mut();
            let rec = p
                .state_dir
                .as_ref()
                .and_then(|d| std::fs::read_to_string(d.join(RECORD_FILE)).ok());
            p.record_at_write.push(rec);
            p.writes.push(table.map(<[u32]>::to_vec));
            if let Some(e) = p.refuse_set {
                return Err(io::Error::from_raw_os_error(e));
            }
            if !p.ignore_set {
                p.table = match table {
                    Some(t) => t.to_vec(),
                    None => default_indir(p.table.len(), p.rings),
                };
            }
            Ok(())
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pf-rss-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Closed whatever the umask: on Linux the record is read only
        // from a directory no other account can write.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }

    /// Write `json` as the record, owner-only like the real writer.
    fn plant(d: &Path, json: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(d.join(RECORD_FILE), json).unwrap();
        std::fs::set_permissions(d.join(RECORD_FILE), std::fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    fn avoid(d: &Path, fake: &Fake) -> RssAvoid {
        fake.0.borrow_mut().state_dir = Some(d.to_path_buf());
        RssAvoid::new(d.to_path_buf(), "boot-a".into(), Box::new(fake.clone())).with_clock(|| 1000)
    }

    /// A NIC drop count per queue that tests move by hand.
    fn drops(
        counts: &RefCell<Vec<(u32, u64)>>,
    ) -> impl FnMut(&[u32]) -> Result<Vec<(u32, u64)>, String> + '_ {
        move |qs: &[u32]| {
            Ok(qs
                .iter()
                .map(|q| {
                    let c = counts.borrow();
                    (*q, c.iter().find(|(p, _)| p == q).map_or(0, |(_, n)| *n))
                })
                .collect())
        }
    }

    #[test]
    fn only_the_dead_queues_entries_move_and_round_robin_over_the_live_ones() {
        let prior = default_indir(12, 6); // 0..5 twice
        let t = avoid_table(&prior, &[1, 4]).unwrap();
        assert_eq!(t, vec![0, 0, 2, 3, 2, 5, 0, 3, 2, 3, 5, 5]);
        for (i, (a, b)) in prior.iter().zip(&t).enumerate() {
            if ![1, 4].contains(a) {
                assert_eq!(a, b, "bucket {i} on a live queue keeps it");
            }
        }
        assert!(!t.contains(&1) && !t.contains(&4));
        // An operator's table that uses only some queues keeps to them.
        assert_eq!(avoid_table(&[3, 7, 3, 7], &[7]).unwrap(), vec![3, 3, 3, 3]);
        let e = avoid_table(&[2, 2], &[2]).unwrap_err();
        assert!(e.contains("no live queue"), "{e}");
    }

    #[test]
    fn the_prior_is_recorded_before_the_table_is_written() {
        let d = dir("order");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500), (13, 700)]);
        assert_eq!(
            a.apply("eth4", &[11, 13], &mut drops(&counts)),
            Ok(vec![11, 13])
        );
        let p = fake.0.borrow();
        let at_write = p.record_at_write[0]
            .as_deref()
            .expect("a record before the write");
        let rec: AvoidFile = serde_json::from_str(at_write).unwrap();
        assert_eq!(rec.boot_id, "boot-a");
        assert_eq!(rec.ports[0].prior, default_indir(64, 18));
        assert!(rec.ports[0].prior_default);
        assert!(!p.table.contains(&11) && !p.table.contains(&13));
        drop(p);
        let file = load(&d).unwrap();
        assert_eq!(file.ports[0].written, fake.0.borrow().table);
        assert_eq!(file.ports[0].drop_pkts, vec![(11, 500), (13, 700)]);
        assert_eq!(file.ports[0].since, 1000);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_refused_write_leaves_no_record_and_no_change() {
        let d = dir("refused");
        let fake = Fake::new(4, 8);
        fake.0.borrow_mut().refuse_set = Some(libc::EOPNOTSUPP);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![]);
        let e = a.apply("eth4", &[2], &mut drops(&counts)).unwrap_err();
        assert!(e.contains("ethtool -X eth4"), "{e}");
        assert!(a.avoided().is_empty());
        assert_eq!(load(&d).unwrap(), AvoidFile::default());
        assert!(!d.join(RECORD_FILE).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_driver_that_keeps_its_old_table_is_a_failure_and_stays_recorded() {
        let d = dir("ignored");
        let fake = Fake::new(4, 8);
        fake.0.borrow_mut().ignore_set = true;
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![]);
        let e = a.apply("eth4", &[2], &mut drops(&counts)).unwrap_err();
        assert!(e.contains("still in it"), "{e}");
        assert_eq!(a.avoided()[0].leaking, vec![2]);
        // The record names the table the port holds, the default, so a
        // restore sees it as ours and changes nothing of substance.
        assert_eq!(load(&d).unwrap().ports[0].written, default_indir(8, 4));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_second_dead_queue_widens_the_workaround_and_keeps_the_first_prior() {
        let d = dir("widen");
        let fake = Fake::new(6, 12);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(1, 10), (4, 20)]);
        a.apply("eth4", &[1], &mut drops(&counts)).unwrap();
        let first = load(&d).unwrap().ports[0].clone();
        assert_eq!(a.apply("eth4", &[4], &mut drops(&counts)), Ok(vec![1, 4]));
        let second = load(&d).unwrap().ports[0].clone();
        assert_eq!(second.prior, first.prior);
        assert!(second.prior_default);
        assert_eq!(second.queues, vec![1, 4]);
        let t = fake.0.borrow().table.clone();
        assert!(!t.contains(&1) && !t.contains(&4));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_reopened_port_gets_its_table_back() {
        let d = dir("repair");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500), (13, 700)]);
        a.apply("eth4", &[11, 13], &mut drops(&counts)).unwrap();
        // Out of RSS: the counts stand still, the workaround holds.
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Holding);
        // One context re-created and not the other is not a re-open.
        *counts.borrow_mut() = vec![(11, 0), (13, 700)];
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Holding);
        // A re-open re-creates both.
        *counts.borrow_mut() = vec![(11, 0), (13, 0)];
        assert_eq!(
            a.check("eth4", &mut drops(&counts)),
            Check::Restored(vec![11, 13])
        );
        // The prior was the default, so the default is put back the way
        // that clears the kernel's user-set mark: a zero-size write.
        assert_eq!(fake.0.borrow().writes.last(), Some(&None));
        assert_eq!(fake.0.borrow().table, default_indir(64, 18));
        assert!(a.avoided().is_empty());
        assert!(!d.join(RECORD_FILE).exists());
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_operators_own_table_is_restored_entry_for_entry() {
        let d = dir("custom");
        let fake = Fake::new(4, 8);
        let custom = vec![0, 0, 1, 1, 2, 2, 3, 3];
        fake.0.borrow_mut().table = custom.clone();
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(2, 9)]);
        a.apply("eth4", &[2], &mut drops(&counts)).unwrap();
        assert!(!load(&d).unwrap().ports[0].prior_default);
        *counts.borrow_mut() = vec![(2, 0)];
        assert_eq!(
            a.check("eth4", &mut drops(&counts)),
            Check::Restored(vec![2])
        );
        assert_eq!(fake.0.borrow().table, custom);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_table_someone_else_changed_is_never_written_over() {
        let d = dir("moved");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        let writes = fake.0.borrow().writes.len();
        // An operator's `ethtool -X eth4 equal 8`.
        fake.0.borrow_mut().table = default_indir(64, 8);
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Moved(vec![11]));
        assert_eq!(fake.0.borrow().writes.len(), writes, "no write");
        assert_eq!(fake.0.borrow().table, default_indir(64, 8));
        assert!(a.avoided().is_empty());
        // An operator's table that already leaves the queue out is not
        // ours to record.
        let e = a.apply("eth4", &[11], &mut drops(&counts)).unwrap_err();
        assert!(e.contains("already names none"), "{e}");
        assert!(a.avoided().is_empty());
        // The same on detach.
        fake.0.borrow_mut().table = default_indir(64, 18);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        drop(a);
        fake.0.borrow_mut().table = default_indir(64, 4);
        let writes = fake.0.borrow().writes.len();
        let mut read = |_: &str, qs: &[u32]| drops(&counts)(qs);
        assert_eq!(restore_recorded(&d, &fake, "boot-a", &mut read), Ok(0));
        assert_eq!(fake.0.borrow().writes.len(), writes);
        assert!(!d.join(RECORD_FILE).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn frames_still_reaching_an_avoided_queue_are_a_leak() {
        let d = dir("leak");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500), (13, 700)]);
        a.apply("eth4", &[11, 13], &mut drops(&counts)).unwrap();
        *counts.borrow_mut() = vec![(11, 530), (13, 700)];
        assert_eq!(
            a.check("eth4", &mut drops(&counts)),
            Check::Leaking(vec![11])
        );
        assert_eq!(a.avoided()[0].leaking, vec![11]);
        // Stops rising: holding again, and the leak is not current.
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Holding);
        assert!(a.avoided()[0].leaking.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unreadable_nic_holds_the_workaround_and_says_why() {
        let d = dir("unread");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        let mut broken =
            |_: &[u32]| -> Result<Vec<(u32, u64)>, String> { Err("no debugfs".into()) };
        assert_eq!(a.check("eth4", &mut broken), Check::Holding);
        let u = a.avoided()[0].unchecked.clone().unwrap();
        assert!(u.contains("no debugfs"), "{u}");
        fake.0.borrow_mut().refuse_get = true;
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Holding);
        assert_eq!(a.avoided().len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_failed_restore_stays_on_record() {
        let d = dir("restore-fail");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        fake.0.borrow_mut().refuse_set = Some(libc::EBUSY);
        // Repaired, and the write back refused: kept, tried next window.
        *counts.borrow_mut() = vec![(11, 0)];
        assert!(matches!(
            a.check("eth4", &mut drops(&counts)),
            Check::RestoreFailed(q, _) if q == vec![11]
        ));
        assert_eq!(a.avoided().len(), 1);
        assert_eq!(load(&d).unwrap().ports.len(), 1);
        fake.0.borrow_mut().refuse_set = None;
        assert_eq!(
            a.check("eth4", &mut drops(&counts)),
            Check::Restored(vec![11])
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_new_daemon_holds_the_last_ones_workaround_and_another_boot_drops_it() {
        let d = dir("daemons");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        drop(a);
        // A restart, `--keep-vpp` or fresh, or a teardown and start:
        // same boot, the record is held and nothing is written.
        let b = RssAvoid::new(d.clone(), "boot-a".into(), Box::new(fake.clone()));
        assert_eq!(b.avoided()[0].queues, vec![11]);
        assert_eq!(b.avoided()[0].since, 1000);
        drop(b);
        // A reboot reset the table and the queues; the record goes, unrestored.
        let writes = fake.0.borrow().writes.len();
        let c = RssAvoid::new(d.clone(), "boot-b".into(), Box::new(fake.clone()));
        assert!(c.avoided().is_empty());
        assert!(!d.join(RECORD_FILE).exists());
        assert_eq!(fake.0.borrow().writes.len(), writes);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unreadable_record_freezes_every_change() {
        let d = dir("frozen");
        std::fs::write(d.join(RECORD_FILE), b"{not json").unwrap();
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![]);
        let e = a.apply("eth4", &[11], &mut drops(&counts)).unwrap_err();
        assert!(e.contains("unreadable"), "{e}");
        assert!(fake.0.borrow().writes.is_empty());
        assert_eq!(std::fs::read(d.join(RECORD_FILE)).unwrap(), b"{not json");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A record that is not one this module could have written is
    /// refused whole: the daemon changes nothing from it, and detach
    /// writes nothing from it.
    #[test]
    fn records_that_are_not_ours_are_refused_whole() {
        let good = r#"{"iface":"eth4","queues":[11],"prior":[0,1],"prior_default":false,"written":[0,0],"drop_pkts":[[11,5]],"since":0}"#;
        let cases = [
            (
                "not an interface",
                good.replace(r#""eth4""#, r#""../eth4""#),
            ),
            (
                "empty queues",
                good.replace(r#""queues":[11]"#, r#""queues":[]"#),
            ),
            (
                "unsorted queues",
                good.replace(r#""queues":[11]"#, r#""queues":[13,11]"#),
            ),
            (
                "short table",
                good.replace(r#""written":[0,0]"#, r#""written":[0]"#),
            ),
            (
                "foreign baseline",
                good.replace(r#"[[11,5]]"#, r#"[[12,5]]"#),
            ),
            ("twice", format!("{good},{good}")),
        ];
        for (what, port) in cases {
            let d = dir("forged");
            plant(&d, &format!(r#"{{"boot_id":"boot-a","ports":[{port}]}}"#));
            assert!(load(&d).is_err(), "{what}");
            let fake = Fake::new(2, 2);
            fake.0.borrow_mut().table = vec![0, 0];
            let mut a = avoid(&d, &fake);
            assert!(a.avoided().is_empty(), "{what}");
            let counts = RefCell::new(vec![(11, 0)]);
            assert!(
                a.apply("eth4", &[1], &mut drops(&counts)).is_err(),
                "{what}"
            );
            let mut read = |_: &str, qs: &[u32]| drops(&counts)(qs);
            assert!(
                restore_recorded(&d, &fake, "boot-a", &mut read).is_err(),
                "{what}"
            );
            assert!(fake.0.borrow().writes.is_empty(), "{what}");
            std::fs::remove_dir_all(&d).unwrap();
        }
        // The well-formed one loads.
        let d = dir("forged-ok");
        plant(&d, &format!(r#"{{"boot_id":"boot-a","ports":[{good}]}}"#));
        assert_eq!(load(&d).unwrap().ports.len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A prior that does not fit the port as it is now (another length,
    /// or a queue the port no longer has) is never written.
    #[test]
    fn a_prior_that_does_not_fit_the_port_is_never_written() {
        let d = dir("fit");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        let writes = fake.0.borrow().writes.len();
        fake.0.borrow_mut().rings = 8;
        *counts.borrow_mut() = vec![(11, 0)];
        assert_eq!(a.check("eth4", &mut drops(&counts)), Check::Moved(vec![11]));
        assert_eq!(fake.0.borrow().writes.len(), writes);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// On Linux the record is read only if no other account could have
    /// written it: one others can write is refused, and nothing is
    /// written from it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_record_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("foreign");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        drop(a);
        let writes = fake.0.borrow().writes.len();
        std::fs::set_permissions(d.join(RECORD_FILE), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        let mut read = |_: &str, qs: &[u32]| drops(&counts)(qs);
        let e = restore_recorded(&d, &fake, "boot-a", &mut read).unwrap_err();
        assert!(e.contains("writable by group or others"), "{e}");
        let b = avoid(&d, &fake);
        assert!(b.avoided().is_empty());
        assert_eq!(fake.0.borrow().writes.len(), writes);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn detach_restores_from_the_record_alone() {
        let d = dir("detach");
        let fake = Fake::new(18, 64);
        let mut a = avoid(&d, &fake);
        let counts = RefCell::new(vec![(11, 500)]);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        drop(a);
        // Detach asks the NIC whether the port was repaired (only to say
        // so), and restores either way.
        let asked = RefCell::new(Vec::new());
        let mut read = |iface: &str, qs: &[u32]| {
            asked.borrow_mut().push((iface.to_string(), qs.to_vec()));
            drops(&counts)(qs)
        };
        assert_eq!(restore_recorded(&d, &fake, "boot-a", &mut read), Ok(1));
        assert_eq!(*asked.borrow(), vec![("eth4".to_string(), vec![11])]);
        assert_eq!(fake.0.borrow().table, default_indir(64, 18));
        assert!(!d.join(RECORD_FILE).exists());
        assert_eq!(restore_recorded(&d, &fake, "boot-a", &mut read), Ok(0));
        // A failed write stays, and the error says how to do it by hand.
        let mut a = avoid(&d, &fake);
        a.apply("eth4", &[11], &mut drops(&counts)).unwrap();
        drop(a);
        fake.0.borrow_mut().refuse_set = Some(libc::EBUSY);
        let e = restore_recorded(&d, &fake, "boot-a", &mut read).unwrap_err();
        assert!(e.contains("ethtool -X eth4 default"), "{e}");
        assert_eq!(load(&d).unwrap().ports.len(), 1);
        // Another boot's record: dropped, nothing written, NIC not asked.
        fake.0.borrow_mut().refuse_set = None;
        let writes = fake.0.borrow().writes.len();
        asked.borrow_mut().clear();
        assert_eq!(restore_recorded(&d, &fake, "boot-b", &mut read), Ok(0));
        assert_eq!(fake.0.borrow().writes.len(), writes);
        assert!(asked.borrow().is_empty());
        assert!(!d.join(RECORD_FILE).exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Repaired means every avoided queue's count fell below its record;
    /// one fallen, a missing baseline or an unread queue is not.
    #[test]
    fn repaired_needs_every_queue_reset() {
        let rec = AvoidRecord {
            iface: "eth4".into(),
            queues: vec![11, 13],
            prior: vec![],
            prior_default: true,
            written: vec![],
            drop_pkts: vec![(11, 500), (13, 700)],
            since: 0,
        };
        assert!(repaired(&rec, &[(11, 0), (13, 3)]));
        assert!(!repaired(&rec, &[(11, 0), (13, 700)]));
        assert!(!repaired(&rec, &[(11, 0)]));
        assert!(!repaired(&rec, &[(11, 600), (13, 900)]));
        let no_base = AvoidRecord {
            drop_pkts: vec![(11, 500)],
            ..rec
        };
        assert!(!repaired(&no_base, &[(11, 0), (13, 0)]));
    }

    #[test]
    fn the_by_hand_restore_names_the_same_share_per_queue() {
        let rec = AvoidRecord {
            iface: "eth4".into(),
            queues: vec![2],
            prior: vec![0, 0, 1, 2, 3, 3],
            prior_default: false,
            written: vec![],
            drop_pkts: vec![],
            since: 0,
        };
        assert_eq!(restore_command(&rec), "ethtool -X eth4 weight 2 1 1 2");
        let rec = AvoidRecord {
            prior_default: true,
            ..rec
        };
        assert_eq!(restore_command(&rec), "ethtool -X eth4 default");
    }
}
