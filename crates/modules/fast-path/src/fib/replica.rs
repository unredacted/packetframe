//! Route-ledger replication to an HA standby (`route-ledger-replica`).
//!
//! **Why.** A standby gateway runs PacketFrame all the time but has no
//! route source while it is passive. When it takes over, its route source
//! connects and the whole table loads cold from the transits, which on a
//! full table is many minutes. The route ledger already solves this for a
//! restarted box, but a standby that has been running for days has no
//! fresh ledger, and a ledger is read only at a start. So the running
//! primary sends the standby a ledger now and then, and the standby seeds
//! from the newest one when its route source first connects, exactly as a
//! start seeds from its own ledger. See `docs/runbooks/packetframe-fib.md`,
//! "Replicating the ledger to a standby".
//!
//! **Primary (`push`).** Every `every` seconds a thread asks the programmer
//! for the same record a clean stop writes ([`super::route_ledger`]), off
//! the datapath and off the route source's session, and pushes it to the
//! standby. A clean stop pushes the ledger it wrote once more.
//!
//! **Standby (`listen`).** One thread accepts pushes from the configured
//! address only, one at a time. A push is kept only when it is
//! authenticated, whole, and passes every check a start makes of its own
//! ledger (route source, mode, peer id, age, clock), and then it replaces
//! the previous one atomically in `dir`. The route source's first connect
//! to an empty mirror reads it back with the ledger's own provenance
//! checks, judges it again (it has aged since), and seeds from it.
//!
//! **Wire format.** TCP, one push per connection:
//!
//! 1. standby → primary: [`HELLO`], then a 32-byte random nonce (or
//!    [`REFUSE`] and a reason, when it cannot take a push at all);
//! 2. primary → standby: [`PUSH`], the sender's clock (u64 LE seconds),
//!    the record's length (u64 LE), the record, then
//!    HMAC-SHA256(key, [`DOMAIN`] ‖ nonce ‖ everything after the nonce);
//! 3. standby → primary: one byte (0 kept, 1 rejected), a u16 LE length
//!    and the reason, so the primary's status says why.
//!
//! The nonce makes a captured push useless on any other connection, and
//! the MAC covers the length and the clock as well as the record. The key
//! is a file both boxes hold, root's alone. The record itself is not
//! secret (it is the routing table), so the channel is not encrypted.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

use super::route_ledger::{
    human_secs, read_and_judge, LedgerCounts, OwnedExpectations, Refusal, RouteLedger, CLOCK_SLACK,
    MAX_LEDGER_BYTES,
};
use packetframe_common::module::{HealthState, SubsystemHealth};

type HmacSha256 = Hmac<Sha256>;

/// The kept replica's file name in the listener's `dir`.
pub const REPLICA_FILE_NAME: &str = "fast-path-route-ledger.replica.bin";

/// Subsystem name on the health surface. Append-safe, rename-unsafe.
pub const SUBSYS_ROUTE_LEDGER_REPLICA: &str = "route-ledger-replica";

/// The standby's greeting, ahead of its nonce. The trailing digit is the
/// protocol version.
pub const HELLO: &[u8; 8] = b"PFRPLHI1";
/// The standby's greeting when it cannot take any push (its key is
/// unreadable), ahead of a u16 LE length and the reason.
pub const REFUSE: &[u8; 8] = b"PFRPLNO1";
/// The push header's magic.
pub const PUSH: &[u8; 8] = b"PFRPLPS1";
/// What the MAC is for, so a key shared with anything else can never be
/// made to vouch for a push.
pub const DOMAIN: &[u8] = b"packetframe route-ledger replica v1";

const NONCE_LEN: usize = 32;
const TAG_LEN: usize = 32;
/// Fewer than 32 bytes of key is refused: HMAC-SHA256's strength is
/// capped by the key's.
pub const KEY_MIN_BYTES: usize = 32;
/// A key file larger than this is not a key.
const KEY_MAX_BYTES: u64 = 4096;
const REASON_MAX: usize = 512;

/// The largest push a standby will take, from the length in the header,
/// before a byte of the record is read: 256 MiB, or the largest ledger a
/// FIB at capacity encodes to if that is less. A full table is ~19 MB.
/// The record is read before the MAC can be checked, so this is what an
/// unauthenticated peer at the permitted address can make the standby
/// buffer, once per connection, one connection at a time.
pub const REPLICA_MAX_BYTES: u64 = if MAX_LEDGER_BYTES < 256 << 20 {
    MAX_LEDGER_BYTES
} else {
    256 << 20
};

/// Connecting to the standby.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Any one read or write on either side.
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// One whole push, on either side: a full table is ~19 MB, a fraction of
/// a second on an HA link. A peer that trickles is cut off here.
pub const TRANSFER_BUDGET: Duration = Duration::from_secs(120);
/// After a connection the standby did not keep anything from, before it
/// accepts the next: a peer cannot make it hash and judge records back to
/// back.
const REJECT_BACKOFF: Duration = Duration::from_secs(2);
/// How long a push waits for the programmer's snapshot. A snapshot waits
/// behind a walk under way (a GC, a `Resync`), so it can be late; past
/// this the push is skipped and the next interval tries again.
pub const SNAPSHOT_BUDGET: Duration = Duration::from_secs(30);
/// The push a clean stop makes of the ledger it wrote, on top of the
/// ledger's own budget.
pub const FINAL_PUSH_BUDGET: Duration = Duration::from_secs(5);
/// The first push after a start, rather than a whole interval later.
const FIRST_PUSH_AFTER: Duration = Duration::from_secs(60);

// --- Key --------------------------------------------------------------------

/// The shared secret, trimmed of surrounding whitespace.
#[derive(Clone)]
pub struct Key(Vec<u8>);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key({} bytes)", self.0.len())
    }
}

impl Key {
    /// For tests and for callers that already hold the bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let trimmed = bytes.trim_ascii();
        if trimmed.len() < KEY_MIN_BYTES {
            return Err(format!(
                "the key is {} bytes; at least {KEY_MIN_BYTES} are needed (e.g. `openssl rand \
                 -hex 32`)",
                trimmed.len()
            ));
        }
        Ok(Self(trimmed.to_vec()))
    }

    /// Read the key file. Re-read at every push and every connection, so
    /// a rotated key takes effect without a restart. On Linux the file
    /// must be a regular file owned by this daemon's uid, readable and
    /// writable by nobody else, in a directory no other account can write
    /// (the route ledger's provenance rule): whoever can read it can push
    /// routes this root daemon installs.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_key_file(path)?;
        Self::from_bytes(&bytes).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn mac(&self) -> HmacSha256 {
        let mut m = HmacSha256::new_from_slice(&self.0).expect("HMAC takes a key of any length");
        m.update(DOMAIN);
        m
    }
}

#[cfg(target_os = "linux")]
fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    use packetframe_common::statefile::read_owned_no_follow;
    use std::os::unix::fs::MetadataExt;
    let shown = path.display();
    let bytes = match read_owned_no_follow(path, KEY_MAX_BYTES) {
        Ok(Some(b)) => b,
        Ok(None) => return Err(format!("{shown}: no such file")),
        Err(e) => return Err(format!("{shown}: {e}")),
    };
    // `read_owned_no_follow` refused a symlink and anything others can
    // write; a key must also be closed to reading.
    let mode = std::fs::symlink_metadata(path)
        .map_err(|e| format!("{shown}: {e}"))?
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{shown} is open to group or others (mode {:04o}); `chmod 600` it",
            mode & 0o7777
        ));
    }
    Ok(bytes)
}

/// The dev-laptop build: nothing privileged runs here.
#[cfg(not(target_os = "linux"))]
fn read_key_file(path: &Path) -> Result<Vec<u8>, String> {
    let len = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if len > KEY_MAX_BYTES {
        return Err(format!("{}: {len} bytes is not a key", path.display()));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn random_nonce() -> std::io::Result<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut n)?;
    Ok(n)
}

// --- Wire --------------------------------------------------------------------

/// Why a push did not complete, from the side that saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The connection failed or stalled; nothing more can be said over it.
    Io(String),
    /// The other side spoke something else.
    Protocol(String),
    /// The record's length is over [`REPLICA_MAX_BYTES`].
    TooLarge { len: u64, max: u64 },
    /// The MAC did not verify: another key, or bytes changed on the way.
    Auth,
    /// The whole push took longer than [`TRANSFER_BUDGET`].
    Deadline,
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WireError::Io(e) => write!(f, "connection: {e}"),
            WireError::Protocol(e) => write!(f, "protocol: {e}"),
            WireError::TooLarge { len, max } => {
                write!(f, "the record is {len} bytes, past the {max}-byte bound")
            }
            WireError::Auth => write!(
                f,
                "authentication failed: the push's MAC does not verify under this key (the two \
                 boxes hold different keys, or the bytes changed on the way)"
            ),
            WireError::Deadline => write!(
                f,
                "the push did not finish within {} s",
                TRANSFER_BUDGET.as_secs()
            ),
        }
    }
}

impl WireError {
    /// Stable code for the status row and the event's `reason`.
    pub fn code(&self) -> &'static str {
        match self {
            WireError::Io(_) => "connection",
            WireError::Protocol(_) => "protocol",
            WireError::TooLarge { .. } => "too-large",
            WireError::Auth => "auth",
            WireError::Deadline => "deadline",
        }
    }
}

fn io(e: std::io::Error) -> WireError {
    WireError::Io(e.to_string())
}

const CHUNK: usize = 64 << 10;

/// A push as the standby received it, MAC verified.
#[derive(Debug)]
pub struct Received {
    pub sender_now_unix: u64,
    pub record: Vec<u8>,
}

/// The standby's half up to the verdict: greet, read the push, verify it.
/// The caller judges the record and answers with [`send_verdict`].
pub fn receive_over<S: Read + Write>(
    s: &mut S,
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    max: u64,
    deadline: Instant,
) -> Result<Received, WireError> {
    let mut hello = Vec::with_capacity(HELLO.len() + NONCE_LEN);
    hello.extend_from_slice(HELLO);
    hello.extend_from_slice(nonce);
    s.write_all(&hello).map_err(io)?;
    s.flush().map_err(io)?;
    let mut header = [0u8; 8 + 8 + 8];
    s.read_exact(&mut header).map_err(io)?;
    if &header[..8] != PUSH {
        return Err(WireError::Protocol(
            "not a route-ledger replica push".into(),
        ));
    }
    let sender_now_unix = u64::from_le_bytes(header[8..16].try_into().expect("8 bytes"));
    let len = u64::from_le_bytes(header[16..24].try_into().expect("8 bytes"));
    if len > max {
        return Err(WireError::TooLarge { len, max });
    }
    let mut mac = key.mac();
    mac.update(nonce);
    mac.update(&header);
    let mut record = Vec::with_capacity(len.min(CHUNK as u64 * 16) as usize);
    let mut left = len as usize;
    let mut buf = vec![0u8; CHUNK];
    while left > 0 {
        if Instant::now() >= deadline {
            return Err(WireError::Deadline);
        }
        let want = left.min(CHUNK);
        s.read_exact(&mut buf[..want]).map_err(io)?;
        mac.update(&buf[..want]);
        record.extend_from_slice(&buf[..want]);
        left -= want;
    }
    let mut tag = [0u8; TAG_LEN];
    s.read_exact(&mut tag).map_err(io)?;
    // Constant-time.
    mac.verify_slice(&tag).map_err(|_| WireError::Auth)?;
    Ok(Received {
        sender_now_unix,
        record,
    })
}

/// The standby's greeting when it cannot take a push at all.
pub fn refuse_over<S: Write>(s: &mut S, reason: &str) -> Result<(), WireError> {
    let reason = &reason.as_bytes()[..reason.len().min(REASON_MAX)];
    let mut out = Vec::with_capacity(REFUSE.len() + 2 + reason.len());
    out.extend_from_slice(REFUSE);
    out.extend_from_slice(&(reason.len() as u16).to_le_bytes());
    out.extend_from_slice(reason);
    s.write_all(&out).map_err(io)?;
    s.flush().map_err(io)
}

fn read_reason<S: Read>(s: &mut S) -> Result<String, WireError> {
    let mut n = [0u8; 2];
    s.read_exact(&mut n).map_err(io)?;
    let n = u16::from_le_bytes(n) as usize;
    if n > REASON_MAX {
        return Err(WireError::Protocol(format!("a {n}-byte reason")));
    }
    let mut reason = vec![0u8; n];
    s.read_exact(&mut reason).map_err(io)?;
    Ok(String::from_utf8_lossy(&reason).into_owned())
}

/// The standby's answer: kept, or why not.
pub fn send_verdict<S: Write>(s: &mut S, verdict: Result<(), &str>) -> Result<(), WireError> {
    let (code, reason) = match verdict {
        Ok(()) => (0u8, ""),
        Err(r) => (1u8, r),
    };
    let mut reason = reason.as_bytes();
    if reason.len() > REASON_MAX {
        reason = &reason[..REASON_MAX];
    }
    let mut out = Vec::with_capacity(3 + reason.len());
    out.push(code);
    out.extend_from_slice(&(reason.len() as u16).to_le_bytes());
    out.extend_from_slice(reason);
    s.write_all(&out).map_err(io)?;
    s.flush().map_err(io)
}

/// What the standby answered a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOutcome {
    Kept,
    /// It received the push and did not keep it; its reason.
    Rejected(String),
}

/// The primary's half: read the greeting, send the push, read the verdict.
pub fn push_over<S: Read + Write>(
    s: &mut S,
    key: &Key,
    record: &[u8],
    sender_now_unix: u64,
    deadline: Instant,
) -> Result<PushOutcome, WireError> {
    let mut magic = [0u8; 8];
    s.read_exact(&mut magic).map_err(io)?;
    if &magic == REFUSE {
        return Ok(PushOutcome::Rejected(read_reason(s)?));
    }
    if &magic != HELLO {
        return Err(WireError::Protocol(
            "the standby did not greet as a route-ledger replica listener (another service on \
             that port, or another protocol version)"
                .into(),
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    s.read_exact(&mut nonce).map_err(io)?;
    let mut header = Vec::with_capacity(24);
    header.extend_from_slice(PUSH);
    header.extend_from_slice(&sender_now_unix.to_le_bytes());
    header.extend_from_slice(&(record.len() as u64).to_le_bytes());
    let mut mac = key.mac();
    mac.update(&nonce);
    mac.update(&header);
    mac.update(record);
    let tag = mac.finalize().into_bytes();
    s.write_all(&header).map_err(io)?;
    for chunk in record.chunks(CHUNK) {
        if Instant::now() >= deadline {
            return Err(WireError::Deadline);
        }
        s.write_all(chunk).map_err(io)?;
    }
    s.write_all(&tag).map_err(io)?;
    s.flush().map_err(io)?;
    let mut code = [0u8; 1];
    s.read_exact(&mut code).map_err(io)?;
    let reason = read_reason(s)?;
    match code[0] {
        0 => Ok(PushOutcome::Kept),
        1 => Ok(PushOutcome::Rejected(reason)),
        other => Err(WireError::Protocol(format!("verdict byte {other}"))),
    }
}

/// Push `record` to the standby at `to`.
pub fn push(
    to: SocketAddr,
    key: &Key,
    record: &[u8],
    sender_now_unix: u64,
    budget: Duration,
) -> Result<PushOutcome, WireError> {
    let started = Instant::now();
    let mut s = TcpStream::connect_timeout(&to, CONNECT_TIMEOUT.min(budget)).map_err(io)?;
    let timeout = IO_TIMEOUT.min(budget);
    s.set_read_timeout(Some(timeout)).map_err(io)?;
    s.set_write_timeout(Some(timeout)).map_err(io)?;
    let _ = s.set_nodelay(true);
    push_over(&mut s, key, record, sender_now_unix, started + budget)
}

// --- What the standby keeps -------------------------------------------------

/// Why the standby did not keep a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// The key file could not be read.
    Key(String),
    Wire(WireError),
    /// The sender's clock and this one's differ by more than
    /// [`CLOCK_SLACK`], so the record's age cannot be read here.
    ClockSkew {
        skew_secs: i64,
    },
    /// A seed check refused it.
    Seed(Refusal),
    /// It passed, and could not be written.
    Write(String),
}

impl Rejection {
    pub fn code(&self) -> &'static str {
        match self {
            Rejection::Key(_) => "key",
            Rejection::Wire(w) => w.code(),
            Rejection::ClockSkew { .. } => "clock-skew",
            Rejection::Seed(r) => r.code(),
            Rejection::Write(_) => "write",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Rejection::Key(e) => format!("the replica key cannot be read: {e}"),
            Rejection::Wire(w) => w.to_string(),
            Rejection::ClockSkew { skew_secs } => format!(
                "the two boxes' clocks differ by {} (more than {} s), so the record's age \
                 cannot be judged here; fix NTP on both",
                human_secs(skew_secs.unsigned_abs()),
                CLOCK_SLACK.as_secs()
            ),
            Rejection::Seed(r) => refusal_brief(r),
            Rejection::Write(e) => format!("it could not be written: {e}"),
        }
    }
}

/// [`Refusal::brief`] for a replica: it is never removed by a refusal, and
/// a missing one is "none received".
pub fn refusal_brief(r: &Refusal) -> String {
    match r {
        Refusal::Missing => "no replica received yet".into(),
        Refusal::Unreadable(e) => format!("unreadable ({e})"),
        Refusal::Untrusted(why) => format!("untrusted ({why})"),
        Refusal::TooLarge { len, max } => format!("too large ({len} bytes, max {max})"),
        other => other.brief(),
    }
}

/// What the standby holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldReplica {
    pub received_at_unix: u64,
    pub written_at_unix: u64,
    pub confirmed_at_unix: u64,
    pub counts: LedgerCounts,
    pub attested: bool,
    pub writer_version: String,
    /// The sender's clock minus this one's at the push, in seconds.
    pub skew_secs: i64,
}

/// Judge a verified push and, if it passes, put it in place of the
/// previous one: written to a temp file, fsynced and renamed into
/// `path`, so a reader sees the old replica or the new one, never part of
/// either. A rejected push leaves the previous replica as it was.
pub fn keep(
    path: &Path,
    received: Received,
    exp: &OwnedExpectations,
    now_unix: u64,
) -> Result<HeldReplica, Rejection> {
    let skew_secs = received.sender_now_unix as i64 - now_unix as i64;
    if skew_secs.unsigned_abs() > CLOCK_SLACK.as_secs() {
        return Err(Rejection::ClockSkew { skew_secs });
    }
    let ledger = super::route_ledger::judge(received.record.clone(), &exp.at(now_unix))
        .map_err(Rejection::Seed)?;
    super::route_ledger::write_file(path, &received.record).map_err(Rejection::Write)?;
    Ok(HeldReplica {
        received_at_unix: now_unix,
        written_at_unix: ledger.meta.written_at_unix,
        confirmed_at_unix: ledger.meta.confirmed_at_unix,
        counts: ledger.counts,
        attested: ledger.attested,
        writer_version: ledger.meta.writer_version.clone(),
        skew_secs,
    })
}

// --- Status -------------------------------------------------------------------

pub type SharedReplicaStatus = Arc<Mutex<ReplicaStatus>>;

/// What a replica is judged against, shared by the listener and the
/// adoption: a reload that changes `route-ledger max-age` reaches both
/// ([`set_expectations`]).
pub type SharedExpectations = Arc<Mutex<OwnedExpectations>>;

pub fn shared_expectations(exp: OwnedExpectations) -> SharedExpectations {
    Arc::new(Mutex::new(exp))
}

fn current(exp: &SharedExpectations) -> OwnedExpectations {
    exp.lock().expect("replica expectations lock").clone()
}

/// A reload's expectations: every push and the adoption from now on are
/// judged against them, and the listener's row reports the new `max-age`.
pub fn set_expectations(
    exp: &SharedExpectations,
    status: &SharedReplicaStatus,
    new: OwnedExpectations,
) {
    let max_age = new.spec.max_age_secs;
    *exp.lock().expect("replica expectations lock") = new;
    if let Some(l) = status.lock().expect("replica status lock").listen.as_mut() {
        l.max_age_secs = max_age;
    }
}

pub fn shared_status() -> SharedReplicaStatus {
    Arc::new(Mutex::new(ReplicaStatus::default()))
}

#[derive(Debug, Clone, Default)]
pub struct ReplicaStatus {
    pub push: Option<PushStatus>,
    pub listen: Option<ListenStatus>,
    pub adoption: Option<Adoption>,
}

#[derive(Debug, Clone)]
pub struct PushStatus {
    pub to: SocketAddr,
    pub every_secs: u64,
    pub last_kept: Option<Pushed>,
    /// The latest attempt's failure, while the latest attempt failed.
    pub failing: Option<(u64, String)>,
    /// The latest attempt found nothing this box should push, and why:
    /// no route-source routes (the passive box), or routes its route
    /// source has not re-confirmed since its session went down. Not a
    /// failure.
    pub idle: Option<&'static str>,
    pub kept_total: u64,
    pub failed_total: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pushed {
    pub at_unix: u64,
    pub confirmed_at_unix: u64,
    pub counts: LedgerCounts,
    pub attested: bool,
    pub bytes: usize,
    pub snapshot_ms: u64,
    pub transfer_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ListenStatus {
    pub on: SocketAddr,
    pub from: IpAddr,
    /// `Err` while the socket cannot be bound.
    pub bound: Result<(), String>,
    pub held: Option<HeldReplica>,
    /// The latest push's rejection, while the latest push was rejected:
    /// when, its code, why.
    pub rejecting: Option<(u64, &'static str, String)>,
    /// The replica an earlier process kept, refused when this one
    /// started (code, why), until a push replaces it.
    pub refused_at_start: Option<(&'static str, String)>,
    pub kept_total: u64,
    pub rejected_total: u64,
    /// The `route-ledger max-age` a held replica is judged against.
    pub max_age_secs: u64,
}

/// What the route source's first connect did with the replica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Adoption {
    Adopted {
        at_unix: u64,
        written_at_unix: u64,
        confirmed_at_unix: u64,
        counts: LedgerCounts,
        attested: bool,
    },
    NotAdopted {
        at_unix: u64,
        code: &'static str,
        detail: String,
    },
}

impl ReplicaStatus {
    /// The `route-ledger-replica` row: one short line per configured role,
    /// facts or what is wrong. Degraded while pushes fail, while the
    /// listener cannot bind, and, on a box still waiting to decide (a
    /// standby: no table of its own to push, its route source not yet
    /// connected), while the latest push was rejected or the replica held
    /// is too old to adopt: in each the standby would load cold at a
    /// failover. A box serving its own table, or past its one adoption,
    /// has no use for the replica, so its age is reported, not alarmed.
    pub fn subsystem_health(&self, now_unix: u64) -> SubsystemHealth {
        use crate::health_text::age;
        let ago = |t: u64| age(now_unix.saturating_sub(t));
        let mut parts = Vec::new();
        let mut degraded = false;
        let serving = self
            .push
            .as_ref()
            .is_some_and(|p| p.idle.is_none() && p.kept_total + p.failed_total > 0);
        let waiting = !serving && self.adoption.is_none();
        if let Some(p) = &self.push {
            let mut m = format!("push to {}", p.to);
            match (&p.failing, &p.last_kept) {
                _ if p.idle.is_some() => m.push_str(&format!(
                    ": nothing to push ({})",
                    p.idle.unwrap_or_default()
                )),
                (Some((at, why)), last) => {
                    degraded = true;
                    m.push_str(&format!(": failing ({} ago): {why}", ago(*at)));
                    if let Some(k) = last {
                        m.push_str(&format!("; last kept {} ago", ago(k.at_unix)));
                    }
                }
                (None, Some(k)) => m.push_str(&format!(
                    ": kept {} ago, {} IPv4 + {} IPv6{}",
                    ago(k.at_unix),
                    k.counts.v4.prefixes,
                    k.counts.v6.prefixes,
                    if k.attested {
                        ", attested"
                    } else {
                        ", unattested"
                    }
                )),
                (None, None) => m.push_str(&format!(": none yet (every {})", age(p.every_secs))),
            }
            parts.push(m);
        }
        if let Some(l) = &self.listen {
            let mut m = format!("listen on {} from {}", l.on, l.from);
            if let Err(e) = &l.bound {
                degraded = true;
                m.push_str(&format!(": cannot listen: {e}"));
            } else {
                match &l.held {
                    Some(h) => {
                        let oldest = h.confirmed_at_unix.min(h.written_at_unix);
                        let old = now_unix.saturating_sub(oldest);
                        if old > l.max_age_secs && waiting {
                            degraded = true;
                        }
                        m.push_str(&format!(
                            ": holding {} IPv4 + {} IPv6, {} old{}{}",
                            h.counts.v4.prefixes,
                            h.counts.v6.prefixes,
                            age(old),
                            if h.attested {
                                ", attested"
                            } else {
                                ", unattested"
                            },
                            if old <= l.max_age_secs {
                                ""
                            } else if waiting {
                                ", past max-age: would load cold"
                            } else {
                                ", past max-age"
                            }
                        ));
                    }
                    None => match &l.refused_at_start {
                        Some((_, why)) => {
                            degraded |= waiting;
                            m.push_str(&format!(": the replica kept before this start: {why}"));
                        }
                        None => m.push_str(": no replica yet"),
                    },
                }
                if let Some((at, _, why)) = &l.rejecting {
                    degraded |= waiting;
                    m.push_str(&format!("; last push rejected ({} ago): {why}", ago(*at)));
                }
            }
            parts.push(m);
        }
        match &self.adoption {
            Some(Adoption::Adopted { at_unix, .. }) => parts.push(format!(
                "adopted at the route source's first connect, {} ago",
                ago(*at_unix)
            )),
            Some(Adoption::NotAdopted { detail, .. }) => {
                parts.push(format!("not adopted: {detail}"))
            }
            None => {}
        }
        SubsystemHealth {
            name: SUBSYS_ROUTE_LEDGER_REPLICA.to_string(),
            state: if degraded {
                HealthState::Degraded
            } else {
                HealthState::Healthy
            },
            message: Some(parts.join("; ")),
            last_success_age_seconds: None,
        }
    }

    /// Textfile gauges.
    pub fn render_metrics(&self, now_unix: u64, out: &mut String) {
        use std::fmt::Write as _;
        if let Some(p) = &self.push {
            let _ = writeln!(
                out,
                "# HELP packetframe_fib_route_ledger_replica_pushes_total Replica pushes to the \
                 standby, by outcome"
            );
            let _ = writeln!(
                out,
                "# TYPE packetframe_fib_route_ledger_replica_pushes_total counter"
            );
            for (outcome, n) in [("kept", p.kept_total), ("failed", p.failed_total)] {
                let _ = writeln!(
                    out,
                    "packetframe_fib_route_ledger_replica_pushes_total{{module=\"fast-path\",\
                     outcome=\"{outcome}\"}} {n}"
                );
            }
            if let Some(k) = &p.last_kept {
                let _ = writeln!(
                    out,
                    "# HELP packetframe_fib_route_ledger_replica_last_push_age_seconds Since the \
                     standby last kept a push"
                );
                let _ = writeln!(
                    out,
                    "# TYPE packetframe_fib_route_ledger_replica_last_push_age_seconds gauge"
                );
                let _ = writeln!(
                    out,
                    "packetframe_fib_route_ledger_replica_last_push_age_seconds{{module=\"fast-path\"}} {}",
                    now_unix.saturating_sub(k.at_unix)
                );
            }
        }
        if let Some(l) = &self.listen {
            let _ = writeln!(
                out,
                "# HELP packetframe_fib_route_ledger_replica_received_total Pushes received from \
                 the primary, by outcome"
            );
            let _ = writeln!(
                out,
                "# TYPE packetframe_fib_route_ledger_replica_received_total counter"
            );
            for (outcome, n) in [("kept", l.kept_total), ("rejected", l.rejected_total)] {
                let _ = writeln!(
                    out,
                    "packetframe_fib_route_ledger_replica_received_total{{module=\"fast-path\",\
                     outcome=\"{outcome}\"}} {n}"
                );
            }
            if let Some(h) = &l.held {
                let _ = writeln!(
                    out,
                    "# HELP packetframe_fib_route_ledger_replica_age_seconds Since the held \
                     replica's oldest routes were confirmed; adopted only under route-ledger \
                     max-age"
                );
                let _ = writeln!(
                    out,
                    "# TYPE packetframe_fib_route_ledger_replica_age_seconds gauge"
                );
                let _ = writeln!(
                    out,
                    "packetframe_fib_route_ledger_replica_age_seconds{{module=\"fast-path\"}} {}",
                    now_unix.saturating_sub(h.confirmed_at_unix.min(h.written_at_unix))
                );
            }
        }
        if let Some(a) = &self.adoption {
            let _ = writeln!(
                out,
                "# HELP packetframe_fib_route_ledger_replica_adopted 1 if the route source's \
                 first connect seeded from the replica, 0 if not"
            );
            let _ = writeln!(
                out,
                "# TYPE packetframe_fib_route_ledger_replica_adopted gauge"
            );
            let _ = writeln!(
                out,
                "packetframe_fib_route_ledger_replica_adopted{{module=\"fast-path\"}} {}",
                u8::from(matches!(a, Adoption::Adopted { .. }))
            );
        }
    }
}

// --- Standby: the listener ---------------------------------------------------

/// What the listener needs.
#[derive(Debug, Clone)]
pub struct ListenConfig {
    pub on: SocketAddr,
    pub from: IpAddr,
    pub key: PathBuf,
    pub dir: PathBuf,
    pub exp: SharedExpectations,
}

impl ListenConfig {
    pub fn path(&self) -> PathBuf {
        self.dir.join(REPLICA_FILE_NAME)
    }
}

/// A running thread with a stop flag; stopped and joined on drop.
pub struct Worker {
    stop: Arc<AtomicBool>,
    wake: Option<std::sync::mpsc::Sender<()>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

/// How long a stop waits for a worker to notice. A worker mid-transfer
/// can take up to [`TRANSFER_BUDGET`] to; it is left to finish on its own
/// (its I/O is bounded by its timeouts) rather than hold a daemon's stop.
const WORKER_STOP_WAIT: Duration = Duration::from_secs(1);

impl Worker {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.wake.take();
        if let Some(h) = self.handle.take() {
            let until = Instant::now() + WORKER_STOP_WAIT;
            while !h.is_finished() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            if h.is_finished() {
                let _ = h.join();
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}

/// How often the listener looks for a stop between connections.
const ACCEPT_POLL: Duration = Duration::from_millis(200);

/// The two addresses name one peer: the same address, or an IPv4 address
/// and its IPv4-mapped IPv6 form (a dual-stack socket reports the latter).
fn same_peer(got: IpAddr, want: IpAddr) -> bool {
    let canon = |a: IpAddr| match a {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(a, IpAddr::V4),
        v4 => v4,
    };
    canon(got) == canon(want)
}

/// Bind and start the standby's listener. A bind failure is reported in
/// the status row and retried every few seconds, so an HA address that
/// appears after the start (the platform brings the HA link up late) is
/// picked up without a restart.
pub fn spawn_listener(cfg: ListenConfig, status: SharedReplicaStatus) -> std::io::Result<Worker> {
    {
        let mut st = status.lock().expect("replica status lock");
        st.listen = Some(ListenStatus {
            on: cfg.on,
            from: cfg.from,
            bound: Err("not bound yet".into()),
            held: None,
            rejecting: None,
            refused_at_start: None,
            kept_total: 0,
            rejected_total: 0,
            max_age_secs: current(&cfg.exp).spec.max_age_secs,
        });
    }
    let stop = Arc::new(AtomicBool::new(false));
    let handle = {
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("pf-ledger-replica-rx".into())
            .spawn(move || listen_loop(cfg, status, stop))?
    };
    Ok(Worker {
        stop,
        wake: None,
        handle: Some(handle),
    })
}

fn listen_loop(cfg: ListenConfig, status: SharedReplicaStatus, stop: Arc<AtomicBool>) {
    // What an earlier process kept: the status says what a failover would
    // seed from before the next push arrives, or that it would load cold.
    let exp = current(&cfg.exp);
    let found = read_and_judge(&cfg.path(), &exp.at(super::route_ledger::now_unix()));
    if let Some(ls) = status.lock().expect("replica status lock").listen.as_mut() {
        match found {
            Ok(l) => {
                ls.held = Some(HeldReplica {
                    received_at_unix: 0,
                    written_at_unix: l.meta.written_at_unix,
                    confirmed_at_unix: l.meta.confirmed_at_unix,
                    counts: l.counts,
                    attested: l.attested,
                    writer_version: l.meta.writer_version.clone(),
                    skew_secs: 0,
                })
            }
            Err(Refusal::Missing) => {}
            Err(r) => {
                let why = refusal_brief(&r);
                tracing::warn!(reason = r.code(), detail = %why, "the route-ledger replica kept before this start does not pass; until a push replaces it, a failover loads cold");
                ls.refused_at_start = Some((r.code(), why));
            }
        }
    }
    let set_bound = |r: Result<(), String>| {
        if let Some(l) = status.lock().expect("replica status lock").listen.as_mut() {
            l.bound = r;
        }
    };
    let listener = loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        match TcpListener::bind(cfg.on).and_then(|l| l.set_nonblocking(true).map(|()| l)) {
            Ok(l) => {
                set_bound(Ok(()));
                tracing::info!(on = %cfg.on, from = %cfg.from, "route-ledger replica listener up");
                break l;
            }
            Err(e) => {
                set_bound(Err(e.to_string()));
                tracing::debug!(on = %cfg.on, error = %e, "route-ledger replica listener cannot bind yet");
                for _ in 0..25 {
                    if stop.load(Ordering::Acquire) {
                        return;
                    }
                    std::thread::sleep(ACCEPT_POLL);
                }
            }
        }
    };
    while !stop.load(Ordering::Acquire) {
        let (stream, peer) = match listener.accept() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(ACCEPT_POLL);
                continue;
            }
            Err(e) => {
                tracing::debug!(error = %e, "route-ledger replica accept failed");
                std::thread::sleep(ACCEPT_POLL);
                continue;
            }
        };
        if !same_peer(peer.ip(), cfg.from) {
            // Closed unread and unanswered: only `from` may push.
            tracing::debug!(%peer, from = %cfg.from, "route-ledger replica connection from another address; closed");
            continue;
        }
        let kept = serve(stream, &cfg, &status);
        if !kept {
            std::thread::sleep(REJECT_BACKOFF);
        }
    }
}

/// One connection, start to verdict; whether the replica was kept.
///
/// The outcome is recorded in `status` before the primary is told it, so
/// whatever reads the status once the push returns (the primary's own
/// tooling, a test) sees this push and not the one before.
fn serve(mut stream: TcpStream, cfg: &ListenConfig, status: &SharedReplicaStatus) -> bool {
    let started = Instant::now();
    let setup = stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(IO_TIMEOUT)))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)));
    if let Err(e) = setup {
        record_receive(status, Err(Rejection::Wire(io(e))));
        return false;
    }
    // Without a key, refuse in place of the greeting, so the primary
    // hears why rather than timing out.
    let key = match Key::load(&cfg.key).map_err(Rejection::Key) {
        Ok(k) => k,
        Err(r) => {
            let why = r.describe();
            record_receive(status, Err(r));
            let _ = refuse_over(&mut stream, &why);
            return false;
        }
    };
    let nonce = match random_nonce() {
        Ok(n) => n,
        Err(e) => {
            record_receive(status, Err(Rejection::Wire(io(e))));
            return false;
        }
    };
    let received = receive_over(
        &mut stream,
        &key,
        &nonce,
        REPLICA_MAX_BYTES,
        started + TRANSFER_BUDGET,
    )
    .map_err(Rejection::Wire);
    let exp = current(&cfg.exp);
    let outcome =
        received.and_then(|r| keep(&cfg.path(), r, &exp, super::route_ledger::now_unix()));
    let verdict = match &outcome {
        Ok(_) => Ok(()),
        Err(r) => Err(r.describe()),
    };
    // Over a connection that failed there is nobody to tell.
    let tell = !matches!(
        outcome,
        Err(Rejection::Wire(WireError::Io(_) | WireError::Deadline))
    );
    record_receive(status, outcome);
    if tell {
        let _ = send_verdict(
            &mut stream,
            verdict.as_ref().map(|_| ()).map_err(|s| s.as_str()),
        );
    }
    verdict.is_ok()
}

fn record_receive(status: &SharedReplicaStatus, outcome: Result<HeldReplica, Rejection>) {
    use packetframe_common::events::{kind, Event};
    let now = super::route_ledger::now_unix();
    let mut st = status.lock().expect("replica status lock");
    let Some(l) = st.listen.as_mut() else {
        return;
    };
    match outcome {
        Ok(h) => {
            let first = l.kept_total == 0 || l.rejecting.is_some();
            l.kept_total += 1;
            l.rejecting = None;
            l.refused_at_start = None;
            let age = now.saturating_sub(h.confirmed_at_unix.min(h.written_at_unix));
            tracing::info!(
                prefixes_v4 = h.counts.v4.prefixes,
                prefixes_v6 = h.counts.v6.prefixes,
                age_secs = age,
                attested = h.attested,
                skew_secs = h.skew_secs,
                "route-ledger replica received and kept: the route source's first connect seeds \
                 from it"
            );
            if first {
                Event::info(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_RECEIVE)
                    .field("ok", true)
                    .field("routes_v4", u64::from(h.counts.v4.prefixes))
                    .field("routes_v6", u64::from(h.counts.v6.prefixes))
                    .field("age_secs", age)
                    .field("attested", h.attested)
                    .field("skew_secs", h.skew_secs)
                    .emit();
            }
            l.held = Some(h);
        }
        Err(r) => {
            let code = r.code();
            let detail = r.describe();
            let changed = l.rejecting.as_ref().map(|(_, c, _)| *c) != Some(code);
            l.rejected_total += 1;
            tracing::warn!(reason = code, detail = %detail, "route-ledger replica push rejected; the previous replica, if any, stays");
            if changed {
                Event::warn(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_RECEIVE)
                    .field("ok", false)
                    .field("reason", code)
                    .detail(detail.clone())
                    .emit();
            }
            l.rejecting = Some((now, code, detail));
        }
    }
}

// --- Primary: the pusher -------------------------------------------------------

/// One snapshot of the mirror as a ledger record.
#[derive(Debug)]
pub struct Snapshot {
    pub bytes: Vec<u8>,
    pub counts: LedgerCounts,
    pub written_at_unix: u64,
    pub confirmed_at_unix: u64,
    pub attested: bool,
    pub took: Duration,
}

/// What a snapshot found to push.
pub type Pushable = Result<Snapshot, &'static str>;

/// Nothing to push: the mirror holds no route-source routes.
pub const NOTHING_NO_ROUTES: &str = "no route-source routes here";
/// Nothing to push: some route-source routes are unconfirmed since the
/// route source's session went down (or since a seed), so this box is not
/// the one being fed.
pub const NOTHING_UNCONFIRMED: &str = "route source down or not yet reconciled";
/// Nothing to push: the route source's session is still delivering its
/// table (no End-of-RIB yet since this start or since the session came
/// back), so the mirror is part of a table. Pushed, it would replace the
/// standby's whole replica with that part.
pub const NOTHING_LOADING: &str = "route source still loading its table";

/// Orders the pushes: one transfer at a time, and none of the periodic
/// pusher's after the stop's final push has begun, so an older snapshot
/// never lands on the standby after the stop's.
#[derive(Debug, Default)]
pub struct PushGate {
    closed: AtomicBool,
    turn: Mutex<()>,
}

impl PushGate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// No periodic push starts after this.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn turn(&self) -> std::sync::MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[derive(Debug, Clone)]
pub struct PushConfig {
    pub to: SocketAddr,
    pub key: PathBuf,
    pub every: Duration,
}

/// Start the primary's pusher: every `every`, `snapshot` the mirror and
/// push it. The snapshot runs on the programmer (the caller's closure);
/// the key, the MAC and the transfer run on this thread.
pub fn spawn_pusher<F>(
    cfg: PushConfig,
    status: SharedReplicaStatus,
    gate: Arc<PushGate>,
    mut snapshot: F,
) -> std::io::Result<Worker>
where
    F: FnMut() -> Result<Pushable, String> + Send + 'static,
{
    status.lock().expect("replica status lock").push = Some(PushStatus {
        to: cfg.to,
        every_secs: cfg.every.as_secs(),
        last_kept: None,
        failing: None,
        idle: None,
        kept_total: 0,
        failed_total: 0,
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (wake_tx, wake_rx) = std::sync::mpsc::channel::<()>();
    let handle = {
        let stop = stop.clone();
        std::thread::Builder::new()
            .name("pf-ledger-replica-tx".into())
            .spawn(move || {
                let mut wait = FIRST_PUSH_AFTER.min(cfg.every);
                loop {
                    // A message or a closed channel is the stop.
                    match wake_rx.recv_timeout(wait) {
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        _ => return,
                    }
                    if stop.load(Ordering::Acquire) || gate.is_closed() {
                        return;
                    }
                    wait = cfg.every;
                    let outcome = match snapshot() {
                        Err(e) => Err(e),
                        Ok(Err(nothing)) => Ok(Err(nothing)),
                        Ok(Ok(snap)) => {
                            let _turn = gate.turn();
                            if gate.is_closed() {
                                return;
                            }
                            push_snapshot(&cfg, &snap, cfg.every.min(TRANSFER_BUDGET))
                                .map(|t| Ok((snap, t)))
                        }
                    };
                    record_push(&status, outcome);
                }
            })?
    };
    Ok(Worker {
        stop,
        wake: Some(wake_tx),
        handle: Some(handle),
    })
}

/// A stop's last push: closes the gate, waits for a periodic push already
/// under way, then pushes within [`FINAL_PUSH_BUDGET`].
pub fn push_final(cfg: &PushConfig, gate: &PushGate, snap: &Snapshot) -> Result<Duration, String> {
    gate.close();
    let _turn = gate.turn();
    push_snapshot(cfg, snap, FINAL_PUSH_BUDGET)
}

/// Push one snapshot; `Ok` with the transfer's time when the standby kept
/// it, `Err` with why not.
pub fn push_snapshot(
    cfg: &PushConfig,
    snap: &Snapshot,
    budget: Duration,
) -> Result<Duration, String> {
    let key = Key::load(&cfg.key)?;
    let started = Instant::now();
    match push(
        cfg.to,
        &key,
        &snap.bytes,
        super::route_ledger::now_unix(),
        budget,
    ) {
        Ok(PushOutcome::Kept) => Ok(started.elapsed()),
        Ok(PushOutcome::Rejected(why)) => Err(format!("the standby rejected it: {why}")),
        Err(e) => Err(e.to_string()),
    }
}

/// Record a push's outcome; events only on a change.
/// `Ok(Err(why))`: nothing to push.
pub fn record_push(
    status: &SharedReplicaStatus,
    outcome: Result<Result<(Snapshot, Duration), &'static str>, String>,
) {
    use packetframe_common::events::{kind, Event};
    let now = super::route_ledger::now_unix();
    let mut st = status.lock().expect("replica status lock");
    let Some(p) = st.push.as_mut() else {
        return;
    };
    match outcome {
        Ok(Err(why)) => {
            if p.idle != Some(why) {
                tracing::info!(to = %p.to, reason = why, "route-ledger replica: nothing to push from this box");
            }
            p.idle = Some(why);
            p.failing = None;
        }
        Ok(Ok((snap, transfer))) => {
            let changed = p.kept_total == 0 || p.failing.is_some();
            p.kept_total += 1;
            p.failing = None;
            p.idle = None;
            let pushed = Pushed {
                at_unix: now,
                confirmed_at_unix: snap.confirmed_at_unix,
                counts: snap.counts,
                attested: snap.attested,
                bytes: snap.bytes.len(),
                snapshot_ms: snap.took.as_millis() as u64,
                transfer_ms: transfer.as_millis() as u64,
            };
            tracing::info!(
                to = %p.to,
                prefixes_v4 = pushed.counts.v4.prefixes,
                prefixes_v6 = pushed.counts.v6.prefixes,
                bytes = pushed.bytes,
                snapshot_ms = pushed.snapshot_ms,
                transfer_ms = pushed.transfer_ms,
                attested = pushed.attested,
                "route-ledger replica pushed; the standby kept it"
            );
            if changed {
                Event::info(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_PUSH)
                    .field("ok", true)
                    .field("to", p.to.to_string())
                    .field("routes_v4", u64::from(pushed.counts.v4.prefixes))
                    .field("routes_v6", u64::from(pushed.counts.v6.prefixes))
                    .field("bytes", pushed.bytes as u64)
                    .field("snapshot_ms", pushed.snapshot_ms)
                    .field("transfer_ms", pushed.transfer_ms)
                    .field("attested", pushed.attested)
                    .emit();
            }
            p.last_kept = Some(pushed);
        }
        Err(why) => {
            let changed = p.failing.is_none();
            p.failed_total += 1;
            p.idle = None;
            tracing::warn!(to = %p.to, reason = %why, "route-ledger replica push failed; the standby keeps its previous replica");
            if changed {
                Event::warn(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_PUSH)
                    .field("ok", false)
                    .field("to", p.to.to_string())
                    .field("reason", why.clone())
                    .emit();
            }
            p.failing = Some((now, why));
        }
    }
}

// --- Standby: adoption ---------------------------------------------------------

/// The standby's half at the route source's first connect: read the kept
/// replica back and judge it as of now. Held by the programmer, which
/// decides whether the moment qualifies; used at most once per process.
pub struct Adopter {
    pub path: PathBuf,
    pub exp: SharedExpectations,
    pub status: SharedReplicaStatus,
}

impl Adopter {
    /// The replica, if it passes now; the refusal otherwise (recorded).
    pub fn adopt(&self) -> Result<RouteLedger, Refusal> {
        let now = super::route_ledger::now_unix();
        let exp = current(&self.exp);
        match read_and_judge(&self.path, &exp.at(now)) {
            Ok(ledger) => {
                self.record(Adoption::Adopted {
                    at_unix: now,
                    written_at_unix: ledger.meta.written_at_unix,
                    confirmed_at_unix: ledger.meta.confirmed_at_unix,
                    counts: ledger.counts,
                    attested: ledger.attested,
                });
                Ok(ledger)
            }
            Err(r) => {
                self.not_adopted(r.code(), refusal_brief(&r));
                Err(r)
            }
        }
    }

    /// The moment does not qualify, or the replica does not pass.
    pub fn not_adopted(&self, code: &'static str, detail: String) {
        self.record(Adoption::NotAdopted {
            at_unix: super::route_ledger::now_unix(),
            code,
            detail,
        });
    }

    fn record(&self, a: Adoption) {
        use packetframe_common::events::{kind, Event};
        match &a {
            Adoption::Adopted {
                written_at_unix,
                confirmed_at_unix,
                counts,
                attested,
                at_unix,
            } => {
                let age = at_unix.saturating_sub((*confirmed_at_unix).min(*written_at_unix));
                tracing::info!(
                    prefixes_v4 = counts.v4.prefixes,
                    prefixes_v6 = counts.v6.prefixes,
                    age_secs = age,
                    attested,
                    "the route source connected for the first time to an empty mirror: seeding \
                     it from the route-ledger replica before its first route"
                );
                Event::info(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_ADOPTION)
                    .field("adopted", true)
                    .field("routes_v4", u64::from(counts.v4.prefixes))
                    .field("routes_v6", u64::from(counts.v6.prefixes))
                    .field("age_secs", age)
                    .field("attested", *attested)
                    .emit();
            }
            Adoption::NotAdopted { code, detail, .. } => {
                tracing::info!(reason = code, detail = %detail, "route-ledger replica not adopted; the route mirror loads from the route source");
                Event::info(crate::MODULE_NAME, kind::ROUTE_LEDGER_REPLICA_ADOPTION)
                    .field("adopted", false)
                    .field("reason", *code)
                    .detail(detail.clone())
                    .emit();
            }
        }
        self.status.lock().expect("replica status lock").adoption = Some(a);
    }
}

#[cfg(test)]
mod tests;
