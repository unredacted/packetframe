//! A read-only client of VPP's stats segment.
//!
//! VPP keeps its counters in a shared-memory segment and hands a file
//! descriptor for it to anyone who connects to its stats socket
//! (`stats.sock` in VPP's runtime directory). Reading it costs VPP
//! nothing: no message, no main-thread work, no barrier. That makes it
//! the right source for `packetframe vpp` and the VPP lines of
//! `packetframe status`, which must work while VPP's main thread is busy
//! loading a table and must never disturb it. The CLI text (`show
//! interface`) would queue behind that load, and rates from it meant
//! clearing VPP's counters for everyone else reading them.
//!
//! The layout is VPP's `vlib/stats/shared.h` and `vppinfra/vec_bootstrap.h`
//! at segment version [`STAT_SEGMENT_VERSION`] (VPP 22.06 onwards, still
//! the layout in 26.10): a header, then a vector of 144-byte directory
//! entries, each naming a scalar, a counter vector (`[thread][index]`), a
//! name vector or a symlink into another entry. Pointers in the segment
//! are VPP's own addresses; the header's `base` translates them. Another
//! version is refused rather than guessed at.
//!
//! VPP updates the directory under an epoch and an `in_progress` flag. A
//! read is taken between two looks at both, and retried when VPP moved
//! the directory under it. Every pointer is checked against the mapping
//! before it is followed, so a read racing a reallocation reads stale
//! bytes inside the mapping, never outside it, and the epoch check then
//! throws that read away. Counter values themselves are written without
//! the epoch (they are the live counters the datapath increments), so a
//! value is as fresh as the moment it was read, which is what a rate
//! wants.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The segment layout this reader speaks (`STAT_SEGMENT_VERSION` in
/// `vlib/stats/stats.h`).
pub const STAT_SEGMENT_VERSION: u64 = 2;

/// The socket's name in VPP's runtime directory.
pub const SOCKET_NAME: &str = "stats.sock";

/// VPP's runtime directory when startup.conf names none.
pub const DEFAULT_RUNTIME_DIR: &str = "/run/vpp";

const OFF_VERSION: usize = 0;
const OFF_BASE: usize = 8;
const OFF_EPOCH: usize = 16;
const OFF_IN_PROGRESS: usize = 24;
const OFF_DIRECTORY: usize = 32;
const HEADER_LEN: usize = 40;

/// `sizeof (vlib_stats_entry_t)`, which VPP static-asserts.
const ENTRY_LEN: usize = 144;
/// `VLIB_STATS_MAX_NAME_SZ`; the name follows the type and the union.
const ENTRY_NAME_OFF: usize = 16;
const ENTRY_NAME_LEN: usize = 128;
/// `vec_header_t`: the element count is the `u32` 8 bytes before the data.
const VEC_HEADER_LEN: usize = 8;

/// `stat_directory_type_t`.
const TYPE_SCALAR_INDEX: u32 = 1;
const TYPE_COUNTER_VECTOR_SIMPLE: u32 = 2;
const TYPE_COUNTER_VECTOR_COMBINED: u32 = 3;
const TYPE_NAME_VECTOR: u32 = 4;
const TYPE_SYMLINK: u32 = 6;
const TYPE_GAUGE: u32 = 9;

/// How long one read waits for VPP to finish a directory update, and
/// how many times it retries a read VPP moved the directory under.
const BUSY_WAIT: Duration = Duration::from_millis(200);
const ATTEMPTS: usize = 20;

/// Bytes of the segment, read without tearing a word.
///
/// Two implementations: the live mapping ([`Mapping`], volatile reads of
/// memory VPP writes concurrently) and a plain byte slice, which is how
/// the tests lay out a segment by hand.
pub trait Memory {
    fn size(&self) -> usize;
    /// The aligned 8-byte word at `off`; `None` outside the segment or
    /// misaligned.
    fn u64_at(&self, off: usize) -> Option<u64>;
    /// [`Memory::u64_at`] as an acquire load: for the header's
    /// `in_progress`, which VPP clears with a release store
    /// (`vlib_stats_segment_unlock`), so the directory it published is
    /// visible to reads after this one.
    fn u64_acquire(&self, off: usize) -> Option<u64> {
        self.u64_at(off)
    }
}

impl Memory for [u8] {
    fn size(&self) -> usize {
        self.len()
    }
    fn u64_at(&self, off: usize) -> Option<u64> {
        if !off.is_multiple_of(8) {
            return None;
        }
        let b = self.get(off..off.checked_add(8)?)?;
        Some(u64::from_ne_bytes(b.try_into().ok()?))
    }
}

impl Memory for Vec<u8> {
    fn size(&self) -> usize {
        self.len()
    }
    fn u64_at(&self, off: usize) -> Option<u64> {
        self.as_slice().u64_at(off)
    }
}

/// `vlib_counter_t`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Combined {
    pub packets: u64,
    pub bytes: u64,
}

/// One directory entry's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A scalar or gauge (`/sys/heartbeat`, `/buffer-pools/*/used`).
    Scalar(u64),
    /// `[thread][index]`.
    Simple(Vec<Vec<u64>>),
    /// `[thread][index]`.
    Combined(Vec<Vec<Combined>>),
    /// `[index]`; `None` for a freed slot.
    Names(Vec<Option<String>>),
    /// Column `index` of directory entry `target` (`/err/<node>/<reason>`
    /// into `/node/errors`, `/interfaces/<if>/rx` into `/if/rx`).
    Symlink { target: u32, index: u32 },
    /// A type this reader does not decode (empty, histogram, ring buffer).
    Other(u32),
}

/// A consistent read of the entries a caller asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Every directory name, by index (`None` for a freed slot), so a
    /// symlink's target can be named.
    pub directory: Vec<Option<String>>,
    /// The values read, by name.
    pub values: BTreeMap<String, Value>,
}

impl Snapshot {
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)
    }

    pub fn scalar(&self, name: &str) -> Option<u64> {
        match self.get(name)? {
            Value::Scalar(v) => Some(*v),
            _ => None,
        }
    }

    /// A simple counter vector summed across threads: element `i` is the
    /// total of `[*][i]`.
    pub fn simple_total(&self, name: &str) -> Option<Vec<u64>> {
        match self.get(name)? {
            Value::Simple(threads) => Some(sum_threads(threads, |a, b| a.wrapping_add(*b))),
            _ => None,
        }
    }

    /// A combined counter vector summed across threads.
    pub fn combined_total(&self, name: &str) -> Option<Vec<Combined>> {
        match self.get(name)? {
            Value::Combined(threads) => Some(sum_threads(threads, |a, b| Combined {
                packets: a.packets.wrapping_add(b.packets),
                bytes: a.bytes.wrapping_add(b.bytes),
            })),
            _ => None,
        }
    }

    pub fn names(&self, name: &str) -> Option<&[Option<String>]> {
        match self.get(name)? {
            Value::Names(n) => Some(n),
            _ => None,
        }
    }

    /// Every symlink read, as `(name, target entry name, index)`.
    pub fn symlinks(&self) -> impl Iterator<Item = (&str, &str, u32)> {
        self.values.iter().filter_map(|(name, v)| match v {
            Value::Symlink { target, index } => {
                let t = self.directory.get(*target as usize)?.as_deref()?;
                Some((name.as_str(), t, *index))
            }
            _ => None,
        })
    }
}

fn sum_threads<T: Copy + Default>(threads: &[Vec<T>], add: impl Fn(T, &T) -> T) -> Vec<T> {
    let width = threads.iter().map(Vec::len).max().unwrap_or(0);
    let mut out = vec![T::default(); width];
    for t in threads {
        for (o, v) in out.iter_mut().zip(t) {
            *o = add(*o, v);
        }
    }
    out
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StatsError {
    #[error("stats segment version {found}, this build reads version {STAT_SEGMENT_VERSION}")]
    Version { found: u64 },
    #[error("stats segment is smaller than its header")]
    Truncated,
    #[error("VPP kept the stats directory busy for {0:?}")]
    Busy(Duration),
    #[error("VPP rewrote the stats directory during {ATTEMPTS} reads in a row")]
    Unstable,
    #[error("stats entry {0:?} points outside the segment")]
    Corrupt(String),
    #[error("stats socket {path}: {msg}")]
    Socket { path: String, msg: String },
}

/// Read every entry whose name `want` accepts, plus the targets of any
/// symlink among them.
pub fn read<M: Memory + ?Sized>(
    mem: &M,
    want: impl Fn(&str) -> bool,
) -> Result<Snapshot, StatsError> {
    if mem.size() < HEADER_LEN {
        return Err(StatsError::Truncated);
    }
    let version = mem.u64_at(OFF_VERSION).ok_or(StatsError::Truncated)?;
    if version != STAT_SEGMENT_VERSION {
        return Err(StatsError::Version { found: version });
    }
    let seg = Seg {
        mem,
        base: mem.u64_at(OFF_BASE).ok_or(StatsError::Truncated)?,
    };
    let mut last = StatsError::Unstable;
    for _ in 0..ATTEMPTS {
        let epoch = seg.wait_idle()?;
        match seg.read_directory(&want) {
            Ok(snap) if seg.unchanged_since(epoch) => return Ok(snap),
            Ok(_) => {}
            // A bad pointer read while VPP was rewriting is a stale read,
            // not corruption; only one the epoch vouches for is.
            Err(e) if seg.unchanged_since(epoch) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(match last {
        StatsError::Corrupt(_) => last,
        _ => StatsError::Unstable,
    })
}

struct Seg<'a, M: Memory + ?Sized> {
    mem: &'a M,
    base: u64,
}

/// One directory entry as read from the segment, before its value.
struct RawEntry {
    kind: u32,
    word: u64,
    name: Option<String>,
}

impl<M: Memory + ?Sized> Seg<'_, M> {
    fn word(&self, off: usize) -> Result<u64, StatsError> {
        self.mem.u64_at(off).ok_or(StatsError::Truncated)
    }

    /// Wait for VPP to finish any directory update; the epoch it left.
    fn wait_idle(&self) -> Result<u64, StatsError> {
        let start = Instant::now();
        loop {
            // `in_progress` first, acquiring: VPP bumps the epoch before
            // its release store clears the flag, so the epoch read after
            // it is the one that update left.
            if self
                .mem
                .u64_acquire(OFF_IN_PROGRESS)
                .ok_or(StatsError::Truncated)?
                == 0
            {
                return self.word(OFF_EPOCH);
            }
            if start.elapsed() > BUSY_WAIT {
                return Err(StatsError::Busy(BUSY_WAIT));
            }
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    /// The seqlock's closing check. The fence keeps every read of the
    /// snapshot before these two, so an update that overlapped any of
    /// them shows here as a moved epoch or a set flag.
    fn unchanged_since(&self, epoch: u64) -> bool {
        std::sync::atomic::fence(std::sync::atomic::Ordering::Acquire);
        matches!(
            (self.mem.u64_at(OFF_EPOCH), self.mem.u64_at(OFF_IN_PROGRESS)),
            (Some(e), Some(0)) if e == epoch
        )
    }

    /// A VPP address as an offset into the mapping, for an object of
    /// `len` bytes; `None` when any of it falls outside.
    fn adjust(&self, ptr: u64, len: usize) -> Option<usize> {
        let off = usize::try_from(ptr.checked_sub(self.base)?).ok()?;
        (off >= HEADER_LEN && off.checked_add(len)? <= self.mem.size()).then_some(off)
    }

    /// A vector's data offset and element count, all of it inside the
    /// mapping. A null vector is empty.
    fn vector(&self, ptr: u64, elt: usize) -> Option<(usize, usize)> {
        if ptr == 0 {
            return Some((0, 0));
        }
        let off = self.adjust(ptr, 0)?;
        let hdr = off.checked_sub(VEC_HEADER_LEN)?;
        // `len` is the first u32 of the 8-byte header.
        let len = (self.mem.u64_at(hdr)? & 0xffff_ffff) as usize;
        self.adjust(ptr, len.checked_mul(elt)?)?;
        Some((off, len))
    }

    fn u64s(&self, ptr: u64) -> Option<Vec<u64>> {
        let (off, len) = self.vector(ptr, 8)?;
        (0..len).map(|i| self.mem.u64_at(off + i * 8)).collect()
    }

    fn bytes(&self, ptr: u64) -> Option<Vec<u8>> {
        let (off, len) = self.vector(ptr, 1)?;
        let mut out = Vec::with_capacity(len);
        let mut w = off & !7;
        while w < off + len {
            let word = self.mem.u64_at(w)?.to_ne_bytes();
            for (i, b) in word.iter().enumerate() {
                if (off..off + len).contains(&(w + i)) {
                    out.push(*b);
                }
            }
            w += 8;
        }
        Some(out)
    }

    fn read_directory(&self, want: &impl Fn(&str) -> bool) -> Result<Snapshot, StatsError> {
        let dir_ptr = self.word(OFF_DIRECTORY)?;
        let (dir_off, n) = self
            .vector(dir_ptr, ENTRY_LEN)
            .ok_or_else(|| StatsError::Corrupt("the directory".into()))?;
        let mut raw = Vec::with_capacity(n);
        for i in 0..n {
            let e = dir_off + i * ENTRY_LEN;
            raw.push(RawEntry {
                kind: (self.word(e)? & 0xffff_ffff) as u32,
                word: self.word(e + 8)?,
                name: self.entry_name(e + ENTRY_NAME_OFF)?,
            });
        }
        let mut snap = Snapshot {
            directory: raw.iter().map(|r| r.name.clone()).collect(),
            values: BTreeMap::new(),
        };
        let mut targets = Vec::new();
        for r in &raw {
            let Some(name) = r.name.as_deref().filter(|n| want(n)) else {
                continue;
            };
            let v = self
                .value(r)
                .ok_or_else(|| StatsError::Corrupt(name.into()))?;
            if let Value::Symlink { target, .. } = v {
                targets.push(target as usize);
            }
            snap.values.insert(name.to_string(), v);
        }
        for t in targets {
            let Some(r) = raw.get(t) else { continue };
            let Some(name) = r.name.as_deref() else {
                continue;
            };
            if snap.values.contains_key(name) {
                continue;
            }
            let v = self
                .value(r)
                .ok_or_else(|| StatsError::Corrupt(name.into()))?;
            snap.values.insert(name.to_string(), v);
        }
        Ok(snap)
    }

    fn entry_name(&self, off: usize) -> Result<Option<String>, StatsError> {
        let mut bytes = Vec::with_capacity(ENTRY_NAME_LEN);
        for w in (0..ENTRY_NAME_LEN).step_by(8) {
            let word = self.word(off + w)?.to_ne_bytes();
            match word.iter().position(|b| *b == 0) {
                Some(end) => {
                    bytes.extend_from_slice(&word[..end]);
                    break;
                }
                None => bytes.extend_from_slice(&word),
            }
        }
        Ok((!bytes.is_empty()).then(|| String::from_utf8_lossy(&bytes).into_owned()))
    }

    fn value(&self, r: &RawEntry) -> Option<Value> {
        Some(match r.kind {
            TYPE_SCALAR_INDEX | TYPE_GAUGE => Value::Scalar(r.word),
            TYPE_COUNTER_VECTOR_SIMPLE => Value::Simple(
                self.u64s(r.word)?
                    .into_iter()
                    .map(|p| self.u64s(p))
                    .collect::<Option<_>>()?,
            ),
            TYPE_COUNTER_VECTOR_COMBINED => Value::Combined(
                self.u64s(r.word)?
                    .into_iter()
                    .map(|p| {
                        let raw = self.u64s_pairs(p)?;
                        Some(
                            raw.as_chunks::<2>()
                                .0
                                .iter()
                                .map(|c| Combined {
                                    packets: c[0],
                                    bytes: c[1],
                                })
                                .collect(),
                        )
                    })
                    .collect::<Option<_>>()?,
            ),
            TYPE_NAME_VECTOR => Value::Names(
                self.u64s(r.word)?
                    .into_iter()
                    .map(|p| {
                        if p == 0 {
                            return Some(None);
                        }
                        let mut b = self.bytes(p)?;
                        while b.last() == Some(&0) {
                            b.pop();
                        }
                        Some(Some(String::from_utf8_lossy(&b).into_owned()))
                    })
                    .collect::<Option<_>>()?,
            ),
            TYPE_SYMLINK => Value::Symlink {
                target: (r.word & 0xffff_ffff) as u32,
                index: (r.word >> 32) as u32,
            },
            other => Value::Other(other),
        })
    }

    /// A vector of `vlib_counter_t`, as its words.
    fn u64s_pairs(&self, ptr: u64) -> Option<Vec<u64>> {
        let (off, len) = self.vector(ptr, 16)?;
        (0..len * 2).map(|i| self.mem.u64_at(off + i * 8)).collect()
    }
}

/// The stats socket a VPP started from `startup_conf` listens on:
/// `statseg { socket-name … }` when set, else `stats.sock` in its
/// `unix { runtime-dir … }`, else in VPP's default runtime directory.
pub fn socket_from_startup_conf(startup_conf: &str) -> std::path::PathBuf {
    let mut section: Vec<String> = Vec::new();
    let mut runtime_dir = None;
    let mut socket = None;
    for line in startup_conf.lines() {
        let line = line.split('#').next().unwrap_or("");
        // Tokens, with braces as their own tokens: `socksvr { socket-name x }`
        // is one line in the rendered file.
        let spaced = line.replace('{', " { ").replace('}', " } ");
        let mut tok = spaced.split_whitespace().peekable();
        while let Some(t) = tok.next() {
            match t {
                "{" => {}
                "}" => {
                    section.pop();
                }
                _ if tok.peek() == Some(&"{") => section.push(t.to_string()),
                "runtime-dir" if section.last().map(String::as_str) == Some("unix") => {
                    runtime_dir = tok.next().map(str::to_string)
                }
                "socket-name" if section.last().map(String::as_str) == Some("statseg") => {
                    socket = tok.next().map(str::to_string)
                }
                _ => {}
            }
        }
    }
    match (socket, runtime_dir) {
        (Some(s), _) => s.into(),
        (None, Some(d)) => std::path::Path::new(&d).join(SOCKET_NAME),
        (None, None) => std::path::Path::new(DEFAULT_RUNTIME_DIR).join(SOCKET_NAME),
    }
}

#[cfg(target_os = "linux")]
pub use linux::{connect, open_process, Mapping};

#[cfg(target_os = "linux")]
mod linux {
    use super::{Memory, StatsError};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// The segment, mapped read-only.
    pub struct Mapping {
        ptr: *const u8,
        len: usize,
    }

    // The mapping is read-only and owned; nothing in it is tied to a thread.
    unsafe impl Send for Mapping {}

    impl Memory for Mapping {
        fn size(&self) -> usize {
            self.len
        }
        fn u64_at(&self, off: usize) -> Option<u64> {
            Some(self.atomic(off)?.load(Ordering::Relaxed))
        }
        fn u64_acquire(&self, off: usize) -> Option<u64> {
            Some(self.atomic(off)?.load(Ordering::Acquire))
        }
    }

    impl Mapping {
        /// The word at `off` as an atomic: VPP writes this memory
        /// concurrently, and only atomic loads are ordered against its
        /// release store. Loads only, of a lock-free 8-byte atomic, so a
        /// read-only mapping is fine.
        fn atomic(&self, off: usize) -> Option<&AtomicU64> {
            if !off.is_multiple_of(8) || off.checked_add(8)? > self.len {
                return None;
            }
            // SAFETY: in bounds and 8-aligned (the mapping is
            // page-aligned), and the mapping outlives the reference.
            Some(unsafe { AtomicU64::from_ptr(self.ptr.add(off) as *mut u64) })
        }
    }

    impl Drop for Mapping {
        fn drop(&mut self) {
            // SAFETY: exactly what `connect` mapped.
            unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len) };
        }
    }

    fn os_err(path: &Path, what: &str) -> StatsError {
        StatsError::Socket {
            path: path.display().to_string(),
            msg: format!("{what}: {}", std::io::Error::last_os_error()),
        }
    }

    /// Connect to VPP's stats socket, take the segment's file descriptor
    /// it sends, and map it read-only. `timeout` bounds the connect and
    /// the wait for the descriptor: VPP's main thread sends it, and a
    /// main thread busy elsewhere must not hang the caller.
    pub fn connect(path: &Path, timeout: Duration) -> Result<Mapping, StatsError> {
        let bytes = path.as_os_str().as_encoded_bytes();
        // SAFETY: zeroed sockaddr_un is valid; the path is length-checked.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if bytes.len() >= addr.sun_path.len() {
            return Err(StatsError::Socket {
                path: path.display().to_string(),
                msg: "path too long".into(),
            });
        }
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
            *d = *s as libc::c_char;
        }
        // SAFETY: plain syscall; the descriptor is owned immediately.
        let raw =
            unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(os_err(path, "socket"));
        }
        // SAFETY: `raw` is a fresh descriptor nobody else owns.
        let sock = unsafe { OwnedFd::from_raw_fd(raw) };
        // `as _`, not the field types by name: musl's libc deprecates the
        // `time_t`/`suseconds_t` aliases (they widen in musl 1.2), and
        // the musl cross-builds deny warnings.
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as _,
            tv_usec: timeout.subsec_micros() as _,
        };
        for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
            // SAFETY: `tv` outlives the call; the size is its own.
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    opt,
                    &tv as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::timeval>() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(os_err(path, "setsockopt"));
            }
        }
        // SO_SNDTIMEO bounds a unix-socket connect to a full backlog.
        // SAFETY: `addr` is a valid sockaddr_un.
        let rc = unsafe {
            libc::connect(
                sock.as_raw_fd(),
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(os_err(path, "connect"));
        }
        let fd = recv_fd(&sock).map_err(|msg| StatsError::Socket {
            path: path.display().to_string(),
            msg,
        })?;
        map(&fd, path)
    }

    /// The memfd VPP names its segment with (`vlib/stats/init.c`), as
    /// `/proc/<pid>/fd` shows it.
    const MEMFD_LINK: &str = "/memfd:stat segment";

    /// Map the segment straight from VPP's own descriptor table,
    /// `/proc/<pid>/fd`, with nothing asked of VPP. The stats socket's
    /// descriptor comes from VPP's main thread, which a route load can
    /// keep busy past any timeout worth waiting; this path needs only
    /// the ptrace-read access root has. The caller has checked that
    /// `pid` is the VPP it means.
    pub fn open_process(pid: u32) -> Result<Mapping, StatsError> {
        let dir = std::path::PathBuf::from(format!("/proc/{pid}/fd"));
        let entries = std::fs::read_dir(&dir).map_err(|e| StatsError::Socket {
            path: dir.display().to_string(),
            msg: e.to_string(),
        })?;
        for entry in entries.flatten() {
            let Ok(link) = std::fs::read_link(entry.path()) else {
                continue;
            };
            let link = link.to_string_lossy();
            if link != MEMFD_LINK && !link.starts_with(&format!("{MEMFD_LINK} ")) {
                continue;
            }
            let file = std::fs::File::open(entry.path()).map_err(|e| StatsError::Socket {
                path: entry.path().display().to_string(),
                msg: e.to_string(),
            })?;
            return map(&OwnedFd::from(file), &entry.path());
        }
        Err(StatsError::Socket {
            path: dir.display().to_string(),
            msg: format!("no {MEMFD_LINK} descriptor"),
        })
    }

    /// Map the whole segment behind `fd` read-only.
    fn map(fd: &OwnedFd, path: &Path) -> Result<Mapping, StatsError> {
        // SAFETY: fstat into a zeroed struct.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(os_err(path, "fstat"));
        }
        let len = usize::try_from(st.st_size).unwrap_or(0);
        if len == 0 {
            return Err(StatsError::Truncated);
        }
        // SAFETY: a read-only shared mapping of the whole segment.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(os_err(path, "mmap"));
        }
        Ok(Mapping {
            ptr: ptr as *const u8,
            len,
        })
    }

    /// The one descriptor VPP sends with its one-byte message.
    fn recv_fd(sock: &OwnedFd) -> Result<OwnedFd, String> {
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr() as *mut libc::c_void,
            iov_len: 1,
        };
        // CMSG_SPACE(sizeof(int)) is at most 24 bytes; u64s keep it aligned.
        let mut control = [0u64; 8];
        // SAFETY: a zeroed msghdr pointed at buffers that outlive the call.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            return Err(format!(
                "waiting for the segment: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: the kernel filled `msg`; the macros walk only its buffer.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                return Err("VPP sent no segment descriptor".into());
            }
            let mut fd: libc::c_int = -1;
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                &mut fd as *mut _ as *mut u8,
                std::mem::size_of::<libc::c_int>(),
            );
            if fd < 0 {
                return Err("VPP sent an invalid segment descriptor".into());
            }
            Ok(OwnedFd::from_raw_fd(fd))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Lays out a segment the way VPP does, at a pretend base address.
    pub(crate) struct Builder {
        pub mem: Vec<u8>,
        base: u64,
        entries: Vec<(u32, u64, String)>,
    }

    pub(crate) const BASE: u64 = 0x7f00_0000_0000;

    impl Builder {
        pub(crate) fn new() -> Self {
            let mut b = Self {
                mem: vec![0; 64],
                base: BASE,
                entries: Vec::new(),
            };
            b.put(OFF_VERSION, STAT_SEGMENT_VERSION);
            b.put(OFF_BASE, BASE);
            b
        }

        fn put(&mut self, off: usize, v: u64) {
            self.mem[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        }

        /// A vector of `len` elements holding `data`; its VPP address.
        fn vec(&mut self, len: usize, data: &[u8]) -> u64 {
            while !self.mem.len().is_multiple_of(8) {
                self.mem.push(0);
            }
            let mut hdr = [0u8; 8];
            hdr[..4].copy_from_slice(&(len as u32).to_ne_bytes());
            self.mem.extend_from_slice(&hdr);
            let at = self.mem.len();
            self.mem.extend_from_slice(data);
            while !self.mem.len().is_multiple_of(8) {
                self.mem.push(0);
            }
            self.base + at as u64
        }

        fn words(&mut self, w: &[u64]) -> u64 {
            let bytes: Vec<u8> = w.iter().flat_map(|v| v.to_ne_bytes()).collect();
            self.vec(w.len(), &bytes)
        }

        pub(crate) fn scalar(&mut self, name: &str, v: u64) -> &mut Self {
            self.entries.push((TYPE_SCALAR_INDEX, v, name.into()));
            self
        }

        pub(crate) fn gauge(&mut self, name: &str, v: u64) -> &mut Self {
            self.entries.push((TYPE_GAUGE, v, name.into()));
            self
        }

        pub(crate) fn simple(&mut self, name: &str, threads: &[&[u64]]) -> &mut Self {
            let inner: Vec<u64> = threads.iter().map(|t| self.words(t)).collect();
            let outer = self.words(&inner);
            self.entries
                .push((TYPE_COUNTER_VECTOR_SIMPLE, outer, name.into()));
            self
        }

        pub(crate) fn combined(&mut self, name: &str, threads: &[&[(u64, u64)]]) -> &mut Self {
            let inner: Vec<u64> = threads
                .iter()
                .map(|t| {
                    let bytes: Vec<u8> = t
                        .iter()
                        .flat_map(|(p, b)| [p.to_ne_bytes(), b.to_ne_bytes()].concat())
                        .collect();
                    self.vec(t.len(), &bytes)
                })
                .collect();
            let outer = self.words(&inner);
            self.entries
                .push((TYPE_COUNTER_VECTOR_COMBINED, outer, name.into()));
            self
        }

        pub(crate) fn names(&mut self, name: &str, names: &[Option<&str>]) -> &mut Self {
            let ptrs: Vec<u64> = names
                .iter()
                .map(|n| match n {
                    // VPP formats these `%v%c`: the vector holds the NUL.
                    Some(s) => {
                        let mut b = s.as_bytes().to_vec();
                        b.push(0);
                        self.vec(b.len(), &b)
                    }
                    None => 0,
                })
                .collect();
            let outer = self.words(&ptrs);
            self.entries.push((TYPE_NAME_VECTOR, outer, name.into()));
            self
        }

        pub(crate) fn symlink(&mut self, name: &str, target: u32, index: u32) -> &mut Self {
            self.entries.push((
                TYPE_SYMLINK,
                u64::from(target) | (u64::from(index) << 32),
                name.into(),
            ));
            self
        }

        pub(crate) fn raw(&mut self, kind: u32, word: u64, name: &str) -> &mut Self {
            self.entries.push((kind, word, name.into()));
            self
        }

        pub(crate) fn build(&mut self) -> Vec<u8> {
            let mut dir = Vec::new();
            for (kind, word, name) in &self.entries {
                let mut e = [0u8; ENTRY_LEN];
                e[..4].copy_from_slice(&kind.to_ne_bytes());
                e[8..16].copy_from_slice(&word.to_ne_bytes());
                let n = name.as_bytes();
                e[ENTRY_NAME_OFF..ENTRY_NAME_OFF + n.len()].copy_from_slice(n);
                dir.extend_from_slice(&e);
            }
            let n = self.entries.len();
            let at = self.vec(n, &dir);
            self.put(OFF_DIRECTORY, at);
            self.mem.clone()
        }
    }

    #[test]
    fn reads_every_value_kind() {
        let mem = Builder::new()
            .scalar("/sys/heartbeat", 322)
            .gauge("/buffer-pools/default-numa-0/used", 2048)
            .simple("/if/drops", &[&[1, 2], &[10, 20, 30]])
            .combined("/if/rx", &[&[(1, 100)], &[(2, 200), (5, 500)]])
            .names("/if/names", &[Some("local0"), None, Some("octeon0/0")])
            .build();
        let s = read(mem.as_slice(), |_| true).unwrap();
        assert_eq!(s.scalar("/sys/heartbeat"), Some(322));
        assert_eq!(s.scalar("/buffer-pools/default-numa-0/used"), Some(2048));
        assert_eq!(s.simple_total("/if/drops").unwrap(), vec![11, 22, 30]);
        assert_eq!(
            s.combined_total("/if/rx").unwrap(),
            vec![
                Combined {
                    packets: 3,
                    bytes: 300
                },
                Combined {
                    packets: 5,
                    bytes: 500
                }
            ]
        );
        assert_eq!(
            s.names("/if/names").unwrap(),
            &[Some("local0".into()), None, Some("octeon0/0".into())]
        );
    }

    #[test]
    fn reads_only_what_is_wanted_plus_symlink_targets() {
        let mem = Builder::new()
            .simple("/node/errors", &[&[0, 7], &[0, 3]])
            .simple("/net/route/to", &[&[1; 64]])
            .symlink("/err/ip4-glean/address overflow drops", 0, 1)
            .build();
        let s = read(mem.as_slice(), |n| n.starts_with("/err/")).unwrap();
        assert!(
            s.get("/net/route/to").is_none(),
            "unwanted entries stay unread"
        );
        assert_eq!(s.simple_total("/node/errors").unwrap(), vec![0, 10]);
        let links: Vec<_> = s.symlinks().collect();
        assert_eq!(
            links,
            vec![("/err/ip4-glean/address overflow drops", "/node/errors", 1)]
        );
    }

    #[test]
    fn refuses_another_version() {
        let mut mem = Builder::new().scalar("/sys/heartbeat", 1).build();
        mem[..8].copy_from_slice(&3u64.to_ne_bytes());
        assert_eq!(
            read(mem.as_slice(), |_| true),
            Err(StatsError::Version { found: 3 })
        );
    }

    #[test]
    fn a_pointer_outside_the_segment_is_corrupt_not_followed() {
        let mem = Builder::new()
            .raw(TYPE_COUNTER_VECTOR_SIMPLE, BASE + (1 << 30), "/if/drops")
            .build();
        assert_eq!(
            read(mem.as_slice(), |_| true),
            Err(StatsError::Corrupt("/if/drops".into()))
        );
        // A vector whose length runs past the end is refused the same way.
        let mut b = Builder::new();
        b.simple("/if/drops", &[&[1, 2, 3]]);
        let mut mem = b.build();
        let len = mem.len();
        // The directory is the last vector; its single inner vector sits
        // before it. Inflate every vector header's length past the end.
        for off in (0..len).step_by(8) {
            if mem[off..off + 4] == 3u32.to_ne_bytes() && mem[off + 4..off + 8] == [0; 4] {
                mem[off..off + 4].copy_from_slice(&u32::MAX.to_ne_bytes());
            }
        }
        assert!(matches!(
            read(mem.as_slice(), |_| true),
            Err(StatsError::Corrupt(_))
        ));
    }

    #[test]
    fn a_busy_directory_times_out() {
        let mut mem = Builder::new().scalar("/sys/heartbeat", 1).build();
        mem[OFF_IN_PROGRESS..OFF_IN_PROGRESS + 8].copy_from_slice(&1u64.to_ne_bytes());
        assert!(matches!(
            read(mem.as_slice(), |_| true),
            Err(StatsError::Busy(_))
        ));
    }

    #[test]
    fn a_truncated_segment_is_refused() {
        assert_eq!(read(&[0u8; 16][..], |_| true), Err(StatsError::Truncated));
    }

    #[test]
    fn socket_path_follows_startup_conf() {
        let rendered = "unix {\n  nodaemon\n  runtime-dir /var/lib/pf/state/vpp-diag\n  \
                        coredump-size unlimited\n  cli-listen /run/packetframe/vpp/api.sock.cli\n}\n\
                        socksvr { socket-name /run/packetframe/vpp/api.sock }\n\
                        statseg {\n  size 83M\n}\n";
        assert_eq!(
            socket_from_startup_conf(rendered),
            std::path::PathBuf::from("/var/lib/pf/state/vpp-diag/stats.sock")
        );
        // The API socket's `socket-name` is not the stats socket's.
        assert_eq!(
            socket_from_startup_conf("socksvr { socket-name /x/api.sock }\n"),
            std::path::PathBuf::from("/run/vpp/stats.sock")
        );
        assert_eq!(
            socket_from_startup_conf(
                "unix { runtime-dir /a }\nstatseg { socket-name /b/s.sock # comment\n size 8M }\n"
            ),
            std::path::PathBuf::from("/b/s.sock")
        );
    }
}
