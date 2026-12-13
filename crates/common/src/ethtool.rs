//! NIC interrupt coalescing over `SIOCETHTOOL`
//! (`ETHTOOL_GCOALESCE` / `ETHTOOL_SCOALESCE`).
//!
//! Two consumers: the `iface.<name>.coalesce` feasibility probe reads
//! through [`CoalesceIo::get`], and fast-path's `coalesce` directive
//! reads, merges, writes and reads back at attach (and reverses it at
//! detach). The ioctl sits behind [`CoalesceIo`] so the merge and
//! restore logic is testable on hosts with no ethtool at all; the
//! pure pieces ([`CoalesceSpec`] and the struct layout) carry no
//! platform gate.
//!
//! Also the `ethtool -S` read ([`read_stats`]), for vpp-offload's view
//! of the kernel path a steered port's exempt traffic takes (per-queue
//! frames and drops), and the RSS indirection table ([`RssIo`]), which
//! vpp-offload edits to take dead receive queues out of a port's spread.

use std::fmt;
use std::io;

use serde::{Deserialize, Serialize};

/// `ETHTOOL_GCOALESCE` (uapi `linux/ethtool.h`).
pub const ETHTOOL_GCOALESCE: u32 = 0x0000_000e;
/// `ETHTOOL_SCOALESCE`.
pub const ETHTOOL_SCOALESCE: u32 = 0x0000_000f;

/// uapi `struct ethtool_coalesce`: `cmd` followed by 22 `__u32`
/// parameters, 92 bytes, no padding. The layout is pinned by a unit
/// test; the kernel copies exactly `sizeof(struct ethtool_coalesce)`
/// in both directions, so a short struct here is a kernel write past
/// memory we own.
///
/// `ETHTOOL_SCOALESCE` takes the WHOLE struct, so every write is
/// get → modify → set: fields the caller does not name travel back
/// exactly as the driver reported them (what `ethtool -C` does too).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EthtoolCoalesce {
    pub cmd: u32,
    pub rx_coalesce_usecs: u32,
    pub rx_max_coalesced_frames: u32,
    pub rx_coalesce_usecs_irq: u32,
    pub rx_max_coalesced_frames_irq: u32,
    pub tx_coalesce_usecs: u32,
    pub tx_max_coalesced_frames: u32,
    pub tx_coalesce_usecs_irq: u32,
    pub tx_max_coalesced_frames_irq: u32,
    pub stats_block_coalesce_usecs: u32,
    /// Non-zero means the driver varies the RX settings by packet
    /// rate, so the resting values do not describe behavior under
    /// forwarding load (a resting 50 can become 1 at rate).
    pub use_adaptive_rx_coalesce: u32,
    pub use_adaptive_tx_coalesce: u32,
    pub pkt_rate_low: u32,
    pub rx_coalesce_usecs_low: u32,
    pub rx_max_coalesced_frames_low: u32,
    pub tx_coalesce_usecs_low: u32,
    pub tx_max_coalesced_frames_low: u32,
    pub pkt_rate_high: u32,
    pub rx_coalesce_usecs_high: u32,
    pub rx_max_coalesced_frames_high: u32,
    pub tx_coalesce_usecs_high: u32,
    pub tx_max_coalesced_frames_high: u32,
    pub rate_sample_interval: u32,
}

/// The four parameters PacketFrame manages. Everything else in
/// [`EthtoolCoalesce`] is carried through untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoalesceField {
    RxUsecs,
    RxFrames,
    TxUsecs,
    TxFrames,
}

impl CoalesceField {
    pub const ALL: [CoalesceField; 4] = [
        CoalesceField::RxUsecs,
        CoalesceField::RxFrames,
        CoalesceField::TxUsecs,
        CoalesceField::TxFrames,
    ];

    /// The `ethtool -C` / config keyword.
    pub fn keyword(self) -> &'static str {
        match self {
            CoalesceField::RxUsecs => "rx-usecs",
            CoalesceField::RxFrames => "rx-frames",
            CoalesceField::TxUsecs => "tx-usecs",
            CoalesceField::TxFrames => "tx-frames",
        }
    }

    pub fn from_keyword(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.keyword() == s)
    }

    fn slot(self, raw: &mut EthtoolCoalesce) -> &mut u32 {
        match self {
            CoalesceField::RxUsecs => &mut raw.rx_coalesce_usecs,
            CoalesceField::RxFrames => &mut raw.rx_max_coalesced_frames,
            CoalesceField::TxUsecs => &mut raw.tx_coalesce_usecs,
            CoalesceField::TxFrames => &mut raw.tx_max_coalesced_frames,
        }
    }

    pub fn read(self, raw: &EthtoolCoalesce) -> u32 {
        match self {
            CoalesceField::RxUsecs => raw.rx_coalesce_usecs,
            CoalesceField::RxFrames => raw.rx_max_coalesced_frames,
            CoalesceField::TxUsecs => raw.tx_coalesce_usecs,
            CoalesceField::TxFrames => raw.tx_max_coalesced_frames,
        }
    }
}

/// A partial coalescing setting: `None` means "leave this parameter
/// as the driver has it". The same shape serves three roles — what
/// the config asks for, what the NIC held before PacketFrame touched
/// it (the restore record), and what the NIC reported after — so a
/// restore is just another merge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalesceSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_usecs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx_frames: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_usecs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_frames: Option<u32>,
}

impl CoalesceSpec {
    pub fn get(&self, f: CoalesceField) -> Option<u32> {
        match f {
            CoalesceField::RxUsecs => self.rx_usecs,
            CoalesceField::RxFrames => self.rx_frames,
            CoalesceField::TxUsecs => self.tx_usecs,
            CoalesceField::TxFrames => self.tx_frames,
        }
    }

    pub fn set(&mut self, f: CoalesceField, v: Option<u32>) {
        match f {
            CoalesceField::RxUsecs => self.rx_usecs = v,
            CoalesceField::RxFrames => self.rx_frames = v,
            CoalesceField::TxUsecs => self.tx_usecs = v,
            CoalesceField::TxFrames => self.tx_frames = v,
        }
    }

    pub fn is_empty(&self) -> bool {
        CoalesceField::ALL.iter().all(|f| self.get(*f).is_none())
    }

    /// The fields this spec names, in declaration order.
    pub fn fields(&self) -> impl Iterator<Item = CoalesceField> + '_ {
        CoalesceField::ALL
            .into_iter()
            .filter(|f| self.get(*f).is_some())
    }

    /// Write every named field into `raw`; unnamed fields keep the
    /// driver's value.
    pub fn merge_into(&self, raw: &mut EthtoolCoalesce) {
        for f in self.fields() {
            *f.slot(raw) = self.get(f).expect("fields() yields named fields only");
        }
    }

    /// `raw`'s values for exactly the fields this spec names.
    pub fn snapshot(&self, raw: &EthtoolCoalesce) -> CoalesceSpec {
        let mut out = CoalesceSpec::default();
        for f in self.fields() {
            out.set(f, Some(f.read(raw)));
        }
        out
    }

    /// Field-wise: `self`'s value where named, else `other`'s.
    pub fn or(&self, other: &CoalesceSpec) -> CoalesceSpec {
        let mut out = *other;
        for f in self.fields() {
            out.set(f, self.get(f));
        }
        out
    }

    /// `self` with every field `other` names cleared.
    pub fn without(&self, other: &CoalesceSpec) -> CoalesceSpec {
        let mut out = *self;
        for f in other.fields() {
            out.set(f, None);
        }
        out
    }

    /// Named fields `raw` does not hold, as `(field, wanted, got)`.
    /// Non-empty after a confirmed write means the driver clamped or
    /// coupled a value (some drivers bound the timer, or share one
    /// completion queue between an rx/tx pair and pick one value).
    pub fn mismatches(&self, raw: &EthtoolCoalesce) -> Vec<(CoalesceField, u32, u32)> {
        self.fields()
            .filter_map(|f| {
                let want = self.get(f).expect("named");
                let got = f.read(raw);
                (want != got).then_some((f, want, got))
            })
            .collect()
    }

    /// What a restore may write back. For each field in `prior`:
    /// restored when `applied` has no confirmed value for it (the
    /// write was never read back, so what the NIC holds is unknown),
    /// or when the NIC still holds the confirmed value. A field that
    /// has moved since is someone else's change and is left alone —
    /// returned in the second element so the caller can say so.
    pub fn restore_plan(
        prior: &CoalesceSpec,
        applied: &CoalesceSpec,
        current: &EthtoolCoalesce,
    ) -> (CoalesceSpec, Vec<CoalesceField>) {
        let mut plan = CoalesceSpec::default();
        let mut moved = Vec::new();
        for f in prior.fields() {
            match applied.get(f) {
                Some(ours) if f.read(current) != ours => moved.push(f),
                _ => plan.set(f, prior.get(f)),
            }
        }
        (plan, moved)
    }
}

impl fmt::Display for CoalesceSpec {
    /// `rx-usecs 50 rx-frames 32`, the config / `ethtool -C` spelling.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for field in self.fields() {
            if !first {
                f.write_str(" ")?;
            }
            first = false;
            write!(f, "{} {}", field.keyword(), self.get(field).expect("named"))?;
        }
        if first {
            f.write_str("(none)")?;
        }
        Ok(())
    }
}

/// The ioctl seam. [`SiocEthtool`] is the real one; tests substitute
/// a fake that can refuse, clamp, or record.
pub trait CoalesceIo {
    fn get(&self, iface: &str) -> io::Result<EthtoolCoalesce>;
    fn set(&self, iface: &str, value: &EthtoolCoalesce) -> io::Result<()>;
}

/// `SIOCETHTOOL` on an `AF_INET` datagram socket. Reads need no
/// privilege; writes need `CAP_NET_ADMIN`. Non-Linux targets answer
/// `ENOSYS`, like the rest of the repo's platform stubs.
#[derive(Debug, Clone, Copy, Default)]
pub struct SiocEthtool;

impl CoalesceIo for SiocEthtool {
    fn get(&self, iface: &str) -> io::Result<EthtoolCoalesce> {
        let mut value = EthtoolCoalesce {
            cmd: ETHTOOL_GCOALESCE,
            ..Default::default()
        };
        siocethtool(iface, &mut value)?;
        Ok(value)
    }

    fn set(&self, iface: &str, value: &EthtoolCoalesce) -> io::Result<()> {
        let mut value = EthtoolCoalesce {
            cmd: ETHTOOL_SCOALESCE,
            ..*value
        };
        siocethtool(iface, &mut value)
    }
}

#[cfg(target_os = "linux")]
fn siocethtool(iface: &str, value: &mut EthtoolCoalesce) -> io::Result<()> {
    // SAFETY: `value` is a live repr(C) struct of the exact size the
    // kernel copies for the two coalescing commands.
    unsafe { siocethtool_raw(iface, (value as *mut EthtoolCoalesce).cast()) }
}

/// `ETHTOOL_GSSET_INFO`: how many entries a string set has.
pub const ETHTOOL_GSSET_INFO: u32 = 0x0000_0037;
/// `ETHTOOL_GSTRINGS`: a string set's names.
pub const ETHTOOL_GSTRINGS: u32 = 0x0000_001b;
/// `ETHTOOL_GSTATS`: the `ETH_SS_STATS` values, in name order.
pub const ETHTOOL_GSTATS: u32 = 0x0000_001d;
/// `ETH_SS_STATS`, the string set `ethtool -S` prints.
pub const ETH_SS_STATS: u32 = 1;
/// `ETH_GSTRING_LEN`: every name is a fixed 32-byte, NUL-padded slot.
pub const ETH_GSTRING_LEN: usize = 32;

/// The names in an `ETHTOOL_GSTRINGS` payload: `n` slots of
/// [`ETH_GSTRING_LEN`] bytes, each cut at its first NUL. Pure, so the
/// slicing is testable off Linux.
pub fn parse_gstrings(data: &[u8], n: usize) -> Vec<String> {
    data.chunks(ETH_GSTRING_LEN)
        .take(n)
        .map(|slot| {
            let end = slot.iter().position(|b| *b == 0).unwrap_or(slot.len());
            String::from_utf8_lossy(&slot[..end]).into_owned()
        })
        .collect()
}

/// `ethtool -S <iface>`: every named statistic the driver exports, as
/// `(name, value)` in the driver's order.
///
/// Three ioctls, the way the CLI does it: the count (`GSSET_INFO`), the
/// names (`GSTRINGS`), the values (`GSTATS`). The kernel sizes the last
/// two from the DRIVER's count, not the caller's, and writes that many
/// entries — so each buffer is allocated with room to spare beyond the
/// count just read, and a reply naming more entries than the buffer
/// holds, or names and values that disagree in number (a queue-count
/// change between the calls), is an error rather than a parse.
#[cfg(target_os = "linux")]
pub fn read_stats(iface: &str) -> io::Result<Vec<(String, u64)>> {
    // `ethtool_sset_info`: cmd, reserved, sset_mask (u64), data[] (u32).
    // One bit asked for, so one u32 of data: 20 bytes, in three u64s.
    // Built in u64s for the alignment `sset_mask` needs; the u32 fields
    // go in by native byte order, the way the kernel reads them.
    let low_u32 = |v: u32| {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&v.to_ne_bytes());
        u64::from_ne_bytes(b)
    };
    let u32_at = |word: u64, half: usize| {
        let b = word.to_ne_bytes();
        u32::from_ne_bytes(b[half * 4..half * 4 + 4].try_into().expect("4 bytes"))
    };
    let mut info = [low_u32(ETHTOOL_GSSET_INFO), 1u64 << ETH_SS_STATS, 0];
    // SAFETY: 24 bytes, more than the 20 the kernel writes for one set.
    unsafe { siocethtool_raw(iface, info.as_mut_ptr().cast())? };
    if info[1] & (1u64 << ETH_SS_STATS) == 0 {
        return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    }
    let n = u32_at(info[2], 0) as usize;
    let room = n * 2 + 64;

    // `ethtool_gstrings`: cmd, string_set, len (u32 each), data[].
    let mut names = vec![0u8; 12 + room * ETH_GSTRING_LEN];
    names[0..4].copy_from_slice(&ETHTOOL_GSTRINGS.to_ne_bytes());
    names[4..8].copy_from_slice(&ETH_SS_STATS.to_ne_bytes());
    // SAFETY: the buffer holds `room` slots past the header, and the
    // kernel writes its own count of them — checked below.
    unsafe { siocethtool_raw(iface, names.as_mut_ptr().cast())? };
    let len = u32::from_ne_bytes(names[8..12].try_into().expect("4 bytes")) as usize;

    // `ethtool_stats`: cmd, n_stats (u32 each), data[] (u64).
    let mut stats = vec![0u64; 1 + room];
    stats[0] = low_u32(ETHTOOL_GSTATS);
    // SAFETY: as above, `room` values past the header.
    unsafe { siocethtool_raw(iface, stats.as_mut_ptr().cast())? };
    let n_stats = u32_at(stats[0], 1) as usize;

    if len > room || n_stats > room {
        return Err(io::Error::other(format!(
            "{iface} reported {len} statistic names and {n_stats} values, more than the {room} \
             asked room for"
        )));
    }
    if len != n_stats {
        return Err(io::Error::other(format!(
            "{iface} reported {len} statistic names but {n_stats} values; the set changed \
             between the reads"
        )));
    }
    let names = parse_gstrings(&names[12..], len);
    Ok(names
        .into_iter()
        .zip(stats[1..=n_stats].iter().copied())
        .collect())
}

#[cfg(not(target_os = "linux"))]
pub fn read_stats(_iface: &str) -> io::Result<Vec<(String, u64)>> {
    Err(io::Error::from_raw_os_error(libc::ENOSYS))
}

/// `ETHTOOL_GRXRINGS`: how many receive queues RSS spreads over.
pub const ETHTOOL_GRXRINGS: u32 = 0x0000_002d;
/// `ETHTOOL_GRXFHINDIR`: the RSS indirection table.
pub const ETHTOOL_GRXFHINDIR: u32 = 0x0000_0038;
/// `ETHTOOL_SRXFHINDIR`: write the RSS indirection table.
///
/// Chosen over `ETHTOOL_SRSSH` on purpose. `struct ethtool_rxfh_indir`
/// is `cmd`, `size`, `ring_index[]` and has no reserved fields, so the
/// rule that 5.15's `ETHTOOL_SRSSH` refuses a nonzero reserved byte
/// (which newer kernels name `input_xfrm`, and why ethtool 6.14 needs
/// `xfrm none` against 5.15) cannot arise. It also leaves the hash key
/// and function alone (`ETH_RSS_HASH_NO_CHANGE`).
pub const ETHTOOL_SRXFHINDIR: u32 = 0x0000_0039;

/// One port's RSS indirection table, as `ethtool -x` shows it: entry `i`
/// names the receive queue that hash bucket `i` delivers to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RssIndir {
    /// `ETHTOOL_GRXRINGS`: the receive queues RSS may name.
    pub rings: u32,
    pub table: Vec<u32>,
}

impl RssIndir {
    /// Whether this is the driver's default spread for its ring count,
    /// as the kernel computes it (`ethtool_rxfh_indir_default`).
    pub fn is_default(&self) -> bool {
        self.rings > 0 && self.table == default_indir(self.table.len(), self.rings)
    }
}

/// The kernel's default indirection table: `i % rings`.
pub fn default_indir(size: usize, rings: u32) -> Vec<u32> {
    (0..size as u32).map(|i| i % rings.max(1)).collect()
}

/// The RSS indirection-table seam. [`SiocEthtool`] is the real one;
/// tests substitute a fake that can refuse, rewrite, or record.
pub trait RssIo {
    fn get_indir(&self, iface: &str) -> io::Result<RssIndir>;
    /// Write `table`, or with `None` put the driver's default back. The
    /// kernel marks a port whose table a user wrote, and a port re-open
    /// keeps such a table (otx2's `otx2_rss_init`); only a zero-size
    /// write clears the mark, so a restore to the default goes that way
    /// rather than writing the default out entry by entry.
    fn set_indir(&self, iface: &str, table: Option<&[u32]>) -> io::Result<()>;
}

impl RssIo for SiocEthtool {
    #[cfg(target_os = "linux")]
    fn get_indir(&self, iface: &str) -> io::Result<RssIndir> {
        // `struct ethtool_rxnfc` is 192 bytes on every target PacketFrame
        // builds for, and `ETHTOOL_GRXRINGS` copies all of it both ways;
        // 256 leaves room. Only `cmd` (offset 0) and `data` (offset 8)
        // matter here.
        let mut rx = [0u64; 32];
        rx[0] = low_u32(ETHTOOL_GRXRINGS);
        // SAFETY: 256 bytes, more than the kernel copies for this command.
        unsafe { siocethtool_raw(iface, rx.as_mut_ptr().cast())? };
        let rings = u32::try_from(rx[1])
            .map_err(|_| io::Error::other(format!("{iface} reported {} receive rings", rx[1])))?;

        // `struct ethtool_rxfh_indir`: cmd, size, ring_index[size]. Size 0
        // asks for the table's size.
        let mut probe = [ETHTOOL_GRXFHINDIR, 0u32];
        // SAFETY: with size 0 the kernel writes back `size` only.
        unsafe { siocethtool_raw(iface, probe.as_mut_ptr().cast())? };
        let size = probe[1] as usize;
        if size == 0 || size > 1 << 16 {
            return Err(io::Error::other(format!(
                "{iface} reported an RSS indirection table of {size} entries"
            )));
        }
        let mut buf = vec![0u32; 2 + size];
        buf[0] = ETHTOOL_GRXFHINDIR;
        buf[1] = size as u32;
        // SAFETY: room for `size` entries past the header; the kernel
        // refuses a `size` other than its own before writing any.
        unsafe { siocethtool_raw(iface, buf.as_mut_ptr().cast())? };
        if buf[1] as usize != size {
            return Err(io::Error::other(format!(
                "{iface}'s RSS indirection table changed size between the reads"
            )));
        }
        Ok(RssIndir {
            rings,
            table: buf.split_off(2),
        })
    }

    #[cfg(target_os = "linux")]
    fn set_indir(&self, iface: &str, table: Option<&[u32]>) -> io::Result<()> {
        let table = table.unwrap_or(&[]);
        let mut buf = Vec::with_capacity(2 + table.len());
        buf.push(ETHTOOL_SRXFHINDIR);
        buf.push(u32::try_from(table.len()).map_err(|_| io::Error::other("table too large"))?);
        buf.extend_from_slice(table);
        // SAFETY: the kernel reads `size` entries past the header, which
        // is exactly what the buffer holds; it writes nothing back.
        unsafe { siocethtool_raw(iface, buf.as_mut_ptr().cast()) }
    }

    #[cfg(not(target_os = "linux"))]
    fn get_indir(&self, _iface: &str) -> io::Result<RssIndir> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }

    #[cfg(not(target_os = "linux"))]
    fn set_indir(&self, _iface: &str, _table: Option<&[u32]>) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::ENOSYS))
    }
}

/// A `u32` command in the first four bytes of a `u64` word, native order.
#[cfg(target_os = "linux")]
fn low_u32(v: u32) -> u64 {
    let mut b = [0u8; 8];
    b[..4].copy_from_slice(&v.to_ne_bytes());
    u64::from_ne_bytes(b)
}

/// One `SIOCETHTOOL` round trip with a caller-built buffer.
///
/// # Safety
/// `data` must point at a buffer laid out as the command in its first
/// four bytes expects, large enough for everything the kernel writes
/// back for that command, and live for the call.
#[cfg(target_os = "linux")]
unsafe fn siocethtool_raw(iface: &str, data: *mut libc::c_void) -> io::Result<()> {
    // Width-neutral: libc::ioctl's request parameter is `c_ulong` on
    // glibc but `c_int` on musl, so the constant is a plain u32 and
    // the call site casts with `as _` (same pattern as the GRO probe).
    const SIOCETHTOOL: u32 = 0x8946;

    let name_bytes = iface.as_bytes();
    // SAFETY: ifreq is plain old data; all-zero is a valid value.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    if name_bytes.len() >= ifr.ifr_name.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("interface name `{iface}` exceeds IFNAMSIZ"),
        ));
    }
    for (dst, src) in ifr.ifr_name.iter_mut().zip(name_bytes) {
        *dst = *src as libc::c_char;
    }
    ifr.ifr_ifru.ifru_data = data.cast::<libc::c_char>();

    // SAFETY: plain socket(2); the fd is closed below on every path.
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `ifr` points at `data`, which the caller guarantees is
    // large enough for what the kernel writes for its command.
    #[allow(clippy::unnecessary_cast)]
    let r = unsafe { libc::ioctl(sock, SIOCETHTOOL as _, &mut ifr) };
    let err = io::Error::last_os_error();
    // SAFETY: `sock` is the fd opened above.
    unsafe { libc::close(sock) };
    if r != 0 {
        return Err(err);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn siocethtool(_iface: &str, _value: &mut EthtoolCoalesce) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc::ENOSYS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    /// The uapi layout, field by field for the ones PacketFrame
    /// reads or writes, and the total the kernel copies.
    #[test]
    fn struct_matches_uapi_layout() {
        assert_eq!(size_of::<EthtoolCoalesce>(), 92);
        assert_eq!(offset_of!(EthtoolCoalesce, cmd), 0);
        assert_eq!(offset_of!(EthtoolCoalesce, rx_coalesce_usecs), 4);
        assert_eq!(offset_of!(EthtoolCoalesce, rx_max_coalesced_frames), 8);
        assert_eq!(offset_of!(EthtoolCoalesce, tx_coalesce_usecs), 20);
        assert_eq!(offset_of!(EthtoolCoalesce, tx_max_coalesced_frames), 24);
        assert_eq!(offset_of!(EthtoolCoalesce, use_adaptive_rx_coalesce), 40);
        assert_eq!(offset_of!(EthtoolCoalesce, rate_sample_interval), 88);
    }

    #[test]
    fn command_numbers_match_uapi() {
        assert_eq!(ETHTOOL_GCOALESCE, 14);
        assert_eq!(ETHTOOL_SCOALESCE, 15);
        assert_eq!(ETHTOOL_GSTRINGS, 27);
        assert_eq!(ETHTOOL_GSTATS, 29);
        assert_eq!(ETHTOOL_GSSET_INFO, 55);
        assert_eq!(ETHTOOL_GRXRINGS, 45);
        assert_eq!(ETHTOOL_GRXFHINDIR, 56);
        assert_eq!(ETHTOOL_SRXFHINDIR, 57);
    }

    /// The kernel's default spread, and only that, counts as default.
    #[test]
    fn the_default_indirection_table_is_index_mod_rings() {
        assert_eq!(default_indir(6, 4), vec![0, 1, 2, 3, 0, 1]);
        let mut t = RssIndir {
            rings: 4,
            table: default_indir(8, 4),
        };
        assert!(t.is_default());
        t.table[3] = 0;
        assert!(!t.is_default());
        assert!(!RssIndir::default().is_default());
    }

    /// Fixed 32-byte slots, each cut at its NUL — including a name that
    /// fills its slot with no terminator, and nothing past `n`.
    #[test]
    fn gstrings_are_fixed_slots_cut_at_nul() {
        let mut data = vec![0u8; ETH_GSTRING_LEN * 3];
        data[..12].copy_from_slice(b"rxq0: frames");
        data[32..40].copy_from_slice(b"rx_drops");
        data[64..96].copy_from_slice(&[b'x'; 32]);
        assert_eq!(
            parse_gstrings(&data, 3),
            vec![
                "rxq0: frames".to_string(),
                "rx_drops".to_string(),
                "x".repeat(32)
            ]
        );
        assert_eq!(parse_gstrings(&data, 1), vec!["rxq0: frames".to_string()]);
    }

    fn stock() -> EthtoolCoalesce {
        EthtoolCoalesce {
            rx_coalesce_usecs: 1,
            rx_max_coalesced_frames: 10,
            tx_coalesce_usecs: 1,
            tx_max_coalesced_frames: 10,
            rx_coalesce_usecs_irq: 7,
            pkt_rate_high: 99,
            ..Default::default()
        }
    }

    #[test]
    fn merge_touches_only_named_fields() {
        let spec = CoalesceSpec {
            rx_usecs: Some(50),
            tx_frames: Some(32),
            ..Default::default()
        };
        let mut raw = stock();
        spec.merge_into(&mut raw);
        assert_eq!(raw.rx_coalesce_usecs, 50);
        assert_eq!(raw.tx_max_coalesced_frames, 32);
        // Unnamed managed fields and every unmanaged field ride through.
        assert_eq!(raw.rx_max_coalesced_frames, 10);
        assert_eq!(raw.tx_coalesce_usecs, 1);
        assert_eq!(raw.rx_coalesce_usecs_irq, 7);
        assert_eq!(raw.pkt_rate_high, 99);
    }

    #[test]
    fn snapshot_captures_exactly_the_named_fields() {
        let spec = CoalesceSpec {
            rx_usecs: Some(50),
            rx_frames: Some(32),
            ..Default::default()
        };
        let prior = spec.snapshot(&stock());
        assert_eq!(
            prior,
            CoalesceSpec {
                rx_usecs: Some(1),
                rx_frames: Some(10),
                ..Default::default()
            }
        );
        // The prior restores the NIC to where it was.
        let mut raw = stock();
        spec.merge_into(&mut raw);
        prior.merge_into(&mut raw);
        assert_eq!(raw, stock());
    }

    #[test]
    fn or_and_without_are_field_wise() {
        let a = CoalesceSpec {
            rx_usecs: Some(1),
            ..Default::default()
        };
        let b = CoalesceSpec {
            rx_usecs: Some(9),
            tx_usecs: Some(2),
            ..Default::default()
        };
        assert_eq!(
            a.or(&b),
            CoalesceSpec {
                rx_usecs: Some(1),
                tx_usecs: Some(2),
                ..Default::default()
            }
        );
        assert_eq!(
            b.without(&a),
            CoalesceSpec {
                tx_usecs: Some(2),
                ..Default::default()
            }
        );
    }

    #[test]
    fn mismatches_report_clamped_values() {
        let spec = CoalesceSpec {
            rx_usecs: Some(50),
            rx_frames: Some(32),
            ..Default::default()
        };
        let mut raw = stock();
        spec.merge_into(&mut raw);
        assert!(spec.mismatches(&raw).is_empty());
        raw.rx_coalesce_usecs = 25; // a driver-side clamp
        assert_eq!(
            spec.mismatches(&raw),
            vec![(CoalesceField::RxUsecs, 50, 25)]
        );
    }

    #[test]
    fn restore_plan_leaves_fields_someone_else_moved() {
        let prior = CoalesceSpec {
            rx_usecs: Some(1),
            rx_frames: Some(10),
            tx_usecs: Some(1),
            ..Default::default()
        };
        // rx-usecs confirmed at 50; rx-frames never confirmed (the
        // write was interrupted); tx-usecs confirmed at 50.
        let applied = CoalesceSpec {
            rx_usecs: Some(50),
            tx_usecs: Some(50),
            ..Default::default()
        };
        let current = EthtoolCoalesce {
            rx_coalesce_usecs: 50,      // still ours
            rx_max_coalesced_frames: 3, // unknown provenance: restore
            tx_coalesce_usecs: 80,      // moved by an operator: leave
            ..Default::default()
        };
        let (plan, moved) = CoalesceSpec::restore_plan(&prior, &applied, &current);
        assert_eq!(
            plan,
            CoalesceSpec {
                rx_usecs: Some(1),
                rx_frames: Some(10),
                ..Default::default()
            }
        );
        assert_eq!(moved, vec![CoalesceField::TxUsecs]);
    }

    #[test]
    fn display_uses_config_spelling() {
        let spec = CoalesceSpec {
            rx_usecs: Some(50),
            rx_frames: Some(32),
            tx_usecs: Some(50),
            tx_frames: Some(32),
        };
        assert_eq!(
            spec.to_string(),
            "rx-usecs 50 rx-frames 32 tx-usecs 50 tx-frames 32"
        );
        assert_eq!(CoalesceSpec::default().to_string(), "(none)");
    }

    #[test]
    fn keywords_round_trip() {
        for f in CoalesceField::ALL {
            assert_eq!(CoalesceField::from_keyword(f.keyword()), Some(f));
        }
        assert_eq!(CoalesceField::from_keyword("adaptive-rx"), None);
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn non_linux_stub_is_enosys() {
        let e = SiocEthtool.get("eth0").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOSYS));
    }
}
