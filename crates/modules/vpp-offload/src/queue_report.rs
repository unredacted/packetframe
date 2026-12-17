//! What a stuck queue looked like, written down before VPP is replaced.
//!
//! ## Why
//!
//! A send queue stuck at its size ([`crate::queue_health`], "While
//! steered") has two explanations that look the same from VPP's CLI:
//!
//! - **The driver's count drifted to full.** VPP's octeon driver keeps
//!   `n_enq` in software — packets added on enqueue, buffers taken back
//!   from the send queue's aura once the hardware has freed them — and a
//!   count that drifts up to the queue size makes VPP refuse every packet
//!   while the hardware sits idle. One such drift was fixed upstream; the
//!   count is still seen below zero on healthy ports.
//! - **The hardware send queue halted** (an error state, a flow-control
//!   stop), so it frees nothing and the count climbs to the size and
//!   stays.
//!
//! A fresh VPP clears either, and with it the state that would have said
//! which. So before the watch's restart, this module saves the state that
//! tells them apart, into the diagnostics directory
//! ([`crate::process::DIAG_DIR_NAME`], `queues-<unix seconds>.txt`, the
//! newest [`crate::process::DIAG_QUEUE_REPORTS_KEPT`] kept):
//!
//! - **VPP**, while the stuck VPP still runs ([`VPP_COMMANDS`]): the
//!   queues and pools as the driver sees them, its error counters, the
//!   ports' hardware detail and the thread placement.
//! - **The NIC's own view**, from the kernel's RVU admin-function debugfs
//!   ([`RVU_DEBUGFS`]): the resource map (`rsrc_alloc`), and for each
//!   stuck queue's VF its NIX send-queue contexts (head, tail, state,
//!   error bits) and the NPA aura contexts of the pools VPP uses. A send
//!   queue the hardware still holds packets in is a halted queue; one the
//!   hardware has emptied is a count gone wrong.
//! - **The kernel log's tail**, for AF mailbox and NIX/NPA errors.
//!
//! Every part is best effort and says why when it could not be read: a
//! report must never hold a restart up, and a kernel without debugfs, or
//! a debugfs laid out differently, still leaves the VPP half.
//!
//! ## Reading the admin function's debugfs
//!
//! Every file under [`RVU_DEBUGFS`] is read with [`read_debugfs`], never
//! `std::fs::read_to_string`. The kernel's `rsrc_alloc` handler ignores
//! the size it is asked for: it copies the whole table (a fixed-width
//! line per function, 2,125 bytes on a cn9670 EFG) whatever buffer it is
//! given. `read_to_string` starts with a 32-byte probe on the stack, so
//! the kernel wrote two kilobytes over the daemon's stack and the probe's
//! own bounds check then aborted it (`range end index 2125 out of range
//! for slice of length 32`, 2026-12-17, on a cn9670 under a send burst
//! that made [`kernel_rq_drops`] look at a port). A 32-byte read of the file
//! from any program does the same. The context and `qsize` files honour
//! the size; they go through the same reader anyway.

use std::path::Path;

use crate::queue_health::QueueFault;

/// What VPP is asked, in order.
pub const VPP_COMMANDS: &[&str] = &[
    "show device debug",
    "show buffers",
    "show errors",
    "show hardware-interfaces detail",
    "show threads",
];

/// The RVU admin function's debugfs directory.
pub const RVU_DEBUGFS: &str = "/sys/kernel/debug/octeontx2";

/// Kernel log lines kept, from the end.
pub const KMSG_TAIL: usize = 300;

/// The free space every read of an admin-function debugfs file is
/// offered ([`read_debugfs`]). `rsrc_alloc` is one fixed-width line per
/// function holding a resource (85 bytes each on a cn9670); 1 MiB covers
/// every PF and VF the RVU can have many times over.
pub const DEBUGFS_READ_CHUNK: usize = 1 << 20;

/// Read an admin-function debugfs file whole, offering every `read` at
/// least [`DEBUGFS_READ_CHUNK`] bytes on the heap. See the module docs
/// ("Reading the admin function's debugfs") for why never
/// `std::fs::read_to_string`.
pub fn read_debugfs(path: &Path) -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    read_large(&mut f, DEBUGFS_READ_CHUNK).map_err(|e| format!("{}: {e}", path.display()))
}

/// [`read_debugfs`]'s loop, over any reader: read until end of file,
/// every call offered at least `chunk` free bytes. A reader that claims
/// more than it was offered is an error, not a panic: on a kernel file
/// that is the overflow this reader exists to contain.
pub fn read_large<R: std::io::Read + ?Sized>(r: &mut R, chunk: usize) -> std::io::Result<String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut filled = 0;
    loop {
        if buf.len() - filled < chunk {
            buf.resize(filled + chunk, 0);
        }
        let room = buf.len() - filled;
        let n = match r.read(&mut buf[filled..]) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if n > room {
            return Err(std::io::Error::other(format!(
                "read returned {n} bytes into {room} offered"
            )));
        }
        filled += n;
    }
    buf.truncate(filled);
    String::from_utf8(buf).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// One part of the report: what was read, or why it could not be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    pub title: String,
    pub body: Result<String, String>,
}

impl Section {
    pub fn new(title: impl Into<String>, body: Result<String, String>) -> Self {
        Self {
            title: title.into(),
            body,
        }
    }
}

/// The report file's name for a report written at `now_secs`.
pub fn file_name(now_secs: u64) -> String {
    format!("queues-{now_secs}.txt")
}

/// The report: a header naming why and which queues, then each section.
pub fn render(now_secs: u64, why: &str, faults: &[QueueFault], sections: &[Section]) -> String {
    let mut out = format!(
        "# PacketFrame stuck port queue report\n# written at unix {now_secs}, before replacing \
         VPP\n# why: {why}\n"
    );
    for f in faults {
        out.push_str(&format!("# stuck: {f}\n"));
    }
    for s in sections {
        out.push_str(&format!("\n===== {} =====\n", s.title));
        match &s.body {
            Ok(text) => {
                out.push_str(text);
                if !text.ends_with('\n') {
                    out.push('\n');
                }
            }
            Err(why) => out.push_str(&format!("(not read: {why})\n")),
        }
    }
    out
}

/// The RVU label (`PF2:VF0`) of a VF, from sysfs under `sysfs_pci`
/// (`/sys/bus/pci/devices`): its PF is the device its `physfn` link
/// names, numbered by bus the way the RVU numbers its PFs (the admin
/// function, PF0, on bus 1; PFn on bus n+1), and its VF index is which of
/// the PF's `virtfnN` links names it. `None` for anything else, which
/// leaves the report with the resource map alone.
pub fn rvu_label(sysfs_pci: &Path, bdf: &str) -> Option<String> {
    let dev = sysfs_pci.join(bdf);
    let pf = std::fs::read_link(dev.join("physfn")).ok()?;
    let pf_bdf = pf.file_name()?.to_str()?.to_string();
    let bus = u32::from_str_radix(pf_bdf.split(':').nth(1)?, 16).ok()?;
    let pf_num = bus.checked_sub(1)?;
    let pf_dir = sysfs_pci.join(&pf_bdf);
    for entry in std::fs::read_dir(&pf_dir).ok()?.flatten() {
        let name = entry.file_name();
        let Some(idx) = name
            .to_str()
            .and_then(|n| n.strip_prefix("virtfn"))
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        let target = std::fs::read_link(entry.path()).ok()?;
        if target.file_name().and_then(|n| n.to_str()) == Some(bdf) {
            return Some(format!("PF{pf_num}:VF{idx}"));
        }
    }
    None
}

/// The LFs `label` holds in each block, from the admin function's
/// `rsrc_alloc` table: `[("NPA", "22"), ("NIX0", "5")]`. Columns are
/// fixed-width under their header, and a block the function holds
/// nothing in is blank, so the row is cut at the header's offsets rather
/// than split on spaces.
pub fn rsrc_lfs(text: &str, label: &str) -> Vec<(String, String)> {
    let mut lines = text.lines();
    let Some(header) = lines
        .by_ref()
        .find(|l| l.trim_start().starts_with("pcifunc"))
    else {
        return Vec::new();
    };
    let mut cols: Vec<(usize, String)> = Vec::new();
    let mut at = 0;
    for word in header.split_whitespace() {
        let start = header[at..].find(word).map_or(at, |i| at + i);
        cols.push((start, word.to_string()));
        at = start + word.len();
    }
    let Some(row) = lines.find(|l| l.split_whitespace().next() == Some(label)) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, (start, name)) in cols.iter().enumerate().skip(1) {
        let end = cols.get(i + 1).map_or(row.len(), |c| c.0.min(row.len()));
        let Some(cell) = row.get((*start).min(row.len())..end) else {
            continue;
        };
        let cell = cell.trim();
        if !cell.is_empty() {
            out.push((name.clone(), cell.to_string()));
        }
    }
    out
}

/// The LF numbers in an `rsrc_alloc` cell: `5`, `0-3,7`.
pub fn lf_numbers(cell: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for part in cell.split(',') {
        let part = part.trim();
        match part.split_once('-') {
            Some((a, b)) => {
                if let (Ok(a), Ok(b)) = (a.parse::<u32>(), b.parse::<u32>()) {
                    if a <= b && b - a < 256 {
                        out.extend(a..=b);
                    }
                }
            }
            None => {
                if let Ok(n) = part.parse() {
                    out.push(n);
                }
            }
        }
    }
    out
}

/// The debugfs directory of an `rsrc_alloc` block: `NIX0` is `nix`,
/// `NIX1` is `nix1`, `NPA` is `npa`.
pub fn block_dir(block: &str) -> Option<&'static str> {
    match block {
        "NPA" => Some("npa"),
        "NIX0" | "NIX" => Some("nix"),
        "NIX1" => Some("nix1"),
        _ => None,
    }
}

/// The kernel's sections for the stuck queues' devices: the resource
/// map, and each VF's NIX send-queue and NPA aura contexts.
pub fn host_sections(faults: &[QueueFault]) -> Vec<Section> {
    let root = Path::new(RVU_DEBUGFS);
    let rsrc = read_debugfs(&root.join("rsrc_alloc"));
    let mut out = vec![Section::new("rvu rsrc_alloc", rsrc.clone())];
    let Ok(rsrc) = rsrc else {
        out.push(Section::new("kernel log", kmsg_tail(KMSG_TAIL)));
        return out;
    };
    // Only a port's device has NIC contexts: a buffer pool's fault
    // (`buffer-pool/<pool>`) is VPP's alone, and `show buffers` above
    // covers it.
    let mut devices: Vec<&str> = faults
        .iter()
        .filter(|f| !f.device.starts_with("buffer-pool/"))
        .map(|f| f.device.strip_prefix("pci/").unwrap_or(&f.device))
        .collect();
    devices.sort_unstable();
    devices.dedup();
    let mut npa_done: Vec<u32> = Vec::new();
    for bdf in devices {
        let Some(label) = rvu_label(Path::new("/sys/bus/pci/devices"), bdf) else {
            out.push(Section::new(
                format!("{bdf} contexts"),
                Err("not a VF the RVU labels (no physfn/virtfn link)".into()),
            ));
            continue;
        };
        let lfs = rsrc_lfs(&rsrc, &label);
        if lfs.is_empty() {
            out.push(Section::new(
                format!("{bdf} ({label}) contexts"),
                Err(format!("{label} holds no LF in rsrc_alloc")),
            ));
        }
        for (block, cell) in lfs {
            let Some(dir) = block_dir(&block) else {
                continue;
            };
            let file = if dir == "npa" { "aura_ctx" } else { "sq_ctx" };
            for lf in lf_numbers(&cell) {
                if dir == "npa" {
                    if npa_done.contains(&lf) {
                        continue;
                    }
                    npa_done.push(lf);
                }
                out.push(Section::new(
                    format!("{bdf} ({label}) {block} LF {lf} {file}"),
                    debugfs_ctx(&root.join(dir).join(file), lf),
                ));
            }
        }
    }
    // VPP's VFs share one NPA LF, held by whichever VF opened first: the
    // stuck queue's own row may name none, so every VF that holds one is
    // looked at.
    if npa_done.is_empty() {
        for line in rsrc.lines() {
            let Some(label) = line.split_whitespace().next().filter(|l| l.contains(":VF")) else {
                continue;
            };
            for (block, cell) in rsrc_lfs(&rsrc, label) {
                if block != "NPA" {
                    continue;
                }
                for lf in lf_numbers(&cell) {
                    if !npa_done.contains(&lf) {
                        npa_done.push(lf);
                        out.push(Section::new(
                            format!("{label} NPA LF {lf} aura_ctx"),
                            debugfs_ctx(&root.join("npa").join("aura_ctx"), lf),
                        ));
                    }
                }
            }
        }
    }
    out.push(Section::new("kernel log", kmsg_tail(KMSG_TAIL)));
    out
}

/// The RVU label (`PF1`) of a PF from its PCI address: PFn is on bus
/// n+1 (see [`rvu_label`]). `None` for the admin function (bus 1) or an
/// address that does not parse.
pub fn pf_label(bdf: &str) -> Option<String> {
    let bus = u32::from_str_radix(bdf.split(':').nth(1)?, 16).ok()?;
    let pf = bus.checked_sub(1).filter(|n| *n > 0)?;
    Some(format!("PF{pf}"))
}

/// A receive-queue context's `drop_pkts`: frames the NIC dropped at the
/// queue, from the admin function's `rq_ctx` text (`W9: drop_pkts
/// 14731528`).
pub fn rq_drop_pkts(ctx: &str) -> Option<u64> {
    ctx.lines().find_map(|l| {
        let mut w = l.split_whitespace().skip_while(|w| *w != "drop_pkts");
        w.next()?;
        w.next()?.parse().ok()
    })
}

/// Reads one receive-queue context: `(rq_ctx file, nix lf, queue)` to
/// its text. [`debugfs_rq_ctx`] on the box, a fixture in tests.
pub type RqCtxReader<'a> = dyn FnMut(&Path, u32, u32) -> Result<String, String> + 'a;

/// The NIC's drop count for each of `queues` of a kernel port's
/// receive, from the RVU admin function's debugfs: the port's PCI
/// address from `<sysfs_net>/<iface>/device`, its PF label from that,
/// its NIX LF from `rsrc_alloc`, and `drop_pkts` from each queue's
/// `rq_ctx`. A VF (VPP's) or a port the admin function does not list is
/// an error, never a guess at another function's LF.
pub fn kernel_rq_drops(
    sysfs_net: &Path,
    debugfs: &Path,
    iface: &str,
    queues: &[u32],
    read_ctx: &mut RqCtxReader<'_>,
) -> Result<Vec<(u32, u64)>, String> {
    let dev = sysfs_net.join(iface).join("device");
    if dev.join("physfn").exists() {
        return Err(format!("{iface} is a VF, not a PF"));
    }
    let target = std::fs::read_link(&dev).map_err(|e| format!("{}: {e}", dev.display()))?;
    let bdf = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: no PCI address", dev.display()))?;
    let label = pf_label(bdf).ok_or_else(|| format!("{bdf} is not an RVU PF"))?;
    let rsrc_path = debugfs.join("rsrc_alloc");
    let rsrc = read_debugfs(&rsrc_path)?;
    let (dir, lf) = rsrc_lfs(&rsrc, &label)
        .into_iter()
        .find_map(|(block, cell)| {
            let dir = block_dir(&block).filter(|d| d.starts_with("nix"))?;
            Some((dir, *lf_numbers(&cell).first()?))
        })
        .ok_or_else(|| format!("{label} ({iface}) holds no NIX LF in rsrc_alloc"))?;
    let file = debugfs.join(dir).join("rq_ctx");
    queues
        .iter()
        .map(|q| {
            let ctx = read_ctx(&file, lf, *q)?;
            rq_drop_pkts(&ctx)
                .map(|n| (*q, n))
                .ok_or_else(|| format!("{iface} rx queue {q}: no drop_pkts in its rq_ctx"))
        })
        .collect()
}

/// Select one receive queue of `lf` in the admin function's `rq_ctx`
/// file and read its context (`echo "<lf> <queue>" > …; cat …`).
/// Selecting changes only what the file shows.
pub fn debugfs_rq_ctx(file: &Path, lf: u32, queue: u32) -> Result<String, String> {
    std::fs::write(file, format!("{lf} {queue}\n"))
        .map_err(|e| format!("selecting LF {lf} queue {queue} in {}: {e}", file.display()))?;
    read_debugfs(file).map_err(|e| format!("reading {e}"))
}

/// Select every context of `lf` in a debugfs context file and read it:
/// the admin function's own interface, `echo "<lf> all" > …; cat …`.
/// Selecting changes only what the file shows.
fn debugfs_ctx(file: &Path, lf: u32) -> Result<String, String> {
    std::fs::write(file, format!("{lf} all\n"))
        .map_err(|e| format!("selecting LF {lf} in {}: {e}", file.display()))?;
    read_debugfs(file).map_err(|e| format!("reading {e}"))
}

/// The kernel log's last `n` records, without waiting for more.
#[cfg(target_os = "linux")]
fn kmsg_tail(n: usize) -> Result<String, String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/kmsg")
        .map_err(|e| format!("/dev/kmsg: {e}"))?;
    let mut lines: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    let mut buf = vec![0u8; 8192];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                // One record per read: `<prio>,<seq>,<usec>,<flags>;text`.
                let rec = String::from_utf8_lossy(&buf[..k]);
                let (meta, text) = rec.split_once(';').unwrap_or(("", &rec));
                let usec = meta.split(',').nth(2).unwrap_or("?");
                lines.push_back(format!("[{usec}] {}", text.trim_end()));
                if lines.len() > n {
                    lines.pop_front();
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            // A record overwritten while read: skip it.
            Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
            Err(e) => return Err(format!("/dev/kmsg: {e}")),
        }
    }
    Ok(lines.into_iter().collect::<Vec<_>>().join("\n"))
}

#[cfg(not(target_os = "linux"))]
fn kmsg_tail(_n: usize) -> Result<String, String> {
    Err("no kernel log on this platform".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The admin function's table as the reference deployment's kernel
    /// lays it out (columns padded to a fixed width; a block the function
    /// holds nothing in left blank).
    const RSRC: &str = "\
pcifunc     NPA         NIX0        SSO GROUP   SSOWS       TIM         CPT0
PF0
PF1         1           1
PF1:VF0     22          9
PF2         2           2
PF2:VF0                 10
PF3:VF2                 11-12,14
";

    #[test]
    fn a_row_is_cut_at_the_header_offsets() {
        assert_eq!(
            rsrc_lfs(RSRC, "PF1:VF0"),
            vec![
                ("NPA".to_string(), "22".to_string()),
                ("NIX0".into(), "9".into())
            ]
        );
        assert_eq!(
            rsrc_lfs(RSRC, "PF2:VF0"),
            vec![("NIX0".to_string(), "10".to_string())],
            "a blank NPA cell is no LF, not the next column's number"
        );
        assert!(rsrc_lfs(RSRC, "PF9:VF9").is_empty());
        assert!(rsrc_lfs("no table here", "PF1:VF0").is_empty());
    }

    #[test]
    fn lf_lists_expand() {
        assert_eq!(lf_numbers("9"), vec![9]);
        assert_eq!(lf_numbers("11-12,14"), vec![11, 12, 14]);
        assert!(lf_numbers("").is_empty());
        assert!(lf_numbers("9-1").is_empty(), "a backwards range is nothing");
    }

    #[test]
    fn blocks_map_to_their_debugfs_directories() {
        assert_eq!(block_dir("NIX0"), Some("nix"));
        assert_eq!(block_dir("NIX1"), Some("nix1"));
        assert_eq!(block_dir("NPA"), Some("npa"));
        assert_eq!(block_dir("SSO GROUP"), None);
    }

    #[test]
    fn a_vf_is_labelled_from_its_sysfs_links() {
        let root = std::env::temp_dir().join(format!("pf-qr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pf = root.join("0002:03:00.0");
        let vf = root.join("0002:03:00.1");
        std::fs::create_dir_all(&pf).unwrap();
        std::fs::create_dir_all(&vf).unwrap();
        std::os::unix::fs::symlink("../0002:03:00.0", vf.join("physfn")).unwrap();
        std::os::unix::fs::symlink("../0002:03:00.1", pf.join("virtfn0")).unwrap();
        assert_eq!(rvu_label(&root, "0002:03:00.1").as_deref(), Some("PF2:VF0"));
        assert_eq!(rvu_label(&root, "0002:03:00.0"), None, "a PF has no physfn");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_pf_is_labelled_from_its_bus() {
        assert_eq!(pf_label("0002:02:00.0").as_deref(), Some("PF1"));
        assert_eq!(pf_label("0002:07:00.0").as_deref(), Some("PF6"));
        assert_eq!(
            pf_label("0002:01:00.0"),
            None,
            "bus 1 is the admin function"
        );
        assert_eq!(pf_label("nonsense"), None);
    }

    /// The fields of a receive-queue context as the reference
    /// deployment's kernel prints them, for a queue that has lost its
    /// buffers.
    const RQ_CTX: &str = "\
=====rq_ctx for nixlf:0 and qidx:11 is=====
W0: wqe_aura \t\t\t0
W0: ena \t\t\t1
W1: lpb_aura \t\t\t11
W4: lpb_aura_drop \t\t2
W8: drop_octs \t\t\t1797047719
W9: drop_pkts \t\t\t14731528
W10: re_pkts \t\t\t0
";

    #[test]
    fn a_receive_queue_context_yields_its_drop_count() {
        assert_eq!(rq_drop_pkts(RQ_CTX), Some(14_731_528));
        assert_eq!(rq_drop_pkts("W10: re_pkts 0\n"), None);
        assert_eq!(rq_drop_pkts(""), None);
    }

    #[test]
    fn a_kernel_port_is_followed_to_its_nix_lf_and_queue_contexts() {
        let root = std::env::temp_dir().join(format!("pf-rq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (net, pci, dbg) = (root.join("net"), root.join("pci"), root.join("dbg"));
        for d in [
            &net.join("eth4"),
            &net.join("eth9"),
            &pci.join("0002:02:00.0"),
            &pci.join("0002:02:00.1"),
            &dbg,
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::os::unix::fs::symlink(pci.join("0002:02:00.0"), net.join("eth4/device")).unwrap();
        std::os::unix::fs::symlink(pci.join("0002:02:00.1"), net.join("eth9/device")).unwrap();
        std::os::unix::fs::symlink("../0002:02:00.0", pci.join("0002:02:00.1/physfn")).unwrap();
        std::fs::write(
            dbg.join("rsrc_alloc"),
            RSRC.replace("PF1         1           1", "PF1         0           7"),
        )
        .unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let mut read = |file: &Path, lf: u32, q: u32| {
            asked.borrow_mut().push((file.to_path_buf(), lf, q));
            Ok(RQ_CTX.replace("14731528", &(1000 + q).to_string()))
        };
        assert_eq!(
            kernel_rq_drops(&net, &dbg, "eth4", &[11, 13], &mut read),
            Ok(vec![(11, 1011), (13, 1013)])
        );
        assert_eq!(
            *asked.borrow(),
            vec![
                (dbg.join("nix/rq_ctx"), 7, 11),
                (dbg.join("nix/rq_ctx"), 7, 13)
            ],
            "PF1's NIX0 LF, not its NPA one"
        );
        let err = kernel_rq_drops(&net, &dbg, "eth9", &[0], &mut read).unwrap_err();
        assert!(err.contains("is a VF"), "{err}");
        let err = kernel_rq_drops(&net, &dbg, "eth0", &[0], &mut read).unwrap_err();
        assert!(err.contains("eth0/device"), "{err}");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_report_names_why_the_queues_and_each_part() {
        let fault = QueueFault {
            interface: "octeon1/0".into(),
            device: "pci/0002:03:00.1".into(),
            queue: "tx 0".into(),
            detail: "tx queue 0 is full and not draining (1024/1024 descriptors, twice 250 ms \
                     apart)"
                .into(),
        };
        let r = render(
            1_797_120_000,
            "port queues stopped moving",
            &[fault],
            &[
                Section::new("show errors", Ok("128363 no free tx slots".into())),
                Section::new("rvu rsrc_alloc", Err("No such file or directory".into())),
            ],
        );
        assert!(r.starts_with("# PacketFrame stuck port queue report\n"));
        assert!(r.contains("# why: port queues stopped moving\n"));
        assert!(r.contains("# stuck: octeon1/0 (pci/0002:03:00.1) tx queue 0 is full"));
        assert!(r.contains("===== show errors =====\n128363 no free tx slots\n"));
        assert!(r.contains("===== rvu rsrc_alloc =====\n(not read: No such file or directory)\n"));
        assert_eq!(file_name(1_797_120_000), "queues-1797120000.txt");
    }

    /// A kernel file that hands out `data` `step` bytes at a time and
    /// fails the test if it is ever offered less than `min_offer`: the
    /// `rsrc_alloc` handler writes its whole table whatever it is offered.
    struct Kernel {
        data: Vec<u8>,
        at: usize,
        step: usize,
        min_offer: usize,
        offers: Vec<usize>,
    }

    impl std::io::Read for Kernel {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.offers.push(buf.len());
            assert!(
                buf.len() >= self.min_offer,
                "offered {} bytes, the file writes {}",
                buf.len(),
                self.min_offer
            );
            let n = self.step.min(self.data.len() - self.at);
            buf[..n].copy_from_slice(&self.data[self.at..self.at + n]);
            self.at += n;
            Ok(n)
        }
    }

    #[test]
    fn every_read_is_offered_a_full_chunk() {
        // The cn9670's table: 25 fixed-width lines, 2,125 bytes in one go.
        let table = RSRC.repeat(400);
        let mut k = Kernel {
            data: table.clone().into_bytes(),
            at: 0,
            step: 2125,
            min_offer: 4096,
            offers: Vec::new(),
        };
        assert_eq!(read_large(&mut k, 4096).unwrap(), table);
        // Every call, the last (end of file) included, had the full chunk.
        assert!(k.offers.iter().all(|o| *o >= 4096), "{:?}", k.offers);
        assert!(k.offers.len() > 2, "the table took several reads");
    }

    #[test]
    fn a_reader_claiming_more_than_offered_is_an_error_not_a_panic() {
        struct Liar;
        impl std::io::Read for Liar {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(buf.len() + 2093)
            }
        }
        let e = read_large(&mut Liar, 32).unwrap_err();
        assert!(e.to_string().contains("bytes into 32 offered"), "{e}");
    }

    #[test]
    fn a_table_that_is_not_text_is_an_error() {
        let mut bytes: &[u8] = &[b'P', b'F', 0xff, b'\n'];
        let e = read_large(&mut bytes, 64).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn read_debugfs_reads_a_file_whole_and_names_a_missing_one() {
        let dir = std::env::temp_dir().join(format!("pf-dbgfs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("rsrc_alloc");
        std::fs::write(&file, RSRC).unwrap();
        assert_eq!(read_debugfs(&file).unwrap(), RSRC);
        let gone = dir.join("nope");
        assert!(read_debugfs(&gone).unwrap_err().contains("nope"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
