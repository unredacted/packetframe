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

use std::path::Path;

use crate::queue_health::QueueFault;

/// What VPP is asked, in order.
pub const VPP_COMMANDS: &[&str] = &[
    "show device debug",
    "show errors",
    "show hardware-interfaces detail",
    "show threads",
];

/// The RVU admin function's debugfs directory.
pub const RVU_DEBUGFS: &str = "/sys/kernel/debug/octeontx2";

/// Kernel log lines kept, from the end.
pub const KMSG_TAIL: usize = 300;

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
    let rsrc = std::fs::read_to_string(root.join("rsrc_alloc")).map_err(|e| e.to_string());
    let mut out = vec![Section::new("rvu rsrc_alloc", rsrc.clone())];
    let Ok(rsrc) = rsrc else {
        out.push(Section::new("kernel log", kmsg_tail(KMSG_TAIL)));
        return out;
    };
    let mut devices: Vec<&str> = faults
        .iter()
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

/// Select every context of `lf` in a debugfs context file and read it:
/// the admin function's own interface, `echo "<lf> all" > …; cat …`.
/// Selecting changes only what the file shows.
fn debugfs_ctx(file: &Path, lf: u32) -> Result<String, String> {
    std::fs::write(file, format!("{lf} all\n"))
        .map_err(|e| format!("selecting LF {lf} in {}: {e}", file.display()))?;
    std::fs::read_to_string(file).map_err(|e| format!("reading {}: {e}", file.display()))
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
}
