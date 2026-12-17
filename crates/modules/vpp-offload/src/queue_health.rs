//! Whether VPP's ports can actually move packets: their queues' buffer
//! pools and send queues, read off `show device debug` and `show
//! buffers`, and the send-queue errors VPP's NIC library logs.
//!
//! ## Why verify needs this
//!
//! A port whose buffer pool failed to initialise is admin-up, link-up
//! and holds every route the ledger expects — the dead-interface scan
//! and the FIB probes both pass — and it forwards nothing. On the
//! reference deployment (2026-12-07) VPP's octeon driver hit exactly
//! that after a starved NIC mailbox (`crate::mailbox_irqs`): the aura
//! inits for one port's queues failed, VPP logged `rx queue 0 aura not
//! filled completelly` and carried on, and that port came up with a
//! receive aura of limit 0 and a send queue full from its first second
//! (`no free tx slots`). Verify passed, steering went up, and the hosts
//! behind that port were unreachable for 1 h 37 min until a fresh VPP
//! happened to initialise the pool.
//!
//! ## What is checked
//!
//! - **A receive queue whose aura has limit 0.** The pool the driver
//!   fills the queue from was never enabled; nothing can be received.
//!   One reading is decisive: a working aura's limit is the queue size
//!   and never changes.
//! - **A send queue full on two readings** ([`TX_RECHECK`] apart).
//!   Completions are not coming back, so every packet routed out of the
//!   port is dropped at enqueue. One full reading is not enough — a
//!   burst can fill a healthy queue for a moment — so a full queue is
//!   read again before it is called stuck; a healthy one at line rate
//!   sits at a few dozen descriptors. Full means `n_enq` equal to
//!   `sq_nb_desc`, never above it: the octeon driver's count can run
//!   below zero and prints unsigned, so a working queue has been read at
//!   4294958846 of 1024 (and that reading, judged as full, restarted a
//!   healthy VPP on 0.6.12). A count below zero is not a fault, but it is
//!   a hazard: see "A send count below zero" below.
//! - **A send queue the NIC has disabled.** When a send queue is filled
//!   past the buffers the NIC gave it, the NIC raises `SQB_ALLOC_FAIL`
//!   and `LMT_ERR` on it and stops taking stores to it (`lmt_dis`). VPP
//!   is not told: it keeps handing the queue packets, the NIC drops each
//!   one without ever freeing its buffer, and the queue never works again
//!   in this VPP. VPP's NIC library logs the interrupt to stderr
//!   ([`nic_sq_errors`]), which is where it is read; one line is
//!   decisive, and is kept for the VPP's life ([`remember_sq_errors`]),
//!   since later output can push it out of the tail each scan reads.
//! - **A buffer pool almost empty** ([`buffer_faults`]): under
//!   [`BUFFERS_FREE_MIN_PERCENT`] of it free. A port's receive queue is
//!   refilled from the pool, so an empty pool stops receive on every port
//!   at once. Whatever holds the buffers, VPP forwards nothing until it
//!   gets them back, and a fresh VPP starts with a full pool. Judged by
//!   the steady watch only: one reading taken during a burst is not a
//!   fault, and verify has no persistence to tell the two apart.
//!
//! ## A send count below zero
//!
//! The octeon driver's normal send path bounds what it hands a send
//! queue only by its own count, `n_enq`: packets handed in, minus buffers
//! the NIC has freed back. It never asks the NIC how full the queue
//! really is (only the traffic-manager path does). The NIC frees every
//! segment of a chained packet, so each chained packet sent leaves the
//! count one lower per extra segment. Over days it runs below zero, and
//! from then on `size - n_enq` no longer bounds anything: a burst can
//! overfill the queue, and the NIC disables it (above).
//!
//! On the reference deployment that was the whole of two outages. On
//! 2026-12-12 one port's count had gone only a little below zero: the
//! queue was disabled, the count climbed back to the queue's size and
//! stopped there, and every packet routed out of that port was dropped
//! at enqueue (the full-send-queue check above). On 2026-12-16 the same
//! port's count stood near minus twenty million: nothing bounded it, VPP
//! handed the disabled queue every buffer it had, receive stopped on
//! every port, and the site forwarded nothing for six hours. Both VPPs'
//! stderr carried `NIX_SQINT_SQB_ALLOC_FAIL` and `NIX_SQINT_LMT_ERR,
//! errcode 6` for that queue.
//!
//! A count below zero is reported ([`negative_counts`]), once per queue
//! per VPP, so an operator can replace VPP at a quiet time. Below zero
//! means the printed `u32` has its top bit set. A count a little above
//! the size is not one: a driver that counts every segment of a chained
//! packet (vpp-unifi's build 39) reads up to a few hundred over the size
//! while a burst drains, and 0.7.0 reported that as a count near minus
//! 2^32. It is not
//! acted on: a VPP has run for days below zero without a burst to
//! overfill it, and a restart costs the reload's interruption.
//!
//! Only what the driver prints is judged. A driver that prints neither
//! line (anything but octeon today) is simply not checked, and a VPP
//! that refuses the command fails nothing.
//!
//! ## Why a fault is restart-worthy
//!
//! The pools and queues are created when VPP opens the device, and only
//! then: a fresh VPP creates them again, and that is what cleared the
//! incident. So unlike a dark port ([`crate::verify::DeadInterface`]),
//! which no restart can plug in, a queue fault is
//! [`crate::verify::VerifyOutcome::restart_worthy`]: the supervisor
//! tears VPP down and starts a fresh one under its usual backoff, with
//! traffic on the eBPF fast path meanwhile, instead of steering into a
//! port that drops it.
//!
//! ## While steered: [`QueueWatch`]
//!
//! Verify reads the queues once, when a VPP is new. A queue can also
//! stop on a VPP that has forwarded for days: on the reference
//! deployment (2026-12-12) one port's send queue sat at 1024 of 1024
//! on a VPP five days old, every packet routed out of that port was
//! dropped at enqueue (`no free tx slots`, ~13k/s), and nothing noticed
//! — no verify was due, the link was up, the FIB was right — until an
//! operator restarted VPP by hand. A fresh VPP cleared it, as the
//! module docs above say it would.
//!
//! So a steered VPP's queues are read again every [`WATCH_EVERY`], with
//! the same reading and the same two-look rule for a full send queue.
//! One scan is not enough to act on in steady state: a port that is
//! simply saturated can read full at both looks. A queue is called
//! stuck only once it has been faulty at every scan for
//! [`WATCH_PERSIST`] — a healthy queue at line rate drains between
//! scans ten seconds apart — and then the watch asks for a fresh VPP,
//! the restart an operator would order ([`crate::restart`]). It asks at
//! most once per [`WATCH_RESTART_GAP`]: a queue that fills again on
//! every fresh VPP is something a restart does not fix, and restarting
//! into it again and again would only add the reload's interruption to
//! the drops. Inside the gap the fault stays on the `ports` row.
//!
//! The buffer pool and the NIC's send-queue errors are read on the same
//! scans and follow the same rules. A disabled send queue stays disabled,
//! so it is faulty at every scan and is replaced once [`WATCH_PERSIST`]
//! has passed; a pool that a burst drew down refills between scans and
//! starts over, as a queue that drains does.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// How long after a full send queue it is read again.
pub const TX_RECHECK: Duration = Duration::from_millis(250);

/// How often a steered VPP's queues are read ([`QueueWatch`]).
pub const WATCH_EVERY: Duration = Duration::from_secs(10);

/// How long a queue must be faulty at every scan before [`QueueWatch`]
/// calls it stuck.
pub const WATCH_PERSIST: Duration = Duration::from_secs(20);

/// The least time between two restarts [`QueueWatch`] asks for.
pub const WATCH_RESTART_GAP: Duration = Duration::from_secs(15 * 60);

/// The command whose output [`parse`] reads.
pub const COMMAND: &str = "show device debug";

/// A receive queue's aura, from `aura: id 0x3 count 0 limit 1024 avail
/// 1024`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aura {
    pub id: u32,
    pub count: u32,
    pub limit: u32,
}

/// One queue as `show device debug` describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Queue {
    Rx {
        id: u32,
        aura: Option<Aura>,
    },
    /// `n_enq 0 sq_nb_desc 1024`: descriptors enqueued and not yet
    /// completed, out of the queue's size. `n_enq` above the size is the
    /// driver's count gone below zero, printed unsigned: not a fill level.
    Tx {
        id: u32,
        enq: Option<(u32, u32)>,
    },
}

/// One device's queues, with the interface each belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceQueues {
    /// `pci/0002:03:00.1`.
    pub device: String,
    /// `(interface, queue)`; the interface is the port's primary
    /// interface (`octeon1/0`), or the device name when none was given.
    pub queues: Vec<(String, Queue)>,
}

/// A queue that cannot pass traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueFault {
    pub interface: String,
    pub device: String,
    /// Which queue: `rx 0`, `tx 0`. With the device, what
    /// [`QueueWatch`] follows from scan to scan.
    pub queue: String,
    /// What is wrong, in a phrase: `rx queue 0 has no receive buffers
    /// (aura 0xe limit 0)`.
    pub detail: String,
}

impl std::fmt::Display for QueueFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({}) {}", self.interface, self.device, self.detail)
    }
}

/// The value after `key` in a whitespace-separated `key value` line.
fn field<'a>(words: &[&'a str], key: &str) -> Option<&'a str> {
    words.windows(2).find(|w| w[0] == key).map(|w| w[1])
}

fn number(s: &str) -> Option<u32> {
    match s.strip_prefix("0x") {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => s.parse().ok(),
    }
}

/// The text between the first pair of single quotes.
fn quoted(line: &str) -> Option<&str> {
    let start = line.find('\'')? + 1;
    let len = line[start..].find('\'')?;
    Some(&line[start..start + len])
}

/// Read `show device debug`. Lines it does not know are skipped, so a
/// driver or VPP version that prints more, less or differently yields
/// fewer queues, never a wrong one.
pub fn parse(text: &str) -> Vec<DeviceQueues> {
    let mut out: Vec<DeviceQueues> = Vec::new();
    let mut interface: Option<String> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("device '") {
            if let Some(name) = quoted(line) {
                out.push(DeviceQueues {
                    device: name.to_string(),
                    queues: Vec::new(),
                });
                interface = None;
            }
            continue;
        }
        let Some(dev) = out.last_mut() else {
            continue;
        };
        if line.starts_with("Port ") {
            interface = None;
        } else if line.starts_with("Interface assigned, primary interface name is ") {
            interface = quoted(line).map(str::to_string);
        } else if let Some(rest) = line
            .strip_prefix("RX queue ")
            .or_else(|| line.strip_prefix("TX queue "))
        {
            let Some(id) = rest.strip_suffix(':').and_then(number) else {
                continue;
            };
            let iface = interface.clone().unwrap_or_else(|| dev.device.clone());
            let q = if line.starts_with("RX") {
                Queue::Rx { id, aura: None }
            } else {
                Queue::Tx { id, enq: None }
            };
            dev.queues.push((iface, q));
        } else if line.starts_with("aura: ") {
            let w: Vec<&str> = line.split_whitespace().collect();
            let aura = (|| {
                Some(Aura {
                    id: number(field(&w, "id")?)?,
                    count: number(field(&w, "count")?)?,
                    limit: number(field(&w, "limit")?)?,
                })
            })();
            if let Some((_, Queue::Rx { aura: slot, .. })) = dev.queues.last_mut() {
                *slot = aura;
            }
        } else if line.starts_with("n_enq ") {
            let w: Vec<&str> = line.split_whitespace().collect();
            let enq = (|| {
                Some((
                    number(field(&w, "n_enq")?)?,
                    number(field(&w, "sq_nb_desc")?)?,
                ))
            })();
            if let Some((_, Queue::Tx { enq: slot, .. })) = dev.queues.last_mut() {
                *slot = enq;
            }
        }
    }
    out
}

/// Exactly at the queue's size. Above it is a count that went below
/// zero (see the module docs), which says nothing about the ring.
fn full((enq, size): (u32, u32)) -> bool {
    size > 0 && enq == size
}

/// Whether any send queue reads full: the cue to read again after
/// [`TX_RECHECK`] before judging.
pub fn tx_suspect(devs: &[DeviceQueues]) -> bool {
    devs.iter()
        .flat_map(|d| &d.queues)
        .any(|(_, q)| matches!(q, Queue::Tx { enq: Some(e), .. } if full(*e)))
}

/// The faults in `first`, with send queues judged stuck only when
/// `second` (a later reading) shows the same queue full too. Without a
/// second reading no send queue is judged.
pub fn faults(first: &[DeviceQueues], second: Option<&[DeviceQueues]>) -> Vec<QueueFault> {
    let mut out = Vec::new();
    for d in first {
        for (iface, q) in &d.queues {
            match q {
                Queue::Rx { id, aura: Some(a) } if a.limit == 0 => out.push(QueueFault {
                    interface: iface.clone(),
                    device: d.device.clone(),
                    queue: format!("rx {id}"),
                    detail: format!(
                        "rx queue {id} has no receive buffers (aura {:#x} limit 0: its buffer \
                         pool was never initialised)",
                        a.id
                    ),
                }),
                Queue::Tx { id, enq: Some(e) } if full(*e) => {
                    let again = second
                        .and_then(|s| s.iter().find(|x| x.device == d.device))
                        .and_then(|x| {
                            x.queues.iter().find_map(|(_, q)| match q {
                                Queue::Tx {
                                    id: i,
                                    enq: Some(e2),
                                } if i == id => Some(*e2),
                                _ => None,
                            })
                        });
                    if let Some(e2) = again.filter(|e2| full(*e2)) {
                        out.push(QueueFault {
                            interface: iface.clone(),
                            device: d.device.clone(),
                            queue: format!("tx {id}"),
                            detail: format!(
                                "tx queue {id} is full and not draining ({}/{} descriptors, \
                                 twice {} ms apart)",
                                e2.0,
                                e2.1,
                                TX_RECHECK.as_millis()
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    out
}

/// The command whose output [`parse_buffers`] reads.
pub const BUFFERS_COMMAND: &str = "show buffers";

/// A buffer pool with less than this share of its buffers free (on the
/// free list or in the threads' caches) is a fault ([`buffer_faults`]).
/// A healthy VPP uses a few percent at line rate; the outage this exists
/// for had 0 free and under 1% cached.
pub const BUFFERS_FREE_MIN_PERCENT: u64 = 5;

/// One pool from `show buffers`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufferPool {
    pub name: String,
    pub total: u64,
    pub avail: u64,
    pub cached: u64,
}

/// Read `show buffers`: the header names the columns, so a VPP that adds
/// or moves one is still read by name. Some names are two words (`Pool
/// Name`, `Data Size`) and every value one, so a column is found by its
/// place counted from the end of the line, where the counts sit. Rows
/// that do not have a number in every needed column are skipped.
pub fn parse_buffers(text: &str) -> Vec<BufferPool> {
    let mut cols: Option<(usize, usize, usize)> = None;
    let mut out = Vec::new();
    for line in text.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.first() == Some(&"Pool") && w.get(1) == Some(&"Name") {
            let from_end = |k: &str| w.iter().position(|x| *x == k).map(|i| w.len() - 1 - i);
            cols = (|| Some((from_end("Total")?, from_end("Avail")?, from_end("Cached")?)))();
            continue;
        }
        let Some((t, a, c)) = cols else {
            continue;
        };
        let n = |back: usize| {
            w.len()
                .checked_sub(1 + back)
                .and_then(|i| w.get(i))
                .and_then(|s| s.parse::<u64>().ok())
        };
        if let (Some(name), Some(total), Some(avail), Some(cached)) = (w.first(), n(t), n(a), n(c))
        {
            out.push(BufferPool {
                name: (*name).to_string(),
                total,
                avail,
                cached,
            });
        }
    }
    out
}

/// Pools with less than [`BUFFERS_FREE_MIN_PERCENT`] of their buffers
/// free, as faults. Keyed on the pool, so [`QueueWatch`] follows each
/// from scan to scan like a queue.
pub fn buffer_faults(pools: &[BufferPool]) -> Vec<QueueFault> {
    pools
        .iter()
        .filter(|p| p.total > 0 && (p.avail + p.cached) * 100 < p.total * BUFFERS_FREE_MIN_PERCENT)
        .map(|p| QueueFault {
            interface: "vpp".to_string(),
            device: format!("buffer-pool/{}", p.name),
            queue: "buffers".to_string(),
            detail: format!(
                "buffer pool {} is exhausted ({} free and {} cached of {}): no receive queue can \
                 be refilled, so no port receives",
                p.name, p.avail, p.cached, p.total
            ),
        })
        .collect()
}

/// A send-queue error VPP's NIC library logged: which PF and VF, which
/// send queue, and the interrupt it raised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqError {
    pub pf: u32,
    pub vf: u32,
    pub sq: u32,
    /// `NIX_SQINT_LMT_ERR, errcode 6`, `NIX_SQINT_SQB_ALLOC_FAIL`.
    pub what: String,
}

/// Whether an interrupt leaves the send queue disabled. `LMT_ERR` is the
/// one that sets `lmt_dis`; `SQB_ALLOC_FAIL` comes with it when the
/// queue was overfilled, and `MNQ_ERR` and `SEND_ERR` stop the queue's
/// metadescriptor engine. All four need a fresh queue.
fn disables(what: &str) -> bool {
    ["LMT_ERR", "SQB_ALLOC_FAIL", "MNQ_ERR", "SEND_ERR"]
        .iter()
        .any(|k| what.contains(&format!("NIX_SQINT_{k}")))
}

/// The send-queue errors in VPP's stderr, from the NIC library's
/// interrupt lines:
///
/// ```text
/// vpp[1]: oct/roc: nix_lf_q_irq():269 Queue_intr=0x1 qintx=0 pf=2, vf=0
/// vpp[1]: oct/roc: nix_lf_q_irq():315 SQ=0 NIX_SQINT_LMT_ERR, errcode 6
/// vpp[1]: oct/roc: nix_lf_q_irq():332 SQ=0 NIX_SQINT_SQB_ALLOC_FAIL
/// ```
///
/// Each `SQ=` line belongs to the `pf=, vf=` named before it. A line
/// without that is skipped: an error that cannot be put on a port is not
/// acted on.
pub fn nic_sq_errors(log: &str) -> Vec<SqError> {
    let mut at: Option<(u32, u32)> = None;
    let mut out = Vec::new();
    for line in log.lines() {
        if !line.contains("nix_lf_q_irq") {
            continue;
        }
        if let (Some(pf), Some(vf)) = (after(line, "pf="), after(line, "vf=")) {
            at = Some((pf, vf));
            continue;
        }
        let Some(rest) = line.split("SQ=").nth(1) else {
            continue;
        };
        let (Some((pf, vf)), Some(sq)) = (at, leading_number(rest)) else {
            continue;
        };
        let what = rest
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .trim()
            .to_string();
        if what.starts_with("NIX_SQINT_") {
            out.push(SqError { pf, vf, sq, what });
        }
    }
    out
}

/// Fold one scan's send-queue errors into those kept for the VPP whose
/// pid is `pid` (`kept`: that pid and its errors). Another pid is a
/// fresh VPP with fresh queues: what was kept is dropped first. An error
/// already kept is not added again.
pub fn remember_sq_errors(kept: &mut (i32, Vec<SqError>), pid: i32, seen: Vec<SqError>) {
    if kept.0 != pid {
        *kept = (pid, Vec::new());
    }
    for e in seen {
        if !kept.1.contains(&e) {
            kept.1.push(e);
        }
    }
}

/// The number right after `key` (`pf=2,` → 2).
fn after(line: &str, key: &str) -> Option<u32> {
    leading_number(line.split(key).nth(1)?)
}

fn leading_number(s: &str) -> Option<u32> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s[..end].parse().ok()
}

/// The send queues the NIC has disabled, as faults on the port they
/// belong to. A port is VPP's VF 0 of a PF; its device is
/// `pci/<domain>:<bus>:00.1` and the PF's number is its bus less one
/// ([`crate::queue_report::pf_label`]). An error for a VF or PF no port
/// in `devs` matches is dropped.
pub fn sq_disabled_faults(devs: &[DeviceQueues], errors: &[SqError]) -> Vec<QueueFault> {
    let mut out: Vec<QueueFault> = Vec::new();
    for e in errors.iter().filter(|e| disables(&e.what)) {
        let Some(d) = devs.iter().find(|d| {
            let bdf = d.device.strip_prefix("pci/").unwrap_or(&d.device);
            crate::queue_report::pf_label(bdf).as_deref() == Some(&format!("PF{}", e.pf))
                && bdf.rsplit('.').next().and_then(|f| f.parse::<u32>().ok()) == Some(e.vf + 1)
        }) else {
            continue;
        };
        let queue = format!("tx {}", e.sq);
        if let Some(f) = out
            .iter_mut()
            .find(|f| f.device == d.device && f.queue == queue)
        {
            if !f.detail.contains(&e.what) {
                f.detail = f.detail.replacen(")", &format!("; {})", e.what), 1);
            }
            continue;
        }
        let iface = d
            .queues
            .iter()
            .map(|(i, _)| i.clone())
            .next()
            .unwrap_or_else(|| d.device.clone());
        out.push(QueueFault {
            interface: iface,
            device: d.device.clone(),
            queue,
            detail: format!(
                "tx queue {} was disabled by the NIC ({}): it sends nothing again, and every \
                 packet routed into it is lost with its buffer",
                e.sq, e.what
            ),
        });
    }
    out
}

/// The smallest printed `n_enq` that is a count below zero: the top bit
/// of the driver's `u32`.
pub const NEGATIVE_FROM: u32 = 1 << 31;

/// A send queue whose driver count has gone below zero (module docs, "A
/// send count below zero").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegativeCount {
    pub interface: String,
    pub device: String,
    pub queue: u32,
    /// The count as the driver meant it: below zero.
    pub count: i64,
    pub size: u32,
}

/// The send queues whose count is below zero: printed unsigned, so its
/// top bit is set. A count above the size but under 2^31 is a queue
/// draining a burst, not a negative one (module docs).
pub fn negative_counts(devs: &[DeviceQueues]) -> Vec<NegativeCount> {
    devs.iter()
        .flat_map(|d| {
            d.queues.iter().filter_map(move |(iface, q)| match q {
                Queue::Tx {
                    id,
                    enq: Some((enq, size)),
                } if *size > 0 && *enq >= NEGATIVE_FROM => Some(NegativeCount {
                    interface: iface.clone(),
                    device: d.device.clone(),
                    queue: *id,
                    count: i64::from(*enq) - (1i64 << 32),
                    size: *size,
                }),
                _ => None,
            })
        })
        .collect()
}

/// What one scan read: the faults, and the hazards to report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueScan {
    pub faults: Vec<QueueFault>,
    pub negative: Vec<NegativeCount>,
}

/// What one [`QueueWatch`] scan concluded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchVerdict {
    /// Nothing faulty, or nothing faulty for long enough yet.
    Clear,
    /// Faulty for [`WATCH_PERSIST`] at every scan: replace VPP. The
    /// watch has recorded the restart as asked for.
    Restart(Vec<QueueFault>),
    /// Stuck as above, but a restart was asked for less than
    /// [`WATCH_RESTART_GAP`] ago: reported, not acted on.
    Held(Vec<QueueFault>),
}

/// Follows a steered VPP's queues from scan to scan and decides when a
/// fault has lasted long enough to replace VPP (module docs, "While
/// steered"). Pure: the caller does the reading and the restart.
#[derive(Debug, Default)]
pub struct QueueWatch {
    last_scan: Option<Instant>,
    /// When each faulty queue, `(device, queue)`, was first seen faulty
    /// in the current unbroken run of scans.
    since: HashMap<(String, String), Instant>,
    /// The faults that have lasted [`WATCH_PERSIST`], as last scanned.
    stuck: Vec<QueueFault>,
    last_restart: Option<Instant>,
}

impl QueueWatch {
    /// Whether a scan is due.
    pub fn due(&self, now: Instant) -> bool {
        self.last_scan
            .is_none_or(|t| now.saturating_duration_since(t) >= WATCH_EVERY)
    }

    /// Take one scan's faults. A queue missing from them has recovered
    /// and starts over; one present in every scan for [`WATCH_PERSIST`]
    /// is stuck.
    pub fn observe(&mut self, now: Instant, faults: Vec<QueueFault>) -> WatchVerdict {
        self.last_scan = Some(now);
        let keys: Vec<(String, String)> = faults
            .iter()
            .map(|f| (f.device.clone(), f.queue.clone()))
            .collect();
        self.since.retain(|k, _| keys.contains(k));
        for k in keys {
            self.since.entry(k).or_insert(now);
        }
        self.stuck = faults
            .into_iter()
            .filter(|f| {
                self.since
                    .get(&(f.device.clone(), f.queue.clone()))
                    .is_some_and(|t| now.saturating_duration_since(*t) >= WATCH_PERSIST)
            })
            .collect();
        if self.stuck.is_empty() {
            return WatchVerdict::Clear;
        }
        let held = self
            .last_restart
            .is_some_and(|t| now.saturating_duration_since(t) < WATCH_RESTART_GAP);
        if held {
            return WatchVerdict::Held(self.stuck.clone());
        }
        self.last_restart = Some(now);
        WatchVerdict::Restart(self.stuck.clone())
    }

    /// VPP is not steered (or is being replaced): what was seen belongs
    /// to a VPP that is no longer carrying traffic, so the runs start
    /// over. The restart gap is kept — it is about the port, not the
    /// process.
    pub fn reset(&mut self) {
        self.last_scan = None;
        self.since.clear();
        self.stuck.clear();
    }

    /// The faults that have lasted long enough to be called stuck, as
    /// of the last scan: what the `ports` row reports.
    pub fn stuck(&self) -> &[QueueFault] {
        &self.stuck
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two ports as the reference deployment printed them during the
    /// incident: octeon0/0 healthy, octeon1/0 with a dead receive aura
    /// and a stuck send queue (trimmed to the lines that matter, plus
    /// some the parser must skip).
    const INCIDENT: &str = "\
device 'pci/0002:02:00.1':
  Driver is 'octeon', bus is 'pci', description is 'Marvell Octeon Resource Virtualization Unit VF'
  Port 0:
    Hardware Address is 28:70:4e:00:00:01, 1 RX queues (max 64), 1 TX queues (max 64)
    Link state is up, speed is 25 Gbps
    Interface assigned, primary interface name is 'octeon0/0', RX node is 'octeon0/0-rx'
    RX queue 0:
      Size is 1024, buffer pool index is 0
      Polling thread is 1, enabled, started, polling mode
      n_enq 873 cq_nb_desc 1024
      aura: id 0x6 count 151 limit 1024 avail 873
    TX queue 0:
      Size is 1024
      Used by threads 0-5
      n_enq 47 sq_nb_desc 1024 io_addr 0xffffb3460800 lmt_addr 0xffffb3160000
device 'pci/0002:03:00.1':
  Driver is 'octeon', bus is 'pci', description is 'Marvell Octeon Resource Virtualization Unit VF'
  Port 0:
    Interface assigned, primary interface name is 'octeon1/0', RX node is 'octeon1/0-rx'
    RX queue 0:
      n_enq 1024 cq_nb_desc 1024
      aura: id 0xe count 0 limit 0 avail 0
    TX queue 0:
      n_enq 1024 sq_nb_desc 1024 io_addr 0xffffb13e0800 lmt_addr 0xffffb10e0000
";

    #[test]
    fn the_incident_output_parses_per_port() {
        let d = parse(INCIDENT);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].device, "pci/0002:02:00.1");
        assert_eq!(
            d[0].queues,
            vec![
                (
                    "octeon0/0".to_string(),
                    Queue::Rx {
                        id: 0,
                        aura: Some(Aura {
                            id: 6,
                            count: 151,
                            limit: 1024
                        })
                    }
                ),
                (
                    "octeon0/0".to_string(),
                    Queue::Tx {
                        id: 0,
                        enq: Some((47, 1024))
                    }
                ),
            ]
        );
        assert_eq!(
            d[1].queues[0],
            (
                "octeon1/0".to_string(),
                Queue::Rx {
                    id: 0,
                    aura: Some(Aura {
                        id: 14,
                        count: 0,
                        limit: 0
                    })
                }
            ),
            "the receive queue's own `n_enq … cq_nb_desc` line is not a send queue's"
        );
    }

    #[test]
    fn a_dead_receive_pool_is_a_fault_on_one_reading() {
        let d = parse(INCIDENT);
        let f = faults(&d, None);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].interface, "octeon1/0");
        assert_eq!(f[0].device, "pci/0002:03:00.1");
        assert!(f[0].detail.contains("rx queue 0") && f[0].detail.contains("0xe"));
    }

    #[test]
    fn a_full_send_queue_is_stuck_only_when_a_second_reading_agrees() {
        let d = parse(INCIDENT);
        assert!(tx_suspect(&d));
        let f = faults(&d, Some(&d));
        assert_eq!(f.len(), 2);
        assert!(f[1].detail.starts_with("tx queue 0 is full"));

        // Drained by the second reading: a burst, not a fault.
        let drained = INCIDENT.replace("n_enq 1024 sq_nb_desc", "n_enq 12 sq_nb_desc");
        let f = faults(&d, Some(&parse(&drained)));
        assert_eq!(f.len(), 1, "only the dead receive pool: {f:?}");
    }

    #[test]
    fn a_count_above_the_queue_size_is_not_a_full_queue() {
        // Two healthy ports as a working VPP printed them: the driver's
        // count below zero, printed unsigned, and moving between readings.
        let healthy = INCIDENT.replace("count 0 limit 0 avail 0", "count 32 limit 1024 avail 992");
        let first = healthy.replace("n_enq 1024 sq_nb_desc", "n_enq 4294958846 sq_nb_desc");
        let second = healthy.replace("n_enq 1024 sq_nb_desc", "n_enq 4294958188 sq_nb_desc");
        let (a, b) = (parse(&first), parse(&second));
        assert!(!tx_suspect(&a));
        assert!(faults(&a, Some(&b)).is_empty());
        // Even read the same twice.
        assert!(faults(&a, Some(&a)).is_empty());
    }

    #[test]
    fn a_healthy_box_has_no_faults() {
        let healthy = INCIDENT
            .replace("count 0 limit 0 avail 0", "count 32 limit 1024 avail 992")
            .replace("n_enq 1024 sq_nb_desc", "n_enq 20 sq_nb_desc");
        let d = parse(&healthy);
        assert!(!tx_suspect(&d));
        assert!(faults(&d, None).is_empty());
    }

    #[test]
    fn output_without_queue_detail_judges_nothing() {
        // A driver that prints no aura/n_enq lines, a refused command's
        // message, and nothing at all.
        let other = "device 'pci/0000:01:00.0':\n  Driver is 'iavf'\n  Port 0:\n    \
                     Interface assigned, primary interface name is 'eth0'\n    RX queue 0:\n      \
                     Size is 512\n    TX queue 0:\n      Size is 512\n";
        for text in [other, "show device: unknown input `debug'", ""] {
            let d = parse(text);
            assert!(!tx_suspect(&d));
            assert!(faults(&d, Some(&d)).is_empty(), "{text}");
        }
    }

    /// The 2026-12-12 reading: a healthy receive pool, the send queue
    /// stuck at its size on a long-running VPP.
    fn stuck_tx() -> Vec<QueueFault> {
        let text = INCIDENT.replace("count 0 limit 0 avail 0", "count 16 limit 1024 avail 1008");
        let d = parse(&text);
        let f = faults(&d, Some(&d));
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].queue, "tx 0");
        f
    }

    #[test]
    fn faults_name_their_queue() {
        let f = faults(&parse(INCIDENT), Some(&parse(INCIDENT)));
        let q: Vec<&str> = f.iter().map(|f| f.queue.as_str()).collect();
        assert_eq!(q, ["rx 0", "tx 0"]);
    }

    #[test]
    fn a_queue_stuck_at_every_scan_for_the_persist_time_asks_for_one_restart() {
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        assert!(w.due(t0));
        assert_eq!(w.observe(t0, stuck_tx()), WatchVerdict::Clear);
        assert!(
            w.stuck().is_empty(),
            "one scan is not steady-state evidence"
        );
        assert!(!w.due(t0 + WATCH_EVERY / 2));
        let t1 = t0 + WATCH_EVERY;
        assert!(w.due(t1));
        assert_eq!(w.observe(t1, stuck_tx()), WatchVerdict::Clear);
        let t2 = t0 + WATCH_PERSIST;
        match w.observe(t2, stuck_tx()) {
            WatchVerdict::Restart(f) => {
                assert_eq!(f.len(), 1);
                assert_eq!(f[0].interface, "octeon1/0");
            }
            other => panic!("expected a restart, got {other:?}"),
        }
        assert_eq!(w.stuck().len(), 1, "reported on the ports row");
        // Still stuck on the next scan: reported, and no second restart.
        let t3 = t2 + WATCH_EVERY;
        assert!(matches!(w.observe(t3, stuck_tx()), WatchVerdict::Held(_)));
    }

    #[test]
    fn a_queue_that_drains_between_scans_starts_over() {
        // A saturated port can read full at both looks of one scan; a
        // healthy one drains by the next.
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        w.observe(t0, stuck_tx());
        w.observe(t0 + WATCH_EVERY, Vec::new());
        assert_eq!(
            w.observe(t0 + WATCH_PERSIST, stuck_tx()),
            WatchVerdict::Clear,
            "the run was broken by the clean scan"
        );
        assert_eq!(
            w.observe(t0 + WATCH_PERSIST + WATCH_EVERY, stuck_tx()),
            WatchVerdict::Clear
        );
        assert!(matches!(
            w.observe(t0 + 2 * WATCH_PERSIST, stuck_tx()),
            WatchVerdict::Restart(_)
        ));
    }

    #[test]
    fn the_restart_gap_holds_a_second_restart_and_then_lets_it_through() {
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        w.observe(t0, stuck_tx());
        assert!(matches!(
            w.observe(t0 + WATCH_PERSIST, stuck_tx()),
            WatchVerdict::Restart(_)
        ));
        // The fresh VPP steers, and the queue sticks again.
        w.reset();
        let t1 = t0 + WATCH_PERSIST + Duration::from_secs(120);
        w.observe(t1, stuck_tx());
        assert!(
            matches!(
                w.observe(t1 + WATCH_PERSIST, stuck_tx()),
                WatchVerdict::Held(_)
            ),
            "inside the gap: reported, not restarted"
        );
        let t2 = t0 + WATCH_PERSIST + WATCH_RESTART_GAP;
        assert!(matches!(
            w.observe(t2, stuck_tx()),
            WatchVerdict::Restart(_)
        ));
    }

    #[test]
    fn reset_forgets_the_runs_and_the_report() {
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        w.observe(t0, stuck_tx());
        w.observe(t0 + WATCH_PERSIST, stuck_tx());
        assert!(!w.stuck().is_empty());
        w.reset();
        assert!(w.stuck().is_empty());
        assert!(w.due(t0 + WATCH_PERSIST), "a reset watch scans at once");
        assert_eq!(
            w.observe(t0 + WATCH_PERSIST, stuck_tx()),
            WatchVerdict::Clear,
            "a new run, not the old one"
        );
    }

    #[test]
    fn a_healthy_scan_is_clear() {
        let mut w = QueueWatch::default();
        assert_eq!(w.observe(Instant::now(), Vec::new()), WatchVerdict::Clear);
        assert!(w.stuck().is_empty());
    }

    /// `show buffers` as the reference deployment's VPP printed it with
    /// its pool exhausted (2026-12-16), and healthy after a restart.
    const BUFFERS_EXHAUSTED: &str = "\
Pool Name            Index NUMA  Size  Data Size  Total  Avail  Cached   Used  
default-numa-0         0     0   2304     2048   220752    0     1887   218865 
";
    const BUFFERS_HEALTHY: &str = "\
Pool Name            Index NUMA  Size  Data Size  Total  Avail  Cached   Used  
default-numa-0         0     0   2304     2048   220752 214837    970    4945  
";

    #[test]
    fn buffers_parse_by_column_name() {
        assert_eq!(
            parse_buffers(BUFFERS_EXHAUSTED),
            vec![BufferPool {
                name: "default-numa-0".into(),
                total: 220752,
                avail: 0,
                cached: 1887,
            }]
        );
        assert!(parse_buffers("no such command\n").is_empty());
    }

    #[test]
    fn an_exhausted_pool_is_a_fault_and_a_healthy_one_is_not() {
        let f = buffer_faults(&parse_buffers(BUFFERS_EXHAUSTED));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].device, "buffer-pool/default-numa-0");
        assert!(
            f[0].detail.contains("0 free and 1887 cached of 220752"),
            "{}",
            f[0].detail
        );
        assert!(buffer_faults(&parse_buffers(BUFFERS_HEALTHY)).is_empty());
        // At the threshold exactly it is not yet a fault.
        let edge = BufferPool {
            name: "p".into(),
            total: 100,
            avail: 3,
            cached: 2,
        };
        assert!(buffer_faults(std::slice::from_ref(&edge)).is_empty());
        let under = BufferPool { avail: 2, ..edge };
        assert_eq!(buffer_faults(&[under]).len(), 1);
    }

    /// VPP's stderr from both outages (2026-12-12 and 2026-12-16), with a
    /// line the parser must skip.
    const SQ_DISABLED_LOG: &str = "\
vpp[1]: interface: hw_add_del_mac_address: vnet_dev_port_err: pci/0002:02:00.1 port 0: already exists
vpp[1]: oct/roc: nix_lf_q_irq():269 Queue_intr=0x1 qintx=0 pf=2, vf=0
vpp[1]: oct/roc: nix_lf_q_irq():283 RQ=0 NIX_RQINT_DROP
vpp[1]: oct/roc: nix_lf_q_irq():298 CQ=0 NIX_CQERRINT_WR_FULL
vpp[1]: oct/roc: nix_lf_q_irq():315 SQ=0 NIX_SQINT_LMT_ERR, errcode 6
vpp[1]: oct/roc: nix_lf_q_irq():332 SQ=0 NIX_SQINT_SQB_ALLOC_FAIL
vpp[1]: received signal SIGTERM, PC 0xffff8f99f22c
";

    #[test]
    fn the_nic_send_queue_errors_parse_with_their_port() {
        assert_eq!(
            nic_sq_errors(SQ_DISABLED_LOG),
            vec![
                SqError {
                    pf: 2,
                    vf: 0,
                    sq: 0,
                    what: "NIX_SQINT_LMT_ERR, errcode 6".into(),
                },
                SqError {
                    pf: 2,
                    vf: 0,
                    sq: 0,
                    what: "NIX_SQINT_SQB_ALLOC_FAIL".into(),
                },
            ]
        );
        assert!(
            nic_sq_errors("vpp[1]: SQ=0 NIX_SQINT_LMT_ERR\n").is_empty(),
            "no port named"
        );
        assert!(nic_sq_errors("").is_empty());
    }

    #[test]
    fn a_disabled_send_queue_is_a_fault_on_its_port() {
        let devs = parse(INCIDENT);
        let f = sq_disabled_faults(&devs, &nic_sq_errors(SQ_DISABLED_LOG));
        assert_eq!(f.len(), 1, "both interrupts are one queue: {f:?}");
        // PF2 is bus 03: the second device, octeon1/0.
        assert_eq!(f[0].device, "pci/0002:03:00.1");
        assert_eq!(f[0].interface, "octeon1/0");
        assert_eq!(f[0].queue, "tx 0");
        assert!(f[0].detail.contains("LMT_ERR"), "{}", f[0].detail);
        assert!(f[0].detail.contains("SQB_ALLOC_FAIL"), "{}", f[0].detail);
    }

    #[test]
    fn an_error_for_no_known_port_or_a_harmless_one_is_dropped() {
        let devs = parse(INCIDENT);
        let other = [SqError {
            pf: 9,
            vf: 0,
            sq: 0,
            what: "NIX_SQINT_LMT_ERR, errcode 6".into(),
        }];
        assert!(sq_disabled_faults(&devs, &other).is_empty());
        let harmless = [SqError {
            pf: 2,
            vf: 0,
            sq: 0,
            what: "NIX_SQINT_SOMETHING_NEW".into(),
        }];
        assert!(sq_disabled_faults(&devs, &harmless).is_empty());
    }

    #[test]
    fn a_disabled_queue_is_replaced_after_the_persist_time() {
        let devs = parse(INCIDENT);
        let errs = nic_sq_errors(SQ_DISABLED_LOG);
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        assert_eq!(
            w.observe(t0, sq_disabled_faults(&devs, &errs)),
            WatchVerdict::Clear
        );
        assert!(matches!(
            w.observe(t0 + WATCH_PERSIST, sq_disabled_faults(&devs, &errs)),
            WatchVerdict::Restart(_)
        ));
    }

    #[test]
    fn counts_above_the_size_are_negative_counts() {
        let text = "\
device 'pci/0002:03:00.1':
  Port 0:
    Interface assigned, primary interface name is 'octeon1/0', RX node is 'octeon1/0-rx'
    TX queue 0:
      n_enq 4274970260 sq_nb_desc 1024 io_addr 0x1 lmt_addr 0x2
device 'pci/0002:04:00.1':
  Port 0:
    Interface assigned, primary interface name is 'octeon3/0', RX node is 'octeon3/0-rx'
    TX queue 0:
      n_enq 59 sq_nb_desc 1024 io_addr 0x1 lmt_addr 0x2
";
        let n = negative_counts(&parse(text));
        assert_eq!(
            n,
            vec![NegativeCount {
                interface: "octeon1/0".into(),
                device: "pci/0002:03:00.1".into(),
                queue: 0,
                count: -19_997_036,
                size: 1024,
            }]
        );
        assert!(
            negative_counts(&parse(INCIDENT)).is_empty(),
            "full is not negative"
        );
    }

    #[test]
    fn a_count_draining_a_burst_above_the_size_is_not_negative() {
        // Build 39 counts every segment: 1114 of 1024 mid-burst, seen on
        // a cn9670, was reported by 0.7.0 as -4294966182.
        let at = |enq: u32| {
            format!(
                "device 'pci/0002:05:00.1':\n  Port 0:\n    Interface assigned, primary \
                 interface name is 'octeon1/0', RX node is 'octeon1/0-rx'\n    TX queue 0:\n      \
                 n_enq {enq} sq_nb_desc 1024 io_addr 0x1 lmt_addr 0x2\n"
            )
        };
        for enq in [1025, 1114, 1184, i32::MAX as u32] {
            assert!(negative_counts(&parse(&at(enq))).is_empty(), "{enq}");
        }
        let n = negative_counts(&parse(&at(NEGATIVE_FROM)));
        assert_eq!(n[0].count, i64::from(i32::MIN));
        // Build 33 after 200,000 two-segment packets: -199,970.
        let n = negative_counts(&parse(&at(4_294_767_326)));
        assert_eq!(n[0].count, -199_970);
        let n = negative_counts(&parse(&at(u32::MAX)));
        assert_eq!(n[0].count, -1);
    }

    #[test]
    fn send_queue_errors_are_kept_for_the_life_of_the_vpp() {
        let errs = nic_sq_errors(SQ_DISABLED_LOG);
        let mut kept = (0, Vec::new());
        remember_sq_errors(&mut kept, 7, errs.clone());
        assert_eq!(kept.1.len(), 2);
        // The lines left the tail VPP's output is read from: still kept,
        // and not doubled when they are read again.
        remember_sq_errors(&mut kept, 7, Vec::new());
        assert_eq!(kept.1, errs);
        remember_sq_errors(&mut kept, 7, errs.clone());
        assert_eq!(kept.1.len(), 2);
        let devs = parse(INCIDENT);
        let t0 = Instant::now();
        let mut w = QueueWatch::default();
        w.observe(t0, sq_disabled_faults(&devs, &kept.1));
        remember_sq_errors(&mut kept, 7, Vec::new());
        assert!(
            matches!(
                w.observe(t0 + WATCH_PERSIST, sq_disabled_faults(&devs, &kept.1)),
                WatchVerdict::Restart(_)
            ),
            "the queue is still disabled once its lines are gone from the tail"
        );
        // A fresh VPP starts with nothing kept.
        remember_sq_errors(&mut kept, 8, Vec::new());
        assert!(kept.1.is_empty());
    }
}
