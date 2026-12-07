//! Whether VPP's ports can actually move packets: their queues' buffer
//! pools and send queues, read off `show device debug`.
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
//!   below zero on a healthy port and prints unsigned, so a working
//!   queue has been read at 4294958846 of 1024 (and that reading, judged
//!   as full, restarted a healthy VPP on 0.6.12).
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

use std::time::Duration;

/// How long after a full send queue it is read again.
pub const TX_RECHECK: Duration = Duration::from_millis(250);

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
}
