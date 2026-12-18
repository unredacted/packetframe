//! Member ports that are losing or regaining their link: why VPP's
//! binary API may go quiet without VPP being wedged.
//!
//! ## Why
//!
//! On the reference NIC, VPP's octeon driver talks to the admin function
//! through the same mailbox as the kernel's PF driver. When a member
//! port loses carrier, the kernel reconfigures that port's LMAC, and on
//! an SFP28 cage the platform's SFP auto-detect keeps re-opening the
//! port at another speed (25G, 10G, 25G, ...) for as long as the link is
//! down, every 10 to 25 s. Each re-open runs an SMQ flush in the admin
//! function (`nix_smq_flush: CGX TX drain`). On a dead link, with VPP's
//! VF still holding transmit work on that LMAC, the drain waits out its
//! timeout. VPP's main thread, which answers the binary API, can be
//! queued behind it in a mailbox request for seconds.
//!
//! The reference deployment lost a far-end switch four times in one
//! afternoon. Each time, 50 to 70 s into the outage, VPP's API stayed
//! silent for 1.8 to 2.6 s, landing on such a flush, and the wedge
//! detector's 1.5 s budget tore down a steered VPP. Nothing was gained:
//! the dead port carried nothing either way, the other ports were still
//! forwarding, and the replacement VPP could not even initialise the
//! dead port's VF until the link was back (`roc_nix_dev_init: Invalid
//! parameter`), so it failed its first convergence and backed off. Each
//! teardown cost a 60 s reload and, on a box whose verify then waited
//! on an unresolved transit next hop, over an hour of steering.
//!
//! ## What it does
//!
//! Each pass, the carrier and `carrier_changes` of every member port
//! are read from sysfs. A port is **settling** while:
//!
//! - it lost carrier while this watch was looking and is still down, for
//!   up to [`DOWN_WINDOW`] after the loss, or
//! - its carrier changed in the last [`UP_GRACE`] (a link that has just
//!   come back bounces, and the re-open that follows it flushes too).
//!
//! While any port is settling, the wedge detector uses the relaxed
//! budget [`crate::liveness::LINK_SETTLE_PING_BUDGET`] instead of the
//! steady 1.5 s. See [`crate::liveness::budget_for`].
//!
//! ## What it does not do
//!
//! A port found down at the first look is NOT settling, however long it
//! stays down: a member that has never had a link (an unused port left
//! in the config, an empty cage, an HA standby's admin-down WAN) would
//! otherwise relax the budget for the life of the process. Only a loss
//! this watch saw happen counts. A port taken admin-down while watched
//! is a loss like any other: the NIC flushes it the same way. A port
//! whose sysfs files cannot be read is left out.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long after a port loses carrier it still counts as settling, if
/// it stays down. Long enough to cover a far-end outage while the SFP
/// auto-detect keeps re-opening the port; bounded so that a port that
/// dies for good gives the wedge detector its steady budget back.
pub const DOWN_WINDOW: Duration = Duration::from_secs(60 * 60);

/// How long a port counts as settling after any change of its carrier.
pub const UP_GRACE: Duration = Duration::from_secs(30);

/// One port's link, as sysfs reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortLink {
    /// `carrier`: 1 = link. False for a netdev that is not running.
    pub carrier: bool,
    /// `carrier_changes`: how many times carrier has changed since the
    /// netdev was created.
    pub changes: u64,
}

/// A port that is settling, and why: for the journal, the event log and
/// the wedge report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settling {
    pub port: String,
    /// The port has no carrier now.
    pub down: bool,
    /// Since the change that made it settle.
    pub since: Duration,
}

impl std::fmt::Display for Settling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.down {
            write!(
                f,
                "{} lost carrier {} s ago",
                self.port,
                self.since.as_secs()
            )
        } else {
            write!(
                f,
                "{} carrier changed {} s ago",
                self.port,
                self.since.as_secs()
            )
        }
    }
}

/// What the watch knows about one port.
#[derive(Debug, Clone, Copy)]
struct Seen {
    last: PortLink,
    /// When this watch saw the port lose carrier, while it is still down.
    lost_at: Option<Instant>,
    /// When this watch last saw its carrier change.
    changed_at: Option<Instant>,
}

/// The watch: where to read, which ports, and what it has seen.
#[derive(Debug)]
pub struct LinkWatch {
    sysfs_net: PathBuf,
    ports: Vec<String>,
    seen: BTreeMap<String, Seen>,
    /// The port the last pass reported settling, so that a change of
    /// episode is said once, not every pass.
    reported: Option<String>,
}

impl LinkWatch {
    pub fn new(sysfs_net: PathBuf, ports: Vec<String>) -> Self {
        Self {
            sysfs_net,
            ports,
            seen: BTreeMap::new(),
            reported: None,
        }
    }

    /// Read every member port and say whether one is settling.
    pub fn tick(&mut self, now: Instant) -> Option<Settling> {
        let links: Vec<(String, Option<PortLink>)> = self
            .ports
            .iter()
            .map(|p| (p.clone(), read_link(&self.sysfs_net, p)))
            .collect();
        let settling = self.observe(now, &links);
        self.report(&settling);
        settling
    }

    /// The pure half of [`Self::tick`]: take one reading of each port and
    /// say which port, if any, is settling. When several are, the one
    /// that changed most recently.
    pub fn observe(
        &mut self,
        now: Instant,
        links: &[(String, Option<PortLink>)],
    ) -> Option<Settling> {
        for (port, link) in links {
            let Some(link) = *link else { continue };
            match self.seen.get_mut(port) {
                // First look: a baseline, not a change. A port already
                // down has not been seen losing anything.
                None => {
                    self.seen.insert(
                        port.clone(),
                        Seen {
                            last: link,
                            lost_at: None,
                            changed_at: None,
                        },
                    );
                }
                Some(s) => {
                    // A counter that went backwards is a netdev
                    // re-created under the same name: a change too.
                    let changed = link.carrier != s.last.carrier || link.changes != s.last.changes;
                    if changed {
                        s.changed_at = Some(now);
                        if link.carrier {
                            s.lost_at = None;
                        } else if s.lost_at.is_none() || s.last.carrier {
                            s.lost_at = Some(now);
                        }
                    }
                    s.last = link;
                }
            }
        }
        // Only ports read THIS pass take part in the verdict. A port that
        // has vanished or stopped answering keeps its history (a later
        // read still sees the loss it had), but it must not hold the
        // budget relaxed for the rest of the window on a stale reading.
        links
            .iter()
            .filter(|(_, link)| link.is_some())
            .filter_map(|(port, _)| settling_of(port, self.seen.get(port)?, now))
            .min_by_key(|s| s.since)
    }

    /// Say when a port starts or stops settling, once each.
    fn report(&mut self, settling: &Option<Settling>) {
        use packetframe_common::events::{self as event_log, kind as event_kind};
        let now_port = settling.as_ref().map(|s| s.port.clone());
        if now_port == self.reported {
            return;
        }
        match settling {
            Some(s) => {
                tracing::warn!(
                    port = %s.port,
                    down = s.down,
                    budget_ms = crate::liveness::LINK_SETTLE_PING_BUDGET.as_millis() as u64,
                    "a member port's link changed; VPP's API may stall behind the NIC's \
                     reconfiguration of it, so the wedge budget is relaxed while it settles"
                );
                event_log::Event::warn(crate::MODULE_NAME, event_kind::PORT_LINK_SETTLING)
                    .field("port", s.port.as_str())
                    .field("down", s.down)
                    .field(
                        "budget_ms",
                        crate::liveness::LINK_SETTLE_PING_BUDGET.as_millis() as u64,
                    )
                    .emit();
            }
            None => {
                tracing::info!(
                    port = self.reported.as_deref().unwrap_or(""),
                    "member port links settled; the wedge budget is back to its steady value"
                );
                event_log::Event::info(crate::MODULE_NAME, event_kind::PORT_LINK_SETTLED)
                    .field("port", self.reported.as_deref().unwrap_or(""))
                    .emit();
            }
        }
        self.reported = now_port;
    }
}

fn settling_of(port: &str, s: &Seen, now: Instant) -> Option<Settling> {
    if let Some(lost) = s.lost_at {
        let since = now.saturating_duration_since(lost);
        if !s.last.carrier && since <= DOWN_WINDOW {
            return Some(Settling {
                port: port.to_string(),
                down: true,
                since,
            });
        }
    }
    let changed = s.changed_at?;
    let since = now.saturating_duration_since(changed);
    (since <= UP_GRACE).then(|| Settling {
        port: port.to_string(),
        down: !s.last.carrier,
        since,
    })
}

/// `carrier` and `carrier_changes` from `<sysfs_net>/<iface>/`.
///
/// A netdev that is not running (admin-down, or caught mid re-open)
/// answers `carrier` with `EINVAL` but still counts `carrier_changes`;
/// it has no link, so it reads as carrier down. A port taken down, or
/// re-opened by the platform, flushes in the NIC just as a lost link
/// does. `None` only when `carrier_changes` cannot be read: no such port.
pub fn read_link(sysfs_net: &std::path::Path, iface: &str) -> Option<PortLink> {
    let read = |f: &str| std::fs::read_to_string(sysfs_net.join(iface).join(f)).ok();
    let changes = read("carrier_changes")?.trim().parse().ok()?;
    let carrier = read("carrier").is_some_and(|c| c.trim() == "1");
    Some(PortLink { carrier, changes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(base: Instant, s: u64) -> Instant {
        base + Duration::from_secs(s)
    }

    fn link(carrier: bool, changes: u64) -> Option<PortLink> {
        Some(PortLink { carrier, changes })
    }

    fn one(w: &mut LinkWatch, now: Instant, port: &str, l: Option<PortLink>) -> Option<Settling> {
        w.observe(now, &[(port.to_string(), l)])
    }

    fn watch() -> LinkWatch {
        LinkWatch::new(PathBuf::from("/nonexistent"), vec![])
    }

    #[test]
    fn a_port_down_at_the_first_look_never_settles() {
        // The unused member that has never had a link: relaxing the
        // budget for it would relax it for the life of the process.
        let t = Instant::now();
        let mut w = watch();
        for s in [0, 1, 60, 3600, 7200] {
            assert_eq!(one(&mut w, at(t, s), "eth0", link(false, 1)), None);
        }
    }

    #[test]
    fn a_loss_seen_happening_settles_until_the_window_ends_if_it_stays_down() {
        let t = Instant::now();
        let mut w = watch();
        assert_eq!(one(&mut w, t, "eth5", link(true, 24)), None);
        let s = one(&mut w, at(t, 10), "eth5", link(false, 25)).unwrap();
        assert!(s.down);
        assert_eq!(s.since, Duration::ZERO);
        // The wedges came 50-70 s into the outage, and the SFP
        // auto-detect keeps re-opening the port long after that.
        let s = one(&mut w, at(t, 10 + 71), "eth5", link(false, 25)).unwrap();
        assert_eq!(s.since, Duration::from_secs(71));
        assert!(one(
            &mut w,
            at(t, 10 + DOWN_WINDOW.as_secs()),
            "eth5",
            link(false, 25)
        )
        .is_some());
        assert_eq!(
            one(
                &mut w,
                at(t, 11 + DOWN_WINDOW.as_secs()),
                "eth5",
                link(false, 25)
            ),
            None,
            "a port dead for good gives the steady budget back"
        );
    }

    #[test]
    fn a_link_that_comes_back_settles_for_the_grace_then_stops() {
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        one(&mut w, at(t, 1), "eth5", link(false, 25));
        let s = one(&mut w, at(t, 100), "eth5", link(true, 26)).unwrap();
        assert!(!s.down);
        assert!(one(
            &mut w,
            at(t, 100 + UP_GRACE.as_secs()),
            "eth5",
            link(true, 26)
        )
        .is_some());
        assert_eq!(
            one(
                &mut w,
                at(t, 101 + UP_GRACE.as_secs()),
                "eth5",
                link(true, 26)
            ),
            None
        );
    }

    #[test]
    fn a_bounce_between_two_reads_is_still_a_change() {
        // Down and up again inside one pass: carrier reads the same, the
        // counter does not.
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        let s = one(&mut w, at(t, 1), "eth5", link(true, 26)).unwrap();
        assert!(!s.down);
    }

    #[test]
    fn a_flap_while_down_keeps_the_original_loss_time() {
        // Bounces during the outage restart the grace, but the down
        // window still counts from the first loss, so a port that flaps
        // forever does not relax the budget forever.
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        one(&mut w, at(t, 1), "eth5", link(false, 25));
        // Counter moved, carrier still down: a re-open while down.
        let s = one(&mut w, at(t, 40), "eth5", link(false, 27)).unwrap();
        assert!(s.down);
        assert_eq!(s.since, Duration::from_secs(39));
    }

    #[test]
    fn a_recreated_netdev_counts_as_a_change() {
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        assert!(one(&mut w, at(t, 1), "eth5", link(true, 1)).is_some());
    }

    #[test]
    fn an_unreadable_port_is_left_out_and_keeps_what_was_seen() {
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        assert_eq!(one(&mut w, at(t, 1), "eth5", None), None);
        assert!(one(&mut w, at(t, 2), "eth5", link(false, 25)).is_some());
    }

    #[test]
    fn a_port_that_stops_answering_after_a_loss_does_not_hold_the_budget() {
        let t = Instant::now();
        let mut w = watch();
        one(&mut w, t, "eth5", link(true, 24));
        assert!(one(&mut w, at(t, 1), "eth5", link(false, 25)).is_some());
        // Gone from sysfs: not settling, though the loss is recent.
        assert_eq!(one(&mut w, at(t, 2), "eth5", None), None);
        // Back and still down: the loss it had is still the one counted.
        let s = one(&mut w, at(t, 60), "eth5", link(false, 25)).unwrap();
        assert_eq!(s.since, Duration::from_secs(59));
    }

    #[test]
    fn with_several_settling_the_latest_change_is_named() {
        let t = Instant::now();
        let mut w = watch();
        let both = |a: Option<PortLink>, b: Option<PortLink>| {
            vec![("eth4".to_string(), a), ("eth5".to_string(), b)]
        };
        w.observe(t, &both(link(true, 2), link(true, 24)));
        w.observe(at(t, 1), &both(link(false, 3), link(true, 24)));
        let s = w
            .observe(at(t, 5), &both(link(false, 3), link(false, 25)))
            .unwrap();
        assert_eq!(s.port, "eth5");
    }

    #[test]
    fn read_link_reads_sysfs_and_refuses_what_it_cannot_read() {
        let dir = std::env::temp_dir().join(format!("pf-link-watch-{}", std::process::id()));
        let port = dir.join("eth5");
        std::fs::create_dir_all(&port).unwrap();
        std::fs::write(port.join("carrier"), "1\n").unwrap();
        std::fs::write(port.join("carrier_changes"), "30\n").unwrap();
        assert_eq!(
            read_link(&dir, "eth5"),
            Some(PortLink {
                carrier: true,
                changes: 30
            })
        );
        // Admin-down: `carrier` refuses, the counter still answers.
        std::fs::remove_file(port.join("carrier")).unwrap();
        assert_eq!(
            read_link(&dir, "eth5"),
            Some(PortLink {
                carrier: false,
                changes: 30
            })
        );
        std::fs::remove_file(port.join("carrier_changes")).unwrap();
        assert_eq!(read_link(&dir, "eth5"), None);
        assert_eq!(read_link(&dir, "eth9"), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn settling_says_what_happened() {
        let s = Settling {
            port: "eth5".into(),
            down: true,
            since: Duration::from_secs(71),
        };
        assert_eq!(s.to_string(), "eth5 lost carrier 71 s ago");
    }
}
