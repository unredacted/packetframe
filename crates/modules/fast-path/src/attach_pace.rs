//! When an attach waits `attach-settle-time` (SPEC.md §11.8).
//!
//! The hazard the wait exists for is a bridge seeing two of its ports
//! change state inside one STP reconvergence window, which has caused L2
//! loops. So an attach waits only where that can happen:
//!
//! - before attaching a port whose bridge master already had a port
//!   attached by this start, until `attach-settle-time` has passed since
//!   that attach; and
//! - after an attach that disturbed its link, until `attach-settle-time`
//!   has passed, whatever is attached next: a native attach (the driver
//!   reconfigures, and its link may drop after the attach returns), or
//!   one across which the link's `carrier_changes` counter moved or could
//!   not be read.
//!
//! Every other attach goes straight on: a generic or tc attach to a port
//! outside any bridge, or the first port of each bridge. Before 0.6.7
//! every attach after the first waited, which cost a gateway with five
//! unbridged generic-XDP ports twenty of the first twenty-two seconds of
//! a start.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Why an attach waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettleReason {
    /// An earlier attach went to another port of this bridge.
    SharedBridge { bridge: String, after: String },
    /// An earlier attach disturbed its own link.
    LinkDisturbed { iface: String },
}

/// The settle decisions of one start's attach sequence.
#[derive(Debug)]
pub struct AttachPacer {
    settle: Duration,
    /// Bridge master → the last port of it attached, and when.
    bridges: HashMap<String, (String, Instant)>,
    /// The last attach that disturbed its link, and when it finished.
    disturbed: Option<(String, Instant)>,
}

impl AttachPacer {
    pub fn new(settle: Duration) -> Self {
        Self {
            settle,
            bridges: HashMap::new(),
            disturbed: None,
        }
    }

    /// How long the attach of a port under `master` (`None`: not a bridge
    /// port) must still wait at `now`, and why; `None` to go straight on.
    /// The longer of the two waits when both apply.
    pub fn wait_before(
        &self,
        master: Option<&str>,
        now: Instant,
    ) -> Option<(Duration, SettleReason)> {
        if self.settle.is_zero() {
            return None;
        }
        let remaining = |at: Instant| {
            self.settle
                .saturating_sub(now.saturating_duration_since(at))
        };
        let bridge = master
            .and_then(|m| self.bridges.get_key_value(m))
            .map(|(m, (after, at))| {
                (
                    remaining(*at),
                    SettleReason::SharedBridge {
                        bridge: m.clone(),
                        after: after.clone(),
                    },
                )
            });
        let disturbed = self.disturbed.as_ref().map(|(iface, at)| {
            (
                remaining(*at),
                SettleReason::LinkDisturbed {
                    iface: iface.clone(),
                },
            )
        });
        [bridge, disturbed]
            .into_iter()
            .flatten()
            .filter(|(d, _)| !d.is_zero())
            .max_by_key(|(d, _)| *d)
    }

    /// Record a finished attach of `iface` (under `master`) at `at`.
    pub fn attached(&mut self, iface: &str, master: Option<&str>, disturbed: bool, at: Instant) {
        if let Some(m) = master {
            self.bridges.insert(m.to_string(), (iface.to_string(), at));
        }
        if disturbed {
            self.disturbed = Some((iface.to_string(), at));
        }
    }
}

/// The bridge (or bond, or other) master `iface` is enslaved to, by
/// name; `None` when it has none.
pub fn master_of(iface: &str) -> Option<String> {
    let target = std::fs::read_link(format!("/sys/class/net/{iface}/master")).ok()?;
    target
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
}

/// `iface`'s `carrier_changes` counter: how many times its carrier has
/// gone up or down since the device was created. `None` if unreadable.
pub fn carrier_changes(iface: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/sys/class/net/{iface}/carrier_changes"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// Whether an attach disturbed the link, from its counter before and
/// after. An unreadable counter on either side counts as disturbed:
/// nothing then shows the link stayed up.
pub fn disturbed(before: Option<u64>, after: Option<u64>) -> bool {
    match (before, after) {
        (Some(b), Some(a)) => a != b,
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(5);

    #[test]
    fn unbridged_quiet_attaches_never_wait() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(S);
        for (i, iface) in ["eth1", "eth2", "eth3", "eth4", "eth5"].iter().enumerate() {
            let now = t0 + Duration::from_millis(150 * i as u64);
            assert_eq!(p.wait_before(None, now), None, "{iface}");
            p.attached(iface, None, false, now);
        }
    }

    #[test]
    fn a_second_port_of_one_bridge_waits_out_the_settle_from_the_first() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(S);
        assert_eq!(p.wait_before(Some("br0"), t0), None);
        p.attached("eth2", Some("br0"), false, t0);
        // Another bridge and an unbridged port go straight on.
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(p.wait_before(Some("br1"), t1), None);
        p.attached("eth4", Some("br1"), false, t1);
        assert_eq!(p.wait_before(None, t1), None);
        // br0's second port waits what is left of the settle since eth2.
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(
            p.wait_before(Some("br0"), t2),
            Some((
                Duration::from_secs(3),
                SettleReason::SharedBridge {
                    bridge: "br0".into(),
                    after: "eth2".into()
                }
            ))
        );
        // Once the settle has passed, nothing is left to wait.
        assert_eq!(p.wait_before(Some("br0"), t0 + S), None);
    }

    #[test]
    fn the_wait_is_from_the_bridges_latest_attach() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(S);
        p.attached("eth2", Some("br0"), false, t0);
        let t1 = t0 + S;
        p.attached("eth3", Some("br0"), false, t1);
        let w = p.wait_before(Some("br0"), t1 + Duration::from_secs(1));
        assert_eq!(
            w,
            Some((
                Duration::from_secs(4),
                SettleReason::SharedBridge {
                    bridge: "br0".into(),
                    after: "eth3".into()
                }
            ))
        );
    }

    #[test]
    fn a_disturbed_link_holds_the_next_attach_whatever_it_is() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(S);
        p.attached("eth1", None, true, t0);
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(
            p.wait_before(None, t1),
            Some((
                Duration::from_secs(4),
                SettleReason::LinkDisturbed {
                    iface: "eth1".into()
                }
            ))
        );
        assert_eq!(p.wait_before(None, t0 + S), None);
    }

    #[test]
    fn the_longer_wait_wins() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(S);
        p.attached("eth2", Some("br0"), false, t0);
        let t1 = t0 + Duration::from_secs(2);
        p.attached("eth1", None, true, t1);
        let (d, why) = p.wait_before(Some("br0"), t1).unwrap();
        assert_eq!(d, S);
        assert_eq!(
            why,
            SettleReason::LinkDisturbed {
                iface: "eth1".into()
            }
        );
    }

    #[test]
    fn zero_settle_never_waits() {
        let t0 = Instant::now();
        let mut p = AttachPacer::new(Duration::ZERO);
        p.attached("eth2", Some("br0"), true, t0);
        assert_eq!(p.wait_before(Some("br0"), t0), None);
    }

    #[test]
    fn an_unreadable_counter_counts_as_disturbed() {
        assert!(!disturbed(Some(4), Some(4)));
        assert!(disturbed(Some(4), Some(6)));
        assert!(disturbed(None, Some(4)));
        assert!(disturbed(Some(4), None));
    }
}
