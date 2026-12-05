//! Member ports that are administratively down: kept out of the ntuple
//! work until they come up, and taken out of it again when they go down.
//!
//! ## Why
//!
//! The vendor driver answers every ntuple ioctl with `EOPNOTSUPP` while
//! its netdev is not running (`otx2_get_rxnfc` and `otx2_set_rxnfc` test
//! `netif_running`). So on a port that is admin-down the rule table
//! cannot be read, `steer-capacity` cannot be applied (it reads the table
//! first), and no rule can be installed, read back or removed. Before
//! this module, one such port failed the whole of vpp-offload's start,
//! for the life of the process: an HA standby whose platform keeps its
//! WAN admin-down while passive ran the fast path alone.
//!
//! ## What a waiting port gets
//!
//! Everything that does not need the ntuple table, exactly as an up port
//! does: its VF is created and handed to VPP, its interface is created
//! and configured, and its routes resolve like any other member's. The
//! driver creates a VF on a down PF (measured on the reference NIC:
//! `sriov_numvfs` takes 1 with the PF down, and the VF binds), so VPP's
//! interfaces and its worker placement are the same whichever ports
//! happen to be up at start. That keeps the late step small: only the
//! rule table, capacity and steering wait.
//!
//! What waits: `steer-capacity` for the port, its rule table, and its
//! steering target. The port is left out of the plan, so the budget is
//! the other ports' free slots, and the steering never touches it: no
//! insert, no read-back audit, no removal of anything the ledger
//! records there. Rules a port already held when it went down stay
//! recorded and stay in the driver (it keeps them across a down/up),
//! and the next plan reclaims them like any of the module's own rules.
//!
//! ## When it comes up
//!
//! The supervision loop checks the admin state of every member port
//! every [`CHECK_EVERY`]. A waiting port that reads up is brought in:
//! `steer-capacity` is applied to it, the steering is planned again
//! from the live config and allowlist (its table read now), and the
//! plan is applied the way a reload's is, from `Ready` or `Steered`. A
//! steer already wanted (`steer-at-start`, or one in place) takes the
//! port in at once; the staging state stays unsteered, as it does for
//! any reload that did not move the lever. A plan the loop cannot take
//! yet (VPP still converging) or cannot make (the budget) is tried again
//! every [`REPLAN_EVERY`].
//!
//! ## When it goes down
//!
//! The port is waiting again: the steering leaves it alone from that
//! moment, and the link gate, which reads VPP's view of the member,
//! keeps refusing a steer while routes egress it. No plan is made on the
//! way down: the other ports' rules have no reason to move.
//!
//! ## When its bridge changes under it
//!
//! A steering port's plan also depends on the kernel bridge: the MACs
//! frames to the router arrive with on it (the bridge's, once it is a
//! member) and, on a `vlans all` trunk, which of its `v6-divert` VLANs
//! the bridge carries. An HA standby's trunks sit outside the bridge
//! until it takes over, so a plan made there names the port's own MAC
//! and no v6 VLAN, and would stay that way. The watch therefore keeps
//! each steering port's [`PortShape`] (master, tagged VLANs, receive
//! MACs), read every [`SHAPE_EVERY`], and owes a plan when one changes,
//! exactly as for a port coming up. The loop takes it only once VPP can
//! receive what it diverts: the VF accepts every receive MAC and each
//! diverted VLAN has its subinterface ([`PortWatch::needs`]); until
//! then it is tried again every [`SOON`].

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How often the admin state of the member ports is read.
pub const CHECK_EVERY: Duration = Duration::from_secs(1);

/// How often a plan that could not be made or taken is tried again.
pub const REPLAN_EVERY: Duration = Duration::from_secs(30);

/// How often each steering port's bridge shape is read.
pub const SHAPE_EVERY: Duration = Duration::from_secs(2);

/// How soon a plan VPP is not ready for yet is tried again: VPP follows
/// a new VLAN or bridge MAC at its next placement pass, seconds away.
pub const SOON: Duration = Duration::from_secs(2);

/// What a steering port's plan reads from the kernel bridge: its master,
/// the VLANs the bridge carries tagged on it, and the MACs frames to the
/// router arrive with on it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortShape {
    pub master: Option<String>,
    pub tagged: Vec<u16>,
    pub macs: Vec<[u8; 6]>,
}

/// `IFF_UP` from `include/uapi/linux/if.h`.
const IFF_UP: u32 = 0x1;

/// Whether `iface` is administratively up, from
/// `<sysfs_net>/<iface>/flags`.
///
/// The admin flag and not carrier: the driver refuses the ntuple ioctls
/// on a netdev that is not running, which is the admin state. A port
/// that is up without carrier answers them, and is the link gate's
/// business, not this module's.
pub fn admin_up_in(sysfs_net: &Path, iface: &str) -> Result<bool, String> {
    let path = sysfs_net.join(iface).join("flags");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let t = text.trim();
    let flags = u32::from_str_radix(t.trim_start_matches("0x"), 16)
        .map_err(|e| format!("{}: {t:?} is not a flags word ({e})", path.display()))?;
    Ok(flags & IFF_UP != 0)
}

/// The ports among `ports` that read admin-down now. A port whose flags
/// cannot be read is NOT counted as down: it gets the ordinary path,
/// whose ioctl then reports what is wrong with it.
pub fn down_ports(sysfs_net: &Path, ports: &[&str]) -> Vec<String> {
    ports
        .iter()
        .filter(|p| matches!(admin_up_in(sysfs_net, p), Ok(false)))
        .map(|p| p.to_string())
        .collect()
}

/// Whether a failed rule-table read on `iface` is the down port's
/// refusal rather than a fault: the port reads admin-down now.
///
/// Asked AFTER the read failed, so a port that went down between the
/// admin check and the ioctl is treated as waiting too, not as a start
/// that fails.
pub fn table_refused_while_down(sysfs_net: &Path, iface: &str) -> bool {
    matches!(admin_up_in(sysfs_net, iface), Ok(false))
}

/// What the supervision loop needs from the module to bring a port in.
///
/// A trait so the loop's handling is tested without a NIC: production
/// is [`crate::LivePorts`]. The config is the watch's, passed in: the
/// one the steering the loop holds was planned from
/// ([`PortWatch::set_config`]).
pub trait PortService {
    /// [`admin_up_in`] for one member port.
    fn admin_up(&self, port: &str) -> Result<bool, String>;
    /// The port's [`PortShape`] now; `None` when it cannot be read, which
    /// is not evidence of a change.
    fn shape(&self, _port: &str) -> Option<PortShape> {
        None
    }
    /// Apply `steer-capacity` to a port that just came up. Advisory, as
    /// at attach: a short table is logged and the plan says the rest.
    fn ensure_capacity(&self, cfg: &crate::VppOffloadConfig, port: &str);
    /// Plan the steering from `cfg` and the live allowlist, leaving out
    /// the ports in `waiting`.
    fn plan(
        &self,
        cfg: &crate::VppOffloadConfig,
        waiting: &BTreeSet<String>,
    ) -> Result<crate::SteeringInputs, String>;
}

/// A change in a port's admin state, as one check saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// The port went admin-down: it waits from now.
    Down(String),
    /// A waiting port came up: it is to be brought in.
    Up(String),
    /// A steering port's bridge shape changed (it joined or left the
    /// bridge, or its VLANs or receive MACs moved): planned again.
    Reshaped(String),
}

/// The loop's watch over the member ports' admin state.
pub struct PortWatch {
    service: Box<dyn PortService>,
    /// The config of the steering target the loop holds: what a port
    /// coming up is planned from, and which waiting ports steer.
    ///
    /// The loop's, not the module's. A reload's config is adopted here
    /// when the loop takes its request, in the same step as its target,
    /// so a plan for a port coming up can never be drawn from a config
    /// older than the target it replaces (or newer than one the loop
    /// refused).
    cfg: crate::VppOffloadConfig,
    /// Every member port, in config order.
    ports: Vec<String>,
    /// The ports out of the ntuple work now.
    waiting: BTreeSet<String>,
    last_check: Option<Instant>,
    /// A port came up (or a plan failed) and the steering has not taken
    /// a plan with it in yet: `Some(not before)`.
    replan_at: Option<Instant>,
    /// The last reason a plan could not be made or taken, so it is
    /// warned once, not every [`REPLAN_EVERY`].
    replan_failing: Option<String>,
    /// The last flags read error, likewise.
    read_failing: Option<String>,
    /// Each steering port's bridge shape as last read; a port missing
    /// here has not been read yet.
    shapes: std::collections::BTreeMap<String, PortShape>,
    last_shape_check: Option<Instant>,
}

impl PortWatch {
    /// `waiting` is what attach found down: the ports it planned
    /// without. `cfg` is the config attach planned from.
    pub fn new(
        service: Box<dyn PortService>,
        cfg: crate::VppOffloadConfig,
        ports: Vec<String>,
        waiting: &[String],
    ) -> Self {
        let mut w = Self {
            service,
            cfg,
            ports,
            waiting: waiting.iter().cloned().collect(),
            last_check: None,
            replan_at: None,
            replan_failing: None,
            read_failing: None,
            shapes: std::collections::BTreeMap::new(),
            last_shape_check: None,
        };
        // The shape attach planned from: read as close to its plan as
        // the watch can be.
        for port in w.steering_ports() {
            if let Some(shape) = w.service.shape(&port) {
                w.shapes.insert(port, shape);
            }
        }
        w
    }

    /// The `steer on` ports, in config order.
    fn steering_ports(&self) -> Vec<String> {
        self.cfg
            .ports
            .iter()
            .filter(|l| l.2)
            .map(|l| l.0.clone())
            .collect()
    }

    /// `v6-divert` VLANs of `vlans all` steering ports that the bridge
    /// does not carry on them yet, one line per port: left out of the
    /// plan until it does ([`crate::VppOffloadConfig::v6_steering`]).
    pub fn v6_waiting(&self) -> Vec<String> {
        self.steering_ports()
            .into_iter()
            .filter_map(|p| {
                let shape = self.shapes.get(&p)?;
                let vids = self.cfg.v6_divert_waiting(&p, &shape.tagged);
                (!vids.is_empty()).then(|| {
                    format!(
                        "{p} vlan {}",
                        vids.iter()
                            .map(|v| v.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                })
            })
            .collect()
    }

    /// What VPP must have before a plan drawn from the shapes now can be
    /// taken: per steering port in service, the receive MACs its VF must
    /// accept and the `v6-divert` VLANs its subinterfaces must exist for.
    /// A port not read yet asks nothing.
    pub fn needs(&self) -> Vec<(String, Vec<[u8; 6]>, Vec<u16>)> {
        use packetframe_common::config::VppV6Divert;
        self.steering_ports()
            .into_iter()
            .filter(|p| !self.waiting.contains(p))
            .filter_map(|p| {
                let shape = self.shapes.get(&p)?;
                let vids = match self.cfg.v6_divert.iter().find(|(i, _)| *i == p) {
                    Some((_, VppV6Divert::Vlans(v))) => v
                        .iter()
                        .copied()
                        .filter(|v| shape.tagged.contains(v))
                        .collect(),
                    _ => Vec::new(),
                };
                Some((p, shape.macs.clone(), vids))
            })
            .collect()
    }

    /// The ports waiting now, in name order.
    pub fn waiting(&self) -> Vec<String> {
        self.waiting.iter().cloned().collect()
    }

    /// The waiting ports the config asks to steer: what the steering
    /// must not read as "nothing to steer".
    pub fn waiting_to_steer(&self) -> Vec<String> {
        self.waiting
            .iter()
            .filter(|p| self.cfg.ports.iter().any(|l| &l.0 == *p && l.2))
            .cloned()
            .collect()
    }

    /// Adopt the config of a steering request the loop is taking.
    pub fn set_config(&mut self, cfg: crate::VppOffloadConfig) {
        self.cfg = cfg;
    }

    /// Read the admin state if [`CHECK_EVERY`] has passed. A port whose
    /// flags cannot be read keeps the state it had: one failed read must
    /// not take a port in or out.
    pub fn tick(&mut self, now: Instant) -> Vec<Change> {
        let mut changes = if self
            .last_check
            .is_some_and(|t| now.saturating_duration_since(t) < CHECK_EVERY)
        {
            Vec::new()
        } else {
            self.check(now)
        };
        if self
            .last_shape_check
            .is_none_or(|t| now.saturating_duration_since(t) >= SHAPE_EVERY)
        {
            changes.extend(self.check_shapes(now));
        }
        changes
    }

    /// Read every steering port's bridge shape, and owe a plan for any
    /// that changed. A port's first successful read is its baseline, and
    /// an unreadable shape keeps the last one.
    pub fn check_shapes(&mut self, now: Instant) -> Vec<Change> {
        self.last_shape_check = Some(now);
        let mut changes = Vec::new();
        for port in self.steering_ports() {
            let Some(shape) = self.service.shape(&port) else {
                continue;
            };
            match self.shapes.get(&port) {
                Some(old) if *old == shape => {}
                None => {
                    self.shapes.insert(port, shape);
                }
                Some(old) => {
                    tracing::info!(
                        port = %port,
                        master_before = ?old.master,
                        master = ?shape.master,
                        vlans_before = ?old.tagged,
                        vlans = ?shape.tagged,
                        macs_before = old.macs.len(),
                        macs = shape.macs.len(),
                        "vpp-offload: a steering port's bridge changed under it; planning \
                         its steering again once VPP holds the new VLANs and MACs"
                    );
                    self.shapes.insert(port.clone(), shape);
                    if !self.waiting.contains(&port) {
                        self.replan_at = Some(self.replan_at.map_or(now, |t| t.min(now)));
                        self.replan_failing = None;
                    }
                    changes.push(Change::Reshaped(port));
                }
            }
        }
        changes
    }

    /// Read the admin state now, whatever the pace: before the loop
    /// applies a steering request, so the steering's dark set is the one
    /// the request was planned against (a reload plans around a port it
    /// finds down, and may find it down before the paced check has).
    pub fn check(&mut self, now: Instant) -> Vec<Change> {
        self.last_check = Some(now);
        let mut changes = Vec::new();
        let mut errors = Vec::new();
        for port in &self.ports {
            match self.service.admin_up(port) {
                Ok(false) if !self.waiting.contains(port) => {
                    self.waiting.insert(port.clone());
                    changes.push(Change::Down(port.clone()));
                }
                Ok(true) if self.waiting.contains(port) => {
                    self.waiting.remove(port);
                    changes.push(Change::Up(port.clone()));
                }
                Ok(_) => {}
                Err(e) => errors.push(e),
            }
        }
        let error = (!errors.is_empty()).then(|| errors.join("; "));
        if error.is_some() && error != self.read_failing {
            tracing::warn!(
                error = error.as_deref().unwrap_or_default(),
                "vpp-offload: a member port's admin state could not be read; it keeps the \
                 state it had"
            );
        }
        self.read_failing = error;
        for c in &changes {
            match c {
                Change::Down(p) => tracing::warn!(
                    port = %p,
                    "vpp-offload: member port went admin-down; its ntuple rules are left as \
                     they are and steering leaves it alone until it comes back up"
                ),
                Change::Up(p) => {
                    tracing::info!(
                        port = %p,
                        "vpp-offload: member port came up; applying steer-capacity and planning \
                         steering with it"
                    );
                    self.service.ensure_capacity(&self.cfg, p);
                    self.replan_at = Some(now);
                    self.replan_failing = None;
                }
                // Only `check_shapes` reports these.
                Change::Reshaped(_) => {}
            }
        }
        changes
    }

    /// A plan is due: a port came up and no plan with it has been taken
    /// yet, and the retry pacing allows one now.
    pub fn replan_due(&self, now: Instant) -> bool {
        self.replan_at.is_some_and(|t| now >= t)
    }

    /// Plan the steering without the ports still waiting. A plan that
    /// cannot be made is retried after [`REPLAN_EVERY`].
    pub fn plan(&mut self, now: Instant) -> Option<crate::SteeringInputs> {
        match self.service.plan(&self.cfg, &self.waiting) {
            Ok(p) => Some(p),
            Err(e) => {
                self.replan_failed(now, format!("planning failed: {e}"));
                None
            }
        }
    }

    /// The loop took the plan (whatever its steer then did: a refused
    /// steer keeps its want, and the automatic retry owns it from here).
    pub fn replanned(&mut self) {
        if self.replan_at.take().is_some() {
            tracing::info!(
                waiting = ?self.waiting,
                "vpp-offload: steering re-planned with the ports that came up or changed"
            );
        }
        self.replan_failing = None;
    }

    /// The plan could not be made or the loop could not take it: try
    /// again after [`REPLAN_EVERY`]. Warned once per distinct reason.
    pub fn replan_failed(&mut self, now: Instant, why: String) {
        if self.replan_failing.as_deref() != Some(why.as_str()) {
            tracing::warn!(
                reason = %why,
                retry_secs = REPLAN_EVERY.as_secs(),
                "vpp-offload: steering not yet re-planned for a port that came up or changed"
            );
            self.replan_failing = Some(why);
        }
        self.replan_at = Some(now + REPLAN_EVERY);
    }

    /// VPP is not ready for the plan yet (a VF that does not accept a
    /// receive MAC, a diverted VLAN with no subinterface): tried again
    /// after [`SOON`], not [`REPLAN_EVERY`].
    pub fn replan_soon(&mut self, now: Instant, why: String) {
        if self.replan_failing.as_deref() != Some(why.as_str()) {
            tracing::info!(
                reason = %why,
                "vpp-offload: steering re-plan waits for VPP to follow the bridge"
            );
            self.replan_failing = Some(why);
        }
        self.replan_at = Some(now + SOON);
    }

    /// Why the last plan for a port that came up did not land, if one
    /// is still owed.
    pub fn replan_pending(&self) -> Option<&str> {
        self.replan_at?;
        Some(self.replan_failing.as_deref().unwrap_or("planning"))
    }
}

/// A port service with nothing to watch: every port reads up and no plan
/// is ever owed. For a [`crate::bringup::bring_up`] caller that has no
/// module behind it.
pub struct NoPorts;

impl PortService for NoPorts {
    fn admin_up(&self, _port: &str) -> Result<bool, String> {
        Ok(true)
    }
    fn ensure_capacity(&self, _cfg: &crate::VppOffloadConfig, _port: &str) {}
    fn plan(
        &self,
        _cfg: &crate::VppOffloadConfig,
        _waiting: &BTreeSet<String>,
    ) -> Result<crate::SteeringInputs, String> {
        Err("no module to plan from".into())
    }
}

/// [`PortService::admin_up`] over a sysfs root: the production read,
/// and a tempdir's in tests.
#[derive(Debug, Clone)]
pub struct SysfsAdmin(pub PathBuf);

impl SysfsAdmin {
    pub fn live() -> Self {
        Self(PathBuf::from("/sys/class/net"))
    }

    pub fn admin_up(&self, port: &str) -> Result<bool, String> {
        admin_up_in(&self.0, port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// A scratch sysfs root, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "pf-portwait-{tag}-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn flags(dir: &Path, iface: &str, word: &str) {
        std::fs::create_dir_all(dir.join(iface)).unwrap();
        std::fs::write(dir.join(iface).join("flags"), format!("{word}\n")).unwrap();
    }

    #[test]
    fn the_admin_flag_is_read_from_sysfs_and_carrier_is_not_it() {
        let dir = Scratch::new("flags");
        // UP | BROADCAST | MULTICAST, no carrier bit in this word at all:
        // up. The same without UP: down.
        flags(dir.path(), "eth4", "0x1003");
        flags(dir.path(), "eth2", "0x1002");
        assert_eq!(admin_up_in(dir.path(), "eth4"), Ok(true));
        assert_eq!(admin_up_in(dir.path(), "eth2"), Ok(false));
        assert!(admin_up_in(dir.path(), "eth9").is_err());
        flags(dir.path(), "eth7", "garbage");
        assert!(admin_up_in(dir.path(), "eth7").is_err());
        // Unreadable is not down: the ordinary path reports it.
        assert_eq!(
            down_ports(dir.path(), &["eth4", "eth2", "eth9", "eth7"]),
            vec!["eth2".to_string()]
        );
        assert!(table_refused_while_down(dir.path(), "eth2"));
        assert!(!table_refused_while_down(dir.path(), "eth4"));
        assert!(!table_refused_while_down(dir.path(), "eth9"));
    }

    /// A fake module side: admin states the test flips, a capacity log,
    /// and a plan that can be made to fail.
    #[derive(Default)]
    struct World {
        up: Vec<(String, Result<bool, String>)>,
        capacity: Vec<String>,
        plans: Vec<BTreeSet<String>>,
        plan_error: Option<String>,
        /// A port missing here reads as unreadable.
        shapes: Vec<(String, PortShape)>,
    }

    struct Fake(Rc<RefCell<World>>);

    impl PortService for Fake {
        fn admin_up(&self, port: &str) -> Result<bool, String> {
            self.0
                .borrow()
                .up
                .iter()
                .find(|(p, _)| p == port)
                .map(|(_, s)| s.clone())
                .unwrap_or(Ok(true))
        }
        fn ensure_capacity(&self, _cfg: &crate::VppOffloadConfig, port: &str) {
            self.0.borrow_mut().capacity.push(port.to_string());
        }
        fn shape(&self, port: &str) -> Option<PortShape> {
            self.0
                .borrow()
                .shapes
                .iter()
                .find(|(p, _)| p == port)
                .map(|(_, s)| s.clone())
        }
        fn plan(
            &self,
            _cfg: &crate::VppOffloadConfig,
            waiting: &BTreeSet<String>,
        ) -> Result<crate::SteeringInputs, String> {
            let mut w = self.0.borrow_mut();
            w.plans.push(waiting.clone());
            match &w.plan_error {
                Some(e) => Err(e.clone()),
                None => Ok(crate::SteeringInputs {
                    targets: Vec::new(),
                    scope: crate::drift::DriftScope::default(),
                    want_steer: true,
                }),
            }
        }
    }

    /// eth2 and eth3 `steer on`, eth5 `steer off`.
    fn cfg() -> crate::VppOffloadConfig {
        crate::VppOffloadConfig {
            ports: [("eth2", true), ("eth3", true), ("eth5", false)]
                .iter()
                .map(|(p, s)| (p.to_string(), 1, *s, Vec::new(), None))
                .collect(),
            ..Default::default()
        }
    }

    const OWN: [u8; 6] = [0x02, 0, 0, 0, 0, 0x04];
    const BRIDGE: [u8; 6] = [0x02, 0, 0, 0, 0xb0, 0x01];

    fn set_shape(w: &Rc<RefCell<World>>, port: &str, shape: Option<PortShape>) {
        let mut w = w.borrow_mut();
        w.shapes.retain(|(p, _)| p != port);
        if let Some(s) = shape {
            w.shapes.push((port.to_string(), s));
        }
    }

    /// An HA standby's trunk: eth4 `steer on`, `vlans all`, IPv6 diverted
    /// on vlan 1337; eth2 a plain `steer on` port.
    fn trunk_cfg() -> crate::VppOffloadConfig {
        crate::VppOffloadConfig {
            ports: [("eth2", true), ("eth4", true)]
                .iter()
                .map(|(p, s)| (p.to_string(), 1, *s, Vec::new(), None))
                .collect(),
            trunk_ports: vec!["eth4".into()],
            v6_divert: vec![(
                "eth4".into(),
                packetframe_common::config::VppV6Divert::Vlans(vec![1337]),
            )],
            ..Default::default()
        }
    }

    /// The takeover, as the watch sees it: the trunk joins the bridge,
    /// carries the diverted VLAN and receives the bridge's MAC. A plan is
    /// owed, and what VPP must hold first follows the new shape.
    #[test]
    fn a_steering_port_that_joins_the_bridge_is_planned_again() {
        let world = Rc::new(RefCell::new(World::default()));
        let passive = PortShape {
            master: None,
            tagged: vec![],
            macs: vec![OWN],
        };
        set_shape(&world, "eth4", Some(passive.clone()));
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            trunk_cfg(),
            vec!["eth2".into(), "eth4".into()],
            &[],
        );
        let t0 = Instant::now();
        // The shape attach planned from is the baseline: nothing owed.
        assert!(watch.tick(t0).is_empty());
        assert!(!watch.replan_due(t0));
        assert_eq!(watch.v6_waiting(), vec!["eth4 vlan 1337".to_string()]);
        assert_eq!(watch.needs(), vec![("eth4".to_string(), vec![OWN], vec![])]);

        // Unreadable: not a change.
        set_shape(&world, "eth4", None);
        assert!(watch.tick(t0 + SHAPE_EVERY).is_empty());
        assert!(!watch.replan_due(t0 + SHAPE_EVERY));

        // Joined the bridge.
        set_shape(
            &world,
            "eth4",
            Some(PortShape {
                master: Some("switch0".into()),
                tagged: vec![1, 1337],
                macs: vec![BRIDGE],
            }),
        );
        // Paced by SHAPE_EVERY.
        let early = t0 + SHAPE_EVERY + Duration::from_millis(10);
        assert!(watch.tick(early).is_empty());
        let t1 = t0 + 2 * SHAPE_EVERY;
        assert_eq!(watch.tick(t1), vec![Change::Reshaped("eth4".into())]);
        assert!(watch.replan_due(t1));
        assert!(watch.v6_waiting().is_empty());
        assert_eq!(
            watch.needs(),
            vec![("eth4".to_string(), vec![BRIDGE], vec![1337])]
        );

        // VPP not there yet: tried again soon, not in REPLAN_EVERY.
        watch.replan_soon(t1, "no subif yet".into());
        assert!(!watch.replan_due(t1));
        assert!(watch.replan_due(t1 + SOON));
        assert_eq!(watch.replan_pending(), Some("no subif yet"));
        assert!(watch.plan(t1 + SOON).is_some());
        watch.replanned();
        assert!(!watch.replan_due(t1 + SOON));

        // Unchanged since: nothing more.
        assert!(watch.tick(t1 + 2 * SHAPE_EVERY).is_empty());
    }

    /// A port that is waiting (admin-down) has its shape followed but no
    /// plan owed for it: it is planned when it comes up.
    #[test]
    fn a_waiting_port_reshaped_owes_no_plan() {
        let world = Rc::new(RefCell::new(World::default()));
        set(&world, "eth4", Ok(false));
        set_shape(
            &world,
            "eth4",
            Some(PortShape {
                master: None,
                tagged: vec![],
                macs: vec![OWN],
            }),
        );
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            trunk_cfg(),
            vec!["eth2".into(), "eth4".into()],
            &["eth4".into()],
        );
        let t0 = Instant::now();
        assert!(watch.tick(t0).is_empty());
        set_shape(
            &world,
            "eth4",
            Some(PortShape {
                master: Some("switch0".into()),
                tagged: vec![1337],
                macs: vec![BRIDGE],
            }),
        );
        let t1 = t0 + SHAPE_EVERY;
        assert_eq!(watch.tick(t1), vec![Change::Reshaped("eth4".into())]);
        assert!(!watch.replan_due(t1), "it is waiting");
        assert!(
            watch.needs().is_empty(),
            "a waiting port asks nothing of VPP"
        );
    }

    fn set(w: &Rc<RefCell<World>>, port: &str, state: Result<bool, String>) {
        let mut w = w.borrow_mut();
        w.up.retain(|(p, _)| p != port);
        w.up.push((port.to_string(), state));
    }

    #[test]
    fn a_port_down_at_start_comes_in_when_it_comes_up_and_waits_again_when_it_goes_down() {
        let world = Rc::new(RefCell::new(World::default()));
        set(&world, "eth2", Ok(false));
        let ports = vec!["eth2".to_string(), "eth3".to_string(), "eth5".to_string()];
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            cfg(),
            ports,
            &["eth2".into()],
        );
        let t0 = Instant::now();
        assert_eq!(watch.waiting(), vec!["eth2".to_string()]);
        assert_eq!(watch.waiting_to_steer(), vec!["eth2".to_string()]);

        // Still down: nothing changes, nothing is planned.
        assert!(watch.tick(t0).is_empty());
        assert!(!watch.replan_due(t0));

        // Up: capacity first, then a plan without it in the waiting set.
        set(&world, "eth2", Ok(true));
        // Paced: not before CHECK_EVERY.
        assert!(watch.tick(t0 + Duration::from_millis(10)).is_empty());
        let t1 = t0 + CHECK_EVERY;
        assert_eq!(watch.tick(t1), vec![Change::Up("eth2".into())]);
        assert_eq!(world.borrow().capacity, vec!["eth2".to_string()]);
        assert!(watch.waiting().is_empty());
        assert!(watch.replan_due(t1));
        assert!(watch.plan(t1).is_some());
        assert_eq!(world.borrow().plans.last().unwrap(), &BTreeSet::new());
        watch.replanned();
        assert!(!watch.replan_due(t1 + REPLAN_EVERY));
        assert!(watch.replan_pending().is_none());

        // Down again: waiting, and no plan on the way down.
        set(&world, "eth2", Ok(false));
        let t2 = t1 + CHECK_EVERY;
        assert_eq!(watch.tick(t2), vec![Change::Down("eth2".into())]);
        assert_eq!(watch.waiting(), vec!["eth2".to_string()]);
        assert!(!watch.replan_due(t2));
        assert_eq!(world.borrow().plans.len(), 1);
        // A port that does not steer waits too, and is not counted as
        // one waiting to steer.
        set(&world, "eth5", Ok(false));
        let t3 = t2 + CHECK_EVERY;
        assert_eq!(watch.tick(t3), vec![Change::Down("eth5".into())]);
        assert_eq!(watch.waiting_to_steer(), vec!["eth2".to_string()]);
    }

    /// Which waiting ports steer follows the config the loop adopts, not
    /// only admin transitions: a reload turning a down port `steer on`
    /// must make the steering wait for it at once. And a forced check
    /// sees a port go down before the paced one would.
    #[test]
    fn the_adopted_config_decides_which_waiting_ports_steer_and_a_forced_check_is_not_paced() {
        let world = Rc::new(RefCell::new(World::default()));
        set(&world, "eth5", Ok(false));
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            cfg(),
            vec!["eth2".into(), "eth5".into()],
            &["eth5".into()],
        );
        assert!(watch.waiting_to_steer().is_empty(), "eth5 is steer off");
        let mut on = cfg();
        on.ports[2].2 = true;
        watch.set_config(on);
        assert_eq!(watch.waiting_to_steer(), vec!["eth5".to_string()]);

        let t0 = Instant::now();
        assert!(watch.tick(t0).is_empty());
        set(&world, "eth2", Ok(false));
        // Paced: the tick right after sees nothing; a forced check does.
        assert!(watch.tick(t0 + Duration::from_millis(5)).is_empty());
        assert_eq!(
            watch.check(t0 + Duration::from_millis(6)),
            vec![Change::Down("eth2".into())]
        );
    }

    #[test]
    fn an_unreadable_flags_word_neither_takes_a_port_in_nor_out() {
        let world = Rc::new(RefCell::new(World::default()));
        set(&world, "eth2", Err("gone".into()));
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            cfg(),
            vec!["eth2".into(), "eth3".into()],
            &["eth2".into()],
        );
        let t0 = Instant::now();
        assert!(watch.tick(t0).is_empty());
        assert_eq!(watch.waiting(), vec!["eth2".to_string()]);
        set(&world, "eth3", Err("gone".into()));
        assert!(watch.tick(t0 + CHECK_EVERY).is_empty());
        assert_eq!(watch.waiting(), vec!["eth2".to_string()]);
    }

    #[test]
    fn a_plan_that_cannot_be_made_is_retried_on_the_slow_pace() {
        let world = Rc::new(RefCell::new(World::default()));
        world.borrow_mut().plan_error = Some("over budget".into());
        let mut watch = PortWatch::new(
            Box::new(Fake(world.clone())),
            cfg(),
            vec!["eth2".into()],
            &["eth2".into()],
        );
        let t0 = Instant::now();
        assert_eq!(watch.tick(t0), vec![Change::Up("eth2".into())]);
        assert!(watch.replan_due(t0));
        assert!(watch.plan(t0).is_none());
        assert!(!watch.replan_due(t0 + Duration::from_secs(1)));
        assert!(watch.replan_pending().unwrap().contains("over budget"));
        assert!(watch.replan_due(t0 + REPLAN_EVERY));
        world.borrow_mut().plan_error = None;
        assert!(watch.plan(t0 + REPLAN_EVERY).is_some());
        watch.replanned();
        assert!(watch.replan_pending().is_none());
    }
}
