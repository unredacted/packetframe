//! Keeps the kernel bridge from forgetting a nexthop that is in use.
//!
//! A bridge learns which port a MAC is behind from the frames that MAC
//! sends *through the bridge*, and forgets it after its ageing time
//! (300 s by default). Traffic the fast path forwards never passes the
//! bridge, so a host whose traffic is all fast-pathed is only heard when
//! it happens to talk to the router itself. The kernel's own neighbour
//! entry does not help: it stays REACHABLE for 0.5 to 1.5 times
//! `base_reachable_time_ms` (5 to 15 min where the platform sets 600 s),
//! or sits STALE for as long as only the fast path uses it. Between the
//! two, every frame the fast path hands to the bridge device for that
//! host is unknown unicast and is flooded to every port.
//!
//! So, while a nexthop is in use, its bridge entry is kept young: when
//! one on the way to it is in the last quarter of its life, or is
//! already gone, the kernel is told to verify the neighbour once
//! (`NUD_PROBE`, one unicast ARP request or neighbour solicitation).
//! The reply crosses the bridge and refreshes the entry.
//!
//! A check reads the links and the FDB from the kernel, since only the
//! kernel knows an entry's age: it does not announce a refresh. It runs
//! every [`CHECK_MAX`], or a tenth of the shortest ageing time in play
//! if that is less, and at once when the kernel announces that an entry
//! of a nexthop in use was removed (a port going down, a spanning-tree
//! change). Each check runs on a blocking-pool thread, never on the
//! resolver's loop: both dumps and every probe wait for `rtnl_lock`.
//!
//! What it never does: probe on an `ix-mode` interface, touch an entry
//! the kernel would not verify by itself (permanent, `noarp`, externally
//! learned), create a neighbour, or send more than one probe every
//! [`PROBE_GAP`].

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The longest time between two checks. With the default ageing time of
/// 300 s, the last quarter of an entry's life then holds two of them, so
/// one probe can be lost without the entry expiring.
pub const CHECK_MAX: Duration = Duration::from_secs(30);
/// The shortest, however short a bridge's ageing time, and also the least
/// time between two checks for removed entries.
pub const CHECK_MIN: Duration = Duration::from_secs(1);
/// How long after a removed entry its check starts, so that a flush of
/// many entries is mostly answered by one.
pub const REMOVED_SETTLE: Duration = Duration::from_millis(50);
/// The pause between two probes of one check: at most 100 a second when
/// a whole FDB was flushed.
pub const PROBE_GAP: Duration = Duration::from_millis(10);
/// Probes in a row that left the entry as it was, past which a neighbour
/// is asked once per ageing time only. A host that answers for a MAC it
/// never sends from (a virtual router address) is never learned from its
/// replies, and asking faster cannot change that.
const FRUITLESS: u32 = 3;
/// Devices between a neighbour and its port, at most: a bridge over a
/// VLAN device over a bridge is three. Bounds the walk, nothing more.
const MAX_DEPTH: usize = 8;

type Mac = [u8; 6];

/// A link, as far as following a frame out of it needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    /// For a VLAN device: its lower link and its VID.
    pub vlan: Option<(u32, u16)>,
    /// The bridge it is a port of.
    pub master: Option<u32>,
    pub bridge: Option<Bridge>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bridge {
    /// How long a learned entry lives unheard: the ageing time, or the
    /// forward delay during a spanning-tree topology change. Zero is a
    /// bridge told to learn nothing and flood everything.
    pub hold: Duration,
    /// It filters by VLAN, and so keys its FDB by VLAN too.
    pub filtering: bool,
    /// The VLAN of what the router sends out of a filtering bridge device
    /// untagged: its own PVID. Without one the bridge drops that.
    pub pvid: Option<u16>,
}

/// A bridge FDB entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub port: u32,
    /// Time since the MAC was last heard; `None` for an entry that does
    /// not age (static, local, externally learned).
    pub age: Option<Duration>,
}

/// What one check read from the kernel.
#[derive(Debug, Default)]
pub struct Snapshot {
    pub links: HashMap<u32, Link>,
    /// By bridge, VID (0 on a bridge that does not filter) and MAC.
    pub fdb: HashMap<(u32, u16, Mac), Entry>,
}

/// A usable kernel neighbour that is a nexthop in use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbour {
    pub ip: IpAddr,
    pub ifindex: u32,
    pub mac: Mac,
}

/// How the bridges on the way to a neighbour hold its MAC.
#[derive(Debug, PartialEq, Eq)]
struct Path {
    /// The shortest hold time among them.
    hold: Duration,
    /// One of them has forgotten the MAC, or is about to.
    due: bool,
}

impl Snapshot {
    /// Follow a frame for `mac` from `dev` to a port, bridge by bridge,
    /// as the kernel would. `None` when no bridge decides anything on the
    /// way, or when a probe could leave on an `ix-mode` interface.
    fn path(&self, mut dev: u32, mac: Mac, ix: &HashSet<String>) -> Option<Path> {
        let mut path: Option<Path> = None;
        let mut tag = None;
        for _ in 0..MAX_DEPTH {
            let Some(link) = self.links.get(&dev) else {
                break;
            };
            if ix.contains(&link.name) {
                return None;
            }
            if let Some((lower, vid)) = link.vlan {
                tag = Some(vid);
                dev = lower;
                continue;
            }
            let Some(bridge) = &link.bridge else {
                break;
            };
            let vid = if bridge.filtering {
                tag.or(bridge.pvid)?
            } else {
                0
            };
            let entry = self.fdb.get(&(dev, vid, mac));
            if !bridge.hold.is_zero() {
                let path = path.get_or_insert(Path {
                    hold: bridge.hold,
                    due: false,
                });
                path.hold = path.hold.min(bridge.hold);
                path.due |= entry.is_none_or(|e| e.age.is_some_and(|a| a >= bridge.hold / 4 * 3));
            }
            match entry {
                Some(e) if e.port != dev => dev = e.port,
                // Flooded, and so would the probe be.
                None if self.reaches(dev, ix, MAX_DEPTH) => return None,
                _ => break,
            }
        }
        path
    }

    /// Whether anything sent out of `dev` can leave on one of `names`.
    fn reaches(&self, dev: u32, names: &HashSet<String>, depth: usize) -> bool {
        let Some(link) = self.links.get(&dev).filter(|_| depth > 0) else {
            return false;
        };
        names.contains(&link.name)
            || link
                .vlan
                .is_some_and(|(lower, _)| self.reaches(lower, names, depth - 1))
            || self
                .links
                .iter()
                .any(|(&port, l)| l.master == Some(dev) && self.reaches(port, names, depth - 1))
    }
}

/// One MAC to refresh, and the addresses that can be asked for it. Any
/// one that answers refreshes the entry, so only one is asked.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    pub ifindex: u32,
    pub mac: Mac,
    /// In the order to try them.
    pub ips: Vec<IpAddr>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub targets: Vec<Target>,
    /// How long until the next check.
    pub next: Duration,
}

/// Decides whom to probe. Carries only how often each MAC was asked in
/// vain, so losing it costs a few probes.
#[derive(Debug, Default)]
pub struct Refresher {
    asked: HashMap<(u32, Mac), Asked>,
}

#[derive(Debug)]
struct Asked {
    times: u32,
    last: Instant,
}

impl Refresher {
    /// Whom to ask now. Each target that was asked is reported back with
    /// [`Self::asked`], so one that a failed check never reached is not
    /// counted as asked in vain.
    pub fn plan(
        &mut self,
        now: Instant,
        snapshot: &Snapshot,
        neighbours: &[Neighbour],
        ix: &HashSet<String>,
    ) -> Plan {
        let mut ips_of: HashMap<(u32, Mac), Vec<IpAddr>> = HashMap::new();
        for n in neighbours {
            ips_of.entry((n.ifindex, n.mac)).or_default().push(n.ip);
        }
        let mut targets = Vec::new();
        let mut shortest: Option<Duration> = None;
        let mut asked = std::mem::take(&mut self.asked);
        for ((ifindex, mac), mut ips) in ips_of {
            let Some(path) = snapshot.path(ifindex, mac, ix) else {
                continue;
            };
            shortest = Some(shortest.map_or(path.hold, |s| s.min(path.hold)));
            if !path.due {
                continue; // Heard since: whatever was counted is over.
            }
            let mut times = 0;
            let mut wait = false;
            if let Some(a) = asked.remove(&(ifindex, mac)) {
                times = a.times;
                wait = times >= FRUITLESS && now.saturating_duration_since(a.last) < path.hold;
                self.asked.insert((ifindex, mac), a);
            }
            if !wait {
                // Another address each time: a host may have dropped one
                // and still answer for the next.
                ips.sort_unstable();
                let first = times as usize % ips.len();
                ips.rotate_left(first);
                targets.push(Target { ifindex, mac, ips });
            }
        }
        targets.sort_unstable_by_key(|t| (t.ifindex, t.mac));
        Plan {
            targets,
            next: shortest.map_or(CHECK_MAX, |h| (h / 10).clamp(CHECK_MIN, CHECK_MAX)),
        }
    }

    /// Entries of `macs` were removed, so they had been there: whoever was
    /// asked before had answered. Without this, a few flushes between two
    /// checks would read as probes in vain.
    pub fn were_heard(&mut self, macs: &HashSet<Mac>) {
        self.asked.retain(|(_, mac), _| !macs.contains(mac));
    }

    pub fn asked(&mut self, now: Instant, target: &Target) {
        let a = self
            .asked
            .entry((target.ifindex, target.mac))
            .or_insert(Asked {
                times: 0,
                last: now,
            });
        a.times = a.times.saturating_add(1);
        a.last = now;
    }
}

#[cfg(target_os = "linux")]
pub(super) use kernel::{FdbRefresh, Turn};

/// Running the checks: when, on which thread, and the netlink requests.
#[cfg(target_os = "linux")]
mod kernel {
    use super::*;

    use futures::{StreamExt, TryStreamExt};
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST};
    use netlink_packet_route::link::{
        InfoBridge, InfoData, InfoVlan, LinkAttribute, LinkExtentMask, LinkInfo, LinkMessage,
    };
    use netlink_packet_route::neighbour::{
        NeighbourAttribute, NeighbourFlags, NeighbourMessage, NeighbourState,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::Handle;
    use tokio::task::{JoinError, JoinHandle};
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, warn};

    use crate::fib::neigh_supervision::{LogLimiter, DUMP_TIMEOUT, REQUEST_TIMEOUT};
    use crate::fib::netlink_neigh::{extract_fdb_master, extract_mac, neigh_get_request};
    use packetframe_common::{bridge_vlan, topology::expand_vlan_records};

    /// What [`FdbRefresh::turn`] waited for.
    pub(in crate::fib) enum Turn {
        /// A check is due: [`FdbRefresh::start`] it.
        Due,
        /// One ended: hand it to [`FdbRefresh::finish`].
        Ended(Result<Done, JoinError>),
    }

    /// The resolver's half: at most one check at a time, and when the
    /// next one runs.
    pub(in crate::fib) struct FdbRefresh {
        /// With the running check while there is one.
        refresher: Refresher,
        due: tokio::time::Instant,
        running: Option<JoinHandle<Done>>,
        /// MACs whose entries were removed since the last check started. A
        /// check that is running may have read the FDB before that.
        removed: HashSet<Mac>,
        /// When a check last started for a removed entry.
        answered: Option<tokio::time::Instant>,
        pub(in crate::fib) probes: u64,
        fail_log: LogLimiter,
    }

    impl Default for FdbRefresh {
        fn default() -> Self {
            Self {
                refresher: Refresher::default(),
                due: tokio::time::Instant::now() + CHECK_MIN,
                running: None,
                removed: HashSet::new(),
                answered: None,
                probes: 0,
                fail_log: LogLimiter::default(),
            }
        }
    }

    impl FdbRefresh {
        /// Wait for the running check, or for the next one to be due.
        /// Cancel-safe.
        pub(in crate::fib) async fn turn(&mut self) -> Turn {
            match &mut self.running {
                Some(check) => {
                    let done = check.await;
                    self.running = None;
                    Turn::Ended(done)
                }
                None => {
                    tokio::time::sleep_until(self.due).await;
                    Turn::Due
                }
            }
        }

        /// The kernel removed `mac`, a nexthop in use, from a bridge.
        pub(in crate::fib) fn on_removed(&mut self, mac: Mac) {
            self.removed.insert(mac);
            if self.running.is_none() {
                self.hurry();
            }
        }

        /// Check soon, for the entries removed.
        fn hurry(&mut self) {
            let mut at = tokio::time::Instant::now() + REMOVED_SETTLE;
            if let Some(answered) = self.answered {
                at = at.max(answered + CHECK_MIN);
            }
            self.due = self.due.min(at);
        }

        pub(in crate::fib) fn start(
            &mut self,
            neighbours: Vec<Neighbour>,
            ix: HashSet<String>,
            shutdown: CancellationToken,
        ) {
            let now = tokio::time::Instant::now();
            self.due = now + CHECK_MAX;
            let mut refresher = std::mem::take(&mut self.refresher);
            if !self.removed.is_empty() {
                refresher.were_heard(&std::mem::take(&mut self.removed));
                self.answered = Some(now);
            }
            if neighbours.is_empty() {
                return;
            }
            self.running = Some(tokio::task::spawn_blocking(move || {
                let mut done = Done {
                    refresher: Refresher::default(),
                    probed: 0,
                    next: CHECK_MAX,
                    error: None,
                };
                // Its own runtime, because the requests block the thread
                // that polls their socket while `rtnl_lock` is held.
                let checked = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("runtime: {e}"))
                    .and_then(|rt| {
                        rt.block_on(check(
                            &mut refresher,
                            &neighbours,
                            &ix,
                            &shutdown,
                            &mut done,
                        ))
                    });
                if let Err(e) = checked {
                    done.error = Some(e);
                }
                done.refresher = refresher;
                done
            }));
        }

        pub(in crate::fib) fn finish(&mut self, done: Result<Done, JoinError>) {
            let error = match done {
                Ok(done) => {
                    self.refresher = done.refresher;
                    self.probes += done.probed;
                    self.due = tokio::time::Instant::now() + done.next;
                    done.error
                }
                Err(e) => Some(e.to_string()),
            };
            if let Some(error) = error {
                if let Some(suppressed) = self.fail_log.admit(Instant::now()) {
                    warn!(
                        %error,
                        suppressed,
                        "bridge FDB check failed; retrying at the next one — until then an entry \
                         can age out and its traffic be flooded"
                    );
                }
            }
            if !self.removed.is_empty() {
                self.hurry();
            }
        }
    }

    /// What a check hands back.
    pub(in crate::fib) struct Done {
        refresher: Refresher,
        probed: u64,
        next: Duration,
        error: Option<String>,
    }

    /// One check: read, decide, probe. `Err` when it could not go on;
    /// `done` has what it did until then.
    async fn check(
        refresher: &mut Refresher,
        neighbours: &[Neighbour],
        ix: &HashSet<String>,
        shutdown: &CancellationToken,
        done: &mut Done,
    ) -> Result<(), String> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|e| format!("netlink socket: {e}"))?;
        tokio::spawn(connection);
        let mut snapshot = Snapshot {
            links: bounded("link dump", DUMP_TIMEOUT, dump_links(&handle)).await?,
            fdb: HashMap::new(),
        };
        if snapshot.links.values().any(|l| l.bridge.is_some()) {
            snapshot.fdb = bounded("FDB dump", DUMP_TIMEOUT, dump_fdb(&handle)).await?;
        }
        // Only a neighbour on the bridge device itself is sent untagged.
        let filters = |n: &Neighbour| {
            let link = snapshot.links.get(&n.ifindex);
            link.is_some_and(|l| l.bridge.as_ref().is_some_and(|b| b.filtering))
        };
        if neighbours.iter().any(filters) {
            match bridge_vlan::dump_vlan_records() {
                Ok(records) => {
                    for link in snapshot.links.values_mut() {
                        if let (Some(b), Some(vlans)) = (&mut link.bridge, records.get(&link.name))
                        {
                            b.pvid = expand_vlan_records(vlans)
                                .iter()
                                .find(|(_, pvid, _)| *pvid)
                                .map(|(vid, _, _)| *vid);
                        }
                    }
                }
                // Neighbours behind a VLAN device do not need it.
                Err(e) => done.error = Some(format!("bridge VLAN dump: {e}")),
            }
        }
        let plan = refresher.plan(Instant::now(), &snapshot, neighbours, ix);
        done.next = plan.next;
        for target in plan.targets {
            if shutdown.is_cancelled() {
                break;
            }
            let mut probed = false;
            for &ip in &target.ips {
                let ask = probe(&handle, ip, target.ifindex, target.mac);
                probed = bounded("neighbour probe", REQUEST_TIMEOUT, ask).await?;
                if probed {
                    debug!(
                        ?ip,
                        ifindex = target.ifindex,
                        "bridge entry kept: neighbour probed"
                    );
                    break;
                }
            }
            refresher.asked(Instant::now(), &target);
            if probed {
                done.probed += 1;
                tokio::time::sleep(PROBE_GAP).await;
            }
        }
        Ok(())
    }

    async fn bounded<T>(
        what: &str,
        limit: Duration,
        request: impl std::future::Future<Output = Result<T, String>>,
    ) -> Result<T, String> {
        tokio::time::timeout(limit, request)
            .await
            .unwrap_or_else(|_| Err(format!("timed out after {} s", limit.as_secs())))
            .map_err(|e| format!("{what}: {e}"))
    }

    async fn dump_links(handle: &Handle) -> Result<HashMap<u32, Link>, String> {
        let mut dump = handle
            .link()
            .get()
            .set_filter_mask(AddressFamily::Unspec, vec![LinkExtentMask::SkipStats])
            .execute();
        let mut links = HashMap::new();
        while let Some(msg) = dump.try_next().await.map_err(|e| e.to_string())? {
            links.insert(msg.header.index, link(&msg));
        }
        Ok(links)
    }

    pub(super) fn link(msg: &LinkMessage) -> Link {
        let mut out = Link::default();
        let mut lower = None;
        let mut data = None;
        for attribute in &msg.attributes {
            match attribute {
                LinkAttribute::IfName(name) => out.name.clone_from(name),
                LinkAttribute::Link(index) => lower = Some(*index),
                LinkAttribute::Controller(index) => out.master = Some(*index),
                LinkAttribute::LinkInfo(infos) => {
                    data = infos.iter().find_map(|i| match i {
                        LinkInfo::Data(d) => Some(d),
                        _ => None,
                    });
                }
                _ => {}
            }
        }
        match data {
            Some(InfoData::Vlan(infos)) => {
                let vid = infos.iter().find_map(|i| match i {
                    InfoVlan::Id(vid) => Some(*vid),
                    _ => None,
                });
                out.vlan = lower.zip(vid);
            }
            Some(InfoData::Bridge(infos)) => {
                let (mut ageing, mut delay) = (0, 0);
                let (mut changing, mut filtering) = (false, false);
                for info in infos {
                    match info {
                        InfoBridge::AgeingTime(t) => ageing = *t,
                        InfoBridge::ForwardDelay(t) => delay = *t,
                        InfoBridge::TopologyChange(on) => changing = *on != 0,
                        InfoBridge::VlanFiltering(on) => filtering = *on,
                        _ => {}
                    }
                }
                out.bridge = Some(Bridge {
                    hold: ticks(if changing { delay } else { ageing }),
                    filtering,
                    pvid: None,
                });
            }
            _ => {}
        }
        out
    }

    /// The kernel's `clock_t`, which counts hundredths of a second in
    /// every netlink message (`USER_HZ`).
    fn ticks(t: u32) -> Duration {
        Duration::from_millis(u64::from(t) * 10)
    }

    async fn dump_fdb(handle: &Handle) -> Result<HashMap<(u32, u16, Mac), Entry>, String> {
        let mut dump = handle
            .neighbours()
            .get()
            .set_address_family(AddressFamily::Bridge)
            .execute();
        let mut fdb = HashMap::new();
        while let Some(msg) = dump.try_next().await.map_err(|e| e.to_string())? {
            // No master: a device's own address filter, not a bridge's.
            let (Some(bridge), Some(mac)) = (
                extract_fdb_master(&msg.attributes),
                extract_mac(&msg.attributes),
            ) else {
                continue;
            };
            let mut vid = 0;
            let mut age = Duration::ZERO;
            for attribute in &msg.attributes {
                match attribute {
                    NeighbourAttribute::Vlan(v) => vid = *v,
                    NeighbourAttribute::CacheInfo(info) => age = ticks(info.updated),
                    _ => {}
                }
            }
            let ages = matches!(
                msg.header.state,
                NeighbourState::Reachable | NeighbourState::Stale
            ) && !msg.header.flags.contains(NeighbourFlags::ExtLearned);
            fdb.insert(
                (bridge, vid, mac),
                Entry {
                    port: msg.header.ifindex,
                    age: ages.then_some(age),
                },
            );
        }
        Ok(fdb)
    }

    /// Have the kernel verify `ip` on `ifindex`, if it holds it with `mac`
    /// in a state it verifies by itself. Returns whether it is being asked.
    ///
    /// Read first, because the write would turn a permanent entry into one
    /// that can fail. Written without `NLM_F_CREATE`, so an entry deleted
    /// meanwhile stays deleted, and without `NLM_F_REPLACE`, which would
    /// also clear an IPv6 router's `NTF_ROUTER`.
    async fn probe(handle: &Handle, ip: IpAddr, ifindex: u32, mac: Mac) -> Result<bool, String> {
        let get = neigh_get_request(ip, ifindex);
        // An error is an entry, or its device, that went meanwhile.
        let Ok(Some(held)) = exchange(handle, get.clone()).await? else {
            return Ok(false);
        };
        if extract_mac(&held.attributes) != Some(mac)
            || held.header.flags.contains(NeighbourFlags::ExtLearned)
        {
            return Ok(false);
        }
        match held.header.state {
            NeighbourState::Probe => return Ok(true),
            NeighbourState::Reachable | NeighbourState::Stale | NeighbourState::Delay => {}
            _ => return Ok(false),
        }
        let NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetNeighbour(mut entry)) =
            get.payload
        else {
            unreachable!("built as a neighbour get")
        };
        entry.header.state = NeighbourState::Probe;
        let mut set = NetlinkMessage::from(RouteNetlinkMessage::NewNeighbour(entry));
        set.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        Ok(exchange(handle, set).await?.is_ok())
    }

    /// One request and its reply: the neighbour it returned, if any, or
    /// the kernel's error code. `Err` when the socket failed.
    async fn exchange(
        handle: &Handle,
        request: NetlinkMessage<RouteNetlinkMessage>,
    ) -> Result<Result<Option<NeighbourMessage>, i32>, String> {
        let mut replies = handle.clone().request(request).map_err(|e| e.to_string())?;
        while let Some(reply) = replies.next().await {
            match reply.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(n)) => {
                    return Ok(Ok(Some(n)));
                }
                NetlinkPayload::Error(e) if e.raw_code() != 0 => return Ok(Err(e.raw_code())),
                _ => {}
            }
        }
        Ok(Ok(None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: Mac = [2, 0, 0, 0, 0, 0x10];
    const LAN: u32 = 1;
    const SUBIF: u32 = 2;
    const SWITCH: u32 = 3;
    const PORT: u32 = 4;
    const HOLD: Duration = Duration::from_secs(300);

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    fn device(name: &str) -> Link {
        Link {
            name: name.into(),
            ..Link::default()
        }
    }

    fn bridge(name: &str, hold: Duration, filtering: bool) -> Link {
        Link {
            bridge: Some(Bridge {
                hold,
                filtering,
                pvid: None,
            }),
            ..device(name)
        }
    }

    /// `lan` over `switch.100` over `switch` over `port`: the shape where
    /// the fast path hands frames to `switch` and its FDB picks the port.
    fn stacked(filtering: bool, ages: [Option<u64>; 2]) -> Snapshot {
        let mut s = Snapshot::default();
        s.links.insert(LAN, bridge("lan", HOLD, false));
        s.links.insert(
            SUBIF,
            Link {
                vlan: Some((SWITCH, 100)),
                master: Some(LAN),
                ..device("switch.100")
            },
        );
        s.links.insert(SWITCH, bridge("switch", HOLD, filtering));
        s.links.insert(
            PORT,
            Link {
                master: Some(SWITCH),
                ..device("port")
            },
        );
        let vid = if filtering { 100 } else { 0 };
        for (key, port, age) in [
            ((LAN, 0, HOST), SUBIF, ages[0]),
            ((SWITCH, vid, HOST), PORT, ages[1]),
        ] {
            if let Some(age) = age {
                let age = Some(secs(age));
                s.fdb.insert(key, Entry { port, age });
            }
        }
        s
    }

    fn host(ips: &[&str]) -> Vec<Neighbour> {
        ips.iter()
            .map(|ip| Neighbour {
                ip: ip.parse().unwrap(),
                ifindex: LAN,
                mac: HOST,
            })
            .collect()
    }

    fn due(s: &Snapshot) -> Option<bool> {
        s.path(LAN, HOST, &HashSet::new()).map(|p| p.due)
    }

    #[test]
    fn an_entry_is_due_in_the_last_quarter_of_its_life_on_either_bridge() {
        assert_eq!(due(&stacked(false, [Some(224), Some(224)])), Some(false));
        assert_eq!(due(&stacked(false, [Some(225), Some(0)])), Some(true));
        assert_eq!(due(&stacked(false, [Some(0), Some(225)])), Some(true));
        assert_eq!(due(&stacked(false, [None, Some(0)])), Some(true));
        assert_eq!(due(&stacked(false, [Some(0), None])), Some(true));
    }

    #[test]
    fn a_filtering_bridge_is_asked_for_the_vlan_the_frame_carries() {
        let mut s = stacked(true, [Some(0), Some(0)]);
        assert_eq!(due(&s), Some(false));
        // The same MAC, old in another VLAN: not this path's entry.
        let other = Entry {
            port: PORT,
            age: Some(secs(299)),
        };
        s.fdb.insert((SWITCH, 1, HOST), other.clone());
        assert_eq!(due(&s), Some(false));
        s.fdb.insert((SWITCH, 100, HOST), other);
        assert_eq!(due(&s), Some(true));
        // A neighbour on the bridge itself is sent on the bridge's own
        // PVID, or not at all.
        let mut on_switch = |pvid| {
            let switch = s.links.get_mut(&SWITCH).unwrap();
            switch.bridge.as_mut().unwrap().pvid = pvid;
            let path = s.path(SWITCH, HOST, &HashSet::new());
            path.map(|p| p.due)
        };
        assert_eq!(on_switch(Some(1)), Some(true));
        assert_eq!(on_switch(None), None);
    }

    #[test]
    fn entries_that_do_not_age_and_bridges_that_do_not_learn_are_left_alone() {
        let mut s = stacked(false, [Some(0), None]);
        s.fdb.insert(
            (SWITCH, 0, HOST),
            Entry {
                port: PORT,
                age: None,
            },
        );
        assert_eq!(due(&s), Some(false));
        s.links.insert(LAN, bridge("lan", Duration::ZERO, false));
        s.fdb.remove(&(LAN, 0, HOST));
        assert_eq!(due(&s), None);
        // A routed port: no bridge on the way.
        assert_eq!(s.path(PORT, HOST, &HashSet::new()), None);
    }

    /// Wherever on the way the `ix-mode` interface is, and whether the
    /// entries that lead there are young, ageing or gone.
    #[test]
    fn a_probe_never_leaves_on_an_ix_mode_interface() {
        let ages = [Some(0), Some(290), None];
        for (outer, inner) in ages.iter().flat_map(|o| ages.iter().map(move |i| (*o, *i))) {
            let s = stacked(false, [outer, inner]);
            for name in ["lan", "switch.100", "switch", "port"] {
                let ix = HashSet::from([name.to_string()]);
                assert_eq!(s.path(LAN, HOST, &ix), None, "{name} {outer:?} {inner:?}");
            }
            // One that is beside the path, not on it, changes nothing.
            let ix = HashSet::from(["ix".to_string()]);
            assert_eq!(s.path(LAN, HOST, &ix), s.path(LAN, HOST, &HashSet::new()));
        }
    }

    #[test]
    fn one_address_per_mac_is_asked_and_another_the_next_time() {
        let s = stacked(false, [Some(290), Some(290)]);
        let both = host(&["2001:db8::10", "192.0.2.10"]);
        let mut r = Refresher::default();
        let now = Instant::now();
        let mut first = |after| {
            let plan = r.plan(now + after, &s, &both, &HashSet::new());
            assert_eq!(plan.next, CHECK_MAX);
            plan.targets.iter().for_each(|t| r.asked(now + after, t));
            plan.targets.iter().map(|t| t.ips[0]).collect::<Vec<_>>()
        };
        assert_eq!(first(secs(0)), [both[1].ip]);
        assert_eq!(first(secs(30)), [both[0].ip]);
    }

    #[test]
    fn fruitless_probes_slow_to_one_per_ageing_time_until_the_mac_is_heard() {
        let gone = stacked(false, [None, None]);
        let heard = stacked(false, [Some(1), Some(1)]);
        let one = host(&["192.0.2.10"]);
        let mut r = Refresher::default();
        let now = Instant::now();
        // Checks that failed before they reached this one do not count.
        for _ in 0..5 {
            assert_eq!(r.plan(now, &gone, &one, &HashSet::new()).targets.len(), 1);
        }
        let mut asked = |s: &Snapshot, at: u64| {
            let plan = r.plan(now + secs(at), s, &one, &HashSet::new());
            plan.targets.iter().for_each(|t| r.asked(now + secs(at), t));
            plan.targets.len()
        };
        let every_check: Vec<usize> = (0..12).map(|i| asked(&gone, i * 30)).collect();
        assert_eq!(every_check, [1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(asked(&gone, 360), 1, "300 s after the last");
        assert_eq!(asked(&gone, 390), 0);
        assert_eq!(asked(&heard, 420), 0);
        assert_eq!(asked(&gone, 450), 1, "a new loss is asked at once");
    }

    #[test]
    fn an_entry_flushed_over_and_over_is_asked_every_time() {
        let gone = stacked(false, [None, None]);
        let one = host(&["192.0.2.10"]);
        let mut r = Refresher::default();
        let now = Instant::now();
        for i in 0..10 {
            r.were_heard(&HashSet::from([HOST]));
            let plan = r.plan(now + secs(i), &gone, &one, &HashSet::new());
            assert_eq!(plan.targets.len(), 1, "flush {i}");
            r.asked(now + secs(i), &plan.targets[0]);
        }
    }

    #[test]
    fn the_shortest_ageing_time_on_a_path_in_use_paces_the_checks() {
        let mut s = stacked(false, [Some(0), Some(0)]);
        let one = host(&["192.0.2.10"]);
        let next = |s: &Snapshot, n: &[Neighbour]| {
            Refresher::default()
                .plan(Instant::now(), s, n, &HashSet::new())
                .next
        };
        assert_eq!(next(&s, &one), CHECK_MAX);
        // A topology change: 15 s, the forward delay.
        s.links.insert(SWITCH, bridge("switch", secs(15), false));
        assert_eq!(next(&s, &one), Duration::from_millis(1500));
        s.links.insert(SWITCH, bridge("switch", secs(2), false));
        assert_eq!(next(&s, &one), CHECK_MIN);
        assert_eq!(next(&s, &[]), CHECK_MAX);
    }
}
