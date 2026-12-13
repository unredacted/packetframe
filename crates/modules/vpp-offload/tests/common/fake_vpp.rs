//! The shared fake VPP: a real unix socket speaking the real wire
//! format, built from the same generated types the client encodes with.
//!
//! Extracted from `vpp_engine.rs` so new integration tests do not grow a
//! divergent copy. `vpp_api_loopback.rs` and `vpp_attach_verify.rs` keep
//! their own **servers** deliberately — they script handshake failures,
//! CRC mismatches and device attach, and folding that into a fake built
//! to model success would complicate the shared one in service of tests
//! whose job is to break the protocol. What all three now share is
//! `wire.rs`: frame geometry, reply headers, context extraction.
//!
//! Reply headers come from `MESSAGE_META` because header geometry is
//! per-message; a hand-assumed prefix here would quietly match a
//! hand-assumed prefix in the client and prove nothing.
#![allow(dead_code)]

use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::thread;

use packetframe_common::fib::IpPrefix;
use std::net::{IpAddr, Ipv4Addr};

use packetframe_vpp_offload::vpp_api::codec::{
    peek_msg_id, Decode, Decoder, Encode, SOCKCLNT_CREATE_MSG_ID,
};
#[path = "wire.rs"]
mod wire;
use wire::{name_for, read_frame, reply_head, request_context, write_frame};

use packetframe_vpp_offload::vpp_api::generated::{
    AclAddReplace, AclAddReplaceReply, AclDel, AclDelReply, AclDetails, AclDump,
    AclInterfaceListDetails, AclInterfaceListDump, AclInterfaceSetAclList,
    AclInterfaceSetAclListReply, AclRule,
};
use packetframe_vpp_offload::vpp_api::generated::{
    Address, AddressUnion, BridgeDomainAddDelV2, BridgeDomainAddDelV2Reply, BridgeDomainDetails,
    BridgeDomainSwIf, CliInband, CliInbandReply, ControlPingReply, CreateLoopbackInstance,
    CreateLoopbackInstanceReply, CreateLoopbackReply, CreateVlanSubif, CreateVlanSubifReply,
    DevAttachReply, DevCreatePortIfReply, FibPath, FibPathNh, IpNeighbor, IpNeighborAddDel,
    IpNeighborAddDelReply, IpNeighborDetails, IpNeighborDump, IpRoute, IpRouteAddDel,
    IpRouteAddDelReply, IpRouteDetails, IpRouteLookup, IpRouteLookupReply, L2FibTableDetails,
    L2InterfaceVlanTagRewrite, L2InterfaceVlanTagRewriteReply, L2fibAddDel, L2fibAddDelReply,
    MessageTableEntry, Prefix, SockclntCreateReply, SwInterfaceAddDelAddressReply,
    SwInterfaceAddDelMacAddress, SwInterfaceAddDelMacAddressReply, SwInterfaceDetails,
    SwInterfaceSetFlagsReply, SwInterfaceSetL2Bridge, SwInterfaceSetL2BridgeReply,
    SwInterfaceSetMacAddressReply, SwInterfaceSetMtu, SwInterfaceSetMtuReply,
    SwInterfaceSetPromiscReply, SwInterfaceSetRxPlacement, SwInterfaceSetRxPlacementReply,
    SwInterfaceSetUnnumberedReply, ADDRESS_IP4, ADDRESS_IP6, FIB_API_PATH_NH_PROTO_IP4,
    FIB_API_PATH_TYPE_NORMAL, MESSAGE_META,
};
use packetframe_vpp_offload::vpp_api::generated::{
    AfPacketCreateV3, AfPacketCreateV3Reply, AfPacketDelete, AfPacketDeleteReply, AfPacketDetails,
    IpAddressDetails, IpAddressDump, IpRouteDump, SwInterfaceAddDelAddress,
    SwInterfaceIp6EnableDisable, SwInterfaceIp6EnableDisableReply, SwInterfaceIp6ndRaConfig,
    SwInterfaceIp6ndRaConfigReply, SwInterfaceSetUnnumbered,
};
use packetframe_vpp_offload::vpp_api::generated::{
    MssClampDetails, MssClampEnableDisable, MssClampEnableDisableReply, MssClampGetReply,
};

/// The index the fake's `dev_create_port_if` hands out. Routes must
/// install onto *this*, learned from VPP, never onto a guess.
pub const ASSIGNED_INDEX: u32 = 3;

/// Base index for `create_vlan_subif` replies — far from
/// `ASSIGNED_INDEX` so a test confusing a subif with a member port
/// would show it.
pub const SUBIF_BASE: u32 = 100;

/// The index the fake's `create_loopback` hands out. Distinct from
/// `ASSIGNED_INDEX` so a test crossing the two would show it.
pub const LOOPBACK_INDEX: u32 = 11;

/// Base index for `create_loopback_instance` (a bridged VLAN's BVI).
pub const BVI_BASE: u32 = 200;

/// Base index for `af_packet_create_v3` (the IPv6 hand-back interface).
pub const AF_PACKET_BASE: u32 = 300;

/// What the fake's `show interface <name>` reports as `tx packets`.
pub const AF_PACKET_TX: u64 = 42;

/// The fake's af_packet host interfaces: `(host_if_name, sw_if_index,
/// mac)`. VPP state, so it outlives a connection.
pub type AfPackets = std::sync::Arc<std::sync::Mutex<Vec<(String, u32, [u8; 6])>>>;

/// The fake's ACLs: index → `(tag, rules)`, and per interface the bound
/// `(n_input, acls)`. VPP state, so both outlive a connection.
#[derive(Default)]
pub struct AclState {
    pub acls: std::collections::BTreeMap<u32, (String, Vec<AclRule>)>,
    pub next: u32,
    pub bound: std::collections::BTreeMap<u32, (u8, Vec<u32>)>,
    /// Refuse every ACL change (add/replace and binding) while set — a
    /// repair VPP will not take.
    pub refuse: bool,
}

/// Shared [`AclState`].
pub type Acls = std::sync::Arc<std::sync::Mutex<AclState>>;

/// The `mss_clamp` plugin's state: `sw_if_index` → `(dir4, mss4, dir6,
/// mss6)`, as VPP holds it (an unset family's value is `0xffff`). VPP
/// state, so it outlives a connection.
pub type MssClampTable =
    std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<u32, (u8, u16, u8, u16)>>>;

/// One v6 neighbour: `(ip, sw_if_index, mac, flags)`.
pub type Neighbour6 = ([u8; 16], u32, [u8; 6], u8);

/// The fake's v6 neighbour table.
pub type Neighbours6 = std::sync::Arc<std::sync::Mutex<Vec<Neighbour6>>>;

/// Link-layer address the fake mirror hands out for its one neighbour.
pub const MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

mod tempdir {
    use std::path::{Path, PathBuf};
    pub struct TempDir(PathBuf);
    impl TempDir {
        pub fn new(tag: &str) -> std::io::Result<Self> {
            let mut p = std::env::temp_dir();
            // Short by construction: a unix socket path is capped at
            // SUN_LEN (~104 bytes) and macOS $TMPDIR is already ~50 of
            // them, so a full nanosecond stamp overflows it and the
            // failure surfaces as an unrelated-looking bind error.
            p.push(format!(
                "pf-e{tag}-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
                    % 0x100_000
            ));
            std::fs::create_dir_all(&p)?;
            Ok(Self(p))
        }
        pub fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// One route operation as the fake decoded it off the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRoute {
    pub is_add: bool,
    /// First four address bytes + prefix length, enough to identify the
    /// v4 prefixes these tests use.
    pub addr: [u8; 4],
    pub len: u8,
    /// Interface indices the paths reference.
    pub path_indices: Vec<u32>,
    /// The prefix's family, and its full sixteen bytes — `addr` alone
    /// would fold a v6 prefix into four bytes of a bogus v4 one.
    pub is_ip6: bool,
    pub addr16: [u8; 16],
    /// Adds or removes just the paths sent, rather than replacing the
    /// prefix's whole path set — which an attached route's move must NOT
    /// be: two steps leave a window holding both paths, or a stale one.
    pub is_multipath: bool,
}

#[derive(Debug, Clone)]
pub enum Event {
    Msg(String),
    Route(WireRoute),
    Neighbour {
        /// The neighbour's address, decoded with the client's own
        /// `from_address` — so a test can say which FAMILY reached VPP,
        /// which the v4-only policy's whole point is to restrict.
        ip: IpAddr,
        sw_if_index: u32,
        mac: [u8; 6],
        flags: u8,
        /// Add or remove. A removal carries a zero MAC, so without this
        /// the two are only distinguishable by a convention the assertion
        /// has to know — and "the adjacency was programmed again" is
        /// exactly the claim one test needs to make precisely.
        is_add: bool,
    },
}

pub struct Fake {
    pub path: PathBuf,
    /// The tracked route table (`Behaviour::track_routes`), shared with
    /// the serving thread so a test can play ANOTHER client editing VPP's
    /// FIB between two of this module's requests.
    pub routes: std::sync::Arc<std::sync::Mutex<RouteTable>>,
    /// The tracked IPv6 route table, alongside `routes` (which is v4's).
    pub routes6: std::sync::Arc<std::sync::Mutex<RouteTable6>>,
    /// Interfaces VPP has ip6 enabled on — VPP state, so it outlives a
    /// connection like the route and neighbour tables.
    pub ip6_enabled: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<u32>>>,
    /// Host interfaces (`af_packet_create_v3`). Seeding it before the
    /// client connects models a surviving VPP that already has one.
    pub af_packets: AfPackets,
    /// The v6 neighbour table — shared so a test can play another client
    /// removing an entry behind the module's back.
    pub neighbours6: Neighbours6,
    /// The ACL plugin's state — shared so a test can drift it.
    pub acls: Acls,
    /// IPv6 interface addresses per `sw_if_index` — VPP state, so it
    /// outlives a connection. See the `sw_interface_add_del_address`
    /// handler for what is and is not modelled.
    pub addresses6: std::sync::Arc<std::sync::Mutex<Addresses6>>,
    /// The `mss_clamp` plugin's table — shared so a test can play another
    /// client changing it.
    pub mss_clamps: MssClampTable,
    _dir: tempdir::TempDir,
    events: Receiver<Event>,
}

/// How the fake misbehaves.
#[derive(Clone, Copy, Default)]
pub struct Behaviour {
    /// What `cli_inband "show errors"` answers. Empty is a legitimate
    /// VPP answer (no counters yet), so the default keeps the
    /// null-drop gauge absent-or-zero without special-casing.
    pub show_errors: &'static str,
    /// What `cli_inband "show ip neighbor-stats"` answers. Empty (the
    /// default) parses as no `arp:` line, so the ARP-reply gauge stays
    /// absent unless a test asks for it.
    pub neighbor_stats: &'static str,
    /// What `cli_inband "show device debug"` answers: the port queues
    /// verify checks (`queue_health`). Empty (the default) describes no
    /// queues, so nothing is judged.
    pub show_device_debug: &'static str,
    /// Drop the connection on the next `show device debug` without
    /// replying, once: a queue scan whose answer never comes.
    pub hangup_on_device_debug: bool,
    /// Drop the connection after this many route ops.
    pub hangup_after: Option<usize>,
    /// Reject this many *deletes* with a non-zero retval before
    /// accepting them.
    pub reject_deletes: usize,
    /// Reject this many neighbour **adds** with a non-zero retval before
    /// accepting them, WITHOUT closing the connection.
    ///
    /// The shape a hangup cannot model: the stream is fine, so the engine
    /// keeps its transport, and the failure is one message refused in the
    /// middle of a delta batch whose route half has not been applied yet.
    pub reject_neighbour_adds: usize,
    /// Apply the next neighbour op and then drop the connection **without
    /// replying**, once.
    ///
    /// The ambiguous case, and the only one that matters for the
    /// unacknowledged-neighbour ledger: the write landed, VPP acted on it,
    /// and the client cannot know. A `reject_*` reply is unambiguous (VPP
    /// told us) and a hangup *before* the op is unambiguous the other way;
    /// this is neither, which is why the client has to ask afterwards.
    ///
    /// One-shot, so the reconnect can complete the job — the same reason
    /// `hangup_after` is.
    pub swallow_neighbour_reply: bool,
    /// Advertise garbage CRCs in the handshake's message table — the
    /// version-skew shape the transport must refuse loudly.
    pub garbage_crcs: bool,
    /// Stop answering `control_ping` after this many of them, WITHOUT
    /// closing the connection.
    ///
    /// Models a VPP whose main thread is busy: the client blocks in its
    /// synchronous socket read until the timeout in force. That is the
    /// shape that made `stop()` unbounded — a tick sitting inside an API
    /// call cannot observe the stop flag — and a hangup cannot model it,
    /// because a closed socket returns immediately.
    pub stall_pings_after: Option<usize>,
    /// Answer `ip_route_lookup` with a path on an interface the module
    /// does not own, so readback verification FAILS.
    ///
    /// The shape that matters: routes install cleanly, the drain
    /// completes, and only the verify catches that VPP's FIB is not what
    /// we asked for. It is also the only way to reach the supervisor's
    /// `VerifyFailed` teardown from a test, because the verdict arrives
    /// as an INJECTED event rather than from an ordinary tick.
    pub verify_mismatch: bool,
    /// Static neighbours this VPP already holds when the client
    /// connects, as `(v4 octets, sw_if_index, mac, flags)`. Adoption
    /// must leave an identical one untouched: re-adding walks every
    /// dependent route (5.51 s of null-node on the shadow, 2026-08-08).
    pub existing_neighbours: &'static [([u8; 4], u32, [u8; 6], u8)],
    /// Prefixes this VPP already holds when the client connects, as
    /// `(addr, len, sw_if_index, nexthop_is_set)`.
    ///
    /// Models a **surviving** VPP for the adoption path: its FIB is
    /// populated and the freshly started packetframe's ledger is not.
    /// `nexthop_is_set` false / an index we do not own reproduces VPP's
    /// own infrastructure routes, which the readback must leave alone —
    /// adopting those would hand them to the resync diff, and the next
    /// convergence would delete the connected and local routes VPP needs
    /// to resolve any adjacency at all.
    pub existing_routes: &'static [([u8; 4], u8, u32, bool)],
    /// Report every member port created after the first as admin-up but
    /// LINK-DOWN — the dark-idle member shape (the primary's uncabled
    /// eth5, the shadow's five idle members under `steer-direction src`).
    ///
    /// Also makes `dev_create_port_if` hand out sequential indices
    /// (`ASSIGNED_INDEX`, `ASSIGNED_INDEX + 1`, ...) so a second member
    /// exists at all; without this flag every create returns
    /// `ASSIGNED_INDEX` and the dump reports exactly one interface, which
    /// is what every single-port test depends on.
    pub dark_extra_ports: bool,
    /// Static L2FIB entries a surviving VPP holds, `(bd, mac, sw_if_index)`
    /// — a previous daemon's, for the withdrawal on resync.
    pub existing_l2fib: &'static [(u32, [u8; 6], u32)],
    /// Bridge-domain members a surviving VPP holds, `(bd, sw_if_index)`.
    pub existing_bd_members: &'static [(u32, u32)],
    /// Refuse this many L2FIB deletes with a retval other than "no such
    /// entry", before accepting them.
    pub reject_l2fib_deletes: usize,
    /// A BVI a surviving VPP already has: `(vid, sw_if_index, mac)`,
    /// listed by `sw_interface_dump` as `loop<vid>`.
    pub existing_bvi: Option<(u16, u32, [u8; 6])>,
    /// Go silent at request `n` (0-based) named this: no reply, the
    /// connection held open, and everything after it on that connection
    /// swallowed until the client hangs up.
    ///
    /// A VPP whose main thread is starved, as the client sees it: the
    /// read blocks until the socket deadline and fails `EAGAIN`. Unlike
    /// `stall_pings_after` it can land on any message — mid-attach, or on
    /// the second family's route dump — and unlike a hangup it costs the
    /// client its full deadline, which is the shape that tore adopted VPPs
    /// down.
    ///
    /// One-shot across connections, so the reconnect can finish the job.
    pub stall_on: Option<(&'static str, usize)>,
    /// Keep a real route table: `ip_route_add_del` edits it, and
    /// `ip_route_dump`, `ip_route_lookup` and `show ip fib summary`
    /// answer from it — paths and all.
    ///
    /// Off by default, where lookups always answer present on
    /// `ASSIGNED_INDEX` and dumps replay `existing_routes`: every older
    /// test was written against that. The preserved-ledger tests need a
    /// VPP whose answers are CONSISTENT across two daemons, because the
    /// claim under test is that one daemon's record describes what the
    /// other finds. The table outlives connections, like the neighbour
    /// table.
    pub track_routes: bool,
    /// Drop the first connection after one tracked IPv6 route detail,
    /// before the rest of the dump or its trailing ping reply.
    pub hangup_mid_v6_dump: bool,
    /// Routes the table starts with, as
    /// `(addr, len, nexthop, sw_if_index, weight)` — for a surviving VPP
    /// holding a route through a path other than the one
    /// `existing_routes` implies. Only with `track_routes`.
    pub existing_via: &'static [ExistingVia],
    /// Set when an `ip_route_dump` is served — the moment VPP's FIB is
    /// being read, which a test's route source can key churn on.
    pub dumped: Option<&'static std::sync::atomic::AtomicBool>,
    /// Run when an `ip_route_dump` is served, before any of its replies:
    /// whatever it does happens before the client's dump returns, for a
    /// test that needs the world to move DURING the dump rather than
    /// whenever the route source is next asked.
    pub on_dump: Option<&'static (dyn Fn() + Sync)>,
    /// Refuse every IPv6 route op with a non-zero retval, forever, without
    /// applying it — a VPP that will not take some v6 route, whatever the
    /// reason, which must never stall IPv4's convergence.
    pub reject_v6_routes: bool,
    /// Refuse `af_packet_create_v3`, forever — a VPP without the
    /// af_packet plugin, as the client sees it.
    pub reject_af_packet_create: bool,
    /// Static v6 neighbours a surviving VPP holds, `(ip, sw_if_index, mac,
    /// flags)`.
    pub existing_neighbours6: &'static [([u8; 16], u32, [u8; 6], u8)],
    /// A router loopback a surviving VPP already has: `sw_interface_dump`
    /// lists `loop0` at `LOOPBACK_INDEX`, holding these IPv6 addresses
    /// `(octets, len)` — the adoption shape for `loopback-address6`.
    /// `None` keeps the loopback out of the dump, which every older test
    /// relies on (each attach creates it afresh).
    pub existing_loopback6: Option<&'static [([u8; 16], u8)]>,
    /// Refuse the route op at this 0-based position on a connection, if
    /// it is an add, with a non-zero retval and WITHOUT applying it — one
    /// route VPP will not take at one moment, the connection unharmed.
    pub reject_route_add_at: Option<usize>,
    /// Acknowledge IPv6 address adds with retval 0 WITHOUT applying them,
    /// so a readback finds nothing — the acknowledged-but-absent shape.
    pub drop_v6_address_adds: bool,
    /// While set, the first member port reports admin-up but LINK-DOWN —
    /// a cable pulled mid-run, toggled by the test between scans.
    pub first_port_dark: Option<&'static std::sync::atomic::AtomicBool>,
    /// While set, every IPv6 enable is refused (retval -1) without
    /// applying it, toggled by the test between passes.
    pub refuse_ip6_enable: Option<&'static std::sync::atomic::AtomicBool>,
    /// Leave the `mss_clamp` plugin's messages out of the handshake — a
    /// VPP built without it.
    pub no_mss_clamp_plugin: bool,
    /// Refuse every `mss_clamp_enable_disable` with a non-zero retval.
    pub reject_mss_clamp: bool,
    /// Refuse only the `mss_clamp_enable_disable` that clears a clamp.
    pub reject_mss_clamp_clear: bool,
}

/// The fake's IPv6 interface-address table: `sw_if_index` → `(octets,
/// len)`, in the order added.
pub type Addresses6 = std::collections::BTreeMap<u32, Vec<([u8; 16], u8)>>;

/// One `Behaviour::existing_via` route:
/// `(addr, len, nexthop, sw_if_index, weight)`.
pub type ExistingVia = ([u8; 4], u8, [u8; 4], u32, u8);

/// The fake's route table, for `Behaviour::track_routes`: prefix → the
/// paths exactly as they were installed, every attribute kept, so a
/// lookup echoes what the table holds.
pub type RouteTable = std::collections::BTreeMap<([u8; 4], u8), Vec<FibPath>>;

/// The IPv6 half of the tracked route table.
pub type RouteTable6 = std::collections::BTreeMap<([u8; 16], u8), Vec<FibPath>>;

/// `show ip6 fib summary` over the tracked v6 table, in VPP v26.06's
/// layout: `ip6_fib_table_show` centres its rows (`%=20d%=16lld`).
pub fn fib6_summary(table: &RouteTable6) -> String {
    let mut by_len: std::collections::BTreeMap<u8, u64> = std::collections::BTreeMap::new();
    for (_, len) in table.keys() {
        *by_len.entry(*len).or_default() += 1;
    }
    let mut out = String::from(
        "ipv6-VRF:0, fib_index:0, flow hash:[src dst sport dport proto flowlabel ] epoch:0 \
         flags:none locks:[default-route:1, ]\n",
    );
    out.push_str(&format!("{:^20}{:^16}\n", "Prefix length", "Count"));
    for (len, n) in by_len.iter().rev() {
        out.push_str(&format!("{len:^20}{n:^16}\n"));
    }
    out
}

/// One path as `existing_route` builds it, with a chosen weight.
pub fn table_path(nh: [u8; 4], sw_if_index: u32, weight: u8) -> FibPath {
    let mut p = existing_route([0; 4], 32, sw_if_index, true, nh).paths[0].clone();
    p.weight = weight;
    p
}

/// `show ip fib summary` over a tracked table, in VPP's layout: a table
/// header whose tail carries lock counts, then `length count` rows.
pub fn fib_summary(table: &RouteTable) -> String {
    let mut by_len: std::collections::BTreeMap<u8, u64> = std::collections::BTreeMap::new();
    for (_, len) in table.keys() {
        *by_len.entry(*len).or_default() += 1;
    }
    let mut out = String::from(
        "ipv4-VRF:0, fib_index:0, flow hash:[src dst sport dport proto flowlabel ] epoch:0 \
         flags:none locks:[default-route:1, ]\n    Prefix length         Count\n",
    );
    for (len, n) in by_len {
        out.push_str(&format!("{len:>20}{n:>16}\n"));
    }
    out
}

impl Fake {
    pub fn start(tag: &str) -> Self {
        Self::start_behaving(tag, Behaviour::default())
    }

    /// Drop the connection after `hangup_after` route ops — the
    /// mid-drain failure the unwind path exists for.
    ///
    /// **One-shot, deliberately.** The point of the test is that a fresh
    /// connection can finish the job, so a fake that hung up on every
    /// connection would make recovery untestable rather than testing it.
    pub fn start_with(tag: &str, hangup_after: usize) -> Self {
        Self::start_behaving(
            tag,
            Behaviour {
                hangup_after: Some(hangup_after),
                ..Default::default()
            },
        )
    }

    pub fn start_behaving(tag: &str, behaviour: Behaviour) -> Self {
        let dir = tempdir::TempDir::new(tag).unwrap();
        let path = dir.path().join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, rx): (Sender<Event>, Receiver<Event>) = channel();

        let routes: std::sync::Arc<std::sync::Mutex<RouteTable>> = Default::default();
        let table = routes.clone();
        let routes6: std::sync::Arc<std::sync::Mutex<RouteTable6>> = Default::default();
        let table6 = routes6.clone();
        let ip6_enabled: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<u32>>> =
            Default::default();
        let ip6 = ip6_enabled.clone();
        let af_packets: AfPackets = Default::default();
        let afp = af_packets.clone();
        let neighbours6: Neighbours6 = std::sync::Arc::new(std::sync::Mutex::new(
            behaviour.existing_neighbours6.to_vec(),
        ));
        let n6 = neighbours6.clone();
        let acls: Acls = Default::default();
        let acl_state = acls.clone();
        let addresses6: std::sync::Arc<std::sync::Mutex<Addresses6>> = Default::default();
        if let Some(held) = behaviour.existing_loopback6 {
            addresses6
                .lock()
                .unwrap()
                .insert(LOOPBACK_INDEX, held.to_vec());
        }
        let addrs6 = addresses6.clone();
        let mss_clamps: MssClampTable = Default::default();
        let clamps = mss_clamps.clone();
        thread::spawn(move || {
            let mut b = behaviour;
            // VPP's neighbour table, OUTSIDE the accept loop, because it
            // has to survive a reconnect — a socket the client lost is not
            // a table VPP forgot. That persistence is the whole subject of
            // the unacknowledged-neighbour tests: the entry is still there
            // when we come back and ask.
            let mut neighbours: Vec<([u8; 4], u32, [u8; 6], u8)> = b.existing_neighbours.to_vec();
            // The v6 neighbour table, kept apart for the same reason the
            // route tables are.
            // Likewise the route table, for `track_routes`.
            {
                let mut routes = table.lock().unwrap();
                for &(addr, len, idx, has_nh) in b.existing_routes {
                    routes.insert(
                        (addr, len),
                        existing_route(addr, len, idx, has_nh, [192, 0, 2, 1]).paths,
                    );
                }
                for &(addr, len, nh, idx, weight) in b.existing_via {
                    routes.insert((addr, len), vec![table_path(nh, idx, weight)]);
                }
            }
            // Outside the loop like the table: the stall fires once for
            // the life of the fake, not once per connection.
            let mut stall = b.stall_on;
            // Accept repeatedly: a disconnect-and-reconnect is part of
            // what these tests exercise.
            while let Ok((mut sock, _)) = listener.accept() {
                serve(
                    &mut sock,
                    &tx,
                    b,
                    &mut neighbours,
                    &n6,
                    &table,
                    &table6,
                    &ip6,
                    &afp,
                    &acl_state,
                    &addrs6,
                    &clamps,
                    &mut stall,
                );
                // One-shot hangup: the point of that test is that a fresh
                // connection can finish the job.
                b.hangup_after = None;
                b.hangup_mid_v6_dump = false;
                b.swallow_neighbour_reply = false;
                b.hangup_on_device_debug = false;
            }
        });

        Self {
            path,
            routes,
            routes6,
            ip6_enabled,
            af_packets,
            neighbours6,
            acls,
            addresses6,
            mss_clamps,
            _dir: dir,
            events: rx,
        }
    }

    pub fn drain_events(&self) -> Vec<Event> {
        let mut v = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            v.push(e);
        }
        v
    }
}

#[allow(clippy::too_many_arguments)]
fn serve(
    sock: &mut UnixStream,
    tx: &Sender<Event>,
    mut behaviour: Behaviour,
    neighbours: &mut Vec<([u8; 4], u32, [u8; 6], u8)>,
    neighbours6: &std::sync::Mutex<Vec<Neighbour6>>,
    table: &std::sync::Mutex<RouteTable>,
    table6: &std::sync::Mutex<RouteTable6>,
    ip6_enabled: &std::sync::Mutex<std::collections::BTreeSet<u32>>,
    af_packets: &AfPackets,
    acls: &Acls,
    addresses6: &std::sync::Mutex<Addresses6>,
    mss_clamps: &MssClampTable,
    stall: &mut Option<(&'static str, usize)>,
) -> Option<()> {
    // What `sw_interface_set_mac_address` last set, per interface. The
    // dump reports it, so `attach::set_mac`'s readback has a real answer
    // to compare against rather than a constant that always matches.
    let mut macs: std::collections::HashMap<u32, [u8; 6]> = std::collections::HashMap::new();
    read_frame(sock)?;
    let mut reply = SockclntCreateReply {
        context: 1,
        response: 0,
        index: 7,
        count: MESSAGE_META.len() as u16,
        message_table: Vec::new(),
    };
    for (i, m) in MESSAGE_META.iter().enumerate() {
        if behaviour.no_mss_clamp_plugin && m.name.starts_with("mss_clamp") {
            reply.count -= 1;
            continue;
        }
        let crc = if behaviour.garbage_crcs {
            "deadbeef".to_string()
        } else {
            m.crc.trim_start_matches("0x").to_string()
        };
        reply.message_table.push(MessageTableEntry {
            index: 100 + i as u16,
            name: format!("{}_{crc}", m.name),
        });
    }
    let mut payload = Vec::new();
    payload.extend_from_slice(&SOCKCLNT_CREATE_MSG_ID.to_be_bytes());
    payload.extend_from_slice(&7u32.to_be_bytes());
    reply.encode(&mut payload);
    write_frame(sock, &payload);

    let mut routes_seen = 0usize;
    // Ports created on THIS connection, for `dark_extra_ports`. Resets
    // with the connection, exactly like `macs`: a fresh attach after a
    // reconnect re-creates its ports and must land on the same indices.
    let mut ports_created = 0u32;
    let mut subifs_created = 0u32;
    let mut bvis_created = 0u32;

    loop {
        let req = read_frame(sock)?;
        let id = peek_msg_id(&req).expect("msg id");
        let ctx = request_context(&req);
        let which = name_for(id);
        let _ = tx.send(Event::Msg(which.to_string()));
        if let Some((name, n)) = stall.as_mut() {
            if *name == which {
                if *n == 0 {
                    *stall = None;
                    let _ = tx.send(Event::Msg(format!("stalled on {which}")));
                    // Silence until the client gives up and hangs up.
                    loop {
                        read_frame(sock)?;
                    }
                }
                *n -= 1;
            }
        }

        let mut out;
        match which {
            "dev_attach" => {
                out = reply_head("dev_attach_reply");
                DevAttachReply {
                    context: ctx,
                    dev_index: 0,
                    retval: 0,
                    error_string: String::new(),
                }
                .encode(&mut out);
            }
            "dev_create_port_if" => {
                let idx = if behaviour.dark_extra_ports {
                    ASSIGNED_INDEX + ports_created
                } else {
                    ASSIGNED_INDEX
                };
                ports_created += 1;
                out = reply_head("dev_create_port_if_reply");
                DevCreatePortIfReply {
                    context: ctx,
                    sw_if_index: idx,
                    retval: 0,
                    error_string: String::new(),
                }
                .encode(&mut out);
            }
            "sw_interface_set_flags" => {
                out = reply_head("sw_interface_set_flags_reply");
                SwInterfaceSetFlagsReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "create_vlan_subif" => {
                let mut d = Decoder::new(&req);
                let r = CreateVlanSubif::decode(&mut d).expect("decodes as a vlan subif op");
                let idx = SUBIF_BASE + subifs_created;
                subifs_created += 1;
                // A second, detailed event on top of the generic name
                // sent above, so a test can assert WHICH vid landed on
                // WHICH parent, not just that something did.
                let _ = tx.send(Event::Msg(format!(
                    "create_vlan_subif vlan={} parent={}",
                    r.vlan_id, r.sw_if_index
                )));
                out = reply_head("create_vlan_subif_reply");
                CreateVlanSubifReply {
                    context: ctx,
                    retval: 0,
                    sw_if_index: idx,
                }
                .encode(&mut out);
            }
            "sw_interface_add_del_mac_address" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceAddDelMacAddress::decode(&mut d)
                    .expect("decodes as a secondary MAC op");
                // Which MAC on which interface, beside the generic name.
                let _ = tx.send(Event::Msg(format!(
                    "secondary mac if={} mac={} add={}",
                    r.sw_if_index,
                    r.addr
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                    r.is_add
                )));
                out = reply_head("sw_interface_add_del_mac_address_reply");
                SwInterfaceAddDelMacAddressReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "sw_interface_set_promisc" => {
                out = reply_head("sw_interface_set_promisc_reply");
                SwInterfaceSetPromiscReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "create_loopback_instance" => {
                let mut d = Decoder::new(&req);
                let r = CreateLoopbackInstance::decode(&mut d).expect("decodes as a loopback op");
                let idx = BVI_BASE + bvis_created;
                bvis_created += 1;
                let _ = tx.send(Event::Msg(format!(
                    "bvi loop{} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} if={idx}",
                    r.user_instance,
                    r.mac_address[0],
                    r.mac_address[1],
                    r.mac_address[2],
                    r.mac_address[3],
                    r.mac_address[4],
                    r.mac_address[5]
                )));
                out = reply_head("create_loopback_instance_reply");
                CreateLoopbackInstanceReply {
                    context: ctx,
                    retval: 0,
                    sw_if_index: idx,
                }
                .encode(&mut out);
            }
            "bridge_domain_add_del_v2" => {
                let mut d = Decoder::new(&req);
                let r = BridgeDomainAddDelV2::decode(&mut d).expect("decodes as a bd op");
                let _ = tx.send(Event::Msg(format!(
                    "bd add={} id={} learn={} uu_flood={}",
                    r.is_add, r.bd_id, r.learn, r.uu_flood
                )));
                out = reply_head("bridge_domain_add_del_v2_reply");
                BridgeDomainAddDelV2Reply {
                    context: ctx,
                    retval: 0,
                    bd_id: r.bd_id,
                }
                .encode(&mut out);
            }
            "sw_interface_set_l2_bridge" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceSetL2Bridge::decode(&mut d).expect("decodes as an l2 bridge op");
                let _ = tx.send(Event::Msg(if r.enable {
                    format!(
                        "l2 bridge if={} bd={} type={} shg={}",
                        r.rx_sw_if_index, r.bd_id, r.port_type, r.shg
                    )
                } else {
                    format!("l2 leave if={} bd={}", r.rx_sw_if_index, r.bd_id)
                }));
                out = reply_head("sw_interface_set_l2_bridge_reply");
                SwInterfaceSetL2BridgeReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "l2_interface_vlan_tag_rewrite" => {
                let mut d = Decoder::new(&req);
                let r = L2InterfaceVlanTagRewrite::decode(&mut d).expect("decodes as a vtr op");
                let _ = tx.send(Event::Msg(format!(
                    "vtr if={} op={}",
                    r.sw_if_index, r.vtr_op
                )));
                out = reply_head("l2_interface_vlan_tag_rewrite_reply");
                L2InterfaceVlanTagRewriteReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "l2fib_add_del" => {
                let mut d = Decoder::new(&req);
                let r = L2fibAddDel::decode(&mut d).expect("decodes as an l2fib op");
                let _ = tx.send(Event::Msg(format!(
                    "l2fib {} bd={} mac={:02x} if={} static={}",
                    if r.is_add { "add" } else { "del" },
                    r.bd_id,
                    r.mac[5],
                    r.sw_if_index,
                    r.static_mac
                )));
                let retval = if !r.is_add && behaviour.reject_l2fib_deletes > 0 {
                    behaviour.reject_l2fib_deletes -= 1;
                    -1
                } else {
                    0
                };
                out = reply_head("l2fib_add_del_reply");
                L2fibAddDelReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "bridge_domain_dump" => {
                let bd = u32::from_be_bytes([req[10], req[11], req[12], req[13]]);
                let members: Vec<BridgeDomainSwIf> = behaviour
                    .existing_bd_members
                    .iter()
                    .filter(|(b, _)| *b == bd)
                    .map(|&(_, i)| BridgeDomainSwIf {
                        context: 0,
                        sw_if_index: i,
                        shg: 1,
                    })
                    .collect();
                let mut d = reply_head("bridge_domain_details");
                BridgeDomainDetails {
                    context: ctx,
                    bd_id: bd,
                    flood: true,
                    uu_flood: true,
                    forward: true,
                    learn: false,
                    arp_term: false,
                    arp_ufwd: false,
                    mac_age: 0,
                    bd_tag: String::new(),
                    bvi_sw_if_index: u32::MAX,
                    uu_fwd_sw_if_index: u32::MAX,
                    n_sw_ifs: members.len() as u32,
                    sw_if_details: members,
                }
                .encode(&mut d);
                write_frame(sock, &d);
                continue;
            }
            "l2_fib_table_dump" => {
                let bd = u32::from_be_bytes([req[10], req[11], req[12], req[13]]);
                for &(b, mac, i) in behaviour.existing_l2fib.iter().filter(|e| e.0 == bd) {
                    let mut d = reply_head("l2_fib_table_details");
                    L2FibTableDetails {
                        context: ctx,
                        bd_id: b,
                        mac,
                        sw_if_index: i,
                        static_mac: true,
                        filter_mac: false,
                        bvi_mac: false,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "sw_interface_set_mtu" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceSetMtu::decode(&mut d).expect("decodes as an mtu op");
                let _ = tx.send(Event::Msg(format!(
                    "mtu if={} l3={}",
                    r.sw_if_index, r.mtu[0]
                )));
                out = reply_head("sw_interface_set_mtu_reply");
                SwInterfaceSetMtuReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "sw_interface_set_rx_placement" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceSetRxPlacement::decode(&mut d)
                    .expect("decodes as an rx placement op");
                // Detailed, like `create_vlan_subif`: a test asserts
                // WHICH queue landed on WHICH worker.
                let _ = tx.send(Event::Msg(format!(
                    "sw_interface_set_rx_placement if={} queue={} worker={} main={}",
                    r.sw_if_index, r.queue_id, r.worker_id, r.is_main
                )));
                out = reply_head("sw_interface_set_rx_placement_reply");
                SwInterfaceSetRxPlacementReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
            }
            "ip_route_add_del" => {
                // Decoded with the same generated impl the client
                // encodes with, so this asserts on the real wire.
                let mut d = Decoder::new(&req);
                let r = IpRouteAddDel::decode(&mut d).expect("decodes as a route op");
                let mut addr = [0u8; 4];
                addr.copy_from_slice(&r.route.prefix.address.un.0[..4]);
                let is_ip6 = r.route.prefix.address.af == ADDRESS_IP6;
                let addr16 = r.route.prefix.address.un.0;
                let _ = tx.send(Event::Route(WireRoute {
                    is_add: r.is_add,
                    addr,
                    len: r.route.prefix.len,
                    path_indices: r.route.paths.iter().map(|p| p.sw_if_index).collect(),
                    is_ip6,
                    addr16,
                    is_multipath: r.is_multipath,
                }));
                let refuse = (is_ip6 && behaviour.reject_v6_routes)
                    || (r.is_add && behaviour.reject_route_add_at == Some(routes_seen));
                // A real VPP applies before it answers — unless it refuses.
                if !refuse {
                    if is_ip6 {
                        let mut routes = table6.lock().unwrap();
                        apply_route_op(&mut routes, (addr16, r.route.prefix.len), &r);
                    } else {
                        let mut routes = table.lock().unwrap();
                        apply_route_op(&mut routes, (addr, r.route.prefix.len), &r);
                    }
                }

                routes_seen += 1;
                if behaviour.hangup_after.is_some_and(|n| routes_seen > n) {
                    return None;
                }
                // Reject deletes for a while, so the retry path is
                // exercised against a per-route refusal rather than a
                // connection fault.
                let retval = if refuse {
                    -1
                } else if !r.is_add && behaviour.reject_deletes > 0 {
                    behaviour.reject_deletes -= 1;
                    -1
                } else {
                    0
                };
                out = reply_head("ip_route_add_del_reply");
                IpRouteAddDelReply {
                    context: ctx,
                    retval,
                    stats_index: 0,
                }
                .encode(&mut out);
            }
            // A DUMP, streamed like the others: details frames, no
            // terminator, ended by the trailing control_ping's reply.
            "ip_neighbor_dump" => {
                // Honour the requested family. Every entry this fake holds
                // is v4, so a v6 dump answers empty — which is what a real
                // v4-only table does, and what makes "one dump per carried
                // family" observable rather than a coincidence.
                let mut d = Decoder::new(&req);
                let want = IpNeighborDump::decode(&mut d)
                    .expect("decodes as a neighbour dump")
                    .af;
                if want == ADDRESS_IP6 {
                    let snapshot = neighbours6.lock().unwrap().clone();
                    for &(ip, sw_if_index, mac, flags) in snapshot.iter() {
                        let mut d = reply_head("ip_neighbor_details");
                        IpNeighborDetails {
                            context: ctx,
                            age: 1.0,
                            neighbor: IpNeighbor {
                                sw_if_index,
                                flags,
                                mac_address: mac,
                                ip_address: Address {
                                    af: ADDRESS_IP6,
                                    un: AddressUnion(ip),
                                },
                            },
                        }
                        .encode(&mut d);
                        write_frame(sock, &d);
                    }
                    continue;
                }
                if want != ADDRESS_IP4 {
                    continue;
                }
                for &(ip, sw_if_index, mac, flags) in neighbours.iter() {
                    let mut d = reply_head("ip_neighbor_details");
                    let mut un = [0u8; 16];
                    un[..4].copy_from_slice(&ip);
                    IpNeighborDetails {
                        context: ctx,
                        age: 1.0,
                        neighbor: IpNeighbor {
                            sw_if_index,
                            flags,
                            mac_address: mac,
                            ip_address: Address {
                                af: ADDRESS_IP4,
                                un: AddressUnion(un),
                            },
                        },
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "ip_neighbor_add_del" => {
                let mut d = Decoder::new(&req);
                let n = IpNeighborAddDel::decode(&mut d).expect("decodes as a neighbour op");
                let _ = tx.send(Event::Neighbour {
                    ip: packetframe_vpp_offload::fib_sync::from_address(&n.neighbor.ip_address)
                        .expect("a neighbour op names a v4 or v6 address"),
                    sw_if_index: n.neighbor.sw_if_index,
                    mac: n.neighbor.mac_address,
                    flags: n.neighbor.flags,
                    is_add: n.is_add,
                });
                let retval = if n.is_add && behaviour.reject_neighbour_adds > 0 {
                    behaviour.reject_neighbour_adds -= 1;
                    -1
                } else {
                    0
                };
                // A real VPP applies the op before it answers, so the
                // table moves even when the answer never arrives. Only
                // v4 ops move it: the table is v4-keyed (and the dump
                // answers v4 only), so a v6 address folded into four
                // bytes would surface as a bogus v4 neighbour.
                if retval == 0 && n.neighbor.ip_address.af == ADDRESS_IP6 {
                    let key = n.neighbor.ip_address.un.0;
                    let mut neighbours6 = neighbours6.lock().unwrap();
                    neighbours6
                        .retain(|(ip, idx, _, _)| !(*ip == key && *idx == n.neighbor.sw_if_index));
                    if n.is_add {
                        neighbours6.push((
                            key,
                            n.neighbor.sw_if_index,
                            n.neighbor.mac_address,
                            n.neighbor.flags,
                        ));
                    }
                }
                if retval == 0 && n.neighbor.ip_address.af == ADDRESS_IP4 {
                    let mut key = [0u8; 4];
                    key.copy_from_slice(&n.neighbor.ip_address.un.0[..4]);
                    neighbours
                        .retain(|(ip, idx, _, _)| !(*ip == key && *idx == n.neighbor.sw_if_index));
                    if n.is_add {
                        neighbours.push((
                            key,
                            n.neighbor.sw_if_index,
                            n.neighbor.mac_address,
                            n.neighbor.flags,
                        ));
                    }
                }
                // Applied, then silence: the client cannot tell whether we
                // acted. This is the case `neighbours_unacked` exists for.
                if behaviour.swallow_neighbour_reply {
                    return None;
                }
                out = reply_head("ip_neighbor_add_del_reply");
                IpNeighborAddDelReply {
                    context: ctx,
                    retval,
                    stats_index: 0,
                }
                .encode(&mut out);
            }
            "ip_route_lookup" if behaviour.track_routes => {
                let mut d = Decoder::new(&req);
                let q = IpRouteLookup::decode(&mut d).expect("decodes as a route lookup");
                let mut addr = [0u8; 4];
                addr.copy_from_slice(&q.prefix.address.un.0[..4]);
                out = reply_head("ip_route_lookup_reply");
                let found = if q.prefix.address.af == ADDRESS_IP6 {
                    table6
                        .lock()
                        .unwrap()
                        .get(&(q.prefix.address.un.0, q.prefix.len))
                        .cloned()
                } else {
                    table.lock().unwrap().get(&(addr, q.prefix.len)).cloned()
                };
                let (retval, paths) = match found {
                    Some(p) => (0, p),
                    // VNET_API_ERROR_NO_SUCH_ENTRY.
                    None => (-6, Vec::new()),
                };
                IpRouteLookupReply {
                    context: ctx,
                    retval,
                    route: IpRoute {
                        table_id: 0,
                        stats_index: 0,
                        prefix: q.prefix,
                        n_paths: paths.len() as u8,
                        paths,
                    },
                }
                .encode(&mut out);
            }
            "ip_route_lookup" => {
                out = reply_head("ip_route_lookup_reply");
                // A path on an index we never attached: present, ack'd,
                // and forwarding nowhere we control.
                let idx = if behaviour.verify_mismatch {
                    ASSIGNED_INDEX + 100
                } else {
                    ASSIGNED_INDEX
                };
                IpRouteLookupReply {
                    context: ctx,
                    retval: 0,
                    route: IpRoute {
                        table_id: 0,
                        stats_index: 0,
                        prefix: prefix_of(v4(10, 0)),
                        n_paths: 1,
                        paths: vec![path_on(idx)],
                    },
                }
                .encode(&mut out);
            }
            // DUMP: one details frame per interface, no terminator — the
            // trailing control_ping's reply ends the stream, as VPP does.
            "ip_route_dump" if behaviour.track_routes => {
                if let Some(f) = behaviour.dumped {
                    f.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if let Some(f) = behaviour.on_dump {
                    f();
                }
                let mut d = Decoder::new(&req);
                let want6 = IpRouteDump::decode(&mut d)
                    .expect("decodes as a route dump")
                    .table
                    .is_ip6;
                if want6 {
                    let snapshot = table6.lock().unwrap().clone();
                    for (&(addr, len), paths) in snapshot.iter() {
                        let mut route = existing_route([0; 4], len, 0, true, [192, 0, 2, 1]);
                        route.prefix.address = Address {
                            af: ADDRESS_IP6,
                            un: AddressUnion(addr),
                        };
                        route.paths = paths.clone();
                        route.n_paths = route.paths.len() as u8;
                        let mut d = reply_head("ip_route_details");
                        IpRouteDetails {
                            context: ctx,
                            route,
                        }
                        .encode(&mut d);
                        write_frame(sock, &d);
                        if behaviour.hangup_mid_v6_dump {
                            return None;
                        }
                    }
                    continue;
                }
                let snapshot = table.lock().unwrap().clone();
                for (&(addr, len), paths) in snapshot.iter() {
                    let mut route = existing_route(addr, len, 0, true, [192, 0, 2, 1]);
                    route.paths = paths.clone();
                    route.n_paths = route.paths.len() as u8;
                    let mut d = reply_head("ip_route_details");
                    IpRouteDetails {
                        context: ctx,
                        route,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "ip_route_dump" => {
                if let Some(f) = behaviour.dumped {
                    f.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                if let Some(f) = behaviour.on_dump {
                    f();
                }
                // `existing_routes` is a v4 table: the v6 dump answers
                // empty, as a real VPP holding no v6 routes does.
                let mut d = Decoder::new(&req);
                if IpRouteDump::decode(&mut d)
                    .expect("decodes as a route dump")
                    .table
                    .is_ip6
                {
                    continue;
                }
                for &(addr, len, sw_if_index, has_nh) in behaviour.existing_routes {
                    let mut d = reply_head("ip_route_details");
                    IpRouteDetails {
                        context: ctx,
                        route: existing_route(addr, len, sw_if_index, has_nh, [192, 0, 2, 1]),
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "sw_interface_dump" => {
                let mut d = reply_head("sw_interface_details");
                let dark = behaviour
                    .first_port_dark
                    .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst));
                let mut det = details(ASSIGNED_INDEX, "octeon0/0", if dark { 1 } else { 3 }, ctx);
                if let Some(m) = macs.get(&ASSIGNED_INDEX) {
                    det.l2_address = *m;
                }
                det.encode(&mut d);
                write_frame(sock, &d);
                if behaviour.existing_loopback6.is_some() {
                    let mut d = reply_head("sw_interface_details");
                    details(LOOPBACK_INDEX, "loop0", 1, ctx).encode(&mut d);
                    write_frame(sock, &d);
                }
                if let Some((vid, idx, mac)) = behaviour.existing_bvi {
                    let mut d = reply_head("sw_interface_details");
                    let mut det = details(idx, &format!("loop{vid}"), 1, ctx);
                    det.l2_address = macs.get(&idx).copied().unwrap_or(mac);
                    det.encode(&mut d);
                    write_frame(sock, &d);
                }
                // Every extra created port reports admin-up but
                // link-down: flags 1 = IF_STATUS_ADMIN_UP alone, the
                // dark-member shape.
                if behaviour.dark_extra_ports {
                    for n in 1..ports_created {
                        let idx = ASSIGNED_INDEX + n;
                        let mut d = reply_head("sw_interface_details");
                        let mut det = details(idx, &format!("octeon{n}/0"), 1, ctx);
                        if let Some(m) = macs.get(&idx) {
                            det.l2_address = *m;
                        }
                        det.encode(&mut d);
                        write_frame(sock, &d);
                    }
                }
                // Host interfaces, named as VPP names them, admin- and
                // link-up.
                let hosts = af_packets.lock().unwrap().clone();
                for (name, idx, mac) in hosts {
                    let mut d = reply_head("sw_interface_details");
                    let mut det = details(idx, &format!("host-{name}"), 3, ctx);
                    det.l2_address = mac;
                    det.encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "acl_add_replace" => {
                let mut d = Decoder::new(&req);
                let r = AclAddReplace::decode(&mut d).expect("decodes as an ACL add/replace");
                let mut st = acls.lock().unwrap();
                let (retval, idx) = if st.refuse {
                    (-1, r.acl_index)
                } else if r.acl_index == u32::MAX {
                    let idx = st.next;
                    st.next += 1;
                    st.acls.insert(idx, (r.tag.clone(), r.r.clone()));
                    (0, idx)
                } else if let Some(entry) = st.acls.get_mut(&r.acl_index) {
                    *entry = (r.tag.clone(), r.r.clone());
                    (0, r.acl_index)
                } else {
                    // VNET_API_ERROR_NO_SUCH_ENTRY.
                    (-6, r.acl_index)
                };
                let _ = tx.send(Event::Msg(format!(
                    "acl_add_replace idx={idx} rules={} tag={}",
                    r.r.len(),
                    r.tag
                )));
                out = reply_head("acl_add_replace_reply");
                AclAddReplaceReply {
                    context: ctx,
                    acl_index: idx,
                    retval,
                }
                .encode(&mut out);
            }
            "acl_del" => {
                let mut d = Decoder::new(&req);
                let r = AclDel::decode(&mut d).expect("decodes as an ACL delete");
                let mut st = acls.lock().unwrap();
                let in_use = st.bound.values().any(|(_, a)| a.contains(&r.acl_index));
                let retval = if in_use {
                    -142
                } else if st.acls.remove(&r.acl_index).is_some() {
                    0
                } else {
                    -6
                };
                let _ = tx.send(Event::Msg(format!("acl_del idx={}", r.acl_index)));
                out = reply_head("acl_del_reply");
                AclDelReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "acl_dump" => {
                let mut d = Decoder::new(&req);
                let want = AclDump::decode(&mut d)
                    .expect("decodes as an ACL dump")
                    .acl_index;
                let snapshot: Vec<(u32, (String, Vec<AclRule>))> = acls
                    .lock()
                    .unwrap()
                    .acls
                    .iter()
                    .filter(|(i, _)| want == u32::MAX || **i == want)
                    .map(|(i, v)| (*i, v.clone()))
                    .collect();
                for (idx, (tag, rules)) in snapshot {
                    let mut d = reply_head("acl_details");
                    AclDetails {
                        context: ctx,
                        acl_index: idx,
                        tag,
                        count: rules.len() as u32,
                        r: rules,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "acl_interface_set_acl_list" => {
                let mut d = Decoder::new(&req);
                let r = AclInterfaceSetAclList::decode(&mut d).expect("decodes as an ACL binding");
                let mut st = acls.lock().unwrap();
                let retval = if st.refuse { -1 } else { 0 };
                if !st.refuse {
                    if r.acls.is_empty() {
                        st.bound.remove(&r.sw_if_index);
                    } else {
                        st.bound.insert(r.sw_if_index, (r.n_input, r.acls.clone()));
                    }
                }
                let _ = tx.send(Event::Msg(format!(
                    "acl_interface_set_acl_list if={} input={} acls={:?}",
                    r.sw_if_index, r.n_input, r.acls
                )));
                out = reply_head("acl_interface_set_acl_list_reply");
                AclInterfaceSetAclListReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "acl_interface_list_dump" => {
                let mut d = Decoder::new(&req);
                let want = AclInterfaceListDump::decode(&mut d)
                    .expect("decodes as an ACL binding dump")
                    .sw_if_index;
                let snapshot: Vec<(u32, (u8, Vec<u32>))> = acls
                    .lock()
                    .unwrap()
                    .bound
                    .iter()
                    .filter(|(i, _)| want == u32::MAX || **i == want)
                    .map(|(i, v)| (*i, v.clone()))
                    .collect();
                for (sw_if_index, (n_input, list)) in snapshot {
                    let mut d = reply_head("acl_interface_list_details");
                    AclInterfaceListDetails {
                        context: ctx,
                        sw_if_index,
                        count: list.len() as u8,
                        n_input,
                        acls: list,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "mss_clamp_enable_disable" => {
                let mut d = Decoder::new(&req);
                let r = MssClampEnableDisable::decode(&mut d).expect("decodes as an mss_clamp set");
                let clears = r.ipv4_direction == 0 && r.ipv6_direction == 0;
                let retval =
                    if behaviour.reject_mss_clamp || (behaviour.reject_mss_clamp_clear && clears) {
                        -1
                    } else {
                        // VPP's `mssc_enable_disable`: a family with no
                        // direction holds the unset value.
                        let mss4 = if r.ipv4_direction == 0 {
                            0xffff
                        } else {
                            r.ipv4_mss
                        };
                        let mss6 = if r.ipv6_direction == 0 {
                            0xffff
                        } else {
                            r.ipv6_mss
                        };
                        let mut t = mss_clamps.lock().unwrap();
                        if r.ipv4_direction == 0 && r.ipv6_direction == 0 {
                            t.remove(&r.sw_if_index);
                        } else {
                            t.insert(
                                r.sw_if_index,
                                (r.ipv4_direction, mss4, r.ipv6_direction, mss6),
                            );
                        }
                        0
                    };
                let _ = tx.send(Event::Msg(format!(
                    "mss_clamp if={} dir4={} mss4={} dir6={} mss6={}",
                    r.sw_if_index, r.ipv4_direction, r.ipv4_mss, r.ipv6_direction, r.ipv6_mss
                )));
                out = reply_head("mss_clamp_enable_disable_reply");
                MssClampEnableDisableReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "mss_clamp_get" => {
                let snapshot: Vec<(u32, (u8, u16, u8, u16))> = mss_clamps
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|(i, v)| (*i, *v))
                    .collect();
                for (sw_if_index, (dir4, mss4, dir6, mss6)) in snapshot {
                    let mut d = reply_head("mss_clamp_details");
                    MssClampDetails {
                        context: ctx,
                        sw_if_index,
                        ipv4_mss: mss4,
                        ipv6_mss: mss6,
                        ipv4_direction: dir4,
                        ipv6_direction: dir6,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                out = reply_head("mss_clamp_get_reply");
                MssClampGetReply {
                    context: ctx,
                    retval: 0,
                    cursor: u32::MAX,
                }
                .encode(&mut out);
            }
            "af_packet_create_v3" => {
                let mut d = Decoder::new(&req);
                let r = AfPacketCreateV3::decode(&mut d).expect("decodes as an af_packet create");
                let (retval, idx) = if behaviour.reject_af_packet_create {
                    (-1, 0)
                } else {
                    let mut afp = af_packets.lock().unwrap();
                    let idx = AF_PACKET_BASE + afp.len() as u32;
                    afp.push((r.host_if_name.clone(), idx, r.hw_addr));
                    (0, idx)
                };
                let _ = tx.send(Event::Msg(format!(
                    "af_packet_create {} mac={:02x} mode={} flags={} rx_queues={}",
                    r.host_if_name, r.hw_addr[5], r.mode, r.flags, r.num_rx_queues
                )));
                out = reply_head("af_packet_create_v3_reply");
                AfPacketCreateV3Reply {
                    context: ctx,
                    retval,
                    sw_if_index: idx,
                }
                .encode(&mut out);
            }
            "af_packet_delete" => {
                let mut d = Decoder::new(&req);
                let r = AfPacketDelete::decode(&mut d).expect("decodes as an af_packet delete");
                let mut afp = af_packets.lock().unwrap();
                let before = afp.len();
                afp.retain(|(name, _, _)| *name != r.host_if_name);
                let _ = tx.send(Event::Msg(format!("af_packet_delete {}", r.host_if_name)));
                out = reply_head("af_packet_delete_reply");
                AfPacketDeleteReply {
                    context: ctx,
                    retval: if afp.len() < before { 0 } else { -1 },
                }
                .encode(&mut out);
            }
            "af_packet_dump" => {
                let snapshot = af_packets.lock().unwrap().clone();
                for (name, idx, _) in snapshot {
                    let mut d = reply_head("af_packet_details");
                    AfPacketDetails {
                        context: ctx,
                        sw_if_index: idx,
                        host_if_name: name,
                    }
                    .encode(&mut d);
                    write_frame(sock, &d);
                }
                continue;
            }
            "sw_interface_set_mac_address" => {
                // Payload: id(2) client_index(4) context(4) sw_if_index(4)
                // mac(6). Read by offset because the generated request
                // types are encode-only.
                let idx = u32::from_be_bytes([req[10], req[11], req[12], req[13]]);
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&req[14..20]);
                macs.insert(idx, mac);
                let _ = tx.send(Event::Msg(format!("set mac if={idx} mac={:02x}", mac[5])));
                let mut out = reply_head("sw_interface_set_mac_address_reply");
                SwInterfaceSetMacAddressReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
                write_frame(sock, &out);
                continue;
            }
            "create_loopback" => {
                let mut out = reply_head("create_loopback_reply");
                CreateLoopbackReply {
                    context: ctx,
                    sw_if_index: LOOPBACK_INDEX,
                    retval: 0,
                }
                .encode(&mut out);
                write_frame(sock, &out);
                continue;
            }
            "sw_interface_add_del_address" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceAddDelAddress::decode(&mut d).expect("decodes as an address op");
                let addr = packetframe_vpp_offload::fib_sync::from_address(&r.prefix.address)
                    .expect("an address op names a v4 or v6 address");
                let _ = tx.send(Event::Msg(format!(
                    "address if={} add={} {addr}/{}",
                    r.sw_if_index, r.is_add, r.prefix.len
                )));
                // IPv6 only, and adds only: VPP v26.06's conflict scan
                // (`ip6_add_del_interface_address`) answers an identical
                // re-add DUPLICATE_IF_ADDRESS (-127), as it does an
                // overlapping prefix on another interface — modelled
                // here as "the same address anywhere". IPv4 adds are
                // acknowledged and not tracked, as they always were:
                // every older test re-creates the loopback on a
                // reconnect and re-adds its v4 address, which real VPP
                // would refuse -105 on a surviving process — a gap this
                // fake keeps (see `adopt_loopback`).
                let retval = match (addr, r.is_add) {
                    (IpAddr::V6(a), true) => {
                        let key = (a.octets(), r.prefix.len);
                        let mut table = addresses6.lock().unwrap();
                        if table.values().flatten().any(|(o, _)| *o == key.0) {
                            -127
                        } else {
                            if !behaviour.drop_v6_address_adds {
                                table.entry(r.sw_if_index).or_default().push(key);
                            }
                            0
                        }
                    }
                    _ => 0,
                };
                let mut out = reply_head("sw_interface_add_del_address_reply");
                SwInterfaceAddDelAddressReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
                write_frame(sock, &out);
                continue;
            }
            "ip_address_dump" => {
                let mut d = Decoder::new(&req);
                let r = IpAddressDump::decode(&mut d).expect("decodes as an address dump");
                // The v6 table only: nothing in this module dumps v4
                // addresses, and answering empty for them is what a VPP
                // would say of an interface with none.
                if r.is_ipv6 {
                    let held = addresses6
                        .lock()
                        .unwrap()
                        .get(&r.sw_if_index)
                        .cloned()
                        .unwrap_or_default();
                    for (octets, len) in held {
                        let mut d = reply_head("ip_address_details");
                        IpAddressDetails {
                            context: ctx,
                            sw_if_index: r.sw_if_index,
                            prefix: Prefix {
                                address: Address {
                                    af: ADDRESS_IP6,
                                    un: AddressUnion(octets),
                                },
                                len,
                            },
                        }
                        .encode(&mut d);
                        write_frame(sock, &d);
                    }
                }
                continue;
            }
            "sw_interface_set_unnumbered" => {
                let mut d = Decoder::new(&req);
                let r =
                    SwInterfaceSetUnnumbered::decode(&mut d).expect("decodes as an unnumbered op");
                let _ = tx.send(Event::Msg(format!(
                    "unnumbered if={} to={} add={}",
                    r.unnumbered_sw_if_index, r.sw_if_index, r.is_add
                )));
                let mut out = reply_head("sw_interface_set_unnumbered_reply");
                SwInterfaceSetUnnumberedReply {
                    context: ctx,
                    retval: 0,
                }
                .encode(&mut out);
                write_frame(sock, &out);
                continue;
            }
            "cli_inband" => {
                let mut d = Decoder::new(&req);
                let cmd = CliInband::decode(&mut d)
                    .expect("decodes as a CLI request")
                    .cmd;
                let _ = tx.send(Event::Msg(format!("cli {cmd}")));
                if cmd == "show device debug" && behaviour.hangup_on_device_debug {
                    return None;
                }
                let reply = if let Some(name) = cmd.strip_prefix("show interface ") {
                    format!(
                        "              Name               Idx    State  MTU (L3/IP4/IP6/MPLS)     \
                         Counter          Count     \n{name}                  4      up          \
                         1500/0/0/0     tx packets {AF_PACKET_TX:>21}\n"
                    )
                } else if cmd.contains("ip6 fib summary") && behaviour.track_routes {
                    fib6_summary(&table6.lock().unwrap())
                } else if cmd.contains("fib summary") && behaviour.track_routes {
                    fib_summary(&table.lock().unwrap())
                } else if cmd == "show ip neighbor-stats" {
                    behaviour.neighbor_stats.to_string()
                } else if cmd == "show device debug" {
                    behaviour.show_device_debug.to_string()
                } else if cmd.contains("fib summary") {
                    // Not a table this fake can describe: an answer the
                    // client must refuse to fingerprint.
                    String::new()
                } else {
                    behaviour.show_errors.to_string()
                };
                let mut out = reply_head("cli_inband_reply");
                CliInbandReply {
                    context: ctx,
                    retval: 0,
                    reply,
                }
                .encode(&mut out);
                write_frame(sock, &out);
                continue;
            }
            "sw_interface_ip6_enable_disable" => {
                let mut d = Decoder::new(&req);
                let r = SwInterfaceIp6EnableDisable::decode(&mut d)
                    .expect("decodes as an ip6 enable op");
                let _ = tx.send(Event::Msg(format!(
                    "ip6 enable if={} enable={}",
                    r.sw_if_index, r.enable
                )));
                let mut enabled = ip6_enabled.lock().unwrap();
                let refused = r.enable
                    && behaviour
                        .refuse_ip6_enable
                        .is_some_and(|f| f.load(std::sync::atomic::Ordering::SeqCst));
                // VPP v26.06 `ip6_link_enable`: a re-enable answers
                // VALUE_EXIST (-81); a disable of a link that has none
                // answers IP6_NOT_ENABLED (-62).
                let retval = match (r.enable, enabled.contains(&r.sw_if_index)) {
                    _ if refused => -1,
                    (true, true) => -81,
                    (true, false) => {
                        enabled.insert(r.sw_if_index);
                        0
                    }
                    (false, true) => {
                        enabled.remove(&r.sw_if_index);
                        0
                    }
                    (false, false) => -62,
                };
                drop(enabled);
                out = reply_head("sw_interface_ip6_enable_disable_reply");
                SwInterfaceIp6EnableDisableReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "sw_interface_ip6nd_ra_config" => {
                let mut d = Decoder::new(&req);
                let r =
                    SwInterfaceIp6ndRaConfig::decode(&mut d).expect("decodes as an RA config op");
                let _ = tx.send(Event::Msg(format!(
                    "ra config if={} suppress={} is_no={}",
                    r.sw_if_index, r.suppress, r.is_no
                )));
                // `ip6_ra_config` refuses an interface with no ip6 link.
                let retval = if ip6_enabled.lock().unwrap().contains(&r.sw_if_index) {
                    0
                } else {
                    -62
                };
                out = reply_head("sw_interface_ip6nd_ra_config_reply");
                SwInterfaceIp6ndRaConfigReply {
                    context: ctx,
                    retval,
                }
                .encode(&mut out);
            }
            "control_ping" if behaviour.stall_pings_after == Some(0) => {
                // Silence, connection held open: the client blocks until
                // its read timeout.
                continue;
            }
            "control_ping" => {
                if let Some(n) = behaviour.stall_pings_after.as_mut() {
                    *n -= 1;
                }
                out = reply_head("control_ping_reply");
                ControlPingReply {
                    context: ctx,
                    retval: 0,
                    vpe_pid: 4242,
                }
                .encode(&mut out);
            }
            other => panic!("fake got unexpected message {other}"),
        }
        write_frame(sock, &out);
    }
}

/// One route as a surviving VPP would report it.
///
/// `has_nh` is the whole point: a real nexthop address plus a path type
/// of NORMAL on an interface we own is what our own drainer emits, and
/// is what the readback filter looks for. Leaving it zero produces the
/// shape of a connected route — attached, no nexthop — which must NOT be
/// adopted.
/// One `ip_route_add_del` applied to a table as VPP's API source would:
/// without `is_multipath` an add REPLACES the prefix's paths and a delete
/// removes the prefix; with it, an add appends each path the prefix does
/// not already have (VPP dedups an identical path) and a delete removes
/// the matching paths, the prefix going with its last one.
fn apply_route_op<K: Ord>(
    routes: &mut std::collections::BTreeMap<K, Vec<FibPath>>,
    key: K,
    r: &IpRouteAddDel,
) {
    let same = |a: &FibPath, b: &FibPath| {
        a.sw_if_index == b.sw_if_index && a.nh.address.0 == b.nh.address.0 && a.proto == b.proto
    };
    match (r.is_add, r.is_multipath) {
        (true, false) => {
            routes.insert(key, r.route.paths.clone());
        }
        (false, false) => {
            routes.remove(&key);
        }
        (true, true) => {
            let held = routes.entry(key).or_default();
            for p in &r.route.paths {
                if !held.iter().any(|h| same(h, p)) {
                    held.push(p.clone());
                }
            }
        }
        (false, true) => {
            if let Some(held) = routes.get_mut(&key) {
                held.retain(|h| !r.route.paths.iter().any(|p| same(h, p)));
                if held.is_empty() {
                    routes.remove(&key);
                }
            }
        }
    }
}

fn existing_route(addr: [u8; 4], len: u8, sw_if_index: u32, has_nh: bool, nh: [u8; 4]) -> IpRoute {
    let mut un = [0u8; 16];
    un[..4].copy_from_slice(&addr);
    let mut nh_un = [0u8; 16];
    if has_nh {
        // 192.0.2.1 unless told otherwise — the nexthop the tests'
        // mirror advertises.
        nh_un[..4].copy_from_slice(&nh);
    }
    IpRoute {
        table_id: 0,
        stats_index: 0,
        prefix: Prefix {
            address: Address {
                af: ADDRESS_IP4,
                un: AddressUnion(un),
            },
            len,
        },
        n_paths: 1,
        paths: vec![FibPath {
            sw_if_index,
            table_id: 0,
            rpf_id: 0,
            weight: 1,
            preference: 0,
            r#type: FIB_API_PATH_TYPE_NORMAL,
            flags: 0,
            proto: FIB_API_PATH_NH_PROTO_IP4,
            nh: FibPathNh {
                address: AddressUnion(nh_un),
                via_label: 0,
                obj_id: 0,
                classify_table_index: 0,
            },
            n_labels: 0,
            label_stack: Default::default(),
        }],
    }
}

fn details(sw_if_index: u32, name: &str, flags: u32, context: u32) -> SwInterfaceDetails {
    SwInterfaceDetails {
        context,
        sw_if_index,
        sup_sw_if_index: sw_if_index,
        l2_address: [0u8; 6],
        flags,
        r#type: 0,
        link_duplex: 0,
        link_speed: 2_500_000,
        link_mtu: 9000,
        mtu: [9000, 0, 0, 0],
        sub_id: 0,
        sub_number_of_tags: 0,
        sub_outer_vlan_id: 0,
        sub_inner_vlan_id: 0,
        sub_if_flags: 0,
        vtr_op: 0,
        vtr_push_dot1q: 0,
        vtr_tag1: 0,
        vtr_tag2: 0,
        outer_tag: 0,
        b_dmac: [0u8; 6],
        b_smac: [0u8; 6],
        b_vlanid: 0,
        i_sid: 0,
        interface_name: name.to_string(),
        interface_dev_type: "octeon".into(),
        tag: String::new(),
    }
}

fn path_on(sw_if_index: u32) -> FibPath {
    FibPath {
        sw_if_index,
        table_id: 0,
        rpf_id: 0,
        weight: 1,
        preference: 0,
        r#type: 0,
        flags: 0,
        proto: 0,
        nh: Default::default(),
        n_labels: 0,
        label_stack: Default::default(),
    }
}

fn prefix_of(p: IpPrefix) -> packetframe_vpp_offload::vpp_api::generated::Prefix {
    packetframe_vpp_offload::fib_sync::to_prefix(p)
}

pub fn v4(a: u8, b: u8) -> IpPrefix {
    IpPrefix::V4 {
        addr: [10, a, b, 0],
        prefix_len: 24,
    }
}

pub fn nh() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
}
