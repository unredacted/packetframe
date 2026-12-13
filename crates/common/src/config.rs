//! Config parser for PacketFrame (SPEC.md §6).
//!
//! Grammar is line-based. Leading/trailing whitespace and blank lines are
//! ignored. `#` starts an end-of-line comment. A `global` line or a
//! `module <name>` line begins a new section; directives belong to the current
//! section until the next section header. Unknown directives are fatal.
//!
//! Interface-existence checks for `attach` directives are performed by
//! [`Config::validate_interfaces`] rather than the parser, the parser stays
//! pure so it can run in contexts without `/sys/class/net` (tests, non-root,
//! cross-host audit).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use serde::Serialize;
use thiserror::Error;

pub const DEFAULT_BPFFS_ROOT: &str = "/sys/fs/bpf/packetframe";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/packetframe/state";

#[derive(Debug, Error)]
pub enum ConfigError {
    // PathBuf doesn't implement Display, so we format it manually via
    // a custom Display impl on a Path wrapper. Use {path:?} for the
    // thiserror-generated message, which round-trips through Debug.
    #[error("I/O error reading {path:?}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("parse error at line {line}: {message}")]
    Parse { line: usize, message: String },

    #[error("duplicate section `module {name}` (second occurrence at line {line})")]
    DuplicateModule { name: String, line: usize },

    #[error("duplicate global section (second occurrence at line {line})")]
    DuplicateGlobal { line: usize },

    #[error("interface `{iface}` (line {line}) does not exist in /sys/class/net")]
    InterfaceMissing { iface: String, line: usize },
}

impl ConfigError {
    fn parse(line: usize, msg: impl Into<String>) -> Self {
        Self::Parse {
            line,
            message: msg.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Config {
    pub global: GlobalConfig,
    pub modules: Vec<ModuleSection>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GlobalConfig {
    pub metrics_textfile: Option<PathBuf>,
    pub log_level: LogLevel,
    pub bpffs_root: PathBuf,
    pub state_dir: PathBuf,
    /// How long an attach during `packetframe run` waits for an earlier
    /// one's link to settle. See SPEC.md §11.8, on some drivers
    /// (rvu-nicpf observed) XDP attach briefly bounces the link, and
    /// attaching two bridge slaves of the same bridge inside one STP
    /// reconvergence window can trigger an L2 loop. So it spaces the
    /// ports of one bridge, and follows an attach that disturbed its link;
    /// other attaches do not wait (fast-path's `attach_pace`). Default 2s.
    /// `0s` disables.
    #[serde(with = "duration_seconds_serde")]
    pub attach_settle_time: Duration,
    /// `event-log <path>|off`: where the persistent event log lives
    /// ([`crate::events`]). Restart-only.
    pub event_log: EventLogTarget,
    /// `event-log-max <size>`: the per-file bound before rotation, in
    /// bytes. Restart-only.
    pub event_log_max: u64,
}

pub const DEFAULT_ATTACH_SETTLE_TIME: Duration = Duration::from_secs(2);

/// The `event-log` directive.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EventLogTarget {
    /// Not configured: `<state-dir>/events.log`.
    #[default]
    Default,
    Path(PathBuf),
    /// `event-log off`.
    Off,
}

impl GlobalConfig {
    /// The event log's file, or `None` when it is turned off.
    pub fn event_log_path(&self) -> Option<PathBuf> {
        match &self.event_log {
            EventLogTarget::Default => Some(self.state_dir.join(crate::events::DEFAULT_FILE_NAME)),
            EventLogTarget::Path(p) => Some(p.clone()),
            EventLogTarget::Off => None,
        }
    }
}

impl Default for GlobalConfig {
    fn default() -> Self {
        Self {
            metrics_textfile: None,
            log_level: LogLevel::Info,
            bpffs_root: PathBuf::from(DEFAULT_BPFFS_ROOT),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            attach_settle_time: DEFAULT_ATTACH_SETTLE_TIME,
            event_log: EventLogTarget::Default,
            event_log_max: crate::events::DEFAULT_MAX_BYTES,
        }
    }
}

mod duration_seconds_serde {
    use serde::Serializer;
    use std::time::Duration;

    pub fn serialize<S>(d: &Duration, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        // Keep the same `Ns` convention as `circuit-breaker window`.
        s.serialize_str(&format!("{}s", d.as_secs()))
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    /// The lowercase spelling: the one [`FromStr`] accepts, the one
    /// `Serialize` emits, and the one a `tracing` filter directive
    /// wants. Kept as one function so those three can't drift.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

impl FromStr for LogLevel {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "trace" => Ok(Self::Trace),
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            other => Err(format!(
                "unknown log-level `{other}` (expected trace|debug|info|warn|error)"
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModuleSection {
    pub name: String,
    pub directives: Vec<ModuleDirective>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum ModuleDirective {
    Attach {
        iface: String,
        mode: AttachMode,
        line: usize,
    },
    // --- vpp-offload module (phase 4). Directive namespace is shared
    // across module sections; these names are vpp-offload's. ---
    /// `port <iface> cores <n> steer on|off [vlans <id>[,<id>...]]` —
    /// VPP forwarding-domain membership for one physical port (VF +
    /// vfio + VPP interface, usable as egress) plus its steering
    /// state. Membership is all-or-nothing across the domain (a
    /// steered packet's best path may egress any port); `steer` is
    /// the per-port canary lever.
    ///
    /// `vlans` declares the 802.1Q tags steered ingress arrives with
    /// on a trunk port; the module creates a matching dot1q
    /// subinterface per id at attach. Without it, every tagged frame
    /// the MCAM diverts is punted at VPP's ethernet-input before any
    /// routing — measured on the primary 2026-08-14 (w20): 8.7M
    /// frames in two minutes, all punted, zero forwarded. Untagged
    /// ingress (an access port, or the PVID) needs no declaration.
    ///
    /// `cores` is how many VPP workers poll this port's rx queues
    /// (one queue per worker). `cores 0` gives the port no worker of
    /// its own: ONE shared worker is added for all such ports
    /// ([`vpp_worker_count`]), and the first `cores 0` port's queue is
    /// polled there. VPP's octeon driver places queues round-robin in
    /// creation order and offers no way to move them, so any further
    /// `cores 0` ports' queues wrap onto the dedicated workers — see
    /// the module's `cores::rx_placement_plan`. For egress-only members
    /// — while a port is unsteered its VF receives ~nothing, yet a
    /// dedicated worker would busy-poll a core for it.
    /// A `cores 0` port cannot `steer on` (validation refuses it);
    /// giving it a core of its own is restart-only, like every `cores`
    /// change.
    ///
    /// `direction` overrides the global `steer-direction` for this
    /// port's rules. The split a service-edge box wants: `src` on the
    /// service trunk (outbound rides VPP), `dst` on the transit ports
    /// (inbound rides VPP once `local-route` delivery exists). Absent
    /// = the global setting.
    ///
    /// `v6-divert <vid>[,<vid>…]|untagged` diverts IPv6 on this port into
    /// VPP: every TCP or UDP frame over IPv6 addressed to one of the
    /// port's receive MACs, arriving on a listed VLAN — outbound on a
    /// customer VLAN, inbound on a transit or IX port. By frame, not by
    /// prefix — the NIC cannot match a v6 address — so the allowlist does
    /// not scope it. ICMPv6 (neighbour discovery included) is never
    /// diverted; DNS, BGP and every `steer-keep6` stay on the kernel at
    /// higher priority, and the router's other own traffic is handed back
    /// to the kernel by VPP. Requires `v6 on`; each VID must be one
    /// the port's `vlans` carries (or the port is `vlans all`, checked
    /// against the kernel bridge when the rules are planned); `untagged`
    /// only on a port that declares no VLANs, because the NIC has no
    /// untagged-only match. Inert while the port is `steer off`, so the
    /// rollback lever stays one token. Hot-reloadable like `direction`.
    VppPort {
        iface: String,
        cores: u16,
        steer: bool,
        vlans: Vec<u16>,
        /// `vlans all`: the port's subinterfaces follow the tagged VLANs
        /// the kernel bridge carries on it, including ones added while
        /// VPP runs. `vlans` is empty when this is set.
        vlans_all: bool,
        direction: Option<VppSteerDirection>,
        v6_divert: Option<VppV6Divert>,
        line: usize,
    },
    /// `steer-keep6 <tcp|udp> <port> [dst|src|both]` — an IPv6 service
    /// the router terminates that stays on the kernel while a port
    /// diverts v6, installed at higher MCAM priority than the diversion.
    /// Repeatable; hot-reloadable. DNS (TCP/UDP 53) and BGP (TCP 179,
    /// both port fields) are built in, and ICMPv6 is never diverted at
    /// all. Protocol + port only, no address (the NIC has no v6 address
    /// match): it also keeps that protocol and port toward EXTERNAL
    /// destinations on the eBPF tier, which is intended. A new session to
    /// the router on a diverted VLAN or port that is not kept is refused by
    /// the guard on VPP's hand-back path (it admits only replies: TCP with
    /// ACK or RST set, UDP from a DNS or NTP server to an ephemeral port).
    /// Installed only while some port diverts v6.
    VppSteerKeep6(VppSteerKeep6),
    /// `vpp-binary <path>` — override the probed VPP binary path.
    VppBinary(String),
    /// `expected-routes <n>` — sizing input: the IPv4 table + headroom.
    /// The independent variable for VPP heap + hugepage arithmetic.
    /// `v6 on` sizes the IPv6 table from its own fixed budget on top of
    /// this, so turning it on never shrinks the room IPv4 has.
    ExpectedRoutes(u64),
    /// `hugepages <n>` — default-size hugepages to reserve at attach.
    /// Must be ≥ the minimum derived from `expected-routes`; the
    /// renderer errors at load otherwise.
    VppHugepages(u32),
    /// `steer-capacity <n>` — the ntuple rule table each steerable
    /// member port should hold, raised at attach through the driver's
    /// `mcam_count` devlink parameter where it has one. A request, not
    /// a promise: the table the NIC reports afterwards is the budget.
    /// Never shrinks a table. Bounded by [`VPP_MAX_STEER_CAPACITY`].
    VppSteerCapacity(u16),
    /// `loopback-address <ip>/<len>` — the address VPP's loopback holds,
    /// which every member port is unnumbered to.
    ///
    /// Not derivable, which is why it is configuration. A member port
    /// forwards nothing until IPv4 is enabled on it (traced on hardware
    /// 2026-08-07: frames reach `ip4-not-enabled` and are dropped), and
    /// the scheme that works is one loopback carrying the router address
    /// with the members unnumbered to it. Which address that should be
    /// is a per-box decision — the reference primary has a different
    /// address on each of four member ports and only one loopback — and
    /// it is also what sources ICMP, so PMTUD's frag-needed is only
    /// correct if an operator chose it deliberately.
    VppLoopbackAddress(Ipv4Prefix),
    /// `loopback-address6 <ipv6-address>` — a global IPv6 address VPP's
    /// loopback holds as a /128, beside `loopback-address`, so the
    /// ICMPv6 errors VPP originates for traffic it forwards (Time
    /// Exceeded, Packet Too Big, Destination Unreachable) have a source.
    ///
    /// Without it an owned interface has only its link-local, and VPP
    /// v26.06's error node DROPS the error rather than sending it from
    /// there: `ip6_sas_by_sw_if_index` finds no global address and
    /// `ip6-icmp-error` sends to error-drop. The members, subifs and
    /// BVIs are already unnumbered to the loopback, and unnumbered covers
    /// both families, so one /128 there sources every owned interface.
    ///
    /// Must be global unicast (2000::/3): an error sourced from a
    /// link-local, ULA or other scoped address is dropped off-link or at
    /// the first bogon filter. Requires `v6 on`. Must not be an address
    /// the host holds (refused at attach): VPP's loopback would answer for
    /// it too, so diverted TCP/UDP to it would end in VPP instead of the
    /// kernel. Restart-only, like `loopback-address`.
    VppLoopbackAddress6(Ipv6Addr),
    /// `steer-exempt <ip>/<len>` — a destination whose traffic stays on
    /// the kernel path while steering is on, installed as a
    /// higher-priority MCAM rule delivering to the PF. Repeatable.
    ///
    /// For the addresses that terminate ON this router: the gateway
    /// IPs of steered service VLANs above all. Without them,
    /// src-steered traffic destined to the router — monitoring
    /// replies, unicast DHCP renewals, management from the service
    /// net — matches the steer rules and dies in VPP, which has no
    /// local delivery. Measured on the primary (w23, 2026-08-14):
    /// 110,917 such packets blackholed in five steered minutes.
    /// Broadcast and multicast exemptions are built in and need no
    /// directive.
    VppSteerExempt(Ipv4Prefix),
    /// `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]` — clamp the TCP MSS
    /// of SYNs VPP routes to or from that VLAN, with VPP's `mss_clamp`
    /// plugin on the VLAN's L3 interface (its BVI when bridged, otherwise
    /// each member's subinterface), both directions.
    ///
    /// The fast path's `mss-clamp` runs in XDP, which a frame steered to
    /// VPP never reaches. This is the VPP side of it, per VLAN because
    /// the plugin's scope is an interface: every host on the VLAN is
    /// clamped, not only one prefix. A fast-path `mss-clamp <cidr>`
    /// whose prefix lies inside a `local-route` on this VLAN, at a value
    /// no lower than this one, counts as covered, and the steer that
    /// would otherwise bypass it is allowed. Hot-reloadable.
    VppMssClamp {
        vlan: u16,
        ip4: Option<u16>,
        ip6: Option<u16>,
        line: usize,
    },
    /// `drift-accept6 <ipv6-prefix>` — an `exempt-drift-v6` finding the
    /// operator has examined and accepted. A v6 finding whose destination
    /// is this prefix or inside it stops degrading health and is counted
    /// apart (`packetframe_vpp_exempt_drift_v6_accepted`). An
    /// acknowledgement, not a fix: diverted traffic to the prefix still
    /// dies in VPP. IPv6 only, because v6 has no `steer-exempt` to offer
    /// as the remedy v4 has. Repeatable; hot-reloadable; needs `v6 on`.
    /// Host bits must be zero and `/0` is refused.
    VppDriftAccept6 {
        prefix: Ipv6Prefix,
        line: usize,
    },
    /// `unresolvable-accept6 <ipv6-prefix>` — an unresolvable IPv6 route
    /// the operator has examined and accepted: typically their own
    /// announced aggregate, originated with the router as next hop and
    /// with no kernel route behind it. A route whose prefix is EXACTLY
    /// this one stops degrading `fib-v6` and is counted apart
    /// (`packetframe_vpp_family_routes{family="ipv6",
    /// state="unresolvable_accepted"}`). An acknowledgement, not a fix:
    /// the route stays out of VPP and diverted traffic to it still dies
    /// there. Exact, not covering, so an accept for an aggregate cannot
    /// hide a more specific route that goes unresolvable inside it later.
    /// IPv6 only: an unresolvable v4 route gates the first steer, and v4
    /// has `steer-exempt`. Repeatable; hot-reloadable; needs `v6 on`.
    /// Host bits must be zero and `/0` is refused.
    VppUnresolvableAccept6 {
        prefix: Ipv6Prefix,
        line: usize,
    },
    /// `require-table-complete on|off` — whether a first steer waits
    /// for the route mirror to be confirmed converged against bird.
    ///
    /// Default `on`. `off` is for deployments with no authority to
    /// compare against — the shadow has no bird of its own — and it
    /// means the operator owns the completeness judgement instead.
    VppRequireTableComplete(bool),
    /// `steer-at-start on|off` — whether a port configured `steer on` is
    /// a steering *want* from the start, so the first convergence steers
    /// once every gate passes, without an operator moving the lever.
    ///
    /// Default `off`: a first attach waits for the operator's lever move
    /// (the canary ladder). Read at attach only; a reload that changes it
    /// takes effect at the next start.
    VppSteerAtStart(bool),
    /// `steer-inbound-first on|off` — whether a fresh VPP's ports steered
    /// `direction dst` steer as soon as VPP holds every route their
    /// traffic can match, before the rest of the table is in. It acts
    /// only on a steer already wanted (`steer-at-start`, or one a crash
    /// carried over), and only a port that diverts IPv4 by destination
    /// alone steers early; every other port, and IPv6, waits for the
    /// full verify. Design: `docs/runbooks/vpp-early-steer-design.md`.
    ///
    /// Default `off`. Read at attach.
    VppSteerInboundFirst(bool),
    /// `dead-queue-avoid on|off` — whether a steered port's kernel
    /// receive queues found dead (they take no frames while the NIC drops
    /// every frame RSS hashes to them) are taken out of the port's RSS
    /// indirection table, and the table put back once the port has been
    /// re-opened.
    ///
    /// Default `on`. Read at attach.
    VppDeadQueueAvoid(bool),
    /// `unresolvable-ix withhold|block` — what an unresolvable IPv4 route
    /// does when every next hop is on an exchange LAN (a v4 `prefix` of a
    /// neigh-snoop `ix-mode` bridge) and none has been heard from yet.
    /// `withhold` (the default): it waits out of VPP, its steered traffic
    /// follows VPP's default route, it blocks no first steer and fails no
    /// verify, and it joins VPP when its next hop is heard. `block`: it
    /// blocks like any unresolvable route, as before 0.6.8. `true` is
    /// `withhold`. Inert without an `ix-mode` bridge. Read at attach.
    VppUnresolvableIx(bool),
    /// `v6 on|off` — whether VPP carries IPv6 routes and neighbours.
    ///
    /// Default `off`, which is VPP as it has always been: IPv4 only.
    /// `on` loads the v6 table into VPP (routes, static neighbours, ip6
    /// enabled on every egress interface with router advertisements
    /// suppressed) and sizes the main heap and stats segment for it.
    /// It steers nothing: whether any IPv6 is diverted into VPP is a
    /// separate, per-port decision. Restart-only — the segments are
    /// fixed when VPP starts.
    VppV6(bool),
    /// `steer-direction src|dst|both` — which side of the packet the
    /// MCAM rules match, per allowlisted prefix.
    ///
    /// Default `both`, which is right for pure-transit deployments
    /// where VPP can forward either direction of a flow. `src` is for
    /// service-edge deployments staging toward bidirectional: outbound
    /// (src ∈ the service prefix) rides VPP's full-table best path
    /// while inbound stays on the eBPF tier. Steering `dst` (or the
    /// `both` default) toward locally terminated prefixes additionally
    /// requires `local-route` coverage — VPP must be able to DELIVER
    /// what a dst rule diverts, and validation refuses the config
    /// otherwise rather than letting a canary discover the blackhole.
    /// The split-tier flow halves are safe under the stateless-transit
    /// invariant that steering already requires — no different from
    /// ECMP asymmetry. Per-port override: the `direction` tail on a
    /// `port` line.
    ///
    /// Hot-reloadable: the steering target is rebuilt from config on
    /// every `packetframe reconfigure`, and `steer` is a reconcile, so
    /// a direction change installs/removes exactly the delta.
    VppSteerDirection(VppSteerDirection),
    /// `local-route <v4-cidr> port <iface> vlan <vid>` — a locally
    /// terminated prefix VPP must DELIVER, not forward: an attached
    /// route onto the member port's dot1q subinterface, with kernel
    /// neighbours on the backing bridge mirrored as VPP static
    /// neighbours. Repeatable; restart-only.
    ///
    /// Two things hang off it. First, delivery: without it, steered
    /// traffic destined to the prefix dies in VPP (`null-node`), which
    /// is why dst-direction steering refuses to load unless every
    /// steerable local prefix has one. Second, shadowing: the route
    /// mirror's BGP view of the prefix is SKIPPED — the kernel tier
    /// delivers to bridge hosts before its FIB lookup, so a mirrored
    /// route inside a local prefix (the reference primary carries a
    /// host route as `unreachable` in bird) would blackhole in VPP
    /// what the kernel delivers fine. The prefix must match a
    /// fast-path `local-prefix` (same tier-agreement philosophy as
    /// the membership rule; the kernel bridge device comes from its
    /// `via`), and the port must declare the vlan in its `vlans`.
    VppLocalRoute {
        prefix: Ipv4Prefix,
        iface: String,
        vlan: u16,
        line: usize,
    },
    /// `local-route6 <v6-cidr> port <iface> vlan <vid>` — the IPv6
    /// counterpart of [`Self::VppLocalRoute`]: an attached route for a
    /// customer prefix onto the same BVI / subif / VF, with the same
    /// shadowing of the mirror's view inside it. Repeatable;
    /// restart-only.
    ///
    /// Two things hang off it. First, delivery at all: `local-prefix6`'s
    /// `/128`s are local-ARP routes, which never reach VPP, so a
    /// customer host's static neighbour is VPP's only way to it — and a
    /// static neighbour becomes a usable host route (its adj-fib) only
    /// under an attached cover on the same interface. Second, the hosts
    /// the kernel has never resolved. Customers talk to the router from
    /// link-local addresses, so the kernel rarely holds their globals
    /// (and privacy addresses rotate daily). With the attached route, a
    /// packet for such a host takes VPP's glean, which solicits it from
    /// the interface's link-local; the reply is ICMPv6, which is never
    /// diverted, so it reaches the kernel bridge, where neigh-snoop
    /// learns it and installs it `STALE` — and from there it enters VPP
    /// as a static neighbour like any other.
    ///
    /// Same structural rules as `local-route`, with the cover a
    /// fast-path `local-prefix6` (the kernel bridge device comes from
    /// its `via`), and it requires `v6 on`: without it VPP carries no
    /// IPv6 and has ip6 enabled on no interface.
    VppLocalRoute6 {
        prefix: Ipv6Prefix,
        iface: String,
        vlan: u16,
        line: usize,
    },
    AllowPrefix4(Ipv4Prefix),
    AllowPrefix6(Ipv6Prefix),
    /// Connected/local prefix the operator wants packetframe to
    /// fast-path inbound traffic for. Bird's iBGP feed gives us the
    /// /24 with an unresolvable next-hop (a self-IP for direct-origin
    /// routes), so without per-host /32 entries the LPM lookup hits
    /// the /24 with `state=Incomplete` and bumps `fib_no_neigh`
    /// XDP_PASS to kernel for every packet. With a `local-prefix`
    /// directive, [`NetlinkNeighborResolver`] walks the kernel's
    /// neighbour table for IPs within `cidr` reachable via `iface`
    /// and synthesizes per-/32 `RouteEvent::Add { peer_id: LocalArp,
    /// prefix: /32, nexthops: [host_ip] }` events into FibProgrammer.
    /// The host's own MAC (already in the kernel ARP cache) is what
    /// `state=Resolved` writes into `NEXTHOPS[id].dst_mac`, and the
    /// /32 wins in the LPM walk over the /24 from the BGP feed
    /// inbound packets to that customer fast-path via `bpf_redirect_map`.
    /// New in v0.2.1; complements the BgpListener fallback fix.
    LocalPrefix {
        cidr: Ipv4Prefix,
        iface: String,
        /// v0.2.1 issue #32: when true (operator added `arp-scavenge`
        /// after the iface), the resolver issues an ARP probe for every
        /// IP in the CIDR at startup so quiet hosts (e.g. Ceph
        /// nodes that never speak L3 with the gateway) get registered
        /// and fast-pathed. Capped to /22 to avoid `gc_thresh3` overflow
        /// + visible ARP storms on operator networks. Off by default.
        arp_scavenge: bool,
        line: usize,
    },
    /// IPv6 counterpart of [`Self::LocalPrefix`]: `local-prefix6 <cidr>
    /// via <iface>`. The resolver synthesizes per-/128 routes from the
    /// kernel's NDP neighbour table, nexthop = the host itself, so the
    /// /128 wins the `FIB_V6` LPM walk over any covering route.
    ///
    /// Deliberately has **no** `arp-scavenge` counterpart. Enumeration
    /// is the wrong tool for IPv6 at any cap: SLAAC (RFC 4862) and
    /// stable-privacy addressing (RFC 7217) scatter host addresses
    /// across the full 64-bit interface-identifier space, so a swept
    /// range would match essentially no autoconfigured host. The hosts a
    /// sweep *could* find (hand-numbered `::1..::ff` servers) are
    /// statically configured and actively talking, which means they are
    /// already in the neighbour table that reactive seeding reads. See
    /// `docs/runbooks/packetframe-fib.md`.
    ///
    /// Requires a matching `allow-prefix6`: the allowlist is consulted
    /// before the FIB lookup, so a /128 in `FIB_V6` does nothing if the
    /// covering prefix isn't allowlisted. Restart-only, like its v4
    /// sibling; SIGHUP does not reconcile it.
    LocalPrefix6 {
        cidr: Ipv6Prefix,
        iface: String,
        line: usize,
    },
    /// Synthetic IPv4 default route for the PacketFrame FIB (v0.2.1). With
    /// `fallback-default via <iface> nexthop <ipv4>`, the resolver
    /// injects a `RouteEvent::Add { prefix: 0.0.0.0/0, nexthops: [nh] }`
    /// at startup. Every more-specific bird-fed route still wins in
    /// LPM; the /0 catches destinations bird's iBGP feed doesn't have.
    ///
    /// Bird's `default4` is `unreachable` by design (pathvector's
    /// `accept-default: false` keeps stray defaults out of the RIB),
    /// so packetframe never gets a usable 0.0.0.0/0 from the feed.
    /// Without one in the FIB, traffic to destinations bird doesn't
    /// know (RFC 1918, CGNAT, test-net, anything outside DFZ) misses
    /// LPM, falls to slow path, and clogs conntrack with flows that
    /// just get dropped upstream anyway. With this fallback, those
    /// packets XDP-redirect to upstream, same upstream behavior,
    /// but conntrack stays out of it.
    FallbackDefault {
        iface: String,
        nexthop: Ipv4Addr,
        line: usize,
    },
    /// `wan-egress from <cidr> [from <cidr> ...] [keep <cidr> ...]`:
    /// traffic from `sources` skips the `main` routing table (where a
    /// full BGP table lives) and continues with the policy rules that
    /// follow it, i.e. the platform's own WAN selection and NAT. Only
    /// destinations in the keep set still use `main`.
    ///
    /// `keep` holds the operator's explicit entries only; the default
    /// keep set (RFC 1918, RFC 6598, link-local, and every IPv4
    /// `allow-prefix` / `local-prefix`) is added by the fast-path
    /// module, which is also where the policy rules are installed and
    /// reconciled. IPv4 only: there is no NAT66 for the IPv6 half to
    /// fall back to. At most one per section (the parser refuses a
    /// second line). SIGHUP-reconcilable.
    WanEgress {
        sources: Vec<Ipv4Prefix>,
        keep: Vec<Ipv4Prefix>,
        line: usize,
    },
    /// XDP-time prefix block (v0.2.1). When dst (or src for symmetry)
    /// falls in `block-prefix <cidr>` AND the packet is otherwise
    /// allowlist-matched, the program returns `XDP_DROP` rather than
    /// XDP_PASS-to-kernel. Used to drop traffic toward bogons /
    /// RFC 1918 / CGNAT, destinations that would just get RST'd
    /// upstream anyway, but currently waste skb allocation +
    /// netfilter walk + conntrack capacity. Operator opt-in: empty
    /// list = no behavior change.
    BlockPrefix {
        cidr: Ipv4Prefix,
        line: usize,
    },
    /// MSS clamping for matched TCP SYN/SYN-ACK packets (v0.2.4+).
    /// Closes the SPEC §11.4 gap where iptables `TCPMSS` rules don't
    /// fire on fast-pathed flows because XDP redirect bypasses
    /// netfilter. Four grammars:
    ///
    /// - `mss-clamp <mtu>`, global default for all matched TCP SYNs
    /// - `mss-clamp via <iface> <mtu>`, per-egress-iface
    /// - `mss-clamp <cidr> <mtu>`, per-src-or-dst-prefix (any egress)
    /// - `mss-clamp <cidr> via <iface> <mtu>`, most specific
    ///
    /// Lookup precedence at XDP runtime, most specific wins:
    /// `(prefix + iface)` then `prefix` then `iface` then `global`.
    /// Prefix matches on src OR dst (mirrors `allow-prefix`).
    /// Lower-if-higher policy, only rewrites when the SYN's existing
    /// MSS is greater than the configured clamp (matches iptables
    /// `TCPMSS --set-mss` semantics).
    MssClamp {
        prefix: Option<MssClampPrefix>,
        iface: Option<String>,
        mss: u16,
        line: usize,
    },
    DryRun(bool),
    /// `dry-run until-seeded`: pass every packet to the kernel, as `on`,
    /// until the route mirror is known whole (a route-ledger seed applied
    /// whole, or the route source's first End-of-RIB), then forward, as
    /// `off`, without a reload. Needs `forwarding-mode packetframe-fib`
    /// (or `compare`) and a `route-source`.
    DryRunUntilSeeded,
    /// `fib-cache on|off` — destination cache in front of the
    /// PacketFrame FIB LPM lookups (default off; an experiment with an explicit
    /// kill criterion, see docs). Caches the FibValue keyed on the
    /// full destination address; invalidated globally on every route
    /// change via a generation counter owned by the FibProgrammer.
    /// Only meaningful under `forwarding-mode packetframe-fib`; parsed and
    /// inert otherwise (warned at apply time). SIGHUP-reconcilable.
    FibCache(bool),
    /// `route-ledger on|off [max-age <seconds>]` — the fast-path route
    /// ledger: a clean stop preserves the route mirror's route-source
    /// advertisements in `<state-dir>/fast-path-route-ledger.bin`, and
    /// the next start seeds the mirror from it before the route source
    /// connects. Default on, `max-age` [`ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS`].
    /// Only meaningful under `forwarding-mode packetframe-fib`; the
    /// start that finds a ledger under any other mode consumes and
    /// refuses it by name. SIGHUP-applicable: the stop reads the setting
    /// in force when it runs. See `docs/runbooks/packetframe-fib.md`.
    RouteLedger {
        spec: RouteLedgerSpec,
        line: usize,
    },
    /// `route-ledger-replica push <addr>:<port> key <path> [every <s>]`
    /// or `route-ledger-replica listen <addr>:<port> from <ip> key <path>
    /// dir <path>`: replicate the route ledger to an HA standby, which
    /// adopts it when its route source first connects. Absent ⇒ off. At
    /// most one `push` and one `listen` per section; both on one box is
    /// the symmetric HA pair. Read at start. See
    /// `docs/runbooks/packetframe-fib.md`, "Replicating the ledger to a
    /// standby".
    RouteLedgerReplica {
        spec: RouteLedgerReplicaSpec,
        line: usize,
    },
    /// `coalesce [rx-usecs <n>] [rx-frames <n>] [tx-usecs <n>]
    /// [tx-frames <n>]` — NIC interrupt coalescing applied to every
    /// interface this module attaches (never to one it does not), via
    /// `SIOCETHTOOL` get → merge → set → read back. Unnamed parameters
    /// keep the driver's value. The prior values are recorded in
    /// `<state-dir>/coalesce.json` and written back by `detach`. A
    /// driver that refuses is a WARN, never an attach failure: this is
    /// a performance knob. **Restart-only** (applied at attach, like
    /// `attach` itself); a reload that edits it is refused by name.
    /// The numbers are platform-tuned — see the generic-mode
    /// performance runbook for the measurement behind the example.
    Coalesce {
        spec: crate::ethtool::CoalesceSpec,
        line: usize,
    },
    /// `bridge-resolve auto|on|off` — bridge egress short-circuit
    /// (SPEC §4.7 extension). When the FIB resolves a nexthop whose
    /// egress device is a Linux bridge whose **single forwarding
    /// member** is a VLAN subinterface (`br1337` → `switch0.1337` →
    /// `switch0`), the loader installs a `VLAN_RESOLVE` entry keyed on
    /// the *bridge* ifindex so the datapath tags and redirects straight
    /// to the underlying device, skipping the software bridge traversal
    /// and the subif device. The wire frame is identical to what the
    /// bridge stack would emit; multi-member bridges never qualify
    /// (picking a port needs the FDB, which the datapath can't consult).
    /// `Auto` (default) installs wherever discovery proves the shape;
    /// `On` is accepted as a synonym for `Auto` (there is nothing to
    /// force — an unprovable topology stays on the kernel path);
    /// `Off` disables installation and is the SIGHUP-able rollback.
    BridgeResolve(ToggleAutoOnOff),
    /// `fdb-pin auto|on|off` — FDB-pinned direct-to-port egress.
    /// Extends the bridge egress short-circuit one hop
    /// further: when a short-circuited chain's underlying device is
    /// itself a multi-member bridge (`br1337` → `switch0.1337` →
    /// `switch0` over `eth0/4/5`), the NeighborResolver consults
    /// `switch0`'s FDB for each nexthop MAC and pins the nexthop's
    /// egress to the specific member port + VID, skipping the bridge
    /// transmit path (FDB lookup, ebtables, the egress qdisc, and the
    /// AF_PACKET tap walk) entirely. Pins invalidate live on AF_BRIDGE
    /// FDB events (MAC move, age-out) and fall back to the bridge
    /// path whenever the FDB has no answer. Requires `bridge-resolve`
    /// active (the pin extends that proof); no-op otherwise. **Default
    /// off**, unlike `bridge-resolve`: `Auto` (the default) means off,
    /// only `On` arms it, `Off` = never pin (see `fdb_pin_enabled` in
    /// fast-path's `linux_impl`). **Restart-only** (attach-time-bound, like
    /// `local-prefix`): the chain snapshot and the FDB subscription
    /// live in the resolver, which is constructed at attach. Editing
    /// this directive and reloading leaves the running state
    /// untouched.
    FdbPin(ToggleAutoOnOff),
    CircuitBreaker(CircuitBreakerSpec),
    /// Operator override for a driver-specific workaround. Currently
    /// the only defined knob is `rvu-nicpf-head-shift` (SPEC
    /// §11.1(c)), see [`DriverWorkaround`] for the axes.
    DriverWorkaround(DriverWorkaround),
    // --- PacketFrame FIB (Option F, Phase 1) ---
    /// Selects the forwarding lookup path. `kernel-fib` (default)
    /// uses the existing `bpf_fib_lookup()`; `packetframe-fib` consults
    /// the module's own LPM-trie FIB + NEXTHOPS array; `compare`
    /// runs both and bumps CompareAgree/CompareDisagree (pre-cutover
    /// validation, temporary).
    ForwardingMode(ForwardingMode),
    /// RouteSource configuration, where the PacketFrame FIB gets its
    /// routes. Two kinds: `bmp <addr>:<port>` and `bgp <addr>:<port>
    /// local-as <asn> peer-as <asn>`. Spawned by the RouteController
    /// when this is set and `forwarding-mode` is `packetframe-fib` or
    /// `compare`. See [`RouteSourceSpec`] for the per-kind shape.
    RouteSource(RouteSourceSpec),
    /// Which authority the integrity checker cross-checks the mirror
    /// against — the thing that decides whether "the mirror disagrees
    /// with the RIB" is a real alarm or a comparison against the wrong
    /// reference. See [`IntegrityAuthoritySpec`]. Absent ⇒ `Birdc` with
    /// the default path, which is the fleet's shape and preserves
    /// every existing config.
    IntegrityAuthority(IntegrityAuthoritySpec),
    /// Max entries for the PacketFrame FIB LPM tries and side arrays.
    /// Accepted but **not yet runtime-applied**, aya / kernel
    /// allocate maps at compile-time sizes set in
    /// `crates/modules/fast-path/bpf/src/maps.rs`. The directive is
    /// preserved for operator config forward-compatibility; actual
    /// runtime sizing requires a recompile of the BPF ELF with
    /// matching constants.
    FibSize(FibSizeDirective),
    /// Default ECMP hash tuple width (3, 4, or 5). Written into
    /// `FIB_CONFIG.default_hash_mode` at load time.
    EcmpDefaultHashMode(EcmpHashMode),
    /// `ecmp-max-local-pref <n>` — the highest LOCAL_PREF at which the
    /// PacketFrame FIB forms an ECMP group from a prefix's ADD-PATH
    /// advertisements. A prefix whose top local-pref tier is above `n`
    /// installs one nexthop, the tier's lowest address; at or below `n`
    /// the whole tier is the group, as without the directive. Absent ⇒
    /// every tier forms ECMP. Read by the programmer under
    /// `packetframe-fib`/`compare`. **Restart-only**: a reload that
    /// changes it is refused by name, because every installed prefix
    /// would need recomputing, and a restart already does that from the
    /// route ledger. See `docs/runbooks/packetframe-fib.md`, "Multi-NH
    /// ECMP from BGP".
    EcmpMaxLocalPref {
        local_pref: u32,
        line: usize,
    },
    // --- guard module (tc-egress frame policer). Directive namespace
    // is shared across module sections; these names are guard's. ---
    /// `interface <iface>` — the guard attach set: one tc-egress
    /// cls_bpf classifier per listed interface. **Restart-only**, like
    /// fast-path's `attach`: the filter and the expected-MAC snapshot
    /// are attach-time-bound. An `interface` line with no class rules
    /// naming it is refused at load (a policer that polices nothing
    /// would attach and report healthy — a silent no-op).
    GuardInterface {
        iface: String,
        line: usize,
    },
    /// `arp-ns-ratelimit <iface> rate <n>/<dur> [burst <m>] [monitor]`
    /// — per-target token bucket over egress ARP requests and ICMPv6
    /// Neighbor Solicitations: `n` frames per `dur` **per target
    /// address**, with up to `burst` back-to-back (default: `n`).
    /// Legitimate kernel resolution (up to 3 probes 1 s apart per
    /// attempt) passes; a firmware daemon re-probing the same targets
    /// forever clamps to the configured rate. `monitor` counts
    /// would-drops without enforcing. Hot-reloadable: SIGHUP rewrites
    /// the per-ifindex config map; bucket state is deliberately not
    /// flushed (stale deadlines converge within one old-burst window).
    GuardArpNsRatelimit {
        iface: String,
        rate: u32,
        per: Duration,
        burst: u32,
        monitor: bool,
        line: usize,
    },
    /// `bcast-mcast-ratelimit <iface> rate <n>/<dur> [burst <m>]
    /// [monitor]` — coarse per-interface token bucket over any egress
    /// frame with the dst-MAC I/G bit set that no earlier guard class
    /// terminated (ARP replies/GARP, MLD, LLC/BPDUs, the next noisy
    /// daemon). Hot-reloadable, same reload semantics as
    /// `arp-ns-ratelimit`.
    GuardBcastMcastRatelimit {
        iface: String,
        rate: u32,
        per: Duration,
        burst: u32,
        monitor: bool,
        line: usize,
    },
    /// `lldp <iface> drop|monitor` — egress LLDP (ethertype 0x88cc).
    /// The action is mandatory: `drop` enforces, `monitor` counts
    /// would-drops. Hot-reloadable. Note LLDP's dst MAC is multicast,
    /// so with this class disabled LLDP still lands in
    /// `bcast-mcast-ratelimit`'s budget.
    GuardLldp {
        iface: String,
        monitor: bool,
        line: usize,
    },
    /// `foreign-src <iface> drop|monitor` — drop any egress frame
    /// whose source MAC is not the interface's own (the "one MAC per
    /// member per VLAN" invariant IX port security enforces). The
    /// expected MAC is read from the interface at attach —
    /// self-referential, so an HA role change needs no config edit,
    /// but a MAC change on a live interface needs a restart. In
    /// `monitor` the frame is counted and **continues** through the
    /// remaining classes (a foreign-MAC ARP storm must still hit the
    /// ARP limiter). Hot-reloadable (action only).
    GuardForeignSrc {
        iface: String,
        monitor: bool,
        line: usize,
    },
    // --- neigh-snoop module (passive ARP/ND neighbour snooper). Shared
    // directive namespace; these names are neigh-snoop's. `interface`
    // already belongs to guard, hence `bridge`. ---
    /// `bridge <iface> [ix-mode]` — a bridge to snoop. **Restart-only**
    /// (the capture socket and the persisted-table file are bound to
    /// the name at attach). Tracked by *name*: the platform daemon
    /// destroys and recreates bridges on provision, so an absent
    /// bridge is not a startup error — the module waits for it.
    /// `ix-mode` additionally tells fast-path's neighbour resolver to
    /// stop issuing its own broadcast probes for nexthops routed via
    /// this bridge (packetframe-fib only; inert under kernel-fib).
    SnoopBridge {
        iface: String,
        ix_mode: bool,
        line: usize,
    },
    /// `prefix <iface> <cidr>` — an address range the snooper may
    /// learn on that bridge. Repeated; v4 and v6 both accepted; a
    /// bridge with zero prefixes is refused (an empty allowlist learns
    /// nothing and reports healthy). `/0` is refused. Hot-reloadable.
    SnoopPrefix {
        iface: String,
        cidr: ipnet::IpNet,
        line: usize,
    },
    /// `deny-mac <mac>` — never learn or install this hardware address
    /// (an HA standby, the aggregation switch). Each bridge's own MAC
    /// is denied implicitly. Repeated; hot-reloadable.
    SnoopDenyMac {
        mac: [u8; 6],
        line: usize,
    },
    /// `peer <iface> <ip> [<ip>...] [route-server]` — one router on the
    /// fabric and every address it uses there. Configured peers
    /// produce a `never_heard` health set and one INFO line the first
    /// time each is learned. Because the exchange enforces one MAC per
    /// member port, a MAC learned for any address on the line is
    /// installed for the others too (how a route server's v6 global
    /// gets a MAC when it only ever sources NS from link-local).
    /// `route-server` marks a router whose received routes feed the
    /// route-server coverage measurement. Hot-reloadable.
    SnoopPeer {
        iface: String,
        addrs: Vec<IpAddr>,
        route_server: bool,
        line: usize,
    },
    /// `persist-dir <path>` — where `<bridge>.json` learned-table files
    /// live. Default `<state-dir>/neigh-cache`. **Restart-only**.
    SnoopPersistDir {
        path: PathBuf,
        line: usize,
    },
    /// `seed-max-age <N>d` — persisted entries not heard for longer are
    /// dropped from the file and never re-seeded. Default 14d. Hot.
    SnoopSeedMaxAge {
        max_age: Duration,
        line: usize,
    },
    /// `install-rate <n>/<dur>` — kernel neighbour writes, daemon-wide
    /// and shared round-robin across bridges, so a boot-time seed does
    /// not stall the netlink socket other daemons share. Default 50/1s.
    /// Hot.
    SnoopInstallRate {
        rate: u32,
        per: Duration,
        line: usize,
    },
    /// `table-max <n>` — learned entries per bridge; least recently
    /// seen is evicted when full. Default 4096. Hot (a shrink evicts).
    SnoopTableMax {
        max: u32,
        line: usize,
    },
    /// `coverage-interval <N>s` — how often the kernel-route next-hop
    /// coverage is recomputed per bridge. Default 60s. Hot.
    SnoopCoverageInterval {
        interval: Duration,
        line: usize,
    },
    /// `frr-gate v4 <list> v6 <list> [interval <N>s] [remove-after <N>s]`
    /// — enable reconciling FRR's two runtime next-hop prefix-lists
    /// (the dynamic half of the IX next-hop gate) from the kernel
    /// mirror through `vtysh`. Presence and list names are
    /// **restart-only**; interval and remove-after are hot.
    SnoopFrrGate {
        v4_list: String,
        v6_list: String,
        interval: Duration,
        remove_after: Duration,
        line: usize,
    },
    /// `rs-coverage-interval <N>s` — how often each `route-server`
    /// peer's received routes are dumped to measure how many of its
    /// prefixes are still demoted. Default 300s: the dump is large (one
    /// JSON object per received prefix), so the floor is for tests, not
    /// for production. Hot.
    SnoopRsCoverageInterval {
        interval: Duration,
        line: usize,
    },
    /// `rearm-failed <N>s` — on `ix-mode` bridges, put a learned MAC
    /// back as `NUD_STALE` when the kernel fails that neighbour, if it
    /// was heard within N. Bounded per address (attempts and backoff).
    /// Absent by default (off). Hot.
    SnoopRearmFailed {
        max_age: Duration,
        line: usize,
    },
    // --- flow-export module (sampled packets to flow collectors).
    // Shared directive namespace; these names are flow-export's. ---
    /// `source-address <ip>` — the exporter's address: the sFlow agent
    /// address in every datagram, and the source every collector sees
    /// (collectors key exporters on it). Required. **Restart-only**.
    FlowSourceAddress {
        addr: IpAddr,
        line: usize,
    },
    /// `sample-rate <n>` — one packet in `n` is sampled, on every path.
    /// Default [`FLOW_DEFAULT_RATE`]; at least [`FLOW_MIN_RATE`]. Below
    /// [`FLOW_BUDGET_RATE`] it is accepted and reported over budget: the
    /// sampler's cost is qualified only at 1:1000 or sparser. Hot.
    FlowSampleRate {
        rate: u32,
        line: usize,
    },
    /// `header-bytes <n>` — leading bytes of each sampled packet sent to
    /// collectors, within [`FLOW_HEADER_BYTES_RANGE`]. Default
    /// [`FLOW_DEFAULT_HEADER_BYTES`]. Hot.
    FlowHeaderBytes {
        bytes: u32,
        line: usize,
    },
    /// `path-mtu <bytes>` — the MTU of the path to the collectors, within
    /// [`FLOW_PATH_MTU_RANGE`]: every datagram fits it with room for IPv6
    /// and UDP headers ([`FLOW_DATAGRAM_OVERHEAD`]), so a tunnel's smaller
    /// MTU (Tailscale's is 1280) fragments none. Unset, datagrams are
    /// [`FLOW_DEFAULT_DATAGRAM`] bytes, inside any 1500-byte path. Hot.
    FlowPathMtu {
        mtu: u32,
        line: usize,
    },
    /// `collector <name> sflow|ipfix <ip>:<port> [kind stats|ddos]` — a
    /// collector, the format it takes, and what it is for. `kind ddos`
    /// takes sFlow only. Hot.
    FlowCollector {
        name: String,
        format: CollectorFormat,
        addr: std::net::SocketAddr,
        kind: CollectorKind,
        profile: CollectorProfile,
        line: usize,
    },
    /// `kernel-sample <iface>` — sample an interface no fast-path program
    /// or VPP is on, with flow-export's own tc-ingress sampler: traffic the
    /// kernel forwards or receives there. Repeatable. **Restart-only**.
    FlowKernelSample {
        iface: String,
        line: usize,
    },
    /// `privacy-local-prefix <cidr>` — an address inside it is local, kept
    /// whole by the privacy profiles that drop or truncate the others.
    /// Repeatable; none given means fast-path's allowlist. Hot.
    FlowLocalPrefix {
        prefix: crate::fib::IpPrefix,
        line: usize,
    },
    /// `flow-cache [entries <n>] [active <s>] [inactive <s>]` — the IPFIX
    /// flow cache: flows held per observation domain (the oldest is
    /// exported to make room), and how long after a flow's first and last
    /// packet it is exported. Defaults [`FLOW_CACHE_ENTRIES_DEFAULT`],
    /// [`FLOW_ACTIVE_TIMEOUT_DEFAULT`], [`FLOW_INACTIVE_TIMEOUT_DEFAULT`].
    /// Hot.
    FlowCache {
        entries: usize,
        active: Duration,
        inactive: Duration,
        line: usize,
    },
}

/// What a flow collector receives.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CollectorFormat {
    /// sFlow v5 flow samples with raw packet headers.
    Sflow,
    /// IPFIX flow records (RFC 7011), each observation domain's rate in a
    /// selector options record.
    Ipfix,
}

/// What an IPFIX collector is told of the addresses in a flow. *Local*
/// is inside `privacy-local-prefix` (fast-path's allowlist by default).
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum CollectorProfile {
    /// Addresses as observed.
    #[default]
    Full,
    /// Each address that is not local cut to its /24 (IPv4) or /48 (IPv6).
    Truncate,
    /// Only local addresses: a flow between two remote ones (transit)
    /// carries neither.
    NoRemote,
    /// No addresses at all: the AS pair, ports and protocol.
    AsOnly,
}

impl CollectorProfile {
    pub fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Truncate => "truncate",
            Self::NoRemote => "no-remote",
            Self::AsOnly => "as-only",
        }
    }
}

impl CollectorFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::Sflow => "sflow",
            Self::Ipfix => "ipfix",
        }
    }
}

/// What a flow collector is for: it decides which formats and privacy
/// profiles it may take.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CollectorKind {
    /// Traffic statistics (Akvorado).
    Stats,
    /// Attack detection (FastNetMon).
    Ddos,
}

/// One side of the [`ModuleDirective::MssClamp`] discriminator
/// either an IPv4 or IPv6 prefix. Userspace dispatches on this when
/// populating the `MSS_CLAMP_V4` / `MSS_CLAMP_V6` LPM tries.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", tag = "family", content = "cidr")]
pub enum MssClampPrefix {
    V4(Ipv4Prefix),
    V6(Ipv6Prefix),
}

/// Forwarding-path selector. `KernelFib` keeps today's behavior
/// bpf_fib_lookup() and the legacy success path. `PacketframeFib` routes
/// through the Option-F LPM trie + nexthop cache. `Compare` runs
/// both and bumps disagreement counters; the kernel result is
/// authoritative.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardingMode {
    #[default]
    KernelFib,
    PacketframeFib,
    Compare,
}

/// Former name of [`ForwardingMode::PacketframeFib`], still accepted.
const DEPRECATED_PACKETFRAME_FIB: &str = "custom-fib";

impl FromStr for ForwardingMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "kernel-fib" => Ok(Self::KernelFib),
            "packetframe-fib" => Ok(Self::PacketframeFib),
            // The name through 0.5.0. Deployed configs carry it, and a
            // daemon that refused its own config would leave every
            // flow on the conntrack path; the directive parser warns.
            DEPRECATED_PACKETFRAME_FIB => Ok(Self::PacketframeFib),
            "compare" => Ok(Self::Compare),
            other => Err(format!(
                "expected `kernel-fib`, `packetframe-fib`, or `compare`, got `{other}`"
            )),
        }
    }
}

/// RouteSource configuration. Two impls today: BMP and iBGP. BGP
/// is the recommended forwarding feed because bird's BMP
/// implementation lacks RFC 9069 Loc-RIB, see
/// `route_source_bgp.rs` module docs and
/// `docs/runbooks/packetframe-fib.md` for the rationale.
///
/// **Authorization.** The listeners are unauthenticated at the
/// protocol level (no TCP-MD5 wiring). The default posture is
/// loopback-only: a non-loopback listen address is rejected at
/// parse time. Operators who genuinely need a routable bind (e.g.,
/// a netns-segmented deploy where the listener is reachable only
/// inside a private network) must opt in with `allow-remote` and
/// declare an `IpNet` ACL via one or more `peer-from <cidr>` sub-
/// keywords. The BGP variant additionally accepts `peer-ip <ip>`
/// to pin the configured `peer-as` to a specific source address.
///
/// A connection from this host is judged by who owns it as well: a
/// loopback or AnyIP listen is reachable by every local process, so
/// the listener admits a local socket only if root, or the account
/// `peer-user <name|uid>` names, owns it (`frr` and `bird`, where they
/// exist, when no `peer-user` is given). See fast-path's
/// `fib::local_peer`.
/// What the integrity checker treats as the authority for the mirror.
///
/// The checker compares packetframe's FIB mirror against an authority
/// and calls the difference "drift". The only authority it ever knew
/// was a local `birdc`, hardcoded — which is correct on a box whose own
/// bird feeds the mirror, and simply wrong on a box fed from somewhere
/// else. The shadow is the second kind: its route source is the
/// PRIMARY's bird dialing in over TCP, so the local bird holds 19
/// prefixes while the mirror holds 1.3M, and every check reported a
/// 6.8-million-percent "drift" against a RIB that was never the feed.
///
/// So the authority is now a stated deployment fact rather than a
/// guess. It is deliberately NOT inferred from the route-source address
/// (loopback-vs-remote), because that is the same correlation-for-fact
/// substitution that produced the bug: the operator knows which daemon
/// feeds the box; make them say it.
///
/// Two authorities exist today, and the roadmap has two more that need
/// no external process and work with any BGP daemon — **feed
/// accounting** (the listener's own live-prefix count against the
/// mirror) and **BMP stats reports** (RFC 7854 Loc-RIB counts in-band).
/// Neither is built; the enum is left open for them rather than shimmed.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum IntegrityAuthoritySpec {
    /// A local `birdc` is the authority. `None` path ⇒ the default
    /// (`/usr/sbin/birdc`). This is the value assumed when the directive
    /// is absent, so the fleet's existing configs behave unchanged.
    Birdc { path: Option<PathBuf> },
    /// Nothing local can attest completeness: the mirror is fed from a
    /// route source elsewhere, so no comparison is run. The
    /// `fib-integrity` row reports this as informational rather than an
    /// alarm, and the second tier treats the mirror as unattested —
    /// which is why `require-table-complete on` is refused alongside it,
    /// there being no authority for it to require.
    None,
    /// A local FRR is the authority, read through `vtysh`.
    ///
    /// Deliberately a STRONGER guarantee than [`Self::Birdc`], which is
    /// count-only. FRR's per-AF prefix count alone cannot distinguish a
    /// converged table from one still filling from upstream — both ends
    /// grow together and the counts agree the whole way — so this
    /// variant also requires End-of-RIB from every declared upstream,
    /// scoped to the current session.
    ///
    /// Measured on the reference lab gateway (FRR 10.1.2, 2026-09-22):
    /// two seconds after `clear bgp`, the peer read `Established` with
    /// `endOfRibRecv=false`. Gating on session state alone would have
    /// called that table complete.
    Frr {
        /// `vtysh` path. `None` ⇒ `/usr/bin/vtysh`.
        vtysh: Option<PathBuf>,
        /// The upstream peers whose End-of-RIB must have arrived for
        /// their current session before the mirror can be called
        /// complete, each with the families that session carries.
        ///
        /// Declared, never inferred: only the operator knows which
        /// sessions carry the table as opposed to being a consumer of
        /// it. PF's own downstream session must NOT appear here — it is
        /// the thing being attested, and listing it would have the
        /// authority wait on its own answer.
        upstreams: Vec<AuthorityUpstream>,
        /// Seconds between checks. `None` ⇒ the checker's default (300).
        ///
        /// Configurable because the interval is not only a test-loop
        /// annoyance: it IS the recovery time after every session flap.
        /// A revocation is sticky and clears only on the next clean
        /// check, so at 300 s a single flap costs 5–10 minutes of
        /// ineligibility — measured on the lab rig, 2026-09-22 — and on
        /// this platform every FRR config upload flaps every session.
        ///
        /// Bounded by [`FRR_INTERVAL_SECS`]. Restart-only like the rest of
        /// the spec: `restart_only_delta` compares the whole value.
        interval_secs: Option<u64>,
    },
}

impl IntegrityAuthoritySpec {
    /// What a route-ledger attestation made under this authority vouches
    /// for, as the ledger records it, or `None` for an authority that
    /// attests nothing (`none`).
    ///
    /// An attestation is a count of the families this authority counts,
    /// taken with the upstreams it declares loaded: a ledger attested with
    /// IPv4 upstreams alone says nothing of an IPv6 table, and one
    /// attested by bird says nothing of FRR's (review finding, PR #375).
    /// So the record carries this, and a start under any other value treats
    /// the seed as unattested. The kind, and for `frr` every upstream with
    /// its families, order-insensitive; the paths and the interval change
    /// nothing the attestation claims.
    pub fn attestation_scope(&self) -> Option<String> {
        match self {
            IntegrityAuthoritySpec::None => None,
            IntegrityAuthoritySpec::Birdc { .. } => Some("birdc".to_string()),
            IntegrityAuthoritySpec::Frr { upstreams, .. } => {
                let mut ups: Vec<String> = upstreams
                    .iter()
                    .map(|u| {
                        let mut fams: Vec<&str> = u.families.iter().map(|f| f.afi()).collect();
                        fams.sort_unstable();
                        fams.dedup();
                        format!("{}={}", u.addr, fams.join(","))
                    })
                    .collect();
                ups.sort_unstable();
                Some(format!("frr {}", ups.join(" ")))
            }
        }
    }
}

/// Allowed range for `integrity-authority frr interval`.
///
/// The floor is what one check costs. Every tick runs a `vtysh` per
/// counted family, one per upstream on each side of the running-config,
/// and the running-config itself — each call with a 30 s timeout, the
/// whole check inside a 150 s budget (the fast-path's `VTYSH_TIMEOUT`
/// and `CHECK_BUDGET`) — and `show bgp <afi> unicast statistics` walks
/// the whole table: cheap at the lab rig's 69k routes, past 10 s on a
/// full-table box under refill load. Below ten seconds a slow tick
/// simply runs back to back.
///
/// The ceiling comes from the report-age limit the steering gate
/// applies: a report older than `STEER_MAX_REPORT_AGE` (900 s) is
/// `Stale` and refuses. **One failed check must not be able to age the
/// retained report out**, and the arithmetic for that is not "interval
/// below the limit". Assume the checker sleeps a full interval after
/// every attempt: from a report at t=0 the next attempt lands at about
/// `interval + check time` and — if that one fails, which retains the
/// old report — the one after it at twice that. That second attempt has
/// to land before t=900, so at the 300 s ceiling each check gets 150 s —
/// which is exactly the fast-path's `CHECK_BUDGET`, a deadline over all
/// of a check's reads, so it holds however many upstreams are declared
/// (review finding, PR #268: a per-call timeout alone grew the check by
/// one timeout per upstream). An unreadable attempt is in fact retried
/// sooner (from 10 s, doubling back up to the interval; the fast-path's
/// `next_check_delay`), which only brings the second attempt earlier.
/// The ceiling is deliberately not relaxed to rely on that.
///
/// An earlier revision allowed two thirds of the limit (600 s) and said
/// it left room for one failed check. It did not: attempt at ~600,
/// failure, retry at ~1200, and a healthy box refused every steer from
/// 900 to 1200 (review finding, PR #236). A third of the limit — 300 s,
/// which is also the default — leaves 300 s for the two checks
/// themselves, 150 s each. Slower than the default buys nothing anyway: it only
/// lengthens the flap cost and the staleness exposure together.
pub const FRR_INTERVAL_SECS: std::ops::RangeInclusive<u64> =
    10..=(crate::fib::STEER_MAX_REPORT_AGE.as_secs() / 3);

/// One declared upstream and the families its session carries.
///
/// Families are **per upstream and mandatory**, which an earlier
/// revision got wrong in two ways at once by making them a single
/// global list that defaulted to `v4,v6`:
///
/// - On an IPv4-only box the default silently declared IPv6 as well.
///   `parse_total_prefixes` refuses a missing `ipv6Unicast` array and a
///   missing IPv6 End-of-RIB reads as not-ready, so a perfectly valid
///   deployment could never attest anything and
///   `require-table-complete` would defer forever — the exact failure
///   this whole variant exists to prevent, introduced by its own
///   default.
/// - Where IPv4 and IPv6 arrive over SEPARATE sessions, one global list
///   is a Cartesian product: the v4-only peer permanently lacks IPv6
///   End-of-RIB and the v6-only peer permanently lacks IPv4. A common
///   dual-stack arrangement was simply not expressible.
///
/// There is no safe default here, because the right answer is a fact
/// about the operator's topology that nothing in the config can see. So
/// it is required rather than guessed, the way `upstream` itself
/// already is. The families the *comparison* counts are the union of
/// these — derived, because the mirror holds exactly what the upstreams
/// carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuthorityUpstream {
    pub addr: IpAddr,
    /// Non-empty, enforced at parse.
    pub families: Vec<AuthorityFamily>,
}

/// An address family the FRR authority counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum AuthorityFamily {
    V4,
    V6,
}

impl AuthorityFamily {
    /// The `show bgp <this> unicast ...` token.
    pub fn afi(self) -> &'static str {
        match self {
            AuthorityFamily::V4 => "ipv4",
            AuthorityFamily::V6 => "ipv6",
        }
    }

    /// The key FRR uses for this family in its JSON output
    /// (`statistics` keys its array by it; `gracefulRestartInfo` keys
    /// the per-AF block by it).
    pub fn json_key(self) -> &'static str {
        match self {
            AuthorityFamily::V4 => "ipv4Unicast",
            AuthorityFamily::V6 => "ipv6Unicast",
        }
    }
}

impl IntegrityAuthoritySpec {
    /// Whether a reload may move a running daemon from `self` to `new`.
    ///
    /// It may not: the directive is read once, when the route
    /// controller starts and decides whether to spawn a checker and
    /// with which `birdc`. A pure function over two values, mirroring
    /// `VppOffloadConfig::restart_only_delta`, so the rule is testable
    /// without an attach, a BPF object, or a running checker — the
    /// module-side caller supplies the "is a controller actually
    /// running" half.
    ///
    /// Refused rather than silently ignored because this is the
    /// directive an operator edits *because a health line told them
    /// to*: `integrity-authority none` is what the authority-mismatch
    /// remedy recommends, and a reload that accepts it while the
    /// checker keeps using the old authority leaves the false alarm
    /// standing and the operator believing they fixed it.
    pub fn restart_only_delta(&self, new: &Self) -> Result<(), String> {
        if self == new {
            return Ok(());
        }
        Err(format!(
            "`integrity-authority` changed ({self:?} → {new:?}) and it is read once, when \
             the route controller starts: a reload cannot move the running checker onto a \
             different authority. Restart the daemon for it"
        ))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum RouteSourceSpec {
    /// BMP station listen address. Bird dials out to this
    /// address:port; packetframe accepts the TCP connection and
    /// consumes the BMP stream. RFC 7854 roles: bird is the router
    /// (client), packetframe is the station (server).
    ///
    /// `require_loc_rib`: when true, only RouteMonitoring frames
    /// with peer_type = 3 (RFC 9069 Loc-RIB Instance Peer) are
    /// accepted; pre/post-policy frames cause the session to be
    /// torn down with an error. The parser sets this for packetframe-fib
    /// forwarding and for an explicit `require-loc-rib` in compare mode.
    Bmp {
        addr: String,
        port: u16,
        require_loc_rib: bool,
        /// Operator opt-in for binding a non-loopback listen
        /// address. False (the safe default) makes a non-loopback
        /// listen a parse-time error; true requires at least one
        /// `peer_from` entry.
        allow_remote: bool,
        /// CIDR ACL applied at `accept()` time when `allow_remote`
        /// is true: peers whose source IP doesn't fall in any
        /// entry are rejected before the BMP framing starts. Empty
        /// is parse-rejected when `allow_remote` is true; ignored
        /// (must be empty) when `allow_remote` is false.
        peer_from: Vec<ipnet::IpNet>,
        /// `peer-user <name|uid>`: the account, besides root, whose
        /// sockets on this host may connect. `None` admits the `frr`
        /// and `bird` accounts where they exist. Looked up when the
        /// listener starts, not here: config is parsed on hosts that
        /// are not the router too.
        peer_user: Option<String>,
    },
    /// iBGP listener, packetframe accepts an iBGP session from
    /// bird and ingests UPDATEs as bird's selected best paths.
    /// `local_as`/`peer_as` are typically equal (iBGP within one AS);
    /// `router_id` defaults to `addr` when not specified.
    Bgp {
        addr: String,
        port: u16,
        local_as: u32,
        peer_as: u32,
        router_id: Option<std::net::Ipv4Addr>,
        /// Operator opt-in for binding a non-loopback listen
        /// address. See [`RouteSourceSpec::Bmp::allow_remote`].
        allow_remote: bool,
        /// CIDR ACL on the peer's source IP. See
        /// [`RouteSourceSpec::Bmp::peer_from`].
        peer_from: Vec<ipnet::IpNet>,
        /// Optional pin on the peer's source IP. When set, an
        /// accepted connection whose source IP differs is closed.
        /// Combined with the peer-AS check in
        /// `route_source_bgp::handle_connection`, this is the only
        /// real identity binding available in the absence of
        /// TCP-MD5 / TCP-AO.
        peer_ip: Option<std::net::IpAddr>,
        /// When true, the controller installs a `local <addr>/32
        /// dev lo` kernel route (AnyIP) before binding, and removes
        /// it on shutdown. This makes a *phantom* listen address —
        /// one no interface owns — bindable and locally deliverable.
        ///
        /// Exists for daemons that refuse to peer with an address
        /// their host owns: FRR rejects `neighbor <addr>` for any
        /// interface-owned address at config time ("Can not
        /// configure the local system as neighbor") and cannot
        /// complete a session over loopback (zebra treats 127/8 as
        /// martian, so NHT never resolves and `nexthop_set` finds
        /// no owning interface). The phantom address sidesteps both:
        /// FRR sees an ordinary connected neighbor, packetframe
        /// answers on it. Requires `allow-remote` (the address is
        /// by definition not loopback) and is v4-only today, like
        /// the router-id defaulting it composes with.
        anyip: bool,
        /// See [`RouteSourceSpec::Bmp::peer_user`].
        peer_user: Option<String>,
    },
}

impl RouteSourceSpec {
    /// The route source a fast-path route ledger was written for, as
    /// the ledger records it and the next start compares it.
    ///
    /// Only the fields that decide WHICH table arrives and under which
    /// peer it is keyed: the mode, the listen endpoint, the ASNs and the
    /// peer pin for BGP (the listener's peer id hashes the listen address
    /// and the peer AS), the Loc-RIB requirement for BMP — and the
    /// `peer-from` ACL wherever no peer pin names the one speaker that
    /// may supply the table. Without a pin the ACL is what decides that:
    /// two routers in one AS behind one listen address file their tables
    /// under the same BGP peer id, so an ACL moved from one to the other
    /// across a restart must not accept the first router's ledger for the
    /// second. BMP has no pin, so its ACL is always identity. `router-id`,
    /// `anyip`, `allow-remote` and `peer-user` change how the session is
    /// announced, bound or admitted, not whose routes arrive, so editing them keeps a ledger
    /// usable; so does the ACL under a BGP peer pin, which already names
    /// the speaker. A loopback listen has no ACL and renders none.
    ///
    /// Rendered from the parsed values rather than the text, so
    /// `192.0.2.1` and `192.000.002.001` are one identity, and the ACL
    /// sorted, deduplicated and with host bits cleared, so the order it
    /// was written in and `192.0.2.7/24` for `192.0.2.0/24` (the same
    /// match) do not change it.
    pub fn ledger_identity(&self) -> String {
        fn addr(raw: &str) -> String {
            raw.parse::<IpAddr>()
                .map_or_else(|_| raw.to_string(), |a| a.to_string())
        }
        fn acl(peer_from: &[ipnet::IpNet]) -> String {
            let mut nets: Vec<ipnet::IpNet> = peer_from.iter().map(|n| n.trunc()).collect();
            nets.sort();
            nets.dedup();
            if nets.is_empty() {
                return String::new();
            }
            let nets: Vec<String> = nets.iter().map(ToString::to_string).collect();
            format!(" peer-from {}", nets.join(","))
        }
        match self {
            RouteSourceSpec::Bgp {
                addr: a,
                port,
                local_as,
                peer_as,
                peer_ip,
                peer_from,
                ..
            } => format!(
                "bgp listen {} port {port} local-as {local_as} peer-as {peer_as} peer-ip {}{}",
                addr(a),
                peer_ip.map_or_else(|| "any".to_string(), |p| p.to_string()),
                if peer_ip.is_some() {
                    String::new()
                } else {
                    acl(peer_from)
                }
            ),
            RouteSourceSpec::Bmp {
                addr: a,
                port,
                require_loc_rib,
                peer_from,
                ..
            } => format!(
                "bmp listen {} port {port} require-loc-rib {}{}",
                addr(a),
                if *require_loc_rib { "on" } else { "off" },
                acl(peer_from)
            ),
        }
    }
}

/// Default for `route-ledger ... max-age`: 30 minutes.
///
/// A routine `stop`/`detach --keep-vpp`/`start` takes a minute or two
/// and a reboot of the reference gateway about five, so this is several
/// times either. Past it the seed is refused: every minute the router
/// was down is a minute of churn the seed forwards on until the route
/// source re-advertises it, and half an hour is where that stops being
/// a small fraction of the table (tens of changes a second on a full
/// table). Conservative on purpose: a refused ledger costs the cold
/// reload the daemon always paid, never a wrong route.
pub const ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS: u64 = 1800;

/// Allowed range for `route-ledger ... max-age`. One minute up, because
/// a smaller bound refuses the restart the ledger exists for; one day
/// down, because a ledger older than that describes a table nobody
/// should forward on, even as a seed.
pub const ROUTE_LEDGER_MAX_AGE_SECS: std::ops::RangeInclusive<u64> = 60..=86_400;

/// `route-ledger on|off [max-age <seconds>]`, resolved. Absent ⇒
/// [`RouteLedgerSpec::default`]: on, 30 minutes.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct RouteLedgerSpec {
    pub enabled: bool,
    pub max_age_secs: u64,
}

impl Default for RouteLedgerSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            max_age_secs: ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS,
        }
    }
}

/// Default for `route-ledger-replica push ... every`: five minutes, so a
/// standby's replica is at most that old at a failover, well inside the
/// default `max-age` (30 minutes) with the upstreams' reload still to
/// come.
pub const ROUTE_LEDGER_REPLICA_DEFAULT_EVERY_SECS: u64 = 300;

/// Allowed range for `route-ledger-replica push ... every`. A minute up:
/// each push holds the programmer for one snapshot of the mirror. An
/// hour down: past that a replica is older than most `max-age` settings
/// before the next one lands.
pub const ROUTE_LEDGER_REPLICA_EVERY_SECS: std::ops::RangeInclusive<u64> = 60..=3600;

/// One `route-ledger-replica` line, resolved.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum RouteLedgerReplicaSpec {
    /// The running daemon snapshots its route mirror every `every_secs`
    /// and pushes it to the standby at `to`, authenticated with the
    /// shared key in `key`.
    Push {
        to: std::net::SocketAddr,
        key: PathBuf,
        every_secs: u64,
    },
    /// Accept pushes on `on` from `from` only, authenticated with the key
    /// in `key`, and keep the newest one that passes the seed checks in
    /// `dir`. Adopted when the route source first connects to an empty
    /// mirror.
    Listen {
        on: std::net::SocketAddr,
        from: IpAddr,
        key: PathBuf,
        dir: PathBuf,
    },
}

impl RouteLedgerReplicaSpec {
    fn is_push(&self) -> bool {
        matches!(self, RouteLedgerReplicaSpec::Push { .. })
    }
}

/// One `fib-*-max-entries` directive. Parsed but not runtime-applied
/// see the doc on [`ModuleDirective::FibSize`].
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum FibSizeDirective {
    FibV4MaxEntries(u32),
    FibV6MaxEntries(u32),
    NexthopsMaxEntries(u32),
    EcmpGroupsMaxEntries(u32),
}

/// ECMP hash tuple width. `Three` = src/dst/proto, `Four` = + one
/// port, `Five` = + both ports. The numeric wire value is the tuple
/// width and is what `EcmpGroup.hash_mode` stores.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EcmpHashMode {
    Three,
    Four,
    Five,
}

impl EcmpHashMode {
    pub fn as_wire(self) -> u8 {
        match self {
            Self::Three => 3,
            Self::Four => 4,
            Self::Five => 5,
        }
    }
}

impl FromStr for EcmpHashMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "3" => Ok(Self::Three),
            "4" => Ok(Self::Four),
            "5" => Ok(Self::Five),
            other => Err(format!("expected `3`, `4`, or `5`, got `{other}`")),
        }
    }
}

/// One line of `driver-workaround <name> <value>` config.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub enum DriverWorkaround {
    /// Controls whether the fast-path BPF program applies the
    /// pre-Linux-v6.8 `bpf_xdp_adjust_head(+128)` /
    /// `bpf_xdp_adjust_tail(+128)` shim (SPEC §11.1(c)). `Auto`
    /// detects the `rvu-nicpf` driver via `/sys/class/net/*/device/driver`
    /// and applies only on native-mode attaches; `On` forces it on
    /// (useful for non-rvu drivers that exhibit the same pattern);
    /// `Off` disables it entirely (correct once the kernel ships the
    /// upstream commit 04f647c8e456 fix).
    RvuNicpfHeadShift(ToggleAutoOnOff),
}

/// Which side of the packet MCAM steering rules match. See
/// [`ModuleDirective::VppSteerDirection`] for the deployment reasoning.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VppSteerDirection {
    Src,
    Dst,
    #[default]
    Both,
}

impl FromStr for VppSteerDirection {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "src" => Ok(Self::Src),
            "dst" => Ok(Self::Dst),
            "both" => Ok(Self::Both),
            other => Err(format!(
                "steer-direction expects src|dst|both, got `{other}`"
            )),
        }
    }
}

impl std::fmt::Display for VppSteerDirection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Src => "src",
            Self::Dst => "dst",
            Self::Both => "both",
        })
    }
}

/// Which frames a port's `v6-divert` tail diverts. See
/// [`ModuleDirective::VppPort`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum VppV6Divert {
    /// `v6-divert untagged` — frames with no VLAN tag. The NIC has no
    /// untagged-ONLY match (a rule without a VLAN term matches every
    /// VLAN), so validation admits this only on a port that declares no
    /// VLANs at all.
    Untagged,
    /// `v6-divert <vid>[,<vid>…]` — frames tagged with one of these.
    Vlans(Vec<u16>),
}

/// The transport a `steer-keep6` names.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum VppL4Proto {
    Tcp,
    Udp,
}

impl std::fmt::Display for VppL4Proto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// `steer-keep6 <tcp|udp> <port> [dst|src|both]`. See
/// [`ModuleDirective::VppSteerKeep6`].
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct VppSteerKeep6 {
    pub proto: VppL4Proto,
    pub port: u16,
    /// Which port field matches. `Dst` (the default) keeps a service the
    /// router offers; `Src` keeps the replies to a session the ROUTER
    /// opened toward a customer (BGP where the router is the active
    /// side); `Both` installs the two rules.
    pub side: VppSteerDirection,
}

/// VPP worker threads a vpp-offload config needs, from each `port`
/// line's `cores` in any order.
///
/// Every port's `cores`, summed, plus ONE shared worker when any port
/// declares `cores 0` — the worker the first such port's queue lands
/// on. Here, in common, rather than in the module, so the
/// feasibility probe (built with or without the module) and attach
/// derive the same core map from the same arithmetic.
pub fn vpp_worker_count<I: IntoIterator<Item = u16>>(cores: I) -> u32 {
    let mut dedicated = 0u32;
    let mut any_shared = false;
    for c in cores {
        dedicated += u32::from(c);
        any_shared |= c == 0;
    }
    dedicated + u32::from(any_shared)
}

/// Tri-state on/off/auto toggle used by driver workarounds.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ToggleAutoOnOff {
    #[default]
    Auto,
    On,
    Off,
}

impl FromStr for ToggleAutoOnOff {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(Self::Auto),
            "on" => Ok(Self::On),
            "off" => Ok(Self::Off),
            other => Err(format!("expected `auto`, `on`, or `off`, got `{other}`")),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AttachMode {
    Native,
    Generic,
    Auto,
    /// tc-ingress datapath (Phase T): sched_cls classifiers on a
    /// clsact qdisc instead of XDP. For hosts forced into xdp-generic
    /// (e.g. rvu-nicpf pre-6.8), this avoids generic XDP's per-packet
    /// headroom realloc + GRO linearization. Requires
    /// `forwarding-mode packetframe-fib` (enforced at attach time); `auto`
    /// never selects tc — it is an explicit per-iface opt-in so
    /// canary rollouts stay operator-controlled.
    Tc,
}

impl FromStr for AttachMode {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "native" => Ok(Self::Native),
            "generic" => Ok(Self::Generic),
            "auto" => Ok(Self::Auto),
            "tc" => Ok(Self::Tc),
            other => Err(format!(
                "unknown attach mode `{other}` (expected native|generic|auto|tc)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Ipv4Prefix {
    pub addr: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct Ipv6Prefix {
    pub addr: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv4Prefix {
    /// The prefix's network address, i.e. `addr` with host bits cleared.
    ///
    /// Declarations are not required to be aligned: `10.0.0.5/24` is
    /// accepted and treated as `10.0.0.0/24`. Callers that need the
    /// canonical form use this.
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & mask_v4(self.prefix_len))
    }

    /// True iff `ip` falls within this prefix. Host bits in the
    /// declaration are ignored (see [`Self::network`]).
    pub fn contains_addr(&self, ip: Ipv4Addr) -> bool {
        let m = mask_v4(self.prefix_len);
        u32::from(ip) & m == u32::from(self.addr) & m
    }

    /// True iff `inner` is equal to or wholly contained within `self`.
    ///
    /// A longer prefix can never contain a shorter one, so this is
    /// `false` whenever `inner` is less specific than `self`.
    pub fn contains_prefix(&self, inner: &Ipv4Prefix) -> bool {
        self.prefix_len <= inner.prefix_len && self.contains_addr(inner.addr)
    }
}

impl Ipv6Prefix {
    /// The prefix's network address, i.e. `addr` with host bits cleared.
    /// See [`Ipv4Prefix::network`] for the alignment convention.
    pub fn network(&self) -> Ipv6Addr {
        Ipv6Addr::from((u128::from(self.addr) & mask_v6(self.prefix_len)).to_be_bytes())
    }

    /// True iff `ip` falls within this prefix. Host bits in the
    /// declaration are ignored.
    pub fn contains_addr(&self, ip: Ipv6Addr) -> bool {
        let m = mask_v6(self.prefix_len);
        u128::from(ip) & m == u128::from(self.addr) & m
    }

    /// True iff `inner` is equal to or wholly contained within `self`.
    pub fn contains_prefix(&self, inner: &Ipv6Prefix) -> bool {
        self.prefix_len <= inner.prefix_len && self.contains_addr(inner.addr)
    }
}

/// Host-bit mask for an IPv4 prefix length.
///
/// Both ends need guarding: `!0u32 << 32` is a shift-overflow panic in
/// debug, and in release Rust masks the shift amount to `32 & 31 == 0`,
/// yielding `!0` — so a `/0` would silently match only its own exact
/// address instead of everything. The release behavior is the dangerous
/// one because it fails silently.
#[inline]
fn mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        !0
    } else {
        (!0u32) << (32 - prefix_len as u32)
    }
}

/// Host-bit mask for an IPv6 prefix length. Same shift-overflow
/// reasoning as [`mask_v4`], with `!0u128 << 128` as the trap.
#[inline]
fn mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        !0
    } else {
        (!0u128) << (128 - prefix_len as u32)
    }
}

/// True iff `a` could plausibly be a connected host we should
/// synthesize a `/128` FIB entry for.
///
/// The rejected classes all share one property: forwarding a packet to
/// them via `bpf_redirect_map` is either meaningless or actively wrong,
/// so a `/128` naming one wastes a slot in the shared 8192-entry
/// `NEXTHOPS` pool at best and misroutes at worst.
///
/// - **Multicast** (`ff00::/8`): the kernel keeps `NUD_NOARP` neighbour
///   entries for multicast groups with a derived `33:33:xx` MAC, so they
///   look exactly like resolved unicast neighbours to the resolver. They
///   are never `NUD_GC`'d either, so a bad entry would persist for the
///   process lifetime.
/// - **Link-local** (`fe80::/10`): not a routed destination, and the
///   resolver's neighbour cache is keyed by address alone — the same
///   `fe80::` address legitimately exists on several interfaces with
///   different MACs, so any entry would be ambiguous by construction.
/// - **Unspecified / loopback / IPv4-mapped**: never valid on the wire
///   as a forwarded destination. IPv4-mapped would additionally create a
///   second, conflicting route for an address already covered by
///   `FIB_V4`.
///
/// Unique-local (`fc00::/7`) is deliberately **allowed** — it is a
/// legitimate choice for an internal connected segment.
///
/// Predicates are hand-rolled on the octets rather than using
/// `Ipv6Addr::is_unicast_link_local` and friends: `is_global` and
/// `is_unicast` are still nightly-only, so hand-rolling keeps this
/// working on the pinned stable toolchain and testable without any
/// toolchain-feature dependency.
pub fn is_harvestable_v6(a: Ipv6Addr) -> bool {
    let o = a.octets();
    // ff00::/8 multicast
    if o[0] == 0xff {
        return false;
    }
    // fe80::/10 link-local unicast
    if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
        return false;
    }
    // ::ffff:0:0/96 IPv4-mapped
    if o[..10].iter().all(|b| *b == 0) && o[10] == 0xff && o[11] == 0xff {
        return false;
    }
    // :: and ::1
    if a.is_unspecified() || a.is_loopback() {
        return false;
    }
    true
}

/// Why `a` is not global unicast, or `None` if it is — the screen for
/// `loopback-address6`.
///
/// A whitelist (2000::/3, the only range IANA allocates global unicast
/// from) rather than a list of bad classes, so an address class nobody
/// listed is refused instead of accepted. The named arms exist only to
/// make the refusal say what the operator pasted. ULA is refused with
/// the rest, unlike in [`is_harvestable_v6`]: there it names an internal
/// segment, here it would source packets to arbitrary hosts, and
/// `fc00::/7` is filtered as a bogon long before it gets there.
/// Hand-rolled on the octets for the reason `is_harvestable_v6` gives.
pub fn non_global_unicast_v6(a: Ipv6Addr) -> Option<&'static str> {
    let o = a.octets();
    if a.is_unspecified() {
        return Some("the unspecified address");
    }
    if a.is_loopback() {
        return Some("the loopback address");
    }
    if o[0] == 0xff {
        return Some("multicast (ff00::/8)");
    }
    if o[0] == 0xfe && (o[1] & 0xc0) == 0x80 {
        return Some("link-local (fe80::/10)");
    }
    if o[0] & 0xfe == 0xfc {
        return Some("unique-local (fc00::/7), which is not globally routable");
    }
    if o[0] & 0xe0 != 0x20 {
        return Some("outside global unicast (2000::/3)");
    }
    None
}

/// The address classes [`is_harvestable_v6`] rejects, as prefixes, so a
/// `local-prefix6` declaration can be screened for overlap at parse
/// time. Paired with the operator-facing reason.
const FORBIDDEN_V6_CLASSES: [(Ipv6Prefix, &str); 5] = [
    (
        Ipv6Prefix {
            addr: Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0),
            prefix_len: 8,
        },
        "multicast (ff00::/8)",
    ),
    (
        Ipv6Prefix {
            addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
            prefix_len: 10,
        },
        "link-local (fe80::/10)",
    ),
    (
        Ipv6Prefix {
            addr: Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
            prefix_len: 96,
        },
        "IPv4-mapped (::ffff:0:0/96)",
    ),
    (
        Ipv6Prefix {
            addr: Ipv6Addr::UNSPECIFIED,
            prefix_len: 128,
        },
        "the unspecified address (::/128)",
    ),
    (
        Ipv6Prefix {
            addr: Ipv6Addr::LOCALHOST,
            prefix_len: 128,
        },
        "loopback (::1/128)",
    ),
];

/// Reject a `local-prefix6` CIDR that is, or overlaps, an address class
/// that must never be harvested into a `/128`.
///
/// A well-formed global `/64` excludes `ff02::` and `fe80::` on its own
/// via containment, so this exists to catch the copy-paste cases (an
/// operator building the directive from `ip -6 neigh show`, which is
/// mostly `fe80::` addresses) and `::/0`, which would harvest the entire
/// neighbour table.
fn reject_non_harvestable_prefix(line: usize, p: &Ipv6Prefix) -> Result<(), ConfigError> {
    if p.prefix_len == 0 {
        return Err(ConfigError::parse(
            line,
            "local-prefix6: `::/0` is not a valid connected prefix. It would harvest every \
             entry in the neighbour table, including multicast and link-local, and burn one \
             NEXTHOPS slot each. Declare the connected prefix instead (e.g. \
             `local-prefix6 2001:db8:0:1337::/64 via br1337`)",
        ));
    }
    for (class, reason) in FORBIDDEN_V6_CLASSES {
        if class.contains_prefix(p) || p.contains_prefix(&class) {
            return Err(ConfigError::parse(
                line,
                format!(
                    "local-prefix6 {}/{} is or overlaps {reason}, which can never be a \
                     forwarded connected-host destination. Declare the global-unicast \
                     prefix assigned to the segment instead",
                    p.addr, p.prefix_len
                ),
            ));
        }
    }
    Ok(())
}

/// Append a "did you mean the other family?" hint when a CIDR fails to
/// parse for one family but succeeds for the other.
///
/// `local-prefix` and `local-prefix6` are separate keywords, so pasting
/// a v6 CIDR under the v4 directive is the obvious slip. The underlying
/// `FromStr` message is preserved rather than replaced, so a genuinely
/// malformed CIDR still reports precisely what was wrong with it.
fn wrong_family_hint(err: String, tok: &str, directive: &str) -> String {
    let other = match directive {
        "local-prefix" if tok.parse::<Ipv6Prefix>().is_ok() => "local-prefix6",
        "local-prefix6" if tok.parse::<Ipv4Prefix>().is_ok() => "local-prefix",
        _ => return err,
    };
    format!("{err} (did you mean `{other}`?)")
}

impl FromStr for Ipv4Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s
            .split_once('/')
            .ok_or_else(|| format!("expected CIDR (e.g. 10.0.0.0/24), got `{s}`"))?;
        let addr: Ipv4Addr = addr
            .parse()
            .map_err(|e| format!("bad IPv4 `{addr}`: {e}"))?;
        let prefix_len: u8 = len
            .parse()
            .map_err(|e| format!("bad prefix length `{len}`: {e}"))?;
        if prefix_len > 32 {
            return Err(format!(
                "IPv4 prefix length must be 0..=32, got {prefix_len}"
            ));
        }
        Ok(Self { addr, prefix_len })
    }
}

impl FromStr for Ipv6Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, len) = s
            .split_once('/')
            .ok_or_else(|| format!("expected CIDR (e.g. 2001:db8::/48), got `{s}`"))?;
        let addr: Ipv6Addr = addr
            .parse()
            .map_err(|e| format!("bad IPv6 `{addr}`: {e}"))?;
        let prefix_len: u8 = len
            .parse()
            .map_err(|e| format!("bad prefix length `{len}`: {e}"))?;
        if prefix_len > 128 {
            return Err(format!(
                "IPv6 prefix length must be 0..=128, got {prefix_len}"
            ));
        }
        Ok(Self { addr, prefix_len })
    }
}

/// Circuit-breaker grammar:
///   circuit-breaker drop-ratio <float> of <denominator> window <dur>s threshold <int>
///
/// v0.0.1 accepts only `of matched`. The `of rx` form is recognized as a
/// reserved token and rejected with an explicit message; this avoids a
/// silent-accept forward-compat gap (see SPEC.md §4.9).
#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
pub struct CircuitBreakerSpec {
    pub drop_ratio: f64,
    pub denominator: CircuitBreakerDenominator,
    #[serde(with = "humantime_serde_compat")]
    pub window: Duration,
    pub threshold: u32,
}

// CircuitBreakerSpec is Eq-by-bit-pattern if you squint at the f64, but we
// don't rely on it. Implement a tolerant Eq for tests without going through
// f64::total_cmp.
impl Eq for CircuitBreakerSpec {}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CircuitBreakerDenominator {
    Matched,
    // Rx, reserved, parser rejects with a clear error in v0.0.1.
}

/// Minimal humantime-like serializer for Duration, so the report JSON shows
/// "5s" rather than "{secs: 5, nanos: 0}". Keeps the dependency surface small.
mod humantime_serde_compat {
    use serde::Serializer;
    use std::time::Duration;

    pub fn serialize<S>(d: &Duration, s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        s.serialize_str(&format!("{}s", d.as_secs()))
    }
}

/// Cap on the size of a config file `from_file` will read. The
/// audit Slice 5 finding: `fs::read_to_string` was unbounded, so a
/// pathological or hostile config file could drag the process into
/// a multi-GiB heap allocation at startup. Real packetframe configs
/// are well under 50 KiB; 1 MiB is 20× headroom for the operator
/// adding comments and still 4 orders of magnitude smaller than the
/// memory primitive the previous behavior exposed.
pub const MAX_CONFIG_FILE_SIZE: u64 = 1 << 20;

/// The largest `steer-capacity` accepted.
///
/// Also the most rule locations vpp-offload will enumerate in one
/// table read, so the two must move together: a table larger than the
/// enumeration buffer is refused rather than read short, and a short
/// read makes occupied slots look free. 256 is ample against a shared
/// classifier pool of ~1,700 free entries measured on the reference
/// NIC (2026-09-24), and far past any exemption list worth writing.
pub const VPP_MAX_STEER_CAPACITY: u16 = 256;

/// The most `port` lines a vpp-offload section may declare.
///
/// Far past any NIC the module drives (the reference OCTEON has six
/// PFs). It is a cap rather than a guess because vpp-offload's state
/// file is read only up to a bound sized for this many ports, each
/// with a full rule table (`MAX_STATE_FILE_BYTES` in vpp-offload's
/// `resources`, whose test builds the widest such file at this count).
/// A config past it could have the daemon write a state file it would
/// then refuse at the next attach and at `detach --all`.
pub const VPP_MAX_PORTS: usize = 64;

/// Maximum `interface` lines a guard section may declare. Mirrors the
/// BPF `GUARD_CFG` map's capacity
/// (`crates/modules/guard/bpf/src/maps.rs`, `GUARD_CFG_MAX_ENTRIES`):
/// the map holds one entry per guarded interface, and a config that
/// overruns it must be refused before any filter is installed rather
/// than failing mid-attach with the first 64 filters already live.
/// The guard crate's `GuardConfig::from_directives` consumes this
/// same constant, so the two verdicts cannot drift.
pub const GUARD_MAX_INTERFACES: usize = 64;

/// Maximum `bridge` lines a neigh-snoop section may declare. Each
/// bridge costs one AF_PACKET socket, one persisted JSON file and one
/// health row; the bound keeps `status` output and the seed backlog
/// legible. The module crate's `SnoopConfig::from_directives`
/// consumes this same constant, so the two verdicts cannot drift.
pub const NEIGH_SNOOP_MAX_BRIDGES: usize = 16;
/// Subdirectory of `state-dir` used when `persist-dir` is absent.
pub const NEIGH_SNOOP_PERSIST_SUBDIR: &str = "neigh-cache";
/// Defaults shared by the parser, the module crate, `example.conf`
/// prose and the runbook — kept in one place so they cannot drift.
pub const NEIGH_SNOOP_DEFAULT_SEED_MAX_AGE: Duration = Duration::from_secs(14 * 86_400);
pub const NEIGH_SNOOP_DEFAULT_INSTALL_RATE: (u32, Duration) = (50, Duration::from_secs(1));
pub const NEIGH_SNOOP_DEFAULT_TABLE_MAX: u32 = 4096;
pub const NEIGH_SNOOP_DEFAULT_COVERAGE_INTERVAL: Duration = Duration::from_secs(60);
pub const NEIGH_SNOOP_DEFAULT_GATE_INTERVAL: Duration = Duration::from_secs(30);
pub const NEIGH_SNOOP_DEFAULT_GATE_REMOVE_AFTER: Duration = Duration::from_secs(180);
pub const NEIGH_SNOOP_DEFAULT_RS_COVERAGE_INTERVAL: Duration = Duration::from_secs(300);
/// `rearm-failed` bounds, in seconds: from one minute (a peer heard
/// that recently is alive) to one day.
pub const NEIGH_SNOOP_REARM_MAX_AGE_RANGE: (u64, u64) = (60, 86_400);
/// flow-export's default `sample-rate`, and the densest rate its worker
/// budget is qualified at: denser is accepted and reported over budget.
pub const FLOW_DEFAULT_RATE: u32 = 1000;
pub const FLOW_BUDGET_RATE: u32 = 1000;
/// The densest `sample-rate` accepted.
pub const FLOW_MIN_RATE: u32 = 100;
/// The sparsest: a gap the sampler draws stays inside a u32.
pub const FLOW_MAX_RATE: u32 = 1 << 24;
pub const FLOW_DEFAULT_HEADER_BYTES: u32 = 128;
/// `header-bytes` bounds: enough for any L2/L3/L4 header stack, and no
/// more than the VPP sampler's slot carries.
pub const FLOW_HEADER_BYTES_RANGE: (u32, u32) = (64, 256);
pub const FLOW_MAX_COLLECTORS: usize = 8;
/// A datagram's bytes with no `path-mtu`: inside a 1500-byte path with
/// room for the IP and UDP headers.
pub const FLOW_DEFAULT_DATAGRAM: usize = 1400;
/// What a datagram leaves of `path-mtu` for the IP and UDP headers: IPv6's
/// and UDP's, so either family fits.
pub const FLOW_DATAGRAM_OVERHEAD: u32 = 48;
/// `path-mtu` bounds: IPv4's minimum, which still holds a sample of the
/// most `header-bytes` allows; and a jumbo frame.
pub const FLOW_PATH_MTU_RANGE: (u32, u32) = (576, 9000);
/// The IPFIX flow cache: flows per observation domain, and its bounds.
pub const FLOW_CACHE_ENTRIES_DEFAULT: usize = 65_536;
pub const FLOW_CACHE_ENTRIES_RANGE: (usize, usize) = (1024, 1 << 20);
pub const FLOW_ACTIVE_TIMEOUT_DEFAULT: Duration = Duration::from_secs(60);
pub const FLOW_INACTIVE_TIMEOUT_DEFAULT: Duration = Duration::from_secs(15);
/// Either timeout, in seconds.
pub const FLOW_TIMEOUT_RANGE_S: (u64, u64) = (1, 3600);

impl Config {
    /// Parse a config from a file path.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        // Pre-flight size check via metadata so we never `read_to_string`
        // a runaway file. Symlinks are followed deliberately, operators
        // do symlink configs in deploy layouts, but a deeply nested
        // attacker-pointed symlink chain bottoms out at a real file
        // whose size we can still measure here.
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() > MAX_CONFIG_FILE_SIZE {
                return Err(ConfigError::Parse {
                    line: 0,
                    message: format!(
                        "config file {} is {} bytes; cap is {} bytes (audit Slice 5: \
                         bounded read prevents memory DoS via a runaway config)",
                        path.display(),
                        meta.len(),
                        MAX_CONFIG_FILE_SIZE
                    ),
                });
            }
        }
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&contents)
    }

    /// Parse a config from a string.
    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        parse(s)
    }

    /// Verify that every `attach`-listed interface exists under
    /// `/sys/class/net`. Per SPEC.md §6 this is a startup-fatal check;
    /// call it after successful parse.
    pub fn validate_interfaces(&self) -> Result<(), ConfigError> {
        self.validate_interfaces_in(Path::new("/sys/class/net"))
    }

    /// `route-ledger-replica` replicates what the route ledger holds and
    /// seeds as the ledger seeds, so it needs what the ledger needs: the
    /// PacketFrame FIB, a route source, and the ledger on. A push interval
    /// at or past `max-age` would leave the standby's replica too old to
    /// adopt for most of every interval.
    fn validate_route_ledger_replica(fp: &ModuleSection) -> Result<(), ConfigError> {
        let mut replicas = fp.directives.iter().filter_map(|d| match d {
            ModuleDirective::RouteLedgerReplica { spec, line } => Some((spec, *line)),
            _ => None,
        });
        let Some((_, first_line)) = replicas.clone().next() else {
            return Ok(());
        };
        let mode = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::ForwardingMode(f) => Some(*f),
            _ => None,
        });
        let source = fp
            .directives
            .iter()
            .any(|d| matches!(d, ModuleDirective::RouteSource(_)));
        let ledger = fp
            .directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::RouteLedger { spec, .. } => Some(*spec),
                _ => None,
            })
            .unwrap_or_default();
        if mode != Some(ForwardingMode::PacketframeFib) || !source || !ledger.enabled {
            return Err(ConfigError::parse(
                first_line,
                "`route-ledger-replica` needs `forwarding-mode packetframe-fib`, a `route-source \
                 bgp|bmp` and `route-ledger on` (the default): it replicates the route ledger, \
                 and only that combination writes or seeds one",
            ));
        }
        if let Some((_, line)) = replicas.find(|(s, _)| {
            matches!(s, RouteLedgerReplicaSpec::Push { every_secs, .. } if *every_secs >= ledger.max_age_secs)
        }) {
            return Err(ConfigError::parse(
                line,
                format!(
                    "`route-ledger-replica push ... every` must be shorter than `route-ledger \
                     max-age` ({} s): a replica older than max-age is refused, so the standby \
                     would hold none for most of each interval",
                    ledger.max_age_secs
                ),
            ));
        }
        Ok(())
    }

    /// Cross-directive checks for `module fast-path` alone.
    ///
    /// Separate from [`Self::validate_vpp_offload`] because that one
    /// returns immediately when there is no `vpp-offload` section, and
    /// both rules here are about fast-path's own directives. A
    /// fast-path-only config was slipping past them entirely — reaching
    /// the loader, failing to spawn an authority, logging an internal
    /// error and running unattested instead of being refused as
    /// documented (review finding, PR #232).
    pub fn validate_fast_path(&self) -> Result<(), ConfigError> {
        let Some(fp) = self.modules.iter().find(|m| m.name == "fast-path") else {
            return Ok(());
        };

        // `dry-run until-seeded` lets go when the route mirror is whole,
        // which only a programmer fed by a route source can tell. Under
        // kernel-fib no programmer runs, and with no route source no
        // End-of-RIB ever comes: the hold would never end.
        let until_seeded = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::DryRun(_) => Some(false),
            ModuleDirective::DryRunUntilSeeded => Some(true),
            _ => None,
        }) == Some(true);
        if until_seeded {
            let mode = fp.directives.iter().find_map(|d| match d {
                ModuleDirective::ForwardingMode(f) => Some(*f),
                _ => None,
            });
            let fib = matches!(
                mode,
                Some(ForwardingMode::PacketframeFib | ForwardingMode::Compare)
            );
            let source = fp
                .directives
                .iter()
                .any(|d| matches!(d, ModuleDirective::RouteSource(_)));
            if !fib || !source {
                return Err(ConfigError::parse(
                    0,
                    "`dry-run until-seeded` needs `forwarding-mode packetframe-fib` (or \
                     compare) and a `route-source bgp|bmp`: it lets go when the route mirror \
                     is whole, which nothing else can tell, so without them it would hold \
                     forever. Use `dry-run on` or `off` instead",
                ));
            }
            // Without a completeness authority the release is the route
            // source's first End-of-RIB. BMP has none: its stand-in is five
            // seconds of quiet, which can fall between two batches of a
            // slow dump, and the release is one-shot, so it would forward a
            // partial table for good. With BMP, only an authority may say
            // the mirror is whole: vpp-offload's completeness handle and an
            // integrity authority that is not `none` (absent is birdc).
            let bmp = fp
                .directives
                .iter()
                .any(|d| matches!(d, ModuleDirective::RouteSource(RouteSourceSpec::Bmp { .. })));
            let authority = self.modules.iter().any(|m| m.name == "vpp-offload")
                && !fp.directives.iter().any(|d| {
                    matches!(
                        d,
                        ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::None)
                    )
                });
            if bmp && !authority {
                return Err(ConfigError::parse(
                    0,
                    "`dry-run until-seeded` with `route-source bmp` needs a completeness \
                     authority (vpp-offload configured, and an `integrity-authority` other \
                     than `none`): BMP has no End-of-RIB, and the quiet period that stands in \
                     for one can fall mid-dump, so it cannot be what lets the hold go. Use \
                     `dry-run on` and switch it off by hand, or `route-source bgp`",
                ));
            }
        }

        Self::validate_route_ledger_replica(fp)?;

        let frr = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::Frr {
                upstreams, ..
            }) => Some(upstreams),
            _ => None,
        });
        let Some(upstreams) = frr else {
            return Ok(());
        };

        let source = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::RouteSource(s) => Some(s),
            _ => None,
        });

        // `integrity-authority frr` against a BMP route source is
        // refused, and this is a gap rather than a rule.
        //
        // Two of the authority's three conjuncts are fine over BMP: the
        // per-AF counts and the upstreams' End-of-RIB are read from FRR
        // itself and say nothing about how the mirror is fed. The third
        // is not. Export-policy validation asks whether the session
        // feeding packetframe is narrowed, and over BMP there is no
        // session — what narrows the feed is FRR's own `bmp targets`
        // configuration, a different grammar that nothing on the
        // reference fleet has been measured against. Accepting the
        // combination would mean silently dropping the one conjunct the
        // counts cannot substitute for: at a 1% drift tolerance a filter
        // removing 5,000 prefixes from a million still reads
        // `Converged`.
        //
        // Refused rather than downgraded, because a downgrade is
        // invisible — the operator who wrote `integrity-authority frr`
        // would get the weaker guarantee and a green row.
        if matches!(source, Some(RouteSourceSpec::Bmp { .. })) {
            return Err(ConfigError::parse(
                0,
                "module fast-path has `integrity-authority frr` with a BMP route source. \
                 The FRR authority validates the export policy of the BGP session that \
                 feeds this mirror, and a BMP feed has no such session — what narrows it \
                 is FRR's `bmp targets` configuration, which this release cannot read. \
                 Accepting it would quietly drop the one check the prefix counts cannot \
                 substitute for. Use `route-source bgp` (the production path), or \
                 `integrity-authority birdc` if a local bird is the real authority",
            ));
        }

        // packetframe's own session must not be in the upstream set.
        //
        // The spec's docs say so and the parser cannot enforce it: only
        // here are both the declared upstreams and the listen address in
        // scope. Listing it is circular — the authority would wait for
        // End-of-RIB from the session it is supposed to be attesting,
        // which packetframe never sends, so the peer reads not-ready on
        // every check, eligibility is revoked forever and the
        // completeness gate defers every steer. It parses, it passes
        // feasibility (FRR does know that neighbor), and it is
        // discovered as a rollout that will not start (review finding,
        // PR #232).
        if let Some(RouteSourceSpec::Bgp { addr, .. }) = source {
            // `addr` is the listen address as written; a parse failure
            // here means it is not an IP literal, which the route-source
            // parser has already refused, so there is nothing to check.
            let Ok(ours) = addr.parse::<IpAddr>() else {
                return Ok(());
            };
            if upstreams.iter().any(|u| u.addr == ours) {
                return Err(ConfigError::parse(
                    0,
                    format!(
                        "module fast-path lists {ours} as an `integrity-authority frr \
                         upstream`, but that is packetframe's own `route-source bgp` \
                         listen address — the session being attested. The authority would \
                         wait for End-of-RIB from a session packetframe never sends one \
                         on, so it would read not-ready on every check and no steer would \
                         ever be permitted. List the peers that feed FRR, not the one FRR \
                         feeds"
                    ),
                ));
            }
        }

        Ok(())
    }

    /// The IPv6 steering rules (`v6-divert`, `steer-keep6`).
    ///
    /// Checked whatever the `steer` levers say. A `v6-divert` on a
    /// `steer off` port is accepted and inert — refusing it would turn
    /// the one-token rollback (`steer on` → `off`) into a two-edit one,
    /// and a reload that refused the rollback is the failure the rollback
    /// lever exists to rule out. Everything else that would make the
    /// diversion wrong the moment the lever moves is refused here, on
    /// every reload, so turning the lever on can never be what finds it.
    fn validate_vpp_v6_steering(&self, vpp: &ModuleSection) -> Result<(), ConfigError> {
        let v6_on = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppV6(v) => Some(*v),
                _ => None,
            })
            .next_back()
            .unwrap_or(false);
        // `loopback-address6`: one, and only under `v6 on`. A second line
        // is refused rather than last-wins because the loopback holds
        // exactly one error source and the operator meant one of them;
        // `v6 off` is refused because nothing would program it — no ip6
        // anywhere in VPP — so the line would sit in the file reading as
        // configured.
        let loopbacks6: Vec<&Ipv6Addr> = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppLoopbackAddress6(a) => Some(a),
                _ => None,
            })
            .collect();
        if loopbacks6.len() > 1 {
            return Err(ConfigError::parse(
                0,
                format!(
                    "module vpp-offload has {} `loopback-address6` lines; the loopback holds \
                     one IPv6 error source — keep one",
                    loopbacks6.len()
                ),
            ));
        }
        if let (Some(a), false) = (loopbacks6.first(), v6_on) {
            return Err(ConfigError::parse(
                0,
                format!(
                    "`loopback-address6 {a}` needs `v6 on`: without it VPP carries no IPv6 and \
                     the address would never be programmed. Add `v6 on`, or drop the line"
                ),
            ));
        }
        for d in &vpp.directives {
            let ModuleDirective::VppPort {
                iface,
                vlans,
                vlans_all,
                v6_divert: Some(v6),
                line,
                ..
            } = d
            else {
                continue;
            };
            if !v6_on {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "`port {iface}` has `v6-divert` but module vpp-offload does not say \
                         `v6 on`: VPP would receive the diverted IPv6 with no v6 table to \
                         forward it by, and drop every frame. Add `v6 on`, or drop \
                         `v6-divert`"
                    ),
                ));
            }
            match v6 {
                VppV6Divert::Vlans(vids) => {
                    // `vlans all` follows the kernel bridge; whether it
                    // carries the vid is settled when the rules are
                    // planned, against the bridge itself.
                    if !*vlans_all {
                        if let Some(missing) = vids.iter().find(|v| !vlans.contains(v)) {
                            return Err(ConfigError::parse(
                                *line,
                                format!(
                                    "`port {iface}` diverts IPv6 on vlan {missing} \
                                     (`v6-divert`), but its `vlans` list does not carry \
                                     it: VPP has no subinterface for that tag, so every \
                                     diverted frame would be punted at ethernet-input and \
                                     dropped (the w20 blackhole). Add it to `vlans` — a \
                                     restart — or drop it from `v6-divert`"
                                ),
                            ));
                        }
                    }
                }
                VppV6Divert::Untagged => {
                    if *vlans_all || !vlans.is_empty() {
                        return Err(ConfigError::parse(
                            *line,
                            format!(
                                "`port {iface}` has `v6-divert untagged` on a port that \
                                 carries VLANs: the NIC has no untagged-only match — a rule \
                                 without a VLAN term matches frames on EVERY vlan of the \
                                 port — so it would divert tagged IPv6 too, including on \
                                 VLANs it was never asked to. List the VLANs instead \
                                 (`v6-divert <id>,…`); `untagged` is for a port that \
                                 declares no VLANs"
                            ),
                        ));
                    }
                }
            }
        }

        // Each keep costs an MCAM slot from a 16-per-port budget, so a
        // repeat — or a restatement of a built-in — is refused like a
        // duplicate `steer-exempt`: silently, it would halve the room the
        // refusal arithmetic reports.
        let mut keeps: Vec<(VppL4Proto, &'static str, u16)> = Vec::new();
        for d in &vpp.directives {
            let ModuleDirective::VppSteerKeep6(k) = d else {
                continue;
            };
            let sides: &[&'static str] = match k.side {
                VppSteerDirection::Dst => &["dst"],
                VppSteerDirection::Src => &["src"],
                VppSteerDirection::Both => &["dst", "src"],
            };
            for side in sides {
                if *side == "dst" && k.port == 53 {
                    return Err(ConfigError::parse(
                        0,
                        format!(
                            "`steer-keep6 {} 53` is built in (DNS over TCP and UDP is \
                             always kept); drop the line",
                            k.proto
                        ),
                    ));
                }
                if k.proto == VppL4Proto::Tcp && k.port == 179 {
                    return Err(ConfigError::parse(
                        0,
                        "`steer-keep6 tcp 179` is built in (BGP is always kept, in both \
                         directions — eBGP to a directly connected peer arrives at hop \
                         limit 1 and must never enter VPP); drop the line",
                    ));
                }
                let entry = (k.proto, *side, k.port);
                if keeps.contains(&entry) {
                    return Err(ConfigError::parse(
                        0,
                        format!(
                            "duplicate `steer-keep6 {} {}` ({side}-port) in module \
                             vpp-offload",
                            k.proto, k.port
                        ),
                    ));
                }
                keeps.push(entry);
            }
        }
        Ok(())
    }

    /// `drift-accept6`: `v6 on`, and no line twice. (Host bits and `/0`
    /// are refused where the line is parsed.)
    ///
    /// `v6 on` is required because without it the IPv6 half of the
    /// tripwire never runs, so the accept could match nothing and would
    /// sit in the file reading as a decision that is being honoured. It
    /// is NOT tied to `v6-divert`: an accept kept across a `v6-divert`
    /// taken off and put back is exactly the case the operator wants to
    /// stay decided.
    fn validate_vpp_drift_accepts6(vpp: &ModuleSection) -> Result<(), ConfigError> {
        let v6_on = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppV6(v) => Some(*v),
                _ => None,
            })
            .next_back()
            .unwrap_or(false);
        let mut seen: Vec<&Ipv6Prefix> = Vec::new();
        for d in &vpp.directives {
            let ModuleDirective::VppDriftAccept6 { prefix, line } = d else {
                continue;
            };
            let cidr = format!("{}/{}", prefix.addr, prefix.prefix_len);
            if !v6_on {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "`drift-accept6 {cidr}` needs `v6 on` in module vpp-offload: without \
                         it the IPv6 half of the exemption tripwire never runs, so there is no \
                         finding for the line to accept. Add `v6 on`, or drop the line"
                    ),
                ));
            }
            if seen.contains(&prefix) {
                return Err(ConfigError::parse(
                    *line,
                    format!("duplicate `drift-accept6 {cidr}` in module vpp-offload; drop one"),
                ));
            }
            seen.push(prefix);
        }
        Ok(())
    }

    /// `unresolvable-accept6`: `v6 on`, and no line twice. (Host bits and
    /// `/0` are refused where the line is parsed.)
    ///
    /// `v6 on` is required for `drift-accept6`'s reason: without it VPP
    /// carries no IPv6 route, so none can be unresolvable and the line
    /// would sit in the file reading as a decision that is being
    /// honoured. Not tied to `v6-divert`: the route is unresolvable
    /// whether or not anything is diverted, and an accept kept across a
    /// `v6-divert` taken off and put back stays decided.
    fn validate_vpp_unresolvable_accepts6(vpp: &ModuleSection) -> Result<(), ConfigError> {
        let v6_on = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppV6(v) => Some(*v),
                _ => None,
            })
            .next_back()
            .unwrap_or(false);
        let mut seen: Vec<&Ipv6Prefix> = Vec::new();
        for d in &vpp.directives {
            let ModuleDirective::VppUnresolvableAccept6 { prefix, line } = d else {
                continue;
            };
            let cidr = format!("{}/{}", prefix.addr, prefix.prefix_len);
            if !v6_on {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "`unresolvable-accept6 {cidr}` needs `v6 on` in module vpp-offload: \
                         without it VPP carries no IPv6 route, so there is no unresolvable \
                         route for the line to accept. Add `v6 on`, or drop the line"
                    ),
                ));
            }
            if seen.contains(&prefix) {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "duplicate `unresolvable-accept6 {cidr}` in module vpp-offload; drop one"
                    ),
                ));
            }
            seen.push(prefix);
        }
        Ok(())
    }

    /// `local-route6` structural rules: `local-route`'s, per family, plus
    /// `v6 on`. Like those they hold whether or not anything steers — the
    /// attached route is installed at attach.
    ///
    /// `v6 on` is required rather than the line being inert without it:
    /// under `v6 off` VPP enables ip6 on no interface and carries no v6
    /// route, so the attached route could not be installed usefully, and
    /// a line that silently does nothing is the config an operator
    /// debugs for an hour.
    fn validate_vpp_local_routes6(
        vpp: &ModuleSection,
        fp: &ModuleSection,
    ) -> Result<(), ConfigError> {
        let v6_on = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppV6(v) => Some(*v),
                _ => None,
            })
            .next_back()
            .unwrap_or(false);
        let mut seen: Vec<&Ipv6Prefix> = Vec::new();
        for d in &vpp.directives {
            let ModuleDirective::VppLocalRoute6 {
                prefix,
                iface,
                vlan,
                line,
            } = d
            else {
                continue;
            };
            let cidr = format!("{}/{}", prefix.addr, prefix.prefix_len);
            if !v6_on {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "local-route6 {cidr} needs `v6 on` in module vpp-offload: without it \
                         VPP carries no IPv6 and has ip6 enabled on no interface, so there is \
                         nothing for the attached route to deliver by"
                    ),
                ));
            }
            if let Some(p) = seen
                .iter()
                .find(|p| p.contains_prefix(prefix) || prefix.contains_prefix(p))
            {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "local-route6 {cidr} duplicates or overlaps local-route6 {}/{}: one \
                         attached route owns a prefix",
                        p.addr, p.prefix_len
                    ),
                ));
            }
            let port_vlans = vpp.directives.iter().find_map(|d| match d {
                ModuleDirective::VppPort {
                    iface: pi,
                    vlans,
                    vlans_all,
                    ..
                } if pi == iface => Some((vlans, *vlans_all)),
                _ => None,
            });
            let Some((port_vlans, port_vlans_all)) = port_vlans else {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "local-route6 names port `{iface}` but module vpp-offload has no \
                         `port {iface}` line"
                    ),
                ));
            };
            if !port_vlans_all && !port_vlans.contains(vlan) {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "local-route6 {cidr}: `port {iface}` does not declare vlan {vlan} in \
                         its `vlans` list — the dot1q subinterface the attached route lands \
                         on is created from that list"
                    ),
                ));
            }
            // Tier agreement, and the source of the kernel bridge device
            // whose neighbours reach VPP: fast-path's `local-prefix6`.
            let covered = fp.directives.iter().any(|d| {
                matches!(d, ModuleDirective::LocalPrefix6 { cidr, .. }
                    if cidr.contains_prefix(prefix))
            });
            if !covered {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "local-route6 {cidr} is not inside any fast-path `local-prefix6`: \
                         local delivery must agree across tiers, and the kernel bridge device \
                         whose neighbours VPP is given comes from `local-prefix6 ... via <dev>`"
                    ),
                ));
            }
            seen.push(prefix);
        }
        Ok(())
    }

    /// vpp-offload cross-section validation (phase 4). Pure config
    /// logic — no sysfs — so it runs everywhere `parse` does.
    ///
    /// Rules (plan v5 "membership vs steering" + allowlist invariant):
    /// - a `vpp-offload` section requires a `fast-path` section (the
    ///   steered-prefix set inherits the fast-path allowlist, and the
    ///   eBPF path is the failover tier);
    /// - if ANY port steers, membership must be all-or-nothing:
    ///   every fast-path `attach` interface needs a `port` line (a
    ///   steered packet's best path may egress any port; a missing
    ///   member would blackhole those destinations in VPP);
    /// - steering requires `forwarding-mode packetframe-fib` (the full
    ///   table VPP mirrors comes from the PacketFrame FIB route pipeline);
    /// - duplicate `port` lines for one interface are rejected, and so
    ///   are more than [`VPP_MAX_PORTS`];
    /// - the IPv6 steering rules ([`Self::validate_vpp_v6_steering`]);
    /// - `drift-accept6` ([`Self::validate_vpp_drift_accepts6`]);
    /// - `unresolvable-accept6` ([`Self::validate_vpp_unresolvable_accepts6`]);
    /// - `local-route6` ([`Self::validate_vpp_local_routes6`]).
    pub fn validate_vpp_offload(&self) -> Result<(), ConfigError> {
        // `mss-clamp vlan` parses in any section (directive parsing is
        // shared), but only vpp-offload reads it. Anywhere else it would
        // be a clamp silently not installed.
        for m in self.modules.iter().filter(|m| m.name != "vpp-offload") {
            for d in &m.directives {
                if let ModuleDirective::VppMssClamp { vlan, line, .. } = d {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "`mss-clamp vlan {vlan}` belongs in module vpp-offload, not module \
                             {}: only VPP clamps per VLAN",
                            m.name
                        ),
                    ));
                }
            }
        }
        let Some(vpp) = self.modules.iter().find(|m| m.name == "vpp-offload") else {
            return Ok(());
        };
        let fast_path = self.modules.iter().find(|m| m.name == "fast-path");

        let mut ports: Vec<(&String, bool, usize)> = Vec::new();
        for d in &vpp.directives {
            if let ModuleDirective::VppPort {
                iface,
                cores,
                steer,
                line,
                ..
            } = d
            {
                if ports.iter().any(|(i, _, _)| *i == iface) {
                    return Err(ConfigError::parse(
                        *line,
                        format!("duplicate `port {iface}` in module vpp-offload"),
                    ));
                }
                if ports.len() == VPP_MAX_PORTS {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "module vpp-offload declares more than {VPP_MAX_PORTS} `port` \
                             lines; its state file is read only up to a bound sized for that \
                             many"
                        ),
                    ));
                }
                // A `cores 0` port's queue is polled by the worker it
                // shares with every other egress-only member. Steering
                // it would land a port's whole ingress on a worker sized
                // for "receives ~nothing" and shared with others, so it
                // is refused here — which also refuses a SIGHUP that
                // flips such a port on, since reconfigure re-validates
                // the whole file. The fix is a core of its own, and that
                // is a restart: VPP's worker count is fixed at start.
                if *cores == 0 && *steer {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "`port {iface}` has `cores 0` and `steer on`: a port with no \
                             worker of its own cannot take steered traffic (its rx queue \
                             shares one worker with every other `cores 0` port). Give it \
                             `cores 1` — a restart-only change — before steering it"
                        ),
                    ));
                }
                ports.push((iface, *steer, *line));
            }
        }

        // An empty section is a config error, not a staging state.
        // Previously it parsed clean here while `VppOffloadModule::load`
        // rejected it, so `packetframe feasibility` could report PASS
        // with no hint that VPP was configured while `packetframe run`
        // refused the same file. One verdict, at the earliest point
        // that can give it.
        if ports.is_empty() {
            return Err(ConfigError::parse(
                0,
                "module vpp-offload declares no `port` lines; remove the section or give it \
                 at least one port (membership must cover every possible egress port)",
            ));
        }

        // A member port that is not IP-enabled forwards NOTHING, and
        // says nothing about it: the FIB is correct, readback
        // verification passes on it, health reports `fib-synced
        // healthy`, and every packet dies at `ip4-not-enabled`. Observed
        // on hardware 2026-08-07 with 1,053,960 routes installed and
        // verified on 64 probes, forwarding zero. So the address that
        // makes forwarding possible is mandatory the moment a port
        // exists, refused here rather than discovered by a canary.
        if !vpp
            .directives
            .iter()
            .any(|d| matches!(d, ModuleDirective::VppLoopbackAddress(_)))
        {
            return Err(ConfigError::parse(
                0,
                "module vpp-offload has `port` lines but no `loopback-address`; member ports \
                 are unnumbered to a loopback and forward nothing without it — and do so \
                 while reporting healthy. Add e.g. `loopback-address 198.51.100.254/32` \
                 (announced but UNASSIGNED: routable so ICMP/PMTUD works, held by no \
                 kernel interface — VPP answers ARP for it, and a live address starts a \
                 responder war; attach refuses one)",
            ));
        }

        // Duplicate exemptions are refused for the same reason
        // duplicate ports are: each consumes an MCAM slot from a
        // 16-per-port budget, so a pasted-twice line silently halves
        // the room the refusal arithmetic reports.
        let mut exempts: Vec<&Ipv4Prefix> = Vec::new();
        for d in &vpp.directives {
            if let ModuleDirective::VppSteerExempt(p) = d {
                if exempts.iter().any(|e| **e == *p) {
                    return Err(ConfigError::parse(
                        0,
                        format!(
                            "duplicate `steer-exempt {}/{}` in module vpp-offload",
                            p.addr, p.prefix_len
                        ),
                    ));
                }
                exempts.push(p);
            }
        }

        Self::validate_vpp_mss_clamp_lines(vpp)?;
        self.validate_vpp_v6_steering(vpp)?;
        Self::validate_vpp_drift_accepts6(vpp)?;
        Self::validate_vpp_unresolvable_accepts6(vpp)?;

        let Some(fp) = fast_path else {
            return Err(ConfigError::parse(
                0,
                "module vpp-offload requires a fast-path section (steered prefixes inherit \
                 its allowlist; the eBPF path is the failover tier)",
            ));
        };

        // local-route structural rules. These hold whether or not
        // anything steers: the attached route and neighbour mirror are
        // installed at attach, so a broken declaration is a broken
        // attach, not a broken canary.
        let mut local_routes: Vec<(&Ipv4Prefix, usize)> = Vec::new();
        for d in &vpp.directives {
            if let ModuleDirective::VppLocalRoute {
                prefix,
                iface,
                vlan,
                line,
            } = d
            {
                for (p, _) in &local_routes {
                    if p.contains_prefix(prefix) || prefix.contains_prefix(p) {
                        return Err(ConfigError::parse(
                            *line,
                            format!(
                                "local-route {}/{} duplicates or overlaps local-route {}/{}: \
                                 one attached route owns a prefix",
                                prefix.addr, prefix.prefix_len, p.addr, p.prefix_len
                            ),
                        ));
                    }
                }
                let port_vlans = vpp.directives.iter().find_map(|d| match d {
                    ModuleDirective::VppPort {
                        iface: pi,
                        vlans,
                        vlans_all,
                        ..
                    } if pi == iface => Some((vlans, *vlans_all)),
                    _ => None,
                });
                let Some((port_vlans, port_vlans_all)) = port_vlans else {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "local-route names port `{iface}` but module vpp-offload has no \
                             `port {iface}` line"
                        ),
                    ));
                };
                // `vlans all` follows the kernel, which decides at attach
                // whether the vid exists; an explicit list must name it.
                if !port_vlans_all && !port_vlans.contains(vlan) {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "local-route {}/{}: `port {iface}` does not declare vlan {vlan} \
                             in its `vlans` list — the dot1q subinterface the attached \
                             route lands on is created from that list",
                            prefix.addr, prefix.prefix_len
                        ),
                    ));
                }
                // Tier agreement: the fallback tier must also deliver
                // this prefix locally (fast-path `local-prefix`), both
                // so a failover cannot change what is delivered and
                // because the kernel bridge device the neighbour
                // mirror watches comes from that directive's `via`.
                let covered = fp.directives.iter().any(|d| {
                    matches!(d, ModuleDirective::LocalPrefix { cidr, .. }
                        if cidr.contains_prefix(prefix))
                });
                if !covered {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "local-route {}/{} is not inside any fast-path `local-prefix`: \
                             local delivery must agree across tiers, and the kernel bridge \
                             device for neighbour mirroring comes from \
                             `local-prefix ... via <dev>`",
                            prefix.addr, prefix.prefix_len
                        ),
                    ));
                }
                local_routes.push((prefix, *line));
            }
        }
        Self::validate_vpp_local_routes6(vpp, fp)?;

        // `require-table-complete on` demands a completeness authority,
        // and `integrity-authority none` declares there is none. The two
        // together are a config that can never permit a first steer: the
        // gate waits for an attestation nothing will ever produce. Caught
        // here rather than discovered as a canary that defers forever
        // (the shadow's 23 h, in the shape an operator could actually
        // configure by accident). `require-table-complete` defaults ON,
        // so this fires whenever `integrity-authority none` is set on a
        // steering box without an explicit `off`.
        let require_complete = vpp
            .directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::VppRequireTableComplete(v) => Some(*v),
                _ => None,
            })
            .unwrap_or(true);
        let authority_is_none = fast_path.is_some_and(|fp| {
            fp.directives.iter().any(|d| {
                matches!(
                    d,
                    ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::None)
                )
            })
        });
        if require_complete && authority_is_none {
            return Err(ConfigError::parse(
                0,
                "module vpp-offload has `require-table-complete on` (the default) but module \
                 fast-path has `integrity-authority none`: there is no authority to attest \
                 completeness, so the first steer would defer forever. Either name an \
                 authority (`integrity-authority birdc`, or `integrity-authority frr \
                 upstream <ip>` on an FRR-fed box) or opt the gate out \
                 (`require-table-complete off`)",
            ));
        }

        let any_steer = ports.iter().any(|(_, steer, _)| *steer);
        if !any_steer {
            return Ok(()); // membership-only staging state is always valid
        }

        let fwd = fp
            .directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::ForwardingMode(m) => Some(*m),
                _ => None,
            })
            .unwrap_or_default();
        if fwd != ForwardingMode::PacketframeFib {
            return Err(ConfigError::parse(
                0,
                "vpp-offload steering requires `forwarding-mode packetframe-fib` in module \
                 fast-path (VPP mirrors the PacketFrame FIB route pipeline)",
            ));
        }

        for d in &fp.directives {
            if let ModuleDirective::Attach { iface, line, .. } = d {
                if !ports.iter().any(|(i, _, _)| *i == iface) {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "vpp-offload steering is enabled but fast-path attach iface \
                             `{iface}` has no `port` line: membership must cover every \
                             possible egress port before any ingress is steered \
                             (missing members blackhole destinations whose best path \
                             egresses them)"
                        ),
                    ));
                }
            }
        }

        // dst-direction coverage. A dst rule steers inbound INTO VPP;
        // for a locally terminated prefix VPP can only deliver it via
        // a `local-route`. An uncovered local prefix would blackhole
        // 100% of its inbound the moment the port steers (w20 shape),
        // so it is refused at load, not discovered at a canary. Pure
        // transit needs nothing here: a dst-steered packet for a
        // non-local prefix is forwarded via the full table.
        let global_dir = vpp
            .directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::VppSteerDirection(v) => Some(*v),
                _ => None,
            })
            .unwrap_or_default();
        let dst_port = vpp.directives.iter().find_map(|d| match d {
            ModuleDirective::VppPort {
                iface,
                steer: true,
                direction,
                ..
            } if matches!(
                direction.unwrap_or(global_dir),
                VppSteerDirection::Dst | VppSteerDirection::Both
            ) =>
            {
                Some(iface)
            }
            _ => None,
        });
        if let Some(dst_port) = dst_port {
            let allow4: Vec<&Ipv4Prefix> = fp
                .directives
                .iter()
                .filter_map(|d| match d {
                    ModuleDirective::AllowPrefix4(p) => Some(p),
                    _ => None,
                })
                .collect();
            // Half-open u64 ranges so /0 and broadcast+1 don't wrap.
            let range = |p: &Ipv4Prefix| -> (u64, u64) {
                let start = u64::from(u32::from(p.network()));
                (start, start + (1u64 << (32 - p.prefix_len)))
            };
            for d in &fp.directives {
                let ModuleDirective::LocalPrefix { cidr, line, .. } = d else {
                    continue;
                };
                let steerable = allow4
                    .iter()
                    .any(|a| a.contains_prefix(cidr) || cidr.contains_prefix(a));
                if !steerable {
                    continue;
                }
                // Covered = the local-route set tiles the whole prefix
                // (structural rules above guarantee each is inside it
                // or disjoint from it, and that they don't overlap).
                let (lp_start, lp_end) = range(cidr);
                let mut pieces: Vec<(u64, u64)> = local_routes
                    .iter()
                    .filter(|(p, _)| cidr.contains_prefix(p))
                    .map(|(p, _)| range(p))
                    .collect();
                pieces.sort_unstable();
                let mut cursor = lp_start;
                for (s, e) in pieces {
                    if s > cursor {
                        break;
                    }
                    cursor = cursor.max(e);
                }
                if cursor < lp_end {
                    return Err(ConfigError::parse(
                        *line,
                        format!(
                            "`port {dst_port}` steers direction dst but local prefix {}/{} \
                             (steerable via the allowlist) is not fully covered by \
                             vpp-offload `local-route` lines: inbound steered to an \
                             uncovered address would blackhole in VPP, which has no \
                             local delivery for it. Add `local-route {}/{} port <iface> \
                             vlan <vid>` (or steer that port `direction src`)",
                            cidr.addr, cidr.prefix_len, cidr.addr, cidr.prefix_len
                        ),
                    ));
                }
            }
        }
        Self::validate_vpp_mss_clamps(vpp, fp, global_dir)
    }

    /// `mss-clamp vlan` lines on their own: one per VLAN, on a VLAN some
    /// port carries, IPv6 only under `v6 on`, and one IPv4 value across
    /// them all.
    ///
    /// **One IPv4 value**, because of VPP 26.10's plugin: its IPv4 node
    /// handles packets in pairs and clamps the second of each pair to the
    /// FIRST one's interface value (`mss_clamp_node.c`, fixed upstream on
    /// 2026-11-18 by `d3f8893947`, after 26.10). With one value that
    /// cannot matter; with two, a SYN on one VLAN can take the other's.
    /// To be lifted once the VPP builds PacketFrame attests carry the fix.
    fn validate_vpp_mss_clamp_lines(vpp: &ModuleSection) -> Result<(), ConfigError> {
        // Last one wins, as `VppOffloadConfig::from_directives` reads it.
        let v6_on = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppV6(v) => Some(*v),
                _ => None,
            })
            .next_back()
            .unwrap_or(false);
        let mut seen: Vec<u16> = Vec::new();
        let mut first_ip4: Option<(u16, u16)> = None;
        for d in &vpp.directives {
            let ModuleDirective::VppMssClamp {
                vlan,
                ip4,
                ip6,
                line,
            } = d
            else {
                continue;
            };
            if seen.contains(vlan) {
                return Err(ConfigError::parse(
                    *line,
                    format!("duplicate `mss-clamp vlan {vlan}` in module vpp-offload"),
                ));
            }
            seen.push(*vlan);
            let carried = vpp.directives.iter().any(|p| {
                matches!(p, ModuleDirective::VppPort { vlans, vlans_all, .. }
                    if *vlans_all || vlans.contains(vlan))
            });
            if !carried {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "mss-clamp vlan {vlan}: no `port` line carries vlan {vlan} (in its \
                         `vlans` list, or `vlans all`), so VPP has no interface on it to \
                         clamp"
                    ),
                ));
            }
            if ip6.is_some() && !v6_on {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "mss-clamp vlan {vlan}: an `ip6` clamp needs `v6 on`; without it VPP \
                         carries no IPv6"
                    ),
                ));
            }
            if let Some(mss) = ip4 {
                match first_ip4 {
                    Some((other_vlan, other)) if other != *mss => {
                        return Err(ConfigError::parse(
                            *line,
                            format!(
                                "mss-clamp vlan {vlan}: ip4 {mss} differs from vlan \
                                 {other_vlan}'s ip4 {other}. VPP 26.10's clamp applies one \
                                 packet's interface value to the next packet in its pair, so \
                                 VLANs with different IPv4 values would clamp each other's \
                                 SYNs; use one IPv4 value for every VLAN"
                            ),
                        ));
                    }
                    None => first_ip4 = Some((*vlan, *mss)),
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Refuse a steer that would carry traffic a fast-path `mss-clamp`
    /// covers through VPP, which does not apply it.
    ///
    /// The clamp runs in XDP, and a frame the NIC diverts to VPP never
    /// reaches XDP, so it leaves unclamped. Nothing else says so: the
    /// steer installs, every health row is green, and the clamp has
    /// quietly stopped applying to the steered traffic. Same rule as
    /// `direction dst` coverage above: a silent loss of policy is
    /// refused at load (and at reload, which re-validates), not found
    /// later. Design: `docs/runbooks/vpp-mss-clamp-design.md`.
    ///
    /// What counts as diverted, per clamp (only steered ports count):
    ///
    /// - No prefix (`mss-clamp <mss>`, `mss-clamp via <if> <mss>`):
    ///   any IPv4 steer, or any `v6-divert`.
    /// - An IPv4 prefix P. On a `src` side: P overlaps the allowlist
    ///   (P's hosts send through VPP), or P is not wholly `steer-exempt`
    ///   (other steered sources reach P through VPP). On a `dst` side:
    ///   the allowlisted part of P is not wholly `steer-exempt`
    ///   (inbound to P), or P is remote (in no `local-prefix`) and some
    ///   allowlisted destination is not exempt (P's hosts reach it
    ///   through VPP).
    /// - An IPv6 prefix: any `v6-divert`, which diverts by frame and
    ///   cannot be scoped by address.
    ///
    /// A family with no allowlist diverts nothing the fast path would
    /// clamp, nor does IPv4 when the exemptions cover every address;
    /// "local" is coverage by the `local-prefix` lines together; and
    /// `dry-run on` applies no clamp, so the check is skipped.
    ///
    /// A `via <if>` clamp is judged only when VPP can send out of `<if>`:
    /// a member port, or the device of a `local-prefix` VPP delivers to
    /// through a `local-route`. Any other device (a tunnel, say) is not
    /// one VPP egresses, so the clamp cannot be lost to it.
    fn validate_vpp_mss_clamps(
        vpp: &ModuleSection,
        fp: &ModuleSection,
        global_dir: VppSteerDirection,
    ) -> Result<(), ConfigError> {
        // `dry-run on` (the first `dry-run` line, as the fast path reads
        // it) passes matched packets before the clamp, so there is no
        // clamp to lose. `until-seeded` releases on its own and is
        // checked; turning `dry-run off` is a reload, which re-validates.
        let dry_run_on = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::DryRun(on) => Some(*on),
            ModuleDirective::DryRunUntilSeeded => Some(false),
            _ => None,
        }) == Some(true);
        if dry_run_on {
            return Ok(());
        }
        struct Steered<'a> {
            iface: &'a str,
            src: bool,
            dst: bool,
            v6: bool,
        }
        let steered: Vec<Steered> = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppPort {
                    iface,
                    steer: true,
                    direction,
                    v6_divert,
                    ..
                } => {
                    let dir = direction.unwrap_or(global_dir);
                    Some(Steered {
                        iface,
                        src: matches!(dir, VppSteerDirection::Src | VppSteerDirection::Both),
                        dst: matches!(dir, VppSteerDirection::Dst | VppSteerDirection::Both),
                        v6: match v6_divert {
                            Some(VppV6Divert::Untagged) => true,
                            Some(VppV6Divert::Vlans(v)) => !v.is_empty(),
                            None => false,
                        },
                    })
                }
                _ => None,
            })
            .collect();
        let allow4: Vec<&Ipv4Prefix> = fp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::AllowPrefix4(p) => Some(p),
                _ => None,
            })
            .collect();
        let exempts: Vec<&Ipv4Prefix> = vpp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::VppSteerExempt(p) => Some(p),
                _ => None,
            })
            .collect();
        // Nothing v4 is diverted without an allowlist (the plan installs
        // no rule at all), so the sides only count with one. Nor when the
        // exemptions cover every destination: a `steer-exempt` keep rule
        // outranks every divert rule, src or dst.
        let everything = Ipv4Prefix {
            addr: std::net::Ipv4Addr::UNSPECIFIED,
            prefix_len: 0,
        };
        let v4 = !allow4.is_empty() && !v4_tiled(&everything, &exempts);
        let src_port = steered.iter().find(|p| v4 && p.src).map(|p| p.iface);
        let dst_port = steered.iter().find(|p| v4 && p.dst).map(|p| p.iface);
        // Likewise IPv6: the fast path clamps only what an
        // `allow-prefix6` matched, so with none there is no v6 clamp to
        // lose to `v6-divert`.
        let v6 = fp
            .directives
            .iter()
            .any(|d| matches!(d, ModuleDirective::AllowPrefix6(_)));
        let v6_port = steered.iter().find(|p| v6 && p.v6).map(|p| p.iface);
        let any_v4_port = src_port.or(dst_port);

        let exempted = |p: &Ipv4Prefix| v4_tiled(p, &exempts);
        let overlap = |a: &Ipv4Prefix, b: &Ipv4Prefix| -> Option<Ipv4Prefix> {
            if a.contains_prefix(b) {
                Some(*b)
            } else if b.contains_prefix(a) {
                Some(*a)
            } else {
                None
            }
        };
        // Tiled, not contained: a clamped /23 can be two local /24s.
        let locals4: Vec<&Ipv4Prefix> = fp
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::LocalPrefix { cidr, .. } => Some(cidr),
                _ => None,
            })
            .collect();
        let local_v4 = |p: &Ipv4Prefix| v4_tiled(p, &locals4);
        let vpp_egress = |dev: &str| {
            let member = vpp
                .directives
                .iter()
                .any(|d| matches!(d, ModuleDirective::VppPort { iface, .. } if iface == dev));
            let delivered4 = fp.directives.iter().any(|d| match d {
                ModuleDirective::LocalPrefix { cidr, iface, .. } if iface == dev => {
                    vpp.directives.iter().any(|r| {
                        matches!(r, ModuleDirective::VppLocalRoute { prefix, .. }
                            if cidr.contains_prefix(prefix) || prefix.contains_prefix(cidr))
                    })
                }
                _ => false,
            });
            let delivered6 = fp.directives.iter().any(|d| match d {
                ModuleDirective::LocalPrefix6 { cidr, iface, .. } if iface == dev => {
                    vpp.directives.iter().any(|r| {
                        matches!(r, ModuleDirective::VppLocalRoute6 { prefix, .. }
                            if cidr.contains_prefix(prefix) || prefix.contains_prefix(cidr))
                    })
                }
                _ => false,
            });
            member || delivered4 || delivered6
        };

        let vlan_clamp = |vid: u16| {
            vpp.directives.iter().find_map(|d| match d {
                ModuleDirective::VppMssClamp { vlan, ip4, ip6, .. } if *vlan == vid => {
                    Some((*ip4, *ip6))
                }
                _ => None,
            })
        };
        let vpp_clamped =
            |p: &MssClampPrefix, mss: u16| {
                vpp.directives.iter().any(|d| match (d, p) {
                    (
                        ModuleDirective::VppLocalRoute { prefix, vlan, .. },
                        MssClampPrefix::V4(p),
                    ) if prefix.contains_prefix(p) => vlan_clamp(*vlan)
                        .and_then(|(ip4, _)| ip4)
                        .is_some_and(|m| m <= mss),
                    (
                        ModuleDirective::VppLocalRoute6 { prefix, vlan, .. },
                        MssClampPrefix::V6(p),
                    ) if prefix.contains_prefix(p) => vlan_clamp(*vlan)
                        .and_then(|(_, ip6)| ip6)
                        .is_some_and(|m| m <= mss),
                    _ => false,
                })
            };

        for d in &fp.directives {
            let ModuleDirective::MssClamp {
                prefix,
                iface,
                mss,
                line,
            } = d
            else {
                continue;
            };
            if iface.as_deref().is_some_and(|dev| !vpp_egress(dev)) {
                continue;
            }
            // Clamped in VPP too: the prefix's hosts live on a VLAN VPP
            // clamps both ways, at or below this value, so everything to
            // or from them crosses that VLAN's L3 interface in VPP.
            if prefix.is_some_and(|p| vpp_clamped(&p, *mss)) {
                continue;
            }
            let shown = match (prefix, iface) {
                (Some(MssClampPrefix::V4(p)), Some(i)) => {
                    format!("mss-clamp {}/{} via {i} {mss}", p.addr, p.prefix_len)
                }
                (Some(MssClampPrefix::V4(p)), None) => {
                    format!("mss-clamp {}/{} {mss}", p.addr, p.prefix_len)
                }
                (Some(MssClampPrefix::V6(p)), Some(i)) => {
                    format!("mss-clamp {}/{} via {i} {mss}", p.addr, p.prefix_len)
                }
                (Some(MssClampPrefix::V6(p)), None) => {
                    format!("mss-clamp {}/{} {mss}", p.addr, p.prefix_len)
                }
                (None, Some(i)) => format!("mss-clamp via {i} {mss}"),
                (None, None) => format!("mss-clamp {mss}"),
            };
            let lost: Option<(&str, String)> = match prefix {
                None => any_v4_port
                    .map(|port| {
                        (
                            port,
                            "it steers IPv4, and the clamp applies to all of it".into(),
                        )
                    })
                    .or_else(|| {
                        v6_port.map(|port| {
                            (
                                port,
                                "it diverts IPv6, and the clamp applies to all of it".into(),
                            )
                        })
                    }),
                Some(MssClampPrefix::V6(_)) => v6_port.map(|port| {
                    (
                        port,
                        "it diverts IPv6 by frame, which no address can scope, so traffic to \
                         and from the prefix can reach VPP"
                            .into(),
                    )
                }),
                Some(MssClampPrefix::V4(p)) => {
                    let src_hosts = src_port.and_then(|port| {
                        allow4.iter().find(|a| overlap(a, p).is_some()).map(|a| {
                            (
                                port,
                                format!(
                                    "it steers `direction src` and the allowlisted {}/{} \
                                     overlaps the prefix, so its hosts' traffic goes through VPP",
                                    a.addr, a.prefix_len
                                ),
                            )
                        })
                    });
                    let src_to = || {
                        src_port.filter(|_| !exempted(p)).map(|port| {
                            (
                                port,
                                "it steers `direction src`, so traffic from the allowlist to \
                                 the prefix goes through VPP, and no `steer-exempt` covers \
                                 the prefix"
                                    .into(),
                            )
                        })
                    };
                    let dst_to = || {
                        dst_port.and_then(|port| {
                            allow4
                                .iter()
                                .filter_map(|a| overlap(a, p))
                                .find(|o| !exempted(o))
                                .map(|o| {
                                    (
                                        port,
                                        format!(
                                            "it steers `direction dst`, and inbound to {}/{} \
                                             goes through VPP: no `steer-exempt` covers it",
                                            o.addr, o.prefix_len
                                        ),
                                    )
                                })
                        })
                    };
                    let dst_from = || {
                        dst_port
                            .filter(|_| !local_v4(p) && allow4.iter().any(|a| !exempted(a)))
                            .map(|port| {
                                (
                                    port,
                                    "it steers `direction dst`, and the prefix is remote (in no \
                                     `local-prefix`), so its hosts' traffic to the allowlist \
                                     goes through VPP"
                                        .into(),
                                )
                            })
                    };
                    src_hosts.or_else(src_to).or_else(dst_to).or_else(dst_from)
                }
            };
            if let Some((port, why)) = lost {
                return Err(ConfigError::parse(
                    *line,
                    format!(
                        "`{shown}` would not apply to traffic `port {port}` steers to VPP: \
                         {why}. The clamp runs in the eBPF tier, which a frame diverted to \
                         VPP never reaches, so it would leave unclamped. Clamp it in VPP \
                         too (`mss-clamp vlan <vid> ip4|ip6 <mss>` in module vpp-offload, \
                         for a prefix inside a `local-route` on that VLAN), keep that \
                         traffic on the kernel path (a `steer-exempt` for traffic TO a \
                         prefix, or `steer off` / another `direction` on the port), or \
                         drop the clamp if it is no longer needed"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Same, but with a caller-provided sysfs root (for tests).
    pub fn validate_interfaces_in(&self, sysfs_net: &Path) -> Result<(), ConfigError> {
        for m in &self.modules {
            for d in &m.directives {
                let (iface, line) = match d {
                    ModuleDirective::Attach { iface, line, .. } => (iface, line),
                    ModuleDirective::LocalPrefix { iface, line, .. } => (iface, line),
                    ModuleDirective::LocalPrefix6 { iface, line, .. } => (iface, line),
                    ModuleDirective::FallbackDefault { iface, line, .. } => (iface, line),
                    ModuleDirective::GuardInterface { iface, line } => (iface, line),
                    _ => continue,
                };
                let p = sysfs_net.join(iface);
                if !p.exists() {
                    return Err(ConfigError::InterfaceMissing {
                        iface: iface.clone(),
                        line: *line,
                    });
                }
            }
        }
        Ok(())
    }

    /// guard-section validation. Pure config logic — no sysfs — so it
    /// runs everywhere `parse` does (startup, feasibility, SIGHUP; the
    /// three call sites must stay in step or reload silently skips
    /// enforcement — see the loader's reload-validation note).
    ///
    /// Also enforces [`GUARD_MAX_INTERFACES`].
    ///
    /// Rules:
    /// - an empty `guard` section is refused (same reasoning as
    ///   vpp-offload: one verdict at the earliest point);
    /// - duplicate `interface` lines are refused;
    /// - a class rule naming an interface with no `interface` line is
    ///   refused (almost certainly a typo, and the rule would silently
    ///   never take effect);
    /// - duplicate `(class, interface)` pairs are refused;
    /// - an `interface` with zero class rules is refused (a policer
    ///   that polices nothing attaches and reports healthy — a silent
    ///   no-op, this repo's named enemy).
    pub fn validate_guard(&self) -> Result<(), ConfigError> {
        let Some(guard) = self.modules.iter().find(|m| m.name == "guard") else {
            return Ok(());
        };

        // (iface, first-declaration line) for `interface` lines.
        let mut ifaces: Vec<(&String, usize)> = Vec::new();
        for d in &guard.directives {
            if let ModuleDirective::GuardInterface { iface, line } = d {
                if let Some((_, prev)) = ifaces.iter().find(|(i, _)| *i == iface) {
                    return Err(ConfigError::Parse {
                        line: *line,
                        message: format!(
                            "module guard: duplicate `interface {iface}` (first declared \
                             on line {prev})"
                        ),
                    });
                }
                ifaces.push((iface, *line));
            }
        }
        // Specifically ≥1 `interface` line, not merely a non-empty
        // directive list: the directive namespace is shared across
        // module sections, so `module guard\n  attach eth0 native`
        // parses — and a raw-emptiness check would wave through a
        // section whose every directive belongs to another module,
        // attaching nothing while reporting healthy (review finding,
        // PR #204).
        if ifaces.is_empty() {
            return Err(ConfigError::Parse {
                line: 0,
                message: "module guard: section declares no `interface` lines; add \
                          `interface <iface>` and at least one class rule, or remove \
                          the section"
                    .to_string(),
            });
        }
        if ifaces.len() > GUARD_MAX_INTERFACES {
            // Refused here, before any filter is installed — failing
            // only at attach would leave the first 64 interfaces'
            // filters live behind a startup error (review finding,
            // PR #205).
            return Err(ConfigError::Parse {
                line: ifaces[GUARD_MAX_INTERFACES].1,
                message: format!(
                    "module guard: {} `interface` lines exceed the {GUARD_MAX_INTERFACES} \
                     the datapath's per-interface config map holds",
                    ifaces.len()
                ),
            });
        }

        // Class rules: (class-name, iface, line), checked for
        // undeclared interfaces and per-class duplicates.
        let mut rules: Vec<(&'static str, &String, usize)> = Vec::new();
        for d in &guard.directives {
            let (class, iface, line) = match d {
                ModuleDirective::GuardArpNsRatelimit { iface, line, .. } => {
                    ("arp-ns-ratelimit", iface, *line)
                }
                ModuleDirective::GuardBcastMcastRatelimit { iface, line, .. } => {
                    ("bcast-mcast-ratelimit", iface, *line)
                }
                ModuleDirective::GuardLldp { iface, line, .. } => ("lldp", iface, *line),
                ModuleDirective::GuardForeignSrc { iface, line, .. } => {
                    ("foreign-src", iface, *line)
                }
                _ => continue,
            };
            if !ifaces.iter().any(|(i, _)| *i == iface) {
                return Err(ConfigError::Parse {
                    line,
                    message: format!(
                        "module guard: `{class} {iface}` names an interface with no \
                         `interface {iface}` line; the rule would never take effect"
                    ),
                });
            }
            if let Some((_, _, prev)) = rules.iter().find(|(c, i, _)| *c == class && *i == iface) {
                return Err(ConfigError::Parse {
                    line,
                    message: format!(
                        "module guard: duplicate `{class}` for {iface} (first declared \
                         on line {prev})"
                    ),
                });
            }
            rules.push((class, iface, line));
        }

        for (iface, line) in &ifaces {
            if !rules.iter().any(|(_, i, _)| i == iface) {
                return Err(ConfigError::Parse {
                    line: *line,
                    message: format!(
                        "module guard: `interface {iface}` declares no rules; add at \
                         least one class rule for it or remove the line"
                    ),
                });
            }
        }

        // v1 rides the fast-path daemon (the vpp-offload precedent):
        // the startup feasibility gate's REQUIRED probes are the
        // fast-path module's (XDP, LPM/devmap, redirect helpers —
        // none of which a tc-egress policer needs), so a guard-only
        // config would be refused for capabilities it never uses,
        // several confusing steps downstream. Requiring the section
        // makes the limitation explicit at the earliest point;
        // deriving the probe set from the configured modules lifts it
        // later. Checked LAST so a malformed guard section reports
        // its own specific problem first.
        if !self.modules.iter().any(|m| m.name == "fast-path") {
            return Err(ConfigError::Parse {
                line: 0,
                message: "module guard: requires a `module fast-path` section (guard v1 \
                          runs alongside the fast-path daemon; the startup capability \
                          gate assumes it — a guard-only config cannot start)"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// neigh-snoop-section validation. Pure config logic — no sysfs —
    /// so it runs everywhere `parse` does (startup, feasibility,
    /// SIGHUP; the call sites must stay in step or reload silently
    /// applies a config startup would refuse).
    ///
    /// Deliberately **not** a sysfs existence check on `bridge` names:
    /// the platform daemon recreates bridges on provision and the
    /// module tracks them by name, so an absent bridge is a health
    /// row, not a startup refusal.
    ///
    /// Rules:
    /// - ≥1 `bridge` line (a section holding only another module's
    ///   directives parses; it must not load as an empty snooper);
    /// - no duplicate `bridge`; at most [`NEIGH_SNOOP_MAX_BRIDGES`];
    /// - `prefix` / `peer` naming an undeclared bridge is refused;
    /// - every `bridge` needs ≥1 `prefix` (an empty allowlist learns
    ///   nothing and reports healthy — a silent no-op);
    /// - duplicate `(bridge, cidr)` prefixes, duplicate `deny-mac`, and
    ///   a peer address appearing twice anywhere in the section are
    ///   refused;
    /// - a `peer` address outside every prefix of its bridge is
    ///   refused (it would be `never_heard` forever);
    /// - more peer addresses on a bridge than `table-max` is refused;
    /// - every singleton directive at most once;
    /// - `persist-dir` may not equal the global `state-dir` (the
    ///   per-bridge JSON files would share a directory with the
    ///   daemon's registry, health and pid files);
    /// - `rearm-failed` requires an `ix-mode` bridge (it acts on no
    ///   other);
    /// - `route-server` peers require `frr-gate` (route-server
    ///   coverage is meaningless without the gate);
    /// - last, a `module fast-path` section is required (the ix-mode
    ///   probe suppression lives in fast-path's resolver and the
    ///   startup capability gate assumes fast-path — the guard
    ///   precedent).
    pub fn validate_neigh_snoop(&self) -> Result<(), ConfigError> {
        let Some(sec) = self.modules.iter().find(|m| m.name == "neigh-snoop") else {
            return Ok(());
        };
        let refuse = |line: usize, msg: String| ConfigError::Parse {
            line,
            message: format!("module neigh-snoop: {msg}"),
        };

        let mut bridges: Vec<(&String, usize)> = Vec::new();
        for d in &sec.directives {
            if let ModuleDirective::SnoopBridge { iface, line, .. } = d {
                if let Some((_, prev)) = bridges.iter().find(|(i, _)| *i == iface) {
                    return Err(refuse(
                        *line,
                        format!("duplicate `bridge {iface}` (first declared on line {prev})"),
                    ));
                }
                bridges.push((iface, *line));
            }
        }
        if bridges.is_empty() {
            return Err(refuse(
                0,
                "section declares no `bridge` lines; add `bridge <iface>` and at least \
                 one `prefix` for it, or remove the section"
                    .to_string(),
            ));
        }
        if bridges.len() > NEIGH_SNOOP_MAX_BRIDGES {
            return Err(refuse(
                bridges[NEIGH_SNOOP_MAX_BRIDGES].1,
                format!(
                    "{} `bridge` lines exceed the {NEIGH_SNOOP_MAX_BRIDGES} the module \
                     supports",
                    bridges.len()
                ),
            ));
        }
        let declared = |iface: &String| bridges.iter().any(|(i, _)| *i == iface);

        let mut prefixes: Vec<(&String, ipnet::IpNet, usize)> = Vec::new();
        let mut deny_macs: Vec<([u8; 6], usize)> = Vec::new();
        let mut peer_addrs: Vec<(IpAddr, usize)> = Vec::new();
        let mut peer_count_by_bridge: Vec<(&String, usize)> = Vec::new();
        let mut any_route_server = false;
        let mut singletons: Vec<(&'static str, usize)> = Vec::new();
        let mut table_max = NEIGH_SNOOP_DEFAULT_TABLE_MAX;
        let mut persist_dir: Option<(&PathBuf, usize)> = None;
        let mut has_gate = false;
        let mut rearm_line: Option<usize> = None;

        let mut singleton = |name: &'static str, line: usize| -> Result<(), ConfigError> {
            if let Some((_, prev)) = singletons.iter().find(|(n, _)| *n == name) {
                return Err(refuse(
                    line,
                    format!("`{name}` may appear once (first on line {prev})"),
                ));
            }
            singletons.push((name, line));
            Ok(())
        };

        for d in &sec.directives {
            match d {
                ModuleDirective::SnoopPrefix { iface, cidr, line } => {
                    if !declared(iface) {
                        return Err(refuse(
                            *line,
                            format!(
                                "`prefix {iface} {cidr}` names a bridge with no `bridge {iface}` \
                                 line; it would never take effect"
                            ),
                        ));
                    }
                    if let Some((_, _, prev)) =
                        prefixes.iter().find(|(i, c, _)| *i == iface && c == cidr)
                    {
                        return Err(refuse(
                            *line,
                            format!("duplicate `prefix {iface} {cidr}` (first on line {prev})"),
                        ));
                    }
                    prefixes.push((iface, *cidr, *line));
                }
                ModuleDirective::SnoopDenyMac { mac, line } => {
                    if let Some((_, prev)) = deny_macs.iter().find(|(m, _)| m == mac) {
                        return Err(refuse(
                            *line,
                            format!(
                                "duplicate `deny-mac {}` (first on line {prev})",
                                format_mac(*mac)
                            ),
                        ));
                    }
                    deny_macs.push((*mac, *line));
                }
                ModuleDirective::SnoopPeer {
                    iface,
                    addrs,
                    route_server,
                    line,
                } => {
                    if !declared(iface) {
                        return Err(refuse(
                            *line,
                            format!(
                                "`peer {iface} ...` names a bridge with no `bridge {iface}` \
                                 line; it would never take effect"
                            ),
                        ));
                    }
                    for a in addrs {
                        if let Some((_, prev)) = peer_addrs.iter().find(|(p, _)| p == a) {
                            return Err(refuse(
                                *line,
                                format!(
                                    "peer address {a} appears twice (first on line {prev}); one \
                                     router, one `peer` line"
                                ),
                            ));
                        }
                        peer_addrs.push((*a, *line));
                    }
                    match peer_count_by_bridge.iter_mut().find(|(i, _)| *i == iface) {
                        Some((_, n)) => *n += addrs.len(),
                        None => peer_count_by_bridge.push((iface, addrs.len())),
                    }
                    any_route_server |= *route_server;
                }
                ModuleDirective::SnoopPersistDir { path, line } => {
                    singleton("persist-dir", *line)?;
                    persist_dir = Some((path, *line));
                }
                ModuleDirective::SnoopSeedMaxAge { line, .. } => singleton("seed-max-age", *line)?,
                ModuleDirective::SnoopInstallRate { line, .. } => singleton("install-rate", *line)?,
                ModuleDirective::SnoopTableMax { max, line } => {
                    singleton("table-max", *line)?;
                    table_max = *max;
                }
                ModuleDirective::SnoopCoverageInterval { line, .. } => {
                    singleton("coverage-interval", *line)?
                }
                ModuleDirective::SnoopFrrGate { line, .. } => {
                    singleton("frr-gate", *line)?;
                    has_gate = true;
                }
                ModuleDirective::SnoopRsCoverageInterval { line, .. } => {
                    singleton("rs-coverage-interval", *line)?
                }
                ModuleDirective::SnoopRearmFailed { line, .. } => {
                    singleton("rearm-failed", *line)?;
                    rearm_line = Some(*line);
                }
                _ => {}
            }
        }
        if let Some(line) = rearm_line {
            let any_ix = sec
                .directives
                .iter()
                .any(|d| matches!(d, ModuleDirective::SnoopBridge { ix_mode: true, .. }));
            if !any_ix {
                return Err(refuse(
                    line,
                    "`rearm-failed` acts only on `ix-mode` bridges and no bridge has it; it \
                     would never take effect"
                        .to_string(),
                ));
            }
        }

        for (iface, line) in &bridges {
            if !prefixes.iter().any(|(i, _, _)| i == iface) {
                return Err(refuse(
                    *line,
                    format!(
                        "`bridge {iface}` has no `prefix` lines; an empty allowlist learns \
                         nothing — add `prefix {iface} <cidr>` or remove the bridge"
                    ),
                ));
            }
        }
        for d in &sec.directives {
            if let ModuleDirective::SnoopPeer {
                iface, addrs, line, ..
            } = d
            {
                for a in addrs {
                    let covered = prefixes
                        .iter()
                        .any(|(i, c, _)| *i == iface && c.contains(a));
                    if !covered {
                        return Err(refuse(
                            *line,
                            format!(
                                "peer {a} is outside every `prefix` of {iface}; it could never \
                                 be learned"
                            ),
                        ));
                    }
                }
            }
        }
        for (iface, n) in &peer_count_by_bridge {
            if *n > table_max as usize {
                return Err(refuse(
                    0,
                    format!(
                        "{n} peer addresses on {iface} exceed `table-max {table_max}`; the \
                         table could not hold them all"
                    ),
                ));
            }
        }
        if let Some((path, line)) = persist_dir {
            if *path == self.global.state_dir {
                return Err(refuse(
                    line,
                    format!(
                        "`persist-dir {}` is the global state-dir; use a subdirectory (the \
                         default is <state-dir>/{NEIGH_SNOOP_PERSIST_SUBDIR})",
                        path.display()
                    ),
                ));
            }
        }
        if any_route_server && !has_gate {
            return Err(refuse(
                0,
                "`peer ... route-server` requires `frr-gate`; route-server coverage is \
                 meaningless without the next-hop gate"
                    .to_string(),
            ));
        }
        // Checked LAST so a malformed section reports its own problem
        // first (the guard precedent, same rationale).
        if !self.modules.iter().any(|m| m.name == "fast-path") {
            return Err(refuse(
                0,
                "requires a `module fast-path` section (the ix-mode probe suppression \
                 lives in fast-path's neighbour resolver and the startup capability gate \
                 assumes fast-path — a neigh-snoop-only config cannot start)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// The interfaces fast-path's `attach` lines name.
    fn fast_path_ifaces(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|m| m.name == "fast-path")
            .flat_map(|m| &m.directives)
            .filter_map(|d| match d {
                ModuleDirective::Attach { iface, .. } => Some(iface.clone()),
                _ => None,
            })
            .collect()
    }

    /// The kernel ports vpp-offload's `port` lines name.
    fn vpp_ports(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|m| m.name == "vpp-offload")
            .flat_map(|m| &m.directives)
            .filter_map(|d| match d {
                ModuleDirective::VppPort { iface, .. } => Some(iface.clone()),
                _ => None,
            })
            .collect()
    }

    /// Whether fast-path learns routes from BGP or BMP, so flow export
    /// can tell an address's origin AS.
    pub fn has_asn_source(&self) -> bool {
        self.modules
            .iter()
            .filter(|m| m.name == "fast-path")
            .any(|m| {
                let mode = m.directives.iter().find_map(|d| match d {
                    ModuleDirective::ForwardingMode(f) => Some(*f),
                    _ => None,
                });
                matches!(
                    mode,
                    Some(ForwardingMode::PacketframeFib | ForwardingMode::Compare)
                ) && m
                    .directives
                    .iter()
                    .any(|d| matches!(d, ModuleDirective::RouteSource(_)))
            })
    }

    /// flow-export-section validation. Pure config logic, so it runs
    /// everywhere `parse` does (startup, feasibility, SIGHUP; the call
    /// sites must stay in step or reload applies a config startup would
    /// refuse).
    ///
    /// Rules:
    /// - ≥1 `collector`: a section holding only other modules' directives
    ///   parses, and must not load as an exporter with nowhere to send;
    /// - exactly one `source-address`; `sample-rate` and `header-bytes` at
    ///   most once each;
    /// - collector names unique, no two collectors at one address, at most
    ///   [`FLOW_MAX_COLLECTORS`], each in `source-address`'s family;
    /// - a `module fast-path` section listed **before** this one: the
    ///   samples come from fast-path's maps, which exist once it has
    ///   attached, and modules attach in config order.
    pub fn validate_flow_export(&self) -> Result<(), ConfigError> {
        let Some(pos) = self.modules.iter().position(|m| m.name == "flow-export") else {
            return Ok(());
        };
        let err = |line: usize, msg: String| ConfigError::Parse {
            line,
            message: format!("module flow-export: {msg}"),
        };
        let mut source: Option<(IpAddr, usize)> = None;
        let (mut rate_line, mut header_line, mut cache_line, mut mtu_line) =
            (None, None, None, None);
        let mut kernel: Vec<(String, usize)> = Vec::new();
        let mut collectors: Vec<(&str, std::net::SocketAddr, usize)> = Vec::new();
        for d in &self.modules[pos].directives {
            match d {
                ModuleDirective::FlowSourceAddress { addr, line } => {
                    if let Some((_, prev)) = source {
                        return Err(err(
                            *line,
                            format!("`source-address` given twice (first on line {prev})"),
                        ));
                    }
                    source = Some((*addr, *line));
                }
                ModuleDirective::FlowSampleRate { line, .. } => {
                    if let Some(prev) = rate_line.replace(*line) {
                        return Err(err(
                            *line,
                            format!("`sample-rate` given twice (first on line {prev})"),
                        ));
                    }
                }
                ModuleDirective::FlowHeaderBytes { line, .. } => {
                    if let Some(prev) = header_line.replace(*line) {
                        return Err(err(
                            *line,
                            format!("`header-bytes` given twice (first on line {prev})"),
                        ));
                    }
                }
                ModuleDirective::FlowPathMtu { line, .. } => {
                    if let Some(prev) = mtu_line.replace(*line) {
                        return Err(err(
                            *line,
                            format!("`path-mtu` given twice (first on line {prev})"),
                        ));
                    }
                }
                ModuleDirective::FlowKernelSample { iface, line } => {
                    if let Some((_, prev)) = kernel.iter().find(|(i, _)| i == iface) {
                        return Err(err(
                            *line,
                            format!("`kernel-sample {iface}` given twice (first on line {prev})"),
                        ));
                    }
                    // Each packet is sampled once, by whatever sees it
                    // first: fast-path's program, VPP, or this.
                    let taken = if iface == "lo" {
                        Some("the loopback carries no forwarded traffic")
                    } else if iface == "pfpunt0" {
                        Some("VPP's punt device: its packets were VPP's to sample")
                    } else if self.fast_path_ifaces().contains(iface) {
                        Some("fast-path's programs sample it already")
                    } else if self.vpp_ports().contains(iface) {
                        Some("VPP samples it already")
                    } else {
                        None
                    };
                    if let Some(why) = taken {
                        return Err(err(*line, format!("`kernel-sample {iface}`: {why}")));
                    }
                    kernel.push((iface.clone(), *line));
                }
                ModuleDirective::FlowCache { line, .. } => {
                    if let Some(prev) = cache_line.replace(*line) {
                        return Err(err(
                            *line,
                            format!("`flow-cache` given twice (first on line {prev})"),
                        ));
                    }
                }
                ModuleDirective::FlowCollector {
                    name,
                    addr,
                    line,
                    format,
                    kind,
                    profile,
                } => {
                    // A collector gets no export rather than a wider one
                    // than its profile allows.
                    if *format == CollectorFormat::Sflow && *profile != CollectorProfile::Full {
                        return Err(err(
                            *line,
                            format!(
                                "collector `{name}`: sflow carries packet headers as they were, \
                                 so it takes `profile full` only; `profile {}` needs ipfix",
                                profile.name()
                            ),
                        ));
                    }
                    if *profile == CollectorProfile::AsOnly && !self.has_asn_source() {
                        return Err(err(
                            *line,
                            format!(
                                "collector `{name}`: `profile as-only` exports AS numbers alone, \
                                 and they come from fast-path's route source: it needs \
                                 `forwarding-mode packetframe-fib` (or compare) and a \
                                 `route-source bgp|bmp`"
                            ),
                        ));
                    }
                    // FastNetMon's detection timing is qualified on sFlow
                    // alone: a flow record arrives only once its flow
                    // times out, against a 5 s detection window.
                    if *kind == CollectorKind::Ddos && *format != CollectorFormat::Sflow {
                        return Err(err(
                            *line,
                            format!(
                                "collector `{name}`: `kind ddos` takes sflow only; flow records \
                                 are batched until a flow times out, which attack detection \
                                 has not been qualified against"
                            ),
                        ));
                    }
                    if let Some((_, _, prev)) = collectors.iter().find(|(n, _, _)| n == name) {
                        return Err(err(
                            *line,
                            format!("collector `{name}` declared twice (first on line {prev})"),
                        ));
                    }
                    if let Some((other, _, _)) = collectors.iter().find(|(_, a, _)| a == addr) {
                        return Err(err(
                            *line,
                            format!("collectors `{other}` and `{name}` are both at {addr}"),
                        ));
                    }
                    collectors.push((name, *addr, *line));
                }
                _ => {}
            }
        }
        if collectors.is_empty() {
            return Err(err(
                0,
                "section declares no `collector`; add `collector <name> sflow <ip>:<port>`, \
                 or remove the section"
                    .into(),
            ));
        }
        if collectors.len() > FLOW_MAX_COLLECTORS {
            return Err(err(
                collectors[FLOW_MAX_COLLECTORS].2,
                format!("at most {FLOW_MAX_COLLECTORS} collectors"),
            ));
        }
        let Some((src, _)) = source else {
            return Err(err(
                0,
                "`source-address <ip>` is required: it is the sFlow agent address and the \
                 source every collector keys this exporter on"
                    .into(),
            ));
        };
        if let Some((name, addr, line)) = collectors
            .iter()
            .find(|(_, a, _)| a.is_ipv4() != src.is_ipv4())
        {
            return Err(err(
                *line,
                format!("collector `{name}` at {addr} is not in source-address {src}'s family"),
            ));
        }
        // Checked last, so a malformed section reports its own problem
        // first.
        match self.modules.iter().position(|m| m.name == "fast-path") {
            None => Err(err(
                0,
                "requires a `module fast-path` section: the samples come from its programs".into(),
            )),
            Some(fp) if fp > pos => Err(err(
                0,
                "`module fast-path` must come before `module flow-export`: modules attach \
                 in config order, and flow-export opens fast-path's maps"
                    .into(),
            )),
            // VPP's sampler directory is prepared, and a stale
            // `desired.conf` cleared, by vpp-offload's attach; flow-export
            // then owns the file.
            Some(_) => match self.modules.iter().position(|m| m.name == "vpp-offload") {
                Some(vo) if vo > pos => Err(err(
                    0,
                    "`module vpp-offload` must come before `module flow-export`: modules \
                     attach in config order, and flow-export samples the ports vpp-offload \
                     attaches through the sampler directory it prepares"
                        .into(),
                )),
                _ => Ok(()),
            },
        }
    }
}

/// `aa:bb:cc:dd:ee:ff` rendering shared by error messages and the
/// module crate's persistence layer.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parse a `xx:xx:xx:xx:xx:xx` hardware address. Refuses anything but
/// six colon-separated hex octets. Does **not** judge the value (zero,
/// group bit); callers that need that check it.
pub fn parse_mac_literal(tok: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = tok.split(':').collect();
    if parts.len() != 6 {
        return Err(format!(
            "`{tok}` is not a MAC address (expected six colon-separated hex octets)"
        ));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return Err(format!(
                "`{tok}`: octet `{p}` must be exactly two hex digits"
            ));
        }
        mac[i] =
            u8::from_str_radix(p, 16).map_err(|_| format!("`{tok}`: octet `{p}` is not hex"))?;
    }
    Ok(mac)
}

/// Whether `pieces` together cover every address in `target`. Half-open
/// `u64` ranges, so /0 and the last address do not wrap.
fn v4_tiled(target: &Ipv4Prefix, pieces: &[&Ipv4Prefix]) -> bool {
    let range = |p: &Ipv4Prefix| -> (u64, u64) {
        let start = u64::from(u32::from(p.network()));
        (start, start + (1u64 << (32 - p.prefix_len)))
    };
    let (start, end) = range(target);
    let mut spans: Vec<(u64, u64)> = pieces
        .iter()
        .map(|p| range(p))
        .filter(|&(s, e)| s < end && e > start)
        .collect();
    spans.sort_unstable();
    let mut cursor = start;
    for (s, e) in spans {
        if s > cursor {
            break;
        }
        cursor = cursor.max(e);
    }
    cursor >= end
}

/// One warning per `local-prefix` / `local-prefix6` directive that no
/// same-family `allow-prefix` / `allow-prefix6` even overlaps.
///
/// The allowlist is consulted *before* the FIB lookup and matches a
/// packet's source OR its destination. A local-prefix with no
/// overlapping allow entry therefore still carries traffic: the replies
/// of flows whose other end is allowlisted, which is exactly what a
/// reply-only `local-prefix` is declared for (see
/// [`one_way_fast_path_routes`]). What it does not carry is traffic to
/// its hosts from senders outside the allowlist. Forgetting the allow
/// entry for a customer prefix is still the runbook's top operator
/// footgun, and `local-prefix6` doubles the exposure because the v4 and
/// v6 allowlists are declared separately, so the line says what the
/// prefix does and does not get, and leaves the choice to the operator.
///
/// Advisory only, never fatal: the check looks for *any overlap* rather
/// than full coverage, so it fires only on the no-allow-entry-at-all
/// case and cannot false-positive on a prefix jointly covered by several
/// narrower allow entries. Callers log each returned string at WARN.
pub fn uncovered_local_prefix_warnings(directives: &[ModuleDirective]) -> Vec<String> {
    let mut allow_v4: Vec<Ipv4Prefix> = Vec::new();
    let mut allow_v6: Vec<Ipv6Prefix> = Vec::new();
    for d in directives {
        match d {
            ModuleDirective::AllowPrefix4(p) => allow_v4.push(*p),
            ModuleDirective::AllowPrefix6(p) => allow_v6.push(*p),
            _ => {}
        }
    }
    let overlaps_v4 = |l: &Ipv4Prefix| {
        allow_v4
            .iter()
            .any(|a| a.contains_prefix(l) || l.contains_prefix(a))
    };
    let overlaps_v6 = |l: &Ipv6Prefix| {
        allow_v6
            .iter()
            .any(|a| a.contains_prefix(l) || l.contains_prefix(a))
    };

    let mut out = Vec::new();
    for d in directives {
        match d {
            ModuleDirective::LocalPrefix {
                cidr, iface, line, ..
            } if !overlaps_v4(cidr) => {
                out.push(format!(
                    "local-prefix {}/{} via {iface} (line {line}) has no overlapping \
                     allow-prefix, so its /32s serve only flows whose other end is \
                     allowlisted (the allowlist, checked before the FIB lookup, matches \
                     source or destination). That is right for a reply-only local-prefix, \
                     which keeps those flows symmetric; leave it. To fast-path traffic to \
                     these hosts from anywhere else, add a covering `allow-prefix`",
                    cidr.addr, cidr.prefix_len
                ));
            }
            ModuleDirective::LocalPrefix6 { cidr, iface, line } if !overlaps_v6(cidr) => {
                out.push(format!(
                    "local-prefix6 {}/{} via {iface} (line {line}) has no overlapping \
                     allow-prefix6, so its /128s serve only flows whose other end is \
                     allowlisted (the allowlist, checked before the FIB lookup, matches \
                     source or destination). That is right for a reply-only local-prefix6, \
                     which keeps those flows symmetric; leave it. To fast-path traffic to \
                     these hosts from anywhere else, add a covering `allow-prefix6` (the v4 \
                     allowlist does not cover v6)",
                    cidr.addr, cidr.prefix_len
                ));
            }
            _ => {}
        }
    }
    out
}

/// The routes a one-way fast path would come from: kernel-delivered
/// connected routes that no `local-prefix` covers, in a family where at
/// least one allowlisted `local-prefix` exists.
///
/// `kernel_routes` are the connected prefixes the route mirror holds
/// with a next hop the fast path can never resolve: unspecified
/// (`0.0.0.0` / `::`, as FRR's `redistribute connected` over iBGP sends
/// them) or the router's own address. XDP passes traffic *to* their
/// hosts to the kernel. Traffic *from* their hosts to a host in an
/// allowlisted `local-prefix` matches the allowlist on its destination
/// and takes the host route, so it never reaches the kernel either. The
/// kernel then sees one direction of each such flow: conntrack marks the
/// replies INVALID, a stateful firewall drops them, and the connection
/// times out. Under `kernel-fib` the same flows were whole, because
/// `bpf_fib_lookup` resolved the kernel's own connected neighbour.
///
/// The fix is a `local-prefix` for the connected prefix, allowlisted or
/// not: its host routes give the other direction the fast path too. So a
/// route a `local-prefix` wholly contains is not reported, and one only
/// partly covered (a narrower `local-prefix` inside it) is, because the
/// rest of it is still one-way.
///
/// "Allowlisted" is the overlap test [`uncovered_local_prefix_warnings`]
/// uses. Without such a `local-prefix` in the family, no host route
/// exists for the other direction to take, so the family's routes are
/// not reported: both directions go through the kernel.
///
/// Order is preserved and duplicates are kept, as given.
pub fn one_way_fast_path_routes(
    directives: &[ModuleDirective],
    kernel_routes: &[crate::fib::IpPrefix],
) -> Vec<crate::fib::IpPrefix> {
    use crate::fib::IpPrefix;
    let mut allow_v4: Vec<Ipv4Prefix> = Vec::new();
    let mut allow_v6: Vec<Ipv6Prefix> = Vec::new();
    let mut local_v4: Vec<Ipv4Prefix> = Vec::new();
    let mut local_v6: Vec<Ipv6Prefix> = Vec::new();
    for d in directives {
        match d {
            ModuleDirective::AllowPrefix4(p) => allow_v4.push(*p),
            ModuleDirective::AllowPrefix6(p) => allow_v6.push(*p),
            ModuleDirective::LocalPrefix { cidr, .. } => local_v4.push(*cidr),
            ModuleDirective::LocalPrefix6 { cidr, .. } => local_v6.push(*cidr),
            _ => {}
        }
    }
    let armed_v4 = local_v4.iter().any(|l| {
        allow_v4
            .iter()
            .any(|a| a.contains_prefix(l) || l.contains_prefix(a))
    });
    let armed_v6 = local_v6.iter().any(|l| {
        allow_v6
            .iter()
            .any(|a| a.contains_prefix(l) || l.contains_prefix(a))
    });
    kernel_routes
        .iter()
        .filter(|r| match **r {
            IpPrefix::V4 { addr, prefix_len } => {
                let p = Ipv4Prefix {
                    addr: Ipv4Addr::from(addr),
                    prefix_len,
                };
                armed_v4 && !local_v4.iter().any(|l| l.contains_prefix(&p))
            }
            IpPrefix::V6 { addr, prefix_len } => {
                let p = Ipv6Prefix {
                    addr: Ipv6Addr::from(addr),
                    prefix_len,
                };
                armed_v6 && !local_v6.iter().any(|l| l.contains_prefix(&p))
            }
        })
        .copied()
        .collect()
}

/// One warning per `wan-egress from` prefix that overlaps an
/// `allow-prefix`.
///
/// The allowlist matches on source as well as destination, so a flow
/// from an allowlisted source is forwarded by the XDP fast path (and by
/// VPP when steered) and never reaches kernel routing, the policy rules
/// wan-egress installs, or the platform's NAT. The directive cannot
/// affect those flows. Advisory, like
/// [`uncovered_local_prefix_warnings`]: the overlap may be deliberate
/// (only part of the source range is allowlisted). Callers log each
/// returned string at WARN.
pub fn wan_egress_allow_overlap_warnings(directives: &[ModuleDirective]) -> Vec<String> {
    let allow: Vec<Ipv4Prefix> = directives
        .iter()
        .filter_map(|d| match d {
            ModuleDirective::AllowPrefix4(p) => Some(*p),
            _ => None,
        })
        .collect();
    let mut out = Vec::new();
    for d in directives {
        let ModuleDirective::WanEgress { sources, line, .. } = d else {
            continue;
        };
        for s in sources {
            for a in &allow {
                if a.contains_prefix(s) || s.contains_prefix(a) {
                    out.push(format!(
                        "wan-egress from {}/{} (line {line}) overlaps allow-prefix {}/{}; \
                         flows from allowlisted sources are forwarded by the fast path (and \
                         VPP when steered) and never reach kernel routing or NAT, so \
                         wan-egress cannot affect them",
                        s.addr, s.prefix_len, a.addr, a.prefix_len
                    ));
                }
            }
        }
    }
    out
}

enum Cursor {
    None,
    Global,
    Module(usize),
}

fn parse(input: &str) -> Result<Config, ConfigError> {
    let mut global: Option<GlobalConfig> = None;
    let mut modules: Vec<ModuleSection> = Vec::new();
    let mut cursor = Cursor::None;

    // `global` and `module` are reserved keywords: they are always parsed as
    // section headers regardless of indentation. Per SPEC.md §6, leading
    // whitespace is ignored, so we can't use indent to disambiguate. Module
    // directives must therefore never be named "global" or "module", fine,
    // since the grammar enumerates them and does neither.
    for (idx, raw_line) in input.lines().enumerate() {
        let line = idx + 1;
        let stripped = strip_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }

        let head = first_token(stripped);
        match head {
            "global" => {
                if rest_tokens(stripped).next().is_some() {
                    return Err(ConfigError::parse(
                        line,
                        "`global` section header takes no arguments",
                    ));
                }
                if global.is_some() {
                    return Err(ConfigError::DuplicateGlobal { line });
                }
                global = Some(GlobalConfig::default());
                cursor = Cursor::Global;
            }
            "module" => {
                let mut rest = rest_tokens(stripped);
                let name = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "`module` requires a name, e.g. `module fast-path`")
                })?;
                if rest.next().is_some() {
                    return Err(ConfigError::parse(
                        line,
                        "`module <name>` takes exactly one argument",
                    ));
                }
                if modules.iter().any(|m| m.name == name) {
                    return Err(ConfigError::DuplicateModule {
                        name: name.to_string(),
                        line,
                    });
                }
                modules.push(ModuleSection {
                    name: name.to_string(),
                    directives: Vec::new(),
                });
                cursor = Cursor::Module(modules.len() - 1);
            }
            _ => match cursor {
                Cursor::None => {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "directive `{head}` outside any section (expected `global` or `module <name>` header first)"
                        ),
                    ));
                }
                Cursor::Global => {
                    let g = global.as_mut().expect("global cursor implies global set");
                    parse_global_directive(line, stripped, g)?;
                }
                Cursor::Module(i) => {
                    let d = parse_module_directive(line, stripped)?;
                    // The controller spawns at most one route source
                    // and every consumer selects "the first" — a
                    // second directive could silently diverge from
                    // the first (the anyip preflight vs the
                    // controller's selection, review finding on
                    // PR #196). The runbook has always said "exactly
                    // one route-source"; now the parser does too.
                    if matches!(d, ModuleDirective::RouteSource(_))
                        && modules[i]
                            .directives
                            .iter()
                            .any(|e| matches!(e, ModuleDirective::RouteSource(_)))
                    {
                        return Err(ConfigError::parse(
                            line,
                            "duplicate `route-source` in one module section; exactly one \
                             feed is supported per module",
                        ));
                    }
                    // One attach-time write per interface: two lines
                    // would merge over each other in file order, and
                    // "which value is on the NIC" should not depend on
                    // reading the config bottom-up.
                    if matches!(d, ModuleDirective::Coalesce { .. }) {
                        if let Some(prev) = modules[i].directives.iter().find_map(|e| match e {
                            ModuleDirective::Coalesce { line, .. } => Some(*line),
                            _ => None,
                        }) {
                            return Err(ConfigError::parse(
                                line,
                                format!(
                                    "duplicate `coalesce` (first on line {prev}); put every \
                                     parameter on one line"
                                ),
                            ));
                        }
                    }
                    // Two thresholds would make which prefixes install
                    // one path depend on which line a reader finds first.
                    if matches!(d, ModuleDirective::EcmpMaxLocalPref { .. }) {
                        if let Some(prev) = modules[i].directives.iter().find_map(|e| match e {
                            ModuleDirective::EcmpMaxLocalPref { line, .. } => Some(*line),
                            _ => None,
                        }) {
                            return Err(ConfigError::parse(
                                line,
                                format!("duplicate `ecmp-max-local-pref` (first on line {prev})"),
                            ));
                        }
                    }
                    // Two lines would make "is the ledger on" depend
                    // on which one a reader finds first.
                    if matches!(d, ModuleDirective::RouteLedger { .. }) {
                        if let Some(prev) = modules[i].directives.iter().find_map(|e| match e {
                            ModuleDirective::RouteLedger { line, .. } => Some(*line),
                            _ => None,
                        }) {
                            return Err(ConfigError::parse(
                                line,
                                format!("duplicate `route-ledger` (first on line {prev})"),
                            ));
                        }
                    }
                    // One standby to push to and one place to listen: a
                    // second line of either would be a second replica,
                    // and the standby keeps one.
                    if let ModuleDirective::RouteLedgerReplica { spec, .. } = &d {
                        if let Some(prev) = modules[i].directives.iter().find_map(|e| match e {
                            ModuleDirective::RouteLedgerReplica { spec: s, line }
                                if s.is_push() == spec.is_push() =>
                            {
                                Some(*line)
                            }
                            _ => None,
                        }) {
                            let role = if spec.is_push() { "push" } else { "listen" };
                            return Err(ConfigError::parse(
                                line,
                                format!(
                                    "duplicate `route-ledger-replica {role}` (first on line \
                                     {prev})"
                                ),
                            ));
                        }
                    }
                    // One rule set per section: a second line would
                    // raise the question of whether its keep list
                    // applies to the first line's sources, and the
                    // answer should not live in a code comment.
                    if matches!(d, ModuleDirective::WanEgress { .. }) {
                        if let Some(prev) = modules[i].directives.iter().find_map(|e| match e {
                            ModuleDirective::WanEgress { line, .. } => Some(*line),
                            _ => None,
                        }) {
                            return Err(ConfigError::parse(
                                line,
                                format!(
                                    "duplicate `wan-egress` (first on line {prev}); put every \
                                     `from` and `keep` on one line"
                                ),
                            ));
                        }
                    }
                    modules[i].directives.push(d);
                }
            },
        }
    }

    // Resolve the policy once, after both directives are known. The listener,
    // the restart-only reload guard, and the route ledger all use this spec.
    // An unfiltered compare mirror or saved ledger cannot become a forwarding FIB.
    if let Some(fp) = modules.iter_mut().find(|m| m.name == "fast-path") {
        let mode = fp.directives.iter().find_map(|d| match d {
            ModuleDirective::ForwardingMode(mode) => Some(*mode),
            _ => None,
        });
        if mode == Some(ForwardingMode::PacketframeFib) {
            for directive in &mut fp.directives {
                if let ModuleDirective::RouteSource(RouteSourceSpec::Bmp {
                    require_loc_rib, ..
                }) = directive
                {
                    *require_loc_rib = true;
                }
            }
        }
    }

    Ok(Config {
        global: global.unwrap_or_default(),
        modules,
    })
}

/// Max iface name length the Linux kernel accepts (`IFNAMSIZ - 1`,
/// where `IFNAMSIZ = 16` reserves a trailing NUL byte). `if_nametoindex`
/// rejects anything longer at attach time, but parse-time validation
/// catches the typo earlier and gives a better error.
const MAX_IFACE_LEN: usize = 15;

/// Reject iface names that contain shell / path / NUL metacharacters.
/// `if_nametoindex` rejects most of these anyway, but the audit Slice
/// 5 hardening prefers a clear config-time error to a deep-runtime
/// `ENODEV`. The list mirrors the kernel's `dev_valid_name()` and
/// adds the path-traversal `..` case for our own iface-keyed maps.
fn validate_iface_name(line: usize, key: &str, iface: &str) -> Result<(), ConfigError> {
    if iface.is_empty() {
        return Err(ConfigError::parse(
            line,
            format!("{key}: interface name is empty"),
        ));
    }
    if iface.len() > MAX_IFACE_LEN {
        return Err(ConfigError::parse(
            line,
            format!(
                "{key}: interface name `{iface}` is {} bytes; kernel cap is {} (IFNAMSIZ - 1)",
                iface.len(),
                MAX_IFACE_LEN
            ),
        ));
    }
    if iface == "." || iface == ".." {
        return Err(ConfigError::parse(
            line,
            format!("{key}: interface name `{iface}` is reserved"),
        ));
    }
    for ch in iface.chars() {
        match ch {
            '/' | '\\' | '\0' => {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "{key}: interface name `{iface}` contains a forbidden character (`/`, `\\`, or NUL)"
                    ),
                ));
            }
            c if c.is_whitespace() => {
                return Err(ConfigError::parse(
                    line,
                    format!("{key}: interface name `{iface}` contains whitespace"),
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Cross-check a path value the operator supplied for a daemon-
/// trusted destination (metrics-textfile, bpffs-root, state-dir).
/// Rejects: relative paths, embedded NUL bytes, any `..` component.
/// These three fields are consumed by the daemon to create
/// directories and write files; without validation a malicious or
/// careless config could redirect the privileged daemon's
/// `create_dir_all` / write into any path the parent of which is
/// world-writable. Audit Slice 5 hardening.
fn validate_safe_path(line: usize, key: &str, raw: &str) -> Result<PathBuf, ConfigError> {
    if raw.is_empty() {
        return Err(ConfigError::parse(line, format!("{key}: path is empty")));
    }
    if raw.contains('\0') {
        return Err(ConfigError::parse(
            line,
            format!("{key}: path contains NUL"),
        ));
    }
    let p = PathBuf::from(raw);
    if !p.is_absolute() {
        return Err(ConfigError::parse(
            line,
            format!("{key}: `{raw}` is relative; daemon paths must be absolute"),
        ));
    }
    for c in p.components() {
        if matches!(c, std::path::Component::ParentDir) {
            return Err(ConfigError::parse(
                line,
                format!("{key}: `{raw}` contains `..` (path traversal)"),
            ));
        }
    }
    Ok(p)
}

fn parse_global_directive(line: usize, s: &str, g: &mut GlobalConfig) -> Result<(), ConfigError> {
    let head = first_token(s);
    let mut rest = rest_tokens(s);
    match head {
        "metrics-textfile" => {
            let path = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "metrics-textfile requires a path"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "metrics-textfile takes exactly one argument",
                ));
            }
            g.metrics_textfile = Some(validate_safe_path(line, "metrics-textfile", path)?);
        }
        "log-level" => {
            let lvl = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "log-level requires a value"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "log-level takes exactly one argument",
                ));
            }
            g.log_level = lvl
                .parse()
                .map_err(|e: String| ConfigError::parse(line, e))?;
        }
        "bpffs-root" => {
            let path = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "bpffs-root requires a path"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "bpffs-root takes exactly one argument",
                ));
            }
            g.bpffs_root = validate_safe_path(line, "bpffs-root", path)?;
        }
        "state-dir" => {
            let path = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "state-dir requires a path"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "state-dir takes exactly one argument",
                ));
            }
            g.state_dir = validate_safe_path(line, "state-dir", path)?;
        }
        "attach-settle-time" => {
            let tok = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "attach-settle-time requires a duration (e.g. `2s`, `500ms`)",
                )
            })?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "attach-settle-time takes exactly one argument",
                ));
            }
            g.attach_settle_time = parse_duration(line, tok, "attach-settle-time")?;
        }
        "event-log" => {
            let tok = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "event-log requires a path or `off`"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "event-log takes exactly one argument",
                ));
            }
            g.event_log = if tok == "off" {
                EventLogTarget::Off
            } else {
                let p = validate_safe_path(line, "event-log", tok)?;
                if p.file_name().is_none() || tok.ends_with('/') {
                    return Err(ConfigError::parse(
                        line,
                        format!("event-log: `{tok}` names a directory; give the file's path"),
                    ));
                }
                EventLogTarget::Path(p)
            };
        }
        "event-log-max" => {
            let tok = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "event-log-max requires a size (e.g. `10M`)")
            })?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "event-log-max takes exactly one argument",
                ));
            }
            let n = parse_size(line, tok, "event-log-max")?;
            if !(crate::events::MIN_MAX_BYTES..=crate::events::MAX_MAX_BYTES).contains(&n) {
                return Err(ConfigError::parse(
                    line,
                    format!("event-log-max: `{tok}` is outside 64K..=1G"),
                ));
            }
            g.event_log_max = n;
        }
        other => {
            return Err(ConfigError::parse(
                line,
                format!("unknown global directive `{other}`"),
            ));
        }
    }
    Ok(())
}

/// `wan-egress from <cidr> [from <cidr> ...] [keep <cidr> ...]`.
///
/// Keyword/value pairs, so a line reads the way an operator would say
/// it. Both lists are IPv4-only: the rules are `ip rule` entries whose
/// whole purpose is to reach the platform's IPv4 NAT, and there is no
/// NAT66 for an IPv6 source to reach. A `/0` is refused on either side:
/// `from 0.0.0.0/0` would pull every source, the router's own BGP
/// sessions included, off the full table; `keep 0.0.0.0/0` would keep
/// every destination in `main`, a directive that does nothing.
fn parse_wan_egress<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const FORM: &str = "form: `wan-egress from <cidr> [from <cidr> ...] [keep <cidr> ...]`";
    let mut sources = Vec::new();
    let mut keep = Vec::new();
    while let Some(kw) = rest.next() {
        let list = match kw {
            "from" => &mut sources,
            "keep" => &mut keep,
            other => {
                return Err(ConfigError::parse(
                    line,
                    format!("wan-egress: expected `from` or `keep`, got `{other}` ({FORM})"),
                ));
            }
        };
        let tok = rest.next().ok_or_else(|| {
            ConfigError::parse(line, format!("wan-egress: `{kw}` requires an IPv4 CIDR"))
        })?;
        let p: Ipv4Prefix = tok.parse().map_err(|e: String| {
            if tok.parse::<Ipv6Prefix>().is_ok() {
                ConfigError::parse(
                    line,
                    format!(
                        "wan-egress: `{kw} {tok}` is IPv6; wan-egress is IPv4 only (it hands \
                         traffic to the platform's IPv4 NAT, and there is no NAT66 to hand \
                         IPv6 to)"
                    ),
                )
            } else {
                ConfigError::parse(line, format!("wan-egress: `{kw} {tok}`: {e}"))
            }
        })?;
        if p.prefix_len == 0 {
            let why = if kw == "from" {
                "would take every source, the router's own sessions included, off the \
                 main table"
            } else {
                "would keep every destination in main, which makes the directive a no-op"
            };
            return Err(ConfigError::parse(
                line,
                format!("wan-egress: `{kw} {tok}` {why}"),
            ));
        }
        list.push(p);
    }
    if sources.is_empty() {
        return Err(ConfigError::parse(
            line,
            format!("wan-egress requires at least one `from <cidr>` ({FORM})"),
        ));
    }
    Ok(ModuleDirective::WanEgress {
        sources,
        keep,
        line,
    })
}

/// `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]`, the tokens after
/// `vlan` ([`ModuleDirective::VppMssClamp`]).
fn parse_vpp_mss_clamp<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const FORM: &str = "form: `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]`, at least one family";
    let vid_tok = rest.next().ok_or_else(|| {
        ConfigError::parse(line, format!("mss-clamp vlan: expected a VLAN id ({FORM})"))
    })?;
    let vlan: u16 = vid_tok
        .parse()
        .ok()
        .filter(|v| (1..=4094).contains(v))
        .ok_or_else(|| {
            ConfigError::parse(
                line,
                format!("mss-clamp vlan: `{vid_tok}` is not a VLAN id (1-4094)"),
            )
        })?;
    let (mut ip4, mut ip6) = (None, None);
    while let Some(fam) = rest.next() {
        let slot = match fam {
            "ip4" => &mut ip4,
            "ip6" => &mut ip6,
            other => {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "mss-clamp vlan {vlan}: expected `ip4` or `ip6`, got `{other}` ({FORM})"
                    ),
                ))
            }
        };
        if slot.is_some() {
            return Err(ConfigError::parse(
                line,
                format!("mss-clamp vlan {vlan}: `{fam}` given twice"),
            ));
        }
        let mss_tok = rest.next().ok_or_else(|| {
            ConfigError::parse(
                line,
                format!("mss-clamp vlan {vlan}: `{fam}` needs an MSS value"),
            )
        })?;
        let mss: u16 = mss_tok
            .parse()
            .ok()
            .filter(|m| (88..=65495).contains(m))
            .ok_or_else(|| {
                ConfigError::parse(
                    line,
                    format!("mss-clamp vlan {vlan}: MSS `{mss_tok}` is not in [88, 65495]"),
                )
            })?;
        *slot = Some(mss);
    }
    if ip4.is_none() && ip6.is_none() {
        return Err(ConfigError::parse(
            line,
            format!("mss-clamp vlan {vlan}: no MSS given ({FORM})"),
        ));
    }
    Ok(ModuleDirective::VppMssClamp {
        vlan,
        ip4,
        ip6,
        line,
    })
}

fn parse_module_directive(line: usize, s: &str) -> Result<ModuleDirective, ConfigError> {
    let head = first_token(s);
    let mut rest = rest_tokens(s);
    match head {
        "attach" => {
            let iface = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "attach requires an interface"))?;
            let mode_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "attach requires a mode: native|generic|auto")
            })?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "attach takes exactly two arguments: <iface> <mode>",
                ));
            }
            validate_iface_name(line, "attach", iface)?;
            let mode: AttachMode = mode_tok
                .parse()
                .map_err(|e: String| ConfigError::parse(line, e))?;
            Ok(ModuleDirective::Attach {
                iface: iface.to_string(),
                mode,
                line,
            })
        }
        "allow-prefix" => {
            let cidr = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "allow-prefix requires a CIDR"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, "allow-prefix takes one argument"));
            }
            let p: Ipv4Prefix = cidr
                .parse()
                .map_err(|e: String| ConfigError::parse(line, e))?;
            Ok(ModuleDirective::AllowPrefix4(p))
        }
        "allow-prefix6" => {
            let cidr = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "allow-prefix6 requires a CIDR"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, "allow-prefix6 takes one argument"));
            }
            let p: Ipv6Prefix = cidr
                .parse()
                .map_err(|e: String| ConfigError::parse(line, e))?;
            Ok(ModuleDirective::AllowPrefix6(p))
        }
        "local-prefix" => {
            // Grammar: local-prefix <cidr> via <iface> [arp-scavenge]
            let cidr_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "local-prefix requires a CIDR (e.g. 192.0.2.0/24)")
            })?;
            let via_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "local-prefix requires `via <iface>` after the CIDR")
            })?;
            if via_tok != "via" {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "local-prefix: expected `via` after the CIDR, got `{via_tok}` \
                         (form: `local-prefix <cidr> via <iface> [arp-scavenge]`)"
                    ),
                ));
            }
            let iface = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "local-prefix: expected an interface name after `via`")
            })?;
            validate_iface_name(line, "local-prefix", iface)?;
            // v0.2.1 issue #32: optional `arp-scavenge` tail flag.
            let mut arp_scavenge = false;
            for tail in rest {
                match tail {
                    "arp-scavenge" => arp_scavenge = true,
                    other => {
                        return Err(ConfigError::parse(
                            line,
                            format!(
                                "local-prefix: unknown tail flag `{other}` \
                                 (only `arp-scavenge` is recognized)"
                            ),
                        ));
                    }
                }
            }
            let p: Ipv4Prefix = cidr_tok.parse().map_err(|e: String| {
                ConfigError::parse(line, wrong_family_hint(e, cidr_tok, "local-prefix"))
            })?;
            // Cap arp-scavenge at /22 (≤ 1024 hosts) to avoid kernel
            // gc_thresh3 overflow. Larger prefixes silently fall back to
            // arp-scavenge=false with a config-error so the operator
            // notices.
            if arp_scavenge && p.prefix_len < 22 {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "local-prefix arp-scavenge requires prefix_len >= 22 (≤ 1024 hosts) \
                         to avoid kernel ARP storms; got /{}",
                        p.prefix_len
                    ),
                ));
            }
            Ok(ModuleDirective::LocalPrefix {
                cidr: p,
                iface: iface.to_string(),
                arp_scavenge,
                line,
            })
        }
        "local-prefix6" => {
            // Grammar: local-prefix6 <cidr> via <iface>
            //
            // Structure mirrors the `local-prefix` arm above, including
            // the ordering: `via`/iface/tail-flag errors are reported
            // before the CIDR is parsed. There are no valid tail flags
            // here, so the tail loop only rejects.
            let cidr_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "local-prefix6 requires a CIDR (e.g. 2001:db8:0:1337::/64)",
                )
            })?;
            let via_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "local-prefix6 requires `via <iface>` after the CIDR")
            })?;
            if via_tok != "via" {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "local-prefix6: expected `via` after the CIDR, got `{via_tok}` \
                         (form: `local-prefix6 <cidr> via <iface>`)"
                    ),
                ));
            }
            let iface = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "local-prefix6: expected an interface name after `via`",
                )
            })?;
            validate_iface_name(line, "local-prefix6", iface)?;
            // No valid tail flags in this grammar, so the first extra
            // token is always an error. `arp-scavenge` gets a specific
            // message because reaching for it here is the natural
            // mistake once an operator knows the v4 form.
            if let Some(tail) = rest.next() {
                if tail == "arp-scavenge" {
                    return Err(ConfigError::parse(
                        line,
                        "local-prefix6: arp-scavenge is IPv4-only. A /64 is not enumerable, \
                         and SLAAC / RFC 7217 scatter host addresses across the whole \
                         64-bit interface identifier, so a swept range would find almost \
                         nothing. IPv6 relies on reactive seeding instead (startup \
                         neighbour dump + RTM_NEWNEIGH), which already covers every host \
                         the kernel has resolved",
                    ));
                }
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "local-prefix6: unknown tail flag `{tail}` \
                         (form: `local-prefix6 <cidr> via <iface>`; no flags are recognized)"
                    ),
                ));
            }
            let p: Ipv6Prefix = cidr_tok.parse().map_err(|e: String| {
                ConfigError::parse(line, wrong_family_hint(e, cidr_tok, "local-prefix6"))
            })?;
            reject_non_harvestable_prefix(line, &p)?;
            Ok(ModuleDirective::LocalPrefix6 {
                cidr: p,
                iface: iface.to_string(),
                line,
            })
        }
        "fallback-default" => {
            // Grammar: fallback-default via <iface> nexthop <ipv4>
            let via_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "fallback-default requires `via <iface> nexthop <ipv4>`",
                )
            })?;
            if via_tok != "via" {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "fallback-default: expected `via`, got `{via_tok}` \
                         (form: `fallback-default via <iface> nexthop <ipv4>`)"
                    ),
                ));
            }
            let iface = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "fallback-default: expected an iface name after `via`")
            })?;
            validate_iface_name(line, "fallback-default", iface)?;
            let nh_kw = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "fallback-default: expected `nexthop <ipv4>` after iface",
                )
            })?;
            if nh_kw != "nexthop" {
                return Err(ConfigError::parse(
                    line,
                    format!("fallback-default: expected `nexthop`, got `{nh_kw}`"),
                ));
            }
            let nh_tok = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "fallback-default: missing IPv4 nexthop after `nexthop`",
                )
            })?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "fallback-default takes exactly: via <iface> nexthop <ipv4>",
                ));
            }
            let nh: Ipv4Addr = nh_tok
                .parse()
                .map_err(|e| ConfigError::parse(line, format!("bad IPv4 `{nh_tok}`: {e}")))?;
            Ok(ModuleDirective::FallbackDefault {
                iface: iface.to_string(),
                nexthop: nh,
                line,
            })
        }
        "wan-egress" => parse_wan_egress(line, rest),
        "block-prefix" => {
            // Grammar: block-prefix <cidr>
            let cidr = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "block-prefix requires a CIDR"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, "block-prefix takes one argument"));
            }
            let p: Ipv4Prefix = cidr
                .parse()
                .map_err(|e: String| ConfigError::parse(line, e))?;
            Ok(ModuleDirective::BlockPrefix { cidr: p, line })
        }
        "mss-clamp" => {
            // v0.2.4+, four grammars accepted:
            //   mss-clamp <mtu>
            //   mss-clamp via <iface> <mtu>
            //   mss-clamp <cidr> <mtu>
            //   mss-clamp <cidr> via <iface> <mtu>
            //
            // Disambiguation: a token containing `/` (CIDR delimiter)
            // is treated as a prefix; the literal `via` introduces an
            // egress-iface scope; otherwise the token is the MSS
            // value. SPEC §4.x.
            let tok1 = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "mss-clamp requires at least an MTU value \
                     (form: `mss-clamp [<cidr>] [via <iface>] <mtu>`)",
                )
            })?;
            // vpp-offload's form: `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]`.
            if tok1 == "vlan" {
                return parse_vpp_mss_clamp(line, rest);
            }
            let mut prefix: Option<MssClampPrefix> = None;
            let mut iface: Option<String> = None;
            let mss_tok: &str;

            if tok1 == "via" {
                // mss-clamp via <iface> <mtu>
                let iface_tok = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "mss-clamp: expected an iface name after `via`")
                })?;
                iface = Some(iface_tok.to_string());
                mss_tok = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "mss-clamp: expected an MTU value after the iface")
                })?;
            } else if tok1.contains('/') {
                // mss-clamp <cidr> [via <iface>] <mtu>
                if let Ok(p) = tok1.parse::<Ipv4Prefix>() {
                    prefix = Some(MssClampPrefix::V4(p));
                } else if let Ok(p) = tok1.parse::<Ipv6Prefix>() {
                    prefix = Some(MssClampPrefix::V6(p));
                } else {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "mss-clamp: cannot parse `{tok1}` as IPv4 or IPv6 CIDR \
                             (form: `mss-clamp [<cidr>] [via <iface>] <mtu>`)"
                        ),
                    ));
                }
                let next_tok = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "mss-clamp: expected `via <iface>` or an MTU value")
                })?;
                if next_tok == "via" {
                    let iface_tok = rest.next().ok_or_else(|| {
                        ConfigError::parse(line, "mss-clamp: expected an iface name after `via`")
                    })?;
                    iface = Some(iface_tok.to_string());
                    mss_tok = rest.next().ok_or_else(|| {
                        ConfigError::parse(line, "mss-clamp: expected an MTU value after the iface")
                    })?;
                } else {
                    mss_tok = next_tok;
                }
            } else {
                // mss-clamp <mtu>
                mss_tok = tok1;
            }

            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "mss-clamp: too many arguments \
                     (form: `mss-clamp [<cidr>] [via <iface>] <mtu>`)",
                ));
            }

            let mss: u16 = mss_tok.parse().map_err(|e| {
                ConfigError::parse(line, format!("mss-clamp: bad MTU `{mss_tok}`: {e}"))
            })?;
            // 88 = TCP/IP minimum (RFC 879/1122, 40-byte v4+TCP
            // header on a 128-byte frame, less than 88 starts breaking
            // assumptions). 65495 = max ethernet payload minus a v4 +
            // TCP header (65535 - 40). Outside this range is almost
            // certainly a config typo.
            if !(88..=65495).contains(&mss) {
                return Err(ConfigError::parse(
                    line,
                    format!("mss-clamp: MTU {mss} out of range [88, 65495]"),
                ));
            }
            Ok(ModuleDirective::MssClamp {
                prefix,
                iface,
                mss,
                line,
            })
        }
        "dry-run" => {
            let v = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "dry-run requires on|off|until-seeded"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, "dry-run takes one argument"));
            }
            let on = match v {
                "on" => true,
                "off" => false,
                "until-seeded" => return Ok(ModuleDirective::DryRunUntilSeeded),
                other => {
                    return Err(ConfigError::parse(
                        line,
                        format!("dry-run expects on|off|until-seeded, got `{other}`"),
                    ))
                }
            };
            Ok(ModuleDirective::DryRun(on))
        }
        "circuit-breaker" => parse_circuit_breaker(line, rest),
        "fib-cache" => {
            let v = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "fib-cache requires on|off"))?;
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, "fib-cache takes one argument"));
            }
            let on = match v {
                "on" => true,
                "off" => false,
                other => {
                    return Err(ConfigError::parse(
                        line,
                        format!("fib-cache expects on|off, got `{other}`"),
                    ))
                }
            };
            Ok(ModuleDirective::FibCache(on))
        }
        "route-ledger" => parse_route_ledger(line, rest),
        "route-ledger-replica" => parse_route_ledger_replica(line, rest),
        "coalesce" => parse_coalesce(line, rest),
        "bridge-resolve" => parse_single_arg(line, rest, "bridge-resolve", |t| {
            let v: ToggleAutoOnOff = t.parse().map_err(|e: String| e)?;
            Ok(ModuleDirective::BridgeResolve(v))
        }),
        "fdb-pin" => parse_single_arg(line, rest, "fdb-pin", |t| {
            let v: ToggleAutoOnOff = t.parse().map_err(|e: String| e)?;
            Ok(ModuleDirective::FdbPin(v))
        }),
        // --- vpp-offload directives (phase 4) ---
        "port" => {
            // port <iface> cores <n> steer on|off [vlans <id>[,<id>...]]
            let iface = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, "port requires an interface"))?;
            validate_iface_name(line, "port", iface)?;
            let usage = "port takes: <iface> cores <n> steer on|off [vlans <id>[,<id>...]|all] \
                         [direction src|dst|both] [v6-divert <id>[,<id>...]|untagged]";
            if rest.next() != Some("cores") {
                return Err(ConfigError::parse(line, usage));
            }
            // 0 is legal: the port gets no worker of its own; its one
            // rx queue is polled by a worker shared with other ports
            // (`vpp_worker_count`). Whether such a port
            // may steer is a cross-directive rule, checked in
            // `validate_vpp_offload`.
            let cores: u16 = rest
                .next()
                .ok_or_else(|| ConfigError::parse(line, usage))?
                .parse()
                .map_err(|_| ConfigError::parse(line, "cores must be a non-negative integer"))?;
            if rest.next() != Some("steer") {
                return Err(ConfigError::parse(line, usage));
            }
            let steer = match rest.next() {
                Some("on") => true,
                Some("off") => false,
                _ => return Err(ConfigError::parse(line, "steer expects on|off")),
            };
            let mut vlans: Vec<u16> = Vec::new();
            let mut vlans_all = false;
            let mut direction: Option<VppSteerDirection> = None;
            let mut tail = rest.next();
            if tail == Some("vlans") {
                let csv = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "vlans requires a comma-separated id list or `all`")
                })?;
                // `all`: follow whatever tagged VLANs the kernel bridge
                // carries on this port, now and as they are added.
                if csv == "all" {
                    vlans_all = true;
                }
                for tok in csv.split(',').filter(|_| !vlans_all) {
                    let vid: u16 = tok.parse().map_err(|_| {
                        ConfigError::parse(line, "vlans ids must be integers 1-4094")
                    })?;
                    // 0 is priority-tagged, 4095 reserved; neither
                    // names a subinterface anything can classify to.
                    if !(1..=4094).contains(&vid) {
                        return Err(ConfigError::parse(line, "vlans ids must be 1-4094"));
                    }
                    if vlans.contains(&vid) {
                        return Err(ConfigError::parse(line, "duplicate vlan id"));
                    }
                    vlans.push(vid);
                }
                tail = rest.next();
            }
            if tail == Some("direction") {
                let tok = rest
                    .next()
                    .ok_or_else(|| ConfigError::parse(line, "direction expects src|dst|both"))?;
                let d: VppSteerDirection = tok
                    .parse()
                    .map_err(|e: String| ConfigError::parse(line, e))?;
                direction = Some(d);
                tail = rest.next();
            }
            let mut v6_divert: Option<VppV6Divert> = None;
            if tail == Some("v6-divert") {
                let tok = rest.next().ok_or_else(|| {
                    ConfigError::parse(
                        line,
                        "v6-divert requires a comma-separated vlan id list or `untagged`",
                    )
                })?;
                v6_divert = Some(if tok == "untagged" {
                    VppV6Divert::Untagged
                } else {
                    let mut vids: Vec<u16> = Vec::new();
                    for t in tok.split(',') {
                        let vid: u16 = t.parse().map_err(|_| {
                            ConfigError::parse(
                                line,
                                "v6-divert ids must be integers 1-4094 (or `untagged`)",
                            )
                        })?;
                        if !(1..=4094).contains(&vid) {
                            return Err(ConfigError::parse(line, "v6-divert ids must be 1-4094"));
                        }
                        if vids.contains(&vid) {
                            return Err(ConfigError::parse(line, "duplicate v6-divert vlan id"));
                        }
                        vids.push(vid);
                    }
                    VppV6Divert::Vlans(vids)
                });
                tail = rest.next();
            }
            if tail.is_some() {
                return Err(ConfigError::parse(line, usage));
            }
            Ok(ModuleDirective::VppPort {
                iface: iface.to_string(),
                cores,
                steer,
                vlans,
                vlans_all,
                direction,
                v6_divert,
                line,
            })
        }
        "steer-keep6" => {
            let usage = "steer-keep6 takes: <tcp|udp> <port 1-65535> [dst|src|both]";
            let proto = match rest.next() {
                Some("tcp") => VppL4Proto::Tcp,
                Some("udp") => VppL4Proto::Udp,
                _ => return Err(ConfigError::parse(line, usage)),
            };
            let port: u16 = rest
                .next()
                .and_then(|t| t.parse().ok())
                .filter(|p| *p != 0)
                .ok_or_else(|| ConfigError::parse(line, usage))?;
            let side = match rest.next() {
                None => VppSteerDirection::Dst,
                Some(t) => t
                    .parse::<VppSteerDirection>()
                    .map_err(|_| ConfigError::parse(line, usage))?,
            };
            if rest.next().is_some() {
                return Err(ConfigError::parse(line, usage));
            }
            Ok(ModuleDirective::VppSteerKeep6(VppSteerKeep6 {
                proto,
                port,
                side,
            }))
        }
        "vpp-binary" => parse_single_arg(line, rest, "vpp-binary", |t| {
            Ok(ModuleDirective::VppBinary(t.to_string()))
        }),
        "expected-routes" => parse_single_arg(line, rest, "expected-routes", |t| {
            let n: u64 = t
                .parse()
                .map_err(|_| "expected-routes must be a positive integer".to_string())?;
            if n == 0 {
                return Err("expected-routes must be >= 1".to_string());
            }
            Ok(ModuleDirective::ExpectedRoutes(n))
        }),
        "loopback-address" => parse_single_arg(line, rest, "loopback-address", |t| {
            let p: Ipv4Prefix = t
                .parse()
                .map_err(|e: String| format!("loopback-address: {e}"))?;
            Ok(ModuleDirective::VppLoopbackAddress(p))
        }),
        "loopback-address6" => parse_single_arg(line, rest, "loopback-address6", |t| {
            // One address, programmed as a /128. A trailing `/128` is
            // accepted because that is how `ip -6 addr` prints a host
            // address; any other length is refused rather than truncated,
            // since a wider prefix on the loopback would install a
            // connected route VPP answers the whole prefix from.
            let (addr, len) = match t.split_once('/') {
                Some((a, l)) => (a, Some(l)),
                None => (t, None),
            };
            if let Some(l) = len {
                if l != "128" {
                    return Err(format!(
                        "takes one address (programmed as /128), not a /{l} prefix"
                    ));
                }
            }
            let a: Ipv6Addr = addr
                .parse()
                .map_err(|_| format!("`{t}` is not an IPv6 address"))?;
            if let Some(why) = non_global_unicast_v6(a) {
                return Err(format!(
                    "{a} is {why}; it sources the ICMPv6 errors VPP sends to the hosts \
                     whose packets it forwards, so it must be global unicast (2000::/3) \
                     from space you announce — anything else is dropped off-link or by the \
                     first bogon filter, which is the failure this directive exists to fix"
                ));
            }
            Ok(ModuleDirective::VppLoopbackAddress6(a))
        }),
        "local-route" => {
            // local-route <v4-cidr> port <iface> vlan <vid>
            let (cidr_tok, iface, vid) = parse_local_route_tail(
                line,
                rest,
                "local-route",
                "local-route takes: <v4-cidr> port <iface> vlan <vid>",
            )?;
            let prefix: Ipv4Prefix = cidr_tok
                .parse()
                .map_err(|e: String| ConfigError::parse(line, format!("local-route: {e}")))?;
            Ok(ModuleDirective::VppLocalRoute {
                prefix,
                iface: iface.to_string(),
                vlan: vid,
                line,
            })
        }
        "local-route6" => {
            // local-route6 <v6-cidr> port <iface> vlan <vid>
            let (cidr_tok, iface, vid) = parse_local_route_tail(
                line,
                rest,
                "local-route6",
                "local-route6 takes: <v6-cidr> port <iface> vlan <vid>",
            )?;
            let prefix: Ipv6Prefix = cidr_tok
                .parse()
                .map_err(|e: String| ConfigError::parse(line, format!("local-route6: {e}")))?;
            Ok(ModuleDirective::VppLocalRoute6 {
                prefix,
                iface: iface.to_string(),
                vlan: vid,
                line,
            })
        }
        "steer-exempt" => parse_single_arg(line, rest, "steer-exempt", |t| {
            let p: Ipv4Prefix = t
                .parse()
                .map_err(|e: String| format!("steer-exempt: {e}"))?;
            Ok(ModuleDirective::VppSteerExempt(p))
        }),
        "drift-accept6" => parse_single_arg(line, rest, "drift-accept6", |t| {
            let prefix: Ipv6Prefix = t.parse()?;
            // Written as the prefix it matches, never a host inside it:
            // the status line echoes the accept back, and one that reads
            // differently from what it matches is how an accept is later
            // misjudged as stale or as covering something it does not.
            if prefix.addr != prefix.network() {
                return Err(format!(
                    "`{t}` has host bits set; write the prefix as {}/{}",
                    prefix.network(),
                    prefix.prefix_len
                ));
            }
            if prefix.prefix_len == 0 {
                return Err(
                    "a /0 would accept every IPv6 finding and silence the tripwire; to stop \
                     watching IPv6 entirely, drop `v6-divert` from the ports instead"
                        .to_string(),
                );
            }
            Ok(ModuleDirective::VppDriftAccept6 { prefix, line })
        }),
        "unresolvable-accept6" => parse_single_arg(line, rest, "unresolvable-accept6", |t| {
            let prefix: Ipv6Prefix = t.parse()?;
            // The route's own prefix, as the ledger keys it: the match is
            // exact, so a host inside it would match nothing, and the
            // status line echoes the accept back.
            if prefix.addr != prefix.network() {
                return Err(format!(
                    "`{t}` has host bits set; write the route's prefix as {}/{}",
                    prefix.network(),
                    prefix.prefix_len
                ));
            }
            if prefix.prefix_len == 0 {
                return Err(
                    "a /0 would accept an unresolvable default route, which every diverted \
                     IPv6 packet VPP has no more specific route for follows; fix the route \
                     instead. An accept matches its prefix exactly, never what is inside it"
                        .to_string(),
                );
            }
            Ok(ModuleDirective::VppUnresolvableAccept6 { prefix, line })
        }),
        "steer-at-start" => parse_single_arg(line, rest, "steer-at-start", |t| match t {
            "on" => Ok(ModuleDirective::VppSteerAtStart(true)),
            "off" => Ok(ModuleDirective::VppSteerAtStart(false)),
            _ => Err("steer-at-start expects on|off".to_string()),
        }),
        "steer-inbound-first" => parse_single_arg(line, rest, "steer-inbound-first", |t| match t {
            "on" => Ok(ModuleDirective::VppSteerInboundFirst(true)),
            "off" => Ok(ModuleDirective::VppSteerInboundFirst(false)),
            _ => Err("steer-inbound-first expects on|off".to_string()),
        }),
        "dead-queue-avoid" => parse_single_arg(line, rest, "dead-queue-avoid", |t| match t {
            "on" => Ok(ModuleDirective::VppDeadQueueAvoid(true)),
            "off" => Ok(ModuleDirective::VppDeadQueueAvoid(false)),
            _ => Err("dead-queue-avoid expects on|off".to_string()),
        }),
        "unresolvable-ix" => parse_single_arg(line, rest, "unresolvable-ix", |t| match t {
            "withhold" => Ok(ModuleDirective::VppUnresolvableIx(true)),
            "block" => Ok(ModuleDirective::VppUnresolvableIx(false)),
            _ => Err("unresolvable-ix expects withhold|block".to_string()),
        }),
        "require-table-complete" => {
            parse_single_arg(line, rest, "require-table-complete", |t| match t {
                "on" => Ok(ModuleDirective::VppRequireTableComplete(true)),
                "off" => Ok(ModuleDirective::VppRequireTableComplete(false)),
                _ => Err("require-table-complete expects on|off".to_string()),
            })
        }
        "v6" => parse_single_arg(line, rest, "v6", |t| match t {
            "on" => Ok(ModuleDirective::VppV6(true)),
            "off" => Ok(ModuleDirective::VppV6(false)),
            _ => Err("v6 expects on|off".to_string()),
        }),
        "steer-direction" => parse_single_arg(line, rest, "steer-direction", |t| {
            let d: VppSteerDirection = t.parse()?;
            Ok(ModuleDirective::VppSteerDirection(d))
        }),
        "hugepages" => parse_single_arg(line, rest, "hugepages", |t| {
            let n: u32 = t
                .parse()
                .map_err(|_| "hugepages must be a positive integer".to_string())?;
            if n == 0 {
                return Err("hugepages must be >= 1".to_string());
            }
            Ok(ModuleDirective::VppHugepages(n))
        }),
        "steer-capacity" => parse_single_arg(line, rest, "steer-capacity", |t| {
            let n: u16 = t.parse().map_err(|_| {
                format!("steer-capacity must be an integer 1-{VPP_MAX_STEER_CAPACITY}")
            })?;
            if !(1..=VPP_MAX_STEER_CAPACITY).contains(&n) {
                return Err(format!("steer-capacity must be 1-{VPP_MAX_STEER_CAPACITY}"));
            }
            Ok(ModuleDirective::VppSteerCapacity(n))
        }),
        "driver-workaround" => parse_driver_workaround(line, rest),
        "forwarding-mode" => parse_single_arg(line, rest, "forwarding-mode", |t| {
            let mode: ForwardingMode = t.parse().map_err(|e: String| e)?;
            if t == DEPRECATED_PACKETFRAME_FIB {
                tracing::warn!(
                    "config line {line}: `forwarding-mode {DEPRECATED_PACKETFRAME_FIB}` is \
                     deprecated; write `forwarding-mode packetframe-fib`"
                );
            }
            Ok(ModuleDirective::ForwardingMode(mode))
        }),
        "route-source" => parse_route_source(line, rest),
        "integrity-authority" => parse_integrity_authority(line, rest),
        "fib-v4-max-entries" => parse_u32_directive(line, rest, "fib-v4-max-entries", |n| {
            ModuleDirective::FibSize(FibSizeDirective::FibV4MaxEntries(n))
        }),
        "fib-v6-max-entries" => parse_u32_directive(line, rest, "fib-v6-max-entries", |n| {
            ModuleDirective::FibSize(FibSizeDirective::FibV6MaxEntries(n))
        }),
        "nexthops-max-entries" => parse_u32_directive(line, rest, "nexthops-max-entries", |n| {
            ModuleDirective::FibSize(FibSizeDirective::NexthopsMaxEntries(n))
        }),
        "ecmp-groups-max-entries" => {
            parse_u32_directive(line, rest, "ecmp-groups-max-entries", |n| {
                ModuleDirective::FibSize(FibSizeDirective::EcmpGroupsMaxEntries(n))
            })
        }
        "ecmp-max-local-pref" => parse_single_arg(line, rest, "ecmp-max-local-pref", |t| {
            // Any LOCAL_PREF, 0 included: it is an unsigned 32-bit
            // attribute (RFC 4271 §5.1.5) and 0 is a legal value to cap at.
            let local_pref: u32 = t
                .parse()
                .map_err(|e| format!("bad local-pref `{t}` (0..=4294967295): {e}"))?;
            Ok(ModuleDirective::EcmpMaxLocalPref { local_pref, line })
        }),
        "ecmp-default-hash-mode" => parse_single_arg(line, rest, "ecmp-default-hash-mode", |t| {
            let mode: EcmpHashMode = t.parse().map_err(|e: String| e)?;
            Ok(ModuleDirective::EcmpDefaultHashMode(mode))
        }),
        "interface" => parse_single_arg(line, rest, "interface", |t| {
            validate_iface_name(line, "interface", t).map_err(|e| e.to_string())?;
            Ok(ModuleDirective::GuardInterface {
                iface: t.to_string(),
                line,
            })
        }),
        "arp-ns-ratelimit" => {
            parse_guard_ratelimit(line, rest, "arp-ns-ratelimit", ARP_NS_RATELIMIT_USAGE)
        }
        "bcast-mcast-ratelimit" => parse_guard_ratelimit(
            line,
            rest,
            "bcast-mcast-ratelimit",
            BCAST_MCAST_RATELIMIT_USAGE,
        ),
        "lldp" => parse_guard_action(line, rest, "lldp"),
        "foreign-src" => parse_guard_action(line, rest, "foreign-src"),
        "bridge" => parse_snoop_bridge(line, rest),
        "prefix" => parse_snoop_prefix(line, rest),
        "deny-mac" => parse_single_arg(line, rest, "deny-mac", |t| {
            let mac = parse_mac_literal(t)?;
            if mac == [0u8; 6] {
                return Err("the all-zero address is not a hardware address".to_string());
            }
            if mac[0] & 1 != 0 {
                return Err(format!(
                    "`{t}` has the group bit set (multicast/broadcast); ARP/ND senders are \
                     unicast, so this could never match"
                ));
            }
            Ok(ModuleDirective::SnoopDenyMac { mac, line })
        }),
        "peer" => parse_snoop_peer(line, rest),
        "persist-dir" => parse_single_arg(line, rest, "persist-dir", |t| {
            let path = validate_safe_path(line, "persist-dir", t).map_err(|e| e.to_string())?;
            Ok(ModuleDirective::SnoopPersistDir { path, line })
        }),
        "seed-max-age" => parse_single_arg(line, rest, "seed-max-age", |t| {
            let max_age = parse_days(t, 1, 365)?;
            Ok(ModuleDirective::SnoopSeedMaxAge { max_age, line })
        }),
        "install-rate" => parse_snoop_rate(line, rest),
        "table-max" => parse_single_arg(line, rest, "table-max", |t| {
            let max: u32 = t.parse().map_err(|e| format!("bad integer `{t}`: {e}"))?;
            if !(SNOOP_TABLE_MAX_RANGE.0..=SNOOP_TABLE_MAX_RANGE.1).contains(&max) {
                return Err(format!(
                    "table-max must be between {} and {}",
                    SNOOP_TABLE_MAX_RANGE.0, SNOOP_TABLE_MAX_RANGE.1
                ));
            }
            Ok(ModuleDirective::SnoopTableMax { max, line })
        }),
        "coverage-interval" => parse_single_arg(line, rest, "coverage-interval", |t| {
            let interval = parse_bounded_secs(line, t, "coverage-interval", 5, 3600)?;
            Ok(ModuleDirective::SnoopCoverageInterval { interval, line })
        }),
        "frr-gate" => parse_snoop_frr_gate(line, rest),
        "rs-coverage-interval" => parse_single_arg(line, rest, "rs-coverage-interval", |t| {
            let interval = parse_bounded_secs(line, t, "rs-coverage-interval", 5, 3600)?;
            Ok(ModuleDirective::SnoopRsCoverageInterval { interval, line })
        }),
        "rearm-failed" => parse_single_arg(line, rest, "rearm-failed", |t| {
            let max_age = parse_bounded_secs(
                line,
                t,
                "rearm-failed",
                NEIGH_SNOOP_REARM_MAX_AGE_RANGE.0,
                NEIGH_SNOOP_REARM_MAX_AGE_RANGE.1,
            )?;
            Ok(ModuleDirective::SnoopRearmFailed { max_age, line })
        }),
        "source-address" => parse_single_arg(line, rest, "source-address", |t| {
            let addr: IpAddr = t
                .parse()
                .map_err(|_| format!("`{t}` is not an IP address"))?;
            if addr.is_unspecified() || addr.is_multicast() {
                return Err(format!("`{t}` cannot be an exporter's address"));
            }
            Ok(ModuleDirective::FlowSourceAddress { addr, line })
        }),
        "sample-rate" => parse_single_arg(line, rest, "sample-rate", |t| {
            let rate: u32 = t.parse().map_err(|e| format!("bad integer `{t}`: {e}"))?;
            if !(FLOW_MIN_RATE..=FLOW_MAX_RATE).contains(&rate) {
                return Err(format!(
                    "must be between {FLOW_MIN_RATE} and {FLOW_MAX_RATE} (1 in N packets)"
                ));
            }
            Ok(ModuleDirective::FlowSampleRate { rate, line })
        }),
        "header-bytes" => parse_single_arg(line, rest, "header-bytes", |t| {
            let bytes: u32 = t.parse().map_err(|e| format!("bad integer `{t}`: {e}"))?;
            let (lo, hi) = FLOW_HEADER_BYTES_RANGE;
            if !(lo..=hi).contains(&bytes) {
                return Err(format!("must be between {lo} and {hi}"));
            }
            Ok(ModuleDirective::FlowHeaderBytes { bytes, line })
        }),
        "path-mtu" => parse_single_arg(line, rest, "path-mtu", |t| {
            let mtu: u32 = t.parse().map_err(|e| format!("bad integer `{t}`: {e}"))?;
            let (lo, hi) = FLOW_PATH_MTU_RANGE;
            if !(lo..=hi).contains(&mtu) {
                return Err(format!("must be between {lo} and {hi}"));
            }
            Ok(ModuleDirective::FlowPathMtu { mtu, line })
        }),
        "collector" => parse_flow_collector(line, rest),
        "flow-cache" => parse_flow_cache(line, rest),
        "kernel-sample" => parse_single_arg(line, rest, "kernel-sample", |t| {
            if t.is_empty() || t.len() > 15 || t.contains('/') {
                return Err(format!("`{t}` is not an interface name"));
            }
            Ok(ModuleDirective::FlowKernelSample {
                iface: t.to_string(),
                line,
            })
        }),
        "privacy-local-prefix" => parse_single_arg(line, rest, "privacy-local-prefix", |t| {
            let prefix = if t.contains(':') {
                let p: Ipv6Prefix = t.parse()?;
                crate::fib::IpPrefix::V6 {
                    addr: p.addr.octets(),
                    prefix_len: p.prefix_len,
                }
            } else {
                let p: Ipv4Prefix = t.parse()?;
                crate::fib::IpPrefix::V4 {
                    addr: p.addr.octets(),
                    prefix_len: p.prefix_len,
                }
            };
            Ok(ModuleDirective::FlowLocalPrefix { prefix, line })
        }),
        other => Err(ConfigError::parse(
            line,
            format!("unknown directive `{other}` in module section"),
        )),
    }
}

const COLLECTOR_USAGE: &str = "collector takes: <name> sflow|ipfix <ip>:<port> \
     [kind stats|ddos] [profile full|truncate|no-remote|as-only]";

const FLOW_CACHE_USAGE: &str = "flow-cache takes: [entries <n>] [active <s>] [inactive <s>]";

/// `flow-cache [entries <n>] [active <s>] [inactive <s>]`, at least one.
fn parse_flow_cache<'a>(
    line: usize,
    rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    let toks: Vec<&str> = rest.collect();
    let usage = |why: String| ConfigError::parse(line, format!("{why}; {FLOW_CACHE_USAGE}"));
    if toks.is_empty() || !toks.len().is_multiple_of(2) {
        return Err(usage("flow-cache takes key-value pairs".into()));
    }
    let (mut entries, mut active, mut inactive) = (None, None, None);
    for pair in toks.chunks(2) {
        let (key, value) = (pair[0], pair[1]);
        let n: u64 = value
            .parse()
            .map_err(|_| usage(format!("`{value}` is not a whole number")))?;
        let (lo, hi) = FLOW_TIMEOUT_RANGE_S;
        let secs = |what: &str| {
            if (lo..=hi).contains(&n) {
                Ok(Duration::from_secs(n))
            } else {
                Err(usage(format!("{what} must be {lo} to {hi} seconds")))
            }
        };
        let slot = match key {
            "entries" => {
                let (lo, hi) = FLOW_CACHE_ENTRIES_RANGE;
                let n = usize::try_from(n).unwrap_or(usize::MAX);
                if !(lo..=hi).contains(&n) {
                    return Err(usage(format!("entries must be {lo} to {hi}")));
                }
                entries.replace(n).is_some()
            }
            "active" => active.replace(secs("active")?).is_some(),
            "inactive" => inactive.replace(secs("inactive")?).is_some(),
            other => return Err(usage(format!("unknown key `{other}`"))),
        };
        if slot {
            return Err(usage(format!("`{key}` given twice")));
        }
    }
    let active = active.unwrap_or(FLOW_ACTIVE_TIMEOUT_DEFAULT);
    let inactive = inactive.unwrap_or(FLOW_INACTIVE_TIMEOUT_DEFAULT);
    if inactive > active {
        return Err(usage(format!(
            "inactive ({} s) cannot exceed active ({} s): a flow is exported by then anyway",
            inactive.as_secs(),
            active.as_secs()
        )));
    }
    Ok(ModuleDirective::FlowCache {
        entries: entries.unwrap_or(FLOW_CACHE_ENTRIES_DEFAULT),
        active,
        inactive,
        line,
    })
}

/// `collector <name> sflow|ipfix <ip>:<port> [kind stats|ddos]`.
fn parse_flow_collector<'a>(
    line: usize,
    rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    let toks: Vec<&str> = rest.collect();
    let usage = |why: String| ConfigError::parse(line, format!("{why}; {COLLECTOR_USAGE}"));
    let [name, format, addr, tail @ ..] = toks.as_slice() else {
        return Err(usage(
            "collector needs a name, a format and an address".into(),
        ));
    };
    let name_ok = !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !name_ok {
        return Err(usage(format!(
            "`{name}` is not a collector name (letters, digits, `-`, `_`, at most 32)"
        )));
    }
    let format = match *format {
        "sflow" => CollectorFormat::Sflow,
        "ipfix" => CollectorFormat::Ipfix,
        other => return Err(usage(format!("unknown format `{other}`"))),
    };
    let addr: std::net::SocketAddr = addr.parse().map_err(|_| {
        usage(format!(
            "`{addr}` is not an <ip>:<port> (an IPv6 address goes in brackets)"
        ))
    })?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(usage(format!("`{addr}` cannot be a collector's address")));
    }
    let (mut kind, mut profile) = (None, None);
    let mut rest = tail;
    loop {
        rest = match rest {
            [] => break,
            ["kind", value, more @ ..] if kind.is_none() => {
                kind = Some(match *value {
                    "stats" => CollectorKind::Stats,
                    "ddos" => CollectorKind::Ddos,
                    other => return Err(usage(format!("unknown kind `{other}`"))),
                });
                more
            }
            ["profile", value, more @ ..] if profile.is_none() => {
                profile = Some(match *value {
                    "full" => CollectorProfile::Full,
                    "truncate" => CollectorProfile::Truncate,
                    "no-remote" => CollectorProfile::NoRemote,
                    "as-only" => CollectorProfile::AsOnly,
                    other => return Err(usage(format!("unknown profile `{other}`"))),
                });
                more
            }
            other => return Err(usage(format!("unexpected `{}`", other.join(" ")))),
        };
    }
    Ok(ModuleDirective::FlowCollector {
        name: name.to_string(),
        format,
        addr,
        kind: kind.unwrap_or(CollectorKind::Stats),
        profile: profile.unwrap_or_default(),
        line,
    })
}

const ARP_NS_RATELIMIT_USAGE: &str =
    "arp-ns-ratelimit takes: <iface> rate <n>/<dur> [burst <m>] [monitor]";
const BCAST_MCAST_RATELIMIT_USAGE: &str =
    "bcast-mcast-ratelimit takes: <iface> rate <n>/<dur> [burst <m>] [monitor]";

/// Longest token-bucket interval the guard accepts. The BPF side
/// stores GCRA deadlines in nanoseconds; bounding the interval (and
/// burst, below) keeps `(burst - 1) * (per / rate)` far from u64
/// overflow without runtime checks in the datapath.
const GUARD_RATELIMIT_MAX_PER: Duration = Duration::from_secs(3600);
const GUARD_RATELIMIT_MAX_BURST: u32 = 65_535;

/// Shared tail parser for `local-route` and `local-route6`:
/// `<cidr> port <iface> vlan <vid>`. Returns the CIDR token unparsed,
/// since each family parses its own; the grammar and its errors are
/// otherwise the same line.
fn parse_local_route_tail<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
    directive: &'static str,
    usage: &'static str,
) -> Result<(&'a str, &'a str, u16), ConfigError> {
    let cidr_tok = rest.next().ok_or_else(|| ConfigError::parse(line, usage))?;
    if rest.next() != Some("port") {
        return Err(ConfigError::parse(line, usage));
    }
    let iface = rest.next().ok_or_else(|| ConfigError::parse(line, usage))?;
    validate_iface_name(line, directive, iface)?;
    if rest.next() != Some("vlan") {
        return Err(ConfigError::parse(line, usage));
    }
    let vid: u16 = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, usage))?
        .parse()
        .map_err(|_| ConfigError::parse(line, "vlan id must be an integer 1-4094"))?;
    if !(1..=4094).contains(&vid) {
        return Err(ConfigError::parse(line, "vlan id must be 1-4094"));
    }
    if rest.next().is_some() {
        return Err(ConfigError::parse(line, usage));
    }
    Ok((cidr_tok, iface, vid))
}

/// Shared tail parser for the two guard ratelimit directives:
/// `<iface> rate <n>/<dur> [burst <m>] [monitor]`.
fn parse_guard_ratelimit<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
    directive: &'static str,
    usage: &'static str,
) -> Result<ModuleDirective, ConfigError> {
    let iface = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, format!("{directive} requires an interface")))?;
    validate_iface_name(line, directive, iface)?;
    if rest.next() != Some("rate") {
        return Err(ConfigError::parse(line, usage));
    }
    let rate_tok = rest.next().ok_or_else(|| ConfigError::parse(line, usage))?;
    let (n_tok, dur_tok) = rate_tok.split_once('/').ok_or_else(|| {
        ConfigError::parse(
            line,
            format!("{directive}: rate must be <n>/<dur> (e.g. 3/60s), got `{rate_tok}`"),
        )
    })?;
    let rate: u32 = n_tok.parse().map_err(|_| {
        ConfigError::parse(line, format!("{directive}: rate count must be an integer"))
    })?;
    if rate == 0 {
        return Err(ConfigError::parse(
            line,
            format!("{directive}: rate count must be >= 1"),
        ));
    }
    let per = parse_duration(line, dur_tok, directive)?;
    if per.is_zero() {
        return Err(ConfigError::parse(
            line,
            format!("{directive}: rate interval must be non-zero"),
        ));
    }
    if per > GUARD_RATELIMIT_MAX_PER {
        return Err(ConfigError::parse(
            line,
            format!("{directive}: rate interval must be 3600s or less"),
        ));
    }
    // The per-token interval is per/rate; refuse sub-microsecond
    // emission intervals — they are configuration mistakes (a limiter
    // admitting >1M frames/s per target limits nothing) and they are
    // where integer ns math stops being meaningfully accurate.
    if per.as_nanos() / u128::from(rate) < 1_000 {
        return Err(ConfigError::parse(
            line,
            format!("{directive}: rate exceeds 1 frame per microsecond per target"),
        ));
    }
    let mut burst = rate;
    let mut monitor = false;
    let mut tail = rest.next();
    if tail == Some("burst") {
        let b_tok = rest.next().ok_or_else(|| ConfigError::parse(line, usage))?;
        burst = b_tok.parse().map_err(|_| {
            ConfigError::parse(line, format!("{directive}: burst must be an integer"))
        })?;
        if burst == 0 {
            return Err(ConfigError::parse(
                line,
                format!("{directive}: burst must be >= 1"),
            ));
        }
        if burst > GUARD_RATELIMIT_MAX_BURST {
            return Err(ConfigError::parse(
                line,
                format!("{directive}: burst must be {GUARD_RATELIMIT_MAX_BURST} or less"),
            ));
        }
        tail = rest.next();
    }
    if tail == Some("monitor") {
        monitor = true;
        tail = rest.next();
    }
    if tail.is_some() {
        return Err(ConfigError::parse(line, usage));
    }
    let mk = |iface: String| match directive {
        "arp-ns-ratelimit" => ModuleDirective::GuardArpNsRatelimit {
            iface,
            rate,
            per,
            burst,
            monitor,
            line,
        },
        _ => ModuleDirective::GuardBcastMcastRatelimit {
            iface,
            rate,
            per,
            burst,
            monitor,
            line,
        },
    };
    Ok(mk(iface.to_string()))
}

/// Shared parser for the two action-only guard directives:
/// `<iface> drop|monitor`. The action is mandatory — a default here
/// would make `lldp br3998` silently enforce or silently observe, and
/// either surprise is worse than one more token.
fn parse_guard_action<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
    directive: &'static str,
) -> Result<ModuleDirective, ConfigError> {
    let usage = format!("{directive} takes: <iface> drop|monitor");
    let iface = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, usage.clone()))?;
    validate_iface_name(line, directive, iface)?;
    let monitor = match rest.next() {
        Some("drop") => false,
        Some("monitor") => true,
        _ => return Err(ConfigError::parse(line, usage.clone())),
    };
    if rest.next().is_some() {
        return Err(ConfigError::parse(line, usage));
    }
    let iface = iface.to_string();
    Ok(match directive {
        "lldp" => ModuleDirective::GuardLldp {
            iface,
            monitor,
            line,
        },
        _ => ModuleDirective::GuardForeignSrc {
            iface,
            monitor,
            line,
        },
    })
}

// --- neigh-snoop grammar --------------------------------------------------

/// Inclusive bounds for `table-max`.
const SNOOP_TABLE_MAX_RANGE: (u32, u32) = (16, 1_048_576);
/// `install-rate` may not exceed this many writes per second: above it
/// the "limit" is a netlink storm, not pacing.
const SNOOP_INSTALL_RATE_MAX_PER_SEC: u128 = 1000;
const SNOOP_GATE_LIST_NAME_MAX: usize = 63;

/// `bridge <iface> [ix-mode]`.
fn parse_snoop_bridge<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "bridge takes: <iface> [ix-mode]";
    let iface = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, "bridge requires an interface"))?;
    validate_iface_name(line, "bridge", iface)?;
    let ix_mode = match rest.next() {
        None => false,
        Some("ix-mode") => true,
        Some(_) => return Err(ConfigError::parse(line, USAGE)),
    };
    if rest.next().is_some() {
        return Err(ConfigError::parse(line, USAGE));
    }
    Ok(ModuleDirective::SnoopBridge {
        iface: iface.to_string(),
        ix_mode,
        line,
    })
}

/// `prefix <iface> <cidr>`. Host bits are tolerated and cleared (the
/// `allow-prefix` convention); `/0` is refused because the allowlist
/// is the safety boundary and a `/0` learns everything.
fn parse_snoop_prefix<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "prefix takes: <iface> <cidr>";
    let iface = rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?;
    validate_iface_name(line, "prefix", iface)?;
    let cidr_tok = rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?;
    if rest.next().is_some() {
        return Err(ConfigError::parse(line, USAGE));
    }
    let cidr: ipnet::IpNet = cidr_tok
        .parse()
        .map_err(|e| ConfigError::parse(line, format!("prefix: bad CIDR `{cidr_tok}`: {e}")))?;
    if cidr.prefix_len() == 0 {
        return Err(ConfigError::parse(
            line,
            format!(
                "prefix: `{cidr_tok}` is a /0; the allowlist is the safety boundary and a /0 \
                 learns everything"
            ),
        ));
    }
    Ok(ModuleDirective::SnoopPrefix {
        iface: iface.to_string(),
        cidr: cidr.trunc(),
        line,
    })
}

/// `peer <iface> <ip> [<ip>...] [route-server]`.
fn parse_snoop_peer<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "peer takes: <iface> <ip> [<ip>...] [route-server]";
    let iface = rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?;
    validate_iface_name(line, "peer", iface)?;
    let mut addrs: Vec<IpAddr> = Vec::new();
    let mut route_server = false;
    for tok in rest {
        if tok == "route-server" {
            if route_server {
                return Err(ConfigError::parse(line, USAGE));
            }
            route_server = true;
            continue;
        }
        if route_server {
            // Addresses after the flag: almost certainly a typo.
            return Err(ConfigError::parse(line, USAGE));
        }
        let ip: IpAddr = tok
            .parse()
            .map_err(|_| ConfigError::parse(line, format!("peer: `{tok}` is not an IP address")))?;
        if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
            return Err(ConfigError::parse(
                line,
                format!("peer: `{tok}` cannot be a neighbour (unspecified, multicast or loopback)"),
            ));
        }
        if addrs.contains(&ip) {
            return Err(ConfigError::parse(
                line,
                format!("peer: `{tok}` listed twice on one line"),
            ));
        }
        addrs.push(ip);
    }
    if addrs.is_empty() {
        return Err(ConfigError::parse(line, USAGE));
    }
    Ok(ModuleDirective::SnoopPeer {
        iface: iface.to_string(),
        addrs,
        route_server,
        line,
    })
}

/// `install-rate <n>/<dur>`: the guard's rate token shape without the
/// `rate` keyword, burst or monitor.
fn parse_snoop_rate<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "install-rate takes: <n>/<dur> (e.g. 50/1s)";
    let tok = rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?;
    if rest.next().is_some() {
        return Err(ConfigError::parse(line, USAGE));
    }
    let (n_tok, dur_tok) = tok
        .split_once('/')
        .ok_or_else(|| ConfigError::parse(line, USAGE))?;
    let rate: u32 = n_tok
        .parse()
        .map_err(|_| ConfigError::parse(line, "install-rate: count must be an integer"))?;
    if rate == 0 {
        return Err(ConfigError::parse(line, "install-rate: count must be >= 1"));
    }
    let per = parse_duration(line, dur_tok, "install-rate")?;
    if per.is_zero() {
        return Err(ConfigError::parse(
            line,
            "install-rate: interval must be non-zero",
        ));
    }
    if per > Duration::from_secs(3600) {
        return Err(ConfigError::parse(
            line,
            "install-rate: interval must be 3600s or less",
        ));
    }
    // n / per ≤ 1000/s  ⇔  n * 1s ≤ 1000 * per
    if u128::from(rate) * 1_000_000_000 > SNOOP_INSTALL_RATE_MAX_PER_SEC * per.as_nanos() {
        return Err(ConfigError::parse(
            line,
            format!(
                "install-rate: more than {SNOOP_INSTALL_RATE_MAX_PER_SEC} neighbour writes per \
                 second is a netlink storm, not a rate limit"
            ),
        ));
    }
    Ok(ModuleDirective::SnoopInstallRate { rate, per, line })
}

/// `frr-gate v4 <list> v6 <list> [interval <N>s] [remove-after <N>s]`.
fn parse_snoop_frr_gate<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "frr-gate takes: v4 <list> v6 <list> [interval <N>s] [remove-after <N>s]";
    let list_name = |tok: &str| -> Result<String, ConfigError> {
        let ok = !tok.is_empty()
            && tok.len() <= SNOOP_GATE_LIST_NAME_MAX
            && tok
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        if !ok {
            return Err(ConfigError::parse(
                line,
                format!(
                    "frr-gate: `{tok}` is not a prefix-list name (letters, digits, `_`, `-`; \
                     at most {SNOOP_GATE_LIST_NAME_MAX} characters)"
                ),
            ));
        }
        Ok(tok.to_string())
    };
    expect_token(&mut rest, line, "v4")?;
    let v4_list = list_name(rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?)?;
    expect_token(&mut rest, line, "v6")?;
    let v6_list = list_name(rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?)?;
    if v4_list == v6_list {
        return Err(ConfigError::parse(
            line,
            "frr-gate: the v4 and v6 lists must have different names",
        ));
    }
    let mut interval = NEIGH_SNOOP_DEFAULT_GATE_INTERVAL;
    let mut remove_after = NEIGH_SNOOP_DEFAULT_GATE_REMOVE_AFTER;
    let mut seen_interval = false;
    let mut seen_remove = false;
    while let Some(tok) = rest.next() {
        let val = rest.next().ok_or_else(|| ConfigError::parse(line, USAGE))?;
        match tok {
            "interval" if !seen_interval => {
                interval = parse_bounded_secs(line, val, "frr-gate interval", 5, 600)
                    .map_err(|e| ConfigError::parse(line, e))?;
                seen_interval = true;
            }
            "remove-after" if !seen_remove => {
                remove_after = parse_bounded_secs(line, val, "frr-gate remove-after", 0, 3600)
                    .map_err(|e| ConfigError::parse(line, e))?;
                seen_remove = true;
            }
            _ => return Err(ConfigError::parse(line, USAGE)),
        }
    }
    Ok(ModuleDirective::SnoopFrrGate {
        v4_list,
        v6_list,
        interval,
        remove_after,
        line,
    })
}

/// `Nd` day literal, inclusive bounds. Deliberately separate from
/// [`parse_duration`]: teaching that one about days would make every
/// existing caller (attach-settle-time, guard rates) silently accept
/// day-scale values none of them should.
fn parse_days(tok: &str, min_days: u64, max_days: u64) -> Result<Duration, String> {
    let Some(n) = tok.strip_suffix('d') else {
        return Err(format!("`{tok}` must be a whole number of days, e.g. 14d"));
    };
    let days: u64 = n
        .parse()
        .map_err(|e| format!("bad day count `{tok}`: {e}"))?;
    if !(min_days..=max_days).contains(&days) {
        return Err(format!("must be between {min_days}d and {max_days}d"));
    }
    Ok(Duration::from_secs(days * 86_400))
}

/// A `Ns`/`Nms` duration with inclusive second bounds; error as a
/// `String` so it composes inside [`parse_single_arg`] closures.
fn parse_bounded_secs(
    line: usize,
    tok: &str,
    context: &str,
    min_secs: u64,
    max_secs: u64,
) -> Result<Duration, String> {
    let d = parse_duration(line, tok, context).map_err(|e| e.to_string())?;
    if d < Duration::from_secs(min_secs) || d > Duration::from_secs(max_secs) {
        return Err(format!(
            "{context} must be between {min_secs}s and {max_secs}s"
        ));
    }
    Ok(d)
}

/// Helper: one argument → one `ModuleDirective`. Centralizes the
/// "exactly one token, errors if missing or if trailing tokens" check.
fn parse_single_arg<'a, F>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
    directive: &'static str,
    f: F,
) -> Result<ModuleDirective, ConfigError>
where
    F: FnOnce(&'a str) -> Result<ModuleDirective, String>,
{
    let tok = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, format!("{directive} requires a value")))?;
    if rest.next().is_some() {
        return Err(ConfigError::parse(
            line,
            format!("{directive} takes exactly one argument"),
        ));
    }
    f(tok).map_err(|e| ConfigError::parse(line, format!("{directive}: {e}")))
}

/// Upper bound on `coalesce` `*-usecs`. A 10 ms interrupt timer is
/// already a latency fault on a forwarding path (the measured win is
/// at 50 µs); past it is read as a typo, not a tuning.
pub const COALESCE_MAX_USECS: u32 = 10_000;
/// Upper bound on `coalesce` `*-frames`: the largest descriptor ring
/// the generic-mode runbook sizes (`ethtool -G ... 32768`). A count
/// threshold past the ring can never be reached.
pub const COALESCE_MAX_FRAMES: u32 = 32_768;

/// `coalesce <key> <n> [<key> <n>...]`: keyword/value pairs in any
/// order, each key at most once, at least one pair.
/// `route-ledger on|off [max-age <seconds>]`.
///
/// `max-age` with `off` is refused rather than ignored: it reads as a
/// setting that does something, and an operator who wrote it meant the
/// ledger to be on.
fn parse_route_ledger<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "form: `route-ledger on|off [max-age <seconds>]`";
    let toggle = rest.next().ok_or_else(|| {
        ConfigError::parse(line, format!("route-ledger requires on|off ({USAGE})"))
    })?;
    let enabled = match toggle {
        "on" => true,
        "off" => false,
        other => {
            return Err(ConfigError::parse(
                line,
                format!("route-ledger expects on|off, got `{other}` ({USAGE})"),
            ))
        }
    };
    let mut spec = RouteLedgerSpec {
        enabled,
        ..RouteLedgerSpec::default()
    };
    let mut max_age_seen = false;
    while let Some(key) = rest.next() {
        if key != "max-age" {
            return Err(ConfigError::parse(
                line,
                format!("route-ledger: unknown parameter `{key}` ({USAGE})"),
            ));
        }
        if max_age_seen {
            return Err(ConfigError::parse(
                line,
                "route-ledger: `max-age` given twice",
            ));
        }
        max_age_seen = true;
        if !enabled {
            return Err(ConfigError::parse(
                line,
                "route-ledger off takes no `max-age`: with the ledger off nothing is \
                 written or read, so the bound would do nothing",
            ));
        }
        let tok = rest.next().ok_or_else(|| {
            ConfigError::parse(line, "route-ledger: `max-age` requires a number of seconds")
        })?;
        let secs: u64 = tok.parse().map_err(|_| {
            ConfigError::parse(
                line,
                format!("route-ledger: `max-age` expects whole seconds, got `{tok}`"),
            )
        })?;
        if !ROUTE_LEDGER_MAX_AGE_SECS.contains(&secs) {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-ledger: `max-age {secs}` out of range [{}, {}] seconds",
                    ROUTE_LEDGER_MAX_AGE_SECS.start(),
                    ROUTE_LEDGER_MAX_AGE_SECS.end()
                ),
            ));
        }
        spec.max_age_secs = secs;
    }
    Ok(ModuleDirective::RouteLedger { spec, line })
}

/// `route-ledger-replica push <addr>:<port> key <path> [every <seconds>]`
/// or `route-ledger-replica listen <addr>:<port> from <ip> key <path> dir
/// <path>`. Keywords in any order after the address, each once.
fn parse_route_ledger_replica<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "form: `route-ledger-replica push <addr>:<port> key <path> [every \
                         <seconds>]` or `route-ledger-replica listen <addr>:<port> from <ip> key \
                         <path> dir <path>`";
    let err =
        |msg: String| ConfigError::parse(line, format!("route-ledger-replica: {msg} ({USAGE})"));
    let role = rest
        .next()
        .ok_or_else(|| err("requires push or listen".into()))?;
    let push = match role {
        "push" => true,
        "listen" => false,
        other => return Err(err(format!("expects push or listen, got `{other}`"))),
    };
    let addr_tok = rest
        .next()
        .ok_or_else(|| err(format!("`{role}` requires <addr>:<port>")))?;
    let addr: std::net::SocketAddr = addr_tok.parse().map_err(|_| {
        err(format!(
            "`{addr_tok}` is not <addr>:<port> (an IPv6 address goes in brackets: \
             `[2001:db8::1]:7179`)"
        ))
    })?;
    if addr.port() == 0 {
        return Err(err("port 0 is not a port".into()));
    }
    if addr.ip().is_unspecified() {
        return Err(err(format!(
            "`{addr_tok}`: give the HA link's own address, not the wildcard"
        )));
    }
    let abs = |key: &str, tok: &str| -> Result<PathBuf, ConfigError> {
        let p = PathBuf::from(tok);
        if !p.is_absolute() || p.components().any(|c| c == std::path::Component::ParentDir) {
            return Err(err(format!(
                "`{key}` needs an absolute path without `..`, got `{tok}`"
            )));
        }
        Ok(p)
    };
    let (mut key, mut every, mut from, mut dir) = (None, None, None, None);
    while let Some(k) = rest.next() {
        let v = rest
            .next()
            .ok_or_else(|| err(format!("`{k}` requires a value")))?;
        let dup = |seen: bool| {
            if seen {
                Err(err(format!("`{k}` given twice")))
            } else {
                Ok(())
            }
        };
        match (k, push) {
            ("key", _) => {
                dup(key.is_some())?;
                key = Some(abs(k, v)?);
            }
            ("every", true) => {
                dup(every.is_some())?;
                let secs: u64 = v
                    .parse()
                    .map_err(|_| err(format!("`every` expects whole seconds, got `{v}`")))?;
                if !ROUTE_LEDGER_REPLICA_EVERY_SECS.contains(&secs) {
                    return Err(err(format!(
                        "`every {secs}` out of range [{}, {}] seconds",
                        ROUTE_LEDGER_REPLICA_EVERY_SECS.start(),
                        ROUTE_LEDGER_REPLICA_EVERY_SECS.end()
                    )));
                }
                every = Some(secs);
            }
            ("from", false) => {
                dup(from.is_some())?;
                let ip: IpAddr = v
                    .parse()
                    .map_err(|_| err(format!("`from` expects an IP address, got `{v}`")))?;
                from = Some(ip);
            }
            ("dir", false) => {
                dup(dir.is_some())?;
                dir = Some(abs(k, v)?);
            }
            (other, _) => {
                return Err(err(format!("`{role}` takes no parameter `{other}`")));
            }
        }
    }
    let key = key.ok_or_else(|| err(format!("`{role}` requires `key <path>`")))?;
    let spec = if push {
        RouteLedgerReplicaSpec::Push {
            to: addr,
            key,
            every_secs: every.unwrap_or(ROUTE_LEDGER_REPLICA_DEFAULT_EVERY_SECS),
        }
    } else {
        RouteLedgerReplicaSpec::Listen {
            on: addr,
            from: from.ok_or_else(|| {
                err("`listen` requires `from <ip>`: only the other box may push".into())
            })?,
            key,
            dir: dir.ok_or_else(|| err("`listen` requires `dir <path>`".into()))?,
        }
    };
    Ok(ModuleDirective::RouteLedgerReplica { spec, line })
}

fn parse_coalesce<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    use crate::ethtool::{CoalesceField, CoalesceSpec};
    const USAGE: &str =
        "form: `coalesce [rx-usecs <n>] [rx-frames <n>] [tx-usecs <n>] [tx-frames <n>]`";
    let mut spec = CoalesceSpec::default();
    while let Some(key) = rest.next() {
        let field = CoalesceField::from_keyword(key).ok_or_else(|| {
            ConfigError::parse(
                line,
                format!("coalesce: unknown parameter `{key}` ({USAGE})"),
            )
        })?;
        if spec.get(field).is_some() {
            return Err(ConfigError::parse(
                line,
                format!("coalesce: `{key}` given twice"),
            ));
        }
        let tok = rest.next().ok_or_else(|| {
            ConfigError::parse(line, format!("coalesce: `{key}` requires a value"))
        })?;
        // A u32 parse refuses negatives and fractions outright.
        let v: u32 = tok.parse().map_err(|_| {
            ConfigError::parse(
                line,
                format!("coalesce: `{key}` expects a non-negative integer, got `{tok}`"),
            )
        })?;
        let max = match field {
            CoalesceField::RxUsecs | CoalesceField::TxUsecs => COALESCE_MAX_USECS,
            CoalesceField::RxFrames | CoalesceField::TxFrames => COALESCE_MAX_FRAMES,
        };
        if v > max {
            return Err(ConfigError::parse(
                line,
                format!("coalesce: `{key} {v}` out of range [0, {max}]"),
            ));
        }
        spec.set(field, Some(v));
    }
    if spec.is_empty() {
        return Err(ConfigError::parse(
            line,
            format!("coalesce requires at least one parameter ({USAGE})"),
        ));
    }
    Ok(ModuleDirective::Coalesce { spec, line })
}

/// Helper: single-u32 argument variants (`fib-*-max-entries`).
fn parse_u32_directive<'a, F>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
    directive: &'static str,
    wrap: F,
) -> Result<ModuleDirective, ConfigError>
where
    F: FnOnce(u32) -> ModuleDirective,
{
    let tok = rest.next().ok_or_else(|| {
        ConfigError::parse(line, format!("{directive} requires a positive integer"))
    })?;
    if rest.next().is_some() {
        return Err(ConfigError::parse(
            line,
            format!("{directive} takes exactly one argument"),
        ));
    }
    let n: u32 = tok
        .parse()
        .map_err(|e| ConfigError::parse(line, format!("{directive}: bad integer `{tok}`: {e}")))?;
    if n == 0 {
        return Err(ConfigError::parse(
            line,
            format!("{directive}: must be >= 1, got 0"),
        ));
    }
    Ok(wrap(n))
}

/// Parse `integrity-authority <birdc [path] | frr <opts> | none>`.
///
/// - `birdc` with no path uses the default; `birdc /some/birdc`
///   overrides it.
/// - `frr upstream <ip> [upstream <ip>...] [families v4|v6|v4,v6]
///   [vtysh <path>]`. At least one upstream is mandatory — see
///   [`IntegrityAuthoritySpec::Frr`] for why a count with no readiness
///   evidence is not an authority.
/// - `none` declares that no local authority attests this mirror.
///
/// See [`IntegrityAuthoritySpec`] for why this is a stated fact rather
/// than something inferred from the route source.
fn parse_integrity_authority<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    const USAGE: &str = "`birdc [path]`, `frr upstream <ip> [upstream <ip>...] \
                         [families v4|v6|v4,v6] [vtysh <path>]`, or `none`";
    let kind = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, format!("integrity-authority requires {USAGE}")))?;
    let spec = match kind {
        "birdc" => {
            let path = match rest.next() {
                Some(raw) => Some(validate_safe_path(line, "integrity-authority birdc", raw)?),
                None => None,
            };
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "integrity-authority takes at most `birdc <path>` — extra arguments are \
                     not allowed",
                ));
            }
            IntegrityAuthoritySpec::Birdc { path }
        }
        "frr" => parse_integrity_authority_frr(line, rest)?,
        "none" => {
            if rest.next().is_some() {
                return Err(ConfigError::parse(
                    line,
                    "integrity-authority none takes no arguments",
                ));
            }
            IntegrityAuthoritySpec::None
        }
        other => {
            return Err(ConfigError::parse(
                line,
                format!("integrity-authority expects {USAGE}, got `{other}`"),
            ))
        }
    };
    Ok(ModuleDirective::IntegrityAuthority(spec))
}

/// The tail of `integrity-authority frr ...`.
fn parse_integrity_authority_frr<'a>(
    line: usize,
    rest: impl Iterator<Item = &'a str>,
) -> Result<IntegrityAuthoritySpec, ConfigError> {
    let mut vtysh = None;
    let mut interval_secs: Option<u64> = None;
    let mut upstreams: Vec<AuthorityUpstream> = Vec::new();
    let mut rest = rest.peekable();

    while let Some(tok) = rest.next() {
        match tok {
            "upstream" => {
                let raw = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "integrity-authority frr: `upstream` needs an IP")
                })?;
                let addr: IpAddr = raw.parse().map_err(|_| {
                    ConfigError::parse(
                        line,
                        format!("integrity-authority frr: `{raw}` is not an IP address"),
                    )
                })?;
                if upstreams.iter().any(|u| u.addr == addr) {
                    return Err(ConfigError::parse(
                        line,
                        format!("integrity-authority frr: upstream {addr} listed twice"),
                    ));
                }
                upstreams.push(AuthorityUpstream {
                    addr,
                    families: Vec::new(),
                });
            }
            // Binds to the upstream it follows. Positional rather than
            // free-floating because a global list cannot describe a
            // deployment whose families arrive over separate sessions,
            // and a list that sometimes means "this peer" and sometimes
            // "all peers" is worse than either.
            "families" => {
                let Some(current) = upstreams.last_mut() else {
                    return Err(ConfigError::parse(
                        line,
                        "integrity-authority frr: `families` must follow the `upstream` it \
                         describes — families are per-session, because IPv4 and IPv6 can \
                         arrive over different ones",
                    ));
                };
                if !current.families.is_empty() {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "integrity-authority frr: `families` given twice for upstream {}",
                            current.addr
                        ),
                    ));
                }
                let raw = rest.next().ok_or_else(|| {
                    ConfigError::parse(
                        line,
                        "integrity-authority frr: `families` needs v4, v6, or v4,v6",
                    )
                })?;
                for part in raw.split(',') {
                    let f = match part {
                        "v4" => AuthorityFamily::V4,
                        "v6" => AuthorityFamily::V6,
                        other => {
                            return Err(ConfigError::parse(
                                line,
                                format!(
                                    "integrity-authority frr: unknown family `{other}` \
                                     (expected v4 or v6)"
                                ),
                            ))
                        }
                    };
                    if current.families.contains(&f) {
                        return Err(ConfigError::parse(
                            line,
                            format!("integrity-authority frr: family `{part}` listed twice"),
                        ));
                    }
                    current.families.push(f);
                }
                if current.families.is_empty() {
                    return Err(ConfigError::parse(
                        line,
                        "integrity-authority frr: `families` must name at least one family",
                    ));
                }
            }
            "interval" => {
                if interval_secs.is_some() {
                    return Err(ConfigError::parse(
                        line,
                        "integrity-authority frr: `interval` given twice",
                    ));
                }
                let raw = rest.next().ok_or_else(|| {
                    ConfigError::parse(
                        line,
                        "integrity-authority frr: `interval` needs a number of seconds",
                    )
                })?;
                let secs: u64 = raw.parse().map_err(|_| {
                    ConfigError::parse(
                        line,
                        format!(
                            "integrity-authority frr: interval `{raw}` is not a whole number \
                             of seconds"
                        ),
                    )
                })?;
                if !FRR_INTERVAL_SECS.contains(&secs) {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "integrity-authority frr: interval {secs}s is outside {}..={}s. \
                             Below the floor a check cannot finish before the next is due; \
                             above the ceiling a report ages past the steering gate's {}s \
                             staleness limit before its successor lands, and the gate would \
                             refuse between checks on a healthy box",
                            FRR_INTERVAL_SECS.start(),
                            FRR_INTERVAL_SECS.end(),
                            crate::fib::STEER_MAX_REPORT_AGE.as_secs()
                        ),
                    ));
                }
                interval_secs = Some(secs);
            }
            "vtysh" => {
                if vtysh.is_some() {
                    return Err(ConfigError::parse(
                        line,
                        "integrity-authority frr: `vtysh` given twice",
                    ));
                }
                let raw = rest.next().ok_or_else(|| {
                    ConfigError::parse(line, "integrity-authority frr: `vtysh` needs a path")
                })?;
                vtysh = Some(validate_safe_path(
                    line,
                    "integrity-authority frr vtysh",
                    raw,
                )?);
            }
            other => {
                return Err(ConfigError::parse(
                    line,
                    format!(
                        "integrity-authority frr: unexpected `{other}` (expected `upstream`, \
                         `families`, `interval`, or `vtysh`)"
                    ),
                ))
            }
        }
    }

    // No upstream means no readiness evidence, and a bare count cannot
    // tell a converged table from one still filling — the two grow
    // together and agree the whole way. Refusing here rather than
    // silently degrading to count-only keeps the variant's guarantee
    // the one its docs claim.
    if upstreams.is_empty() {
        return Err(ConfigError::parse(
            line,
            "integrity-authority frr needs at least one `upstream <ip> families <list>`: the \
             peers whose End-of-RIB proves FRR's own table is loaded. Without one, a prefix \
             count cannot tell a converged table from one still filling from upstream — both \
             sides grow together and the counts agree the whole way. Do NOT list \
             packetframe's own session here; that is the thing being attested",
        ));
    }
    // No default, deliberately. See `AuthorityUpstream`: a wrong guess
    // here is a box that can never attest, discovered during a rollout
    // window rather than at load.
    if let Some(u) = upstreams.iter().find(|u| u.families.is_empty()) {
        return Err(ConfigError::parse(
            line,
            format!(
                "integrity-authority frr: upstream {} needs `families v4`, `families v6` or \
                 `families v4,v6`. There is no default: declaring a family this session does \
                 not carry makes the authority refuse forever (FRR reports no statistics for \
                 it and its End-of-RIB never arrives), and omitting one it does carry would \
                 attest a mirror nobody checked",
                u.addr
            ),
        ));
    }

    Ok(IntegrityAuthoritySpec::Frr {
        vtysh,
        upstreams,
        interval_secs,
    })
}

/// `peer-user <name|uid>`: once per route source, and a value that can
/// name an account (a uid, or a name of the characters account names
/// use). Whether the account exists is the listener's question at
/// start, on the router; config is parsed elsewhere too.
fn parse_peer_user(
    line: usize,
    kind: &str,
    value: &str,
    slot: &mut Option<String>,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::parse(
            line,
            format!("route-source {kind}: duplicate `peer-user`"),
        ));
    }
    // All digits is a uid, and must be one; anything else is a name,
    // of the characters useradd(8) accepts, a trailing `$` included.
    let valid = if value.bytes().all(|b| b.is_ascii_digit()) {
        !value.is_empty() && value.parse::<u32>().is_ok()
    } else {
        let body = value.strip_suffix('$').unwrap_or(value);
        value.len() <= 32
            && body
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            && body
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    };
    if !valid {
        return Err(ConfigError::parse(
            line,
            format!(
                "route-source {kind}: bad peer-user `{value}` (an account name or a numeric uid)"
            ),
        ));
    }
    *slot = Some(value.to_string());
    Ok(())
}

/// Parse `route-source <kind> <args...>`. Two kinds supported:
/// - `bmp <addr>:<port> [require-loc-rib] [allow-remote peer-from <cidr> ...]
///        [peer-user <name|uid>]`
/// - `bgp <addr>:<port> local-as <asn> peer-as <asn> [router-id <ipv4>]
///        [allow-remote peer-from <cidr> ... [peer-ip <ip>]] [peer-user <name|uid>]`
///
/// Unknown kinds become parse errors with an explicit message.
///
/// **Listener authorization.** Non-loopback listen addresses require
/// the explicit `allow-remote` opt-in plus at least one `peer-from
/// <cidr>` entry. Loopback listens with no extra keywords keep the
/// pre-existing config compatible. See [`RouteSourceSpec`].
fn parse_route_source<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    let kind = rest.next().ok_or_else(|| {
        ConfigError::parse(
            line,
            "route-source requires a kind + args (e.g. `bgp 127.0.0.1:1179 local-as 65551 peer-as 65551`)",
        )
    })?;
    match kind {
        "bmp" => {
            let endpoint = rest.next().ok_or_else(|| {
                ConfigError::parse(line, "route-source bmp requires <addr>:<port>")
            })?;
            let (addr, port) = parse_endpoint(line, endpoint, "bmp")?;
            let mut require_loc_rib = false;
            let mut allow_remote = false;
            let mut peer_from: Vec<ipnet::IpNet> = Vec::new();
            let mut peer_user: Option<String> = None;
            // Peek-driven loop: `require-loc-rib` / `allow-remote`
            // are no-value flags; `peer-from` and `peer-user` consume
            // one trailing argument.
            while let Some(tok) = rest.next() {
                match tok {
                    "require-loc-rib" => require_loc_rib = true,
                    "allow-remote" => allow_remote = true,
                    "peer-user" => {
                        let value = rest.next().ok_or_else(|| {
                            ConfigError::parse(
                                line,
                                "route-source bmp: `peer-user` requires a <name|uid> argument",
                            )
                        })?;
                        parse_peer_user(line, "bmp", value, &mut peer_user)?;
                    }
                    "peer-from" => {
                        let cidr_str = rest.next().ok_or_else(|| {
                            ConfigError::parse(
                                line,
                                "route-source bmp: `peer-from` requires a <cidr> argument",
                            )
                        })?;
                        let cidr = cidr_str.parse::<ipnet::IpNet>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bmp: bad peer-from `{cidr_str}`: {e}"),
                            )
                        })?;
                        peer_from.push(cidr);
                    }
                    other => {
                        return Err(ConfigError::parse(
                            line,
                            format!(
                                "route-source bmp: unknown tail flag `{other}` (known: require-loc-rib, allow-remote, peer-from <cidr>, peer-user <name|uid>)"
                            ),
                        ));
                    }
                }
            }
            validate_listener_auth(line, "bmp", &addr, allow_remote, !peer_from.is_empty(), false)?;
            Ok(ModuleDirective::RouteSource(RouteSourceSpec::Bmp {
                addr,
                port,
                require_loc_rib,
                allow_remote,
                peer_from,
                peer_user,
            }))
        }
        "bgp" => {
            let endpoint = rest.next().ok_or_else(|| {
                ConfigError::parse(
                    line,
                    "route-source bgp requires <addr>:<port> local-as <asn> peer-as <asn>",
                )
            })?;
            let (addr, port) = parse_endpoint(line, endpoint, "bgp")?;
            let mut local_as: Option<u32> = None;
            let mut peer_as: Option<u32> = None;
            let mut router_id: Option<std::net::Ipv4Addr> = None;
            let mut allow_remote = false;
            let mut peer_from: Vec<ipnet::IpNet> = Vec::new();
            let mut peer_ip: Option<std::net::IpAddr> = None;
            let mut anyip = false;
            let mut peer_user: Option<String> = None;
            while let Some(key) = rest.next() {
                // `allow-remote` is a no-value flag; everything
                // else takes one argument.
                if key == "allow-remote" {
                    allow_remote = true;
                    continue;
                }
                if key == "anyip" {
                    anyip = true;
                    continue;
                }
                let value = rest.next().ok_or_else(|| {
                    ConfigError::parse(
                        line,
                        format!("route-source bgp: `{key}` requires a value"),
                    )
                })?;
                match key {
                    "local-as" => {
                        local_as = Some(value.parse::<u32>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bgp: bad local-as `{value}`: {e}"),
                            )
                        })?);
                    }
                    "peer-as" => {
                        peer_as = Some(value.parse::<u32>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bgp: bad peer-as `{value}`: {e}"),
                            )
                        })?);
                    }
                    "router-id" => {
                        router_id = Some(value.parse::<std::net::Ipv4Addr>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bgp: bad router-id `{value}`: {e}"),
                            )
                        })?);
                    }
                    "peer-from" => {
                        let cidr = value.parse::<ipnet::IpNet>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bgp: bad peer-from `{value}`: {e}"),
                            )
                        })?;
                        peer_from.push(cidr);
                    }
                    "peer-ip" => {
                        let ip = value.parse::<std::net::IpAddr>().map_err(|e| {
                            ConfigError::parse(
                                line,
                                format!("route-source bgp: bad peer-ip `{value}`: {e}"),
                            )
                        })?;
                        peer_ip = Some(ip);
                    }
                    "peer-user" => parse_peer_user(line, "bgp", value, &mut peer_user)?,
                    other => {
                        return Err(ConfigError::parse(
                            line,
                            format!(
                                "route-source bgp: unknown key `{other}` (known: local-as, peer-as, router-id, allow-remote, peer-from, peer-ip, anyip, peer-user)"
                            ),
                        ));
                    }
                }
            }
            let local_as = local_as.ok_or_else(|| {
                ConfigError::parse(line, "route-source bgp: missing required `local-as <asn>`")
            })?;
            let peer_as = peer_as.ok_or_else(|| {
                ConfigError::parse(line, "route-source bgp: missing required `peer-as <asn>`")
            })?;
            validate_listener_auth(
                line,
                "bgp",
                &addr,
                allow_remote,
                !peer_from.is_empty(),
                peer_ip.is_some(),
            )?;
            // `anyip` describes a non-loopback phantom address, so it
            // inherits allow-remote's obligations (a peer-from ACL on
            // a routable listen). Checked after validate_listener_auth
            // so the operator fixes auth-shape errors first and this
            // one second, not interleaved.
            if anyip && !allow_remote {
                return Err(ConfigError::parse(
                    line,
                    "route-source bgp: `anyip` requires `allow-remote peer-from <cidr>` — \
                     the phantom listen address is non-loopback by definition",
                ));
            }
            if anyip {
                let parsed = addr
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .map_err(|e| {
                        ConfigError::parse(
                            line,
                            format!("route-source bgp: bad listen address `{addr}`: {e}"),
                        )
                    })?;
                let std::net::IpAddr::V4(v4) = parsed else {
                    return Err(ConfigError::parse(
                        line,
                        "route-source bgp: `anyip` supports IPv4 listen addresses only",
                    ));
                };
                // A phantom must be a concrete unicast host: the
                // wildcard would install a meaningless `local
                // 0.0.0.0/32` while binding every interface, and
                // multicast/broadcast can never act as an FRR
                // neighbor — the listener would retry forever.
                if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                    return Err(ConfigError::parse(
                        line,
                        format!(
                            "route-source bgp: `anyip` requires a concrete unicast listen \
                             address, got `{v4}` (unspecified/multicast/broadcast cannot \
                             be a phantom neighbor)"
                        ),
                    ));
                }
            }
            Ok(ModuleDirective::RouteSource(RouteSourceSpec::Bgp {
                addr,
                port,
                local_as,
                peer_as,
                router_id,
                allow_remote,
                peer_from,
                peer_ip,
                anyip,
                peer_user,
            }))
        }
        other => Err(ConfigError::parse(
            line,
            format!(
                "route-source `{other}` unknown (supported: `bmp <addr>:<port>`, `bgp <addr>:<port> local-as <asn> peer-as <asn> [router-id <ipv4>]`)"
            ),
        )),
    }
}

/// Cross-check that the listen address and the authorization opt-in
/// agree. The rules, same shape for both kinds:
///
/// - Loopback address (127.0.0.0/8, ::1): default-allow with no
///   extra keywords. `allow-remote`, `peer-from`, and `peer-ip` are
///   parse errors because there's no source IP other than 127.x /
///   ::1 to gate on.
/// - Non-loopback address: requires `allow-remote` AND at least one
///   `peer-from <cidr>`. Without those, the listener would accept
///   any TCP connection that reaches the port and inject routes
///   which the audit (May 2026) flagged as the highest-severity
///   finding.
///
/// `addr` is the literal string from the config so the diagnostic
/// can interpolate exactly what the operator typed. Parsing it as
/// an `IpAddr` here is on the hot path of config-load (one call
/// per route-source directive), so the small cost is fine.
fn validate_listener_auth(
    line: usize,
    kind_label: &str,
    addr: &str,
    allow_remote: bool,
    has_peer_from: bool,
    has_peer_ip: bool,
) -> Result<(), ConfigError> {
    // Strip the brackets bird/operators sometimes use around
    // IPv6 endpoints (`[::1]`); `parse_endpoint` returns the raw
    // segment between the brackets unchanged, but a literal `::1`
    // is what reaches us here.
    let parsed = addr
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::IpAddr>()
        .map_err(|e| {
            ConfigError::parse(
                line,
                format!("route-source {kind_label}: bad listen address `{addr}`: {e}"),
            )
        })?;
    if parsed.is_loopback() {
        if allow_remote {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: `allow-remote` is only valid with a non-loopback listen address (got loopback `{addr}`)"
                ),
            ));
        }
        if has_peer_from {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: `peer-from` is only valid with `allow-remote` on a non-loopback listen (got loopback `{addr}`)"
                ),
            ));
        }
        if has_peer_ip {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: `peer-ip` is only valid with `allow-remote` on a non-loopback listen (got loopback `{addr}`)"
                ),
            ));
        }
    } else {
        if !allow_remote {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: listen address `{addr}` is not loopback; \
                     add `allow-remote peer-from <cidr>` to bind a routable address. \
                     Without that opt-in the listener has no authentication and would \
                     accept route injections from any reachable host."
                ),
            ));
        }
        if !has_peer_from {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: `allow-remote` requires at least one `peer-from <cidr>` to bound which source IPs may complete the handshake"
                ),
            ));
        }
    }
    Ok(())
}

/// Common `<addr>:<port>` parser, used by both `bmp` and `bgp`
/// kinds. `kind_label` is interpolated into error messages.
fn parse_endpoint(
    line: usize,
    endpoint: &str,
    kind_label: &str,
) -> Result<(String, u16), ConfigError> {
    let (addr, port_str) = endpoint.rsplit_once(':').ok_or_else(|| {
        ConfigError::parse(
            line,
            format!("route-source {kind_label}: expected <addr>:<port>, got `{endpoint}`"),
        )
    })?;
    if addr.is_empty() {
        return Err(ConfigError::parse(
            line,
            format!("route-source {kind_label}: addr is empty"),
        ));
    }
    let port: u16 = port_str.parse().map_err(|e| {
        ConfigError::parse(
            line,
            format!("route-source {kind_label}: bad port `{port_str}`: {e}"),
        )
    })?;
    // Brackets are IPv6 endpoint syntax. A bracketed IPv4 —
    // `[192.0.2.202]:1179` — passed every validation (they all strip
    // brackets) but reached consumers with the brackets stored:
    // SocketAddr parsing silently dropped the feed, and the anyip
    // preflight panicked on an addr its own validator had accepted
    // (review finding, PR #196). Reject the shape by name instead.
    if let Some(inner) = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv4Addr>().is_ok() {
            return Err(ConfigError::parse(
                line,
                format!(
                    "route-source {kind_label}: `{addr}` is a bracketed IPv4 address; \
                     brackets are IPv6 syntax — write `{inner}:{port}`"
                ),
            ));
        }
    }
    Ok((addr.to_string(), port))
}

fn parse_driver_workaround<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    let name = rest.next().ok_or_else(|| {
        ConfigError::parse(
            line,
            "driver-workaround requires a name + value (e.g. `rvu-nicpf-head-shift auto`)",
        )
    })?;
    let value_tok = rest.next().ok_or_else(|| {
        ConfigError::parse(
            line,
            format!("driver-workaround `{name}` requires a value (`auto`, `on`, or `off`)"),
        )
    })?;
    if rest.next().is_some() {
        return Err(ConfigError::parse(
            line,
            "driver-workaround takes exactly two arguments: <name> <value>",
        ));
    }
    let value: ToggleAutoOnOff = value_tok.parse().map_err(|e: String| {
        ConfigError::parse(line, format!("driver-workaround `{name}`: {e}"))
    })?;
    match name {
        "rvu-nicpf-head-shift" => Ok(ModuleDirective::DriverWorkaround(
            DriverWorkaround::RvuNicpfHeadShift(value),
        )),
        other => Err(ConfigError::parse(
            line,
            format!("unknown driver-workaround `{other}` (known: `rvu-nicpf-head-shift`)"),
        )),
    }
}

fn parse_circuit_breaker<'a>(
    line: usize,
    mut rest: impl Iterator<Item = &'a str>,
) -> Result<ModuleDirective, ConfigError> {
    // Expected: drop-ratio <f> of <denom> window <int>s threshold <int>
    expect_token(&mut rest, line, "drop-ratio")?;
    let ratio_tok = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, "circuit-breaker: missing ratio"))?;
    let drop_ratio: f64 = ratio_tok.parse().map_err(|e| {
        ConfigError::parse(
            line,
            format!("circuit-breaker: bad ratio `{ratio_tok}`: {e}"),
        )
    })?;
    if !(0.0..=1.0).contains(&drop_ratio) || !drop_ratio.is_finite() {
        return Err(ConfigError::parse(
            line,
            format!("circuit-breaker: ratio must be in [0.0, 1.0], got {drop_ratio}"),
        ));
    }

    expect_token(&mut rest, line, "of")?;
    let denom_tok = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, "circuit-breaker: missing denominator"))?;
    let denominator = match denom_tok {
        "matched" => CircuitBreakerDenominator::Matched,
        "rx" => {
            return Err(ConfigError::parse(
                line,
                "circuit-breaker: `of rx` is reserved for future modules and not accepted (use `of matched`, see SPEC.md §4.9)",
            ));
        }
        other => {
            return Err(ConfigError::parse(
                line,
                format!("circuit-breaker: unknown denominator `{other}` (expected `matched`)"),
            ))
        }
    };

    expect_token(&mut rest, line, "window")?;
    let win_tok = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, "circuit-breaker: missing window duration"))?;
    let window = parse_window(line, win_tok)?;

    expect_token(&mut rest, line, "threshold")?;
    let thr_tok = rest
        .next()
        .ok_or_else(|| ConfigError::parse(line, "circuit-breaker: missing threshold"))?;
    let threshold: u32 = thr_tok.parse().map_err(|e| {
        ConfigError::parse(
            line,
            format!("circuit-breaker: bad threshold `{thr_tok}`: {e}"),
        )
    })?;

    if rest.next().is_some() {
        return Err(ConfigError::parse(
            line,
            "circuit-breaker: trailing tokens after threshold",
        ));
    }

    Ok(ModuleDirective::CircuitBreaker(CircuitBreakerSpec {
        drop_ratio,
        denominator,
        window,
        threshold,
    }))
}

fn expect_token<'a>(
    it: &mut impl Iterator<Item = &'a str>,
    line: usize,
    expected: &'static str,
) -> Result<(), ConfigError> {
    match it.next() {
        Some(t) if t == expected => Ok(()),
        Some(t) => Err(ConfigError::parse(
            line,
            format!("expected `{expected}`, got `{t}`"),
        )),
        None => Err(ConfigError::parse(
            line,
            format!("expected `{expected}`, got end of line"),
        )),
    }
}

fn parse_window(line: usize, tok: &str) -> Result<Duration, ConfigError> {
    let rest = tok.strip_suffix('s').ok_or_else(|| {
        ConfigError::parse(
            line,
            format!("circuit-breaker: window must end in `s`, got `{tok}`"),
        )
    })?;
    let secs: u64 = rest.parse().map_err(|e| {
        ConfigError::parse(line, format!("circuit-breaker: bad window `{tok}`: {e}"))
    })?;
    if secs == 0 {
        return Err(ConfigError::parse(
            line,
            "circuit-breaker: window must be >= 1s",
        ));
    }
    Ok(Duration::from_secs(secs))
}

/// Parse a duration literal. Accepts `Nms` and `Ns` suffixes.
/// `context` is the directive name, used for error messages.
/// Zero is allowed (for disabling settle time).
fn parse_duration(line: usize, tok: &str, context: &str) -> Result<Duration, ConfigError> {
    if let Some(rest) = tok.strip_suffix("ms") {
        let ms: u64 = rest.parse().map_err(|e| {
            ConfigError::parse(line, format!("{context}: bad duration `{tok}`: {e}"))
        })?;
        Ok(Duration::from_millis(ms))
    } else if let Some(rest) = tok.strip_suffix('s') {
        let s: u64 = rest.parse().map_err(|e| {
            ConfigError::parse(line, format!("{context}: bad duration `{tok}`: {e}"))
        })?;
        Ok(Duration::from_secs(s))
    } else {
        Err(ConfigError::parse(
            line,
            format!("{context}: duration must end in `s` or `ms`, got `{tok}`"),
        ))
    }
}

/// Parse a byte size: a bare count, or one with a binary `K`/`M`/`G`
/// suffix (case-insensitive, 1024-based).
fn parse_size(line: usize, tok: &str, context: &str) -> Result<u64, ConfigError> {
    let bad = |why: &str| {
        ConfigError::parse(
            line,
            format!("{context}: bad size `{tok}` ({why}; expected e.g. `10M`, `512K`, `1G`)"),
        )
    };
    let (digits, mult) = match tok.chars().last() {
        Some('k' | 'K') => (&tok[..tok.len() - 1], 1024u64),
        Some('m' | 'M') => (&tok[..tok.len() - 1], 1024 * 1024),
        Some('g' | 'G') => (&tok[..tok.len() - 1], 1024 * 1024 * 1024),
        _ => (tok, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad("not a whole number"));
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .ok_or_else(|| bad("too large"))
}

fn strip_comment(s: &str) -> &str {
    match s.find('#') {
        Some(i) => &s[..i],
        None => s,
    }
}

fn first_token(s: &str) -> &str {
    s.split_whitespace().next().unwrap_or("")
}

fn rest_tokens(s: &str) -> impl Iterator<Item = &str> {
    s.split_whitespace().skip(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile_shim::TempDir;

    mod tempfile_shim {
        // Minimal tempdir helper so tests don't require a tempfile crate
        // dependency in v0.0.1. Uses the process PID + a counter for
        // uniqueness. Cleanup is best-effort on Drop.
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);

        pub struct TempDir {
            pub path: PathBuf,
        }

        impl TempDir {
            pub fn new(prefix: &str) -> Self {
                let n = COUNTER.fetch_add(1, Ordering::SeqCst);
                let path = std::env::temp_dir().join(format!(
                    "packetframe-test-{}-{}-{}",
                    prefix,
                    std::process::id(),
                    n
                ));
                std::fs::create_dir_all(&path).expect("create tempdir");
                TempDir { path }
            }
        }

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.path);
            }
        }
    }

    const REF_EFG_CONFIG: &str = r#"
global
  metrics-textfile /var/lib/node_exporter/textfile/packetframe.prom
  log-level info
  bpffs-root /sys/fs/bpf/packetframe
  state-dir /var/lib/packetframe/state

module fast-path
  attach eth0 native
  attach eth2 native
  attach eth3 native
  attach eth4 native
  attach eth5 native
  allow-prefix  192.0.2.0/24
  allow-prefix6 2001:db8::/48
  dry-run on
  circuit-breaker drop-ratio 0.01 of matched window 5s threshold 5
"#;

    #[test]
    fn parses_reference_efg_config() {
        let c = Config::parse(REF_EFG_CONFIG).expect("parse");
        assert_eq!(
            c.global.metrics_textfile,
            Some(PathBuf::from(
                "/var/lib/node_exporter/textfile/packetframe.prom"
            ))
        );
        assert_eq!(c.global.log_level, LogLevel::Info);
        assert_eq!(
            c.global.bpffs_root,
            PathBuf::from("/sys/fs/bpf/packetframe")
        );
        assert_eq!(c.modules.len(), 1);
        assert_eq!(c.modules[0].name, "fast-path");

        let attaches: Vec<&str> = c.modules[0]
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::Attach { iface, .. } => Some(iface.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(attaches, vec!["eth0", "eth2", "eth3", "eth4", "eth5"]);

        let dry = c.modules[0]
            .directives
            .iter()
            .find_map(|d| {
                if let ModuleDirective::DryRun(v) = d {
                    Some(*v)
                } else {
                    None
                }
            })
            .unwrap();
        assert!(dry);

        let cb = c.modules[0]
            .directives
            .iter()
            .find_map(|d| {
                if let ModuleDirective::CircuitBreaker(s) = d {
                    Some(*s)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(cb.denominator, CircuitBreakerDenominator::Matched);
        assert_eq!(cb.window, Duration::from_secs(5));
        assert_eq!(cb.threshold, 5);
        assert!((cb.drop_ratio - 0.01).abs() < 1e-9);
    }

    #[test]
    fn minimal_global_only() {
        let c = Config::parse("global\n").expect("parse");
        assert_eq!(c.global, GlobalConfig::default());
        assert!(c.modules.is_empty());
    }

    #[test]
    fn attach_settle_time_seconds() {
        let c = Config::parse("global\n  attach-settle-time 5s\n").expect("parse");
        assert_eq!(c.global.attach_settle_time, Duration::from_secs(5));
    }

    #[test]
    fn attach_settle_time_milliseconds() {
        let c = Config::parse("global\n  attach-settle-time 250ms\n").expect("parse");
        assert_eq!(c.global.attach_settle_time, Duration::from_millis(250));
    }

    #[test]
    fn attach_settle_time_zero_allowed() {
        let c = Config::parse("global\n  attach-settle-time 0s\n").expect("parse");
        assert_eq!(c.global.attach_settle_time, Duration::ZERO);
    }

    #[test]
    fn attach_settle_time_default_is_2s() {
        let c = Config::parse("global\n").expect("parse");
        assert_eq!(c.global.attach_settle_time, Duration::from_secs(2));
    }

    #[test]
    fn attach_settle_time_bad_suffix_errors() {
        let err = Config::parse("global\n  attach-settle-time 5min\n").expect_err("must fail");
        assert!(format!("{err}").contains("duration must end in `s` or `ms`"));
    }

    #[test]
    fn attach_settle_time_bad_number_errors() {
        let err = Config::parse("global\n  attach-settle-time abcs\n").expect_err("must fail");
        assert!(format!("{err}").contains("bad duration"));
    }

    #[test]
    fn log_level_as_str_round_trips_through_from_str() {
        for level in [
            LogLevel::Trace,
            LogLevel::Debug,
            LogLevel::Info,
            LogLevel::Warn,
            LogLevel::Error,
        ] {
            assert_eq!(level.as_str().parse::<LogLevel>(), Ok(level));
        }
    }

    #[test]
    fn empty_input_uses_defaults() {
        let c = Config::parse("").expect("parse");
        assert_eq!(c.global, GlobalConfig::default());
        assert!(c.modules.is_empty());
    }

    #[test]
    fn comments_and_blank_lines() {
        let s = r#"
# this is a comment
global
  # indented comment
  log-level debug   # trailing comment

module fast-path
  dry-run off
"#;
        let c = Config::parse(s).expect("parse");
        assert_eq!(c.global.log_level, LogLevel::Debug);
        assert_eq!(c.modules.len(), 1);
    }

    #[test]
    fn unknown_directive_is_fatal() {
        let s = "global\n  frobnicate yes\n";
        let e = Config::parse(s).unwrap_err();
        match e {
            ConfigError::Parse { line, message } => {
                assert_eq!(line, 2);
                assert!(message.contains("frobnicate"), "message was {message}");
            }
            _ => panic!("expected Parse, got {e:?}"),
        }
    }

    #[test]
    fn unknown_module_directive_is_fatal() {
        let s = "module fast-path\n  teleport on\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn directive_before_section_is_fatal() {
        let s = "dry-run on\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { line: 1, .. }));
    }

    #[test]
    fn duplicate_global_rejected() {
        let s = "global\nglobal\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::DuplicateGlobal { line: 2 }));
    }

    #[test]
    fn duplicate_module_rejected() {
        let s = "module fast-path\nmodule fast-path\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::DuplicateModule { line: 2, .. }));
    }

    #[test]
    fn attach_without_mode_errors() {
        let s = "module fast-path\n  attach eth0\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { line: 2, .. }));
    }

    #[test]
    fn attach_tc_mode_parses() {
        let s = "module fast-path\n  attach eth5 tc\n";
        let c = Config::parse(s).unwrap();
        let d = &c.modules[0].directives[0];
        match d {
            ModuleDirective::Attach { iface, mode, .. } => {
                assert_eq!(iface, "eth5");
                assert_eq!(*mode, AttachMode::Tc);
            }
            other => panic!("expected Attach, got {other:?}"),
        }
    }

    #[test]
    fn fib_cache_parses() {
        for (tok, want) in [("on", true), ("off", false)] {
            let s = format!("module fast-path\n  fib-cache {tok}\n");
            let c = Config::parse(&s).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::FibCache(v) => assert_eq!(*v, want),
                other => panic!("expected FibCache, got {other:?}"),
            }
        }
        assert!(Config::parse("module fast-path\n  fib-cache auto\n").is_err());
        assert!(Config::parse("module fast-path\n  fib-cache\n").is_err());
        assert!(Config::parse("module fast-path\n  fib-cache on off\n").is_err());
    }

    fn route_ledger_of(body: &str) -> Result<RouteLedgerSpec, String> {
        let s = format!("module fast-path\n  {body}\n");
        let c = Config::parse(&s).map_err(|e| e.to_string())?;
        match &c.modules[0].directives[0] {
            ModuleDirective::RouteLedger { spec, line } => {
                assert_eq!(*line, 2);
                Ok(*spec)
            }
            other => panic!("expected RouteLedger, got {other:?}"),
        }
    }

    #[test]
    fn route_ledger_parses_with_defaults() {
        assert_eq!(
            route_ledger_of("route-ledger on").unwrap(),
            RouteLedgerSpec {
                enabled: true,
                max_age_secs: ROUTE_LEDGER_DEFAULT_MAX_AGE_SECS
            }
        );
        assert_eq!(
            route_ledger_of("route-ledger on max-age 600").unwrap(),
            RouteLedgerSpec {
                enabled: true,
                max_age_secs: 600
            }
        );
        let off = route_ledger_of("route-ledger off").unwrap();
        assert!(!off.enabled);
        // Absent is on, 30 minutes: the default is what an operator who
        // never heard of the directive gets.
        assert_eq!(
            RouteLedgerSpec::default(),
            RouteLedgerSpec {
                enabled: true,
                max_age_secs: 1800
            }
        );
    }

    #[test]
    fn route_ledger_bounds_are_inclusive() {
        let lo = *ROUTE_LEDGER_MAX_AGE_SECS.start();
        let hi = *ROUTE_LEDGER_MAX_AGE_SECS.end();
        assert_eq!(
            route_ledger_of(&format!("route-ledger on max-age {lo}"))
                .unwrap()
                .max_age_secs,
            lo
        );
        assert_eq!(
            route_ledger_of(&format!("route-ledger on max-age {hi}"))
                .unwrap()
                .max_age_secs,
            hi
        );
        for bad in [lo - 1, hi + 1] {
            let e = route_ledger_of(&format!("route-ledger on max-age {bad}")).unwrap_err();
            assert!(e.contains("out of range"), "{e}");
        }
    }

    #[test]
    fn route_ledger_refuses_malformed_lines() {
        for (body, want) in [
            ("route-ledger", "requires on|off"),
            ("route-ledger auto", "expects on|off"),
            ("route-ledger on max-age", "requires a number"),
            ("route-ledger on max-age 30m", "whole seconds"),
            ("route-ledger on max-age -5", "whole seconds"),
            ("route-ledger on max-age 600 max-age 700", "given twice"),
            ("route-ledger on ttl 600", "unknown parameter"),
            ("route-ledger off max-age 600", "takes no `max-age`"),
        ] {
            let e = route_ledger_of(body).unwrap_err();
            assert!(e.contains(want), "{body}: {e}");
        }
        let e = Config::parse("module fast-path\n  route-ledger on\n  route-ledger off\n")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("duplicate `route-ledger` (first on line 2)"),
            "{e}"
        );
    }

    /// The identity is what the ledger is matched on, so it must change
    /// with what changes the table or its keying, and must not change
    /// with what does not.
    #[test]
    fn route_source_ledger_identity_tracks_only_the_table() {
        let identity = |line: &str| {
            let c = Config::parse(&format!("module fast-path\n  {line}\n")).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::RouteSource(s) => s.ledger_identity(),
                other => panic!("expected RouteSource, got {other:?}"),
            }
        };
        let base = identity("route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65000");
        assert_eq!(
            base,
            "bgp listen 127.0.0.1 port 1179 local-as 65000 peer-as 65000 peer-ip any"
        );
        // Not identity: how the session announces itself.
        assert_eq!(
            identity(
                "route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65000 \
                 router-id 192.0.2.9"
            ),
            base
        );
        // Identity: the endpoint, the ASNs.
        for other in [
            "route-source bgp 127.0.0.1:1180 local-as 65000 peer-as 65000",
            "route-source bgp 127.0.0.2:1179 local-as 65000 peer-as 65000",
            "route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65001",
            "route-source bgp 127.0.0.1:1179 local-as 65001 peer-as 65000",
            "route-source bmp 127.0.0.1:1179",
        ] {
            assert_ne!(identity(other), base, "{other}");
        }
        // On a remote listen with no peer pin, the ACL decides which
        // speaker supplies the table, so it is identity: moving it from
        // one router to another in the same AS (same listener, same peer
        // id) must not accept the first router's ledger.
        let remote = identity(
            "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
             peer-from 192.0.2.0/24",
        );
        assert_eq!(
            remote,
            "bgp listen 192.0.2.1 port 179 local-as 65000 peer-as 65000 peer-ip any \
             peer-from 192.0.2.0/24"
        );
        assert_ne!(
            identity(
                "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
                 peer-from 198.51.100.0/24"
            ),
            remote
        );
        // Normalised: host bits, order and repeats are not identity, and
        // neither is `anyip`.
        assert_eq!(
            identity(
                "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
                 peer-from 192.0.2.77/24 anyip"
            ),
            remote
        );
        let two = identity(
            "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
             peer-from 198.51.100.0/24 peer-from 192.0.2.0/24",
        );
        assert_eq!(
            identity(
                "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
                 peer-from 192.0.2.0/24 peer-from 198.51.100.0/24 peer-from 192.0.2.0/24"
            ),
            two
        );
        assert_ne!(two, remote);
        // A peer pin names the speaker itself, so under one the ACL is
        // not identity; the pin is.
        let pinned = identity(
            "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
             peer-from 192.0.2.0/24 peer-ip 192.0.2.2",
        );
        assert_ne!(pinned, remote);
        assert!(pinned.ends_with("peer-ip 192.0.2.2"), "{pinned}");
        assert_eq!(
            identity(
                "route-source bgp 192.0.2.1:179 local-as 65000 peer-as 65000 allow-remote \
                 peer-from 192.0.2.0/25 peer-ip 192.0.2.2"
            ),
            pinned
        );
        assert_eq!(
            identity("route-source bmp 127.0.0.1:6543 require-loc-rib"),
            "bmp listen 127.0.0.1 port 6543 require-loc-rib on"
        );
        // BMP has no pin: its ACL is always identity.
        let bmp = identity(
            "route-source bmp 192.0.2.1:6543 require-loc-rib allow-remote \
             peer-from 192.0.2.0/24",
        );
        assert_eq!(
            bmp,
            "bmp listen 192.0.2.1 port 6543 require-loc-rib on peer-from 192.0.2.0/24"
        );
        assert_ne!(
            identity(
                "route-source bmp 192.0.2.1:6543 require-loc-rib allow-remote \
                 peer-from 198.51.100.0/24"
            ),
            bmp
        );
    }

    fn coalesce_of(body: &str) -> Result<crate::ethtool::CoalesceSpec, String> {
        let s = format!("module fast-path\n  {body}\n");
        let c = Config::parse(&s).map_err(|e| e.to_string())?;
        match &c.modules[0].directives[0] {
            ModuleDirective::Coalesce { spec, line } => {
                assert_eq!(*line, 2);
                Ok(*spec)
            }
            other => panic!("expected Coalesce, got {other:?}"),
        }
    }

    #[test]
    fn coalesce_full_form_parses() {
        let spec = coalesce_of("coalesce rx-usecs 50 rx-frames 32 tx-usecs 50 tx-frames 32")
            .expect("parse");
        assert_eq!(
            spec,
            crate::ethtool::CoalesceSpec {
                rx_usecs: Some(50),
                rx_frames: Some(32),
                tx_usecs: Some(50),
                tx_frames: Some(32),
            }
        );
    }

    #[test]
    fn coalesce_fields_are_optional_and_order_free() {
        let spec = coalesce_of("coalesce tx-frames 16 rx-usecs 0").expect("parse");
        assert_eq!(
            spec,
            crate::ethtool::CoalesceSpec {
                rx_usecs: Some(0),
                tx_frames: Some(16),
                ..Default::default()
            }
        );
        // Bounds are inclusive.
        let spec = coalesce_of(&format!(
            "coalesce rx-usecs {COALESCE_MAX_USECS} rx-frames {COALESCE_MAX_FRAMES}"
        ))
        .expect("parse");
        assert_eq!(spec.rx_usecs, Some(COALESCE_MAX_USECS));
        assert_eq!(spec.rx_frames, Some(COALESCE_MAX_FRAMES));
    }

    #[test]
    fn coalesce_rejects_malformed_lines() {
        for (body, needle) in [
            ("coalesce", "at least one parameter"),
            ("coalesce rx-usecs", "requires a value"),
            ("coalesce rx-usecs -1", "non-negative integer"),
            ("coalesce rx-usecs 2.5", "non-negative integer"),
            ("coalesce rx-usecs fast", "non-negative integer"),
            ("coalesce rx-usecs 10001", "out of range [0, 10000]"),
            ("coalesce tx-frames 32769", "out of range [0, 32768]"),
            ("coalesce rx-usecs 50 rx-usecs 60", "given twice"),
            ("coalesce adaptive-rx on", "unknown parameter `adaptive-rx`"),
            ("coalesce 50", "unknown parameter `50`"),
        ] {
            let e = coalesce_of(body).expect_err(body);
            assert!(e.contains(needle), "{body}: {e}");
        }
    }

    #[test]
    fn coalesce_twice_in_one_section_is_refused() {
        let e = Config::parse("module fast-path\n  coalesce rx-usecs 50\n  coalesce tx-usecs 50\n")
            .expect_err("duplicate");
        let msg = e.to_string();
        assert!(
            msg.contains("line 3") && msg.contains("first on line 2"),
            "{msg}"
        );
    }

    #[test]
    fn bridge_resolve_parses() {
        for (tok, want) in [
            ("auto", ToggleAutoOnOff::Auto),
            ("on", ToggleAutoOnOff::On),
            ("off", ToggleAutoOnOff::Off),
        ] {
            let s = format!("module fast-path\n  bridge-resolve {tok}\n");
            let c = Config::parse(&s).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::BridgeResolve(v) => assert_eq!(*v, want),
                other => panic!("expected BridgeResolve, got {other:?}"),
            }
        }
        assert!(Config::parse("module fast-path\n  bridge-resolve maybe\n").is_err());
        assert!(Config::parse("module fast-path\n  bridge-resolve\n").is_err());
        assert!(Config::parse("module fast-path\n  bridge-resolve on extra\n").is_err());
    }

    #[test]
    fn fdb_pin_parses() {
        for (tok, want) in [
            ("auto", ToggleAutoOnOff::Auto),
            ("on", ToggleAutoOnOff::On),
            ("off", ToggleAutoOnOff::Off),
        ] {
            let s = format!("module fast-path\n  fdb-pin {tok}\n");
            let c = Config::parse(&s).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::FdbPin(v) => assert_eq!(*v, want),
                other => panic!("expected FdbPin, got {other:?}"),
            }
        }
        assert!(Config::parse("module fast-path\n  fdb-pin maybe\n").is_err());
        assert!(Config::parse("module fast-path\n  fdb-pin\n").is_err());
        assert!(Config::parse("module fast-path\n  fdb-pin auto extra\n").is_err());
    }

    #[test]
    fn integrity_authority_frr_parses() {
        let dir = |cfg: &str| Config::parse(cfg).unwrap().modules[0].directives[0].clone();
        let one =
            dir("module fast-path\n  integrity-authority frr upstream 192.0.2.1 families v4,v6\n");
        assert_eq!(
            one,
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::Frr {
                vtysh: None,
                upstreams: vec![AuthorityUpstream {
                    addr: "192.0.2.1".parse().unwrap(),
                    families: vec![AuthorityFamily::V4, AuthorityFamily::V6],
                }],
                interval_secs: None,
            })
        );

        let full = dir(
            "module fast-path\n  integrity-authority frr upstream 192.0.2.1 families v4 \
             upstream 2001:db8::1 families v6 vtysh /opt/frr/vtysh interval 15\n",
        );
        match full {
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::Frr {
                vtysh,
                upstreams,
                interval_secs,
            }) => {
                assert!(vtysh.is_some());
                assert_eq!(interval_secs, Some(15));
                assert_eq!(
                    upstreams,
                    vec![
                        AuthorityUpstream {
                            addr: "192.0.2.1".parse().unwrap(),
                            families: vec![AuthorityFamily::V4],
                        },
                        AuthorityUpstream {
                            addr: "2001:db8::1".parse().unwrap(),
                            families: vec![AuthorityFamily::V6],
                        },
                    ],
                    "each `families` binds to the upstream it follows — the separate-session \
                     dual-stack shape a single global list could not express"
                );
            }
            other => panic!("expected Frr, got {other:?}"),
        }
    }

    /// `interval` is bounded, and both bounds say why.
    ///
    /// The ceiling is the one that matters: a report older than the
    /// steering gate's staleness limit refuses, so an interval near it
    /// would make a healthy box refuse between every pair of checks.
    #[test]
    fn integrity_authority_frr_interval_is_bounded() {
        let with = |i: &str| {
            Config::parse(&format!(
                "module fast-path\n  integrity-authority frr upstream 192.0.2.1 families v4 \
                 interval {i}\n"
            ))
        };
        let lo = *FRR_INTERVAL_SECS.start();
        let hi = *FRR_INTERVAL_SECS.end();
        assert!(with(&lo.to_string()).is_ok());
        assert!(with(&hi.to_string()).is_ok());
        let e = with(&(hi + 1).to_string()).unwrap_err().to_string();
        assert!(
            e.contains("staleness limit"),
            "say why the ceiling exists: {e}"
        );
        assert!(with(&(lo - 1).to_string()).is_err());
        assert!(with("0").is_err());
        assert!(
            with("15s").is_err(),
            "whole seconds only — a unit suffix is a typo"
        );
        assert!(with("15 interval 20").is_err(), "given twice");
        // The property the ceiling exists for, stated as arithmetic:
        // from a report at t=0, a failed attempt at ~hi and its retry at
        // ~2*hi must still beat the staleness limit, with room left for
        // the checks' own duration.
        let limit = crate::fib::STEER_MAX_REPORT_AGE.as_secs();
        assert!(
            2 * hi < limit,
            "a failed check at the ceiling must not age the retained report out: \
             2 x {hi}s must be under {limit}s"
        );
        assert!(
            limit - 2 * hi >= 120,
            "and leave real time for the two checks themselves, not a sliver"
        );
    }

    /// Changing it is a restart, like every other part of the spec — a
    /// reload that accepted the edit and kept the running checker's old
    /// cadence would be the silent no-op this repo keeps refusing.
    #[test]
    fn integrity_authority_frr_interval_is_restart_only() {
        let spec = |i: Option<u64>| IntegrityAuthoritySpec::Frr {
            vtysh: None,
            upstreams: vec![AuthorityUpstream {
                addr: "192.0.2.1".parse().unwrap(),
                families: vec![AuthorityFamily::V4],
            }],
            interval_secs: i,
        };
        spec(Some(15)).restart_only_delta(&spec(Some(15))).unwrap();
        let e = spec(None).restart_only_delta(&spec(Some(15))).unwrap_err();
        assert!(e.contains("Restart the daemon"), "{e}");
    }

    /// The attestation scope names what an attestation vouches for: the
    /// authority's kind and, for `frr`, every upstream with its families.
    /// Order does not matter; adding an upstream or a family, or changing
    /// the kind, does. The interval and paths do not.
    #[test]
    fn the_attestation_scope_changes_with_what_an_attestation_counts() {
        let up = |addr: &str, families: Vec<AuthorityFamily>| AuthorityUpstream {
            addr: addr.parse().unwrap(),
            families,
        };
        let frr = |upstreams, interval_secs| IntegrityAuthoritySpec::Frr {
            vtysh: None,
            upstreams,
            interval_secs,
        };
        let a = frr(
            vec![
                up("192.0.2.1", vec![AuthorityFamily::V4]),
                up("2001:db8::1", vec![AuthorityFamily::V6]),
            ],
            None,
        );
        let reordered = frr(
            vec![
                up("2001:db8::1", vec![AuthorityFamily::V6]),
                up("192.0.2.1", vec![AuthorityFamily::V4]),
            ],
            Some(30),
        );
        assert_eq!(a.attestation_scope(), reordered.attestation_scope());
        let v4_only = frr(vec![up("192.0.2.1", vec![AuthorityFamily::V4])], None);
        assert_ne!(a.attestation_scope(), v4_only.attestation_scope());
        let both = frr(
            vec![
                up("192.0.2.1", vec![AuthorityFamily::V4, AuthorityFamily::V6]),
                up("2001:db8::1", vec![AuthorityFamily::V6]),
            ],
            None,
        );
        assert_ne!(a.attestation_scope(), both.attestation_scope());
        let birdc = IntegrityAuthoritySpec::Birdc { path: None };
        assert_eq!(birdc.attestation_scope().as_deref(), Some("birdc"));
        assert_ne!(birdc.attestation_scope(), a.attestation_scope());
        assert_eq!(IntegrityAuthoritySpec::None.attestation_scope(), None);
    }

    /// There is no default family set, and the refusal explains why in
    /// both directions.
    ///
    /// The earlier default of `v4,v6` was wrong on an IPv4-only box in
    /// the worst way available: `parse_total_prefixes` refuses a missing
    /// `ipv6Unicast` array and a missing IPv6 End-of-RIB reads as
    /// not-ready, so the authority could never attest anything and
    /// `require-table-complete` deferred forever — the failure the whole
    /// variant exists to prevent, delivered by its own default.
    #[test]
    fn integrity_authority_frr_requires_families_per_upstream() {
        let e = Config::parse("module fast-path\n  integrity-authority frr upstream 192.0.2.1\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("192.0.2.1"), "name the upstream: {e}");
        assert!(e.contains("There is no default"), "{e}");
        assert!(
            e.contains("refuse forever") && e.contains("nobody checked"),
            "both directions of the mistake: {e}"
        );

        // Only the SECOND upstream is missing them — the check is
        // per-upstream, not "at least one has some".
        let e = Config::parse(
            "module fast-path\n  integrity-authority frr upstream 192.0.2.1 families v4 \
             upstream 192.0.2.2\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("192.0.2.2"), "{e}");

        // And `families` before any `upstream` is a positional error
        // rather than a silent global.
        let e = Config::parse(
            "module fast-path\n  integrity-authority frr families v4 upstream 192.0.2.1\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("must follow the `upstream`"), "{e}");
    }

    /// An upstream is mandatory, and the refusal has to say why rather
    /// than quietly degrading to a count-only authority that cannot
    /// tell a converged table from one still filling.
    #[test]
    fn integrity_authority_frr_requires_an_upstream() {
        let e = Config::parse("module fast-path\n  integrity-authority frr\n").unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("at least one `upstream"), "{msg}");
        assert!(
            msg.contains("End-of-RIB"),
            "it must say what an upstream is for: {msg}"
        );
    }

    #[test]
    fn integrity_authority_frr_rejects_junk() {
        for bad in [
            "module fast-path\n  integrity-authority frr upstream nonsense\n",
            "module fast-path\n  integrity-authority frr upstream 192.0.2.1 families v5\n",
            "module fast-path\n  integrity-authority frr upstream 192.0.2.1 upstream 192.0.2.1\n",
            "module fast-path\n  integrity-authority frr upstream 192.0.2.1 wat\n",
            "module fast-path\n  integrity-authority frr upstream\n",
        ] {
            assert!(
                Config::parse(bad).is_err(),
                "should have been refused: {bad}"
            );
        }
    }

    /// `frr` is an authority, so it satisfies the gate that `none`
    /// cannot.
    #[test]
    fn frr_authority_permits_require_table_complete() {
        let cfg = "\
module fast-path
  attach eth2 generic
  allow-prefix 203.0.113.0/24
  forwarding-mode packetframe-fib
  integrity-authority frr upstream 192.0.2.1 families v4,v6

module vpp-offload
  loopback-address 198.51.100.1/32
  port eth2 cores 1 steer off
  require-table-complete on
";
        assert!(
            Config::parse(cfg).is_ok(),
            "an FRR authority must satisfy require-table-complete"
        );
    }

    #[test]
    fn steer_at_start_parses_and_refuses_anything_but_on_or_off() {
        let base = "\
module fast-path
  attach eth2 generic
  allow-prefix 203.0.113.0/24
  forwarding-mode packetframe-fib
  integrity-authority frr upstream 192.0.2.1 families v4,v6

module vpp-offload
  loopback-address 198.51.100.1/32
  port eth2 cores 1 steer on
";
        for (v, want) in [("on", true), ("off", false)] {
            let cfg = Config::parse(&format!("{base}  steer-at-start {v}\n")).unwrap();
            let vpp = cfg
                .modules
                .iter()
                .find(|m| m.name == "vpp-offload")
                .unwrap();
            assert!(
                vpp.directives
                    .contains(&ModuleDirective::VppSteerAtStart(want)),
                "{:?}",
                vpp.directives
            );
        }
        let e = Config::parse(&format!("{base}  steer-at-start yes\n")).unwrap_err();
        assert!(
            format!("{e}").contains("steer-at-start expects on|off"),
            "{e}"
        );
        for (v, want) in [("on", true), ("off", false)] {
            let cfg = Config::parse(&format!("{base}  steer-inbound-first {v}\n")).unwrap();
            let vpp = cfg
                .modules
                .iter()
                .find(|m| m.name == "vpp-offload")
                .unwrap();
            assert!(
                vpp.directives
                    .contains(&ModuleDirective::VppSteerInboundFirst(want)),
                "{:?}",
                vpp.directives
            );
        }
        let e = Config::parse(&format!("{base}  steer-inbound-first yes\n")).unwrap_err();
        assert!(
            format!("{e}").contains("steer-inbound-first expects on|off"),
            "{e}"
        );
        for (v, want) in [("on", true), ("off", false)] {
            let cfg = Config::parse(&format!("{base}  dead-queue-avoid {v}\n")).unwrap();
            let vpp = cfg
                .modules
                .iter()
                .find(|m| m.name == "vpp-offload")
                .unwrap();
            assert!(
                vpp.directives
                    .contains(&ModuleDirective::VppDeadQueueAvoid(want)),
                "{:?}",
                vpp.directives
            );
        }
        let e = Config::parse(&format!("{base}  dead-queue-avoid yes\n")).unwrap_err();
        assert!(
            format!("{e}").contains("dead-queue-avoid expects on|off"),
            "{e}"
        );
        for (v, want) in [("withhold", true), ("block", false)] {
            let cfg = Config::parse(&format!("{base}  unresolvable-ix {v}\n")).unwrap();
            let vpp = cfg
                .modules
                .iter()
                .find(|m| m.name == "vpp-offload")
                .unwrap();
            assert!(
                vpp.directives
                    .contains(&ModuleDirective::VppUnresolvableIx(want)),
                "{:?}",
                vpp.directives
            );
        }
        let e = Config::parse(&format!("{base}  unresolvable-ix on\n")).unwrap_err();
        assert!(
            format!("{e}").contains("unresolvable-ix expects withhold|block"),
            "{e}"
        );
    }

    #[test]
    fn integrity_authority_parses() {
        let birdc_default = Config::parse("module fast-path\n  integrity-authority birdc\n")
            .unwrap()
            .modules[0]
            .directives[0]
            .clone();
        assert_eq!(
            birdc_default,
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::Birdc { path: None })
        );

        let birdc_path =
            Config::parse("module fast-path\n  integrity-authority birdc /opt/bird/birdc\n")
                .unwrap()
                .modules[0]
                .directives[0]
                .clone();
        assert!(matches!(
            birdc_path,
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::Birdc { path: Some(_) })
        ));

        let none = Config::parse("module fast-path\n  integrity-authority none\n")
            .unwrap()
            .modules[0]
            .directives[0]
            .clone();
        assert_eq!(
            none,
            ModuleDirective::IntegrityAuthority(IntegrityAuthoritySpec::None)
        );

        for bad in [
            "module fast-path\n  integrity-authority\n",
            "module fast-path\n  integrity-authority bmp\n",
            "module fast-path\n  integrity-authority none extra\n",
            "module fast-path\n  integrity-authority birdc /a /b\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// A reload may not move the authority under a running checker.
    ///
    /// The directive is consumed once, when the route controller
    /// starts. Accepting the edit and continuing to compare against the
    /// old authority is the silent no-op class — and this is precisely
    /// the directive the mismatch remedy tells an operator to change,
    /// so "it returned OK" would read as "it took effect".
    #[test]
    fn integrity_authority_is_restart_only() {
        let birdc = IntegrityAuthoritySpec::Birdc { path: None };
        let none = IntegrityAuthoritySpec::None;
        let other = IntegrityAuthoritySpec::Birdc {
            path: Some(PathBuf::from("/opt/bird/birdc")),
        };

        // Unchanged reloads are fine — the common case, every SIGHUP
        // that edits an allowlist.
        birdc.restart_only_delta(&birdc).unwrap();
        none.restart_only_delta(&none).unwrap();

        // Every real change is refused, in both directions, including a
        // path swap that keeps the same variant.
        for (from, to) in [
            (&birdc, &none),
            (&none, &birdc),
            (&birdc, &other),
            (&other, &none),
        ] {
            let err = from.restart_only_delta(to).unwrap_err();
            assert!(
                err.contains("read once") && err.contains("Restart the daemon"),
                "a refused change must say why and what to do: {err}"
            );
        }
    }

    /// `integrity-authority frr` over a BMP feed is refused, and the
    /// message says it is a gap rather than a rule.
    ///
    /// Two of the FRR authority's three conjuncts work fine over BMP —
    /// the per-AF counts and the upstreams' End-of-RIB are read from FRR
    /// and say nothing about how the mirror is fed. Export-policy
    /// validation does not: over BMP there is no session to this
    /// packetframe, and what narrows the feed is FRR's `bmp targets`
    /// grammar, which nothing on the reference fleet has been measured
    /// against. Accepting the combination would silently drop the one
    /// conjunct the counts cannot substitute for, and hand back a green
    /// row for a weaker guarantee than the operator asked for.
    #[test]
    fn the_frr_authority_is_refused_over_a_bmp_feed() {
        let bmp = "module fast-path\n  forwarding-mode packetframe-fib\n  \
                   route-source bmp 127.0.0.1:1790 require-loc-rib\n  \
                   integrity-authority frr upstream 192.0.2.1 families v4,v6\n\
                   module vpp-offload\n  loopback-address 192.0.2.9/32\n  \
                   port eth1 cores 1 steer off\n";
        let err = Config::parse(bmp)
            .unwrap()
            .validate_fast_path()
            .expect_err("must refuse");
        let err = format!("{err}");
        assert!(
            err.contains("bmp targets"),
            "name what it cannot read: {err}"
        );
        assert!(
            err.contains("route-source bgp"),
            "and the way forward: {err}"
        );

        // The same authority over the BGP feed it was designed for is
        // accepted — and satisfies `require-table-complete on`, which
        // is the whole point of implementing it.
        let bgp = bmp.replace(
            "route-source bmp 127.0.0.1:1790 require-loc-rib",
            "route-source bgp 127.0.0.1:1179 local-as 64512 peer-as 64512",
        );
        Config::parse(&bgp)
            .unwrap()
            .validate_fast_path()
            .expect("frr over bgp is the supported shape");

        // And it runs for a config with NO vpp-offload section at all,
        // which is the hole this moved out of `validate_vpp_offload` to
        // close: that one returns immediately when the section is
        // absent, so a fast-path-only config reached the loader, failed
        // to spawn an authority, logged an internal error and ran
        // unattested.
        let fast_path_only = bmp
            .split("module vpp-offload")
            .next()
            .expect("split")
            .to_string();
        assert!(
            Config::parse(&fast_path_only)
                .unwrap()
                .validate_fast_path()
                .is_err(),
            "the refusal must not depend on a vpp-offload section being present"
        );
    }

    /// packetframe's own listen address must not appear as an upstream.
    ///
    /// Circular: the authority would wait for End-of-RIB from the
    /// session it is supposed to be attesting, which packetframe never
    /// sends — so the peer reads not-ready on every check, eligibility
    /// is revoked forever, and the completeness gate defers every steer.
    /// It parses, and it passes feasibility (FRR really does know that
    /// neighbor), so this is the only place it can be caught before a
    /// rollout window.
    #[test]
    fn the_frr_authority_rejects_packetframes_own_session_as_an_upstream() {
        let cfg = "module fast-path\n  forwarding-mode packetframe-fib\n  \
                   route-source bgp 127.0.0.1:1179 local-as 64512 peer-as 64512\n  \
                   integrity-authority frr upstream 127.0.0.1 families v4\n";
        let err = Config::parse(cfg)
            .unwrap()
            .validate_fast_path()
            .expect_err("must refuse the circular declaration")
            .to_string();
        assert!(err.contains("127.0.0.1"), "{err}");
        assert!(
            err.contains("the session being attested"),
            "say why it is circular: {err}"
        );
        assert!(
            err.contains("List the peers that feed FRR"),
            "and what to write instead: {err}"
        );

        // A different upstream on the same box is fine.
        let ok = cfg.replace("upstream 127.0.0.1", "upstream 192.0.2.1");
        Config::parse(&ok).unwrap().validate_fast_path().unwrap();
    }

    /// `VPP_MAX_PORTS` ports validate; one more is refused at its own
    /// line, since vpp-offload's state-file read bound is sized for the
    /// cap and nothing past it.
    #[test]
    fn vpp_offload_port_lines_are_capped() {
        let header = "module fast-path\n  attach eth2 generic\n  allow-prefix 203.0.113.0/24\n\
                      module vpp-offload\n  loopback-address 192.0.2.1/32\n  \
                      require-table-complete off\n";
        let config = |n: usize| {
            let mut c = String::from(header);
            for p in 0..n {
                c.push_str(&format!("  port pf{p} cores 1 steer off\n"));
            }
            Config::parse(&c).unwrap()
        };
        config(VPP_MAX_PORTS).validate_vpp_offload().unwrap();
        let err = config(VPP_MAX_PORTS + 1)
            .validate_vpp_offload()
            .unwrap_err();
        assert!(
            format!("{err}").contains(&format!("more than {VPP_MAX_PORTS} `port` lines")),
            "{err}"
        );
        // The port line past the cap is the one named.
        let past = header.lines().count() + VPP_MAX_PORTS + 1;
        assert!(format!("{err}").contains(&format!("line {past}")), "{err}");
    }

    /// `require-table-complete on` + `integrity-authority none` is a
    /// config that can never permit a first steer, so it is refused at
    /// load rather than discovered as a canary that defers forever.
    #[test]
    fn require_table_complete_needs_an_authority() {
        let base = "module fast-path\n  forwarding-mode packetframe-fib\n  \
                    route-source bgp 127.0.0.1:1179 local-as 1 peer-as 1\n  \
                    integrity-authority none\n\
                    module vpp-offload\n  loopback-address 192.0.2.1/32\n  \
                    port eth1 cores 1 steer off\n";

        // `require-table-complete` defaults ON, so the bare config is
        // already the conflict.
        let cfg = Config::parse(base).unwrap();
        let err = cfg.validate_vpp_offload().unwrap_err();
        assert!(
            format!("{err}").contains("no authority to attest completeness"),
            "{err}"
        );

        // Opting the gate out resolves it.
        let ok = base.replace(
            "port eth1 cores 1 steer off\n",
            "port eth1 cores 1 steer off\n  require-table-complete off\n",
        );
        Config::parse(&ok).unwrap().validate_vpp_offload().unwrap();

        // Naming an authority resolves it too.
        let ok2 = base.replace("integrity-authority none\n", "integrity-authority birdc\n");
        Config::parse(&ok2).unwrap().validate_vpp_offload().unwrap();
    }

    /// `steer-direction` parses its three values and rejects anything
    /// else by name — a typo'd direction silently defaulting to `both`
    /// would double the MCAM cost AND divert the inbound direction on
    /// a service edge, which is the misconfiguration the directive
    /// exists to prevent.
    #[test]
    fn steer_direction_parses_and_rejects() {
        for (txt, want) in [
            ("src", VppSteerDirection::Src),
            ("dst", VppSteerDirection::Dst),
            ("both", VppSteerDirection::Both),
        ] {
            let s = format!("module vpp-offload\n  steer-direction {txt}\n");
            let c = Config::parse(&s).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::VppSteerDirection(d) => assert_eq!(*d, want),
                other => panic!("expected VppSteerDirection, got {other:?}"),
            }
        }
        let e = Config::parse("module vpp-offload\n  steer-direction inbound\n").unwrap_err();
        assert!(format!("{e}").contains("expects src|dst|both"), "{e}");
    }

    #[test]
    fn vpp_port_parses() {
        let s = "module vpp-offload\n  port eth4 cores 2 steer off\n  port eth5 cores 1 steer on\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppPort {
                iface,
                cores,
                steer,
                ..
            } => {
                assert_eq!(iface, "eth4");
                assert_eq!(*cores, 2);
                assert!(!steer);
            }
            other => panic!("expected VppPort, got {other:?}"),
        }
        match &c.modules[0].directives[1] {
            ModuleDirective::VppPort { steer, .. } => assert!(steer),
            other => panic!("expected VppPort, got {other:?}"),
        }
        // Malformed variants: missing keywords, bad cores, trailing junk.
        for bad in [
            "module vpp-offload\n  port eth4\n",
            "module vpp-offload\n  port eth4 cores -1 steer off\n",
            "module vpp-offload\n  port eth4 cores many steer off\n",
            "module vpp-offload\n  port eth4 cores 1\n",
            "module vpp-offload\n  port eth4 cores 1 steer maybe\n",
            "module vpp-offload\n  port eth4 cores 1 steer on extra\n",
            "module vpp-offload\n  port eth4 steer on cores 1\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// `cores 0` is an egress-only member: it parses, and validates
    /// while unsteered alongside a steered port that has its own core.
    #[test]
    fn vpp_port_cores_zero_parses_and_validates_unsteered() {
        let s = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth4 generic\n  \
                 attach eth5 generic\n\nmodule vpp-offload\n  \
                 loopback-address 198.51.100.1/32\n  port eth4 cores 0 steer off\n  \
                 port eth5 cores 1 steer on\n";
        let c = Config::parse(s).unwrap();
        let vpp = c.modules.iter().find(|m| m.name == "vpp-offload").unwrap();
        match &vpp.directives[1] {
            ModuleDirective::VppPort {
                iface,
                cores,
                steer,
                ..
            } => {
                assert_eq!(iface, "eth4");
                assert_eq!(*cores, 0);
                assert!(!steer);
            }
            other => panic!("expected VppPort, got {other:?}"),
        }
        c.validate_vpp_offload().unwrap();
    }

    /// A port with no worker of its own cannot take steered traffic;
    /// the refusal names the port and the remedy. Reconfigure runs the
    /// same validator, so this is also the SIGHUP refusal.
    #[test]
    fn vpp_port_cores_zero_with_steer_on_is_refused() {
        let s = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth4 generic\n  \
                 attach eth5 generic\n\nmodule vpp-offload\n  \
                 loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n  \
                 port eth5 cores 0 steer on\n";
        let err = Config::parse(s)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err()
            .to_string();
        assert!(err.contains("port eth5"), "{err}");
        assert!(err.contains("cores 0"), "{err}");
        assert!(err.contains("cannot take steered traffic"), "{err}");
        assert!(err.contains("cores 1"), "{err}");
        assert!(err.contains("restart-only"), "{err}");
    }

    #[test]
    fn vpp_worker_count_adds_one_shared_worker_for_cores_zero_ports() {
        assert_eq!(vpp_worker_count([]), 0);
        assert_eq!(vpp_worker_count([1, 2]), 3);
        // Any number of cores-0 ports share ONE worker.
        assert_eq!(vpp_worker_count([0]), 1);
        assert_eq!(vpp_worker_count([0, 0, 0]), 1);
        assert_eq!(vpp_worker_count([1, 0, 0, 0]), 2);
        assert_eq!(vpp_worker_count([0, 2, 0, 1]), 4);
    }

    /// `steer-exempt` exists because of w23 on the primary
    /// (2026-08-14): 110,917 locally-terminating packets blackholed in
    /// five steered minutes — traffic whose destination is the router
    /// itself has to stay on the kernel path.
    #[test]
    fn steer_exempt_parses_and_duplicates_are_refused() {
        let s = "module vpp-offload\n  steer-exempt 192.0.2.1/32\n  steer-exempt 198.51.100.1/32\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppSteerExempt(p) => {
                assert_eq!(p.addr, std::net::Ipv4Addr::new(192, 0, 2, 1));
                assert_eq!(p.prefix_len, 32);
            }
            other => panic!("expected VppSteerExempt, got {other:?}"),
        }
        assert!(Config::parse("module vpp-offload\n  steer-exempt not-an-ip\n").is_err());

        // The duplicate refusal needs a full valid section around it,
        // because validate_vpp_offload runs after parse.
        let dup = "module fast-path\n  attach eth4 generic\n  allow-prefix 10.0.0.0/8\n\
                   module vpp-offload\n  loopback-address 198.51.100.254/32\n\
                   port eth4 cores 1 steer off\n\
                   steer-exempt 198.51.100.1/32\n  steer-exempt 198.51.100.1/32\n";
        let e = Config::parse(dup)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(
            format!("{e}").contains("duplicate `steer-exempt 198.51.100.1/32`"),
            "{e}"
        );
    }

    /// The `vlans` tail exists because of w20 on the primary
    /// (2026-08-14): steering a trunk port without dot1q subifs
    /// punted 8.7M frames in two minutes. A port line without it
    /// still parses — untagged ports need no declaration.
    #[test]
    fn vpp_port_vlans_parse() {
        let s = "module vpp-offload\n  port eth4 cores 1 steer off vlans 88,1337\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppPort { vlans, .. } => assert_eq!(vlans, &[88, 1337]),
            other => panic!("expected VppPort, got {other:?}"),
        }
        // No vlans clause → empty list, not an error.
        let c = Config::parse("module vpp-offload\n  port eth4 cores 1 steer off\n").unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppPort { vlans, .. } => assert!(vlans.is_empty()),
            other => panic!("expected VppPort, got {other:?}"),
        }
        for bad in [
            "module vpp-offload\n  port eth4 cores 1 steer off vlans\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans 0\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans 4095\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans 88,88\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans 88,\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans 88 99\n",
            "module vpp-offload\n  port eth4 cores 1 steer off tags 88\n",
            "module vpp-offload\n  port eth4 cores 1 steer off vlans all,88\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
        // `vlans all` → the flag, and no explicit list.
        let c = Config::parse(
            "module vpp-offload\n  port eth4 cores 1 steer off vlans all direction both\n",
        )
        .unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppPort {
                vlans, vlans_all, ..
            } => assert!(vlans.is_empty() && *vlans_all),
            other => panic!("expected VppPort, got {other:?}"),
        }
    }

    #[test]
    fn vpp_port_direction_parses() {
        // With and without a vlans clause; absent = None (global wins).
        let s = "module vpp-offload\n  port eth3 cores 1 steer off direction dst\n\
                 port eth4 cores 1 steer off vlans 88,1337 direction src\n\
                 port eth5 cores 1 steer off\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppPort { direction, .. } => {
                assert_eq!(*direction, Some(VppSteerDirection::Dst));
            }
            other => panic!("expected VppPort, got {other:?}"),
        }
        match &c.modules[0].directives[1] {
            ModuleDirective::VppPort {
                vlans, direction, ..
            } => {
                assert_eq!(vlans, &[88, 1337]);
                assert_eq!(*direction, Some(VppSteerDirection::Src));
            }
            other => panic!("expected VppPort, got {other:?}"),
        }
        match &c.modules[0].directives[2] {
            ModuleDirective::VppPort { direction, .. } => assert_eq!(*direction, None),
            other => panic!("expected VppPort, got {other:?}"),
        }
        for bad in [
            "module vpp-offload\n  port eth3 cores 1 steer off direction\n",
            "module vpp-offload\n  port eth3 cores 1 steer off direction inbound\n",
            // direction must follow vlans, not precede it
            "module vpp-offload\n  port eth3 cores 1 steer off direction dst vlans 88\n",
            "module vpp-offload\n  port eth3 cores 1 steer off direction dst extra\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// `v6-divert` rides the end of a `port` line — after `vlans` and
    /// `direction`, in that order — as a VID list or `untagged`; `v6` and
    /// `steer-keep6` parse on their own lines.
    #[test]
    fn v6_steering_directives_parse_and_reject_malformed() {
        let s = "module vpp-offload\n  \
                 port eth3 cores 1 steer on vlans 100,200 direction src v6-divert 100,200\n  \
                 port eth4 cores 1 steer off v6-divert untagged\n  \
                 port eth5 cores 1 steer off\n  \
                 v6 on\n  steer-keep6 udp 123\n  steer-keep6 tcp 830 both\n  \
                 steer-keep6 tcp 22 src\n";
        let c = Config::parse(s).unwrap();
        let d = &c.modules[0].directives;
        let v6_of = |i: usize| match &d[i] {
            ModuleDirective::VppPort { v6_divert, .. } => v6_divert.clone(),
            other => panic!("expected VppPort, got {other:?}"),
        };
        assert_eq!(v6_of(0), Some(VppV6Divert::Vlans(vec![100, 200])));
        assert_eq!(v6_of(1), Some(VppV6Divert::Untagged));
        assert_eq!(v6_of(2), None);
        assert_eq!(d[3], ModuleDirective::VppV6(true));
        let keep =
            |proto, port, side| ModuleDirective::VppSteerKeep6(VppSteerKeep6 { proto, port, side });
        assert_eq!(d[4], keep(VppL4Proto::Udp, 123, VppSteerDirection::Dst));
        assert_eq!(d[5], keep(VppL4Proto::Tcp, 830, VppSteerDirection::Both));
        assert_eq!(d[6], keep(VppL4Proto::Tcp, 22, VppSteerDirection::Src));
        assert_eq!(
            Config::parse("module vpp-offload\n  v6 off\n")
                .unwrap()
                .modules[0]
                .directives[0],
            ModuleDirective::VppV6(false)
        );

        for bad in [
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 0\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 4095\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 100,100\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 100,\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert tagged\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 100 extra\n",
            // Fixed order: v6-divert last.
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 100 vlans 100\n",
            "module vpp-offload\n  port eth3 cores 1 steer on v6-divert 100 direction src\n",
            "module vpp-offload\n  v6\n",
            "module vpp-offload\n  v6 maybe\n",
            "module vpp-offload\n  steer-keep6\n",
            "module vpp-offload\n  steer-keep6 icmp 1\n",
            "module vpp-offload\n  steer-keep6 tcp\n",
            "module vpp-offload\n  steer-keep6 tcp 0\n",
            "module vpp-offload\n  steer-keep6 tcp 65536\n",
            "module vpp-offload\n  steer-keep6 tcp http\n",
            "module vpp-offload\n  steer-keep6 udp 123 inbound\n",
            "module vpp-offload\n  steer-keep6 udp 123 dst extra\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// Every way a `v6-divert` would be wrong the moment its lever
    /// moves is refused on the config alone — and `steer off` is NOT one
    /// of them, so the rollback stays a one-token edit.
    #[test]
    fn v6_steering_cross_validation() {
        let base = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                    attach eth4 generic\n  allow-prefix 192.0.2.0/24\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n";
        let check = |body: &str| {
            Config::parse(&format!("{base}{body}"))
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };

        // Happy: listed VLAN, `vlans all` (settled at planning), and an
        // access port's `untagged`.
        check(
            "  v6 on\n  port eth3 cores 1 steer on vlans 100,200 v6-divert 200\n  \
             port eth4 cores 1 steer on vlans all v6-divert 300\n",
        )
        .unwrap();
        check("  v6 on\n  port eth3 cores 1 steer on v6-divert untagged\n  port eth4 cores 1 steer off\n")
            .unwrap();
        // `steer off` with the tail: accepted, and inert.
        check("  v6 on\n  port eth3 cores 1 steer off vlans 100 v6-divert 100\n  port eth4 cores 1 steer off\n")
            .unwrap();

        // No `v6 on` (absent, or `off`).
        for v6 in ["", "  v6 off\n"] {
            let e = check(&format!(
                "{v6}  port eth3 cores 1 steer on vlans 100 v6-divert 100\n  \
                 port eth4 cores 1 steer off\n"
            ))
            .unwrap_err();
            assert!(e.contains("`v6 on`"), "{e}");
        }
        // A VID the port's `vlans` does not carry.
        let e = check(
            "  v6 on\n  port eth3 cores 1 steer on vlans 100 v6-divert 100,200\n  \
             port eth4 cores 1 steer off\n",
        )
        .unwrap_err();
        assert!(
            e.contains("vlan 200") && e.contains("does not carry"),
            "{e}"
        );
        let e = check(
            "  v6 on\n  port eth3 cores 1 steer on v6-divert 100\n  port eth4 cores 1 steer off\n",
        )
        .unwrap_err();
        assert!(
            e.contains("vlan 100"),
            "a port with no vlans carries none: {e}"
        );
        // `untagged` on a port that carries VLANs.
        for vlans in ["vlans 100", "vlans all"] {
            let e = check(&format!(
                "  v6 on\n  port eth3 cores 1 steer on {vlans} v6-divert untagged\n  \
                 port eth4 cores 1 steer off\n"
            ))
            .unwrap_err();
            assert!(e.contains("untagged-only"), "{vlans}: {e}");
        }
        // Keeps: a built-in restated, a repeat, and `both` overlapping.
        let two_ports = "  port eth3 cores 1 steer off\n  port eth4 cores 1 steer off\n";
        for (keeps, want) in [
            ("  steer-keep6 udp 53\n", "built in"),
            ("  steer-keep6 tcp 53 both\n", "built in"),
            // BGP is built in both ways, so every spelling is redundant.
            ("  steer-keep6 tcp 179\n", "BGP is always kept"),
            ("  steer-keep6 tcp 179 src\n", "BGP is always kept"),
            ("  steer-keep6 tcp 179 both\n", "BGP is always kept"),
            (
                "  steer-keep6 udp 123\n  steer-keep6 udp 123\n",
                "duplicate",
            ),
            (
                "  steer-keep6 tcp 830\n  steer-keep6 tcp 830 both\n",
                "duplicate",
            ),
        ] {
            let e = check(&format!("{two_ports}{keeps}")).unwrap_err();
            assert!(e.contains(want), "{keeps}: {e}");
        }
        // Distinct sides of the same port are two rules, not a repeat;
        // src-port 53 is not the built-in.
        check(&format!(
            "{two_ports}  steer-keep6 tcp 830\n  steer-keep6 tcp 830 src\n  \
             steer-keep6 udp 53 src\n"
        ))
        .unwrap();
    }

    #[test]
    fn local_route_parses_and_rejects_malformed() {
        let s = "module vpp-offload\n  local-route 192.0.2.0/24 port eth4 vlan 1337\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppLocalRoute {
                prefix,
                iface,
                vlan,
                ..
            } => {
                assert_eq!(prefix.addr, std::net::Ipv4Addr::new(192, 0, 2, 0));
                assert_eq!(prefix.prefix_len, 24);
                assert_eq!(iface, "eth4");
                assert_eq!(*vlan, 1337);
            }
            other => panic!("expected VppLocalRoute, got {other:?}"),
        }
        for bad in [
            "module vpp-offload\n  local-route\n",
            "module vpp-offload\n  local-route 192.0.2.0/24\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 port eth4\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 port eth4 vlan\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 port eth4 vlan 0\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 port eth4 vlan 4095\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 vlan 1337 port eth4\n",
            "module vpp-offload\n  local-route not-a-cidr port eth4 vlan 1337\n",
            "module vpp-offload\n  local-route 192.0.2.0/24 port eth4 vlan 1337 x\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// The structural rules hold with steering off everywhere: the
    /// attached route and neighbour mirror install at attach, so a
    /// broken declaration is a broken attach.
    #[test]
    fn local_route_cross_validation() {
        let base =
            "module fast-path\n  attach eth4 generic\n  local-prefix 192.0.2.0/24 via br1337\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n";

        // Happy: port declares the vlan, prefix inside the local-prefix.
        let good = format!(
            "{base}  port eth4 cores 1 steer off vlans 1337\n  \
             local-route 192.0.2.0/24 port eth4 vlan 1337\n"
        );
        Config::parse(&good)
            .unwrap()
            .validate_vpp_offload()
            .unwrap();

        // Port named by the local-route has no port line.
        let no_port = format!(
            "{base}  port eth4 cores 1 steer off vlans 1337\n  \
             local-route 192.0.2.0/24 port eth9 vlan 1337\n"
        );
        let e = Config::parse(&no_port)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{e}").contains("no `port eth9` line"), "{e}");

        // The port exists but does not declare the vlan.
        let no_vlan = format!(
            "{base}  port eth4 cores 1 steer off vlans 88\n  \
             local-route 192.0.2.0/24 port eth4 vlan 1337\n"
        );
        let e = Config::parse(&no_vlan)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{e}").contains("does not declare vlan 1337"), "{e}");

        // Not inside any fast-path local-prefix: tier disagreement.
        let no_lp = format!(
            "{base}  port eth4 cores 1 steer off vlans 1337\n  \
             local-route 198.18.0.0/24 port eth4 vlan 1337\n"
        );
        let e = Config::parse(&no_lp)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{e}").contains("local-prefix"), "{e}");

        // Overlapping local-routes: refused.
        let overlap = format!(
            "{base}  port eth4 cores 1 steer off vlans 88,1337\n  \
             local-route 192.0.2.0/24 port eth4 vlan 1337\n  \
             local-route 192.0.2.0/25 port eth4 vlan 88\n"
        );
        let e = Config::parse(&overlap)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{e}").contains("overlaps"), "{e}");
    }

    #[test]
    fn local_route6_parses_and_rejects_malformed() {
        let s = "module vpp-offload\n  local-route6 2001:db8:1::/64 port eth4 vlan 1337\n";
        let c = Config::parse(s).unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::VppLocalRoute6 {
                prefix,
                iface,
                vlan,
                ..
            } => {
                assert_eq!(prefix.addr, "2001:db8:1::".parse::<Ipv6Addr>().unwrap());
                assert_eq!(prefix.prefix_len, 64);
                assert_eq!(iface, "eth4");
                assert_eq!(*vlan, 1337);
            }
            other => panic!("expected VppLocalRoute6, got {other:?}"),
        }
        for bad in [
            "module vpp-offload\n  local-route6\n",
            "module vpp-offload\n  local-route6 2001:db8:1::/64\n",
            "module vpp-offload\n  local-route6 2001:db8:1::/64 port eth4\n",
            "module vpp-offload\n  local-route6 2001:db8:1::/64 port eth4 vlan 0\n",
            "module vpp-offload\n  local-route6 2001:db8:1::/64 vlan 1337 port eth4\n",
            "module vpp-offload\n  local-route6 2001:db8:1::/64 port eth4 vlan 1337 x\n",
            // Each family parses its own: a v4 CIDR is not a v6 one, and
            // the v4 directive still refuses a v6 CIDR.
            "module vpp-offload\n  local-route6 192.0.2.0/24 port eth4 vlan 1337\n",
            "module vpp-offload\n  local-route 2001:db8:1::/64 port eth4 vlan 1337\n",
        ] {
            assert!(Config::parse(bad).is_err(), "should reject: {bad}");
        }
    }

    /// `local-route`'s structural rules, per family, plus `v6 on`.
    #[test]
    fn local_route6_cross_validation() {
        let base = "module fast-path\n  attach eth4 generic\n  \
                    local-prefix6 2001:db8:1::/64 via br1337\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n";
        let port = "  port eth4 cores 1 steer off vlans 88,1337\n";
        let check = |tail: &str| {
            Config::parse(&format!("{base}{port}{tail}"))
                .unwrap()
                .validate_vpp_offload()
        };

        check("  v6 on\n  local-route6 2001:db8:1::/64 port eth4 vlan 1337\n").unwrap();

        let e = check("  local-route6 2001:db8:1::/64 port eth4 vlan 1337\n").unwrap_err();
        assert!(format!("{e}").contains("needs `v6 on`"), "{e}");
        let e =
            check("  v6 off\n  local-route6 2001:db8:1::/64 port eth4 vlan 1337\n").unwrap_err();
        assert!(format!("{e}").contains("needs `v6 on`"), "{e}");

        let e = check("  v6 on\n  local-route6 2001:db8:1::/64 port eth9 vlan 1337\n").unwrap_err();
        assert!(format!("{e}").contains("no `port eth9` line"), "{e}");

        let e = check("  v6 on\n  local-route6 2001:db8:1::/64 port eth4 vlan 7\n").unwrap_err();
        assert!(format!("{e}").contains("does not declare vlan 7"), "{e}");

        // Covered by a v4 `local-prefix` is no cover: the bridge device
        // comes from the v6 one.
        let e = check("  v6 on\n  local-route6 2001:db8:2::/64 port eth4 vlan 1337\n").unwrap_err();
        assert!(format!("{e}").contains("local-prefix6"), "{e}");

        let e = check(
            "  v6 on\n  local-route6 2001:db8:1::/64 port eth4 vlan 1337\n  \
             local-route6 2001:db8:1::/65 port eth4 vlan 88\n",
        )
        .unwrap_err();
        assert!(format!("{e}").contains("overlaps"), "{e}");

        // A v4 and a v6 local route on the same VLAN are independent.
        let dual = "module fast-path\n  attach eth4 generic\n  \
                    local-prefix 192.0.2.0/24 via br1337\n  \
                    local-prefix6 2001:db8:1::/64 via br1337\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n  v6 on\n  \
                    port eth4 cores 1 steer off vlans 1337\n  \
                    local-route 192.0.2.0/24 port eth4 vlan 1337\n  \
                    local-route6 2001:db8:1::/64 port eth4 vlan 1337\n";
        Config::parse(dual).unwrap().validate_vpp_offload().unwrap();
    }

    /// A steer that would carry clamped traffic through VPP, which does
    /// not apply the fast path's `mss-clamp`, is refused at load.
    #[test]
    fn a_steer_that_would_bypass_an_mss_clamp_is_refused() {
        // A customer /24 behind a trunk, clamped; a transit port steering
        // inbound. 203.0.113.0/24 is another allowlisted (transit) prefix.
        let check = |clamp: &str, ports: &str, extra: &str| {
            let cfg = format!(
                "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth2 generic\n  \
                 attach eth4 generic\n  allow-prefix 192.0.2.0/24\n  \
                 allow-prefix 203.0.113.0/24\n  local-prefix 192.0.2.0/24 via br1337\n  \
                 {clamp}\n\n\
                 module vpp-offload\n  loopback-address 198.51.100.254/32\n  {ports}\n  \
                 local-route 192.0.2.0/24 port eth4 vlan 1337\n{extra}"
            );
            Config::parse(&cfg)
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };
        let transit_dst = "port eth2 cores 1 steer on direction dst\n  \
                           port eth4 cores 1 steer off vlans 1337";
        let exempt = "  steer-exempt 192.0.2.0/24\n";

        // Inbound to the clamped prefix stays on the kernel path: valid.
        check("mss-clamp 192.0.2.0/24 1360", transit_dst, exempt).unwrap();
        // Nothing steered: valid, whatever the clamp.
        let off = "port eth2 cores 1 steer off\n  port eth4 cores 1 steer off vlans 1337";
        check("mss-clamp 1360", off, "").unwrap();

        // Without the exemption, inbound to it reaches VPP.
        let e = check("mss-clamp 192.0.2.0/24 1360", transit_dst, "").unwrap_err();
        assert!(e.contains("inbound to 192.0.2.0/24"), "{e}");
        assert!(e.contains("port eth2"), "{e}");
        // Exempting only part of it is not enough.
        let e = check(
            "mss-clamp 192.0.2.0/24 1360",
            transit_dst,
            "  steer-exempt 192.0.2.0/25\n",
        )
        .unwrap_err();
        assert!(e.contains("inbound to 192.0.2.0/24"), "{e}");
        // Two halves are.
        check(
            "mss-clamp 192.0.2.0/24 1360",
            transit_dst,
            "  steer-exempt 192.0.2.0/25\n  steer-exempt 192.0.2.128/25\n",
        )
        .unwrap();

        // Steering the trunk's sources: the customer's own SYNs go to VPP,
        // and no destination exemption can keep them.
        let trunk_both = "port eth2 cores 1 steer on direction dst\n  \
                          port eth4 cores 1 steer on vlans 1337 direction both";
        let e = check("mss-clamp 192.0.2.0/24 1360", trunk_both, exempt).unwrap_err();
        assert!(e.contains("`direction src`"), "{e}");
        assert!(e.contains("port eth4"), "{e}");
        assert!(
            e.contains("line"),
            "the refusal names the clamp's line: {e}"
        );

        // A remote prefix: its hosts' traffic to a steered destination
        // arrives on the transit port and goes to VPP.
        let e = check("mss-clamp 198.18.0.0/15 1360", transit_dst, exempt).unwrap_err();
        assert!(e.contains("remote"), "{e}");
        // ...unless nothing allowlisted is left to divert to.
        check(
            "mss-clamp 198.18.0.0/15 1360",
            transit_dst,
            "  steer-exempt 192.0.2.0/24\n  steer-exempt 203.0.113.0/24\n",
        )
        .unwrap();

        // An unscoped clamp covers everything steered.
        let e = check("mss-clamp 1360", transit_dst, exempt).unwrap_err();
        assert!(e.contains("`mss-clamp 1360`"), "{e}");
        // An egress clamp counts only where VPP can send.
        let e = check("mss-clamp via eth2 1360", transit_dst, exempt).unwrap_err();
        assert!(e.contains("`mss-clamp via eth2 1360`"), "{e}");
        let e = check("mss-clamp via br1337 1360", transit_dst, exempt).unwrap_err();
        assert!(e.contains("via br1337"), "a device VPP delivers to: {e}");
        check("mss-clamp via wg0 1360", transit_dst, exempt).unwrap();
        check("mss-clamp 198.18.0.0/15 via wg0 1360", transit_dst, exempt).unwrap();

        // IPv6 is diverted by frame: any v6 clamp is lost to `v6-divert`.
        let v6_ports = "v6 on\n  port eth2 cores 1 steer on direction dst v6-divert untagged\n  \
                        port eth4 cores 1 steer off vlans 1337";
        let v6_clamp = "allow-prefix6 2001:db8::/32\n  mss-clamp 2001:db8::/48 1340";
        let e = check(v6_clamp, v6_ports, exempt).unwrap_err();
        assert!(e.contains("IPv6"), "{e}");
        check(v6_clamp, transit_dst, exempt).unwrap();
        // ...but only with a v6 allowlist: without one the fast path
        // clamps no IPv6, so there is nothing to lose.
        check("mss-clamp 2001:db8::/48 1340", v6_ports, exempt).unwrap();

        // A prefix tiled by local subnets is local, not remote.
        check(
            "local-prefix 192.0.3.0/24 via br1338\n  mss-clamp 192.0.2.0/23 1360",
            transit_dst,
            exempt,
        )
        .unwrap();
        // Exemptions covering every destination divert nothing.
        check("mss-clamp 1360", trunk_both, "  steer-exempt 0.0.0.0/0\n").unwrap();
        // `dry-run on` applies no clamp; `until-seeded` releases by itself.
        check("dry-run on\n  mss-clamp 1360", transit_dst, exempt).unwrap();
        check(
            "dry-run until-seeded\n  mss-clamp 1360",
            transit_dst,
            exempt,
        )
        .unwrap_err();
    }

    /// `mss-clamp vlan`: the grammar, its own rules, and the cover it
    /// gives a fast-path clamp the guard would otherwise refuse.
    #[test]
    fn a_vpp_mss_clamp_covers_a_local_prefix_on_its_vlan() {
        let parse = |l: &str| parse_module_directive(7, l).map_err(|e| format!("{e}"));
        assert_eq!(
            parse("mss-clamp vlan 1337 ip4 1360").unwrap(),
            ModuleDirective::VppMssClamp {
                vlan: 1337,
                ip4: Some(1360),
                ip6: None,
                line: 7
            }
        );
        assert_eq!(
            parse("mss-clamp vlan 10 ip6 1340 ip4 1360").unwrap(),
            ModuleDirective::VppMssClamp {
                vlan: 10,
                ip4: Some(1360),
                ip6: Some(1340),
                line: 7
            }
        );
        for (bad, why) in [
            ("mss-clamp vlan", "VLAN id"),
            ("mss-clamp vlan 0 ip4 1360", "1-4094"),
            ("mss-clamp vlan 4095 ip4 1360", "1-4094"),
            ("mss-clamp vlan 10", "no MSS"),
            ("mss-clamp vlan 10 1360", "`ip4` or `ip6`"),
            ("mss-clamp vlan 10 ip4", "needs an MSS"),
            ("mss-clamp vlan 10 ip4 87", "[88, 65495]"),
            ("mss-clamp vlan 10 ip4 1360 ip4 1300", "twice"),
        ] {
            let e = parse(bad).unwrap_err();
            assert!(e.contains(why), "`{bad}`: {e}");
        }
        // The fast path's forms are untouched.
        assert!(matches!(
            parse("mss-clamp 192.0.2.0/24 1360").unwrap(),
            ModuleDirective::MssClamp { .. }
        ));

        let check = |clamp: &str, ports: &str, vpp_extra: &str| {
            let cfg = format!(
                "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth2 generic\n  \
                 attach eth4 generic\n  allow-prefix 192.0.2.0/24\n  \
                 allow-prefix 203.0.113.0/24\n  local-prefix 192.0.2.0/24 via br1337\n  \
                 {clamp}\n\n\
                 module vpp-offload\n  loopback-address 198.51.100.254/32\n  {ports}\n  \
                 local-route 192.0.2.0/24 port eth4 vlan 1337\n  steer-exempt 192.0.2.0/24\n\
                 {vpp_extra}"
            );
            Config::parse(&cfg)
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };
        let trunk_both = "port eth2 cores 1 steer on direction dst\n  \
                          port eth4 cores 1 steer on vlans 1337 direction both";
        let clamp = "mss-clamp 192.0.2.0/24 1360";

        // The trunk steering both ways is refused without VPP's clamp...
        check(clamp, trunk_both, "").unwrap_err();
        // ...and allowed with it, at the same value or lower.
        check(clamp, trunk_both, "  mss-clamp vlan 1337 ip4 1360\n").unwrap();
        check(clamp, trunk_both, "  mss-clamp vlan 1337 ip4 1300\n").unwrap();
        // A higher value does not cover it, nor does another VLAN's clamp,
        // nor an IPv6-only one.
        let e = check(clamp, trunk_both, "  mss-clamp vlan 1337 ip4 1400\n").unwrap_err();
        assert!(
            e.contains("mss-clamp vlan <vid>"),
            "the remedy is named: {e}"
        );
        let other_vlan = "port eth2 cores 1 steer on direction dst\n  \
                          port eth4 cores 1 steer on vlans 1337,88 direction both";
        check(clamp, other_vlan, "  mss-clamp vlan 88 ip4 1360\n").unwrap_err();
        check(
            clamp,
            trunk_both,
            "  v6 on\n  mss-clamp vlan 1337 ip6 1340\n",
        )
        .unwrap_err();
        // A prefix outside the local-route is not covered by its VLAN.
        check(
            "mss-clamp 198.18.0.0/15 1360",
            trunk_both,
            "  mss-clamp vlan 1337 ip4 1360\n",
        )
        .unwrap_err();

        // The lines' own rules.
        let e = check(
            clamp,
            trunk_both,
            "  mss-clamp vlan 1337 ip4 1360\n  mss-clamp vlan 1337 ip4 1360\n",
        )
        .unwrap_err();
        assert!(e.contains("duplicate"), "{e}");
        let e = check(clamp, trunk_both, "  mss-clamp vlan 42 ip4 1360\n").unwrap_err();
        assert!(e.contains("no `port` line carries vlan 42"), "{e}");
        let e = check(clamp, trunk_both, "  mss-clamp vlan 1337 ip6 1340\n").unwrap_err();
        assert!(e.contains("`v6 on`"), "{e}");
        let e = check(
            clamp,
            other_vlan,
            "  mss-clamp vlan 1337 ip4 1360\n  mss-clamp vlan 88 ip4 1300\n",
        )
        .unwrap_err();
        assert!(e.contains("one IPv4 value"), "{e}");
        // `vlans all` carries every VLAN.
        let all = "port eth2 cores 1 steer on direction dst\n  \
                   port eth4 cores 1 steer on vlans all direction both";
        check(clamp, all, "  mss-clamp vlan 1337 ip4 1360\n").unwrap();
        // The last `v6` line wins, as the module reads it.
        let e = check(
            clamp,
            trunk_both,
            "  v6 on\n  v6 off\n  mss-clamp vlan 1337 ip4 1360 ip6 1340\n",
        )
        .unwrap_err();
        assert!(e.contains("`v6 on`"), "{e}");
        // Only vpp-offload reads the VLAN form.
        let e = check(
            "mss-clamp vlan 1337 ip4 1360",
            trunk_both,
            "  mss-clamp vlan 1337 ip4 1360\n",
        )
        .unwrap_err();
        assert!(e.contains("belongs in module vpp-offload"), "{e}");
    }

    /// dst steering into VPP without local delivery for a steerable
    /// local prefix is a 100%-inbound blackhole (the w20 shape), so it
    /// is a load-time refusal. Pure transit needs no local-routes.
    #[test]
    fn dst_direction_requires_local_route_coverage() {
        let fp = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                  attach eth4 generic\n  allow-prefix 192.0.2.0/24\n  \
                  local-prefix 192.0.2.0/24 via br1337\n\n";
        let vpp_base = "module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
                        port eth3 cores 1 steer on direction dst\n";

        // dst steering, steerable local prefix, no local-route: refused.
        let uncovered = format!("{fp}{vpp_base}  port eth4 cores 1 steer off vlans 1337\n");
        let e = Config::parse(&uncovered)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{e}").contains("not fully covered"), "{e}");

        // Same but covered: valid.
        let covered = format!(
            "{fp}{vpp_base}  port eth4 cores 1 steer off vlans 1337\n  \
             local-route 192.0.2.0/24 port eth4 vlan 1337\n"
        );
        Config::parse(&covered)
            .unwrap()
            .validate_vpp_offload()
            .unwrap();

        // Partial tiling: one /25 present, the other missing → refused;
        // both present → the pair covers the /24 and it is valid.
        let half = format!(
            "{fp}{vpp_base}  port eth4 cores 1 steer off vlans 88,1337\n  \
             local-route 192.0.2.0/25 port eth4 vlan 1337\n"
        );
        assert!(Config::parse(&half)
            .unwrap()
            .validate_vpp_offload()
            .is_err());
        let tiled = format!(
            "{fp}{vpp_base}  port eth4 cores 1 steer off vlans 88,1337\n  \
             local-route 192.0.2.0/25 port eth4 vlan 1337\n  \
             local-route 192.0.2.128/25 port eth4 vlan 88\n"
        );
        Config::parse(&tiled)
            .unwrap()
            .validate_vpp_offload()
            .unwrap();

        // src steering never needs coverage.
        let src = format!(
            "{fp}module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
             port eth3 cores 1 steer on direction src\n  port eth4 cores 1 steer off\n"
        );
        Config::parse(&src).unwrap().validate_vpp_offload().unwrap();

        // dst steering with no local prefix in the allowlist's path
        // (pure transit): nothing to cover, valid. The global default
        // direction (`both`) triggers coverage exactly like `dst`.
        let transit =
            "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                       allow-prefix 198.18.0.0/15\n\n\
                       module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
                       port eth3 cores 1 steer on\n";
        Config::parse(transit)
            .unwrap()
            .validate_vpp_offload()
            .unwrap();
    }

    #[test]
    fn vpp_sizing_directives_parse() {
        let s = "module vpp-offload\n  expected-routes 1200000\n  hugepages 8\n  vpp-binary /usr/bin/vpp\n";
        let c = Config::parse(s).unwrap();
        assert!(matches!(
            c.modules[0].directives[0],
            ModuleDirective::ExpectedRoutes(1_200_000)
        ));
        assert!(matches!(
            c.modules[0].directives[1],
            ModuleDirective::VppHugepages(8)
        ));
        assert!(Config::parse("module vpp-offload\n  expected-routes 0\n").is_err());
        assert!(Config::parse("module vpp-offload\n  hugepages 0\n").is_err());
    }

    #[test]
    fn v6_parses_on_and_off_and_nothing_else() {
        let c = Config::parse("module vpp-offload\n  v6 on\n").unwrap();
        assert!(matches!(
            c.modules[0].directives[0],
            ModuleDirective::VppV6(true)
        ));
        let c = Config::parse("module vpp-offload\n  v6 off\n").unwrap();
        assert!(matches!(
            c.modules[0].directives[0],
            ModuleDirective::VppV6(false)
        ));
        for bad in ["", "yes", "1", "on off"] {
            let s = format!("module vpp-offload\n  v6 {bad}\n");
            assert!(Config::parse(&s).is_err(), "`v6 {bad}` must be refused");
        }
    }

    /// `loopback-address6` takes one global unicast address, bare or as
    /// `/128`, and refuses every class an ICMPv6 error could not be
    /// sourced from — each refusal naming the class, so an operator who
    /// pasted a link-local from `ip -6 addr` learns why.
    #[test]
    fn loopback_address6_accepts_global_unicast_only() {
        let parse = |v: &str| {
            Config::parse(&format!("module vpp-offload\n  loopback-address6 {v}\n"))
                .map(|c| c.modules[0].directives[0].clone())
                .map_err(|e| e.to_string())
        };
        let want = ModuleDirective::VppLoopbackAddress6("2001:db8::1".parse().unwrap());
        assert_eq!(parse("2001:db8::1").unwrap(), want);
        assert_eq!(parse("2001:db8::1/128").unwrap(), want);
        // The edges of 2000::/3.
        assert!(parse("2000::1").is_ok());
        assert!(parse("3fff:ffff::1").is_ok());

        for (bad, class) in [
            ("fe80::1", "link-local"),
            ("ff02::1", "multicast"),
            ("fd00:db8::1", "unique-local"),
            ("fc00::1", "unique-local"),
            ("::", "unspecified"),
            ("::1", "loopback"),
            // Outside 2000::/3 and in none of the named classes: the
            // whitelist refuses what nobody listed.
            ("::ffff:192.0.2.1", "outside global unicast"),
            ("4000::1", "outside global unicast"),
            ("fec0::1", "outside global unicast"),
        ] {
            let e = parse(bad).expect_err(bad);
            assert!(
                e.contains(class),
                "`{bad}` should be refused as {class}: {e}"
            );
        }
        for bad in ["2001:db8::1/64", "2001:db8::/48", "192.0.2.1", "nope", ""] {
            assert!(parse(bad).is_err(), "should reject `{bad}`");
        }
        assert!(
            Config::parse("module vpp-offload\n  loopback-address6 2001:db8::1 2001:db8::2\n")
                .is_err()
        );
    }

    /// Cross-validation: `loopback-address6` needs `v6 on` and may appear
    /// once.
    #[test]
    fn loopback_address6_needs_v6_on_and_appears_once() {
        let base = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                    allow-prefix 192.0.2.0/24\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
                    port eth3 cores 1 steer off\n";
        let check = |body: &str| {
            Config::parse(&format!("{base}{body}"))
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };
        check("  v6 on\n  loopback-address6 2001:db8::1\n").unwrap();

        let e = check("  loopback-address6 2001:db8::1\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");
        let e = check("  v6 off\n  loopback-address6 2001:db8::1\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");

        let e =
            check("  v6 on\n  loopback-address6 2001:db8::1\n  loopback-address6 2001:db8::2\n")
                .unwrap_err();
        assert!(e.contains("2 `loopback-address6` lines"), "{e}");
    }

    /// `drift-accept6` parses a normalised, non-default IPv6 prefix and
    /// nothing else: host bits and `/0` are refused where the line is
    /// read, with the fix in the message.
    #[test]
    fn drift_accept6_parses_a_normalised_prefix_only() {
        let c = Config::parse("module vpp-offload\n  drift-accept6 2001:db8:100::/48\n").unwrap();
        assert_eq!(
            c.modules[0].directives[0],
            ModuleDirective::VppDriftAccept6 {
                prefix: v6("2001:db8:100::/48"),
                line: 2,
            }
        );
        // A /128 is a prefix too — one host route accepted.
        assert!(Config::parse("module vpp-offload\n  drift-accept6 2001:db8::1/128\n").is_ok());

        let refused = |arg: &str| {
            Config::parse(&format!("module vpp-offload\n  drift-accept6 {arg}\n"))
                .expect_err(arg)
                .to_string()
        };
        let e = refused("2001:db8:100::1/48");
        assert!(
            e.contains("host bits") && e.contains("2001:db8:100::/48"),
            "{e}"
        );
        let e = refused("::/0");
        assert!(e.contains("/0") && e.contains("v6-divert"), "{e}");
        for bad in [
            "192.0.2.0/24",
            "2001:db8::",
            "2001:db8::/129",
            "not-a-prefix",
        ] {
            refused(bad);
        }
        let e = refused("2001:db8::/32 2001:db8:1::/48");
        assert!(e.contains("exactly one argument"), "{e}");
    }

    /// Cross-validation: `drift-accept6` needs `v6 on` (the v6 half never
    /// runs without it) and refuses an exact duplicate; nested accepts
    /// are allowed.
    #[test]
    fn drift_accept6_needs_v6_on_and_refuses_duplicates() {
        let base = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                    allow-prefix 192.0.2.0/24\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
                    port eth3 cores 1 steer off\n";
        let check = |body: &str| {
            Config::parse(&format!("{base}{body}"))
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };
        check("  v6 on\n  drift-accept6 2001:db8::/32\n  drift-accept6 2001:db8:100::/48\n")
            .unwrap();

        let e = check("  drift-accept6 2001:db8::/32\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");
        let e = check("  v6 off\n  drift-accept6 2001:db8::/32\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");

        let e = check("  v6 on\n  drift-accept6 2001:db8::/32\n  drift-accept6 2001:db8::/32\n")
            .unwrap_err();
        assert!(e.contains("duplicate `drift-accept6 2001:db8::/32`"), "{e}");
    }

    /// `unresolvable-accept6` parses a normalised, non-default IPv6
    /// prefix and nothing else, repeatably: host bits and `/0` are
    /// refused where the line is read, with the fix in the message.
    #[test]
    fn unresolvable_accept6_parses_a_normalised_prefix_only() {
        let c = Config::parse(
            "module vpp-offload\n  unresolvable-accept6 2001:db8::/48\n  \
             unresolvable-accept6 2001:db8:5::/64\n",
        )
        .unwrap();
        assert_eq!(
            c.modules[0].directives,
            [
                ModuleDirective::VppUnresolvableAccept6 {
                    prefix: v6("2001:db8::/48"),
                    line: 2,
                },
                ModuleDirective::VppUnresolvableAccept6 {
                    prefix: v6("2001:db8:5::/64"),
                    line: 3,
                },
            ]
        );
        assert!(
            Config::parse("module vpp-offload\n  unresolvable-accept6 2001:db8::1/128\n").is_ok()
        );

        let refused = |arg: &str| {
            Config::parse(&format!(
                "module vpp-offload\n  unresolvable-accept6 {arg}\n"
            ))
            .expect_err(arg)
            .to_string()
        };
        let e = refused("2001:db8::1/48");
        assert!(
            e.contains("host bits") && e.contains("2001:db8::/48"),
            "{e}"
        );
        let e = refused("::/0");
        assert!(e.contains("/0") && e.contains("exactly"), "{e}");
        for bad in [
            "192.0.2.0/24",
            "2001:db8::",
            "2001:db8::/129",
            "not-a-prefix",
        ] {
            let e = refused(bad);
            assert!(e.contains("unresolvable-accept6"), "{e}");
        }
        let e = refused("2001:db8::/48 2001:db8:1::/48");
        assert!(e.contains("exactly one argument"), "{e}");
        let e = Config::parse("module vpp-offload\n  unresolvable-accept6\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("requires a value"), "{e}");
    }

    /// Cross-validation: `unresolvable-accept6` needs `v6 on` (no IPv6
    /// route reaches VPP without it) and refuses an exact duplicate;
    /// nested accepts, and the same prefix under `drift-accept6`, are
    /// allowed — each names a different route or finding.
    #[test]
    fn unresolvable_accept6_needs_v6_on_and_refuses_duplicates() {
        let base = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth3 generic\n  \
                    allow-prefix 192.0.2.0/24\n\n\
                    module vpp-offload\n  loopback-address 198.51.100.254/32\n  \
                    port eth3 cores 1 steer off\n";
        let check = |body: &str| {
            Config::parse(&format!("{base}{body}"))
                .unwrap()
                .validate_vpp_offload()
                .map_err(|e| format!("{e}"))
        };
        check(
            "  v6 on\n  unresolvable-accept6 2001:db8::/48\n  \
             unresolvable-accept6 2001:db8::/64\n  drift-accept6 2001:db8::/48\n",
        )
        .unwrap();

        let e = check("  unresolvable-accept6 2001:db8::/48\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");
        let e = check("  v6 off\n  unresolvable-accept6 2001:db8::/48\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");
        // The last `v6` line decides, as everywhere else.
        let e = check("  v6 on\n  v6 off\n  unresolvable-accept6 2001:db8::/48\n").unwrap_err();
        assert!(e.contains("needs `v6 on`"), "{e}");

        let e = check(
            "  v6 on\n  unresolvable-accept6 2001:db8::/48\n  unresolvable-accept6 2001:db8::/48\n",
        )
        .unwrap_err();
        assert!(
            e.contains("duplicate `unresolvable-accept6 2001:db8::/48`"),
            "{e}"
        );
    }

    #[test]
    fn steer_capacity_parses_within_its_bound() {
        let c = Config::parse("module vpp-offload\n  steer-capacity 64\n").unwrap();
        assert!(matches!(
            c.modules[0].directives[0],
            ModuleDirective::VppSteerCapacity(64)
        ));
        let max = format!("module vpp-offload\n  steer-capacity {VPP_MAX_STEER_CAPACITY}\n");
        assert!(Config::parse(&max).is_ok());
        for bad in ["0", "257", "-1", "lots", "64 128"] {
            let s = format!("module vpp-offload\n  steer-capacity {bad}\n");
            assert!(
                Config::parse(&s).is_err(),
                "`steer-capacity {bad}` must be refused"
            );
        }
    }

    #[test]
    fn vpp_offload_cross_validation() {
        // Membership-only (no steer) with a fast-path section: valid.
        let staging = "module fast-path\n  attach eth4 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n";
        Config::parse(staging)
            .unwrap()
            .validate_vpp_offload()
            .unwrap();

        // vpp-offload without fast-path: rejected.
        let orphan = "module vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n";
        assert!(Config::parse(orphan)
            .unwrap()
            .validate_vpp_offload()
            .is_err());

        // Steering without packetframe-fib: rejected.
        let no_cfib = "module fast-path\n  attach eth4 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer on\n";
        assert!(Config::parse(no_cfib)
            .unwrap()
            .validate_vpp_offload()
            .is_err());

        // Steering with a fast-path attach port missing membership: rejected.
        let missing_member = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth4 generic\n  attach eth5 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth5 cores 1 steer on\n";
        assert!(Config::parse(missing_member)
            .unwrap()
            .validate_vpp_offload()
            .is_err());

        // Full membership + steering + packetframe-fib: valid.
        let good = "module fast-path\n  forwarding-mode packetframe-fib\n  attach eth4 generic\n  attach eth5 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n  port eth5 cores 1 steer on\n";
        Config::parse(good).unwrap().validate_vpp_offload().unwrap();

        // Duplicate port line: rejected.
        let dup = "module fast-path\n  attach eth4 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n  port eth4 cores 2 steer off\n";
        assert!(Config::parse(dup).unwrap().validate_vpp_offload().is_err());

        // Empty section: rejected here, so `feasibility` and `run`
        // reach the same verdict on the same file.
        let empty = "module fast-path\n  attach eth4 generic\n\nmodule vpp-offload\n  loopback-address 198.51.100.1/32\n  expected-routes 100\n";
        let err = Config::parse(empty)
            .unwrap()
            .validate_vpp_offload()
            .unwrap_err();
        assert!(format!("{err}").contains("no `port` lines"), "{err}");
    }

    #[test]
    fn attach_bad_mode_errors() {
        let s = "module fast-path\n  attach eth0 weird\n";
        let e = Config::parse(s).unwrap_err();
        match e {
            ConfigError::Parse { line, message } => {
                assert_eq!(line, 2);
                assert!(message.contains("weird"), "msg was {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn bad_ipv4_prefix_errors() {
        let s = "module fast-path\n  allow-prefix 256.0.0.0/8\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { line: 2, .. }));
    }

    #[test]
    fn bad_ipv4_prefix_len_errors() {
        let s = "module fast-path\n  allow-prefix 10.0.0.0/40\n";
        let e = Config::parse(s).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("prefix length"), "msg was {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn circuit_breaker_rx_rejected_with_helpful_message() {
        let s = "module fast-path\n  circuit-breaker drop-ratio 0.01 of rx window 5s threshold 5\n";
        let e = Config::parse(s).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("rx"), "msg was {message}");
                assert!(message.contains("reserved") || message.contains("matched"));
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn circuit_breaker_bad_ratio_errors() {
        let s =
            "module fast-path\n  circuit-breaker drop-ratio 1.5 of matched window 5s threshold 5\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn circuit_breaker_bad_window_errors() {
        let s = "module fast-path\n  circuit-breaker drop-ratio 0.01 of matched window 5m threshold 5\n";
        let e = Config::parse(s).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("window"), "msg was {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    const REPLICA_BASE: &str = "\
module fast-path
  attach eth2 generic
  forwarding-mode packetframe-fib
  route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65000
";

    fn replicas_of(lines: &str) -> Result<Vec<RouteLedgerReplicaSpec>, String> {
        let c = Config::parse(&format!("{REPLICA_BASE}{lines}")).map_err(|e| e.to_string())?;
        c.validate_fast_path().map_err(|e| e.to_string())?;
        Ok(c.modules[0]
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::RouteLedgerReplica { spec, .. } => Some(spec.clone()),
                _ => None,
            })
            .collect())
    }

    #[test]
    fn route_ledger_replica_parses_both_roles() {
        let got = replicas_of(
            "  route-ledger-replica push 198.51.100.2:7179 key /etc/pf/replica.key\n  \
             route-ledger-replica listen [2001:db8::1]:7179 from 2001:db8::2 dir \
             /run/pf/replica key /etc/pf/replica.key\n",
        )
        .unwrap();
        assert_eq!(
            got,
            vec![
                RouteLedgerReplicaSpec::Push {
                    to: "198.51.100.2:7179".parse().unwrap(),
                    key: "/etc/pf/replica.key".into(),
                    every_secs: ROUTE_LEDGER_REPLICA_DEFAULT_EVERY_SECS,
                },
                RouteLedgerReplicaSpec::Listen {
                    on: "[2001:db8::1]:7179".parse().unwrap(),
                    from: "2001:db8::2".parse().unwrap(),
                    key: "/etc/pf/replica.key".into(),
                    dir: "/run/pf/replica".into(),
                },
            ]
        );
        let every =
            replicas_of("  route-ledger-replica push 198.51.100.2:7179 every 60 key /etc/pf/k\n")
                .unwrap();
        assert!(matches!(
            every[0],
            RouteLedgerReplicaSpec::Push { every_secs: 60, .. }
        ));
        // Absent: nothing replicates.
        assert!(replicas_of("").unwrap().is_empty());
    }

    #[test]
    fn route_ledger_replica_refuses_malformed_lines() {
        for (line, want) in [
            ("route-ledger-replica", "requires push or listen"),
            ("route-ledger-replica send 198.51.100.2:7179 key /k", "expects push or listen"),
            ("route-ledger-replica push", "requires <addr>:<port>"),
            ("route-ledger-replica push 198.51.100.2 key /k", "is not <addr>:<port>"),
            ("route-ledger-replica push 2001:db8::1:7179 key /k", "is not <addr>:<port>"),
            ("route-ledger-replica push 198.51.100.2:0 key /k", "port 0"),
            ("route-ledger-replica push 0.0.0.0:7179 key /k", "not the wildcard"),
            ("route-ledger-replica push 198.51.100.2:7179", "requires `key <path>`"),
            ("route-ledger-replica push 198.51.100.2:7179 key k", "absolute path"),
            ("route-ledger-replica push 198.51.100.2:7179 key /a/../k", "absolute path"),
            ("route-ledger-replica push 198.51.100.2:7179 key /k key /j", "given twice"),
            ("route-ledger-replica push 198.51.100.2:7179 key /k every 59", "out of range"),
            ("route-ledger-replica push 198.51.100.2:7179 key /k every 3601", "out of range"),
            ("route-ledger-replica push 198.51.100.2:7179 key /k every x", "whole seconds"),
            ("route-ledger-replica push 198.51.100.2:7179 key /k from 198.51.100.1", "no parameter `from`"),
            ("route-ledger-replica push 198.51.100.2:7179 key", "requires a value"),
            ("route-ledger-replica listen 198.51.100.1:7179 key /k dir /d", "requires `from <ip>`"),
            ("route-ledger-replica listen 198.51.100.1:7179 from 198.51.100.2 key /k", "requires `dir <path>`"),
            ("route-ledger-replica listen 198.51.100.1:7179 from x key /k dir /d", "expects an IP"),
            ("route-ledger-replica listen 198.51.100.1:7179 from 198.51.100.2 key /k dir /d every 60", "no parameter `every`"),
        ] {
            let e = replicas_of(&format!("  {line}\n")).unwrap_err();
            assert!(e.contains(want), "{line}: {e}");
        }
    }

    #[test]
    fn route_ledger_replica_takes_one_line_per_role() {
        let push = "  route-ledger-replica push 198.51.100.2:7179 key /k\n";
        let listen =
            "  route-ledger-replica listen 198.51.100.1:7179 from 198.51.100.2 key /k dir /d\n";
        assert_eq!(replicas_of(&format!("{push}{listen}")).unwrap().len(), 2);
        let e = replicas_of(&format!("{push}{push}")).unwrap_err();
        assert!(e.contains("duplicate `route-ledger-replica push`"), "{e}");
        let e = replicas_of(&format!("{listen}{listen}")).unwrap_err();
        assert!(e.contains("duplicate `route-ledger-replica listen`"), "{e}");
    }

    #[test]
    fn route_ledger_replica_needs_what_the_ledger_needs() {
        let push = "  route-ledger-replica push 198.51.100.2:7179 key /k\n";
        for bad in [
            format!("module fast-path\n  attach eth2 generic\n{push}"),
            format!(
                "module fast-path\n  attach eth2 generic\n  forwarding-mode compare\n  \
                 route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65000\n{push}"
            ),
            format!(
                "module fast-path\n  attach eth2 generic\n  forwarding-mode packetframe-fib\n{push}"
            ),
            format!("{REPLICA_BASE}  route-ledger off\n{push}"),
        ] {
            let e = Config::parse(&bad)
                .unwrap()
                .validate_fast_path()
                .unwrap_err();
            assert!(
                format!("{e}").contains("needs `forwarding-mode packetframe-fib`"),
                "{e}"
            );
        }
        // The interval must leave the replica young enough to adopt.
        let e = replicas_of(
            "  route-ledger on max-age 300\n  route-ledger-replica push 198.51.100.2:7179 key /k\n",
        )
        .unwrap_err();
        assert!(e.contains("shorter than `route-ledger max-age`"), "{e}");
        replicas_of(
            "  route-ledger on max-age 300\n  route-ledger-replica push 198.51.100.2:7179 key /k \
             every 120\n",
        )
        .unwrap();
    }

    #[test]
    fn dry_run_until_seeded_parses_and_needs_a_fib_and_a_route_source() {
        let ok = "\
module fast-path
  attach eth2 generic
  forwarding-mode packetframe-fib
  route-source bgp 127.0.0.1:1179 local-as 65000 peer-as 65000
  dry-run until-seeded
";
        let cfg = Config::parse(ok).unwrap();
        assert!(cfg.modules[0]
            .directives
            .contains(&ModuleDirective::DryRunUntilSeeded));
        cfg.validate_fast_path()
            .expect("packetframe-fib with a route source");

        for bad in [
            "module fast-path\n  attach eth2 generic\n  dry-run until-seeded\n",
            "module fast-path\n  attach eth2 generic\n  forwarding-mode packetframe-fib\n  dry-run until-seeded\n",
        ] {
            let e = Config::parse(bad).unwrap().validate_fast_path().unwrap_err();
            assert!(format!("{e}").contains("dry-run until-seeded"), "{e}");
        }
        // An explicit `on` or `off` needs neither.
        Config::parse("module fast-path\n  attach eth2 generic\n  dry-run on\n")
            .unwrap()
            .validate_fast_path()
            .unwrap();
    }

    /// BMP has no End-of-RIB, only a quiet period that can fall mid-dump,
    /// so with BMP only a completeness authority may let the hold go.
    #[test]
    fn dry_run_until_seeded_with_bmp_needs_a_completeness_authority() {
        let fp = "\
module fast-path
  attach eth2 generic
  allow-prefix 203.0.113.0/24
  forwarding-mode packetframe-fib
  route-source bmp 127.0.0.1:1179
  dry-run until-seeded
";
        let vpp = "
module vpp-offload
  loopback-address 198.51.100.1/32
  port eth2 cores 1 steer off
";
        let e = Config::parse(fp).unwrap().validate_fast_path().unwrap_err();
        assert!(format!("{e}").contains("route-source bmp"), "{e}");

        let none = fp.replace(
            "  dry-run until-seeded\n",
            "  integrity-authority none\n  dry-run until-seeded\n",
        );
        let e = Config::parse(&format!("{none}{vpp}"))
            .unwrap()
            .validate_fast_path()
            .unwrap_err();
        assert!(format!("{e}").contains("route-source bmp"), "{e}");

        Config::parse(&format!("{fp}{vpp}"))
            .unwrap()
            .validate_fast_path()
            .expect("vpp-offload with the default authority attests");
    }

    #[test]
    fn dry_run_bad_value_errors() {
        let s = "module fast-path\n  dry-run maybe\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { line: 2, .. }));
    }

    #[test]
    fn module_without_name_errors() {
        let s = "module\n";
        let e = Config::parse(s).unwrap_err();
        assert!(matches!(e, ConfigError::Parse { line: 1, .. }));
    }

    #[test]
    fn validate_interfaces_happy() {
        let td = TempDir::new("validate_ok");
        // Simulate /sys/class/net by creating the three iface directories.
        for iface in ["eth0", "eth1"] {
            fs::create_dir_all(td.path.join(iface)).unwrap();
        }
        let c = Config::parse(
            r#"
module fast-path
  attach eth0 native
  attach eth1 native
"#,
        )
        .unwrap();
        c.validate_interfaces_in(&td.path).expect("interfaces ok");
    }

    #[test]
    fn validate_interfaces_missing() {
        let td = TempDir::new("validate_missing");
        fs::create_dir_all(td.path.join("eth0")).unwrap();
        let c = Config::parse(
            r#"
module fast-path
  attach eth0 native
  attach eth99 native
"#,
        )
        .unwrap();
        let e = c.validate_interfaces_in(&td.path).unwrap_err();
        match e {
            ConfigError::InterfaceMissing { iface, .. } => assert_eq!(iface, "eth99"),
            other => panic!("expected InterfaceMissing, got {other:?}"),
        }
    }

    #[test]
    fn parses_ipv4_prefix() {
        let p: Ipv4Prefix = "10.0.0.0/8".parse().unwrap();
        assert_eq!(p.addr.octets(), [10, 0, 0, 0]);
        assert_eq!(p.prefix_len, 8);
    }

    #[test]
    fn parses_ipv6_prefix() {
        let p: Ipv6Prefix = "2001:db8::/48".parse().unwrap();
        assert_eq!(p.prefix_len, 48);
    }

    // --- Prefix containment helpers -------------------------------------
    //
    // These back `LocalPrefixSpec::contains` in the fast-path resolver
    // and `prefix_contains` in linux_impl, so the `/0` and `/max` cases
    // are guarding real shift-overflow traps, not hypotheticals.

    fn v4(s: &str) -> Ipv4Prefix {
        s.parse().expect("v4 prefix")
    }

    fn v6(s: &str) -> Ipv6Prefix {
        s.parse().expect("v6 prefix")
    }

    #[test]
    fn v4_contains_addr_basic() {
        let p = v4("192.0.2.64/26");
        assert!(p.contains_addr("192.0.2.64".parse().unwrap()));
        assert!(p.contains_addr("192.0.2.74".parse().unwrap()));
        assert!(p.contains_addr("192.0.2.127".parse().unwrap()));
        assert!(!p.contains_addr("192.0.2.128".parse().unwrap()));
        assert!(!p.contains_addr("192.0.2.63".parse().unwrap()));
    }

    #[test]
    fn v4_contains_addr_slash32_is_exact() {
        let p = v4("10.10.1.2/32");
        assert!(p.contains_addr("10.10.1.2".parse().unwrap()));
        assert!(!p.contains_addr("10.10.1.3".parse().unwrap()));
        assert!(!p.contains_addr("10.10.1.0".parse().unwrap()));
    }

    #[test]
    fn v4_contains_addr_slash0_matches_everything() {
        // Guards `!0u32 << 32`.
        let p = v4("0.0.0.0/0");
        assert!(p.contains_addr("1.2.3.4".parse().unwrap()));
        assert!(p.contains_addr("255.255.255.255".parse().unwrap()));
    }

    #[test]
    fn v4_contains_addr_ignores_declared_host_bits() {
        let p = v4("192.0.2.5/24");
        assert!(p.contains_addr("192.0.2.10".parse().unwrap()));
        assert_eq!(p.network(), "192.0.2.0".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn v6_contains_addr_basic() {
        let p = v6("2001:db8:0:1337::/64");
        assert!(p.contains_addr("2001:db8:0:1337::1".parse().unwrap()));
        assert!(p.contains_addr("2001:db8:0:1337:dead:beef::42".parse().unwrap()));
        assert!(!p.contains_addr("2001:db8:0:1338::1".parse().unwrap()));
        assert!(!p.contains_addr("2001:db8:1::1".parse().unwrap()));
    }

    #[test]
    fn v6_contains_addr_slash128_is_exact() {
        let p = v6("2001:db8::2/128");
        assert!(p.contains_addr("2001:db8::2".parse().unwrap()));
        assert!(!p.contains_addr("2001:db8::3".parse().unwrap()));
    }

    #[test]
    fn v6_contains_addr_slash0_matches_everything() {
        // Guards `!0u128 << 128`. In release that shift silently yields
        // `!0`, which would make `::/0` match only `::` — a quiet
        // wrong-answer rather than a panic.
        let p = v6("::/0");
        assert!(p.contains_addr("2001:db8::1".parse().unwrap()));
        assert!(p.contains_addr("::".parse().unwrap()));
        assert!(p.contains_addr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
    }

    #[test]
    fn v6_contains_addr_ignores_declared_host_bits() {
        let p = v6("2001:db8:0:1337::5/64");
        assert!(p.contains_addr("2001:db8:0:1337::10".parse().unwrap()));
        assert_eq!(
            p.network(),
            "2001:db8:0:1337::".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn contains_prefix_rejects_less_specific_inner() {
        // A /24 does not contain the /16 that covers it.
        assert!(!v4("10.1.0.0/24").contains_prefix(&v4("10.1.0.0/16")));
        assert!(v4("10.1.0.0/16").contains_prefix(&v4("10.1.0.0/24")));
        // Equal prefixes contain each other.
        assert!(v4("10.1.0.0/24").contains_prefix(&v4("10.1.0.0/24")));
        // Disjoint.
        assert!(!v4("10.1.0.0/16").contains_prefix(&v4("10.2.0.0/24")));
    }

    #[test]
    fn contains_prefix_v6() {
        assert!(v6("2001:db8::/48").contains_prefix(&v6("2001:db8:0:1337::/64")));
        assert!(!v6("2001:db8::/48").contains_prefix(&v6("2001:db8:1::/48")));
        assert!(!v6("2001:db8:0:1337::/64").contains_prefix(&v6("2001:db8::/48")));
        assert!(v6("::/0").contains_prefix(&v6("2001:db8::/32")));
    }

    // --- Option F config directive tests ---

    fn parse_module_body(body: &str) -> Result<ModuleSection, ConfigError> {
        let s = format!("module fast-path\n{body}");
        let mut c = Config::parse(&s)?;
        Ok(c.modules.remove(0))
    }

    #[test]
    fn forwarding_mode_accepts_every_spelling() {
        for (tok, expected) in [
            ("kernel-fib", ForwardingMode::KernelFib),
            ("packetframe-fib", ForwardingMode::PacketframeFib),
            ("compare", ForwardingMode::Compare),
            ("custom-fib", ForwardingMode::PacketframeFib),
        ] {
            let m = parse_module_body(&format!("  forwarding-mode {tok}\n")).unwrap();
            assert_eq!(
                m.directives.iter().find_map(|d| match d {
                    ModuleDirective::ForwardingMode(m) => Some(*m),
                    _ => None,
                }),
                Some(expected),
                "failed for {tok}"
            );
        }
    }

    #[test]
    fn forwarding_mode_rejects_unknown_value() {
        let e = parse_module_body("  forwarding-mode foo\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("foo"), "msg was {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    fn extract_route_source(s: &str) -> RouteSourceSpec {
        let m = parse_module_body(s).unwrap();
        m.directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::RouteSource(s) => Some(s.clone()),
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn route_source_bmp_parses_endpoint() {
        match extract_route_source("  route-source bmp 127.0.0.1:6543\n") {
            RouteSourceSpec::Bmp {
                addr,
                port,
                require_loc_rib,
                allow_remote,
                peer_from,
                peer_user,
            } => {
                assert_eq!(addr, "127.0.0.1");
                assert_eq!(port, 6543);
                assert!(!require_loc_rib, "default should be off");
                assert!(!allow_remote, "loopback default does not need opt-in");
                assert!(peer_from.is_empty());
                assert_eq!(peer_user, None, "no peer-user: the default accounts");
            }
            other => panic!("expected Bmp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bmp_ipv6_endpoint() {
        // rsplit_once(':') on `[::1]:6543` cleanly splits off the port.
        match extract_route_source("  route-source bmp [::1]:6543\n") {
            RouteSourceSpec::Bmp { addr, port, .. } => {
                assert_eq!(addr, "[::1]");
                assert_eq!(port, 6543);
            }
            other => panic!("expected Bmp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_peer_user_parses_for_both_kinds() {
        for (line, want) in [
            (
                "  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551 peer-user frr\n",
                "frr",
            ),
            (
                "  route-source bgp 127.0.0.1:1179 peer-user 124 local-as 65551 peer-as 65551\n",
                "124",
            ),
            (
                "  route-source bmp 127.0.0.1:6543 peer-user bird require-loc-rib\n",
                "bird",
            ),
            (
                "  route-source bmp 127.0.0.1:6543 require-loc-rib peer-user _bgp-d.1$\n",
                "_bgp-d.1$",
            ),
        ] {
            let got = match extract_route_source(line) {
                RouteSourceSpec::Bgp { peer_user, .. } | RouteSourceSpec::Bmp { peer_user, .. } => {
                    peer_user
                }
            };
            assert_eq!(got.as_deref(), Some(want), "{line}");
        }
    }

    #[test]
    fn route_source_peer_user_rejects_what_names_no_account() {
        for (tail, needle) in [
            ("peer-user", "requires"),
            ("peer-user frr peer-user bird", "duplicate"),
            ("peer-user 4294967296", "bad peer-user"),
            ("peer-user -frr", "bad peer-user"),
            ("peer-user fr/r", "bad peer-user"),
            (
                "peer-user aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bad peer-user",
            ),
        ] {
            for kind in [
                "bgp 127.0.0.1:1179 local-as 65551 peer-as 65551",
                "bmp 127.0.0.1:6543",
            ] {
                let body = format!("  route-source {kind} {tail}\n");
                match parse_module_body(&body).unwrap_err() {
                    ConfigError::Parse { message, .. } => {
                        assert!(message.contains(needle), "{body}: {message}")
                    }
                    other => panic!("{body}: expected a parse error, got {other:?}"),
                }
            }
        }
    }

    /// Who may connect is not whose routes arrive: a ledger written under
    /// one `peer-user` seeds a start under another.
    #[test]
    fn route_source_peer_user_is_not_ledger_identity() {
        let identity = |line: &str| extract_route_source(line).ledger_identity();
        assert_eq!(
            identity("  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551\n"),
            identity(
                "  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551 peer-user frr\n"
            ),
        );
        assert_eq!(
            identity("  route-source bmp 127.0.0.1:6543\n"),
            identity("  route-source bmp 127.0.0.1:6543 peer-user 0\n"),
        );
    }

    #[test]
    fn route_source_bmp_require_loc_rib_flag() {
        match extract_route_source("  route-source bmp 127.0.0.1:6543 require-loc-rib\n") {
            RouteSourceSpec::Bmp {
                require_loc_rib, ..
            } => assert!(require_loc_rib),
            other => panic!("expected Bmp, got {other:?}"),
        }
    }

    #[test]
    fn bmp_forwarding_requires_loc_rib_even_when_the_flag_is_omitted() {
        let bmp = "route-source bmp 127.0.0.1:6543";
        let strict = extract_route_source(&format!("{bmp} require-loc-rib"));
        let observational = extract_route_source(&format!("forwarding-mode compare\n{bmp}"));
        assert_ne!(observational.ledger_identity(), strict.ledger_identity());

        for mode in ["packetframe-fib", "custom-fib"] {
            for body in [
                format!("{bmp}\nforwarding-mode {mode}"),
                format!("forwarding-mode {mode}\n{bmp}"),
            ] {
                let source = extract_route_source(&body);
                assert_eq!(source, strict, "{body}");
                assert_eq!(source.ledger_identity(), strict.ledger_identity());
            }
        }
        assert_eq!(
            extract_route_source(&format!("forwarding-mode compare\n{bmp} require-loc-rib")),
            strict
        );
    }

    #[test]
    fn route_source_bmp_unknown_tail_flag_errors() {
        let e = parse_module_body("  route-source bmp 127.0.0.1:6543 require-pre-policy\n")
            .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("require-pre-policy") || message.contains("unknown tail"),
                    "msg was: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bmp_missing_port_errors() {
        let e = parse_module_body("  route-source bmp 127.0.0.1\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn route_source_unknown_kind_errors() {
        let e = parse_module_body("  route-source frr /run/frr/frr.fpm\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("frr") || message.contains("unknown"));
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_parses_full_form() {
        let s = "  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551 router-id 198.51.100.7\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp {
                addr,
                port,
                local_as,
                peer_as,
                router_id,
                allow_remote,
                peer_from,
                peer_ip,
                anyip,
                peer_user,
            } => {
                assert_eq!(peer_user, None, "no peer-user: the default accounts");
                assert_eq!(addr, "127.0.0.1");
                assert_eq!(port, 1179);
                assert_eq!(local_as, 65551);
                assert_eq!(peer_as, 65551);
                assert_eq!(router_id, Some("198.51.100.7".parse().unwrap()));
                assert!(!allow_remote, "loopback default does not need opt-in");
                assert!(peer_from.is_empty());
                assert!(peer_ip.is_none());
                assert!(!anyip, "anyip defaults off");
            }
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_router_id_optional() {
        let s = "  route-source bgp 127.0.0.1:1179 local-as 64512 peer-as 64512\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp { router_id, .. } => assert_eq!(router_id, None),
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_missing_local_as_errors() {
        let e = parse_module_body("  route-source bgp 127.0.0.1:1179 peer-as 65551\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("local-as"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_unknown_key_errors() {
        let e = parse_module_body(
            "  route-source bgp 127.0.0.1:1179 local-as 1 peer-as 2 hold-time 60\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("hold-time") || message.contains("unknown key"),
                    "msg was: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_bad_router_id_errors() {
        let e = parse_module_body(
            "  route-source bgp 127.0.0.1:1179 local-as 1 peer-as 2 router-id not-an-ip\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("router-id"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // --- Listener authorization (security audit slice 1) -----------

    #[test]
    fn route_source_bgp_non_loopback_requires_opt_in() {
        // Binding 0.0.0.0 without `allow-remote` is the failure mode
        // the audit (May 2026) flagged as Critical, any TCP-reachable
        // host could speak iBGP and inject routes. Reject at parse
        // time so the operator can't silently misconfigure into the
        // unsafe state.
        let e = parse_module_body("  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1\n")
            .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("not loopback") && message.contains("allow-remote"),
                    "msg was: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bmp_non_loopback_requires_opt_in() {
        let e = parse_module_body("  route-source bmp 192.0.2.5:6543\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("not loopback") && message.contains("allow-remote"),
                    "msg was: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_allow_remote_with_peer_from_parses() {
        let s = "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 allow-remote peer-from 10.0.0.0/24\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp {
                addr,
                allow_remote,
                peer_from,
                peer_ip,
                ..
            } => {
                assert_eq!(addr, "0.0.0.0");
                assert!(allow_remote);
                assert_eq!(peer_from.len(), 1);
                assert_eq!(peer_from[0], "10.0.0.0/24".parse::<ipnet::IpNet>().unwrap());
                assert!(peer_ip.is_none());
            }
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_allow_remote_multiple_peer_from_parses() {
        let s = "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 \
                 allow-remote peer-from 10.0.0.0/24 peer-from 10.1.0.0/16\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp { peer_from, .. } => {
                assert_eq!(peer_from.len(), 2);
            }
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bracketed_ipv4_rejected() {
        let e = parse_module_body("  route-source bgp [192.0.2.202]:1179 local-as 1 peer-as 1\n")
            .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("bracketed IPv4"), "got: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn duplicate_route_source_rejected() {
        let e = parse_module_body(
            "  route-source bmp 127.0.0.1:6543 require-loc-rib\n  \
             route-source bgp 127.0.0.1:1179 local-as 1 peer-as 1\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("duplicate `route-source`"),
                    "got: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_anyip_parses() {
        let s = "  route-source bgp 192.0.2.202:1179 local-as 65551 peer-as 65551 \
                 allow-remote peer-from 192.0.2.201/32 anyip\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp {
                addr,
                allow_remote,
                peer_from,
                anyip,
                ..
            } => {
                assert_eq!(addr, "192.0.2.202");
                assert!(allow_remote);
                assert_eq!(peer_from.len(), 1);
                assert!(anyip);
            }
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_anyip_without_allow_remote_errors() {
        // `anyip` on a loopback listen is doubly wrong (a loopback
        // address is never a phantom), and the allow-remote
        // requirement is what rejects it.
        let e = parse_module_body("  route-source bgp 127.0.0.1:1179 local-as 1 peer-as 1 anyip\n")
            .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("anyip"), "got: {message}");
                assert!(message.contains("allow-remote"), "got: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_anyip_non_unicast_listen_errors() {
        for addr in ["0.0.0.0", "224.0.0.9", "255.255.255.255"] {
            let e = parse_module_body(&format!(
                "  route-source bgp {addr}:1179 local-as 1 peer-as 1 \
                 allow-remote peer-from 10.0.0.1/32 anyip\n"
            ))
            .unwrap_err();
            match e {
                ConfigError::Parse { message, .. } => {
                    assert!(message.contains("unicast"), "addr {addr}: got {message}");
                }
                other => panic!("expected Parse for {addr}, got {other:?}"),
            }
        }
    }

    #[test]
    fn route_source_bgp_anyip_v6_listen_errors() {
        let e = parse_module_body(
            "  route-source bgp [2001:db8::2]:1179 local-as 1 peer-as 1 \
             allow-remote peer-from 2001:db8::1/128 anyip\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("IPv4"), "got: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_allow_remote_without_peer_from_errors() {
        let e = parse_module_body(
            "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 allow-remote\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("peer-from"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_peer_from_without_allow_remote_on_loopback_errors() {
        // Loopback listen + peer-from is a config contradiction, the
        // ACL has no work to do because all accepted connections come
        // from 127.x. Catching this at parse-time tells the operator
        // their intent is unclear before the daemon starts.
        let e = parse_module_body(
            "  route-source bgp 127.0.0.1:1179 local-as 1 peer-as 1 peer-from 10.0.0.0/24\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("peer-from"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_allow_remote_on_loopback_errors() {
        let e = parse_module_body(
            "  route-source bgp 127.0.0.1:1179 local-as 1 peer-as 1 allow-remote\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("allow-remote"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_peer_ip_pin_parses() {
        let s = "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 \
                 allow-remote peer-from 10.0.0.0/24 peer-ip 10.0.0.5\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bgp { peer_ip, .. } => {
                assert_eq!(peer_ip, Some("10.0.0.5".parse().unwrap()));
            }
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_bad_peer_from_errors() {
        let e = parse_module_body(
            "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 \
             allow-remote peer-from not-a-cidr\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("peer-from"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bgp_bad_peer_ip_errors() {
        let e = parse_module_body(
            "  route-source bgp 0.0.0.0:1179 local-as 1 peer-as 1 \
             allow-remote peer-from 10.0.0.0/24 peer-ip not-an-ip\n",
        )
        .unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("peer-ip"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn route_source_bmp_allow_remote_with_peer_from_parses() {
        let s =
            "  route-source bmp 0.0.0.0:6543 allow-remote peer-from 10.0.0.0/24 require-loc-rib\n";
        match extract_route_source(s) {
            RouteSourceSpec::Bmp {
                addr,
                require_loc_rib,
                allow_remote,
                peer_from,
                ..
            } => {
                assert_eq!(addr, "0.0.0.0");
                assert!(require_loc_rib);
                assert!(allow_remote);
                assert_eq!(peer_from.len(), 1);
            }
            other => panic!("expected Bmp, got {other:?}"),
        }
    }

    #[test]
    fn route_source_ipv6_loopback_accepts_default() {
        // The IPv6 loopback (::1) must round-trip the same as 127.x
        // a default-permissive bind that doesn't need allow-remote.
        match extract_route_source("  route-source bgp [::1]:1179 local-as 1 peer-as 1\n") {
            RouteSourceSpec::Bgp { addr, .. } => assert_eq!(addr, "[::1]"),
            other => panic!("expected Bgp, got {other:?}"),
        }
    }

    // --- Path validation (audit Slice 5) ----------------------------

    #[test]
    fn global_path_relative_rejected() {
        for key in ["metrics-textfile", "bpffs-root", "state-dir"] {
            let body = format!("global\n  {key} relative/path\n");
            let e = Config::parse(&body).unwrap_err();
            match e {
                ConfigError::Parse { message, .. } => {
                    assert!(
                        message.contains(key) && message.contains("relative"),
                        "{key} → {message}"
                    );
                }
                other => panic!("expected Parse for {key}, got {other:?}"),
            }
        }
    }

    #[test]
    fn global_path_traversal_rejected() {
        let body = "global\n  bpffs-root /sys/fs/bpf/../../../etc\n";
        let e = Config::parse(body).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains(".."), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // --- event-log ----------------------------------------------------

    #[test]
    fn event_log_defaults_under_the_state_dir() {
        let c = Config::parse("global\n  state-dir /srv/pf/state\n").unwrap();
        assert_eq!(c.global.event_log, EventLogTarget::Default);
        assert_eq!(
            c.global.event_log_path(),
            Some(PathBuf::from("/srv/pf/state/events.log"))
        );
        assert_eq!(c.global.event_log_max, crate::events::DEFAULT_MAX_BYTES);
        // No global section at all: still on, at the built-in state dir.
        let c = Config::parse("").unwrap();
        assert_eq!(
            c.global.event_log_path(),
            Some(PathBuf::from(DEFAULT_STATE_DIR).join("events.log"))
        );
    }

    #[test]
    fn event_log_path_off_and_max_parse() {
        let c = Config::parse(
            "global\n  event-log /persist/packetframe/events.log\n  event-log-max 512K\n",
        )
        .unwrap();
        assert_eq!(
            c.global.event_log_path(),
            Some(PathBuf::from("/persist/packetframe/events.log"))
        );
        assert_eq!(c.global.event_log_max, 512 * 1024);

        let c = Config::parse("global\n  event-log off\n").unwrap();
        assert_eq!(c.global.event_log, EventLogTarget::Off);
        assert_eq!(c.global.event_log_path(), None);

        for (tok, want) in [
            ("65536", 65_536u64),
            ("64k", 65_536),
            ("10M", 10 * 1024 * 1024),
            ("1G", 1024 * 1024 * 1024),
        ] {
            let c = Config::parse(&format!("global\n  event-log-max {tok}\n")).unwrap();
            assert_eq!(c.global.event_log_max, want, "{tok}");
        }
    }

    #[test]
    fn event_log_rejects_what_it_cannot_use() {
        for body in [
            "global\n  event-log\n",
            "global\n  event-log relative/events.log\n",
            "global\n  event-log /var/lib/../../etc/shadow\n",
            "global\n  event-log /var/lib/packetframe/\n",
            "global\n  event-log /a /b\n",
            "global\n  event-log-max\n",
            "global\n  event-log-max 10MB\n",
            "global\n  event-log-max -1\n",
            "global\n  event-log-max 1K\n",
            "global\n  event-log-max 2G\n",
            "global\n  event-log-max 99999999999999999999\n",
        ] {
            match Config::parse(body) {
                Err(ConfigError::Parse { message, .. }) => {
                    assert!(message.contains("event-log"), "{body:?} → {message}")
                }
                other => panic!("{body:?} should be refused, got {other:?}"),
            }
        }
    }

    // --- Iface name validation --------------------------------------

    #[test]
    fn attach_iface_with_slash_rejected() {
        let e = parse_module_body("  attach eth0/foo native\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("forbidden"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn attach_iface_too_long_rejected() {
        let too_long = "x".repeat(MAX_IFACE_LEN + 1);
        let e = parse_module_body(&format!("  attach {too_long} native\n")).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("IFNAMSIZ"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn attach_iface_double_dot_rejected() {
        let e = parse_module_body("  attach .. native\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("reserved"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn local_prefix_iface_sanitized() {
        let e = parse_module_body("  local-prefix 10.0.0.0/24 via has space\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                // "has space", the parser splits on whitespace so the
                // second token is `space`. Either error is acceptable;
                // they both flag a problem.
                assert!(
                    message.contains("local-prefix")
                        || message.contains("whitespace")
                        || message.contains("unknown tail flag"),
                    "msg was: {message}"
                );
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    // --- Config file size cap ---------------------------------------

    #[test]
    fn config_file_size_cap_rejects_runaway() {
        let td = TempDir::new("config_size_cap");
        let path = td.path.join("packetframe.conf");
        // Write > 1 MiB of comment lines.
        let big = "# pad\n".repeat(200_000);
        std::fs::write(&path, &big).unwrap();
        let e = Config::from_file(&path).unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("cap"), "msg was: {message}");
            }
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn fib_max_entries_parse_and_reject_zero() {
        let m = parse_module_body("  fib-v4-max-entries 1048576\n").unwrap();
        assert!(m.directives.iter().any(|d| matches!(
            d,
            ModuleDirective::FibSize(FibSizeDirective::FibV4MaxEntries(1048576))
        )));

        let e = parse_module_body("  fib-v4-max-entries 0\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => assert!(message.contains(">= 1")),
            other => panic!("expected Parse, got {other:?}"),
        }
    }

    #[test]
    fn ecmp_max_local_pref_parses_any_u32() {
        for (tok, want) in [("0", 0u32), ("100", 100), ("4294967295", u32::MAX)] {
            let s = format!("module fast-path\n  ecmp-max-local-pref {tok}\n");
            let c = Config::parse(&s).unwrap();
            match &c.modules[0].directives[0] {
                ModuleDirective::EcmpMaxLocalPref { local_pref, line } => {
                    assert_eq!((*local_pref, *line), (want, 2), "{tok}");
                }
                other => panic!("expected EcmpMaxLocalPref, got {other:?}"),
            }
        }
    }

    #[test]
    fn ecmp_max_local_pref_rejects_bad_values_and_duplicates() {
        for body in [
            "  ecmp-max-local-pref\n",
            "  ecmp-max-local-pref -1\n",
            "  ecmp-max-local-pref 4294967296\n",
            "  ecmp-max-local-pref 100 extra\n",
            "  ecmp-max-local-pref transit\n",
        ] {
            let e = parse_module_body(body).unwrap_err().to_string();
            assert!(e.contains("ecmp-max-local-pref"), "{body:?}: {e}");
        }
        let e = Config::parse(
            "module fast-path\n  ecmp-max-local-pref 100\n  ecmp-max-local-pref 140\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("duplicate `ecmp-max-local-pref` (first on line 2)"),
            "{e}"
        );
    }

    #[test]
    fn ecmp_default_hash_mode_parses_valid_widths() {
        for (tok, expected) in [
            ("3", EcmpHashMode::Three),
            ("4", EcmpHashMode::Four),
            ("5", EcmpHashMode::Five),
        ] {
            let m = parse_module_body(&format!("  ecmp-default-hash-mode {tok}\n")).unwrap();
            assert_eq!(
                m.directives.iter().find_map(|d| match d {
                    ModuleDirective::EcmpDefaultHashMode(m) => Some(*m),
                    _ => None,
                }),
                Some(expected)
            );
        }
    }

    #[test]
    fn ecmp_default_hash_mode_rejects_other_widths() {
        let e = parse_module_body("  ecmp-default-hash-mode 6\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    // --- local-prefix (v0.2.1; SPEC.md §4.11 connected fast-path) ---

    fn extract_local_prefixes(body: &str) -> Vec<(Ipv4Prefix, String)> {
        let m = parse_module_body(body).expect("parse");
        m.directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::LocalPrefix { cidr, iface, .. } => Some((*cidr, iface.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn local_prefix_parses_basic_form() {
        let lp = extract_local_prefixes("  local-prefix 192.0.2.0/24 via br1337\n");
        assert_eq!(lp.len(), 1);
        let (cidr, iface) = &lp[0];
        assert_eq!(cidr.addr, "192.0.2.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(cidr.prefix_len, 24);
        assert_eq!(iface, "br1337");
    }

    #[test]
    fn local_prefix_multiple_directives_accumulate() {
        let body = "  local-prefix 192.0.2.0/24 via br1337\n\
                    local-prefix 198.51.100.0/24 via br88\n\
                    local-prefix 10.10.1.0/24 via br0\n";
        let lp = extract_local_prefixes(body);
        assert_eq!(lp.len(), 3);
        let ifaces: Vec<&str> = lp.iter().map(|(_, i)| i.as_str()).collect();
        assert_eq!(ifaces, vec!["br1337", "br88", "br0"]);
    }

    #[test]
    fn local_prefix_missing_via_keyword_errors() {
        let e = parse_module_body("  local-prefix 192.0.2.0/24 br1337\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("expected `via`"), "message was: {message}");
            }
            _ => panic!("expected Parse error, got {e:?}"),
        }
    }

    #[test]
    fn local_prefix_missing_iface_errors() {
        let e = parse_module_body("  local-prefix 192.0.2.0/24 via\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn local_prefix_missing_cidr_errors() {
        let e = parse_module_body("  local-prefix\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn local_prefix_extra_arg_errors() {
        let e = parse_module_body("  local-prefix 192.0.2.0/24 via br1337 garbage\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("unknown tail flag"), "msg: {message}");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn local_prefix_bad_cidr_errors() {
        let e = parse_module_body("  local-prefix 192.0.2.0 via br1337\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn local_prefix_arp_scavenge_flag_parses() {
        let m = parse_module_body("  local-prefix 192.0.2.0/24 via br1337 arp-scavenge\n")
            .expect("parse");
        let lp = m
            .directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::LocalPrefix {
                    cidr,
                    iface,
                    arp_scavenge,
                    ..
                } => Some((*cidr, iface.clone(), *arp_scavenge)),
                _ => None,
            })
            .expect("local-prefix");
        assert_eq!(lp.0.prefix_len, 24);
        assert_eq!(lp.1, "br1337");
        assert!(lp.2, "arp-scavenge flag should be set");
    }

    #[test]
    fn local_prefix_arp_scavenge_omitted_defaults_off() {
        let m = parse_module_body("  local-prefix 192.0.2.0/24 via br1337\n").expect("parse");
        let arp = m.directives.iter().find_map(|d| match d {
            ModuleDirective::LocalPrefix { arp_scavenge, .. } => Some(*arp_scavenge),
            _ => None,
        });
        assert_eq!(arp, Some(false));
    }

    #[test]
    fn local_prefix_arp_scavenge_rejects_oversized_prefix() {
        // /16 = 65K hosts, way over the /22 = 1024 cap.
        let e = parse_module_body("  local-prefix 10.0.0.0/16 via br0 arp-scavenge\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(
                    message.contains("requires prefix_len >= 22"),
                    "msg: {message}"
                );
            }
            _ => panic!(),
        }
    }

    #[test]
    fn local_prefix_arp_scavenge_accepts_slash22_boundary() {
        // /22 = 1024 hosts is the boundary, should be allowed.
        let m =
            parse_module_body("  local-prefix 10.0.0.0/22 via br0 arp-scavenge\n").expect("parse");
        assert_eq!(m.directives.len(), 1);
    }

    #[test]
    fn local_prefix_iface_validated_against_sysfs() {
        // Same machinery as `attach`: a non-existent iface in a
        // local-prefix directive must fail validate_interfaces_in.
        let dir = std::env::temp_dir().join(format!(
            "pf-cfg-local-prefix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("br1337")).unwrap();
        // Note: br88 is deliberately missing.
        let cfg = Config::parse(
            "module fast-path\n  attach br1337 generic\n  \
             local-prefix 192.0.2.0/24 via br1337\n  \
             local-prefix 198.51.100.0/24 via br88\n",
        )
        .expect("parse ok; validation runs separately");
        let err = cfg.validate_interfaces_in(&dir).unwrap_err();
        match err {
            ConfigError::InterfaceMissing { iface, .. } => {
                assert_eq!(iface, "br88");
            }
            other => panic!("expected InterfaceMissing, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- local-prefix6 (IPv6 connected fast-path) ------------------------

    fn extract_local_prefixes6(body: &str) -> Vec<(Ipv6Prefix, String)> {
        let m = parse_module_body(body).expect("parse");
        m.directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::LocalPrefix6 { cidr, iface, .. } => Some((*cidr, iface.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn local_prefix6_parses_basic_form() {
        let lp = extract_local_prefixes6("  local-prefix6 2001:db8:0:1337::/64 via br1337\n");
        assert_eq!(lp.len(), 1);
        assert_eq!(
            lp[0].0.addr,
            "2001:db8:0:1337::".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(lp[0].0.prefix_len, 64);
        assert_eq!(lp[0].1, "br1337");
    }

    #[test]
    fn local_prefix6_multiple_directives_accumulate() {
        let body = "  local-prefix6 2001:db8:0:1337::/64 via br1337\n\
                    local-prefix6 2001:db8:0:88::/64 via br88\n\
                    local-prefix6 fd00:1::/64 via br0\n";
        let lp = extract_local_prefixes6(body);
        assert_eq!(lp.len(), 3);
        let ifaces: Vec<&str> = lp.iter().map(|(_, i)| i.as_str()).collect();
        assert_eq!(ifaces, ["br1337", "br88", "br0"]);
    }

    #[test]
    fn local_prefix6_unique_local_is_allowed() {
        // fc00::/7 is a legitimate connected segment; only the classes
        // that can never be forwarded are rejected.
        let lp = extract_local_prefixes6("  local-prefix6 fd00:1234::/64 via br0\n");
        assert_eq!(lp.len(), 1);
    }

    #[test]
    fn local_prefix6_and_v4_coexist_without_cross_contamination() {
        let body = "  local-prefix 192.0.2.0/24 via br1337\n\
                    local-prefix6 2001:db8:0:1337::/64 via br1337\n";
        let v4 = extract_local_prefixes(body);
        let v6 = extract_local_prefixes6(body);
        assert_eq!(v4.len(), 1, "v4 extractor must see only the v4 directive");
        assert_eq!(v6.len(), 1, "v6 extractor must see only the v6 directive");
        assert_eq!(v4[0].0.prefix_len, 24);
        assert_eq!(v6[0].0.prefix_len, 64);
    }

    #[test]
    fn local_prefix6_rejects_default_route() {
        // The highest-value rejection: ::/0 would harvest the entire
        // neighbour table, multicast and link-local included.
        let e = parse_module_body("  local-prefix6 ::/0 via br0\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("::/0"), "got: {msg}");
    }

    #[test]
    fn local_prefix6_rejects_multicast_prefix() {
        for cidr in ["ff00::/8", "ff02::/16", "ff02::1/128"] {
            let e = parse_module_body(&format!("  local-prefix6 {cidr} via br0\n")).unwrap_err();
            let msg = format!("{e}");
            assert!(msg.contains("multicast"), "{cidr} -> {msg}");
        }
    }

    #[test]
    fn local_prefix6_rejects_link_local_prefix() {
        for cidr in ["fe80::/10", "fe80::/64", "fe80::1/128"] {
            let e = parse_module_body(&format!("  local-prefix6 {cidr} via br0\n")).unwrap_err();
            let msg = format!("{e}");
            assert!(msg.contains("link-local"), "{cidr} -> {msg}");
        }
    }

    #[test]
    fn local_prefix6_rejects_unspecified_loopback_and_ipv4_mapped() {
        for (cidr, needle) in [
            ("::/128", "unspecified"),
            ("::1/128", "loopback"),
            ("::ffff:0:0/96", "IPv4-mapped"),
        ] {
            let e = parse_module_body(&format!("  local-prefix6 {cidr} via br0\n")).unwrap_err();
            let msg = format!("{e}");
            assert!(msg.contains(needle), "{cidr} -> {msg}");
        }
    }

    #[test]
    fn local_prefix6_rejects_arp_scavenge_with_reason() {
        let e = parse_module_body("  local-prefix6 2001:db8:0:1337::/64 via br0 arp-scavenge\n")
            .unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("IPv4-only"), "got: {msg}");
        assert!(msg.contains("not enumerable"), "got: {msg}");
    }

    #[test]
    fn local_prefix6_missing_via_keyword_errors() {
        let e = parse_module_body("  local-prefix6 2001:db8::/48 br0\n").unwrap_err();
        assert!(format!("{e}").contains("expected `via`"));
    }

    #[test]
    fn local_prefix6_missing_iface_errors() {
        let e = parse_module_body("  local-prefix6 2001:db8::/48 via\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn local_prefix6_missing_cidr_errors() {
        let e = parse_module_body("  local-prefix6\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn local_prefix6_unknown_tail_flag_errors() {
        let e = parse_module_body("  local-prefix6 2001:db8::/48 via br0 garbage\n").unwrap_err();
        assert!(format!("{e}").contains("unknown tail flag"));
    }

    #[test]
    fn local_prefix6_iface_sanitized() {
        let e = parse_module_body("  local-prefix6 2001:db8::/48 via has space\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    /// Regression guard for the paired-keyword design. A malformed v6
    /// CIDR must still surface the precise `FromStr` diagnostic; a
    /// try-v4-then-v6 polymorphic parser would collapse both into a
    /// generic "cannot parse as IPv4 or IPv6".
    #[test]
    fn local_prefix6_bad_cidr_surfaces_precise_error() {
        let e = parse_module_body("  local-prefix6 2001:db8::gg/64 via br0\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("bad IPv6"), "got: {msg}");

        let e = parse_module_body("  local-prefix6 2001:db8::/129 via br0\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("0..=128"), "got: {msg}");
    }

    #[test]
    fn local_prefix_family_mismatch_hints_at_other_directive() {
        // v6 CIDR under the v4 keyword.
        let e = parse_module_body("  local-prefix 2001:db8::/48 via br0\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("local-prefix6"), "got: {msg}");

        // v4 CIDR under the v6 keyword.
        let e = parse_module_body("  local-prefix6 192.0.2.0/24 via br0\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("did you mean `local-prefix`"), "got: {msg}");
    }

    #[test]
    fn local_prefix6_iface_validated_against_sysfs() {
        let dir = std::env::temp_dir().join(format!(
            "pf-cfg-local-prefix6-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("br1337")).unwrap();
        // Note: br88 is deliberately missing.
        let cfg = Config::parse(
            "module fast-path\n  attach br1337 generic\n  \
             local-prefix6 2001:db8:0:1337::/64 via br1337\n  \
             local-prefix6 2001:db8:0:88::/64 via br88\n",
        )
        .expect("parse ok; validation runs separately");
        let err = cfg.validate_interfaces_in(&dir).unwrap_err();
        match err {
            ConfigError::InterfaceMissing { iface, .. } => assert_eq!(iface, "br88"),
            other => panic!("expected InterfaceMissing, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_harvestable_v6_rejects_non_global_unicast() {
        for a in [
            "ff02::1",
            "ff02::2",
            "ff02::1:ff00:1", // solicited-node
            "ff05::c",
            "fe80::1",
            "fe80::200:5eff:fe00:1",
            "::",
            "::1",
            "::ffff:192.0.2.1",
        ] {
            assert!(
                !is_harvestable_v6(a.parse().unwrap()),
                "{a} must not be harvestable"
            );
        }
        for a in [
            "2001:db8:0:1337::42",
            "2001:db8:0:1337::", // subnet-router anycast: a real address
            "2001:db8::1",
            "fd00:1::1", // unique-local is fine
        ] {
            assert!(
                is_harvestable_v6(a.parse().unwrap()),
                "{a} must be harvestable"
            );
        }
    }

    /// The per-address gate and the parse-time class table must agree,
    /// or a prefix could pass validation and then have every address
    /// inside it filtered at emission (or vice versa).
    #[test]
    fn harvestable_gate_agrees_with_forbidden_class_table() {
        for (class, reason) in FORBIDDEN_V6_CLASSES {
            assert!(
                !is_harvestable_v6(class.addr),
                "{reason}: class network address should be rejected by is_harvestable_v6"
            );
        }
    }

    // --- uncovered_local_prefix_warnings ---------------------------------

    fn warnings_for(body: &str) -> Vec<String> {
        let m = parse_module_body(body).expect("parse");
        uncovered_local_prefix_warnings(&m.directives)
    }

    #[test]
    fn covered_local_prefixes_produce_no_warnings() {
        let w = warnings_for(
            "  allow-prefix 192.0.2.0/24\n\
             allow-prefix6 2001:db8::/48\n\
             local-prefix 192.0.2.0/24 via br1337\n\
             local-prefix6 2001:db8:0:1337::/64 via br1337\n",
        );
        assert!(w.is_empty(), "unexpected warnings: {w:?}");
    }

    /// The exact production slip this exists for: the operator carried
    /// over the v4 pair but declared only half of the v6 pair.
    #[test]
    fn local_prefix6_without_allow_prefix6_warns() {
        let w = warnings_for(
            "  allow-prefix 192.0.2.0/24\n\
             local-prefix 192.0.2.0/24 via br1337\n\
             local-prefix6 2001:db8:0:1337::/64 via br1337\n",
        );
        assert_eq!(w.len(), 1, "got: {w:?}");
        assert!(w[0].contains("local-prefix6"), "got: {}", w[0]);
        assert!(w[0].contains("allow-prefix6"), "got: {}", w[0]);
    }

    #[test]
    fn local_prefix_v4_without_allow_warns() {
        let w = warnings_for("  local-prefix 198.51.100.0/24 via br88\n");
        assert_eq!(w.len(), 1, "got: {w:?}");
        assert!(
            w[0].contains("local-prefix 198.51.100.0/24"),
            "got: {}",
            w[0]
        );
    }

    #[test]
    fn cross_family_allow_does_not_cover() {
        // A v4 allowlist must not silence the v6 warning or vice versa.
        let w = warnings_for(
            "  allow-prefix6 2001:db8::/48\n\
             local-prefix 192.0.2.0/24 via br1337\n",
        );
        assert_eq!(w.len(), 1, "got: {w:?}");
    }

    #[test]
    fn overlap_counts_even_when_allow_is_narrower() {
        // An allow entry narrower than the local prefix still means the
        // operator wired the two together; only zero overlap warns.
        let w = warnings_for(
            "  allow-prefix 192.0.2.128/25\n\
             local-prefix 192.0.2.0/24 via br1337\n",
        );
        assert!(w.is_empty(), "narrower allow overlaps, no warn: {w:?}");
    }

    /// The reworded line must not tell the operator the prefix is unused
    /// or push them to allowlist it: a reply-only local-prefix is a
    /// deliberate configuration (the one-way fast-path fix).
    #[test]
    fn uncovered_local_prefix_warning_describes_the_reply_leg() {
        let w = warnings_for(
            "  allow-prefix 198.51.100.0/24\n\
             allow-prefix6 2001:db8:1::/48\n\
             local-prefix 198.51.100.0/24 via br1337\n\
             local-prefix 192.0.2.0/24 via br20\n\
             local-prefix6 2001:db8:2::/64 via br20\n",
        );
        assert_eq!(w.len(), 2, "got: {w:?}");
        for line in &w {
            assert!(!line.contains("never be used"), "got: {line}");
            assert!(line.contains("other end is allowlisted"), "got: {line}");
            assert!(line.contains("source or destination"), "got: {line}");
            assert!(line.contains("reply-only"), "got: {line}");
        }
        assert!(
            w[0].starts_with("local-prefix 192.0.2.0/24 via br20"),
            "got: {}",
            w[0]
        );
        assert!(w[0].contains("/32s"), "got: {}", w[0]);
        assert!(
            w[1].starts_with("local-prefix6 2001:db8:2::/64 via br20"),
            "got: {}",
            w[1]
        );
        assert!(w[1].contains("/128s"), "got: {}", w[1]);
        assert!(w[1].contains("does not cover v6"), "got: {}", w[1]);
    }

    // --- one_way_fast_path_routes -----------------------------------------

    fn kv4(s: &str) -> crate::fib::IpPrefix {
        let (a, l) = s.split_once('/').unwrap();
        crate::fib::IpPrefix::V4 {
            addr: a.parse::<Ipv4Addr>().unwrap().octets(),
            prefix_len: l.parse().unwrap(),
        }
    }

    fn kv6(s: &str) -> crate::fib::IpPrefix {
        let (a, l) = s.split_once('/').unwrap();
        crate::fib::IpPrefix::V6 {
            addr: a.parse::<Ipv6Addr>().unwrap().octets(),
            prefix_len: l.parse().unwrap(),
        }
    }

    fn one_way_for(body: &str, kernel: &[crate::fib::IpPrefix]) -> Vec<crate::fib::IpPrefix> {
        let m = parse_module_body(body).expect("parse");
        one_way_fast_path_routes(&m.directives, kernel)
    }

    /// The reference deployment's case: an allowlisted customer
    /// local-prefix, and an internal VLAN the feed delivers as a
    /// connected route with an unresolvable next hop and no local-prefix.
    #[test]
    fn one_way_names_the_uncovered_connected_route() {
        let kernel = [kv4("198.51.100.0/24"), kv4("192.0.2.0/24")];
        let got = one_way_for(
            "  allow-prefix 198.51.100.0/24\n\
             local-prefix 198.51.100.0/24 via br1337\n",
            &kernel,
        );
        assert_eq!(got, vec![kv4("192.0.2.0/24")]);
    }

    /// The operator fix: a local-prefix for the internal VLAN, with no
    /// allow-prefix of its own, clears it.
    #[test]
    fn one_way_cleared_by_a_reply_only_local_prefix() {
        let kernel = [kv4("198.51.100.0/24"), kv4("192.0.2.0/24")];
        let got = one_way_for(
            "  allow-prefix 198.51.100.0/24\n\
             local-prefix 198.51.100.0/24 via br1337\n\
             local-prefix 192.0.2.0/24 via br20\n",
            &kernel,
        );
        assert!(got.is_empty(), "got: {got:?}");
    }

    /// No allowlisted local-prefix: nothing takes the other direction's
    /// host route, so both go through the kernel and nothing is one-way.
    #[test]
    fn one_way_silent_without_an_allowlisted_local_prefix() {
        let kernel = [kv4("192.0.2.0/24")];
        // A local-prefix that is not allowlisted does not arm it.
        assert!(one_way_for("  local-prefix 198.51.100.0/24 via br1337\n", &kernel).is_empty());
        // Nor does an allow-prefix with no local-prefix.
        assert!(one_way_for("  allow-prefix 198.51.100.0/24\n", &kernel).is_empty());
        // Nor anything at all.
        assert!(one_way_for("  forwarding-mode packetframe-fib\n", &kernel).is_empty());
    }

    /// Each family is armed by its own allowlisted local-prefix: the v4
    /// host routes give no v6 flow a fast direction, and vice versa.
    #[test]
    fn one_way_is_per_family() {
        let kernel = [kv4("192.0.2.0/24"), kv6("2001:db8:20::/64")];
        let v4_only = one_way_for(
            "  allow-prefix 198.51.100.0/24\n\
             local-prefix 198.51.100.0/24 via br1337\n",
            &kernel,
        );
        assert_eq!(v4_only, vec![kv4("192.0.2.0/24")]);
        let v6_only = one_way_for(
            "  allow-prefix6 2001:db8:1::/48\n\
             local-prefix6 2001:db8:1:1337::/64 via br1337\n",
            &kernel,
        );
        assert_eq!(v6_only, vec![kv6("2001:db8:20::/64")]);
        let both = one_way_for(
            "  allow-prefix 198.51.100.0/24\n\
             allow-prefix6 2001:db8:1::/48\n\
             local-prefix 198.51.100.0/24 via br1337\n\
             local-prefix6 2001:db8:1:1337::/64 via br1337\n\
             local-prefix6 2001:db8:20::/64 via br20\n",
            &kernel,
        );
        assert_eq!(both, vec![kv4("192.0.2.0/24")]);
    }

    /// A narrower local-prefix inside the connected route leaves the
    /// rest of it one-way; a wider one covers it.
    #[test]
    fn one_way_needs_whole_coverage() {
        let kernel = [kv4("192.0.2.0/24")];
        let base = "  allow-prefix 198.51.100.0/24\n\
                    local-prefix 198.51.100.0/24 via br1337\n";
        let narrower = format!("{base}  local-prefix 192.0.2.0/25 via br20\n");
        assert_eq!(one_way_for(&narrower, &kernel), vec![kv4("192.0.2.0/24")]);
        let wider = format!("{base}  local-prefix 192.0.2.0/23 via br20\n");
        assert!(one_way_for(&wider, &kernel).is_empty());
    }

    /// The allowlisted local-prefix's own connected route is covered by
    /// itself and is never reported.
    #[test]
    fn one_way_skips_the_allowlisted_prefix_itself() {
        let kernel = [kv4("198.51.100.0/24")];
        assert!(one_way_for(
            "  allow-prefix 198.51.100.0/24\n\
             local-prefix 198.51.100.0/24 via br1337\n",
            &kernel,
        )
        .is_empty());
    }

    // --- wan-egress ---

    fn wan_egress_of(body: &str) -> (Vec<Ipv4Prefix>, Vec<Ipv4Prefix>) {
        let m = parse_module_body(body).expect("parse");
        m.directives
            .iter()
            .find_map(|d| match d {
                ModuleDirective::WanEgress { sources, keep, .. } => {
                    Some((sources.clone(), keep.clone()))
                }
                _ => None,
            })
            .expect("a wan-egress directive")
    }

    fn wan_egress_err(body: &str) -> String {
        match parse_module_body(body).unwrap_err() {
            ConfigError::Parse { message, .. } => message,
            other => panic!("expected a parse error, got {other:?}"),
        }
    }

    fn p4(s: &str) -> Ipv4Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn wan_egress_parses_sources_and_keep() {
        let (sources, keep) =
            wan_egress_of("  wan-egress from 198.18.0.0/24 from 198.18.1.0/24 keep 192.0.2.0/24\n");
        assert_eq!(sources, vec![p4("198.18.0.0/24"), p4("198.18.1.0/24")]);
        assert_eq!(keep, vec![p4("192.0.2.0/24")]);
    }

    #[test]
    fn wan_egress_keep_is_optional() {
        let (sources, keep) = wan_egress_of("  wan-egress from 198.18.0.0/15\n");
        assert_eq!(sources, vec![p4("198.18.0.0/15")]);
        assert!(
            keep.is_empty(),
            "explicit keep only; defaults are fast-path's"
        );
    }

    #[test]
    fn wan_egress_refusals() {
        for (body, needle) in [
            ("  wan-egress\n", "at least one `from"),
            ("  wan-egress keep 192.0.2.0/24\n", "at least one `from"),
            ("  wan-egress from\n", "requires an IPv4 CIDR"),
            (
                "  wan-egress from 198.18.0.0/24 keep\n",
                "requires an IPv4 CIDR",
            ),
            (
                "  wan-egress to 198.18.0.0/24\n",
                "expected `from` or `keep`",
            ),
            ("  wan-egress from 2001:db8::/32\n", "IPv4 only"),
            (
                "  wan-egress from 198.18.0.0/24 keep 2001:db8::/32\n",
                "IPv4 only",
            ),
            ("  wan-egress from 198.18.0.0\n", "expected CIDR"),
            ("  wan-egress from 0.0.0.0/0\n", "every source"),
            ("  wan-egress from 198.18.0.0/24 keep 0.0.0.0/0\n", "no-op"),
        ] {
            let msg = wan_egress_err(body);
            assert!(msg.contains(needle), "{body:?}: got {msg}");
        }
    }

    #[test]
    fn wan_egress_second_line_is_refused() {
        let msg =
            wan_egress_err("  wan-egress from 198.18.0.0/24\n  wan-egress from 198.18.1.0/24\n");
        assert!(msg.contains("duplicate `wan-egress`"), "{msg}");
    }

    #[test]
    fn wan_egress_warns_on_allow_prefix_overlap_only() {
        let m = parse_module_body(
            "  allow-prefix 198.18.0.0/16\n  allow-prefix 203.0.113.0/24\n  \
             wan-egress from 198.18.5.0/24 from 192.0.2.0/24\n",
        )
        .unwrap();
        let w = wan_egress_allow_overlap_warnings(&m.directives);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("198.18.5.0/24") && w[0].contains("198.18.0.0/16"));
        assert!(w[0].contains("never reach kernel routing"));

        let clean =
            parse_module_body("  allow-prefix 203.0.113.0/24\n  wan-egress from 198.18.0.0/24\n")
                .unwrap();
        assert!(wan_egress_allow_overlap_warnings(&clean.directives).is_empty());
    }

    // --- v0.2.1 fallback-default + block-prefix ---

    #[test]
    fn fallback_default_parses_basic_form() {
        let m = parse_module_body("  fallback-default via eth3 nexthop 198.51.100.50\n")
            .expect("parse");
        let fbd = m.directives.iter().find_map(|d| match d {
            ModuleDirective::FallbackDefault { iface, nexthop, .. } => {
                Some((iface.clone(), *nexthop))
            }
            _ => None,
        });
        assert_eq!(
            fbd,
            Some((
                "eth3".to_string(),
                "198.51.100.50".parse::<Ipv4Addr>().unwrap()
            ))
        );
    }

    #[test]
    fn fallback_default_missing_via_errors() {
        let e = parse_module_body("  fallback-default eth3 nexthop 198.51.100.50\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("expected `via`"), "msg: {message}");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn fallback_default_missing_nexthop_keyword_errors() {
        let e = parse_module_body("  fallback-default via eth3 198.51.100.50\n").unwrap_err();
        match e {
            ConfigError::Parse { message, .. } => {
                assert!(message.contains("expected `nexthop`"), "msg: {message}");
            }
            _ => panic!(),
        }
    }

    #[test]
    fn fallback_default_bad_ipv4_errors() {
        let e = parse_module_body("  fallback-default via eth3 nexthop not-an-ip\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn fallback_default_extra_arg_errors() {
        let e =
            parse_module_body("  fallback-default via eth3 nexthop 1.2.3.4 extra\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn fallback_default_iface_validated_against_sysfs() {
        let dir = std::env::temp_dir().join(format!(
            "pf-cfg-fbd-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("eth3")).unwrap();
        let cfg_ok = Config::parse(
            "module fast-path\n  attach eth3 generic\n  \
             fallback-default via eth3 nexthop 1.2.3.4\n",
        )
        .expect("parse");
        cfg_ok.validate_interfaces_in(&dir).expect("ok");

        let cfg_bad = Config::parse(
            "module fast-path\n  attach eth3 generic\n  \
             fallback-default via missing0 nexthop 1.2.3.4\n",
        )
        .expect("parse");
        let err = cfg_bad.validate_interfaces_in(&dir).unwrap_err();
        match err {
            ConfigError::InterfaceMissing { iface, .. } => assert_eq!(iface, "missing0"),
            other => panic!("expected InterfaceMissing, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_prefix_parses_basic_form() {
        let m = parse_module_body("  block-prefix 10.0.0.0/8\n").expect("parse");
        let bp = m
            .directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::BlockPrefix { cidr, .. } => Some(*cidr),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(bp.len(), 1);
        assert_eq!(bp[0].addr, "10.0.0.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(bp[0].prefix_len, 8);
    }

    #[test]
    fn block_prefix_multiple_lines_accumulate() {
        let body = "  block-prefix 10.0.0.0/8\n\
                    block-prefix 172.16.0.0/12\n\
                    block-prefix 192.168.0.0/16\n\
                    block-prefix 100.64.0.0/10\n";
        let m = parse_module_body(body).expect("parse");
        let n = m
            .directives
            .iter()
            .filter(|d| matches!(d, ModuleDirective::BlockPrefix { .. }))
            .count();
        assert_eq!(n, 4);
    }

    #[test]
    fn block_prefix_missing_cidr_errors() {
        let e = parse_module_body("  block-prefix\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn block_prefix_extra_arg_errors() {
        let e = parse_module_body("  block-prefix 10.0.0.0/8 something\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    // --- mss-clamp tests (v0.2.4+) ----------------------------------

    fn extract_mss_clamps(m: &ModuleSection) -> Vec<(Option<MssClampPrefix>, Option<String>, u16)> {
        m.directives
            .iter()
            .filter_map(|d| match d {
                ModuleDirective::MssClamp {
                    prefix, iface, mss, ..
                } => Some((*prefix, iface.clone(), *mss)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn mss_clamp_global_form() {
        let m = parse_module_body("  mss-clamp 1360\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0], (None, None, 1360));
    }

    #[test]
    fn mss_clamp_per_iface_form() {
        let m = parse_module_body("  mss-clamp via eth2 1400\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, None);
        assert_eq!(v[0].1.as_deref(), Some("eth2"));
        assert_eq!(v[0].2, 1400);
    }

    #[test]
    fn mss_clamp_per_prefix_v4() {
        let m = parse_module_body("  mss-clamp 203.0.113.0/24 1280\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v.len(), 1);
        match v[0].0.as_ref().unwrap() {
            MssClampPrefix::V4(p) => {
                assert_eq!(p.addr.octets(), [203, 0, 113, 0]);
                assert_eq!(p.prefix_len, 24);
            }
            other => panic!("expected V4, got {other:?}"),
        }
        assert_eq!(v[0].1, None);
        assert_eq!(v[0].2, 1280);
    }

    #[test]
    fn mss_clamp_per_prefix_v6() {
        let m = parse_module_body("  mss-clamp 2001:db8::/48 1280\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v.len(), 1);
        match v[0].0.as_ref().unwrap() {
            MssClampPrefix::V6(p) => assert_eq!(p.prefix_len, 48),
            other => panic!("expected V6, got {other:?}"),
        }
    }

    #[test]
    fn mss_clamp_prefix_plus_iface() {
        let m = parse_module_body("  mss-clamp 203.0.113.0/24 via eth2 1280\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v.len(), 1);
        assert!(matches!(v[0].0, Some(MssClampPrefix::V4(_))));
        assert_eq!(v[0].1.as_deref(), Some("eth2"));
        assert_eq!(v[0].2, 1280);
    }

    #[test]
    fn mss_clamp_multiple_lines_accumulate() {
        let body = "  mss-clamp 1360\n\
                    mss-clamp via eth2 1400\n\
                    mss-clamp 203.0.113.0/24 1280\n";
        let m = parse_module_body(body).expect("parse");
        assert_eq!(extract_mss_clamps(&m).len(), 3);
    }

    #[test]
    fn mss_clamp_missing_value_errors() {
        let e = parse_module_body("  mss-clamp\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn mss_clamp_missing_iface_after_via_errors() {
        let e = parse_module_body("  mss-clamp via\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn mss_clamp_missing_value_after_iface_errors() {
        let e = parse_module_body("  mss-clamp via eth2\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn mss_clamp_value_below_minimum_errors() {
        // 87 is below the 88 floor.
        let e = parse_module_body("  mss-clamp 87\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("out of range"), "got: {msg}");
    }

    #[test]
    fn mss_clamp_value_above_maximum_errors() {
        // 65496 is above the 65495 ceiling.
        let e = parse_module_body("  mss-clamp 65496\n").unwrap_err();
        let msg = format!("{e}");
        assert!(msg.contains("out of range"), "got: {msg}");
    }

    #[test]
    fn mss_clamp_ip_without_cidr_errors() {
        // `10.0.0.0` (no `/` slash) → parser treats it as the MSS
        // value position, then sees `1360` as an unexpected extra
        // arg. The error message isn't pretty but the directive is
        // rejected, which is what matters.
        let e = parse_module_body("  mss-clamp 10.0.0.0 1360\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }), "got: {e:?}");
    }

    #[test]
    fn mss_clamp_extra_arg_errors() {
        let e = parse_module_body("  mss-clamp 1360 extra\n").unwrap_err();
        assert!(matches!(e, ConfigError::Parse { .. }));
    }

    #[test]
    fn mss_clamp_value_at_minimum_accepted() {
        let m = parse_module_body("  mss-clamp 88\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v[0].2, 88);
    }

    #[test]
    fn mss_clamp_value_at_maximum_accepted() {
        let m = parse_module_body("  mss-clamp 65495\n").expect("parse");
        let v = extract_mss_clamps(&m);
        assert_eq!(v[0].2, 65495);
    }

    /// The membership rule must hold for a config arriving by SIGHUP,
    /// not only one arriving at startup.
    ///
    /// This is the shape the rollout actually takes: start with every
    /// port `steer off` (always valid, membership-only), then flip one
    /// port on and reload. If only startup validates, that flip is
    /// unchecked — and it is the exact moment traffic starts being
    /// diverted, with other egress ports possibly having no `port` line
    /// at all.
    ///
    /// Asserted on the *config* rather than through the signal handler
    /// because the handler needs a live daemon; what has to be true is
    /// that the same predicate rejects the same file, whichever door it
    /// comes through.
    #[test]
    fn the_membership_rule_rejects_a_steer_on_reload_too() {
        // The staging state the ladder starts from: two attached ports,
        // both members, neither steering.
        let staged = "module fast-path\n  attach eth4 generic\n  attach eth5 generic\n  \
                      forwarding-mode packetframe-fib\n\n\
                      module vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth4 cores 1 steer off\n  \
                      port eth5 cores 1 steer off\n  expected-routes 100\n";
        Config::parse(staged)
            .unwrap()
            .validate_vpp_offload()
            .expect("all-steer-off is the designed staging state");

        // The rollout's first rung, with one member quietly missing.
        // Startup would refuse this; so must a reload.
        let rung_one = "module fast-path\n  attach eth4 generic\n  attach eth5 generic\n  \
                        forwarding-mode packetframe-fib\n\n\
                        module vpp-offload\n  loopback-address 198.51.100.1/32\n  port eth5 cores 1 steer on\n  \
                        expected-routes 100\n";
        let e = Config::parse(rung_one)
            .unwrap()
            .validate_vpp_offload()
            .expect_err("eth4 has no port line while eth5 steers");
        assert!(
            format!("{e}").contains("eth4"),
            "the refusal must name the uncovered port: {e}"
        );
    }

    // --- guard module grammar + validation ---

    /// A full guard section in the documented shape parses, and every
    /// field lands where the parser promised.
    #[test]
    fn guard_section_parses_reference_shape() {
        let s = "module fast-path\n\
                 \x20 attach eth0 generic\n\
                 module guard\n\
                 \x20 interface br3998\n\
                 \x20 interface br3999\n\
                 \x20 arp-ns-ratelimit br3998 rate 3/60s burst 3\n\
                 \x20 lldp br3998 drop\n\
                 \x20 foreign-src br3998 monitor\n\
                 \x20 bcast-mcast-ratelimit br3998 rate 50/1s monitor\n\
                 \x20 arp-ns-ratelimit br3999 rate 2/30s\n";
        let c = Config::parse(s).unwrap();
        c.validate_guard().expect("reference shape must validate");
        let m = &c.modules[1];
        assert_eq!(m.name, "guard");
        match &m.directives[2] {
            ModuleDirective::GuardArpNsRatelimit {
                iface,
                rate,
                per,
                burst,
                monitor,
                ..
            } => {
                assert_eq!(iface, "br3998");
                assert_eq!(*rate, 3);
                assert_eq!(*per, Duration::from_secs(60));
                assert_eq!(*burst, 3);
                assert!(!monitor);
            }
            other => panic!("expected GuardArpNsRatelimit, got {other:?}"),
        }
        match &m.directives[3] {
            ModuleDirective::GuardLldp { iface, monitor, .. } => {
                assert_eq!(iface, "br3998");
                assert!(!monitor);
            }
            other => panic!("expected GuardLldp, got {other:?}"),
        }
        match &m.directives[4] {
            ModuleDirective::GuardForeignSrc { monitor, .. } => assert!(monitor),
            other => panic!("expected GuardForeignSrc, got {other:?}"),
        }
        // burst defaults to the rate count when omitted.
        match &m.directives[6] {
            ModuleDirective::GuardArpNsRatelimit { rate, burst, .. } => {
                assert_eq!(*rate, 2);
                assert_eq!(*burst, 2);
            }
            other => panic!("expected GuardArpNsRatelimit, got {other:?}"),
        }
    }

    #[test]
    fn guard_ratelimit_grammar_refusals() {
        // (body line, expected message fragment)
        let cases = [
            ("arp-ns-ratelimit br0 rate 3-60s", "rate must be <n>/<dur>"),
            ("arp-ns-ratelimit br0 rate 0/60s", "rate count must be >= 1"),
            (
                "arp-ns-ratelimit br0 rate 3/0s",
                "rate interval must be non-zero",
            ),
            ("arp-ns-ratelimit br0 rate 3/60m", "duration must end in"),
            ("arp-ns-ratelimit br0 rate 3/7200s", "3600s or less"),
            (
                "arp-ns-ratelimit br0 rate 3/60s burst 0",
                "burst must be >= 1",
            ),
            (
                "arp-ns-ratelimit br0 rate 3/60s burst 70000",
                "65535 or less",
            ),
            (
                "bcast-mcast-ratelimit br0 rate 2000000/1s",
                "1 frame per microsecond",
            ),
            ("arp-ns-ratelimit br0 rate 3/60s burst 2 extra", "takes:"),
            ("arp-ns-ratelimit br0 burst 2", "takes:"),
            ("lldp br0", "drop|monitor"),
            ("lldp br0 on", "drop|monitor"),
            ("foreign-src br0 drop extra", "drop|monitor"),
        ];
        for (body, want) in cases {
            let s = format!("module guard\n  {body}\n");
            let e = Config::parse(&s).expect_err(body);
            match e {
                ConfigError::Parse { line, message } => {
                    assert_eq!(line, 2, "for `{body}`");
                    assert!(
                        message.contains(want),
                        "for `{body}`: message was `{message}`"
                    );
                }
                other => panic!("expected Parse for `{body}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn guard_validation_refusals() {
        // (config, expected message fragment)
        let cases = [
            (
                "module guard\n".to_string(),
                "declares no `interface` lines",
            ),
            // The directive namespace is shared across module sections,
            // so a guard section holding only another module's
            // directives parses — it must still be refused (PR #204
            // review finding: a raw non-emptiness check waved this
            // through as a silent no-op attach).
            (
                "module guard\n  attach eth0 native\n".to_string(),
                "declares no `interface` lines",
            ),
            (
                "module guard\n  interface br0\n  interface br0\n  lldp br0 drop\n".to_string(),
                "duplicate `interface br0`",
            ),
            (
                "module guard\n  interface br0\n  lldp br0 drop\n  lldp br1 drop\n".to_string(),
                "no `interface br1` line",
            ),
            (
                "module guard\n  interface br0\n  lldp br0 drop\n  lldp br0 monitor\n".to_string(),
                "duplicate `lldp` for br0",
            ),
            (
                "module guard\n  interface br0\n  interface br1\n  lldp br0 drop\n".to_string(),
                "`interface br1` declares no rules",
            ),
            // A fully valid guard section without a fast-path section:
            // v1 rides the fast-path daemon (the startup capability
            // gate assumes it), so guard-only is refused explicitly
            // rather than several confusing steps downstream (review
            // finding, PR #206).
            (
                "module guard\n  interface br0\n  lldp br0 drop\n".to_string(),
                "requires a `module fast-path` section",
            ),
        ];
        for (s, want) in cases {
            let e = Config::parse(&s).unwrap().validate_guard().expect_err(&s);
            assert!(
                format!("{e}").contains(want),
                "for config `{s}`: error was `{e}`"
            );
        }
    }

    const FLOW_OK: &str = "module fast-path\n  attach eth0 generic\nmodule flow-export\n  \
        source-address 192.0.2.1\n  sample-rate 2000\n  header-bytes 96\n  \
        collector fnm sflow 198.51.100.10:6343 kind ddos\n  \
        collector akv sflow 198.51.100.11:6343\n";

    #[test]
    fn flow_export_section_parses_reference_shape() {
        let c = Config::parse(FLOW_OK).unwrap();
        c.validate_flow_export().unwrap();
        let fe = c.modules.iter().find(|m| m.name == "flow-export").unwrap();
        assert!(fe.directives.contains(&ModuleDirective::FlowSourceAddress {
            addr: "192.0.2.1".parse().unwrap(),
            line: 4
        }));
        assert!(fe.directives.contains(&ModuleDirective::FlowSampleRate {
            rate: 2000,
            line: 5
        }));
        assert!(fe
            .directives
            .contains(&ModuleDirective::FlowHeaderBytes { bytes: 96, line: 6 }));
        let tunnel = format!("{FLOW_OK}  path-mtu 1280\n");
        let c = Config::parse(&tunnel).unwrap();
        c.validate_flow_export().unwrap();
        assert!(c.modules[1]
            .directives
            .contains(&ModuleDirective::FlowPathMtu { mtu: 1280, line: 9 }));
        assert!(fe.directives.contains(&ModuleDirective::FlowCollector {
            name: "fnm".into(),
            format: CollectorFormat::Sflow,
            addr: "198.51.100.10:6343".parse().unwrap(),
            kind: CollectorKind::Ddos,
            profile: CollectorProfile::Full,
            line: 7
        }));
        assert!(fe.directives.contains(&ModuleDirective::FlowCollector {
            name: "akv".into(),
            format: CollectorFormat::Sflow,
            addr: "198.51.100.11:6343".parse().unwrap(),
            kind: CollectorKind::Stats,
            profile: CollectorProfile::Full,
            line: 8
        }));
        // IPv6 throughout.
        let v6 = "module fast-path\n  attach eth0 generic\nmodule flow-export\n  \
            source-address 2001:db8::1\n  collector c sflow [2001:db8::10]:6343\n";
        Config::parse(v6).unwrap().validate_flow_export().unwrap();
    }

    #[test]
    fn flow_export_grammar_refusals() {
        for (line, want) in [
            ("sample-rate 99", "between 100 and"),
            ("sample-rate 16777217", "between 100 and"),
            ("header-bytes 63", "between 64 and 256"),
            ("header-bytes 257", "between 64 and 256"),
            ("path-mtu 575", "between 576 and 9000"),
            ("path-mtu 9001", "between 576 and 9000"),
            ("path-mtu jumbo", "bad integer"),
            ("source-address 0.0.0.0", "cannot be an exporter"),
            ("source-address host", "not an IP address"),
            ("collector c netflow 198.51.100.1:2055", "unknown format"),
            ("collector c sflow 198.51.100.1", "is not an <ip>:<port>"),
            ("collector c sflow 198.51.100.1:0", "cannot be a collector"),
            (
                "collector c sflow 198.51.100.1:6343 kind both",
                "unknown kind",
            ),
            (
                "collector c sflow 198.51.100.1:6343 extra",
                "unexpected `extra`",
            ),
            (
                "collector bad/name sflow 198.51.100.1:6343",
                "not a collector name",
            ),
            ("collector c sflow", "needs a name, a format and an address"),
            (
                "collector c ipfix 198.51.100.1:4739 profile blurry",
                "unknown profile",
            ),
            (
                "collector c ipfix 198.51.100.1:4739 profile full profile as-only",
                "unexpected `profile as-only`",
            ),
            ("privacy-local-prefix 192.0.2.0", "prefix"),
        ] {
            let s = format!("module flow-export\n  {line}\n");
            let e = Config::parse(&s).expect_err(&s);
            assert!(format!("{e}").contains(want), "for `{line}`: `{e}`");
        }
    }

    #[test]
    fn flow_export_validation_refusals() {
        let head = "module fast-path\n  attach eth0 generic\nmodule flow-export\n";
        for (body, want) in [
            ("  source-address 192.0.2.1\n", "declares no `collector`"),
            // Only another module's directives: still no collector.
            ("  attach eth1 generic\n", "declares no `collector`"),
            (
                "  collector c sflow 198.51.100.1:6343\n",
                "`source-address <ip>` is required",
            ),
            (
                "  source-address 192.0.2.1\n  source-address 192.0.2.2\n  \
                 collector c sflow 198.51.100.1:6343\n",
                "`source-address` given twice",
            ),
            (
                "  source-address 192.0.2.1\n  sample-rate 1000\n  sample-rate 2000\n  \
                 collector c sflow 198.51.100.1:6343\n",
                "`sample-rate` given twice",
            ),
            (
                "  source-address 192.0.2.1\n  collector c sflow 198.51.100.1:6343\n  \
                 collector c sflow 198.51.100.2:6343\n",
                "collector `c` declared twice",
            ),
            (
                "  source-address 192.0.2.1\n  collector a sflow 198.51.100.1:6343\n  \
                 collector b sflow 198.51.100.1:6343\n",
                "are both at",
            ),
            (
                "  source-address 192.0.2.1\n  collector c sflow [2001:db8::1]:6343\n",
                "not in source-address",
            ),
        ] {
            let s = format!("{head}{body}");
            let e = Config::parse(&s)
                .unwrap()
                .validate_flow_export()
                .expect_err(&s);
            assert!(format!("{e}").contains(want), "for `{body}`: `{e}`");
        }
        let alone = "module flow-export\n  source-address 192.0.2.1\n  \
            collector c sflow 198.51.100.1:6343\n";
        let e = Config::parse(alone)
            .unwrap()
            .validate_flow_export()
            .unwrap_err();
        assert!(
            format!("{e}").contains("requires a `module fast-path` section"),
            "{e}"
        );
        let first = format!("{alone}module fast-path\n  attach eth0 generic\n");
        let e = Config::parse(&first)
            .unwrap()
            .validate_flow_export()
            .unwrap_err();
        assert!(format!("{e}").contains("must come before"), "{e}");
        // IPFIX is for statistics only, and the cache's settings are sane.
        let src = "  source-address 192.0.2.1\n";
        let refuse = |body: &str, why: &str| {
            let e = Config::parse(&format!("{head}{src}{body}"))
                .and_then(|c| c.validate_flow_export())
                .unwrap_err();
            assert!(format!("{e}").contains(why), "{body}: {e}");
        };
        refuse(
            "  collector f ipfix 198.51.100.1:4739 kind ddos\n",
            "`kind ddos` takes sflow only",
        );
        refuse("  flow-cache\n", "key-value pairs");
        refuse("  flow-cache entries 10\n", "entries must be");
        refuse(
            "  flow-cache active 10 inactive 20\n",
            "cannot exceed active",
        );
        refuse("  flow-cache active 0\n", "active must be");
        refuse("  flow-cache entries 2048 entries 4096\n", "given twice");
        refuse(
            "  path-mtu 1280\n  path-mtu 1500\n  collector a sflow 198.51.100.1:6343\n",
            "`path-mtu` given twice",
        );
        refuse(
            "  flow-cache active 60\n  flow-cache inactive 15\n  collector a ipfix 198.51.100.1:4739\n",
            "`flow-cache` given twice",
        );
        let ok = Config::parse(&format!(
            "{head}{src}  flow-cache entries 4096 inactive 5\n  collector a ipfix [2001:db8::1]:4739\n"
        ))
        .unwrap();
        ok.validate_flow_export().unwrap_err(); // the family: a v6 collector, a v4 source
        let ok = Config::parse(&format!(
            "{head}{src}  flow-cache entries 4096 inactive 5\n  collector a ipfix 198.51.100.1:4739\n"
        ))
        .unwrap();
        ok.validate_flow_export().unwrap();
        assert!(ok.modules[1]
            .directives
            .contains(&ModuleDirective::FlowCache {
                entries: 4096,
                active: FLOW_ACTIVE_TIMEOUT_DEFAULT,
                inactive: Duration::from_secs(5),
                line: 5,
            }));
        // Profiles: sFlow is full only, as-only needs an AS source.
        refuse(
            "  collector a sflow 198.51.100.1:6343 profile truncate\n",
            "takes `profile full` only",
        );
        refuse(
            "  collector a ipfix 198.51.100.1:4739 profile as-only\n",
            "needs `forwarding-mode packetframe-fib`",
        );
        let with_bgp =
            "module fast-path\n  attach eth0 generic\n  forwarding-mode packetframe-fib\n  \
            route-source bgp 127.0.0.1:1179 local-as 64512 peer-as 64512\nmodule flow-export\n";
        let c = Config::parse(&format!(
            "{with_bgp}{src}  privacy-local-prefix 192.0.2.0/24\n  privacy-local-prefix 2001:db8::/32\n  \
             collector a ipfix 198.51.100.1:4739 profile as-only\n  \
             collector b ipfix 198.51.100.2:4739 kind stats profile no-remote\n"
        ))
        .unwrap();
        c.validate_flow_export().unwrap();
        assert!(c.has_asn_source());
        let fe = &c.modules[1].directives;
        assert!(fe.contains(&ModuleDirective::FlowLocalPrefix {
            prefix: crate::fib::IpPrefix::V6 {
                addr: "2001:db8::".parse::<std::net::Ipv6Addr>().unwrap().octets(),
                prefix_len: 32
            },
            line: 8
        }));
        assert!(fe.iter().any(|d| matches!(
            d,
            ModuleDirective::FlowCollector {
                profile: CollectorProfile::NoRemote,
                kind: CollectorKind::Stats,
                ..
            }
        )));
        // kernel-sample: never a port another path samples.
        let vpp = "module fast-path\n  attach eth0 generic\nmodule vpp-offload\n  \
            port eth3 cores 2 steer on\nmodule flow-export\n";
        for (iface, why) in [
            ("lo", "loopback"),
            ("pfpunt0", "punt device"),
            ("eth0", "fast-path's programs"),
            ("eth3", "VPP samples it"),
        ] {
            let e = Config::parse(&format!(
                "{vpp}{src}  kernel-sample {iface}\n  collector a sflow 198.51.100.1:6343\n"
            ))
            .unwrap()
            .validate_flow_export()
            .unwrap_err();
            assert!(format!("{e}").contains(why), "{iface}: {e}");
        }
        refuse(
            "  kernel-sample eth7\n  kernel-sample eth7\n  collector a sflow 198.51.100.1:6343\n",
            "given twice",
        );
        Config::parse(&format!(
            "{vpp}{src}  kernel-sample eth7\n  collector a sflow 198.51.100.1:6343\n"
        ))
        .unwrap()
        .validate_flow_export()
        .unwrap();
        // vpp-offload, when present, is before it too.
        let fp = "module fast-path\n  attach eth0 generic\n";
        let after = format!("{fp}{alone}module vpp-offload\n");
        let e = Config::parse(&after)
            .unwrap()
            .validate_flow_export()
            .unwrap_err();
        assert!(
            format!("{e}").contains("`module vpp-offload` must come before"),
            "{e}"
        );
        Config::parse(&format!("{fp}module vpp-offload\n{alone}"))
            .unwrap()
            .validate_flow_export()
            .unwrap();
        // More collectors than allowed.
        let mut many = format!("{head}  source-address 192.0.2.1\n");
        for i in 0..=FLOW_MAX_COLLECTORS {
            many.push_str(&format!(
                "  collector c{i} sflow 198.51.100.{}:6343\n",
                i + 1
            ));
        }
        let e = Config::parse(&many)
            .unwrap()
            .validate_flow_export()
            .unwrap_err();
        assert!(format!("{e}").contains("at most"), "{e}");
    }

    /// The interface count is capped at the BPF config map's capacity
    /// — a 65th interface must be refused before any filter attaches,
    /// not fail mid-attach with 64 filters live.
    #[test]
    fn guard_interface_count_is_capped_at_the_map_size() {
        let over = |n: usize| {
            let mut s = String::from("module fast-path\n  attach eth0 generic\nmodule guard\n");
            for i in 0..n {
                s.push_str(&format!("  interface br{i}\n  lldp br{i} drop\n"));
            }
            s
        };
        let e = Config::parse(&over(GUARD_MAX_INTERFACES + 1))
            .unwrap()
            .validate_guard()
            .expect_err("65 interfaces refused");
        assert!(
            format!("{e}").contains(&format!("exceed the {GUARD_MAX_INTERFACES}")),
            "{e}"
        );
        Config::parse(&over(GUARD_MAX_INTERFACES))
            .unwrap()
            .validate_guard()
            .expect("exactly the cap is allowed");
    }

    /// Guard interfaces join the sysfs existence check exactly like
    /// fast-path `attach` interfaces.
    #[test]
    fn guard_interfaces_are_sysfs_checked() {
        let dir = tempfile_shim::TempDir::new("guard-sysfs");
        std::fs::create_dir(dir.path.join("br0")).unwrap();
        let c = Config::parse(
            "module guard\n  interface br0\n  interface br1\n  lldp br0 drop\n  lldp br1 drop\n",
        )
        .unwrap();
        let e = c
            .validate_interfaces_in(&dir.path)
            .expect_err("br1 does not exist");
        match e {
            ConfigError::InterfaceMissing { iface, .. } => assert_eq!(iface, "br1"),
            other => panic!("expected InterfaceMissing, got {other:?}"),
        }
        std::fs::create_dir(dir.path.join("br1")).unwrap();
        c.validate_interfaces_in(&dir.path)
            .expect("both interfaces exist now");
    }

    // --- neigh-snoop module grammar + validation ---

    /// The full documented section shape (placeholder addresses).
    const SNOOP_REFERENCE: &str = "module fast-path\n\
         \x20 attach eth0 generic\n\
         module neigh-snoop\n\
         \x20 bridge br0 ix-mode\n\
         \x20 bridge br1\n\
         \x20 prefix br0 192.0.2.0/24\n\
         \x20 prefix br0 2001:db8:1::/64\n\
         \x20 prefix br0 fe80::/10\n\
         \x20 prefix br1 198.51.100.7/24\n\
         \x20 deny-mac 02:00:00:00:00:01\n\
         \x20 deny-mac 02:00:00:00:00:02\n\
         \x20 peer br0 192.0.2.10 2001:db8:1::10 route-server\n\
         \x20 peer br0 192.0.2.11\n\
         \x20 peer br1 198.51.100.20\n\
         \x20 persist-dir /var/lib/packetframe/state/neigh-cache\n\
         \x20 seed-max-age 14d\n\
         \x20 install-rate 50/1s\n\
         \x20 table-max 4096\n\
         \x20 coverage-interval 60s\n\
         \x20 frr-gate v4 IX-RESOLVED-NH v6 IX-RESOLVED-NH6 interval 30s remove-after 180s\n\
         \x20 rs-coverage-interval 300s\n\
         \x20 rearm-failed 3600s\n";

    #[test]
    fn neigh_snoop_section_parses_reference_shape() {
        let c = Config::parse(SNOOP_REFERENCE).unwrap();
        c.validate_neigh_snoop()
            .expect("reference shape must validate");
        let m = &c.modules[1];
        assert_eq!(m.name, "neigh-snoop");
        match &m.directives[0] {
            ModuleDirective::SnoopBridge { iface, ix_mode, .. } => {
                assert_eq!(iface, "br0");
                assert!(ix_mode);
            }
            other => panic!("expected SnoopBridge, got {other:?}"),
        }
        match &m.directives[1] {
            ModuleDirective::SnoopBridge { ix_mode, .. } => assert!(!ix_mode),
            other => panic!("expected SnoopBridge, got {other:?}"),
        }
        // Host bits are cleared, as for allow-prefix.
        match &m.directives[5] {
            ModuleDirective::SnoopPrefix { iface, cidr, .. } => {
                assert_eq!(iface, "br1");
                assert_eq!(cidr.to_string(), "198.51.100.0/24");
            }
            other => panic!("expected SnoopPrefix, got {other:?}"),
        }
        match &m.directives[6] {
            ModuleDirective::SnoopDenyMac { mac, .. } => {
                assert_eq!(*mac, [0x02, 0, 0, 0, 0, 0x01]);
            }
            other => panic!("expected SnoopDenyMac, got {other:?}"),
        }
        match &m.directives[8] {
            ModuleDirective::SnoopPeer {
                iface,
                addrs,
                route_server,
                ..
            } => {
                assert_eq!(iface, "br0");
                assert_eq!(addrs.len(), 2);
                assert!(route_server);
            }
            other => panic!("expected SnoopPeer, got {other:?}"),
        }
        match &m.directives[9] {
            ModuleDirective::SnoopPeer { route_server, .. } => assert!(!route_server),
            other => panic!("expected SnoopPeer, got {other:?}"),
        }
        match &m.directives[12] {
            ModuleDirective::SnoopSeedMaxAge { max_age, .. } => {
                assert_eq!(*max_age, Duration::from_secs(14 * 86_400));
            }
            other => panic!("expected SnoopSeedMaxAge, got {other:?}"),
        }
        match &m.directives[13] {
            ModuleDirective::SnoopInstallRate { rate, per, .. } => {
                assert_eq!(*rate, 50);
                assert_eq!(*per, Duration::from_secs(1));
            }
            other => panic!("expected SnoopInstallRate, got {other:?}"),
        }
        match &m.directives[16] {
            ModuleDirective::SnoopFrrGate {
                v4_list,
                v6_list,
                interval,
                remove_after,
                ..
            } => {
                assert_eq!(v4_list, "IX-RESOLVED-NH");
                assert_eq!(v6_list, "IX-RESOLVED-NH6");
                assert_eq!(*interval, Duration::from_secs(30));
                assert_eq!(*remove_after, Duration::from_secs(180));
            }
            other => panic!("expected SnoopFrrGate, got {other:?}"),
        }
        match &m.directives[18] {
            ModuleDirective::SnoopRearmFailed { max_age, .. } => {
                assert_eq!(*max_age, Duration::from_secs(3600));
            }
            other => panic!("expected SnoopRearmFailed, got {other:?}"),
        }
    }

    /// `frr-gate` without the optional tail takes the shared defaults.
    #[test]
    fn neigh_snoop_frr_gate_defaults() {
        let c = Config::parse("module neigh-snoop\n  frr-gate v4 A v6 B\n").unwrap();
        match &c.modules[0].directives[0] {
            ModuleDirective::SnoopFrrGate {
                interval,
                remove_after,
                ..
            } => {
                assert_eq!(*interval, NEIGH_SNOOP_DEFAULT_GATE_INTERVAL);
                assert_eq!(*remove_after, NEIGH_SNOOP_DEFAULT_GATE_REMOVE_AFTER);
            }
            other => panic!("expected SnoopFrrGate, got {other:?}"),
        }
    }

    #[test]
    fn neigh_snoop_grammar_refusals() {
        // (body line, expected message fragment)
        let cases = [
            ("bridge", "requires an interface"),
            ("bridge br0 nonsense", "bridge takes:"),
            ("bridge br0 ix-mode extra", "bridge takes:"),
            ("prefix br0", "prefix takes:"),
            ("prefix br0 0.0.0.0/0", "is a /0"),
            ("prefix br0 ::/0", "is a /0"),
            ("prefix br0 192.0.2.0", "bad CIDR"),
            ("prefix br0 192.0.2.0/24 extra", "prefix takes:"),
            ("deny-mac 02:00:00:00:00", "six colon-separated"),
            ("deny-mac 02:00:00:00:00:zz", "is not hex"),
            ("deny-mac 00:00:00:00:00:00", "all-zero"),
            ("deny-mac 01:00:5e:00:00:01", "group bit"),
            ("deny-mac ff:ff:ff:ff:ff:ff", "group bit"),
            ("peer br0", "peer takes:"),
            ("peer br0 route-server", "peer takes:"),
            ("peer br0 192.0.2.1 route-server 192.0.2.2", "peer takes:"),
            ("peer br0 192.0.2.1 192.0.2.1", "listed twice"),
            ("peer br0 0.0.0.0", "cannot be a neighbour"),
            ("peer br0 224.0.0.1", "cannot be a neighbour"),
            ("peer br0 ::1", "cannot be a neighbour"),
            ("peer br0 not-an-ip", "is not an IP address"),
            ("persist-dir relative/path", "must be absolute"),
            ("persist-dir /a/../b", ".."),
            ("seed-max-age 14", "whole number of days"),
            ("seed-max-age 0d", "between 1d and 365d"),
            ("seed-max-age 400d", "between 1d and 365d"),
            ("install-rate 50", "install-rate takes:"),
            ("install-rate 0/1s", "count must be >= 1"),
            ("install-rate 50/0s", "interval must be non-zero"),
            ("install-rate 1/7200s", "3600s or less"),
            ("install-rate 5000/1s", "netlink storm"),
            ("install-rate 50/1s extra", "install-rate takes:"),
            ("table-max 1", "between 16 and 1048576"),
            ("table-max 2000000", "between 16 and 1048576"),
            ("table-max lots", "bad integer"),
            ("coverage-interval 1s", "between 5s and 3600s"),
            ("coverage-interval 5000s", "between 5s and 3600s"),
            ("coverage-interval 5m", "duration must end in"),
            ("frr-gate A v6 B", "expected `v4`"),
            ("frr-gate v4 A B", "expected `v6`"),
            ("frr-gate v4 A v6 A", "different names"),
            ("frr-gate v4 A/B v6 C", "is not a prefix-list name"),
            ("frr-gate v4 A v6 B interval 1s", "between 5s and 600s"),
            (
                "frr-gate v4 A v6 B remove-after 9999s",
                "between 0s and 3600s",
            ),
            ("frr-gate v4 A v6 B interval", "frr-gate takes:"),
            (
                "frr-gate v4 A v6 B interval 30s interval 30s",
                "frr-gate takes:",
            ),
            ("frr-gate v4 A v6 B bogus 1s", "frr-gate takes:"),
            ("rs-coverage-interval 1s", "between 5s and 3600s"),
            ("rearm-failed 59s", "between 60s and 86400s"),
            ("rearm-failed 86401s", "between 60s and 86400s"),
            ("rearm-failed 1h", "duration must end in"),
            ("rearm-failed", "rearm-failed"),
            ("rearm-failed 3600s extra", "rearm-failed"),
        ];
        for (body, want) in cases {
            let s = format!("module neigh-snoop\n  {body}\n");
            let e = Config::parse(&s).expect_err(body);
            match e {
                ConfigError::Parse { line, message } => {
                    assert_eq!(line, 2, "for `{body}`");
                    assert!(
                        message.contains(want),
                        "for `{body}`: message was `{message}`"
                    );
                }
                other => panic!("expected Parse for `{body}`, got {other:?}"),
            }
        }
    }

    /// Every rule in `validate_neigh_snoop`, one case each. Each body
    /// is a complete, otherwise-valid section so exactly one rule can
    /// be the refusal.
    #[test]
    fn neigh_snoop_validation_refusals() {
        let fp = "module fast-path\n  attach eth0 generic\n";
        let ok_bridge = "  bridge br0\n  prefix br0 192.0.2.0/24\n";
        let cases: Vec<(String, &str)> = vec![
            (
                format!("{fp}module neigh-snoop\n  attach eth1 generic\n"),
                "declares no `bridge` lines",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  bridge br0\n"),
                "duplicate `bridge br0`",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  prefix br9 192.0.2.0/24\n"),
                "no `bridge br9` line",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  peer br9 192.0.2.5\n"),
                "no `bridge br9` line",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  bridge br1\n"),
                "`bridge br1` has no `prefix` lines",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  prefix br0 192.0.2.0/24\n"),
                "duplicate `prefix br0 192.0.2.0/24`",
            ),
            (
                format!(
                    "{fp}module neigh-snoop\n{ok_bridge}  deny-mac 02:00:00:00:00:01\n  \
                     deny-mac 02:00:00:00:00:01\n"
                ),
                "duplicate `deny-mac 02:00:00:00:00:01`",
            ),
            (
                format!(
                    "{fp}module neigh-snoop\n{ok_bridge}  peer br0 192.0.2.5\n  \
                     peer br0 192.0.2.5\n"
                ),
                "appears twice",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  peer br0 198.51.100.5\n"),
                "outside every `prefix`",
            ),
            (
                format!(
                    "{fp}module neigh-snoop\n{ok_bridge}  table-max 16\n{}",
                    (1..=17)
                        .map(|i| format!("  peer br0 192.0.2.{i}\n"))
                        .collect::<String>()
                ),
                "exceed `table-max 16`",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  table-max 16\n  table-max 32\n"),
                "`table-max` may appear once",
            ),
            (
                format!(
                    "{fp}module neigh-snoop\n{ok_bridge}  persist-dir /var/lib/packetframe/state\n"
                ),
                "is the global state-dir",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  peer br0 192.0.2.5 route-server\n"),
                "requires `frr-gate`",
            ),
            (
                format!("{fp}module neigh-snoop\n{ok_bridge}  rearm-failed 3600s\n"),
                "no bridge has it",
            ),
            (
                format!(
                    "{fp}module neigh-snoop\n  bridge br0 ix-mode\n  prefix br0 192.0.2.0/24\n  \
                     rearm-failed 3600s\n  rearm-failed 600s\n"
                ),
                "`rearm-failed` may appear once",
            ),
            (
                format!("module neigh-snoop\n{ok_bridge}"),
                "requires a `module fast-path` section",
            ),
        ];
        for (s, want) in cases {
            let c = Config::parse(&s).unwrap_or_else(|e| panic!("parse of\n{s}\nfailed: {e}"));
            let e = c
                .validate_neigh_snoop()
                .expect_err(&format!("expected refusal `{want}` for\n{s}"));
            assert!(e.to_string().contains(want), "for\n{s}\nmessage was `{e}`");
        }
        // And the bridge cap, generated.
        let mut s = format!("{fp}module neigh-snoop\n");
        for i in 0..=NEIGH_SNOOP_MAX_BRIDGES {
            s.push_str(&format!("  bridge b{i}\n  prefix b{i} 192.0.2.0/24\n"));
        }
        let e = Config::parse(&s)
            .unwrap()
            .validate_neigh_snoop()
            .expect_err("one over the cap");
        assert!(e.to_string().contains("exceed the 16"), "{e}");
    }

    /// A guard `interface br0` and a snooper `bridge br0` coexist in
    /// one config: the directive heads differ, and each validator sees
    /// only its own section.
    #[test]
    fn neigh_snoop_and_guard_do_not_collide() {
        let s = "module fast-path\n  attach eth0 generic\n\
                 module guard\n  interface br0\n  lldp br0 drop\n\
                 module neigh-snoop\n  bridge br0\n  prefix br0 192.0.2.0/24\n";
        let c = Config::parse(s).unwrap();
        c.validate_guard().unwrap();
        c.validate_neigh_snoop().unwrap();
        // A guard section with a snooper directive in it is refused by
        // the guard validator (no `interface` line), never accepted as
        // a bridge.
        let s = "module fast-path\n  attach eth0 generic\nmodule guard\n  bridge br0\n";
        let e = Config::parse(s)
            .unwrap()
            .validate_guard()
            .expect_err("foreign head");
        assert!(e.to_string().contains("no `interface` lines"), "{e}");
    }

    #[test]
    fn mac_literal_round_trip() {
        let mac = parse_mac_literal("02:AB:cd:00:ff:10").unwrap();
        assert_eq!(mac, [0x02, 0xab, 0xcd, 0x00, 0xff, 0x10]);
        assert_eq!(format_mac(mac), "02:ab:cd:00:ff:10");
        assert!(parse_mac_literal("02:ab:cd:00:ff").is_err());
        assert!(parse_mac_literal("2:ab:cd:00:ff:10").is_err());
        assert!(parse_mac_literal("02-ab-cd-00-ff-10").is_err());
    }
}
