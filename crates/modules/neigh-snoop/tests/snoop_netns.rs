//! End-to-end: the engine learns from third-party ARP/ND injected on
//! the far end of a veth pair and installs NUD_STALE entries on the
//! near end, honouring the install rules.
//!
//! NOT in the hardware-artifacts SAFE suite: creates a network
//! namespace, veths and neighbour entries. Runs in the qemu-verifier
//! job and under `sudo -E cargo test -p packetframe-neigh-snoop --tests
//! -- --ignored`.
//!
//! This file copies the netns utilities from fast-path's
//! `tests/neigh_resolver_netns.rs` and the AF_PACKET helpers from
//! guard's `tests/guard_netns.rs` rather than depending on them: each
//! `tests/*.rs` is its own crate and cannot import a sibling.
//! Addresses are documentation prefixes; MACs are locally administered.

#![cfg(target_os = "linux")]

use std::fs::File;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use packetframe_common::config::Config;
use packetframe_neigh_snoop::cfg::SnoopConfig;
use packetframe_neigh_snoop::engine::EngineHandle;
use packetframe_neigh_snoop::frame::Source;
use packetframe_neigh_snoop::persist;
use packetframe_neigh_snoop::snapshot::{
    InstallOutcome, RearmOutcome, ResyncOutcome, SeedOutcome, Snapshot,
};
use packetframe_neigh_snoop::table::{LearnedEntry, LearnedTable, SkipReason};

// --- netns plumbing ------------------------------------------------------

struct Names {
    netns: String,
    veth_a: String,
    veth_b: String,
    persist: PathBuf,
}

static NAMES_COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

impl Names {
    fn new() -> Self {
        let pid = (std::process::id() % 1000) as u16;
        let n = NAMES_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffix = format!("{pid:03}{n:02}");
        Self {
            netns: format!("pfsn{suffix}"),
            veth_a: format!("pfsa{suffix}"),
            veth_b: format!("pfsb{suffix}"),
            persist: std::env::temp_dir().join(format!("pf-snoop-{suffix}")),
        }
    }
}

struct NetnsGuard {
    name: String,
    persist: PathBuf,
}

impl NetnsGuard {
    /// veth A (the "bridge" the engine snoops) with a v4 and a v6
    /// address, DAD off so the namespace stays quiet; veth B is the
    /// injector.
    fn setup(names: &Names) -> Self {
        let _ = Command::new("ip")
            .args(["netns", "del", &names.netns])
            .status();
        let _ = std::fs::remove_dir_all(&names.persist);
        run(&["ip", "netns", "add", &names.netns]);
        ns_run(
            &names.netns,
            &["sysctl", "-wq", "net.ipv6.conf.all.accept_dad=0"],
        );
        ns_run(
            &names.netns,
            &["sysctl", "-wq", "net.ipv6.conf.default.accept_dad=0"],
        );
        ns_run(
            &names.netns,
            &[
                "sysctl",
                "-wq",
                "net.ipv6.conf.default.router_solicitations=0",
            ],
        );
        ns_run(
            &names.netns,
            &[
                "ip",
                "link",
                "add",
                &names.veth_a,
                "type",
                "veth",
                "peer",
                "name",
                &names.veth_b,
            ],
        );
        ns_run(&names.netns, &["ip", "link", "set", "lo", "up"]);
        ns_run(&names.netns, &["ip", "link", "set", &names.veth_a, "up"]);
        ns_run(&names.netns, &["ip", "link", "set", &names.veth_b, "up"]);
        ns_run(
            &names.netns,
            &["ip", "addr", "add", "198.51.100.1/24", "dev", &names.veth_a],
        );
        ns_run(
            &names.netns,
            &[
                "ip",
                "-6",
                "addr",
                "add",
                "2001:db8::1/64",
                "dev",
                &names.veth_a,
                "nodad",
            ],
        );
        ns_run(
            &names.netns,
            &["ip", "addr", "add", "198.51.100.2/24", "dev", &names.veth_b],
        );
        Self {
            name: names.netns.clone(),
            persist: names.persist.clone(),
        }
    }
}

impl Drop for NetnsGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.name])
            .status();
        let _ = std::fs::remove_dir_all(&self.persist);
    }
}

fn run(cmd: &[&str]) {
    let status = Command::new(cmd[0])
        .args(&cmd[1..])
        .status()
        .unwrap_or_else(|e| panic!("spawn `{}`: {e}", cmd.join(" ")));
    assert!(status.success(), "`{}` exited {status}", cmd.join(" "));
}

fn ns_run(netns: &str, cmd: &[&str]) {
    let mut args = vec!["netns", "exec", netns];
    args.extend_from_slice(cmd);
    let status = Command::new("ip")
        .args(&args)
        .status()
        .unwrap_or_else(|e| panic!("spawn `ip {}`: {e}", args.join(" ")));
    assert!(status.success(), "`ip {}` exited {status}", args.join(" "));
}

fn ns_capture(netns: &str, cmd: &[&str]) -> String {
    let mut args = vec!["netns", "exec", netns];
    args.extend_from_slice(cmd);
    let out = Command::new("ip")
        .args(&args)
        .output()
        .unwrap_or_else(|e| panic!("spawn `ip {}`: {e}", args.join(" ")));
    assert!(
        out.status.success(),
        "`ip {}` exited {}",
        args.join(" "),
        out.status
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn enter_netns(netns: &str) -> OwnedFd {
    let path = format!("/var/run/netns/{netns}");
    let fd: OwnedFd = File::open(&path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"))
        .into();
    let rc = unsafe { libc::setns(fd.as_raw_fd(), libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "setns({path}): {}", std::io::Error::last_os_error());
    fd
}

/// Read an iface's MAC via SIOCGIFHWADDR, netns-scoped because it goes
/// through a socket (sysfs is not reliably remounted per netns).
fn mac_of(iface: &str) -> [u8; 6] {
    // u32 + `as _`: ioctl's request parameter is `c_ulong` on glibc,
    // `c_int` on musl.
    const SIOCGIFHWADDR: u32 = 0x8927;
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    assert!(
        sock >= 0,
        "socket(AF_INET): {}",
        std::io::Error::last_os_error()
    );
    let _owned = unsafe { OwnedFd::from_raw_fd(sock) };
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };
    for (i, &b) in iface.as_bytes().iter().enumerate() {
        ifr.ifr_name[i] = b as libc::c_char;
    }
    #[allow(clippy::unnecessary_cast)]
    let rc = unsafe { libc::ioctl(sock, SIOCGIFHWADDR as _, &mut ifr as *mut libc::ifreq) };
    assert_eq!(
        rc,
        0,
        "SIOCGIFHWADDR({iface}): {}",
        std::io::Error::last_os_error()
    );
    let hw = unsafe { ifr.ifr_ifru.ifru_hwaddr };
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = hw.sa_data[i] as u8;
    }
    out
}

fn if_nametoindex(name: &str) -> u32 {
    let c = std::ffi::CString::new(name).expect("iface name with NUL");
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    assert!(idx > 0, "if_nametoindex({name}) failed");
    idx
}

/// `ip neigh show dev <iface> nud all`, one line per entry.
fn neigh_table(netns: &str, iface: &str) -> String {
    ns_capture(netns, &["ip", "neigh", "show", "dev", iface, "nud", "all"])
}

/// The neighbour line for `ip`, if any.
fn neigh_line(netns: &str, iface: &str, ip: &str) -> Option<String> {
    neigh_table(netns, iface)
        .lines()
        .find(|l| l.starts_with(&format!("{ip} ")))
        .map(str::to_string)
}

fn wait_for(deadline: Duration, what: &str, mut cond: impl FnMut() -> Option<String>) -> String {
    let end = Instant::now() + deadline;
    let mut last = String::new();
    loop {
        if let Some(v) = cond() {
            return v;
        }
        if Instant::now() >= end {
            panic!("timed out waiting for {what}; last observation:\n{last}");
        }
        last = format!("(at {:?})", Instant::now());
        std::thread::sleep(Duration::from_millis(100));
    }
}

// --- AF_PACKET injector ---------------------------------------------------

fn open_packet_socket(ifindex: u32) -> OwnedFd {
    let proto_be: u16 = 0x0003u16.to_be();
    let fd = unsafe { libc::socket(libc::PF_PACKET, libc::SOCK_RAW, i32::from(proto_be)) };
    assert!(
        fd >= 0,
        "socket(PF_PACKET): {}",
        std::io::Error::last_os_error()
    );
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = proto_be;
    sll.sll_ifindex = ifindex as i32;
    let rc = unsafe {
        libc::bind(
            owned.as_raw_fd(),
            &sll as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "bind(PF_PACKET): {}",
        std::io::Error::last_os_error()
    );
    owned
}

fn send_frame(fd: &OwnedFd, ifindex: u32, frame: &[u8]) {
    let mut sll: libc::sockaddr_ll = unsafe { mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_ifindex = ifindex as i32;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&frame[0..6]);
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr() as *const _,
            frame.len(),
            0,
            &sll as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    assert_eq!(
        sent,
        frame.len() as isize,
        "sendto: {}",
        std::io::Error::last_os_error()
    );
}

// --- frame builders --------------------------------------------------------

const MAC_X: [u8; 6] = [0x02, 0, 0, 0, 0, 0x77];
const MAC_Y: [u8; 6] = [0x02, 0, 0, 0, 0, 0x78];
const MAC_Z: [u8; 6] = [0x02, 0, 0, 0, 0, 0x79];

fn mac_str(m: [u8; 6]) -> String {
    packetframe_common::config::format_mac(m)
}

fn arp_request(eth_src: [u8; 6], sha: [u8; 6], spa: Ipv4Addr, tpa: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::with_capacity(60);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&eth_src);
    f.extend_from_slice(&0x0806u16.to_be_bytes());
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    f.push(6);
    f.push(4);
    f.extend_from_slice(&1u16.to_be_bytes());
    f.extend_from_slice(&sha);
    f.extend_from_slice(&spa.octets());
    f.extend_from_slice(&[0u8; 6]);
    f.extend_from_slice(&tpa.octets());
    while f.len() < 60 {
        f.push(0);
    }
    f
}

fn icmp6(
    eth_src: [u8; 6],
    eth_dst: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    icmp_type: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&eth_dst);
    f.extend_from_slice(&eth_src);
    f.extend_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    f.push(58);
    f.push(255);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    f.push(icmp_type);
    f.push(0);
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(body);
    f
}

fn solicited_node(a: Ipv6Addr) -> Ipv6Addr {
    let o = a.octets();
    Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    )
}

fn ns_with_sllao(src_mac: [u8; 6], src: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0];
    body.extend_from_slice(&target.octets());
    body.extend_from_slice(&[1, 1]);
    body.extend_from_slice(&src_mac);
    let snm = solicited_node(target);
    let mut dst_mac = [0x33, 0x33, 0, 0, 0, 0];
    dst_mac[2..].copy_from_slice(&snm.octets()[12..]);
    icmp6(src_mac, dst_mac, src, snm, 135, &body)
}

fn na_with_tllao(src_mac: [u8; 6], src: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
    let mut body = vec![0x20, 0, 0, 0];
    body.extend_from_slice(&target.octets());
    body.extend_from_slice(&[2, 1]);
    body.extend_from_slice(&src_mac);
    let all_nodes = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    icmp6(
        src_mac,
        [0x33, 0x33, 0, 0, 0, 1],
        src,
        all_nodes,
        136,
        &body,
    )
}

/// A solicited NA (Solicited + Override) unicast to the snooped
/// device's own MAC and address — the answer to a solicitation the
/// router sent, which is what a vpp-offload glean draws from a
/// customer host.
fn na_solicited_unicast(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    target: Ipv6Addr,
) -> Vec<u8> {
    let mut body = vec![0x60, 0, 0, 0];
    body.extend_from_slice(&target.octets());
    body.extend_from_slice(&[2, 1]);
    body.extend_from_slice(&src_mac);
    icmp6(src_mac, dst_mac, src, dst, 136, &body)
}

// --- the engine under test --------------------------------------------------

struct Rig {
    names: Names,
    _guard: NetnsGuard,
    _ns_fd: OwnedFd,
    engine: Option<EngineHandle>,
    injector: OwnedFd,
    b_ifindex: u32,
}

impl Rig {
    /// Enter the netns, start the engine (its runtime threads inherit
    /// the namespace from this thread), open the injector on veth B.
    fn start() -> Self {
        Self::start_with(None)
    }

    /// [`Self::start`], with the engine's multicast receive buffer set to
    /// `rcvbuf` bytes when given.
    fn start_with(rcvbuf: Option<usize>) -> Self {
        let names = Names::new();
        let guard = NetnsGuard::setup(&names);
        let ns_fd = enter_netns(&names.netns);
        let s = format!(
            "module neigh-snoop\n  bridge {a}\n  prefix {a} 198.51.100.0/24\n  \
             prefix {a} 2001:db8::/64\n  prefix {a} fe80::/10\n  install-rate 500/1s\n  \
             coverage-interval 5s\n",
            a = names.veth_a
        );
        let c = Config::parse(&s).unwrap();
        let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
        std::fs::create_dir_all(&names.persist).unwrap();
        let engine = match rcvbuf {
            None => EngineHandle::start(cfg, names.persist.clone()),
            Some(bytes) => {
                EngineHandle::start_with_multicast_rcvbuf(cfg, names.persist.clone(), bytes)
            }
        }
        .expect("engine start");
        let b_ifindex = if_nametoindex(&names.veth_b);
        let injector = open_packet_socket(b_ifindex);
        Self {
            names,
            _guard: guard,
            _ns_fd: ns_fd,
            engine: Some(engine),
            injector,
            b_ifindex,
        }
    }

    /// An `ix-mode` bridge with `extra` directives appended. `before`
    /// runs once the namespace exists and before the engine starts: to
    /// write a persisted table, or to give the kernel rows of its own.
    fn start_ix(extra: &str, before: impl FnOnce(&Names)) -> Self {
        let names = Names::new();
        let guard = NetnsGuard::setup(&names);
        std::fs::create_dir_all(&names.persist).unwrap();
        before(&names);
        let ns_fd = enter_netns(&names.netns);
        let s = format!(
            "module neigh-snoop\n  bridge {a} ix-mode\n  prefix {a} 198.51.100.0/24\n  \
             prefix {a} 2001:db8::/64\n  install-rate 500/1s\n{extra}",
            a = names.veth_a
        );
        let c = Config::parse(&s).unwrap();
        let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
        let engine = EngineHandle::start(cfg, names.persist.clone()).expect("engine start");
        let b_ifindex = if_nametoindex(&names.veth_b);
        let injector = open_packet_socket(b_ifindex);
        Self {
            names,
            _guard: guard,
            _ns_fd: ns_fd,
            engine: Some(engine),
            injector,
            b_ifindex,
        }
    }

    fn inject(&self, frame: &[u8]) {
        send_frame(&self.injector, self.b_ifindex, frame);
    }

    fn neigh(&self, ip: &str) -> Option<String> {
        neigh_line(&self.names.netns, &self.names.veth_a, ip)
    }

    fn set_neigh(&self, ip: &str, mac: Option<[u8; 6]>, nud: &str) {
        let mut cmd = vec!["ip", "neigh", "replace", ip];
        let m;
        if let Some(mac) = mac {
            m = mac_str(mac);
            cmd.extend_from_slice(&["lladdr", &m]);
        }
        cmd.extend_from_slice(&["dev", &self.names.veth_a, "nud", nud]);
        ns_run(&self.names.netns, &cmd);
    }

    fn snapshot(&self) -> Snapshot {
        self.engine.as_ref().unwrap().snapshot()
    }

    fn wait_neigh(&self, ip: &str, pred: impl Fn(&str) -> bool) -> String {
        wait_for(Duration::from_secs(5), &format!("neighbour {ip}"), || {
            self.neigh(ip).filter(|l| pred(l))
        })
    }

    fn wait_counter(&self, what: &str, mut f: impl FnMut(&Snapshot) -> bool) {
        wait_for(Duration::from_secs(5), what, || {
            let s = self.snapshot();
            f(&s).then(|| format!("{s:?}"))
        });
    }

    fn stop(mut self) {
        let started = Instant::now();
        self.engine.take().unwrap().shutdown();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "shutdown must return inside the detach budget"
        );
    }
}

fn v4(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, n)
}
fn v6(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)
}
fn ll(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, last)
}

// --- tests -----------------------------------------------------------------

/// (a) A third-party ARP request — one the kernel ignores because its
/// target is not ours — is learned and installed as STALE with the
/// sender's MAC, and the echo confirms it.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn learns_third_party_arp_and_installs_stale() {
    let rig = Rig::start();
    assert!(rig.neigh("198.51.100.77").is_none(), "clean start");
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    let line = rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("install confirmed", |s| {
        s.bridges[0].counters.installs[InstallOutcome::Confirmed.index()] >= 1
    });
    let s = rig.snapshot();
    assert_eq!(s.bridges[0].table_entries, 1);
    assert!(
        s.bridges[0].promisc_confirmed,
        "kernel reports promiscuity for the device: {s:?}"
    );
    assert_eq!(
        s.bridges[0].counters.frames[0], 1,
        "one arp_request counted"
    );
    rig.stop();
}

/// (b) NS with a source link-layer option teaches its source; an
/// unsolicited NA from a link-local source teaches both the target and
/// the source.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn learns_ns_and_na_pairs() {
    let rig = Rig::start();
    rig.inject(&ns_with_sllao(MAC_X, v6(0x77), v6(0x200)));
    rig.inject(&na_with_tllao(MAC_Y, ll(0x78), v6(0x78)));
    for (ip, mac) in [
        ("2001:db8::77", MAC_X),
        ("2001:db8::78", MAC_Y),
        ("fe80::78", MAC_Y),
    ] {
        let line = rig.wait_neigh(ip, |l| l.contains("STALE"));
        assert!(line.contains(&mac_str(mac)), "{ip}: {line}");
    }
    // The snapshot is published once per housekeeping tick; wait for it
    // rather than reading the previous tick's.
    rig.wait_counter("three entries", |s| s.bridges[0].table_entries == 3);
    rig.stop();
}

/// (b2) A solicited NA addressed to the router itself, for a global
/// the kernel never asked about, is learned and installed STALE. The
/// kernel discards such an answer — it holds no INCOMPLETE entry for the
/// target, and neither 5.15 (no `accept_untracked_na`) nor 6.6 (off by
/// default) creates one — so the entry below can only be the engine's.
/// This is the leg a customer VLAN behind a vpp-offload `local-route6`
/// stands on: VPP's glean solicits, the host answers the bridge's MAC,
/// and nothing else on the box ever learns the answer.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn learns_a_solicited_na_the_kernel_discards() {
    let rig = Rig::start();
    let a_mac = mac_of(&rig.names.veth_a);
    assert!(rig.neigh("2001:db8::79").is_none(), "clean start");
    rig.inject(&na_solicited_unicast(
        MAC_Z,
        a_mac,
        ll(0x79),
        v6(1),
        v6(0x79),
    ));
    let line = rig.wait_neigh("2001:db8::79", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_Z)), "{line}");
    rig.wait_counter("install confirmed", |s| {
        s.bridges[0].counters.installs[InstallOutcome::Confirmed.index()] >= 1
    });
    rig.stop();
}

/// (c1)(c3)(c4) The never-downgrade / never-override rules against
/// real kernel state: a REACHABLE entry with the same MAC is left
/// alone; a REACHABLE entry with another MAC is left alone and counted
/// as a conflict; a STALE entry with another MAC is replaced.
///
/// The conflict and override cases use IPv6 solicitations on purpose.
/// For IPv4, Linux itself updates an *existing* neighbour entry from
/// any ARP packet whose sender it already knows (`arp_process`, with a
/// one-second lock time), so an ARP-based version of this test observes
/// the kernel's own update and proves nothing about the engine. The
/// kernel ignores a third-party NS's source unless the target is ours.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn never_downgrades_or_overrides_confirmed_entries() {
    let rig = Rig::start();
    rig.set_neigh("198.51.100.77", Some(MAC_X), "reachable");
    rig.set_neigh("2001:db8::77", Some(MAC_X), "reachable");
    rig.set_neigh("2001:db8::78", Some(MAC_X), "stale");
    // Let the mirror pick them up via the multicast echo.
    std::thread::sleep(Duration::from_millis(300));

    // Same MAC as a confirmed entry: nothing to do (the kernel also
    // keeps REACHABLE for a same-lladdr non-admin update).
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_counter("same_mac skip", |s| {
        s.bridges[0].counters.installs[InstallOutcome::Skipped(SkipReason::SameMac).index()] >= 1
    });
    let line = rig.neigh("198.51.100.77").unwrap();
    assert!(
        line.contains("REACHABLE") && line.contains(&mac_str(MAC_X)),
        "{line}"
    );

    // Another MAC for a confirmed entry: counted, not installed.
    rig.inject(&ns_with_sllao(MAC_Y, v6(0x77), v6(0x200)));
    rig.wait_counter("mac_conflict", |s| {
        s.bridges[0].counters.installs[InstallOutcome::Skipped(SkipReason::MacConflict).index()]
            >= 1
    });
    std::thread::sleep(Duration::from_millis(200));
    let line = rig.neigh("2001:db8::77").unwrap();
    assert!(
        line.contains("REACHABLE") && line.contains(&mac_str(MAC_X)),
        "a confirmed entry must not be overridden: {line}"
    );

    // Another MAC for a STALE entry: replaced.
    rig.inject(&ns_with_sllao(MAC_Z, v6(0x78), v6(0x200)));
    let line = rig.wait_neigh("2001:db8::78", |l| l.contains(&mac_str(MAC_Z)));
    assert!(line.contains("STALE"), "{line}");
    rig.wait_counter("no install failures", |s| {
        s.bridges[0].counters.installs[InstallOutcome::Confirmed.index()] >= 1
            && s.bridges[0].counters.installs[InstallOutcome::Failed.index()] == 0
    });
    rig.stop();
}

/// (c5) An install decided on a row the mirror lacks cannot overwrite a
/// MAC the kernel holds. The mirror can lack a live row with nothing to
/// say so (a neighbour dump taken during churn can skip one, and the
/// kernel never flags a neighbour dump `NLM_F_DUMP_INTR`), so such an
/// install is written without `NLM_F_REPLACE`: a REACHABLE entry keeps
/// its confirmed MAC. It must still fill an unresolved entry the mirror
/// never heard of (an entry created FAILED or INCOMPLETE emits no
/// notification), as `NLM_F_EXCL` would not, and create an absent one.
/// The same write serves a row the mirror holds unresolved, which can
/// resolve before the write lands. An install over a STALE row the
/// mirror holds replaces it, as before.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn an_install_on_a_missing_row_never_overrides_a_kernel_mac() {
    use packetframe_neigh_snoop::netlink::install_stale;
    use packetframe_neigh_snoop::table::InstallMode;
    use std::net::IpAddr;

    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _ns_fd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);
    let neigh = |ip: &str| neigh_line(&names.netns, &names.veth_a, ip).unwrap_or_default();
    let set = |ip: &str, lladdr: Option<[u8; 6]>, nud: &str| {
        let m = lladdr.map(mac_str);
        let mut cmd = vec!["ip", "neigh", "replace", ip];
        if let Some(m) = &m {
            cmd.extend_from_slice(&["lladdr", m]);
        }
        cmd.extend_from_slice(&["dev", &names.veth_a, "nud", nud]);
        ns_run(&names.netns, &cmd);
    };
    set("198.51.100.90", Some(MAC_X), "reachable");
    set("198.51.100.91", None, "failed");
    assert!(neigh("198.51.100.91").contains("FAILED"), "precondition");

    // A current-thread runtime runs on this thread, inside the netns.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(async {
        let (conn, handle, _) = rtnetlink::new_connection().expect("netlink connection");
        tokio::spawn(conn);
        let install = |n: u8, mode| install_stale(&handle, ifindex, IpAddr::V4(v4(n)), MAC_Y, mode);

        // The kernel answers success and changes nothing.
        assert_eq!(install(90, InstallMode::NoOverride).await, Ok(()));
        let line = neigh("198.51.100.90");
        assert!(
            line.contains("REACHABLE") && line.contains(&mac_str(MAC_X)),
            "a confirmed MAC the mirror missed must not be overwritten: {line}"
        );

        assert_eq!(install(91, InstallMode::NoOverride).await, Ok(()));
        let line = neigh("198.51.100.91");
        assert!(
            line.contains("STALE") && line.contains(&mac_str(MAC_Y)),
            "an unresolved entry the mirror missed is still filled: {line}"
        );

        assert_eq!(install(92, InstallMode::NoOverride).await, Ok(()));
        let line = neigh("198.51.100.92");
        assert!(
            line.contains("STALE") && line.contains(&mac_str(MAC_Y)),
            "an absent entry is created: {line}"
        );

        // Decided while the row was FAILED; confirmed with another MAC
        // before the write lands (Codex Security finding occ_4bacbca3).
        use packetframe_neigh_snoop::table::InstallReason;
        set("198.51.100.93", None, "failed");
        set("198.51.100.93", Some(MAC_X), "reachable");
        assert_eq!(install(93, InstallReason::Unusable.mode()).await, Ok(()));
        let line = neigh("198.51.100.93");
        assert!(
            line.contains("REACHABLE") && line.contains(&mac_str(MAC_X)),
            "a row confirmed after an unresolved decision must keep its MAC: {line}"
        );

        assert_eq!(install(90, InstallMode::Replace).await, Ok(()));
        let line = neigh("198.51.100.90");
        assert!(
            line.contains("STALE") && line.contains(&mac_str(MAC_Y)),
            "a row the mirror holds is replaced: {line}"
        );
    });
}

/// (c2) A FAILED entry is repaired from a solicitation. Uses NS on
/// purpose: for ARP the kernel itself would update an existing FAILED
/// entry from a third-party request and mask a regression here.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn repairs_failed_entry_from_ns() {
    let rig = Rig::start();
    rig.set_neigh("2001:db8::77", None, "failed");
    std::thread::sleep(Duration::from_millis(300));
    let before = rig.neigh("2001:db8::77").unwrap();
    assert!(before.contains("FAILED"), "{before}");
    rig.inject(&ns_with_sllao(MAC_X, v6(0x77), v6(0x200)));
    let line = rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.stop();
}

/// (d) An ARP whose sender hardware address disagrees with the
/// Ethernet source is refused and counted; nothing is installed.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn rejects_sha_mismatch() {
    let rig = Rig::start();
    rig.inject(&arp_request(MAC_X, MAC_Y, v4(77), v4(200)));
    rig.wait_counter("sha_mismatch counted", |s| {
        let idx = packetframe_neigh_snoop::frame::Reject::ShaMismatch.index();
        s.bridges[0].counters.parse_rejects[idx] >= 1
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        rig.neigh("198.51.100.77").is_none(),
        "nothing installed from a forged frame"
    );
    assert_eq!(rig.snapshot().bridges[0].table_entries, 0);
    rig.stop();
}

/// The persisted table is written after a learn, and a fresh engine
/// over the same directory re-seeds the kernel from it.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn persists_and_reseeds_on_restart() {
    let mut rig = Rig::start();
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    let path = rig.names.persist.join(format!("{}.json", rig.names.veth_a));
    wait_for(Duration::from_secs(6), "persist file", || {
        std::fs::read_to_string(&path)
            .ok()
            .filter(|s| s.contains("198.51.100.77"))
    });
    // Stop, flush the kernel table, restart over the same directory.
    let engine = rig.engine.take().unwrap();
    engine.shutdown();
    ns_run(
        &rig.names.netns,
        &["ip", "neigh", "flush", "dev", &rig.names.veth_a],
    );
    assert!(rig.neigh("198.51.100.77").is_none());
    let s = format!(
        "module neigh-snoop\n  bridge {a}\n  prefix {a} 198.51.100.0/24\n  install-rate 500/1s\n",
        a = rig.names.veth_a
    );
    let c = Config::parse(&s).unwrap();
    let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
    rig.engine = Some(EngineHandle::start(cfg, rig.names.persist.clone()).expect("restart"));
    let line = rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("seed confirmed", |s| {
        s.bridges[0].counters.seeds
            [packetframe_neigh_snoop::snapshot::SeedOutcome::Confirmed.index()]
            >= 1
    });
    rig.stop();
}

/// Zero emissions in miniature: a tap on the injector side sees no
/// ARP or ND from the snooped interface's MAC across a whole learn
/// cycle. The kernel's own probes would appear here if an installer
/// ever wrote a state that triggers resolution instead of STALE.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn emits_nothing() {
    let rig = Rig::start();
    let a_mac = mac_of(&rig.names.veth_a);

    let tap = open_packet_socket(rig.b_ifindex);
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.inject(&ns_with_sllao(MAC_Y, v6(0x78), v6(0x200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    rig.wait_neigh("2001:db8::78", |l| l.contains("STALE"));
    std::thread::sleep(Duration::from_secs(1));
    // Drain the tap: anything ARP or ICMPv6-ND with A's MAC as source.
    let mut buf = [0u8; 2048];
    let mut ours = 0usize;
    loop {
        let n = unsafe {
            libc::recv(
                tap.as_raw_fd(),
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        let f = &buf[..n as usize];
        if f.len() >= 14 && f[6..12] == a_mac {
            let ethertype = u16::from_be_bytes([f[12], f[13]]);
            let is_arp = ethertype == 0x0806;
            let is_nd = ethertype == 0x86dd
                && f.len() > 54
                && f[20] == 58
                && (f[54] == 135 || f[54] == 136);
            if is_arp || is_nd {
                ours += 1;
            }
        }
    }
    assert_eq!(
        ours, 0,
        "the snooped interface emitted ARP/ND during a learn cycle"
    );
    rig.stop();
}

/// A persisted table as a previous run would have left it: each entry
/// `(address, MAC, last heard this long ago)`.
fn write_cache(names: &Names, entries: &[(Ipv6Addr, [u8; 6], Duration)]) {
    let now = std::time::SystemTime::now();
    let mut t = LearnedTable::new(64);
    for &(ip, mac, ago) in entries {
        t.insert_restored(
            ip.into(),
            LearnedEntry {
                mac,
                first_seen: now - ago,
                last_seen: now - ago,
                last_seen_mono: Instant::now(),
                source: Source::NeighborSolicitation,
                last_install: None,
                restored: false,
            },
        );
    }
    let json = persist::to_json(&t, &names.veth_a, now);
    persist::save(&persist::file_path(&names.persist, &names.veth_a), &json).unwrap();
}

/// ARP and ICMPv6 ND frames the tap holds with `src` as the Ethernet
/// source, drained without blocking.
fn own_arp_nd(tap: &OwnedFd, src: [u8; 6]) -> usize {
    let mut buf = [0u8; 2048];
    let mut ours = 0usize;
    loop {
        let n = unsafe {
            libc::recv(
                tap.as_raw_fd(),
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            return ours;
        }
        let f = &buf[..n as usize];
        if f.len() >= 14 && f[6..12] == src {
            let ethertype = u16::from_be_bytes([f[12], f[13]]);
            let is_arp = ethertype == 0x0806;
            let is_nd = ethertype == 0x86dd
                && f.len() > 54
                && f[20] == 58
                && (f[54] == 135 || f[54] == 136);
            if is_arp || is_nd {
                ours += 1;
            }
        }
    }
}

const MIN: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);

/// The start-up seed from the persisted table: an entry heard within
/// `seed-max-age` is installed STALE at once; one heard longer ago is
/// dropped and counted; and a MAC the kernel already holds (here
/// REACHABLE, and STALE with another MAC: both learned since, so newer
/// than the file) is never replaced.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn start_seed_honours_age_and_never_replaces_a_kernel_mac() {
    let rig = Rig::start_ix("  seed-max-age 1d\n", |names| {
        write_cache(
            names,
            &[
                (v6(0x77), MAC_X, MIN),
                (v6(0x78), MAC_Y, 3 * 24 * HOUR),
                (v6(0x79), MAC_Z, MIN),
                (v6(0x7a), MAC_Z, MIN),
            ],
        );
        let a = names.veth_a.as_str();
        let (x, y) = (mac_str(MAC_X), mac_str(MAC_Y));
        ns_run(
            &names.netns,
            &[
                "ip",
                "neigh",
                "replace",
                "2001:db8::79",
                "lladdr",
                &x,
                "dev",
                a,
                "nud",
                "reachable",
            ],
        );
        ns_run(
            &names.netns,
            &[
                "ip",
                "neigh",
                "replace",
                "2001:db8::7a",
                "lladdr",
                &y,
                "dev",
                a,
                "nud",
                "stale",
            ],
        );
    });
    let line = rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("seed confirmed, too-old entry counted", |s| {
        let c = &s.bridges[0].counters;
        c.seeds[SeedOutcome::Confirmed.index()] >= 1 && c.seeds[SeedOutcome::Expired.index()] == 1
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        rig.neigh("2001:db8::78").is_none(),
        "older than seed-max-age: never installed"
    );
    let held = rig.neigh("2001:db8::79").unwrap();
    assert!(
        held.contains(&mac_str(MAC_X)),
        "a confirmed MAC stays: {held}"
    );
    let held = rig.neigh("2001:db8::7a").unwrap();
    assert!(
        held.contains(&mac_str(MAC_Y)),
        "a kernel STALE MAC stays: {held}"
    );
    let s = rig.snapshot();
    let c = &s.bridges[0].counters;
    assert_eq!(c.seeds[SeedOutcome::Confirmed.index()], 1, "{c:?}");
    assert!(
        c.installs[InstallOutcome::Skipped(SkipReason::KernelMac).index()] >= 1,
        "{c:?}"
    );
    rig.stop();
}

/// `rearm-failed`, in the shape it exists for: a persisted entry is
/// seeded, the kernel fails it (its unicast probes went unanswered while
/// the fabric path was down), and nothing on the fabric repeats the MAC.
/// It is put back at once, but not again inside the backoff gap; an
/// entry heard longer ago than the limit is left alone; a live sighting
/// with a new MAC replaces the persisted one (counted) and starts a new
/// episode, whose re-arm carries the new MAC. Nothing is transmitted.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn rearm_failed_restores_a_failed_mac_within_its_bounds() {
    let rig = Rig::start_ix("  rearm-failed 3600s\n", |names| {
        write_cache(
            names,
            &[(v6(0x76), MAC_Z, 2 * MIN), (v6(0x78), MAC_Y, 2 * HOUR)],
        );
    });
    rig.wait_neigh("2001:db8::76", |l| l.contains("STALE"));
    rig.wait_neigh("2001:db8::78", |l| l.contains("STALE"));
    let a_mac = mac_of(&rig.names.veth_a);
    let tap = open_packet_socket(rig.b_ifindex);
    let rearm = |s: &Snapshot, o: RearmOutcome| s.bridges[0].counters.rearms[o.index()];

    rig.set_neigh("2001:db8::76", None, "failed");
    let line = rig.wait_neigh("2001:db8::76", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_Z)), "{line}");
    rig.wait_counter("re-arm confirmed", |s| {
        rearm(s, RearmOutcome::Confirmed) == 1
    });

    // Failed again inside the 30 s gap: left FAILED for now.
    rig.set_neigh("2001:db8::76", None, "failed");
    std::thread::sleep(Duration::from_millis(1500));
    let line = rig.neigh("2001:db8::76").unwrap();
    assert!(line.contains("FAILED"), "{line}");
    assert_eq!(rearm(&rig.snapshot(), RearmOutcome::Requested), 1);

    // Heard two hours ago, the limit is one: left to the peer.
    rig.set_neigh("2001:db8::78", None, "failed");
    rig.wait_counter("too old counted", |s| rearm(s, RearmOutcome::TooOld) == 1);
    std::thread::sleep(Duration::from_millis(500));
    let line = rig.neigh("2001:db8::78").unwrap();
    assert!(line.contains("FAILED"), "{line}");

    // The peer speaks with a new MAC: the persisted one is replaced.
    rig.inject(&ns_with_sllao(MAC_X, v6(0x76), v6(0x200)));
    let line = rig.wait_neigh("2001:db8::76", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("replacement counted", |s| {
        s.bridges[0].counters.seeds[SeedOutcome::Replaced.index()] == 1
    });

    // A new episode: re-armed at once, with the MAC heard last.
    rig.set_neigh("2001:db8::76", None, "failed");
    let line = rig.wait_neigh("2001:db8::76", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("second re-arm confirmed", |s| {
        rearm(s, RearmOutcome::Confirmed) == 2 && rearm(s, RearmOutcome::Requested) == 2
    });

    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        own_arp_nd(&tap, a_mac),
        0,
        "the snooped interface emitted ARP/ND while re-arming"
    );
    rig.stop();
}

/// What the kernel itself sends for a STALE entry it is asked to use,
/// which is the whole of what a seed or a re-arm sets off: traffic moves
/// STALE to DELAY, then PROBE sends `ucast_probes` neighbour
/// solicitations unicast to the held MAC, then, with `mcast_resolicit`
/// at its default 0, the entry goes FAILED with nothing multicast. With
/// `rearm-failed` the failure is re-armed STALE, and the cycle again
/// emits only unicast. A multicast NS here would be what an IX fabric
/// drops (and what an exchange forbids). Timers are shortened only to
/// keep the test quick.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn a_used_stale_entry_is_probed_unicast_only() {
    let rig = Rig::start_ix("  rearm-failed 3600s\n", |names| {
        let a = &names.veth_a;
        for (key, val) in [("delay_first_probe_time", "1"), ("retrans_time_ms", "300")] {
            ns_run(
                &names.netns,
                &["sysctl", "-wq", &format!("net.ipv6.neigh.{a}.{key}={val}")],
            );
        }
    });
    let resolicit = ns_capture(
        &rig.names.netns,
        &[
            "sysctl",
            "-n",
            &format!("net.ipv6.neigh.{}.mcast_resolicit", rig.names.veth_a),
        ],
    );
    assert_eq!(resolicit.trim(), "0", "the default this rests on");
    rig.inject(&ns_with_sllao(MAC_X, v6(0x77), v6(0x200)));
    rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    let a_mac = mac_of(&rig.names.veth_a);
    let tap = open_packet_socket(rig.b_ifindex);

    // Traffic to it; nothing on veth B answers.
    let sock = std::net::UdpSocket::bind("[::]:0").unwrap();
    sock.send_to(b"x", "[2001:db8::77]:9").unwrap();
    wait_for(Duration::from_secs(10), "the kernel to fail it", || {
        let s = rig.snapshot();
        (s.bridges[0].counters.rearms[RearmOutcome::Confirmed.index()] >= 1)
            .then(|| "re-armed after FAILED".to_string())
    });
    let line = rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");

    // Every ND frame veth A sent, by destination MAC.
    let mut buf = [0u8; 2048];
    let (mut unicast, mut other) = (0usize, 0usize);
    loop {
        let n = unsafe {
            libc::recv(
                tap.as_raw_fd(),
                buf.as_mut_ptr() as *mut _,
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n <= 0 {
            break;
        }
        let f = &buf[..n as usize];
        let nd = f.len() > 54
            && f[6..12] == a_mac
            && u16::from_be_bytes([f[12], f[13]]) == 0x86dd
            && f[20] == 58
            && (f[54] == 135 || f[54] == 136);
        let arp = f.len() >= 14 && f[6..12] == a_mac && f[12..14] == [0x08, 0x06];
        if nd && f[0..6] == MAC_X {
            unicast += 1;
        } else if nd || arp {
            other += 1;
        }
    }
    assert!(
        unicast >= 1,
        "the kernel confirms a STALE entry by unicast probe"
    );
    assert_eq!(other, 0, "no multicast NS or ARP from the cycle");
    rig.stop();
}

/// Without `rearm-failed` (the default) a neighbour the kernel failed
/// stays failed until the peer is heard again.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn without_rearm_failed_a_failed_neighbour_waits_for_the_peer() {
    let rig = Rig::start_ix("", |_| {});
    rig.inject(&ns_with_sllao(MAC_X, v6(0x77), v6(0x200)));
    rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    rig.set_neigh("2001:db8::77", None, "failed");
    std::thread::sleep(Duration::from_millis(1500));
    let line = rig.neigh("2001:db8::77").unwrap();
    assert!(line.contains("FAILED"), "{line}");
    assert!(rig.snapshot().bridges[0]
        .counters
        .rearms
        .iter()
        .all(|v| *v == 0));
    rig.stop();
}

/// `rearm-failed` added by SIGHUP picks up a neighbour the kernel failed
/// before: that failure is never reported again, so the reload looks.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn hot_enabling_rearm_failed_repairs_an_already_failed_neighbour() {
    let rig = Rig::start_ix("", |_| {});
    rig.inject(&ns_with_sllao(MAC_X, v6(0x77), v6(0x200)));
    rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    rig.set_neigh("2001:db8::77", None, "failed");
    std::thread::sleep(Duration::from_millis(500));
    assert!(rig.neigh("2001:db8::77").unwrap().contains("FAILED"));
    let s = format!(
        "module neigh-snoop\n  bridge {a} ix-mode\n  prefix {a} 198.51.100.0/24\n  \
         prefix {a} 2001:db8::/64\n  install-rate 500/1s\n  rearm-failed 3600s\n",
        a = rig.names.veth_a
    );
    let c = Config::parse(&s).unwrap();
    let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
    rig.engine.as_ref().unwrap().reconfigure(cfg);
    let line = rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("re-arm confirmed", |s| {
        s.bridges[0].counters.rearms[RearmOutcome::Confirmed.index()] == 1
    });
    rig.stop();
}

/// Notifications the kernel drops on a full receive buffer are made good
/// by a re-read. The engine's multicast buffer is shrunk to the kernel's
/// minimum (about one message), so one `ip neigh flush` — every delete in
/// a single request, every `RTM_DELNEIGH` emitted back to back, the way a
/// port bounce flushes a peering LAN — overruns it and most deletes are
/// never heard. Without the re-read the mirror keeps those addresses as
/// resolved for good and nothing puts them back in the kernel: coverage
/// stays near full over an empty table, the gate keeps them as
/// participants, and no frame arrives here to trigger a re-install. With
/// it, the mirror learns they are gone and the bridge is re-seeded.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn neighbours_flushed_unheard_are_re_read_and_re_seeded() {
    const N: u8 = 40;
    let rig = Rig::start_with(Some(1));
    let addr = |i: u8| v4(100 + i);
    for i in 0..N {
        let mac = [0x02, 0, 0, 0, 0x01, i];
        rig.inject(&arp_request(mac, mac, addr(i), v4(200)));
    }
    // Echoes can overrun the shrunk buffer too; a re-read then confirms
    // them, so allow for its pacing.
    wait_for(
        Duration::from_secs(15),
        "every learned address resolved in the mirror",
        || {
            let s = rig.snapshot();
            let c = s.bridges[0].participant_coverage;
            (c.total == u64::from(N) && c.resolved == u64::from(N)).then(|| format!("{s:?}"))
        },
    );
    let held = |table: &str| {
        (0..N)
            .filter(|i| {
                table
                    .lines()
                    .any(|l| l.starts_with(&format!("{} ", addr(*i))))
            })
            .count()
    };
    assert_eq!(
        held(&neigh_table(&rig.names.netns, &rig.names.veth_a)),
        usize::from(N),
        "every learned address installed"
    );

    let before = rig.snapshot();
    ns_run(
        &rig.names.netns,
        &["ip", "neigh", "flush", "dev", &rig.names.veth_a],
    );
    assert_eq!(
        held(&neigh_table(&rig.names.netns, &rig.names.veth_a)),
        0,
        "the flush emptied the kernel table"
    );
    // The premise: the burst overflowed the buffer. Without it this test
    // would pass on the event path alone and prove nothing.
    rig.wait_counter("an overrun reported for the flush", |s| {
        s.netlink.overruns > before.netlink.overruns
    });
    // Re-reads are paced (`RESYNC_MIN_INTERVAL`), and one may have run
    // just before for an overrun during the learning above. No frame is
    // injected from here on: only the re-read can put entries back.
    let deadline = Instant::now() + Duration::from_secs(15);
    let restored = loop {
        let n = held(&neigh_table(&rig.names.netns, &rig.names.veth_a));
        if n == usize::from(N) || Instant::now() >= deadline {
            break n;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let s = rig.snapshot();
    assert_eq!(
        restored,
        usize::from(N),
        "every flushed learned address re-seeded into the kernel: {:?}",
        s.netlink
    );
    // Counted as seeds: restored by the re-seed, not by anything else.
    // The snapshot trails by up to a housekeeping tick, and the re-seed's
    // echoes can overrun the buffer as well, so the mirror catches up by
    // its echoes or by the next re-read.
    let seeded = |s: &Snapshot| s.bridges[0].counters.seeds[SeedOutcome::Requested.index()];
    wait_for(
        Duration::from_secs(15),
        "the re-seed counted and the mirror agreeing with the restored table",
        || {
            let s = rig.snapshot();
            let c = s.bridges[0].participant_coverage;
            (seeded(&s) >= seeded(&before) + u64::from(N)
                && !s.netlink.resync_pending
                && c.total == u64::from(N)
                && c.resolved == u64::from(N))
            .then(|| format!("{s:?}"))
        },
    );
    let s = rig.snapshot();
    assert!(
        s.netlink.resyncs[ResyncOutcome::Ok.index()]
            > before.netlink.resyncs[ResyncOutcome::Ok.index()],
        "{:?}",
        s.netlink
    );
    let health = packetframe_neigh_snoop::health::health(&s);
    assert!(
        health.subsystems.iter().all(|r| r.name != "netlink"),
        "no re-read owed once applied: {health:?}"
    );
    rig.stop();
}

/// `RTM_NEWNEIGH` setting each `(addr, mac)` STALE on `ifindex`, all in
/// one `sendmsg`: the kernel applies them in one pass and emits every
/// notification back to back, which a shrunk buffer cannot keep up with.
/// (STALE because an entry created straight into FAILED or INCOMPLETE
/// emits no notification at all.)
fn neigh_stale_in_one_request(ifindex: u32, entries: &[(Ipv4Addr, [u8; 6])]) {
    use netlink_packet_core::{NetlinkMessage, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST};
    use netlink_packet_route::neighbour::{
        NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
    };
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
    use rtnetlink::sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

    let mut sock = Socket::new(NETLINK_ROUTE).expect("netlink socket");
    sock.bind_auto().expect("netlink bind");
    sock.connect(&SocketAddr::new(0, 0))
        .expect("netlink connect");
    let mut buf = Vec::new();
    for (seq, (a, mac)) in entries.iter().enumerate() {
        let mut m = NeighbourMessage::default();
        m.header.family = AddressFamily::Inet;
        m.header.ifindex = ifindex;
        m.header.state = NeighbourState::Stale;
        m.attributes
            .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(*a)));
        m.attributes
            .push(NeighbourAttribute::LinkLayerAddress(mac.to_vec()));
        let mut nl = NetlinkMessage::from(RouteNetlinkMessage::NewNeighbour(m));
        nl.header.flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE;
        nl.header.sequence_number = seq as u32 + 1;
        nl.finalize();
        let start = buf.len();
        buf.resize(start + (nl.header.length as usize).next_multiple_of(4), 0);
        nl.serialize(&mut buf[start..]);
    }
    let sent = sock.send(&buf, 0).expect("netlink send");
    assert_eq!(sent, buf.len(), "one datagram, every request");
}

/// A neighbour row that appears unheard is acted on too. Every learned
/// address is deleted with the engine listening (so the mirror holds no
/// row for any of them), then one request puts them all back STALE with
/// another MAC. Most of those notifications are lost to the shrunk
/// buffer, so the re-read is the first the mirror hears of them: rows
/// that *appeared*, none dropped or changed (a burst the engine hears in
/// full is deleted and sent again). They are repaired only if
/// the re-read re-seeds on that; no frame arrives to repair them
/// otherwise. A STALE entry holding another MAC is replaced only outside
/// the 30 s holddown since our last install of it, so the test waits it
/// out first.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn rows_that_appear_unheard_are_repaired() {
    const N: u8 = 40;
    let rig = Rig::start_with(Some(1));
    let addr = |i: u8| v4(100 + i);
    let mac = |i: u8| [0x02, 0, 0, 0, 0x02, i];
    let other = |i: u8| [0x02, 0, 0, 0, 0x03, i];
    for i in 0..N {
        rig.inject(&arp_request(mac(i), mac(i), addr(i), v4(200)));
    }
    let all_resolved = |s: &Snapshot| {
        let c = s.bridges[0].participant_coverage;
        c.total == u64::from(N) && c.resolved == u64::from(N)
    };
    wait_for(
        Duration::from_secs(15),
        "every learned address resolved in the mirror",
        || {
            let s = rig.snapshot();
            all_resolved(&s).then(|| format!("{s:?}"))
        },
    );
    let held = || {
        let table = neigh_table(&rig.names.netns, &rig.names.veth_a);
        (0..N)
            .filter(|i| {
                table
                    .lines()
                    .any(|l| l.starts_with(&format!("{} ", addr(*i))))
            })
            .count()
    };

    // Install dispatches so far: the learn's installs and any re-seed's.
    let dispatched = |s: &Snapshot| {
        let c = &s.bridges[0].counters;
        c.installs[InstallOutcome::Requested.index()] + c.seeds[SeedOutcome::Requested.index()]
    };
    // Waits until the install counters have not moved for 3 s; returns
    // their value.
    let settled = || {
        let mut last = dispatched(&rig.snapshot());
        let mut still_since = Instant::now();
        while still_since.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(500));
            let now = dispatched(&rig.snapshot());
            if now != last {
                last = now;
                still_since = Instant::now();
            }
        }
        last
    };
    let a_ifindex = if_nametoindex(&rig.names.veth_a);
    let entries: Vec<(Ipv4Addr, [u8; 6])> = (0..N).map(|i| (addr(i), other(i))).collect();

    // The burst below must overflow the buffer, and on a many-core host
    // the engine sometimes drains it fast enough that nothing is lost.
    // A burst heard in full proves nothing here, so delete and burst again.
    let mut overflowed = false;
    for attempt in 1..=3 {
        // Delete them all, one request per address, paced, so that each
        // RTM_DELNEIGH is heard and the mirror holds no row for any of them.
        // The premise can still fail on the shrunk buffer: a lost delete is an
        // overrun, and its re-read re-seeds every address. So a round counts
        // only if it ends with no overrun, nothing owed and nothing held;
        // otherwise wait for the re-seed and delete again.
        let mut clean = false;
        for _ in 0..3 {
            let round = rig.snapshot().netlink.overruns;
            for i in 0..N {
                ns_run(
                    &rig.names.netns,
                    &[
                        "ip",
                        "neigh",
                        "del",
                        &addr(i).to_string(),
                        "dev",
                        &rig.names.veth_a,
                    ],
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            // Long enough for an overrun to be reported and published.
            std::thread::sleep(Duration::from_secs(2));
            let s = rig.snapshot();
            if s.netlink.overruns == round
                && !s.netlink.resync_pending
                && s.bridges[0].participant_coverage.resolved == 0
                && held() == 0
            {
                clean = true;
                break;
            }
            wait_for(
                Duration::from_secs(20),
                "the re-seed after a lost delete",
                || {
                    let s = rig.snapshot();
                    (all_resolved(&s) && !s.netlink.resync_pending && held() == usize::from(N))
                        .then(|| format!("{s:?}"))
                },
            );
        }
        assert!(clean, "premise: a round of deletes was heard in full");

        // Out of the holddown (`DEFAULT_HOLDDOWN`, 30 s from each install's
        // dispatch), counted from the moment the install counters stop moving.
        let last = settled();
        std::thread::sleep(Duration::from_secs(31));
        let before = rig.snapshot();
        assert!(!before.netlink.resync_pending, "{:?}", before.netlink);
        assert_eq!(dispatched(&before), last, "no install since the wait began");

        neigh_stale_in_one_request(a_ifindex, &entries);
        // The premise: the burst overflowed the buffer, so some of the rows
        // reach the mirror only through the re-read.
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if rig.snapshot().netlink.overruns > before.netlink.overruns {
                overflowed = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if overflowed {
            break;
        }
        // Heard in full: let whatever the engine does with those rows land
        // before the next round deletes them.
        eprintln!("attempt {attempt}: the burst was heard in full; deleting and bursting again");
        settled();
    }
    assert!(
        overflowed,
        "premise: one of three bursts overflowed the buffer"
    );
    wait_for(
        Duration::from_secs(15),
        "every learned address re-seeded STALE with its learned MAC",
        || {
            let table = neigh_table(&rig.names.netns, &rig.names.veth_a);
            let repaired = (0..N).all(|i| {
                table.lines().any(|l| {
                    l.starts_with(&format!("{} ", addr(i)))
                        && l.contains(&mac_str(mac(i)))
                        && l.contains("STALE")
                })
            });
            repaired.then_some(table)
        },
    );
    rig.stop();
}

// --- FRR gate + route-server coverage, against a stateful fake vtysh ---

/// A `vtysh` stand-in that keeps the two prefix-lists in files, logs
/// every invocation (one line per process, so batching is visible),
/// and serves a canned received-routes JSON. Written by the test into
/// the scratch directory; the engine finds it via `PACKETFRAME_VTYSH`.
/// A `frr10` file in the state directory switches `show … prefix-list`
/// to FRR 10's per-daemon shape (a zebra `%` reply, then a `BGP:`
/// section), which the first gate parser read as "absent". A
/// `mgmtd-locked` file makes every config command fail the way FRR 10
/// with mgmtd does while another commit holds the candidate datastore
/// (error on stdout, exit 1), unless the invocation names bgpd alone
/// with `-d bgpd`, which never reaches mgmtd.
fn write_fake_vtysh(state: &std::path::Path) -> PathBuf {
    let script = format!(
        r#"#!/bin/sh
STATE="{state}"
echo "$*" >> "$STATE/log"
show_list() {{
  fam="$1"; name="$2"; f="$STATE/$3"; daemon=""
  if [ -f "$STATE/frr10" ]; then
    # FRR 10's per-daemon shape: zebra lacks the list, bgpd holds it.
    echo "% Can't find specified prefix-list"
    daemon="BGP: "
  fi
  if [ -f "$f" ]; then
    echo "$daemon$fam prefix-list $name: $(wc -l < "$f" | tr -d ' ') entries"
    sed 's/^/   /' "$f"
  elif [ -z "$daemon" ]; then
    echo "% Can't find specified prefix-list"
  fi
}}
del_line() {{
  f="$STATE/$1"; line="$2"
  grep -v -x -F -- "$line" "$f" > "$f.tmp" || true
  mv "$f.tmp" "$f"
}}
only=""
while [ $# -gt 0 ]; do
  if [ "$1" = "-d" ]; then
    shift; only="$1"
  elif [ "$1" = "-c" ]; then
    shift; cmd="$1"
    case "$cmd" in
      "show "*|"configure terminal") ;;
      *)
        if [ -f "$STATE/mgmtd-locked" ] && [ "$only" != "bgpd" ]; then
          echo "% command failed, could not lock candidate DS"
          exit 1
        fi;;
    esac
    case "$cmd" in
      "show version") echo "FRRouting 10.1.2 (fake)";;
      "show ip prefix-list "*) show_list ip "${{cmd##* }}" v4;;
      "show ipv6 prefix-list "*) show_list ipv6 "${{cmd##* }}" v6;;
      "show bgp ipv4 unicast neighbors "*" received-routes json") cat "$STATE/rs4.json";;
      "show bgp ipv6 unicast neighbors "*" received-routes json") echo '{{"receivedRoutes":{{}}}}';;
      "configure terminal") ;;
      "no ip prefix-list "*) del_line v4 "${{cmd#no ip prefix-list * }}";;
      "no ipv6 prefix-list "*) del_line v6 "${{cmd#no ipv6 prefix-list * }}";;
      "ip prefix-list "*) echo "${{cmd#ip prefix-list * }}" >> "$STATE/v4";;
      "ipv6 prefix-list "*) echo "${{cmd#ipv6 prefix-list * }}" >> "$STATE/v6";;
      *) echo "% Unknown command: $cmd" >&2; exit 1;;
    esac
  fi
  shift
done
"#,
        state = state.display()
    );
    let path = state.join("vtysh");
    std::fs::write(&path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

const RS_JSON: &str = r#"{"receivedRoutes":{
  "203.0.113.0/25":{"network":"203.0.113.0/25","nextHop":"198.51.100.77"},
  "203.0.113.128/25":{"network":"203.0.113.128/25","nextHop":"198.51.100.77"},
  "192.0.2.0/24":{"network":"192.0.2.0/24","nextHop":"198.51.100.90"}
}}"#;

/// (k) The gate reconciler against real kernel state and a fake vtysh:
/// a learned, confirmed neighbour lands in the v4 list in one batched
/// invocation with an explicit sequence number; the route-server join
/// counts the prefix behind an unheard next-hop as demoted; an
/// emptied list (FRR reload) is refilled; a deleted neighbour leaves
/// the list only after the removal hysteresis.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn gate_reconciles_lists_and_measures_route_server_coverage() {
    let names = Names::new();
    let guard = NetnsGuard::setup(&names);
    let ns_fd = enter_netns(&names.netns);
    std::fs::create_dir_all(&names.persist).unwrap();
    std::fs::write(names.persist.join("v4"), "seq 5 deny 0.0.0.0/32\n").unwrap();
    std::fs::write(names.persist.join("v6"), "seq 5 deny ::/128\n").unwrap();
    std::fs::write(names.persist.join("rs4.json"), RS_JSON).unwrap();
    let fake = write_fake_vtysh(&names.persist);
    // mgmtd's candidate datastore is locked for the whole test, as it was
    // on the reference deployment after its FRR started running mgmtd:
    // only a bgpd-only invocation can write.
    std::fs::write(names.persist.join("mgmtd-locked"), "").unwrap();
    // Read once, at engine start; the gate tests are serialized through
    // this env var by being one test.
    std::env::set_var("PACKETFRAME_VTYSH", &fake);

    let s = format!(
        "module neigh-snoop\n  bridge {a}\n  prefix {a} 198.51.100.0/24\n  \
         prefix {a} 2001:db8::/64\n  prefix {a} fe80::/10\n  install-rate 500/1s\n  \
         peer {a} 198.51.100.2 route-server\n  \
         frr-gate v4 GATE4 v6 GATE6 interval 5s remove-after 3s\n  \
         rs-coverage-interval 5s\n",
        a = names.veth_a
    );
    let c = Config::parse(&s).unwrap();
    let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
    let engine = EngineHandle::start(cfg, names.persist.clone()).expect("engine start");
    let b_ifindex = if_nametoindex(&names.veth_b);
    let injector = open_packet_socket(b_ifindex);
    let rig = Rig {
        names,
        _guard: guard,
        _ns_fd: ns_fd,
        engine: Some(engine),
        injector,
        b_ifindex,
    };
    let v4_file = rig.names.persist.join("v4");
    let log_file = rig.names.persist.join("log");
    let entry = "seq 100 permit 198.51.100.77/32";

    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    wait_for(Duration::from_secs(15), "gate add", || {
        std::fs::read_to_string(&v4_file)
            .ok()
            .filter(|s| s.contains(entry))
    });
    let log = std::fs::read_to_string(&log_file).unwrap();
    let batch = log
        .lines()
        .find(|l| l.contains("configure terminal"))
        .expect("one configure invocation");
    assert!(
        batch.contains(entry),
        "the add rides in the configure batch: {batch}"
    );
    assert!(
        log.lines()
            .all(|l| l.starts_with("-d bgpd ") || !l.contains("prefix-list")),
        "every gate invocation names bgpd alone: {log}"
    );
    assert!(
        !std::fs::read_to_string(&v4_file)
            .unwrap()
            .contains("seq 5 permit"),
        "placeholders untouched"
    );
    rig.wait_counter("gate changed", |s| {
        s.gate.as_ref().is_some_and(|g| {
            g.permitted_v4 == 1
                && g.permitted_v6 == 0
                && g.outcomes[packetframe_neigh_snoop::snapshot::GateOutcome::Changed.index()] >= 1
                && g.last_error.is_none()
        })
    });

    // Route-server join: .77 resolves (two prefixes), .90 was never
    // heard (one prefix demoted).
    wait_for(Duration::from_secs(15), "rs coverage", || {
        let s = rig.snapshot();
        s.rs.first()
            .filter(|r| r.error.is_none() && r.received_prefixes == 3)
            .map(|r| format!("{r:?}"))
    });
    let r = rig.snapshot().rs.remove(0);
    assert_eq!(r.demoted_prefixes, 1, "{r:?}");
    assert_eq!(r.nexthops.total, 2);
    assert_eq!(r.nexthops.resolved, 1);
    assert_eq!(
        r.unresolved_nexthops,
        vec!["198.51.100.90".parse::<std::net::IpAddr>().unwrap()]
    );

    // FRR reload: a bgpd restart empties BOTH lists back to their
    // placeholders; the next tick refills. From here on the fake answers
    // in FRR 10's per-daemon shape, so the refill, its readback and the
    // removal below all run against it.
    std::fs::write(rig.names.persist.join("frr10"), "").unwrap();
    std::fs::write(&v4_file, "seq 5 deny 0.0.0.0/32\n").unwrap();
    std::fs::write(rig.names.persist.join("v6"), "seq 5 deny ::/128\n").unwrap();
    wait_for(Duration::from_secs(15), "reload refill", || {
        std::fs::read_to_string(&v4_file)
            .ok()
            .filter(|s| s.contains(entry))
    });
    rig.wait_counter("reload counted", |s| {
        s.gate.as_ref().is_some_and(|g| {
            g.outcomes[packetframe_neigh_snoop::snapshot::GateOutcome::ReloadRefill.index()] >= 1
        })
    });

    // Removal hysteresis: delete the kernel entry; the list keeps it
    // for remove-after, then drops it in a `no … seq 100 …` command.
    ns_run(
        &rig.names.netns,
        &[
            "ip",
            "neigh",
            "del",
            "198.51.100.77",
            "dev",
            &rig.names.veth_a,
        ],
    );
    wait_for(Duration::from_secs(25), "gate removal", || {
        std::fs::read_to_string(&v4_file)
            .ok()
            .filter(|s| !s.contains(entry))
    });
    let log = std::fs::read_to_string(&log_file).unwrap();
    assert!(
        log.contains(&format!("no ip prefix-list GATE4 {entry}")),
        "removal carries the parsed sequence number: {log}"
    );
    rig.stop();
}

/// (l) One MAC per member port: a MAC learned for one address on a
/// declared `peer` line is installed for its other addresses too.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn derives_sibling_addresses_of_a_declared_peer() {
    let names = Names::new();
    let guard = NetnsGuard::setup(&names);
    let ns_fd = enter_netns(&names.netns);
    let s = format!(
        "module neigh-snoop\n  bridge {a}\n  prefix {a} 198.51.100.0/24\n  \
         prefix {a} 2001:db8::/64\n  install-rate 500/1s\n  \
         peer {a} 198.51.100.77 2001:db8::77\n",
        a = names.veth_a
    );
    let c = Config::parse(&s).unwrap();
    let cfg = SnoopConfig::from_directives(&c.modules[0].directives).unwrap();
    std::fs::create_dir_all(&names.persist).unwrap();
    let engine = EngineHandle::start(cfg, names.persist.clone()).expect("engine start");
    let b_ifindex = if_nametoindex(&names.veth_b);
    let injector = open_packet_socket(b_ifindex);
    let rig = Rig {
        names,
        _guard: guard,
        _ns_fd: ns_fd,
        engine: Some(engine),
        injector,
        b_ifindex,
    };
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    let line = rig.wait_neigh("2001:db8::77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("derived counted", |s| {
        s.bridges[0].counters.learn
            [packetframe_neigh_snoop::snapshot::LearnOutcome::Derived.index()]
            >= 1
    });
    assert!(
        rig.snapshot().bridges[0]
            .never_heard
            .contains(&"2001:db8::77".parse().unwrap()),
        "derived is installed but not counted as heard"
    );
    rig.stop();
}

// --- by-name link tracking and nexthop-object coverage ---------------------

/// (f) The device is deleted and recreated under the same name: the
/// engine drops the dead socket, binds a fresh one to the new ifindex,
/// re-seeds the learned table onto the new device, and keeps learning.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn survives_device_recreation_by_name() {
    let mut rig = Rig::start();
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    let old_ifindex = rig.snapshot().bridges[0].ifindex.expect("bound");

    // Deleting one end of a veth pair deletes both. Recreate with the
    // same names and addresses, as a provision does.
    let (netns, a, b) = (
        rig.names.netns.clone(),
        rig.names.veth_a.clone(),
        rig.names.veth_b.clone(),
    );
    ns_run(&netns, &["ip", "link", "del", &a]);
    rig.wait_counter("link gone", |s| {
        s.bridges[0].link == packetframe_neigh_snoop::snapshot::LinkState::Absent
    });
    ns_run(
        &netns,
        &["ip", "link", "add", &a, "type", "veth", "peer", "name", &b],
    );
    ns_run(&netns, &["ip", "link", "set", &a, "up"]);
    ns_run(&netns, &["ip", "link", "set", &b, "up"]);
    ns_run(&netns, &["ip", "addr", "add", "198.51.100.1/24", "dev", &a]);
    ns_run(
        &netns,
        &[
            "ip",
            "-6",
            "addr",
            "add",
            "2001:db8::1/64",
            "dev",
            &a,
            "nodad",
        ],
    );
    ns_run(&netns, &["ip", "addr", "add", "198.51.100.2/24", "dev", &b]);

    // Re-seeded from the learned table onto the new device.
    let line = rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    // The snapshot is published once per tick; wait for the one that
    // shows the new device rather than reading the previous tick's.
    rig.wait_counter("new device tracked", |s| {
        s.bridges[0].link == packetframe_neigh_snoop::snapshot::LinkState::Up
            && s.bridges[0].ifindex.is_some_and(|i| i != old_ifindex)
    });
    let s = rig.snapshot();
    assert!(
        s.bridges[0].counters.link_events
            [packetframe_neigh_snoop::snapshot::LinkEvent::Down.index()]
            >= 1
            && s.bridges[0].counters.link_events
                [packetframe_neigh_snoop::snapshot::LinkEvent::Up.index()]
                >= 2,
        "{:?}",
        s.bridges[0].counters.link_events
    );

    // And the fresh socket learns: a new participant on the new device.
    rig.b_ifindex = if_nametoindex(&b);
    rig.injector = open_packet_socket(rig.b_ifindex);
    rig.inject(&arp_request(MAC_Z, MAC_Z, v4(79), v4(200)));
    let line = rig.wait_neigh("198.51.100.79", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_Z)), "{line}");
    rig.stop();
}

/// (f) The bridge loses carrier and gets it back while staying
/// administratively up, as when its only port flaps. The kernel flushes
/// every non-permanent neighbour on a device whose carrier goes down
/// (`arp_evict_nocarrier`, `ndisc_evict_nocarrier`), so the learned table
/// must be re-seeded when carrier returns, as after a bring-up.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn re_seeds_when_carrier_returns() {
    let rig = Rig::start();
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    let (netns, b) = (rig.names.netns.clone(), rig.names.veth_b.clone());

    // Downing the peer takes the carrier off veth A, which stays up.
    ns_run(&netns, &["ip", "link", "set", &b, "down"]);
    wait_for(Duration::from_secs(5), "the carrier-loss flush", || {
        rig.neigh("198.51.100.77")
            .is_none()
            .then(|| "flushed".to_string())
    });
    rig.wait_counter("carrier loss seen as down", |s| {
        s.bridges[0].link == packetframe_neigh_snoop::snapshot::LinkState::Down
    });

    // No frame is injected from here on: only a re-seed can put it back.
    ns_run(&netns, &["ip", "link", "set", &b, "up"]);
    let line = rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));
    assert!(line.contains(&mac_str(MAC_X)), "{line}");
    rig.wait_counter("re-seed confirmed", |s| {
        s.bridges[0].link == packetframe_neigh_snoop::snapshot::LinkState::Up
            && s.bridges[0].counters.seeds[SeedOutcome::Confirmed.index()] >= 1
    });
    rig.stop();
}

/// (j) Coverage reads kernel nexthop objects: routes installed with
/// `nhid` (FRR's shape) carry no gateway attribute, so the sampler
/// must expand the objects — including a group — and skip the
/// gateway-less connected object.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_NET_RAW + CAP_SYS_ADMIN; run via sudo -E cargo test -p packetframe-neigh-snoop --tests -- --ignored"]
fn coverage_reads_nexthop_objects_and_groups() {
    let rig = Rig::start();
    let (netns, a) = (rig.names.netns.clone(), rig.names.veth_a.clone());
    ns_run(
        &netns,
        &[
            "ip",
            "nexthop",
            "add",
            "id",
            "10",
            "via",
            "198.51.100.77",
            "dev",
            &a,
        ],
    );
    ns_run(
        &netns,
        &[
            "ip",
            "nexthop",
            "add",
            "id",
            "11",
            "via",
            "198.51.100.78",
            "dev",
            &a,
        ],
    );
    ns_run(&netns, &["ip", "nexthop", "add", "id", "12", "dev", &a]);
    ns_run(
        &netns,
        &["ip", "nexthop", "add", "id", "20", "group", "10/11"],
    );
    ns_run(
        &netns,
        &["ip", "route", "add", "203.0.113.0/24", "nhid", "20"],
    );
    ns_run(
        &netns,
        &["ip", "route", "add", "203.0.113.0/25", "nhid", "12"],
    );
    // .77 becomes resolvable; .78 stays unheard.
    rig.inject(&arp_request(MAC_X, MAC_X, v4(77), v4(200)));
    rig.wait_neigh("198.51.100.77", |l| l.contains("STALE"));

    use packetframe_neigh_snoop::snapshot::CoverageState;
    wait_for(Duration::from_secs(20), "coverage sample", || {
        let s = rig.snapshot();
        match &s.bridges[0].route_coverage {
            CoverageState::Measured(c) if c.nexthops.total == 2 && c.nexthops.resolved == 1 => {
                Some(format!("{c:?}"))
            }
            CoverageState::Unavailable(e) => panic!("coverage unavailable: {e}"),
            _ => None,
        }
    });
    let s = rig.snapshot();
    let CoverageState::Measured(c) = &s.bridges[0].route_coverage else {
        panic!("measured");
    };
    assert_eq!(
        c.unresolved_sample,
        vec!["198.51.100.78".parse::<std::net::IpAddr>().unwrap()]
    );
    assert!(c.nexthop_objects >= 4, "{c:?}");
    assert!(c.routes_seen >= 2, "{c:?}");
    rig.stop();
}
