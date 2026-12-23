//! The resolver keeps the bridge FDB entry of a nexthop in use, so what
//! the fast path hands to a bridge device is never flooded
//! (`fib::fdb_refresh`), against a real kernel bridge.
//!
//! Three namespaces: a router with `br-lan` over `sw0.100` over `sw0`, a
//! host behind one port of `sw0`, and a bystander behind the other. The
//! router sends frames for the host out of `br-lan` from a packet socket,
//! which like an XDP redirect neither uses the kernel's neighbour entry
//! nor makes the host answer. A frame for the host that the bystander
//! receives was flooded.
//!
//! Root-only (`#[ignore]`d) like the other netns tests.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::File;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use packetframe_fast_path::fib::netlink_neigh::NetlinkNeighborResolver;

const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x10];
const HOST_MAC: &str = "02:00:00:00:00:10";
const HOST_V4: &str = "198.51.100.10";
const HOST_V6: &str = "2001:db8::10";
/// An experimental EtherType: no stack answers it.
const DATA: u16 = 0x88b5;
const ALL: u16 = libc::ETH_P_ALL as u16;

fn run(cmd: &[&str]) -> String {
    let out = Command::new(cmd[0]).args(&cmd[1..]).output();
    let out = out.unwrap_or_else(|e| panic!("spawn `{}`: {e}", cmd.join(" ")));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "`{}`: {err}", cmd.join(" "));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn enter(netns: &str) {
    let f = File::open(format!("/var/run/netns/{netns}")).expect("open netns");
    // SAFETY: `f` is an open netns fd for the call.
    let rc = unsafe { libc::setns(f.as_raw_fd(), libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "setns: {}", std::io::Error::last_os_error());
}

/// A packet socket on `iface` of `netns`, for frames of `proto`.
struct Tap(OwnedFd);

impl Tap {
    fn open(netns: &str, iface: &str, proto: u16) -> Self {
        let (netns, iface) = (netns.to_string(), CString::new(iface).unwrap());
        // On a thread of its own: a socket stays in the namespace it was
        // made in, and the caller stays in its.
        let open = move || {
            enter(&netns);
            // SAFETY: plain socket calls on an fd owned from here on;
            // `sll` is a zeroed plain struct, bound at its exact size.
            unsafe {
                let be = proto.to_be();
                let fd = libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK,
                    i32::from(be),
                );
                assert!(fd >= 0, "{}", std::io::Error::last_os_error());
                let fd = OwnedFd::from_raw_fd(fd);
                let mut sll: libc::sockaddr_ll = std::mem::zeroed();
                sll.sll_family = libc::AF_PACKET as u16;
                sll.sll_protocol = be;
                sll.sll_ifindex = libc::if_nametoindex(iface.as_ptr()) as i32;
                assert_ne!(sll.sll_ifindex, 0, "{iface:?}");
                let rc = libc::bind(
                    fd.as_raw_fd(),
                    std::ptr::from_ref(&sll).cast(),
                    std::mem::size_of_val(&sll) as libc::socklen_t,
                );
                assert_eq!(rc, 0, "{}", std::io::Error::last_os_error());
                Self(fd)
            }
        };
        std::thread::spawn(open).join().expect("packet socket")
    }

    fn send(&self, dst: [u8; 6], src: [u8; 6]) {
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&dst);
        frame[6..12].copy_from_slice(&src);
        frame[12..14].copy_from_slice(&DATA.to_be_bytes());
        // SAFETY: `frame` is valid for the length passed.
        let n = unsafe { libc::send(self.0.as_raw_fd(), frame.as_ptr().cast(), 60, 0) };
        assert_eq!(n, 60, "{}", std::io::Error::last_os_error());
    }

    /// Destination and EtherType of every frame received since last asked.
    fn received(&self) -> Vec<([u8; 6], u16)> {
        let mut seen = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            // SAFETY: `buf` is valid for the length passed.
            let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), 2048, 0) };
            if n < 14 {
                return seen;
            }
            let dst = buf[..6].try_into().unwrap();
            seen.push((dst, u16::from_be_bytes([buf[12], buf[13]])));
        }
    }
}

struct Lab {
    router: String,
    host: String,
    bystander: String,
}

impl Lab {
    /// `ageing_s` on both bridges. The host is heard once, and its two
    /// neighbour entries are STALE: where they end up when only the fast
    /// path uses them, and where the kernel leaves them unasked for good.
    fn new(ageing_s: u32, filtering: bool) -> Self {
        static N: AtomicU16 = AtomicU16::new(0);
        let id = format!(
            "{}x{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        );
        let lab = Self {
            router: format!("pffr{id}"),
            host: format!("pffh{id}"),
            bystander: format!("pffx{id}"),
        };
        for ns in [&lab.router, &lab.host, &lab.bystander] {
            run(&["ip", "netns", "add", ns]);
        }
        // Nothing but what a test sends: no router solicitations, no DAD.
        for ns in [&lab.host, &lab.bystander] {
            for knob in ["router_solicitations=0", "accept_dad=0"] {
                let knob = format!("net.ipv6.conf.default.{knob}");
                run(&["ip", "netns", "exec", ns, "sysctl", "-wq", &knob]);
            }
        }
        let ageing = (ageing_s * 100).to_string();
        let filter = if filtering { "1" } else { "0" };
        lab.router(&format!(
            "link add t1 type veth peer name h1 netns {}",
            lab.host
        ));
        lab.router(&format!(
            "link add t2 type veth peer name x1 netns {}",
            lab.bystander
        ));
        lab.router(&format!(
            "link add sw0 type bridge ageing_time {ageing} vlan_filtering {filter} mcast_snooping 0"
        ));
        lab.router(&format!(
            "link add br-lan type bridge ageing_time {ageing} mcast_snooping 0"
        ));
        lab.router("link set t1 master sw0");
        lab.router("link set t2 master sw0");
        if filtering {
            for dev in ["t1", "t2"] {
                lab.bridge(&format!("vlan add dev {dev} vid 100"));
            }
            lab.bridge("vlan add dev sw0 vid 100 self");
        }
        lab.router("link add link sw0 name sw0.100 type vlan id 100");
        lab.router("link set sw0.100 master br-lan");
        for dev in ["t1", "t2", "sw0", "sw0.100", "br-lan"] {
            lab.router(&format!("link set {dev} up"));
        }
        lab.router("addr add 198.51.100.1/24 dev br-lan");
        lab.router("addr add 2001:db8::1/64 dev br-lan nodad");
        lab.ip(&lab.bystander, "link set x1 up");
        lab.ip(&lab.host, &format!("link set h1 address {HOST_MAC} up"));
        lab.ip(&lab.host, "link add link h1 name h1.100 type vlan id 100");
        lab.ip(&lab.host, "link set h1.100 up");
        lab.ip(&lab.host, &format!("addr add {HOST_V4}/24 dev h1.100"));
        lab.ip(
            &lab.host,
            &format!("addr add {HOST_V6}/64 dev h1.100 nodad"),
        );
        for ip in [HOST_V4, HOST_V6] {
            lab.router(&format!(
                "neigh add {ip} lladdr {HOST_MAC} dev br-lan nud stale"
            ));
        }
        // Until the ports forward, the host is not heard.
        let host = Tap::open(&lab.host, "h1.100", DATA);
        lab.within(Duration::from_secs(5), "the bridge hears the host", || {
            host.send([0xff; 6], HOST);
            lab.known()
        });
        lab
    }

    fn ip(&self, netns: &str, args: &str) -> String {
        let mut cmd = vec!["ip", "-n", netns];
        cmd.extend(args.split(' '));
        run(&cmd)
    }

    fn router(&self, args: &str) -> String {
        self.ip(&self.router, args)
    }

    fn bridge(&self, args: &str) -> String {
        let mut cmd = vec!["bridge", "-n", &self.router];
        cmd.extend(args.split(' '));
        run(&cmd)
    }

    /// `sw0`, whose FDB picks the port, knows the host on VLAN 100.
    fn known(&self) -> bool {
        self.bridge("fdb show br sw0")
            .lines()
            .any(|l| l.starts_with(HOST_MAC) && !l.contains("vlan 1 "))
    }

    /// Forget the host on `sw0`, as a flush does.
    fn flush(&self, filtering: bool) {
        let vlan = if filtering { " vlan 100" } else { "" };
        self.bridge(&format!("fdb del {HOST_MAC} dev t1 master{vlan}"));
    }

    fn within(&self, limit: Duration, what: &str, mut ok: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ok() {
            assert!(start.elapsed() < limit, "not within {limit:?}: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Run `test` with a resolver at work in the router, and `in_use` as
    /// its nexthops in use.
    fn with_resolver(&self, in_use: &[&str], ix: &[&str], test: impl FnOnce()) {
        let (netns, shutdown) = (self.router.clone(), CancellationToken::new());
        let in_use: Vec<IpAddr> = in_use.iter().map(|ip| ip.parse().unwrap()).collect();
        let ix = ix.iter().map(ToString::to_string).collect();
        let stop = shutdown.clone();
        let resolver = std::thread::spawn(move || {
            enter(&netns);
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let (resolver, mut events, handle) = NetlinkNeighborResolver::new(stop);
                    for ip in in_use {
                        handle.set_in_use(ip, true);
                    }
                    let drain = async { while events.recv().await.is_some() {} };
                    tokio::join!(resolver.with_ix_interfaces(ix).run(), drain);
                });
        });
        // Subscribed and past its first read of the kernel.
        std::thread::sleep(Duration::from_millis(500));
        test();
        shutdown.cancel();
        resolver.join().expect("resolver");
    }

    /// Send the host a frame every 10 ms for `length`, and return how many
    /// of them the bystander received.
    fn flooded(&self, length: Duration) -> usize {
        let out = Tap::open(&self.router, "br-lan", DATA);
        let bystander = Tap::open(&self.bystander, "x1", ALL);
        let start = Instant::now();
        let mut flooded = 0;
        while start.elapsed() < length {
            out.send(HOST, [0x02, 0, 0, 0, 0, 0x01]);
            std::thread::sleep(Duration::from_millis(10));
            let frames = bystander.received();
            flooded += frames.iter().filter(|f| **f == (HOST, DATA)).count();
        }
        flooded
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        for ns in [&self.router, &self.host, &self.bystander] {
            let _ = Command::new("ip").args(["netns", "del", ns]).status();
        }
    }
}

/// Two and a half ageing times of traffic to a host that never speaks
/// up by itself.
const AGEING_S: u32 = 8;
const TRAFFIC: Duration = Duration::from_secs(20);

/// The failure itself, with a resolver running but the neighbour not in
/// use, so not refreshed: what every neighbour got before.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn without_the_refresh_a_quiet_host_is_flooded() {
    let lab = Lab::new(AGEING_S, false);
    lab.with_resolver(&[], &[], || {
        let flooded = lab.flooded(TRAFFIC);
        assert!(flooded > 100, "only {flooded} frames were flooded");
        assert!(!lab.known());
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn with_the_refresh_not_one_frame_is_flooded() {
    let lab = Lab::new(AGEING_S, false);
    lab.with_resolver(&[HOST_V4], &[], || {
        assert_eq!(lab.flooded(TRAFFIC), 0);
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn nor_on_a_vlan_filtering_bridge_over_ipv6() {
    let lab = Lab::new(AGEING_S, true);
    lab.with_resolver(&[HOST_V6], &[], || {
        assert_eq!(lab.flooded(TRAFFIC), 0);
    });
}

/// A flush leaves no last quarter to ask in: the removal itself has to
/// trigger the probe. The ageing time is the default 300 s, so nothing
/// else would for four minutes.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn a_flushed_entry_is_back_at_once() {
    for (ip, filtering) in [(HOST_V4, false), (HOST_V6, true)] {
        let lab = Lab::new(300, filtering);
        lab.with_resolver(&[ip], &[], || {
            // Past the first check, which finds nothing to do.
            std::thread::sleep(Duration::from_millis(1500));
            // More often than a neighbour is asked in vain.
            for _ in 0..5 {
                lab.flush(filtering);
                lab.within(Duration::from_secs(3), "relearned", || lab.known());
            }
        });
    }
}

/// On an `ix-mode` interface the entry stays gone and the wire silent.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn nothing_is_sent_on_an_ix_mode_interface() {
    let lab = Lab::new(AGEING_S, false);
    lab.with_resolver(&[HOST_V4, HOST_V6], &["br-lan"], || {
        // Whatever is sent for the host is flooded here once the entry is
        // gone, and is ARP or a neighbour solicitation: no test traffic.
        let bystander = Tap::open(&lab.bystander, "x1", ALL);
        lab.flush(false);
        std::thread::sleep(Duration::from_secs(u64::from(AGEING_S) + 2));
        let frames = bystander.received();
        assert!(frames.iter().all(|(dst, _)| *dst != HOST), "{frames:x?}");
        assert!(!lab.known());
        let neigh = lab.router("neigh show dev br-lan nud stale");
        assert_eq!(neigh.matches(HOST_MAC).count(), 2, "{neigh}");
    });
}

/// The probe would turn a permanent entry into one that can fail.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn a_permanent_neighbour_stays_permanent_and_its_other_address_is_asked() {
    let lab = Lab::new(300, false);
    lab.router(&format!(
        "neigh replace {HOST_V4} lladdr {HOST_MAC} dev br-lan nud permanent"
    ));
    lab.with_resolver(&[HOST_V4, HOST_V6], &[], || {
        lab.flush(false);
        lab.within(Duration::from_secs(5), "relearned", || lab.known());
        let permanent = lab.router("neigh show dev br-lan nud permanent");
        assert!(permanent.contains(HOST_V4), "{permanent}");
    });
}

/// Many entries flushed at once are asked at a bounded rate.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn a_mass_flush_is_probed_at_a_bounded_rate() {
    // Few enough to stay under gc_thresh1 (128): the kernel counts the
    // neighbours of all namespaces together, and past it drops failed ones
    // that a test running beside this one may be looking at.
    const N: usize = 60;
    let lab = Lab::new(300, false);
    let mac = |i: usize| format!("02:00:00:00:01:{i:02x}");
    let ips: Vec<String> = (0..N).map(|i| format!("198.51.100.{}", i + 20)).collect();
    for (i, ip) in ips.iter().enumerate() {
        lab.router(&format!(
            "neigh add {ip} lladdr {} dev br-lan nud stale",
            mac(i)
        ));
    }
    let in_use: Vec<&str> = ips.iter().map(String::as_str).collect();
    let bystander = Tap::open(&lab.bystander, "x1", ALL);
    lab.with_resolver(&in_use, &[], || {
        // None of the MACs is known, so the first check asks for all of
        // them, and every request is flooded to the bystander.
        let mut asked: HashMap<[u8; 6], Instant> = HashMap::new();
        lab.within(Duration::from_secs(10), "every neighbour asked", || {
            for (dst, _) in bystander.received() {
                if dst[..5] == [2, 0, 0, 0, 1] {
                    asked.entry(dst).or_insert_with(Instant::now);
                }
            }
            asked.len() == N
        });
        let took = *asked.values().max().unwrap() - *asked.values().min().unwrap();
        assert!(took >= Duration::from_millis(550), "all within {took:?}");
    });
}
