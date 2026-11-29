//! Integration coverage for the `local-prefix` / `local-prefix6`
//! connected fast-path against a real kernel neighbour table.
//!
//! Before this file, `NetlinkNeighborResolver::with_local_prefixes` had
//! no integration coverage at **either** family: the two tests in
//! `neigh_resolver_netns.rs` never attach a `FibProgrammerHandle`, so
//! host-route synthesis was only exercised by pure `contains()` unit
//! tests.
//!
//! The obstacle was that driving the real `FibProgrammer` needs CAP_BPF,
//! a bpffs mount and a loaded ELF, none of which the netns harness has.
//! `programmer::recording_handle()` supplies a handle that records
//! `RouteEvent`s instead of writing maps, so these tests need only
//! CAP_NET_ADMIN + CAP_SYS_ADMIN and assert on exactly the events the
//! resolver emits.
//!
//! The `fallback-default` 0.0.0.0/0 is covered here too: the resolver
//! injects it through the same handle under the same per-iface
//! `local_arp` peer, so its lifecycle is tied to the same link events.
//!
//! Setup utilities are copied from `tests/netns.rs` /
//! `neigh_resolver_netns.rs` rather than shared, per the convention
//! documented there: each `tests/*.rs` is its own crate and cannot
//! import from peers.

#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::fs::File;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::process::Command;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use packetframe_common::fib::{IpPrefix, NeighEvent, PeerId, RouteEvent};
use packetframe_fast_path::fib::neigh_supervision::Phase;
use packetframe_fast_path::fib::netlink_neigh::{
    FallbackDefaultSpec, LocalPrefixSpec, NetlinkNeighborResolver,
};
use packetframe_fast_path::fib::programmer::{
    recording_handle, FibProgrammerHandle, RouteEventLog,
};

// --- Test setup utilities (copied from tests/netns.rs) -----------------

struct Names {
    netns: String,
    veth_a: String,
    veth_b: String,
    /// Not created by `NetnsGuard::setup`; the `fallback-default` tests
    /// create and delete it themselves.
    fallback: String,
}

static NAMES_COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

impl Names {
    fn new() -> Self {
        let pid = (std::process::id() % 1000) as u16;
        let n = NAMES_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let suffix = format!("{pid:03}{n:02}");
        Self {
            netns: format!("pfln{suffix}"),
            veth_a: format!("pfla{suffix}"),
            veth_b: format!("pflb{suffix}"),
            fallback: format!("pflf{suffix}"),
        }
    }
}

struct NetnsGuard {
    name: String,
}

impl NetnsGuard {
    fn setup(names: &Names) -> Self {
        let _ = Command::new("ip")
            .args(["netns", "del", &names.netns])
            .status();

        run(&["ip", "netns", "add", &names.netns]);
        ns_run(&names.netns, &["sysctl", "-wq", "net.ipv4.ip_forward=1"]);
        ns_run(
            &names.netns,
            &["sysctl", "-wq", "net.ipv4.conf.all.rp_filter=0"],
        );
        ns_run(
            &names.netns,
            &["sysctl", "-wq", "net.ipv6.conf.all.forwarding=1"],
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
        ns_run(&names.netns, &["ip", "link", "set", &names.veth_a, "up"]);
        ns_run(&names.netns, &["ip", "link", "set", &names.veth_b, "up"]);
        ns_run(
            &names.netns,
            &[
                "ip",
                "addr",
                "add",
                "198.51.100.254/24",
                "dev",
                &names.veth_a,
            ],
        );
        // `nodad` skips duplicate-address detection. Without it the
        // address sits tentative for ~1s and the interface's neighbour
        // state is in flux, which would make these tests need a sleep
        // rather than being deterministic.
        ns_run(
            &names.netns,
            &[
                "ip",
                "-6",
                "addr",
                "add",
                "2001:db8:0:1::254/64",
                "dev",
                &names.veth_a,
                "nodad",
            ],
        );
        ns_run(
            &names.netns,
            &[
                "ip",
                "-6",
                "addr",
                "add",
                "2001:db8:0:1::253/64",
                "dev",
                &names.veth_b,
                "nodad",
            ],
        );

        Self {
            name: names.netns.clone(),
        }
    }
}

impl Drop for NetnsGuard {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["netns", "del", &self.name])
            .status();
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

/// Best-effort variant: some probes are expected to fail (no peer
/// answers), and their failure is not the thing under test.
fn ns_run_ok(netns: &str, cmd: &[&str]) {
    let mut args = vec!["netns", "exec", netns];
    args.extend_from_slice(cmd);
    let _ = Command::new("ip").args(&args).status();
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

fn if_nametoindex(name: &str) -> u32 {
    let c = CString::new(name).expect("iface name with NUL");
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    assert!(idx > 0, "if_nametoindex({name}) failed");
    idx
}

// --- Harness -----------------------------------------------------------

/// Spin up a resolver with `specs` wired to a recording handle, run
/// `body` (which seeds neighbour state), then return the recorded
/// events.
///
/// Uses a current-thread runtime so every spawned task inherits the
/// netns this thread was moved into — the same requirement documented in
/// `neigh_resolver_netns.rs`.
fn collect_events(
    netns: &str,
    specs: Vec<LocalPrefixSpec>,
    body: impl FnOnce(&str),
) -> (Vec<RouteEvent>, Vec<NeighEvent>) {
    collect_events_with(netns, |r, prog| r.with_local_prefixes(specs, prog), body)
}

/// [`collect_events`] with the resolver's configuration left to the
/// caller, for tests that need more than `with_local_prefixes`.
fn collect_events_with(
    netns: &str,
    configure: impl FnOnce(NetlinkNeighborResolver, FibProgrammerHandle) -> NetlinkNeighborResolver,
    body: impl FnOnce(&str),
) -> (Vec<RouteEvent>, Vec<NeighEvent>) {
    collect_events_until(netns, configure, body, |_| true)
}

/// How long the resolver may take to subscribe, read the kernel and
/// seed before a test gives up on it. Generous: reaching it is a
/// failure, not a wait the passing path pays.
const STARTUP_DEADLINE: Duration = Duration::from_secs(30);

/// How long [`collect_events_until`] keeps waiting for `settled` after
/// the fixed settle. Only a failing run waits this long.
const SETTLE_DEADLINE: Duration = Duration::from_secs(10);

/// [`collect_events_with`], then keep collecting until the recorded
/// events satisfy `settled` (or [`SETTLE_DEADLINE`] passes; the test's
/// own assertions then report what was missing).
///
/// For a test whose `body` raises several notifications in sequence:
/// the fixed settle after `body` is only an allowance, and on a loaded
/// box the last of them can still be in the multicast socket when it
/// ends. `settled` names the end state the test expects, so the
/// collection ends when the resolver has got there rather than when a
/// timer says it should have. The fixed settle still runs first, so a
/// wrong event the resolver sends after the expected ones is caught as
/// before.
fn collect_events_until(
    netns: &str,
    configure: impl FnOnce(NetlinkNeighborResolver, FibProgrammerHandle) -> NetlinkNeighborResolver,
    body: impl FnOnce(&str),
    settled: impl Fn(&[RouteEvent]) -> bool,
) -> (Vec<RouteEvent>, Vec<NeighEvent>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current-thread runtime");

    rt.block_on(async move {
        let shutdown = CancellationToken::new();
        let (resolver, mut events_rx, _resolve_handle) =
            NetlinkNeighborResolver::new(shutdown.clone());
        let status = resolver.status();
        let (prog, log): (_, RouteEventLog) = recording_handle();
        let resolver = configure(resolver, prog);

        let task = tokio::spawn(resolver.run());

        // Mutate nothing until the resolver has subscribed, read the
        // kernel's links and neighbours and run its startup seeds:
        // `Phase::Running` is published only after all three. A fixed
        // sleep here was a race. When `body` ran first (a loaded box,
        // the whole binary's tests in parallel), the dumps saw its
        // changes as the starting state: the iface-recreate tests'
        // seed found the *recreated* iface and injected the /0 under
        // the new ifindex, so the premise "the seed used the old one"
        // failed although the resolver did nothing wrong.
        //
        // `Running` alone is not enough: a startup read that fails (a
        // dump timing out) still reaches it, with a resync owed, and
        // the state from before `body` is then read only by that
        // resync. So wait until nothing is owed either.
        let deadline = tokio::time::Instant::now() + STARTUP_DEADLINE;
        loop {
            let s = status.snapshot();
            if s.phase == Phase::Running && s.resync_owed.is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the resolver did not finish reading the kernel within \
                 {STARTUP_DEADLINE:?}; phase {:?}, resync owed {:?}",
                s.phase,
                s.resync_owed
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        body(netns);

        // Give the multicast path time to deliver and the emission path
        // time to dispatch into the recording handle.
        tokio::time::sleep(Duration::from_millis(600)).await;
        let deadline = tokio::time::Instant::now() + SETTLE_DEADLINE;
        while !settled(&log.events()) && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        shutdown.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;

        // Drain whatever NeighEvents the resolver produced. Nothing
        // consumed the channel during the run (the tests replace the
        // programmer with a recording handle), so the buffered backlog
        // is the complete stream — EVENTS_CAPACITY is 8192, far above
        // anything these single-digit-neighbour tests generate.
        let mut neigh_events = Vec::new();
        while let Ok(e) = events_rx.try_recv() {
            neigh_events.push(e);
        }
        (log.events(), neigh_events)
    })
}

fn spec(cidr: &str, prefix_len: u8, iface: &str) -> LocalPrefixSpec {
    LocalPrefixSpec {
        addr: cidr.parse().expect("addr"),
        prefix_len,
        iface: iface.to_string(),
        arp_scavenge: false,
    }
}

/// Every `Add`ed prefix in the log, as `(IpAddr, prefix_len)`.
fn added_prefixes(events: &[RouteEvent]) -> Vec<(IpAddr, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            RouteEvent::Add { prefix, .. } => Some(prefix_to_ip(prefix)),
            _ => None,
        })
        .collect()
}

fn deleted_prefixes(events: &[RouteEvent]) -> Vec<(IpAddr, u8)> {
    events
        .iter()
        .filter_map(|e| match e {
            RouteEvent::Del { prefix, .. } => Some(prefix_to_ip(prefix)),
            _ => None,
        })
        .collect()
}

fn prefix_to_ip(p: &IpPrefix) -> (IpAddr, u8) {
    match p {
        IpPrefix::V4 { addr, prefix_len } => (IpAddr::from(*addr), *prefix_len),
        IpPrefix::V6 { addr, prefix_len } => (IpAddr::from(*addr), *prefix_len),
    }
}

// --- Tests -------------------------------------------------------------

#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_emits_slash128_for_kernel_neighbour() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);
    let host: IpAddr = "2001:db8:0:1::7".parse().unwrap();

    let veth_a = names.veth_a.clone();
    let (events, _) = collect_events(
        &names.netns,
        vec![spec("2001:db8:0:1::", 64, &names.veth_a)],
        |ns| {
            ns_run(
                ns,
                &[
                    "ip",
                    "-6",
                    "neigh",
                    "replace",
                    "2001:db8:0:1::7",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "de:ad:be:ef:00:07",
                    "nud",
                    "permanent",
                ],
            );
        },
    );

    let adds = added_prefixes(&events);
    assert!(
        adds.contains(&(host, 128)),
        "expected a /128 Add for {host}; got {adds:?}"
    );

    // The Add must name the host as its own nexthop and carry the
    // per-iface local_arp peer. That self-nexthop is what makes NDP
    // resolve to the host's own MAC rather than an upstream gateway.
    let add = events
        .iter()
        .find(
            |e| matches!(e, RouteEvent::Add { prefix, .. } if prefix_to_ip(prefix) == (host, 128)),
        )
        .expect("the /128 Add");
    match add {
        RouteEvent::Add {
            peer_id, nexthops, ..
        } => {
            assert_eq!(*peer_id, PeerId::local_arp(ifindex));
            assert_eq!(nexthops, &vec![host], "nexthop must be the host itself");
        }
        other => panic!("expected Add, got {other:?}"),
    }
}

#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_withdraws_slash128_on_neigh_delete() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let host: IpAddr = "2001:db8:0:1::8".parse().unwrap();

    let veth_a = names.veth_a.clone();
    let (events, _) = collect_events(
        &names.netns,
        vec![spec("2001:db8:0:1::", 64, &names.veth_a)],
        |ns| {
            ns_run(
                ns,
                &[
                    "ip",
                    "-6",
                    "neigh",
                    "replace",
                    "2001:db8:0:1::8",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "de:ad:be:ef:00:08",
                    "nud",
                    "permanent",
                ],
            );
            std::thread::sleep(Duration::from_millis(200));
            ns_run(
                ns,
                &[
                    "ip",
                    "-6",
                    "neigh",
                    "del",
                    "2001:db8:0:1::8",
                    "dev",
                    &veth_a,
                ],
            );
        },
    );

    assert!(
        added_prefixes(&events).contains(&(host, 128)),
        "expected the /128 to be added first; got {events:?}"
    );
    assert!(
        deleted_prefixes(&events).contains(&(host, 128)),
        "expected a /128 Del after `ip -6 neigh del`; got {events:?}"
    );
}

/// The emission-time gate, proved against the kernel's own neighbour
/// table rather than synthetic events.
///
/// A well-formed `/64` excludes `ff02::` and `fe80::` by containment, so
/// this configures the pathological `::/0` that the config parser
/// rejects — reachable only by constructing `LocalPrefixSpec` directly,
/// which is exactly the belt-and-braces case `may_synthesize` exists for.
/// Multicast entries are `NUD_NOARP` with a derived `33:33:xx` MAC and
/// are never garbage-collected, so without the gate they would install
/// permanent bogus `/128`s.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_slash0_does_not_harvest_multicast_or_link_local() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let host: IpAddr = "2001:db8:0:1::9".parse().unwrap();

    let veth_a = names.veth_a.clone();
    let (events, _) = collect_events(&names.netns, vec![spec("::", 0, &names.veth_a)], |ns| {
        // Force the kernel to create multicast and link-local neighbour
        // entries on the interface.
        ns_run_ok(
            ns,
            &["ping6", "-c", "1", "-W", "1", "-I", &veth_a, "ff02::1"],
        );
        ns_run_ok(ns, &["ip", "-6", "neigh", "add", "ff02::1", "dev", &veth_a]);
        ns_run_ok(
            ns,
            &[
                "ip",
                "-6",
                "neigh",
                "replace",
                "fe80::dead:beef",
                "dev",
                &veth_a,
                "lladdr",
                "de:ad:be:ef:00:fe",
                "nud",
                "permanent",
            ],
        );
        // A legitimate global-unicast host, which must still be picked up.
        ns_run(
            ns,
            &[
                "ip",
                "-6",
                "neigh",
                "replace",
                "2001:db8:0:1::9",
                "dev",
                &veth_a,
                "lladdr",
                "de:ad:be:ef:00:09",
                "nud",
                "permanent",
            ],
        );
    });

    let adds = added_prefixes(&events);
    for (ip, _len) in &adds {
        let IpAddr::V6(v6) = ip else { continue };
        assert!(
            !v6.is_multicast(),
            "multicast {v6} must never be harvested; adds: {adds:?}"
        );
        let o = v6.octets();
        assert!(
            !(o[0] == 0xfe && (o[1] & 0xc0) == 0x80),
            "link-local {v6} must never be harvested; adds: {adds:?}"
        );
        assert!(!v6.is_unspecified() && !v6.is_loopback());
    }
    assert!(
        adds.contains(&(host, 128)),
        "the global-unicast host must still be harvested; adds: {adds:?}"
    );
}

/// Regression guard: the v6 work removed three `IpAddr::V4` guards that
/// the v4 path shared, so v4 synthesis must be re-proved.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix_v4_still_emits_slash32() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);
    let host: IpAddr = "198.51.100.7".parse().unwrap();

    let veth_a = names.veth_a.clone();
    let (events, _) = collect_events(
        &names.netns,
        vec![spec("198.51.100.0", 24, &names.veth_a)],
        |ns| {
            ns_run(
                ns,
                &[
                    "ip",
                    "neigh",
                    "replace",
                    "198.51.100.7",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "de:ad:be:ef:00:07",
                    "nud",
                    "permanent",
                ],
            );
        },
    );

    let adds = added_prefixes(&events);
    assert!(
        adds.contains(&(host, 32)),
        "expected a /32 Add for {host}; got {adds:?}"
    );
    let add = events
        .iter()
        .find(|e| matches!(e, RouteEvent::Add { prefix, .. } if prefix_to_ip(prefix) == (host, 32)))
        .expect("the /32 Add");
    match add {
        RouteEvent::Add { peer_id, .. } => assert_eq!(*peer_id, PeerId::local_arp(ifindex)),
        other => panic!("expected Add, got {other:?}"),
    }
}

/// `RTM_DELLINK` emits one `PeerDown` for the interface, and because the
/// `PeerId` is family-blind that single event withdraws both the v4
/// `/32`s and the v6 `/128`s behind it. `maybe_emit_local_arp_peerdown`
/// was also previously untested.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix_peer_down_on_dellink_covers_both_families() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);

    let veth_a = names.veth_a.clone();
    let (events, _) = collect_events(
        &names.netns,
        vec![
            spec("198.51.100.0", 24, &names.veth_a),
            spec("2001:db8:0:1::", 64, &names.veth_a),
        ],
        |ns| {
            ns_run(
                ns,
                &[
                    "ip",
                    "neigh",
                    "replace",
                    "198.51.100.7",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "de:ad:be:ef:00:07",
                    "nud",
                    "permanent",
                ],
            );
            ns_run(
                ns,
                &[
                    "ip",
                    "-6",
                    "neigh",
                    "replace",
                    "2001:db8:0:1::7",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "de:ad:be:ef:01:07",
                    "nud",
                    "permanent",
                ],
            );
            std::thread::sleep(Duration::from_millis(250));
            ns_run(ns, &["ip", "link", "del", &veth_a]);
        },
    );

    // Both families were synthesized under the same peer...
    let adds = added_prefixes(&events);
    assert!(
        adds.contains(&("198.51.100.7".parse().unwrap(), 32)),
        "adds: {adds:?}"
    );
    assert!(
        adds.contains(&("2001:db8:0:1::7".parse().unwrap(), 128)),
        "adds: {adds:?}"
    );

    // ...and one PeerDown for the ifindex tears both down.
    let peer_downs: Vec<PeerId> = events
        .iter()
        .filter_map(|e| match e {
            RouteEvent::PeerDown { peer_id } => Some(*peer_id),
            _ => None,
        })
        .collect();
    assert!(
        peer_downs.contains(&PeerId::local_arp(ifindex)),
        "expected PeerDown for local_arp({ifindex}); got {peer_downs:?}"
    );
}

/// The startup-seed path, as opposed to the incremental RTM_NEWNEIGH
/// path every other test here exercises: the neighbour exists *before*
/// the resolver starts, so it arrives via the RTM_GETNEIGH dump and
/// `seed_local_prefix_routes`.
///
/// Asserts the two halves of seeding independently: the RouteEvent::Add
/// that installs the /128, and the synthetic NeighEvent::Learned that
/// resolves it. The Learned must come directly from the dump snapshot —
/// not via the bounded resolve queue, which nothing drains during
/// seeding, so past RESOLVE_QUEUE_CAPACITY matching neighbours the
/// queue-dependent design left routes Incomplete (flagged by review on
/// PR #72). A stable pre-existing neighbour may never multicast again,
/// making the direct emission the only reliable resolution source.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_seed_resolves_preexisting_neighbour_without_resolve_queue() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);
    let host: IpAddr = "2001:db8:0:1::42".parse().unwrap();
    let host_mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x42];

    // Neighbour exists BEFORE the resolver starts.
    ns_run(
        &names.netns,
        &[
            "ip",
            "-6",
            "neigh",
            "replace",
            "2001:db8:0:1::42",
            "dev",
            &names.veth_a,
            "lladdr",
            "de:ad:be:ef:00:42",
            "nud",
            "permanent",
        ],
    );

    let (events, neigh_events) = collect_events(
        &names.netns,
        vec![spec("2001:db8:0:1::", 64, &names.veth_a)],
        |_ns| {}, // no mutations after startup; everything comes from the seed
    );

    // Half one: the /128 was installed from the dump.
    assert!(
        added_prefixes(&events).contains(&(host, 128)),
        "seed must install the /128 for a pre-existing neighbour; got {events:?}"
    );

    // Half two: the seed itself emitted the synthetic Learned with the
    // kernel-cached MAC, so resolution never depended on the resolve
    // queue round-trip.
    let learned = neigh_events.iter().any(|e| {
        matches!(
            e,
            NeighEvent::Learned { ip, mac, ifindex: ifi, .. }
                if *ip == host && *mac == host_mac && *ifi == ifindex
        )
    });
    assert!(
        learned,
        "seed must emit a synthetic Learned for {host} with {host_mac:02x?}; \
         got {neigh_events:?}"
    );
}

/// The entry neigh-snoop writes for a customer host the kernel never
/// resolved — `RTM_NEWNEIGH`, `NLM_F_CREATE | NLM_F_REPLACE`,
/// `NUD_STALE`, a global inside the `local-prefix6` — registers the
/// host exactly like a kernel-resolved one: the `/128` Add with the host
/// as its own next hop, and a `Learned` with the snooped MAC. That
/// `Learned` is what the programmer forwards to vpp-offload's feed as
/// `neighbour_resolved`, which is how a host VPP's glean solicited comes
/// back to VPP as a static neighbour (the vpp-offload runbook's
/// `local-route6` section). STALE is enough on purpose: nothing on the
/// box confirms the entry until something sends to the host.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn local_prefix6_registers_a_snooped_stale_global() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    let ifindex = if_nametoindex(&names.veth_a);
    let host: IpAddr = "2001:db8:0:1::51".parse().unwrap();
    let host_mac = [0x02, 0, 0, 0, 0xc0, 0x51];

    let veth_a = names.veth_a.clone();
    let (events, neigh_events) = collect_events(
        &names.netns,
        vec![spec("2001:db8:0:1::", 64, &names.veth_a)],
        |ns| {
            // neigh-snoop's `install_stale`, as the `ip` equivalent.
            ns_run(
                ns,
                &[
                    "ip",
                    "-6",
                    "neigh",
                    "replace",
                    "2001:db8:0:1::51",
                    "dev",
                    &veth_a,
                    "lladdr",
                    "02:00:00:00:c0:51",
                    "nud",
                    "stale",
                ],
            );
        },
    );

    let add = events
        .iter()
        .find(
            |e| matches!(e, RouteEvent::Add { prefix, .. } if prefix_to_ip(prefix) == (host, 128)),
        )
        .unwrap_or_else(|| panic!("a STALE entry must register the /128; got {events:?}"));
    match add {
        RouteEvent::Add {
            peer_id, nexthops, ..
        } => {
            assert_eq!(*peer_id, PeerId::local_arp(ifindex));
            assert_eq!(nexthops, &vec![host], "nexthop must be the host itself");
        }
        other => panic!("expected Add, got {other:?}"),
    }
    assert!(
        neigh_events.iter().any(|e| matches!(
            e,
            NeighEvent::Learned { ip, mac, ifindex: ifi, .. }
                if *ip == host && *mac == host_mac && *ifi == ifindex
        )),
        "the STALE entry must resolve the host with the snooped MAC; got {neigh_events:?}"
    );
}

// --- fallback-default --------------------------------------------------

const FALLBACK_NEXTHOP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

fn iface_exists(name: &str) -> bool {
    let c = CString::new(name).expect("iface name with NUL");
    unsafe { libc::if_nametoindex(c.as_ptr()) != 0 }
}

/// The iface the tests point `fallback-default` at. A fixed `02:` MAC
/// rather than the kernel's random one.
fn add_dummy(netns: &str, name: &str) {
    ns_run(
        netns,
        &[
            "ip",
            "link",
            "add",
            name,
            "address",
            "02:00:00:00:fd:01",
            "type",
            "dummy",
        ],
    );
}

fn is_v4_default(prefix: &IpPrefix) -> bool {
    prefix_to_ip(prefix) == (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
}

/// The `0.0.0.0/0` advertisements a programmer would hold after
/// `events`, as `(peer, nexthops)`. Replayed rather than searched for:
/// an `Add` that a later `PeerDown` for its peer withdrew is not a
/// default the FIB holds, and that (seed `Add`, `PeerDown`, nothing
/// after) is exactly the log a lost default leaves.
fn defaults_held(events: &[RouteEvent]) -> Vec<(PeerId, Vec<IpAddr>)> {
    let mut held: Vec<(PeerId, Vec<IpAddr>)> = Vec::new();
    for e in events {
        match e {
            RouteEvent::Add {
                peer_id,
                prefix,
                nexthops,
                ..
            } if is_v4_default(prefix) => {
                held.retain(|(p, _)| p != peer_id);
                held.push((*peer_id, nexthops.clone()));
            }
            RouteEvent::Del {
                peer_id, prefix, ..
            } if is_v4_default(prefix) => held.retain(|(p, _)| p != peer_id),
            RouteEvent::PeerDown { peer_id } => held.retain(|(p, _)| p != peer_id),
            _ => {}
        }
    }
    held
}

/// Whether `events` leave a programmer holding exactly the /0 the
/// `fallback-default` on `iface` should give it now: one, under the
/// peer of the iface's current ifindex. The settle condition of the
/// tests below; their assertions then say what differed.
fn default_follows(events: &[RouteEvent], iface: &str) -> bool {
    let c = CString::new(iface).expect("iface name with NUL");
    let ifindex = unsafe { libc::if_nametoindex(c.as_ptr()) };
    ifindex != 0
        && defaults_held(events)
            == vec![(
                PeerId::local_arp(ifindex),
                vec![IpAddr::V4(FALLBACK_NEXTHOP)],
            )]
}

/// The `fallback-default` iface does not exist when the resolver
/// starts, so the startup seed cannot inject the /0. The iface's
/// `RTM_NEWLINK` must, or the default is missing for the daemon's life.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn fallback_default_injected_when_its_iface_appears_after_startup() {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    assert!(
        !iface_exists(&names.fallback),
        "precondition: {} must be absent at startup",
        names.fallback
    );

    let spec = FallbackDefaultSpec {
        iface: names.fallback.clone(),
        nexthop: FALLBACK_NEXTHOP,
    };
    let (events, _) = collect_events_until(
        &names.netns,
        |r, prog| r.with_fallback_default(spec, prog),
        |ns| add_dummy(ns, &names.fallback),
        |events| default_follows(events, &names.fallback),
    );
    let ifindex = if_nametoindex(&names.fallback);

    assert_eq!(
        defaults_held(&events),
        vec![(
            PeerId::local_arp(ifindex),
            vec![IpAddr::V4(FALLBACK_NEXTHOP)]
        )],
        "the iface's RTM_NEWLINK must inject the /0 under its peer; got {events:?}"
    );
}

/// The `fallback-default` iface is deleted and recreated under the same
/// name, as when the platform rebuilds a link (a new ifindex). The
/// `RTM_DELLINK` `PeerDown` withdraws the /0 with the rest of the
/// iface's `local_arp` peer; the recreated iface's `RTM_NEWLINK` must
/// put it back under the new peer, or the eBPF FIB and the route sink
/// lose the default until restart.
fn fallback_default_survives_iface_recreate(local_prefix_too: bool) {
    let names = Names::new();
    let _guard = NetnsGuard::setup(&names);
    let _nsfd = enter_netns(&names.netns);
    add_dummy(&names.netns, &names.fallback);
    let old_ifindex = if_nametoindex(&names.fallback);

    let spec_fd = FallbackDefaultSpec {
        iface: names.fallback.clone(),
        nexthop: FALLBACK_NEXTHOP,
    };
    let local = vec![spec("192.0.2.0", 24, &names.fallback)];
    let (events, _) = collect_events_until(
        &names.netns,
        // Builder order as in `controller.rs`.
        |r, prog| {
            let r = if local_prefix_too {
                r.with_local_prefixes(local, prog.clone())
            } else {
                r
            };
            r.with_fallback_default(spec_fd, prog)
        },
        |ns| {
            ns_run(ns, &["ip", "link", "del", &names.fallback]);
            add_dummy(ns, &names.fallback);
        },
        |events| default_follows(events, &names.fallback),
    );
    let new_ifindex = if_nametoindex(&names.fallback);

    // Both halves of the premise, or this run never exercised the
    // re-injection: the seed installed the /0, and the deletion
    // withdrew it.
    assert!(
        events.iter().any(|e| matches!(
            e,
            RouteEvent::Add { peer_id, prefix, .. }
                if *peer_id == PeerId::local_arp(old_ifindex) && is_v4_default(prefix)
        )),
        "the startup seed must inject the /0 under local_arp({old_ifindex}); got {events:?}"
    );
    assert!(
        events.iter().any(|e| matches!(
            e,
            RouteEvent::PeerDown { peer_id } if *peer_id == PeerId::local_arp(old_ifindex)
        )),
        "RTM_DELLINK must withdraw local_arp({old_ifindex}); got {events:?}"
    );
    assert_eq!(
        defaults_held(&events),
        vec![(
            PeerId::local_arp(new_ifindex),
            vec![IpAddr::V4(FALLBACK_NEXTHOP)]
        )],
        "the recreated iface's RTM_NEWLINK must re-inject the /0 after the \
         PeerDown, under local_arp({new_ifindex}); got {events:?}"
    );
}

/// The production shape: a `local-prefix` on the same iface, which is
/// what made `RTM_DELLINK` emit the `PeerDown` in the first place.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn fallback_default_reinjected_after_iface_recreate_with_local_prefix() {
    fallback_default_survives_iface_recreate(true);
}

/// `fallback-default` alone: the /0 follows its iface the same way, so
/// the stale peer's copy is withdrawn rather than left beside the new.
#[test]
#[ignore = "needs CAP_NET_ADMIN + CAP_SYS_ADMIN; run via sudo -E cargo test -- --ignored"]
fn fallback_default_reinjected_after_iface_recreate_alone() {
    fallback_default_survives_iface_recreate(false);
}
