//! Driver + real RouteFeed and binary API against the in-tree fake VPP.
//! PF_PATHS="v4 2 256 32768" cargo test --release -p packetframe-vpp-offload \
//!   --test vpp_prepared_bench -- --ignored --nocapture
//! Arguments are next-hop pattern (v4, v6, suffix, tail), width, sets, routes.
//! Use one process per sample. Compare the same test file on both trees.

#[path = "common/fake_vpp.rs"]
mod fake_vpp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fake_vpp::{Behaviour, Fake, ASSIGNED_INDEX, MAC};
use packetframe_common::fib::{IpPrefix, ResolvedRouteSink};
use packetframe_vpp_offload::attach::PortAttach;
use packetframe_vpp_offload::driver::{Driver, Observe};
use packetframe_vpp_offload::engine::{ConvergenceEngine, RouteSource};
use packetframe_vpp_offload::feed::RouteFeed;
use packetframe_vpp_offload::fib_sync::{installed_path_key, path_key, FamilyPolicy};
use packetframe_vpp_offload::runtime::{NoResources, NullStore, Runtime, SteeringUnavailable};
use packetframe_vpp_offload::supervisor::{Event, State};

fn cpu_us() -> u128 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock and a writable timespec.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) },
        0
    );
    ts.tv_sec as u128 * 1_000_000 + ts.tv_nsec as u128 / 1_000
}

#[test]
#[ignore = "mock socket timing"]
fn prepared_paths() {
    let args = std::env::var("PF_PATHS").unwrap();
    let [pattern, width, sets, n]: [&str; 4] = args
        .split_whitespace()
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let [width, sets, n] = [width, sets, n].map(|s| s.parse::<usize>().unwrap());
    assert!((1..=2).contains(&width) && (1..=n).contains(&sets) && n <= 131_000);
    let v6 = pattern != "v4";
    let hop = |i: usize| -> IpAddr {
        let x = i as u32 + 1;
        match pattern {
            "v4" => Ipv4Addr::from(0xc612_0000 + x).into(),
            "v6" => Ipv6Addr::from((0x2001_0db8u128 << 96) | x as u128).into(),
            "suffix" | "tail" => {
                Ipv6Addr::from((0x2001_0db8u128 << 96) | ((x as u128) << 64) | 1).into()
            }
            _ => panic!("unknown next-hop pattern"),
        }
    };
    // Pairs share neighbours, but not ordered sets. Change the second
    // hop on replacement, then restore it.
    let stride = if sets <= 4096 { 64 } else { sets.isqrt() + 1 };
    let paths = |i: usize, change: bool| {
        let k = i % sets;
        let delta = usize::from(change);
        if pattern == "tail" {
            assert_eq!(width, 2);
            vec![hop(k + delta), hop(sets + 1)]
        } else if width == 1 {
            vec![hop(k + delta)]
        } else {
            vec![hop(k / stride), hop(stride + k % stride + delta)]
        }
    };
    let prefix = |i: usize| {
        if v6 {
            IpPrefix::V6 {
                addr: ((0x2001_0db8_ffffu128 << 80) + i as u128).to_be_bytes(),
                prefix_len: 128,
            }
        } else {
            IpPrefix::V4 {
                addr: (0x0a00_0000 + i as u32).to_be_bytes(),
                prefix_len: 32,
            }
        }
    };
    let fake = Fake::start_behaving(
        "paths",
        Behaviour {
            track_routes: true,
            ..Default::default()
        },
    );
    let feed = Arc::new(RouteFeed::new());
    let hops: std::collections::BTreeSet<_> = (0..sets)
        .flat_map(|i| paths(i, false).into_iter().chain(paths(i, true)))
        .collect();
    // Loopback's actual name is required by RouteFeed's ifindex lookup.
    let dev = if cfg!(target_os = "macos") {
        "lo0"
    } else {
        "lo"
    };
    let name = std::ffi::CString::new(dev).unwrap();
    // SAFETY: name is a live, nul-terminated C string.
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(ifindex, 0);
    for &ip in &hops {
        feed.neighbour_resolved(ip, MAC, ifindex);
    }
    // IPv4 readiness is a separate gate even in dual-stack mode.
    if v6 {
        feed.neighbour_resolved(fake_vpp::nh(), MAC, ifindex);
        feed.route_resolved(fake_vpp::v4(0, 1), &[fake_vpp::nh()]);
    }
    let enqueue = |change| {
        for i in 0..n {
            feed.route_resolved(prefix(i), &paths(i, change));
        }
    };
    enqueue(false);
    let engine = ConvergenceEngine::new(
        &fake.path,
        vec![PortAttach {
            port: dev.into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: MAC,
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![dev.into()],
        1_000_000,
        if v6 {
            FamilyPolicy::Both
        } else {
            FamilyPolicy::V4Only
        },
        packetframe_common::config::Ipv4Prefix {
            addr: Ipv4Addr::new(198, 51, 100, 1),
            prefix_len: 32,
        },
    )
    .with_v6_capacity(1_000_000);
    let rt = Runtime::new(
        engine,
        Box::new(feed.clone()),
        Box::new(SteeringUnavailable),
        Box::new(NullStore),
        Box::new(NoResources),
        "/usr/bin/vpp",
        "/tmp/startup.conf",
    );
    let mut d = Driver::new();
    let (mut obs, mut fx) = rt.views();
    assert!(obs.api_ready());
    d.inject(Instant::now(), Event::Adopted { steered: false }, &mut fx);

    for phase in ["seed", "unchanged", "replace", "restore"] {
        let change = phase == "replace";
        match phase {
            "seed" => (),
            "unchanged" => feed.requeue_via(&hops.iter().copied().collect::<Vec<_>>()),
            _ => enqueue(change),
        }
        if phase != "seed" {
            assert_eq!(feed.backlog(), n as u64);
        }
        let mut ops = 0;
        let start = Instant::now();
        let cpu = cpu_us();
        loop {
            let now = Instant::now();
            let t = d.tick(now, &mut obs, &mut fx);
            for e in rt.take_pending() {
                d.inject(now, e, &mut fx);
            }
            rt.set_steered(d.supervisor().is_steered());
            for e in fake.drain_events() {
                if let fake_vpp::Event::Route(r) = e {
                    assert!(r.is_add && !r.is_multipath);
                    ops += 1;
                }
            }
            if feed.backlog() == 0 && d.state() == State::Ready && rt.status().pending_ops == 0 {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{:?} {:?}",
                d.state(),
                rt.status().counts
            );
            let max = Duration::from_millis(50);
            std::thread::sleep(t.sleep.unwrap_or(max).min(max));
        }
        let cpu = cpu_us() - cpu;
        let wall = start.elapsed().as_micros();
        assert_eq!(
            rt.status().counts.installed_all(),
            (n + usize::from(v6)) as u64
        );
        assert_eq!(rt.status().pending_ops, 0);
        assert_eq!(
            ops,
            if phase == "seed" {
                n + usize::from(v6)
            } else if phase == "unchanged" {
                0
            } else {
                n
            }
        );
        // Out of the timed region. Compare in wire order, before ledger canonicalisation.
        let table = fake.routes.lock().unwrap();
        let table6 = fake.routes6.lock().unwrap();
        for i in 0..n {
            let actual = match prefix(i) {
                IpPrefix::V4 { addr, prefix_len } => &table[&(addr, prefix_len)],
                IpPrefix::V6 { addr, prefix_len } => &table6[&(addr, prefix_len)],
            };
            assert_eq!(actual.len(), width);
            for (p, nh) in actual.iter().zip(paths(i, change)) {
                assert_eq!(path_key(p), installed_path_key(nh, ASSIGNED_INDEX));
            }
        }
        eprintln!("sample {phase} {wall} {cpu} {ops}");
    }
}
