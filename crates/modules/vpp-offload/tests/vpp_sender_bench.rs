//! What a fresh VPP's load costs the SENDER, per route, at full-table
//! scale, against the in-tree fake VPP.
//!
//! A fresh load costs the sum of two threads' CPU once a starved sender
//! shares VPP's main core (#436): VPP's main thread installing routes, and
//! the supervision thread walking the mirror, encoding, sending and reading
//! the replies. `vpp_bulk_load_bench` times the wire against a real VPP;
//! this times the supervision thread's own share of the production path —
//! the [`RouteFeed`] the fast-path fills, the engine's fresh resync walk,
//! the neighbour programming and the drain loop — with a fake VPP that
//! answers at once, so the sender is the only thing being measured. Its
//! CPU is read from `CLOCK_THREAD_CPUTIME_ID` around each phase.
//!
//! Skipped unless `PACKETFRAME_SENDER_BENCH_ROUTES` is set (IPv4 routes;
//! `PACKETFRAME_SENDER_BENCH_ROUTES6` adds IPv6 ones, default 0). The
//! reference deployment's table is about 1.05M + 0.32M. One line per phase
//! is printed, starting `sender-bench:`.

#[path = "common/fake_vpp.rs"]
mod fake_vpp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use packetframe_common::fib::{IpPrefix, ResolvedRouteSink};
use packetframe_vpp_offload::attach::{AttachMode, PortAttach};
use packetframe_vpp_offload::engine::{ConvergenceEngine, RouteSource, SourceChanges};
use packetframe_vpp_offload::feed::RouteFeed;
use packetframe_vpp_offload::fib_sync::FamilyPolicy;

use fake_vpp::{Fake, MAC};
use packetframe_vpp_offload::driver::Driver;
use packetframe_vpp_offload::runtime::{NoResources, NullStore, Runtime, SteeringUnavailable};
use packetframe_vpp_offload::service::SupervisionService;
use packetframe_vpp_offload::supervisor::{Event, State};

/// Next hops, as the live table's histogram found them: about a hundred
/// and thirty, every route through one.
const NEXTHOPS: u8 = 128;
const PORT: &str = "eth4";

/// The real feed for routes, and the neighbours named on the bench's port
/// (the feed resolves an ifindex to a name, and the bench has no `eth4`).
struct Source {
    feed: Arc<RouteFeed>,
}

impl RouteSource for Source {
    fn for_each_route(&self, visit: &mut dyn FnMut(IpPrefix, &[IpAddr])) {
        self.feed.for_each_route(visit)
    }
    fn for_each_route_from(
        &self,
        after: Option<IpPrefix>,
        max: usize,
        visit: &mut dyn FnMut(IpPrefix, &[IpAddr]),
    ) -> Option<IpPrefix> {
        self.feed.for_each_route_from(after, max, visit)
    }
    fn for_each_neighbour(&self, visit: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {
        for i in 1..=NEXTHOPS {
            visit(nh4(i), PORT, MAC);
            visit(nh6(i), PORT, MAC);
        }
    }
    fn drain_changes(&self, max: usize) -> SourceChanges {
        let mut c = self.feed.drain_changes(max);
        c.neighbours.clear();
        c
    }
    fn requeue(&self, changes: SourceChanges) {
        self.feed.requeue(changes)
    }
    fn discard_route_deltas(&self) {
        self.feed.discard_route_deltas()
    }
    fn backlog(&self) -> u64 {
        self.feed.backlog()
    }
    fn route_count(&self) -> u64 {
        self.feed.route_count()
    }
    fn change_seq(&self) -> u64 {
        self.feed.change_seq()
    }
}

fn nh4(i: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, i))
}

fn nh6(i: u8) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(i)))
}

/// The calling thread's CPU time.
fn thread_cpu() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid clock id and a valid out-pointer.
    let r = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    assert_eq!(r, 0);
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn env(name: &str) -> Option<usize> {
    std::env::var(name).ok().map(|v| {
        v.replace([',', '_'], "")
            .parse()
            .unwrap_or_else(|_| panic!("{name} must be a count"))
    })
}

/// Distinct, scattered IPv4 /24s (and some /22s), in a deterministic order.
fn v4_prefix(i: usize) -> IpPrefix {
    // A multiplicative scatter over the 2^24 /24s, so neighbours in the
    // feed's ordered map are not neighbours in insertion order.
    let n = (i as u32).wrapping_mul(2_654_435_761) >> 8;
    let len = if i.is_multiple_of(10) { 22 } else { 24 };
    let addr = (n << 8) & (u32::MAX << (32 - len));
    IpPrefix::V4 {
        addr: addr.to_be_bytes(),
        prefix_len: len,
    }
}

fn v6_prefix(i: usize) -> IpPrefix {
    let n = (i as u32).wrapping_mul(2_654_435_761);
    let mut addr = [0u8; 16];
    addr[0] = 0x2a;
    addr[1..5].copy_from_slice(&n.to_be_bytes());
    IpPrefix::V6 {
        addr,
        prefix_len: 48,
    }
}

struct Phase {
    name: &'static str,
    wall: Duration,
    cpu: Duration,
}

/// The feed filled with `PACKETFRAME_SENDER_BENCH_ROUTES` (+ `_ROUTES6`)
/// routes, or `None` to skip.
fn filled() -> Option<(Source, usize, usize)> {
    let routes4 = env("PACKETFRAME_SENDER_BENCH_ROUTES")?;
    let routes6 = env("PACKETFRAME_SENDER_BENCH_ROUTES6").unwrap_or(0);
    let feed = Arc::new(RouteFeed::new());
    let fill = Instant::now();
    let mut seen = std::collections::HashSet::new();
    let mut i = 0usize;
    while seen.len() < routes4 {
        let p = v4_prefix(i);
        if seen.insert(p) {
            feed.route_resolved(p, &[nh4((seen.len() % NEXTHOPS as usize) as u8 + 1)]);
        }
        i += 1;
    }
    for i in 0..routes6 {
        feed.route_resolved(v6_prefix(i), &[nh6((i % NEXTHOPS as usize) as u8 + 1)]);
    }
    eprintln!(
        "sender-bench: feed filled with {} routes ({routes4} v4, {routes6} v6) in {:?}",
        routes4 + routes6,
        fill.elapsed()
    );
    Some((Source { feed }, routes4, routes6))
}

fn engine_on(fake: &Fake, total: usize, v6: bool) -> ConvergenceEngine {
    engine_at(&fake.path, total, v6)
}

fn engine_at(sock: &std::path::Path, total: usize, v6: bool) -> ConvergenceEngine {
    ConvergenceEngine::new(
        sock,
        vec![PortAttach {
            port: PORT.into(),
            pci_addr: "0002:07:00.1".into(),
            port_id: 0,
            num_rx_queues: 1,
            pf_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            accept_macs: vec![],
            mtu: None,
            vlans: vec![],
        }],
        vec![PORT.into()],
        (total as u64 * 2).max(1_000_000),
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
}

/// A named thread's CPU time, from `/proc` (Linux only).
fn thread_cpu_named(comm: &str) -> Option<Duration> {
    for t in std::fs::read_dir("/proc/self/task").ok()? {
        let dir = t.ok()?.path();
        let name = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        if name.trim() == comm {
            let raw = std::fs::read_to_string(dir.join("schedstat")).ok()?;
            let ns: u64 = raw.split_whitespace().next()?.parse().ok()?;
            return Some(Duration::from_nanos(ns));
        }
    }
    None
}

fn timed<T>(name: &'static str, phases: &mut Vec<Phase>, f: impl FnOnce() -> T) -> T {
    let (w, c) = (Instant::now(), thread_cpu());
    let r = f();
    phases.push(Phase {
        name,
        wall: w.elapsed(),
        cpu: thread_cpu() - c,
    });
    r
}

#[test]
fn sender_cost_per_route() {
    let Some((source, routes4, routes6)) = filled() else {
        eprintln!("sender-bench: PACKETFRAME_SENDER_BENCH_ROUTES not set; skipping");
        return;
    };
    let total = routes4 + routes6;
    let fake = Fake::start("sender-bench");
    let mut e = engine_on(&fake, total, routes6 > 0);
    assert!(e.api_ready(), "the fake must answer the handshake");
    e.attach_devices(AttachMode::Fresh).expect("attach");

    let mut phases = Vec::new();
    let load = (Instant::now(), thread_cpu());
    let adopted = timed("adopt", &mut phases, || e.adopt_vpp_fib().expect("adopt"));
    assert_eq!(adopted, 0, "a fresh VPP holds nothing");
    let plan = timed("walk", &mut phases, || e.begin_resync(&source));
    timed("neighbours", &mut phases, || {
        e.program_neighbours(&source).expect("neighbours")
    });
    let mut drains = 0usize;
    timed("drain", &mut phases, || loop {
        drains += 1;
        e.apply_changes(&source, 4096).expect("deltas");
        let (done, _) = e.drain_batch().expect("drain");
        if done {
            break;
        }
    });
    let (load_wall, load_cpu) = (load.0.elapsed(), thread_cpu() - load.1);

    let installed = e.counts().installed_all();
    assert_eq!(
        installed, total as u64,
        "every route installed (plan: {plan:?})"
    );
    let per = |d: Duration| d.as_nanos() as f64 / 1000.0 / total as f64;
    for p in &phases {
        eprintln!(
            "sender-bench: {:<10} wall {:>8.1} ms  cpu {:>8.1} ms  {:>6.2} us/route",
            p.name,
            p.wall.as_secs_f64() * 1e3,
            p.cpu.as_secs_f64() * 1e3,
            per(p.cpu),
        );
    }
    eprintln!(
        "sender-bench: load       wall {:>8.1} ms  cpu {:>8.1} ms  {:>6.2} us/route  \
         ({total} routes, {drains} drains)",
        load_wall.as_secs_f64() * 1e3,
        load_cpu.as_secs_f64() * 1e3,
        per(load_cpu),
    );
}

/// The same load through the whole supervision loop: the service's thread
/// runs the driver's ticks, publishes status every pass, and drains, as in
/// production. What it spends beyond [`sender_cost_per_route`]'s engine
/// path is the loop's own per-tick work.
#[test]
fn service_cost_per_route() {
    let Some((source, routes4, routes6)) = filled() else {
        eprintln!("sender-bench: PACKETFRAME_SENDER_BENCH_ROUTES not set; skipping");
        return;
    };
    let total = routes4 + routes6;
    let fake = Fake::start("service-bench");
    let sock = fake.path.clone();
    let v6 = routes6 > 0;
    let mut source = Some(source);
    let started = Instant::now();
    let svc = SupervisionService::start(
        "vpp-offload",
        Box::new(move || {
            let runtime = Runtime::new(
                engine_at(&sock, total, v6),
                Box::new(source.take().expect("one factory call")),
                Box::new(SteeringUnavailable),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            );
            {
                use packetframe_vpp_offload::driver::Observe as _;
                let (mut obs, _) = runtime.views();
                assert!(obs.api_ready(), "fake must answer the handshake");
            }
            Ok((
                Driver::new(),
                runtime,
                vec![Event::Adopted { steered: false }],
            ))
        }),
    )
    .expect("service starts");
    let deadline = Instant::now() + Duration::from_secs(1800);
    loop {
        let s = svc.status().expect("published");
        if s.state == State::Ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not reach Ready; last state {:?}",
            s.state
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let wall = started.elapsed();
    let cpu = thread_cpu_named("vpp-supervision");
    eprintln!(
        "sender-bench: service    wall {:>8.1} ms  cpu {:>8} ms  {:>6} us/route  ({total} routes)",
        wall.as_secs_f64() * 1e3,
        cpu.map_or("?".into(), |c| format!("{:.1}", c.as_secs_f64() * 1e3)),
        cpu.map_or("?".into(), |c| format!(
            "{:.2}",
            c.as_nanos() as f64 / 1000.0 / total as f64
        )),
    );
    drop(svc);
}
