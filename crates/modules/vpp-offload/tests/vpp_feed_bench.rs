//! Offline writer latency during next-hop requeues. Run with
//! cargo test --profile hwtest -p packetframe-vpp-offload --test vpp_feed_bench -- --ignored --nocapture

use packetframe_common::fib::{IpPrefix, ResolvedRouteSink};
use packetframe_vpp_offload::{engine::RouteSource, feed::RouteFeed, sink::PendingMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Barrier;
use std::time::{Duration, Instant};

fn prefix(i: u32) -> IpPrefix {
    IpPrefix::V4 {
        addr: (i.wrapping_mul(1_000_003) << 8).to_be_bytes(),
        prefix_len: 24,
    }
}

fn via(i: u8) -> IpAddr {
    Ipv4Addr::new(192, 0, 2, i).into()
}

#[test]
#[ignore = "full-table contention measurement"]
fn writer_during_requeue() {
    const N: u32 = 1_350_000;
    const DENSE: u32 = 486_318;
    let feed = RouteFeed::new();
    let pending = PendingMap::new();
    for i in 0..N {
        let hop = match i {
            0 => 1,
            1..=DENSE => 2,
            _ => 3 + (i % 126) as u8,
        };
        feed.route_resolved(prefix(i), &[via(hop)]);
    }
    assert_eq!(feed.route_count(), u64::from(N));
    feed.discard_route_deltas();

    // One probe per scan. A tight writer loop would give slow scans
    // fewer samples precisely when they blocked the writer longest.
    for (hop, affected) in [(1, 1), (2, DENSE)] {
        let mut writes = Vec::new();
        let mut scans = Vec::new();
        for _ in 0..100 {
            let ready = Barrier::new(2);
            std::thread::scope(|s| {
                let writer = s.spawn(|| {
                    ready.wait();
                    std::thread::sleep(Duration::from_millis(1));
                    let start = Instant::now();
                    feed.route_resolved(prefix(N - 1), &[via(3)]);
                    (start, start.elapsed())
                });
                ready.wait();
                let start = Instant::now();
                feed.requeue_via_except(&[via(hop)], &|p| pending.owes(p));
                let end = Instant::now();
                let (at, latency) = writer.join().unwrap();
                if (start..end).contains(&at) {
                    writes.push(latency);
                }
                scans.push(end - start);
            });
            assert_eq!(feed.backlog(), u64::from(affected) + 1);
            feed.discard_route_deltas();
        }
        scans.sort_unstable();
        writes.sort_unstable();
        assert!(!writes.is_empty(), "no probe overlapped a scan");
        eprintln!(
            "{affected} matches, median requeue {:?}, {} overlapping writes, p99 {:?}, max {:?}",
            scans[49],
            writes.len(),
            writes[(writes.len() * 99).div_ceil(100) - 1],
            writes.last().unwrap(),
        );
    }
}
