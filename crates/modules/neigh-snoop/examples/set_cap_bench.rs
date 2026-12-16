//! Offline cost of changing one bridge's table cap. Run on both revisions with
//! cargo run --release -p packetframe-neigh-snoop --example set_cap_bench

use packetframe_neigh_snoop::{frame::Source, table::LearnedTable};
use std::hint::black_box;
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime};

fn ip(i: usize) -> IpAddr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16).into()
}

fn main() {
    for n in [4096, 16384, 32768] {
        let mut table = LearnedTable::new(n);
        let wall = SystemTime::now();
        let base = Instant::now();
        for i in 0..n {
            table.observe(
                ip(i),
                [0x02, 0, 0, 0, 0, 1],
                Source::NeighborAdvertisement,
                wall,
                base + Duration::from_micros(i as u64),
            );
        }

        // Batch the constant-time case to amortize reading the clock.
        let start = Instant::now();
        for _ in 0..100_000 {
            assert!(black_box(&mut table).set_cap(black_box(n)).is_empty());
        }
        eprintln!(
            "n={n} removed=0 ns={:.2}",
            start.elapsed().as_nanos() as f64 / 100_000.0
        );

        for (remove, runs) in [(1, 21), (2, 21), (4, 21), (64, 5), (n / 2, 1)] {
            let mut times = Vec::new();
            for _ in 0..runs {
                let mut copy = table.clone();
                let start = Instant::now();
                let victims = black_box(copy.set_cap(n - remove));
                times.push(start.elapsed());
                assert_eq!(copy.cap(), n - remove);
                assert_eq!(copy.len(), n - remove);
                assert!(victims.into_iter().eq((0..remove).map(ip)));
                assert!((remove..n).all(|i| copy.get(&ip(i)) == table.get(&ip(i))));
            }
            times.sort_unstable();
            eprintln!("n={n} removed={remove} ns={}", times[runs / 2].as_nanos());
        }
    }
}
