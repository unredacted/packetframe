//! Mixed IPv4/IPv6, with one in 50 or all routes pending. The gap cases
//! omit one pair in 50, mark every 13th ledger route unresolvable and
//! add 1% extra pending keys. Setup and drain assertions are untimed.
//!
//! cargo test --profile hwtest -p packetframe-vpp-offload --lib resync_bench -- --ignored --nocapture
use super::*;
use crate::feed::RouteFeed;
use crate::sink::PendingOp;
use packetframe_common::fib::ResolvedRouteSink;
use std::time::Instant;

fn prefix(i: usize) -> IpPrefix {
    if i.is_multiple_of(2) {
        IpPrefix::V4 {
            addr: (0x0a00_0000 + i as u32).to_be_bytes(),
            prefix_len: 32,
        }
    } else {
        IpPrefix::V6 {
            addr: ((0x2001_0db8_u128 << 96) + ((i as u128) << 64)).to_be_bytes(),
            prefix_len: 64,
        }
    }
}

#[test]
#[ignore = "offline full-table resync timing"]
fn sliced_resync() {
    for n in [50_000, 1_000_000] {
        for step in [50, 1] {
            run(n, step, false, false);
            run(n, step, true, false);
        }
        // No recorded paths. Keep a full backlog through the final retain.
        run(n, 1, true, true);
    }
}

fn run(n: usize, step: usize, gaps: bool, unknown: bool) {
    let feed = std::sync::Arc::new(RouteFeed::new());
    let mut e = engine_carrying(FamilyPolicy::Both);
    e.port_index.insert("eth4", None, 3);
    let hop = nh(1);
    let via = e.ledger.intern_paths(&[installed_path_key(hop, 3)]);
    let missing = |i: usize| gaps && (i / 2).is_multiple_of(50);
    let unresolved = |i: usize| gaps && i.is_multiple_of(13);
    let end = n + if gaps { n / 100 } else { 0 };
    for i in 0..end {
        let p = prefix(i);
        if i < n {
            if unresolved(i) {
                e.ledger.classify_resolved(p, 0);
            } else {
                e.ledger.adopt_recorded(p, (!unknown).then_some(via));
            }
        }
        // Half the extra keys exist only in pending.
        let advertised = if i < n { !missing(i) } else { i % 2 == 1 };
        if advertised {
            feed.route_resolved(p, &[hop]);
        }
        if i >= n || (i / 2).is_multiple_of(step) {
            e.pending.upsert(p, vec![nh(9)]);
        }
    }
    feed.discard_route_deltas();

    let start = Instant::now();
    let mut walk = e.start_resync_walk(&feed);
    // Supply the learned device without consulting host interfaces or VPP.
    e.nexthops.set_device(hop, "eth4");
    let mut longest = Duration::ZERO;
    let walked = loop {
        let tick = Instant::now();
        let slice = e.walk_resync_slice(walk, &feed, RESYNC_WALK_SLICE);
        longest = longest.max(tick.elapsed());
        match slice {
            WalkSlice::More(next) => walk = next,
            WalkSlice::Done(done) => break done,
        }
    };
    let finish = Instant::now();
    let plan = e.finish_resync_walk(walked, None).unwrap();
    let total = start.elapsed();
    let commit = finish.elapsed();

    // Drain in key order and check every intent, including the new routes,
    // withdrawals and keys whose old queued work should have disappeared.
    let mut expected = ResyncPlan::default();
    let mut batch = Vec::new().into_iter();
    for parity in [0, 1] {
        for i in (parity..end).step_by(2) {
            let p = prefix(i);
            let op = if i >= n && parity == 0 {
                continue;
            } else if i < n && missing(i) {
                expected.withdrawals += 1;
                expected.family_mut(&p).withdrawals += 1;
                PendingOp::Withdraw
            } else if i >= n || unresolved(i) || unknown {
                expected.upserts += 1;
                if i >= n || unresolved(i) {
                    expected.family_mut(&p).additions += 1;
                } else {
                    expected.family_mut(&p).replaces += 1;
                }
                PendingOp::Upsert {
                    nexthops: vec![hop].into(),
                }
            } else {
                expected.unchanged += 1;
                continue;
            };
            if batch.len() == 0 {
                batch = e.pending.drain_batch(DRAIN_BATCH).into_iter();
            }
            assert_eq!(batch.next(), Some((p, op)));
        }
    }
    assert!(batch.len() == 0 && e.pending.is_empty());
    assert_eq!(plan, expected);
    eprintln!("resync n={n} step={step} gaps={gaps} unknown={unknown} total_us={} finish_us={} longest_slice_us={}",
        total.as_micros(), commit.as_micros(), longest.as_micros());
}
