use super::*;
use crate::feed::RouteFeed;
use crate::sink::{NotInstalled, PendingOp, RouteState};
use packetframe_common::fib::ResolvedRouteSink;

fn upsert(hop: u8) -> PendingOp {
    PendingOp::Upsert {
        nexthops: vec![nh(hop)].into(),
    }
}

#[test]
fn unordered_source_keeps_exact_keys_and_withdraws_every_missing_state() {
    let mut e = engine_carrying(FamilyPolicy::Both).with_v6_capacity(0);
    let p = |len| v4(192, 0, 2, 0, len);
    let q = |len| v6("2001:db8::", len);
    e.ledger.adopt_installed(p(24));
    e.ledger.classify_resolved(p(25), 1);
    e.ledger.adopt_installed(p(26));
    e.ledger.classify_resolved(p(26), 1);
    e.ledger.classify_resolved(p(27), 0);
    assert_eq!(
        e.ledger.classify_resolved(q(64), 1),
        RouteState::NotInstalled(NotInstalled::Withheld)
    );
    e.pending.withhold(q(64), upsert(9));
    // One ledger key and one new key arrive below the first source key.
    // A stale pending-only neighbour differs from the new one by length.
    e.ledger.adopt_installed(p(28));
    e.pending.upsert(p(30), vec![nh(9)]);
    let src = Feed::of(vec![
        (q(65), vec![nh(1)]),
        (p(29), vec![nh(2)]),
        (p(28), vec![nh(3)]),
    ]);
    let plan = e.begin_resync(&src);
    assert_eq!((plan.v4.withdrawals, plan.v6.withdrawals), (4, 1));
    assert_eq!((plan.replaces(), plan.additions()), (1, 2));
    assert_eq!(e.pending.withheld_len(), 0);
    assert_eq!(
        e.pending.drain_batch(10),
        vec![
            (p(24), PendingOp::Withdraw),
            (p(25), PendingOp::Withdraw),
            (p(26), PendingOp::Withdraw),
            (p(27), PendingOp::Withdraw),
            (p(28), upsert(3)),
            (p(29), upsert(2)),
            (q(64), PendingOp::Withdraw),
            (q(65), upsert(1)),
        ]
    );
}

#[test]
fn only_an_accepted_walk_reconciles_retry_and_parked_debt() {
    let mut e = engine_carrying(FamilyPolicy::Both);
    let feed = RouteFeed::new();
    let p = |i| v4(192, 0, 2, i, 32);
    let refused = v6("2001:db8::1", 128);
    let retry = v6("2001:db8::2", 128);
    e.pending.retry_later(p(1), upsert(9));
    e.pending.note_interfaces(1);
    // Promote to the ready retry queue without draining it.
    assert!(e
        .pending
        .scheduled_batch(0, std::time::Instant::now())
        .is_empty());
    e.pending.retry_later(p(2), upsert(9));
    e.pending.withhold(p(3), upsert(9));
    e.pending.reject(refused, upsert(9));
    e.pending.reject(retry, upsert(9));
    feed.route_resolved(p(3), &[nh(3)]);
    feed.route_resolved(retry, &[nh(4)]);

    let refused_plan = e.begin_resync_judged(&feed, &mut |_| false).unwrap_err();
    assert_eq!(e.phase(), None);
    assert_eq!(e.pending.len(), 2);
    assert_eq!(e.pending.withheld_len(), 1);
    assert_eq!(e.pending.rejected_len(), 2);
    let plan = e.begin_resync_judged(&feed, &mut |_| true).unwrap();
    assert_eq!(plan, refused_plan);
    assert_eq!(e.pending.withheld_len(), 0);
    assert_eq!(e.pending.rejected_len(), 0);
    assert_eq!(
        e.pending.drain_batch(8),
        vec![(p(3), upsert(3)), (retry, upsert(4))]
    );
    assert!(e.pending.is_empty());
}

#[test]
fn one_key_slices_keep_the_cursor_and_leave_live_changes_for_the_delta_pass() {
    let mut e = engine();
    let feed = std::sync::Arc::new(RouteFeed::new());
    let p = |i| v4(192, 0, 2, i, 32);
    for i in [2, 4] {
        feed.route_resolved(p(i), &[nh(1)]);
        e.ledger.adopt_installed(p(i));
    }
    let walk = e.start_resync_walk(&feed);
    let WalkSlice::More(mut walk) = e.walk_resync_slice(walk, &feed, 1) else {
        panic!()
    };
    feed.route_withdrawn(p(2));
    feed.route_resolved(p(1), &[nh(2)]); // behind the cursor
    feed.route_resolved(p(3), &[nh(3)]); // ahead
    let mut slices = 1;
    let done = loop {
        assert!(e.pending.is_empty());
        slices += 1;
        match e.walk_resync_slice(walk, &feed, 1) {
            WalkSlice::More(next) => walk = next,
            WalkSlice::Done(done) => break done,
        }
    };
    // Three source keys, two ledger keys, then the end check.
    assert_eq!(slices, 6);
    let plan = e.finish_resync_walk(done, None).unwrap();
    assert_eq!((plan.upserts, plan.withdrawals), (3, 0));
    assert_eq!(e.apply_changes(&feed, 10).unwrap(), 3);
    assert_eq!(
        e.pending.drain_batch(10),
        vec![
            (p(1), upsert(2)),
            (p(2), PendingOp::Withdraw),
            (p(3), upsert(3)),
            (p(4), upsert(1)),
        ]
    );
}

#[test]
fn only_accepted_feed_routes_enter_the_diff() {
    let feed = RouteFeed::new();
    let shadow = v4(203, 0, 113, 1, 32);
    let local = v4(192, 0, 2, 0, 24);
    let link = v6("2001:db8::", 64);
    feed.route_resolved(shadow, &[nh(2)]);
    feed.route_resolved(local, &[nh(1)]);
    feed.route_resolved(link, &["fe80::1".parse().unwrap()]);
    for family in [FamilyPolicy::V4Only, FamilyPolicy::Both] {
        let mut e = engine_carrying(family)
            .with_self_networks([p4(192, 0, 2, 1, 24)])
            .with_local_routes(vec![crate::LocalRoute {
                prefix: crate::LocalRoutePrefix::V4(p4(203, 0, 113, 0, 24)),
                port: "eth4".into(),
                vlan: 10,
                kernel_dev: "eth4.10".into(),
            }]);
        e.ledger.adopt_installed(shadow);
        e.pending.upsert(local, vec![nh(9)]);
        e.pending.upsert(link, vec![nh(9)]);
        let plan = e.begin_resync(&feed);
        assert_eq!((plan.shadowed, plan.kernel_delivered), (1, 1));
        assert_eq!(plan.out_of_family, u64::from(!family.carries(link)));
        assert_eq!(plan.link_local_refused, u64::from(family.carries(link)));
        assert_eq!(
            e.pending.drain_batch(4),
            vec![(shadow, PendingOp::Withdraw)]
        );
    }
}
