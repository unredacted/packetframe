//! Packet-level fixtures for the tc-ingress datapath (Phase T) via
//! sched_cls `BPF_PROG_TEST_RUN`: verdict mapping (OK/SHOT/REDIRECT),
//! shared-counter parity with the XDP path plus the A/B attribution
//! counters, the TC_REDIRECT_TARGETS pristine-packet pre-check, and
//! the inline-VLAN-tag fallback parse.
//!
//! The tc datapath is packetframe-fib only; kernel-fib/compare stay on XDP.
//! Real clsact attach, metadata-VLAN round-trip, and MTU/GSO behavior
//! need a netns + veth (T3's integration test) — TEST_RUN neither
//! untags inline 802.1Q into skb metadata nor executes the redirect.
//!
//! Every test is `#[ignore]`: CAP_BPF + BPF build required; CI runs
//! them under sudo.

#![cfg(target_os = "linux")]

mod common;

use common::{
    tc_action, xdp_action, FpCfg, Harness, Ipv4TcpBuilder, Ipv6TcpBuilder, StatIdx,
    FP_CFG_FLAG_BLOCK_PRESENT, FP_CFG_FLAG_IPV4, FP_CFG_FLAG_IPV6, FP_CFG_FLAG_MSS_CLAMP_PRESENT,
    FP_CFG_FLAG_PACKETFRAME_FIB, FP_CFG_VERSION_V2,
};

/// Real ifindex required: tc's bpf_check_mtu resolves it against the
/// netns even under TEST_RUN (see add_tc_redirect_target docs).
const LO_IFINDEX: u32 = 1;
const EGRESS_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x01];
const NEXTHOP_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x02];
const BASE_FLAGS: u8 = FP_CFG_FLAG_IPV4 | FP_CFG_FLAG_IPV6 | FP_CFG_FLAG_PACKETFRAME_FIB;

fn tc_forwarding_harness() -> Harness {
    let mut h = Harness::new();
    h.set_packetframe_fib(true, /*compare=*/ false);
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("10.0.0.0/24", 1);
    h.add_tc_redirect_target(LO_IFINDEX);
    h
}

fn matched_pkt() -> Vec<u8> {
    Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: [10, 0, 0, 42],
        ..Default::default()
    }
    .build()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_allowlist_miss_returns_ok_and_attributes_rx() {
    let mut h = Harness::new();
    h.set_packetframe_fib(true, false);
    // No allowlist entries: everything misses.
    let pkt = Ipv4TcpBuilder::default().build();

    let rx_before = h.stat(StatIdx::RxTotal);
    let rx_tc_before = h.stat(StatIdx::RxTotalTc);
    let (verdict, out) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_OK);
    assert_eq!(out, pkt, "miss path must leave the packet pristine");
    // Both the shared counter and the tc attribution counter move.
    assert_eq!(h.stat(StatIdx::RxTotal), rx_before + 1);
    assert_eq!(h.stat(StatIdx::RxTotalTc), rx_tc_before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_packetframe_fib_hit_redirects_with_rewrites() {
    let h = tc_forwarding_harness();
    let pkt = matched_pkt();

    let fwd_before = h.stat(StatIdx::FwdOk);
    let fwd_tc_before = h.stat(StatIdx::FwdOkTc);
    let hit_before = h.stat(StatIdx::FibHit);
    let (verdict, out) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_REDIRECT);
    assert_eq!(h.stat(StatIdx::FibHit), hit_before + 1);
    assert_eq!(h.stat(StatIdx::FwdOk), fwd_before + 1);
    assert_eq!(h.stat(StatIdx::FwdOkTc), fwd_tc_before + 1);
    // Same mutations as the XDP path: L2 rewrite + TTL decrement.
    assert_eq!(&out[0..6], &NEXTHOP_MAC, "dst MAC not rewritten");
    assert_eq!(&out[6..12], &EGRESS_MAC, "src MAC not rewritten");
    assert_eq!(out[14 + 8], pkt[14 + 8] - 1, "TTL not decremented");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_targets_miss_passes_pristine() {
    // Same forwarding state but TC_REDIRECT_TARGETS left empty: the
    // pre-check must fire BEFORE any mutation (a bpf_redirect to an
    // unchecked ifindex would DROP the skb after return, and a
    // mutated pass-through would be the §11.13 hazard).
    let mut h = Harness::new();
    h.set_packetframe_fib(true, false);
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("10.0.0.0/24", 1);
    let pkt = matched_pkt();

    let miss_before = h.stat(StatIdx::PassNotInDevmap);
    let (verdict, out) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_OK);
    assert_eq!(h.stat(StatIdx::PassNotInDevmap), miss_before + 1);
    assert_eq!(out, pkt, "pass-path packet must be pristine (§11.13)");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_block_gate_drops_with_shot() {
    let mut h = tc_forwarding_harness();
    h.add_block_v4("10.0.0.0/24");
    h.set_cfg(FpCfg {
        dry_run: 0,
        flags: BASE_FLAGS | FP_CFG_FLAG_BLOCK_PRESENT,
        mss_clamp_global: 0,
        version: FP_CFG_VERSION_V2,
    });
    let pkt = matched_pkt();

    let dropped_before = h.stat(StatIdx::BogonDropped);
    let (verdict, _) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_SHOT);
    assert_eq!(h.stat(StatIdx::BogonDropped), dropped_before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_inline_vlan_tag_parse_matches() {
    // TEST_RUN delivers the 802.1Q tag inline (no skb-metadata lift),
    // exercising exactly the fallback parse. The tagged matched packet
    // must classify and forward; egress is untagged (VLAN_RESOLVE
    // empty ⇒ egress_vid none ⇒ ingress tag popped by tc_finalize).
    let h = tc_forwarding_harness();
    let base = matched_pkt();
    let tagged = common::insert_vlan_tag(&base, 66);

    let matched_before = h.stat(StatIdx::MatchedV4);
    let (verdict, _out) = h.run_tc(&tagged);
    assert_eq!(verdict, tc_action::TC_ACT_REDIRECT);
    assert_eq!(h.stat(StatIdx::MatchedV4), matched_before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_mss_clamp_parity_with_xdp() {
    // The tc finalize stage shares the clamp walk + source lookups
    // with XDP; a global clamp must rewrite a SYN's MSS identically.
    let mut h = tc_forwarding_harness();
    h.set_cfg(FpCfg {
        dry_run: 0,
        flags: BASE_FLAGS | FP_CFG_FLAG_MSS_CLAMP_PRESENT,
        mss_clamp_global: 1300,
        version: FP_CFG_VERSION_V2,
    });
    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: [10, 0, 0, 42],
        tcp_flags: 0x02,                     // SYN
        tcp_options: vec![2, 4, 0x05, 0xb4], // MSS 1460
        ..Default::default()
    }
    .build();

    let applied_before = h.stat(StatIdx::MssClampApplied);
    let (verdict, out) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_REDIRECT);
    assert_eq!(h.stat(StatIdx::MssClampApplied), applied_before + 1);
    // eth(14) + ipv4(20) + tcp fixed(20) + option kind/len(2).
    let mss_off = 14 + 20 + 20 + 2;
    assert_eq!(&out[mss_off..mss_off + 2], &1300u16.to_be_bytes());
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_parse_error_bumps_both_shared_and_tc_counter() {
    let mut h = Harness::new();
    h.set_packetframe_fib(true, false);
    // A frame the kernel accepts but the parser rejects. The native
    // Linux 7.0 runner rejects the old 20-byte, untagged IPv4 frame with
    // EINVAL before our program runs. Wrap a truncated IPv4 header in
    // 802.1Q instead: kernel test setup sees the outer VLAN protocol,
    // while both datapaths parse the inner IPv4 protocol at offset 18.
    // Its 16-byte header still fails the same Ipv4Hdr::LEN bounds check
    // and must move only err_parse_tc_l3_v4, as asserted below.
    let mut runt = vec![0u8; 30];
    runt[12] = 0x08; // ethertype 0x0800 (IPv4)
    runt[13] = 0x00;
    let runt = common::insert_vlan_tag(&runt, 66);

    let parse_before = h.stat(StatIdx::ErrParse);
    let parse_tc_before = h.stat(StatIdx::ErrParseTc);
    let breakdown_before = tc_parse_breakdown(&h);

    let (verdict, out) = h.run_tc(&runt);
    assert_eq!(verdict, tc_action::TC_ACT_OK);
    assert_eq!(out, runt, "parse failure must leave the packet pristine");
    assert_eq!(h.stat(StatIdx::ErrParse), parse_before + 1);
    assert_eq!(
        h.stat(StatIdx::ErrParseTc),
        parse_tc_before + 1,
        "tc parse failure must be attributable per-hook"
    );

    // And attributable to a SITE, which is the point of the breakdown:
    // this frame clears the L2 check and dies on the v4 header, so the
    // v4 arm must move and no other. Asserted as "which one moved"
    // rather than on an absolute value, because a counter that only has
    // to be non-zero is satisfied by every site bumping at once — which
    // is exactly the bug a breakdown exists to rule out.
    let breakdown_after = tc_parse_breakdown(&h);
    assert_eq!(
        moved(&breakdown_before, &breakdown_after),
        vec!["err_parse_tc_l3_v4"],
        "before={breakdown_before:?} after={breakdown_after:?}"
    );

    // The same runt through the XDP hook bumps only the shared
    // counter: `err_parse - err_parse_tc` must stay the XDP share.
    let (verdict, _) = h.run(&runt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::ErrParse), parse_before + 2);
    assert_eq!(h.stat(StatIdx::ErrParseTc), parse_tc_before + 1);
    assert_eq!(
        tc_parse_breakdown(&h),
        breakdown_after,
        "the XDP hook must not touch the tc breakdown"
    );

    // The invariant the four exist to satisfy: they partition
    // `err_parse_tc`. A site added later that forgets its counter
    // breaks this rather than silently shrinking the total.
    let total: u64 = breakdown_after.iter().map(|(_, v)| v).sum();
    assert_eq!(
        total,
        h.stat(StatIdx::ErrParseTc),
        "the breakdown must account for every tc parse failure"
    );
}

/// The four sites, named, so a failure says which one moved.
fn tc_parse_breakdown(h: &Harness) -> Vec<(&'static str, u64)> {
    vec![
        ("err_parse_tc_l2", h.stat(StatIdx::ErrParseTcL2)),
        ("err_parse_tc_vlan", h.stat(StatIdx::ErrParseTcVlan)),
        ("err_parse_tc_l3_v4", h.stat(StatIdx::ErrParseTcL3V4)),
        ("err_parse_tc_l3_v6", h.stat(StatIdx::ErrParseTcL3V6)),
    ]
}

fn moved(before: &[(&'static str, u64)], after: &[(&'static str, u64)]) -> Vec<&'static str> {
    before
        .iter()
        .zip(after)
        .filter(|((_, b), (_, a))| a > b)
        .map(|((n, _), _)| *n)
        .collect()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_fdb_pinned_nexthop_forwards() {
    // tc twin of feature_gates::fdb_pin_redirects_to_port_with_tag,
    // proving the pin branch exists in tc_forward_success too. Tag
    // verification lives in the XDP fixture: tc egress tagging goes
    // through bpf_skb_vlan_push (skb metadata), which TEST_RUN does
    // not serialize into data_out — verdict + counters are the
    // observable surface here.
    let mut h = Harness::new();
    h.set_packetframe_fib(true, false);
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4_pinned(0, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC, 1337);
    h.add_fib_v4_single("10.0.0.0/8", 0);
    h.add_tc_redirect_target(LO_IFINDEX);

    let pkt = matched_pkt();
    let fwd_before = h.stat(StatIdx::FwdOk);
    let fwd_tc_before = h.stat(StatIdx::FwdOkTc);
    let (verdict, _) = h.run_tc(&pkt);
    assert_eq!(verdict, tc_action::TC_ACT_REDIRECT);
    assert_eq!(h.stat(StatIdx::FwdOk), fwd_before + 1);
    assert_eq!(h.stat(StatIdx::FwdOkTc), fwd_tc_before + 1);
}

/// Parity with the XDP fixtures: a link-local destination is handed to
/// the kernel before the FIB, whose default would send it out a WAN.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn tc_link_local_destinations_go_to_the_kernel() {
    let mut h = tc_forwarding_harness();
    h.add_fib_v4_single("0.0.0.0/0", 1);
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v6_single("::/0", 2);

    let v4 = |dst: [u8; 4]| {
        Ipv4TcpBuilder {
            src_ip: [10, 0, 0, 5],
            dst_ip: dst,
            ..Default::default()
        }
        .build()
    };
    let v6 = |dst: &str| {
        Ipv6TcpBuilder {
            dst_ip: dst.parse::<std::net::Ipv6Addr>().unwrap().octets(),
            ..Default::default()
        }
        .build()
    };

    for (what, pkt) in [
        ("169.254.1.1", v4([169, 254, 1, 1])),
        ("fe80::1", v6("fe80::1")),
    ] {
        let before_ll = h.stat(StatIdx::PassLinkLocal);
        let before_fwd = h.stat(StatIdx::FwdOk);
        let (verdict, out) = h.run_tc(&pkt);
        assert_eq!(verdict, tc_action::TC_ACT_OK, "{what}: kernel path");
        assert_eq!(out, pkt, "{what}: untouched");
        assert_eq!(h.stat(StatIdx::PassLinkLocal), before_ll + 1, "{what}");
        assert_eq!(h.stat(StatIdx::FwdOk), before_fwd, "{what}: no forward");
    }

    // The neighbouring /16 still forwards through the default.
    let (verdict, _) = h.run_tc(&v4([169, 255, 0, 1]));
    assert_eq!(verdict, tc_action::TC_ACT_REDIRECT, "169.255.0.1");
}
