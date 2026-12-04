//! Packet-level fixtures for the Option F PacketFrame FIB XDP path, via
//! `bpf_prog_test_run`. Covers the Phase 1 deliverable cases listed
//! in the plan:
//!
//! - PacketFrame FIB miss → `FibMiss` + `XDP_PASS`
//! - PacketFrame FIB single-nexthop hit with resolved nexthop → `FibHit`
//!   + `XDP_REDIRECT` + `FwdOk` to the expected egress ifindex
//! - PacketFrame FIB hit with `Incomplete` nexthop → `FibNoNeigh` +
//!   `XDP_PASS`
//! - ECMP across 2+ nexthops: distribution ~equal across many 5-tuples
//! - ECMP with dead leg: all packets land on the live leg +
//!   `EcmpDeadLegFallback` bumps
//! - Seqlock torn-read: a permanently-odd `seq` is never observed as
//!   stable and drains the 4-retry budget
//! - Destination-MAC check: only frames addressed to one of the ingress
//!   port's `RX_MACS` are routed; the rest pass untouched, counted
//!   `PassNotForUs`
//!
//! Compare-mode and VLAN-subif egress tests belong in the netns-backed
//! integration test (a real kernel FIB vs our mocks). They're out of
//! scope here because `bpf_prog_test_run` doesn't run a real
//! `bpf_fib_lookup` against configured kernel routes.
//!
//! Every test is `#[ignore]`, it needs CAP_BPF + a BPF build. CI
//! runs the full set under sudo via `cargo test --tests -- --ignored`.

#![cfg(target_os = "linux")]

mod common;

use aya::maps::Array;
use common::{
    insert_vlan_tag, on_one_cpu, xdp_action, Harness, Ipv4TcpBuilder, Ipv6TcpBuilder, StatIdx,
    BUILDER_DST_MAC, FP_CFG_FLAG_BLOCK_PRESENT, FP_CFG_FLAG_IPV4, FP_CFG_FLAG_IPV6,
    FP_CFG_FLAG_PACKETFRAME_FIB, TEST_RUN_INGRESS_IFINDEX,
};
use packetframe_fast_path::fib::types::{NexthopEntry, NH_STATE_INCOMPLETE};

/// `lo` is always ifindex 1 on every Linux kernel. Using it as the
/// egress target for `add_nexthop_*` keeps `REDIRECT_DEVMAP` inserts
/// valid without needing a real netdev in the test netns.
const LO_IFINDEX: u32 = 1;
const EGRESS_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x01];
const NEXTHOP_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x02];

fn prep_packetframe_fib_harness() -> Harness {
    let mut h = Harness::new();
    h.set_packetframe_fib(true, /*compare=*/ false);
    h.set_fib_hash_mode(5);
    h.add_devmap_ifindex(LO_IFINDEX);
    h
}

// ========== PacketFrame FIB miss ===============================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v4_miss_returns_pass() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8"); // match the allowlist so we exercise FIB path
                                  // No FIB_V4 entries → every destination misses.

    let pkt = Ipv4TcpBuilder::default().build();

    let before_miss = h.stat(StatIdx::FibMiss);
    let before_fwd = h.stat(StatIdx::FwdOk);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::FibMiss), before_miss + 1);
    assert_eq!(h.stat(StatIdx::FwdOk), before_fwd, "no forward on miss");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v6_miss_returns_pass() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");

    let pkt = Ipv6TcpBuilder::default().build();

    let before = h.stat(StatIdx::FibMiss);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::FibMiss), before + 1);
}

// ========== PacketFrame FIB single-nexthop hit =================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v4_single_nexthop_hit_redirects() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("10.0.0.0/24", 1);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],  // matches allow
        dst_ip: [10, 0, 0, 42], // covered by FIB_V4 10.0.0.0/24
        ..Default::default()
    }
    .build();

    let before_hit = h.stat(StatIdx::FibHit);
    let before_fwd = h.stat(StatIdx::FwdOk);
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT, "expected XDP_REDIRECT");
    assert_eq!(h.stat(StatIdx::FibHit), before_hit + 1);
    assert_eq!(h.stat(StatIdx::FwdOk), before_fwd + 1);
    // L2 should have been rewritten with the nexthop's MAC pair.
    assert_eq!(&out[0..6], &NEXTHOP_MAC, "dst MAC not rewritten");
    assert_eq!(&out[6..12], &EGRESS_MAC, "src MAC not rewritten");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v6_single_nexthop_hit_redirects() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v6(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v6_single("2001:db8::/32", 1);

    let pkt = Ipv6TcpBuilder::default().build();

    let before_hit = h.stat(StatIdx::FibHit);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(h.stat(StatIdx::FibHit), before_hit + 1);
}

// ========== /128 vs covering route (local-prefix6 premise) ================
//
// The entire premise of `local-prefix6` is that a synthesized /128 for a
// connected host wins the FIB_V6 LPM walk over any covering route from
// the BGP feed. Without that, inbound traffic to the segment would be
// redirected to an upstream nexthop instead of the host's own MAC.

/// MAC behind the covering /64 — stands in for an upstream transit
/// nexthop from the BGP feed.
const COVERING_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x0c];
/// MAC behind the more-specific /128 — stands in for the connected
/// host's own MAC, learned via NDP.
const HOST_MAC: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x0d];

fn v6_dst(pkt_dst: &str) -> [u8; 16] {
    pkt_dst.parse::<std::net::Ipv6Addr>().unwrap().octets()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v6_slash128_beats_covering_routes() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v6(1, LO_IFINDEX, EGRESS_MAC, COVERING_MAC);
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, HOST_MAC);
    h.add_fib_v6_single("2001:db8::/64", 1);
    h.add_fib_v6_single("2001:db8::2/128", 2);

    // 1. The /128'd host: the more specific entry must win.
    let pkt = Ipv6TcpBuilder {
        dst_ip: v6_dst("2001:db8::2"),
        ..Default::default()
    }
    .build();
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(
        &out[0..6],
        &HOST_MAC,
        "/128 must win the LPM walk over the covering /64"
    );

    // 2. Negative control: a sibling address with no /128 falls to the
    //    /64. Proves this is real longest-prefix matching and not
    //    "whichever entry was written last".
    let pkt = Ipv6TcpBuilder {
        dst_ip: v6_dst("2001:db8::3"),
        ..Default::default()
    }
    .build();
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(
        &out[0..6],
        &COVERING_MAC,
        "address without a /128 must fall to the covering /64"
    );

    // 3. Adding a default route must not disturb the /128. Exercises
    //    prefix_len == 0 in the v6 trie.
    h.add_nexthop_v6(3, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v6_single("::/0", 3);
    let pkt = Ipv6TcpBuilder {
        dst_ip: v6_dst("2001:db8::2"),
        ..Default::default()
    }
    .build();
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(&out[0..6], &HOST_MAC, "/128 must still win over ::/0");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v6_slash128_wins_regardless_of_insertion_order() {
    // Same assertion as above with the inserts reversed, ruling out an
    // ordering artifact in the LPM trie.
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, HOST_MAC);
    h.add_fib_v6_single("2001:db8::2/128", 2);
    h.add_nexthop_v6(1, LO_IFINDEX, EGRESS_MAC, COVERING_MAC);
    h.add_fib_v6_single("2001:db8::/64", 1);

    let pkt = Ipv6TcpBuilder {
        dst_ip: v6_dst("2001:db8::2"),
        ..Default::default()
    }
    .build();
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(&out[0..6], &HOST_MAC);
}

// ========== NDP must never be fast-pathed ================================
//
// RFC 4861 §6.1.1/§7.1.1: receivers silently discard NS/NA/RS/RA whose
// hop limit is not 255. `forward_success` decrements the hop limit and
// rewrites the source MAC, so redirecting NDP breaks neighbor resolution
// on the segment. `local-prefix6` makes this reachable by installing the
// /128s that let host-to-host NDP resolve in FIB_V6.

const ICMPV6: u8 = 58;

/// Build an ICMPv6 packet of `icmp_type` toward `dst`, hop limit 255,
/// from an allowlisted source. Body is a plausible NS/NA shape:
/// 4 reserved bytes + a 16-byte target address.
fn icmpv6_pkt(icmp_type: u8, dst: &str) -> Vec<u8> {
    let mut body = vec![icmp_type, 0, 0, 0]; // type, code, checksum (unchecked by XDP)
    body.extend_from_slice(&[0, 0, 0, 0]); // reserved
    body.extend_from_slice(&v6_dst(dst)); // target address
    Ipv6TcpBuilder {
        dst_ip: v6_dst(dst),
        hop_limit: 255,
        next_hdr: ICMPV6,
        payload: body,
        ..Default::default()
    }
    .build()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ndp_is_passed_untouched_even_when_fib_would_redirect() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");
    // A /128 for the destination: without the guard this would redirect.
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, HOST_MAC);
    h.add_fib_v6_single("2001:db8::2/128", 2);

    // 135 = Neighbor Solicitation, 136 = Neighbor Advertisement.
    // 133/134 (RS/RA) and 137 (Redirect) take the same path.
    for icmp_type in [133u8, 134, 135, 136, 137] {
        let pkt = icmpv6_pkt(icmp_type, "2001:db8::2");
        let before_ndp = h.stat(StatIdx::PassNdp);
        let before_hit = h.stat(StatIdx::FibHit);
        let before_matched = h.stat(StatIdx::MatchedV6);

        let (verdict, out) = h.run(&pkt);

        assert_eq!(
            verdict,
            xdp_action::XDP_PASS,
            "ICMPv6 type {icmp_type} must be passed to the kernel"
        );
        assert_eq!(
            h.stat(StatIdx::PassNdp),
            before_ndp + 1,
            "type {icmp_type} must bump pass_ndp"
        );
        assert_eq!(
            h.stat(StatIdx::FibHit),
            before_hit,
            "type {icmp_type} must not reach the FIB"
        );
        assert_eq!(
            h.stat(StatIdx::MatchedV6),
            before_matched,
            "type {icmp_type} is gated before the allowlist, so must not count as matched"
        );
        // Byte-identity is the assertion that actually matters: hop
        // limit still 255 and MACs untouched, so the receiver will
        // accept it.
        assert_eq!(out, pkt, "type {icmp_type} must be delivered unmodified");
        assert_eq!(out[21], 255, "hop limit must not be decremented");
    }
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ndp_guard_does_not_deoptimize_other_icmpv6_or_tcp() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, HOST_MAC);
    h.add_fib_v6_single("2001:db8::2/128", 2);

    // ICMPv6 echo request (128) is not an NDP type; it must still
    // fast-path even at hop limit 255. This is why the guard keys on
    // message type rather than `hop_limit == 255`.
    let pkt = icmpv6_pkt(128, "2001:db8::2");
    let before_ndp = h.stat(StatIdx::PassNdp);
    let (verdict, out) = h.run(&pkt);
    assert_eq!(
        verdict,
        xdp_action::XDP_REDIRECT,
        "echo must still redirect"
    );
    assert_eq!(&out[0..6], &HOST_MAC);
    assert_eq!(
        h.stat(StatIdx::PassNdp),
        before_ndp,
        "echo must not bump pass_ndp"
    );

    // And ordinary TCP to the same destination is unaffected.
    let pkt = Ipv6TcpBuilder {
        dst_ip: v6_dst("2001:db8::2"),
        ..Default::default()
    }
    .build();
    let (verdict, out) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_REDIRECT);
    assert_eq!(&out[0..6], &HOST_MAC);
}

// ========== PacketFrame FIB hit with incomplete neighbor =======================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v4_incomplete_nexthop_returns_noneigh() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    // Write the nexthop resolved first, then flip to incomplete, this
    // exercises the code path where the seqlock discipline is
    // respected (even `seq`) but `state != Resolved`.
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.set_nexthop_state(1, NH_STATE_INCOMPLETE);
    h.add_fib_v4_single("10.0.0.0/24", 1);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: [10, 0, 0, 42],
        ..Default::default()
    }
    .build();

    let before_no_neigh = h.stat(StatIdx::FibNoNeigh);
    let before_fwd = h.stat(StatIdx::FwdOk);
    let before_retry = h.stat(StatIdx::NexthopSeqRetry);
    let before_cache_miss = h.stat(StatIdx::NeighCacheMiss);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS, "incomplete → PASS");
    assert_eq!(h.stat(StatIdx::FibNoNeigh), before_no_neigh + 1);
    assert_eq!(h.stat(StatIdx::FwdOk), before_fwd, "no forward on NoNeigh");
    // A stably-unresolved entry is NOT a torn read: the seqlock split
    // must short-circuit without burning the retry budget. Earlier
    // versions bumped NexthopSeqRetry 4× here, inflating the counter
    // to ~4× the fib_no_neigh rate in production and masking
    // genuine churn.
    assert_eq!(
        h.stat(StatIdx::NexthopSeqRetry),
        before_retry,
        "stable not-Resolved read must not count as a seqlock retry"
    );
    assert_eq!(h.stat(StatIdx::NeighCacheMiss), before_cache_miss + 1);
}

// ========== ECMP distribution =============================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v4_ecmp_splits_across_legs() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    // Two resolved nexthops with distinct MACs; forward verdict reveals
    // which one the program picked via the rewritten dst MAC.
    let dmac_a: [u8; 6] = [0xaa, 0, 0, 0, 0, 0x01];
    let dmac_b: [u8; 6] = [0xbb, 0, 0, 0, 0, 0x02];
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, dmac_a);
    h.add_nexthop_v4(2, LO_IFINDEX, EGRESS_MAC, dmac_b);
    h.add_ecmp_group(0, 5, &[1, 2]);
    h.add_fib_v4_ecmp("10.0.0.0/24", 0);

    // Feed 64 distinct 5-tuples (varying src port) and tally which
    // nexthop each hashed to. With jhash + 2 legs, distribution should
    // be roughly 32:32; we accept anything in [16, 48] as "not
    // degenerate". Tightening this is a statistical test we don't
    // need here.
    let mut a_count = 0u32;
    let mut b_count = 0u32;
    for sport in 1000u16..1064u16 {
        let pkt = Ipv4TcpBuilder {
            src_ip: [10, 0, 0, 5],
            dst_ip: [10, 0, 0, 42],
            src_port: sport,
            ..Default::default()
        }
        .build();
        let (verdict, out) = h.run(&pkt);
        assert_eq!(verdict, xdp_action::XDP_REDIRECT, "sport={sport}");
        let got_dmac: [u8; 6] = out[0..6].try_into().unwrap();
        if got_dmac == dmac_a {
            a_count += 1;
        } else if got_dmac == dmac_b {
            b_count += 1;
        } else {
            panic!("unexpected dst MAC {got_dmac:02x?} for sport={sport}");
        }
    }
    assert_eq!(a_count + b_count, 64);
    assert!(
        (16..=48).contains(&a_count) && (16..=48).contains(&b_count),
        "ECMP distribution degenerate: a={a_count} b={b_count}"
    );
}

// ========== ECMP dead-leg fallover ========================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_v4_ecmp_dead_leg_falls_over() {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    let dmac_live: [u8; 6] = [0xaa, 0, 0, 0, 0, 0x01];
    let dmac_dead: [u8; 6] = [0xbb, 0, 0, 0, 0, 0x02];
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, dmac_live);
    h.add_nexthop_v4(2, LO_IFINDEX, EGRESS_MAC, dmac_dead);
    // Mark nexthop 2 as incomplete, fallover should walk to NH 1.
    h.set_nexthop_state(2, NH_STATE_INCOMPLETE);
    h.add_ecmp_group(0, 5, &[1, 2]);
    h.add_fib_v4_ecmp("10.0.0.0/24", 0);

    let before_fallback = h.stat(StatIdx::EcmpDeadLegFallback);

    // Feed 32 5-tuples. With 2 legs and one dead, every packet must
    // land on NH 1 after the fallover. `EcmpDeadLegFallback` bumps
    // only when we *advance past index 0*, i.e. when the hash picked
    // the dead leg first. With uniform hashing, that's ~50% of packets.
    let mut live = 0;
    for sport in 1000u16..1032u16 {
        let pkt = Ipv4TcpBuilder {
            src_ip: [10, 0, 0, 5],
            dst_ip: [10, 0, 0, 42],
            src_port: sport,
            ..Default::default()
        }
        .build();
        let (verdict, out) = h.run(&pkt);
        assert_eq!(verdict, xdp_action::XDP_REDIRECT);
        let got: [u8; 6] = out[0..6].try_into().unwrap();
        assert_eq!(got, dmac_live, "dead leg should never be chosen");
        live += 1;
    }
    assert_eq!(live, 32);
    // At least some packets took the fallover path (hashed to dead
    // leg initially); 32 all mapping to the live leg without ever
    // touching dead would mean the hash is degenerate.
    assert!(
        h.stat(StatIdx::EcmpDeadLegFallback) > before_fallback,
        "expected some dead-leg fallover bumps"
    );
}

// ========== Seqlock torn-read =============================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn packetframe_fib_seqlock_permanent_odd_drains_retries() {
    // If NEXTHOPS[idx].seq is permanently odd, the 4-retry budget
    // exhausts and the XDP program returns NoNeigh. Useful as a
    // regression guard for the verifier-bounded retry unroll.
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    // Force seq to an odd value and leave it there, no even follow-up.
    set_nexthop_seq_permanent_odd(&mut h, 1);
    h.add_fib_v4_single("10.0.0.0/24", 1);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: [10, 0, 0, 42],
        ..Default::default()
    }
    .build();

    let before_retry = h.stat(StatIdx::NexthopSeqRetry);
    let before_cache_miss = h.stat(StatIdx::NeighCacheMiss);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS, "odd seq → NoNeigh → PASS");
    // 4 retries, each bumping NexthopSeqRetry, then NeighCacheMiss
    // bumps once to close out.
    assert!(
        h.stat(StatIdx::NexthopSeqRetry) >= before_retry + 4,
        "expected 4 retry bumps, got {}",
        h.stat(StatIdx::NexthopSeqRetry) - before_retry
    );
    assert_eq!(
        h.stat(StatIdx::NeighCacheMiss),
        before_cache_miss + 1,
        "expected NeighCacheMiss bump"
    );
}

/// Force `NEXTHOPS[idx].seq` to stay odd across userspace writes
/// simulates a writer that's stuck mid-update. Uses the raw Array
/// handle so we can poke `seq` without the `add_nexthop_*` helpers'
/// odd→even finalization.
fn set_nexthop_seq_permanent_odd(h: &mut Harness, idx: u32) {
    let map = h.bpf.map_mut("NEXTHOPS").expect("NEXTHOPS map");
    let mut arr: Array<_, NexthopEntry> = Array::try_from(map).expect("NEXTHOPS try_from");
    let mut entry: NexthopEntry = arr.get(&idx, 0).expect("NEXTHOPS get");
    entry.seq = 0xdead_beef; // odd (low bit 1)
    arr.set(idx, entry, 0).expect("NEXTHOPS set");
}

// ========== FIB destination cache (v0.2.8, default-off) ==================
//
// The cache stores the FibValue keyed on the full dst and stamped with
// the FIB_CACHE_CFG generation. Everything downstream of the FibValue
// (NEXTHOPS seqlock read, ECMP flow hash) runs identically on hits, so
// the assertions below lean on output-byte equality between cold and
// warm runs. In production the FibProgrammer is the map's sole writer;
// these tests poke FIB_CACHE_CFG directly to simulate enable/bump.
//
// FIB_CACHE_V4/V6 are PerCpuArrays: a slot one TEST_RUN fills belongs
// to the CPU it ran on. A test that fills with one run and expects a
// hit or a stale on a later one runs in `on_one_cpu`; unpinned, a
// migration between runs probes another CPU's slot and misses.

const NEXTHOP_MAC_B: [u8; 6] = [0xde, 0xad, 0xbe, 0xef, 0, 0x0b];

fn cache_pkt(dst_last: u8) -> Vec<u8> {
    Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: [10, 0, 0, dst_last],
        ..Default::default()
    }
    .build()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_off_is_byte_identical_and_counts_nothing() {
    // Default state: FIB_CACHE_CFG untouched (kernel-zeroed = off).
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("10.0.0.0/24", 1);

    let pkt = cache_pkt(42);
    let (v1, out1) = h.run(&pkt);
    let (v2, out2) = h.run(&pkt);
    assert_eq!(v1, xdp_action::XDP_REDIRECT);
    assert_eq!(v2, xdp_action::XDP_REDIRECT);
    assert_eq!(out1, out2, "off = repeat runs byte-identical");
    assert_eq!(h.stat(StatIdx::FibCacheHit), 0);
    assert_eq!(h.stat(StatIdx::FibCacheMiss), 0);
    assert_eq!(h.stat(StatIdx::FibCacheStale), 0);
    assert_eq!(h.stat(StatIdx::FibHit), 2);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_v4_hit_skips_lpm_with_identical_output() {
    on_one_cpu(|| {
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v4("10.0.0.0/8");
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
        h.add_fib_v4_single("10.0.0.0/24", 1);

        let pkt = cache_pkt(42);
        let (v1, out1) = h.run(&pkt); // cold: probe misses, LPM walks, slot refills
        assert_eq!(v1, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheMiss), 1);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 0);

        let (v2, out2) = h.run(&pkt); // warm: probe hits, LPM skipped
        assert_eq!(v2, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 1);
        assert_eq!(h.stat(StatIdx::FibCacheMiss), 1, "no second miss");
        assert_eq!(out1, out2, "cached FibValue must resolve identically");
        // A cache hit is still a FIB hit — route-decision counters keep
        // their semantics.
        assert_eq!(h.stat(StatIdx::FibHit), 2);
    });
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_stale_generation_refills_with_new_route() {
    on_one_cpu(|| {
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v4("10.0.0.0/8");
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
        h.add_nexthop_v4(2, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC_B);
        h.add_fib_v4_single("10.0.0.0/24", 1);

        let pkt = cache_pkt(42);
        let _ = h.run(&pkt); // warm the slot under gen 1 → NH 1

        // Route change: prefix now points at NH 2; the programmer would
        // bump the generation right after the LPM write.
        h.add_fib_v4_single("10.0.0.0/24", 2);
        h.set_fib_cache(1, 2);

        let (v3, out3) = h.run(&pkt);
        assert_eq!(v3, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheStale), 1, "gen mismatch detected");
        assert_eq!(
            &out3[0..6],
            &NEXTHOP_MAC_B,
            "stale entry must NOT be used; fresh LPM resolves NH 2"
        );

        let (v4, out4) = h.run(&pkt);
        assert_eq!(v4, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 1, "refilled under gen 2");
        assert_eq!(&out4[0..6], &NEXTHOP_MAC_B);
    });
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_ecmp_flow_placement_preserved() {
    on_one_cpu(|| {
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v4("10.0.0.0/8");
        let dmac_a: [u8; 6] = [0xaa, 0, 0, 0, 0, 0x01];
        let dmac_b: [u8; 6] = [0xbb, 0, 0, 0, 0, 0x02];
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, dmac_a);
        h.add_nexthop_v4(2, LO_IFINDEX, EGRESS_MAC, dmac_b);
        h.add_ecmp_group(0, 5, &[1, 2]);
        h.add_fib_v4_ecmp("10.0.0.0/24", 0);

        // Each flow (distinct sport) must land on the same leg cold and
        // warm: the cache stores the FibValue (group ref), so the per-flow
        // 5-tuple hash still runs on hits.
        for sport in [1000u16, 1001, 1002, 1003, 1004, 1005, 1006, 1007] {
            let pkt = Ipv4TcpBuilder {
                src_ip: [10, 0, 0, 5],
                dst_ip: [10, 0, 0, 42],
                src_port: sport,
                ..Default::default()
            }
            .build();
            let (v_cold, out_cold) = h.run(&pkt);
            let (v_warm, out_warm) = h.run(&pkt);
            assert_eq!(v_cold, xdp_action::XDP_REDIRECT);
            assert_eq!(v_warm, xdp_action::XDP_REDIRECT);
            assert_eq!(
                &out_cold[0..6],
                &out_warm[0..6],
                "flow sport={sport} must keep its ECMP leg across cache warm-up"
            );
        }
        assert!(
            h.stat(StatIdx::FibCacheHit) >= 8,
            "second run of each flow (same dst) must hit"
        );
        assert_eq!(
            h.stat(StatIdx::EcmpHashV4),
            16,
            "ECMP hash runs on every packet, cached or not"
        );
    });
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_nexthop_churn_needs_no_invalidation() {
    on_one_cpu(|| {
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v4("10.0.0.0/8");
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
        h.add_fib_v4_single("10.0.0.0/24", 1);

        let pkt = cache_pkt(42);
        let _ = h.run(&pkt); // warm

        // Neighbor churn: same nexthop ID, new MAC. No generation bump —
        // the cached FibValue is an index, and the per-packet seqlock read
        // picks up the rewrite.
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC_B);
        let (v, out) = h.run(&pkt);
        assert_eq!(v, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 1, "still a cache hit");
        assert_eq!(
            &out[0..6],
            &NEXTHOP_MAC_B,
            "cache hit must carry the NEW nexthop MAC"
        );
    });
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_v6_hit_and_stale() {
    on_one_cpu(|| {
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v6("2001:db8::/32");
        h.add_nexthop_v6(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
        h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC_B);
        h.add_fib_v6_single("2001:db8::/32", 1);

        let pkt = Ipv6TcpBuilder::default().build();
        let _ = h.run(&pkt);
        assert_eq!(h.stat(StatIdx::FibCacheMiss), 1);
        let (v2, out2) = h.run(&pkt);
        assert_eq!(v2, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 1);
        assert_eq!(&out2[0..6], &NEXTHOP_MAC);

        h.add_fib_v6_single("2001:db8::/32", 2);
        h.set_fib_cache(1, 2);
        let (v3, out3) = h.run(&pkt);
        assert_eq!(v3, xdp_action::XDP_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheStale), 1);
        assert_eq!(&out3[0..6], &NEXTHOP_MAC_B);
    });
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_zeroed_slot_never_false_hits() {
    // Enable with an arbitrary live generation but never warm the
    // slot: a kernel-zeroed entry is {dst:0, gen:0} and gen 0 is
    // reserved, so the first packet must be a MISS, never a hit.
    let mut h = prep_packetframe_fib_harness();
    h.set_fib_cache(1, 7);
    h.add_allow_v4("10.0.0.0/8");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("10.0.0.0/24", 1);

    let (v, _) = h.run(&cache_pkt(42));
    assert_eq!(v, xdp_action::XDP_REDIRECT);
    assert_eq!(h.stat(StatIdx::FibCacheMiss), 1);
    assert_eq!(h.stat(StatIdx::FibCacheHit), 0);
    assert_eq!(h.stat(StatIdx::FibCacheStale), 0);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn fib_cache_hit_on_tc_datapath() {
    on_one_cpu(|| {
        // fib.rs is shared by both datapaths; prove the cache works under
        // the tc classifiers too.
        let mut h = prep_packetframe_fib_harness();
        h.set_fib_cache(1, 1);
        h.add_allow_v4("10.0.0.0/8");
        h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
        h.add_fib_v4_single("10.0.0.0/24", 1);
        h.add_tc_redirect_target(LO_IFINDEX);

        let pkt = cache_pkt(42);
        let (v1, out1) = h.run_tc(&pkt);
        assert_eq!(v1, common::tc_action::TC_ACT_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheMiss), 1);
        let (v2, out2) = h.run_tc(&pkt);
        assert_eq!(v2, common::tc_action::TC_ACT_REDIRECT);
        assert_eq!(h.stat(StatIdx::FibCacheHit), 1);
        assert_eq!(out1, out2);
    });
}

// ========== Destination-MAC check =========================================
//
// Every fixture here first proves the setup FORWARDS a frame addressed to
// the router, so a pass on the other frame can only be the check's doing:
// with the check removed, each foreign, broadcast and unpopulated case
// below redirects instead.

/// A host on the segment, not the router: the destination of a frame
/// the kernel is only bridging.
const FOREIGN_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];

/// PacketFrame FIB harness with a resolved nexthop covering every
/// destination (a `fallback-default`-shaped 0/0 and ::/0), so any
/// allowlisted frame that reaches the FIB is redirected.
fn dst_mac_harness() -> Harness {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("192.0.2.0/24");
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("0.0.0.0/0", 1);
    h.add_fib_v6_single("::/0", 2);
    h
}

fn v4_to(dst_mac: [u8; 6], dst_ip: [u8; 4]) -> Vec<u8> {
    Ipv4TcpBuilder {
        dst_mac,
        src_ip: [192, 0, 2, 1],
        dst_ip,
        ..Default::default()
    }
    .build()
}

fn v6_to(dst_mac: [u8; 6], dst: &str) -> Vec<u8> {
    Ipv6TcpBuilder {
        dst_mac,
        dst_ip: v6_dst(dst),
        next_hdr: 17,
        ..Default::default()
    }
    .build()
}

/// `pkt` is handed to the kernel byte-identical, counted
/// `pass_not_for_us` and `matched`, and never reaches the FIB.
fn assert_passed_not_for_us(h: &Harness, pkt: &[u8], matched: StatIdx, what: &str) {
    let before = h.stat(StatIdx::PassNotForUs);
    let before_matched = h.stat(matched);
    let before_hit = h.stat(StatIdx::FibHit);
    let before_fwd = h.stat(StatIdx::FwdOk);
    let (verdict, out) = h.run(pkt);
    assert_eq!(
        verdict,
        xdp_action::XDP_PASS,
        "{what}: must pass to the kernel"
    );
    assert_eq!(
        h.stat(StatIdx::PassNotForUs),
        before + 1,
        "{what}: pass_not_for_us"
    );
    assert_eq!(
        h.stat(matched),
        before_matched + 1,
        "{what}: still counts as matched"
    );
    assert_eq!(
        h.stat(StatIdx::FibHit),
        before_hit,
        "{what}: must not reach the FIB"
    );
    assert_eq!(
        h.stat(StatIdx::FwdOk),
        before_fwd,
        "{what}: must not forward"
    );
    assert_eq!(out, pkt, "{what}: must be delivered unmodified (TTL, MACs)");
}

fn assert_forwarded(h: &Harness, pkt: &[u8], what: &str) {
    let before = h.stat(StatIdx::PassNotForUs);
    let (verdict, out) = h.run(pkt);
    assert_eq!(
        verdict,
        xdp_action::XDP_REDIRECT,
        "{what}: precondition, must forward"
    );
    assert_eq!(
        &out[0..6],
        &NEXTHOP_MAC,
        "{what}: rewritten toward the nexthop"
    );
    assert_eq!(h.stat(StatIdx::PassNotForUs), before, "{what}: not counted");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_frame_to_a_foreign_mac_is_passed_and_counted() {
    let h = dst_mac_harness();
    // Two hosts on one VLAN, both allowlisted: the bridged frame carries
    // the other host's MAC. The router-addressed twin forwards.
    assert_forwarded(&h, &v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]), "v4 to router");
    assert_passed_not_for_us(
        &h,
        &v4_to(FOREIGN_MAC, [192, 0, 2, 2]),
        StatIdx::MatchedV4,
        "v4 to a host",
    );
    assert_forwarded(&h, &v6_to(BUILDER_DST_MAC, "2001:db8::2"), "v6 to router");
    assert_passed_not_for_us(
        &h,
        &v6_to(FOREIGN_MAC, "2001:db8::2"),
        StatIdx::MatchedV6,
        "v6 to a host",
    );
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_frame_to_the_router_mac_is_still_forwarded() {
    let h = dst_mac_harness();
    let before_fwd = h.stat(StatIdx::FwdOk);
    assert_forwarded(&h, &v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]), "v4");
    assert_forwarded(&h, &v6_to(BUILDER_DST_MAC, "2001:db8::2"), "v6");
    assert_eq!(h.stat(StatIdx::FwdOk), before_fwd + 2);
}

/// Policy: a port with no receive MACs passes everything (the kernel
/// path), rather than skipping the check. Attach fills the map before
/// the first XDP attach, so in production this is the state of a port
/// whose MACs could not be read.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn before_rx_macs_are_populated_every_frame_passes() {
    let mut h = dst_mac_harness();
    let pkt = v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]);
    assert_forwarded(&h, &pkt, "populated");
    h.clear_rx_macs();
    assert_passed_not_for_us(&h, &pkt, StatIdx::MatchedV4, "unpopulated");
}

/// The key is `(ingress ifindex, MAC)`: the router's MAC on another port
/// says nothing about this one.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_receive_mac_is_scoped_to_its_ingress_port() {
    let mut h = dst_mac_harness();
    let pkt = v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]);
    h.clear_rx_macs();
    h.add_rx_mac(TEST_RUN_INGRESS_IFINDEX + 6, BUILDER_DST_MAC);
    assert_passed_not_for_us(&h, &pkt, StatIdx::MatchedV4, "MAC of another port");
    h.add_rx_mac(TEST_RUN_INGRESS_IFINDEX, BUILDER_DST_MAC);
    assert_forwarded(&h, &pkt, "MAC of this port");
}

/// Broadcast and multicast frames from an allowlisted host must never be
/// routed; with a default route in the PacketFrame FIB (`fallback-default`)
/// they were, since the program had no MAC check at all.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn broadcast_and_multicast_frames_are_never_routed() {
    let h = dst_mac_harness();
    assert_forwarded(
        &h,
        &v4_to(BUILDER_DST_MAC, [192, 0, 2, 255]),
        "unicast twin",
    );
    assert_passed_not_for_us(
        &h,
        &v4_to([0xff; 6], [255, 255, 255, 255]),
        StatIdx::MatchedV4,
        "v4 limited broadcast",
    );
    assert_passed_not_for_us(
        &h,
        &v4_to([0xff; 6], [192, 0, 2, 255]),
        StatIdx::MatchedV4,
        "v4 directed broadcast",
    );
    assert_passed_not_for_us(
        &h,
        &v4_to([0x01, 0, 0x5e, 0, 0, 0xfb], [224, 0, 0, 251]),
        StatIdx::MatchedV4,
        "v4 multicast",
    );
    assert_passed_not_for_us(
        &h,
        &v6_to([0x33, 0x33, 0, 0, 0, 0xfb], "ff02::fb"),
        StatIdx::MatchedV6,
        "v6 multicast",
    );
}

/// On a trunk port the check reads the MAC of the tagged frame, on its
/// VLAN.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_tagged_frame_is_checked_on_its_mac() {
    let mut h = dst_mac_harness();
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 100, BUILDER_DST_MAC);
    let to_router = insert_vlan_tag(&v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]), 100);
    let (verdict, _) = h.run(&to_router);
    assert_eq!(
        verdict,
        xdp_action::XDP_REDIRECT,
        "precondition: the tagged frame to the router forwards"
    );
    assert_passed_not_for_us(
        &h,
        &insert_vlan_tag(&v4_to(FOREIGN_MAC, [192, 0, 2, 2]), 100),
        StatIdx::MatchedV4,
        "tagged, to a host",
    );
}

/// The key carries the VLAN: the router's MAC untagged, or on another
/// VLAN, says nothing about a frame tagged with a VID the router has no
/// L3 device for on this port. The kernel drops that frame, so the fast
/// path must not route it (Codex Security finding occ_6e521d76). A
/// priority tag (VID 0) is untagged, as 802.1Q has it.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_frame_on_a_vlan_the_router_does_not_route_passes() {
    let mut h = dst_mac_harness();
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 100, BUILDER_DST_MAC);
    let v4 = v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]);
    let v6 = v6_to(BUILDER_DST_MAC, "2001:db8::2");
    assert_passed_not_for_us(
        &h,
        &insert_vlan_tag(&v4, 200),
        StatIdx::MatchedV4,
        "v4 on an unrouted VLAN",
    );
    assert_passed_not_for_us(
        &h,
        &insert_vlan_tag(&v6, 200),
        StatIdx::MatchedV6,
        "v6 on an unrouted VLAN",
    );
    assert_forwarded(&h, &insert_vlan_tag(&v4, 0), "priority-tagged is untagged");
    assert_forwarded(&h, &insert_vlan_tag(&v4, 100), "v4 on the routed VLAN");
    assert_forwarded(&h, &insert_vlan_tag(&v6, 100), "v6 on the routed VLAN");
    h.clear_rx_macs();
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 100, BUILDER_DST_MAC);
    assert_passed_not_for_us(&h, &v4, StatIdx::MatchedV4, "untagged, routed only on 100");
}

/// An 802.1ad (S-tagged) frame never matches. The kernel hands a tagged
/// frame only to a VLAN device of its own TPID, and the VLAN table
/// userspace reads does not say which a device has, so its entries are
/// 802.1Q's: an S-tag with a routed VID is not one of them.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn an_s_tagged_frame_is_not_matched_on_its_vid() {
    let mut h = dst_mac_harness();
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 100, BUILDER_DST_MAC);
    let c_tagged = insert_vlan_tag(&v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]), 100);
    assert_forwarded(&h, &c_tagged, "precondition: 802.1Q on the routed VLAN");
    let mut s_tagged = c_tagged.clone();
    s_tagged[12..14].copy_from_slice(&[0x88, 0xa8]);
    assert_passed_not_for_us(&h, &s_tagged, StatIdx::MatchedV4, "802.1ad, same VID");
}

/// A bridged frame is not the router's to drop: the check runs ahead of
/// the bogon block, and of dry-run's forward accounting.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn a_foreign_frame_is_neither_bogon_dropped_nor_dry_run_counted() {
    let mut h = dst_mac_harness();
    h.add_block_v4("192.0.2.0/24");
    h.set_cfg_flags(
        FP_CFG_FLAG_IPV4
            | FP_CFG_FLAG_IPV6
            | FP_CFG_FLAG_PACKETFRAME_FIB
            | FP_CFG_FLAG_BLOCK_PRESENT,
    );
    let (verdict, _) = h.run(&v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]));
    assert_eq!(
        verdict,
        xdp_action::XDP_DROP,
        "precondition: a routed bogon drops"
    );
    assert_passed_not_for_us(
        &h,
        &v4_to(FOREIGN_MAC, [192, 0, 2, 2]),
        StatIdx::MatchedV4,
        "bridged bogon",
    );

    h.set_dry_run(true);
    let before_dry = h.stat(StatIdx::FwdDryRun);
    let (verdict, _) = h.run(&v4_to(BUILDER_DST_MAC, [192, 0, 2, 2]));
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(
        h.stat(StatIdx::FwdDryRun),
        before_dry + 1,
        "precondition: dry-run counts a routed frame"
    );
    assert_passed_not_for_us(
        &h,
        &v4_to(FOREIGN_MAC, [192, 0, 2, 2]),
        StatIdx::MatchedV4,
        "bridged, dry-run",
    );
    assert_eq!(
        h.stat(StatIdx::FwdDryRun),
        before_dry + 1,
        "dry-run does not count a bridged frame"
    );
}

// ========== Link-local destinations ==========================================
//
// No route source delivers link-local, so in packetframe-fib mode a
// link-local destination (a VTI's /30, an HA link) matches only a
// covering default, which points out a WAN port. The datapath hands
// these to the kernel before the lookup.

fn link_local_harness() -> Harness {
    let mut h = prep_packetframe_fib_harness();
    h.add_allow_v4("10.0.0.0/8");
    h.add_allow_v6("2001:db8::/32");
    h.add_nexthop_v4(1, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v4_single("0.0.0.0/0", 1);
    h.add_nexthop_v6(2, LO_IFINDEX, EGRESS_MAC, NEXTHOP_MAC);
    h.add_fib_v6_single("::/0", 2);
    h
}

/// From an allowlisted source, so only the destination decides.
fn v4_from_allowed(dst: [u8; 4]) -> Vec<u8> {
    Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 5],
        dst_ip: dst,
        ..Default::default()
    }
    .build()
}

/// The builder's default source, 2001:db8::1, is allowlisted.
fn v6_from_allowed(dst: &str) -> Vec<u8> {
    Ipv6TcpBuilder {
        dst_ip: v6_dst(dst),
        ..Default::default()
    }
    .build()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn link_local_destinations_go_to_the_kernel_not_the_default() {
    let h = link_local_harness();
    let cases = [
        ("169.254.0.0", v4_from_allowed([169, 254, 0, 0])),
        ("169.254.1.1", v4_from_allowed([169, 254, 1, 1])),
        ("169.254.255.255", v4_from_allowed([169, 254, 255, 255])),
        ("fe80::1", v6_from_allowed("fe80::1")),
        ("febf:ffff::1", v6_from_allowed("febf:ffff::1")),
    ];
    for (what, pkt) in cases {
        let before_ll = h.stat(StatIdx::PassLinkLocal);
        let before_hit = h.stat(StatIdx::FibHit);
        let before_fwd = h.stat(StatIdx::FwdOk);

        let (verdict, out) = h.run(&pkt);

        assert_eq!(verdict, xdp_action::XDP_PASS, "{what}: kernel path");
        assert_eq!(out, pkt, "{what}: untouched");
        assert_eq!(h.stat(StatIdx::PassLinkLocal), before_ll + 1, "{what}");
        assert_eq!(h.stat(StatIdx::FibHit), before_hit, "{what}: no lookup");
        assert_eq!(h.stat(StatIdx::FwdOk), before_fwd, "{what}: no forward");
    }
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn addresses_beside_link_local_still_take_the_fib() {
    let h = link_local_harness();
    let cases = [
        ("169.253.255.255", v4_from_allowed([169, 253, 255, 255])),
        ("169.255.0.0", v4_from_allowed([169, 255, 0, 0])),
        ("fe7f::1", v6_from_allowed("fe7f::1")),
        ("fec0::1", v6_from_allowed("fec0::1")),
    ];
    for (what, pkt) in cases {
        let before_ll = h.stat(StatIdx::PassLinkLocal);
        let (verdict, out) = h.run(&pkt);
        assert_eq!(verdict, xdp_action::XDP_REDIRECT, "{what}: via the default");
        assert_eq!(&out[0..6], &NEXTHOP_MAC, "{what}");
        assert_eq!(h.stat(StatIdx::PassLinkLocal), before_ll, "{what}");
    }
}

/// An operator's `block-prefix` is explicit intent and runs first.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn block_prefix_still_drops_link_local() {
    let mut h = link_local_harness();
    h.add_block_v4("169.254.0.0/16");
    h.set_cfg_flags(
        FP_CFG_FLAG_IPV4
            | FP_CFG_FLAG_IPV6
            | FP_CFG_FLAG_PACKETFRAME_FIB
            | FP_CFG_FLAG_BLOCK_PRESENT,
    );
    let before_ll = h.stat(StatIdx::PassLinkLocal);
    let before_drop = h.stat(StatIdx::BogonDropped);
    let (verdict, _) = h.run(&v4_from_allowed([169, 254, 1, 1]));
    assert_eq!(verdict, xdp_action::XDP_DROP);
    assert_eq!(h.stat(StatIdx::BogonDropped), before_drop + 1);
    assert_eq!(h.stat(StatIdx::PassLinkLocal), before_ll);
}

/// Dry-run counts what would have been forwarded; a link-local
/// destination would not have been.
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn dry_run_does_not_count_link_local() {
    let mut h = link_local_harness();
    h.set_dry_run(true);
    let before_dry = h.stat(StatIdx::FwdDryRun);
    let before_ll = h.stat(StatIdx::PassLinkLocal);
    let (verdict, _) = h.run(&v4_from_allowed([169, 254, 1, 1]));
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassLinkLocal), before_ll + 1);
    assert_eq!(h.stat(StatIdx::FwdDryRun), before_dry);
}
