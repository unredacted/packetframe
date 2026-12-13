//! Packet-level fixtures via `bpf_prog_test_run`. Covers the
//! non-FIB §9 Phase 1 cases, parse errors, fragments, low TTL,
//! allowlist misses, complex headers, deferred from PR #3 where aya
//! 0.13.1 didn't wrap `BPF_PROG_TEST_RUN`. The raw-syscall harness in
//! `tests/common/mod.rs` bridges that gap.
//!
//! FIB-return verdict cases (SUCCESS, NO_NEIGH, BLACKHOLE,
//! FRAG_NEEDED, not-in-devmap) need configured routes and a populated
//! `redirect_devmap`; those belong in a netns-backed integration test,
//! a separate slice.
//!
//! Every test is `#[ignore]`, it needs CAP_BPF + BPF build. CI runs
//! the full set under sudo via `cargo test --tests -- --ignored`.

#![cfg(target_os = "linux")]

mod common;

use common::{
    insert_vlan_tag, xdp_action, Harness, Ipv4TcpBuilder, Ipv6TcpBuilder, StatIdx, BUILDER_DST_MAC,
    TEST_RUN_INGRESS_IFINDEX,
};

fn rx_total_delta(before: u64, h: &Harness) -> u64 {
    h.stat(StatIdx::RxTotal) - before
}

// ========== Non-IP ========================================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn arp_passes_with_pass_not_ip() {
    let h = Harness::new();

    // ARP (ethertype 0x0806), plausibly-shaped but not IP.
    let mut pkt = vec![0u8; 64];
    pkt[0..6].copy_from_slice(&[0xff; 6]); // dst = broadcast
    pkt[6..12].copy_from_slice(&[0xaa, 0, 0, 0, 0, 1]); // src
    pkt[12..14].copy_from_slice(&[0x08, 0x06]); // ARP

    let before = h.stat(StatIdx::PassNotIp);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassNotIp), before + 1);
}

// ========== IPv4: parse / malformed =======================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_with_options_passes_with_complex_header() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8"); // would otherwise match

    let pkt = Ipv4TcpBuilder {
        ihl: 6, // one 32-bit word of options (4 NOPs)
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassComplexHeader);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassComplexHeader), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_mf_fragment_passes_with_pass_fragment() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let pkt = Ipv4TcpBuilder {
        // MF bit set (bit 13 of the flags+offset u16 in network order).
        frag_flags: 0x2000,
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassFragment);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassFragment), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_non_zero_offset_passes_with_pass_fragment() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let pkt = Ipv4TcpBuilder {
        frag_flags: 0x0001, // offset=1 (fragment of a larger packet)
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassFragment);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassFragment), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_ttl_1_passes_with_pass_low_ttl() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let pkt = Ipv4TcpBuilder {
        ttl: 1,
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassLowTtl);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassLowTtl), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_ttl_0_passes_with_pass_low_ttl() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let pkt = Ipv4TcpBuilder {
        ttl: 0,
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassLowTtl);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassLowTtl), before + 1);
}

// ========== IPv4: allowlist miss ==========================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_neither_in_allowlist_passes_silently() {
    let mut h = Harness::new();
    h.add_allow_v4("192.168.1.0/24"); // doesn't match src/dst below

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 0, 0, 1],
        dst_ip: [10, 0, 0, 2],
        ..Default::default()
    }
    .build();

    let before_matched = h.stat(StatIdx::MatchedV4);
    let before_rx = h.stat(StatIdx::RxTotal);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    // No matched counter bumped.
    assert_eq!(h.stat(StatIdx::MatchedV4), before_matched);
    // But rx_total did bump, every packet is counted at the hook.
    assert_eq!(rx_total_delta(before_rx, &h), 1);
}

// ========== IPv6: parse / malformed =======================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv6_fragment_extension_passes_with_complex_header() {
    let mut h = Harness::new();
    h.add_allow_v6("2001:db8::/32");

    // IPv6 Fragment header next_hdr = 44. Our impl XDP_PASSes on any
    // non-{TCP, UDP, ICMPv6} next_hdr and bumps pass_complex_header
    // per our interpretation of the SPEC §4.4 step 4 ambiguity (see
    // audit in PR #3).
    let pkt = Ipv6TcpBuilder {
        next_hdr: 44,
        payload: vec![0; 8], // minimum fragment header bytes
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassComplexHeader);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassComplexHeader), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv6_hop_by_hop_extension_passes_with_complex_header() {
    let mut h = Harness::new();
    h.add_allow_v6("2001:db8::/32");

    // Hop-by-Hop extension header = 0.
    let pkt = Ipv6TcpBuilder {
        next_hdr: 0,
        payload: vec![0; 8],
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassComplexHeader);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassComplexHeader), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv6_hop_limit_1_passes_with_pass_low_ttl() {
    let mut h = Harness::new();
    h.add_allow_v6("2001:db8::/32");

    let pkt = Ipv6TcpBuilder {
        hop_limit: 1,
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::PassLowTtl);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassLowTtl), before + 1);
}

// ========== Allowlist match + dry-run =====================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_src_match_dry_run_passes_with_matched_and_fwd_dry_run() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");
    h.set_dry_run(true);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 1, 2, 3],  // matches /8
        dst_ip: [192, 0, 2, 1], // does not match
        ..Default::default()
    }
    .build();

    let before_matched = h.stat(StatIdx::MatchedV4);
    let before_src_only = h.stat(StatIdx::MatchedSrcOnly);
    let before_dry = h.stat(StatIdx::FwdDryRun);
    let (verdict, _) = h.run(&pkt);
    // Dry-run short-circuits to XDP_PASS before FIB.
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV4), before_matched + 1);
    assert_eq!(h.stat(StatIdx::MatchedSrcOnly), before_src_only + 1);
    assert_eq!(h.stat(StatIdx::FwdDryRun), before_dry + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_dst_match_dry_run_passes_with_matched_dst_only() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");
    h.set_dry_run(true);

    let pkt = Ipv4TcpBuilder {
        src_ip: [192, 0, 2, 1],
        dst_ip: [10, 4, 5, 6],
        ..Default::default()
    }
    .build();

    let before_matched = h.stat(StatIdx::MatchedV4);
    let before_dst = h.stat(StatIdx::MatchedDstOnly);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV4), before_matched + 1);
    assert_eq!(h.stat(StatIdx::MatchedDstOnly), before_dst + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_both_match_dry_run_bumps_matched_both() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");
    h.set_dry_run(true);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 1, 1, 1],
        dst_ip: [10, 2, 2, 2],
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::MatchedBoth);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedBoth), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv6_src_match_dry_run_bumps_matched_src_only() {
    let mut h = Harness::new();
    h.add_allow_v6("2001:db8::/32");
    h.set_dry_run(true);

    let pkt = Ipv6TcpBuilder {
        src_ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        dst_ip: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ..Default::default()
    }
    .build();

    let before_v6 = h.stat(StatIdx::MatchedV6);
    let before_src_only = h.stat(StatIdx::MatchedSrcOnly);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV6), before_v6 + 1);
    assert_eq!(h.stat(StatIdx::MatchedSrcOnly), before_src_only + 1);
}

// ========== Rx counter always bumped ======================================

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn every_packet_bumps_rx_total() {
    let mut h = Harness::new();

    // Non-IP.
    let mut arp = vec![0u8; 64];
    arp[0..6].copy_from_slice(&[0xff; 6]);
    arp[12..14].copy_from_slice(&[0x08, 0x06]);
    let before = h.stat(StatIdx::RxTotal);
    h.run(&arp);
    assert_eq!(h.stat(StatIdx::RxTotal), before + 1);

    // IPv4 no match.
    let p = Ipv4TcpBuilder::default().build();
    h.run(&p);
    assert_eq!(h.stat(StatIdx::RxTotal), before + 2);

    // IPv4 match (dry-run off, would try FIB, but that likely NO_NEIGH
    // in our no-netns test env; we only check rx_total).
    h.add_allow_v4("10.0.0.0/8");
    h.run(&p);
    assert_eq!(h.stat(StatIdx::RxTotal), before + 3);
}

// ========== VLAN ingress parse (SPEC §4.4 step 2, §4.7) ==================
//
// `bpf_prog_test_run` can't exercise the §4.7 egress push/pop/rewrite
// directly because that path sits behind a `bpf_fib_lookup` SUCCESS
// which needs real routes configured, that's netns-integration-test
// territory, deferred. What the tests below *do* cover:
//
// - Tagged packets are recognized as 802.1Q and the inner ethertype
//   decides IPv4 vs IPv6 handling.
// - The ingress VID is threaded through all the way to the dispatch
//   layer (asserted indirectly via the matched counters + dry-run
//   short-circuit, which fires AFTER the tagged ingress parse).
// - Tagged packets with malformed / unsupported inner fall through to
//   the same pass_not_ip / pass_complex_header buckets as untagged.

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn vlan_tagged_ipv4_src_match_dry_run_bumps_matched_v4() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");
    h.set_dry_run(true);

    let base = Ipv4TcpBuilder {
        src_ip: [10, 1, 2, 3],
        dst_ip: [192, 0, 2, 1],
        ..Default::default()
    }
    .build();
    let tagged = insert_vlan_tag(&base, 1337);
    // Attach programs the router's MAC on each VLAN it routes.
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 1337, BUILDER_DST_MAC);

    let before_matched = h.stat(StatIdx::MatchedV4);
    let before_src = h.stat(StatIdx::MatchedSrcOnly);
    let before_dry = h.stat(StatIdx::FwdDryRun);
    let (verdict, _) = h.run(&tagged);
    // If ingress VLAN parse failed, we'd see pass_not_ip or err_parse
    // instead; matched_v4 wouldn't bump.
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV4), before_matched + 1);
    assert_eq!(h.stat(StatIdx::MatchedSrcOnly), before_src + 1);
    assert_eq!(h.stat(StatIdx::FwdDryRun), before_dry + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn vlan_tagged_ipv6_dst_match_dry_run_bumps_matched_v6() {
    let mut h = Harness::new();
    h.add_allow_v6("2001:db8::/32");
    h.set_dry_run(true);

    let base = Ipv6TcpBuilder {
        src_ip: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        dst_ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ..Default::default()
    }
    .build();
    let tagged = insert_vlan_tag(&base, 66);
    // Attach programs the router's MAC on each VLAN it routes.
    h.add_rx_mac_on(TEST_RUN_INGRESS_IFINDEX, 66, BUILDER_DST_MAC);

    let before_v6 = h.stat(StatIdx::MatchedV6);
    let before_dst = h.stat(StatIdx::MatchedDstOnly);
    let (verdict, _) = h.run(&tagged);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV6), before_v6 + 1);
    assert_eq!(h.stat(StatIdx::MatchedDstOnly), before_dst + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn vlan_tagged_ipv4_with_options_routes_to_complex_header() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let base = Ipv4TcpBuilder {
        ihl: 6, // IPv4 options, routed to pass_complex_header
        ..Default::default()
    }
    .build();
    let tagged = insert_vlan_tag(&base, 1);

    let before = h.stat(StatIdx::PassComplexHeader);
    let (verdict, _) = h.run(&tagged);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassComplexHeader), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn vlan_tagged_ipv4_fragment_routes_to_pass_fragment() {
    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");

    let base = Ipv4TcpBuilder {
        frag_flags: 0x2000, // MF set
        ..Default::default()
    }
    .build();
    let tagged = insert_vlan_tag(&base, 99);

    let before = h.stat(StatIdx::PassFragment);
    let (verdict, _) = h.run(&tagged);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassFragment), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn vlan_tagged_non_ip_inner_passes_with_pass_not_ip() {
    let h = Harness::new();

    // Tagged ARP, inner ethertype after VLAN tag is 0x0806 (not v4/v6).
    let mut base = vec![0u8; 64];
    base[0..6].copy_from_slice(&[0xff; 6]);
    base[6..12].copy_from_slice(&[0xaa, 0, 0, 0, 0, 1]);
    base[12..14].copy_from_slice(&[0x08, 0x06]); // ARP
    let tagged = insert_vlan_tag(&base, 42);

    let before = h.stat(StatIdx::PassNotIp);
    let (verdict, _) = h.run(&tagged);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::PassNotIp), before + 1);
}

// ========== Jumbo frames (SPEC §11.5) =====================================
//
// Reference EFG has 9182-byte MTU on VLAN trunks. Test with a 4K-class
// TCP payload, XDP_PACKET_HEADROOM (256) + 4K body + slab tailroom
// fits comfortably under the kernel's ~4096-byte `max_data_sz` cap for
// test_run without LIVE_FRAMES. A true 9K frame needs LIVE_FRAMES mode
// (5.18+) which is netns-integration-test territory. This fixture
// proves the parse/allowlist/dry-run path doesn't choke on jumbo-ish
// sizes.

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test ... -- --ignored`"]
fn ipv4_jumbo_payload_src_match_dry_run() {
    // Kernel <5.18 caps BPF_PROG_TEST_RUN data at a page (~4 KiB);
    // subtract headroom + headers and 3.6K exceeds it → EMSGSIZE. 5.18
    // lifted the cap (via BPF_F_TEST_XDP_LIVE_FRAMES plumbing). Skip
    // on older kernels so the QEMU 5.15 matrix can still run the rest
    // of the suite. True 9K jumbo is netns-integration-test territory
    // (SPEC §11.5) regardless.
    if kernel_lt(5, 18) {
        eprintln!("Skipping: jumbo fixture needs kernel ≥5.18 for BPF_PROG_TEST_RUN buffer cap");
        return;
    }

    let mut h = Harness::new();
    h.add_allow_v4("10.0.0.0/8");
    h.set_dry_run(true);

    let pkt = Ipv4TcpBuilder {
        src_ip: [10, 9, 9, 9],
        payload: vec![0xaa; 3600], // 3.6K body under the test_run cap
        ..Default::default()
    }
    .build();

    let before = h.stat(StatIdx::MatchedV4);
    let (verdict, _) = h.run(&pkt);
    assert_eq!(verdict, xdp_action::XDP_PASS);
    assert_eq!(h.stat(StatIdx::MatchedV4), before + 1);
}

/// Reads `/proc/sys/kernel/osrelease` and returns true when the running
/// kernel is older than `target_major.target_minor`. Used to skip
/// fixtures that exercise kernel features added after our EFG-parity
/// baseline (5.15).
fn kernel_lt(target_major: u32, target_minor: u32) -> bool {
    let osrelease = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let prefix = osrelease.split('-').next().unwrap_or("");
    let mut parts = prefix.split('.');
    let maj: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let min: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (maj, min) < (target_major, target_minor)
}

/// The XDP and tc hooks share the allowlist and add to the same counters.
fn check_match(h: &Harness, packet: &[u8], family: StatIdx, src: bool, dst: bool) {
    let counters = [
        family,
        StatIdx::MatchedSrcOnly,
        StatIdx::MatchedDstOnly,
        StatIdx::MatchedBoth,
        StatIdx::FwdDryRun,
    ];
    let expected = [src || dst, src && !dst, dst && !src, src && dst, src || dst];
    let before = counters.map(|c| h.stat(c));
    assert_eq!(h.run(packet).0, xdp_action::XDP_PASS);
    assert_eq!(h.run_tc(packet).0, common::tc_action::TC_ACT_OK);
    for ((counter, hit), old) in counters.into_iter().zip(expected).zip(before) {
        assert_eq!(h.stat(counter) - old, 2 * u64::from(hit), "{counter:?}");
    }
}

#[test]
#[ignore = "needs CAP_BPF + BPF build"]
fn allowlist_reload_selects_per_family_and_preserves_both_hook_counters() {
    let mut h = Harness::new();
    h.set_dry_run(true);
    let v4 = Ipv4TcpBuilder {
        src_ip: [192, 0, 2, 129],
        dst_ip: [192, 0, 2, 127],
        ..Default::default()
    }
    .build();
    let v6 = Ipv6TcpBuilder {
        src_ip: "2001:db8::7fff:0:0:1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
        dst_ip: "2001:db8::8000:0:0:1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
        ..Default::default()
    }
    .build();
    let check = |h: &Harness, v4_hits: (bool, bool), v6_hits: (bool, bool)| {
        check_match(h, &v4, StatIdx::MatchedV4, v4_hits.0, v4_hits.1);
        check_match(h, &v6, StatIdx::MatchedV6, v6_hits.0, v6_hits.1);
    };

    assert_eq!(h.reload_allowlists(&[]), [1, 1]);
    check(&h, (false, false), (false, false));
    // Duplicate networks with different host bits occupy one trie key.
    let single = [
        "192.0.2.159/25",
        "192.0.2.128/25",
        "2001:db8::ffff:0:0:7/65",
    ];
    let modes = h.reload_allowlists(&single);
    assert!(modes.iter().all(|&m| m >= 3));
    check(&h, (true, false), (false, true));
    // The same inputs via the general path must agree.
    h.set_allow_modes([0, 0]);
    check(&h, (true, false), (false, true));

    let mixed = h.reload_allowlists(&[
        "192.0.2.127/32",
        "2001:db8::/65",
        "2001:db8::8000:0:0:1/128",
    ]);
    assert!(mixed[0] >= 3);
    assert_eq!(mixed[1], 0);
    check(&h, (false, true), (true, true));
    let mixed = h.reload_allowlists(&[
        "192.0.2.129/32",
        "192.0.2.127/32",
        "2001:db8::7fff:0:0:1/128",
    ]);
    assert_eq!(mixed[0], 0);
    assert!(mixed[1] >= 3);
    check(&h, (true, true), (true, false));

    assert_eq!(h.reload_allowlists(&["0.0.0.0/0", "::/0"]), [2, 2]);
    check(&h, (true, true), (true, true));
    assert_eq!(h.reload_allowlists(&single), modes);
    check(&h, (true, false), (false, true));
    assert_eq!(h.reload_allowlists(&[]), [1, 1]);
    check(&h, (false, false), (false, false));
    // Simulate an in-flight selector from before the last reloads.
    h.set_allow_modes(modes);
    check(&h, (true, false), (false, true));
}

#[test]
#[ignore = "needs CAP_BPF + BPF build"]
fn full_prefix_pool_uses_the_trie_without_overwriting_old_slots() {
    use aya::maps::Array;
    let mut h = Harness::new();
    h.set_dry_run(true);
    // Fill the pool directly to keep the guest's syscall count bounded.
    let mut slots = Array::<_, [u32; 8]>::try_from(h.bpf.map_mut("ALLOW_PREFIX").unwrap()).unwrap();
    for i in 3..=255 {
        slots.set(i, [i; 8], 0).unwrap();
    }
    assert_eq!(h.reload_allowlists(&["192.0.2.1/32"]), [0, 1]);
    let packet = Ipv4TcpBuilder {
        src_ip: [192, 0, 2, 1],
        ..Default::default()
    }
    .build();
    check_match(&h, &packet, StatIdx::MatchedV4, true, false);
}
