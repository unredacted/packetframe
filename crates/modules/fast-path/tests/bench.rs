//! ns/packet microbenchmarks for the fast_path → finalize chain via
//! `BPF_PROG_TEST_RUN`'s `repeat` + `duration` fields.
//!
//! These measure the BPF program in isolation. They deliberately do
//! NOT capture the kernel-side generic-XDP overhead that dominates
//! per-packet CPU on skb-mode deployments (`pskb_expand_head` for the
//! 256-byte headroom guarantee, skb linearization, the un-bulked
//! `generic_xdp_tx` transmit) — use `perf top` on the router for that.
//! What they DO give is a stable before/after number for hot-path
//! program changes, on any Linux host.
//!
//! Run locally (Linux, CAP_BPF):
//! ```sh
//! sudo -E cargo test --test bench -- --ignored --nocapture
//! ```
//!
//! Run on the reference EFG (or any aarch64 router): download the
//! `hwtest-aarch64-unknown-linux-gnu` artifact from the
//! `hardware-artifacts` workflow — it cross-builds this test binary with
//! the real BPF ELF embedded and stages it alongside an installable .deb
//! and a driver script — then on the router:
//! ```sh
//! sudo ./packetframe-hwtest-aarch64-unknown-linux-gnu/run-tests.sh bench
//! ```
//! `docs/runbooks/generic-mode-performance.md` has the download
//! commands. Cross-building by hand needs the BPF toolchain (nightly +
//! bpf-linker) in the same place as the cross target, which is why the
//! workflow splits the two: a macOS dev box can't build the ELF at all
//! and would silently embed a stub, making every bench here early-return.
//!
//! Confirm `net.core.bpf_jit_enable=1` on the target first (see
//! `packetframe feasibility`), otherwise the numbers measure the BPF
//! interpreter, not what production runs.
//!
//! Regression gating (off by default, not for shared CI runners):
//! `PACKETFRAME_BENCH_BASELINE_NS=<ns>` makes the established-flow
//! forward bench fail if its median exceeds the baseline.
//!
//! Other knobs: `PACKETFRAME_BENCH_QUICK=1` caps repeat/call counts,
//! `PACKETFRAME_BENCH_SKIP=1` skips the benches entirely (set by the
//! qemu-verifier CI job; see `bench_skip` below).
//!
//! **TTL budget:** `BPF_PROG_TEST_RUN` reuses one packet buffer across
//! all `repeat` iterations inside a syscall, and the forward path
//! decrements TTL per pass. Forward benches therefore use `ttl: 255`
//! and `repeat` well below 253, looping the syscall many times and
//! taking the median of the kernel-reported per-iteration averages.
//! A `FwdOk` delta assertion guards against ever silently measuring
//! the `PassLowTtl` path instead. The same reuse carries the rewritten
//! destination MAC into the next pass, so the forward harness also
//! programs the nexthop's MAC as a receive MAC; without it every pass
//! after the first would measure `PassNotForUs`.

#![cfg(target_os = "linux")]

mod common;

use common::{xdp_action, Harness, Ipv4TcpBuilder, StatIdx};

/// Loopback ifindex; always 1 on Linux. The redirect never executes
/// under TEST_RUN (the verdict is returned, not acted on), but the
/// devmap pre-check needs a real entry.
const LO_IFINDEX: u32 = 1;

/// Hard skip knob for CI under emulation. Two rounds of quick-mode
/// capping (per-syscall repeat in #82, then the ~400-execution total
/// budget below) still left `bench_packetframe_fib_*` tripping the 22 s
/// soft-lockup watchdog on slow TCG runners (PR #206 on 2026-08-25,
/// PR #207 on 2026-08-26): `bpf_test_run` is uninterruptible, and
/// TCG's per-execution cost varies enough across hosted runners that
/// no fixed budget is both meaningful and safe. Benchmark numbers
/// under emulation were never meaningful anyway, so qemu-verifier.yml
/// sets this and skips the benches outright. ci.yml's native
/// `privileged` job runs them in quick mode for their sanity asserts;
/// the numbers come from the hardware-artifacts bundle run on routers
/// (`run-tests.sh bench`).
fn bench_skip() -> bool {
    if std::env::var_os("PACKETFRAME_BENCH_SKIP").is_some() {
        eprintln!("PACKETFRAME_BENCH_SKIP set; skipping bench.");
        true
    } else {
        false
    }
}

/// Quick mode for constrained-but-native environments. The statistics
/// only matter on real hardware; under qemu TCG the full 1M-execution forward loops
/// (a) take double-digit minutes and (b) trip the kernel's 22-second
/// soft-lockup watchdog inside `bpf_test_run`, whose per-fire ~35-line
/// splat to the emulated serial console compounds the slowdown until
/// the job times out (observed on the v0.2.8 fib-cache PR: 5.15 qemu
/// job dead at 20 min with bench still running). CI's question is
/// "does the bench run and do its sanity asserts hold", which a
/// fraction of the iterations answers identically.
///
/// Quick mode must bound BOTH knobs, and bound them HARD. Two rounds
/// of evidence shaped these numbers:
///
/// 1. The watchdog's unit of concern is one uninterruptible
///    `bpf_test_run` syscall, so dividing the call count alone is not
///    enough: a 10_000-repeat syscall runs ~20 s of kernel time on a
///    slow TCG runner, straddling the 22 s line (PR #81: 6.6 green in
///    11 min, 5.15 watchdog-cascaded into the 20-min timeout on
///    identical code).
/// 2. Capping repeat at 1_000 was still not enough. PR #86's 5.15 job
///    soft-locked in a FORWARD bench, whose repeat is only 200 — the
///    cap never applied. What killed it was total volume: 200 calls ×
///    200 repeats = 40k executions, and TCG is slow enough that the
///    aggregate stalled a CPU past the watchdog anyway.
///
/// So quick mode now targets a few hundred executions per bench, not a
/// few tens of thousands. CI's question is "does the bench run and do
/// its sanity asserts hold" — the `FwdOk`/`RxTotal` delta assertions
/// and the TTL-budget guard are exactly as strong at 400 executions as
/// at 1M, and the ns/pkt figures were never meaningful under emulation
/// anyway (hardware runs full mode via the hwtest bundle).
const QUICK_MAX_REPEAT: u32 = 50;
const QUICK_MAX_CALLS: usize = 8;

fn bench_params(repeat: u32, calls: usize) -> (u32, usize) {
    if std::env::var_os("PACKETFRAME_BENCH_QUICK").is_some() {
        (repeat.min(QUICK_MAX_REPEAT), calls.min(QUICK_MAX_CALLS))
    } else {
        (repeat, calls)
    }
}

/// Iterations per syscall on paths that mutate TTL (must stay < 253
/// with ttl=255; see module docs).
const FWD_REPEAT: u32 = 200;
/// Syscalls per forward bench: 200 × 5000 = 1M program executions.
const FWD_CALLS: usize = 5000;

/// The miss path never mutates the packet, so one syscall can run a
/// large batch.
const MISS_REPEAT: u32 = 10_000;
const MISS_CALLS: usize = 200;

const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_ACK: u8 = 0x10;

/// Run `calls` syscalls of `repeat` iterations each and return the
/// median of the kernel-reported mean-ns-per-iteration samples.
/// Panics if any iteration's verdict differs from `expect_verdict`.
fn median_ns(h: &Harness, pkt: &[u8], repeat: u32, calls: usize, expect_verdict: u32) -> u32 {
    let mut samples = Vec::with_capacity(calls);
    for _ in 0..calls {
        let (verdict, ns) = h.run_timed(pkt, repeat);
        assert_eq!(verdict, expect_verdict, "unexpected verdict mid-bench");
        samples.push(ns);
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

/// Production-profile harness: packetframe-fib, one allowlisted /8, one
/// resolved single nexthop, egress in the devmap. Mirrors the
/// reference deployment (single-NH packetframe-fib, no ECMP / clamp /
/// block / VLAN).
fn packetframe_fib_harness() -> Harness {
    let mut h = Harness::new();
    h.reload_allowlists(&["10.0.0.0/8"]);
    h.set_packetframe_fib(true, false);
    h.add_nexthop_v4(
        0,
        LO_IFINDEX,
        [0x02, 0, 0, 0, 0, 0xee],
        [0x02, 0, 0, 0, 0, 0xff],
    );
    h.add_fib_v4_single("10.0.0.0/8", 0);
    h.add_devmap_ifindex(LO_IFINDEX);
    // In-syscall passes 2..N see the frame pass 1 rewrote.
    h.add_rx_mac(LO_IFINDEX, [0x02, 0, 0, 0, 0, 0xff]);
    h
}

fn fwd_packet(tcp_flags: u8) -> Vec<u8> {
    Ipv4TcpBuilder {
        ttl: 255, // TTL budget for FWD_REPEAT in-syscall decrements
        tcp_flags,
        ..Default::default()
    }
    .build()
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test --test bench -- --ignored --nocapture`"]
fn bench_packetframe_fib_forward_established() {
    if bench_skip() {
        return;
    }
    let h = packetframe_fib_harness();
    let pkt = fwd_packet(TCP_FLAG_ACK);

    let fwd_before = h.stat(StatIdx::FwdOk);
    let low_ttl_before = h.stat(StatIdx::PassLowTtl);

    let (repeat, calls) = bench_params(FWD_REPEAT, FWD_CALLS);
    let ns = median_ns(&h, &pkt, repeat, calls, xdp_action::XDP_REDIRECT);

    // Every iteration must have forwarded; a TTL-budget bug would
    // divert iterations to PassLowTtl and quietly bench the wrong path.
    let executed = (repeat as u64) * (calls as u64);
    assert_eq!(h.stat(StatIdx::FwdOk) - fwd_before, executed);
    assert_eq!(h.stat(StatIdx::PassLowTtl), low_ttl_before);

    eprintln!(
        "bench_packetframe_fib_forward_established: {ns} ns/pkt (median of {calls} x {repeat})"
    );

    if let Ok(baseline) = std::env::var("PACKETFRAME_BENCH_BASELINE_NS") {
        let baseline: u32 = baseline
            .parse()
            .expect("PACKETFRAME_BENCH_BASELINE_NS must be an integer ns value");
        assert!(
            ns <= baseline,
            "regression: {ns} ns/pkt exceeds baseline {baseline} ns/pkt"
        );
    }
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test --test bench -- --ignored --nocapture`"]
fn bench_packetframe_fib_forward_syn() {
    if bench_skip() {
        return;
    }
    let h = packetframe_fib_harness();
    let pkt = fwd_packet(TCP_FLAG_SYN);

    let fwd_before = h.stat(StatIdx::FwdOk);
    let (repeat, calls) = bench_params(FWD_REPEAT, FWD_CALLS);
    let ns = median_ns(&h, &pkt, repeat, calls, xdp_action::XDP_REDIRECT);
    let executed = (repeat as u64) * (calls as u64);
    assert_eq!(h.stat(StatIdx::FwdOk) - fwd_before, executed);

    eprintln!("bench_packetframe_fib_forward_syn: {ns} ns/pkt (median of {calls} x {repeat})");
}

#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test --test bench -- --ignored --nocapture`"]
fn bench_allowlist_miss() {
    if bench_skip() {
        return;
    }
    // Empty allowlist: the packet passes without mutation, so a single
    // syscall can carry a large repeat.
    let mut h = Harness::new();
    h.reload_allowlists(&[]);
    let pkt = Ipv4TcpBuilder::default().build();

    let rx_before = h.stat(StatIdx::RxTotal);
    let (repeat, calls) = bench_params(MISS_REPEAT, MISS_CALLS);
    let ns = median_ns(&h, &pkt, repeat, calls, xdp_action::XDP_PASS);
    let executed = (repeat as u64) * (calls as u64);
    assert_eq!(h.stat(StatIdx::RxTotal) - rx_before, executed);

    eprintln!("bench_allowlist_miss: {ns} ns/pkt (median of {calls} x {repeat})");
}

/// The flow-export sampler's cost on the forward path: what a sample
/// costs, and what that comes to at 1:1000, the rate the 5% worker budget
/// is qualified at. Measured at 1:10 against sampling off, because at
/// 1:1000 the samples add a fraction of a percent, which run-to-run noise
/// on the EFG (±4%) swamps, while at 1:10 they add tens of percent. The
/// projection takes a sample to cost the same at either rate. Two
/// harnesses, one per setting, whose runs interleave so host drift lands
/// on both; a trimmed mean of the per-call figures, since each is a whole
/// number of ns and a median would round the difference away.
///
/// Prints both; `PACKETFRAME_BENCH_SAMPLING_GATE=1` fails a projection
/// above 2% (opt-in, like the baseline gate: not for shared runners).
#[test]
#[ignore = "needs CAP_BPF + BPF build; run via `sudo -E cargo test --test bench -- --ignored --nocapture`"]
fn bench_sampling_overhead() {
    /// The measured rate.
    const DENSE: u32 = 10;
    /// The rate the projection is for.
    const QUALIFIED: f64 = 1000.0;
    if bench_skip() {
        return;
    }
    // One CPU: the countdown is per-CPU, and so is the measurement.
    common::on_one_cpu(|| {
        let off = packetframe_fib_harness();
        let mut on = packetframe_fib_harness();
        let mut tap = on.sample_tap();
        on.set_sample_cfg(DENSE, 128, 1);
        let pkt = fwd_packet(TCP_FLAG_ACK);

        let (repeat, calls) = bench_params(FWD_REPEAT, FWD_CALLS);
        let (mut a, mut b) = (Vec::with_capacity(calls), Vec::with_capacity(calls));
        let mut samples = 0;
        for i in 0..calls {
            let (va, ns_a) = off.run_timed(&pkt, repeat);
            let (vb, ns_b) = on.run_timed(&pkt, repeat);
            assert_eq!(
                (va, vb),
                (xdp_action::XDP_REDIRECT, xdp_action::XDP_REDIRECT)
            );
            a.push(ns_a);
            b.push(ns_b);
            // Keep the ring from filling (50 calls are about 1,000
            // samples): a refused reservation is cheaper than a delivered
            // one and would flatter the figure.
            if i % 50 == 49 {
                samples += tap.events().len();
            }
        }
        samples += tap.events().len();
        let executed = (repeat as u64) * (calls as u64);
        assert_eq!(on.stat(StatIdx::FwdOk), executed);
        assert_eq!(on.stat(StatIdx::SampleEmitFailed), 0);
        assert_eq!(on.stat(StatIdx::SampleSelected), samples as u64);
        assert!(samples > 0, "no samples at 1:{DENSE}");

        let (off_ns, on_ns) = (trimmed_mean(a), trimmed_mean(b));
        // What the samples added, over the samples that added it.
        let per_sample = (on_ns - off_ns) * executed as f64 / samples as f64;
        let projected = per_sample / QUALIFIED / off_ns * 100.0;
        eprintln!(
            "bench_sampling_overhead: off {off_ns:.2} ns/pkt, 1:{DENSE} {on_ns:.2} ns/pkt, \
             {per_sample:.0} ns a sample, so 1:1000 costs {projected:+.2}% (projected); \
             {samples} samples of {executed}"
        );
        if std::env::var_os("PACKETFRAME_BENCH_SAMPLING_GATE").is_some() {
            assert!(
                projected <= 2.0,
                "sampling at 1:1000 costs {projected:.2}% (projected)"
            );
        }
    });
}

/// Mean of the middle 80%.
fn trimmed_mean(mut v: Vec<u32>) -> f64 {
    v.sort_unstable();
    let cut = v.len() / 10;
    let mid = &v[cut..v.len() - cut];
    mid.iter().map(|&x| f64::from(x)).sum::<f64>() / mid.len() as f64
}

/// Compare the selector with the same program forced through its trie.
/// Alternate the order of paired batches to spread warm-cache bias. The
/// reported rate is for BPF execution only, before actual delivery.
fn paired_allowlist(
    h: &mut Harness,
    label: &str,
    prefixes: &[&str],
    packets: &[Vec<u8>],
    forward: bool,
    repeats: u32,
) {
    let modes = h.reload_allowlists(prefixes);
    assert!(!modes.contains(&0));
    let (repeat, calls) = bench_params(repeats, FWD_CALLS);
    let mut samples = [Vec::with_capacity(calls), Vec::with_capacity(calls)];
    let verdict = if forward {
        xdp_action::XDP_REDIRECT
    } else {
        xdp_action::XDP_PASS
    };
    let rx = h.stat(StatIdx::RxTotal);
    let fwd = h.stat(StatIdx::FwdOk);
    let matched = h.stat(StatIdx::MatchedDstOnly);
    let batch = calls.min(100);
    for (round, start) in (0..calls).step_by(batch).enumerate() {
        for side in [round % 2, 1 - round % 2] {
            h.set_allow_modes(if side == 0 { [0, 0] } else { modes });
            for i in start..(start + batch).min(calls) {
                let (actual, ns) = h.run_timed(&packets[i % packets.len()], repeat);
                assert_eq!(actual, verdict, "{label} sample {i}");
                samples[side].push(ns);
            }
        }
    }
    let n = 2 * u64::from(repeat) * calls as u64;
    assert_eq!(h.stat(StatIdx::RxTotal) - rx, n);
    assert_eq!(h.stat(StatIdx::FwdOk) - fwd, if forward { n } else { 0 });
    assert_eq!(
        h.stat(StatIdx::MatchedDstOnly) - matched,
        if forward { n } else { 0 }
    );
    for (name, data) in ["trie", "selector"].into_iter().zip(samples) {
        let ns = trimmed_mean(data);
        eprintln!(
            "allowlist {label} {name}: {ns:.2} ns/pkt, {:.2} program Mpps ({calls} × {repeat})",
            1000.0 / ns
        );
    }
}

#[test]
#[ignore = "needs CAP_BPF + BPF build"]
fn bench_dual_stack_allowlist() {
    use common::{
        insert_vlan_tag, Ipv6TcpBuilder, BUILDER_DST_MAC, FP_CFG_FLAG_IPV4, FP_CFG_FLAG_IPV6,
        FP_CFG_FLAG_PACKETFRAME_FIB, FP_CFG_FLAG_VLAN_PRESENT,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    if bench_skip() {
        return;
    }
    common::on_one_cpu(|| {
        let mut h = Harness::new();
        // Preserve the IPv6 tag on every in-syscall repeat.
        const VID: u16 = 66;
        let smac = [2, 0, 0, 0, 0, 1];
        let dmac = [2, 0, 0, 0, 0, 2];
        h.set_cfg_flags(
            FP_CFG_FLAG_IPV4
                | FP_CFG_FLAG_IPV6
                | FP_CFG_FLAG_PACKETFRAME_FIB
                | FP_CFG_FLAG_VLAN_PRESENT,
        );
        h.add_devmap_ifindex(LO_IFINDEX);
        h.add_vlan_resolve(4242, LO_IFINDEX, VID);
        h.add_rx_mac(LO_IFINDEX, dmac);
        h.add_rx_mac_on(LO_IFINDEX, VID, BUILDER_DST_MAC);
        h.add_rx_mac_on(LO_IFINDEX, VID, dmac);
        h.add_nexthop_v4(0, LO_IFINDEX, smac, dmac);
        h.add_nexthop_v6(1, 4242, smac, dmac);

        // Spread unique host routes and /64s throughout their parent
        // networks with odd multipliers. Cap setup as well as runs in CI.
        let routes = if std::env::var_os("PACKETFRAME_BENCH_QUICK").is_some() {
            16
        } else if std::env::var_os("PACKETFRAME_BENCH_FULL_TABLE").is_some() {
            1_000_000
        } else {
            4096
        };
        let v4 = |i: u32| Ipv4Addr::from(0x0a00_0000 | (i.wrapping_mul(0x9e37_79b1) & 0xff_ffff));
        let v6 = |i: u32| {
            Ipv6Addr::from(
                (0x2001_0db8_u128 << 96) | (u128::from(i.wrapping_mul(0x9e37_79b1)) << 64),
            )
        };
        for i in 1..=routes {
            h.add_fib_v4_single(&format!("{}/32", v4(i)), 0);
        }
        for i in 1..=routes / 4 {
            h.add_fib_v6_single(&format!("{}/64", v6(i)), 1);
        }
        eprintln!("allowlist FIB: {routes} IPv4, {} IPv6", routes / 4);
        let mut seed = 17u32;
        let (_, calls) = bench_params(1, FWD_CALLS);
        let packets: Vec<_> = (0..calls)
            .map(|i| {
                // Xorshift32, fixed seed for equal traffic across runs.
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                if i % 2 == 0 {
                    Ipv4TcpBuilder {
                        src_ip: [192, 0, 2, 1],
                        dst_ip: v4(1 + seed % routes).octets(),
                        ttl: 255,
                        tcp_flags: TCP_FLAG_ACK,
                        ..Default::default()
                    }
                    .build()
                } else {
                    let mut dst = v6(1 + seed % (routes / 4)).octets();
                    dst[15] = 1;
                    insert_vlan_tag(
                        &Ipv6TcpBuilder {
                            src_ip: Ipv6Addr::LOCALHOST.octets(),
                            dst_ip: dst,
                            hop_limit: 255,
                            ..Default::default()
                        }
                        .build(),
                        VID,
                    )
                }
            })
            .collect();
        let hit = ["10.0.0.0/8", "2001:db8::/32"];
        paired_allowlist(&mut h, "hot", &hit, &packets[..2], true, FWD_REPEAT);
        // One run per address so repeats cannot hide cold trie walks.
        paired_allowlist(&mut h, "spread", &hit, &packets, true, 1);
        paired_allowlist(
            &mut h,
            "miss",
            &["198.51.100.0/24", "2001:db8::/64"],
            &packets,
            false,
            FWD_REPEAT,
        );
        paired_allowlist(&mut h, "empty", &[], &packets, false, FWD_REPEAT);
    });
}
