//! Prometheus textfile rendering for the fast-path STATS map
//! (SPEC.md §7.3, §4.6).
//!
//! Counter names mirror the `StatIdx` discriminants in
//! `bpf/src/maps.rs`. The order is append-only once v0.1 ships
//! renumbering `StatIdx` would break operator dashboards, so this
//! table is implicitly ordered by discriminant. Runtime formatting
//! depends on both lists matching: the zipping loop in
//! `render_textfile` assumes `NAMES` and `stats` line up.
//!
//! Phase 3.8 adds a sibling `render_fib_gauges` for PacketFrame FIB
//! occupancy. Those are gauges (not counters), rendered in a separate
//! body so the primary counters surface stays independent of whether
//! the FIB pins are readable.

#[cfg(target_os = "linux")]
use crate::FibStatusSnapshot;
use std::fmt::Write as _;

/// Wire-format counter names, index-aligned with `StatIdx` in
/// `bpf/src/maps.rs`. These become the `packetframe_<name>_total`
/// metric names; changing any value changes the operator-facing
/// metric name. Append-only, renumbering breaks dashboards.
///
/// This is the **single userspace mirror** of `StatIdx` /
/// `STATS_COUNT`: `read_stats` in linux_impl sizes its map read from
/// this list's length, and the CLI's `status` output prints these
/// names. When a counter is appended to `StatIdx`, this list is the
/// one place userspace must follow. It earned that role the hard way:
/// three prior lengths each silently hid the newest counters from
/// operators (19 hid `err_head_shift`; 33 hid the mss-clamp and
/// tail-call diagnostics from the Prometheus export; a separate
/// hardcoded 37 hid `pass_ndp` from `packetframe status`).
pub const COUNTER_NAMES: [&str; 56] = [
    "rx_total",
    "matched_v4",
    "matched_v6",
    "matched_src_only",
    "matched_dst_only",
    "matched_both",
    "fwd_ok",
    "fwd_dry_run",
    "pass_fragment",
    "pass_low_ttl",
    "pass_no_neigh",
    "pass_not_ip",
    "pass_frag_needed",
    "drop_unreachable",
    "err_parse",
    "err_fib_other",
    "err_vlan",
    "pass_not_in_devmap",
    "pass_complex_header",
    "err_head_shift",
    // --- PacketFrame FIB (Option F, Phase 1) ---
    "fib_hit",
    "fib_miss",
    "fib_no_neigh",
    "compare_agree",
    "compare_disagree",
    "ecmp_hash_v4",
    "ecmp_hash_v6",
    "ecmp_dead_leg_fallback",
    "route_source_resync",
    "neigh_cache_miss",
    "nexthop_seq_retry",
    "bmp_peer_down",
    "bogon_dropped",
    // --- v0.2.4: mss-clamp ---
    "mss_clamp_applied",
    "mss_clamp_skipped",
    // --- v0.2.5: two-stage datapath ---
    "err_tail_call",
    "err_mutation_ctx",
    // --- local-prefix6: NDP kept off the fast path ---
    "pass_ndp",
    // --- v0.2.8: finalize error-path visibility ---
    "err_ctx_offset_range",
    "err_redirect_failed",
    // --- Phase T: tc-ingress datapath A/B attribution ---
    "rx_total_tc",
    "fwd_ok_tc",
    // --- v0.2.8: FIB destination cache (default-off experiment) ---
    // Mutually exclusive probe outcomes; hit rate = hit/(hit+miss+stale).
    "fib_cache_hit",
    "fib_cache_miss",
    "fib_cache_stale",
    // --- v0.2.9: per-hook parse-error attribution ---
    "err_parse_tc",
    // --- v0.2.10: which bounds check produced `err_parse_tc`.
    // These four must sum to `err_parse_tc`; all of them mean "the bytes
    // I need are not in front of me", which under cls_bpf is a statement
    // about the skb's LINEAR window rather than about the packet.
    "err_parse_tc_l2",
    "err_parse_tc_vlan",
    "err_parse_tc_l3_v4",
    "err_parse_tc_l3_v6",
    // --- destination-MAC check: matched frames not addressed to the
    // router at their ingress port, handed to the kernel untouched ---
    "pass_not_for_us",
    // --- flow-export sampler. The first two are its per-CPU selection
    // state, not counters: see `INTERNAL_SLOTS`. ---
    "sample_countdown",
    "sample_armed",
    "sample_selected",
    "sample_emit_failed",
    // --- link-local destinations handed to the kernel before the FIB ---
    "pass_link_local",
];

/// `COUNTER_NAMES.len()` as a named const. Sizes the `[u64; N]` value
/// type of the single-entry STATS per-CPU map in `linux_impl` (v0.2.8+
/// map shape) and the test harness mirror. Must equal the BPF side's
/// `STATS_COUNT`.
pub const COUNTER_COUNT: usize = COUNTER_NAMES.len();

/// STATS slots that hold the sampler's per-CPU state rather than a
/// count: summed across CPUs they mean nothing, so no counter surface
/// shows them. Named in `COUNTER_NAMES` only to keep it index-aligned.
pub const INTERNAL_SLOTS: [usize; 2] = [51, 52];

/// The `(name, value)` of every real counter in a STATS read: what the
/// operator-facing surfaces print.
pub fn counters(stats: &[u64]) -> impl Iterator<Item = (&'static str, u64)> + '_ {
    COUNTER_NAMES
        .iter()
        .zip(stats)
        .enumerate()
        .filter(|(i, _)| !INTERNAL_SLOTS.contains(i))
        .map(|(_, (name, value))| (*name, *value))
}

/// Render a Prometheus textfile body from stat values + module uptime.
/// Every counter gets `# TYPE` and `# HELP` headers so Prometheus's
/// textfile collector categorizes it correctly. Counter names that
/// already end in `_total` (e.g. `rx_total`) get emitted as-is
/// Prometheus convention requires one `_total` suffix, not two.
pub fn render_textfile(stats: &[u64], uptime_seconds: u64) -> String {
    let mut out = String::with_capacity(4096);
    for (name, value) in counters(stats) {
        let metric = if name.ends_with("_total") {
            format!("packetframe_{name}")
        } else {
            format!("packetframe_{name}_total")
        };
        let _ = writeln!(out, "# HELP {metric} fast-path §4.6 counter");
        let _ = writeln!(out, "# TYPE {metric} counter");
        let _ = writeln!(out, "{metric}{{module=\"fast-path\"}} {value}");
    }
    let _ = writeln!(
        out,
        "# HELP packetframe_uptime_seconds seconds since the fast-path module attached"
    );
    let _ = writeln!(out, "# TYPE packetframe_uptime_seconds gauge");
    let _ = writeln!(
        out,
        "packetframe_uptime_seconds{{module=\"fast-path\"}} {uptime_seconds}"
    );
    out
}

/// Render host softirq-pressure counters from `/proc/net/softnet_stat`.
///
/// These are host-kernel counters, not packetframe's — exported here
/// because `time_squeeze` is the only signal that moves in step with
/// the silent generic-XDP TX drop mechanism (2026-08-13, w12–w19):
/// the drop itself has no counter anywhere on a 5.15 kernel and is
/// invisible to tcpdump and qdisc stats, so the early warning has to
/// ride in the same scrape as `fwd_ok`. Keeping the `module` label
/// matches every other series in the textfile; the HELP line carries
/// the host-wide caveat.
pub fn render_softnet(t: &crate::softnet::SoftnetTotals) -> String {
    let mut out = String::with_capacity(1024);
    let rows: [(&str, &str, u64); 3] = [
        (
            "packetframe_softnet_processed_total",
            "softirq-processed packets summed across all CPUs (host-wide, /proc/net/softnet_stat)",
            t.processed,
        ),
        (
            "packetframe_softnet_dropped_total",
            "softnet backlog drops summed across all CPUs (host-wide, /proc/net/softnet_stat)",
            t.dropped,
        ),
        (
            "packetframe_softnet_time_squeeze_total",
            "NAPI polls truncated by netdev_budget/budget_usecs, summed across all CPUs; a rising rate under generic XDP is the early warning for silent TX drops (docs/runbooks/generic-mode-performance.md)",
            t.time_squeeze,
        ),
    ];
    for (metric, help, value) in rows {
        let _ = writeln!(out, "# HELP {metric} {help}");
        let _ = writeln!(out, "# TYPE {metric} counter");
        let _ = writeln!(out, "{metric}{{module=\"fast-path\"}} {value}");
    }
    out
}

/// Render PacketFrame FIB occupancy metrics as Prometheus gauges
/// (Option F, Phase 3.8).
///
/// Output mirrors what `packetframe status` prints in its FIB block,
/// but as a textfile-collector-scrapeable format. `forwarding_mode`
/// is encoded as a one-hot label so PromQL can still aggregate /
/// alert on mode transitions (`packetframe_fib_forwarding_mode{mode="packetframe-fib"} 1`).
///
/// When the pins aren't readable, `snap` carries its default values
/// (zeroes + `forwarding_mode = None`); rendering proceeds and the
/// scraper sees a consistent set of gauges with zero occupancy.
#[cfg(target_os = "linux")]
pub fn render_fib_gauges(snap: &FibStatusSnapshot) -> String {
    let mut out = String::with_capacity(1024);

    // forwarding_mode one-hot
    let _ = writeln!(
        out,
        "# HELP packetframe_fib_forwarding_mode 1 for the active forwarding mode, 0 otherwise"
    );
    let _ = writeln!(out, "# TYPE packetframe_fib_forwarding_mode gauge");
    for mode in ["kernel-fib", "packetframe-fib", "compare"] {
        let active = snap.forwarding_mode == Some(mode);
        let _ = writeln!(
            out,
            "packetframe_fib_forwarding_mode{{module=\"fast-path\",mode=\"{mode}\"}} {}",
            u8::from(active),
        );
    }

    // default hash mode (present only when the CFG pin is readable)
    if let Some(mode) = snap.default_hash_mode {
        let _ = writeln!(
            out,
            "# HELP packetframe_fib_default_hash_mode ECMP default hash mode (3/4/5-tuple)"
        );
        let _ = writeln!(out, "# TYPE packetframe_fib_default_hash_mode gauge");
        let _ = writeln!(
            out,
            "packetframe_fib_default_hash_mode{{module=\"fast-path\"}} {mode}"
        );
    }

    // NEXTHOPS state buckets
    let _ = writeln!(
        out,
        "# HELP packetframe_nexthops nexthop-entry count per state bucket"
    );
    let _ = writeln!(out, "# TYPE packetframe_nexthops gauge");
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"resolved\"}} {}",
        snap.nh_resolved
    );
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"incomplete\"}} {}",
        snap.nh_incomplete
    );
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"failed\"}} {}",
        snap.nh_failed
    );
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"stale\"}} {}",
        snap.nh_stale
    );
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"freed\"}} {}",
        snap.nh_freed
    );
    // Replaces the former `unwritten_or_incomplete` bucket, which
    // could not tell never-touched capacity from live nexthops whose
    // traffic was falling to the kernel; `incomplete` above is the
    // half of it that matters.
    let _ = writeln!(
        out,
        "packetframe_nexthops{{module=\"fast-path\",state=\"unwritten\"}} {}",
        snap.nh_unwritten
    );
    let _ = writeln!(
        out,
        "# HELP packetframe_nexthops_max configured NEXTHOPS map capacity"
    );
    let _ = writeln!(out, "# TYPE packetframe_nexthops_max gauge");
    let _ = writeln!(
        out,
        "packetframe_nexthops_max{{module=\"fast-path\"}} {}",
        snap.nh_max_entries
    );

    // ECMP groups
    let _ = writeln!(
        out,
        "# HELP packetframe_ecmp_groups_active ECMP groups with nh_count > 0"
    );
    let _ = writeln!(out, "# TYPE packetframe_ecmp_groups_active gauge");
    let _ = writeln!(
        out,
        "packetframe_ecmp_groups_active{{module=\"fast-path\"}} {}",
        snap.ecmp_active
    );
    let _ = writeln!(
        out,
        "# HELP packetframe_ecmp_groups_max configured ECMP_GROUPS map capacity"
    );
    let _ = writeln!(out, "# TYPE packetframe_ecmp_groups_max gauge");
    let _ = writeln!(
        out,
        "packetframe_ecmp_groups_max{{module=\"fast-path\"}} {}",
        snap.ecmp_max_entries
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_names_match_stats_count() {
        // Mirror of `STATS_COUNT` from `bpf/src/maps.rs`. If these
        // drift, the zip() in render_textfile silently truncates
        // this test catches that at unit-test time.
        assert_eq!(COUNTER_NAMES.len(), 56);
        assert_eq!(COUNTER_NAMES.len(), COUNTER_COUNT);
        // The newest counters, as a canary that the tail of the list
        // stayed aligned with the `StatIdx` discriminants.
        assert_eq!(COUNTER_NAMES[40], "rx_total_tc");
        assert_eq!(COUNTER_NAMES[41], "fwd_ok_tc");
        assert_eq!(COUNTER_NAMES[42], "fib_cache_hit");
        assert_eq!(COUNTER_NAMES[43], "fib_cache_miss");
        assert_eq!(COUNTER_NAMES[44], "fib_cache_stale");
        assert_eq!(COUNTER_NAMES[45], "err_parse_tc");
        assert_eq!(COUNTER_NAMES[46], "err_parse_tc_l2");
        assert_eq!(COUNTER_NAMES[47], "err_parse_tc_vlan");
        assert_eq!(COUNTER_NAMES[48], "err_parse_tc_l3_v4");
        assert_eq!(COUNTER_NAMES[49], "err_parse_tc_l3_v6");
        assert_eq!(COUNTER_NAMES[50], "pass_not_for_us");
        assert_eq!(COUNTER_NAMES[51], "sample_countdown");
        assert_eq!(COUNTER_NAMES[52], "sample_armed");
        assert_eq!(COUNTER_NAMES[53], "sample_selected");
        assert_eq!(COUNTER_NAMES[54], "sample_emit_failed");
        assert_eq!(COUNTER_NAMES[55], "pass_link_local");
    }

    #[test]
    fn the_sampler_state_is_never_shown_as_a_counter() {
        let stats: Vec<u64> = (0..COUNTER_COUNT as u64).collect();
        let shown: Vec<_> = counters(&stats).collect();
        assert_eq!(shown.len(), COUNTER_COUNT - INTERNAL_SLOTS.len());
        for i in INTERNAL_SLOTS {
            assert!(COUNTER_NAMES[i].starts_with("sample_"));
            assert!(shown
                .iter()
                .all(|(n, v)| *n != COUNTER_NAMES[i] && *v != i as u64));
        }
        let body = render_textfile(&stats, 0);
        assert!(!body.contains("sample_countdown"));
        assert!(!body.contains("sample_armed"));
        assert!(body.contains("packetframe_sample_selected_total{module=\"fast-path\"} 53"));
    }

    #[test]
    fn rendered_output_contains_every_counter() {
        let stats = vec![0u64; COUNTER_NAMES.len()];
        let body = render_textfile(&stats, 42);
        for (name, _) in counters(&stats) {
            let metric = if name.ends_with("_total") {
                format!("packetframe_{name}")
            } else {
                format!("packetframe_{name}_total")
            };
            let line = format!("{metric}{{module=\"fast-path\"}} 0");
            assert!(body.contains(&line), "missing line: {line}");
        }
        assert!(body.contains("packetframe_uptime_seconds{module=\"fast-path\"} 42"));
    }

    #[test]
    fn counter_names_ending_in_total_are_not_double_suffixed() {
        let stats = vec![0u64; COUNTER_NAMES.len()];
        let body = render_textfile(&stats, 0);
        assert!(body.contains("packetframe_rx_total{module=\"fast-path\"}"));
        assert!(!body.contains("packetframe_rx_total_total"));
    }

    #[test]
    fn rendered_output_has_type_header_per_counter() {
        let stats = vec![1u64; COUNTER_NAMES.len()];
        let body = render_textfile(&stats, 0);
        let type_lines = body.lines().filter(|l| l.starts_with("# TYPE")).count();
        // Every real counter + 1 uptime gauge.
        assert_eq!(type_lines, COUNTER_NAMES.len() - INTERNAL_SLOTS.len() + 1);
    }

    #[test]
    fn softnet_counters_render_all_three_with_headers() {
        let t = crate::softnet::SoftnetTotals {
            processed: 100,
            dropped: 2,
            time_squeeze: 46,
            cpus: 18,
        };
        let body = render_softnet(&t);
        assert!(body.contains("packetframe_softnet_processed_total{module=\"fast-path\"} 100"));
        assert!(body.contains("packetframe_softnet_dropped_total{module=\"fast-path\"} 2"));
        assert!(body.contains("packetframe_softnet_time_squeeze_total{module=\"fast-path\"} 46"));
        assert_eq!(
            body.lines()
                .filter(|l| l.starts_with("# TYPE") && l.ends_with("counter"))
                .count(),
            3
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fib_gauges_emit_forwarding_mode_onehot() {
        let snap = FibStatusSnapshot {
            forwarding_mode: Some("packetframe-fib"),
            default_hash_mode: Some(5),
            nh_resolved: 12,
            nh_incomplete: 2,
            nh_failed: 1,
            nh_stale: 0,
            nh_freed: 5,
            nh_unwritten: 8172,
            nh_max_entries: 8192,
            ecmp_active: 3,
            ecmp_max_entries: 1024,
        };
        let body = render_fib_gauges(&snap);
        assert!(body.contains(
            "packetframe_fib_forwarding_mode{module=\"fast-path\",mode=\"packetframe-fib\"} 1"
        ));
        assert!(body.contains(
            "packetframe_fib_forwarding_mode{module=\"fast-path\",mode=\"kernel-fib\"} 0"
        ));
        assert!(body
            .contains("packetframe_fib_forwarding_mode{module=\"fast-path\",mode=\"compare\"} 0"));
        assert!(body.contains("packetframe_fib_default_hash_mode{module=\"fast-path\"} 5"));
        assert!(body.contains("packetframe_nexthops{module=\"fast-path\",state=\"resolved\"} 12"));
        assert!(body.contains("packetframe_nexthops{module=\"fast-path\",state=\"failed\"} 1"));
        assert!(body.contains("packetframe_nexthops{module=\"fast-path\",state=\"incomplete\"} 2"));
        assert!(body.contains("packetframe_nexthops{module=\"fast-path\",state=\"freed\"} 5"));
        assert!(
            body.contains("packetframe_nexthops{module=\"fast-path\",state=\"unwritten\"} 8172")
        );
        assert!(!body.contains("unwritten_or_incomplete"));
        assert!(body.contains("packetframe_nexthops_max{module=\"fast-path\"} 8192"));
        assert!(body.contains("packetframe_ecmp_groups_active{module=\"fast-path\"} 3"));
        assert!(body.contains("packetframe_ecmp_groups_max{module=\"fast-path\"} 1024"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fib_gauges_handle_unreadable_pins() {
        // All zeroes / None is what fib_status_from_pin returns when
        // the pins aren't there (e.g., kernel-fib mode or first boot).
        let snap = FibStatusSnapshot {
            forwarding_mode: None,
            default_hash_mode: None,
            nh_resolved: 0,
            nh_incomplete: 0,
            nh_failed: 0,
            nh_stale: 0,
            nh_freed: 0,
            nh_unwritten: 0,
            nh_max_entries: 0,
            ecmp_active: 0,
            ecmp_max_entries: 0,
        };
        let body = render_fib_gauges(&snap);
        // With `forwarding_mode: None`, no mode is "active", every
        // one-hot emits 0.
        assert!(body.contains(
            "packetframe_fib_forwarding_mode{module=\"fast-path\",mode=\"packetframe-fib\"} 0"
        ));
        assert!(body.contains(
            "packetframe_fib_forwarding_mode{module=\"fast-path\",mode=\"kernel-fib\"} 0"
        ));
        // default_hash_mode absent when the CFG pin isn't readable
        // scrapers see the metric simply not emitted.
        assert!(!body.contains("packetframe_fib_default_hash_mode"));
        assert!(body.contains("packetframe_nexthops_max{module=\"fast-path\"} 0"));
    }
}
