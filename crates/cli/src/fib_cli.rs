//! `packetframe fib` subcommand implementations (Option F, Phase 3.8).
//!
//! Three operations over the pinned PacketFrame FIB maps:
//! - `dump-v4` / `dump-v6`: walk the LPM trie, print every entry.
//! - `lookup <ip>`: resolve a single address end-to-end.
//! - `stats`: print the same FIB occupancy block as `status`.
//!
//! All operations open the bpffs pins directly via
//! `packetframe_fast_path::fib::inspect`; no daemon IPC, no pin-
//! registry dependency. Works as long as the pins are alive
//! after `systemctl stop packetframe` but before `detach --all`.

#![cfg(all(target_os = "linux", feature = "fast-path"))]

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Subcommand;
use packetframe_common::config::Config;
use packetframe_fast_path::fib::inspect::{
    self, FibEntry, FibValueKind, NexthopState, NexthopSummary,
};

use crate::{config_path_or_default, EXIT_OK, EXIT_RUNTIME_ERROR};

#[derive(Subcommand)]
pub enum FibOp {
    /// Walk FIB_V4 and print every prefix with its resolved nexthop
    /// chain. O(N) in FIB size; on a ~1M-route default-sized map
    /// expect several seconds of output + ~200 MB transient heap.
    DumpV4 {
        #[arg(long)]
        config: Option<PathBuf>,
        /// Print only prefixes whose nexthop chain has a member that
        /// is not `resolved` — the routes whose traffic is taking the
        /// kernel path right now. (The prefix line itself never
        /// carries a state, so `grep -v resolved` cannot do this.)
        #[arg(long)]
        unresolved: bool,
    },
    /// Walk FIB_V6 and print every prefix with its resolved nexthop
    /// chain.
    DumpV6 {
        #[arg(long)]
        config: Option<PathBuf>,
        /// As for `dump-v4 --unresolved`.
        #[arg(long)]
        unresolved: bool,
    },
    /// LPM-lookup a single IP and print the FibValue chain
    /// (nexthop or ECMP group + constituent nexthops).
    Lookup {
        #[arg(long)]
        config: Option<PathBuf>,
        /// IPv4 or IPv6 address.
        ip: IpAddr,
    },
    /// Print just the FIB occupancy / hash-mode / forwarding-mode
    /// block from `packetframe status`, useful for scripting.
    Stats {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

pub fn run(op: FibOp) -> ExitCode {
    match op {
        FibOp::DumpV4 { config, unresolved } => dispatch(config, |bpffs| {
            match inspect::dump_v4(bpffs) {
                Ok(entries) => print_dump("v4", entries, unresolved),
                Err(e) => {
                    eprintln!("fib dump-v4 failed: {e}");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            }
            ExitCode::from(EXIT_OK)
        }),
        FibOp::DumpV6 { config, unresolved } => dispatch(config, |bpffs| {
            match inspect::dump_v6(bpffs) {
                Ok(entries) => print_dump("v6", entries, unresolved),
                Err(e) => {
                    eprintln!("fib dump-v6 failed: {e}");
                    return ExitCode::from(EXIT_RUNTIME_ERROR);
                }
            }
            ExitCode::from(EXIT_OK)
        }),
        FibOp::Lookup { config, ip } => {
            dispatch(config, |bpffs| match inspect::lookup(bpffs, ip) {
                Ok(Some(entry)) => {
                    println!("MATCH");
                    print_entry(&entry);
                    print_link_local_note(ip);
                    ExitCode::from(EXIT_OK)
                }
                Ok(None) => {
                    println!("NO MATCH, {ip} has no covering prefix in FIB");
                    print_link_local_note(ip);
                    ExitCode::from(EXIT_OK)
                }
                Err(e) => {
                    eprintln!("fib lookup failed: {e}");
                    ExitCode::from(EXIT_RUNTIME_ERROR)
                }
            })
        }
        FibOp::Stats { config } => dispatch(config, |bpffs| {
            let snap = packetframe_fast_path::fib_status_from_pin(bpffs);
            print_stats(&snap);
            ExitCode::from(EXIT_OK)
        }),
    }
}

/// The datapath hands a link-local destination to the kernel before
/// the FIB lookup (`pass_link_local`), so a covering default printed
/// for one is not where its packets go.
fn print_link_local_note(ip: IpAddr) {
    if is_link_local(ip) {
        println!(
            "  note: {ip} is link-local: the fast path hands it to the kernel without a FIB lookup"
        );
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    }
}

fn dispatch<F>(config: Option<PathBuf>, body: F) -> ExitCode
where
    F: FnOnce(&std::path::Path) -> ExitCode,
{
    let path = config_path_or_default(config);
    let cfg = match Config::from_file(&path) {
        Ok(c) => c,
        Err(e) => {
            // The parse error quotes the config file it failed on, so
            // it carries bytes this process did not author.
            eprintln!(
                "config parse {}: {}",
                path.display(),
                crate::scrub::scrub_for_terminal(&e.to_string())
            );
            return ExitCode::from(EXIT_RUNTIME_ERROR);
        }
    };
    body(&cfg.global.bpffs_root)
}

/// Print a dump. With `unresolved` set, only the prefixes whose nexthop
/// chain has a member that is not forwarding are printed, and the
/// header says so against the full table size — a filtered dump that
/// read "(FIB_V4 empty)" on a healthy table, or "2 entries in FIB_V4"
/// on a full one, would mislead exactly when it is being used. An ECMP
/// group with one dead leg still forwards (the datapath walks to a live
/// leg) but is listed too: the dead leg is what the operator is hunting.
fn print_dump(family_tag: &str, entries: Vec<FibEntry>, unresolved: bool) {
    let map = format!("FIB_{}", family_tag.to_uppercase());
    let total = entries.len();
    if !unresolved {
        if entries.is_empty() {
            println!("({map} empty)");
            return;
        }
        println!("{total} entries in {map}");
        for entry in &entries {
            print_entry(entry);
        }
        return;
    }
    let hits: Vec<FibEntry> = entries
        .into_iter()
        .filter(|e| {
            e.nexthops
                .iter()
                .any(|nh| nh.state != NexthopState::Resolved)
        })
        .collect();
    if hits.is_empty() {
        println!("(no entries with an unresolved nexthop among {total} in {map})");
        return;
    }
    println!(
        "{} of {total} entries in {map} have an unresolved nexthop",
        hits.len()
    );
    for entry in &hits {
        print_entry(entry);
    }
}

fn print_entry(entry: &FibEntry) {
    match entry.kind {
        FibValueKind::Single { nh_id } => {
            println!("{}  single nh_id={nh_id}", entry.prefix);
            for nh in &entry.nexthops {
                println!("  {}", format_nh(nh));
            }
        }
        FibValueKind::Ecmp {
            group_id,
            hash_mode,
        } => {
            println!(
                "{}  ecmp group_id={group_id} hash_mode={hash_mode}-tuple paths={}",
                entry.prefix,
                entry.nexthops.len()
            );
            for nh in &entry.nexthops {
                println!("  {}", format_nh(nh));
            }
        }
    }
}

fn format_nh(nh: &NexthopSummary) -> String {
    // No width-padded fields. Numeric IDs and ifindex render as-is
    // (no leading spaces), and `state=` takes only as much horizontal
    // space as the value needs. The trailing-pad on `state` previously
    // landed as visible double/triple gaps before `family=v4` in normal
    // output; readability beats column alignment here because nh_ids
    // and ifindexes are short and the row is single-line anyway.
    format!(
        "nh_id={} state={} family=v{} ifindex={} dst_mac={} src_mac={}",
        nh.id,
        nh.state,
        nh.family,
        nh.ifindex,
        mac_fmt(nh.dst_mac),
        mac_fmt(nh.src_mac),
    )
}

fn mac_fmt(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn print_stats(snap: &packetframe_fast_path::FibStatusSnapshot) {
    match snap.forwarding_mode {
        Some(mode) => println!("forwarding-mode: {mode}"),
        None => println!("forwarding-mode: <CFG pin not readable>"),
    }
    if let Some(h) = snap.default_hash_mode {
        println!("default-hash-mode: {h}-tuple");
    }
    println!("nexthops:");
    println!("  resolved:   {}", snap.nh_resolved);
    println!("  incomplete: {}", snap.nh_incomplete);
    println!("  failed:     {}", snap.nh_failed);
    println!("  stale:      {}", snap.nh_stale);
    println!("  freed:      {}", snap.nh_freed);
    println!("  unwritten:  {}", snap.nh_unwritten);
    println!("  max:        {}", snap.nh_max_entries);
    println!(
        "ecmp-groups: active={} max={}",
        snap.ecmp_active, snap.ecmp_max_entries
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_fmt_pads_zeros() {
        assert_eq!(mac_fmt([0, 0, 0, 0, 0, 0]), "00:00:00:00:00:00");
        assert_eq!(
            mac_fmt([0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]),
            "de:ad:be:ef:01:02"
        );
    }

    /// Same ranges as the datapath's `is_link_local_v4/v6`, which the
    /// fixtures pin from the BPF side.
    #[test]
    fn link_local_note_ranges() {
        for (ip, want) in [
            ("169.254.0.0", true),
            ("169.254.255.255", true),
            ("169.253.255.255", false),
            ("169.255.0.0", false),
            ("fe80::1", true),
            ("febf:ffff::1", true),
            ("fec0::1", false),
            ("fe7f::1", false),
        ] {
            assert_eq!(is_link_local(ip.parse().unwrap()), want, "{ip}");
        }
    }
}
