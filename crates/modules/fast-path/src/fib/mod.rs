//! PacketFrame FIB userspace subsystem (Option F).
//!
//! Phase 1 Slice 1A: type mirrors only (`types`). The XDP dispatch path
//! lands in Slice 1B; the BMP station, neighbor resolver, and fib
//! programmer land in Phases 2-3.
//!
//! Trait shapes shared with future modules live in
//! `crates/common/src/fib/` (Phase 1 Slice 1C). Concrete impls of
//! those traits live here.

#[cfg(any(target_os = "linux", test))]
mod advertisements;

pub mod hash;
pub mod types;

/// Ungated deliberately: it is the integrity check's *result* and its
/// operator-facing rendering, with no syscalls in it, so the tests run
/// on a macOS dev loop instead of only in the qemu job. See the module
/// docs.
pub mod integrity_status;

/// Ungated for the same reason: the FRR authority's parsing is pure
/// (it reads `vtysh`'s JSON, it does not invoke it), and the field
/// choices it encodes are subtle enough that their tests should not
/// need a VM to run. The `vtysh` invocation itself is Linux-gated
/// inside the module.
pub mod frr;

/// Ungated for the same reason: which nexthops are the router's own
/// addresses is pure classification, and only the address read inside
/// it is Linux's.
pub mod local_nexthops;

/// Ungated for the same reason: the route ledger's format, its checks
/// and its status rendering are pure, so the refusal reasons are tested
/// on the macOS dev loop. Only the state-dir primitives under it are
/// Linux's, behind a plain-`std::fs` fallback.
pub mod route_ledger;

/// Ungated for the same reason: the replica's wire protocol, what a
/// standby keeps, its status row and its threads use only `std::net` and
/// the ledger's own checks, so a push and a receive are tested end to end
/// over loopback on the macOS dev loop. The programmer that snapshots and
/// seeds is Linux's.
pub mod replica;

/// Ungated for the same reason: the neighbour resolver's supervision
/// decisions, its resync reconciliation and its health row are pure, so
/// the rules that decide a restart are tested on the macOS dev loop. The
/// resolver that acts on them is `netlink_neigh`, Linux-gated below.
pub mod neigh_supervision;

/// Ungated for the same reason: whose bridge FDB entry is about to age
/// out, and whom to ask about it, is pure. Only the netlink requests
/// inside it are Linux's.
pub mod fdb_refresh;

/// Ungated for the same reason: what a slow next hop's events say, and
/// which ones are reported, is pure, so it is tested on the macOS dev
/// loop. The resolver and the programmer that feed it are Linux-gated.
pub mod resolve_watch;

/// Ungated for the same reason: which connected routes make a one-way
/// fast path is pure, and so is its status row. Only the programmer that
/// observes the mirror, and the address read it uses, are Linux's.
pub mod one_way;

/// Which local accounts may feed the route mirror, judged at a route
/// source's `accept()`. The rules are pure and tested everywhere; the
/// socket-diagnostics lookups behind them are Linux's, with `ENOSYS`
/// stubs elsewhere.
pub mod local_peer;

#[cfg(target_os = "linux")]
pub mod anyip;
#[cfg(target_os = "linux")]
pub mod controller;

/// The FRR authority's loop. Linux-gated because it runs `vtysh`; its
/// grammar lives ungated in `frr`.
#[cfg(target_os = "linux")]
pub mod frr_authority;

#[cfg(target_os = "linux")]
pub mod inspect;

#[cfg(target_os = "linux")]
pub mod integrity;

#[cfg(target_os = "linux")]
pub mod map_batch;

#[cfg(target_os = "linux")]
pub mod netlink_neigh;

#[cfg(target_os = "linux")]
pub mod route_applier;

#[cfg(target_os = "linux")]
pub mod programmer;

#[cfg(any(target_os = "linux", test))]
mod seed_cpu;

#[cfg(target_os = "linux")]
pub mod route_source_bgp;

#[cfg(target_os = "linux")]
pub mod route_source_bmp;

pub use types::{
    EcmpGroup, FibValue, FpFibCfg, NexthopEntry, ECMP_NH_UNUSED, FIB_KIND_ECMP, FIB_KIND_SINGLE,
    MAX_ECMP_PATHS, NH_FAMILY_V4, NH_FAMILY_V6, NH_STATE_FAILED, NH_STATE_INCOMPLETE,
    NH_STATE_RESOLVED, NH_STATE_STALE,
};
