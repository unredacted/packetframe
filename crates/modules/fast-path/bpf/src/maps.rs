//! §4.5 maps + typed value structs.
//!
//! `vlan_resolve` is deliberately deferred to PR #5 (VLAN choreography).
//! All other §4.5 maps live here; values that cross the userspace/BPF
//! boundary are `#[repr(C)]` and documented. When PR #4 introduces the
//! userspace loader it will duplicate `FpCfg` / `StatIdx` with a
//! `size_of`-asserting test to catch layout drift.

use aya_ebpf::{
    bindings::bpf_fib_lookup,
    macros::map,
    maps::{Array, DevMapHash, HashMap, LpmTrie, PerCpuArray, ProgramArray, RingBuf},
};

/// Runtime flags poked by userspace via the `cfg` map. `version` is a
/// reserved byte carved out now so future fields can be added without
/// breaking userspace reads of older-layout BPF objects (SPEC §4.5 note:
/// the `fp_cfg` struct has `...`, we enumerate exactly the fields
/// plus a version discriminator).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FpCfg {
    /// 0 = off, 1 = on. All other bits reserved.
    pub dry_run: u8,
    /// Bit 0 = IPv4 enabled, bit 1 = IPv6 enabled. 0 disables both
    /// (pure dry-run passthrough). Reserved bits must be zero.
    pub flags: u8,
    /// Global MSS clamp value (native u16). 0 = unset; per-prefix and
    /// per-iface lookups in `MSS_CLAMP_V{4,6}` and `MSS_CLAMP_BY_IFACE`
    /// take precedence over this fallback. v0.2.4+ (SPEC §4.x).
    /// Slot was `_reserved` in v0.1; repurposed in layout V2.
    pub mss_clamp_global: u16,
    /// Layout version. `1` = v0.2.4 layout (this file). Userspace
    /// rejects loads if this doesn't match what it expects.
    pub version: u32,
}

impl FpCfg {
    pub const VERSION_V2: u32 = 1;

    pub const fn zeroed() -> Self {
        Self {
            dry_run: 0,
            flags: 0b11,
            mss_clamp_global: 0,
            version: Self::VERSION_V2,
        }
    }
}

/// §4.6 counters. Discriminants are wire format, they are **append-only**
/// once v0.1 ships, since operator dashboards consume them by index. Do
/// not renumber; add new counters to the end.
#[repr(u32)]
#[derive(Copy, Clone)]
pub enum StatIdx {
    RxTotal = 0,
    MatchedV4 = 1,
    MatchedV6 = 2,
    MatchedSrcOnly = 3,
    MatchedDstOnly = 4,
    MatchedBoth = 5,
    /// Redirects the kernel ACCEPTED — not packets delivered to the
    /// wire. Under generic XDP the frame still has to survive
    /// `generic_xdp_tx()`, which silently drops it if the egress TX
    /// queue is stopped (ring full): no counter on kernels < 5.18, no
    /// qdisc, no tcpdump. Measured 6–8% of forwarded traffic lost
    /// with this climbing normally (2026-08-13 w17, EFG under CPU
    /// squeeze). The tc datapath does not share the caveat — its
    /// redirect egresses through `dev_queue_xmit`, so qdisc stats see
    /// its drops. Triage: docs/runbooks/generic-mode-performance.md,
    /// "Silent TX drops under generic XDP".
    FwdOk = 6,
    FwdDryRun = 7,
    PassFragment = 8,
    PassLowTtl = 9,
    PassNoNeigh = 10,
    PassNotIp = 11,
    PassFragNeeded = 12,
    DropUnreachable = 13,
    ErrParse = 14,
    ErrFibOther = 15,
    ErrVlan = 16,
    PassNotInDevmap = 17,
    PassComplexHeader = 18,
    /// `bpf_xdp_adjust_head` or `bpf_xdp_adjust_tail` failed while
    /// applying the `FP_CFG_FLAG_HEAD_SHIFT_128` workaround (SPEC
    /// §11.1(c)). Typically means the ingress frame is smaller than
    /// the 128-byte shift, e.g. a 64-byte TCP ACK on a buggy-kernel
    /// rvu-nicpf iface, which the workaround can't expose in full
    /// because the driver's `data_end` is 128 bytes short. The packet
    /// returns `XDP_PASS` unmodified; the counter tells operators how
    /// many frames the fast path couldn't touch because of this.
    ErrHeadShift = 19,
    // --- PacketFrame FIB additions (Option F, Phase 1). Append-only. ---
    /// PacketFrame FIB lookup returned a forward decision for the packet
    /// (LPM hit → resolved nexthop → redirect).
    FibHit = 20,
    /// PacketFrame FIB lookup missed the LPM trie. No route for this
    /// destination in our map.
    FibMiss = 21,
    /// PacketFrame FIB lookup hit a route but the resolved nexthop's
    /// state is not `Resolved` (incomplete/stale/failed). Packet
    /// falls to `XDP_PASS` so the kernel can attempt ARP/ND.
    FibNoNeigh = 22,
    /// Compare mode: PacketFrame FIB and kernel-FIB decisions agreed on
    /// `(egress_ifindex, dst_mac)`. Forward path is kernel result.
    CompareAgree = 23,
    /// Compare mode: PacketFrame FIB and kernel-FIB decisions differed.
    /// Forward path is kernel result; disagreement is diagnostic.
    CompareDisagree = 24,
    /// ECMP group dispatch bumped for every IPv4 packet that hit an
    /// ECMP group in PacketFrame FIB (distribution visibility).
    EcmpHashV4 = 25,
    EcmpHashV6 = 26,
    /// ECMP hash selected a dead-leg nexthop; we walked to a live one.
    /// Sustained nonzero indicates nexthop resolution churn.
    EcmpDeadLegFallback = 27,
    /// RouteSource full-resync events (BMP reconnect, `InitiationComplete`
    /// garbage-collect). Userspace-driven; BPF never bumps this.
    RouteSourceResync = 28,
    /// XDP read `NEXTHOPS[idx]` but the entry's state was invalid or
    /// the LPM trie pointed at an out-of-range index. Diagnostic.
    NeighCacheMiss = 29,
    /// Seqlock retry on a `NexthopEntry` read observed a write in
    /// progress (odd `seq` or `seq_before != seq_after`). Sustained
    /// nonzero rate indicates hot neighbor churn.
    NexthopSeqRetry = 30,
    /// BMP station observed a `PEER DOWN` message from bird and the
    /// RouteSource emitted a `PeerDown` event. Userspace-driven.
    BmpPeerDown = 31,
    /// v0.2.1 issue #33: matched packet whose destination fell in
    /// a `block-prefix <cidr>` LPM trie. Program returned `XDP_DROP`.
    /// Diagnostic counter so operators can see which/how many flows
    /// the bogon-block is catching.
    BogonDropped = 32,
    /// v0.2.4: matched TCP SYN/SYN-ACK whose MSS option was rewritten
    /// down to the configured clamp value (SPEC §4.x, closes §11.4
    /// gap). Bumped per packet, not per flow.
    MssClampApplied = 33,
    /// v0.2.4: matched TCP SYN/SYN-ACK that hit a clamp lookup but was
    /// NOT rewritten, either the existing MSS option was already ≤ the
    /// clamp value (no-op), there was no MSS option in the SYN, or the
    /// TCP-options walk hit its bounded cap before finding one. Useful
    /// to gauge how often clamps are firing vs being skipped on existing
    /// well-behaved traffic.
    MssClampSkipped = 34,
    /// v0.2.5: fast-path's `bpf_tail_call` into `MUTATION_PROGS[0]`
    /// returned an error (slot empty / invalid). Should be 0 in steady
    /// state; non-zero means `populate_mutation_progs` failed at attach
    /// time. fast_path falls back to XDP_PASS so traffic still flows
    /// (kernel slow path), the chain is fail-safe.
    ErrTailCall = 35,
    /// v0.2.5: finalize couldn't read the per-CPU `MUTATION_CTX`
    /// scratch slot. Shouldn't happen, fast_path always writes before
    /// tail_call. Diagnostic; finalize XDP_PASSes on this error.
    ErrMutationCtx = 36,
    /// ICMPv6 neighbor-discovery message (RFC 4861 types 133-137)
    /// deliberately handed to the kernel instead of fast-pathed.
    ///
    /// NDP mandates a hop limit of 255 and requires receivers to
    /// silently discard NS/NA/RS/RA arriving with anything else
    /// (RFC 4861 §6.1.1, §7.1.1). `forward_success` decrements the hop
    /// limit and rewrites the source MAC, so redirecting NDP would
    /// break neighbor resolution on the segment. IPv4 has no analogue:
    /// ARP is EtherType 0x0806, which never reaches `handle_ipv4`.
    ///
    /// Expected to be non-zero and climbing on any box with a
    /// `local-prefix6`, since that installs the /128s that would
    /// otherwise make host-to-host NDP FIB-eligible.
    PassNdp = 37,
    /// finalize read a `MUTATION_CTX.ip_offset` above `MAX_IP_OFFSET`
    /// (64) and XDP_PASSed a packet fast_path had already mutated
    /// (TTL decremented, MACs rewritten). Should be 0 in steady state
    /// — fast_path only ever writes 14 or 18 — so any non-zero value
    /// means fast_path/finalize disagree about the context layout.
    /// This path previously passed with NO counter at all, making the
    /// half-mutated-frame hazard invisible.
    ErrCtxOffsetRange = 38,
    /// `bpf_redirect_map` failed in finalize after the fast_path
    /// devmap pre-check had passed (entry removed in the microscopic
    /// window between the two, or a kernel-level redirect failure).
    /// The packet XDP_PASSes to the kernel already mutated.
    /// Previously mislabeled as `ErrFibOther`, which made a
    /// redirect-time failure indistinguishable from a FIB-lookup
    /// failure.
    ErrRedirectFailed = 39,
    // --- Phase T: tc-ingress datapath. Append-only. -----------------
    /// Packet entered `tc_fast_path` (bumped IN ADDITION to `RxTotal`,
    /// which both datapaths share). During a mixed canary rollout,
    /// `rx_total - rx_total_tc` attributes traffic to the XDP path.
    RxTotalTc = 40,
    /// Packet forwarded by `tc_finalize` via `bpf_redirect` (bumped in
    /// addition to `FwdOk`). A/B attribution mirror of `RxTotalTc`.
    FwdOkTc = 41,
    // --- FIB destination cache (default-off experiment). Append-only.
    //
    // The three probe outcomes are mutually exclusive per packet, so
    // hit rate = hit / (hit + miss + stale). They are a layer ON TOP
    // of the route-decision counters: a cache-hit packet still bumps
    // `FibHit` (it IS a FIB hit) and `EcmpHashV4/V6` where
    // applicable — cache counters describe the probe, not the verdict.
    /// Cache probe matched (dst equal, generation current); the LPM
    /// walk was skipped.
    FibCacheHit = 42,
    /// Cache enabled but the slot was empty or held a different dst
    /// (collision / cold working set). The LPM walk ran and the slot
    /// was refilled.
    FibCacheMiss = 43,
    /// Slot held the right dst but a stale generation — a route change
    /// invalidated it since fill. Distinct from Miss because the two
    /// have opposite remedies: sustained Stale means BGP churn defeats
    /// the global-generation invalidation; sustained Miss means the
    /// working set outsizes the table (or collisions dominate).
    FibCacheStale = 44,
    // --- Per-hook parse-error attribution. Append-only. -------------
    /// `tc_fast_path` parse failure (bumped IN ADDITION to `ErrParse`,
    /// which both datapaths share) — the `RxTotalTc`/`FwdOkTc` pattern
    /// applied to the error path. Exists because the 2026-08-01
    /// full-scale tc test showed `err_parse` running ~0.18% of tc-path
    /// traffic vs ~zero under XDP, and the shared counter made the
    /// excess unattributable without flipping datapaths. During any
    /// mixed rollout, `err_parse - err_parse_tc` is the XDP share.
    ErrParseTc = 45,
    // --- Which bounds check produced `ErrParseTc`. Append-only.
    //
    // All four producers are the same statement — the bytes I need are
    // not in front of me — and under `cls_bpf` that does NOT mean a
    // runt: `data`..`data_end` spans only the LINEAR part of the skb, so
    // a GRO-coalesced or page-fragmented frame can carry its L3 header
    // outside the window while being perfectly well formed. Splitting
    // them is what turns "0.18% unexplained" into a specific claim, and
    // the split is diagnostic ONLY: no remedy is applied until these
    // say which site fires. See docs/runbooks/tc-datapath.md.
    //
    // Each is bumped IN ADDITION to `ErrParse` and `ErrParseTc`, so the
    // existing two keep their meaning and dashboards keyed on them do
    // not move. The four must sum to `err_parse_tc`.
    /// Shorter than an Ethernet header.
    ErrParseTcL2 = 46,
    /// 802.1Q/ad frame shorter than `EthHdr + VLAN_HDR_LEN`. Only the
    /// INLINE-tag path can reach this; a tag lifted into `vlan_tci` by
    /// the driver never parses bytes.
    ErrParseTcVlan = 47,
    /// Shorter than the IPv4 header at its offset. The arm the
    /// non-linear-skb hypothesis predicts, since L3 sits furthest into
    /// the frame.
    ErrParseTcL3V4 = 48,
    /// Shorter than the IPv6 header at its offset. Separate from the v4
    /// arm because the headers differ in size (40 vs 20), so a linear
    /// window that truncates one may not truncate the other — and if the
    /// counts split by family rather than by depth, the hypothesis is
    /// wrong.
    ErrParseTcL3V6 = 49,
    // --- Destination-MAC check. Append-only. ---------------------------
    /// Allowlist-matched frame whose destination MAC is not one the
    /// router receives on at its ingress port (`RX_MACS`), handed to
    /// the kernel untouched. On a bridge member these are host-to-host
    /// frames the kernel is only bridging, plus every broadcast and
    /// multicast frame; the kernel bridges or delivers them. A subset
    /// of `matched_v4 + matched_v6`. A jump to a large share of it, with
    /// `fwd_ok` falling by as much, means a port's receive MACs are
    /// missing: see docs/runbooks/packetframe-fib.md.
    PassNotForUs = 50,
    // --- Flow-export sampler (`sample.rs`). Append-only. ----------------
    /// Not a counter: packets left before this CPU's next sample. 0 while
    /// the packet in hand is selected and not yet emitted. Hidden from
    /// every counter surface (`metrics::INTERNAL_SLOTS`).
    SampleCountdown = 51,
    /// Not a counter: the generation (high 32 bits) and rate (low 32 bits)
    /// this CPU's countdown was drawn with, carried by the sample it
    /// selects. Rate 0 is sampling off. Hidden like `SampleCountdown`.
    SampleArmed = 52,
    /// Selected packets that reached an emission point: one per sample,
    /// whatever became of it.
    SampleSelected = 53,
    /// Of `sample_selected`, the ones `SAMPLES` had no room for (the
    /// reader is behind): samples the reader never saw.
    SampleEmitFailed = 54,
    // --- Link-local destinations. Append-only. --------------------------
    /// Allowlist-matched frame addressed to the router whose destination
    /// is link-local (169.254.0.0/16, fe80::/10), handed to the kernel
    /// before the FIB lookup. The FIB never holds these, so its default
    /// would otherwise send them out a WAN port; the kernel delivers them
    /// through the device that owns them (a VTI, an HA link). Climbs with
    /// traffic to such devices from fast-path ports; zero elsewhere.
    PassLinkLocal = 55,
}

/// Total counter count. Sizes the `[u64; N]` value of the single-entry
/// `STATS` per-CPU map. New counters bump this; dashboards keying on
/// indices keep working.
pub const STATS_COUNT: u32 = 56;

/// `STATS_COUNT` as usize, for the array-of-counters value type.
pub const STATS_COUNT_USIZE: usize = STATS_COUNT as usize;

/// Pointer to this CPU's counter block, fetched once per program stage
/// via [`stats_base`]. Threaded through the (fully inlined) call chain
/// so counter bumps are plain constant-offset increments instead of
/// one `bpf_map_lookup_elem` helper call each.
pub type StatsPtr = *mut [u64; STATS_COUNT_USIZE];

/// Flag bits for `FpCfg.flags`. Bits 0-1 are the IPv4/IPv6 enable
/// mask (historical, load-bearing for dashboards). Bit 2 is the
/// rvu-nicpf head-shift workaround (SPEC §11.1(c)). Bits 3-4 gate
/// the PacketFrame FIB lookup path (Option F); see `crates/modules/fast-path/src/fib/`.
/// Higher bits reserved for future per-iface or per-driver quirks.
pub const FP_CFG_FLAG_IPV4: u8 = 0b0000_0001;
pub const FP_CFG_FLAG_IPV6: u8 = 0b0000_0010;
pub const FP_CFG_FLAG_HEAD_SHIFT_128: u8 = 0b0000_0100;
/// Enable the PacketFrame FIB lookup path in place of `bpf_fib_lookup()`.
/// The XDP program consults `FIB_V4` / `FIB_V6` LPM tries and the
/// `NEXTHOPS` array instead of calling into the kernel FIB. Set by
/// userspace when `forwarding-mode packetframe-fib` or `compare` is
/// configured.
pub const FP_CFG_FLAG_PACKETFRAME_FIB: u8 = 0b0000_1000;
/// Compare-mode: run both the PacketFrame FIB and kernel-FIB lookups,
/// forward via the kernel result, bump `CompareAgree`/`CompareDisagree`
/// based on whether `(egress_ifindex, dst_mac)` matches. Implies
/// `FP_CFG_FLAG_PACKETFRAME_FIB`; userspace rejects compare-mode without
/// it. Temporary validation mode; removed in Phase 5.
pub const FP_CFG_FLAG_COMPARE_MODE: u8 = 0b0001_0000;
/// At least one `block-prefix` directive is configured, i.e. BLOCK_V4
/// / BLOCK_V6 contain entries worth looking up. Clear (the default
/// deployment) skips one LPM helper call per matched packet. Set by
/// userspace from the config directives; semantics are identical
/// either way because an empty trie can never hit.
pub const FP_CFG_FLAG_BLOCK_PRESENT: u8 = 0b0010_0000;
/// VLAN_RESOLVE has entries (host has VLAN subifs). Clear skips the
/// per-forwarded-packet hash lookup; the egress is then always
/// treated as physical/untagged, which is exactly what an empty map
/// lookup would conclude. Set by userspace after VLAN discovery
/// (populate/reconcile), not from directives.
pub const FP_CFG_FLAG_VLAN_PRESENT: u8 = 0b0100_0000;
/// At least one mss-clamp source is configured (any `mss-clamp`
/// directive: global, per-prefix, or per-iface). Consumed by
/// `finalize` (via `MutationCtx.cfg_flags`) to skip the entire clamp
/// lookup chain for TCP packets when no clamp exists. Reserved here
/// in the same change that gates BLOCK/VLAN so the bit layout is
/// settled; the finalize-side gate lands with the MutationCtx
/// widening.
pub const FP_CFG_FLAG_MSS_CLAMP_PRESENT: u8 = 0b1000_0000;

/// Max prefixes per allowlist trie. Sized generously: SPEC.md §4.5
/// scales to /24-range tries comfortably. `1024` entries covers the
/// reference EFG's single /24 plus headroom for future prefix growth.
const ALLOWLIST_MAX_ENTRIES: u32 = 1024;

/// Max simultaneous redirect targets. Ifindex-keyed, so sized to cover
/// a host's interface count plus transient veth/tunnel churn. `64` is
/// comfortable for any non-container deployment.
const REDIRECT_DEVMAP_MAX_ENTRIES: u32 = 64;

/// Ringbuf size in bytes. Must be a power of two and a multiple of page
/// size; 256 KiB works across 4 KiB and 16 KiB page hosts (some ARM).
const LOG_RINGBUF_BYTES: u32 = 256 * 1024;

/// Max VLAN-subif entries. The reference EFG's agg-switch trunk carries
/// VIDs 1/66/88/99/1337 + 3996..4040, ~50. 256 is headroom.
const VLAN_RESOLVE_MAX_ENTRIES: u32 = 256;

/// Max prefixes per mss-clamp LPM trie. Sized like the allowlist; each
/// `mss-clamp <cidr> [via <iface>] <mtu>` directive becomes one entry.
const MSS_CLAMP_PREFIX_MAX_ENTRIES: u32 = 1024;

/// Max `(ingress ifindex, destination MAC, VID)` entries in `RX_MACS`.
/// A port has its MAC untagged plus one entry per L3 VLAN, two where
/// the VLAN's L3 device has a MAC of its own: on a box whose VLAN
/// devices share the bridge's MAC (UniFi) that is one per VLAN. A port
/// that cannot fit keeps its previous entries and its frames on the
/// missing VLANs take the kernel path.
const RX_MACS_MAX_ENTRIES: u32 = 1024;

/// Max per-egress mss-clamp entries. Sized like the redirect devmap
/// one entry per attached egress iface that has a `mss-clamp via X N`
/// rule. 64 is comfortable for any non-container deployment.
const MSS_CLAMP_IFACE_MAX_ENTRIES: u32 = 64;

// --- PacketFrame FIB map sizes (Option F) -----------------------------------
//
// Sized to accommodate the full IPv4 + IPv6 BGP tables plus headroom.
// Kernel allocates at load time regardless of whether `forwarding-mode
// packetframe-fib` is selected, the maps live in the same ELF. Approximate
// memory cost at defaults: ~50-80 MB v4 + ~40-50 MB v6 + small NH + ECMP.
// Changing `max_entries` requires an ELF rebuild (aya/kernel limitation);
// config-level `fib-v4-max-entries` directives are accepted but documented
// as "rebuild required" in Phase 1.
//
// Phase 1 keeps these empty, the BPF program never reads them while
// `FP_CFG_FLAG_PACKETFRAME_FIB` is clear, so the allocation is all the load
// cost. Phase 3's FibProgrammer populates them.

/// Max IPv4 prefixes in the PacketFrame FIB. 2²¹ = 2 097 152; covers the
/// full DFZ v4 table (~1.2M as of 2026) with substantial headroom.
const FIB_V4_MAX_ENTRIES: u32 = 2_097_152;

/// Max IPv6 prefixes in the PacketFrame FIB. 2²⁰ = 1 048 576; covers the
/// full DFZ v6 table (~230K) with substantial headroom.
const FIB_V6_MAX_ENTRIES: u32 = 1_048_576;

/// Max distinct nexthops. 180K BGP routes typically share a small set
/// of nexthops (one per peer), so 8 192 is ample for any realistic
/// multi-transit + multi-IX topology.
const NEXTHOPS_MAX_ENTRIES: u32 = 8_192;

/// Max ECMP groups. Each group is a deduplicated tuple of nexthop IDs
/// + hash mode; 1 024 covers fan-out well beyond current deployments.
const ECMP_GROUPS_MAX_ENTRIES: u32 = 1_024;

/// Value stored in `vlan_resolve`. Maps an egress VLAN-subif ifindex
/// (the key) to its physical parent + VID so the BPF program can
/// (a) redirect to the physical port and (b) push the right tag.
/// `#[repr(C)]` with explicit 2-byte pad so userspace layout matches.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct VlanResolve {
    pub phys_ifindex: u32,
    pub vid: u16,
    pub _pad: u16,
}

/// Key of `RX_MACS`: a destination MAC the router receives on at one
/// ingress port, on one VLAN (`vid`, 0 for untagged). 12 bytes with no
/// padding, so the stack key the program builds is fully written and
/// matches userspace byte-for-byte.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct RxMacKey {
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub vid: u16,
}

const _: () = assert!(core::mem::size_of::<RxMacKey>() == 12);

/// Value stored in the mss-clamp LPM tries. `mss` is a native u16
/// clamp ceiling; `iface_filter` is an optional egress ifindex
/// constraint (0 = wildcard, matches any egress). `#[repr(C)]` with
/// explicit padding so userspace layout matches byte-for-byte.
///
/// Why a struct rather than a bare u16: lets a single LPM lookup
/// answer both "prefix only" and "prefix + via iface" queries, the
/// XDP path checks `iface_filter == 0 || iface_filter == egress_ifindex`
/// without needing two separate tries. Userspace splats one entry per
/// `mss-clamp <cidr> [via <iface>] <mtu>` directive.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct MssClampValue {
    /// Clamp ceiling, native u16 (host endian). Comparisons with the
    /// wire MSS option value happen after a `from_be_bytes` conversion.
    pub mss: u16,
    pub _pad: u16,
    /// Egress ifindex required for this rule to apply. 0 = match any.
    pub iface_filter: u32,
}

// --- Two-stage datapath: per-CPU mutation context (v0.2.5+) ------------

/// Per-CPU scratch carrying decision state from `fast_path` (XDP, attached
/// to ifaces) to `finalize` (XDP, tail-called by fast_path).
///
/// fast_path writes this immediately before `MUTATION_PROGS.tail_call(0)`;
/// finalize reads it as its first action. The packet itself is preserved
/// across the tail-call by the kernel (`xdp_buff` survives, mutations
/// stick), but locally-computed scalars (FIB-resolved egress, ingress/egress
/// VID, IP-header offset, family discriminator) need this side channel.
///
/// Per-CPU because the NAPI cycle is single-CPU; the read in finalize is
/// guaranteed to see the write in fast_path with no synchronization.
///
/// 20 bytes, naturally aligned, ZERO padding — asserted at compile
/// time below. The no-padding property is load-bearing: any padding
/// gives LLVM's "merge stores" optimization a zero-init block to
/// lower into a `memset` libcall, which the BPF backend emits as a
/// bpf-to-bpf subprogram, tripping the kernel verifier's
///   "tail_calls are not allowed in non-JITed programs with bpf-to-bpf calls"
/// guard on UniFi-style kernels (5.15-ui-cn9670 aarch64). Every field
/// is written individually in `forward_success`; never write this
/// struct wholesale.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct MutationCtx {
    /// FIB-resolved egress (pre-VLAN-resolve). Used by finalize for
    /// VLAN_RESOLVE lookup, MSS_CLAMP_BY_IFACE lookup, and the final
    /// `bpf_redirect_map` call.
    pub egress_ifindex: u32,
    /// Egress VLAN ID (from VLAN_RESOLVE in fast_path; 0 = untagged).
    pub egress_vid: u16,
    /// Ingress VLAN ID (from packet parse; 0 = untagged). Combined with
    /// `egress_vid` drives the four-case VLAN choreography in finalize.
    pub ingress_vid: u16,
    /// Offset (bytes) from `ctx.data()` to the IP header. fast_path
    /// already validated bounds; finalize uses this for mss-clamp's
    /// TCP-header bounds check.
    pub ip_offset: u32,
    /// 1 = IPv4 packet, 0 = IPv6. Determines which IP-header struct
    /// finalize casts to and which MSS_CLAMP map to consult.
    ///
    /// Stored as `u32` (not `u8`) per the no-padding rule above; the
    /// low byte holds the boolean.
    pub is_v4: u32,
    /// Low byte = `FpCfg.flags` as read once at fast_path entry.
    /// Carries the feature-presence bits (notably
    /// `FP_CFG_FLAG_MSS_CLAMP_PRESENT`) across the tail call so
    /// finalize never re-reads the CFG map. u16 so the struct stays
    /// padding-free; upper byte is explicitly zero-stored.
    pub cfg_flags: u16,
    /// `FpCfg.mss_clamp_global` from the same single CFG read; the
    /// clamp chain's final fallback. 0 = unset.
    pub mss_clamp_global: u16,
}

// The layout contract: 20 bytes means no padding (4+2+2+4+4+2+2), so
// LLVM has no zero-block to merge into a memset libcall (see struct
// docs). If a field change reintroduces padding, this fails the build
// instead of the UniFi 5.15 verifier failing the load.
const _: () = assert!(core::mem::size_of::<MutationCtx>() == 20);

// --- PacketFrame FIB value layouts (Option F) -------------------------------

/// Max nexthops in a single ECMP group. The XDP program walks `nh_idx`
/// starting at `hash % nh_count` to find a resolved leg; unrolling
/// must fit the verifier's path budget. 8 is generous for typical
/// multi-path scenarios (anycast DNS, multi-transit) and keeps the
/// unrolled walk small.
pub const MAX_ECMP_PATHS: usize = 8;

/// `FibValue.kind` discriminant: single-nexthop route.
pub const FIB_KIND_SINGLE: u8 = 0;
/// `FibValue.kind` discriminant: ECMP group reference.
pub const FIB_KIND_ECMP: u8 = 1;

/// Value stored in `FIB_V4` / `FIB_V6` LPM tries. Points at either
/// a single nexthop (`NEXTHOPS[idx]`) or an ECMP group
/// (`ECMP_GROUPS[idx]`). 8 bytes, single aligned write from
/// userspace is torn-read-free.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FibValue {
    /// `FIB_KIND_SINGLE` or `FIB_KIND_ECMP`.
    pub kind: u8,
    pub _pad: [u8; 3],
    /// Index into `NEXTHOPS` (kind=Single) or `ECMP_GROUPS` (kind=Ecmp).
    pub idx: u32,
}

/// `NexthopEntry.state` discriminants.
pub const NH_STATE_INCOMPLETE: u8 = 0;
pub const NH_STATE_RESOLVED: u8 = 1;
pub const NH_STATE_STALE: u8 = 2;
pub const NH_STATE_FAILED: u8 = 3;

/// `NexthopEntry.family` discriminants.
pub const NH_FAMILY_V4: u8 = 4;
pub const NH_FAMILY_V6: u8 = 6;

/// Seqlock-protected nexthop record. 28 bytes, `#[repr(C)]` with
/// explicit padding so the layout matches userspace byte-for-byte.
/// Writer (userspace) flips `seq` odd, writes the rest, flips `seq`
/// to `(odd+1)` even. Reader (XDP) reads `seq` before + after the
/// field reads; mismatch or odd-value retries up to 4 times, then
/// returns `NoNeigh` (treat as incomplete). Bounded retry keeps
/// the verifier happy.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct NexthopEntry {
    /// Sequence counter. Even = stable, odd = write in progress.
    /// Writer: `seq |= 1`, fence, write fields, fence, `seq = (seq | 1) + 1`.
    pub seq: u32,
    /// Egress interface ifindex. For VLAN-subif nexthops the XDP
    /// redirect-path still consults `VLAN_RESOLVE` to swap this for
    /// the phys parent + push the recorded VID (SPEC §4.7) — unless
    /// `pin_vid != 0`, in which case this is already the physical
    /// bridge-member port the FDB placed the nexthop MAC behind.
    pub ifindex: u32,
    /// Destination MAC (nexthop's MAC).
    pub dst_mac: [u8; 6],
    /// FDB-pinned egress VID (v0.2.9). 0 = not pinned: normal
    /// `VLAN_RESOLVE` resolution applies. Non-zero: `ifindex` is the
    /// physical port, tag with this VID, skip `VLAN_RESOLVE`. Written
    /// under the same seqlock as every other field, so pin/unpin
    /// transitions are atomic with the ifindex they describe.
    /// Occupies former `_pad0`, so entry size and every other field
    /// offset are unchanged.
    pub pin_vid: u16,
    /// Source MAC (egress iface MAC).
    pub src_mac: [u8; 6],
    pub _pad1: [u8; 2],
    /// One of `NH_STATE_*`.
    pub state: u8,
    /// One of `NH_FAMILY_V4` / `NH_FAMILY_V6`.
    pub family: u8,
    /// Optional per-peer identifier used by the BMP RouteSource for
    /// scoped withdrawals. Zero means "unset." XDP does not consult
    /// this; it's userspace bookkeeping stored alongside the entry
    /// for diagnostic clarity.
    pub bmp_peer_hint: [u8; 2],
}

/// ECMP group: a set of `NEXTHOPS` indices with a per-group hash
/// policy. Unused slots in `nh_idx` are `u32::MAX`. 36 bytes.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct EcmpGroup {
    /// `3`, `4`, or `5`, the tuple width the XDP program hashes on
    /// for this group. 3 = (src IP, dst IP, proto); 4 = + one port;
    /// 5 = + src port + dst port. Non-TCP/UDP + ICMP + fragments
    /// fall back to 3 regardless.
    pub hash_mode: u8,
    /// Number of live entries in `nh_idx` (1..=MAX_ECMP_PATHS).
    pub nh_count: u8,
    pub _pad: [u8; 2],
    /// Indices into `NEXTHOPS`. Unused slots = `u32::MAX`.
    pub nh_idx: [u32; MAX_ECMP_PATHS],
}

/// Runtime-tunable FIB parameters. One-entry array; userspace writes
/// index 0. Separate from `FpCfg` so FIB-specific knobs can evolve
/// without touching the core fast-path config struct (SPEC §4.5
/// `FpCfg` stability constraint).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FpFibCfg {
    /// Default ECMP hash mode for groups that don't carry a per-group
    /// override. `3`, `4`, or `5`.
    pub default_hash_mode: u8,
    pub _pad: [u8; 3],
    /// Layout version. `0` = Phase 1 layout. Userspace rejects loads
    /// on mismatch.
    pub version: u32,
}

impl FpFibCfg {
    pub const VERSION_V1: u32 = 0;
    pub const DEFAULT_HASH_MODE: u8 = 5;

    pub const fn default() -> Self {
        Self {
            default_hash_mode: Self::DEFAULT_HASH_MODE,
            _pad: [0; 3],
            version: Self::VERSION_V1,
        }
    }
}

// --- Maps ---------------------------------------------------------------

/// One byte per family selects the trie, a known miss or a prefix slot.
/// Never update a multi-word prefix under a reader (including on SIGHUP).
#[map]
pub static ALLOW_MODE: Array<u8> = Array::with_max_entries(2, 0);

#[map]
pub static ALLOW_PREFIX: Array<crate::allow::Prefix> = Array::with_max_entries(256, 0);

/// IPv4 allowlist, src-or-dst match (SPEC §4.2). Key is
/// `{prefix_len: u32, addr: [u8;4]}` via `LpmTrie`'s `Key<T>`.
/// Value is the truthiness byte; only presence is consulted.
#[map]
pub static ALLOW_V4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(ALLOWLIST_MAX_ENTRIES, 0);

/// IPv6 allowlist. Same semantics, 16-byte address.
#[map]
pub static ALLOW_V6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(ALLOWLIST_MAX_ENTRIES, 0);

/// v0.2.1 issue #33: IPv4 destination block list. Matched packets
/// whose dst falls in this LPM trie return `XDP_DROP` (counter
/// `BogonDropped` bumped). Empty by default, operator opts in by
/// declaring `block-prefix <cidr>` lines in config. Sized the same
/// as the allowlist; expected entries are a handful of bogon ranges
/// (RFC 1918, CGNAT, test-net) so 1024 is generous.
#[map]
pub static BLOCK_V4: LpmTrie<[u8; 4], u8> = LpmTrie::with_max_entries(ALLOWLIST_MAX_ENTRIES, 0);

/// IPv6 destination block list. Same semantics. Currently unused by
/// any common config; ULA (`fc00::/7`) is the obvious entry point but
/// most operators will leave this empty.
#[map]
pub static BLOCK_V6: LpmTrie<[u8; 16], u8> = LpmTrie::with_max_entries(ALLOWLIST_MAX_ENTRIES, 0);

/// Runtime flags. One-entry array; userspace writes index 0.
#[map]
pub static CFG: Array<FpCfg> = Array::with_max_entries(1, 0);

/// Per-CPU counters (SPEC §4.6). Userspace aggregates across CPUs.
///
/// **Shape (v0.2.8+):** a single-entry per-CPU array whose value is
/// the whole `[u64; STATS_COUNT]` block, not `STATS_COUNT` separate
/// u64 entries. The old shape cost one `bpf_map_lookup_elem` helper
/// call per counter bump — 4-6 per forwarded packet; the block shape
/// costs one lookup per program stage and plain constant-offset
/// increments after that. Counter *indices and semantics are
/// unchanged* (`StatIdx` discriminants are the array offsets), so the
/// CLI/metrics surface is byte-identical. Only raw `bpftool map dump`
/// consumers see the new one-key layout.
#[map]
pub static STATS: PerCpuArray<[u64; STATS_COUNT_USIZE]> = PerCpuArray::with_max_entries(1, 0);

/// Debug event ringbuf (SPEC §3.7). Kept small in v0.1; structured
/// event type lands with the reconfigure flow in PR #6.
#[map]
pub static LOG: RingBuf = RingBuf::with_byte_size(LOG_RINGBUF_BYTES, 0);

/// Redirect target devmap (SPEC §4.5). Hash-keyed by ifindex so size
/// doesn't scale with the host's highest ifindex, matters on container
/// hosts with sparse, high ifindex numbers.
#[map]
pub static REDIRECT_DEVMAP: DevMapHash =
    DevMapHash::with_max_entries(REDIRECT_DEVMAP_MAX_ENTRIES, 0);

/// VLAN-subif → (phys_ifindex, vid) lookup (SPEC §4.5, §4.7). Consulted
/// after `bpf_fib_lookup` returns a subif ifindex: if present, the
/// program redirects to the physical parent and pushes the recorded
/// VID; if absent, the target is treated as physical/untagged.
#[map]
pub static VLAN_RESOLVE: HashMap<u32, VlanResolve> =
    HashMap::with_max_entries(VLAN_RESOLVE_MAX_ENTRIES, 0);

/// Destination MACs the router receives on, per ingress port and VLAN:
/// the port's own MAC for a plain port; its bridge's plus the bridge's
/// VLAN L3 devices' for a bridge member, each on the VLANs it has an L3
/// device for (`packetframe_common::topology::receive_vlan_macs`); on a
/// bridge that filters by VLAN, on the VIDs its tables admit from the
/// port and pass up (`BridgeVlans`). An attached bond's
/// entries are keyed on each slave's ifindex as well, since that is the
/// `ingress_ifindex` native XDP on a bond reports. A matched frame whose
/// `(ingress ifindex, dst MAC, ingress VID)` is absent is not one the
/// kernel would route and is XDP_PASSed untouched (`PassNotForUs`). A
/// port with no entries therefore passes everything, which is the kernel
/// path and always correct; userspace fills the map before any XDP
/// attach and follows changes from the redirect-target watcher. The
/// value is unused.
#[map]
pub static RX_MACS: HashMap<RxMacKey, u8> = HashMap::with_max_entries(RX_MACS_MAX_ENTRIES, 0);

/// IPv4 mss-clamp policy by src-or-dst prefix (v0.2.4+). XDP looks up
/// the packet's src first, then dst, mirroring `allow-prefix` semantics.
/// Each hit's `iface_filter` is checked against the resolved egress
/// ifindex (0 = wildcard). Empty by default; populated only when the
/// operator declares `mss-clamp <cidr> [via <iface>] <mtu>` lines.
#[map]
pub static MSS_CLAMP_V4: LpmTrie<[u8; 4], MssClampValue> =
    LpmTrie::with_max_entries(MSS_CLAMP_PREFIX_MAX_ENTRIES, 0);

/// IPv6 mss-clamp policy by src-or-dst prefix.
#[map]
pub static MSS_CLAMP_V6: LpmTrie<[u8; 16], MssClampValue> =
    LpmTrie::with_max_entries(MSS_CLAMP_PREFIX_MAX_ENTRIES, 0);

/// Per-egress mss-clamp value (v0.2.4+). Keyed by FIB-resolved egress
/// ifindex (pre-VLAN-resolve, so the operator's `mss-clamp via eth2.66`
/// keys on the subif ifindex if that's what FIB returned). Value is
/// the clamp ceiling as a native u16. Hash-keyed so high ifindex values
/// don't waste memory.
#[map]
pub static MSS_CLAMP_BY_IFACE: HashMap<u32, u16> =
    HashMap::with_max_entries(MSS_CLAMP_IFACE_MAX_ENTRIES, 0);

// --- Two-stage datapath maps (v0.2.5+) ---------------------------------

/// Per-CPU scratch carrying decision state from `fast_path` to `finalize`
/// across `bpf_tail_call`. Single-element array; fast_path writes index 0
/// before `tail_call`, finalize reads index 0 as its first action. Per-
/// CPU avoids contention; NAPI cycle is single-CPU so the read sees the
/// most recent write.
#[map]
pub static MUTATION_CTX: PerCpuArray<MutationCtx> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU scratch buffer for `bpf_fib_lookup` calls. Per-CPU array
/// elements are pre-zeroed at map creation by the kernel and remain
/// accessible at a stable address, fast_path writes the input fields
/// (family, l4_protocol, sport/dport, addrs, etc.), the kernel helper
/// fills `smac`/`dmac` on success, and the value persists per-CPU
/// between calls.
///
/// Why per-CPU map instead of stack: a stack-allocated `bpf_fib_lookup`
/// triggers LLVM's "merge stores" optimization on the unwritten union
/// trailing bytes (`__bindgen_anon_3.ipv6_src[1..4]` in the IPv4 path,
/// `__bindgen_anon_5.tbid`, etc.), which then lowers into a `memset`
/// libcall, emitted by the BPF backend as a separate bpf-to-bpf
/// subprogram. Combined with `bpf_tail_call`, that violates the kernel
/// verifier's
///   "tail_calls are not allowed in non-JITed programs with bpf-to-bpf calls"
/// guard on UniFi-style kernels (5.15-ui-cn9670 aarch64) where
/// `bpf_jit_supports_subprog_tailcalls()` returns false. Moving the
/// scratch struct to a per-CPU map sidesteps stack init entirely:
/// fast_path's only writes are to fields the kernel reads (family,
/// addrs, etc.), with no zero-padded blocks for LLVM to coalesce.
#[map]
pub static FIB_LOOKUP_SCRATCH: PerCpuArray<bpf_fib_lookup> = PerCpuArray::with_max_entries(1, 0);

/// Tail-call jump table (v0.2.5+). fast_path tail_calls into slot 0 after
/// classification + L2/TTL mutations. Slot 0 holds `finalize` today.
/// Sized for 8 future stages (chained finalizers, alternate clamp
/// strategies, future packet transforms), slot count is BPF-load-time-
/// fixed, so headroom here is cheap.
///
/// Tail-call into an empty slot returns an error to the caller; fast_path
/// handles this by bumping `ErrTailCall` and returning XDP_PASS so traffic
/// fails open to kernel slow-path rather than getting blackholed.
#[map]
pub static MUTATION_PROGS: ProgramArray = ProgramArray::with_max_entries(8, 0);

// --- tc-ingress datapath maps (Phase T) ---------------------------------

/// Tail-call table for the tc datapath. Separate from MUTATION_PROGS
/// because the kernel binds a PROG_ARRAY to one owner program type on
/// first use — sched_cls cannot tail-call through the XDP-owned array.
/// Slot 0 holds `tc_finalize`; same fail-open contract as the XDP
/// table (empty slot → `ErrTailCall` + TC_ACT_OK to kernel slow path).
#[map]
pub static TC_MUTATION_PROGS: ProgramArray = ProgramArray::with_max_entries(8, 0);

/// Redirect-target membership for the tc datapath: keyed and valued by
/// ifindex, mirroring REDIRECT_DEVMAP (devmap types are XDP-only and
/// unusable from sched_cls). Load-bearing for the §11.13 pristine-
/// packet invariant: `bpf_redirect()` cannot pre-check — it always
/// "succeeds" in-program and a bad ifindex DROPS the skb after return
/// — so tc_fast_path consults this map BEFORE any mutation, exactly
/// like the XDP devmap pre-check. Userspace populates it from the same
/// `enumerate_redirect_targets()` walk that fills REDIRECT_DEVMAP.
#[map]
pub static TC_REDIRECT_TARGETS: HashMap<u32, u32> =
    HashMap::with_max_entries(REDIRECT_DEVMAP_MAX_ENTRIES, 0);

// --- PacketFrame FIB maps (Option F, Phase 1) -------------------------------
//
// These maps are declared and sized in Phase 1 but neither read nor
// written by the XDP program until Phase 1 Slice 1B gates the PacketFrame FIB
// lookup path on `FP_CFG_FLAG_PACKETFRAME_FIB`. Phase 3 wires up the
// FibProgrammer that populates them from BMP.

/// IPv4 PacketFrame FIB. Keyed by `{prefixlen, addr[4]}`; value is a
/// `FibValue` pointing at `NEXTHOPS` (Single) or `ECMP_GROUPS` (Ecmp).
#[map]
pub static FIB_V4: LpmTrie<[u8; 4], FibValue> = LpmTrie::with_max_entries(FIB_V4_MAX_ENTRIES, 0);

/// IPv6 PacketFrame FIB. Same semantics, 128-bit address key.
#[map]
pub static FIB_V6: LpmTrie<[u8; 16], FibValue> = LpmTrie::with_max_entries(FIB_V6_MAX_ENTRIES, 0);

/// Nexthop cache. Seqlock-protected `NexthopEntry` per ID. The FIB
/// trie values hold indices into this array; 180K routes sharing a
/// dozen peers means neighbor churn updates a dozen entries, not
/// 180K trie entries.
#[map]
pub static NEXTHOPS: Array<NexthopEntry> = Array::with_max_entries(NEXTHOPS_MAX_ENTRIES, 0);

/// ECMP groups. Each entry holds up to `MAX_ECMP_PATHS` nexthop IDs
/// and a per-group hash mode. Userspace deduplicates groups by
/// signature (same set of NHs + same hash_mode → same group ID).
#[map]
pub static ECMP_GROUPS: Array<EcmpGroup> = Array::with_max_entries(ECMP_GROUPS_MAX_ENTRIES, 0);

/// FIB-specific runtime config. One-entry array; userspace writes
/// index 0. Separate from `CFG` to avoid evolving `FpCfg`.
#[map]
pub static FIB_CONFIG: Array<FpFibCfg> = Array::with_max_entries(1, 0);

// --- FIB destination cache (default-off experiment) ----------------------
//
// A direct-mapped per-CPU cache in front of the FIB LPM tries. The
// tries hold a full BGP table, so a production lookup is a deep
// DRAM-bound walk (~1.2 µs/pkt measured on cn9670); the cache converts
// repeat destinations into one array probe. Design constraints:
//
// - The cached value is the FibValue (kind + idx), NEVER the resolved
//   nexthop tuple: the per-packet seqlock read and the ECMP 5-tuple
//   hash run unchanged on hits, so neighbor churn requires no
//   invalidation and per-flow ECMP placement is preserved bit-for-bit.
// - Key is the full /32 (v4) or /128 (v6) destination — FibValue does
//   not record the matched prefix length, so no coarser key is sound.
// - Direct-mapped PerCpuArray, not an LRU map: no LRU type is proven
//   on the 5.15-ui verifier, LRU insert is an alloc-under-spinlock
//   helper call per miss, and under adversarial dst spray LRU degrades
//   to eviction-list thrash (the failure mode that killed the Linux
//   route cache) while direct-mapped degrades to baseline-plus-two-
//   helper-calls. Collisions simply overwrite.
// - Invalidation is a global generation stamped into each entry at
//   fill: the FibProgrammer bumps `FIB_CACHE_CFG.generation` on every
//   LPM mutation, logically flushing the whole cache; it refills at
//   line rate. Generation 0 is RESERVED (never valid): kernel
//   zero-init means an untouched slot is `{dst:0, generation:0}`, so
//   no false hit is possible for any dst under any live generation —
//   no init pass needed.
// - No negative caching: LPM misses are not cached (rare under a full
//   table, and a stale negative entry is a blackhole-shaped bug).
//
// All-u32 fields: zero padding by construction (compile-time asserted)
// and field-by-field stores — the MutationCtx anti-memset discipline.

/// v4 cache entry. 24 bytes, zero padding (the `_pad` field is
/// explicit and stored, keeping the anti-memset discipline intact
/// under the u64 alignment).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FibCacheEntryV4 {
    /// Destination address, native-endian word of the wire bytes.
    pub dst: u32,
    /// `FibValue.kind` widened to u32 (avoids u8-plus-padding stores).
    pub kind: u32,
    /// `FibValue.idx`.
    pub idx: u32,
    /// Explicit padding; always stored as 0.
    pub _pad: u32,
    /// `FIB_CACHE_CFG.generation` at fill time. 0 = never filled.
    /// u64: at one bump per route mutation, wrap is unreachable in any
    /// deployment lifetime, so a slot never revisited across a full
    /// generation cycle can never see its stale stamp become live
    /// again (the u32 flaw review round 3 caught).
    pub generation: u64,
}
const _: () = assert!(core::mem::size_of::<FibCacheEntryV4>() == 24);

/// v6 cache entry. 32 bytes, zero padding by construction.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FibCacheEntryV6 {
    /// Destination address as 4 native-endian words of the wire bytes.
    pub dst: [u32; 4],
    pub kind: u32,
    pub idx: u32,
    pub generation: u64,
}
const _: () = assert!(core::mem::size_of::<FibCacheEntryV6>() == 32);

/// Cache control: enable flag + current generation. One entry, sole
/// writer is the userspace FibProgrammer task (the enable directive
/// travels to it over the programmer's command channel — reconcile
/// never touches this map, keeping the programmer/reconcile writer
/// domains disjoint). Kernel zero-init = disabled.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct FibCacheCfg {
    /// 0 = off (default), 1 = on.
    pub enabled: u32,
    /// Explicit padding; always written as 0.
    pub _pad: u32,
    /// Current generation. 0 reserved (never issued), so a zeroed
    /// entry can never match. u64 — see `FibCacheEntryV4::generation`.
    pub generation: u64,
}
const _: () = assert!(core::mem::size_of::<FibCacheCfg>() == 16);

/// v4 slot count. Power of two (the probe masks with N-1). Memory:
/// 65_536 × 24 B × nr_cpus (≈28 MB on an 18-core cn9670) — sized so a
/// per-CPU working set in the tens of thousands of destinations keeps
/// collision churn low at ~36 kpps/CPU.
pub const FIB_CACHE_V4_ENTRIES: u32 = 65_536;
/// v6 slot count. Smaller: v6 traffic share is materially lower on the
/// target deployments. 16_384 × 32 B × nr_cpus ≈ 9 MB.
pub const FIB_CACHE_V6_ENTRIES: u32 = 16_384;

#[map]
pub static FIB_CACHE_V4: PerCpuArray<FibCacheEntryV4> =
    PerCpuArray::with_max_entries(FIB_CACHE_V4_ENTRIES, 0);

#[map]
pub static FIB_CACHE_V6: PerCpuArray<FibCacheEntryV6> =
    PerCpuArray::with_max_entries(FIB_CACHE_V6_ENTRIES, 0);

#[map]
pub static FIB_CACHE_CFG: Array<FibCacheCfg> = Array::with_max_entries(1, 0);

// --- Flow-export sampler (`sample.rs`) ---------------------------------

/// The sampler's configuration. Written only by flow-export; the zeroed
/// value (no `module flow-export`) is rate 0, sampling off.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SampleCfg {
    /// The rate (low 32 bits: mean packets per sample, 0 off) and
    /// flow-export's generation for it (high 32 bits). One aligned word,
    /// read in one load: userspace replaces the value with a plain copy,
    /// and a rate must never be paired with another rate's generation.
    pub rate_generation: u64,
    /// Packet bytes copied after each record, from the frame's start.
    pub header_bytes: u32,
    pub _pad: u32,
}

/// What each `SAMPLES` record begins with; `captured` packet bytes
/// follow it. 40 bytes in u32 words or wider, so every store is one
/// register wide and none is zero-merge bait.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SampleRecord {
    pub ktime_ns: u64,
    /// The generation and rate this sample was selected at (`SampleArmed`),
    /// not the current `SAMPLE_CFG`.
    pub generation: u32,
    pub rate: u32,
    pub ingress_ifindex: u32,
    /// The port a redirect was decided for; 0 when the packet was not
    /// redirected.
    pub egress_ifindex: u32,
    /// The packet's length as the program saw it (tc: without an
    /// offloaded VLAN tag).
    pub frame_len: u32,
    pub captured: u32,
    /// `path | disposition << 8 | vlan_present << 16`.
    pub meta: u32,
    /// tc only: `vlan_tci | vlan_proto << 16`, host order, for an
    /// offloaded tag; 0 otherwise.
    pub vlan: u32,
}

const _: () = assert!(core::mem::size_of::<SampleRecord>() == 40);

#[map]
pub static SAMPLE_CFG: Array<SampleCfg> = Array::with_max_entries(1, 0);

/// Packet bytes a sample can carry: `header-bytes`' ceiling.
pub const SAMPLE_BYTES_MAX: usize = 256;

/// One `SAMPLES` record, reserved in the ring and filled in place: the
/// record, then `rec.captured` packet bytes. A reservation is not zeroed,
/// so the bytes past `captured` are what the ring last held there (an
/// earlier sample's): readers take `captured` and no more.
#[repr(C)]
pub struct SampleEvent {
    pub rec: SampleRecord,
    pub bytes: [u8; SAMPLE_BYTES_MAX],
}

const _: () = assert!(core::mem::size_of::<SampleEvent>() == 296);

/// 16 MiB, a power-of-two multiple of every page size (4K, 16K, 64K):
/// about 55,000 samples, which at the 1:100 floor is 400 ms of ten
/// million packets a second, against a reader that drains every 100 ms.
const SAMPLE_RING_BYTES: u32 = 16 << 20;

/// The samples, for flow-export: one ring every CPU reserves in. A BPF
/// ring buffer rather than a perf event array, because on a kernel built
/// without CONFIG_BPF_EVENTS (UniFi's) `bpf_perf_event_output` fails every
/// call, while the ring buffer is BPF core. A full ring refuses the
/// reservation, counted `SampleEmitFailed`.
#[map]
pub static SAMPLES: RingBuf = RingBuf::with_byte_size(SAMPLE_RING_BYTES, 0);

// --- Stat increment helpers ----------------------------------------------

/// Fetch this CPU's counter block. Called exactly once per program
/// stage (`fast_path` and `finalize` each need their own, the pointer
/// cannot cross the tail call); the result is threaded through the
/// inlined call chain as a scalar register argument.
///
/// `None` is unreachable in practice (index 0 of a 1-entry per-CPU
/// array always exists); callers fail open to `XDP_PASS`.
#[inline(always)]
pub fn stats_base() -> Option<StatsPtr> {
    STATS.get_ptr_mut(0)
}

/// Bump the counter at `idx` by 1 within a block fetched via
/// [`stats_base`]. Compiles to a constant-offset load/add/store on the
/// map-value pointer — no helper call. `wrapping_add` (not saturating,
/// which costs a compare+select per bump): u64 wrap is unreachable for
/// packet counters.
#[inline(always)]
pub fn bump(stats: StatsPtr, idx: StatIdx) {
    let i = idx as usize;
    // SAFETY: `stats` came from `stats_base()` (a bounds-checked map
    // value pointer valid for the whole program run, per-CPU so no
    // concurrent writer), and `i < STATS_COUNT_USIZE` by construction
    // of the `StatIdx` enum. Non-atomic RMW is correct because
    // PerCpuArray serializes per-CPU.
    unsafe {
        (*stats)[i] = (*stats)[i].wrapping_add(1);
    }
}
