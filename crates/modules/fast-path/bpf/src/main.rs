//! PacketFrame fast-path BPF program (SPEC.md §4.4 + §4.7).
//!
//! Parses Ethernet (optionally one 802.1Q tag), IPv4 or IPv6, consults
//! the allowlist (src-or-dst match, §4.2), passes any frame not
//! addressed to one of the ingress port's receive MACs, calls `bpf_fib_lookup`,
//! rewrites L2 + TTL, performs any required VLAN push / pop / rewrite
//! per §4.7, and redirects via `bpf_redirect_map`. All counters in
//! [`maps::StatIdx`] are bumped per SPEC.md §4.6. Dry-run mode
//! (cfg.dry_run=1) returns `XDP_PASS` after matched-counter bumps but
//! performs no rewrites.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{
        bpf_fib_lookup, xdp_action, BPF_FIB_LKUP_RET_BLACKHOLE, BPF_FIB_LKUP_RET_FRAG_NEEDED,
        BPF_FIB_LKUP_RET_NO_NEIGH, BPF_FIB_LKUP_RET_PROHIBIT, BPF_FIB_LKUP_RET_SUCCESS,
        BPF_FIB_LKUP_RET_UNREACHABLE,
    },
    helpers::{bpf_fib_lookup as fib_lookup_helper, bpf_xdp_adjust_head, bpf_xdp_adjust_tail},
    macros::xdp,
    maps::lpm_trie::Key,
    programs::XdpContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::{IpProto, Ipv4Hdr, Ipv6Hdr},
};

mod datapath;
mod fib;
mod finalize;
mod maps;
mod sample;
mod tc;

use datapath::{
    bump_match_subset, bytes_to_u32x4, decrement_ipv4_ttl, decrement_ipv6_hop_limit, icmpv6_type,
    is_link_local_v4, is_link_local_v6, l4_ports,
};
use maps::{
    bump, stats_base, RxMacKey, StatIdx, StatsPtr, ALLOW_V4, ALLOW_V6, BLOCK_V4, BLOCK_V6, CFG,
    FIB_LOOKUP_SCRATCH, FP_CFG_FLAG_BLOCK_PRESENT, FP_CFG_FLAG_COMPARE_MODE,
    FP_CFG_FLAG_HEAD_SHIFT_128, FP_CFG_FLAG_PACKETFRAME_FIB, FP_CFG_FLAG_VLAN_PRESENT,
    MUTATION_CTX, MUTATION_PROGS, REDIRECT_DEVMAP, RX_MACS, VLAN_RESOLVE,
};

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

// IANA protocol numbers, materialized as u8 from the `IpProto` enum
// (`#[repr(u8)]`). network-types 0.2.0 changed `Ipv4Hdr.proto` and
// `Ipv6Hdr.next_hdr` from `IpProto` to raw `u8`, so we match against
// these instead of enum variants.
const PROTO_TCP: u8 = IpProto::Tcp as u8;
const PROTO_UDP: u8 = IpProto::Udp as u8;
const PROTO_ICMPV6: u8 = IpProto::Ipv6Icmp as u8;

/// ICMPv6 neighbor-discovery message types (RFC 4861 §4): Router
/// Solicitation (133), Router Advertisement (134), Neighbor Solicitation
/// (135), Neighbor Advertisement (136), Redirect (137). All four of the
/// first are hop-limit-255 messages whose receivers discard anything
/// else; Redirect is likewise link-scoped. Contiguous, so the check is a
/// range compare.
const ICMPV6_ND_TYPE_MIN: u8 = 133;
const ICMPV6_ND_TYPE_MAX: u8 = 137;

/// Sentinel u16 representing "no VLAN" in the VID-passing API below.
/// 802.1Q reserves VID 0 for priority-only tagging, so `vid == 0`
/// means absent from the fast-path's perspective. Using a single u16
/// instead of `Option<u16>` keeps the value in one register across
/// function-call boundaries, the verifier chokes on Option<u16>
/// because the inner-value register is uninitialized on the None
/// branch, failing with `Rn !read_ok` after argument spills.
const VLAN_NONE: u16 = 0;

/// One 802.1Q tag. 4 bytes: TPID (next header after eth src/dst) is
/// already known = 0x8100, then the TCI (PCP:3 | DEI:1 | VID:12), then
/// the inner ethertype. Laid out packed since the tag sits directly
/// after the MAC pair with no padding.
#[repr(C, packed(1))]
struct VlanTag {
    tci: [u8; 2],
    inner_ether_type: u16,
}
const VLAN_HDR_LEN: usize = 4;

#[xdp]
pub fn fast_path(ctx: XdpContext) -> u32 {
    // Single STATS lookup for this whole program stage; every counter
    // bump below is a constant-offset increment on this pointer. The
    // `None` branch is unreachable (index 0 of a 1-entry per-CPU array
    // always exists); fail open so traffic falls to the kernel.
    let stats = match stats_base() {
        Some(s) => s,
        None => return xdp_action::XDP_PASS,
    };
    bump(stats, StatIdx::RxTotal);

    // Single CFG read for the whole stage. Prior versions re-read
    // CFG.get(0) once per flag test (head-shift, dry-run, packetframe-fib,
    // compare — four opaque bpf_map_lookup_elem calls per packet that
    // LLVM cannot CSE); the three scalars now travel in registers.
    // `mss_clamp_global` rides along so `forward_success` can stash it
    // (plus the flags byte) in MUTATION_CTX for finalize, which then
    // never reads CFG at all. Absent map (never happens; userspace
    // populates before attach) degrades to "no flags, no dry-run",
    // matching the old per-call `unwrap_or(false)` defaults.
    let (cfg_flags, dry_run, mss_clamp_global) = match CFG.get(0) {
        Some(c) => (c.flags, c.dry_run != 0, c.mss_clamp_global),
        None => (0u8, false, 0u16),
    };

    // Pre-parse workaround for the pre-Linux-v6.8 rvu-nicpf XDP path
    // bug (SPEC §11.1(c)). The driver passes
    // `xdp_prepare_buff(&xdp, hard_start, data - hard_start, seg_size, false)`
    // with `data` pointing at `buffer_start`, 128 bytes before the
    // actual packet, so `xdp->data` is headroom and `xdp->data_end`
    // is `seg_size` bytes past `buffer_start`, which cuts off the
    // last 128 bytes of the frame. Rebalance both pointers: skip 128
    // bytes of leading headroom and extend the tail 128 bytes to
    // expose the full frame. Upstream commit `04f647c8e456` (Linux
    // v6.8) fixes this; the workaround is a no-op there because the
    // operator leaves the flag clear.
    //
    // Scoped behind a CFG flag so correct drivers pay zero runtime
    // cost. Userspace sets the flag per attach iface's driver
    // (§11.12 compat matrix).
    if cfg_flags & FP_CFG_FLAG_HEAD_SHIFT_128 != 0 {
        let rc = unsafe { bpf_xdp_adjust_head(ctx.ctx as *mut _, 128) };
        if rc != 0 {
            bump(stats, StatIdx::ErrHeadShift);
            return xdp_action::XDP_PASS;
        }
        // `adjust_tail(+128)` can fail if the current frame is close
        // to `xdp->frame_sz`, unlikely on rvu-nicpf (rbsize is 2048+)
        // for MTU-sized traffic. `XDP_PASS` on failure preserves the
        // invariant that the kernel never sees a frame the fast path
        // has half-mutated (SPEC §11.13).
        let rc = unsafe { bpf_xdp_adjust_tail(ctx.ctx as *mut _, 128) };
        if rc != 0 {
            bump(stats, StatIdx::ErrHeadShift);
            return xdp_action::XDP_PASS;
        }
    }

    // After the head shift, whose failures leave the frame unreadable:
    // every packet counted from here reaches an emission point.
    sample::tick(stats);

    let action = match try_fast_path(&ctx, stats, cfg_flags, dry_run, mss_clamp_global) {
        Ok(action) => action,
        Err(()) => {
            bump(stats, StatIdx::ErrParse);
            xdp_action::XDP_PASS
        }
    };
    // A forwarded packet was emitted in `forward_success`; this catches
    // everything else, a failed tail call's pass included (the latch
    // makes it a no-op there).
    let disposition = if action == xdp_action::XDP_DROP {
        sample::DISPOSITION_DROP
    } else {
        sample::DISPOSITION_PASS
    };
    sample_xdp(&ctx, stats, disposition, 0);
    action
}

/// Emit the packet in hand if it is selected (`sample.rs`).
#[inline(always)]
fn sample_xdp(ctx: &XdpContext, stats: StatsPtr, disposition: u32, egress_ifindex: u32) {
    if !sample::pending(stats) {
        return;
    }
    let (start, end) = (ctx.data(), ctx.data_end());
    sample::emit(
        stats,
        (end - start) as u32,
        unsafe { (*ctx.ctx).ingress_ifindex },
        egress_ifindex,
        sample::PATH_XDP | disposition << 8,
        0,
        |dst, want| sample::copy_frame(start, end, dst, want),
    );
}

/// Returns Err(()) on bounds-check failure (always counted as
/// `err_parse` → `XDP_PASS`), Ok(action) for everything else.
#[inline(always)]
fn try_fast_path(
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    dry_run: bool,
    mss_clamp_global: u16,
) -> Result<u32, ()> {
    let eth: *mut EthHdr = ptr_mut_at(ctx, 0)?;
    let outer_ether = unsafe { (*eth).ether_type };

    // 802.1Q ingress parse (SPEC §4.4 step 2). Step past exactly one
    // tag; QinQ is out of scope for v0.1 (§11.6). For `outer_ether ==
    // 0x8100` on our LE host, the enum discriminant is `Ieee8021q as
    // u16 = 0x0081`.
    let (inner_ether, ip_offset, ingress_vid) = if outer_ether == EtherType::Ieee8021q as u16
        || outer_ether == EtherType::Ieee8021ad as u16
    {
        let vlan: *const VlanTag = ptr_at(ctx, EthHdr::LEN)?;
        let tci = u16::from_be_bytes(unsafe { (*vlan).tci });
        // Low 12 bits are the VID. Legal VIDs are 1..4094; 0 and 4095
        // are reserved. A VID of 0 here would collide with VLAN_NONE,
        // so treat it as absent (matches 802.1Q's "priority-only" tag
        // semantics, we don't fast-path those either).
        let vid = tci & 0x0fff;
        let inner = unsafe { (*vlan).inner_ether_type };
        (inner, EthHdr::LEN + VLAN_HDR_LEN, vid)
    } else {
        (outer_ether, EthHdr::LEN, VLAN_NONE)
    };

    if inner_ether == EtherType::Ipv4 as u16 {
        handle_ipv4(
            ctx,
            stats,
            cfg_flags,
            dry_run,
            mss_clamp_global,
            eth,
            ip_offset,
            ingress_vid,
        )
    } else if inner_ether == EtherType::Ipv6 as u16 {
        handle_ipv6(
            ctx,
            stats,
            cfg_flags,
            dry_run,
            mss_clamp_global,
            eth,
            ip_offset,
            ingress_vid,
        )
    } else {
        bump(stats, StatIdx::PassNotIp);
        Ok(xdp_action::XDP_PASS)
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn handle_ipv4(
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    dry_run: bool,
    mss_clamp_global: u16,
    eth: *mut EthHdr,
    ip_offset: usize,
    ingress_vid: u16,
) -> Result<u32, ()> {
    let ip: *mut Ipv4Hdr = ptr_mut_at(ctx, ip_offset)?;

    // `Ipv4Hdr::ihl()` returns bytes (IHL * 4). Standard header = 20;
    // anything else means options → kernel slow path.
    let ihl_bytes = unsafe { (*ip).ihl() };
    if ihl_bytes != 20 {
        bump(stats, StatIdx::PassComplexHeader);
        return Ok(xdp_action::XDP_PASS);
    }

    // Fragment check: MF bit (0x2000) or non-zero offset (low 13 bits).
    let frags_be = u16::from_be_bytes(unsafe { (*ip).frags });
    if (frags_be & 0x3fff) != 0 {
        bump(stats, StatIdx::PassFragment);
        return Ok(xdp_action::XDP_PASS);
    }

    let ttl = unsafe { (*ip).ttl };
    if ttl <= 1 {
        bump(stats, StatIdx::PassLowTtl);
        return Ok(xdp_action::XDP_PASS);
    }

    let src_bytes = unsafe { (*ip).src_addr };
    let dst_bytes = unsafe { (*ip).dst_addr };
    let proto = unsafe { (*ip).proto };

    let src_key = Key::new(32, src_bytes);
    let dst_key = Key::new(32, dst_bytes);
    let src_hit = ALLOW_V4.get(&src_key).is_some();
    let dst_hit = ALLOW_V4.get(&dst_key).is_some();

    if !(src_hit || dst_hit) {
        return Ok(xdp_action::XDP_PASS);
    }

    bump(stats, StatIdx::MatchedV4);
    bump_match_subset(stats, src_hit, dst_hit);

    // Only a frame addressed to the router is routed. Ahead of the
    // bogon drop and dry-run: a frame the kernel is only bridging is
    // neither ours to drop nor one the fast path would forward.
    if !addressed_to_router(ctx, eth, ingress_vid) {
        bump(stats, StatIdx::PassNotForUs);
        return Ok(xdp_action::XDP_PASS);
    }

    // v0.2.1 issue #33: bogon block. After allowlist match (so we only
    // affect traffic we'd otherwise touch), check if dst falls in any
    // operator-declared `block-prefix`. If so, drop here, saves the
    // skb allocation, netfilter walk, and conntrack entry that this
    // packet would otherwise burn just to be RST'd by upstream. Empty
    // map (default config) → LPM lookup misses cheaply, no perf impact.
    //
    // We block on dst only, not src. Blocking by src would silently
    // drop reply traffic (asymmetric flows where the *other* side is
    // in the bogon range, e.g. Tailscale DERP relay responses) which
    // is worse than the operator's intent.
    //
    // Gated on BLOCK_PRESENT: with no `block-prefix` configured the
    // trie is empty and can never hit, so skipping the lookup is
    // semantics-free and saves one LPM helper call per matched packet.
    if cfg_flags & FP_CFG_FLAG_BLOCK_PRESENT != 0 && BLOCK_V4.get(&dst_key).is_some() {
        bump(stats, StatIdx::BogonDropped);
        return Ok(xdp_action::XDP_DROP);
    }

    // Link-local destinations go to the kernel: the FIB never holds
    // them, so its default would send them out a WAN port. After the
    // block-prefix drop, so an operator's explicit block still wins.
    if is_link_local_v4(&dst_bytes) {
        bump(stats, StatIdx::PassLinkLocal);
        return Ok(xdp_action::XDP_PASS);
    }

    if dry_run {
        bump(stats, StatIdx::FwdDryRun);
        return Ok(xdp_action::XDP_PASS);
    }

    // Option F: select between PacketFrame FIB (LPM trie + NEXTHOPS) and
    // kernel-FIB (bpf_fib_lookup) based on runtime flags. Compare mode
    // runs both and forwards via the kernel result.
    //
    // L4 port extraction is deferred to the consumers: the kernel-FIB
    // scratch fill below (BE `__be16` contract) and the ECMP hash arm
    // inside fib::lookup_* (native order, swapped there). The
    // packetframe-fib single-nexthop path — the common case — never reads
    // a port byte.
    let use_custom = cfg_flags & FP_CFG_FLAG_PACKETFRAME_FIB != 0;
    let compare = cfg_flags & FP_CFG_FLAG_COMPARE_MODE != 0;
    let l4_off = ip_offset + Ipv4Hdr::LEN;

    if use_custom && !compare {
        let packetframe_fib = fib::lookup_v4(
            stats,
            ctx.data(),
            ctx.data_end(),
            l4_off,
            src_bytes,
            dst_bytes,
            proto,
        );
        return dispatch_packetframe_fib(
            packetframe_fib,
            ctx,
            stats,
            cfg_flags,
            mss_clamp_global,
            eth,
            ip as *mut u8,
            true,
            ingress_vid,
        );
    }

    // Kernel-FIB path: bpf_fib_lookup wants BE-in-memory `__be16`
    // ports, which is exactly what `l4_ports` returns.
    let (sport, dport) = l4_ports(ctx.data(), ctx.data_end(), l4_off, proto);

    // Use the per-CPU `FIB_LOOKUP_SCRATCH` map for the bpf_fib_lookup
    // struct rather than allocating it on the stack. Per-CPU array
    // elements are pre-zeroed at map creation by the kernel; we only
    // ever write the input fields the kernel reads. This sidesteps
    // LLVM's stack zero-init optimization that lowers adjacent zero
    // stores into `memset` libcalls, those become bpf-to-bpf
    // subprogram calls, which combined with `bpf_tail_call` violates
    // the kernel verifier's
    //   "tail_calls are not allowed in non-JITed programs with bpf-to-bpf calls"
    // guard on UniFi-style kernels (`bpf_jit_supports_subprog_tailcalls()`
    // returns false). See SPEC §11.x and the v0.2.6 post-mortem in
    // tail-call-architecture.md.
    let fib_ptr = match FIB_LOOKUP_SCRATCH.get_ptr_mut(0) {
        Some(p) => p,
        None => {
            // Per-CPU array index 0 is always present; this branch is
            // unreachable in practice. Fail-safe XDP_PASS so traffic
            // falls to kernel slow-path rather than getting dropped.
            bump(stats, StatIdx::ErrFibOther);
            return Ok(xdp_action::XDP_PASS);
        }
    };
    unsafe {
        (*fib_ptr).family = AF_INET;
        (*fib_ptr).l4_protocol = proto;
        (*fib_ptr).sport = sport;
        (*fib_ptr).dport = dport;
        (*fib_ptr).__bindgen_anon_1.tot_len = u16::from_be_bytes((*ip).tot_len);
        (*fib_ptr).ifindex = (*ctx.ctx).ingress_ifindex;
        (*fib_ptr).__bindgen_anon_2.tos = (*ip).tos;
        (*fib_ptr).__bindgen_anon_3.ipv4_src = u32::from_ne_bytes(src_bytes);
        (*fib_ptr).__bindgen_anon_4.ipv4_dst = u32::from_ne_bytes(dst_bytes);
        // tbid (off 48), smac (off 52), dmac (off 58): we never write
        // these. tbid stays 0 from initial map zero-init. smac/dmac
        // are kernel outputs; on success the helper fills them.
    }

    let ret = unsafe {
        fib_lookup_helper(
            ctx.ctx as *mut _,
            fib_ptr as *mut _,
            mem::size_of::<bpf_fib_lookup>() as i32,
            0,
        )
    };

    // Borrow from the per-CPU map pointer for the rest of the function.
    // After fib_lookup_helper, the kernel has written smac/dmac on
    // success; on failure, dispatch_fib doesn't read them.
    let fib_ref = unsafe { &*fib_ptr };

    if compare {
        // Compare mode: we also ran above iff `use_custom`; but since
        // `compare` implies `use_custom` (userspace rejects otherwise),
        // both flags set ⇒ we take this else-branch with kernel FIB
        // and additionally run the PacketFrame FIB lookup for comparison. If
        // the operator managed to set COMPARE without PACKETFRAME_FIB (bug
        // or manual map poke), the branch above is unreachable and
        // we still do only the kernel lookup here.
        let packetframe_fib = fib::lookup_v4(
            stats,
            ctx.data(),
            ctx.data_end(),
            l4_off,
            src_bytes,
            dst_bytes,
            proto,
        );
        compare_and_bump(stats, ret as u32, fib_ref, &packetframe_fib);
    }

    dispatch_fib(
        ret as u32,
        ctx,
        stats,
        cfg_flags,
        mss_clamp_global,
        eth,
        ip as *mut u8,
        true,
        fib_ref,
        ingress_vid,
    )
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn handle_ipv6(
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    dry_run: bool,
    mss_clamp_global: u16,
    eth: *mut EthHdr,
    ip_offset: usize,
    ingress_vid: u16,
) -> Result<u32, ()> {
    let ip: *mut Ipv6Hdr = ptr_mut_at(ctx, ip_offset)?;

    let next = unsafe { (*ip).next_hdr };
    match next {
        PROTO_TCP | PROTO_UDP | PROTO_ICMPV6 => {}
        _ => {
            bump(stats, StatIdx::PassComplexHeader);
            return Ok(xdp_action::XDP_PASS);
        }
    }

    // Neighbor discovery must never be fast-pathed. NDP mandates a hop
    // limit of 255 and receivers silently discard NS/NA/RS/RA that
    // arrive with anything else (RFC 4861 §6.1.1, §7.1.1), but
    // `forward_success` decrements the hop limit and rewrites the
    // source MAC. Redirecting NDP therefore breaks neighbor resolution
    // on the segment: NUD fails and hosts fall back to permanent
    // multicast re-resolution.
    //
    // This is reachable as soon as a `local-prefix6` installs /128s for
    // connected hosts, because host-to-host unicast NDP (NUD probes,
    // unsolicited NA) then matches the allowlist on src and resolves in
    // FIB_V6 on dst. IPv4 never had this exposure: ARP is EtherType
    // 0x0806, which is never dispatched into `handle_ipv4`.
    //
    // Gate on message type rather than `hop_limit == 255` so legitimate
    // transit ICMPv6 (echo sent with a high hop limit) still fast-paths.
    // MLD (types 130-132, 143) travels at hop limit 1 and is already
    // caught by the `hop_limit <= 1` check below.
    if next == PROTO_ICMPV6 {
        if let Some(t) = icmpv6_type(ctx.data(), ctx.data_end(), ip_offset + Ipv6Hdr::LEN) {
            if t >= ICMPV6_ND_TYPE_MIN && t <= ICMPV6_ND_TYPE_MAX {
                bump(stats, StatIdx::PassNdp);
                return Ok(xdp_action::XDP_PASS);
            }
        }
    }

    let hop_limit = unsafe { (*ip).hop_limit };
    if hop_limit <= 1 {
        bump(stats, StatIdx::PassLowTtl);
        return Ok(xdp_action::XDP_PASS);
    }

    let src_bytes = unsafe { (*ip).src_addr };
    let dst_bytes = unsafe { (*ip).dst_addr };

    let src_key = Key::new(128, src_bytes);
    let dst_key = Key::new(128, dst_bytes);
    let src_hit = ALLOW_V6.get(&src_key).is_some();
    let dst_hit = ALLOW_V6.get(&dst_key).is_some();

    if !(src_hit || dst_hit) {
        return Ok(xdp_action::XDP_PASS);
    }

    bump(stats, StatIdx::MatchedV6);
    bump_match_subset(stats, src_hit, dst_hit);

    // See handle_ipv4.
    if !addressed_to_router(ctx, eth, ingress_vid) {
        bump(stats, StatIdx::PassNotForUs);
        return Ok(xdp_action::XDP_PASS);
    }

    // v0.2.1 issue #33: bogon block (IPv6 side). Gated on
    // BLOCK_PRESENT, see handle_ipv4.
    if cfg_flags & FP_CFG_FLAG_BLOCK_PRESENT != 0 && BLOCK_V6.get(&dst_key).is_some() {
        bump(stats, StatIdx::BogonDropped);
        return Ok(xdp_action::XDP_DROP);
    }

    // See handle_ipv4.
    if is_link_local_v6(&dst_bytes) {
        bump(stats, StatIdx::PassLinkLocal);
        return Ok(xdp_action::XDP_PASS);
    }

    if dry_run {
        bump(stats, StatIdx::FwdDryRun);
        return Ok(xdp_action::XDP_PASS);
    }

    // Option F dispatch, see handle_ipv4 for commentary, including the
    // deferred-port rationale.
    let use_custom = cfg_flags & FP_CFG_FLAG_PACKETFRAME_FIB != 0;
    let compare = cfg_flags & FP_CFG_FLAG_COMPARE_MODE != 0;
    let l4_off = ip_offset + Ipv6Hdr::LEN;

    if use_custom && !compare {
        let packetframe_fib = fib::lookup_v6(
            stats,
            ctx.data(),
            ctx.data_end(),
            l4_off,
            src_bytes,
            dst_bytes,
            next,
        );
        return dispatch_packetframe_fib(
            packetframe_fib,
            ctx,
            stats,
            cfg_flags,
            mss_clamp_global,
            eth,
            ip as *mut u8,
            false,
            ingress_vid,
        );
    }

    let (sport, dport) = l4_ports(ctx.data(), ctx.data_end(), l4_off, next);

    // See handle_ipv4 for the rationale behind using FIB_LOOKUP_SCRATCH
    // (per-CPU map) instead of stack-allocated bpf_fib_lookup.
    let fib_ptr = match FIB_LOOKUP_SCRATCH.get_ptr_mut(0) {
        Some(p) => p,
        None => {
            bump(stats, StatIdx::ErrFibOther);
            return Ok(xdp_action::XDP_PASS);
        }
    };
    unsafe {
        (*fib_ptr).family = AF_INET6;
        (*fib_ptr).l4_protocol = next;
        (*fib_ptr).sport = sport;
        (*fib_ptr).dport = dport;
        (*fib_ptr).__bindgen_anon_1.tot_len =
            u16::from_be_bytes((*ip).payload_len) + Ipv6Hdr::LEN as u16;
        (*fib_ptr).ifindex = (*ctx.ctx).ingress_ifindex;
        (*fib_ptr).__bindgen_anon_2.flowinfo = u32::from_be_bytes((*ip).vcf);
        (*fib_ptr).__bindgen_anon_3.ipv6_src = bytes_to_u32x4(&src_bytes);
        (*fib_ptr).__bindgen_anon_4.ipv6_dst = bytes_to_u32x4(&dst_bytes);
        // tbid, smac, dmac: see handle_ipv4 commentary.
    }

    let ret = unsafe {
        fib_lookup_helper(
            ctx.ctx as *mut _,
            fib_ptr as *mut _,
            mem::size_of::<bpf_fib_lookup>() as i32,
            0,
        )
    };

    let fib_ref = unsafe { &*fib_ptr };

    if compare {
        let packetframe_fib = fib::lookup_v6(
            stats,
            ctx.data(),
            ctx.data_end(),
            l4_off,
            src_bytes,
            dst_bytes,
            next,
        );
        compare_and_bump(stats, ret as u32, fib_ref, &packetframe_fib);
    }

    dispatch_fib(
        ret as u32,
        ctx,
        stats,
        cfg_flags,
        mss_clamp_global,
        eth,
        ip as *mut u8,
        false,
        fib_ref,
        ingress_vid,
    )
}

/// Whether the frame's destination MAC is one the router receives on at
/// its ingress port (`RX_MACS`, one hash lookup). A bridge member's XDP
/// hook sees every frame the bridge receives on it, including frames
/// between two hosts on one VLAN; routing one of those would decrement
/// its TTL and rewrite its source MAC where the kernel would have
/// bridged it untouched. Broadcast and multicast MACs are never in the
/// map, so those frames — which the fast path must not route either —
/// take the same exit. A port with no entries (not yet populated, its
/// MACs unreadable, or its bridge filtering by VLAN) passes everything:
/// the kernel path, which is always correct.
///
/// Keyed on the ingress VID as well (0 untagged, a priority tag
/// included): a frame tagged with a VLAN the router has no L3 device for
/// on this port is one the kernel drops, so routing it would carry a
/// VLAN the router does not route into one it does.
///
/// An 802.1ad (S-tagged) frame is never addressed to the router here.
/// The kernel delivers a tagged frame only to a VLAN device of its own
/// TPID, and userspace cannot say which TPID a VLAN device has
/// (`/proc/net/vlan/config` lists both alike), so its entries are
/// 802.1Q's, the standing assumption of `VLAN_RESOLVE`. Keying an
/// S-tagged frame on its VID would route it on an 802.1Q device's entry
/// the kernel would never give it to.
#[inline(always)]
fn addressed_to_router(ctx: &XdpContext, eth: *const EthHdr, ingress_vid: u16) -> bool {
    if unsafe { (*eth).ether_type } == EtherType::Ieee8021ad as u16 {
        return false;
    }
    let key = RxMacKey {
        ifindex: unsafe { (*ctx.ctx).ingress_ifindex },
        mac: unsafe { (*eth).dst_addr },
        vid: ingress_vid,
    };
    unsafe { RX_MACS.get(&key) }.is_some()
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn dispatch_fib(
    ret: u32,
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    mss_clamp_global: u16,
    eth: *mut EthHdr,
    ip: *mut u8,
    is_v4: bool,
    fib: &bpf_fib_lookup,
    ingress_vid: u16,
) -> Result<u32, ()> {
    match ret {
        BPF_FIB_LKUP_RET_SUCCESS => forward_success(
            ctx,
            stats,
            cfg_flags,
            mss_clamp_global,
            eth,
            ip,
            is_v4,
            fib.ifindex,
            // SAFETY: a successful kernel lookup filled the MAC union.
            unsafe { fib.__bindgen_anon_6.__bindgen_anon_2.smac },
            unsafe { fib.__bindgen_anon_6.__bindgen_anon_2.dmac },
            ingress_vid,
            VLAN_NONE, // kernel-FIB nexthops are never FDB-pinned
        ),
        BPF_FIB_LKUP_RET_NO_NEIGH => {
            bump(stats, StatIdx::PassNoNeigh);
            Ok(xdp_action::XDP_PASS)
        }
        BPF_FIB_LKUP_RET_BLACKHOLE | BPF_FIB_LKUP_RET_UNREACHABLE | BPF_FIB_LKUP_RET_PROHIBIT => {
            bump(stats, StatIdx::DropUnreachable);
            Ok(xdp_action::XDP_DROP)
        }
        BPF_FIB_LKUP_RET_FRAG_NEEDED => {
            bump(stats, StatIdx::PassFragNeeded);
            Ok(xdp_action::XDP_PASS)
        }
        _ => {
            bump(stats, StatIdx::ErrFibOther);
            Ok(xdp_action::XDP_PASS)
        }
    }
}

/// Success path shared between the kernel-FIB (`dispatch_fib`) and
/// PacketFrame FIB (`dispatch_packetframe_fib`) code paths. Takes a decided
/// `(egress_ifindex, smac, dmac)` and performs VLAN resolution,
/// devmap pre-check, TTL decrement, L2 rewrite, then writes the
/// per-CPU `MUTATION_CTX` and tail-calls into the `finalize` program
/// which handles mss-clamp + VLAN choreography + `bpf_redirect_map`.
///
/// The split is v0.2.5+: prior versions did mss-clamp + VLAN +
/// redirect inline, but the cumulative stack pushed past UniFi 5.15's
/// stricter accounting. Splitting gives finalize its own 512-byte
/// stack budget. See SPEC §4.x "Two-stage BPF datapath."
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn forward_success(
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    mss_clamp_global: u16,
    eth: *mut EthHdr,
    ip: *mut u8,
    is_v4: bool,
    ifindex: u32,
    smac: [u8; 6],
    dmac: [u8; 6],
    ingress_vid: u16,
    pin_vid: u16,
) -> Result<u32, ()> {
    // Resolve the egress port's expected tagging. An FDB-pinned
    // nexthop (v0.2.9, `pin_vid != 0`) already carries the physical
    // bridge-member port + required tag — the resolver proved the
    // chain, so `VLAN_RESOLVE` is skipped outright (one map op saved).
    // Otherwise: if `ifindex` is recorded in `vlan_resolve`, it's a
    // VLAN subif, redirect to the physical parent and push/rewrite to
    // the recorded VID. Otherwise the target is physical/untagged.
    //
    // Gated on VLAN_PRESENT: with no VLAN subifs on the host the map
    // is empty and every lookup would miss, so the gate skips one hash
    // helper call per forwarded packet with identical semantics.
    let (egress_ifindex, egress_vid) = if pin_vid != VLAN_NONE {
        (ifindex, pin_vid)
    } else if cfg_flags & FP_CFG_FLAG_VLAN_PRESENT != 0 {
        match unsafe { VLAN_RESOLVE.get(&ifindex) } {
            Some(vi) => (vi.phys_ifindex, vi.vid),
            None => (ifindex, VLAN_NONE),
        }
    } else {
        (ifindex, VLAN_NONE)
    };

    // Defensive devmap pre-check (§4.4 step 9d), **before any packet
    // mutation**. A prior version rewrote L2 + ran VLAN choreography
    // first, then decided to XDP_PASS when the egress ifindex wasn't
    // in REDIRECT_DEVMAP. That handed the kernel a mangled packet
    // (wrong MACs, TTL decremented, maybe pushed/popped tag) and
    // silently black-holed forwarded traffic. Confirmed outage cause
    // on the reference EFG 2026-04-21. If we can't redirect, we must
    // leave the packet pristine.
    if REDIRECT_DEVMAP.get(egress_ifindex).is_none() {
        bump(stats, StatIdx::PassNotInDevmap);
        return Ok(xdp_action::XDP_PASS);
    }

    // Last point the packet is as received: sample the redirect intent.
    sample_xdp(ctx, stats, sample::DISPOSITION_REDIRECT, egress_ifindex);

    // TTL/hop_limit + csum, IP header's position in memory doesn't
    // change with adjust_head, only its offset from `data`. Safe to do
    // before VLAN choreography (which lives in finalize).
    if is_v4 {
        decrement_ipv4_ttl(ip as *mut Ipv4Hdr);
    } else {
        decrement_ipv6_hop_limit(ip as *mut Ipv6Hdr);
    }
    // L2 rewrite (in-place; no offset change). Done here so the post-
    // FIB MACs are in place before VLAN push potentially shifts them.
    unsafe {
        (*eth).dst_addr = dmac;
        (*eth).src_addr = smac;
    }

    // Write decision state to per-CPU MUTATION_CTX, then tail-call
    // into MUTATION_PROGS[0] (= finalize). Finalize handles mss-clamp,
    // VLAN choreography, and the final bpf_redirect_map. `ip` is a
    // packet pointer derived from `ctx.data()`; their difference is a
    // verifier-tracked scalar.
    let ip_offset = (ip as usize) - ctx.data();
    if let Some(mctx_ptr) = MUTATION_CTX.get_ptr_mut(0) {
        unsafe {
            (*mctx_ptr).egress_ifindex = egress_ifindex;
            (*mctx_ptr).egress_vid = egress_vid;
            (*mctx_ptr).ingress_vid = ingress_vid;
            (*mctx_ptr).ip_offset = ip_offset as u32;
            // is_v4 is u32 (no padding); low byte holds the bool.
            // Single u32 store, LLVM has no adjacent zero stores to
            // merge into a memset libcall.
            (*mctx_ptr).is_v4 = u32::from(u8::from(is_v4));
            // CFG state for finalize: flags byte widened into the u16
            // slot (upper byte explicitly zero via the From) + the
            // global clamp fallback. Individual stores, no memset bait.
            (*mctx_ptr).cfg_flags = u16::from(cfg_flags);
            (*mctx_ptr).mss_clamp_global = mss_clamp_global;
        }
    } else {
        // Per-CPU array index 0 is always present; this branch should
        // be unreachable. Fail-safe XDP_PASS so traffic falls to kernel
        // rather than getting blackholed.
        bump(stats, StatIdx::ErrMutationCtx);
        return Ok(xdp_action::XDP_PASS);
    }

    // tail_call returns Err on slot-empty / invalid; on success it
    // doesn't return at all (control transfers to finalize). The Err
    // branch is fail-safe, if userspace's populate_mutation_progs
    // somehow skipped slot 0, traffic falls through to kernel rather
    // than getting silently dropped.
    let _ = unsafe { MUTATION_PROGS.tail_call(ctx, 0) };
    bump(stats, StatIdx::ErrTailCall);
    Ok(xdp_action::XDP_PASS)
}

/// Dispatch on a [`fib::PacketframeFibResult`] returned by the PacketFrame FIB
/// path. Maps the four action codes into the same XDP verdicts
/// `dispatch_fib` returns for the equivalent kernel-FIB outcomes
/// so the allowlist / dry-run / VLAN-resolve plumbing upstream and
/// downstream is unchanged whether we took the kernel or PacketFrame FIB path.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn dispatch_packetframe_fib(
    result: fib::PacketframeFibResult,
    ctx: &XdpContext,
    stats: StatsPtr,
    cfg_flags: u8,
    mss_clamp_global: u16,
    eth: *mut EthHdr,
    ip: *mut u8,
    is_v4: bool,
    ingress_vid: u16,
) -> Result<u32, ()> {
    match result.action {
        fib::FIB_ACTION_FORWARD => forward_success(
            ctx,
            stats,
            cfg_flags,
            mss_clamp_global,
            eth,
            ip,
            is_v4,
            result.egress_ifindex,
            result.smac,
            result.dmac,
            ingress_vid,
            result.pin_vid,
        ),
        fib::FIB_ACTION_NO_NEIGH => {
            bump(stats, StatIdx::PassNoNeigh);
            Ok(xdp_action::XDP_PASS)
        }
        fib::FIB_ACTION_DROP => {
            bump(stats, StatIdx::DropUnreachable);
            Ok(xdp_action::XDP_DROP)
        }
        // FIB_ACTION_MISS or any unexpected action.
        _ => Ok(xdp_action::XDP_PASS),
    }
}

/// Compare-mode: kernel-FIB is authoritative (its decision drives
/// forwarding), but we've also computed a PacketFrame FIB decision and
/// want to know whether they agree. Agreement is defined as
/// `(egress_ifindex, dst_mac)` match when both forward, or both
/// don't-forward. Transient disagreement during BGP convergence is
/// expected; the userspace alert thresholds are set ratio-based.
#[inline(always)]
fn compare_and_bump(
    stats: StatsPtr,
    kernel_ret: u32,
    kernel_fib: &bpf_fib_lookup,
    packetframe_fib: &fib::PacketframeFibResult,
) {
    let kernel_forwards = kernel_ret == BPF_FIB_LKUP_RET_SUCCESS;
    let packetframe_forwards = packetframe_fib.action == fib::FIB_ACTION_FORWARD;
    let agree = if kernel_forwards && packetframe_forwards {
        // Both forward, compare the decision tuple.
        kernel_fib.ifindex == packetframe_fib.egress_ifindex
            // SAFETY: kernel_forwards means the lookup filled the MAC union.
            && unsafe { kernel_fib.__bindgen_anon_6.__bindgen_anon_2.dmac } == packetframe_fib.dmac
    } else {
        // Both non-forward is "agree" (both defer upstream). Any
        // mix, one forwards while the other doesn't, is disagree.
        !kernel_forwards && !packetframe_forwards
    };
    if agree {
        bump(stats, StatIdx::CompareAgree);
    } else {
        bump(stats, StatIdx::CompareDisagree);
    }
}

// --- XDP-ctx-bound helpers -------------------------------------------------
//
// The ctx-free packet readers / mutators (TTL decrement, l4_ports,
// icmpv6_type, mss-clamp walk, match-subset bookkeeping) live in
// `datapath.rs` so the tc datapath (Phase T) reuses them verbatim.
// Only the XdpContext-typed accessors stay here.

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let size = mem::size_of::<T>();
    if start + offset + size > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

#[inline(always)]
fn ptr_mut_at<T>(ctx: &XdpContext, offset: usize) -> Result<*mut T, ()> {
    Ok(ptr_at::<T>(ctx, offset)? as *mut T)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
