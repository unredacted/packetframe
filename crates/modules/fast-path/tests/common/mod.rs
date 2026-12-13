//! Shared test harness for `bpf_prog_test_run`-backed fixtures.
//!
//! aya 0.13.1 doesn't expose a `test_run` wrapper for XDP programs,
//! so we invoke `bpf(BPF_PROG_TEST_RUN)` directly via `libc::syscall`.
//! The kernel executes the BPF program against a caller-supplied
//! synthetic packet and returns the verdict + any mutated packet bytes.
//!
//! Usage:
//! ```ignore
//! let mut h = Harness::new();
//! h.add_allow_v4("10.0.0.0/8");
//! let (verdict, out) = h.run(&packet);
//! assert_eq!(verdict, xdp_action::XDP_PASS);
//! assert_eq!(h.stat(StatIdx::MatchedV4), 0);
//! ```
//!
//! Requires CAP_BPF + CAP_NET_ADMIN; callers mark tests `#[ignore]`
//! and CI runs them under sudo.

#![cfg(target_os = "linux")]
#![allow(dead_code)] // Used from multiple integration-test files; unused warnings fire per-file.

use std::os::fd::{AsFd, AsRawFd};

use aya::{
    maps::{lpm_trie::Key as LpmKey, Array, LpmTrie, PerCpuArray, ProgramArray},
    programs::{ProgramFd, Xdp},
    Ebpf, Pod,
};
use packetframe_fast_path::{
    aligned_bpf_copy,
    fib::types::{
        EcmpGroup, FibValue, FpFibCfg, NexthopEntry, ECMP_NH_UNUSED, MAX_ECMP_PATHS, NH_FAMILY_V4,
        NH_FAMILY_V6, NH_STATE_RESOLVED,
    },
};

/// Layout mirror of `FpCfg` in `bpf/src/maps.rs`. Must track
/// `linux_impl::FpCfg`, if you change one, change both (and both's
/// ordering in the StatIdx enum at the same time).
///
/// Layout V2 (v0.2.4): the formerly-`_reserved [u8; 2]` slot is
/// `mss_clamp_global: u16` (0 = unset), matching what production
/// userspace writes. The pre-fix mirror only worked because both
/// interpretations were all-zeroes in tests.
#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct FpCfg {
    pub dry_run: u8,
    pub flags: u8,
    pub mss_clamp_global: u16,
    pub version: u32,
}

unsafe impl Pod for FpCfg {}

pub const FP_CFG_VERSION_V2: u32 = 1;
pub const STATS_COUNT: u32 = 56;

/// This mirror cannot drift from the library's count again.
///
/// It did: the four `err_parse_tc_*` counters were appended to
/// `bpf/src/maps.rs` and to `metrics::COUNTER_NAMES`, and this constant
/// beside them was missed. Nothing on a dev host noticed, because the
/// macOS BPF build falls back to a stub and no real map is ever loaded
/// to disagree — it surfaced only in CI's sudo-gated attach step, as
/// `InvalidValueSize { size: 368, expected: 400 }`, which is 46 vs 50
/// counters and reads like nothing of the sort.
///
/// A `const` assertion fails at compile time instead — though note
/// *where*: these test files are `#![cfg(target_os = "linux")]`, so this
/// module does not compile on a macOS host at all and the assertion is
/// invisible there too. It fires under the per-target check
/// (`--target x86_64-unknown-linux-gnu --all-targets`), which is the
/// local gate that sees Linux-only test code — verified by setting this
/// to 46 and watching it fail.
const _: () = assert!(
    STATS_COUNT as usize == packetframe_fast_path::metrics::COUNTER_COUNT,
    "STATS_COUNT must equal metrics::COUNTER_COUNT — append to both, or the \
     harness types a map value size the BPF program did not write"
);

/// `RX_MACS` key: the library's mirror of `RxMacKey` in
/// `bpf/src/maps.rs`, so the harness cannot drift from what attach
/// writes.
pub use packetframe_fast_path::rx_macs::RxMacKey;

/// Flag bit constants mirrored from `bpf/src/maps.rs`. Test harness
/// uses these to flip forwarding modes on the live BPF program.
pub const FP_CFG_FLAG_IPV4: u8 = 0b0000_0001;
pub const FP_CFG_FLAG_IPV6: u8 = 0b0000_0010;
#[allow(dead_code)]
pub const FP_CFG_FLAG_HEAD_SHIFT_128: u8 = 0b0000_0100;
pub const FP_CFG_FLAG_PACKETFRAME_FIB: u8 = 0b0000_1000;
pub const FP_CFG_FLAG_COMPARE_MODE: u8 = 0b0001_0000;
pub const FP_CFG_FLAG_BLOCK_PRESENT: u8 = 0b0010_0000;
pub const FP_CFG_FLAG_VLAN_PRESENT: u8 = 0b0100_0000;
pub const FP_CFG_FLAG_MSS_CLAMP_PRESENT: u8 = 0b1000_0000;

/// Wire-format counter indices (SPEC.md §4.6). Append-only once v0.1
/// ships; never renumber.
#[repr(u32)]
#[derive(Copy, Clone, Debug)]
pub enum StatIdx {
    RxTotal = 0,
    MatchedV4 = 1,
    MatchedV6 = 2,
    MatchedSrcOnly = 3,
    MatchedDstOnly = 4,
    MatchedBoth = 5,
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
    ErrHeadShift = 19,
    // --- PacketFrame FIB (Option F, Phase 1) ---
    FibHit = 20,
    FibMiss = 21,
    FibNoNeigh = 22,
    CompareAgree = 23,
    CompareDisagree = 24,
    EcmpHashV4 = 25,
    EcmpHashV6 = 26,
    EcmpDeadLegFallback = 27,
    RouteSourceResync = 28,
    NeighCacheMiss = 29,
    NexthopSeqRetry = 30,
    BmpPeerDown = 31,
    BogonDropped = 32,
    MssClampApplied = 33,
    MssClampSkipped = 34,
    ErrTailCall = 35,
    ErrMutationCtx = 36,
    PassNdp = 37,
    ErrCtxOffsetRange = 38,
    ErrRedirectFailed = 39,
    RxTotalTc = 40,
    FwdOkTc = 41,
    FibCacheHit = 42,
    FibCacheMiss = 43,
    FibCacheStale = 44,
    ErrParseTc = 45,
    ErrParseTcL2 = 46,
    ErrParseTcVlan = 47,
    ErrParseTcL3V4 = 48,
    ErrParseTcL3V6 = 49,
    PassNotForUs = 50,
    SampleCountdown = 51,
    SampleArmed = 52,
    SampleSelected = 53,
    SampleEmitFailed = 54,
    PassLinkLocal = 55,
}

/// `ingress_ifindex` of every `BPF_PROG_TEST_RUN` XDP execution: with no
/// `xdp_md` context passed in, the kernel runs the program on the
/// current netns's loopback receive queue, and loopback is always
/// ifindex 1.
pub const TEST_RUN_INGRESS_IFINDEX: u32 = 1;

/// Destination MAC the packet builders default to. [`Harness::new`]
/// programs it as a receive MAC of [`TEST_RUN_INGRESS_IFINDEX`], so a
/// builder-default frame is addressed to the router unless a test says
/// otherwise.
pub const BUILDER_DST_MAC: [u8; 6] = [0xbb, 0, 0, 0, 0, 2];

/// Minimum XDP verdict constants. Pulled in locally to avoid a
/// dev-dep on aya-ebpf (nightly-only).
pub mod xdp_action {
    pub const XDP_ABORTED: u32 = 0;
    pub const XDP_DROP: u32 = 1;
    pub const XDP_PASS: u32 = 2;
    pub const XDP_TX: u32 = 3;
    pub const XDP_REDIRECT: u32 = 4;
}

/// TC action constants (uapi pkt_cls.h) for the tc datapath fixtures.
pub mod tc_action {
    pub const TC_ACT_OK: u32 = 0;
    pub const TC_ACT_SHOT: u32 = 2;
    /// `bpf_redirect()`'s success return, passed through as the
    /// classifier verdict.
    pub const TC_ACT_REDIRECT: u32 = 7;
}

pub struct Harness {
    pub bpf: Ebpf,
}

impl Harness {
    /// Load + verify both BPF programs (fast_path + finalize, v0.2.5+),
    /// and populate `MUTATION_PROGS[0]` so fast_path's `bpf_tail_call`
    /// jumps into finalize. Panics if BPF isn't built or the verifier
    /// rejects either program.
    ///
    /// `bpf_prog_test_run` follows tail-calls, the kernel re-enters
    /// its BPF dispatcher for the target program, so tests that issue
    /// `harness.run(&packet)` see the verdict + mutations from the full
    /// chain (fast_path → finalize) when the packet is a successful
    /// forward.
    pub fn new() -> Self {
        let bytes = aligned_bpf_copy();
        let mut bpf = Ebpf::load(&bytes).expect("aya::Ebpf::load");

        // Load finalize first so its FD is available for the
        // MUTATION_PROGS[0] population below.
        {
            let prog: &mut Xdp = bpf
                .program_mut("finalize")
                .expect("finalize program present")
                .try_into()
                .expect("finalize is XDP-typed");
            prog.load().expect("verifier accepts finalize program");
        }

        // Then fast_path.
        {
            let prog: &mut Xdp = bpf
                .program_mut("fast_path")
                .expect("fast_path program present")
                .try_into()
                .expect("program is XDP-typed");
            prog.load().expect("verifier accepts fast_path program");
        }

        // Populate the tail-call jump table.
        {
            let finalize_fd: ProgramFd = {
                let prog: &Xdp = bpf
                    .program("finalize")
                    .expect("finalize program present")
                    .try_into()
                    .expect("finalize is XDP-typed");
                prog.fd()
                    .expect("finalize loaded")
                    .try_clone()
                    .expect("finalize fd dup")
            };
            let map = bpf.map_mut("MUTATION_PROGS").expect("MUTATION_PROGS map");
            let mut prog_array: ProgramArray<_> =
                ProgramArray::try_from(map).expect("ProgramArray try_from");
            prog_array
                .set(0, &finalize_fd, 0)
                .expect("MUTATION_PROGS.set(0, finalize)");
        }

        // tc datapath (Phase T): load both classifiers and populate
        // TC_MUTATION_PROGS[0], mirroring the XDP chain setup, so every
        // harness run also verifier-gates the sched_cls programs and
        // `run_tc` exercises the full tc_fast_path → tc_finalize chain.
        {
            use aya::programs::tc::SchedClassifier;
            {
                let prog: &mut SchedClassifier = bpf
                    .program_mut("tc_finalize")
                    .expect("tc_finalize program present")
                    .try_into()
                    .expect("tc_finalize is sched_cls-typed");
                prog.load().expect("verifier accepts tc_finalize");
            }
            {
                let prog: &mut SchedClassifier = bpf
                    .program_mut("tc_fast_path")
                    .expect("tc_fast_path program present")
                    .try_into()
                    .expect("tc_fast_path is sched_cls-typed");
                prog.load().expect("verifier accepts tc_fast_path");
            }
            let tc_finalize_fd: ProgramFd = {
                let prog: &SchedClassifier = bpf
                    .program("tc_finalize")
                    .expect("tc_finalize present")
                    .try_into()
                    .expect("tc_finalize is sched_cls-typed");
                prog.fd()
                    .expect("tc_finalize loaded")
                    .try_clone()
                    .expect("tc_finalize fd dup")
            };
            let map = bpf
                .map_mut("TC_MUTATION_PROGS")
                .expect("TC_MUTATION_PROGS map");
            let mut prog_array: ProgramArray<_> =
                ProgramArray::try_from(map).expect("ProgramArray try_from");
            prog_array
                .set(0, &tc_finalize_fd, 0)
                .expect("TC_MUTATION_PROGS.set(0, tc_finalize)");
        }

        // Set a default cfg with dry_run=off and both families enabled.
        let mut harness = Self { bpf };
        harness.set_cfg(FpCfg {
            dry_run: 0,
            flags: 0b11,
            mss_clamp_global: 0,
            version: FP_CFG_VERSION_V2,
        });
        // The builders' frames are addressed to the router by default,
        // as attach would program for a real port. Destination-MAC tests
        // clear this or send elsewhere.
        harness.add_rx_mac(TEST_RUN_INGRESS_IFINDEX, BUILDER_DST_MAC);
        harness
    }

    /// Program `mac` as a destination MAC the router receives on at
    /// `ifindex`, untagged (`RX_MACS`).
    pub fn add_rx_mac(&mut self, ifindex: u32, mac: [u8; 6]) {
        self.add_rx_mac_on(ifindex, 0, mac);
    }

    /// [`Self::add_rx_mac`] on VLAN `vid`: what attach programs for a
    /// port with an L3 device on that VLAN.
    pub fn add_rx_mac_on(&mut self, ifindex: u32, vid: u16, mac: [u8; 6]) {
        self.rx_macs()
            .insert(RxMacKey::new(ifindex, vid, mac), 1u8, 0)
            .expect("RX_MACS insert");
    }

    /// Empty `RX_MACS`: the state of a port before attach populates it,
    /// or one whose MACs could not be read.
    pub fn clear_rx_macs(&mut self) {
        let mut map = self.rx_macs();
        let keys: Vec<RxMacKey> = map.keys().map(|k| k.expect("RX_MACS key")).collect();
        for k in keys {
            map.remove(&k).expect("RX_MACS remove");
        }
    }

    fn rx_macs(&mut self) -> aya::maps::HashMap<&mut aya::maps::MapData, RxMacKey, u8> {
        let map = self.bpf.map_mut("RX_MACS").expect("RX_MACS map");
        aya::maps::HashMap::try_from(map).expect("RX_MACS try_from")
    }

    pub fn set_cfg(&mut self, cfg: FpCfg) {
        let map = self.bpf.map_mut("CFG").expect("CFG map");
        let mut arr: Array<_, FpCfg> = Array::try_from(map).expect("CFG try_from");
        arr.set(0, cfg, 0).expect("CFG set");
    }

    pub fn set_dry_run(&mut self, on: bool) {
        self.set_cfg(FpCfg {
            dry_run: u8::from(on),
            flags: 0b11,
            mss_clamp_global: 0,
            version: FP_CFG_VERSION_V2,
        });
    }

    /// Write an arbitrary `FpCfg.flags` byte (dry-run off, no global
    /// clamp). Tests exercising the feature-presence gate bits (5-7)
    /// compose exactly the flag combination they need.
    pub fn set_cfg_flags(&mut self, flags: u8) {
        self.set_cfg(FpCfg {
            dry_run: 0,
            flags,
            mss_clamp_global: 0,
            version: FP_CFG_VERSION_V2,
        });
    }

    /// Write the destination-cache control entry: `enabled` (0/1) +
    /// `generation`. In production the FibProgrammer is the sole
    /// writer; tests poke the map directly to simulate its behavior
    /// (enable, and later bump the generation to invalidate).
    pub fn set_fib_cache(&mut self, enabled: u32, generation: u64) {
        /// Layout mirror of `FibCacheCfg` in `bpf/src/maps.rs` (16 B).
        #[repr(C)]
        #[derive(Copy, Clone)]
        struct FibCacheCfg {
            enabled: u32,
            _pad: u32,
            generation: u64,
        }
        unsafe impl Pod for FibCacheCfg {}

        let map = self
            .bpf
            .map_mut("FIB_CACHE_CFG")
            .expect("FIB_CACHE_CFG map");
        let mut arr: Array<_, FibCacheCfg> = Array::try_from(map).expect("Array try_from");
        arr.set(
            0,
            FibCacheCfg {
                enabled,
                _pad: 0,
                generation,
            },
            0,
        )
        .expect("FIB_CACHE_CFG set");
    }

    /// Insert an IPv4 prefix into the BLOCK_V4 trie. Callers must also
    /// set `FP_CFG_FLAG_BLOCK_PRESENT` for the XDP program to consult
    /// it — mirroring the userspace invariant that the bit is derived
    /// from the same directives that populate the map.
    pub fn add_block_v4(&mut self, prefix: &str) {
        let (addr, plen) = parse_v4_prefix(prefix);
        let map = self.bpf.map_mut("BLOCK_V4").expect("BLOCK_V4 map");
        let mut trie: LpmTrie<_, [u8; 4], u8> = LpmTrie::try_from(map).expect("LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, 1u8, 0).expect("BLOCK_V4 insert");
    }

    /// Insert an IPv4 mss-clamp prefix rule. `iface_filter` 0 = any
    /// egress. Callers must also set `FP_CFG_FLAG_MSS_CLAMP_PRESENT`.
    pub fn add_mss_clamp_v4(&mut self, prefix: &str, mss: u16, iface_filter: u32) {
        /// Layout mirror of `MssClampValue` in `bpf/src/maps.rs`.
        #[repr(C)]
        #[derive(Copy, Clone)]
        struct MssClampValue {
            mss: u16,
            _pad: u16,
            iface_filter: u32,
        }
        unsafe impl Pod for MssClampValue {}

        let (addr, plen) = parse_v4_prefix(prefix);
        let map = self.bpf.map_mut("MSS_CLAMP_V4").expect("MSS_CLAMP_V4 map");
        let mut trie: LpmTrie<_, [u8; 4], MssClampValue> =
            LpmTrie::try_from(map).expect("MSS_CLAMP_V4 try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(
            &key,
            MssClampValue {
                mss,
                _pad: 0,
                iface_filter,
            },
            0,
        )
        .expect("MSS_CLAMP_V4 insert");
    }

    /// Insert a VLAN-subif mapping: `subif_ifindex` → (physical parent
    /// ifindex, VID). Callers must also set `FP_CFG_FLAG_VLAN_PRESENT`.
    pub fn add_vlan_resolve(&mut self, subif_ifindex: u32, phys_ifindex: u32, vid: u16) {
        use aya::maps::HashMap as AyaHashMap;

        /// Layout mirror of `VlanResolve` in `bpf/src/maps.rs`.
        #[repr(C)]
        #[derive(Copy, Clone)]
        struct VlanResolve {
            phys_ifindex: u32,
            vid: u16,
            _pad: u16,
        }
        unsafe impl Pod for VlanResolve {}

        let map = self.bpf.map_mut("VLAN_RESOLVE").expect("VLAN_RESOLVE map");
        let mut hm: AyaHashMap<_, u32, VlanResolve> =
            AyaHashMap::try_from(map).expect("VLAN_RESOLVE try_from");
        hm.insert(
            subif_ifindex,
            VlanResolve {
                phys_ifindex,
                vid,
                _pad: 0,
            },
            0,
        )
        .expect("VLAN_RESOLVE insert");
    }

    /// Exercise the production SIGHUP path and return the two published
    /// selectors. The add_allow_* helpers alone leave the trie selected.
    pub fn reload_allowlists(&mut self, prefixes: &[&str]) -> [u8; 2] {
        use packetframe_common::config::ModuleDirective::{AllowPrefix4, AllowPrefix6};
        let directives: Vec<_> = prefixes
            .iter()
            .map(|s| {
                if s.contains(':') {
                    AllowPrefix6(s.parse().unwrap())
                } else {
                    AllowPrefix4(s.parse().unwrap())
                }
            })
            .collect();
        packetframe_fast_path::reconcile::reconcile_allowlists(&mut self.bpf, &directives).unwrap();
        let modes = Array::<_, u8>::try_from(self.bpf.map("ALLOW_MODE").unwrap()).unwrap();
        [modes.get(&0, 0).unwrap(), modes.get(&1, 0).unwrap()]
    }

    pub fn set_allow_modes(&mut self, modes: [u8; 2]) {
        let mut map = Array::<_, u8>::try_from(self.bpf.map_mut("ALLOW_MODE").unwrap()).unwrap();
        map.set(0, modes[0], 0).unwrap();
        map.set(1, modes[1], 0).unwrap();
    }

    /// Insert an IPv4 prefix into the allowlist. `prefix` is
    /// `"A.B.C.D/N"`.
    pub fn add_allow_v4(&mut self, prefix: &str) {
        let (addr, plen) = parse_v4_prefix(prefix);
        let map = self.bpf.map_mut("ALLOW_V4").expect("ALLOW_V4 map");
        let mut trie: LpmTrie<_, [u8; 4], u8> = LpmTrie::try_from(map).expect("LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, 1u8, 0).expect("ALLOW_V4 insert");
    }

    /// Insert an IPv6 prefix into the allowlist.
    pub fn add_allow_v6(&mut self, prefix: &str) {
        let (addr, plen) = parse_v6_prefix(prefix);
        let map = self.bpf.map_mut("ALLOW_V6").expect("ALLOW_V6 map");
        let mut trie: LpmTrie<_, [u8; 16], u8> = LpmTrie::try_from(map).expect("LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, 1u8, 0).expect("ALLOW_V6 insert");
    }

    // --- PacketFrame FIB helpers (Option F, Phase 1) -----------------------

    /// Flip the CFG flag to select the PacketFrame FIB XDP lookup path.
    /// `compare` additionally enables compare mode (runs both lookups,
    /// forwards via kernel result, bumps CompareAgree/CompareDisagree).
    pub fn set_packetframe_fib(&mut self, on: bool, compare: bool) {
        let mut flags = FP_CFG_FLAG_IPV4 | FP_CFG_FLAG_IPV6;
        if on {
            flags |= FP_CFG_FLAG_PACKETFRAME_FIB;
            if compare {
                flags |= FP_CFG_FLAG_COMPARE_MODE;
            }
        }
        self.set_cfg(FpCfg {
            dry_run: 0,
            flags,
            mss_clamp_global: 0,
            version: FP_CFG_VERSION_V2,
        });
    }

    /// Write the default FIB_CONFIG with the given hash mode (3/4/5).
    pub fn set_fib_hash_mode(&mut self, mode: u8) {
        let map = self.bpf.map_mut("FIB_CONFIG").expect("FIB_CONFIG map");
        let mut arr: Array<_, FpFibCfg> = Array::try_from(map).expect("FIB_CONFIG try_from");
        arr.set(
            0,
            FpFibCfg {
                default_hash_mode: mode,
                _pad: [0; 3],
                version: FpFibCfg::VERSION_V1,
            },
            0,
        )
        .expect("FIB_CONFIG set");
    }

    /// Populate `NEXTHOPS[idx]` with a resolved IPv4 nexthop. Writes
    /// the full entry with `seq = 2` (even, stable, post-first-write).
    pub fn add_nexthop_v4(&mut self, idx: u32, ifindex: u32, smac: [u8; 6], dmac: [u8; 6]) {
        self.add_nexthop_raw(idx, ifindex, smac, dmac, NH_FAMILY_V4);
    }

    /// Populate `NEXTHOPS[idx]` with a resolved IPv6 nexthop.
    pub fn add_nexthop_v6(&mut self, idx: u32, ifindex: u32, smac: [u8; 6], dmac: [u8; 6]) {
        self.add_nexthop_raw(idx, ifindex, smac, dmac, NH_FAMILY_V6);
    }

    /// Set a nexthop entry's state to something other than `Resolved`
    /// tests exercising the `NoNeigh` path use this.
    pub fn set_nexthop_state(&mut self, idx: u32, state: u8) {
        let map = self.bpf.map_mut("NEXTHOPS").expect("NEXTHOPS map");
        let mut arr: Array<_, NexthopEntry> = Array::try_from(map).expect("NEXTHOPS try_from");
        let mut entry: NexthopEntry = arr.get(&idx, 0).expect("NEXTHOPS get");
        // Seqlock write: odd, fence, fields, fence, even. Since aya::set
        // is a single syscall (not atomic vs the BPF reader, hence the
        // seqlock in the first place), we write odd, then even. Callers
        // running BPF concurrently must use set_nexthop_state with care.
        entry.seq = entry.seq.wrapping_add(1);
        arr.set(idx, entry, 0).expect("NEXTHOPS set (odd)");
        entry.state = state;
        entry.seq = entry.seq.wrapping_add(1);
        arr.set(idx, entry, 0).expect("NEXTHOPS set (even)");
    }

    /// v0.2.9: write an FDB-pinned nexthop — `ifindex` is the physical
    /// member port and `pin_vid` the egress tag the datapath must
    /// apply while skipping `VLAN_RESOLVE`.
    pub fn add_nexthop_v4_pinned(
        &mut self,
        idx: u32,
        port_ifindex: u32,
        smac: [u8; 6],
        dmac: [u8; 6],
        pin_vid: u16,
    ) {
        self.add_nexthop_raw_full(idx, port_ifindex, smac, dmac, NH_FAMILY_V4, pin_vid);
    }

    fn add_nexthop_raw(
        &mut self,
        idx: u32,
        ifindex: u32,
        smac: [u8; 6],
        dmac: [u8; 6],
        family: u8,
    ) {
        self.add_nexthop_raw_full(idx, ifindex, smac, dmac, family, 0);
    }

    fn add_nexthop_raw_full(
        &mut self,
        idx: u32,
        ifindex: u32,
        smac: [u8; 6],
        dmac: [u8; 6],
        family: u8,
        pin_vid: u16,
    ) {
        let map = self.bpf.map_mut("NEXTHOPS").expect("NEXTHOPS map");
        let mut arr: Array<_, NexthopEntry> = Array::try_from(map).expect("NEXTHOPS try_from");
        // First-time write: go 0 → 1 (odd, in progress) → 2 (even, stable).
        let odd = NexthopEntry {
            seq: 1,
            ifindex,
            dst_mac: dmac,
            pin_vid,
            src_mac: smac,
            _pad1: [0; 2],
            state: NH_STATE_RESOLVED,
            family,
            bmp_peer_hint: [0; 2],
        };
        arr.set(idx, odd, 0).expect("NEXTHOPS set (odd phase)");
        let even = NexthopEntry { seq: 2, ..odd };
        arr.set(idx, even, 0).expect("NEXTHOPS set (even phase)");
    }

    /// Insert an IPv4 route pointing at a single nexthop ID.
    pub fn add_fib_v4_single(&mut self, prefix: &str, nh_idx: u32) {
        let (addr, plen) = parse_v4_prefix(prefix);
        let map = self.bpf.map_mut("FIB_V4").expect("FIB_V4 map");
        let mut trie: LpmTrie<_, [u8; 4], FibValue> =
            LpmTrie::try_from(map).expect("FIB_V4 LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, FibValue::single(nh_idx), 0)
            .expect("FIB_V4 insert");
    }

    /// Insert an IPv4 route pointing at an ECMP group ID.
    pub fn add_fib_v4_ecmp(&mut self, prefix: &str, group_id: u32) {
        let (addr, plen) = parse_v4_prefix(prefix);
        let map = self.bpf.map_mut("FIB_V4").expect("FIB_V4 map");
        let mut trie: LpmTrie<_, [u8; 4], FibValue> =
            LpmTrie::try_from(map).expect("FIB_V4 LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, FibValue::ecmp(group_id), 0)
            .expect("FIB_V4 insert ecmp");
    }

    /// Insert an IPv6 route pointing at a single nexthop ID.
    pub fn add_fib_v6_single(&mut self, prefix: &str, nh_idx: u32) {
        let (addr, plen) = parse_v6_prefix(prefix);
        let map = self.bpf.map_mut("FIB_V6").expect("FIB_V6 map");
        let mut trie: LpmTrie<_, [u8; 16], FibValue> =
            LpmTrie::try_from(map).expect("FIB_V6 LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, FibValue::single(nh_idx), 0)
            .expect("FIB_V6 insert");
    }

    /// Insert an IPv6 route pointing at an ECMP group ID.
    pub fn add_fib_v6_ecmp(&mut self, prefix: &str, group_id: u32) {
        let (addr, plen) = parse_v6_prefix(prefix);
        let map = self.bpf.map_mut("FIB_V6").expect("FIB_V6 map");
        let mut trie: LpmTrie<_, [u8; 16], FibValue> =
            LpmTrie::try_from(map).expect("FIB_V6 LpmTrie try_from");
        let key = LpmKey::new(u32::from(plen), addr);
        trie.insert(&key, FibValue::ecmp(group_id), 0)
            .expect("FIB_V6 insert ecmp");
    }

    /// Insert an ECMP group with the given nexthop IDs and hash mode.
    pub fn add_ecmp_group(&mut self, group_id: u32, hash_mode: u8, nh_ids: &[u32]) {
        assert!(
            nh_ids.len() <= MAX_ECMP_PATHS,
            "ECMP group exceeds MAX_ECMP_PATHS"
        );
        let mut nh_idx = [ECMP_NH_UNUSED; MAX_ECMP_PATHS];
        for (i, id) in nh_ids.iter().enumerate() {
            nh_idx[i] = *id;
        }
        let group = EcmpGroup {
            hash_mode,
            nh_count: nh_ids.len() as u8,
            _pad: [0; 2],
            nh_idx,
        };
        let map = self.bpf.map_mut("ECMP_GROUPS").expect("ECMP_GROUPS map");
        let mut arr: Array<_, EcmpGroup> = Array::try_from(map).expect("ECMP_GROUPS try_from");
        arr.set(group_id, group, 0).expect("ECMP_GROUPS set");
    }

    /// Insert an ifindex into `REDIRECT_DEVMAP` so the XDP success
    /// path's devmap pre-check passes for that egress.
    pub fn add_devmap_ifindex(&mut self, ifindex: u32) {
        use aya::maps::xdp::DevMapHash;
        let map = self
            .bpf
            .map_mut("REDIRECT_DEVMAP")
            .expect("REDIRECT_DEVMAP map");
        let mut devmap: DevMapHash<_> = DevMapHash::try_from(map).expect("DevMapHash try_from");
        devmap
            .insert(ifindex, ifindex, None, 0)
            .expect("REDIRECT_DEVMAP insert");
    }

    /// Run the BPF program against `packet`. Returns (verdict, output
    /// bytes). The kernel may have mutated the packet (L2 rewrite, TTL
    /// decrement) on XDP_REDIRECT; the output buffer reflects that.
    pub fn run(&self, packet: &[u8]) -> (u32, Vec<u8>) {
        let (retval, _duration, out) = self.test_run_fast_path(packet, 1);
        (retval, out)
    }

    /// Run the tc datapath (`tc_fast_path` → `tc_finalize` via the
    /// TC_MUTATION_PROGS tail call) against `packet`. Returns
    /// (tc action, output bytes). `BPF_PROG_TEST_RUN` for sched_cls
    /// builds a real skb from the bytes (data at the MAC header, same
    /// offsets as live clsact ingress) and does NOT lift an inline
    /// 802.1Q tag into skb metadata — which is exactly why the program
    /// keeps its inline-tag fallback parse.
    pub fn run_tc(&self, packet: &[u8]) -> (u32, Vec<u8>) {
        use aya::programs::tc::SchedClassifier;
        let prog: &SchedClassifier = self
            .bpf
            .program("tc_fast_path")
            .expect("tc_fast_path present")
            .try_into()
            .expect("program is sched_cls");
        let prog_fd: &ProgramFd = prog.fd().expect("program loaded");
        let (retval, _duration, out) = test_run_xdp_repeat(prog_fd.as_fd().as_raw_fd(), packet, 1);
        (retval, out)
    }

    /// Insert an ifindex into `TC_REDIRECT_TARGETS` (the tc datapath's
    /// devmap-membership mirror) so tc_forward_success's pre-check
    /// passes. Tests use a REAL ifindex (loopback): unlike the XDP
    /// path, tc's `bpf_check_mtu` resolves the ifindex against the
    /// netns even under TEST_RUN, and a fake one fails the MTU check.
    pub fn add_tc_redirect_target(&mut self, ifindex: u32) {
        use aya::maps::HashMap as AyaHashMap;
        let map = self
            .bpf
            .map_mut("TC_REDIRECT_TARGETS")
            .expect("TC_REDIRECT_TARGETS map");
        let mut hm: AyaHashMap<_, u32, u32> =
            AyaHashMap::try_from(map).expect("TC_REDIRECT_TARGETS try_from");
        hm.insert(ifindex, ifindex, 0)
            .expect("TC_REDIRECT_TARGETS insert");
    }

    /// Run the BPF program `repeat` times against `packet` in a single
    /// `BPF_PROG_TEST_RUN` syscall and return `(verdict, avg_ns)`,
    /// where `avg_ns` is the kernel-reported mean nanoseconds per
    /// iteration (`bpf_attr.test.duration`). The verdict is from the
    /// final iteration.
    ///
    /// **The kernel reuses one packet buffer across all `repeat`
    /// iterations within a syscall**, so mutations accumulate: a
    /// forwarded packet has its TTL decremented every pass. Benchmarks
    /// of the forward path must build packets with a large TTL (255)
    /// and keep `repeat` below 253, or later iterations silently
    /// measure the `PassLowTtl` path instead. Each new syscall starts
    /// from the pristine `packet` again.
    pub fn run_timed(&self, packet: &[u8], repeat: u32) -> (u32, u32) {
        let (retval, duration, _out) = self.test_run_fast_path(packet, repeat);
        (retval, duration)
    }

    /// TEST_RUN `fast_path`, one XDP run at a time per process: see
    /// [`XDP_DISPATCHER`].
    fn test_run_fast_path(&self, packet: &[u8], repeat: u32) -> (u32, u32, Vec<u8>) {
        // A failed run panics holding the guard; the lock guards no data,
        // so the poison must not fail every later test too.
        let _alone = XDP_DISPATCHER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        test_run_xdp_repeat(self.fast_path_fd(), packet, repeat)
    }

    fn fast_path_fd(&self) -> i32 {
        let prog: &Xdp = self
            .bpf
            .program("fast_path")
            .expect("fast_path present")
            .try_into()
            .expect("program is XDP");
        let prog_fd: &ProgramFd = prog.fd().expect("program loaded");
        prog_fd.as_fd().as_raw_fd()
    }

    /// Aggregate a stat across all CPUs. v0.2.8+ STATS shape: one
    /// per-CPU entry holding the whole `[u64; STATS_COUNT]` block;
    /// `StatIdx` discriminants are offsets into it.
    pub fn stat(&self, idx: StatIdx) -> u64 {
        let map = self.bpf.map("STATS").expect("STATS map");
        let stats: PerCpuArray<_, [u64; STATS_COUNT as usize]> =
            PerCpuArray::try_from(map).expect("PerCpuArray try_from");
        let per_cpu = stats.get(&0, 0).expect("STATS get");
        per_cpu.iter().map(|block| block[idx as usize]).sum()
    }
}

// --- flow-export sampler ------------------------------------------------

#[allow(unused_imports)] // each test file uses its own subset
pub use packetframe_fast_path::sample::{
    parse as parse_sample, Disposition, Path as SamplePath, Sample, SampleCfg,
};

impl Harness {
    /// Write `SAMPLE_CFG` as flow-export does.
    pub fn set_sample_cfg(&mut self, rate: u32, header_bytes: u32, generation: u32) {
        let map = self.bpf.map_mut("SAMPLE_CFG").expect("SAMPLE_CFG map");
        let mut arr: Array<_, SampleCfg> = Array::try_from(map).expect("SAMPLE_CFG try_from");
        let cfg = SampleCfg::new(rate, header_bytes, generation);
        arr.set(0, cfg, 0).expect("SAMPLE_CFG set");
    }

    /// Read `SAMPLES` as flow-export does. Until it drains, the ring
    /// fills, and a sample it has no room for is `SampleEmitFailed`.
    pub fn sample_tap(&mut self) -> SampleTap {
        let map = self.bpf.take_map("SAMPLES").expect("SAMPLES map");
        let aya::maps::Map::RingBuf(data) = map else {
            panic!("SAMPLES is not a ring buffer");
        };
        let ring = packetframe_fast_path::sample_ring::SampleRing::new(data)
            .expect("open the sample ring");
        SampleTap { ring }
    }

    /// Empty slot 0 of `MUTATION_PROGS` or `TC_MUTATION_PROGS`, so the
    /// stage-1 tail call fails and falls back to a pass.
    pub fn clear_tail_call(&mut self, map: &str) {
        let map = self.bpf.map_mut(map).expect("prog array map");
        let mut arr: ProgramArray<_> = ProgramArray::try_from(map).expect("ProgramArray");
        arr.clear_index(&0).expect("clear slot 0");
    }
}

pub struct SampleTap {
    ring: packetframe_fast_path::sample_ring::SampleRing,
}

impl SampleTap {
    /// Every sample submitted since the last drain.
    pub fn events(&mut self) -> Vec<Vec<u8>> {
        let mut events = Vec::new();
        self.ring.drain(&mut |e| events.push(e.to_vec()));
        events
    }
}

/// Run `f` on a thread pinned to one CPU: the sampler's countdown is
/// per-CPU, so a test that migrates between runs would see another
/// CPU's.
pub fn on_one_cpu<F: FnOnce() + Send>(f: F) {
    std::thread::scope(|s| {
        s.spawn(|| {
            let cpu = unsafe { libc::sched_getcpu() };
            assert!(cpu >= 0, "sched_getcpu");
            let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
            unsafe { libc::CPU_SET(cpu as usize, &mut set) };
            let rc = unsafe { libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set) };
            assert_eq!(
                rc,
                0,
                "sched_setaffinity: {}",
                std::io::Error::last_os_error()
            );
            f()
        });
    });
}

/// Move the calling thread into a network namespace of its own, with a
/// route for `198.51.100.0/24` via `192.0.2.1` out of a dummy device of
/// MTU 1280, and forwarding on: under TEST_RUN, `bpf_fib_lookup` then
/// succeeds toward the dummy, and `bpf_check_mtu` has an egress to
/// refuse. Returns the dummy's ifindex. Only the calling thread moves:
/// call it inside [`on_one_cpu`].
pub fn enter_routed_netns() -> u32 {
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
    assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
    // Children inherit the calling thread's namespaces.
    let ip = |args: &[&str]| {
        let st = std::process::Command::new("ip")
            .args(args)
            .status()
            .expect("spawn ip");
        assert!(st.success(), "ip {args:?}");
    };
    ip(&["link", "set", "lo", "up"]);
    ip(&["link", "add", "pfs0", "type", "dummy"]);
    ip(&["link", "set", "pfs0", "mtu", "1280", "up"]);
    ip(&["addr", "add", "192.0.2.254/24", "dev", "pfs0"]);
    ip(&[
        "neigh",
        "add",
        "192.0.2.1",
        "lladdr",
        "02:00:00:00:5e:01",
        "dev",
        "pfs0",
        "nud",
        "permanent",
    ]);
    ip(&[
        "route",
        "add",
        "198.51.100.0/24",
        "via",
        "192.0.2.1",
        "dev",
        "pfs0",
    ]);
    // /proc/sys/net resolves against the opening thread's namespace.
    std::fs::write("/proc/sys/net/ipv4/conf/all/forwarding", "1").expect("forwarding");
    let name = std::ffi::CString::new("pfs0").unwrap();
    let ifindex = unsafe { libc::if_nametoindex(name.as_ptr()) };
    assert_ne!(ifindex, 0, "pfs0 ifindex");
    ifindex
}

// --- Raw bpf(BPF_PROG_TEST_RUN) ----------------------------------------

/// `bpf(BPF_PROG_TEST_RUN, ...)` struct layout. Matches the kernel's
/// `union bpf_attr` `test` variant through kernel 6.1. The reserved
/// word makes all 80 bytes explicit: Rust need not preserve implicit
/// padding when moving a value, but the kernel requires it to be zero.
#[repr(C)]
#[derive(Default)]
struct TestRunAttr {
    prog_fd: u32,
    retval: u32,
    data_size_in: u32,
    data_size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    ctx_size_in: u32,
    ctx_size_out: u32,
    ctx_in: u64,
    ctx_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    reserved: u32,
}

const _: () = assert!(std::mem::size_of::<TestRunAttr>() == 80);
const _: () = assert!(std::mem::offset_of!(TestRunAttr, reserved) == 76);

const BPF_PROG_TEST_RUN: u32 = 10;

/// Held across every XDP TEST_RUN in the process (all of them go through
/// `Harness::test_run_fast_path`). On 5.15 each one adds its program to
/// the kernel's XDP dispatcher before running and removes it after,
/// live-patching `bpf_dispatcher_xdp_func` both times (5.16+ patches
/// only for `repeat > 1`), and before 6.2 no update waits for a CPU
/// still running through the dispatcher. Parallel test threads thus
/// patched it under each other: the 5.15 qemu guest oopsed on the `int3`
/// at its patch site, in a thread mid-TEST_RUN. One run at a time leaves
/// no CPU inside it while another patches. x86 only (arm64 builds no
/// dispatcher image); tc's TEST_RUN never touches it.
static XDP_DISPATCHER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns `(retval, duration_ns, data_out)`. `duration_ns` is the
/// kernel's mean nanoseconds per iteration across `repeat` runs.
fn test_run_xdp_repeat(prog_fd: i32, packet: &[u8], repeat: u32) -> (u32, u32, Vec<u8>) {
    // XDP programs may grow the packet (VLAN push: +4). Allocate
    // output with headroom so the kernel doesn't truncate.
    let mut data_out = vec![0u8; packet.len() + 256];

    // CHECK_ATTR includes the reserved word after `batch_size`. Name
    // and initialize it rather than relying on implicit struct padding.
    let mut attr = TestRunAttr {
        prog_fd: prog_fd as u32,
        data_size_in: packet.len() as u32,
        data_size_out: data_out.len() as u32,
        data_in: packet.as_ptr() as u64,
        data_out: data_out.as_mut_ptr() as u64,
        repeat,
        ..Default::default()
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_TEST_RUN as libc::c_long,
            &mut attr as *mut _ as *const u8,
            std::mem::size_of::<TestRunAttr>() as u32,
        )
    };

    if ret != 0 {
        let e = std::io::Error::last_os_error();
        panic!(
            "BPF_PROG_TEST_RUN returned {ret} (errno {e}); input_len={} flags={} cpu={} \
             batch_size={} reserved={}",
            packet.len(),
            attr.flags,
            attr.cpu,
            attr.batch_size,
            attr.reserved,
        );
    }

    data_out.truncate(attr.data_size_out as usize);
    (attr.retval, attr.duration, data_out)
}

// --- Prefix parsing ---------------------------------------------------

fn parse_v4_prefix(s: &str) -> ([u8; 4], u8) {
    let (addr, len) = s.split_once('/').expect("CIDR");
    let addr: std::net::Ipv4Addr = addr.parse().expect("IPv4");
    (addr.octets(), len.parse().expect("prefix_len"))
}

fn parse_v6_prefix(s: &str) -> ([u8; 16], u8) {
    let (addr, len) = s.split_once('/').expect("CIDR");
    let addr: std::net::Ipv6Addr = addr.parse().expect("IPv6");
    (addr.octets(), len.parse().expect("prefix_len"))
}

// --- Packet builders --------------------------------------------------

/// Minimum Ethernet + IPv4 + TCP packet builder. Pads the TCP payload
/// with zeros if you ask for a specific `payload_len`.
pub struct Ipv4TcpBuilder {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub ttl: u8,
    pub tos: u8,
    pub frag_flags: u16, // network byte order: bit 15=res, 14=DF, 13=MF, 12..0=offset
    pub ihl: u8,         // normally 5; set >5 to produce IHL>5 via header option bytes
    pub tcp_flags: u8,   // TCP header byte 13; default SYN (0x02)
    /// Raw TCP option bytes appended after the fixed 20-byte header.
    /// Must be a multiple of 4 (padded with NOPs/EOL by the caller);
    /// data offset is derived. E.g. an MSS option for 1460:
    /// `vec![2, 4, 0x05, 0xb4]`.
    pub tcp_options: Vec<u8>,
    pub payload: Vec<u8>,
}

impl Default for Ipv4TcpBuilder {
    fn default() -> Self {
        Self {
            src_mac: [0xaa, 0, 0, 0, 0, 1],
            dst_mac: [0xbb, 0, 0, 0, 0, 2],
            src_ip: [10, 0, 0, 1],
            dst_ip: [10, 0, 0, 2],
            src_port: 1000,
            dst_port: 2000,
            ttl: 64,
            tos: 0,
            frag_flags: 0,
            ihl: 5,
            tcp_flags: 0x02, // SYN, the historical builder default
            tcp_options: Vec::new(),
            payload: Vec::new(),
        }
    }
}

/// Wrap a base Ethernet+IP packet with one 802.1Q tag inserted
/// between the MAC pair and the inner ethertype. `vid` is the 12-bit
/// VLAN ID; PCP/DEI are left zero.
pub fn insert_vlan_tag(base: &[u8], vid: u16) -> Vec<u8> {
    assert!(base.len() >= 14, "base packet must have Ethernet header");
    let mut out = Vec::with_capacity(base.len() + 4);
    out.extend_from_slice(&base[0..12]); // MAC pair
    out.extend_from_slice(&[0x81, 0x00]); // 802.1Q TPID
    out.extend_from_slice(&(vid & 0x0fff).to_be_bytes()); // TCI
    out.extend_from_slice(&base[12..]); // inner ethertype + rest
    out
}

impl Ipv4TcpBuilder {
    pub fn build(&self) -> Vec<u8> {
        assert!(
            self.tcp_options.len().is_multiple_of(4) && self.tcp_options.len() <= 40,
            "tcp_options must be 4-byte padded and fit the doff field"
        );
        let ip_header_len = (self.ihl as usize) * 4;
        let tcp_header_len = 20 + self.tcp_options.len();
        let total_len = (ip_header_len + tcp_header_len + self.payload.len()) as u16;
        let mut pkt = Vec::with_capacity(14 + total_len as usize);

        // Ethernet
        pkt.extend_from_slice(&self.dst_mac);
        pkt.extend_from_slice(&self.src_mac);
        pkt.extend_from_slice(&[0x08, 0x00]); // IPv4

        // IPv4
        let vihl_offset = pkt.len();
        pkt.push(0x40 | self.ihl); // version 4 | IHL
        pkt.push(self.tos);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]); // id
        pkt.extend_from_slice(&self.frag_flags.to_be_bytes());
        pkt.push(self.ttl);
        pkt.push(6); // TCP
        let check_offset = pkt.len();
        pkt.extend_from_slice(&[0, 0]); // checksum placeholder
        pkt.extend_from_slice(&self.src_ip);
        pkt.extend_from_slice(&self.dst_ip);
        // IHL > 5 → stuff option bytes (zero-filled "nop" x4 per extra word).
        for _ in 5..self.ihl {
            pkt.extend_from_slice(&[0x01, 0x01, 0x01, 0x01]); // four NOP options
        }

        // Compute IPv4 checksum over the header we just wrote.
        let ip_header = &pkt[vihl_offset..vihl_offset + ip_header_len];
        let csum = ipv4_checksum(ip_header);
        pkt[check_offset..check_offset + 2].copy_from_slice(&csum.to_be_bytes());

        // TCP header; flags from `tcp_flags`, options from `tcp_options`.
        pkt.extend_from_slice(&self.src_port.to_be_bytes());
        pkt.extend_from_slice(&self.dst_port.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 1]); // seq
        pkt.extend_from_slice(&[0, 0, 0, 0]); // ack
        let doff_words = (tcp_header_len / 4) as u8;
        pkt.push(doff_words << 4); // data offset in upper nibble
        pkt.push(self.tcp_flags);
        pkt.extend_from_slice(&[0xff, 0xff]); // window
        pkt.extend_from_slice(&[0, 0]); // checksum (zero - bpf recomputes incrementally)
        pkt.extend_from_slice(&[0, 0]); // urgent pointer
        pkt.extend_from_slice(&self.tcp_options);

        pkt.extend_from_slice(&self.payload);
        pkt
    }
}

/// Minimum Ethernet + IPv6 + TCP packet builder.
pub struct Ipv6TcpBuilder {
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub hop_limit: u8,
    pub next_hdr: u8, // 6 TCP, 17 UDP, 44 Fragment, etc.
    pub payload: Vec<u8>,
}

impl Default for Ipv6TcpBuilder {
    fn default() -> Self {
        Self {
            src_mac: [0xaa, 0, 0, 0, 0, 1],
            dst_mac: [0xbb, 0, 0, 0, 0, 2],
            src_ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            dst_ip: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            src_port: 1000,
            dst_port: 2000,
            hop_limit: 64,
            next_hdr: 6, // TCP
            payload: Vec::new(),
        }
    }
}

impl Ipv6TcpBuilder {
    pub fn build(&self) -> Vec<u8> {
        // If next_hdr is TCP/UDP, append a minimal L4 header. For other
        // next_hdrs (Fragment, Hop-by-Hop) tests supply payload manually.
        let l4_len = match self.next_hdr {
            6 | 17 => 20 + self.payload.len(),
            _ => self.payload.len(),
        };
        let payload_len = l4_len as u16;

        let mut pkt = Vec::with_capacity(14 + 40 + l4_len);
        // Ethernet
        pkt.extend_from_slice(&self.dst_mac);
        pkt.extend_from_slice(&self.src_mac);
        pkt.extend_from_slice(&[0x86, 0xdd]); // IPv6
                                              // IPv6 header
        pkt.extend_from_slice(&[0x60, 0, 0, 0]); // version=6, traffic class=0, flow=0
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(self.next_hdr);
        pkt.push(self.hop_limit);
        pkt.extend_from_slice(&self.src_ip);
        pkt.extend_from_slice(&self.dst_ip);

        match self.next_hdr {
            6 => {
                // TCP minimal
                pkt.extend_from_slice(&self.src_port.to_be_bytes());
                pkt.extend_from_slice(&self.dst_port.to_be_bytes());
                pkt.extend_from_slice(&[0, 0, 0, 1]);
                pkt.extend_from_slice(&[0, 0, 0, 0]);
                pkt.push(0x50);
                pkt.push(0x02);
                pkt.extend_from_slice(&[0xff, 0xff]);
                pkt.extend_from_slice(&[0, 0, 0, 0]);
                pkt.extend_from_slice(&self.payload);
            }
            17 => {
                // UDP
                pkt.extend_from_slice(&self.src_port.to_be_bytes());
                pkt.extend_from_slice(&self.dst_port.to_be_bytes());
                let udp_len = (8 + self.payload.len()) as u16;
                pkt.extend_from_slice(&udp_len.to_be_bytes());
                pkt.extend_from_slice(&[0, 0]);
                pkt.extend_from_slice(&self.payload);
            }
            _ => {
                // Extension header or unknown, caller-supplied payload only.
                pkt.extend_from_slice(&self.payload);
            }
        }
        pkt
    }
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    assert_eq!(header.len() % 2, 0, "header must be even-length");
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        // Skip the checksum field (bytes 10-11 of a standard IPv4 header).
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    // Subtract the checksum bytes we included (they were zero in practice
    // here since the builder leaves them as 0 before calling us).
    while sum >> 16 > 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
