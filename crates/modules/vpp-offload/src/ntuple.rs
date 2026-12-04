//! The ethtool half of MCAM steering: turning a [`crate::steer::RuleSet`]
//! into rules the NIC actually holds.
//!
//! [`crate::steer`] decides *what* should exist; this installs it and —
//! the part that matters — **reads every rule back and compares**.
//!
//! ## Why the readback is not optional
//!
//! `ethtool_rx_flow_spec` is not in `libc`, so its layout is written out
//! below from the uapi headers. A field in the wrong place does not
//! produce an error: the ioctl succeeds and the NIC holds a rule
//! matching something other than what was asked for. Traffic then
//! divides between the two forwarding tiers along a line nobody chose,
//! and every counter on both sides looks healthy.
//!
//! So [`insert`] issues `ETHTOOL_SRXCLSRLINS`, then `ETHTOOL_GRXCLSRULE`
//! for the same location, and refuses unless the addresses, masks,
//! ring_cookie and location all match. That makes the layout
//! self-validating the first time this runs on real hardware instead of
//! resting on arithmetic done from headers this codebase cannot compile
//! against. It is the same reasoning as the FIB readback verify, applied
//! to a struct definition rather than to a route.
//!
//! ## All-or-nothing
//!
//! [`NtupleSteering::steer`] removes everything it installed if any rule
//! fails. A partially steered port sends some allowlisted traffic to VPP
//! and the rest to the kernel — a third forwarding policy, one nobody
//! configured and no counter names. Refusing whole is the same rule
//! [`crate::steer::RuleSet::plan`] applies to the budget, enforced here
//! against the NIC rather than against arithmetic.
//!
//! ## Removal reads first, too
//!
//! `ETHTOOL_SRXCLSRLDEL` names a **location**, not a rule, and the
//! ledger's claim on a location can go stale in exactly the way the
//! audit already documents: an insert at an occupied slot replaces
//! rather than fails, so a slot this module recorded can hold somebody
//! else's classifier rule. Deleting by location alone therefore let a
//! reconfigure or a teardown break traffic belonging to a rule nobody
//! here installed (review finding).
//!
//! So [`NtupleSteering::remove_all`] reads each location back before
//! it deletes — and the test it applies is deliberately **not** the
//! audit's. See its doc comment: the audit asks "is this our rule", the
//! removal asks "will this keep steering into the VF we are about to
//! release", and the second question has to be answered `yes` for
//! rules the first would disown.
//!
//! ## Keeps come in two forms
//!
//! A keep (exemption) delivers to the PF either spread by RSS or pinned
//! to PF queue 0 ([`KeepForm`]). RSS is tried first, per port, and the
//! driver's answer decides ([`install`]). Every ownership question —
//! audit, slot reuse, removal — accepts BOTH forms ([`forms_of`]): a
//! queue-0 keep an older daemon left is this module's to account for
//! and to remove, and missing that is how keeps once survived teardown.

use crate::runtime::SteerOutcome;
use crate::steer::{L4Match, L4Proto, RuleMatch, RuleSet, Side, SteerRule};

/// `ETHTOOL_SRXCLSRLINS` — insert a classifier rule.
const ETHTOOL_SRXCLSRLINS: u32 = 0x0000_0032;
/// `ETHTOOL_SRXCLSRLDEL` — delete one by location.
const ETHTOOL_SRXCLSRLDEL: u32 = 0x0000_0031;
/// `ETHTOOL_GRXCLSRULE` — read one back by location.
const ETHTOOL_GRXCLSRULE: u32 = 0x0000_002f;
/// `IP_USER_FLOW`: match IPv4 addresses irrespective of protocol.
///
/// The protocol-specific flow types would need one rule per protocol per
/// prefix, multiplying MCAM consumption to express a policy that does
/// not mention protocols at all.
const IP_USER_FLOW: u32 = 0x0d;

/// `FLOW_MAC_EXT`, or'd into `flow_type`: the rule also matches
/// `h_ext.h_dest` under `m_ext.h_dest`. The otx2 driver turns it into an
/// NPC `DMAC` match (`otx2_prepare_flow_request`).
const FLOW_MAC_EXT: u32 = 0x4000_0000;

/// `FLOW_EXT`, or'd into `flow_type`: `h_ext`/`m_ext`'s `vlan_etype`,
/// `vlan_tci` and `data` are part of the match. The v5.15 otx2 driver
/// reads `vlan_tci` only under this flag, and only with a mask of
/// exactly `VLAN_VID_MASK` (0x0FFF) — any other non-zero mask is
/// `EINVAL`, which is why [`VLAN_VID_MASK`] is the one mask this module
/// ever writes there.
const FLOW_EXT: u32 = 0x8000_0000;

/// The three bits a `flow_type` can carry beside its base type
/// (`FLOW_EXT | FLOW_MAC_EXT | FLOW_RSS`), masked off to recover it.
const FLOW_FLAGS: u32 = 0xE000_0000;

/// `FLOW_RSS`, or'd into `flow_type`: the rule's action is an RSS
/// context (`ethtool_rxnfc.rss_context`) rather than one queue, and
/// `ring_cookie`'s queue field becomes an offset into the queue RSS
/// picks. The otx2 driver turns it into `NIX_RX_ACTIONOP_RSS` on the
/// context's group (`otx2_add_flow_msg`) and masks it off before
/// building the match (`otx2_prepare_flow_request`), which is why it is
/// one of [`FLOW_FLAGS`].
///
/// How a [`KeepForm::Rss`] keep spreads the kernel's share of a steered
/// port across the PF's queues instead of pinning it to queue 0.
const FLOW_RSS: u32 = 0x2000_0000;

/// The RSS context a [`KeepForm::Rss`] keep names: 0, the PF's default
/// context — the one carrying every frame no rule matches — so exempt
/// traffic lands exactly as it would on an unsteered port. A lab probe
/// on the production firmware (2026-10-07) inserted `context 0 action 0`
/// on this driver and read it back with `FLOW_RSS` and context 0
/// intact, so no dedicated context is created.
const KEEP_RSS_CONTEXT: u32 = 0;

/// How a [`crate::steer::RuleAction::Keep`] rule hands its traffic to
/// the kernel.
///
/// The exemptions began as a few of the router's own /32s carrying
/// control-plane traffic, where one queue was an accepted cost. They
/// grew into bulk traffic — WAN /31s (every NAT'd flow's return path),
/// whole LAN subnets, IX LANs, a CGNAT /10 — and every port's queue-0
/// IRQ sits on CPU 0 by default, so all of it converged on ONE core. On
/// a production gateway (2026-10-07) that core sat at 99% softirq while
/// the others idled, the PF dropped thousands of frames a second, a
/// directly connected next hop lost 30% of pings at 618 ms, and transit
/// BGP sessions fell on hold-timer expiry. [`Self::Rss`] is the fix;
/// [`Self::Queue0`] is the fallback where the driver will not take it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepForm {
    /// `FLOW_RSS` on [`KEEP_RSS_CONTEXT`]: spread across the PF's queues
    /// the way unsteered traffic is.
    Rss,
    /// `ring_cookie` 0, no RSS: every frame onto PF queue 0 — the only
    /// form builds before 0.6.0 installed, and the fallback for a port
    /// whose driver refuses or silently drops the RSS action.
    Queue0,
}

impl KeepForm {
    /// The word `packetframe status` and the metrics use.
    pub fn label(self) -> &'static str {
        match self {
            Self::Rss => "rss",
            Self::Queue0 => "queue0",
        }
    }
}

/// What a port's driver did with the first [`KeepForm::Rss`] keep this
/// process inserted on it, and therefore the form its keeps take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepVerdict {
    pub form: KeepForm,
    /// Why the port fell back to [`KeepForm::Queue0`]: what the driver
    /// answered. `None` for [`KeepForm::Rss`].
    pub why: Option<String>,
}

/// One port with keep rules in the ledger, and the form they were
/// installed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeepPort {
    pub iface: String,
    /// `None` when no steer in this process has installed them — they
    /// were inherited from a previous daemon and may be either form
    /// until the next steer rewrites them (which migrates a queue-0 keep
    /// to RSS wherever the driver takes it). The steering audit reports
    /// which form the NIC actually holds
    /// ([`crate::runtime::SteeringAudit::keeps_observed`]).
    pub verdict: Option<KeepVerdict>,
}

/// `TCP_V6_FLOW`: `ethtool_tcpip6_spec`, matched here on a port only.
const TCP_V6_FLOW: u32 = 0x05;
/// `UDP_V6_FLOW`: same union member as TCP.
const UDP_V6_FLOW: u32 = 0x06;
/// `IPV6_USER_FLOW`: `ethtool_usrip6_spec`, matched here on `l4_proto`.
const IPV6_USER_FLOW: u32 = 0x0e;
/// `ETHER_FLOW`: `struct ethhdr` — destination MAC and ethertype.
const ETHER_FLOW: u32 = 0x12;

/// `ETH_P_IPV6`.
const ETH_P_IPV6: u16 = 0x86DD;
/// `VLAN_VID_MASK`: the VID bits of a TCI. PCP and DEI are ignored — the
/// stored form of the CLI's `vlan <vid> m 0xf000` (the CLI's `m` names
/// bits to IGNORE and is inverted on the way in; see [`flow_spec`]).
const VLAN_VID_MASK: u16 = 0x0FFF;

/// `struct ethhdr` within the union: `h_dest[6]`, `h_source[6]`,
/// `h_proto` (be16). Packed in the uapi, so no padding.
const ETH_DEST_OFFSET: usize = 0;
const ETH_PROTO_OFFSET: usize = 12;
/// `struct ethtool_tcpip6_spec`: `ip6src[4]`, `ip6dst[4]` (32 bytes),
/// then `psrc` and `pdst` (be16 each), then `tclass`.
const TCPIP6_PSRC_OFFSET: usize = 32;
const TCPIP6_PDST_OFFSET: usize = 34;
/// `struct ethtool_usrip6_spec`: the two addresses, `l4_4_bytes` (be32),
/// `tclass`, then `l4_proto`.
const USRIP6_L4_PROTO_OFFSET: usize = 37;

/// `ip_ver` within `ethtool_usrip4_spec` — after ip4src, ip4dst,
/// l4_4_bytes and tos.
const IP_VER_OFFSET: usize = 13;
/// `ETH_RX_NFC_IP4`, the value `ethtool` puts in `ip_ver`.
const ETH_RX_NFC_IP4: u8 = 1;

/// The table size assumed where there is no interface to ask.
///
/// Measured on the EFG's `rvu-nicpf` on 2026-08-05: locations 0..=15 are
/// accepted and 16 upward are rejected. Reached only by
/// [`crate::steer::McamBudget::default`] — tests and the non-Linux stub.
/// Production goes through [`rule_table`], because a constant is exactly
/// what put `base: 1024` in this file.
pub const FALLBACK_TABLE_SIZE: u32 = 16;

/// [`rule_table`], with this module's own rules counted as free.
///
/// Planning excludes every occupied slot, and on a port that is already
/// steered most of the occupants are OURS — so a re-plan (a daemon
/// restart adopting a steered VPP, or a reload that steers one more
/// port, since every steering port's table is intersected) could use
/// only the slots its own rules left over. Any plan filling more than
/// half the table then refused to re-plan at all: at the default 16
/// slots, 13 installed rules left 3 (Codex on #249). Planning is
/// deterministic over the free set, so counting our slots as free makes
/// an unchanged plan land on exactly the locations it already holds —
/// `steer` then finds nothing stale and nothing to move.
///
/// A slot is ours only if the durable ledger (`recorded`) names it AND
/// the NIC still holds our rule there: a diversion into our VF
/// (`ring_cookie` names `vf_index`), or a rule matching the recorded
/// plan's rule for that location, which is how a cookie-zero
/// exemption is told from a stranger's. A slot somebody took while we
/// were down stays occupied — the ledger is a candidate list, never the
/// authority.
pub fn rule_table_reclaiming(
    iface: &str,
    vf_index: u32,
    recorded: &[u32],
    recorded_plan: Option<&RuleSet>,
) -> Result<RuleTable, String> {
    let mut table = rule_table(iface)?;
    let mut ours = Vec::new();
    for &loc in table.occupied.iter().filter(|l| recorded.contains(l)) {
        let Some(got) = read_rule(iface, loc)? else {
            // Emptied since the table read (a controller classifier
            // reset, say): free now, so it must leave `occupied` too.
            ours.push(loc);
            continue;
        };
        // The VF field, not the whole cookie: a rule into another queue
        // of our VF is still ours, as `remove_all` already judges it.
        let diverts_to_us =
            ring_cookie_vf(got.fs.ring_cookie) == ring_cookie_vf(ring_cookie(vf_index));
        // Either keep form: a queue-0 keep an older daemon installed is
        // reclaimed like an RSS one, so the re-plan lands on its slot
        // and the steer rewrites it in place.
        let planned_here = recorded_plan.is_some_and(|plan| {
            plan.rules
                .iter()
                .any(|r| r.location == loc && held_form(r, vf_index, loc, &got).is_some())
        });
        if diverts_to_us || planned_here {
            ours.push(loc);
        }
    }
    table.occupied.retain(|l| !ours.contains(l));
    Ok(table)
}

/// The `loc` space one interface actually offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTable {
    /// Locations run `0..size`. From the driver, not from us.
    pub size: u32,
    /// Locations already holding a rule — anyone's, not just ours.
    pub occupied: Vec<u32>,
}

/// Ask `iface` how big its ntuple table is and what already sits in it.
///
/// The one number that governs a `loc`, read from the thing that
/// enforces it. Note the failure mode this replaces is not a wrong
/// answer but a plausible one: `npc/mcam_info` reports a real, correct,
/// entirely different quantity, and nothing about reading it feels like
/// a guess.
pub fn rule_table(iface: &str) -> Result<RuleTable, String> {
    sys::rule_table(iface)
}

/// `union ethtool_flow_union` — sized by its `hdata[52]` member.
#[repr(C)]
#[derive(Clone, Copy)]
struct FlowUnion {
    hdata: [u8; 52],
}

/// `struct ethtool_flow_ext`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FlowExt {
    padding: [u8; 2],
    h_dest: [u8; 6],
    vlan_etype: u16,
    vlan_tci: u16,
    data: [u32; 2],
}

/// `struct ethtool_rx_flow_spec`.
///
/// The `ring_cookie` is `u64` and therefore forces 8-byte alignment,
/// which is where the padding between `m_ext` and it comes from. The
/// size assertion below records that arithmetic — but it only proves the
/// arithmetic is self-consistent, not that it matches the kernel, which
/// is what the readback is for.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RxFlowSpec {
    flow_type: u32,
    h_u: FlowUnion,
    h_ext: FlowExt,
    m_u: FlowUnion,
    m_ext: FlowExt,
    ring_cookie: u64,
    location: u32,
}

const _: () = assert!(core::mem::size_of::<FlowUnion>() == 52);
const _: () = assert!(core::mem::size_of::<FlowExt>() == 20);
const _: () = assert!(core::mem::size_of::<RxFlowSpec>() == 168);
// The uapi offsets, member by member (`include/uapi/linux/ethtool.h`,
// v5.15): `ethtool_flow_ext` is padding[2], h_dest[6], vlan_etype,
// vlan_tci, data[2]; `ethtool_rx_flow_spec` puts `ring_cookie` on its
// 8-byte boundary after `m_ext`. The v6 shapes are the first to use
// `vlan_tci`, so its offset is pinned rather than inferred from a size.
const _: () = assert!(core::mem::offset_of!(FlowExt, h_dest) == 2);
const _: () = assert!(core::mem::offset_of!(FlowExt, vlan_etype) == 8);
const _: () = assert!(core::mem::offset_of!(FlowExt, vlan_tci) == 10);
const _: () = assert!(core::mem::offset_of!(FlowExt, data) == 12);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, h_u) == 4);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, h_ext) == 56);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, m_u) == 76);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, m_ext) == 128);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, ring_cookie) == 152);
const _: () = assert!(core::mem::offset_of!(RxFlowSpec, location) == 160);

/// `struct ethtool_rxnfc`, up to and including `rule_cnt`.
///
/// Enough for every command that names a single rule. `GRXCLSRLALL`
/// needs the trailing `rule_locs[]` as well and uses its own struct in
/// `sys`, because appending an array to this one lands it four bytes
/// past where the kernel writes.
///
/// Teardown still removes only the locations the ledger records — a slot
/// this module did not choose is one it cannot account for — so the
/// enumeration feeds slot *selection*, never removal.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rxnfc {
    cmd: u32,
    flow_type: u32,
    data: u64,
    fs: RxFlowSpec,
    /// `union { rule_cnt; rss_context; }` in the uapi: the rule count
    /// for the enumeration commands, and for `SRXCLSRLINS` /
    /// `GRXCLSRULE` the RSS context of a `FLOW_RSS` rule — written on
    /// insert, returned on readback (`otx2_get_flow` copies the flow's
    /// `rss_ctx_id` here). One field because it is one storage slot;
    /// [`Held::rss_context`] is the name the readback gives it.
    rule_cnt: u32,
}

const _: () = assert!(core::mem::offset_of!(Rxnfc, rule_cnt) == 184);

/// One rule as `ETHTOOL_GRXCLSRULE` returns it: the flow spec, plus the
/// RSS context that rides OUTSIDE it, in [`Rxnfc::rule_cnt`].
///
/// The context matters only under `FLOW_RSS` — a queue-0 keep's union
/// slot is meaningless — and every comparison here reads it only then
/// ([`context_ok`]). Carried beside the spec rather than folded into it
/// because the spec is the uapi struct and has nowhere to put it.
#[derive(Clone, Copy, Default)]
struct Held {
    fs: RxFlowSpec,
    rss_context: u32,
}

impl Held {
    fn of(req: &Rxnfc) -> Self {
        Self {
            fs: req.fs,
            rss_context: req.rule_cnt,
        }
    }
}

/// The RSS half of a readback comparison: a rule asked for under
/// `FLOW_RSS` must come back on [`KEEP_RSS_CONTEXT`]. Whether `FLOW_RSS`
/// itself survived is `flow_type`'s comparison, which is whole.
fn context_ok(asked: &RxFlowSpec, got: &Held) -> bool {
    asked.flow_type & FLOW_RSS == 0 || got.rss_context == KEEP_RSS_CONTEXT
}

impl Default for FlowUnion {
    fn default() -> Self {
        Self { hdata: [0; 52] }
    }
}

/// `(vf + 1) << 32`, the raw `ring_cookie` that steers to a VF.
///
/// The `+ 1` is not an off-by-one: the PF's own queue 0 is cookie 0, so
/// VF indices are offset by one to keep 0 meaning "the PF". `ethtool`'s
/// `vf N` keyword encodes something else on this driver and the rule
/// silently lands on the wrong target — gate 0a established this by
/// inserting both forms and reading back what the NIC actually stored,
/// which is also why the readback here is not paranoia.
pub fn ring_cookie(vf_index: u32) -> u64 {
    (u64::from(vf_index) + 1) << 32
}

/// `ETHTOOL_RX_FLOW_SPEC_RING_VF`, the VF field of a `ring_cookie`.
const RING_VF_MASK: u64 = 0x0000_00FF_0000_0000;
/// `ETHTOOL_RX_FLOW_SPEC_RING_VF_OFF`.
const RING_VF_SHIFT: u32 = 32;

/// The VF a `ring_cookie` names — `ethtool_get_flow_spec_ring_vf()`.
///
/// The cookie is two fields, not one number: the VF in bits 32..40 and a
/// **queue index within that VF** in bits 0..32
/// (`ETHTOOL_RX_FLOW_SPEC_RING`). Everything this module installs leaves
/// the queue at zero, so [`ring_cookie`] and the whole cookie agree for
/// our own rules and comparing the raw `u64` looks right.
///
/// It is not right for the question [`NtupleSteering::remove_all`] asks.
/// A rule steering to *queue 3 of our VF* carries `(vf + 1) << 32 | 3`,
/// which is not equal to anything we would write — so whole-cookie
/// equality classified it as somebody else's, left it in place, and let
/// `unsteer` report the VF safe to release with MCAM still pointing
/// into it (review finding on this PR). That is the blackhole the
/// readback was added to prevent, reintroduced by the comparison meant
/// to prevent it.
///
/// Returns the field, so `0` means the PF: VF indices are offset by one
/// in the cookie, which is what [`ring_cookie`]'s `+ 1` is.
fn ring_cookie_vf(cookie: u64) -> u64 {
    (cookie & RING_VF_MASK) >> RING_VF_SHIFT
}

/// Netmask for a prefix length.
///
/// `0` and `32` are called out because the obvious `!0 << (32 - n)`
/// shifts a `u32` by 32 at `n == 0`, which panics in debug and is
/// undefined in release.
pub fn mask_for(prefix_len: u8) -> u32 {
    match prefix_len {
        0 => 0,
        n if n >= 32 => u32::MAX,
        n => u32::MAX << (32 - n),
    }
}

/// Build the flow spec for one rule. Split out so the encoding is
/// testable without a NIC — every field the NIC matches on is decided
/// here.
///
/// **A set bit in `m_u` means MATCH, and a zero means ignore** — so the
/// mask is the netmask itself and every field this rule does not name is
/// left at zero.
///
/// `ethtool -n` prints the OPPOSITE of what it stores. Its CLI `m`
/// argument means "bits to ignore", and it inverts on the way in and on
/// the way out, so a /24 the user typed as `m 0.0.0.255` displays as
/// `0.0.0.255` and sits in the struct as `ff ff ff 00`. Reading that
/// printed value as the stored one is how this function briefly grew an
/// all-ones default and a complemented mask, which asked the NIC to
/// match `proto == 0`, `tos == 0`, `ip_ver == 0`, the other address
/// against `0.0.0.0`, and 37 bytes of padding — rejected with
/// `EOPNOTSUPP`, on hardware, having been "fixed" from something that
/// was already right.
///
/// The bytes below are the ground truth, read back with `GRXCLSRULE`
/// from a rule `ethtool` inserted for source `192.0.2.0/24` to VF 0
/// on 2026-08-06:
///
/// ```text
/// flow_type  : 0d 00 00 00
/// h_u[0:16]  : c0 00 02 00 00 00 00 00 00 00 00 00 00 01 00 00
/// m_u[0:16]  : ff ff ff 00 00 00 00 00 00 00 00 00 00 00 00 00
/// ring_cookie: 00 00 00 00 01 00 00 00
/// ```
///
/// A decoded display is not the wire format. `GRXCLSRULE` was available
/// the whole time and would have settled it in one command.
///
/// ## The v6 shapes
///
/// Each is the stored form of a CLI rule inserted on the production
/// kernel on 2026-09-26, under the same mask rule: a set bit compares.
///
/// - [`RuleMatch::V6Frame`] with `l4: Some(p)` ← `flow-type tcp6|udp6
///   dst-mac <MAC> vlan <vid> m 0xf000`: `TCP_V6_FLOW`/`UDP_V6_FLOW |
///   FLOW_EXT | FLOW_MAC_EXT`; the union and its mask all zero (no
///   address, no port — the flow type alone carries the L4 term), the
///   MAC in `h_ext.h_dest` under an all-ones `m_ext.h_dest` exactly as
///   the v4 divert scopes it, and `h_ext.vlan_tci` = the VID under
///   `m_ext.vlan_tci` = 0x0FFF. Untagged drops `FLOW_EXT` and the VLAN
///   term. All be16 fields are written big-endian.
/// - [`RuleMatch::V6Frame`] with `l4: None` ← `flow-type ether proto
///   0x86dd dst <MAC> vlan <vid> m 0xf000`, the whole-ethertype rule
///   (never planned now; encoded so a recorded one is still recognised
///   on readback): `ETHER_FLOW | FLOW_EXT`; the MAC in the union's
///   `ethhdr.h_dest` (NOT `h_ext` — `ETHER_FLOW` carries its own
///   destination, and `FLOW_MAC_EXT` stays clear) under an all-ones
///   mask, `h_proto` 0x86DD under 0xFFFF, the VLAN as above.
/// - [`RuleMatch::V6L4`] `Proto(n)` ← `flow-type ip6 l4proto n`:
///   `IPV6_USER_FLOW`, `l4_proto` = n under 0xFF, nothing else.
/// - [`RuleMatch::V6L4`] `Port` ← `flow-type tcp6|udp6 dst-port|src-port
///   n`: `TCP_V6_FLOW`/`UDP_V6_FLOW`, the port under 0xFFFF, nothing
///   else — no address, since every v6 address field is what the AF
///   rejects with 710.
///
/// ## The keep's two forms
///
/// `form` decides a [`crate::steer::RuleAction::Keep`]'s action and
/// nothing else; a diversion ignores it. Both forms carry `ring_cookie`
/// 0 — no VF bits, so the PF; queue field 0. [`KeepForm::Queue0`] stops
/// there, which the driver encodes as `NIX_RX_ACTIONOP_UCAST` toward PF
/// queue 0. [`KeepForm::Rss`] adds `FLOW_RSS` to `flow_type` and names
/// [`KEEP_RSS_CONTEXT`] in the request's `rss_context` (see [`insert`]),
/// which the driver encodes as `NIX_RX_ACTIONOP_RSS` on the default
/// context's group — the queue 0 in the cookie becoming an offset of 0
/// into whichever queue the hash picks. The stored form of the CLI's
/// `context 0 action 0`.
fn flow_spec_as(rule: &SteerRule, vf_index: u32, form: KeepForm) -> RxFlowSpec {
    let mut fs = RxFlowSpec {
        // Divert → the VF's cookie. Keep → 0: the PF, the kernel path.
        // The exemption rules' whole job is that second arm; see
        // `RuleAction::Keep` for the measured traffic it rescues.
        ring_cookie: match rule.action {
            crate::steer::RuleAction::Divert => ring_cookie(vf_index),
            crate::steer::RuleAction::Keep => 0,
        },
        location: rule.location,
        ..RxFlowSpec::default()
    };
    let rss = rule.action == crate::steer::RuleAction::Keep && form == KeepForm::Rss;
    match rule.shape {
        RuleMatch::V4 {
            prefix,
            prefix_len,
            side,
            dmac,
        } => {
            fs.flow_type = IP_USER_FLOW;
            // `ethtool_usrip4_spec` lays out as ip4src, ip4dst,
            // l4_4_bytes, tos, ip_ver, proto — so the two addresses are
            // the first eight bytes of the union, in network order.
            let addr = prefix.octets();
            let mask = mask_for(prefix_len).to_be_bytes();
            let off = match side {
                Side::Src => 0,
                Side::Dst => 4,
            };
            fs.h_u.hdata[off..off + 4].copy_from_slice(&addr);
            fs.m_u.hdata[off..off + 4].copy_from_slice(&mask);
            // `ip_ver`, at offset 13. Its mask is zero, so the driver
            // ignores the value — this is here only because the one rule
            // known to be accepted by this NIC carries it, and matching a
            // proven-good sample byte for byte costs nothing.
            fs.h_u.hdata[IP_VER_OFFSET] = ETH_RX_NFC_IP4;
            // Only frames addressed to the router: see `RuleMatch::V4`.
            if let Some(mac) = dmac {
                fs.flow_type |= FLOW_MAC_EXT;
                fs.h_ext.h_dest = mac;
                fs.m_ext.h_dest = [0xff; 6];
            }
        }
        RuleMatch::V6Frame { dmac, vlan, l4 } => {
            match l4 {
                Some(proto) => {
                    fs.flow_type = match proto {
                        L4Proto::Tcp => TCP_V6_FLOW,
                        L4Proto::Udp => UDP_V6_FLOW,
                    } | FLOW_MAC_EXT;
                    fs.h_ext.h_dest = dmac;
                    fs.m_ext.h_dest = [0xff; 6];
                }
                None => {
                    fs.flow_type = ETHER_FLOW;
                    fs.h_u.hdata[ETH_DEST_OFFSET..ETH_DEST_OFFSET + 6].copy_from_slice(&dmac);
                    fs.m_u.hdata[ETH_DEST_OFFSET..ETH_DEST_OFFSET + 6].copy_from_slice(&[0xff; 6]);
                    fs.h_u.hdata[ETH_PROTO_OFFSET..ETH_PROTO_OFFSET + 2]
                        .copy_from_slice(&ETH_P_IPV6.to_be_bytes());
                    fs.m_u.hdata[ETH_PROTO_OFFSET..ETH_PROTO_OFFSET + 2]
                        .copy_from_slice(&[0xff; 2]);
                }
            }
            if let Some(vid) = vlan {
                fs.flow_type |= FLOW_EXT;
                // `__be16` in the uapi; the struct field is a plain u16,
                // so the byte order is applied here.
                fs.h_ext.vlan_tci = vid.to_be();
                fs.m_ext.vlan_tci = VLAN_VID_MASK.to_be();
            }
        }
        RuleMatch::V6L4(L4Match::Proto(proto)) => {
            fs.flow_type = IPV6_USER_FLOW;
            fs.h_u.hdata[USRIP6_L4_PROTO_OFFSET] = proto;
            fs.m_u.hdata[USRIP6_L4_PROTO_OFFSET] = 0xff;
        }
        RuleMatch::V6L4(L4Match::Port { proto, side, port }) => {
            fs.flow_type = match proto {
                L4Proto::Tcp => TCP_V6_FLOW,
                L4Proto::Udp => UDP_V6_FLOW,
            };
            let off = match side {
                Side::Src => TCPIP6_PSRC_OFFSET,
                Side::Dst => TCPIP6_PDST_OFFSET,
            };
            fs.h_u.hdata[off..off + 2].copy_from_slice(&port.to_be_bytes());
            fs.m_u.hdata[off..off + 2].copy_from_slice(&[0xff; 2]);
        }
    }
    if rss {
        fs.flow_type |= FLOW_RSS;
    }
    fs
}

/// [`flow_spec_as`] in the queue-0 form — what every fixture written
/// before the RSS keep describes, and the encoding a diversion has in
/// either form.
#[cfg(test)]
fn flow_spec(rule: &SteerRule, vf_index: u32) -> RxFlowSpec {
    flow_spec_as(rule, vf_index, KeepForm::Queue0)
}

/// The forms this module can have installed `rule` in: both for a keep
/// — RSS, and the queue-0 form every earlier build installed and the
/// fallback still does — and one for a diversion, whose encoding does
/// not depend on the form.
///
/// Every OWNERSHIP question asks all of them. A keep a previous daemon
/// installed at queue 0 is ours whatever this process would install
/// today, and reading it as a stranger's is the bug this module already
/// paid for once (keeps surviving teardown): an adopted ledger's queue-0
/// keeps would be disowned, dropped from the ledger, and left in the
/// MCAM pinning traffic to one core forever.
fn forms_of(rule: &SteerRule) -> &'static [KeepForm] {
    match rule.action {
        crate::steer::RuleAction::Keep => &[KeepForm::Rss, KeepForm::Queue0],
        crate::steer::RuleAction::Divert => &[KeepForm::Rss],
    }
}

/// Which form of `rule`, stamped at `loc`, the NIC holds — under the
/// audit's strict comparison ([`audit_matches`]) plus the RSS context.
/// `None` when it holds none of them. For a diversion the form is
/// meaningless; only `Some` versus `None` is.
fn held_form(rule: &SteerRule, vf_index: u32, loc: u32, got: &Held) -> Option<KeepForm> {
    forms_of(rule).iter().copied().find(|&form| {
        let asked = RxFlowSpec {
            location: loc,
            ..flow_spec_as(rule, vf_index, form)
        };
        audit_matches(&asked, &got.fs) && context_ok(&asked, got)
    })
}

/// [`held_form`] under the LOOSE comparison ([`matches`]): the same
/// rule identity, possibly narrowed. The audit's "damaged copy" test.
fn resembles(rule: &SteerRule, vf_index: u32, loc: u32, got: &Held) -> bool {
    forms_of(rule).iter().any(|&form| {
        let asked = RxFlowSpec {
            location: loc,
            ..flow_spec_as(rule, vf_index, form)
        };
        matches(&asked, &got.fs)
    })
}

/// Whether a rule read back from the NIC is still ours in the sense the
/// AUDIT cares about: same match, and no narrower.
///
/// [`matches`] deliberately compares only the bytes we set, because a
/// driver may normalise fields we left zero and refusing a correctly
/// installed rule would be worse than tolerating a cosmetic difference.
/// That tolerance has a hole the audit cannot afford: a foreign rule
/// that keeps our addresses and ring cookie while ADDING a protocol,
/// TOS or L4 constraint compares equal, and quietly stops offloading
/// some of the traffic we think is steered (review finding).
///
/// So this adds the whole MASK. The mask is what decides breadth — a
/// value with no mask bits behind it constrains nothing, which is
/// exactly why `matches` can ignore values — so comparing every mask
/// byte catches a narrowing without inheriting the false-refusal risk.
///
/// Safe to be this strict because the NIC was asked. Reading our own
/// four rules back on the shadow (2026-08-11) returned stored masks of
/// zero for TOS, protocol and L4 bytes, on rules installed with those
/// left zero — the driver invents nothing there. Note `ethtool -n`
/// PRINTS masks complemented, so those read as `0xff`/`0xffffffff` on
/// screen; the stored bytes are zero. Mistaking the display for the
/// wire cost a merged PR once already (#134).
///
/// Separate from `matches` on purpose, and used only by the audit: a
/// false positive here costs a Degraded health line, while the same
/// false positive in `insert` refuses to steer traffic. Those are not
/// worth the same and must not share a predicate.
fn audit_matches(asked: &RxFlowSpec, got: &RxFlowSpec) -> bool {
    matches(asked, got) && asked.m_u.hdata == got.m_u.hdata
}

/// Whether a rule read back from the NIC is the one we asked it to hold.
///
/// Compares only what was set: a driver may normalise fields we left
/// zero, and failing on that would refuse a correctly installed rule.
/// What it must not tolerate is a difference in the four things that
/// decide behaviour — which addresses match, how much of them, and where
/// the packet goes.
///
/// `flow_type` is compared WHOLE, flag bits included: `FLOW_EXT` turns
/// the VLAN term on, `FLOW_MAC_EXT` the MAC scope, and a rule that
/// gained or lost either matches different traffic under identical
/// bytes elsewhere.
///
/// ## Two comparisons, by shape
///
/// **v4 (`IP_USER_FLOW`) is unchanged**: the eight address bytes and
/// their masks, and the `h_ext` MAC scope. It tolerates any `vlan_tci`
/// — not on evidence the driver writes one back (otx2 returns the spec
/// it stored, verbatim), but because a v4 rule never sets `FLOW_EXT`,
/// and without that flag the driver never reads `vlan_tci` at all
/// (`otx2_prepare_flow_request`), so no value there can change what the
/// rule matches. Holding the v4 comparison fixed keeps the readback
/// verdict on every rule already in production exactly as it was.
///
/// **The v6 shapes compare everything that can decide a match**, by the
/// rule that makes the audit's strictness safe: a value only matters
/// under a set mask bit. So the whole 52-byte `m_u` must equal, the
/// whole `h_u` must equal UNDER that mask (the ethertype, the MAC, the
/// L4 port, `l4_proto` — whichever the shape set), and under `FLOW_EXT`
/// the same for `vlan_tci`, `vlan_etype` and `data` (whose second word
/// can switch the rule to the default entry's action — a different
/// fate, not a different match). Under `FLOW_MAC_EXT` the ext MAC is
/// compared the same way. Values under zero mask are free to differ: a
/// driver normalising them changes nothing.
fn matches(asked: &RxFlowSpec, got: &RxFlowSpec) -> bool {
    let common = asked.flow_type == got.flow_type
        && asked.location == got.location
        && asked.ring_cookie == got.ring_cookie;
    if !common {
        return false;
    }
    if asked.flow_type & !FLOW_FLAGS == IP_USER_FLOW {
        return asked.h_u.hdata[..8] == got.h_u.hdata[..8]
            && asked.m_u.hdata[..8] == got.m_u.hdata[..8]
            // The MAC scope decides breadth as much as the addresses do:
            // a rule that lost it diverts bridged frames.
            && asked.h_ext.h_dest == got.h_ext.h_dest
            && asked.m_ext.h_dest == got.m_ext.h_dest;
    }
    let masked_eq =
        |a: &[u8], b: &[u8], m: &[u8]| a.iter().zip(b).zip(m).all(|((a, b), m)| a & m == b & m);
    let union_ok = asked.m_u.hdata == got.m_u.hdata
        && masked_eq(&asked.h_u.hdata, &got.h_u.hdata, &asked.m_u.hdata);
    let ext_ok = asked.flow_type & FLOW_EXT == 0 || {
        let (a, g) = (&asked.m_ext, &got.m_ext);
        a.vlan_tci == g.vlan_tci
            && a.vlan_etype == g.vlan_etype
            && a.data == g.data
            && asked.h_ext.vlan_tci & a.vlan_tci == got.h_ext.vlan_tci & a.vlan_tci
            && asked.h_ext.vlan_etype & a.vlan_etype == got.h_ext.vlan_etype & a.vlan_etype
            && asked
                .h_ext
                .data
                .iter()
                .zip(got.h_ext.data)
                .zip(a.data)
                .all(|((x, y), m)| x & m == y & m)
    };
    let mac_ok = asked.flow_type & FLOW_MAC_EXT == 0
        || (asked.m_ext.h_dest == got.m_ext.h_dest
            && masked_eq(&asked.h_ext.h_dest, &got.h_ext.h_dest, &asked.m_ext.h_dest));
    union_ok && ext_ok && mac_ok
}

#[cfg(all(target_os = "linux", not(test)))]
mod sys {
    use super::{RuleTable, RxFlowSpec, Rxnfc};

    /// `ETHTOOL_GRXCLSRLALL` — enumerate installed locations, and report
    /// how many the table holds. Lives here rather than beside the other
    /// command codes because it is the only one whose buffer is
    /// variable-length, and `RxnfcAll` below is why.
    const ETHTOOL_GRXCLSRLALL: u32 = 0x0000_0030;

    /// `ETHTOOL_GRXCLSRLCNT` — how many rules are installed.
    ///
    /// Not redundant with `GRXCLSRLALL`, and skipping it is a bug this
    /// module already shipped once: see [`rule_table`].
    const ETHTOOL_GRXCLSRLCNT: u32 = 0x0000_002e;

    /// The most locations one query will enumerate.
    ///
    /// The largest table `steer-capacity` can ask for, so any table this
    /// module sized is describable; a driver reporting more rules than
    /// this fails loudly rather than returning a short list, which would
    /// make occupied slots look free.
    const MAX_ENUMERATED_RULES: usize = packetframe_common::config::VPP_MAX_STEER_CAPACITY as usize;

    /// `struct ethtool_rxnfc` **with its trailing `rule_locs[]`**.
    ///
    /// Written flat rather than as `{ Rxnfc, [u32; N] }` because that
    /// nesting is wrong in a way that compiles: `Rxnfc` ends on a `u32`
    /// at offset 184 but carries 8-byte alignment from its `data` field,
    /// so `size_of` rounds it to 192 and the array would start four
    /// bytes past where the kernel writes. The offset assertion below is
    /// the check, not the layout comment.
    #[repr(C)]
    struct RxnfcAll {
        cmd: u32,
        flow_type: u32,
        data: u64,
        fs: RxFlowSpec,
        rule_cnt: u32,
        rule_locs: [u32; MAX_ENUMERATED_RULES],
    }

    const _: () = assert!(core::mem::offset_of!(RxnfcAll, rule_locs) == 188);

    /// Two ioctls, and the first one is not optional.
    ///
    /// `rule_cnt` on the way IN is not "the size of my buffer" to this
    /// driver — it is *how many rules to go and find*. `otx2_get_all_flows`
    /// walks locations upward until it has collected that many, and
    /// `otx2_get_flow` returns `EINVAL` once `location >= max_flows`. So
    /// asking for a generous 64 on a table holding four rules walks off
    /// the end and returns that `EINVAL` as the result of the whole call.
    /// That is what this function did when it shipped, and it failed on
    /// the first box it ran against.
    ///
    /// `GRXCLSRLCNT` first, then ask for exactly that many — which is what
    /// `ethtool -n` does, and why `ethtool -n` worked throughout the
    /// session where this did not. With zero rules installed the second
    /// call requests zero, the driver's loop does not run, and `data`
    /// still comes back carrying the table size.
    pub(in crate::ntuple) fn rule_table(iface: &str) -> Result<RuleTable, String> {
        let mut cnt = Rxnfc {
            cmd: ETHTOOL_GRXCLSRLCNT,
            ..Rxnfc::default()
        };
        ethtool(iface, &mut cnt).map_err(|e| describe(iface, "counting ntuple rules", &e))?;
        let installed = cnt.rule_cnt as usize;
        if installed > MAX_ENUMERATED_RULES {
            return Err(format!(
                "{iface} holds {installed} ntuple rules, more than the {MAX_ENUMERATED_RULES} \
                 this can enumerate; refusing rather than reading a short list, which would \
                 make occupied slots look free and overwrite somebody else's rule"
            ));
        }

        let mut all = RxnfcAll {
            cmd: ETHTOOL_GRXCLSRLALL,
            flow_type: 0,
            data: 0,
            fs: RxFlowSpec::default(),
            // Exactly what exists. See the doc comment: to this driver
            // this is a target, not a capacity.
            rule_cnt: installed as u32,
            rule_locs: [0; MAX_ENUMERATED_RULES],
        };
        // SAFETY: the pointer covers the whole `RxnfcAll`, which is what
        // the kernel writes through for `GRXCLSRLALL`.
        unsafe { ethtool_raw(iface, (&mut all as *mut RxnfcAll).cast()) }
            .map_err(|e| describe(iface, "reading the ntuple rule table", &e))?;

        let count = (all.rule_cnt as usize).min(installed);
        Ok(RuleTable {
            size: all.data as u32,
            occupied: all.rule_locs[..count].to_vec(),
        })
    }

    /// Name the cause when the errno has a specific meaning here.
    ///
    /// The down-port hint is attached only to `EOPNOTSUPP`, because that
    /// is the only errno it explains — printed against the `EINVAL` above
    /// it sent a reader looking at link state for a malformed request.
    fn describe(iface: &str, what: &str, e: &std::io::Error) -> String {
        let hint = if e.raw_os_error() == Some(libc::EOPNOTSUPP) {
            ". A port that is administratively DOWN answers this — `otx2_get_rxnfc` gates on \
             `netif_running` — which reads like the NIC lacks ntuple rather than like the link \
             being down. `ethtool -k` reports `ntuple-filters: on` either way and will not \
             disambiguate it; check `ip -br link`"
        } else {
            ""
        };
        format!("{what} of {iface}: {e}{hint}")
    }

    /// `SIOCETHTOOL`, the ioctl every ethtool command rides. Lives here
    /// rather than beside the `ETHTOOL_*` command codes because it is the
    /// only one that is a syscall number rather than a protocol constant,
    /// and the non-Linux stub has no use for it.
    const SIOCETHTOOL: u32 = 0x8946;

    /// One `SIOCETHTOOL` round trip against `iface`.
    ///
    /// # Safety
    /// `req` must be a fully initialised `Rxnfc` whose `cmd` names the
    /// operation; the kernel reads and writes through the pointer for
    /// the lifetime of the call only.
    pub(super) fn ethtool(iface: &str, req: &mut Rxnfc) -> Result<(), std::io::Error> {
        // SAFETY: the pointer covers a fully initialised `Rxnfc`, which
        // is the whole buffer for every command except `GRXCLSRLALL`.
        unsafe { ethtool_raw(iface, (req as *mut Rxnfc).cast()) }
    }

    /// # Safety
    /// `req` must point at a fully initialised `ethtool_rxnfc`-shaped
    /// buffer large enough for whatever its `cmd` makes the kernel write
    /// — for `GRXCLSRLALL` that includes the trailing `rule_locs[]`.
    unsafe fn ethtool_raw(iface: &str, req: *mut core::ffi::c_void) -> Result<(), std::io::Error> {
        let name = iface.as_bytes();
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        if name.len() >= ifr.ifr_name.len() {
            return Err(std::io::Error::other(format!(
                "interface name `{iface}` exceeds IFNAMSIZ"
            )));
        }
        for (dst, src) in ifr.ifr_name.iter_mut().zip(name) {
            *dst = *src as libc::c_char;
        }
        ifr.ifr_ifru.ifru_data = req as *mut libc::c_char;

        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // `ioctl`'s request argument is `c_ulong` on glibc and `c_int`
        // on musl, so this cast is a no-op on one published target and
        // load-bearing on another — the same reason `probe/mod.rs` and
        // `probe/bpf.rs` carry this allow. Without it clippy fails the
        // glibc build; without the cast, the musl build does not compile.
        #[allow(clippy::unnecessary_cast)]
        let rc = unsafe { libc::ioctl(sock, SIOCETHTOOL as _, &mut ifr) };
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(sock) };
        if rc != 0 {
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(all(not(target_os = "linux"), not(test)))]
mod sys {
    use super::{RuleTable, Rxnfc};
    pub(super) fn ethtool(_iface: &str, _req: &mut Rxnfc) -> Result<(), std::io::Error> {
        Err(std::io::Error::other("ntuple steering is Linux-only"))
    }
    pub(in crate::ntuple) fn rule_table(_iface: &str) -> Result<RuleTable, String> {
        Err("ntuple steering is Linux-only".into())
    }
}

/// An in-memory NIC standing in for `SIOCETHTOOL`, tests only.
///
/// Exists because without it **nothing in [`NtupleSteering::steer`] or
/// [`NtupleSteering::unsteer`] had ever executed** — every `ethtool`
/// call fails on a dev host and fails for a different reason on a CI
/// runner with no such interface, so both routines could only ever be
/// tested along their failure paths. The sequencing they encode
/// (reconcile stale rules before installing, all-or-nothing rollback,
/// a ledger that is a set) is exactly what a failure-only test cannot
/// see.
///
/// **What this does NOT prove**: the wire format. The fake stores
/// whatever `flow_spec` produced and hands the same bytes back, so a
/// field at the wrong offset round-trips perfectly here. That check has
/// one real venue — the `ETHTOOL_GRXCLSRULE` readback against a real
/// NIC — and it is still unrun. This substitutes for a NIC's
/// *behaviour*, not for its *layout*.
#[cfg(test)]
pub(crate) mod sys {
    use super::{Rxnfc, ETHTOOL_GRXCLSRULE, ETHTOOL_SRXCLSRLDEL, ETHTOOL_SRXCLSRLINS};
    use std::cell::RefCell;
    use std::collections::HashMap;

    pub(crate) struct FakeNic {
        rules: HashMap<(String, u32), super::RxFlowSpec>,
        /// The RSS context each stored rule carries — the
        /// `rule_cnt`/`rss_context` union slot, which lives outside the
        /// flow spec, so it is kept beside it the way the driver keeps
        /// `rss_ctx_id` beside its copy of the spec.
        contexts: HashMap<(String, u32), u32>,
        /// Interfaces whose driver refuses an RSS-action rule outright
        /// with `EINVAL` — what a driver without RSS-context support
        /// answers.
        rss_refused: Vec<String>,
        /// Interfaces whose driver accepts an RSS-action rule and stores
        /// it WITHOUT `FLOW_RSS` — the silent drop only the readback can
        /// see, which leaves the rule delivering to queue 0.
        rss_stripped: Vec<String>,
        /// Locations whose delete must fail, modelling the rule that
        /// will not come out — the case the release rules turn on.
        undeletable: Vec<u32>,
        /// Locations whose insert must fail, modelling a full or
        /// otherwise refusing MCAM.
        uninsertable: Vec<u32>,
        /// Locations whose insert LANDS but stores something other than
        /// what was asked — the readback-mismatch case, where the NIC
        /// holds a rule the caller never recorded.
        garbled: Vec<u32>,
        unreadable: Vec<u32>,
        /// Interfaces whose whole TABLE cannot be read — the shape an
        /// administratively DOWN port has (`otx2_get_rxnfc` gates on
        /// `netif_running`, so the driver answers EOPNOTSUPP for the
        /// table as a whole, not for a location).
        unreadable_tables: Vec<String>,
        /// How many locations this fake offers. Defaults to the measured
        /// hardware size rather than to zero, so a test that forgets to
        /// set it gets a plausible NIC instead of one with no table.
        table_size: u32,
    }

    impl Default for FakeNic {
        fn default() -> Self {
            Self {
                rules: HashMap::new(),
                contexts: HashMap::new(),
                rss_refused: Vec::new(),
                rss_stripped: Vec::new(),
                undeletable: Vec::new(),
                uninsertable: Vec::new(),
                garbled: Vec::new(),
                unreadable: Vec::new(),
                unreadable_tables: Vec::new(),
                table_size: super::FALLBACK_TABLE_SIZE,
            }
        }
    }

    thread_local! {
        static NIC: RefCell<FakeNic> = RefCell::new(FakeNic::default());
    }

    /// Start from an empty NIC. Call at the top of any test that
    /// installs rules; the state is per-thread, and Rust runs each test
    /// on its own.
    pub(crate) fn reset() {
        NIC.with(|n| *n.borrow_mut() = FakeNic::default());
    }

    pub(crate) fn wedge_delete(locations: &[u32]) {
        NIC.with(|n| n.borrow_mut().undeletable = locations.to_vec());
    }

    pub(crate) fn wedge_insert(locations: &[u32]) {
        NIC.with(|n| n.borrow_mut().uninsertable = locations.to_vec());
    }

    pub(crate) fn garble_insert(locations: &[u32]) {
        NIC.with(|n| n.borrow_mut().garbled = locations.to_vec());
    }

    /// Make GRXCLSRULE fail at these locations with something that is
    /// NOT ENOENT — an EIO-shaped fault, which says nothing about
    /// whether a rule is there.
    pub(crate) fn wedge_read(locations: &[u32]) {
        NIC.with(|n| n.borrow_mut().unreadable = locations.to_vec());
    }

    /// Make every ntuple ioctl fail for these interfaces — a port that
    /// is administratively down, which is the condition the steering
    /// budget probe has to tell apart from a port with no free slots,
    /// and the one [`crate::port_wait`] keeps out of the steering. The
    /// driver gates the table read, every rule read, insert and delete
    /// alike on `netif_running`, so the fake does too.
    pub(crate) fn wedge_table(ifaces: &[&str]) {
        NIC.with(|n| {
            n.borrow_mut().unreadable_tables = ifaces.iter().map(|s| s.to_string()).collect()
        });
    }

    /// Clear [`wedge_table`]: the port came back up. Rules stay.
    pub(crate) fn reset_wedges() {
        NIC.with(|n| n.borrow_mut().unreadable_tables.clear());
    }

    pub(crate) fn set_table_size(size: u32) {
        NIC.with(|n| n.borrow_mut().table_size = size);
    }

    /// Make `iface`'s driver refuse RSS-action rules with `EINVAL`.
    pub(crate) fn refuse_rss(iface: &str) {
        NIC.with(|n| n.borrow_mut().rss_refused.push(iface.to_string()));
    }

    /// Make `iface`'s driver store RSS-action rules with `FLOW_RSS`
    /// cleared — accepted, and quietly a queue-0 rule.
    pub(super) fn strip_rss(iface: &str) {
        NIC.with(|n| n.borrow_mut().rss_stripped.push(iface.to_string()));
    }

    /// Store `spec` at its location as an out-of-band writer — or an
    /// older daemon — would have, with no RSS context.
    pub(super) fn plant(iface: &str, spec: super::RxFlowSpec) {
        NIC.with(|n| {
            let mut nic = n.borrow_mut();
            let key = (iface.to_string(), spec.location);
            nic.contexts.remove(&key);
            nic.rules.insert(key, spec);
        });
    }

    /// Change the RSS context the rule at `(iface, loc)` reads back with.
    pub(super) fn set_context_behind_back(iface: &str, loc: u32, ctx: u32) {
        NIC.with(|n| {
            n.borrow_mut()
                .contexts
                .insert((iface.to_string(), loc), ctx);
        });
    }

    /// The stored flow type at `(iface, loc)`, flag bits included.
    pub(super) fn flow_type_at(iface: &str, loc: u32) -> Option<u32> {
        NIC.with(|n| {
            n.borrow()
                .rules
                .get(&(iface.to_string(), loc))
                .map(|fs| fs.flow_type)
        })
    }

    /// The fake's answer to `GRXCLSRLALL`.
    ///
    /// Note what this cannot stand in for: the real one reads a size the
    /// *driver* chose, and the whole defect it exists to prevent was a
    /// number this codebase chose for itself. A test using this proves
    /// the budget arithmetic, never the size.
    pub(in crate::ntuple) fn rule_table(iface: &str) -> Result<super::RuleTable, String> {
        NIC.with(|n| {
            let nic = n.borrow();
            if nic.unreadable_tables.iter().any(|i| i == iface) {
                return Err(format!(
                    "counting ntuple rules of {iface}: Operation not supported (os error 95)"
                ));
            }
            let mut occupied: Vec<u32> = nic
                .rules
                .keys()
                .filter(|(i, _)| i == iface)
                .map(|(_, loc)| *loc)
                .collect();
            occupied.sort_unstable();
            Ok(super::RuleTable {
                size: nic.table_size,
                occupied,
            })
        })
    }

    /// Copy the rule at `from` over the one at `to`, keeping `to`'s
    /// location. Both slots then hold the SAME match — which is what an
    /// out-of-band writer does when it reuses our slot for a rule we
    /// also happen to want elsewhere, and it leaves whatever `from`
    /// used to match unoffloaded.
    pub(crate) fn duplicate_behind_back(iface: &str, from: u32, to: u32) {
        NIC.with(|n| {
            let mut nic = n.borrow_mut();
            if let Some(src) = nic.rules.get(&(iface.to_string(), from)).copied() {
                let mut copy = src;
                copy.location = to;
                match nic.contexts.get(&(iface.to_string(), from)).copied() {
                    Some(ctx) => nic.contexts.insert((iface.to_string(), to), ctx),
                    None => nic.contexts.remove(&(iface.to_string(), to)),
                };
                nic.rules.insert((iface.to_string(), to), copy);
            }
        });
    }

    /// Narrow the rule at `loc` — same addresses, same ring cookie, but
    /// an added protocol constraint. What an out-of-band writer does
    /// when it reuses our slot for something more specific: the slot
    /// stays occupied and the addresses still match, so anything
    /// comparing only those reports it as ours.
    pub(crate) fn narrow_behind_back(iface: &str, loc: u32) {
        NIC.with(|n| {
            let mut nic = n.borrow_mut();
            if let Some(fs) = nic.rules.get_mut(&(iface.to_string(), loc)) {
                // `proto` lives at offset 14 of `ethtool_usrip4_spec`;
                // a mask byte there is what makes the rule narrower.
                fs.m_u.hdata[14] = 0xff;
                fs.h_u.hdata[14] = 6; // TCP only
            }
        });
    }

    /// Overwrite a location with a DIFFERENT rule, the way an insert
    /// from outside this process does — inserts at an occupied location
    /// replace rather than fail, so the slot stays listed while our
    /// rule is gone.
    ///
    /// The cookie is a target that is not ours, which is what makes this
    /// a stranger's rule to the removal path as well as to the audit.
    pub(crate) fn replace_behind_back(iface: &str, loc: u32) {
        replace_behind_back_targeting(iface, loc, 0xDEAD_BEEF);
    }

    /// The same overwrite, with the ring cookie chosen by the caller.
    ///
    /// Separate from the audit's concerns entirely: removal keys on the
    /// cookie, so a foreign rule that happens to steer into the VF this
    /// module owns is a different case from one that does not, and only
    /// this can build it.
    pub(crate) fn replace_behind_back_targeting(iface: &str, loc: u32, cookie: u64) {
        NIC.with(|n| {
            let mut nic = n.borrow_mut();
            let foreign = super::RxFlowSpec {
                location: loc,
                ring_cookie: cookie,
                ..super::RxFlowSpec::default()
            };
            nic.contexts.remove(&(iface.to_string(), loc));
            nic.rules.insert((iface.to_string(), loc), foreign);
        });
    }

    /// Drop a rule WITHOUT going through `delete` — what a UniFi
    /// provisioning push, a firmware event, or an operator with
    /// `ethtool -N <if> delete <loc>` does. Nothing tells the module.
    pub(crate) fn remove_behind_back(iface: &str, loc: u32) {
        NIC.with(|n| {
            n.borrow_mut().rules.remove(&(iface.to_string(), loc));
        });
    }

    /// Every `(iface, loc)` the NIC currently holds, sorted — the
    /// ground truth a test compares the ledger against.
    pub(crate) fn rules() -> Vec<(String, u32)> {
        NIC.with(|n| {
            let mut v: Vec<(String, u32)> = n.borrow().rules.keys().cloned().collect();
            v.sort();
            v
        })
    }

    /// Every `(iface, loc, ring_cookie)` the NIC holds — the cookie is
    /// what separates a diversion (VF) from an exemption (kernel), so
    /// the exemption tests assert on it.
    pub(crate) fn rules_with_cookies() -> Vec<(String, u32, u64)> {
        NIC.with(|n| {
            let mut v: Vec<(String, u32, u64)> = n
                .borrow()
                .rules
                .iter()
                .map(|((i, l), fs)| (i.clone(), *l, fs.ring_cookie))
                .collect();
            v.sort();
            v
        })
    }

    pub(super) fn ethtool(iface: &str, req: &mut Rxnfc) -> Result<(), std::io::Error> {
        NIC.with(|n| {
            let mut nic = n.borrow_mut();
            if nic.unreadable_tables.iter().any(|i| i == iface) {
                return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            let key = (iface.to_string(), req.fs.location);
            match req.cmd {
                ETHTOOL_SRXCLSRLINS => {
                    if nic.uninsertable.contains(&req.fs.location) {
                        return Err(std::io::Error::other("ENOSPC: no free MCAM entry"));
                    }
                    let rss = req.fs.flow_type & super::FLOW_RSS != 0;
                    if rss && nic.rss_refused.iter().any(|i| i == iface) {
                        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    // A real insert at an occupied slot replaces it,
                    // which is what makes re-asserting cheap.
                    let mut stored = req.fs;
                    if nic.garbled.contains(&req.fs.location) {
                        // Another queue: a difference `matches` rejects
                        // for every shape, and one that leaves a keep's
                        // VF field at 0 — unattributable by cookie.
                        stored.ring_cookie ^= 7;
                    }
                    let mut ctx = req.rule_cnt;
                    if rss && nic.rss_stripped.iter().any(|i| i == iface) {
                        stored.flow_type &= !super::FLOW_RSS;
                        ctx = 0;
                    }
                    if stored.flow_type & super::FLOW_RSS != 0 {
                        nic.contexts.insert(key.clone(), ctx);
                    } else {
                        nic.contexts.remove(&key);
                    }
                    nic.rules.insert(key, stored);
                    Ok(())
                }
                ETHTOOL_GRXCLSRULE if nic.unreadable.contains(&req.fs.location) => {
                    Err(std::io::Error::other("EIO: readback failed"))
                }
                ETHTOOL_GRXCLSRULE => match nic.rules.get(&key) {
                    Some(stored) => {
                        req.fs = *stored;
                        // `otx2_get_flow` writes the union slot on every
                        // readback; 0 for a rule that never named one.
                        req.rule_cnt = nic.contexts.get(&key).copied().unwrap_or(0);
                        Ok(())
                    }
                    // `NotFound`, not a bare string: ENOENT is how the
                    // real driver answers for an empty location, and
                    // `delete` classifies on the error KIND — a fake
                    // whose absent-rule error is unclassifiable would
                    // hide exactly the branch the fake exists to test.
                    None => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "ENOENT: no rule at that location",
                    )),
                },
                ETHTOOL_SRXCLSRLDEL => {
                    if nic.undeletable.contains(&req.fs.location) {
                        return Err(std::io::Error::other("EBUSY: rule is pinned"));
                    }
                    nic.contexts.remove(&key);
                    match nic.rules.remove(&key) {
                        Some(_) => Ok(()),
                        None => Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "ENOENT: no rule at that location",
                        )),
                    }
                }
                other => Err(std::io::Error::other(format!(
                    "fake NIC got an unexpected command {other:#x}"
                ))),
            }
        })
    }
}

/// Why [`insert`] failed, and whether the NIC took the write anyway.
struct InsertError {
    msg: String,
    /// The insert ioctl succeeded and only the readback failed, so the
    /// NIC holds SOMETHING this attempt wrote at that location — the
    /// rollback must remove it, since no ledger entry would otherwise
    /// ever name it.
    landed: bool,
    /// The failure was the driver declining the RSS action of a
    /// [`KeepForm::Rss`] keep — refusing it, or storing it without
    /// `FLOW_RSS` or on another context — and nothing else about the
    /// rule. The caller retries the queue-0 form at the same location
    /// on the strength of this, so it is set ONLY where the RSS action
    /// is provably the difference: a refusal of the RSS form with the
    /// errno a driver gives for an action it does not support, or a
    /// readback that matches the rule in every field but that action.
    rss_declined: Option<String>,
}

/// Errnos that mean "this driver does not do that action": `EINVAL`
/// (the otx2 family validates the action against what it supports) and
/// `EOPNOTSUPP`. Anything else — `ENOSPC`, `EBUSY`, `EIO` — says nothing
/// about RSS and must fail the insert as it always has.
fn declines_an_action(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
    )
}

/// Install one rule and confirm the NIC holds what was asked for.
///
/// `form` decides a keep's action ([`flow_spec_as`]); under
/// [`KeepForm::Rss`] the request also names [`KEEP_RSS_CONTEXT`], and
/// the readback must return both the `FLOW_RSS` flag and that context
/// — a driver that echoes the spec but dropped either would deliver to
/// queue 0 while the ledger said otherwise.
fn insert(iface: &str, rule: &SteerRule, vf_index: u32, form: KeepForm) -> Result<(), InsertError> {
    let asked = flow_spec_as(rule, vf_index, form);
    let rss = asked.flow_type & FLOW_RSS != 0;
    let mut req = Rxnfc {
        cmd: ETHTOOL_SRXCLSRLINS,
        fs: asked,
        rule_cnt: if rss { KEEP_RSS_CONTEXT } else { 0 },
        ..Rxnfc::default()
    };
    sys::ethtool(iface, &mut req).map_err(|e| InsertError {
        msg: format!("inserting ntuple rule at loc {}: {e}", rule.location),
        landed: false,
        rss_declined: (rss && declines_an_action(&e))
            .then(|| format!("the driver refused an RSS-action rule ({e})")),
    })?;
    let landed = |msg: String| InsertError {
        msg,
        landed: true,
        rss_declined: None,
    };

    // Read back, always. See the module docs: a wrong field offset
    // installs cleanly and matches the wrong traffic.
    let mut check = Rxnfc {
        cmd: ETHTOOL_GRXCLSRULE,
        fs: RxFlowSpec {
            location: rule.location,
            ..RxFlowSpec::default()
        },
        ..Rxnfc::default()
    };
    sys::ethtool(iface, &mut check).map_err(|e| {
        landed(format!(
            "reading back ntuple rule at loc {}: {e}",
            rule.location
        ))
    })?;
    let got = Held::of(&check);
    if rss && !(matches(&asked, &got.fs) && context_ok(&asked, &got)) {
        // Every field but the action: the driver took the rule and
        // dropped the RSS half — the flag (what it stored then delivers
        // to queue 0), or the context (some other context's queues).
        let queue0 = flow_spec_as(rule, vf_index, KeepForm::Queue0);
        let stripped = matches(&queue0, &got.fs);
        let rehomed = matches(&asked, &got.fs) && !context_ok(&asked, &got);
        if stripped || rehomed {
            let why = if stripped {
                "the driver accepted an RSS-action rule and read it back without FLOW_RSS"
                    .to_string()
            } else {
                format!(
                    "the driver accepted an RSS-action rule on context {KEEP_RSS_CONTEXT} and \
                     read it back on context {}",
                    got.rss_context
                )
            };
            return Err(InsertError {
                msg: format!("ntuple rule at loc {}: {why}", rule.location),
                landed: true,
                rss_declined: Some(why),
            });
        }
    }
    if !matches(&asked, &got.fs) {
        return Err(landed(format!(
            "ntuple rule at loc {} is not what was asked for — the NIC reports flow_type {:#x}, \
             cookie {:#x}; expected {:#x}, {:#x}. Refusing to steer traffic into a rule whose \
             match is unknown",
            rule.location,
            check.fs.flow_type,
            check.fs.ring_cookie,
            asked.flow_type,
            asked.ring_cookie
        )));
    }
    Ok(())
}

/// [`insert`], choosing a keep's form from the port's verdict — and
/// deciding the verdict, the first time a keep is installed there.
///
/// The capability check is the insert itself. [`KeepForm::Rss`] is
/// tried while the port has no verdict or an RSS one; if the driver
/// declines the RSS action ([`InsertError::rss_declined`] — refused with
/// `EINVAL`/`EOPNOTSUPP`, or read back without the flag or on another
/// context) the same rule is installed at the same location in the
/// queue-0 form, which replaces whatever the RSS attempt left there, and
/// the port is recorded as [`KeepForm::Queue0`] with the driver's answer
/// as the reason. A fallback whose own insert fails records nothing:
/// then the RSS action was not demonstrably the problem, and the error
/// travels out as an ordinary failed insert (with `landed` set if either
/// write reached the NIC, so the rollback removes it).
///
/// An RSS verdict can still turn into a queue-0 one later in the same
/// process if the driver starts declining — the keeps already installed
/// on RSS stay as they are (the driver took them) and the next steer
/// rewrites them all in the queue-0 form.
fn install(
    verdicts: &mut Vec<(String, KeepVerdict)>,
    iface: &str,
    rule: &SteerRule,
    vf_index: u32,
) -> Result<(), InsertError> {
    if rule.action != crate::steer::RuleAction::Keep {
        return insert(iface, rule, vf_index, KeepForm::Rss);
    }
    let decided = verdicts
        .iter()
        .find(|(i, _)| i == iface)
        .map(|(_, v)| v.form);
    if decided == Some(KeepForm::Queue0) {
        return insert(iface, rule, vf_index, KeepForm::Queue0);
    }
    let declined = match insert(iface, rule, vf_index, KeepForm::Rss) {
        Ok(()) => {
            if decided.is_none() {
                tracing::info!(
                    iface,
                    "keep rules on this port spread over RSS (default context): the driver \
                     accepted an RSS-action rule and read it back intact"
                );
                verdicts.push((
                    iface.to_string(),
                    KeepVerdict {
                        form: KeepForm::Rss,
                        why: None,
                    },
                ));
            }
            return Ok(());
        }
        Err(e) => match e.rss_declined {
            Some(why) => (why, e.landed),
            None => return Err(e),
        },
    };
    let (why, rss_landed) = declined;
    if let Err(mut e) = insert(iface, rule, vf_index, KeepForm::Queue0) {
        e.landed |= rss_landed;
        e.msg = format!("{} (after the RSS form was declined: {why})", e.msg);
        return Err(e);
    }
    tracing::warn!(
        iface,
        reason = %why,
        "keep rules on this port fall back to PF queue 0: every exempt frame on it is \
         handled by the one CPU that queue's IRQ is on. The queue-0 IRQ is placed on a \
         CPU of its own while this holds (`packetframe status`, row kernel-path)"
    );
    packetframe_common::events::Event::warn(
        crate::MODULE_NAME,
        packetframe_common::events::kind::KEEP_QUEUE0_FALLBACK,
    )
    .field("port", iface)
    .detail(&why)
    .emit();
    verdicts.retain(|(i, _)| i != iface);
    verdicts.push((
        iface.to_string(),
        KeepVerdict {
            form: KeepForm::Queue0,
            why: Some(why),
        },
    ));
    Ok(())
}

/// Read back whatever the NIC holds at `location`.
///
/// `Ok(None)` is ENOENT — the driver's answer for a location holding
/// nothing. Every other error is returned: a read that failed says
/// nothing about what is there, and the callers must not read it as
/// "empty".
fn read_rule(iface: &str, location: u32) -> Result<Option<Held>, String> {
    let mut req = Rxnfc {
        cmd: ETHTOOL_GRXCLSRULE,
        fs: RxFlowSpec {
            location,
            ..RxFlowSpec::default()
        },
        ..Rxnfc::default()
    };
    match sys::ethtool(iface, &mut req) {
        Ok(()) => Ok(Some(Held::of(&req))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("reading ntuple rule at loc {location}: {e}")),
    }
}

/// What a ledger location holds, as far as **removal** is concerned.
///
/// Not the same question the audit asks, and the difference is the
/// point — see [`NtupleSteering::remove_all`].
enum Occupant {
    /// Nothing. The removal's postcondition already holds; see
    /// [`Removal::AlreadyAbsent`], which is the same fact arriving one
    /// ioctl later.
    Absent,
    /// A rule whose `ring_cookie` names the VF this module owns on this
    /// interface. Ours, or one we cannot recognise that points into our
    /// VF anyway — and both must come out before the VF is released.
    IntoOurVf,
    /// A rule steering somewhere else, on an interface whose VF we know.
    /// Positive evidence the slot is not ours: our own rule is already
    /// gone, and this one is a stranger's to keep.
    Elsewhere(u64),
    /// Occupied, and nothing here can say by whom — no VF is known for
    /// this interface, so there is no cookie to compare against.
    Unattributable,
}

/// What removing one rule actually did.
enum Removal {
    Removed,
    /// The NIC answered ENOENT: no rule at that location. Absent IS
    /// the removal's postcondition — nothing there is steering traffic
    /// — so it counts as removed, not as a failure. The case is real,
    /// not defensive: the UniFi controller wipes classifier state on
    /// provisioning, so rules the ledger faithfully records can vanish
    /// while the daemon is down. Treating that as a failed delete kept
    /// the ledger populated forever — unsteer refused, the VF was
    /// withheld, and the deferred adopted reconciliation waited on an
    /// unsteer that could never be acknowledged (review finding).
    ///
    /// [`NtupleSteering::remove_all`] now reads the location first, so
    /// the wipe usually arrives as [`Occupant::Absent`] instead and this
    /// is what is left: the rule went away between the two ioctls. Kept
    /// because `delete` is the only thing that can observe that, and
    /// because the verdict is the same on both routes.
    ///
    /// ENOENT only. EBUSY, EINVAL and the rest keep failing loudly:
    /// they say nothing about whether a rule is still matching.
    AlreadyAbsent,
}

/// Remove one rule by location.
fn delete(iface: &str, location: u32) -> Result<Removal, String> {
    let mut req = Rxnfc {
        cmd: ETHTOOL_SRXCLSRLDEL,
        fs: RxFlowSpec {
            location,
            ..RxFlowSpec::default()
        },
        ..Rxnfc::default()
    };
    match sys::ethtool(iface, &mut req) {
        Ok(()) => Ok(Removal::Removed),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Removal::AlreadyAbsent),
        Err(e) => Err(format!("deleting ntuple rule at loc {location}: {e}")),
    }
}

/// The real [`crate::runtime::Steering`], replacing the placeholder.
pub struct NtupleSteering {
    /// `(PF iface, VF index)` for every PF this module holds a VF on —
    /// **whatever the steering target says**.
    ///
    /// An acquisition fact, not a steering one, and that is the whole
    /// reason it is separate from `ports`. Removal needs to know which
    /// VF a location's occupant would have to name to be ours, and it
    /// needs that most on the port the target has *stopped* steering:
    /// `bring_up` builds `ports` from the `steer on` ports only, so
    /// after a restart that turned a port off, `ports` cannot say, and
    /// `installed_as` — set only by a successful steer in this process —
    /// is `None`. Removal fell through to deleting by location there,
    /// which is the blind delete this module just stopped doing,
    /// surviving in exactly the case the ledger's claim is oldest and
    /// the rollback path cares most about (review finding on this PR).
    ///
    /// Fixed at attach. `reconfigure` accepts only the `steer` flag, so
    /// the set of PFs and their VFs cannot move under a running module,
    /// and `retarget` must not touch this.
    members: Vec<(String, u32)>,
    /// `(PF iface, VF index, rules)` for every port configured
    /// `steer on`.
    ///
    /// A list because steering is per-port — it is the canary lever, and
    /// the rollout turns it one port at a time — and because each PF
    /// steers into *its own* VF, so the ring_cookie differs per entry.
    /// The rules ride per-port too, because direction is per-port: the
    /// bidirectional service edge installs `src` rules on the trunk and
    /// `dst` rules on the transits, and every routine below asks "what
    /// does THIS port hold" rather than assuming one shared plan.
    targets: Vec<(String, u32, RuleSet)>,
    /// `(iface, location)` currently installed. Per-iface because the
    /// same location number exists on every PF, and removing one from
    /// the wrong interface would leave traffic steered while reporting
    /// the rule gone. The state file's mirror of this is what lets a
    /// later `detach --all` remove rules this process did not install.
    installed: Vec<(String, u32)>,
    /// The target the LEDGER was last installed under.
    ///
    /// Kept for one purpose: a port the config just turned off leaves
    /// `ports`, and its ledger entries then have no expectation to be
    /// checked against — so "is this slot still ours" degenerated into
    /// "is this slot occupied", which is the ownership guess this audit
    /// has already been burned by twice. With the installed target in
    /// hand those rules get the same field-by-field comparison as
    /// everything else.
    ///
    /// Written by a SUCCESSFUL `steer` and by nothing else. The first
    /// version recorded the outgoing target on every `retarget`, which
    /// is the last thing *intended* rather than the last thing
    /// installed — so two reconfigures whose reconcile was refused (the
    /// completeness gate permits a second request from `Ready`) left it
    /// describing a target that had never reached the NIC. The rules
    /// actually there then matched nothing, were disowned as foreign,
    /// and vanished from the audit entirely: not missing, not surplus,
    /// not mentioned (review finding).
    ///
    /// `None` after a restart: the state file records locations, not
    /// what they were installed to hold, so ownership falls back to
    /// occupancy — see the non-member arm of `missing_from_nic`.
    installed_as: Option<Vec<(String, u32, RuleSet)>>,
    /// Which families the ENGINE this steering feeds carries — the
    /// policy it was built with, handed over by [`Self::carry_families_of`].
    ///
    /// A v6 diversion into a VPP with no v6 table is a blackhole: every
    /// diverted frame misses the FIB and dies. Config validation holds
    /// `v6-divert` to `v6 on`, but the config flag and the engine's
    /// policy are two different facts — a build whose flag is parsed and
    /// not wired, or a wiring that drifts, would pass validation and
    /// build a v4-only engine anyway. So `steer` asks the engine's own
    /// answer, and refuses any target carrying a v6 diversion unless it
    /// says v6.
    ///
    /// A setter rather than a constructor parameter, against this type's
    /// habit, because the engine does not exist yet when `bring_up`
    /// builds the steering; it is made inside the supervision factory,
    /// which is where this is called. The default is `V4Only` so the
    /// forgotten call fails CLOSED: v6 is refused, never blackholed.
    families: crate::fib_sync::FamilyPolicy,
    /// The target as configured — `targets` above is what may be
    /// installed of it right now.
    ///
    /// They differ only while the IPv6 hand-back path is not ready
    /// (`v6_ready` false): then every IPv6 rule, diversion and keep, is
    /// held back, and a port with nothing else to install leaves the
    /// effective target. The router's own IPv6 arrives on the MAC a v6
    /// diversion matches, so a diversion installed before VPP can hand
    /// that traffic back would drop it — while IPv4 steering has nothing
    /// to wait for, so it never does ([`Self::effective`]).
    configured: Vec<(String, u32, RuleSet)>,
    /// Whether the hand-back path is ready ([`crate::runtime::Steering::set_v6_ready`]).
    /// Starts false: withheld until the runtime says otherwise.
    v6_ready: bool,
    /// The inbound-first steer: only each port's [`crate::steer::inbound_plan`]
    /// may be installed, and a port without one leaves the effective target
    /// ([`crate::runtime::Steering::set_inbound_only`]). Starts false.
    inbound_only: bool,
    /// Per port, the form its keeps take: what the driver did with the
    /// first [`KeepForm::Rss`] keep this process inserted there.
    ///
    /// A runtime capability check, not a config fact: whether the
    /// vendor driver accepts AND keeps an RSS-action rule is decided by
    /// asking it ([`install`]), and a port it refuses falls back to the
    /// queue-0 form alone — the other ports keep RSS. Decided once per
    /// port per process: the driver does not change under a running
    /// daemon, and re-probing on every re-assert would repeat a refused
    /// insert, its log line and its event each time.
    keep_verdicts: Vec<(String, KeepVerdict)>,
    /// Member ports that are administratively down ([`crate::port_wait`]):
    /// the driver refuses every ntuple ioctl on them, so the steering
    /// leaves them alone. They are out of the effective target, their
    /// ledger entries are neither removed as stale nor audited, and the
    /// last installed plan keeps describing them, so the plan made when
    /// they come back reclaims their rules.
    dark: Vec<String>,
    /// The `steer on` ports among `dark`: what a target with nothing
    /// else to install is waiting for, rather than having nothing to
    /// steer ([`crate::runtime::Steering::set_out_of_service`]).
    waiting_to_steer: Vec<String>,
}

impl NtupleSteering {
    /// `members` is every PF this module holds a VF on; `ports` is the
    /// subset the target steers. A constructor parameter rather than a
    /// setter because the two production callers are the only things
    /// that know the acquisition, and a `steering.set_members(..)` one
    /// of them forgets is precisely how `adopt_installed` shipped with
    /// no caller at all (#127).
    pub fn new(members: Vec<(String, u32)>, targets: Vec<(String, u32, RuleSet)>) -> Self {
        Self {
            members,
            targets: Self::effective(&targets, false, false, &[]),
            configured: targets,
            installed: Vec::new(),
            installed_as: None,
            families: crate::fib_sync::FamilyPolicy::V4Only,
            v6_ready: false,
            inbound_only: false,
            keep_verdicts: Vec::new(),
            dark: Vec::new(),
            waiting_to_steer: Vec::new(),
        }
    }

    /// The ports attach found admin-down ([`crate::port_wait`]), before
    /// the supervision loop's watch takes over. See
    /// [`crate::runtime::Steering::set_out_of_service`].
    pub fn with_out_of_service(mut self, dark: &[String], waiting_to_steer: &[String]) -> Self {
        crate::runtime::Steering::set_out_of_service(&mut self, dark, waiting_to_steer);
        self
    }

    fn is_dark(&self, iface: &str) -> bool {
        self.dark.iter().any(|d| d == iface)
    }

    /// What of `configured` may be installed: all of it once the IPv6
    /// hand-back path is ready; otherwise every plan without its IPv6
    /// rules, and without a port whose plan was nothing BUT IPv6 rules
    /// (leaving it in would read as a port with an empty plan, which
    /// `steer` refuses as a broken allowlist — a different fault).
    ///
    /// `inbound_only` narrows that to the inbound-first steer's ports and
    /// rules ([`crate::steer::inbound_targets`]), which carry no IPv6.
    ///
    /// A `dark` port is out of it whatever else holds: the driver would
    /// refuse every rule ([`crate::port_wait`]).
    fn effective(
        configured: &[(String, u32, RuleSet)],
        v6_ready: bool,
        inbound_only: bool,
        dark: &[String],
    ) -> Vec<(String, u32, RuleSet)> {
        let lit: Vec<(String, u32, RuleSet)> = configured
            .iter()
            .filter(|(iface, _, _)| !dark.contains(iface))
            .cloned()
            .collect();
        let configured = lit.as_slice();
        if inbound_only {
            return crate::steer::inbound_targets(configured);
        }
        if v6_ready {
            return configured.to_vec();
        }
        configured
            .iter()
            .filter_map(|(iface, vf, plan)| {
                let rules: Vec<SteerRule> =
                    plan.rules.iter().filter(|r| !r.is_v6()).copied().collect();
                if rules.is_empty() && !plan.rules.is_empty() {
                    return None;
                }
                Some((
                    iface.clone(),
                    *vf,
                    RuleSet {
                        rules,
                        skipped_v6: plan.skipped_v6,
                    },
                ))
            })
            .collect()
    }

    /// Ports whose configured IPv6 diversion is being held back.
    fn withheld_v6(&self) -> Vec<&str> {
        // The inbound-first steer leaves IPv6 out by design, not for the
        // hand-back path.
        if self.v6_ready || self.inbound_only {
            return Vec::new();
        }
        self.configured
            .iter()
            .filter(|(_, _, plan)| plan.rules.iter().any(SteerRule::is_v6))
            .map(|(i, _, _)| i.as_str())
            .collect()
    }

    /// Adopt the family policy of the engine this steering feeds. See
    /// [`Self::families`](NtupleSteering) for why it is the engine's.
    pub fn carry_families_of(&mut self, families: crate::fib_sync::FamilyPolicy) {
        self.families = families;
    }

    /// The target's v6 diversions, if the engine cannot carry them — the
    /// ports that would blackhole.
    fn v6_without_a_table(&self) -> Vec<&str> {
        if self.families.dump_families().contains(&true) {
            return Vec::new();
        }
        self.configured
            .iter()
            .filter(|(_, _, plan)| {
                plan.rules.iter().any(|r| {
                    r.action == crate::steer::RuleAction::Divert
                        && matches!(r.shape, RuleMatch::V6Frame { .. })
                })
            })
            .map(|(i, _, _)| i.as_str())
            .collect()
    }

    /// The VF this module owns on `iface`, if anything knows.
    ///
    /// `members` answers for every acquired port including the ones the
    /// target does not steer, so it is asked first and is normally the
    /// only leg that fires. The other two are kept for callers holding
    /// less than the full acquisition: the steering target, then the
    /// last successful install. `None` only where nothing knows the
    /// interface at all.
    fn vf_for(&self, iface: &str) -> Option<u32> {
        let found = self
            .members
            .iter()
            .find(|(i, _)| i == iface)
            .map(|(_, v)| *v)
            .or_else(|| {
                self.targets
                    .iter()
                    .find(|(i, _, _)| i == iface)
                    .map(|(_, v, _)| *v)
            });
        if let Some(vf) = found {
            return Some(vf);
        }
        let installed_as = self.installed_as.as_ref()?;
        installed_as
            .iter()
            .find(|(i, _, _)| i == iface)
            .map(|(_, v, _)| *v)
    }

    /// Read a ledger location and decide what removal owes it.
    ///
    /// The VF **field** of the cookie, not the whole cookie: its low 32
    /// bits are a queue index within the VF, so a rule aimed at another
    /// queue of our own VF still has to come out. See [`ring_cookie_vf`].
    fn occupant(&self, iface: &str, loc: u32) -> Result<Occupant, String> {
        let Some(got) = read_rule(iface, loc)? else {
            return Ok(Occupant::Absent);
        };
        match self.vf_for(iface) {
            Some(vf) if ring_cookie_vf(got.fs.ring_cookie) == ring_cookie_vf(ring_cookie(vf)) => {
                Ok(Occupant::IntoOurVf)
            }
            // A cookie whose VF field is zero is a kernel-delivery rule
            // — which is what our own EXEMPTIONS are. Cookie alone
            // cannot separate ours from a stranger's, so the stored
            // spec is compared against the exemption this ledger's plan
            // put at this slot: a match (same match fields, same mask,
            // same cookie) is ours to delete, mask-for-mask. Without
            // this arm every `Keep` rule read as `Elsewhere` and
            // survived unsteer — gateway traffic pinned to PF queue 0
            // by rules nothing would ever remove (caught by
            // `exemptions_install_with_cookie_zero_and_clear_on_unsteer`
            // the day the exemptions were written).
            //
            // In EITHER form ([`held_form`]): a teardown in a process
            // that would install RSS keeps still owns the queue-0 keeps
            // an older daemon left, and the reverse.
            Some(vf)
                if ring_cookie_vf(got.fs.ring_cookie) == 0
                    && self
                        .planned_keep_at(iface, loc)
                        .is_some_and(|rule| held_form(&rule, vf, loc, &got).is_some()) =>
            {
                Ok(Occupant::IntoOurVf)
            }
            Some(_) => Ok(Occupant::Elsewhere(got.fs.ring_cookie)),
            None => Ok(Occupant::Unattributable),
        }
    }

    /// The `Keep` rule the outgoing install placed at this slot, if any
    /// — the spec [`Self::occupant`] compares a cookie-zero occupant
    /// against before claiming it.
    fn planned_keep_at(&self, iface: &str, loc: u32) -> Option<crate::steer::SteerRule> {
        let installed_as = self.installed_as.as_ref()?;
        let (_, _, plan) = installed_as.iter().find(|(i, _, _)| i == iface)?;
        plan.rules
            .iter()
            .find(|r| r.location == loc && r.action == crate::steer::RuleAction::Keep)
            .copied()
    }

    /// Remove `victims`, **keeping whatever would not come out**.
    ///
    /// One routine because there are two callers — `steer`'s rollback and
    /// `unsteer` — and they must agree on the half that matters: a rule
    /// the NIC would not delete is still steering traffic, so it has to
    /// stay in `installed`. `Ok` from `unsteer` is what releases the VF,
    /// and a rollback that dropped its failures would empty the list, let
    /// a later `unsteer` find nothing, and hand back a VF with a live
    /// rule pointing into it.
    ///
    /// ## Which rules this is entitled to delete
    ///
    /// The delete ioctl names a location, and a location the ledger
    /// names may hold somebody else's rule — an insert at an occupied
    /// slot replaces rather than fails, which is the same fact
    /// `missing_from_nic` is careful about. Deleting blind therefore
    /// broke unrelated traffic on a reconfigure or a teardown, and
    /// unlike a wrong health line that is not recoverable by reading
    /// (review finding).
    ///
    /// So each location is read back first, and the test is the **VF
    /// field of the `ring_cookie`** ([`ring_cookie_vf`]), not the whole
    /// flow spec and not the whole cookie:
    ///
    /// - it names our VF → delete. Ours, or a rule we cannot recognise
    ///   that steers into our VF regardless — and `Ok` from `unsteer`
    ///   is what releases that VF, so leaving it is the blackhole this
    ///   routine's contract exists to prevent.
    /// - it names something else → leave it, and drop the entry. Our
    ///   rule at that slot is already gone, which is the removal's
    ///   postcondition; the occupant is a stranger's and its traffic is
    ///   not ours to break.
    /// - nothing there → already removed, as before.
    /// - the read failed for any other reason → a failure, so the entry
    ///   stays recorded and `unsteer` refuses. Unverifiable is not
    ///   unconstrained; on a NIC that will not answer, both the "do not
    ///   delete a stranger's rule" and the "do not release a steered VF"
    ///   halves point the same way, at the operator.
    ///
    /// The cookie rather than [`audit_matches`] because the two answer
    /// different questions. The audit asks *is this our rule*, and a
    /// false positive there costs a Degraded line. This asks *will this
    /// still be steering into the VF we are about to hand back*, and a
    /// false negative here blackholes traffic — so it must delete
    /// rules the audit would disown, and refuse only where the cookie
    /// proves the rule points elsewhere.
    ///
    /// ## The window this does not close
    ///
    /// The readback and the delete are two ioctls and nothing holds the
    /// table between them, so a writer that replaces a slot in that gap
    /// gets its rule deleted on the strength of a check that passed
    /// against the previous occupant (review finding). There is no fix
    /// available here, and it is worth writing down why rather than
    /// leaving the readback looking like a guarantee:
    /// `ETHTOOL_SRXCLSRLDEL` names a location and carries no expected
    /// value, so the uapi has no compare-and-delete; `rtnl_lock` makes
    /// each ioctl atomic but cannot be held across a pair from
    /// userspace; and the other writers — a UniFi provisioning push, a
    /// firmware event, an operator's `ethtool -N` — share no lock with
    /// this process at all.
    ///
    /// What it does is shrink that window from *every removal this
    /// module ever issued* to the microseconds between two syscalls.
    ///
    /// The symmetric worry — a rule aimed at our VF appearing at a
    /// disowned slot just before `unsteer` returns — is not a
    /// synchronisation problem in here at all. The same writer can
    /// install the same rule immediately AFTER the last delete, when the
    /// ledger is empty and the answer has already been given; that
    /// window is unbounded and no amount of checking inside this routine
    /// shortens it. What covers it is the teardown ORDERING — steering
    /// down, VPP killed, VF unbound last — and `detach --all` being
    /// re-runnable against whatever the NIC holds next.
    ///
    /// Where no VF is known for the interface — nothing in `members`,
    /// the target, or the last install names it — nothing can be proven
    /// and the location is deleted as this module always has. The
    /// tradeoff is documented in `docs/runbooks/vpp-offload.md`. Neither
    /// production caller lands there: both pass every acquired port, so
    /// a location's occupant is attributable even on a port the target
    /// has stopped steering, which is the case that most needs it.
    ///
    /// Returns the failures, formatted for the caller's message.
    fn remove_all(&mut self, victims: Vec<(String, u32)>) -> Vec<String> {
        self.remove_all_written(victims, &[])
    }

    /// [`Self::remove_all`], where `written` names locations THIS steer
    /// attempt just wrote — the rollback's case.
    ///
    /// Those skip the ownership read and go straight to the delete. The
    /// read exists to tell our rule from a stranger's at a slot the
    /// ledger names from some earlier time; a slot this attempt wrote a
    /// moment ago holds what we wrote (an insert at an occupied slot
    /// replaces), so there is nothing to attribute. And the read would
    /// get it wrong: a cookie-0 keep is claimed only by matching the
    /// LAST successful install's plan, which a keep new to this attempt
    /// is not in — so it read as a stranger's, was dropped from the
    /// ledger and left in the MCAM (review finding). A write whose
    /// readback failed, whatever the NIC stored, is in the same position.
    fn remove_all_written(
        &mut self,
        victims: Vec<(String, u32)>,
        written: &[(String, u32)],
    ) -> Vec<String> {
        let mut failed = Vec::new();
        for (iface, loc) in victims {
            let ours_now = written.iter().any(|(i, l)| *i == iface && *l == loc);
            let occupant = if ours_now {
                Ok(Occupant::IntoOurVf)
            } else {
                self.occupant(&iface, loc)
            };
            match occupant {
                Ok(Occupant::IntoOurVf) => {}
                Ok(Occupant::Absent) => {
                    tracing::info!(
                        iface,
                        loc,
                        "ntuple rule was already gone — the controller wipes classifier \
                         state on provisioning — and absent is what a removal is for, so \
                         it counts as removed"
                    );
                    continue;
                }
                Ok(Occupant::Elsewhere(cookie)) => {
                    // Dropped from the ledger, not merely skipped: it is
                    // not ours, so it must not go back into the state
                    // file for a later `detach --all` to find and delete.
                    tracing::warn!(
                        iface,
                        loc,
                        cookie = format!("{cookie:#x}"),
                        "a location this ledger names holds a rule steering somewhere \
                         other than our VF; ours is already gone, so it is left alone \
                         rather than deleted — removing it would break traffic this \
                         module never claimed"
                    );
                    continue;
                }
                Ok(Occupant::Unattributable) => tracing::debug!(
                    iface,
                    loc,
                    "no VF is known for this interface, so the occupant cannot be \
                     attributed; removing by location, as the ledger recorded it"
                ),
                Err(e) => {
                    // The NIC would not say what is there. Deleting on
                    // that basis is the blind delete this readback
                    // exists to end, and reporting success would release
                    // a VF that may still be steered into.
                    failed.push(format!("{iface} loc {loc}: {e}"));
                    self.installed.push((iface, loc));
                    continue;
                }
            }
            match delete(&iface, loc) {
                Ok(Removal::Removed) => {}
                // The readback said something was there, so this is the
                // race rather than the provisioning wipe — but absent is
                // absent either way.
                Ok(Removal::AlreadyAbsent) => tracing::info!(
                    iface,
                    loc,
                    "ntuple rule went away between the readback and the delete; \
                     absent is what a removal is for, so it counts as removed"
                ),
                Err(e) => {
                    failed.push(format!("{iface} loc {loc}: {e}"));
                    self.installed.push((iface, loc));
                }
            }
        }
        failed
    }

    /// Adopt locations a previous process installed.
    ///
    /// Without this a restart cannot remove them: the plan would be
    /// rebuilt identically, but `unsteer` removes what *this* object
    /// installed, and a fresh object has installed nothing. The rules
    /// would outlive every process that knew about them and keep
    /// diverting traffic to a VF nobody owns.
    ///
    /// The record comes from
    /// [`crate::resources::ResourceState::steer_rules`], written by
    /// [`crate::runtime::IdentityStore::steering_changed`] after every
    /// change. Both halves shipped in #127 with nothing between them.
    ///
    /// **Deduplicated on the way in.** The ledger is a set — a location
    /// exists once on a NIC — and `steer` maintains that, but this
    /// arrives from a JSON file on disk, which is a boundary: an older
    /// build's unconditional append, or an edited file, can name a rule
    /// twice. The audit matches one planned rule to one location, so the
    /// second copy would find nothing left to match and report drift on
    /// a NIC that is perfectly correct — Degraded forever, and
    /// `reconfigure` would not clear it, since a duplicate is not stale
    /// (it IS in the desired set) and the insert loop's set-check only
    /// declines to add a THIRD copy. A false alarm with no remedy is
    /// worse than no alarm: it is what teaches an operator to stop
    /// reading the line.
    ///
    /// Fixed here rather than in the audit, deliberately. One planned
    /// rule accounting for one location is the property that catches a
    /// duplicated rule on the NIC itself; relaxing it to tolerate a
    /// malformed ledger would trade a real check for a cosmetic one.
    pub(crate) fn adopt_installed(&mut self, installed: Vec<(String, u32)>) {
        let found = installed.len();
        let mut seen = std::collections::HashSet::new();
        self.installed = installed
            .into_iter()
            .filter(|e| seen.insert(e.clone()))
            .collect();
        if self.installed.len() < found {
            tracing::info!(
                dropped = found - self.installed.len(),
                kept = self.installed.len(),
                "the state file named the same steering rule more than once; a \
                 location exists once on the NIC, so the ledger keeps it once"
            );
        }
    }

    /// Take over a previous process's steering from the state file —
    /// **both halves, in one call**.
    ///
    /// The only entry point outside this crate, and paired on purpose.
    /// Its two halves are separately meaningful and jointly required:
    /// [`Self::adopt_installed`] says which locations hold rules, and
    /// [`Self::adopt_installed_plan`] says what those rules ARE. A
    /// caller that took the first and forgot the second would get a
    /// teardown that removes the diversions, silently disowns every
    /// cookie-zero exemption as somebody else's, and reports success —
    /// which is not a hypothetical, it is what `packetframe detach
    /// --all` did until the plan was persisted.
    ///
    /// A ledger arriving with no plan is therefore called out rather
    /// than accepted quietly. It is legitimate — a state file written
    /// by a build older than
    /// [`ResourceState::steer_plans`](crate::resources::ResourceState::steer_plans)
    /// has locations and nothing else — and it is not a reason to
    /// refuse a teardown that can still remove the diversions. But the
    /// operator has to know the exemptions will be left, because
    /// `ethtool -N <iface> delete <loc>` is then the only thing that
    /// clears them and this warning is the only place their locations
    /// are named.
    pub fn adopt_record(
        &mut self,
        installed: Vec<(String, u32)>,
        plans: Vec<(String, u32, RuleSet)>,
    ) {
        let orphaned = !installed.is_empty() && plans.is_empty();
        self.adopt_installed(installed);
        self.adopt_installed_plan(plans);
        if orphaned {
            tracing::warn!(
                locations = ?self.installed,
                "the steering record names rules but not the plan they were installed \
                 under — it predates that field. Diversions can still be removed (their \
                 ring_cookie names our VF); any EXEMPTION among these locations cannot \
                 be told from a stranger's rule and will be left in the MCAM. Check \
                 `ethtool -n <iface>` after the teardown and delete by hand what remains"
            );
        }
    }

    /// Restore `installed_as` from the durable record.
    ///
    /// The other half of [`Self::adopt_installed`], and it is what makes
    /// a teardown in a fresh process able to remove `Keep` rules at all:
    /// their `ring_cookie` is 0, so
    /// [`Self::occupant`] can only claim one by matching it against the
    /// exemption this plan put at that slot, and without a plan there is
    /// nothing to match. A ledger adopted without its plan removes every
    /// `Divert` and leaves every `Keep`.
    ///
    /// A candidate generator, not an authority: whatever this restores
    /// is still compared field-for-field against what the NIC actually
    /// returns before a rule is claimed, so a stale plan costs a
    /// `Elsewhere` verdict, never a wrong delete.
    ///
    /// Empty input leaves `installed_as` `None` rather than `Some(vec![])`
    /// — the two are not the same to `planned_keep_at`'s callers, and
    /// "the record says nothing" must not read as "the record says this
    /// port planned nothing", which would let
    /// [`Self::install_disowns`] disown rules that really are ours.
    pub(crate) fn adopt_installed_plan(&mut self, plans: Vec<(String, u32, RuleSet)>) {
        if plans.is_empty() {
            return;
        }
        self.installed_as = Some(plans);
    }

    /// Can the outgoing target prove this slot is **not** ours?
    ///
    /// `true` only when the last install covered this interface AND
    /// nothing it asked for matches what the NIC returned — that is
    /// positive evidence the rule at this location belongs to somebody
    /// else, so our own is already gone. `false` covers both "it is
    /// ours" and "there is nothing to check against", which is why the
    /// caller's message claims occupancy rather than ownership.
    ///
    /// One-to-one, like the member path: two locations holding a copy
    /// of the same installed rule cannot both be accounted for by it.
    fn install_disowns(
        &self,
        iface: &str,
        loc: u32,
        got: &Held,
        consumed: &mut std::collections::HashMap<String, Vec<bool>>,
    ) -> bool {
        let Some(installed_as) = &self.installed_as else {
            return false;
        };
        let Some((_, vf, plan)) = installed_as.iter().find(|(i, _, _)| i == iface) else {
            return false;
        };
        let vf = *vf;
        let taken = consumed
            .entry(iface.to_string())
            .or_insert_with(|| vec![false; plan.rules.len()]);
        let found = plan
            .rules
            .iter()
            .enumerate()
            .position(|(i, r)| !taken[i] && held_form(r, vf, loc, got).is_some());
        match found {
            Some(i) => {
                taken[i] = true;
                false
            }
            None => true,
        }
    }

    /// What the NIC should hold, from the current ports and plan.
    fn desired(&self) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        for (iface, _, plan) in &self.targets {
            for rule in &plan.rules {
                out.push((iface.clone(), rule.location));
            }
        }
        out
    }
}

impl crate::runtime::Steering for NtupleSteering {
    /// A `steer on` port waiting while admin-down counts: the config
    /// asks it to steer, and it is planned in when it comes up.
    fn configured_ports(&self) -> usize {
        self.configured.len()
            + self
                .waiting_to_steer
                .iter()
                .filter(|w| !self.configured.iter().any(|(i, _, _)| i == *w))
                .count()
    }

    fn set_v6_ready(&mut self, ready: bool) {
        self.v6_ready = ready;
        self.targets = Self::effective(&self.configured, ready, self.inbound_only, &self.dark);
    }

    fn set_inbound_only(&mut self, on: bool) -> bool {
        self.inbound_only = on;
        self.targets = Self::effective(&self.configured, self.v6_ready, on, &self.dark);
        true
    }

    fn set_out_of_service(&mut self, dark: &[String], waiting_to_steer: &[String]) {
        self.dark = dark.to_vec();
        self.waiting_to_steer = waiting_to_steer.to_vec();
        self.targets = Self::effective(
            &self.configured,
            self.v6_ready,
            self.inbound_only,
            &self.dark,
        );
    }

    /// The installed plan says which ledger locations hold IPv6 rules —
    /// adopted from the state file on a restart — so exactly those come
    /// out, through the same ownership-checked removal as everything else,
    /// and the plan forgets them. With no installed plan nothing can be
    /// attributed, and the adoption's own steer reconciles instead.
    fn drop_held_v6(&mut self) -> Result<usize, String> {
        if self.v6_ready {
            return Ok(0);
        }
        let Some(plans) = self.installed_as.as_mut() else {
            return Ok(0);
        };
        let v6_locs: Vec<(String, u32)> = plans
            .iter()
            .flat_map(|(iface, _, plan)| {
                plan.rules
                    .iter()
                    .filter(|r| r.is_v6())
                    .map(move |r| (iface.clone(), r.location))
            })
            .collect();
        // Not on a dark port: the driver refuses the removal there, and
        // the rules are inert until it comes back, when the steer that
        // follows reconciles them.
        let victims: Vec<(String, u32)> = self
            .installed
            .iter()
            .filter(|e| v6_locs.contains(e) && !self.is_dark(&e.0))
            .cloned()
            .collect();
        if victims.is_empty() {
            return Ok(0);
        }
        self.installed.retain(|e| !victims.contains(e));
        let n = victims.len();
        let failed = self.remove_all(victims);
        // The plan keeps describing what is still in the NIC: the v6 rules
        // that would not come out stay in it (and in the ledger, which
        // `remove_all` put them back into).
        let remaining = self.installed.clone();
        if let Some(plans) = self.installed_as.as_mut() {
            for (iface, _, plan) in plans.iter_mut() {
                plan.rules
                    .retain(|r| !r.is_v6() || remaining.contains(&(iface.clone(), r.location)));
            }
        }
        if failed.is_empty() {
            Ok(n)
        } else {
            Err(format!(
                "{} IPv6 steering rule(s) could not be removed ({})",
                failed.len(),
                failed.join(", ")
            ))
        }
    }

    fn steer(&mut self) -> Result<SteerOutcome, String> {
        // Two ways to have nothing to install, and they are opposite
        // events.
        //
        // No PORT is the operator's answer: every port is `steer off`,
        // so the reconcile below removes whatever the previous target
        // left and reports `NothingToSteer` — the NIC holds nothing and
        // nothing is wanted. Refusing instead is what made the rollback
        // unrecoverable: an `unsteer` the NIC declines leaves rules in
        // `installed` and `steered` true, every later convergence
        // re-emits `Action::Steer`, and a refusal here returns before
        // the stale-rule removal that is the only thing that could
        // clear them.
        //
        // Ports but no RULES is a fault, and still refuses. Somebody
        // asked for a port to divert traffic and the allowlist or the
        // MCAM budget produced nothing to divert it with; reporting
        // that as a clean "nothing steered" would retire the want and
        // hide a broken allowlist behind the same line a deliberate
        // `steer off` prints.
        if self
            .targets
            .iter()
            .any(|(_, _, plan)| plan.rules.is_empty())
        {
            return Err(
                "nothing to steer: the allowlist produced no rules for this NIC (see \
                 `packetframe feasibility`, capability `vpp.steering.budget`)"
                    .into(),
            );
        }
        // Nothing installable because every port that would steer is
        // admin-down ([`crate::port_wait`]). Not `NothingToSteer`, which
        // retires the want: the want is the config's or the operator's,
        // and it holds until a port comes up and the plan takes it in.
        if self.targets.is_empty() && !self.waiting_to_steer.is_empty() {
            return Err(format!(
                "nothing can be steered yet: port(s) {:?} are configured `steer on` and are \
                 administratively down, and the driver takes no ntuple rule on a port that is \
                 down. They are planned in when they come up; nothing was changed",
                self.waiting_to_steer
            ));
        }
        // A v6 diversion into an engine that carries no v6 is refused, and
        // the WHOLE steer with it, before anything touches the NIC.
        //
        // Whole rather than v6 stripped: installing the v4 half would
        // report `Steered` for a policy the operator did not write — their
        // port diverting v4 while the v6 they asked for silently stays
        // put — which is the half-steered port every refusal in this
        // module exists to rule out. Before the stale removal, so a
        // refused reconfigure leaves what is installed exactly as it was;
        // `steer off` still works, since it takes the port out of the
        // target and with it the v6 diversion.
        let blackholes = self.v6_without_a_table();
        if !blackholes.is_empty() {
            return Err(format!(
                "port(s) {blackholes:?} would divert IPv6 (`v6-divert`) into a VPP whose \
                 engine carries no IPv6 table: every diverted frame would miss the FIB and be \
                 dropped. Nothing was installed or changed. VPP carries v6 only with `v6 on`, \
                 applied at start — restart with it, or drop `v6-divert`"
            ));
        }
        // Clear anything the ledger holds that the current target does
        // not — rules from a previous allowlist, or from a port that has
        // since gone `steer off`. Without this, a reconfigure would
        // install the new set ALONGSIDE the old one and leave prefixes
        // diverted that the operator had just removed from the
        // allowlist, with nothing naming them.
        //
        // Before the inserts, not after: the two sets can overlap in
        // slot numbers, and removing afterwards would delete rules the
        // insert loop had just written.
        //
        // Never on a dark port: the driver refuses the removal there, so
        // trying would refuse the whole reconcile for every other port.
        // Its rules stay recorded and come back with the port, when the
        // plan that takes it in reclaims or replaces them.
        let desired = self.desired();
        let stale: Vec<(String, u32)> = self
            .installed
            .iter()
            .filter(|e| !desired.contains(e) && !self.is_dark(&e.0))
            .cloned()
            .collect();
        self.installed.retain(|e| !stale.contains(e));
        let failed = self.remove_all(stale);
        if !failed.is_empty() {
            // Refusing here rather than installing over them. A rule
            // that would not come out is still matching its old prefix,
            // and the new set may reuse its slot — so proceeding would
            // leave the NIC in a state neither the ledger nor the
            // operator could describe.
            return Err(format!(
                "{} stale ntuple rule(s) from the previous steering target could not be \
                 removed ({}); the new rules were NOT installed, because they may reuse \
                 those slots",
                failed.len(),
                failed.join(", ")
            ));
        }

        // Every location this attempt has written, for the rollback: see
        // `remove_all_written` for why those need no ownership read.
        let mut written: Vec<(String, u32)> = Vec::new();
        for (iface, vf_index, plan) in &self.targets {
            for rule in &plan.rules {
                if let Err(InsertError { msg: e, landed, .. }) =
                    install(&mut self.keep_verdicts, iface, rule, *vf_index)
                {
                    // All-or-nothing. A partially steered port divides
                    // traffic between the tiers along a line nobody chose,
                    // so back out what landed before reporting the failure
                    // — including this rule, when its write landed and only
                    // the readback failed: nothing else would ever name it.
                    let entry = (iface.clone(), rule.location);
                    if landed {
                        written.push(entry.clone());
                        if !self.installed.contains(&entry) {
                            self.installed.push(entry);
                        }
                    }
                    let victims = std::mem::take(&mut self.installed);
                    let rollback = self.remove_all_written(victims, &written);
                    return Err(if rollback.is_empty() {
                        format!("{e}; every rule installed before it was removed")
                    } else {
                        // The rules that would not come out are still
                        // diverting traffic. Named individually because the
                        // operator has to remove them by hand before the VF
                        // can be released.
                        format!(
                            "{e}; AND the rollback did not complete ({}) — those rules are still \
                         steering traffic to the VF",
                            rollback.join(", ")
                        )
                    });
                }
                // A SET, not a log. The supervisor re-emits `Action::Steer`
                // for a VPP it already believes steered — the UniFi
                // controller wipes classifier state on provisioning, so
                // re-asserting is the reconcile step — and appending
                // unconditionally recorded every slot twice. `unsteer`
                // then deleted each twice, the second delete failed
                // because the rule was already gone, and a perfectly
                // clean teardown reported rules it could not remove and
                // withheld the VF.
                let entry = (iface.clone(), rule.location);
                written.push(entry.clone());
                if !self.installed.contains(&entry) {
                    self.installed.push(entry);
                }
            }
        }
        // Here and nowhere else: the ledger now holds this target,
        // confirmed rule by rule by the readback inside `insert`. An
        // intent that never reached the NIC must not overwrite this —
        // that is what made a second refused reconfigure disown rules
        // that were really there.
        //
        // A dark port is out of `targets` but its rules are still in the
        // ledger: its entry from the last install is carried over, so the
        // plan stays a description of everything recorded, keeps
        // included, for the reclaim that runs when the port comes back.
        let mut now_as = self.targets.clone();
        if let Some(prev) = &self.installed_as {
            for entry in prev {
                if self.is_dark(&entry.0) && !now_as.iter().any(|t| t.0 == entry.0) {
                    now_as.push(entry.clone());
                }
            }
        }
        self.installed_as = Some(now_as);
        // The IPv6 half held back for the hand-back path. With IPv4
        // installed beside it that is a steer — the v6 half follows once
        // the path is ready (the runtime re-steers on that change). With
        // NOTHING installed it is a refusal, after the reconcile above has
        // taken out whatever v6 rules an earlier, ready steer left:
        // `NothingToSteer` would retire the want, and nothing would ever
        // install the v6 half; a refusal keeps it, and the paced retry
        // steers once the path is ready.
        let withheld = self.withheld_v6();
        if !withheld.is_empty() {
            if self.installed.is_empty() {
                return Err(format!(
                    "port(s) {withheld:?} divert only IPv6, and the IPv6 half is held back \
                     until the hand-back path is ready (`packetframe status`, row \
                     v6-handback, says what is missing): without it, the router's own IPv6 \
                     arriving on those ports would be dropped in VPP. Nothing is diverted; \
                     the steer is retried on its own once the path is ready"
                ));
            }
            tracing::info!(
                ports = ?withheld,
                "IPv4 steering installed; the IPv6 half is held back until the hand-back \
                 path is ready"
            );
        }
        // From the LEDGER, not from `ports.is_empty()`. The ledger is
        // the postcondition the caller acts on — it is what
        // `steering_in_place` reads and what the state file records —
        // and every path that could leave it holding a rule under an
        // empty target has already returned `Err` above. Saying
        // "nothing is steered" while a location this object installed
        // is still in the NIC is the one lie the release rules cannot
        // survive.
        Ok(if self.installed.is_empty() {
            SteerOutcome::NothingToSteer
        } else {
            SteerOutcome::Steered
        })
    }

    fn unsteer(&mut self) -> Result<(), String> {
        // A dark port's rules cannot come out: the driver refuses every
        // ntuple ioctl while the port is down ([`crate::port_wait`]). Not
        // attempted, and kept recorded — they are inert until the port
        // comes back, and the plan made then (from the config that asked
        // for this removal) removes them. Still a failure here: `Ok`
        // releases the VF, and these rules divert into it again the
        // moment the port is up.
        let (parked, victims): (Vec<_>, Vec<_>) = std::mem::take(&mut self.installed)
            .into_iter()
            .partition(|e| self.is_dark(&e.0));
        // Same routine the rollback uses, so the two cannot disagree
        // about what happens to a rule that would not come out.
        let failed = self.remove_all(victims);
        self.installed.extend(parked.iter().cloned());
        // The plan describes the LEDGER, so it goes when the ledger
        // does. `remove_all` pushes every rule it could not clear back
        // into `installed`, so an empty ledger here means nothing is
        // left for a plan to describe — and persisting one anyway would
        // write a state file claiming a spec for rules that are gone.
        // A partial failure keeps it, because the survivors are exactly
        // what the operator's next attempt has to identify.
        if self.installed.is_empty() {
            self.installed_as = None;
        }
        let mut errors = Vec::new();
        if !failed.is_empty() {
            errors.push(format!(
                "{} ntuple rule(s) could not be removed ({}); traffic is still being steered \
                 into the VF, so it must not be released",
                failed.len(),
                failed.join(", ")
            ));
        }
        if !parked.is_empty() {
            let mut ports: Vec<&str> = parked.iter().map(|(i, _)| i.as_str()).collect();
            ports.dedup();
            errors.push(format!(
                "{} ntuple rule(s) on administratively down port(s) {ports:?} cannot be removed \
                 while the port is down (the driver refuses every ntuple operation there); they \
                 divert nothing until it comes up, stay recorded, and are removed when it comes \
                 up and the steering is planned again. The VF is not released until then",
                parked.len()
            ));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn missing_from_nic(&self) -> Result<crate::runtime::SteeringAudit, String> {
        let mut missing = Vec::new();
        // Ledger locations on a steered port whose rule the NIC no longer
        // holds intact (`SteeringAudit::gone`).
        let mut gone = Vec::new();
        let mut read_errors: Vec<String> = Vec::new();
        // Which planned rule each interface has already accounted for.
        // ONE-TO-ONE: a planned rule satisfies at most one location.
        // Matching each location against "any planned rule"
        // independently let a writer replace our source-prefix rule
        // with a second copy of the destination-prefix one — both
        // locations then matched something planned, both passed, and
        // source traffic had quietly lost its offload (review finding).
        let mut consumed: std::collections::HashMap<&str, Vec<bool>> =
            std::collections::HashMap::new();
        // Per-interface tallies for the second direction below: how many
        // of this interface's locations already reported drift, and how
        // many could not be read at all. Both consume nothing from the
        // plan, so both would otherwise read as "a planned rule with no
        // rule on the NIC" and be counted a second time.
        // Ledger locations that hold nothing, and ones that hold
        // something this target did not ask for. Neither is a complaint
        // by itself: both are candidate ANSWERS to "where did the rule
        // this target wants go", and what is left over once every
        // homeless rule has an answer is surplus.
        let mut empty: std::collections::HashMap<&str, Vec<u32>> = std::collections::HashMap::new();
        let mut occupied: std::collections::HashMap<&str, Vec<(u32, Held)>> =
            std::collections::HashMap::new();
        let mut unreadable: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::new();

        // Rules on a port the target no longer steers. Skipping them
        // entirely was the bug: `retarget` drops a port the config just
        // set `steer off`, and the reconcile that would clear its rules
        // can refuse at the completeness gate and never run — so the
        // ledger goes on naming rules that divert traffic on a port an
        // operator asked to be quiet, and the audit looked straight past
        // them (review finding). That is the rollback path, where the
        // whole point is getting traffic OFF a port.
        let mut stray = Vec::new();
        // One-to-one accounting for the outgoing target, same rule as
        // `consumed` above and for the same reason.
        let mut installed_consumed: std::collections::HashMap<String, Vec<bool>> =
            std::collections::HashMap::new();
        // The form each present keep was read back in, one entry per
        // keep — the observation `packetframe status` reports, as
        // opposed to the form this process meant to install.
        let mut keeps_observed: Vec<(String, KeepForm)> = Vec::new();

        for (iface, loc) in &self.installed {
            // A dark port cannot be read ([`crate::port_wait`]), and its
            // rules are inert until it comes back: not drift, not stray,
            // and not a read error that would cost the other ports their
            // verdict.
            if self.is_dark(iface) {
                continue;
            }
            // `None` = the current target does not steer this port.
            let member = self
                .targets
                .iter()
                .find(|(i, _, _)| i == iface)
                .map(|(_, v, plan)| (*v, plan));
            let mut check = Rxnfc {
                cmd: ETHTOOL_GRXCLSRULE,
                fs: RxFlowSpec {
                    location: *loc,
                    ..RxFlowSpec::default()
                },
                ..Rxnfc::default()
            };
            match sys::ethtool(iface, &mut check) {
                // Occupied on a port the target does not steer.
                //
                // Occupancy alone is NOT ownership — the same mistake
                // this audit made on the member path, where an insert
                // at an occupied slot replaces rather than fails, so a
                // location can be full of somebody else's rule. Where
                // the outgoing target is still known, the readback gets
                // the same field-by-field comparison as everything
                // else, and a slot holding an unrelated rule is not
                // reported: our rule is gone, which is what `steer off`
                // asked for, and alarming on it would send an operator
                // to `reconfigure` — which would delete the occupant
                // (review finding).
                //
                // Where it is NOT known — a restart whose config
                // dropped the port, so the state file is the only
                // record — ownership cannot be established either way.
                // Reported on occupancy there, and the health line says
                // "occupied" rather than claiming the traffic is ours:
                // silence is the worse error on the rollback path.
                Ok(()) if member.is_none() => {
                    if self.install_disowns(iface, *loc, &Held::of(&check), &mut installed_consumed)
                    {
                        tracing::debug!(
                            iface,
                            loc,
                            "a location this ledger names on an unsteered port holds a \
                             rule that is not ours; our rule is already gone"
                        );
                    } else {
                        stray.push((iface.clone(), *loc));
                    }
                }
                Ok(()) => {
                    let (vf, plan) = member.expect("the arm above takes the non-member case");
                    let taken = consumed
                        .entry(iface.as_str())
                        .or_insert_with(|| vec![false; plan.rules.len()]);
                    // Candidates are stamped with the location being
                    // CHECKED, not the one planned: `matches` compares
                    // `location`, and on an adopted start the planner
                    // chose different slots by construction, so an
                    // unstamped expectation can never match.
                    //
                    // A keep in EITHER form is ours and present: the
                    // form is a delivery choice, not a different match,
                    // and a queue-0 keep inherited from an older daemon
                    // is not missing — it is migrated by the next steer.
                    // Which form the NIC holds is reported instead
                    // (`keeps_observed`), so status says so.
                    let got = Held::of(&check);
                    let found = plan.rules.iter().enumerate().find_map(|(i, r)| {
                        if taken[i] {
                            return None;
                        }
                        held_form(r, vf, *loc, &got).map(|form| (i, r.action, form))
                    });
                    match found {
                        Some((i, action, form)) => {
                            taken[i] = true;
                            if action == crate::steer::RuleAction::Keep {
                                keeps_observed.push((iface.clone(), form));
                            }
                        }
                        // Occupied by something this target does not
                        // ask for. WHICH complaint that is cannot be
                        // decided here: if a planned rule is left
                        // homeless, this is the slot where it should
                        // have been (drift — install it); if every
                        // planned rule found a home, nothing is absent
                        // and this is a surplus rule still diverting
                        // traffic (remove it). The allowlist shrinking
                        // produces the second, and calling it "missing"
                        // sent the operator to reinstall a rule that
                        // was not gone while removed-prefix traffic
                        // stayed in VPP (review finding). Paired up
                        // after the loop, when the homeless set is
                        // known.
                        //
                        // Unless the outgoing target can disown it
                        // outright, in which case it is not ours at
                        // all and neither complaint applies.
                        None => {
                            if self.install_disowns(iface, *loc, &got, &mut installed_consumed) {
                                tracing::debug!(
                                    iface,
                                    loc,
                                    "a location this ledger names holds a rule that is \
                                     neither this target's nor the last one's"
                                );
                                // Somebody else's rule: ours is gone.
                                gone.push((iface.clone(), *loc));
                            } else {
                                occupied
                                    .entry(iface.as_str())
                                    .or_default()
                                    .push((*loc, got));
                            }
                        }
                    }
                }
                // Empty: ENOENT is how the driver answers for a location
                // holding nothing. Drift on a port the target steers;
                // on one it does not, it is the desired outcome — the
                // rule the ledger names is already gone.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if member.is_some() {
                        empty.entry(iface.as_str()).or_default().push(*loc);
                        gone.push((iface.clone(), *loc));
                    }
                }
                // A read that failed says nothing about THIS rule, but
                // it must not erase what the other reads proved. The
                // early `return Err` here discarded every confirmed
                // entry, and the caller keeps its previous count on
                // `Err` — so an EIO on the last rule hid drift already
                // established on the first (review finding).
                Err(e) => {
                    read_errors.push(format!("loc {loc} on {iface}: {e}"));
                    // Tallied only for ports the target steers: the
                    // subtraction below is against THIS port's planned
                    // rules, and a port the target does not steer has
                    // none.
                    if member.is_some() {
                        *unreadable.entry(iface.as_str()).or_default() += 1;
                    }
                }
            }
        }

        // The other direction. Everything above walks the LEDGER and asks
        // whether the NIC still holds it, which cannot see a rule this
        // target asks for that was never installed at all — the shape a
        // restart produces whenever the allowlist grew while the daemon
        // was down: the state file names the old rules, the plan names
        // old and new, every old rule reads back clean, and the audit
        // reports nothing while the new prefix has no NIC rule anywhere.
        // That lasts as long as the adopted resync is deferred, which on
        // a box with no completeness authority is indefinitely (review
        // finding).
        //
        // Only reachable with a non-empty ledger — the caller skips the
        // audit otherwise — so this cannot fire on a port that has simply
        // never steered.
        for (iface, vf, plan) in &self.targets {
            let taken = consumed.get(iface.as_str());
            let homeless: Vec<&SteerRule> = plan
                .rules
                .iter()
                .enumerate()
                .filter(|(i, _)| taken.is_none_or(|t| !t[*i]))
                .map(|(_, r)| r)
                .collect();
            let mut slots = empty.remove(iface.as_str()).unwrap_or_default();
            let mut occupants = occupied.remove(iface.as_str()).unwrap_or_default();
            let mut unread = unreadable.get(iface.as_str()).copied().unwrap_or(0);

            // Give every homeless rule an answer to "where should you
            // have been". Each answer is consumed, so one damaged rule
            // cannot count twice — once as the slot and once as the plan
            // entry that slot was holding.
            for rule in homeless {
                // A DAMAGED VERSION OF THIS RULE, first: same addresses,
                // same direction, same slot, but not what was asked for
                // — narrowed, or overwritten by a copy of its sibling.
                // That is one defect, and the useful location to name is
                // the one the damage is at.
                //
                // Identity is what makes this pairing legitimate, and
                // requiring it is the fix: popping ANY occupant let an
                // unrelated surplus rule stand in as the explanation. A
                // target moving from {A,B} to {B,C} then reported C
                // missing and said nothing about A still diverting
                // traffic the allowlist no longer covers — two
                // independent facts, one of them silently consumed by
                // the other (review finding).
                let damaged = occupants
                    .iter()
                    .position(|(loc, got)| resembles(rule, *vf, *loc, got));
                if let Some(k) = damaged {
                    let (loc, _) = occupants.remove(k);
                    missing.push((iface.clone(), loc));
                    gone.push((iface.clone(), loc));
                } else if let Some(loc) = slots.pop() {
                    // An empty ledger slot says it plainly: something
                    // was installed here and is gone. No identity to
                    // check — an empty slot has no contents — so this
                    // stays a positional pairing. (Already in `gone`,
                    // from the read.)
                    missing.push((iface.clone(), loc));
                } else if unread > 0 {
                    // Explained by a read that failed: not established,
                    // and `unreadable` on the audit says so.
                    unread -= 1;
                } else {
                    // Nothing on this port can account for it, so it
                    // was never installed — the shape a restart
                    // produces when the allowlist GREW while the daemon
                    // was down. Named by its planned slot, the only
                    // location it has — and NOT `gone`: that slot can be
                    // one a rule still installed occupies.
                    missing.push((iface.clone(), rule.location));
                }
            }
            // Occupants left over: rules the NIC still holds that this
            // target does not ask for, and that are not a damaged copy
            // of anything it does. The allowlist shrinking is what
            // produces them, and the remedy points the other way:
            // remove, not install.
            for (loc, _) in occupants {
                stray.push((iface.clone(), loc));
            }
        }

        if missing.is_empty() && stray.is_empty() && !read_errors.is_empty() {
            // Nothing proven and the NIC would not answer: report the
            // failure so the caller keeps its previous verdict rather
            // than adopting a clean one this audit never established.
            return Err(read_errors.join("; "));
        }
        // Both facts travel together. Confirmed drift used to be
        // returned alone with the read failures logged at debug, and the
        // caller reads any `Ok` as a complete pass — so it cleared its
        // "cannot verify" state and published the confirmed count as
        // current, while whatever sat behind the unreadable locations
        // stayed invisible (review finding). The count is a FLOOR
        // whenever this is `Some`.
        Ok(crate::runtime::SteeringAudit {
            missing,
            gone,
            stray,
            unreadable: (!read_errors.is_empty()).then(|| read_errors.join("; ")),
            keeps_observed,
        })
    }

    fn installed(&self) -> Vec<(String, u32)> {
        self.installed.clone()
    }

    /// Ports with keep rules in the ledger, from the last successful
    /// install's plan, each with the form this process installed them
    /// in — `None` where no steer in this process has (an adopted
    /// ledger before its first re-steer).
    fn keep_forms(&self) -> Vec<KeepPort> {
        let Some(plans) = &self.installed_as else {
            return Vec::new();
        };
        plans
            .iter()
            .filter(|(iface, _, plan)| {
                plan.rules.iter().any(|r| {
                    r.action == crate::steer::RuleAction::Keep
                        && self.installed.contains(&(iface.clone(), r.location))
                })
            })
            .map(|(iface, _, _)| KeepPort {
                iface: iface.clone(),
                verdict: self
                    .keep_verdicts
                    .iter()
                    .find(|(i, _)| i == iface)
                    .map(|(_, v)| v.clone()),
            })
            .collect()
    }

    /// `installed_as` verbatim, including its absence.
    ///
    /// Empty when no steer in this process has succeeded — which is the
    /// honest answer, not a gap to paper over with `targets`. `targets`
    /// is intent; a reconcile refused at the completeness gate leaves it
    /// naming rules that never reached the NIC, and persisting that
    /// would put a spec in the state file for a slot the NIC holds
    /// something else in.
    fn installed_plan(&self) -> Vec<(String, u32, RuleSet)> {
        self.installed_as.clone().unwrap_or_default()
    }

    /// `targets`, the effective target: what [`Self::steer`] installs,
    /// with the IPv6 half already withheld while the hand-back path is
    /// not ready — so a v6 diversion that would not go in does not count
    /// as one being added.
    fn target_plan(&self) -> Vec<(String, u32, RuleSet)> {
        self.targets.clone()
    }

    fn retarget(&mut self, targets: Vec<(String, u32, RuleSet)>) {
        self.targets = Self::effective(&targets, self.v6_ready, self.inbound_only, &self.dark);
        self.configured = targets;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::steer::{McamBudget, RuleSet};
    use packetframe_common::config::{Ipv4Prefix, VppSteerDirection};
    use packetframe_common::fib::IpPrefix;
    use std::net::Ipv4Addr;

    fn rule(side: Side, loc: u32) -> SteerRule {
        rule_scoped(side, loc, None)
    }

    fn rule_scoped(side: Side, loc: u32, dmac: Option<[u8; 6]>) -> SteerRule {
        SteerRule::v4(
            Ipv4Addr::new(192, 0, 2, 0),
            24,
            side,
            loc,
            crate::steer::RuleAction::Divert,
            dmac,
        )
    }

    /// The cookie, which nothing in the uapi documents and `ethtool`'s
    /// own keyword gets wrong on this driver.
    #[test]
    fn ring_cookie_offsets_the_vf_index_by_one() {
        assert_eq!(ring_cookie(0), 1u64 << 32);
        assert_eq!(ring_cookie(1), 2u64 << 32);
        // The PF's queue 0 is cookie 0, so a rule encoding VF 0 as 0
        // would steer to the PF and look like it worked.
        assert_ne!(ring_cookie(0), 0);
    }

    #[test]
    fn masks_cover_both_ends_without_shifting_by_32() {
        assert_eq!(mask_for(24), 0xffff_ff00);
        assert_eq!(mask_for(32), u32::MAX);
        assert_eq!(mask_for(0), 0);
    }

    /// Source and destination rules must populate DIFFERENT halves of
    /// the spec.
    ///
    /// `ethtool_usrip4_spec` puts ip4src first and ip4dst second, so a
    /// side that wrote the wrong offset would produce two rules matching
    /// the same field — one of them on traffic nobody meant to steer,
    /// and both looking installed.
    #[test]
    fn src_and_dst_populate_different_halves_of_the_spec() {
        let src = flow_spec(&rule(Side::Src, 10), 0);
        let dst = flow_spec(&rule(Side::Dst, 11), 0);

        assert_eq!(&src.h_u.hdata[0..4], &[192, 0, 2, 0], "ip4src");
        assert_eq!(
            &src.h_u.hdata[4..8],
            &[0, 0, 0, 0],
            "src rule leaves ip4dst unset"
        );
        assert_eq!(&dst.h_u.hdata[4..8], &[192, 0, 2, 0], "ip4dst");
        assert_eq!(
            &dst.h_u.hdata[0..4],
            &[0, 0, 0, 0],
            "dst rule leaves ip4src unset"
        );

        // The mask is the NETMASK — a set bit matches. These are the
        // literal bytes `GRXCLSRULE` returned from a rule this NIC
        // accepted, not a rendering of them: `ethtool -n` prints the
        // complement of what it stores, and believing its display is how
        // this file briefly shipped the inverse.
        assert_eq!(&src.m_u.hdata[0..4], &[255, 255, 255, 0], "ip4src /24");
        assert_eq!(&dst.m_u.hdata[4..8], &[255, 255, 255, 0], "ip4dst /24");

        // Every field this rule does not name stays ZERO, which is what
        // ignores it. All-ones there asks the NIC to match tos, proto,
        // ip_ver, l4_4_bytes and the sibling address against zero, and
        // the AF answers EOPNOTSUPP for the whole rule. Asserted across
        // the rest of the union rather than just the sibling address,
        // because the failure came from the fields nobody was looking at.
        assert_eq!(
            &src.m_u.hdata[4..],
            &[0u8; 48][..],
            "a src rule leaves ip4dst and every other mask at zero"
        );
        assert_eq!(
            &dst.m_u.hdata[0..4],
            &[0, 0, 0, 0],
            "a dst rule masks no src"
        );
        assert_eq!(
            &dst.m_u.hdata[8..],
            &[0u8; 44][..],
            "a dst rule masks no tos, proto or l4_4_bytes"
        );

        // `ip_ver`, carried because the accepted sample carries it.
        assert_eq!(src.h_u.hdata[IP_VER_OFFSET], ETH_RX_NFC_IP4);
        assert_eq!(src.m_u.hdata[IP_VER_OFFSET], 0, "and masked off");
    }

    /// A divert rule scoped to a receive MAC asks for `FLOW_MAC_EXT` and
    /// a full-width destination-MAC match, and the readback holds the NIC
    /// to it: a rule that came back without the scope would divert frames
    /// the kernel is only bridging. An unscoped rule leaves the extension
    /// untouched.
    #[test]
    fn a_mac_scoped_rule_matches_only_frames_to_that_mac() {
        const MAC: [u8; 6] = [0x02, 0, 0, 0, 0x69, 0xc7];
        let scoped = rule_scoped(Side::Dst, 12, Some(MAC));
        let fs = flow_spec(&scoped, 0);
        assert_eq!(fs.flow_type, IP_USER_FLOW | FLOW_MAC_EXT);
        assert_eq!(fs.h_ext.h_dest, MAC);
        assert_eq!(
            fs.m_ext.h_dest, [0xff; 6],
            "every bit of the MAC must match"
        );
        assert_eq!(
            &fs.h_u.hdata[4..8],
            &[192, 0, 2, 0],
            "the address match is unchanged"
        );

        let mut lost = fs;
        lost.m_ext.h_dest = [0; 6];
        assert!(
            !matches(&fs, &lost),
            "a rule that lost its MAC scope is not ours"
        );
        let mut other = fs;
        other.h_ext.h_dest = [0x02, 0, 0, 0, 0, 1];
        assert!(!matches(&fs, &other), "nor one scoped to another MAC");

        let plain = flow_spec(&rule(Side::Dst, 12), 0);
        assert_eq!(plain.flow_type, IP_USER_FLOW);
        assert_eq!(plain.h_ext.h_dest, [0; 6]);
        assert_eq!(plain.m_ext.h_dest, [0; 6]);
    }

    /// The readback comparison must reject the differences that change
    /// behaviour and tolerate the ones that do not.
    #[test]
    fn the_readback_check_rejects_what_changes_forwarding() {
        let asked = flow_spec(&rule(Side::Src, 10), 0);
        assert!(matches(&asked, &asked), "identical must match");

        // A driver normalising a field we never set is not a mismatch.
        let mut normalised = asked;
        normalised.h_ext.vlan_tci = 0x1234;
        assert!(matches(&asked, &normalised), "untouched fields may differ");

        // These four each change where traffic goes.
        for mutate in [
            (|f: &mut RxFlowSpec| f.ring_cookie = ring_cookie(1)) as fn(&mut RxFlowSpec),
            |f: &mut RxFlowSpec| f.location = 99,
            |f: &mut RxFlowSpec| f.flow_type = 0x01,
            |f: &mut RxFlowSpec| f.h_u.hdata[0] = 24,
            |f: &mut RxFlowSpec| f.m_u.hdata[3] = 0xff,
        ] {
            let mut got = asked;
            mutate(&mut got);
            assert!(
                !matches(&asked, &got),
                "a difference that changes forwarding must be caught"
            );
        }
    }

    const MAC6: [u8; 6] = [0x02, 0, 0, 0, 0x06, 0x01];

    fn v6_divert(l4: Option<L4Proto>, vlan: Option<u16>, loc: u32) -> SteerRule {
        SteerRule {
            shape: RuleMatch::V6Frame {
                dmac: MAC6,
                vlan,
                l4,
            },
            location: loc,
            action: crate::steer::RuleAction::Divert,
        }
    }

    fn v6_keep(m: L4Match, loc: u32) -> SteerRule {
        SteerRule {
            shape: RuleMatch::V6L4(m),
            location: loc,
            action: crate::steer::RuleAction::Keep,
        }
    }

    /// The spec as the kernel reads it: each field at its `offset_of`
    /// position, in host order — the bytes `SIOCETHTOOL` hands the
    /// driver. Field by field rather than a transmute, because the four
    /// padding bytes before `ring_cookie` are uninitialised and reading
    /// them is undefined. The offsets themselves are pinned to the uapi
    /// by the `const` assertions beside the struct.
    fn wire(fs: &RxFlowSpec) -> [u8; 168] {
        use core::mem::offset_of;
        let mut w = [0u8; 168];
        let mut put = |off: usize, b: &[u8]| w[off..off + b.len()].copy_from_slice(b);
        let ext = |base: usize, e: &FlowExt, put: &mut dyn FnMut(usize, &[u8])| {
            put(base + offset_of!(FlowExt, h_dest), &e.h_dest);
            put(
                base + offset_of!(FlowExt, vlan_etype),
                &e.vlan_etype.to_ne_bytes(),
            );
            put(
                base + offset_of!(FlowExt, vlan_tci),
                &e.vlan_tci.to_ne_bytes(),
            );
            put(base + offset_of!(FlowExt, data), &e.data[0].to_ne_bytes());
            put(
                base + offset_of!(FlowExt, data) + 4,
                &e.data[1].to_ne_bytes(),
            );
        };
        put(
            offset_of!(RxFlowSpec, flow_type),
            &fs.flow_type.to_ne_bytes(),
        );
        put(offset_of!(RxFlowSpec, h_u), &fs.h_u.hdata);
        ext(offset_of!(RxFlowSpec, h_ext), &fs.h_ext, &mut put);
        put(offset_of!(RxFlowSpec, m_u), &fs.m_u.hdata);
        ext(offset_of!(RxFlowSpec, m_ext), &fs.m_ext, &mut put);
        put(
            offset_of!(RxFlowSpec, ring_cookie),
            &fs.ring_cookie.to_ne_bytes(),
        );
        put(offset_of!(RxFlowSpec, location), &fs.location.to_ne_bytes());
        w
    }

    /// The v6 diversion as planned: `tcp6`/`udp6 dst-mac <MAC>
    /// vlan <vid> m 0xf000` into our VF, byte for byte at the uapi
    /// offsets. The union and its mask stay all zero — no address (710),
    /// no port — so the flow type is the only L4 term, and the MAC scope
    /// is the `h_ext` one the v4 divert has carried in production since
    /// the DMAC fix, not the union's `ethhdr`.
    #[test]
    fn the_v6_divert_encodes_as_a_portless_tcp_or_udp_rule() {
        for (proto, flow) in [(L4Proto::Tcp, TCP_V6_FLOW), (L4Proto::Udp, UDP_V6_FLOW)] {
            let fs = flow_spec(&v6_divert(Some(proto), Some(100), 9), 0);
            let w = wire(&fs);
            assert_eq!(fs.flow_type, flow | FLOW_EXT | FLOW_MAC_EXT);
            assert_eq!(&w[0..4], &(flow | 0xc000_0000).to_ne_bytes(), "flow_type");
            assert_eq!(&w[4..56], &[0; 52][..], "h_u: nothing");
            assert_eq!(&w[76..128], &[0; 52][..], "m_u: nothing");
            assert_eq!(&w[56 + 2..56 + 8], &MAC6, "h_ext.h_dest");
            assert_eq!(&w[128 + 2..128 + 8], &[0xff; 6], "m_ext.h_dest");
            assert_eq!(
                &w[56 + 10..56 + 12],
                &100u16.to_be_bytes(),
                "h_ext.vlan_tci"
            );
            assert_eq!(&w[128 + 8..128 + 10], &[0; 2], "m_ext.vlan_etype: none");
            assert_eq!(
                &w[128 + 10..128 + 12],
                &[0x0f, 0xff],
                "m_ext.vlan_tci: the VID bits"
            );
            assert_eq!(&w[128 + 12..128 + 20], &[0; 8], "m_ext.data: none");
            assert_eq!(fs.ring_cookie, ring_cookie(0), "into the VF");
            assert_eq!(fs.location, 9);

            let bare = flow_spec(&v6_divert(Some(proto), None, 9), 0);
            assert_eq!(bare.flow_type, flow | FLOW_MAC_EXT, "untagged: no FLOW_EXT");
            assert_eq!((bare.h_ext.vlan_tci, bare.m_ext.vlan_tci), (0, 0));
            assert_eq!(bare.h_ext.h_dest, MAC6);
        }
    }

    /// The whole-ethertype diversion the first IPv6-diversion build planned
    /// (`l4: None`, never planned now) is still the stored form of the
    /// rule probed on 2026-09-26 — `ether proto 0x86dd dst <MAC> vlan
    /// <vid> m 0xf000` into our VF — so a recorded one reads back as ours.
    ///
    /// The two places this could go quietly wrong are both pinned: the
    /// MAC lives in the UNION's `ethhdr.h_dest` (byte 4 of the spec), not
    /// in `h_ext` under `FLOW_MAC_EXT`; and the TCI and its mask are
    /// big-endian `__be16`s at `h_ext`+10 / `m_ext`+10, the mask being
    /// the VID bits 0x0FFF that the CLI's inverted `m 0xf000` stores —
    /// the only non-zero mask the v5.15 driver accepts there.
    #[test]
    fn the_legacy_v6_divert_encodes_as_the_probed_ether_rule() {
        let fs = flow_spec(&v6_divert(None, Some(100), 9), 0);
        let w = wire(&fs);
        assert_eq!(fs.flow_type, ETHER_FLOW | FLOW_EXT);
        assert_eq!(&w[0..4], &0x8000_0012u32.to_ne_bytes(), "flow_type");
        assert_eq!(&w[4..10], &MAC6, "ethhdr.h_dest, in the union");
        assert_eq!(&w[16..18], &[0x86, 0xdd], "ethhdr.h_proto, big-endian");
        assert_eq!(
            &w[56 + 10..56 + 12],
            &100u16.to_be_bytes(),
            "h_ext.vlan_tci"
        );
        assert_eq!(&w[76..82], &[0xff; 6], "m_u: every MAC bit compares");
        assert_eq!(&w[82..88], &[0; 6], "m_u: no source MAC");
        assert_eq!(&w[88..90], &[0xff, 0xff], "m_u: the whole ethertype");
        assert_eq!(&w[90..128], &[0; 38][..], "m_u: nothing else");
        assert_eq!(
            &w[128 + 2..128 + 8],
            &[0; 6],
            "m_ext.h_dest: no FLOW_MAC_EXT MAC"
        );
        assert_eq!(&w[128 + 8..128 + 10], &[0; 2], "m_ext.vlan_etype: none");
        assert_eq!(
            &w[128 + 10..128 + 12],
            &[0x0f, 0xff],
            "m_ext.vlan_tci: the VID bits"
        );
        assert_eq!(&w[128 + 12..128 + 20], &[0; 8], "m_ext.data: none");
        assert_eq!(fs.ring_cookie, ring_cookie(0), "into the VF");
        assert_eq!(fs.location, 9);
        assert_eq!(fs.flow_type & FLOW_MAC_EXT, 0);

        // Untagged: no FLOW_EXT, no VLAN term at all.
        let bare = flow_spec(&v6_divert(None, None, 9), 0);
        assert_eq!(bare.flow_type, ETHER_FLOW);
        assert_eq!((bare.h_ext.vlan_tci, bare.m_ext.vlan_tci), (0, 0));
        assert_eq!(bare.h_u.hdata, fs.h_u.hdata);
        assert_eq!(bare.m_u.hdata, fs.m_u.hdata);
    }

    /// Each v6 keep sets exactly its one L4 field and nothing else — no
    /// address (the AF's 710), no MAC, no VLAN — and delivers to the
    /// kernel (cookie 0).
    #[test]
    fn the_v6_keeps_encode_their_l4_field_only() {
        let icmp = flow_spec(&v6_keep(L4Match::Proto(58), 0), 0);
        assert_eq!(icmp.flow_type, IPV6_USER_FLOW);
        let w = wire(&icmp);
        assert_eq!(w[4 + 37], 58, "usr_ip6_spec.l4_proto");
        let mut want_mask = [0u8; 52];
        want_mask[37] = 0xff;
        assert_eq!(icmp.m_u.hdata, want_mask);

        for (proto, side, flow, off) in [
            (L4Proto::Tcp, Side::Dst, TCP_V6_FLOW, 34),
            (L4Proto::Udp, Side::Dst, UDP_V6_FLOW, 34),
            (L4Proto::Tcp, Side::Src, TCP_V6_FLOW, 32),
            (L4Proto::Udp, Side::Src, UDP_V6_FLOW, 32),
        ] {
            let fs = flow_spec(
                &v6_keep(
                    L4Match::Port {
                        proto,
                        side,
                        port: 0x1234,
                    },
                    1,
                ),
                0,
            );
            assert_eq!(fs.flow_type, flow, "{proto:?}/{side:?}");
            let w = wire(&fs);
            assert_eq!(
                &w[4 + off..4 + off + 2],
                &[0x12, 0x34],
                "{proto:?}/{side:?}: be16"
            );
            let mut want_mask = [0u8; 52];
            want_mask[off..off + 2].copy_from_slice(&[0xff; 2]);
            assert_eq!(fs.m_u.hdata, want_mask, "{proto:?}/{side:?}");
            assert_eq!(fs.ring_cookie, 0, "a keep delivers to PF queue 0");
            assert_eq!(fs.m_ext.h_dest, [0; 6]);
            assert_eq!(fs.m_ext.vlan_tci, 0);
        }
        assert_eq!(icmp.ring_cookie, 0, "a keep delivers to PF queue 0");
        assert_eq!(icmp.m_ext.h_dest, [0; 6]);
        assert_eq!(icmp.m_ext.vlan_tci, 0);
    }

    /// The readback holds a v6 rule to every field that decides what it
    /// matches — the ones `matches` never had to look at for v4 — and
    /// still tolerates values under a zero mask, which change nothing.
    /// One out-of-band change to a stored spec.
    type Mutation = fn(&mut RxFlowSpec);

    #[test]
    fn the_readback_rejects_a_v6_rule_that_matches_differently() {
        let tcp = flow_spec(&v6_divert(Some(L4Proto::Tcp), Some(100), 9), 0);
        assert!(matches(&tcp, &tcp));
        let rejected_tcp: [(&str, Mutation); 9] = [
            ("UDP instead of TCP", |f| {
                f.flow_type = UDP_V6_FLOW | FLOW_EXT | FLOW_MAC_EXT
            }),
            ("FLOW_MAC_EXT dropped", |f| f.flow_type &= !FLOW_MAC_EXT),
            ("another MAC", |f| f.h_ext.h_dest[5] = 0x02),
            ("MAC mask narrowed", |f| f.m_ext.h_dest[0] = 0),
            ("another VLAN", |f| f.h_ext.vlan_tci = 200u16.to_be()),
            ("VLAN mask lost", |f| f.m_ext.vlan_tci = 0),
            ("FLOW_EXT dropped", |f| f.flow_type &= !FLOW_EXT),
            ("narrowed to a port", |f| {
                f.h_u.hdata[34..36].copy_from_slice(&443u16.to_be_bytes());
                f.m_u.hdata[34..36].copy_from_slice(&[0xff; 2]);
            }),
            ("default-action word set", |f| {
                f.h_ext.data[1] = 1u32.to_be();
                f.m_ext.data[1] = u32::MAX;
            }),
        ];
        for (what, mutate) in rejected_tcp {
            let mut got = tcp;
            mutate(&mut got);
            assert!(!matches(&tcp, &got), "must reject: {what}");
            assert!(!audit_matches(&tcp, &got), "the audit too: {what}");
        }

        let divert = flow_spec(&v6_divert(None, Some(100), 9), 0);
        assert!(matches(&divert, &divert));
        let rejected: [(&str, Mutation); 11] = [
            ("h_proto → IPv4", |f| {
                f.h_u.hdata[12..14].copy_from_slice(&[0x08, 0x00])
            }),
            ("h_proto mask lost", |f| {
                f.m_u.hdata[12..14].copy_from_slice(&[0, 0])
            }),
            ("another VLAN", |f| f.h_ext.vlan_tci = 200u16.to_be()),
            ("VLAN mask lost", |f| f.m_ext.vlan_tci = 0),
            ("VLAN mask widened to PCP", |f| {
                f.m_ext.vlan_tci = 0xffffu16.to_be()
            }),
            ("FLOW_EXT dropped", |f| f.flow_type &= !FLOW_EXT),
            ("FLOW_MAC_EXT added", |f| f.flow_type |= FLOW_MAC_EXT),
            ("another MAC", |f| f.h_u.hdata[5] = 0x02),
            ("MAC mask narrowed", |f| f.m_u.hdata[0] = 0),
            ("source MAC added", |f| {
                f.m_u.hdata[6..12].copy_from_slice(&[0xff; 6])
            }),
            ("default-action word set", |f| {
                f.h_ext.data[1] = 1u32.to_be();
                f.m_ext.data[1] = u32::MAX;
            }),
        ];
        for (what, mutate) in rejected {
            let mut got = divert;
            mutate(&mut got);
            assert!(!matches(&divert, &got), "must reject: {what}");
            assert!(!audit_matches(&divert, &got), "the audit too: {what}");
        }
        // Differences under a zero mask decide nothing.
        let mut pcp = divert;
        pcp.h_ext.vlan_tci = (0xe000u16 | 100).to_be();
        assert!(
            matches(&divert, &pcp),
            "PCP/DEI bits are outside the VID mask"
        );
        let mut src_value = divert;
        src_value.h_u.hdata[6] = 0x02;
        assert!(matches(&divert, &src_value), "an unmasked source MAC value");

        let keep = flow_spec(
            &v6_keep(
                L4Match::Port {
                    proto: L4Proto::Tcp,
                    side: Side::Dst,
                    port: 53,
                },
                1,
            ),
            0,
        );
        let proto = flow_spec(&v6_keep(L4Match::Proto(58), 2), 0);
        let rejected_keep: [(&str, &RxFlowSpec, Mutation); 6] = [
            ("another port", &keep, |f| f.h_u.hdata[35] = 54),
            ("src instead of dst", &keep, |f| {
                f.m_u.hdata[32..36].copy_from_slice(&[0xff, 0xff, 0, 0]);
                f.h_u.hdata[32..36].copy_from_slice(&[0, 53, 0, 0]);
            }),
            ("UDP instead of TCP", &keep, |f| f.flow_type = UDP_V6_FLOW),
            ("narrowed by an address", &keep, |f| f.m_u.hdata[16] = 0xff),
            ("another l4proto", &proto, |f| f.h_u.hdata[37] = 6),
            ("l4proto mask lost", &proto, |f| f.m_u.hdata[37] = 0),
        ];
        for (what, asked, mutate) in rejected_keep {
            let mut got = *asked;
            mutate(&mut got);
            assert!(!matches(asked, &got), "must reject: {what}");
        }
    }

    /// Slots come from the NIC's table, and occupied ones are not slots.
    ///
    /// The defect this replaces was a budget that named locations the
    /// driver would never accept, so the assertions are about the budget
    /// *tracking the table* rather than about any particular number: a
    /// test pinning 16 would pass just as well against a second
    /// hardcoded constant.
    #[test]
    fn the_budget_follows_the_nic_rather_than_a_constant() {
        use crate::runtime::Steering as _;
        sys::reset();

        let empty = McamBudget::for_ifaces(["eth0"]).expect("fake NIC answers");
        assert_eq!(
            empty.free.len(),
            FALLBACK_TABLE_SIZE as usize,
            "an untouched table offers every location"
        );
        assert_eq!(
            empty.free.first(),
            Some(&(FALLBACK_TABLE_SIZE - 1)),
            "highest first, to stay clear of whatever the vendor installs low"
        );

        // A smaller table yields a smaller budget, with no code change.
        sys::set_table_size(4);
        let small = McamBudget::for_ifaces(["eth0"]).expect("fake NIC answers");
        assert_eq!(small.free, vec![3, 2, 1, 0]);

        // And an allowlist that no longer fits is refused whole rather
        // than truncated into a half-steered port.
        let e = RuleSet::plan(
            &[
                IpPrefix::V4 {
                    addr: [10, 0, 0, 0],
                    prefix_len: 24,
                },
                IpPrefix::V4 {
                    addr: [10, 1, 0, 0],
                    prefix_len: 24,
                },
                IpPrefix::V4 {
                    addr: [10, 2, 0, 0],
                    prefix_len: 24,
                },
            ],
            &[],
            small,
            VppSteerDirection::Both,
            &[],
        )
        .expect_err("eight rules cannot fit four slots");
        assert!(e.contains("only 4 slot(s) are free"), "{e}");

        // Rules already in the table are excluded, not overwritten —
        // including ones this module did not install.
        sys::set_table_size(FALLBACK_TABLE_SIZE);
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[10, 0, 0, 0]]));
        s.steer().expect("installs at 15 and 14");
        let after = McamBudget::for_ifaces(["eth0"]).expect("fake NIC answers");
        assert!(
            !after.free.contains(&15) && !after.free.contains(&14),
            "occupied slots must not be offered again: {:?}",
            after.free
        );
        assert_eq!(after.free.first(), Some(&13), "the next free one is next");
    }

    /// A CONFIGURED port with no rules to install refuses rather than
    /// reporting success.
    ///
    /// Somebody asked for this port to divert traffic and the allowlist
    /// or the MCAM budget produced nothing to divert it with. Neither
    /// `Ok` answers that: `SteerOutcome::Steered` becomes
    /// `Event::Steered` and puts the module in `Steered` with nothing
    /// steered, so health reports the offload carrying traffic it never
    /// saw; `SteerOutcome::NothingToSteer` retires the want and prints
    /// the line a deliberate `steer off` prints, hiding a broken
    /// allowlist behind it.
    ///
    /// The port list is what makes this the fault case — see
    /// [`a_reconcile_to_an_empty_target_clears_the_nic_and_says_so`] for
    /// the other emptiness, which is the operator's answer and not a
    /// fault.
    #[test]
    fn steering_a_configured_port_with_no_rules_is_refused() {
        use crate::runtime::Steering as _;
        let mut s = steering(vec![("eth0".into(), 0)], RuleSet::default());
        let e = s.steer().expect_err("must refuse");
        assert!(e.contains("nothing to steer"), "{e}");
        assert!(s.installed().is_empty());
    }

    /// The other emptiness: no port asks to steer, so the reconcile
    /// removes what a previous target left and reports that it holds
    /// nothing.
    ///
    /// `steer` is a reconcile, and an empty target is a legitimate
    /// thing to reconcile to — it is where `steer off` lands. Refusing
    /// it returned before the stale-rule removal, which is the only
    /// thing that could clear the leftovers, so the rules a refused
    /// `unsteer` had left in the NIC could never come out on their own.
    #[test]
    fn a_reconcile_to_an_empty_target_clears_the_nic_and_says_so() {
        use crate::runtime::Steering as _;
        sys::reset();

        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        assert_eq!(
            s.steer().expect("installs"),
            SteerOutcome::Steered,
            "rules in the NIC is the other outcome, and the two must not be confusable"
        );
        assert!(
            !s.installed().is_empty(),
            "the fixture must install something"
        );

        // Every port `steer off`.
        s.retarget(Vec::new());
        assert_eq!(
            s.steer()
                .expect("an empty target is reconcilable, not a fault"),
            SteerOutcome::NothingToSteer
        );
        assert!(s.installed().is_empty(), "the ledger must be empty too");
        assert!(
            sys::rule_table("eth0")
                .expect("the fake answers")
                .occupied
                .is_empty(),
            "the rules must be gone from the NIC, not merely forgotten by the ledger"
        );
    }

    /// Mixed directions install each port's OWN rules — src diverts on
    /// one iface, dst diverts on the other — audit clean under the
    /// per-port plans, and unsteer clears both NICs. The shape w27
    /// steers: `src` on the service trunk, `dst` on a transit.
    #[test]
    fn mixed_direction_targets_install_each_ports_own_rules() {
        use crate::runtime::Steering as _;
        use crate::steer::McamBudget;
        use packetframe_common::config::VppSteerDirection;
        use packetframe_common::fib::IpPrefix;
        sys::reset();

        let allow = [IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        }];
        let src = RuleSet::plan(
            &allow,
            &[],
            McamBudget::default(),
            VppSteerDirection::Src,
            &[],
        )
        .expect("src plan");
        let dst = RuleSet::plan(
            &allow,
            &[],
            McamBudget::default(),
            VppSteerDirection::Dst,
            &[],
        )
        .expect("dst plan");
        let mut s = NtupleSteering::new(
            vec![("eth0".into(), 0), ("eth1".into(), 0)],
            vec![
                ("eth0".into(), 0, dst.clone()),
                ("eth1".into(), 0, src.clone()),
            ],
        );
        assert_eq!(s.steer().expect("installs"), SteerOutcome::Steered);
        // Each NIC holds exactly its own plan's rule count — not the
        // union's, which is what a shared plan would have installed.
        for (iface, plan) in [("eth0", &dst), ("eth1", &src)] {
            assert_eq!(
                sys::rule_table(iface).expect("fake answers").occupied.len(),
                plan.rules.len(),
                "{iface} must hold its own direction's rules only"
            );
        }
        let audit = s.missing_from_nic().expect("read the NIC");
        assert_eq!(audit.missing, Vec::new(), "{:?}", audit.missing);
        assert_eq!(audit.stray, Vec::new(), "{:?}", audit.stray);

        s.unsteer().expect("clears both");
        for iface in ["eth0", "eth1"] {
            assert!(
                sys::rule_table(iface).expect("fake").occupied.is_empty(),
                "{iface} must be clean after unsteer"
            );
        }
    }

    /// A rule the NIC will not delete still refuses, even under an
    /// empty target.
    ///
    /// `NothingToSteer` is what releases the VF and retires the want, so
    /// it may only be said when the NIC really holds nothing. This is
    /// the half that must not be traded away to make the empty target
    /// reconcilable.
    #[test]
    fn an_empty_target_still_refuses_while_a_rule_will_not_come_out() {
        use crate::runtime::Steering as _;
        sys::reset();

        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("installs");
        let stuck: Vec<u32> = s.installed().iter().map(|(_, loc)| *loc).collect();
        sys::wedge_delete(&stuck);

        s.retarget(Vec::new());
        let e = s
            .steer()
            .expect_err("a rule that would not come out is still steering");
        assert!(e.contains("could not be removed"), "{e}");
        assert_eq!(
            s.installed().len(),
            stuck.len(),
            "what would not come out stays in the ledger, or the VF is released under it"
        );
    }

    /// A rule removed from the NIC behind our back is reported missing.
    ///
    /// Measured on the shadow 2026-08-11: `ethtool -N eth1 delete 12`
    /// while steered left the NIC holding three of four rules, and two
    /// minutes later `steering healthy` was still the answer — nothing
    /// polls the NIC, and only `VerifyPassed` re-emits `Action::Steer`,
    /// which does not recur in steady state. The traffic was fine (it
    /// falls back to the eBPF tier, which is where it belongs); what was
    /// lost was knowing.
    ///
    /// This is the detection half only. Repair stays manual — a plain
    /// `reconfigure` reinstalls the missing rule, because `steer` is a
    /// reconcile — so nothing here re-asserts anything, and a wrong
    /// answer costs a health line rather than a forwarding decision.
    #[test]
    fn a_rule_deleted_behind_our_back_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        assert!(!installed.is_empty(), "the fixture must install something");
        assert_eq!(
            audit(&s),
            Vec::new(),
            "a NIC that agrees with the ledger reports nothing missing"
        );

        // Exactly what the provisioning push did.
        let (iface, loc) = installed[0].clone();
        sys::remove_behind_back(&iface, loc);

        assert_eq!(
            audit(&s),
            vec![(iface, loc)],
            "a rule the NIC no longer holds must be reported, or the offload \
             goes silently partial with health green"
        );
        assert_eq!(
            s.installed().len(),
            installed.len(),
            "detection must not mutate the ledger — repair is a separate, \
             operator-triggered step"
        );
    }

    /// A location REPLACED by somebody else's rule is drift too.
    ///
    /// Occupancy was the first thing I checked, and it is not enough:
    /// an insert at an occupied location replaces rather than fails, so
    /// the slot stays in `GRXCLSRLALL` while our rule is gone —
    /// steering health would have read Healthy over a NIC matching
    /// traffic nobody asked it to (review finding). The audit compares
    /// the flow spec, which is the same check `insert` makes after
    /// every write.
    #[test]
    fn a_location_taken_over_by_another_rule_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        assert_eq!(
            audit(&s),
            Vec::new(),
            "our own rules must not read as drift"
        );

        let (iface, loc) = installed[0].clone();
        sys::replace_behind_back(&iface, loc);

        assert_eq!(
            audit(&s),
            vec![(iface, loc)],
            "a location still OCCUPIED but holding a different rule is not ours, \
             and occupancy alone cannot tell the difference"
        );
    }

    /// A rule NARROWED behind our back is drift, not a match.
    ///
    /// The subtle half of the same problem: the slot is occupied, the
    /// addresses are ours, the cookie is ours — but an added protocol
    /// mask means part of the traffic we believe is offloaded is not.
    /// Comparing only the address bytes (what `insert`'s tolerance
    /// permits, for good reasons of its own) reports this as fine.
    #[test]
    fn a_rule_narrowed_behind_our_back_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        let (iface, loc) = installed[0].clone();

        sys::narrow_behind_back(&iface, loc);

        assert_eq!(
            audit(&s),
            vec![(iface, loc)],
            "a rule carrying a constraint we never asked for is not ours — some \
             of the traffic we believe is steered no longer is"
        );
    }

    /// An ADOPTED rule is audited, even though its location is absent
    /// from the startup plan.
    ///
    /// This is the production path and it defeated the first version
    /// entirely. `McamBudget::from_table` excludes every occupied slot
    /// when planning, so on an adopted start the plan avoids our own
    /// rules and lands elsewhere; `bring_up` then restores the real
    /// locations from the state file. Keying the audit on "is there a
    /// planned rule AT this location" therefore skipped every inherited
    /// rule — for the whole adopted-resync deferral, which can hold
    /// indefinitely on a box with no completeness authority (review
    /// finding, and exactly the state the shadow sat in on
    /// 2026-08-11).
    #[test]
    fn an_adopted_rule_is_audited_though_the_plan_never_named_its_slot() {
        use crate::runtime::Steering as _;
        sys::reset();

        // The previous daemon: a FULL install — diversions at the top
        // of the table, exemptions at the bottom — because that is what
        // any real predecessor leaves behind, and the audit must
        // account for inherited keeps as readily as inherited diverts.
        let mut before = steering(
            vec![("eth0".into(), 0)],
            plan_with_keeps(&[[198, 18, 0, 0]]),
        );
        before.steer().expect("first run installs");
        let inherited = before.installed();
        assert!(!inherited.is_empty());

        // The new daemon plans against a table those rules occupy, so
        // it necessarily chooses different slots — then adopts.
        let budget = crate::steer::McamBudget::from_table(&rule_table("eth0").expect("table"));
        let allow = vec![IpPrefix::V4 {
            addr: [198, 18, 0, 0],
            prefix_len: 24,
        }];
        let fresh_plan =
            RuleSet::plan(&allow, &[], budget, VppSteerDirection::Both, &[]).expect("fits");
        for r in &fresh_plan.rules {
            assert!(
                !inherited.iter().any(|(_, l)| *l == r.location),
                "the fixture must reproduce the real path: planned slot {} \
                 collides with an inherited one",
                r.location
            );
        }
        let mut after = steering(vec![("eth0".into(), 0)], fresh_plan);
        after.adopt_installed(inherited.clone());

        assert_eq!(
            audit(&after),
            Vec::new(),
            "inherited rules are present and ours; nothing is missing"
        );

        // NARROWED, not deleted — the case an ownership check cannot
        // see. A narrowed rule keeps our ring cookie, so accepting
        // adopted rules on the strength of the cookie reported this as
        // fine; the audit has to compare the spec against what the
        // current target asks for, at the location being checked.
        let (iface, loc) = inherited[0].clone();
        sys::narrow_behind_back(&iface, loc);
        assert_eq!(
            audit(&after),
            vec![(iface.clone(), loc)],
            "an inherited rule narrowed out of band must be reported — some of \
             the traffic we believe is offloaded no longer is"
        );

        // And outright deletion of an inherited rule, which is what the
        // hardware actually did on 2026-08-11.
        sys::remove_behind_back(&iface, loc);
        assert_eq!(
            audit(&after),
            vec![(iface, loc)],
            "an inherited rule deleted out of band must be reported, or the \
             audit is blind for the entire adopted deferral"
        );
    }

    /// Two locations holding the SAME rule is drift, not two matches.
    ///
    /// Each location was checked against "any planned rule"
    /// independently, so replacing our source-prefix rule with a second
    /// copy of the destination-prefix one passed twice — both slots
    /// matched something we plan — while source traffic had silently
    /// lost its offload (review finding). A planned rule can satisfy at
    /// most one location.
    #[test]
    fn one_planned_rule_cannot_account_for_two_locations() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        assert!(
            installed.len() >= 2,
            "the fixture needs at least two rules (src and dst) to duplicate one"
        );
        assert_eq!(audit(&s), Vec::new());

        // Overwrite the first slot with a copy of the second's rule.
        let (iface, victim) = installed[0].clone();
        let (_, survivor) = installed[1].clone();
        sys::duplicate_behind_back(&iface, survivor, victim);

        // Asserted as an INVARIANT, not as an identity. Once both slots
        // hold the same match they are indistinguishable by content, so
        // which of the two greedy matching leaves unaccounted is an
        // artifact of iteration order — pinning it would be asserting
        // the implementation rather than the property.
        let m = audit(&s);
        assert_eq!(
            m.len(),
            1,
            "exactly one slot must be unaccounted for — the prefix the \
             overwritten rule used to match is no longer offloaded: {m:?}"
        );
        assert!(
            m[0].0 == iface && (m[0].1 == victim || m[0].1 == survivor),
            "and it must be one of the two duplicated slots: {m:?}"
        );
    }

    /// A read that fails must not erase what the other reads proved.
    ///
    /// The audit used to `return Err` on the first unreadable location,
    /// discarding every confirmed entry — and the caller keeps its
    /// previous count on `Err`, so an EIO on one rule hid drift already
    /// established on another, for another 30 s (review finding).
    #[test]
    fn audit_keeps_confirmed_drift_when_a_later_read_fails() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        assert!(installed.len() >= 2);
        let (iface, gone) = installed[0].clone();
        let (_, unreadable) = installed[1].clone();

        sys::remove_behind_back(&iface, gone);
        sys::wedge_read(&[unreadable]);

        let a = s
            .missing_from_nic()
            .expect("proven drift survives an unreadable peer");
        assert_eq!(
            a.missing,
            vec![(iface.clone(), gone)],
            "the confirmed missing rule must be reported even though another \
             location could not be read"
        );
        // And the pass must say it was INCOMPLETE. Reporting the drift
        // alone made the caller clear its "cannot verify" state, so
        // health published a floor as a current count while whatever
        // sat behind the wedged location stayed invisible — the same
        // stale-answer-as-fresh mistake one level down (review finding).
        let why = a
            .unreadable
            .expect("a pass that could not read a location is not a complete one");
        assert!(
            why.contains(&unreadable.to_string()),
            "and it must name what it could not read: {why}"
        );

        // But an audit that proved NOTHING and could not read must fail
        // rather than report a clean NIC it never established.
        sys::reset();
        let mut s2 = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s2.steer().expect("installs");
        let all: Vec<u32> = s2.installed().iter().map(|(_, l)| *l).collect();
        sys::wedge_read(&all);
        assert!(
            s2.missing_from_nic().is_err(),
            "a wholly unreadable NIC must not read as clean — the caller keeps \
             its previous verdict on Err"
        );
    }

    /// A port dropped from the target is still audited, not ignored.
    ///
    /// `retarget` removes a port the config just set `steer off`, and
    /// the reconcile that would clear its rules can refuse at the
    /// completeness gate and never run. The audit skipped every ledger
    /// entry whose interface was no longer a member, so rules kept
    /// diverting traffic on a port an operator had asked to go quiet
    /// while steering read Healthy — on the rollback path, where getting
    /// traffic OFF a port is the entire point (review finding).
    #[test]
    fn a_port_the_target_no_longer_steers_is_still_audited() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_for(&[[198, 18, 0, 0]]);
        let mut s = steering(vec![("eth0".into(), 0), ("eth1".into(), 1)], plan.clone());
        s.steer().expect("steer installs on both ports");
        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(a.missing, Vec::new());
        assert_eq!(a.stray, Vec::new(), "both ports are in the target");

        // `steer off` on eth1, and the reconciling steer never runs.
        s.retarget(uniform(vec![("eth0".into(), 0)], plan));

        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.missing,
            Vec::new(),
            "eth0 still holds everything the target asks for"
        );
        let stray_ifaces: Vec<&str> = a.stray.iter().map(|(i, _)| i.as_str()).collect();
        assert!(
            !a.stray.is_empty() && stray_ifaces.iter().all(|i| *i == "eth1"),
            "the rules still steering the port that was turned off must be \
             reported — that is the rollback failing: {:?}",
            a.stray
        );

        // But a rule that is already GONE from a dropped port is the
        // desired outcome, not something to alarm about.
        for (iface, loc) in s.installed() {
            if iface == "eth1" {
                sys::remove_behind_back(&iface, loc);
            }
        }
        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.stray,
            Vec::new(),
            "rules the NIC no longer holds are not still steering anything; \
             alarming on them would cry wolf on every successful unsteer"
        );
        assert_eq!(a.missing, Vec::new(), "and eth0 is still untouched");
    }

    /// `gone` names only ledger locations whose rule the readback found
    /// emptied or damaged — never the planned slot of a rule that was
    /// never installed. A re-plan reclaims our own slots, so the new
    /// prefix's planned slot here is one the old prefix's rule still
    /// occupies; named "gone", it made the first-steer hold read that
    /// installed rule as absent and hold a reconcile that only removes
    /// (review finding, PR #333).
    #[test]
    fn only_rules_the_nic_lost_are_gone_never_a_planned_slot() {
        use crate::runtime::Steering as _;
        sys::reset();
        let (old, new) = ([198, 51, 100, 0], [192, 0, 2, 0]);
        let one = plan_for(&[old]);
        let mut s = steering(vec![("eth0".into(), 0)], one.clone());
        s.steer().expect("installs the old prefix");
        let installed = s.installed();

        let grown = plan_for(&[new, old]);
        let added: Vec<u32> = grown
            .rules
            .iter()
            .filter(|r| !one.rules.iter().any(|o| o.shape == r.shape))
            .map(|r| r.location)
            .collect();
        assert!(
            added.iter().any(|l| installed.iter().any(|(_, i)| i == l)),
            "the premise: the new prefix is planned onto a slot the old rule holds \
             ({added:?} against {installed:?})"
        );
        s.retarget(uniform(vec![("eth0".into(), 0)], grown));
        let a = s.missing_from_nic().expect("read the NIC");
        assert!(!a.missing.is_empty(), "the new prefix is not installed");
        assert_eq!(a.gone, Vec::new(), "and nothing installed has gone");

        // Back to the old target, then lose one rule and damage another
        // behind the module's back: those two ARE gone — the damaged one
        // disowned against the plan this process installed.
        s.retarget(uniform(vec![("eth0".into(), 0)], one.clone()));
        let (emptied, damaged) = (installed[0].1, installed[1].1);
        sys::remove_behind_back("eth0", emptied);
        sys::narrow_behind_back("eth0", damaged);
        let mut want = vec![emptied, damaged];
        want.sort_unstable();
        let gone_of = |a: &crate::runtime::SteeringAudit| {
            let mut gone: Vec<u32> = a.gone.iter().map(|(_, l)| *l).collect();
            gone.sort_unstable();
            gone
        };
        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(gone_of(&a), want, "{a:?}");
        assert_eq!(a.missing.len(), 2, "{a:?}");

        // And adopted, with no installed plan to disown against: the
        // narrowed rule pairs as a damaged copy, gone all the same.
        let mut adopted = steering(vec![("eth0".into(), 0)], one);
        adopted.adopt_installed(installed);
        let a = adopted.missing_from_nic().expect("read the NIC");
        assert_eq!(gone_of(&a), want, "{a:?}");
    }

    /// A prefix dropped from the allowlist leaves SURPLUS, not absence.
    ///
    /// The two complaints point opposite ways and the audit collapsed
    /// them into one: after a shrink, every rule the target asks for is
    /// on the NIC and the leftovers are rules for prefixes nobody asked
    /// to steer any more. Calling those "missing" told an operator that
    /// target traffic had fallen back to the eBPF tier — the opposite of
    /// what happened, since the real problem is that removed-prefix
    /// traffic is *still* being diverted into VPP (review finding).
    ///
    /// Both routes into the shrink are covered: a restart that adopts a
    /// larger ledger than its plan (no outgoing target to compare
    /// against), and a live reconfigure whose reconcile has not run.
    #[test]
    fn prefixes_dropped_from_the_allowlist_are_surplus_not_absence() {
        use crate::runtime::Steering as _;
        sys::reset();
        let both = plan_for(&[[198, 18, 0, 0], [203, 0, 113, 0]]);
        let mut before = steering(vec![("eth0".into(), 0)], both);
        before.steer().expect("installs both prefixes");
        let inherited = before.installed();

        // THE RESTART: the config now allows one prefix, and the ledger
        // comes off disk with rules for two. Nothing to compare the
        // leftovers against but the plan itself.
        let one = plan_for(&[[198, 18, 0, 0]]);
        let owed = inherited.len() - one.rules.len();
        assert!(owed > 0, "the fixture must shrink the target");
        let mut after = steering(vec![("eth0".into(), 0)], one.clone());
        after.adopt_installed(inherited.clone());

        let a = after.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.missing,
            Vec::new(),
            "every rule this target asks for IS on the NIC — reporting absence \
             sends an operator to reinstall what was never gone: {:?}",
            a.missing
        );
        assert_eq!(
            a.stray.len(),
            owed,
            "and the rules for the dropped prefix are still steering traffic \
             into VPP, which is the complaint that needs making: {:?}",
            a.stray
        );

        // THE LIVE RECONFIGURE: same shrink, reached by retarget, so the
        // outgoing target is still known. Same verdict.
        let mut live = steering(
            vec![("eth0".into(), 0)],
            plan_for(&[[198, 18, 0, 0], [203, 0, 113, 0]]),
        );
        live.adopt_installed(inherited);
        live.retarget(uniform(vec![("eth0".into(), 0)], one));
        let a = live.missing_from_nic().expect("read the NIC");
        assert_eq!(a.missing, Vec::new(), "{:?}", a.missing);
        assert_eq!(a.stray.len(), owed, "{:?}", a.stray);
    }

    /// Swapping one prefix for another is TWO facts, not one.
    ///
    /// The pairing that stops a single damaged rule being counted twice
    /// was positional — any occupant could stand in as the explanation
    /// for any homeless rule — so a target moving from `{A,B}` to
    /// `{B,C}` reported C missing and silently consumed the independent
    /// fact that A's rules still divert traffic the allowlist no longer
    /// covers. One reconfigure fixes both, but an operator reading only
    /// half of it does not know the rollback side happened at all
    /// (review finding).
    ///
    /// Pairing now requires IDENTITY: an occupant explains a homeless
    /// rule only when it is a damaged copy of that same rule — same
    /// addresses, same direction, same slot.
    #[test]
    fn a_prefix_swapped_for_another_reports_both_sides() {
        use crate::runtime::Steering as _;
        sys::reset();
        const A: [u8; 4] = [198, 18, 0, 0];
        const B: [u8; 4] = [203, 0, 113, 0];
        const C: [u8; 4] = [192, 0, 2, 0];

        let mut before = steering(vec![("eth0".into(), 0)], plan_for(&[A, B]));
        before.steer().expect("installs A and B");
        let inherited = before.installed();
        let per_prefix = inherited.len() / 2;
        assert!(per_prefix > 0);

        // THE RESTART: config now says {B, C}; the NIC holds {A, B}.
        let mut after = steering(vec![("eth0".into(), 0)], plan_for(&[B, C]));
        after.adopt_installed(inherited.clone());

        let a = after.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.missing.len(),
            per_prefix,
            "C is not installed — that traffic is on the eBPF tier: {:?}",
            a.missing
        );
        assert_eq!(
            a.stray.len(),
            per_prefix,
            "AND A is still installed — that traffic is still going into VPP \
             though the allowlist no longer covers it. Reporting only the first \
             hides the rollback side entirely: {:?}",
            a.stray
        );
        // The two must not name the same slots: they are different
        // rules, in different places, needing opposite remedies.
        assert!(
            a.missing.iter().all(|m| !a.stray.contains(m)),
            "missing {:?} and stray {:?} describe distinct locations",
            a.missing,
            a.stray
        );

        // THE LIVE RECONFIGURE: same swap through retarget, so the
        // outgoing target is known. Same two facts.
        let mut live = steering(vec![("eth0".into(), 0)], plan_for(&[A, B]));
        live.adopt_installed(inherited);
        live.retarget(uniform(vec![("eth0".into(), 0)], plan_for(&[B, C])));
        let a = live.missing_from_nic().expect("read the NIC");
        assert_eq!(a.missing.len(), per_prefix, "{:?}", a.missing);
        assert_eq!(a.stray.len(), per_prefix, "{:?}", a.stray);
    }

    /// A SECOND refused reconfigure must not disown what is really there.
    ///
    /// The reference for "is this rule ours" was the outgoing target,
    /// recorded on every `retarget` — the last thing *intended*, not the
    /// last thing installed. `apply_steering` accepts another request
    /// from `Ready` after the completeness gate refuses one, so two
    /// reconfigures in a row left that reference describing a target
    /// which had never reached the NIC. The rules actually installed
    /// then matched nothing, were disowned as foreign, and left the
    /// audit altogether: not missing, not surplus, not mentioned
    /// (review finding).
    #[test]
    fn rules_survive_two_reconfigures_whose_reconcile_never_ran() {
        use crate::runtime::Steering as _;
        sys::reset();
        const A: [u8; 4] = [198, 18, 0, 0];
        const B: [u8; 4] = [203, 0, 113, 0];
        const C: [u8; 4] = [192, 0, 2, 0];

        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[A]));
        s.steer()
            .expect("A is installed, and confirmed by readback");
        let installed = s.installed().len();
        assert!(installed > 0);

        // Two reconfigures, neither reconciled — the supervisor refused
        // both at the completeness gate, so `steer` never ran again and
        // the NIC still holds A.
        let c_plan = plan_for(&[C]);
        let c_rules = c_plan.rules.len();
        s.retarget(uniform(vec![("eth0".into(), 0)], plan_for(&[B])));
        s.retarget(uniform(vec![("eth0".into(), 0)], c_plan));

        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.stray.len(),
            installed,
            "A's rules are still on the NIC and the allowlist no longer covers \
             them — disowning them as foreign because an intermediate target \
             never matched loses the fact entirely: {:?}",
            a.stray
        );
        assert_eq!(
            a.missing.len(),
            c_rules,
            "and C, which was never installed, is still absent: {:?}",
            a.missing
        );
    }

    /// An UNRELATED rule at a dropped port's slot is not our steering.
    ///
    /// Occupancy is not ownership — the mistake the member path was
    /// burned by twice, reintroduced on the non-member path the moment
    /// it was added: an insert at an occupied location replaces rather
    /// than fails, so a slot the ledger names can hold somebody else's
    /// rule while ours is already gone. Reporting that raises a rollback
    /// alarm that is not happening, and sends an operator to
    /// `reconfigure`, which would delete the occupant (review finding).
    ///
    /// Checkable here because the outgoing target is still known: the
    /// readback gets the same field-by-field comparison as everything
    /// else.
    #[test]
    fn an_unrelated_rule_on_a_dropped_port_is_not_our_steering() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_for(&[[198, 18, 0, 0]]);
        let mut s = steering(vec![("eth0".into(), 0), ("eth1".into(), 1)], plan.clone());
        s.steer().expect("steer installs on both ports");
        let eth1: Vec<(String, u32)> = s
            .installed()
            .into_iter()
            .filter(|(i, _)| i == "eth1")
            .collect();
        assert!(eth1.len() >= 2, "the fixture needs two rules on eth1");

        // `steer off` on eth1, reconcile refused — the round-13 state.
        s.retarget(uniform(vec![("eth0".into(), 0)], plan));
        assert_eq!(
            s.missing_from_nic().expect("read").stray.len(),
            eth1.len(),
            "our own rules on the dropped port are still ours, and still there"
        );

        // Now somebody else takes one of those slots. Our rule at it is
        // gone, which is what `steer off` asked for.
        let (iface, taken) = eth1[0].clone();
        sys::replace_behind_back(&iface, taken);

        let a = s.missing_from_nic().expect("read");
        assert!(
            !a.stray.contains(&(iface.clone(), taken)),
            "a slot holding a rule that is not ours is not our steering — \
             reporting it would raise a rollback alarm for traffic nobody is \
             diverting, and point `reconfigure` at somebody else's rule: {:?}",
            a.stray
        );
        assert_eq!(
            a.stray.len(),
            eth1.len() - 1,
            "and the rules that ARE still ours must still be reported: {:?}",
            a.stray
        );
    }

    /// A ledger naming one rule twice does not make a correct NIC drift.
    ///
    /// The state file is JSON on disk, so what comes back is not
    /// necessarily what this code wrote — an older build appended to the
    /// ledger unconditionally (fixed in #128, see `steer`), and a file
    /// can be edited. The audit gives one planned rule to one location,
    /// so a second copy of an entry found nothing left to match and
    /// reported drift against a NIC holding exactly what was asked for.
    /// Degraded forever, too: `reconfigure` cannot clear it, because a
    /// duplicate is not stale — it is in the desired set — and the
    /// insert loop's set-check only declines to add a third copy.
    #[test]
    fn a_ledger_naming_one_rule_twice_is_read_as_naming_it_once() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut before = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        before.steer().expect("first run installs");
        let inherited = before.installed();
        assert!(inherited.len() >= 2);

        // What an older build's ledger looks like: the supervisor
        // re-asserts steering on a VPP it believes steered, and every
        // re-assert appended the same slots again.
        let mut doubled = inherited.clone();
        doubled.extend(inherited.iter().cloned());

        let mut after = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        after.adopt_installed(doubled);
        assert_eq!(
            after.installed(),
            inherited,
            "a location exists once on the NIC, so the ledger holds it once — and \
             this is also what gets persisted back"
        );
        assert_eq!(
            audit(&after),
            Vec::new(),
            "a NIC holding exactly what was asked for must not read as drift; a \
             false alarm with no remedy is what teaches an operator to ignore the line"
        );

        // The dedup must not cost the audit its teeth: real drift behind
        // a duplicated ledger is still drift.
        let (iface, loc) = inherited[0].clone();
        sys::remove_behind_back(&iface, loc);
        assert_eq!(
            audit(&after),
            vec![(iface, loc)],
            "and a rule that really is gone must still be reported"
        );
    }

    /// A rule the target ASKS FOR that the NIC never got is missing too.
    ///
    /// The audit walked the ledger and asked the NIC about each entry,
    /// which cannot see the other direction: restart a steered daemon
    /// after the allowlist gained a prefix and the state file names only
    /// the old rules. Every one of them reads back clean, so the audit
    /// reported nothing while the new prefix had no NIC rule anywhere —
    /// steering Healthy over an offload the config says is bigger than
    /// it is, for as long as the adopted resync stays deferred (review
    /// finding).
    #[test]
    fn a_rule_the_target_asks_for_that_was_never_installed_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();

        // The previous daemon steered one prefix.
        let mut before = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        before.steer().expect("first run installs");
        let inherited = before.installed();
        assert!(!inherited.is_empty());

        // This one starts with a grown allowlist and adopts what the
        // state file names — the old rules only.
        let grown = plan_for(&[[198, 18, 0, 0], [203, 0, 113, 0]]);
        let owed = grown.rules.len() - inherited.len();
        assert!(
            owed > 0,
            "the fixture must ask for more rules than were inherited"
        );
        let mut after = steering(vec![("eth0".into(), 0)], grown);
        after.adopt_installed(inherited.clone());

        let m = audit(&after);
        assert_eq!(
            m.len(),
            owed,
            "every planned rule with no rule on the NIC must be reported, or the \
             newly allowlisted prefix is unsteered with health green: {m:?}"
        );
        assert!(
            m.iter().all(|e| !inherited.contains(e)),
            "the inherited rules ARE on the NIC — reporting them would be \
             counting the same absence twice: {m:?}"
        );

        // And a deleted inherited rule is one more absence, not a
        // replacement for one already counted.
        let (iface, loc) = inherited[0].clone();
        sys::remove_behind_back(&iface, loc);
        let m = audit(&after);
        assert_eq!(
            m.len(),
            owed + 1,
            "drift and an uninstalled rule are separate absences: {m:?}"
        );
        assert!(
            m.contains(&(iface, loc)),
            "including the slot the NIC no longer holds: {m:?}"
        );
    }

    /// A read that FAILS must not be turned into an uninstalled rule.
    ///
    /// The second direction counts planned rules that no readback
    /// accounted for — and a location the NIC would not answer for
    /// accounts for nothing. Subtracting them is what keeps a wedged
    /// read from manufacturing drift the audit never established, which
    /// is the same "unverifiable treated as unconstrained" mistake this
    /// audit has now made twice.
    #[test]
    fn a_wedged_read_is_not_reported_as_an_uninstalled_rule() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("steer installs");
        let installed = s.installed();
        assert!(installed.len() >= 2);
        let (_, wedged) = installed[1].clone();

        sys::wedge_read(&[wedged]);

        let e = s
            .missing_from_nic()
            .expect_err("nothing was proven and a location could not be read");
        assert!(
            e.contains(&wedged.to_string()),
            "the answer must be 'cannot verify', naming the location, rather than \
             a fabricated missing rule: {e}"
        );
    }

    /// A rule that would not delete STAYS recorded.
    ///
    /// This is the invariant `steer`'s rollback used to break while
    /// `unsteer`, thirty lines away, got it right: the rollback took the
    /// list, recorded delete failures in a message, and left `installed`
    /// empty. A later `unsteer` then found nothing, returned `Ok` — and
    /// `Ok` from unsteer is precisely what releases the VF — handing back
    /// a VF with a live rule still steering traffic into it.
    ///
    /// Both paths now share `remove_all`, so they cannot disagree.
    ///
    /// The rules are installed for real rather than adopted onto an
    /// empty NIC: removal reads each location back first, and a slot
    /// holding nothing never reaches the delete at all.
    #[test]
    fn a_rule_that_will_not_delete_stays_recorded() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[10, 0, 0, 0]]));
        s.steer().expect("installs");
        let locs: Vec<u32> = s.installed().iter().map(|(_, l)| *l).collect();
        assert_eq!(locs.len(), 2, "the fixture needs two rules");
        sys::wedge_delete(&locs);

        let victims = std::mem::take(&mut s.installed);
        let failed = s.remove_all(victims);
        assert_eq!(failed.len(), 2, "both deletions failed on this host");
        assert_eq!(
            s.installed().len(),
            2,
            "a rule that would not come out must stay recorded, or the next \
             unsteer reports success over live steering"
        );

        // And that is what makes the refusal reachable: unsteer must not
        // report Ok while anything is still installed.
        let e = s.unsteer().expect_err("must refuse while rules remain");
        assert!(e.contains("must not be released"), "{e}");
        assert_eq!(s.installed().len(), 2, "still recorded after the refusal");
    }

    /// A stranger's rule at a claimed slot is NOT deleted by `unsteer`.
    ///
    /// The removal path addressed a location and asked the NIC nothing,
    /// while the audit thirty lines away was careful about exactly this:
    /// an insert at an occupied slot replaces rather than fails, so a
    /// location the ledger names can hold somebody else's classifier
    /// rule. Teardown then removed it and broke its traffic — and unlike
    /// a wrong health line, that is not recoverable by reading (review
    /// finding).
    ///
    /// `unsteer` still returns `Ok`, and that is the point rather than a
    /// concession: `Ok` releases the VF, and what makes the release safe
    /// is that nothing at that location steers into the VF. The
    /// stranger's rule does not.
    #[test]
    fn a_stranger_at_a_claimed_slot_survives_unsteer() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("installs");
        let installed = s.installed();
        assert!(installed.len() >= 2, "the fixture needs two rules");

        let (iface, taken) = installed[0].clone();
        sys::replace_behind_back(&iface, taken);

        s.unsteer()
            .expect("nothing of ours is left steering into the VF");
        assert_eq!(
            sys::rules(),
            vec![(iface.clone(), taken)],
            "the rule that is not ours must still be in the NIC — deleting it \
             breaks traffic this module never claimed"
        );
        assert!(
            s.installed().is_empty(),
            "and the ledger must stop claiming a slot that is not ours, or a \
             later `detach --all` reads the record and deletes it after all"
        );
    }

    /// The same protection on `steer`'s stale removal — the reconfigure
    /// path, which is what the runbook sends an operator to first.
    #[test]
    fn a_stranger_at_a_stale_slot_survives_a_reconfigure() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0], [10, 1, 0, 0]]),
        );
        s.steer().expect("installs four");
        assert_eq!(sys::rules().len(), 4);

        // Down to one prefix: 13 and 12 are stale. Somebody else takes 13
        // while the daemon is not looking.
        s.retarget(uniform(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0]]),
        ));
        sys::replace_behind_back("eth0", 13);
        s.steer().expect("reconciles");

        assert!(
            sys::rules().contains(&("eth0".to_string(), 13)),
            "the stale slot held a rule that was not ours, and a reconfigure \
             must not remove it: {:?}",
            sys::rules()
        );
        assert!(
            !sys::rules().contains(&("eth0".to_string(), 12)),
            "while the stale rule that really was ours still comes out: {:?}",
            sys::rules()
        );
        let mut ledger = s.installed();
        ledger.sort();
        assert_eq!(
            ledger,
            vec![("eth0".to_string(), 14), ("eth0".to_string(), 15)],
            "and the ledger names the new target only"
        );
    }

    /// A rule we do NOT recognise that steers into our VF still comes out.
    ///
    /// This is why removal keys on the ring cookie rather than on
    /// `audit_matches`: the audit would disown this rule, and disowning
    /// it here would hand back a VF with MCAM still pointing into it —
    /// the blackhole `remove_all`'s contract exists to prevent, reached
    /// through the ownership check meant to make removal safer.
    #[test]
    fn a_rule_into_our_vf_comes_out_even_when_it_is_not_recognisable() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("installs");
        let (iface, taken) = s.installed()[0].clone();

        // Our slot, our VF, a match nothing here would have asked for.
        sys::replace_behind_back_targeting(&iface, taken, ring_cookie(0));

        s.unsteer().expect("removes");
        assert!(
            sys::rules().is_empty(),
            "a rule steering into the VF must not survive the VF's release, \
             whether or not we can prove we installed it: {:?}",
            sys::rules()
        );
        assert!(s.installed().is_empty());
    }

    /// A restart keeps the protection: the reference removal needs is the
    /// VF, and that comes from the config rather than from the state file.
    ///
    /// The state file records locations and nothing about what they hold,
    /// so `installed_as` is `None` here and no content comparison is
    /// available — which is precisely the case where the ledger's claim
    /// is least trustworthy, because it has survived a window in which
    /// this module was not running.
    #[test]
    fn an_adopted_ledger_still_leaves_a_stranger_alone() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut before = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        before.steer().expect("the previous process installs");
        let inherited = before.installed();
        assert!(!inherited.is_empty());

        let mut after = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        after.adopt_installed(inherited.clone());
        assert!(
            after.installed_as.is_none(),
            "the fixture must reproduce the restart: nothing to compare a \
             readback against"
        );

        let (iface, taken) = inherited[0].clone();
        sys::replace_behind_back(&iface, taken);

        after
            .unsteer()
            .expect("ours are gone; the VF is safe to release");
        assert_eq!(
            sys::rules(),
            vec![(iface, taken)],
            "the stranger's rule survives an adopted teardown too: {:?}",
            sys::rules()
        );
    }

    /// A location the NIC will not describe is not deleted on a guess.
    ///
    /// Both halves of the removal contract point the same way here — do
    /// not delete a rule that may not be ours, and do not report a VF
    /// safe to release — so this fails loudly and the entry stays
    /// recorded. The cost is a teardown that needs an operator; the
    /// alternative is the blind delete the readback exists to end.
    #[test]
    fn a_location_that_cannot_be_read_is_not_deleted_blind() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("installs");
        let installed = s.installed();
        assert!(installed.len() >= 2);
        let (iface, wedged) = installed[0].clone();

        sys::wedge_read(&[wedged]);

        let e = s
            .unsteer()
            .expect_err("an unreadable location is not a removed one");
        assert!(
            e.contains(&wedged.to_string()),
            "the refusal must name the location an operator has to settle: {e}"
        );
        assert_eq!(
            sys::rules(),
            vec![(iface.clone(), wedged)],
            "the unreadable rule is untouched, and every readable one came out"
        );
        assert_eq!(
            s.installed(),
            vec![(iface, wedged)],
            "and it stays on the record, or nothing can ever remove it"
        );
    }

    /// A rule aimed at another QUEUE of our VF still comes out.
    ///
    /// The cookie is two fields — VF in bits 32..40, queue index in bits
    /// 0..32 — and everything this module installs leaves the queue at
    /// zero, so comparing the whole `u64` agrees with the VF field for
    /// our own rules and looks correct. It is not: `vf 0 queue 3` reads
    /// as somebody else's target, so the rule was left in place and
    /// `unsteer` reported the VF safe to release with MCAM still
    /// pointing into it — the blackhole the readback was added to
    /// prevent, arriving through the ownership check that prevents it
    /// (review finding on this PR).
    #[test]
    fn a_rule_on_another_queue_of_our_vf_still_comes_out() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        s.steer().expect("installs");
        let (iface, taken) = s.installed()[0].clone();

        // Our VF, queue 3 — a cookie nothing here would ever write.
        let other_queue = ring_cookie(0) | 3;
        assert_ne!(
            other_queue,
            ring_cookie(0),
            "the fixture must differ from ours"
        );
        assert_eq!(
            ring_cookie_vf(other_queue),
            ring_cookie_vf(ring_cookie(0)),
            "and must still name our VF, or it tests nothing"
        );
        sys::replace_behind_back_targeting(&iface, taken, other_queue);

        s.unsteer().expect("removes");
        assert!(
            sys::rules().is_empty(),
            "anything steering into the VF must be gone before the VF is \
             released, whichever of its queues it names: {:?}",
            sys::rules()
        );
    }

    /// The VF field is what identifies the target, and `0` is the PF.
    #[test]
    fn the_cookie_splits_into_a_vf_and_a_queue() {
        assert_eq!(ring_cookie_vf(ring_cookie(0)), 1, "VF 0 is field 1");
        assert_eq!(ring_cookie_vf(ring_cookie(1)), 2);
        // A queue index in the low half does not change the VF.
        assert_eq!(ring_cookie_vf(ring_cookie(0) | 0xFFFF_FFFF), 1);
        // The PF's own queues carry VF field 0, which is no VF of ours.
        assert_eq!(ring_cookie_vf(0), 0);
        assert_eq!(ring_cookie_vf(7), 0);
    }

    /// A port turned `steer off` ACROSS A RESTART still knows its VF.
    ///
    /// The hardest case for ownership and the one the rollback path
    /// depends on: `bring_up` builds the steering target from the
    /// `steer on` ports only, and `installed_as` is set solely by a
    /// successful steer in this process — so after a restart that turned
    /// a port off, neither can say which VF the port's inherited rules
    /// would have to name. Removal fell through to deleting by location,
    /// which is the blind delete this all exists to end, surviving in
    /// the case where the ledger's claim has been unattended longest
    /// (review finding on this PR).
    ///
    /// `members` answers it, because it is an acquisition fact rather
    /// than a steering one.
    #[test]
    fn a_steer_off_port_after_a_restart_can_still_attribute_its_slots() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_for(&[[198, 18, 0, 0]]);
        let mut before = steering(vec![("eth0".into(), 0), ("eth1".into(), 0)], plan.clone());
        before
            .steer()
            .expect("the previous process steers both ports");
        let inherited = before.installed();
        let eth1: Vec<(String, u32)> = inherited
            .iter()
            .filter(|(i, _)| i == "eth1")
            .cloned()
            .collect();
        assert!(eth1.len() >= 2, "the fixture needs two rules on eth1");

        // The restart: eth1 is now `steer off`, so it is a member but
        // not a steering target, and nothing was installed this process.
        let mut after = NtupleSteering::new(
            vec![("eth0".into(), 0), ("eth1".into(), 0)],
            uniform(vec![("eth0".into(), 0)], plan),
        );
        after.adopt_installed(inherited);
        assert!(
            after.installed_as.is_none(),
            "the fixture must be a restart"
        );

        // Somebody took one of eth1's slots while the daemon was down.
        let (iface, taken) = eth1[0].clone();
        sys::replace_behind_back(&iface, taken);
        let (_, ours) = eth1[1].clone();

        after.unsteer().expect("ours come out");
        assert!(
            sys::rules().contains(&(iface.clone(), taken)),
            "the rule that is not ours must survive a rollback teardown on a \
             port we no longer steer: {:?}",
            sys::rules()
        );
        assert!(
            !sys::rules().contains(&(iface, ours)),
            "while the inherited rule that IS ours still comes out: {:?}",
            sys::rules()
        );
    }

    /// A re-plan over a steered port lands on the slots it already holds.
    ///
    /// The Codex finding on #249, at the default table: a plan filling
    /// more than half of it could not be re-planned while installed,
    /// because planning saw only what our own rules left free.
    #[test]
    fn a_replan_over_our_own_rules_reuses_their_slots() {
        use crate::runtime::Steering as _;
        sys::reset();
        // Enough exemptions that the plan fills 13 of 16 slots.
        let allow = vec![
            IpPrefix::V4 {
                addr: [198, 51, 100, 0],
                prefix_len: 24,
            },
            IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            },
        ];
        let exempts: Vec<Ipv4Prefix> = (1..=7u8)
            .map(|h| Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, h),
                prefix_len: 32,
            })
            .collect();
        let budget = McamBudget::from_table(&rule_table("eth0").expect("table"));
        let plan = RuleSet::plan(&allow, &exempts, budget, VppSteerDirection::Both, &[])
            .expect("13 rules fit an empty 16-slot table");
        assert_eq!(plan.rules.len(), 13);
        let mut before = steering(vec![("eth0".into(), 0)], plan.clone());
        before.steer().expect("installs");
        let recorded: Vec<u32> = before.installed().into_iter().map(|(_, l)| l).collect();

        // Planning against the raw table is the bug: 3 free.
        let raw = McamBudget::from_table(&rule_table("eth0").expect("table"));
        RuleSet::plan(&allow, &exempts, raw, VppSteerDirection::Both, &[])
            .expect_err("our own rules crowd out the re-plan");

        // Reclaiming ours, the re-plan is the plan we already installed.
        let table = rule_table_reclaiming("eth0", 0, &recorded, Some(&plan)).expect("table");
        assert!(table.occupied.is_empty(), "{:?}", table.occupied);
        let again = RuleSet::plan(
            &allow,
            &exempts,
            McamBudget::from_table(&table),
            VppSteerDirection::Both,
            &[],
        )
        .expect("fits");
        assert_eq!(
            again, plan,
            "same rules at the same locations: nothing to move"
        );
    }

    /// A recorded slot somebody else took while we were down is not
    /// reclaimed — the ledger nominates, the NIC decides.
    #[test]
    fn a_recorded_slot_holding_a_strangers_rule_stays_occupied() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        let mut before = steering(vec![("eth0".into(), 0)], plan.clone());
        before.steer().expect("installs");
        let recorded: Vec<u32> = before.installed().into_iter().map(|(_, l)| l).collect();
        let taken = recorded[0];
        sys::replace_behind_back("eth0", taken);

        let table = rule_table_reclaiming("eth0", 0, &recorded, Some(&plan)).expect("table");
        assert_eq!(table.occupied, vec![taken]);

        // A rule into ANOTHER QUEUE of our VF is still ours.
        sys::replace_behind_back_targeting("eth0", taken, ring_cookie(0) | 3);
        let table = rule_table_reclaiming("eth0", 0, &recorded, Some(&plan)).expect("table");
        assert!(table.occupied.is_empty(), "{:?}", table.occupied);
        sys::replace_behind_back("eth0", taken);

        // Without the recorded plan, a cookie-zero exemption cannot be
        // told from a stranger's, so it stays occupied too; diversions
        // are still recognised by their cookie.
        let bare = rule_table_reclaiming("eth0", 0, &recorded, None).expect("table");
        let keeps = plan
            .rules
            .iter()
            .filter(|r| r.action == crate::steer::RuleAction::Keep)
            .count();
        assert_eq!(bare.occupied.len(), keeps + 1, "{:?}", bare.occupied);
    }

    /// With no VF known for the interface, removal is by location, as it
    /// always was.
    ///
    /// Nothing can attribute the occupant — there is no cookie to compare
    /// against — and the entry is in the ledger because this module put
    /// it there. `packetframe detach --all` used to arrive here; it now
    /// passes the state file's ports, so this is the residual case and
    /// the tradeoff is documented rather than silent.
    #[test]
    fn a_ledger_entry_with_no_known_vf_is_removed_by_location() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut before = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 18, 0, 0]]));
        before.steer().expect("installs");
        let inherited = before.installed();

        // No ports at all: the shape a caller with only a location list has.
        let mut blind = NtupleSteering::new(Vec::new(), Vec::new());
        blind.adopt_installed(inherited);
        blind.unsteer().expect("removes what the ledger names");
        assert!(sys::rules().is_empty());
        assert!(blind.installed().is_empty());
    }

    /// Rules the controller wiped behind the ledger's back are already
    /// unsteered — `unsteer` must say so, not fail. The failing version
    /// wedged the whole adopted pipeline: the ledger stayed populated,
    /// every re-requested unsteer failed on the same ENOENT, and the
    /// deferred reconciliation waited forever on an acknowledgement
    /// that could never come (review finding on the pre-dump gate).
    #[test]
    fn vanished_rules_count_as_removed_not_as_failures() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], RuleSet::default());
        // The state file remembers two rules; the NIC holds neither.
        s.adopt_installed(vec![("eth0".into(), 1024), ("eth0".into(), 1025)]);

        s.unsteer()
            .expect("absent rules satisfy the removal's postcondition");
        assert!(
            s.installed().is_empty(),
            "nothing may stay recorded when nothing is steering"
        );
    }

    /// Adopted locations survive into `unsteer`.
    ///
    /// Without adoption a restarted process rebuilds the same plan but
    /// has installed nothing, so `unsteer` would remove nothing and
    /// report success — leaving rules that outlive every process that
    /// knew about them, still steering into a VF nobody owns.
    #[test]
    fn adopted_locations_are_what_unsteer_removes() {
        use crate::runtime::Steering as _;
        let allow = vec![IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        }];
        let plan = RuleSet::plan(
            &allow,
            &[],
            McamBudget::default(),
            VppSteerDirection::Both,
            &[],
        )
        .expect("fits");
        let mut s = steering(vec![("eth0".into(), 0)], plan);
        assert!(
            s.installed().is_empty(),
            "a fresh object has installed nothing"
        );

        s.adopt_installed(vec![("eth0".into(), 1024), ("eth0".into(), 1025)]);
        assert_eq!(
            s.installed(),
            vec![("eth0".to_string(), 1024), ("eth0".to_string(), 1025)],
            "the previous process's rules are now this one's to remove"
        );
    }

    /// The audit's findings, asserting the pass read everything it was
    /// asked about.
    ///
    /// Every fixture below drives a NIC that answers, so an incomplete
    /// pass means the fixture broke — and `missing` alone cannot say so,
    /// which is the whole reason the audit reports both facts.
    fn audit(s: &NtupleSteering) -> Vec<(String, u32)> {
        use crate::runtime::Steering as _;
        let a = s.missing_from_nic().expect("read the NIC");
        assert_eq!(
            a.unreadable, None,
            "this fixture answers every readback; an incomplete pass here is a \
             broken test, not a finding"
        );
        a.missing
    }

    /// A steering object whose members and steering target are the same
    /// set — the ordinary case, where every acquired port is steered.
    ///
    /// The cases that differ pass the two lists explicitly, because that
    /// difference is the thing under test.
    /// A port that is administratively down ([`crate::port_wait`]) is out
    /// of the steering's hands: the other ports steer, its ledger entries
    /// are neither removed as stale nor audited (the driver refuses every
    /// ntuple ioctl on it, which would otherwise refuse the whole
    /// reconcile), and its last installed plan is kept for the reclaim
    /// that runs when it comes back.
    #[test]
    fn a_dark_port_is_left_alone_and_does_not_hold_the_others_back() {
        use crate::runtime::Steering as _;
        sys::reset();
        let ports = vec![("eth2".to_string(), 0u32), ("eth3".to_string(), 0u32)];
        let plan = plan_for(&[[192, 0, 2, 0]]);
        let mut s = steering(ports.clone(), plan.clone());
        assert!(matches!(s.steer(), Ok(SteerOutcome::Steered)));
        let both = s.installed();
        assert!(both.iter().any(|e| e.0 == "eth2") && both.iter().any(|e| e.0 == "eth3"));

        // eth2 goes down: the driver now refuses everything there.
        sys::wedge_table(&["eth2"]);
        s.set_out_of_service(&["eth2".to_string()], &["eth2".to_string()]);
        assert_eq!(
            s.target_plan()
                .iter()
                .map(|t| t.0.as_str())
                .collect::<Vec<_>>(),
            vec!["eth3"]
        );
        // The audit reads only eth3, and finds it whole: no read error
        // from eth2 costs eth3 its verdict.
        let audit = s.missing_from_nic().expect("eth3 is readable");
        assert!(
            audit.missing.is_empty() && audit.stray.is_empty(),
            "{audit:?}"
        );
        assert!(audit.unreadable.is_none(), "{audit:?}");

        // A reconcile while it is down — a reload re-planning eth3 alone,
        // say — steers eth3 and leaves eth2's rules recorded, not failed
        // as stale removals.
        s.retarget(vec![("eth3".to_string(), 0, plan.clone())]);
        assert!(
            matches!(s.steer(), Ok(SteerOutcome::Steered)),
            "eth3 steers"
        );
        assert_eq!(s.installed(), both, "eth2's rules stay recorded");
        assert!(
            s.installed_plan().iter().any(|p| p.0 == "eth2"),
            "eth2's installed plan is kept for the reclaim"
        );

        // Back up: taken into the target again, its rules readable, and a
        // steer that re-asserts them.
        sys::reset_wedges();
        s.set_out_of_service(&[], &[]);
        s.retarget(uniform(ports, plan));
        assert!(matches!(s.steer(), Ok(SteerOutcome::Steered)));
        assert_eq!(s.installed().len(), both.len());
        let audit = s.missing_from_nic().expect("both readable");
        assert!(
            audit.missing.is_empty() && audit.stray.is_empty(),
            "{audit:?}"
        );
    }

    /// An unsteer — the rollback, or a teardown — with rules recorded on a
    /// dark port takes out everything it can reach, does not ask the
    /// driver about the dark port at all, keeps its rules recorded, and
    /// says so as a failure: `Ok` would release the VF they divert into
    /// once the port is up. Once the port is back, the same unsteer
    /// completes.
    #[test]
    fn an_unsteer_with_a_dark_port_removes_the_rest_and_keeps_its_rules() {
        use crate::runtime::Steering as _;
        sys::reset();
        let ports = vec![("eth2".to_string(), 0u32), ("eth3".to_string(), 0u32)];
        let mut s = steering(ports, plan_for(&[[192, 0, 2, 0]]));
        assert!(matches!(s.steer(), Ok(SteerOutcome::Steered)));
        sys::wedge_table(&["eth2"]);
        s.set_out_of_service(&["eth2".to_string()], &[]);

        let e = s.unsteer().expect_err("eth2's rules are still in the NIC");
        assert!(
            e.contains("administratively down") && e.contains("eth2"),
            "{e}"
        );
        assert!(
            !e.contains("could not be removed ("),
            "no ioctl was tried: {e}"
        );
        assert!(s.installed().iter().all(|(i, _)| i == "eth2"));
        assert!(!s.installed().is_empty());
        assert!(
            sys::rules().iter().all(|(i, _)| i == "eth2"),
            "eth3's rules are out"
        );
        assert!(!s.installed_plan().is_empty(), "kept for the reclaim");

        sys::reset_wedges();
        s.set_out_of_service(&[], &[]);
        s.unsteer().expect("back up: the rest comes out");
        assert!(s.installed().is_empty());
        assert!(sys::rules().is_empty());
    }

    /// Every port the config steers is down: the steer is refused, so the
    /// want (`steer-at-start`, or one in place) holds until a port comes
    /// up. `NothingToSteer` would retire it, and the port coming up later
    /// would then stay unsteered.
    #[test]
    fn a_target_whose_steering_ports_are_all_down_refuses_rather_than_retires_the_want() {
        use crate::runtime::Steering as _;
        sys::reset();
        sys::wedge_table(&["eth2"]);
        let mut s = NtupleSteering::new(vec![("eth2".into(), 0)], Vec::new())
            .with_out_of_service(&["eth2".to_string()], &["eth2".to_string()]);
        assert_eq!(
            s.configured_ports(),
            1,
            "the waiting port is still configured"
        );
        let e = s.steer().expect_err("waiting, not nothing to steer");
        assert!(
            e.contains("eth2") && e.contains("administratively down"),
            "{e}"
        );
        assert!(s.installed().is_empty());

        // A down port the config does not steer is not waited for: the
        // ordinary empty target, nothing to steer.
        let mut quiet = NtupleSteering::new(vec![("eth2".into(), 0)], Vec::new())
            .with_out_of_service(&["eth2".to_string()], &[]);
        assert_eq!(quiet.configured_ports(), 0);
        assert!(matches!(quiet.steer(), Ok(SteerOutcome::NothingToSteer)));
    }

    fn steering(ports: Vec<(String, u32)>, plan: RuleSet) -> NtupleSteering {
        NtupleSteering::new(ports.clone(), uniform(ports, plan))
    }

    /// [`steering`] feeding an engine that carries v6 — what a VPP started
    /// with `v6 on` hands over — with the IPv6 hand-back path ready, the
    /// state in which the v6 half installs.
    fn steering_v6(ports: Vec<(String, u32)>, plan: RuleSet) -> NtupleSteering {
        use crate::runtime::Steering as _;
        let mut s = steering(ports, plan);
        s.carry_families_of(crate::fib_sync::FamilyPolicy::Both);
        s.set_v6_ready(true);
        s
    }

    /// Pair every port with one shared rule set — the pre-per-port
    /// shape, which is what most of these fixtures mean.
    fn uniform(ports: Vec<(String, u32)>, plan: RuleSet) -> Vec<(String, u32, RuleSet)> {
        ports
            .into_iter()
            .map(|(i, v)| (i, v, plan.clone()))
            .collect()
    }

    /// The DIVERSION half of a plan only. These tests assert reconcile
    /// mechanics slot-by-slot, and the built-in exemptions ride the
    /// same ledger through the same code paths — their flow-through
    /// has its own test (`exemptions_install_with_cookie_zero_and_
    /// clear_on_unsteer`), so carrying them here would only smear two
    /// extra slots across every assertion below.
    fn plan_for(prefixes: &[[u8; 4]]) -> RuleSet {
        let mut set = plan_with_keeps(prefixes);
        set.rules
            .retain(|r| r.action == crate::steer::RuleAction::Divert);
        set
    }

    fn plan_with_keeps(prefixes: &[[u8; 4]]) -> RuleSet {
        let allow: Vec<IpPrefix> = prefixes
            .iter()
            .map(|a| IpPrefix::V4 {
                addr: *a,
                prefix_len: 24,
            })
            .collect();
        RuleSet::plan(
            &allow,
            &[],
            McamBudget::default(),
            VppSteerDirection::Both,
            &[],
        )
        .expect("fits")
    }

    /// The exemptions' whole journey: planned at the LOW slots, encoded
    /// with `ring_cookie` 0 (PF queue 0 — the kernel), installed by the
    /// same steer that installs the diversions, and gone after unsteer.
    /// w23 measured why they exist: 110,917 locally-terminating packets
    /// blackholed in five steered minutes without them.
    #[test]
    fn exemptions_install_with_cookie_zero_and_clear_on_unsteer() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        let mut s = steering(vec![("eth0".into(), 0)], plan.clone());
        s.steer().expect("steer");

        let nic = sys::rules_with_cookies();
        assert_eq!(
            nic.len(),
            plan.rules.len(),
            "every planned rule lands: {nic:?}"
        );
        for r in &plan.rules {
            let stored = nic
                .iter()
                .find(|(_, loc, _)| *loc == r.location)
                .unwrap_or_else(|| panic!("rule at loc {} missing from NIC", r.location));
            let want_cookie = match r.action {
                crate::steer::RuleAction::Divert => ring_cookie(0),
                crate::steer::RuleAction::Keep => 0,
            };
            assert_eq!(
                stored.2, want_cookie,
                "loc {}: an exemption must land on the kernel (cookie 0), a diversion on \
                 the VF — swapped cookies are the w22 capture with extra steps",
                r.location
            );
        }

        s.unsteer().expect("unsteer");
        assert!(
            sys::rules().is_empty(),
            "exemptions are torn down with the diversions — a Keep rule left behind \
             pins gateway traffic to PF queue 0 forever"
        );
    }

    /// The same teardown, run by a DIFFERENT PROCESS — and this is the
    /// one that was broken in production.
    ///
    /// `packetframe detach --all` is the remedy every error in this
    /// subsystem points an operator at, and it runs in the CLI, not the
    /// daemon. It builds a fresh `NtupleSteering` from the state file,
    /// so `installed_as` — which only a successful `steer` in *this*
    /// process sets — is `None`. `occupant` then had no `Keep` spec to
    /// compare a cookie-zero rule against, disowned every exemption as
    /// `Elsewhere`, and reported a clean removal over rules still in the
    /// MCAM. On the primary's `both` layout that is most of the port's
    /// 16 slots, and the next steer is refused for budget with a message
    /// blaming the allowlist.
    ///
    /// `exemptions_install_with_cookie_zero_and_clear_on_unsteer` could
    /// never have caught it: it tears down with the same object that
    /// installed. The out-of-process path needs its own test because it
    /// is a different object with a different amount of knowledge.
    #[test]
    fn a_teardown_in_another_process_removes_the_exemptions_too() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        assert!(
            plan.rules
                .iter()
                .any(|r| r.action == crate::steer::RuleAction::Keep),
            "the fixture must contain exemptions or this proves nothing"
        );

        let mut daemon = steering(vec![("eth0".into(), 0)], plan);
        daemon.steer().expect("steer");
        // What the state file carries between the two processes.
        let recorded_rules = daemon.installed();
        let recorded_plan = daemon.installed_plan();
        assert!(
            !recorded_plan.is_empty(),
            "a successful steer must publish its plan, or there is nothing to persist"
        );
        drop(daemon);

        // The CLI's reconstruction: members from `ports`, no steering
        // target at all, everything else off the record.
        let mut cli = NtupleSteering::new(vec![("eth0".into(), 0)], Vec::new());
        cli.adopt_record(recorded_rules, recorded_plan);
        cli.unsteer().expect("unsteer");

        assert!(
            sys::rules().is_empty(),
            "every rule gone, exemptions included — what remains: {:?}",
            sys::rules_with_cookies()
        );
    }

    /// A port steering both families: one v4 prefix, v6 diverted on two
    /// VLANs, the built-in v6 keeps plus one operator keep.
    fn plan_both_families() -> RuleSet {
        RuleSet::plan_with_v6(
            &[IpPrefix::V4 {
                addr: [198, 51, 100, 0],
                prefix_len: 24,
            }],
            &[],
            McamBudget::default(),
            VppSteerDirection::Src,
            &[MAC6],
            &crate::steer::V6Steering {
                vlans: vec![Some(100), Some(200)],
                keeps: vec![L4Match::Port {
                    proto: L4Proto::Udp,
                    side: Side::Dst,
                    port: 123,
                }],
            },
        )
        .expect("fits")
    }

    /// Every new shape installs, reads back clean, and comes out — in
    /// this process and, through the state file's JSON, in another.
    ///
    /// The out-of-process half is the one that matters for the keeps:
    /// they carry cookie 0, so `occupant` can claim one only by matching
    /// it against the plan, and a plan whose v6 rules did not survive the
    /// file would leave every v6 keep in the MCAM while `unsteer` said
    /// `Ok` — the leak `a_ledger_without_its_plan_loses_its_exemptions_
    /// silently` pins for v4, reached through a new shape.
    #[test]
    fn every_v6_shape_installs_and_a_full_unsteer_removes_it() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_both_families();
        let v6 = plan.rules.iter().filter(|r| r.is_v6()).count();
        assert_eq!(
            v6,
            4 + 5,
            "2 VLANs × [TCP, UDP] diversions + TCP 53, UDP 53, TCP 179 dst and src, UDP 123"
        );

        let mut s = steering_v6(vec![("eth0".into(), 0)], plan.clone());
        s.steer().expect("every shape passes its readback");
        assert_eq!(sys::rules().len(), plan.rules.len());
        assert!(
            audit(&s).is_empty(),
            "the audit recognises every shape as ours"
        );
        s.unsteer().expect("unsteer");
        assert!(
            sys::rules().is_empty(),
            "left: {:?}",
            sys::rules_with_cookies()
        );

        // Another process, from the record as the file holds it.
        let mut daemon = steering_v6(vec![("eth0".into(), 0)], plan);
        daemon.steer().expect("steer");
        let rules = daemon.installed();
        let json = serde_json::to_string(&daemon.installed_plan()).expect("serializes");
        drop(daemon);
        let plans: Vec<(String, u32, RuleSet)> = serde_json::from_str(&json).expect("parses");
        let mut cli = NtupleSteering::new(vec![("eth0".into(), 0)], Vec::new());
        cli.adopt_record(rules, plans);
        cli.unsteer().expect("unsteer from the record");
        assert!(
            sys::rules().is_empty(),
            "every v6 keep and diversion gone too — what remains: {:?}",
            sys::rules_with_cookies()
        );
    }

    /// A v6 keep narrowed or replaced out of band is drift, exactly as a
    /// v4 rule would be.
    #[test]
    fn a_v6_keep_changed_behind_our_back_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_both_families();
        let keep_loc = plan
            .rules
            .iter()
            .find(|r| {
                matches!(
                    r.shape,
                    RuleMatch::V6L4(L4Match::Port {
                        proto: crate::steer::L4Proto::Udp,
                        port: 53,
                        ..
                    })
                )
            })
            .expect("the UDP 53 keep")
            .location;
        let mut s = steering_v6(vec![("eth0".into(), 0)], plan);
        s.steer().expect("steer");
        assert!(audit(&s).is_empty());
        // Narrowed: an address constraint added to the UDP 53 keep.
        sys::narrow_behind_back("eth0", keep_loc);
        assert_eq!(audit(&s), vec![("eth0".to_string(), keep_loc)]);
    }

    /// `v6-divert` over an engine that carries no v6 installs NO v6
    /// diversion — and no rule at all: the whole steer is refused before
    /// the NIC is touched, so what was installed stays exactly as it was.
    /// The default is that engine (`V4Only`), so a steering whose engine
    /// policy was never handed over fails closed.
    #[test]
    fn v6_divert_into_a_v4_only_engine_installs_no_v6_diversion() {
        use crate::runtime::Steering as _;
        sys::reset();
        // Already steering v4.
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[198, 51, 100, 0]]));
        s.steer().expect("v4 installs");
        let before = sys::rules_with_cookies();

        // A reconfigure adds v6-divert; the engine is v4-only.
        s.retarget(uniform(vec![("eth0".into(), 0)], plan_both_families()));
        let e = s
            .steer()
            .expect_err("a v4-only engine refuses v6 diversions");
        assert!(e.contains("no IPv6 table") && e.contains("eth0"), "{e}");
        assert_eq!(
            sys::rules_with_cookies(),
            before,
            "nothing installed, nothing removed"
        );
        assert!(sys::rules_with_cookies()
            .iter()
            .all(|(_, _, cookie)| *cookie == ring_cookie(0)));

        // A fresh steering, the policy never handed over: same refusal.
        sys::reset();
        let mut fresh = steering(vec![("eth0".into(), 0)], plan_both_families());
        fresh.steer().expect_err("fails closed");
        assert!(sys::rules().is_empty());

        // The engine says v6 (and the hand-back path is ready): it
        // installs.
        fresh.carry_families_of(crate::fib_sync::FamilyPolicy::Both);
        fresh.set_v6_ready(true);
        fresh.steer().expect("v6 carried");
        assert_eq!(sys::rules().len(), plan_both_families().rules.len());
    }

    /// The IPv6 half waits for the hand-back path and IPv4 does not: with
    /// the path not ready a both-families port installs its v4 rules
    /// alone and reports `Steered`; ready, the next steer adds the v6
    /// half; not ready again (the path broke), the next steer takes the
    /// v6 half out and leaves v4 standing. The installed plan — what the
    /// state file and the status row read — says which half is in.
    #[test]
    fn the_v6_half_waits_for_the_handback_path_and_v4_does_not() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_both_families();
        let v4_rules = plan.rules.iter().filter(|r| !r.is_v6()).count();
        let mut s = steering(vec![("eth0".into(), 0)], plan.clone());
        s.carry_families_of(crate::fib_sync::FamilyPolicy::Both);

        assert_eq!(s.steer(), Ok(SteerOutcome::Steered), "v4 never waits");
        assert_eq!(sys::rules().len(), v4_rules, "no v6 rule before the path");
        assert!(s.installed_plan()[0].2.rules.iter().all(|r| !r.is_v6()));
        assert!(audit(&s).is_empty(), "held back is not missing");

        s.set_v6_ready(true);
        assert_eq!(s.steer(), Ok(SteerOutcome::Steered));
        assert_eq!(sys::rules().len(), plan.rules.len(), "the v6 half follows");
        assert_eq!(s.installed_plan()[0].2, plan);

        s.set_v6_ready(false);
        assert_eq!(s.steer(), Ok(SteerOutcome::Steered));
        assert_eq!(sys::rules().len(), v4_rules, "v6 out, v4 standing");
        assert!(sys::rules_with_cookies()
            .iter()
            .all(|(_, loc, _)| plan.rules.iter().any(|r| r.location == *loc && !r.is_v6())));
        assert_eq!(s.configured_ports(), 1);
    }

    /// A port that diverts ONLY IPv6 installs nothing while the path is
    /// not ready — and says so with a refusal, never `NothingToSteer`,
    /// which would retire the want and leave nothing to install the v6
    /// half once the path is ready. A path that breaks after the fact
    /// takes the installed v6 rules out before refusing.
    #[test]
    fn a_v6_only_port_refuses_until_the_path_is_ready() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = RuleSet::plan_with_v6(
            &[],
            &[],
            McamBudget::default(),
            VppSteerDirection::Src,
            &[MAC6],
            &crate::steer::V6Steering {
                vlans: vec![Some(100)],
                keeps: vec![],
            },
        )
        .expect("fits");
        let mut s = steering(vec![("eth0".into(), 0)], plan.clone());
        s.carry_families_of(crate::fib_sync::FamilyPolicy::Both);

        let e = s.steer().expect_err("nothing may be installed yet");
        assert!(e.contains("held back") && e.contains("eth0"), "{e}");
        assert!(sys::rules().is_empty() && s.installed().is_empty());

        s.set_v6_ready(true);
        assert_eq!(s.steer(), Ok(SteerOutcome::Steered));
        assert_eq!(sys::rules().len(), plan.rules.len());

        s.set_v6_ready(false);
        s.steer().expect_err("held back again");
        assert!(
            sys::rules().is_empty() && s.installed().is_empty(),
            "the v6 rules came out before the refusal: {:?}",
            sys::rules_with_cookies()
        );
    }

    /// IPv6 rules the NIC holds while the v6 half is held back come out on
    /// demand, IPv4 untouched — both in this process and from a record a
    /// previous one left (the keep-VPP adoption, whose gate starts closed
    /// with the target already withholding v6, so no transition fires).
    #[test]
    fn held_v6_rules_are_dropped_and_v4_stays() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_both_families();
        let v4_rules = plan.rules.iter().filter(|r| !r.is_v6()).count();
        let v6_rules = plan.rules.len() - v4_rules;

        // Installed with the path ready, then the path breaks.
        let mut s = steering_v6(vec![("eth0".into(), 0)], plan.clone());
        s.steer().expect("both families");
        s.set_v6_ready(false);
        assert_eq!(s.drop_held_v6(), Ok(v6_rules));
        assert_eq!(sys::rules().len(), v4_rules, "v4 stays");
        assert!(s.installed_plan()[0].2.rules.iter().all(|r| !r.is_v6()));
        assert_eq!(s.drop_held_v6(), Ok(0), "nothing left to drop");

        // A restart adopting that record with the path not ready.
        sys::reset();
        let mut daemon = steering_v6(vec![("eth0".into(), 0)], plan.clone());
        daemon.steer().expect("both families");
        let (rules, plans) = (daemon.installed(), daemon.installed_plan());
        drop(daemon);
        let mut adopted = steering(vec![("eth0".into(), 0)], plan.clone());
        adopted.carry_families_of(crate::fib_sync::FamilyPolicy::Both);
        adopted.adopt_record(rules, plans);
        assert_eq!(adopted.drop_held_v6(), Ok(v6_rules));
        assert_eq!(sys::rules().len(), v4_rules);
        assert!(sys::rules_with_cookies()
            .iter()
            .all(|(_, loc, _)| plan.rules.iter().any(|r| r.location == *loc && !r.is_v6())));

        // With the path ready nothing is dropped.
        sys::reset();
        let mut ready = steering_v6(vec![("eth0".into(), 0)], plan.clone());
        ready.steer().unwrap();
        assert_eq!(ready.drop_held_v6(), Ok(0));
        assert_eq!(sys::rules().len(), plan.rules.len());
    }

    /// A steer that fails partway removes every rule it wrote — the keeps
    /// NEW to this attempt included — and leaves an accurate ledger.
    ///
    /// The keeps were the leak: cookie 0, and not in the last installed
    /// plan (there is none here), so the ownership read called them a
    /// stranger's, dropped them from the ledger and left them in the
    /// MCAM. Covered for v4 keeps and v6 keeps alike, and for the rule
    /// whose write LANDED but read back wrong, which no ledger entry
    /// would otherwise name.
    #[test]
    fn a_failed_install_rolls_back_every_rule_it_wrote_keeps_included() {
        use crate::runtime::Steering as _;
        let plan = plan_both_families();
        let keeps: Vec<u32> = plan
            .rules
            .iter()
            .filter(|r| r.action == crate::steer::RuleAction::Keep)
            .map(|r| r.location)
            .collect();
        assert!(keeps.len() >= 2 + 5, "v4 and v6 keeps both in play");
        // Insertion order is plan order; the last rule is a v6 keep, so
        // failing there leaves every other rule — v4 and v6 keeps and
        // diversions — already written.
        let last = plan.rules.last().unwrap().location;

        for (what, wedge) in [
            ("insert refused", (|l| sys::wedge_insert(&[l])) as fn(u32)),
            ("write landed, readback wrong", |l| sys::garble_insert(&[l])),
        ] {
            sys::reset();
            wedge(last);
            let mut s = steering_v6(vec![("eth0".into(), 0)], plan.clone());
            let e = s.steer().expect_err("the last insert fails");
            assert!(
                e.contains("every rule installed before it was removed"),
                "{what}: {e}"
            );
            assert!(
                sys::rules().is_empty(),
                "{what}: nothing left in the NIC — left: {:?}",
                sys::rules_with_cookies()
            );
            assert!(
                s.installed().is_empty(),
                "{what}: and nothing on the ledger"
            );
        }

        // A rollback over a previously installed v4 plan: its rules come
        // out too, and the ledger ends empty rather than naming ghosts.
        sys::reset();
        let mut s = steering_v6(
            vec![("eth0".into(), 0)],
            plan_with_keeps(&[[198, 51, 100, 0]]),
        );
        s.steer().expect("v4 with keeps");
        s.retarget(uniform(vec![("eth0".into(), 0)], plan.clone()));
        sys::wedge_insert(&[last]);
        s.steer().expect_err("fails at the last rule");
        assert!(
            sys::rules().is_empty(),
            "left: {:?}",
            sys::rules_with_cookies()
        );
        assert!(s.installed().is_empty());
    }

    /// Why the plan has to travel, pinned: a ledger without one loses
    /// its exemptions **silently and permanently**.
    ///
    /// This is the pre-fix behaviour, and it is worse than "the rules
    /// are left behind". `occupant` reads a cookie-zero rule it cannot
    /// claim as `Elsewhere`, and `remove_all` treats `Elsewhere` as
    /// *ours is already gone* — the right call when the cookie names a
    /// stranger's VF, and the wrong one for cookie 0, which is what
    /// every unmatched exemption becomes. So the location is dropped
    /// from the ledger too, the teardown returns **`Ok`**, and the state
    /// file written after it no longer mentions the rules. Nothing on
    /// the box records that they exist; the operator's only trace is a
    /// `warn` line, and no later `detach --all` can find them.
    ///
    /// Kept as a test rather than left to the comments because it is the
    /// entire justification for
    /// [`ResourceState::steer_plans`](crate::resources::ResourceState::steer_plans),
    /// and it shows the asymmetry that makes the plan necessary: the
    /// diversions come out on their cookie alone. Only cookie 0 is
    /// ambiguous.
    #[test]
    fn a_ledger_without_its_plan_loses_its_exemptions_silently() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        let keeps: Vec<u32> = plan
            .rules
            .iter()
            .filter(|r| r.action == crate::steer::RuleAction::Keep)
            .map(|r| r.location)
            .collect();
        assert!(!keeps.is_empty(), "the fixture must contain exemptions");

        let mut daemon = steering(vec![("eth0".into(), 0)], plan);
        daemon.steer().expect("steer");
        let recorded_rules = daemon.installed();
        drop(daemon);

        let mut cli = NtupleSteering::new(vec![("eth0".into(), 0)], Vec::new());
        // The pre-fix state file: locations, no plan.
        cli.adopt_record(recorded_rules, Vec::new());
        cli.unsteer()
            .expect("and it reports success, which is the sharp end of this");

        let left: Vec<u32> = sys::rules_with_cookies()
            .into_iter()
            .map(|(_, loc, _)| loc)
            .collect();
        assert_eq!(
            left, keeps,
            "exactly the exemptions survive a teardown that said it was clean"
        );
        assert!(
            cli.installed().is_empty(),
            "and they are gone from the ledger, so the state file written after this \
             cannot name them either — that is what makes the leak permanent"
        );
    }

    /// A clean unsteer publishes an EMPTY plan; a failed one keeps the
    /// plan for the rules that are left.
    ///
    /// The plan is persisted from `installed_plan()` on every steering
    /// change, so whatever this reports after a removal is what the
    /// state file holds. A plan outliving its ledger would describe
    /// rules the NIC no longer has. A plan DROPPED while rules remain is
    /// the worse half: it is this field's own leak reached from the
    /// other side, and it would strand exactly the exemptions the failed
    /// teardown could not clear.
    #[test]
    fn the_plan_outlives_a_failed_removal_and_not_a_clean_one() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        let stuck = plan
            .rules
            .iter()
            .find(|r| r.action == crate::steer::RuleAction::Keep)
            .expect("an exemption to wedge")
            .location;
        let mut s = steering(vec![("eth0".into(), 0)], plan);
        s.steer().expect("steer");
        assert!(!s.installed_plan().is_empty(), "a steer publishes its plan");

        sys::wedge_delete(&[stuck]);
        s.unsteer().expect_err("the stuck rule must be reported");
        assert_eq!(
            s.installed(),
            vec![("eth0".to_string(), stuck)],
            "and stay on the ledger"
        );
        assert!(
            !s.installed_plan().is_empty(),
            "with its plan, or the operator's retry cannot identify it — and it is an \
             exemption, so nothing else can"
        );

        // Unwedged, the ledger empties and the plan goes with it.
        sys::wedge_delete(&[]);
        s.unsteer().expect("now it comes out");
        assert!(s.installed().is_empty());
        assert!(
            s.installed_plan().is_empty(),
            "no ledger, no plan — the state file must not claim a spec for rules \
             that are gone"
        );
    }

    /// The happy path, which had never executed anywhere.
    ///
    /// Asserts the ledger against the NIC rather than against itself:
    /// `installed()` is the list teardown acts on, and the only thing
    /// that makes it meaningful is that it names exactly the rules the
    /// hardware holds.
    #[test]
    fn a_steer_installs_the_plan_and_an_unsteer_removes_all_of_it() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[10, 0, 0, 0]]));

        s.steer().expect("installs");
        assert_eq!(
            sys::rules(),
            vec![("eth0".to_string(), 14), ("eth0".to_string(), 15)],
            "both directions, in the planned slots"
        );
        // Sorted on both sides: the ledger is a SET (that is #127's
        // fix), so it holds no order worth asserting, and slots are now
        // taken highest-first — comparing raw would test the direction
        // the budget hands out locations rather than the property that
        // matters, which is that the two name the same rules.
        let mut ledger = s.installed();
        ledger.sort();
        assert_eq!(ledger, sys::rules(), "the ledger names what the NIC holds");

        s.unsteer().expect("removes");
        assert!(sys::rules().is_empty(), "nothing left in the NIC");
        assert!(s.installed().is_empty(), "and nothing left in the ledger");
    }

    /// Re-asserting steering must not record the same slot twice.
    ///
    /// The supervisor deliberately re-emits `Action::Steer` for a VPP it
    /// already believes steered, because the UniFi controller wipes
    /// classifier state on provisioning. With the ledger appending, the
    /// second pass recorded every slot a second time; `unsteer` then
    /// deleted each twice, the second delete returned ENOENT, and a
    /// teardown that had in fact removed every rule reported failures
    /// and **withheld the VF**.
    ///
    /// So the assertion is on the ledger's cardinality, not on the
    /// removal succeeding — the removal succeeding is the symptom, the
    /// set property is the invariant.
    #[test]
    fn re_asserting_steering_records_each_slot_once() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(vec![("eth0".into(), 0)], plan_for(&[[10, 0, 0, 0]]));

        s.steer().expect("first");
        s.steer()
            .expect("re-assert, as the supervisor does on every Ready");
        assert_eq!(
            s.installed().len(),
            2,
            "two rules exist, so two must be recorded — however many times they were asserted"
        );
        s.unsteer()
            .expect("a clean teardown must stay clean across a re-assert");
    }

    /// A retarget removes what the old target had and installs the new,
    /// leaving nothing behind.
    ///
    /// This is the reconfigure path: an operator drops a prefix from the
    /// allowlist and SIGHUPs. Without the stale-removal the old rules
    /// stay in the NIC — traffic for a prefix the operator explicitly
    /// removed keeps being diverted, and nothing anywhere names it,
    /// because the ledger only ever describes the current plan.
    #[test]
    fn a_retarget_leaves_only_the_new_rules() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0], [10, 1, 0, 0]]),
        );
        s.steer().expect("installs four");
        assert_eq!(sys::rules().len(), 4);

        // Down to one prefix: slots 13/12 are no longer wanted.
        s.retarget(uniform(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0]]),
        ));
        s.steer().expect("reconciles");

        assert_eq!(
            sys::rules(),
            vec![("eth0".to_string(), 14), ("eth0".to_string(), 15)],
            "the withdrawn prefix's rules are gone from the NIC, not merely unrecorded"
        );
        let mut ledger = s.installed();
        ledger.sort();
        assert_eq!(ledger, sys::rules());
    }

    /// A retarget that cannot clear a stale rule installs NOTHING.
    ///
    /// The new plan may reuse the slot the old rule is sitting in, so
    /// proceeding would leave the NIC holding a mix of two targets that
    /// neither the ledger nor the operator could describe. And the
    /// undeletable rule stays recorded — it is still steering traffic,
    /// and it is what a later `detach --all` has to find.
    #[test]
    fn a_retarget_that_cannot_clear_the_old_rules_installs_nothing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = steering(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0], [10, 1, 0, 0]]),
        );
        s.steer().expect("installs four");

        sys::wedge_delete(&[13]);
        s.retarget(uniform(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0]]),
        ));
        let e = s.steer().expect_err("must refuse");

        assert!(
            e.contains("could not be removed") && e.contains("NOT installed"),
            "the operator has to learn both halves: what stayed, and that nothing new landed: {e}"
        );
        assert!(
            s.installed().contains(&("eth0".to_string(), 13)),
            "the rule that would not come out must stay in the ledger, or detach cannot find it"
        );
    }

    /// A failed insert backs out everything, including rules that were
    /// already installed before this attempt.
    ///
    /// All-or-nothing is the point: a port holding half its rules
    /// forwards some allowlisted traffic through VPP and the rest
    /// through the kernel. Slot 12 — the last of four — is made to
    /// refuse, so three rules are already in the NIC when the failure
    /// lands.
    #[test]
    fn a_failed_insert_leaves_the_port_unsteered() {
        use crate::runtime::Steering as _;
        sys::reset();
        sys::wedge_insert(&[12]);
        let mut s = steering(
            vec![("eth0".into(), 0)],
            plan_for(&[[10, 0, 0, 0], [10, 1, 0, 0]]),
        );

        let e = s.steer().expect_err("the last rule cannot be installed");
        assert!(
            e.contains("every rule installed before it was removed"),
            "{e}"
        );
        assert!(
            sys::rules().is_empty(),
            "the three that landed must not survive the failure — a half-steered port is \
             a forwarding policy nobody chose"
        );
        assert!(s.installed().is_empty());
    }
    /// The rollback that could not finish: `steer off`, a removal the
    /// NIC refuses, a crash, and a restart — and the module clears it
    /// on the next convergence instead of retrying a no-op forever.
    ///
    /// Every step of this is deliberate behaviour somewhere else in the
    /// subsystem, which is what made it a trap rather than a bug in any
    /// one place:
    ///
    /// - a refused `unsteer` keeps its rules in `installed` and
    ///   `steered` true, so the VF stays withheld while MCAM may still
    ///   point at it ([`NtupleSteering::remove_all`]);
    /// - a death while `steered` re-arms `steer_wanted`, so a restart
    ///   nobody watched does not silently leave the offload off;
    /// - `VerifyPassed` therefore re-steers, because
    ///   `steer_intended()` is true.
    ///
    /// Composed, they used to meet a `steer` that refused an empty
    /// target *before* its stale-rule removal — so the one action that
    /// could have cleared the rules returned an error instead, on every
    /// convergence, while the rules went on diverting traffic for a
    /// port the operator had asked to stop steering.
    ///
    /// Drives the real supervisor and the real executor, because that
    /// composition IS the defect: each half is correct alone.
    #[test]
    fn a_refused_unsteer_is_cleared_by_the_next_convergence() {
        use crate::executor::{execute, Effects};
        use crate::process::Disposition;
        use crate::runtime::Steering as _;
        use crate::supervisor::{Event, State, Supervisor};

        /// The steering half of [`Effects`] over a real
        /// `NtupleSteering`. Everything else succeeds silently: this
        /// test is about which rules are in the NIC, and a process
        /// double that could fail would only add ways to not reach the
        /// convergence.
        struct SteeringOnly(NtupleSteering);

        impl Effects for SteeringOnly {
            fn steer(&mut self) -> Result<SteerOutcome, String> {
                self.0.steer()
            }
            fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
                self.0.steer()
            }
            fn unsteer(&mut self) -> Result<(), String> {
                self.0.unsteer()
            }
            fn steering_in_place(&self) -> bool {
                !self.0.installed().is_empty()
            }
            fn spawn(&mut self) -> Result<(), String> {
                Ok(())
            }
            fn kill(&mut self) -> Disposition {
                Disposition::SafeToRelease
            }
            fn attach_devices(&mut self) -> Result<(), crate::executor::StepError> {
                Ok(())
            }
            fn start_resync(&mut self) -> Result<(), crate::executor::StepError> {
                Ok(())
            }
            fn start_verify(&mut self) -> Result<(), crate::executor::StepError> {
                Ok(())
            }
            fn abort_convergence(&mut self) {}
            fn arm_backoff(&mut self, _d: std::time::Duration) {}
            fn release_resources(&mut self) -> Result<(), String> {
                Ok(())
            }
        }

        /// Apply one event and feed the executor's events back until
        /// the two settle, exactly as the driver's tick does.
        fn settle(sup: &mut Supervisor, fx: &mut SteeringOnly, event: Event) {
            let mut pending = vec![event];
            for _ in 0..16 {
                if pending.is_empty() {
                    return;
                }
                let mut next = Vec::new();
                for e in pending.drain(..) {
                    let actions = sup.on(e);
                    next.extend(execute(&actions, fx).events);
                }
                pending = next;
            }
            panic!("the supervisor/executor seam did not settle");
        }

        fn nic_holds(iface: &str) -> Vec<u32> {
            sys::rule_table(iface).expect("the fake answers").occupied
        }

        sys::reset();
        let mut fx = SteeringOnly(steering(
            vec![("eth4".into(), 0)],
            plan_for(&[[198, 18, 0, 0]]),
        ));
        let mut sup = Supervisor::new();

        // 1. Converge, then the operator moves the canary lever. The
        //    machine never steers a first attach on its own.
        settle(&mut sup, &mut fx, Event::StartRequested);
        settle(&mut sup, &mut fx, Event::Spawned);
        settle(&mut sup, &mut fx, Event::ApiUp);
        settle(&mut sup, &mut fx, Event::SyncComplete);
        settle(&mut sup, &mut fx, Event::VerifyPassed);
        settle(&mut sup, &mut fx, Event::SteerRequested);
        assert_eq!(sup.state(), State::Steered);
        let steered_locs = nic_holds("eth4");
        assert!(!steered_locs.is_empty(), "the fixture must steer something");

        // 2. `steer off` on every port, `packetframe reconfigure` — and
        //    the NIC refuses to delete what it holds.
        sys::wedge_delete(&steered_locs);
        fx.0.retarget(Vec::new());
        settle(&mut sup, &mut fx, Event::UnsteerRequested);
        assert!(
            sup.is_steered(),
            "a removal the NIC refused must keep `steered` true, or the VF is released \
             under live rules"
        );
        assert_eq!(
            nic_holds("eth4"),
            steered_locs,
            "the rules are still there — that is the premise of the rest of this test"
        );

        // 3. VPP dies. The teardown unsteers first, is refused again,
        //    and the death re-arms the want because rules remain.
        settle(&mut sup, &mut fx, Event::ProcessExited { status: None });
        assert_eq!(sup.state(), State::Backoff);
        assert!(sup.is_steered() && sup.steer_intended());

        // 4. The NIC stops refusing. Nothing about the module changed —
        //    a UniFi provisioning push or a firmware event clears
        //    classifier state underneath us, and by design the module
        //    is supposed to reconcile whatever it finds.
        sys::wedge_delete(&[]);

        // 5. The replacement comes up and verifies. THIS is where the
        //    module used to re-enter its refusal: `steer_intended()` is
        //    true, so `VerifyPassed` emits `Action::Steer`, and the
        //    target is empty.
        settle(&mut sup, &mut fx, Event::BackoffElapsed);
        settle(&mut sup, &mut fx, Event::Spawned);
        settle(&mut sup, &mut fx, Event::ApiUp);
        settle(&mut sup, &mut fx, Event::SyncComplete);
        settle(&mut sup, &mut fx, Event::VerifyPassed);

        assert!(
            nic_holds("eth4").is_empty(),
            "the leftover rules must be GONE from the NIC: they divert traffic for a \
             port the operator turned off, and no convergence after this one will look \
             again. Still holding {:?}",
            nic_holds("eth4")
        );
        assert!(
            fx.0.installed().is_empty(),
            "and gone from the ledger, which is what the state file persists and what \
             releasing the VF is gated on"
        );
        assert!(
            !sup.is_steered(),
            "`steered` must clear, or every later teardown keeps withholding the VF for \
             rules that are not there"
        );
        assert!(
            !sup.steer_intended(),
            "the want must retire too. `Unsteered` alone leaves it set — correct on the \
             adopted path, wrong here — and the module would sit Degraded on `steering \
             intended but not in place` with an empty config and nothing left to do"
        );
        assert_eq!(sup.state(), State::Ready, "membership without steering");
    }

    // --- RSS keeps -------------------------------------------------------

    fn keep_v4(addr: [u8; 4], len: u8, loc: u32) -> SteerRule {
        SteerRule::v4(
            Ipv4Addr::from(addr),
            len,
            Side::Dst,
            loc,
            crate::steer::RuleAction::Keep,
            None,
        )
    }

    /// The RSS keep, byte for byte, is the stored form of the rule the
    /// lab probe inserted on the production firmware (2026-10-07) and
    /// read back with `RSS Context ID: 0`:
    /// `ethtool -N <port> flow-type ip4 dst-ip 192.0.2.1 context 0 action
    /// 0 loc 15`. `FLOW_RSS` (0x2000_0000) in `flow_type`, the match
    /// identical to the queue-0 keep's, `ring_cookie` 0, and context 0 in
    /// the `rule_cnt`/`rss_context` union at byte 184 of the request.
    #[test]
    fn the_rss_keep_is_the_probed_context_0_rule() {
        let rule = keep_v4([192, 0, 2, 1], 32, 15);
        let rss = flow_spec_as(&rule, 0, KeepForm::Rss);
        let q0 = flow_spec_as(&rule, 0, KeepForm::Queue0);
        let (w, w0) = (wire(&rss), wire(&q0));
        assert_eq!(
            &w[0..4],
            &0x2000_000du32.to_ne_bytes(),
            "IP_USER_FLOW | FLOW_RSS"
        );
        assert_eq!(
            &w0[0..4],
            &0x0000_000du32.to_ne_bytes(),
            "IP_USER_FLOW alone"
        );
        assert_eq!(
            &w[4..],
            &w0[4..],
            "everything but the flag is the queue-0 keep"
        );
        assert_eq!(&w[4 + 4..4 + 8], &[192, 0, 2, 1], "ip4dst");
        assert_eq!(&w[76 + 4..76 + 8], &[0xff; 4], "ip4dst mask: every bit");
        assert_eq!(&w[76..76 + 4], &[0; 4], "no src");
        assert_eq!(&w[76 + 8..128], &[0u8; 44][..], "no tos, proto or l4 bytes");
        assert_eq!(
            &w[152..160],
            &[0; 8],
            "ring_cookie 0: the PF, queue offset 0"
        );
        assert_eq!(&w[160..164], &15u32.to_ne_bytes(), "loc 15");

        // The request carries the context outside the spec.
        assert_eq!(core::mem::offset_of!(Rxnfc, rule_cnt), 184);
        sys::reset();
        install(&mut Vec::new(), "eth0", &rule, 0).unwrap_or_else(|e| panic!("{}", e.msg));
        let got = read_rule("eth0", 15).expect("read").expect("present");
        assert_eq!(got.fs.flow_type, IP_USER_FLOW | FLOW_RSS);
        assert_eq!(got.rss_context, KEEP_RSS_CONTEXT);

        // A diversion does not change with the form.
        let divert = SteerRule {
            action: crate::steer::RuleAction::Divert,
            ..rule
        };
        assert_eq!(
            wire(&flow_spec_as(&divert, 0, KeepForm::Rss)),
            wire(&flow_spec_as(&divert, 0, KeepForm::Queue0))
        );
        assert_eq!(
            flow_spec_as(&divert, 0, KeepForm::Rss).flow_type & FLOW_RSS,
            0
        );
    }

    /// The v6 keeps take the flag the same way and nothing else moves.
    #[test]
    fn a_v6_keep_takes_flow_rss_and_keeps_its_l4_match() {
        for m in [
            L4Match::Proto(17),
            L4Match::Port {
                proto: L4Proto::Tcp,
                side: Side::Dst,
                port: 179,
            },
        ] {
            let rule = v6_keep(m, 2);
            let rss = flow_spec_as(&rule, 0, KeepForm::Rss);
            let q0 = flow_spec_as(&rule, 0, KeepForm::Queue0);
            assert_eq!(rss.flow_type, q0.flow_type | FLOW_RSS, "{m:?}");
            assert_eq!(wire(&rss)[4..], wire(&q0)[4..], "{m:?}");
        }
    }

    /// What the NIC returns decides ownership in either form, and the
    /// audit's comparison holds an RSS keep to its flag AND its context.
    #[test]
    fn readback_recognises_both_forms_and_holds_rss_to_its_context() {
        let rule = keep_v4([198, 51, 100, 0], 24, 3);
        let held = |form, ctx| Held {
            fs: flow_spec_as(&rule, 0, form),
            rss_context: ctx,
        };
        assert_eq!(
            held_form(&rule, 0, 3, &held(KeepForm::Rss, 0)),
            Some(KeepForm::Rss)
        );
        assert_eq!(
            held_form(&rule, 0, 3, &held(KeepForm::Queue0, 0)),
            Some(KeepForm::Queue0),
            "a queue-0 keep is still ours: an older daemon installed it"
        );
        assert_eq!(
            held_form(&rule, 0, 3, &held(KeepForm::Rss, 4)),
            None,
            "an RSS keep on another context spreads over other queues: not ours"
        );
        assert!(
            resembles(&rule, 0, 3, &held(KeepForm::Rss, 4)),
            "but the same rule"
        );
        let asked = flow_spec_as(&rule, 0, KeepForm::Rss);
        assert!(
            !matches(&asked, &held(KeepForm::Queue0, 0).fs),
            "the insert readback refuses a keep that lost FLOW_RSS"
        );
        assert!(!context_ok(&asked, &held(KeepForm::Rss, 4)));
        assert!(
            context_ok(
                &flow_spec_as(&rule, 0, KeepForm::Queue0),
                &held(KeepForm::Queue0, 9)
            ),
            "a queue-0 keep's union slot means nothing"
        );
    }

    fn keeps_and_diverts(ports: &[&str]) -> NtupleSteering {
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        let members: Vec<(String, u32)> = ports.iter().map(|p| (p.to_string(), 0)).collect();
        steering(members, plan)
    }

    fn keep_locs(s: &NtupleSteering, iface: &str) -> Vec<u32> {
        use crate::runtime::Steering as _;
        s.installed_plan()
            .iter()
            .filter(|(i, _, _)| i == iface)
            .flat_map(|(_, _, p)| p.rules.iter())
            .filter(|r| r.action == crate::steer::RuleAction::Keep)
            .map(|r| r.location)
            .collect()
    }

    /// The capability check is per port: a driver that REFUSES the RSS
    /// action costs that port its spread and no other. Its keeps land in
    /// the queue-0 form at the same slots, the verdict names the
    /// driver's answer, the audit reads everything back clean in the
    /// form actually installed, and the keeps still sit above every
    /// diversion.
    #[test]
    fn a_port_whose_driver_refuses_rss_falls_back_alone() {
        use crate::runtime::Steering as _;
        sys::reset();
        sys::refuse_rss("eth0");
        let mut s = keeps_and_diverts(&["eth0", "eth1"]);
        s.steer().expect("the fallback is a steer, not a failure");

        let forms = s.keep_forms();
        let verdict = |i: &str| {
            forms
                .iter()
                .find(|p| p.iface == i)
                .and_then(|p| p.verdict.clone())
                .unwrap_or_else(|| panic!("{i} has keeps: {forms:?}"))
        };
        assert_eq!(verdict("eth0").form, KeepForm::Queue0);
        assert!(
            verdict("eth0").why.unwrap().contains("refused"),
            "the reason is the driver's answer"
        );
        assert_eq!(
            verdict("eth1"),
            KeepVerdict {
                form: KeepForm::Rss,
                why: None
            }
        );
        for loc in keep_locs(&s, "eth0") {
            assert_eq!(sys::flow_type_at("eth0", loc).unwrap() & FLOW_RSS, 0);
        }
        for loc in keep_locs(&s, "eth1") {
            assert_ne!(sys::flow_type_at("eth1", loc).unwrap() & FLOW_RSS, 0);
        }

        let a = s.missing_from_nic().expect("audit");
        assert!(a.missing.is_empty() && a.stray.is_empty(), "{a:?}");
        let n = keep_locs(&s, "eth0").len();
        assert!(n > 0);
        let count = |i: &str, f| {
            a.keeps_observed
                .iter()
                .filter(|(p, form)| p == i && *form == f)
                .count()
        };
        assert_eq!(count("eth0", KeepForm::Queue0), n);
        assert_eq!(count("eth1", KeepForm::Rss), n);

        // Keeps above every diversion (lower location = higher priority),
        // whatever their form.
        let plan = &s.installed_plan()[0].2;
        let max_keep = keep_locs(&s, "eth0").into_iter().max().unwrap();
        let min_divert = plan
            .rules
            .iter()
            .filter(|r| r.action == crate::steer::RuleAction::Divert)
            .map(|r| r.location)
            .min()
            .unwrap();
        assert!(max_keep < min_divert);

        s.unsteer().expect("both forms come out");
        assert!(sys::rules().is_empty(), "{:?}", sys::rules_with_cookies());
    }

    /// The silent version: the driver takes the RSS rule and stores it
    /// WITHOUT the flag. Only the readback sees it, and it is a fallback,
    /// not a refused steer: the rule is rewritten in the queue-0 form
    /// the NIC was quietly holding anyway, and the port says so.
    #[test]
    fn a_driver_that_silently_drops_rss_falls_back_too() {
        use crate::runtime::Steering as _;
        sys::reset();
        sys::strip_rss("eth0");
        let mut s = keeps_and_diverts(&["eth0"]);
        s.steer().expect("steers");
        let v = s.keep_forms()[0].verdict.clone().expect("decided");
        assert_eq!(v.form, KeepForm::Queue0);
        assert!(v.why.unwrap().contains("without FLOW_RSS"));
        assert!(s.missing_from_nic().expect("audit").missing.is_empty());

        // Decided once per port: a re-assert installs queue-0 straight
        // away rather than re-probing.
        s.steer().expect("re-asserts");
        assert_eq!(
            s.keep_forms()[0].verdict.as_ref().unwrap().form,
            KeepForm::Queue0
        );
    }

    /// The fallback is taken only where the RSS action is provably the
    /// problem. Here the queue-0 retry fails as well (the NIC stores
    /// something else at the slot), so nothing is decided, the steer
    /// fails whole, and the rollback leaves the NIC empty.
    #[test]
    fn a_fallback_that_also_fails_decides_nothing_and_rolls_back() {
        use crate::runtime::Steering as _;
        sys::reset();
        sys::refuse_rss("eth0");
        let mut s = keeps_and_diverts(&["eth0"]);
        let plan = s.configured[0].2.clone();
        let first_keep = plan
            .rules
            .iter()
            .find(|r| r.action == crate::steer::RuleAction::Keep)
            .expect("keeps")
            .location;
        sys::garble_insert(&[first_keep]);
        let e = s.steer().expect_err("both forms failed");
        assert!(e.contains("after the RSS form was declined"), "{e}");
        assert!(s.keep_forms().is_empty(), "no install, no verdict");
        assert!(s.keep_verdicts.is_empty());
        assert!(sys::rules().is_empty(), "{:?}", sys::rules_with_cookies());
    }

    /// An ordinary insert failure on an RSS keep (a full table) is not a
    /// capability answer and must not flip the port to queue 0.
    #[test]
    fn a_full_table_is_not_mistaken_for_a_refused_rss_action() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = keeps_and_diverts(&["eth0"]);
        let first_keep = s.configured[0]
            .2
            .rules
            .iter()
            .find(|r| r.action == crate::steer::RuleAction::Keep)
            .unwrap()
            .location;
        sys::wedge_insert(&[first_keep]);
        s.steer().expect_err("ENOSPC fails the steer");
        assert!(s.keep_verdicts.is_empty(), "{:?}", s.keep_verdicts);
    }

    /// An RSS keep moved to another context behind our back delivers to
    /// that context's queues — not what was asked for, so drift.
    #[test]
    fn an_rss_keep_moved_to_another_context_is_reported_missing() {
        use crate::runtime::Steering as _;
        sys::reset();
        let mut s = keeps_and_diverts(&["eth0"]);
        s.steer().expect("steers");
        let loc = keep_locs(&s, "eth0")[0];
        sys::set_context_behind_back("eth0", loc, 3);
        assert_eq!(audit(&s), vec![("eth0".to_string(), loc)]);
        s.steer().expect("the reconcile rewrites it");
        assert!(audit(&s).is_empty());
    }

    /// The upgrade path. A daemon from before 0.6.0 left QUEUE-0 keeps,
    /// and the state file names their slots and plan. The new process
    /// owns them in every sense that matters — the audit reads them as
    /// present (and says which form), planning reclaims their slots,
    /// the first steer rewrites them in place as RSS keeps with no
    /// duplicate and no orphan, and a teardown in yet another process
    /// removes them. Nothing is left in the MCAM pinning traffic to
    /// queue 0.
    #[test]
    fn queue0_keeps_from_an_older_daemon_are_ours_and_migrate() {
        use crate::runtime::Steering as _;
        sys::reset();
        let plan = plan_with_keeps(&[[198, 51, 100, 0]]);
        // The older daemon's install: every rule, keeps in the queue-0
        // form (`flow_spec` is that encoding).
        for r in &plan.rules {
            sys::plant("eth0", flow_spec(r, 0));
        }
        let recorded: Vec<(String, u32)> = plan
            .rules
            .iter()
            .map(|r| ("eth0".to_string(), r.location))
            .collect();
        let keeps = plan
            .rules
            .iter()
            .filter(|r| r.action == crate::steer::RuleAction::Keep)
            .count();
        assert!(keeps > 0);

        let mut s = steering(vec![("eth0".into(), 0)], plan.clone());
        s.adopt_record(recorded.clone(), vec![("eth0".into(), 0, plan.clone())]);
        assert_eq!(
            s.keep_forms(),
            vec![KeepPort {
                iface: "eth0".into(),
                verdict: None
            }],
            "inherited: the form is unknown until this process installs"
        );
        let a = s.missing_from_nic().expect("audit");
        assert!(a.missing.is_empty() && a.stray.is_empty(), "{a:?}");
        assert_eq!(a.keeps_observed.len(), keeps);
        assert!(a.keeps_observed.iter().all(|(_, f)| *f == KeepForm::Queue0));

        let locs: Vec<u32> = recorded.iter().map(|(_, l)| *l).collect();
        let table = rule_table_reclaiming("eth0", 0, &locs, Some(&plan)).expect("table");
        assert!(
            table.occupied.is_empty(),
            "queue-0 keeps reclaimed: {:?}",
            table.occupied
        );

        s.steer().expect("migrates");
        assert_eq!(
            sys::rules().len(),
            plan.rules.len(),
            "rewritten in place, no duplicates"
        );
        for loc in keep_locs(&s, "eth0") {
            assert_ne!(
                sys::flow_type_at("eth0", loc).unwrap() & FLOW_RSS,
                0,
                "loc {loc}"
            );
        }
        let a = s.missing_from_nic().expect("audit");
        assert!(a.keeps_observed.iter().all(|(_, f)| *f == KeepForm::Rss));

        // And a queue-0 keep the migration has not reached yet comes out
        // of a teardown in another process, by the recorded plan.
        sys::reset();
        for r in &plan.rules {
            sys::plant("eth0", flow_spec(r, 0));
        }
        let mut cli = NtupleSteering::new(vec![("eth0".into(), 0)], Vec::new());
        cli.adopt_record(recorded, vec![("eth0".into(), 0, plan)]);
        cli.unsteer().expect("unsteer");
        assert!(
            sys::rules().is_empty(),
            "an inherited queue-0 keep left behind pins its traffic to one core forever: {:?}",
            sys::rules_with_cookies()
        );
    }
}
