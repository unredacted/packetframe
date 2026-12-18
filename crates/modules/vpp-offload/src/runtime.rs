//! The runtime: [`Observe`] and [`Effects`] implemented by delegation
//! to the real machinery — [`VppProcess`] for the process,
//! [`ConvergenceEngine`] for everything reachable over the API socket,
//! and a [`Steering`] seam over the MCAM rules ([`crate::ntuple`]).
//!
//! This is the last layer of pure wiring before `Module::attach()`. It
//! deliberately contains **no policy**: every decision lives in the
//! supervisor, every deadline in the schedule, and this module's only
//! job is to make requests happen and report what was observed. The one
//! rule inherited from the driver applies with full force here —
//! *nothing is recorded as done because it was requested* — and each
//! method below says which side of that line it sits on.
//!
//! ## One machine, two traits, and why there is a `RefCell`
//!
//! [`Driver::tick`](crate::driver::Driver::tick) takes `Observe` and
//! `Effects` as two separate `&mut` receivers, which is right for tests
//! and right conceptually. But in the real system both traits terminate
//! in the same state — the engine owns the socket that `ping` (observe)
//! and `start_resync` (effect) both use — so one struct cannot be handed
//! out as two exclusive borrows. [`Runtime::views`] therefore yields two
//! lightweight views over a shared `RefCell` core. That is sound because
//! the driver's call pattern is strictly sequential: no `Observe` call
//! is made while an `Effects` call is in progress or vice versa, so a
//! borrow never overlaps. A re-entrant borrow panic here would mean the
//! driver broke that contract, and a loud panic is the correct report.
//!
//! ## What is deliberately NOT here
//!
//! - **Resource acquisition** (hugepages → VF → vfio → startup.conf).
//!   That is `attach()`-time setup with its own ordering and rollback,
//!   already implemented in [`crate::resources`]; the wiring PR owns it.
//! - **State-file I/O.** The runtime reports identity changes through
//!   [`IdentityStore`] at the moment they are observed, but what a
//!   record means on disk belongs to the owner of the
//!   [`ResourceState`](crate::resources::ResourceState) — the same
//!   attach wiring. A [`NullStore`] exists for tests only.
//! - **MCAM steering.** [`Steering`] is a seam; the ETHTOOL
//!   implementation is [`crate::ntuple`]. [`SteeringUnavailable`] stands
//!   in where no port steers, and refuses in both directions — see it
//!   for why refusing to *unsteer* is the load-bearing half.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

use packetframe_common::events::{self as event_log, kind as event_kind};

use crate::driver::Observe;
use crate::engine::{ConvergenceEngine, EngineError, RouteSource};
use crate::executor::{Effects, StepError};
use crate::kernel_path::KernelWatch;
use crate::process::{terminate_or_leak, Disposition, VppProcess};
use crate::supervisor::Event;

/// How long a SIGTERM gets before escalation, on top of the bounded
/// SIGKILL wait inside [`VppProcess::terminate`].
///
/// SIGTERM here is a courtesy, not a correctness need: by the time
/// `Kill` is issued steering is already down (rule 2), and VPP holds no
/// durable state — its FIB is reconstructed from the mirror on every
/// start. So the grace is sized against the `Module::detach` contract
/// (< 1 s, SPEC.md §3.2), which this kill path sits inside: 500 ms of
/// courtesy keeps the cooperative case within the contract. The
/// uninterruptible-sleep case (VFIO/DMA, SIGKILL cannot bite) exceeds
/// any budget by nature; `terminate` bounds that wait at 2 s and
/// reports `MustLeak` rather than hanging, which is the documented
/// best-effort relaxation from slice 2 — detach fails loudly instead of
/// blocking forever on a process the kernel will not release.
pub const TERM_GRACE: Duration = Duration::from_millis(500);

/// How many live route changes one tick pulls from the source.
///
/// Bounded for the same reason `drain_batch` is: this runs on the
/// supervision thread, and an unbounded pull during a peering flap would
/// hold the tick for as long as the flap lasted, sending no ping and
/// noticing no exit. Whatever is left stays in the source's map — which
/// collapses per prefix, so waiting costs staleness, never depth.
const DELTA_BATCH: usize = 4096;

/// The `(pid, start_ticks, boot_id)` triple that makes a recorded
/// process identity safe to act on across restarts and PID reuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: i32,
    pub start_ticks: u64,
    pub boot_id: Option<String>,
}

/// Where observed identity changes are recorded.
///
/// A trait rather than direct file I/O because the runtime does not own
/// the state file — the attach wiring does, along with the hugepage and
/// VF records that live in the same [`crate::resources::ResourceState`].
/// The contract is *observed, then recorded*: these are called at the
/// moment the fact becomes true, never in anticipation of it.
pub trait IdentityStore {
    /// The supervised process changed: `Some` after a successful spawn,
    /// `None` once it is confirmed gone.
    fn process_changed(&mut self, identity: Option<ProcessIdentity>) -> Result<(), String>;

    /// VPP acknowledged these interfaces (`(port, sw_if_index)`).
    /// Persisting them is what lets the next daemon adopt instead of
    /// blind-attaching.
    fn interfaces_attached(&mut self, indices: &[(String, u32)]) -> Result<(), String>;

    /// The MCAM rules believed installed right now, as `(iface, loc)`.
    ///
    /// Written after every steer and unsteer, in both polarities.
    /// MCAM rules outlive the process that installed them — they are
    /// NIC state, not process state — so this file is the only thing
    /// that can tell the next daemon they exist.
    ///
    /// Without it a restart with a steered VPP alive was doubly unsafe.
    /// `bring_up` derives `Adopted { steered }` from the recorded rules,
    /// so an empty record meant the supervisor believed nothing was
    /// diverted: teardown emitted no `Unsteer` and released the VF with
    /// MCAM still pointing traffic into it. And
    /// [`Steering::unsteer`] removes what its own ledger names, so a
    /// fresh ledger would have answered `Ok` — reporting rules removed
    /// that were still in the NIC.
    ///
    /// `plans` is what those locations were installed to HOLD, and it
    /// travels with them because a location alone cannot be taken back
    /// out: see
    /// [`crate::resources::ResourceState::steer_plans`]. The two are one
    /// argument list rather than two calls so the file can never record
    /// rules without the plan that removes them.
    fn steering_changed(
        &mut self,
        rules: &[(String, u32)],
        plans: &[(String, u32, crate::steer::RuleSet)],
    ) -> Result<(), String>;

    /// A preserving stop's route ledger, to be left for the next daemon
    /// ([`crate::ledger_record`]), tied to the process this store records.
    ///
    /// The store supplies the identity because it is the one that knows
    /// which process it recorded — the ledger describes THAT VPP or
    /// nothing. The default refuses, which is the safe answer for any
    /// store that cannot make the binding durable: no record means the
    /// next adoption reads VPP's FIB, as every adoption did before.
    fn preserve_ledger(&mut self, _body: crate::ledger_record::LedgerBody) -> Result<(), String> {
        Err("this identity store cannot preserve a route ledger".into())
    }
}

/// Hands back the VF/vfio/hugepage resources attach acquired.
///
/// Separate from [`IdentityStore`] because the two are called by
/// different actors at different moments — the store on every observed
/// identity change, this exactly once, from the executor's
/// `ReleaseResources`, and only when teardown reported clean. It is a
/// constructor argument rather than an optional setter for the reason
/// this phase keeps relearning: an omitted-by-default seam is one nobody
/// notices is unwired, and the symptom here would be a `detach` that
/// reports success over still-held VFs.
///
/// The implementation ([`crate::acquire::ResourceOwner`]) shares one
/// [`crate::resources::ResourceState`] with the identity store, so that
/// a `process_changed` arriving after the release cannot re-create a
/// state file describing resources that are gone.
pub trait ResourceRelease {
    /// `Ok` means everything the state recorded is confirmed released
    /// and the state file is gone. `Err` means some of it is still held,
    /// and the message names what.
    fn release(&mut self) -> Result<(), String>;
}

/// Store that records nothing. Tests only — a production runtime with a
/// null store produces orphans no future daemon can adopt.
#[derive(Debug, Default)]
pub struct NullStore;

impl IdentityStore for NullStore {
    fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
        Ok(())
    }
    fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
        Ok(())
    }
    fn steering_changed(
        &mut self,
        _: &[(String, u32)],
        _: &[(String, u32, crate::steer::RuleSet)],
    ) -> Result<(), String> {
        Ok(())
    }
}

/// Releases nothing, and says so. Tests only, and it must keep
/// **refusing**: `Ok` from a release the supervisor believes is real
/// would clear `resources_leaked` and let `detach` report freed VFs that
/// are still bound to vfio.
#[derive(Debug, Default)]
pub struct NoResources;

impl ResourceRelease for NoResources {
    fn release(&mut self) -> Result<(), String> {
        Err("this runtime holds no resources to release".into())
    }
}

/// Re-asserts a member port's KERNEL PF rx-mode after the VPP side of
/// a device attach settles.
///
/// Why this exists (w8, primary, 2026-08-13): bringing the member VF up
/// disables the AF's channel-default MCAM entries for the whole shared
/// LMAC (observed as entries 2004/2005 flipping `enabled: no`), which
/// leaves the kernel PF deaf BELOW the kernel — `rx_drops` frozen,
/// `IFF_PROMISC` still set, every host surface green — and on a
/// bridge-member port (the primary's eth4/switch0) that is a full
/// bridge blackout. The VF-side promisc vote (#178) provably does NOT
/// re-enable them: w8 ran a single stable VPP — no respawns, zero
/// `VerifyFailed`, `sw_interface_set_promisc` acknowledged — and the
/// port froze within a second of device attach anyway. Only a PF-side
/// rx-mode event makes the AF re-install its defaults, proven
/// five-for-five by the w6 kick cycles (~1 s recovery each). The
/// re-breaks that made the kick look non-viable in w6 were the verify
/// kill-respawn loop #180 removed: each new VPP's port start
/// re-disabled the entries within its backoff interval.
///
/// When: once per port as soon as its VF has settled (its promisc vote
/// is in), then once per member after the attach pass as a backstop.
/// Per port on the reuse path of an adopted VPP too: on the reference
/// hardware re-asserting an adopted port's state disables the entries
/// again. The entries cover multicast on every member, and on a bridge
/// member every frame not addressed to the PF's own MAC, so each port
/// is deaf only for its own attach steps rather than until the last
/// port has attached and the IPv6 hand-back is set up.
///
/// A trait rather than a direct ioctl so the service tests can record
/// calls and non-Linux builds never pretend.
pub trait RxModeKick {
    /// Force the kernel netdev named `port` to resend its rx-mode to
    /// the AF. Any rx-mode event does it; the Linux implementation
    /// toggles `IFF_ALLMULTI`.
    fn kick(&mut self, port: &str) -> Result<(), String>;
}

/// One kernel rx-mode kick, its failure surfaced and not fatal: a
/// teardown cannot fix a host-side ioctl, and escalating it is the #180
/// defect with a new face. It IS a possible bridge blackout, so the
/// warning names the by-hand remedy.
fn kick_or_warn(kick: &mut dyn RxModeKick, port: &str) {
    if let Err(e) = kick.kick(port) {
        tracing::warn!(
            port = %port,
            error = %e,
            "kernel rx-mode kick failed; the AF's channel-default MCAM entries \
             for this LMAC may be disabled and the kernel PF deaf below the \
             kernel (bridge members go dark). By hand: `ip link set <port> \
             allmulti on` then `allmulti off`"
        );
    }
}

/// How long after the last slow VF step of a pass ([`crate::attach::SLOW_VF_STEP`])
/// the kernel PF's held kicks wait: the kernel PF keeps relaying a VF's
/// message to the AF for about 6 s after VPP itself gave up on it (the
/// paired `AF not responding to VF0 messages` lines on the reference
/// deployment are 6 s apart), and a PF-side message sent before that
/// relay ends shares the mailbox with it. One second of margin.
pub const RELAY_SETTLE: Duration = Duration::from_secs(7);

/// The kernel PF's half of an attach pass that opened devices, held
/// until VPP is done with the NIC mailbox ([`crate::attach::MailboxReport`]).
///
/// Nothing to do for a pass that opened nothing (an adopted VPP's, whose
/// kicks already ran per port). Otherwise: when a step of the pass was
/// slow enough to be a VF message VPP gave up on, wait until
/// [`RELAY_SETTLE`] after it, so the kernel's relay of it is over; then
/// record the hold in the event log (`pf_mailbox_held`). Returns how long
/// it waited. The caller kicks the held ports afterwards.
///
/// The wait blocks the supervision loop, bounded by [`RELAY_SETTLE`], and
/// only after a pass that already spent at least
/// [`crate::attach::SLOW_VF_STEP`] on one step: a pass that slow is a
/// starved NIC mailbox, and nothing the loop would do in those seconds
/// is worth putting a PF message into it.
pub fn hold_pf_mailbox(
    report: &crate::attach::MailboxReport,
    now: std::time::Instant,
    sleep: &mut dyn FnMut(Duration),
) -> Duration {
    if report.opened.is_empty() {
        return Duration::ZERO;
    }
    let wait = report.hold_left(now, RELAY_SETTLE);
    let (slow_port, slow_step, slowest) = report
        .slowest
        .as_ref()
        .map_or(("", "", Duration::ZERO), |(p, s, d)| (p.as_str(), *s, *d));
    if !wait.is_zero() {
        tracing::warn!(
            port = slow_port,
            step = slow_step,
            took_ms = slowest.as_millis() as u64,
            wait_ms = wait.as_millis() as u64,
            "a VF step of this attach took long enough to be a NIC mailbox message VPP \
             gave up on; the kernel PF may still be relaying it to the AF, so its \
             rx-mode kicks wait until that relay has timed out"
        );
        sleep(wait);
    }
    let held_ms = report
        .held_since
        .map_or(0, |t| t.elapsed().as_millis() as u64);
    let event = if wait.is_zero() {
        event_log::Event::info(crate::MODULE_NAME, event_kind::PF_MAILBOX_HELD)
    } else {
        event_log::Event::warn(crate::MODULE_NAME, event_kind::PF_MAILBOX_HELD)
    };
    event
        .field("ports", report.held.join(","))
        .field("opened", report.opened.len() as u64)
        .field("held_ms", held_ms)
        .field("waited_ms", wait.as_millis() as u64)
        .field(
            "slowest_step",
            format!("{slow_port} {slow_step}").trim().to_string(),
        )
        .field("slowest_ms", slowest.as_millis() as u64)
        .emit();
    wait
}

/// No kick installed: tests and harnesses. Deliberately SILENT — the
/// real implementation logs each kick, so a production attach log
/// without the kick lines means the wiring did not install
/// [`AllmultiKick`], visibly, rather than a stub logging success it
/// never performed.
#[derive(Debug, Default)]
pub struct NoKick;
impl RxModeKick for NoKick {
    fn kick(&mut self, _port: &str) -> Result<(), String> {
        Ok(())
    }
}

/// The real kick: `IFF_ALLMULTI` on, then back to the flags that were
/// read, via `SIOCSIFFLAGS` on the kernel netdev. Two rx-mode events,
/// each forcing the PF driver to resend `NIX_RX_MODE` to the AF; the
/// entries end enabled and the port's flags end where they started.
/// Same ioctl shape and musl/glibc cast note as
/// `ntuple::sys::ethtool_raw`.
#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct AllmultiKick;

#[cfg(target_os = "linux")]
impl RxModeKick for AllmultiKick {
    fn kick(&mut self, port: &str) -> Result<(), String> {
        fn flags_ioctl(port: &str, set_to: Option<libc::c_short>) -> Result<libc::c_short, String> {
            let name = port.as_bytes();
            let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
            if name.len() >= ifr.ifr_name.len() {
                return Err(format!("interface name `{port}` exceeds IFNAMSIZ"));
            }
            for (dst, src) in ifr.ifr_name.iter_mut().zip(name) {
                *dst = *src as libc::c_char;
            }
            let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            if sock < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let (cmd, verb) = match set_to {
                Some(f) => {
                    ifr.ifr_ifru.ifru_flags = f;
                    (libc::SIOCSIFFLAGS, "SIOCSIFFLAGS")
                }
                None => (libc::SIOCGIFFLAGS, "SIOCGIFFLAGS"),
            };
            // `ioctl`'s request argument is `c_ulong` on glibc and
            // `c_int` on musl; without the cast one published target
            // does not compile, with it the other needs the allow.
            #[allow(clippy::unnecessary_cast)]
            let rc = unsafe { libc::ioctl(sock, cmd as _, &mut ifr) };
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            if rc != 0 {
                return Err(format!("{verb} on {port}: {err}"));
            }
            Ok(unsafe { ifr.ifr_ifru.ifru_flags })
        }

        let original = flags_ioctl(port, None)?;
        // A port that is administratively down needs no kick: the driver
        // programs its receive mode afresh when it is opened. And it must
        // not get one: writing back flags read without `IFF_UP` would take
        // the port down again if the platform raised it in between (an HA
        // standby's WAN at failover, say), see `crate::port_wait`.
        if original & libc::IFF_UP as libc::c_short == 0 {
            tracing::info!(
                port,
                "kernel rx-mode kick skipped: the port is administratively down, and its \
                 driver sets its receive mode when it comes up"
            );
            return Ok(());
        }
        let allmulti = libc::IFF_ALLMULTI as libc::c_short;
        flags_ioctl(port, Some(original | allmulti))?;
        // Restore EXACTLY what was read — an operator running with
        // allmulti deliberately on must get it back.
        flags_ioctl(port, Some(original))?;
        tracing::info!(
            port,
            "kernel rx-mode re-asserted (allmulti toggle): the AF re-installs its \
             channel-default MCAM entries for this LMAC"
        );
        Ok(())
    }
}

/// What one pass of the steering audit established.
///
/// Two facts rather than one, because they are independent: a pass can
/// prove drift AND fail to read some of what it was asked about.
/// Returning only the first published a partial answer as a complete
/// one — the caller cleared its "cannot verify" state on any `Ok` — so
/// health reported the confirmed count as current while more drift
/// could have been sitting behind an unreadable location (review
/// finding, the third instance of this shape in this audit).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SteeringAudit {
    /// Rules the current target needs in the NIC that are not there.
    pub missing: Vec<(String, u32)>,
    /// Ledger locations, on ports the target steers, whose rule the NIC
    /// no longer holds intact: read back EMPTY, holding a damaged copy
    /// of a rule the target wants, or holding a rule the last install
    /// proves is somebody else's. Rules that were installed and no
    /// longer divert as installed — what the first-steer hold subtracts
    /// from what the NIC is doing.
    ///
    /// Not `missing` by location. A rule the target asks for that was
    /// never installed has no ledger location, and `missing` names it by
    /// its planned slot — which a re-plan reclaiming our own slots can
    /// put where a rule still installed sits. Read as gone, that slot
    /// made the hold count the installed rule as absent, and hold a
    /// reconcile that only removes (review finding, PR #333).
    pub gone: Vec<(String, u32)>,
    /// Rules the ledger still names on a port the current target does
    /// **not** steer, confirmed still occupying their slot.
    ///
    /// The opposite complaint to `missing`, and the more urgent one: an
    /// operator asked for a port to stop diverting and it has not. The
    /// two are separate counts because they point opposite ways — one
    /// says install, the other says remove — and a single number would
    /// have to pick one story to tell.
    pub stray: Vec<(String, u32)>,
    /// Why the pass was incomplete, if it was. The locations behind it
    /// were neither confirmed present nor confirmed missing, so
    /// `missing` is a floor rather than a count.
    pub unreadable: Option<String>,
    /// `(iface, form)` for every keep rule the pass found present: the
    /// form the NIC actually holds it in, read back, as opposed to the
    /// form a steer meant to install ([`Steering::keep_forms`]). A
    /// queue-0 keep on a port whose driver takes RSS is one an older
    /// daemon installed and no steer has rewritten yet.
    pub keeps_observed: Vec<(String, crate::ntuple::KeepForm)>,
}

impl SteeringAudit {
    /// Everything the target asks for is present and correct, and the
    /// whole of it was read.
    pub fn clean() -> Self {
        Self::default()
    }
}

/// Which side of the tier boundary a successful reconcile left the
/// traffic on.
///
/// Two answers rather than a bare `Ok(())`, because a reconcile against
/// an EMPTY target succeeds by removing everything, and "it worked" is
/// the same word for both outcomes while the consequences are
/// opposites. The executor turns this into the supervisor's
/// acknowledgement, and the supervisor releases VFs and paints health
/// on that acknowledgement — so collapsing the two reported an offload
/// carrying traffic it had just stopped carrying.
///
/// The alternative — `Err` for the empty target, which is what shipped
/// — is what wedged the rollback: a `steer off` whose `unsteer` the NIC
/// refused leaves rules installed and `steered` true, every later
/// convergence re-emits `Action::Steer`, and a `steer` that refuses
/// before reaching its stale-rule removal can never clear them. The
/// module retried a no-op error forever while the rules kept diverting
/// traffic the operator had asked it to stop diverting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SteerOutcome {
    /// Rules are confirmed in the NIC; allowlisted traffic is diverted.
    Steered,
    /// The target asks for no port, and the NIC now holds nothing —
    /// including anything a previous target left behind. Traffic is on
    /// the eBPF tier, and nothing is wanted.
    NothingToSteer,
    /// The first-steer hold kept a steer that would divert more traffic
    /// onto VPP from reaching the NIC (`Core::steer_hold`), in its own
    /// words. NOTHING changed: whatever was diverted stays diverted and
    /// whatever was not stays on the eBPF tier, so this is neither a
    /// success to acknowledge nor a failure to roll back — a refused
    /// reconcile reported as a failure moved a steered port to `Ready`,
    /// and tripped the steered-state alarm, over traffic still on VPP
    /// (review finding, PR #333). Only [`Effects::steer`] produces it;
    /// the NIC seam never does.
    Held(String),
}

/// The MCAM steering seam ([`crate::ntuple::NtupleSteering`] is the
/// real one: ETHTOOL_SRXCLSRLINS, ring_cookie `(vf+1)<<32`, loc
/// budgeting).
///
/// [`Self::steer`] is a **reconcile**, not an append: it makes the NIC
/// match the current target, whatever was there before. That is what
/// the supervisor already assumes when it re-emits `Action::Steer` for
/// a VPP it believes is steered (the UniFi controller wipes classifier
/// state on provisioning, so rules may simply be gone), and it is what
/// lets [`Self::retarget`] change the target under a live port without
/// a second code path.
pub trait Steering {
    /// Reconcile the NIC to the current target. `Ok` means the NIC now
    /// holds exactly what the target asks for — which, for a target
    /// that asks for nothing, means it holds nothing.
    fn steer(&mut self) -> Result<SteerOutcome, String>;
    /// Remove the rules. `Ok` means they are confirmed gone — and only
    /// then, because the supervisor releases VFs on the strength of it.
    fn unsteer(&mut self) -> Result<(), String>;
    /// `(iface, loc)` for every rule believed to be in the NIC right
    /// now, including any that a removal could not clear.
    ///
    /// Read after **every** steer and unsteer, successful or not, and
    /// persisted — see [`IdentityStore::steering_changed`]. A rule that
    /// would not come out is still diverting traffic, so the failure
    /// path is the one that most needs this recorded.
    /// Rules the NIC should be holding for the current target and is
    /// not — both directions: ones the ledger names that are gone or
    /// altered, and ones the target asks for that were never installed
    /// (a restart after the allowlist grew inherits only the old set).
    ///
    /// DETECTION ONLY — it must not repair, and it must not touch the
    /// ledger. A rule can leave the NIC without us: a UniFi
    /// provisioning push, a firmware event, an operator with `ethtool
    /// -N`. Nothing re-emits `Action::Steer` in steady state (only
    /// `VerifyPassed` does, and verify does not recur), so the offload
    /// goes silently partial with health green — measured on the shadow
    /// 2026-08-11, still missing two minutes later with no log line.
    ///
    /// Kept observational on purpose. The traffic is not lost — it falls
    /// back to the eBPF tier, which is where it belongs — so the cost of
    /// a wrong answer here is a misleading health line, not a forwarding
    /// decision. Repair stays the operator's `packetframe reconfigure`,
    /// which reinstalls what is missing because `steer` is a reconcile.
    ///
    /// `Err` means the pass established **nothing** — no count to adopt,
    /// so the caller keeps its previous one. A pass that established
    /// something while failing to read the rest is `Ok` with
    /// [`SteeringAudit::unreadable`] set.
    fn missing_from_nic(&self) -> Result<SteeringAudit, String>;

    fn installed(&self) -> Vec<(String, u32)>;
    /// Every port with keep rules in the ledger, with the form this
    /// process installed them in — RSS, or the queue-0 fallback where
    /// the driver declined RSS — or `None` where they were inherited and
    /// not yet re-installed. What decides the queue-0 IRQ placement
    /// ([`crate::kernel_path`]).
    ///
    /// A default returning nothing because only a seam that installs
    /// keeps has anything to say, and every test double here installs
    /// none. A real seam that forgot it would cost the IRQ placement
    /// and the status line, not a rule left in the NIC — unlike
    /// [`Self::installed_plan`], which is why that one has no default.
    fn keep_forms(&self) -> Vec<crate::ntuple::KeepPort> {
        Vec::new()
    }
    /// `(iface, VF, plan)` the ledger above was last successfully
    /// installed under — empty where nothing has been.
    ///
    /// Persisted next to the ledger on every change, for the half of
    /// removal that locations cannot express: a `Keep` rule's
    /// `ring_cookie` is 0, so only its spec distinguishes it from a
    /// stranger's kernel-delivery rule, and a teardown in another
    /// process has no spec unless this one wrote it down.
    ///
    /// Not a trait default. An implementor that quietly returned
    /// nothing here would leak exemptions exactly as the missing field
    /// did, and silently — the failure this module has already paid for
    /// once with `adopt_installed` shipping with no caller (#127).
    fn installed_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)>;
    /// `(iface, VF, plan)` the next [`Self::steer`] would install — the
    /// target as it stands, after anything held back from it (the IPv6
    /// half while the hand-back path is not ready). Read against
    /// [`Self::installed_plan`] to tell a reconcile that diverts MORE
    /// traffic onto VPP from one that diverts the same or less
    /// ([`crate::steer::adds_diversion`]), which is what decides whether
    /// the first-steer hold applies to it.
    ///
    /// Not a trait default, for the same reason as `installed_plan`: an
    /// implementor answering "nothing" would make every reconcile look
    /// like a pure removal, and a later canary port would be diverted
    /// into a VPP still loading the table.
    fn target_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)>;
    /// Change what steering *should* be, without touching the NIC.
    ///
    /// Deliberately infallible and side-effect-free: it records intent,
    /// and the next `steer`/`unsteer` is what makes the hardware agree.
    /// Splitting it that way keeps one routine — `steer` — responsible
    /// for every rule that ever reaches the NIC, so a reconfigure cannot
    /// grow its own, subtly different, installation path.
    fn retarget(&mut self, targets: Vec<(String, u32, crate::steer::RuleSet)>);
    /// Whether the IPv6 half of the target may be installed: the IPv6
    /// hand-back path is whole ([`crate::handback`]), so router-owned
    /// traffic a v6 diversion takes has a way back to the kernel.
    ///
    /// Intent only, like [`Self::retarget`]: the next `steer` is what
    /// makes the NIC agree. A default no-op because only a seam that
    /// plans IPv6 has anything to withhold — every test double here plans
    /// none — and [`crate::ntuple::NtupleSteering`], which does, starts
    /// withheld, so a forgotten call fails closed: v6 is held back,
    /// never diverted without a way home.
    fn set_v6_ready(&mut self, _ready: bool) {}
    /// Narrow the effective target to the inbound-first steer's ports and
    /// rules ([`crate::steer::inbound_targets`]), or widen it back. Intent
    /// only, like [`Self::retarget`]. Returns whether this seam holds the
    /// narrowed target: the default holds none, so the runtime refuses
    /// the inbound-first steer on a seam that cannot narrow, rather than
    /// steering its whole target early.
    fn set_inbound_only(&mut self, _on: bool) -> bool {
        false
    }
    /// Take out, now, any IPv6 rule the NIC holds while the v6 half is held
    /// back — rules inherited from a previous process that was steering v6
    /// when this one's hand-back path is not ready — leaving every IPv4
    /// rule exactly where it is. Returns how many came out.
    ///
    /// Without it such rules outlive the gate: the target already withholds
    /// v6, so no gate TRANSITION fires, and they keep diverting the router's
    /// own IPv6 into a VPP that cannot hand it back until the adoption's
    /// resync and verify end in a steer. A default no-op for seams that
    /// plan no IPv6, like [`Self::set_v6_ready`].
    fn drop_held_v6(&mut self) -> Result<usize, String> {
        Ok(0)
    }
    /// The member ports that are administratively down
    /// ([`crate::port_wait`]), and the `steer on` ones among them.
    ///
    /// The driver refuses every ntuple ioctl on a port that is down, so
    /// the steering leaves a dark port alone: nothing is installed on it,
    /// nothing it holds is removed or audited, and a target whose only
    /// steering ports are dark is a refusal (the want holds), not
    /// "nothing to steer". Intent only, like [`Self::retarget`]. A
    /// default no-op for seams that touch no NIC.
    fn set_out_of_service(&mut self, _dark: &[String], _waiting_to_steer: &[String]) {}
    /// How many ports the CONFIG asks to steer, whether or not any rule
    /// is installed.
    ///
    /// Distinct from everything else here, which reports what the NIC
    /// holds. The supervisor deliberately never steers a first attach on
    /// its own — `steer on` in the file is the designed staging state
    /// until an operator moves the lever — so without this the health
    /// surface cannot tell "configured off" from "configured on and
    /// waiting", and reports the identical line for both. An operator
    /// who wrote `steer on`, restarted, and read `steer off (staging
    /// state)` has no way to know the config was seen.
    fn configured_ports(&self) -> usize;
}

/// A steering seam that refuses both directions. **Tests only.**
///
/// `bring_up` constructs a [`crate::ntuple::NtupleSteering`]
/// unconditionally — a config with every port `steer off` gets one with
/// an empty port list, not this — so nothing in production reaches it.
/// It is kept because it encodes the rule every stand-in must follow,
/// and a test double that got this wrong would prove the opposite of
/// what it claims: `steer` refusing is obvious, but `unsteer` refusing
/// is the half that matters. `Ok` from unsteer becomes
/// `Event::Unsteered`, which clears `steered` and unblocks
/// `ReleaseResources` — so faking success releases a VF that MCAM rules
/// from a previous run might still be pointing traffic at. Refusing
/// keeps `steered` true and the VF withheld, which is the designed
/// behaviour for "rules exist that we cannot manage".
#[derive(Debug, Default)]
pub struct SteeringUnavailable;

impl Steering for SteeringUnavailable {
    fn configured_ports(&self) -> usize {
        0
    }

    /// Nothing, and truthfully so: this seam refuses every `steer`, so
    /// no plan of its ever reached a NIC.
    fn installed_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
        Vec::new()
    }
    fn target_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
        Vec::new()
    }

    fn steer(&mut self) -> Result<SteerOutcome, String> {
        Err("MCAM steering is unavailable in this runtime; port stays unsteered".into())
    }
    fn unsteer(&mut self) -> Result<(), String> {
        Err("MCAM steering is unavailable in this runtime; cannot confirm rules removed".into())
    }
    fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
        Ok(SteeringAudit::clean())
    }
    fn installed(&self) -> Vec<(String, u32)> {
        Vec::new()
    }
    fn retarget(&mut self, _targets: Vec<(String, u32, crate::steer::RuleSet)>) {}
}

/// Everything both trait views share.
struct Core {
    engine: ConvergenceEngine,
    /// `None` when nothing is supervised: before the first spawn, after
    /// a confirmed exit, or after a clean kill. Kept across `MustLeak`,
    /// because the pidfd is the only way the late exit will ever be
    /// observed.
    process: Option<VppProcess>,
    source: Box<dyn RouteSource>,
    steering: Box<dyn Steering>,
    store: Box<dyn IdentityStore>,
    resources: Box<dyn ResourceRelease>,
    vpp_binary: PathBuf,
    startup_conf: PathBuf,
    /// Where a spawned VPP's stdout and stderr go, one file per start
    /// ([`crate::process::DIAG_DIR_NAME`]); the rendered `runtime-dir`
    /// names the same directory, so a core lands there too. `None`
    /// (harnesses, or a `state-dir` attach did not trust) sends the
    /// output nowhere, as before.
    diagnostics_dir: Option<PathBuf>,
    /// Whether this convergence adopts interfaces VPP already has.
    /// Set by the attach wiring alongside the injected `Adopted` event;
    /// reset to `Fresh` once the process it described is gone.
    attach_mode: crate::attach::AttachMode,
    /// Events produced by completed work, waiting for the loop to
    /// inject them. The verify verdict travels this way: `start_verify`
    /// is an effect, its outcome is an observation of what VPP
    /// answered, and the loop feeds it back through
    /// [`Driver::inject`](crate::driver::Driver::inject) — the same
    /// path every driver test uses.
    pending: Vec<Event>,
    /// The last identity-store failure on a path that could not refuse
    /// (an observed exit is a fact whether or not it can be recorded).
    /// Surfaced for status; never blocks the loop.
    last_store_error: Option<String>,
    /// The completeness gate: may traffic be diverted into the mirror
    /// yet?
    ///
    /// `None` when `require-table-complete off` — the deployment has no
    /// authority to compare against (the shadow has no bird of its own)
    /// and the operator owns the judgement instead.
    completeness: Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
    /// The feed session-liveness handle: whether the BGP/BMP session
    /// that fills the mirror is up RIGHT NOW, written by the session
    /// owner in the fast-path controller. `None` when the wiring has no
    /// second tier or a harness never set one; the small-table release
    /// is then simply off.
    feed_session: Option<std::sync::Arc<packetframe_common::fib::FeedSession>>,
    /// Where each attached process's ports are published for flow export
    /// ([`packetframe_common::sampler_ports`]); `None` in harnesses that
    /// never set one.
    sampler_ports: Option<std::sync::Arc<packetframe_common::sampler_ports::VppSamplerPorts>>,
    /// Why the last drain failed, or `None` if the last one succeeded.
    ///
    /// Recorded here rather than left to the caller because the caller
    /// deliberately throws it away: outside a resync a failed batch is
    /// retried, not escalated, so the driver's steady-state arm has no
    /// event to carry a reason on. Without this the module would degrade
    /// silently — the one shape this phase keeps producing — and the
    /// operator would see a stalled `pending_ops` with nothing saying
    /// why.
    last_drain_error: Option<String>,
    /// `Some` while an adopted reconciliation is deferred, holding the
    /// release gate's state. Set by `start_resync` on every adoption
    /// that has anything to protect; cleared by `drain_batch` when the
    /// gate opens and the work actually begins. While set, the adopted
    /// VPP is left exactly as found — routes intact, and on the steered
    /// stage even its FIB unread — because a diff against a loading
    /// source is ~all withdrawals (drill (d), 2026-08-07), and the dump
    /// itself freezes VPP's workers (drill (d10), 2026-08-09). See
    /// [`DeferredResync`] for the two stages.
    deferred_resync: Option<DeferredResync>,
    /// `Some` while a release of `deferred_resync` walks the table, a
    /// slice a pass ([`ReleaseWalk`]). Begun by the release
    /// (`Core::start_release`); cleared when the walk finishes
    /// (`Core::walk_release`), and with the process or a resync begun
    /// afresh, whose ledger it no longer describes. The deferral stays set
    /// until the walk finishes.
    release_walk: Option<ReleaseWalk>,
    /// `Some` while a FRESH resync is holding `SyncComplete` back until
    /// the completeness authority says the source has converged. Armed
    /// by `start_resync`'s fresh arm when an authority is configured;
    /// cleared by `drain_batch` on release. See [`FreshHold`].
    fresh_hold: Option<FreshHold>,
    /// This convergence's fresh hold was let go by the seeded fresh door
    /// ([`seeded_fresh_door`]), not by the authority. While the door stays
    /// open, the completeness gate at the steer chokepoint
    /// ([`Core::steer_refusal`]) lets the steer through on it too: the
    /// verify that passed was taken on the door's evidence, and the
    /// authority's verdict, `Ineligible` while the upstreams load, would
    /// otherwise refuse the steer that verify was for. Reset with the hold
    /// by `start_resync`.
    seeded_fresh: bool,
    /// `steer-inbound-first`: a fresh load arms the inbound-first steer
    /// when the target has a `direction dst` port.
    inbound_first: bool,
    /// The inbound-first steer of the fresh load in progress
    /// ([`crate::inbound`]). Armed by `start_resync`'s fresh arm; dropped
    /// by every resync begun afresh, by a full steer that lands, and by
    /// `start_verify` when the early steer never landed.
    inbound: Option<crate::inbound::InboundFirst>,
    /// When a fresh hold last asked the completeness authority for a check
    /// ([`FRESH_ASK_FLOOR`]). On the core, not the hold: a resync restarted
    /// by an interruption or a respawned VPP builds a new hold within a
    /// fraction of a second, and a floor kept per hold would let each one
    /// ask again (review finding, PR #438).
    fresh_last_ask: Option<std::time::Instant>,
    /// The kernel rx-mode kick, run per member port after every device
    /// attach. [`NoKick`] until the attach wiring installs
    /// [`AllmultiKick`] on Linux. See [`RxModeKick`] for the incident.
    rx_kick: Box<dyn RxModeKick>,
    /// How the kernel PF's held kicks wait out a kernel mailbox relay
    /// after a pass that opened devices ([`hold_pf_mailbox`]): a thread
    /// sleep, a seam for tests.
    mailbox_sleep: Box<dyn FnMut(Duration)>,
    /// The kernel path exempt traffic takes: queue-0 IRQ placement and
    /// the receive counters ([`crate::kernel_path`]).
    /// [`crate::kernel_path::NoKernelPath`] until the attach wiring
    /// installs the live one on Linux.
    kernel_path: Box<dyn crate::kernel_path::KernelPath>,
    /// Other userland kept off VPP's cores while a fresh VPP loads
    /// ([`crate::fence`]). `None` off Linux, in tests, and where attach
    /// did not install one.
    core_fence: Option<crate::fence::CoreFence>,
    /// While the fence is held over a loading VPP: whether the sending
    /// thread is starved enough to move onto VPP's main core
    /// ([`crate::load_clock::SenderWatch`]). Started on the first pass in
    /// `Syncing`, dropped with the fence and at each spawn.
    sender_watch: Option<crate::load_clock::SenderWatch>,
    /// When a drain last sent routes or had more queued: the sender is
    /// judged starved only across windows the load was moving in, not
    /// while the convergence is interrupted or waits on the source.
    load_progress: Option<std::time::Instant>,
    /// NIC queue IRQs kept off VPP's cores after attach ([`crate::irq_guard`]).
    irq_guard: Option<crate::irq_guard::IrqGuard>,
    /// Member ports' carrier, for the wedge budget ([`crate::link_watch`]).
    link_watch: Option<crate::link_watch::LinkWatch>,
    /// A steered VPP's port queues, read again every few seconds
    /// ([`crate::queue_health::QueueWatch`]).
    queue_watch: crate::queue_health::QueueWatch,
    /// The send queues already reported with a count below zero
    /// ([`crate::queue_health::negative_counts`]), keyed on the VPP's pid
    /// so a fresh VPP reports again: `(pid, device, queue)`.
    negative_reported: std::collections::HashSet<(i32, String, u32)>,
    /// The send-queue errors VPP's NIC library has logged, kept for the
    /// life of the VPP whose pid they carry: a disabled queue stays
    /// disabled, but its interrupt lines can leave the tail of VPP's
    /// output that each scan reads ([`crate::queue_health::remember_sq_errors`]).
    sq_errors: (i32, Vec<crate::queue_health::SqError>),
    /// The member ports' admin state, and the ports out of the ntuple
    /// work while down ([`crate::port_wait`]).
    port_watch: Option<crate::port_wait::PortWatch>,
    /// What the kernel path has been observed doing, per steered port.
    kernel_watch: KernelWatch,
    /// When the NIC was last audited against the steering ledger, and
    /// how many rules it was missing. See [`STEER_AUDIT_EVERY`].
    last_steer_audit: Option<std::time::Instant>,
    /// When the null-drop counter was last sampled over `cli_inband`.
    /// Same real-clock pacing argument as `last_steer_audit`: a
    /// metrics poll, not a supervision deadline.
    last_null_sample: Option<std::time::Instant>,
    /// When bridge-neighbour placement was last refreshed from the FDB
    /// ([`ConvergenceEngine::refresh_placement`]). Real clock, paced by
    /// [`PLACEMENT_EVERY`]: a kernel read, not a supervision deadline.
    last_placement: Option<std::time::Instant>,
    /// The exemption tripwire: kernel paths VPP cannot take that no
    /// `steer-exempt` covers. Installed on Linux whenever steering is
    /// configured at all — the hole it finds opens the moment a port
    /// steers, and an operator wants it named BEFORE that.
    /// The scan runs on its own thread — see [`crate::drift::DriftScanner`]
    /// for why a full route dump must never sit on this loop.
    drift_scanner: Option<crate::drift::DriftScanner>,
    /// Last completed scan's findings, kept across a failed scan (an
    /// unreadable kernel is not evidence the routes went away).
    drift_uncovered: Vec<String>,
    /// How many ROUTES those findings stand for. Tracked beside the
    /// lines because the nexthop-object summary is one line for many
    /// routes, and the gauge must count routes.
    drift_routes: usize,
    /// The scope generation the retained findings were scanned under,
    /// and whether that is still the current one. A million-route
    /// dump takes seconds, so "attached but not yet scanned" is a
    /// real window an operator can steer inside — and an empty
    /// finding list there is not a clean verdict, it is no verdict
    /// (review finding).
    drift_result_gen: Option<u64>,
    /// A scanner exists and has not yet reported on the CURRENT
    /// scope. False when no scanner is installed — nothing to wait
    /// for — and false once a current-generation verdict lands.
    drift_pending: bool,
    /// A drift scope the config asked for that the NIC has not taken
    /// yet.
    ///
    /// Staged rather than applied, because the scan judges what the
    /// NIC is BELIEVED TO HOLD and a reconfigure's rules do not reach
    /// it until a steer succeeds. Committing at request time hid a
    /// path whose exemption had been refused; committing only on the
    /// synchronous success then missed the OTHER door — a first steer
    /// deferred by the FIB gate is retried automatically by the
    /// driver, installs the new rules with nobody replaying the
    /// request, and would have left the watcher on the old exemptions
    /// (both review findings). It is committed at the places every
    /// steering action goes through, whichever path asked for it.
    pending_drift_scope: Option<crate::drift::DriftScope>,
    /// The IPv6 half of the tripwire, retained by the same rules as the
    /// v4 fields above — see [`crate::drift::V6DriftState`].
    drift_v6: crate::drift::V6DriftState,
    /// The `drift-accept6` set, read each time a v6 verdict lands. The
    /// module's handle, so a reload reaches it without this loop — see
    /// [`crate::drift::DriftAccepts6`] for why it is not in the scope.
    drift_accepts6: std::sync::Arc<crate::drift::DriftAccepts6>,
    /// The `unresolvable-accept6` set, handed to the engine each time
    /// status is read and before the unresolvable routes are logged
    /// ([`Core::sync_unresolvable_accepts6`]). The module's handle, so a
    /// reload reaches it without this loop — see
    /// [`crate::engine::UnresolvableAccepts6`].
    unresolvable_accepts6: std::sync::Arc<crate::engine::UnresolvableAccepts6>,
    /// The exchange LANs as the loader last published them (neigh-snoop's
    /// `ix-mode` bridges' v4 `prefix` lines), handed to the engine at the
    /// same points as the accept set ([`Core::sync_ix_nets`]). `None`
    /// under `unresolvable-ix block`, or with no `ix-mode` bridge wiring.
    ix_nets: Option<std::sync::Arc<packetframe_common::fib::SharedPrefixes>>,
    /// Set when a steering change failed PARTWAY and left rules on
    /// the NIC, so neither the old exemption set nor the new one
    /// describes what is installed.
    ///
    /// `NtupleSteering::steer` rolls back a partial install, and a
    /// rollback that itself fails deliberately keeps those rules in
    /// the ledger — they are still diverting traffic. The scope gate
    /// is `is_ok()`, so the watcher stayed on the old exemptions
    /// while a surviving divert rule blackholed a prefix the
    /// reconfigure had just unexempted (review finding). There is no
    /// correct set to adopt in that state, so the scan says it does
    /// not know rather than answering from either one.
    drift_scope_stale: Option<String>,
    /// Why the last scan could not read the kernel, if it could not.
    ///
    /// Its own field for the same reason `steer_audit_error` is: a
    /// check that cannot run must not be indistinguishable from one
    /// that ran and found nothing. Without it a permanently broken
    /// netlink read published an empty finding list, no health row and
    /// a zero gauge — the newest safety check presenting as clean
    /// while blind, which is the shape it exists to catch (review
    /// finding). Same rule as the null-drop gauge's absent-not-zero.
    drift_unreadable: Option<String>,
    /// How long the latest finished drift scan took, in ms — whatever its
    /// verdict and whichever scope it judged: the kernel paid for it
    /// either way. `None` until one finishes.
    drift_scan_ms: Option<u64>,
    steer_missing: usize,
    /// The ledger locations the last audit found emptied or damaged —
    /// `(iface, loc)` from [`SteeringAudit::gone`], never a planned slot
    /// — kept for the first-steer hold: a rule wiped out of band is not
    /// diverting, so re-asserting it diverts traffic anew and is judged
    /// as an addition ([`Core::expands_diversion`]). Retained across an
    /// unreadable pass like the count; cleared when the ledger is, and
    /// whenever a steer moves the ledger (`record_steering`), since the
    /// slots it names were just re-written and the next audit is due at
    /// once.
    steer_gone_at: Vec<(String, u32)>,
    /// Rules still steering a port the config asks to leave unsteered,
    /// as of the last audit. Its own count because it points the other
    /// way: `steer_missing` says install, this says remove.
    steer_stray: usize,
    /// The `at` of the FIRST sample in the current unbroken run of
    /// readings that blamed the AUTHORITY, or `None` when the last
    /// reading did not.
    ///
    /// The runtime's only piece of history about the authority, and it
    /// exists because one sample cannot establish the thing the health
    /// line escalates on. `CompletenessReport` carries two counts taken
    /// a moment apart, and a bulk withdrawal landing in that moment
    /// reads as "the authority is measuring a different table" — which
    /// sends an operator to restart a daemon. A fault that is real is
    /// still there when the next report measures both counts again; one
    /// made by the clock is not. See [`track_authority_fault`].
    ///
    /// Updated on the tick path (`drain_batch`), next to the
    /// `authority_current` call whose answer it qualifies, because that
    /// is the only place that runs every tick of a deferral. `status()`
    /// reads it and does not advance it — a health surface that is
    /// polled irregularly, or never, must not be what decides whether a
    /// fault has persisted.
    authority_fault_since: Option<std::time::Instant>,
    /// Why the last audit could not read the NIC, if it could not.
    ///
    /// Kept apart from `steer_missing` because they answer different
    /// questions: that one is "how many are gone", this one is "the
    /// answer is not known". Collapsing them let a NIC that stopped
    /// answering keep publishing the last clean count, so steering read
    /// Healthy while drift had become undetectable (review finding).
    steer_audit_error: Option<String>,
    /// The previous process's preserved route ledger, handed over by the
    /// attach wiring with every identity check already passed, and not
    /// yet checked against VPP. `start_resync` consumes it — seeding the
    /// engine's ledger, or discarding it with the reason — before
    /// anything reads or changes VPP's FIB. Kept across a resync start
    /// that lost the API, so the resumed step decides it instead.
    preserved: Option<crate::ledger_record::LedgerRecord>,
    /// The seed the engine's ledger holds from a preserved record, while
    /// that seed is still unverified by this process. Set by
    /// `start_resync`; cleared by the verify that judges it (either way),
    /// by the pre-diff re-check disproving it, and by the process going
    /// away. While set, verify compares paths too, and a disagreement is
    /// [`Event::PreservedLedgerRejected`] rather than a teardown.
    seeded: Option<Seed>,
    /// How long the last `drain_batch` took on the real clock. See
    /// [`Observe::last_drain_took`].
    last_drain_took: Duration,
    /// How long the slowest adopted FIB dump took, on the real clock — the
    /// observed half of the convergence budget
    /// ([`crate::supervisor::convergence_budget`]). Survives the process:
    /// it describes this host and this table, not one VPP.
    last_dump_took: Option<Duration>,
    /// The IPv6 hand-back path's readiness as last handed to the steering
    /// ([`Steering::set_v6_ready`]) — the gate on the v6 half of steering.
    /// A change is what re-steers ([`Core::service_handback`]). Now the
    /// AND of the hand-back path's readiness and [`Core::v6_table`].
    v6_gate: bool,
    /// The hand-back path's readiness as last seen, for its own
    /// `handback_ready` / `handback_held_back` events, which say nothing
    /// about the IPv6 table.
    handback_seen: bool,
    /// The IPv6 table's gate on the v6 half of steering ([`V6TableGate`]).
    v6_table: V6TableGate,
    /// When an IPv6 table check last ran without deciding.
    v6_checked_at: Option<std::time::Instant>,
    /// A fresh convergence that finishes once IPv4 is in: VPP holds every
    /// IPv4 route and neighbour change the source has, while IPv6 keeps
    /// loading behind it ([`V6TableGate`]). Armed by `start_resync`'s
    /// fresh arm when VPP carries IPv6; cleared by `start_verify`.
    v4_first: bool,
    /// When a steer landed IPv4 with the configured v6 half held back by
    /// the IPv6 table, for `v6_half_steered`'s `gap_ms`. Cleared when the
    /// v6 half follows, and with the process.
    v4_only_steered_at: Option<std::time::Instant>,
    /// When a verdict the table has outgrown is re-run
    /// ([`crate::verify::ReverifySchedule`], [`Observe::poll_reverify`]).
    reverify: crate::verify::ReverifySchedule,
    /// A re-run verdict the loop has not picked up yet
    /// ([`Runtime::take_refreshed_verify`]). Handed over rather than read
    /// off the engine because the loop stamps its own clock on every
    /// completed verdict, and a verdict it never hears about would be
    /// reported with the previous one's age.
    refreshed_verify: Option<crate::verify::VerifyOutcome>,
    /// The named unresolvable routes as last written to the event log
    /// ([`UnresolvableLog`]).
    unresolvable_log: UnresolvableLog,
    /// The same for the next hops routes wait on at an exchange, paced
    /// the same way (only its first list is used).
    ix_waiting_log: UnresolvableLog,
}

/// How often, at most, a changed set of named unresolvable routes is
/// written to the event log ([`UnresolvableLog`]).
pub const UNRESOLVABLE_LOG_EVERY: Duration = Duration::from_secs(60);

/// When the named unresolvable routes go to the event log: once per
/// change of the set, never per tick, and at most once per
/// [`UNRESOLVABLE_LOG_EVERY`] — a route flapping between unresolvable
/// and resolved must not own the log. A change inside the window is not
/// lost: it is what the next write says, once the window has passed.
/// The status rows carry the live list regardless.
#[derive(Debug, Default)]
pub struct UnresolvableLog {
    written: (Vec<String>, Vec<String>, Vec<String>),
    at: Option<std::time::Instant>,
}

impl UnresolvableLog {
    /// Whether `(v4, v6, v6_accepted)` should be written now. A `true`
    /// records it as written. A route moving between `v6` and
    /// `v6_accepted` — an accept added or dropped — is a change.
    pub fn due(
        &mut self,
        now: std::time::Instant,
        v4: &[String],
        v6: &[String],
        v6_accepted: &[String],
    ) -> bool {
        if self.written.0 == v4 && self.written.1 == v6 && self.written.2 == v6_accepted {
            return false;
        }
        if self
            .at
            .is_some_and(|t| now.duration_since(t) < UNRESOLVABLE_LOG_EVERY)
        {
            return false;
        }
        self.written = (v4.to_vec(), v6.to_vec(), v6_accepted.to_vec());
        self.at = Some(now);
        true
    }
}

/// The loaded-and-quiet release gate, shared by both deferral stages.
/// See [`ADOPTED_SOURCE_FLOOR_DIVISOR`] for why the floor and the
/// quiescence are BOTH load-bearing.
#[derive(Debug, Clone, Copy)]
struct SourceGate {
    /// Minimum source size before quiescence even counts.
    floor: u64,
    /// The source's change counter at the previous check, for the
    /// activity rate. The COUNTER, not the table size: net size hides
    /// balanced churn and reads a shrinking source as quiet.
    last_seq: u64,
    /// The session pulse counter at the previous check. Tracked
    /// SEPARATELY from `last_seq` so the activity rate is the MAX of
    /// the two deltas, never their sum: a changed route bumps both
    /// counters (the tee mutates the mirror AND its element pulses),
    /// and summing recorded two units per route — steady churn at
    /// half the quiet threshold read as at-threshold and held the
    /// gate forever (review finding). Max counts a changed element
    /// once, and still catches what each counter alone misses:
    /// reannouncements pulse without mutating, local-state churn
    /// mutates without pulsing.
    last_pulses: u64,
    /// When the counters were observed. `None` until the first check —
    /// a rate needs two observations.
    last_check: Option<std::time::Instant>,
    /// Since when the source has stayed below the quiet rate, or `None`
    /// while it is loading. Release requires this to have lasted
    /// [`SOURCE_QUIET_FOR`].
    quiet_since: Option<std::time::Instant>,
    /// Since when the RATE alone has been quiet, floor ignored. The
    /// pre-dump stage's alternate releases need quiet that the floor
    /// cannot veto — they exist precisely for tables the floor is
    /// wrong about.
    rate_quiet_since: Option<std::time::Instant>,
}

/// One tick's reading of the source, taken by the caller and handed to
/// [`SourceGate::observe`] whole — the gate consumes a consistent
/// snapshot, and the observe signature stays within reason.
#[derive(Debug, Clone, Copy)]
struct SourceSample {
    have: u64,
    seq: u64,
    pulses: u64,
    live: bool,
}

/// What one gate observation saw. `released` is the coupled
/// floor-plus-quiescence verdict both stages share; the other fields
/// serve the pre-dump stage's alternate releases, which must work
/// exactly where the floor does not.
#[derive(Debug, Clone, Copy)]
struct GateView {
    released: bool,
    /// How long the rate alone has been quiet, floor ignored.
    rate_quiet_for: Option<Duration>,
}

impl SourceGate {
    fn new(floor: u64, seq_baseline: u64) -> Self {
        Self {
            floor,
            last_seq: seq_baseline,
            last_pulses: 0,
            last_check: None,
            quiet_since: None,
            rate_quiet_since: None,
        }
    }

    /// One paced observation; `true` once loaded-and-quiet has held for
    /// [`SOURCE_QUIET_FOR`]. Both gates, in order: below the floor
    /// nothing else matters, and above it only quiet SUSTAINED FOR A
    /// DURATION counts — a loading feed passes through the floor by
    /// construction (the floor-only version withdrew half a live table,
    /// 2026-08-08), and "quiet" is a rate over elapsed time, never a
    /// per-call delta: the production loop caps its sleeps at 50 ms, so
    /// a per-call threshold shrinks with cadence until a full-speed
    /// reload classifies as quiet.
    /// `live` conditions BOTH quiet trackers: quiet accumulated while
    /// the feed was down is not evidence of anything — a dead session
    /// is perfectly quiet — and without the reset, the first OPEN or
    /// BMP frame after an outage would release instantly on stale
    /// quiet, before the fresh session had streamed a single route
    /// (review finding). Rebaselining continuously while down also
    /// covers the up-transition: the clock starts from the moment
    /// liveness returns.
    /// Forget every piece of quiet evidence and restart the rate
    /// baseline at `seq_now`. Called when a validation OUTSIDE the
    /// gate rejects what the gate released — the post-dump churn
    /// check — because reinserting an unchanged gate let the very
    /// next tick average the rejected burst below the rate, keep the
    /// pre-dump `quiet_since`, and re-release immediately: the
    /// rejection undone one tick later (review finding). After this,
    /// the source must establish a fresh sustained quiet interval.
    fn rebaseline(&mut self, seq_now: u64, pulses_now: u64) {
        self.last_seq = seq_now;
        self.last_pulses = pulses_now;
        self.last_check = None;
        self.quiet_since = None;
        self.rate_quiet_since = None;
    }

    /// `quiet_rate` is supplied per observation, not stored, because
    /// the honest basis DIFFERS by stage and time: the diff stage
    /// scales it to the dumped table it protects, while the pre-dump
    /// stage must scale it to the mirror AS OBSERVED — a
    /// capacity-scaled rate let a 16M sizing call a steady 10k/s
    /// reload quiet and release mid-load at the floor (review
    /// finding). A rate frozen at construction cannot track a mirror
    /// that is still growing.
    fn observe(
        &mut self,
        now: std::time::Instant,
        sample: SourceSample,
        quiet_rate: u64,
        quiet_for: Duration,
    ) -> GateView {
        let SourceSample {
            have,
            seq,
            pulses,
            live,
        } = sample;
        let activity_per_sec = match self.last_check {
            // A rate needs two observations; the first check only
            // baselines, and reports as loading — which a source
            // this young almost certainly is.
            None => u64::MAX,
            Some(prev) => {
                let ms = now.duration_since(prev).as_millis().max(1) as u64;
                let mirror_delta = seq.saturating_sub(self.last_seq);
                let pulse_delta = pulses.saturating_sub(self.last_pulses);
                // ROUNDED UP, so activity can never divide away. Ticks
                // are not pinned to one second, and truncating integer
                // division turned one pulse over two seconds into a
                // rate of ZERO — which the unattested posture, whose
                // quiet_rate IS zero to demand literal silence, then
                // accepted as quiet and let the five-second clock run
                // through actual stream activity (review finding).
                // Overstating by at most 1/s is free against every
                // mirror-scaled rate and is the safe direction anyway.
                mirror_delta
                    .max(pulse_delta)
                    .saturating_mul(1_000)
                    .div_ceil(ms)
            }
        };
        let rate_quiet = live && activity_per_sec <= quiet_rate;
        if !rate_quiet {
            self.rate_quiet_since = None;
        } else if self.rate_quiet_since.is_none() {
            self.rate_quiet_since = Some(now);
        }
        let still_loading = have < self.floor || !rate_quiet;
        if still_loading {
            self.quiet_since = None;
        } else if self.quiet_since.is_none() {
            self.quiet_since = Some(now);
        }
        let released = self
            .quiet_since
            .is_some_and(|since| now.duration_since(since) >= quiet_for);
        self.last_seq = seq;
        self.last_pulses = pulses;
        self.last_check = Some(now);
        GateView {
            released,
            rate_quiet_for: self.rate_quiet_since.map(|s| now.duration_since(s)),
        }
    }
}

/// Which direction the deferral last asked the supervisor to move
/// steering. See `DeferredResync::AwaitingFallback::last_request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SteerRequest {
    Settle,
    Revoke,
}

/// Armed by a FRESH `start_resync` when a completeness authority is
/// configured (`require-table-complete on`). While armed, an idle
/// drain during the resync reports [`crate::driver::Drain::AwaitingSource`]
/// instead of `Idle`, so `SyncComplete` cannot fire — and the single
/// verify runs over the full table rather than over whatever had
/// trickled in when the pending map first went momentarily empty.
///
/// Why this exists: on a fresh attach the feed connects AFTER the
/// module (bird dials the passive listener), so the first idle drain
/// lands ~1 s after spawn with the mirror holding only the local seeds
/// the tee excludes. Verify then sampled nothing, and the old verdict
/// mapping tore VPP down for it — seven kill-respawn cycles in 31 s on
/// the primary (w7, 2026-08-13), the first BEFORE bird's session had
/// even opened, each respawn re-running the octeon driver's port start
/// against the shared LMAC and blacking out the switch0 bridge. The
/// adopted paths already defer behind [`SourceGate`]s for exactly this
/// reason; this is the fresh path's equivalent, minus the floor
/// machinery an empty dataplane does not need — installs keep
/// trickling in while the hold is armed, so convergence overlaps the
/// dump instead of following it.
///
/// Release needs the authority's CURRENT word (`authority_current`,
/// the same helper the adopted release consults) AND a drained source
/// backlog — the mirror-vs-bird comparison cannot see updates the feed
/// still holds (`Core::behind`'s doc describes that gap). With no
/// authority configured there is nothing honest to wait for, the hold
/// is never armed, and `Verdict::event`'s `VerifyIncomplete` arm is
/// the backstop. Over a whole route-ledger seed, the same drained backlog
/// with the authority's only objection being upstreams still loading
/// releases it too ([`seeded_fresh_door`]).
struct FreshHold {
    /// One log line per hold, not one per tick.
    announced: bool,
    /// When the fresh resync began, for the release event's `load_ms`:
    /// how long a fresh VPP took from its first route to holding the
    /// whole table, the longest step between a start and steering.
    began: std::time::Instant,
    /// VPP's main thread and the sending thread, on CPU and waiting for
    /// one, from the same start: the release event says which side the
    /// load's time went to ([`crate::load_clock`]).
    clock: crate::load_clock::LoadClock,
    /// How long VPP has held everything the mirror did while the hold
    /// waited on the route source or its authority (a seed's replay, a
    /// feed still dumping): from each idle drain with nothing queued in
    /// the source to the next drain that had routes to send. The release
    /// event's `source_wait_ms`; the rest of `load_ms` is VPP's load
    /// itself.
    source_wait: std::time::Duration,
    /// Since when the drain has been idle with nothing queued, while it is.
    idle_since: Option<std::time::Instant>,
    /// The engine's [`api_wait`](crate::engine::ConvergenceEngine::api_wait)
    /// when the load began: the release event's `api_wait_ms` is what the
    /// sender spent in VPP's socket since, writing requests and waiting
    /// for the replies.
    api_wait_at: std::time::Duration,
    /// Wall time inside the drain since the load began, for the release
    /// event's `drain_ms`. The rest of `load_ms` the loop spent elsewhere:
    /// its other per-tick work, and asleep between ticks.
    drained: std::time::Duration,
    /// The core the starved sender was moved onto and when
    /// ([`crate::fence`]), for the release event's `sender_core` and
    /// `sender_moved_ms`.
    sender_moved: Option<(u16, std::time::Instant)>,
    /// The route source's change sequence when the authority was last
    /// asked for a check ([`FRESH_ASK_FLOOR`]): a mirror that has not
    /// changed since gives a second check nothing new to say.
    asked_at_seq: Option<u64>,
    /// How many times this hold asked, for the release event's
    /// `authority_asked`. When the last ask was is `Core::fresh_last_ask`,
    /// which outlives the hold.
    asks: u32,
}

/// The least time between two checks a fresh hold asks the completeness
/// authority for ([`packetframe_common::fib::TableCompleteness::request_check`]).
///
/// The hold asks when VPP holds everything the mirror does and the source
/// has nothing queued: the authority's next word is then the only thing
/// left to wait for, and at its interval (30 s to 5 minutes) that word can
/// arrive long after the table did. Once per state of the mirror (its
/// change sequence), because a mirror with nothing new in it gives a
/// second check nothing new to say, and a feed trickling routes no faster
/// than VPP takes them leaves every pass idle, so "a new idle stretch"
/// would never come round again for its last routes (review finding,
/// PR #438). Never more often than this, because a check is not free
/// (FRR's count walks its whole table) and such a feed changes the mirror
/// on every pass.
const FRESH_ASK_FLOOR: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether a fresh hold asks the authority for a check now: VPP holds the
/// mirror and the source has nothing queued (`waiting`), the hold is not
/// released by this pass, the mirror has changed since the last ask
/// (`changed`: its change sequence moved, or there was none), and the
/// last ask is at least [`FRESH_ASK_FLOOR`] old.
fn fresh_hold_asks(
    waiting: bool,
    released: bool,
    changed: bool,
    last_ask: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    waiting
        && !released
        && changed
        && last_ask.is_none_or(|t| now.saturating_duration_since(t) >= FRESH_ASK_FLOOR)
}

/// The IPv6 table's gate on the IPv6 half of steering: shut while a fresh
/// VPP loads its IPv6 table, open once that table is in and has passed a
/// check of its own.
///
/// **Why there is one.** A fresh VPP takes IPv4 first (both pending maps
/// order every IPv4 prefix before every IPv6 one), but the convergence
/// used to wait for the whole drain, IPv6 included, before verify and the
/// first steer: ~260k IPv6 routes after ~1.1M IPv4 on the reference
/// deployment, about a fifth of the load, during which IPv4 could have
/// been steered. Now a fresh convergence finishes once IPv4 is in
/// ([`Core::v4_first`]), and this gate keeps IPv6 off VPP until its own
/// table is: a v6 diversion into a partial v6 table drops whatever VPP
/// does not hold yet. It sits beside the hand-back gate, through the same
/// `Steering::set_v6_ready`, so the v6 half goes in by the re-steer that
/// gate already makes when it opens, from `Steered`, with no lever move.
///
/// Shut only by a fresh convergence that carries IPv6; open for an
/// adopted VPP (its table is already there) and with `v6 off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V6TableGate {
    Open,
    /// Since when, and why.
    Held {
        since: std::time::Instant,
        why: V6Held,
    },
}

/// Why the IPv6 table gate holds ([`V6TableGate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V6Held {
    /// IPv6 routes are still owed to VPP or in flight, or its check has
    /// not passed yet. Waits as long as the load takes: a load that stops
    /// moving is the drain's fault to report, not this gate's.
    Loading,
    /// Loaded and checked, but known to be missing routes
    /// ([`Core::v6_unresolvable`]: unresolvable, withheld, refused by VPP,
    /// or link-local only; review findings, PR #443). Held for at most
    /// [`V6_UNRESOLVABLE_GRACE`] from `since`, then let in with them, as
    /// the v6 half always was before this gate: a next hop that never
    /// resolves, or a pool sized too small, must not keep every IPv6 flow
    /// off VPP, and both stay named on `fib-v6`. IPv6 work owed again sends
    /// it back to `Loading`, and a new check.
    Incomplete { since: std::time::Instant },
    /// The check found VPP disagreeing with the ledger on IPv6 probes.
    /// Held until a rebuild (a VPP restart, which loads afresh): a re-run
    /// draws a new sample that can simply miss the route it disagreed on.
    Mismatch { probes: u64 },
}

/// How long unresolvable IPv6 routes hold the v6 half back once the table
/// is otherwise in ([`V6Held::Incomplete`]). Long enough for the next
/// hops a fresh start has not resolved yet (a neighbour the snooper seeds,
/// a peer still coming up): IPv4's took six minutes on the reference
/// deployment on 2026-11-28.
const V6_UNRESOLVABLE_GRACE: std::time::Duration = std::time::Duration::from_secs(600);

/// The least time between two IPv6 table checks that could not decide.
const V6_CHECK_RETRY: std::time::Duration = std::time::Duration::from_secs(10);

/// What an IPv6 table check found ([`V6TableGate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V6Check {
    /// Every IPv6 probe matched, or there is no IPv6 table to probe.
    Matched,
    Mismatched(u64),
    /// Nothing decided: the probes could not be drawn or VPP did not answer.
    Inconclusive,
}

impl V6Check {
    /// The IPv6 half of a verify's outcome. `None` (the family is not
    /// carried) and an empty table are `Matched`: there is nothing a v6
    /// diversion could miss that holding it back would save.
    fn of(v6: Option<&crate::verify::FamilyVerify>) -> Self {
        match v6 {
            None => V6Check::Matched,
            Some(f) if !f.mismatches.is_empty() => V6Check::Mismatched(f.mismatches.len() as u64),
            Some(f) if f.sampled == 0 && f.table > 0 => V6Check::Inconclusive,
            Some(_) => V6Check::Matched,
        }
    }
}

/// How the IPv6 table gate opened, for `v6_table_ready`'s `admitted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V6Admitted {
    /// Loaded, checked, nothing unresolvable.
    Checked,
    /// Loaded and checked; its last unresolvable routes then resolved.
    Resolved,
    /// Loaded and checked; let in after [`V6_UNRESOLVABLE_GRACE`] with
    /// unresolvable routes still in it.
    Grace,
}

impl V6Admitted {
    fn as_str(self) -> &'static str {
        match self {
            V6Admitted::Checked => "checked",
            V6Admitted::Resolved => "resolved",
            V6Admitted::Grace => "incomplete-grace",
        }
    }
}

/// The IPv6 table gate's next state, judged on a tick whose drain proved
/// the engine idle. `loaded`: nothing IPv6 owed to VPP or in flight;
/// `check`: what the check the caller ran found, `Some` only when it ran
/// one (held `Loading` and loaded); `unresolvable`: IPv6 routes no
/// `unresolvable-accept6` names. Returns the new reason to hold, or how it
/// opened.
fn v6_gate_next(
    why: V6Held,
    loaded: bool,
    check: Option<V6Check>,
    unresolvable: u64,
    now: std::time::Instant,
) -> Result<V6Held, V6Admitted> {
    match why {
        V6Held::Loading if !loaded => Ok(V6Held::Loading),
        V6Held::Loading => match check {
            None | Some(V6Check::Inconclusive) => Ok(V6Held::Loading),
            Some(V6Check::Mismatched(probes)) => Ok(V6Held::Mismatch { probes }),
            Some(V6Check::Matched) if unresolvable == 0 => Err(V6Admitted::Checked),
            Some(V6Check::Matched) => Ok(V6Held::Incomplete { since: now }),
        },
        // The table got busy again (a reload while the grace runs): it is
        // loading, and is checked afresh once it is in (review finding,
        // PR #443).
        V6Held::Incomplete { .. } if !loaded => Ok(V6Held::Loading),
        V6Held::Incomplete { .. } if unresolvable == 0 => Err(V6Admitted::Resolved),
        V6Held::Incomplete { since }
            if now.saturating_duration_since(since) >= V6_UNRESOLVABLE_GRACE =>
        {
            Err(V6Admitted::Grace)
        }
        held @ (V6Held::Incomplete { .. } | V6Held::Mismatch { .. }) => Ok(held),
    }
}

impl V6TableGate {
    fn is_open(&self) -> bool {
        matches!(self, V6TableGate::Open)
    }

    /// Why the v6 half is held, for status and events; `None` when open.
    fn describe(&self, unresolvable: u64, now: std::time::Instant) -> Option<String> {
        let V6TableGate::Held { why, .. } = self else {
            return None;
        };
        Some(match why {
            V6Held::Loading => "loading".to_string(),
            V6Held::Incomplete { since } => format!(
                "{unresolvable} route(s) missing (see fib-v6); let in anyway in {}s",
                V6_UNRESOLVABLE_GRACE
                    .saturating_sub(now.saturating_duration_since(*since))
                    .as_secs()
            ),
            V6Held::Mismatch { probes } => format!(
                "verify found {probes} mismatched probe(s); a VPP restart rebuilds the table"
            ),
        })
    }

    /// The reason as a short word, for events: `loading`,
    /// `unresolvable`, `mismatch`; `None` when open.
    fn reason(&self) -> Option<&'static str> {
        match self {
            V6TableGate::Open => None,
            V6TableGate::Held { why, .. } => Some(match why {
                V6Held::Loading => "loading",
                V6Held::Incomplete { .. } => "incomplete",
                V6Held::Mismatch { .. } => "mismatch",
            }),
        }
    }
}

/// The loaded-and-quiet release of a STEERED adopted stage, with the feed
/// session's epoch bookkeeping that goes with it. Shared by the pre-dump
/// stage and the preserved-ledger diff, because both hold a diff back
/// from a VPP that is carrying traffic, and a release that is good enough
/// for one is exactly as good for the other. See `Core::read_fallback`.
#[derive(Debug, Clone, Copy)]
struct FeedGate {
    gate: SourceGate,
    /// The feed session's epoch count at the FIRST live
    /// observation of this deferral — `None` until the session has
    /// been seen up. A later epoch advance means the session went
    /// down and up again underneath us: the world may have been
    /// reloaded, a cached authority report cannot attest that
    /// routes belong to the current stream (review finding), and
    /// the deferral is `demoted` until the new epoch's GC.
    /// Baselined at first-up rather than at creation
    /// because the deferral is normally created BEFORE the feed
    /// connects — counting the initial raise as a flap demoted
    /// every ordinary release (caught by the completeness test
    /// before it shipped).
    epoch: Option<u64>,
    /// True while this deferral's attestation is demoted by a
    /// session flap it has observed.
    ///
    /// The demotion has to be revocable or it is a wedge, not a
    /// safeguard. Latching `flapped` forever meant a single ordinary
    /// session bounce (bird restart, hold-timer expiry) permanently
    /// disabled the completeness door: a below-floor authoritative
    /// deployment could then never release at all, and an
    /// above-floor churning one fell to the zero-rate posture it
    /// never satisfies (review finding). So the demotion lasts
    /// exactly until the feed session reports the new epoch
    /// reconciled, at which point the epoch re-baselines and the
    /// attested path returns. A report taken after the flap is NOT
    /// enough: the checker compares counts, and a reannouncement
    /// still carrying the previous session's unseen routes keeps
    /// them aligned (see `read_fallback`). Nor does a demoted
    /// deferral release on quiet: it needs that same reconciliation
    /// ([`completion_evidence`]), so it waits for the GC either way.
    demoted: bool,
}

impl FeedGate {
    fn new(floor: u64, seq_baseline: u64) -> Self {
        Self {
            gate: SourceGate::new(floor, seq_baseline),
            epoch: None,
            demoted: false,
        }
    }

    /// The authority's word counts for this deferral: one is configured
    /// and no flap has demoted it.
    fn attested(&self, authority_configured: bool) -> bool {
        authority_configured && !self.demoted
    }

    /// The feed session is up and this deferral's floor door waits for
    /// it to reconcile its current epoch ([`completion_evidence`]): the
    /// route source's InitiationComplete is what is outstanding. For the
    /// status row.
    fn awaits_reconciliation(
        &self,
        authority_configured: bool,
        liveness: Option<packetframe_common::fib::FeedLiveness>,
    ) -> bool {
        liveness.is_some_and(|l| l.up)
            && !completion_evidence(self.attested(authority_configured), liveness)
    }
}

/// A ledger seeded from a preserved record, and what it was checked
/// against when it was seeded.
#[derive(Debug, Clone)]
struct Seed {
    /// How many routes it seeded.
    routes: u64,
    /// Of those, the IPv4 and the IPv6 routes: the adopted table, per
    /// family, that the steered seeded diff's guard measures each family's
    /// diff against (`seeded_diff_refusal`).
    routes_v4: u64,
    routes_v6: u64,
    /// VPP's per-length route counts as they stood when the seed was
    /// accepted — equal to the preserving stop's. Kept because the diff
    /// can wait minutes for the source after that check, and a route
    /// another client adds or removes in that window is one the seed
    /// knows nothing about: never withdrawn by the diff, and never
    /// sampled by verify, which probes only ledger entries (review
    /// finding). So the counts are read again immediately before the
    /// deferred diff is released — see `Core::seed_still_holds`.
    fingerprint: crate::ledger_record::FibFingerprint,
}

/// Why VPP's current route counts (`now`, `None` if unreadable) do not
/// vouch for a ledger checked against `expected`, or `None` if they do.
/// One wording for the check at seeding and the re-check before the diff.
fn fingerprint_refusal(
    now: Option<&crate::ledger_record::FibFingerprint>,
    expected: &crate::ledger_record::FibFingerprint,
) -> Option<String> {
    match now {
        None => Some(
            "VPP's `show ip fib summary` could not be read, so whether anything changed its \
             FIB cannot be established"
                .to_string(),
        ),
        Some(now) if now != expected => {
            let recorded = &expected.counts;
            let first = now
                .counts
                .iter()
                .chain(recorded.iter())
                .find(|c| !recorded.contains(c) || !now.counts.contains(c))
                .map(|(t, l, n)| format!("{t} /{l} = {n}"))
                .unwrap_or_default();
            Some(format!(
                "VPP's route counts no longer match the preserved ledger's (first difference: \
                 {first}) — something added or removed routes"
            ))
        }
        Some(_) => None,
    }
}

/// What one paced look at the fallback tier found. See
/// `Core::read_fallback`.
#[derive(Debug, Clone, Copy)]
struct FallbackReading {
    /// Loaded, quiet and not vetoed: an adopted diff may run.
    released: bool,
    /// The feed session is up right now.
    live: bool,
    /// The completeness authority's current word is NO.
    veto: bool,
    /// The seeded-mirror door's legs hold
    /// ([`seeded_mirror_releases_diff`]), judged from the same session
    /// observation as everything else here. Not a release by itself: the
    /// stage decides what the door may open (`AwaitingSeededDiff` only
    /// after its guard, `AwaitingFallback` only when handed over by it).
    seeded_door: bool,
}

/// What a deferred adopted reconciliation is waiting for.
// The shared prefix IS the meaning — every variant is a wait — and the
// names are what the logs, health text and review history call them.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy)]
enum DeferredResync {
    /// A STEERED adoption: even the FIB DUMP is deferred. VPP processes
    /// `ip_route_dump` with every worker parked in barrier sync — the
    /// message is not mp-safe (`ip_api.c` marks `ip_route_add_del`
    /// thread-safe but not the dump), so at the reference table the
    /// dump is ~5.4 s of the NIC dropping frames no VPP counter sees
    /// (drill (d10), shadow 2026-08-09; invariant across six prior runs
    /// because every one of them ran this dump at attach). It may only
    /// run against a VPP carrying no traffic. Once the source is loaded
    /// and quiet — which means the eBPF tier is equally loaded, both
    /// consuming the same mirror commits — the runtime asks the
    /// supervisor to unsteer ([`Event::FallbackSettled`]) and dumps
    /// only after the NIC ledger confirms the rules are gone.
    /// `steer_wanted` survives the unsteer, so `VerifyPassed` re-steers
    /// on the existing verified path.
    ///
    /// This is now the FALLBACK path of a steered adoption: one whose
    /// previous process left a preserved ledger that checks out never
    /// gets here (`AwaitingSeededDiff`). And a dump happens at most once
    /// per deferral: once it completes, the ledger holds VPP's FIB and a
    /// release the feed spoiled is retried as a diff against it, with no
    /// second read and no unsteer owed (see `spoiled`).
    AwaitingFallback {
        feed: FeedGate,
        /// The last steering request and when it was made, so a
        /// refused or unacknowledged transition is re-asked every
        /// [`UNSTEER_REQUEST_EVERY`] instead of on each 50 ms tick.
        /// The KIND is part of the record because opposite transitions
        /// must not share a throttle: a revocation arriving just after
        /// an acknowledged unsteer is the safety path, and waiting out
        /// the unsteer's pace window left traffic on a collapsing
        /// fallback for up to five seconds (review finding).
        last_request: Option<(SteerRequest, std::time::Instant)>,
        /// True from the moment this deferral's unsteer is observed
        /// complete until the gate re-releases: the revocation path
        /// keeps re-asking on THIS flag, never on the ledger being
        /// empty — a partial restore leaves rules in the ledger, and
        /// gating on emptiness is what wedged half the allowlist on
        /// the condemned fallback with no retry (review finding).
        restoring: bool,
        /// Dumps this deferral has taken that the feed then spoiled —
        /// changed faster than the gate's quiet allowed while VPP's FIB
        /// was being read. The exponent of the quiet the next release
        /// needs (see `spoiled_backoff`): the quiet that released the
        /// spoiled attempt was, in hindsight, a lull.
        ///
        /// Structurally small. A completed dump stays in the ledger —
        /// nothing changes VPP's FIB while the diff waits (no deltas are
        /// applied during a deferral, and a restore touches only MCAM) —
        /// so the retry diffs against the FIB already read rather than
        /// reading it again, and a dump that is never re-taken cannot be
        /// spoiled twice.
        spoiled: u32,
        /// The source's size when this deferral last judged the fallback
        /// ready and asked for the unsteer. A live feed that then loses
        /// half of it is not a busy fallback but a collapsing one, and
        /// the revocation below puts traffic back on the intact adopted
        /// FIB for it.
        settled_have: Option<u64>,
        /// The steered seeded diff's early door handed this stage over: it
        /// opened, and VPP's route counts then no longer matched the
        /// preserved ledger (`AwaitingSeededDiff`). Set nowhere else.
        ///
        /// The same door then releases THIS stage, for as long as its legs
        /// hold ([`FallbackReading::seeded_door`]), so the unsteer the dump
        /// owes goes out at once — the release the door earned carries
        /// over, as a quiet release always has — rather than after the
        /// route source's replay goes quiet, minutes of traffic on a FIB
        /// the seed is now known to misdescribe. What the door's legs
        /// prove is what this stage asks of the fallback: the eBPF tier
        /// forwards on the very mirror the authority just counted
        /// complete, seeded before the route source connected. Nothing the
        /// door releases here lands on traffic: the dump reads an idle VPP,
        /// the diff that follows is #324's unsteered one, and a kept dump
        /// that a revocation put traffic back over is left to the quiet
        /// release.
        seeded_door: bool,
    },
    /// An UNSTEERED adoption whose dump has already run — harmlessly,
    /// because with no rules installed nothing is on VPP for the
    /// barrier to stall. The DIFF is deferred until the source is
    /// loaded and quiet, exactly the original gate: a diff against a
    /// loading source is ~all withdrawals.
    AwaitingDiff { adopted: u64, gate: SourceGate },
    /// A STEERED adoption whose ledger was seeded from the previous
    /// process's preserved record ([`crate::ledger_record`]): VPP's FIB
    /// is known without reading it, so neither the dump nor the unsteer
    /// that existed for the dump is owed, and traffic stays on VPP
    /// throughout (rule 3, with nothing left to refine it). Only the DIFF
    /// waits — behind the pre-dump stage's own release, because it lands
    /// on a VPP carrying traffic exactly as that stage's would, and a
    /// diff against a loading source is ~all withdrawals (drill (d)). The
    /// floor is half the seeded table rather than a capacity fraction:
    /// here the adopted size IS known.
    ///
    /// A mirror the fast-path seeded from ITS route ledger has a second,
    /// earlier door, the unsteered stage's one
    /// ([`seeded_mirror_releases_diff`]), guarded here because this diff
    /// lands on traffic: it opens only for a diff that disturbs no more
    /// of either family's table than two snapshots of one clean stop can
    /// differ by ([`seeded_diff_refusal`]).
    AwaitingSeededDiff {
        feed: FeedGate,
        /// The early door's walk found a diff its guard refused, and
        /// queued none of it. Latched for the rest of this deferral, which
        /// then waits for the replay to go quiet as it always did. Not
        /// retried: what the walk measured is a disagreement between the
        /// two snapshots that only the replay corrects, the replay going
        /// quiet is what the other door waits for anyway, and each retry
        /// would be another whole walk of the mirror on the supervision
        /// thread. Reported by the deferral's status row.
        refused: Option<SeededDiffRefusal>,
    },
}

impl DeferredResync {
    fn floor(&self) -> u64 {
        match self {
            DeferredResync::AwaitingFallback { feed, .. } => feed.gate.floor,
            DeferredResync::AwaitingDiff { gate, .. } => gate.floor,
            DeferredResync::AwaitingSeededDiff { feed, .. } => feed.gate.floor,
        }
    }

    /// The feed gate a steered stage releases on, for the status surface's
    /// authority posture — the stages that consult the authority.
    fn feed(&self) -> Option<&FeedGate> {
        match self {
            DeferredResync::AwaitingFallback { feed, .. }
            | DeferredResync::AwaitingSeededDiff { feed, .. } => Some(feed),
            DeferredResync::AwaitingDiff { .. } => None,
        }
    }

    /// Why the steered seeded diff's early door is shut for this
    /// deferral, if its guard refused it.
    fn seeded_door_refused(&self) -> Option<SeededDiffRefusal> {
        match self {
            DeferredResync::AwaitingSeededDiff { refused, .. } => *refused,
            _ => None,
        }
    }
}

/// A deferral's release, walking the table a slice a pass
/// ([`crate::engine::RESYNC_WALK_SLICE`]) so the supervision loop pings
/// VPP between slices rather than after the whole table: a steered
/// seeded release's one walk kept the loop from pinging a steered VPP for
/// ~4.9 s at 1.35M routes on the reference gateway (2026-10-13), past the
/// wedge budget. The deferral holds until the walk finishes, and the walk
/// holds its ops until then ([`crate::engine::ResyncWalk`]), so whatever
/// reads the deferral or the engine between slices — status, a preserving
/// exit, the steer gates — sees what it saw before the release.
struct ReleaseWalk {
    walk: crate::engine::ResyncWalk,
    release: Release,
    /// The mirror's size as the walk began: what the journal and the
    /// `resync_released` event record, never the count the pass that
    /// released began with.
    have: u64,
}

/// Which release began a [`ReleaseWalk`], with what its finish needs.
#[derive(Debug, Clone, Copy)]
enum Release {
    /// `AwaitingFallback` again, over a dump an earlier release read and
    /// the feed spoiled.
    Readback {
        door: bool,
        adopted: u64,
        steered: bool,
    },
    /// `AwaitingFallback`, after the dump this release took.
    Dumped {
        door: bool,
        adopted: u64,
        took: Duration,
    },
    /// `AwaitingSeededDiff`, by the seeded-mirror door (`early`), whose
    /// walk the guard judges ([`seeded_diff_refusal`]), or the quiet one.
    Seeded { early: bool, feed: FeedGate },
    /// `AwaitingDiff`, by either door, over a seeded (`preserved-ledger`)
    /// or a dumped (`readback`) ledger.
    Diff {
        adopted: u64,
        door: bool,
        path: &'static str,
    },
}

/// Ceiling on the quiet a release needs after spoiled dumps. See
/// `spoiled_backoff`.
const SPOILED_QUIET_MAX: Duration = Duration::from_secs(30);

/// The quiet a release needs after `spoiled` dumps the feed spoiled:
/// doubled per spoil, capped at [`SPOILED_QUIET_MAX`]. A dump spoiled by
/// churn means the quiet that released it was a lull between bursts, and
/// releasing on the same evidence again invites the same diff snapshot in
/// the next trough.
fn spoiled_backoff(base: Duration, spoiled: u32) -> Duration {
    base.saturating_mul(1u32 << spoiled.min(4))
        .min(SPOILED_QUIET_MAX.max(base))
}

/// Floor for the pre-dump stage, as a fraction of the ledger's route
/// capacity. Before the dump the adopted table's size is unknowable —
/// reading it is exactly what is being deferred — so the floor that
/// keeps a dead or trickling source from triggering an unsteer needs
/// another basis, and capacity is the one available: it derives from
/// the operator's `expected-routes`, so it scales with the deployment
/// instead of encoding this fleet's table.
///
/// Capacity is an UPPER sizing bound, so this floor doubles as a
/// CONTRACT: with `require-table-complete off` there is no authority
/// to say a small table is complete, and the release gate refuses to
/// guess — a deployment whose real table sits below `capacity / 16`
/// defers its adopted reconciliation indefinitely, visibly, with the
/// remedy in the health text (size `expected-routes` within 16x of
/// the real table, or add bird and enable the authority). A
/// session-backed small-table heuristic existed briefly and was
/// removed deliberately: ten of PR #151's twenty review rounds were
/// spent on its corner cases, every one serving a configuration the
/// fleet does not run, and its liveness settling wedged the FLEET
/// path within hours of merging (#152). Supported configurations
/// release in seconds through the floor or the authority; everything
/// else is refused by arithmetic rather than guarded by heuristics.
pub const FALLBACK_FLOOR_DIVISOR: u64 = 16;

/// How often a refused or unacknowledged unsteer is re-requested while
/// the pre-dump stage waits. Paced because the gate re-checks every
/// driver tick: asking on each one would emit an action per 50 ms at a
/// NIC that just refused the last one.
const UNSTEER_REQUEST_EVERY: Duration = Duration::from_secs(5);

/// The adopted diff runs only when the source holds at least
/// `adopted / ADOPTED_SOURCE_FLOOR_DIVISOR` routes **and** has been
/// quiet for [`SOURCE_QUIET_TICKS`] checks. Both conditions, because
/// each covers the other's blind spot:
///
/// - **Quiescence alone** releases against a DEAD feed — a source that
///   never loaded anything is perfectly quiet, and the diff would
///   withdraw the entire adopted table, which is the original disaster.
///   The floor holds that case deferred forever, health degraded:
///   stale-but-verified forwarding plus an alarm beats withdrawing a
///   live table.
/// - **The floor alone** releases MID-LOAD, because a loading feed
///   passes through every fraction on its way to full — by
///   construction, not by bad luck. The first version used only the
///   floor and hardware billed it precisely (shadow, 2026-08-08): the
///   diff ran at have=527,557 of an eventual 1.05M, withdrew the
///   not-yet-reloaded half from the live steered VPP, and the drill
///   flow measured 12.75 s of blackhole. A count threshold cannot
///   distinguish "loading, at 60%" from "loaded, shrunk to 60%"; only
///   the growth rate can.
pub const ADOPTED_SOURCE_FLOOR_DIVISOR: u64 = 2;

/// The activity rate an UNATTESTED release tolerates: ZERO. Any
/// allowance re-opens the same hole at a slower speed — the
/// mirror-scaled rate admitted a 200/s reconnect trickle, and the
/// 64/s noise floor that replaced it admitted a 64/s one, which can
/// run indefinitely while its sub-5s frame cadence also holds off
/// InitiationComplete and the GC forever (review findings, in that
/// order). Without an authority there is no way to distinguish slow
/// churn from a throttled reload, so the gate does not try: an
/// unattested release requires the stream and the mirror to be
/// LITERALLY still for the whole window. Real feeds have such
/// windows between churn bursts; a feed busy enough not to simply
/// keeps the deferral — visible, remedied, and correct. Attested
/// releases keep the mirror-scaled rate: their authority carries
/// completion truth and vetoes partial tables on current-mirror
/// drift regardless of quiet.
pub const UNATTESTED_QUIET_RATE_PER_SEC: u64 = 0;

/// The quiet a release must show when NO completeness authority is
/// configured. The rule: a release that has no authority to attest
/// completion must not claim "the initial dump is complete" on LESS
/// evidence than the route source's own InitiationComplete — two seconds
/// of stall mid-dump released a partial mirror whose only sin was pausing
/// (review finding), and a CPU-starved FRR paused five seconds 384
/// UPDATEs into a full-table dump (2026-10-12). With an authority present
/// the shorter window stands, because the authority carries the
/// completion truth and its current-mirror drift vetoes a partial table
/// regardless of quiet.
///
/// The window is one of two legs that meet the rule. The other is the
/// feed session reconciled for its current epoch ([`completion_evidence`]),
/// which the BGP listener stamps at its InitiationComplete and nowhere
/// else: its own standard by construction, whatever that fires on. The
/// window is not raised to match it, because literal stillness as long as
/// a listener's quiescence is rare on a live full-table feed and an
/// unattested deferral would mostly never release.
///
/// Five seconds is still owed, for the BMP station. It stamps
/// `reconciled` at the raise of a stream no earlier stream's routes can
/// linger behind, typically its first, because the stamp claims only that;
/// its InitiationComplete is five seconds without a RouteMonitoring frame.
/// Every frame it applies pulses the session (one for a peer that is not
/// up is dropped unapplied), so five seconds of zero activity while live
/// is the station's own standard over every frame that carries routes. A
/// reconnect's stream is reconciled by its GC, as on BGP. With no route
/// source at all, the fast-path marks the session reconciled at start:
/// there is no dump to wait for.
///
/// A deferral a session flap demoted never releases on this window: it
/// needs the same reconciliation, and that is what lifts the demotion, so
/// it releases on the attested terms after it.
pub const UNATTESTED_QUIET_FOR: Duration = Duration::from_secs(5);

/// Whether a steered stage's floor door has its posture's evidence that
/// the initial dump is complete: the leg of that release that is neither
/// the floor nor the quiet. Attested, it is the completeness authority,
/// whose current word `read_fallback` applies as a veto. Otherwise it is
/// the feed session reconciled for its current epoch; see
/// [`UNATTESTED_QUIET_FOR`] for why, and for what that stamp means on each
/// route source.
///
/// One function for the gate and the status row that reports waiting on
/// it ([`FeedGate::awaits_reconciliation`]), so the two cannot disagree.
fn completion_evidence(
    attested: bool,
    liveness: Option<packetframe_common::fib::FeedLiveness>,
) -> bool {
    attested || liveness.is_some_and(|l| l.reconciled)
}

/// How long the source must stay below the quiet RATE before it counts
/// as loaded. A duration, never a number of checks: the production loop
/// caps its sleeps at 50 ms for stop-responsiveness, so check cadence is
/// an implementation detail that varies by two orders of magnitude
/// between the service loop and the tests — a per-check threshold
/// shrinks per-call growth with cadence until a full-speed reload
/// classifies as quiet (review finding; at 50 ms checks an 18k routes/s
/// reload adds ~900 per check). This costs every populated adoption
/// ~2 s of deliberate patience. The residual risk is a feed that stalls
/// mid-load for the whole window; the feed is one hop away on this
/// fleet, making a 2 s silent stall the rare case, and its cost is
/// bounded by the same deltas that finish the load.
pub const SOURCE_QUIET_FOR: Duration = Duration::from_secs(2);

/// Activity rate (mutations per second) below which the source is
/// "quiet": 1/1024th of the adopted table per second, floored at 64/s
/// so tiny fixtures release promptly. Measured on the CHANGE COUNTER,
/// not on table growth — balanced churn and active shrink are zero
/// growth and are anything but quiet (review finding). Steady-state
/// BGP churn on the reference fleet is tens of mutations per second; a
/// reload is ~18k/s — orders of magnitude on either side, so the exact
/// divisor is not delicate.
fn source_quiet_rate_per_sec(adopted: u64) -> u64 {
    (adopted / 1024).max(64)
}

/// The most route work still owed to VPP — changes the source holds plus
/// ops the engine has pulled and not sent — that still counts as VPP
/// having caught up with a `mirror`-route mirror ([`Core::behind`]): what
/// a QUIET source produces in one second ([`source_quiet_rate_per_sec`]),
/// 64 on a small table and ~1,300 on a full one.
///
/// Not zero, because zero is not a state a live feed is in at an
/// arbitrary instant. The loop drains the source once per tick and a
/// lever move lands between ticks, behind whatever churn queued since the
/// last drain; on a full-table feed a strict zero would refuse most lever
/// moves for a steer the next tick admits, and starve the verify re-run,
/// whose quiet moment must hold unbroken for its debounce. What it must
/// still refuse is a feed that is LOADING, and that is the line
/// `source_quiet_rate_per_sec` already draws: steady churn is tens of
/// changes a second, a reload arrives at ~18k a second and sits deep in
/// the source while VPP installs it — hundreds of thousands deep, for ten
/// minutes, on 2026-10-07.
///
/// A count of route WORK, not of a time: it says nothing about how fast
/// VPP will absorb it, only that what is owed is churn-sized rather than
/// table-sized. That is all it can say about a reload's TAIL, too: the
/// last few hundred changes of a reload pass under it as they would under
/// a quiet source, so a steer can land with that many prefixes still to
/// reach VPP. They follow a less specific VPP route until the next drain
/// or two takes them — the exposure a steered box has to any burst of
/// churn, which is a moment of staleness rather than a table missing.
///
/// Route work only. Neighbour work has no allowance (`Core::behind`).
fn caught_up_allowance(mirror: u64) -> u64 {
    source_quiet_rate_per_sec(mirror)
}

/// How far VPP is behind the route mirror, when further than a first
/// steer allows ([`Core::behind`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Behind {
    /// ROUTE changes the route source holds that the engine has not
    /// pulled.
    pub backlog: u64,
    /// Neighbour changes it holds — any one is too many
    /// ([`RouteSource::backlog_split`]).
    pub neighbours: u64,
    /// Ops the engine has pulled and not yet sent.
    pub pending: u64,
    /// The most of `backlog` and `pending` together that counts as
    /// caught up ([`caught_up_allowance`]).
    pub allowance: u64,
    /// The last attempt to apply route updates to VPP failed, so how far
    /// behind it is cannot be told from the counts: a batch handed back
    /// to the source is in the backlog, one lost in the engine is not.
    pub failing: bool,
}

impl Behind {
    /// Whether the ROUTE work owed is within the allowance and the last
    /// drain landed — caught up as far as a verify can tell. A verify
    /// re-run asks only this: it checks a probed route's paths, not where
    /// an adjacency leads, so a neighbour change still queued is invisible
    /// to it, and none can land mid-pass (the drain and the probes share
    /// a thread). Demanding none there starved the re-run's debounce on a
    /// box whose next hops report every NUD transition.
    pub fn routes_caught_up(&self) -> bool {
        !self.failing && self.backlog.saturating_add(self.pending) <= self.allowance
    }
}

/// Why a first steer must wait ([`Core::steer_hold`]): VPP has not caught
/// up with the route mirror, the last verify does not vouch for the table
/// being steered, or both. Each half names its own facts, so one wording
/// serves the refusal and both status rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteerHold {
    pub behind: Option<Behind>,
    pub unvouched: Option<crate::verify::Unvouched>,
}

impl SteerHold {
    /// Whether this hold clears with time, so a remembered want steers on
    /// its own: VPP catches up, and an outgrown verdict is re-run. A
    /// mismatch does not — it is never re-run, and the restart that clears
    /// it starts a never-steered port with no want (`MISMATCH_REMEDY`) —
    /// and neither does a missing verdict, which waiting cannot produce.
    /// What every surface promising "on its own" asks first.
    pub fn clears_itself(&self) -> bool {
        !matches!(
            self.unvouched,
            Some(crate::verify::Unvouched::Mismatch | crate::verify::Unvouched::NoVerdict)
        )
    }
}

impl SteerHold {
    /// The hold as a status row says it: the counts and what clears it,
    /// none of the reasoning. The refusal and its log line keep the long
    /// form ([`std::fmt::Display`]).
    pub fn brief(&self) -> String {
        let mut parts = Vec::new();
        if let Some(b) = &self.behind {
            parts.push(if b.failing {
                format!(
                    "route updates to VPP failing ({} at source, {} queued)",
                    b.backlog + b.neighbours,
                    b.pending
                )
            } else {
                format!(
                    "VPP behind the route mirror ({} at source, {} queued, allowed {}{})",
                    b.backlog,
                    b.pending,
                    b.allowance,
                    if b.neighbours > 0 {
                        format!("; {} neighbour change(s), allowed 0", b.neighbours)
                    } else {
                        String::new()
                    }
                )
            });
        }
        if let Some(u) = &self.unvouched {
            parts.push(u.brief());
        }
        parts.join("; ")
    }
}

impl std::fmt::Display for SteerHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        if let Some(b) = &self.behind {
            parts.push(if b.failing {
                format!(
                    "the last attempt to apply route updates to VPP failed, so VPP is behind \
                     the route mirror by an amount the counts cannot show ({} change(s) still \
                     at the route source, {} queued for VPP)",
                    b.backlog + b.neighbours,
                    b.pending
                )
            } else {
                let neighbours = if b.neighbours > 0 {
                    format!(
                        " and {} neighbour change(s), where caught up is none: one moves \
                         every route through that next hop",
                        b.neighbours
                    )
                } else {
                    String::new()
                };
                format!(
                    "VPP has not caught up with the route mirror: {} change(s) still at the \
                     route source and {} queued for VPP, where caught up is at most {}{}",
                    b.backlog, b.pending, b.allowance, neighbours
                )
            });
        }
        if let Some(u) = &self.unvouched {
            parts.push(match u {
                crate::verify::Unvouched::Outgrown { .. } => format!(
                    "{u}; verify re-runs on its own {}s after VPP has caught up and the table \
                     is clean",
                    crate::verify::REVERIFY_DEBOUNCE.as_secs()
                ),
                _ => u.to_string(),
            });
        }
        write!(f, "{}", parts.join("; and "))
    }
}

/// Whether an adopted resync diff may run against the mirror now, because
/// the fast-path seeded it from its route ledger, rather than after the
/// route source's replay has gone quiet: the seeded-mirror door. An
/// UNSTEERED adoption (`AwaitingDiff`) takes it as it stands; a STEERED
/// one (`AwaitingSeededDiff`), whose diff lands on traffic, takes it only
/// past a guard on the diff itself ([`seeded_diff_refusal`]).
///
/// **What the quiet protects, and against what.** The diff withdraws
/// from VPP every route the mirror lacks, so it is only as good as the
/// mirror is complete; "a diff against a loading source is ~all
/// withdrawals" (drill (d)). Quiet is how the gate tells a loaded mirror
/// from a loading one when nothing else can, and since #153 it counts
/// every element the route source streams, changed or not, because a
/// reconnect's reannouncement leaves the mirror's own counter still: a
/// mirror quiet by mutations could be mid-reload. That protection is
/// untouched here for every mirror that was NOT seeded — a cold start
/// fills from empty, and nothing but the stream going quiet says it has
/// finished.
///
/// **Why a seeded mirror does not owe it — every one of these, together:**
/// - `mirror_seeded`: the mirror holds the previous process's whole
///   table from before the route source connected. It is not a table
///   filling from empty, so the withdrawal universe the gate guards is
///   not at stake: the diff withdraws only what VPP holds and the
///   previous process's mirror had already let go of.
/// - the feed session is up, in its FIRST epoch
///   ([`FIRST_FEED_EPOCH`]): the route source is streaming to this
///   process now, and has not dropped and reconnected since it began.
/// - the completeness authority's CURRENT word is yes
///   ([`authority_current`]: its last report permits steering, and its
///   count is within `STEER_MAX_DRIFT` of the mirror as it is now). The
///   fast-path authorities never attest a seed before the route source's
///   first route, so a yes in the first epoch was measured while THIS
///   stream was live; and a source that dropped part of the table while
///   this process was down shows as drift, refusing the door until the
///   replay's GC removes it. With no authority configured there is
///   nothing to vouch for the seed, and the door stays shut: the quiet
///   gate alone decides.
/// - and the ordinary floor, for completeness' sake.
///
/// **Why the first epoch only.** That first-route block is the one thing
/// that ties an authority report to a stream, and it applies once: to
/// the first session after the seed. After a reconnect the cached report
/// may predate the new stream, and a report taken since is the evidence
/// the steered gate already refuses after a flap (see `read_fallback`):
/// counts compared over a mirror whose previous-session routes are being
/// re-announced stay aligned whether or not the new stream has caught
/// up. There, only the GC restores trust — and the first GC also ends
/// the seed. So a reconnect shuts this door for good, and the replay has
/// to go quiet like any other (review finding, PR #324).
///
/// **What it costs.** Routes the source changed while the daemon was
/// down reach VPP when the replay re-advertises them, as ordinary
/// deltas, and routes it withdrew leave VPP when the route source's GC
/// withdraws them from the mirror — exactly as on the eBPF tier, which
/// forwards on the same seed. On an unsteered adoption VPP carries no
/// traffic either way, and what the door changes is that verify, and
/// with it the first steer, need not wait out the replay. On a steered
/// one it changes what VPP forwards while the replay runs — see
/// [`seeded_diff_refusal`] for why that is safe, and for the guard that
/// keeps it so.
fn seeded_mirror_releases_diff(
    liveness: Option<packetframe_common::fib::FeedLiveness>,
    authority: Option<bool>,
    have: u64,
    floor: u64,
) -> bool {
    liveness.is_some_and(|l| l.mirror_seeded && l.up && l.epoch == FIRST_FEED_EPOCH)
        && authority == Some(true)
        && have >= floor
}

/// The feed session's epoch after its first down-to-up transition in this
/// process ([`packetframe_common::fib::FeedSession::set_up`]). A seed is
/// handed over before any route source can connect, so this is the first
/// session after the seed.
const FIRST_FEED_EPOCH: u64 = 1;

/// The most of one address family's adopted table a STEERED seeded diff
/// may disturb — the prefixes it withdraws, replaces and adds
/// ([`crate::engine::Disturbance`]) — and still take the early door:
/// [`packetframe_common::fib::STEER_MAX_DRIFT`] of it, rounded down.
///
/// That fraction, because it draws the same line one step over. The
/// authority counts a mirror within 1% of its source as converged since
/// what that separates is a table still arriving (tens of percent short)
/// from a converged one with churn on top. This asks whether the seed and
/// VPP's preserved FIB differ by churn — what one clean stop's two
/// snapshots can disagree by (below) — or by a table. The same constant
/// rather than a second 1%, deliberately: both bounds are sized to the
/// churn a converged table sees, so a deployment whose churn needs the
/// authority's bound widened needs this one widened with it. Measured on
/// the adopted table of the family, the routes VPP forwards on now, and
/// not floored: on a table small enough for 1% to round to a handful, the
/// replay the door saves is a burst of a second or two (bgpd paces it at
/// about 2,000 routes a second), so refusing costs nothing there.
fn seeded_diff_allowance(adopted: u64) -> u64 {
    // f64 is exact for any table a FIB can hold (far below 2^53), and the
    // product is truncated toward zero: the allowance never rounds up.
    (adopted as f64 * packetframe_common::fib::STEER_MAX_DRIFT) as u64
}

/// An address family, as the steered seeded diff's guard names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

impl IpFamily {
    /// As the `seeded_door_refused` event's `family` field spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            IpFamily::V4 => "ipv4",
            IpFamily::V6 => "ipv6",
        }
    }
}

impl std::fmt::Display for IpFamily {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            IpFamily::V4 => "IPv4",
            IpFamily::V6 => "IPv6",
        })
    }
}

/// The steered seeded diff's early door refused the diff its walk found:
/// in `family`, it would disturb more of the adopted table than
/// `seeded_diff_allowance`. Latched for the deferral
/// (`DeferredResync::AwaitingSeededDiff::refused`), reported by its status
/// row and recorded as `seeded_door_refused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeededDiffRefusal {
    /// The family whose diff went over its bound. Checked IPv4 first, so
    /// when both did this names IPv4.
    pub family: IpFamily,
    /// That family's adopted table: the routes of it the preserved ledger
    /// seeded.
    pub adopted: u64,
    /// Routes VPP forwards on that the diff would withdraw.
    pub withdrawals: u64,
    /// Routes VPP forwards on that the diff would replace: send through
    /// other paths, or through none it can resolve, which the drain then
    /// removes from VPP as unresolvable.
    pub replaces: u64,
    /// Routes VPP does not hold that the diff would add.
    pub additions: u64,
    /// `seeded_diff_allowance` of `adopted`: 1% of it, rounded down.
    pub allowance: u64,
}

impl SeededDiffRefusal {
    /// The refusal as the deferral row says it ([`std::fmt::Display`] is
    /// the long form the event and log carry).
    pub fn brief(&self) -> String {
        format!(
            "seeded early diff refused: {} diff -{} ~{} +{} of {} routes, over the {} allowed; \
             waits for the replay to go quiet",
            self.family,
            self.withdrawals,
            self.replaces,
            self.additions,
            self.adopted,
            self.allowance,
        )
    }
}

impl std::fmt::Display for SeededDiffRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the early door for a mirror the fast-path seeded is shut for this restart: its \
             {family} diff would withdraw {}, replace {} and add {} routes against the {} \
             {family} routes VPP is forwarding on, more than the {} that two snapshots of one \
             clean stop can differ by, so the two ledgers disagree and the diff waits for the \
             route source's replay to go quiet instead",
            self.withdrawals,
            self.replaces,
            self.additions,
            self.adopted,
            self.allowance,
            family = self.family,
        )
    }
}

/// Whether a STEERED seeded adoption's early diff must be refused, judged
/// on the plan its walk found and before any of it is queued
/// ([`crate::engine::ConvergenceEngine::begin_resync_judged`]), family by
/// family: each against its own adopted table (`v4`, `v6` routes), so a
/// large table of one family cannot cover a disagreement that replaces
/// half of a small table of the other.
///
/// **What is different when the diff lands on traffic.** On an unsteered
/// adoption the seeded door's legs ([`seeded_mirror_releases_diff`]) are
/// enough: whatever the diff does, nothing is forwarding through VPP. A
/// steered VPP is forwarding through every route the diff touches, so
/// what matters is what the early diff does that the quiet one would not
/// have, and for how long. Against the diff after the replay, it differs
/// by what the replay had not yet re-advertised when it ran, and by how
/// long what it lands stays wrong:
/// - **withdrawals** of routes VPP holds, the seed lacks and the replay
///   would have brought back: an early diff takes them out of VPP until
///   the replay reaches them (minutes, on a full table), and their
///   traffic falls to a less specific route meanwhile. Counted.
/// - **replaces** of routes VPP holds through other paths than the seed
///   resolves to now, where the replay would have said otherwise again:
///   an early diff moves their traffic onto the seed's paths until it
///   does. Counted — and so is a route whose next hop resolves to nothing
///   at the walk, which the drain would remove from VPP as unresolvable.
/// - **additions**, routes the seed holds that VPP does not: both diffs
///   add them, but not for as long. A seeded route the source has dropped
///   leaves the mirror at the route source's InitiationComplete GC, five
///   quiet seconds after the replay; the quiet door's diff runs two quiet
///   seconds after it, so such a route sits in VPP for seconds, where the
///   early door's leaves it there for the whole replay. A stale
///   more-specific pulls traffic off the less specific route VPP was
///   forwarding it on, and the completeness authority counts prefixes, not
///   which ones, so two ledgers from different stops can agree in size
///   while the seed holds routes VPP never had. Counted, all of them.
///
/// **Why the diff is near-empty when the premise holds.** Both ledgers
/// are snapshots taken at the same clean stop: the fast-path's of the
/// route mirror, vpp-offload's of what VPP acknowledged from that same
/// mirror. They can disagree by what VPP had not been sent or had not
/// acknowledged at that moment — churn-sized, the drain's backlog — and by
/// routes the previous process kept out of VPP, none of which counts
/// here: a shadowed, kernel-delivered or link-local-only route is left out
/// of the walk's upserts as it was left out of VPP. Routes it left
/// unresolvable or withheld do count, as additions: VPP's preserved ledger
/// records only the routes VPP had installed, so the seeded ledger knows
/// nothing of them ([`crate::engine::Disturbance::additions`]). Counting
/// them is the safe reading, not an artefact of it. An unresolved upsert
/// keeps its next hops, and a neighbour learned before the drain reaches
/// it installs it on the steered VPP (review finding, PR #356); the guard
/// does not model the drain's capacity either, because a room estimate
/// undercounts (a replace whose next hops resolve to nothing is withdrawn
/// by the drain, freeing a slot an addition then takes). On a healthy box
/// they are a handful — the status row names every unresolvable route,
/// and a withheld one exists only on a table over its capacity, degraded
/// and alarming anyway. Where there are more, a refusal costs the old
/// wait.
/// Re-advertisements of unchanged routes are no change at all: the
/// fast-path programmer's no-change shortcut makes an identical
/// advertisement no FIB write and so no VPP delta, and the resync walk has
/// already dropped the deltas the seed itself queued
/// (`RouteSource::discard_route_deltas`). What the seed holds that the
/// source dropped while the daemon was down leaves VPP as an ordinary
/// delta when the route source's GC withdraws it from the mirror, as it
/// leaves the eBPF tier. And the replay's real changes reach VPP as
/// ordinary deltas the moment they arrive, where the quiet gate froze
/// VPP's FIB (no deltas apply during a deferral) for the replay's whole
/// length.
///
/// **Why it is guarded anyway.** That premise — one stop, two snapshots —
/// is not something this module can establish. Consume-once makes it the
/// ordinary case (each ledger is removed by the start that reads it, and
/// vpp-offload's carries a token the same stop wrote into its state
/// file), but nothing here can see the fast-path ledger's stop, a stop
/// can write one ledger and not the other, and a start that ran without
/// vpp-offload consumes the fast-path ledger while leaving VPP's. Nor is
/// the snapshot the whole of the walk: it resolves every route through
/// the neighbours the feed holds at that moment, seconds into the
/// process, and a next hop the fast-path's resolver has not re-announced
/// yet takes every route through it out of VPP. Rather than treat any of
/// this as given, the door measures what it would mean: a family whose
/// diff disturbs more than [`seeded_diff_allowance`] of its table says
/// the snapshots disagree by more than churn, and the early door is
/// refused for the deferral — the diff waits for the replay to go quiet,
/// exactly as it did before the door existed. Refusing costs time and
/// never correctness, and that is the direction an unverifiable premise
/// must fail in.
fn seeded_diff_refusal(
    plan: &crate::engine::ResyncPlan,
    v4: u64,
    v6: u64,
) -> Option<SeededDiffRefusal> {
    [(IpFamily::V4, plan.v4, v4), (IpFamily::V6, plan.v6, v6)]
        .into_iter()
        .find_map(|(family, d, adopted)| {
            let allowance = seeded_diff_allowance(adopted);
            let disturbed = d
                .withdrawals
                .saturating_add(d.replaces)
                .saturating_add(d.additions);
            (disturbed > allowance).then_some(SeededDiffRefusal {
                family,
                adopted,
                withdrawals: d.withdrawals,
                replaces: d.replaces,
                additions: d.additions,
                allowance,
            })
        })
}

/// The authority's CURRENT word, or `None` when no authority is
/// configured: the cached verdict must still permit steering AND the
/// report must still describe the mirror as it is now (its authority
/// count against `mirror_now`, under the same drift bound the verdict
/// itself enforces). One function because it has two callers — the
/// release computation and the post-dump revalidation — and the review
/// caught them drifting apart twice: first the /2 bound diverging from
/// the policy, then the veto trusting the cached verdict while only
/// the `complete` release recomputed (a stale Converged carried a
/// since-shrunken mirror through the floor path for the length of the
/// dump).
fn authority_current(
    completeness: &Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
    mirror_now: u64,
) -> Option<bool> {
    // The rule itself lives on the handle, where the fast-path's
    // preserving stop applies it too: a ledger is attested on exactly the
    // word this release would act on.
    // `attests_fed`: `mirror_now` is the route source's count, which holds
    // the fast path's `fallback-default` too, and the report does not.
    completeness.as_ref().map(|h| h.attests_fed(mirror_now))
}

/// Whether a FRESH VPP's verify, and its first steer, may go ahead over a
/// mirror the fast-path seeded from its route ledger while the completeness
/// authority is still waiting for its upstreams to load: the seeded fresh
/// door.
///
/// **What it saves.** After a reboot VPP is fresh (its own ledger names a
/// process that no longer exists), and [`FreshHold`] keeps it short of
/// verify until the authority attests the table. On an FRR-fed box that
/// means every declared upstream's End-of-RIB, which a boot-starved bgpd
/// took 15.5 minutes to deliver on the reference gateway (2026-10-30); the
/// first steer came 32.5 minutes after the reboot. The table had been in
/// the mirror since seconds after the start: the seed.
///
/// **Why a seed may stand in for the count, with every one of these:**
/// - `mirror_seeded` and `seed_whole`: this process seeded the mirror from
///   a ledger whose writer's authority vouched for it at the stop
///   (`LedgerMeta::attested` in the fast-path), applied every route of it
///   without a failed install, and no GC has run since. A seed can be part
///   of a table and pass every check a start makes — a clean stop during a
///   cold load writes what it had — so the seed alone is not enough; the
///   writer's attestation is what says it was the whole table.
/// - the feed session is up in its FIRST epoch ([`FIRST_FEED_EPOCH`]): the
///   route source is streaming to this process and has not dropped since,
///   as at the adopted seeded door ([`seeded_mirror_releases_diff`]). A
///   reconnect shuts it for good.
/// - the authority's most recent readable check found upstreams still
///   loading and NOTHING ELSE wrong
///   ([`packetframe_common::fib::TableCompleteness::loading_only`]), within
///   [`packetframe_common::fib::STEER_MAX_REPORT_AGE`]: every reading
///   answered, nothing narrows the export, no session moved, the feed's
///   families are declared, and the route source has spoken to the seed.
///   That is the one objection a seed answers — FRR's table is still
///   arriving, so its count cannot be compared — and it must not be mistaken
///   for one it does not: a count that disagrees once the upstreams have
///   loaded is no longer "loading", and the door shuts.
///
/// **What it relies on in the fast-path.** The route source's GC, which
/// would remove every seeded route the replay has not reached, is held over
/// the seed until the authority reads every upstream loaded
/// (`route_source_bgp`'s seed GC hold). Without that hold, FRR's End-of-RIB
/// at `select-defer-time` would pull most of the table out of a VPP this
/// door had let steer, and a steered miss is dropped.
///
/// **What it costs.** VPP verifies and steers on the seed plus the replay so
/// far: routes FRR has changed since the stop reach VPP as ordinary updates
/// when the replay re-advertises them, and routes withdrawn while the box
/// was down leave at the GC, as on the eBPF tier, which forwards on the
/// same mirror. The seed is at most `route-ledger max-age` old: the held GC
/// runs at that age whatever the upstreams say, and this door shuts at it
/// itself (`seed_expires_at_unix`, against `now_unix`), because the GC
/// needs a trigger — End-of-RIB, or quiet — that a feed can withhold
/// (review finding, PR #375).
fn seeded_fresh_door(
    liveness: Option<packetframe_common::fib::FeedLiveness>,
    loading_only: Option<std::time::Instant>,
    now: std::time::Instant,
    now_unix: u64,
) -> bool {
    liveness.is_some_and(|l| {
        l.mirror_seeded
            && l.seed_whole
            && now_unix < l.seed_expires_at_unix
            && l.up
            && l.epoch == FIRST_FEED_EPOCH
    }) && loading_only.is_some_and(|at| {
        now.saturating_duration_since(at) <= packetframe_common::fib::STEER_MAX_REPORT_AGE
    })
}

/// Wall-clock seconds now, which a seed's expiry is written in.
/// Report each send queue whose driver count has gone below zero, once
/// per queue per VPP ([`crate::queue_health`], "A send count below
/// zero"): a journal warning and a `vpp_tx_count_negative` event. Not a
/// fault and not acted on; it says the driver no longer bounds what it
/// hands that queue, so a burst can overfill it and the NIC disable it.
/// Entries for an earlier VPP are dropped, so a fresh VPP reports again.
fn report_negative_counts(
    reported: &mut std::collections::HashSet<(i32, String, u32)>,
    pid: i32,
    negative: &[crate::queue_health::NegativeCount],
) {
    reported.retain(|(p, _, _)| *p == pid);
    for n in negative {
        if !reported.insert((pid, n.device.clone(), n.queue)) {
            continue;
        }
        tracing::warn!(
            interface = %n.interface,
            device = %n.device,
            queue = n.queue,
            count = n.count,
            size = n.size,
            "VPP SEND COUNT BELOW ZERO: the driver no longer bounds what it hands this send \
             queue, so a burst can overfill it and the NIC then disables the queue (every \
             packet routed out of the port is lost, and with it VPP's buffers). Replace VPP \
             at a quiet time (`packetframe vpp restart`) to start the count over"
        );
        packetframe_common::events::Event::warn(
            crate::MODULE_NAME,
            packetframe_common::events::kind::VPP_TX_COUNT_NEGATIVE,
        )
        .field("interface", n.interface.as_str())
        .field("device", n.device.as_str())
        .field("queue", n.queue)
        .field("count", n.count)
        .field("size", n.size)
        .emit();
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What the authority means **for the deferral that is actually
/// running** — a pure function so the rule can be stated and tested
/// rather than assembled inline in a struct literal.
///
/// Deferral-scoped, exactly like `DemotedByFlap`, and that is the whole
/// point. The question is not "what does the authority say" but "what
/// does THIS deferral's release path do with what it says", and the stages
/// differ: the steered ones (`AwaitingFallback`, `AwaitingSeededDiff`)
/// consult `authority_current` and a `false` there vetoes release
/// outright, while `AwaitingDiff` releases
/// on floor-and-quiet alone and never asks. Reporting a veto on the
/// diff stage would tell an operator that waiting cannot clear a
/// deferral that waiting clears perfectly well — the first version of
/// this did exactly that (review finding), which is the same defect
/// class as the message it was written to fix.
fn authority_posture(
    configured: bool,
    demoted: bool,
    gate_consults_authority: bool,
    current: Option<bool>,
    verdict: Option<packetframe_common::fib::Completeness>,
    fault_confirmed: bool,
) -> AuthorityPosture {
    // `authority_is_at_fault` rather than a match on the variant: the
    // zero-route case arrives as `Unknown` (assess returns it before the
    // mismatch branch) and is just as permanent, so the classification
    // has to live next to the variants and their reason strings rather
    // than being re-derived here (review finding).
    //
    // `fault_confirmed` is the second half of the same question, and it
    // is about the DATA rather than the verdict: one sample saying the
    // authority is wrong is a claim two counts taken a moment apart can
    // manufacture on their own (see [`authority_fault_confirmed`]). A
    // fault seen once is reported as `AwaitingAuthority` — blocked, and
    // clearing on its own if the next check disagrees — and becomes a
    // veto when a second, distinct sample says the same thing.
    let vetoing = gate_consults_authority
        && current == Some(false)
        && fault_confirmed
        && verdict.as_ref().is_some_and(|v| v.authority_is_at_fault());
    if !configured {
        AuthorityPosture::Absent
    } else if vetoing {
        // BEFORE the demotion, deliberately. `drain_batch` applies the
        // veto regardless of epoch — "a NEGATIVE word still vetoes
        // regardless of epoch; caution does not expire" — so when a
        // flap and a mismatch coincide, clearing the flap only reveals
        // the veto. Reporting the demotion there sends an operator to
        // idle the feed for a deferral that the feed cannot release
        // (review finding). The mismatch is the blocker that has to be
        // fixed either way; once it is, a surviving demotion reports
        // itself on the next snapshot.
        //
        // An UNCONFIRMED fault falls through to the demotion below, and
        // that ordering is right rather than merely tolerable: the flap
        // is an observed fact and the fault is not established yet, so
        // for that one interval the demotion is the true story. If the
        // next sample confirms the fault, it takes precedence here.
        AuthorityPosture::Vetoing
    } else if demoted {
        AuthorityPosture::DemotedByFlap
    } else if !gate_consults_authority || current != Some(false) {
        AuthorityPosture::Attesting
    } else {
        // Blocked, but by a verdict the next check can clear: no report
        // yet, one that aged out, a mirror still short of the authority,
        // or a fault only one sample has claimed. Only a CONFIRMED
        // `AuthorityMismatch` — a mirror holding substantially MORE than
        // the authority claims, twice — is not a loading state, and that
        // is `vetoing` above.
        AuthorityPosture::AwaitingAuthority
    }
}

/// One reading of the authority: the verdict on the sample **as it was
/// taken**, and **which sample it was read from**.
///
/// The identity matters as much as the verdict. The supervision loop
/// ticks every ~50 ms against a checker that publishes every ~300 s, so
/// the same sample is read some six thousand times, and "seen twice" has
/// to mean two different reports rather than two reads of one.
///
/// The verdict here briefly substituted the LIVE mirror count first, to
/// match what [`authority_current`] does before deciding the veto. That
/// was an over-correction, and the two review findings that produced
/// and then removed it are worth keeping together, because they look
/// contradictory and are not.
///
/// The first was right that the reason and the decision were reading
/// different mirrors. The wrong conclusion I drew was that the
/// classification should therefore substitute too — because a live
/// mirror measured against a STALE authority count manufactures an
/// `AuthorityMismatch` out of ordinary loading: a sample of 1.0M/1.0M
/// at T, a mirror at 1.3M by T+200s, and the substitution calls that
/// "the authority is measuring a different table" when the next 300 s
/// check simply re-measures both and agrees (review finding).
///
/// So the fault question — *is the authority itself wrong* — is asked
/// of the sample rather than of a live count measured against a stale
/// one. A mismatch that is real survives into the next sample and is
/// classified again; one created by the clock does not. What the
/// substituted view legitimately shows is that release is blocked RIGHT
/// NOW, and that belongs in the blocked-but-clearing message, which
/// names it.
///
/// **A sample is not an instant, and one sample is not proof.**
/// `IntegrityChecker::run_check` now takes its two counts concurrently,
/// so the gap between them is the difference between two concurrent
/// completions rather than a whole `birdc` invocation — but it is still
/// a gap, and under a bulk withdrawal or a reload a narrow one can
/// still read bird low and the mirror high, producing an
/// `AuthorityMismatch` the next check does not reproduce (review
/// finding). So the escalation to `Vetoing` is not decided by this
/// verdict alone: it needs the same fault in two DISTINCT samples, which
/// [`authority_fault_confirmed`] answers from the run tracked on the
/// tick path.
///
/// Both halves come out of ONE lock acquisition — see
/// `TableCompleteness::latest_verdict` for why a verdict read separately
/// from the report it describes can pair the two across a publish.
#[derive(Debug, Clone, PartialEq)]
struct AuthorityReading {
    /// `CompletenessReport::at` — the sample's identity. `None` only
    /// before the first report has ever been published, where the
    /// verdict is `Unknown` and nothing is at fault.
    at: Option<std::time::Instant>,
    verdict: packetframe_common::fib::Completeness,
}

fn authority_reading(
    completeness: &Option<std::sync::Arc<packetframe_common::fib::TableCompleteness>>,
) -> Option<AuthorityReading> {
    completeness.as_ref().map(|h| {
        let (report, verdict) = h.latest_verdict();
        AuthorityReading {
            at: report.map(|r| r.at),
            verdict,
        }
    })
}

/// Fold one reading into the run of consecutive at-fault samples,
/// returning the `at` of the FIRST sample in it.
///
/// The whole persistence rule is these few lines, and it is deliberately
/// interval-independent: nothing here knows the checker's 300 s cadence,
/// so changing it (or running a test at millisecond speed) does not
/// change what escalates. Keeping the FIRST sample's identity rather
/// than the latest is what makes the comparison in
/// [`authority_fault_confirmed`] mean "a second distinct sample agreed".
///
/// Any verdict that is not the authority's fault ends the run —
/// including `Stale` and every self-clearing unknown. That is the point:
/// a mismatch, a clean check, then another mismatch is two transients,
/// and only an unbroken run is evidence of something that will not
/// clear itself.
fn track_authority_fault(
    run_since: Option<std::time::Instant>,
    reading: Option<&AuthorityReading>,
) -> Option<std::time::Instant> {
    match reading {
        Some(r) if r.verdict.authority_is_at_fault() => run_since.or(r.at),
        _ => None,
    }
}

/// Whether the authority's fault has now been seen in TWO DISTINCT
/// samples: this reading is at fault, and the run it belongs to started
/// at a different sample.
///
/// Note what this does NOT require: a fixed number of ticks, a minimum
/// elapsed time, or the checker's cadence. Two reports is the property
/// that matters, because the transient this exists to filter — the two
/// counts of ONE report taken a moment apart — cannot survive being
/// measured again.
fn authority_fault_confirmed(
    run_since: Option<std::time::Instant>,
    reading: Option<&AuthorityReading>,
) -> bool {
    reading.is_some_and(|r| {
        r.verdict.authority_is_at_fault()
            && matches!((run_since, r.at), (Some(first), Some(at)) if first != at)
    })
}

/// Owner handle. Create once, then [`Runtime::views`] per tick.
pub struct Runtime {
    core: Rc<RefCell<Core>>,
}

/// The `Observe` half. See the module docs for why this is a view.
pub struct ObserveView {
    core: Rc<RefCell<Core>>,
    feed_batch_ready: bool,
}

/// The `Effects` half.
pub struct EffectsView {
    core: Rc<RefCell<Core>>,
}

impl Runtime {
    pub fn new(
        engine: ConvergenceEngine,
        source: Box<dyn RouteSource>,
        steering: Box<dyn Steering>,
        store: Box<dyn IdentityStore>,
        resources: Box<dyn ResourceRelease>,
        vpp_binary: impl Into<PathBuf>,
        startup_conf: impl Into<PathBuf>,
    ) -> Self {
        Self {
            core: Rc::new(RefCell::new(Core {
                completeness: None,
                feed_session: None,
                sampler_ports: None,
                engine,
                process: None,
                source,
                steering,
                store,
                resources,
                vpp_binary: vpp_binary.into(),
                startup_conf: startup_conf.into(),
                diagnostics_dir: None,
                attach_mode: crate::attach::AttachMode::Fresh,
                pending: Vec::new(),
                last_store_error: None,
                last_drain_error: None,
                deferred_resync: None,
                release_walk: None,
                fresh_hold: None,
                seeded_fresh: false,
                inbound_first: false,
                inbound: None,
                fresh_last_ask: None,
                rx_kick: Box::new(NoKick),
                mailbox_sleep: Box::new(std::thread::sleep),
                kernel_path: Box::new(crate::kernel_path::NoKernelPath),
                core_fence: None,
                sender_watch: None,
                load_progress: None,
                irq_guard: None,
                link_watch: None,
                queue_watch: crate::queue_health::QueueWatch::default(),
                negative_reported: std::collections::HashSet::new(),
                sq_errors: (0, Vec::new()),
                port_watch: None,
                kernel_watch: KernelWatch::default(),
                last_steer_audit: None,
                last_null_sample: None,
                last_placement: None,
                drift_scanner: None,
                drift_uncovered: Vec::new(),
                drift_routes: 0,
                drift_result_gen: None,
                drift_pending: false,
                drift_unreadable: None,
                drift_scan_ms: None,
                drift_scope_stale: None,
                pending_drift_scope: None,
                drift_v6: crate::drift::V6DriftState::default(),
                drift_accepts6: std::sync::Arc::default(),
                unresolvable_accepts6: std::sync::Arc::default(),
                ix_nets: None,
                steer_missing: 0,
                steer_gone_at: Vec::new(),
                steer_stray: 0,
                steer_audit_error: None,
                authority_fault_since: None,
                preserved: None,
                seeded: None,
                last_drain_took: Duration::ZERO,
                last_dump_took: None,
                v6_gate: false,
                handback_seen: false,
                v6_table: V6TableGate::Open,
                v6_checked_at: None,
                v4_first: false,
                v4_only_steered_at: None,
                reverify: crate::verify::ReverifySchedule::default(),
                refreshed_verify: None,
                unresolvable_log: UnresolvableLog::default(),
                ix_waiting_log: UnresolvableLog::default(),
            })),
        }
    }

    /// Hand over an adopted process, with the steering fact attached.
    ///
    /// The caller injects `Event::Adopted { steered }` itself — adoption
    /// is an external fact, not something the runtime infers — and MUST
    /// call this first, passing the same `steered`. This records the
    /// handle, switches the next attach to `Adopted` so recorded
    /// interface indices are reused rather than duplicated, and applies
    /// the steering fact to the engine's socket deadline **atomically
    /// with the handover**.
    ///
    /// The last part is why `steered` is a parameter here instead of the
    /// loop's post-tick `set_steered` sync: `Driver::inject(Adopted)`
    /// synchronously runs `AttachDevices` and `StartResync` before any
    /// post-tick call can happen, and an adopted VPP is the one case
    /// still carrying live traffic while it converges. With the engine
    /// still thinking `steered == false`, those requests would run under
    /// the relaxed 10 s resync budget — a stall the published ≤ 2 s
    /// wedge bound is supposed to catch while packets are on VPP.
    pub fn adopt_process(&self, p: VppProcess, steered: bool) {
        let mut c = self.core.borrow_mut();
        c.process = Some(p);
        c.attach_mode = crate::attach::AttachMode::Adopted;
        c.engine.set_steered(steered);
    }

    /// Hand over the previous process's preserved route ledger, which the
    /// attach wiring has already tied to the adopted process
    /// ([`crate::ledger_record::LedgerRecord::check_adoptee`]). Must
    /// precede the `Adopted` injection: `start_resync`, which that runs
    /// synchronously, is where it is judged against VPP and seeded.
    pub fn seed_ledger(&self, record: crate::ledger_record::LedgerRecord) {
        self.core.borrow_mut().preserved = Some(record);
    }

    /// Leave the route ledger for the next daemon: the preserving half of
    /// a `--keep-vpp` restart ([`crate::ledger_record`]). Called by the
    /// supervision loop on a preserving exit, after its last tick, and
    /// never on a teardown.
    ///
    /// Refused — returning why, and leaving no record, so the next
    /// adoption takes the dump path — unless the ledger is exactly what
    /// VPP holds and this process has verified it, or is the previous
    /// process's seed not yet touched:
    ///  - converged (`Ready`/`Steered`): every entry acknowledged by this
    ///    VPP, verify passed or held it incomplete;
    ///  - a preserved-ledger adoption still waiting on the source: the
    ///    seed, which the previous process verified, and which nothing
    ///    has changed since (the diff has not run).
    ///
    /// Anything else — a dump-path adoption mid-deferral, a convergence
    /// in flight, a request whose acknowledgement never came — is not a
    /// FIB this process can vouch for. So is one whose summary cannot be
    /// read: the record's "nothing changed since" check needs it.
    pub fn preserve(&self, state: crate::supervisor::State) -> Result<u64, String> {
        use crate::supervisor::State;
        let mut c = self.core.borrow_mut();
        let converged = matches!(state, State::Ready | State::Steered);
        let untouched_seed = c.seeded.is_some() && c.deferred_resync.is_some();
        if !(converged || untouched_seed) {
            return Err(format!(
                "the supervisor is {state:?}, so the ledger is not a verified picture of VPP's FIB"
            ));
        }
        // Converged is not vouched for: a verify re-run that found VPP
        // disagreeing leaves the module in `Ready`/`Steered` with a ledger
        // that verify just disproved. Preserved, it would be seeded at the
        // next start, VPP's per-length counts would still match it, the
        // diff would skip exactly the prefixes VPP has wrong, and a fresh
        // sample could miss them — clearing the first-steer hold with
        // nothing rebuilt (review finding, PR #333). Refused, the next
        // start reads VPP's FIB, and the resync corrects what it holds.
        //
        // EITHER family, and any verify since the ledger was rebuilt, not
        // only the last (`ConvergenceEngine::ledger_disproved`): an IPv6
        // mismatch cannot fail the pass or stop an IPv4 re-run, and a
        // re-run's fresh v6 sample can miss what the last one caught, so
        // the last verdict alone let a ledger with a wrong v6 route be
        // preserved and seeded again — under `v6-divert`, a steered one
        // (review finding, PR #333).
        if c.engine.ledger_disproved() {
            return Err(
                "the last verify found VPP disagreeing with the route ledger, so the ledger is \
                 disproved: the next start reads VPP's FIB instead, and its resync corrects \
                 what VPP holds"
                    .into(),
            );
        }
        let Core { engine, store, .. } = &mut *c;
        let interfaces = engine.attached_indices();
        if interfaces.is_empty() {
            return Err("no interfaces are attached".into());
        }
        let (path_sets, entries) = engine.preservable_ledger()?;
        // A transport the last tick dropped is reconnected rather than
        // read as "no summary": one handshake is cheap next to a restart
        // that has to read the whole FIB instead.
        if !engine.api_ready() {
            return Err("VPP's binary API is not answering".into());
        }
        let fingerprint = engine
            .fib_fingerprint()
            .map_err(|e| format!("reading VPP's FIB summary: {e}"))?
            .ok_or("VPP's FIB summary could not be read")?;
        let n = entries.len() as u64;
        store.preserve_ledger(crate::ledger_record::LedgerBody {
            fingerprint,
            interfaces,
            path_sets,
            entries,
        })?;
        Ok(n)
    }

    /// Require the route mirror to be confirmed converged before any
    /// steer installs rules.
    ///
    /// Set by the attach wiring when `require-table-complete on` (the
    /// default). Left unset, [`Effects::steer`] does not consult
    /// completeness at all — which is the honest shape for a deployment
    /// with no authority to compare against, and is a config decision
    /// rather than an inference.
    pub fn require_table_complete(
        &self,
        handle: std::sync::Arc<packetframe_common::fib::TableCompleteness>,
    ) {
        self.core.borrow_mut().completeness = Some(handle);
    }

    /// `steer-inbound-first on|off`: whether a fresh load steers its
    /// `direction dst` ports as soon as VPP holds every route their
    /// traffic can match ([`crate::inbound`]). Read at the next fresh
    /// load.
    pub fn steer_inbound_first(&self, on: bool) {
        self.core.borrow_mut().inbound_first = on;
    }

    /// `dead-queue-avoid on|off`: whether a steered port's dead kernel
    /// receive queues are taken out of its RSS spread
    /// ([`crate::rss_avoid`]). Read at attach.
    pub fn dead_queue_avoid(&self, on: bool) {
        self.core.borrow_mut().kernel_watch.avoid = on;
    }

    /// Attach the feed session-liveness handle. The small-table
    /// release consults it, because no mirror-side count can
    /// distinguish a loaded small table from the husk a dead session
    /// leaves behind.
    pub fn feed_session(&self, handle: std::sync::Arc<packetframe_common::fib::FeedSession>) {
        self.core.borrow_mut().feed_session = Some(handle);
    }

    /// Publish each process's attached ports here, for flow export to
    /// read VPP's samples by.
    pub fn publish_sampler_ports(
        &self,
        handle: std::sync::Arc<packetframe_common::sampler_ports::VppSamplerPorts>,
    ) {
        self.core.borrow_mut().sampler_ports = Some(handle);
    }

    /// Install the kernel rx-mode kick. The attach wiring installs the
    /// ioctl-backed [`AllmultiKick`] on Linux; everything else keeps
    /// [`NoKick`]. See [`RxModeKick`] for why this exists.
    /// Attach the `drift-accept6` handle the module publishes reloads
    /// into. Without one the set is empty: every v6 finding degrades.
    pub fn drift_accepts6(&self, handle: std::sync::Arc<crate::drift::DriftAccepts6>) {
        self.core.borrow_mut().drift_accepts6 = handle;
    }

    /// Attach the `unresolvable-accept6` handle the module publishes
    /// reloads into. Without one the set is empty: every unresolvable v6
    /// route degrades `fib-v6`.
    /// Attach the exchange LANs the loader publishes on every reload
    /// ([`Core::sync_ix_nets`]).
    pub fn ix_nets(&self, handle: std::sync::Arc<packetframe_common::fib::SharedPrefixes>) {
        let mut c = self.core.borrow_mut();
        c.ix_nets = Some(handle);
        c.sync_ix_nets();
    }

    pub fn unresolvable_accepts6(
        &self,
        handle: std::sync::Arc<crate::engine::UnresolvableAccepts6>,
    ) {
        self.core.borrow_mut().unresolvable_accepts6 = handle;
    }

    /// Install the exemption tripwire. Same wiring rule as the others.
    pub fn drift_watch(&self, w: Box<dyn crate::drift::DriftWatch + Send>) {
        self.core.borrow_mut().drift_scanner = Some(crate::drift::DriftScanner::spawn(
            w,
            crate::drift::Pacing {
                every: DRIFT_SCAN_EVERY,
                settle: DRIFT_SETTLE,
                max_defer: DRIFT_MAX_DEFER,
            },
        ));
    }

    /// Declare that the NIC holds rules INHERITED from a previous
    /// process, so the tripwire is judging a config it cannot assume
    /// matches them.
    ///
    /// The watcher is built from the config on disk, and a restart
    /// that adopts a live VPP re-adopts whatever rules the last
    /// process installed — which the operator may have edited the
    /// config away from in between. An exemption added while the
    /// daemon was down would then suppress a path the inherited
    /// divert rule still sends into VPP (review finding). The first
    /// successful steer reconciles the NIC to the current target and
    /// clears this.
    pub fn note_inherited_steering(&self) {
        self.core.borrow_mut().drift_scope_stale =
            Some("inherited steering rules not yet reconciled with this config".into());
    }

    pub fn rx_mode_kick(&self, k: Box<dyn RxModeKick>) {
        self.core.borrow_mut().rx_kick = k;
    }

    /// Replace how the held kernel rx-mode kicks wait out a kernel
    /// mailbox relay ([`hold_pf_mailbox`]); a thread sleep by default.
    pub fn mailbox_sleeper(&self, s: Box<dyn FnMut(Duration)>) {
        self.core.borrow_mut().mailbox_sleep = s;
    }

    /// Install the kernel-path seam: queue-0 IRQ placement while a
    /// port's keeps pin to queue 0, and the counters status reports.
    /// The attach wiring installs [`crate::kernel_path::LiveKernelPath`];
    /// everything else keeps [`crate::kernel_path::NoKernelPath`].
    pub fn kernel_path(&self, k: Box<dyn crate::kernel_path::KernelPath>) {
        self.core.borrow_mut().kernel_path = k;
    }

    /// Fence other userland off VPP's cores from each spawn until VPP
    /// leaves `Syncing` with its whole table, IPv6 included
    /// ([`crate::fence`], [`V6TableGate`]).
    pub fn core_fence(&self, f: crate::fence::CoreFence) {
        self.core.borrow_mut().core_fence = Some(f);
    }

    /// Once per supervision pass: let a held fence go when VPP has left
    /// `Starting`/`Syncing` or the fence has been held [`crate::fence::FENCE_MAX`],
    /// and otherwise fence what appeared or was changed back since.
    pub fn fence_tick(&self, state: crate::supervisor::State, now: std::time::Instant) {
        use crate::supervisor::State;
        let mut c = self.core.borrow_mut();
        let Core {
            core_fence,
            sender_watch,
            load_progress,
            process,
            fresh_hold,
            v6_table,
            ..
        } = &mut *c;
        let Some(f) = core_fence.as_mut() else {
            return;
        };
        // IPv4 is in and VPP has left `Syncing`, but its IPv6 table is
        // still loading behind it ([`V6TableGate`]): that is still the
        // fresh load, and the fence stays until it is done.
        let v6_loading = matches!(
            v6_table,
            V6TableGate::Held {
                why: V6Held::Loading,
                ..
            }
        );
        let Some(held) = f.held_for(now) else {
            // A sender the release could not give its CPUs back to.
            if let Some(Ok(())) = f.retry_sender_restore() {
                tracing::info!("the fresh load's sending thread has its own CPUs back");
            }
            return;
        };
        let reason = match state {
            State::Starting | State::Syncing if held >= crate::fence::FENCE_MAX => "deadline",
            State::Verifying | State::Ready | State::Steered
                if v6_loading && held >= crate::fence::FENCE_MAX =>
            {
                "deadline"
            }
            // The sender stays where it is: moved or not, it is the same
            // load's.
            State::Verifying | State::Ready | State::Steered if v6_loading => {
                f.refresh(now, false);
                return;
            }
            State::Starting | State::Syncing => {
                f.refresh(now, false);
                // A sender starved on the cores the fence leaves the rest
                // of the box goes onto VPP's main core (`crate::fence`). This
                // runs on the supervision thread, which is the sender.
                // Only while the load is moving: across an interrupted
                // convergence (the API lost, waiting on a reconnect) or a
                // wait on the source, the sender's wait for a CPU says
                // nothing about the load, so the watch starts over once
                // routes flow again.
                let moving = load_progress.is_some_and(|t| {
                    now.saturating_duration_since(t) < crate::load_clock::SENDER_WINDOW
                });
                if state == State::Syncing && f.sender_movable() && !moving {
                    *sender_watch = None;
                }
                if state == State::Syncing && f.sender_movable() && moving {
                    let vpp_pid = process.as_ref().map(|p| p.pid());
                    let watch = sender_watch
                        .get_or_insert_with(|| crate::load_clock::SenderWatch::start(vpp_pid));
                    if watch.starved(now) {
                        if let Some(core) = f.move_sender() {
                            tracing::info!(
                                core,
                                "the fresh load's sender waited longer for a CPU than VPP's \
                                 main thread ran; moved it onto VPP's main core until the \
                                 load is done"
                            );
                            if let Some(h) = fresh_hold.as_mut() {
                                h.sender_moved = Some((core, now));
                            }
                        }
                    }
                }
                return;
            }
            State::Verifying | State::Ready | State::Steered => "loaded",
            _ => "vpp-down",
        };
        *sender_watch = None;
        release_fence(f, reason, held);
    }

    /// Keep NIC queue IRQs off VPP's cores from now on ([`crate::irq_guard`]).
    pub fn irq_guard(&self, g: crate::irq_guard::IrqGuard) {
        self.core.borrow_mut().irq_guard = Some(g);
    }

    /// Watch the member ports' carrier from now on, for the wedge budget
    /// ([`crate::link_watch`]).
    pub fn link_watch(&self, w: crate::link_watch::LinkWatch) {
        self.core.borrow_mut().link_watch = Some(w);
    }

    /// Once per supervision pass: move NIC queue IRQs a port re-open put
    /// back on VPP's cores off them again. Paced by the guard.
    pub fn irq_tick(&self, now: std::time::Instant) {
        if let Some(g) = self.core.borrow_mut().irq_guard.as_mut() {
            g.tick(now);
        }
    }

    /// Once per supervision pass: read a steered VPP's port queues when a
    /// scan is due ([`crate::queue_health::QueueWatch`]), and say why VPP
    /// should be replaced when a queue has stopped moving for good.
    ///
    /// `steered` is whether the queues are carrying traffic now and
    /// nothing else is replacing VPP; otherwise the watch starts over, as
    /// what it saw belongs to a VPP that is not forwarding. A scan that
    /// cannot reach VPP judges nothing: the API is the loop's business,
    /// and an unanswered read is not evidence about the ring.
    pub fn queue_tick(&self, now: std::time::Instant, steered: bool) -> Option<String> {
        use crate::queue_health::WatchVerdict;
        let mut c = self.core.borrow_mut();
        if !steered {
            c.queue_watch.reset();
            return None;
        }
        if !c.queue_watch.due(now) || !c.engine.is_connected() {
            return None;
        }
        // VPP's stderr, for the send-queue errors its NIC library logs:
        // read here, off the engine's lock-free path, and only when a
        // scan is due. What was seen is kept for this VPP's life, as the
        // queue it names never recovers in it.
        let nic_log = c.process.as_ref().and_then(|p| p.output_tail());
        let pid = c.process.as_ref().map(|p| p.pid());
        if let Some(pid) = pid {
            let seen = crate::queue_health::nic_sq_errors(nic_log.as_deref().unwrap_or(""));
            crate::queue_health::remember_sq_errors(&mut c.sq_errors, pid, seen);
        } else {
            c.sq_errors = (0, Vec::new());
        }
        let sq_errors = c.sq_errors.1.clone();
        let faults = match c.engine.queue_fault_scan(&sq_errors, true) {
            Ok(scan) => {
                if let Some(pid) = pid {
                    report_negative_counts(&mut c.negative_reported, pid, &scan.negative);
                }
                scan.faults
            }
            Err(e) => {
                tracing::debug!(error = %e, "port queue scan could not reach VPP");
                // As verify does on the same scan: a reply still in flight
                // would be read by the next request and desynchronise the
                // stream, so the connection goes. Reconnected now, as after
                // a failed verify re-run: left for the next tick, the pings
                // in between would fail on a socket that is gone and count
                // toward a wedge VPP is not in.
                c.engine.disconnect();
                let _ = c.engine.api_ready();
                return None;
            }
        };
        let was = c.queue_watch.stuck().to_vec();
        let named = |f: &[crate::queue_health::QueueFault]| {
            f.iter()
                .map(|q| q.to_string())
                .collect::<Vec<_>>()
                .join("; ")
        };
        match c.queue_watch.observe(now, faults) {
            WatchVerdict::Clear => {
                if !was.is_empty() {
                    tracing::info!("port queues moving again");
                }
                None
            }
            WatchVerdict::Restart(f) => {
                let why = format!(
                    "port queues stopped moving on a steered VPP for {}s or more: {}",
                    crate::queue_health::WATCH_PERSIST.as_secs(),
                    named(&f)
                );
                tracing::warn!(
                    faults = %named(&f),
                    "PORT QUEUES STUCK on a steered VPP; replacing it with a fresh one, which \
                     creates the queues again"
                );
                Some(why)
            }
            WatchVerdict::Held(f) => {
                if was != f {
                    tracing::warn!(
                        faults = %named(&f),
                        gap_secs = crate::queue_health::WATCH_RESTART_GAP.as_secs(),
                        "PORT QUEUES STUCK again within the restart gap; not restarting VPP \
                         again, as a restart did not keep them moving. Packets routed out of \
                         these ports are dropped: take the port out of steering, or restart \
                         VPP by hand once the cause is found"
                    );
                }
                None
            }
        }
    }

    /// Write down what the stuck queues look like ([`crate::queue_report`])
    /// before the watch's restart replaces the VPP that holds the
    /// evidence: VPP's view while it still runs, the NIC's from the
    /// kernel, the kernel log's tail. Into the diagnostics directory; the
    /// file's path, or `None` (and why, in the journal) when there is no
    /// directory to write to. Never fails the restart.
    pub fn queue_report(&self, why: &str) -> Option<PathBuf> {
        use crate::queue_report::{host_sections, render, Section, VPP_COMMANDS};
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut c = self.core.borrow_mut();
        let faults = c.queue_watch.stuck().to_vec();
        let mut sections = Vec::new();
        for cmd in VPP_COMMANDS {
            let body = match c.engine.cli_text(cmd) {
                Ok(Some(t)) => Ok(t),
                Ok(None) => Err("VPP refused it, or there is no API connection".into()),
                Err(e) => {
                    // As after a failed queue scan: no reply left in flight.
                    c.engine.disconnect();
                    let _ = c.engine.api_ready();
                    Err(format!("the API failed: {e}"))
                }
            };
            sections.push(Section::new(format!("vpp: {cmd}"), body));
        }
        sections.extend(host_sections(&faults));
        let text = render(now_secs, why, &faults, &sections);
        let Some(dir) = c.diagnostics_dir.clone() else {
            tracing::warn!(
                "no trusted diagnostics directory: the stuck-queue report is not written"
            );
            return None;
        };
        let name = crate::queue_report::file_name(now_secs);
        #[cfg(target_os = "linux")]
        {
            let written = crate::process::open_diagnostics_dir(&dir).and_then(|d| {
                d.write_new(&name, &text)?;
                d.prune();
                Ok(())
            });
            match written {
                Ok(()) => Some(dir.join(name)),
                Err(e) => {
                    tracing::warn!(
                        dir = %dir.display(),
                        error = %e,
                        "the stuck-queue report could not be written"
                    );
                    None
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dir, name, text);
            None
        }
    }

    /// Watch the member ports' admin state from now on
    /// ([`crate::port_wait`]), starting from the ports attach found down.
    pub fn port_watch(&self, w: crate::port_wait::PortWatch) {
        let mut c = self.core.borrow_mut();
        let (dark, steer) = (w.waiting(), w.waiting_to_steer());
        c.steering.set_out_of_service(&dark, &steer);
        c.port_watch = Some(w);
    }

    /// Once per supervision pass: read the member ports' admin state
    /// (paced by the watch), and hand the steering the ports now out of
    /// service. Returns what changed.
    pub fn port_tick(&self, now: std::time::Instant) -> Vec<crate::port_wait::Change> {
        let mut c = self.core.borrow_mut();
        let Some(w) = c.port_watch.as_mut() else {
            return Vec::new();
        };
        let changes = w.tick(now);
        if !changes.is_empty() {
            c.out_of_service_changed(&changes);
        }
        changes
    }

    /// Before the loop applies a steering request: read the admin state
    /// now, unpaced, and adopt the request's config (`None` keeps the
    /// one held), so the steering's dark set and the ports it waits to
    /// steer are the ones the request was planned against
    /// ([`crate::port_wait::PortWatch::set_config`]).
    pub fn port_sync(&self, now: std::time::Instant, cfg: Option<crate::VppOffloadConfig>) {
        let mut c = self.core.borrow_mut();
        let Some(w) = c.port_watch.as_mut() else {
            return;
        };
        if let Some(cfg) = cfg {
            w.set_config(cfg);
        }
        let changes = w.check(now);
        // Always: a new config can change which waiting ports steer
        // without any port changing state.
        c.out_of_service_changed(&changes);
    }

    /// Whether a plan for a port that came up is owed and due.
    pub fn port_replan_due(&self, now: std::time::Instant) -> bool {
        self.core
            .borrow()
            .port_watch
            .as_ref()
            .is_some_and(|w| w.replan_due(now))
    }

    /// Plan the steering without the ports still waiting. `None` when
    /// it could not be made (the watch retries it).
    pub fn port_plan(&self, now: std::time::Instant) -> Option<crate::SteeringInputs> {
        self.core.borrow_mut().port_watch.as_mut()?.plan(now)
    }

    /// The loop took the plan.
    pub fn port_replanned(&self) {
        if let Some(w) = self.core.borrow_mut().port_watch.as_mut() {
            w.replanned();
        }
    }

    /// The loop could not take the plan yet: retried later.
    pub fn port_replan_failed(&self, now: std::time::Instant, why: String) {
        if let Some(w) = self.core.borrow_mut().port_watch.as_mut() {
            w.replan_failed(now, why);
        }
    }

    /// Whether VPP holds what a plan drawn from the ports' bridge shapes
    /// now would divert ([`crate::port_wait::PortWatch::needs`]): `Err`
    /// names the first thing missing.
    pub fn port_vpp_ready(&self) -> Result<(), String> {
        let c = self.core.borrow();
        let Some(w) = c.port_watch.as_ref() else {
            return Ok(());
        };
        for (port, macs, vlans) in w.needs() {
            c.engine.vpp_holds(&port, &macs, &vlans)?;
        }
        Ok(())
    }

    /// VPP is not ready for the plan yet: tried again soon.
    pub fn port_replan_soon(&self, now: std::time::Instant, why: String) {
        if let Some(w) = self.core.borrow_mut().port_watch.as_mut() {
            w.replan_soon(now, why);
        }
    }

    /// Let a held fence go, whatever VPP is doing: the module's stop.
    pub fn release_core_fence(&self, reason: &str) {
        let now = std::time::Instant::now();
        let mut c = self.core.borrow_mut();
        c.sender_watch = None;
        if let Some(f) = c.core_fence.as_mut() {
            if let Some(held) = f.held_for(now) {
                release_fence(f, reason, held);
            }
        }
    }

    /// Keep each spawned VPP's output in `dir`. See
    /// [`crate::process::DIAG_DIR_NAME`]. The attach wiring passes the
    /// directory under `state-dir` it rendered as VPP's `runtime-dir`,
    /// when [`crate::process::trusted_diagnostics_dir`] accepted it.
    pub fn diagnostics_dir(&self, dir: PathBuf) {
        self.core.borrow_mut().diagnostics_dir = Some(dir);
    }

    /// Point steering at a new set of ports and rules.
    ///
    /// Records intent only — see [`Steering::retarget`]. The caller must
    /// follow it with the supervisor event that reconciles the NIC, and
    /// the supervision loop is the only caller precisely so that the two
    /// cannot be separated.
    pub fn retarget(&self, targets: Vec<(String, u32, crate::steer::RuleSet)>) {
        self.core.borrow_mut().retarget(targets);
    }

    /// Whether the rules in the NIC are exactly what the steering would
    /// install now: for a steering change during an inbound-first load,
    /// whether it changes anything the early rules divert.
    pub fn steering_target_installed(&self) -> bool {
        let c = self.core.borrow();
        c.steering.installed_plan() == c.steering.target_plan()
    }

    /// Hand the engine the reloaded `steer-exempt` set — see
    /// [`ConvergenceEngine::unexempted_local`](crate::engine::ConvergenceEngine::unexempted_local).
    pub fn set_steer_exempts(&self, exempts: Vec<packetframe_common::config::Ipv4Prefix>) {
        self.core.borrow_mut().engine.set_steer_exempts(exempts);
    }

    /// The configured `mss-clamp vlan` lines not in place, each with
    /// why, for the refusal that names them.
    /// The local routes waiting for their VLAN, for the refusal message.
    pub fn attached_routes_waiting(&self) -> Vec<String> {
        self.core.borrow().engine.attached_routes_waiting()
    }

    pub fn mss_clamps_missing(&self) -> Vec<String> {
        self.core
            .borrow()
            .engine
            .mss_clamp_status()
            .missing
            .iter()
            .map(|(vlan, why)| format!("vlan {vlan}: {why}"))
            .collect()
    }

    /// The configured `mss-clamp vlan` set and what is not in place, for
    /// the status row.
    pub fn mss_clamp_status(&self) -> crate::mss_clamp::ClampStatus {
        self.core.borrow().engine.mss_clamp_status()
    }

    /// The IPv4 unresolvable routes by name, for the refusal that names
    /// them ([`crate::engine::ConvergenceEngine::unresolvable_named`]).
    pub fn unresolvable_named(&self) -> Vec<String> {
        self.core.borrow().engine.unresolvable_named(false)
    }

    /// The kernel-delivered prefixes no `steer-exempt` covers, for the
    /// refusal that names them.
    pub fn unexempted_local(&self) -> Vec<String> {
        self.core
            .borrow()
            .engine
            .unexempted_local()
            .iter()
            .filter_map(|p| match p {
                packetframe_common::fib::IpPrefix::V4 { addr, prefix_len } => {
                    Some(format!("{}/{prefix_len}", std::net::Ipv4Addr::from(*addr)))
                }
                packetframe_common::fib::IpPrefix::V6 { .. } => None,
            })
            .collect()
    }

    /// Hand the exemption tripwire a reloaded exemption set.
    /// Whether the NIC holds any steering rule right now.
    ///
    /// Read by the reconfigure path to decide whether a request that
    /// installs nothing may still commit its drift scope: with no
    /// rules installed there are no old exemptions to describe, so the
    /// staged config IS what a scan should judge.
    pub fn steering_rules_installed(&self) -> bool {
        !self.core.borrow().steering.installed().is_empty()
    }

    /// Adopt the staged scope now — for the path where the request
    /// performs no steering action at all.
    pub fn commit_drift_scope(&self) {
        self.core.borrow_mut().commit_drift_scope();
    }

    pub fn stage_drift_scope(&self, scope: crate::drift::DriftScope) {
        self.core.borrow_mut().stage_drift_scope(scope);
    }

    /// The two trait views the driver's tick takes.
    pub fn views(&self) -> (ObserveView, EffectsView) {
        (
            ObserveView {
                core: Rc::clone(&self.core),
                feed_batch_ready: false,
            },
            EffectsView {
                core: Rc::clone(&self.core),
            },
        )
    }

    /// Drain events produced by completed work (verify verdicts), for
    /// the loop to feed through `Driver::inject`.
    pub fn take_pending(&self) -> Vec<Event> {
        std::mem::take(&mut self.core.borrow_mut().pending)
    }

    /// A verdict re-run since the last call ([`Observe::poll_reverify`]),
    /// for the loop to record as the latest completed verify. Never an
    /// event: a re-run refreshes what `fib-synced` reports and decides
    /// nothing ([`crate::verify::ReverifySchedule`]).
    pub fn take_refreshed_verify(&self) -> Option<crate::verify::VerifyOutcome> {
        self.core.borrow_mut().refreshed_verify.take()
    }

    /// Keep the engine's socket deadline keyed to the budget in force.
    /// Called by the loop after every tick with
    /// `driver.supervisor().is_steered()`.
    pub fn set_steered(&self, steered: bool) {
        self.core.borrow_mut().engine.set_steered(steered);
    }

    /// Whether the API handshake failed in a way retrying cannot fix
    /// (CRC mismatch, unknown message, refusal). The loop uses this to
    /// stop burning the startup budget on a VPP that can never answer.
    /// The VPP binary every spawn executes: whatever is on disk at that
    /// path when the spawn happens.
    pub fn vpp_binary(&self) -> PathBuf {
        self.core.borrow().vpp_binary.clone()
    }

    /// The supervised process's pid, when there is one.
    pub fn vpp_pid(&self) -> Option<i32> {
        self.core.borrow().process.as_ref().map(|p| p.pid())
    }

    pub fn api_incompatible(&self) -> bool {
        self.core.borrow().engine.api_incompatible()
    }

    /// Status inputs, observed: last verify, counts, port links, the
    /// last API error, and any store failure from a path that could not
    /// refuse.
    pub fn status(&self) -> RuntimeStatus {
        // Ask the NIC whether it still holds what the ledger claims,
        // at most once per STEER_AUDIT_EVERY. Rate-limited on the REAL
        // clock rather than the driven one: this is a hardware poll,
        // not a supervision deadline, and pacing it off a clock a test
        // can fast-forward would turn every driven tick into an ioctl.
        //
        // Detection only. Nothing here re-asserts, and the ledger is
        // never touched — a wrong answer costs a health line, not a
        // forwarding decision. Repair is the operator's `reconfigure`.
        {
            let mut c = self.core.borrow_mut();
            let now = std::time::Instant::now();
            // An EMPTY ledger claims nothing, so nothing can be
            // missing from it. Clearing here rather than skipping is
            // the fix for the obvious version of this: guarding the
            // whole audit on a non-empty ledger meant an unsteer after
            // a drift reading froze `steer_missing` at its last value
            // and blocked every future audit, so status reported
            // missing rules forever on a port that was deliberately
            // off (review finding).
            if c.steering.installed().is_empty() {
                c.steer_missing = 0;
                c.steer_gone_at.clear();
                c.steer_stray = 0;
                c.steer_audit_error = None;
                c.last_steer_audit = None;
                // Not while a port holds an RSS workaround: that port is
                // still watched for its repair, at the sample pace.
                if c.kernel_path.avoided().is_empty() {
                    c.kernel_watch.clear();
                }
            }
            let due = c
                .last_steer_audit
                .is_none_or(|t| now.duration_since(t) >= STEER_AUDIT_EVERY);
            if due && !c.steering.installed().is_empty() {
                c.last_steer_audit = Some(now);
                match c.steering.missing_from_nic() {
                    Ok(audit) => {
                        if !audit.missing.is_empty() && c.steer_missing != audit.missing.len() {
                            // NAMES NO REMEDY. The audit runs in every
                            // state, and the remedy depends on the state:
                            // `reconfigure` reconciles steering only from
                            // `Ready`/`Steered`, so this line promised it
                            // during adopted resyncs and backoffs, where
                            // it answers "not converged" and changes
                            // nothing (observed on the shadow,
                            // 2026-08-12). `steering_health` already
                            // selects the right remedy from the state and
                            // is tested to; a second copy here is a copy
                            // that cannot see what it needs and drifts
                            // from the one that can.
                            tracing::warn!(
                                missing = ?audit.missing,
                                "steering rules this target needs are not in the NIC; \
                                 traffic for them is on the eBPF tier. `packetframe \
                                 status` names the remedy for the current state"
                            );
                        }
                        c.steer_missing = audit.missing.len();
                        c.steer_gone_at = audit.gone.clone();
                        if !audit.stray.is_empty() && c.steer_stray != audit.stray.len() {
                            // Same reason as the missing arm above, and
                            // the stray remedy is the one that must not
                            // be waited on — the health line says so,
                            // with the by-hand `ethtool` removal for
                            // where reconfigure will not run.
                            tracing::warn!(
                                stray = ?audit.stray,
                                "rules are still steering a port this config asks to leave \
                                 unsteered; `packetframe status` names the remedy for the \
                                 current state"
                            );
                        }
                        c.steer_stray = audit.stray.len();
                        c.kernel_watch.keeps_observed = audit.keeps_observed;
                        // Taken from the audit rather than cleared: a
                        // pass that proved drift AND could not read the
                        // rest is an incomplete answer, and clearing
                        // here published it as a complete one (review
                        // finding). `None` is the only thing that says
                        // the whole target was checked.
                        if let Some(why) = &audit.unreadable {
                            tracing::warn!(
                                error = %why,
                                confirmed = audit.missing.len(),
                                "steering audit was incomplete; the count is a floor"
                            );
                        }
                        c.steer_audit_error = audit.unreadable;
                    }
                    // A NIC we cannot read is not a NIC we can call
                    // wrong — the last count stands. But it is not a
                    // NIC we can call RIGHT either, and publishing the
                    // stale count alone let a persistently unreadable
                    // NIC keep reporting the last clean answer forever
                    // (review finding). Record the failure so health
                    // can say the answer is unknown.
                    Err(e) => {
                        tracing::warn!(error = %e, "steering audit could not read the NIC");
                        c.steer_audit_error = Some(e);
                    }
                }
            }
            // The kernel path every port with rules in the ledger hands
            // its exempt traffic to: queue-0 and total receive, and the
            // PF's drops, every `kernel_path::SAMPLE_EVERY` on the real
            // clock — a host read, like the audit above, not a
            // supervision deadline.
            let mut ports: Vec<String> =
                c.steering.installed().into_iter().map(|(i, _)| i).collect();
            // And every port holding an RSS workaround for dead queues,
            // steered or not: the record keeps the row, and only a look
            // at the port can see the re-open that repairs it.
            ports.extend(c.kernel_path.avoided().into_iter().map(|a| a.iface));
            ports.sort();
            ports.dedup();
            if !ports.is_empty() {
                let keeps = c.steering.keep_forms();
                let core = &mut *c;
                core.kernel_watch
                    .tick(now, &ports, core.kernel_path.as_mut(), &keeps);
            }
        }
        {
            let mut c = self.core.borrow_mut();
            let now = std::time::Instant::now();
            let due = c
                .last_null_sample
                .is_none_or(|t| now.duration_since(t) >= ERROR_COUNTERS_EVERY);
            if due && c.engine.is_connected() {
                c.last_null_sample = Some(now);
                c.engine.sample_error_counters();
            }
            // A COMPLETED result, if the scanner finished a pass
            // since the last look. Never a scan performed here: this
            // is the thread that answers pings, stops and steering
            // requests, and a 1.05M-prefix dump on it would delay all
            // three (review finding).
            // A COMPLETED result, and only one scanned under the
            // CURRENT scope: a pass already in flight when a
            // reconfigure landed is answering about the exemptions
            // that were in force when it started, and publishing that
            // as the new config's verdict is how a newly blackholed
            // path would read as covered (review finding).
            let report = c.drift_scanner.as_ref().and_then(|s| {
                let current = s.generation();
                s.take_result().map(|r| (r, current))
            });
            if let Some((r, _)) = &report {
                c.drift_scan_ms = Some(r.took.as_millis() as u64);
            }
            let fresh = report.and_then(|(r, current)| {
                if r.generation == current {
                    return Some(r.result);
                }
                tracing::debug!(
                    scanned_under = r.generation,
                    current,
                    "discarding a drift result about a superseded scope"
                );
                None
            });
            // Whether a verdict about the CURRENT config exists at
            // all. Until one does — the first pass after attach, or
            // after a scope change — the tripwire has nothing to say
            // and must not say `0`.
            if let Some(s) = c.drift_scanner.as_ref() {
                let current = s.generation();
                if fresh.is_some() {
                    c.drift_result_gen = Some(current);
                }
                // PENDING, not "unscanned": a deployment with no
                // tripwire installed at all (non-Linux, or a config
                // the loader gave no watcher) is not waiting for
                // anything, and degrading it would report a missing
                // feature as a broken one.
                c.drift_pending = c.drift_result_gen != Some(current);
            }
            if let Some(result) = fresh {
                match result {
                    Ok(found) => {
                        if !found.lines.is_empty() && c.drift_uncovered != found.lines {
                            tracing::warn!(
                                paths = ?found,
                                "kernel path(s) VPP cannot take are not covered by any \
                                 `steer-exempt`; steered traffic for them dies at VPP's \
                                 default route instead of falling back to the kernel. Add \
                                 a steer-exempt for each, or stop steering the port"
                            );
                        }
                        c.drift_routes = found.routes;
                        c.drift_uncovered = found.lines;
                        c.drift_unreadable = None;
                        // Settled HERE, against the ledger: the scan
                        // thread cannot read the engine, and whether VPP
                        // holds a prefix is the engine's to say.
                        let core = &mut *c;
                        let engine = &core.engine;
                        let accepts = core.drift_accepts6.get();
                        if let Some(lines) =
                            core.drift_v6
                                .absorb(found.v6, |p| engine.holds_v6(p), &accepts)
                        {
                            tracing::warn!(
                                paths = ?lines,
                                "IPv6 kernel path(s) VPP cannot take while a port diverts \
                                 IPv6; diverted traffic for them dies in VPP instead of \
                                 reaching the kernel path. No IPv6 exemption exists: fix the \
                                 feed if VPP should carry the route, or keep the traffic \
                                 with `steer-keep6`, or stop diverting the port, or accept \
                                 the risk with `drift-accept6`"
                            );
                        }
                    }
                    // The previous findings stand — an unreadable
                    // kernel is not evidence the routes went away —
                    // but the failure is published, so a scan that
                    // never succeeds cannot pass for a quiet one.
                    // Both families: the v6 half never ran.
                    Err(e) => {
                        tracing::debug!(error = %e, "route-drift scan failed");
                        c.drift_v6.scan_failed(&e);
                        c.drift_unreadable = Some(e);
                    }
                }
            }
        }
        // Before anything below reads a count or a name, so every one of
        // them in this status is judged against the same accept set.
        self.core.borrow_mut().sync_unresolvable_accepts6();
        self.core.borrow_mut().sync_ix_nets();
        let c = self.core.borrow();
        // ONE reading, used for both the verdict and the question of
        // whether it has been seen before: asking twice could pair a
        // verdict from one sample with the identity of the next.
        let reading = authority_reading(&c.completeness);
        RuntimeStatus {
            counts: c.engine.counts(),
            pending_ops: c.engine.pending().len() as u64,
            parked_ops: c.engine.pending().withheld_len() as u64,
            last_verify: c.engine.last_verify().cloned(),
            port_links: c.engine.port_links(),
            api_error: c.engine.last_api_error().map(str::to_string),
            store_error: c.last_store_error.clone(),
            drain_error: c.last_drain_error.clone(),
            source_backlog: c.source.backlog(),
            steer_hold: c.steer_hold(),
            steer_configured_ports: c.steering.configured_ports(),
            ports_waiting: c
                .port_watch
                .as_ref()
                .map(|w| w.waiting())
                .unwrap_or_default(),
            port_replan_pending: c
                .port_watch
                .as_ref()
                .and_then(|w| w.replan_pending().map(str::to_string)),
            local_routes_waiting: c.engine.attached_routes_waiting(),
            v6_divert_waiting: c
                .port_watch
                .as_ref()
                .map(|w| w.v6_waiting())
                .unwrap_or_default(),
            steer_v6_divert: v6_divert_summary(&c.steering.installed_plan()),
            steer_v6_only: {
                let plan = c.steering.installed_plan();
                !v6_divert_summary(&plan).is_empty() && !installs_v4_diversion(&plan)
            },
            v6_half_held: c
                .engine
                .handback_wanted()
                .then(|| {
                    c.v6_table
                        .describe(c.v6_unresolvable(), std::time::Instant::now())
                })
                .flatten(),
            v4_only_steered_secs: c.v4_only_steered_at.map(|t| t.elapsed().as_secs()),
            v6_half_fault: c.engine.handback_wanted()
                && matches!(
                    c.v6_table,
                    V6TableGate::Held {
                        why: V6Held::Mismatch { .. },
                        ..
                    }
                ),
            handback: c.engine.handback_status(),
            icmp6_source: c.engine.icmp6_source(),
            mss_clamp: c.engine.mss_clamp_status(),
            resync_deferred: c
                .deferred_resync
                .map(|d| (c.source.route_count(), d.floor())),
            // `want` is the authority's own count so the status row can
            // say how far along the dump is; 0 until its first report,
            // which the row words for separately.
            inbound_first: c.inbound.as_ref().map(|i| {
                let mut st = i.status(std::time::Instant::now());
                st.holes = c.inbound_holes().map(|h| h.brief());
                st
            }),
            fresh_hold: c.fresh_hold.as_ref().map(|_| {
                (
                    c.source.route_count(),
                    c.completeness
                        .as_ref()
                        .and_then(|h| h.latest_verdict().0)
                        .map_or(0, |r| r.authority_routes),
                )
            }),
            steer_missing: c.steer_missing,
            steer_stray: c.steer_stray,
            steer_audit_error: c.steer_audit_error.clone(),
            shadowed_routes: c.engine.shadowed_routes(),
            kernel_delivered_routes: c.engine.kernel_delivered_routes(),
            unresolvable_named: c.engine.unresolvable_named(false),
            ix_waiting_named: c.engine.ix_waiting_named(),
            unresolvable_named_v6: if c.engine.counts().v6.is_some() {
                c.engine.unresolvable_named(true)
            } else {
                Vec::new()
            },
            unresolvable_accepted_v6: c.engine.unresolvable_accepted_named(),
            unresolvable_accepts_unmatched_v6: c.engine.unresolvable_accepts_unmatched(),
            null_drops: c.engine.null_drops(),
            neighbour_counters: c.engine.neighbour_counters(),
            kernel_path: c.kernel_watch.report(
                &c.steering.keep_forms(),
                &c.kernel_path.queue0_irqs(),
                &c.kernel_path.avoided(),
            ),
            queues_stuck: c
                .queue_watch
                .stuck()
                .iter()
                .map(|f| f.to_string())
                .collect(),
            neighbours_unplaced: c
                .engine
                .unplaced_neighbours()
                .into_iter()
                .map(|(nh, dev, port)| match port {
                    None => format!("{nh} on {dev}"),
                    Some(p) => format!("{nh} on {dev} (behind {p}, which has no subif for it)"),
                })
                .collect(),
            neighbour_moves: c.engine.placement_moves(),
            neighbours_flooded: c.engine.flooding_neighbours() as u64,
            fdb_unreadable: c.engine.fdb_unreadable(),
            drift_uncovered: c.drift_uncovered.clone(),
            drift_routes: c.drift_routes,
            drift_pending: c.drift_pending,
            drift_unreadable: c.drift_unreadable.clone(),
            drift_scan_ms: c.drift_scan_ms,
            drift_scope_stale: c.drift_scope_stale.clone(),
            drift_v6: c.drift_v6.clone(),
            preserved_fib: c.seeded.is_some(),
            awaiting_reconciliation: c
                .deferred_resync
                .as_ref()
                .and_then(DeferredResync::feed)
                .is_some_and(|f| {
                    f.awaits_reconciliation(
                        c.completeness.is_some(),
                        c.feed_session.as_ref().map(|s| s.liveness()),
                    )
                }),
            seeded_door_refused: c
                .deferred_resync
                .as_ref()
                .and_then(DeferredResync::seeded_door_refused),
            authority: authority_posture(
                c.completeness.is_some(),
                c.deferred_resync
                    .as_ref()
                    .and_then(DeferredResync::feed)
                    .is_some_and(|f| f.demoted),
                // The steered stages consult the authority; the diff stage
                // does not.
                c.deferred_resync
                    .as_ref()
                    .and_then(DeferredResync::feed)
                    .is_some(),
                // The SAME recompute the release path applies, not a
                // re-derivation of it: the health line and the gate must
                // not be able to disagree about whether the authority is
                // currently permitting.
                authority_current(&c.completeness, c.source.route_count()),
                reading.as_ref().map(|r| r.verdict.clone()),
                // Read, never advanced, from the run the tick path
                // keeps. A fault this reading has already contributed to
                // that run confirms itself only if the run started at a
                // DIFFERENT sample.
                authority_fault_confirmed(c.authority_fault_since, reading.as_ref()),
            ),
        }
    }
}

/// How often to ask the NIC whether it still holds the rules the ledger
/// names.
///
/// Two ioctls per steered interface per interval, so 30 s is free even
/// on a fully steered box. Sized against how long a silently-partial
/// offload should be allowed to go unnoticed rather than against any
/// hardware limit — on the shadow it went two minutes and would have
/// gone indefinitely.
const STEER_AUDIT_EVERY: Duration = Duration::from_secs(30);

/// How often to take one error-counter read (null-drop, glean and
/// ARP-reply gauges).
///
/// Each tick is ONE `cli_inband` round trip on the API socket, which
/// shares VPP's main thread with the route batches, alternating between
/// `show errors` and `show ip neighbor-stats`
/// ([`crate::engine::ConvergenceEngine::sample_error_counters`]). So a
/// tick never blocks this thread longer than the single null-drop read
/// did, and at 30 s each read keeps the 60 s cadence the null-drop
/// gauge always had — invisible next to the liveness ping while still
/// giving Prometheus a usable rate.
const ERROR_COUNTERS_EVERY: Duration = Duration::from_secs(30);

/// How often the bridge-FDB tripwire scans for hosts behind a port
/// other than their `local-route` declaration. One netlink dump; a
/// moved host is a provisioning-scale event, so a minute of latency
/// on the tripwire costs nothing.
/// How often bridge-neighbour placement is checked against the FDB. Cheap
/// on this thread — the kernel topology serves a snapshot its own thread
/// keeps fresh (`topology::FDB_REFRESH`) — so the move-detection window
/// is the two intervals together, a few seconds.
const PLACEMENT_EVERY: Duration = Duration::from_secs(2);

/// How often to check the kernel's routes against the exemptions.
///
/// One route dump per minute. The sets this watches are edited by
/// routing daemons, not by hand — the reference primary's tunnel host
/// routes come from bird — so the interesting change arrives without
/// anyone touching packetframe, which is the whole argument for
/// scanning on a clock rather than at config load.
const DRIFT_SCAN_EVERY: Duration = Duration::from_secs(60);

/// How long links must have been quiet before a drift scan starts — see
/// [`crate::drift::Pacing`]. A judgement, not a measurement: one scan
/// interval, and longer than the ~40 s the 2026-10-07 bridge toggle held
/// the box. Routes a daemon reinstalls once sessions come back up can
/// still be churning after it; the scan abandons itself only for a link
/// change, so it can read through that.
const DRIFT_SETTLE: Duration = Duration::from_secs(60);

/// The longest a due drift scan waits for links to settle before it runs
/// regardless: under a link that never stops flapping the tripwire still
/// looks every five minutes rather than never.
const DRIFT_MAX_DEFER: Duration = Duration::from_secs(300);

/// What the completeness authority can currently say, for the health
/// text.
///
/// Three states rather than a bool plus a second bool, because the
/// interesting case is neither "configured" nor "absent": an authority
/// that exists but whose word this deferral may not use. Reported as
/// one field so the two cannot disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityPosture {
    /// No `require-table-complete` handle; the proxies stand alone.
    Absent,
    /// Configured, usable, and currently permitting.
    Attesting,
    /// Configured, but this deferral saw the feed flap and has not yet
    /// seen the current epoch reconciled, so the authority's word
    /// cannot be trusted to describe the current stream.
    DemotedByFlap,
    /// Configured, usable, currently saying NO — **and the running
    /// deferral is one that asks.** Its report does not describe the
    /// mirror as it is now, so `authority_current` vetoes release
    /// regardless of floor, liveness or quiescence.
    ///
    /// Added because the posture could not express it, and that gap had
    /// a measured cost. On the shadow (2026-08-12) a box whose local
    /// bird holds 13 routes against a 1.3M-route mirror sat deferred
    /// for 23 hours reading `Attesting`, while the health line told the
    /// operator to wait for the source to go quiet — the one thing that
    /// could never release it. A veto does not clear on its own: it
    /// clears when the authority's report agrees with the mirror, or
    /// not at all.
    ///
    /// Scoped to the deferral by `authority_posture`, because only the
    /// steered stages consult the authority; the diff stage
    /// releases on floor-and-quiet and a disagreeing authority there is
    /// not blocking anything.
    ///
    /// And scoped to the PERSISTENT verdict, `AuthorityMismatch`.
    /// `assess()` already draws that line — "short of the authority is a
    /// mirror still loading — wait; larger than the authority cannot be
    /// a loading state at all" — and the first version of this variant
    /// flattened all four non-permitting verdicts into it, so a box
    /// whose first integrity check had simply not run yet was told that
    /// waiting would not help. That fires at every startup on a box
    /// with an authority (review finding).
    ///
    /// And scoped to a fault seen in TWO DISTINCT SAMPLES. The verdict
    /// alone cannot carry that: a report's two counts are taken a moment
    /// apart, so a bulk withdrawal in that moment manufactures one
    /// `AuthorityMismatch` out of a healthy pair. A first such sample
    /// reports `AwaitingAuthority` — release is blocked either way — and
    /// this variant is reached when the next report says the same thing.
    /// See [`authority_fault_confirmed`].
    Vetoing,
    /// Configured, currently not permitting, for a reason that clears
    /// itself: no report yet (`Unknown`), one that aged out (`Stale`),
    /// a mirror still short of the authority (`Incomplete`), or a
    /// mismatch that only ONE sample has reported and no second has
    /// confirmed. The integrity checker publishes a fresh report every
    /// interval and the deferral releases on its own.
    ///
    /// Distinct from `Vetoing` because the operator action differs
    /// completely — wait, versus go and find out which bird `birdc` is
    /// talking to — and distinct from `Attesting` because release IS
    /// currently blocked, which a line saying "attesting" would deny.
    AwaitingAuthority,
}

/// `"<port> vlan <ids>"` for every port whose plan diverts
/// IPv6, in plan order — the phrase the steering row prints.
pub fn v6_divert_summary(plans: &[(String, u32, crate::steer::RuleSet)]) -> Vec<String> {
    plans
        .iter()
        .filter_map(|(iface, _, plan)| {
            let vlans = plan.v6_divert_vlans();
            (!vlans.is_empty()).then(|| {
                format!(
                    "{iface} {}",
                    crate::steer::V6Steering::describe_vlans(&vlans)
                )
            })
        })
        .collect()
}

/// Whether any installed plan diverts IPv4 — the other half of what the
/// steering row claims, read from the same installed rules.
pub fn installs_v4_diversion(plans: &[(String, u32, crate::steer::RuleSet)]) -> bool {
    plans.iter().any(|(_, _, plan)| {
        plan.rules.iter().any(|r| {
            r.action == crate::steer::RuleAction::Divert
                && matches!(r.shape, crate::steer::RuleMatch::V4 { .. })
        })
    })
}

/// One coherent snapshot of the runtime's observable state, for the
/// health surface. Everything in it came from an observation.
#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    pub counts: crate::sink::SinkCounts,
    pub pending_ops: u64,
    pub parked_ops: u64,
    pub last_verify: Option<crate::verify::VerifyOutcome>,
    pub port_links: Vec<crate::status::PortLink>,
    pub api_error: Option<String>,
    pub store_error: Option<String>,
    /// Why the last drain failed. See `Core::last_drain_error`.
    pub drain_error: Option<String>,
    /// How many ports the config asks to steer. See
    /// [`Steering::configured_ports`].
    pub steer_configured_ports: usize,
    /// Member ports out of the ntuple work while administratively down
    /// ([`crate::port_wait`]).
    pub ports_waiting: Vec<String>,
    /// `v6-divert` VLANs a `vlans all` steering port's bridge does not
    /// carry yet, one line per port ([`crate::port_wait::PortWatch::v6_waiting`]).
    pub v6_divert_waiting: Vec<String>,
    /// `local-route` lines waiting for their VLAN on a `vlans all` port
    /// ([`crate::engine::ConvergenceEngine::attached_routes_waiting`]).
    pub local_routes_waiting: Vec<String>,
    /// A port came up and the steering has not taken a plan with it in
    /// yet: why, or "planning" while it simply has not run.
    pub port_replan_pending: Option<String>,
    /// Where the INSTALLED steering diverts IPv6, one
    /// `"<port> vlan <ids>"` / `"<port> untagged"` per port — read from
    /// [`Steering::installed_plan`], so it names what reached the NIC,
    /// not what the config wants. Empty when no v6 is diverted.
    pub steer_v6_divert: Vec<String>,
    /// The installed plan diverts IPv6 and no IPv4 at all (a v6-only
    /// allowlist beside `v6-divert`), so the steering row must not
    /// claim allowlisted IPv4 is diverted. See [`installs_v4_diversion`].
    pub steer_v6_only: bool,
    /// Why the IPv6 half the config diverts is held back by the IPv6
    /// table while a fresh VPP loads it ([`V6TableGate`]): `loading`,
    /// unresolvable routes with the grace left, or a failed check. `None`
    /// when the config diverts no IPv6 or the gate is open.
    pub v6_half_held: Option<String>,
    /// The hold is a fault: the IPv6 table check found mismatches.
    pub v6_half_fault: bool,
    /// How long a steer has diverted IPv4 alone while the v6 half waits
    /// for the IPv6 table, in seconds; `None` when it is not doing so.
    pub v4_only_steered_secs: Option<u64>,
    /// The IPv6 hand-back path, while it is wanted or built
    /// ([`crate::handback`]).
    pub handback: Option<crate::handback::HandbackStatus>,
    /// The global address VPP sources ICMPv6 errors from, as read back
    /// on its loopback ([`ConvergenceEngine::icmp6_source`]). `None`
    /// while `steer_v6_divert` is non-empty means diverted IPv6 gets no
    /// Time Exceeded or Packet Too Big from VPP at all.
    pub icmp6_source: Option<std::net::Ipv6Addr>,
    /// The `mss-clamp vlan` lines and which are not in place
    /// ([`crate::mss_clamp`]).
    pub mss_clamp: crate::mss_clamp::ClampStatus,
    /// Changes the source is holding that the engine has not pulled yet.
    ///
    /// Distinct from `pending_ops`, which is what the engine has pulled
    /// and not yet sent. Both can be non-zero at once and they fail
    /// differently: a backlog here means the engine is not draining, a
    /// backlog there means VPP is not accepting.
    pub source_backlog: u64,
    /// Why a first steer would be held right now — the same
    /// [`Core::steer_hold`] the steer and its retry refuse on, so the
    /// status rows say what a held steer waits for without re-deriving
    /// it. `None` for a target that diverts nothing.
    pub steer_hold: Option<SteerHold>,
    /// `Some((have, want))` while an adopted resync is deferred for a
    /// still-loading route source. See `Core::deferred_resync`.
    pub resync_deferred: Option<(u64, u64)>,
    /// `Some((have, want))` while a fresh convergence holds verify for
    /// the completeness authority. See [`FreshHold`] and the status
    /// row's doc in `status.rs`.
    pub fresh_hold: Option<(u64, u64)>,
    /// The fresh load's inbound-first steer, while armed.
    pub inbound_first: Option<crate::inbound::InboundFirstStatus>,
    /// What the authority can say right now — the deferral health text
    /// depends on it: an attested deployment's below-floor wait
    /// resolves through the authority and telling it to "add bird"
    /// recommends the thing it already has, while a demoted one is
    /// waiting on something else entirely.
    pub authority: AuthorityPosture,
    /// The deferral's floor door waits for the feed session, up now, to
    /// reconcile its current epoch: the route source's InitiationComplete
    /// is outstanding, and with no authority to attest the table, or one
    /// a flap demoted, nothing else may say the dump is done. Read from
    /// the predicate the gate applies ([`completion_evidence`]).
    pub awaiting_reconciliation: bool,
    /// The FIB being converged is the previous process's, adopted from
    /// its preserved route ledger and not yet verified by this one. See
    /// `Core::seeded` and `StatusSnapshot::preserved_fib`.
    pub preserved_fib: bool,
    /// The steered seeded diff's early door refused the diff its walk
    /// found, so this deferral waits for the replay to go quiet. See
    /// [`SeededDiffRefusal`].
    pub seeded_door_refused: Option<SeededDiffRefusal>,
    /// How many rules the ledger names that the NIC no longer holds, as
    /// of the last audit. See [`STEER_AUDIT_EVERY`].
    pub steer_missing: usize,
    /// Rules still steering a port the config leaves unsteered. See
    /// [`SteeringAudit::stray`].
    pub steer_stray: usize,
    /// Why the last steering audit could not read the NIC, if so.
    pub steer_audit_error: Option<String>,
    /// Mirror prefixes a `local-route` is currently suppressing. See
    /// [`crate::engine::ConvergenceEngine::shadowed_routes`].
    pub shadowed_routes: u64,
    /// [`crate::engine::ConvergenceEngine::kernel_delivered_routes`].
    pub kernel_delivered_routes: u64,
    /// [`crate::engine::ConvergenceEngine::unresolvable_named`], IPv4.
    pub unresolvable_named: Vec<String>,
    /// [`crate::engine::ConvergenceEngine::ix_waiting_named`]: the next
    /// hops the routes waiting on exchange members wait on.
    pub ix_waiting_named: Vec<String>,
    /// The same for IPv6, less the routes an `unresolvable-accept6`
    /// names; empty under `v6 off`.
    pub unresolvable_named_v6: Vec<String>,
    /// [`crate::engine::ConvergenceEngine::unresolvable_accepted_named`]:
    /// the accepted unresolvable v6 routes; empty under `v6 off`.
    pub unresolvable_accepted_v6: Vec<String>,
    /// [`crate::engine::ConvergenceEngine::unresolvable_accepts_unmatched`]:
    /// the `unresolvable-accept6` lines naming no unresolvable route.
    pub unresolvable_accepts_unmatched_v6: Vec<String>,
    /// Cumulative null-node drops as last sampled, absent until read.
    pub null_drops: Option<u64>,
    /// VPP's glean and ARP-reply transmit counters as last sampled,
    /// absent until read. See [`crate::engine::NeighbourCounters`].
    pub neighbour_counters: Option<crate::engine::NeighbourCounters>,
    /// The kernel path each port with rules in the ledger hands its
    /// exempt traffic to: keep form, queue-0 IRQ placement, counters.
    /// See [`crate::kernel_path`].
    pub kernel_path: Vec<crate::kernel_path::PortReport>,
    /// Port queues a steered VPP has had stopped for
    /// [`crate::queue_health::WATCH_PERSIST`] or more, as last scanned
    /// ([`crate::queue_health::QueueWatch`]). Empty when all move.
    pub queues_stuck: Vec<String>,
    /// Bridge neighbours the FDB has never placed behind a member port,
    /// `"<nexthop> on <device>"` each: their routes are unresolvable.
    pub neighbours_unplaced: Vec<String>,
    /// Neighbours moved behind another bridge port since start.
    pub neighbour_moves: u64,
    /// Bridged neighbours flooding for want of an FDB placement.
    pub neighbours_flooded: u64,
    /// Why the bridge FDB cannot be read, if it cannot: placements hold at
    /// the last good read, and a move made meanwhile goes unfollowed.
    pub fdb_unreadable: Option<String>,
    /// Kernel paths VPP cannot take that no `steer-exempt` covers.
    pub drift_uncovered: Vec<String>,
    /// How many routes those findings stand for — the gauge's value.
    pub drift_routes: usize,
    /// A scan is outstanding for the CURRENT configuration — the
    /// tripwire has no verdict yet, which is not the same as a clean
    /// one. False when no tripwire is installed.
    pub drift_pending: bool,
    /// Why the last drift scan could not read the kernel, if so.
    pub drift_unreadable: Option<String>,
    /// How long the latest finished drift scan took, ms; `None` until one
    /// finishes.
    pub drift_scan_ms: Option<u64>,
    /// Why the scan cannot say which exemptions the NIC holds, if so.
    pub drift_scope_stale: Option<String>,
    /// The IPv6 half of the tripwire.
    pub drift_v6: crate::drift::V6DriftState,
}

impl RuntimeStatus {
    /// IPv6's ledger as this status's `fib-v6` row renders it, for the
    /// verify summary the same status renders
    /// ([`crate::status::FibSync::from_outcome`]): built from the very
    /// fields that row reads, so the two cannot name a route differently.
    /// `None` under `v6 off`.
    pub fn v6_ledger(&self) -> Option<crate::verify::V6Ledger> {
        let v6 = self.counts.v6?;
        Some(crate::verify::V6Ledger {
            unresolvable: v6.unresolvable,
            withheld: v6.withheld,
            named: self.unresolvable_named_v6.clone(),
            accepted: self.unresolvable_accepted_v6.clone(),
        })
    }
}

impl Core {
    /// Hand the steering the watch's out-of-service ports, and record
    /// each admin-state change as an event ([`crate::port_wait`]).
    fn out_of_service_changed(&mut self, changes: &[crate::port_wait::Change]) {
        let Some(w) = self.port_watch.as_ref() else {
            return;
        };
        let (dark, steer) = (w.waiting(), w.waiting_to_steer());
        self.steering.set_out_of_service(&dark, &steer);
        if changes.is_empty() {
            return;
        }
        // What the audit last said was about the old set.
        self.last_steer_audit = None;
        for change in changes {
            let (kind, port) = match change {
                crate::port_wait::Change::Down(p) => (event_kind::PORT_WAITING, p),
                crate::port_wait::Change::Up(p) => (event_kind::PORT_IN_SERVICE, p),
                crate::port_wait::Change::Reshaped(p) => (event_kind::PORT_RESHAPED, p),
            };
            event_log::Event::info(crate::MODULE_NAME, kind)
                .field("port", port.clone())
                .emit();
        }
    }

    /// A freshly spawned child whose identity cannot be made durable —
    /// the store refused it, or its boot_id could not be read — must
    /// not survive unrecorded, and must not be *forgotten* either.
    ///
    /// Termination is attempted; the disposition decides everything.
    /// `SafeToRelease`: the child is gone and the spawn simply failed.
    /// `MustLeak`: the child survived SIGKILL (VFIO/DMA), and the first
    /// version of this path dropped the handle anyway — discarding the
    /// one observer (the pidfd) that will ever report the late exit,
    /// and leaving `SpawnFailed`'s retry free to start a second VPP
    /// over a VF the survivor may still be DMAing through. The handle
    /// is retained, so `spawn` refuses while it exists.
    ///
    /// Deliberately, **no `TerminationFailed` is queued here.** The
    /// `SpawnFailed` this returns drives the supervisor's `fail()`,
    /// whose `Kill` action re-runs termination against the retained
    /// handle — and the *executor* emits `TerminationFailed` if that
    /// kill still reports `MustLeak`. Queuing one here as well was a
    /// second clock for one deadline, and a stale one: if the child
    /// died between the two kills, the second returned `SafeToRelease`
    /// and dropped the handle, and the queued event then set `undead`
    /// with no pidfd left alive to ever clear it — permanently
    /// suppressing restarts. Letting the kill path be the sole emitter
    /// means the event exists exactly when the survivor does.
    fn abandon_spawn(&mut self, mut p: VppProcess, why: String) -> String {
        let pid = p.pid();
        match terminate_or_leak(&mut p, TERM_GRACE) {
            Disposition::SafeToRelease => {
                format!("spawned pid {pid} but {why}; the child was terminated")
            }
            Disposition::MustLeak => {
                self.process = Some(p);
                format!(
                    "spawned pid {pid} but {why}; the child SURVIVED termination — \
                     handle retained, the follow-up kill will report it"
                )
            }
        }
    }

    /// Publish which kernel port each of this process's interfaces is,
    /// for flow export ([`packetframe_common::sampler_ports`]).
    fn publish_ports_snapshot(&self) {
        use packetframe_common::sampler_ports::{SampledPort, VppInstance, VppPortsSnapshot};
        let (Some(h), Some(p)) = (&self.sampler_ports, &self.process) else {
            return;
        };
        let ports = self
            .engine
            .attached_ports()
            .iter()
            .map(|a| SampledPort {
                port: a.port.clone(),
                ifindex: crate::sampler::kernel_ifindex(&a.port),
                vpp_name: a.vpp_name.clone(),
                sw_if_index: a.sw_if_index,
            })
            .collect();
        h.publish(VppPortsSnapshot {
            instance: VppInstance {
                pid: p.pid(),
                start_ticks: p.start_ticks(),
                boot_id: crate::process::boot_id().ok(),
            },
            ports,
        });
    }

    /// The process is confirmed gone: invalidate everything learned
    /// from it. Indices are per-instance, the ledger describes a FIB
    /// that no longer exists, and the socket belongs to the dead
    /// process. The next spawn starts from nothing — including
    /// `AttachMode::Fresh`, because the recorded indices died with the
    /// instance (the engine clears its own copy for the same reason).
    fn process_gone(&mut self) {
        self.process = None;
        // Its interface indices died with it.
        if let Some(h) = &self.sampler_ports {
            h.withdraw();
        }
        self.attach_mode = crate::attach::AttachMode::Fresh;
        self.engine.on_process_gone();
        // Both described the dead instance's FIB, and so did a release's
        // walk against the first.
        self.seeded = None;
        self.preserved = None;
        self.release_walk = None;
        // The exit is a fact whether or not it can be recorded; surface
        // the failure, do not block on it.
        let r = self.store.process_changed(None);
        let _ = self.note_persist(r);
    }

    /// The single place a persist outcome is recorded — and the only
    /// place it is cleared.
    ///
    /// Clearing on success matters because the degradation is otherwise
    /// permanent: `last_store_error` was set on every failure and never
    /// reset, so one transient failure (a briefly read-only state dir, a
    /// full filesystem) kept the module out of `nominal()` for the life of
    /// the service even after the record became durable again.
    ///
    /// And a single successful write really does restore the whole
    /// record: [`crate::acquire::FileStore`] saves the entire
    /// `ResourceState` on every observation rather than a delta, so any
    /// write that lands makes the file current — hugepages, VFs,
    /// interface indices and process identity together. That is what
    /// makes "adoption is safe again" a fact rather than a hope.
    /// Returns the outcome so callers that must ACT on a failure — spawn's
    /// persist-or-kill — can still branch on it without bypassing the
    /// recorder. The first version returned `()`, which is precisely why
    /// `spawn` kept its own direct `store.process_changed` call and a
    /// successful spawn-persist never cleared an earlier failure: the
    /// helper's own doc claimed to be the single recorder while one writer
    /// in the same file went around it.
    fn note_persist(&mut self, r: Result<(), String>) -> Result<(), String> {
        match &r {
            Ok(()) => self.last_store_error = None,
            Err(e) => self.last_store_error = Some(e.clone()),
        }
        r
    }

    /// Write the steering ledger through, after any change to it.
    ///
    /// Called on **both** outcomes of steer and unsteer, which is the
    /// whole point. The failure paths are the ones that matter: a
    /// rollback that could not clear a rule, or an unsteer the NIC
    /// refused, leaves rules diverting traffic — and those are exactly
    /// the rules a later `detach --all` has to be able to find.
    /// Recording only successes would persist an empty list at the
    /// moment the record most needs to be non-empty.
    ///
    /// The result goes through [`Self::note_persist`], so a failure
    /// degrades health rather than failing the steer: the rules are in
    /// the NIC either way, and reporting the steer as failed would make
    /// the supervisor believe traffic is not diverted when it is.
    fn record_steering(&mut self) {
        // The ledger just moved, so the cached audit describes a NIC
        // that no longer exists. Invalidate rather than wait out the
        // interval: a successful re-steer would otherwise keep
        // reporting the drift it just repaired for up to
        // STEER_AUDIT_EVERY, which is exactly the window an operator
        // stepping a canary ladder is watching (review finding).
        self.last_steer_audit = None;
        // And what it found gone: the steer re-wrote those slots, and a
        // re-plan may have put a different rule in one, which the hold
        // would then subtract from what the NIC diverts — holding a
        // reconcile that adds nothing until the next audit (review
        // finding, PR #333). That audit is due on the next status read.
        self.steer_gone_at.clear();
        let rules = self.steering.installed();
        let plans = self.steering.installed_plan();
        let r = self.store.steering_changed(&rules, &plans);
        let _ = self.note_persist(r);
        self.place_queue0_irqs();
    }

    /// Bring the queue-0 IRQ placements in line with the keeps the
    /// ledger now holds ([`crate::kernel_path`]): placed for every port
    /// whose keeps this process installed in the queue-0 form, left
    /// alone for ports whose keeps it has not re-installed (inherited —
    /// their form is unknown until the next steer), restored for every
    /// other. Here, on every steer and unsteer, because those are the
    /// only moments the answer changes — and the unsteer of a teardown
    /// is what takes a placement back off.
    fn place_queue0_irqs(&mut self) {
        let ports = self.steering.keep_forms();
        let want: Vec<String> = ports
            .iter()
            .filter(|p| {
                p.verdict
                    .as_ref()
                    .is_some_and(|v| v.form == crate::ntuple::KeepForm::Queue0)
            })
            .map(|p| p.iface.clone())
            .collect();
        let hold: Vec<String> = ports
            .iter()
            .filter(|p| p.verdict.is_none())
            .map(|p| p.iface.clone())
            .collect();
        self.kernel_path.reconcile_queue0(&want, &hold);
        // An RSS table changed for a port's dead queues is NOT put back
        // here: an unsteer, the teardown's included, repairs nothing
        // (`crate::rss_avoid`, "Kept through restarts").
    }

    /// Point steering at a new target, and invalidate the cached audit.
    ///
    /// The audit answers "does the NIC hold what THIS target asks for",
    /// so it is a function of two things — the ledger and the target —
    /// and both have to invalidate it. Only the ledger did, and the
    /// target can move on its own: `retarget` runs before the
    /// reconciling steer, which can refuse at the completeness gate and
    /// return without ever reaching `record_steering`. The answer to
    /// the OLD question then stood for up to STEER_AUDIT_EVERY, and
    /// `reconfigure` republishes status the moment it returns — so an
    /// operator who had just been told the steer was refused could read
    /// `steering healthy` in the same breath (review finding).
    fn retarget(&mut self, targets: Vec<(String, u32, crate::steer::RuleSet)>) {
        // The hand-back path is wanted exactly while the target diverts
        // IPv6; a new want is built by the steer this retarget precedes.
        self.engine
            .set_handback_wanted(crate::handback::plans_divert_v6(&targets));
        self.steering.retarget(targets);
        self.last_steer_audit = None;
        // An armed inbound-first steer follows the new target: its
        // destinations, the drain order, and — when they moved — its
        // milestones, so the gate judges the new subset afresh.
        if self.inbound.is_some() {
            let before = self.inbound.as_ref().map(|i| i.destinations.clone());
            let target = self.steering.target_plan();
            let destinations = crate::steer::inbound_destinations(&target);
            if before.as_deref() != Some(destinations.as_slice()) {
                let began = self.inbound.as_ref().map(|i| i.began);
                self.inbound = None;
                self.engine.set_inbound_first(Vec::new());
                if let (Some(began), false) = (began, destinations.is_empty()) {
                    let ports = crate::steer::inbound_targets(&target)
                        .into_iter()
                        .map(|(p, _, _)| p)
                        .collect();
                    self.engine.set_inbound_first(destinations.clone());
                    self.inbound = Some(crate::inbound::InboundFirst::new(
                        began,
                        destinations,
                        ports,
                    ));
                }
            }
            // Same destinations, other rules (an exemption added, a port
            // gone): the steer that landed is not this target's, so the
            // gate may steer again once the old rules are off.
            let stale = self.steering.installed_plan() != self.steering.target_plan();
            if let (true, Some(i)) = (stale, self.inbound.as_mut()) {
                i.steered = None;
                i.refused = None;
            }
        }
    }

    /// Service the IPv6 hand-back path and hand its readiness to the
    /// steering as the gate on the v6 half.
    ///
    /// With `resteer`, a gate that CHANGED under installed rules asks the
    /// supervisor for a reconcile (`SteerRequested`, which from `Steered`
    /// re-steers without moving the state): ready, the v6 half goes in;
    /// broken, it comes out and IPv4 stays. Only where rules are in the
    /// NIC and the target diverts v6 — never a first steer, which stays
    /// the operator's, and a v6-only port waiting on the path is retried
    /// by the refused steer's own paced retry. The steer path passes
    /// `false`: the steer it precedes already reads the new gate.
    fn service_handback(&mut self, sync: bool, resteer: bool) -> Result<(), EngineError> {
        let served = self.engine.service_handback(sync);
        self.apply_v6_gate(resteer);
        served
    }

    /// Hand the path's readiness to the steering; see
    /// [`Self::service_handback`] for `resteer`.
    fn apply_v6_gate(&mut self, resteer: bool) {
        let path = self.engine.handback_ready();
        let table = self.v6_table.is_open();
        let ready = path && table;
        // Held back: whatever v6 rule the NIC still holds comes out now,
        // whether or not this is a transition — inherited rules meet a gate
        // that STARTS closed, and nothing else would reach them before the
        // adoption's steer. IPv4 is untouched.
        if !ready {
            let why = if path {
                "the IPv6 table is still loading into a fresh VPP"
            } else {
                "the hand-back path is not ready"
            };
            match self.steering.drop_held_v6() {
                Ok(0) => {}
                Ok(n) => {
                    tracing::warn!(
                        rules = n,
                        "IPv6 steering rules were in the NIC while {why}; removed them \
                         (IPv4 steering untouched)"
                    );
                    self.record_steering();
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "IPv6 steering rules are in the NIC while {why}, and could not all be \
                         removed"
                    );
                    self.record_steering();
                }
            }
        }
        // The path's own transitions keep their own events: they say
        // nothing about the IPv6 table, which has its own
        // (`v6_table_ready`, `v6_half_held`).
        if path != self.handback_seen {
            self.handback_seen = path;
            tracing::info!(
                ready = path,
                "IPv6 hand-back path {}",
                if path { "ready" } else { "not ready" }
            );
            let ev = if path {
                event_log::Event::info(crate::MODULE_NAME, event_kind::HANDBACK_READY)
                    .detail("IPv6 hand-back path ready; the IPv6 half of steering is permitted")
            } else {
                event_log::Event::warn(crate::MODULE_NAME, event_kind::HANDBACK_HELD_BACK)
                    .detail("IPv6 hand-back path not ready; the IPv6 half of steering is held back")
            };
            ev.emit();
        }
        if ready != self.v6_gate {
            self.v6_gate = ready;
            self.steering.set_v6_ready(ready);
            tracing::info!(
                ready,
                handback_ready = path,
                v6_table_ready = table,
                "the IPv6 half of steering is {}",
                if ready { "permitted" } else { "held back" }
            );
            if resteer
                && self.engine.steered()
                && self.engine.handback_wanted()
                && !self.steering.installed().is_empty()
            {
                self.pending.push(Event::SteerRequested);
            }
        }
    }

    /// Bring the hand-back path up to date and set the v6 gate from it,
    /// immediately before a steer — the chokepoint every steer passes, so
    /// no v6 diversion is ever installed ahead of the /128s that hand the
    /// router's own traffic back. A failure here never stops the steer:
    /// IPv4 does not wait on the path, the gate stays as it was, and a
    /// lost socket surfaces on the next drain.
    fn gate_v6_for_steer(&mut self) {
        if let Err(e) = self.service_handback(true, false) {
            tracing::warn!(
                error = %e,
                "the IPv6 hand-back path could not be serviced before the steer"
            );
        }
    }

    /// After a steer landed: when the config diverts IPv6 and the IPv6
    /// table gate held the v6 half back, say so once (`v6_half_held`) and
    /// remember when; when the v6 half follows, say how long after
    /// (`v6_half_steered`).
    fn note_v6_half(&mut self) {
        // Nothing diverts IPv6 any more (a reload dropped `v6-divert`):
        // there is no v6 half to follow, and no gap to measure.
        if !self.engine.handback_wanted() {
            self.v4_only_steered_at = None;
            return;
        }
        let now = std::time::Instant::now();
        let diverts_v6 = crate::handback::plans_divert_v6(&self.steering.installed_plan());
        match (self.v4_only_steered_at, diverts_v6) {
            (None, false) if !self.v6_table.is_open() => {
                self.v4_only_steered_at = Some(now);
                let unresolvable = self.v6_unresolvable();
                let why = self
                    .v6_table
                    .describe(unresolvable, now)
                    .unwrap_or_default();
                tracing::info!(
                    reason = %why,
                    "IPv4 steered; the IPv6 half waits for the IPv6 table and follows on its own"
                );
                let v6 = self.engine.counts().v6.unwrap_or_default();
                event_log::Event::info(crate::MODULE_NAME, event_kind::V6_HALF_HELD)
                    .detail(format!(
                        "IPv4 steered; the IPv6 half is held until the IPv6 table is in: {why}"
                    ))
                    .field("reason", self.v6_table.reason().unwrap_or("loading"))
                    .field("v6_installed", v6.installed)
                    .emit();
            }
            (Some(at), true) => {
                self.v4_only_steered_at = None;
                let gap_ms = now.saturating_duration_since(at).as_millis() as u64;
                tracing::info!(gap_ms, "the IPv6 half of steering followed IPv4");
                event_log::Event::info(crate::MODULE_NAME, event_kind::V6_HALF_STEERED)
                    .detail("the IPv6 half of steering followed IPv4")
                    .field("gap_ms", gap_ms)
                    .emit();
            }
            _ => {}
        }
    }

    /// Report a verdict re-run outside a convergence — the verify re-run's
    /// and the IPv6 table check's — and hand it to the loop
    /// ([`Runtime::take_refreshed_verify`]).
    fn report_reverify(&mut self, outcome: crate::verify::VerifyOutcome, cause: &str) {
        // Any verdict that finds IPv6 mismatches shuts the v6 half's gate,
        // a re-run's as much as a convergence's (review finding, PR #443).
        if let V6Check::Mismatched(probes) = V6Check::of(outcome.v6.as_ref()) {
            self.fail_v6_table(probes);
        }
        let summary = outcome.summary_with(self.engine.v6_ledger().as_ref());
        let kind = if outcome.passed() {
            tracing::info!(outcome = %summary, cause = %cause, "verify re-run: passed");
            event_log::Event::info(crate::MODULE_NAME, event_kind::VERIFY_PASSED)
        } else if outcome.restart_worthy() {
            tracing::warn!(
                outcome = %summary,
                cause = %cause,
                remedy = crate::verify::MISMATCH_REMEDY,
                "verify re-run found FIB mismatches; a re-run tears nothing down, so \
                 VPP stays up and steering already in place is unchanged, but no steer \
                 that diverts more is admitted on this verdict, and it is not re-run"
            );
            event_log::Event::warn(crate::MODULE_NAME, event_kind::VERIFY_FAILED)
                .detail("re-run; nothing is torn down by a re-run, and a first steer is held")
        } else {
            tracing::info!(outcome = %summary, cause = %cause, "verify re-run: still incomplete");
            event_log::Event::info(crate::MODULE_NAME, event_kind::VERIFY_INCOMPLETE)
        };
        kind.field("outcome", summary.to_string())
            .field("rerun", true)
            .field("cause", cause.to_string())
            .emit();
        self.refreshed_verify = Some(outcome);
    }

    /// Shut the IPv6 table gate on mismatched IPv6 probes, until a VPP
    /// restart rebuilds the table ([`V6Held::Mismatch`]). Any v6 rule in the
    /// NIC comes out now; IPv4 is untouched.
    fn fail_v6_table(&mut self, probes: u64) {
        if matches!(
            self.v6_table,
            V6TableGate::Held {
                why: V6Held::Mismatch { .. },
                ..
            }
        ) {
            return;
        }
        let since = match self.v6_table {
            V6TableGate::Held { since, .. } => since,
            V6TableGate::Open => std::time::Instant::now(),
        };
        self.v6_table = V6TableGate::Held {
            since,
            why: V6Held::Mismatch { probes },
        };
        let routes = self.engine.counts().v6.map_or(0, |v| v.installed);
        self.announce_v6_failed(probes, routes);
        self.apply_v6_gate(false);
    }

    fn announce_v6_failed(&self, probes: u64, routes: u64) {
        tracing::warn!(
            probes,
            remedy = crate::verify::MISMATCH_REMEDY,
            "the IPv6 table check found VPP disagreeing with the ledger; the IPv6 half of \
             steering stays held until VPP's table is rebuilt (IPv4 is unaffected)"
        );
        event_log::Event::warn(crate::MODULE_NAME, event_kind::V6_TABLE_FAILED)
            .detail(
                "the IPv6 table check found mismatches; the IPv6 half of steering stays held \
                 until a VPP restart rebuilds the table",
            )
            .field("mismatches", probes)
            .field("routes", routes)
            .emit();
    }

    /// IPv6 routes the table is known to be missing: unresolvable ones no
    /// `unresolvable-accept6` names, ones withheld by a full v6 pool, ones
    /// VPP refused (parked out of the active queue), and ones with only
    /// link-local next hops (review finding, PR #443). Each is a prefix a
    /// v6 diversion would drop or send down a less specific route, and
    /// `fib-v6` names every condition.
    fn v6_unresolvable(&self) -> u64 {
        self.engine.counts().v6.map_or(0, |v| {
            v.unresolvable_unaccepted()
                .saturating_add(v.withheld)
                .saturating_add(v.rejected)
                .saturating_add(v.link_local_refused)
        })
    }

    /// Advance the IPv6 table gate ([`V6TableGate`]) on a tick whose drain
    /// proved the engine idle in a converged state (`Ready`/`Steered`),
    /// with VPP answering: the same proofs a verify re-run needs, so a
    /// check run here races nothing. Returns the check's outcome when one
    /// ran, for the caller to hand to the loop as a re-run verdict.
    fn advance_v6_table(
        &mut self,
        now: std::time::Instant,
    ) -> Option<crate::verify::VerifyOutcome> {
        let V6TableGate::Held { since, why } = self.v6_table else {
            return None;
        };
        let v6 = self.engine.counts().v6.unwrap_or_default();
        let crate::engine::SourceBacklog { neighbours, .. } = self.source.backlog_split();
        let allowance = caught_up_allowance(self.source.route_count());
        // Loaded: nothing IPv6 in flight, the source's IPv6 route work
        // within churn, no neighbour change queued, and the last drain
        // landed — `Core::behind`'s caught-up test, for IPv6.
        let loaded = v6.installing == 0
            && self.engine.pending().family_len_capped(true, 0) == 0
            && self.source.route_backlog_family(true, allowance) <= allowance
            && neighbours == 0
            && self.last_drain_error.is_none();
        let check_due = why == V6Held::Loading
            && loaded
            && self
                .v6_checked_at
                .is_none_or(|t| now.saturating_duration_since(t) >= V6_CHECK_RETRY);
        let mut ran = None;
        let check = if check_due {
            self.v6_checked_at = Some(now);
            match self.engine.refresh_verify() {
                Ok(outcome) => {
                    let found = V6Check::of(outcome.v6.as_ref());
                    ran = Some(outcome);
                    Some(found)
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        retry_in_secs = V6_CHECK_RETRY.as_secs(),
                        "the IPv6 table check could not reach VPP; the IPv6 half stays held"
                    );
                    if e.api_lost() {
                        let _ = self.engine.api_ready();
                    }
                    Some(V6Check::Inconclusive)
                }
            }
        } else {
            None
        };
        let unresolvable = self.v6_unresolvable();
        match v6_gate_next(why, loaded, check, unresolvable, now) {
            Ok(next) if next == why => {}
            Ok(next) => {
                self.v6_table = V6TableGate::Held { since, why: next };
                match next {
                    V6Held::Mismatch { probes } => {
                        self.announce_v6_failed(probes, v6.installed);
                    }
                    V6Held::Incomplete { .. } => {
                        tracing::info!(
                            unresolvable,
                            grace_secs = V6_UNRESOLVABLE_GRACE.as_secs(),
                            "the IPv6 table is in and checked, with routes unresolvable or \
                             withheld; the IPv6 half waits for them, and goes in anyway after \
                             the grace"
                        );
                    }
                    V6Held::Loading => {}
                }
            }
            Err(admitted) => {
                self.v6_table = V6TableGate::Open;
                let load_ms = now.saturating_duration_since(since).as_millis() as u64;
                tracing::info!(
                    load_ms,
                    routes = v6.installed,
                    admitted = admitted.as_str(),
                    unresolvable,
                    "the IPv6 table is in; the IPv6 half of steering is permitted"
                );
                let ev = if admitted == V6Admitted::Grace {
                    event_log::Event::warn(crate::MODULE_NAME, event_kind::V6_TABLE_READY).detail(
                        "the IPv6 table is in but some routes are still missing (see fib-v6); \
                         the IPv6 half of steering is let in after the grace, and their traffic \
                         drops or takes a less specific route in VPP",
                    )
                } else {
                    event_log::Event::info(crate::MODULE_NAME, event_kind::V6_TABLE_READY)
                        .detail("the IPv6 table is in; the IPv6 half of steering is permitted")
                };
                ev.field("admitted", admitted.as_str())
                    .field("load_ms", load_ms)
                    .field("routes", v6.installed)
                    .field("incomplete", unresolvable)
                    .emit();
                // The re-steer, when steered: the same transition the
                // hand-back path makes.
                self.apply_v6_gate(true);
            }
        }
        ran
    }

    /// Hand the exemption tripwire the reloaded `steer-exempt` set.
    ///
    /// Called from the same place as `retarget` and for the same
    /// reason the audit is invalidated there: the scan's verdict was
    /// computed against the OLD config the moment this one is
    /// accepted. Also clears the scan clock, so the next status poll
    /// re-reads rather than serving a verdict about a config that no
    /// longer exists — the operator who just added the exemption the
    /// health line asked for should not have to wait out a minute of
    /// it still complaining.
    fn stage_drift_scope(&mut self, scope: crate::drift::DriftScope) {
        if self.drift_scanner.is_some() {
            self.pending_drift_scope = Some(scope);
        }
    }

    /// A steering change failed. If it left rules installed while a
    /// new scope was waiting, the NIC now holds some of one config
    /// and some of another and the scan must say so — see
    /// [`Self::drift_scope_stale`].
    fn note_partial_steer(&mut self) {
        if self.pending_drift_scope.is_some() && !self.steering.installed().is_empty() {
            self.drift_scope_stale =
                Some("a steering change failed partway and left rules installed".into());
        }
    }

    /// Adopt the staged scope, if any — called where a steering action
    /// has just succeeded, so the watcher only ever describes rules
    /// the NIC took.
    fn commit_drift_scope(&mut self) {
        // A successful steering action means the NIC now holds what
        // the current target asks for — including, on the adoption
        // path, rules that were INHERITED and have just been
        // reconciled. That settles the staleness whether or not a
        // scope was staged: startup adoption stages none, so gating
        // this on `pending` left every adopted restart permanently
        // Degraded with the gauge absent until an unrelated
        // reconfigure happened along (review finding).
        self.drift_scope_stale = None;
        let Some(scope) = self.pending_drift_scope.take() else {
            return;
        };
        if let Some(s) = self.drift_scanner.as_ref() {
            let scans_v6 = scope.scans_v6;
            s.set_scope(scope);
            // The findings described the OLD config, so they go —
            // the scanner republishes against the new one on its next
            // pass. The READ failure does not go with them: whether
            // the kernel answers has nothing to do with which config
            // we are judging. (A v6 half the new scope switches off goes
            // entirely — see `V6DriftState::scope_committed`.)
            self.drift_uncovered.clear();
            self.drift_routes = 0;
            self.drift_v6.scope_committed(scans_v6);
        }
    }

    /// Whether a steer against the current target would divert traffic
    /// at all, as opposed to only removing rules.
    ///
    /// The discriminator both gates hang off, named once because both
    /// have to make the same exception and one of them is easy to
    /// forget. A target with no port installs nothing — it is a
    /// reconcile to empty, the shape `steer off` takes — so there is no
    /// traffic for either gate to protect, and refusing it blocks the
    /// one steer whose job is to take traffic OFF VPP.
    fn steer_diverts_traffic(&self) -> bool {
        self.steering.configured_ports() > 0
    }

    /// The completeness verdict a steer would be judged against, or
    /// `None` when nothing would judge it: no authority configured, or
    /// a target that diverts no traffic.
    ///
    /// One accessor because it has two readers that must not disagree:
    /// [`Effects::steer`], which refuses on it, and
    /// [`Observe::steer_permitted`], which decides whether re-attempting
    /// a refused steer is worth anything. A retry keyed to a different
    /// question than the refusal is either a loop that never stops
    /// asking or one that never asks again. The polarity is
    /// [`packetframe_common::fib::Completeness::permits_steering`]'s, on
    /// the type, so only the verdict travels.
    fn steer_verdict(&self) -> Option<packetframe_common::fib::Completeness> {
        self.completeness
            .as_ref()
            .filter(|_| self.steer_diverts_traffic())
            .map(|h| h.verdict())
    }

    /// The completeness verdict a steer is REFUSED on, or `None` when the
    /// completeness gate lets it through: no authority, a target that
    /// diverts nothing, a verdict that permits steering — or a convergence
    /// the seeded fresh door released whose door is still open now
    /// (`seeded_fresh`, [`seeded_fresh_door`]).
    ///
    /// The door is the gate's one exception and it is narrow by
    /// construction. Only a convergence whose verify ran on the door's
    /// evidence has it, and only while every leg still holds: the first GC
    /// (which ends the seed), a feed reconnect, or any authority reading
    /// other than "upstreams loading, nothing else" shuts it, and from then
    /// the authority's verdict alone decides, as it always has. The same
    /// accessor serves the steer and the retry ([`Self::steer_verdict`]
    /// says why they must not disagree).
    fn steer_refusal(&self) -> Option<packetframe_common::fib::Completeness> {
        let verdict = self.steer_verdict()?;
        if verdict.permits_steering() || (self.seeded_fresh && self.seeded_fresh_door_open()) {
            return None;
        }
        Some(verdict)
    }

    /// Arm the inbound-first steer for the fresh load beginning now, when
    /// the target has a port that may steer first: its routes drain
    /// first, and the gate is asked every pass (`crate::inbound`).
    fn arm_inbound_first(&mut self) {
        let target = self.steering.target_plan();
        let destinations = crate::steer::inbound_destinations(&target);
        if destinations.is_empty() {
            tracing::info!(
                "steer-inbound-first: no port steers by destination alone, so every port \
                 waits for the full table"
            );
            return;
        }
        let ports: Vec<String> = crate::steer::inbound_targets(&target)
            .into_iter()
            .map(|(p, _, _)| p)
            .collect();
        tracing::info!(
            ports = ?ports,
            destinations = destinations.len(),
            "steer-inbound-first: the routes overlapping the direction dst ports' \
             allowlist go to VPP first, and those ports steer once VPP holds them all"
        );
        self.engine.set_inbound_first(destinations.clone());
        self.inbound = Some(crate::inbound::InboundFirst::new(
            std::time::Instant::now(),
            destinations,
            ports,
        ));
    }

    /// Why the armed inbound-first steer must wait now, or `None` when its
    /// gate passes ([`crate::inbound::judge`]). `None` too when nothing is
    /// armed: the caller asks [`Self::inbound`] first.
    fn inbound_hold(&self) -> Option<crate::inbound::InboundHold> {
        let dests = &self.inbound.as_ref()?.destinations;
        let have = self.source.route_count();
        let attested = self.completeness.is_none()
            || authority_current(&self.completeness, have) == Some(true)
            || self.seeded_fresh_door_open();
        let crate::engine::SourceBacklog {
            routes: source_routes,
            neighbours: source_neighbours,
        } = self.source.backlog_split();
        let mut inputs = crate::inbound::GateInputs {
            attested,
            source_routes,
            source_neighbours,
            allowance: caught_up_allowance(have),
            drain_failing: self.last_drain_error.is_some(),
            ..Default::default()
        };
        // The subset is read only once the cheap legs pass: it walks every
        // route overlapping the allowlist, every pass while it waits.
        if let Some(hold) = crate::inbound::judge_source(&inputs) {
            return Some(hold);
        }
        inputs.owed = self.engine.owed_within(dests);
        inputs.subset = self.engine.subset_counts(dests);
        inputs.unexempted = self
            .engine
            .unexempted_local()
            .into_iter()
            .filter(|p| crate::sink::overlaps_any(*p, dests))
            .collect();
        let counts = self.engine.counts();
        inputs.mss_clamps_missing = counts.mss_clamps_missing;
        inputs.attached_waiting = counts.attached_waiting;
        crate::inbound::judge_subset(&inputs)
    }

    /// What the subset of a landed inbound-first steer lacks now
    /// ([`crate::inbound::judge_holes`]), for the status.
    fn inbound_holes(&self) -> Option<crate::inbound::InboundHold> {
        let i = self.inbound.as_ref().filter(|i| i.steered.is_some())?;
        let dests = &i.destinations;
        crate::inbound::judge_holes(&crate::inbound::GateInputs {
            attested: true,
            subset: self.engine.subset_counts(dests),
            unexempted: self
                .engine
                .unexempted_local()
                .into_iter()
                .filter(|p| crate::sink::overlaps_any(*p, dests))
                .collect(),
            ..Default::default()
        })
    }

    /// A point in the load, for the inbound-first events.
    fn inbound_milestone(&self) -> Option<crate::inbound::Milestone> {
        let dests = &self.inbound.as_ref()?.destinations;
        Some(crate::inbound::Milestone {
            at: std::time::Instant::now(),
            routes: self.engine.counts().installed,
            inbound_routes: self.engine.subset_counts(dests).installed,
        })
    }

    /// The link gate every steer passes, read fresh: refuses while a
    /// member interface that carries routes cannot forward, or link state
    /// cannot be read. See [`Effects::steer`] for why it sits at the steer
    /// and not in the verify verdict.
    fn link_gate(&mut self) -> Result<(), String> {
        match self.engine.dead_members() {
            Ok(dead) => {
                // Only dark members that CARRY ROUTES block: a
                // steered packet can only die on an egress some
                // route names, and a dark port mostly has none —
                // its BGP session died with the link. An idle dark
                // port (the primary's uncabled eth5) degrades the
                // report and holds nothing hostage.
                let blocking: Vec<&crate::verify::DeadInterface> =
                    dead.iter().filter(|d| d.in_use).collect();
                if !blocking.is_empty() {
                    let names: Vec<String> = blocking
                        .iter()
                        .map(|d| {
                            format!("{} (admin_up={} link_up={})", d.name, d.admin_up, d.link_up)
                        })
                        .collect();
                    let idle = dead.len() - blocking.len();
                    return Err(format!(
                        "refusing to steer: {} member interface(s) carry routes but \
                         cannot forward: {}. A steered packet whose best path exits \
                         a dark port is dropped, not failed over. Restore link/admin \
                         on the port(s); the steer retries on its own at most every \
                         {}s, or `packetframe reconfigure` asks immediately{}",
                        names.len(),
                        names.join(", "),
                        crate::driver::STEER_RETRY_EVERY.as_secs(),
                        if idle > 0 {
                            format!(
                                " ({idle} further dark member(s) carry no routes \
                                 and do not block)"
                            )
                        } else {
                            String::new()
                        }
                    ));
                }
            }
            Err(e) => {
                return Err(format!(
                    "refusing to steer: member link state could not be read from VPP \
                     ({e}); cannot confirm every egress can forward, and a steered \
                     miss is dropped rather than falling back"
                ));
            }
        }
        Ok(())
    }

    /// [`seeded_fresh_door`]'s legs, read now.
    fn seeded_fresh_door_open(&self) -> bool {
        seeded_fresh_door(
            self.feed_session.as_ref().map(|f| f.liveness()),
            self.completeness.as_ref().and_then(|h| h.loading_only()),
            std::time::Instant::now(),
            now_unix(),
        )
    }

    /// How far VPP is behind the route mirror, or `None` when it has
    /// caught up: the route work still owed to it — changes the source
    /// holds plus ops the engine has pulled and not sent — is within
    /// [`caught_up_allowance`], and the last attempt to apply updates
    /// landed.
    ///
    /// The thing neither table gate can see. `Drain::Idle` is the
    /// ENGINE's pending map going empty, which is weaker than it looks:
    /// `drain_batch` pulls at most `DELTA_BATCH` and sends at most
    /// `DRAIN_BATCH`, and the two are the same number, so one tick can
    /// pull 4096, send all 4096, and report idle with the feed still
    /// holding the rest of a burst. A reload is hundreds of thousands.
    /// The ledger has not classified those changes, so nothing is
    /// `installing`; completeness compares the authority against the
    /// MIRROR, which the tee already updated, so it reads converged.
    /// Everything reads healthy while VPP is hundreds of thousands of
    /// changes behind, and steering there blackholes every prefix in the
    /// gap — `RouteSource::backlog`'s own doc calls it "an unexplained
    /// gap between what bird advertises and what VPP holds" (review
    /// finding, PR #160). Only the retry asked this until 2026-10-07,
    /// when a lever move was admitted with VPP ~430k IPv4 routes behind a
    /// mirror the authority had already attested.
    ///
    /// **This is only a complete proof while an undelivered batch goes
    /// BACK to the source.** The backlog can only report work the source
    /// still holds, so anything that takes a batch out of the feed and
    /// then drops it is invisible here — and to the ledger, and to
    /// completeness. `Engine::apply_changes` did exactly that until
    /// #161: `drain_changes` is destructive, and a failed
    /// `send_neighbour` returned before the loop that queues the batch's
    /// routes, so those deltas existed nowhere and no count moved. The
    /// requeue is what makes this predicate cover them. Anything added
    /// later that drains the source and can fail must hand the batch
    /// back for the same reason, or this silently stops covering it.
    ///
    /// Shared by the first-steer hold ([`Self::steer_hold`]), which needs
    /// all of it, and the verify re-run's quiet moment
    /// (`Observe::poll_reverify`), which needs the route half
    /// ([`Behind::routes_caught_up`]) — one reading, so the two cannot
    /// count the same backlog differently.
    ///
    /// The allowance is for ROUTE work only. A neighbour change still at
    /// the source must be zero: it moves the adjacency of every route
    /// through that next hop, and verify cannot see a stale adjacency —
    /// it checks a probed route has paths on owned interfaces, not where
    /// they lead (review finding, PR #333).
    fn behind(&self) -> Option<Behind> {
        // One snapshot of both (`RouteSource::backlog_split`): two reads
        // let a neighbour change landing between them pass as route churn.
        let crate::engine::SourceBacklog {
            routes: backlog,
            neighbours,
        } = self.source.backlog_split();
        let allowance = caught_up_allowance(self.source.route_count());
        // IPv6 route work counts only when the steer would divert IPv6:
        // the target as it stands, with the v6 half already held back by
        // its gates. An IPv4-only steer cannot drop a packet for an IPv6
        // prefix VPP does not hold yet, and counting the IPv6 load would
        // hold IPv4 for it ([`V6TableGate`]). When the v6 half's gate
        // opens, its re-steer is judged with IPv6 counted.
        let (backlog, pending) = if crate::handback::plans_divert_v6(&self.steering.target_plan()) {
            (backlog, self.engine.pending().len() as u64)
        } else {
            // Counted no further than just past the allowance: the
            // answer is the same, and the cost stays the allowance's.
            let cap = allowance.saturating_add(1);
            (
                backlog.min(self.source.route_backlog_family(false, cap)),
                self.engine
                    .pending()
                    .family_len_capped(false, usize::try_from(cap).unwrap_or(usize::MAX))
                    as u64,
            )
        };
        let failing = self.last_drain_error.is_some();
        (failing || neighbours > 0 || backlog.saturating_add(pending) > allowance).then_some(
            Behind {
                backlog,
                neighbours,
                pending,
                allowance,
                failing,
            },
        )
    }

    /// Why a first steer must wait right now, or `None` when nothing here
    /// holds it.
    ///
    /// THE first-steer hold, one accessor for its three readers:
    /// [`Effects::steer`], which refuses on it; [`Observe::steer_permitted`],
    /// which decides whether re-attempting a refused steer is worth
    /// anything; and the status rows, which say what a held steer is
    /// waiting for (`RuntimeStatus::steer_hold`). A retry keyed to a
    /// different question than the refusal either never stops asking or
    /// never asks again, and a status row that re-derived it would be the
    /// "classification re-derived by the surface that reports it" defect.
    ///
    /// It completes a chain the other gates start. Completeness says the
    /// mirror holds what the authority holds; [`Self::behind`] says VPP
    /// holds what the mirror holds; and [`crate::verify::unvouched`] says
    /// a verify has looked at a fair sample of what VPP holds — the
    /// standard probe count, drawn from a table not materially smaller
    /// than the one being steered. On 2026-10-07 the first link held and
    /// the other two did not: a verify of ONE probe against a one-route
    /// table vouched for a lever move made over ~666k installed routes,
    /// with ~430k more still on their way.
    ///
    /// It judges a steer that would put NEW traffic onto VPP
    /// ([`Self::expands_diversion`]): the first steer, and equally a
    /// reconcile that adds a port, a prefix or a direction to ports
    /// already steered — the canary ladder's second rung during a reload
    /// diverts into the same behind-and-unverified VPP the first rung
    /// would have. A reconcile that diverts the same or less is not
    /// judged, because refusing it would leave the previous rules
    /// installed — including ones the operator just asked to remove.
    ///
    /// Carries the empty-target exception itself, next to the gate it
    /// exempts, as `steer_verdict` and `fib_fit_to_steer` do: a target
    /// with no port only removes rules, and a `steer off` must never wait
    /// on VPP or on a verify.
    fn steer_hold(&self) -> Option<SteerHold> {
        if !self.steer_diverts_traffic() || !self.expands_diversion() {
            return None;
        }
        let behind = self.behind();
        let unvouched =
            crate::verify::unvouched(self.engine.last_verify(), self.engine.counts().installed);
        (behind.is_some() || unvouched.is_some()).then_some(SteerHold { behind, unvouched })
    }

    /// Whether steering the current target would divert traffic onto VPP
    /// that the rules diverting now do not.
    ///
    /// With nothing installed every diversion is new: the first steer.
    /// With rules installed it is [`crate::steer::adds_diversion`] over
    /// the target and the plan the rules were installed under — the NIC
    /// ledger, not the supervisor's `steered`, which reaches this core only
    /// as a copy synced after each pass — narrowed to what is actually
    /// there. Only the plan's rules whose location the LEDGER still holds:
    /// the plan is the last steer that landed, and a later reconcile that
    /// failed can have rolled some of its rules out while others would not
    /// come out, so a shrink {A,B} → {A} left holding only B made
    /// reinstalling A read as nothing new (review finding, PR #333). And
    /// less any rule the last readback found emptied or damaged
    /// (`steer_gone_at`): a rule a provisioning push wiped diverts
    /// nothing, and re-asserting it diverts its traffic anew (review
    /// finding, PR #333).
    ///
    /// Rules with NO recorded plan — a state file from before plans were
    /// kept, or what a first steer's rollback could not delete — are
    /// judged by the one identity the ledger holds, `(iface, loc)`: a
    /// target diversion at a location the ledger holds is taken as already
    /// there, one anywhere else as new. So turning a port off, or a retry
    /// of the first steer those rules are left from, are judged as what
    /// they are. The residue is what a location cannot say: a removed
    /// exemption reads as a removal, and a slot re-planned to a different
    /// rule as unchanged.
    fn expands_diversion(&self) -> bool {
        let ledger = self.steering.installed();
        if ledger.is_empty() {
            return true;
        }
        let gone = &self.steer_gone_at;
        let target = self.steering.target_plan();
        let plan = self.steering.installed_plan();
        if plan.is_empty() {
            return target.iter().any(|(port, _, set)| {
                set.rules
                    .iter()
                    .filter(|r| r.action == crate::steer::RuleAction::Divert)
                    .any(|r| {
                        let at = (port.clone(), r.location);
                        !ledger.contains(&at) || gone.contains(&at)
                    })
            });
        }
        let present: Vec<(String, u32, crate::steer::RuleSet)> = plan
            .into_iter()
            .map(|(port, vf, mut set)| {
                set.rules.retain(|r| {
                    let at = (port.clone(), r.location);
                    ledger.contains(&at) && !gone.contains(&at)
                });
                (port, vf, set)
            })
            .collect();
        crate::steer::adds_diversion(&target, &present)
    }

    /// Hand the engine the `unresolvable-accept6` set the module last
    /// published ([`crate::engine::UnresolvableAccepts6`]).
    /// Hand the engine the exchange LANs as last published: a reload that
    /// changed an `ix-mode` bridge's prefixes reaches the classification
    /// within a tick, and a removed range blocks again. A no-op when
    /// nothing changed.
    fn sync_ix_nets(&mut self) {
        if let Some(h) = &self.ix_nets {
            let nets = crate::engine::ix_nets_v4(&h.get());
            self.engine.set_ix_nets(nets);
        }
    }

    fn sync_unresolvable_accepts6(&mut self) {
        let accepts = self.unresolvable_accepts6.get();
        self.engine.set_unresolvable_accepts6(accepts);
    }

    /// Write the named unresolvable routes to the event log when the set
    /// has changed ([`UnresolvableLog`]), and to the journal alongside.
    ///
    /// The routes an `unresolvable-accept6` names are written too, in
    /// their own `ipv6_accepted` field (present only when there are
    /// some): they are still unresolvable, so `detail: none` must not
    /// appear while one is. When they are all there is, the record is
    /// `info`, the level the `fib-v6` row (Healthy) and the
    /// `module_health` transitions speak at — an accepted route is a
    /// decision already made, not news.
    fn log_unresolvable(&mut self, now: std::time::Instant) {
        self.sync_ix_nets();
        self.log_ix_waiting(now);
        self.sync_unresolvable_accepts6();
        let v4 = self.engine.unresolvable_named(false);
        let (v6, v6_accepted) = if self.engine.counts().v6.is_some() {
            (
                self.engine.unresolvable_named(true),
                self.engine.unresolvable_accepted_named(),
            )
        } else {
            (Vec::new(), Vec::new())
        };
        if !self.unresolvable_log.due(now, &v4, &v6, &v6_accepted) {
            return;
        }
        if v4.is_empty() && v6.is_empty() && v6_accepted.is_empty() {
            tracing::info!("no route is unresolvable any more");
            event_log::Event::info(crate::MODULE_NAME, event_kind::UNRESOLVABLE_ROUTES)
                .detail("none")
                .emit();
            return;
        }
        let event = if v4.is_empty() && v6.is_empty() {
            tracing::info!(
                ipv6_accepted = ?v6_accepted,
                "the only unresolvable routes are IPv6 ones an `unresolvable-accept6` \
                 acknowledges: they stay out of VPP, and diverted IPv6 for them dies there"
            );
            event_log::Event::info(crate::MODULE_NAME, event_kind::UNRESOLVABLE_ROUTES)
        } else {
            tracing::warn!(
                ipv4 = ?v4,
                ipv6 = ?v6,
                ipv6_accepted = ?v6_accepted,
                "unresolvable routes: VPP holds no path for these, so they are missing from its FIB"
            );
            event_log::Event::warn(crate::MODULE_NAME, event_kind::UNRESOLVABLE_ROUTES)
        };
        let event = event
            .field("ipv4", v4.join("; "))
            .field("ipv6", v6.join("; "));
        if v6_accepted.is_empty() {
            event.emit();
        } else {
            event.field("ipv6_accepted", v6_accepted.join("; ")).emit();
        }
    }

    /// Write the routes waiting on exchange members to the event log when
    /// the next hops they wait on (with their route counts) change, paced
    /// like the unresolvable routes: the count falling is routes joining
    /// VPP, and `detail: none` says the last one has. At `info`: waiting
    /// is a designed state, which degrades nothing
    /// ([`crate::engine::ConvergenceEngine::ix_waiting`]).
    fn log_ix_waiting(&mut self, now: std::time::Instant) {
        let named = self.engine.ix_waiting_named();
        if !self.ix_waiting_log.due(now, &named, &[], &[]) {
            return;
        }
        if named.is_empty() {
            tracing::info!(
                "no route waits on an IX next hop any more: each has joined VPP, resolved \
                 another way, or left the table"
            );
            event_log::Event::info(crate::MODULE_NAME, event_kind::IX_WAITING_ROUTES)
                .detail("none")
                .emit();
            return;
        }
        let routes = self.engine.counts().ix_waiting;
        tracing::info!(
            routes,
            nexthops = ?named,
            "routes wait on IX next hops not yet heard: out of VPP, their steered traffic \
             follows the default route, and each joins VPP when its next hop is heard"
        );
        event_log::Event::info(crate::MODULE_NAME, event_kind::IX_WAITING_ROUTES)
            .field("routes", routes)
            .field("nexthops", named.join("; "))
            .emit();
    }

    /// Whether the FIB itself is fit to take traffic.
    ///
    /// The second gate, and the one that is easy to forget: `steer` does
    /// not apply it — `apply_steering` and `Verdict::may_steer` do — so
    /// a retry that consulted completeness alone would walk straight
    /// past `VerifyIncomplete`. That arm reaches `Ready` with the want
    /// intact and emits no steer precisely because routes are withheld
    /// or unresolvable; re-attempting there would divert traffic into
    /// the FIB with known holes that the arm exists to protect.
    ///
    /// Carries the empty-target exception itself, next to the gate it
    /// exempts, exactly as `steer_verdict` does — rather than both
    /// sharing an early return in the caller, where a third gate added
    /// later can quietly land on the wrong side of it.
    ///
    /// `apply_steering` exempts an already-steering port, because
    /// `blocks_first_steer` counts `installing`, nonzero whenever routes
    /// are in flight and so routine under a live feed that gating an
    /// operator's reconcile on it would fail at random — and refusing a
    /// reconcile leaves the previous rules diverting.
    ///
    /// The retry exempts only what the SUPERVISOR knows landed: a held
    /// addition from `Steered` (`Observe::steer_permitted`'s `steered`).
    /// Without that, a persistent unresolvable route kept the held
    /// addition from ever retrying, while the lever would admit it
    /// (review finding, PR #333). Never a non-empty NIC ledger: an
    /// earlier version exempted that, and it was wrong in a case the
    /// ledger cannot distinguish — a FIRST steer whose rollback could not
    /// delete leaves debris, so "some rules are installed" stops meaning
    /// "this port was steering happily". If the table then developed
    /// holes, the retry would install the REST of the allowlist into it
    /// and widen the blackhole the debris had started (review finding,
    /// PR #160). That debris leaves the supervisor in `Ready`, so it is
    /// still gated here.
    fn fib_fit_to_steer(&self) -> bool {
        !self.steer_diverts_traffic() || !self.engine.counts().blocks_first_steer()
    }

    /// One paced look at whether the fallback tier is loaded and quiet
    /// enough for a STEERED adopted stage to proceed — the release the
    /// pre-dump stage and the preserved-ledger diff share. `spoiled`
    /// stretches the quiet it needs (see `spoiled_backoff`).
    ///
    /// Three ways the fallback proves itself ready, because the floor
    /// alone cannot: capacity is an upper sizing bound, so a real table
    /// below capacity/16 would defer forever on it (review finding).
    ///  - the coupled floor+quiescence release, for tables within 16x of
    ///    their sizing (the fleet) — and, with no authority to attest the
    ///    table or one a flap demoted, only once the route source has
    ///    reconciled its current session (`completion_evidence`);
    ///  - the completeness authority, where a bird exists — the exact
    ///    signal, and the same one `Effects::steer` gates on.
    ///
    /// TWO releases, deliberately not three: a below-floor table with no
    /// authority defers forever, visibly, because nothing honest can say
    /// it is complete — see FALLBACK_FLOOR_DIVISOR for the contract and
    /// for what happened to the heuristic that used to guess.
    fn read_fallback(
        &mut self,
        now: std::time::Instant,
        feed: &mut FeedGate,
        have: u64,
        seq: u64,
        pulses: u64,
        spoiled: u32,
    ) -> FallbackReading {
        // ONE observation for both — see `FeedLiveness`. Read
        // separately, `live` could come from after a raise and the epoch
        // from before its increment, and the next tick's higher epoch
        // reads as a flap on what was an ordinary first raise (review
        // finding).
        let liveness = self.feed_session.as_ref().map(|f| f.liveness());
        let live = liveness.is_some_and(|l| l.up);
        // Rate scaled to the mirror as observed — never to capacity,
        // which is a ceiling, not a table. The floor door's requirements
        // depend on whether anyone can attest completion: with no
        // authority, the route source's own InitiationComplete for this
        // epoch and quiet that matches the protocol's — see
        // UNATTESTED_QUIET_FOR and `completion_evidence`.
        // The attested fast path holds only while the session has NOT
        // flapped under this deferral: a reconnect reopens the stream
        // epoch, and a cached report cannot attest that routes belong to
        // the current one — so a flapped deferral takes the full
        // unattested posture UNTIL THE NEW EPOCH'S GC HAS RUN (see
        // `demoted`; latching it forever turned an ordinary session
        // bounce into a deferral that could never release). The fleet's
        // steady 40 s release never flaps and never pays this at all.
        let current_epoch = liveness.map(|l| l.epoch);
        if live && feed.epoch.is_none() {
            feed.epoch = current_epoch;
        }
        if matches!((feed.epoch, current_epoch), (Some(e), Some(c_)) if c_ != e) {
            feed.demoted = true;
        }
        // Only the GC lifts it. A completeness report published after the
        // flap is NOT evidence the mirror is this session's: the checker
        // compares counts, and a reannouncement still carrying the
        // previous session's unseen routes keeps the count aligned — so a
        // positive post-flap report can sit over a half-current mirror,
        // and if the reannouncement trickles below the attested quiet
        // rate the gate would release and diff against it (review
        // finding, refuting the timestamp test that stood here).
        // `InitiationComplete`'s GC is the one event that destroys
        // prior-session state, and `reconciled` is stamped for the epoch
        // it ran in.
        if feed.demoted && liveness.is_some_and(|l| l.reconciled) {
            feed.epoch = current_epoch;
            feed.demoted = false;
        }
        // Consequence, accepted deliberately: on a feed that never gives
        // its route source the InitiationComplete it waits for, a flap
        // mid-deferral holds the deferral indefinitely — the floor door
        // below needs the same reconciliation, so a demoted deferral has
        // no door of its own. That is the safe direction and a visible
        // one — VPP keeps forwarding the FIB it was adopted with, health
        // reports the deferral — and it is the same bargain
        // FALLBACK_FLOOR_DIVISOR already makes: refuse visibly rather than
        // release on evidence that does not mean what it appears to.
        let flapped = feed.demoted;
        let attested = feed.attested(self.completeness.is_some());
        let view = feed.gate.observe(
            now,
            SourceSample {
                have,
                seq,
                pulses,
                live,
            },
            if attested {
                source_quiet_rate_per_sec(have)
            } else {
                UNATTESTED_QUIET_RATE_PER_SEC
            },
            spoiled_backoff(
                if attested {
                    SOURCE_QUIET_FOR
                } else {
                    UNATTESTED_QUIET_FOR
                },
                spoiled,
            ),
        );
        // The authority's CURRENT word gates every path: the cached
        // verdict alone let a stale Converged carry a since-shrunken
        // mirror through the floor release for the length of the dump
        // (review finding). `authority_current` recomputes the report
        // against the mirror as it is now; None means no authority is
        // configured and the proxies stand on their own.
        let authority = authority_current(&self.completeness, have);
        let veto = authority == Some(false);
        // The authority's word is acted on here; whether it has said the
        // same thing TWICE is recorded here for the same reason — this is
        // the only path that runs every tick of the deferral, and the
        // health surface that reports the escalation cannot be the thing
        // that decides it (`status()` may never be called).
        //
        // Nothing about the release changes: a veto is a veto on the
        // first sample, because refusing to steer on a doubtful reading
        // is the safe direction. What two samples buy is the right to
        // tell an operator the authority itself is broken.
        //
        // A releasing tick clears the run on its way out: it releases
        // with `authority != Some(false)`, meaning the verdict permits or
        // there is no authority, and neither is at fault — so a deferral
        // does not hand a half-run to the next one. Nothing depends on
        // that being airtight; a leftover start only ever costs one
        // interval of earliness on a fault that is being reported again
        // anyway.
        let reading = authority_reading(&self.completeness);
        self.authority_fault_since =
            track_authority_fault(self.authority_fault_since, reading.as_ref());
        // `!flapped` here too: a positive authority word is epoch-blind —
        // the report may predate the reconnect entirely, and stale
        // prior-session routes keep its counts aligned (review finding:
        // round twelve demoted only the floor door). A NEGATIVE word
        // still vetoes regardless of epoch; caution does not expire.
        let complete = live
            && !flapped
            && view
                .rate_quiet_for
                .is_some_and(|q| q >= spoiled_backoff(SOURCE_QUIET_FOR, spoiled))
            && authority == Some(true);
        // The floor door: floor and quiet from the gate, and its
        // posture's evidence that the dump is complete. Without an
        // authority that is the feed's reconciliation, so a pause mid-dump
        // that the gate's window cannot tell from the end of it holds the
        // door until the route source itself says the dump is done.
        let floor_door = view.released && live && completion_evidence(attested, liveness);
        FallbackReading {
            released: !veto && (floor_door || complete),
            live,
            veto,
            // From the same liveness and authority words as the rest of
            // this reading. Its own epoch rule (the FIRST session only) is
            // stricter than `demoted`, which a GC can lift: a reconnect
            // shuts the door for good, whatever this gate's baseline.
            seeded_door: seeded_mirror_releases_diff(liveness, authority, have, feed.gate.floor),
        }
    }

    /// The seeded-mirror door's legs, read afresh, for a stage that judges
    /// them outside `read_fallback` (`AwaitingDiff`).
    fn seeded_door_open(&self, have: u64, floor: u64) -> bool {
        seeded_mirror_releases_diff(
            self.feed_session.as_ref().map(|f| f.liveness()),
            authority_current(&self.completeness, have),
            have,
            floor,
        )
    }

    /// Check the preserved ledger against VPP and seed the engine from it,
    /// or discard it with the reason. Consumed either way — unless the
    /// check itself lost the API, in which case it is kept for the
    /// resumed step to decide.
    ///
    /// The check is VPP's own per-length route counts against the ones
    /// the preserving stop read ([`crate::ledger_record::FibFingerprint`]):
    /// anything that added or removed a route since shows up as a count.
    /// A summary that cannot be read is "cannot establish" and discards
    /// the ledger, never "matches".
    fn try_seed(&mut self) -> Result<(), StepError> {
        let Some(rec) = self.preserved.take() else {
            return Ok(());
        };
        let fingerprint = match self.engine.fib_fingerprint() {
            Ok(fp) => fp,
            Err(e) => {
                self.preserved = Some(rec);
                return Err(step_error(&mut self.engine, e));
            }
        };
        if let Some(why) = fingerprint_refusal(fingerprint.as_ref(), &rec.body.fingerprint) {
            tracing::warn!(
                reason = %why,
                "preserved route ledger not used; this adoption reads VPP's FIB instead \
                 (the dump path: unsteer when the fallback is ready, dump, diff, verify)"
            );
            ledger_rejected("fingerprint", &why);
            return Ok(());
        }
        match self.engine.seed_ledger(&rec.body) {
            Ok(n) => {
                // The ledger was empty before the seed (`seed_ledger`
                // refuses otherwise), so its per-family installed counts
                // are the seed's.
                let counts = self.engine.counts();
                self.seeded = Some(Seed {
                    routes: n,
                    routes_v4: counts.installed,
                    routes_v6: counts.v6.map_or(0, |v| v.installed),
                    fingerprint: rec.body.fingerprint,
                });
                tracing::info!(
                    routes = n,
                    "adopted VPP's FIB from the preserved route ledger — no dump. VPP's route \
                     counts match the stop that wrote it; the diff pushes only what changed, \
                     and verify probes VPP against the ledger, paths included, before it \
                     counts as verified"
                );
                adoption_path("preserved-ledger", n);
            }
            Err(why) => {
                tracing::warn!(
                    reason = %why,
                    "preserved route ledger not used; this adoption reads VPP's FIB instead"
                );
                ledger_rejected("seed", &why);
            }
        }
        Ok(())
    }

    /// Re-read VPP's route counts immediately before a seeded diff is
    /// released, and discard the seed if they moved since it was
    /// accepted (see [`Seed::fingerprint`]). `Ok(true)`: the seed still
    /// stands (or there is none). `Ok(false)`: it was discarded, with the
    /// reason logged, and the engine's ledger is empty for the dump that
    /// must follow. `Err`: the read lost the API, and the seed is kept for
    /// the retried release to judge.
    ///
    /// Cost, since on the steered path it runs with traffic on VPP: one
    /// `cli_inband` (`show ip fib summary`, per family carried). That is a
    /// non-mp-safe message, so VPP takes its worker barrier for it. For
    /// IPv4 it is a per-prefix-length hash count, not a table walk: the
    /// same class of pause as the null-drop sampler's `show errors`, which
    /// already runs every minute while steered, and nothing like the
    /// dump's seconds. **IPv6's is a walk** (`v6 on` only): VPP 26.06's
    /// `ip6_fib_table_show` counts by iterating the table's whole
    /// non-forwarding hash under that barrier — a counting loop over
    /// ~250k entries, no per-route formatting or messaging, so orders of
    /// magnitude below the dump but not free. Unmeasured; rung 0 of the
    /// v6 runbook measures it.
    fn seed_still_holds(&mut self) -> Result<bool, StepError> {
        let Some(expected) = self.seeded.as_ref().map(|s| s.fingerprint.clone()) else {
            return Ok(true);
        };
        let now = self
            .engine
            .fib_fingerprint()
            .map_err(|e| step_error(&mut self.engine, e))?;
        let Some(why) = fingerprint_refusal(now.as_ref(), &expected) else {
            return Ok(true);
        };
        tracing::warn!(
            reason = %why,
            "the preserved ledger no longer describes VPP after the wait for the route source; \
             discarding the seed — this adoption reads VPP's FIB instead (the dump path: \
             unsteer, dump, diff, verify)"
        );
        ledger_rejected("fingerprint-moved", &why);
        self.seeded = None;
        self.engine.discard_ledger();
        Ok(false)
    }

    /// Begin the walk `release` runs, a slice a pass from here
    /// ([`Self::walk_release`]).
    fn start_release(&mut self, release: Release) {
        let Core {
            engine,
            source,
            release_walk,
            ..
        } = self;
        let have = source.route_count();
        let walk = engine.start_resync_walk(source.as_ref());
        *release_walk = Some(ReleaseWalk {
            walk,
            release,
            have,
        });
    }

    /// One slice of the release walk under way, if one is, and once the
    /// last is done its finish: the seeded door's guard, then what every
    /// release has always done after its diff — the journal line, the
    /// `resync_released` event, the neighbours — and the deferral ends.
    ///
    /// `Ok(Some(drain))` while the deferral holds: more to walk (`More`,
    /// progress the driver takes as such), or the seeded door's guard or
    /// legs refused the walk (`AwaitingSource`, the deferral waiting as it
    /// did before the door opened). `Ok(None)` with no walk, or once
    /// released: the drain below runs on this same pass, as it always
    /// has. `Err` only from the neighbours, after the walk committed, with
    /// the deferral still set — the next release starts over, as one
    /// always has after a failed neighbour programming.
    fn walk_release(&mut self) -> Result<Option<crate::driver::Drain>, StepError> {
        let Core {
            engine,
            source,
            feed_session,
            completeness,
            seeded,
            deferred_resync,
            release_walk,
            ..
        } = self;
        let Some(ReleaseWalk {
            walk,
            release,
            have,
        }) = release_walk.take()
        else {
            return Ok(None);
        };
        let src: &dyn RouteSource = source.as_ref();
        let walked = match engine.walk_resync_slice(walk, src, crate::engine::RESYNC_WALK_SLICE) {
            crate::engine::WalkSlice::More(walk) => {
                *release_walk = Some(ReleaseWalk {
                    walk,
                    release,
                    have,
                });
                return Ok(Some(crate::driver::Drain::More));
            }
            crate::engine::WalkSlice::Done(walked) => walked,
        };
        let plan = match release {
            Release::Seeded { early: true, feed } => {
                // ONE walk, judged before anything of it is queued: the
                // plan the guard measures is the plan that reaches the
                // drain (`finish_resync_walk`). The route source mutates
                // the mirror while it streams, so a plan judged on one
                // walk and committed by another bounds nothing (review
                // finding, PR #356).
                let want = feed.gate.floor;
                let (v4, v6) = seeded
                    .as_ref()
                    .map_or((0, 0), |s| (s.routes_v4, s.routes_v6));
                let mut shut = None;
                let finished = engine.finish_resync_walk(
                    walked,
                    Some(&mut |plan| {
                        // The legs, read again once the walk is done: it
                        // read the whole mirror, and the session or the
                        // authority may have moved meanwhile. A flap after
                        // this point is no different from one after the
                        // quiet door's walk: the mirror survives a session
                        // loss intact, and what the reconnect re-announces
                        // arrives as deltas.
                        let have = src.route_count();
                        if !seeded_mirror_releases_diff(
                            feed_session.as_ref().map(|f| f.liveness()),
                            authority_current(completeness, have),
                            have,
                            want,
                        ) {
                            shut = Some(None);
                            return false;
                        }
                        if let Some(why) = seeded_diff_refusal(plan, v4, v6) {
                            shut = Some(Some(why));
                            return false;
                        }
                        true
                    }),
                );
                match finished {
                    Ok(plan) => plan,
                    // Refused: nothing reached the pending map, and the
                    // route deltas the walk discarded are not lost. No
                    // delta applies while a deferral holds: `apply_changes`
                    // has one caller, in `drain_once` below the deferral
                    // block, and every deferral that has not released
                    // returns before it. And every way out of a deferral
                    // runs a full walk first — the quiet door's, the dump
                    // path's in `AwaitingFallback`, or `start_resync`'s
                    // once VPP is replaced — which reads the mirror as it
                    // then is and supersedes them.
                    Err(_) => {
                        let refused = match shut {
                            Some(Some(why)) => {
                                tracing::warn!(
                                    family = why.family.as_str(),
                                    adopted = why.adopted,
                                    withdrawals = why.withdrawals,
                                    replaces = why.replaces,
                                    additions = why.additions,
                                    allowance = why.allowance,
                                    "{why}; VPP keeps forwarding its preserved FIB untouched, \
                                     and steering stays up"
                                );
                                event_log::Event::warn(
                                    crate::MODULE_NAME,
                                    event_kind::SEEDED_DOOR_REFUSED,
                                )
                                .field("family", why.family.as_str())
                                .field("adopted", why.adopted)
                                .field("withdrawals", why.withdrawals)
                                .field("replaces", why.replaces)
                                .field("additions", why.additions)
                                .field("allowance", why.allowance)
                                .emit();
                                Some(why)
                            }
                            // The legs moved under the walk. Not latched:
                            // a reconnect shuts the door for good on the
                            // next pass (its epoch), anything else is
                            // judged again there.
                            _ => {
                                tracing::info!(
                                    "the seeded-mirror door's legs no longer held when its \
                                     walk finished (the feed session or the completeness \
                                     authority moved); nothing was queued, and the door is \
                                     judged again"
                                );
                                None
                            }
                        };
                        *deferred_resync =
                            Some(DeferredResync::AwaitingSeededDiff { feed, refused });
                        return Ok(Some(crate::driver::Drain::AwaitingSource {
                            have: src.route_count(),
                            want,
                        }));
                    }
                }
            }
            _ => engine
                .finish_resync_walk(walked, None)
                .unwrap_or_else(|plan| plan),
        };
        match release {
            Release::Readback {
                door,
                adopted,
                steered,
            } => {
                tracing::info!(
                    have,
                    adopted,
                    steered,
                    door = door_name(door),
                    upserts = plan.upserts,
                    out_of_family = plan.out_of_family,
                    withdrawals = plan.withdrawals,
                    "{}; running the adopted resync diff against the FIB an earlier dump \
                     already read — no second dump (nothing has changed VPP's FIB since) and \
                     no unsteer (that was only ever for the dump)",
                    if door {
                        "the seeded-mirror door is open (the mirror the fast-path seeded, the \
                         route source streaming in its first session, the completeness \
                         authority agreeing)"
                    } else {
                        "route source loaded and quiet again"
                    }
                );
                resync_released(door, "readback-deferred", steered, &plan, have);
            }
            Release::Dumped {
                door,
                adopted,
                took,
            } => {
                // `have`, read after the dump: the replay the seeded door
                // lets stream can move the mirror through a dump of
                // seconds.
                tracing::info!(
                    have,
                    adopted,
                    dump_secs = took.as_secs_f64(),
                    door = door_name(door),
                    upserts = plan.upserts,
                    out_of_family = plan.out_of_family,
                    withdrawals = plan.withdrawals,
                    "{} and VPP unsteered; dumped its FIB against no traffic and running the \
                     adopted resync diff",
                    if door {
                        "the seeded-mirror door is open"
                    } else {
                        "route source loaded and quiet"
                    }
                );
                resync_released(door, "readback-deferred", false, &plan, have);
            }
            Release::Seeded { early, .. } => {
                if early {
                    tracing::info!(
                        have,
                        door = door_name(true),
                        unchanged = plan.unchanged,
                        upserts = plan.upserts,
                        replaces = plan.replaces(),
                        additions = plan.additions(),
                        out_of_family = plan.out_of_family,
                        withdrawals = plan.withdrawals,
                        "the route mirror was seeded from the fast-path route ledger, the \
                         route source is streaming in its first session, the completeness \
                         authority agrees with it, and the diff disturbs no more of either \
                         family's table than one clean stop's two snapshots can differ by: \
                         diffing it against the preserved ledger now rather than after the \
                         replay goes quiet, while VPP keeps forwarding — no dump and no \
                         unsteer; the replay's changes follow as ordinary updates"
                    );
                } else {
                    tracing::info!(
                        have,
                        door = door_name(false),
                        unchanged = plan.unchanged,
                        upserts = plan.upserts,
                        replaces = plan.replaces(),
                        additions = plan.additions(),
                        out_of_family = plan.out_of_family,
                        withdrawals = plan.withdrawals,
                        "route source loaded and quiet; diffing it against the preserved \
                         ledger while VPP keeps forwarding — no dump and no unsteer, and \
                         only the differences go to VPP"
                    );
                }
                resync_released(early, "preserved-ledger", true, &plan, have);
            }
            Release::Diff {
                adopted,
                door,
                path,
            } => {
                tracing::info!(
                    have,
                    adopted,
                    door = door_name(door),
                    unchanged = plan.unchanged,
                    upserts = plan.upserts,
                    out_of_family = plan.out_of_family,
                    withdrawals = plan.withdrawals,
                    "{}",
                    if door {
                        "running the adopted resync diff through the seeded-mirror door"
                    } else {
                        "route source loaded and quiet; running the adopted resync diff"
                    }
                );
                resync_released(door, path, false, &plan, have);
            }
        }
        engine
            .program_neighbours(src)
            .map(|_| ())
            .map_err(|e| step_error(engine, e))?;
        *deferred_resync = None;
        Ok(None)
    }
}

/// Which of the three ways an adoption took over VPP's FIB — the
/// preserved ledger (no dump), a read of VPP's FIB (the dump path), or
/// none at all (an empty VPP: fresh installs) — for the event log.
fn adoption_path(path: &'static str, routes: u64) {
    event_log::Event::info(crate::MODULE_NAME, event_kind::ADOPTION_PATH)
        .field("path", path)
        .field("routes", routes)
        .emit();
}

/// The name a release's journal line and `resync_released` event give the
/// door that opened it.
fn door_name(seeded: bool) -> &'static str {
    if seeded {
        "seeded"
    } else {
        "quiet"
    }
}

/// An adopted resync's deferred diff ran, for the event log: which door
/// released it (`seeded`, the seeded-mirror door, or `quiet`: the route
/// source loaded and quiet), on which adoption path, whether VPP was
/// carrying traffic, and what the diff queued.
fn resync_released(
    seeded: bool,
    path: &'static str,
    steered: bool,
    plan: &crate::engine::ResyncPlan,
    have: u64,
) {
    event_log::Event::info(crate::MODULE_NAME, event_kind::RESYNC_RELEASED)
        .field("door", door_name(seeded))
        .field("path", path)
        .field("steered", steered)
        .field("routes", have)
        .field("unchanged", plan.unchanged)
        .field("upserts", plan.upserts)
        .field("replaces", plan.replaces())
        .field("additions", plan.additions())
        .field("withdrawals", plan.withdrawals)
        .emit();
}

/// The preserved ledger was not used (or was disproved); `stage` says
/// which check refused it. The dump path follows. Bring-up's own checks
/// record the same event ([`crate::ledger_record::Refusal::code`]).
fn ledger_rejected(stage: &'static str, why: &dyn std::fmt::Display) {
    crate::ledger_record::rejected_event(stage, &why.to_string()).emit();
}

/// An engine failure, classified for the supervision loop: the binary
/// API lost, or VPP answering and refusing. See [`StepError`].
///
/// The transport is dropped whenever the answer is "API lost", even
/// where the engine path that failed did not drop it itself — several
/// return a transport error without doing so (`install_attached_routes`'
/// requests among them). That was harmless while such a failure always
/// ended in a teardown that took the socket with the process. A step is
/// now RESUMED on the same process, so a socket that may still owe a
/// late reply must never be the one the resume reuses: that reply would
/// be read as the answer to a different request.
fn step_error(engine: &mut ConvergenceEngine, e: EngineError) -> StepError {
    if e.api_lost() {
        engine.disconnect();
        StepError::ApiLost(e.to_string())
    } else {
        StepError::Failed(e.to_string())
    }
}

impl Observe for ObserveView {
    fn poll_exit(&mut self) -> Option<Option<i32>> {
        let mut c = self.core.borrow_mut();
        let p = c.process.as_mut()?;
        match p.poll_exit(Duration::ZERO) {
            Ok(Some(status)) => {
                // Observed dead: report it exactly once, and clean up
                // now — the handle has nothing more to say.
                c.process_gone();
                Some(status)
            }
            Ok(None) => None,
            // A pidfd read error is indistinguishable from "cannot
            // observe" — report nothing rather than invent an exit.
            // The wedge detector covers a process that is silently
            // broken.
            Err(_) => None,
        }
    }

    fn api_ready(&mut self) -> bool {
        self.core.borrow_mut().engine.api_ready()
    }

    fn ping(&mut self) -> Result<(), String> {
        self.core
            .borrow_mut()
            .engine
            .ping()
            .map_err(|e| e.to_string())
    }

    fn api_wait(&self) -> Duration {
        self.core.borrow().engine.api_wait()
    }

    fn api_answers(&self) -> u64 {
        self.core.borrow().engine.api_answers()
    }

    fn link_settling(&mut self, now: std::time::Instant) -> Option<String> {
        let mut c = self.core.borrow_mut();
        c.link_watch.as_mut()?.tick(now).map(|s| s.to_string())
    }

    fn api_error(&self) -> Option<String> {
        self.core
            .borrow()
            .engine
            .last_api_error()
            .map(str::to_string)
    }

    fn steer_permitted(&mut self, steered: bool) -> bool {
        let c = self.core.borrow();
        // Every gate, through the same accessors the steer path and the
        // verify verdict use. None is re-derived here — including their
        // shared exception for a target that diverts nothing, which each
        // accessor carries itself: the retry is what drives a `steer
        // off`'s reconcile-to-empty from `Ready`, and asking a stricter
        // question here than the one `steer` answers is how a retry ends
        // up either refusing forever or asking forever.
        //
        // The ledger's count gate only for a FIRST steer, as the lever
        // applies it: over rules a steer landed, a held addition is
        // judged by the hold alone (`Observe::steer_permitted`).
        c.steer_hold().is_none() && c.steer_refusal().is_none() && (steered || c.fib_fit_to_steer())
    }

    fn inbound_permitted(&mut self) -> bool {
        let mut c = self.core.borrow_mut();
        if c.inbound.as_ref().is_none_or(|i| i.steered.is_some()) {
            return false;
        }
        let hold = c.inbound_hold();
        let milestone = if hold.is_none() {
            c.inbound_milestone()
        } else {
            None
        };
        let Some(i) = c.inbound.as_mut() else {
            return false;
        };
        // The first time the gate opens is an event of its own, whether
        // or not the steer then lands: on a box whose dark members
        // refuse every steer, it is when the ports WOULD have steered.
        if let (None, Some(m)) = (i.ready, milestone) {
            i.ready = Some(m);
            let load_ms = i.since_began(&m).as_millis() as u64;
            tracing::info!(
                ports = ?i.ports,
                load_ms,
                routes = m.routes,
                inbound_routes = m.inbound_routes,
                "inbound-first: VPP holds every route the direction dst ports' traffic can \
                 match; steering them next"
            );
            event_log::Event::info(crate::MODULE_NAME, event_kind::INBOUND_FIRST_READY)
                .field("ports", i.ports.join(","))
                .field("load_ms", load_ms)
                .field("routes", m.routes)
                .field("inbound_routes", m.inbound_routes)
                .emit();
        }
        let open = hold.is_none();
        i.waiting = hold;
        open
    }

    fn fib_empty(&mut self) -> bool {
        self.core.borrow().engine.counts().installed == 0
    }

    fn drain_batch(&mut self, now: std::time::Instant) -> Result<crate::driver::Drain, StepError> {
        // Timed on the real clock for the driver's deadline arithmetic —
        // see `Observe::last_drain_took`. Around the WHOLE call, because
        // the call that blocks longest (an adopted dump) is inside it.
        let started = std::time::Instant::now();
        self.feed_batch_ready = false;
        let r = self.drain_once(now, started);
        let mut c = self.core.borrow_mut();
        c.last_drain_took = started.elapsed();
        let took = c.last_drain_took;
        if let Some(hold) = c.fresh_hold.as_mut() {
            hold.drained += took;
        }
        c.log_unresolvable(now);
        r
    }

    fn feed_batch_ready(&self) -> bool {
        self.feed_batch_ready
    }

    fn poll_reverify(&mut self, now: std::time::Instant) {
        let mut c = self.core.borrow_mut();
        // The IPv6 table gate first: its check is a verify re-run of its
        // own, and a pass here is a fresh verdict the schedule below sees.
        if let Some(outcome) = c.advance_v6_table(now) {
            c.report_reverify(outcome, "the IPv6 table finished loading into a fresh VPP");
            return;
        }
        let counts = c.engine.counts();
        // Stale two ways (`verify::ReverifySchedule`): failed only on
        // what the table can outgrow, or taken against too little of the
        // table to vouch for it now — the coverage rule the first-steer
        // hold applies, through the same predicate.
        //
        // Never a MISMATCH, however much the table has grown. The probes
        // found VPP disagreeing with the ledger, and a re-run draws a new
        // sample that can simply miss the prefix it disagreed on — a pass
        // that would release a held first steer with nothing rebuilt
        // (review finding, PR #333). Nothing samples its way out of a
        // mismatch; a FIB rebuild does (`verify::Unvouched::Mismatch`).
        let (incomplete, outgrown) = c.engine.last_verify().map_or((false, None), |v| {
            (
                v.awaits_clean_table(),
                (!v.restart_worthy() && !v.covers(counts.installed)).then_some(v.table),
            )
        });
        let stale = if outgrown.is_some() {
            Some(crate::verify::Stale::Outgrown)
        } else {
            incomplete.then_some(crate::verify::Stale::Incomplete)
        };
        // Clean: nothing the verdict failed on is left, and nothing about
        // the moment would make a probe race the table — the same
        // conditions the convergence verify runs under. Nothing in
        // flight, VPP caught up with the mirror (`Core::behind`, which
        // also needs the last drain to have landed), no deferral or hold
        // between the mirror and VPP, and no seed still waiting for its
        // own judgement.
        //
        // Caught up, not "nothing at the source". This runs only on a
        // tick whose drain proved the engine idle, so nothing is on the
        // wire, and nothing reaches VPP between a probe's sample and its
        // answer: the drain and the probes share this thread. A few
        // changes queued at the source since that drain race nothing —
        // and requiring none starved the debounce on a full-table feed,
        // whose churn leaves a handful queued on most ticks, so the one
        // verdict the first steer now waits on would never be refreshed.
        // Route work only, for the same reason: neighbour changes are the
        // steer's business, not the probes' (`Behind::routes_caught_up`).
        let clean = counts.unresolvable == 0
            && counts.unexempted_local == 0
            && counts.installing == 0
            && counts.installed > 0
            && c.behind().is_none_or(|b| b.routes_caught_up())
            && c.deferred_resync.is_none()
            && c.fresh_hold.is_none()
            && c.seeded.is_none();
        if !c.reverify.poll(now, stale, clean) {
            return;
        }
        let cause = match outgrown {
            Some(table) => format!(
                "the table had outgrown the last verdict ({table} routes when it ran, {} now)",
                counts.installed
            ),
            None => "the table was clean again".to_string(),
        };
        match c.engine.refresh_verify() {
            Ok(outcome) => c.report_reverify(outcome, &cause),
            // The API is the loop's business: a lost socket is reconnected
            // by the next tick's `api_ready`, exactly as after a failed
            // steady-state drain. The verdict stands as it was.
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    retry_in_secs = crate::verify::REVERIFY_MIN_INTERVAL.as_secs(),
                    "verify re-run could not reach VPP; the previous verdict stands"
                );
                c.reverify.failed();
                // A pass that lost the socket dropped it. Reconnect now, as
                // the driver would after a failed drain: left for the next
                // tick, the pings in between would fail on a socket that is
                // gone and count toward a wedge VPP is not in.
                if e.api_lost() {
                    let _ = c.engine.api_ready();
                }
            }
        }
    }

    fn last_drain_took(&self) -> Duration {
        self.core.borrow().last_drain_took
    }

    fn convergence_budget(&mut self) -> Duration {
        let c = self.core.borrow();
        // The table a convergence here has to move: the larger of what the
        // source holds and what the ledger believes VPP holds (before the
        // mirror has loaded, the second is the honest size of an adopted
        // FIB).
        let routes = c
            .source
            .route_count()
            // Every family VPP holds: a v6 table moves through the same
            // drains and counts against the same budget.
            .max(c.engine.counts().installed_all())
            .max(c.seeded.as_ref().map_or(0, |s| s.routes));
        crate::supervisor::convergence_budget(routes, c.last_dump_took)
    }
}

impl ObserveView {
    fn drain_once(
        &mut self,
        now: std::time::Instant,
        started: std::time::Instant,
    ) -> Result<crate::driver::Drain, StepError> {
        let mut c = self.core.borrow_mut();
        // A deferred adopted resync is re-checked here, on the driver's
        // paced cadence, because this is the only Observe call that runs
        // every tick of a resync state. While the source is below the
        // floor NOTHING touches the engine — no deltas either, since the
        // coming diff reads the full mirror and covers them, and
        // applying a partial feed's withdrawals early is the exact
        // hazard being deferred.
        //
        // Not while a release's walk is under way: the arms judged the
        // release when they began it, and the walk is taken a slice a pass
        // below until it finishes.
        let walking = c.release_walk.is_some();
        if let Some(d) = c.deferred_resync.filter(|_| !walking) {
            let have = c.source.route_count();
            // Two counters, tracked separately: the gate takes the MAX
            // of their deltas, never the sum — a changed route bumps
            // both (its element pulses AND the tee mutates the mirror),
            // and summing double-counted steady churn until half the
            // quiet threshold read as at-threshold (review finding).
            // Max still catches what each alone misses: reannouncement
            // dumps pulse without mutating, local-state churn mutates
            // without pulsing.
            let seq = c.source.change_seq();
            let pulses = c.feed_session.as_ref().map_or(0, |f| f.pulse_count());
            match d {
                DeferredResync::AwaitingFallback {
                    mut feed,
                    mut last_request,
                    mut restoring,
                    spoiled,
                    mut settled_have,
                    seeded_door,
                } => {
                    let r = c.read_fallback(now, &mut feed, have, seq, pulses, spoiled);
                    let want = feed.gate.floor;
                    let unsteered = c.steering.installed().is_empty();
                    // Released by the seeded-mirror door alone, which this
                    // stage honours only when that door handed it over
                    // (see `seeded_door`), and never for a diff onto
                    // traffic: it may ask for the unsteer, and release the
                    // dump and the diff an idle VPP takes, but a dump kept
                    // from a spoiled attempt while a revocation put the
                    // traffic back is diffed only by the quiet release, as
                    // before — that diff is not one the door's guard ever
                    // counted.
                    let door = !r.released
                        && seeded_door
                        && r.seeded_door
                        && (unsteered || c.engine.ledger_is_empty());
                    let released = r.released || door;
                    if !released {
                        // Revocation AFTER the unsteer was acknowledged
                        // — the feed dropped in the window before the
                        // dump. The adopted FIB is still whole (nothing
                        // has touched it), so ask for the traffic back
                        // rather than leaving it idle over a fallback
                        // that may be losing routes (review finding).
                        // Paced like the unsteer request; a refused
                        // steer is re-asked the same way.
                        // `restoring` LATCHES on the first observation
                        // of this deferral's unsteer having landed, and
                        // the re-ask keys on the latch, never on the
                        // ledger being empty: a PARTIAL restore leaves
                        // rules in the ledger, and gating on emptiness
                        // wedged half the allowlist on the condemned
                        // fallback with no retry (review finding).
                        // RestoreSteer is a reconcile, so re-asking
                        // over an already-complete set is an idempotent
                        // re-assert.
                        //
                        // Only for a fallback that is UNFIT — the feed
                        // down, the authority saying no, or the mirror
                        // under the floor or collapsed to under half of
                        // what it held at the unsteer. A fallback that
                        // is merely BUSY (live, loaded, churning faster
                        // than the quiet allows) is the better tier to
                        // be on: it tracks the mirror live, while the
                        // adopted FIB is frozen at adoption — no deltas
                        // reach VPP during a deferral. Restoring on
                        // churn, as this did, flapped steering on every
                        // burst, and after a churn-spoiled dump put
                        // traffic back on a FIB going staler by the
                        // minute (2026-09-26).
                        let unfit = !r.live
                            || r.veto
                            || have < want
                            || settled_have.is_some_and(|h| have < (h / 2).max(1));
                        if (unsteered || restoring) && unfit {
                            restoring = true;
                            // Same-kind pacing only: the first
                            // revocation after an acknowledged unsteer
                            // goes out immediately.
                            let ask = last_request.is_none_or(|(kind, t)| {
                                kind != SteerRequest::Revoke
                                    || now.duration_since(t) >= UNSTEER_REQUEST_EVERY
                            });
                            if ask {
                                c.pending.push(Event::FallbackRevoked);
                                last_request = Some((SteerRequest::Revoke, now));
                            }
                        }
                        c.deferred_resync = Some(DeferredResync::AwaitingFallback {
                            feed,
                            last_request,
                            restoring,
                            spoiled,
                            settled_have,
                            seeded_door,
                        });
                        return Ok(crate::driver::Drain::AwaitingSource { have, want });
                    }
                    if !c.engine.ledger_is_empty() {
                        // An earlier release already read VPP's FIB and
                        // the feed spoiled the diff it was for. That
                        // read is still exact — nothing changes VPP's
                        // FIB while a deferral holds — so the retry
                        // diffs against it rather than dumping again,
                        // and runs whether or not traffic went back on
                        // VPP meanwhile: the unsteer exists for the
                        // dump's barrier, and there is no dump.
                        let routes = c.engine.counts().installed;
                        c.start_release(Release::Readback {
                            door,
                            adopted: routes,
                            steered: !unsteered,
                        });
                    } else if !unsteered {
                        // A re-release after a revocation cycle starts
                        // the settle/unsteer sequence over.
                        restoring = false;
                        settled_have = Some(have);
                        // The fallback can carry the traffic now; ask the
                        // supervisor to take it off VPP. Through the
                        // machine, never `steering.unsteer()` from here:
                        // the ledger persist and the `steered` fact live
                        // with the executor, and a second unsteer path is
                        // two owners for one NIC.
                        let ask = last_request.is_none_or(|(kind, t)| {
                            kind != SteerRequest::Settle
                                || now.duration_since(t) >= UNSTEER_REQUEST_EVERY
                        });
                        if ask {
                            c.pending.push(Event::FallbackSettled);
                            last_request = Some((SteerRequest::Settle, now));
                        }
                        c.deferred_resync = Some(DeferredResync::AwaitingFallback {
                            feed,
                            last_request,
                            restoring,
                            spoiled,
                            settled_have,
                            seeded_door,
                        });
                        return Ok(crate::driver::Drain::AwaitingSource { have, want });
                    } else {
                        // Unsteered and quiet: the dump is free — nothing
                        // is on VPP for the barrier to stall.
                        let Core {
                            engine,
                            source,
                            feed_session,
                            completeness,
                            last_dump_took,
                            ..
                        } = &mut *c;
                        let started = std::time::Instant::now();
                        let adopted = engine.adopt_vpp_fib().map_err(|e| step_error(engine, e))?;
                        let took = started.elapsed();
                        *last_dump_took = Some(last_dump_took.map_or(took, |t| t.max(took)));
                        // Revalidate on the FAR side of the dump: it
                        // blocks this thread for seconds, and the world
                        // it re-checks is the MIRROR, not just the
                        // transport — a live BGP soft reload withdraws
                        // and reannounces with the session up and a
                        // cached verdict still permitting, and a diff
                        // snapshotted in that trough queues withdrawals
                        // that destroy the intact FIB just read (review
                        // finding, twice: liveness alone was the first
                        // version's check). Three current facts must
                        // hold:
                        //  - the session is still up;
                        //  - the mirror moved during the dump at no
                        //    more than the gate's own quiet rate — any
                        //    faster and the quiet that released us is
                        //    retroactively false;
                        //  - a configured authority's report, recomputed
                        //    against the mirror AS IT IS NOW, still
                        //    permits.
                        // The deferral is KEPT on refusal, and so is the
                        // dump: the ledger holds the FIB just read, the
                        // next release diffs against it without reading
                        // it again (see the arm above), and the
                        // revocation path re-steers only if the fallback
                        // turns unfit meanwhile.
                        // One observation for liveness and epoch, as at
                        // the deferral site above.
                        let liveness_now = feed_session.as_ref().map(|f| f.liveness());
                        let live_now = liveness_now.is_some_and(|l| l.up);
                        let have_now = source.route_count();
                        let seq_now = source.change_seq();
                        let pulses_now = feed_session.as_ref().map_or(0, |f| f.pulse_count());
                        // An ABSOLUTE budget for the whole dump, never
                        // a dump-wide average: dividing by the dump's
                        // duration let a withdrawal burst early in a
                        // slow dump dilute into "settled" across the
                        // idle seconds that followed (review finding —
                        // twice: the first fix was claimed and never
                        // landed, caught by the reviewer reading the
                        // actual expression). The entire dump may see
                        // at most what a legitimately quiet source
                        // produces in one SOURCE_QUIET_FOR window,
                        // scaled by the mirror being protected.
                        // The same authority split as the release that
                        // authorized this dump: an unattested budget of
                        // zero, because a reconnect trickle running
                        // through the dump window is a reload the gate
                        // just promised was not happening — accepting
                        // ~2k elements of it here undid the zero-rate
                        // release one step later (review finding).
                        let flapped_now = matches!(
                            (feed.epoch, liveness_now.map(|l| l.epoch)),
                            (Some(e), Some(c_)) if c_ != e
                        );
                        let attested_now = completeness.is_some() && !flapped_now;
                        let churn_budget = if attested_now {
                            source_quiet_rate_per_sec(have) * SOURCE_QUIET_FOR.as_secs()
                        } else {
                            UNATTESTED_QUIET_RATE_PER_SEC * UNATTESTED_QUIET_FOR.as_secs()
                        };
                        // Max, not sum, for the same double-count
                        // reason as the gate's rate.
                        let dump_churn = seq_now
                            .saturating_sub(seq)
                            .max(pulses_now.saturating_sub(pulses));
                        // Each release is re-judged on the far side of the
                        // dump by what it rested on. The quiet one: the
                        // churn budget above, and its posture's evidence
                        // that the dump is complete, read again in the
                        // same observation as the epoch. A reconnect
                        // during the dump opens an epoch nothing has
                        // reconciled, and usually streams an element the
                        // zero budget refuses too — but the BGP listener
                        // raises a session a moment before it counts the
                        // UPDATE that raised it, and a read between the
                        // two sees a new epoch and no activity at all.
                        // The seeded-mirror door's did not rest on quiet —
                        // a replay streams through it by design — so
                        // churn during the dump does not make it
                        // retroactively false; its legs, read again now,
                        // are what has to still hold. The diff that
                        // follows lands on an unsteered VPP, which is
                        // exactly the unsteered seeded diff
                        // (`AwaitingDiff`).
                        let release_holds = if door {
                            seeded_mirror_releases_diff(
                                liveness_now,
                                authority_current(completeness, have_now),
                                have_now,
                                want,
                            )
                        } else {
                            dump_churn <= churn_budget
                                && completion_evidence(attested_now, liveness_now)
                        };
                        // Both bounds, because each covers the other's
                        // small end: the absolute budget is 128
                        // mutations at the 64/s floor, which is noise
                        // for a 1M mirror and a 99% wipe for a
                        // 100-route one (review finding). Half is the
                        // same fraction the diff-stage floor has always
                        // used for "the source still knows the table".
                        let mirror_settled = have_now >= (have / 2).max(1) && release_holds;
                        let authority_agrees =
                            authority_current(completeness, have_now) != Some(false);
                        if !live_now || !mirror_settled || !authority_agrees {
                            let spoiled = spoiled.saturating_add(1);
                            tracing::warn!(
                                adopted,
                                live = live_now,
                                reconciled = liveness_now.is_some_and(|l| l.reconciled),
                                dump_churn,
                                churn_budget,
                                have_now,
                                dump_secs = took.as_secs_f64(),
                                spoiled,
                                next_quiet_secs =
                                    spoiled_backoff(SOURCE_QUIET_FOR, spoiled).as_secs(),
                                "the feed changed while VPP's FIB was being dumped; the dump \
                                 is KEPT (nothing changes VPP's FIB while the diff waits), and \
                                 the diff runs against it once the source has been quiet for \
                                 longer — no second dump, and no teardown: a busy feed is not \
                                 a broken VPP"
                            );
                            feed.gate.rebaseline(seq_now, pulses_now);
                            c.deferred_resync = Some(DeferredResync::AwaitingFallback {
                                feed,
                                last_request,
                                restoring: true,
                                spoiled,
                                settled_have,
                                seeded_door,
                            });
                            return Ok(crate::driver::Drain::AwaitingSource { have, want });
                        }
                        c.start_release(Release::Dumped {
                            door,
                            adopted,
                            took,
                        });
                    }
                }
                DeferredResync::AwaitingSeededDiff { mut feed, refused } => {
                    let r = c.read_fallback(now, &mut feed, have, seq, pulses, 0);
                    let want = feed.gate.floor;
                    // The early door, for a mirror the fast-path seeded
                    // from its route ledger: see
                    // `seeded_mirror_releases_diff` for when the replay's
                    // quiet is not owed, and `seeded_diff_refusal` for
                    // what more is owed when the diff lands on traffic.
                    // Shut for good once that guard has refused it. The
                    // gate was observed above all the same, so its quiet
                    // clock is current whichever door opens.
                    let early = !r.released && r.seeded_door && refused.is_none();
                    if !r.released && !early {
                        c.deferred_resync =
                            Some(DeferredResync::AwaitingSeededDiff { feed, refused });
                        return Ok(crate::driver::Drain::AwaitingSource { have, want });
                    }
                    // The seed was checked against VPP before the wait;
                    // the wait may have been minutes. Checked again now,
                    // and a seed that no longer holds takes the dump path
                    // from here — through the pre-dump stage, handed THIS
                    // gate so the release already earned carries over and
                    // the next tick asks for the unsteer at once (an early
                    // release carries over as its door: `seeded_door`).
                    // Traffic is not steered into a FIB the seed
                    // misdescribes for any longer than that request takes.
                    //
                    // Immediately before the walk, whichever door opened:
                    // nothing that takes time sits between this check and
                    // the walk's start below, so its window is the quiet
                    // door's own (review finding, PR #356). The walk then
                    // runs over several passes, and nothing in them
                    // touches VPP's FIB: the deferral holds every drain
                    // until it finishes.
                    if !c.seed_still_holds()? {
                        c.deferred_resync = Some(DeferredResync::AwaitingFallback {
                            feed,
                            last_request: None,
                            restoring: false,
                            spoiled: 0,
                            settled_have: None,
                            seeded_door: early,
                        });
                        return Ok(crate::driver::Drain::AwaitingSource { have, want });
                    }
                    c.start_release(Release::Seeded { early, feed });
                }
                DeferredResync::AwaitingDiff { adopted, mut gate } => {
                    // The diff stage has no session requirement (its
                    // floor is measured against the DUMPED table, and
                    // nothing at this stage is steered), so quiet needs
                    // no liveness conditioning: pass live.
                    let released = gate
                        .observe(
                            now,
                            SourceSample {
                                have,
                                seq,
                                pulses,
                                live: true,
                            },
                            source_quiet_rate_per_sec(adopted),
                            SOURCE_QUIET_FOR,
                        )
                        .released;
                    // The second door, for a mirror the fast-path seeded
                    // from its route ledger: see
                    // `seeded_mirror_releases_diff` for when the replay's
                    // quiet is not owed. Observed every tick above all the
                    // same, so the rate baseline stays current if this
                    // door never opens.
                    let seeded_release = !released && c.seeded_door_open(have, gate.floor);
                    if !released && !seeded_release {
                        let want = gate.floor;
                        c.deferred_resync = Some(DeferredResync::AwaitingDiff { adopted, gate });
                        return Ok(crate::driver::Drain::AwaitingSource { have, want });
                    }
                    if seeded_release {
                        tracing::info!(
                            have,
                            adopted,
                            "the route mirror was seeded from the fast-path route ledger, the \
                             route source is streaming and the completeness authority agrees \
                             with it: running the adopted resync diff now rather than after the \
                             replay goes quiet (VPP carries no traffic; the replay's changes \
                             follow as ordinary updates)"
                        );
                    }
                    // The unsteered seeded adoption re-checks too (see the
                    // steered arm). Nothing is on VPP here, so the dump
                    // the discarded seed owes runs at once, and the diff
                    // then waits behind a gate sized to what it read.
                    if c.seeded.is_some() && !c.seed_still_holds()? {
                        let Core {
                            engine,
                            last_dump_took,
                            ..
                        } = &mut *c;
                        let started = std::time::Instant::now();
                        let adopted = engine.adopt_vpp_fib().map_err(|e| step_error(engine, e))?;
                        let took = started.elapsed();
                        *last_dump_took = Some(last_dump_took.map_or(took, |t| t.max(took)));
                        if adopted > 0 {
                            let gate = SourceGate::new(
                                (adopted / ADOPTED_SOURCE_FLOOR_DIVISOR).max(1),
                                seq,
                            );
                            let want = gate.floor;
                            c.deferred_resync =
                                Some(DeferredResync::AwaitingDiff { adopted, gate });
                            return Ok(crate::driver::Drain::AwaitingSource { have, want });
                        }
                        // An empty FIB has no withdrawal universe to
                        // protect: diff now, as a fresh resync would.
                    }
                    let path = if c.seeded.is_some() {
                        "preserved-ledger"
                    } else {
                        "readback"
                    };
                    c.start_release(Release::Diff {
                        adopted,
                        door: seeded_release,
                        path,
                    });
                }
            }
        }
        // The walk a release above began, on this pass or an earlier one:
        // a slice a pass, the deferral holding until it is done.
        if let Some(waiting) = c.walk_release()? {
            return Ok(waiting);
        }
        // The IPv6 hand-back path, every tick with a live API: the kernel's
        // address watch is drained here, so a new or removed router
        // address reaches VPP's /128s within a tick. Only a lost socket
        // fails the drain — a path that is not ready is held on its own
        // status and gates only the v6 half of steering.
        if let Err(e) = c.service_handback(true, true) {
            c.last_drain_error = Some(e.to_string());
            return Err(step_error(&mut c.engine, e));
        }
        // Live changes are pulled in FIRST, so a route learned while VPP
        // was already converged goes out in this same batch rather than
        // waiting for a resync that may never come. The engine's pending
        // map is the single queue either way, so `done` below already
        // accounts for whatever was just added.
        let Core {
            engine,
            source,
            last_drain_error,
            completeness,
            feed_session,
            fresh_hold,
            seeded_fresh,
            fresh_last_ask,
            last_placement,
            load_progress,
            v4_first,
            ..
        } = &mut *c;
        // Follow bridge neighbours spanning tree moved, before this
        // batch: a move re-queues the neighbour's routes into the source,
        // and they go out in the same drain as everything else.
        let placement_due = last_placement.is_none_or(|t| t.elapsed() >= PLACEMENT_EVERY);
        if placement_due {
            *last_placement = Some(std::time::Instant::now());
            // And follow the router's own addresses on the same read
            // cadence: an address added or removed re-queues the routes it
            // decides, judged again in this same batch. Sends nothing to
            // VPP itself, so it cannot fail.
            engine.refresh_self_networks(source.as_ref());
            if let Err(e) = engine.refresh_placement(source.as_ref()) {
                *last_drain_error = Some(e.to_string());
                return Err(step_error(engine, e));
            }
        }
        // `?`-equivalent: a failed neighbour programming must not be
        // followed by a route drain that installs paths through the
        // adjacency that just failed to land.
        let applied = engine.apply_changes(source.as_ref(), DELTA_BATCH);
        // Count consumed changes, including unchanged paths that need no
        // write. A trickle arriving behind each pull should stay paced.
        let full_batch = matches!(&applied, Ok(n) if *n >= DELTA_BATCH as u64);
        let r = applied
            .and_then(|_| engine.drain_batch())
            .map(|(done, _stats)| {
                if done {
                    crate::driver::Drain::Idle
                } else {
                    crate::driver::Drain::More
                }
            });
        // Every re-queued route of a moved neighbour has gone out once the
        // drain is idle with nothing left in the source: only now does
        // the old adjacency stop carrying traffic, so only now is it
        // removed.
        let r = match r {
            Ok(crate::driver::Drain::More) if engine.retry_only(source.as_ref()) => {
                Ok(crate::driver::Drain::Retrying)
            }
            Ok(crate::driver::Drain::Idle) if source.backlog() == 0 => {
                engine.settle_moves().map(|()| crate::driver::Drain::Idle)
            }
            other => other,
        };
        // Set on failure and cleared on success, in one place, for the
        // same reason `note_persist` is: a field that only ever gets set
        // reports a fault that recovered as though it were still
        // happening.
        *last_drain_error = r.as_ref().err().map(|e| e.to_string());
        // VPP holds every route the mirror does, for the convergence's
        // purposes: everything (an idle drain, nothing at the source), or,
        // in a fresh convergence that finishes with IPv4 (`v4_first`),
        // every IPv4 route and neighbour change while IPv6 keeps loading
        // behind it ([`V6TableGate`] keeps the v6 half of steering off
        // VPP until its own table is in). Both pending maps order IPv4
        // before IPv6, so on a full table this is about a fifth of the load
        // sooner; the count, not the order, decides it.
        let all_drained = matches!(r, Ok(crate::driver::Drain::Idle)) && source.backlog() == 0;
        let v4_drained = *v4_first
            && !all_drained
            && r.is_ok()
            && engine.pending().family_len_capped(false, 0) == 0
            && source.backlog_split().neighbours == 0
            && source.route_backlog_family(false, 0) == 0;
        let drained = all_drained || v4_drained;
        // The fresh-resync hold: an idle pending map during a fresh
        // resync is NOT completion while the authority still says the
        // source is short — it is what "bird has not dumped yet" looks
        // like from in here, and letting it become `SyncComplete` runs
        // verify against a table that is not there (see [`FreshHold`]).
        // `AwaitingSource` extends the phase deadline, exactly as the
        // adopted deferrals do, so a multi-minute dump cannot time the
        // convergence out either. Backlog must be drained too: the
        // authority compares bird against the MIRROR, which the tee has
        // already updated, so an idle map plus a converged word can
        // still hide a burst the feed holds (`Core::behind`'s gap).
        //
        // Or the seeded fresh door: a whole route-ledger seed, the feed in
        // its first session, and an authority whose only objection is that
        // the upstreams are still loading ([`seeded_fresh_door`]). The same
        // drained backlog either way — what the door vouches for is the
        // mirror, and VPP has to hold all of it before verify samples it.
        let mut release_hold = false;
        if let Ok(d) = &r {
            // The engine can empty a whole pull in one pass. Keep its
            // idle proof and the hold/release decisions below independent
            // of the request to pull again.
            let feed_pending = *d == crate::driver::Drain::Idle && source.backlog() > 0;
            self.feed_batch_ready = full_batch && feed_pending;
            if *d == crate::driver::Drain::More || feed_pending {
                *load_progress = Some(std::time::Instant::now());
            }
        }
        // Source wait: VPP holds the whole mirror (an idle drain) AND the
        // source has nothing queued. An idle drain with a backlog is a
        // batch done and the next one still loading, so it is load time.
        if let (Ok(_), Some(hold)) = (&r, fresh_hold.as_mut()) {
            let waiting = drained;
            match (waiting, hold.idle_since) {
                (true, None) => hold.idle_since = Some(std::time::Instant::now()),
                (false, Some(t)) => {
                    hold.source_wait += t.elapsed();
                    hold.idle_since = None;
                }
                _ => {}
            }
        }
        let idle = matches!(r, Ok(crate::driver::Drain::Idle));
        if let (true, Some(hold)) = (idle || drained, fresh_hold.as_mut()) {
            let have = source.route_count();
            let attested = authority_current(completeness, have) == Some(true);
            let door = !attested
                && seeded_fresh_door(
                    feed_session.as_ref().map(|f| f.liveness()),
                    completeness.as_ref().and_then(|h| h.loading_only()),
                    std::time::Instant::now(),
                    now_unix(),
                );
            let released = (attested || door) && drained;
            // VPP holds the whole mirror and only the authority's word is
            // missing: ask for it now rather than at its interval
            // ([`FRESH_ASK_FLOOR`]).
            let now = std::time::Instant::now();
            let seq = source.change_seq();
            if fresh_hold_asks(
                drained,
                released,
                hold.asked_at_seq != Some(seq),
                *fresh_last_ask,
                now,
            ) {
                if let Some(h) = completeness.as_ref() {
                    if h.request_check() {
                        hold.asks += 1;
                        tracing::debug!(
                            have,
                            asks = hold.asks,
                            "fresh resync holds the whole mirror; asked the completeness \
                             authority for a check now"
                        );
                    }
                }
                hold.asked_at_seq = Some(seq);
                *fresh_last_ask = Some(now);
            }
            if !released {
                // A drained IPv4 table may still be waiting for authority
                // while the only IPv6 work is in retry backoff.
                let v4_drained = v4_drained && !matches!(r, Ok(crate::driver::Drain::Retrying));
                if !hold.announced {
                    hold.announced = true;
                    tracing::info!(
                        have,
                        "fresh resync is idle but the route source has not converged; \
                         holding verify while installs continue"
                    );
                }
                let want = completeness
                    .as_ref()
                    .and_then(|h| h.latest_verdict().0)
                    .map_or(0, |rep| rep.authority_routes);
                // Keep sending queued IPv6 while waiting for the authority.
                // If only the feed has work, its own progress paces the pull.
                if v4_drained && !idle {
                    return Ok(crate::driver::Drain::More);
                }
                return Ok(crate::driver::Drain::AwaitingSource { have, want });
            }
            if door {
                tracing::info!(
                    have,
                    door = "seeded",
                    "the route mirror holds a whole route-ledger seed, the route source is \
                     streaming in its first session, the completeness authority's only \
                     objection is upstreams still loading, and VPP holds everything the mirror \
                     does: fresh resync complete — verifying the full table without waiting \
                     for the upstreams"
                );
            } else {
                tracing::info!(
                    have,
                    door = "authority",
                    "route source converged and drained; fresh resync complete — verifying \
                     the full table"
                );
            }
            let load_ms = hold.began.elapsed().as_millis() as u64;
            let source_wait_ms = (hold.source_wait
                + hold
                    .idle_since
                    .map_or(std::time::Duration::ZERO, |t| t.elapsed()))
            .as_millis() as u64;
            let cpu = hold.clock.read();
            let api_wait_ms = engine
                .api_wait()
                .saturating_sub(hold.api_wait_at)
                .as_millis() as u64;
            let drain_ms = (hold.drained + started.elapsed()).as_millis() as u64;
            tracing::info!(
                load_ms,
                source_wait_ms,
                drain_ms,
                api_wait_ms,
                vpp_main_cpu_ms = ?cpu.vpp_main_cpu_ms,
                vpp_main_wait_ms = ?cpu.vpp_main_wait_ms,
                sender_cpu_ms = ?cpu.sender_cpu_ms,
                sender_wait_ms = ?cpu.sender_wait_ms,
                "fresh load: where its time went (on CPU, or waiting for one)"
            );
            let mut ev =
                event_log::Event::info(crate::MODULE_NAME, event_kind::FRESH_HOLD_RELEASED)
                    .field("door", if door { "seeded" } else { "authority" })
                    .field("routes", have)
                    .field("load_ms", load_ms)
                    .field("source_wait_ms", source_wait_ms)
                    .field("drain_ms", drain_ms)
                    .field("api_wait_ms", api_wait_ms)
                    .field("authority_asked", u64::from(hold.asks))
                    .field(
                        "v6_owed",
                        (engine.pending().family_len_capped(true, usize::MAX) as u64)
                            .saturating_add(source.route_backlog_family(true, u64::MAX)),
                    );
            if let Some((core, at)) = hold.sender_moved {
                ev = ev.field("sender_core", u64::from(core)).field(
                    "sender_moved_ms",
                    at.saturating_duration_since(hold.began).as_millis() as u64,
                );
            }
            for (k, v) in [
                ("vpp_main_cpu_ms", cpu.vpp_main_cpu_ms),
                ("vpp_main_wait_ms", cpu.vpp_main_wait_ms),
                ("sender_cpu_ms", cpu.sender_cpu_ms),
                ("sender_wait_ms", cpu.sender_wait_ms),
            ] {
                if let Some(v) = v {
                    ev = ev.field(k, v);
                }
            }
            ev.emit();
            *seeded_fresh = door;
            release_hold = true;
        }
        if release_hold {
            *fresh_hold = None;
        }
        // The convergence is complete on IPv4: `Idle` is what lets the
        // driver raise `SyncComplete`. Only here, with the hold released or
        // never armed (an armed one returned above), and only while
        // `v4_first` is armed, which `start_verify` clears, so a converged
        // state's drain goes on reporting `More` for the IPv6 still owed.
        if v4_drained && fresh_hold.is_none() {
            tracing::info!(
                v6_owed = engine.pending().family_len_capped(true, usize::MAX),
                "fresh resync holds every IPv4 route: verifying now while IPv6 keeps loading; \
                 the IPv6 half of steering waits for its own table"
            );
            return Ok(crate::driver::Drain::Idle);
        }
        r.map_err(|e| step_error(engine, e))
    }
}

impl Effects for EffectsView {
    fn spawn(&mut self) -> Result<(), String> {
        let mut c = self.core.borrow_mut();
        if c.process.is_some() {
            // Two processes cannot share the VF and the API socket. If
            // the supervisor asks for a spawn while a handle exists,
            // something upstream is wrong — refuse rather than orphan
            // the first.
            return Err("refusing to spawn: a supervised process already exists".into());
        }
        let (binary, conf) = (c.vpp_binary.clone(), c.startup_conf.clone());
        // Before VPP exists, so its first route already has its cores to
        // itself. A fence that cannot be set is logged and skipped: VPP
        // loads more slowly without it, not wrongly.
        // A new VPP is another main thread to watch the sender against.
        c.sender_watch = None;
        c.load_progress = None;
        // A new VPP starts with no table: its IPv6 half waits for one, and
        // the gap a previous one measured is over.
        c.v4_only_steered_at = None;
        if let Some(f) = c.core_fence.as_mut() {
            let was_held = f.is_held();
            match f.engage(std::time::Instant::now()) {
                Ok(()) if !was_held => {
                    if let Some(r) = f.record() {
                        tracing::info!(
                            allowed = %r.allowed,
                            cgroups = r.cgroups.len(),
                            threads_pinned = r.threads.len(),
                            "fenced other userland off VPP's cores for the fresh load"
                        );
                        event_log::Event::info(crate::MODULE_NAME, event_kind::CORES_FENCED)
                            .field("allowed", r.allowed.clone())
                            .field("vpp_cores", crate::cores::format_cpu_list(&r.vpp_cores))
                            .field(
                                "cgroups",
                                r.cgroups
                                    .iter()
                                    .map(|g| g.name.as_str())
                                    .collect::<Vec<_>>()
                                    .join(","),
                            )
                            .field("threads_pinned", r.threads.len() as u64)
                            .emit();
                    }
                }
                Ok(()) => {}
                Err(e) => tracing::warn!(
                    error = %e,
                    "could not fence other userland off VPP's cores; the fresh load runs \
                     unfenced"
                ),
            }
        }
        let p = VppProcess::spawn_with(&binary, &conf, c.diagnostics_dir.as_deref())
            .map_err(|e| format!("spawning VPP: {e}"))?;
        // This VPP runs on the derived map; an adopted predecessor's
        // observed cores are not VPP's any more.
        if let Some(g) = c.irq_guard.as_mut() {
            g.vpp_spawned();
        }

        // The boot_id is not optional in spirit: `VppProcess::adopt`
        // refuses an identity without one (a `(pid, ticks)` pair is
        // forgeable across a reboot), so recording `None` here would
        // manufacture a live VPP no future daemon can ever adopt — an
        // orphan holding the VF. An unreadable boot_id therefore gets
        // the same treatment as a store failure: the child does not
        // survive unrecorded.
        let boot_id = match crate::process::boot_id() {
            Ok(b) => b,
            Err(e) => {
                return Err(c.abandon_spawn(
                    p,
                    format!("its boot_id could not be read ({e}), making it unadoptable"),
                ))
            }
        };
        let identity = ProcessIdentity {
            pid: p.pid(),
            start_ticks: p.start_ticks(),
            boot_id: Some(boot_id),
        };
        // Through `note_persist`, not around it: a spawn that persists
        // successfully must also CLEAR any earlier failure, since the save
        // is whole-record. Persist-or-kill still applies — a VPP whose
        // identity is not on disk cannot be adopted after a daemon restart.
        let recorded = c.store.process_changed(Some(identity));
        if let Err(e) = c.note_persist(recorded) {
            return Err(c.abandon_spawn(p, format!("could not record it: {e}")));
        }
        c.process = Some(p);
        Ok(())
    }

    fn unsteer(&mut self) -> Result<(), String> {
        let mut c = self.core.borrow_mut();
        let outcome = c.steering.unsteer();
        c.record_steering();
        // A confirmed removal is the config taking effect too: nothing
        // is diverted, so the scan turns predictive, and it should
        // predict from the config the operator just applied.
        if outcome.is_ok() {
            c.commit_drift_scope();
            // Nothing is steered: an IPv4-only steer is over, and a later one
            // starts its own gap (review finding, PR #443).
            c.v4_only_steered_at = None;
        }
        outcome
    }

    fn restore_steer(&mut self) -> Result<SteerOutcome, String> {
        // NO completeness gate, deliberately — the one divergence from
        // `steer`, and the whole reason this method exists. The gate
        // protects traffic from a VPP synced off an incomplete MIRROR;
        // the adoptee's FIB was never built from the mirror, and a
        // verdict condemning the mirror is precisely when traffic
        // belongs back on the intact adoptee rather than on the
        // fallback the verdict condemned (review finding: the gate
        // blocked the restoration exactly when its verdict caused the
        // revocation). Reachable only through Action::RestoreSteer,
        // which only (AdoptedResyncing, FallbackRevoked) emits.
        let mut c = self.core.borrow_mut();
        c.gate_v6_for_steer();
        let outcome = c.steering.steer();
        c.record_steering();
        // The whole target is what the NIC holds now: an inbound-first
        // steer's state has nothing left to describe.
        if matches!(
            outcome,
            Ok(SteerOutcome::Steered | SteerOutcome::NothingToSteer)
        ) {
            c.inbound = None;
        }
        // One of the places every steer passes through — the
        // operator's reconfigure and the driver's automatic retry
        // alike — so the staged scope lands whichever asked, and
        // never when the NIC refused.
        if outcome.is_ok() {
            c.commit_drift_scope();
        } else {
            c.note_partial_steer();
        }
        if matches!(outcome, Ok(SteerOutcome::Steered)) {
            c.note_v6_half();
        }
        outcome
    }

    fn steer(&mut self) -> Result<SteerOutcome, String> {
        let mut c = self.core.borrow_mut();
        // Every steer but the inbound-first one reconciles the whole
        // target: an inbound-first steer's narrowed target is widened
        // first, so whatever it adds is judged below as an addition.
        c.steering.set_inbound_only(false);
        // The completeness gate, HERE rather than at either caller.
        //
        // Two paths reach a steer: the operator's `reconfigure`, and the
        // supervisor's automatic re-steer once a replacement verifies.
        // The second is the one that would have been missed — the
        // fast-path's mirror rebuilds from bird after a daemon restart,
        // so a VPP that comes back up while the dump is still arriving
        // re-steers into a table missing most of its prefixes. Gating
        // the operator path alone would leave exactly that door open, so
        // the check sits at the single point both go through.
        //
        // Refusing is cheap and self-correcting: it becomes
        // `SteerFailed`, which leaves `steer_wanted` set, and the driver
        // re-attempts the steer once this verdict permits one — see
        // `Event::SteerUnblocked`. No rules are installed, so
        // `rules_remain` is unaffected.
        //
        // Not applied to an EMPTY target, and that exception is the
        // whole of the gate's own logic turned round: it exists to stop
        // traffic being diverted into a table that cannot forward it,
        // and a reconcile against a target with no port diverts
        // nothing — it only removes. Gating it refuses the one steer
        // whose entire job is to take traffic OFF VPP, and does so
        // precisely when the mirror is unhealthy, which is when the
        // operator is most likely to be rolling back. The exception
        // lives in `steer_verdict` so the retry's own gate cannot
        // forget it — and so does the seeded fresh door's
        // (`steer_refusal`), for the same reason.
        if let Some(verdict) = c.steer_refusal() {
            return Err(format!(
                "refusing to steer: {}. Traffic would be diverted into a table that \
                 cannot forward it, and a steered miss is dropped rather than falling \
                 back to the kernel path. The want is remembered and re-attempted on \
                 its own, at most every {}s, once the verdict permits — \
                 `packetframe reconfigure` asks immediately rather than waiting. \
                 `require-table-complete off` opts out where there is no bird to \
                 compare against",
                verdict.describe(),
                crate::driver::STEER_RETRY_EVERY.as_secs()
            ));
        }
        if c.seeded_fresh && !c.steer_verdict().is_none_or(|v| v.permits_steering()) {
            tracing::info!(
                door = "seeded",
                "steering over the route-ledger seed the fresh resync verified, while the \
                 completeness authority waits for its upstreams to finish loading"
            );
        }
        // The first-steer hold, same chokepoint: VPP has caught up with
        // the mirror the completeness gate just judged, and a verify has
        // looked at a fair sample of the table being steered. HERE rather
        // than beside the FIB gate in `apply_steering`, because three
        // paths make a first steer and only the lever goes through there
        // — the retry and a convergence's `VerifyPassed` re-steer of a
        // want come straight to this effect.
        //
        // Any steer that diverts MORE, not only the first: the accessor
        // asks `expands_diversion`, so a reconcile adding a canary port
        // to ports already steered is held as the first port was, while
        // one that diverts the same or less goes through whatever the
        // backlog — refusing it would leave the previous rules installed.
        // The refusal is before the NIC, so the ports already steered
        // keep exactly the rules they have.
        //
        // The hand-back path is serviced FIRST, because it sets the v6
        // gate, and the gate decides whether the target holds a v6
        // diversion at all: judged before it, a path turning ready inside
        // this call put a new v6 diversion in unjudged (review finding,
        // PR #333). Servicing it decides nothing about steering.
        //
        // A hold is NOT a failure. It is `SteerOutcome::Held`, which the
        // executor turns into `Event::SteerHeld`: the want is kept, the
        // state does not move — a port already steered keeps its rules
        // and its traffic on VPP — and the retry re-attempts once
        // `steer_permitted`, the same accessor, says the hold has cleared;
        // an outgrown verdict is refreshed by the verify re-run first.
        // The empty-target exception is inside the accessor.
        c.gate_v6_for_steer();
        if let Some(hold) = c.steer_hold() {
            let kept = if c.steering.installed().is_empty() {
                ""
            } else {
                " Nothing was changed: the rules already installed stay as they are, \
                 including any this change would remove — a change that only removes \
                 rules is never held, so apply a removal on its own if it cannot wait."
            };
            let then = if hold.clears_itself() {
                format!(
                    "The want is remembered and re-attempted on its own, at most every {}s, \
                     once nothing holds it — `packetframe status` says what it waits for, and \
                     `packetframe reconfigure` asks immediately",
                    crate::driver::STEER_RETRY_EVERY.as_secs()
                )
            } else {
                "Waiting does not clear this, so the remembered want will not steer by itself"
                    .to_string()
            };
            return Ok(SteerOutcome::Held(format!(
                "refusing to steer: {hold}. A steered packet whose prefix VPP does not \
                 hold yet, or holds through a FIB no verify has sampled, is dropped or \
                 follows a less specific route inside VPP rather than falling back to the \
                 kernel path.{kept} {then}"
            )));
        }
        // The link gate, same chokepoint, same shape, FRESH read. The
        // verify verdict deliberately routes dark members through
        // `VerifyIncomplete` (a restart cannot plug in a cable — shadow
        // repro 2026-08-13), which means nothing upstream of this point
        // has refused them; a steer is the moment traffic would start
        // dying on the dark port, so the check runs here, against what
        // the interfaces report NOW rather than what the last verify
        // recorded. Recovery is free: a refusal is `SteerFailed`, the
        // want stays set, and the retry that runs after the cable comes
        // back passes this gate. Same empty-target exception as the
        // completeness gate, for the same reason: a reconcile that only
        // removes rules diverts nothing.
        //
        // "Cannot read link state" refuses too. Steering is the one
        // operation where "probably fine" and "verified fine" differ by
        // a blackhole, and the transport being unable to answer an
        // interfaces dump is not a state to divert traffic into.
        if c.steer_diverts_traffic() {
            c.link_gate()?;
        }
        // The v6 gate was serviced above, before the hold judged the
        // target it shapes.
        let outcome = c.steering.steer();
        c.record_steering();
        // The whole target is what the NIC holds now, as in
        // `restore_steer`: the inbound-first state is over. Kept, the
        // steering row went on saying only the dst ports were steered
        // after the full verify's steer had added the rest.
        if matches!(
            outcome,
            Ok(SteerOutcome::Steered | SteerOutcome::NothingToSteer)
        ) {
            c.inbound = None;
        }
        // One of the places every steer passes through — the
        // operator's reconfigure and the driver's automatic retry
        // alike — so the staged scope lands whichever asked, and
        // never when the NIC refused.
        if outcome.is_ok() {
            c.commit_drift_scope();
        } else {
            c.note_partial_steer();
        }
        if matches!(outcome, Ok(SteerOutcome::Steered)) {
            c.note_v6_half();
        }
        outcome
    }

    fn steer_inbound(&mut self) -> Result<SteerOutcome, String> {
        let mut c = self.core.borrow_mut();
        let Some(dests) = c
            .inbound
            .as_ref()
            .filter(|i| i.steered.is_none())
            .map(|i| i.destinations.clone())
        else {
            return Ok(SteerOutcome::Held(
                "no inbound-first steer is armed for this load".to_string(),
            ));
        };
        // Re-judged here: the observation that injected the event is a
        // pass old, and this is the chokepoint.
        if let Some(hold) = c.inbound_hold() {
            return Ok(SteerOutcome::Held(format!(
                "refusing the inbound-first steer: {hold}"
            )));
        }
        let mut sampled = 0usize;
        let refusal = match c.engine.run_inbound_verify(&dests) {
            Err(e) => Some(format!(
                "the inbound-first subset verify could not ask VPP ({e})"
            )),
            Ok(v) if !v.mismatches.is_empty() => Some(format!(
                "the inbound-first subset verify found VPP disagreeing on {} of {} probe(s) \
                 ({} route(s) in the subset, plus one lookup per allowlisted prefix): {:?}",
                v.mismatches.len(),
                v.sampled + dests.len(),
                v.table,
                v.mismatches.first()
            )),
            // Up, linked and routed, and passing nothing: steering into
            // it is the blackhole the queue check exists for. The full
            // verify that follows fails restart-worthy on the same read.
            Ok(v) if !v.queue_faults.is_empty() => Some(format!(
                "ports that cannot pass traffic: {}",
                v.queue_faults
                    .iter()
                    .map(|f| f.to_string())
                    .collect::<Vec<_>>()
                    .join("; ")
            )),
            Ok(v) => {
                sampled = v.sampled;
                tracing::info!(
                    sampled = v.sampled,
                    subset = v.table,
                    destinations = dests.len(),
                    "inbound-first subset verify passed"
                );
                None
            }
        };
        let refusal = refusal.or_else(|| c.link_gate().err());
        let refusal = refusal.or_else(|| {
            (!c.steering.set_inbound_only(true)).then(|| {
                "this steering cannot install part of its target, so the inbound-first \
                 steer waits for the full one"
                    .to_string()
            })
        });
        let refusal = refusal.or_else(|| {
            c.steering.target_plan().is_empty().then(|| {
                c.steering.set_inbound_only(false);
                "no port has an inbound-first plan any more".to_string()
            })
        });
        if let Some(why) = refusal {
            c.steering.set_inbound_only(false);
            let changed = c.inbound.as_ref().and_then(|i| i.refused.as_deref()) != Some(&why);
            if changed {
                event_log::Event::info(crate::MODULE_NAME, event_kind::INBOUND_FIRST_HELD)
                    .field("reason", why.clone())
                    .emit();
            }
            if let Some(i) = c.inbound.as_mut() {
                i.refused = Some(why.clone());
            }
            return Ok(SteerOutcome::Held(why));
        }
        let outcome = c.steering.steer();
        c.record_steering();
        match &outcome {
            Ok(SteerOutcome::Steered) => {
                c.commit_drift_scope();
                let m = c.inbound_milestone();
                if let (Some(i), Some(m)) = (c.inbound.as_mut(), m) {
                    i.steered = Some(m);
                    i.refused = None;
                    i.waiting = None;
                    let load_ms = i.since_began(&m).as_millis() as u64;
                    event_log::Event::info(crate::MODULE_NAME, event_kind::INBOUND_FIRST_STEERED)
                        .field("ports", i.ports.join(","))
                        .field("load_ms", load_ms)
                        .field("routes", m.routes)
                        .field("inbound_routes", m.inbound_routes)
                        .field("sampled", sampled as u64)
                        .emit();
                }
            }
            Ok(_) => {}
            Err(_) => {
                c.note_partial_steer();
                // Nothing of it stayed in the NIC: the target goes back to
                // the whole plan. Rules a rollback could not delete keep
                // the narrowed target, which is what they were planned as.
                if c.steering.installed().is_empty() {
                    c.steering.set_inbound_only(false);
                }
            }
        }
        outcome
    }

    fn steering_in_place(&self) -> bool {
        !self.core.borrow().steering.installed().is_empty()
    }

    fn kill(&mut self) -> Disposition {
        let mut c = self.core.borrow_mut();
        let Some(p) = c.process.as_mut() else {
            // Nothing supervised: nothing holds the resources.
            return Disposition::SafeToRelease;
        };
        match terminate_or_leak(p, TERM_GRACE) {
            Disposition::SafeToRelease => {
                c.process_gone();
                Disposition::SafeToRelease
            }
            Disposition::MustLeak => {
                // The process survived SIGKILL — most likely parked in
                // an uninterruptible VFIO/DMA call. Keep the handle:
                // the pidfd is the only observer that will ever report
                // the late exit, and dropping it would leave the
                // supervisor's `undead` flag with no way to clear.
                // Identity stays recorded for the same reason.
                Disposition::MustLeak
            }
        }
    }

    fn attach_devices(&mut self) -> Result<(), StepError> {
        let mut c = self.core.borrow_mut();
        let mode = c.attach_mode;
        // The kernel PF's half of the attach, per port and as soon as
        // its VF has settled: the VF's port start (or, on an adopted
        // VPP, the re-assert of its state) disabled the AF's
        // channel-default MCAM entries for its LMAC, and only a PF-side
        // rx-mode event re-enables them — the VPP-side promisc vote
        // provably does not (w8, 2026-08-13; see [`RxModeKick`]). Kicked
        // only after the whole pass, each port stayed deaf to everything
        // but its own MAC while every later port attached, and on an
        // adopted VPP through the IPv6 hand-back setup too: a second or
        // more on a bridge member.
        //
        // Except while VPP is still opening devices: a fresh VPP sets up
        // every later port's buffer pools through the first port's kernel
        // PF, so those ports' kicks are held to the end of the pass and,
        // when the pass looked like a stalled mailbox, a little beyond
        // (`attach::MailboxReport`, `hold_pf_mailbox`).
        let core = &mut *c;
        let mut report = crate::attach::MailboxReport::default();
        let attached = core.engine.attach_devices_with(
            mode,
            &mut |port| kick_or_warn(&mut *core.rx_kick, port),
            &mut report,
        );
        if let Err(e) = attached {
            // The ports that did settle are owed their kick all the same:
            // the teardown and backoff that follow can take a while.
            hold_pf_mailbox(&report, std::time::Instant::now(), &mut *core.mailbox_sleep);
            for port in &report.held {
                kick_or_warn(&mut *core.rx_kick, port);
            }
            return Err(step_error(&mut c.engine, e));
        }
        // The attach built or adopted the hand-back path; an adopted one
        // that already holds every /128 is ready now, so the steering's
        // audit judges inherited v6 rules against a target that includes
        // them. No re-steer from here: nothing reconciles mid-attach.
        c.apply_v6_gate(false);
        let indices = c.engine.attached_indices();
        // Unlike spawn, do not tear anything down: the interfaces exist
        // and work. The cost of a lost record is one refused adoption
        // after a daemon restart (UnknownIndexOnAdopt → clean restart),
        // which is the designed safe fallback. Surfaced, not fatal — and
        // a success here CLEARS an earlier failure, since the save is
        // whole-record (see `note_persist`).
        let r = c.store.interfaces_attached(&indices);
        let _ = c.note_persist(r);
        c.publish_ports_snapshot();
        // And again for every member once the pass is done, after EVERY
        // device attach, adopted ones included: the backstop for anything
        // later in the pass that reached the AF, and the same path a
        // supervisor respawn takes to re-create the condition. After a
        // pass that opened devices this is also where the held kicks run.
        {
            let core = &mut *c;
            hold_pf_mailbox(&report, std::time::Instant::now(), &mut *core.mailbox_sleep);
        }
        for (port, _) in &indices {
            kick_or_warn(&mut *c.rx_kick, port);
        }
        Ok(())
    }

    fn start_resync(&mut self) -> Result<(), StepError> {
        let mut c = self.core.borrow_mut();
        // Any hold from an earlier attempt is that attempt's state.
        // The fresh arm below re-arms it when it applies.
        c.fresh_hold = None;
        c.seeded_fresh = false;
        // And its inbound-first steer: the fresh arm re-arms it. The
        // steering's target goes back to the whole plan, and the drain
        // back to key order.
        c.inbound = None;
        c.steering.set_inbound_only(false);
        c.engine.set_inbound_first(Vec::new());
        // And IPv4-first and the IPv6 table gate: an adopted VPP holds its
        // table, and the fresh arm below shuts the gate again.
        c.v4_first = false;
        c.v6_table = V6TableGate::Open;
        // As is a release's walk: it diffed against that attempt's ledger.
        c.release_walk = None;
        // The preserved ledger, if the attach wiring handed one over:
        // judged against VPP and seeded, or discarded, BEFORE anything
        // below reads VPP's FIB. It only ever describes the adopted
        // process — the wiring hands it over with the adoption, and the
        // process going away drops it (`process_gone`) — so a fresh VPP
        // never sees one.
        c.try_seed()?;
        // A seeded ledger IS VPP's FIB, as far as this convergence is
        // concerned until verify says otherwise: no dump is owed, so a
        // steered adoption owes no unsteer either. Only the diff waits —
        // behind the steered release when traffic is on VPP, behind the
        // ordinary diff gate when it is not. Checked before the steered
        // arm below, which would otherwise schedule exactly the dump the
        // seed replaces.
        if let Some(seeded) = c.seeded.as_ref().map(|s| s.routes) {
            let floor = (seeded / ADOPTED_SOURCE_FLOOR_DIVISOR).max(1);
            let seq = c.source.change_seq();
            let steered = !c.steering.installed().is_empty();
            // The seeded-mirror door exists only where an authority can
            // vouch for the seed, so only then is it worth naming.
            let sooner = match (c.completeness.is_some(), steered) {
                (false, _) => "",
                (true, false) => {
                    "; over a mirror the fast-path seeded from its route ledger it runs \
                     sooner, once the route source streams and the completeness authority \
                     attests the seed"
                }
                (true, true) => {
                    "; over a mirror the fast-path seeded from its route ledger it runs \
                     sooner, once the route source streams and the completeness authority \
                     attests the seed, if the diff disturbs no more of either family's table \
                     than one clean stop's two snapshots can differ by"
                }
            };
            tracing::info!(
                routes = seeded,
                floor,
                steered,
                "adopted resync deferred until the route source is loaded and quiet{sooner}; \
                 the preserved FIB keeps forwarding untouched meanwhile{}",
                if steered {
                    ", and steering stays up throughout"
                } else {
                    ""
                }
            );
            c.deferred_resync = Some(if steered {
                DeferredResync::AwaitingSeededDiff {
                    feed: FeedGate::new(floor, seq),
                    refused: None,
                }
            } else {
                DeferredResync::AwaitingDiff {
                    adopted: seeded,
                    gate: SourceGate::new(floor, seq),
                }
            });
            return Ok(());
        }
        // A steered start is necessarily a steered ADOPTION: rules
        // reach the NIC only after a verify, which no fresh spawn has
        // had, and inherited orphan rules are torn down before
        // `StartRequested` is ever injected. It is also the one case
        // where `adopt_vpp_fib` must NOT run yet: the dump parks every
        // VPP worker in barrier sync (see
        // `DeferredResync::AwaitingFallback`), and this VPP is the one
        // carrying the traffic. Defer everything — the dump included —
        // until the fallback tier can take over. The NIC ledger is the
        // discriminator, not the supervisor's belief, because rules in
        // the NIC are what puts packets on VPP.
        //
        // An inbound-first steer does not break the premise: it lands in
        // `Syncing` only after this function ran for the fresh load, and
        // nothing re-runs it on that process from there (a resumed attach
        // or resync start comes from an interruption of those steps, which
        // precede it; a seeded ledger's rejection never arms one).
        if !c.steering.installed().is_empty() {
            let capacity = c.engine.route_capacity();
            let floor = (capacity / FALLBACK_FLOOR_DIVISOR).max(1);
            let seq =
                c.source.change_seq() + c.feed_session.as_ref().map_or(0, |f| f.pulse_count());
            tracing::info!(
                floor,
                "adopted VPP is steered, so reading its FIB waits: the dump freezes \
                 every worker for seconds (ip_route_dump holds VPP's barrier). Once the \
                 route source is loaded and quiet the eBPF tier takes the traffic, the \
                 dump runs against an idle VPP, and steering returns after the verified \
                 resync"
            );
            event_log::Event::info(crate::MODULE_NAME, event_kind::ADOPTION_PATH)
                .field("path", "readback-deferred")
                .field("steered", true)
                .detail(
                    "adopted a steered VPP; its FIB is read once the route source is loaded \
                     and the eBPF tier has taken the traffic back",
                )
                .emit();
            c.deferred_resync = Some(DeferredResync::AwaitingFallback {
                feed: FeedGate::new(floor, seq),
                last_request: None,
                restoring: false,
                spoiled: 0,
                settled_have: None,
                seeded_door: false,
            });
            return Ok(());
        }
        // Unsteered: nothing is on VPP, so the dump's worker stall
        // costs no packets. Split borrow: the engine walks the source
        // while both live in the same core.
        let deferral = {
            let Core {
                engine,
                source,
                last_dump_took,
                ..
            } = &mut *c;
            // BEFORE the diff, because the diff is what consumes it: the
            // ledger's contents are where withdrawals come from, and on an
            // adoption it is empty while the surviving VPP's FIB is not.
            // A no-op unless the ledger is empty, so a fresh spawn pays one
            // round trip and adopts nothing.
            let started = std::time::Instant::now();
            let adopted = engine.adopt_vpp_fib().map_err(|e| step_error(engine, e))?;
            if adopted > 0 {
                let took = started.elapsed();
                *last_dump_took = Some(last_dump_took.map_or(took, |t| t.max(took)));
            }
            if adopted > 0 {
                tracing::info!(
                    routes = adopted,
                    "adopted VPP's existing FIB; the resync diff can now withdraw what the \
                     route source no longer advertises"
                );
                adoption_path("readback", adopted);
            } else {
                adoption_path("fresh", 0);
            }
            // The diff is only meaningful against a source that has
            // finished loading, and a daemon restart is exactly when it
            // has not: the feed reconnects at startup and takes tens of
            // seconds to reload. Diffing an adopted ledger against that
            // window queues ~everything as a withdrawal (drill (d),
            // 2026-08-07). EVERY adoption of a POPULATED FIB defers,
            // even one whose source already looks complete — a count
            // cannot say "complete", only the floor-plus-quiescence gate
            // in `drain_batch` can, and an above-floor count at this
            // instant is exactly what a half-finished reload looks like
            // (2026-08-08).
            //
            // `adopted == 0` — a fresh spawn, or a survivor with an
            // empty FIB — starts immediately instead: there is no
            // withdrawal universe to protect, the resync is pure
            // installs that safely trickle in as the feed loads, and a
            // floor of zero would otherwise turn the gate into a bare
            // quiescence wait — deferring an EMPTY dataplane behind a
            // loading feed, the one situation where converging as fast
            // as routes arrive is strictly better (review finding on
            // this PR).
            if adopted == 0 {
                let _plan = engine.begin_resync(source.as_ref());
                // Neighbours between attach and the first drain, and
                // fatal on refusal: a route through an unprogrammed
                // adjacency installs cleanly, verifies cleanly, and
                // drops every packet.
                engine
                    .program_neighbours(source.as_ref())
                    .map(|_| ())
                    .map_err(|e| step_error(engine, e))?;
                None
            } else {
                let have = source.route_count();
                let seq = source.change_seq();
                tracing::info!(
                    have,
                    adopted,
                    "adopted resync deferred until the route source is loaded and quiet; \
                     the adopted FIB keeps forwarding untouched meanwhile"
                );
                Some(DeferredResync::AwaitingDiff {
                    adopted,
                    // Clamped to 1: integer division floors adopted=1
                    // to zero, and a floor of zero lets a DEAD source
                    // (have=0) pass the gate, go quiet, and withdraw
                    // the sole live route — the exact case the floor
                    // exists for (review finding). A populated
                    // adoption's floor is never satisfied by nothing.
                    gate: SourceGate::new((adopted / ADOPTED_SOURCE_FLOOR_DIVISOR).max(1), seq),
                })
            }
        };
        // The fresh arm (deferral: none) trickle-converges by design,
        // but its VERIFY must wait for the loaded table where anyone
        // can attest one. See [`FreshHold`] for the incident this
        // encodes.
        let fresh = deferral.is_none();
        c.deferred_resync = deferral;
        if fresh && c.inbound_first {
            c.arm_inbound_first();
        }
        // A fresh VPP's IPv6 table starts empty: the v6 half of steering
        // waits for it, and the convergence finishes with IPv4. An adopted
        // one already holds its table.
        let carries_v6 = c.engine.counts().v6.is_some();
        c.v4_first = fresh && carries_v6;
        c.v6_checked_at = None;
        c.v6_table = if fresh && carries_v6 {
            V6TableGate::Held {
                since: std::time::Instant::now(),
                why: V6Held::Loading,
            }
        } else {
            V6TableGate::Open
        };
        if fresh && c.completeness.is_some() {
            tracing::info!(
                "fresh resync under a completeness authority: routes install as the \
                 source loads, and verify waits until the authority confirms the \
                 table is complete (require-table-complete)"
            );
            let vpp_pid = c.process.as_ref().map(|p| p.pid());
            c.fresh_hold = Some(FreshHold {
                announced: false,
                began: std::time::Instant::now(),
                clock: crate::load_clock::LoadClock::start(vpp_pid),
                source_wait: std::time::Duration::ZERO,
                idle_since: None,
                api_wait_at: c.engine.api_wait(),
                drained: std::time::Duration::ZERO,
                sender_moved: None,
                asked_at_seq: None,
                asks: 0,
            });
        }
        Ok(())
    }

    fn start_verify(&mut self) -> Result<(), StepError> {
        let mut c = self.core.borrow_mut();
        // The load is done. An inbound-first steer that landed keeps its
        // rules, its narrowed target and its state until a full steer
        // succeeds (`Effects::steer`): the one this verify's `VerifyPassed`
        // asks for, or the retry after a `VerifyIncomplete`. Until then the
        // NIC audit judges the rules against the plan they were installed
        // under, and the status re-reads their subset (a hole there is
        // steered-but-broken whatever this verdict says). One that never
        // landed is over. Marked verified so a verify resumed after an
        // interruption does not report it twice.
        let inbound = c.inbound.as_ref().filter(|i| !i.verified).cloned();
        let landed = !c.steering.installed().is_empty()
            && c.inbound.as_ref().is_some_and(|i| i.steered.is_some());
        if landed {
            if let Some(i) = c.inbound.as_mut() {
                i.verified = true;
            }
        } else {
            c.inbound = None;
        }
        if c.steering.installed().is_empty() {
            c.steering.set_inbound_only(false);
        }
        c.engine.set_inbound_first(Vec::new());
        // The convergence reached its verify: from here a drain with IPv6
        // still owed is `More`, as in any converged state.
        c.v4_first = false;
        // A seeded ledger is verified with its PATHS compared too: the
        // preserved record's claim is "VPP holds these routes through
        // these paths", and this process never saw VPP acknowledge any
        // of them.
        let seeded = c.seeded.is_some();
        match c.engine.run_verify_paths(seeded) {
            Ok(mut verdict) => {
                // Every convergence's verify judges the IPv6 table too, an
                // adopted VPP's included: mismatches there shut the v6 half's
                // gate, which a preserved VPP's earlier failed check would
                // otherwise not survive into (review finding, PR #443).
                if let V6Check::Mismatched(probes) = V6Check::of(verdict.outcome.v6.as_ref()) {
                    c.fail_v6_table(probes);
                }
                // A failed delivery attempt narrows the verdict, because
                // the ledger's counts cannot describe one. `apply_changes`
                // hands an unapplied delta batch back to the source, so
                // its routes are neither installed nor installing nor
                // withheld nor unresolvable — they are simply not here,
                // and `blocks_first_steer` reads a table with a hole in it
                // as complete. Steering into that diverts traffic into a
                // FIB that is behind bird by however much the failed batch
                // held.
                //
                // Wider than strictly needed — a transport failure mid-
                // drain also sets this, and that batch is safe in the
                // pending map — and deliberately so: every cause is "the
                // last attempt to push route intent into VPP did not
                // land", and the conservative direction for a FIRST steer
                // is to wait one tick for the retry. It clears on the
                // next clean drain.
                if let Some(why) = &c.last_drain_error {
                    if verdict.may_steer {
                        tracing::warn!(
                            error = %why,
                            "verify passed but the last route-update attempt did not; \
                             withholding the first steer until one lands"
                        );
                    }
                    verdict.may_steer = false;
                }
                // The seed is judged by this verdict, whichever way it
                // goes. A disagreement disproves the RECORD rather than
                // VPP, so it is not the restart-worthy `VerifyFailed`:
                // the seeded ledger is discarded here — the dump that
                // follows needs an empty ledger to read into — and the
                // supervisor unsteers and restarts the resync on the
                // dump path (`Event::PreservedLedgerRejected`).
                if seeded {
                    c.seeded = None;
                    // Any family: a v6 disagreement cannot fail the pass,
                    // but it disproves the record all the same
                    // (`VerifyOutcome::any_mismatch`).
                    if verdict.outcome.any_mismatch() {
                        let summary = verdict.outcome.summary_with(c.engine.v6_ledger().as_ref());
                        ledger_rejected("verify", &summary);
                        tracing::warn!(
                            outcome = %summary,
                            first = ?verdict.outcome.mismatches.first().or_else(|| {
                                verdict.outcome.v6.as_ref().and_then(|v| v.mismatches.first())
                            }),
                            "VPP disagrees with the preserved route ledger; discarding it — \
                             steering comes off, and the resync starts over from a read of \
                             VPP's FIB (the dump path). No teardown: it is the record that is \
                             wrong, not necessarily VPP"
                        );
                        c.engine.discard_ledger();
                        c.deferred_resync = None;
                        c.pending.push(Event::PreservedLedgerRejected);
                        return Ok(());
                    }
                }
                // The verdict is an observation of what VPP answered.
                // It reaches the supervisor through the loop's inject,
                // not from inside this Effects call — the same seam
                // every driver test drives.
                let event = verdict.event();
                // Logged HERE, with the outcome's own words: the w7
                // window (2026-08-13) produced seven teardowns whose
                // only trace was the supervisor WARN naming the event
                // — sampled/mismatches/unresolvable were invisible
                // even with the unit log captured, and the loop was
                // misread for a hardware fault because of it.
                let summary = verdict.outcome.summary_with(c.engine.v6_ledger().as_ref());
                let recorded = match event {
                    Event::VerifyFailed => {
                        tracing::warn!(
                            outcome = %summary,
                            "verify found FIB mismatches; teardown and a fresh resync follow"
                        );
                        event_log::Event::warn(crate::MODULE_NAME, event_kind::VERIFY_FAILED)
                            .detail("FIB mismatches; teardown and a fresh resync follow")
                    }
                    Event::VerifyIncomplete => {
                        tracing::info!(
                            outcome = %summary,
                            "verify incomplete; steering stays refused and VPP stays up"
                        );
                        event_log::Event::info(crate::MODULE_NAME, event_kind::VERIFY_INCOMPLETE)
                            .detail("steering stays refused and VPP stays up")
                    }
                    _ => {
                        tracing::info!(outcome = %summary, "verify passed");
                        event_log::Event::info(crate::MODULE_NAME, event_kind::VERIFY_PASSED)
                    }
                };
                recorded
                    .field("outcome", summary.to_string())
                    .field("seeded", seeded)
                    .field("may_steer", verdict.may_steer)
                    .emit();
                if let Some(i) = &inbound {
                    let load_ms = i.began.elapsed().as_millis() as u64;
                    let verdict_name = match event {
                        Event::VerifyFailed => "failed",
                        Event::VerifyIncomplete => "incomplete",
                        _ => "passed",
                    };
                    tracing::info!(
                        verdict = verdict_name,
                        load_ms,
                        ready_ms = ?i.ready.as_ref().map(|m| i.since_began(m).as_millis()),
                        steered_ms = ?i.steered.as_ref().map(|m| i.since_began(m).as_millis()),
                        "inbound-first: the full verify followed"
                    );
                    let mut ev = event_log::Event::info(
                        crate::MODULE_NAME,
                        event_kind::INBOUND_FIRST_VERIFIED,
                    )
                    .field("verdict", verdict_name)
                    .field("load_ms", load_ms)
                    .field("routes", c.engine.counts().installed)
                    .field("steered", i.steered.is_some());
                    if let Some(m) = &i.ready {
                        ev = ev.field("ready_ms", i.since_began(m).as_millis() as u64);
                    }
                    if let Some(m) = &i.steered {
                        ev = ev.field("steered_ms", i.since_began(m).as_millis() as u64);
                    }
                    ev.emit();
                }
                c.pending.push(event);
                Ok(())
            }
            Err(e) => Err(step_error(&mut c.engine, e)),
        }
    }

    fn abort_convergence(&mut self) {
        let mut c = self.core.borrow_mut();
        c.engine.abort_convergence();
        // The abort is complete as soon as the engine forgets its
        // phase — nothing here runs on another thread — so the
        // supervisor's `converging` flag can be cleared immediately.
        // Without this the flag never clears (nothing else emits the
        // event) and `may_restart` stays false forever.
        c.pending.push(Event::ConvergenceStopped);
    }

    fn arm_backoff(&mut self, _delay: Duration) {
        // The Driver arms its own Schedule from the same action (see
        // Driver::apply); this hook exists for callers without one.
        // Doing it twice would be two clocks for one deadline.
    }

    fn release_resources(&mut self) -> Result<(), String> {
        // The state file and the sysfs paths belong to the attach
        // wiring, so this delegates rather than reaching for them; see
        // [`ResourceRelease`]. The executor only ever calls this after
        // teardown reported clean, so a live VPP cannot be DMAing into
        // what it releases.
        let mut c = self.core.borrow_mut();
        // The IPv6 hand-back path's kernel half first — its VPP half died
        // with the process — while the state file still exists, so a
        // leftover is never the only trace of this module. Reported, never
        // fatal: the VFs are the resources whose release must not be
        // blocked, and `packetframe detach --all` removes the veth and the
        // guard by name, with or without a state file.
        if let Err(e) = c.engine.teardown_handback() {
            tracing::warn!(
                error = %e,
                "could not remove the IPv6 hand-back path; `packetframe detach --all` \
                 removes it"
            );
        }
        c.resources.release()
    }
}

/// Release `f` and report it ([`crate::fence::report`]).
fn release_fence(f: &mut crate::fence::CoreFence, reason: &str, held: std::time::Duration) {
    if let Some(r) = f.release() {
        crate::fence::report(reason, held, &r);
    }
}

#[cfg(test)]
mod negative_count_tests {
    use super::report_negative_counts;
    use crate::queue_health::NegativeCount;
    use std::collections::HashSet;

    fn drifted() -> Vec<NegativeCount> {
        vec![NegativeCount {
            interface: "octeon1/0".into(),
            device: "pci/0002:03:00.1".into(),
            queue: 0,
            count: -19_997_036,
            size: 1024,
        }]
    }

    #[test]
    fn a_negative_count_is_reported_once_per_queue_per_vpp() {
        let mut seen = HashSet::new();
        report_negative_counts(&mut seen, 100, &drifted());
        report_negative_counts(&mut seen, 100, &drifted());
        assert_eq!(seen.len(), 1);
        // A fresh VPP (another pid) reports again, and the old one's
        // entries go.
        report_negative_counts(&mut seen, 200, &drifted());
        assert_eq!(
            seen,
            HashSet::from([(200, "pci/0002:03:00.1".to_string(), 0)])
        );
        report_negative_counts(&mut seen, 200, &[]);
        assert_eq!(
            seen.len(),
            1,
            "a recovered count is not forgotten within one VPP"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fib_sync::FamilyPolicy;
    use packetframe_common::fib::IpPrefix;
    use std::net::IpAddr;
    // Only the Linux-gated process tests need these.
    #[cfg(target_os = "linux")]
    use std::sync::{Arc, Mutex};

    /// A pass that opened nothing (an adopted VPP's) holds nothing and
    /// waits for nothing: its kicks already ran port by port.
    #[test]
    fn an_adopted_pass_neither_holds_nor_waits() {
        let mut slept = Vec::new();
        let mut r = crate::attach::MailboxReport::default();
        r.observe(
            "eth4",
            "sw_interface_set_flags",
            Duration::from_secs(5),
            std::time::Instant::now(),
        );
        let waited = hold_pf_mailbox(&r, std::time::Instant::now(), &mut |d| slept.push(d));
        assert_eq!(waited, Duration::ZERO);
        assert!(slept.is_empty(), "{slept:?}");
    }

    /// A fresh pass whose steps were all quick kicks at once: the hold
    /// was the pass itself.
    #[test]
    fn a_quick_fresh_pass_kicks_without_waiting() {
        let mut slept = Vec::new();
        let now = std::time::Instant::now();
        let mut r = crate::attach::MailboxReport {
            opened: vec!["eth4".into(), "eth5".into()],
            held: vec!["eth4".into(), "eth5".into()],
            held_since: Some(now),
            ..Default::default()
        };
        r.observe("eth5", "dev_create_port_if", Duration::from_millis(80), now);
        let waited = hold_pf_mailbox(&r, now, &mut |d| slept.push(d));
        assert_eq!(waited, Duration::ZERO);
        assert!(slept.is_empty(), "{slept:?}");
    }

    /// After a step slow enough to be a VF message VPP gave up on, the
    /// kicks wait until [`RELAY_SETTLE`] after it, so the kernel PF's
    /// relay of that message has timed out before the PF sends its own.
    /// The 2026-12-12 start on the reference deployment: the second
    /// port's open took the kernel's whole 6 s relay timeout, twice.
    #[test]
    fn a_slow_fresh_pass_waits_out_the_kernel_relay() {
        let mut slept = Vec::new();
        let now = std::time::Instant::now();
        let mut r = crate::attach::MailboxReport {
            opened: vec!["eth4".into(), "eth5".into()],
            held: vec!["eth4".into(), "eth5".into()],
            held_since: Some(now),
            ..Default::default()
        };
        r.observe("eth5", "dev_create_port_if", Duration::from_secs(6), now);
        let waited = hold_pf_mailbox(&r, now + Duration::from_secs(2), &mut |d| slept.push(d));
        assert_eq!(waited, RELAY_SETTLE - Duration::from_secs(2));
        assert_eq!(slept, [waited], "one bounded wait");
        assert!(waited <= RELAY_SETTLE);
    }

    /// The seeded-mirror door needs every leg, and each one alone is
    /// refused: a seed with no stream, a stream with no seed, a seed the
    /// authority does not vouch for (or no authority at all), a seed
    /// below the floor.
    #[test]
    fn the_seeded_mirror_door_needs_seed_stream_and_authority() {
        use packetframe_common::fib::FeedLiveness;
        let live = |up, mirror_seeded| {
            Some(FeedLiveness {
                up,
                epoch: 1,
                reconciled: false,
                mirror_seeded,
                seed_whole: false,
                seed_expires_at_unix: 0,
            })
        };
        assert!(seeded_mirror_releases_diff(
            live(true, true),
            Some(true),
            100,
            50
        ));
        let reconnected = Some(FeedLiveness {
            up: true,
            epoch: 2,
            reconciled: false,
            mirror_seeded: true,
            seed_whole: false,
            seed_expires_at_unix: 0,
        });
        for (liveness, authority, have, why) in [
            (
                reconnected,
                Some(true),
                100,
                "a reconnect: the yes may predate this stream",
            ),
            (
                live(true, false),
                Some(true),
                100,
                "no seed: the quiet gate decides",
            ),
            (
                live(false, true),
                Some(true),
                100,
                "the route source is not streaming",
            ),
            (
                live(true, true),
                Some(false),
                100,
                "the authority does not agree",
            ),
            (
                live(true, true),
                None,
                100,
                "no authority to vouch for the seed",
            ),
            (live(true, true), Some(true), 49, "below the floor"),
            (None, Some(true), 100, "no feed session handle at all"),
        ] {
            assert!(
                !seeded_mirror_releases_diff(liveness, authority, have, 50),
                "{why}"
            );
        }
    }

    /// The seeded fresh door needs every leg, and each one alone is
    /// refused: a seed that is not whole (unattested, or applied short), no
    /// seed, a seed past its max-age, a reconnect, no stream, and an
    /// authority whose latest reading is not "upstreams loading, nothing
    /// else" — or is too old to act on.
    /// Every transition of the IPv6 table gate: loading holds until the
    /// table is in and a check decides; a match with nothing unresolvable
    /// opens it; unresolvable routes hold it until they resolve or the
    /// grace runs out; a mismatch holds it for good; an inconclusive check
    /// stays loading for a retry.
    #[test]
    fn the_v6_table_gate_moves_only_on_a_decided_check_and_its_grace() {
        let now = std::time::Instant::now();
        let later = |d: std::time::Duration| now + d;
        // Loading.
        assert_eq!(
            v6_gate_next(V6Held::Loading, false, None, 0, now),
            Ok(V6Held::Loading),
            "still owed: no check, no move"
        );
        assert_eq!(
            v6_gate_next(V6Held::Loading, true, None, 0, now),
            Ok(V6Held::Loading),
            "loaded, but no check ran this tick"
        );
        assert_eq!(
            v6_gate_next(V6Held::Loading, true, Some(V6Check::Inconclusive), 0, now),
            Ok(V6Held::Loading),
            "a check that decided nothing is retried"
        );
        assert_eq!(
            v6_gate_next(V6Held::Loading, true, Some(V6Check::Matched), 0, now),
            Err(V6Admitted::Checked)
        );
        assert_eq!(
            v6_gate_next(V6Held::Loading, true, Some(V6Check::Mismatched(3)), 0, now),
            Ok(V6Held::Mismatch { probes: 3 })
        );
        assert_eq!(
            v6_gate_next(V6Held::Loading, true, Some(V6Check::Matched), 2, now),
            Ok(V6Held::Incomplete { since: now })
        );
        // Unresolvable: resolves, waits, or times out.
        let held = V6Held::Incomplete { since: now };
        assert_eq!(
            v6_gate_next(
                held,
                true,
                None,
                0,
                later(std::time::Duration::from_secs(5))
            ),
            Err(V6Admitted::Resolved)
        );
        assert_eq!(
            v6_gate_next(held, true, None, 2, later(V6_UNRESOLVABLE_GRACE / 2)),
            Ok(held)
        );
        assert_eq!(
            v6_gate_next(held, true, None, 2, later(V6_UNRESOLVABLE_GRACE)),
            Err(V6Admitted::Grace)
        );
        assert_eq!(
            v6_gate_next(held, false, None, 0, later(V6_UNRESOLVABLE_GRACE)),
            Ok(V6Held::Loading),
            "busy again: neither resolution nor the grace opens it onto a partial table"
        );
        // Mismatch: nothing samples its way out.
        let failed = V6Held::Mismatch { probes: 1 };
        assert_eq!(
            v6_gate_next(
                failed,
                true,
                Some(V6Check::Matched),
                0,
                later(V6_UNRESOLVABLE_GRACE)
            ),
            Ok(failed)
        );
    }

    /// The reasons the gate gives, as the steering row prints them.
    #[test]
    fn the_v6_table_gate_describes_why_it_holds() {
        let now = std::time::Instant::now();
        let held = |why| V6TableGate::Held { since: now, why };
        assert_eq!(V6TableGate::Open.describe(0, now), None);
        assert_eq!(
            held(V6Held::Loading).describe(0, now).as_deref(),
            Some("loading")
        );
        assert_eq!(
            held(V6Held::Incomplete { since: now })
                .describe(3, now)
                .as_deref(),
            Some("3 route(s) missing (see fib-v6); let in anyway in 600s")
        );
        assert_eq!(
            held(V6Held::Incomplete { since: now }).reason(),
            Some("incomplete")
        );
        assert_eq!(
            held(V6Held::Mismatch { probes: 2 })
                .describe(0, now)
                .as_deref(),
            Some("verify found 2 mismatched probe(s); a VPP restart rebuilds the table")
        );
    }

    /// What a verify's IPv6 half says about the table: mismatches decide,
    /// an empty sample over a table decides nothing, and no table (or no
    /// family) leaves nothing to hold back.
    #[test]
    fn a_v6_check_reads_the_verify_s_ipv6_half() {
        use crate::verify::FamilyVerify;
        assert_eq!(V6Check::of(None), V6Check::Matched);
        let ok = FamilyVerify {
            sampled: 64,
            table: 1_000,
            ..Default::default()
        };
        assert_eq!(V6Check::of(Some(&ok)), V6Check::Matched);
        let empty = FamilyVerify::default();
        assert_eq!(V6Check::of(Some(&empty)), V6Check::Matched, "no IPv6 table");
        let unsampled = FamilyVerify {
            table: 1_000,
            ..Default::default()
        };
        assert_eq!(V6Check::of(Some(&unsampled)), V6Check::Inconclusive);
        let bad = FamilyVerify {
            sampled: 64,
            table: 1_000,
            mismatches: vec![crate::verify::Mismatch::NoPaths {
                prefix: IpPrefix::V6 {
                    addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    prefix_len: 32,
                },
            }],
            ..Default::default()
        };
        assert_eq!(V6Check::of(Some(&bad)), V6Check::Mismatched(1));
    }

    /// The fresh hold asks the authority once per state of the mirror,
    /// only while VPP holds it and the hold is not released, and never
    /// within the floor of the last ask.
    #[test]
    fn a_fresh_hold_asks_once_a_mirror_state_and_never_within_the_floor() {
        let now = std::time::Instant::now();
        assert!(
            fresh_hold_asks(true, false, true, None, now),
            "first idle pass"
        );
        assert!(
            !fresh_hold_asks(false, false, true, None, now),
            "VPP is still behind the mirror: nothing new to ask about"
        );
        assert!(
            !fresh_hold_asks(true, true, true, None, now),
            "released: nothing to wait for"
        );
        assert!(
            !fresh_hold_asks(true, false, false, None, now),
            "the mirror has not changed since the last ask"
        );
        let recent = now - (FRESH_ASK_FLOOR - std::time::Duration::from_secs(1));
        assert!(
            !fresh_hold_asks(true, false, true, Some(recent), now),
            "a changed mirror within the floor waits"
        );
        let old = now - FRESH_ASK_FLOOR;
        assert!(fresh_hold_asks(true, false, true, Some(old), now));
    }

    #[test]
    fn the_seeded_fresh_door_needs_a_whole_seed_a_first_stream_and_loading_only() {
        use packetframe_common::fib::{FeedLiveness, STEER_MAX_REPORT_AGE};
        const NOW_UNIX: u64 = 1_790_000_000;
        let now = std::time::Instant::now();
        let fresh = Some(now - std::time::Duration::from_secs(20));
        let expiring = |up, epoch, mirror_seeded, seed_whole, seed_expires_at_unix| {
            Some(FeedLiveness {
                up,
                epoch,
                reconciled: false,
                mirror_seeded,
                seed_whole,
                seed_expires_at_unix,
            })
        };
        let l = |up, epoch, mirror_seeded, seed_whole| {
            expiring(up, epoch, mirror_seeded, seed_whole, NOW_UNIX + 600)
        };
        assert!(seeded_fresh_door(
            l(true, 1, true, true),
            fresh,
            now,
            NOW_UNIX
        ));
        let stale = Some(now - STEER_MAX_REPORT_AGE - std::time::Duration::from_secs(1));
        for (liveness, loading, why) in [
            (
                l(true, 1, true, false),
                fresh,
                "a seed nobody attested whole",
            ),
            (
                l(true, 1, false, false),
                fresh,
                "no seed, or its GC has run",
            ),
            (l(true, 2, true, true), fresh, "a reconnect"),
            (
                l(false, 1, true, true),
                fresh,
                "the route source is not streaming",
            ),
            (
                l(true, 1, true, true),
                None,
                "the authority's latest reading is not loading-only",
            ),
            (
                l(true, 1, true, true),
                stale,
                "a loading reading too old to act on",
            ),
            (None, fresh, "no feed session handle at all"),
            (
                expiring(true, 1, true, true, NOW_UNIX),
                fresh,
                "the seed reached its max-age, with or without a GC to end it",
            ),
        ] {
            assert!(
                !seeded_fresh_door(liveness, loading, now, NOW_UNIX),
                "{why}"
            );
        }
    }

    /// The steered seeded diff's guard counts what lands on traffic VPP is
    /// carrying — withdrawals, replaces and additions, all of them —
    /// against 1% of each family's own adopted table, and refuses past it,
    /// not at it.
    #[test]
    fn the_seeded_diff_guard_counts_what_lands_on_traffic() {
        use crate::engine::{Disturbance, ResyncPlan};
        let d = |withdrawals, replaces, additions| Disturbance {
            withdrawals,
            replaces,
            additions,
        };
        let v4_only = |v4: Disturbance| ResyncPlan {
            withdrawals: v4.withdrawals,
            upserts: v4.replaces + v4.additions,
            v4,
            ..Default::default()
        };
        let none = 0;
        // At the allowance: two of two hundred.
        assert_eq!(seeded_diff_allowance(200), 2);
        for at in [d(1, 1, 0), d(2, 0, 0), d(0, 0, 2), d(0, 1, 1)] {
            assert_eq!(seeded_diff_refusal(&v4_only(at), 200, none), None, "{at:?}");
        }
        // Past it, withdrawals, replaces and additions together — an
        // addition is a route VPP did not forward on before, and an early
        // one stays for the whole replay.
        assert_eq!(
            seeded_diff_refusal(&v4_only(d(1, 1, 1)), 200, none),
            Some(SeededDiffRefusal {
                family: IpFamily::V4,
                adopted: 200,
                withdrawals: 1,
                replaces: 1,
                additions: 1,
                allowance: 2,
            })
        );
        for past in [d(3, 0, 0), d(0, 3, 0), d(0, 0, 3)] {
            assert!(
                seeded_diff_refusal(&v4_only(past), 200, none).is_some(),
                "{past:?}"
            );
        }
        // Additions count whole, whatever room the family has left: the
        // guard does not model the drain's capacity, which frees a slot
        // for every replace whose next hops resolve to nothing (review
        // finding, PR #356).
        assert_eq!(
            seeded_diff_refusal(&v4_only(d(0, 1, 50)), 200, none).map(|r| r.additions),
            Some(50)
        );
        // Each family against its own table. Three IPv4 withdrawals hidden
        // in a large IPv6 table: within 1% of both families together, far
        // past it for IPv4's own hundred.
        let mixed = ResyncPlan {
            withdrawals: 3,
            v4: d(3, 0, 0),
            ..Default::default()
        };
        assert!(3 <= seeded_diff_allowance(100 + 400_000));
        let r = seeded_diff_refusal(&mixed, 100, 400_000).expect("IPv4 is past its own bound");
        assert_eq!((r.family, r.adopted, r.allowance), (IpFamily::V4, 100, 1));
        // And the reverse.
        let mixed = ResyncPlan {
            withdrawals: 3,
            v6: d(3, 0, 0),
            ..Default::default()
        };
        let r = seeded_diff_refusal(&mixed, 400_000, 100).expect("IPv6 is past its own bound");
        assert_eq!((r.family, r.adopted, r.allowance), (IpFamily::V6, 100, 1));
        assert!(
            r.to_string().contains("its IPv6 diff would withdraw 3"),
            "{r}"
        );
        // A family VPP does not carry adopts nothing and is disturbed by
        // nothing.
        assert_eq!(seeded_diff_refusal(&ResyncPlan::default(), 6, none), None);
        // A table whose 1% rounds to nothing takes the early door only
        // with an undisturbed diff: its replay is a burst anyway.
        assert_eq!(seeded_diff_allowance(99), 0);
        assert!(seeded_diff_refusal(&v4_only(d(0, 0, 0)), 6, none).is_none());
        assert!(seeded_diff_refusal(&v4_only(d(0, 0, 1)), 6, none).is_some());
        // The reference table, and the invariant at every size: the
        // authority's own drift bound of it, never rounded up.
        assert_eq!(seeded_diff_allowance(1_350_000), 13_500);
        let bound = packetframe_common::fib::STEER_MAX_DRIFT;
        for adopted in (0..=50_000u64).chain([1_350_001, 2_000_000, u32::MAX as u64]) {
            let a = seeded_diff_allowance(adopted);
            let exact = adopted as f64 * bound;
            assert!(
                a as f64 <= exact && exact < (a + 1) as f64,
                "{adopted} → {a}"
            );
        }
    }

    /// The named unresolvable routes reach the event log once per change,
    /// never per tick, and no more than once a minute; a change inside the
    /// window is written when it has passed, and the set emptying is
    /// written too.
    #[test]
    fn the_named_unresolvable_routes_are_logged_once_per_change_and_paced() {
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let a = vec!["198.51.100.0/24 via 192.0.2.9 (no neighbour)".to_string()];
        let b = vec!["203.0.113.0/24 via 192.0.2.9 (no neighbour)".to_string()];
        let mut log = UnresolvableLog::default();
        assert!(
            !log.due(at(0), &[], &[], &[]),
            "nothing, and nothing written yet"
        );
        assert!(log.due(at(1), &a, &[], &[]), "a new set");
        assert!(!log.due(at(2), &a, &[], &[]), "unchanged: not per tick");
        assert!(!log.due(at(30), &b, &[], &[]), "changed, inside the window");
        assert!(
            log.due(at(61), &b, &[], &[]),
            "written once the window passed"
        );
        assert!(!log.due(at(200), &b, &[], &[]));
        assert!(log.due(at(300), &[], &[], &[]), "emptying is a change");
        assert!(!log.due(at(400), &[], &[], &[]));
        assert!(log.due(at(500), &[], &a, &[]), "v6 counts as the set too");
        // An accept moving a route out of `v6` is a change, and so is the
        // accept going away again.
        assert!(log.due(at(600), &[], &[], &a), "accepted");
        assert!(!log.due(at(700), &[], &[], &a));
        // So is the accepted route alone resolving, with nothing else
        // moving: `detail: none` must follow it.
        assert!(
            log.due(at(800), &[], &[], &[]),
            "the accepted route resolved"
        );
        assert!(
            log.due(at(900), &[], &[], &a),
            "and is back, still accepted"
        );
        assert!(log.due(at(1000), &[], &a, &[]), "unaccepted again");
    }

    /// A veto is only a veto where the gate actually asks.
    ///
    /// `AwaitingFallback` consults `authority_current` and a `false`
    /// there blocks release outright. `AwaitingDiff` releases on
    /// floor-and-quiet and never asks — so a disagreeing authority
    /// during the diff stage blocks nothing, and reporting `Vetoing`
    /// there tells an operator that waiting cannot clear a deferral
    /// that waiting clears perfectly well (review finding). The first
    /// version of this posture keyed on the authority alone and did
    /// exactly that, which is the same defect class it was written to
    /// fix, one stage over.
    #[test]
    fn a_veto_is_scoped_to_the_gate_that_consults_the_authority() {
        use packetframe_common::fib::Completeness;
        let mismatch = Some(Completeness::AuthorityMismatch {
            authority: 13,
            mirror: 1_303_920,
        });
        // Every call here passes a CONFIRMED fault (the trailing
        // `true`), so what is under test is the scoping rule alone —
        // `one_mismatching_sample_is_not_yet_a_veto` covers the other
        // axis.
        // Absent beats everything: no handle, nothing to say.
        for consults in [true, false] {
            assert_eq!(
                authority_posture(false, false, consults, None, None, true),
                AuthorityPosture::Absent
            );
        }
        // A flap demotes — but NOT over a persistent mismatch. The veto
        // survives the demotion clearing (`drain_batch` applies it
        // regardless of epoch), so reporting the flap there would send
        // an operator to idle the feed for something the feed cannot
        // release (review finding).
        assert_eq!(
            authority_posture(true, true, true, Some(false), mismatch.clone(), true),
            AuthorityPosture::Vetoing,
            "a mismatch outranks a flap: letting the feed settle only reveals the veto"
        );
        assert_eq!(
            authority_posture(
                true,
                true,
                true,
                Some(false),
                Some(packetframe_common::fib::Completeness::Unknown {
                    why: "no check has run yet"
                }),
                true
            ),
            AuthorityPosture::DemotedByFlap,
            "but with a self-clearing verdict the flap IS the story worth telling"
        );
        // THE RULE: same disagreeing authority, opposite verdicts,
        // decided only by whether this deferral's gate consults it.
        assert_eq!(
            authority_posture(true, false, true, Some(false), mismatch.clone(), true),
            AuthorityPosture::Vetoing,
            "AwaitingFallback consults the authority, so a false there IS the blocker"
        );
        assert_eq!(
            authority_posture(true, false, false, Some(false), mismatch.clone(), true),
            AuthorityPosture::Attesting,
            "AwaitingDiff never asks, so a disagreeing authority is not blocking it and \
             must not be reported as if it were"
        );
        // A permitting or unknown authority is never a veto.
        for current in [Some(true), None] {
            assert_eq!(
                authority_posture(true, false, true, current, mismatch.clone(), true),
                AuthorityPosture::Attesting
            );
        }
    }

    /// A mirror that has moved since the last sample is not a faulty
    /// authority.
    ///
    /// **This test asserted the opposite one round earlier, and that
    /// assertion was wrong.** It was written for a real finding — the
    /// reason and the gate were reading different mirrors — but the
    /// conclusion it encoded, that the classification should therefore
    /// substitute the live count too, manufactures a permanent-sounding
    /// verdict out of ordinary loading: the checker samples every 300 s,
    /// a DFZ mirror grows past 1% drift in far less, and comparing that
    /// live mirror against the stale authority number reads as "not the
    /// authority feeding this mirror" when the next sample re-measures
    /// both and agrees (review finding).
    ///
    /// The fault question is asked of the sample, where both numbers
    /// describe one moment. A genuine mismatch survives into the next
    /// sample and is classified then, within one interval; one created
    /// by the clock does not. The gate still blocks meanwhile — that is
    /// `authority_current`'s job and is unchanged — and the
    /// The route source counts the fast path's `fallback-default`; the
    /// report's mirror count does not, and says how many it left out. On
    /// a small table that one route is past the drift bound unless the
    /// gate takes it off.
    #[test]
    fn the_fallback_default_does_not_read_as_drift() {
        use packetframe_common::fib::{CompletenessReport, TableCompleteness};
        let handle = std::sync::Arc::new(TableCompleteness::new());
        handle.publish(CompletenessReport {
            authority_routes: 14,
            mirror_routes: 14,
            unsourced_routes: 1,
            at: std::time::Instant::now(),
        });
        let completeness = Some(handle);
        assert_eq!(authority_current(&completeness, 15), Some(true));
        assert_eq!(authority_current(&completeness, 14), Some(false));
    }

    /// blocked-but-clearing message is what says so.
    #[test]
    fn a_mirror_that_outgrew_its_sample_is_not_a_faulty_authority() {
        use packetframe_common::fib::{Completeness, CompletenessReport, TableCompleteness};
        let handle = std::sync::Arc::new(TableCompleteness::new());
        handle.publish(CompletenessReport {
            authority_routes: 1_000_000,
            mirror_routes: 1_000_000,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        });
        let completeness = Some(handle);

        // The sample itself: both counts describing one moment,
        // converged.
        assert!(matches!(
            authority_reading(&completeness).map(|r| r.verdict),
            Some(Completeness::Converged { .. })
        ));

        // The source has grown since. The gate DOES block on the live
        // count — unchanged, and correct.
        assert_eq!(authority_current(&completeness, 1_400_000), Some(false));

        // But the authority is not what is wrong: nothing has asked it
        // since, and the next check will. So the operator is told this
        // clears itself, not to go restarting daemons.
        assert_eq!(
            authority_posture(
                true,
                false,
                true,
                Some(false),
                authority_reading(&completeness).map(|r| r.verdict),
                // Nothing to confirm: the sample is not at fault at all,
                // so no run of at-fault readings exists to be in.
                false
            ),
            AuthorityPosture::AwaitingAuthority,
            "a stale authority count against a grown mirror is the clock, not a fault"
        );

        // And when the mismatch is real — both counts describing one
        // sample — it is a fault, which is the shadow's actual case.
        // Confirmation (the trailing `true`) is the separate axis pinned
        // by `one_mismatching_sample_is_not_yet_a_veto`; what this
        // asserts is that the CLASSIFICATION still reaches the veto once
        // a second sample agrees, where the grown-mirror case above
        // never does however many times it is sampled.
        let real = std::sync::Arc::new(TableCompleteness::new());
        real.publish(CompletenessReport {
            authority_routes: 13,
            mirror_routes: 1_303_920,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        });
        let real = Some(real);
        assert_eq!(
            authority_posture(
                true,
                false,
                true,
                Some(false),
                authority_reading(&real).map(|r| r.verdict),
                true
            ),
            AuthorityPosture::Vetoing,
            "13 routes against 1.3M is the authority being wrong, not a mirror loading"
        );
    }

    /// One mismatching sample is not a veto; two consecutive ones are.
    ///
    /// A `CompletenessReport` is two counts, and they are not taken at
    /// the same instant — concurrently since this change, but still not
    /// simultaneously. A bulk withdrawal or a reload landing in that gap
    /// reads bird low and the mirror high, which `assess` classifies as
    /// `AuthorityMismatch`: the authority measuring a different table.
    /// That verdict sends an operator to restart a daemon, and the next
    /// check does not reproduce it.
    ///
    /// PR #166 answered this in prose — the veto text gated its
    /// disruptive half behind "CONFIRM BEFORE ACTING" and pointed at the
    /// next check. This asserts the property instead, and it is the
    /// stronger claim: the escalation is not reachable from one sample
    /// at all, so the wording no longer has to ask the operator to do
    /// the checking.
    ///
    /// Interval-independent by construction — samples are told apart by
    /// `CompletenessReport::at`, not by elapsed time or tick count — so
    /// this test runs at memory speed over a rule that ships at 300 s.
    #[test]
    fn one_mismatching_sample_is_not_yet_a_veto() {
        use packetframe_common::fib::{CompletenessReport, TableCompleteness};
        let handle = std::sync::Arc::new(TableCompleteness::new());
        let completeness = Some(std::sync::Arc::clone(&handle));
        let t0 = std::time::Instant::now();
        let mismatch = |at| CompletenessReport {
            authority_routes: 13,
            mirror_routes: 1_303_920,
            unsourced_routes: 0,
            at,
        };
        // The posture as the deferral would report it, given the run
        // state the tick path is holding.
        let posture = |run| {
            let reading = authority_reading(&completeness);
            authority_posture(
                true,
                false,
                true,
                Some(false),
                reading.as_ref().map(|r| r.verdict.clone()),
                authority_fault_confirmed(run, reading.as_ref()),
            )
        };

        // FIRST at-fault sample. Release is blocked either way — that is
        // `authority_current`'s job and is untouched — but the operator
        // is told this can clear itself, because it can.
        handle.publish(mismatch(t0));
        // `None` is what a fresh `Core` holds: no run in progress.
        let mut run = track_authority_fault(None, authority_reading(&completeness).as_ref());
        assert_eq!(
            run,
            Some(t0),
            "the run starts at the sample that first blamed the authority"
        );
        assert_eq!(
            posture(run),
            AuthorityPosture::AwaitingAuthority,
            "one sample can be two counts taken across a withdrawal; it is not proof the \
             authority is wrong"
        );

        // The supervision loop ticks every ~50 ms against a checker that
        // publishes every ~300 s, so this same sample is read thousands
        // of times. Re-reading one report is not a second opinion.
        for _ in 0..5 {
            run = track_authority_fault(run, authority_reading(&completeness).as_ref());
            assert_eq!(run, Some(t0));
            assert_eq!(
                posture(run),
                AuthorityPosture::AwaitingAuthority,
                "a sample seen twice is one sample"
            );
        }

        // THE SECOND SAMPLE reproduces it. A transient cannot: the next
        // report measures both counts again.
        handle.publish(mismatch(t0 + Duration::from_secs(300)));
        run = track_authority_fault(run, authority_reading(&completeness).as_ref());
        assert_eq!(
            run,
            Some(t0),
            "the run keeps the FIRST sample's identity — that is what makes the second one \
             distinguishable from it"
        );
        assert_eq!(
            posture(run),
            AuthorityPosture::Vetoing,
            "two distinct samples agreeing is the authority being wrong, and now it may be \
             said without hedging"
        );

        // And a good check in between resets it: a mismatch, agreement,
        // a mismatch is two transients, not one persistent fault. The
        // escalation needs an UNBROKEN run.
        handle.publish(CompletenessReport {
            authority_routes: 1_303_920,
            mirror_routes: 1_303_920,
            unsourced_routes: 0,
            at: t0 + Duration::from_secs(600),
        });
        run = track_authority_fault(run, authority_reading(&completeness).as_ref());
        assert_eq!(
            run, None,
            "a verdict that does not blame the authority ends the run"
        );
        handle.publish(mismatch(t0 + Duration::from_secs(900)));
        run = track_authority_fault(run, authority_reading(&completeness).as_ref());
        assert_eq!(
            posture(run),
            AuthorityPosture::AwaitingAuthority,
            "the run restarted, so this is a first sample again"
        );
    }

    /// The same rule, through the surfaces that actually carry it: the
    /// tick path records the run, `status()` reads it.
    ///
    /// `one_mismatching_sample_is_not_yet_a_veto` pins the rule; this
    /// pins the WIRING, and the wiring is where this could quietly do
    /// nothing. `RuntimeStatus` is built from a `&Core` that cannot
    /// mutate, so the run has to be advanced somewhere else — and if
    /// that update were dropped, or the field were never written, every
    /// pure-function test above would still pass while the escalation
    /// became unreachable. Two published samples, one `drain_batch` per
    /// sample, and the posture read from `status()` each time.
    #[test]
    fn the_tick_path_is_what_turns_a_repeated_mismatch_into_a_veto() {
        use packetframe_common::fib::{CompletenessReport, TableCompleteness};

        // Steered at adoption: that is what defers into
        // `AwaitingFallback`, the one stage that consults the authority.
        let steering = LedgerSteering {
            rules: vec![("eth4".into(), 1024)],
            configured: 1,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let handle = std::sync::Arc::new(TableCompleteness::new());
        rt.require_table_complete(std::sync::Arc::clone(&handle));
        let t0 = std::time::Instant::now();
        let mismatch = |at| CompletenessReport {
            authority_routes: 13,
            mirror_routes: 1_303_920,
            unsourced_routes: 0,
            at,
        };

        let (_, mut fx) = rt.views();
        fx.start_resync().expect("a steered adoption defers");
        assert!(
            matches!(
                rt.core.borrow().deferred_resync,
                Some(DeferredResync::AwaitingFallback { .. })
            ),
            "the deferral this posture is scoped to"
        );

        let (mut obs, _) = rt.views();
        handle.publish(mismatch(t0));
        obs.drain_batch(t0).expect("a vetoed deferral just waits");
        assert_eq!(
            rt.status().authority,
            AuthorityPosture::AwaitingAuthority,
            "the first sample blocks release, but must not be reported as a fault an \
             operator should act on"
        );

        // A second tick over the SAME report is not a second opinion,
        // and this is the case the run state exists for: the loop ticks
        // ~6000 times per published report.
        obs.drain_batch(t0 + Duration::from_millis(50))
            .expect("still waiting");
        assert_eq!(rt.status().authority, AuthorityPosture::AwaitingAuthority);

        // The next check reproduces it.
        handle.publish(mismatch(t0 + Duration::from_secs(300)));
        obs.drain_batch(t0 + Duration::from_secs(300))
            .expect("still waiting, and now for a reason worth naming");
        assert_eq!(
            rt.status().authority,
            AuthorityPosture::Vetoing,
            "two distinct samples reached the health surface through the tick path"
        );
    }

    /// Only `AuthorityMismatch` is a veto; the rest clear themselves.
    ///
    /// `authority_current` returns false for EVERY non-permitting
    /// verdict, so keying the veto on it alone told a box whose first
    /// integrity check simply had not run yet that waiting would not
    /// help — at every startup with an authority configured (review
    /// finding). `assess()` already draws the line this test pins:
    /// short of the authority is a mirror still loading; larger than
    /// the authority cannot be a loading state at all.
    #[test]
    fn only_a_mismatched_authority_is_a_veto() {
        use packetframe_common::fib::Completeness;
        let self_clearing = [
            Completeness::Unknown {
                why: "no check has run yet",
            },
            Completeness::Stale {
                age: Duration::from_secs(9_999),
            },
            Completeness::Incomplete {
                drift: 0.5,
                authority: 1_000_000,
                mirror: 500_000,
            },
        ];
        // An authority answering ZERO is not a transient unknown. It
        // arrives as `Unknown` because `assess` returns that before the
        // mismatch branch, and it is exactly as permanent as a
        // mismatch — the fully-empty form of the shadow incident
        // (review finding).
        assert_eq!(
            authority_posture(
                true,
                false,
                true,
                Some(false),
                Some(packetframe_common::fib::Completeness::Unknown {
                    why: packetframe_common::fib::ZERO_ROUTE_AUTHORITY
                }),
                true
            ),
            AuthorityPosture::Vetoing,
            "a bird with no routes at all cannot be waited out any more than a mismatched \
             one can"
        );
        for verdict in self_clearing {
            assert_eq!(
                authority_posture(true, false, true, Some(false), Some(verdict.clone()), true),
                AuthorityPosture::AwaitingAuthority,
                "{verdict:?} is a report that has not arrived, aged out, or describes a \
                 mirror still loading — the next check can clear all three, so this must \
                 not be reported as a veto"
            );
        }
        assert_eq!(
            authority_posture(
                true,
                false,
                true,
                Some(false),
                Some(Completeness::AuthorityMismatch {
                    authority: 13,
                    mirror: 1_303_920,
                }),
                true
            ),
            AuthorityPosture::Vetoing,
            "a mirror holding far more than the authority claims is not a loading state \
             and no check will clear it"
        );
    }

    /// Activity cannot divide away, however slowly the tick ran.
    ///
    /// The unattested posture sets `quiet_rate` to ZERO precisely to
    /// demand literal silence, so a rate that truncates to zero is not
    /// a rounding detail — it is the difference between "the stream
    /// stopped" and "the stream is running and we divided it away".
    /// Ticks are not pinned to one second, so the interval is the
    /// attacker here, not the volume.
    #[test]
    fn one_pulse_over_a_slow_tick_is_not_silence() {
        let sample = |pulses| SourceSample {
            have: 1_000,
            seq: 0,
            pulses,
            live: true,
        };
        let mut gate = SourceGate::new(0, 0);
        let t0 = std::time::Instant::now();
        // First observation only baselines.
        gate.observe(t0, sample(0), 0, UNATTESTED_QUIET_FOR);

        // One pulse two seconds later: 1 * 1000 / 2000 truncates to 0,
        // and 0 <= 0 read as quiet.
        let v = gate.observe(
            t0 + Duration::from_secs(2),
            sample(1),
            0,
            UNATTESTED_QUIET_FOR,
        );
        assert!(
            v.rate_quiet_for.is_none(),
            "a pulse is activity at any tick spacing; the zero-rate \
             posture must see it"
        );

        // And genuine silence across the same slow tick still reads
        // quiet — the fix must not make the gate unsatisfiable.
        let v = gate.observe(
            t0 + Duration::from_secs(4),
            sample(1),
            0,
            UNATTESTED_QUIET_FOR,
        );
        assert!(
            v.rate_quiet_for.is_some(),
            "no new pulses is silence, whatever the interval"
        );
    }

    struct EmptySource;
    impl RouteSource for EmptySource {
        fn requeue(&self, _: crate::engine::SourceChanges) {
            unreachable!("this source hands nothing over, so nothing can come back")
        }
        fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
        fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
        fn route_count(&self) -> u64 {
            0
        }
        fn change_seq(&self) -> u64 {
            0
        }
    }

    fn engine() -> ConvergenceEngine {
        ConvergenceEngine::new(
            "/nonexistent/api.sock",
            Vec::new(),
            vec!["eth4".into()],
            1_000,
            FamilyPolicy::V4Only,
            packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            },
        )
    }

    fn runtime() -> Runtime {
        Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(SteeringUnavailable),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        )
    }

    /// A port watch whose ports are all down, for the runtime's half of
    /// [`crate::port_wait`].
    struct AllDown;

    impl crate::port_wait::PortService for AllDown {
        fn admin_up(&self, _port: &str) -> Result<bool, String> {
            Ok(false)
        }
        fn ensure_capacity(&self, _cfg: &crate::VppOffloadConfig, _port: &str) {}
        fn plan(
            &self,
            _cfg: &crate::VppOffloadConfig,
            _waiting: &std::collections::BTreeSet<String>,
        ) -> Result<crate::SteeringInputs, String> {
            Err("not asked".into())
        }
    }

    /// A reload that turns a waiting port `steer on` hands the steering
    /// the new intent before its target: the steer then waits for the
    /// port instead of reporting nothing to steer, which would retire the
    /// want the reload just asked for. And a forced sync finds a port
    /// down that the paced watch has not looked at yet.
    #[test]
    fn a_synced_config_makes_the_steering_wait_for_a_down_port_it_now_steers() {
        use crate::ntuple::NtupleSteering;
        crate::ntuple::sys::reset();
        let cfg = |steer: bool| crate::VppOffloadConfig {
            ports: vec![("eth2".to_string(), 1, steer, Vec::new(), None)],
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(NtupleSteering::new(vec![("eth2".into(), 0)], Vec::new())),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        // Attach saw eth2 up, `steer off`.
        rt.port_watch(crate::port_wait::PortWatch::new(
            Box::new(AllDown),
            cfg(false),
            vec!["eth2".into()],
            &[],
        ));
        let now = std::time::Instant::now();
        // The reload's sync: eth2 is down now, and steers in the new config.
        rt.port_sync(now, Some(cfg(true)));
        assert_eq!(rt.status().ports_waiting, vec!["eth2".to_string()]);
        let e = rt
            .core
            .borrow_mut()
            .steering
            .steer()
            .expect_err("waiting for eth2, not nothing to steer");
        assert!(e.contains("eth2"), "{e}");

        // Without the new config, nothing steers: the ordinary empty
        // target.
        rt.port_sync(now, Some(cfg(false)));
        assert!(matches!(
            rt.core.borrow_mut().steering.steer(),
            Ok(SteerOutcome::NothingToSteer)
        ));
    }

    /// Steering that reports a ledger and can be made to fail, so the
    /// persistence wiring can be observed on both polarities.
    #[derive(Default)]
    struct LedgerSteering {
        rules: Vec<(String, u32)>,
        /// What the next call leaves behind, and whether it succeeds.
        next: Option<(Vec<(String, u32)>, bool)>,
        /// Ports the config asks to steer. Its own field rather than
        /// derived from `rules`, because the whole point of
        /// `configured_ports` is being answerable when nothing is
        /// installed.
        configured: usize,
        /// The plan the ledger was installed under. Reported alongside
        /// it so the persistence wiring can be observed carrying BOTH —
        /// a record holding locations without their spec is a teardown
        /// that cannot remove the exemptions.
        plan: Vec<(String, u32, crate::steer::RuleSet)>,
        /// What the next steer would install, for the first-steer hold's
        /// "does this reconcile divert more" question.
        target: Vec<(String, u32, crate::steer::RuleSet)>,
    }

    impl Steering for LedgerSteering {
        fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
            Ok(SteeringAudit::clean())
        }
        fn installed_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
            self.plan.clone()
        }
        fn target_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
            self.target.clone()
        }
        fn configured_ports(&self) -> usize {
            self.configured
        }

        fn steer(&mut self) -> Result<SteerOutcome, String> {
            let (rules, ok) = self.next.take().unwrap_or_default();
            self.rules = rules;
            if ok {
                Ok(SteerOutcome::Steered)
            } else {
                Err("MCAM refused".into())
            }
        }
        fn unsteer(&mut self) -> Result<(), String> {
            let (rules, ok) = self.next.take().unwrap_or_default();
            self.rules = rules;
            if ok {
                Ok(())
            } else {
                Err("a rule would not come out".into())
            }
        }
        fn installed(&self) -> Vec<(String, u32)> {
            self.rules.clone()
        }
        fn retarget(&mut self, _: Vec<(String, u32, crate::steer::RuleSet)>) {}
    }

    /// Every ledger the store was handed, in order.
    type LedgerLog = std::rc::Rc<std::cell::RefCell<Vec<Vec<(String, u32)>>>>;

    /// Records every steering ledger it is handed.
    #[derive(Default)]
    struct RecordingStore(LedgerLog);

    impl IdentityStore for RecordingStore {
        fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
            Ok(())
        }
        fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
            Ok(())
        }
        fn steering_changed(
            &mut self,
            rules: &[(String, u32)],
            _: &[(String, u32, crate::steer::RuleSet)],
        ) -> Result<(), String> {
            self.0.borrow_mut().push(rules.to_vec());
            Ok(())
        }
    }

    /// Every steer and unsteer writes the ledger through — **including
    /// the ones that fail**.
    ///
    /// The failure polarity is the whole reason this is asserted. A
    /// rollback that could not clear a rule, or an unsteer the NIC
    /// refused, leaves rules diverting traffic; recording only successes
    /// would persist an empty list at exactly the moment the record has
    /// to be non-empty, and `detach --all` would have nothing to find.
    #[test]
    fn every_steering_change_is_persisted_including_the_failures() {
        let seen: LedgerLog = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        // A steer that lands two rules, then an unsteer that gets one
        // out and leaves the other stuck.
        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024), ("eth4".into(), 1025)], true)),
            ..Default::default()
        };

        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(RecordingStore(std::rc::Rc::clone(&seen))),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "installs");

        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: vec![("eth4".into(), 1024), ("eth4".into(), 1025)],
            next: Some((vec![("eth4".into(), 1025)], false)),
            configured: 1,
            plan: Vec::new(),
            target: Vec::new(),
        });
        fx.unsteer().expect_err("one rule would not come out");

        let seen = seen.borrow();
        assert_eq!(seen.len(), 2, "both changes reached the store");
        assert_eq!(
            seen[0],
            vec![("eth4".to_string(), 1024), ("eth4".to_string(), 1025)],
            "the successful steer recorded what it installed"
        );
        assert_eq!(
            seen[1],
            vec![("eth4".to_string(), 1025)],
            "the FAILED unsteer recorded the rule still in the NIC — a record of nothing \
             here is a VF released under live steering"
        );
    }

    /// The ledger and the plan reach the store in the SAME call.
    ///
    /// Two separate writes would be two chances to record one without
    /// the other, and the half-record is not benign: locations with no
    /// plan is precisely the state in which `packetframe detach --all`
    /// removes the diversions, silently disowns every cookie-zero
    /// exemption, and reports success. The store's argument list is
    /// where that is made impossible, so this asserts on the pairing
    /// rather than on either field.
    #[test]
    fn the_installed_plan_is_persisted_alongside_the_ledger() {
        type PlanLog = std::rc::Rc<
            std::cell::RefCell<
                Vec<(
                    Vec<(String, u32)>,
                    Vec<(String, u32, crate::steer::RuleSet)>,
                )>,
            >,
        >;
        struct PairStore(PlanLog);
        impl IdentityStore for PairStore {
            fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
                Ok(())
            }
            fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
                Ok(())
            }
            fn steering_changed(
                &mut self,
                rules: &[(String, u32)],
                plans: &[(String, u32, crate::steer::RuleSet)],
            ) -> Result<(), String> {
                self.0.borrow_mut().push((rules.to_vec(), plans.to_vec()));
                Ok(())
            }
        }

        let exemption = crate::steer::RuleSet {
            rules: vec![crate::steer::SteerRule::v4(
                std::net::Ipv4Addr::new(198, 51, 100, 0),
                24,
                crate::steer::Side::Dst,
                1024,
                crate::steer::RuleAction::Keep,
                None,
            )],
            skipped_v6: 0,
        };

        let seen: PlanLog = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            plan: vec![("eth4".into(), 0, exemption.clone())],
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(PairStore(std::rc::Rc::clone(&seen))),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "installs");

        let seen = seen.borrow();
        assert_eq!(seen.len(), 1, "one write, carrying both");
        let (rules, plans) = &seen[0];
        assert_eq!(rules, &vec![("eth4".to_string(), 1024)]);
        assert_eq!(
            plans,
            &vec![("eth4".to_string(), 0, exemption)],
            "the spec the location was installed under, not just the location"
        );
    }

    /// A store that cannot record the ledger degrades health; it does
    /// not fail the steer.
    ///
    /// The rules are in the NIC either way. Reporting the steer as
    /// failed would tell the supervisor traffic is not diverted while it
    /// is, which is the more dangerous of the two wrong answers.
    #[test]
    fn an_unrecordable_steering_ledger_degrades_rather_than_failing() {
        struct Refusing;
        impl IdentityStore for Refusing {
            fn process_changed(&mut self, _: Option<ProcessIdentity>) -> Result<(), String> {
                Ok(())
            }
            fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
                Ok(())
            }
            fn steering_changed(
                &mut self,
                _: &[(String, u32)],
                _: &[(String, u32, crate::steer::RuleSet)],
            ) -> Result<(), String> {
                Err("state dir is read-only".into())
            }
        }

        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(Refusing),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "the steer itself succeeded and must say so");
        assert!(
            rt.status().store_error.is_some(),
            "but the operator has to learn the record is stale — the next start cannot adopt"
        );
    }

    /// An INCOMPLETE audit reaches status as both of its facts.
    ///
    /// The audit can prove drift and still fail to read the rest, and
    /// the caller used to treat any `Ok` as a complete pass: it cleared
    /// `steer_audit_error` and published the confirmed count as current,
    /// so health said "1 rule missing" while more could have been
    /// sitting behind the unreadable location and nothing said so
    /// (review finding). The count is a floor whenever the pass was
    /// partial, and the two travel together for that reason.
    #[test]
    fn an_incomplete_audit_publishes_its_count_and_its_gap() {
        struct PartialAudit;
        impl Steering for PartialAudit {
            fn installed_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
                Vec::new()
            }
            fn target_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
                Vec::new()
            }
            fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
                Ok(SteeringAudit {
                    missing: vec![("eth4".into(), 1024)],
                    unreadable: Some("loc 1025 on eth4: EIO".into()),
                    ..SteeringAudit::clean()
                })
            }
            fn configured_ports(&self) -> usize {
                1
            }
            fn steer(&mut self) -> Result<SteerOutcome, String> {
                Ok(SteerOutcome::Steered)
            }
            fn unsteer(&mut self) -> Result<(), String> {
                Ok(())
            }
            // Non-empty: the caller skips the audit on an empty ledger.
            fn installed(&self) -> Vec<(String, u32)> {
                vec![("eth4".into(), 1024), ("eth4".into(), 1025)]
            }
            fn retarget(&mut self, _: Vec<(String, u32, crate::steer::RuleSet)>) {}
        }

        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(PartialAudit),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let st = rt.status();
        assert_eq!(
            st.steer_missing, 1,
            "the drift the pass DID prove must be published"
        );
        assert_eq!(
            st.steer_audit_error.as_deref(),
            Some("loc 1025 on eth4: EIO"),
            "and so must the fact that the pass was incomplete — without it the \
             floor is published as a current count and further drift is invisible"
        );
    }

    /// Retargeting invalidates the cached audit, like a ledger change.
    ///
    /// The audit answers "does the NIC hold what THIS target asks for",
    /// so both inputs must invalidate it — and only the ledger did.
    /// `retarget` runs before the reconciling steer, which can refuse at
    /// the completeness gate and return without reaching
    /// `record_steering`, so the answer to the old question stood for up
    /// to STEER_AUDIT_EVERY while `reconfigure` republished status
    /// immediately (review finding).
    ///
    /// The rate limiter is the discriminator: a second `status()` must
    /// NOT re-audit, and the one after the retarget must.
    #[test]
    fn retargeting_invalidates_the_cached_audit() {
        /// Clean on the first pass, drifting on every one after — so a
        /// re-audit is visible in the published count.
        struct DriftsAfterFirstPass(std::cell::Cell<usize>);
        impl Steering for DriftsAfterFirstPass {
            fn installed_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
                Vec::new()
            }
            fn target_plan(&self) -> Vec<(String, u32, crate::steer::RuleSet)> {
                Vec::new()
            }
            fn missing_from_nic(&self) -> Result<SteeringAudit, String> {
                let n = self.0.get();
                self.0.set(n + 1);
                Ok(if n == 0 {
                    SteeringAudit::clean()
                } else {
                    SteeringAudit {
                        missing: vec![("eth4".into(), 1024)],
                        ..SteeringAudit::clean()
                    }
                })
            }
            fn configured_ports(&self) -> usize {
                1
            }
            fn steer(&mut self) -> Result<SteerOutcome, String> {
                Ok(SteerOutcome::Steered)
            }
            fn unsteer(&mut self) -> Result<(), String> {
                Ok(())
            }
            // Non-empty: the caller skips the audit on an empty ledger.
            fn installed(&self) -> Vec<(String, u32)> {
                vec![("eth4".into(), 1024)]
            }
            fn retarget(&mut self, _: Vec<(String, u32, crate::steer::RuleSet)>) {}
        }

        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(DriftsAfterFirstPass(std::cell::Cell::new(0))),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        assert_eq!(rt.status().steer_missing, 0, "the first pass reads clean");
        assert_eq!(
            rt.status().steer_missing,
            0,
            "and the second is served from the cache — without this the test \
             would pass whether or not retarget invalidates anything"
        );

        rt.retarget(vec![("eth4".into(), 0, crate::steer::RuleSet::default())]);
        assert_eq!(
            rt.status().steer_missing,
            1,
            "a new target must be asked about, not answered from the old \
             question's cache"
        );
    }

    /// The placeholder must refuse BOTH directions. `unsteer` faking
    /// success would emit `Unsteered`, clear `steered`, and unblock the
    /// release of a VF that rules from a previous run might still be
    /// pointing traffic at.
    #[test]
    fn steering_placeholder_refuses_both_directions() {
        let rt = runtime();
        let (_, mut fx) = rt.views();
        assert!(fx.steer().is_err());
        assert!(
            fx.unsteer().is_err(),
            "a faked Unsteered releases a VF that MCAM may still target"
        );
    }

    /// A verify verdict travels through `take_pending` to be injected —
    /// never applied from inside the Effects call. And a transport
    /// failure produces no verdict at all: "could not ask" is not an
    /// answer about the FIB.
    #[test]
    fn verify_failure_produces_no_pending_verdict() {
        let rt = runtime();
        let (_, mut fx) = rt.views();
        assert!(
            fx.start_verify().is_err(),
            "no transport → the effect fails"
        );
        assert!(
            rt.take_pending().is_empty(),
            "a failed verify must not leave a verdict to inject"
        );
    }

    /// `abort_convergence` must deliver `ConvergenceStopped`, because
    /// nothing else ever will: the engine's abort is synchronous, and a
    /// supervisor whose `converging` flag never clears can never
    /// restart.
    #[test]
    fn abort_delivers_convergence_stopped() {
        let rt = runtime();
        let (_, mut fx) = rt.views();
        fx.abort_convergence();
        assert_eq!(rt.take_pending(), vec![Event::ConvergenceStopped]);
        assert!(rt.take_pending().is_empty(), "delivered exactly once");
    }

    /// With nothing supervised, `kill` reports the resources safe —
    /// there is no process to be holding them.
    #[test]
    fn kill_with_no_process_is_safe_to_release() {
        let rt = runtime();
        let (_, mut fx) = rt.views();
        assert_eq!(fx.kill(), Disposition::SafeToRelease);
    }

    /// `release_resources` refuses rather than no-ops: reporting resources
    /// freed that something else still holds is the requested-vs-observed
    /// bug in its purest form.
    ///
    /// This runtime is built with [`NoResources`], so the refusal comes from
    /// the seam having nothing to release — not from the attach wiring being
    /// absent, which it no longer is. (The earlier wording said "unbuilt".
    /// A comment whose truth expires is how `detach --all` came to promise a
    /// recovery path it did not have.)
    #[test]
    fn release_refuses_until_the_owner_exists() {
        let rt = runtime();
        let (_, mut fx) = rt.views();
        assert!(fx.release_resources().is_err());
    }

    /// Observe calls with no process/transport report absence rather
    /// than failing or inventing.
    #[test]
    fn observations_with_nothing_to_observe_report_nothing() {
        let rt = runtime();
        let (mut obs, _) = rt.views();
        assert_eq!(obs.poll_exit(), None);
        assert!(!obs.api_ready(), "nothing is listening");
        assert!(obs.ping().is_err());
        assert!(obs.drain_batch(std::time::Instant::now()).is_err());
    }

    /// Every queue-0 reconcile the runtime asked for, `(want, hold)`.
    type Queue0Log = std::rc::Rc<std::cell::RefCell<Vec<(Vec<String>, Vec<String>)>>>;

    #[derive(Clone, Default)]
    struct RecordingKernelPath(Queue0Log);

    impl crate::kernel_path::KernelPath for RecordingKernelPath {
        fn reconcile_queue0(&mut self, want: &[String], hold: &[String]) {
            self.0.borrow_mut().push((want.to_vec(), hold.to_vec()));
        }
        fn queue0_irqs(&self) -> Vec<(String, crate::kernel_path::Queue0Irq)> {
            Vec::new()
        }
        fn queue0_delivery(&self, _: &str) -> Option<String> {
            None
        }
        fn counters(&mut self, _: &str) -> Result<crate::kernel_path::QueueCounters, String> {
            Err("no counters in this fixture".into())
        }
    }

    /// The queue-0 IRQ follows the keeps, through the real steering and
    /// the fake NIC: placed for the port whose driver refused RSS and
    /// for no other, reported on the status surface with the form each
    /// port's keeps were installed in AND read back in, and given back by
    /// the unsteer of a teardown.
    #[test]
    fn the_queue0_irq_is_placed_only_while_a_ports_keeps_pin_queue0() {
        crate::ntuple::sys::reset();
        crate::ntuple::sys::refuse_rss("eth4");
        let plan = crate::steer::RuleSet::plan(
            &[packetframe_common::fib::IpPrefix::V4 {
                addr: [198, 51, 100, 0],
                prefix_len: 24,
            }],
            &[],
            crate::steer::McamBudget::default(),
            packetframe_common::config::VppSteerDirection::Both,
            &[],
        )
        .expect("fits");
        let ports = ["eth4", "eth5"];
        let steering = crate::ntuple::NtupleSteering::new(
            ports.iter().map(|p| (p.to_string(), 0)).collect(),
            ports
                .iter()
                .map(|p| (p.to_string(), 0, plan.clone()))
                .collect(),
        );
        let log = Queue0Log::default();
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.kernel_path(Box::new(RecordingKernelPath(std::rc::Rc::clone(&log))));
        let (_, mut fx) = rt.views();
        fx.restore_steer().expect("installs");
        assert_eq!(
            log.borrow().last(),
            Some(&(vec!["eth4".to_string()], Vec::new())),
            "eth4's keeps fell back to queue 0; eth5's spread over RSS and need nothing"
        );

        let reports = rt.status().kernel_path;
        let report = |i: &str| reports.iter().find(|r| r.iface == i).expect("reported");
        assert_eq!(
            report("eth4").verdict.as_ref().map(|v| v.form),
            Some(crate::ntuple::KeepForm::Queue0)
        );
        assert!(report("eth4").observed_queue0 > 0 && report("eth4").observed_rss == 0);
        assert_eq!(
            report("eth5").verdict.as_ref().map(|v| v.form),
            Some(crate::ntuple::KeepForm::Rss)
        );
        assert!(report("eth5").observed_rss > 0 && report("eth5").observed_queue0 == 0);
        assert!(
            report("eth4").unreadable.is_some(),
            "a counter read that failed is said, never shown as zero"
        );

        fx.unsteer().expect("removes");
        assert_eq!(
            log.borrow().last(),
            Some(&(Vec::new(), Vec::new())),
            "no keep left, so every placement is given back"
        );
    }

    /// An RSS workaround for dead queues is kept through an unsteer and a
    /// restart: a port with no rules in the ledger that holds one (an
    /// earlier daemon's record) is still watched for the re-open that
    /// repairs it, and reported as worked around. Nothing here can put
    /// the table back; only a repair or `packetframe detach` does.
    #[test]
    fn an_unsteered_port_holding_an_rss_workaround_is_still_watched() {
        #[derive(Clone, Default)]
        struct Held(std::rc::Rc<std::cell::RefCell<Vec<String>>>);
        impl crate::kernel_path::KernelPath for Held {
            fn reconcile_queue0(&mut self, _: &[String], _: &[String]) {}
            fn queue0_irqs(&self) -> Vec<(String, crate::kernel_path::Queue0Irq)> {
                Vec::new()
            }
            fn queue0_delivery(&self, _: &str) -> Option<String> {
                None
            }
            fn counters(&mut self, _: &str) -> Result<crate::kernel_path::QueueCounters, String> {
                Err("no counters in this fixture".into())
            }
            fn check_avoided(&mut self, iface: &str) -> crate::rss_avoid::Check {
                self.0.borrow_mut().push(iface.to_string());
                crate::rss_avoid::Check::Holding
            }
            fn avoided(&self) -> Vec<crate::rss_avoid::Avoided> {
                vec![crate::rss_avoid::Avoided {
                    iface: "eth4".into(),
                    queues: vec![11, 13],
                    since: 0,
                    leaking: Vec::new(),
                    unchecked: None,
                }]
            }
        }
        let checked = Held::default();
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(crate::ntuple::NtupleSteering::new(Vec::new(), Vec::new())),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.kernel_path(Box::new(checked.clone()));
        let reports = rt.status().kernel_path;
        assert_eq!(*checked.0.borrow(), vec!["eth4".to_string()]);
        let r = reports
            .iter()
            .find(|r| r.iface == "eth4")
            .expect("reported");
        assert!(r.worked_around());
        assert_eq!(r.dead_or_avoided(), vec![11, 13]);
        // Paced like every kernel-path read: not again within the window.
        rt.status();
        assert_eq!(checked.0.borrow().len(), 1);
    }

    /// A store that fails at spawn time must kill the child. A VPP
    /// whose identity is not on disk cannot be adopted after a daemon
    /// restart — it survives as an orphan holding the VF.
    #[cfg(target_os = "linux")]
    #[test]
    fn spawn_kills_the_child_if_identity_cannot_be_recorded() {
        struct FailingStore;
        impl IdentityStore for FailingStore {
            fn process_changed(&mut self, id: Option<ProcessIdentity>) -> Result<(), String> {
                if id.is_some() {
                    Err("disk full".into())
                } else {
                    Ok(())
                }
            }
            fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
                Ok(())
            }
            fn steering_changed(
                &mut self,
                _: &[(String, u32)],
                _: &[(String, u32, crate::steer::RuleSet)],
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(SteeringUnavailable),
            Box::new(FailingStore),
            Box::new(NoResources),
            // Any spawnable binary will do; it is killed immediately.
            "/bin/sleep",
            "/dev/null",
        );
        let (mut obs, mut fx) = rt.views();
        let err = fx.spawn().expect_err("persist-or-kill");
        assert!(err.contains("could not record"), "{err}");
        // The handle must NOT be retained: the spawn failed as far as
        // the supervisor is concerned, and a kept process would leak.
        assert_eq!(obs.poll_exit(), None, "no supervised process remains");
    }

    /// Identity recorded on spawn, cleared on observed exit — each at
    /// the moment it became true.
    #[cfg(target_os = "linux")]
    #[test]
    fn identity_is_recorded_on_spawn_and_cleared_on_exit() {
        #[derive(Default)]
        struct Recording(Arc<Mutex<Vec<Option<i32>>>>);
        impl IdentityStore for Recording {
            fn process_changed(&mut self, id: Option<ProcessIdentity>) -> Result<(), String> {
                self.0.lock().unwrap().push(id.map(|i| i.pid));
                Ok(())
            }
            fn interfaces_attached(&mut self, _: &[(String, u32)]) -> Result<(), String> {
                Ok(())
            }
            fn steering_changed(
                &mut self,
                _: &[(String, u32)],
                _: &[(String, u32, crate::steer::RuleSet)],
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(SteeringUnavailable),
            Box::new(Recording(Arc::clone(&log))),
            Box::new(NoResources),
            // `VppProcess::spawn(binary, conf)` execs `binary -c conf`;
            // /bin/true exits immediately regardless of arguments,
            // which is exactly what this test wants.
            "/bin/true",
            "/dev/null",
        );
        let (mut obs, mut fx) = rt.views();
        fx.spawn().expect("spawn /bin/true");
        {
            let l = log.lock().unwrap();
            assert_eq!(l.len(), 1);
            assert!(l[0].is_some(), "identity recorded with a real pid");
        }
        // The child exits at once; the pidfd reports it, and the exit
        // clears the record.
        let mut exited = None;
        for _ in 0..100 {
            if let Some(status) = obs.poll_exit() {
                exited = Some(status);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(exited.is_some(), "the exit must be observed via the pidfd");
        assert_eq!(
            log.lock().unwrap().last().unwrap(),
            &None,
            "identity cleared once the exit was observed"
        );
        // And only once.
        assert_eq!(obs.poll_exit(), None);
    }

    /// A process's attached ports are published for flow export with
    /// its identity, and withdrawn the moment its exit is observed: its
    /// interface indices mean nothing to the next one.
    #[cfg(target_os = "linux")]
    #[test]
    fn sampler_ports_live_exactly_as_long_as_their_process() {
        use packetframe_common::sampler_ports::VppSamplerPorts;
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(SteeringUnavailable),
            Box::new(NullStore),
            Box::new(NoResources),
            "/bin/true",
            "/dev/null",
        );
        let ports = Arc::new(VppSamplerPorts::new());
        rt.publish_sampler_ports(Arc::clone(&ports));
        let (mut obs, mut fx) = rt.views();
        fx.spawn().expect("spawn /bin/true");
        {
            let mut c = rt.core.borrow_mut();
            c.engine
                .set_attached_for_test(vec![crate::attach::AttachedPort {
                    port: "lo".into(),
                    dev_index: Some(0),
                    sw_if_index: 1,
                    vpp_name: "octeon0/0".into(),
                    subifs: vec![],
                }]);
            c.publish_ports_snapshot();
        }
        let s = ports.current().expect("published");
        assert_eq!(
            s.instance.pid,
            rt.core.borrow().process.as_ref().unwrap().pid()
        );
        assert_eq!(s.ports.len(), 1);
        assert_eq!(
            (s.ports[0].vpp_name.as_str(), s.ports[0].sw_if_index),
            ("octeon0/0", 1)
        );
        assert_eq!(s.ports[0].ifindex, Some(1), "lo is ifindex 1");
        for _ in 0..100 {
            if obs.poll_exit().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ports.current().is_none(), "withdrawn with the process");
    }

    /// A steer into a mirror that is still loading is refused.
    ///
    /// The gate sits in `steer()` rather than at either caller, and this
    /// is why: the operator's `reconfigure` is the obvious path, but the
    /// supervisor also re-steers automatically once a replacement
    /// verifies — and after a daemon restart the fast-path's mirror is
    /// rebuilding from bird, so that automatic path can divert traffic
    /// into a table missing most of its prefixes. One check, both paths.
    #[test]
    fn a_steer_into_a_loading_mirror_is_refused() {
        use packetframe_common::fib::{CompletenessReport, TableCompleteness};

        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            // The gate applies to a target that ASKS for a port —
            // that is the traffic it protects. A double that installs a
            // rule while reporting nothing configured would exercise
            // the empty-target bypass instead, and pass for the wrong
            // reason.
            configured: 1,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let handle = std::sync::Arc::new(TableCompleteness::new());
        rt.require_table_complete(handle.clone());
        // This test exercises the COMPLETENESS gate; give the link gate
        // a clean answer, and the first-steer hold a verify over the
        // (empty) table, so the refusals below are the verdict's.
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        rt.core.borrow_mut().engine.verified_for_test();

        let (_, mut fx) = rt.views();
        // Nothing published yet: unknown is not permission.
        let e = fx.steer().expect_err("must refuse without a verdict");
        assert!(e.contains("refusing to steer"), "{e}");
        assert!(
            e.contains("require-table-complete off"),
            "the message must name the way out, or an operator with no bird is stuck: {e}"
        );

        // Still loading.
        handle.publish(CompletenessReport {
            authority_routes: 1_000_000,
            mirror_routes: 300_000,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        });
        let e = fx.steer().expect_err("must refuse a partial mirror");
        assert!(e.contains("300000") && e.contains("1000000"), "{e}");

        // And NOTHING was installed on either refusal — the refusal is
        // before the NIC, so a later retry starts clean.
        assert!(
            rt.core.borrow().steering.installed().is_empty(),
            "a refused steer must not have touched the NIC"
        );

        // Converged: the same call now goes through.
        handle.publish(CompletenessReport {
            authority_routes: 1_000_000,
            mirror_routes: 999_000,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        });
        admitted(fx.steer(), "a converged mirror permits steering");
        assert_eq!(rt.core.borrow().steering.installed().len(), 1);
    }

    /// The gate does not block a reconcile that diverts nothing.
    ///
    /// It exists to keep traffic out of a table that cannot forward it.
    /// A target with no port installs nothing and only removes, so
    /// gating it refuses the one steer whose job is to take traffic OFF
    /// VPP — and refuses it precisely when the mirror is unhealthy,
    /// which is when an operator is most likely to be rolling back. The
    /// rollback would then be unable to complete for the same reason it
    /// was started.
    #[test]
    fn the_completeness_gate_does_not_block_an_empty_target() {
        use packetframe_common::fib::{CompletenessReport, TableCompleteness};

        let steering = LedgerSteering {
            // Reconciled to nothing, successfully: no port configured.
            next: Some((Vec::new(), true)),
            configured: 0,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let handle = std::sync::Arc::new(TableCompleteness::new());
        rt.require_table_complete(handle.clone());
        // The most condemning verdict there is.
        handle.publish(CompletenessReport {
            authority_routes: 1_000_000,
            mirror_routes: 1,
            unsourced_routes: 0,
            at: std::time::Instant::now(),
        });

        let (_, mut fx) = rt.views();
        admitted(
            fx.steer(),
            "a reconcile that installs nothing has no traffic to protect",
        );

        // And the RETRY's gate must make the same exception, or it
        // becomes the thing that holds a `steer off` unfinished: it is
        // what drives this reconcile from `Ready` without waiting for a
        // convergence, and a condemning verdict is exactly the weather
        // a rollback happens in.
        let (mut obs, _) = rt.views();
        assert!(
            obs.steer_permitted(false),
            "the retry asked a stricter question than the steer it drives"
        );
    }

    /// A source still holding changes disqualifies the moment, however
    /// clean everything else looks.
    ///
    /// The engine's pending map going empty is not the same statement:
    /// `drain_batch` pulls at most `DELTA_BATCH` and sends at most
    /// `DRAIN_BATCH`, and they are the same number, so one tick can pull
    /// 4096, send all 4096, and report `Drain::Idle` with the feed still
    /// holding the rest of a reload. Neither gate sees it — the ledger
    /// has not classified those changes, and completeness compares bird
    /// against the mirror the tee already updated, so a burst of route
    /// UPDATES keeps the count identical and the verdict converged.
    /// Everything reads healthy while VPP is tens of thousands of
    /// changes behind (review finding, PR #160).
    #[test]
    fn a_source_backlog_defers_the_retry() {
        struct Backlogged(std::cell::Cell<u64>);
        impl RouteSource for Backlogged {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                0
            }
            fn change_seq(&self) -> u64 {
                0
            }
            fn backlog(&self) -> u64 {
                self.0.get()
            }
            // Never drained here, so nothing can be handed back.
            // `unreachable!` rather than a no-op: #161 removed this
            // method's default body precisely because a `requeue` that
            // silently does not deliver is the delta-loss bug again,
            // and if this test ever grows a drain the failure must be
            // loud rather than quiet.
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }

        // Everything else is as permissive as it gets: no completeness
        // handle, a one-route table with nothing in flight, a target that
        // asks for a port. One route rather than none, because an empty
        // table is itself a refusal now — this test is about the backlog.
        let mut eng = engine();
        {
            let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
            let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            map.set_device(nh, "eth4");
            let p = IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
        }
        // And verified, so the first-steer hold's verdict half is clear
        // and only its caught-up half is under test.
        eng.verified_for_test();
        let rt = Runtime::new(
            eng,
            Box::new(Backlogged(std::cell::Cell::new(4_096))),
            Box::new(LedgerSteering {
                configured: 1,
                ..Default::default()
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        {
            let (mut obs, _) = rt.views();
            assert!(
                !obs.steer_permitted(false),
                "changes the engine has not pulled are invisible to both gates, and \
                 steering over them blackholes every prefix in the backlog"
            );
        }
        // Drained: the same moment is fine.
        rt.core.borrow_mut().source = Box::new(Backlogged(std::cell::Cell::new(0)));
        {
            let (mut obs, _) = rt.views();
            assert!(obs.steer_permitted(false));
        }
        // And so is churn: what a quiet source queues between two drains
        // is not VPP behind the mirror. `caught_up_allowance` is 64 at
        // this size; one past it is a backlog again.
        for (backlog, permitted) in [(caught_up_allowance(0), true), (65, false)] {
            rt.core.borrow_mut().source = Box::new(Backlogged(std::cell::Cell::new(backlog)));
            let (mut obs, _) = rt.views();
            assert_eq!(obs.steer_permitted(false), permitted, "backlog {backlog}");
        }

        // ...but a backlog must NOT hold back a reconcile to an empty
        // target, for the same reason neither gate does: that steer only
        // removes rules, and changes still queued for a table it is
        // taking traffic OFF are no argument for leaving it steered.
        // This predicate was added after the exception was pushed down
        // into each gate, and got this wrong on the first attempt.
        rt.core.borrow_mut().source = Box::new(Backlogged(std::cell::Cell::new(4_096)));
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            configured: 0,
            ..Default::default()
        });
        let (mut obs, _) = rt.views();
        assert!(
            obs.steer_permitted(false),
            "a backlog is a reason not to divert traffic INTO VPP, not a reason to \
             leave a rollback unfinished"
        );
    }

    /// Without the handle the gate does not exist at all.
    ///
    /// `require-table-complete off` is a deployment with no authority to
    /// compare against — the shadow has no bird of its own. That is a
    /// config decision, not an inference: `bring_up` refuses `on` with
    /// nothing publishing, so this state is only ever reached
    /// deliberately.
    #[test]
    fn an_unset_gate_does_not_block_steering() {
        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            // The gate applies to a target that ASKS for a port —
            // that is the traffic it protects. A double that installs a
            // rule while reporting nothing configured would exercise
            // the empty-target bypass instead, and pass for the wrong
            // reason.
            configured: 1,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        // Completeness gate under test; link gate answered clean, and the
        // first-steer hold given the verify it needs.
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        rt.core.borrow_mut().engine.verified_for_test();
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "no gate configured, no gate applied");
    }

    /// The link gate: a dark member refuses a diverting steer, an
    /// unreadable link state refuses too, and an empty target is
    /// exempt — its only job is removal.
    ///
    /// This is the second half of the dark-member fix (shadow repro
    /// 2026-08-13): the verify verdict deliberately stops restarting
    /// over dark members, so the steer gate is where traffic is
    /// actually protected from them — with a FRESH read, which is what
    /// lets the existing retry loop recover on its own once the cable
    /// comes back.
    #[test]
    fn a_dark_member_refuses_a_diverting_steer_and_an_empty_target_is_exempt() {
        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            configured: 1,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );

        // The link gate is under test: the first-steer hold, which runs
        // before it, gets the verify it needs.
        rt.core.borrow_mut().engine.verified_for_test();

        // Unreadable link state (no transport, no test override):
        // refusal, because "probably fine" and "verified fine" differ
        // by a blackhole here.
        {
            let (_, mut fx) = rt.views();
            let e = fx.steer().expect_err("unknown link state must refuse");
            assert!(e.contains("link state could not be read"), "{e}");
        }

        // An IN-USE dark member: refusal that names the port and the
        // way back.
        rt.core.borrow_mut().engine.test_dead_members = Some(vec![crate::verify::DeadInterface {
            in_use: true,
            sw_if_index: 2,
            name: "octeon0/0".into(),
            admin_up: true,
            link_up: false,
        }]);
        {
            let (_, mut fx) = rt.views();
            let e = fx.steer().expect_err("a dark member must refuse");
            assert!(e.contains("octeon0/0"), "the port must be named: {e}");
            assert!(
                e.contains("link_up=false"),
                "and its state, so the operator fixes the right thing: {e}"
            );
            assert!(
                rt.core.borrow().steering.installed().is_empty(),
                "a refused steer must not have touched the NIC"
            );
        }

        // Link restored: the same call now goes through — the recovery
        // path the retry loop drives after a cable comes back.
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        {
            let (_, mut fx) = rt.views();
            admitted(fx.steer(), "clean links steer");
            assert_eq!(rt.core.borrow().steering.installed().len(), 1);
        }
    }

    /// An IDLE dark member — no installed route can egress it — must
    /// not block a steer: holding five live ports hostage to one
    /// uncabled one is the refusal this refinement removes (the
    /// primary's eth5 is the motivating case). The dark port is still
    /// reported — verify's summary and the ports row carry it — it
    /// just decides nothing.
    #[test]
    fn an_idle_dark_member_does_not_block_a_steer() {
        let steering = LedgerSteering {
            next: Some((vec![("eth4".into(), 1024)], true)),
            configured: 1,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(vec![crate::verify::DeadInterface {
            in_use: false,
            sw_if_index: 5,
            name: "octeon5/0".into(),
            admin_up: true,
            link_up: false,
        }]);
        rt.core.borrow_mut().engine.verified_for_test();
        let (_, mut fx) = rt.views();
        admitted(
            fx.steer(),
            "an idle dark member must not hold the offload hostage",
        );
        assert_eq!(rt.core.borrow().steering.installed().len(), 1);
    }

    /// The empty-target exemption for the link gate specifically: a
    /// reconcile that only removes rules must proceed with members
    /// dark — it is the rollback direction, and refusing it would trap
    /// traffic ON the dark dataplane.
    #[test]
    fn an_empty_target_unsteers_despite_dark_members() {
        let steering = LedgerSteering {
            // Empty target: nothing to install, removal only.
            next: Some((Vec::new(), true)),
            configured: 0,
            ..Default::default()
        };
        let rt = Runtime::new(
            engine(),
            Box::new(EmptySource),
            Box::new(steering),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        // Members dark AND unreadable-by-default would both refuse a
        // diverting steer; neither may block the removal direction.
        rt.core.borrow_mut().engine.test_dead_members = Some(vec![crate::verify::DeadInterface {
            in_use: true,
            sw_if_index: 2,
            name: "octeon0/0".into(),
            admin_up: true,
            link_up: false,
        }]);
        let (_, mut fx) = rt.views();
        admitted(
            fx.steer(),
            "an empty target diverts nothing and must not be link-gated",
        );
    }

    /// A steer that went through to the NIC, whatever it did there. A
    /// hold is `Ok` too (`SteerOutcome::Held`), so a bare `expect` on a
    /// steer would pass one the first-steer hold kept back.
    fn admitted(r: Result<SteerOutcome, String>, why: &str) -> SteerOutcome {
        match r {
            Ok(SteerOutcome::Held(h)) => panic!("{why}, but it was held: {h}"),
            Ok(outcome) => outcome,
            Err(e) => panic!("{why}: {e}"),
        }
    }

    /// The hold's words, from a steer the first-steer hold kept back — and
    /// a failure if it did anything else: a hold is neither a steer nor a
    /// refusal of the `Err` kind.
    fn held(r: Result<SteerOutcome, String>) -> String {
        match r {
            Ok(SteerOutcome::Held(why)) => why,
            other => panic!("expected the first-steer hold, got {other:?}"),
        }
    }

    /// Route churn at the source is tolerated, neighbour work is not: one
    /// queued neighbour change — a next hop's MAC moved — holds a first
    /// steer that a handful of queued route changes does not, and the
    /// refusal says why (review finding, PR #333).
    #[test]
    fn a_queued_neighbour_change_holds_a_first_steer_that_route_churn_does_not() {
        struct Queued {
            routes: u64,
            neighbours: u64,
        }
        impl RouteSource for Queued {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                1_000_000
            }
            fn change_seq(&self) -> u64 {
                0
            }
            // The hold reads ONE snapshot of both kinds; a second read
            // of the total is how a neighbour change landing in between
            // passed as route churn (review finding, PR #333).
            fn backlog(&self) -> u64 {
                unreachable!("the caught-up test must read backlog_split, in one snapshot")
            }
            fn backlog_split(&self) -> crate::engine::SourceBacklog {
                crate::engine::SourceBacklog {
                    routes: self.routes,
                    neighbours: self.neighbours,
                }
            }
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }
        let mut eng = engine();
        {
            let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
            let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            map.set_device(nh, "eth4");
            let p = IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
        }
        eng.verified_for_test();
        let rt = Runtime::new(
            eng,
            Box::new(Queued {
                routes: 5,
                neighbours: 0,
            }),
            Box::new(LedgerSteering {
                next: Some((vec![("eth4".into(), 1024)], true)),
                configured: 1,
                ..Default::default()
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        {
            let (mut obs, _) = rt.views();
            assert!(obs.steer_permitted(false), "five route changes are churn");
        }
        rt.core.borrow_mut().source = Box::new(Queued {
            routes: 0,
            neighbours: 1,
        });
        let (mut obs, mut fx) = rt.views();
        assert!(!obs.steer_permitted(false), "one neighbour change is not");
        let e = held(fx.steer());
        assert!(
            e.contains("and 1 neighbour change(s), where caught up is none"),
            "{e}"
        );
        assert!(rt.core.borrow().steering.installed().is_empty());
    }

    /// A re-run that could not reach VPP is reported to the schedule, so
    /// an outgrown verdict — exempt from the re-run interval because each
    /// run replaces it — is not retried every debounce while VPP will not
    /// answer, each try a warning and a reconnect (review finding, PR #333).
    /// The engine here has no VPP at all, so every granted re-run fails.
    #[test]
    fn a_re_run_that_cannot_reach_vpp_is_not_retried_every_debounce() {
        let mut eng = engine();
        let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
        let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
        map.set_device(nh, "eth4");
        let install = |eng: &mut ConvergenceEngine, i: u8| {
            let p = IpPrefix::V4 {
                addr: [198, 51, 100, i],
                prefix_len: 32,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
        };
        install(&mut eng, 0);
        eng.verified_for_test();
        for i in 1..100 {
            install(&mut eng, i);
        }
        let rt = Runtime::new(
            eng,
            Box::new(EmptySource),
            Box::new(LedgerSteering::default()),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        let last = || rt.core.borrow().reverify.last_run();
        let (mut obs, _) = rt.views();
        obs.poll_reverify(at(0));
        assert_eq!(last(), None, "clean, but not for the debounce yet");
        obs.poll_reverify(at(10));
        assert_eq!(
            last(),
            Some(at(10)),
            "one route's verdict over 100: outgrown"
        );
        for s in [20, 30, 40, 100, 300] {
            obs.poll_reverify(at(s));
        }
        assert_eq!(last(), Some(at(10)), "not retried every debounce");
        obs.poll_reverify(at(310));
        assert_eq!(last(), Some(at(310)), "retried after the interval");
    }

    /// The first-steer hold at the chokepoint: a FIRST diverting steer is
    /// refused while VPP is behind the mirror or no verify vouches for the
    /// table, and the refusal names both; a reconcile of ports already
    /// steered is refused only when it diverts MORE (a port added), and
    /// then touches nothing installed; and a target that diverts nothing
    /// — `steer off`'s reconcile — is held by neither the steer nor the
    /// retry that drives it.
    #[test]
    fn the_first_steer_hold_refuses_a_steer_that_diverts_more_and_never_a_removal() {
        struct Behind;
        impl RouteSource for Behind {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                1_000_000
            }
            fn change_seq(&self) -> u64 {
                0
            }
            // A reload's worth, far past what a million-route mirror
            // allows as churn.
            fn backlog(&self) -> u64 {
                430_000
            }
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }
        let rt = Runtime::new(
            engine(),
            Box::new(Behind),
            Box::new(LedgerSteering {
                next: Some((vec![("eth4".into(), 1024)], true)),
                configured: 1,
                ..Default::default()
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        // Every other gate clear: links clean, no completeness handle.
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        {
            let (_, mut fx) = rt.views();
            let e = held(fx.steer());
            assert!(e.contains("refusing to steer"), "{e}");
            assert!(
                e.contains("VPP has not caught up with the route mirror: 430000 change(s)"),
                "{e}"
            );
            assert!(e.contains("no verify has completed"), "{e}");
            assert!(rt.core.borrow().steering.installed().is_empty());
            let (mut obs, _) = rt.views();
            assert!(
                !obs.steer_permitted(false),
                "the retry asks the same question"
            );
        }
        assert_eq!(
            rt.status().steer_hold,
            rt.core.borrow().steer_hold(),
            "and status carries the gate's own answer"
        );

        // Already steered on eth4, plan recorded. A reconcile that
        // diverts no more — the same target — is refused by nothing here.
        let plan = |allow: &[IpPrefix]| {
            crate::steer::RuleSet::plan(
                allow,
                &[],
                crate::steer::McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1]],
            )
            .expect("fits")
        };
        let a = IpPrefix::V4 {
            addr: [192, 0, 2, 0],
            prefix_len: 24,
        };
        let eth4 = vec![("eth4".to_string(), 0u32, plan(&[a]))];
        // The ledger holds the plan's own locations: a planned rule the
        // ledger does not hold is not installed.
        let installed: Vec<(String, u32)> = eth4[0]
            .2
            .locations()
            .into_iter()
            .map(|l| ("eth4".to_string(), l))
            .collect();
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: installed.clone(),
            next: Some((installed.clone(), true)),
            configured: 1,
            plan: eth4.clone(),
            target: eth4.clone(),
        });
        {
            let (_, mut fx) = rt.views();
            admitted(fx.steer(), "a reconcile that diverts no more is not held");
        }

        // The next canary rung: eth5 added to the target. Refused before
        // the NIC, eth4's rules exactly as they were, and the refusal
        // says so.
        let mut eth4_and_eth5 = eth4.clone();
        eth4_and_eth5.push(("eth5".to_string(), 0, plan(&[a])));
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: installed.clone(),
            next: Some((
                vec![("eth4".to_string(), 1024), ("eth5".to_string(), 1024)],
                true,
            )),
            configured: 2,
            plan: eth4.clone(),
            target: eth4_and_eth5,
        });
        {
            let (_, mut fx) = rt.views();
            let e = held(fx.steer());
            assert!(
                e.contains("VPP has not caught up") && e.contains("Nothing was changed"),
                "{e}"
            );
            assert_eq!(rt.core.borrow().steering.installed(), installed);
            assert_eq!(rt.core.borrow().steering.installed_plan(), eth4);
            let (mut obs, _) = rt.views();
            assert!(!obs.steer_permitted(true), "nor does the retry add it");
        }

        // eth4's rules wiped out of band: the last readback found them
        // missing, so re-asserting the SAME target diverts that traffic
        // anew, and is held like any addition (review finding, PR #333).
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: installed.clone(),
            next: Some((installed.clone(), true)),
            configured: 1,
            plan: eth4.clone(),
            target: eth4.clone(),
        });
        let wiped: Vec<(String, u32)> = eth4[0]
            .2
            .rules
            .iter()
            .map(|r| ("eth4".to_string(), r.location))
            .collect();
        rt.core.borrow_mut().steer_gone_at = wiped;
        {
            let (_, mut fx) = rt.views();
            assert!(held(fx.steer()).contains("VPP has not caught up"));
        }
        rt.core.borrow_mut().steer_gone_at.clear();

        // Rules with NO recorded plan are judged by location, the identity
        // the ledger has: a target whose diversions sit at locations the
        // ledger holds is not new — turning eth5 off is a removal — and
        // one at a location the ledger does not hold is.
        let divert_locs: Vec<(String, u32)> = eth4_and_eth5_locations(&eth4, &plan, a);
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: divert_locs.clone(),
            next: Some((installed.clone(), true)),
            configured: 1,
            plan: Vec::new(),
            target: eth4.clone(),
        });
        {
            let (_, mut fx) = rt.views();
            admitted(
                fx.steer(),
                "eth5 turned off, with no plan to compare: still a removal",
            );
        }
        let mut both = eth4.clone();
        both.push(("eth5".to_string(), 0, plan(&[a])));
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: vec![("eth4".to_string(), 1024)],
            next: Some((installed.clone(), true)),
            configured: 2,
            plan: Vec::new(),
            target: both,
        });
        {
            let (_, mut fx) = rt.views();
            assert!(
                held(fx.steer()).contains("VPP has not caught up"),
                "a location the ledger does not hold is new"
            );
        }

        // A removal, from an unsteered port: never held.
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            next: Some((Vec::new(), true)),
            configured: 0,
            ..Default::default()
        });
        assert!(rt.status().steer_hold.is_none());
        let (mut obs, mut fx) = rt.views();
        assert!(
            obs.steer_permitted(false),
            "a backlog is no reason to leave a rollback unfinished"
        );
        admitted(fx.steer(), "an empty target diverts nothing");
    }

    /// The retry's FIB gate is a first-steer gate, as the lever's is
    /// (review finding, PR #333). Over rules a steer landed, a route that
    /// stays unresolvable does not keep a held addition from retrying
    /// once the hold has cleared — `reconfigure` would admit it, and the
    /// steer it drives does. For a first steer, and for debris the
    /// supervisor never saw land, the gate still closes.
    #[test]
    fn the_retrys_fib_gate_is_a_first_steer_gate() {
        let mut eng = engine();
        {
            let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
            let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            map.set_device(nh, "eth4");
            let p = IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
            // A next hop no neighbour resolves: unresolvable, and it stays.
            let stranded = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 9));
            let q = IpPrefix::V4 {
                addr: [198, 51, 100, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(q, &[stranded], &map);
        }
        eng.verified_for_test();
        assert!(
            eng.counts().unresolvable > 0 && eng.counts().blocks_first_steer(),
            "the premise: the FIB gate is closed: {:?}",
            eng.counts()
        );
        let plan = |allow: &[IpPrefix]| {
            crate::steer::RuleSet::plan(
                allow,
                &[],
                crate::steer::McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1]],
            )
            .expect("fits")
        };
        let a = IpPrefix::V4 {
            addr: [203, 0, 113, 0],
            prefix_len: 24,
        };
        let eth4 = vec![("eth4".to_string(), 0, plan(&[a]))];
        let installed: Vec<(String, u32)> = eth4[0]
            .2
            .locations()
            .into_iter()
            .map(|l| ("eth4".to_string(), l))
            .collect();
        let mut both = eth4.clone();
        both.push(("eth5".to_string(), 0, plan(&[a])));
        let rt = Runtime::new(
            eng,
            Box::new(EmptySource),
            Box::new(LedgerSteering {
                rules: installed.clone(),
                next: Some((installed, true)),
                configured: 2,
                plan: eth4,
                target: both,
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        assert!(rt.status().steer_hold.is_none(), "caught up and covered");
        let (mut obs, mut fx) = rt.views();
        assert!(
            !obs.steer_permitted(false),
            "a first steer, or debris, into a FIB with a hole"
        );
        assert!(
            obs.steer_permitted(true),
            "a held addition over rules that landed retries as the lever would"
        );
        admitted(fx.steer(), "and the steer it drives goes through");
    }

    /// What an audit found gone is forgotten once a steer re-writes the
    /// ledger (review finding, PR #333): the steer put those rules back,
    /// so a later reconcile to the same target — VPP behind again by
    /// then — adds nothing and is not held on the old reading. The next
    /// audit, due at once, says what is gone now.
    #[test]
    fn a_steer_that_lands_forgets_what_the_last_audit_found_gone() {
        struct Backlog(std::rc::Rc<std::cell::Cell<u64>>);
        impl RouteSource for Backlog {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                1
            }
            fn change_seq(&self) -> u64 {
                0
            }
            fn backlog(&self) -> u64 {
                self.0.get()
            }
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }
        let mut eng = engine();
        {
            let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
            let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            map.set_device(nh, "eth4");
            let p = IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
        }
        eng.verified_for_test();
        let a = IpPrefix::V4 {
            addr: [203, 0, 113, 0],
            prefix_len: 24,
        };
        let eth4 = vec![(
            "eth4".to_string(),
            0,
            crate::steer::RuleSet::plan(
                &[a],
                &[],
                crate::steer::McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1]],
            )
            .expect("fits"),
        )];
        let installed: Vec<(String, u32)> = eth4[0]
            .2
            .locations()
            .into_iter()
            .map(|l| ("eth4".to_string(), l))
            .collect();
        let backlog = std::rc::Rc::new(std::cell::Cell::new(0));
        let rt = Runtime::new(
            eng,
            Box::new(Backlog(std::rc::Rc::clone(&backlog))),
            Box::new(LedgerSteering {
                rules: installed.clone(),
                next: Some((installed.clone(), true)),
                configured: 1,
                plan: eth4.clone(),
                target: eth4.clone(),
            }),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        // A provisioning push wiped the rules; the audit said so.
        rt.core.borrow_mut().steer_gone_at = installed.clone();
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "VPP caught up: the re-assert lands");
        backlog.set(430_000);
        // The NIC double answers one steer per arming.
        rt.core.borrow_mut().steering = Box::new(LedgerSteering {
            rules: installed.clone(),
            next: Some((installed.clone(), true)),
            configured: 1,
            plan: eth4.clone(),
            target: eth4,
        });
        admitted(
            fx.steer(),
            "the same target over the rules just re-asserted adds nothing",
        );
    }

    /// A ledger an IPv6 verify disproved is not preserved, and a later
    /// re-run whose fresh sample missed the bad prefix does not make it
    /// preservable (review finding, PR #333). An IPv6 mismatch cannot fail
    /// the pass or stop an IPv4 re-run, so the last verdict alone is not
    /// the record of what was disproved.
    #[test]
    fn a_ledger_an_ipv6_verify_disproved_is_not_preserved() {
        use crate::supervisor::State;
        use crate::verify::{FamilyVerify, Mismatch, VerifyOutcome};
        let verdict = |mismatches: Vec<Mismatch>| VerifyOutcome {
            sampled: 1,
            table: 1,
            v6: Some(FamilyVerify {
                sampled: 1,
                table: 1,
                mismatches,
                ..Default::default()
            }),
            ..Default::default()
        };
        let bad = Mismatch::Absent {
            prefix: IpPrefix::V6 {
                addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                prefix_len: 32,
            },
            retval: -6,
        };
        let runtime = |eng: ConvergenceEngine| {
            Runtime::new(
                eng,
                Box::new(EmptySource),
                Box::new(LedgerSteering::default()),
                Box::new(NullStore),
                Box::new(NoResources),
                "/usr/bin/vpp",
                "/tmp/startup.conf",
            )
        };

        let mut eng = engine();
        eng.record_verdict_for_test(verdict(vec![bad]));
        assert!(
            !eng.last_verify().is_some_and(VerifyOutcome::restart_worthy),
            "the premise: an IPv6 mismatch does not fail the pass"
        );
        // An IPv4 re-run, whose fresh IPv6 sample missed the bad prefix.
        eng.record_verdict_for_test(verdict(Vec::new()));
        let e = runtime(eng)
            .preserve(State::Ready)
            .expect_err("a disproved ledger");
        assert!(e.contains("disagreeing with the route ledger"), "{e}");

        // Never disproved: refused for another reason, if at all.
        let mut eng = engine();
        eng.record_verdict_for_test(verdict(Vec::new()));
        let other = runtime(eng).preserve(State::Ready);
        assert!(
            !other.as_ref().is_err_and(|e| e.contains("disagreeing")),
            "{other:?}"
        );
    }

    /// The recorded plan counts only where the ledger still holds its
    /// rules (review finding, PR #333). A shrink {A,B} -> {A} whose
    /// reconcile failed, rolling A out while B would not come out, leaves
    /// the plan of the last steer that landed — {A,B} — over a ledger
    /// holding B alone. Reinstalling A diverts A's traffic anew, and is
    /// held while VPP is behind; re-asserting B alone is not.
    #[test]
    fn a_planned_rule_the_ledger_no_longer_holds_is_not_installed() {
        struct Behind;
        impl RouteSource for Behind {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                1_000_000
            }
            fn change_seq(&self) -> u64 {
                0
            }
            fn backlog(&self) -> u64 {
                430_000
            }
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }
        let plan = |allow: &[IpPrefix]| {
            crate::steer::RuleSet::plan(
                allow,
                &[],
                crate::steer::McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Src,
                &[[0x02, 0, 0, 0, 0, 1]],
            )
            .expect("fits")
        };
        let (a, b) = (
            IpPrefix::V4 {
                addr: [192, 0, 2, 0],
                prefix_len: 24,
            },
            IpPrefix::V4 {
                addr: [198, 51, 100, 0],
                prefix_len: 24,
            },
        );
        let both = plan(&[a, b]);
        let b_shape = |r: &crate::steer::SteerRule| {
            r.action == crate::steer::RuleAction::Divert
                && plan(&[b]).rules.iter().any(|o| o.shape == r.shape)
        };
        // B's diversion is all the ledger holds of the plan.
        let survivors: Vec<(String, u32)> = both
            .rules
            .iter()
            .filter(|r| b_shape(r))
            .map(|r| ("eth4".to_string(), r.location))
            .collect();
        assert!(!survivors.is_empty(), "the premise: B has a diversion");
        let steering = |target: crate::steer::RuleSet| {
            Box::new(LedgerSteering {
                rules: survivors.clone(),
                next: Some((survivors.clone(), true)),
                configured: 1,
                plan: vec![("eth4".to_string(), 0, both.clone())],
                target: vec![("eth4".to_string(), 0, target)],
            })
        };
        let rt = Runtime::new(
            engine(),
            Box::new(Behind),
            steering(plan(&[a])),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        {
            let (_, mut fx) = rt.views();
            assert!(
                held(fx.steer()).contains("VPP has not caught up"),
                "A is in the plan and not in the NIC"
            );
        }
        rt.core.borrow_mut().steering = steering(plan(&[b]));
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "B is what the NIC holds");
    }

    /// A planned slot is not a lost rule (review finding, PR #333). An
    /// addition held while VPP is behind is audited against its target,
    /// where the re-plan puts the new prefix's rule on a slot the
    /// installed rule still holds. The operator then reverts it, and
    /// that reconcile — the rules already installed and nothing more —
    /// is admitted at once, not held on the audit's planned slot. Through
    /// the real steering, the real audit and the fake NIC.
    #[test]
    fn reverting_a_held_addition_is_not_held_by_its_planned_slot() {
        crate::ntuple::sys::reset();
        let divert_only = |allow: &[[u8; 4]]| {
            let allow: Vec<IpPrefix> = allow
                .iter()
                .map(|a| IpPrefix::V4 {
                    addr: *a,
                    prefix_len: 24,
                })
                .collect();
            let mut set = crate::steer::RuleSet::plan(
                &allow,
                &[],
                crate::steer::McamBudget::default(),
                packetframe_common::config::VppSteerDirection::Both,
                &[],
            )
            .expect("fits");
            set.rules
                .retain(|r| r.action == crate::steer::RuleAction::Divert);
            vec![("eth4".to_string(), 0, set)]
        };
        let one = divert_only(&[[198, 51, 100, 0]]);
        let grown = divert_only(&[[192, 0, 2, 0], [198, 51, 100, 0]]);

        struct Backlog(std::rc::Rc<std::cell::Cell<u64>>);
        impl RouteSource for Backlog {
            fn for_each_route(&self, _: &mut dyn FnMut(IpPrefix, &[IpAddr])) {}
            fn for_each_neighbour(&self, _: &mut dyn FnMut(IpAddr, &str, [u8; 6])) {}
            fn route_count(&self) -> u64 {
                1
            }
            fn change_seq(&self) -> u64 {
                0
            }
            fn backlog(&self) -> u64 {
                self.0.get()
            }
            fn requeue(&self, _: crate::engine::SourceChanges) {
                unreachable!("this source hands nothing over, so nothing can be requeued");
            }
        }
        let backlog = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut eng = engine();
        {
            let mut map = crate::sink::NexthopMap::new(vec!["eth4".into()]);
            let nh = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
            map.set_device(nh, "eth4");
            let p = IpPrefix::V4 {
                addr: [203, 0, 113, 0],
                prefix_len: 24,
            };
            eng.ledger_mut().classify_upsert(p, &[nh], &map);
            eng.ledger_mut().commit_installed(p);
        }
        eng.verified_for_test();
        let rt = Runtime::new(
            eng,
            Box::new(Backlog(std::rc::Rc::clone(&backlog))),
            Box::new(crate::ntuple::NtupleSteering::new(
                vec![("eth4".into(), 0)],
                one.clone(),
            )),
            Box::new(NullStore),
            Box::new(NoResources),
            "/usr/bin/vpp",
            "/tmp/startup.conf",
        );
        rt.core.borrow_mut().engine.test_dead_members = Some(Vec::new());
        let (_, mut fx) = rt.views();
        admitted(fx.steer(), "a first steer with VPP caught up and verified");
        let installed = rt.core.borrow().steering.installed();
        assert!(
            grown[0].2.rules.iter().any(|r| {
                !one[0].2.rules.iter().any(|o| o.shape == r.shape)
                    && installed.iter().any(|(_, l)| *l == r.location)
            }),
            "the premise: the new prefix is planned onto a slot the installed rule holds"
        );

        // A reload, and the canary's next prefix moved during it: held.
        backlog.set(430_000);
        rt.retarget(grown);
        assert!(held(fx.steer()).contains("VPP has not caught up"));
        // A status publish audits the NIC against the held target.
        let _ = rt.status();
        assert_eq!(
            rt.core.borrow().steer_gone_at,
            Vec::new(),
            "nothing installed has gone"
        );

        // The operator reverts the addition, VPP still behind.
        rt.retarget(one);
        admitted(fx.steer(), "a reconcile to what is installed adds nothing");
        assert_eq!(rt.core.borrow().steering.installed(), installed);
    }

    /// Every rule location of eth4's plan and of the same plan on eth5 —
    /// a ledger holding both ports' rules, with no plan recorded for them.
    fn eth4_and_eth5_locations(
        eth4: &[(String, u32, crate::steer::RuleSet)],
        plan: &dyn Fn(&[IpPrefix]) -> crate::steer::RuleSet,
        a: IpPrefix,
    ) -> Vec<(String, u32)> {
        let mut out: Vec<(String, u32)> = eth4[0]
            .2
            .locations()
            .into_iter()
            .map(|l| ("eth4".to_string(), l))
            .collect();
        out.extend(
            plan(&[a])
                .locations()
                .into_iter()
                .map(|l| ("eth5".to_string(), l)),
        );
        out
    }
}
