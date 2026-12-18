//! `Module::attach()`, as a function of its inputs.
//!
//! Every layer below this exists and is tested; this is where they are
//! composed into one sequence. It is a free function taking its host
//! paths rather than a method reaching for `/sys` and `/run`, so the
//! whole thing — the refusals, the ordering, the rollback — runs against
//! a tempdir on a dev laptop. [`crate::VppOffloadModule::attach`] calls
//! it with the live paths and keeps the returned handle.
//!
//! ## The sequence, and what each step protects
//!
//! ```text
//! derive sizing + core map     pure; no mutation yet, so a bad config
//!                              costs nothing
//! acquire hugepages → VF → vfio   rollback-safe, state file per step
//! render + write startup.conf  the last thing before a process could exist
//! adopt (only if the record names a live VPP)
//! start the supervision loop   which does the spawning, if any
//! ```
//!
//! **Nothing here spawns VPP.** The supervisor owns that: `attach`
//! injects `StartRequested` and the loop's `Start` action spawns,
//! records the identity, and arms backoff on failure. Spawning here
//! instead would duplicate that path — and duplicate it in the one
//! direction that matters, since a spawn this function performed and
//! then failed to hand over would be a VPP nothing supervises, holding a
//! VF nothing can release.
//!
//! Adoption is the exception, because it is an *observation* rather than
//! an action: whether a VPP from a previous daemon is still alive is a
//! fact about the box, and the supervisor cannot discover it. So this
//! establishes it and injects `Adopted { steered }`, which is
//! deliberately distinct from `StartRequested` — an adopted VPP may be
//! carrying live traffic, and rule 3 says resync and verify must NOT
//! tear its steering down first.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::acquire::{self, Acquired, ResourceOwner, SharedOwner, SysPaths};
use crate::attach::PortAttach;
use crate::cores;
use crate::driver::Driver;
use crate::engine::{ConvergenceEngine, RouteSource};
use crate::fib_sync::FamilyPolicy;
use crate::ntuple::NtupleSteering;
use crate::process::VppProcess;
use crate::resources::ResourceState;
use crate::runtime::Runtime;
use crate::service::{LoopFactory, SupervisionService};
use crate::startup_conf;
use crate::steer::McamBudget;
use crate::supervisor::Event;
use crate::{VppOffloadConfig, MODULE_NAME};

/// Where VPP's binary API socket lives.
///
/// Under packetframe's own runtime dir, not `/run/vpp`, so a
/// distro-packaged `vpp.service` (which UniFi's install leaves masked but
/// present) cannot collide with the instance this module supervises.
pub const API_SOCKET: &str = "/run/packetframe/vpp/api.sock";

/// The rendered startup.conf. Regenerated on every attach — it is
/// derived entirely from config, and VPP reads it once at start.
pub const STARTUP_CONF: &str = "/run/packetframe/vpp/startup.conf";

/// The default VPP binary, overridable with `vpp-binary` in config.
pub const DEFAULT_VPP_BINARY: &str = "/usr/bin/vpp";

/// Host paths the sequence touches, all injectable.
#[derive(Debug, Clone)]
pub struct AttachPaths {
    pub sys: SysPaths,
    /// `/sys/devices/system/cpu`, for the worker placement.
    pub sysfs_cpu: PathBuf,
    /// `/proc/irq`, for the NIC-IRQ/worker-core overlap check.
    pub proc_irq: PathBuf,
    /// `/sys/class/iommu`, for the IOMMU-isolation refusal.
    pub sysfs_iommu_class: PathBuf,
    pub api_socket: PathBuf,
    pub startup_conf: PathBuf,
}

impl AttachPaths {
    pub fn live(state_dir: impl Into<PathBuf>, hugepage_bytes: u64) -> Self {
        Self {
            sys: SysPaths::live(state_dir, hugepage_bytes),
            sysfs_cpu: PathBuf::from(cores::SYSFS_CPU),
            proc_irq: PathBuf::from("/proc/irq"),
            sysfs_iommu_class: PathBuf::from("/sys/class/iommu"),
            api_socket: PathBuf::from(API_SOCKET),
            startup_conf: PathBuf::from(STARTUP_CONF),
        }
    }
}

/// What a successful bring-up produced, for the module to hold.
pub struct Attached {
    pub service: SupervisionService,
    /// The core map that was rendered, so the operator can move PF IRQs
    /// off it — on the reference NIC every CPU carries an rx-queue IRQ,
    /// so this is not optional work. Logged at attach for that reason.
    pub cores: cores::CoreMap,
    /// How the resources were obtained, and whether a running VPP was
    /// adopted. `packetframe status` reads differently for an adopted
    /// dataplane: it may already be forwarding.
    pub acquired: Acquired,
    pub adopted_process: bool,
    /// The steering inputs the supervision loop is holding, when this
    /// module knows them: what attach built the runtime with, then the
    /// last request `reconfigure` saw succeed. `None` after any failed
    /// request — see [`crate::service::ResendVerdict`] for why a failure
    /// leaves the held target unknown.
    pub held_steering: Option<crate::SteeringInputs>,
    /// Where the control-plane threads should run, for the module to
    /// publish once the attach has succeeded. `None` when the interrupt
    /// layout could not be read (already warned).
    pub control_plane: Option<ControlPlane>,
    /// The `drift-accept6` set the supervision loop reads, for
    /// `reconfigure` to publish reloads into directly
    /// ([`crate::drift::DriftAccepts6`]).
    pub drift_accepts6: Arc<crate::drift::DriftAccepts6>,
    /// The `unresolvable-accept6` set, likewise
    /// ([`crate::engine::UnresolvableAccepts6`]).
    pub unresolvable_accepts6: Arc<crate::engine::UnresolvableAccepts6>,
    /// The `mss-clamp vlan` set, likewise ([`crate::mss_clamp::MssClamps`]).
    pub mss_clamps: Arc<crate::mss_clamp::MssClamps>,
    /// The VPP sampler's directory as attach left it: the `sampler-dir`
    /// row.
    pub sampler_dir: crate::sampler::SamplerDir,
}

/// The MACs this member holds: its own PF address as **primary**, plus
/// the bridge master's as a **secondary acceptance** address when the
/// port is enslaved.
///
/// Two hardware windows produced this split, and both halves are
/// load-bearing:
///
/// - **The secondary is why frames route.** Hosts address their
///   gateway by the MAC ARP gave them, which on a bridge member is the
///   *bridge's*. w21 (2026-08-14): with the VF holding only eth4's own
///   `…:ca`, 7.17M subif-classified frames punted at `ethernet-input`
///   in 90 s against switch0's `…:c7`.
/// - **The primary must stay the port's own.** The primary is
///   programmed into the VF's hardware filter, so making it the
///   bridge's MAC did not merely grant acceptance — it captured
///   *delivery* of every frame addressed to the gateway. w22
///   (2026-08-14): ~300 kpps arrived on the VF **with the steering
///   lever off**, from attach onward, which voids the unsteered
///   staging state the entire rollout ladder rests on, carried traffic
///   into a FIB that had not finished converging, and blackholed the
///   trunk's undeclared VLANs. MCAM must remain the only thing that
///   diverts traffic.
///
/// A plain L3 port (the transit members, whose peers ARP the port
/// address directly) has no master and gets no secondary.
fn port_macs(sysfs_net: &Path, iface: &str) -> Result<([u8; 6], Vec<[u8; 6]>), String> {
    let own = parse_mac_file(&sysfs_net.join(iface).join("address"))?;
    let master = sysfs_net.join(iface).join("master").join("address");
    if !master.exists() {
        return Ok((own, Vec::new()));
    }
    let bridge = parse_mac_file(&master)?;
    // A bridge that took its MAC from this very port needs no second
    // entry, and adding a duplicate is a refusal on some drivers.
    if bridge == own {
        return Ok((own, Vec::new()));
    }
    tracing::info!(
        iface,
        bridge_mac = %hex_mac(&bridge),
        "bridge-member port accepts its master's MAC as a SECONDARY address — that is the \
         gateway address hosts ARP. The primary stays the port's own: on this NIC the \
         primary is a hardware filter, and moving it captures delivery even unsteered"
    );
    Ok((own, vec![bridge]))
}

/// Refuse a `loopback-address` the kernel already holds.
///
/// Is an IOMMU registered under the given `/sys/class/iommu`?
/// `Ok(Some)` carries the first entry's name (the probe's PASS detail);
/// `Ok(None)` is an empty directory; `Err` is an unreadable directory
/// or dirent — a state neither reader may take as active. Shared by
/// `bring_up`'s refusal and `probe_iommu` so the two verdicts cannot
/// drift on the same directory (review finding on #200: the inline
/// copies disagreed on an unreadable dirent).
pub(crate) fn iommu_active(dir: &Path) -> std::io::Result<Option<std::ffi::OsString>> {
    let mut entries = std::fs::read_dir(dir)?;
    match entries.next() {
        Some(Ok(e)) => Ok(Some(e.file_name())),
        Some(Err(e)) => Err(e),
        None => Ok(None),
    }
}

/// VPP's arp node answers requests targeting its loopback's address —
/// the only address it answers for — sourcing the MAC of the interface
/// the request arrived on (the kernel bridge's, on a BVI). Broadcast
/// ARP does reach it: every VF on the LMAC gets a copy. And since every
/// interface is unnumbered to the loopback, `arp_unnumbered` waives the
/// sender-subnet check, so it answers on ANY bridged VLAN — an IX VLAN
/// included — if anyone there asks. If that address is a LIVE kernel
/// address — the gateway, in the reference incident — two responders
/// fight over it and hosts learn whichever answered last. Measured on
/// the primary (w22, 2026-08-14): loop0 held 192.0.2.1, the
/// br1337 gateway, and VPP sent 105 ARP replies in 27 minutes against
/// the kernel's. The address VPP needs is *announced but unassigned*:
/// routable from outside (ICMP sourcing, PMTUD) with no other claimant
/// (no ARP war, no steered traffic terminating inside VPP).
///
/// The decision is split from the `getifaddrs` read so the refusal
/// text and the match are testable without owning the host's
/// interfaces.
pub(crate) fn loopback_collision(
    loopback: std::net::Ipv4Addr,
    owned: &[(String, std::net::Ipv4Addr)],
) -> Option<String> {
    owned
        .iter()
        .find(|(_, a)| *a == loopback)
        .map(|(ifname, _)| {
            format!(
                "`loopback-address {loopback}/32` is an address the kernel already holds (on \
             {ifname}). VPP answers ARP for its loopback's address, so sharing a live \
             kernel address starts a responder war over it — hosts learn whichever MAC \
             answered last (measured on the primary 2026-08-14, w22: 105 competing \
             replies for the gateway). Pick an announced-but-unassigned host address in \
             the same prefix instead, outside any DHCP pool"
            )
        })
}

/// Refuse a `loopback-address6` the kernel already holds, on any
/// interface.
///
/// Not the ARP war [`loopback_collision`] guards — VPP never sees an NS
/// for it, since ICMPv6 is never diverted — but a split owner: the
/// loopback's /128 is a receive entry in VPP's FIB, so diverted TCP/UDP
/// to a kernel-held address would end in VPP's local stack instead of
/// the kernel's, and a hand-back route for the router's own addresses
/// (one /128 per kernel-held global address) would collide with it. The
/// address only sources errors, so it is one the host does not use.
///
/// Split from the `getifaddrs` read so the refusal is testable without
/// owning the host's interfaces, like its v4 twin.
pub(crate) fn loopback6_collision(
    loopback: std::net::Ipv6Addr,
    owned: &[(String, std::net::Ipv6Addr, u8)],
) -> Option<String> {
    owned
        .iter()
        .find(|(_, a, _)| *a == loopback)
        .map(|(ifname, _, len)| {
            format!(
                "`loopback-address6 {loopback}` is an address the kernel already holds (on \
                 {ifname}, /{len}). VPP's loopback would answer for it too: diverted TCP/UDP \
                 to it would end in VPP instead of the kernel. It only sources VPP's ICMPv6 \
                 errors, so pick a /128 from your own global space that no host interface \
                 holds — it need not be announced on its own"
            )
        })
}

/// Every IPv4 address the kernel currently holds, with the interface
/// that holds it (for the refusal message).
///
/// Degrades OPEN on a `getifaddrs` failure: an empty list skips the
/// collision check rather than refusing every attach — a guard against
/// one specific misconfiguration must not become a new way for a
/// healthy box to fail to start.
pub(crate) fn kernel_v4_addrs() -> Vec<(String, std::net::Ipv4Addr)> {
    kernel_v4_ifaddrs()
        .into_iter()
        .map(|(name, p)| (name, p.addr))
        .collect()
}

/// Every IPv4 address the kernel holds, with its interface and prefix
/// length. Degrades open like [`kernel_v4_addrs`].
fn kernel_v4_ifaddrs() -> Vec<(String, packetframe_common::config::Ipv4Prefix)> {
    kernel_ifaddrs().map(|a| a.v4).unwrap_or_default()
}

/// Every IPv6 address the kernel holds, with its interface and prefix
/// length — [`kernel_v4_ifaddrs`]'s twin, for the v6 half of the
/// kernel-delivered classification. Degrades open the same way: an empty
/// list classifies nothing as the router's own, which leaves such routes
/// unresolvable and visible rather than hiding anything. Also the read
/// [`loopback6_collision`] checks against, at attach and in the
/// feasibility probe alike, where degrading open skips the check the way
/// [`kernel_v4_addrs`] does for the v4 loopback.
pub(crate) fn kernel_v6_ifaddrs() -> Vec<(String, std::net::Ipv6Addr, u8)> {
    kernel_ifaddrs().map(|a| a.v6).unwrap_or_default()
}

/// The kernel's addresses, both families, from one `getifaddrs` walk.
pub(crate) struct KernelIfaddrs {
    pub v4: Vec<(String, packetframe_common::config::Ipv4Prefix)>,
    pub v6: Vec<(String, std::net::Ipv6Addr, u8)>,
}

/// Every address the kernel holds, with its interface and prefix length,
/// or why `getifaddrs` failed. The attach-time readers above degrade that
/// failure open; the running daemon's re-read
/// ([`crate::topology::Topology::self_networks`]) must not, because an
/// empty table there would read as every address gone.
pub(crate) fn kernel_ifaddrs() -> Result<KernelIfaddrs, String> {
    let mut out = KernelIfaddrs {
        v4: Vec::new(),
        v6: Vec::new(),
    };
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates the list; freed below on every path
    // that saw a zero return.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return Err(format!("getifaddrs: {}", std::io::Error::last_os_error()));
    }
    let mut cur = ifap;
    while !cur.is_null() {
        // SAFETY: walking the list getifaddrs returned, until null.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_addr is non-null and points at a sockaddr for this
        // entry; only read further when the family says which.
        let family = unsafe { i32::from((*ifa.ifa_addr).sa_family) };
        if family != libc::AF_INET && family != libc::AF_INET6 {
            continue;
        }
        // SAFETY: getifaddrs names every entry with a NUL-terminated
        // string that lives as long as the list.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if family == libc::AF_INET {
            // SAFETY: AF_INET guarantees sockaddr_in layout.
            let raw = unsafe {
                (*(ifa.ifa_addr as *const libc::sockaddr_in))
                    .sin_addr
                    .s_addr
            };
            // A missing netmask reads as a host route: the narrowest
            // claim, never a wider subnet than the kernel stated.
            let prefix_len = if ifa.ifa_netmask.is_null() {
                32
            } else {
                // SAFETY: non-null, and an AF_INET entry's netmask is a
                // sockaddr_in.
                let mask = unsafe {
                    (*(ifa.ifa_netmask as *const libc::sockaddr_in))
                        .sin_addr
                        .s_addr
                };
                u32::from_be(mask).count_ones() as u8
            };
            out.v4.push((
                name,
                packetframe_common::config::Ipv4Prefix {
                    addr: std::net::Ipv4Addr::from(u32::from_be(raw)),
                    prefix_len,
                },
            ));
        } else {
            // SAFETY: AF_INET6 guarantees sockaddr_in6 layout.
            let raw = unsafe {
                (*(ifa.ifa_addr as *const libc::sockaddr_in6))
                    .sin6_addr
                    .s6_addr
            };
            // A missing netmask reads as a host route, the narrowest
            // claim — as for v4.
            let prefix_len = if ifa.ifa_netmask.is_null() {
                128
            } else {
                // SAFETY: non-null, and an AF_INET6 entry's netmask is a
                // sockaddr_in6.
                let mask = unsafe {
                    (*(ifa.ifa_netmask as *const libc::sockaddr_in6))
                        .sin6_addr
                        .s6_addr
                };
                u128::from_be_bytes(mask).count_ones() as u8
            };
            out.v6
                .push((name, std::net::Ipv6Addr::from(raw), prefix_len));
        }
    }
    // SAFETY: the list came from a successful getifaddrs.
    unsafe { libc::freeifaddrs(ifap) };
    Ok(out)
}

fn hex_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn parse_mac_file(path: &Path) -> Result<[u8; 6], String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(format!(
            "{} holds {:?}, which is not a MAC address",
            path.display(),
            text.trim()
        ));
    }
    let mut out = [0u8; 6];
    for (slot, byte) in out.iter_mut().zip(&parts) {
        *slot = u8::from_str_radix(byte, 16)
            .map_err(|_| format!("{}: {byte:?} is not a hex octet", path.display()))?;
    }
    Ok(out)
}

/// Which completeness handle the runtime should actually gate on.
///
/// A named function rather than an inline `if` because the bug it fixes
/// was an inline nothing: the directive was parsed, refused against, and
/// never consulted where it decided anything. One place, one rule,
/// testable without a NIC.
fn completeness_gate(
    cfg: &VppOffloadConfig,
    handle: Option<Arc<packetframe_common::fib::TableCompleteness>>,
) -> Option<Arc<packetframe_common::fib::TableCompleteness>> {
    if cfg.require_table_complete {
        handle
    } else {
        None
    }
}

/// One attach-log line per re-pinned IRQ.
/// Every OTHER NIC's queue IRQs off VPP's cores: the ports PacketFrame
/// does not give VPP still interrupt, and their hardirq and NET_RX
/// softirq (fast-path's xdpgeneric included) run wherever the IRQ is
/// delivered. CFS cannot preempt either, so a poll-mode worker or VPP's
/// main thread on such a core can stall for as long as the interrupt load
/// lasts. VPP aborts if a worker misses the barrier for 1 s ("worker
/// thread deadlock"), and on a box that boots into full traffic with every
/// queue IRQ spread one per core that is what a fresh load meets: the lab
/// reproduced the abort with a 3 s stall on a worker core, and found
/// eth0's queue IRQs 15, 16 and 17 delivered on VPP's main core and both
/// workers.
///
/// Warns rather than refuses, unlike the member ports' pass: an IRQ of a
/// port VPP does not own costs VPP some time, while refusing would leave
/// the box without VPP at all.
fn clear_other_nic_irqs(paths: &AttachPaths, members: &[String], vpp_cores: &[u16]) {
    let others: Vec<String> = match cores::nic_ifaces(&paths.sys.sysfs_net) {
        Ok(all) => all.into_iter().filter(|i| !members.contains(i)).collect(),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not list the host's NICs; only the member ports' queue IRQs were \
                 moved off VPP's cores"
            );
            return;
        }
    };
    if others.is_empty() {
        return;
    }
    match cores::clear_irqs_off(
        &paths.sys.sysfs_net,
        &paths.proc_irq,
        &paths.sysfs_cpu,
        &others,
        vpp_cores,
    ) {
        Ok(irqs) => {
            log_irq_moves(&irqs.moved);
            if !irqs.still.is_empty() {
                tracing::warn!(
                    cores = ?vpp_cores,
                    irqs = %irq_sample(&irqs.still),
                    "queue IRQs of ports VPP does not own still fire on VPP's cores after a \
                     re-pin; the kernel did not move delivery. Continuing: they can stall a \
                     worker, but they are not VPP's ports"
                );
            }
        }
        Err(e) => tracing::warn!(
            cores = ?vpp_cores,
            error = %e,
            "could not move other NICs' queue IRQs off VPP's cores"
        ),
    }
}

fn log_irq_moves(moved: &[cores::IrqMove]) {
    for m in moved {
        tracing::info!(
            iface = %m.iface,
            irq = m.irq,
            was = %m.was,
            now = %m.now,
            "moved a NIC queue IRQ off the cores VPP will poll"
        );
    }
}

/// Where the daemon's control-plane threads should run, as this attach
/// left the host (`cores::control_plane_cpus` has the why and the
/// measurement). Derived by [`finish`], published by the module once
/// its attach can no longer fail ([`place_control_plane`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlane {
    /// Empty when no CPU qualifies.
    pub cpus: Vec<u16>,
    /// Every CPU VPP is on, derived or observed.
    pub vpp_cores: Vec<u16>,
    /// Every CPU a NIC queue IRQ is delivered on, for the empty case's
    /// log line.
    pub irq_cpus: Vec<u16>,
}

/// Publish the control-plane set: narrow the threads onto it.
///
/// Called only after the module's attach has succeeded, never from
/// [`bring_up`]. A failed attach DEGRADES the daemon rather than ending
/// it, so placement published on the way to a failure would outlive the
/// module that justified it — the control plane squeezed onto a CPU or
/// two for the life of a daemon with no VPP (review finding). After
/// `bring_up` returns `Ok` nothing in the attach can fail, and every
/// later path that ends the module ends the process.
///
/// No config knob, deliberately: it only ever NARROWS a thread within
/// the mask it already had, onto CPUs no poller and no queue IRQ is
/// using, and it changes nothing when no such CPU exists. An operator
/// who wants it off pins the daemon elsewhere (`CPUAffinity=`), and
/// every placement then comes out disjoint and is skipped.
///
/// Never fails: every outcome is one log line.
pub fn place_control_plane(cp: &ControlPlane) {
    if cp.cpus.is_empty() {
        tracing::info!(
            vpp_cores = %cores::format_cpu_list(&cp.vpp_cores),
            irq_cpus = %cores::format_cpu_list(&cp.irq_cpus),
            "no CPU is free of NIC queue IRQs outside VPP's cores, cpu0 and the isolated \
             set; control-plane threads left where the scheduler puts them"
        );
        return;
    }
    match packetframe_common::placement::publish(&cp.cpus) {
        Ok(p) => tracing::info!(
            cpus = %cores::format_cpu_list(&cp.cpus),
            placed = p.placed,
            disjoint = p.disjoint,
            failed = %p.failed.join("; "),
            "control-plane threads placed off NIC queue IRQs and VPP's cores"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "could not place the control-plane threads; left where the scheduler puts them"
        ),
    }
}

/// Up to eight conflicts, for an error or warning line.
fn irq_sample(conflicts: &[cores::IrqConflict]) -> String {
    let mut s: Vec<String> = conflicts
        .iter()
        .take(8)
        .map(|c| format!("{} irq {} -> cpu {:?}", c.iface, c.irq, c.cpus))
        .collect();
    if conflicts.len() > 8 {
        s.push("...".into());
    }
    s.join(", ")
}

/// Acquire, render, adopt-or-arm, and start supervising.
///
/// On any failure after acquisition, everything acquired is released
/// before returning — a failed attach must leave the box as it found it,
/// or say precisely what it could not hand back.
///
/// `sampler_ports` is flow export's handle, `Some` when it is configured:
/// VPP's sampler is then its to drive (`crate::sampler`).
#[allow(clippy::too_many_arguments)]
pub fn bring_up(
    cfg: &VppOffloadConfig,
    paths: &AttachPaths,
    source: Box<dyn RouteSource + Send + Sync>,
    allowlist: &[packetframe_common::fib::IpPrefix],
    completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
    feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
    sampler_ports: Option<Arc<packetframe_common::sampler_ports::VppSamplerPorts>>,
    budget: &McamBudget,
    local_routes: &[crate::LocalRoute],
    ix_nets: Option<Arc<packetframe_common::fib::SharedPrefixes>>,
) -> Result<Attached, String> {
    bring_up_waiting(
        cfg,
        paths,
        source,
        allowlist,
        completeness,
        feed_session,
        sampler_ports,
        budget,
        local_routes,
        ix_nets,
        &[],
        Box::new(crate::port_wait::NoPorts),
    )
}

/// [`bring_up`] with the member ports that are administratively down
/// (`waiting`: planned without, and left alone by the steering) and the
/// module side the supervision loop's port watch plans them in through
/// when they come up ([`crate::port_wait`]).
#[allow(clippy::too_many_arguments)]
pub fn bring_up_waiting(
    cfg: &VppOffloadConfig,
    paths: &AttachPaths,
    source: Box<dyn RouteSource + Send + Sync>,
    allowlist: &[packetframe_common::fib::IpPrefix],
    completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
    feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
    sampler_ports: Option<Arc<packetframe_common::sampler_ports::VppSamplerPorts>>,
    budget: &McamBudget,
    local_routes: &[crate::LocalRoute],
    ix_nets: Option<Arc<packetframe_common::fib::SharedPrefixes>>,
    waiting: &[String],
    ports_service: Box<dyn crate::port_wait::PortService + Send>,
) -> Result<Attached, String> {
    // A core fence a previous daemon left, set while its VPP loaded and
    // never let go (it died, or was killed, first): released before
    // anything else, refusals included, so a box never keeps its other
    // userland off cores no VPP is loading on (`crate::fence`).
    #[cfg(target_os = "linux")]
    crate::fence::release_stale_live(&paths.sys.state_dir);
    // `require-table-complete on` with nothing publishing completeness
    // is refused at attach rather than discovered at the first canary
    // step. The gate would never pass — every steer would be declined
    // with "no check has run yet" — and the operator would be debugging
    // a rollout that cannot proceed instead of reading this once.
    if cfg.require_table_complete && completeness.is_none() {
        return Err(
            "`require-table-complete on` (the default), but nothing is publishing route \
             completeness — module fast-path has no `integrity-authority` naming a \
             daemon to ask (`birdc`, or `frr upstream <ip>` on an FRR-fed box). \
             Steering would be refused forever. Either name an authority, or set \
             `require-table-complete off` and own the judgement yourself (see the canary \
             ladder in docs/runbooks/vpp-offload.md)"
                .into(),
        );
    }
    // `off` means off.
    //
    // The loader builds a completeness handle whenever both modules are
    // configured and hands it over unconditionally — it has no view of
    // this directive. So dropping it HERE is the only thing that makes
    // `require-table-complete off` mean anything. Without this the
    // directive was read, validated against above, and then ignored: the
    // gate ran on every deployment, including the ones that set it off
    // precisely because they have no authority worth comparing to.
    let completeness = completeness_gate(cfg, completeness);

    // --- Everything pure first. A config that cannot work must cost no
    // sysfs writes; the alternative is a rollback path exercised by
    // ordinary operator typos.
    //
    // Zero ports is refused rather than treated as a no-op attach.
    // `Module::load` already rejects it, but this is reachable directly,
    // and the result would be a supervised VPP with no interfaces: every
    // route unresolvable, every verify sampling an empty pool, and
    // membership — which is all-or-nothing across the forwarding domain —
    // vacuously satisfied.
    if cfg.ports.is_empty() {
        return Err("no `port` lines; there is no forwarding domain to bring up".into());
    }
    // Steering is real now, so `steer on` is planned rather than
    // refused — but the plan is built HERE, in the pure phase, because
    // an allowlist that cannot be steered is a config error and must
    // cost nothing to discover. `RuleSet::plan` refuses an allowlist
    // that overruns the MCAM budget rather than truncating it: a
    // partially steered port divides traffic between the two forwarding
    // tiers along a line nobody chose.
    //
    // Built only when something steers, for the same reason
    // `steering_target` does it that way: `plan` refuses an allowlist
    // that overruns the budget, and the budget is now the NIC's real 16
    // slots rather than an imagined 512. Planning unconditionally would
    // make an allowlist of more than eight v4 prefixes refuse to *attach*
    // — on a config whose ports are all `steer off`, where no rule would
    // ever be installed and the refusal decides nothing.
    let wants_steer = cfg.ports.iter().any(|(_, _, steer, _, _)| *steer);
    if wants_steer {
        // An allowlist with nothing steerable in it is a config error,
        // and settling that needs no NIC — so it is settled BEFORE the
        // table query. Otherwise the operator's answer is whatever the
        // ioctl said (on a down port, `EOPNOTSUPP`), which names the
        // wrong problem entirely. Per port: a `v6-divert` port has
        // something to divert whatever the allowlist holds.
        let steerable = crate::steer::steerable_count(allowlist);
        let idle: Vec<&str> = cfg
            .ports
            .iter()
            .filter(|(iface, _, steer, _, _)| *steer && !cfg.diverts_v6(iface))
            .map(|(iface, _, _, _, _)| iface.as_str())
            .collect();
        if steerable == 0 && !idle.is_empty() {
            return Err(format!(
                "port(s) {idle:?} are configured `steer on`, but the allowlist produces no \
                 steerable rules for them ({} IPv6 prefix(es) skipped — `ip6` ntuple cannot \
                 match a v6 address on this NIC) and they have no `v6-divert`. Steering \
                 would divert nothing while reporting Healthy; set the ports `steer off` or \
                 give fast-path a v4 `allow-prefix`",
                allowlist.len() - steerable
            ));
        }
    }

    // Only the ports the operator asked to steer. `steer off` is the
    // designed staging state and the rollback landing zone, so a port
    // left off must get no rules at all — not rules that happen to be
    // unused. VF 0 because `acquire` creates exactly one per PF and
    // reads it back through `virtfn0`. Planned by `plan_targets`, the
    // derivation reconfigure uses too, so attach and reload cannot
    // disagree about what fits — each divert rule scoped to the MACs the
    // router receives on for that port.
    let steer_targets = crate::plan_targets(
        cfg,
        allowlist,
        budget,
        &|port: &str| {
            crate::topology::kernel_receive_macs_in(
                &paths.sys.sysfs_net,
                &paths.sys.vlan_config,
                port,
            )
        },
        &crate::topology::kernel_tagged_vlans,
        waiting,
    )?;
    // Every member port, unfiltered, so removal can attribute a
    // location's occupant on a port this config leaves unsteered. That
    // is not a hypothetical: a restart whose config turned a port off
    // adopts that port's rules from the state file, and the filtered
    // list above cannot say which VF they would have to name to be ours
    // — so removal would delete whatever sat there, on the rollback
    // path, where getting traffic off the port is the entire point.
    let member_ports: Vec<(String, u32)> = cfg
        .ports
        .iter()
        .map(|(iface, _, _, _, _)| (iface.clone(), 0u32))
        .collect();
    // Can steering divert anything, or only allowlisted destinations?
    // Derived from CONFIG rather than from the lever, so the answer
    // does not change under an operator turning a port on: if every
    // port this config could ever steer matches on dst, a path
    // outside the allowlist can never enter VPP and demanding an
    // exemption slot for it would spend a scarce resource on nothing.
    // Any src (or `both`) port anywhere means any destination is
    // reachable — the conservative default, including when the config
    // declares no direction at all. The same holds for whether the IPv6
    // half runs: `v6-divert` on any port line, lever or not
    // ([`crate::drift::DriftScope::scans_v6`]).
    //
    // Exactly what the runtime is built with below — the target, the
    // engine's and the watcher's exemptions, the watcher's scope — so the
    // first reload can tell whether it changes any of it.
    let held_steering = crate::SteeringInputs {
        targets: steer_targets.clone(),
        scope: crate::drift::DriftScope::from_config(cfg, allowlist),
        want_steer: wants_steer,
    };
    // Ports administratively down at start: out of the steering's hands
    // until the loop's watch sees them come up ([`crate::port_wait`]).
    let waiting_to_steer: Vec<String> = cfg
        .ports
        .iter()
        .filter(|p| p.2 && waiting.contains(&p.0))
        .map(|p| p.0.clone())
        .collect();
    let steering = NtupleSteering::new(member_ports.clone(), steer_targets)
        .with_out_of_service(waiting, &waiting_to_steer);
    let port_watch_inputs = (
        ports_service,
        cfg.clone(),
        member_ports
            .iter()
            .map(|(i, _)| i.clone())
            .collect::<Vec<String>>(),
        waiting.to_vec(),
    );

    let workers = cfg.total_workers();
    let sizing = startup_conf::derive_sizing(cfg.expected_routes, workers, cfg.v6)?;
    let core_map = cores::derive_from_sysfs(&paths.sysfs_cpu, workers)?;

    // NIC queue IRQs must not fire on the cores VPP is about to burn.
    // This used to be an advice line in the attach log ("move PF IRQ
    // affinity off the worker cores") — printed and unenforced on the
    // first primary attach (2026-08-13), where six poll-mode workers
    // landed on CPUs carrying production rx-queue IRQs: load ~10,
    // management ssh dropped, birdc past its budget, and VPP itself
    // starved into a supervisor restart loop.
    //
    // Then it became a refusal with the fix spelled out for an operator
    // to apply by hand. That was the right invariant and the wrong
    // owner: on the fleet a hand-written affinity is gone at the next
    // reboot, provision cycle or ring resize, so the refusal fired after
    // every one of them — fifteen times under systemd auto-restart on the
    // primary after a ring resize (2026-08-14). So the module applies the
    // fix itself and keeps the refusal for the case it cannot fix: a
    // kernel that does not deliver where it was told.
    //
    // No longer strictly a pure phase: this writes `smp_affinity_list`
    // before later checks that may still refuse. That is acceptable
    // because the write is harmless whether or not VPP then starts — it
    // only keeps IRQs off CPUs a poll-mode thread would take — and it is
    // idempotent across retries. It writes nothing else.
    let member_ifaces: Vec<String> = cfg.ports.iter().map(|(i, _, _, _, _)| i.clone()).collect();
    let mut vpp_cores = vec![core_map.main];
    vpp_cores.extend(&core_map.workers);
    let irqs = cores::clear_irqs_off(
        &paths.sys.sysfs_net,
        &paths.proc_irq,
        &paths.sysfs_cpu,
        &member_ifaces,
        &vpp_cores,
    )?;
    log_irq_moves(&irqs.moved);
    // The written mask is permission; where the IRQ fires is the fact.
    // `clear_irqs_off` re-read it rather than trusting the write.
    if !irqs.still.is_empty() {
        let still = &irqs.still;
        return Err(format!(
            "{} NIC queue IRQ(s) still fire on the cores derived for VPP (main {}, \
             workers {:?}) after packetframe re-pinned them onto {}: {}. The kernel \
             accepted the new mask but did not move delivery, so the IRQ is \
             probably kernel-managed or pinned by its driver. Six hot pollers sharing \
             CPUs with production rx-queue IRQs is how the first primary attach \
             starved the box into a restart loop, so attach refuses \
             (docs/runbooks/vpp-offload.md, \"IRQ affinity before attach\")",
            still.len(),
            core_map.main,
            core_map.workers,
            cores::format_cpu_list(&irqs.safe),
            irq_sample(still),
        ));
    }
    clear_other_nic_irqs(paths, &member_ifaces, &vpp_cores);

    // VFIO must be IOMMU-isolated. With no active IOMMU the vfio-pci
    // bind either fails outright (no viable iommu_group) or — with the
    // kernel's unsafe no-iommu escape hatch enabled — binds with no
    // DMA isolation at all. The `vpp.iommu` probe has always said this
    // module refuses the latter; until a review finding on #200 nothing
    // on the attach path read the fact, so the refusal was
    // documentation. Still the pure phase: a box that cannot isolate
    // DMA must cost no sysfs writes.
    if !matches!(iommu_active(&paths.sysfs_iommu_class), Ok(Some(_))) {
        return Err(format!(
            "no active IOMMU ({} is empty or unreadable): VFIO would bind without DMA \
             isolation (no-iommu), which this module refuses — check firmware/boot \
             config for the SMMU; `packetframe feasibility` reports this as `vpp.iommu`",
            paths.sysfs_iommu_class.display()
        ));
    }

    let hugepage_bytes = paths.sys.hugepage_bytes;
    if hugepage_bytes == 0 {
        return Err(
            "the default hugepage size could not be read from /proc/meminfo; VPP cannot be \
             sized without it (run `packetframe feasibility` for the platform state)"
                .into(),
        );
    }
    let pages = match cfg.hugepages {
        Some(p) => {
            // Also checked at load; re-checked here because `bring_up`
            // is reachable without it and the failure it prevents is a
            // cryptic VPP init abort.
            startup_conf::check_hugepage_budget(&sizing, p, hugepage_bytes)?;
            p
        }
        None => u32::try_from(sizing.total_bytes.div_ceil(hugepage_bytes)).map_err(|_| {
            format!(
                "derived hugepage count for {} routes does not fit in u32; \
                                  lower `expected-routes`",
                cfg.expected_routes
            )
        })?,
    };

    let vpp_binary = PathBuf::from(
        cfg.vpp_binary
            .clone()
            .unwrap_or_else(|| DEFAULT_VPP_BINARY.to_string()),
    );
    // Checked before acquiring rather than discovered by the loop's
    // first `Start`. A missing binary is a permanent condition, and the
    // supervisor's answer to a failed spawn is backoff-and-retry — so
    // without this, a typo'd `vpp-binary` becomes an attach that
    // "succeeds", holds VFs and hugepages, and retries forever.
    binary_runnable(&vpp_binary)?;

    // --- The first mutation.
    let ports: Vec<(String, u16)> = cfg
        .ports
        .iter()
        .map(|(iface, cores, _, _, _)| (iface.clone(), *cores))
        .collect();
    // Mandatory, and checked in the pure phase so a config that cannot
    // forward costs no VF and no hugepage reservation.
    // `Config::validate_vpp_offload` refuses it at load; this is the
    // guard for callers that reach `bring_up` directly.
    let Some(loopback) = cfg.loopback_address else {
        return Err(
            "no `loopback-address`; member ports are unnumbered to a loopback and forward \
             nothing without one — while reporting healthy, because the FIB stays correct \
             and every packet dies at `ip4-not-enabled`"
                .into(),
        );
    };
    if let Some(err) = loopback_collision(loopback.addr, &kernel_v4_addrs()) {
        return Err(err);
    }
    if let Some(err) = cfg
        .loopback_address6
        .and_then(|a| loopback6_collision(a, &kernel_v6_ifaddrs()))
    {
        return Err(err);
    }

    let (state, acquired) = acquire::acquire(
        &paths.sys,
        &ports,
        pages,
        cfg.expected_routes,
        &cfg.restart_only(),
    )?;

    // The VPP sampler's directory, before VPP can start. Never fatal
    // (`crate::sampler`); a mount it makes is recorded before this
    // returns, so the rollback below and every later release unmount it.
    #[cfg(target_os = "linux")]
    let sampler_dir = crate::sampler::prepare_recorded(
        &paths.sys.sampler_dir,
        startup_conf::thread_count(sizing.workers) as usize,
        &paths.sys.state_dir,
        // Flow export, configured, takes over a `desired.conf` left
        // behind.
        sampler_ports.is_some(),
    );
    #[cfg(not(target_os = "linux"))]
    let sampler_dir = crate::sampler::SamplerDir::Unavailable("Linux only".into());
    match &sampler_dir {
        crate::sampler::SamplerDir::Ready { bytes, owned, .. } => tracing::info!(
            dir = %paths.sys.sampler_dir.display(),
            kib = bytes >> 10,
            owned,
            "VPP sampler directory ready"
        ),
        crate::sampler::SamplerDir::Unavailable(why) => tracing::warn!(
            dir = %paths.sys.sampler_dir.display(),
            reason = %why,
            "VPP sampler directory unavailable: VPP forwards as usual but cannot sample"
        ),
    }

    // From here, every failure releases. `?` would return holding VFs
    // and a hugepage reservation that only the state file knows about —
    // recoverable by `detach --all`, but an attach that leaves the box
    // changed after reporting failure is how leaks become normal.
    // The vlans each member's steered ingress arrives tagged with —
    // config, not acquisition state, so it rides beside `state` rather
    // than inside it.
    //
    // A `vlans all` trunk takes the tagged VLANs the kernel bridge
    // carries on it right now; the engine adds any that appear later.
    // Unreadable is not fatal: the trunk starts with no subifs and the
    // runtime reconcile fills them in once the kernel answers.
    #[cfg(target_os = "linux")]
    let kernel_vlans = if cfg.trunk_ports.is_empty() {
        crate::topology::PortVlans::default()
    } else {
        match crate::fdb::dump_port_vlans() {
            Ok(entries) => crate::topology::PortVlans::from_entries(
                entries.into_iter().map(|e| (e.port, e.vid, e.untagged)),
            ),
            Err(e) => {
                tracing::warn!(error = %e, "bridge port VLANs unreadable at attach; `vlans all` trunks start without subifs");
                crate::topology::PortVlans::default()
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let kernel_vlans = crate::topology::PortVlans::default();
    let port_vlans: Vec<(String, Vec<u16>)> = cfg
        .ports
        .iter()
        .map(|(iface, _, _, vlans, _)| {
            let vlans = if cfg.trunk_ports.contains(iface) {
                kernel_vlans.tagged(iface)
            } else {
                vlans.clone()
            };
            (iface.clone(), vlans)
        })
        .collect();
    match finish(
        paths,
        source,
        &sizing,
        &core_map,
        state.clone(),
        acquired,
        &vpp_binary,
        steering,
        completeness,
        feed_session,
        sampler_ports,
        loopback,
        cfg.loopback_address6,
        &port_vlans,
        &cfg.trunk_ports,
        local_routes,
        &cfg.steer_exempts,
        held_steering,
        cfg.families(),
        Arc::new(crate::drift::DriftAccepts6::new(cfg.drift_accepts6.clone())),
        Arc::new(crate::engine::UnresolvableAccepts6::new(
            cfg.unresolvable_accepts6.clone(),
        )),
        Arc::new(crate::mss_clamp::MssClamps::new(cfg.mss_clamps.clone())),
        sampler_dir,
        cfg.steer_at_start,
        cfg.steer_inbound_first,
        cfg.dead_queue_avoid,
        // `unresolvable-ix block` is no exchange LAN at all: nothing can
        // then wait aside, and every unresolvable route blocks.
        ix_nets.filter(|_| cfg.unresolvable_ix_withhold),
        port_watch_inputs,
    ) {
        Ok(attached) => Ok(attached),
        // A supervision panic is the one failure that must NOT roll back.
        //
        // NOT covered by a test, and the reason is structural: the window
        // only opens once a process exists, i.e. after an adoption or a
        // successful spawn. On the fresh path the spawn is the first thing
        // that can fail, so nothing walks the route source inside `start`
        // and the panic cannot be provoked; adoption needs a live VPP. It
        // belongs with the failover drills. The guard is one comparison and
        // its absence risks memory corruption, so it ships unproven rather
        // than not at all.
        //
        // Everything else here failed before any process could exist, so
        // releasing is right. But a panic inside `SupervisionService::start`
        // may have unwound with a VPP already adopted or spawned — the
        // handle is dropped by the unwind without terminating the process —
        // and releasing then unbinds a VF that a live VPP can still DMA
        // through. That is the hazard `Disposition::MustLeak` exists to
        // avoid, arriving by a different route. A leaked VF is a line in
        // `packetframe status`; memory corruption is not.
        Err(e) if crate::service::may_hold_resources(&e) => Err(format!(
            "{e} The acquired VF(s) and hugepage reservation were deliberately NOT released \
             for that reason; the state file still records them, so `packetframe detach \
             --all` can release them once VPP is confirmed gone."
        )),
        Err(e) => Err(match acquire::release(&paths.sys, state) {
            Ok(()) => format!("{e}; everything acquired was released"),
            Err(re) => format!(
                "{e}; AND the rollback did not complete: {re} — run `packetframe detach --all`"
            ),
        }),
    }
}

/// Whether `vpp_binary` can be spawned: it exists, and is executable
/// on its mount. Checked before attach's first mutation and before an
/// operator restart stops the running VPP (`packetframe vpp restart`).
pub(crate) fn binary_runnable(vpp_binary: &Path) -> Result<(), String> {
    if !vpp_binary.is_file() {
        return Err(format!(
            "VPP binary {} does not exist; set `vpp-binary <path>` or install the pinned \
             VPP package",
            vpp_binary.display()
        ));
    }
    // Existing is not enough: `is_file()` says nothing about the execute
    // bit or the mount it sits on. A `chmod -x` binary, or one dropped
    // somewhere mounted `noexec` (which is how UniFi OS mounts `/tmp` —
    // the obvious place to park a hand-built VPP), fails at execve with
    // EACCES. That would be discovered by the loop's first `Start`, i.e.
    // one step too late: it is permanent, the supervisor answers a failed
    // spawn with backoff-and-retry, and so attach would report success
    // and hold the VFs and hugepages forever — the exact outcome the
    // existence check above exists to prevent, arriving one stat later.
    if let Err(e) = check_executable(vpp_binary) {
        return Err(format!(
            "VPP binary {} is not executable ({e}); `chmod +x` it, or move it off a \
             `noexec` mount (`/tmp` is one on UniFi OS)",
            vpp_binary.display()
        ));
    }
    Ok(())
}

/// Can this process actually `execve` `path`?
///
/// `access(2)` rather than the mode bits, because the mode bits are only
/// half the question: the kernel's `do_faccessat` checks `path_noexec()`
/// for `X_OK` on a regular file, so this is the one call that answers for
/// the permission *and* the mount. Real-uid semantics (`access`, not
/// `faccessat(AT_EACCESS)`) — packetframe is not setuid, so the two
/// coincide, and it keeps libc out of its AT_EACCESS emulation paths.
pub(crate) fn check_executable(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `c` is NUL-terminated and outlives the call, which does not
    // retain it.
    if unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The part that runs with resources held, split out so `bring_up` has
/// exactly one rollback site.
#[allow(clippy::too_many_arguments)]
fn finish(
    paths: &AttachPaths,
    source: Box<dyn RouteSource + Send + Sync>,
    sizing: &startup_conf::Sizing,
    core_map: &cores::CoreMap,
    state: ResourceState,
    acquired: Acquired,
    vpp_binary: &Path,
    steering: NtupleSteering,
    completeness: Option<Arc<packetframe_common::fib::TableCompleteness>>,
    feed_session: Option<Arc<packetframe_common::fib::FeedSession>>,
    sampler_ports: Option<Arc<packetframe_common::sampler_ports::VppSamplerPorts>>,
    loopback: packetframe_common::config::Ipv4Prefix,
    loopback6: Option<std::net::Ipv6Addr>,
    port_vlans: &[(String, Vec<u16>)],
    trunk_ports: &[String],
    local_routes: &[crate::LocalRoute],
    steer_exempts: &[packetframe_common::config::Ipv4Prefix],
    held_steering: crate::SteeringInputs,
    families: FamilyPolicy,
    drift_accepts6: Arc<crate::drift::DriftAccepts6>,
    unresolvable_accepts6: Arc<crate::engine::UnresolvableAccepts6>,
    mss_clamps: Arc<crate::mss_clamp::MssClamps>,
    sampler_dir: crate::sampler::SamplerDir,
    steer_at_start: bool,
    steer_inbound_first: bool,
    dead_queue_avoid: bool,
    ix_nets: Option<Arc<packetframe_common::fib::SharedPrefixes>>,
    port_watch_inputs: (
        Box<dyn crate::port_wait::PortService + Send>,
        VppOffloadConfig,
        Vec<String>,
        Vec<String>,
    ),
) -> Result<Attached, String> {
    // --- startup.conf. Written before any process could read it, and
    // rewritten on every attach: it is a pure function of config, and
    // VPP consults it once at start.
    let api_socket = paths
        .api_socket
        .to_str()
        .ok_or_else(|| format!("API socket path {:?} is not UTF-8", paths.api_socket))?;
    // Where a spawned VPP's output and core go, if `state-dir` gives a
    // directory no other account can change; decided once, here, so the
    // rendered `runtime-dir` and each spawn's output file agree.
    let diagnostics_dir = crate::process::trusted_diagnostics_dir(&paths.sys.state_dir);
    let conf = startup_conf::render(
        sizing,
        &core_map.workers,
        core_map.main,
        api_socket,
        paths.sys.hugepage_bytes,
        diagnostics_dir.as_deref().and_then(|d| d.to_str()),
    );
    for dir in [paths.startup_conf.parent(), paths.api_socket.parent()]
        .into_iter()
        .flatten()
    {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    std::fs::write(&paths.startup_conf, &conf)
        .map_err(|e| format!("write {}: {e}", paths.startup_conf.display()))?;

    // --- The attach step's inputs, from what acquisition recorded. The
    // VF PCI addresses are the state file's, not re-derived: the record
    // is what release will act on, so attaching a device the record does
    // not name would be a VF nothing can hand back.
    //
    // Ports are attached in `cores::creation_order` — dedicated ports
    // first, `cores 0` last — because that order is the only placement
    // control this VPP has: the octeon driver assigns rx queues
    // round-robin as ports are created (see `cores::creation_order`).
    // Both come from the same recorded (iface, cores) list the worker
    // count `core_map` was derived for (`total_workers`).
    let recorded_cores: Vec<(&str, u16)> = state
        .ports
        .iter()
        .map(|p| (p.iface.as_str(), p.cores))
        .collect();
    // Worker N runs on the N-th CPU of `core_map.workers`, which the
    // attach log prints. Predicted, not set: nothing can set it.
    for (iface, queues) in cores::rx_placement_plan(&recorded_cores) {
        let on: Vec<String> = queues
            .iter()
            .map(|q| format!("queue {} → worker {}", q.queue_id, q.worker_id))
            .collect();
        tracing::info!(port = %iface, placement = %on.join(", "), "rx placement (VPP round-robin, creation order)");
    }
    let port_attach: Vec<PortAttach> = cores::creation_order(&recorded_cores)
        .into_iter()
        .map(|i| &state.ports[i])
        .map(|p| {
            let (pf_mac, accept_macs) = port_macs(&paths.sys.sysfs_net, &p.iface)?;
            // The kernel port's MTU, for VPP's egress check and PMTUD.
            // Unreadable leaves VPP's default rather than failing attach;
            // the engine re-reads it at every later attach.
            let mtu = crate::attach::kernel_mtu(&paths.sys.sysfs_net, &p.iface);
            Ok(PortAttach {
                mtu,
                port: p.iface.clone(),
                pci_addr: p.vf_pci.clone(),
                port_id: 0,
                // A `cores 0` port still has one queue; it is polled by
                // a shared worker rather than one of its own.
                num_rx_queues: p.cores.max(1),
                pf_mac,
                accept_macs,
                // From the config, not the state file: vlans are a
                // declaration about the port's ingress, not an acquired
                // resource, and `restart_only_delta` already pins them
                // to the config the state was acquired under.
                vlans: port_vlans
                    .iter()
                    .find(|(i, _)| *i == p.iface)
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default(),
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    // Every member port, whether or not it steers: a steered packet's
    // best path may egress any of them, so the nexthop mapping must
    // resolve all of them (plan v5, membership vs steering).
    let members: Vec<String> = state.ports.iter().map(|p| p.iface.clone()).collect();
    // The ports whose carrier the wedge budget follows (`crate::link_watch`).
    let link_members = members.clone();
    let recorded: Vec<(String, u32)> = state
        .ports
        .iter()
        .filter_map(|p| p.sw_if_index.map(|i| (p.iface.clone(), i)))
        .collect();

    // --- Adoption is an observation: is the VPP the record names still
    // alive? `adopt` verifies (pid, start_ticks, boot_id) and declines
    // on any mismatch, so a recycled PID cannot be adopted — and a
    // decline simply means we start one instead.
    // The recorded identity must be COMPLETE before adoption is attempted,
    // and an incomplete one with a pid is a refusal, not a "no process".
    //
    // This is the same defect the standalone detach had, in the startup path,
    // and it is worse here. `VppProcess::adopt` returns `Ok(None)` when it
    // cannot verify an identity — not when the process is confirmed gone — so
    // passing `boot_id: None` through and reading the refusal as "nothing
    // running" made `finish` emit `StartRequested`: a SECOND VPP on the same
    // VF and the same API socket, with the recorded pid overwritten and the
    // original orphaned holding the hardware.
    //
    // (I fixed this in the CLI and did not check this path, having audited
    // the CLI against the module's rules and not the module against itself.)
    let prior = match (state.vpp_pid, state.vpp_start_ticks, &state.vpp_boot_id) {
        (Some(pid), Some(ticks), Some(boot)) => Some((pid, ticks, boot.clone())),
        // Nothing was running when the record was last written.
        (None, _, _) => None,
        // A pid with an incomplete cookie: it can be neither identified nor
        // ruled out, so it must not be adopted, and a fresh spawn on the same
        // VF is exactly what must not happen.
        (Some(pid), ticks, boot) => {
            let missing = match (ticks, boot) {
                (None, None) => "start-time cookie and boot id",
                (None, Some(_)) => "start-time cookie",
                _ => "boot id",
            };
            return Err(format!(
                "{}: the state file records VPP pid {pid} with no {missing}, so it can \
                 neither be adopted nor ruled out. Starting a fresh VPP would put a second \
                 process on the same VF and API socket and orphan the first, so this \
                 refuses. Confirm by hand whether that process is running: if it is, \
                 `packetframe detach --all` after stopping it; if not, remove the state \
                 file.",
                crate::service::MAY_HOLD_RESOURCES
            ));
        }
    };
    let adopted: Option<VppProcess> = match prior {
        // A FAILED adoption is marked, because failing is not the same as
        // finding nothing: `adopt` declines cleanly (`Ok(None)`) when the
        // recorded process is gone, so an `Err` here means it is probably
        // still there and we could not take it over — an unreadable boot
        // id, a pidfd that would not open. Rolling back then unbinds the VF
        // underneath a VPP that is still running and still able to DMA
        // through it.
        Some((pid, ticks, boot)) => VppProcess::adopt(pid, ticks, Some(&boot)).map_err(|e| {
            format!(
                "{}: could not adopt the recorded VPP (pid {pid}): {e}. That process is \
                     probably still running and still holds its VF and hugepages.",
                crate::service::MAY_HOLD_RESOURCES
            )
        })?,
        None => None,
    };
    // The previous process's preserved route ledger, if its stop left one
    // (`ledger_record`). Consumed HERE — read and removed before anything
    // below can change VPP — whether or not it is used: its whole claim is
    // "VPP has not changed since", and from this adoption on, it will.
    // The token leaves the in-memory record with it, so this daemon's
    // first save drops it from the file too.
    //
    // Every refusal is logged and falls back to the dump path; none fails
    // the attach. Only the file's provenance and size and the identity
    // legs are checked here, where the adopted process and the state file
    // are in hand. VPP's own route counts are compared in `start_resync`,
    // which has the API.
    //
    // The size bound is the widest record this run's engine could write
    // — the same capacities it is built with below — which is the
    // writer's too: `acquire` refuses an adoption unless the VPP was
    // started under this `expected-routes`, `v6` and ports.
    let capacity = startup_conf::route_capacity(sizing);
    // The IPv6 pool: the allowance the segments were grown for under
    // `v6 on`, never touched under `v6 off` (the drainer admits no v6).
    let capacity_v6 = startup_conf::route_capacity_v6(sizing);
    let mut state = state;
    let ledger_token = state.ledger_token.take();
    let preserved = crate::ledger_record::consume_for_adoption(
        &paths.sys.state_dir,
        crate::ledger_record::max_ledger_bytes(
            capacity.saturating_add(capacity_v6),
            recorded.len(),
        ),
        adopted.as_ref().map(|p| crate::ledger_record::Adoptee {
            pid: p.pid(),
            start_ticks: p.start_ticks(),
            boot_id: state.vpp_boot_id.as_deref().unwrap_or_default(),
        }),
        ledger_token,
        &recorded,
    );
    // The daemon vacates VPP's cores here — after adoption has settled
    // WHOSE cores they are, and before the loop that will do the
    // bursting starts. The harm arrives through the scheduler, not the
    // API: a resync's mirror walk landing on the worker's core
    // preempts the poll loop, the 1024-descriptor rx ring overflows in
    // ~2 s, and the drops happen at the NIC where no VPP counter sees
    // them — a constant ~5.4 s of loss at every adopted release until
    // this existed (shadow, 2026-08-08).
    //
    // The set starts from the derived map, which is where any VPP this
    // daemon spawns — at attach or as a later supervised respawn —
    // will be placed. For an ADOPTED process it adds the cores the
    // process's pinned threads are OBSERVED on, read live from
    // /proc/<pid>/task (`cores::observed_placement`). Observed rather
    // than recorded, deliberately: the state-file placement this
    // replaces went stale along every lifecycle review examined, and
    // its upgrade guard refused the attach outright — leaving the box
    // an unsupervised VPP as its only forwarding tier, strictly worse
    // than the preemption it guarded against (shadow, 2026-08-08).
    //
    // Every partial failure warns and continues: degraded protection
    // beats a refused attach for exactly the reason above. And the
    // restriction is one-way — see `cores::restrict_daemon_from` for
    // why no path can ever want it undone.
    let mut vacate: Vec<u16> = std::iter::once(core_map.main)
        .chain(core_map.workers.iter().copied())
        .collect();
    if let Some(vpp) = &adopted {
        match cores::observed_placement(vpp.pid(), vpp.start_ticks()) {
            Ok(observed) if observed.is_empty() => tracing::warn!(
                pid = vpp.pid(),
                "the adopted VPP has no pinned threads to observe; vacating the derived \
                 map only — if its real placement differs, resync bursts may preempt its \
                 worker"
            ),
            Ok(observed) => {
                for cpu in observed {
                    if !vacate.contains(&cpu) {
                        tracing::info!(
                            cpu,
                            "the adopted VPP has a thread pinned here, outside the derived \
                             map; vacating this core too"
                        );
                        vacate.push(cpu);
                    }
                }
            }
            Err(e) => tracing::warn!(
                pid = vpp.pid(),
                error = %e,
                "could not observe the adopted VPP's placement; vacating the derived map \
                 only — if its real placement differs, resync bursts may preempt its worker"
            ),
        }
    }
    // The RVU mailbox/FLR IRQs go the other way: ONTO VPP's main core,
    // the one CPU kept free of NIC softirq (`crate::mailbox_irqs`). Left
    // on cpu0 they starve while a fresh load runs the transit load as
    // softirq there, and a starved mailbox fails buffer-pool setup for a
    // port VPP then brings up dead. Here, after adoption and before the
    // runtime spawns any VPP, so a fresh VPP opens its VFs with them in
    // place. Only onto the derived main core when that IS VPP's main: an
    // adopted VPP placed differently may run a poll-mode worker there
    // (review finding, PR #473), so its own `vpp_main` thread is looked
    // up, and until a VPP is spawned on the derived map the guard only
    // keeps the mailbox IRQs off its cores ([`crate::irq_guard`]).
    let mailbox_live = match &adopted {
        None => true,
        Some(vpp) => match cores::observed_main(vpp.pid(), vpp.start_ticks()) {
            Ok(Some(cpu)) if cpu == core_map.main => true,
            Ok(main) => {
                tracing::info!(
                    adopted_main = ?main,
                    derived_main = core_map.main,
                    "the adopted VPP's main thread is not on the derived main core; NIC \
                     mailbox IRQs are only kept off its cores until a VPP is spawned on the \
                     derived map"
                );
                false
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not find the adopted VPP's main thread; NIC mailbox IRQs are only \
                     kept off its cores until a VPP is spawned on the derived map"
                );
                false
            }
        },
    };
    if mailbox_live {
        crate::mailbox_irqs::place(&paths.proc_irq, core_map.main);
    }
    // The IRQ pass before acquisition knew only the derived map, so an
    // adopted VPP observed on other cores can still share them with NIC
    // delivery — and that pass may even have moved an IRQ ONTO one. Run
    // it again against everything VPP is actually on (review finding,
    // PR #238).
    //
    // Warns rather than refuses, for the reason the vacate above does:
    // this is after adoption, and refusing now would leave the adopted
    // VPP unsupervised as the box's only forwarding tier — strictly
    // worse than a poller contending with an interrupt.
    let observed_extra = vacate
        .iter()
        .any(|c| *c != core_map.main && !core_map.workers.contains(c));
    if observed_extra {
        let ifaces: Vec<String> = port_vlans.iter().map(|(i, _)| i.clone()).collect();
        clear_other_nic_irqs(paths, &ifaces, &vacate);
        match cores::clear_irqs_off(
            &paths.sys.sysfs_net,
            &paths.proc_irq,
            &paths.sysfs_cpu,
            &ifaces,
            &vacate,
        ) {
            Ok(irqs) => {
                log_irq_moves(&irqs.moved);
                if !irqs.still.is_empty() {
                    tracing::warn!(
                        cores = ?vacate,
                        irqs = %irq_sample(&irqs.still),
                        "NIC queue IRQs still fire on the adopted VPP's cores after a \
                         re-pin; the kernel did not move delivery. Continuing, because \
                         refusing now would leave that VPP unsupervised"
                    );
                }
            }
            Err(e) => tracing::warn!(
                cores = ?vacate,
                error = %e,
                "could not move NIC queue IRQs off the adopted VPP's observed cores; \
                 its pollers may contend with interrupt delivery"
            ),
        }
    }
    vacate.sort_unstable();
    // Asked before the restriction below takes VPP's cores away: the
    // sending thread borrows VPP's main core for a fresh load only where
    // the daemon's own policy allowed it (`fence::CoreFence::with_sender_core`).
    let sender_may_use_main = cores::calling_thread_allows(core_map.main);
    match cores::restrict_daemon_from(&vacate) {
        // `0` is NOT success: no mask changed, so the daemon is still
        // free to run on VPP's cores. Logging it as a restriction would
        // be the claim-because-requested shape this module exists to
        // avoid — say plainly that it did not happen.
        Ok(0) => tracing::warn!(
            vacated = ?vacate,
            "no daemon thread accepted an affinity change; the daemon can still be \
             scheduled onto VPP's cores and resync bursts may preempt the worker"
        ),
        Ok(threads) => tracing::info!(
            threads,
            vacated = ?vacate,
            "daemon threads restricted away from VPP's cores"
        ),
        Err(e) => tracing::warn!(
            error = %e,
            "could not restrict the daemon off VPP's cores; expect loss during \
             resync bursts if they share a core with a worker"
        ),
    }
    // Where the control-plane threads should go — read after both IRQ
    // passes, so the interrupt layout is the one this attach produced.
    // Only derived here: publishing waits for the attach to succeed
    // (`place_control_plane`).
    let control_plane = match cores::derive_control_plane(
        &paths.sys.sysfs_net,
        &paths.proc_irq,
        &paths.sysfs_cpu,
        &vacate,
    ) {
        Ok((cpus, irq_cpus)) => Some(ControlPlane {
            cpus,
            vpp_cores: vacate.clone(),
            irq_cpus,
        }),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "could not read the interrupt layout; control-plane threads will be left \
                 where the scheduler puts them"
            );
            None
        }
    };
    // Whether that VPP is diverting traffic right now. From the recorded
    // steering rules, because that is the only durable evidence — and
    // getting it wrong in the `false` direction would run the resync on
    // the relaxed 10 s socket budget while packets are on VPP, defeating
    // the published ≤2 s wedge bound.
    let steered = !state.steer_rules.is_empty();
    // The CONFIG's answer, captured before `steering` moves into the
    // runtime. Inherited rules say what the NIC holds; only this says
    // what the operator asked for.
    let config_wants_steer = {
        use crate::runtime::Steering as _;
        steering.configured_ports() > 0
    };
    // `steer-at-start on` with a port at `steer on`: the want is recorded
    // before VPP is up, and the end of the first convergence steers once
    // every gate passes (`Event::SteerWantedAtStart`). Not after inherited
    // rules, which carry the want already when the config still asks.
    let want_from_start = steer_at_start && config_wants_steer;
    let adopted_process = adopted.is_some();

    // Take ownership of the rules the record names, so `unsteer` can
    // remove them.
    //
    // `steered` above is derived from the same field, and the two must
    // not diverge: believing traffic is diverted while holding no way to
    // undivert it is worse than either mistake alone — every teardown
    // would emit an `Unsteer` that found an empty ledger, answered `Ok`,
    // and released the VF with the rules still in the NIC.
    //
    // Rules recorded for an interface that is no longer a member port
    // are adopted TOO, deliberately. They are in the NIC either way, and
    // this object is the only thing that will ever remove them; dropping
    // them here because the config changed is how a `steer on` port
    // removed from the config keeps diverting traffic forever.
    let mut steering = steering;
    // Both halves: the locations, AND what they were installed to HOLD.
    // Without the plan a restart inherits the ledger but not the spec,
    // and the `Keep` rules — `ring_cookie` 0, indistinguishable from any
    // other kernel-delivery rule on cookie alone — become unremovable by
    // the very daemon that is now responsible for them: a `steer off`
    // after a restart would clear the diversions and leave every
    // exemption in the MCAM.
    steering.adopt_record(
        crate::resources::flatten_steer_rules(&state.steer_rules),
        state.steer_plans.clone(),
    );

    let api_socket_path = paths.api_socket.clone();
    let startup_conf_path = paths.startup_conf.clone();
    let vpp_binary = vpp_binary.to_path_buf();
    let sys = paths.sys.clone();

    // The factory runs on the loop thread because `Runtime` is `!Send`
    // (see `service`), which is also why the resource owner is built in
    // here rather than passed in: it shares one record between the
    // identity store and the release seam through an `Rc`.
    let local_routes = local_routes.to_vec();
    let trunk_ports = trunk_ports.to_vec();
    // The router's own addresses and subnets, for the connected routes
    // its routing daemon redistributes with itself as next hop. Read here
    // for the first resync; the kernel topology re-reads them while the
    // daemon runs and the engine follows (`refresh_self_networks`).
    let self_nets: Vec<packetframe_common::config::Ipv4Prefix> =
        kernel_v4_ifaddrs().into_iter().map(|(_, p)| p).collect();
    // IPv6's, read the same way, and only when VPP carries the family:
    // under `v6 off` no v6 route reaches the diff, so there is nothing
    // for them to classify.
    let self_nets6: Vec<(std::net::Ipv6Addr, u8)> = if families.carries_v6() {
        kernel_v6_ifaddrs()
            .into_iter()
            .map(|(_, a, l)| (a, l))
            .collect()
    } else {
        Vec::new()
    };
    let drift_scope = held_steering.scope.clone();
    let engine_exempts = steer_exempts.to_vec();
    // The IPv6 hand-back path's sizing and want, from the same inputs the
    // runtime starts with: the veth takes the largest member MTU, so any
    // router-owned packet a port accepted fits back through it.
    let handback_mtu = port_attach
        .iter()
        .filter_map(|p| p.mtu)
        .max()
        .unwrap_or(1500)
        .max(1500);
    let handback_wanted = crate::handback::plans_divert_v6(&held_steering.targets);
    let loop_accepts6 = drift_accepts6.clone();
    let loop_unresolvable_accepts6 = unresolvable_accepts6.clone();
    let loop_mss_clamps = mss_clamps.clone();
    // The kernel path's host side ([`crate::kernel_path::LiveKernelPath`]),
    // built on the loop thread from these: where the IRQs and counters
    // live, every CPU VPP is on (derived AND observed — the same set the
    // attach-time IRQ moves vacated), and the control-plane CPUs, which a
    // queue-0 placement takes only after every other eligible CPU
    // (`cores::plan_queue0_irqs`).
    // The core fence's inputs: where its record lives, and the cores a
    // VPP this loop SPAWNS will run on (`crate::fence`). The derived map
    // only, not `vacate`: an adopted VPP observed elsewhere is never
    // fenced for (adoption does not load fresh), and when it dies its
    // replacement takes the derived map, so its old cores would only
    // shrink what the rest of the box keeps during the load.
    let irq_guard_inputs = (
        paths.sys.sysfs_net.clone(),
        paths.proc_irq.clone(),
        paths.sysfs_cpu.clone(),
        vacate.clone(),
        core_map.main,
        mailbox_live,
    );
    let fence_inputs = (
        paths.sys.state_dir.clone(),
        std::iter::once(core_map.main)
            .chain(core_map.workers.iter().copied())
            .collect::<Vec<u16>>(),
        sender_may_use_main.then_some(core_map.main),
    );
    let kernel_path_inputs = (
        paths.sys.sysfs_net.clone(),
        paths.proc_irq.clone(),
        paths.sysfs_cpu.clone(),
        paths.sys.state_dir.clone(),
        vacate.clone(),
        control_plane
            .as_ref()
            .map(|cp| cp.cpus.clone())
            .unwrap_or_default(),
    );
    let factory: LoopFactory = Box::new(move || {
        // What VPP can egress, for the exemption tripwire: the member
        // ports, the kernel bridges `local-route` and `local-route6`
        // deliver into (each family's apart), and the VLAN and bridge
        // devices a member reaches (next hops placed per neighbour) —
        // the last recomputed by the watch on every scan,
        // since a trunk's VLANs change under a running daemon.
        // Everything else the kernel routes through is a path VPP cannot
        // take.
        let drift_port_vlans: Vec<(String, Vec<u16>)> = port_attach
            .iter()
            .map(|p| (p.port.clone(), p.vlans.clone()))
            .collect();
        let drift_trunks = trunk_ports.clone();
        // The watch that reads them is Linux-only.
        #[cfg(not(target_os = "linux"))]
        let _ = (&drift_port_vlans, &drift_trunks);
        let drift_reach = crate::drift::VppReach {
            members: members.clone(),
            // IPv4 local routes only: the scan judges the kernel's v4
            // table, and a bridge VPP delivers only v6 into (a
            // `local-route6` alone) would clear a v4 connected route out
            // of it that VPP has no attached route for.
            local_devices: local_routes
                .iter()
                .filter(|lr| !lr.prefix.is_v6())
                .map(|lr| lr.kernel_dev.clone())
                .collect(),
            // And the v6 scan's, the mirror filter: without them a
            // `local-route6` bridge's connected v6 subnet, which VPP
            // delivers, reads as a path VPP cannot take (a permanent
            // `exempt-drift-v6`). Restart-only like the v4 set, so fixed
            // for the life of the loop.
            local_devices_v6: local_routes
                .iter()
                .filter(|lr| lr.prefix.is_v6())
                .map(|lr| lr.kernel_dev.clone())
                .collect(),
            bridged_devices: Vec::new(),
        };
        let mut engine = ConvergenceEngine::new(
            api_socket_path,
            port_attach,
            members,
            capacity,
            families,
            loopback,
        )
        .with_v6_capacity(capacity_v6)
        .with_recorded_indices(recorded)
        .with_local_routes(local_routes)
        .with_trunk_ports(trunk_ports)
        .with_loopback6(loopback6)
        .with_self_networks(self_nets.clone())
        .with_self_networks_v6(self_nets6.clone())
        .with_ix_nets(
            ix_nets
                .as_ref()
                .map(|h| crate::engine::ix_nets_v4(&h.get()))
                .unwrap_or_default(),
        )
        .with_mss_clamps(loop_mss_clamps);
        engine.set_steer_exempts(engine_exempts.clone());
        // Per-neighbour placement reads the live kernel on Linux; the
        // default elsewhere treats every device as plain.
        #[cfg(target_os = "linux")]
        let engine = engine.with_topology(Box::new(crate::topology::KernelTopology::start()));
        // The IPv6 hand-back path ([`crate::handback`]), under `v6 on`
        // only: a v4-only VPP is never sent IPv6 to hand back. Built on
        // the first want, which is this target's if it diverts v6.
        let mut engine = engine;
        if families.carries_v6() {
            engine =
                engine.with_handback(Box::new(crate::handback::KernelHostSide::new(handback_mtu)));
            engine.set_handback_wanted(handback_wanted);
        }
        // Counted before the record moves into the owner: the log line
        // below needs it, and reaching for it afterwards is what the
        // borrow checker just refused.
        let inherited_rule_count: usize =
            state.steer_rules.iter().map(|(_, locs)| locs.len()).sum();
        let owner = SharedOwner::new(ResourceOwner::new(state, sys));
        // The steering learns what the ENGINE carries, from the engine —
        // not from the config flag — so a v6 diversion can never be
        // installed into a v4-only VPP however the flag is wired
        // (`NtupleSteering::families`).
        let mut steering = steering;
        steering.carry_families_of(engine.families());
        let runtime = Runtime::new(
            engine,
            source,
            Box::new(steering),
            Box::new(owner.clone()),
            Box::new(owner),
            vpp_binary,
            startup_conf_path,
        );
        if let Some(handle) = completeness {
            runtime.require_table_complete(handle);
        }
        if let Some(handle) = feed_session {
            runtime.feed_session(handle);
        }
        runtime.steer_inbound_first(steer_inbound_first);
        runtime.dead_queue_avoid(dead_queue_avoid);
        if let Some(handle) = ix_nets {
            runtime.ix_nets(handle);
        }
        if let Some(handle) = sampler_ports {
            runtime.publish_sampler_ports(handle);
        }
        runtime.drift_accepts6(loop_accepts6);
        runtime.unresolvable_accepts6(loop_unresolvable_accepts6);
        // Member ports' admin state, from the ones attach found down
        // ([`crate::port_wait`]).
        {
            let (service, cfg, ports, waiting) = port_watch_inputs;
            runtime.port_watch(crate::port_wait::PortWatch::new(
                service, cfg, ports, &waiting,
            ));
        }
        // What a VPP this loop spawns leaves behind, under `state-dir`,
        // which outlives a reboot: `crate::process::DIAG_DIR_NAME`. None
        // when attach did not trust it, and then VPP renders without it.
        if let Some(dir) = &diagnostics_dir {
            runtime.diagnostics_dir(dir.clone());
        }
        // The kernel rx-mode kick — the AllmultiKick doc in `runtime`
        // carries the w6/w8 evidence. Installed unconditionally on
        // Linux: every member VF attach needs it, and the real
        // implementation logs each kick, so its absence from an attach
        // log is itself the diagnostic.
        #[cfg(target_os = "linux")]
        runtime.rx_mode_kick(Box::new(crate::runtime::AllmultiKick));
        // The kernel path exempt traffic takes: queue-0 IRQ placement
        // while a port's keeps pin to queue 0, and the counters the
        // `kernel-path` row reports. Loads the previous daemon's
        // placement record, so a `--keep-vpp` restart restores the
        // ORIGINAL affinity on its eventual teardown.
        #[cfg(target_os = "linux")]
        {
            let (net, irq, cpu, state, vpp, avoid) = kernel_path_inputs;
            runtime.kernel_path(Box::new(crate::kernel_path::LiveKernelPath::new(
                net, irq, cpu, state, vpp, avoid,
            )));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (kernel_path_inputs, &fence_inputs, &irq_guard_inputs);
        // Other userland off VPP's cores from each spawn until VPP has its
        // table (`crate::fence`). Without a boot_id there is no record a
        // later daemon could trust, so no fence.
        // NIC queue IRQs a port re-open puts back on VPP's cores are
        // moved off again, for as long as this loop runs
        // (`crate::irq_guard`). Every core VPP is on, observed included.
        #[cfg(target_os = "linux")]
        runtime.irq_guard(
            crate::irq_guard::IrqGuard::new(
                irq_guard_inputs.0.clone(),
                irq_guard_inputs.1.clone(),
                irq_guard_inputs.2.clone(),
                irq_guard_inputs.3.clone(),
                fence_inputs.1.clone(),
            )
            .mailbox_core(irq_guard_inputs.4, irq_guard_inputs.5),
        );
        // A member port losing its link can hold VPP's API silent behind
        // the NIC's reconfiguration of it; the wedge budget follows their
        // carrier (`crate::link_watch`).
        runtime.link_watch(crate::link_watch::LinkWatch::new(
            irq_guard_inputs.0.clone(),
            link_members,
        ));
        #[cfg(target_os = "linux")]
        match crate::process::boot_id() {
            Ok(boot) => {
                let fence = crate::fence::CoreFence::new(
                    crate::fence::FencePaths::live(fence_inputs.0.clone()),
                    Box::new(crate::fence::LiveOps),
                    boot,
                    fence_inputs.1.clone(),
                );
                // The fresh load's sender onto VPP's main core while the
                // fence holds it clear (`crate::fence`, "The sender goes
                // onto VPP's main core").
                runtime.core_fence(match fence_inputs.2 {
                    Some(main) => fence.with_sender_core(main),
                    None => fence,
                })
            }
            Err(e) => tracing::warn!(
                error = %e,
                "no boot_id; a fresh VPP loads without the core fence"
            ),
        }
        // The exemption tripwire, installed whenever this box could
        // steer at all — the hole it names opens the instant a port
        // does, so an operator wants it BEFORE the canary rather than
        // after the traffic is gone.
        #[cfg(target_os = "linux")]
        runtime.drift_watch(Box::new(crate::drift::KernelDriftWatch {
            reach: drift_reach,
            port_vlans: drift_port_vlans,
            trunk_ports: drift_trunks,
            scope: drift_scope,
            // Without it the scan still runs, on the clock alone — what
            // a monitoring scan can afford to lose, unlike its findings.
            links: crate::drift::KernelLinkWatch::open()
                .map_err(|e| {
                    tracing::warn!(
                        error = %e,
                        "cannot watch link state; drift scans will not wait out link churn"
                    )
                })
                .ok(),
        }));
        // Rules from a previous process are adopted below, and the
        // config on disk may have been edited while the daemon was
        // down — an exemption added in that window would make the
        // tripwire suppress a path the inherited rule still diverts.
        // The watcher is told it cannot trust the match until a steer
        // reconciles the NIC (review finding).
        if inherited_rule_count > 0 {
            runtime.note_inherited_steering();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (drift_reach, drift_scope);
        let initial = match adopted {
            Some(p) => {
                // The API handshake MUST happen before the adoption is
                // injected, and this is the only place it can.
                //
                // `Event::Adopted` runs `AttachDevices` and `StartResync`
                // synchronously. Against an engine whose transport has never
                // connected, both return `NotConnected` → `ConvergenceFailed`
                // → `fail()` → **Kill** — so the adopted VPP, the one thing
                // preserve-on-restart exists to keep, was killed and replaced
                // by a full restart and reconvergence. That is drill (d)
                // inverted, and every adoption test in `vpp_service.rs` does
                // this handshake in its factory with a comment saying the
                // attach wiring does the same. The comment was aspirational.
                //
                // Still required now that a lost API interrupts rather than
                // fails the pipeline: the driver starts the adoptee's
                // liveness clock at the injection ON THE STRENGTH OF this
                // handshake, so an adoptee that never answered would be
                // held only until the detector called it wedged — the same
                // kill, a budget later.
                {
                    use crate::driver::Observe as _;
                    let (mut obs, _) = runtime.views();
                    if !obs.api_ready() {
                        // Do NOT kill it and do NOT release anything. VPP is
                        // running and may be forwarding steered traffic; the
                        // one thing we now know is that we cannot talk to it.
                        // Deciding to restart it is the supervisor's job on
                        // evidence, and we have none beyond a refused
                        // handshake — so this reports and leaves the box
                        // alone. `MAY_HOLD_RESOURCES` suppresses the caller's
                        // rollback, because the VF is still under a live
                        // process.
                        let detail = runtime
                            .status()
                            .api_error
                            .unwrap_or_else(|| "(no detail recorded)".into());
                        let permanent = if runtime.api_incompatible() {
                            " This is a permanent incompatibility (CRC/version skew); \
                             retrying cannot fix it."
                        } else {
                            ""
                        };
                        return Err(format!(
                            "{}: adopted VPP (pid {}) does not answer its binary API: \
                             {detail}.{permanent} It is still running and still holds its \
                             VF and hugepages — nothing was killed or released. Investigate, \
                             or `packetframe detach --all` to clear it and start fresh.",
                            crate::service::MAY_HOLD_RESOURCES,
                            p.pid()
                        ));
                    }
                }
                // Order matters and is contractual: `adopt_process`
                // first, with the same `steered`, so the engine's socket
                // deadline is already the steered one when `inject`
                // synchronously runs AttachDevices and StartResync. The
                // preserved ledger goes in before the injection for the
                // same reason: `StartResync` is where it is judged.
                if let Some(rec) = preserved {
                    runtime.seed_ledger(rec);
                }
                runtime.adopt_process(p, steered);
                if want_from_start && !steered {
                    tracing::info!(
                        "steer-at-start: an unsteered adopted VPP steers once its resync \
                         verifies and every gate passes"
                    );
                    vec![Event::Adopted { steered }, Event::SteerWantedAtStart]
                } else {
                    vec![Event::Adopted { steered }]
                }
            }
            // Nothing to hand over: VPP does not exist yet, so there is no
            // API to handshake with. The loop's `Start` spawns it and the
            // driver polls `api_ready` while `Starting`.
            //
            // But the RULES may still be there. MCAM outlives the
            // process, so a VPP that died steered leaves its rules
            // diverting allowlisted traffic into a VF with nothing
            // behind it — blackholing since the moment it died. Telling
            // the supervisor makes its own teardown ordering handle it:
            // `Unsteer` first, and if the NIC refuses, `steered` stays
            // true and the VF stays withheld. Doing the removal here
            // instead would be a second, unsupervised path to the same
            // effect, whose failures nothing would ever retry.
            None if steered => {
                // Visible, because everything that follows from it is
                // consequential and none of it is obvious: this process
                // will unsteer rules it did not install, spawn a new
                // VPP, and — if the config still asks for steering —
                // steer again once the resync verifies. Observed on the
                // shadow 2026-08-07 happening in complete silence.
                tracing::warn!(
                    rules = inherited_rule_count,
                    still_configured = config_wants_steer,
                    "MCAM rules from a previous run are still installed and the process that \
                     owned them is gone; removing them now, and restoring steering after this \
                     VPP's table verifies ONLY if the config still asks for it"
                );
                vec![
                    Event::InheritedSteering {
                        // The config's answer, not the NIC's. A
                        // deployment sitting at `steer off` must come
                        // back at `steer off`, however its last run
                        // ended.
                        still_configured: config_wants_steer,
                    },
                    Event::StartRequested,
                ]
            }
            None if want_from_start => {
                tracing::info!(
                    "steer-at-start: steering is wanted from the start; it goes in once the \
                     first convergence verifies and the completeness gate, the first-steer \
                     hold and the member checks pass"
                );
                vec![Event::SteerWantedAtStart, Event::StartRequested]
            }
            None => vec![Event::StartRequested],
        };
        Ok((Driver::new(), runtime, initial))
    });

    // `start` MUST be the last fallible step, and nothing may be added
    // after it that can fail.
    //
    // `bring_up` releases everything on any `Err` from here. Once `start`
    // has succeeded a supervision loop is running against these VFs and
    // hugepages, and a later failure would hand them back underneath it —
    // unbinding a VF while VPP may be DMAing through it. The ordering is
    // the only thing preventing that, so it is stated rather than left to
    // be noticed.
    let service = SupervisionService::start(MODULE_NAME, factory).map_err(|e| {
        // Once a process was adopted, the factory owns its handle — and a
        // failure inside `start` drops that handle without terminating the
        // process. So every error from here is resource-bearing when we
        // adopted, not just the panic that already marks itself.
        if adopted_process && !crate::service::may_hold_resources(&e) {
            format!(
                "{}: {e} (the adopted VPP is still running and still holds its VF)",
                crate::service::MAY_HOLD_RESOURCES
            )
        } else {
            e
        }
    })?;
    Ok(Attached {
        service,
        cores: core_map.clone(),
        acquired,
        adopted_process,
        held_steering: Some(held_steering),
        control_plane,
        drift_accepts6,
        unresolvable_accepts6,
        mss_clamps,
        sampler_dir,
    })
}

/// `require-table-complete off` must actually turn the gate off.
///
/// The loader hands over a completeness handle whenever both modules are
/// configured — it has no view of this directive — so the module is the
/// only thing that can honour it. Before this, the directive was parsed,
/// refused against when no publisher existed, and then ignored: the gate
/// ran on every deployment, including the ones that set it off precisely
/// because their `birdc` answers for the wrong bird. Found on the shadow,
/// where `off` was set and the steer was refused anyway.
#[cfg(test)]
mod loopback_collision_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn a_kernel_owned_address_is_refused_naming_the_interface() {
        let owned = vec![
            ("lo".to_string(), Ipv4Addr::new(127, 0, 0, 1)),
            ("br1337".to_string(), Ipv4Addr::new(192, 0, 2, 1)),
        ];
        let err = loopback_collision(Ipv4Addr::new(192, 0, 2, 1), &owned)
            .expect("the w22 config must be refused");
        assert!(err.contains("br1337"), "{err}");
        assert!(err.contains("responder war"), "{err}");
    }

    #[test]
    fn an_unassigned_address_in_the_same_prefix_passes() {
        let owned = vec![("br1337".to_string(), Ipv4Addr::new(192, 0, 2, 1))];
        assert!(loopback_collision(Ipv4Addr::new(192, 0, 2, 254), &owned).is_none());
    }

    /// `loopback-address6` on any host interface is refused, naming the
    /// interface; an address in the same /64 that nothing holds passes.
    #[test]
    fn a_kernel_owned_v6_loopback_is_refused_naming_the_interface() {
        let a = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap();
        let owned = vec![
            ("lo".to_string(), a("::1"), 128),
            ("br100".to_string(), a("fe80::2"), 64),
            ("br100".to_string(), a("2001:db8:100::1"), 64),
        ];
        let err = loopback6_collision(a("2001:db8:100::1"), &owned).expect("must refuse");
        assert!(err.contains("br100") && err.contains("/64"), "{err}");
        assert!(err.contains("kernel already holds"), "{err}");
        assert!(loopback6_collision(a("2001:db8:100::ffff"), &owned).is_none());
        // Inside a host prefix is not a collision — only the address itself.
        assert!(loopback6_collision(a("2001:db8:100::2"), &owned).is_none());
    }

    /// Every host has ::1 on its loopback interface, so this smoke-tests
    /// the v6 `getifaddrs` read the refusal and the probe share.
    #[test]
    fn the_kernel_v6_address_read_sees_the_loopback() {
        let owned = kernel_v6_ifaddrs();
        assert!(
            owned
                .iter()
                .any(|(_, a, _)| *a == std::net::Ipv6Addr::LOCALHOST),
            "getifaddrs returned {owned:?}"
        );
    }

    /// Every host has 127.0.0.1, so this smoke-tests the real
    /// `getifaddrs` read on whatever runs the suite.
    #[test]
    fn the_kernel_address_read_sees_the_loopback() {
        let owned = kernel_v4_addrs();
        assert!(
            owned.iter().any(|(_, a)| *a == Ipv4Addr::new(127, 0, 0, 1)),
            "getifaddrs returned {owned:?}"
        );
    }
}

#[cfg(test)]
mod port_mac_tests {
    use super::*;

    const OWN: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0xca];
    const BRIDGE: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0xc7];

    fn fixture(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pf-mac-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("eth4")).unwrap();
        p
    }

    fn enslaved(tag: &str, bridge: &str) -> std::path::PathBuf {
        let net = fixture(tag);
        std::fs::write(net.join("eth4/address"), "02:11:22:33:44:ca\n").unwrap();
        std::fs::create_dir_all(net.join("eth4/master")).unwrap();
        std::fs::write(net.join("eth4/master/address"), format!("{bridge}\n")).unwrap();
        net
    }

    /// Both hardware findings in one assertion, and the ORDER of the
    /// pair is the whole point.
    ///
    /// w21: hosts ARP their gateway and get the BRIDGE's MAC, so
    /// without acceptance of it, 7.17M classified frames punted in
    /// 90 s. w22: making that same address the PRIMARY moved the VF's
    /// hardware filter, and ~300 kpps arrived with steering OFF —
    /// unsteered staging silently voided. So: own address primary,
    /// bridge address accepted alongside it.
    #[test]
    fn a_bridge_member_keeps_its_own_primary_and_accepts_the_bridges() {
        let net = enslaved("master", "02:11:22:33:44:c7");
        let (primary, accept) = port_macs(&net, "eth4").unwrap();
        assert_eq!(
            primary, OWN,
            "the primary is a hardware filter — it must not move"
        );
        assert_eq!(
            accept,
            vec![BRIDGE],
            "the bridge address is accepted, not assumed"
        );
        let _ = std::fs::remove_dir_all(&net);
    }

    #[test]
    fn a_plain_l3_port_has_no_secondary() {
        let net = fixture("plain");
        std::fs::write(net.join("eth4/address"), "02:11:22:33:44:ca\n").unwrap();
        let (primary, accept) = port_macs(&net, "eth4").unwrap();
        assert_eq!(primary, OWN);
        assert!(accept.is_empty(), "no master, nothing extra to accept");
        let _ = std::fs::remove_dir_all(&net);
    }

    /// A Linux bridge usually adopts the lowest member's MAC, so the
    /// two files often hold the SAME address — adding it as a
    /// secondary would be a duplicate, which some drivers refuse.
    #[test]
    fn a_bridge_wearing_this_ports_mac_adds_nothing() {
        let net = enslaved("same", "02:11:22:33:44:ca");
        let (primary, accept) = port_macs(&net, "eth4").unwrap();
        assert_eq!(primary, OWN);
        assert!(accept.is_empty(), "same address — no second entry");
        let _ = std::fs::remove_dir_all(&net);
    }

    #[test]
    fn a_garbage_address_file_is_an_error() {
        let net = fixture("garbage");
        std::fs::write(net.join("eth4/address"), "not-a-mac\n").unwrap();
        assert!(port_macs(&net, "eth4").is_err());
        let _ = std::fs::remove_dir_all(&net);
    }
}

#[cfg(test)]
mod completeness_gate_tests {
    use super::*;

    fn cfg(require: bool) -> VppOffloadConfig {
        VppOffloadConfig {
            ports: vec![("eth1".into(), 1, false, vec![], None)],
            vpp_binary: None,
            expected_routes: 1_600_000,
            hugepages: None,
            require_table_complete: require,
            steer_at_start: false,
            steer_inbound_first: false,
            dead_queue_avoid: true,
            unresolvable_ix_withhold: true,
            steer_exempts: vec![],
            local_routes: vec![],
            local_routes6: vec![],
            steer_capacity: None,
            trunk_ports: vec![],
            v6_divert: vec![],
            steer_keeps6: vec![],
            drift_accepts6: vec![],
            unresolvable_accepts6: vec![],
            mss_clamps: vec![],
            v6: false,
            steer_direction: Default::default(),
            loopback_address6: None,
            loopback_address: Some(packetframe_common::config::Ipv4Prefix {
                addr: std::net::Ipv4Addr::new(198, 51, 100, 1),
                prefix_len: 32,
            }),
        }
    }

    #[test]
    fn off_drops_the_handle_and_on_keeps_it() {
        let handle = Arc::new(packetframe_common::fib::TableCompleteness::new());

        assert!(
            completeness_gate(&cfg(false), Some(handle.clone())).is_none(),
            "`off` must drop the handle, or the directive decides nothing"
        );
        assert!(
            completeness_gate(&cfg(true), Some(handle)).is_some(),
            "`on` must keep it"
        );
        // And nothing invents a gate that was never handed over.
        assert!(completeness_gate(&cfg(true), None).is_none());
    }
}
