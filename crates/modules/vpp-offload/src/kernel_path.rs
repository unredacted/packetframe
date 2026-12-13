//! The kernel path a steered port's EXEMPT traffic takes, and what keeps
//! it fed.
//!
//! A keep rule ([`crate::steer::RuleAction::Keep`]) hands its traffic
//! back to the PF instead of diverting it to VPP, and that traffic is no
//! longer control-plane trickle: on a production gateway the exemptions
//! cover the WAN /31s (the return path of every NAT'd flow), whole LAN
//! subnets, the IX LANs, another site's /24 and a CGNAT /10. Until 0.6.0
//! every keep delivered to PF queue 0, every port's queue-0 IRQ sat on
//! cpu0, and on 2026-10-07 that one core ran at 99% softirq while the
//! others idled — rx drops in the thousands per second, a directly
//! connected next hop losing 30% of pings, transit BGP falling on
//! hold-timer expiry, and a WAN monitor flapping the uplink, which
//! emptied conntrack and loaded the core further. Moving the queue-0
//! IRQs by hand to CPUs of their own cleared it within seconds.
//!
//! Three layers answer it, and this module holds the last two:
//!
//! 1. **RSS keeps** ([`crate::ntuple::KeepForm::Rss`]): keep traffic is
//!    spread over the PF's queues like unsteered traffic. The fix.
//! 2. **Queue-0 IRQ placement** ([`KernelPath::reconcile_queue0`]):
//!    while a port's keeps pin to queue 0 — its driver declined RSS — its
//!    queue-0 IRQ goes to a CPU of its own
//!    ([`crate::cores::plan_queue0_irqs`]), the prior affinity is
//!    recorded BEFORE the write, and it is put back when the keeps no
//!    longer need it: a steer that leaves the port on RSS or unsteered,
//!    the module's own teardown, or `packetframe detach`. The
//!    "apply, persist prior, restore" discipline of fast-path's
//!    `coalesce` directive, applied to an IRQ.
//! 3. **Visibility** ([`Meter`], [`PortReport`]): per steered port, the
//!    queue-0 and total receive frames and the PF's `rx_drops`, sampled
//!    from `ethtool -S`, exported as metrics, and a Degraded `kernel-path`
//!    row with the port named when that path is dropping.
//!
//! And one more thing it watches: **dead receive queues**
//! ([`DeadQueueWatch`]). A PF receive queue can lose its buffer pool and
//! drop every frame the NIC hashes to it, while every other queue on the
//! port works. On the reference deployment (2026-12-07) a NIC mailbox
//! stall during a fresh VPP's start left two of a LAN trunk's 18 kernel
//! queues with pools in VPP's format and no buffers. Each flow RSS hashed
//! there was lost, so about one host in nine lost its IPv6 gateway, and
//! the port's drops (about 30 a second) stayed under
//! [`DROPS_DEGRADED_PER_SEC`]. Nothing said so for six days. A fresh VPP
//! does not touch the kernel's queues; re-opening the port does. Until
//! then PacketFrame takes the dead queues out of the port's RSS spread
//! itself (`dead-queue-avoid`, [`crate::rss_avoid`]), and puts the table
//! back once the port has been re-opened.
//!
//! ## Unlike the attach-time IRQ moves
//!
//! [`crate::cores::move_irqs_off`] is deliberately never undone: the
//! mask it replaces was the kernel's default spread, and a reboot
//! re-spreads anyway. A queue-0 placement is different — it exists only
//! while a port's keeps need it, so it is restored the moment they stop.
//! It is also only as durable as the driver lets it be: the otx2 PF
//! re-applies its own affinity hint whenever it re-opens a port (a ring
//! resize, a link bounce, a provisioning push), which resets queue 0 to
//! cpu0. The `kernel-path` row shows where the IRQ is delivered now, and
//! the next steer (`packetframe reconfigure`) places it again. A record
//! whose IRQ no longer holds the CPU this module wrote is dropped on
//! restore WITHOUT a write — something else has moved it since, and
//! putting back a value from before that would undo their change.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cores::{self, Queue0Choice};
use crate::ntuple::{KeepForm, KeepVerdict};

/// The placement record under `state-dir`, beside the module's state
/// file and outliving it: a `--keep-vpp` restart leaves the keeps (and
/// so the placement) in force for the next daemon, which must restore
/// the ORIGINAL affinity on its teardown, not the one it found.
pub const RECORD_FILE: &str = "vpp-queue0-irqs.json";

/// A steered port's PF dropping at least this many frames a second is
/// the kernel path failing to keep up — the condition the `kernel-path`
/// row degrades on.
///
/// While VPP holds a member's VF the PF's `rx_drops` legitimately sits
/// near zero (the runbook's bridge-member entry: the flood the kernel
/// used to receive-and-drop goes to the VF instead), so a sustained
/// hundred a second is not background. The incident ran at 1,600 and
/// 3,900.
pub const DROPS_DEGRADED_PER_SEC: f64 = 100.0;

/// How often the kernel-path counters are read. Three ioctls per steered
/// port; the rates are averaged over this window.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(10);

/// With RSS keeps, queue 0 taking at least this share of a busy port's
/// receive is worth saying: spread over 18 queues it should sit near
/// 1/18. One elephant flow can do it legitimately, so it is said, never
/// degraded — but it is also exactly what a driver that echoes the RSS
/// flag on readback without programming the action would look like,
/// which no readback can catch.
pub const RSS_SUSPECT_SHARE: f64 = 0.5;

/// ... and "busy" means at least this many frames a second, so an idle
/// port's handful of frames cannot trip it.
pub const RSS_SUSPECT_MIN_FPS: f64 = 1_000.0;

/// At most one `kernel_path_dropping` event per port this often while
/// the condition persists; the transition back is always recorded.
pub const DROP_EVENT_EVERY: Duration = Duration::from_secs(600);

/// A receive queue is a dead-queue candidate in a window only while the
/// port takes at least this many frames a second and drops some: enough
/// traffic that RSS spreads flows over every queue, and drops for the
/// dead queue's frames to show up in.
pub const DEAD_SCREEN_MIN_FPS: f64 = 10.0;

/// How long a queue must keep taking nothing while the NIC's own count
/// of frames it dropped climbs, before [`DeadQueueWatch`] calls it dead.
pub const DEAD_QUEUE_PERSIST: Duration = Duration::from_secs(60);

/// A dead queue with no fresh evidence for this long stops being
/// reported: an operator took it out of RSS (the runbook's workaround),
/// or the flows that hashed to it ended. Taking frames again clears it
/// at once. A queue PacketFrame took out of RSS itself stays reported
/// through its record ([`crate::rss_avoid`]), not this.
pub const DEAD_EVIDENCE_TTL: Duration = Duration::from_secs(600);

/// After PacketFrame fails to take a port's dead queues out of RSS, it
/// tries again this long after, or at once when the dead set changes.
pub const AVOID_RETRY_EVERY: Duration = Duration::from_secs(600);

/// The counters one port's driver exports for its kernel receive path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueCounters {
    /// `rxq0: frames` — what receive queue 0 has taken.
    pub queue0_frames: u64,
    /// Every `rxq<N>: frames`, summed: the PF's whole receive.
    pub rx_frames: u64,
    /// `rx_drops`: frames the PF's receive dropped, port-wide (the
    /// driver keeps no per-queue drop count).
    pub rx_drops: u64,
    /// How many `rxq<N>` queues the driver reported.
    pub queues: u32,
    /// Each `rxq<N>: frames`, as `(N, frames)` in queue order.
    pub per_queue: Vec<(u32, u64)>,
}

/// [`QueueCounters`] from an `ethtool -S` listing.
///
/// The names are the otx2 driver's: `rxq<N>: frames` per receive queue
/// and `rx_drops` for the port. Queues are counted from the names, never
/// from `ethtool -l`, which this driver reports as `Combined: 0`. A
/// listing without `rxq0: frames` or `rx_drops` is another driver's, and
/// is reported as such rather than read as zero.
pub fn parse_counters(stats: &[(String, u64)]) -> Result<QueueCounters, String> {
    let mut c = QueueCounters::default();
    let (mut q0, mut drops) = (false, false);
    for (name, value) in stats {
        if name == "rx_drops" {
            c.rx_drops = *value;
            drops = true;
            continue;
        }
        let Some(rest) = name.strip_prefix("rxq") else {
            continue;
        };
        let Some((n, field)) = rest.split_once(": ") else {
            continue;
        };
        if field != "frames" {
            continue;
        }
        let Ok(n) = n.parse::<u32>() else {
            continue;
        };
        c.rx_frames = c.rx_frames.saturating_add(*value);
        c.queues += 1;
        c.per_queue.push((n, *value));
        if n == 0 {
            c.queue0_frames = *value;
            q0 = true;
        }
    }
    c.per_queue.sort_unstable();
    match (q0, drops) {
        (true, true) => Ok(c),
        (false, _) => Err("the driver exports no `rxq0: frames` statistic".into()),
        (_, false) => Err("the driver exports no `rx_drops` statistic".into()),
    }
}

/// Per-second rates over one sampling window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rates {
    pub queue0_fps: f64,
    pub rx_fps: f64,
    pub drops_ps: f64,
}

impl Rates {
    /// Queue 0's share of the PF's receive, 0..=1, or `None` with
    /// nothing received. With RSS keeps it sits near `1 / queues`; with
    /// queue-0 keeps carrying the bulk it approaches 1.
    pub fn queue0_share(&self) -> Option<f64> {
        (self.rx_fps > 0.0).then(|| (self.queue0_fps / self.rx_fps).min(1.0))
    }
}

/// One port's counter history: enough for rates.
#[derive(Debug, Default, Clone)]
pub struct Meter {
    last: Option<(Instant, QueueCounters)>,
    /// The latest window's rates; `None` until two samples exist.
    pub rates: Option<Rates>,
    /// The frames each receive queue took over the latest window, as
    /// `(queue, frames)`; empty whenever [`Self::rates`] is `None`. A
    /// queue missing from either sample, or whose count went backwards,
    /// is left out.
    pub queue_deltas: Vec<(u32, u64)>,
}

impl Meter {
    /// Take a sample. A counter that went BACKWARDS (a driver reset, a
    /// port re-created) restarts the baseline rather than producing a
    /// huge or negative rate.
    pub fn observe(&mut self, at: Instant, now: QueueCounters) -> Option<Rates> {
        let prev = self.last.replace((at, now.clone()));
        self.queue_deltas.clear();
        self.rates = prev.and_then(|(then, was)| {
            let secs = at.checked_duration_since(then)?.as_secs_f64();
            if secs <= 0.0
                || now.queue0_frames < was.queue0_frames
                || now.rx_frames < was.rx_frames
                || now.rx_drops < was.rx_drops
            {
                return None;
            }
            self.queue_deltas = now
                .per_queue
                .iter()
                .filter_map(|(q, frames)| {
                    let (_, before) = was.per_queue.iter().find(|(p, _)| p == q)?;
                    frames.checked_sub(*before).map(|d| (*q, d))
                })
                .collect();
            Some(Rates {
                queue0_fps: (now.queue0_frames - was.queue0_frames) as f64 / secs,
                rx_fps: (now.rx_frames - was.rx_frames) as f64 / secs,
                drops_ps: (now.rx_drops - was.rx_drops) as f64 / secs,
            })
        });
        self.rates
    }

    /// A sample could not be taken. The window that ended at the last
    /// good sample is no longer CURRENT, so its rates go — left in
    /// place, a drop rate measured before the read started failing kept
    /// the port reported as dropping (or a stale zero kept it reported
    /// as quiet) for as long as the counters stayed unreadable (review
    /// finding). The last good counters stay as the baseline: the next
    /// sample that succeeds rates the whole gap, which is an average
    /// over a longer window, not a wrong one.
    pub fn sample_failed(&mut self) {
        self.rates = None;
        self.queue_deltas.clear();
    }

    /// The last sample's raw counters.
    pub fn counters(&self) -> Option<QueueCounters> {
        self.last.as_ref().map(|(_, c)| c.clone())
    }
}

/// Where one port's queue-0 IRQ is, as far as this module is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Queue0Irq {
    /// Placed by this module on `cpu`; `prior` is what it restores.
    Placed { irq: u32, cpu: u16, prior: String },
    /// Wanted, and not placed — the reason names why.
    Unplaced { why: String },
}

/// Everything `packetframe status` reports about one steered port's
/// kernel path.
#[derive(Debug, Clone, PartialEq)]
pub struct PortReport {
    pub iface: String,
    /// The form this process installed the port's keeps in, and why it
    /// fell back if it did. `None` for keeps inherited and not yet
    /// re-installed.
    pub verdict: Option<KeepVerdict>,
    /// Keeps the last steering audit read back in each form.
    pub observed_rss: usize,
    pub observed_queue0: usize,
    pub irq: Option<Queue0Irq>,
    /// Where the queue-0 IRQ is delivered right now
    /// (`effective_affinity_list`), when it could be read.
    pub irq_delivered_on: Option<String>,
    pub counters: Option<QueueCounters>,
    pub rates: Option<Rates>,
    /// Why the counters could not be read, if they could not.
    pub unreadable: Option<String>,
    /// Receive queues [`DeadQueueWatch`] has found dead.
    pub dead_queues: Vec<u32>,
    /// Queues that took nothing while the port dropped, and why the NIC
    /// could not be asked whether they are the ones dropping.
    pub dead_unconfirmed: Option<String>,
    /// The queues PacketFrame took out of this port's RSS spread
    /// ([`crate::rss_avoid`]), from its record: held until the port is
    /// re-opened, whatever the evidence says meanwhile.
    pub avoided: Option<crate::rss_avoid::Avoided>,
    /// Why dead queues are still in the RSS spread: PacketFrame's
    /// attempt to take them out failed, or `dead-queue-avoid off`.
    pub avoid_failed: Option<String>,
}

impl PortReport {
    /// Some of this port's receive queues drop everything they are
    /// handed, and RSS still hashes flows to them: dead queues not taken
    /// out of the spread, or taken out and still reached.
    pub fn dead(&self) -> bool {
        !self.dead_unavoided().is_empty() || !self.leaking().is_empty()
    }

    /// Dead queues ([`DeadQueueWatch`]) still in the RSS spread.
    pub fn dead_unavoided(&self) -> Vec<u32> {
        self.dead_queues
            .iter()
            .copied()
            .filter(|q| !self.avoided.as_ref().is_some_and(|a| a.queues.contains(q)))
            .collect()
    }

    /// Queues taken out of RSS that frames still reach.
    pub fn leaking(&self) -> &[u32] {
        self.avoided.as_ref().map_or(&[], |a| a.leaking.as_slice())
    }

    /// Dead queues PacketFrame has taken out of the RSS spread: no flow
    /// is lost to them, and the port still needs a re-open.
    pub fn worked_around(&self) -> bool {
        self.avoided.is_some()
    }

    /// Every queue known dead and not seen repaired: found dead by the
    /// watch, or taken out of RSS and not yet put back. Ascending.
    pub fn dead_or_avoided(&self) -> Vec<u32> {
        let mut q = self.dead_queues.clone();
        if let Some(a) = &self.avoided {
            q.extend(&a.queues);
        }
        q.sort_unstable();
        q.dedup();
        q
    }

    /// The kernel path on this port is dropping at the degraded rate.
    pub fn dropping(&self) -> bool {
        self.rates
            .is_some_and(|r| r.drops_ps >= DROPS_DEGRADED_PER_SEC)
    }

    /// The port's keeps were installed as RSS keeps, yet queue 0 takes
    /// most of a busy receive: see [`RSS_SUSPECT_SHARE`].
    pub fn rss_suspect(&self) -> bool {
        let rss = self
            .verdict
            .as_ref()
            .is_some_and(|v| v.form == KeepForm::Rss);
        rss && self.rates.is_some_and(|r| {
            r.rx_fps >= RSS_SUSPECT_MIN_FPS
                && r.queue0_share().is_some_and(|s| s >= RSS_SUSPECT_SHARE)
        })
    }

    /// Whether this port's keeps deliver to queue 0, by the best
    /// evidence available: the form this process installed, else what
    /// the audit read back.
    pub fn pins_queue0(&self) -> bool {
        match &self.verdict {
            Some(v) => v.form == KeepForm::Queue0,
            None => self.observed_queue0 > 0,
        }
    }
}

/// When a port's drop condition is worth an event: on entering it, at
/// most once per [`DROP_EVENT_EVERY`] while it lasts, and on leaving it.
#[derive(Debug, Default, Clone)]
pub struct DropWatch {
    dropping: bool,
    last_event: Option<Instant>,
}

impl DropWatch {
    /// The event to record for this observation, if any: `Some(true)`
    /// dropping, `Some(false)` recovered.
    pub fn observe(&mut self, now: Instant, dropping: bool) -> Option<bool> {
        let was = std::mem::replace(&mut self.dropping, dropping);
        match (was, dropping) {
            (false, false) => None,
            (true, false) => Some(false),
            (_, true) => {
                let due = self
                    .last_event
                    .is_none_or(|t| now.saturating_duration_since(t) >= DROP_EVENT_EVERY);
                due.then(|| {
                    self.last_event = Some(now);
                    true
                })
            }
        }
    }
}

/// Reads the NIC's drop count for each queue asked about: one port's
/// [`KernelPath::rq_drops`].
pub type RqDropsReader<'a> = dyn FnMut(&[u32]) -> Result<Vec<(u32, u64)>, String> + 'a;

/// Follows one port's receive queues from window to window and says when
/// one is dead: it takes no frames while the NIC's own count of frames
/// it dropped at that queue climbs (module docs).
///
/// `ethtool -S` cannot say it alone. The driver keeps no per-queue drop
/// count, and a queue can sit idle on a busy, dropping port for an
/// innocent reason: a handful of large flows that RSS put elsewhere. So
/// the screen only nominates. A queue is a candidate in a window when it
/// took no frames while the port took at least [`DEAD_SCREEN_MIN_FPS`]
/// and dropped some. Each candidate's receive-queue context is then read
/// from the NIC ([`KernelPath::rq_drops`]), and a window counts as
/// evidence only if that queue's own drop count rose. On a healthy box
/// nothing is nominated and nothing is read. A queue is dead after
/// [`DEAD_QUEUE_PERSIST`] of evidence in every window, unbroken: a
/// window that gives none (its count did not rise, the port stopped
/// dropping, the NIC could not be read) ends the run of a queue not yet
/// dead, so a brief buffer shortage on a queue that then sits idle is
/// never called dead. Once dead, a queue is alive again the moment it
/// takes a frame, and no longer reported after [`DEAD_EVIDENCE_TTL`]
/// without fresh evidence (it was taken out of RSS, or its flows
/// ended).
#[derive(Debug, Default, Clone)]
pub struct DeadQueueWatch {
    /// Each candidate's NIC drop count at its last read.
    drop_pkts: Vec<(u32, u64)>,
    /// `(queue, first evidence, latest evidence)`.
    runs: Vec<(u32, Instant, Instant)>,
    dead: Vec<u32>,
    unconfirmed: Option<String>,
}

impl DeadQueueWatch {
    /// Take one window: each queue's frames over it (`deltas`, from
    /// [`Meter::queue_deltas`]), whether the port was busy and dropping
    /// (`screen`), and the NIC reader for the candidates' drop counts.
    /// Returns the dead queues when they changed.
    pub fn observe(
        &mut self,
        now: Instant,
        deltas: &[(u32, u64)],
        screen: bool,
        read: &mut RqDropsReader<'_>,
    ) -> Option<Vec<u32>> {
        let took = |q: &u32| deltas.iter().any(|(p, d)| p == q && *d > 0);
        let silent: Vec<u32> = deltas
            .iter()
            .filter(|(_, d)| *d == 0)
            .map(|(q, _)| *q)
            .collect();
        self.runs.retain(|(q, _, last)| {
            !took(q) && now.saturating_duration_since(*last) < DEAD_EVIDENCE_TTL
        });
        self.drop_pkts.retain(|(q, _)| silent.contains(q));
        if screen && !silent.is_empty() {
            match read(&silent) {
                Ok(counts) => {
                    self.unconfirmed = None;
                    for (q, n) in counts {
                        if !silent.contains(&q) {
                            continue;
                        }
                        let before = match self.drop_pkts.iter_mut().find(|(p, _)| *p == q) {
                            Some(slot) => Some(std::mem::replace(&mut slot.1, n)),
                            None => {
                                self.drop_pkts.push((q, n));
                                None
                            }
                        };
                        if before.is_some_and(|b| n > b) {
                            match self.runs.iter_mut().find(|(p, ..)| *p == q) {
                                Some(run) => run.2 = now,
                                None => self.runs.push((q, now, now)),
                            }
                        }
                    }
                }
                Err(e) => {
                    self.unconfirmed = Some(format!(
                        "rx queue{} {} took no frames while the port dropped, and the NIC \
                         could not be asked whether they are dropping them ({e})",
                        plural(silent.len()),
                        queue_list(&silent)
                    ));
                }
            }
        } else {
            // Nothing suspect this window: an earlier "could not
            // confirm" is not current any more.
            self.unconfirmed = None;
        }
        // A queue not yet dead keeps its run only with evidence from this
        // window; the evidence TTL is for holding one already found dead.
        let was_dead = &self.dead;
        self.runs
            .retain(|(q, _, last)| was_dead.contains(q) || *last == now);
        let mut dead: Vec<u32> = self
            .runs
            .iter()
            .filter(|(q, first, _)| {
                was_dead.contains(q) || now.saturating_duration_since(*first) >= DEAD_QUEUE_PERSIST
            })
            .map(|(q, ..)| *q)
            .collect();
        dead.sort_unstable();
        (dead != self.dead).then(|| {
            self.dead = dead.clone();
            dead
        })
    }

    /// Forget everything held about `queues`: their runs, their place in
    /// the dead list, and their last NIC drop counts. For queues whose
    /// RSS table was just put back: what was seen of them was before the
    /// repair, so only a fresh run may call them dead again.
    pub fn forget(&mut self, queues: &[u32]) {
        self.runs.retain(|(q, ..)| !queues.contains(q));
        self.dead.retain(|q| !queues.contains(q));
        self.drop_pkts.retain(|(q, _)| !queues.contains(q));
    }

    /// The queues found dead, as of the last window.
    pub fn dead(&self) -> &[u32] {
        &self.dead
    }

    /// Why the last candidates could not be checked, if they could not.
    pub fn unconfirmed(&self) -> Option<&str> {
        self.unconfirmed.as_deref()
    }
}

/// `"s"` for more than one.
fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// `11, 13`.
pub fn queue_list(queues: &[u32]) -> String {
    queues
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The command that takes `dead` out of `iface`'s RSS spread, leaving
/// every other of its `queues` an equal share: `ethtool -X eth4 weight
/// 1 1 0 1`. Nothing is restarted by it. A reboot or a port re-open
/// puts the default spread back.
pub fn rss_avoid_command(iface: &str, queues: u32, dead: &[u32]) -> String {
    let weights: Vec<&str> = (0..queues)
        .map(|q| if dead.contains(&q) { "0" } else { "1" })
        .collect();
    format!("ethtool -X {iface} weight {}", weights.join(" "))
}

/// What the runtime has observed of the kernel path, per steered port:
/// counter history, read failures, the drop condition's event pacing,
/// and the keep forms the last steering audit read back.
#[derive(Debug, Default)]
pub struct KernelWatch {
    meters: Vec<(String, Meter)>,
    unreadable: Vec<(String, String)>,
    delivered: Vec<(String, String)>,
    drops: Vec<(String, DropWatch)>,
    dead: Vec<(String, DeadQueueWatch)>,
    /// From the last steering audit
    /// ([`crate::runtime::SteeringAudit::keeps_observed`]).
    pub keeps_observed: Vec<(String, KeepForm)>,
    last_sample: Option<Instant>,
    /// `dead-queue-avoid`: take dead queues out of RSS
    /// ([`crate::rss_avoid`]). Checking and restoring a workaround
    /// already in force runs either way: it is PacketFrame's change.
    pub avoid: bool,
    /// The last failed attempt per port: `(port, queues, why, when)`.
    avoid_failed: Vec<(String, Vec<u32>, String, Instant)>,
    /// Ports whose last check found frames reaching an avoided queue, so
    /// the event is recorded on the change only.
    leak_said: Vec<String>,
}

impl KernelWatch {
    /// Nothing is steered: forget every port. The configuration stays.
    pub fn clear(&mut self) {
        *self = Self {
            avoid: self.avoid,
            ..Self::default()
        };
    }

    /// Sample `ports` if [`SAMPLE_EVERY`] has passed, update the rates,
    /// and record the drop condition's transitions — a journal line and
    /// a paced `kernel_path_dropping` event.
    pub fn tick(
        &mut self,
        now: Instant,
        ports: &[String],
        kp: &mut dyn KernelPath,
        keeps: &[crate::ntuple::KeepPort],
    ) {
        let due = self
            .last_sample
            .is_none_or(|t| now.saturating_duration_since(t) >= SAMPLE_EVERY);
        if !due {
            return;
        }
        self.last_sample = Some(now);
        self.meters.retain(|(i, _)| ports.contains(i));
        self.drops.retain(|(i, _)| ports.contains(i));
        self.dead.retain(|(i, _)| ports.contains(i));
        self.avoid_failed.retain(|(i, ..)| ports.contains(i));
        self.leak_said.retain(|i| ports.contains(i));
        self.unreadable.clear();
        self.delivered.clear();
        for iface in ports {
            if let Some(on) = kp.queue0_delivery(iface) {
                self.delivered.push((iface.clone(), on));
            }
            let counters = match kp.counters(iface) {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(iface = %iface, error = %e, "kernel-path counters unreadable");
                    // The last window is not current any more: nothing
                    // may go on reporting it as though it were.
                    if let Some((_, m)) = self.meters.iter_mut().find(|(i, _)| i == iface) {
                        m.sample_failed();
                    }
                    self.unreadable.push((iface.clone(), e));
                    // The RSS workaround is checked all the same: its
                    // repair reads the NIC's contexts, not these counters.
                    let dead = self
                        .dead
                        .iter()
                        .find(|(i, _)| i == iface)
                        .map(|(_, w)| w.dead().to_vec())
                        .unwrap_or_default();
                    self.avoid_dead(now, iface, &dead, kp);
                    continue;
                }
            };
            let k = match self.meters.iter().position(|(i, _)| i == iface) {
                Some(k) => k,
                None => {
                    self.meters.push((iface.clone(), Meter::default()));
                    self.meters.len() - 1
                }
            };
            let queues = counters.queues;
            let rates = self.meters[k].1.observe(now, counters);
            self.dead_queues(now, iface, queues, rates, k, kp);
            let dropping = rates.is_some_and(|r| r.drops_ps >= DROPS_DEGRADED_PER_SEC);
            let d = match self.drops.iter().position(|(i, _)| i == iface) {
                Some(d) => d,
                None => {
                    self.drops.push((iface.clone(), DropWatch::default()));
                    self.drops.len() - 1
                }
            };
            let Some(event) = self.drops[d].1.observe(now, dropping) else {
                continue;
            };
            let form = keeps
                .iter()
                .find(|p| p.iface == *iface)
                .and_then(|p| p.verdict.as_ref())
                .map_or("unknown", |v| v.form.label());
            let (drops_ps, share) = rates.map_or((0.0, None), |r| (r.drops_ps, r.queue0_share()));
            let share_s = share.map_or("n/a".to_string(), |s| format!("{:.0}%", s * 100.0));
            let ev = if event {
                tracing::warn!(
                    iface = %iface,
                    drops_per_second = drops_ps.round() as u64,
                    queue0_share = %share_s,
                    keep_form = form,
                    "the kernel path on a steered port is dropping frames: exempt traffic is \
                     arriving faster than the CPU its queue's IRQ is on can take it. \
                     `packetframe status`, row kernel-path, names the port"
                );
                packetframe_common::events::Event::warn(
                    crate::MODULE_NAME,
                    packetframe_common::events::kind::KERNEL_PATH_DROPPING,
                )
            } else {
                tracing::info!(iface = %iface, "the kernel path on this port stopped dropping");
                packetframe_common::events::Event::info(
                    crate::MODULE_NAME,
                    packetframe_common::events::kind::KERNEL_PATH_DROPPING,
                )
            };
            ev.field("port", iface.as_str())
                .field("dropping", event)
                .field("drops_per_second", drops_ps.round() as u64)
                .field("queue0_share", share_s)
                .field("keep_form", form)
                .emit();
        }
    }

    /// Run one port's [`DeadQueueWatch`] over the window just measured
    /// (meter `k`), and say so when its dead queues change.
    fn dead_queues(
        &mut self,
        now: Instant,
        iface: &str,
        queues: u32,
        rates: Option<Rates>,
        k: usize,
        kp: &mut dyn KernelPath,
    ) {
        let screen = rates.is_some_and(|r| r.drops_ps > 0.0 && r.rx_fps >= DEAD_SCREEN_MIN_FPS);
        let deltas = self.meters[k].1.queue_deltas.clone();
        let w = match self.dead.iter().position(|(i, _)| i == iface) {
            Some(w) => w,
            None => {
                self.dead
                    .push((iface.to_string(), DeadQueueWatch::default()));
                self.dead.len() - 1
            }
        };
        let mut read = |qs: &[u32]| kp.rq_drops(iface, qs);
        if let Some(dead) = self.dead[w].1.observe(now, &deltas, screen, &mut read) {
            // Queues held out of RSS stop giving evidence, and the watch
            // lets them go: that is the workaround, not a repair, so it
            // is not "dead: false". The table going back says it.
            let held = kp.avoided().iter().any(|a| a.iface == iface);
            if !(dead.is_empty() && held) {
                Self::dead_changed(iface, queues, &dead);
            }
        }
        let dead = self.dead[w].1.dead().to_vec();
        self.avoid_dead(now, iface, &dead, kp);
    }

    /// Say that a port's dead queues changed.
    fn dead_changed(iface: &str, queues: u32, dead: &[u32]) {
        let ev = if dead.is_empty() {
            tracing::info!(
                iface = %iface,
                "no kernel receive queue on this port is dead any more: they take frames \
                 again, or have been taken out of RSS"
            );
            packetframe_common::events::Event::info(
                crate::MODULE_NAME,
                packetframe_common::events::kind::KERNEL_QUEUE_DEAD,
            )
        } else {
            tracing::warn!(
                iface = %iface,
                queues = %queue_list(dead),
                workaround = %rss_avoid_command(iface, queues, dead),
                "KERNEL QUEUES DEAD: these receive queues take no frames and the NIC drops \
                 every frame RSS hashes to them, so the flows that hash there are lost. A \
                 fresh VPP does not fix it; re-opening the port does. Until then they \
                 come out of RSS: by PacketFrame (dead-queue-avoid), or by the workaround \
                 command"
            );
            packetframe_common::events::Event::warn(
                crate::MODULE_NAME,
                packetframe_common::events::kind::KERNEL_QUEUE_DEAD,
            )
        };
        ev.field("port", iface)
            .field("dead", !dead.is_empty())
            .field("queues", queue_list(dead))
            .emit();
    }

    /// Look at the port's RSS workaround, if it has one, and take dead
    /// queues still in its spread out of it ([`crate::rss_avoid`]).
    fn avoid_dead(&mut self, now: Instant, iface: &str, dead: &[u32], kp: &mut dyn KernelPath) {
        use crate::rss_avoid::{emit, Action, Check};
        let check = kp.check_avoided(iface);
        let mut leaking = false;
        match &check {
            Check::None | Check::Holding => {}
            Check::Leaking(qs) => {
                leaking = true;
                if !self.leak_said.iter().any(|i| i == iface) {
                    tracing::warn!(
                        iface = %iface,
                        queues = %queue_list(qs),
                        "frames still reach receive queues PacketFrame took out of RSS: the \
                         driver took the table, the NIC did not. Re-open the port"
                    );
                    emit(
                        iface,
                        Action::Leaking,
                        qs,
                        "frames still reach queues taken out of RSS",
                    );
                }
            }
            Check::Restored(qs) => {
                tracing::info!(
                    iface = %iface,
                    queues = %queue_list(qs),
                    "the port was re-opened (the receive-queue contexts were re-created), so \
                     the RSS table PacketFrame changed for its dead queues is put back"
                );
                emit(
                    iface,
                    Action::Restored,
                    qs,
                    "the port was re-opened: its receive-queue contexts were re-created",
                );
            }
            Check::RestoreFailed(qs, e) => {
                tracing::warn!(
                    iface = %iface,
                    queues = %queue_list(qs),
                    error = %e,
                    "the port was re-opened, and the RSS table could not be put back; tried \
                     again next window"
                );
                emit(iface, Action::RestoreFailed, qs, e);
            }
            Check::Moved(qs) => {
                tracing::info!(
                    iface = %iface,
                    queues = %queue_list(qs),
                    "the RSS table PacketFrame wrote for dead queues was changed by something \
                     else; the record is dropped and nothing is written"
                );
                emit(
                    iface,
                    Action::Left,
                    qs,
                    "the table is no longer the one PacketFrame wrote",
                );
            }
        }
        self.leak_said.retain(|i| i != iface);
        if leaking {
            self.leak_said.push(iface.to_string());
        }
        // A table put back (or no longer ours) ends the workaround, and
        // what the watch held about those queues is from before it: a
        // repaired queue that sits idle through the next window would
        // otherwise still read dead, be taken out again with no fresh
        // evidence, and get a drop baseline of 0 that no repair can fall
        // below (review finding). Only a fresh, sustained run may take
        // them out again.
        if let Check::Restored(qs) | Check::Moved(qs) = &check {
            if let Some((_, w)) = self.dead.iter_mut().find(|(i, _)| i == iface) {
                w.forget(qs);
            }
            self.avoid_failed.retain(|(i, ..)| i != iface);
            return;
        }
        let avoided: Vec<u32> = kp
            .avoided()
            .into_iter()
            .find(|a| a.iface == iface)
            .map(|a| a.queues)
            .unwrap_or_default();
        let want: Vec<u32> = dead
            .iter()
            .copied()
            .filter(|q| !avoided.contains(q))
            .collect();
        if want.is_empty() {
            self.avoid_failed.retain(|(i, ..)| i != iface);
            return;
        }
        if !self.avoid {
            return;
        }
        let due = self
            .avoid_failed
            .iter()
            .find(|(i, ..)| i == iface)
            .is_none_or(|(_, qs, _, at)| {
                *qs != want || now.saturating_duration_since(*at) >= AVOID_RETRY_EVERY
            });
        if !due {
            return;
        }
        self.avoid_failed.retain(|(i, ..)| i != iface);
        match kp.avoid_queues(iface, &want) {
            Ok(out) => {
                tracing::warn!(
                    iface = %iface,
                    queues = %queue_list(&out),
                    "dead receive queues taken out of the port's RSS spread (dead-queue-avoid): \
                     their flows go to live queues now. The queues stay dead until the port is \
                     re-opened, after which PacketFrame puts the table back"
                );
                emit(
                    iface,
                    Action::Applied,
                    &out,
                    "dead receive queues taken out of the RSS spread",
                );
            }
            Err(e) => {
                tracing::warn!(
                    iface = %iface,
                    queues = %queue_list(&want),
                    error = %e,
                    "could not take dead receive queues out of the port's RSS spread; the \
                     row's command does it by hand"
                );
                emit(iface, Action::Failed, &want, &e);
                self.avoid_failed.push((iface.to_string(), want, e, now));
            }
        }
    }

    /// One [`PortReport`] per port with keeps or a sample.
    pub fn report(
        &self,
        keeps: &[crate::ntuple::KeepPort],
        irqs: &[(String, Queue0Irq)],
        avoided: &[crate::rss_avoid::Avoided],
    ) -> Vec<PortReport> {
        let mut ifaces: Vec<String> = keeps.iter().map(|p| p.iface.clone()).collect();
        ifaces.extend(avoided.iter().map(|a| a.iface.clone()));
        ifaces.extend(self.meters.iter().map(|(i, _)| i.clone()));
        ifaces.extend(self.unreadable.iter().map(|(i, _)| i.clone()));
        ifaces.extend(self.keeps_observed.iter().map(|(i, _)| i.clone()));
        ifaces.sort();
        ifaces.dedup();
        ifaces
            .into_iter()
            .map(|iface| {
                let meter = self
                    .meters
                    .iter()
                    .find(|(i, _)| *i == iface)
                    .map(|(_, m)| m);
                let seen = |f: KeepForm| {
                    self.keeps_observed
                        .iter()
                        .filter(|(i, form)| *i == iface && *form == f)
                        .count()
                };
                let unreadable = self
                    .unreadable
                    .iter()
                    .find(|(i, _)| *i == iface)
                    .map(|(_, e)| e.clone());
                // Nothing from the last good sample is published while
                // the counters cannot be read: the cumulative gauges are
                // absent rather than frozen, as the rates are.
                let meter = meter.filter(|_| unreadable.is_none());
                let dead = self.dead.iter().find(|(i, _)| *i == iface).map(|(_, w)| w);
                let avoided = avoided.iter().find(|a| a.iface == iface).cloned();
                let unavoided = dead.is_some_and(|w| {
                    w.dead()
                        .iter()
                        .any(|q| !avoided.as_ref().is_some_and(|a| a.queues.contains(q)))
                });
                let avoid_failed = if !unavoided {
                    None
                } else if !self.avoid {
                    Some("dead-queue-avoid is off".to_string())
                } else {
                    self.avoid_failed
                        .iter()
                        .find(|(i, ..)| *i == iface)
                        .map(|(_, _, why, _)| why.clone())
                };
                PortReport {
                    verdict: keeps
                        .iter()
                        .find(|p| p.iface == iface)
                        .and_then(|p| p.verdict.clone()),
                    observed_rss: seen(KeepForm::Rss),
                    observed_queue0: seen(KeepForm::Queue0),
                    irq: irqs
                        .iter()
                        .find(|(i, _)| *i == iface)
                        .map(|(_, q)| q.clone()),
                    irq_delivered_on: self
                        .delivered
                        .iter()
                        .find(|(i, _)| *i == iface)
                        .map(|(_, d)| d.clone()),
                    counters: meter.and_then(Meter::counters),
                    rates: meter.and_then(|m| m.rates),
                    unreadable,
                    dead_queues: dead.map(|w| w.dead().to_vec()).unwrap_or_default(),
                    dead_unconfirmed: dead.and_then(|w| w.unconfirmed().map(str::to_string)),
                    avoided,
                    avoid_failed,
                    iface,
                }
            })
            .collect()
    }
}

/// The host side of the kernel path: queue-0 IRQ placement and the
/// receive counters. A seam so the runtime's use of it is testable with
/// a recording fake, and so non-Linux builds never pretend.
pub trait KernelPath {
    /// Bring the queue-0 IRQ placements in line with the keeps: place
    /// the queue-0 IRQ of every port in `want` (keeps known to pin queue
    /// 0), leave every placement for a port in `hold` exactly as it is
    /// (keeps of unknown form — inherited, not yet re-installed), and
    /// restore every other recorded placement. Never fails: every
    /// outcome is a log line, and what could not be done shows in
    /// [`Self::queue0_irqs`].
    fn reconcile_queue0(&mut self, want: &[String], hold: &[String]);
    /// The placement state per port, as of the last reconcile.
    fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)>;
    /// Where `iface`'s queue-0 IRQ is delivered now, if it can be read.
    fn queue0_delivery(&self, iface: &str) -> Option<String>;
    /// `iface`'s kernel receive counters.
    fn counters(&mut self, iface: &str) -> Result<QueueCounters, String>;
    /// The NIC's own count of frames it dropped at each of `queues` of
    /// `iface`'s receive, as `(queue, dropped)`: on an RVU NIC the
    /// `drop_pkts` of each receive-queue context, which only the admin
    /// function's debugfs shows ([`crate::queue_report::kernel_rq_drops`]).
    /// Asked only for [`DeadQueueWatch`]'s candidates.
    fn rq_drops(&mut self, iface: &str, queues: &[u32]) -> Result<Vec<(u32, u64)>, String> {
        let _ = (iface, queues);
        Err("this kernel path cannot read the NIC's receive-queue contexts".into())
    }
    /// Take `dead` out of `iface`'s RSS spread, recorded first
    /// ([`crate::rss_avoid::RssAvoid::apply`]). Returns every queue now
    /// out of it.
    fn avoid_queues(&mut self, iface: &str, dead: &[u32]) -> Result<Vec<u32>, String> {
        let _ = (iface, dead);
        Err("this kernel path cannot change a port's RSS table".into())
    }
    /// Look at `iface`'s workaround, putting the table back once the port
    /// has been re-opened ([`crate::rss_avoid::RssAvoid::check`]).
    fn check_avoided(&mut self, iface: &str) -> crate::rss_avoid::Check {
        let _ = iface;
        crate::rss_avoid::Check::None
    }
    /// Every workaround in force.
    fn avoided(&self) -> Vec<crate::rss_avoid::Avoided> {
        Vec::new()
    }
}

/// No kernel path installed: tests and non-Linux. Silent, like
/// [`crate::runtime::NoKick`] — a production attach log without the
/// placement lines means the wiring is missing, visibly.
#[derive(Debug, Default)]
pub struct NoKernelPath;

impl KernelPath for NoKernelPath {
    fn reconcile_queue0(&mut self, _want: &[String], _hold: &[String]) {}
    fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)> {
        Vec::new()
    }
    fn queue0_delivery(&self, _iface: &str) -> Option<String> {
        None
    }
    fn counters(&mut self, _iface: &str) -> Result<QueueCounters, String> {
        Err("no kernel-path reader is installed".into())
    }
}

/// The placement record: what each placed IRQ held before, and what
/// this module wrote.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queue0File {
    /// `/proc/sys/kernel/random/boot_id` when written. A reboot resets
    /// every IRQ to the driver's spread, so another boot's records
    /// describe nothing and are dropped unrestored. Empty when
    /// unreadable; treated as this boot.
    pub boot_id: String,
    pub irqs: Vec<Queue0Record>,
}

/// One placed IRQ.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queue0Record {
    pub iface: String,
    pub irq: u32,
    /// `smp_affinity_list` before this module first wrote it — kept
    /// across re-placements and across daemons, so a restore always puts
    /// back what was there before PacketFrame touched it.
    pub prior: String,
    /// The CPU written. A restore writes `prior` only while the IRQ
    /// still holds exactly this.
    pub placed: u16,
}

fn record_path(state_dir: &Path) -> PathBuf {
    state_dir.join(RECORD_FILE)
}

// Same no-follow discipline as fast-path's coalesce record: the daemon
// is root and `state-dir` may be writable by someone who is not.
#[cfg(target_os = "linux")]
pub(crate) fn write_record(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    packetframe_common::statefile::write_atomic(path, contents)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn write_record(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, contents)?;
    std::fs::rename(&tmp, path)
}

/// The most the queue-0 record may hold: one entry per steered port.
pub const MAX_RECORD_BYTES: u64 = 1 << 20;

/// Read a record this root daemon acts on, at most `max_len` bytes. On
/// Linux only a file this process can vouch for: owned by its euid, not
/// writable by group or others, in a directory chain no other account
/// can write ([`packetframe_common::statefile::read_owned_no_follow`]).
/// Rejecting symlinks is not enough for these records: the queue-0
/// record names an IRQ and the CPU list written to its affinity, the RSS
/// record a table written to a port, so an account that can create files
/// in `state-dir` must not be able to choose either.
#[cfg(target_os = "linux")]
pub(crate) fn read_record(path: &Path, max_len: u64) -> Result<Option<Vec<u8>>, String> {
    packetframe_common::statefile::read_owned_no_follow(path, max_len).map_err(|e| e.to_string())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_record(path: &Path, _max_len: u64) -> Result<Option<Vec<u8>>, String> {
    match std::fs::read(path) {
        Ok(r) => Ok(Some(r)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

pub(crate) fn remove_record(path: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    let r = packetframe_common::statefile::remove_state_record(path);
    #[cfg(not(target_os = "linux"))]
    let r = std::fs::remove_file(path);
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Load the record. `Ok(empty)` when there is none; `Err` for one that
/// cannot be read, is not this process's own ([`read_record`]), or names
/// something no placement could have written: an interface name that is
/// not one, or a `prior` that is not a CPU list.
pub fn load(state_dir: &Path) -> Result<Queue0File, String> {
    let path = record_path(state_dir);
    let raw = match read_record(&path, MAX_RECORD_BYTES) {
        Ok(None) => return Ok(Queue0File::default()),
        Ok(Some(raw)) => raw,
        Err(e) => return Err(format!("read {}: {e}", path.display())),
    };
    let file: Queue0File =
        serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    for r in &file.irqs {
        if !crate::rss_avoid::plausible_iface(&r.iface) {
            return Err(format!(
                "{}: {:?} is not an interface name",
                path.display(),
                r.iface
            ));
        }
        if cores::parse_cpu_list(&r.prior).is_err() {
            return Err(format!(
                "{}: {} irq {}: prior {:?} is not a CPU list",
                path.display(),
                r.iface,
                r.irq,
                r.prior
            ));
        }
    }
    Ok(file)
}

/// Save the record, or remove it when it holds nothing.
pub fn save(state_dir: &Path, file: &Queue0File) -> Result<(), String> {
    let path = record_path(state_dir);
    if file.irqs.is_empty() {
        return remove_record(&path).map_err(|e| format!("remove {}: {e}", path.display()));
    }
    let json = serde_json::to_vec_pretty(file).expect("the record serializes");
    write_record(&path, &json).map_err(|e| format!("write {}: {e}", path.display()))
}

/// The running kernel's boot id; empty when unreadable.
pub fn current_boot_id() -> String {
    crate::process::boot_id().unwrap_or_default()
}

fn same_boot(recorded: &str, now: &str) -> bool {
    recorded.is_empty() || now.is_empty() || recorded == now
}

fn affinity_path(proc_irq: &Path, irq: u32) -> PathBuf {
    proc_irq.join(irq.to_string()).join("smp_affinity_list")
}

fn read_affinity(proc_irq: &Path, irq: u32) -> Result<String, String> {
    let p = affinity_path(proc_irq, irq);
    std::fs::read_to_string(&p)
        .map(|s| s.trim().to_string())
        .map_err(|e| format!("read {}: {e}", p.display()))
}

fn write_affinity(proc_irq: &Path, irq: u32, cpus: &str) -> Result<(), String> {
    let p = affinity_path(proc_irq, irq);
    std::fs::write(&p, format!("{cpus}\n")).map_err(|e| format!("write {}: {e}", p.display()))
}

/// Where `irq` is DELIVERED: `effective_affinity_list`, falling back to
/// the mask on kernels without the effective file — the reading the
/// attach-time IRQ mover uses ([`cores::nic_irq_conflicts`]). The mask
/// is permission; this is the fact.
fn read_delivery(proc_irq: &Path, irq: u32) -> Result<String, String> {
    let eff = proc_irq
        .join(irq.to_string())
        .join("effective_affinity_list");
    match std::fs::read_to_string(&eff) {
        Ok(s) => Ok(s.trim().to_string()),
        Err(_) => read_affinity(proc_irq, irq),
    }
}

/// Whether a `/proc/irq` CPU list names exactly `cpu`.
fn exactly(list: &str, cpu: u16) -> bool {
    cores::parse_cpu_list(list).ok() == Some(vec![cpu])
}

/// What restoring one record did.
#[derive(Debug, PartialEq, Eq)]
enum Restore {
    /// `prior` written back.
    Restored,
    /// Nothing written: the IRQ no longer holds what this module put
    /// there (moved since — a port re-open resets it — or gone).
    Moved,
    /// The write failed; the record stays for the next attempt.
    Failed(String),
}

fn restore_one(proc_irq: &Path, rec: &Queue0Record) -> Restore {
    let now = match read_affinity(proc_irq, rec.irq) {
        Ok(s) => s,
        // The IRQ is gone (its port released it), so there is nothing to
        // hold a value of ours.
        Err(_) => return Restore::Moved,
    };
    if cores::parse_cpu_list(&now).ok() != Some(vec![rec.placed]) {
        return Restore::Moved;
    }
    match write_affinity(proc_irq, rec.irq, &rec.prior) {
        Ok(()) => Restore::Restored,
        Err(e) => Restore::Failed(e),
    }
}

/// Restore every recorded placement — `packetframe detach`'s half, run
/// with no daemon. Returns how many were written back; `Err` names the
/// ones whose write failed, which stay recorded for the next detach.
pub fn restore_recorded(state_dir: &Path, proc_irq: &Path, boot_id: &str) -> Result<usize, String> {
    let file = load(state_dir)?;
    if file.irqs.is_empty() {
        return Ok(0);
    }
    if !same_boot(&file.boot_id, boot_id) {
        tracing::info!(
            "the queue-0 IRQ record is from a previous boot; the reboot already reset those IRQs"
        );
        save(state_dir, &Queue0File::default())?;
        return Ok(0);
    }
    let mut restored = 0;
    let mut failed = Vec::new();
    let mut kept = Vec::new();
    for rec in file.irqs {
        match restore_one(proc_irq, &rec) {
            Restore::Restored => {
                tracing::info!(
                    iface = %rec.iface,
                    irq = rec.irq,
                    from = rec.placed,
                    to = %rec.prior,
                    "queue-0 IRQ affinity restored"
                );
                restored += 1;
            }
            Restore::Moved => tracing::info!(
                iface = %rec.iface,
                irq = rec.irq,
                "queue-0 IRQ no longer on the CPU PacketFrame placed it on; left as it is"
            ),
            Restore::Failed(e) => {
                failed.push(format!("{} irq {}: {e}", rec.iface, rec.irq));
                kept.push(rec);
            }
        }
    }
    save(
        state_dir,
        &Queue0File {
            boot_id: file.boot_id,
            irqs: kept,
        },
    )?;
    if failed.is_empty() {
        Ok(restored)
    } else {
        Err(format!(
            "could not restore {} queue-0 IRQ affinit(ies): {}; by hand: `echo <cpus> > \
             /proc/irq/<irq>/smp_affinity_list` with the `prior` in {}",
            failed.len(),
            failed.join(", "),
            record_path(state_dir).display()
        ))
    }
}

/// `ethtool -S` for one interface: `(name, value)` in the driver's order.
type StatsReader = Box<dyn FnMut(&str) -> std::io::Result<Vec<(String, u64)>>>;

/// The `smp_affinity_list` write a placement makes: `(proc_irq, irq,
/// cpus)`. A seam so a refused write can be tested — root writes
/// through file permissions, so a fixture cannot refuse one otherwise.
type AffinityWriter = Box<dyn FnMut(&Path, u32, &str) -> Result<(), String>>;

/// The real [`KernelPath`]: `/proc/irq`, sysfs and `SIOCETHTOOL`.
pub struct LiveKernelPath {
    sysfs_net: PathBuf,
    proc_irq: PathBuf,
    sysfs_cpu: PathBuf,
    state_dir: PathBuf,
    /// Every CPU VPP is on (main and workers, derived or observed).
    vpp_cores: Vec<u16>,
    /// The published control-plane CPUs: used after every other eligible
    /// CPU, before any CPU takes a second queue 0.
    avoid: Vec<u16>,
    boot_id: String,
    /// `ethtool -S`, a seam for tests.
    stats: StatsReader,
    /// The RVU admin function's debugfs directory.
    rvu_debugfs: PathBuf,
    /// The placement write, a seam for tests.
    write: AffinityWriter,
    /// Dead receive queues taken out of RSS ([`crate::rss_avoid`]).
    rss: crate::rss_avoid::RssAvoid,
    unplaced: Vec<(String, String)>,
    placed: Vec<Queue0Record>,
    /// Why the record could not be read, if it could not. Placement is
    /// then off for this daemon: rewriting the file would erase priors
    /// nothing else knows, and a placement whose prior cannot be
    /// recorded is not made.
    frozen: Option<String>,
}

impl LiveKernelPath {
    pub fn new(
        sysfs_net: PathBuf,
        proc_irq: PathBuf,
        sysfs_cpu: PathBuf,
        state_dir: PathBuf,
        vpp_cores: Vec<u16>,
        avoid: Vec<u16>,
    ) -> Self {
        Self::with_seams(
            [sysfs_net, proc_irq, sysfs_cpu, state_dir],
            vpp_cores,
            avoid,
            current_boot_id(),
            Box::new(packetframe_common::ethtool::read_stats),
        )
    }

    /// [`Self::new`] with the boot id and the stats reader chosen by the
    /// caller. The record is loaded HERE, once, against that boot id —
    /// a constructor that loaded against the running kernel's first and
    /// was re-pointed afterwards would already have dropped a record as
    /// another boot's (a test on Linux found that).
    fn with_seams(
        [sysfs_net, proc_irq, sysfs_cpu, state_dir]: [PathBuf; 4],
        vpp_cores: Vec<u16>,
        avoid: Vec<u16>,
        boot_id: String,
        stats: StatsReader,
    ) -> Self {
        let rss = crate::rss_avoid::RssAvoid::new(
            state_dir.clone(),
            boot_id.clone(),
            Box::new(packetframe_common::ethtool::SiocEthtool),
        );
        let mut me = Self {
            sysfs_net,
            proc_irq,
            sysfs_cpu,
            state_dir,
            rss,
            vpp_cores,
            avoid,
            boot_id,
            stats,
            rvu_debugfs: PathBuf::from(crate::queue_report::RVU_DEBUGFS),
            write: Box::new(write_affinity),
            unplaced: Vec::new(),
            placed: Vec::new(),
            frozen: None,
        };
        me.load_current();
        me
    }

    /// Replace the placement write — tests only.
    #[cfg(test)]
    fn with_writer(mut self, write: AffinityWriter) -> Self {
        self.write = write;
        self
    }

    /// The record as this boot sees it: another boot's is dropped, an
    /// unreadable one freezes placement.
    fn load_current(&mut self) {
        self.frozen = None;
        self.placed = match load(&self.state_dir) {
            Ok(f) if same_boot(&f.boot_id, &self.boot_id) => f.irqs,
            Ok(f) => {
                if !f.irqs.is_empty() {
                    tracing::info!(
                        "the queue-0 IRQ record is from a previous boot; the reboot already \
                         reset those IRQs"
                    );
                    if let Err(e) = save(&self.state_dir, &Queue0File::default()) {
                        tracing::warn!(error = %e, "could not clear the stale queue-0 IRQ record");
                    }
                }
                Vec::new()
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "the queue-0 IRQ record is unreadable; left for inspection, and queue-0 \
                     IRQ placement is off for this daemon"
                );
                self.frozen = Some(e);
                Vec::new()
            }
        };
    }

    fn persist(&self) -> Result<(), String> {
        if let Some(why) = &self.frozen {
            return Err(format!("the record is unreadable ({why})"));
        }
        save(
            &self.state_dir,
            &Queue0File {
                boot_id: self.boot_id.clone(),
                irqs: self.placed.clone(),
            },
        )
    }

    fn restore(&mut self, keep: impl Fn(&Queue0Record) -> bool) {
        let mut kept = Vec::new();
        for rec in std::mem::take(&mut self.placed) {
            if keep(&rec) {
                kept.push(rec);
                continue;
            }
            match restore_one(&self.proc_irq, &rec) {
                Restore::Restored => tracing::info!(
                    iface = %rec.iface,
                    irq = rec.irq,
                    from = rec.placed,
                    to = %rec.prior,
                    "queue-0 IRQ affinity restored: this port's keeps no longer pin to queue 0"
                ),
                Restore::Moved => tracing::info!(
                    iface = %rec.iface,
                    irq = rec.irq,
                    "queue-0 IRQ no longer on the CPU PacketFrame placed it on (a port re-open \
                     resets it); left as it is"
                ),
                Restore::Failed(e) => {
                    tracing::warn!(
                        iface = %rec.iface,
                        irq = rec.irq,
                        error = %e,
                        "could not restore the queue-0 IRQ affinity; kept on record for the \
                         next attempt"
                    );
                    kept.push(rec);
                }
            }
        }
        self.placed = kept;
    }
}

impl KernelPath for LiveKernelPath {
    fn reconcile_queue0(&mut self, want: &[String], hold: &[String]) {
        self.unplaced.clear();
        if let Some(why) = &self.frozen {
            self.unplaced = want
                .iter()
                .map(|i| {
                    (
                        i.clone(),
                        format!("the placement record is unreadable ({why}), so nothing is moved"),
                    )
                })
                .collect();
            self.log_unplaced();
            return;
        }
        // Restore first: a port leaving the set frees its CPU for the
        // plan below.
        self.restore(|r| want.contains(&r.iface) || hold.contains(&r.iface));

        let mut wanted: Vec<(String, u32)> = Vec::new();
        for iface in want {
            match cores::queue0_irq(&self.sysfs_net, &self.proc_irq, iface) {
                Ok(Some(irq)) => wanted.push((iface.clone(), irq)),
                Ok(None) => self.unplaced.push((
                    iface.clone(),
                    format!(
                        "no IRQ named `{iface}-rxtx-0` among the port's MSI vectors, so queue 0's \
                         cannot be told apart"
                    ),
                )),
                Err(e) => self.unplaced.push((iface.clone(), e)),
            }
        }
        // A port whose queue-0 vector changed (re-probed driver) is a
        // stale record: restore it before placing the new one.
        let stale_irq =
            |r: &Queue0Record| wanted.iter().any(|(i, irq)| *i == r.iface && *irq != r.irq);
        if self.placed.iter().any(stale_irq) {
            let wanted_now = wanted.clone();
            self.restore(move |r| {
                !wanted_now
                    .iter()
                    .any(|(i, irq)| *i == r.iface && *irq != r.irq)
            });
        }
        if wanted.is_empty() {
            if let Err(e) = self.persist() {
                tracing::warn!(error = %e, "could not write the queue-0 IRQ record");
            }
            self.log_unplaced();
            return;
        }
        let topology = cores::read_cpu_topology(&self.sysfs_cpu);
        let irq_map = cores::nic_irq_map(&self.sysfs_net, &self.proc_irq);
        let (online, isolated, irq_map) = match (topology, irq_map) {
            (Ok((o, i)), Ok(m)) => (o, i, m),
            (Err(e), _) | (_, Err(e)) => {
                for (iface, _) in &wanted {
                    self.unplaced
                        .push((iface.clone(), format!("reading the host: {e}")));
                }
                self.log_unplaced();
                return;
            }
        };
        let current: Vec<Queue0Choice> = self
            .placed
            .iter()
            .map(|r| Queue0Choice {
                iface: r.iface.clone(),
                irq: r.irq,
                cpu: r.placed,
            })
            .collect();
        let plan = cores::plan_queue0_irqs(
            &online,
            &isolated,
            &self.vpp_cores,
            &self.avoid,
            &irq_map,
            &current,
            &wanted,
        );
        for (iface, _) in &plan.unplaced {
            self.unplaced.push((
                iface.clone(),
                format!(
                    "no CPU outside VPP's cores ({}), the isolated set and cpu0 can take it",
                    cores::format_cpu_list(&self.vpp_cores)
                ),
            ));
        }
        for choice in plan.choices {
            self.place(choice);
        }
        if let Err(e) = self.persist() {
            tracing::warn!(error = %e, "could not write the queue-0 IRQ record");
        }
        self.log_unplaced();
    }

    /// One entry per port: a port this reconcile could not place is
    /// reported unplaced even where an earlier placement's record stands
    /// (kept so it can be restored), since the reason is what is current.
    fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)> {
        let mut out: Vec<(String, Queue0Irq)> = self
            .placed
            .iter()
            .filter(|r| !self.unplaced.iter().any(|(i, _)| *i == r.iface))
            .map(|r| {
                (
                    r.iface.clone(),
                    Queue0Irq::Placed {
                        irq: r.irq,
                        cpu: r.placed,
                        prior: r.prior.clone(),
                    },
                )
            })
            .collect();
        out.extend(
            self.unplaced
                .iter()
                .map(|(i, why)| (i.clone(), Queue0Irq::Unplaced { why: why.clone() })),
        );
        out
    }

    fn queue0_delivery(&self, iface: &str) -> Option<String> {
        let irq = cores::queue0_irq(&self.sysfs_net, &self.proc_irq, iface).ok()??;
        read_delivery(&self.proc_irq, irq).ok()
    }

    fn counters(&mut self, iface: &str) -> Result<QueueCounters, String> {
        let stats = (self.stats)(iface).map_err(|e| format!("ethtool -S {iface}: {e}"))?;
        parse_counters(&stats).map_err(|e| format!("{iface}: {e}"))
    }

    fn rq_drops(&mut self, iface: &str, queues: &[u32]) -> Result<Vec<(u32, u64)>, String> {
        crate::queue_report::kernel_rq_drops(
            &self.sysfs_net,
            &self.rvu_debugfs,
            iface,
            queues,
            &mut crate::queue_report::debugfs_rq_ctx,
        )
    }

    fn avoid_queues(&mut self, iface: &str, dead: &[u32]) -> Result<Vec<u32>, String> {
        let (net, dbg) = (&self.sysfs_net, &self.rvu_debugfs);
        let mut read = |qs: &[u32]| {
            crate::queue_report::kernel_rq_drops(
                net,
                dbg,
                iface,
                qs,
                &mut crate::queue_report::debugfs_rq_ctx,
            )
        };
        self.rss.apply(iface, dead, &mut read)
    }

    fn check_avoided(&mut self, iface: &str) -> crate::rss_avoid::Check {
        let (net, dbg) = (&self.sysfs_net, &self.rvu_debugfs);
        let mut read = |qs: &[u32]| {
            crate::queue_report::kernel_rq_drops(
                net,
                dbg,
                iface,
                qs,
                &mut crate::queue_report::debugfs_rq_ctx,
            )
        };
        self.rss.check(iface, &mut read)
    }

    fn avoided(&self) -> Vec<crate::rss_avoid::Avoided> {
        self.rss.avoided()
    }
}

impl LiveKernelPath {
    /// Put `previous` back as the record for `choice`'s IRQ — or no
    /// record, when there was none.
    fn reinstate(&mut self, choice: &Queue0Choice, previous: Option<Queue0Record>) {
        self.placed
            .retain(|r| !(r.iface == choice.iface && r.irq == choice.irq));
        self.placed.extend(previous);
    }

    /// Write one placement, recording the prior affinity FIRST.
    fn place(&mut self, choice: Queue0Choice) {
        let existing = self
            .placed
            .iter()
            .position(|r| r.iface == choice.iface && r.irq == choice.irq);
        // What the record said before this attempt, so a write that does
        // not land leaves it saying exactly that.
        let previous: Option<Queue0Record> = existing.map(|k| self.placed[k].clone());
        let now = match read_affinity(&self.proc_irq, choice.irq) {
            Ok(s) => s,
            Err(e) => {
                self.unplaced.push((choice.iface, e));
                return;
            }
        };
        // Already placed means the mask is ours AND the kernel delivers
        // there: a mask the kernel did not follow is retried (and
        // reported) every reconcile, not taken as done.
        if previous.as_ref().is_some_and(|p| p.placed == choice.cpu)
            && exactly(&now, choice.cpu)
            && read_delivery(&self.proc_irq, choice.irq).is_ok_and(|d| exactly(&d, choice.cpu))
        {
            return;
        }
        // The prior survives a re-placement and a daemon restart: it is
        // what was there before PacketFrame first wrote, not what the
        // last placement left.
        let prior = previous.as_ref().map_or(now.clone(), |p| p.prior.clone());
        let rec = Queue0Record {
            iface: choice.iface.clone(),
            irq: choice.irq,
            prior,
            placed: choice.cpu,
        };
        match existing {
            Some(k) => self.placed[k] = rec,
            None => self.placed.push(rec),
        }
        // Recorded BEFORE the write: a crash between the two would
        // otherwise leave a change nothing knows how to undo.
        if let Err(e) = self.persist() {
            tracing::warn!(
                iface = %choice.iface,
                error = %e,
                "could not record the queue-0 IRQ's prior affinity, so it is not moved: a \
                 placement that cannot be restored is not made"
            );
            // The file still holds the previous record; so does memory
            // now. Dropping it here instead lost an existing placement's
            // prior, and the next persist would have written that loss.
            self.reinstate(&choice, previous);
            self.unplaced
                .push((choice.iface, format!("recording it: {e}")));
            return;
        }
        match (self.write)(&self.proc_irq, choice.irq, &choice.cpu.to_string()) {
            // The written mask is permission; where the IRQ fires is the
            // fact — the attach-time mover's rule, applied here too. A
            // kernel-managed or driver-pinned vector takes the write and
            // stays put, and reporting that as placed would tell the
            // operator a core was relieved when it was not.
            Ok(()) => match read_delivery(&self.proc_irq, choice.irq) {
                Ok(d) if exactly(&d, choice.cpu) => tracing::info!(
                    iface = %choice.iface,
                    irq = choice.irq,
                    was = %now,
                    now = choice.cpu,
                    "queue-0 IRQ placed on a CPU of its own: this port's keep rules deliver \
                     to queue 0, and every exempt frame on it is handled where this IRQ fires"
                ),
                delivered => {
                    let on = delivered.unwrap_or_else(|e| format!("an unreadable CPU ({e})"));
                    tracing::warn!(
                        iface = %choice.iface,
                        irq = choice.irq,
                        wrote = choice.cpu,
                        delivered_on = %on,
                        "the kernel accepted the queue-0 IRQ's new mask but did not move \
                         delivery; probably kernel-managed or pinned by its driver"
                    );
                    // The mask IS ours now, so the record stays: the
                    // teardown recognises it and puts the prior back.
                    self.unplaced.push((
                        choice.iface,
                        format!(
                            "cpu {} was written to its mask but the kernel still delivers it on \
                             {on}",
                            choice.cpu
                        ),
                    ));
                }
            },
            Err(e) => {
                tracing::warn!(
                    iface = %choice.iface,
                    irq = choice.irq,
                    error = %e,
                    "could not place the queue-0 IRQ; it stays where it was"
                );
                // Nothing was written, so the record goes back to what
                // it said before. Leaving the new CPU in it — which this
                // did for a RE-placement — recorded a CPU the IRQ never
                // held, and the teardown then read the IRQ's real CPU as
                // someone else's change and dropped the record without
                // restoring the prior (review finding).
                let left_on = previous.as_ref().map(|p| p.placed);
                self.reinstate(&choice, previous);
                if let Err(pe) = self.persist() {
                    tracing::warn!(error = %pe, "could not write the queue-0 IRQ record");
                }
                let why = match left_on {
                    Some(cpu) => format!("{e}; still on cpu {cpu}, where it was placed before"),
                    None => e,
                };
                self.unplaced.push((choice.iface, why));
            }
        }
    }

    fn log_unplaced(&self) {
        for (iface, why) in &self.unplaced {
            tracing::warn!(
                iface,
                reason = %why,
                "this port's keep rules deliver to queue 0 and its queue-0 IRQ could not be \
                 given a CPU of its own; all its exempt traffic is handled on one core. Move it \
                 by hand if that core saturates (docs/runbooks/vpp-offload.md, \"The kernel \
                 path for exempt traffic\")"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(pairs: &[(&str, u64)]) -> Vec<(String, u64)> {
        pairs.iter().map(|(n, v)| (n.to_string(), *v)).collect()
    }

    /// The otx2 names: per-queue `rxq<N>: frames` (and `bytes`, ignored),
    /// the port's `rx_drops`, and nothing taken from a lookalike.
    #[test]
    fn counters_come_from_the_otx2_statistic_names() {
        let c = parse_counters(&stats(&[
            ("rx_bytes", 1),
            ("rx_drops", 7),
            ("rxq0: bytes", 900),
            ("rxq0: frames", 100),
            ("rxq1: frames", 20),
            ("rxq17: frames", 30),
            ("txq0: frames", 5000),
            ("rxq_extra: frames", 4),
        ]))
        .expect("parses");
        assert_eq!(
            c,
            QueueCounters {
                queue0_frames: 100,
                rx_frames: 150,
                rx_drops: 7,
                queues: 3,
                per_queue: vec![(0, 100), (1, 20), (17, 30)],
            }
        );
        assert!(parse_counters(&stats(&[("rx_drops", 1)]))
            .unwrap_err()
            .contains("rxq0: frames"));
        assert!(parse_counters(&stats(&[("rxq0: frames", 1)]))
            .unwrap_err()
            .contains("rx_drops"));
    }

    /// Rates over the window, the queue-0 share, and a counter reset
    /// restarting the baseline instead of producing a rate.
    #[test]
    fn the_meter_rates_a_window_and_survives_a_reset() {
        let t0 = Instant::now();
        let mut m = Meter::default();
        let c = |q0, rx, d| QueueCounters {
            queue0_frames: q0,
            rx_frames: rx,
            rx_drops: d,
            queues: 18,
            per_queue: Vec::new(),
        };
        assert_eq!(m.observe(t0, c(0, 0, 0)), None, "one sample is no rate");
        let r = m
            .observe(t0 + Duration::from_secs(10), c(58_000, 60_000, 39_000))
            .expect("a window");
        assert_eq!(r.queue0_fps, 5_800.0);
        assert_eq!(r.drops_ps, 3_900.0);
        assert!((r.queue0_share().unwrap() - 58.0 / 60.0).abs() < 1e-9);
        assert_eq!(
            m.observe(t0 + Duration::from_secs(20), c(1, 1, 1)),
            None,
            "counters went backwards: a reset, not a negative rate"
        );
        assert!(m
            .observe(t0 + Duration::from_secs(30), c(11, 11, 1))
            .is_some());
    }

    #[test]
    fn a_port_is_dropping_at_the_degraded_rate_and_not_below() {
        let mut p = PortReport {
            iface: "eth9".into(),
            verdict: None,
            observed_rss: 0,
            observed_queue0: 0,
            irq: None,
            irq_delivered_on: None,
            counters: None,
            rates: None,
            unreadable: None,
            dead_queues: Vec::new(),
            dead_unconfirmed: None,
            avoided: None,
            avoid_failed: None,
        };
        assert!(!p.dropping(), "no rates, no verdict");
        p.rates = Some(Rates {
            queue0_fps: 0.0,
            rx_fps: 0.0,
            drops_ps: DROPS_DEGRADED_PER_SEC - 1.0,
        });
        assert!(!p.dropping());
        p.rates = Some(Rates {
            queue0_fps: 0.0,
            rx_fps: 0.0,
            drops_ps: DROPS_DEGRADED_PER_SEC,
        });
        assert!(p.dropping());
    }

    /// Counters from a script: each `counters` call takes the next entry.
    struct ScriptedCounters(std::collections::VecDeque<Result<QueueCounters, String>>);

    impl KernelPath for ScriptedCounters {
        fn reconcile_queue0(&mut self, _: &[String], _: &[String]) {}
        fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)> {
            Vec::new()
        }
        fn queue0_delivery(&self, _: &str) -> Option<String> {
            None
        }
        fn counters(&mut self, _: &str) -> Result<QueueCounters, String> {
            self.0.pop_front().expect("scripted")
        }
    }

    /// A port that was dropping, whose counters then stop reading, is
    /// NOT still dropping: the window it was measured over has ended.
    /// No rates, no cumulative counters, no `dropping()` — the report
    /// says unreadable and nothing else — and the next good sample
    /// rates the whole gap from the last good baseline.
    #[test]
    fn a_failed_sample_retires_the_last_window() {
        let c = |q0, rx, d| QueueCounters {
            queue0_frames: q0,
            rx_frames: rx,
            rx_drops: d,
            queues: 18,
            per_queue: Vec::new(),
        };
        let mut kp = ScriptedCounters(
            [
                Ok(c(0, 0, 0)),
                Ok(c(10_000, 20_000, 39_000)),
                Err("ethtool -S eth2: Operation not supported".to_string()),
                Ok(c(10_000, 20_000, 39_000)),
            ]
            .into_iter()
            .collect(),
        );
        let ports = vec!["eth2".to_string()];
        let t0 = Instant::now();
        let mut w = KernelWatch::default();
        let report = |w: &KernelWatch| w.report(&[], &[], &[]).pop().expect("one port");
        w.tick(t0, &ports, &mut kp, &[]);
        w.tick(t0 + SAMPLE_EVERY, &ports, &mut kp, &[]);
        assert!(report(&w).dropping(), "3,900/s over the first window");

        w.tick(t0 + SAMPLE_EVERY * 2, &ports, &mut kp, &[]);
        let r = report(&w);
        assert!(r.unreadable.is_some());
        assert_eq!(r.rates, None, "the old window is not current");
        assert_eq!(r.counters, None, "nor are its cumulative counters");
        assert!(
            !r.dropping(),
            "a port whose counters stopped is not still dropping"
        );

        w.tick(t0 + SAMPLE_EVERY * 3, &ports, &mut kp, &[]);
        let r = report(&w);
        assert_eq!(r.unreadable, None);
        let rates = r.rates.expect("rated against the last good baseline");
        assert_eq!(rates.drops_ps, 0.0, "nothing dropped across the gap");
        assert!(!r.dropping());
    }

    /// Counters for an 18-queue port where `dead` queues have taken
    /// nothing since `stuck_at` and every other queue takes `per` frames
    /// per sample; `drops` is the port's cumulative `rx_drops`.
    fn port(sample: u64, dead: &[u32], stuck_at: u64, per: u64, drops: u64) -> QueueCounters {
        let per_queue: Vec<(u32, u64)> = (0..18)
            .map(|q| {
                let n = if dead.contains(&q) { stuck_at } else { sample };
                (q, n * per)
            })
            .collect();
        QueueCounters {
            queue0_frames: per_queue[0].1,
            rx_frames: per_queue.iter().map(|(_, f)| f).sum(),
            rx_drops: drops,
            queues: 18,
            per_queue,
        }
    }

    #[test]
    fn the_meter_gives_each_queue_its_window() {
        let t0 = Instant::now();
        let mut m = Meter::default();
        m.observe(t0, port(1, &[11], 1, 100, 0));
        m.observe(t0 + SAMPLE_EVERY, port(2, &[11], 1, 100, 300));
        assert_eq!(m.queue_deltas.len(), 18);
        assert!(m.queue_deltas.contains(&(11, 0)));
        assert!(m.queue_deltas.contains(&(12, 100)));
        m.sample_failed();
        assert!(m.queue_deltas.is_empty(), "a failed sample is no window");
    }

    /// `rq_drops` answers from a per-queue script of NIC drop counts:
    /// each call returns `base + calls * step` for the queues in `step`.
    struct Nic {
        calls: u64,
        climbing: Vec<u32>,
        fail: Option<String>,
        asked: Vec<Vec<u32>>,
    }

    impl Nic {
        fn climbing(q: &[u32]) -> Self {
            Self {
                calls: 0,
                climbing: q.to_vec(),
                fail: None,
                asked: Vec::new(),
            }
        }

        fn read(&mut self, qs: &[u32]) -> Result<Vec<(u32, u64)>, String> {
            self.asked.push(qs.to_vec());
            if let Some(e) = &self.fail {
                return Err(e.clone());
            }
            self.calls += 1;
            Ok(qs
                .iter()
                .map(|q| {
                    (
                        *q,
                        if self.climbing.contains(q) {
                            1_000 + self.calls * 160
                        } else {
                            7
                        },
                    )
                })
                .collect())
        }
    }

    /// One window as [`KernelWatch`] would hand it over: every queue's
    /// frames, with `silent` at zero.
    fn window(silent: &[u32]) -> Vec<(u32, u64)> {
        (0..18)
            .map(|q| (q, if silent.contains(&q) { 0 } else { 140 }))
            .collect()
    }

    /// The reference deployment's pattern: two queues take nothing on a
    /// busy, dropping port while the NIC's count of their drops climbs.
    /// Dead after the persist time, said once, and alive again the
    /// moment a frame arrives.
    #[test]
    fn queues_that_take_nothing_while_the_nic_drops_their_frames_are_dead() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut nic = Nic::climbing(&[11, 13]);
        let mut changes = Vec::new();
        let mut t = t0;
        while t <= t0 + DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2 {
            if let Some(d) = w.observe(t, &window(&[11, 13]), true, &mut |q| nic.read(q)) {
                changes.push((t.duration_since(t0), d));
            }
            t += SAMPLE_EVERY;
        }
        assert_eq!(
            nic.asked[0],
            vec![11, 13],
            "only the silent queues are read"
        );
        assert_eq!(
            changes,
            vec![(SAMPLE_EVERY + DEAD_QUEUE_PERSIST, vec![11, 13])],
            "the first read is a baseline; then a minute of evidence; said once"
        );
        assert_eq!(w.dead(), [11, 13]);
        let mut recovered = window(&[11]);
        recovered[13].1 = 3;
        assert_eq!(
            w.observe(t, &recovered, true, &mut |q| nic.read(q)),
            Some(vec![11]),
            "queue 13 took frames: alive"
        );
    }

    /// A queue idle for an innocent reason, a few big flows that RSS put
    /// elsewhere on a port that drops for other reasons, is read but
    /// never called dead: its own NIC drop count does not move.
    #[test]
    fn a_queue_that_is_merely_idle_is_never_dead() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut nic = Nic::climbing(&[]);
        for i in 0..30 {
            let t = t0 + SAMPLE_EVERY * i;
            assert_eq!(
                w.observe(t, &window(&[4, 5, 6]), true, &mut |q| nic.read(q)),
                None
            );
        }
        assert!(w.dead().is_empty());
        assert_eq!(w.unconfirmed(), None);
    }

    /// A port that is quiet, or busy and not dropping, is not screened:
    /// nothing is read from the NIC.
    #[test]
    fn a_port_that_does_not_drop_is_never_read() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut nic = Nic::climbing(&[11]);
        for i in 0..10 {
            w.observe(t0 + SAMPLE_EVERY * i, &window(&[11]), false, &mut |q| {
                nic.read(q)
            });
        }
        assert!(nic.asked.is_empty());
        assert!(w.dead().is_empty());
    }

    /// Without the NIC's view nothing is called dead; the row is told
    /// which queues looked suspect and why they could not be checked.
    #[test]
    fn an_unreadable_nic_confirms_nothing_and_says_so() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut nic = Nic::climbing(&[11, 13]);
        nic.fail = Some("no RVU debugfs".into());
        for i in 0..20 {
            w.observe(t0 + SAMPLE_EVERY * i, &window(&[11, 13]), true, &mut |q| {
                nic.read(q)
            });
        }
        assert!(w.dead().is_empty());
        let why = w.unconfirmed().expect("said");
        assert!(why.contains("rx queues 11, 13 took no frames"), "{why}");
        assert!(why.contains("no RVU debugfs"), "{why}");
    }

    /// Once the operator takes the dead queues out of RSS they stay
    /// silent, the port stops dropping, and no new evidence arrives:
    /// the report lapses after the evidence TTL instead of staying
    /// Unhealthy until the next reboot.
    #[test]
    fn dead_queues_taken_out_of_rss_stop_being_reported() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut nic = Nic::climbing(&[11]);
        let mut t = t0;
        while w.dead().is_empty() {
            w.observe(t, &window(&[11]), true, &mut |q| nic.read(q));
            t += SAMPLE_EVERY;
        }
        let dead_at = t - SAMPLE_EVERY;
        // Worked around: no more drops, so no more screening.
        let mut cleared = None;
        while t < dead_at + DEAD_EVIDENCE_TTL + SAMPLE_EVERY * 2 {
            if let Some(d) = w.observe(t, &window(&[11]), false, &mut |q| nic.read(q)) {
                cleared = Some((t.duration_since(dead_at), d));
            }
            t += SAMPLE_EVERY;
        }
        let (after, d) = cleared.expect("lapsed");
        assert!(d.is_empty());
        assert!(
            after >= DEAD_EVIDENCE_TTL && after <= DEAD_EVIDENCE_TTL + SAMPLE_EVERY,
            "{after:?}"
        );
    }

    /// One window in which a silent queue's NIC drop count rose, then
    /// none: a brief buffer shortage on a queue that then sits idle. Its
    /// run ends at the first window without evidence, whether the port
    /// still drops, stopped dropping, or the NIC cannot be read, so it is
    /// never called dead.
    #[test]
    fn one_window_of_evidence_is_not_a_dead_queue() {
        fn at(n: u64) -> impl FnMut(&[u32]) -> Result<Vec<(u32, u64)>, String> {
            move |qs| Ok(qs.iter().map(|q| (*q, n)).collect())
        }
        for after in ["flat", "quiet port", "unreadable"] {
            let t0 = Instant::now();
            let mut w = DeadQueueWatch::default();
            w.observe(t0, &window(&[11]), true, &mut at(100));
            w.observe(t0 + SAMPLE_EVERY, &window(&[11]), true, &mut at(200));
            let mut t = t0 + SAMPLE_EVERY * 2;
            while t <= t0 + DEAD_QUEUE_PERSIST * 3 {
                let r = match after {
                    "flat" => w.observe(t, &window(&[11]), true, &mut at(200)),
                    "quiet port" => w.observe(t, &window(&[11]), false, &mut at(200)),
                    _ => w.observe(t, &window(&[11]), true, &mut |_| {
                        Err("no RVU debugfs".into())
                    }),
                };
                assert_eq!(r, None, "{after}");
                t += SAMPLE_EVERY;
            }
            assert!(w.dead().is_empty(), "{after}");
        }
    }

    /// A run broken by a single window without evidence starts over: the
    /// persist time is counted from the new run.
    #[test]
    fn a_gap_in_the_evidence_starts_the_run_over() {
        let t0 = Instant::now();
        let mut w = DeadQueueWatch::default();
        let mut n = 0_u64;
        let mut t = t0;
        // Baseline, then rising for half the persist time.
        while t < t0 + DEAD_QUEUE_PERSIST / 2 {
            n += 160;
            w.observe(t, &window(&[11]), true, &mut |qs| {
                Ok(qs.iter().map(|q| (*q, n)).collect())
            });
            t += SAMPLE_EVERY;
        }
        // One window in which the count held.
        w.observe(t, &window(&[11]), true, &mut |qs| {
            Ok(qs.iter().map(|q| (*q, n)).collect())
        });
        t += SAMPLE_EVERY;
        let restart = t;
        let mut dead_at = None;
        while dead_at.is_none() {
            n += 160;
            if w.observe(t, &window(&[11]), true, &mut |qs| {
                Ok(qs.iter().map(|q| (*q, n)).collect())
            })
            .is_some()
            {
                dead_at = Some(t);
            }
            t += SAMPLE_EVERY;
        }
        assert_eq!(dead_at.unwrap().duration_since(restart), DEAD_QUEUE_PERSIST);
    }

    #[test]
    fn the_workaround_command_zeroes_only_the_dead_queues() {
        assert_eq!(
            rss_avoid_command("eth4", 6, &[1, 3]),
            "ethtool -X eth4 weight 1 0 1 0 1 1"
        );
    }

    /// End to end through [`KernelWatch`]: `ethtool -S` samples with two
    /// queues frozen and the port's drops climbing, the NIC confirming,
    /// and the port's report naming them.
    #[test]
    fn the_kernel_watch_reports_a_ports_dead_queues() {
        struct Box1 {
            sample: u64,
            nic: Nic,
        }
        impl KernelPath for Box1 {
            fn reconcile_queue0(&mut self, _: &[String], _: &[String]) {}
            fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)> {
                Vec::new()
            }
            fn queue0_delivery(&self, _: &str) -> Option<String> {
                None
            }
            fn counters(&mut self, _: &str) -> Result<QueueCounters, String> {
                self.sample += 1;
                Ok(port(self.sample, &[11, 13], 5, 140, self.sample * 320))
            }
            fn rq_drops(&mut self, _: &str, qs: &[u32]) -> Result<Vec<(u32, u64)>, String> {
                self.nic.read(qs)
            }
        }
        let mut kp = Box1 {
            sample: 5,
            nic: Nic::climbing(&[11, 13]),
        };
        let ports = vec!["eth4".to_string()];
        let t0 = Instant::now();
        let mut w = KernelWatch::default();
        let mut t = t0;
        while t <= t0 + DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2 {
            w.tick(t, &ports, &mut kp, &[]);
            t += SAMPLE_EVERY;
        }
        let r = w.report(&[], &[], &[]).pop().expect("one port");
        assert!(r.dead());
        assert_eq!(r.dead_queues, vec![11, 13]);
        assert!(
            !r.dropping(),
            "320 drops a second is under the degraded rate"
        );
    }

    /// A port with two dead queues, and a fake RSS workaround: what the
    /// watch asked for, and what the port does once they are out of RSS
    /// (they stay silent and their NIC drop count stops).
    struct Rig {
        sample: u64,
        nic: Nic,
        refuse: Option<String>,
        applied: Vec<Vec<u32>>,
        out: Vec<u32>,
        /// What the next check says, then `Holding`.
        next_check: Option<crate::rss_avoid::Check>,
    }

    impl Rig {
        fn new() -> Self {
            Rig {
                sample: 5,
                nic: Nic::climbing(&[11, 13]),
                refuse: None,
                applied: Vec::new(),
                out: Vec::new(),
                next_check: None,
            }
        }
    }

    impl KernelPath for Rig {
        fn reconcile_queue0(&mut self, _: &[String], _: &[String]) {}
        fn queue0_irqs(&self) -> Vec<(String, Queue0Irq)> {
            Vec::new()
        }
        fn queue0_delivery(&self, _: &str) -> Option<String> {
            None
        }
        fn counters(&mut self, _: &str) -> Result<QueueCounters, String> {
            self.sample += 1;
            Ok(port(self.sample, &[11, 13], 5, 140, self.sample * 320))
        }
        fn rq_drops(&mut self, _: &str, qs: &[u32]) -> Result<Vec<(u32, u64)>, String> {
            if self.out.is_empty() {
                self.nic.read(qs)
            } else {
                // Out of RSS: nothing reaches them, the count stands.
                Ok(qs.iter().map(|q| (*q, 1_000)).collect())
            }
        }
        fn avoid_queues(&mut self, _: &str, dead: &[u32]) -> Result<Vec<u32>, String> {
            self.applied.push(dead.to_vec());
            if let Some(e) = &self.refuse {
                return Err(e.clone());
            }
            self.out.extend(dead);
            self.out.sort_unstable();
            Ok(self.out.clone())
        }
        fn check_avoided(&mut self, _: &str) -> crate::rss_avoid::Check {
            if let Some(c) = self.next_check.take() {
                if matches!(c, crate::rss_avoid::Check::Restored(_)) {
                    self.out.clear();
                }
                return c;
            }
            if self.out.is_empty() {
                crate::rss_avoid::Check::None
            } else {
                crate::rss_avoid::Check::Holding
            }
        }
        fn avoided(&self) -> Vec<crate::rss_avoid::Avoided> {
            if self.out.is_empty() {
                return Vec::new();
            }
            vec![crate::rss_avoid::Avoided {
                iface: "eth4".into(),
                queues: self.out.clone(),
                since: 0,
                leaking: Vec::new(),
                unchecked: None,
            }]
        }
    }

    /// Run the watch over `rig` until `until` after `t0`.
    fn run(w: &mut KernelWatch, rig: &mut Rig, t0: Instant, until: Duration) -> Instant {
        let ports = vec!["eth4".to_string()];
        let mut t = t0;
        while t <= t0 + until {
            w.tick(t, &ports, rig, &[]);
            t += SAMPLE_EVERY;
        }
        t
    }

    fn report(w: &KernelWatch, rig: &Rig) -> PortReport {
        w.report(&[], &[], &rig.avoided()).pop().expect("one port")
    }

    /// Found dead, taken out of RSS once, and from then on reported as
    /// worked around, not dead: through the evidence TTL and beyond,
    /// until the port has been re-opened.
    #[test]
    fn dead_queues_are_taken_out_of_rss_once_and_stay_reported_until_repaired() {
        let mut rig = Rig::new();
        let mut w = KernelWatch {
            avoid: true,
            ..Default::default()
        };
        let t0 = Instant::now();
        let t = run(&mut w, &mut rig, t0, DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2);
        assert_eq!(rig.applied, vec![vec![11, 13]]);
        let r = report(&w, &rig);
        assert!(!r.dead(), "out of RSS: no flow is lost to them");
        assert!(r.worked_around());
        assert_eq!(r.dead_or_avoided(), vec![11, 13]);
        assert_eq!(r.avoid_failed, None);

        // Long past the evidence TTL: the watch has let them go, the
        // workaround has not, and nothing is applied twice.
        let t = run(&mut w, &mut rig, t, DEAD_EVIDENCE_TTL * 2);
        assert_eq!(rig.applied.len(), 1);
        let r = report(&w, &rig);
        assert!(r.dead_queues.is_empty(), "the evidence has gone quiet");
        assert!(r.worked_around(), "the record keeps the fault visible");

        // The port is re-opened: the table goes back, the row clears.
        rig.next_check = Some(crate::rss_avoid::Check::Restored(vec![11, 13]));
        rig.nic = Nic::climbing(&[]);
        run(&mut w, &mut rig, t, SAMPLE_EVERY);
        let r = report(&w, &rig);
        assert!(!r.worked_around());
        assert_eq!(rig.applied.len(), 1);
    }

    /// A port re-opened inside the evidence TTL, whose repaired queues
    /// then sit idle: the table goes back and stays back. The watch's
    /// evidence from before the repair is gone, so they are not taken
    /// out again until a fresh, sustained run says they are dead.
    #[test]
    fn a_repair_inside_the_evidence_ttl_clears_the_old_evidence() {
        let mut rig = Rig::new();
        let mut w = KernelWatch {
            avoid: true,
            ..Default::default()
        };
        let t0 = Instant::now();
        let t = run(&mut w, &mut rig, t0, DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2);
        assert_eq!(rig.applied, vec![vec![11, 13]]);

        // Re-opened a minute later, well inside DEAD_EVIDENCE_TTL; the
        // repaired queues stay idle and their NIC counts stand still.
        rig.next_check = Some(crate::rss_avoid::Check::Restored(vec![11, 13]));
        rig.nic = Nic::climbing(&[]);
        let t = run(&mut w, &mut rig, t, SAMPLE_EVERY * 3);
        assert_eq!(
            rig.applied.len(),
            1,
            "not taken out again on stale evidence"
        );
        let r = report(&w, &rig);
        assert!(!r.worked_around());
        assert!(r.dead_queues.is_empty(), "the old evidence is gone");

        // Dead again for real: a fresh minute of evidence takes them out.
        rig.nic = Nic::climbing(&[11, 13]);
        run(&mut w, &mut rig, t, DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2);
        assert_eq!(rig.applied, vec![vec![11, 13], vec![11, 13]]);
    }

    /// A refused write is retried when the dead set changes or after
    /// [`AVOID_RETRY_EVERY`], not every window, and the row says why.
    #[test]
    fn a_refused_workaround_is_retried_slowly_and_said() {
        let mut rig = Rig::new();
        rig.refuse = Some("ethtool -X eth4: Operation not supported".into());
        let mut w = KernelWatch {
            avoid: true,
            ..Default::default()
        };
        let t0 = Instant::now();
        let t = run(&mut w, &mut rig, t0, DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 5);
        assert_eq!(rig.applied.len(), 1, "once, not every window");
        let r = report(&w, &rig);
        assert!(r.dead());
        assert_eq!(
            r.avoid_failed.as_deref(),
            Some("ethtool -X eth4: Operation not supported")
        );
        run(&mut w, &mut rig, t, AVOID_RETRY_EVERY);
        assert_eq!(rig.applied.len(), 2, "again after the retry interval");
    }

    /// `dead-queue-avoid off`: nothing is changed, and the row says so.
    #[test]
    fn with_the_knob_off_nothing_is_changed() {
        let mut rig = Rig::new();
        let mut w = KernelWatch::default();
        run(
            &mut w,
            &mut rig,
            Instant::now(),
            DEAD_QUEUE_PERSIST + SAMPLE_EVERY * 2,
        );
        assert!(rig.applied.is_empty());
        let r = report(&w, &rig);
        assert!(r.dead());
        assert_eq!(r.avoid_failed.as_deref(), Some("dead-queue-avoid is off"));
        // And `clear` keeps the configuration.
        let mut on = KernelWatch {
            avoid: true,
            ..Default::default()
        };
        on.clear();
        assert!(on.avoid);
    }

    /// A throwaway host: `sysfs_net/<iface>/device/msi_irqs/<irq>`,
    /// `proc_irq/<irq>/{smp,effective}_affinity_list` and the handler
    /// directory that names queue 0, plus `sysfs_cpu/{online,isolated}`.
    struct Host {
        base: PathBuf,
    }

    impl Host {
        fn new(tag: &str) -> Self {
            let mut base = std::env::temp_dir();
            base.push(format!("pf-kpath-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join("cpu")).unwrap();
            std::fs::write(base.join("cpu/online"), "0-17\n").unwrap();
            std::fs::write(base.join("cpu/isolated"), "12\n").unwrap();
            std::fs::create_dir_all(base.join("state")).unwrap();
            // Closed whatever the umask: on Linux the record is read only
            // from a directory chain no other account can write.
            use std::os::unix::fs::PermissionsExt;
            for d in [base.clone(), base.join("state")] {
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            Self { base }
        }
        fn net(&self) -> PathBuf {
            self.base.join("net")
        }
        fn irq(&self) -> PathBuf {
            self.base.join("irq")
        }
        fn state(&self) -> PathBuf {
            self.base.join("state")
        }
        /// A port whose queue N is IRQ `first + N`, delivered on CPU N.
        fn port(&self, iface: &str, first: u32, queues: u32) {
            let msi = self.net().join(iface).join("device/msi_irqs");
            std::fs::create_dir_all(&msi).unwrap();
            for q in 0..queues {
                let irq = first + q;
                std::fs::write(msi.join(irq.to_string()), "").unwrap();
                let d = self.irq().join(irq.to_string());
                std::fs::create_dir_all(d.join(format!("{iface}-rxtx-{q}"))).unwrap();
                std::fs::write(d.join("smp_affinity_list"), format!("{q}\n")).unwrap();
            }
        }
        fn affinity(&self, irq: u32) -> String {
            std::fs::read_to_string(self.irq().join(irq.to_string()).join("smp_affinity_list"))
                .unwrap()
                .trim()
                .to_string()
        }
        fn set_affinity(&self, irq: u32, v: &str) {
            std::fs::write(
                self.irq().join(irq.to_string()).join("smp_affinity_list"),
                format!("{v}\n"),
            )
            .unwrap();
        }
        /// A daemon of boot "boot-a" on this host.
        fn path(&self, vpp: Vec<u16>) -> LiveKernelPath {
            LiveKernelPath::with_seams(
                [self.net(), self.irq(), self.base.join("cpu"), self.state()],
                vpp,
                Vec::new(),
                "boot-a".into(),
                Box::new(|_| Ok(Vec::new())),
            )
        }
    }

    impl Drop for Host {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    /// The incident layout: three ports, queue N on CPU N, VPP on the
    /// high cores, cpu12 isolated. Each port's queue-0 IRQ leaves cpu0
    /// for a CPU of its own, none of them VPP's or isolated; the prior
    /// is recorded; and taking the ports out of `want` restores exactly
    /// the prior.
    #[test]
    fn queue0_irqs_get_their_own_cpus_and_come_back_on_restore() {
        let h = Host::new("place");
        h.port("eth2", 100, 18);
        h.port("eth3", 200, 18);
        h.port("eth5", 300, 18);
        let vpp: Vec<u16> = vec![13, 14, 15, 16, 17];
        let mut kp = h.path(vpp.clone());
        let want: Vec<String> = vec!["eth2".into(), "eth3".into(), "eth5".into()];
        kp.reconcile_queue0(&want, &[]);

        let cpus: Vec<u16> = [100, 200, 300]
            .iter()
            .map(|irq| h.affinity(*irq).parse().unwrap())
            .collect();
        for cpu in &cpus {
            assert_ne!(*cpu, 0, "off cpu0: {cpus:?}");
            assert_ne!(*cpu, 12, "never the isolated CPU: {cpus:?}");
            assert!(!vpp.contains(cpu), "never VPP's: {cpus:?}");
        }
        let mut distinct = cpus.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), 3, "each port its own CPU: {cpus:?}");
        let file = load(&h.state()).unwrap();
        assert_eq!(file.irqs.len(), 3);
        assert!(file.irqs.iter().all(|r| r.prior == "0"), "{file:?}");

        // Unchanged inputs move nothing.
        kp.reconcile_queue0(&want, &[]);
        let again: Vec<u16> = [100, 200, 300]
            .iter()
            .map(|irq| h.affinity(*irq).parse().unwrap())
            .collect();
        assert_eq!(again, cpus, "a re-steer never moves a placed IRQ");

        // `hold` keeps eth3's placement through a reconcile that wants
        // only eth2; eth5 is restored.
        kp.reconcile_queue0(&want[..1], &want[1..2]);
        assert_eq!(h.affinity(300), "0", "eth5 restored to its prior");
        assert_eq!(h.affinity(200), cpus[1].to_string(), "eth3 held");

        kp.reconcile_queue0(&[], &[]);
        assert_eq!(h.affinity(100), "0");
        assert_eq!(h.affinity(200), "0");
        assert!(
            !record_path(&h.state()).exists(),
            "nothing placed, nothing recorded"
        );
    }

    /// The record outlives the daemon: a second process placing the same
    /// IRQ keeps the FIRST prior, and the detach path restores it with
    /// no daemon at all.
    #[test]
    fn the_prior_survives_a_restart_and_detach_restores_it() {
        let h = Host::new("restart");
        h.port("eth2", 100, 4);
        h.set_affinity(100, "0-3");
        let want = vec!["eth2".to_string()];
        h.path(vec![3]).reconcile_queue0(&want, &[]);
        let placed = h.affinity(100);
        assert_ne!(placed, "0-3");

        // The next daemon finds the IRQ already placed.
        let mut next = h.path(vec![3]);
        next.reconcile_queue0(&want, &[]);
        assert_eq!(load(&h.state()).unwrap().irqs[0].prior, "0-3");
        drop(next);

        assert_eq!(restore_recorded(&h.state(), &h.irq(), "boot-a"), Ok(1));
        assert_eq!(h.affinity(100), "0-3", "the ORIGINAL prior");
        assert!(!record_path(&h.state()).exists());
    }

    /// A record no placement could have written (an interface name that
    /// is not one, a prior that is not a CPU list) is refused: nothing
    /// is restored from it, and nothing is moved.
    #[test]
    fn a_malformed_record_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for (what, iface, prior) in [
            ("iface", "../eth2", "0-3"),
            ("prior", "eth2", "0-3; reboot"),
        ] {
            let h = Host::new("malformed");
            h.port("eth2", 100, 4);
            h.set_affinity(100, "0");
            let rec = format!(
                r#"{{"boot_id":"boot-a","irqs":[{{"iface":"{iface}","irq":100,"prior":"{prior}","placed":0}}]}}"#
            );
            std::fs::write(record_path(&h.state()), rec).unwrap();
            std::fs::set_permissions(
                record_path(&h.state()),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            assert!(load(&h.state()).is_err(), "{what}");
            assert!(
                restore_recorded(&h.state(), &h.irq(), "boot-a").is_err(),
                "{what}"
            );
            assert_eq!(h.affinity(100), "0", "{what}: nothing written");
            let mut kp = h.path(vec![3]);
            kp.reconcile_queue0(&["eth2".to_string()], &[]);
            assert_eq!(h.affinity(100), "0", "{what}: placement frozen");
        }
    }

    /// On Linux the record is read only if no other account could have
    /// written it: one others can write is refused, so detach restores
    /// nothing from it and placement is frozen.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_record_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let h = Host::new("foreign");
        h.port("eth2", 100, 4);
        h.set_affinity(100, "0-3");
        h.path(vec![3]).reconcile_queue0(&["eth2".to_string()], &[]);
        let placed = h.affinity(100);
        assert_ne!(placed, "0-3");
        std::fs::set_permissions(
            record_path(&h.state()),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        let e = restore_recorded(&h.state(), &h.irq(), "boot-a").unwrap_err();
        assert!(e.contains("writable by group or others"), "{e}");
        assert_eq!(h.affinity(100), placed, "nothing restored from it");
        let mut kp = h.path(vec![3]);
        kp.reconcile_queue0(&["eth2".to_string()], &[]);
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Unplaced { why })] if why.contains("unreadable")
        ));
    }

    /// Something moved the IRQ after PacketFrame placed it — a port
    /// re-open resets it to the driver's hint, or an operator chose
    /// another CPU. Restore leaves their value alone.
    #[test]
    fn a_placement_moved_by_someone_else_is_not_restored_over() {
        let h = Host::new("moved");
        h.port("eth2", 100, 4);
        let mut kp = h.path(vec![3]);
        kp.reconcile_queue0(&["eth2".to_string()], &[]);
        h.set_affinity(100, "2");
        if load(&h.state()).unwrap().irqs[0].placed == 2 {
            h.set_affinity(100, "1");
        }
        let theirs = h.affinity(100);
        kp.reconcile_queue0(&[], &[]);
        assert_eq!(h.affinity(100), theirs);
        assert!(!record_path(&h.state()).exists(), "the record is dropped");
    }

    /// The kernel takes the mask and does not move delivery (a
    /// kernel-managed or driver-pinned vector). That is NOT a placement:
    /// the port is reported unplaced with where it really fires, the
    /// record stays so the mask can be put back, and every later
    /// reconcile judges by delivery — including one whose mask still
    /// reads as ours while delivery has moved away.
    #[test]
    fn a_mask_the_kernel_does_not_follow_is_not_a_placement() {
        let h = Host::new("follow");
        h.port("eth2", 100, 4);
        let set_effective = |v: &str| {
            std::fs::write(
                h.irq().join("100").join("effective_affinity_list"),
                format!("{v}\n"),
            )
            .unwrap()
        };
        set_effective("0");
        let want = vec!["eth2".to_string()];
        let mut kp = h.path(vec![3]);
        kp.reconcile_queue0(&want, &[]);
        let rec = load(&h.state()).unwrap().irqs[0].clone();
        assert_eq!(
            h.affinity(100),
            rec.placed.to_string(),
            "the mask was written"
        );
        assert!(
            matches!(&kp.queue0_irqs()[..], [(_, Queue0Irq::Unplaced { why })]
                if why.contains("still delivers it on 0")),
            "{:?}",
            kp.queue0_irqs()
        );

        // The kernel follows late: now it is placed.
        set_effective(&rec.placed.to_string());
        kp.reconcile_queue0(&want, &[]);
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Placed { cpu, .. })] if *cpu == rec.placed
        ));

        // Delivery moves away while the mask still reads as ours: the
        // reconcile compares delivery, not the mask, and says so.
        set_effective("5");
        kp.reconcile_queue0(&want, &[]);
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Unplaced { why })] if why.contains("still delivers it on 5")
        ));

        // The record kept the prior: the teardown puts the mask back.
        kp.reconcile_queue0(&[], &[]);
        assert_eq!(h.affinity(100), "0");
        assert!(!record_path(&h.state()).exists());
    }

    /// A RE-placement whose write is refused leaves the record saying
    /// where the IRQ really is. Here the CPU it was placed on has become
    /// one of VPP's, the move to another is refused, and the record
    /// must still name the old CPU — so the teardown recognises the
    /// IRQ as ours and puts the ORIGINAL prior back, rather than reading
    /// it as moved by someone else and dropping the record.
    #[test]
    fn a_refused_replacement_keeps_the_record_restorable() {
        let h = Host::new("refused");
        h.port("eth2", 100, 4);
        let want = vec!["eth2".to_string()];
        h.path(vec![17]).reconcile_queue0(&want, &[]);
        let first = load(&h.state()).unwrap().irqs[0].clone();
        assert_eq!(first.prior, "0");
        assert_eq!(h.affinity(100), first.placed.to_string());

        // VPP now owns that CPU, so the planner must move the IRQ — and
        // the kernel refuses the write.
        let mut kp = h
            .path(vec![first.placed, 17])
            .with_writer(Box::new(|_, _, _| Err("write refused (EIO)".to_string())));
        kp.reconcile_queue0(&want, &[]);
        assert_eq!(h.affinity(100), first.placed.to_string(), "nothing moved");
        assert_eq!(
            load(&h.state()).unwrap().irqs,
            vec![first.clone()],
            "the record still names the CPU the IRQ is on, and the original prior"
        );
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Unplaced { why })] if why.contains("write refused")
                && why.contains(&format!("still on cpu {}", first.placed))
        ));

        // The teardown restores the original affinity.
        h.path(vec![17]).reconcile_queue0(&[], &[]);
        assert_eq!(h.affinity(100), "0");
        assert!(!record_path(&h.state()).exists());
    }

    /// No eligible CPU: everything is VPP's, isolated or cpu0. The IRQ
    /// is left where it is and the port is reported unplaced, named.
    #[test]
    fn no_free_cpu_leaves_the_irq_and_names_the_port() {
        let h = Host::new("full");
        h.port("eth2", 100, 4);
        let vpp: Vec<u16> = (1..=17).filter(|c| *c != 12).collect();
        let mut kp = h.path(vpp);
        kp.reconcile_queue0(&["eth2".to_string()], &[]);
        assert_eq!(h.affinity(100), "0", "untouched");
        let irqs = kp.queue0_irqs();
        assert!(
            matches!(&irqs[..], [(i, Queue0Irq::Unplaced { why })]
                if i == "eth2" && why.contains("no CPU outside VPP's cores")),
            "{irqs:?}"
        );
        assert!(!record_path(&h.state()).exists());
    }

    /// Another boot's record describes IRQs the reboot already reset:
    /// dropped without a write, by the daemon and by detach alike.
    #[test]
    fn a_record_from_another_boot_is_never_restored() {
        let h = Host::new("boot");
        h.port("eth2", 100, 4);
        h.path(vec![3]).reconcile_queue0(&["eth2".to_string()], &[]);
        let placed = h.affinity(100);
        assert_eq!(restore_recorded(&h.state(), &h.irq(), "boot-b"), Ok(0));
        assert_eq!(h.affinity(100), placed, "nothing written");
        assert!(!record_path(&h.state()).exists());

        // A daemon of the next boot drops it on load the same way, and
        // so does not take the stale placement as its prior.
        h.path(vec![3]).reconcile_queue0(&["eth2".to_string()], &[]);
        let next = LiveKernelPath::with_seams(
            [h.net(), h.irq(), h.base.join("cpu"), h.state()],
            vec![3],
            Vec::new(),
            "boot-b".into(),
            Box::new(|_| Ok(Vec::new())),
        );
        assert!(next.queue0_irqs().is_empty());
        assert!(!record_path(&h.state()).exists());
        assert_eq!(h.affinity(100), placed, "still nothing written");
    }

    /// An unreadable record holds priors nothing else knows: it is left
    /// for inspection, and no placement is made that could not be
    /// recorded beside them.
    #[test]
    fn an_unreadable_record_freezes_placement_and_is_left_alone() {
        let h = Host::new("frozen");
        h.port("eth2", 100, 4);
        std::fs::write(record_path(&h.state()), b"{ not json").unwrap();
        let mut kp = h.path(vec![3]);
        kp.reconcile_queue0(&["eth2".to_string()], &[]);
        assert_eq!(h.affinity(100), "0", "nothing moved");
        assert_eq!(
            std::fs::read(record_path(&h.state())).unwrap(),
            b"{ not json",
            "left for inspection"
        );
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Unplaced { why })] if why.contains("unreadable")
        ));
        assert!(restore_recorded(&h.state(), &h.irq(), "boot-a").is_err());
    }

    /// A port with no `-rxtx-0` vector cannot have queue 0 told apart:
    /// reported unplaced rather than guessing a vector.
    #[test]
    fn a_port_without_a_named_queue0_vector_is_not_guessed() {
        let h = Host::new("noname");
        let msi = h.net().join("eth7/device/msi_irqs");
        std::fs::create_dir_all(&msi).unwrap();
        std::fs::write(msi.join("50"), "").unwrap();
        std::fs::create_dir_all(h.irq().join("50")).unwrap();
        std::fs::write(h.irq().join("50/smp_affinity_list"), "0\n").unwrap();
        let mut kp = h.path(vec![3]);
        kp.reconcile_queue0(&["eth7".to_string()], &[]);
        assert_eq!(h.affinity(50), "0");
        assert!(matches!(
            &kp.queue0_irqs()[..],
            [(_, Queue0Irq::Unplaced { why })] if why.contains("eth7-rxtx-0")
        ));
    }
}
