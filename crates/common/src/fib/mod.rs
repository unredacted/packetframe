//! PacketFrame FIB trait shapes shared across userspace modules (Option F).
//!
//! Phase 1 defines only the trait surfaces so Phase 2-3 can land
//! concrete implementations (BMP station, netlink neighbor listener,
//! FibProgrammer) without churning the shape. No impls here, the
//! fast-path module owns its own concrete impls under
//! `crates/modules/fast-path/src/fib/`.

pub mod asn;

use std::net::IpAddr;

// --- RouteSource ------------------------------------------------------

/// A stream of BGP route events. Concrete impls include the BMP
/// station (bird 2.17 Loc-RIB RFC 9069) and, potentially, file / MRT
/// replay for testing and offline validation.
///
/// `run` is blocking in the sync sense or a long-lived async task;
/// concrete impls decide. It must consume `shutdown` cooperatively
/// and drain pending events before returning.
pub trait RouteSource: Send {
    /// Run the source. Emits `RouteEvent`s via the provided sink
    /// until `shutdown` signals quit. Returns on error or clean
    /// shutdown.
    ///
    /// Phase 1 sink / shutdown types are intentionally unspecified
    /// at the trait level, Phase 3 lands a concrete channel pair
    /// under `crates/modules/fast-path/src/fib/` along with the
    /// BMP station impl.
    fn run(&mut self) -> Result<(), RouteSourceError>;
}

/// Events emitted by a [`RouteSource`]. Consumed by the
/// `FibProgrammer` to maintain the BPF maps.
#[derive(Debug, Clone)]
pub enum RouteEvent {
    /// A peer came up. Used by the programmer to track per-peer
    /// route sets; on `PeerDown` the programmer withdraws everything
    /// tagged with this `peer_id`.
    PeerUp {
        peer_id: PeerId,
        peer_ip: IpAddr,
        peer_asn: u32,
    },
    /// A peer went down; the programmer removes all routes tagged
    /// with this `peer_id`.
    PeerDown { peer_id: PeerId },
    /// Route announcement.
    ///
    /// `path_id` is `Some(_)` only when RFC 7911 ADD-PATH has been
    /// negotiated on the source session; `None` otherwise. Sources that
    /// never negotiate ADD-PATH always emit `None`. The FibProgrammer
    /// keys its per-advertisement state by `(peer_id, path_id)` so that
    /// multiple paths per prefix can coexist and be aggregated into an
    /// ECMP group.
    ///
    /// `local_pref` carries the BGP LOCAL_PREF attribute when the source
    /// is a BGP-like protocol; `None` for non-BGP sources (netlink,
    /// connected-fast-path seeding) and for BGP UPDATEs that omit the
    /// attribute. The FibProgrammer filters the per-prefix NH union to
    /// the maximum local-pref tier across the prefix's advertisements,
    /// so operator-encoded preferences (e.g., IX peers at LP 150 vs
    /// transit at LP 100) survive ADD-PATH aggregation: ECMP forms
    /// within a tier, not across tiers. Missing local_pref is treated
    /// as RFC 4271's default of 100.
    ///
    /// `origin_asn` is the AS that originated the route: the last AS of
    /// its AS_PATH when that names exactly one, the session's own AS for
    /// a path with none (a route the local AS originates), `None` when the
    /// source is not BGP or the path ends in a set. The FibProgrammer
    /// publishes it, from the same tier as the nexthops, for flow
    /// export's AS fields ([`asn::AsnTable`]).
    Add {
        peer_id: PeerId,
        prefix: IpPrefix,
        nexthops: Vec<IpAddr>,
        path_id: Option<u32>,
        local_pref: Option<u32>,
        origin_asn: Option<u32>,
    },
    /// Route withdrawal. `path_id` matches the `Add` it pairs with;
    /// see [`RouteEvent::Add`] for semantics. `local_pref` is not part
    /// of the withdrawal key because the FibProgrammer looks up the
    /// advertisement by `(peer_id, path_id)` and removes it regardless
    /// of its stored LP.
    Del {
        peer_id: PeerId,
        prefix: IpPrefix,
        path_id: Option<u32>,
    },
    /// The RouteSource finished its initial RIB dump (all known
    /// peers have quiesced). The programmer uses this to garbage-
    /// collect entries left over from a prior session.
    InitiationComplete,
    /// The RouteSource reconnected after a disconnect. Programmer
    /// should stale-and-reconcile: mark the RouteSource's entries
    /// "not-yet-seen", clear the mark as `Add` events arrive, and GC
    /// anything still marked at the next `InitiationComplete`.
    ///
    /// Entries under a [`PeerId::local_arp`] peer are not the
    /// RouteSource's and are never marked. The neighbour resolver
    /// injects them and no session re-announces them, so marking them
    /// made every reconnect delete them.
    Resync,
}

/// Opaque peer identifier assigned by the RouteSource. For BMP this
/// derives from the per-peer header's `peer_address + peer_distinguisher`;
/// for the iBGP source, a hash of `(listen_addr, peer_asn)`. The
/// FibProgrammer treats it as a transparent handle, scoped per-source
/// so that a `PeerDown` from one feed never tears down routes another
/// feed installed.
///
/// Two namespaces, one constructor each:
///
/// - **`local_arp(ifindex)`** (v0.2.1) is the neighbour resolver's, for
///   the connected fast-path feature
///   ([`crate::config::ModuleDirective::LocalPrefix`]) and
///   `fallback-default`: the high bit of the 64-bit space is set, the
///   next 31 bits are zeroed, and the low 32 bits hold the kernel
///   ifindex. `as_local_arp_ifindex` recovers the per-iface scope so the
///   programmer can withdraw a single iface's worth of /32s on
///   `RTM_DELLINK`.
/// - **`route_source(key)`** is every route feed's, and never sets the
///   high bit, so no feed id can be a local-ARP one. Every RouteSource
///   must build its ids with it.
///
/// The separation has to hold by construction. Feed ids are hashes of
/// fields the feed's sender chooses (a BMP peer distinguisher, a BGP
/// ASN), and `DefaultHasher` uses fixed keys, so a sender can search
/// offline for a key whose hash lands in the local-ARP layout. The
/// programmer exempts that namespace from the reconnect GC, so a
/// route under such an id would outlive the session that sent it
/// (security review finding).
///
/// `Ord` / `PartialOrd` are derived (lexicographic on the wrapped
/// `u64`) so `PeerId` can key a `BTreeMap` / `BTreeSet`. The
/// FibProgrammer uses `BTreeMap<(PeerId, Option<u32>), _>` for its
/// per-advertisement state so iteration order is stable across
/// process runs without an explicit sort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub u64);

impl PeerId {
    /// High-bit marker that distinguishes [`PeerId::local_arp`] values
    /// from [`PeerId::route_source`] ones, which never set it. See the
    /// type-level docs.
    const LOCAL_ARP_MARKER: u64 = 1u64 << 63;

    /// The 31 bits between the marker and the ifindex, which
    /// [`Self::local_arp`] leaves zero.
    ///
    /// Requiring them is what makes this a NAMESPACE rather than "any
    /// value with the top bit set", and the type-level claim that
    /// collision with a hashed PeerId is negligible is a claim about
    /// the whole 32-bit layout — half of all hashes have the top bit
    /// set, so the marker alone separates nothing. The predicate below
    /// checked only the marker while this doc described all three
    /// parts; the first consumer to depend on it inherited a coin flip
    /// (review finding).
    const LOCAL_ARP_RESERVED: u64 = 0x7FFF_FFFF_0000_0000;

    /// Synthesize a per-iface PeerId for the v0.2.1 connected
    /// fast-path source. `ifindex` is the kernel ifindex; PeerDown
    /// for this PeerId withdraws every /32 the resolver registered
    /// behind that iface.
    pub fn local_arp(ifindex: u32) -> Self {
        Self(Self::LOCAL_ARP_MARKER | (ifindex as u64))
    }

    /// A route feed's PeerId for the peer identified by `key`. Stable
    /// across reconnects and process runs for the same key, and never
    /// in the local-ARP namespace, whatever the key; see the type-level
    /// docs for why that must not rest on the hash.
    pub fn route_source(key: &impl std::hash::Hash) -> Self {
        use std::hash::Hasher;
        let mut h = std::collections::hash_map::DefaultHasher::new();
        key.hash(&mut h);
        Self::from_route_source_hash(h.finish())
    }

    /// Clearing the marker is enough: [`Self::as_local_arp_ifindex`]
    /// requires it set. 63 bits stay for telling feed peers apart.
    fn from_route_source_hash(hash: u64) -> Self {
        Self(hash & !Self::LOCAL_ARP_MARKER)
    }

    /// `Some(ifindex)` when this PeerId came from
    /// [`Self::local_arp`]; `None` otherwise.
    ///
    /// Tests the FULL layout — marker set, reserved field clear — not
    /// the marker alone. See [`Self::LOCAL_ARP_RESERVED`].
    pub fn as_local_arp_ifindex(self) -> Option<u32> {
        if self.0 & Self::LOCAL_ARP_MARKER != 0 && self.0 & Self::LOCAL_ARP_RESERVED == 0 {
            Some((self.0 & 0xFFFF_FFFF) as u32)
        } else {
            None
        }
    }
}

// --- Table completeness ----------------------------------------------

/// Drift at or below which the mirror counts as converged, for the
/// purpose of **letting traffic be steered into it**.
///
/// A separate constant from the integrity checker's own warn threshold
/// even though both start at 1%, because they answer different
/// questions and will drift apart the moment either is tuned. The
/// checker asks "should an operator look at this?"; this asks "may we
/// divert packets into it?".
///
/// What it is actually separating is **"bird's initial dump is still
/// arriving"** — where the mirror holds a fraction of the table — from
/// an ordinary converged state with BGP churn on top. That is a gap of
/// tens of percent, so a modest threshold does the job while tolerating
/// the churn a tighter one would trip over. A gate that refuses during
/// normal operation is a gate operators turn off.
///
/// The residual is deliberate and bounded: both tiers mirror the same
/// table, so a prefix missing here is missing from the eBPF tier too.
/// Steering makes it worse rather than new — an unsteered miss falls to
/// the kernel path, a steered one is dropped by VPP — which is why the
/// gate exists at all, and why it is sized to catch the large case.
pub const STEER_MAX_DRIFT: f64 = 0.01;

/// How old a completeness report may be and still be acted on.
///
/// The publisher's cadence is ~5 minutes, so this tolerates two missed
/// runs rather than blocking a rollout step on one slow `birdc`. It is
/// generous because of what the report says: "the table had converged".
/// A table does not un-converge while nobody is looking — and the case
/// that would matter, a daemon restart mid-dump, cannot produce a stale
/// report at all, since the handle lives in memory and a fresh process
/// starts with none.
pub const STEER_MAX_REPORT_AGE: std::time::Duration = std::time::Duration::from_secs(900);

/// One comparison of the mirror against its authority.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompletenessReport {
    /// What the authority says it has — whichever daemon
    /// `integrity-authority` names.
    pub authority_routes: u64,
    /// What our mirror holds that a route source delivered: the
    /// prefixes the authority could have counted. Not the whole mirror,
    /// which also holds the neighbour resolver's `local-prefix` host
    /// routes and any `fallback-default` — no authority counts those,
    /// and on a small table they outnumber it.
    pub mirror_routes: u64,
    /// Routes the second tier is fed that no route source delivered: a
    /// `fallback-default` with no session default under it. Outside
    /// `mirror_routes` for the reason above, and reported because a
    /// consumer that counts what it was fed holds them too
    /// ([`TableCompleteness::attests_fed`]).
    pub unsourced_routes: u64,
    /// When the comparison was made.
    pub at: std::time::Instant,
}

impl CompletenessReport {
    /// How far the mirror is from the authority, as a fraction of the
    /// authority's count. `None` when the authority reports zero, which
    /// is not a 100%-complete mirror — it is no basis for a judgement.
    pub fn drift(&self) -> Option<f64> {
        if self.authority_routes == 0 {
            return None;
        }
        let a = self.authority_routes as f64;
        Some((a - self.mirror_routes as f64).abs() / a)
    }
}

/// The verdict a steering decision acts on.
#[derive(Debug, Clone, PartialEq)]
pub enum Completeness {
    /// Safe to divert traffic into.
    Converged { drift: f64 },
    /// The mirror is measurably short of the authority.
    Incomplete {
        drift: f64,
        authority: u64,
        mirror: u64,
    },
    /// The mirror holds substantially MORE than the authority claims.
    ///
    /// Not a loading state, and not a drift figure worth printing — it
    /// means the thing being asked is not the thing feeding us. Seen on
    /// first contact: the box had a local `birdc` answering for its own
    /// near-empty bird while the table arrived from a different router,
    /// and the "% short" arithmetic reported 6852510%. Steering is still
    /// refused — an authority we cannot trust is no basis for diverting
    /// traffic — but the reason has to say which problem it is.
    AuthorityMismatch { authority: u64, mirror: u64 },
    /// There is a report, but it is too old to act on.
    Stale { age: std::time::Duration },
    /// No report at all, or none that supports a judgement.
    Unknown { why: &'static str },
    /// Disqualified regardless of the counts — see [`Revocation`].
    /// Sticky: it clears only on a clean, converged observation.
    Ineligible(Revocation),
}

/// Why an otherwise-successful sample still cannot judge completeness:
/// the authority answered, and answered zero.
///
/// A named constant because two places need to agree on it —
/// [`assess`] produces it and [`Completeness::authority_is_at_fault`]
/// classifies it — and a string literal compared in one place against a
/// literal written in another is a pair that drifts silently the first
/// time someone rewords the message.
pub const ZERO_ROUTE_AUTHORITY: &str = "the authority reports zero routes";

impl Completeness {
    /// Whether the AUTHORITY is the thing that is wrong — as opposed to
    /// a check that has not run yet, a report that aged out, or a
    /// mirror still filling.
    ///
    /// The distinction consumers actually act on, because it decides
    /// what an operator is told: wait, or go and look at bird. Both
    /// arms here describe an authority that is answering and whose
    /// answer cannot describe this mirror — one holding far fewer
    /// routes than the mirror, or none at all — and no amount of
    /// waiting or converging changes either. Everything else resolves
    /// as the system settles.
    ///
    /// `Unknown { ZERO_ROUTE_AUTHORITY }` belongs here rather than with
    /// the transient unknowns, and that is the whole reason this
    /// predicate exists: `assess` returns it BEFORE the mismatch
    /// branch, so an empty bird against a full mirror — the fully-empty
    /// form of the 2026-08-12 shadow incident, which survived only
    /// because that box had 13 routes rather than 0 — was classified as
    /// self-clearing and promised a wait that could never end (review
    /// finding).
    pub fn authority_is_at_fault(&self) -> bool {
        match self {
            Completeness::AuthorityMismatch { .. } => true,
            Completeness::Unknown { why } => *why == ZERO_ROUTE_AUTHORITY,
            // The authority is working correctly here — it is the
            // deployment it is describing that is disqualified. Calling
            // this an authority fault would send an operator to check
            // vtysh when the answer is in their BGP config or in an
            // upstream that has not finished loading.
            Completeness::Ineligible(_) => false,
            Completeness::Converged { .. }
            | Completeness::Incomplete { .. }
            | Completeness::Stale { .. } => false,
        }
    }

    /// Whether traffic may be steered on the strength of this.
    ///
    /// Only `Converged` says yes. `Unknown` deliberately does **not** —
    /// "I could not establish this" is not the same as "there is no
    /// constraint", and reading it as permission is the exact shape that
    /// has produced the worst bugs in this subsystem. Deployments with
    /// no authority to compare against say so in config rather than
    /// arriving here.
    pub fn permits_steering(&self) -> bool {
        matches!(self, Completeness::Converged { .. })
    }

    /// Operator-facing reason, for the refusal message.
    pub fn describe(&self) -> String {
        match self {
            Completeness::Converged { drift } => {
                format!("converged ({:.3}% drift)", drift * 100.0)
            }
            Completeness::Incomplete {
                drift,
                authority,
                mirror,
            } => format!(
                "the route mirror holds {mirror} of the authority's {authority} routes \
                 ({:.2}% short) — it is probably still loading",
                drift * 100.0
            ),
            Completeness::AuthorityMismatch { authority, mirror } => format!(
                "the route mirror holds {mirror} routes but the authority reports only \
                 {authority} — that is not the authority feeding this mirror. Check which \
                 daemon `integrity-authority` reads — `birdc` asks the local bird, `frr` \
                 asks the local FRR through vtysh — and whether that is the one this \
                 box's routes come from. Where they legitimately come from elsewhere, \
                 `require-table-complete off` is the right answer — but it is read once at \
                 bring-up, so the daemon has to be RESTARTED for it. A reload is refused by \
                 name rather than accepted and ignored, so there is nothing to try first"
            ),
            Completeness::Stale { age } => format!(
                "the last completeness check was {}s ago, too old to act on",
                age.as_secs()
            ),
            Completeness::Unknown { why } => format!("completeness is unknown: {why}"),
            Completeness::Ineligible(r) => format!(
                "the authority disqualifies this mirror: {}. Not a count problem, and \
                 waiting will not clear it — it clears only when a full check comes \
                 back clean AND the counts agree",
                r.describe()
            ),
        }
    }
}

/// Turn a report into a verdict. Pure, so the rule is testable without
/// a bird, a VPP or a NIC.
pub fn assess(
    report: Option<CompletenessReport>,
    now: std::time::Instant,
    max_drift: f64,
    max_age: std::time::Duration,
) -> Completeness {
    let Some(r) = report else {
        return Completeness::Unknown {
            why: "no check has run yet",
        };
    };
    // Age first. A report whose drift looks fine but which predates
    // anything we care about is not evidence, and reporting its drift
    // would invite acting on it.
    let age = now.saturating_duration_since(r.at);
    if age > max_age {
        return Completeness::Stale { age };
    }
    let Some(drift) = r.drift() else {
        return Completeness::Unknown {
            why: ZERO_ROUTE_AUTHORITY,
        };
    };
    if drift <= max_drift {
        return Completeness::Converged { drift };
    }
    // Which side is short decides which problem this is, and they lead
    // somewhere different. Short of the authority is a mirror still
    // loading — wait. Larger than the authority cannot be a loading
    // state at all; it means the authority is not the one feeding this
    // mirror, and no amount of waiting fixes it.
    if r.mirror_routes > r.authority_routes {
        return Completeness::AuthorityMismatch {
            authority: r.authority_routes,
            mirror: r.mirror_routes,
        };
    }
    Completeness::Incomplete {
        drift,
        authority: r.authority_routes,
        mirror: r.mirror_routes,
    }
}

/// Where the route mirror publishes how complete it is, for the second
/// forwarding tier to read before diverting traffic.
///
/// A shared handle rather than a copy, and a `std` lock rather than
/// tokio's, because the two ends live in different worlds: the publisher
/// is the fast-path's async integrity checker, the reader is
/// vpp-offload's synchronous supervision loop. Neither should have to
/// adopt the other's runtime to answer one question.
///
/// The loader owns it and hands the same object to both, exactly as it
/// does for the route feed and the allowlist.
/// Why the mirror is disqualified regardless of what the counts say.
///
/// A count comparison answers "is the mirror as big as the authority's
/// table". These are the conditions under which that question is not
/// the one that matters, because the authority's own table is not yet
/// the whole table or is not the one feeding us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    /// An upstream the operator declared has not finished loading for
    /// its CURRENT session. Both sides then fill together and the
    /// counts agree the whole way up, so the comparison is vacuous.
    UpstreamNotReady(String),
    /// Something narrows what the authority exports to us, so its table
    /// and our mirror are not supposed to match and the drift figure
    /// means nothing. Invisible to the counts: at a 1% tolerance a
    /// filter dropping 5,000 of a million still reads Converged.
    UnsupportedExport(String),
}

impl Revocation {
    pub fn describe(&self) -> &str {
        match self {
            Revocation::UpstreamNotReady(why) | Revocation::UnsupportedExport(why) => why,
        }
    }
}

/// What one run of an authority check saw.
#[derive(Debug, Clone, PartialEq)]
pub enum AuthorityObservation {
    /// Read in full, nothing disqualifying, here is the comparison.
    Clean(CompletenessReport),
    /// Read, and something disqualifies the mirror.
    Disqualified(Revocation),
    /// Read in full, and the one thing disqualifying the mirror is that
    /// declared upstreams have not finished loading for their current
    /// session: every reading answered, nothing narrows the export, no
    /// session moved, the feed's families are declared and a seed has
    /// been spoken to. A disqualification like any other for the verdict
    /// (the revocation is recorded and sticky). What it adds is
    /// [`TableCompleteness::loading_only`], for the one consumer that may
    /// act on a mirror whose authority is still filling: a fresh VPP
    /// over a route-ledger seed (vpp-offload's seeded fresh door).
    Loading(Revocation),
    /// Could not be read at all — a timeout, unparseable output. Says
    /// nothing about the mirror either way.
    Unreadable,
}

#[derive(Debug, Default)]
struct CompletenessState {
    report: Option<CompletenessReport>,
    /// Sticky. Survives every observation that is not a clean,
    /// converged one.
    revoked: Option<Revocation>,
    /// When the most recent READABLE observation was
    /// [`AuthorityObservation::Loading`]. Not sticky, unlike `revoked`:
    /// any other readable observation clears it, because it claims
    /// something about the latest reading and nothing older. An
    /// unreadable one leaves it, as it leaves everything, and the
    /// consumer ages it.
    loading_at: Option<std::time::Instant>,
}

/// Where the route mirror publishes how complete it is, for the second
/// forwarding tier to read before diverting traffic.
///
/// A shared handle rather than a copy, and a `std` lock rather than
/// tokio's, because the two ends live in different worlds: the publisher
/// is the fast-path's async integrity checker, the reader is
/// vpp-offload's synchronous supervision loop. Neither should have to
/// adopt the other's runtime to answer one question.
///
/// The loader owns it and hands the same object to both, exactly as it
/// does for the route feed and the allowlist.
///
/// **Eligibility lives in the same lock payload as the report**, and
/// not beside it, for the reason [`Self::latest_verdict`] exists: a
/// consumer reading the two separately can have a publish land between
/// them and pair one observation's verdict with another's evidence.
#[derive(Debug, Default)]
pub struct TableCompleteness {
    state: std::sync::RwLock<CompletenessState>,
    /// How a reader asks the authority to check now rather than at its
    /// interval ([`Self::request_check`]).
    ask: CheckAsk,
}

/// The authority's "check now" hook, installed by whoever runs the
/// authority ([`TableCompleteness::set_check_requester`]). A closure
/// rather than a channel, so this crate needs no async runtime for it.
#[derive(Default)]
struct CheckAsk(std::sync::Mutex<Option<std::sync::Arc<dyn Fn() + Send + Sync>>>);

impl std::fmt::Debug for CheckAsk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set = self.0.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_tuple("CheckAsk").field(&set).finish()
    }
}

impl TableCompleteness {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install how [`Self::request_check`] reaches the running authority,
    /// replacing any earlier one. The authority only coalesces requests;
    /// how often to ask is the reader's to bound.
    pub fn set_check_requester(&self, ask: impl Fn() + Send + Sync + 'static) {
        *self.ask.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(std::sync::Arc::new(ask));
    }

    /// Ask the authority for a check now, as well as at its interval: for
    /// a reader holding something back on its word, whose evidence has
    /// just changed (vpp-offload's fresh hold, once VPP holds the whole
    /// mirror). Returns whether an authority is listening. Never blocks.
    pub fn request_check(&self) -> bool {
        let ask = self.ask.0.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match ask {
            Some(ask) => {
                ask();
                true
            }
            None => false,
        }
    }

    /// Record a comparison from an authority that cannot disqualify.
    ///
    /// `birdc` is the case: it reports two counts and has no notion of
    /// eligibility, so a report is the whole of what it observes. It
    /// deliberately leaves `revoked` alone rather than clearing it —
    /// not as a courtesy, but because an authority that cannot *set*
    /// revocation has no standing to lift one. The two writers are
    /// never both live (the authority is chosen once, at load, and
    /// `integrity-authority` is restart-only), so in practice a handle
    /// written through here has no revocation to leave.
    pub fn publish(&self, report: CompletenessReport) {
        self.state.write().expect("completeness lock").report = Some(report);
    }

    /// Record one run of an authority that can disqualify the mirror.
    ///
    /// Revocation is **sticky**. It survives later timeouts,
    /// unparseable output and partial reads, and clears only on an
    /// observation that is clean AND whose counts agree — because
    /// "readiness came back" is not the same as "the mirror is now
    /// right", and a retained report must never become renewed
    /// permission.
    pub fn record(&self, obs: AuthorityObservation) {
        let mut st = self.state.write().expect("completeness lock");
        match obs {
            AuthorityObservation::Clean(report) => {
                // Judged here rather than by the caller so the clearing
                // rule lives in one place, next to the field it
                // guards.
                let converged = matches!(
                    assess(
                        Some(report),
                        std::time::Instant::now(),
                        STEER_MAX_DRIFT,
                        STEER_MAX_REPORT_AGE,
                    ),
                    Completeness::Converged { .. }
                );
                st.report = Some(report);
                st.loading_at = None;
                if converged {
                    st.revoked = None;
                }
            }
            AuthorityObservation::Disqualified(r) => {
                st.revoked = Some(r);
                st.loading_at = None;
            }
            AuthorityObservation::Loading(r) => {
                st.revoked = Some(r);
                st.loading_at = Some(std::time::Instant::now());
            }
            // Deliberately nothing. An observation failure is not
            // evidence about the mirror, so the previous report stands
            // under the ordinary age policy — and a standing revocation
            // stands too.
            AuthorityObservation::Unreadable => {}
        }
    }

    /// When the most recent readable observation found the declared
    /// upstreams still loading and nothing else wrong
    /// ([`AuthorityObservation::Loading`]), or `None` when it found
    /// anything else, or nothing has been read.
    ///
    /// Not a verdict and not permission: the verdict over such an
    /// observation is `Ineligible`, and `permits_steering` stays false.
    /// It is the narrower fact one consumer needs, which the sticky
    /// revocation cannot give it. A clean observation whose counts
    /// disagree leaves the loading revocation standing (only a
    /// converged one clears it), so reading "still loading" off the
    /// verdict would read a count mismatch as loading. This answers for
    /// the latest reading only.
    pub fn loading_only(&self) -> Option<std::time::Instant> {
        self.state.read().expect("completeness lock").loading_at
    }

    /// Whether the authority's CURRENT word is yes for a mirror of
    /// `mirror_now` routes: the verdict permits steering AND the report
    /// it came from still describes a mirror that size, under the same
    /// drift bound the verdict enforces. The verdict alone is not
    /// enough, because a report may be up to `STEER_MAX_REPORT_AGE` old
    /// and the mirror can have moved since: a GC that removed most of it
    /// would still read `Converged`.
    ///
    /// One read for both halves — the verdict and the report it came from
    /// have to describe the SAME sample, or a publish landing between two
    /// separate reads recomputes one report's drift against another
    /// report's verdict.
    pub fn attests(&self, mirror_now: u64) -> bool {
        self.attests_with(|_| mirror_now)
    }

    /// [`Self::attests`] for a consumer counting what the fast path FED
    /// it, which includes the report's `unsourced_routes` (a
    /// `fallback-default`): those come off `fed_now` before the
    /// comparison, so one fallback route on a 14-route table is not 7%
    /// drift.
    pub fn attests_fed(&self, fed_now: u64) -> bool {
        self.attests_with(|r| fed_now.saturating_sub(r.unsourced_routes))
    }

    fn attests_with(&self, mirror_now: impl FnOnce(&CompletenessReport) -> u64) -> bool {
        let (report, verdict) = self.latest_verdict();
        verdict.permits_steering()
            && report.is_some_and(|r| {
                CompletenessReport {
                    mirror_routes: mirror_now(&r),
                    ..r
                }
                .drift()
                .is_some_and(|d| d <= STEER_MAX_DRIFT)
            })
    }

    /// Deliberately **no** `revocation()` accessor.
    ///
    /// It existed for one draft and was the exact hazard
    /// [`Self::latest_verdict`] was written to close, reintroduced one
    /// method over: a consumer reading eligibility and the report
    /// separately can have a `record` land between the two and pair one
    /// observation's disqualification with another's evidence. Anything
    /// that needs to know reads `Completeness::Ineligible` off the
    /// verdict, which comes out of the same lock acquisition as the
    /// report it overrides.
    pub fn latest(&self) -> Option<CompletenessReport> {
        self.state.read().expect("completeness lock").report
    }

    /// The verdict now, under the steering policy.
    pub fn verdict(&self) -> Completeness {
        self.latest_verdict().1
    }

    /// The verdict **and the report it was read from**, under one lock
    /// acquisition.
    ///
    /// For callers that need to know WHICH sample produced a verdict —
    /// `CompletenessReport::at` is the sample's identity, and a consumer
    /// asking "have two distinct checks now said this?" cannot get that
    /// from `verdict()` and `latest()` called separately: a publish
    /// landing between the two returns a verdict from one report and a
    /// timestamp from the next.
    pub fn latest_verdict(&self) -> (Option<CompletenessReport>, Completeness) {
        let st = self.state.read().expect("completeness lock");
        let latest = st.report;
        // A revocation outranks the counts, and is read under the same
        // lock acquisition as the report it overrides — the whole
        // reason this method exists.
        if let Some(r) = &st.revoked {
            return (latest, Completeness::Ineligible(r.clone()));
        }
        (
            latest,
            assess(
                latest,
                std::time::Instant::now(),
                STEER_MAX_DRIFT,
                STEER_MAX_REPORT_AGE,
            ),
        )
    }
}

/// Whether the route feed's transport session is up right now —
/// written by whichever session owner feeds the mirror (the BGP
/// listener or the BMP station), read by consumers that must
/// distinguish "the source finished loading" from "the source is gone
/// and left its last answer standing".
///
/// Out-of-band of the route-event stream on purpose: the BGP listener
/// deliberately does NOT wipe the mirror on session loss — stale
/// forwarding while bird restarts beats an empty table — so session
/// lifecycle cannot be inferred downstream from route events, and a
/// count of mirror routes says nothing about liveness (review
/// finding: neighbour-synthesized local routes alone can number in
/// the hundreds, so no husk-size bound works either).
#[derive(Debug, Default)]
pub struct FeedSession {
    /// Liveness and epoch in ONE word: bit 0 is up, the rest is the
    /// epoch count.
    ///
    /// They were two atomics, and a consumer reading them separately
    /// could see `up` from after a raise and the epoch from before its
    /// increment — caching a stale baseline, then reading the
    /// increment on its next tick and classifying an ordinary FIRST
    /// raise as a session flap (review finding). That costs the
    /// attestation, which demotes the release gate to its zero-rate
    /// posture, which a continuously churning feed never satisfies:
    /// the deferral never releases. Publishing the epoch first with
    /// release/acquire would close that direction only; one word makes
    /// the pair inseparable in both, and there is no ordering left to
    /// reason about at the call sites.
    state: std::sync::atomic::AtomicU64,
    /// Stream activity the mirror cannot see: a reconnect's dump
    /// REANNOUNCES mostly-unchanged routes, which take the
    /// programmer's no-change early return and never reach the mirror
    /// — so a mutation counter reads quiet while the dump is actively
    /// streaming (review finding). The session owner bumps this on
    /// every UPDATE / RouteMonitoring frame, and the release gate
    /// folds it into its activity rate: quiet means the STREAM went
    /// quiet, not merely that nothing changed.
    pulses: std::sync::atomic::AtomicU64,
    /// Wall-clock second at which a whole seed reaches the ledger's
    /// `max-age`, written once by [`FeedSession::mark_seed_whole`] before
    /// its bit. 0 until then.
    seed_expires_at_unix: std::sync::atomic::AtomicU64,
}

/// A coupled reading of a [`FeedSession`]'s liveness and epoch.
///
/// [`FeedSession::liveness`] is the only reader, deliberately: separate
/// `is_up()` / `epoch_count()` accessors are what let a consumer mix a
/// post-raise liveness with a pre-increment epoch. A consumer deciding
/// "live, and is this the same session I baselined against" reaches
/// that decision from one observation or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeedLiveness {
    pub up: bool,
    /// Down-to-up transitions. See [`FeedSession::set_up`].
    pub epoch: u64,
    /// The stale-route GC has completed for THIS epoch. See
    /// [`FeedSession::mark_reconciled`].
    pub reconciled: bool,
    /// The mirror was seeded from the fast-path route ledger and no
    /// stale-route GC has run since. See
    /// [`FeedSession::mark_mirror_seeded`].
    pub mirror_seeded: bool,
    /// That seed was attested complete by the process that wrote it and
    /// has been applied in full. Never without `mirror_seeded`. See
    /// [`FeedSession::mark_seed_whole`].
    pub seed_whole: bool,
    /// When that whole seed's oldest routes reach `route-ledger max-age`,
    /// in wall-clock seconds; meaningful only with `seed_whole`. A
    /// consumer acting on the seed checks it itself rather than trusting
    /// the GC to have ended the seed by then: the GC needs a trigger
    /// (End-of-RIB, or quiet) that a feed can withhold indefinitely.
    pub seed_expires_at_unix: u64,
}

impl FeedSession {
    /// Bit 0 of `state`.
    const UP_BIT: u64 = 1;

    /// Bit 1 of `state`: the stale-route GC has completed for the
    /// CURRENT epoch, so the mirror holds this session's routes and
    /// nothing of the one before it.
    ///
    /// It rides in the same word as the epoch because it is a claim
    /// ABOUT that epoch — read apart, a consumer could pair a new
    /// epoch with the previous epoch's reconciliation and treat a
    /// mid-reannounce mirror as current. Cleared by every down-to-up
    /// transition, set only by [`FeedSession::mark_reconciled`].
    const RECONCILED_BIT: u64 = 1 << 1;

    /// Bit 2 of `state`: the mirror holds a seed from the fast-path
    /// route ledger that no GC has reconciled yet. Unlike
    /// [`Self::RECONCILED_BIT`] it is a fact about the MIRROR, not an
    /// epoch: a reconnect does not clear it (the seed's unconfirmed routes
    /// are still there), the first GC does (it removed every seeded route
    /// the source did not re-advertise). In the same word so a consumer
    /// reads it with the liveness it is judged alongside.
    const MIRROR_SEEDED_BIT: u64 = 1 << 2;

    /// Bit 3 of `state`: the seed [`Self::MIRROR_SEEDED_BIT`] reports is
    /// WHOLE — the process that wrote the ledger had its completeness
    /// authority's current word for it, and this one applied every route
    /// of it. A refinement of that bit, so it lives and dies with it: the
    /// first GC clears both.
    const SEED_WHOLE_BIT: u64 = 1 << 3;

    /// Bit 4 holds readiness during route admission recovery.
    const ADMISSION_BLOCKED: u64 = 1 << 4;
    /// The epoch occupies the remaining 59 bits.
    const EPOCH_SHIFT: u32 = 5;

    /// Hold readiness while an advertisement is missing. Carry the hold in
    /// the liveness word so a concurrent session raise cannot undo it.
    pub fn set_admission_blocked(&self, blocked: bool) {
        use std::sync::atomic::Ordering;
        self.state
            .update(Ordering::AcqRel, Ordering::Acquire, |state| {
                if blocked {
                    (state
                        & !(Self::UP_BIT
                            | Self::RECONCILED_BIT
                            | Self::MIRROR_SEEDED_BIT
                            | Self::SEED_WHOLE_BIT))
                        | Self::ADMISSION_BLOCKED
                } else {
                    state & !Self::ADMISSION_BLOCKED
                }
            });
    }

    pub fn new() -> Self {
        Self::default()
    }

    /// The session owner's report. `true` only while a session is
    /// actually established — for BGP, after the OPEN exchange; set
    /// back to `false` the moment the connection handler returns,
    /// including on hold-timer expiry, which is what bounds how long
    /// a hung session can keep this stale.
    /// A down-to-up transition opens a session EPOCH, published in the
    /// same store as the liveness it belongs to. Consumers that cached
    /// evidence across the boundary compare epoch counts to learn the
    /// world may have been reloaded underneath them (review finding: an
    /// attested release trusted a pre-reconnect report against a
    /// mid-reannounce mirror).
    pub fn set_up(&self, up: bool) {
        self.state.update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |cur| {
                if cur & Self::ADMISSION_BLOCKED != 0 {
                    return cur;
                }
                let was_up = cur & Self::UP_BIT != 0;
                let mut epoch = cur >> Self::EPOCH_SHIFT;
                let mut reconciled = cur & Self::RECONCILED_BIT != 0;
                if up && !was_up {
                    epoch += 1;
                    // A new epoch has not been reconciled by anything.
                    reconciled = false;
                }
                (epoch << Self::EPOCH_SHIFT)
                    | (cur & (Self::MIRROR_SEEDED_BIT | Self::SEED_WHOLE_BIT))
                    | if reconciled { Self::RECONCILED_BIT } else { 0 }
                    | u64::from(up)
            },
        );
    }

    /// The mirror was seeded from the fast-path route ledger: it holds
    /// the previous process's whole table, every route unconfirmed until
    /// the route source re-advertises it. Set once, by the control plane,
    /// before the route source can connect; cleared by the first
    /// [`Self::mark_reconciled`].
    ///
    /// What it lets a consumer conclude, and what it does not: the
    /// mirror is NOT a table still loading from empty — a diff against it
    /// is not "~all withdrawals" — but neither is it current. Pair it with
    /// the completeness authority's word before acting on it.
    pub fn mark_mirror_seeded(&self) {
        self.state.update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |cur| {
                if cur & Self::ADMISSION_BLOCKED == 0 {
                    cur | Self::MIRROR_SEEDED_BIT
                } else {
                    cur
                }
            },
        );
    }

    /// The seed is whole: the ledger's writer recorded that its
    /// completeness authority's current word was yes for the mirror it
    /// wrote, and the programmer has applied every advertisement of it
    /// without a failed install. Set by the programmer when it finishes
    /// the seed, and only over a seed still unreconciled: a GC that won
    /// the race has already removed what this would vouch for. Cleared
    /// with [`Self::MIRROR_SEEDED_BIT`] by the first
    /// [`Self::mark_reconciled`].
    ///
    /// What it adds to `mirror_seeded`: a seed can be partial and still
    /// pass every check a start makes — a clean stop during a cold load,
    /// or during the refill after an early End-of-RIB, writes the table
    /// it had. A consumer that must not act on a partial table before the
    /// authority can count it (vpp-offload's seeded fresh door) needs this
    /// bit, not that one.
    ///
    /// `expires_at_unix` is when the seed reaches its `max-age`
    /// ([`FeedLiveness::seed_expires_at_unix`]). Stored before the bit is
    /// set, so a reader that sees the bit sees it.
    pub fn mark_seed_whole(&self, expires_at_unix: u64) {
        self.seed_expires_at_unix
            .store(expires_at_unix, std::sync::atomic::Ordering::Release);
        self.state.update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |cur| {
                if cur & Self::MIRROR_SEEDED_BIT != 0 {
                    cur | Self::SEED_WHOLE_BIT
                } else {
                    cur
                }
            },
        );
    }

    /// The session owner reports that the stale-route GC has completed
    /// for the current epoch — for BGP and BMP, a successful
    /// [`RouteEvent::InitiationComplete`] dispatch.
    ///
    /// This is the ONLY honest evidence that the mirror holds this
    /// session's routes and none of the previous one's. A completeness
    /// report cannot stand in for it: the checker compares counts, and
    /// a mid-reannouncement mirror carrying the prior session's unseen
    /// routes keeps the count aligned, so a positive report can be
    /// published over exactly the state this attests against (review
    /// finding).
    ///
    /// Safe as a read-modify-write because the session owner is the
    /// sole writer of this word and its raise and its GC completion are
    /// sequential within one task; nothing can clear the epoch between
    /// the GC and this call.
    ///
    /// The same GC is what reconciles a ledger seed, so this also clears
    /// [`Self::MIRROR_SEEDED_BIT`] and [`Self::SEED_WHOLE_BIT`].
    pub fn mark_reconciled(&self) {
        self.state.update(
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
            |cur| {
                if cur & Self::ADMISSION_BLOCKED == 0 {
                    (cur | Self::RECONCILED_BIT) & !(Self::MIRROR_SEEDED_BIT | Self::SEED_WHOLE_BIT)
                } else {
                    cur
                }
            },
        );
    }

    /// The first GC after the seed has run, whatever its outcome: clear
    /// [`Self::MIRROR_SEEDED_BIT`] and [`Self::SEED_WHOLE_BIT`] without
    /// claiming the epoch reconciled. Reported by the programmer as the GC
    /// finishes, because the session owner's [`Self::mark_reconciled`]
    /// follows only a dispatch that succeeded, and a GC whose recompute
    /// failed has still removed every seeded route it was going to (review
    /// finding, PR #375: a whole seed then outlived its GC on this word, and
    /// a fresh VPP's seeded door read it as intact). An atomic AND, so it
    /// cannot undo a concurrent raise or reconciliation.
    pub fn mark_seed_ended(&self) {
        self.state.fetch_and(
            !(Self::MIRROR_SEEDED_BIT | Self::SEED_WHOLE_BIT),
            std::sync::atomic::Ordering::AcqRel,
        );
    }

    /// Liveness, epoch and reconciliation as one observation. Prefer
    /// this wherever more than one is used — see [`FeedLiveness`].
    pub fn liveness(&self) -> FeedLiveness {
        let s = self.state.load(std::sync::atomic::Ordering::Acquire);
        FeedLiveness {
            up: s & Self::UP_BIT != 0,
            reconciled: s & Self::RECONCILED_BIT != 0,
            mirror_seeded: s & Self::MIRROR_SEEDED_BIT != 0,
            seed_whole: s & Self::SEED_WHOLE_BIT != 0,
            seed_expires_at_unix: self
                .seed_expires_at_unix
                .load(std::sync::atomic::Ordering::Acquire),
            epoch: s >> Self::EPOCH_SHIFT,
        }
    }

    /// One unit of stream activity, whether or not it changed anything.
    /// See the field doc for why the mirror's own counter is not
    /// enough. The UNIT is one route element, not one frame — the gate
    /// compares this against route-scaled quiet rates, and a frame can
    /// fan out to thousands of elements, so frame-counting let a
    /// batched million-route dump read as quiet (review finding). Use
    /// [`Self::pulse_n`] with the element count wherever it is known.
    pub fn pulse(&self) {
        self.pulse_n(1);
    }

    /// `n` route elements of stream activity in one frame.
    pub fn pulse_n(&self, n: u64) {
        self.pulses
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn pulse_count(&self) -> u64 {
        self.pulses.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod peer_id_tests {
    use super::*;

    #[test]
    fn local_arp_round_trips_ifindex() {
        for ifindex in [1u32, 33, 1234, u32::MAX] {
            let pid = PeerId::local_arp(ifindex);
            assert_eq!(pid.as_local_arp_ifindex(), Some(ifindex));
        }
    }

    #[test]
    fn non_local_arp_peer_id_is_not_misidentified() {
        // A small / hash-shaped value (high bit clear) must NOT
        // present as local-arp.
        assert_eq!(PeerId(0xdead_beef).as_local_arp_ifindex(), None);
        assert_eq!(PeerId(0).as_local_arp_ifindex(), None);
        // ...and neither must a hash that merely HAPPENS to set the
        // high bit, which is half of them. This is the case the
        // original test could not fail on, because every value it
        // tried had the high bit clear (review finding): the first
        // consumer of this predicate then read ~50% of route-source
        // peers as the resolver's synthetic ones.
        assert_eq!(PeerId(0x8000_0001_dead_beef).as_local_arp_ifindex(), None);
        assert_eq!(PeerId(u64::MAX).as_local_arp_ifindex(), None);
    }

    /// The invariant, rather than the cases I happened to think of:
    /// setting ANY reserved bit takes a value out of the local-ARP
    /// namespace, whatever the marker and ifindex say. A one-off mask
    /// error passes a case list and fails this.
    #[test]
    fn any_reserved_bit_leaves_the_local_arp_namespace() {
        let base = PeerId::local_arp(33);
        assert_eq!(base.as_local_arp_ifindex(), Some(33));
        for bit in 32..63 {
            let intruder = PeerId(base.0 | (1u64 << bit));
            assert_eq!(
                intruder.as_local_arp_ifindex(),
                None,
                "bit {bit} is reserved; a value carrying it is not a local-ARP id"
            );
        }
    }

    /// A feed id is never a local-ARP id, even when the sender has found
    /// a key whose hash IS one. The inputs here are exactly those
    /// hashes: every value the local-ARP constructor can produce at its
    /// edges, plus the marker alone and all bits set.
    #[test]
    fn a_route_source_hash_never_lands_in_the_local_arp_namespace() {
        let crafted = [
            PeerId::local_arp(0).0,
            PeerId::local_arp(1).0,
            PeerId::local_arp(33).0,
            PeerId::local_arp(u32::MAX).0,
            1u64 << 63,
            u64::MAX,
        ];
        for hash in crafted {
            let pid = PeerId::from_route_source_hash(hash);
            assert_eq!(
                pid.as_local_arp_ifindex(),
                None,
                "hash {hash:#018x} became local-ARP id {pid:?}"
            );
            // Only the marker goes: the rest still tells peers apart.
            assert_eq!(pid.0, hash & !(1u64 << 63));
        }
    }

    #[test]
    fn route_source_ids_are_stable_per_key_and_distinct_across_keys() {
        let key = |asn: u32| ("192.0.2.1".parse::<IpAddr>().unwrap(), asn);
        assert_eq!(
            PeerId::route_source(&key(64512)),
            PeerId::route_source(&key(64512))
        );
        assert_ne!(
            PeerId::route_source(&key(64512)),
            PeerId::route_source(&key(64513))
        );
    }

    #[test]
    fn distinct_ifindexes_yield_distinct_peer_ids() {
        let a = PeerId::local_arp(1);
        let b = PeerId::local_arp(2);
        assert_ne!(a, b);
    }
}

/// Either v4 or v6 prefix with length. The address octets are
/// stored in network order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum IpPrefix {
    V4 { addr: [u8; 4], prefix_len: u8 },
    V6 { addr: [u8; 16], prefix_len: u8 },
}

impl IpPrefix {
    /// Whether `ip` is inside the prefix (never across families).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (IpPrefix::V4 { addr, prefix_len }, IpAddr::V4(a)) => {
                let len = u32::from(*prefix_len).min(32);
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                u32::from_be_bytes(*addr) & mask == u32::from(a) & mask
            }
            (IpPrefix::V6 { addr, prefix_len }, IpAddr::V6(a)) => {
                let len = u32::from(*prefix_len).min(128);
                let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                u128::from_be_bytes(*addr) & mask == u128::from(a) & mask
            }
            _ => false,
        }
    }
}

/// A prefix list one module derives from the config and others read, as
/// it is now: the loader publishes it at startup and again on every
/// SIGHUP, from the same derivation, so its readers never hold one a
/// reload left behind. fast-path's allowlist is the one.
#[derive(Debug, Default)]
pub struct SharedPrefixes(std::sync::RwLock<Vec<IpPrefix>>);

impl SharedPrefixes {
    pub fn new(prefixes: Vec<IpPrefix>) -> Self {
        Self(std::sync::RwLock::new(prefixes))
    }

    /// Replace the whole list. The loader is the only writer.
    pub fn publish(&self, prefixes: Vec<IpPrefix>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = prefixes;
    }

    pub fn get(&self) -> Vec<IpPrefix> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// Errors a `RouteSource` can surface. `recoverable` signals whether
/// the caller should reconnect / re-run or treat the source as gone.
#[derive(Debug)]
pub struct RouteSourceError {
    pub recoverable: bool,
    pub cause: String,
}

impl RouteSourceError {
    pub fn recoverable(cause: impl Into<String>) -> Self {
        Self {
            recoverable: true,
            cause: cause.into(),
        }
    }
    pub fn fatal(cause: impl Into<String>) -> Self {
        Self {
            recoverable: false,
            cause: cause.into(),
        }
    }
}

impl std::fmt::Display for RouteSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({})",
            self.cause,
            if self.recoverable {
                "recoverable"
            } else {
                "fatal"
            }
        )
    }
}

impl std::error::Error for RouteSourceError {}

// --- NeighborResolver -------------------------------------------------

/// Kernel neighbor cache subscription. Subscribes to netlink
/// RTM_NEWNEIGH / RTM_DELNEIGH / RTM_NEWLINK / RTM_DELLINK multicast
/// and emits [`NeighEvent`]s. Proactive resolution is initiated via
/// [`request_resolve`](Self::request_resolve).
pub trait NeighborResolver: Send {
    /// Run the resolver. Blocks (or runs as a long-lived async task)
    /// until shutdown.
    fn run(&mut self) -> Result<(), NeighError>;

    /// Request proactive resolution of `nh`. The resolver issues an
    /// `RTM_NEWNEIGH` with `NUD_NONE` so the kernel initiates
    /// ARP/ND. Returns immediately; resolution completes
    /// asynchronously and a `NeighEvent::Learned` is emitted.
    fn request_resolve(&self, nh: IpAddr);
}

/// Events emitted by a [`NeighborResolver`]. Consumed by the
/// FibProgrammer to update `NEXTHOPS[idx]` via the seqlock.
#[derive(Debug, Clone)]
pub enum NeighEvent {
    /// A neighbor resolved successfully. Programmer writes
    /// `{mac, ifindex, src_mac}` into the corresponding `NexthopEntry`.
    /// `src_mac` is the MAC of the egress interface (i.e., the MAC
    /// the XDP program writes as the Ethernet source address on
    /// redirected frames). Added in Phase 3.6; pre-3.6 the programmer
    /// wrote `0x00…00` here, which works on most switches but breaks
    /// policy tools that inspect src_mac. `[0; 6]` is still a valid
    /// value when the resolver couldn't look up the egress MAC, the
    /// programmer writes whatever's provided.
    Learned {
        ip: IpAddr,
        mac: [u8; 6],
        ifindex: u32,
        src_mac: [u8; 6],
    },
    /// The kernel marked the neighbour `NUD_FAILED` on `ifindex`.
    /// Programmer marks the nexthop `Failed` and arms a re-probe;
    /// XDP packets for routes pointing at this NH return `NoNeigh`
    /// to the kernel meanwhile.
    ///
    /// `ifindex` is the device the kernel's neighbour entry lives
    /// on. Neighbour tables are keyed `(device, address)`, so the
    /// same address can fail on one interface while it is perfectly
    /// reachable on the one the nexthop was resolved through; the
    /// programmer ignores a Failed whose `ifindex` is not the one it
    /// is forwarding out of.
    Failed {
        ip: IpAddr,
        ifindex: u32,
        reason: String,
    },
    /// The kernel removed the neighbour on `ifindex` (RTM_DELNEIGH:
    /// garbage collection, link down, `ip neigh del`). Programmer
    /// marks `Incomplete` and arms a re-probe. Same `ifindex`
    /// filter as `Failed`.
    Gone { ip: IpAddr, ifindex: u32 },
}

// --- ResolvedRouteSink ------------------------------------------------

/// A second consumer of the FIB, fed with what the programmer
/// **resolved** rather than with what a peer advertised.
///
/// This exists so `vpp-offload` can mirror the forwarding table without
/// re-deriving it. The obvious alternative — tee [`RouteEvent`]s where
/// they enter the controller — looks cheaper and is a trap: a
/// `RouteEvent::Add` carries one *advertisement* (`peer_id`, `path_id`,
/// `local_pref`), and turning a prefix's advertisements into the nexthop
/// set that actually forwards is the programmer's local-pref tiering and
/// ADD-PATH aggregation. A second consumer of the raw events would have
/// to reimplement that, which is two copies of the rule that decides
/// where packets go — and the failure mode is the two tiers forwarding
/// differently, discovered during a failover.
///
/// So the notification sites are the programmer's mirror commits, and
/// what crosses this trait is the resolved best-path union. The
/// consequence is deliberate and worth stating: the second tier inherits
/// the first tier's resolution, **including its refusals**. A prefix the
/// programmer declined on capacity is not announced here either. The two
/// tiers agreeing is worth more than the second one being independently
/// complete, because it means a failover cannot change forwarding.
///
/// ## Why nothing here can fail
///
/// No `Result`, no `async`, `&self`. The fallback tier must never be
/// stalled by a sick consumer — that is the standing requirement for the
/// eBPF path, which carries production traffic whenever the offload is
/// down. A signature that cannot report failure cannot tempt a caller
/// into waiting for one, so an implementation must absorb its own
/// backpressure (a prefix-keyed map with last-write-wins collapses churn
/// and is bounded by table size, not event rate) and must not block:
/// anything held across these calls is held against the programmer's
/// task, which is the fallback tier's control plane.
pub trait ResolvedRouteSink: Send + Sync {
    /// `prefix` now forwards over `nexthops` — the resolved, sorted,
    /// deduplicated best-path union, exactly what the data plane reads.
    /// Replaces any previous set for this prefix.
    fn route_resolved(&self, prefix: IpPrefix, nexthops: &[IpAddr]);

    /// `prefix` no longer forwards and must be withdrawn downstream.
    ///
    /// Distinct from `route_resolved(prefix, &[])`, which would read as
    /// "still present, currently unresolvable" — a state that black-holes
    /// rather than falls back, so conflating them would leave a withdrawn
    /// route installed in the second tier.
    fn route_withdrawn(&self, prefix: IpPrefix);

    /// `nh` resolved to `mac` out of `ifindex`.
    ///
    /// Forwarded because a consumer running VPP has no way to learn it:
    /// VPP runs without `linux-cp` and MCAM rules match IP fields, so an
    /// ARP frame can never reach it. Every adjacency it has must be
    /// programmed from what the kernel already resolved here.
    fn neighbour_resolved(&self, nh: IpAddr, mac: [u8; 6], ifindex: u32);

    /// `nh` is no longer resolved — the kernel dropped it, or resolution
    /// failed after retries.
    ///
    /// Both cases collapse into one call on purpose: the consumer's
    /// question is only "may I still forward through this adjacency",
    /// and the answer is no either way. Why it failed is the fast-path
    /// tier's diagnostic, and it already reports it.
    fn neighbour_lost(&self, nh: IpAddr);
}

/// Errors a NeighborResolver can surface.
#[derive(Debug)]
pub struct NeighError {
    pub cause: String,
}

impl NeighError {
    pub fn new(cause: impl Into<String>) -> Self {
        Self {
            cause: cause.into(),
        }
    }
}

impl std::fmt::Display for NeighError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.cause)
    }
}

impl std::error::Error for NeighError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every variant is classified, and the zero-route unknown is a
    /// fault rather than a wait.
    ///
    /// `assess` returns `Unknown { ZERO_ROUTE_AUTHORITY }` BEFORE it
    /// can reach `AuthorityMismatch`, so an authority answering zero
    /// against a populated mirror looks like a transient unknown while
    /// being exactly as permanent as a mismatch — every later sample
    /// says the same thing until bird itself gains routes. Consumers
    /// that told an operator to wait on it recreated the 2026-08-12
    /// shadow incident in its fully-empty form (review finding), which
    /// is why the classification lives here beside the reason strings
    /// and not in the consumer.
    #[test]
    fn a_zero_route_authority_is_a_fault_not_a_wait() {
        assert!(Completeness::AuthorityMismatch {
            authority: 13,
            mirror: 1_303_920
        }
        .authority_is_at_fault());
        assert!(Completeness::Unknown {
            why: ZERO_ROUTE_AUTHORITY
        }
        .authority_is_at_fault());

        // The genuinely transient ones, which a later sample clears.
        assert!(!Completeness::Unknown {
            why: "no check has run yet"
        }
        .authority_is_at_fault());
        assert!(!Completeness::Stale {
            age: std::time::Duration::from_secs(9_999)
        }
        .authority_is_at_fault());
        assert!(!Completeness::Incomplete {
            drift: 0.5,
            authority: 1_000_000,
            mirror: 500_000
        }
        .authority_is_at_fault());
        assert!(!Completeness::Converged { drift: 0.0 }.authority_is_at_fault());

        // And the constant is what `assess` actually emits — a literal
        // compared against a literal written elsewhere is the pair this
        // constant exists to prevent.
        let verdict = assess(
            Some(CompletenessReport {
                authority_routes: 0,
                mirror_routes: 1_000_000,
                unsourced_routes: 0,
                at: std::time::Instant::now(),
            }),
            std::time::Instant::now(),
            STEER_MAX_DRIFT,
            STEER_MAX_REPORT_AGE,
        );
        assert!(
            verdict.authority_is_at_fault(),
            "an empty authority against a full mirror must classify as a fault: {verdict:?}"
        );
    }

    #[test]
    fn admission_hold_blocks_all_readiness_publishers() {
        let session = FeedSession::default();
        session.set_up(true);
        session.mark_reconciled();
        session.set_admission_blocked(true);
        session.mark_mirror_seeded();
        session.mark_seed_whole(999);
        session.set_up(true);
        session.mark_reconciled();
        let held = session.liveness();
        assert!(!held.up && !held.reconciled && !held.mirror_seeded && !held.seed_whole);
        session.set_admission_blocked(false);
        assert!(!session.liveness().up);
        session.set_up(true);
        session.mark_reconciled();
        assert!(session.liveness().up && session.liveness().reconciled);
    }

    /// The epoch counts down-to-up transitions and rides in the same
    /// word as the liveness it belongs to.
    ///
    /// This pins the bit-packing's arithmetic — a shift or mask error
    /// would silently mis-count epochs, and mis-counted epochs read as
    /// session flaps, which cost the release gate its attestation. It
    /// does NOT prove the race it was written for: that a reader can
    /// never pair a post-raise `up` with a pre-increment epoch is a
    /// property of the single load, not of any sequence a test can
    /// drive, and reproducing the old interleaving would take a
    /// busy-loop whose failure is probabilistic either way.
    #[test]
    fn liveness_and_epoch_move_together() {
        let l = |up, epoch, reconciled| FeedLiveness {
            up,
            epoch,
            reconciled,
            mirror_seeded: false,
            seed_whole: false,
            seed_expires_at_unix: 0,
        };
        let s = FeedSession::new();
        assert_eq!(s.liveness(), l(false, 0, false));
        s.set_up(true);
        assert_eq!(s.liveness(), l(true, 1, false));
        // A repeated raise is not a new epoch — the session never left.
        s.set_up(true);
        assert_eq!(s.liveness(), l(true, 1, false));
        // Nor does lowering discard the epoch: consumers compare it
        // across the boundary, which is the whole point.
        s.set_up(false);
        assert_eq!(s.liveness(), l(false, 1, false));
        s.set_up(true);
        assert_eq!(s.liveness(), l(true, 2, false));
        // Pulses share the struct but not the word.
        s.pulse_n(7);
        s.pulse();
        assert_eq!(s.pulse_count(), 8);
        assert_eq!(s.liveness(), l(true, 2, false));
    }

    /// Reconciliation belongs to the epoch it happened in.
    ///
    /// A GC that ran against the previous session's mirror says nothing
    /// about this one, so the bit cannot survive a raise — that is the
    /// whole reason it shares a word with the epoch rather than sitting
    /// beside it.
    #[test]
    fn reconciliation_does_not_survive_a_new_epoch() {
        let s = FeedSession::new();
        s.set_up(true);
        s.mark_reconciled();
        let seen = s.liveness();
        assert!(seen.reconciled && seen.up && seen.epoch == 1, "{seen:?}");

        // Lowering alone does not invalidate the GC: the mirror is
        // still the epoch's that ran it.
        s.set_up(false);
        assert!(s.liveness().reconciled);

        // Raising opens a new epoch, which nothing has reconciled.
        s.set_up(true);
        let after = s.liveness();
        assert_eq!(after.epoch, 2);
        assert!(
            !after.reconciled,
            "a new epoch starts unreconciled, however recently the \
             previous one's GC ran: {after:?}"
        );
        s.mark_reconciled();
        assert!(s.liveness().reconciled);
        assert_eq!(s.liveness().epoch, 2, "reconciling does not move the epoch");
    }

    /// A ledger seed is a fact about the mirror, not about an epoch: it
    /// outlives a reconnect (the seed's unconfirmed routes are still
    /// there) and ends at the first GC (which removed them) — and it
    /// shares the word without disturbing what else the word carries.
    #[test]
    fn a_mirror_seed_lasts_until_the_first_gc() {
        let s = FeedSession::new();
        s.mark_mirror_seeded();
        let seen = s.liveness();
        assert!(
            seen.mirror_seeded && !seen.up && seen.epoch == 0,
            "{seen:?}"
        );
        s.set_up(true);
        s.set_up(false);
        s.set_up(true);
        let seen = s.liveness();
        assert!(
            seen.mirror_seeded && seen.up && seen.epoch == 2 && !seen.reconciled,
            "a reconnect is not a reconciliation of the seed: {seen:?}"
        );
        s.mark_reconciled();
        let seen = s.liveness();
        assert!(
            !seen.mirror_seeded && seen.reconciled && seen.up && seen.epoch == 2,
            "{seen:?}"
        );
        s.set_up(false);
        s.set_up(true);
        assert!(
            !s.liveness().mirror_seeded,
            "nothing re-seeds a mirror mid-process"
        );
    }

    /// A whole seed is a refinement of a seed: it needs one to stand on,
    /// rides through a reconnect with it, and ends with it at the first
    /// GC. Set over no seed — the GC won the race to the programmer's
    /// report — it must not appear, or a consumer would read a whole seed
    /// into a mirror that no longer holds one.
    #[test]
    fn a_whole_seed_lives_and_dies_with_the_seed() {
        let s = FeedSession::new();
        s.mark_seed_whole(1_790_000_000);
        assert!(
            !s.liveness().seed_whole,
            "no seed, nothing to be whole: {:?}",
            s.liveness()
        );

        s.mark_mirror_seeded();
        assert!(!s.liveness().seed_whole, "seeded is not yet whole");
        s.mark_seed_whole(1_790_000_000);
        s.set_up(true);
        s.set_up(false);
        s.set_up(true);
        let seen = s.liveness();
        assert!(
            seen.mirror_seeded && seen.seed_whole && seen.epoch == 2,
            "a reconnect changes nothing about the seed: {seen:?}"
        );
        assert_eq!(
            seen.seed_expires_at_unix, 1_790_000_000,
            "read with the bit"
        );

        s.mark_reconciled();
        let seen = s.liveness();
        assert!(
            !seen.mirror_seeded && !seen.seed_whole && seen.reconciled,
            "{seen:?}"
        );
        s.mark_seed_whole(1_790_000_000);
        assert!(
            !s.liveness().seed_whole,
            "a report arriving after the GC must not resurrect it"
        );
    }

    /// A GC that ran but whose dispatch failed ends the seed without
    /// reconciling the epoch: the seeded routes are gone either way, and
    /// only a successful GC says the mirror is this session's.
    #[test]
    fn a_seed_ends_at_its_gc_even_unreconciled() {
        let s = FeedSession::new();
        s.mark_mirror_seeded();
        s.mark_seed_whole(1_790_000_000);
        s.set_up(true);
        s.mark_seed_ended();
        let seen = s.liveness();
        assert!(
            !seen.mirror_seeded && !seen.seed_whole && !seen.reconciled,
            "{seen:?}"
        );
        assert!(
            seen.up && seen.epoch == 1,
            "the session is untouched: {seen:?}"
        );
    }

    #[test]
    fn ip_prefix_variants_are_distinct() {
        let v4 = IpPrefix::V4 {
            addr: [10, 0, 0, 0],
            prefix_len: 8,
        };
        let v6 = IpPrefix::V6 {
            addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            prefix_len: 32,
        };
        assert_ne!(v4, v6);
    }

    #[test]
    fn peer_id_is_copy_eq_hash() {
        let a = PeerId(0xdead_beef);
        let b = a;
        assert_eq!(a, b);
        let mut s = std::collections::HashSet::new();
        s.insert(a);
        assert!(s.contains(&b));
    }

    #[test]
    fn route_source_error_variants() {
        let r = RouteSourceError::recoverable("peer reset");
        assert!(r.recoverable);
        assert!(format!("{r}").contains("recoverable"));
        let f = RouteSourceError::fatal("listener bind");
        assert!(!f.recoverable);
        assert!(format!("{f}").contains("fatal"));
    }

    mod completeness {
        use super::super::*;
        use std::time::{Duration, Instant};

        fn report(authority: u64, mirror: u64, age: Duration) -> CompletenessReport {
            CompletenessReport {
                authority_routes: authority,
                mirror_routes: mirror,
                unsourced_routes: 0,
                at: Instant::now() - age,
            }
        }

        fn verdict(r: Option<CompletenessReport>) -> Completeness {
            assess(r, Instant::now(), STEER_MAX_DRIFT, STEER_MAX_REPORT_AGE)
        }

        /// The case the gate exists for: bird's initial dump is still
        /// arriving, so the mirror holds a fraction of the table.
        /// Steering into it blackholes everything not yet loaded, and —
        /// unlike an unsteered miss, which falls to the kernel path —
        /// a steered one is dropped.
        #[test]
        fn a_mirror_still_loading_does_not_permit_steering() {
            let v = verdict(Some(report(1_053_360, 400_000, Duration::ZERO)));
            assert!(!v.permits_steering());
            assert!(matches!(v, Completeness::Incomplete { .. }), "{v:?}");
            let msg = v.describe();
            assert!(
                msg.contains("1053360") && msg.contains("400000"),
                "the operator needs both numbers to judge it: {msg}"
            );
        }

        /// Ordinary churn must not refuse a rollout step. A gate that
        /// fires during normal operation is a gate operators disable.
        #[test]
        fn ordinary_churn_still_permits_steering() {
            // 0.5% short — well inside the noise BGP produces.
            let v = verdict(Some(report(1_000_000, 995_000, Duration::ZERO)));
            assert!(v.permits_steering(), "{v:?}");
        }

        /// No report is NOT permission.
        ///
        /// "I could not establish this" read as "there is no
        /// constraint" is the shape that has produced the worst bugs in
        /// this subsystem. A deployment with no authority to compare
        /// against says so in config rather than arriving here.
        #[test]
        fn an_absent_report_is_not_permission() {
            let v = verdict(None);
            assert!(!v.permits_steering());
            assert!(matches!(v, Completeness::Unknown { .. }), "{v:?}");
        }

        /// An authority reporting zero routes is not a complete mirror.
        ///
        /// The arithmetic would divide by zero; the honest reading is
        /// that bird has nothing to compare against, which is no basis
        /// for diverting traffic.
        #[test]
        fn a_zero_route_authority_is_unknown_not_converged() {
            let v = verdict(Some(report(0, 0, Duration::ZERO)));
            assert!(!v.permits_steering(), "{v:?}");
            assert!(matches!(v, Completeness::Unknown { .. }), "{v:?}");
        }

        /// Age is judged BEFORE drift.
        ///
        /// A report that looks converged but predates anything we care
        /// about is not evidence, and reporting its drift would invite
        /// acting on it.
        #[test]
        fn a_stale_report_is_refused_even_when_it_looks_converged() {
            let old = report(
                1_000_000,
                1_000_000,
                STEER_MAX_REPORT_AGE + Duration::from_secs(1),
            );
            let v = verdict(Some(old));
            assert!(!v.permits_steering());
            assert!(matches!(v, Completeness::Stale { .. }), "{v:?}");
        }

        /// The handle is a window, not a copy: a publish is visible to
        /// the reader without anything being handed over.
        #[test]
        fn a_published_report_is_visible_through_the_handle() {
            let h = TableCompleteness::new();
            assert!(
                !h.verdict().permits_steering(),
                "empty handle permits nothing"
            );

            h.publish(report(1_000_000, 999_000, Duration::ZERO));
            assert!(h.verdict().permits_steering());

            // And a later, worse report replaces it rather than being
            // merged with the good one.
            h.publish(report(1_000_000, 100_000, Duration::ZERO));
            assert!(
                !h.verdict().permits_steering(),
                "the newest report is the verdict"
            );
        }

        /// A mirror LARGER than the authority is not a loading state.
        ///
        /// This is what the shadow produced on first contact: a local
        /// `birdc` answering for a near-empty bird while the table
        /// arrived from a different router. The old arithmetic called it
        /// "6852510% short — probably still loading", which is the exact
        /// opposite of what was wrong and sends an operator to wait for
        /// something that will never happen.
        #[test]
        fn a_mirror_larger_than_the_authority_names_the_right_problem() {
            let v = verdict(Some(report(19, 1_301_996, Duration::ZERO)));
            assert!(!v.permits_steering());
            assert!(matches!(v, Completeness::AuthorityMismatch { .. }), "{v:?}");
            let msg = v.describe();
            assert!(
                msg.contains("not the authority feeding this mirror"),
                "the operator must be told it is the wrong authority, not a slow one: {msg}"
            );
            assert!(
                !msg.contains("short") && !msg.contains("loading"),
                "and must NOT be told to wait: {msg}"
            );
        }

        /// A mirror trivially ahead of the authority is still converged.
        ///
        /// Routes arrive between the two counts, so the mirror leading by
        /// a hair is ordinary churn. Only a gap past the drift threshold
        /// means the authority is wrong.
        #[test]
        fn a_mirror_a_hair_ahead_is_still_converged() {
            let v = verdict(Some(report(1_000_000, 1_000_500, Duration::ZERO)));
            assert!(v.permits_steering(), "{v:?}");
        }
    }

    /// Eligibility: what revokes it, what does NOT clear it, and what
    /// does.
    ///
    /// The rule this guards is that **a retained report must never
    /// become renewed permission**. `STEER_MAX_REPORT_AGE` is 900 s and
    /// its own reasoning rests on "a table does not un-converge while
    /// nobody is looking" — true for a count-only authority, false the
    /// moment readiness is a conjunct. Without revocation, an upstream
    /// reloading behind a previously-positive report would go on
    /// permitting steering for fifteen minutes.
    mod eligibility {
        use super::super::*;
        use std::time::{Duration, Instant};

        fn agreeing() -> CompletenessReport {
            CompletenessReport {
                authority_routes: 1_000_000,
                mirror_routes: 1_000_000,
                unsourced_routes: 0,
                at: Instant::now(),
            }
        }

        fn not_ready() -> Revocation {
            Revocation::UpstreamNotReady("upstream 192.0.2.1 is not Established".into())
        }

        /// The baseline both halves below are measured against.
        #[test]
        fn a_clean_agreeing_observation_permits_steering() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Clean(agreeing()));
            assert!(h.verdict().permits_steering(), "{:?}", h.verdict());
        }

        /// Revocation beats the counts, and it beats them *at
        /// observation* rather than 900 s later.
        #[test]
        fn a_disqualification_overrides_an_agreeing_report() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Clean(agreeing()));
            h.record(AuthorityObservation::Disqualified(not_ready()));

            let (report, v) = h.latest_verdict();
            assert!(matches!(v, Completeness::Ineligible(_)), "{v:?}");
            assert!(!v.permits_steering());
            assert!(
                report.is_some(),
                "the report is retained as evidence — it is the PERMISSION that is \
                 withdrawn, and an operator still needs to see the counts"
            );
            assert!(
                !v.authority_is_at_fault(),
                "the authority is working; it is the deployment it describes that is \
                 disqualified. Calling this an authority fault sends an operator to \
                 check vtysh when the answer is in their BGP config"
            );
        }

        /// Sticky through an observation failure.
        ///
        /// The tempting implementation treats "could not read" as
        /// "nothing to report" and lets the old state stand — which is
        /// right for the REPORT and wrong for the revocation only if
        /// the two are handled by one rule. They are not: an unreadable
        /// run is not evidence the disqualifying condition cleared.
        #[test]
        fn a_revocation_survives_a_failed_observation() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Clean(agreeing()));
            h.record(AuthorityObservation::Disqualified(not_ready()));
            h.record(AuthorityObservation::Unreadable);
            assert!(matches!(h.verdict(), Completeness::Ineligible(_)));
        }

        /// And through a clean observation whose counts DISAGREE.
        ///
        /// "Readiness came back" is not "the mirror is now right". This
        /// is the case the plan calls out by name: readiness restored
        /// but the comparison still short must stay revoked, or the
        /// first tick after an upstream reload would hand back
        /// permission over a mirror that is still filling.
        #[test]
        fn readiness_returning_without_agreement_does_not_clear_it() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Disqualified(not_ready()));
            h.record(AuthorityObservation::Clean(CompletenessReport {
                authority_routes: 1_000_000,
                mirror_routes: 400_000,
                unsourced_routes: 0,
                at: Instant::now(),
            }));

            let (report, v) = h.latest_verdict();
            assert!(
                matches!(v, Completeness::Ineligible(_)),
                "still revoked, not Incomplete: {v:?}"
            );
            assert_eq!(
                report.map(|r| r.mirror_routes),
                Some(400_000),
                "but the fresh counts ARE recorded — the operator watching the mirror \
                 fill needs to see it filling"
            );
        }

        /// A clean, agreeing observation is the only thing that clears
        /// it — and then steering is permitted again.
        #[test]
        fn a_clean_agreeing_observation_clears_it() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Disqualified(not_ready()));
            assert!(!h.verdict().permits_steering());

            h.record(AuthorityObservation::Clean(agreeing()));
            assert!(
                h.verdict().permits_steering(),
                "re-eligible: {:?}",
                h.verdict()
            );
        }

        /// A clean, agreeing, but STALE observation does not clear it.
        ///
        /// `assess` is the judge, so the clearing rule inherits the age
        /// policy for free — and it must, because a report that is too
        /// old to permit steering on its own is certainly too old to
        /// restore an eligibility that was explicitly withdrawn.
        #[test]
        fn an_agreeing_but_stale_observation_does_not_clear_it() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Disqualified(not_ready()));
            h.record(AuthorityObservation::Clean(CompletenessReport {
                authority_routes: 1_000_000,
                mirror_routes: 1_000_000,
                unsourced_routes: 0,
                at: Instant::now() - (STEER_MAX_REPORT_AGE + Duration::from_secs(60)),
            }));
            assert!(matches!(h.verdict(), Completeness::Ineligible(_)));
        }

        /// A later disqualification replaces an earlier one rather than
        /// being ignored, so the reason an operator reads is the reason
        /// that is true now.
        #[test]
        fn the_reported_reason_is_the_current_one() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Disqualified(not_ready()));
            h.record(AuthorityObservation::Disqualified(
                Revocation::UnsupportedExport("neighbor 192.0.2.9 route-map OUT out".into()),
            ));
            let Completeness::Ineligible(r) = h.verdict() else {
                panic!("expected Ineligible");
            };
            assert!(r.describe().contains("route-map"), "{}", r.describe());
        }

        /// The operator-facing line says it will not clear on its own.
        ///
        /// Every other non-permitting verdict here is something you
        /// wait out; this one is not, and a row that reads like the
        /// others invites exactly the wrong response.
        #[test]
        fn the_description_says_waiting_will_not_help() {
            let d = Completeness::Ineligible(not_ready()).describe();
            assert!(d.contains("not Established"), "{d}");
            assert!(d.contains("waiting will not clear it"), "{d}");
        }

        /// A loading observation disqualifies exactly as any other does:
        /// it is evidence for one narrow consumer, never permission.
        #[test]
        fn a_loading_observation_is_a_disqualification() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Clean(agreeing()));
            h.record(AuthorityObservation::Loading(not_ready()));
            assert!(matches!(h.verdict(), Completeness::Ineligible(_)));
            assert!(!h.attests(1_000_000));
            assert!(h.loading_only().is_some());
        }

        /// `loading_only` answers for the latest READABLE reading, unlike
        /// the revocation. The case it exists for is the second one here:
        /// the upstreams finish loading, the counts then disagree, and the
        /// sticky loading revocation stays — so the verdict still names
        /// loading while the authority's actual objection is now the
        /// count. Reading loading off the verdict would read a mismatch
        /// as loading.
        #[test]
        fn loading_only_answers_for_the_latest_readable_reading() {
            let h = TableCompleteness::new();
            assert_eq!(h.loading_only(), None, "nothing read yet");

            h.record(AuthorityObservation::Loading(not_ready()));
            let at = h.loading_only().expect("a loading reading");
            h.record(AuthorityObservation::Unreadable);
            assert_eq!(
                h.loading_only(),
                Some(at),
                "an unreadable tick is no evidence either way; the consumer ages it"
            );

            h.record(AuthorityObservation::Clean(CompletenessReport {
                authority_routes: 1_000_000,
                mirror_routes: 400_000,
                unsourced_routes: 0,
                at: Instant::now(),
            }));
            assert!(matches!(h.verdict(), Completeness::Ineligible(_)));
            assert_eq!(
                h.loading_only(),
                None,
                "the revocation is sticky; loading_only must not be"
            );

            h.record(AuthorityObservation::Loading(not_ready()));
            h.record(AuthorityObservation::Disqualified(
                Revocation::UnsupportedExport("neighbor 192.0.2.9 route-map OUT out".into()),
            ));
            assert_eq!(h.loading_only(), None, "a different objection");
        }

        /// `attests` is the verdict AND the report's count against the
        /// mirror as it is now: a converged report over a mirror that has
        /// since lost a large part of itself is not the authority's word
        /// for what is left.
        #[test]
        fn attests_judges_the_mirror_as_it_is_now() {
            let h = TableCompleteness::new();
            assert!(!h.attests(1_000_000), "no report, no word");
            h.record(AuthorityObservation::Clean(agreeing()));
            assert!(h.attests(1_000_000));
            assert!(h.attests(995_000), "within the drift bound");
            assert!(
                !h.attests(400_000),
                "a GC removed most of the mirror after the report"
            );
            h.record(AuthorityObservation::Disqualified(not_ready()));
            assert!(!h.attests(1_000_000), "a revocation outranks the counts");
        }

        /// A consumer counting what it was fed holds the fallback default
        /// the authority never counts; on a small table that one route
        /// alone is past the drift bound unless it comes off.
        #[test]
        fn attests_fed_discounts_the_unsourced_routes() {
            let h = TableCompleteness::new();
            h.record(AuthorityObservation::Clean(CompletenessReport {
                authority_routes: 14,
                mirror_routes: 14,
                unsourced_routes: 1,
                at: Instant::now(),
            }));
            assert!(h.attests(14));
            assert!(!h.attests(15), "one extra route on 14 is 7%");
            assert!(h.attests_fed(15), "14 sourced + the fallback default");
            assert!(!h.attests_fed(14), "the feed lost a route");
            assert!(!h.attests_fed(16));
        }

        /// A request reaches the authority that installed the hook, the
        /// latest one installed; with none, the reader is told nobody
        /// listens.
        #[test]
        fn a_check_request_reaches_the_latest_requester() {
            use std::sync::atomic::{AtomicU32, Ordering};
            use std::sync::Arc;
            let h = TableCompleteness::new();
            assert!(!h.request_check(), "no authority installed");
            let first = Arc::new(AtomicU32::new(0));
            let f = first.clone();
            h.set_check_requester(move || {
                f.fetch_add(1, Ordering::Relaxed);
            });
            assert!(h.request_check());
            assert!(h.request_check());
            assert_eq!(first.load(Ordering::Relaxed), 2);
            let second = Arc::new(AtomicU32::new(0));
            let s = second.clone();
            h.set_check_requester(move || {
                s.fetch_add(1, Ordering::Relaxed);
            });
            assert!(h.request_check());
            assert_eq!(first.load(Ordering::Relaxed), 2, "replaced");
            assert_eq!(second.load(Ordering::Relaxed), 1);
        }
    }
}
