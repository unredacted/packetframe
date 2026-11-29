# Design: steering a fresh VPP before its table is complete

Status: **proposal, not built.** (A narrower case, steering `direction dst`
ports first, is built: see [the last section](#a-different-case-steering-direction-dst-ports-first).) The go/no-go is the operator's call. This
page sets out what the change would be, what it would cost, and what could
go wrong.

## The problem

After a reboot or upgrade, a fresh VPP's first route load is the longest
step between PacketFrame's start and VPP steering. On the reference deployment
(11-05) it took about 3.5 min under load, against about 65 s idle. During that time
every packet goes through the eBPF tier. On that box the tier runs in
xdpgeneric mode, because rvu-nicpf on kernel 5.15 has no native XDP, so it
saves little CPU and every core stays near 100%.

Today steering waits for the whole table, and nothing else is possible:
- verify must vouch for it;
- the fresh hold must release;
- the first-steer hold must find the drain caught up.

A steered packet whose destination VPP has no route for is **dropped**
(`runtime.rs`, the IPv6 handback gate's refusal text). The existing hand-back
path (`handback.rs`) only returns IPv6 addressed to the router itself.

## The proposal

1. **Load longest prefixes first.** A fresh load sends /32 down to /0 for
   IPv4, and /128 down to /0 for IPv6, instead of address order.
2. **Hand every FIB miss back to the kernel.** VPP gets a default route
   (`0.0.0.0/0`, and `::/0` under `v6 on`) whose path leaves through the
   hand-back veth to the kernel. The kernel holds the full table (FRR's
   zebra installs it) and forwards the packet itself.
3. **Steer as soon as the loaded subset passes the door, integrity and
   verify rules**, applied to that subset.

The correctness argument: with longest-first loading, every route VPP holds
has every more-specific route under it already loaded. So a packet either:
- matches a loaded route, which is its true longest match; or
- misses, and the kernel forwards it by the full table.

Live deltas keep that true only if they respect the load's frontier, the
prefix length the load has reached:
- **An addition longer than the frontier** is safe to install at once:
  everything below it is already loaded.
- **An addition at or shorter than the frontier is not.** While the
  frontier is /24, a newly advertised /20 installed at once would capture
  traffic for a /21 beneath it that has not loaded yet, which should still
  miss to the kernel. Such an addition has to wait in the load's queue
  until every more-specific route under it is in, or be installed as a
  hand-back route until then. Today's `ConvergenceEngine::apply_changes`
  has no such filter: it applies every delta as it comes.
- **A withdrawal** removes the route from VPP, and its traffic falls to
  whatever covers it, in VPP or in the kernel.

## Where it breaks, and what each break would need

### 1. A route that is advertised but not installed (unresolvable)

This is the 11-05 case, with 486k routes via one transit next hop unresolvable for
minutes.
- Today such a route is simply absent from VPP.
- Under early steering, its traffic would match a **shorter loaded route**
  through a different next hop, and be forwarded the wrong way, silently.
- Longest-first does not prevent this; it is a hole below a loaded route.

**Needed:** an unresolvable route must be installed as a hand-back route (a
path to the kernel), not left absent, and swapped to its real path once the
next hop resolves. That is a change to the sink's state machine: a new
installed-via-handback state, with verify and the ledger counting it. It is
also the larger part of the work.

### 2. The order loads the least-used routes first

- About 60% of the IPv4 table is /24s, and longer prefixes are a few
  percent.
- Traffic concentrates on the shorter aggregates (content networks' /16 to
  /22s), and those load **last** under longest-first.

So early steering would send most traffic VPP → veth → kernel for most of
the load. That costs **more** than not steering: the kernel still forwards
every packet, and VPP plus the veth come on top.

The benefit begins only when the loaded subset covers most of the traffic.
That needs a coverage gate, for example "the loaded subset matches at least
X% of the flow sampler's recent destinations". Its estimate is noisy
straight after a reboot, when the sampler has little history. Without
traffic data from the reference deployment the size of the window is unknown. It may be a small
fraction of the load time.

### 3. Handed-back traffic bypasses the vendor firewall

What arrives on `pfpunt0` is not seen by the vendor's WAN rules, which key
on the physical WAN ports. That is why today's hand-back carries a guard ACL
in VPP admitting only replies to the router's own addresses.

A FIB-miss hand-back carries **forwarded** traffic in both directions, so
it needs one of these:
- a guard that reproduces the vendor's forwarding policy, which the vendor
  rewrites on every config apply; or
- an argument that the policy does not apply. On a pure transit box it
  mostly does not. But customer VLANs, the UniFi IPv6 SNAT and any
  `WAN_IN` rules would be bypassed for whatever misses.

### 4. Kernel-side handling of the veth

- **rp_filter:** strict reverse-path filtering on `pfpunt0` drops handed-back
  packets whose source routes out a physical port. It would need loose mode
  on `pfpunt0`.
- **Conntrack and NAT:** rules keyed on the ingress interface (the UniFi
  IPv6 SNAT is one) see `pfpunt0`, not the port the packet came in on.
- **Hop limit:** VPP decrements TTL / hop limit and the kernel decrements
  it again. A traceroute shows an extra hop, and a packet arriving at TTL 2
  dies one hop early. That is minor, but visible.
- **Policy routing keyed on ingress.** The kernel picks a table by its
  rules (RPDB) before it routes. A rule matching the ingress interface
  (`ip rule iif …`), an l3mdev/VRF, or a mark set from the physical
  ingress sees `pfpunt0` instead, with no VRF and no mark, and can choose
  another table: the packet leaves by the wrong egress, silently. UniFi
  installs such rules, and the drift scanner already walks policy-selected
  tables and VRFs because supported hosts use them. The hand-back would
  need either to carry that context (a mark per original port, matched by
  rules mirroring the ingress ones) or a gate that refuses early steering
  on any host whose RPDB depends on ingress. Loose `rp_filter` and
  attention to conntrack/NAT do not cover this.

### 5. Cost of the hand-back path

The hand-back is VPP af_packet → veth → kernel stack forwarding:
- No XDP fast path on the way. `pfpunt0` could take native XDP (veth
  supports it), but `XDP_REDIRECT` onward needs `ndo_xdp_xmit` on rvu-nicpf,
  which it lacks. So every missed packet takes the kernel's slow path, below
  even xdpgeneric.
- af_packet in VPP is one queue on one worker.

At the reference deployment's packet rates this path would saturate a core well before the
eBPF tier does. Early steering would then have to stop at the hand-back
path's own limit. That limit is unmeasured.

### 6. Verify

Today's verify samples routes from the mirror and checks them in VPP
(`verify.rs`). For a subset it would also need to check:
- **The frontier.** Every route longer than the current frontier length is
  installed, and none at the frontier is unresolvable, via the ledger's
  counts per prefix length.
- **The hand-back default.** It is present, and its path is the veth.
- **No stale route below a loaded one.** A sample cannot show this:
  verify draws its probes from the ledger (`RouteLedger::verifiable_prefixes`),
  so a prefix that exists only in VPP is never probed. A stale
  more-specific there would override its loaded covering route and keep
  the hand-back default from ever being chosen. This needs an exhaustive
  check: a dump of VPP's FIB diffed against the ledger at the frontier,
  as the adopted path's readback already does, not a larger sample.

What verify cannot cover is (2) and (5), whether steering early is a net
gain. Those are traffic properties, not table properties.

## Recommendation

**Not yet.** What the load costs is now measured (the lab,
2026-11-12, [#388](https://github.com/unredacted/packetframe/pull/388)):

- **Idle:** a million IPv4 routes take about 30 s (about 33,000/s), and
  the lab's 170,291 take about 5.5 s.
- **What bounds it:** VPP's main thread, at 100% for the whole load.
  Sending faster bought 7% idle and nothing under contention.
- **Under contention:** the load slows in proportion to the main core
  VPP loses. One equal-priority competitor halves it, and six nice -20
  hogs on the main core made it 4× slower.

So on the reference deployment the 3.5 min under load is mostly VPP's main thread not getting
its core. Keeping other work off that core during the load (cpuset or
AllowedCPUs for the other slices) would bring it toward the idle
figure, about 35 s for its table, with none of the hazards above.
Early steering could save at most a part of that, at the price of (1),
(3) and (4).

**The core fence landed ([#390](https://github.com/unredacted/packetframe/pull/390)), and the load was still long.**
On the reference deployment (2026-11-28, 0.6.6, 1,366,119 routes) the
fresh load took 454 s. VPP's main thread was on CPU for 84 s and waited
13 s for one: the fence worked, and the main thread sat idle most of the
load. The sending thread ran 77 s and waited 132 s for a CPU. It runs on
the cores the fence leaves to the rest of the box, and every one of them
was saturated with the eBPF tier's softirq. So the earlier finding that
sending faster bought nothing under contention held for contention on
VPP's main core, and does not apply here: now the sender is the one
starved.

The lab reproduces it. With pktgen softirq on every core outside VPP's, a
fresh load of 199,235 routes took 46 s against 6.6 s idle, with the
sender waiting 41 s; `nice -20` on the sender changed nothing. From
0.6.7 a starved sender moves onto VPP's main core while the fence holds
([the core fence](vpp-offload.md#the-core-fence-during-a-fresh-load)):
the same load takes 14 s, and an idle one is unchanged. That is the two
threads' CPU time added together, since they take turns on one core:
about twice VPP's alone. The sender's CPU was mostly waking: VPP writes
each reply on its own, and a sender blocked on the next reply woke once
a route, on a shared core a switch away from VPP each time. Also from
0.6.7 the sender writes a window at once, reads every waiting reply at
once and sleeps between reads while enough is in flight ([the sender's
cost per route](vpp-offload.md#the-core-fence-during-a-fresh-load)). On
the lab, at a full table, that halves its CPU idle (33.7 s to 16.1 s) and
cuts it to a third under softirq (62.4 s to 18.6 s), where VPP's main
thread also drops from 70.0 s to 41.4 s and the load from 143 s to 66 s.
Batching alone, without the sleep, took only 15% off: each reply still
woke the sender. Under softirq both threads' CPU nearly doubled before
at the same instructions per cycle, which is the likely reason the
reference deployment spent about twice the lab's CPU a route on both
threads (57 µs and 61 µs against 25 µs and 32 µs), not cache pressure
from its traffic. Unmeasured there until its next fresh load.

Not all of the 454 s is accounted for by either thread. The sender was
neither running nor waiting for 245 s, and VPP's main thread for 357 s.
The lab does not reproduce a gap like it: idle or under softirq, the
drain is all but 2 to 7 s of the load, and its time blocked on VPP is
VPP's main thread working. A fresh hold over a route-ledger seed also
waits for the route source's replay and the authority's word after VPP
has every route, so part of it may be the hold waiting on FRR
(`source_wait_ms`). `fresh_hold_released` now also says how long the
drain took (`drain_ms`) and how long of that the sender was blocked on
VPP (`api_wait_ms`). Blocked on VPP while VPP's main thread neither ran
nor waited for a CPU would be VPP itself blocked (memory reclaim, say);
time outside the drain would be the loop. The next fresh load on the
reference deployment will say which.

If the load is still long after this, the next step is
evidence, not code. Take the reference deployment's traffic split by destination prefix
length from the flow sampler, and measure the hand-back path's packets
per second on the lab. Together they say whether a coverage gate would
ever open early enough to matter.

If the operator wants it built regardless, the order would be:
1. **A forwarding hand-back path.** Today's path exists only under `v6 on`,
   carries IPv6 only, and its guard admits only replies to the router's own
   addresses, so it cannot carry forwarded traffic. This step needs an
   IPv4-capable veth built whatever `v6` says, the kernel settings (4), the
   ingress-context handling or gate for policy routing (4), and a forwarding
   guard (3). Everything below routes into this path, so it comes first.
2. (1), unresolvable → hand-back routes. Useful on its own once step 1
   exists: a late neighbour's routes would forward through the kernel
   instead of being absent.
3. The longest-first fresh load, with additions at or shorter than the
   frontier held back until what is under them has loaded.
4. The hand-back default.
5. The subset verify (6), with the FIB dump.
6. A coverage gate (2).

## A different case: steering `direction dst` ports first

Status: **built, behind `steer-inbound-first on` (default `off`).** The
proposal above stays rejected. This section is about a narrower one that
needs none of its machinery.

### Why it is a different case

The proposal above steers a port whose rules match *any* destination
(`direction src` or `both`, or a `v6-divert`, which matches frames, not
addresses). Such a packet can need any route in the table, which is why
it needed a hand-back default and every hazard that comes with one.

A port steered `direction dst` diverts only packets whose
**destination** is inside the allowlist: one IPv4 rule per allowlisted
prefix, matching `dst`. Every packet VPP receives from such a port is
forwarded by a route that overlaps an allowlisted prefix:
- a route **inside** it: a more-specific from the route source, a
  `local-prefix` host route;
- a route **covering** it: the allowlisted prefix's own route, an
  aggregate, the `fallback-default` 0/0 or a learned default;
- or one VPP holds before the load starts: a `local-route` attached
  prefix (installed at attach), delivered through VPP's own glean.

Whatever the rest of the table holds cannot change the longest match for
such a destination: any route that contains the address overlaps the
allowlisted prefix that contains it. So once VPP holds every route that
overlaps an allowlisted prefix, with the neighbours they resolve
through, it forwards that port's traffic exactly as it will with the full
table. No hand-back default, no frontier, and nothing goes through the
kernel. On the reference deployment about three quarters of ingress
packets arrive on its two transit ports, steered `direction dst`; its
trunks are `direction both` and keep the full-table gate.

### What it does

1. **Order.** A fresh load sends the routes overlapping an allowlisted
   prefix first: the pending map drains those before the rest
   (`PendingMap::set_priority`). Neighbours and `local-route` attached
   prefixes already go in before the first route.
2. **Gate.** While a fresh VPP is still `Syncing` and steering is wanted
   (`steer-at-start`, or a want a crash or swap carried over), the
   inbound subset is ready when:
   - the route mirror is attested: the completeness authority's word, or
     the seeded fresh door, the same evidence the fresh hold releases on;
   - the route source holds no neighbour change and no more route
     changes than the first-steer hold's allowance, and the last drain
     landed;
   - no route overlapping an allowlisted prefix is still pending,
     installing, unresolvable, withheld or refused, no unexempted
     kernel-delivered subnet overlaps one, and no `mss-clamp vlan` is
     missing.
3. **Subset verify.** The verify's own probe: up to 64 installed routes
   drawn from that subset, looked up exactly in VPP, each with a path on
   an owned interface; plus one longest-match lookup per allowlisted
   prefix, which must find a route with paths. It is kept apart from the
   full verify's record, so it vouches for nothing else.
4. **Steer.** Only ports whose plan diverts IPv4 by destination alone
   steer, and only those rules: their `direction dst` diversions and
   their keeps. A port with a `src` diversion waits. The link gate
   applies as for every steer (a dark member carrying routes refuses
   it). The steer goes through the supervisor, so every teardown removes
   it as it removes any steer.
5. **Then the full table.** The full verify runs when the load is done,
   as before. If it passes, the ordinary steer adds everything else, the
   trunks and the IPv6 diversions, through the first-steer hold. If it
   fails, the teardown unsteers as for any failed verify. If it is
   incomplete, the inbound rules stay and the rest waits as before.
6. **Seen.** An `inbound_first_steered` event (routes installed, how
   many overlap the allowlist, ports, time since the load began) and an
   `inbound_first_verified` event when the full verify follows; status
   shows the inbound-first state while the load runs.

### Risks, and what covers each

- **ICMP VPP originates toward a source** (TTL exceeded, IPv4
  fragmentation needed). The source is outside the allowlist, so its
  route may not be loaded yet. A `fallback-default` 0/0, or a learned
  default, overlaps every allowlisted prefix and so loads first: VPP
  sends the error toward the transit next hop, as it will with the full
  table. Without a default, VPP drops the error until the table is in: a
  traceroute misses a hop, and a sender relying on PMTUD toward an
  allowlisted host whose egress MTU is smaller than the ingress port's
  stalls for the window. TCP through an `mss-clamp vlan` is clamped in
  VPP (the gate requires the clamp present).
- **IPv6.** A `v6-divert` matches TCP and UDP frames by MAC and VLAN,
  whatever their destination, so it can need any v6 route. The early
  plan leaves every IPv6 rule out; it goes in with the full steer.
- **`mss-clamp`.** Config validation (#430) judges a `direction dst`
  port the same whenever it steers, and a missing `mss-clamp vlan` holds
  the early steer as it holds the first steer.
- **Steer guard and dark ports.** The early steer goes through the same
  link gate; a dark member carrying routes refuses it.
- **One-way fast paths.** The window moves inbound traffic for the
  allowlist from the eBPF tier to VPP while the replies stay on the eBPF
  tier. Neither tier passes through the kernel's conntrack when it
  forwards, so this adds no split the steady state of a `direction dst`
  port does not already have.
- **A route unresolvable at that moment.** Inside an allowlisted prefix,
  it holds the gate: traffic for it would follow a covering route the
  wrong way, exactly hazard 1 above. Outside, it cannot carry this
  port's traffic and does not hold it.
- **Routes learned during the window.** A delta arrives in the pending
  map and, overlapping the allowlist, drains first. The source's backlog
  is held to the first-steer hold's allowance at the moment of the steer,
  the same tolerance the full steer has.
- **A steering change during the window.** Waiting for `Ready` would
  leave a prefix just removed from the allowlist diverted for the rest of
  the load. The change is taken at once: if the early rules already
  divert exactly what the narrowed new target would, nothing moves;
  otherwise they come off, the want stays, and the gate re-arms for the
  new target.
- **The full load fails.** A failed full verify or a phase timeout tears
  down as it always has; the teardown removes the early rules first,
  because the supervisor counts them as steered.
- **The liveness budget.** From the early steer on, VPP carries traffic,
  so the rest of the load runs under the steered API budget (1.5 s), not
  the loading one (10 s), as a steered adoption's resync does. VPP's
  main thread answers between route batches (at most 256 in flight), and
  any answer counts as liveness; a main thread starved past 1.5 s is torn
  down and the eBPF tier takes the traffic, the direction the budget is
  meant to fail in. How close the reference deployment's loaded fresh
  load comes to it is unmeasured.

### With IPv4-first

Since IPv4-first (#443) the full verify runs once VPP holds the IPv4
table, and the IPv6 half of steering follows its own table. The early
steer's gain is then the IPv4 part of the load: from the moment the
subset is in to the moment IPv4 is.

### What only a router with carrier can prove

The lab's member ports have no carrier, so a dark member carrying routes
refuses every steer there, early or not. The lab proves the order, the
subset verify and the gate decisions, and the full-table rig shows when
a `direction dst` port would be allowed to steer against when the full
verify passes. That steered traffic is forwarded correctly during the
window (and the ICMP behaviour above) needs a router with carrier.
