# vpp-offload operations runbook

The VPP-on-VF forwarding vector: MCAM-bifurcated allowlist traffic
forwarded by a packetframe-supervised VPP on SR-IOV VFs, with the eBPF
fast-path on the PFs as the permanent failover tier.

Companion to [`vpp-offload-spike.md`](vpp-offload-spike.md), which is the
**gate-0b bring-up procedure** — what was measured, how, and what
failed. This document is what you read when it is running, or when it is
running badly.

> ## Read this before the first bring-up
>
> **This module has forwarded production traffic.** On the lab
> gateway: first bring-up 2026-08-05, first forwarded packet
> 2026-08-07, the five acceptance drills and a restart-over-steered-VPP
> cycle through 2026-08-09, then `detach --all`, a cold bring-up and the
> steering-reconcile checks on 2026-08-11. On the **primary**, across
> 2026-08-13..17: a full-table six-port attach behind bird's live dump,
> then five steers of a live trunk port, ending in a 2 h soak with
> kernel exemptions in place. At rung 1 the steered path beat the XDP
> path by more than 10x under coexistence — ~0.1% remote loss steered
> against 4-7%/min unsteered in the same window.
>
> **Each of those five steers found a defect.** Undeclared trunk VLANs
> punting 8.7M frames; the VF answering to its own MAC instead of the
> bridge's; the bridge MAC as a member's PRIMARY silently capturing
> ~300 kpps from attach with the lever still off; locally-terminating
> traffic dying at `null-node`. The `vlans`, secondary-MAC and
> `steer-exempt` machinery all exist because a rung exposed the need.
> Read that as the ladder working, and as the reason not to skip rungs.
>
> **It is in production now.** After the 2026-08-21 hugepage brick and
> the 2026-08-26 factory reset wiped that first deployment, the ladder
> was walked again from rung 0. The reference router now runs the
> offload **steered on four ports, in both directions, for IPv4 and
> IPv6**: IPv4 by allowlisted prefix, IPv6 by frame (`v6 on` +
> `v6-divert`, with the built-in DNS/BGP keeps, `steer-keep6`, the
> hand-back path and `loopback-address6`), customer delivery through
> `local-route` / `local-route6`, and `detach --keep-vpp` restarts that
> stay steered through the preserved route ledger. Its route feed is
> FRR over iBGP to the AnyIP listener, attested by
> `integrity-authority frr`.
>
> **What that does not settle.** MCAM rules have been observed
> surviving one UniFi provisioning push, on a lab box on one firmware;
> survival across firmware versions is untested. Nothing re-asserts
> wiped rules automatically: the 30 s readback audit (below) reports a
> wiped or altered rule as `steering DEGRADED`, and a plain `packetframe
> reconfigure` while `Steered` re-installs them. And a first attach
> still never steers: every port moves only when you move its lever,
> so a fresh box starts at rung 0 like the reference one did.
>
> **The MCAM ioctl path has now met a NIC, and it took several rounds.**
> First contact on 2026-08-05 found one real defect — the `loc` space
> sized from `npc/mcam_info` rather than from the driver — plus two
> self-inflicted ones chasing it: a `GRXCLSRLALL` that asked for more
> rules than existed, and a mask "correction" that inverted a field
> which had been right all along. Every one of them failed loudly, as
> designed: nothing was installed, and the all-or-nothing unwind left the
> port with zero rules each time. Everything past installation is proven
> too: steered frames counted on `octeon0/0` (2026-08-07), forwarded end
> to end through VPP's graph the same day, PMTUD answered correctly
> through a steered path, and — on the primary — ~500M packets forwarded
> in 27 minutes, split by best path across two upstreams with zero loop
> and no drops on the forwarding path. Every rule
> insert is followed by an `ETHTOOL_GRXCLSRULE` readback and compared
> field by field, precisely so a wrong `ethtool_rx_flow_spec` offset
> fails loudly on first contact instead of installing a rule that
> matches the wrong traffic while both tiers report healthy. Expect that
> check to be the thing that fires first, and treat it as the module
> working, not failing. The same readback now runs every 30 s against
> the ledger, so a rule removed or altered out of band shows up as
> `steering DEGRADED` rather than as nothing at all.
>
> **Native XDP attach panics this vendor kernel.** Not a queue-leak
> question, not something to re-test on an idle port. The version gate
> that forces `auto` to generic is load-bearing safety.

## Contents

- [Supported hardware](#supported-hardware)
- [Architecture at a glance](#architecture-at-a-glance)
- [Healthy state](#healthy-state)
- [Everyday inspection commands](#everyday-inspection-commands)
- [The canary ladder](#the-canary-ladder)
- [Rollback](#rollback)
- [The first-steer hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
- [The adopted-reconciliation release gate](#the-adopted-reconciliation-release-gate-what-it-needs-and-when-it-refuses)
- [What a keep-vpp restart costs now](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger)
- [Rung 0 for IPv6: `v6 on`](#rung-0-for-ipv6-v6-on)
- [Bidirectional offload: local-route and direction dst](#bidirectional-offload-local-route-and-direction-dst)
- [v6-divert steering](#v6-divert-steering)
- [Triage by symptom](#triage-by-symptom)
- [Numbers: measured vs published-on-faith](#numbers-measured-vs-published-on-faith)
- [Install and upgrade on the router](#install-and-upgrade-on-the-router)
- [VPP upgrade without a daemon restart](#vpp-upgrade-without-a-daemon-restart)
- [The kernel path for exempt traffic](#the-kernel-path-for-exempt-traffic)
- [IRQ affinity before attach](#irq-affinity-before-attach)
- [The core fence during a fresh load](#the-core-fence-during-a-fresh-load)
- [Constraints worth knowing before you debug](#constraints-worth-knowing-before-you-debug)

## Supported hardware

Marvell OCTEON NICs only: every `port` must be a PF on the `rvu_nicpf`
driver. Steering, VF handling and the VPP device driver (`octeon`) are
all specific to that NIC. The module README's
[Supported hardware](../../crates/modules/vpp-offload/README.md#supported-hardware)
lists how.

Attach checks each port's driver before it touches any NIC and refuses
the whole attach, naming every port that fails:

```text
eth2 is driven by `ixgbe`; br0 has no device driver behind it (…).
vpp-offload supports only Marvell OCTEON NICs (PF driver `rvu_nicpf`): …
```

`packetframe feasibility` gives the same verdict per port as
`vpp.<port>.driver`. On a port that fails it, `vpp.steering.budget`
reads `not planned`, because the rule table it would plan against is
not one this module programs. To see what a port is driven by:

```sh
readlink /sys/class/net/eth2/device/driver
```

On other hardware, remove the `module vpp-offload` section and run the
eBPF fast-path alone.

## Architecture at a glance

```text
 FRR/bird ─iBGP→ BgpListener ──RouteEvent──→ FibProgrammer ──→ BPF maps   (failover tier)
                NeighborResolver                  │
                                                  └─ResolvedRouteSink──→ RouteFeed
                                                                           │
                                                        vpp-offload engine ─┴─binary API─→ VPP FIB
                                                                                           + static neighbours
 eth4 PF ── MCAM steer (allowlist × {src,dst}) ──→ VF ──→ VPP workers ──→ VF tx (src MAC = MAC-PF)
    └─ everything else ──→ kernel path, eBPF fast-path in front
```

The routing daemon is FRR on the reference router (iBGP to the AnyIP
listener, `integrity-authority frr`); bird over loopback with the
`birdc` authority is the other supported pairing. Much of this runbook
was written on bird boxes, so where it says "bird's route count" read
"the completeness authority's": `birdc show route count` on a bird box,
`vtysh -c 'show bgp ipv4 unicast statistics'` (and `ipv6`) on an FRR
one — or just the `fib-integrity` row of `packetframe status`, which
shows the authority's figure beside the mirror's whichever it is.

Three things about that picture are load-bearing and easy to get
backwards:

**The second tier hangs off the *programmer*, not off the route
events.** A `RouteEvent::Add` carries one advertisement (`peer_id`,
`path_id`, `local_pref`); turning a prefix's advertisements into the set
that forwards is the programmer's local-pref tiering and ADD-PATH
aggregation. So vpp-offload consumes the programmer's resolved
best-paths. **Consequence: VPP's FIB mirrors what the fast-path
resolved, including its refusals** — which is worth more than mirroring
bird, because it means a failover cannot change forwarding.

**Membership and steering are different things.** A VPP FIB path
resolves through an adjacency on a VPP-owned interface, so VPP must own
a VF on *every possible egress port* before *any* ingress is steered — a
packet steered on eth5 whose best path exits eth4 dies otherwise.
Membership (a `port` line) is all-or-nothing across the forwarding
domain and is validated at config load. Steering (`steer on|off`) is
per-port and is the canary lever.

**Neighbours are static, from the resolver — but VPP is not
ARP-silent.** MCAM rules match IP fields, so no ARP frame (0x0806) is
ever *steered* to VPP, and `v6-divert` matches TCP and UDP only, so no
ICMPv6 is either — see [v6-divert steering](#v6-divert-steering). That
is why VPP cannot learn or refresh a neighbour: the unicast answer to
anything it sends goes to a kernel-owned MAC and lands on the kernel.
It does NOT make VPP deaf or mute on ARP:

- **It receives broadcast ARP.** Each member VF keeps a promiscuous
  vote (see "A bridge-member port goes dark right after attach") and the
  NIC replicates broadcast to every function on the LMAC, so the
  bridge domain floods the segment's broadcast ARP to the BVI and on to
  VPP's `arp-reply` node. Nearly all of it is rejected there
  (`IP4 destination address not local to subnet` / `IP4 source address
  not local to subnet` in `show errors`).
- **It replies for its `loopback-address`, and only that.** The reply
  leaves from the receiving interface's MAC — the kernel bridge's, on a
  BVI. Every interface is unnumbered to the loopback, and VPP's
  `arp_unnumbered` skips the sender-subnet check for unnumbered
  interfaces, so it would answer on ANY bridged VLAN, IX VLANs included,
  if someone there asked. Hence the rule to pick a `loopback-address`
  nothing else uses (attach refuses a kernel-held one — "Hosts flap
  between two MACs for the gateway").
- **It sends ARP requests and neighbour solicitations (glean)** for
  unknown hosts inside a `local-route` / `local-route6` prefix, up to
  ~1000/s per address PER WORKER (so ~workers × 1000/s for one silent
  address in aggregate), past the `guard` policer. See
  [Glean and ARP counters](#glean-and-arp-counters).

**IPv6 neighbours are programmed only under `v6 on`.** With `v6 off`
(the default) VPP carries IPv4 routes only, so the resolver's IPv6
neighbours are neither programmed as static neighbours nor pinned in a
bridge domain's L2FIB, and the neighbour gauges
(`packetframe_vpp_neighbours_unplaced`, `packetframe_vpp_neighbours_flooded`,
`packetframe_vpp_neighbour_moves`) count v4 only. `show ip6 neighbors`
listing entries on such a VPP after adoption means an earlier build (or
an earlier `v6 on` run) programmed them; they are inert (no v6 route
references them) and deliberately left until the next VPP restart,
because deleting each one costs the same worker-barrier walk that
programming them did. A v6-only MAC an earlier build pinned in the
L2FIB is withdrawn once, at the next resync, as a stale entry. Under
`v6 on` both families are programmed — see
[Rung 0 for IPv6](#rung-0-for-ipv6-v6-on).

## Healthy state

Two ports of call. `packetframe status` for the structured view:

```bash
packetframe status
```

Under a healthy, fully steered offload the module-health section reads:

```text
module health (pid 12345, 3s old):
  vpp-offload: healthy
    vpp-process    healthy
    api-ping       healthy
    fib-synced     healthy — 1053360 routes, 64/64 probes matched
    steering       healthy — IPv4 steered
    ports          healthy — 4 up
```

Five rows, always. Two more — `route-feed` and `state-file` — appear
**only when they have failed**, deliberately, so the list carries no
permanent "fine" line for an operator to learn to ignore. Seeing either
of them at all is the signal. The same goes for `fdb`, `exempt-drift`
and `exempt-drift-v6`, which appear only with findings, and
`icmp6-source`, which appears only while IPv6 is diverted with no
`loopback-address6`. The IPv6 offload adds two rows that are present
whenever their feature is: `fib-v6` under `v6 on`, and `v6-handback`
while the hand-back path is wanted or built — so the reference router,
steered for both families, shows seven.

Three of the five rows are worth understanding rather than glancing at.

**`module health: STALE`** means the daemon that wrote the snapshot is
gone. The report below it is history. The dataplane may well still be
forwarding — bpffs pins outlive the process by design (SPEC.md §8.5) —
but nothing is supervising VPP.

**`steering healthy — not steered (steer off)`** is *not* a fault. All
members up, FIB synced and verified, nothing diverted: that is every
canary's waypoint and every rollback's landing zone. Distinguish it from
`steering DEGRADED — intended but not in place, traffic on eBPF`, which
means a steer was attempted and failed, or was torn
down by trouble and not yet restored. From `Ready` that line also names
the module's own retry — a refused steer is re-attempted at most every
30 s once nothing is refusing it — so it is worth reading twice before
reaching for `reconfigure`: if it is still there a minute later, the
refusal is still standing and the reason is what to chase. When it goes
on `held: …`, the reason is the [first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
and carries its own numbers; the staging line `` `steer on` set, not yet
steered`` says the same thing ahead of the lever (`a lever move now is
held: …`).

**`fib-synced healthy — N routes, 64/64 probes matched on M`** names the
table the last verify drew its probes from (the `on M` is left out when
M is N). Read M against N. Within about 10% of each other, the verdict
covers the table. When it does not — a verify taken before the table
loaded — the row reads `DEGRADED — N routes; last verify covered P probes
on M routes; …`, a first steer is held, and
verify re-runs on its own once VPP has caught up. On 2026-10-07 this row
read `healthy — 666382 routes installed; last verified on 1 probes` and
a lever move was admitted on it.

And the overall verdict is deliberately **not** the maximum of the
subsystems. Health tracks whether packets are forwarded correctly, not
whether the offload is working — so a crash-looping *unsteered* VPP is
`Degraded` (the eBPF tier has the traffic) while a *steered* VPP that
cannot forward is `Unhealthy`.

While VPP runs, `packetframe status` ends with what it is doing, from a
one-second sample of VPP's stats segment (`packetframe vpp` prints the
same block; see [Everyday inspection commands](#everyday-inspection-commands)):

```text
VPP: pid 23456, up 3h (1.0s sample)
  eth2         steered  rx 412 kpps 3.10 Gb/s  tx 398 kpps 2.95 Gb/s
  eth3         off      rx 0 pps 0 b/s  tx 0 pps 0 b/s
  drops        2/s, rx-miss 0/s, no-buf 0/s
  main thread  4% CPU
  workers      3, 0 vectors/call
  buffers      2048 of 220752 in use (1%)
  main heap    459M of 1.0G used (45%)
```

One row per port vpp-offload gave VPP, with the rates of that port's VPP
interface; its VLAN sub-interfaces have rows of their own in
`packetframe vpp interfaces`. `drops`, `rx-miss` and `no-buf` are summed over every VPP
interface: `rx-miss` is the NIC's ring overflowing because a worker did
not keep up, `no-buf` is VPP out of buffers. `workers` is each worker's
recent vectors per call, VPP's own load figure: it nears 256 as a worker
saturates. `main thread` is VPP's main thread's CPU over the sample; it
runs the binary API and route loads, not packets. With VPP not running
the block is one line saying why.

For the Prometheus surface, the `packetframe_vpp_*` gauges land in the
same textfile as the fast-path counters:

```bash
grep packetframe_vpp_ /var/lib/node_exporter/textfile/packetframe.prom
```

Both `state` and `health` are emitted **one-hot** — one series per
possible value, exactly one of them `1` — so a dashboard reads the
current value without a mapping table:

| series | alarm when |
|---|---|
| `packetframe_vpp_health{state="healthy"}` | drops to `0` and stays there |
| `packetframe_vpp_state{state="steered"}` | drops to `0` unexpectedly |
| `packetframe_vpp_routes{state="unresolvable"}` | `> 0` at all — steady state is exactly zero |
| `packetframe_vpp_routes{state="withheld"}` | `> 0` — the table outgrew its heap |
| `packetframe_vpp_fib_verified` | `0` while steered |
| `packetframe_vpp_source_backlog` | sustained non-zero — deltas are not draining |
| `packetframe_vpp_drain_failing` | `1` — the steady-state delta apply is retrying |
| `packetframe_vpp_exempt_drift` | `> 0` — a kernel path VPP cannot take has no `steer-exempt`; steered traffic for it is (or will be) blackholed. ALSO alarm on `absent()` while attached: the gauge is omitted, never zeroed, when the scan cannot read the kernel |
| `packetframe_vpp_exempt_drift_v6` | `> 0` — an IPv6 kernel path VPP cannot take while a port carries `v6-divert`; diverted v6 for it is (or will be) blackholed. Present ONLY while some port carries `v6-divert` under `v6 on`, so alarm on `absent()` only on boxes configured that way: it is omitted, never zeroed, when the v6 scan cannot read. Counts only findings no `drift-accept6` covers |
| `packetframe_vpp_exempt_drift_v6_accepted` | not an alarm — v6 findings a `drift-accept6` covers (still blackholed if diverted). Present exactly when the series above is; a step up means a new route appeared under an accepted prefix |
| `packetframe_vpp_drift_scan_ms` | informational — wall time of the latest drift scan; absent until one finishes. A sustained rise means the kernel's tables grew or its routing lock is contended. See [The exemption tripwire](#the-exemption-tripwire-exempt-drift) |
| `packetframe_vpp_routes{state="ix_waiting"}` | not an alarm — unresolvable routes [waiting on an exchange member](#routes-waiting-on-an-exchange-member-unresolvable-ix) not heard from yet; out of VPP, their steered traffic follows the default. Normal after a boot and falling; a value that holds for an hour is a member that has not spoken since |
| `packetframe_vpp_neighbours_unplaced` | `> 0` — a bridge neighbour the kernel FDB has not placed behind any member port; routes through it are unresolvable |
| `packetframe_vpp_neighbour_moves` | a step — spanning tree moved neighbours between trunks and VPP followed; worth correlating with switch events |
| `packetframe_vpp_kernel_path_dropping{port}` | `1` — a steered port's PF is dropping exempt traffic in the kernel's receive (`packetframe_vpp_kernel_rx_drops_per_second` at 100/s or more). See [the kernel path for exempt traffic](#the-kernel-path-for-exempt-traffic) |
| `packetframe_vpp_kernel_rx_queues_dead{port}` | `> 0` — that many of the port's kernel receive queues take no frames while the NIC drops every frame hashed to them. See [dead receive queues](#dead-receive-queues-kernel-queues-dead) |
| `packetframe_vpp_keep_rss{port}` | `0` is not an alarm by itself — that port's driver declined RSS keeps, so its exempt traffic lands on PF queue 0 (`packetframe_vpp_queue0_irq_cpu` says where that queue's IRQ was placed). Watch `packetframe_vpp_kernel_rx_fps{queue="0"}` against `{queue="all"}` on it |
| `packetframe_vpp_undead` | `1` — a killed VPP survived and blocks the restart |
| `packetframe_vpp_api_silent_seconds` | approaching the wedge budget (1.5 s steered). It can pass the budget without a teardown just after the supervision loop itself stalled, because that time is not counted ([why](#a-teardown-with-causewedged)) |
| `packetframe_vpp_glean_sent{family}` / `packetframe_vpp_glean_throttled{family}` | informational, never a health input — cumulative; watch the RATE. See [Glean and ARP counters](#glean-and-arp-counters) for normal vs a scan |
| `packetframe_vpp_arp_replies_sent` | informational — a step on a box whose `loopback-address` nobody should be asking for |

Every series also carries `module="vpp-offload"`.

`unresolvable` and `withheld` are reported separately on purpose. They
page differently: the first is a misconfigured nexthop-device mapping,
the second is the table having outgrown the box.

## Everyday inspection commands

`packetframe vpp` reads what VPP is doing without changing anything.
Never `clear interfaces`, `clear errors` or `clear runtime` on a
forwarding box to get a rate: every other reader of those counters
loses theirs. These commands take two reads `--interval` apart (1 s by
default) instead.

```bash
packetframe vpp                        # the summary `packetframe status` also prints
packetframe vpp interfaces --per-thread # add RX packet deltas by thread over the sample
packetframe vpp interfaces             # per interface: packets and bits/s each way, drops, punt, rx-miss, no-buf, errors
packetframe vpp errors --interval 10s  # VPP's non-zero error counters by node, with their rate
packetframe vpp runtime                # per thread: core, loops/s, vectors/call, main-thread CPU; per node: vectors/s
packetframe vpp buffers                # buffer pools: in use, cached, free
packetframe vpp memory                 # VPP's heaps, its stats segment, the hugepage pool
packetframe vpp fib                    # routes per table and family
packetframe vpp mss-clamp              # the MSS clamps VPP holds
```

`--json` prints the same data for scripts. Where each view reads from:

| view | source | answers while VPP's main thread is busy? |
|---|---|---|
| summary, interfaces, errors, buffers, memory | VPP's stats segment: shared memory, mapped from VPP's own descriptor in `/proc/<pid>/fd`; `stats.sock` in VPP's runtime directory when that cannot be opened | yes (through `stats.sock` the handshake waits on the main thread, up to 5 s) |
| runtime | `show runtime` over the binary API (`cli_inband`); the per-node counters are in the stats segment only under `statseg { per-node-counters on }`, which PacketFrame does not set | no: it waits behind a table load, up to 5 s |
| fib | `show ip fib summary` and `show ip6 fib summary` over the binary API | no |
| mss-clamp | `mss_clamp_get` over the binary API; needs VPP's mss_clamp plugin | no |

The main thread's CPU is read from `/proc`. `interfaces` names each
interface's port: `eth2 steered`, `eth2 sub-if` for a VLAN
sub-interface, `hand-back` for the IPv6 hand-back path. The `runtime`
view's `clocks` column is VPP's own average since it started (or since
someone ran `clear runtime`); its rates are over the interval.

```bash
# Is VPP the process we think it is?
cat /var/lib/packetframe/state/vpp-offload.json | jq '{vpp_pid, vpp_start_ticks, steer_rules}'
```

```bash
# Can a teardown identify the exemptions? (empty here = it cannot; see
# "A state file with no steer_plans leaves the exemptions behind")
jq '.steer_plans' /var/lib/packetframe/state/vpp-offload.json
```

```bash
# What MCAM rules does the NIC actually hold? (ground truth, not our ledger)
ethtool -n eth5
```

`vppctl` speaks the **CLI** socket, which the renderer places at
`<api-socket>.cli`. Pointing it at the binary API socket connects and
then hangs forever waiting for a protocol the other end does not speak.

```bash
# What does VPP think its FIB looks like? Legitimate non-bulk vppctl.
vppctl -s /run/packetframe/vpp/api.sock.cli show ip fib summary
```

```bash
# What is the VF absorbing? While VPP holds a member VF, the kernel
# PF's `rx_drops` legitimately freezes (w9/w10: the flood the kernel
# used to receive-and-drop diverts to the VF) — these counters are
# where it went. Worth reading before the first steer: flood absorbed
# by poll-mode workers is CPU the canary should account for.
packetframe vpp interfaces --interval 10s
```

```bash
# The interfaces VPP created, and their link state.
vppctl -s /run/packetframe/vpp/api.sock.cli show interface
```

```bash
# Worker placement — one hot core per worker, permanently. See the heat note.
vppctl -s /run/packetframe/vpp/api.sock.cli show threads
```

```bash
# Which thread polls which queue: "Polling thread is N" under each port,
# where thread N is worker N-1 (thread 0 is main). Dedicated ports sit
# on their own workers in config order and the first `cores 0` port on
# the last, shared one. NOT `show interface rx-placement`: the octeon
# driver's queues belong to VPP's vnet_dev framework, which that command
# (and `sw_interface_set_rx_placement`) does not know about.
vppctl -s /run/packetframe/vpp/api.sock.cli show device
```

To check RX distribution, compare one and two workers for the same
steered port on isolated hardware. Use `show device` to record RX queue
placement and TX queue counts for each run. Keep RSS, steering rules,
offered rate and packet sizes fixed. Start with one flow, then replay the
same set of at least 1,024 five-tuples on both configurations. During
each steady interval run

```sh
packetframe vpp interfaces --per-thread --interval 10s --json |
  jq '.interfaces[] | {interface, role, rx_pps, rx_delta_by_thread, drops_per_sec, rx_miss_per_sec}'
```

`rx_delta_by_thread` counts packets over the interval. Index 0 is main
and index 1 is worker 0. A missing interface counter or a decrease reads
as `null` (`?` in text). Compare the physical port's worker shares without
adding its subinterfaces again. These are VPP accounting threads, so
correlate them with queue placement before drawing conclusions about NIC
distribution. Repeat with several ingress ports sending to one egress.
Record delivered pps, loss, per-flow reordering and p99 latency at the
receiver alongside drops and RX misses.

## The canary ladder

Traffic moves only when you say so. The module never steers on a first
attach, and a reconfigure that did not change a `steer` flag will not
either, so editing an unrelated line cannot divert traffic by accident.

**Choose `steer-direction` before the first rung, not during it.** On a
service edge — the reference fleet — the right value is `src`: outbound
traffic (src ∈ the service prefix, arriving from the agg switches)
rides VPP's full-table best path, and inbound stays on the eBPF tier,
whose FDB-pin owns delivery to the bridge-attached hosts VPP has no
path to. The default `both` is for pure transit, and dst-steering a
service prefix diverts inbound flows into a FIB that cannot deliver
them — every steered service flow would blackhole with all gauges
green. The directive is hot-reloadable (the target is a reconcile), so
getting it wrong is recoverable — but the recovery window is however
long it takes to notice.

**Declare `vlans` on every trunk port before it steers.** `src` being
the right direction does not make the port ready: on a trunk (a
bridge/switch0 member carrying tagged VLANs), steered ingress arrives
802.1Q-tagged, and a tagged frame with no matching dot1q subif in VPP
is punted at `ethernet-input` before any MAC, promisc or FIB logic —
the exact all-gauges-green blackhole described above, from the other
side. Measured on the primary (2026-08-14, w20): the first steer of
eth4 punted 8.7M frames in two minutes, zero forwarded. The `vlans`
list on the port line is what creates the subifs, it must name every
VID the steered prefixes ride (on the reference fleet, eth4 needs
`vlans 88,1337` — one per service bridge), and it is restart-only:
declare it before the attach, not at the rung.

**Give egress-only members `cores 0`.** Every VPP worker is a core
polling at 100% whether or not anything arrives, and at the first rung
only one port is steered: the other members only *transmit* (steered
traffic egresses them from the steered port's worker), and with no MCAM
rules their VFs receive ~nothing. `cores 0` gives a port no worker of
its own — ONE shared worker is added for all of them — so a six-port
box at rung 1 runs three VPP threads (main + the steered port's worker
+ the shared worker) instead of seven:

```
  port eth2 cores 0 steer off
  port eth3 cores 1 steer on     # the canary: its own worker
  port eth4 cores 0 steer off
```

A `cores 0` port cannot be steered: load and `packetframe reconfigure`
both refuse `cores 0` + `steer on`, because its whole ingress would
land on a worker shared with every other egress-only member. Before a
port climbs a rung, give it `cores 1` — and that is **restart-only**
(VPP's worker count is fixed at start), so plan the core layout for
the next rung at a restart, not at the rung itself.

Placement comes from creation order, not from a setting. VPP's octeon
driver hands rx queues to workers round-robin as ports are created and
offers no way to move them afterwards (`sw_interface_set_rx_placement`
answers "unknown queue" for every octeon port). So the module creates
dedicated ports first, in config order, and the `cores 0` ports last:
the dedicated ports get consecutive workers from 0 and the first
`cores 0` port gets the shared worker. A second `cores 0` port's queue
wraps onto worker 0, a third onto worker 1, and so on. That's harmless,
since those queues receive ~nothing, but it is not "all on one worker".
The attach log prints the resulting placement (`rx placement (VPP
round-robin, creation order)`); check it with `show device` below.

Each rung is a `steer` edit plus a SIGHUP. There is no restart and no
resync: a restart would cost about 40 seconds with the offload down at
every step, including the step meant to get traffic off a bad VPP
quickly.

**The lever has to travel.** What triggers a steer is the `steer` flag
*changing*, not its value — so a daemon that started with `steer on`
already in the file is sitting in the staging state and a reconfigure
against that same file does nothing. `packetframe status` names this
case: `` `steer on` set, not yet steered; first steer needs a lever
move``. To move
it, set the port `steer off`, `packetframe reconfigure`, set it back to
`steer on`, and reconfigure again. This costs one round trip after any
restart of an already-steered deployment, and it is deliberate: a SIGHUP
raised for an unrelated edit must never divert traffic as a side
effect.

**`steer-at-start on` moves the lever for you, once, at start.** With it,
a port at `steer on` is a steering *want* from the moment the daemon
starts. The first convergence then steers by itself once every gate
passes. Those are the same gates a lever move goes through:
- a verify with nothing withheld, unresolvable or still installing;
- the completeness authority, or the seeded fresh door;
- the first-steer hold, until VPP has caught up and its verify covers the
  table;
- no dark member that routes egress.

A refusal keeps the want, and the module retries on its own at most every
`STEER_RETRY_EVERY`. It acts only at attach, on a fresh VPP or an adopted
one that is not steering; a reload that changes it takes effect at the
next start, and editing other lines never steers anything. The
`steering` row then reads `steer-at-start: wanted, not in place; …`,
followed by what it is waiting for:
- **Healthy** while that clears by itself: the first convergence, verify,
  the first-steer hold, the next retry.
- **Degraded** when waiting will not clear it: a dark member routes
  egress, or a hold that waiting does not clear, both of which it names.

Once steering lands it is an ordinary steered deployment, and `steer off`
withdraws the want as it always has. Default `off`, which keeps the
canary ladder: steer a new deployment by hand first.

**Rung 0 — membership, everything off.** Every fast-path attach port
gets a `port` line; every one is `steer off`.

Decide `require-table-complete` first — **it is restart-only**, so
getting it wrong here costs a daemon restart rather than a reload;
`reconfigure` refuses a changed value by name. On a box with a
completeness authority — its own bird (`integrity-authority birdc`, the
default) or FRR (`integrity-authority frr`, as on the reference router)
— leave it `on` (the default); the first steer then waits until the
authority attests the route mirror. With `integrity-authority none`
attach refuses to start with `on`, because the check could never pass.
Set it `off` there and compare the counts yourself before turning a
lever: `packetframe status` reports how many routes are installed, and
the routing daemon on the box that feeds the mirror says how many there
should be.

```bash
packetframe reconfigure
```

Wait for `fib-synced healthy` and for
`packetframe_vpp_routes{state="unresolvable"}` to read 0. Soak here for
at least an hour, and through a udapi provision cycle if one is due.
Nothing is diverted in this state: VPP is up, its FIB is synced and
verified, and every packet is still on the XDP path.

**Verify that last sentence rather than assuming it.** Rung 0's whole
value is that traffic is untouched, and w22 (2026-08-14) showed the
assumption can be false while every gauge agrees with it: a member's
primary MAC pointed at the bridge's address, so the VF's *hardware*
filter captured ~300 kpps of gateway traffic from attach onward, with
no MCAM rule and the lever off. Check it explicitly, a minute after
attach and again before the first steer:

```bash
vppctl -s /run/packetframe/vpp/api.sock.cli show interface | grep -A4 octeon
```

Every member's `rx packets` should be in the low thousands at most —
broadcast and multicast noise. Anything climbing at traffic rate means
the port is receiving frames nothing steered: **stop, do not proceed
up the ladder**, and treat it as an incident — that traffic is
traversing a FIB that may still be converging, and any VLAN on the
port that is not declared in `vlans` is being blackholed. `detach
--all` restores it immediately.

**Schedule this rung off-peak.** Rung 0 is the maximum-cost state: all
of VPP's poll-mode CPU tax with zero forwarding benefit, and at traffic
peak that tax has caused real user-visible loss on the kernel path (see
the coexistence-squeeze section). Plan the rung-0 soak and the first
steer inside one quiet window rather than soaking unsteered through a
peak.

**Rung 1 — one port.** Flip the least important port to `steer on`,
SIGHUP, and confirm:

```bash
ethtool -n eth5 | head          # rules exist, at loc >= 1024
packetframe status | grep -A6 'module health'
```

`packetframe reconfigure` reports the outcome synchronously. If it says
the change was refused or withdrawn, **it is not in effect** — that is
deliberate, so "the rollout step succeeded" and "the rollout step is
pending" cannot look the same.

"Withdrawn" is the answer when the supervision loop does not pick the
request up within 3 s: a tick mid-convergence can take longer than
that. It applies only to a reload that asks the loop for something. A
reload that changes no steering input — an edit to fast-path's
`dry-run`, say, with `allow-prefix` untouched — is applied unchanged,
without the loop, in every state (converging, adopted resync, backoff
or converged), unless re-sending would do something there: from `Ready`
with a remembered want (the "ask now" retry), from `Steered` (the
repair below), or with every port off while something is still steered
or wanted and a VPP is running to take it off (the rollback's retry).
Before 2026-09-27 a reload during an adopted resync after a keep-VPP
restart also went to the loop — the steered adoption records a want —
and a fast-path `dry-run` flip came back *"vpp-offload is
AdoptedResyncing, not converged"*, exit 2, `reconfigure_failed` for a
module whose configuration had not changed. When a loop pass is running
as the reload arrives — nearly always, during an adopted resync — the
module cannot tell whether that pass has just reached `Ready` with a
want, where the reload is the "ask now" retry. It answers OK anyway and
also posts the unchanged request without waiting for it: if a retry is
due it happens at once, and if the loop is still converging it refuses
the request unseen. After any failed request
the module no longer knows which target the loop holds, so the next
reload goes to the loop whatever it changes. The ones that reach the
loop can still be refused or withdrawn; re-run once `packetframe
status` shows the convergence finished.

**A module failure does not roll the reload back.** The daemon
publishes the allowlist and reconfigures every module in config order,
recording failures and carrying on, so every module the error does not
name is running the new config. `packetframe reconfigure` says so
("every other module applied it, and nothing was rolled back") and
exits 2. A fast-path edit alongside a withdrawn vpp-offload change is
live; re-running the same config re-applies every module, which
changes nothing for the ones that already landed.

Not in effect is not the same as forgotten. A steer refused by any
gate — the completeness verdict, a FIB still holding withheld,
unresolvable or in-flight routes, or the [first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
(VPP still behind the route mirror, or a verify that does not cover the
table) — leaves the *ask* recorded, and the module re-attempts it on its
own once the refusal clears, at most every 30 s. The refusal message
says so when that is what will happen. What it never does is report
success for something that has not taken effect, which is the property
this rung depends on: read the answer, then confirm with `ethtool -n`
before moving to the next rung.

Then watch actual traffic, not counters: PMTUD in particular. A DF
packet larger than the MTU through a steered path must come back as a
correctly-sourced frag-needed. A silent PMTUD blackhole is a week of
customer debugging.

A successful steer also has a host-side signature worth confirming:
the steered flows leave generic XDP, so the rate of
`packetframe_softnet_time_squeeze_total` should fall (or at worst
hold) as traffic moves — it must never rise on a steer. VPP's own
interface counters (`show interface` via the CLI socket) turning over
at line rate on the member VF is the positive half of the same check.

**Declare `steer-exempt` for every locally-terminating address before
any steer that outlives a short canary.** A `src` steer diverts by
source alone, so traffic from the service prefix **to the router
itself** — the box's own monitoring replies, unicast DHCP renewals,
management SSH from the service net — is diverted into a dataplane
with no local delivery and dies at `null-node` while every gauge stays
green. Measured on the primary (2026-08-14, w23): 110,917 packets in
five steered minutes, plus 3,200 multicast frames (IGMP among them)
RPF-dropped away from the kernel bridge's snooping. The exemptions are
higher-priority MCAM rules that deliver matches to the kernel instead:
broadcast and multicast are built in; each gateway IP of a steered
VLAN needs a `steer-exempt` line.

Every diversion is also scoped to the **destination MAC** the router
receives on for that port: on a bridge member, the bridge's MAC plus
any distinct MAC of an L3 device (the `brX`, never the enslaved VLAN
device under it) on a VLAN the port carries — the MACs VPP's BVIs
carry; on a plain port, the port's own MAC only, since VPP's subif
accepts no other (a VLAN device there with a MAC of its own stays on the
kernel path). A bridge member hands the NIC every frame on the
segment, including frames the kernel is only bridging between two hosts
on one VLAN behind different trunks; an IP-only rule would divert those
into VPP, whose split-horizon group drops them. With the MAC scope they
never match and the kernel bridges them as before. On UniFi every bridge
shares switch0's MAC, so this costs no extra rules; a box whose VLAN
bridges carry different MACs gets one copy of each diversion per MAC.
`ethtool -n <port>` shows the scope as `Dest MAC addr` on each divert
rule. A port whose MACs cannot be read — including an unreadable
`/proc/net/vlan/config` — is refused rather than steered with a partial
or empty scope, and `packetframe feasibility` plans with the same MACs.

Budget math per steered port: (steerable v4 prefixes × directions ×
receive MACs) diversions + 2 built-ins + your `steer-exempt` entries must
fit the port's table — 16 slots by default
on this hardware, more with `steer-capacity` (see "Raising the rule
budget" under "Constraints worth knowing before you debug"). A
re-plan over ports that are already steered — a daemon restart that
adopts a steered VPP, or a reload steering one more port — counts the
module's own installed rules as free, provided the state file records
them and the NIC still holds them; an unchanged plan lands on exactly
the slots it already occupies. The refusal message
itemises exactly this. While steered, `ethtool -n <port>` shows the
exemptions at the LOW locations and the diversions at the high ones —
lower location is higher MCAM priority, which is what makes an
exemption win.

**Rung 2..N — one port at a time**, with a soak between each. There is
no prize for going faster; the failure you are looking for is the one
that only shows up under real traffic.

## Rollback

Any rung, at any time:

```bash
# Edit the port back to `steer off`, then:
packetframe reconfigure
```

Traffic returns to the eBPF fast-path. Membership stays, the FIB stays
synced, VPP keeps running — you land on rung 0, which is a state you
have already soaked.

"At any time" includes **while a convergence or an adopted deferral is
in flight**, which is the case that matters: a deferral can hold
indefinitely, and it holds with the traffic on VPP. A full `steer off`
is admitted there and does not disturb the convergence; a steer is
still refused until it lands. See the deferral section for the limits
(all-ports-off only, and what a refused removal leaves behind).

One thing about this path is deliberate: an allowlist that has outgrown
the MCAM budget does not block it. The budget check
only applies when rules are about to be installed, because `unsteer`
removes what the ledger names and never consults the plan. An allowlist
growing past the budget is a plausible route to wanting exactly this
rollback, and it must not be the thing that prevents it. The same goes
for the [first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table):
it judges steers that put traffic ONTO VPP, and a `steer off` takes it
off, whatever VPP's backlog or the age of its verify.

If you need the whole vector gone:

```bash
systemctl stop packetframe
packetframe detach --all
```

`detach --all` takes steering down **first**, then kills VPP, then
hands each VF back to the kernel's `rvu_nicvf` driver and restores
hugepages. The VFs stay, one per port (`sriov_numvfs` reads 1), until
the next reboot, and the next attach adopts them; see [why detach
leaves the VFs](#why-detach-leaves-the-vfs). If it refuses, read the message:
a rule the NIC would not delete leaves traffic diverted at a VF the
teardown is about to unbind, so it stops rather than blackholing. The
state file names exactly which rules remain; clear them by hand
(`ethtool -N <iface> delete <loc>`) and re-run. A state file it cannot
vouch for (another account could have written it, or it is past the
size bound) is refused before anything is touched; see
[Attach or `detach` refuses](#attach-or-detach-refuses-refusing-vpp-offloadjson-).

It reads each recorded location back before deleting it, and a location
the NIC will not describe counts as a refusal — the same message, and
the same remedy. That is deliberate: a slot the record names can hold
somebody else's rule by now, and on a NIC that will not answer, "do not
delete a stranger's rule" and "do not unbind a VF that may still be
steered into" point the same way.

### Why detach leaves the VFs

Removing a VF can panic the kernel. The octeontx2 PF driver queues a
link-event work item for each VF it believes is receiving, 100 ms
after every link event on the port, and a port without link gets a
link-down event from the firmware about every 22 s. Writing
`sriov_numvfs` 0 removes the VFs, waits one second, then unmaps the
PF-VF mailbox without cancelling that work. An event in the last
100 ms of that second runs the work on the unmapped mailbox: an oops
in `otx2_vf_link_event_task` → `otx2_mbox_alloc_msg_rsp`, and the
box reboots. The PF believes the VF receives from VPP's first port
start until a VF driver tells it otherwise, and a terminated VPP never
does, so every removal after VPP has run is exposed. Earlier builds
removed the VFs at every `detach --all` and at every failed attach.

Nothing in PacketFrame writes `sriov_numvfs` 0 now. A VF that stays
holds nothing (VPP's queues go with it), and attach adopts a port's
single VF instead of creating one. Do not remove one by hand on a box
where VPP has run since boot; a reboot removes them safely. The same
applies to any VF on these NICs that a userspace driver has started.

### A state file with no `steer_plans` leaves the exemptions behind

A diversion identifies itself from the NIC: its `ring_cookie` names our
VF. An exemption does not — `Keep` rules carry cookie 0, meaning
"deliver to the PF", which is what any other classifier rule aimed at
the kernel also says. So a teardown claims a cookie-zero rule only by
matching it against the exemption its own recorded plan put at that
slot, and the state file carries that plan in `steer_plans`.

A file written by a build older than that field has the locations and
nothing else. The teardown still removes the diversions and still
reports honestly, but it **logs a warning naming the locations and
leaves the exemptions in the MCAM** — it cannot tell them from a
stranger's rule, and deleting on a guess is how a teardown breaks
traffic this module never claimed. That warning is the only record: the
locations are dropped from the ledger at the same time, so the state
file written afterwards will not name them either.

If you see it, check the NIC directly and clear what remains:

```bash
ethtool -n eth5
```

```bash
ethtool -N eth5 delete <loc>
```

Only reachable on the first teardown after upgrading a **steered** box.
Once a steer has run under a build that writes `steer_plans`, the record
is complete.

## The first-steer hold: VPP caught up, and a verify that covers the table

**The incident (2026-10-07).** After an outage the daemon was restarted
with `detach --keep-vpp`. The VPP it adopted had never been steered, and
its FIB held almost nothing: the previous daemon's VPP had been
mid-sync. Twenty seconds in, `packetframe status` read `fib-synced
healthy — 20424 routes installed; last verified on 1 probes`. Nine
minutes later, with the completeness authority attesting the mirror and
VPP still installing the reload (`666382 routes installed`), the lever
was moved and steering came up at once. VPP finished filling about ten
minutes after that, at 1,095,605 IPv4 routes. Until then, steered
traffic for every prefix VPP did not hold yet followed a less specific
VPP route or was dropped.

Two things let it through:

- **The verify covered one route.** An unsteered adoption defers its
  diff only behind half the adopted table and a quiet source ([the
  unsteered diff](#the-unsteered-diff-and-a-seeded-mirror)). Half of an
  almost empty FIB is one route, and a feed that has not connected yet
  is perfectly quiet, so the diff ran against a mirror holding next to
  nothing and verify sampled what was installed: one route. The verdict
  was right about the table it saw, and nothing looked again once the
  table loaded.
- **The lever never asked whether VPP had caught up.** The module's own
  retry has always refused while the route source holds changes VPP has
  not received. The lever went through the FIB gate (withheld,
  unresolvable and in-flight, all zero between drains) and the
  completeness gate (the authority against the *mirror*, which was
  full), and neither can see a backlog at the source.

**What a steer that diverts more traffic onto VPP needs now** (which
steers those are is below), on top of the completeness, FIB and link
gates:

1. **VPP has caught up with the route mirror.** The route changes the
   route source still holds plus what the engine has pulled and not sent
   are no more than a quiet source produces in a second — 64 on a small
   table, about 1,300 on a full one — the source holds **no** neighbour
   change at all, and the last attempt to apply updates landed. Not zero
   route changes, because a live feed always has a few in flight between
   two drains; a reload is orders of magnitude past it (its last few
   hundred pass, and reach VPP within a drain or two). Zero neighbour
   changes, because one moves the adjacency of every route through that
   next hop, and verify cannot see a stale adjacency. A neighbour report
   that changes nothing is not a change: the kernel reports every NUD
   transition of a next hop (`REACHABLE` → `STALE` → `DELAY` →
   `REACHABLE`), and one carrying the MAC and device VPP already has is
   not queued, so a BGP peer cycling its neighbour state does not hold
   the lever. A moved MAC, a moved device or a loss still is a change.
2. **A verify vouches for the table being steered.** The last verify
   drew the standard 64 probes (or every route, on a table smaller than
   that) from a table at least 90% the size of the IPv4 table installed
   now, and found no mismatch. Ordinary churn stays well inside that —
   a full table grows about 10% a year — so the verdict a convergence
   takes still covers any lever move a canary ladder makes.

**Which steers it judges: any that diverts more traffic onto VPP.** The
first steer (nothing in the NIC yet), and equally a change to ports
already steered that adds a port, a prefix, a direction, a receive MAC
or a `v6-divert`, or widens a prefix — the canary ladder's second rung
moved during a reload diverts into the same behind-and-unverified VPP
the first would have. So does removing or narrowing a `steer-exempt` or
a `steer-keep6` on a port that goes on diverting: those rules take their
matches back to the kernel, and dropping one puts that traffic onto VPP.
It is judged by coverage, not by identical rules: a prefix narrowed
inside one already diverted, or an exemption widened, adds nothing and
is not held; a match only several installed rules cover between them
counts as new. So does re-asserting rules the last NIC readback found
wiped or altered (a provisioning push), since they divert nothing until
they are back, and rules a failed reconcile rolled out of the NIC, which
count as not installed even though the last steer that landed planned
them. The change is judged against what the NIC is doing now, after the
[hand-back path](#the-hand-back-path) has set the IPv6 gate, so a
`v6-divert` whose path turns ready inside the same steer is judged with
the rest.
The operator's lever, the module's own retry and a convergence
re-steering a remembered want all pass through it. A change that
diverts the same or less is never held (refusing it would leave the
previous rules installed), and `steer off` never is.

Rules in the NIC with no recorded plan — a state file from before plans
were kept, or what a failed first steer's rollback could not delete —
are judged by the one identity the record keeps, port and MCAM location:
a diversion at a location those rules hold is taken as already there,
one anywhere else as new. Turning a port off is still a removal there,
and a retry of the first steer those rules are left from is not held for
them. A location cannot say more, so in that state a removed exemption
reads as a removal and a slot re-planned to a different rule as
unchanged, until the next steer that lands records a plan.

A held addition changes nothing in the NIC: the ports already steered
keep exactly the rules they have and go on forwarding — including any
rule the same change would have removed. A removal that cannot wait
for the hold goes on its own: apply it in a change that adds nothing.

**A hold is not a failure.** Nothing was attempted, so nothing rolled
back and nothing moved: a port already steered keeps its rules and its
traffic on VPP (`packetframe_vpp_steered` stays `1`), and the journal
and event log record a `steer_held` event — never `steer_failed`, which
would say traffic is on the eBPF tier while it is still on VPP. A
change held over a box in `steered` leaves it in `steered`. The one
exception is the re-assert a convergence makes over a steered
adoption: that runs from `ready`, as every re-assert does until it
lands, so if it is held (rare — rules with no recorded plan, a changed
receive MAC, rules a readback found wiped) `packetframe_vpp_state` reads
`ready` while `packetframe_vpp_steered` reads `1` and traffic is on
VPP, until the retry lands it; the `steering` row names the hold either
way. `packetframe reconfigure` still answers with the hold's words
rather than OK, so a canary ladder does not read a held rung as taken.
The module's retry re-attempts the held change from `steered` as it
does from `ready`, and over rules a steer landed it skips the
first-steer FIB gate (unresolvable, withheld, unexempted kernel-delivered
or still-installing routes), as the lever does for a port already
steered. A `steer off`, an emptied table or a VPP death in the meantime
unsteers exactly as it would without one.

**When it refuses**, the want is remembered, as for every other gate,
and what clears it depends on the half that refused:

- *VPP behind*: nothing to do. The drain catches up on its own, and the
  steer lands on the next retry, at most 30 s later.
- *The verdict outgrown*: verify [re-runs on its
  own](#the-re-run-a-stale-verdict) about ten seconds after VPP has caught
  up on routes and the table holds no unresolvable route — however
  recently it last re-ran, unless that re-run could not reach VPP — and
  the retry steers on the new verdict. Nobody moves the lever again.
- *A mismatch*: the last verify found VPP disagreeing with the ledger.
  Waiting does not clear that, a mismatch is never re-run (a fresh sample
  can miss what this one caught), and the remembered want will not steer
  by itself. Restart the daemon — `systemctl restart packetframe`, or
  the `detach --keep-vpp` sequence: the stopping daemon will not preserve
  a route ledger a verify has disproved, so the next start reads VPP's
  FIB instead of seeding the disagreement back in, and its resync corrects
  what VPP holds before it verifies. A port that was never steered starts
  that adoption with no want, so move its lever again afterwards. On a
  box already steered, that start is the [read-back
  path](#the-adopted-reconciliation-release-gate-what-it-needs-and-when-it-refuses):
  it stays steered until the eBPF tier has loaded, then takes traffic off
  VPP to dump, diff and verify the FIB — about three minutes unsteered on
  a full table — and steers again, so pick the window. Or
  replace VPP outright: `systemctl stop packetframe && packetframe detach
  --all && systemctl start packetframe` (a cold attach). A mismatch is
  not a transient of churn: verify runs only with nothing in flight, on
  the thread that would apply any update, so no update can land between
  a probe's sample and VPP's answer.

  An IPv6 mismatch (`fib-v6`) does not hold an IPv4 steer — IPv4
  steering is judged on the IPv4 verdict, as everywhere — but it does
  disprove the ledger: the stopping daemon will not preserve a ledger
  that ANY verify since it was last rebuilt found wrong in either
  family, even after a later re-run's fresh sample came back clean, so
  the same restart corrects it.

**What you see.** `packetframe reconfigure` answers with the hold's own
numbers:

```
refusing to steer: VPP has not caught up with the route mirror: B change(s) still at
the route source and P queued for VPP, where caught up is at most A; and the last
verify ran on 1 probe(s) against 1 routes and N are installed now, so it vouches for
less than 90% of the table being steered; verify re-runs on its own 10s after VPP
has caught up and the table is clean. ...
```

and `packetframe status` carries the same on two rows:

```
fib-synced   DEGRADED — N routes; last verify covered 1 probes on 1 routes; re-runs once
             VPP catches up (B at source, P queued)
steering     DEGRADED — intended but not in place, traffic on eBPF; ... held: VPP behind
             the route mirror (B at source, P queued, allowed A); last verify covered 1
             probe(s) on 1 routes, N now; re-runs 10s after VPP catches up
```

With ports already steered, the steering row instead reads `DEGRADED —
addition held: …; installed rules keep forwarding` — the state stays
`steered`, or `ready` for a convergence's held re-assert — and on a
mismatch every one of these lines says that waiting will not clear it. Each held attempt is a
`steer_held` event in the event log, with the reason and whether rules
were already steering.

Before the lever moves, the staging line says it in advance:
`` `steer on` set, not yet steered; …; a lever move now is held: … ``.
That is the line to read before moving it.

`packetframe_vpp_source_backlog` is the number to watch fall. Once VPP
has caught up, expect a `verify_passed` event with `rerun: true` and a
`cause` naming the outgrown table within about ten seconds (the re-run's
debounce), then `steering_up`.

**What it does not do.** It does not hold the convergence: an adoption
over a small FIB still reaches `Ready` on a verify of whatever was
installed — the hold only stops that verdict admitting a steer, and the
re-run replaces it. And it judges size, not turnover: a table withdrawn
and re-announced to the same size since the verify reads as covered.

## The adopted-reconciliation release gate: what it needs, and when it refuses

A restart over a steered VPP defers its reconciliation (the FIB dump
freezes every VPP worker — `ip_route_dump` is not mp-safe — so it only
runs against an unsteered VPP; a restart whose previous daemon left a
preserved route ledger skips the dump and the unsteer entirely, and only
its diff waits here — see the next section). The deferral releases
through exactly
**two** doors (a mirror the fast-path seeded from its route ledger has
one more for the diff, which needs the authority too: [the unsteered
diff](#the-unsteered-diff-and-a-seeded-mirror) and [the steered
diff](#the-steered-diff-and-a-seeded-mirror) below), both requiring the
feed session up (raised when the
stream STARTS — with one deliberate exception. For BGP it is the first
UPDATE of the session. For BMP it is the first RouteMonitoring frame,
but only while **no earlier stream's routes are still in the mirror** —
the station counts the mirror at each stream boundary rather than
guessing from what the connection did. In practice that means the
daemon's first connection raises on its first frame, and an ordinary
RECONNECT (which leaves a full table behind) stays down until
InitiationComplete (~5 s of stream quiet after the dump), because until
its GC runs the mirror still counts the previous session's routes and
would credit the release floor with stale evidence. Two corollaries
worth knowing at 3 a.m.: a predecessor that withdrew everything leaves
nothing, so the next stream raises immediately; and a peer-down wipe
whose FIB deletes partially FAILED leaves routes behind, so the next
stream does NOT — the count, not the intent, decides. So during a
reconnect an operator will see RouteMonitoring traffic flowing while
the gate still reads the feed as down — that is correct, not stuck. PeerUp is bookkeeping and never raises. "Quiet"
means the STREAM went quiet: every frame counts toward the activity
rate whether or not it changed the mirror, so a reannouncement dump
holds the gate loud until it actually ends:

1. **The floor**: the mirror holds ≥ `expected-routes`-derived
   capacity / 16 and has been quiet for **2 s when a completeness
   authority is configured, 5 s without one**. Without an authority it
   also needs the **route source's own InitiationComplete for the
   current session** (`InitiationComplete fired` in the journal; what
   fires it on each feed is under [Force a route-source
   resync](packetframe-fib.md#force-a-route-source-resync)), because an
   unattested release may not claim the table is complete on less
   evidence than the route source itself requires: quiet alone cannot
   tell a pause mid-dump from the end of the dump, and a CPU-starved FRR
   paused five seconds mid-dump on 2026-10-12. On a BMP feed's first
   stream that comes as the stream
   starts — no earlier stream can have left routes behind — and the five
   still seconds are the station's own standard (5 s without a
   RouteMonitoring frame). And without an authority, quiet means
   LITERALLY still: zero stream elements and zero mirror mutations for
   the whole window, because no rate allowance can distinguish slow
   churn from a throttled reload. Real feeds pause between churn bursts;
   one that never does keeps the deferral, visibly, and so does one whose
   route source never fires InitiationComplete. This is the fleet's door
   — a full-table box with bird releases ~40 s after attach.
2. **The completeness authority** (`require-table-complete on`): bird's
   count agrees with the mirror, recomputed against the mirror as it is
   at release time. A negative verdict vetoes door 1 as well.

**There is no third door for it, deliberately** (the seeded-mirror doors
need an authority as well). A deployment whose real table
sits below capacity/16 with no bird has nothing honest to release on,
and the gate refuses to guess: the reconciliation defers indefinitely,
`fib-synced` reports Degraded with this exact remedy, and the adopted
FIB keeps forwarding untouched. Fix the configuration, not the gate —
size `expected-routes` within 16× of the real table, or add bird and
enable `require-table-complete`. (A heuristic third door existed for
one day; ten review rounds of corner cases and one fleet-path wedge
later, it was deleted. See PR #151/#152.)

If `fib-synced` shows the deferral persisting on a box that SHOULD
release: check the feed session actually started (`BGP client
connected` + at least one UPDATE in the log), then check the mirror
count against the floor in the health text. Past the floor, with no
authority or after a reconnect, the row says when the route source's
InitiationComplete is what it waits for: look for `InitiationComplete
fired` after the session's latest connect.

### The unsteered diff and a seeded mirror

Everything above is the STEERED stages' release. An UNSTEERED adoption
— its dump already ran, harmlessly, because nothing is on VPP — defers
only its diff, behind the floor (half the adopted table) and the same
stream-quiet rule: a reannouncement holds it loud until the stream
ends. That still applies to every mirror that loaded from empty.

When the fast-path seeded the mirror from its [route
ledger](packetframe-fib.md#restarts-the-route-ledger), the diff has a
second door, and it does not wait for the replay to go quiet. It opens
when **all** of these hold:

- the mirror holds a seed no route-source GC has reconciled yet (the
  fast-path marks the feed session when it hands the seed over);
- the feed session is up, and it is still the FIRST session of this
  process — the route source is streaming now and has not dropped and
  reconnected since;
- the completeness authority's current word is yes: its last report
  permits steering and its count is within 1% of the mirror as it is now
  (the fast-path authorities never attest a seed before the route
  source's first route, so in the first session this also proves the
  report was taken while that stream was live);
- the floor.

**A reconnect shuts this door for good.** After it, a cached yes may
predate the new stream, and a newer one proves no more than it does
for the steered stages after a flap (above): counts over a mirror
being re-announced stay aligned whether or not the new stream has
caught up. The replay then has to go quiet, as for any mirror; the
first GC would end the seed anyway.

Whichever door opens, the resync walk drops the route deltas the feed
queued before it (the seed queued one per route) — the walk reads every
route's current state and the diff derives the withdrawals — so VPP is
sent only what differs from what it holds, not the seeded table again.
Changes written after the walk began stay queued and follow as
ordinary updates.

Why that is safe where quiet is not needed: the diff withdraws from VPP
whatever the mirror lacks, so the danger is a mirror still filling from
empty — "~all withdrawals". A seed is the previous process's whole
table, present before the route source connected, and the authority's
agreement rules out a seed that is substantially short of what the
source has now. What the seed has that the source dropped leaves VPP
when the route source's GC withdraws it; what changed reaches VPP as the
replay re-advertises it — the same as on the eBPF tier, which forwards
on the same seed. VPP carries no traffic at this stage either way. With
`require-table-complete off` there is no authority to vouch for the
seed, and only the quiet door exists.

The journal says which door opened: `the route mirror was seeded from
the fast-path route ledger, the route source is streaming and the
completeness authority agrees with it: running the adopted resync diff
now ...`. Verify follows, and then the port is `Ready`. **It does not
steer on its own**: an adoption that was unsteered keeps the canary rule,
so the first steer is still a `steer` flag you move — after `Ready`; a
move while still converging is refused as before.

**A small adopted FIB releases almost at once.** The floor is half of
what the dump found, so a VPP adopted nearly empty — one the previous
daemon left mid-sync — releases its diff on its first quiet moment,
which a feed that has not connected yet provides. The verify that
follows samples the few routes installed by then, and the table arrives
afterwards as ordinary updates. Nothing here waits for it; the
[first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
is what keeps that verdict from admitting a lever move over the loaded
table (2026-10-07).

### The steered diff and a seeded mirror

A STEERED keep-vpp restart whose stopping daemon left both its ledgers
(the fast-path's [route ledger](packetframe-fib.md#restarts-the-route-ledger)
and VPP's [preserved route
ledger](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger))
adopts VPP's FIB from the record and stays steered, with no dump. Only
its diff waits, and it takes the same seeded-mirror door as the
unsteered diff above, with the same four legs: an unreconciled seed, the
feed session up in its first session, the authority's current word yes,
and the floor (half the seeded table). Verify and the post-verify
re-assert steer then follow within seconds of the route source's first
route. They used to follow the end of the replay, about 11 minutes at
1.35M routes from FRR. For all that time VPP's FIB took no route change
(no deltas apply during a deferral), `fib-synced` read `resync deferred`,
and the keep rules waited for the re-assert to move them to the RSS form.

**What changes when the diff lands on traffic.** Here VPP is forwarding
through every route the diff touches. Against the diff that would run
after the replay, an early one differs by what the replay has not
re-advertised yet, and by how long what it lands stays wrong:

- *Withdrawals* of routes VPP holds that the seed lacks and the replay
  would bring back. An early diff takes them out of VPP until the
  replay reaches them, and their traffic follows a less specific route
  meanwhile.
- *Replacements* of routes VPP holds through other paths than the seed
  resolves to now, where the replay would say otherwise again. An early
  diff moves their traffic onto the seed's paths until it does, and a
  route whose next hop resolves to nothing at the walk leaves VPP.
- *Additions*, routes the seed holds that VPP does not. Both diffs add
  them, but not for as long. A seeded route the source has dropped
  leaves the mirror at the route source's GC, five quiet seconds after
  the replay, and the quiet door's diff runs two quiet seconds after it,
  so there such a route sits in VPP for seconds. The early door's leaves
  it there for the whole replay, and a stale more-specific pulls traffic
  off the less specific route VPP was using. The completeness authority
  counts routes, not which ones, so it cannot tell two ledgers from
  different stops that agree in size.

**Why that is near nothing.** Both ledgers are snapshots from the same
clean stop: the fast-path's of the route mirror, vpp-offload's of what
VPP acknowledged from that mirror. They differ only by what VPP had not
received or acknowledged at that moment, which is churn-sized. Routes the
previous process kept out of VPP do not count: a shadowed,
kernel-delivered or link-local-only route is left out of the diff again.
Routes it left unresolvable or withheld do count, as additions: VPP's
preserved ledger records only what VPP installed, and an unresolved
route keeps its next hops, so a neighbour learned before the drain
reaches it installs it on the steered VPP. Additions also count whole
rather than against an estimate of the room left (the drain withdraws a
replaced route whose next hops resolve to nothing, freeing a slot an
addition then takes). On a healthy box these are a handful: `fib-synced`
names every unresolvable route, and withheld ones exist only on a table
over its capacity, degraded anyway. Where there are more, a refusal
costs the old wait. The replay's re-advertisement of an
unchanged route is no FIB write and no VPP delta (the fast-path's
no-change shortcut), and the walk drops the deltas the seed queued. What
the seed holds that the source dropped while the daemon was down leaves
VPP as an ordinary update when the route source's GC withdraws it from
the mirror, as it leaves the eBPF tier. Real changes in the replay reach
VPP as ordinary updates as they arrive. Before, the deferral held them
back for the replay's whole length.

**The guard.** "One stop, two snapshots" is not something vpp-offload can
check. A stop can write one ledger and not the other, and a start
without vpp-offload consumes the fast-path ledger but leaves VPP's. The
walk also resolves every route through the neighbours the feed holds at
that moment, seconds into the process: a next hop the fast-path's
resolver has not re-announced yet would take every route through it out
of VPP as unresolvable. So
the early door judges the diff before any of it reaches VPP — the resync
walk itself, its plan put to the guard before anything of it is queued,
so the plan judged is the plan the drain gets — and opens only if, **in
each address family**, its withdrawals, replacements and additions together
are at most **1% of that family's routes VPP holds**. That is the drift
bound the completeness authority uses for a converged mirror, and it
draws the same line between churn and a missing table. Each family is
held to its own table, so 400k IPv6 routes cannot cover a diff that
rewrites a small IPv4 table, or the reverse. A bigger diff in either
family shuts the early door for the rest of the restart, and the diff
waits for the replay to go quiet, as it always did. The journal warns
`the early door for a mirror the fast-path seeded is shut for this
restart: its IPv4 diff would withdraw W, replace R and add A routes
against the N IPv4 routes VPP is forwarding on, more than the X that two
snapshots of one clean stop can differ by ...` (naming IPv4 when both
families are over), the event log records `seeded_door_refused` with
its `family`, and the
`fib-synced` deferral line ends with the same sentence. On a small
table 1% rounds down to a handful (to none below 100 routes), so even a
small disagreement refuses, and waiting there costs nothing: the replay
of a few thousand routes is a burst of a second or two.

**The order at the door.** VPP's route counts are re-read first, exactly
as at the quiet release. If something else changed VPP's FIB while the
restart waited, the seed is discarded and the adoption takes the dump
path. The early door's release carries over to it, as a quiet release
always has: the unsteer goes out at once (the eBPF tier forwards on the
mirror the authority just counted complete), the dump reads an idle VPP,
and the unsteered diff, verify and re-steer follow, all while the replay
streams. The resync walk follows the count re-read directly, the same
order as at the quiet release, and its plan is judged before any of it
is queued. The door's legs are read once more when the walk is done (it
reads the whole mirror), so a session that dropped meanwhile is never
acted on; that reconnect shuts the door for good on the next tick. A
refused walk queues nothing, and the route updates it superseded are
not lost: none applies while the diff waits, and the walk that
eventually runs (the quiet door's, or the dump path's) reads the mirror
as it then is.

**The walk takes a slice a pass.** It reads the whole mirror and then
every prefix of VPP's ledger, about 4 s at 1.35M routes on the reference
gateway's cores, on the supervision loop: the loop that pings VPP. So it
takes 16,384 routes or ledger prefixes a pass and hands the loop back
between them, tens of milliseconds a slice there, and VPP is pinged on
the usual 500 ms cadence throughout. Nothing of the diff is queued
before the last slice, so the guard still judges the whole walk's plan,
and until then `fib-synced` reads `resync deferred` and VPP's FIB is
untouched. The pass that finishes the walk also runs the drain, verify
and the re-assert steer, as the release always has. Every adopted
resync release walks this way, by either door, steered or not. Up to
0.6.0 the walk ran in one pass, so a steered restart at full table
logged `the supervision loop was away longer than the wedge budget`
once, just after `steering UP` (`loop_gap_ms` about 4900 at 1.35M
routes). That stall was excused and tore nothing down, but VPP went
unpinged for those seconds while steered.

**What still waits for quiet:** a mirror that loaded from empty, no
`require-table-complete`, a route source that reconnected, a seed the
route source's GC has already reconciled, and a refused diff.

What you see on a steered restart that takes the door:

```
adopted resync deferred until the route source is loaded and quiet; over a mirror the fast-path seeded ... it runs sooner ...
the route mirror was seeded from the fast-path route ledger, the route source is streaming in its first session, the completeness authority agrees with it, and the diff disturbs no more of either family's table than one clean stop's two snapshots can differ by: diffing it against the preserved ledger now ...   door=seeded
verify passed
steering UP: allowlisted traffic is now diverted to VPP ...
```

The event log reads `adoption_path` (`path: preserved-ledger`) →
`resync_released` (`door: seeded`, `steered: true`, with what the diff
queued) → `verify_passed` (`seeded: true`) → `steering_up`, and only
later, when the replay finishes, `route_ledger_reconciled`. The quiet
door records `resync_released` with `door: quiet` after the replay
instead. Steering never comes down, and the VPP process is the same
throughout.

### A fresh VPP and a seeded mirror

**The incident this answers (primary, 2026-10-30, a firmware upgrade's
reboot).** The fast-path seeded the mirror with 1,356,851 routes seconds
after the start, and VPP took its first steer **32.5 minutes after the
reboot**. VPP was fresh: its own preserved ledger names the process
pid, start ticks and boot id, so it cannot outlive a reboot. A fresh
convergence's verify waits for the completeness authority ([a fresh
attach holds in `Syncing`](#a-fresh-attach-on-a-full-table-box-holds-in-syncing-for-minutes-that-is-the-fix-working)),
and on an FRR-fed box the authority needs every declared upstream's
End-of-RIB. The boot load starved bgpd, so both transits took 15.5
minutes to send theirs (1.5 minutes on a calm box). After that came the
drain and the verify. The table was in the mirror the whole time.

**The seeded fresh door.** A fresh convergence's verify now also runs
when all of these hold, judged on each tick the drain goes idle:

- **The mirror holds a whole seed.** This process seeded it from a
  route ledger whose writer's completeness authority vouched for it at
  the stop, under the same `integrity-authority` this daemon runs (the
  same kind, upstreams and families; see [the route
  ledger](packetframe-fib.md#when-it-is-written-and-what-is-in-it)).
  Every route of it went in without a failed install, no GC has run
  since, and its oldest routes are younger than `route-ledger max-age`:
  the door shuts at that age itself, whether or not anything has ended
  the seed. The attestation is what makes this safe: nothing a start
  checks tells a whole table from part of one, and a clean stop during
  a cold load, or during the refill after a bgpd restart's early
  End-of-RIB, writes the table it had.
- **The route source is streaming in its first session.** It has sent
  its first route to this process and has not dropped since. A
  reconnect shuts the door for good, as at the adopted seeded door.
- **The authority's only objection is upstreams still loading.** Its
  most recent readable check (within 15 minutes) found a declared
  upstream not Established, or Established without End-of-RIB, and
  nothing else: every reading of every upstream answered (a loading one's
  included), nothing narrows the export, no session re-established or
  went down during the check, the feed's families are declared, and the
  route source has spoken to the seed. Any other objection keeps the
  door shut, and so does a count. Once the upstreams have loaded, the
  authority's next check compares the counts, and a mismatch then is a
  count mismatch, not loading. Converged is the ordinary release, as it
  always was.
- **VPP holds everything the mirror does**: the drain is idle with
  nothing left at the route source, the same condition as the
  authority's release.

Then verify runs its 64 probes over the full table as usual. On a pass
the first steer goes through the same chokepoint as every steer. The
completeness gate there lets it through on the door while the door's
legs still hold (only for the convergence the door released). The
first-steer hold still applies in full: VPP caught up, no unresolvable,
withheld or installing route counted against the first steer, and a
verify that covers the table.

**What it relies on.** The fast-path holds the route source's first GC
over the seed until the authority reads every upstream loaded ([the held
GC](packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams)).
Without that hold, FRR's End-of-RIB at `select-defer-time` (360 s
after bgpd starts, in restart mode) would remove every seeded route the
replay had not reached yet, from the mirror and from a VPP this door had
let steer, where a miss is dropped.

**What it costs.** VPP forwards on the seed plus the replay so far.
Routes FRR has changed since the stop reach VPP as ordinary updates when
the replay re-advertises them. Routes withdrawn while the box was down
stay until the held GC removes them, exactly as on the eBPF tier, which
forwards on the same mirror. That is at most the ledger's `max-age` (30
minutes by default) after the stop, because the held GC runs then
whatever the upstreams say. If that happens while an upstream is still
loading, the GC also removes the seeded routes the replay has not
reached, from a steered VPP too.

**An HA standby.** A standby whose route source has never connected
seeds from the replica the primary pushes, at the route source's first
connect ([replicating the
ledger](packetframe-fib.md#replicating-the-ledger-to-a-standby)), and an
attested replica applied in full takes this door exactly as a start's
seed does.

**What still waits for the authority:** a seed that is not whole (its
writer had no authority, the authority did not say yes at the stop, it
said yes under another `integrity-authority`, or this start applied it
short), a seed past `max-age`, no `require-table-complete`, a route
source that reconnected, a seed already reconciled, and any objection
other than loading.

What you see after a reboot that takes the door:

```
fresh resync under a completeness authority: routes install as the source loads, and verify waits ...
the route mirror holds a whole route-ledger seed, the route source is streaming in its first session, the completeness authority's only objection is upstreams still loading, and VPP holds everything the mirror does: fresh resync complete — verifying the full table without waiting for the upstreams   door=seeded
verify passed
steering over the route-ledger seed the fresh resync verified, while the completeness authority waits for its upstreams to finish loading   door=seeded
steering UP: allowlisted traffic is now diverted to VPP ...
```

The event log reads `route_ledger_seeded` (`attested: true`) →
`fresh_hold_released` (`door: seeded`) → `verify_passed` → `steering_up`,
with the fast-path's `feed_gc_held` (`over: seed`) wherever FRR's early
End-of-RIB lands among them, and later `feed_gc_released`
(`trigger: upstreams-loaded`) → `route_ledger_reconciled`. The authority's own release records
`fresh_hold_released` with `door: authority`.

**Turning it off.** There is no switch of its own. The door needs an
attested seed and the FRR authority, so either of these closes it:

- `route-ledger off` in the fast-path block. The next stop writes no
  ledger and the next start seeds nothing, so there is no door and no
  GC hold. Every start then loads cold. (Reloadable: the stop and the
  start each read the setting in force when they run.)
- `integrity-authority` other than `frr` (restart-only). The fast-path
  then neither holds the GC nor publishes "loading", so the door never
  opens, and a fresh VPP waits for its authority exactly as before.

To keep both but shorten how long a stale seed can forward, lower
`route-ledger on max-age <seconds>`. The held GC runs once the seed's
oldest routes reach it, and the door shuts with the GC.

### A fresh VPP steers IPv4 first; the IPv6 half follows its own table

A fresh VPP loads IPv4 before IPv6: both queues between the route source
and VPP keep every IPv4 prefix ahead of every IPv6 one. Before 0.6.7 the
fresh convergence still waited for all of it, IPv6 included, before its
verify and first steer. On a full table that is about 260k IPv6 routes
after 1.1M IPv4, about a fifth of the load, and IPv4 waited for it.

Since 0.6.7, under `v6 on`, a fresh convergence finishes once VPP holds
every IPv4 route and neighbour change the source has (and, under
`require-table-complete`, once the authority or the [seeded fresh
door](#a-fresh-vpp-and-a-seeded-mirror) releases the hold, as before).
Verify runs over the IPv4 table, and the first steer (`steer-at-start`,
the lever, or a retry) goes in. IPv6 keeps loading behind it.

**The IPv6 half of steering waits for the IPv6 table.** If a port carries
`v6-divert`, the IPv6 rules stay out of the NIC until VPP holds the
IPv6 table and that table has passed a check of its own: no IPv6 route
still owed or in flight, nothing queued at the source beyond churn, then
a verify re-run whose IPv6 probes all match. The gate sits beside the
[hand-back path](#the-hand-back-path)'s and works the same way: when it
opens, a steered VPP re-steers by itself and the IPv6 rules go in. No
lever move is needed. IPv6 is never diverted into a partial IPv6
table. With no `v6-divert` there is no IPv6 half, and IPv4 simply no
longer waits for IPv6.

IPv4 is unaffected while the IPv6 half waits. The first-steer hold
counts IPv6 route work only when the steer would divert IPv6, the
completeness gate is unchanged, and the IPv4 rules stay where they are
when the IPv6 half joins. The [core fence](#the-core-fence-during-a-fresh-load)
stays up until the IPv6 table is in (at most its 10-minute deadline).

**While the IPv6 half waits:**

```
steering   healthy — IPv4 steered; IPv6 half held for 42s: loading
```

| Reason in the row | What holds it | What ends it |
|---|---|---|
| `loading` | IPv6 routes still owed to VPP, or its check has not passed yet | the load finishing and the check passing; a check that could not decide is retried every 10 s |
| `N route(s) missing (see fib-v6); let in anyway in Ns` | the table is in and checked but known to be missing routes, each named on `fib-v6`: unresolvable ones no `unresolvable-accept6` names, ones withheld because the IPv6 pool is full, ones VPP refused, and ones with only link-local next hops | the routes resolving (or the pool fitting them), or 10 minutes, after which the IPv6 half goes in without them (as it did before 0.6.7), `v6_table_ready` is a warning and `fib-v6` names them. IPv6 work owed again in the meantime sends it back to `loading` and a new check |
| `verify found N mismatched probe(s); a VPP restart rebuilds the table` (Degraded) | VPP disagrees with the ledger on IPv6 probes, at this check or at any later verify, a convergence's (an adopted VPP's too) or a re-run's. If its IPv6 rules cannot all be removed, the row says so and names where they still divert | a VPP restart, which loads afresh. A re-run would draw a new sample that can miss the prefix it disagreed on, so none is made |

**In the event log:** `fresh_hold_released` (`v6_owed`: IPv6 routes not
yet in VPP) → `verify_passed` → `steering_up` → `v6_half_held`
(`reason`) → `v6_table_ready` (`load_ms`, `admitted`) →
`v6_half_steered` (`gap_ms`: how long IPv4 was steered alone). A failed
check is `v6_table_failed` instead of `v6_table_ready`. If the IPv6 table
is in before the first steer, none of the `v6_half_*` events appear and
the first steer takes both halves.

An adopted VPP (a keep-vpp restart) already holds its IPv6 table, so its
IPv6 half is gated by the hand-back path alone, as before.

## What a keep-vpp restart costs now: the preserved route ledger

**The incident this answers (primary, 2026-09-26, ~1.09M v4 routes).**
`systemctl stop packetframe && packetframe detach --keep-vpp &&
systemctl start packetframe` over a steered VPP cost ~13 minutes
UNSTEERED, a teardown and a full reload — for a restart that kept a
verified, forwarding VPP. The new daemon had no idea what VPP held, so
it had to read VPP's FIB, and reading it (`ip_route_dump`) parks every
VPP worker, so it had to unsteer first onto an eBPF tier whose mirror
restarts empty. Then the feed churned during the ~3 minute dump, the
diff was held, and the phase deadline — extended from the start of that
blocking dump rather than its end — fired `PhaseTimedOut` the next tick
and tore VPP down.

**Now a clean stop leaves the ledger for the next start.** When the
daemon exits the preserving way (SIGTERM / `systemctl stop`: the
loader calls `Module::exit_preserving` just before dropping the modules,
and vpp-offload's loop ends WITHOUT the teardown), the loop writes
`<state-dir>/vpp-route-ledger.bin` after its last tick: every installed
prefix with the exact paths VPP acknowledged it through — nexthop,
interface, and every forwarding attribute (weight, preference, type,
flags, labels) — VPP's own per-prefix-length route counts (`show ip fib
summary`), the VPP process identity (pid, start ticks, boot id) and a
fresh token that is also written into `vpp-offload.json`. Compact binary
with a trailing checksum: ~10 bytes a route, ~11 MB at 1.1M, written
through the same no-follow `openat`/`renameat` primitives as every other
state record. The journal says which it was:

```
preserved VPP's route ledger for the next daemon: a `--keep-vpp` start adopts it
  without reading VPP's FIB, and steering stays up across the restart   routes=1090312
# or, with the reason:
VPP's route ledger was not preserved; the next adoption reads VPP's FIB instead ...
```

It is only written for a ledger this daemon can vouch for: the
supervisor `Ready`/`Steered` (or a previous ledger-seeded adoption still
waiting on the feed, untouched), no verify re-run having found VPP
disagreeing with it (see [the first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)),
nothing awaiting VPP's acknowledgement, and VPP's summary readable. A stop during a dump-path deferral, a crash,
a `kill -9`, or anything that is not a clean preserving exit writes
nothing — and "nothing" is simply the dump path below. So does a bare
drop of the supervision service: it cannot tell a process exit from an
accidental drop, so it keeps supervising VPP and preserves nothing.
The stopping daemon also waits at most **5 s** for the loop to finish
writing it: a supervision loop that is slow or wedged at stop is left
behind when the process exits, and if the record was not yet renamed
into place the next start takes the dump path too. That timeout is
diagnosed from the **journal** only — the warning `the supervision loop
did not finish preserving the route ledger in time` — because the loop
that would have recorded `ledger_preserved` never got that far, so the
event log may hold no stop-side event for it at all.

Which path a restart took is in the [event log](event-log.md#event-kinds)
as well as the journal: `ledger_preserved` at the stop when the loop
reached the preserve step (`preserved` true or false, with the reason
when false), `adoption_path` at the start (`path=preserved-ledger`, or
`readback` / `readback-deferred` for the dump path — this one records
the fallback whatever happened at the stop), and
`preserved_ledger_rejected` when a record was found but not used: its
`stage` names the check that refused it (the table below), its `reason`
says why.

**The start that finds it** adopts WITHOUT reading VPP's FIB and without
unsteering, in this order:

1. At bring-up, before anything touches VPP, the record is read and
   **removed** — whether or not it is used, so it is consumed once. It
   is read at all only if its ownership and modes, and those of
   `state-dir` and its ancestors, show no other account could have
   written it, and only if it is no larger than the widest record this
   run's route capacity could encode to — both judged on the open file
   before a byte of it is read. It must name the adopted process (pid +
   start ticks + boot id), carry the token `vpp-offload.json` holds (any
   other adopter rewrites that file on its attach, and an older build
   drops the field, so a record that outlived a downgrade or a second
   adopter cannot match), and list the same interfaces.
2. At `StartResync`, VPP's per-length route counts must equal the
   recorded ones — anything that added or removed a route since (a
   `vppctl` edit, a stray client) shows up here. Then the engine's ledger
   is seeded from the record.
3. The resync diff waits behind the same loaded-and-quiet release the
   dump path uses (feed live, floor = half the seeded table, quiet 2 s
   with a completeness authority / 5 s and the route source's
   InitiationComplete without), **steered the whole
   time** — or, over a mirror the fast-path seeded, behind the
   seeded-mirror door, which does not wait for the replay ([the steered
   diff and a seeded mirror](#the-steered-diff-and-a-seeded-mirror)).
   At the release VPP's route counts are read AGAIN — the wait
   can be minutes, and a route another client adds or removes in it is
   one the seed knows nothing about — and a change discards the seed for
   the dump path. Then the diff pushes only the differences: a route VPP
   holds through exactly the paths it resolves to now is not sent.
4. Verify runs its 64 probes with the **paths compared** too, still
   steered. Pass → `Ready` → the usual re-assert steer.

**The fast-path tier has its own ledger now.** The same clean stop
leaves the route mirror for the next start (see [the route
ledger](packetframe-fib.md#restarts-the-route-ledger)), so the mirror is
at full size seconds after the start instead of after the route
source's replay: the release floor is met at once, and the
completeness authority attests the seeded mirror at the route source's
first route. The loaded-and-quiet release would still wait for the
replay to end ("quiet" counts every streamed element), so the diff
described here takes the seeded-mirror door instead, guarded because it
lands on traffic ([the steered diff and a seeded
mirror](#the-steered-diff-and-a-seeded-mirror)). An UNSTEERED VPP gains
the same: a fresh one's convergence hold releases on that first
attested check, and an adopted one's diff takes the door unguarded ([the
unsteered diff and a seeded
mirror](#the-unsteered-diff-and-a-seeded-mirror)).

What you see: `fib-synced DEGRADED — resync deferred: …; adopted FIB
forwarding` until the diff is released: seconds after
the route source's first route over a seeded mirror, otherwise for as
long as the feed takes to reload and go quiet (about 11 minutes for
1.35M routes from FRR). Then briefly `resyncing the preserved FIB (N
routes); verify next` while the diff lands, then healthy. `packetframe_vpp_state` stays at
`adopted_resyncing` → `verifying` → `ready`/`steered` with steering never
dropping. **Measured cost of a keep-vpp restart: zero unsteered time and
no dump.** First measured on the reference router on 2026-09-27 with a
~1.09M-route table, and repeated since with IPv4 + IPv6 (~1.34M routes)
and the hand-back path in place: the new daemon adopted VPP's FIB from
the preserved ledger without a dump, and an external probe through VPP
lost 1 of 420 packets across the restart — that one to fast-path's link
bounce, not to VPP. The fallback below (no preserved ledger: the stopping
daemon did not write one, or predates it) measured ~3 minutes
unsteered.

**Every fallback is today's dump path, never a failed attach.** Each is
logged with its reason (`preserved route ledger not used: ...` /
`this adoption reads VPP's FIB instead`, the journal line carrying the
`stage` too) and recorded as `preserved_ledger_rejected` with that
`stage`:

| Why | When it is caught | `stage` |
|---|---|---|
| No record (unclean stop, crash, first start after upgrading, stop mid-convergence, or a stop after a verify re-run found VPP disagreeing with the ledger) | bring-up | none: `adoption_path` records the dump path |
| **Another account could have written it.** The file is not owned by the daemon's uid or is group- or world-writable, or so is `state-dir`, or an ancestor directory is owned by someone other than root or is writable by group or others without the sticky bit (so another account could rename `state-dir` away), or it is not a regular file. Its routes are what the adoption believes VPP holds, so a file another account could have written is never trusted, whatever its checksum says. Fix the state-dir's ownership and modes (`chown root:root`, `chmod 755` or tighter); fast-path's route ledger refuses the same directory for the same reason | bring-up (removed unread) | `untrusted` |
| **Larger than this run's bound**: the widest record its route capacity (both families' high-water marks) could encode to, every route charged a path set of its own. About 500 MB at the default `expected-routes` with `v6 on`; a real one is ~10 bytes a route, ~11 MB at 1.09M | bring-up (removed unread) | `too-large` |
| Unreadable, or a planted symlink | bring-up (the file is still removed) | `unreadable` |
| Corrupt or truncated | bring-up (the file is still removed) | `corrupt` |
| Another format version | bring-up (the file is still removed) | `format-version` |
| Read but not removable, so it cannot be consumed once — remove it by hand | bring-up | `unremovable` |
| Record names a different pid / start time / boot | bring-up | `process` |
| Token missing or different (another daemon adopted since, or a downgrade rewrote the state file) | bring-up | `token` |
| Interfaces differ from the state file's | bring-up | `interfaces` |
| A recorded path egresses an interface this attach does not own | seed | `seed` |
| VPP's route counts differ from the recorded ones, or the summary cannot be read | `StartResync`, and again when the deferred diff is released | `fingerprint`, then `fingerprint-moved` |
| **Verify disagrees** (a prefix absent, or held through other paths) | the seeded verify | `verify` |

A record found while nothing is being adopted (the VPP it describes
died before this start) is discarded with an info line and no event:
`adoption_path` says `fresh`. `vpp-offload` has no status row for any of
these; the journal and the event log are where they show.

The last one is `PreservedLedgerRejected`, deliberately not
`VerifyFailed`: it disproves the RECORD, not VPP, so it is not a
teardown. Steering comes off first (the seed traffic was on is now known
wrong, and the eBPF tier is loaded — the seeded diff only ran after the
loaded-and-quiet release, or through the seeded-mirror door, whose
authority counted complete the very mirror the eBPF tier forwards on),
the seed is discarded, and the resync starts over on the same
VPP from a dump. A mismatch on THAT pass is an ordinary `VerifyFailed`.

**The dump path itself changed too.**

- *Readback can spare a route write.* PacketFrame stages the dump until
  every enabled family finishes. The diff skips a route only when the
  whole path set matches what it would install now, including the egress
  interfaces and ECMP members. Mixed, duplicate or unsupported rows
  still need a write if advertised. The first verify compares sampled
  paths against fresh lookups. The dump still pauses VPP workers, so
  traffic still comes off a steered VPP before the read.
- *A dump the feed spoiled is kept.* The journal line is now `the feed
  changed while VPP's FIB was being dumped; the dump is KEPT ...`.
  Nothing changes VPP's FIB while the diff waits (no deltas are applied
  during a deferral, and a restore touches only MCAM), so the retry is a
  diff against the FIB already read: no second dump, and a dump that is
  never re-taken cannot be spoiled twice. The quiet the next release
  needs doubles per spoil (capped at 30 s): the quiet that released the
  spoiled attempt was a lull.
- *Traffic stays on the eBPF tier while the feed is merely busy.*
  Traffic goes back onto the adopted VPP (`FallbackRevoked`) only when
  the fallback is UNFIT — feed down, the authority saying no, or the
  mirror under the floor or collapsed to under half of what it held at
  the unsteer. A live, loaded feed that is churning is the better tier:
  it tracks the mirror, while the adopted FIB is frozen at adoption.
  (Before, any non-release re-steered, flapping MCAM on every burst.)
- *A busy feed never tears VPP down.* A deferral that is still
  deliberately waiting extends the phase deadline from when the drain
  RETURNED, not from when the tick began — a 3-minute dump can no longer
  put the deadline behind the clock.
- *The convergence deadline scales with the table.* The flat 120 s
  became `max(120 s, 2 × (routes ÷ 4000/s, or the slowest dump actually
  observed here))`, capped at 600 s — ~9 minutes for 1.1M routes. It
  bounds the gap between progress signals, so it only bites a genuinely
  stuck step (an interruption that never resolves), and it is widened
  in place the moment a larger budget is known (an adoption's deadline
  is armed before anything has measured the table). The wedge detector's
  liveness budget — is VPP answering — is unchanged.

## Rung 0 for IPv6: `v6 on`

Phase A of the IPv6 offload steers customer IPv6 — frames addressed to
the router's MAC on a VLAN the operator names — into VPP, which routes
them out the transit/IX ports (and, on transit/IX ports, the reverse). That needs VPP to carry the v6
table correctly first. `v6 on` is that and only that: **it steers no
IPv6**. It exists so the v6 table's cost can be measured, and its
correctness verified, while every v6 packet still rides the eBPF tier.

### What it does

- VPP carries **IPv6 routes and static neighbours** as well as IPv4
  (`FamilyPolicy::Both`). The resync, the deltas, the adoption dump,
  the preserved ledger, the neighbour dump and the L2FIB placement of
  bridged neighbours all cover both families.
- **ip6 is enabled on every VPP interface the module owns** — member
  VFs, dot1q subifs and BVIs — so a v6 route or adjacency has an ip6
  rewrite to leave by. Each gets only its EUI-64 **link-local**; no
  global v6 address is added anywhere. The link-local equals the
  kernel's for the same MAC (a VF carries its PF's MAC, a BVI the
  bridge's), with no DAD — harmless, because no ICMPv6 is ever steered
  to VPP (not at rung 0, and not under `v6-divert`, which takes TCP
  and UDP only), so nothing solicits it and the kernel keeps answering
  for the address on the wire. Enabling is idempotent (a re-enable answers
  `VALUE_EXIST`), so an adopted VPP is simply asked again.
- **Router advertisements are suppressed** on each of those interfaces
  (`sw_interface_ip6nd_ra_config suppress`). VPP 26.06 sends none by
  default; the suppression is there so a future default cannot make
  hosts on an IX or service VLAN adopt VPP as their router. It also
  makes VPP refuse router solicitations
  (`ROUTER_SOLICITATION_RADV_NOT_CONFIG` in `show errors`).
- **MLD: one report per interface as it comes up**, from its own MAC,
  for groups the kernel already joins on the same port — there is no
  API to stop it short of disabling ip6, and nothing moves because of
  it. The solicited-node MAC it adds is a secondary address, which the
  octeon driver never programs into hardware.
- **Capacity: one pool per family.** The heap and stats segment grow by
  a fixed v6 budget of **400,000 routes** on top of what
  `expected-routes` sizes, at deliberately conservative per-route costs
  that are **UNMEASURED** (2,048 B heap, 192 B stats segment per VPP
  thread). The route ledger enforces the same split: a v6 route can only
  take a v6 slot, so the v6 table can never withhold a v4 route, and the
  v4 ceiling is exactly what it is under `v6 off`.
- **Every existing gate and gauge keeps meaning IPv4.** The first-steer
  refusal, verify's pass criteria, the empty-table alarms and
  `packetframe_vpp_routes` read v4 counts only — steering diverts v4,
  so whether v4 may be diverted depends on the v4 table. IPv6 is
  reported beside it and gates nothing.

### What to set

1. In `module vpp-offload`, add `v6 on`.
2. Check the sizing before anything restarts:
   `packetframe feasibility --config /etc/packetframe/packetframe.conf`.
   If `hugepages` is set, the startup check names the new minimum
   (`hugepages N ... below the minimum derived from expected-routes`) —
   the v6 allowance adds 400,000 × 2,048 B ≈ 781 MiB of main heap, and
   400,000 × 192 B × (workers + 1) of stats segment (≈ 439 MiB at five
   workers; locked RAM, not hugepages). Raise `hugepages` to the named
   figure.
3. `v6` is restart-only, and **a VPP attached under the other setting is
   not adopted** (its segments and its FIB's families were fixed at
   start), so this is a full restart, not `--keep-vpp`:

   ```sh
   systemctl stop packetframe
   packetframe detach --all
   systemctl start packetframe
   ```

   A reload (`packetframe reconfigure`) refuses the change by name, and
   a `--keep-vpp` start refuses the adoption, naming `v6` (`- → on`).

### What healthy looks like

```sh
packetframe status
#   fib-synced   healthy — N routes, 64/64 probes matched   <- IPv4, as before
#   fib-v6       healthy — M routes, not steered
#   steering     healthy — IPv4 steered; IPv6 not steered

grep packetframe_vpp_family_routes /var/lib/node_exporter/textfile/packetframe.prom
#   ..._family_routes{module="vpp-offload",family="ipv6",state="installed"} M
#   ..._family_routes{module="vpp-offload",family="ipv6",state="unresolvable"} 0
#   ..._family_routes{module="vpp-offload",family="ipv6",state="withheld"} 0

journalctl -u packetframe | grep 'verify PASS'
#   verify PASS: 64/64 probes matched against N routes, unresolvable=0, withheld=0;
#   IPv6 (cannot fail the pass; its own check gates the IPv6 half): 64/64 probes matched against
#   M routes, unresolvable=0, withheld=0

vppctl -s /run/packetframe/vpp/api.sock.cli show ip6 interface          # every member/subif/BVI: link-local only, no global address
vppctl -s /run/packetframe/vpp/api.sock.cli show ip6 fib summary        # the v6 table, ~the fib-v6 installed count
vppctl -s /run/packetframe/vpp/api.sock.cli show ip6 neighbors          # the static v6 neighbours
vppctl -s /run/packetframe/vpp/api.sock.cli show errors | grep -i solicitation   # RADV_NOT_CONFIG counting = RSes refused
```

Also confirm nothing moved for the kernel, since VPP now shares its
link-locals:

- the rung-0 leak check ("Verify that last sentence", in the canary
  ladder: every member's `rx packets` in the low thousands with the
  lever off) reads as it did under `v6 off`;
- from a peer on each VLAN, the router's link-local still answers
  (`ping -6 fe80::<router>%<if>`), and no host has gained a default
  route via VPP (`ip -6 route show default` / `rdisc6 <if>` on a host
  shows only the router's own RAs, if any).

Degraded `fib-v6` names every condition that holds, each with its own
`packetframe_vpp_family_routes{family="ipv6",state=…}` gauge. None of
them affects IPv4 or its steering, none is restart-worthy, and nothing
v6 is dropped — none of it is steered:

| Condition (`state=`) | Meaning | What to do |
|---|---|---|
| `withheld` | the v6 table outgrew its 400k budget | sizing; raise the budget in `startup_conf.rs` once rung 0 has measured |
| `unresolvable` | a v6 next hop VPP has no adjacency for (a neighbour on a port VPP does not own, or one the kernel never resolved), or a route via the router itself that none of the [kernel-delivered shapes](#kernel-delivered-routes-the-routers-own-never-unresolvable) covers. Counts only routes no `unresolvable-accept6` names | as for v4: `ip -6 neigh`, the port list; for the router's own announced aggregate, [accept it](#accepting-an-unresolvable-ipv6-route-unresolvable-accept6) |
| `unresolvable_accepted` | not a condition: unresolvable routes an `unresolvable-accept6` names. Never degrades the row; with `unresolvable` it sums to every unresolvable v6 route, so a step up here is an accept matching again (the route went unresolvable again) | nothing, if you meant it |
| `rejected` | VPP refused the route (non-zero `ip_route_add_del`). Parked, not retried every drain — a v6 retry loop would keep the drain from going idle and hold back IPv4's convergence. Retried when the route next changes, and at every resync | the journal's retval; a VPP-side limit or bug |
| `link_local_refused` | every next hop is link-local. Scoped addresses reach the module without their interface (the feed, and the fast path upstream of it, key neighbours by address alone, and the same `fe80::` can be on two links), so VPP is never given one. A route that also names a global next hop installs through that alone | expected for peers announcing link-local-only next hops; the follow-up is carrying `(address, ifindex)` end to end |
| `verify_mismatch` | the last verify's v6 probes found VPP disagreeing with the ledger. Retained until the next verify (which does not re-run in steady state) | `vppctl … show ip6 fib <prefix>` against the ledger; a restart re-derives the v6 table |
| `dark_egress` | a member with no link carries v6 adjacencies. IPv4's link gate counts only interfaces IPv4 routes use, so a dark port with only v6 on it never refuses a v4 steer | the cable / the port, as for any dark member |

#### Accepting an unresolvable IPv6 route (`unresolvable-accept6`)

One unresolvable v6 route is expected and harmless: your own aggregate.
The routing daemon originates it for announcement (an `aggregate-address`
or `network` statement) and sends it to packetframe with the router's own
address as next hop, while the router's real subnets inside it are more
specific routes of their own (kernel-delivered, or a `local-route6`). No
kernel table holds the aggregate itself. VPP refuses it, rightly: the
next hop is the router, the prefix is in no subnet or address of the
router, and IPv6 has no `steer-exempt` to leave its traffic to the kernel.
Diverted IPv6 for the unused parts of the aggregate is dropped in VPP,
which is what a blackhole route for it would do. Nothing is broken, but
`fib-v6`, and overall health with it, would read Degraded for as long as
you announce the prefix:

```
fib-v6: degraded — 248113 installed, 1 unresolvable (next hop not on a VPP port):
  2001:db8::/48 via 2001:db8::1 (router's own address, no VPP adjacency; in no
  router subnet, and IPv6 has no steer-exempt); not steered, nothing drops
```

Confirm that is what it is before accepting it:

```sh
ip -6 route show table all 2001:db8::/48        # EMPTY: no kernel route for exactly the aggregate, in any table
ip -6 route show table all root 2001:db8::/48   # the more specifics inside it: the router's own subnets, each judged on its own
ip -6 addr show to 2001:db8::1                  # the next hop the row names: one of the router's own addresses
vtysh -c 'show bgp ipv6 unicast 2001:db8::/48'  # originated here (with FRR), not learned from a peer
```

A kernel `blackhole` or `unreachable` route for exactly the prefix is the
same case (the kernel drops it too). Anything else in the first command
means the kernel carries the prefix somewhere, and diverted traffic for
it should not die in VPP: fix that instead (the feed, a `steer-keep6`, or
dropping `v6-divert`). Then accept the aggregate:

```
module vpp-offload
  v6 on
  unresolvable-accept6 2001:db8::/48
```

`packetframe reconfigure` applies it with no VPP restart and without
asking the supervision loop: the loop picks it up the next time it
publishes status, normally within a fraction of a second, in either
direction. An accepted route is **acknowledged, not fixed**: it stays
out of VPP and diverted IPv6 for it still dies there, exactly as before
the line. It is still classified unresolvable, and still named as such in
the verify summary
(``unresolvable=1 [1 accepted by `unresolvable-accept6`: …]``), and in the
`unresolvable_routes` event, in its own `ipv6_accepted` field. What
changes is that it no longer degrades `fib-v6` or overall health, and is
counted on `packetframe_vpp_family_routes{family="ipv6",state="unresolvable_accepted"}`
instead of `state="unresolvable"`:

```
fib-v6: healthy — 248113 routes, not steered; accepted: 2001:db8::/48 via
  2001:db8::1 (router's own address, …) (unresolvable-accept6; still out of VPP)
```

With other unresolvable routes too, the row is Degraded and names only
those in its degrading list, the accepted ones after it. When nothing but
accepted routes is unresolvable, the `unresolvable_routes` event is
written at `info` (`ipv6` empty, `ipv6_accepted` naming them), never
`detail: none`, since they are still unresolvable.

The match is **exact**. An accept names one route, the one you examined:
`unresolvable-accept6 2001:db8::/48` does not cover `2001:db8:0:5::/64`.
A more specific route inside your aggregate that goes unresolvable is a
different route with its own next hop and its own remedy (a subnet
addressed in the last few seconds, a transit route under `next-hop-self`),
and an accept that silently covered it would hide exactly the fault the
row exists to show. Accept each route by its own prefix. The accept is
on the prefix, not on the reason: the row lists each accepted route with
its current reason, so after a routing change that could touch it (the
aggregate now learned from a peer instead of originated here, say),
check that it still reads `the router's own address`.

An accept whose route is not unresolvable (VPP installed it, or it left
the table) adds `unresolvable-accept6 2001:db8::/48 matches no unresolvable
route` to the row, without degrading it, once the module is `ready` or
`steered` (not while the table is still loading). Drop the line: left in,
it would silently accept that prefix the next time it goes unresolvable,
whatever the reason then.

Validation: a valid IPv6 prefix with host bits zero, `v6 on` required,
an exact duplicate refused, and `/0` refused (a default route that is
unresolvable is never an aggregate to live with). Repeatable. The same
prefix may also carry a `drift-accept6`: the two accept different
things.

There is deliberately **no IPv4 form**. An unresolvable v4 route blocks
the first steer for a real reason: a steered v4 packet whose route VPP
lacks does not die there, it follows a less specific VPP route out of the
box. And v4 has the remedies v6 lacks: `steer-exempt` keeps a prefix's
traffic on the kernel, and the third kernel-delivered shape leaves a v4
route the kernel carries elsewhere out of VPP on the kernel's word. The
one v4 case that waits aside instead is decided by the module, not
accepted by the operator:
[routes waiting on an exchange member](#routes-waiting-on-an-exchange-member-unresolvable-ix).

#### Routes waiting on an exchange member (`unresolvable-ix`)

**The case.** After a reboot, an exchange's route servers send their
whole table within seconds of the sessions coming up, and every route
names another member as next hop. PacketFrame never asks for an address
at an exchange (fast-path's `ix-mode` stops its probes, and VPP's
neighbours are static), so a member's MAC is known only once it speaks:
neigh-snoop learns it from the member's own ARP or ND, or from its
persisted cache. On the reference deployment, after a firmware upgrade,
about 1,500 route-server routes were unresolvable when the table landed
and took about 30 minutes to fall to a handful. Each failed verify
(`verify INCOMPLETE … unresolvable=N`), and every port's first steer,
transit ports included, waited for the last of them. One member that
stays quiet could hold steering indefinitely.

**What 0.6.8 does.** An unresolvable IPv4 route **waits** instead of
blocking when all of these hold:

1. Every next hop lies in an **exchange LAN**: an IPv4 `prefix` of a
   bridge neigh-snoop declares `ix-mode`.
2. **None of those next hops has been heard**: no neighbour reported for
   it, or a bridge neighbour the FDB has not placed behind a port yet, or
   one that resolves now and is on its way back to the drain. And none is
   the router's own address.
3. **VPP holds an installed IPv4 default route** (`fallback-default`, or
   a learned default).

A waiting route is out of VPP, exactly like an unresolvable one, but it
is not counted as unresolvable: it fails no verify, blocks no first steer
and degrades no row. (The `steer-inbound-first` early steer counts only
routes overlapping the allowlist, which an exchange member's routes are
not, so it never waited on them; the full steer that follows it no longer
does either.) It joins VPP the
moment its next hop is heard, through the same hand-back every late
neighbour takes (the neighbour's arrival re-queues every route through
it). Nothing is restarted or re-verified for it.

Anything else still blocks, as before: a transit next hop, a route with
one exchange path and one transit path, an exchange next hop that **is**
known and still maps to nothing VPP owns (`not a VPP port`, a VLAN not
declared, a neighbour behind a non-member or on a tagged VLAN with no
BVI), and every exchange route while VPP has no default. Waiting does not
clear any of those.

**What its traffic does while it waits.** Unsteered traffic, on ports
not yet steered or traffic no rule diverts, stays on the eBPF and kernel
path as before, where the kernel resolves the member on demand. Steered
traffic for a waiting route **does not reach the kernel**: VPP has no
route for the prefix, so it takes VPP's longest match, which is a
covering route or, at worst, the default, and leaves the box toward that
route's next hop (usually a transit). It is never dropped in VPP: that
is what condition 3 is for. There is no IPv4 path from VPP back into the
kernel for forwarded traffic. The hand-back veth carries only IPv6
addressed to the router itself, behind a guard ACL, and a forwarded
hand-back would bypass the vendor's firewall and its conntrack (see
[the early-steer design](vpp-early-steer-design.md), item 3). A
`steer-exempt` per waiting prefix is not an answer either: the NIC holds
16 to 256 rules per port, and a route server's table is thousands of
prefixes.

So the trade is: in exchange for steering within minutes of a reboot,
outbound traffic to members not heard from yet takes the default route
for a while instead of the exchange. Which traffic is affected depends
on the port's direction:

- **`direction dst` ports** divert only traffic to the allowlist, whose
  routes are `local-route`s. No waiting route can match it, so they were
  never at risk (and `steer-inbound-first` already steered them early).
- **`src` and `both` ports** divert the customers' outbound traffic,
  whatever its destination. Traffic to a waiting prefix leaves by the
  default until the member is heard.

This is not new behaviour for a steered VPP: a member that goes quiet
after the steer has always left its routes out of VPP, with steered
traffic on the default, and steering has never come down for it. Waiting
aside makes the first steer accept the state the steered VPP already
lives in. Without the kernel forwarding to the member, it is heard when
it next ARPs for one of our addresses, which an active member does
within minutes, or from neigh-snoop's persisted cache at boot.

**How "exchange" is known.** From neigh-snoop's `ix-mode` bridges and
their `prefix` lines, which the loader hands vpp-offload. `ix-mode` is
already the operator's statement that a bridge is an exchange where
PacketFrame does not probe, which is exactly why a next hop on it
resolves late, and its prefixes are the LAN's own ranges. That needs no
second list to keep in step, works before any neighbour is known (a
route's next hop carries no device until its neighbour arrives), and
never mistakes a transit or customer next hop for an exchange one.
`ix-mode` itself is restart-only in neigh-snoop; its `prefix` lines are
hot there and here: a `reconfigure` that changes them reaches vpp-offload
within a tick, and the routes it holds are filed again. A removed range
blocks again at once; a range added lets the routes already unresolvable
under it wait (any beyond the first 4,096 others are filed when next
classified, and block until then). A reload that neigh-snoop refuses
changes nothing here either. Without a neigh-snoop section, or without
an `ix-mode` bridge, nothing waits.

**Why it is on by default.** An operator who declared `ix-mode` has
told PacketFrame that next hops on that bridge are learned, not asked
for. Holding every port's steer on the slowest member's next ARP is the
outcome this release exists to remove, and the state it steers into is
one the steered VPP already accepts. The lever back is one line:

```
module vpp-offload
  unresolvable-ix block      # default: withhold
```

`block` makes every unresolvable route block as before 0.6.8. Read at
attach: a `reconfigure` that changes it is refused, so restart to apply.

**What you see.** While routes wait, the `fib-synced` row says so on
whichever form it is in, without degrading it:

```
fib-synced: healthy — 1093212 routes, 64/64 probes matched; 1412 waiting on IX next hops
  not yet heard (192.0.2.10 (612 routes); 192.0.2.11 (300 routes); 192.0.2.12 (211 routes);
  192.0.2.13 (180 routes); 192.0.2.14 (61 routes); +23 more next hop(s)); out of VPP, their
  steered traffic follows the default route
```

The verify summary carries the same clause, and
`packetframe_vpp_routes{state="ix_waiting"}` counts them, apart from
`state="unresolvable"`, which carries only the routes that block. The
event log gets an `ix_waiting_routes` record (`routes`, `nexthops`)
whenever the next hops or their counts change, at most once a minute,
and `detail: none` once nothing waits: the count falling is routes
joining VPP. Waiting routes take no name slot on the unresolvable lists,
so a transit route that goes unresolvable during the wait is still the
first name on `fib-synced` and on a refused steer.

A waiting count that does not fall is a member that is up (its route
server session announces its routes) but has not spoken on the LAN since
the boot. `ip neigh show <nexthop>` on the router and neigh-snoop's
`packetframe status` row say whether anything has been learned.

### What to measure (the numbers rung 0 exists for)

Take a baseline on the same box under `v6 off` with the full table
loaded, then again under `v6 on` once `fib-v6` is healthy:

```sh
vppctl -s /run/packetframe/vpp/api.sock.cli show memory                  # ALL heaps — never main-heap alone (spike runbook, gate 0b)
#   main heap:      "used" — Δ ÷ fib-v6 installed = heap bytes per v6 route
#   stats segment:  "populated" (not "used") — Δ ÷ fib-v6 installed ÷ (workers + 1)
#                   = stats-segment bytes per v6 route per thread
time vppctl -s /run/packetframe/vpp/api.sock.cli show ip6 fib summary    # this walks the v6 table under VPP's worker barrier;
time vppctl -s /run/packetframe/vpp/api.sock.cli show ip fib summary     # v4's is O(1) per length — compare the two
```

Write the per-route figures into "Numbers: measured vs
published-on-faith", and replace `HEAP_BYTES_PER_V6_ROUTE` /
`STATSEG_BYTES_PER_V6_ROUTE_PER_THREAD` in `startup_conf.rs` with ~2×
the measured values, the way gate 0b replaced the v4 guesses. The
`show ip6 fib summary` time matters because the preserved ledger reads
it (at a preserving stop, at adoption and again at the deferred
release, the last two with steered v4 traffic on VPP): if it holds the
barrier for more than a few milliseconds, that is a per-restart pause
the phase-A rungs must account for.

### Rolling back

`v6 off`, then the same full restart (`systemctl stop packetframe &&
packetframe detach --all && systemctl start packetframe`). The new VPP
starts with no v6 anywhere; `hugepages` can come back down.

## Bidirectional offload: local-route and direction dst

The pieces that carry the offload from `steer-direction src` staging
to both directions. Three config facts, then the surfaces that watch
them.

### local-route: VPP delivers a prefix instead of forwarding it

```
module vpp-offload
  port eth4 cores 1 steer on vlans 88,1337
  local-route 192.0.2.0/24 port eth4 vlan 1337
```

One line does three things at attach:

1. **An attached route** for the prefix onto the VLAN's BVI when it is
   bridged (the BVI of the port's own bridge — a second bridge reusing
   the vid gets none), else the port's VF if the port sends the VLAN
   untagged, else its dot1q subif — `show ip fib 192.0.2.0/24` shows
   that adjacency, not a drop. Installed outside the route ledger
   (module-owned topology, like the loopback), so resyncs never
   withdraw it. The choice is re-made while VPP runs: a BVI built after
   attach (the router had no L3 device on the VLAN yet), or a VLAN that
   turns untagged or tagged on the port, moves the route within seconds
   in one replacing route update (`attached route moved` in the
   journal, with both interface indices). A move VPP refused or never
   answered is re-sent on the next placement pass. On a `vlans all` port
   that does not carry the VLAN yet, the route waits for it and holds
   the first steer (see [A local-route whose VLAN the port does not carry
   yet](#a-local-route-whose-vlan-the-port-does-not-carry-yet)).
2. **The neighbour mirror**: kernel neighbours on the backing bridge
   (the `via` of the covering fast-path `local-prefix`) become VPP
   static neighbours, each on the subif of the member port the bridge
   FDB learned that host behind (see "Bridge neighbours" below), so
   hosts split across two trunks are all reachable; `port` names only
   where the attached route sits. A host VPP holds no neighbour for
   is **gleaned**: the packet is dropped (where the kernel would
   ARP-queue it) and `ip4-glean` broadcasts an ARP request, sourced
   from `loopback-address` (the attached path has no connected prefix
   to source from) and the BVI's MAC — the bridge's. The host's
   unicast reply therefore lands on the kernel bridge; with neigh-snoop
   watching the bridge (`bridge` + `prefix` for this prefix) it is
   learned, installed, registered by fast-path's `local-prefix`, and
   comes back as a static neighbour, like the IPv6 path below. Without
   neigh-snoop there the reply is discarded and VPP keeps gleaning on
   every packet to that host; ping it from the router once and the
   kernel's own entry feeds the mirror. Rate, cost and counters:
   [Glean and ARP counters](#glean-and-arp-counters).
3. **Shadowing**: mirror routes INSIDE the prefix are skipped, at
   resync and in deltas. The kernel tier delivers to bridge hosts
   before its FIB lookup, so bird's view inside a local prefix (the
   reference primary carries a service host route as `unreachable`)
   describes what bird would do, not what the box does.
   `packetframe_vpp_shadowed_routes` counts what is currently
   suppressed — on the reference primary the expected value is
   exactly its poisoned host route, and a JUMP in it is a mirror
   change worth reading about.

#### Kernel-delivered routes: the router's own, never unresolvable

Separately from `local-route`, routes that are the router's own business
are left out of VPP and counted as **kernel-delivered**, not as
unresolvable. A routing daemon feeding packetframe over iBGP sends what
it originates (`redistribute connected` and `redistribute static` above
all) with its own session address as NEXT_HOP. VPP has no adjacency for
the router itself, so it could only ever count those routes unresolvable,
which blocks the first steer and keeps `fib-synced` Degraded for good.

A route is kernel-delivered in exactly three shapes, each proven from the
router's own state:

1. **A connected subnet via the router itself.** Every next hop is one
   of the router's addresses, and the prefix lies inside a subnet the
   router is addressed on.
2. **One of the router's own addresses.** The prefix is a `/32` or
   `/128` the kernel holds on any device (a dummy or honeypot device, a
   loopback), and no next hop reaches VPP. The kernel's local table
   delivers these ahead of anything in `main`. A host route VPP *can*
   carry through a member port is never touched.
3. **An IPv4 route via the router that the kernel carries elsewhere.**
   Every next hop is one of the router's addresses, and the kernel's own
   FIB entry for exactly that prefix (`ip route get` with `fibmatch`
   semantics) either delivers it locally or leaves only through devices
   VPP cannot reach: not a member port, not a VLAN of one, not a bridge
   a member port is enslaved to, not a `local-route` device. A static
   `/32` via a tunnel is the usual case. Each walk asks the kernel at
   most 1,024 times per resync and 64 per delta batch. It spends at most
   150 ms on the asking in total, and stops at the first lookup the
   kernel fails to answer; the routes it then never asked about stay
   unresolvable, named with why.

IPv6 takes shapes 1 and 2 only. A `v6-divert` rule takes TCP and UDP to
the router's MAC whatever the destination, there is no v6 `steer-exempt`,
and the hand-back path returns only the router's own `/128`s (every global
address, which is why shape 2 is safe for v6). A v6 prefix the kernel
carries out a tunnel would be diverted traffic dropped in VPP, so it stays
unresolvable on `fib-v6`, with a name that says so. So does your own
announced v6 aggregate, which no kernel table holds; that one, once
examined, can be
[accepted](#accepting-an-unresolvable-ipv6-route-unresolvable-accept6).

The next hop alone is never enough. Under `next-hop-self` every transit
route carries the router's address; the kernel sends those out member
ports, so shape 3 refuses them and they stay unresolvable (loud, and
blocking the first steer). A kernel entry for a different prefix, a
blackhole or unreachable route, or an unreadable kernel also leaves a
route unresolvable. The kernel lookup runs when the route is classified.

The router's addresses are read at attach and again every 2 seconds
while the daemon runs. A change hands every route it could reclassify back
to be judged again, with no restart and no resync: routes through an
address that came or went, and routes inside a subnet that came or went.
So a subnet addressed after start (a new IX LAN on a new bridge, its
connected route redistributed with the router as next hop) turns
kernel-delivered within a few seconds. Until then it reads unresolvable,
`the kernel sends this prefix out <bridge>, which VPP can reach`. Once it
is kernel-delivered, the verdict it held incomplete re-runs, and a held
steer retries. A removed address sends its subnet's routes back to the
kernel's word, two reads after it goes: one read without it is not
trusted, because an address dump taken during churn can skip one. The
journal names each change (`the router's own addresses changed; the routes
they decide are judged again`, with the addresses and the prefixes
re-judged). A read that fails keeps the last good addresses and says so
in the name of every unresolvable route via the router. IPv6 addresses
count only under `v6 on`.

`packetframe_vpp_kernel_delivered_routes` counts them, and the
`fib-synced` row prints the count beside the unresolvable one. A steady
value equal to what the daemon originates (connected subnets, its own
addresses, statics via tunnels) is normal.

Each v4 one needs a covering `steer-exempt`, and a first steer is refused
until every one has it. VPP has no route for them, so a steered packet
would follow a less-specific route out of the box. The refusal names the
prefixes; add the exemptions and `reconfigure`. A gateway `/32` does not
cover its subnet. The exemption tripwire (`exempt-drift`) names the same
kernel paths independently: the router's own addresses and routes out
devices VPP does not take are exactly what it watches. A kernel-delivered
prefix without an exemption fails verify on its own count
(`N kernel-delivered prefix(es) without a steer-exempt`), never as
unresolvable.

Validation refuses: a port the section does not declare, a vlan
missing from the port's `vlans` list, a prefix outside every
fast-path `local-prefix` (tier agreement — a failover must not change
what is delivered), and overlapping declarations. Restart-only; the
reload names it.

### local-route6: a customer VLAN VPP can deliver IPv6 to

`local-route` is enough for IPv4 service hosts, which are static and
which the kernel has resolved. A customer VLAN's IPv6 hosts are
neither: customers talk to the router from their link-locals, so the
kernel rarely holds their global addresses, and privacy addresses
rotate daily. Before inbound IPv6 for a customer VLAN is steered into
VPP, VPP must be able to reach a host it has never been told about.
Three modules take part, and all three lines are required:

```
module fast-path
  allow-prefix6 2001:db8:0:1337::/64
  local-prefix6 2001:db8:0:1337::/64 via br1337

module vpp-offload
  v6 on
  port eth4 cores 1 steer on vlans 88,1337
  local-route6 2001:db8:0:1337::/64 port eth4 vlan 1337

module neigh-snoop
  bridge br1337                       # not ix-mode
  prefix br1337 2001:db8:0:1337::/64  # the customer /64; no fe80::/10 needed
```

How a never-seen host becomes reachable:

1. **`local-route6`** installs an attached `/64` on the VLAN's BVI (or
   subif / VF, chosen as for `local-route`), and shadows the mirror
   inside it, including a route for the `/64` itself, which would
   otherwise replace the attached route's path. This is also what makes
   customer hosts deliverable in VPP at all, even ones the kernel knows:
   `local-prefix6`'s `/128`s are local-ARP routes and never reach VPP,
   and a static neighbour becomes a usable host route only under an
   attached cover on its own interface.
2. **VPP gleans.** A packet for a host VPP holds no neighbour for hits
   the attached route's glean adjacency, and `ip6-glean` sends a
   neighbour solicitation to the host's solicited-node group out the
   bridge domain. VPP v26.06 always sources it from the interface's
   link-local, so nothing beyond the ip6 enable `v6 on` already does
   is configured: no global address, no connected prefix. The BVI
   carries the kernel bridge's MAC, so its EUI-64 link-local is the
   bridge's own (assuming the bridge uses the default EUI-64 address
   generation) and so is the solicitation's source link-layer address.
   The packet that triggered it is **dropped**: glean does not queue.
3. **The host answers the router**: a solicited NA, unicast to the
   bridge's MAC. It is ICMPv6, which the MCAM never diverts, so it
   reaches the kernel bridge. The kernel discards it: it holds no
   INCOMPLETE entry for the target, and 5.15 has no
   `accept_untracked_na`.
4. **neigh-snoop learns it** (target + target link-layer option; the
   Solicited flag and unicast destination are not consulted) and
   installs it `STALE`, at its `install-rate`.
5. **fast-path's `local-prefix6`** sees the `RTM_NEWNEIGH`, registers
   the host as a `/128` next hop, and the programmer hands the
   neighbour to vpp-offload's feed.
6. **VPP gets a static neighbour** on the BVI, placed per host from the
   bridge FDB like any bridge neighbour. The next packet is delivered.

The known cost: the first packet to an address VPP has never had is
lost, and so is every packet until steps 3-6 finish (not yet measured
on hardware; neigh-snoop's install pacing is one term of it).
IPv4 makes the same trade under `local-route`. TCP retransmits a lost
SYN; a one-shot UDP query to a quiet host can be lost.

**Solicitation rate.** VPP throttles glean per destination and
interface: at most one solicitation per millisecond per worker
(`nd_throttle`, compiled in, with no API to tune it). The kernel, for
comparison, sends `mcast_solicit` (3) solicitations a second apart per
resolution attempt. So a sustained stream to an
address that never answers (a departed host, a typo, a scan) makes VPP
solicit up to ~1000 times a second per worker — roughly workers ×
1000/s in aggregate, since that address's packets can land on every
worker — toward its solicited-node group, and a scan across the `/64` solicits about once
per scanned packet. On a switch without MLD snooping each one floods
the VLAN. That is the price of delivering IPv6 in VPP at all, and it is
not a stall risk: glean runs in VPP's data plane and never reaches the
API, and what comes back is paced by neigh-snoop's `install-rate`
(default 50/s, daemon-wide). A customer host has no routes resolving
through it, so a neighbour add is not the dependent-FIB walk an IX
next hop's is. Watch `ip6-glean`'s counters (below, and
`packetframe_vpp_glean_sent{family="ipv6"}` —
[Glean and ARP counters](#glean-and-arp-counters)). If the rate matters
on a VLAN, the rollback is dropping its `local-route6` (restart).

Entries age out with the kernel's: an unused `STALE` entry is removed
by neighbour GC (`gc_stale_time`, once the table is above
`gc_thresh1`), `RTM_DELNEIGH` reaches VPP as a lost neighbour, and the
next inbound packet gleans again. neigh-snoop's `table-max` (default
4096) bounds what it remembers per bridge. Size it for hosts ×
addresses per host, because privacy addressing keeps several per host
alive at once.

Delivery is designed for bridged VLANs (the BVI case). On a plain
port's subif or an untagged VF the solicitation carries the port's own
MAC, and whether the NA reaches the kernel or the VF on the reference
NIC has not been measured.

Validation refuses `local-route6` without `v6 on`, outside every
fast-path `local-prefix6` (the v4 `local-prefix` is no cover), on a
port or vlan the section does not declare, and overlapping another
`local-route6`. Restart-only on both doors: a reload names it, and a
`--keep-vpp` restart across an added or removed line refuses adoption
and restarts VPP. That restart is what removes an attached route,
since the route is kept outside the ledger. A config without any
`local-route6` records exactly what earlier builds recorded, so an
upgrade still adopts.

The bridge a `local-route6` names is IPv6 reach for the exemption
tripwire, so its connected `/64` is not an `exempt-drift-v6` finding
([IPv6 findings](#ipv6-findings-exempt-drift-v6)). Without the line,
the same connected route is one while a port carries `v6-divert`.

Verifying on the box (`vppctl` is fine for these; they are not bulk
reads):

```sh
# The attached /64, on the BVI (loop1337), and no drop or mirror path.
vppctl show ip6 fib 2001:db8:0:1337::/64
# Static neighbours VPP holds for the VLAN's hosts ("S" flag).
vppctl show ip6 neighbors loop1337
# Glean at work: "neighbor solicitations sent" climbing when new hosts
# are reached; "throttled" is the rate limit; "address overflow drops"
# means link down or ip6 not enabled on the interface; "no source
# address" means it has no link-local (ip6 enable failed).
vppctl show errors | grep -i glean
# What neigh-snoop installed on the kernel side.
ip -6 neigh show dev br1337 nud stale
# The learning side, per bridge.
grep 'neigh_snoop_.*iface="br1337"' /var/lib/node_exporter/textfile/packetframe.prom
```

A healthy VLAN shows solicitations sent roughly tracking new addresses,
`STALE` entries appearing for the customer `/64`, and the same hosts as
static neighbours on `loop1337`. If solicitations climb but no `STALE`
entry appears, the NA is not reaching neigh-snoop: check the `bridge`
and `prefix` lines, and that `frames_total{kind="na"}` counts on the
bridge.

### direction dst: steering inbound

Per-port, because the bidirectional service edge is asymmetric by
nature:

```
  port eth4 cores 1 steer on vlans 88,1337 direction src   # outbound rides VPP
  port eth3 cores 1 steer on direction dst                 # inbound rides VPP
```

A dst rule diverts inbound INTO VPP, so `direction dst` (and the
global `both` default) refuses to load unless every steerable local
prefix is fully covered by `local-route` lines — an uncovered address
would blackhole 100% of its inbound the moment the port steers (the
w20 shape), and that is a load-time refusal, not a canary discovery.
Pure transit needs no local-routes: dst-steered traffic for a
non-local prefix forwards via the full table.

Each direction gets its own rule plan; `packetframe feasibility`
itemises them per direction (divert + keep counts against the free
slots). The exemptions install on every steered port, so
internet→gateway traffic stays kernel-side on the transit ports too.

### steer-inbound-first: dst ports steer before the table is in

A fresh VPP loads the whole table before anything steers, and on a full
table that is minutes. A port steered `direction dst` does not need the
whole table: its rules divert only packets whose destination is inside
the allowlist, and those can match only a route that overlaps an
allowlisted prefix (one inside it, one covering it such as the
`fallback-default`, or a `local-route` VPP holds from attach). With
`steer-inbound-first on`, such a port steers as soon as VPP holds all of
those. The design and its risks are the last section of
[the early-steer design](vpp-early-steer-design.md#a-different-case-steering-direction-dst-ports-first).

```
module vpp-offload
  steer-at-start on
  steer-inbound-first on
  port eth2 cores 1 steer on direction dst
  port eth3 cores 1 steer on direction dst
  port eth4 cores 1 steer on direction both
```

What happens on a fresh load (a VPP swap, `packetframe vpp restart`, a
crash, the start after a firmware upgrade):
1. The routes overlapping a `direction dst` port's allowlist go to VPP
   first.
2. Once none of them is still to send, in flight, unresolvable or
   withheld, the completeness authority (or the seeded fresh door)
   attests the mirror, and the route source is caught up, the
   `inbound_first_ready` event says so.
3. A subset verify probes up to 64 of those routes and looks up each
   allowlisted prefix; the link gate runs as for any steer. Then the
   `direction dst` ports steer their IPv4 rules (`inbound_first_steered`,
   and `steering_up` with `inbound_first=true`). A refusal is
   `inbound_first_held`, retried every `STEER_RETRY_EVERY`.
4. The load goes on. The full verify runs at its end
   (`inbound_first_verified`, with `ready_ms` and `steered_ms`), and the
   ordinary steer adds the `src` and `both` ports and every `v6-divert`
   through the first-steer hold.

It acts only on a steer already wanted: `steer-at-start on`, or the want
a crash or a teardown carried over. It never steers a first attach on
its own. A port with any `src` diversion (`direction src` or `both`)
always waits for the full table, and so does all IPv6.

While it waits, the `steering` row reads `steer-at-start: wanted, not in
place; waiting for first convergence; inbound-first: …` with what holds
it. Once steered, the `steering` row reads `inbound-first: IPv4 by
destination steered on eth2, eth3; …` and the `fib-synced` row says how
far into the load it steered and over how many routes; both are designed
states, not pages. Once the full verify's steer adds the other ports,
both rows read as on any steered box (`IPv4 steered; …`).

Things to know:
- **The liveness budget tightens.** From the early steer to the end of
  the load VPP carries traffic, so the API is judged by the steered
  budget (1.5 s), not the loading one (10 s), as during a steered
  adoption. A main thread starved long enough to miss that is torn down,
  and the eBPF tier takes the traffic.
- **ICMP errors VPP sends.** A source outside the allowlist may have no
  route yet. With a `fallback-default` (or a learned default), which
  loads first, the error leaves toward the transit next hop. Without one
  it is dropped until the table is in: a traceroute through the router
  misses a hop for the window.
- **A dark member that carries routes** refuses the early steer as it
  refuses any steer.
- **A `reconfigure` during the window** is taken, not refused: if it
  changes what the early rules divert, they come off and the ports steer
  the new target once its routes are in.
- **Rollback:** `steer-inbound-first off` and a restart. `steer off` on
  the ports takes steering off at any time, early or not.

### Bridge neighbours: placed per neighbour from the FDB

A next hop on a bridge VLAN — an IX peer on `br3998`, a service host on
`br1337`, a switch on an inter-VLAN routing VLAN — is reached through a
member port's dot1q subif, and which port is not a property of the
device. On a box with two trunks into one VLAN-aware bridge, spanning
tree decides which trunk each neighbour is behind, and can change it.
The one place that says is the kernel bridge's FDB.

**Frames on a bridged VLAN must leave from the bridge's MAC.** The
kernel sends `br3998` traffic from the bridge's MAC (switch0's on a
UniFi box), and that is the MAC an IX registers: SIX drops a foreign
source MAC, KCIX shuts the port. VPP transmits from an interface's own
MAC, and a member VF's MAC must stay the port's own (setting the bridge
MAC there captures all gateway traffic into VPP — w22). So a bridged
VLAN is not routed on the trunk subifs at all. Each gets a **bridge
domain and a BVI**: a software loopback (`loop<vid>`) carrying the
kernel bridge's MAC, unnumbered to `loopback-address`, with every trunk
subif carrying the VLAN as a member (split-horizon group 1, so VPP never
bridges trunk to trunk; tag popped on ingress, pushed on egress). A port
that sends the VLAN **untagged** joins with its VF itself, bare — so a
host behind an access-style port still sees the bridge's MAC. Members
follow the kernel bridge's VLANs within seconds, including a port that
stops carrying one leaving the domain. The BVI's MAC is re-asserted on
adoption, so a bridge MAC changed across a restart is picked up; the L3
device is the addressed one (IPv4 or global IPv6), else the bridge
rather than the VLAN device beneath it. Two VLAN-aware bridges sharing a
vid are not supported: only the first gets a BVI, and the second's
neighbours stay unresolvable rather than borrowing it.
Neighbours and routes sit on the BVI; frames leave from the bridge MAC
through the domain. **A tagged bridged VLAN with no BVI — the router has
no L3 device on it — never resolves**, rather than falling back to a
subif that would send from the port's MAC.

Which trunk a neighbour is behind is a **static L2FIB entry** in that
domain, placed from the kernel bridge's FDB: the module classifies the
device (a bridge whose only member is `switch0.3998`, a VLAN device on
the VLAN-aware bridge `switch0`), looks the neighbour's MAC up in
`switch0`'s FDB for VLAN 3998, and pins it to that trunk's subif. A
background thread re-reads the FDB and the port VLANs every 2 s (never
the supervision loop, which must not wait on netlink), and placement,
with each trunk's receive MACs, is checked against them every 2 s. **A move is one L2FIB update** — the neighbour and every
route through it stay on the BVI. An FDB entry that ages out or is
flushed keeps the last known trunk; a neighbour the FDB has never shown
gets no entry and **floods to every member**, exactly as the kernel
bridge floods an unknown MAC. Every resync withdraws static entries the
module did not make (a previous run's, on an adopted VPP). The link gate
counts the member a neighbour is pinned to — every member, for one that
floods — as in use, so a dark trunk still blocks a steer. If the FDB or the
bridge-port VLAN table stops being readable, placements and VLAN
membership hold at the last good read and the `fdb` row goes Degraded
until a read succeeds.
`vppctl show bridge-domain <vid> detail` and `show l2fib verbose` show
the domain, its BVI and the pinned MACs.

Two things to get right in config:

- **Declare the vid on every trunk that can carry it** — or declare the
  trunks `vlans all`. A neighbour learned behind a port without that
  subif cannot be reached, and its routes stay unresolvable (which
  blocks a first steer, by design). With `port eth4 … vlans all`, the
  port gets a subif for every tagged VLAN the kernel bridge carries on
  it at attach, and the engine adds one within seconds of the switch
  adding a VLAN (`trunk carries new VLAN(s); subinterfaces added` in the
  journal) — a neighbour already placed on it is then programmed and
  its routes re-queued. Add-only: a VLAN removed on the switch leaves an
  idle subif until the next restart. A VLAN the bridge sends untagged on
  the port (its PVID) needs no subif at all: neighbours on it, and a
  `local-route` naming it, are reached through the VF. If it stops being
  untagged on that port, its neighbours' routes go unresolvable and the
  VF adjacency is retired.
- A new VLAN's **connected subnet** is not delivered automatically: VPP
  reaches next hops on it, not arbitrary hosts. The exemption tripwire
  reports the connected route until a `local-route` (with its fast-path
  `local-prefix`) or a `steer-exempt` covers it. Gatewayed routes over
  the new VLAN are covered from the tripwire's next scan: it re-reads
  which VLANs each member carries every time. If the routing daemon
  redistributes the subnet with the router as next hop, it is counted
  kernel-delivered within seconds of the router being addressed on it,
  not unresolvable ([kernel-delivered
  routes](#kernel-delivered-routes-the-routers-own-never-unresolvable)),
  and like every kernel-delivered prefix it needs its `steer-exempt`
  before a first steer.
- The FDB learns from frames the KERNEL sees. Steered frames go to the
  VF, so a host whose every frame is steered would eventually age out —
  in practice ARP, IPv6 and control traffic keep it fresh. The
  last-known-port rule covers the gap, and the gauges below say when it
  is not enough.

```
fdb: degraded — VPP cannot reach 198.51.100.6 on br3998; routes via them unresolvable;
  declare the VLAN on each member port the bridge spans (port … vlans)
```

`packetframe_vpp_neighbours_unplaced` counts neighbours VPP cannot
reach at all (their routes are unresolvable — e.g. a tagged bridged
VLAN with no BVI); `packetframe_vpp_neighbours_flooded` counts bridged
neighbours reached through a BVI but not yet pinned by the FDB; `packetframe_vpp_neighbour_moves` counts
moves VPP followed since start. The exemption tripwire counts a route
out a bridge VLAN some member carries as a path VPP can take.

### Dashboards under-count steered traffic — where it went

The moment a port steers, UniFi's port graphs (and anything else
reading kernel netdev counters) drop by roughly the steered share:
steered ingress is diverted to the VF before the PF counter
increments, and VPP's egress leaves through the egress port's VF,
which the PF counters never see. Measured on the primary (w25,
2026-08-15): eth3's kernel tx fell to ~211 kB/s while `octeon3/0`
carried ~261 MB/s — same wire, different ledger.

The counters to trust while steered: `packetframe_vpp_*` gauges and
`packetframe vpp interfaces` for the offloaded share; kernel counters
for the exempt/kernel-side residual. A rate per VPP interface over 10 s,
without clearing VPP's counters:

```sh
packetframe vpp interfaces --interval 10s
```

### Tunnel-bound destinations MUST be steer-exempted

VPP owns member VFs and nothing else. Any destination the kernel
forwards through a device VPP does not own — an IPSec VTI, WireGuard,
any tunnel — has NO path in VPP: the mirror route resolves to no
member and never installs, and a steered packet for it dies at the
default route (a drop in VPP) instead of falling back to the kernel.
The XDP tier PASSed these flows to the kernel, which encrypted and
forwarded them; **steering removes that safety net**, and VPP cannot
do IPSec, so the kernel path is these flows' permanent, correct home:
one `steer-exempt` per tunnel-bound prefix.

Found the hard way on the reference primary (w26, 2026-08-16): the
inter-site IPSec (vti64) carried the other site's prefix plus seven host routes
INSIDE the local site's own service /24, and every steered window since w23 had
been silently dropping ~50+ pps of real inter-site traffic — a
ONE-WAY blackhole (the reverse direction arrives as ESP on unsteered
transit ports and kept working), invisible to every watchdog, visible
only as a steady rate on VPP's default-route drop counter.

Symptom: `show ip fib 0.0.0.0/0` drop counter climbing at a steady
rate while steered; a service host cannot reach a remote-site address
while the remote site can reach it. Diagnosis — profile real traffic
and ask the KERNEL, not bird (policy rules are the oracle; bird's
table misses policy routing entirely):

```sh
# what service hosts actually send (bridge SVIs see it untagged;
# a filter without `vlan` sees NOTHING on the tagged trunk itself)
timeout 60 tcpdump -ni br1337 "src net <svc>/24 and not dst net <svc>/24" \
  | awk '{print $5}' | sed 's/\.[0-9]*:.*$//' | sort | uniq -c | sort -rn | head -25
# the kernel's actual forwarding decision for a candidate dst
ip r get <dst> from <svc-host> iif br1337
```

Anything resolving via a non-member device gets a `steer-exempt`.
**The trap that remains:** tunnel host-route sets are often
bird-managed and DYNAMIC — a new host route at the remote site
re-opens the hole silently until the exempt list catches up. Until an
automated drift check ships, the null-drop gauge's RATE is the
tripwire: re-profile on any step change.

### The exemption tripwire (`exempt-drift`)

The rule above is only as good as the exemption list staying complete,
and the sets that produce it are edited by routing daemons — bird
announces a remote host route and the hole re-opens with nobody
touching packetframe. So it is watched on a clock rather than
validated once: every 60 s the module dumps the kernel's IPv4 routes
from every table a policy rule selects and reports any path VPP cannot take that no
`steer-exempt` covers — and, while a port diverts IPv6, the kernel's
IPv6 routes too ([IPv6 findings](#ipv6-findings-exempt-drift-v6)
below).

```
exempt-drift: degraded — 203.0.113.128/25 via vti64 (table 100) has no steer-exempt;
  steered traffic to it drops in VPP
```

The scan runs on its **own thread**, not the supervision loop: a full
route dump on a DFZ-carrying box walks a million prefixes, and the
loop it would otherwise sit on is the one that answers liveness
pings, wedge detection and steering changes — including the `steer
off` an operator reaches for when something is wrong. Monitoring must
never be able to delay the thing it monitors, so the loop only ever
reads a completed result. **Detach does not wait for it either:** a
dump in flight is abandoned rather than joined, because a netlink dump
cannot be cancelled and a monitoring scan holds none of the resources
a detach must release. A `detach` that reported "resources may still
be held" while only a scan remained would be a false alarm about the
one thing that alarm must stay trustworthy for.

**It stays out of the way of link churn.** Every chunk of a route dump
is served under the kernel's routing lock (`rtnl_mutex` on 5.15), the
same lock every route and link change needs, and the worst moment to
take thousands of them is right after a link changes state, while the
kernel and the routing daemon flush and reinstall the routes through
it. So the scan watches link up/down transitions (`RTNLGRP_LINK`; not
promiscuity or allmulti toggles): a scan that falls due within 60 s of
one waits until links have been quiet for 60 s, and a scan a transition
catches mid-dump is abandoned and rerun once they settle. Neither
publishes anything, so the last verdict stands meanwhile. The wait is
capped at five minutes from when the scan fell due: under a link that
never stops flapping, the scan runs anyway, to the end. Each case logs
at info: `holding the drift scan until links settle`, `abandoned the
drift scan until links settle`, `running the drift scan anyway`, each
naming the link.

`packetframe_vpp_drift_scan_ms` is how long the latest scan took, rule
and route dumps of both families, whatever it concluded: how long it
contended with route and link changes. At debug level each scan also
logs what it read per family (`drift scan read the kernel's routes`:
routes read, routes kept, ms, and the tables dumped).

`packetframe_vpp_exempt_drift` carries the count; **alarm on `> 0`,
and on `absent()` while the module is attached** — the gauge is
omitted rather than zeroed whenever the scan cannot read the kernel,
so a dashboard cannot mistake a blind check for a clean one.
Each finding names the prefix, the device, and the table, which is
what `ip route show table <n>` needs to find it again. The remedy is
one `steer-exempt` per path (one MCAM slot each — check the budget
line in `packetframe feasibility`), or leaving that port unsteered.

What it reports, and what it deliberately does not:

- **Forwarded routes** are findings when NO nexthop device is a
  member port or a `local-route` bridge. Multipath is judged across
  every nexthop (ECMP hides its devices in `RTA_MULTIPATH`, not
  `RTA_OIF`); one resolvable path is enough for VPP to forward the
  prefix, so only an all-unreachable route is reported.
- **Kernel-delivered destinations** — the router's own addresses, and
  a segment's directed broadcast (`.255`), neither of which VPP can
  reproduce — are findings on the **steered segments** (the
  `local-route` bridges). That is the w23 class: 110,917 packets to a
  gateway address in five minutes. Device reachability is deliberately
  NOT consulted for these, since the interface named on a local route
  owns the address rather than being a path.
- **Out of scope, on purpose:** local addresses elsewhere (transit
  port IPs, mgmt, loopback). The per-port MCAM budget cannot hold an
  exemption for every address on the box, and an alarm with no
  available remedy is one operators learn to ignore. The null-drop
  gauge is the backstop for that remainder.
- **Lightweight-encap routes** (`ip route ... encap mpls|seg6|ip ...
  dev eth3`) are findings **whatever device they leave by**, including
  a member port. The mirror carries prefix, nexthop and interface, and
  has nowhere to put a label stack or a segment list, so VPP would send
  the packet bare out the same port — a different destination, not a
  slower path. The message names the action (`applies MPLS
  encapsulation`) rather than the device, because the device is
  usually fine and reading it as a reachability problem sends the
  operator the wrong way. MPLS and SRv6 deployments see this one;
  bird's classic routes do not.
- **Not reported:** routes the kernel itself drops (blackhole,
  unreachable, prohibit — VPP dropping the same packet is the same
  outcome), and the built-in broadcast/multicast exemptions.
- **Under `direction dst` on every steering port**, the scan is scoped
  to destinations the allowlist can actually divert: a path no packet
  can reach must not cost an exemption slot. Any `src` or `both` port
  anywhere restores the full scope, because a source-matched packet
  reaches VPP whatever it is addressed to.

Coverage is by containment, not overlap: a `/32` exemption does not
silence the `/24` around it. That asymmetry is deliberate — treating
one exempted host as covering its whole prefix is how a hole hides.

One thing it reports about ITSELF: routes installed with **nexthop
objects** (`ip route ... nhid N`) name their devices in a structure
this scan does not read, so it says so — one line naming the count
and `ip nexthop show` — rather than skipping them silently or
guessing. bird's classic routes are unaffected; FRR deployments and
large ECMP setups are the ones that will see it.

Two more things it does not treat as active paths: a route in a table
NO policy rule names (an unreferenced VRF or auxiliary table cannot be
consulted by any packet, so it must not cost an exemption slot), and —
under dst-only steering — anything outside the allowlist. Only table
SELECTION is modelled, never the finer rule predicates (fwmark, iif,
from/to): "no rule names this table" is unconditionally true, while
evaluating the rest would mean reimplementing the kernel's rule walk,
where a permissive mistake re-opens the hole. Over-reporting is the
safe direction and the scan stays on that side of it.

An `exempt-drift` row also appears when a steering change **failed
partway and left rules installed** — the NIC then holds some of one
config and some of another, so the tripwire says it cannot judge
rather than answering from either set (a surviving divert rule may be
blackholing a prefix the new config exempts). `packetframe
reconfigure` reconciles and settles it; `ethtool -n <port>` shows what
is actually installed.

An `exempt-drift` row also appears when the scan **cannot read** the
kernel (netlink refused, or a dump came back interrupted). That is
Degraded too, and deliberately: a check that never ran must not look
like one that ran and found nothing — the same rule as the null-drop
gauge being absent rather than zero. The scan retries every minute,
so a row that persists means the read itself needs looking at.

**On a VRF host the table filter switches itself off.** An l3mdev
rule carries table id 0 and resolves to a VRF's table per packet, so
the enumeration cannot be complete — filtering by the tables that ARE
named would drop every VRF route and report clean while steered
traffic blackholed. A host with one gets every table dumped and
judged (the behaviour before the filter existed), and so does a rule
dump that fails or comes back empty.

Everything the scan judges against is hot: `steer-exempt`, the
allowlist, and both direction knobs are rebuilt on `packetframe
reconfigure`, and the scan's copy is replaced in the same step (then
re-run immediately). So adding the exemption the health line asked
for clears the line on the next status poll rather than a minute
later — and flipping a port to `src`, or widening the allowlist,
widens what the scan watches at the same instant it widens what the
NIC diverts.

It is detection only. Deriving the exemptions automatically was
considered and rejected for v1: it would change forwarding without an
operator asking and could exhaust the MCAM budget silently.

#### IPv6 findings (`exempt-drift-v6`)

A `v6-divert` diversion matches by FRAME (TCP/UDP over IPv6 to the
router's MAC on a listed VLAN), never by address, so once one exists
any IPv6 destination can reach VPP. A kernel-only IPv6 route VPP lacks
— an overlay's ULA via its tunnel device, a static route out an
interface VPP does not own, a route added by hand — is then silently
black-holed there. So the scan also dumps the kernel's IPv6 routes, on
the same thread and cadence, but **only while VPP carries IPv6 (`v6
on`) AND some port line carries `v6-divert`** — from config, not the
lever, so a `v6-divert` staged behind `steer off` is already scanned
(the same reason the v4 scan runs before the canary). Drop
`v6-divert` from every port and the half, its row and its gauge go
away.

```
exempt-drift-v6: degraded — 2001:db8:100::/48 via tun0 (table 52): VPP cannot take
  these; diverted IPv6 to them drops; fix: the feed or port vlans, steer-keep6,
  drop v6-divert, or drift-accept6 <prefix>
```

It is the same judgement as v4 — a route is covered when some next hop
leaves by a member port, by a bridge VPP delivers this family into, or
via a gateway on a bridge VLAN a member carries — with these
differences:

- **Nothing exempts.** The NIC cannot match a v6 address, so there is
  no IPv6 `steer-exempt` and every finding stands until its cause
  goes, or until you accept it ([`drift-accept6`](#accepting-a-finding-drift-accept6)).
  That is why it has its own row: its remedies are not
  `exempt-drift`'s.
- **A link-local kernel next hop is judged by VPP's table, not the
  kernel's.** Under FRR, a peer that sends both a global and a
  link-local next hop gets its kernel route installed via the `fe80::`
  one ("(used)" in `show bgp`), while the feed also carries the global
  one and VPP installs the prefix through it — VPP refuses only routes
  whose EVERY feed next hop is link-local (`fib-v6` counts those). So a
  kernel route whose owned-device hops are all link-local is covered
  when VPP holds the prefix (installed or in flight), and reported only
  when VPP does not: refused as link-local-only, or never in the feed
  (an RA-learned default via `fe80::1` on a member). Those are **one
  summary line**, counting every such route and naming the first
  three. The check runs when each scan lands, so in the first scan
  after an attach — before the v6 table has loaded — they are reported
  until the next one. A route with any global next hop on an owned
  device is covered by its device. An ECMP route mixing a link-local
  member hop with a hop out a device VPP does not own is, when VPP
  lacks the prefix, an ordinary finding naming that device.
- **A bridge is v6 reach by `local-route6`, not `local-route`.**
  `local-route` delivers an IPv4 subnet; VPP has no route onto that
  bridge for its v6 subnet, so a connected v6 route there is a finding.
  A [`local-route6`](#local-route6-a-customer-vlan-vpp-can-deliver-ipv6-to)
  installs the v6 attached route, so its bridge counts exactly as a
  `local-route` bridge does for v4: by device, any route out it
  covered. Each line counts for its own family only.
- **Not paths, never findings:** link-local destinations (routers
  never forward `fe80::/10`), multicast destinations (a `33:33` frame
  no diversion's unicast MAC matches), and the router's own addresses
  (local and anycast). The v4 scan reports router addresses on the
  steered segments because a `steer-exempt` fixes them; v6 has no
  address rule, and what reaches the router over a diverted VLAN stays
  on the kernel by port (the built-in DNS keeps and `steer-keep6`), a
  match this scan cannot relate to a route.
- **Tables** are filtered by the v6 policy rules (`ip -6 rule`), a set
  separate from the v4 rules; nexthop-object routes and routes the
  kernel drops are handled as for v4.

The remedy depends on which kind of route it is:

- **A route VPP should carry** (it leaves by a device VPP owns or
  should own): fix the feed so VPP learns it with a usable next hop, or
  declare the VLAN on the port (`port … vlans`) so VPP reaches the
  device.
- **A kernel-only route** (a tunnel, an overlay, anything VPP will
  never own): keep that traffic on the kernel by port with
  `steer-keep6`, when it is identifiable by port; or drop `v6-divert`
  from the ports whose hosts reach that destination; or accept the
  black-hole risk knowingly with `drift-accept6` (below).

##### Accepting a finding (`drift-accept6`)

Some findings are examined and then deliberately left standing: an
overlay VPN's ULA routes via its tunnel device when no diverted host
talks to the overlay, an IX LAN /64 VPP deliberately holds no connected
route for, a stale kernel route the routing daemon left behind that
nothing uses. With no v6 exemption to install, such a finding would
keep `exempt-drift-v6` — and overall health — Degraded forever, and a
permanently red row hides the NEXT finding behind it. So:

```
module vpp-offload
  v6 on
  drift-accept6 2001:db8:ff00::/40
```

A v6 finding whose destination prefix equals or lies inside an accepted
prefix is **accepted**: it no longer degrades the row or overall health
and is not counted in `packetframe_vpp_exempt_drift_v6`; it is counted
in `packetframe_vpp_exempt_drift_v6_accepted` instead (same
absent-not-zero rule, so the two always sum to every v6 finding) and
still listed on the row. A finding LESS specific than the accept (a
`::/0` via a tunnel, under an accept for one /48 inside it) is not
covered. Every category is matched per route prefix — paths,
nexthop-object routes, and the link-local summary, whose accepted and
unaccepted routes are counted and summarised separately.

```
exempt-drift-v6: healthy — accepted: 2001:db8:ff00::/48 via tun0 (table 52)
  (drift-accept6; still drops in VPP)
```

With unaccepted findings too, the row is Degraded and names them first,
the accepted ones after. An accept that matches no finding at all adds
`drift-accept6 2001:db8:ff00::/40 matches nothing` to the row, without
degrading it: the finding it was written for is gone (the tunnel was
torn down, the feed was fixed), so drop the line before it silently
accepts whatever appears under that prefix next.

**Accept, or fix?** Accept only what you have looked at and decided to
live with, as narrowly as the finding (the finding's own prefix, not a
covering /32). Accepting is an acknowledgement, **not a fix**: diverted
IPv6 to an accepted prefix still dies in VPP, exactly as before the
line — the tripwire just stops shouting about it. If any diverted host
needs that destination, fix it instead: the feed, the port's `vlans`,
a `steer-keep6`, or dropping `v6-divert`. Validation: a valid IPv6
prefix with host bits zero, `v6 on` required, an exact duplicate
refused, and `/0` refused (it would silence the whole v6 half — drop
`v6-divert` instead if that is what you mean). Hot-reloadable without
the supervision loop: a reload takes effect when the next scan lands
(within a minute), in either direction. There is deliberately **no IPv4
form**: a v4 finding has a real remedy, `steer-exempt`, which keeps the
traffic working instead of merely silencing the report.

`packetframe_vpp_exempt_drift_v6` carries the route count, as its own
series: `packetframe_vpp_exempt_drift` keeps its single, unlabelled
series and counts IPv4 alone, so every query written against it reads
exactly as before. The v6 gauge follows the same absent-not-zero rule —
omitted while the v6 dump cannot read, while the tripwire is pending or
cannot tell which config the NIC holds (the `exempt-drift` row speaks
for both halves then), and whenever no port carries `v6-divert`. A v6
dump that fails does not discard the v4 verdict, and the other way
round: a failed v4 dump leaves the v6 half blind too, since it runs
second.

### The null-drop gauge

`packetframe_vpp_null_drops` is VPP's own null-node counter, sampled
over the binary API every 60 s (absent until the first sample, and
after any read trouble — absent is "cannot read", never "zero").

What the steady floor is on the reference primary — measured by
destination profile, not assumed (w26b, 2026-08-17): **~155 pps of
traffic that is undeliverable on ANY path** — service hosts'
misdirected VPN/overlay packets (RFC1918, CGNAT space with no
kernel route), SSDP multicast, benchmark space, address junk. The
kernel forwards the same packets to transit where they die upstream,
invisibly; VPP drops them locally and counts them. Same outcome, one
hop earlier, with a number attached.

That floor is what a box WITHOUT a default route in VPP drops. When
fast-path declares `fallback-default`, VPP carries the same 0.0.0.0/0
through the same upstream, so steered traffic to anything outside the
feed's table follows the kernel path's route instead of dying at
null-node. That includes destinations the kernel reaches only through a
policy-routed default outside the main table (a UniFi WAN table), which
the exemption tripwire cannot see. Before this default reached VPP, the
real destinations among them dropped too. The upstream's neighbour must
resolve on a member port, like any next hop; if it cannot, the default
counts as unresolvable and blocks the first steer. With the default in
place, the floor is whatever the kernel itself drops.

How to read it: the FLOOR is expected and flat (~19k per 2-minute
interval on the reference primary); the signal is a RATE CHANGE. A
step UP after a config or routing change means something real joined
the drop path — a tunnel-bound destination missing its exemption
(section above) or, with local-routes in place, something local that
stopped being delivered. History worth remembering: this counter's
steady rate was misread as harmless for three windows ("spoofed
replies, undeliverable by anyone") until the destination profile
showed ~a third of it was live inter-site traffic. Profile before
declaring a floor harmless.

### Glean and ARP counters

VPP sends ARP and neighbour discovery of its own. The kernel transmits
none of it, so none of it shows up in the kernel's transmit counters or
in `guard`:

- **Glean.** Steered traffic to a host inside a `local-route` (IPv4) or
  `local-route6` (IPv6) prefix that VPP holds no static neighbour for
  hits the attached route's glean adjacency. The packet is dropped and
  `ip4-glean` broadcasts an ARP request (sender address =
  `loopback-address`, sender MAC = the BVI's, i.e. the bridge's) or
  `ip6-glean` multicasts a neighbour solicitation from the BVI's
  link-local. It leaves through the BVI and floods every member port
  on that VLAN. The reply is unicast to the bridge's MAC, reaches the kernel,
  and becomes a static neighbour through neigh-snoop → fast-path →
  vpp-offload (see local-route / local-route6 above).
- **Rate.** VPP throttles glean per destination (and interface) per
  worker at 1 ms, compiled in with no knob: up to ~1000 requests a
  second per silent address PER WORKER. The throttle is per worker, and
  RSS spreads one address's flows across workers, so the aggregate
  ceiling for one silent address is roughly workers × 1000/s — against
  the kernel's ~3 per resolution. Requests past the throttle are counted `throttled`, not
  sent.
- **The `guard` bypass.** `guard`'s `arp-ns-ratelimit` polices frames
  the kernel transmits (tc egress on the bridge). Glean leaves through
  VPP's VF and never meets it. If a VLAN needs a hard ceiling on the
  router's ARP rate, the lever is the `local-route` line, not guard.
- **Replies.** VPP answers ARP for its `loopback-address` only (see
  Architecture). Hosts that saw a glean request carry that address as a
  neighbour and may ARP for it later, so a trickle of replies is
  expected where glean runs; anywhere else, a step means something is
  asking for an address it should not know.

Exported from VPP's own counters (summed across workers), absent until
the first sample and after any read trouble, the null-drop rule. The
sampler makes one API read per 30 s tick, alternating `show errors`
(null-drop and glean) with `show ip neighbor-stats` (replies), so each
refreshes every 60 s and the reply gauge appears one tick after the
glean ones; a tick never blocks the supervision loop longer than a
single read. All cumulative since VPP started; all informational —
no status condition reads them:

| series | source |
|---|---|
| `packetframe_vpp_glean_sent{family="ipv4"}` | `ip4-glean` "ARP requests sent" |
| `packetframe_vpp_glean_throttled{family="ipv4"}` | `ip4-glean` "ARP requests throttled" |
| `packetframe_vpp_glean_sent{family="ipv6"}` | `ip6-glean` "neighbor solicitations sent" |
| `packetframe_vpp_glean_throttled{family="ipv6"}` | `ip6-glean` "throttled" |
| `packetframe_vpp_arp_replies_sent` | `show ip neighbor-stats`, `arp: tx:[reply:N]` summed over interfaces |

The reply gauge deliberately does not use `arp-reply`'s
"ARP replies sent" row from `show errors`: in v26.06 a request dropped
before its error code is reassigned is booked under that row, so it
over-counts by every such drop. `show ip neighbor-stats` is the real
transmit count.

**What normal looks like.** On the reference primary, IPv4 glean runs
at roughly **20-25 requests/s** with a service VLAN under
`local-route` — hosts coming and going, flows to departed addresses —
with `throttled` a small fraction of it. IPv6 glean is rare (a few per
new customer address; proven end to end). Replies: near zero.

**What a scan-driven storm looks like.** A scan across a `local-route`
prefix gleans about once per scanned address, so
`rate(packetframe_vpp_glean_sent{family="ipv4"}[1m])` jumps from tens
to hundreds or thousands per second while `throttled` stays flat — many
distinct addresses, one request each. The other shape is a sustained
flow to one departed or silent host: `sent` near ~1000/s for each
worker that host's traffic lands on (up to workers × 1000/s) and
`throttled` climbing much faster, since every packet after the first in
each millisecond on each worker is throttled. Either way each request is
a broadcast on every member port of that VLAN. A `local-route6` `/64`
behaves the same way per scanned address, toward solicited-node groups.

**When to worry.** A sustained rate in the hundreds per second or more
that does not track a known event, or any storm on a VLAN whose
switches or hosts are fragile to broadcast. Glean is not a stall risk
for PacketFrame (it runs in VPP's data plane and never reaches the
API), and neigh-snoop paces what comes back (`install-rate`). The
rollback is dropping the VLAN's `local-route` / `local-route6`
(restart-only).

On the box:

```sh
# Glean and ARP, summed across workers. ip4-glean / ip6-glean as above;
# arp-reply's "not local to subnet" rows are broadcast ARP VPP received
# and refused (normal, and large); its "ARP replies sent" over-counts.
vppctl show errors | grep -E 'glean|arp-reply'
# The real ARP/ND transmit and receive counts, per interface:
# "arp: ... tx:[reply:N ...]" is the replies VPP actually sent.
vppctl show ip neighbor-stats
# l2-flood counts EVERY packet entering the flood node, in both
# directions: mostly member broadcast/multicast delivered to the BVI,
# plus glean's broadcasts. Routed unicast floods every member port only
# for neighbours counted in packetframe_vpp_neighbours_flooded.
vppctl show errors | grep l2-flood
# The exported gauges.
grep -E 'packetframe_vpp_(glean|arp_replies)' /var/lib/node_exporter/textfile/packetframe.prom
```

Take two readings a minute apart and divide; the counters are
cumulative.

## v6-divert steering

On a fresh VPP the IPv6 half goes in after IPv4, once the IPv6 table is
in: see [a fresh VPP steers IPv4 first](#a-fresh-vpp-steers-ipv4-first-the-ipv6-half-follows-its-own-table).

The NIC cannot match an IPv6 **address** — every `ip6`/`tcp6`/`udp6`
rule naming one fails with AF error 710 (spike doc, gate 0b round 4).
What it can match, probed on the production kernel on 2026-09-26, is
the ethertype, the destination MAC, the outer VLAN id and TCP/UDP
(`tcp6`/`udp6` rules, with or without a port). It **cannot** match the
v6 next header: an `ip6 l4proto N` rule inserts, reads back as asked,
and matches every v6 frame (rig, 2026-09-27). That is enough for one
address-free policy: **TCP and UDP over IPv6 addressed to the router's
MAC, on a VLAN you name, goes to VPP.** On a customer VLAN that is the
customers' outbound traffic; on a transit or IX port it is inbound
traffic toward them. Either way the router's own IPv6 on that port
arrives on the same MAC, so it goes to VPP too — and VPP hands it back
to the kernel over the [hand-back path](#the-hand-back-path).

```
module vpp-offload
  v6 on
  port eth4 cores 1 steer on vlans 100,200 direction src v6-divert 100,200
  steer-keep6 udp 123
  steer-keep6 tcp 22
```

### What it diverts

Two rules per (listed VLAN × receive MAC), `tcp6` and `udp6` with no
port: destination MAC = one the router's L3 devices answer to on that
port (the same set the v4 rules are scoped to), outer VLAN id = the
listed VID (PCP and DEI ignored). Into the port's VF. `v6-divert
untagged` drops the VLAN term and is refused on any port that declares
VLANs, because the NIC has no untagged-only match — a rule without a
VLAN term matches every VLAN.

**ICMPv6 is never diverted**, and that is load-bearing, not a nicety.
Proven on the rig with real frames (2026-09-27): a port-less `tcp6`
drop scoped to the router MAC blocked TCP while echo, DNS and the
kernel's own re-resolution of a customer neighbour all passed; the
`udp6` twin blocked DNS and left TCP and echo alone.
Neighbour discovery runs both ways over unicast to the router MAC:
customers' NUD probes of their gateway, and — the one that would hurt
most — the NA a neighbour sends back to the **kernel's** own
solicitation. A diversion that took ICMPv6 would starve the kernel's
neighbour table on that VLAN, and with it every v6 packet the kernel
or the fast path forwards there. Echo to the router, PMTUD's Packet
Too Big, and every other ICMPv6 stay on the kernel path too. So do
other next headers (ESP, GRE, …) and fragments the parser does not
classify as TCP/UDP: they forward as they do today.

Four consequences to decide on before listing a VLAN:

- **The allowlist does not scope it.** Every v6 source on the VLAN rides
  VPP, allowlisted or not — the NIC cannot read the source address that
  would narrow it. The kernel's netfilter never sees that traffic (as
  with anything the fast-path takes), so v6 forward-path firewall policy
  for those VLANs no longer applies to it.
- **New sessions to the router are refused unless kept.** VPP hands the
  router's own traffic back to the kernel through a guard ACL that
  admits only replies (see [the guard](#the-hand-back-path)): replies to
  what the router opened work, a new inbound SSH/NTP/DHCPv6 session does
  not.
  Every service that must accept new inbound connections on a diverted
  VLAN or port needs a `steer-keep6`, so it never enters VPP at all. That
  is the w23 lesson in IPv6 form, refused on purpose instead of lost.
- **BGP never enters VPP.** It is a built-in keep in both directions —
  see the keeps below and the hop-limit note under the hand-back path.
- **VPP must carry v6** (`v6 on`; validation refuses `v6-divert`
  without it). The steer itself checks too, against the policy the
  running engine was BUILT with rather than the config flag: a target
  carrying a v6 diversion into a VPP started without v6 is refused whole,
  before the NIC is touched — v4 included, so the port is never half
  steered — and the row says why. Each VID must be a subinterface VPP has: in the
  port's `vlans` list (validation), or carried tagged by the kernel
  bridge on a `vlans all` trunk (checked when the rules are planned; an
  unreadable bridge refuses the plan).

### The keeps

Kernel-delivery rules (`ring_cookie` 0 — the PF; spread over its queues
by RSS, or on PF queue 0 where the driver declines RSS, see [the kernel
path for exempt traffic](#the-kernel-path-for-exempt-traffic)) at
**lower locations than every diversion** — lower location is higher
priority on this NIC — so they are matched first:

| Keep | Why |
| --- | --- |
| TCP 53, UDP 53 (`dst-port`) — built in | The router's resolver. |
| TCP 179 `dst-port` and `src-port` — built in | BGP, whichever end opened the session. eBGP to a directly connected peer arrives at hop limit 1 (255 under GTSM, which must arrive as 255); the hop VPP's hand-back costs would drop every segment. |
| `steer-keep6 <tcp\|udp> <port> [dst\|src\|both]` | Every other service that accepts NEW sessions: NTP 123, unicast DHCPv6 547, SSH, SNMP. `src` keeps replies to sessions the ROUTER opened when they must not take the hand-back hop. |

A `steer-keep6 tcp 53 …` (dst) or any `steer-keep6 tcp 179 …` restates a
built-in and is refused by validation.

There is **no ICMPv6 keep, and there must never be one**: on this NIC
it would be an `ip6 l4proto 58` rule, which matches every v6 frame and,
sitting above the diversions, would switch them all off without the
readback noticing. ICMPv6 needs no keep anyway — the diversions never
take it. TCP/UDP port keeps were proven port-specific on the rig
(2026-09-27: a `tcp6 dst-port 80` keep left TCP 443 diverted;
`dst-port 443` kept it).

They carry **protocol and port only** — no address, no MAC, no VLAN — so
they apply port-wide and also keep DNS and BGP toward **external**
hosts on the eBPF tier. That is intended: correct, and a
small slice. Two costs to know: they occupy MCAM slots only while some
port diverts v6 (a port with `steer-keep6` lines and no `v6-divert`
plans none), and on a port whose driver declines RSS keeps everything
they match lands on PF queue 0 — all of the port's DNS and BGP, every
VLAN. Where the driver takes RSS (the production firmware does) they
spread like any other kernel traffic.

### Budget

Per port, beside the v4 rules: 2 × (VLANs × receive MACs) diversions +
4 built-in keeps (TCP 53, UDP 53, TCP 179 dst, TCP 179 src) + one per
`steer-keep6` rule (`both` counts two). The example above on a port
with one receive MAC: 4 + 4 + 2 = 10 slots. The refusal text names
every term, and the whole port is refused — v4 and v6 — when the total
does not fit.

### The hand-back path

Whenever VPP carries v6 and the steering target diverts IPv6 on any
port, PacketFrame builds a way back into the kernel for the router's
own traffic:

- **A veth pair.** `pfpunt0` is the kernel's end: up, IPv6 on with only
  its link-local (`accept_ra 0`, `autoconf 0`, no router
  solicitations), no global address, MTU = the largest member port's.
  `pfpunt0-vpp` is VPP's end, opened by VPP as an af_packet host
  interface (`host-pfpunt0-vpp`, wearing that end's MAC); the kernel
  keeps IPv6 off on it. In VPP the interface gets ip6 (link-local only)
  with router advertisements suppressed, like every owned interface.
- **A /128 per router-owned address.** Every global-scope IPv6 address
  the host holds, on any interface but the veth — transit /127s and
  /64s, IX addresses, the customer gateway, a tunnel's /128 — becomes a
  /128 in VPP's IPv6 table via the kernel veth's link-local on
  `host-pfpunt0-vpp`, resolved by a static neighbour (VPP never
  solicits). Link-local addresses and addresses whose DAD failed are
  left out. The set follows the kernel live: an RTM_NEWADDR/DELADDR
  watch triggers a re-read within a tick, and a full re-read runs every
  5 minutes regardless. These routes are PacketFrame's own topology,
  never in the route ledger: adoption does not read them back as mirror
  routes, the resync diff does not withdraw them, verify does not sample
  them and the drift tripwire does not see them.
- **The guard, in VPP.** A stateless ACL (tag `packetframe-handback`)
  bound as `host-pfpunt0-vpp`'s **output** ACL, so it judges everything
  VPP sends the kernel. Per router-owned address `A` — the same set the
  /128s route, so nothing is handed back for any other destination
  (defence in depth: Linux has no per-interface IPv6 forwarding switch):
  1. permit TCP to `A` with **ACK** set, and
  2. permit TCP to `A` with **RST** set — together the classic stateless
     `established` test (the `established` keyword of Cisco and Juniper
     ACLs): every segment of a connection the router opened, SYN+ACK
     included;
  3. permit UDP to `A` **from source port 53 (DNS) or 123 (NTP)** to a
     destination port in the kernel's **ephemeral range**
     (`/proc/sys/net/ipv4/ip_local_port_range`, read at setup and on every
     check — it covers IPv6 sockets too): the classic stateless reply
     rule (`permit udp any eq domain any gt 1023`), one rule per source
     port — answers to the router's own resolver and time-sync queries;

  then deny everything. So a pure SYN — every new inbound TCP
  connection to the router over diverted IPv6 — is refused, and so are
  NULL, FIN-only and Xmas-style probes, and every other UDP datagram.
  Why it exists: what arrives on the veth bypasses the vendor's
  WAN_LOCAL rules, which key on the physical WAN ports. Why in VPP: the
  vendor controller flushes and rewrites the kernel's iptables on every
  config apply, so no kernel rule would stay put, while PacketFrame owns
  VPP outright. Consequences:
  - a service that must accept new sessions over a diverted port needs a
    `steer-keep6` (it then never enters VPP, and stays under the vendor's
    own firewall);
  - an overlay or VPN that relies on direct **inbound UDP over IPv6**
    through a diverted port (its listen port usually sits inside the
    ephemeral range) is refused and falls back — to its relays, or to
    IPv4 — unless its port is kept with `steer-keep6 udp <port>`;
  - the residual risk of a stateless rule: a datagram that SPOOFS source
    port 53 or 123 reaches a UDP listener inside the ephemeral range.
    The source-port list is a fixed constant, not a knob.

**What it needs from the box.** VPP's `af_packet_plugin.so` and
`acl_plugin.so` (the vpp-unifi build loads both by default; the
module's API handshake names `af_packet_create_v3` or `acl_add_replace`
if either is missing, whatever `v6` says), a readable
`/proc/sys/net/ipv4/ip_local_port_range`, and no foreign interface named
`pfpunt0` or `pfpunt0-vpp` — an existing one that is not PacketFrame's
veth pair is refused by name and left untouched. No kernel firewall rule
is added.

**The order is enforced.** The v6 half of steering — every v6 diversion
and keep — is held back until the path is whole: veth up, VPP's
interface up, the guard ACL exactly as rendered and bound, and a /128 in
VPP for every address the host holds. IPv4 steering never waits for it. On a port with IPv4 to
steer, IPv4 installs and the v6 half follows on its own once the path
is ready; a port that diverts only IPv6 refuses the steer (so the want
is kept) and the paced retry installs it once the path is ready. If the
path breaks while steered, the v6 half is taken out and IPv4 stays. A
`--keep-vpp` restart that inherits v6 rules from a daemon that was
steering v6 takes them out at the device attach if this daemon's path is
not ready then (IPv4 untouched); they come back with the adoption's
steer once the path is.

**Hop limit.** VPP decrements the hop limit of what it hands back.
Anything router-owned that arrives at hop limit 1 reaches the kernel at
0 and is dropped. eBGP to a directly connected peer is exactly that,
which is why BGP is a built-in keep. Single-hop BFD would be too — it is
not running on the fleet; add a `steer-keep6 udp 3784` before enabling
it on a diverted port. Nothing else router-owned is known to arrive at
hop limit 1.

**Lifetime.** Built on the first target that diverts IPv6 (at start, or
by the `packetframe reconfigure` that adds `v6-divert`), and kept until
the module stops or `packetframe detach --all`, both of which remove the
/128s, the guard ACL, the VPP host interface and the veth — `detach
--all` even when no state file is left, since the veth can outlive it. A
`--keep-vpp` restart leaves all of it in place, and the next daemon
re-verifies it rather than trusting it: it finds the host interface by
name (never a second socket on the veth), re-asserts its settings,
re-adds the neighbour only if VPP lacks it, reuses the guard ACL it
finds under its tag (rewriting it in place only if it differs), and
brings the /128s to the host's current addresses — counting a surviving
/128 only in exactly the shape it installs (one path, via
`host-pfpunt0-vpp`, to the kernel veth's link-local); any other shape is
replaced, or withdrawn if the host no longer holds the address. One side effect: the first `--keep-vpp`
restart after `v6-divert` is first enabled builds the interface on the
adopted VPP, which can change the FIB summary the preserved ledger is
checked against — that restart may take the dump path.

### Verifying on the box

```bash
# The rules the NIC holds. The diversions read "TCP over IPv6" / "UDP
# over IPv6" with no ports, the router MAC as the destination MAC and
# the VLAN, "Action: Direct to VF 0 queue 0"; the keeps "TCP over IPv6"
# / "UDP over IPv6" with a port and no MAC, "RSS Context ID: 0" (absent
# on a port whose driver declined RSS keeps) and "Action: Direct to
# queue 0" — four built-ins (TCP 53, UDP 53, TCP dst 179, TCP src 179) plus
# yours. No rule may read "Flow Type: Raw Ethernet" or name an L4
# protocol number. Every keep's location must be LOWER than every
# diversion's. Masks print complemented (ethtool shows ignored bits), as
# for the v4 rules.
ethtool -n eth4
```

```bash
# What the teardown will match the keeps against: the plan's v6 rules
# sit in `rules_v6` beside the v4 `rules`.
jq '.steer_plans[] | .[2].rules_v6' /var/lib/packetframe/state/vpp-offload.json
```

```bash
# The hand-back path, kernel side: a veth whose peer is pfpunt0-vpp,
# state UP, no global address; and the range the guard admits UDP to.
ip -d link show pfpunt0
ip -6 addr show dev pfpunt0
cat /proc/sys/net/ipv4/ip_local_port_range

# VPP side: the host interface up, a /128 for each of the router's
# global addresses via host-pfpunt0-vpp, the static neighbour, and the
# tx counter climbing as the router's own replies are handed back.
vppctl show interface host-pfpunt0-vpp
vppctl show ip6 fib 2001:db8:ffff::1/128
vppctl show ip6 neighbors host-pfpunt0-vpp

# The guard: one ACL tagged packetframe-handback — per address a TCP
# rule with "tcpflags 16 mask 16" (ACK), one with "tcpflags 4 mask 4"
# (RST), two UDP rules (sport 53, sport 123) with the ephemeral dport
# range, then one deny — bound as host-pfpunt0-vpp's OUTPUT ACL and
# nothing else.
vppctl show acl-plugin acl
vppctl show acl-plugin interface
```

`packetframe status` names the diverted ports and VLANs on the steering
row ("IPv6 on eth4 vlan 100,200"), read from the installed plan, and
has a `v6-handback` row: `N /128s handed back, P packets to the kernel`,
or Degraded with `IPv6 diversion held: …` and what is missing. The metrics add
`packetframe_vpp_handback_ready`, `packetframe_vpp_handback_routes` and
`packetframe_vpp_handback_tx_packets` (absent until sampled).

From a customer host on a diverted VLAN: ping the gateway's v6 address
and resolve a name through it (ICMPv6 is never diverted and DNS is
kept, so both must work); `ip -6 neigh` must show the gateway
`REACHABLE`, not `FAILED`; TCP and UDP to an external v6 destination
must work (VPP forwarding). On the router, `ip -6 neigh show dev <the
VLAN's bridge device>` must keep that customer `REACHABLE`/`STALE`
across a few minutes — `FAILED` means ICMPv6 is reaching VPP. From the
router itself, sessions it opens over IPv6 must keep working
(`curl -6` to an external host, a DNS lookup over TCP, the vendor's
cloud session) — they ride the hand-back path, and `vppctl show
interface host-pfpunt0-vpp`'s tx counter moves with them. BGP sessions
on diverted ports must stay Established. Then check the diversion is
real rather than shadowed: a new TCP session to a router port you did
**not** keep (say SSH without a keep) must fail — its SYN refused by the
guard ACL. If it succeeds, something
above the diversions matches all of TCP (safe, but the feature is off)
— or the guard is not in place, which the `v6-handback` row would say.

### What watches it, and what does not

The steering audit reads every v6 rule back like a v4 one: a keep or
diversion removed or altered out of band shows as `steering DEGRADED`,
and the readback compares every field that decides the match (the flow
type — TCP or UDP — MAC, VLAN id and mask, L4 port, the `FLOW_EXT` /
`FLOW_MAC_EXT` bits). A v6 half held back for the hand-back path is not
drift: the audit compares against what may be installed, and the
`v6-handback` row carries the reason. The hand-back path is re-checked
every 30 s and repaired when a part has gone or changed: the veth (its
ifindexes, both MACs and the MTU — a change re-asserts VPP's end: MTU,
neighbour, /128s re-pointed at the new link-local); the
guard ACL, read back with the ACL plugin's dumps and compared rule for
rule, in order, against what the current addresses and port range
render, and checked bound alone as the output ACL (any edit, a widened
range, an unbinding or a second ACL beside it counts as drift, and the
ACL is rewritten in place); VPP's interface
(one bound to a veth that no longer exists — wrong MAC, or no link — is
deleted and recreated, never adopted); and every /128 and the static
neighbour, read back from VPP. While a piece is being repaired the path
reads not ready, so the v6 half is held back. An address event whose
re-read fails holds it back too (the new address may have no /128 yet);
a failed periodic re-read with nothing heard keeps the last good address
set, so one flaky read does not churn the v6 rules.

The **exemption tripwire scans IPv6 too** while
any port carries `v6-divert`: a kernel v6 route VPP cannot take is an
`exempt-drift-v6` finding, counted on `packetframe_vpp_exempt_drift_v6`
(see [IPv6 findings](#ipv6-findings-exempt-drift-v6) for what it
reports and the remedies — there is no v6 exemption). The keeps are
what protect the router's own services; the tripwire does not judge
them. The source of VPP's own ICMPv6 errors is watched by the
`icmp6-source` row, below.

### ICMPv6 errors from VPP: `loopback-address6`

Diverted IPv6 is forwarded by VPP, so VPP is the hop that has to send
the ICMPv6 errors for it: **Time Exceeded** when the hop limit runs out
(every traceroute's hop at this router), **Packet Too Big** when a
packet is larger than the egress MTU (PMTUD — IPv6 routers never
fragment, so without it the sender never learns to shrink), and
**Destination Unreachable**. An error needs a global source address,
and with `v6 on` alone VPP's interfaces have only link-locals. VPP
v26.06 does not send the error from a link-local — it drops it
(`ip6-icmp-error` finds no source and counts `error message dropped`).
So without the directive, diverted IPv6 loses all three: the router's
hop reads `*` in a traceroute, and flows whose path MTU shrinks at VPP
black-hole their large packets.

```
module vpp-offload
  loopback-address 198.51.100.254/32
  loopback-address6 2001:db8:ffff::1
  v6 on
```

It puts one /128 on the same VPP loopback that holds `loopback-address`.
Every interface VPP owns — member VFs, dot1q subifs, BVIs — is already
unnumbered to that loopback, and VPP's unnumbered borrow covers both
families, so all of them source their errors from it. Each keeps its
own link-local for neighbour discovery and MLD.

**Picking the address.** Any /128 from global space you already announce
(so the errors pass uRPF and bogon filters on their way to the sender)
that **no host interface holds**. It does not need announcing on its
own: it only ever sources errors, nothing replies to it, and VPP never
answers for it on a wire (ICMPv6 is never diverted to VPP, so no
neighbour solicitation for it reaches VPP). Refused:

- anything outside global unicast (2000::/3): link-local, ULA
  (`fc00::/7` — not globally routable, so dropped as a bogon before it
  reaches the sender), multicast, `::`, `::1`. At config load.
- an address the kernel holds on any interface. At attach, and as a FAIL
  of `vpp.loopback6` in `packetframe feasibility`: VPP's loopback would
  answer for it too, so diverted TCP/UDP to it would end in VPP instead
  of the kernel.
- without `v6 on`, or on two lines. At config load.

Restart-only, on reload and on adoption. A `--keep-vpp` restart reads the
loopback's IPv6 addresses back rather than trusting them: a missing /128
is added (a previous daemon that died mid-attach), and any other IPv6
address on the loopback refuses the attach — VPP would source some errors
from it. Teardown needs nothing: the address lives only in VPP and goes
with it.

**What it does not do.** VPP routes the error from its own FIB, so the
sender must be reachable in VPP's IPv6 table. Diverted traffic comes
from customers on the diverted VLANs, and their subnets are the
router's connected subnets — which VPP leaves to the kernel
(kernel-delivered) unless a
[`local-route6`](#local-route6-a-customer-vlan-vpp-can-deliver-ipv6-to)
gives VPP an attached route onto that VLAN. Without one, errors to those
customers are sourced correctly and then dropped for want of a route.
The counters below tell the two apart.

`packetframe status` shows an `icmp6-source` row, **Degraded**, while any
port diverts IPv6 and VPP has no source (the directive unset); it is
absent otherwise. Degraded rather than informational because a lost
Packet Too Big is traffic silently lost, the class every other
`nominal` clause refuses. It pages nothing and gates no steering.

Verify on the box:

```bash
# loop0 holds the /128 (alongside loopback-address). No other interface
# holds a global v6 address.
vppctl show interface address
# The receive entry for it.
vppctl show ip6 fib 2001:db8:ffff::1/128
# The error node: "hop limit exceeded response sent" / "packet too big
# response sent" climb once errors are sourced; "error message dropped"
# climbing on its own means no source (or the rate limiter). Neither
# says the error was DELIVERED — a missing route back to the sender is
# counted further on, where VPP drops it.
vppctl show errors | grep -iE 'ip6-icmp-error|hop limit|too big|error message'
```

From a host whose IPv6 VPP forwards and can route back to (a customer on
a diverted VLAN that has a `local-route6`): `traceroute6 <external v6
host>` (UDP probes, which are diverted — `-I` ICMP probes are not) or
`mtr -6 --udp <host>`; the router's hop must show `2001:db8:ffff::1`, not
`*` and not a link-local.

### Rollback

```bash
# Drop `v6-divert` from the port line (or set the port `steer off`),
# then:
packetframe reconfigure
```

Hot, like any steering change: the reconcile removes the v6 diversions
and, with no port left diverting v6, the v6 keeps. `v6-divert` on a
`steer off` port is accepted and inert on purpose, so the one-token
rollback never needs a second edit. The hand-back path stays built (and
harmless: VPP is sent no IPv6 to hand back) until the module stops or
`packetframe detach --all`; to remove it by hand: `ip link del pfpunt0`
(the guard ACL and the host interface go with the VPP process, or by
`vppctl` if VPP is kept).
Turning `v6` itself off comes after (its own rules apply there).

**Before downgrading to a build without v6 steering, roll back first.**
An older build reads the state file (the v6 rules sit in a field it
ignores) and removes the v6 diversions by their VF cookie, but it cannot
recognise the v6 keeps: it disowns them, drops them from its ledger with
a warning, and leaves them in the MCAM — kernel-delivery rules, so
nothing is blackholed, but they hold slots. If that already happened:
`ethtool -n <iface>`, then `ethtool -N <iface> delete <loc>` for each
leftover IPv6 keep. An older build does not know the hand-back path
either: remove it by hand as above.

## Triage by symptom

### Steering silently went partial — the NIC holds less than the config asks for

**The module now detects this within 30 s and says so:**

```text
steering  DEGRADED — 1 rule(s) missing from the NIC, that traffic is on eBPF;
                     run: `packetframe reconfigure`
```

It found the drift by asking the NIC, not by inferring it. **Measured on
the shadow 2026-08-11**: `ethtool -N eth1 delete 12` against a steered,
adopted daemon was reported as `steering DEGRADED` within 20 s. Before
the audit existed the same deletion went unnoticed for two minutes with
`steering healthy` and no log line.

**The line names the remedy that fits the situation, and there are
four.** Note it never promises the command will succeed: steering
passes two gates — the lifecycle state, and whether the table is
complete enough to steer into — and `reconfigure` reports which one
stopped it. What the line is for is telling you when the command is the
wrong move entirely. `packetframe reconfigure` reconciles steering only
from `Ready` or `Steered`; during an adopted resync it is refused with
*"vpp-offload is AdoptedResyncing, not converged"*. That is not a rare
corner — a held deferral is exactly when this audit earns its keep, and
on a box with no completeness authority it can hold indefinitely. So in
that state the line points at the convergence instead:

```text
steering  DEGRADED — 1 rule(s) missing from the NIC, that traffic is on eBPF;
                     re-applied once a convergence verifies clean; nothing
                     to run until it converges
```

A reload that edits no steering input changes nothing here either, and
answers OK without asking the loop — except right after a failed
request, when the module no longer knows which target the loop holds;
that one goes to the loop and answers "not converged" like any other.

That closing part used to read *"`packetframe reconfigure` asks
immediately rather than waiting"* — which contradicted the paragraph
directly above it, and was wrong on every line it ever printed: the
only states that reach this arm are the ones that refuse steering
changes. It printed on the shadow for 23 hours under a held deferral,
and the reconfigure it named answered *"not converged"* (2026-08-12,
hardware). Fixed, with an invariant test derived from
`accepts_steering_changes()` rather than a list of states.

**Read that second sentence.** There are two ways the automatic path
declines. A verify that ends `VerifyIncomplete` — routes withheld or
unresolvable — parks in the staging state and emits no steer at all,
deliberately: diverting traffic into a FIB with known holes is what
that arm exists to prevent. And a steer that *is* emitted still meets
the completeness gate, which a stale or negative verdict refuses.

Either way the supervisor settles in `Ready` with the want remembered,
and **that is where the retry lives**: from `Ready`, and only where a
want was actually recorded, the module re-attempts the steer at most
every 30 s for as long as either gate refuses. So the drift does clear
itself once the blocker does — what the line will not promise is that
the blocker clears. If it is still there minutes later, read the
refusal: restore completeness (watch `fib-synced`), or find the
withheld and unresolvable counts in `packetframe status`. Running
`packetframe reconfigure` asks immediately instead of waiting out the
interval, and reports the reason if it is refused again.

The retry is **not** a way around the canary. It acts only where a want
was already recorded — a steer that was asked for and failed, an adopted
VPP that came with rules, a death while steered — never on `steer on`
alone, so a first attach still waits for a human.

Nothing is dropping meanwhile — the affected prefix is on the eBPF
tier, which is where it belongs.

**The exception is a stopped daemon, and it is the one that matters.**
If supervision has stopped — a teardown whose `unsteer` was refused,
say — the rules are still in the NIC, the VF is withheld, and *no
convergence is coming*. The line says so and points at cleanup:

```text
steering  DEGRADED — ... supervision stopped; once the daemon has exited, run
                     `packetframe detach --all`, or remove by hand:
                     `ethtool -N <iface> delete <loc>`
```

Take that one seriously: rules pointing at a VF whose VPP has been
killed are a blackhole, not a lost optimisation.

**A full `steer off` whose removal was refused reads differently**, and
as of the `SteerOutcome::NothingToSteer` fix it does repair itself:

```text
steering  DEGRADED — ... no port steers, so a clean convergence removes them;
                     now: `ethtool -N <iface> delete <loc>`, or `packetframe
                     detach --all` once this daemon has exited
```

`steer` is a reconcile, and a target with no port is a legitimate thing
to reconcile to: the stale-rule removal runs, the rules come out, and the
outcome lands as `Event::NothingToSteer` — which clears `steered` *and*
retires the want, so the module settles in `Ready` with `not steered
(steer off)`.

**Read the second sentence here too.** `Action::Steer` is what carries
that reconcile, and a convergence ending `VerifyIncomplete` parks in
`Ready` and emits none, so the leftover rules stay.

Whether anything then clears them by itself turns on one thing: whether
a *want* is still recorded. A death or wedge while those rules were
installed re-arms one, and from `Ready` the module's own retry
re-attempts the steer — which against a target with no port is exactly
this reconcile, so the rules come out within 30 s and
`NothingToSteer` retires the want. Neither gate holds it up, because
both describe a table traffic would be diverted *into* and this steer
diverts nothing. With no want recorded — a plain `steer off` whose
`unsteer` was refused and nothing since — there is nothing for the retry
to act on, and the repair waits for a convergence or for you.

Either way it is not a stuck state: `Ready` accepts `packetframe
reconfigure`, and with no port configured to steer that reconcile
removes the rules rather than reinstalling any. "Wait for the
convergence" is still the wrong instinct if the line is there once the
module reaches `Ready`.

It did not always. `steer` used to refuse an empty target outright,
before reaching that removal, because `Ok` had no way to say "nothing is
steered" and would have become `Event::Steered` — an offload reported as
carrying traffic it never saw. Meanwhile a refused `unsteer` leaves
`steered` true by design, a death while steered re-arms the want, and
`VerifyPassed` re-steers on the want: so every convergence re-entered the
same refusal and the rules diverted traffic forever, for a port the
operator had turned off.

Do not simply wait for the convergence, though. This line is also
reachable from `Backoff`, where the next one is however long the
exponential schedule says and VPP is not forwarding meanwhile — rules
pointing at a VF whose VPP is down are a blackhole. `detach` refuses
outright while a `packetframe run` daemon exists (it holds the bpf_link
FDs), so under a live module the `ethtool` deletion is the one that
works right now.

**Two directions, one count.** The rules the ledger names are read back
and compared field by field, so a deleted, replaced or narrowed rule is
drift. And the rules the *current* target asks for are checked for a
counterpart, so a rule that was never installed counts too — the shape a
restart produces when the allowlist grew while the daemon was down: the
state file names the old rules, they all read back clean, and the new
prefix has no rule anywhere. One-directional, that read Healthy for as
long as the adopted resync stayed deferred.

If the NIC will not answer the readback at all, that is reported too and
is NOT the same line:

```text
steering  DEGRADED — cannot verify steering: NIC readback failed (EIO: ...)
```

An audit that cannot read keeps its previous count — an unreadable NIC
is not a wrong one — but it must not present that count as current.
"Cannot check" and "checked, fine" are different answers.

The audit also reports the opposite complaint, and names it first:

```text
steering  DEGRADED — 2 stray rule(s) may still divert traffic this config does
                     not steer; `packetframe reconfigure` removes them by
                     ledger location; where it is refused, remove by hand:
                     `ethtool -n <iface>`, then `ethtool -N <iface> delete <loc>`
```

Two ways to arrive here: a port turned `steer off` whose reconcile has
not run, or an allowlist that lost a prefix while its rules stayed
installed. Both mean traffic is being diverted that nobody asked for —
the opposite complaint to the drift line above, and the fix points the
other way: these rules need REMOVING, not reinstalling.

**Do not wait this one out.** A missing rule is a lost optimisation —
its prefix is on the eBPF tier, which forwards. A stray rule is the
reverse: it is pushing traffic *into* VPP. `Supervisor::fail` unsteers
before it kills for exactly this reason ("until the MCAM rules are
gone, every steered packet is going to a VF nothing is servicing"), so
when that unsteer is refused the rules outlive the process and the
affected prefixes are **dropped**, not merely deoptimised. Exponential
backoff can postpone the next convergence indefinitely.

**Identify before deleting, and the VF alone will not identify.** The
line gives a count, never the locations, so `ethtool -n` is on the path
anyway — and after a restart the audit reports an occupied slot without
being able to prove it still holds *our* rule (`installed_as` is set
only by a successful steer in this process).

**Try `packetframe reconfigure` first.** `steer` removes what the
ledger holds and the target no longer wants, so it works from the
recorded locations rather than from your reading of `ethtool -n`, and
you identify nothing by eye. Hand-deletion is the fallback for the two
cases where it will not run: a stopped daemon, or no port configured to
steer (the health line says which).

**`reconfigure` will not delete a rule that is not ours; your own
`ethtool -N` will.** The delete ioctl addresses a **location**, not a
rule, so the module reads each location back first and deletes it only
when its `Action` names the VF this module owns. A slot that has been
taken over by an unrelated classifier rule is left alone, logged, and
dropped from the record — its traffic is not ours to break. Hand
deletion verifies nothing, which is why the identification table below
exists.

The ownership test removal applies is **narrower than the audit's, on
purpose**: the VF the rule targets, not the whole spec. The two answer
different questions. The audit asks *is this our rule*, and a wrong
answer costs a health line. Removal asks *will this still be steering
into the VF we are about to release*, and a wrong answer there is a
blackhole — so a rule pointing at our VF comes out even when nothing can
prove we installed it. What is protected is the rule pointing somewhere
else.

Note "the VF", not "the cookie": a `ring_cookie` is a VF *and* a queue
index within it, so `Direct to VF 0` and `Direct to VF 0 queue 3` are
different cookies naming the same VF. Both come out. If you are reading
a `warn` line, the cookie it prints is the raw value — the VF is its
bits 32-39, and `0` there means the PF rather than any VF of ours.

It is a check, not a lock. The read and the delete are two ioctls and
the ntuple table has no userspace-holdable lock — `ethtool -N` takes
none either — so a rule written into a slot in the gap between them can
still be deleted. Nothing available closes that: `ETHTOOL_SRXCLSRLDEL`
takes a location and no expected value. If you are pushing controller
config at a box while it tears steering down, expect to reconcile
afterwards rather than expecting the module to have won the race.

Two consequences worth knowing before you read a log:

- `unsteer` can return OK with rules still in the table. That is not
  the old "removal was skipped" bug — it means the locations the ledger
  claimed hold nothing of ours, so the VF is safe to hand back. The
  `warn` line names each location and the cookie it found.
- A location the NIC will not answer for (EIO, or a port that has gone
  admin-down) is a **failure**, not a removal. It stays on the record
  and the VF is withheld. Nothing is deleted on a guess.

If you must identify by hand, a rule is this module's when **all** of
these hold, not any one:

| field | what ours looks like |
|---|---|
| `Dest IP addr` / `Src IP addr` | a /24-ish prefix on one side, the other side `0.0.0.0 mask 255.255.255.255` |
| `Action` | `Direct to VF <n>`, the VF this module owns |
| `TOS` / `Protocol` / `L4 bytes` masks | all `0xff` / `0xffffffff` — ours constrain nothing else |

**The current `allow-prefix` list is NOT the test**, and this is the
trap: the commonest stray is a prefix you just *removed* from the
allowlist, whose rules are by definition absent from the config you are
holding. Check the config's previous revision (or your change diff) for
the prefix that was there an hour ago.

The action alone is not proof either: another rule can target the same
VF while matching different traffic, and a *narrowed* copy of one of
ours keeps the cookie. That is why the audit compares the whole spec
rather than the cookie, and why you should — you are answering "is this
ours", which is the audit's question, not removal's. Removal is content
to delete a rule aimed at our VF that it cannot otherwise identify;
you, deleting by hand while the VF stays bound, have no such excuse.

**A cleaner route for a removed prefix**, if the module is live and
accepting: put the prefix back, `reconfigure` so the module owns those
rules again, then remove it and `reconfigure` a second time. The stale
removal in `steer` takes them out properly, and nothing is identified
by eye.

```bash
ethtool -n eth1            # read the fields, compare against the table
ethtool -N eth1 delete 12  # only for locations you recognised
```

Deleting a location that turned out to hold somebody else's classifier
rule breaks its traffic, and unlike a wrong health line that is not
recoverable by reading. If you cannot recognise it, leave it and say so
in the incident notes — a stray rule that is not ours is not ours to
remove.

"May", not "is", and the wording is deliberate. Where the port was
turned off by a live `reconfigure` the audit still holds the outgoing
target and proves ownership field by field. After a *restart* that
dropped the port there is nothing left to check the readback against —
the state file records locations, not what they should contain — so all
that can be established is that the slot is occupied. `ethtool -n
<iface>` settles it.

That is the rollback lever not taking. A `steer off` whose reconcile was
refused (the completeness gate) or whose deletes failed leaves the ledger
naming rules on a port you asked to go quiet — and traffic keeps entering
VPP there. It is a different remedy from the drift line above: those
rules need REMOVING, not reinstalling.

And when both hold — drift was proven, then the NIC stopped answering —
the line says so, because a count read as current sends you to fix that
many rules and stop looking:

```text
steering  DEGRADED — 1 rule(s) missing from the NIC, that traffic is on eBPF;
                     run: `packetframe reconfigure`; counts are stale: NIC
                     readback failed (EIO: ...)
```

**Detection only — it does not repair**, deliberately: re-asserting rules from a
background audit would put a second, unsupervised installation path
beside `Action::Steer`, and the repair is one operator command.

Before that audit existed this went entirely unnoticed. Measured
2026-08-11: a rule deleted out of band (`ethtool -N eth1 delete 12`) was
still missing two minutes later, `steering healthy` throughout, not one
line in the log — nothing polled the NIC, and the only thing that
re-emits `Action::Steer` is `VerifyPassed`, which does not recur in
steady state.

What it costs: less than it sounds. Traffic for the stripped rule falls
back to the **eBPF tier**, which is exactly where it belongs — this is a
lost optimisation, not a lost packet. What you lose is the knowledge
that it happened.

**Detect** by comparing the two directly; they should match:

```bash
ethtool -n eth1 | grep -c '^Filter:'
grep -o '"steer_rules".*' /var/lib/packetframe/state/vpp-offload.json
```

**Repair** with a plain reconfigure — no config change, no lever
movement, no restart, no traffic impact:

```bash
packetframe reconfigure
```

That works because `steer` is a reconcile rather than an append: on a
port that is already steered it re-installs whatever the target says is
missing. (A reconfigure will *not* start steering a port that is
unsteered — that still needs the lever.) Verified 2026-08-11: 3 rules →
4, exit 0.

**Run it after every UniFi provisioning push while a port is steered**,
and check the count afterwards. The rules have been observed surviving
one provisioning push on a lab box on one firmware; survival across
firmware versions is untested, and nothing re-installs wiped rules
automatically — this reconfigure is the re-assert.

### A verified FIB is not a complete one

`fib-synced healthy — N routes, 64/64 probes matched on M` means the
probes matched what was installed when they
were drawn — M routes. It does **not** mean the table is whole.

Measured 2026-08-11 on a cold bring-up: `healthy` at **11.4 s with
110,724 routes** — about 10% of the table — with 64 probes passing,
because verify samples the ledger and the ledger was small. The full
table arrived by 61 s.

That is safe on its own, because a first attach never steers itself:
`steer on` in the config is a staging state until an operator moves the
lever. The exposure is the operator who moves it early.

Two gates close it, for two different gaps. The verdict's own gap — M
is what the probes were drawn from, and the table may since have grown
past it — is the [first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table):
once N outgrows M by more than ~11% the row turns `DEGRADED`, a first
steer is held, and verify re-runs over the table as it is once VPP has
caught up. That gate needs no authority. The mirror's gap — the table
the route source has delivered may itself be short of the real one — is
the completeness gate:

**`require-table-complete on` closes the mirror's gap**, and it is not
optional on a box with a completeness authority (bird's `birdc`, or
`integrity-authority frr`):

```
module vpp-offload
  require-table-complete on
```

With it, `steer` refuses while the authority does not attest the mirror,
reports why, and re-attempts itself — at most every 30 s — once the
mirror converges, so an early lever-move costs a wait rather than a lost
offload. Without it there is no completeness gate at all — the refusal
path is compiled out — and an early lever-move is held only until VPP
holds what the MIRROR holds and a verify covers that: a mirror that is
itself 10% loaded passes both. (The retry
itself does not depend on the gate — a steer the NIC refused is
re-attempted either way — but with no verdict to wait on, an early
lever-move steers into whatever is loaded at that instant.) `off` is
the documented opt-out for boxes with no authority to compare against
(`integrity-authority none`), not a default to leave alone.

### Steering came down by itself: VPP's table emptied

```
WARN VPP's FIB is empty while steered — every steered packet would be dropped there; taking steering down so the eBPF tier carries it
```

If every route drains out of VPP while a port is steered, the module
takes steering down on its own. The usual cause is an FRR session drop,
or the feed's nexthop going away. Steered packets would otherwise be
dropped inside VPP, while the eBPF tier hands the same traffic to the
kernel. `fib-synced` reads Unhealthy for the tick or two this takes,
then Degraded (`0 routes installed; route source empty, steer refused
until it refills`), and `steering` reads "intended but not in place".

**Steering comes back without anyone touching it.** The want is kept,
and the ordinary steer retry reinstalls the rules once the table has
refilled and every first-steer gate passes. An empty table is one of
those gates, so the retry can't steer back into the same empty table.

Before this, a verify that passed kept `fib-synced` Healthy for good.
Verify does not re-run in steady state, so on the lab rig
(2026-09-24) a drained feed read `healthy — 0 routes installed` with
the port steered and nothing logged. Only a completely empty table
triggers this, so ordinary churn cannot flap it. A partial drain is the
completeness authority's business, which gates the first steer.

### `packetframe status` disagrees with what you just did

`status` reads `module-health.json`, which the loader rewrites every
**5 s** — so it is a snapshot, and the header says how old:
`(pid N, Ms old)`. Read that age before believing a line that
contradicts something you just did.

**After a `reconfigure` it is not stale.** The SIGHUP handler refreshes
the health file *before* writing the acknowledgement marker the CLI
waits on, so by the time `packetframe reconfigure` returns, `status`
already reflects the change. That was not true before 2026-08-11: a
reconfigure returned OK and logged `steering UP`, `ethtool` showed the
rules installed, and `status` still read `steer off (staging state)`
from a five-second-old snapshot.

Two cases where the age still matters:

- **A rejected reload publishes nothing.** A config that fails to parse
  or validate returns without refreshing, so `status` keeps whatever it
  had until the next scheduled poll.
- **Changes the module makes on its own** — a verify completing, a
  process dying, steering torn down by trouble — land on the ordinary
  5 s cadence, because nothing is waiting on them.

Ground truth, when you need it rather than a snapshot: `ethtool -n
<iface>` for what the NIC holds, and the `steering UP:` / `steering
DOWN:` log lines for when it changed.

### `packetframe status` says STALE

The daemon is gone; VPP is not being supervised. Check whether VPP is
still running (`pgrep -a vpp`) and whether MCAM still points at its VF
(`ethtool -n <iface>`). If both are true, traffic is still being
forwarded by an unsupervised process — restart packetframe, which will
**adopt** it rather than restarting it.

### Hosts flap between two MACs for the gateway, or duplicate-address warnings appear

VPP's arp node answers requests targeting its loopback's address,
sourcing the receiving interface's MAC (the bridge's, on a BVI; the
member VF's on a plain port). If `loopback-address` is a **live kernel
address** — the gateway being the worst case — VPP and the kernel both
answer, hosts learn whichever replied last, and traffic oscillates
between two delivery paths. Measured on the primary (2026-08-14, w22):
loop0 held the br1337 gateway and VPP sent 105 competing replies in
27 minutes.

Attach now refuses a kernel-owned `loopback-address` outright. The fix
is one line: point it at an announced-but-unassigned host address in
the same prefix (outside any DHCP pool), then restart into it —
`loopback-address` is restart-only. Nothing else changes: ICMP/PMTUD
sourcing works from any routable address, and members unnumber to it
identically.

### Steered traffic reaches VPP and vanishes — `punt` climbing, no `ip4`, no tx

```bash
vppctl -s /run/packetframe/vpp/api.sock.cli show interface
```

The fingerprint: the steered member's `rx packets` climbing at traffic
rate, `punt` climbing with it, and no meaningful `ip4` or tx anywhere.
The frames are real and delivered — VPP is refusing them at
`ethernet-input`, before routing. Both causes have now been measured
on the primary, one window apart, and the counters tell them apart:

1. **Tagged ingress with no dot1q subif** — no subif rows in
   `show interface` at all, every frame punted against the parent.
   This is w20 (2026-08-14): 8.7M frames punted in two minutes, every
   health surface green, the steered prefixes' return path dead. Fix:
   unsteer (the lever, seconds), add `vlans <id>[,<id>...]` to the
   port line, restart into it (the list is restart-only), re-steer.
2. **Wrong answering MAC** — the subif's `rx packets` climbs at
   traffic rate (classification works) while `punt` accrues against
   the **parent** and the subif's `ip4` stays a rounding error. This
   is w21 (2026-08-14): 7.17M frames in 90 s, because the VF answered
   to eth4's own `…:ca` while hosts ARP their gateway and send to
   switch0's `…:c7`. On a bridge-member port the answering MAC must be
   the **bridge master's**, which `answering_mac` now derives from the
   sysfs `master` link; if this fingerprint appears anyway, compare
   `ip link show <bridge>` against what `show hardware` says the
   member answers to.

The user-visible symptom while this runs is total loss for the steered
flow class only — everything unsteered keeps working, which is what
distinguishes it from the coexistence squeeze (partial loss, all
classes).

### Steering is on but traffic is not arriving at VPP

Check the NIC's ledger against ours. Ours is
`vpp-offload.json:steer_rules`; the NIC's is `ethtool -n <iface>`. If
the NIC has no rules but we believe we are steering, the UniFi
controller has wiped classifier state — a provisioning push can do
this. Nothing re-asserts them automatically in steady state (verify does
not re-run there); a plain `packetframe reconfigure` while `Steered`
re-installs them.

If the NIC *has* the rules and traffic still is not arriving, suspect
`ring_cookie`. It must be `(vf + 1) << 32`; `ethtool`'s own `vf N`
keyword mis-encodes it on the rvu driver, so a rule installed by hand
with that keyword lands somewhere else. Gate 0a established this by
inserting both forms and reading back what the NIC stored.

### A bridge-member port goes dark right after attach — hosts behind the bridge unreachable, every status green

The shared-LMAC MCAM disable (found on the primary, w3–w8, 2026-08-13).
On rvu, the AF's channel-default MCAM entries (the promisc/multicast
catch-alls that make the KERNEL PF receive; `Installed by: PF0`,
`Forward to: PF1` in the debugfs dump) cover the whole LMAC, and
bringing the member VF up under VPP disables them. Fingerprint —
**both halves required**: hosts behind any bridge that port is a
member of become unreachable, including from the router itself, while
every host surface stays green (`ip link` still shows `PROMISC,UP`,
nothing in `packetframe status`, VPP, or the kernel log complains).
The authoritative check is the hardware table:
`grep -A12 'mcam entry: <n>' /sys/kernel/debug/octeontx2/npc/mcam_rules`
— the channel's default entries read `enabled: no`.

A frozen `ethtool -S <pf> | grep rx_drops` counter is **NOT** the
fingerprint on its own, and treating it as one will false-alarm every
healthy window. While VPP holds the member VF, `rx_drops` on the
kernel PF legitimately stops counting (w9 and w10, both with entries
enabled and traffic flowing perfectly): the flood the kernel used to
receive-and-drop diverts to the VF instead. It resumes when VPP
releases the VF. Deaf is *frozen counter AND unreachable hosts AND*
`enabled: no` *in the table* — the middle one is what pages.

The module handles this itself: it toggles `IFF_ALLMULTI` on each
member's kernel netdev (the "rx-mode kick" — look for `kernel rx-mode
re-asserted` in the attach log), which forces the PF driver to resend
its rx-mode and the AF to re-install its defaults. On an adopted VPP (a
keep-VPP restart) each port is kicked as soon as its re-asserted state
is in, before the next port, because that re-assert disables the
entries again just as a fresh port start does; kicked only at the end,
a bridge member stayed deaf through every later port and the IPv6
hand-back setup, over a second. A fresh VPP's ports are kicked once its
whole attach pass is done, not one by one: see [the kernel PF waits for
the attach pass](#the-kernel-pf-waits-for-the-attach-pass). Every member
is kicked again once any attach is done. The VPP-side `sw_interface_set_promisc` the attach also sends
does NOT re-enable them — only a PF-side event does; that was measured,
not assumed (w6: five kick cycles, ~1 s recovery each; w8: a stable
promisc-voting VPP went dark anyway).

If the attach log shows the kick **failing**, or the port went dark
later without an attach, apply it by hand and confirm the counter moves
again:

```sh
ip link set <port> allmulti on && ip link set <port> allmulti off
ethtool -S <port> | grep rx_drops   # twice, a second apart — must move
```

A port that re-breaks *without* a VPP restart in between is new
behaviour beyond this entry: capture the mcam_rules dump before and
after and treat it as an AF-level finding, not a packetframe one.

The complete evidence chain for the vendor report — the asymmetry,
the reproduction, the w5–w10 forensics index — lives in
`docs/vendor/rvu-af-channel-default-mcam.md`.

### A steer is refused with "VPP has not caught up with the route mirror" or "the last verify ran on N probe(s) against M routes"

The [first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table),
on a first steer or on a change that adds a port, prefix or direction to
ports already steered, or drops an exemption from one (those keep their
rules and their traffic on VPP meanwhile). The want is
remembered and, except after a mismatch, the steer lands on its own once
the hold clears; `packetframe reconfigure` re-asks at once but cannot
clear it faster. The same reason is on the `steering` row (`Held now
because …`, or `a steering change that diverts more traffic onto VPP is
held because …`).

- **"VPP has not caught up with the route mirror: B change(s) still at
  the route source and P queued for VPP"** — VPP is installing a reload
  the mirror already holds. Watch `packetframe_vpp_source_backlog` fall
  (or `packetframe status`, whose `fib-synced` row prints both numbers).
  If it does not fall, the drain is not keeping up or is failing: a
  `route-feed` row and `packetframe_vpp_drain_failing 1` say which. A
  trailing **"and K neighbour change(s), where caught up is none"** is a
  next hop resolved, lost or moved that VPP has not taken yet; it clears
  with the next drain that lands. A next hop merely cycling its NUD
  state with the same MAC is not counted here, and neighbour changes
  never hold the verify re-run, only the steer.
- **"the last attempt to apply route updates to VPP failed"** — the same,
  with the drain failing; see [`route-feed
  DEGRADED`](#route-feed-degraded--packetframe_vpp_drain_failing-1).
- **"the last verify ran on P probe(s) against M routes and N are
  installed now"** — the verdict was taken before the table loaded.
  Verify re-runs on its own about 10 s after VPP has caught up on routes
  and the table holds no unresolvable route, however recently it last
  re-ran; the event log records it as `verify_passed` with `rerun: true`
  and the `cause`, and the steer follows on the next retry. If it never
  re-runs, the table is not clean: `fib-synced` names the unresolvable
  routes. A journal warning `verify re-run could not reach VPP` means the
  re-run itself failed; the next one waits the usual 5 minutes
  (`retry_in_secs`) rather than retrying every 10 s against a VPP that is
  not answering.
- **"the last verify found VPP disagreeing with the route ledger"** —
  waiting does not clear it, it is never re-run, and the remembered want
  will not steer by itself. `fib-synced` reads UNHEALTHY with the verify
  summary. Restart the daemon (`systemctl restart packetframe`, or the
  `detach --keep-vpp` sequence): the stop will not preserve the
  disproved ledger, so the next start reads VPP's FIB and its resync
  corrects it before verifying. A port that was never steered then needs
  its lever moved again. On a box already steered that start is the
  read-back path: steered until the eBPF tier has loaded, then about
  three minutes unsteered on a full table while it dumps, diffs and
  verifies the FIB, then steered again — pick the window. Or replace
  VPP: `systemctl stop packetframe && packetframe detach --all &&
  systemctl start packetframe`.
- **"no verify has completed against this VPP"** — should not be
  reachable from `Ready`; capture `packetframe status` and the journal.

### A steer is refused with "the route mirror holds N of M routes"

The completeness gate. The routing daemon's initial dump has not
finished (or, under `integrity-authority frr`, a declared upstream has
not sent End-of-RIB on its current session), so the
mirror is short of the table and steering into it would blackhole
whatever has not arrived — and a steered miss is dropped, where an
unsteered one falls through to the kernel path.

**It retries on its own** — from `Ready`, at most every 30 s, for as
long as the want stands. The refusal leaves the want set and the module
re-asks the gate on its own tick, so the ordinary outcome is that the
dump finishes and the steer lands a few tens of seconds later with
nobody doing anything.

Read that as a bounded wait, not a guarantee. Until 2026-08-11 it was
not true at all: the only two things that emitted a steer were the
verify at the end of a convergence — which does not recur in steady
state — and an explicit `packetframe reconfigure`, so a lever move that
raced bird's dump left the offload down until a human asked again.
Three operator-facing texts said otherwise, and the retry that made
them true landed afterwards. On a daemon older than that date, the
manual path below is the only one.

Watch the two counts converge:

```bash
birdc show route count                              # bird box
vtysh -c 'show bgp ipv4 unicast statistics'         # FRR box (and ipv6)
packetframe status | grep -A6 'module health'
```

Once they agree the steer lands by itself within the interval;
`packetframe reconfigure` asks immediately if you would rather not wait
(and it reports the reason if the gate refuses again).

If it persists, the mirror is genuinely not keeping up and that is a
fast-path problem, not a steering one — check the integrity checker's
drift warnings in the log.

Refusals reading **"completeness is unknown"** or **"too old to act on"**
mean something different: no check has run, or the last one is over 15
minutes old. That is `birdc` failing, not the table being incomplete.

### `packetframe_vpp_routes{state="unresolvable"} > 0`

A route whose nexthop device this module cannot map. (Routes [waiting on
an exchange member](#routes-waiting-on-an-exchange-member-unresolvable-ix)
are counted on `state="ix_waiting"` instead, and are not this.) Steady state is
exactly zero — the live table has only two egress devices, no VLAN
nexthops, no tunnels — so any non-zero value means either a new egress
device appeared in the table or a member port is missing. Check the
`port` lines against every `dev` appearing as a FIB nexthop in bird.

**Read the names first.** Every surface that reports the count also
names up to five of the routes, then `+K more`: the `fib-synced` and
`fib-v6` rows (live), the verify summary (as of that verify, except its
IPv6 half's unresolvable and withheld counts and names, which are the
live table's whenever the summary is rendered, so `fib-synced` always
agrees with `fib-v6`), a refused first steer, and an `unresolvable_routes` event in
`packetframe events` whenever the set changes (at most once a minute;
`detail: none` once it empties). IPv6 routes an `unresolvable-accept6`
names are listed apart, as accepted, on each of those that carries v6
(`ipv6_accepted` in the event), and never take one of the five slots.
Each name reads

```
<prefix> via <nexthop> [dev <device>] (<why>)
```

where the device is the one the neighbour source reported, and the
reason is the mapping's own decision:

| Reason | Meaning | What to do |
|---|---|---|
| `no neighbour: the kernel has not resolved it` | nothing has reported a neighbour for the next hop | `ip neigh show <nexthop>`; on an IX, the snooper |
| `not a VPP port` | the neighbour is on a device that is not a member port | add the `port`, or the route is not VPP's to carry |
| `VLAN N on P, which is not a VPP port` / `VLAN N is not declared on port P` | a VLAN device over a non-member, or a vid missing from `port … vlans` | the `port` line |
| `bridge neighbour …` | the FDB has not placed it behind a member, or it is behind a non-member or a tagged VLAN with no BVI | see [bridge neighbours](#bridge-neighbours-placed-per-neighbour-from-the-fdb) |
| `… in no router subnet, and IPv6 has no steer-exempt` | a v6 route via the router outside its subnets and addresses; never left to the kernel (shape 3 is v4 only) | the feed, a `steer-keep6`, or dropping `v6-divert`; for your own announced aggregate with no kernel route, [`unresolvable-accept6`](#accepting-an-unresolvable-ipv6-route-unresolvable-accept6) |
| `router's own address, no VPP adjacency; …` | every next hop is the router, and none of the kernel-delivered shapes held. The rest of the reason says how the kernel answered for exactly that prefix: `kernel sends it out <dev>, which VPP can reach` (a transit route under `next-hop-self`: the feed is wrong; or a subnet the router was addressed on in the last few seconds, which clears by itself, see [kernel-delivered routes](#kernel-delivered-routes-the-routers-own-never-unresolvable)), `kernel route drops it` (a blackhole, unreachable or prohibit route: an aggregate the router originates; VPP would send its traffic down a less-specific route, so it is not left to the kernel), `no exact kernel route`, `kernel route unreadable`, `kernel FIB unreadable (…); not asked again this walk`, or `was not asked` (the per-walk lookup budget was spent). A trailing `router addresses unreadable (<error>)` means the 2-second address read is failing, so a subnet addressed since the last good read is not known yet | `ip route get <prefix-address> fibmatch` shows the same entry the module read; `ip -br addr` shows whether the router holds an address in the prefix |
| `reachable now; …` | the neighbour arrived after the route was classified | nothing: the neighbour's arrival hands every route through it back to the drain, and the count falls as fast as VPP installs them. A count that holds still under this reason is a fault worth reporting |

**A neighbour that resolves late is re-programmed, on every kind of
port.** Routes drained before their next hop's neighbour was known are
classified unresolvable; when the neighbour arrives (or comes back
after a loss, or turns up behind another interface) every route through
it is handed back to the drain and installs. Up to 0.6.1 only a bridge
neighbour's placement did that, so on a plain port the routes stayed
unresolvable until the route source changed each one. After the
2026-11-05 reboot of the reference gateway, 486,318 routes via a
transit whose neighbour arrived seconds late recovered at the pace of
the BGP replay's churn, and the first steer waited on them. A route VPP
already holds through the same paths (a neighbour re-learned after a
loss) is not re-sent: the hand-back costs a pass over the routes and
no VPP call for those.

`packetframe fib dump-v4 --unresolved` is **not** the place to look for
these. That lists routes whose next hop the fast path has not resolved;
a route whose next hop the kernel *has* resolved, on a device VPP does
not own, is resolved there and unresolvable here. And the router's own
connected and static routes show up there as `state=incomplete` (the
fast path labels those next hops `local`) while VPP counts them as
kernel-delivered.

This also **blocks the first steer** on an unsteered port, by design:
if the table cannot be installed, traffic must not be diverted into it.
A lever move refused on those grounds is remembered, and the steer goes
in on its own once the count reaches zero — so fix the mapping and
watch, rather than re-running `reconfigure` on a timer.

### `packetframe_vpp_routes{state="withheld"} > 0`

The table outgrew the heap VPP started with. `expected-routes` sizes
both the main heap and the stats segment, and VPP fixes both **at
start** — so this cannot be fixed by a reconfigure, and `reconfigure`
will refuse the change rather than apply a new ceiling to a VPP running
on the old segments. That refusal is not pedantry: applying it anyway is
the mid-resync OOM abort gate 0b found. Raise `expected-routes`, then
restart.

### `route-feed DEGRADED` / `packetframe_vpp_drain_failing 1`

The last attempt to push route updates into VPP did not land. The work is
**not lost** and is retried every tick — the offload is forwarding a table
that is behind bird, not a wrong one.

**Which queue holds it depends on where it failed, and the two are
different metrics.** The row itself prints both counts; do not read one of
them as the whole answer:

- Work that never reached VPP's FIB because the *drain* broke mid-batch is
  requeued in the engine's pending map → `packetframe_vpp_pending_ops`.
  `source_backlog` can sit at zero throughout.
- Work handed back to the route feed because a *neighbour* send failed
  before its batch's routes were applied → `packetframe_vpp_source_backlog`.

Read the reason on the row. Two shapes matter:

- **A transport error** (`socket closed`, `context mismatch`). The engine
  drops its connection and reconnects on the next tick; one of these in
  isolation is noise. Sustained, it is VPP not answering, and the wedge
  detector owns that. This is the `pending_ops` shape above — unless the
  socket broke on a neighbour message, in which case the batch went back
  to the feed *and* the affected adjacency is reconciled against a fresh
  `ip_neighbor_dump` before anything is re-sent, because a write whose
  reply never arrived may or may not have been applied.
- **`VPP refused the static neighbour for <nexthop> (retval …)`** — VPP
  rejected an adjacency. This one blocks the whole delta stream: routes
  through an unprogrammed adjacency install cleanly, verify cleanly and
  drop every packet, so nothing in the batch is applied until the
  adjacency is. Check that the nexthop's egress device is a configured
  `port` (or a declared VLAN over one) and that `ip neigh` still shows
  the nexthop with a real MAC.

While this is set on an **unsteered** port, the first steer is refused —
the missing prefixes are in none of the `unresolvable`/`withheld`/
`installing` counts, so those reading zero is not enough on its own. It
clears as soon as one update lands; look again rather than reconfiguring
anything.

### `packetframe_vpp_pending_ops` stays nonzero while the API answers

A refused IPv4 route or a path waiting for an interface index stays
pending. Other routes can still install. The first failure starts a
100 ms wait for the next retry round. A new interface mapping can wake
that round early, and a newer update for the same prefix replaces the
retry immediately. A drain that only requeues work leaves the resync
deadline running. Check the interface mappings and VPP's route errors
if the count never falls. IPv6 refusals still appear under `rejected`
on the `fib-v6` row.

### After a reboot: "state records VF … but no VF exists"

Builds before the earlier-boot check refused every attach after a
reboot. A reboot delivers SIGTERM, whose exit keeps
`vpp-offload.json` for adoption, and the reboot then removes
everything the file names: VFs, vfio bindings, the hugepage
reservation, the VPP process and the MCAM rules. The next attach
checked the recorded ports against VFs that no longer existed and
refused. The fast-path stayed up (the degrade path), but VPP stayed
down until someone ran `detach --all`.

The record now carries the `boot_id` it was written under. A record
from an earlier boot is logged (`state file is from an earlier boot`),
discarded, and acquisition starts fresh. Files written before the
field fall back to `vpp_boot_id`, which is present whenever a VPP was
running at shutdown. If neither side's boot is known, the adoption
checks still apply, and they refuse rather than guess. On an older
build, the remedy is the full sequence:

```bash
systemctl stop packetframe && packetframe detach --all && systemctl start packetframe
```

### Attach or `detach` refuses: "refusing …/vpp-offload.json: …"

`vpp-offload.json` decides what this root daemon acts on. It names the
VPP process an attach adopts and a teardown may SIGKILL, the VFs it
unbinds, the hugepage reservation it hands back and the MCAM rules it
deletes. It also holds the token the
[preserved route ledger](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger)
must match. So it is read only when no other account could have
written it or put it in place, and only up to 16 MiB. Both are judged
on the open file, before a byte of it is read:

- the file is a regular file owned by the daemon's uid (root) and not
  writable by group or others;
- so is `state-dir`, the directory holding it;
- every directory above `state-dir` is owned by root and is either not
  writable by group or others or sticky (as `/tmp` is), so nobody else
  can rename `state-dir` away and put another in its place;
- no component of the path is a symlink.

**A refusal is never read as "no file".** Attaching fresh over
resources the file records would acquire them twice, so the attach
fails instead. `packetframe detach --all` refuses too (it acts on
nothing it cannot vouch for), and so does the `--keep-vpp` preflight.
The directory is judged even when the file is absent: an account that
can write `state-dir` can delete the record. A **reload** is not
refused, because a reload that turns one port off still re-plans the
others and must stay a rollback lever. It plans without the record
and logs `state file unreadable; this reload plans steering without
reclaiming the module's own recorded rules`. A steer it plans can then
be refused for MCAM budget, because the module's own rules read as
occupied; that refusal comes from the file, not the allowlist.

The message names the check that failed. See what the path holds (the
default `state-dir` shown):

```bash
stat -c '%U:%G %a %F %n' / /var /var/lib /var/lib/packetframe /var/lib/packetframe/state /var/lib/packetframe/state/vpp-offload.json
```

If the file is there, check it is the daemon's before trusting it
again: its `vpp_pid` is the running VPP, and its `vf_pci` addresses are
the VFs bound to `vfio-pci`.

```bash
jq '{vpp_pid, ports: [.ports[] | {iface, vf_pci}], steer_rules}' /var/lib/packetframe/state/vpp-offload.json
```

```bash
pgrep -a vpp
```

```bash
ls -l /sys/class/net/eth4/device/virtfn0 /sys/bus/pci/drivers/vfio-pci/
```

Then make it and `state-dir` root-owned and closed to group and
others, and retry:

```bash
chown root:root /var/lib/packetframe/state /var/lib/packetframe/state/vpp-offload.json
```

```bash
chmod 755 /var/lib/packetframe/state && chmod 600 /var/lib/packetframe/state/vpp-offload.json
```

A directory above `state-dir` that the message names gets the same
`chown root:root` and `chmod go-w`. A symlinked `state-dir` cannot be
made acceptable: point `state-dir` at the real path. If the record is
not the daemon's, or you cannot tell, handle it as the oversized file
below.

**"past the 16777216-byte bound".** A real file is a few KB, and the
widest the module could write is ~12 MB (64 ports, the most a config
may declare, each with a full rule table), so this one was not written
by it whole (a sparse or corrupt file). Treat it as a torn file: check
that nothing it could record is live (`pgrep -a vpp`, `ethtool -n
<port>` for rules steering into a VF, `sriov_numvfs` under each
port's `device/` for VFs), release by hand whatever is, then remove
the file.

### VPP is gone after `systemctl stop`, but its steering rules are not

On builds whose unit has `KillMode=mixed`, every stop kills VPP. Look
for this in the journal (on builds with the preserved route ledger the
first line reads `preserved VPP's route ledger for the next daemon` or
`VPP's route ledger was not preserved` instead):

```
packetframe: vpp-offload supervision dropped without stop(); VPP is left running and adoptable
systemd: packetframe.service: Killing process <pid> (vpp_main) with signal SIGKILL.
```

VPP runs in the unit's cgroup, and `mixed` makes systemd SIGKILL
whatever is left there once the daemon exits, so preserve-on-exit never
worked under systemd. Anything steered at that moment keeps its MCAM
rules while the VF behind them is dead, so that traffic is dropped
until `packetframe detach --all` removes the rules. After a crash,
systemd's start limit gives up and nothing removes them. Check with:

```bash
grep KillMode /lib/systemd/system/packetframe.service
```

The unit now ships `KillMode=process`, so VPP outlives the daemon as
designed. The documented teardown (`systemctl stop packetframe &&
packetframe detach --all`) removes steering before it terminates VPP,
so it no longer opens a window where traffic goes nowhere. After
installing a new deb, run `systemctl daemon-reload`, or the old mode
stays in effect.

The unit also sets `LogsDirectory=packetframe`. VPP logs to
`/var/log/packetframe/vpp.log` and does not create the directory, so
on a box without it, VPP ran with no log at all.

### The offload restarts repeatedly

**Two places carry the reason; read both.** `packetframe status` holds
it on the **`last-tick`** row — sticky, retained across the empty
backoff ticks that follow a failure, so a slow poll cannot miss it. Do
not grep status for only the subsystem names you expect: the 2026-08-13
primary incident was diagnosed blind because the status reads filtered
out exactly this row, and the reason died with the daemon. The
**journal** now carries it permanently: every teardown logs
`supervisor ordered VPP teardown` (WARN, with the triggering event and
the state transition) and every failed step logs
`supervised action failed` (WARN, with the action and its error) —
`journalctl -u packetframe | grep -E "teardown|action failed"`
reconstructs a loop after the fact. The counter of failures is not the
reason.

If the reason mentions a CRC or version mismatch, supervision has
*ended* rather than looping: the binary API is permanently incompatible
and no retry can fix it. The installed VPP is not the pinned one.

If the box itself is degraded while the loop runs — climbing load,
sluggish ssh, `birdc` timeouts in the fast-path integrity row — check
NIC queue IRQ affinity against the VPP cores first (see
[IRQ affinity before attach](#irq-affinity-before-attach)); on builds
carrying the check, attach refuses this shape before it can start.

A socket timeout (`Resource temporarily unavailable`) or `binary API is
not connected` during attach, resync or verify no longer restarts
anything on current builds. The section after next covers it. If a loop
like that still shows `event=ConvergenceFailed`, the step was
*refused*, and the error text says by what.

### VPP died of a signal: its output and its core

A `vpp_teardown` with `cause: ProcessExited { status: None }` is a VPP
killed by a signal: it has no exit code. Both the journal warning and a
`vpp_killed` event carry:

- `signal`: the signal it died of;
- `vpp_signal`: the fault VPP's own handler caught;
- `core_dumped`: whether a core was dumped;
- `pid`;
- `output`: its output file.

```
VPP died of a signal; vpp_signal is the fault its own handler caught ...   signal=SIGABRT vpp_signal=SIGSEGV core_dumped=true output=/<state-dir>/vpp-diag/vpp-1793851726.log
```

**Read `vpp_signal`, not `signal`, for the cause.** VPP catches SIGSEGV,
SIGBUS, SIGILL, SIGFPE and the rest, logs `received signal <NAME>, PC …`,
and exits through `abort()`. So `signal` is SIGABRT for every VPP fault.
`vpp_signal` is read back from the last such line in the output file:

| `signal` | `vpp_signal` | Meaning |
|---|---|---|
| `SIGABRT` | `SIGSEGV`, `SIGBUS`, … | A fault: VPP's handler caught it. |
| `SIGABRT` | `SIGABRT` | A panic or a failed assertion (`clib_panic`, `os_panic`, `ASSERT`). |
| `SIGKILL`, `SIGTERM` | `none` | A kill from outside: the OOM killer, the supervisor, an operator. |
| any | `none` | No output file to read. In that case `output` reads `none (no diagnostics directory)`. |

**Where the output goes.** At attach the daemon checks
`<state-dir>/vpp-diag/` and, if it trusts it, uses it:

- each VPP's stdout and stderr go to `vpp-<unix seconds>.log` there, one file per start;
- the rendered `unix` stanza gets `runtime-dir <state-dir>/vpp-diag` and `coredump-size unlimited`.

`state-dir` survives a reboot. The journal on a UniFi gateway does not,
and it rotates within minutes under boot load.

After each successful spawn the daemon keeps the newest five output
files and the newest two `core*` files, and removes older ones. A spawn
that fails leaves no file. The directory is 0700 and the files are 0600.
VPP's own runtime files live there too, `stats.sock` among them;
nothing in PacketFrame reads that socket.

**When it is not used.** The directory is used only on a path no other
account can change:

- every directory from `/` down to it is owned by root;
- none of them is writable by group or others, except a sticky directory whose entry under it is root's.

Otherwise the journal says `VPP's diagnostics directory is not one this
daemon can trust`, and VPP runs as before 0.6.2: its runtime directory
is `/run/vpp`, its output goes nowhere, and it has no core limit of its
own. A `state-dir` with a space in it is refused too, because VPP reads
`runtime-dir` as one word.

**What to read:**

- **Read the output file first.** VPP prints a panic, a failed assertion
  or an allocation failure (`clib_panic`, `os_panic`, out of memory) to
  stderr before it aborts, so the last lines of the file usually say
  why. Its fatal-signal handler's `received signal …, PC …` line and
  backtrace (`#0 0x… <function> + 0x…`) are in the file too: VPP opens
  syslog with `LOG_PERROR`, which copies them to stderr.
- **The core.** `coredump-size unlimited` raises VPP's own core limit; a
  service's is usually 0.
  - **Size.** The spawn sets VPP's `coredump_filter` to `0x13`, which
    leaves hugetlb memory out of the core. VPP's heap lives on hugepages,
    and the kernel's default filter (`0x33`) would include it, so the
    core is hundreds of megabytes with every thread's stack rather than
    gigabytes. `full-coredump` is never rendered: it would put the
    hugepage heap back. To check a running VPP's filter:
    `cat /proc/$(pidof vpp)/coredump_filter` should print `00000013`.
  - **Where it lands.** That is the kernel's choice:
    `cat /proc/sys/kernel/core_pattern`.
    - A relative pattern (`core`, `core.%p`) puts the core in
      `vpp-diag/`, which is VPP's working directory. The pruning keeps
      two.
    - A piped pattern (`|/usr/lib/systemd/systemd-coredump …`) hands it
      to that program instead.
  - **How to read it.** Use the VPP build's binary and libraries:
    `gdb /usr/bin/vpp <core>`, then `thread apply all bt`.
- VPP's own log is unchanged, at `/var/log/packetframe/vpp.log`.

Up to 0.6.1:

- stdout and stderr went to `/dev/null`;
- no core could be written;
- the reaper did not report the signal.

A fresh VPP died twice with SIGABRT while syncing under boot load, on
2026-10-30 and on 2026-11-05. Both times, `status: None` was all it left.

### A teardown with `cause=Wedged`

The wedge detector decided VPP had stopped answering its binary API:
silent past the budget, which is **1.5 s while steered** and 10 s for an
unsteered convergence. Silent means it answered *nothing*: no ping, and
no reply to anything else the module sent, such as a route batch or a
verify probe. A VPP that keeps answering a long route burst is busy,
not wedged, however late a ping queued behind that burst comes back.
On a steered gateway a teardown is expensive. Traffic
returns to the eBPF tier, and the fresh VPP is not steered again until
its table has reloaded and verified. The journal line just before the
teardown gives the evidence, and the `vpp_teardown` event carries the
same fields:

```
WARN VPP's binary API stayed silent past the wedge budget; calling it wedged. ... silent_ms=2004 counted_ms=2004 budget_ms=1500 steered=true unanswered_probes=2 last_probe_error="socket I/O: Resource temporarily unavailable (os error 11)" vpp_wait_ms=1998 loop_gap_ms=48 stalls_excused=0
```

How to read it:

- **`vpp_wait_ms` close to `counted_ms`.** VPP kept the loop waiting.
  The thread that answers the API is VPP's main thread, which is not
  the thread that forwards. The workers may have been forwarding
  throughout, and this detector cannot see them. Look on VPP's side for
  what held the main thread (`/var/log/packetframe/vpp.log`,
  `vppctl show log`). The module's own work is the first suspect. Each
  next hop that loses and regains resolution costs a neighbour delete
  and a neighbour add, and in VPP each of those walks every route that
  resolves through the adjacency, on the main thread and under the
  worker barrier. A bridge next hop that comes back also re-sends every
  route through it. Look for `nexthop lost resolution` and `nexthop
  re-resolved` in the journal around the time, and for
  `packetframe_vpp_pending_ops` climbing. A plugin following the
  kernel's routing table is not a candidate: VPP's `linux_cp` and
  `linux_nl` plugins ship disabled by default and are not loaded on the
  reference build (`vppctl show plugins`).
- **`last_probe_error`.** `Resource temporarily unavailable` means a
  request hit its socket deadline. `reconnect refused: …` means VPP's
  socket would not take a connection or finish the handshake within
  500 ms. `did not accept the connection` means VPP stopped draining
  its socket's backlog.
- **`loop_gap_ms` large and `vpp_wait_ms` small.** The supervision loop
  itself was away: blocked in the kernel, or not scheduled. Such a
  stall is excused (below), so a wedge with this shape had VPP silent
  for a full budget after the loop came back as well.
  `stalls_excused` counts the stalls in that silence.

**A stall of the loop is not VPP's silence.** The loop that pings VPP
also makes kernel calls that wait on `rtnl_lock`: the steering audit's
ethtool ioctls and the hand-back path's netlink reads. When the kernel
holds that lock, the loop sends no pings. On a production gateway, a
bridge going down with a full table appears to have held it for about
40 s. Those 40 s used to count as VPP's silence, so one unanswered
probe after the loop resumed was enough to tear down a steered VPP.
Now a pass that arrives more than the budget after the previous one
restarts the measurement. Time spent waiting on VPP's own
socket does not count toward the gap. The journal says when this
happens:

```
WARN the supervision loop was away longer than the wedge budget, and not waiting on VPP — a stall of this host or of PacketFrame itself. ... loop_gap_ms=40112 budget_ms=1500 steered=true silent_ms=40112
```

From there VPP is called wedged only if it stays silent for the full
budget across fresh probes. For a VPP that really hung, that is at
most 2 s after the loop resumes: the usual bound, measured from the
resume. A broken connection is not counted as silence either. If
something else dropped the socket in the meantime, such as the
error-counter read in the status publish, the probe reconnects
first. A socket the drain loses on the same pass is reconnected at the
start of the next pass, one ping interval into the budget. Two limits
stop this from hiding a dead VPP:

- Time the loop spends blocked on VPP's socket is never excused. A
  hung VPP holds every probe for the full deadline, and that wait is
  the evidence. A reconnect counts the same way. It gives up after
  500 ms, the socket's own connect included, so a VPP that stopped
  accepting connections cannot park the loop inside one.
- Once VPP has missed more probes than the budget tolerates as jitter
  (two, while steered), a later stall no longer erases them. The
  journal then says `VPP had already left more probes unanswered than
  jitter explains`.

A VPP that exits is caught by its pidfd whatever the loop is doing.

### `binary API lost; VPP is not torn down for this` during a convergence

A convergence step (attach, resync start, a resync drain, or verify)
lost the binary API. Either a reply took longer than the socket
deadline, which is `EAGAIN` on the API socket, or the socket closed.
VPP is held as it is and the step is resumed on the same process. It
is not killed, steering is not touched, and no failure is counted.
The journal shows:

```
WARN supervised action failed action=AttachDevices error=socket I/O: Resource temporarily unavailable (os error 11) (binary API lost; VPP is not torn down for this — ...)
WARN convergence step lost the binary API; holding VPP rather than tearing it down — ... step=Attach attempt=1 retry_in=500ms
INFO binary API answering again; resuming the interrupted convergence step
```

A drain that loses the API mid-resync logs `resync drain lost the
binary API; reconnecting, and resuming the drain on the same VPP once
it answers a ping` instead. Those ops were requeued, so the retry is
idempotent. It waits for the same backoff and post-loss ping as a
resumed step, so a persistently starved VPP is not sent a full batch
on every tick.

**Why.** On a CPU-starved host (softirq around 60% during a daemon
restart), an adopted VPP's route dump hit its socket deadline. The
`EAGAIN` was treated as a failed pipeline, and the supervisor killed
the adopted VPP. It then killed three fresh spawns whose attach timed
out the same way, and the fourth re-converged about 1.09M routes from
nothing. VPP was slow, not dead. A teardown is the most expensive
recovery there is. On a steered adoptee it is also a dangerous one:
steering has to come down first, and a respawn restarts the octeon port.

**What resumes it.** The daemon reconnects, and the step is re-issued
only after VPP has answered a ping sent *after* the loss. Reconnecting
alone proves nothing about VPP's main thread. Resumes back off from
500 ms, doubling to an 8 s ceiling. The resume restarts from the
earliest step that did not finish. An attach that lost the API is
re-run together with the resync queued behind it, and nothing is
drained until the attach completes.

**What still tears it down.** The same evidence as always:

- the process exits (pidfd);
- VPP stays silent past the wedge budget: **1.5 s while steered**,
  which is the published bound and applies to a steered adoptee
  exactly as before, or 10 s for an unsteered convergence. It is
  measured while the supervision loop is running; see [A teardown with
  `cause=Wedged`](#a-teardown-with-causewedged);
- the convergence deadline runs out — 120 s on a small table, scaled
  up to 600 s on a big one (see [What a keep-vpp restart costs
  now](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger)).
  An interruption never extends it, so a step that keeps losing the API
  while VPP answers pings ends there;
- a *refusal* (VPP answered and said no) is `ConvergenceFailed` at
  once, as before.

**A fresh VPP whose `dev_attach` had already landed** refuses the
resumed `dev_attach`. That refusal is an ordinary `ConvergenceFailed`,
so the fresh case ends where it did before, a few seconds later. An
adopted VPP reuses its recorded interfaces and resumes cleanly.

**The socket deadline during attach now matches the detector.** An
unsteered attach and the adoption's route dump used to run under the
steady 1.5 s deadline, while the wedge detector allowed 10 s for the
same moment. That mismatch is how the dump above timed out: it streams
for about 7 s at the reference table. Both now get the convergence
budget. So a `stop` issued during an unsteered convergence can wait up
to 10 s for a blocked request, the same as during a resync drain.

### A steer or unsteer that "cannot be confirmed"

Both directions refuse rather than guess. `Ok` from unsteer is what
releases the VF, so a removal that could not be confirmed keeps the VF
withheld and keeps every later teardown trying.

Where you see it is `detach`, not `status`: the teardown returns
`teardown did not complete; VF/hugepage resources are still held`, and
retries keep returning it until the removal is confirmed. That is the
module declining to unbind a VF that MCAM may still target, which is the
correct choice — a leaked VF is a line in the state file and a reboot's
inconvenience; unbinding under live DMA is memory corruption.

## Numbers: measured vs published-on-faith

Be precise about this when reasoning about an incident.

**Measured, on the shadow:**

| number | value | conditions |
|---|---|---|
| Full v4 table convergence | **40.32 s** (budget ≤ 60 s) | 1,053,360 prefixes, drain 38.42 s at 27,418 routes/s, verify PASS. 2026-08-03, **one VF, fresh attach**. |
| Main heap | 463 B/route over a 337.86 MiB floor | gate 0b item 10 |
| Stats segment | 97 B/route | **at two threads** — counter vectors are per-thread, so every per-route figure is a two-thread figure |
| Live table | 1,053,360 v4 (1,301,000 v4+v6) | 2026-08-02 |
| Nexthop spread | eth3 1,248,508 / eth2 52,492 | the full-table decision rests on this |
| ntuple `loc` space | **16 per port** (0..=15) at the driver default; up to 256 with `steer-capacity` | measured on the shadow's eth1 2026-08-05, by insert-and-read-back; the default is the driver's `mcam_count`, raised and re-measured on the rig 2026-09-24 (`loc 40` refused at 16, accepted at 256). |
| NPC MCAM block | 2048 entries, ~1689 free, 31 allocated per PF | from `npc/mcam_info`. **This is not the `loc` space** and must never be used to size one — doing so is what produced `base: 1024`, an out-of-range slot that failed the first steer this module ever attempted. |
| First steer | **4 rules installed and readback-verified** | 2026-08-06, shadow eth1, locs 15/14/13/12, src+dst × 2 prefixes → VF 0. Installation only: eth1 carries the interconnect, so zero packets match. |
| Steered-idle soak | **5 h 17 m**, rules intact, no restarts | 2026-08-06 overnight. Proves nothing wiped them. Survival of one UniFi provisioning push was observed later, on a lab box on one firmware; untested across firmware. |
| keep-vpp restart with a preserved ledger | **zero unsteered time, no dump**; external probe through VPP lost 1/420 (fast-path's link bounce) | reference router, first 2026-09-27 at ~1.09M routes, repeated at IPv4+IPv6 ~1.34M with the hand-back path. The fallback (no preserved ledger) measured ~3 min unsteered. |
| Softirq with no bypass (before PacketFrame) | si **~74%** | reference deployment, April 2026: every forwarded packet on the kernel's conntrack + iptables path, full tables, 2–3 Gbps forwarded, `si` across all ksoftirqd threads. The same box reached 90–100% total CPU and locked up at ~4 Gbps. |
| Softirq with the PacketFrame FIB empty | si **71%** | reference deployment, 2026-09-11, box-wide `si` from `top` after a reboot: until the FIB converged every flow fell back to the kernel path, so this is the no-bypass figure again. Load 27. Every empty-FIB window costs this. |
| Softirq, eBPF fast-path only (before VPP) | si **31–62%** | reference deployment, 2026-09-26, box-wide `si` from `top`, off-peak, immediately before the first production steer. |
| Softirq, IPv4 steered into VPP at launch | si **11–19%** | reference deployment, 2026-09-26, box-wide `si` from `top`, off-peak, same window as the row above: four ports, both directions. |
| Softirq, IPv4 steered, IPv6 still on the eBPF tier | si **~15.7%** | reference deployment, 2026-09-27/28, box-wide `si` from `top`, off-peak. The baseline the four rows below are read against. |
| Softirq after `v6-divert` on the customer VLAN only | si **~6–8%** | reference deployment, 2026-09-27/28, box-wide `si` from `top`, off-peak. |
| Softirq after `v6-divert` on all upstream VLANs plus untagged transit | si **~2.2–2.7%** | reference deployment, 2026-09-27/28, box-wide `si` from `top`, off-peak. |
| Softirq, overnight steady state (IPv4 and IPv6 steered) | si **~0.8%** | reference deployment, 2026-09-27/28, box-wide `si` from `top`, off-peak. |
| Softirq after the 0.5.0 RC keep-vpp restart | si **~1.0%** | reference deployment, 2026-09-27/28, box-wide `si` from `top`, off-peak. The CHANGELOG's 0.5.0 highlight is read from this block: no bypass ~74%, eBPF only 31–62%, IPv4 in VPP 11–19%, IPv6 in as well ~1%. **No peak-hour reading exists with IPv4 and IPv6 both in VPP**; every figure after the launch rows is off-peak. |
| Drill (a) kill -9 under load | teardown **325 ms**, recovery **40.7 s** | 2026-08-08, 500 pps constant-rate flow. The 50 ms teardown target was missed and is documented as a bound; recovery ≤ 90 s holds with margin. |
| Drill (b) route change while down | **PASS** | the changed route was present in VPP before steering resumed. |
| Drill (c) SIGSTOP wedge | detected in **1.81 s** (target ≤ 2 s) | 2026-08-08, ping-interval-bounded as designed. |
| Drill (d) daemon death | **120,000/120,000 frames, zero loss** | 2026-08-08. The dataplane forwards independently of the daemon. |
| Drill (d) restart over a steered VPP | **150,000/150,000 frames, worst gap 0.109 s** | 2026-08-09 (d12). Full cycle inside the window: adopt → defer → unsteer at +40 s → FIB dump against an idle VPP (~7 s of frozen workers, felt by nobody) → diff (2.5 h of churn reconciled) → verify → re-steer at +78 s. The 5.4 s outage of the pre-#151 design is gone. |
| PMTUD through a steered path | **PASS** | frag-needed, mtu 1300, sourced from 169.254.254.3, ×5. Gate 0b item 7 closed. |
| Steered packets reaching VPP | **PASS** | gate 0b item 1 closed 2026-08-07: allowlisted frames counted on octeon0/0, non-allowlisted stayed on the kernel path. |
| Restart health window | Degraded ~40–80 s | see the note below — the deferral and reconcile are visible by design. |
| `detach --all` | **2.814 s** with one VF; **4.91 s** with two | One VF: 2026-08-11 shadow, a live VPP holding 1.05M routes. Breakdown: pins removed in 1 ms, then 2.80 s terminating VPP + rebinding the VF + restoring hugepages. Two VFs: the dev rig's D7 run, two steered VFs, timed as `systemctl stop packetframe && packetframe detach --all`. Both miss the published <1 s. **More than two VFs is not measured**: the reference router runs four, and anything said about its teardown time is an extrapolation from these two points, not a measurement. |
| Interconnect blip during `detach --all` | **none** | same run, 5 Hz ping from the primary across the teardown: zero gaps >0.5 s, one 30 ms spike. Writing `sriov_numvfs=0` does not disturb the PF link. |
| `ip_route_dump` at adoption | **7.04 s** for 1,054,548 routes | 2026-08-11, timed directly rather than inferred from a traffic gap. This is the barrier-sync freeze §the deferral exists to keep away from steered traffic. |
| Adopted restart, UNSTEERED | ~53 s start→verified | 2026-08-11. Dump at +7 s, deferral held 32.8 s waiting for the mirror, diff+verify after. No traffic impact — nothing was steered. |
| Cold bring-up (nothing running) | **11.4 s to `healthy`, ≤61 s to full table** | 2026-08-11. Read the caveat: `healthy` at 11.4 s meant **110,724 routes** — 10% of the table, verified clean. See "A verified FIB is not a complete one". |
| Fresh six-port attach on the PRIMARY, behind bird's live dump | **~5 min in `Syncing` (held), then one verify** | 2026-08-13, w9 + w10: the #180 hold engaged at have≈23k and released at have≈1,055k; w10 verified PASS 64/64 on the release. This is the number to expect on every primary fresh attach — the 40.32 s row above is a resync from an already-loaded mirror, a different situation. |
| Load while VPP runs, six workers | **~+7 load permanent** (poll mode), ~22 total during convergence vs ~6 baseline | 2026-08-13 w10. See the load note below. |
| `reconfigure` (lever move) | **0.215 s** | 2026-08-11, exit 0, writes `OK <ns>` to `last-reconfigure.timestamp`. |
| Coexistence squeeze, unsteered at evening peak | `time_squeeze` 7/s → 46/s; **6–8% loss** through the box; every counter clean | 2026-08-13 w13/w17, six workers, steering off. See the coexistence-squeeze section. |
| TX-ring intervention (eth3 4096 → 32768) | loss 0/500 — but avg RTT **678 ms** (bufferbloat) | 2026-08-13 w18. Proof of the silent-drop mechanism, **not a fix**; ring restored. |
| `netdev_budget` ×4 (300→1200, usecs 20000→80000) | `time_squeeze` → 0; loss 1%; local-segment RTT >100 ms on 22% of pings | 2026-08-13 w19. The deficit moved into 80 ms softirq rounds; settings restored. |
| First steer on the primary (eth4, `src`, trunk, no subifs) | MCAM+VF+VPP rx flawless at ~72 kpps; **8.7M frames punted in 2 min, zero forwarded** | 2026-08-14 w20. Tagged ingress, no dot1q subif → punt at ethernet-input. The `vlans` port directive exists because of this window. |
| Second steer (subifs present, VF answering to the port's own MAC) | subif classified 7.19M frames in 90 s (**punt-at-VLAN-layer gone**); 7.17M then punted on dmac — hosts address switch0's `…:c7`, the VF held eth4's `…:ca` | 2026-08-14 w21. Auto-aborted by the harness's 90 s blackhole guard. The secondary-MAC acceptance exists because of this window. |
| Third steer (bridge MAC as the member's PRIMARY) | VPP forwarded **~500M packets in 27 min**, split by best path (266M eth3, 236k eth2), zero loop, no drops on the forwarding path — **but ~300 kpps arrived from ATTACH, with the lever off** | 2026-08-14 w22. Forwarding quality proven; staging isolation broken. The primary MAC is a hardware filter on this NIC, so it must stay the port's own — acceptance belongs in secondary addresses. Undeclared trunk VLANs (`unknown vlan` 180k) were blackholed for the window. |
| Fourth steer (secondary MAC + `.254` loopback — the clean pass) | Leak gate ~50 pps noise (lever off); 95.9M rx / 95.8M tx at +300 s; ARP replies **zero**; steered minutes ~0.1% remote loss vs 4–7%/min on the unsteered rung-0 stretch of the same window | 2026-08-14 w23. Rung 1 validated; **the steered path beat the XDP path by >10× under coexistence**. Residual: 110,917 locally-terminating packets blackholed in 5 min — the number `steer-exempt` exists to zero. |
| Fifth steer (exemptions live — w24) and hours-scale soaks (w25/w26) | w24: `rules-installed=6`, svc-pinger survived the steer for the first time, steered minutes ≈ zero remote loss. w25: 105 min steered, heap flat at 844.6M/2.5G across every snapshot, one daemon pid, SIGHUP auto-rollback exercised live. w26: full 2 h + the B1 delivery gate (`.7/32` via `octeon4/0.1337` before any steer) | 2026-08-14→16. The w25 SSH drop proved the trap rollback unattended; harnesses run detached since. |
| The default-route drop counter under steering — decomposed by destination profile | Pre-exemption ~365 pps; **~50+ pps of it was live inter-site traffic** (vti64-bound: the other site's /24 + seven host routes inside the local /24), silently one-way-blackholed in EVERY steered window w23→w26; the remaining **~155 pps is the junk floor** (misdirected VPN/overlay to RFC1918/CGNAT, SSDP, bogons — dies on the kernel path too, upstream and invisibly) | 2026-08-16/17 w26/w26b. Exemptions zeroed the real-traffic share: w26b held 153–170 pps flat for 30 min with 14 rules, tcpdump proofs 5/5 on eth2 (inter-site) and 5/5 on vti64 (tunnel /32s) WHILE steered. The floor is expected; alarm on rate CHANGE. |
| Idle draw with VPP polling one worker | 33.56 W, 38/49/42 °C, fan 3780 RPM | 2026-08-11 shadow, chassis total — NOT a VPP attribution, no VPP-off baseline was taken. |
| VPP software forwarding cost, one worker | **123 ns/packet** (~8.1 Mpps per core); the same at 64, 750 and 1400 B | 2026-09-28, dev rig (same SoC, 5.15 vendor kernel and VPP 26.06 octeon build as the reference deployment). `packet-generator` into `ip4-input`, 14,643 /24 routes, full 256-packet vectors, active nodes only. **Excludes NIC receive and transmit.** Method: [Per-core forwarding capacity](#per-core-forwarding-capacity-packet-generator-method). |
| Per-node split of the 123 ns | ip4-input **27**, ip4-lookup **27** (14.6k routes), ip4-rewrite **35**, interface output **12**, generator-interface tx **23** (stands in for the NIC) | Same run. Each node is rounded, so the parts sum to 124. |

**Published but never measured:** `detach --all` across **more than
two** VFs. The one-VF (2.814 s) and two-VF (4.91 s) teardowns are
measured above; the reference router's four-VF teardown has not been
timed, so budget for it by extrapolation and measure it on the next
full teardown there rather than quoting a figure.

### Per-core forwarding capacity (packet-generator method)

The two per-core rows above were measured on the dev rig with VPP's
built-in `packet-generator`, so no traffic source and no NIC are
involved. One stream, pinned to worker 0, injects at `ip4-input` on a
generator interface bound to a separate FIB table (99). That table
holds 14,643 /24 routes, all via a static neighbour on a second
generator interface, and the destination address walks the whole range
so every route is used. Run it on the dev rig, never on a forwarding
box: the stream takes worker 0 away from real traffic. Cost is read
from `show runtime` over a 10 s window after `clear runtime`:
confirm the vectors are full (Vectors/Call 256), then add up the
active nodes, leaving out `pg-input` (the generator's own cost).
Packet size does not move the result, because VPP never touches the
payload.

```sh
V="vppctl -s /run/packetframe/vpp/api.sock.cli"
awk 'BEGIN{for(i=0;i<14643;i++) printf "ip route add 100.%d.%d.0/24 table 99 via 198.18.0.2 pg1\n", 64+int(i/256), i%256}' > /root/pg-routes-add.cli
sed 's/^ip route add/ip route del/' /root/pg-routes-add.cli > /root/pg-routes-del.cli
$V create packet-generator interface pg0
$V create packet-generator interface pg1
$V ip table add 99
$V set interface ip table pg0 99
$V set interface ip table pg1 99
$V set interface ip address pg0 192.0.2.1/24
$V set interface ip address pg1 198.18.0.1/24
$V set interface state pg0 up
$V set interface state pg1 up
$V ip neighbor pg1 198.18.0.2 02:00:00:00:00:20 static
$V exec /root/pg-routes-add.cli
$V show ip fib table 99 100.64.0.1/32   # forwarding must read "via 198.18.0.2 pg1", not drop
# one stream per size; the payload is size minus 28 (IPv4 + UDP headers)
$V packet-generator new "{ name pf750 limit 100000000 size 750-750 worker 0 interface pg0 node ip4-input data { UDP: 198.51.100.1 -> 100.64.0.1 - 100.121.50.1 UDP: 1234 -> 5678 incrementing 722 } }"
$V packet-generator enable-stream pf750; sleep 3
$V clear runtime; sleep 10; $V show runtime > /root/pg750.txt
$V packet-generator disable-stream pf750
# cleanup
$V packet-generator delete pf750
$V exec /root/pg-routes-del.cli
$V ip neighbor del pg1 198.18.0.2 02:00:00:00:00:20
$V set interface ip address del pg0 192.0.2.1/24
$V set interface ip address del pg1 198.18.0.1/24
$V set interface state pg0 down
$V set interface state pg1 down
$V set interface ip table pg0 0
$V set interface ip table pg1 0
$V ip table del 99
```

The two generator interfaces stay, down and unaddressed, until VPP next
restarts. The destination steps by one address per packet, so each
256-packet vector falls inside a single /24 and the lookup runs
cache-warm; together with the small table, that is why the 27 ns lookup
is a floor, not the full-table figure.

Pitfalls:

- **A route via a link-down interface resolves to drop.** A first
  attempt used a real port with no cable as the output and measured
  lookup→drop, not forwarding. Output to a generator interface.
- **Never point the generator at a port with carrier.** The stream
  would leave the box onto a real link.
- **`Clocks` is not CPU cycles on this SoC.** It counts ticks of the
  100 MHz system timer, 10 ns each (`show cpu` reports ".1000 GHz").
  Multiply by 10 for nanoseconds.
- **Polling input nodes' clocks include idle polling time.** Take the
  per-packet cost from active nodes only.

**Estimated, not measured: what this means on the reference
deployment.** The rig figure leaves out NIC I/O. At the reference
deployment's production batches of 1–5 packets, the octeon `-tx`
node's cost in its live `show runtime` fits a fixed cost per batch plus
about **70 ns per packet** (7 data points), so NIC transmit at full
batches is estimated at ~70 ns per packet. NIC receive could not be
separated from idle polling and is assumed similar. Add the 1.3M-route
table (the same kind of fit puts ip4-lookup at ~50–70 ns, against 27 on
the rig), the bridged-VLAN layer-2 nodes, and the IPv6 share
(ip6-lookup costs about 2.4× ip4-lookup), and the estimate is **about
300–400 ns per packet, ≈ 2.5–3.3 Mpps per core**: ≈ 15–20 Gbps per core
at a ~750-byte average packet, ≈ 28–37 Gbps at 1400 bytes. For
comparison, the tuned generic-XDP path's measured per-packet CPU is in
[generic-mode-performance.md, IRQ
coalescing](generic-mode-performance.md#irq-coalescing-the-cheapest-measured-win-on-this-fleet).
That figure includes NIC receive and the kernel path, so set it against
this estimate, not against the rig's 123 ns: it is roughly 28–37 times
more CPU per packet.

**What that means for `cores`.** A port has one worker and one receive
queue unless `cores N` says otherwise. At a ~750-byte mix a 25G port's
single worker saturates around 15–20 Gbps by the estimate above, so
give a port `cores 2` as it approaches ~12 Gbps. That is
restart-only, like every `cores` change.

### A fresh attach on a full-table box holds in `Syncing` for minutes. That is the fix working.

A FRESH attach (no VPP to adopt) under `require-table-complete on`
converges *behind* bird's dump: routes install as they arrive, and the
one readback verify waits until the completeness authority confirms
the table. On the primary that is **~5 minutes of `Syncing`**,
measured twice (2026-08-13, w9/w10). The status row says so while it
holds:

```
fib-synced   DEGRADED — fresh convergence: N of M routes; verify waits for the
             authority (require-table-complete)
```

and the log brackets it with `fresh resync is idle but the route
source has not converged` and `route source converged and drained;
fresh resync complete — verifying the full table`. Do not restart it,
and do not page on it — the state before this hold existed was seven
kill-respawn cycles in 31 s over an empty table (w7), and a restart
re-enters the same dump from zero.

The FRR authority reads its upstreams on an interval (`integrity-authority
frr ... interval`), and the hold releases on a reading. So it does not
wait out that interval once VPP has caught up:
the moment VPP holds everything the mirror does and the route source has
nothing queued, the hold asks the authority for a check now, and again
whenever the mirror has changed since it last asked (a feed trickling
its last routes), never twice within 10 s, because a check walks FRR's
whole table. While the mirror stays as it was, a check that said no
leaves the rest to the interval. `fresh_hold_released` counts the asks (`authority_asked`). The
`birdc` authority is not asked early: it has no reading of bird's own
upstreams, so a partly loaded bird and a mirror filling from it can agree
on a count, and only its interval spaces those checks out.

Over a mirror the fast-path seeded from a whole route ledger (after a
reboot, say), the hold does not wait for the upstreams: [the seeded
fresh door](#a-fresh-vpp-and-a-seeded-mirror) releases it once VPP holds
the seed and the authority's only objection is upstreams still loading,
and the log says `door=seeded`.

A verify that ends `INCOMPLETE — steering refused, no restart` is the
same philosophy after the hold releases: the FIB is not fit to divert
traffic into (unresolvable routes, or nothing sampled), but nothing a
teardown fixes is wrong. `FAIL` is reserved for probe mismatches —
the one verdict a restart genuinely repairs — and only `FAIL`
tears down.

`fib-synced` reports it **Degraded, never Unhealthy**, for the same
reason, and prints the verdict's age and the live table beside it:

```
fib-synced   DEGRADED — verify incomplete: 0/0 probes matched on 0 routes (nothing to
  probe) (30m ago); now 69155 installed, 0 withheld, 0 unresolvable; re-runs once
  no route is unresolvable
```

A verdict that failed only on unresolvable routes, unexempted
kernel-delivered prefixes or an empty sample is **re-run once the table
is clean** (see [the re-run](#the-re-run-a-stale-verdict)), so this line
no longer outlives its cause by more than a few seconds. So is one the
table has outgrown, whatever it failed on — the line then says `table
outgrew it; re-runs once VPP catches up`. One that failed for any other
reason (a dark member carrying routes) over a table it still covers says
`not re-run` instead.

Read the `now …` counts first. Verification is a convergence-time gate, and
the live steering gates do not take **what this verdict failed on** from
it — they re-read the route counts, the source backlog and the authority
on every retry. What a first steer does read off it is what no live
count can say: whether its probes found a mismatch, and whether it was
drawn from enough of the table to vouch for it ([the first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)).
A verify that ran before the feed landed was drawn from almost nothing,
so a box in this state now re-runs it once the table is in and VPP has
caught up, and steers on the new verdict. Before 2026-10-07 it steered
on its own with this line still quoting the empty-mirror window — the
same gap that, with a one-route verdict that had *passed*, let a lever
through. On the lab rig (2026-09-21) the row paged as UNHEALTHY while
69,155 routes forwarded; it does not any more.

If the counts in the parenthesis are *also* bad — nonzero
`unresolvable`, or an installed count that never grows — the condition
is live, and it is the counts, not the verdict, that say so.

### Load rises by roughly one core per VPP worker, permanently. That is poll mode, not a fault.

The native octeon driver supports neither interrupt nor adaptive rx
mode (gate 0b item 9), so every VPP worker is a pure poll loop pinned
at 100% — load average counts always-runnable threads, so six member
ports at `cores 1` add ~7 to load (workers + main) for as long as VPP
runs, forwarding or idle. w10 measured ~22 during convergence against
a ~6 baseline: ~7 of that is the permanent poll cost, the rest was
bird's dump plus the daemon feeding two tiers, and it subsides when
convergence ends. Load average here is not starvation: the worker
cores are deliberately vacated (daemon threads restricted away, NIC
IRQs moved off them pre-attach), and w10's own counters showed the
eBPF tier matching and forwarding normally throughout
(`matched_v4` ≈ `rx_total`, `fwd_ok` climbing). Whether ~7 hot cores
buy enough forwarding is exactly what the steering canary measures.
Members that only transmit do not need their own: `cores 0` gives them
no worker of their own (see the canary ladder).

Do not stop reading at "the counters are fine", though — the next
section is about exactly the loss those counters cannot see.

### Loss and latency through the box while VPP runs unsteered — the coexistence squeeze

Root-caused 2026-08-13 (w12–w19) after three windows of "every counter
is clean but users see loss". Symptom set, at traffic peak, with VPP
attached and **steering off**:

- packet loss (measured 6–8%) and multi-hundred-ms latency for traffic
  forwarded *through* the box, reported from outside;
- load average far above the ~+7 poll-mode floor;
- every packetframe counter normal, `fwd_ok` climbing, VPP counters
  near zero, NIC error counters zero.

The mechanism is **not VPP malfunctioning — it is VPP's poll cores
starving the kernel path that still carries 100% of the traffic.** At
the staging rung nothing is steered, so all forwarding is generic XDP
on the CPUs that remain; the squeeze truncates NAPI polls, the egress
TX ring fills, and `generic_xdp_tx` drops frames **silently** — no
counter on this 5.15 kernel, invisible to tcpdump and qdisc stats by
construction, and counted as success by `fwd_ok` (which increments at
redirect *acceptance*). Full mechanism, diagnosis steps, and why every
instrument is blind: `docs/runbooks/generic-mode-performance.md`,
"Silent TX drops under generic XDP".

What to do about it, in order:

1. **Recognize it**: watch `packetframe_softnet_time_squeeze_total`
   (exported since this finding). Baseline on the reference EFG is
   ~7/s; the loss windows ran ~46/s.
2. **Do not reach for kernel knobs as a fix.** All three were
   measured; each just relocates the deficit (drops → ring bufferbloat
   → 80 ms softirq rounds). They are diagnostics.
3. **Shorten the unsteered window.** The staging state is
   maximum-cost-zero-benefit by design — all of VPP's CPU tax, none of
   its forwarding. Schedule attaches and soaks off-peak, and treat
   time-at-rung-0 as a cost to budget, not a neutral holding state.
4. **The durable fixes** are fewer VPP cores while unsteered — give
   every member that is not about to steer `cores 0`, so they add at
   most one worker between them (restart-only) — and climbing to the steered rungs — steering moves
   allowlisted traffic onto VPP's hardware path *and* removes its XDP
   cost from the squeezed CPUs, which is the intended end state, not a
   workaround.

### A planned restart looks Degraded for 40-80 seconds. Do not page on it.

Restarting packetframe over a **steered** VPP reports:

```
vpp-offload: DEGRADED
  fib-synced   DEGRADED — resync deferred: ...; adopted FIB forwarding
```

for the length of the deferral plus the reconcile, then clears to
`fib-synced healthy` on its own. Measured 2026-08-09 on the shadow
(d12): unsteer at +40 s, re-steer at +78 s, worst forwarding gap
0.109 s. That is the DUMP path (on the reference router's full table,
~3 minutes unsteered); a clean `--keep-vpp` restart that left a
preserved route ledger holds the same Degraded line for the deferral
(seconds, when the fast-path left its route ledger too: [the steered
diff and a seeded mirror](#the-steered-diff-and-a-seeded-mirror)) but
never unsteers — measured on the reference router at zero unsteered
time, see [What a keep-vpp restart costs
now](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger).

This is correct and deliberate, and it is DEGRADED rather than
UNHEALTHY on purpose: the adopted VPP is forwarding a FIB the previous
daemon verified, so packets are fine — what is unfinished is this
daemon's reconciliation of it. Overall health tracks whether packets
are forwarded correctly, not whether the offload has caught up.

The shape changed with the deferred-dump design (#151). Before it, the
module dumped VPP's FIB immediately at adoption and reported UNHEALTHY
("traffic steered into an unverified FIB") for ~10 s — and that dump
froze every VPP worker for 5.4 s, which is the outage the deferral
exists to remove. If you are reading a runbook copy that describes the
10 s Unhealthy window, it predates #151.

Consequence for alerting: anything paging on `packetframe_vpp_health`
fires on every planned restart. Alert on a sustained NOT-healthy state
of **two minutes or more** — comfortably past the measured 80 s — or
exclude the window explicitly. Thirty seconds, the pre-#151 guidance,
now fires on every restart.

One case where the wait is legitimately unbounded: the route source's
InitiationComplete for its current session never arrives. Two deferrals
wait on it. If the feed session flaps DURING the deferral, the
completeness authority is demoted until it arrives, and nothing else
releases the deferral meanwhile: not a fresh report, and not quiet. With
no authority at all, every release needs it. A feed that never gives its
route source what InitiationComplete fires on ([what that
is](packetframe-fib.md#force-a-route-source-resync)) holds either
indefinitely. The deferral message says so explicitly when that is what
is happening — read it before concluding the checker is broken. Nothing
is dropping meanwhile.

**A second unbounded case: the completeness authority is VETOING.**
(It leaves the rollback lever alone: `steer off` works through it, as
through any deferral; see below.) `authority_current`
compares the checker's report against the mirror as it is now, and a
`false` there vetoes the release **outright** — no floor, liveness or
quiescence gets past it, and unlike a quiet-wait it does not clear on
its own. It clears when the authority's report agrees with the mirror,
or never.

Measured on the shadow, 2026-08-11 → 2026-08-12: **23 h deferred and
still holding**, floor long since met, feed healthy, nothing dropping.
The cause was mundane once looked at — that box's own bird carries
**13 routes** in `master4` while the mirror holds 1.30M fed from the
primary, so the checker could only ever report a mismatch:

```
$ birdc show route count
13 of 13 routes for 13 networks in table master4      # <- the authority
757074 ... in table rpki4                             # <- NOT routes
```

Two traps in that output, both of which cost time here. The `Total:`
line counts RPKI tables and means nothing for this comparison — read
`master4`. And a box can have bird *running* and still be useless as an
authority, which is not the same as having no bird at all.

**`steer off` works during a deferral. Everything else does not.**

This asymmetry is deliberate and is the rollback lever. A deferral can
hold indefinitely, and for its whole length the traffic is on VPP, not
on the eBPF tier — so an operator has to be able to take it off without
waiting for a convergence that may never land:

```bash
# every port `steer off`, then:
packetframe reconfigure
```

Admitted from `Syncing`, `AdoptedResyncing` and `Verifying`. It removes
the MCAM rules, leaves the convergence in flight alone, and — the part
that matters if the deferral later releases — is not undone by the
verify that eventually lands. A steer, by contrast, is still refused
with "not converged": a diversion that fires mid-convergence may not be
what you asked for by the time it takes effect, while a removal always
is.

Two limits worth knowing before you reach for it:

- **It is all-ports-off, not per-port.** The lever is the whole config
  asking for nothing steered. A reconfigure that still steers some port
  is an ordinary steering change and waits for `Ready`.
- **A removal the NIC refuses leaves the rules in place**, exactly as
  from `Ready`: `steered` stays true so every later teardown keeps
  trying and keeps withholding the VF. `reconfigure` reports the
  failure; re-run it, or clear the slots by hand
  (`ethtool -N <iface> delete <loc>`).

If the daemon is not running at all — `Stopped`, `Backoff`, `Starting` —
this path has no VPP to ask and says so. There the teardown owns it:
stop the daemon, then `packetframe detach --all`.

- **`fib-synced` now names the veto** rather than pointing at
  quiescence. Until this was fixed the line read "the diff runs once the
  source is live and has gone quiet" throughout — sending an operator to
  watch a feed that could never release it, because `AuthorityPosture`
  had no variant for a veto and every surface read `Attesting`.
- **On a box whose bird carries the real table** (the fleet, the
  primary) this does not arise: the report agrees with the mirror and
  the authority releases on its own word.
- **A `birdc` that is temporarily unreachable is NOT this case, and
  needs no intervention.** The integrity checker retries every interval
  (300 s) and publishes a fresh report once it recovers, which releases
  the deferral on its own. Restore bird or the checker and wait one
  interval. Do **not** reach for a restart here — tearing down a
  working VPP to fix a transient read is strictly worse than the
  problem.
  `fib-synced` tells the two apart, and the wording is the tell: *"the
  completeness authority has not attested yet ... releases itself once
  a sample agrees"* is the self-clearing case (no report yet, one aged
  out, a mirror still short — including every startup before the first
  check lands — or a single unconfirmed mismatch, below). Only *"not
  the authority feeding it ... quiescence is never what releases a
  veto"* is the persistent one.
  Fast-path's `fib-integrity` row answers it from the other side, and
  more directly: an unreachable `birdc` shows there as `could not
  complete: <error>`, a bird carrying the wrong table as a drift or
  zero-authority verdict.
- **A veto is only reported after TWO CONSECUTIVE checks say so, and
  that is why the line can be trusted.** A `CompletenessReport` is two
  counts — bird's and the mirror's — and they are taken concurrently
  but not simultaneously. A bulk withdrawal or a bird reload landing in
  that window reads bird low and the mirror high, which is exactly the
  shape of a real mismatch. So the classification requires the same
  fault in two DISTINCT samples (told apart by the report's timestamp,
  not by elapsed time): the first reports the self-clearing line above,
  and a second confirming one within ~300 s escalates it to the veto.
  Release is blocked either way from the first sample — the gate is
  unchanged, and refusing to steer on a doubtful reading is the safe
  direction. What the second sample buys is the right to send someone
  after bird. A `fib-synced` line that flips to the self-clearing
  wording on the next check WAS the transient, and needs nothing; the
  `fib-integrity` row shows the same thing one check earlier, since it
  prints each comparison as it lands.
- **A persistent disagreement is the case that needs a decision**: a
  local bird that does not carry the mirror's table, a bird carrying no
  routes at all, or a mirror fed from a different source than the
  authority measures. Make them agree, or run that box without an
  authority.
  **`require-table-complete off` needs a restart, not a reload.** It is
  read once at bring-up: the attach wiring installs or withholds the
  runtime's completeness handle, and `reconfigure` never touches it. So
  the reload **refuses the change by name** — "`require-table-complete`
  changed (on → off) ... Restart to apply" — rather than answering OK
  and running on the old gate, which is what it used to do. Nothing is
  worth trying first. Since a restart is required regardless, the cold
  sequence below is the same operation: stop the daemon, `packetframe
  detach --all`, start. It tears VPP down and costs a full resync, the
  exact trade the deferral exists to avoid, so it is a last resort and
  not a troubleshooting step.

  The refusal is deliberate rather than a missing feature. Wiring the
  toggle into `reconfigure` would deliver it from `Ready`/`Steered` and
  **not** from here, because `apply_steering` admits changes only from
  those two states — i.e. everywhere except the state this remedy is
  read in. Reaching this state would need a second in-loop request path
  with its own admission rule. Refusing costs nothing here (the restart
  was already required) and fixes the direction that actually bites: an
  operator turning the gate **on** used to get a success while the
  runtime held no handle at all, and believed a safety gate was armed
  when it was not.
- **Before a rollout, check the authority AGREES — not that bird is
  running.** The two are different, and this box proved it: bird was up
  the whole time.

  **Read `fib-integrity` in `packetframe status`.** It is the fast-path
  module's own row and it carries the last comparison verbatim — both
  counts, the drift against the threshold that was actually applied,
  and the age beside it:

  ```
  $ packetframe status
    fast-path: healthy
      fib-integrity  healthy — bird 1272306, mirror 1272281, drift 0.002% (3m ago)
  ```

  **The pass is a healthy row that shows both counts and a drift, and
  only that.** `no authority configured` and `no comparison yet` are
  healthy rows too, but nothing has been compared, so they attest
  nothing (see the table below). A row with counts is healthy only when
  a steering gate would permit a steer from that comparison. It carries
  two separate facts and you want the second:

  - The **drift-catch diagnostic** — `drift N%`, with `(warn at M%)`
    when at or above the threshold — is fast-path's own alarm against the
    configurable `drift-warn-fraction`. It is a good thing to watch and
    it is **not** the rollout verdict. At a tuned warn fraction the two
    part company by design: 3% drift is "within" a 5% warn threshold
    while the gate, on its own fixed `STEER_MAX_DRIFT`, refuses.
  - The **rollout verdict** — silent when a steer would be permitted
    (`a steer would still be permitted` on a row degraded only by the
    warn threshold), `a steer would be refused: <reason>` otherwise — is
    produced by calling the gate's own decision function on the same
    report the gate receives, so it cannot disagree with what the steer
    will actually do. On a refusal the reason is a short form of the
    refusal message, remedy included.

  | The row says | What it means |
  | --- | --- |
  | healthy, counts and drift only | Agreement. Proceed. |
  | `no comparison yet; the first is due within 300s` | The checker has not reached its first interval, or has only just started. **Not agreement** — wait 300 s and read it again. |
  | `no authority configured; completeness not checked` (`integrity-authority none`) | The operator declared this box is fed from elsewhere, so nothing local attests the mirror. Informational, **not** a pass and **not** an alarm — a steering gate treats the mirror as unattested, which is only valid with `require-table-complete off`. This is the shadow's correct state. |
  | `a steer would be refused: mirror N% short, probably still loading` | The mirror is short — usually still loading. |
  | `a steer would be refused: the authority is not this mirror's feed; ...` | Bird up, carrying a table that is not this one — the 23 h deferral above. If this box is *meant* to be fed from elsewhere, set `integrity-authority none` and it becomes the informational row above rather than a false alarm. |
  | `a steer would be refused: the authority reports zero routes` | The degenerate form of the same thing — bird answering, and answering nothing. |
  | `a steer would be refused: the comparison is too old` | Aged past the 900 s window. Comparisons have stopped landing; with no error beside it, they are not being attempted. |
  | `DISQUALIFIED: <reason>; a steer would be refused until a clean check agrees` | The FRR authority disqualifies the mirror whatever the counts say: an upstream down or without End-of-RIB alongside another objection, a session that moved, a narrowed export ([FRR authority](packetframe-fib.md)). Every steer is refused until a clean, agreeing check. |
  | `upstreams loading: <reason>; a steer waits unless a fresh VPP takes the seeded door` | The FRR authority's only objection is declared upstreams still loading, as after a reboot. Steers wait for them, except a fresh VPP's first steer over a whole route-ledger seed, which [the seeded fresh door](#a-fresh-vpp-and-a-seeded-mirror) lets through. |
  | `previous comparison: …; last check (…) failed: <error>` | `birdc` or the mirror read is failing. Any numbers shown are the previous comparison, ageing. |
  | no `fib-integrity` row at all | Nothing is checking on this box — kernel-fib mode, or a control plane with no route source. The authority will read `Absent`. |

  > The verdict is **subjunctive** — "would be permitted" / "would be refused" —
  > because it predicts what a steer would do from this comparison, not
  > something that has happened. On a `require-table-complete off` box no
  > gate consults it at all; the row still tells you what one *would*
  > decide, which is exactly the pre-flight signal you want before
  > turning the gate on.

  The row appears whenever a checker exists, *including before its
  first comparison*, and that is the distinction the check turns on:
  silence used to be equally consistent with the checker never having
  run, `birdc` failing every time, or the log having rotated — and
  would approve a rollout onto a handle that is `Unknown` and will
  refuse.

  `packetframe status` reads a snapshot the daemon publishes every 5 s,
  so the row is at most that stale — but the comparison behind it is up
  to one interval (300 s) old by design, which is what the `last ok Ns
  ago` beside it is for. Its ceiling in normal operation is ~320 s (the
  interval plus two 10 s `birdc` budgets), so an age climbing past that
  with **no** error alongside it means checks have stopped landing
  altogether rather than failing — look for the checker task, not for
  bird.

  You do not have to watch that number to stay safe. Past
  `STEER_MAX_REPORT_AGE` (900 s) the rollout verdict becomes `REFUSES:
  ... too old to act on` on its own — the row asks the gate's own
  decision function rather than re-deriving the rule, so the two cannot
  disagree, and `status` cannot advertise evidence for a rollout the
  gate is already refusing. A parity test pins them across the
  boundary. Reading the age is for catching the problem in the
  ~10 minutes before that, not for avoiding a bad rollout.

  **The other positive evidence is the canary steer itself**, and it
  costs nothing to lean on. With `require-table-complete on`, a steer
  the authority will not support is *refused*, and the refusal names
  the verdict verbatim — "the route mirror holds N routes but the
  authority reports only M — that is not the authority feeding this
  mirror", or "completeness is unknown", or "too old to act on".
  Nothing is steered when it refuses, so rung 0's first `steer on`
  doubles as the test, and a refusal costs a message rather than
  traffic. Read the reason it prints; do not retry past it.

  **Do not hand-roll the comparison from `birdc` output.** Three traps
  make a hand-rolled check pass a box that will veto.

  **The `networks` column, not the `routes` one.** On the line `N of M
  routes for K networks in table master4`, the mirror holds one entry
  per *prefix*, so `K` is the comparable number. `N` counts paths, and
  on a multihomed box it is larger by roughly the number of upstreams —
  measured on the production primary as 2,594,691 routes against a
  1,303,120-entry mirror, a 49.8% "drift" that was pure units (#168).
  Read the wrong column by hand and a converged box looks broken.

  **`master6` counts.** The checker compares `master4` **plus**
  `master6` against the mirror's v4+v6, so a box whose `master4`
  matches while its `master6` is missing or wrong still fails the
  combined comparison, and checking `master4` alone approves a rollout
  the gate will refuse.

  **`fib-synced`'s installed count is not the number to compare** —
  it counts VPP's IPv4 table only (under `v6 on` the IPv6 table is
  reported separately, on the `fib-v6` row), against an authority
  figure that includes v6.

  A box that adopts while steered under a vetoing authority has no fast
  rollback. Worth knowing before the canary rather than during it.

### A member port with no link — reported always, blocking only when routes use it

`packetframe status` shows `fib-synced` carrying a verify line naming
every dark member, annotated one of two ways:

```text
..., octeon5/0 (idx 5) admin_up=true link_up=false (idle: no routes egress here; not blocking)
```

An **idle** dark member decides nothing. This is the normal state of a
dark port — the BGP session that would produce its routes died with
the link, so no installed route can egress it, and a steered packet
cannot choose an egress no route names. The port shows here and in the
`ports` row so it gets fixed, but steering proceeds and the offload is
not held hostage to an uncabled port (the primary's eth5 shipped this
way).

```text
verify FIB OK, IN-USE MEMBER(S) DARK — steering refused, no restart: 64/64
probes matched, ..., octeon3/0 (idx 5) admin_up=true link_up=false CARRIES ROUTES
```

A dark member that **carries routes** — static routes pinned to it, or
a link that died faster than its BGP session withdrew — is the real
blackhole risk, and the response is the designed one: reach `Ready`,
keep the steer want, **refuse to steer**, and do **not** restart,
because a restart cannot plug in a cable. (The first build to meet
this state restart-looped a VPP with a flawless FIB over three
uncabled ports, every ~10 s, indefinitely — shadow repro 2026-08-13.)

Remedy: restore link, or remove the routes that egress the dead port.
Recovery is automatic either way: the steer retry re-reads link state
AND usage fresh from VPP on every attempt, so the next retry after the
fix steers. `packetframe reconfigure` asks immediately instead of
waiting for the retry interval.

### A member port that is administratively down

An HA standby gateway keeps its WAN port admin-down while it is
passive. The octeontx2 driver refuses every ntuple ioctl while a port
is down (`EOPNOTSUPP`), so the module cannot read that port's rule
table, resize it (`steer-capacity`), or install, read back or remove a
rule on it. Up to 0.6.7 one such port failed the whole of
vpp-offload's start (`counting ntuple rules of <port>: Operation not
supported (os error 95)`), and only the fast path ran until the next
restart.

Now a port that is down at start **waits**:

- **Its VF is still created and given to VPP.** The driver creates a VF
  on a PF that is down (`sriov_numvfs` takes `1` and the VF binds to
  `rvu_nicvf`). VPP gets the same interfaces, in the same order, on the
  same workers, whichever ports are up at start. The VF carries
  nothing until the PF comes up, and VPP's view of its link is what the
  link gate reads.
- **Its ntuple work waits.** No `steer-capacity`, no table read, no
  steering target. The budget is planned over the other ports' tables,
  and they attach and steer as usual.
- **`packetframe status` names it** on the `ports` row (`eth2
  admin-down, waiting`), which is at least Degraded while any port
  waits. A `port_waiting` event records it.

The daemon checks every member's admin flag once a second. When a
waiting port comes up (`port_in_service`), it applies `steer-capacity`
to that port, plans the steering again from the live config and
allowlist (reading the port's table now), and applies the plan as a
reload would, without a restart:

- A steer that is already wanted, whether by `steer-at-start` or
  because steering is in place, takes the port in at once. The steer
  passes the usual gates, the link gate included.
- A box in the staging state stays unsteered. The lever did not move.
- A plan that VPP is not ready for yet (still converging), or that
  cannot be made (the budget), is tried again every 30 s, and the
  `ports` row says why it waits.

When a port goes **down** again, it waits again. Steering leaves it
alone: the other ports' rules do not move, and the rules it held stay
recorded. The driver keeps them across a down/up, so the plan made when
the port comes back reclaims them. If every port the config steers is
waiting, a steer is refused rather than reported as "nothing to steer",
so a `steer-at-start` want holds until one comes up.

Three things to know:

- Removing steering (the rollback, `steer off` on every port) while a
  port that is down still holds rules takes out everything else, and
  fails for that port's rules, naming them. They divert nothing while
  the port is down. When it comes up, the plan made then, from the
  `steer off` config, removes them. Until they are out, the VF is not
  released.
- `packetframe detach` in the same state fails and keeps the VF, as it
  does for any rule that will not come out. Bring the port up (or wait
  for the platform to), then detach again.
- A reload while a port is down plans around it too, so `packetframe
  reconfigure` does not fail because of it. The plan for a port that
  comes up is always drawn from the config of the steering the daemon
  holds, so a reload and a port coming up at the same time cannot undo
  each other.

### A local-route whose VLAN the port does not carry yet

A `vlans all` port carries whatever VLANs the kernel bridge gives it,
read again at every VLAN refresh. An HA standby gateway keeps its trunks
outside the bridge while it is passive, so they carry no VLAN at all
until it takes over, and a `local-route` on such a port has no
interface to sit on at attach. Up to 0.6.8 that failed the attach
(`the attached route for local-route <prefix> could not be installed
(no subif index for <port>.<vlan>)`), and VPP was torn down and
restarted on backoff, every 30 s, until the VLAN appeared.

Now such a route **waits**:

- **Attach goes on without it.** The `ports` row names it (`local-route
  <prefix> on <port> vlan <vid> waiting for the VLAN on the port; first
  steer held until installed`) and is at least Degraded while it waits.
  The journal says `local-route waits` once.
- **The first steer waits for it**, like a missing `mss-clamp`: until
  the route is in, a steered packet for its prefix would follow a less
  specific route. `steer` and `steer-at-start` say so and steer on their
  own once it is installed. An inbound-first steer reads the same hold.
- **The VLAN refresh that brings the VLAN installs it** (`attached
  route installed now that the port carries its VLAN`), on the VLAN's
  BVI, VF or subif as for any `local-route`, without a restart.

A port with a declared VLAN list (`vlans 88,1337`) is unchanged: config
names the VLAN, attach creates its subif, and a miss there is still an
attach failure.

### An HA standby: passive, then the takeover

A passive standby runs the same config as its primary, but its kernel
bridge is not the primary's: its trunks sit outside `switch0`, so a
`vlans all` port carries no VLAN and receives only its own MAC; its WAN
ports are admin-down; its bridges are down and its VRRP addresses
absent. The module starts and keeps VPP up in that state, and follows
the takeover as the bridge fills in, without a restart:

| On the passive standby | At the takeover |
|---|---|
| A WAN port admin-down waits (see above) | It comes up: `port_in_service`, steering planned with it |
| A `local-route` on a VLAN the trunk does not carry waits and holds the first steer | The VLAN refresh adds the subif or BVI and installs it |
| A `v6-divert` VLAN the trunk does not carry is left out of the plan; the `ports` row says `v6-divert <port> vlan <vid> waiting for the VLAN on the port` | Planned in once VPP has the VLAN's subif |
| An `mss-clamp vlan` with no VPP interface yet holds the first steer | Clamped when the interface appears |
| The trunk's plan names its own MAC | Planned again with the bridge's MAC, once the VF accepts it |

**Re-planning on a bridge change.** Every 2 s the port watch reads each
steering port's master, the VLANs the bridge carries tagged on it, and
its receive MACs. A change (`port_reshaped`, and `a steering port's
bridge changed under it` in the journal) owes a plan, taken the way a
port coming up is. The loop takes it only once VPP can receive what the
plan diverts: the VF accepts every receive MAC and each diverted VLAN
has its subinterface. Until then it is tried again every 2 s
(`steering re-plan waits for VPP to follow the bridge`), because a rule
sending frames VPP cannot classify would blackhole them. A box leaving
the bridge (a demotion) is re-planned the same way.

**The bridge MAC.** A member that joins the bridge after attach has its
VF accept the bridge's MAC as a secondary address at the next placement
pass (`its VF now accepts the bridge's MAC`), and every later attach of
a respawned VPP adds it too. The primary MAC stays the port's own.

**Refusals while following the bridge.** VPP refusing a new subif, a
bridge domain, an attached route or the secondary MAC is reported on
the FDB row (`VPP refused following the bridge (retried each pass)`)
and retried at the next placement pass, whatever the state. Up to 0.6.9
one such refusal during a load was a convergence failure: the VPP was
torn down and loaded again, at the moment of a takeover. A lost API
still fails the pass.

**The link gate after a takeover.** The FDB is cold, so most bridged
neighbours flood. A flooding neighbour counts the members of its
bridge domain as in use only when none of them is live, because VPP's
flood reaches it through any live member. A dark trunk therefore does
not hold the first steer while its peer trunk is up. A neighbour the
FDB has placed still holds exactly its member.

### A member port needs two things admin-up does not give it

Both were found by tracing a live VPP on 2026-08-07, each hidden behind
the other, and the module now does both at attach:

1. **The port must carry the PF's MAC.** MCAM redirects frames addressed
   to the *PF*; the VF has its own address, so without this every steered
   frame is punted `ethernet-input: l3 mac mismatch`. It is also what
   makes VPP source MAC-PF on transmit, so the frame leaves the same LMAC
   and the upstream switch never sees the address move ports. The module
   sets it and then **reads it back** — `sw_interface_set_mac_address` can
   return 0 and change nothing, and that failure is invisible in every
   other surface.
2. **IPv4 must be enabled on the port.** A member with a correct FIB and
   no IPv4 drops everything at `ip4-not-enabled`. `loopback-address` in
   the config is the address VPP's loopback holds; members are unnumbered
   to it.

**What this looked like before the fix, and why it matters for the
canary:** with 1,053,960 routes installed and verified on 64 probes,
`packetframe status` reported `fib-synced healthy` while VPP forwarded
**zero** packets. Readback verification samples the FIB, and the FIB was
genuinely right. A verified FIB is not a forwarding dataplane — on a
steered production port that distinction is the difference between a
canary that reveals a problem and one that blackholes traffic with every
gauge green.

### Verification does not re-run in steady state

`fib-synced` reports the **last completed** readback verify, and the
`last ok Ns ago` beside it is not decoration — on a long-lived steered
daemon it legitimately reads hours. Measured: `last ok 18966s ago` after
a 5 h uptime.

Verify runs on first attach and after every resync, then not again
except through the one re-run below. A
periodic verify would have to sample the ledger and probe VPP while
deltas are in flight, and a withdrawal landing between sample and probe
reads as a mismatch — which is why delta draining is excluded during
`Verifying` in the first place. Steady-state divergence is meant to
surface as drain errors and a rising outstanding count instead.

What this means when you are reading a dashboard: a green `fib-synced`
says the FIB was verified *at some point*, against the table it names
(`against M routes`) — not that it is being watched. Nothing here would
notice VPP's FIB drifting for a reason other than this module's own
deltas.

The same applies to a NON-green one, and it bites harder, because the
condition usually clears while the verdict does not. Every `fib-synced`
line that is not `healthy` therefore carries its own age; compare that
against the counts printed beside it before acting on the verdict.

#### The re-run: a stale verdict

One mechanism re-runs verify, for a verdict the live counts can show is
stale in one of two ways:

- **Incomplete, and the table has since outgrown why.** A verify that
  failed **only** because the table held unresolvable routes,
  kernel-delivered prefixes without a `steer-exempt`, or nothing at all.
- **Outgrown.** One drawn from less than 90% of the IPv4 table
  installed now — taken before the table loaded, or before it grew by
  about a ninth — that found no mismatch. This is the verdict the
  [first-steer
  hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
  will not admit a steer on.

Either is re-run once, after the table has held no unresolvable route
and no unexempted kernel-delivered prefix, and VPP has stayed caught up
with the route mirror, for 10 s. An incomplete one is re-run at most once
every 5 minutes; an outgrown one is not rate-limited, because it cannot
recur without the table growing again — a re-run in a lull part-way
through a reload must not hold a steer for five minutes once the rest has
landed. The exception is a re-run that could not reach VPP: it replaced
nothing, so the next one waits the 5 minutes whatever made it due,
instead of a warning and a reconnect every 10 s. A re-run verdict covers the table it ran against in full, so it
is outgrown again only after another ~11% of growth: on a steady box that
is about once a year, which is what keeps this from being a heartbeat.

A verdict with a probe **mismatch** is never re-run, however much the
table grows: a fresh sample can miss the prefixes it caught, and a pass
over it would release the steer it holds with nothing rebuilt. Nor is
one with an in-use dark member over a table it still covers, since
neither a clean table nor time clears it.

The re-run happens only in `Ready` or `Steered`, on a tick whose drain
proved nothing is pending, with VPP answering its last ping. It also
needs VPP caught up with the mirror on routes (the route half of the
first-steer hold's test: no more route changes at the source than a
quiet second's churn, and the last drain landed), nothing in flight, and
no deferral, fresh hold or unverified preserved ledger. Neighbour
changes still queued do not hold it: a probe checks a route's paths, not
where an adjacency leads, so it cannot see them either way, and none can
land mid-pass — they hold the steer instead. No delta can land between a probe's sample
and its answer — the drain and the probes share one thread — which is
the race that keeps verification out of steady state otherwise. The few
changes a live feed queues behind the last drain race nothing; requiring
none starved the debounce on a full-table feed.

**It refreshes the verdict and decides nothing itself.** No supervisor
event comes of it, and a first attach is still never steered on its own.
What changes is what `fib-synced` reports — and what a held first steer
reads on its next retry, which is how an outgrown verdict stops holding
it. The re-run is logged as an ordinary `verify_passed` /
`verify_incomplete` / `verify_failed` event with `rerun: true` and a
`cause`. A `verify_failed` re-run tears nothing down. It reports VPP
disagreeing with the ledger; steering already in place is left alone, no
steer that diverts more is admitted on it, the stop that ends this
daemon will not preserve the ledger it disproved, and a restart therefore
re-reads and corrects the FIB (see [the first-steer
hold](#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table)
for the commands).

**Failed, and shaping the design:**

- **`ip6` ntuple naming an address is rejected by the AF** (error 710)
  while the v4 control inserts cleanly — the vendor NPC profile has no
  v6 L3 address extraction. No IPv6 packet can be MCAM-steered by
  prefix, so allowlisted v6 stays on the XDP PacketFrame FIB path except
  where `v6-divert` takes it by frame. Retest at
  every UniFi kernel bump; the MKEX profile ships with the AF driver.
  What the profile does extract (ethertype, MAC, VLAN id, v6 L4
  protocol and ports; probed 2026-09-26) is what the address-free
  IPv6 diversion is built on — see [v6-divert steering](#v6-divert-steering).
- **`rx-mode adaptive` is unsupported** by the native octeon driver.
  The heat goal is dead: **one hot core per VPP worker, 24/7**, as a
  permanent recorded cost. Budget power and thermals for it.

## Install and upgrade on the router

> ## The boot-sysctl audit: run it after every install, before every reboot
>
> **Order matters: install → audit → reboot.** Installing the package is
> what can plant the assignment, so an audit taken before the install
> proves nothing about the boot that follows it.
>
> ```bash
> packetframe feasibility | jq -e '.boot_sysctl_blockers | length == 0' >/dev/null
> ```
>
> **The `-e` is load-bearing — do not drop it.** Without it `jq` exits 0
> whether the array is empty or full, and in the pre-config window
> `packetframe feasibility` also exits 0 (the capability is still
> advisory there), so a gate written as a bare `jq '.boot_sysctl_blockers'`
> passes while printing the blocker that is about to brick the box. With
> `-e` the pipeline exits nonzero when the array is non-empty, and also
> when `feasibility` produced no JSON at all — both are the safe
> direction. To read the blockers rather than gate on them, drop the
> `-e` and the redirect.
>
> `boot_sysctl_blockers` is reported **regardless of whether the
> capability is required**, which is the point: between installing VPP
> and adding the `vpp-offload` block there is no module for the check to
> be gated on, and that gap is exactly when the hazard exists. Once the
> config does declare the module the same check is also promoted to
> `required`, so `packetframe feasibility` stops exiting 0 over it and
> its own summary reads `ROLLOUT BLOCKED` rather than `PASS`.
>
> **Do not substitute `ls /etc/sysctl.d/ | grep -i vpp`.** That answers
> a narrower question than the one that matters. The probe resolves the
> effective assignment across every `sysctl.d` location under both
> appliers — systemd-sysctl and procps order and shadow files
> differently — and reports the worse of the two verdicts, because a
> file one applier skips and the other applies is still lethal. It then
> prices the result at the running kernel's **default hugepage size**
> (`Hugepagesize:` in `/proc/meminfo`), which is where 1024 pages
> becomes a 512 GiB request on this fleet rather than 2 GiB.
>
> **An unknown verdict blocks the reboot.** `Unknown` means the scan
> could not read what boot will do, not that boot is fine.
>
> **After a firmware change, establish that the new kernel's hugepage
> size matches what you audited.** The page count is unchanged across
> the upgrade; the multiplier is not necessarily, and an audit priced on
> the old kernel does not transfer. Re-run the audit on the new kernel
> before the next reboot, including after a recovery-mode restore.

> **`detach` and `status` can be run from a newly deployed bundle.**
> Until 2026-08-12 they could not: every liveness check asked whether
> some process ran *the CLI's own executable path*, which is false
> whenever a command runs from a new bundle while the old daemon is up
> — the shape every upgrade has. `status` printed `STALE` over a live
> daemon, `reconfigure` refused, and `detach` found no daemon and
> **proceeded**, unlinking pins while the daemon still held the
> `bpf_link` FDs.
>
> The daemon now records `(pid, start_ticks, boot_id)` in
> `packetframe.identity`, beside the pid file, and the checks verify
> against that — so the CLI's own path no longer matters.
> `packetframe.pid` stays a bare pid on purpose: CLIs from other
> bundles parse it whole, and a rollback has to keep working. Limits
> worth knowing:
>
> - A daemon whose pid-file write failed (it is non-fatal, and happens
>   after attach) is found by its **identity sidecar**, which the daemon
>   goes on to write and which names its own pid — so nothing depends on
>   what the binary is called. If that is missing too, a `/proc` scan is
>   the last backstop. The scan matches a binary named `packetframe`
>   running `run`, so an unrelated process named that way will make
>   `detach` refuse and name the pid. That is deliberate — refusing is
>   recoverable, unlinking under a live daemon is not.
>
>   **Residual, deliberate:** a daemon that wrote *neither* file — an
>   unwritable state dir — *and* runs under a binary name sharing no
>   prefix with `packetframe` is invisible to all three checks, and
>   `detach` will proceed. Refusing on every recordless state instead
>   would disable `detach` after every clean stop, since the daemon
>   removes both files on the way out and `detach` is the advertised
>   recovery path. Closing it properly means checking whether any
>   process holds the pinned links, which is evidence that never goes
>   through a pid; that is not built. `status` DOES see such a daemon
>   when its health snapshot matches the live process, and warns
>   explicitly that `detach` would proceed under it — stop the daemon
>   first.
> - **The state directory itself must be root-owned and not group- or
>   world-writable**, or every record in it is treated as plantable and
>   live pids read as CANNOT CONFIRM. Per-file ownership is not enough:
>   `rename` moves a root-owned record between directories without
>   touching its contents, so a writable directory's records could have
>   been replayed whole from another instance's state dir. The daemon
>   clears the group/world-write bits on its state dir whenever it
>   writes a record; if you hand-create a custom `state-dir`, make it
>   `root:root` mode `0755` (or tighter).
>   The same rule runs up the **ancestor chain**: every directory above
>   the state dir must be root-owned and either not group/world-writable
>   or sticky (`/tmp` qualifies) — otherwise the whole state dir could
>   be renamed and another one swapped into its place without touching
>   a file. And the configured `state-dir` path must contain **no
>   symlinks** (a symlinked component is the same swap, done by
>   repointing): on systems where `/var/run` links to `/run`, configure
>   the real `/run/...` path.
> - A sidecar that is present but unreadable or malformed is treated as
>   "cannot tell", never as missing — a torn write is what a live
>   daemon's record looks like mid-trouble. Conversely, a torn *pid
>   file* next to a whole sidecar still identifies the daemon: the
>   sidecar is consulted whenever the pid file cannot answer alone.
> - If the pid file and the sidecar **disagree** and the sidecar's
>   identity matches a live process, everything answers CANNOT CONFIRM
>   ("two authenticated records disagree"). This is what a restart
>   whose pid-file rewrite failed leaves behind: new sidecar, old pid
>   file. Restart the daemon to re-record both, or remove the stale
>   pid file.
> - The scan has to *complete* to count as evidence of absence. If
>   `/proc` cannot be listed, or a process in it cannot be examined
>   (running `detach` as a non-root user is the ordinary cause), the
>   refusal says `the process table could not be searched` and names how
>   many processes were unexaminable. Re-run as root; removing the pid
>   file will not help, because the scan is what the missing record
>   falls back to.
> - A recorded pid whose live identity **does not match** is never
>   resolved either way: the pid was reused, or the record is stale, and
>   nothing in the data separates them. `status` says CANNOT CONFIRM,
>   `reconfigure` and `detach` refuse, and the message says whether a
>   packetframe daemon holds that pid. It is deliberately not resolved
>   by "well, it is *a* daemon" — a `packetframe run` from another
>   bundle and another state dir satisfies that, and signalling it would
>   reload a stranger's config. Restart the daemon to re-record the
>   identity.
>   This is reachable after a rollback to a build that does not write
>   the sidecar, but only if the pids coincide across a reboot; the
>   ordinary rollback leaves a sidecar naming a different pid, which is
>   ignored.
> - **Only a matching identity confirms.** A record that carries no
>   identity — the pid-only file a pre-sidecar build writes — never
>   resolves a *live* pid to "our daemon", even when a packetframe
>   binary holds it: the executable check finds *a* daemon, not *the*
>   one the record describes. The cost lands once, on the first upgrade
>   from a pre-sidecar build: `reconfigure` refuses and `status` says
>   CANNOT CONFIRM until the daemon restarts on a build that records
>   identity. (`status` usually recovers sooner — the health snapshot
>   carries the publisher's own identity, and a match against the live
>   process confirms the report even when every pid record failed or
>   is missing.)
> - `detach` refuses on "cannot tell", not only on "daemon present".
>   When the message names a pid that is **not** a packetframe daemon,
>   and you have established there is none, remove the pid file and the
>   identity sidecar from the state dir.


VPP is **not** bundled in packetframe's .deb — 100 MB against 1.3 MB,
mismatched cadence, and independent rollback, which the failover design
wants anyway. For UniFi gateways it ships on its own release tag from
**github.com/unredacted/vpp-unifi**, built from *unmodified* upstream
source (no fd.io bullseye+arm64 package exists at any version). Which
release this build of packetframe was codegen'd against is recorded in
`crates/modules/vpp-offload/vpp-api/SOURCE.json` (and printed into the
hwtest bundle's `vpp-pin.txt` as a ready fetch line); the CRC handshake
refuses any VPP that disagrees at attach. Despite its name, `vpp-pin.txt`
is not a separate pin: the hardware-artifacts workflow generates it
from `SOURCE.json` on every build, so the two cannot disagree.

**Installing VPP on a gateway — including the five traps that have
each cost real time (mask-before-install; `VPP_INSTALL_SKIP_SYSCTL=1`
and the 64K-page hugepage reason; deleting the `/etc/sysctl.d/80-vpp.conf`
the deb ships, because the env var only skips install time while the
file re-applies at EVERY boot and bricked the primary on 2026-08-21;
/tmp noexec; purge-unbinds-the-VF) —
is documented once, in vpp-unifi's README.** It lives with the build
so it cannot drift from what the packages actually do; this runbook
owns what happens after `dpkg -i` succeeds.

The 80-vpp.conf trap also has a check that doesn't require a reboot to
find it: `packetframe feasibility` runs `vpp.sysctl-hugepages`, which
scans the boot sysctl set (`/etc/sysctl.d`, `/run/sysctl.d`, the lib
dirs and `/etc/sysctl.conf`, pricing BOTH the systemd-sysctl and the
procps `sysctl --system` apply models and reporting the worse — the
two disagree about `/lib/sysctl.d` and about when `/etc/sysctl.conf`
applies) for `vm.nr_hugepages`, prices the EFFECTIVE value at the
running kernel's default hugepage size from `/proc/meminfo`, and FAILs
— naming the file and the line to delete — when the request exceeds half of
MemTotal (the incident case: 1024 pages × 512 MiB default on the
64K-page kernel = 512 GiB on a 64 GB router). Any smaller nonzero
boot-time value is a WARN: hugepages are managed by this module at
attach, so a competing boot-time reservation is drift. The probe runs
in the general set, whether or not the config declares
`module vpp-offload` — run feasibility after every VPP install,
before the next reboot. **The verdict is the table row, not the
summary line or the exit code**: the probe is advisory today, so a
boot-fatal FAIL still prints `Result: PASS` and exits 0 — read (or
grep) the `vpp.sysctl-hugepages` row; do not gate a reboot on
`packetframe feasibility && reboot`.

A PacketFrame upgrade is `detach → install → attach`. There is no
cross-version adoption: the state file records its schema version, and
a mismatch is refused rather than adopted. A **VPP** upgrade needs none
of that: see [VPP upgrade without a daemon
restart](#vpp-upgrade-without-a-daemon-restart).

The version in `SOURCE.json` is the *attested* VPP; the *compatible*
set is anything whose CRCs match for the messages the module speaks,
and the attach handshake decides that per box, loudly, before any
route is programmed. A new VPP release changes nothing on its own —
adopting one is a deliberate two-repo sequence, and whether it needs a
new packetframe release is answered by the `generated.rs` diff during
the re-vendor. The full compatibility model and bump procedure:
`crates/modules/vpp-offload/vpp-api/README.md`.

## VPP upgrade without a daemon restart

`packetframe vpp restart` replaces the running VPP with a fresh process
while the daemon keeps running. Use it after installing a new VPP
package, instead of stop → `detach --all` → install → start. That
sequence leaves the box on the plain kernel until the fast path
re-attaches, then waits on the route-ledger seed and the route source
before VPP even starts loading. A restart in place skips all of it: the
fast path stays attached with its full FIB, the route mirror stays
full, the BGP feed stays up, and the only time off VPP is the fresh
VPP's own load.

What it does, in order:

1. **Checks the installed package's API files** (`<prefix>/share/vpp/api`
   beside the configured binary, `/usr/share/vpp/api` for
   `/usr/bin/vpp`) against this PacketFrame's definitions: every
   message the handshake requires, by CRC. A mismatch refuses the
   restart with nothing changed. The old VPP keeps forwarding and stays
   steered. Files that are absent or unreadable leave the decision to
   the handshake (step 4).
2. **Takes steering off VPP** and waits for the NIC to confirm it.
   Traffic moves to the eBPF fast path. A removal the NIC refuses
   cancels the restart, and VPP keeps running and steered.
3. **Stops the old VPP** as a crash teardown would, except that nothing
   is counted as a failure. NICs, VFs and their bindings stay as they
   are. The old process's exit frees its hugepages and the fresh one
   maps them again, as after a crash.
4. **Starts the VPP binary now on disk** after the base backoff (250 ms).
   Its API handshake is checked as at attach. A CRC mismatch here ends
   supervision with the reason on `packetframe status`, and the eBPF
   fast path forwards. Recover by installing a matching VPP and
   restarting PacketFrame.
5. **Loads it from the route mirror** as any fresh VPP loads: the [core
   fence](#the-core-fence-during-a-fresh-load) and the starved-sender
   move, IPv4 first, and the verify once IPv4 is in. The IPv6 table
   keeps loading behind it, and the IPv6 half of steering waits for it.
6. **Steers again** if steering is wanted (it was on, or `steer-at-start`
   wants it), through every first-steer gate. A VPP that was not steered
   stays in the staging state. The IPv6 half follows when the IPv6 table
   is in (`v6_half_steered`), as after any fresh load.

The command answers once the old VPP is stopped (step 3). It then
follows the fresh load in the event log the running daemon writes,
until steering is back, or until the load is verified when nothing is
to be steered. If the daemon took the request but gave no answer, the
command says the restart may have gone ahead rather than that nothing
changed. `--no-wait` returns at
step 3; `--timeout` (default 15m) bounds the follow. The restart goes on
either way.

```bash
# 1. Install the new VPP package while VPP runs. The package must not
#    stop VPP or unbind NICs on install (vpp-unifi's do not), and the
#    boot-sysctl audit above still applies to every install.
dpkg -i vpp_*.deb vpp-plugin-core_*.deb ...   # per the package's README
packetframe feasibility | jq -e '.boot_sysctl_blockers | length == 0' >/dev/null

# 2. Replace the running VPP.
packetframe vpp restart
#   vpp restart r1764331200000-4242: steering is down; the old VPP (pid 3121) is stopped
#     and a fresh one spawns from /usr/bin/vpp (70 messages match the API files in
#     /usr/share/vpp/api). It loads from the route mirror, then steering comes back once
#     it verifies
#   2026-11-28T10:00:00.412Z begun stopped_ms=0.6s
#   2026-11-28T10:00:07.908Z loaded api_ms=1.1s ready_ms=7.5s
#   2026-11-28T10:00:08.120Z steered api_ms=1.1s ready_ms=7.5s steered_ms=7.7s

# 3. Afterwards, or from another shell meanwhile:
packetframe status
packetframe events --module vpp-offload --since 1h
```

Refusals, all with nothing changed:

| Message | Meaning |
|---|---|
| `API mismatch for <msg>: our definitions say …, the VPP installed now says …` | The installed package's VPP speaks another API. Install a matching VPP, or upgrade PacketFrame first. |
| `the VPP installed now does not define <msg>` | A plugin PacketFrame needs is missing from the installed package. |
| `steering could not be taken off VPP (…)` | The NIC refused the removal. VPP keeps running and steered. |
| `no VPP is running: the supervisor is already restarting it` | It is in backoff after a crash. Its next spawn runs the binary on disk anyway. |
| `the running daemon (pid N) predates packetframe vpp restart` | The daemon is older than this CLI and would exit on the request's signal. Restart PacketFrame first. |

The event log records each step as `vpp_restart` with the request id
the command printed (`outcome` `refused`, `begun`, `loaded`, `steered`,
`incomplete`, `superseded` or `failed`). `incomplete` means the fresh VPP
is up but its verify found routes withheld or unresolvable (the
`fib-synced` row says which), so nothing is steered onto it until a clean
verify. `superseded` means a second `vpp restart` replaced this one
mid-load. The times are from the request reaching the supervision
loop. On a VPP that carries IPv6, `loaded` and `steered` mark the IPv4
half, so `steered_ms` is how long IPv4 traffic was off VPP; the IPv6
half's return is `v6_half_steered` (`gap_ms`). The
teardown itself is also a `vpp_teardown` with `cause: RestartRequested`.

## The kernel path for exempt traffic

Steering diverts allowlisted traffic to VPP. Everything a **keep** rule
matches stays on the kernel: the router's own traffic, the built-in
exemptions, every `steer-exempt` prefix and, on a v6-diverting port,
the v6 keeps. Keeps sit above every diversion in the MCAM and hand
their frames to the PF, where the kernel receives them like any
unsteered frame.

That is not control-plane trickle on a real box. Exemptions grow into
bulk traffic: the WAN /31s (the return path of every NAT'd flow), whole
LAN subnets, the IX LANs, another site's /24, a CGNAT /10. **Which PF
queue a keep delivers to is therefore a capacity decision**, and one
queue is one CPU: its IRQ, and the softirq that drains it, run on one
core.

### What happened on 2026-10-07

Until 0.6.0 every keep delivered to **PF queue 0** (`ring_cookie` 0, no
RSS). Every port's queue-0 IRQ defaults to cpu0. On a production gateway
(18 CPUs, 18 queues per port, queue N's IRQ on CPU N), about three
minutes after a lever move that steered, cpu0 sat at 99% softirq and 0%
idle while the other non-VPP CPUs were 50-76% idle. Queue 0 took ~5.8k,
~5.2k and ~6.0k frames/s on three ports, two of them dropping ~3.9k and
~1.6k frames/s (`rx_drops`). A ping to the directly connected transit
next hop lost 30% at 618 ms; transit BGP sessions fell on hold-timer
expiry; the platform's WAN monitor flapped the uplink, and every flap
emptied conntrack, loading cpu0 further. The same config had run steered
for a week without visible trouble: a latent capacity limit with no
warning. Moving the queue-0 IRQs of the three busy ports to CPUs of
their own fixed it within seconds: 0% loss, 0.15 ms RTT, 0 drops/s,
cpu0 74% idle.

### RSS keeps, and the queue-0 fallback

Since 0.6.0 a keep is an **RSS rule on the PF's default context**
(`FLOW_RSS`, context 0; the CLI's `context 0 action 0`): its frames are
hashed across the PF's queues exactly as unsteered traffic is. Whether
the vendor driver takes that is checked at run time, per port, by the
first keep the daemon installs there. It inserts the RSS form and reads
it back:

- accepted, and read back with `FLOW_RSS` and context 0: the port's
  keeps spread over RSS (log line `keep rules on this port spread over
  RSS`);
- refused (`EINVAL`/`EOPNOTSUPP`), or accepted but read back **without**
  the flag or on another context: the same rule is installed in the
  queue-0 form at the same slot, and that port's keeps stay on queue 0
  for the life of the daemon. It says so three ways: a `warn` line
  (`keep rules on this port fall back to PF queue 0`), a
  `keep_queue0_fallback` event naming the driver's answer, and the
  `kernel-path` status row. Other ports are unaffected.

A lab probe on the production firmware (driver `rvu-nicpf`, vendor
5.15) accepted `context 0 action 0` and read it back with `RSS Context
ID: 0`. That proves acceptance and readback only: a driver can echo the
stored spec without programming the action. The proof that frames
actually spread is the per-queue counters below, on a port carrying
many flows.

Keeps from an older daemon are queue-0 keeps. They are recognised as
this module's in either form (audit, slot reuse, teardown), the status
row counts them (`keeps inherited from a previous daemon (… on queue
0)`), and the next steer rewrites them in place as RSS keeps. An
adopted restart steers again at the end of its resync; `packetframe
reconfigure` does it sooner.

### Queue-0 IRQ placement, while keeps pin to queue 0

On a port whose keeps fell back to queue 0, the daemon moves that
port's queue-0 IRQ (the vector named `<port>-rxtx-0`) to **a CPU of its
own**: never one of VPP's cores (main and workers), never an isolated
CPU, never cpu0. Every eligible CPU takes one port's queue 0 before any
takes a second; the published control-plane CPUs (where they exist —
on a box where every CPU takes NIC interrupts there are none) are used
after the others but before any sharing; ties go to the CPU with the
fewest NIC queue IRQs. The prior affinity is
written to `<state-dir>/vpp-queue0-irqs.json` **before** the move, and
put back when the port's keeps stop needing it: a steer that leaves the
port on RSS or unsteered, the module's teardown, or `packetframe
detach`. A record from another boot is dropped unrestored (the reboot
reset the IRQs), and so is one whose IRQ no longer holds the CPU the
daemon wrote: something else moved it since, and its value is kept.
`--keep-vpp` restarts leave the placement and the record in place, and
the next daemon restores the original prior on its teardown. The record
is read only if this process could have written it (owned by the
daemon's user, closed to group and others, in a directory chain no other
account can write, at most 1 MiB) and each entry names an interface and
a CPU list; otherwise placement is off for that daemon and `detach` says
why, because the record chooses which IRQ's affinity root writes. With no
CPU to move to, the port is reported `queue-0 IRQ NOT moved (no CPU
outside VPP's cores …)` and nothing is written. A placement counts only
once `effective_affinity_list` says the IRQ fires there: a kernel that
takes the mask and keeps delivering elsewhere (a kernel-managed or
driver-pinned vector) is reported `queue-0 IRQ NOT moved (cpu N was
written to its mask but the kernel still delivers it on M)`, retried on
every steer, and its mask is still put back on teardown. A write the
kernel refuses leaves the record exactly as it was.

The otx2 PF re-applies its own affinity hint whenever it re-opens a
port (ring resize, link bounce, provisioning push), which puts queue 0
back on cpu0. The row shows where the IRQ is delivered now; the next
steer places it again.

**Does a daemon restart undo a manual placement?** No, unless you
picked one of VPP's cores. The attach-time pass (`crates/modules/
vpp-offload/src/bringup.rs`, the `cores::clear_irqs_off` call before
VPP starts, and again after adopting a VPP observed on other cores)
moves only member IRQs whose effective affinity is on a VPP core; a
queue-0 IRQ moved by hand to any other CPU is left alone. What does
undo it is a port re-open (above), and a reboot.

### How to check

```bash
# The keeps: "RSS Context ID: 0" on an RSS keep, absent on a queue-0
# one; "Action: Direct to queue 0" on both (for an RSS rule the queue is
# an offset into the one the hash picks). Keeps sit at lower locations
# than every diversion ("Direct to VF 0 ...").
ethtool -n <port>

# Where each queue's IRQ fires, and how often. "<port>-rxtx-0" is queue 0.
grep '<port>-rxtx-' /proc/interrupts
cat /proc/irq/<irq>/effective_affinity_list

# Per-queue receive and the port's drops. Twice, ten seconds apart:
# with RSS keeps `rxq0: frames` grows at roughly the others' rate; with
# queue-0 keeps carrying the bulk it outgrows all of them together.
# `rx_drops` should not move at all on a steered port.
ethtool -S <port> | grep -E 'rxq[0-9]+: frames|rx_drops'

# Which core is drowning: softirq per CPU.
mpstat -P ALL 1 5   # or: top, then 1
```

`packetframe status` carries a `kernel-path` row while any port has
rules installed: per port, receive rate, queue 0's share and drops,
sampled every 10 s from the same counters (`eth2 41,452 fps, queue 0 at
0%, no drops`), then the keep form (and the driver's answer) and the
queue-0 IRQ placement where the keeps are not on RSS. It is **Degraded**,
port named, when a port drops 100 frames/s or more — with the remedy for
the form its keeps are in. The `kernel_path_dropping` event records the
start (at most once per port every ten minutes while it lasts) and the
end. Gauges: `packetframe_vpp_keep_rss`, `packetframe_vpp_keeps_observed`,
`packetframe_vpp_queue0_irq_cpu`, `packetframe_vpp_kernel_rx_frames`,
`packetframe_vpp_kernel_rx_drops`, `packetframe_vpp_kernel_rx_fps`,
`packetframe_vpp_kernel_rx_drops_per_second` and
`packetframe_vpp_kernel_path_dropping`.

### Emergency lever: move the IRQ by hand

If a core is saturated and exempt traffic is dropping, do not wait for a
release. Move the hot queue's IRQ to an idle CPU that is not one of
VPP's (the attach log names VPP's cores: `vpp-offload attached`,
`main_core`, `workers`) and not isolated:

```bash
grep '<port>-rxtx-0' /proc/interrupts          # first column is the IRQ
echo <cpu> > /proc/irq/<irq>/smp_affinity_list
cat /proc/irq/<irq>/effective_affinity_list    # must now read <cpu>
```

One port per CPU. It takes effect immediately and lasts until the port
is re-opened or the box reboots. On the incident box it took loss from
30% to 0 within seconds.

### Dead receive queues: `KERNEL QUEUES DEAD`

A PF receive queue can lose its buffer pool while the port, and every
other queue on it, keeps working. The NIC then drops every frame RSS
hashes to that queue. The flows that hash there are lost and every
other flow is fine, so from outside it looks like a few hosts with a
broken path, or a protocol exchange that fails only for some
addresses. The port's `rx_drops` climbs, but only at the rate those
flows arrive, often far under the 100/s that degrades the row.

On the reference deployment (2026-12-07) a NIC mailbox stall during a
fresh VPP's start left two of a LAN trunk's 18 kernel queues holding
buffer pools in VPP's format, with no buffers in them. About one host
in nine on that LAN lost its IPv6 gateway, because its neighbour
solicitations for the gateway always hashed to a dead queue. The port
dropped about 30 frames a second, and nothing said so for six days. The
kernel log shows the stall: `AF not responding to VF0 messages` from
the PF, and around the same restart `NPA_AQ_ENQ` errors from the VF.

**How it is found.** The 10 s kernel-path sample reads every receive
queue's frames. A queue is a candidate in a window when it took no
frames while the port took at least 10 a second and dropped some. Each
candidate's NIC receive-queue context is then read from the RVU admin
function's debugfs (`nix/rq_ctx`, the PF's NIX LF from `rsrc_alloc`),
and the window counts only if that queue's own `drop_pkts` rose, so an
idle queue on a busy port is never called dead. A healthy box has no
candidates and reads nothing from debugfs. After a minute of evidence
in every window (one window without it starts the minute over, so a
brief buffer shortage on a queue that then sits idle is never called
dead):

- the `kernel-path` row turns Unhealthy and reads `KERNEL QUEUES DEAD:
  <port> rx queues <n>, <m> take no frames and the NIC drops every
  frame hashed to them …`, with the workaround command for that port.
  Overall health is Degraded: it is the kernel's queues, not a steered
  VPP that cannot forward, and unsteering would not help;
- `packetframe_vpp_kernel_rx_queues_dead{port}` counts them;
- the event log records `kernel_queue_dead` with `dead: true` and the
  queues, and `dead: false` when none is dead any more (not while
  PacketFrame holds them out of RSS: `kernel_queue_avoid` `restored`
  says when they are repaired);
- PacketFrame takes them out of the port's RSS table (below), and the
  row moves to Degraded, `KERNEL QUEUES WORKED AROUND`.

If the debugfs cannot be read, nothing is called dead, and the row says
which queues looked suspect and why they could not be checked.

**What fixes it.** A fresh VPP does not: it never touches the kernel's
queues. Re-opening the port rebuilds them (`ip link set <port> down;
ip link set <port> up`, or a reboot), and interrupts everything on the
port while it runs, so plan a window.

**Until then, PacketFrame takes the dead queues out of RSS**
(`dead-queue-avoid on`, the default). This changes only which queues
RSS spreads flows over; nothing restarts and nothing drops.

- **The edit.** Only the RSS table entries that name a dead queue
  change: each goes, in turn, to the next live queue the table already
  uses. Every other entry keeps its queue, so flows on live queues are
  not moved, and an operator's own table keeps its shape. It is written
  with `ETHTOOL_SRXFHINDIR`, which carries no reserved bytes, so the
  `xfrm none` problem below cannot arise, and is read back.
- **Recorded first.** `<state-dir>/vpp-rss-avoid.json` holds the boot
  id, the table before PacketFrame first wrote it, the table it wrote,
  and each queue's NIC drop count after the write. It is written before
  the table is; a write that fails leaves it as it was. It outlives the
  daemon: the next daemon, after a `--keep-vpp` or a fresh start, takes
  the workaround over and keeps showing it. Because root writes the
  `prior` table back to the port, the file is read only if this process
  could have written it: owned by the daemon's user, not writable by
  group or others, in a directory (and ancestors) no other account can
  write, at most 4 MiB, and consistent with itself (an interface name,
  ascending queues, tables of one length). Anything else is refused
  whole: the module changes no table until it is fixed, and `detach`
  says why. A table is put back only if it fits the port as it is now.
- **Shown until repaired.** The row reads `KERNEL QUEUES WORKED AROUND:
  <port> rx queues <n>, <m> dead, worked around (out of RSS); port needs
  re-open`, Degraded, and overall Degraded. It does not go Healthy when
  the evidence stops (a queue out of RSS takes no frames, so no
  evidence comes): the record holds it. `packetframe_vpp_kernel_rx_queues_dead`
  keeps counting the queues, and `packetframe_vpp_kernel_rx_queues_avoided{port}`
  counts the ones out of RSS.
- **What counts as repaired.** Frames cannot say: none reach a queue
  out of RSS. Its receive-queue context can. Out of RSS, the queue's
  `drop_pkts` stops where it was after the write. A port re-open
  (`ip link set <port> down; ip link set <port> up`, about 0.2 s on a
  5.15 otx2 PF) rewrites every receive-queue, aura and pool context of
  the port from scratch, so the count starts again from 0. (That the
  count reads 0 afterwards follows from the rewrite; it has not yet been
  read on hardware.) Every 10 s the module reads the avoided queues' counts; when
  every one of them has fallen below its recorded value, the port has
  been re-opened, and the table goes back. The otx2 driver keeps a
  user-set RSS table across a re-open (seen on a 5.15 otx2 PF), so the
  table does not go back by itself. A reboot (a new boot id) also counts: the record is then
  dropped without a write. If a re-open did not in fact repair a queue,
  it takes frames again once the table is back, is found dead again a
  minute later, and is taken out again.
- **A count that rises** after the write means frames still reach the
  queue: the driver took the table and the NIC did not. The row goes
  Unhealthy (`… taken out of RSS still get frames …`); re-open the
  port.
- **Put back only over its own table.** A restore writes the old table
  only while the port holds exactly the table PacketFrame wrote. If
  anything else changed it since (an `ethtool -X` by hand, a driver
  re-probe), the record is dropped and nothing is written. An old table
  that was the driver's default goes back as `ethtool -X <port> default`
  does, which also clears the kernel's "set by the user" mark.
- **Kept through restarts.** An unsteer, the module's teardown, a
  `--keep-vpp` restart and a fresh start all leave the table as it is:
  none of them repairs the queues. A port that holds a workaround is
  still checked for its repair while it is not steered, and the row
  keeps saying `worked around, port needs re-open` across restarts.
  The only other restore is an explicit **`packetframe detach`**. It
  reads each port's queue contexts first, and when the repair has not
  happened (or cannot be read) it warns with `still_dead=<queues>`:
  their flows are lost again from then on. Re-open the port, or take
  them out by hand (below) if it stays in service without PacketFrame.
  `detach --keep-vpp` leaves the table, like any restart.
- **Events.** `kernel_queue_avoid` with `action` `applied`, `failed`,
  `leaking`, `restored`, `restore_failed`, or `left` (the table was no
  longer PacketFrame's, nothing written).

If the write fails, the row stays Unhealthy, says why, and prints the
command; the module tries again after 10 minutes, or at once when
another queue is found dead. If the record cannot be read, the module
changes nothing until it can (the file is left for inspection).

**Turning it off.** `dead-queue-avoid off` in the vpp-offload section,
and a restart (it is read at attach). Detection and the row are
unchanged; the row says the workaround is off. A workaround already in
force is still checked, and put back as above: it is PacketFrame's
change.

**By hand**, with `dead-queue-avoid off`, or when the write failed: the
row prints the command for the port. One weight per queue and `0` for
each dead one:

```bash
ethtool -X <port> weight 1 1 1 1 1 1 1 1 1 1 1 0 1 0 1 1 1 1
ethtool -x <port>      # the dead queues hold no table entries now
```

If it fails with `Invalid argument`, the `ethtool` is newer than the
kernel (6.8 or later on an older kernel, which rejects the field newer
`ethtool` sends). Add `xfrm none`:

```bash
ethtool -X <port> xfrm none weight 1 1 1 1 1 1 1 1 1 1 1 0 1 0 1 1 1 1
```

Put the default spread back with `ethtool -X <port> default` (`xfrm
none default` likewise). A reboot puts it back; a port re-open does not
(the driver keeps a table set by hand). Once the dead queues take no
flows, their evidence stops, and a table changed by hand stops being
reported within 10 minutes. The queues are still broken underneath
until the port is re-opened. A hand edit over PacketFrame's table makes
it drop its record without writing anything.

**Checking by hand.**

```bash
# Per-queue frames over 10 s: a dead queue stays at +0 while others move.
ethtool -S <port> | grep -E "rxq[0-9]+: frames|rx_drops" > /tmp/a; sleep 10
ethtool -S <port> | grep -E "rxq[0-9]+: frames|rx_drops" | paste /tmp/a - | awk '{print $1, $NF-$2}'

# The NIC's own drop count for one queue. The port's PCI bus minus one
# is its PF number; rsrc_alloc gives that PF's NIX LF.
ethtool -i <port> | grep bus-info
grep -E "^PF<n> " /sys/kernel/debug/octeontx2/rsrc_alloc
echo "<lf> <queue>" > /sys/kernel/debug/octeontx2/nix/rq_ctx
grep -E "drop_pkts|lpb_aura" /sys/kernel/debug/octeontx2/nix/rq_ctx
```

A dead queue's `drop_pkts` climbs between reads. Its buffer pool
(`echo "<lf> <aura>" > …/npa/aura_ctx`, the aura `lpb_aura` names) has
a `count` of 0 and settings unlike its neighbours'.

### Downgrading below 0.6.0

An older daemon reads an RSS keep as somebody else's rule: its teardown
would leave the keeps in the MCAM and its planner would route around
their slots. Run **this** release's `packetframe detach --all` before
installing an older one.

## The core fence during a fresh load

A fresh VPP's first route load runs on VPP's **main thread**, which is at
100% for the whole load, and nothing else bounds it. On the lab rig a
million routes took about 30 s idle, and the load slowed in proportion to
the main core VPP lost: half with one equal-priority competitor, 4× with
six nice -20 hogs on it. After an upgrade a gateway boots into full
traffic, and UniFi's daemons run wherever they like:
`ubios-udapi-server` alone runs at nice -15, VPP's own priority. So the
module keeps them off VPP's cores while it loads.

**What is fenced.** From VPP's spawn until VPP leaves `Syncing`, every
top-level cgroup except the daemon's own gets a `cpuset.cpus` of the
online CPUs minus VPP's main and worker cores (`cores_fenced`). The
daemon's own is `system.slice` under the packaged unit, `user.slice` for
`sudo packetframe run` from a login, or whatever `Slice=` names. On a UniFi
gateway that is `os.slice`, `uos.slice`, `app.slice`, `user.slice`,
`init.scope`, and the cgroups UniFi makes for itself at the root (`bgpd`,
`zebra`, `dpi`, `udm-v2`, …). On the reference deployment (main 11, workers 13–17,
cpu12 isolated) they keep 0–10 and 12. A top-level cgroup that appears
during the load is fenced too, one whose CPUs are changed back is fenced
again, and one removed and recreated under the same name (a restarted
service) is fenced as a new one.

**What is not.** `system.slice` holds VPP and this daemon, and a child's
CPUs must sit inside its parent's. Fencing its other units one by one
would need the cpuset controller enabled inside it, which on kernel 5.15
resets the CPU affinity of every task below it, unpinning VPP's threads
from their cores. What it holds on a UniFi gateway is small. Kernel
threads and IRQs are not in any cgroup; attach moves the IRQs ([IRQ
affinity before attach](#irq-affinity-before-attach)). If the cgroup root
does not have the cpuset controller enabled, the fence is skipped with a
warning rather than enable it, which would migrate every task on the host.

**Pinned threads are put back.** On 5.15 a cpuset change also resets the
affinity of every task in the cgroup, and widening it again does not
restore what a task asked for. UniFi pins threads: rabbitmq's schedulers
one per CPU, unifi-core's every thread to one CPU. Every thread narrower
than the online set is recorded before its cgroup is fenced, and gets its
affinity back at release if the same thread (same id and start time) is
still running. A thread that pins itself during the load is left with the
full set.

**A starved sender moves onto VPP's main core.** The load has a second
end: the daemon's supervision thread, which sends VPP the routes and
reads its replies. It runs on the cores the fence leaves to the rest of
the box, and after an upgrade those carry the eBPF tier's softirq, which
no nice level preempts. On the reference deployment (2026-11-28) VPP's
main thread ran 84 s of a 454 s load while the sender waited 132 s for a
CPU. While the fence is held and VPP is `Syncing`, the daemon compares
every 2 s the sender's wait for a CPU with VPP's main thread's CPU time.
Once the wait is the larger (and at least 200 ms), it moves the sender
onto VPP's main core until the fence is released, and the release gives
it its own CPUs back (`sender_restored` on `cores_released`). Not from the
start: on one core the two threads take turns, so a load costs the sum of
their CPU time instead of the larger of the two, which is slower on an
idle box. Only where the daemon's own affinity allowed the main core
before attach took VPP's cores away; a `CPUAffinity=` without it keeps
the sender where it is. `fresh_hold_released` says whether and when it
moved (`sender_core`, `sender_moved_ms`), and the journal says
`the fresh load's sender waited longer for a CPU than VPP's main thread
ran; moved it onto VPP's main core`.

Measured on the lab, a fresh VPP respawned over a full mirror:

| Load on the cores outside VPP's | Before | After | Sender moved |
|---|---|---|---|
| none | 6.6 s | 7.1 s | no |
| 15 busy loops at nice -15 and 15 at nice 0, fenced | 8.4 s | 8.4 s | no |
| softirq on every one (pktgen into a veth) | 46.2 s, the sender waiting 41.0 s | 14.1 s | after 2.0 s |
| both | 43.6 s | 14.6 s | after 2.6 s |

199,235 routes; VPP's main thread ran 5.8 to 7.2 s in each. `nice -20` on
the sender changed nothing under softirq (35.4 s against 37.1 s), and
moving it from the start made an idle load 12.9 s. Under softirq the load
now takes about the two threads' CPU time added together, about twice
VPP's alone, so the sender's own CPU is what is left to win.

**The sender's cost per route.** VPP's API socket writes every reply with
its own `write()`, so a sender blocked reading the next reply wakes once
a route: in kernel socket code more than in its own, and on a core shared
with VPP's main thread each wake is a switch away from VPP. From 0.6.7
the sender writes a window of requests in one `write()`, reads every
reply already in the socket in one `read()`, and, with at least 64
requests in flight and no reply waiting, sleeps up to 1 ms before reading
instead of waking per reply. The sleep is fitted to how many replies each
wake finds and falls to nothing when replies keep up on their own, so it
cannot leave VPP without work queued. Measured on the lab, a fresh VPP
respawned over a synthetic full table of 1.36M routes:

| | Idle: load | sender CPU | VPP main CPU | Softirq: load | sender CPU | VPP main CPU |
|---|---|---|---|---|---|---|
| 0.6.6 | 50.8 s | 33.7 s | 43.5 s | 142.7 s | 62.4 s | 70.0 s |
| 0.6.7 | 42.9 s | 16.1 s | 37.7 s | 65.9 s | 18.6 s | 41.4 s |

The sender woke 0.49 times a route idle and 0.99 under softirq before,
0.07 and 0.06 after. Under softirq, where the two threads share VPP's
main core, both threads' CPU nearly doubled before at the same
instructions per cycle: the extra was the switching itself, not memory
pressure, and it is mostly gone. An idle load is now VPP's main thread's
CPU and little else.

**Reading `fresh_hold_released`.** `load_ms` runs from the fresh resync's
start to the hold's release. `source_wait_ms` is the part of it during
which VPP already held everything the mirror did and the hold waited on
the route source or its authority: a cold start's dump, or a seed's
replay until the authority vouches for the mirror. Since 0.6.7 the hold asks the FRR authority
for a check as soon as VPP has caught up, so this no longer includes
most of the authority's interval (`authority_asked` counts the asks). The rest is the load
itself, and there `vpp_main_cpu_ms` near it means VPP's main thread was
the limit, and a large `sender_wait_ms` a starved sender. `drain_ms` is
the part the supervision thread spent sending the table, and
`api_wait_ms` the part of that blocked on VPP's replies or sleeping for
them: `load_ms` well above `drain_ms` is time outside the drain, and an
`api_wait_ms` far above `vpp_main_cpu_ms + vpp_main_wait_ms` is VPP
neither running nor runnable while the sender waited on it.

**Release** (`cores_released`), with `reason`:
- `loaded`: VPP left `Syncing` with its table, and under `v6 on` its IPv6 table is in too ([IPv4 first](#a-fresh-vpp-steers-ipv4-first-the-ipv6-half-follows-its-own-table));
- `vpp-down`: it went to Backoff or Stopped instead;
- `deadline`: 10 min passed;
- `shutdown`: the module stopped, preserving or not;
- `stale`: a fence a daemon died holding. The record is in
  `<state-dir>/vpp-core-fence.json`, written before each cgroup is changed.
  The next attach and `packetframe detach` undo exactly what it lists. A
  record from an earlier boot is only deleted.

Whatever a release cannot put back stays in the record, which then lists
only that, for the next attach or `detach` to retry. If the record itself
cannot be written, nothing is fenced.

To see a fence by hand:

```sh
for c in /sys/fs/cgroup/*/cpuset.cpus; do echo "$c: $(cat $c)"; done
cat /var/lib/packetframe/state/vpp-core-fence.json
```

A cgroup is unfenced when its `cpuset.cpus` is empty or holds every
online CPU. Kernel 5.15 refuses to set an empty list back on a cgroup
that has tasks in it (`No space left on device`), so the release writes
the online CPUs instead, which are the same CPUs an empty list inherited.
A reboot empties them again. If a fence outlived everything, run
`packetframe detach`, or write the online CPUs by hand:

```sh
online=$(cat /sys/fs/cgroup/cpuset.cpus.effective)
for c in /sys/fs/cgroup/*/cpuset.cpus; do
  case $c in */system.slice/*) continue ;; esac
  [ -n "$(cat $c)" ] && echo "$online" > $c
done
```

## IRQ affinity before attach

VPP workers are poll-mode: each one owns its CPU at 100% duty cycle
from the moment it spawns. On the reference NIC every CPU carries an
rx-queue IRQ (18 cores = 18 queues, no idle silicon), so without
operator action some of those IRQs fire on the cores the module derives
for VPP — and production softirq then fights hot pollers for the same
CPUs. The first primary attach (2026-08-13) ran exactly that
experiment, involuntarily: load ~10, management ssh dropped, `birdc`
past its 10 s budget, and VPP itself starved into a supervisor restart
loop. Traffic stayed on the eBPF tier throughout — the fallback design
held — but the box was degraded until the daemon was stopped.

So the overlap is a **checked precondition**, and **attach fixes it
itself**: any member port's queue IRQ whose *effective* affinity is on
a VPP core is re-pinned onto the CPUs that are neither VPP's nor
isolated, keeping whatever of its existing mask survives, and the
attach log says so (`moved a NIC queue IRQ off the cores VPP will
poll`). An IRQ with nothing surviving (the default spread pins one per
core) gets a single CPU, and consecutive ones get different CPUs, cpu0
last — a controller handed a wide mask delivers to one CPU in it, so
writing the same wide mask for each would pile them all onto cpu0.
Attach then re-reads where each IRQ actually fires and **refuses** only
if the kernel did not follow — a kernel-managed or driver-pinned IRQ.
When attach adopts a surviving VPP whose threads are observed on cores
outside the derived map, it runs the same move against those too; there
a kernel that does not follow is a warning, not a refusal, because
refusing after adoption would leave that VPP unsupervised.

**Every other NIC's queue IRQs are moved too**, ports VPP does not own
included. Their hardirq and NET_RX softirq, fast-path's xdpgeneric among
it, run wherever the IRQ is delivered, and CFS cannot preempt them. A
worker or main thread sharing a core with that load can be stalled for as
long as it lasts. VPP aborts when a worker misses its barrier for 1 s
(`worker thread deadlock`, then SIGABRT). The lab reproduced exactly
that with a 3 s stall on a worker core during a fresh load, with `eth0`'s
queue IRQs delivered on VPP's main core and both workers. For these
ports, a kernel that does not follow is a warning (`queue IRQs of ports
VPP does not own still fire on VPP's cores`), not a refusal: they cost VPP
time, but refusing would leave the box without VPP.

**The move is kept, not only made once.** A port that is re-opened (a
speed change, a udapi reconfig at boot, a WAN change) requests its IRQs
again, and the kernel's default spread puts queue N back on CPU N, VPP's
cores included. On the lab, udapi's `sfp-auto-detect` did that to an
empty SFP port three seconds after attach. So every 2 s, whatever state
VPP is in, the daemon checks every NIC again and moves any queue IRQ it
finds on VPP's cores, writing nothing when nothing drifted. Moves are
logged and recorded as `nic_irqs_moved` at most once per 5 minutes, so a
port that renegotiates every 20 s does not fill the event log. An IRQ the
kernel will not move is a warning, once per set of such IRQs, and so is
a check that cannot move one at all (an affinity write the kernel
refused, or no CPU left to move to). When this loop replaces an adopted
VPP, the guard stops excluding the cores the adopted one was observed
on: the replacement runs on the derived map.

`packetframe feasibility` reports a planned move as a non-blocking
**WARN** on `vpp.irq-affinity`, not a pass: whether the kernel honours
the mask is only known once it is written, which a probe never does.
It **fails, required**, only when there is no CPU left to move to.

This used to be a refusal with the fix spelled out for an operator to
apply by hand. On UniFi a hand-written affinity is gone at the next
reboot, provision cycle or ring resize, so the refusal fired after
every one of them. The moves are not undone on detach: putting an IRQ
back on a CPU VPP no longer uses would only re-create the conflict for
the next attach. (The queue-0 placement for keeps that pin to queue 0
is different, and is restored: see [the kernel path for exempt
traffic](#the-kernel-path-for-exempt-traffic).) With a config that
declares the module, the no-CPU-left failure is `required`: it makes
the summary read "vpp-offload attach BLOCKED" (exit non-zero) rather
than PASS. Effective, not
permitted: a `0-17` wildcard mask still delivers to exactly one CPU,
and that CPU either is or is not about to become a hot poller.

Manual remediation is now only for the case attach refuses — the
kernel did not move delivery. Try a CPU by hand to see whether the IRQ
moves at all:

```bash
echo <cpu-list outside the VPP cores> > /proc/irq/<N>/smp_affinity_list
cat /proc/irq/<N>/effective_affinity_list
```

If the effective CPU does not change, the IRQ is not movable from
userspace and VPP cannot share that host's cores with it. The affinity
write does not persist across reboot; attach re-applies it every time,
and while VPP runs the 2 s check above re-applies it after a udapi
provision cycle or a ring resize re-spreads it.

**A refusal no longer takes the fast-path down with it.** It used to.
Any module that failed to come up made the loader unwind every module
attached before it and exit, so a vpp-offload refusal removed the eBPF
tier too — the daemon exited, systemd looped on restarts, and the box
forwarded through the kernel with no fast-path at all. The 2026-08-14
primary incident below was fifteen of exactly that; the lab rig
reproduced it on demand (2026-09-23) by moving one member IRQ onto a
VPP core. A reboot of any box with packetframe enabled at boot and
vpp-offload configured would have done it every time.

Now vpp-offload's failure to load or attach **degrades** the daemon
instead: the fast-path stays attached and forwarding, and vpp-offload
is reported, not omitted —

```
  vpp-offload: DEGRADED
    startup  DEGRADED — did not come up at startup: <the refusal>. The eBPF
             fast-path is forwarding on its own and nothing is offloaded ...
```

— and `packetframe reconfigure` names it the same way rather than as
"added to config". `packetframe_vpp_health{state="degraded"}` reads
`1` and `packetframe_vpp_steered` reads `0`, so the healthy-series
alert fires rather than finding no series.

Before running on, the loader releases whatever an earlier daemon left
for adoption, from vpp-offload's state file — the same routine
`packetframe detach` runs: MCAM steering removed, the recorded VPP
killed, VFs and hugepages handed back. A preserved VPP still carrying
steered traffic is exactly what a bring-up that fails before adoption
would otherwise leave behind, unsupervised, on a frozen table. **If
that release fails, the daemon does not degrade**: it aborts as before,
and the error carries both the refusal and why the release failed.

Fix the cause, then run the full sequence — **not** a bare restart:

```bash
systemctl stop packetframe && packetframe detach --all && systemctl start packetframe
```

A reload cannot start a module that failed to attach, and a plain
`systemctl restart` preserves the fast-path's pins on the way down,
which the next start then refuses — turning a degraded daemon into a
stopped one. Every other module keeps the all-or-nothing rule; see
`DEGRADE_ON_START_FAILURE` in the loader for why.

**`ethtool -G` resets it too.** Resizing a ring tears down and
rebuilds the port's queues, and the driver re-spreads the rebuilt
queues' IRQs across all CPUs — silently undoing the pinning. Measured
on the primary (2026-08-14): a diagnostic ring resize on eth3 the
previous evening put all seven of its queue IRQs back on the VPP
cores, and the next attach refused fifteen times under systemd
auto-restart until the operator re-pinned. Attach now re-pins at every
attach, so a resize no longer blocks the next start, and a resize while
VPP is running is repaired by the next 2 s check (`nic_irqs_moved`), so
no restart is needed after one. Until that check, up to 2 s, the
re-spread IRQs share VPP's cores.

**The daemon's control-plane threads go where the interrupts are
not.** Moving member IRQs off VPP's cores concentrates them, and the
softirq of every generic-XDP packet they carry, on the CPUs that
remain. On the primary (2026-09-26) a full reload of ~1.09M routes ran
at 1,773 routes/s, with the busiest daemon threads (`vpp-supervision`,
`pf-drift-scan`, two `packetframe-fib`) on cpu1 and cpu2. A lightly
loaded shadow converges the same table in under 60 s. So after both
IRQ passes attach derives the CPUs that are online, not cpu0, not
isolated, not VPP's (derived or observed), and deliver no queue IRQ of
**any** NIC on the host (effective affinity, read after the moves). It
places those threads there:

```
INFO control-plane threads placed off NIC queue IRQs and VPP's cores cpus=5-9 placed=2 disjoint=0 failed=
```

The line comes only once the attach has succeeded. A failed attach
degrades the daemon, and a placement made on the way to the failure
would outlive the module that justified it. `placed` counts the threads
it narrowed: the fast-path runtime, the supervision loop, the drift
scan and the FDB mirror. Fast-path blocking threads started later
place themselves. Only this process's own threads are touched. Each is
re-identified by its start time around the write, so a thread id that
exited and was reused elsewhere is not narrowed. Placement only narrows
a thread's existing mask. It
never adds a CPU the daemon was not allowed, so a systemd
`CPUAffinity=` survives. A thread whose mask shares nothing with the
set is left alone (`disjoint`), and that is also how to opt out: pin
the daemon away from the set. VPP itself is spawned from the daemon's
unplaced mask, not the supervision thread's: the thread is widened for
the spawn and narrowed again after. Otherwise VPP's unpinned helper
threads would inherit a one- or two-CPU mask that the next adoption
reads back as VPP placement.

**On the reference NIC this is usually a no-op.** Every CPU carries a
queue IRQ of every port (18 cores, 18 queues), so after the moves no
candidate is left, and attach logs this once and leaves the threads to
the scheduler:

```
INFO no CPU is free of NIC queue IRQs outside VPP's cores, cpu0 and the isolated set; control-plane threads left where the scheduler puts them vpp_cores=11,13-17 irq_cpus=0-10,12
```

It is not an error and never blocks attach. To give the control plane
a CPU of its own there, free one of interrupts first: fewer queues
(`ethtool -L`) or an IRQ layout that leaves a CPU empty. Unlike the IRQ
moves, which the 2 s check keeps, this placement is computed at attach
only: a udapi re-spread while VPP runs can move IRQs onto the
control-plane CPUs, and the threads are not re-placed until the next
restart.

### The NIC mailbox IRQs go onto VPP's main core

On an RVU NIC (the OCTEON family) a VF reaches the admin function (AF)
through mailboxes, and its PF relays every message with a 6 s timeout.
VPP's octeon driver opening its VFs is a burst of those round trips:
each port's queues, and its buffer pools in the one NPA LF the first
VF owns and every later port borrows. The AF's, the PFs' and the
kernel VFs' mailbox, FLR and ME interrupts register with the kernel's
default mask, which delivers on cpu0, and the work they hand off runs
there too. cpu0 also takes every port's queue-0 IRQ, and while a fresh
VPP loads, steering is off and the transit load runs as XDP softirq on
the control cores.

The reference deployment lost a port to that. After a wedge, every
fresh VPP logged `AF not responding to VF0 messages` on the PF relaying
for the pool-owning VF, the aura inits for a later port's queues failed
(`NPA_AQ_ENQ` error -16, an SMMU fault, `Failed to get pool(N)
context`), and VPP brought the port up anyway: receive aura limit 0,
send queue full from the first second (`no free tx slots`). Which pools
failed changed from restart to restart. The lab reproduced it by
starving cpu0 alone with a SCHED_FIFO busy loop during fresh starts:
the AF timeout every time, VPP's API ready in 6-13 s instead of 2 s,
and one start in five with the second port's receive pool dead. The
same loop on another CPU did nothing in five starts, and with the
mailbox IRQs moved off cpu0 it did nothing in five more.

So attach pins them **onto VPP's main core**, before VPP opens its VFs,
and the IRQ guard keeps them there (a VF the kernel re-creates
registers its mailbox afresh, on the default mask). The main core is
the one CPU the guard keeps free of queue IRQs, so no softirq lands
there, and the main thread is not a poll-mode thread. Mailbox traffic
is small next to a queue's: about 15 interrupts a second in steady
state on the reference deployment, a burst when VFs open. The queue
IRQ readers skip these IRQs (they are among a PF's MSI vectors), so
neither the clearing above nor the guard moves them back off. They are
told apart by the handler name the kernel shows under `/proc/irq/<n>/`:
an `RVU…` name ending in `Mbox`, `FLR` or `ME` (`RVUAF Mbox`,
`RVUPF1_FLR0`, `RVUPFAF Mbox`). An adopted VPP whose `vpp_main` thread
is not on the derived main core (placed under another config) may run a
worker there, so for it the mailbox IRQs are only kept off its cores, as
before this placement, until the next VPP is spawned on the derived map.
Not restored on detach, like the queue IRQ moves. To see them:

```bash
for d in /proc/irq/*/RVU*; do i=${d#/proc/irq/}; i=${i%%/*}; \
  echo "$i ${d##*/} -> cpu $(cat /proc/irq/$i/effective_affinity_list)"; done
```

### The kernel PF waits for the attach pass

A VF's mailbox messages reach the AF through its port's kernel PF,
over the same PF-to-AF mailbox the PF's own messages use. VPP's octeon
driver opens one NPA (buffer pool) LF for the whole process, on the
first device it opens, so every later port's pools are created through
the first port's VF and so through the first port's kernel PF. The
rx-mode kick above is that same PF's own message (`NIX_SET_RX_MODE`).
Until this change the first port was kicked as soon as it settled,
while VPP was still setting up the next ports' pools through its
mailbox.

On the reference deployment that mailbox stalls at fresh VPP starts
(`AF not responding to VF0 messages` on the PF relaying for the
pool-owning VF, in pairs 6 s apart), and what followed a stall was
worse than a failed pool: two of VPP's aura inits landed in the kernel
PF's own pool LF and killed two of its receive queues (six days of
partial loss on that port before anyone saw it), and on another start
a later port came up with a send queue that never drained. The stall
itself comes from the AF's mailbox work being starved on a loaded
host: gateways running the same kicks under lighter control-plane load
have never logged one. But a PF-side message in the middle of the pool
setup holds the PF's mailbox lock while the AF is slow, in exactly the
window where VPP gives up on a message (after 3 s) that the kernel is
still relaying (for 6 s), and where late replies were misparsed
(`INVALID ID (0x0) from PF1:VF11` on a box with no VF11).

So a pass that opens devices sends no kernel PF message until it is
over. Every member is then kicked once. When a step of the pass took 2 s
or more, the mark of a VF message VPP gave up on, the kicks also wait
until 7 s after that step, the kernel's relay timeout plus a second, so
its relay is over first. Both are recorded as one `pf_mailbox_held`
event per fresh start (a warning when it also waited). The cost: a
fresh VPP's ports hear only their own MAC (no multicast, and on a bridge
member nothing for the hosts behind it) until the whole pass is done,
typically a second or two, plus the wait after a slow step. A fresh
start already has the eBPF tier carrying transit, which reaches the
PF's own MAC throughout. An adopted VPP opens no device, so its ports
are still kicked one by one.

Nothing else PacketFrame sends through a kernel PF happens during a
fresh attach: steering rules (`ethtool -N`) are torn down before VPP is
spawned and installed only after verify, and the kernel-path counters
(`ethtool -S`, which asks the AF for the port's MAC statistics) are
read only on steered ports. Moving IRQs (the mailbox placement above,
the IRQ guard) writes `/proc/irq` and sends no mailbox message.

To read it after a fresh start:

```bash
packetframe events --since 1h --module vpp-offload | grep -E "pf_mailbox_held|adoption_path"
dmesg | grep -E "AF not responding|NPA_AQ_ENQ|INVALID ID"
```

A `pf_mailbox_held` warning (`waited_ms` above 0) with `AF not
responding` beside it is the starved mailbox again: the kicks stayed out
of it, and the remaining lever is where the AF's mailbox work runs.

### A port is up in VPP but passes nothing: `PORT QUEUES DEAD`

Verify reads every port's queues (`show device debug`) as well as the
FIB, because a port whose buffer pool never initialised is admin-up,
link-up and fully routed, and forwards nothing. It fails the pass when:

- a receive queue's aura has **limit 0** (`aura: id 0xe count 0 limit 0
  avail 0`): its pool was never enabled. One reading is decisive.
- a send queue is **full on two readings 250 ms apart** (`n_enq 1024
  sq_nb_desc 1024`): completions are not coming back. A healthy queue
  at line rate holds a few dozen. Full means exactly the queue size:
  an `n_enq` near 2^32 (`n_enq 4294958846 sq_nb_desc 1024`) is the
  driver's count gone below zero on a working port, not a full ring,
  and is not judged (0.6.12 judged it, and restarted healthy VPPs).

The inbound-first steer runs the same check on its subset verify and
holds with `ports that cannot pass traffic: …`. The full verify line
reads `FIB OK, PORT QUEUES DEAD — steering refused,
VPP to be restarted` and names each queue. Unlike a dark port, this
**is** restart-worthy: the pools are created when VPP opens the device,
so a fresh VPP is the remedy, and the supervisor starts one under its
usual backoff while traffic stays on the eBPF tier. To look by hand:

```bash
vppctl -s /run/packetframe/vpp/api.sock.cli show device debug | grep -E "^device|primary interface|aura:|n_enq"
dmesg | grep -E "AF not responding|NPA_AQ_ENQ|smmu.*event"
```

A restart that keeps failing this way means the mailbox is still
starved: check the mailbox IRQs above, and what else is saturating
cpu0 and VPP's main core during the load.

### A port stops passing traffic while steered: `PORT QUEUES STUCK`

Verify reads the queues only when a VPP is new. A send queue can also
stop on a VPP that has forwarded for days: the link stays up, every
route stays right, and everything routed out of the port is dropped at
enqueue. VPP's error counters show it as `<port>-tx no free tx slots`
climbing by thousands a second.

So while steered, the daemon reads `show device debug` again every
10 s, with the same rules as verify (a receive aura at limit 0, or a
send queue full on two readings 250 ms apart). On the same scans it
also judges:

- **a send queue the NIC has disabled.** VPP's NIC library logs the
  interrupt to VPP's stderr (`<state-dir>/vpp-diag/vpp-<start>.log`):
  `nix_lf_q_irq() … pf=2, vf=0` followed by `SQ=0
  NIX_SQINT_SQB_ALLOC_FAIL` and `SQ=0 NIX_SQINT_LMT_ERR, errcode 6`. The
  queue was filled past the buffers the NIC gave it, and the NIC stopped
  taking anything into it. VPP is not told: every packet routed out of
  that port is dropped by the NIC without its buffer coming back, so the
  port is dark and VPP's buffer pool drains. Nothing but a fresh VPP
  brings the queue back. The `ports` row reads `<port> (<device>) tx
  queue 0 was disabled by the NIC (NIX_SQINT_LMT_ERR, errcode 6; …)`.
- **a buffer pool almost empty**: under 5% of `show buffers`' total free
  or cached. Receive queues are refilled from the pool, so an empty pool
  stops receive on every port at once, while VPP, its API and every
  route stay healthy. The `ports` row reads `vpp (buffer-pool/<pool>)
  buffer pool <pool> is exhausted (…)`.

One faulty scan is not acted on, because a saturated port can read full
at both looks and a burst can draw the pool down. A queue or pool
faulty at every scan for **20 s** is stuck:

- the `ports` row turns Unhealthy and reads `PORT QUEUES STUCK:
  <port> (<device>) tx queue 0 is full and not draining …`, and overall
  health is Unhealthy;
- the daemon replaces VPP the way `packetframe vpp restart` does. The
  event log records a `vpp_restart` with a request id starting
  `queues-`, and the restart's milestones follow as for an operator
  restart. Traffic is on the eBPF tier while the fresh VPP loads, and
  that VPP's verify reads its queues before anything is steered back.

Before that restart it writes down what the stuck queue looked like,
because a fresh VPP clears the state that explains it. The report is
`queues-<unix seconds>.txt` in the diagnostics directory
(`<state-dir>/vpp-diag/`, owner-only, the newest five kept), and the
journal names its path (`stuck port queues written down before VPP is
replaced`). It holds:

- VPP's view, taken while the stuck VPP still runs: `show device
  debug`, `show buffers`, `show errors`, `show hardware-interfaces
  detail`, `show threads`;
- the NIC's view, from the kernel's RVU debugfs
  (`/sys/kernel/debug/octeontx2`): the resource map `rsrc_alloc`, and for
  the stuck queue's VF every NIX send-queue context (`nix/sq_ctx`) and
  the NPA aura contexts VPP's pools use (`npa/aura_ctx`);
- the kernel log's last 300 lines.

What it tells apart: VPP's `n_enq` is a count the driver keeps itself,
packets added on enqueue and buffers taken back once the hardware frees
them. A send-queue context whose head has caught up with its tail means
the hardware sent everything and the count drifted to full; one still
holding descriptors, or in an error state, means the hardware queue
halted. Any part that cannot be read says why in the file, and nothing
in the report holds the restart up.

It restarts **at most once every 15 min**. A queue that sticks again
inside that gap is reported on the `ports` row and the journal (`PORT
QUEUES STUCK again within the restart gap`) and left alone: a restart
did not keep it moving, so another one would only add the reload's
interruption to the drops. Look at the port by hand then:

```bash
vppctl -s /run/packetframe/vpp/api.sock.cli show device debug | grep -E "^device|primary interface|aura:|n_enq"
vppctl -s /run/packetframe/vpp/api.sock.cli show errors | grep -i "no free tx"
ethtool -S <port> | grep -iE "pause|cgx_txstat"
dmesg | grep -E "AF not responding|NPA_AQ_ENQ|NIX_AF"
```

#### A send count below zero: `VPP SEND COUNT BELOW ZERO`

The octeon driver's normal send path bounds what it hands a send queue
only by its own count, `n_enq`: packets handed in, less buffers the NIC
has freed back. It does not ask the NIC how full the queue is (only the
traffic-manager path does). The NIC frees every segment of a chained
packet, so each chained packet sent leaves the count one lower per
extra segment, and over days it runs below zero. `show device debug`
prints it unsigned, so it reads as a huge number above the queue's
size:

```
n_enq 4274970260 sq_nb_desc 1024
```

From then on nothing bounds the queue, and a burst can overfill it:
the NIC disables it, as above. A small negative count ends as a queue
stuck at full (`no free tx slots`, one port dark); a large one ends with
VPP handing the disabled queue every buffer it has, and nothing
forwarding at all.

The daemon reports each such queue once per VPP: a journal warning,
`VPP SEND COUNT BELOW ZERO`, and a `vpp_tx_count_negative` event with
the count. It does not restart VPP for it, since a VPP can run for days
below zero without the burst that overfills the queue. A fresh VPP
starts the count over, so replace VPP at a quiet time:

```bash
packetframe vpp restart
```

and watch the count on the fresh VPP:

```bash
vppctl -s /run/packetframe/vpp/api.sock.cli show device debug | grep -E "^device|sq_nb_desc"
```

Taking the port out of steering moves its traffic to the kernel path
until the cause is found. `packetframe vpp restart` by hand is allowed
at any time, gap or not.

## Constraints worth knowing before you debug

- **`packetframe feasibility --config …` can disturb links.** It tries
  XDP on each fast-path `attach` interface, including `generic` and `tc`
  ports. It skips unsafe native XDP on pre-6.8 rvu-nicpf but still tries
  generic XDP. Bare `feasibility` and `run` skip these trials.
- **`reconfigure` accepts only the steering inputs, `drift-accept6` and
  `unresolvable-accept6`.** `steer`, `direction` / `steer-direction`,
  `steer-exempt`, `v6-divert` and `steer-keep6` apply as an MCAM
  reconcile, `drift-accept6` at the next drift scan,
  `unresolvable-accept6` at the next status publication. Everything else —
  `port` membership, `cores`, `vlans`, `expected-routes`, `hugepages`,
  `steer-capacity`, `v6`, `loopback-address` / `loopback-address6`,
  `local-route` / `local-route6`, `require-table-complete` and
  `vpp-binary` — is fixed at VPP's start or at VF acquisition, and each
  is refused **by name** with what to do about it. A daemon whose running config silently differed from
  the file you just edited is how the wrong thing gets debugged for an
  hour.
- **Restart ordering is stop → detach → start.** This bit production
  twice. A plain `systemctl restart` leaves the previous attachment's
  pins in place and the next start refuses them. Two forms, and they are
  different operations:
  - `detach --all` tears **everything** down, VPP included: traffic
    falls back to the eBPF tier and the next start brings VPP up fresh
    (a full resync, then the canary levers again). The safe form, and
    the one every recovery message names.
  - `detach --keep-vpp` tears down every other module's pins and leaves
    VPP, its VFs, hugepages and steering rules running for the next
    start to adopt — steered traffic keeps flowing across the restart.
    The `systemctl stop` leaves a preserved route ledger when VPP was
    converged, and the start that finds it adopts without reading VPP's
    FIB or unsteering at all: measured on the reference router at zero
    unsteered time (1 of 420 probe packets lost, to fast-path's link
    bounce). Without a preserved ledger the adoption falls back to
    reading VPP's FIB, which measured ~3 minutes unsteered — [What a
    keep-vpp restart costs
    now](#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger).
    The form for a same-version config restart of a steered box (a
    PacketFrame **version upgrade** uses `detach --all` with the old
    binary instead; see the README's "Upgrading"):

    ```bash
    systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe
    ```

    Every module other than vpp-offload comes down whatever the config
    declares — it is a restart, so a module the edit removed does not
    stay behind. VPP is kept only for a restart that can adopt it, and
    `detach --keep-vpp` checks that before tearing anything down,
    refusing by name when:
    - the edit changed something VPP fixes at attach: `port` lines
      (including `cores`, `vlans` and `vlans all`), `expected-routes`, `hugepages`,
      `steer-capacity`, `v6`, `loopback-address`, `loopback-address6`,
      `vpp-binary`, `local-route` or `local-route6`. Adoption neither applies nor undoes these — a
      dropped VLAN's subif would keep taking steered ingress, unmanaged.
      Steering levers and `steer-direction` are fine; adoption applies
      them;
    - the config no longer has a `vpp-offload` section;
    - there is no vpp-offload record in the config's `state-dir` — no
      VPP running, or a `state-dir` edit the next start would look past.
      The same goes for `bpffs-root`: a path edit needs `detach --all`
      under the **old** config, then start;
    - the record predates this check (first restart after upgrading to
      it).

    The daemon's adoption applies the same checks, so a restart that
    skipped the preflight fails the start rather than adopting.
- **The ntuple table holds 16 rules per port by default, and
  `npc/mcam_info` will not tell you that.** The driver rejects an
  out-of-range `loc` with `EINVAL` rather than assigning one. The module
  asks the NIC via `ETHTOOL_GRXCLSRLALL` and takes the highest free
  slots. The debugfs figures (2,048 entries, ~1,700 available) are the
  classifier pool every PF and VF draws from, not any one port's table.
  `packetframe feasibility` reports the real free count under
  `vpp.steering.budget`.
- **Raising the rule budget: `steer-capacity`.** The 16 is octeontx2's
  default carve-out from that pool, exposed as the runtime devlink
  parameter `mcam_count`. With `steer-capacity N` the module sets it on
  every steerable member at attach, before the budget is read. Verified
  on the EFG (2026-09-24): 32 through 256 accepted, and a rule at
  `loc 40` — refused at the default — inserted afterwards. Three driver
  facts to know: it will not resize a table holding rules (so an
  adopted, steered port keeps its table until it is unsteered and the
  module restarted — the attach log says so); a short allocation is
  silent, so the module judges by reading the table back and restores
  the old size if the table shrank; and the value resets at reboot,
  which is why the module asserts it at every attach rather than
  leaving it as hand state. By hand, on a port holding no rules:
  `devlink dev param show pci/<addr> name mcam_count` (this iproute2
  needs `name`), where `<addr>` is the target of
  `/sys/class/net/<port>/device`.
- **VPP's egress MTU is the kernel port's MTU, mirrored at attach.** VPP
  applies a parent's L3 MTU to its subifs and falls back to 9000 for an
  interface nobody set, so the module sets each VF's L3 MTU from
  `/sys/class/net/<port>/mtu` (re-asserted on adoption). That is what
  makes a jumbo frame from a trunk draw ICMP frag-needed — sourced from
  `loopback-address` — at a 1500-byte transit port instead of leaving
  oversized. One MTU per port: a VLAN on a trunk whose kernel MTU is
  lower than the port's is not mirrored separately. An MTU changed on the
  kernel side takes effect in VPP at the next attach — a supervised VPP
  restart re-reads it — not while VPP keeps running.
  `vppctl show interface` prints each interface's `mtu`.
- **A port must be administratively UP before it can be steered.**
  `otx2_get_rxnfc` gates on `netif_running`, so a down port answers
  `EOPNOTSUPP` to both the insert and the rule-count query — which reads
  like the NIC lacks ntuple rather than like the link being down.
  `ethtool -k <if> | grep ntuple` says `on` either way and will not
  disambiguate it.
- **`ethtool -n` prints the COMPLEMENT of the mask it stores.** Its CLI
  `m` argument means "bits to ignore" and it inverts on the way in and
  on the way out, so a /24 you typed as `m 0.0.0.255` displays as
  `0.0.0.255` and sits in `ethtool_rx_flow_spec.m_u` as `ff ff ff 00`.
  In the struct a set bit **matches**; zero ignores. Do not infer the
  wire format from the display — read it with `ETHTOOL_GRXCLSRULE`
  (`/root/dumpspec.py` on the shadow does exactly this). Believing the
  display cost one merged PR and one failed steer.
- **`ethtool -N` exits 0 when the insert fails.** It prints
  `rmgr: Cannot insert RX class rule: ...` to stderr and returns success,
  so any check shaped like `if ethtool -N ... >/dev/null 2>&1` reports
  every location as working. Confirm with `ethtool -n <if>` and look for
  the `Filter: <loc>` block.
- **The first steer is guarded against an incomplete table — but only
  where there is a completeness authority** (`integrity-authority birdc`
  or `frr`). Verification samples what the *ledger* holds, so a table
  that is merely missing prefixes verifies clean. That is why the guard
  is a separate comparison against the authority — bird's own route
  count, or FRR's counts plus End-of-RIB from every declared upstream —
  published by the fast-path integrity checker and consulted by every
  steer, not by the verify. Where no publisher exists,
  `require-table-complete off` hands the judgement back to you, and rung
  0's soak is what discharges it: the `unresolvable`, `withheld` and
  `installing` counts must all read zero before you turn the first
  lever — **and no `route-feed` row may be present**. Those three counts
  cannot describe an update that never reached VPP at all, which is why
  that row is a separate condition on the same gate.
