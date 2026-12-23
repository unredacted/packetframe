# PacketFrame FIB operations runbook

This runbook covers the Option F PacketFrame FIB forwarding path: what the
pieces are, how to tell it's healthy, what to do when it's not, and
how to roll back to the kernel-FIB path if something goes wrong.

## Contents

- [Architecture at a glance](#architecture-at-a-glance)
- [Healthy operation](#healthy-operation)
- [Everyday inspection commands](#everyday-inspection-commands)
- [Connected fast-path (v0.2.1)](#connected-fast-path-v021)
- [WAN egress](#wan-egress)
- [Restarts: the route ledger](#restarts-the-route-ledger)
- [Replicating the ledger to a standby](#replicating-the-ledger-to-a-standby)
- [Cutover and rollback](#cutover-and-rollback)
- [Triage by symptom](#triage-by-symptom)
- [Resolved items](#resolved-items)

## Architecture at a glance

```
   bird (BGP RIB)                         kernel FIB
      │                                       │
      │  iBGP over TCP (RFC 4271)             │  local delivery +
      │  bird best-path → packetframe         │  connected + static
      ▼                                       │
   packetframe BgpListener ─┐                 │
                            ▼                 │
                    FibProgrammer             │
                            │                 │
          ┌─────────────────┼─────────────────┐
          ▼                 ▼                 ▼
       FIB_V4          NEXTHOPS         ECMP_GROUPS   (BPF maps)
          │                 │                 │
          └─────────┬───────┴─────────────────┘
                    ▼
               fast-path XDP (in-kernel)
                    │
                    ▼
             XDP_REDIRECT / XDP_PASS
```

- **BgpListener** (the recommended forwarding feed) accepts the
  routing daemon's iBGP session — FRR on the reference router,
  through a phantom AnyIP listen address (see "Feeding from FRR
  instead of bird"), or bird over loopback. The daemon's export
  policy runs after best-path selection, so we get exactly one
  UPDATE per prefix with its chosen nexthop. Translated to
  `RouteEvent::Add`/`Del`. **BmpStation** is also available behind
  the `RouteSource` trait but bird's BMP doesn't ship RFC 9069
  Loc-RIB. See the section "When to use `route-source bmp`
  instead" near the bottom.
- **FibProgrammer** owns the BPF map write path. Allocates `NexthopId`s
  and `EcmpGroupId`s with refcount + free-list dedup.
- **NeighborResolver** subscribes to kernel neighbor multicast
  (`RTM_NEWNEIGH`/`RTM_DELNEIGH`/`RTM_NEWLINK`/`RTM_DELLINK`) and
  writes MAC + ifindex into `NEXTHOPS[id]` via a seqlock.
- **fast-path XDP program** (in kernel) consults `FIB_V4`/`FIB_V6` LPM
  tries, follows the `FibValue → NEXTHOPS[idx]` chain (or `ECMP_GROUPS`
  for multipath), and redirects with `bpf_redirect_map`. Gated on the
  `FP_CFG_FLAG_PACKETFRAME_FIB` bit in the CFG map; kernel-FIB mode bypasses
  all of the above and calls `bpf_fib_lookup()` as before.

### Route capacity

Per address family, the route mirror admits at most as many prefixes as
the pinned FIB map has slots (never more than the compiled maximum). A
prefix holds its slot while it is in the mirror, and also after a
withdrawal whose map delete failed: the kernel entry is still there and
still forwarding, so the slot, the repair debt and the IDs it points at
stay until a retried delete lands. Each family also admits at most eight
advertisements per prefix slot in aggregate, 256 peer/path
advertisements for any one prefix, and eight distinct nexthops per
advertisement. Refreshing an advertisement that already exists, or
adding one to a prefix that already holds a slot, uses no new slot.

At the limit, PacketFrame keeps forwarding what is installed and keeps
applying refreshes and withdrawals. It refuses the new route, logs
`route admission limit reached; awaiting a complete feed replay` once,
withholds readiness, and after 60 seconds requests a full replay of the
feed. If the replay also exceeds capacity, the session keeps applying
updates, and a withdrawal, peer departure or sweep that frees a slot
schedules another replay after the same delay. A clean replay restores
readiness. A feed that stays too large needs fewer exported routes or
paths. A refused local route (`local-prefix`, `fallback-default`) needs
a daemon restart, which seeds them from the kernel again, before
readiness returns.

A failed withdrawal delete fails every GC that retries it, which is what
keeps the route source from reporting the session reconciled; the
`GC recompute failed; prefixes retained for the next GC` warning names
it.

## Healthy operation

Indicators that the PacketFrame FIB path is working:

- `packetframe status` reports `forwarding-mode: packetframe-fib`.
- `fib_hit` counter climbs; `fib_miss` is low relative
  to it (misses indicate prefixes that arrived in XDP before bird
  announced them, or prefixes in the allowlist that bird doesn't cover).
- `fwd_ok` climbs (the shared success counter; custom and kernel FIB
  both increment it on redirect **acceptance** — under generic XDP the
  kernel can still drop the frame silently after the count; see
  `generic-mode-performance.md`, "Silent TX drops under generic XDP").
- `pass_no_neigh` stays below ~1% of matched traffic (`matched_v4 +
  matched_v6`) once the table has converged, and does not trend up.
  Judge it as a rate over 60 s, never from the lifetime total. A
  small floor from neighbours that never answer (dead hosts inside a
  local-prefix, peers that filter ARP/ND) is normal; a sustained climb
  above your converged baseline means nexthops are losing resolution
  and not regaining it — see the triage entry below.
- `packetframe status` shows `nexthops (incomplete)` and `nexthops
  (failed)` at or near zero once the table has converged.
- The fast-path `neigh-resolver` row is healthy and its `last ok` age is a
  few seconds; an idle resolver still makes progress every second.
  `restarts 0` is the norm. Overruns, each matched by a resync, are not
  faults: they are notifications the kernel dropped and the resolver
  recovered. See the triage entry
  [nexthops stuck `incomplete` while the kernel neighbour is
  REACHABLE](#symptom-nexthops-stuck-incomplete-while-the-kernel-neighbour-is-reachable).
- `pass_not_for_us` holds steady as a share of matched traffic. It
  counts allowlisted frames whose destination MAC is not one the router
  receives on at the ingress port: host-to-host frames the kernel is
  bridging past the router on a bridge member, plus every broadcast and
  multicast frame. They go to the kernel untouched, which is correct.
  Near zero on plain routed ports; on a bridge member it tracks how much
  allowlisted traffic stays inside a VLAN. A step change is a triage
  entry below.
- `bmp_peer_down` stays at zero unless a BGP session you expect to
  flap has flapped.
- `nexthop_seq_retry` stays below ~0.01% of `fib_hit` (the
  seqlock retry is ~free on a normal read; sustained retries mean
  the BGP session is churning nexthop MACs nonstop).
- udapi log parse errors: zero (the point of Option F).

Counters live in the `STATS` BPF map. `packetframe status` reads them
out of the pin; no daemon IPC required.

## Everyday inspection commands

### Is packetframe-fib forwarding what you think it's forwarding?

```sh
sudo packetframe status --config /etc/packetframe/packetframe.conf
```

Look at:

- `PacketFrame FIB status:` block: `forwarding-mode`, nexthop resolution
  counts, ECMP group count.
- counter block, especially the `packetframe_fib_*` family.

### Is the route-source session live?

For the recommended iBGP feed:

```sh
ss -Htnp state established "( sport = :1179 )" 2>&1
# Expect one line: the routing daemon ↔ packetframe on the BGP listener port.
birdc show protocols packetframe                    # bird feed
# State should be "Established" with a non-zero "Routes:" count.
vtysh -c 'show bgp neighbor 192.0.2.202'            # FRR feed (the AnyIP address)
# "BGP state = Established", and prefixes sent in the address-family blocks.
```

For BMP (FRR or future bird with Loc-RIB):

```sh
ss -Htnp state established "( sport = :6543 )" 2>&1
birdc show protocols | grep -i bmp
```

If the session is missing:

- `packetframe` daemon is running: `pgrep -a packetframe`
- bird is running: `birdc show status`
- bird's `protocol bgp packetframe { ... }` block is present and
  bird hasn't logged a session-establishment failure: `journalctl
  -u bird | tail -50`
- packetframe has not refused the connection:
  `journalctl -u packetframe | grep 'accept rejected'`. See
  [who may connect to the route-source listener](#who-may-connect-to-the-route-source-listener).

### Who may connect to the route-source listener

BGP and BMP carry no authentication here, and a loopback or AnyIP
listen address is reachable by every process on the router. So when a
connection comes from this host, the listener asks the kernel who owns
the other end (socket diagnostics, `inet_diag`) before it reads a byte,
and admits it only if the owner is:

- **root**, always. FRR's bgpd opens its outbound sessions as root (its
  real uid stays 0), so on an FRR-fed gateway the socket bgpd connects
  from is root's, not `frr`'s. Measured on the reference lab gateway,
  2026-11-20.
- the account `peer-user <name|uid>` names, if set:

  ```
  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551 peer-user bird
  route-source bmp 127.0.0.1:6543 require-loc-rib peer-user frr
  ```

- with no `peer-user`, the `frr` and `bird` accounts, where they exist.
  Existing configs need no change.

A local connection is also refused if its owner has already closed or
half-closed it, or if it comes from one of this host's addresses with no
socket left behind it. A process could otherwise write a feed, close,
and leave the data queued for us. On 5.15 a closed socket reports root
as its owner.

A remote peer has no socket on this host and is judged as before, by
`peer-from` and `peer-ip`.

The start logs the allowed uids (`local_peer_uids` on the `BGP listener
started` / `BMP station listening` line). A refusal is a WARN naming the
reason:

```
BGP accept rejected: the connecting socket is owned by uid 1000, which may not feed routes (root, the peer-user account, or by default frr/bird)
```

If the routing daemon itself is refused, find the account that owns its
socket and name it with `peer-user`:

```sh
ss -Htnep state established "( dport = :1179 )"   # uid:N is shown when it is not 0
```

The start fails if the kernel has no TCP socket diagnostics
(`CONFIG_INET_DIAG`, `CONFIG_INET_TCP_DIAG`; the `inet_diag` and
`tcp_diag` modules elsewhere), or if `peer-user` names an account the
host does not have. The UniFi gateways' 5.15 kernels build both options
in. They have neither nftables nor iptables' owner match, which is why
the check uses socket diagnostics rather than a packet filter.

### Feeding from FRR instead of bird (`anyip`)

FRR cannot use the loopback pairing bird uses, for two reasons
diagnosed on a live cutover (2026-08-19):

- zebra treats 127/8 as martian: peer NHT never resolves (`show bgp
  neighbor` reports `Last reset: ... No path to specified Neighbor`,
  zero packets, zero log lines) and even with NHT satisfied,
  `bgp_nexthop_set` finds no interface owning 127.0.0.1 and resets
  the connection before OPEN.
- FRR refuses `neighbor <addr>` for ANY address its host owns, at
  config load: `% Can not configure the local system as neighbor`.

So an FRR-fed packetframe listens on a **phantom address**: pick a
small subnet on an interface that forwards nothing (a bridge with no
member ports works), give FRR the gateway address, and point
packetframe at the unused host address with `anyip`:

```
route-source bgp 192.0.2.202:1179 local-as 65551 peer-as 65551 \
  allow-remote peer-from 192.0.2.201/32 anyip
```

`anyip` makes packetframe install `local 192.0.2.202/32 dev lo`
(kernel AnyIP) before binding and remove it at shutdown, so the
route's lifetime never exceeds the daemon's and no hand-installed
kernel state is needed. The FRR side is an ordinary connected
neighbor:

```
neighbor 192.0.2.202 remote-as <asn>
neighbor 192.0.2.202 port 1179
neighbor 192.0.2.202 update-source 192.0.2.201
neighbor 192.0.2.202 timers connect 10
```

Startup refuses an `anyip` address some interface already owns —
that shape can never establish (FRR would reject the neighbor), so
failing attach loudly beats converging into a dead feed. The session
should report Established, and `ss` one line.

Then check that packetframe's `received peer OPEN` journal line says
`graceful_restart=true`. That is what lets it take FRR's End-of-RIB as
the end of a reload instead of inferring it from silence, which a
starved FRR can fake mid-dump (see [the route mirror empties after a
feed reconnect](#symptom-the-route-mirror-empties-after-a-feed-reconnect)).
FRR negotiates it out of the box, so nothing needs configuring for it;
[graceful restart on the feed session](#graceful-restart-on-the-feed-session)
says how to confirm it on the FRR side and what not to change.

### Graceful restart on the feed session

packetframe's OPEN carries the Graceful Restart capability (RFC 4724)
as a **receiving speaker**: Restart Flags 0, Restart Time 120 s, and no
address families, since it keeps no forwarding state of its own across
a restart of its own. It advertises it for one reason: FRR schedules
End-of-RIB toward a peer only when that peer advertised the capability,
and End-of-RIB is how packetframe knows a reload's table is complete.
packetframe sends its own End-of-RIB (IPv4, and IPv6 when negotiated)
right after the session comes up, since it announces nothing.

**FRR needs no configuration for this.** FRR's default graceful-restart
mode is *helper* (FRR 10.1: `GLOBAL_HELPER`, "the default mode"), in
which it advertises the capability itself and handles a peer's. Confirm
on the FRR side:

```sh
vtysh -c 'show bgp neighbors 192.0.2.202' | grep -E 'Graceful Restart Capability|GR Mode|End-of-RIB'
```

On a working feed that shows `Graceful Restart Capability: advertised
and received`, `Local GR Mode: Helper*` (the `*` means inherited from
the global default), `Remote GR Mode: Helper` (packetframe), and
`End-of-RIB send:` / `End-of-RIB received:` listing the families. If
the capability is not `advertised and received`, someone disabled it.
Look for the commands that do:

```sh
vtysh -c 'show running-config' | grep -nE 'graceful-restart-disable|disable-eor'
```

`bgp graceful-restart-disable` (global) or `neighbor <pf>
graceful-restart-disable` turns the capability off; `bgp
graceful-restart disable-eor` (hidden) keeps it but stops FRR sending
End-of-RIB. Remove whichever applies, or if a deployment disabled
helper mode globally on purpose, re-enable it for packetframe alone with
`neighbor 192.0.2.202 graceful-restart-helper`.

**Do not enable `bgp graceful-restart` globally for this.** That puts
all of FRR in *restart* mode, not helper mode: after every bgpd restart
FRR defers best-path selection for the whole router until each
graceful-restart peer's End-of-RIB is in or `select-defer-time` runs
out (360 s by default). It buys packetframe nothing that helper mode
does not already give it. The same goes for `preserve-fw-state`.

**What packetframe does not do as a receiving speaker.** RFC 4724 §4.2
asks a receiving speaker to keep a lost session's routes only for the
families the peer listed with forwarding preserved (FRR's helper mode
lists none), to delete them when the peer's Restart Time passes, and
to purge a family at once when the peer comes back without that
family's F bit. packetframe does none of these. It keeps every route a
lost session had sent until the next session's `InitiationComplete`
garbage-collects whatever that session did not re-send, however long
the peer takes and whatever its capability said. That is how the
listener has always handled a session loss (a `Resync` marks the
routes, `InitiationComplete` sweeps the unmarked ones; see [force a
route-source resync](#force-a-route-source-resync)), and the route
ledger reconciles a daemon restart the same way. It harms no one: the
routes feed only packetframe's own data plane and are never passed to
another speaker, and following §4.2 would empty the PacketFrame FIB for
the whole of every FRR reload. The one receiving-speaker duty it does
perform is the stale-route sweep at the peer's End-of-RIB.

**A bgpd restart can send End-of-RIB over a nearly empty table.** When
bgpd itself restarts (not a session reset: the process; every UniFi BGP
configuration upload is one), it comes back with an empty RIB and brings
packetframe's session up within a second or so, typically before its
upstream sessions have re-learned the table. In helper mode nothing
makes it wait, so it sends what little it has and then End-of-RIB. In
restart mode (`bgp graceful-restart`) the End-of-RIB comes later but can
still be early: bgpd defers best-path selection until every
graceful-restart peer's End-of-RIB is in or `select-defer-time` (360 s)
runs out, then sends what it has, even with transits still loading
(after the reboot of 2026-10-30 they finished about nine minutes after
it). With `integrity-authority frr`, packetframe holds the GC that End-of-RIB
would trigger until the authority reads every declared upstream loaded,
after a reconnect as after a route-ledger seed ([the held
GC](#the-gc-over-earlier-routes-waits-for-frrs-upstreams)).

**Known limitation: without the FRR authority it is not guarded.** Under
`birdc` or `none` packetframe takes that End-of-RIB at its word:
`InitiationComplete` fires with a small `updates_seen` and its GC
removes nearly the whole mirror, which then refills as FRR learns routes
and sends them, the same as a cold load. On the FRR side, `bgp
update-delay <max-delay>` should avoid it: a restarted bgpd then runs no
best-path selection and sends no updates to any peer until every
configured peer has sent End-of-RIB (FRR counts a peer's first KEEPALIVE
as one) or `max-delay` seconds pass. That is untested here; it applies
to the whole router, and an upstream that is configured but down holds
every peer's updates for the full `max-delay`.

### The completeness authority on an FRR-fed box

`integrity-authority` names the daemon packetframe cross-checks its
mirror against, and on an FRR box that is **`frr`**, not the `birdc`
default and not `none`:

```
integrity-authority frr upstream 192.0.2.1 families v4,v6
```

Where IPv4 and IPv6 arrive over different sessions, say so — `families`
binds to the `upstream` it follows:

```
integrity-authority frr upstream 192.0.2.1 families v4 upstream 2001:db8::1 families v6
```

The mirror side of the comparison is the prefixes a route source
delivered. The `local-prefix` host routes and the `fallback-default`
live in the mirror too, but neither FRR nor bird counts them, so they
are left out (`birdc` and `frr` alike). Counting them was harmless on a
full table and fatal on a small one: about 50 host routes beside a
22-prefix feed read as `AuthorityMismatch`, and the steering gate
refused for good. vpp-offload, which counts the routes it was fed,
takes the fallback default off its own count the same way.

`none` was the only honest answer before this variant existed — a
`birdc` that is not installed fails blind every 300 s. The reference
router now runs `integrity-authority frr`; a config still saying `none`
on an FRR box should move to it. `none` is also refused alongside
`require-table-complete on`, because a gate waiting on an attestation
nothing produces defers a first steer forever.

`upstream` **and its `families` are both mandatory, and declared,
never inferred.** Only the operator knows which sessions carry the
table as opposed to consuming it, and which families each one carries.
**Do not list packetframe's own session** — that is the thing being
attested, and listing it makes the authority wait on its own answer.

There is deliberately **no default family set**. A default of both is
wrong in both directions and neither is recoverable at runtime: on an
IPv4-only box it makes the authority refuse forever, because FRR
reports no `ipv6Unicast` statistics and an IPv6 End-of-RIB that will
never arrive reads as not-ready; and omitting a family the session does
carry would attest a mirror nobody checked. The families the count
compares are the **union** of what the upstreams carry — derived, not
declared again.

Why upstreams at all, when `birdc` gets by on a count: before an
upstream has finished loading, FRR's table and packetframe's mirror
fill *together*, so the counts agree the whole way up and the
comparison is vacuous. Measured on the lab gateway (FRR 10.1.2,
2026-09-22): two seconds after `clear bgp` the peer read `Established`
with `endOfRibRecv=false`. Session state alone would have called that
table complete. So the authority also requires End-of-RIB from every
declared upstream, scoped to the **current** session.

Three things disqualify the mirror outright, whatever the counts say,
and they report as `Ineligible` rather than as drift:

| Condition | Why counts cannot see it |
|---|---|
| A declared upstream is down, or has not sent End-of-RIB | Both sides fill together; the comparison is vacuous |
| A session re-established since the last check | The previous reading described a session that no longer exists — and on UniFi a session flap is what an FRR config upload looks like, which is the one event that can introduce a filter under a running daemon |
| Something narrows what FRR exports to packetframe — on the peer **or on a peer-group it belongs to** | At a 1% drift tolerance a filter dropping 5,000 prefixes from a million still reads `Converged` |

The export-policy check is a **blacklist**, and its scope is worth
knowing: `route-map`, `prefix-list`, `filter-list` and `distribute-list`
applied **outbound**, plus `unsuppress-map` and `maximum-prefix-out`, on
the peer or on a peer-group it is a member of. Inbound policies and
plain `maximum-prefix` govern what packetframe sends FRR — nothing, on
a passive listener — and are deliberately ignored, since refusing on
them disqualified a valid config over an inbound route-map. An outbound
`route-map` is read rather than refused on sight: it passes when some
entry is `permit` with no `match` and every lower-sequence entry is a
`permit` too (`set` clauses rewrite, they do not drop). A `deny` before
that entry, no such entry, a `call`/`on-match`/`continue`, or a map
name that is not defined (FRR applies it as deny-all) still narrows.
Only the families the authority attests count: a line inside
`address-family ipv6 unicast` does not disqualify a `families v4`
upstream, and lines outside any address-family block count for every
family. A narrowing
directive outside that set would not be caught. Widening it means enumerating FRR's whole
per-neighbor grammar — every directive missing from such a list refuses
a valid config — so it is a measurement task rather than an edit.

One more condition reports as *unknown* rather than disqualified: an
upstream that is Established with End-of-RIB but for which FRR gives no
`peerUptimeEstablishedEpoch`. Readiness with no session generation
behind it cannot be tied to the session running now, so it is not acted
on — but nothing disqualifying was observed either, so a standing
eligibility is retained rather than withdrawn.

How long a disqualification lasts is set by the checker's **interval**:
it clears only on the next clean check, so a session flap costs one to
two intervals. At the default 300 s that is 5–10 minutes (measured on
the lab rig, 2026-09-22), and on UniFi every FRR config upload flaps
every session. `interval <seconds>` (10–300) shortens it:

```
integrity-authority frr upstream 192.0.2.1 families v4 interval 60
```

Each check runs `show bgp <afi> unicast statistics`, which walks the
whole table. Time it on a full-table box before lowering the interval
there — and time it again during a table refill, because that is when
it is slow:

```sh
time vtysh -c 'show bgp ipv4 unicast statistics json' >/dev/null
time vtysh -c 'show running-config' >/dev/null
```

Every `vtysh` call has a **30 s** budget, and a whole check — counts,
every upstream, the running-config, every upstream again — has
**150 s**, however many upstreams are declared. On an idle box these
reads return in well under a second; during a full-table refill they
wait behind the daemons' own update work, and a 10 s budget was
observed to time out on check after check for minutes. A read that
comes back near 30 s under load means the budget is the next thing to
revisit, not the interval.

Upstreams are read twice per check, before and after the
running-config, and an upstream that re-established between the two
readings — or was not loaded at either — disqualifies the check like
any other readiness loss.

A timed-out read is an observation failure — `FRR authority: prefix
count failed` or `eligibility could not be established` with `vtysh
timed out after 30s` or `check budget of 150s spent` — and it changes
nothing: the previous report stands under the age limit and any
disqualification stands with it. What
it does change is pacing: an unreadable check is retried after 10 s,
then 20 s, 40 s and so on back up to the interval, so one slow sample no
longer holds a steering gate's release for a whole interval. A readable
check (clean or disqualified) always waits the full interval.

The ceiling is 300 s, a third of the steering gate's 900 s staleness
limit, and it has to be: assuming a full interval after every attempt,
one failed check means the retained report is next refreshed at about
twice the interval — and that has to land before it goes stale. The
early retry only makes that land sooner; the ceiling does not rely on
it. Slower than the default would only lengthen the flap cost and the
staleness exposure together.

Disqualification is **sticky**: it survives a `vtysh` timeout,
unparseable output, and a clean check whose counts still disagree.
Only a clean, agreeing, non-stale check restores it — "readiness came
back" is not "the mirror is now right". A re-established session
therefore costs exactly one interval, not a latch.

The `fib-integrity` row tells the first condition apart from the rest
when it is the check's **only** objection: every reading answered,
nothing narrows the export, no session moved, the feed's families are
declared and the route source has spoken to any seed. That is what a
reboot looks like while the transits refill, and it reads:

```
fib-integrity  degraded — upstreams loading: upstream 192.0.2.1 is Established but has not sent End-of-RIB for ipv4 on this session; a steer waits unless a fresh VPP takes the seeded door; FRR 412345, mirror 1366064, drift 231.292% (warn at 1.000%)
```

A steer through vpp-offload's completeness gate waits for those
upstreams, except the first steer of a fresh VPP that loaded a whole
route-ledger seed: [the seeded fresh
door](vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror) lets that one
through, so this row does not say "would be refused". The row reads
like this for at most 900 s after the last check that said so, the
window the door uses. Any other objection, the same reason over a
check that also found something else, and a clean check whose counts
then disagree all read `DISQUALIFIED: …; a steer would be refused until
a clean check agrees`, and the door refuses all of them.

`packetframe feasibility` probes both preconditions before a rollout
window: `fast-path.integrity-authority.vtysh` (is vtysh there and
answering) and `fast-path.integrity-authority.upstreams` (does FRR know
every address you declared). A typo'd upstream is the quiet failure —
it reads as "not Established" on every check, so the authority revokes
forever and nothing ever steers.

**Not supported with a BMP route source**, and config validation
refuses the combination rather than downgrading it. The counts and the
End-of-RIB checks would work, but export-policy validation has no
session to inspect — what narrows a BMP feed is FRR's `bmp targets`
configuration, which this release cannot read — and accepting it would
silently drop the one conjunct the counts cannot substitute for.

Session liveness, unchanged:

```sh
vtysh -c 'show bgp neighbor 192.0.2.202'
```

```sh
ss -Htnp state established "( sport = :1179 )"
```

### Is a specific prefix forwarding through packetframe-fib?

```sh
# What bird says:
birdc show route for 1.2.3.4
# What the kernel says (main table, should be minimal under Option F):
ip route get 1.2.3.4
# What packetframe has in its BPF maps (Phase 3.8+):
sudo packetframe fib lookup 1.2.3.4
# Full dump (O(N) on FIB size; don't do this casually on a 1M-route table):
sudo packetframe fib dump-v4 | head -50
# Just occupancy / mode / hash settings:
sudo packetframe fib stats
```

### Force a route-source resync

Bouncing bird's session to packetframe triggers a Resync + fresh
dump. Same flow for either feed kind:

```sh
# iBGP feed:
birdc disable packetframe
birdc enable packetframe

# BMP feed (FRR / future bird):
birdc disable bmp1   # whatever protocol name is in your pathvector config
birdc enable bmp1
```

packetframe emits `RouteEvent::Resync` on disconnect and receives
the fresh dump on reconnect. Routes the new session does not
re-announce are GC'd at `InitiationComplete`. On the iBGP feed:

- From a peer that negotiated graceful restart (the `received peer
  OPEN` line says `graceful_restart=true`, which FRR does by default),
  it fires once End-of-RIB has arrived for every family the session
  carries, and is applied behind every UPDATE before it. The families
  are the ones the OPENs negotiated (`families=` on the same line: IPv4
  when the peer lists it or advertises no Multiprotocol capability at
  all, IPv6 when it lists it), plus any family whose routes arrive
  anyway, which the journal reports as `UPDATE carried routes in a
  family the OPENs did not negotiate`. An End-of-RIB is recognised from
  the message's bytes, exactly as RFC 4724 defines it, so an UPDATE
  whose contents fail to decode is never taken for one. Silence is only
  a backstop there: 300 s with no UPDATE, for a peer configured not to
  send End-of-RIB (FRR's `bgp graceful-restart disable-eor`; don't).
- From any other peer, silence is all there is: 30 s with no UPDATE
  read and nothing left unread on the socket (KEEPALIVEs do not count
  either way). It was 5 s until 2026-10-12, when an FRR starved for
  CPU during a reload paused that long mid-dump.

The listener's socket reader judges the silence, and the event is
applied behind every UPDATE read before it, so a slow programmer
neither fires it early (ahead of a backlog, mid-reload) nor late. The
journal says which fired it: `InitiationComplete fired
trigger=end-of-rib` or `trigger=quiescence quiescence_secs=30`. A
session that drops before then GCs nothing; the next session's
`InitiationComplete` does.

The GC covers the feed's routes only. The `fallback-default` 0/0 and
the `local-prefix` host routes come from the neighbour resolver, not
the feed, and stay in place in both the FIB and VPP. Before 0.6.0
every reconnect deleted them (and FRR on UniFi reconnects at every
config upload); a host route came back at the kernel's next update
of its neighbour entry, the default only at a daemon restart.

BGP and BMP send up to 64 changes from one UPDATE to the programmer
at a time. The programmer applies each in order and reports each
result before the route source moves on to the next batch or End-of-RIB.
When every inherited advertisement has been confirmed or withdrawn,
`InitiationComplete` visits only prefixes still awaiting a repair,
including failed deletes. If none are owed, it finishes without a walk.

The disconnect's `Resync`, a GC with unconfirmed advertisements and a BMP
`PeerDown` walk their prefixes 2,048 at a time and give the
control-plane runtime back between chunks, so the neighbour resolver,
the integrity checker and the route source keep running through a
full-table sweep. Route updates queue until the walk is done. Each
walk's journal line (`Resync: route-source advertisements marked
not-seen-this-session`, `InitiationComplete: garbage-collected unseen
advertisements`, `PeerDown: withdrew peer's advertisements`) carries
`took_ms` for the whole walk. Each walk still holds the runtime once
for longer than a chunk: its longest poll, which includes copying the
prefixes it will visit. At 1M routes on the reference gateway
(`measure_full_table_walks`, hwtest build 379) that was 43 ms for a
`Resync`, 68 ms for the GC and 47 ms for a `PeerDown`. The seed at
start holds it longest, about 220 ms, and the allocator setting below
does not change that.

Those holds are that short because since 0.6.0 the daemon turns
glibc's malloc fastbins off (`mallopt(M_MXFAST, 0)`) first thing in
`packetframe run`. With fastbins on, glibc parks a freed small
allocation unmerged and later merges every parked one in a single
call. A walk that removed a full table left millions, and freeing the
walk's own list set that call off: it held the runtime for 1.058 s
after the GC and 553 ms after the `PeerDown` in the same measurement of
a build without the setting (about 200 ms in Docker on arm64). The whole
walks took about as long either way, within ±12%. The start-up journal
line says what applies:

- `malloc: fastbins off (mallopt M_MXFAST 0) ...`: the default.
- `malloc: PACKETFRAME_MALLOC_FASTBINS=on, so glibc's fastbins are kept ...`:
  the opt-out, set in the daemon's environment (a systemd drop-in,
  `Environment=PACKETFRAME_MALLOC_FASTBINS=on`). The daemon then sets
  glibc's default fastbin limit itself (`mallopt`, 128 on 64-bit), so it
  restores glibc's default without a rebuild whatever `GLIBC_TUNABLES`
  holds, and one build measures both settings. A `glibc.malloc.mxfast` in `GLIBC_TUNABLES` is not honoured:
  the daemon's own setting overrides it (`overrode_glibc_tunable=true`
  on the first line), because whether glibc applied such a tunable
  cannot be told reliably from outside.
- `malloc: this glibc has no fastbins ...`: glibc 2.43 and later
  removed them; nothing to set, and the stall this avoids cannot occur.
- `malloc: not glibc's allocator ...`: a musl build. musl's allocator
  has no fastbins, and nothing changes.
- A warning, `mallopt(M_MXFAST, 0) refused`: glibc kept its fastbins;
  expect the second-long hold after a full-table GC.

The setting is the daemon's process only, which is why it is a
`mallopt` call and not `GLIBC_TUNABLES` in the unit: VPP, which
vpp-offload spawns, keeps glibc's default. Its cost is a little CPU on
small allocations that miss glibc's per-thread cache, which now merge
with their neighbours as they are freed. On the reference gateway
(glibc 2.31) the 1M-route measurement's resident set was the same at a
full table, 1080 MiB seeded and 1060 MiB after the GC either way, and
smaller after the `PeerDown`: 1038 MiB, peaking at 1099 MiB, against
1801 MiB and a 1840 MiB peak with `PACKETFRAME_MALLOC_FASTBINS=on`. A
lab daemon on a 15,104-route table read the same either way (29 MiB
resident, 62 MiB peak, a minute after it reported healthy).

A stop that comes mid-GC or mid-`PeerDown` finishes the walk before the
daemon exits, waiting up to 5 s for it, because XDP goes on forwarding
after `systemctl stop` on what the walk leaves. A `Resync` cut short by a
stop is dropped: its marks were only ever in the process's memory.

### Inspecting the FIB programmatically

The `packetframe fib` subcommand opens the pinned BPF maps directly.
No daemon IPC. Works as long as the pins exist (i.e., after
`systemctl stop packetframe` but before `detach --all`).

```sh
# LPM-resolve a single IP.
sudo packetframe fib lookup 8.8.8.8

# Walk the whole FIB (O(N); slow on a 1M-route table).
sudo packetframe fib dump-v4

# Occupancy / mode / hash block only (scriptable).
sudo packetframe fib stats
```

### Prometheus metrics for PacketFrame FIB

Alongside the existing counter family, the textfile exporter emits:

- `packetframe_fib_forwarding_mode{mode="kernel-fib|packetframe-fib|compare"}`:
  one-hot gauge; alert on unexpected transitions.
- `packetframe_nexthops{state="resolved|incomplete|failed|stale|freed|unwritten"}`:
  NEXTHOPS slot counts. `incomplete` + `failed` are live nexthops whose
  traffic is on the kernel path — alert on them. `freed` is tombstones
  left by churn (harmless), `unwritten` is untouched capacity. (Replaces
  the former `unwritten_or_incomplete` bucket, which could not separate
  the two and hid the alerting half.)
- `packetframe_nexthops_max`: configured NEXTHOPS capacity.
- `packetframe_ecmp_groups_active`, `packetframe_ecmp_groups_max`.
- `packetframe_fib_default_hash_mode`: 3/4/5-tuple.
- `packetframe_fib_neigh_resolver_*`: the neighbour resolver's overruns,
  resyncs, request timeouts and restarts (counters), whether a resolver
  loop is running, its progress age, and how long it has been waiting on
  the programmer (gauges). See the triage entry
  [nexthops stuck `incomplete` while the kernel neighbour is
  REACHABLE](#symptom-nexthops-stuck-incomplete-while-the-kernel-neighbour-is-reachable).
- `packetframe_fib_one_way_routes`: connected routes the fast path hands
  to the kernel while their hosts' traffic to an allowlisted
  `local-prefix` bypasses it (gauge; absent until the programmer's first
  check, about a minute after start). Anything above 0 is a
  [one-way fast path](#reply-only-local-prefix-the-one-way-fast-path).

Example alerts:

```promql
# 80% NEXTHOPS occupancy: every live bucket counts, and the failure
# mode this section describes is precisely thousands of `incomplete`.
sum(packetframe_nexthops{state=~"resolved|incomplete|failed|stale"})
  / packetframe_nexthops_max > 0.8

# Nexthops whose traffic is on the kernel path.
sum(packetframe_nexthops{state=~"incomplete|failed"}) > 0

# The neighbour resolver is stuck, or not running at all. A wait on the
# programmer also stops its progress, and is not its fault.
(packetframe_fib_neigh_resolver_progress_age_seconds > 30
  and packetframe_fib_neigh_resolver_programmer_wait_seconds == 0)
  or packetframe_fib_neigh_resolver_running == 0

# The daemon had to restart its neighbour resolver.
increase(packetframe_fib_neigh_resolver_restarts_total[1h]) > 0

# A connected prefix needs a local-prefix, or its flows to allowlisted
# local-prefix hosts are one-way and time out.
packetframe_fib_one_way_routes > 0

# Unexpected forwarding-mode transition.
changes(packetframe_fib_forwarding_mode{mode="packetframe-fib"}[5m]) > 0
```

### Integrity check + BmpStalled alert

When `route-source bmp` is configured, the daemon runs a 5-minute
periodic job that shells out to `birdc show route count` and
`birdc show protocols`, compares the totals against the
programmer's mirror size, and logs warnings on drift ≥ 1%:

```
WARN integrity drift above threshold bird_prefixes=1048587 packetframe_prefixes=1048501 drift_fraction=0.000082
```

The drift threshold is `IntegrityConfig::drift_warn_fraction`
(default `0.01` = 1%). Below threshold goes to `DEBUG` level only.
A bird reporting **zero** routes in `master4`/`master6` warns on its
own line (`integrity check: bird reports no routes in master4/master6`)
rather than passing silently — an authority with no routes cannot
attest anything, and it used to log nothing at all.

**Read the verdict from `packetframe status`, not from the log.** The
same comparison is the `fib-integrity` subsystem row on the fast-path
module, carrying both counts, the drift against the threshold that was
applied, the sample's age, and any error:

```
  fast-path: healthy
    fib-integrity  healthy — bird 1272306, mirror 1272281, drift 0.002% (3m ago)
```

Two facts, and they are not interchangeable. The drift against the
warn threshold is **this module's** alarm, and `drift-warn-fraction`
tunes it. The sentence after it is what a second tier's steering gate
would decide from the same comparison, obtained by calling that gate's
own decision function — which uses its own fixed threshold and its own
900 s freshness window, so at a tuned warn fraction the two verdicts
legitimately differ. For a rollout, the second one is the one that
matters.

The row is present whenever a checker is running, **including before
its first comparison completes** — "no comparison yet" and
"compared, and they agree" are deliberately different lines,
because a rollout is gated on the difference (see
`docs/runbooks/vpp-offload.md`). No row at all means no checker: either
`kernel-fib` mode or a control plane with no `route-source`.

BmpStalled:

```
WARN BMP session appears stalled (no ROUTE MONITORING + bird reports Established peers) quiet_seconds=312 bird_established_peers=2
```

Fires on: no ROUTE MONITORING for ≥ 5 min AND bird's cached
Established-peer-count ≥ 1 AND process uptime > 10 min. Gated on
the `birdc show protocols` cache to avoid false-positives during
bird outages.

## Connected fast-path (v0.2.1)

### What it solves

Bird's iBGP feed gives us the connected /24 (e.g. `198.51.100.0/24`
on `br1337`) with a self-referential BGP NEXT_HOP (the device's local
IP). The neighbour resolver can't map that to a useful destination
MAC: it's our own IP. Without the connected fast-path, the LPM
lookup hits the /24 with `state=Incomplete` and returns
`fib_no_neigh` (or, pre-v0.2.1, `fib_miss` because the
listener silently dropped the announce). Either way, the packet
falls through XDP_PASS to kernel slow-path: through netfilter,
conntrack, the FIB walk, and finally out the bridge. That's exactly
the load fast-path exists to remove.

The connected fast-path inverts this: NetlinkNeighborResolver walks
the kernel ARP table for hosts within an operator-declared CIDR
+ iface, registers a per-/32 NEXTHOPS entry with the host's real
MAC at `state=Resolved`, and inserts the /32 in FIB_V4. The /32
wins over the /24 in LPM, so XDP redirects directly to the host.

Those /32s put both ends of same-subnet host-to-host traffic in the
FIB. On a bridge member the XDP hook also sees the frames the kernel
bridges between two such hosts. They are addressed to the other host's
MAC, not the router's, so the destination-MAC check passes them to the
kernel to bridge untouched (`pass_not_for_us`). Only frames addressed
to the router take the /32.

### When to enable it

When you're running packetframe-fib (not kernel-fib) and the box has
connected /24s carrying meaningful inbound traffic. Typical case
on the reference EFG: customer LANs (`198.51.100.0/24`), internal
storage networks (Ceph: `203.0.113.64/26`), and other LAN bridges.
On the reference EFG with all peers up, expect the bypass rate
to climb from ~30% to >95% once kernel ARP populates.

### Config

```
module fast-path
  forwarding-mode packetframe-fib
  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551

  # One line per local prefix you want fast-pathed inbound:
  local-prefix 198.51.100.0/24 via br1337    # customer LAN
  local-prefix 203.0.113.64/26    via br88      # Ceph internal
  local-prefix 192.0.2.64/26    via br0       # other LAN

  # IPv6: same idea, one /128 per NDP neighbour. Declare the prefix
  # actually configured on the iface, not the aggregate you announce.
  local-prefix6 2001:db8:0:1337::/64 via br1337
```

The `via <iface>` is required and must match the kernel iface
hosting the prefix. Validate at startup the same way `attach`
directives validate (must exist under `/sys/class/net`); a missing
iface is a startup-fatal error.

The directive set is additive. Declare as many as you have
connected destinations to fast-path. Each adds one hashmap-walk
of the kernel's neighbour table at startup and one match per
multicast neighbour event. Match cost is O(N) over the local-prefix
list, so keep the list to a handful (the reference EFG has 6).

### Verification after enabling

```sh
# 1. Confirm /32s landed in the FIB. Should see one entry per
# kernel ARP entry within each declared local-prefix.
sudo packetframe fib dump-v4 | grep -E '^198\.51\.100\.[0-9]+/32' | head
sudo packetframe fib dump-v4 | grep -E '^203\.0\.113\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])/32' | head

# 2. Lookup a specific host. Should report state=resolved with the
# host's actual MAC and the iface's ifindex.
sudo packetframe fib lookup 198.51.100.10

# 3. Watch the resolver stats. `local_arp_routes_added` climbs as
# the kernel ARPs new hosts; `_removed` climbs on RTM_DELNEIGH
# (typical aging churn).
journalctl -u packetframe -f | grep 'neighbour resolver stats'

# 4. Bypass rate. Compare fib_hit / matched_v4 before vs.
# after enabling. Typical recovery: matched_dst_only flips from
# ~100% miss to ~100% hit. (rate may climb gradually as kernel
# ARP populates the cache for under-trafficked hosts.)
sudo packetframe status | grep -E 'matched_v4|fib_hit|fib_miss|fib_no_neigh'
```

For `local-prefix6`, the same four checks with the v6 tools. Note
`fib lookup` already accepts either family, so only the dump command
differs:

```sh
# 1. One /128 per NDP neighbour inside each declared local-prefix6.
sudo packetframe fib dump-v6 | grep '2001:db8:0:1337'

# 2. A specific host: expect the connected iface's ifindex and that
# host's own MAC, NOT one of your transit nexthops.
sudo packetframe fib lookup 2001:db8:0:1337::7

# 3. v6 has its own counters in the same stats line, kept separate so
# a dual-stack segment stays readable.
journalctl -u packetframe -f | grep 'neighbour resolver stats'
#   ... local_nd_routes_added=12 local_nd_routes_removed=1

# 4. pass_ndp should be non-zero and climbing: neighbor discovery is
# deliberately handed to the kernel (see the NDP note below).
sudo packetframe status | grep -E 'matched_v6|pass_ndp|fib_hit|fib_miss'
```

Cross-check the /128 set against the kernel. These two should agree,
and the packetframe side must contain **no** `fe80::` or `ff02::`
entries:

```sh
ip -6 neigh show dev br1337 | grep -v fe80
sudo packetframe fib dump-v6 | grep '2001:db8:0:1337'
```

### Capacity considerations

Each declared local-prefix can register up to one /32 per active
kernel ARP entry. NEXTHOPS_MAX_ENTRIES is 8192 by default; a typical
EFG with a few dense customer /24s plus internal LANs sits well
under this (the reference EFG configured below uses ~500-1000 of
8192). If you operate a *very* dense LAN where active hosts
approach 8192, plan to either raise the cap (BPF rebuild) or skip
the directive on that prefix and accept the slow-path fallback.

**The pool is shared.** NEXTHOPS is one 8192-entry allocation covering
v4 /32s, v6 /128s, *and* every BGP nexthop. Because these synthesized
routes use nexthop == destination, there is no sharing: each connected
host consumes its own slot. FIB_V6 itself holds 1,048,576 entries, so
NEXTHOPS is always the binding constraint.

**IPv6 multiplies this.** A host has one address in v4 and several in
v6: a stable SLAAC address plus RFC 4941/8981 temporary addresses that
rotate (Linux defaults give up to ~7 concurrently valid), plus possibly
DHCPv6 and static. Only addresses that actually source traffic get
learned, so 2-3 per host is typical and ~9 is the worst case — call it
900-2700 hosts before the pool is the limit.

In practice the kernel bounds this before packetframe does:
`net.ipv6.neigh.default.gc_thresh3` defaults to 1024, and you cannot
harvest more /128s than the kernel holds entries. **If you have raised
`gc_thresh3`** (routers often do), that ceiling moves and the shared
pool becomes reachable. packetframe checks this itself: at startup,
when any local-prefix is configured, it compares the summed thresholds
against the pool and logs a WARN when they exceed it. To check by hand:

```sh
cat /proc/sys/net/ipv4/neigh/default/gc_thresh3
cat /proc/sys/net/ipv6/neigh/default/gc_thresh3
```

Exhaustion degrades cleanly rather than corrupting: the programmer
returns `Full`, unwinds any partially-allocated nexthops, and the route
simply isn't installed — one `WARN` per event, and that destination
falls to the kernel. The risk worth watching is that a dense v6 segment
starves *BGP* nexthops, which matters much more than losing a
connected /128.

### When NOT to enable it

- **kernel-fib mode.** The kernel handles connected destinations
  natively via `bpf_fib_lookup()` + ARP cache, no extra config
  needed. The directive is a no-op in this mode (parsed and
  validated, but the resolver only emits events when both
  packetframe-fib AND a route-source are configured).
- **Operator hasn't declared the customer prefix in `allow-prefix`
  (and meant to).** XDP filters on the allowlist BEFORE the FIB
  lookup, matching source or destination. A /32 under a prefix with no
  allow entry carries only flows whose other end is allowlisted, never
  traffic to its hosts from anywhere else. For a customer prefix that
  is a slip: add the customer /24 to `allow-prefix` first. Same for
  `local-prefix6`: it needs a covering `allow-prefix6`, and that is a
  separate directive — declaring only the v4 pair is the common slip.
  packetframe logs a startup WARN for any local-prefix directive with
  no overlapping same-family allow entry, saying what the prefix does
  and does not get. A **reply-only** `local-prefix` (below) draws the
  same WARN by design; leave it as it is.
- **The prefix isn't actually connected.** Declare what is configured
  on the interface (`ip -6 addr show dev <iface>`), not the aggregate
  you announce to the world. The announced aggregate is a null-routed
  static in bird; it is not a connected prefix and must never reach
  the FIB as a forwarding entry.
- **Non-global-unicast v6 prefixes.** `local-prefix6` refuses
  multicast (`ff00::/8`), link-local (`fe80::/10`), `::/0`, `::`,
  `::1` and IPv4-mapped at parse time. None can be a forwarded
  connected-host destination. `fe80::/10` is the tempting one, since
  `ip -6 neigh show` is mostly link-local addresses — but they are
  ambiguous across interfaces (the same `fe80::` address legitimately
  exists on several with different MACs) and would burn a NEXTHOPS
  slot each for routes that can never be used.
- **Tunnels and weirdness.** Don't declare local-prefix on a tunnel
  iface (WireGuard, GRE, IPSec). The BPF program can't redirect
  to non-XDP-capable interfaces, so the /32 just sits unused.
  Stick to physical and bridge interfaces.

### Reply-only `local-prefix`: the one-way fast path

Once one allowlisted `local-prefix` exists, every *other* connected
prefix on the box needs a `local-prefix` too, allowlisted or not. A
prefix without one can break its flows to the allowlisted hosts.

How it breaks. The feed can deliver a connected prefix with a next hop
the fast path never resolves: `0.0.0.0` / `::` (FRR's
`redistribute connected` over iBGP) or the router's own address. The
FIB holds it `incomplete`. Take an internal VLAN, `192.0.2.0/24` on
`br20`, neither allowlisted nor declared, and a customer LAN,
`198.51.100.0/24` on `br1337`, allowlisted with a `local-prefix`. A
flow between `192.0.2.10` and `198.51.100.20` is split:

- `192.0.2.10 → 198.51.100.20` matches the allowlist on its
  destination, takes the customer host's /32 and is redirected by XDP.
  The kernel never sees it.
- `198.51.100.20 → 192.0.2.10` hits the `incomplete` /24 and is passed
  to the kernel (`fib_no_neigh`).

The kernel sees one direction only. For a connection the internal host
opens, conntrack never saw the SYN, so it marks the SYN-ACK INVALID. A
stateful firewall drops it and the connection times out. Under
`kernel-fib` the same flows worked, because `bpf_fib_lookup` resolved
the kernel's own connected neighbour for the reply. So this shows up at
the move to `packetframe-fib`, on prefixes nobody thought to declare.

The fix is a `local-prefix` for each such connected prefix, with no
allow entry:

```
  allow-prefix 198.51.100.0/24
  local-prefix 198.51.100.0/24 via br1337    # customer LAN, allowlisted
  local-prefix 192.0.2.0/24    via br20      # internal VLAN, reply-only
```

Its host routes give the reply the fast path too, so both directions
bypass the kernel. It does not fast-path traffic to `192.0.2.0/24` from
anywhere else: that needs the allowlist, and nothing here asks for it.
At startup it draws the "no overlapping allow-prefix" WARN, which says
exactly this. That is expected; do not remove the line or allowlist the
prefix to silence it. The reference deployment runs its internal VLANs
this way.

packetframe catches the hazard itself. About a minute after start, and
every minute after, the FIB programmer looks up each of the kernel's
connected prefixes in its mirror. It skips a prefix whose interface
does not sit on an `attach` interface (directly, or through VLAN,
bridge or bond devices): hosts on a management NIC the fast path never
sees enter the kernel both ways. Where the mirror holds the prefix
over unresolvable or own-address next hops, no `local-prefix` wholly
covers it, and the same family has an allowlisted `local-prefix`, it:

- logs a WARN once per prefix, naming the `local-prefix ... via <iface>`
  line to add;
- shows a `one-way-fast-path` row in `packetframe status`, Degraded,
  listing every such prefix. The row is absent when there are none;
- sets `packetframe_fib_one_way_routes` to the count.

A reload re-judges the last findings against the new allowlist. A new
`local-prefix` takes a restart, like every `local-prefix` edit (see
Disabling below). A `local-prefix` narrower than the connected prefix
leaves the rest of it one-way, so the prefix stays listed. Only
`packetframe-fib` and `compare` run the check; `kernel-fib` has no
mirror and no hazard. When the last such subnet's address goes away,
the next check clears the findings.

### Disabling

Remove (or comment out) the `local-prefix` / `local-prefix6` lines and
restart packetframe. SIGHUP doesn't reconcile these directives in
v0.2.1. A future version may add live add/remove via SIGHUP, but for
now it's a startup-time-only configuration. The /32 and /128 entries
get flushed on detach and don't reappear at next startup without the
directive.

### Keeping bridge entries of nexthops in use

A bridge learns which port a MAC is behind only from frames that pass
the bridge. Fast-pathed traffic does not, so the bridge can forget a
busy host after its ageing time (300 s by default), while the kernel's
neighbour entry stays usable and nothing asks the host again. Until
something does, every frame for that host is flooded to all ports.

The resolver prevents this. For each nexthop some route goes through
(`local-prefix` hosts included), it reads the age of the MAC's entry on
every bridge on the way: at least every 30 s, more often when the ageing
time is short. In the last quarter of an entry's life it has the kernel
verify the neighbour once (`NUD_PROBE`): one unicast ARP request or
neighbour solicitation, whose reply refreshes the entry. When an entry in
use is removed early, by a port going down or a spanning-tree change, it
asks at once, at most 100 neighbours a second.

- Nothing to configure. It works on IPv4 and IPv6, and on bridges that
  filter by VLAN.
- It never probes on an `ix-mode` interface, so frames for a peer there
  can still be flooded once its entry expires.
- Permanent, `noarp` and externally learned neighbours are left alone.
  Only another address of the same host can refresh their entry.
- A host that answers for a MAC it never sends from (a virtual router
  address) is not learned from its replies. After three tries it is asked
  once per ageing time.
- A host that is gone goes to `FAILED` within seconds of the probe, as at
  any kernel verification, and its traffic takes the kernel path.

`fdb_refresh_probes` in the resolver's stats line counts the probes. To
see whether a host is close to expiry, compare the second `used` number
(seconds since it was last heard) with the ageing time:

```sh
bridge -s fdb show br br0 | grep -i 02:00:00:00:00:10
```

### `arp-scavenge` for quiet LANs (v0.2.1, issue #32)

Some LANs (Ceph clusters, monitoring networks, anything where
hosts only do intra-/24 L2 traffic) never appear in the kernel's
L3 ARP cache. Without entries to feed from, the per-/32 emission
finds nothing.

The optional tail flag forces a one-shot ARP sweep at startup:

```
local-prefix 203.0.113.64/26 via br88 arp-scavenge
```

The resolver queues known host routes first, then the configured
`fallback-default`. It probes one address at a time between normal
neighbour requests and notifications. Replies arrive as multicast
notifications and add the responding hosts' /32s.

Each prefix is capped at /22. All sweeps share a 100 ms pause after
every 50 attempts (at most about 500 probes/sec). A missing, renamed
or replaced interface skips the remaining probes for that link.
Restarting the resolver within the daemon drops unfinished sweeps.
The option defaults to off because it generates noticeable ARP traffic.

**Safety guarantee (v0.2.2+).** ARP probes are issued ONLY on the
operator-declared `via <iface>`. The resolver does NOT consult the
kernel's routing table when picking the egress iface for the probe.
This is a deliberate v0.2.2 safety fix: pre-v0.2.2 the code used
kernel route lookup, which on a multi-VID bridge box (e.g. EFG's
`switch0` carrying customer VIDs alongside IX peering VIDs) could
broadcast ARP probes onto an IX bridge if the declared CIDR
happened to resolve via an IX VLAN subif. The fix scopes the sweep
strictly to the operator's chosen iface; ARP traffic cannot escape
that iface's L2 broadcast domain.

**Critical: do NOT declare `arp-scavenge` on an IX-attached iface.**
Even with the safety scoping, declaring `local-prefix <ix-subnet> via
<ix-bridge> arp-scavenge` would still broadcast ARP into the IX
fabric, which violates IX ToS (MANRS, anti-DoS) on most exchanges.
`arp-scavenge` is for INTERNAL LANs only (storage, management,
customer LAN). For IX peer subnets, rely on bird's natural ARP
behavior: bird already maintains ARP for active BGP peers, so
their /32s will land via the normal nexthop-resolution path.

#### There is no IPv6 equivalent, and there should not be

`local-prefix6` rejects `arp-scavenge` at parse time. This is not a
missing feature; enumeration is the wrong tool for IPv6 at any cap:

- **A /64 is 2^64 addresses.** Even a "safe" cap of /118 (1024 hosts,
  matching the v4 limit) only sweeps the bottom of the range.
- **IPv6 hosts are not at the bottom of the range.** SLAAC (RFC 4862)
  derives the interface identifier from the MAC, and stable-privacy
  addressing (RFC 7217) hashes it. Both scatter hosts across the full
  64-bit identifier space, so a swept range matches essentially no
  autoconfigured host. The only hosts a sweep *could* find are
  hand-numbered `::1..::ff` servers — and those are statically
  configured and actively talking, which means they are already in the
  neighbour table that reactive seeding reads.
- **NS is noisier than ARP per probe.** Neighbor solicitation goes to
  the target's solicited-node multicast group, so an N-address sweep
  hits N *distinct* groups, defeating MLD-snooping caches, and
  `mcast_solicit` retries each unanswered probe.

So IPv6 relies entirely on reactive seeding: the startup neighbour dump
plus `RTM_NEWNEIGH` events. In practice this is sufficient where the v4
case was not, because v6 hosts announce themselves far more readily —
DAD, router solicitation, and neighbor unreachability detection all put
a host in the router's neighbour table without the router asking.

If a v6 host is genuinely missing, force one round of resolution rather
than reaching for a sweep:

```sh
ping6 -c1 -I br1337 ff02::1        # all-nodes on the segment
ip -6 neigh show dev br1337        # then confirm it landed
```

### `fallback-default` synthetic /0 (v0.2.1, issue #31)

PacketFrame FIB only has prefixes bird's iBGP feed advertised. Destinations
bird doesn't have specific routes for (RFC 1918, CGNAT, test-net,
anything outside DFZ) miss LPM, fall to kernel slow path through
netfilter / conntrack, and get dropped upstream anyway, wasting
kernel CPU + conntrack table capacity.

```
fallback-default via eth3 nexthop 203.0.113.1
```

Injects a `0.0.0.0/0` into FIB_V4 at startup. Every more-specific
bird-fed route still wins LPM; the /0 catches bogon-bound traffic.
XDP redirects directly to upstream: same upstream rejection behavior,
just no kernel / conntrack involvement. Measured ~25% reduction in
steady-state conntrack pressure on a busy Tor exit relay.

The /0 follows its interface. It lives under the interface's
`local_arp` peer, like the `local-prefix` host routes, so deleting the
interface withdraws it from the PacketFrame FIB and, through the route
sink, from VPP (`fallback-default iface deleted; 0.0.0.0/0 withdrawn
until its RTM_NEWLINK`). When an interface by that name appears again,
or for the first time if it was absent at startup, its `RTM_NEWLINK`
injects the /0 under the new ifindex (`v0.2.1 fallback-default 0.0.0.0/0
injected`). No restart is needed.

The /0 only ever sees frames addressed to the router. Broadcast,
multicast and bridged host-to-host frames never reach the FIB
(`pass_not_for_us`), so a subnet broadcast or an mDNS packet from an
allowlisted host is not sent upstream.

### `block-prefix` (v0.2.1, issue #33)

Drop bogon-bound traffic at XDP rather than let it traverse the
kernel forwarding path:

```
allow-prefix 198.51.100.0/24
block-prefix 10.0.0.0/8
block-prefix 100.64.0.0/10
block-prefix 192.168.0.0/16
```

After the allowlist match (so we only affect traffic we'd otherwise
fast-path), if dst is in any `block-prefix` the program returns
`XDP_DROP` and bumps `bogon_dropped`. Saves skb allocation +
netfilter walk + conntrack entry per dropped packet.

dst-only match: we never block by src, because that would silently
drop reply traffic for asymmetric flows where the *peer* happens to
be in a bogon range.

Refuses to start if a `block-prefix` overlaps any `allow-prefix` or
`local-prefix` (operator config bug; would silently drop traffic to
declared customer prefixes).

## WAN egress

`wan-egress` is a fast-path directive, but it acts on the kernel's
routing policy rather than on the BPF datapath, and it works in every
forwarding mode (`kernel-fib` included).

### When and why

It is for gateways where all three of these hold:

- the full BGP table is installed into the kernel's `main` table;
- the platform consults `main` (the rule `lookup main`) *before* its own
  WAN policy rules (fwmark rules into per-WAN tables, a catch-all into
  the primary WAN's table);
- the platform's NAT is masquerade on the WAN egress interfaces only.

Then a private (RFC 1918) source whose destination's best BGP path is a
peering interface follows `main` out of that interface with no NAT, and
the flow dies. The platform's own tools do not help: its policy routes
are fwmark rules evaluated after `main`, a source-NAT rule on the
peering interface may be accepted by the UI and never provisioned, and
hand-added `ip rule` or iptables state is wiped by the next provisioning
pass, reboot or firmware upgrade.

```
wan-egress from <cidr> [from <cidr> ...] [keep <cidr> ...]
```

Traffic from each `from` prefix skips `main` and continues with the
rules after it, so the platform picks the WAN and NATs as it would for
any destination it has no BGP route for. Destinations in the keep set
still use `main`. The keep set is always:

- 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918);
- 100.64.0.0/10 (RFC 6598 shared address space);
- 169.254.0.0/16 (link-local);
- every IPv4 `allow-prefix` and `local-prefix` in the section.

Each `keep` adds to it. Both lists are normalized: host bits cleared,
duplicates and prefixes covered by another entry dropped. IPv4 only
(there is no NAT66 to hand IPv6 to). One `wan-egress` line per section;
a `/0` is refused on either side.

### How it works

Three kinds of policy rule, all tagged `proto 199`, PacketFrame's
protocol number (the same tag the `anyip` route wears):

```
31998:  from <src> to <keep> lookup main     # one per (source, keep) pair
31999:  from <src> goto 32001                # one per source
32000:  from all lookup main                 # the platform's own rule
32001:  from all lookup local                # the anchor, only when 32001 is free
```

(Priorities for a `lookup main` at 32000; on stock Linux, where `main`
is at 32766 and `default` at 32767, the goto targets 32767 and no
anchor is needed.)

- **Where `main` is.** Each pass dumps the IPv4 rules and takes the
  lowest-priority `lookup main` with no selectors and no PacketFrame
  tag. Rules with an fwmark, interface, `suppress_prefixlength` or
  other selector do not count. If there is none, or a second one
  follows the first (the goto would only land on it), nothing is
  written.
- **Keep and goto.** The goto sits at the nearest priority below
  `main` that no foreign rule uses; the keep rules at the nearest free
  one below that, all within 100 of `main`. A priority shared with a
  foreign rule is never used: the kernel orders same-priority rules by
  insertion time, which the platform's next provisioning pass would
  change. A foreign rule that ends up between the goto and `main` is
  skipped for wan-egress sources, as `main` is.
- **Anchor.** The kernel resolves a goto only to a rule that exists at
  its target priority. An unresolved goto is skipped, which would
  quietly put the sources back in `main`. The gotos therefore always
  target `main + 1`, and when nothing foreign sits there PacketFrame
  installs `from all lookup local` there. That lookup always misses:
  the `local` table was already consulted at priority 0 with the same
  flow and missed, or evaluation would not have got this far. So it
  behaves exactly like a `nop`, and evaluation continues into the
  platform's own rules, whatever they are.
- **Why not a `nop`.** UniFi's udapi-server reads every policy rule
  when it starts and aborts (`neither table nor goto is defined for
  routing rule`) on any rule with neither a table nor a goto. It checks
  only at start, so a `nop` anchor sits harmless until udapi-server
  restarts, and then systemd's restarts all fail until the rule is
  deleted. Builds before this change wrote a `nop` anchor; the first
  pass of a newer daemon adds the `lookup local` anchor, then deletes
  the `nop` (the kernel moves the goto to the remaining rule at that
  priority) and logs `32001: from all nop (legacy anchor)` as removed.
- **Ownership.** A rule wearing `proto 199` is PacketFrame's: adopted
  when a new daemon finds it, repaired or removed as the config says.
  A rule without the tag is never modified or deleted.
- **Reconcile.** At start, on every `packetframe reconfigure` (the
  directive is hot-reloadable; editing `allow-prefix` or `local-prefix`
  changes the keep set too), on every IPv4 rule change (1 s debounce),
  and every 30 s. A pass writes only the difference; when everything is
  in place it writes nothing, so it wakes no other daemon that watches
  rule events.
- **Lifetime.** The rules serve kernel forwarding, which runs whether
  or not the XDP datapath does, so only "PacketFrame is leaving this
  box" removes them:

  | Event | Rules |
  |---|---|
  | `systemctl stop` (preserve-attach exit) | Stay; the next start adopts them |
  | `packetframe detach --keep-vpp` (the routine restart) | Stay; the next start adopts them |
  | Circuit-breaker trip | Stay. The breaker stops XDP because XDP was dropping traffic; removing the rules too would send private sources back out the peering interface until an operator restarts |
  | `packetframe detach`, `packetframe detach --all` | Removed (found by their tag in a fresh dump, no state file needed) |
  | Reload whose config drops `wan-egress` | Removed before the reload returns; retried every pass if that fails |
  | Start whose config has no `wan-egress` | Any tagged rules left behind are removed |

  Adoption is a pass like any other: rules already in place are left
  untouched, and nothing is written.

### Status and troubleshooting

`packetframe status` shows a `wan-egress` row whenever the directive is
in force:

| Row | Meaning | What to do |
|---|---|---|
| healthy, `N rules past main at M` | Every rule is in place | Nothing |
| degraded, `no unconditional lookup main rule; nothing installed` | Nothing to skip past; nothing was written, existing rules left as they were | `ip rule show`; the platform may be mid-provisioning. It retries every pass |
| degraded, `priorities ... below main (M) all taken` | Fewer than two free priorities within 100 of `main`; nothing written or changed | `ip rule show` to see what fills the band |
| degraded, `second lookup main at S after F` | Skipping the first `main` would only reach the second; nothing written or changed | Usually a provisioning pass caught half-way; if it persists, find which one the platform meant to keep |
| degraded, `repair failing, X/Y rules in place: ...` | A dump or write failed. Writes stop at the first failed stage (anchor, then keep, then goto), and nothing old is removed until every new rule is in, so a partial pass never leaves a goto without its keep rules | The error names the rule and the netlink error; it retries every pass |
| degraded, `repair failing, ...: ...; no netlink reply within 30s; abandoned where it stood` | The kernel never answered a request in the pass (a reply it could not allocate is never sent). Without the bound the pass would wait forever, stopping every later pass and every reload's. Writes go out in stage order, so a pass cut short leaves a safe prefix of them | It retries every pass; a run of these means the box is starved of memory or RTNL |
| degraded, `repair failing, ?/Y rules in place: ...` | The pass never saw the rules (the dump failed or went unanswered), so how many are in place is not known; the `present` gauge is absent until a pass sees them | As above |
| degraded, `removed from the config; rule removal failing, retrying: ...` | A reload dropped the directive and the removal did not finish | It retries every pass and on the next reload; `packetframe detach` also removes them |

**udapi-server will not start and logs `neither table nor goto is
defined for routing rule`.** List the rules it objects to with
`ip -4 rule show | grep -v -E 'lookup|goto'`. A `from all nop proto 199`
there is the anchor of a PacketFrame build from before the `lookup
local` anchor; delete it with `ip -4 rule del pref <prio> nop`. While
that build is running it puts the rule back within a second, so stop
it first, or remove `wan-egress` from the config and reload. udapi-server
also deletes the wan-egress goto when it starts; a running daemon puts
it back on the rule event, so after starting udapi-server with
PacketFrame stopped, the sources stay in `main` until PacketFrame runs.

The textfile metrics carry `packetframe_wan_egress_rules{state="desired"}`,
`packetframe_wan_egress_rules{state="present"}` and
`packetframe_wan_egress_converged`. A repair (rules put back after they
disappeared under an unchanged config) is logged and recorded in the
event log as `wan_egress_repaired`, at most once every five minutes.

To check the path a flow takes:

```sh
ip -4 rule show
ip -4 route get <dst> from <private-src> iif <lan-iface>
```

Before the fix the second command names the peering interface; after
it, the WAN interface (and a kept destination still names whatever
`main` says).

**The allow-prefix caveat.** The fast path matches the allowlist on
source as well as destination, so a flow from an allowlisted source is
forwarded by XDP (and by VPP when steered) and never reaches kernel
routing, these rules, or the platform's NAT. A `from` prefix that
overlaps an `allow-prefix` is warned about at start and on reload, and
wan-egress cannot affect those flows.

## Restarts: the route ledger

### What a restart cost, and what changed

Every start used to load the route mirror from nothing. On the
reference router the route source is FRR's bgpd over iBGP, and it sets
the pace, not packetframe: measured 2026-10-07, the session came up at
T, the mirror held 496k routes at T+4 min, and the full ~1.35M took
about 11 minutes (~2,000 routes/s, bgpd at 80% CPU, packetframe's
threads at ~7%). For those minutes the eBPF tier forwarded on a partial
FIB (misses fell to `fallback-default` or the kernel), the completeness
authority vetoed, and an unsteered VPP could not take its first steer.

Now a clean stop leaves the mirror for the next start, and the next
start seeds from it **before the route source connects**. The FIB is
full within seconds of the start; the route source's replay then
confirms it route by route instead of building it.

### When it is written, and what is in it

Only at a **clean preserving exit** — SIGTERM / `systemctl stop`, where
the loader calls `Module::exit_preserving` just before it drops the
modules. A crash, a `kill -9` or a circuit-breaker trip writes nothing,
and the next start loads cold, as every start used to.

The snapshot and the write (temp file, fsync, rename) share one **5 s
budget**, so neither a wedged programmer nor a wedged filesystem can
hold the exit. The write runs on a helper thread; past the deadline the
stop gives up and goes on (`reason=... did not finish within its 5000
ms budget ...`), and when the helper's I/O finally returns it removes
its temp file instead of renaming it into place. So a stop that gave up
leaves no ledger, and the next start loads cold. (A temp file left by a
process that exited first is never read: a start opens only the
ledger's own name, and the next write replaces it. The one outcome the
deadline cannot settle is a rename already under way when it passes;
`rename` is atomic, so that ends in a whole ledger or none, and the
reason says so.)

```
preserved the route mirror as the route ledger: the next start seeds from it ...
  prefixes_v4=... prefixes_v6=... bytes=... encode_ms=... write_ms=...
# or
the route mirror was not preserved; the next start loads it cold ... reason=...
```

- **File:** `<state-dir>/fast-path-route-ledger.bin`, ~14 bytes a route
  (~19 MB for 1.1M IPv4 + 250k IPv6), written temp file → fsync →
  rename through the same no-follow state-dir primitives as every other
  record, mode 0600 and owned by the daemon's uid. A trailing checksum
  covers all of it — integrity, not provenance: the next start reads it
  only if its ownership and modes, and those of `state-dir` and its
  ancestors, show no other account could have written it (`untrusted`
  below). A keyed MAC would add nothing: its key would have to live
  where other accounts cannot write, which is the same guarantee, one
  file away.
- **Contents:** every advertisement from the route source — prefix,
  peer id, path id, nexthops, local-pref — and **nothing the neighbour
  resolver injected** (`fallback-default`'s 0/0, the `local-prefix`
  host routes). The resolver re-injects those at every start from the
  live kernel, which is fresher than a file. Plus the format version,
  the writing version, the write time, the route-source identity (mode,
  listen address and port, ASNs, peer pin, and the `peer-from` ACL when
  no pin names the speaker) and per-family counts.
- **Whether the authority vouched for it, and which authority** (format
  version 2; a version 1 record, written by 0.6.0, is read as
  unattested). Attested when the stopping daemon's completeness authority
  (the one vpp-offload steers by) currently said yes for a mirror the
  size of the one written; the record then names that authority's scope:
  its kind and, for `frr`, every declared upstream with its families.
  Unattested with no authority, with no second tier to publish to, and
  whenever the authority said anything else. A stop during a cold load,
  or during the refill after a bgpd restart's early End-of-RIB, writes
  the table it had with every route confirmed, and nothing at the next
  start can tell that from a whole one. The attestation can. **A start
  honours it only under the same scope**: an attestation made with IPv4
  upstreams alone says nothing of an IPv6 table, so adding an upstream
  or a family, or changing the authority, seeds the next ledger
  unattested (routes and all; nothing is refused). It decides only
  whether the seed may stand in for the authority's count at [a fresh
  VPP's seeded door](vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror). An
  unattested ledger seeds the eBPF tier exactly as an attested one does.
  `route_ledger_preserved` carries `attested` as written and
  `route_ledger_seeded` as this start honours it.
- **How old its routes are**, which is not always the write time. A
  route the live session had not re-advertised by the stop — the session
  was down (a `Resync` with no new session yet), or the stop came before
  a previous seed's replay reached it — carries the time it was **last
  confirmed**. The age check reads that, so a stale route cannot ride
  from ledger to ledger across restarts that never reconcile it. The
  `route_ledger_preserved` event carries `unconfirmed_for_secs` when this
  applies.
- **Cost, measured** (one run each, a Linux VM on Apple silicon; time it
  on the gateway too): building the record from the mirror 340 ms for
  1.35M routes; writing it ~10 ms; reading, removing and validating it
  ~70 ms; seeding 1.35M routes into the real BPF maps 1.55 s.

### dry-run until-seeded

`dry-run until-seeded` passes every packet to the kernel, as `dry-run
on` does, until the route mirror is known whole, then forwards, as
`dry-run off` does, by itself. It replaces the step of switching dry-run
off by hand once the seed has applied (1:43 under load on the reference
deployment after the 6.0.17 upgrade, 2026-11-12). It needs
`forwarding-mode packetframe-fib` (or `compare`) and a `route-source`,
and the config check refuses it otherwise: without them nothing could
tell when the mirror is whole.
With `route-source bmp` it also needs a completeness authority
(vpp-offload configured, and an `integrity-authority` other than `none`).
BMP has no End-of-RIB, and the five quiet seconds that stand in for one
can fall between two batches of a slow dump.

**When it lets go.** Once per process, at the first of:
- `seed-whole`: a route-ledger seed applied every advertisement it holds,
  with no failed install, from a ledger attested by this daemon's
  completeness authority. The seed went in longest prefix first, so the
  table was correct by longest match while it applied; this is the point
  it is also complete.
- `authority-attested`: otherwise (a cold start, or a seed that was not
  whole: unattested, short, or with failed installs), with a completeness
  authority: the first time it attests the mirror. That is the routing
  daemon's own table and the mirror agreeing within the steering drift
  bound, with nothing loading, as in the `fib-integrity` row. Not the
  route source's End-of-RIB: on the lab rig a cold start's first
  End-of-RIB came with the mirror at 133,699 of FRR's 161,297 routes,
  because FRR was still loading its upstream.
- `initiation-complete`: with no authority (no vpp-offload, or
  `integrity-authority none`), the route source's first End-of-RIB and
  the GC after it. That is the best a daemon with nothing to compare
  against can do.

None of these lets go while a route is owed a repair: an install or
recompute that failed (a full ECMP pool, a map write error) leaves the
mirror holding a route the FIB does not. The failed route is retried at
the next End-of-RIB GC and by the prefix's next update, and the hold
ends at the first tick after the last one is repaired.

The release writes `CFG.dry_run = 0` and records `dry_run_released`
(`trigger`, `held_ms`). `held_ms` counts from when `until-seeded` began:
the start, or the reload that switched to it. If that write fails, the
gate stays holding and the release is retried on the next tick.

**What a reload does.** A reload of the same file never holds again once
the mirror has been whole. An explicit `dry-run on` or `off` wins, as it
always has. Switching back to `until-seeded` after the mirror was whole
forwards at once.

**What status shows.** The `dry-run` row, present for `on` and
`until-seeded`:
- `until-seeded: holding <age>, waiting for …`, naming the seed still
  applying, routes owed a repair, the completeness authority's
  attestation, or (with no authority) the route source's first
  End-of-RIB;
- `until-seeded: released <UTC> by <trigger> after <age>`.

Both are Healthy: a hold is designed. A hold that outlives the route
source's load is the route source's problem, and the `route-ledger` and
`fib-integrity` rows say what that is.

### What the next start does with it

1. **Consumes it**, in every forwarding mode: read, then removed,
   before anything else looks at it — whether or not it is used. A
   crash loop never seeds from the same file twice, and a kernel-fib run
   cannot leave a table that goes stale under it for a later
   packetframe-fib start to find.
2. **Checks it**, and refuses it by name — journal line
   `route ledger not used; the route mirror loads cold`, event
   `route_ledger_refused` with `reason`, and the `route-ledger` status
   row:

   | `reason` | When |
   |---|---|
   | `missing` | No file: the previous stop was not clean, preserved nothing, predates the ledger, or `packetframe detach --drop-ledger` ran since |
   | `disabled` | `route-ledger off`, and an earlier run had left one |
   | `forwarding-mode` | Not `packetframe-fib`. `compare` validates the PacketFrame FIB against the kernel's, and stale seeded routes would read as disagreements |
   | `no-route-source` | No `route-source`, so nothing could ever reconcile a seed |
   | `unreadable` | It could not be read (I/O error, planted symlink); removed anyway |
   | `untrusted` | Untrusted ownership/permissions: the file is not owned by the daemon's uid or is group- or world-writable, or so is the directory holding it, or an ancestor directory is owned by someone other than root or is writable by group or others without the sticky bit (so another account could rename `state-dir` away), or it is not a regular file. Judged on the open descriptors before a byte is read; removed unread. Its routes would be installed by root, so a file another account could have written is never trusted, whatever its checksum says. Fix the state-dir's ownership and modes (`chown root:root`, `chmod 755` or tighter) |
   | `too-large` | Larger than the largest ledger a FIB at capacity could encode to (about 585 MB; a full table is ~19 MB). Judged from the file's size before a byte is read; removed unread |
   | `unremovable` | It could not be removed, so it cannot be consumed once. Status degrades; remove it by hand |
   | `corrupt` | Truncated, checksum mismatch, structurally wrong, empty, or naming a resolver peer id |
   | `format-version` | Written by a build with another layout. This build reads versions 1 and 2; version 1, written by 0.6.0, has no attestation and seeds unattested. A downgrade to 0.6.0 refuses version 2 and loads cold once |
   | `identity` | Written for a different route source (mode, address, port, ASNs or peer pin changed, or the `peer-from` ACL wherever no peer pin names the speaker: always for BMP, and for BGP without `peer-ip`). `router-id`, `anyip`, and the ACL under a `peer-ip` pin are not identity |
   | `too-old` | Its oldest routes were last confirmed longer ago than `max-age` (default 30 minutes) |
   | `clock` | Confirmed more than a minute in the future: the clock moved across the restart, so no age can be established |
   | `peer-id` | A BGP ledger names a peer id this build's listener would not use for that route source (the id derivation changed between versions); seeded routes would never be replaced |

3. **Seeds the mirror**, ahead of everything else the programmer does.
   Every seeded advertisement goes in **unseen**, exactly as a session
   loss (`Resync`) leaves the mirror. The route source may connect at
   once: its UPDATEs queue behind the seed, never ahead of it. (Neighbour
   events keep flowing between chunks of the seed, so the nexthops it
   registers resolve while it runs. The resolver's own `fallback-default`
   and `local-prefix` routes wait for it, too.) The second tier hears
   every seeded route like any install. Event `route_ledger_seeded`.

   **Longest prefix first.** The seed writes into the live FIB that XDP
   reads, so the order matters while it runs: it seeds every IPv4 route
   and then every IPv6 route, each from the longest prefix to the
   shortest, whatever order the record holds them in. Every route in the
   FIB then has every more-specific route under it in already, so at any
   instant a packet matches its true route or misses and goes to the
   kernel. A covering route, or a transit's default, never carries
   traffic meant for a more-specific route still waiting its turn. That
   window was the whole seed: 73 s under load on the reference
   deployment (2026-11-12). The order is taken at read, so a record any
   version wrote seeds this way, and the record's format is unchanged.

   **Batched writes.** Each 2,048-route chunk's FIB entries go to the
   kernel in one `BPF_MAP_UPDATE_BATCH` per family instead of one
   syscall per route. The kernel applies a batch in order and stops at
   the first entry it refuses, which is then written alone for its own
   outcome, so a failed write fails exactly the route it failed before,
   and announcements to the second tier keep seed order. Measured on a
   cn9670 gateway with nothing else running, 1.37M routes (1.1M IPv4,
   270k IPv6): 13.7 s one write a route, 10.6 s batched; the kernel's
   LPM insert itself is about 2.2 µs a route, and the rest is the
   programmer's own bookkeeping (about 5.5 µs a route), the ledger's
   decode (0.5 s) and the second tier's copy. A start into full traffic
   takes several times as long, because the seed shares its cores with
   the kernel path's softirq: 62.6 s on the reference deployment
   (2026-11-28), almost all of it waiting for a CPU. A kernel without
   batched LPM updates refuses the first batch, logs `the kernel
   refuses batched FIB writes` at info, and the seed writes one entry a
   syscall from there on.

   **When it starts.** After the last port is attached. `attach-settle-time`
   holds an attach only where §11.8's hazard is: the second and later
   ports of one bridge, each until the settle time has passed since the
   bridge's previous one, and any attach after one that disturbed its
   link (a native attach, or a move in the link's `carrier_changes`).
   A gateway whose ports are outside any bridge attaches them all within
   a second; each extra port of a shared bridge adds one settle.
4. **Lets the live session reconcile it.** A re-advertisement of an
   identical route marks it seen and changes nothing else: no FIB
   write, no destination-cache flush, no route delta to VPP. A route
   that changed while the daemon was down is an ordinary update. When
   the session's initial dump is complete (`InitiationComplete`: the
   peer's End-of-RIB, or silence from a peer that sends none; see
   [Force a route-source resync](#force-a-route-source-resync)), the GC
   removes every seeded route it did not re-advertise — event
   `route_ledger_reconciled` with `gc_removed`. With `integrity-authority
   frr`, that first GC also waits for FRR's upstreams to finish loading
   (next section).

The staleness this accepts is the one a session loss already accepts:
until the replay reaches a route, it forwards where it did when the
daemon stopped. The age bound caps how far behind that can be.

### Measuring a seed under traffic

The programmer yields between chunks and can resume on a different
worker. `route_ledger_seeded` reports the sum of the individual chunks'
wall times (`seed_chunk_ms`) and their scheduler counters
(`seed_cpu_ms` running, `seed_wait_ms` runnable and waiting). The gap
between `took_ms` and `seed_chunk_ms` includes neighbour handling,
timers and time waiting to resume. A blocked call inside a chunk can
also cost wall time without adding runnable wait. Missing or regressing
`/proc/thread-self/schedstat` readings omit both scheduler totals and
stop further moves. A kernel without wait accounting can report zero
wait even under load.

At a chunk boundary at least two seconds after the last sample, the
programmer checks whether its chunks waited longer than they ran and
waited at least 200 ms. It can move once to a CPU at least 75% idle
over that window (`/proc/stat`), quietest first. It skips a worker
already on such a CPU. Both samples need a published control-plane
set with at least two CPUs. The worker must already be within that
set and its own affinity must allow the destination. A worker with a
single allowed CPU, a box without VPP placement or one where every
CPU carries a queue IRQ keeps its normal scheduling.

Only the calling worker changes affinity. It selects one CPU and
immediately restores its mask, before applying the next chunk. Linux
can migrate it again at any time. `seed_cpu_moves` counts these moves.
There are no changes to IRQs, priorities, VPP's core fence or the
forwarding gates. If a move or restore fails, check the journal and
the worker's `Cpus_allowed_list` in `/proc/<pid>/task/<tid>/status`.
The seed continues without further moves after an error.

**Validate on the target hardware** with a traffic generator and a
receiver. Alternate the baseline and candidate builds over several
clean restarts, first idle and then at identical offered traffic.
Keep the ledger contents, attestation, VPP restart mode, CPU policy,
queue layout and route feed alike. Include a run with competing work
on one of several allowed CPUs and a run without a spare CPU.

1. Record the worker masks after placement and after seeding. Check
   the journal for each destination CPU. Confirm no moves in the
   no-spare case and no lasting change in either case.
2. From `packetframe events --json`, compare `process_start` to
   `route_ledger_seeded`, route counts, failures and the times above.
   For `dry-run until-seeded`, record `dry_run_released`'s trigger and
   `held_ms`. Record VPP steering separately where applicable.
3. Measure time to sustained correct delivery at the receiver across
   both address families, including more-specific routes. Correlate
   with fast-path forwarding counters to distinguish kernel delivery.
   Compare delivered packets, p99 latency, NIC drops and softnet drops
   and time squeezes over the same interval. Reject a shorter seed
   that degrades delivery, latency or route correctness.

### The GC over earlier routes waits for FRR's upstreams

**The incident this answers (primary, 2026-10-30, a firmware upgrade's
reboot).** FRR on that box runs `bgp graceful-restart` (restart mode).
After the reboot bgpd deferred best-path selection until
`select-defer-time` (360 s) ran out. It then sent packetframe what it
had and End-of-RIB, while both transits, starved by the boot load,
went on loading for about nine minutes more (their End-of-RIB came 15.5
minutes after their sessions did, against 1.5 on a calm box). packetframe took that
End-of-RIB at its word. `InitiationComplete`'s GC removed most of a
1.35M-route seed that was right, and the mirror refilled as a cold load
would. A second tier waiting on the mirror waited with it.

**The same GC after a bgpd restart.** Every UniFi BGP configuration
upload restarts zebra and bgpd under a running packetframe. The session
drops, the mirror keeps the table the earlier session sent, and the next
session's End-of-RIB comes before the upstreams have reloaded: a second
or so after Established in helper mode, at `select-defer-time` at the
latest in restart mode. Its GC would remove what FRR has not re-sent
yet from both tiers, a steered VPP included ([the known
limitation](#graceful-restart-on-the-feed-session)).

**Now that GC waits** whenever `integrity-authority frr` runs, whether
it would remove a seed's routes (the first GC after a route-ledger
seed) or an earlier session's (the first GC after a reconnect). It waits
until the authority's reading of the declared upstreams, taken since the
current session began, finds every one Established with End-of-RIB for
every family it carries. Each check publishes that reading on its own,
apart from the comparison, and the hold asks for a check the moment it
begins rather than waiting out the authority's interval. While the GC
waits:

- UPDATEs keep applying. Each confirms or replaces an earlier route as
  FRR learns it, and a withdrawal removes one. Only the GC of routes
  nobody re-advertised waits.
- The feed session counts as not reconciled, and a seed as not yet
  ended, for vpp-offload's gates. With the FRR authority configured
  those gates attest through it rather than through the reconciliation;
  a steered restart's deferral that saw the session flap waits for this
  GC, as it waits for any.
- A session that ends drops its hold. The next session's End-of-RIB is
  judged afresh.

**What lets it go**, whichever comes first:

| `trigger` | When |
|---|---|
| `upstreams-loaded` | The authority read every declared upstream loaded in this session (the ordinary end) |
| `max-age` | The routes it would remove reached `route-ledger max-age` (30 minutes by default) since they were last confirmed: a seed's as its start judged them, an earlier session's from the moment that session ended, at the `max-age` in force (it reloads, and applies with the ledger off too) |
| `authority-silent` | The authority produced no readable reading of the upstreams for 15 minutes (`STEER_MAX_REPORT_AGE`), counted from the later of its last reading and the End-of-RIB. One that keeps answering "loading" never trips it |

With nothing from before the session, nothing is held: the first
session of a start without a seed, and every box without the FRR
authority (`birdc` cannot see bird's upstreams, and `none` reads
nothing). On a routine restart FRR's upstreams are already loaded, and
the authority's first check (it runs the moment the route source's first
route arrives) says so long before the replay's End-of-RIB. A reconnect
with FRR still up (a `clear bgp` of packetframe's session, a hold-timer
expiry) is held for the one check the hold asks for, which finds the
upstreams loaded.

What you see while it holds, and when it lets go:

```
End-of-RIB arrived over the route-ledger seed, but the completeness authority does not yet read every upstream loaded: holding the GC ...   unconfirmed=N reason="upstream 192.0.2.1 is Established but has not sent End-of-RIB for ipv4 on this session ..."
End-of-RIB arrived after a reconnect, but the completeness authority does not yet read every upstream loaded: holding the GC ...   reason="..."
letting the held GC run   over="earlier-session" trigger="upstreams-loaded" held_secs=540
InitiationComplete fired   trigger="end-of-rib" gc_hold="upstreams-loaded"
```

Events `feed_gc_held` (`over`: `seed` or `earlier-session`;
`unconfirmed` for a seed; `detail`: why) and `feed_gc_released` (`over`,
`trigger`, `held_secs`). The `route-ledger` status row says so: over a
seed, `GC of N unconfirmed held <age> (<why>), runs in <age> at most`;
after a reconnect, `GC of the earlier session's routes held <age>
(<why>), runs in <age> at most`. The GC runs once the authority reads
every upstream loaded, or at `max-age`, whichever is first.

**What it costs.** For as long as the GC waits, an earlier route FRR no
longer has goes on forwarding where it did: in the eBPF tier and in a
steered VPP. That covers a route withdrawn while the box was down or the
session was, or one an upstream that stays down used to carry and
nothing has re-advertised since. It lasts until the upstreams finish,
and never past `max-age` after the routes were last confirmed. A route
FRR still has but sends with a different next hop is replaced as soon as
FRR re-advertises it. **An upstream that stays down counts as loading**,
so while a declared upstream is down every reconnect holds its GC for
`max-age`: fix the upstream or remove it from `integrity-authority`. The
bound cuts the other way too: if `max-age` passes before the upstreams
finish (a firmware upgrade that keeps the box down long enough), the GC
runs with the replay unfinished. It removes the earlier routes FRR has
not sent yet, as the early GC used to, and they come back as FRR sends
them. On boxes where a reboot plus the transits' load can approach
`max-age`, raising it widens the window for both: more time for the
upstreams, and older routes forwarding meanwhile.

**Turning it off.** No switch of its own. `route-ledger off` removes the
seed and so the seed's hold (every start loads cold); a reconnect is
still held. An `integrity-authority` other than `frr` (restart-only)
removes both holds, and the GC runs at FRR's End-of-RIB as before. A
shorter `route-ledger … max-age` shortens the longest hold of either.

### What it means for the gates

- **The completeness authority** (`integrity-authority frr` or `birdc`)
  does **not** attest a seeded mirror until the route source's first
  route has arrived. Until then FRR's count agrees with the seed by
  construction, which says nothing about whether anything will ever
  update it (a listener that never came up, an FRR that no longer peers
  with this box). `frr` reports it as a disqualification — `the route
  mirror was seeded from the route ledger and the route source has not
  started streaming to this daemon yet` — and `birdc` withholds its
  report. **The check after that runs the moment the first route
  arrives**, not an interval later. From then on it is the ordinary
  comparison: counts within 1% → `Converged`.
- **vpp-offload, fresh VPP** (nothing to adopt — after a reboot, say):
  routes install as the seed lands, and the verify hold releases on that
  first attested check with the source's backlog drained. A first steer
  no longer waits for the replay. After a reboot the authority cannot
  attest until FRR's upstreams have loaded. There the hold also releases
  on [the seeded fresh
  door](vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror): the seed is
  attested and applied whole, the route source is streaming in its first
  session, and the authority's only objection is upstreams still
  loading. Verify and the first steer then go ahead on the seed, and the
  held GC (previous section) keeps the replay from pulling it out from
  under them.
- **vpp-offload, unsteered adopted VPP**: the adopted diff normally
  waits behind the loaded-and-quiet gate, where "quiet" counts every
  element the route source streams, changed or not (deliberately, since
  #153). A seeded mirror has a second door that does not wait for the
  replay: seed unreconciled, feed session up, and the authority's
  current word yes ([the unsteered diff and a seeded
  mirror](vpp-offload.md#the-unsteered-diff-and-a-seeded-mirror)). Verify
  follows and the port is `Ready`; the first steer is then the operator's
  `steer` flag, as always for a port that was not steered.
- **vpp-offload, steered adopted VPP**: it stays steered through the
  restart on its own preserved ledger, and its diff takes the same
  seeded door, so verify and the re-assert steer no longer wait for the
  replay either. Because that diff lands on traffic, it is counted first
  and lands early only if, in each address family, it withdraws,
  replaces or adds at most 1% of that family's routes VPP holds. A
  bigger one waits for the replay to go quiet, as
  before ([the steered diff and a seeded
  mirror](vpp-offload.md#the-steered-diff-and-a-seeded-mirror)).

### What you see

```
route ledger accepted (consumed: the file is gone); seeding the route mirror ...
route mirror seeded from the route ledger: forwarding on the previous process's table ...
the route source's first route after the ledger seed arrived; its replay now confirms the seeded routes
route ledger seed reconciled: the route source re-advertised the rest of the seeded table  gc_removed=N
```

(with the GC-hold lines of [the held
GC](#the-gc-over-earlier-routes-waits-for-frrs-upstreams) between the last
two when FRR's End-of-RIB came early).

`packetframe status` carries a `route-ledger` row whenever the
PacketFrame FIB control plane runs: `seeded N IPv4 + M IPv6 (ledger …
old)` followed by `; applying`, then `; waiting for the route source's
first route`, `; N not re-advertised yet` (or `; GC of N unconfirmed
held …`), and `; GC removed N`; or `not used at this start: <reason>`
(`not used at this start (route-ledger off)` with `route-ledger off`).
Textfile gauges:

```
packetframe_fib_route_ledger_seeded_routes{module="fast-path",family="ipv4|ipv6"}
packetframe_fib_route_ledger_unconfirmed{module="fast-path"}   # falls to 0 as the replay confirms
```

### Turning it off, and `detach`

```
route-ledger off                 # every start loads cold
route-ledger on max-age 600      # refuse ledgers whose routes are older than 10 minutes
```

Default `on`, `max-age 1800` (60..=86400 seconds). Reloadable: the stop
writes according to the setting in force when it runs; the start reads
the config it starts with.

Every `packetframe detach` keeps the ledger, `--all` and a bare
`detach` included, so stop → `detach --all` → start (changing VPP's
version, a recovery) seeds like any restart. Before 0.6.7 every detach
but `--keep-vpp` removed it, and the start after one loaded cold.
Keeping it adds nothing the start does not already check, whatever ran
in between: it refuses a ledger from another route source, under a
forwarding mode other than `packetframe-fib`, older than `max-age`
since its routes were last confirmed, not root's own, or damaged, and
a crash, a `kill -9` or a breaker trip never leaves one. VPP's own
ledger is another matter: it describes one VPP process, and `--all`
still removes it with that VPP.

`packetframe detach --drop-ledger` removes it, so the next start loads
cold. Use it when the routes in it are not wanted even for the moments
until the route source's replay and GC replace them: say the route
source's export policy changed while PacketFrame was down. It combines
with `--all` or a scoped detach, and with `--keep-vpp` only where no VPP
is on record: a kept VPP keeps its routes and the next start adopts them,
so that load would not be cold (`detach --all --drop-ledger` is). A
ledger whose state-dir cannot be read is an error, not `absent`. The
`detach` event's `route_ledger` field says what happened to it.

`detach --keep-vpp` — the routine restart — works on a box without
vpp-offload too: with no VPP on record there is nothing for it to keep
running, and it refuses only when a VPP is on record that the config
no longer declares. Before 0.6.1 it refused whenever the config had no
vpp-offload section, so such a box had no restart that seeds.

### Known limits

- Over `route-source bgp`, the GC needs the peer's End-of-RIB, or from
  a peer that sends none, 30 s of silence after its dump (BMP: 5 s). A
  feed that never pauses and sends no End-of-RIB keeps seeded routes it
  no longer has until a later session's GC — exactly what a session
  loss does today.
- An ADD-PATH negotiation that differs from the previous run files the
  live paths under different keys than the seeded ones, so both
  contribute nexthops until the GC removes the seeded ones.
- Over `route-source bmp`, the station counts seeded routes as an
  earlier stream's: its feed raises after its first `InitiationComplete`
  rather than on the first frame.
- With `integrity-authority frr`, [the held
  GC](#the-gc-over-earlier-routes-waits-for-frrs-upstreams) keeps a seeded route
  FRR no longer has (withdrawn while the box was down) forwarding until
  every declared upstream has loaded, or the seed reaches `max-age`. Both
  tiers forward on it meanwhile, VPP too once it steered on the seed. The
  ADD-PATH case above lasts as long. The GC after a reconnect is held the
  same way, over what the earlier session sent.
- If `max-age` passes with an upstream still loading, the held GC runs
  anyway and removes the earlier routes FRR has not re-sent yet, from a
  steered VPP too, until FRR sends them. Size `max-age` for the longest
  reboot plus upstream load you expect.
- Without the FRR authority nothing is held, and a bgpd restart under a
  running packetframe sweeps the mirror at its early End-of-RIB (the
  known limitation under [graceful
  restart](#graceful-restart-on-the-feed-session)).

## Replicating the ledger to a standby

### The problem

In an HA pair the standby gateway runs PacketFrame (and VPP) the whole
time, but it has no route source while it is passive: the platform runs
no routing daemon there and keeps its WAN ports down. At a failover the
platform brings the WAN up and starts the routing daemon, the route
source connects to the standby's PacketFrame, and the whole table loads
cold from the transits: on a full table, about 15 minutes.

A rebooted box already avoids that: its route ledger seeds the mirror at
the start, and vpp-offload's [seeded fresh
door](vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror) steers on an
attested seed before the upstreams send End-of-RIB. A standby that has
run for days has no ledger fresh enough to use, and a ledger is read
only at a start. Nothing an operator can do outside PacketFrame closes
that gap: a clean stop is the only time the primary writes a ledger, and
restarting the standby at the failover would re-attach everything at the
worst moment (and a hook on the platform's VRRP daemon is not durable on
it). So the primary sends the standby a ledger every few minutes, and
the standby seeds from the newest one when its route source first
connects, exactly as a start seeds from its own.

### Configuring it

Both directives live in the fast-path block, are off by default, and are
read at start; a reload that changes `route-ledger max-age` reaches the
standby's checks at once. Give both boxes both lines, each pointing at
the other: whichever box is primary pushes, and the standby keeps and
adopts. A box pushes only while its route source feeds it: a passive box
has nothing to push (no route-source routes), and neither has a box
whose route source has gone down (it keeps its last session's routes for
the next one, unconfirmed) until a new session has confirmed every route
again. Nor has a box whose route source is still delivering its table: a
cold start, or a session back after a drop, pushes nothing until that
session's End-of-RIB (`InitiationComplete`), and a stop in that window
pushes nothing either, so a primary restarting under a full table never
replaces the standby's whole replica with the part loaded so far (before
0.6.14 it did, for up to one push interval). Its row says which, and
that is not a failure.

```
# on box A (198.51.100.1), its peer B is 198.51.100.2; mirrored on B
route-ledger-replica push 198.51.100.2:7179 key /etc/packetframe/replica.key every 300
route-ledger-replica listen 198.51.100.1:7179 from 198.51.100.2 key /etc/packetframe/replica.key dir /run/packetframe/replica
```

- `push <addr>:<port>`: the other box's HA-link address. `every`
  60..=3600 seconds, default 300, and below `route-ledger max-age`.
- `listen <addr>:<port>`: this box's HA-link address, never the
  wildcard. `from`: the only address that may push; every other
  connection is closed unread.
- `key`: the same secret on both boxes, at least 32 bytes (for example
  `openssl rand -hex 32 > replica.key`), mode 0600, owned by root, in a
  directory only root can write. Re-read at every push and connection, so
  rotating it needs no restart (pushes fail until both boxes hold the
  new one).
- `dir`: where the standby keeps the one replica,
  `fast-path-route-ledger.replica.bin`. Put it on tmpfs (`/run/...`): it
  is rewritten every interval (~19 MB on a full table), which tmpfs takes
  without flash wear, and it survives a PacketFrame restart, which is
  all it needs to.

The config check refuses either line without `forwarding-mode
packetframe-fib`, a `route-source` and `route-ledger on`, a second
`push` or `listen` line, and an `every` at or past `max-age`.

### The primary's side

Every `every` seconds (the first a minute after the start) a thread asks
the programmer for the same record a clean stop writes: the mirror's
route-source advertisements, the route source's identity, when its oldest
routes were last confirmed, and whether the completeness authority
vouched for it, under which scope. The snapshot is a programmer command,
so it is one moment of the mirror in command order: no route event lands
halfway through it. It holds the programmer for the encode, during which
route events queue, as they do behind any walk: 1.5 s for 1.36M routes
(an 18 MB record) on a cn9670 gateway, once per interval; the transfer
and the standby's checks took another 0.9 s, off the programmer. XDP keeps forwarding, and the
BGP session's keepalives run on their own thread. Everything else (the
key, the MAC, the transfer) runs on the pusher's own thread. A snapshot
that waits more than 30 s behind a walk is skipped until the next
interval.

A clean stop pushes the ledger it just wrote, within 5 s after the
ledger's own budget; past that the stop goes on and the standby keeps
what it had. No periodic push starts after the stop's snapshot, and the
stop's push waits for one already under way, so an older snapshot never
lands after it. A stop on a box whose route source is down writes its
ledger and pushes nothing.

**Transport.** One TCP connection per push, built into PacketFrame
rather than rsync or scp over SSH: those would need a root SSH key on
the primary that opens a root shell on the standby, a known-hosts
entry, and a timer or script outside PacketFrame, which the platform does
not keep across firmware upgrades. The push needs one shared secret and
can do nothing but offer a ledger, which is then judged like any other.

1. The standby greets with a fresh 32-byte random nonce.
2. The primary sends its clock, the record's length, the record, and
   HMAC-SHA256 over the nonce and all of that under the shared key.
3. The standby verifies the MAC, judges the record, and answers kept or
   rejected with its reason, which the primary reports.

The nonce makes a captured push useless on any later connection, and the
MAC covers the length and the clock as well as the record. The channel
is not encrypted: the record is the routing table the box forwards on.
Bounds: the length is checked before a byte is read (256 MiB at most; a
full table is ~19 MB), each read and write has a 15 s timeout, a whole
push 120 s, connections are served one at a time, and a connection that
kept nothing costs 2 s before the next is accepted.

### The standby's side

**Receiving.** A push is kept only if it passes every check a start
makes of its own ledger, as of its arrival: an intact record of a format
this build reads, for the same route source (identity and BGP peer id),
oldest routes within `max-age`, under `forwarding-mode packetframe-fib`.
Its attestation counts only under the standby's own `integrity-authority`
scope, as a start's does. On top of those, the two boxes' clocks must
agree within 60 s (`clock-skew`), or the record's age cannot be read
here. A kept push replaces the previous one atomically (temp file, fsync,
rename), so a reader sees the old replica or the new one, never part of
either. A rejected one leaves the previous one in place.

**Adopting.** When the route source's session is established for the
first time in this process (BGP: the OPEN exchange; BMP: the Initiation
message), before any of its routes is dispatched, the programmer reads
the replica back with the ledger's provenance checks (the file and `dir`
must be root's own and closed to others), judges it again as of now, and
if it passes and the mirror holds no route-source route, seeds from it
exactly as a start seeds: unseen, longest prefix first, ahead of every
route the session then sends, with the second tier hearing every seeded
route. From there it is an ordinary seed: the replay confirms it, the
first `InitiationComplete` removes what the route source no longer has,
and with `integrity-authority frr` that GC waits for the upstreams
([the held GC](#the-gc-over-earlier-routes-waits-for-frrs-upstreams)).
The replica is not consumed; the next push replaces it.

Adoption is at the session's establishment rather than at its first
route because FRR in restart mode holds its first UPDATE back for
`select-defer-time`; the eBPF tier forwards on the replica meanwhile.

It is decided once per process, at the first connect, and refused by
name:

| `reason` | When |
|---|---|
| `mirror-not-empty` | The route source had already sent this process routes (a session before this one) |
| `seeded-at-start` | This start seeded from its own route ledger, which is this box's own table |
| `missing` | No replica kept |
| `too-old`, `identity`, `peer-id`, `clock`, `corrupt`, `format-version`, `untrusted`, `unreadable`, `too-large` | As for a start's ledger ([the table above](#what-the-next-start-does-with-it)); the replica is left in place |

The resolver's own routes (`local-prefix`, `fallback-default`) are not
route-source routes and do not count against an empty mirror.

### With vpp-offload on the standby

The seeded door needs `require-table-complete on` and a completeness
authority, as after a reboot. With them, a fresh VPP's convergence on a
passive standby holds in its fresh-resync hold (`Syncing`) on an empty
mirror: the authority cannot attest a table that is not there, the
phase deadline is extended while it waits, and no port steers. At the
failover:

1. The route source connects; the replica is adopted and seeds the
   mirror, and VPP loads it as the seed lands. The feed is marked seeded
   before the session's first UPDATE raises it.
2. The first UPDATE raises the session: its first epoch. An attested
   replica applied in full is a whole seed, with the same expiry a
   start's would have (its oldest routes plus `max-age`).
3. Once the authority's only objection is upstreams still loading and
   VPP holds the whole mirror, the seeded fresh door releases the hold;
   verify and the first steer follow as after a reboot.

An unattested replica (no authority on the primary, a scope that
differs, or a push taken during a cold load) still seeds the eBPF tier,
but the door waits for the authority as before.

### Risks, and what bounds each

- **A replica from before a large topology change.** It forwards like
  any seed until the replay replaces it: never past `max-age` after its
  oldest routes were confirmed, which the adoption checks and the held GC
  enforces. With pushes every 5 minutes it is at most about 5 minutes old
  at a failover, plus the upstreams' load. Lower `max-age` to tighten it.
- **A replica written mid-update.** The snapshot is one moment in
  command order on the primary, and the receive is atomic on the
  standby; a push cut off anywhere is not kept. A table caught partway
  through a cold load on the primary is kept unattested and does not open
  the door.
- **Split brain** (both boxes master; VRRP's problem). Each box's mirror
  then holds routes from its own session, so neither adopts: adoption
  needs a mirror no route source has spoken to. Pushes in both
  directions are kept and never used.
- **The former primary's table.** A box whose route source went down
  stops pushing until a new session has confirmed every route, so the
  new primary never receives the old one's unfed table.
- **Clock skew.** Refused at 60 s (`clock-skew`), with the skew in the
  journal and the event; fix NTP on both boxes.
- **A box that fails back and over again.** After a fail-back the old
  standby keeps the mirror its last session left (as after any session
  loss), so a later takeover in the same process is `mirror-not-empty`
  and loads as a reconnect does. Restarting PacketFrame on a box that
  has just become standby again clears that.
- **The key.** Whoever holds it can offer routes; they are still judged
  like any ledger (route source, age, format). Keep it root's alone on
  both boxes.
- **Disk wear.** `dir` on tmpfs costs RAM (one record) and no flash.
- **The primary's programmer.** One encode per interval, as above.

### What you see

```
route-ledger replica pushed; the standby kept it  to=198.51.100.2:7179 prefixes_v4=... bytes=... snapshot_ms=... transfer_ms=... attested=true
route-ledger replica received and kept: the route source's first connect seeds from it  age_secs=... attested=true skew_secs=0
the route source connected for the first time to an empty mirror: seeding it from the route-ledger replica before its first route
route mirror seeded from the route ledger: ...  origin=replica
```

The `route-ledger-replica` status row, one part per configured role:
`push to <addr>: kept 2m ago, N IPv4 + M IPv6, attested` (or `failing
(<age> ago): <why>`, or `nothing to push (<why>)` on a box not being
fed), `listen on <addr> from <addr>: holding N IPv4 + M IPv6, 3m old,
attested` (or `no replica yet`, `the replica kept before this start:
<why>` when the one an earlier process kept no longer passes, `; last
push rejected (<age> ago): <why>`, `, past max-age: would load cold`),
and once the
route source has connected `adopted at the route source's first connect`
or `not adopted: <why>`. Degraded while pushes fail or the listener
cannot bind, and on a standby still waiting for its route source, while
the latest push was rejected or the replica is too old to adopt: each
means a failover would load cold. A box pushing its own table, or past
its one adoption, has no use for the replica and only reports its age.
The
`route-ledger` row reads `seeded N IPv4 + M IPv6 (replica … old` after an
adoption.

Events: `route_ledger_replica_push` and `route_ledger_replica_receive`
(`ok`, and `reason` when false; only on a change, not every interval),
`route_ledger_replica_adoption` (`adopted`, `reason`), and
`route_ledger_seeded` with `origin: replica`. Textfile gauges:

```
packetframe_fib_route_ledger_replica_pushes_total{module="fast-path",outcome="kept|failed"}
packetframe_fib_route_ledger_replica_last_push_age_seconds{module="fast-path"}
packetframe_fib_route_ledger_replica_received_total{module="fast-path",outcome="kept|rejected"}
packetframe_fib_route_ledger_replica_age_seconds{module="fast-path"}   # the held replica's oldest routes
packetframe_fib_route_ledger_replica_adopted{module="fast-path"}        # 1 adopted, 0 not
```

**Turning it off.** Remove the lines and restart. The standby's mirror
then loads cold at a failover, as before.

## Cutover and rollback

### Cutover to packetframe-fib

**Pre-flight:**

1. Run the staging soak: packetframe-fib + the iBGP feed live to a bird
   mirror for 24h. Zero `compare_disagree` sustained above 0.01%
   of matched packets, zero `StaleFib`, NEXTHOPS occupancy stable.
2. Pathvector `global-config` injects the `protocol bgp packetframe
   { ... }` block (see "Phase 4 bird + pathvector config" below).
3. Add `forwarding-mode packetframe-fib` + `route-source bgp
   127.0.0.1:1179 local-as <ASN> peer-as <ASN>` under `module
   fast-path` in `/etc/packetframe/packetframe.conf`.
4. Confirm bird's `kernel.export: false` (or equivalent) so no BGP
   routes flow to the kernel FIB. Customer /32s, connected, static
   default still flow via non-BGP mechanisms; udapi parses those
   fine.
5. If the config has any allowlisted `local-prefix`, give every other
   connected prefix (internal VLANs, management, storage) a
   `local-prefix ... via <iface>` too, with no allow entry. Under
   `kernel-fib` their flows to the allowlisted hosts worked; under
   `packetframe-fib` they are one-way and time out without it. See
   [Reply-only `local-prefix`](#reply-only-local-prefix-the-one-way-fast-path).
   `ip -br addr` lists the connected prefixes. After the cutover the
   `one-way-fast-path` status row, if present, lists any you missed.

**Cutover sequence:**

```sh
# 1. Stop the running packetframe daemon.
sudo systemctl stop packetframe  # or kill -TERM <pid>

# 2. Tear down bpffs pins.
sudo packetframe detach --all --config /etc/packetframe/packetframe.conf

# 3. Start the new daemon.
sudo systemctl start packetframe

# 4. Wait for the attaches: attach-settle-time once per extra port of a
#    shared bridge, nothing for ports outside one.
# 5. Verify route-source session up:
#      birdc show protocols packetframe   # or `bmp1`, depending on feed
#      ss -Htnp state established "( sport = :1179 )"   # or 6543 for BMP
# 6. Verify fib_hit climbing.
# 7. Verify udapi log parse errors are zero (journalctl -u ubios-udapi-server).
```

### Rollback to kernel-fib

Any time during the 72-hour post-cutover watch, if something looks
wrong:

```sh
# 1. Stop packetframe.
sudo kill -TERM $(pgrep -f 'packetframe run')

# 2. Detach.
sudo packetframe detach --all --config /etc/packetframe/packetframe.conf

# 3. Edit config: remove `forwarding-mode packetframe-fib` and
#    `route-source bmp` lines (or change forwarding-mode to kernel-fib).
sudo sed -i '/^  forwarding-mode /d; /^  route-source bmp /d' \
    /etc/packetframe/packetframe.conf

# 4. Re-enable bird's kernel export for BGP routes.
#    (pathvector config revert; coordinate with whoever owns it.)

# 5. Restart.
sudo systemctl start packetframe
```

**Rollback re-exposes the original udapi bug.** BGP routes flow to
the kernel FIB again, udapi parses them, parse-error window opens up.
Rollback is "restore service now," not a steady state. Follow it with
same-day diagnosis and a forward-fix plan.

### Phase 4 bird + pathvector config

For a cutover to `forwarding-mode packetframe-fib`, packetframe needs
a feed of bird's selected best paths, and bird's kernel-protocol
export needs to stay off so udapi never sees BGP routes.

**Why iBGP and not BMP for the forwarding feed.** Bird (2.x and
3.x master) does not ship RFC 9069 Loc-RIB BMP, only
`monitoring rib in pre_policy / post_policy`, which deliver
per-peer Adj-RIB-In streams. That's wrong for forwarding: a
prefix announced by N peers becomes N RouteMonitoring frames
with N nexthops, with no signal which one bird actually picked.
iBGP, by contrast, runs bird's `protocol bgp` export filter
*after* best-path selection, so packetframe receives exactly
one UPDATE per prefix carrying bird's chosen path. See
`crates/modules/fast-path/src/fib/route_source_bgp.rs` for the
full design rationale.

**Bird config: inject via pathvector's `global-config`.**
Pathvector ships `global-config` verbatim into the rendered bird
config (no template fork needed). Add to `pathvector.yml`:

```yaml
global-config: |
  # iBGP feed to packetframe's BgpListener. AS 65551 is our own
  # AS; replace with yours. `passive` ensures bird only initiates;
  # we listen on 1179 (NOT 179, to avoid clashing with anyone else
  # who happens to bind 179 on the loopback).
  protocol bgp packetframe {
    local 127.0.0.1 as 65551;
    neighbor 127.0.0.1 port 1179 as 65551;
    multihop;
    hold time 90;
    # We never want bird to reject our session for failing best-
    # path tiebreakers. iBGP treats packetframe as a peer; with
    # no real routes from us this is a no-op.
    ipv4 {
      import none;
      export where source = RTS_BGP;
    };
    ipv6 {
      import none;
      export where source = RTS_BGP;
    };
  }
```

`kernel.export: false` in your existing pathvector config already
keeps BGP routes off the kernel FIB; no further kernel-filter
changes needed.

### Multi-NH ECMP from BGP

PacketFrame supports RFC 7911 ADD-PATH end to end. With ADD-PATH
mutually negotiated on the iBGP session to packetframe, the BGP
daemon transmits one UPDATE per kept path (typically the equal-cost
multipath set from upstream eBGP), each NLRI prefixed with a 4-byte
`path_id`. The FibProgrammer aggregates the resulting per-prefix
advertisements into an ECMP group, dedup'd against any prior group
with the same nexthop set.

**Local-pref-tier filter.** Operator-encoded BGP preferences are
respected client-side. For each prefix the FibProgrammer computes
the maximum LOCAL_PREF across the advertisements it holds and forms
the ECMP group only from advertisements at that top tier. Lower-tier
advertisements are retained but masked while a higher tier is
present. When the top tier is withdrawn, the next-best tier's
advertisements promote into the FIB entry without requiring a fresh
announce.

This means an LP scheme like `IX peers = 150, transit = 100` works
as written: prefixes with any IX coverage forward over IX only (with
within-IX ECMP if more than one IX peer announced); prefixes without
IX coverage fall back to the transit tier (with within-transit ECMP
if multiple transits advertise the same prefix at the same LP and
AS_PATH length). Advertisements without a LOCAL_PREF attribute
(non-BGP sources, malformed UPDATEs) are normalized to the RFC 4271
default of 100.

The decode is per address family, as RFC 7911 negotiates it: a peer
that sends ADD-PATH for IPv4 unicast only has its IPv4 prefixes
(announcements and withdrawals, in the UPDATE's own fields or in
MP_REACH/MP_UNREACH) decoded with path ids and its IPv6 prefixes
without, and the other way round. ECMP from ADD-PATH forms only in a
family that negotiated it; the other keeps one path per prefix.

**Limiting ECMP to a local-pref tier.** Balancing transits while
always preferring exchange peers puts the transits at one LOCAL_PREF
(say 100) and the exchange peers above it (140–150). With ADD-PATH the
exchange tier forms ECMP groups too: any prefix that two exchange
members announce at the same local-pref becomes a group over their
two next hops. Those sets are many and mostly distinct, and the ECMP
pool is small (`ecmp groups (active / max)` in `packetframe status`,
1024 slots). An install that finds the pool full leaves the route out
of the FIB and holds the dry-run release until it is repaired (see
"dry-run until-seeded"). A sample of a full table in the reference
deployment found about 0.75% of prefixes, roughly 8,000, still tied
between two exchange members after the routing daemon's AS-path
banding.

`ecmp-max-local-pref <n>` keeps ECMP to the tiers at or below `n`:

```
module fast-path
  forwarding-mode packetframe-fib
  ecmp-max-local-pref 100
```

- A prefix whose top tier is at or below `n` installs the whole tier,
  as without the directive: the transits' ECMP group.
- A prefix whose top tier is above `n` installs **one** next hop: the
  lowest next-hop address in that tier. It is a function of the tier's
  next hops alone, so lower tiers, other prefixes, arrival order and
  ADD-PATH path ids (the sender's own numbering, reassigned when its
  session or daemon restarts) cannot move it, and a start seeded from
  the route ledger or a standby's replica puts it where the live
  session does. It changes only when that next hop leaves the top tier
  (the tier's next-lowest takes over, then the tier below once the tier
  is gone) or a lower address joins the tier.
- Absent, every tier forms ECMP. Any LOCAL_PREF is accepted, 0
  included; an advertisement without one counts as 100, as everywhere
  else.

It is **restart-only**: a reload that changes it is refused by name,
because every installed prefix was computed under the running value
and nothing re-walks the table. The restart re-derives every prefix
under the new value from the route ledger, which keeps each
advertisement's local-pref. The value in force is in the start's log
(`ecmp-max-local-pref: prefixes whose top tier is above it install one
path`).

What reads the result:

- vpp-offload programs exactly what the fast-path FIB holds: it is fed
  each prefix's installed next-hop set, so a capped prefix is one path
  in VPP and a transit prefix is a multi-path route. Its verify probes
  compare VPP with the sets it was given.
- `fib-integrity` (birdc or FRR) compares prefix counts, which
  single-pathing does not change. The route ledger and its replica
  record advertisements, not the selection.
- `packetframe fib lookup <addr>` shows the one next hop of a capped
  prefix and the group of a transit prefix; `fib stats` counts groups.
- The single path is PacketFrame's choice, not the routing daemon's: on
  a tie FRR's best path (oldest path, router ID, peer address) can be
  the other exchange member, so the kernel's route and PacketFrame's
  may name different next hops for the same prefix. Nothing compares
  next hops except `forwarding-mode compare`, whose `compare_disagree`
  counts such prefixes (as it already counts an ECMP prefix whose hash
  picks another member than the kernel's route).
- The choice does not look at neighbour state. While the chosen next hop
  is unresolved, that prefix's traffic takes the kernel path
  (`pass_no_neigh`), as for any single-path route.

The routing daemon still has to send the exchange tier's paths for
there to be a tie to break. On FRR, `addpath-tx-bestpath-per-AS` (one
path per neighbouring AS) or `addpath-tx-all-paths` on the session to
PacketFrame, in both address families. Avoid `addpath-tx-best-selected`
on FRR 10.1: its withdrawals carry the wrong path ids, which leaves
withdrawn paths in the mirror.

**Peer-side configuration.** Two pieces are needed on the daemon
that talks to packetframe: retain alternate paths in the local RIB
so there is more than one to send, and enable transmit-side
ADD-PATH on the channel to packetframe. The example below is bird
syntax expressed against documentation placeholders; substitute
your actual peer names and source addresses.

```
# Upstream eBGP: keep alternate paths in the local RIB instead of
# dropping non-best after best-path selection.
protocol bgp UPSTREAM_A {
  ipv4 {
    secondary on;
  };
}

# iBGP channel to packetframe: transmit all paths with path_ids.
protocol bgp packetframe {
  ipv4 { add paths tx; };
  ipv6 { add paths tx; };
}
```

**Validate after enabling.** After reloading the BGP daemon:

```sh
# Negotiation success: the protocol status should report tx-send
# (or equivalent) for ADD-PATH on the packetframe session.
birdc show protocols all packetframe | grep -i 'add path'

# ECMP groups populate as multi-path prefixes converge. Starts at
# zero before ADD-PATH is enabled; rises when the peer begins
# transmitting per-path UPDATEs.
sudo packetframe fib stats | grep ecmp-groups

# Spot-check a prefix that should have multiple paths.
sudo packetframe fib lookup <addr>
```

**Triage: ADD-PATH negotiated but no ECMP groups appearing.** If
`packetframe fib stats` keeps `ecmp-groups: active=0` after the
peer's session is established with ADD-PATH:

- Confirm the peer is actually retaining multi-path. Compare the
  daemon's total route count against the post-best-path table size;
  on bird this is `birdc show route count` versus
  `birdc show route table master4 primary count`. If they match,
  the daemon has no alternate paths to advertise.
- Confirm `add paths tx` is set on the packetframe-facing channel.
  If `add paths` was set only on the upstream eBGP channel, the
  daemon retains alternates locally but does not transmit them to
  packetframe.
- Confirm capability negotiation succeeded. The listener logs
  `add_path_v4` and `add_path_v6` on the `received peer OPEN`
  message, one per family; a family that logs `false` gets no path
  ids, so one path per prefix, because the peer did not advertise
  ADD-PATH send for it.

**Rollback.** Removing `add paths tx` from the iBGP channel returns
to single-best-path semantics with no listener-side changes. The
listener still advertises capability 69 in its OPEN but the
absence of peer-side Send leaves ADD-PATH off in both families
(`add_path_v4` and `add_path_v6` false in the `received peer OPEN`
log line) and NLRI decodes without `path_id`.

**Packetframe config:**

```
module fast-path
  forwarding-mode packetframe-fib              # or `compare` for the soak window
  route-source bgp 127.0.0.1:1179 local-as 65551 peer-as 65551 router-id 198.51.100.7
```

`router-id` is optional; defaults to the listen-address (v4) or
the local AS (v6 listen).

**Validate after pushing:**

```sh
birdc show protocols packetframe          # state=Established (after a few seconds)
birdc show route count                    # bird's total
sudo packetframe fib stats                # forwarding-mode=packetframe-fib
sudo packetframe fib lookup 8.8.8.8       # MATCH with sane nexthop
journalctl -u packetframe | grep -i bgp   # "BGP listener started", no errors
```

**Once-per-5-minute integrity check** (when BMP/BGP route source
configured) cross-checks bird's `show route count` against the
programmer mirror; drift ≥ 1% logs a `WARN integrity drift above
threshold`.

### Phase 4 systemd ordering

Packetframe's BGP listener binds before bird dials in, so the
service order must be `packetframe.service` first, `bird.service`
second.

`/etc/systemd/system/packetframe.service.d/bgp-ordering.conf`:

```ini
[Unit]
Before=bird.service
# Optional but recommended: fail the boot if bird can't start, so
# an oncall sees it before traffic reaches a forwarding-without-
# updates window.
Wants=bird.service
```

`/etc/systemd/system/bird.service.d/wait-for-packetframe.conf`:

```ini
[Unit]
After=packetframe.service
# Cheap guard against races at boot: wait up to 30 s for the BGP
# listener to be reachable before dialing.
[Service]
ExecStartPre=/bin/sh -c 'for i in $(seq 1 30); do ss -Htnl sport = :1179 | grep -q . && exit 0; sleep 1; done; exit 0'
```

Reload + restart the units after dropping these files:

```sh
sudo systemctl daemon-reload
sudo systemctl restart bird
# If packetframe was already running attached, the start clears its
# predecessor's pins as `detach --keep-vpp` would; doing it by hand
# shows the detach output:
sudo systemctl stop packetframe && sudo packetframe detach --keep-vpp && sudo systemctl start packetframe
```

### Recovering from `failed` after the start limit trips

The unit caps restarts at 3 per 5 minutes (`StartLimitBurst` /
`StartLimitIntervalSec`). Any exit leaves the bpffs pins behind, and
a start clears a gone daemon's pins itself, as `detach --keep-vpp`
would (the `detach` event with `trigger: start`), so a crash or a
`kill -9` comes back on systemd's next restart. The cap is for the
starts that cannot: a start refused every time (the pins could not be
cleared, a VPP this config cannot adopt, a circuit-breaker trip flag),
or a daemon that crashes after each attach. Without it either is an
infinite loop with the dataplane still forwarding on a frozen FIB.

So `Active: failed (Result: start-limit-hit)` is the guard working.
The journal and `packetframe events --module daemon` name what each
start refused or where it died; fix that first. Restarting harder will
not do it: until the limit is reset systemd will not even try.

```sh
sudo systemctl stop packetframe &&
  sudo packetframe detach --all
sudo systemctl reset-failed packetframe
sudo systemctl start packetframe
```

Read the `detach` output rather than assuming it: it refuses outright
if it cannot confirm the daemon is gone, which is the case where
unlinking pins would leave the program attached through a live
process's open FDs while reporting success. Then confirm forwarding
actually came back (`packetframe status`, and the `fib_hit`
counter moving) — the start limit resetting proves only that systemd
will try again.

### When to use `route-source bmp` instead

The BMP route source is useful when:

- Your routing daemon emits **RFC 9069 Loc-RIB BMP** (peer_type 3).
  In `packetframe-fib` mode, the BMP station closes the session on
  any non-Loc-RIB RouteMonitoring frame. Set `require-loc-rib` in
  `compare` mode as well to prepare for a live cutover. An unfiltered
  compare feed needs a restart before it can drive forwarding.

  ```
  route-source bmp 127.0.0.1:6543 require-loc-rib
  ```

- You want a **pure observability** feed (analytics, anomaly
  detection on per-peer Adj-RIB-In streams) running alongside
  the BGP forwarding feed. This isn't wired into the controller
  yet; the current build accepts exactly one `route-source`
  per fast-path module.

## Triage by symptom

### Symptom: IPv4 is fine, IPv6 is flaky, and `ip -6 neigh` looks normal

What it means: neighbor discovery is being disrupted on the segment.
This is the signature to recognise, because nothing in `ip -6 neigh`
output hints at it — entries look resolved, they just go stale and
re-resolve constantly, and connections stall intermittently.

The mechanism: NDP mandates a hop limit of 255, and RFC 4861 §6.1.1 /
§7.1.1 require receivers to **silently discard** NS/NA/RS/RA that arrive
with anything else. Fast-pathing decrements the hop limit and rewrites
the source MAC, so a redirected neighbor solicitation is dropped by the
host it was sent to. IPv4 never had this exposure: ARP is EtherType
0x0806 and is never dispatched into the IPv4 path at all.

packetframe guards against this by passing ICMPv6 types 133-137 (RS, RA,
NS, NA, Redirect) straight to the kernel, before the allowlist and
before any FIB lookup. Confirm the guard is active:

```sh
sudo packetframe status | grep pass_ndp
```

`pass_ndp` should be non-zero and climbing on any box with a
`local-prefix6`. If it is flat at zero while v6 traffic is flowing and
`matched_v6` is climbing, the running binary predates the guard —
`local-prefix6` is unsafe on that build, and you should roll back to
`forwarding-mode kernel-fib` or remove the `local-prefix6` lines until
you can deploy a build that has it.

Note that other ICMPv6 (echo, errors) is deliberately *not* gated: the
guard keys on message type, not on hop limit, so ordinary ICMPv6 still
fast-paths.

### Symptom: connections between an internal VLAN and customer hosts time out after the move to packetframe-fib

What it means: a one-way fast path. The internal VLAN's connected route
has no `local-prefix`, so traffic to its hosts goes to the kernel, while
their traffic to an allowlisted `local-prefix` is fast-pathed. The
kernel's conntrack sees half of each flow and marks the rest INVALID.

```sh
sudo packetframe status | grep -A2 one-way-fast-path
# Kernel side: INVALID drops on the replies.
sudo conntrack -S | grep -o 'invalid=[0-9]*'
```

The row names each prefix and the `local-prefix ... via <iface>` line
that fixes it. Add the lines (no allow entry) and restart. The mechanism
and why `kernel-fib` never showed it are in
[Reply-only `local-prefix`](#reply-only-local-prefix-the-one-way-fast-path).

### Symptom: the router's own traffic over a tunnel gets no reply

What it means, on a build before `pass_link_local`: the tunnel's
addresses are link-local (a route-based IPsec VTI, an HA interconnect),
and the router sends through it from that address. The request leaves
through the kernel; the reply comes back on a fast-path port, and
the FIB, which never holds link-local because zebra does not
redistribute it, sends it to its default route out a WAN port. Traffic
between hosts on either side of the tunnel is unaffected, because their
addresses are routable. `packetframe fib lookup <tunnel address>` shows
the default's next hop.

Current builds hand every link-local destination (169.254.0.0/16,
fe80::/10) to the kernel before the lookup and count it as
`pass_link_local`, so the kernel delivers it through the device that
owns it. A `block-prefix` covering it still drops it.

```sh
sudo packetframe status | grep pass_link_local
```

VPP has no such rule: on a steered port, a link-local destination still
needs a `steer-exempt` (see the vpp-offload README).

### Symptom: `fib_miss` climbs without `fib_hit` keeping pace

What it means: XDP is finding no route in `FIB_V4`/`FIB_V6` for most
matched packets. Either the FIB isn't populated (programmer not
writing), or the allowlist matches traffic bird doesn't cover.

Check:

- `packetframe status`: is `nexthops (resolved)` ≥ your expected
  peer count?
- `journalctl -u packetframe | grep -iE 'bgp|bmp'`: any errors from
  the route-source handler?
- `birdc show protocols packetframe` (or your BMP protocol name):
  is the session established and propagating routes?

### Symptom: `pass_no_neigh` climbs sustainedly

What it means: FIB matches land on nexthop entries with state ≠
`Resolved`, and every one of those packets takes the kernel path:
netfilter, conntrack, the FIB walk — the load the fast path exists
to remove. Judge it as a **rate**, never from the lifetime total
(`status` twice, 60 s apart), against the same threshold the healthy
list uses: below ~1% of matched traffic (`matched_v4 + matched_v6`)
after convergence, and not trending up.

Why it happens: the kernel only re-resolves a neighbour it sends to
itself, and XDP-redirected traffic never touches the kernel entry.
A nexthop the kernel has no reason to talk to (route-server-learned
IX peers) ages REACHABLE → STALE → garbage-collected; the daemon
sees `Gone`, marks the slot `Incomplete`, and — before this fix —
waited for the kernel to ARP it again, which it only did if its own
FIB happened to forward the fallen-through packets to the same
neighbour. On 2026-09-15 that left a third of the traffic on the
kernel path until a restart. The programmer now re-probes every
unresolved slot itself with 1 s → 60 s backoff, so a live neighbour
recovers within seconds and a dead one costs one probe cycle per
minute.

Check:

- `packetframe status`: `nexthops (incomplete)` and `nexthops
  (failed)` are the live slots whose traffic is on the kernel path.
  `nexthop slots freed` is tombstones from churn and costs nothing.
- `packetframe fib dump-v4 --unresolved` (and `dump-v6`): the
  routes behind those slots and the nexthop each one is stuck on.
  Walks the whole trie: several seconds and ~200 MB on a full table.
- `ip neigh show <nexthop-ip>`: what the kernel thinks, **per
  interface** — the same address can be FAILED on one device and
  REACHABLE on the one the nexthop forwards out of. Events on any
  other device are ignored by design.
- `journalctl -u packetframe | grep -E 'lost resolution|re-resolved|awaiting resolution'`:
  the first 20 losses and slow recoveries are logged, and a once-a-
  minute summary runs while anything is pending.
- If a slot stays `incomplete` with `chronic_over_1min` > 0 in that
  summary, the kernel is not answering the probe: check the route to
  the nexthop (`ip route get <nexthop-ip>` must be a unicast route
  with an egress device), whether that egress is an `ix-mode`
  interface (probes are deliberately suppressed there; the snooper
  seeds them), and whether the peer answers ARP/ND at all.

#### `local` nexthops: the router's own addresses

A routing daemon sends what it originates (`redistribute connected`,
`redistribute static`) with its own session address as the next hop,
and the BGP listener falls back to its listen address when bird sends
none. The kernel never resolves a neighbour for its own address, so such
a slot stays `incomplete` for as long as a route uses it, and XDP passes
its traffic to the kernel (`fib_no_neigh`). That is correct: the kernel
delivers those prefixes, or routes them on.

The programmer labels these nexthops **`local`**. They are never
re-probed and never counted in the `awaiting resolution` summary, so a
healthy box no longer logs `pending=2 chronic_over_1min=2` every minute
for its own addresses. Each is named once in the journal when it is
registered (`nexthop is the router's own address (local)`, with its
`nh_id`), and the set is named again whenever a re-read of the router's
addresses (once a minute) moves a nexthop in or out of it. The summary
line carries `local=N` for context.

Nothing in the datapath changes for these: the slot stays seeded
`incomplete`, the map layout and the stats counters are untouched, and
traffic is passed to the kernel exactly as before. One transition does
write the slot. If a nexthop's address moves onto the router while it is
resolved (an address takeover), the slot is reset to `incomplete` so XDP
stops redirecting to the former neighbour, and neighbour events for that
address are ignored for as long as it is local. When the address leaves
the router, the nexthop resolves like any other. The pinned maps carry no addresses, so
`packetframe status` still counts these slots under
`nexthops (incomplete)`, and `fib dump-v4 --unresolved` still lists
their routes as `state=incomplete ifindex=0`. To tell them apart, match
the dump's `nh_id` against the journal's `local` lines:

```sh
journalctl -u packetframe | grep "router's own address (local)"
```

vpp-offload counts the same routes as kernel-delivered, not unresolvable
(see the vpp-offload runbook, "Kernel-delivered routes").

#### Slow next hops in the event log

A next hop that stays unresolved for 30 s is recorded in the event log as
`nexthop_resolve_slow`, and again as `nexthop_resolved_late` when it
resolves. The clock starts when the next hop is registered (`cause: seed`
when a route-ledger seed registers it, `new` for a live route) or when a
resolved one is lost (`lost`). Each unresolved stretch is reported once. At
most 16 slow events are written an hour, the next hops carrying the most
routes first, so after a reboot the transits come before small IX peers.
`slow_nexthops` says how many next hops were past 30 s at the time.

Why: after the 2026-11-05 reboot a transit next hop carrying 486k routes
resolved minutes late. The programmer had asked for it at the seed's start
and kept re-probing, but what each request did and what the kernel said
were only in the journal, which had rotated by morning. Whether restoring
saved neighbour MACs at a start would be safe depends on that answer.

```sh
sudo packetframe events --module fast-path --since 1d | grep -E 'nexthop_resolve(_slow|d_late)'
sudo packetframe events --module fast-path --json | jq 'select(.event == "nexthop_resolve_slow")'
```

`reading` names the first cause that explains the rest. The readings for
probes that solicited nothing (`ix-mode` through `requests-failed`) are
used only when every probe had that outcome:

| `reading` | What it means | Check |
|---|---|---|
| `queue-full` | Every request the programmer made found the resolver's queue full (`queue_full`) | The `neigh-resolver` row in `packetframe status`: the queue drains only while its loop runs |
| `not-served` | Requests were queued (`asked`) but the resolver served none | The resolver was still in its startup read of the kernel, or behind. `first_served_secs` on the later `nexthop_resolved_late` says when it started. Before 0.6.4 it was also how a resolver looked while it waited on the programmer for one of its own routes (a `local-prefix` host route, the `fallback-default`) during a route-ledger seed, which held it for the whole seed; those routes now go through an applier of their own and never hold the resolver |
| `not-applied` | Still unresolved, though the resolver answered `cache_hit` requests from a usable neighbour in its own view and sent it on | The programmer did not settle it: `NEXTHOPS update failed` in the journal |
| `served-late` | (`nexthop_resolved_late` only.) The resolver's first served request, `first_served_secs` in, found the neighbour in its own view | Nothing was wrong with the neighbour; the resolver was late, as for `not-served` |
| `link-down` | The egress (`dev`) reads `down`, `lowerlayerdown` or similar now | The port, its cable, and on VPP boxes whether the port was being handed over |
| `link-flapped` | The egress changed carrier `carrier_changes` times since the first probe named it | Same; a bounce flushes the port's neighbours |
| `unanswered` | The kernel solicited it on `dev` and gave up `kernel_failed` times | The neighbour is not answering ARP/ND: its session or link may be down, or it filters us. Restoring its saved MAC would have pointed traffic at it |
| `kick-not-started` | Kicked, but the entry read back right after the kick was `failed` or `no entry` (`kernel`): no solicitation started | `ip neigh show <nexthop>` and the device's neighbour settings (`ucast_solicit`, `mcast_solicit`) |
| `pending` | Kicked, but the kernel reported neither an answer nor a failure | Notifications lost: the resolver's `overruns` and resyncs |
| `ix-mode` | Every probe found the egress `ix-mode`, so it is not solicited; the snooper seeds it | The snooper (neigh-snoop runbook) and the peer's traffic on the fabric |
| `no-route` | Every probe found no route to it | `ip route get <nexthop>`: the connected route goes with its interface |
| `probes-skipped` | No request socket: one was stuck on `rtnl_lock` and retired | The `neigh-resolver` row in `packetframe status` ("request socket stuck in the kernel for …"); `request_timeouts` and `probes_skipped` in the resolver's stats line |
| `probes-timed-out` | Every request hit its timeout | Same: `rtnl_lock` held, or replies dropped |
| `requests-failed` | The kernel refused every kick | The journal at debug for the error |
| `not-solicited` | No probe solicited it, for more than one of the reasons above; `detail` lists them (`3 skipped, 1 timed out`) | Each one listed |

Other fields:
- `kernel` is the read-back right after the last kick. `incomplete` is normal there (a solicitation in flight). `failed` or `no entry` means the kick did not start one.
- `routes` is how many routes use the next hop at that moment; during a seed, the count so far.
- `asked` counts the requests the programmer queued. `served` and the per-outcome counts are what the resolver did with them; `cache_hit` counts those it answered from its own view without asking the kernel.
- `kernel_failed` and `kernel_gone` count only reports for the device the probes named (`dev`), once one has.
- An unspecified next hop (`0.0.0.0`, `::`, a self-originated route) has no neighbour and is never reported.

No `nexthop_resolved_late` follows when the next hop's routes are withdrawn
first, or the daemon stops. The journal carries the same lines at warn and
info (`nexthop slow to resolve`).

### Symptom: nexthops stuck `incomplete` while the kernel neighbour is REACHABLE

What it means: the kernel has resolved the nexthops, but the neighbour
resolver is not passing that on, so the FIB holds them `incomplete` and
every packet routed through them takes the kernel path. This is not the
re-probe problem in the previous entry: there, the *kernel* has lost the
neighbour. Here `ip neigh show <nexthop-ip> dev <device>` says REACHABLE
(or STALE, PERMANENT) on the device the nexthop forwards out of, and the
FIB still says `incomplete`.

The fingerprint, from 2026-10-07 (a configuration apply toggled a member
port and an IX bridge to flush routes, and the kernel flushed every
neighbour on them):

- `fib_no_neigh` (the `pass_no_neigh` rate) is close to the whole
  matched rate, and `fwd_ok` is flat. Softirq load is high on every core
  as the kernel path takes everything.
- `packetframe status` shows a handful of `nexthops (resolved)` against
  hundreds `incomplete`.
- No `neighbour resolver stats` line in the journal for minutes; it is
  normally logged every 10 s.
- vpp-offload counts its routes as unresolvable ("no neighbour: the
  kernel has not resolved it"), from the same source.
- `/proc/net/netlink`: the resolver's multicast socket (protocol `0`,
  groups `00000005`, which is RTNLGRP_LINK and RTNLGRP_NEIGH) shows a
  large `Drops` count. The kernel dropped notifications on its full
  receive buffer.

How it happened, and what changed. The resolver's multicast socket
overflowed during the neighbour flush. Its own requests (route lookups,
neighbour kicks, read-backs) went over that same socket with no timeout.
The kernel dropped one request's reply along with the notifications, the
loop waited for it forever, and nothing noticed. The daemon now:

- **Sends requests over a separate socket, and bounds each one**: 5 s for
  a request, 10 s for a dump. A request that times out leaves its nexthop
  to the programmer's next re-probe. Its socket is retired, and no new
  one opens until the kernel has let go of the old one (a request blocked
  on `rtnl_lock` holds a worker thread until the lock is released, and
  the resolver shares a two-thread runtime with the programmer and the
  route source). Probes skipped meanwhile are asked for again as soon as
  requests can go out.
- **Resyncs after an overrun.** When notifications are lost, it re-reads
  the links, the neighbours and the bridge FDB about a second later (at
  most one resync every 5 s) and announces what changed. The dumps are
  taken with a **fresh subscription** already open, and the old socket
  is then dropped with everything still queued on it. After an overflow
  the kernel goes on delivering what it queued *before* the drop, which
  is older than what it dropped; replayed after the dump, it would
  re-learn deleted neighbours or withdraw live ones. (A resync that
  could not apply anything, for example because no request socket was
  free, keeps the old subscription.)

  What the dumps list is applied first. A link or neighbour the dump does
  not list is then asked about individually before it is withdrawn,
  because a dump can skip a live entry. Each outcome is announced as its
  notification would have been:
  - A neighbour the kernel now holds `FAILED` (dumps leave those out) is
    announced `Failed`, not lost, and keeps its local-prefix route.
  - A neighbour that moved to another interface is learned there, and
    its entry on the old one is lost, which withdraws the local-prefix
    host route it had there.
  - A neighbour on a device that no longer exists counts as gone, and
    when a device goes, any neighbours the resolver still held on it go
    with it.

  Confirmations stop as soon as
  the request socket is retired, and take at most 2 s per read. One that
  is not made is left as it is and the resync is retried, so the loop
  never sits behind a blocked socket. The multicast receive buffer is
  also raised to 16 MiB, which makes overruns rarer.
- **Reads back suppressed probes.** A nexthop behind an `ix-mode`
  interface is still never kicked, but its kernel entry is now read back
  (a unicast get, nothing on the fabric). An entry the snooper installed
  but whose notification was lost resolves on the next re-probe instead
  of waiting for the kernel to change it.
- **Restarts a stuck resolver itself.** A loop that exits with an error,
  or makes no progress for 30 s outside a wait on the FIB programmer, is
  dropped and replaced, with restarts backing off from 1 s to 60 s. The
  new loop re-reads the kernel and announces what the old one missed.
  After every resync and restart, the programmer brings every unresolved
  nexthop's next re-probe forward to now. Its backoff keeps counting, so
  a dead neighbour is not solicited every few seconds through a long
  storm.

**Read the `neigh-resolver` row in `packetframe status`.** It is present
whenever the PacketFrame FIB control plane runs, and its age (shown
once it passes a minute) is the loop's progress age; an idle loop still
makes progress every second.

| Row reads | Meaning |
|---|---|
| healthy, `N overruns, N timeouts, N restarts` | Working. Overruns on a healthy row have all been answered by a resync; they are history. |
| **unhealthy**, `no progress for …` | The loop is stuck right now. The supervisor restarts it after 30 s. During a long kernel `rtnl_lock` hold the whole control-plane runtime can stall, and this reads unhealthy until the lock is released, without a restart. |
| **unhealthy**, `NOT RUNNING (<cause>); restart #N in …` | Between a failure and its restart. The cause names the error or the stall. |
| degraded, `restarted … ago (restart #N): <cause>` | Recovered by a restart in the last 10 minutes. The text says why the old loop was replaced. |
| degraded, `notifications lost to a socket overrun … ago; resync pending` (or `resync failing, retrying: …`) | An overrun is not yet answered. A failed resync is retried every 5 s. |
| degraded, `kernel read did not complete … ago; resync failing, retrying: …` | A read failed, for example a dump timed out or an entry missing from a dump could not be confirmed gone. It is retried every 5 s, and the error says what failed. |
| degraded, `waiting … on the FibProgrammer; neighbour changes queued behind it` | The **programmer** is not draining, for example during a route-ledger seed or a full-table load. Restarting the resolver cannot help, so it is not restarted. If this lasts, the programmer is the problem. |
| degraded, `request socket stuck in the kernel for … (rtnl_lock?); probes skipped` | A request timed out and its socket is blocked in the kernel, typically on `rtnl_lock`. Proactive probes are skipped until it is released, and the programmer re-probes later. |

The same numbers, as textfile metrics:

```
packetframe_fib_neigh_resolver_overruns_total{module="fast-path"}
packetframe_fib_neigh_resolver_resyncs_total{module="fast-path"}
packetframe_fib_neigh_resolver_resync_failures_total{module="fast-path"}
packetframe_fib_neigh_resolver_request_timeouts_total{module="fast-path"}
packetframe_fib_neigh_resolver_probes_skipped_total{module="fast-path"}
packetframe_fib_neigh_resolver_restarts_total{module="fast-path"}
packetframe_fib_neigh_resolver_running{module="fast-path"}                  # 0 between a failure and its restart
packetframe_fib_neigh_resolver_progress_age_seconds{module="fast-path"}     # above 30 while not waiting on the programmer: stuck
packetframe_fib_neigh_resolver_programmer_wait_seconds{module="fast-path"}  # 0 unless the programmer is not draining
```

Check:

```sh
sudo packetframe status | grep -A3 neigh-resolver
sudo packetframe events --module fast-path --since 1h   # neigh_resolver_restarted, module_health
journalctl -u packetframe --since -1h | grep -E 'neighbour resolver (stats|stopped)|notifications lost|resynced|request timed out|probe skipped'
cat /proc/net/netlink    # protocol 0, groups 00000005: the Drops column
```

Every restart logs `neighbour resolver stopped working; restarting it`
at error, with the cause, and records a `neigh_resolver_restarted` event
(`cause`: `stalled` with `silent_ms`, `failed` with the error in
`detail`, or `returned`). The `neighbour resolver stats` line now carries
`incarnation`, `overruns`, `resyncs`, `resync_failures`,
`request_timeouts`, `probes_skipped` and `restarts`.

If the restart count keeps climbing (`restart #N` with N rising, and the
row unhealthy between restarts), the resolver cannot get going at all.
The cause in the row names the error: a socket that cannot be opened, or
a multicast stream that keeps closing. The last resort is a daemon
restart, and the event log keeps the history for the bug report. Restart
like this, because a plain `systemctl restart` cannot start over the
pins the old process leaves:

```sh
systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe
```

The same restart is the remedy on a build older than this fix. Before
it, the resolver hung without a sound and only a restart recovered it.

None of this covers a **panic**. The release build aborts on panic, which
ends the whole daemon. `Restart=on-failure` then cannot bring it back,
because fast-path refuses to start over the bpffs pins the dead process
left. The unit's start limit marks it `failed`, and XDP keeps forwarding
on the frozen maps until someone runs the teardown in the header of
`crates/cli/debian/packetframe.service`.

### Symptom: `pass_not_in_devmap` climbs

What it means: the FIB resolved an egress interface that is not in
`REDIRECT_DEVMAP` (or, for the tc datapath, `TC_REDIRECT_TARGETS`),
so the packet took XDP_PASS into the kernel path. The maps are filled
at attach from `/sys/class/net` (Ethernet-type, oper-up or unknown)
and were once refreshed only on SIGHUP; since the 2026-09-15 fix a
watcher thread follows `RTM_NEWLINK`/`RTM_DELLINK` and keeps them
current, so a bridge or VLAN sub-interface the platform re-creates
mid-run is a valid target as soon as it is up. The same refresh
rewrites `VLAN_RESOLVE` (sub-interface → physical port + VID, and the
bridge egress short-circuits) *before* admitting the new link, so a
recreated `switch0.N` is redirected through its parent with the tag,
never to the virtual device itself.

The kernel drops link notifications the watcher's receive buffer has no
room for (a burst of link changes while softirq load keeps the thread
from draining) and says so only once, as an overrun. None of them is
resent, so the watcher re-reads the whole link table instead: every
qualifying link is admitted as its notification would have admitted it,
and every ifindex the maps hold that the kernel no longer knows is
evicted. The re-read subscribes afresh before its dump and reads on from
that subscription once it has been applied: what the old one still held
predates the loss, and replayed after the dump it could undo it (a
delete queued before the loss evicting a link the dump just admitted at
a reused ifindex).

Check:

- `packetframe status`, the fast-path `redirect-watch` row: a bare
  `healthy` is the normal state (`N overruns, all re-read` if
  notifications were ever lost). Degraded `link
  notifications lost (N overruns)` means the maps are not known to be
  current yet: the re-read runs a quarter second after the burst of link
  events settles, and the recovery is done once its links have been read
  and offered to the maps. Until then `re-read failing, retrying: …` says
  why (the dump failed, or the link topology could not be read to apply
  it); a failed dump is retried every 5 s. Links that qualify but are not
  in the maps are a separate fact, shown whatever the overrun history,
  in two forms:
  - Degraded `N links not in the redirect maps (maps full, 64 each)`: an insert was refused with `E2BIG`. The maps hold 64 links
    each. Each such link is warned about once (`redirect target refused:
    the maps are full`) and offered again as soon as an eviction makes
    room — a link deleted, or a reload — not on a timer.
  - Degraded `N links could not be inserted into the redirect maps
    (<error>); retrying`: any other failure, such as a transient `ENOMEM`
    from the devmap's atomic allocation. It is retried every 5 s and
    warned when first seen or when its errno changes
    (`redirect target insert failed`).

  Either way their traffic takes the kernel path meanwhile.
  Degraded `stopped (...)` means the watcher is gone and SIGHUP is
  again the only refresh — `systemctl reload packetframe` reconciles
  immediately; only a restart brings the watcher back. Metrics:
  `packetframe_redirect_watch_running`,
  `packetframe_redirect_watch_overruns_total`,
  `packetframe_redirect_watch_resyncs_total{outcome="ok|failed"}`,
  `packetframe_redirect_watch_unadmitted_links{reason="map_full|insert_failing"}`.
- `journalctl -u packetframe | grep 'redirect-target'`: the watcher
  logs `live (RTNLGRP_LINK)` at start and every add/remove; a line
  saying it stopped means SIGHUP is again the only refresh, as above.
- `bpftool map dump pinned /sys/fs/bpf/packetframe/fast-path/maps/REDIRECT_DEVMAP`
  against `ip -br link`: every up Ethernet-type ifindex should be a key.
- `packetframe fib lookup <dst>` for an affected destination: the
  nexthop's `ifindex` names the egress; if it is a non-Ethernet device
  (tunnel, loopback) or oper-down, the miss is correct and the route
  itself is the problem.

### Symptom: `pass_not_for_us` jumps and `fwd_ok` falls with it

What it means: the XDP program routes a matched frame only when its
destination MAC is in `RX_MACS` for the port it arrived on and the VLAN
it arrived on (untagged, or its 802.1Q VID). Everything
else goes to the kernel untouched and counts `pass_not_for_us`. Without
the check, a bridge member's hook routed frames between two hosts on
one VLAN when either address was allowlisted: TTL decremented, source
MAC rewritten to the router's, where the kernel would have bridged them
untouched. Broadcast and multicast frames also went through the FIB,
and a `fallback-default` /0 sent them upstream.

Per port, `RX_MACS` holds the MACs `packetframe_common::topology::
receive_macs` derives, the same rule vpp-offload uses for its divert
rules, each keyed on the VLANs it is received on
(`receive_vlan_macs`):

- a bridge member: the bridge's MAC untagged; and on the VID of each L3
  device (a VLAN device or VLAN bridge that no bridge has enslaved) on
  a VLAN of that bridge, the bridge's MAC and that device's;
- a plain port, including one enslaved to a master that is not a
  bridge (a VRF): its own MAC, untagged and on the VID of each L3
  device on a VLAN of the port. A VLAN sub-interface there with a MAC
  of its own is left out, so frames addressed to it take the kernel
  path;
- a member of a bridge with `vlan_filtering` on (UniFi's `switch0`):
  the same MACs, keyed by the VID on the wire, for each frame the
  bridge admits and passes up to its own stack, read from one AF_BRIDGE
  dump per refresh (`bridge vlan show`). An untagged or priority-tagged
  frame takes the port's PVID; a VLAN must be in the port's table and
  be one of the bridge's own (`bridge vlan show dev switch0`). Passed up
  untagged it reaches the bridge's MAC; passed up tagged, the MACs of
  that VLAN's L3 device as above. So on a gateway where each port has
  VLAN 1 as PVID and 3900 tagged, the port's keys are VIDs 0, 1 and
  3900. A `bridge vlan` add or delete is followed like any link change;
- a member of a bridge filtering in a way that rule does not model
  (`vlan_protocol 802.1ad`, or a setting that cannot be read): nothing,
  so every frame on that port takes the kernel path. Attach, and the
  watcher when the setting changes, log `port's bridge filters by VLAN
  in a way RX_MACS does not model` with the reason;
- a bond: its entries, keyed on the bond's ifindex and on each slave's
  (native XDP on a bond reports the slave as the ingress interface).

A frame tagged with a VID that has no L3 device on its port (or the
port's bridge) is one the kernel drops, since no VLAN device takes it,
so the fast path passes it too. An 802.1ad (S-tagged) frame always takes
the kernel path: `/proc/net/vlan/config` does not say which TPID a VLAN
device has, so the entries are 802.1Q's, as for `VLAN_RESOLVE`. A VLAN
that leaves a port loses its entries at once, even when another entry
of that refresh cannot be inserted.

Attach fills the map before the first XDP attach. From then on the
redirect-target watcher refreshes it on every `RTM_NEWLINK`, so a bridge
that takes a new MAC is followed within the watcher's debounce. A SIGHUP
refreshes it too. A port whose MACs cannot be read keeps the entries it
has, and the watcher retries it every debounce interval until the read
succeeds. A replacement MAC that cannot be inserted leaves the port's
old MACs in place. A port with no entries passes every frame, which is
the kernel path: correct, but none of that port's traffic is
fast-pathed.

A step change, with `fwd_ok` falling by about as much, means a port's
router MAC is missing from the map. Check:

- `journalctl -u packetframe | grep -E 'RX_MACS|receive MACs'`: attach
  logs `RX_MACS populated`, the watcher logs `RX_MACS refreshed from
  link events`, and a port whose MACs could not be read logs `receive
  MACs unreadable` by name (a failed `bridge VLAN dump` makes every
  filtering bridge's member unreadable for that pass).
- `bpftool map dump pinned /sys/fs/bpf/packetframe/fast-path/maps/RX_MACS`
  against `ip -br link`, `cat /proc/net/vlan/config` and, for a member
  of a filtering bridge, `bridge vlan show`. Each key is the
  port's ifindex (4 bytes, little-endian), the MAC, and the VID (2
  bytes, little-endian; 0 for untagged). Every attached port should have
  its own MAC (plain port) or its bridge's MAC (bridge member) untagged,
  and an entry on each VID it routes.
- The MAC your hosts actually send to: `ip neigh` on a host for the
  gateway address, or `tcpdump -e` on the port. A MAC that belongs to
  none of the devices above, such as a macvlan or VRRP virtual MAC, is
  not in the map by design, and its frames take the kernel path.

Remedy: `systemctl reload packetframe` re-runs the refresh. If the MACs
are correct in `ip link` but still missing after a reload, collect the
journal lines above before restarting.

### Symptom: `bmp_peer_down` incremented

What it means: bird reported a BGP peer went down; the programmer
withdrew all routes that peer announced. Expected behavior during
maintenance windows; alarming during stable state.

Check:

- `birdc show protocols | grep -v Established`: what's down?
- `journalctl | grep bird`: why?

### Symptom: `nexthop_seq_retry` climbs

What it means: XDP readers are observing seqlock writes in progress
more often than usual. Either the BGP session is churning nexthop
MACs (kernel ARP storms), or something is actively writing NEXTHOPS
outside the programmer.

Check:

- `ip monitor neigh` in a separate terminal: is there a neighbor
  storm?
- No process other than packetframe should be writing to
  `/sys/fs/bpf/packetframe/fast-path/maps/NEXTHOPS`.

### Symptom: the feed session drops during a full-table load

What it means: a hold timer expired, and every drop costs a `Resync`
and the whole table again. Which side's timer fired says where to look.

- **FRR's.** FRR logs `%NOTIFICATION: sent to neighbor <addr> 4/0
  (Hold Timer Expired)` and `show bgp neighbor` gives it as the last
  reset: FRR heard no KEEPALIVE from packetframe for its hold time.
  packetframe sends them every third of the hold time (30 s at the
  default 90) from a thread of their own, one per established session,
  named `pf-bgp-liveness`. It shares nothing with route processing, not
  even the runtime routes are applied on: on 2026-10-12, when they came
  from a task on that runtime, FRR heard none during a full-table load
  on a CPU-starved gateway. What can still delay them is a packetframe
  that gets no CPU at all, or FRR not reading its socket. Check the
  thread is there (`ps -T -p "$(pgrep -x packetframe)" | grep
  pf-bgp-liveness`, one line per session) and look at
  `top -H -p "$(pgrep -x packetframe)"` around the drop.
- **packetframe's.** packetframe logs `BGP connection handler exited
  with error` with `hold timer (90 s) expired`: it waited on the
  socket for a whole hold time without a complete message from FRR.
  Time spent behind on route processing does not count, because the
  socket is not read while the backlog drains and the timer runs only
  while it is. So this is FRR, or the path to it, going quiet: read
  FRR's log at the same timestamp.

The reverse also holds: packetframe keeps the session up however
slowly routes apply, so FRR showing `Established` says nothing about
whether they are landing.

When FRR ends the session (a NOTIFICATION, then its close), packetframe
ends it as soon as the close reaches it, without applying what is
still queued at its end; the next session re-sends that. How soon that
is depends on how the close comes:

- **A reset** (RST) is seen at once.
- **A FIN**, FRR's ordinary close, travels behind everything still in
  FRR's socket send buffer, and TCP moves that data only as fast as
  packetframe's reads reopen its receive window. Behind a full pipe,
  packetframe therefore applies about another send buffer's worth of
  the abandoned stream before the FIN can reach it (measured on
  loopback with a 64K `SO_SNDBUF` at the peer: the close showed after
  reading 195K of the 271K queued). What it skips is what was queued at
  its own end at that moment: up to 256 framed messages and about one
  receive buffer. FRR wipes its userspace output queue before it sends
  the NOTIFICATION, so its kernel send buffer is all that stands ahead
  of the FIN.

Before 2026-10-12 packetframe applied the whole backlog first, and on a
starved gateway that took four and a half minutes, with FRR's
reconnects waiting unanswered.

The journal then says why the session ended. packetframe reads on
through what FRR sent last, without applying it, for the NOTIFICATION
(up to 2 s, normally milliseconds):

- An **administrative Cease** (code 6 with subcode 2 to 7:
  Administrative Shutdown, Peer De-configured, Administrative Reset,
  which is FRR's `clear bgp`, Connection Rejected, Other Configuration
  Change, Connection Collision Resolution) is the peer's choice, logged
  at info: `received NOTIFICATION: the BGP peer ended the session` with
  `code=6 subcode=…`, then `BGP client disconnected cleanly: the peer
  ended the session` with `cease_subcode`, `unapplied_updates` and
  `unread_bytes`.
- **Any other NOTIFICATION** reports a fault, logged as a warning: `BGP
  connection handler exited with error` with `received NOTIFICATION
  4/0 (HoldTimerExpired(0)); closing session; N UPDATEs from this
  session left unapplied and M bytes unread here`. 4/0 is FRR's hold
  timer expiring on packetframe (see FRR's bullet above). That includes
  the Ceases that report a fault: 6/1, Maximum Number of Prefixes
  Reached (the peer's prefix limit tripped), 6/8, Out of Resources,
  and 6/10, BFD Down, as well as any subcode outside 2 to 7. After one
  of those, FRR typically keeps resetting the session or stays away
  until the cause is fixed.
- **No NOTIFICATION** at all after a FIN logs `the BGP peer closed the
  connection: the stream ended without a NOTIFICATION` at info, a clean
  end too. That is normal behind a backlog: FRR writes its NOTIFICATION
  without blocking, so one that does not fit a send buffer full of
  UPDATEs is never sent.
- **A reset** is a warning: `the peer reset the connection; …`.

FRR's reconnects meanwhile queue in the kernel, and the listener takes
the newest one whose source the ACL permits and whose far end is still
open, judging each as it is taken off the queue, so neither a
connection from outside the ACL nor one already closed (a port probe,
an attempt FRR gave up) can displace FRR's live one. The journal shows
`BGP connection dropped unopened` for the rest: `the peer had already
given it up while it waited to be accepted`, or `a newer live one from
a permitted source was queued behind it` for an older one still open.
That is expected after a drop: FRR keeps one connection attempt to
packetframe open at a time and closes each before it opens the next, so
those are attempts it abandoned.

### Symptom: the route mirror empties after a feed reconnect

What it means: `InitiationComplete` fired before the peer had re-sent
its table, and its GC removed every route the peer had not reached yet.
The mirror refills as the dump goes on, but until it does those
prefixes leave the PacketFrame FIB. In the journal, shortly after `BGP
client connected`: `InitiationComplete fired` with a small
`updates_seen`, then `InitiationComplete: garbage-collected unseen
advertisements` with a `gc_count` near the table size; the integrity
line then shows `packetframe_prefixes` far below `authority_prefixes`.
On 2026-10-12 it fired 384 UPDATEs into the dump: a starved FRR paused
for the 5 s the window was then.

Check the `received peer OPEN` line and the `trigger=` on `InitiationComplete fired`:

- `graceful_restart=false`: the peer did not negotiate graceful restart,
  so it sends no End-of-RIB and packetframe can only infer the end from
  30 s of silence. FRR negotiates it by default (helper mode), so
  something on the FRR side turned it off: see [graceful restart on the
  feed session](#graceful-restart-on-the-feed-session) for the `show
  bgp neighbors` check and the commands to look for. Do not reach for a
  global `bgp graceful-restart`, which puts the whole router in restart
  mode.
- `graceful_restart=true` and `trigger=quiescence`: the peer negotiated
  graceful restart but sent no End-of-RIB for 300 s, so the backstop
  fired. On FRR, look for `bgp graceful-restart disable-eor` and remove
  it.
- `trigger=end-of-rib`: the peer said its table was complete. Each
  family's arrival is logged as `End-of-RIB received`, and
  `InitiationComplete` waits for every family on the `families=` of the
  OPEN line, plus any the journal added with `UPDATE carried routes in
  a family the OPENs did not negotiate`. If it fired with a small
  `updates_seen` right after FRR's bgpd itself restarted, FRR said its
  table was complete while it was still nearly empty: the [known
  limitation](#graceful-restart-on-the-feed-session) of a bgpd
  restart.

### Symptom: route-source session stays up but routes stop flowing

What it means: bird is connected and idle. No new BGP churn, no new
routes. Usually benign; BGP in stable state just doesn't send much.

Check:

- `fib_hit` still climbing (existing routes are still
  forwarding). If yes, this is fine.
- If forwarding has stopped entirely, that's a different problem.
  Look at `fwd_ok`, `pass_not_in_devmap`, `drop_unreachable`.

### Symptom: Daemon won't start, "LPM trie create failed / ENOMEM"

What it means: kernel rejected a 2M-entry LPM trie allocation. Either
`rlimit.memlock` is too low, or the kernel has per-map caps.

Check:

- `ulimit -l`: is it `unlimited`? If not, set it in
  `/etc/systemd/system/packetframe.service.d/memlock.conf`:
  `[Service]\nLimitMEMLOCK=infinity`.
- If `unlimited` and still failing: reduce `FIB_V4_MAX_ENTRIES` in
  `crates/modules/fast-path/bpf/src/maps.rs`, rebuild.

## Resolved items

This section tracks features that landed since the runbook was first
written. They were originally listed as known gaps; the entries are
retained as a changelog of what shipped and when.

- **Proactive resolve** (Phase 3.6). `request_resolve(ip)` now
  issues `RTM_NEWNEIGH NUD_NONE` after looking up the route to find
  the egress ifindex. Best-effort: if route lookup or neighbor add
  fails, first-packet kernel ARP remains the fallback.
- **`src_mac` via RTM_GETLINK** (Phase 3.6). The NeighborResolver
  now caches `ifindex → MAC` from an RTM_GETLINK dump at startup and
  RTM_NEWLINK / RTM_DELLINK multicast events thereafter.
  `NEXTHOPS[id].src_mac` is the egress iface MAC, not zero.
- **InitiationComplete quiescence timer** (Phase 3.5). Fires once
  per BMP connection after 5 s of no RouteMonitoring frames.
- **`packetframe fib` subcommands** (Phase 3.8). `dump-v4 / dump-v6
  / lookup <ip> / stats` ship in the main binary. Opens the pinned
  maps directly; works without the daemon running.
- **PacketFrame FIB Prometheus metrics** (Phase 3.8). The textfile
  exporter now emits `packetframe_fib_forwarding_mode{mode="..."}`,
  `packetframe_nexthops{state="..."}`, `packetframe_nexthops_max`,
  `packetframe_ecmp_groups_active`, `packetframe_ecmp_groups_max`,
  and `packetframe_fib_default_hash_mode` on the usual 15 s cadence.
- **Offline comparison harness** (Phase 3.8). `tests/fib_comparison.rs`
  drives a synthetic RIB through the programmer and asserts the LPM
  lookups resolve correctly. Runs in every qemu-verifier CI job.
- **Integrity check + BmpStalled alert** (Phase 3.8). When BMP is
  configured, the RouteController spawns a 5-minute periodic job
  that cross-checks `birdc show route count` against the mirror size
  and logs a warning on ≥1% drift. BmpStalled fires (warning log)
  when no ROUTE MONITORING in 5 min AND bird reports ≥1 Established
  peer AND process uptime > 10 min.
- **Netns integration test + BMP integration test** (Phase 3.7).
  `tests/neigh_resolver_netns.rs` + `tests/fib_programmer_integration.rs`
  cover the resolver and programmer paths end-to-end under sudo in
  CI's qemu-verifier jobs.
- **BGP route source + BMP Loc-RIB safety mode** (Phase 3.9).
  `route-source bgp <addr>:<port> local-as <asn> peer-as <asn>`
  spawns an iBGP listener that receives bird's selected best paths;
  bird's `protocol bgp` export filter runs after best-path so we
  never see per-peer Adj-RIB-In duplicates. BmpStation gains
  `require-loc-rib` which hard-rejects non-Loc-RIB frames. The
  iBGP feed is the recommended forwarding path for bird; the
  BMP path is for Loc-RIB-emitting daemons (FRR; future bird).
- **BgpListener direct-origin fallback + connected fast-path**
  (v0.2.1). Pre-v0.2.1 the BgpListener silently dropped iBGP UPDATEs
  whose decoded NEXT_HOP was None: exactly what bird emits for
  `protocol direct` (and static-origin) routes when the BGP block has
  no `next hop self`. Connected /24s never landed in FIB_V4, so every
  inbound packet to a customer host bumped `fib_miss` and fell
  through to slow path. v0.2.1 makes the listener fall back to its
  own listen address; the route lands with `state=Incomplete` so
  counters reflect reality. The `local-prefix <cidr> via <iface>`
  directive turns those /24s into per-/32 fast-paths. See the
  [Connected fast-path](#connected-fast-path-v021) section above.
- **`fallback-default` synthetic /0** (v0.2.1, issue #31). Inject
  a catch-all default into the PacketFrame FIB so bogon-bound traffic
  XDP-redirects to upstream instead of slow-pathing.
- **`arp-scavenge` for quiet LANs** (v0.2.1, issue #32). One-shot
  ARP sweep of declared local-prefix CIDRs at startup so storage
  networks (Ceph) get fast-path coverage even when their hosts don't
  voluntarily talk to the gateway.
- **`block-prefix` XDP-time drop** (v0.2.1, issue #33). Bogon
  destinations dropped at XDP instead of forwarded-and-failed.
