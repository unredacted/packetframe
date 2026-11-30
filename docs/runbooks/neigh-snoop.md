# neigh-snoop — passive ARP/ND neighbour snooper

Operational runbook for the `neigh-snoop` module: what it learns and
installs, the rollout ladder, counter reading, the FRR next-hop gate it
feeds, acceptance tests, triage, and recovery.

## What it is, in one paragraph

A receive-only listener on IX-facing bridges that learns `(ip, mac)`
pairs from the ARP requests/replies and IPv6 neighbour solicitations /
advertisements every fabric participant floods to every member port,
and installs the ones the kernel is missing as `NUD_STALE` entries. It
exists because a router that may not send broadcast ARP or multicast
NS (a switch ACL drops them, deliberately, because the platform
daemon's neighbour probing cannot be configured) can only reach a peer
whose MAC the kernel already holds — and Linux learns a neighbour only
from a request aimed at one of its own addresses, discarding every
other participant's. After a reboot that meant hours per peering
session, and route-server prefixes behind never-heard next-hops were
blackholed. A STALE entry with a valid MAC forwards immediately; the
kernel then confirms it with a **unicast** probe the ACL permits. The
table is persisted per bridge and re-seeded whenever the bridge comes
back, which on this platform is every controller provision and every
BGP upload. **It never transmits.**

## What it deliberately does NOT cover

- **Answering ARP/ND for anyone.** The kernel does that, unchanged.
- **Installing `PERMANENT` or `REACHABLE` entries.** STALE only; the
  kernel owns the state machine and can still detect a dead peer.
- **Overriding a MAC the kernel has confirmed.** A snooped frame that
  disagrees with a REACHABLE/DELAY/PROBE entry is counted
  (`mac_conflict`) and ignored: a second router leaking on that
  participant's port is more likely than a real move, and NUD will
  fail the entry if the held MAC stops answering — FAILED *is*
  repaired. PacketFrame checks all addresses asserted by a frame before
  learning a MAC. It checks a declared router’s protected bindings before
  deriving a MAC for another address.
- **Participants that never resolve anyone.** Passive learning makes
  an unresolved next-hop rare, not impossible. The FRR next-hop gate
  (below) makes it harmless.
- **The kernel's own probes.** Under kernel-fib nothing in fast-path
  changes; `ix-mode` suppresses only fast-path's proactive kick, and
  seeding is what removes the kernel's dropped broadcasts.
- **The boot window** before `packetframe.service` attaches.

## Config in one screen

```
module neigh-snoop
  bridge br0 ix-mode                                    # RESTART-ONLY
  bridge br1
  prefix br0 192.0.2.0/24                               # hot
  prefix br0 2001:db8:1::/64
  prefix br0 fe80::/10
  prefix br1 198.51.100.0/24
  deny-mac 02:00:00:00:00:01                            # hot
  peer br0 192.0.2.10 2001:db8:1::10 route-server       # hot
  peer br1 198.51.100.20
  persist-dir /var/lib/packetframe/state/neigh-cache    # RESTART-ONLY
  seed-max-age 14d                                      # hot
  install-rate 50/1s                                    # hot, daemon-wide
  table-max 4096                                        # hot
  coverage-interval 60s                                 # hot
  frr-gate v4 IX-RESOLVED-NH v6 IX-RESOLVED-NH6         # presence/names RESTART-ONLY
  rs-coverage-interval 300s                             # hot
  rearm-failed 3600s                                    # hot; off unless set
```

- `bridge` is the directive (not `interface`, which is guard's; the
  directive namespace is shared across module sections). Bridges are
  tracked by **name**: an absent bridge is a health row, not a startup
  refusal, and a recreated one (same name, new ifindex) gets a fresh
  socket and a re-seed.
- One `peer` line per router, listing every address it uses on the
  fabric. The exchange enforces one MAC per member port, so a MAC
  learned for any address on the line is installed for the others too.
  That is how a route server's v6 global gets a MAC when it only ever
  sources solicitations from link-local.
- Refused at load: a section with no `bridge`; duplicate `bridge`;
  more than 16 bridges; `prefix`/`peer` naming an undeclared bridge; a
  `bridge` with no `prefix` (an empty allowlist learns nothing and
  reports healthy); duplicate prefixes, deny-macs, or a peer address
  on two lines; a peer outside every prefix of its bridge; more peer
  addresses than `table-max`; a repeated singleton; `persist-dir`
  equal to the global `state-dir`; `route-server` without `frr-gate`;
  `rearm-failed` with no `ix-mode` bridge; a `/0` prefix; and, last,
  a neigh-snoop section without a fast-path section.
- Adding or removing the module section is restart-only (the daemon
  cannot construct modules after startup). Restart is the usual dance:
  stop → `packetframe detach` → start.

## Rollout ladder

1. `packetframe feasibility --config …`. Every `neigh-snoop.*` probe
   should pass or warn (an absent bridge warns; the module waits for
   it). A `caps` or `af_packet` failure means attach will refuse.
2. Deploy with `install-rate 1/60s`, no `ix-mode`, no `frr-gate`.
   Watch `packetframe_neigh_snoop_learn_total{outcome="new"}` and
   `table_entries` climb (a peering LAN produces tens of frames per
   second) and `install_total{outcome="confirmed"}` trickle. Check the
   `snoop:<bridge>` health row reads `capturing`.
3. Raise `install-rate` via SIGHUP. Check `install_backlog` drains.
   The rate is one budget for the whole daemon, dispensed round-robin
   across bridges: with N bridges re-seeding at once each gets roughly
   1/N of it, so size the rate for the sum of the bridges' tables.
4. Run the acceptance tests below (T1–T3, T6).
5. Add `ix-mode` (restart). fast-path's stats line gains
   `ix_probe_suppressed`; `fib_no_neigh` should fall.
6. Enable `frr-gate` (restart) once the static FRR half is uploaded.
   Confirm the lists match what a hand-built list would hold, then
   retire any manual seeding of them.
7. Add `peer … route-server` lines. Watch `rs_demoted_prefixes` fall
   over the first day; that number is the real cost of passive
   learning, in prefixes.
8. Optionally, once `ix-mode` is on and `mcast_resolicit` reads 0 on
   the bridge, add `rearm-failed 3600s` (SIGHUP) and run T9. Read
   "Re-arming failed neighbours" first: it changes how long the gate
   keeps a peer that never answers.

## Counters and gauges

All labelled `module="neigh-snoop",iface="<bridge>"`:

- `frames_total{kind}` — learnable frames parsed: `arp_request`,
  `arp_reply`, `ns`, `na`.
- `learn_total{outcome}` — `new`, `refreshed`, `mac_changed`,
  `evicted`, `derived` (installed for another address of a declared
  peer).
- `filter_rejects_total{reason}` — `outside_prefix`, `own_address`,
  `own_mac`, `denied_mac`.
- `parse_rejects_total{reason}` — every way a frame can be refused;
  `sha_mismatch` is the one that means a forged or broken sender.
- `install_total{outcome}` — `confirmed` (the RTM_NEWNEIGH echo carried
  our MAC; **this is the real number**), `requested` (diagnostic),
  `unconfirmed`, `failed`, `overridden`, `skipped_same_mac`,
  `skipped_permanent`, `skipped_noarp`, `skipped_holddown`,
  `skipped_unknown_state`, `mac_conflict`, `skipped_kernel_mac` (a
  seed from a persisted entry not yet heard, or a re-arm, found the
  kernel holding another MAC in STALE and left it).
- `seed_total{outcome}` — `requested`, `confirmed`, `expired`,
  `bad_entry`, `replaced` (a persisted MAC a live sighting replaced
  before anything else was heard from that address).
- `rearm_total{outcome}` — `requested`, `confirmed`, `unconfirmed`,
  `failed`, `too_old`, `exhausted`; see "Re-arming failed neighbours".
- `persist_total{outcome}`, `link_events_total{kind}` (`up`, `down`,
  `recreated`), `socket_errors_total`,
  `frames_outgoing_dropped_total`, `frames_backpressure_dropped_total`.
- Gauges: `table_entries`, `link_up`, `promisc_confirmed`,
  `install_backlog`, `peers{state=heard|never_heard}`,
  `participant_addresses{state=resolved|unresolved}`,
  `route_nexthops{state}` (absent until the first sample),
  `nexthop_objects`, `coverage_dump_ms`, `coverage_age_seconds`.

Engine-wide, labelled `module="neigh-snoop"` only (one netlink
subscription feeds every bridge):

- `netlink_overruns_total` — times the kernel reported link, neighbour
  or address notifications lost to a full receive buffer. One report
  stands for any number of lost messages.
- `netlink_resyncs_total{outcome=ok|failed}` — re-reads of links,
  addresses and neighbours after an overrun.
- `netlink_resync_pending` — 1 while lost notifications are owed a
  re-read, from the overrun until the re-read ends; the neighbour
  mirror may be stale until it clears.

Attribution notes:

- **`confirmed`, not `requested`, is the install count.** Requested is
  when we asked; confirmed is when the kernel echoed our MAC back.
- `refreshed` moves on every sighting of a known pair and marks the
  table dirty; the persist debounce (3 s) coalesces it.
- `mac_conflict` climbing on one address is a participant with two
  routers on its port, or spoofing. Nothing is installed; look at who.
- An install for an address the kernel mirror holds no row for, or holds
  unresolved (INCOMPLETE, FAILED), is written without `NLM_F_REPLACE`:
  the kernel creates the entry, or fills one it holds unresolved, but
  keeps a valid MAC it holds, a confirmed one included. The mirror can
  miss a live entry (a neighbour dump taken during churn can skip one,
  and the kernel does not flag it), or the entry can resolve between
  the decision and the write, and this is what keeps either from being
  overwritten. Such a write changes nothing and so counts
  `unconfirmed`; the next sighting decides again on the row the
  kernel's next notification or re-read brings. Only a STALE row with
  another MAC is replaced, and only with a MAC heard since this start:
  a persisted entry nobody has repeated yet, and a re-arm, fill an
  absent or unresolved row and nothing else (`skipped_kernel_mac`),
  since whatever the kernel learned since the start is newer.
- `frames_outgoing_dropped_total` should be zero. Non-zero means the
  socket filter is not attached.
- `recreated` link events during a provision or BGP upload are normal;
  a re-seed follows each.
- A bridge counts as up only while it is administratively up **and**
  has carrier. When a bridge that stays up loses carrier (its only
  port, or every port, goes down), the kernel flushes its neighbours
  (`arp_evict_nocarrier`, `ndisc_evict_nocarrier`, on by default). So a
  carrier loss counts as `down` and the bridge is re-seeded when carrier
  returns. A bridge that is up but has never had carrier waits for
  carrier before it is seeded.

## The FRR next-hop gate

The gate is why an unresolved next-hop cannot blackhole. Its static
half is FRR configuration (uploaded once): two prefix-lists that
always exist because each holds a placeholder `deny` at a low sequence
number, and IX route-maps that prefer a route only when its NEXT_HOP is
a bilateral peer or in the runtime list, keeping every other route at
a local-preference below transit. `soft-reconfiguration inbound` on the
IX sessions lets a list change re-evaluate in place with no route
refresh; `set ipv6 next-hop prefer-global` makes the installed v6
next-hop the address the lists hold. The failure direction is
"demote", never "prefer": a bgpd restart empties the runtime entries
and every route-server route drops below transit until PF refills them.

PF owns the dynamic half when `frr-gate` is configured:

- Desired set: addresses on snooped bridges whose kernel entry holds a
  MAC in REACHABLE/STALE/DELAY/PROBE. Added at once; removed only after
  `remove-after` of continuous FAILED/absent, so one lost unicast probe
  does not flap a prefix between IX and transit. Link-locals are never
  listed.
- Actual set: `show ip prefix-list <name>` / `show ipv6 prefix-list
  <name>` through `vtysh`, compared by content. Entries at sequence
  numbers below 100 are the operator's placeholders and are never
  touched; runtime entries are written with explicit sequence numbers
  from 100 upward (FRR's auto-numbering would continue from the
  placeholder into the operator's range). FRR 10 answers per daemon —
  a `%` line from a daemon without the list, then a `BGP: ip
  prefix-list …` section — and the list counts as present when bgpd
  holds it, since bgpd's route-maps are what consult it.
- One batched `vtysh` invocation per changed tick; a readback that
  matches the desired set is what counts as `changed`.
- Every gate call, read or write, is `vtysh -d bgpd …`: bgpd alone,
  because bgpd's route-maps are the only consumer. Without `-d`, vtysh
  fans `ip prefix-list` out to every daemon that implements it. On FRR
  10 with mgmtd running, zebra's copy goes through mgmtd as an implicit
  commit, which needs the candidate datastore lock. vtysh tries mgmtd
  first and stops when that fails, so a held lock or a commit stuck on
  an unresponsive backend blocks the write to bgpd too. With `-d bgpd`,
  zebra's copy of the lists is no longer updated. Nothing in the gate
  reads it.
- A reload (the lists fell back to placeholders only) triggers an
  immediate refill.
- Route-server coverage: each `route-server` peer's received routes
  (available for every path because of soft-reconfiguration) are
  dumped every `rs-coverage-interval`; a prefix whose next-hop is
  neither a bilateral peer nor resolved counts as demoted. The
  next-hop checked is the global one: FRR's received-routes JSON
  carries `nextHop` for IPv4 and `nextHopGlobal` for IPv6 and no
  link-local, and the global is what the route server passes through
  from the participant and what the gate lists hold.
- Every `vtysh` call the module makes waits its turn on one queue: the
  route servers are dumped one at a time, and a whole gate reconcile
  (every read, update and readback) runs between two dumps, never
  alongside one and never split across several (bgpd would make it wait
  behind the dump anyway). A dump may take up to 300 s, a gate call 60 s; the
  queue wait counts against neither.

Every BGP upload restarts bgpd and toggles the IX bridge, which
flushes the kernel neighbour table; expect a `recreated`/`down`/`up`
sequence, a re-seed, and a gate refill after each one.

## Re-arming failed neighbours (`rearm-failed`)

### What already happens at start, and the gap

At start, and whenever a bridge comes back, every persisted entry heard
within `seed-max-age` is installed `NUD_STALE` with its cached MAC
(counted in `seed_total`), so the FIB, fast-path's resolver and VPP
resolve those next hops at once. Entries older than `seed-max-age` are
dropped at load (`seed_total{outcome="expired"}`). A seed from the file
only fills a row the kernel holds absent, INCOMPLETE or FAILED until the
address is heard live: a MAC the kernel learned since boot is newer than
the file (`skipped_kernel_mac`).

The gap is what follows the seed. A STALE entry the kernel uses goes
DELAY, then PROBE, and is confirmed by unicast probes to the cached MAC.
If those probes go unanswered, the entry goes FAILED. That happens when
the fabric path is not forwarding yet: ports still settling after a
boot, VPP taking its ports over, or a member port bouncing under a
bridge that keeps carrier through another member (which flushes nothing
and so re-seeds nothing). On a fabric that drops our broadcasts, nothing
then repairs the entry until that peer ARPs or solicits on its own, and
some routers do that only every tens of minutes. Every route via it
stays unresolvable for that long, VPP's verify included. On the
reference deployment, route-server routes via one such next hop stayed
unresolvable for over 40 minutes after a reboot, with its MAC in the
persisted cache the whole time.

### What `rearm-failed <N>s` does

On `ix-mode` bridges only, when the kernel reports a learned address
INCOMPLETE or FAILED, the learned MAC is installed STALE again. It is
the same write a seed makes, through the same paced installer and the
same dispatch-time decision:

- **Age.** Only if the address was heard within `N`, measured from the
  entry's persisted `last_seen`, so time spent down counts against it.
  An older failure counts `too_old` (once per episode) and is left to
  the next sighting. Recommended: `3600s`. Bounds: 60s to 86400s.
- **Budget.** At most six re-arms per address per episode, at 0, 30,
  90, 210, 450 and 930 s after the first failure: about fifteen minutes
  of cover. A failure inside a gap waits for the gap to end, and is
  re-armed then if the kernel still holds the address unresolved or not
  at all. A re-arm write the kernel refuses or never echoes waits the
  same way. A spent budget counts `exhausted` (once per episode).
- **Reload.** A SIGHUP that adds `rearm-failed` or raises `N` looks at
  every learned address the kernel already holds INCOMPLETE or FAILED,
  since those failures are not reported again. A spent budget stays
  spent.
- **Episodes.** An episode ends when the peer is heard (any admitted
  frame) or the kernel confirms the entry (REACHABLE). A bring-up starts
  every address afresh, since its seed covers all of them.
- **Never over a fresher binding.** A re-arm only fills an absent or
  unresolved row. A MAC the kernel holds REACHABLE, DELAY, PROBE,
  PERMANENT or NOARP is never touched, and a STALE row holding another
  MAC is left too (`skipped_kernel_mac`).
- **Live snooping wins.** A frame from the address with a new MAC
  replaces the table entry by the usual rules, and turns a re-arm still
  queued for it into an ordinary install. If the entry came from
  the persisted file and had not been heard yet, that counts
  `seed_total{outcome="replaced"}` and is logged with both MACs
  (`learned MAC changed`, `from_persisted=true`). A later re-arm uses
  the MAC heard last.
- **It never transmits.** The module writes neighbour entries and
  nothing else. What follows a re-arm is the kernel's own unicast
  confirmation (below).

The `snoop:<br>` row reads, for example, `812 entries; seeded 790 (3 too
old, 2 replaced live); re-armed 4 (1 too old, 0 spent)`. Each re-arm
logs `kernel failed a learned neighbour; re-armed as STALE with the
learned MAC` with the attempt number and how long ago the address was
heard (the first 20 per bridge at INFO, then DEBUG).

### What the kernel sends after a seed or a re-arm

Nothing until the entry is used. Then, on 5.15 and later
(`neigh_timer_handler`, `arp_solicit`, `ndisc_solicit`): DELAY for
`delay_first_probe_time` (5 s), then PROBE sends `ucast_probes` (3)
unicast ARP requests or neighbour solicitations to the held MAC,
`retrans_time` (1 s) apart, then `mcast_resolicit` multicast re-probes
(default **0**), then FAILED. So a used STALE entry is confirmed or
failed by unicast only, which the fabric permits. What broadcasts is a
FAILED or absent entry that traffic hits: it goes INCOMPLETE and sends
`mcast_probes` broadcast ARP or multicast NS, which the fabric drops. A
re-arm turns that state back into STALE, so it can only remove
broadcasts, never add one. The netns suite checks this end to end on
CI's 5.15 and 6.6 kernels (`a_used_stale_entry_is_probed_unicast_only`).
Check the bridge's setting before enabling:

```
sysctl net.ipv4.neigh.<br>.mcast_resolicit net.ipv6.neigh.<br>.mcast_resolicit
```

Both must be 0. A non-zero value makes every unanswered PROBE end in
that many broadcasts, for seeds as much as for re-arms.

### Risks, and why it is off by default

- **A peer whose MAC changed while we were down.** We re-arm the old
  MAC, its unicast probes go unanswered, and the entry fails again,
  until the budget is spent or the peer speaks. A router that comes up
  with a new MAC resolves its BGP neighbours by broadcast, so it is
  usually heard within minutes. Bounded by the age limit and the budget.
- **A peer that left the exchange.** Its sessions are down, so no route
  uses it, nothing probes its entry, and it never fails: no re-arm
  arises. If something does use it, the age limit and the budget bound
  the cost.
- **The FRR gate.** The gate lists an address while the kernel holds a
  MAC for it REACHABLE, STALE, DELAY or PROBE, and removes it only after
  `remove-after` (default 180 s) of continuous FAILED or absent. A
  re-armed entry is listed again at once. So for a peer that really does
  not answer, its IX routes are preferred over transit again with each
  re-arm, and it leaves the lists for good `remove-after` after the last
  one: with the defaults about eighteen minutes after the first failure
  (930 s + 180 s) instead of three. Two of the episode's gaps are longer
  than 180 s, so in between it can leave the lists and come back at most
  twice, each a re-evaluation of the routes via it. With `remove-after` at 120 s or more, the first
  three re-arms never let it leave. For a peer that answers once the
  path is back, which is the case this exists for, the route-server
  routes via it stay preferred instead of falling to transit until it
  next speaks.
- **VPP and fast-path.** Both mirror the kernel's neighbour table, so a
  re-armed next hop resolves for them as soon as the entry is STALE, as
  a seeded one does. Their traffic does not pass through the kernel's
  neighbour code, so an entry only they forward through stays STALE
  until the kernel itself sends to it.

It is off by default because it changes the gate's timing for a peer
that never answers, from `remove-after` to about eighteen minutes. Turn
it on where that is worth the steering time it saves after every
reboot, which is the case on an IX router with VPP offload.

## Acceptance tests

Run as root on the router. Placeholders: `<br>` the bridge, `<peer>` a
bilateral peer whose far side is configured and active (not one whose
session has never been up from their side).

- **T1 learn rate / coverage vs a baseline.** Ten minutes of
  promiscuous capture alongside the running snooper:
  `tcpdump -i <br> -nn -w /tmp/nd.pcap 'arp or (icmp6 and (ip6[40]==135
  or ip6[40]==136))'`, then count distinct sender pairs. The snooper's
  `table_entries` after the same window must be at least that count
  (it is promiscuous too, so the comparison is fair).
- **T2 cold-peer recovery.** `ip neigh del <peer> dev <br>`; the entry
  must return as `STALE` within the peer's learn time plus one
  install interval, with `install_total{outcome="confirmed"}`
  incrementing and no kernel probe from us.
- **T3 zero emissions.** `tcpdump -i <br> -Q out -nn 'arp or (icmp6 and
  (ip6[40]==135 or ip6[40]==136))'` for the whole test window must show
  nothing attributable to the daemon (kernel-originated unicast probes
  to known MACs are expected and permitted; the switch-side broadcast
  counter toward the exchange must not move).
- **T4 reboot recovery.** Reboot with the IX ports left up. Every
  bilateral session that was `Established` must return within a few
  minutes of the bridge coming up; `seed_total{outcome="confirmed"}`
  should be close to `table_entries`.
- **T5 provision survival.** Trigger a controller provision or BGP
  upload. `link_events_total{kind="recreated"}` (or `down`+`up`)
  increments, the socket rebinds, the re-seed runs, no restart needed.
- **T6 wrong MAC self-heals.** `ip neigh replace <ip> lladdr
  02:00:00:00:00:ff dev <br> nud stale`; the next frame from the
  participant replaces it (`mac_changed`, then `confirmed`).
- **T7 route servers.** Only after the gate is live. Enable the
  route-server sessions; `rs_demoted_prefixes` must be the only cost
  and must trend to zero; `ip neigh show dev <br>` must show no
  `INCOMPLETE` or `FAILED` next-hop of an installed route after a few
  minutes.
- **T8 lost notifications.** During T5 (or any port bounce), if
  `netlink_overruns_total` moves, `netlink_resyncs_total{outcome="ok"}`
  must follow within seconds and the `netlink` row must clear; then
  `participant_addresses{state="resolved"}` must agree with what
  `ip neigh show dev <br>` holds for learned addresses.
- **T9 re-arm (with `rearm-failed`).** Pick a learned participant with
  no session of ours. `ip neigh replace <ip> dev <br> nud failed`: the
  entry must return `STALE` with the learned MAC within a second or two,
  `rearm_total{outcome="confirmed"}` must move, and T3's capture must
  stay empty. Fail it again at once: it stays FAILED until 30 s after
  the first re-arm.

## Triage by symptom

- **`snoop:<br>` Degraded "link absent"**: no device of that name;
  normal mid-provision. Persisting for minutes means the bridge name in
  config is wrong or the platform dropped the VLAN.
- **`snoop:<br>` Degraded "no learnable frame for N s"**: the link is up
  but nothing arrives. Check `promisc_confirmed` (the kernel must have
  echoed `IFF_PROMISC`), `socket_errors_total`, and whether the
  upstream port still delivers flooded frames.
- **`snoop:<br>` Unhealthy "socket error"**: the capture could not be
  opened — usually capabilities (`CAP_NET_RAW`) or the device vanished
  between dump and bind; the engine retries every second.
- **`install_total{outcome="failed"}` climbing**: `EPERM` → missing
  `CAP_NET_ADMIN`; `ENETDOWN` → the bridge went down mid-batch;
  anything else, read the WARN lines (first 20 are logged).
- **`filter_rejects_total{reason="outside_prefix"}` climbing**: a
  prefix is missing from config (a second range on the fabric, or the
  link-local `fe80::/10` line).
- **`peers` row Degraded**: the named addresses have never been heard.
  A router that never resolves anyone cannot be learned; if it is a
  route server, its bilateral session still comes up because *it*
  initiates and the kernel learns from its solicitation of us.
- **`coverage` row Degraded "routes=unknown"**: the strict-check
  netlink dump is unavailable on this kernel; participant coverage
  stays measured, route coverage is disabled rather than dumping the
  whole table.
- **`rs-coverage` Degraded "N without a parsable next-hop"**: FRR
  answered with a next-hop field the parser does not know. Those
  prefixes are in the received count and in no coverage figure; compare
  one entry of `show bgp <afi> unicast neighbors <rs> received-routes
  json` against `nextHop` / `nextHopGlobal`.
- **`rs-coverage` Degraded "`<rs>`: unknown (…)"**: the dump failed and
  that route server is unmeasured, not covered; the last good counts
  are kept beside the error. `vtysh timed out after 300s` means bgpd
  could not produce the table in five minutes — a wedged or saturated
  bgpd, not a coverage problem. `FRR says: Inbound soft reconfiguration
  not enabled` means the IX session lacks `soft-reconfiguration
  inbound`.
- **`frr-gate` Unhealthy "vtysh exited …: % command failed, could not
  lock candidate DS"**: a gate write went through mgmtd and mgmtd's
  candidate datastore was locked. Releases before the gate talked to
  bgpd alone hit this on FRR 10 with mgmtd running, and reported it as
  `vtysh exited exit status: 1:` with nothing after the colon, because
  vtysh prints command errors on stdout and only stderr was kept. Three
  read-only checks show the cause. First, `vtysh -c "show mgmt
  frontend-adapter all detail"`: the session listing `candidate` or
  `running` under `DS-Locks` holds the lock. Second, `vtysh -c "show
  mgmt transaction all"`: a `CONFIG` transaction can hold the lock
  after its session is gone, shown with `Session-Id: 0`. Third, `vtysh
  -c "show mgmt backend-adapter all"`: a backend whose `Msg-Recvd`
  stays at 1 while `Msg-Sent` climbs is connected but never answers,
  so every commit waits out mgmtd's 600 s backend timeout. mgmtd logs
  `Backend timeout … aborting commit` when that happens. A backend can
  also reject a commit and drop its connection: zebra logs a libyang
  error (for example a UTF-8 error on a prefix-list `ipv4-prefix`) and
  mgmtd logs `Backend daemon disconnected while processing commit!`.
  The gate's commands are plain ASCII, so an error like that comes from
  inside FRR, not from the gate. Upgrade PacketFrame. The gate
  then stops sending commits through mgmtd, so once a stuck commit
  times out, nothing from the gate takes the lock again. Hand edits to
  bgpd-only policy hit the same lock; `vtysh -d bgpd -c "configure
  terminal" -c …` avoids it.
- **`frr-gate` Unhealthy, any other error**: the text after `vtysh
  exited …:` is vtysh's stderr followed by the last lines of its stdout.
  The last of these is the command that stopped it.
- **`netlink` row Degraded "N netlink overruns"**:
  the kernel dropped link/neighbour/address notifications on the
  engine's subscription — a port bounce flushing a peering LAN's
  neighbours in one burst does it. Until the re-read that follows
  (paced to one every 5 s), the neighbour mirror can hold flushed
  entries as resolved: coverage reads too high, the gate keeps them as
  participants, and a re-seed skips them. The re-read replaces the
  mirror's rows and re-seeds a bridge any of whose neighbour rows
  vanished, changed or appeared unheard (`seed_total{outcome="requested"}`
  moves), since a bounce whose down and up were both lost, or an entry
  the kernel failed while nobody listened, leaves no other trigger. The
  re-seed applies the usual install rules to every learned address on
  that bridge: a confirmed (REACHABLE/DELAY/PROBE) MAC is never
  overridden, and a STALE row holding another MAC is replaced once it
  is out of its 30 s holddown. The row shows from the overrun until the
  re-read ends, including while it runs, and
  clears on its own when the re-read lands; "the last re-read failed"
  names the dump that did not answer, and it is retried.
  `netlink_overruns_total` climbing steadily outside such events means
  the engine cannot keep up at all.
- **WARN `neighbour install unanswered`**: the kernel never answered the
  write within 30 s. It may still have landed, so it is not counted as
  failed: by then its 5 s confirmation window has long closed, and it
  counted `install_total{outcome="confirmed"}` if its echo arrived in
  that window and `unconfirmed` if not. The installer moves to a fresh
  connection.
- **`rearm_total{outcome="exhausted"}` climbing on one bridge**: the
  kernel keeps failing addresses whose MAC we hold and that do not
  answer unicast probes. Either the fabric path is still down (check
  the member ports, not just the bridge, which keeps carrier through
  any one of them), or those peers' MACs changed while we were not
  listening and they have not spoken since. Both end when the peer is
  heard.
- **`snoop:<br>` row reads `re-armed 0 (N too old, …)`**: the failed
  addresses were last heard longer ago than `rearm-failed`. Expected
  after a long outage; raise the limit only if those peers are known
  to keep their MACs.
- **`evictions` non-zero**: raise `table-max`.
- **Persisted table ignored at start ("file is for bridge …")**: a
  JSON file was copied between bridges; delete it.

## Recovery / teardown

`packetframe detach` prints that neigh-snoop has nothing to tear down.
That is correct: no BPF, no pins, no tc. What it leaves behind, on
purpose:

- the learned `NUD_STALE` neighbours — correct kernel state the kernel
  now owns (`ip neigh flush dev <br> nud stale` removes them if you
  mean it);
- `<persist-dir>/<bridge>.json` — the next start's seed (`rm` it to
  forget a bridge's table; a wrong MAC in it costs one failed unicast
  probe and is corrected on the next sighting).

When upgrading to version 2 neighbor snapshots, PacketFrame imports a version 1
entry only if the kernel independently holds its MAC in a REACHABLE, PERMANENT,
or NOARP binding for that address. Other legacy entries must be learned again.
Later starts use the version 2 snapshot for normal warm seeding.

`packetframe status` prints each bridge's persisted table size and
age without a daemon. Startup and status accept a regular snapshot up to
256 MiB. The file and its directory must belong to the reader's effective
user (normally root) and allow writes only by their owner. Ancestors must
belong to root or the reader and may allow group or other writes only if
the sticky bit is set. Symlinks are refused throughout the path. Startup
logs a rejected snapshot and learns the bridge's neighbours from scratch.

## Customer VLANs behind a vpp-offload `local-route6`

The module has a second job besides IX fabrics. On a customer VLAN
whose inbound IPv6 is delivered by VPP, it is the only thing on the box
that learns a host VPP had to go looking for. The whole chain is in the
vpp-offload runbook's `local-route6` section. This module's part:

- VPP's glean sends a neighbour solicitation from the bridge's own
  link-local and MAC (the BVI shares the bridge's MAC). The host answers
  with a **solicited NA unicast to the router**. ICMPv6 is never
  diverted, so the answer lands on the kernel bridge, and the kernel
  discards it: it never asked, holds no INCOMPLETE entry, and 5.15 has
  no `accept_untracked_na`.
- The capture socket sees it as `PACKET_HOST`, and the parser takes the
  target and target link-layer option from any NA, solicited or not,
  unicast or multicast. A global target inside the bridge's `prefix` is
  admitted and installed `STALE` like any learned pair. fast-path's
  `local-prefix6` then registers the host and VPP gets it as a static
  neighbour.
- The solicitation itself, should the bridge see it, is never learned:
  its source is the bridge's own address and MAC (`own_address`, or
  `own_mac` if the address is not yet known).

Config, per customer VLAN:

```
module neigh-snoop
  bridge br1337                       # RESTART-ONLY; no ix-mode
  prefix br1337 2001:db8:0:1337::/64  # the customer /64, the one local-route6 names
```

- **No `ix-mode`.** It only silences fast-path's proactive probes, which
  a fabric ACL drops. On a customer LAN they are harmless and useful.
- **No `fe80::/10`.** VPP never carries a link-local neighbour, and
  fast-path never synthesizes a route for one. The host's link-local,
  learned from the NA's source, is refused as `outside_prefix`, which is
  expected.
- **`table-max`** (default 4096) is per bridge. Size it for hosts ×
  addresses per host: privacy addressing keeps several addresses per host
  alive at once, and least-recently-seen entries are evicted past it.
- **Promiscuous mode on a customer bridge** makes the bridge pass every
  frame it forwards up to its own stack, where the socket filter drops
  everything but ARP/ND before userspace. That costs nothing extra on a
  bridge whose hosts reach each other through an external switch.
  Measure it before enabling on a bridge that switches heavy
  host-to-host traffic itself.

**DAD probes are not learned from**, not even their target, though the
Ethernet source names the host claiming it. The address is tentative.
If DAD fails, the claimant is the duplicate, and a STALE entry written
for it would pin the owner's address to the loser's MAC. The owner's
defending NA would then sit behind the 30 s install holddown. The probe
also carries no link-layer option for the anti-spoof check to bind.
Hosts that complete DAD are learned the first time VPP solicits them,
which costs the one packet glean always costs. `parse_rejects_total
{reason="dad_source"}` counts the probes.

Verify on the box: `ip -6 neigh show dev br1337 nud stale` lists
the installed hosts. `frames_total{kind="na"}` and
`install_total{outcome="confirmed"}` for `iface="br1337"` climb as VPP
reaches new hosts, alongside `vppctl show errors | grep -i glean`.

## Coexistence

- **guard** polices the kernel's *own* ARP/NS emission on the same
  bridges; the snooper makes those emissions rarely necessary and never
  adds to them. Both can run on one bridge.
- **fast-path packetframe-fib**: `ix-mode` bridges get no proactive kick
  from the resolver; the resolver already treats STALE entries as
  resolved, so seeded neighbours flow into the nexthop table.
- **vpp-offload**: VPP's adjacencies are mirrored from the kernel
  neighbour table through the resolver, so seeded entries reach VPP
  too. ARP/ND are not prefix-steered, so the tap keeps seeing them
  under steering, and ICMPv6 is never diverted by `v6-divert`, so
  the same holds for IPv6 (see the customer-VLAN section above).
- **HA standby**: the same config runs on the standby; its bridges are
  down, so the module idles with `link absent`. Its persisted cache is
  **empty on first failover** and fills from the fabric within minutes.

## Implementation notes an operator may need once

- Promiscuous mode, not allmulti, and deliberately: the bridge's
  forwarding code never consults `IFF_ALLMULTI` when deciding what
  reaches the host. Multicast arrives under allmulti only while no MLD
  querier exists on the segment; the day one appears, solicitations for
  other participants stop arriving and IPv6 learning collapses
  silently. On a single-member bridge behind a switch that only
  delivers our frames, promisc admits nothing extra. It is requested as
  a socket membership, so the kernel refcounts it and releases it when
  the socket closes.
- Coverage reads kernel **nexthop objects**: FRR installs routes that
  carry a nexthop id and no gateway, so a plain route dump would read
  zero. Groups are expanded; gateway-less connected objects are
  skipped.
- The persist debounce is 3 s from the first change; a stream of
  refreshes produces one write per window.
- Installs are paced round-robin across bridges, so a boot-time seed on
  one bridge cannot starve live learns on another.
- Netlink: one multicast subscription (link, neighbour, IPv4 and IPv6
  address groups, with a 4 MiB receive buffer) feeds the engine; the
  engine's dumps, the installer's writes and the coverage sampler's
  dumps each go on a unicast connection of their own. Every request is
  bounded (30 s; a coverage sample 120 s), and a connection whose
  request did not end in a clean reply (unanswered, refused, or cut off)
  is not used again, because netlink-proto would otherwise wait on a lost
  reply forever and the kernel refuses every later dump on a socket with
  one still running.
- A re-read after lost notifications opens a fresh subscription before
  its dumps and replaces the old one with it once they are applied:
  after an overflow the kernel still delivers what it had queued before
  the loss, and replayed after the dumps those older messages would undo
  them. Because a dump taken during churn can skip a live entry, a
  bridge missing from the link dump is treated as gone only if its name
  no longer resolves, and a neighbour row leaves the mirror only if two
  consecutive dumps both lack it.
- For IPv4 the kernel itself updates an *existing* neighbour entry from
  any ARP packet whose sender it already knows (one-second lock time),
  even a third-party request. The snooper's never-override rule
  therefore protects IPv6 entries and addresses the kernel has never
  seen; a `mac_changed` on a known IPv4 address may be the kernel's own
  update as much as the snooper's observation.
