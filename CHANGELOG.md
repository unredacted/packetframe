# Changelog

All notable changes to PacketFrame are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release workflow publishes the section for the tagged version as the
GitHub release notes. It refuses a tag whose version disagrees with
`VERSION` and the workspace `Cargo.toml`, or whose section is missing.
Every section heading must be exactly `## [X.Y.Z] - YYYY-MM-DD` or
`## [X.Y.Z] - UNRELEASED`. A final (non-prerelease) tag needs the dated
form. To cut a release, replace `UNRELEASED` with the date, then push
the tag. Only a pushed `v*` tag publishes; a manual workflow run is
always a dry run. Releases up to 0.2.7 predate this file; their
notes are on the [releases page](https://github.com/unredacted/packetframe/releases).
Versions 0.2.8, 0.2.9 and 0.2.10, which some code comments cite, never
shipped; that work is part of 0.5.0.

Because a section is published as written, it is written as release
notes and kept to 0.5.0's shape and size: a short introduction, the
upgrade steps and what an operator must know before installing, a few
highlights, the changes grouped by module at one line each with their
PR links, known limitations, and install steps. During a cycle a PR
adds only its line, under its module in the `UNRELEASED` section, and
leaves mechanism, measurements and incident history to the runbooks
and the PR description; the release PR writes the rest. A section never mentions a test rig, a deployment or its incidents (where a change was tested, route counts, port names, dated events): it says what changed and what an operator must know. Lines inside a
section are unwrapped, because GitHub renders a release body's single
newlines as hard breaks. `release.sh check`, which CI runs on every
PR, refuses a section over 20,000 bytes or a line in one over 800.

## [0.7.3] - 2026-12-30

A point release on 0.7.2 that fixes three faults around bridges. Traffic to a busy host behind a bridge is no longer flooded to every port once the bridge forgets the host. One bridge port without any VLAN no longer costs the other ports the fast path. With `vpp-offload`, the supervision loop no longer stalls behind the kernel's routing lock, which could show a healthy VPP as wedged. Configs, route ledgers and the route-ledger replica format carry over unchanged, and nothing needs configuring.

### Upgrading from 0.7.2

1. Install the 0.7.3 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`. VPP, its steering and its routes stay up.

- **Declare every bridge that faces an internet exchange as `bridge <name> ix-mode`** under `module neigh-snoop` before upgrading. With `packetframe-fib`, the resolver now has the kernel send unicast ARP requests and neighbour solicitations to nexthops in use, and `ix-mode` is what keeps it silent there.
- **From 0.6.15, follow 0.7.0's three upgrade steps with the 0.7.3 package.** 0.7.3 pairs with VPP 26.10 build 39 exactly as 0.7.0 to 0.7.2 do, and its sampler plugin loads only on build 39.
- **The running VPP keeps the sampler plugin it loaded** until its next fresh start; the 0.7.3 plugin speaks the same shared-memory protocol, so nothing needs restarting for this upgrade.
- **A nexthop that has gone away is noticed sooner.** If it does not answer the check, the kernel marks it `FAILED` within seconds and its traffic takes the kernel path, as after any failed verification.
- **`fdb_refresh_probes`** in the resolver's stats line counts the checks sent.
- **Rolling back** to 0.7.2 needs no config change and brings the three faults back. Rolling back to 0.6.15 also needs VPP build 33, as described under 0.7.0.

### Changes

**fast-path**

- Traffic to a nexthop behind a bridge is no longer flooded to every port when the bridge forgets the host. Fast-pathed traffic never refreshes the bridge's address table, so a busy host could expire after 300 seconds while the kernel's neighbour entry stayed valid for minutes more. The neighbour resolver now has the kernel verify a nexthop in use shortly before its entry expires, or at once when the entry is removed early: one unicast ARP request or neighbour solicitation. It never does so on an `ix-mode` interface. Applies to `packetframe-fib`; nothing to configure. [#529](https://github.com/unredacted/packetframe/pull/529)
- One port without any VLAN on a bridge that filters by VLAN no longer costs the bridge's other ports the fast path. Kernels 5.9 to 5.18 describe such a port in a way that made the whole VLAN table unreadable: the other member ports had no receive MACs, so their traffic took the kernel path, counted as `pass_not_for_us`. With `vpp-offload`, the bridge tables were also reported unreadable and neighbour placement stayed at its last read. Such a port now reads as having no VLANs. On earlier releases, giving the port any unused VLAN avoids it. [#530](https://github.com/unredacted/packetframe/pull/530)

**vpp-offload**

- The supervision loop no longer waits for the kernel's routing lock once per member port every 2 seconds. Each placement pass read the bridge VLANs over netlink again for every port to learn its receive MACs; on a router whose routing daemon keeps that lock busy the waits added up to seconds, so `packetframe status` could briefly report a healthy VPP as wedged, the journal filled with loop-stall warnings, and enough stalls in a row could have had a steered VPP torn down. It now uses the table its background thread already reads every 2 seconds. 0.6.10 to 0.7.2 are affected. [#528](https://github.com/unredacted/packetframe/pull/528)

### Known limitations

- On an `ix-mode` interface the resolver sends nothing, so frames for a peer there can still be flooded once its bridge entry expires.
- A host that answers for a MAC it never sends from (a virtual router address) is not learned from its replies, so frames for it can still be flooded. After three tries it is asked once per ageing time only.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.7.3/packetframe_0.7.3_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.7.3/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.7.3_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 69027bb09 with vpp-unifi hotfix hf29c0339e, build 39).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.7.2...v0.7.3

## [0.7.2] - 2026-12-18

A point release on 0.7.1 for VPP on RVU (OCTEON) NICs. A steered VPP is no longer torn down as wedged when one of its member ports loses its link: while the platform re-opens a dead port at each speed in turn, VPP's main thread can wait seconds behind the NIC, and 0.7.1 read that wait as a hang. The replacement VPP then could not open the dead port until its link came back, so a lost link cost the whole fast path rather than one port. Configs, route ledgers and the route-ledger replica format carry over unchanged, and nothing needs configuring.

### Upgrading from 0.7.1

1. Install the 0.7.2 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`. VPP, its steering and its routes stay up.

- **From 0.6.15, follow 0.7.0's three upgrade steps with the 0.7.2 package.** 0.7.2 pairs with VPP 26.10 build 39 exactly as 0.7.0 and 0.7.1 do, and its sampler plugin loads only on build 39.
- **The running VPP keeps the sampler plugin it loaded** until its next fresh start; the 0.7.2 plugin speaks the same shared-memory protocol, so nothing needs restarting for this upgrade.
- **A real hang is caught later while a port settles.** The wedge budget is 10 s instead of 1.5 s for an hour after a carrier loss the daemon saw, while that port stays down, and for 30 s after any carrier change. A VPP that hangs in that window is replaced after 10 s. Outside it nothing changes.
- **Alert on `port_link_settling`** (warn) if you want a lost member link paged; `port_link_settled` (info) closes the episode. A `vpp_teardown` for a wedge called while a port settles names that port in its `link_settling` field.
- **Rolling back** to 0.7.1 needs no config change and brings the teardown back. Rolling back to 0.6.15 also needs VPP build 33, as described under 0.7.0.

### Changes

**vpp-offload**

- A member port losing its link no longer gets a steered VPP torn down as wedged. While the link is down, the platform keeps re-opening the port at another speed, and VPP's main thread can wait seconds behind the NIC's reconfiguration of the dead port; the 1.5 s wedge budget read that as a hang, and the replacement VPP could not open the dead port's VF until the link was back. The budget is now 10 s while a member port is settling: for an hour after a carrier loss the daemon saw happen, while the port stays down, and for 30 s after any carrier change. A port down since the daemon started does not count. `port_link_settling` and `port_link_settled` record each episode, and a wedge called meanwhile names the port. [#523](https://github.com/unredacted/packetframe/pull/523)

### Known limitations

- A member port that is already down when the daemon starts never counts as settling, so a VPP that stalls behind it gets the steady 1.5 s budget. This keeps a port that is dead for good from relaxing the budget forever.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.7.2/packetframe_0.7.2_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.7.2/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.7.2_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 69027bb09 with vpp-unifi hotfix hf29c0339e, build 39).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.7.1...v0.7.2

## [0.7.1] - 2026-12-17

A point release on 0.7.0 for VPP on RVU (OCTEON) NICs. The daemon no longer aborts when it reads the NIC's resource map from the kernel's debugfs, which it does when a busy port drops frames with some of its receive queues idle, when it writes a stuck-queue report, and at `packetframe detach` with an RSS workaround in force; 0.6.15 and 0.7.0 abort there. And `vpp_tx_count_negative` no longer fires for a send queue draining a burst under VPP build 39. Configs, route ledgers and the route-ledger replica format carry over unchanged, and nothing needs configuring.

### Upgrading from 0.7.0

1. Install the 0.7.1 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`. VPP, its steering and its routes stay up.

- **From 0.6.15, follow 0.7.0's three upgrade steps with the 0.7.1 package.** 0.7.1 pairs with VPP 26.10 build 39 exactly as 0.7.0 does, and its sampler plugin loads only on build 39.
- **The running VPP keeps the sampler plugin it loaded** until its next fresh start (`packetframe vpp restart`, or any restart the daemon orders); the 0.7.1 plugin speaks the same shared-memory protocol, so nothing needs restarting for this upgrade.
- **An abort cost more than the restart.** A daemon that died this way left no route ledger, so the fast path loaded its table cold from the route source and an adopted, steered VPP was briefly unsteered while its FIB was read back. 0.7.1 removes the abort; it changes nothing about that recovery.
- **Rolling back** to 0.7.0 needs no config change and brings the abort back. Rolling back to 0.6.15 also needs VPP build 33, as described under 0.7.0.

### Changes

**vpp-offload**

- The daemon no longer aborts when it reads the NIC's resource map. The OCTEON kernel's `rsrc_alloc` debugfs file ignores the read size and writes its whole table into whatever buffer it is given; read with `std::fs::read_to_string`, whose first read is 32 bytes, it overwrote the daemon's stack and the daemon died with `range end index … out of range for slice of length 32`. Every admin-function debugfs file is now read into a 1 MiB heap buffer. The read happens when the dead receive-queue watch looks at a kernel port, when a stuck-queue report is written, and at `packetframe detach` with an RSS workaround in force, so 0.6.15 and 0.7.0 are affected under the same conditions. [#521](https://github.com/unredacted/packetframe/pull/521)
- `vpp_tx_count_negative` is raised only for a send count that is really below zero (the driver's `u32` with its top bit set). With VPP build 39 a count reads a little over the queue size while a burst drains, and 0.7.0 reported that as a count near minus 2^32. [#521](https://github.com/unredacted/packetframe/pull/521)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.7.1/packetframe_0.7.1_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.7.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.7.1_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 69027bb09 with vpp-unifi hotfix hf29c0339e, build 39).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.7.0...v0.7.1

## [0.7.0] - 2026-12-17

A performance release, and the release that pairs with VPP 26.10 build 39. Route ingest from BGP and BMP, the `packetframe-fib` mirror, the route ledger and its replica, VPP route sync, verification and resync all use less CPU and less memory on large tables, with no configuration change. A steered VPP is now replaced when the NIC has disabled one of its send queues or its buffer pool runs dry, the two ways a VPP stopped forwarding while every other check read healthy. And PacketFrame now binds to vpp-unifi's build 39 of VPP 26.10, which carries a labelled hotfix that stops the octeon driver overfilling a send queue in the first place. Configs, route ledgers and the route-ledger replica format carry over unchanged.

### Upgrading from 0.6.15

1. Install the 0.7.0 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`. VPP, its steering and its routes stay up.
3. Install VPP 26.10 build 39 (vpp-unifi release `vpp-v26.10-69027bb09-hf29c0339e-octeon9-<distro>-arm64-b39`) over the running VPP, then `packetframe vpp restart`. The fresh VPP loads from the route mirror while the eBPF fast path carries traffic, and steering comes back once it verifies.

- **PacketFrame 0.7.0 and VPP build 39 go together.** The VPP sampler plugin is built against build 39 and loads only on it: under build 33 VPP refuses it, VPP still starts, and flow export's VPP path is off. 0.6.15's plugin is refused by build 39 in the same way. Upgrade both in one window.
- **Build 39 is not upstream VPP.** It is VPP 26.10 up to stable/2610 at 69027bb09 plus one patch, listed in the release's manifest. Without it, chained packets drive the octeon driver's send count below zero, and a burst can then overfill a send queue until the NIC disables it: one port goes dark, or VPP's whole buffer pool drains into the dead queue and nothing forwards. On a lab gateway, build 33 reproduced exactly that and build 39 held under the same load.
- **The daemon may now replace VPP by itself** when the NIC has disabled a steered port's send queue, or when VPP's buffer pool stays under 5% free for 20 s, at most once every 15 min, as for a stuck send queue. The event log shows a `vpp_restart` with a request id starting `queues-`.
- **`packetframe run` no longer trial-attaches XDP at startup**, so starting can no longer bounce links. Run `packetframe feasibility --config …` for per-interface trials, never on a live router.
- **Rolling back** to 0.6.15: reinstall 0.6.15 the same way and put VPP build 33 back, since 0.6.15's sampler plugin needs it. Configs and route ledgers written by 0.7.0 are read by 0.6.15.

### Changes

**fast-path**

- With `arp-scavenge` enabled, the resolver now queues known host routes and `fallback-default` before discovery and serves neighbour requests and notifications throughout the sweep. All configured prefixes share the same pacing limit. [#490](https://github.com/unredacted/packetframe/pull/490)
- `route-source bgp` uses less memory while loading and replaying routes. Checking which address families the feed carries no longer scans a single-family table. [#487](https://github.com/unredacted/packetframe/pull/487)
- `packetframe run` skips the XDP trials that could bounce links during startup, including on generic and tc ports. Use `packetframe feasibility --config …` for per-interface XDP trials. [#492](https://github.com/unredacted/packetframe/pull/492)
- The `packetframe-fib` route mirror uses less memory for large routing tables, especially when many prefixes share the same next hops. Existing configurations and route ledgers carry over unchanged. [#495](https://github.com/unredacted/packetframe/pull/495)
- Fast-path uses less memory for the destination caches in `kernel-fib` mode and for the sample ring without `module flow-export`. You can still enable `fib-cache` on reload in `compare` and `packetframe-fib`. [#493](https://github.com/unredacted/packetframe/pull/493)
- BGP and BMP batch changes within each UPDATE. A fully confirmed replay skips the full FIB sweep and still retries outstanding repairs. Expired periodic replica requests no longer start a snapshot. [#496](https://github.com/unredacted/packetframe/pull/496)
- XDP and tc can skip allowlist trie lookups when an address family has zero or one prefix. No configuration change is needed. `packetframe vpp interfaces --per-thread` shows received packet counts by thread over the sample interval. [#499](https://github.com/unredacted/packetframe/pull/499)
- `packetframe-fib` validates saved route ledgers faster during warm starts. Existing ledgers and configurations carry over unchanged. [#507](https://github.com/unredacted/packetframe/pull/507)
- A route-ledger seed waiting for CPU can move to a quieter CPU within its existing control-plane placement. `route_ledger_seeded` reports chunk duration, CPU time and runnable wait where available, and how many times the seed moved. [#500](https://github.com/unredacted/packetframe/pull/500)
- Fast-path spends less time encoding route ledgers for standby replicas and clean stops. The ledger format and configuration are unchanged. [#513](https://github.com/unredacted/packetframe/pull/513)
- `packetframe-fib` installs multi-prefix BGP and BMP updates faster on kernels that support batched writes. Single-prefix updates still apply immediately. [#510](https://github.com/unredacted/packetframe/pull/510)

**flow-export**

- IPFIX spends less time looking up origin ASes for IPv6 flows, especially when routes use few prefix lengths. No configuration change is needed. [#508](https://github.com/unredacted/packetframe/pull/508)
- IPFIX uses less temporary memory when the sampling rate changes or the exporter stops. The half-second shutdown send window is unchanged. [#488](https://github.com/unredacted/packetframe/pull/488)
- When a route source supplies origin AS numbers, IPFIX spends less time exporting flows to multiple privacy profiles. Each profile gets the same origin AS numbers for a flow and keeps its own address privacy rules. [#504](https://github.com/unredacted/packetframe/pull/504)

**neigh-snoop**

- Route-server coverage uses less memory and spends less time in the capture engine when many received prefixes share a next hop. Coverage counts and configuration stay the same. [#485](https://github.com/unredacted/packetframe/pull/485)
- Lowering `table-max` on reload takes less time when many neighbours must be evicted. The least recently seen entries are still evicted first. [#506](https://github.com/unredacted/packetframe/pull/506)

**vpp-offload**

- Checking unchanged routes that share next hops takes less CPU, and a fresh route load uses less temporary memory. No configuration changes are needed. [#494](https://github.com/unredacted/packetframe/pull/494)
- PacketFrame uses less CPU to install or replace VPP routes when many prefixes share the same next hops. No configuration changes are needed. [#511](https://github.com/unredacted/packetframe/pull/511)
- VPP route checks keep reusing previously resolved paths when a batch reaches 256 distinct next-hop lists. [#503](https://github.com/unredacted/packetframe/pull/503)
- Full-table VPP verification now uses temporary memory proportional to the number of probes and checks the same routes in the same order for a given ledger and seed. [#486](https://github.com/unredacted/packetframe/pull/486)
- IPv4 updates refused by VPP and routes waiting for an interface index no longer block unrelated updates. They stay pending until resolved, and retries alone no longer extend the resync deadline. [#497](https://github.com/unredacted/packetframe/pull/497)
- PacketFrame now drains bursts from the VPP route feed without waiting for the next idle poll between full batches, even when the routes are already up to date. [#489](https://github.com/unredacted/packetframe/pull/489)
- PacketFrame updates the VPP route ledger faster when loading, replacing or restoring routes. Existing configurations and saved ledgers carry over unchanged. [#514](https://github.com/unredacted/packetframe/pull/514)
- The fast-path programmer can now publish route updates and withdrawals while VPP rechecks a large table after a next-hop or local subnet change. [#498](https://github.com/unredacted/packetframe/pull/498)
- While steered, PacketFrame now replaces VPP when the NIC has disabled one of its send queues or when VPP's buffer pool is nearly empty (under 5% free for 20 s), the same way it does for a stuck send queue. A send queue whose driver count has gone below zero is reported once per VPP (`vpp_tx_count_negative`), because a burst can then overfill it; replace VPP at a quiet time with `packetframe vpp restart`. [#517](https://github.com/unredacted/packetframe/pull/517)
- PacketFrame takes less time to recheck large route feeds during VPP resyncs. [#516](https://github.com/unredacted/packetframe/pull/516)
- When withdrawals free space in a full IPv4 or IPv6 table, PacketFrame retries only as many withheld routes as that family can fit. [#491](https://github.com/unredacted/packetframe/pull/491)
- When adopting a running VPP from a route dump, PacketFrame skips rewriting routes whose complete paths already match and checks sampled paths again before steering. [#501](https://github.com/unredacted/packetframe/pull/501)
- Pending VPP route updates and retries use less memory, especially when many prefixes share the same next hops. No configuration changes are needed. [#515](https://github.com/unredacted/packetframe/pull/515)
- Full-table VPP resyncs use less temporary memory and pause incoming route updates for less time during the route feed walk. Existing configurations and route ledgers carry over unchanged. [#509](https://github.com/unredacted/packetframe/pull/509)
- VPP route resyncs run faster and use less temporary memory, especially on smaller routing tables. No configuration changes are needed. [#505](https://github.com/unredacted/packetframe/pull/505)
- PacketFrame now binds to VPP 26.10 build 39, vpp-unifi's labelled hotfix of stable/2610 at 69027bb09, which stops the octeon driver overfilling a send queue until the NIC disables it. The VPP sampler plugin is built against that build and only loads on it, so install it together with this release. [#519](https://github.com/unredacted/packetframe/pull/519)

### Known limitations

- The disabled-send-queue check reads VPP's stderr: the file the daemon gave a VPP it started, or a VPP adopted from an earlier daemon's file through its fd 2. A VPP whose stderr goes elsewhere is judged by the buffer pool and the full-queue check alone.
- A send queue whose driver count is below zero is reported (`vpp_tx_count_negative`), not acted on. Build 39 stops the count drifting; on another VPP build, replace VPP at a quiet time with `packetframe vpp restart`.
- Build 39's hotfix is meant for upstream VPP. Until a VPP release carries it, PacketFrame binds to the vpp-unifi hotfix build.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.7.0/packetframe_0.7.0_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.7.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.7.0_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 69027bb09 with vpp-unifi hotfix hf29c0339e, build 39).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.15...v0.7.0

## [0.6.15] - 2026-12-13

A release about NIC queues that stop passing traffic while everything else looks healthy. A steered VPP's port queues are now watched all the time, not only when a VPP is new, and a queue that stops draining gets VPP replaced, with its state written down first. A kernel receive queue that the NIC drops everything at is found, and taken out of the port's RSS spread until the port is re-opened. And a fresh VPP's attach no longer interleaves the kernel PF's own mailbox messages with VPP's port setup, which shared one NIC mailbox at the worst moment. Configs, route ledgers and the route-ledger replica format carry over unchanged.

### Upgrading from 0.6.14

1. Install the 0.6.15 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.14. VPP, its steering and its routes stay up.

- **Check `state-dir` permissions.** The queue-0 IRQ record and the new RSS record are trusted only if the daemon's own user wrote them, in a `state-dir` (and directories above it) that no other account can write. Otherwise queue-0 IRQ placement and the dead-queue RSS workaround are off for that daemon, and `detach` says why.
- **The daemon may now replace VPP by itself** when a steered port's queue stays stuck for 20 s, at most once every 15 min, as `packetframe vpp restart` would. The event log shows it as a `vpp_restart` with a request id starting `queues-`.
- **The daemon may now change a kernel port's RSS table** when one of its receive queues is dead (`dead-queue-avoid on`, the default): only the dead queues' entries move, the old table is recorded under `state-dir` first, and it is put back once the port is re-opened, or on `packetframe detach` (with a warning naming queues still dead). `detach --keep-vpp` and restarts leave it in place.
- **A fresh VPP's ports hear only their own MAC until the whole attach pass is done**, typically a second or two, before the kernel PF kicks restore multicast and bridged receive. An adopted VPP is unchanged.
- **Rolling back** to 0.6.14: remove any `dead-queue-avoid` line first, since 0.6.14 refuses the directive. An RSS table this release changed stays changed under 0.6.14; once the port has been re-opened, put it back with `ethtool -X <port> default` (add `xfrm none` if `ethtool` answers `Invalid argument`). Do not roll back to 0.6.12.

### Changes

**vpp-offload**

- A steered VPP's port queues are read every 10 s, not only at verify. A queue faulty at every scan for 20 s (a send queue full and not draining, or a receive pool at limit 0) makes the `ports` row and overall health Unhealthy with `PORT QUEUES STUCK`, and the daemon replaces VPP as `packetframe vpp restart` would, at most once every 15 min. Before that restart it writes the stuck queue's state, as VPP and the kernel's RVU debugfs see it, to `queues-<unix seconds>.txt` in the diagnostics directory. [#483](https://github.com/unredacted/packetframe/pull/483)
- A steered port's kernel receive queues are checked every 10 s for one that takes no frames while the NIC drops every frame RSS hashes to it, confirmed from the NIC's own per-queue drop count in the RVU debugfs. A queue dead for a minute sets `packetframe_vpp_kernel_rx_queues_dead`, records a `kernel_queue_dead` event, and is taken out of the port's RSS table (only its entries move; the old table is recorded first). The `kernel-path` row reads Degraded, `KERNEL QUEUES WORKED AROUND`, through unsteer and restarts until a port re-open repairs the queue; the table is then put back, as on `detach`, never over a table changed since. `dead-queue-avoid off` leaves the table alone. [#483](https://github.com/unredacted/packetframe/pull/483)
- The queue-0 IRQ placement record (`vpp-queue0-irqs.json`) is read only if the daemon's own user wrote it, in a `state-dir` no other account can write, and each entry names an interface and a CPU list; otherwise placement is off for that daemon and `detach` says why. [#483](https://github.com/unredacted/packetframe/pull/483)
- A fresh VPP's attach no longer kicks each port's kernel PF (the allmulti toggle that restores its receive) while later ports are still opening: VPP sets up every port's buffer pools through the first port's PF, and a PF message in the middle of that shares the NIC mailbox with it. The kicks run once the whole pass is done, and after a step slow enough to be a timed-out mailbox message they wait up to 7 s more for the kernel's relay of it to end. A `pf_mailbox_held` event records each hold. Ports of a fresh VPP stay deaf to frames not addressed to their own MAC until the pass ends, typically a second or two; an adopted VPP's ports are still kicked one by one. [#484](https://github.com/unredacted/packetframe/pull/484)

### Known limitations

- The dead receive queue check and the RSS workaround read the RVU admin function's debugfs, so they work on OcteonTX2 RVU NICs only, and only on steered ports. Elsewhere nothing is judged.
- The RSS table is put back after a port re-open because the re-open resets the queue's NIC drop count. Where it does not, the table stays changed and the row Degraded until `packetframe detach` or a reboot; nothing is lost.
- The stuck-queue report's kernel half (RVU debugfs, kernel log) needs a debugfs mount and read access to `/dev/kmsg`; without them the report holds VPP's view alone.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.15/packetframe_0.6.15_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.15/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.15_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.14...v0.6.15

## [0.6.14] - 2026-12-08

A point release on 0.6.13 for HA route-ledger replicas. A primary no longer pushes its table to the standby while its route source is still delivering it, so a restart under a full table cannot replace the standby's whole attested replica with the part loaded so far. Configs, route ledgers and the replica format carry over unchanged, and a 0.6.13 standby accepts a 0.6.14 primary's pushes and the other way round.

### Upgrading from 0.6.13

1. Install the 0.6.14 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.13. VPP, its steering and its routes stay up.

- **The first push after a start now waits for the route source's End-of-RIB.** Until then the `route-ledger-replica` row reads `nothing to push (route source still loading its table)`, and the standby keeps the replica it has.
- **Rolling back** to 0.6.13 needs no config change. Do not roll back to 0.6.12.

### Changes

**fast-path**

- A `route-ledger-replica push` box pushes nothing while its route source is still delivering its table: from the start, and after the session drops and comes back, until that session's End-of-RIB. A stop in that window pushes nothing either. Before, a primary restarting under a full table pushed the part loaded so far, unattested, and the standby kept it in place of the whole attested replica until the next push. The status row reads `nothing to push (route source still loading its table)` meanwhile. [#481](https://github.com/unredacted/packetframe/pull/481)
- The replica listener records each push in its status before it answers the primary, so a status read once the push has returned shows that push. [#481](https://github.com/unredacted/packetframe/pull/481)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.14/packetframe_0.6.14_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.14/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.14_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.13...v0.6.14

## [0.6.13] - 2026-12-07

A fix release for 0.6.12. Its new send-queue check read a healthy OCTEON port's wrapped queue count as a full queue, failed verify and restarted a working VPP, including one adopted at a `--keep-vpp` start. Anyone on 0.6.12 should upgrade; 0.6.11 users should skip 0.6.12 and come straight here. Configs and route ledgers carry over unchanged.

### Upgrading from 0.6.11 or 0.6.12

1. Install the 0.6.13 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`. VPP, its steering and its routes stay up, and the adopted VPP is kept.

- **From 0.6.11**, everything in the 0.6.12 notes below applies: the NIC mailbox interrupts move at step 2, and verify reads `show device debug`.
- **Rolling back** to 0.6.11 needs no config change. Do not roll back to 0.6.12.

### Changes

**vpp-offload**

- Verify's send-queue check counts a queue as full only when `n_enq` equals the queue size. On OCTEON the driver's count can run below zero on a healthy port and prints as a number near 2^32, which 0.6.12 read as a full queue: verify failed and a healthy VPP was restarted, including the one adopted at a `--keep-vpp` start. [#478](https://github.com/unredacted/packetframe/pull/478)

**fast-path**

- The route-ledger replica's HMAC is built on hmac 0.13 and sha2 0.11. The tag is the same HMAC-SHA256 as before, now pinned by a known-answer test, so a primary and a standby on different releases still accept each other's pushes. [#479](https://github.com/unredacted/packetframe/pull/479)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.13/packetframe_0.6.13_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.13/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.13_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.12...v0.6.13

## [0.6.12] - 2026-12-07

A point release on 0.6.11 for VPP on RVU (OCTEON) NICs. The NIC mailbox interrupts now sit on VPP's main core instead of cpu0, and verify refuses to steer into a port whose queues cannot pass traffic, starting a fresh VPP instead. A 0.6.11 config and route ledger carry over unchanged, and there is nothing to configure.

### Upgrading from 0.6.11

1. Install the 0.6.12 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.11. VPP, its steering and its routes stay up.

- **The mailbox interrupts move at step 2.** When the adopted VPP's `vpp_main` thread is pinned to the main core the daemon derives, the mailbox, FLR and ME interrupts are pinned there; otherwise they are only kept off VPP's cores, and the next fresh VPP gets them on its main core.
- **Verify runs one more VPP CLI read**, `show device debug`, and a second 250 ms later only when a send queue reads full. A VPP that refuses the command is treated as having no queue faults.
- **A port whose queues are dead now fails verify and restarts VPP** with the usual backoff, instead of being steered into. The verify summary reads `PORT QUEUES DEAD` and names the port and queue.
- **Rolling back to 0.6.11** needs no config change. Its IRQ guard moves the ports' mailbox interrupts off VPP's cores again.

### Changes

**vpp-offload**

- On RVU (OCTEON) NICs, the NIC mailbox, FLR and ME interrupts are pinned onto VPP's main core before VPP opens its VFs, and kept there by the IRQ guard, instead of sharing cpu0 with every port's queue-0 IRQ. A mailbox starved while a fresh VPP loads can fail a port's buffer-pool setup, and VPP then brings the port up dead. The guard's `nic_irqs_moved` event gains `mailbox_irqs`. [#473](https://github.com/unredacted/packetframe/pull/473)
- Verify reads every port's queues (`show device debug`) and fails restart-worthy on a receive queue whose buffer pool never initialised (aura limit 0) or a send queue stuck full on two readings, so a port that is up and routed but passes nothing is no longer steered into: a fresh VPP is started instead. [#473](https://github.com/unredacted/packetframe/pull/473)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.12/packetframe_0.6.12_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.12/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.12_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.11...v0.6.12

## [0.6.11] - 2026-12-07

A point release on 0.6.10 for balancing transits over BGP ADD-PATH. ADD-PATH from `route-source bgp` is now decoded per address family, and the new `ecmp-max-local-pref <n>` limits ECMP to the local-pref tiers at or below `n`, so transits at one local-pref share traffic while exchange peers above them stay preferred and install one path each. A 0.6.10 config and route ledger carry over unchanged, and the new directive is off unless configured.

### Upgrading from 0.6.10

1. Install the 0.6.11 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.10. VPP, its steering and its routes stay up.

- **The `received peer OPEN` log line drops `add_path_in_effect`**: it reports `add_path_v4` and `add_path_v6`. Anything that matches the old field needs the new ones.
- **`ecmp-max-local-pref` is restart-only.** Adding, changing or removing it takes effect at the next restart (step 2); a reload that changes it is refused by name and changes nothing. The restart recomputes every prefix from the route ledger.
- **The routing daemon must send ADD-PATH in both address families or neither.** FRR 10.1 advertises ADD-PATH send for every family once one family has an `addpath-tx-*` mode, and then sends the other family with path id 0 and no replacement when its best path changes. Configure `addpath-tx-bestpath-per-AS` or `addpath-tx-all-paths` on both IPv4 and IPv6 unicast; avoid `addpath-tx-best-selected` on FRR 10.1 (its withdrawals carry the wrong path ids).
- **Rolling back to 0.6.10** needs no config change unless the config has `ecmp-max-local-pref`: 0.6.10 refuses an unknown directive, so remove the line first. 0.6.10 decodes ADD-PATH only when both address families negotiated it.

### Changes

**fast-path**

- Over `route-source bgp`, ADD-PATH is decoded per address family, as RFC 7911 negotiates it. A peer that sends ADD-PATH for IPv4 only (or IPv6 only) now has that family's announcements and withdrawals read with their path ids and the other family's without; before, both were read without, which left that family's path ids to the parser's guess and misread any of 2^24 or more. The `received peer OPEN` log line drops `add_path_in_effect` and keeps `add_path_v4` and `add_path_v6`. [#471](https://github.com/unredacted/packetframe/pull/471)
- New `ecmp-max-local-pref <n>` (default off, restart-only): a prefix whose top LOCAL_PREF tier is above `n` installs one next hop, the tier's lowest address, instead of an ECMP group, while tiers at or below `n` keep ECMP across the tier. It keeps exchange-member ties from exhausting the ECMP pool when transits are balanced over ADD-PATH; vpp-offload programs the same paths. [#470](https://github.com/unredacted/packetframe/pull/470)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.11/packetframe_0.6.11_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.11/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.11_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.10...v0.6.11

## [0.6.10] - 2026-12-05

A point release on 0.6.9 for HA standbys. A passive standby runs its primary's config on a different kernel bridge: its trunks sit outside the bridge, carry no VLAN and receive only their own MAC until it takes over. vpp-offload now starts and keeps VPP up in that state, and follows the takeover as the bridge fills in, without a restart. A 0.6.9 config and route ledger carry over unchanged.

### Upgrading from 0.6.9

1. Install the 0.6.10 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.9. VPP, its steering and its routes stay up.

- **A steering port is planned again when its kernel bridge changes under it** (it joins or leaves the bridge, or its VLANs or receive MACs move), with the new event `port_reshaped`. On a primary this follows a bridge re-provisioned under a running daemon, which 0.6.9 kept steering with its start-time plan.
- **The sampler plugin is built against the same VPP as 0.6.9's** (26.10 at stable/2610 18220f248).
- **Rolling back to 0.6.9** needs no config change.

### Changes

**vpp-offload**

- An HA standby keeps VPP up while passive and follows the takeover without a restart. A `v6-divert` VLAN its trunk does not carry yet waits, out of the plan, instead of refusing vpp-offload's start. A steering port whose bridge membership, VLANs or receive MACs change is planned again once VPP holds what the plan diverts (event `port_reshaped`). Its VF accepts the bridge's MAC from the next placement pass. A VPP refusal while following the bridge is retried instead of tearing VPP down mid-load. A flooding neighbour no longer holds a dark trunk in use while its bridge domain has a live member. [#468](https://github.com/unredacted/packetframe/pull/468)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.10/packetframe_0.6.10_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.10/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.10_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.9...v0.6.10

## [0.6.9] - 2026-12-05

A point release on 0.6.8 for HA standbys. A `local-route` on a `vlans all` port whose VLAN the port does not carry yet, as on a standby whose trunks stay outside the bridge until it takes over, now waits for the VLAN instead of failing VPP's start, so a standby keeps VPP up while passive and installs the route when the takeover brings the VLAN. A 0.6.8 config and route ledger carry over unchanged.

### Upgrading from 0.6.8

1. Install the 0.6.9 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, as for 0.6.8. VPP, its steering and its routes stay up.

- **The VPP sampler plugin is built against the same VPP as 0.6.8's** (26.10 at stable/2610 18220f248), so a VPP that loads 0.6.8's plugin loads this one.
- **Rolling back to 0.6.8** needs no config change. On 0.6.8, a `local-route` waiting for its VLAN fails VPP's start again until the port carries it.

### Changes

**vpp-offload**

- A `local-route` on a `vlans all` port that does not carry its VLAN at attach, as on an HA standby whose trunks sit outside the bridge until it takes over, no longer fails the attach and restarts VPP every 30 s. The route waits, is named on the `ports` row, holds the first steer, and goes in at the VLAN refresh that brings the VLAN, without a restart. [#466](https://github.com/unredacted/packetframe/pull/466)

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.9/packetframe_0.6.9_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.9/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.9_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.8...v0.6.9

## [0.6.8] - 2026-12-05

A point release on 0.6.7, about the first minutes after a reboot or a failover. An HA standby can now hold a recent copy of its primary's route ledger, pushed every few minutes over an authenticated connection, and seed from it the moment its route source connects, instead of loading the table cold. Routes through exchange members not heard from yet no longer hold a fresh VPP's first steer, and a member port that is administratively down no longer fails vpp-offload's start. Link-local destinations go to the kernel before the FIB. A 0.6.7 config and route ledger carry over unchanged.

### Upgrading from 0.6.7

1. Install the 0.6.8 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.7. VPP, its steering and its routes stay up.

- **New default on exchange LANs: `unresolvable-ix withhold`.** Where a neigh-snoop `ix-mode` bridge declares a v4 `prefix`, an unresolvable IPv4 route whose every next hop is a member not heard from yet waits out of VPP while VPP holds a default route, and its steered traffic follows that default until the member is heard. Set `unresolvable-ix block` for 0.6.7's behaviour. Without an `ix-mode` bridge nothing changes. [#456](https://github.com/unredacted/packetframe/pull/456)
- **The VPP sampler plugin needs the VPP 26.10 build at stable/2610 18220f248** (`26.10.0-24~g18220f248~b33`). The plugin in the arm64 .deb and tarball is built against that build's headers, and a VPP built from any other commit, an earlier 26.10 one included, leaves it inactive (VPP still starts). Only flow export uses it. [#463](https://github.com/unredacted/packetframe/pull/463)
- **A `route-ledger-replica` key must sit where only root can change it:** the file mode 0600 and owned by root, and every directory above it not writable by group or others. On a system where `/etc` is group-writable, keep the key elsewhere. [#458](https://github.com/unredacted/packetframe/pull/458)
- **Rolling back to 0.6.7:** remove `route-ledger-replica`, `unresolvable-ix` and `rearm-failed` lines first; 0.6.7 refuses them.

### Highlights

- **An HA standby takes over with its primary's table.** With `route-ledger-replica`, the box with a table pushes its route ledger to the standby every few minutes and at a clean stop, authenticated with HMAC-SHA256. The standby keeps the newest push that passes every seed check, and seeds from it when its route source first connects, so its fast path forwards on the table at once and an attested replica opens a fresh VPP's seeded door. Off by default. [#458](https://github.com/unredacted/packetframe/pull/458)
- **Exchange members not heard from yet no longer hold the first steer.** Their routes wait out of VPP while it holds a default route, and join when the member is heard. [#456](https://github.com/unredacted/packetframe/pull/456) neigh-snoop can also put a learned MAC back after the kernel fails it on an exchange LAN (`rearm-failed`, opt-in). [#457](https://github.com/unredacted/packetframe/pull/457)
- **An admin-down member port no longer fails vpp-offload's start.** It waits, and joins steering without a restart when it comes up. [#459](https://github.com/unredacted/packetframe/pull/459)
- **Link-local destinations go to the kernel before the FIB**, so replies on a VTI's or an HA link's link-local subnet no longer leave through a WAN port. [#462](https://github.com/unredacted/packetframe/pull/462)

### Changes

**fast-path**

- Under `integrity-authority frr`, the `fib-integrity` row reads `upstreams loading: …; a steer waits unless a fresh VPP takes the seeded door` when upstreams still loading is the authority's only objection, instead of `DISQUALIFIED: …; a steer would be refused`. A fresh VPP over a whole route-ledger seed steers through that state, so the old row predicted a refusal that does not happen. Every other disqualification reads as before. [#455](https://github.com/unredacted/packetframe/pull/455)
- New `route-ledger-replica` (default off) for an HA pair: the box with a table pushes its route ledger to the standby every `every` seconds (default 300) and at a clean stop, authenticated with HMAC-SHA256 under a shared key, and the standby keeps the newest push that passes every seed check. When its route source first connects to an empty mirror, the standby seeds from that replica as a start seeds from its own ledger, so it forwards on the table at once and an attested replica opens a fresh VPP's seeded door. A new `route-ledger-replica` status row, events `route_ledger_replica_push`, `route_ledger_replica_receive` and `route_ledger_replica_adoption`, and `route_ledger_seeded` adds `origin`. [#458](https://github.com/unredacted/packetframe/pull/458)
- A frame to a link-local destination (169.254.0.0/16, fe80::/10) goes to the kernel before the FIB lookup, in both datapaths and forwarding modes, and counts as the new `pass_link_local`. No route source carries link-local, so under `packetframe-fib` a reply to an address on a VTI's or an HA link's link-local subnet matched only the default route and left through a WAN port. A `block-prefix` covering one still drops it. `packetframe fib lookup` notes when the address it was given is link-local. [#462](https://github.com/unredacted/packetframe/pull/462)

**vpp-offload**

- With `steer-inbound-first on`, the `steering` row reads as steered once the full verify's steer is in, instead of keeping the early steer's `inbound-first: IPv4 by destination steered on …` after every port had steered. [#453](https://github.com/unredacted/packetframe/pull/453)
- A keep-VPP restart no longer leaves a member port's kernel side deaf while the attach finishes. Re-asserting an adopted port's state disables the NIC's default receive entries for that port just as a fresh port start does, and the rx-mode kick that restores them ran only after every port and the IPv6 hand-back were set up, over a second on a bridge member. Each reused port is now kicked as soon as its state is re-asserted, as a fresh port already was. [#454](https://github.com/unredacted/packetframe/pull/454)
- An unresolvable IPv4 route whose every next hop is an exchange member not heard from yet (inside a v4 `prefix` of a neigh-snoop `ix-mode` bridge) no longer fails verify or holds a first steer while VPP holds a default route: it waits out of VPP, its steered traffic follows the default route, and it joins VPP when the member is heard. `packetframe status` and `packetframe_vpp_routes{state="ix_waiting"}` count these routes; `unresolvable-ix block` restores the hold. [#456](https://github.com/unredacted/packetframe/pull/456)
- A member port that is administratively down no longer fails vpp-offload's start. The NIC's driver refuses every ntuple operation on a down port, which used to fail the whole start until the next restart. Such a port now gets its VF and VPP interface, while its rule table, `steer-capacity` and steering wait. When it comes up, steering is planned again with it, without a restart; a steer already wanted takes it in, and an unsteered box stays unsteered. When it goes down again, its rules stay recorded and steering leaves it alone. The `ports` row names waiting ports; new events `port_waiting` and `port_in_service`. [#459](https://github.com/unredacted/packetframe/pull/459)

**neigh-snoop**

- New `rearm-failed <N>s` (hot, off unless set; needs an `ix-mode` bridge): when the kernel fails a learned neighbour there, for example because its unicast probes went unanswered while the fabric ports were still settling after a boot, the learned MAC is put back as STALE if it was heard within N, at most six times per episode. It never transmits or replaces a MAC the kernel holds. A seed from the persisted table now only fills an absent or failed kernel row until the address is heard again. New `rearm_total` counters and `seed_total{outcome="replaced"}`. A peer that never answers keeps coming back to the `frr-gate` lists for about fifteen minutes; see the runbook. [#457](https://github.com/unredacted/packetframe/pull/457)

**flow-export**

- The VPP sampler plugin builds on upstream vpp-plugin-rs again, plus the one VPP 26.10 change upstream does not have yet, and so builds against VPP 26.10 only. Its build no longer notices a change of VPP headers: after installing another VPP, run `cargo clean` before rebuilding it. [#463](https://github.com/unredacted/packetframe/pull/463)

**Build and CI**

- Rust 1.100.1 [#461](https://github.com/unredacted/packetframe/pull/461); anyhow 1.0.105 and clap 4.6.10 [#460](https://github.com/unredacted/packetframe/pull/460).
- The vendored VPP API description (`SOURCE.json`) is re-taken from the VPP 26.10 build at stable/2610 18220f248, whose API files and `generated.rs` are unchanged, and CI finds a VPP release by the tag its manifest records, since every VPP build is now its own release. [#465](https://github.com/unredacted/packetframe/pull/465)

### Known limitations

- A standby adopts a replica only at its route source's first connect in a process, and only into an empty mirror. A second takeover in the same process loads as a reconnect does; a restart clears this.
- The replica is authenticated, not encrypted: it carries the routing table the box forwards on. The key is a shared secret on both boxes, re-read at every push, so rotating it needs no restart but pushes fail until both hold the new one.
- `unresolvable-ix withhold` sends steered traffic for a withheld prefix along VPP's default route until the member is heard, not along the kernel's path.
- A port that comes up after the start is planned into steering with every other port's state as it is then; steering on such a port has been exercised with routes but without traffic through it.
- `rearm-failed` never transmits: a member that never answers keeps returning to the `frr-gate` lists for about fifteen minutes. 0.6.7's other limitations still apply.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.8/packetframe_0.6.8_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.8/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.8_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin (VPP 26.10 at 18220f248).

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.7...v0.6.8

## [0.6.7] - 2026-11-30

A point release on 0.6.6, about how long a fresh VPP takes to carry traffic and what a restart costs. A fresh VPP's route load uses about half the CPU on PacketFrame's side, can no longer be starved off its cores, and asks the completeness authority as soon as VPP holds the table. Under `v6 on` it steers IPv4 without waiting for IPv6. With the new `steer-inbound-first`, it steers `direction dst` ports before the rest of the table is in. `packetframe vpp restart` swaps VPP without stopping PacketFrame, and a daemon that crashed or was killed comes back on systemd's next restart. A 0.6.6 config and route ledger carry over unchanged.

### Upgrading from 0.6.6

1. Install the 0.6.7 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.6. VPP, its steering and its routes stay up.

- **`detach` keeps the fast-path route ledger, `--all` included.** A script that relied on `detach --all` for a cold load must add `--drop-ledger`. [#435](https://github.com/unredacted/packetframe/pull/435), [#437](https://github.com/unredacted/packetframe/pull/437)
- **`detach --all` no longer removes the VFs.** They go back to `rvu_nicvf` and stay until the next reboot, and the next attach adopts them. Do not write `0` to `sriov_numvfs` by hand: removing a VF after VPP has run can panic the octeontx2 PF driver. [#446](https://github.com/unredacted/packetframe/pull/446)
- **Under `v6 on`, IPv4 steers before IPv6.** A fresh VPP steers IPv4 once its IPv4 table verifies, and a port's `v6-divert` half follows once IPv6 verifies on its own. Expect `IPv6 half held: <reason>` in the steering row meanwhile. [#443](https://github.com/unredacted/packetframe/pull/443)
- **A crashed or killed daemon is restarted without `detach`.** The start clears the gone daemon's pins and adopts the running VPP. A running daemon, a VPP the config cannot adopt, or a circuit-breaker trip flag still refuses the start. If you roll back to 0.6.6, run `detach --keep-vpp` before its first start, as before. [#449](https://github.com/unredacted/packetframe/pull/449)
- **`packetframe status` takes a one-second VPP sample** when VPP is running, so it returns about a second later. [#440](https://github.com/unredacted/packetframe/pull/440)
- **`attach-settle-time` waits only where it is needed:** between ports of one bridge, and after an attach that disturbed its link. Ports outside any bridge attach at once. [#441](https://github.com/unredacted/packetframe/pull/441)

### Highlights

- **A fresh VPP carries traffic sooner.**
  - The route sender's CPU is about halved, and it moves onto VPP's main core when it is starved. [#436](https://github.com/unredacted/packetframe/pull/436), [#447](https://github.com/unredacted/packetframe/pull/447)
  - The completeness authority is asked as soon as VPP holds the table. [#438](https://github.com/unredacted/packetframe/pull/438)
  - Under `v6 on`, IPv4 steers without waiting for IPv6. [#443](https://github.com/unredacted/packetframe/pull/443)
  - Optionally, `direction dst` ports steer before the rest of the table is in. [#442](https://github.com/unredacted/packetframe/pull/442)
  - The route-ledger seed writes in batches. [#441](https://github.com/unredacted/packetframe/pull/441)
  - Member ports' kernel side no longer goes deaf while later ports attach. [#451](https://github.com/unredacted/packetframe/pull/451)
- **`packetframe vpp restart`** installs a new VPP without stopping PacketFrame: steering comes off, the fast path keeps forwarding, and steering returns once the fresh VPP verifies. [#439](https://github.com/unredacted/packetframe/pull/439)
- **A crashed daemon comes back by itself** on systemd's next restart, adopting the running VPP. [#449](https://github.com/unredacted/packetframe/pull/449)
- **`packetframe vpp`** reads VPP's statistics without clearing anything, and answers while VPP is busy loading routes. [#440](https://github.com/unredacted/packetframe/pull/440)

### Changes

**fast-path**

- A start reaches a forwarding fast path with its full FIB sooner. `attach-settle-time` now holds an attach only where the link-bounce hazard is: between ports of one bridge, and after an attach that disturbed its link (a native attach, or a carrier change across it); ports outside any bridge attach at once, where before every attach after the first waited. The route-ledger seed writes each chunk's FIB entries in one batched update per family instead of one syscall per route, falling back to single writes on a kernel without batched LPM updates. [#441](https://github.com/unredacted/packetframe/pull/441)

**vpp-offload**

- A fresh VPP's route load no longer stalls when every core outside VPP's is busy. While the core fence holds, the daemon's thread that sends VPP its routes moves onto VPP's main core once it waits longer for a CPU than VPP's main thread runs, and gets its own CPUs back when the fence is released; a `CPUAffinity=` without that core keeps it where it is. `fresh_hold_released` says whether and when it moved (`sender_core`, `sender_moved_ms`) and how much of `load_ms` waited on the route source rather than loading (`source_wait_ms`); `cores_released` adds `sender_restored`. [#436](https://github.com/unredacted/packetframe/pull/436)
- New `steer-inbound-first on` (default `off`): a fresh VPP sends the routes overlapping the allowlist first, and a port steered `direction dst` steers as soon as VPP holds every route its traffic can match and a subset verify agrees, while the rest of the table loads. Only a steer already wanted (`steer-at-start`, or one carried over a crash) is taken early, and only the port's IPv4 destination rules; `src` and `both` ports and every `v6-divert` wait for the full verify, which still runs. New events `inbound_first_ready`, `inbound_first_steered`, `inbound_first_held` and `inbound_first_verified`; the `steering` and `fib-synced` rows say what it waits for or how far into the load it steered. [#442](https://github.com/unredacted/packetframe/pull/442)
- A fresh VPP's route load costs the daemon's sending thread about half the CPU it did, and a third where that thread shares VPP's main core, which shortens the load there: it writes VPP's route requests a window at a time, reads every reply already waiting at once, and sleeps briefly between reads while enough is in flight instead of waking once a route. `fresh_hold_released` adds `drain_ms` and `api_wait_ms`, the time spent sending the table and blocked on VPP's replies. [#447](https://github.com/unredacted/packetframe/pull/447)
- A fresh VPP's hold on verify no longer waits out the completeness authority's interval once VPP has the whole table: it asks the FRR authority for a check then, again whenever the mirror has changed since, at most every 10 s, and `fresh_hold_released` counts the asks (`authority_asked`). [#438](https://github.com/unredacted/packetframe/pull/438)
- **Behaviour change under `v6 on`:** a fresh VPP verifies and steers IPv4 once its IPv4 table is in, instead of after IPv6 too. Where a port carries `v6-divert`, the IPv6 half of steering stays out of the NIC until the IPv6 table is in and passes its own verify, then goes in by itself; IPv6 routes known to be missing (unresolvable, withheld, refused) hold it for at most 10 minutes, and failed IPv6 probes hold it until VPP restarts. The steering row reads `IPv6 half held: <reason>` meanwhile. New events: `v6_half_held`, `v6_table_ready`, `v6_table_failed` and `v6_half_steered` (`gap_ms`); `fresh_hold_released` adds `v6_owed`, and the core fence stays up until the IPv6 table is in. [#443](https://github.com/unredacted/packetframe/pull/443)
- `detach --all` and a failed attach no longer remove the VFs. Removing a VF after VPP has run can panic the octeontx2 PF driver (an oops in `otx2_vf_link_event_task`), so each VF goes back to `rvu_nicvf` and stays until the next reboot, and the next attach adopts it. Do not remove them by hand. [#446](https://github.com/unredacted/packetframe/pull/446)
- A fresh VPP no longer leaves a member port's kernel side deaf while the later ports attach. Bringing a VF up disables the NIC's default receive entries for its port, so until the rx-mode kick the kernel port receives only frames addressed to its own MAC: no multicast on any member, and nothing at all on a bridge member. The kick now runs for each port as soon as its VF has settled, before the next port attaches, and again for every member once the attach is done; before, it ran only at the end, about a second per fresh VPP. [#451](https://github.com/unredacted/packetframe/pull/451)

**CLI and operations**

- `packetframe vpp` reads the statistics of the VPP vpp-offload runs without clearing or changing anything: `summary` (the default), `interfaces`, `errors`, `runtime`, `buffers`, `memory`, `fib` and `mss-clamp`, with rates from two reads `--interval` apart and `--json` for scripts. Interfaces, errors, buffers and heaps come from VPP's stats segment, so they answer while VPP's main thread is busy loading routes. `packetframe status` adds the summary when VPP is running, which takes a one-second sample. [#440](https://github.com/unredacted/packetframe/pull/440)
- `packetframe vpp restart` replaces the running VPP with a fresh process while the daemon keeps running, so a new VPP package can be installed without stopping PacketFrame: steering comes off first, the fast path, route mirror and route source stay up, the binary on disk is started and loaded from the mirror, and steering returns once it verifies. It is refused with nothing changed when the installed package's API files disagree with PacketFrame's or the NIC refuses the unsteer; each step is a `vpp_restart` event. Needs a daemon of this version. [#439](https://github.com/unredacted/packetframe/pull/439)
- A daemon that crashed or was killed comes back on systemd's next restart: a start that finds a gone daemon's pins clears them as `packetframe detach --keep-vpp` would and attaches afresh, adopting the running VPP, where before every start refused them until someone ran `detach` by hand. A running daemon, a VPP this config cannot adopt, or a circuit-breaker trip flag still refuses the start; the `detach` event carries `trigger: start`. [#449](https://github.com/unredacted/packetframe/pull/449)
- `packetframe detach` keeps the fast-path route ledger, `--all` included, so the start after `detach --all` (changing VPP's version, a recovery) seeds its route table instead of loading it cold. That start still refuses a ledger that is past `max-age`, from another route source or forwarding mode, damaged, or not root's own. `detach --drop-ledger` removes it for a cold load (refused with `--keep-vpp` while a VPP is on record, since that VPP keeps its routes), and the `detach` event's `route_ledger` field says what happened to it. VPP's route ledger is unchanged: `--all` still removes it. [#435](https://github.com/unredacted/packetframe/pull/435), [#437](https://github.com/unredacted/packetframe/pull/437)

**Build and CI**

- The vendored VPP API description (`SOURCE.json`) is re-taken from the republished VPP 26.10 build ([#444](https://github.com/unredacted/packetframe/pull/444)). The VPP restart tests run without the source tree ([#448](https://github.com/unredacted/packetframe/pull/448)). The local-prefix netns tests wait for the resolver instead of a timer, which removes a flake ([#450](https://github.com/unredacted/packetframe/pull/450)).

### Known limitations

- `steer-inbound-first` takes only `direction dst` ports early, and only their IPv4 rules; `src` and `both` ports and every `v6-divert` still wait for the full verify. It is off by default.
- Bringing a VF up still leaves its port's kernel side deaf, to everything but its own MAC, from the VF's port start until its rx-mode kick: a few milliseconds, up to about 0.1 s on a slow port. This is the NIC's admin function, and the kick is the workaround.
- VFs that `detach --all` left bound stay until the next reboot.
- A member port with no carrier whose VF VPP holds has its default receive entries disabled for under a second, every several seconds, by the NIC's admin function. Only that port is affected.
- `mss-clamp vlan` has now been checked with traffic through a NIC into VPP. 0.6.6's other limitations still apply.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.7/packetframe_0.6.7_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.7/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.7_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.6...v0.6.7

## [0.6.6] - 2026-11-28

A point release on 0.6.5. VPP can now clamp TCP MSS itself, per VLAN, so a trunk whose hosts need a clamp can be steered; a steer that would bypass a fast-path clamp is refused instead of silently dropping it. `packetframe status` names the connected prefixes that make flows one-way under `packetframe-fib`, and every module health row is one short line. The completeness authority works on small tables, `detach --all` finds VPP under a non-default `state-dir`, and neigh-snoop's FRR gate keeps working while mgmtd's datastore is locked. A 0.6.5 config and route ledger carry over unchanged, except in the cases listed under Upgrading.

### Upgrading from 0.6.5

1. Install the 0.6.6 package or tarball, then `systemctl daemon-reload`. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.5.

- **A fast-path `mss-clamp` on traffic a port steers into VPP** is now refused at start and at reload, naming the clamp and the port. Before 0.6.6 the clamp silently stopped applying to that traffic. Before upgrading, check that each clamp's traffic stays on the kernel path (a `steer-exempt` for traffic to the prefix, `steer off` or another `direction`), or add `mss-clamp vlan <vid> ip4 <mss>` for its VLAN. The check is skipped while `dry-run on`. [#430](https://github.com/unredacted/packetframe/pull/430)

- **Automation that reads `packetframe status` or `module-health.json` row messages:** every message is new wording. Key on row names and states, which are unchanged. The `route-ledger` row keeps `seeded <N> IPv4 + <M> IPv6`, `; applying`, `GC removed <N>` (the word `the` before it is gone) and `not used at this start`; with the ledger off it now reads `not used at this start (route-ledger off)`. [#433](https://github.com/unredacted/packetframe/pull/433)

- **`fib-integrity` counts** change: the mirror side now counts only the prefixes the route source delivered, without `local-prefix` host routes or the `fallback-default`. A box that set `integrity-authority none` only because a small table read as `AuthorityMismatch` can go back to its authority. [#427](https://github.com/unredacted/packetframe/pull/427)

- **A new `one-way-fast-path` row** may read Degraded after the upgrade. It reports a condition that already existed: a connected prefix with no `local-prefix` whose flows to an allowlisted `local-prefix` reach the kernel one way only. Add the `local-prefix ... via <iface>` line it names, then restart. [#432](https://github.com/unredacted/packetframe/pull/432)

- **neigh-snoop's FRR gate** now writes to bgpd alone, so zebra's copies of the gate prefix-lists are no longer updated. Nothing in the gate reads them. [#424](https://github.com/unredacted/packetframe/pull/424)

### Highlights

- **TCP MSS clamping in VPP.** `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]` clamps SYNs and SYN-ACKs both ways on a VLAN's L3 interface in VPP, using VPP's `mss_clamp` plugin. A fast-path clamp on a prefix inside a `local-route` on that VLAN then counts as covered, so its trunk can steer. It is hot-reloadable, and it survives a `--keep-vpp` restart. [#430](https://github.com/unredacted/packetframe/pull/430), [#431](https://github.com/unredacted/packetframe/pull/431)
- **One-way fast paths reported.** A connected prefix that would split a flow between the fast path and the kernel is named in `packetframe status`, a WARN and a gauge, with the line that fixes it. [#432](https://github.com/unredacted/packetframe/pull/432)
- **Short status.** Each module health row is one line: the facts and, when it is not healthy, what is wrong and the fix. [#433](https://github.com/unredacted/packetframe/pull/433)

### Changes

**fast-path**

- The completeness authority (`birdc` or `frr`) compares its count against the prefixes a route source delivered, not the whole mirror. The `local-prefix` host routes and the `fallback-default` no longer count, so a small table no longer reads as `AuthorityMismatch`. vpp-offload's gate takes the fallback default off its own count too. [#427](https://github.com/unredacted/packetframe/pull/427)
- Under `packetframe-fib`, a connected prefix the feed delivers with next hop `0.0.0.0` or the router's own address, with no `local-prefix`, makes its flows to an allowlisted `local-prefix` one-way: the replies reach the kernel alone and conntrack drops them as INVALID. Such prefixes are now named in a `one-way-fast-path` status row, a WARN and `packetframe_fib_one_way_routes`, with the `local-prefix ... via <iface>` line that fixes each. The warning for a `local-prefix` with no allow entry no longer says its host routes are never used: they serve flows whose other end is allowlisted, which a reply-only `local-prefix` is for. [#432](https://github.com/unredacted/packetframe/pull/432)

**vpp-offload**

- A steer that would carry traffic a fast-path `mss-clamp` covers through VPP, which does not apply it, is refused at start and at reload, naming the clamp and the port. Before, the clamp silently stopped applying to steered traffic. [#430](https://github.com/unredacted/packetframe/pull/430)
- `mss-clamp vlan <vid> [ip4 <mss>] [ip6 <mss>]` clamps TCP MSS in VPP, both directions on that VLAN's L3 interface, with VPP's `mss_clamp` plugin. A fast-path `mss-clamp` on a prefix inside a `local-route` on that VLAN then counts as covered, so its trunk can steer. Hot-reloadable; needs the plugin (fd.io's `vpp-plugin-core`). A first steer is held until the clamp is in place. One IPv4 value across all lines, because of a VPP 26.10 plugin bug. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.6/docs/runbooks/mss-clamp.md#clamping-in-vpp-mss-clamp-vlan), [design](https://github.com/unredacted/packetframe/blob/v0.6.6/docs/runbooks/vpp-mss-clamp-design.md), [#429](https://github.com/unredacted/packetframe/pull/429), [#431](https://github.com/unredacted/packetframe/pull/431))

**CLI and operations**

- `packetframe status` prints each module health row as one short line: the facts, and for a row that is not healthy, what is wrong and the fix. Row names and states are unchanged. A row's age is shown only when it is a minute old or more, as `45s`, `12m`, `37h` or `4d`. The `route-ledger` row keeps the wording automation reads (`seeded <N> IPv4 + <M> IPv6`, `; applying`, `GC removed <N>`, `not used at this start`); with the ledger off it now reads `not used at this start (route-ledger off)`. [#433](https://github.com/unredacted/packetframe/pull/433)
- `packetframe detach --all` with no `--config` reads the default config when there is one, so it finds VPP's state file in the configured `state-dir`. It used the built-in default directory and, on a box with another `state-dir`, left VPP running. It now also logs the state directory it read. [#428](https://github.com/unredacted/packetframe/pull/428)

**neigh-snoop**

- A bridge counts as up only when it also has carrier. When it loses carrier, the kernel flushes its neighbours. The learned table is now re-seeded when carrier comes back, not only after an admin bring-up, and a bridge that comes up before its link is no longer seeded into a flush. [#423](https://github.com/unredacted/packetframe/pull/423)
- The FRR next-hop gate talks to bgpd alone (`vtysh -d bgpd`). On FRR 10 with mgmtd running, a fanned-out prefix-list write went through mgmtd first and failed whenever mgmtd's candidate datastore was locked, so the gate lists stopped refilling. A failed vtysh call's error now includes what vtysh printed on stdout, where FRR reports command errors. [#424](https://github.com/unredacted/packetframe/pull/424)

**Build and CI**

- clap 4.6.9 and bytes 1.12.2 ([#426](https://github.com/unredacted/packetframe/pull/426)). A neigh-snoop test no longer flakes when the engine hears a burst in full ([#425](https://github.com/unredacted/packetframe/pull/425)). Release notes state what changed, never where it was tested ([#422](https://github.com/unredacted/packetframe/pull/422)).

### Known limitations

- `mss-clamp vlan` is not yet verified with traffic through a NIC into VPP.
- `mss-clamp vlan` takes one IPv4 value across all VLANs until the VPP builds PacketFrame supports carry the upstream fix for VPP 26.10's `mss_clamp` plugin.
- A `local-prefix` resolves only the hosts the kernel holds a neighbour entry for. A host with none still sends its replies to the kernel alone, so its flows to an allowlisted `local-prefix` stay one-way until the kernel learns it.
- The limitations listed for 0.6.5 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.6/packetframe_0.6.6_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.6/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.6_${ARCH}.deb"
systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.5...v0.6.6

## [0.6.5] - 2026-11-21

A point release on 0.6.4 with fixes from a security review, and support for VPP v26.10 and VPPs other than the vpp-unifi builds. The fixes tighten what may feed the route mirror and how much it may hold, keep the XDP fast path to the VLANs the kernel would route, and harden neigh-snoop's saved cache, install queue and conflict handling. vpp-offload's VPP bindings, regenerated against v26.10, come out identical, so 0.6.5 attaches to VPP 26.06 or 26.10. The packaged VPP sampler plugin is now built for v26.10, and it builds for any VPP from 26.06 on. A 0.6.4 config and route ledger carry over unchanged, except in the cases listed under Upgrading.

### Upgrading from 0.6.4

1. Install the 0.6.5 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.4.

- **A route feed from this host** (bgpd, bird or a BMP emitter on the router itself) is admitted only from root or the account `peer-user` names; the default is `frr` and `bird`, where they exist. A feed run under any other account needs `peer-user <name|uid>`, or its connection is refused and logged with its uid. The start needs `CONFIG_INET_DIAG`, which UniFi gateways have. [#419](https://github.com/unredacted/packetframe/pull/419)

- **neigh-snoop's `persist-dir`** must be owned by root, closed to group and others, and under root-owned directories that are closed or sticky. One under a world-writable directory, such as `/data` on UniFi, is never restored: each start logs why and the bridge learns from scratch. The default, `/var/lib/packetframe/state/neigh-cache`, passes. [#412](https://github.com/unredacted/packetframe/pull/412)

- **BMP driving a `packetframe-fib` FIB** now always requires Loc-RIB: an emitter that sends pre- or post-policy frames has its session closed. Without `require-loc-rib` in the config, the route ledger's identity changes, so the first start after the upgrade is cold. BGP route sources are unaffected. [#411](https://github.com/unredacted/packetframe/pull/411)

- **A port on a bridge with `vlan_filtering` on** is fast-pathed only on the VLANs the bridge's tables admit and pass up to the router (`bridge vlan show`); UniFi's `switch0` is such a bridge. A bridge filtering 802.1ad tags, or whose VLAN settings can't be read, leaves its ports off the fast path, with a warning saying why. [#418](https://github.com/unredacted/packetframe/pull/418)

- **flow-export on a gateway already running VPP 26.10:** step 2 adopts the running VPP, and VPP reads its plugin directory only at start, so it keeps the plugin it loaded (0.6.4's, built for 26.06, which never sampled there). To load 0.6.5's, restart VPP too: `systemctl stop packetframe && packetframe detach --all && systemctl start packetframe`. While VPP restarts, steered traffic falls back to the kernel and XDP path. Then check `show pf-sampler` reads `active`.

- **flow-export on a gateway still running VPP 26.06:** the packaged plugin is built for VPP `26.10.0-16~gb4caea981-octeon9`, so VPP 26.06 refuses it or leaves it inert. Forwarding and vpp-offload are unaffected; VPP just stops sampling. `packetframe feasibility`'s `flow-export.vpp.plugin` row and vppctl's `show pf-sampler` say which applies. To sample through VPP, do one of these:
  - Install VPP v26.10 first: unredacted/vpp-unifi `vpp-v26.10-b4caea981-octeon9-{bullseye,trixie}-arm64`, detach, install, attach. [Install and upgrade on the router](https://github.com/unredacted/packetframe/blob/v0.6.5/docs/runbooks/vpp-offload.md#install-and-upgrade-on-the-router)
  - Build the plugin for the VPP you run. ["Another VPP"](https://github.com/unredacted/packetframe/blob/v0.6.5/docs/runbooks/flow-export.md#vpp)

### Highlights

- **Security fixes.**
  - Route feed: local connections only from root or the routing daemon [#419](https://github.com/unredacted/packetframe/pull/419), BMP only Loc-RIB when it drives forwarding [#411](https://github.com/unredacted/packetframe/pull/411), a route mirror bounded by the FIB's capacity [#417](https://github.com/unredacted/packetframe/pull/417), and no full-mirror Resync after a connection that sent nothing [#415](https://github.com/unredacted/packetframe/pull/415).
  - XDP: routing only on the VLANs the kernel would route [#418](https://github.com/unredacted/packetframe/pull/418).
  - neigh-snoop: a saved cache restored only if root wrote it, a bounded install queue, conflicting MACs refused before they are learned, and no overwriting a neighbour the kernel confirmed meanwhile ([#412](https://github.com/unredacted/packetframe/pull/412), [#413](https://github.com/unredacted/packetframe/pull/413), [#414](https://github.com/unredacted/packetframe/pull/414), [#416](https://github.com/unredacted/packetframe/pull/416)).
- **VPP v26.10.** The bindings come out identical against v26.10, so 0.6.5 attaches to VPP 26.06 or 26.10, and the packaged sampler plugin is built for 26.10.
- **Any VPP, not only vpp-unifi's.** CI now runs PacketFrame's VPP checks against fd.io's own 26.10 packages on Ubuntu noble, arm64 and amd64: the sampler plugin's live smoke test, the CLI parsers in a real VPP, and binary-API drift. The plugin now builds on x86_64 against VPP 26.06 and later. The flow-export runbook says how to build it for any installed VPP.
- **vpp-unifi gates its releases on these checks,** so it publishes no VPP that PacketFrame's sampler plugin, bindings or CLI parsers fail against.

### Changes

**fast-path**

- With BMP feeding a `packetframe-fib` FIB, only Loc-RIB frames are accepted whether or not `require-loc-rib` is set: a pre- or post-policy frame ends the session instead of installing a route the emitter's own routing daemon rejected. `compare` mode keeps the flag opt-in. A BMP config without the flag gets a new route-ledger identity, so its first start after the upgrade is cold. [#411](https://github.com/unredacted/packetframe/pull/411)
- A route-feed connection that dispatched no route since the last `Resync` (a failed handshake, a session that sent nothing) no longer queues another walk over the whole mirror ahead of the next session's table. BGP and BMP alike. [#415](https://github.com/unredacted/packetframe/pull/415)
- The route mirror is bounded by the FIB map's capacity: per family, a new prefix is refused once every slot is held, and advertisements are bounded per prefix and in aggregate. At the limit, installed routes keep forwarding and refreshes and withdrawals still apply; readiness is withheld and a full feed replay is requested after 60 s. A withdrawal whose map delete failed keeps its slot and fails every GC until a retried delete lands, where a retry used to report it done while the route stayed installed. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.5/docs/runbooks/packetframe-fib.md#route-capacity), [#417](https://github.com/unredacted/packetframe/pull/417))
- The XDP program routes a frame only on a VLAN the router has an L3 device for on its ingress port, as the kernel would; on a bridge with `vlan_filtering` on, only on what the bridge's VLAN tables admit and pass up. [#418](https://github.com/unredacted/packetframe/pull/418)
- A route-source listener admits a connection from this host only if root owns it, or the account `peer-user <name|uid>` names (by default `frr` and `bird`, where they exist), so no other local process can feed the route mirror. Existing configs keep working; the start needs the kernel's TCP socket diagnostics (`CONFIG_INET_DIAG`), which UniFi gateways have. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.5/docs/runbooks/packetframe-fib.md#who-may-connect-to-the-route-source-listener), [#419](https://github.com/unredacted/packetframe/pull/419))

**neigh-snoop**

- A saved neighbour cache is restored only if root could have written it, by the route ledger's rule: the file and its directory owned by the daemon's user and closed to group and others, every ancestor root-owned and closed or sticky, no symlinks, at most 256 MiB. A rejected cache is logged and the bridge learns from scratch. A `persist-dir` under a world-writable directory, such as `/data` on UniFi, is rejected at every start; the default `/var/lib/packetframe/state/neigh-cache` passes. [#412](https://github.com/unredacted/packetframe/pull/412)
- The paced installer's queue is bounded by the learned table's cap, one slot per destination. Overflow and cancelled work count as `queue_dropped`, and a job re-reads its evidence when it is handed to the kernel, so an evicted entry's old MAC is never installed. [#413](https://github.com/unredacted/packetframe/pull/413)
- An observation whose MAC conflicts with a confirmed kernel neighbour is refused before it is learned, so it can no longer re-point a declared router's other addresses or ride into the next saved cache. A cache saved by an earlier release keeps an entry only where the kernel confirms its MAC. [#414](https://github.com/unredacted/packetframe/pull/414)
- An install decided while the kernel held the address unresolved (INCOMPLETE, FAILED) is written without `NLM_F_REPLACE`, so it can no longer overwrite a MAC the kernel confirmed after the decision. Only a STALE entry with another MAC is replaced. [#416](https://github.com/unredacted/packetframe/pull/416)

**vpp-offload**

- The binary-API bindings are generated from VPP v26.10 (stable/2610 at b4caea981), and `generated.rs` is unchanged: no wire-format change, so the CRC handshake accepts 26.06 and 26.10 alike. ([#403](https://github.com/unredacted/packetframe/pull/403))

**flow-export**

- The packaged VPP sampler plugin is built for VPP v26.10, on a vpp-plugin fork that handles 26.10's buffer chain-length change and rebuilds when the VPP headers change. ([#403](https://github.com/unredacted/packetframe/pull/403))
- The plugin builds on x86_64 against VPP 26.06 and later, whose x86 march variants changed. ([#409](https://github.com/unredacted/packetframe/pull/409))
- The runbook's "Another VPP" covers building the plugin for any installed VPP, restarting VPP to load it, and checking `show pf-sampler` (`active`, or `INERT:` and why). `show plugins` listing it proves nothing. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.5/docs/runbooks/flow-export.md#vpp), [#407](https://github.com/unredacted/packetframe/pull/407))

**Build and CI**

- Checks vpp-unifi runs on each candidate VPP before publishing it: the sampler plugin's live smoke test on the candidate's packages, binary-API drift on its `.api.json` bundle, and vpp-offload's CLI parsers against it running. ([vpp-api README](https://github.com/unredacted/packetframe/blob/v0.6.5/crates/modules/vpp-offload/vpp-api/README.md#the-gate-no-vpp-is-published-that-packetframe-does-not-work-with), [#405](https://github.com/unredacted/packetframe/pull/405), [#406](https://github.com/unredacted/packetframe/pull/406))
- The same checks run in CI against fd.io's own VPP packages on Ubuntu noble, arm64 and amd64. API drift against a different VPP release is reported, not failed. ([#408](https://github.com/unredacted/packetframe/pull/408), [#409](https://github.com/unredacted/packetframe/pull/409))
- Rust 1.100 ([#402](https://github.com/unredacted/packetframe/pull/402)); loom 0.7.3 ([#401](https://github.com/unredacted/packetframe/pull/401)). The runbooks no longer name specific deployments ([#400](https://github.com/unredacted/packetframe/pull/400)).

### Known limitations

- Traffic through a NIC into VPP v26.10 is not yet verified: NIC receive, transmit and steering on 26.10 are unproven.
- The VLAN check [#418](https://github.com/unredacted/packetframe/pull/418) is not yet verified with traffic. It cannot see a VLAN tag a NIC strips before generic XDP sees the frame (`rx-vlan-offload`): on such a port it cannot tell tagged frames apart, which leaves it as permissive as 0.6.4.
- neigh-snoop's rewritten install queue [#413](https://github.com/unredacted/packetframe/pull/413) is not yet verified on an IX-facing bridge.
- The Debian 11 (bullseye) build of VPP v26.10 has passed CI only; it is not yet verified on a gateway.
- The limitations listed for 0.6.4 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 and 2 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.5/packetframe_0.6.5_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.5/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.5_${ARCH}.deb"
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.4...v0.6.5

## [0.6.4] - 2026-11-13

A point release on 0.6.3 for the minutes between a gateway's start and the fast path forwarding on a whole table, then VPP steering. Switching `dry-run` off once the seed has applied, and steering once VPP is ready, no longer need an operator: the daemon can now do both itself. A route-ledger seed goes into the live FIB longest prefix first, the neighbour resolver keeps serving while the seed applies, and the daemon runs at bgpd's priority. A 0.6.3 config and route ledger carry over unchanged. Both new behaviours are opt-in.

### Upgrading from 0.6.3

1. Install the 0.6.4 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl daemon-reload`. The packaged unit now sets `Nice=-15`, and it takes effect only after a reload and the next start.
3. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.3.

The start seeds from the ledger 0.6.3 wrote at the stop. Neither ledger format changed, so a downgrade to 0.6.3 seeds too.

- **`dry-run until-seeded`** (fast-path, opt-in) holds like `dry-run on` and lets go by itself once the route mirror is whole. It needs `forwarding-mode packetframe-fib` (or `compare`) and a `route-source`. With `route-source bmp` it also needs a completeness authority. The config check refuses it otherwise. [dry-run until-seeded](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/packetframe-fib.md#dry-run-until-seeded)
- **`steer-at-start on`** (vpp-offload, opt-in, default `off`) makes a port at `steer on` a steering want from the start. Every gate the lever meets still applies. [The canary ladder](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/vpp-offload.md#the-canary-ladder)
- **New status row** `dry-run` (present for `on` and `until-seeded`). The `steering` row starts `steer-at-start: wanted from the start` while that want is unmet.
- **New events:** `dry_run_released` (fast-path) and `nic_irqs_moved` (vpp-offload). `fresh_hold_released` gains `vpp_main_cpu_ms`, `vpp_main_wait_ms`, `sender_cpu_ms` and `sender_wait_ms`. [The event log](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/event-log.md)

### Highlights

- **The fast path lets go of `dry-run` by itself.** `dry-run until-seeded` releases when a whole, attested route-ledger seed has applied (`seed-whole`), or else when the completeness authority attests the mirror (`authority-attested`). The route source's End-of-RIB is not enough. A cold start's first End-of-RIB can come before FRR has loaded its upstreams, with the mirror short of FRR's table. It does not release while a failed route install is unrepaired.
- **A seed is correct by longest match while it applies.** The ledger is applied longest prefix first, so a covering route never carries traffic meant for a more-specific route not yet in.
- **The steer needs no operator at start.** `steer-at-start on` steers at the first convergence whose gates pass, from a fresh or an adopted VPP. A dark member in use still refuses it, and the row says so (Degraded) rather than waiting.
- **The resolver serves through a seed.** The routes the resolver makes itself (`local-prefix` hosts, the `fallback-default`, a link's PeerDown) queue for the programmer in order, instead of holding the resolver behind the seed. Until now a transit next hop could go unserved for the whole seed.
- **The daemon runs at bgpd's priority,** `Nice=-15`, and VPP inherits it. On a gateway booting into full traffic, nice 0 left the seed, the FRR feed and VPP's loader at a fraction of their idle rate.
- **IRQs stay off VPP's cores.** A port re-opened by a speed change or a udapi reconfig gets its queue IRQs back on VPP's cores. They are now moved off again within 2 s, every time, not only at attach.

### Changes

**fast-path**

- A route-ledger seed goes into the live FIB longest prefix first (IPv4, then IPv6), whatever order the record holds, so a partial seed is correct by longest match at every instant: a covering route never forwards traffic meant for a more-specific route not yet in. The record format is unchanged. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/packetframe-fib.md#what-the-next-start-does-with-it), [#396](https://github.com/unredacted/packetframe/pull/396))
- `dry-run until-seeded` holds like `dry-run on` until the route mirror is whole (a whole, attested route-ledger seed applied; otherwise the completeness authority attesting the mirror, or with no authority the route source's first End-of-RIB), then forwards like `off` by itself and records `dry_run_released`. A reload never holds again; `on`/`off` win as before. The `dry-run` row says whether it holds, and for what, or when it let go. It holds while a failed route install is unrepaired. Needs `forwarding-mode packetframe-fib` and a `route-source`, and with BMP a completeness authority. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/packetframe-fib.md#dry-run-until-seeded), [#398](https://github.com/unredacted/packetframe/pull/398))
- The neighbour resolver keeps serving while a route-ledger seed applies. The routes it makes itself (`local-prefix` host routes, the `fallback-default`, a link's PeerDown) wait for the programmer in an applier of their own, in order, instead of holding the resolver behind the whole seed, which could leave a transit next hop unserved for the whole seed. Queued neighbour events are also applied between seed chunks, not one per chunk. ([#393](https://github.com/unredacted/packetframe/pull/393))

**vpp-offload**

- `steer-at-start on` makes a port at `steer on` a steering want from the start, so the first convergence steers once every gate passes (verify, the completeness authority or seeded door, the first-steer hold, no dark member in use) without an operator moving the lever. The `steering` row reads `steer-at-start: wanted from the start …` with what it is waiting for: Healthy while that clears by itself, Degraded when it will not. Default `off`. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/vpp-offload.md#the-canary-ladder), [#397](https://github.com/unredacted/packetframe/pull/397))
- NIC queue IRQs stay off VPP's cores after attach: a port that is re-opened (a speed change, a udapi reconfig) gets its IRQs back on their default CPUs, VPP's included, so every 2 s the daemon moves any it finds there off again (`nic_irqs_moved`, at most once per 5 min). ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.4/docs/runbooks/vpp-offload.md#irq-affinity-before-attach), [#392](https://github.com/unredacted/packetframe/pull/392))
- `fresh_hold_released` says where a fresh load's time went: VPP's main thread and the daemon's sending thread, each on CPU and waiting for one (`vpp_main_cpu_ms`, `vpp_main_wait_ms`, `sender_cpu_ms`, `sender_wait_ms`), from `/proc/<pid>/task/<tid>/schedstat`. ([#394](https://github.com/unredacted/packetframe/pull/394))

**Packaging**

- The packaged unit runs the daemon at `Nice=-15`, the priority UniFi gives bgpd, zebra and ubios-udapi-server, from its first instruction; VPP inherits it. At nice 0 the route-ledger seed, the FRR feed and the sender of VPP's fresh load all ran at a fraction of their idle rate on a gateway booting into full traffic. Run `systemctl daemon-reload` after installing. ([#395](https://github.com/unredacted/packetframe/pull/395))

### Known limitations

- `dry-run until-seeded` holds for as long as the completeness authority does not attest. An authority that never publishes (FRR unreachable, `vtysh` failing) keeps it holding: safe, because the kernel forwards, but nothing moves to the fast path. The `fib-integrity` row says why. `dry-run off` and a reload end the hold.
- With BMP and no completeness authority there is no `until-seeded`: BMP has no End-of-RIB, and the quiet period that stands in for one can fall mid-dump.
- `steer-at-start` is not yet verified steering a gateway with live members; the supervisor's tests cover the steer.
- The control-plane thread placement is still computed at attach only. A udapi re-spread while VPP runs can move IRQs onto those CPUs.
- The limitations listed for 0.6.3 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.4/packetframe_0.6.4_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.4/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.4_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.3...v0.6.4

## [0.6.3] - 2026-11-12

A point release on 0.6.2 for the first load of a fresh VPP: the step between a gateway's start and VPP steering. On a gateway that boots into full traffic, that load can take minutes rather than the seconds it takes idle, and VPP could die during it. VPP now has its cores to itself while it loads, stops its workers less often, and every load's length is recorded. A 0.6.2 config and route ledger carry over unchanged.

### Upgrading from 0.6.2

1. Install the 0.6.3 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl daemon-reload`
3. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.2.

The start seeds from the ledger 0.6.2 wrote at the stop. Neither ledger format changed, so a downgrade to 0.6.2 seeds too.

- **`startup.conf` gains an `l3fib` stanza.** It preallocates VPP's load-balance and fib-entry pools for the routes `expected-routes` budgets, plus the IPv6 budget under `v6 on`. The memory is inside the heap the same budget already sizes. A VPP kept by `--keep-vpp` gets it at its next start.
- **Attach moves every NIC's queue IRQs off VPP's cores,** not only the member ports'. The attach log names each move. An IRQ of a port VPP does not own that the kernel will not move is a warning, not a refusal.
- **The core fence.** While a VPP it spawned loads its table, the daemon writes the `cpuset.cpus` of every top-level cgroup but its own (on a UniFi gateway `os.slice`, `uos.slice`, `app.slice`, `user.slice`, `init.scope`, and UniFi's root cgroups such as `bgpd` and `dpi`), and puts it back when the load is done. A cgroup that started with an empty list gets the online CPUs back, which are the same CPUs, and is empty again after a reboot. The record is `<state-dir>/vpp-core-fence.json`. An adopted VPP is never fenced. [The core fence](https://github.com/unredacted/packetframe/blob/v0.6.3/docs/runbooks/vpp-offload.md#the-core-fence-during-a-fresh-load)
- **New events:** `cores_fenced` and `cores_released` (vpp-offload); `fresh_hold_released` gains `load_ms`. [The event log](https://github.com/unredacted/packetframe/blob/v0.6.3/docs/runbooks/event-log.md)

### Highlights

- **VPP has its cores to itself while it loads.** A fresh VPP's load runs on its main thread at 100%, and slows in step with the main core it loses; UniFi's daemons run on any core, `ubios-udapi-server` at VPP's own priority. From VPP's spawn until it leaves Syncing, every other top-level cgroup is kept off VPP's main and worker cores, and threads that pinned themselves get their affinity back afterwards. [The core fence](https://github.com/unredacted/packetframe/blob/v0.6.3/docs/runbooks/vpp-offload.md#the-core-fence-during-a-fresh-load)
- **Fewer worker barriers during a load.** VPP aborts when a worker misses a barrier for 1 s (`worker thread deadlock`), which a stall on a worker core can cause mid-load. Preallocated pools take away the barriers pool growth caused and shorten the longest holds, and moving every NIC's interrupts off VPP's cores takes away a source of such stalls. [IRQ affinity before attach](https://github.com/unredacted/packetframe/blob/v0.6.3/docs/runbooks/vpp-offload.md#irq-affinity-before-attach)
- **Every fresh load is timed.** `fresh_hold_released` carries `load_ms`, and the hwtest bundle carries `vpp_bulk_load_bench`, which times a bulk load into a scratch VPP and counts its barriers by caller.

### Changes

**vpp-offload**

- A fresh VPP stops its workers less often while it loads: `startup.conf` preallocates the FIB's load-balance and fib-entry pools for the routes `expected-routes` budgets (`l3fib`), and attach moves every NIC's queue IRQs off VPP's cores, not only the member ports'. A worker that misses VPP's barrier for 1 s aborts it, which is how a fresh load died after a reboot. ([#387](https://github.com/unredacted/packetframe/pull/387))
- `fresh_hold_released` carries `load_ms`, how long a fresh VPP took to take the whole table. The hwtest bundle carries `vpp_bulk_load_bench`, which times a bulk load into a scratch VPP and counts its barriers by caller. ([#388](https://github.com/unredacted/packetframe/pull/388))
- While a fresh VPP loads its table, every top-level cgroup except the daemon's own (`system.slice` under the packaged unit) is kept off VPP's main and worker cores, and self-pinned threads get their affinity back afterwards (`cores_fenced` / `cores_released`). ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.3/docs/runbooks/vpp-offload.md#the-core-fence-during-a-fresh-load), [#390](https://github.com/unredacted/packetframe/pull/390))

### Known limitations

- Barriers remain during a load: about 146 per million routes come from VPP growing its per-route counters, which no startup option presizes. A worker stalled for 1 s across one of them still aborts VPP. A `worker thread deadlock` in `<state-dir>/vpp-diag/` says it happened.
- The fence leaves the daemon's own top-level cgroup alone (`system.slice` under the packaged unit): fencing inside it would unpin VPP's threads on kernel 5.15. On a UniFi gateway it holds only small services.
- A thread that pins itself while the fence is held keeps the full CPU set afterwards; only pins taken before the fence are restored.
- VPP's octeon driver can fail a start under load: a port-creation SIGSEGV and a `device init failed [rv -35]` occur occasionally. The supervisor restarts VPP within seconds.
- A first load still runs at the main thread's pace, tens of seconds for a full table once nothing else takes its core.
- The limitations listed for 0.6.2 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.3/packetframe_0.6.3_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.3/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.3_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.2...v0.6.3

## [0.6.2] - 2026-11-12

A point release on 0.6.1. After a reboot, a next hop that resolves late no longer leaves its routes out of VPP until the route source happens to re-send each one, which could hold a gateway's first steer for many minutes. A VPP that dies now leaves its output, the signal and a core behind, and a next hop slow to resolve is recorded in the event log with the likeliest cause. A 0.6.1 config and route ledger carry over unchanged.

### Upgrading from 0.6.1

1. Install the 0.6.2 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl daemon-reload`
3. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with or without vpp-offload, as for 0.6.1.

The start seeds from the ledger 0.6.1 wrote at the stop. Neither ledger format changed, so a downgrade to 0.6.1 seeds too.

- **VPP's diagnostics directory.** A VPP the daemon starts writes its stdout and stderr to `<state-dir>/vpp-diag/` and runs there, with `runtime-dir` and `coredump-size unlimited` added to its `unix` stanza. This happens only if every directory from `/` down is root's and closed to others; otherwise a journal warning says why and VPP starts as before. Either way the stanza no longer sets `full-coredump`. Its stats socket moves there too. A VPP kept by `--keep-vpp` gets this at its next start; then `/proc/$(pidof vpp)/coredump_filter` reads `00000013`, and `/proc/sys/kernel/core_pattern` says where a core goes. [VPP died of a signal](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/vpp-offload.md#vpp-died-of-a-signal-its-output-and-its-core)
- **New events:** `vpp_killed` (vpp-offload), and `nexthop_resolve_slow` and `nexthop_resolved_late` (fast-path). [The event log](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/event-log.md)
- **Debian 13 gateways.** EFG firmware 6.0.17 moves the gateway to Debian 13, where the Debian 11 VPP build cannot install. vpp-unifi's `vpp-v26.06-octeon9-trixie-arm64` is the same VPP commit PacketFrame binds to (`c3200b88`), with identical API CRCs. Install that build there instead.

### Highlights

- **A late neighbour no longer holds the steer.** When a neighbour resolves after the drain has judged its routes unresolvable, those routes are queued for VPP again at once, on a plain port as on a bridge. Until now only a bridge neighbour did that; on a plain port, such as a transit's, the routes waited for the route source to change each one. A route VPP already holds through the same paths is not re-sent. [Unresolvable routes](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/vpp-offload.md#packetframe_vpp_routesstateunresolvable--0)
- **A VPP crash leaves evidence.** When a fresh VPP died under boot load, nothing said why: its output went to `/dev/null`, its backtrace to a RAM journal, and no core could be written. Now its output and backtrace are kept, a core can be written without the hugepage heap, and `vpp_killed` names the fault VPP's own handler caught. [VPP died of a signal](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/vpp-offload.md#vpp-died-of-a-signal-its-output-and-its-core)
- **Slow next hops explained.** A next hop still unresolved 30 s after it was registered or lost is recorded, with what each resolve request did, what the kernel answered, the egress link's state and carrier changes, and a `reading` naming the likeliest cause, such as `unanswered`, `probes-skipped` or `link-flapped`. It is recorded again when it resolves. [Slow next hops](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/packetframe-fib.md#slow-next-hops-in-the-event-log)

### Changes

**fast-path**

- A next hop still unresolved 30 s after it was registered or lost is recorded in the event log (`nexthop_resolve_slow`), and again when it resolves (`nexthop_resolved_late`). Each event lists what was asked and what the neighbour resolver did with each request, what the kernel reported, the egress link's state and carrier changes, and the likeliest cause (`reading`). At most 16 an hour, those with the most routes first. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/packetframe-fib.md#slow-next-hops-in-the-event-log), [#382](https://github.com/unredacted/packetframe/pull/382))

**vpp-offload**

- A neighbour that resolves after the routes through it have drained now hands them back to be installed, on a plain port as on a bridge; until now they stayed unresolvable until the route source changed each one. A route VPP already holds through the same paths is not re-sent. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/vpp-offload.md#packetframe_vpp_routesstateunresolvable--0), [#380](https://github.com/unredacted/packetframe/pull/380))
- A VPP the daemon spawns keeps its stdout and stderr in `<state-dir>/vpp-diag/`, one file per start, and runs there, so a core can land there (`coredump-size unlimited`, with a core filter that leaves out the hugepage heap). This happens only when no other account can change that path. A death by signal is reported (`vpp_killed`): the signal VPP died of, the fault its own handler logged (`vpp_signal`), and whether it dumped core. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.2/docs/runbooks/vpp-offload.md#vpp-died-of-a-signal-its-output-and-its-core), [#381](https://github.com/unredacted/packetframe/pull/381))

**Build**

- The eBPF programs are built with Aya 0.3.0 on the `nightly-2026-10-30` toolchain. ([#385](https://github.com/unredacted/packetframe/pull/385))
- rtnetlink 0.24 and netlink-packet-route 0.34 ([#383](https://github.com/unredacted/packetframe/pull/383)); flate2 1.1.11 and signal-hook 0.4.6 ([#384](https://github.com/unredacted/packetframe/pull/384)).

### Known limitations

- The cause of the SIGABRT is not found; this release makes the next one diagnosable.
- A neighbour that resolves late still costs a pass over every route through it: each is sent to VPP again, one at a time, so a late transit delays the first steer by however long a table's worth of updates takes under the load at the time.
- After VPP's package is removed or reinstalled (a firmware upgrade does this), its removal script hands the port's VF back to the kernel, and adopting the running VPP is refused ("recorded port does not match reality") until `packetframe detach --all`, which costs the route ledger.
- `detach --keep-vpp` refuses when the config newly adds vpp-offload; use `detach --all` for that change, and the next start loads cold.
- After days of uptime the kernel can fail to grant any of VPP's hugepages. Dropping the page cache and compacting memory (`sync; echo 3 > /proc/sys/vm/drop_caches; echo 1 > /proc/sys/vm/compact_memory`) before the start may let them be granted; check the allocation before starting VPP.
- A gateway firmware upgrade can still remove hand-installed packages: reinstall packetframe, and VPP, after one.
- The limitations listed for 0.6.1 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.2/packetframe_0.6.2_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.2/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.2_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.1...v0.6.2

## [0.6.1] - 2026-11-04

A point release on 0.6.0. A reboot, a restart or an FRR reload no longer throws away a route table FRR is still relearning: with `integrity-authority frr`, the GC at FRR's End-of-RIB waits for FRR's own upstreams, both after a route-ledger seed and after a reconnect, and a fresh VPP can take its first steer on a whole seed instead of waiting for every upstream. A box without vpp-offload now restarts onto its route ledger too. A 0.6.0 config and route ledger carry over unchanged.

### Upgrading from 0.6.0

1. Install the 0.6.1 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl daemon-reload`
3. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with **0.6.1**'s `detach`, with or without vpp-offload. 0.6.0's `--keep-vpp` refused on a config without vpp-offload; 0.6.1's is the restart that keeps the route ledger there too.

The start seeds from the ledger 0.6.0 wrote at the stop, so the upgrade does not load the mirror cold.

- **The route GC can wait.** With `integrity-authority frr`, the first GC after a seed or a reconnect waits until the authority reads every declared upstream Established with End-of-RIB, or the routes it would remove reach `route-ledger max-age` (30 minutes by default). Meanwhile routes FRR no longer has keep forwarding. An upstream that stays down counts as loading, so keep the authority's `upstream` list to sessions that are up. New events `feed_gc_held` and `feed_gc_released`; the `route-ledger` status row says when a GC is held. [The held GC](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams)
- **Route ledger format 2.** It records whether the completeness authority vouched for the mirror, and which authority. A 0.6.0 ledger seeds as unattested. **Downgrading** to 0.6.0 loads cold once: 0.6.0 refuses the new format by name (`format-version`).
- **`detach --keep-vpp` without vpp-offload** now refuses only when a VPP is on record that the config no longer declares, and the `detach` event's `vpp` field reads `none` there.

### Highlights

- **A table that survives FRR relearning it.** After a reboot or a bgpd restart (every UniFi BGP configuration upload is one), FRR can send End-of-RIB while its transits are still loading: at `select-defer-time` in restart mode, within a second of the session in helper mode. Its GC used to remove most of a mirror that was right, from VPP too. With the FRR authority it now waits for the transits, then removes only what FRR no longer has. [The held GC](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams)
- **A fresh VPP steers on a whole seed.** After a reboot, VPP's first steer waited for every transit's End-of-RIB even with the whole table already in the mirror. Over a whole, attested route-ledger seed it now verifies and steers while the authority's only objection is upstreams still loading. [A fresh VPP and a seeded mirror](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror)
- **Seeded restarts without VPP.** The routine restart keeps the route ledger and the wan-egress rules on a `packetframe-fib` box without vpp-offload, which until now loaded its table cold after every restart. [Restarts and detach](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#turning-it-off-and-detach)

### Changes

**fast-path**

- With `integrity-authority frr`, the first GC after a route-ledger seed waits until every declared upstream has loaded (at most `max-age`), so an FRR End-of-RIB sent at `select-defer-time` no longer empties the seeded mirror after a reboot. The ledger is format version 2, recording whether the authority vouched for it; a 0.6.0 ledger still seeds, unattested. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams), [#375](https://github.com/unredacted/packetframe/pull/375))
- With `integrity-authority frr`, the GC after a reconnect is held the same way, so a bgpd restart (every UniFi BGP configuration upload) no longer empties the mirror, and a steered VPP, at FRR's early End-of-RIB. A held GC asks the authority for a check at once, so a reconnect with FRR still up is held for one check. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams), [#376](https://github.com/unredacted/packetframe/pull/376))

**vpp-offload**

- A fresh VPP over a whole route-ledger seed verifies and takes its first steer while the completeness authority waits only for upstreams to finish loading, rather than after their End-of-RIB. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror), [#375](https://github.com/unredacted/packetframe/pull/375))
- An adopted resync's release walks the table 16,384 routes a pass, so a steered VPP keeps being pinged every 500 ms instead of going about 4.9 s unpinged at 1.35M routes. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/vpp-offload.md#the-steered-diff-and-a-seeded-mirror), [#368](https://github.com/unredacted/packetframe/pull/368))
- An adopted VPP's check for an empty preserved ledger no longer copies the whole table to find out. ([#369](https://github.com/unredacted/packetframe/pull/369))

**CLI and operations**

- `packetframe detach --keep-vpp` works without vpp-offload when no VPP is on record, so a restart on such a box keeps the route ledger and the wan-egress rules instead of loading cold. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#turning-it-off-and-detach), [#378](https://github.com/unredacted/packetframe/pull/378))
- Development only: three tests in the hardware test bundle no longer misbehave on a router. One ran the live detach path against a real interface, one leaked pinned FIB maps on every run, and one miscounted polls under load. ([#377](https://github.com/unredacted/packetframe/pull/377))
- Built with Rust 1.99.1. ([#372](https://github.com/unredacted/packetframe/pull/372))

### Known limitations

- While the GC is held, routes FRR withdrew while the box or the session was down keep forwarding, in both tiers, until the upstreams load or `max-age` passes. If `max-age` passes first, the held GC runs and removes routes FRR has not re-sent yet until FRR sends them. Size `max-age` for the longest reboot plus upstream load you expect. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams))
- Without the FRR authority (`birdc`, `none`), a bgpd restart's early End-of-RIB still sweeps the mirror, as in 0.6.0. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.1/docs/runbooks/packetframe-fib.md#graceful-restart-on-the-feed-session))
- A gateway firmware upgrade can remove hand-installed packages: on an EFG, firmware 6.0.17 removed packetframe's and VPP's, so reinstall packetframe after one. That firmware also moves the gateway to Debian 13, where the VPP release vpp-offload pins, a Debian 11 build, cannot be installed (it needs `libssl1.1`). PacketFrame runs there without vpp-offload; do not move a gateway that runs vpp-offload to it until a matching VPP build exists.
- The limitations listed for 0.6.0 otherwise still apply.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.1/packetframe_0.6.1_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.1_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.6.0...v0.6.1

## [0.6.0] - 2026-10-13

The first release since 0.5.0 (2026-09-28). It adds the flow-export module (experimental) and fast-path's `wan-egress`, brings a restart on a full table down from minutes to seconds, and hardens vpp-offload, neigh-snoop and the BGP feed against failures seen under production load. A 0.5.0 config parses unchanged, but read **Upgrading from 0.5.0** first: a mode and three counters were renamed, an `attach` of keepalived's dedicated VRRP link is refused, and the state files' ownership rules are stricter.

### Upgrading from 0.5.0

1. Install the 0.6.0 package or tarball. The .deb runs no maintainer scripts, so the running daemon is unaffected.
2. `systemctl daemon-reload`
3. `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, with **0.6.0**'s `detach` (plain `packetframe detach` without vpp-offload). It removes fast-path's pins, whose maps changed, so no `detach --all` is needed, and VPP stays up and steered throughout.

The first start after 0.5.0 loads the route mirror from the route source, because 0.5.0 writes no route ledger: a few minutes on a full table, with steering up throughout. Every later restart seeds the mirror from the ledger.

- **Renamed mode and counters.** `forwarding-mode custom-fib` is now `packetframe-fib`; the old name still parses, with a deprecation warning. `custom_fib_hit`, `custom_fib_miss` and `custom_fib_no_neigh` are now `fib_hit`, `fib_miss` and `fib_no_neigh` (`packetframe_fib_hit_total` and so on), and the mode label reads `mode="packetframe-fib"`. Counter indices are unchanged; update any alert or dashboard that matches the old names.
- **Stricter state files.** vpp-offload's state file and preserved route ledger, and fast-path's and guard's tc filter records, are refused unless they and `state-dir` are root-owned, closed to group and others, and reached through no symlink. The packaged default passes, and so does any `state-dir` where `packetframe reconfigure` works today. [The check and the fix](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/vpp-offload.md#attach-or-detach-refuses-refusing-vpp-offloadjson-)
- **fast-path refuses to attach keepalived's dedicated VRRP link**, on which an HA standby's own traffic would bypass the active gateway's firewall. The error names the line to remove; routers without keepalived are unaffected.
- **The BGP feed advertises Graceful Restart and sends End-of-RIB.** Nothing to configure: FRR's default helper mode handles both. Do not turn on a global `bgp graceful-restart` for this; that puts the whole router in restart mode. [Graceful restart on the feed session](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#graceful-restart-on-the-feed-session)
- **Downgrading:** run **0.6.0**'s `packetframe detach --all` first. An older daemon does not recognise the new RSS keep rules and would leave them in the NIC. A keep-VPP downgrade keeps steering up but leaves them as unowned duplicates holding MCAM slots until a reboot, or `ethtool -N <iface> delete <loc>` for each rule `ethtool -n <iface>` lists with an `RSS Context ID`.

### Highlights

- **Flow export (experimental).** The new `flow-export` module sends sampled packets as sFlow v5, or flow records as IPFIX with privacy profiles and origin AS numbers, to collectors such as Akvorado and FastNetMon. Samples come from the XDP and tc programs, from VPP's sampler plugin on steered ports, and from a kernel tc sampler on interfaces neither sees. Off until configured. [Runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/flow-export.md)
- **Restarts in seconds.** A clean stop saves the route mirror and the next start seeds it before the route source connects; an adopted VPP then diffs against it once the completeness authority attests it, rather than after the BGP replay. FRR's upstream BGP sessions are not reset. [Runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/vpp-offload.md#the-steered-diff-and-a-seeded-mirror)
- **Exempt traffic spread over RSS.** vpp-offload's keep rules sent every exempt frame to queue 0, which could hold one core at full softirq while the others idled. Keeps are now RSS rules, with a `kernel-path` status row per steered port. [Runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/vpp-offload.md#rss-keeps-and-the-queue-0-fallback)
- **`wan-egress`** sends private sources past a full-table `main` to the platform's own WAN policy and NAT. [Runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#wan-egress)
- **A route feed that rides out an FRR reload.** A BGP config upload that restarts FRR on a saturated gateway could break the feed three ways. The listener now keeps the session alive from a thread of its own, ends it at the peer's close, and sweeps stale routes at End-of-RIB rather than after a pause. A sweep of a full table no longer holds the control plane for a second. [Runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#symptom-the-feed-session-drops-during-a-full-table-load)
- **Recovering in place.** Lost netlink notifications are re-read instead of missed, the neighbour resolver is supervised and restarted, and vpp-offload follows the router's own addresses while it runs.

### Changes

**flow-export** (new, experimental; [runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/flow-export.md))

- Sends sFlow v5 to each `collector` (`kind stats` for Akvorado, `kind ddos` for FastNetMon), one data source per port whichever paths sample it. `sample-rate` (default 1000) and `header-bytes` (default 128) reload without a restart. ([#336](https://github.com/unredacted/packetframe/pull/336))
- fast-path's XDP and tc programs carry the sampler, through a new `SAMPLES` BPF ring buffer; new counters `sample_selected` and `sample_emit_failed`. ([#315](https://github.com/unredacted/packetframe/pull/315), [#347](https://github.com/unredacted/packetframe/pull/347), [#348](https://github.com/unredacted/packetframe/pull/348))
- Steered ports are sampled by the VPP sampler plugin, which the arm64 .deb and the `aarch64-unknown-linux-gnu` tarball now carry; vpp-offload prepares its directory at attach. ([#310](https://github.com/unredacted/packetframe/pull/310), [#311](https://github.com/unredacted/packetframe/pull/311), [#316](https://github.com/unredacted/packetframe/pull/316), [#337](https://github.com/unredacted/packetframe/pull/337), [#350](https://github.com/unredacted/packetframe/pull/350))
- `collector <name> ipfix <ip>:<port>` sends IPFIX flow records from a bounded cache (`flow-cache`), with privacy profiles (`full`, `truncate`, `no-remote`, `as-only`) and origin AS numbers from fast-path's route source. ([#339](https://github.com/unredacted/packetframe/pull/339), [#340](https://github.com/unredacted/packetframe/pull/340))
- `kernel-sample <iface>` samples an interface no fast-path program or VPP is on, such as a tunnel, with a tc-ingress program of its own. ([#341](https://github.com/unredacted/packetframe/pull/341), [#346](https://github.com/unredacted/packetframe/pull/346))
- `path-mtu <bytes>` fits datagrams to a tunnel to the collectors. ([#353](https://github.com/unredacted/packetframe/pull/353))
- `packetframe flow-export interfaces` prints the ifIndex map as an Akvorado metadata provider, and `packetframe feasibility` gains advisory flow-export rows. Coverage per port and path, and a row per collector, are in `status` and under `packetframe_flow_export_`. ([#336](https://github.com/unredacted/packetframe/pull/336), [#338](https://github.com/unredacted/packetframe/pull/338))

**fast-path**

- `wan-egress from <cidr> … [keep <cidr> …]` (IPv4): private sources skip a full-table `main` for the platform's WAN rules and NAT, through `ip rule` entries it reconciles and removes on a full `detach`; new `wan-egress` status row. ([#306](https://github.com/unredacted/packetframe/pull/306), [#318](https://github.com/unredacted/packetframe/pull/318))
- Route ledger: a clean stop writes the route mirror to `<state-dir>/fast-path-route-ledger.bin`, and the next start seeds from it. `route-ledger on|off [max-age <seconds>]` (default on, 30 minutes). ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#restarts-the-route-ledger), [#323](https://github.com/unredacted/packetframe/pull/323))
- BGP feed: KEEPALIVEs come from a thread of their own, a peer's close ends the session at once, and the stale-route sweep fires on End-of-RIB, with 300 s of silence as a backstop (30 s from a peer without Graceful Restart). The journal names the trigger. ([#331](https://github.com/unredacted/packetframe/pull/331), [#360](https://github.com/unredacted/packetframe/pull/360), [#365](https://github.com/unredacted/packetframe/pull/365))
- A feed's stale-route sweep, `Resync` and a BMP PeerDown walk the mirror in chunks that give the runtime back, and the glibc builds run with malloc fastbins off (`PACKETFRAME_MALLOC_FASTBINS=on` restores them). ([#362](https://github.com/unredacted/packetframe/pull/362), [#364](https://github.com/unredacted/packetframe/pull/364), [#366](https://github.com/unredacted/packetframe/pull/366), [#367](https://github.com/unredacted/packetframe/pull/367))
- The neighbour resolver sends requests on a socket of its own with timeouts, resyncs after a notification overrun, and is supervised and restarted; new `neigh-resolver` status row and `neigh_resolver_restarted` event. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#symptom-nexthops-stuck-incomplete-while-the-kernel-neighbour-is-reachable), [#334](https://github.com/unredacted/packetframe/pull/334))
- The redirect-target watcher re-reads links after a netlink overrun; new `redirect-watch` status row. ([#332](https://github.com/unredacted/packetframe/pull/332))
- The router's own addresses are named once as `local` nexthops instead of reported pending forever. ([#307](https://github.com/unredacted/packetframe/pull/307))
- The custom-FIB runbook moved to [`docs/runbooks/packetframe-fib.md`](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md). ([#305](https://github.com/unredacted/packetframe/pull/305))

**vpp-offload**

- Keep rules are RSS rules, falling back per port to queue 0 with its IRQ moved to a CPU of its own; new `kernel-path` status row and `kernel_path_dropping` event. ([#325](https://github.com/unredacted/packetframe/pull/325))
- An adopted VPP, steered or not, diffs against a seeded mirror once the completeness authority agrees, not after the replay. A steered diff that would change more than 1% of a family's routes is refused and waits for quiet. ([#324](https://github.com/unredacted/packetframe/pull/324), [#356](https://github.com/unredacted/packetframe/pull/356))
- A steer that diverts more traffic waits until VPP has caught up with the mirror and a clean verify drew from at least 90% of the IPv4 table; the event log records `steer_held`. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/vpp-offload.md#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table), [#333](https://github.com/unredacted/packetframe/pull/333))
- With `require-table-complete off`, a steered restart's reconciliation also waits for the route source's InitiationComplete, and `fib-synced` names the tier carrying traffic while it waits. ([#361](https://github.com/unredacted/packetframe/pull/361), [#366](https://github.com/unredacted/packetframe/pull/366))
- Unresolvable routes are named, up to five with the reason, in `status` and an `unresolvable_routes` event; the router's own routes count as kernel-delivered; a stale incomplete verify is re-run once the table is clean. ([#307](https://github.com/unredacted/packetframe/pull/307))
- The router's own addresses are re-read every 2 s, so a subnet added after start no longer reads unresolvable until a restart. ([#355](https://github.com/unredacted/packetframe/pull/355))
- `unresolvable-accept6 <ipv6-prefix>` acknowledges an unresolvable IPv6 route you have examined, such as your own aggregate. ([#357](https://github.com/unredacted/packetframe/pull/357))
- Refuses NICs other than Marvell OCTEON (`rvu_nicpf`) before touching any; `feasibility` reports `vpp.<port>.driver`. ([#313](https://github.com/unredacted/packetframe/pull/313))
- A stall of its own supervision loop is no longer read as VPP wedged, and any reply from VPP counts as proof of life. ([#322](https://github.com/unredacted/packetframe/pull/322))
- The drift scan dumps only the tables the policy rules select, waits out link churn, and publishes its duration as `packetframe_vpp_drift_scan_ms`. ([#320](https://github.com/unredacted/packetframe/pull/320))

**neigh-snoop**

- Re-reads its bridges after a netlink overrun, and an install for an address its mirror holds no row for can no longer overwrite a confirmed MAC; new `netlink` status row. ([#332](https://github.com/unredacted/packetframe/pull/332))

**CLI and operations**

- `packetframe sampler status|watch|configure|clear`: development tooling for the VPP sampler plugin. ([#312](https://github.com/unredacted/packetframe/pull/312))
- `Module::breaker_tripping()`, an additive trait method with a no-op default, called before a circuit-breaker `detach`. ([#306](https://github.com/unredacted/packetframe/pull/306))
- Development only, off in release builds: the `packetframe-flow-encode` crate and `packetframe flow-synth` behind the `dev-tools` feature. ([#308](https://github.com/unredacted/packetframe/pull/308))
- Built with Rust 1.99.0. ([#314](https://github.com/unredacted/packetframe/pull/314))

**Fixes**

- A route-feed reconnect no longer deletes the `fallback-default` 0/0 or the `local-prefix` host routes. ([#317](https://github.com/unredacted/packetframe/pull/317))
- The `fallback-default` 0/0 is re-injected when its interface returns, instead of staying gone until a restart. ([#319](https://github.com/unredacted/packetframe/pull/319))
- Netlink requests in neigh-snoop, `wan-egress` and `anyip` are bounded instead of able to hang a task for good. ([#332](https://github.com/unredacted/packetframe/pull/332))
- State files are read only when this daemon could have written them, bounded in size, and written without following a symlink in `state-dir`. ([#327](https://github.com/unredacted/packetframe/pull/327), [#328](https://github.com/unredacted/packetframe/pull/328), [#329](https://github.com/unredacted/packetframe/pull/329), [#330](https://github.com/unredacted/packetframe/pull/330), [#343](https://github.com/unredacted/packetframe/pull/343))
- `detach` finds a tc filter by its recorded ifindex, so a renamed interface no longer strands it. ([#343](https://github.com/unredacted/packetframe/pull/343))
- Every control-plane thread is placed, even while others exit. ([#309](https://github.com/unredacted/packetframe/pull/309))

### Known limitations

- flow-export is experimental. A `kind ddos` collector takes sFlow only, and attack-detection timing against FastNetMon has not been qualified.
- IPv6 is steered by frame, not address: only TCP/UDP arriving on a VLAN listed in `v6-divert` is offloaded, so list every upstream VLAN. The allowlist does not scope what is diverted, and diverted IPv6 bypasses the kernel's forward-path netfilter. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/vpp-offload.md#v6-divert-steering))
- VPP's own glean output (the ARP requests and neighbour solicitations it sends) bypasses guard, which polices kernel tc egress.
- Native XDP is refused on rvu-nicpf interfaces on kernels without upstream commit 04f647c8e456 (Linux 6.8), including the reference vendor kernel, where native attach panics. Use `generic` or `auto`.
- A bgpd that restarts can send End-of-RIB within a second of the feed session coming up, over a table it has barely begun to relearn. The End-of-RIB sweep then removes most of the route mirror until FRR's routes come back. ([runbook](https://github.com/unredacted/packetframe/blob/v0.6.0/docs/runbooks/packetframe-fib.md#graceful-restart-on-the-feed-session))
- The .deb runs no maintainer scripts: run `systemctl daemon-reload` after every install.

### Install and verify

When upgrading, follow steps 1 to 3 above.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.6.0/packetframe_0.6.0_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.6.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.6.0_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below; the `aarch64-unknown-linux-gnu` tarball and the arm64 .deb also carry the VPP sampler plugin.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.5.0...v0.6.0

## [0.5.0] - 2026-09-28

The first release since 0.2.7 (2026-05-20). It adds three modules (vpp-offload, neigh-snoop, and guard, which is experimental) and a persistent event log. No directive was removed and a 0.2.7 config parses unchanged, but read **Upgrading from 0.2.7** before installing: the upgrade order matters, and one default changed.

### Upgrading from 0.2.7

1. `systemctl stop packetframe`
2. `packetframe detach --all`, run with the **old** 0.2.7 binary. fast-path refuses to start over the pins a previous daemon left.
3. Install the 0.5.0 package or tarball.
4. `systemctl daemon-reload`. The .deb runs no maintainer scripts, so it neither reloads systemd nor stops or restarts the daemon.
5. `systemctl start packetframe`

- **Behaviour change: `bridge-resolve` now defaults to on (`auto`).** While the bridge short-circuit is installed, `mss-clamp … via <bridge>` no longer matches, because clamp matching keys on the resolved egress device. Scope the clamp `via` the underlying device, or set `bridge-resolve off` to keep 0.2.7's behaviour. The daemon logs a warning naming both when it sees this.
- **Installing the VPP package** (vpp-offload only): follow the [vpp-unifi](https://github.com/unredacted/vpp-unifi) README exactly. It ships a boot-time hugepage sysctl file that its skip flag does not remove. Delete the file and confirm it is gone before you reboot; `packetframe feasibility` flags it as `vpp.sysctl-hugepages`.
- **Downgrading:** run **0.5.0**'s `packetframe detach --all` before installing 0.2.7. 0.2.7's `detach` does not know guard's tc filters, VPP's MCAM rules, the IPv6 hand-back veth, tc-ingress attachments or the saved coalescing values, and leaves them in place.
- **Already on a main-branch build running vpp-offload:** install, `systemctl daemon-reload`, then `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`; VPP keeps forwarding throughout. Before that, rename `v6-outbound` to `v6-divert` on any `port` line and drop any `steer-keep6 tcp 179 …` or destination-port `steer-keep6 tcp|udp 53` line (now built-in keeps); 0.5.0 refuses a config with either.

### Highlights

- **VPP offload.** vpp-offload steers IPv4 and IPv6, in both directions, into a VPP instance on NIC virtual functions, with the eBPF fast-path as the failover tier, and takes the forwarding softirq load off the kernel. [Runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/vpp-offload.md) · [Measurements](https://github.com/unredacted/packetframe/blob/main/docs/runbooks/vpp-offload.md#numbers-measured-vs-published-on-faith)
- **Restarts that stay steered.** `packetframe detach --keep-vpp` leaves VPP forwarding, and the next daemon adopts it from the route ledger the clean stop preserved. There is no unsteered window, and VPP is never restarted. [Runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/vpp-offload.md#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger)
- **neigh-snoop** learns neighbours on IX-facing bridges passively and feeds FRR's next-hop gate. [Runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/neigh-snoop.md)
- **Event log.** `packetframe events` shows steering, verify, restarts and health transitions from a persistent log, with or without the daemon running. [Runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/event-log.md)

### Changes

**vpp-offload** (new)

- Supervises a VPP process: startup config, core placement, IRQs moved off VPP's cores. Any VPP whose binary-API CRCs match is accepted at attach. ([#105](https://github.com/unredacted/packetframe/pull/105), [#121](https://github.com/unredacted/packetframe/pull/121), [#238](https://github.com/unredacted/packetframe/pull/238))
- Routes come from fast-path's resolved FIB, `fallback-default` included, with readback verify and a drift scan. ([#123](https://github.com/unredacted/packetframe/pull/123), [#266](https://github.com/unredacted/packetframe/pull/266))
- NIC MCAM steering per port: `port … steer on`, `direction src|dst|both`, trunks with `vlans all`, bridged VLANs through a BVI. `steer-capacity` enlarges the NIC's rule table. The steering lever reloads without a restart. ([#127](https://github.com/unredacted/packetframe/pull/127), [#128](https://github.com/unredacted/packetframe/pull/128), [#190](https://github.com/unredacted/packetframe/pull/190), [#249](https://github.com/unredacted/packetframe/pull/249), [#255](https://github.com/unredacted/packetframe/pull/255), [#258](https://github.com/unredacted/packetframe/pull/258))
- `steer-exempt` keeps chosen destinations on the kernel path; the exemption tripwire reports kernel routes VPP lacks, for IPv4 and IPv6. ([#189](https://github.com/unredacted/packetframe/pull/189), [#192](https://github.com/unredacted/packetframe/pull/192), [#281](https://github.com/unredacted/packetframe/pull/281))
- `local-route` / `local-route6` deliver traffic to hosts on attached VLANs. VPP resolves new neighbours itself (glean); glean and ARP-reply counters are exported. ([#190](https://github.com/unredacted/packetframe/pull/190), [#282](https://github.com/unredacted/packetframe/pull/282), [#287](https://github.com/unredacted/packetframe/pull/287))
- IPv6: `v6 on` loads the IPv6 table into VPP. `v6-divert <vlans>|untagged` on a `port` line diverts TCP and UDP over IPv6 addressed to the router's MAC. `steer-keep6` keeps services that accept new sessions on the kernel path; DNS (destination port 53) and BGP (TCP 179, both directions) are built-in keeps. ([#278](https://github.com/unredacted/packetframe/pull/278), [#279](https://github.com/unredacted/packetframe/pull/279), [#280](https://github.com/unredacted/packetframe/pull/280))
- Router-owned IPv6 that `v6-divert` sends to VPP returns to the kernel over a hand-back veth, guarded by a stateless ACL in VPP that admits only replies. ([#283](https://github.com/unredacted/packetframe/pull/283))
- `loopback-address6` gives VPP a global source for its ICMPv6 errors; `drift-accept6` acknowledges an IPv6 drift finding. ([#285](https://github.com/unredacted/packetframe/pull/285), [#288](https://github.com/unredacted/packetframe/pull/288))
- `packetframe detach --keep-vpp` restarts the daemon while VPP forwards. Without a usable route ledger the next start reads VPP's FIB instead, on the eBPF tier meanwhile (a few minutes on a full table); the `adoption_path` event says which path ran. ([#253](https://github.com/unredacted/packetframe/pull/253), [#277](https://github.com/unredacted/packetframe/pull/277))
- Per-port health rows in `packetframe status`, gauges in the metrics textfile, and remedies that name commands the module accepts. ([#114](https://github.com/unredacted/packetframe/pull/114), [#129](https://github.com/unredacted/packetframe/pull/129))

**neigh-snoop** (new)

- Learns third-party ARP/ND pairs on IX-facing bridges from a receive-only socket, installs them as `NUD_STALE`, and never overrides a confirmed entry. ([#212](https://github.com/unredacted/packetframe/pull/212), [#218](https://github.com/unredacted/packetframe/pull/218), [#215](https://github.com/unredacted/packetframe/pull/215))
- Persists its table per bridge (`persist-dir`, `seed-max-age`) and picks up a recreated bridge by name. ([#217](https://github.com/unredacted/packetframe/pull/217))
- `bridge <iface> ix-mode` stops fast-path's resolver sending proactive probes on that bridge. ([#213](https://github.com/unredacted/packetframe/pull/213))
- `frr-gate` reconciles FRR's next-hop prefix-lists from what was learned and measures route-server coverage. ([#216](https://github.com/unredacted/packetframe/pull/216))

**guard** (new, experimental)

- A tc-egress frame policer for IX-facing interfaces: per-target ARP/NS rate limit, LLDP drop, foreign-source-MAC drop and a broadcast/multicast catch-all, each class `monitor` or enforce. **Not validated on the reference vendor kernel**; run every class in `monitor` first. ([#204](https://github.com/unredacted/packetframe/pull/204)–[#207](https://github.com/unredacted/packetframe/pull/207), [runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/guard.md))

**fast-path**

- `integrity-authority birdc [path] | frr upstream <ip> … | none` names what attests the route mirror is complete. The default is the local `birdc`, as in 0.2.7; `frr` reads FRR 10 through `vtysh` on a configurable `interval`. Restart-only. ([#173](https://github.com/unredacted/packetframe/pull/173), [#232](https://github.com/unredacted/packetframe/pull/232), [#236](https://github.com/unredacted/packetframe/pull/236))
- `route-source bgp … anyip` listens on a phantom address, so FRR can feed routes over iBGP from a non-loopback address. ([#196](https://github.com/unredacted/packetframe/pull/196))
- `bridge-resolve auto|on|off`: bridge egress short-circuit, on by default (see Upgrading). ([#78](https://github.com/unredacted/packetframe/pull/78))
- `fdb-pin on`: FDB-pinned direct-to-port egress through a multi-member bridge. Opt-in, restart-only. ([#85](https://github.com/unredacted/packetframe/pull/85))
- `fib-cache on`: a destination cache in front of custom-FIB lookups. Default off. ([#79](https://github.com/unredacted/packetframe/pull/79))
- `coalesce …`: NIC interrupt coalescing at attach, restored by `detach`. Restart-only. ([#269](https://github.com/unredacted/packetframe/pull/269))
- `local-prefix6`: the connected fast path for IPv6, with NDP kept off it. ([#72](https://github.com/unredacted/packetframe/pull/72))
- `attach <iface> tc`: a tc-ingress datapath (custom-fib only). It costs more CPU per packet than generic XDP, so it is not recommended. ([#75](https://github.com/unredacted/packetframe/pull/75))
- New counters: the softnet `time_squeeze` export, and `err_parse_tc` split by bounds check. ([#184](https://github.com/unredacted/packetframe/pull/184), [#138](https://github.com/unredacted/packetframe/pull/138))

**probe** (`packetframe feasibility`)

- `vpp.sysctl-hugepages` detects a boot-persistent hugepage sysctl, priced at the running kernel's page size. It is a rollout gate with its own verdict bucket. ([#201](https://github.com/unredacted/packetframe/pull/201), [#225](https://github.com/unredacted/packetframe/pull/225))
- Flags per-packet IRQ coalescing. ([#84](https://github.com/unredacted/packetframe/pull/84))

**CLI and operations**

- The event log (`packetframe events`) is on by default at `<state-dir>/events.log`; `event-log <path>|off` and `event-log-max <size>` change it. ([#289](https://github.com/unredacted/packetframe/pull/289))
- The systemd unit caps the restart loop (`StartLimitBurst=3` in 300 s), sets `KillMode=process` so a stop does not kill a VPP kept for adoption, and adds `LogsDirectory=packetframe`. ([#224](https://github.com/unredacted/packetframe/pull/224), [#242](https://github.com/unredacted/packetframe/pull/242))
- Restart-required refusals quote the full restart command. ([#273](https://github.com/unredacted/packetframe/pull/273))
- Release artifacts include `CHANGELOG.md`, `conf/example.conf` and the runbooks. ([#294](https://github.com/unredacted/packetframe/pull/294))
- Built with Rust 1.98.1; building from source needs 1.98 or later. ([#296](https://github.com/unredacted/packetframe/pull/296))

**Fixes**

- fast-path routes only frames addressed to the router. ([#271](https://github.com/unredacted/packetframe/pull/271))
- fast-path re-probes lost nexthops and tracks redirect targets live, and `status` no longer hides traffic that takes the kernel path. ([#220](https://github.com/unredacted/packetframe/pull/220))
- The anyip reconcile no longer dumps the whole FIB, and failed custom-FIB deletes are repaired. ([#223](https://github.com/unredacted/packetframe/pull/223), [#154](https://github.com/unredacted/packetframe/pull/154))
- A vpp-offload failure degrades that module and leaves fast-path running. ([#237](https://github.com/unredacted/packetframe/pull/237))
- `status`, `reconfigure` and `detach` recognise a running daemon when run from a newly installed binary; `detach` no longer proceeds under a live daemon. ([#164](https://github.com/unredacted/packetframe/pull/164))
- `log-level` takes effect and reloads with SIGHUP; 0.2.7 parsed it and ignored it. ([#169](https://github.com/unredacted/packetframe/pull/169))

### Known limitations

- A fast-path restart still bounces the link on drivers where XDP attach and detach reset the port (a few lost pings), because fast-path does not adopt pins across a restart.
- IPv6 is steered by frame, not address: only TCP/UDP arriving on a VLAN listed in `v6-divert` is offloaded, so list every upstream VLAN. The allowlist does not scope what is diverted, and diverted IPv6 bypasses the kernel's forward-path netfilter. ([runbook](https://github.com/unredacted/packetframe/blob/v0.5.0/docs/runbooks/vpp-offload.md#v6-divert-steering))
- VPP's own glean output (the ARP requests and neighbour solicitations it sends) bypasses guard, which polices kernel tc egress.
- Native XDP is refused on rvu-nicpf interfaces on kernels without upstream commit 04f647c8e456 (Linux 6.8), including the reference vendor kernel, where native attach panics. Use `generic` or `auto`.
- The .deb runs no maintainer scripts: run `systemctl daemon-reload` after every install.
- MCAM steering rules have survived one vendor provisioning push on one firmware release. Survival across firmware releases is untested. Nothing re-asserts stripped rules automatically; the 30 s readback reports them as `steering DEGRADED`.

### Install and verify

When upgrading, run steps 1 and 2 above first.

```sh
ARCH=$(dpkg --print-architecture)   # amd64 or arm64
curl -LO "https://github.com/unredacted/packetframe/releases/download/v0.5.0/packetframe_0.5.0_${ARCH}.deb"
curl -LO https://github.com/unredacted/packetframe/releases/download/v0.5.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
dpkg -i "packetframe_0.5.0_${ARCH}.deb" && systemctl daemon-reload
```

Tarballs for `{aarch64,x86_64}-unknown-linux-{gnu,musl}` are attached below.

**Full changelog:** https://github.com/unredacted/packetframe/compare/v0.2.7...v0.5.0

[0.6.0]: https://github.com/unredacted/packetframe/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/unredacted/packetframe/compare/v0.2.7...v0.5.0
