# Event log: operator guide

PacketFrame keeps its own small, persistent log of the operationally significant things it does — steering up and down, verify results, restarts and the adoption path each one took, reconfigure outcomes, module health transitions, teardowns. Everything else still goes to stdout and the journal.

## Contents

- [Why it exists](#why-it-exists)
- [Where it is](#where-it-is)
- [Reading it](#reading-it)
- [Format](#format)
- [Event kinds](#event-kinds)
- [Rotation and size](#rotation-and-size)
- [When it cannot write](#when-it-cannot-write)

## Why it exists

On appliances where journald is capped for the whole box and another daemon fills it (UniFi OS is the reference case: 80 MB shared, under two hours of history), the journal no longer holds last night by the morning. Neither the cap nor the noisy neighbour can be changed durably — the vendor rewrites both. The event log is a file PacketFrame owns, with only a few events an hour in steady state, so a week of history fits comfortably in its bound.

It carries **transitions and outcomes only**. Periodic stats lines, per-route and per-packet detail stay in the journal; the two are complementary, and the event log's timestamps are what you use to find the right window in the journal while it still has it.

## Where it is

| Config | File |
|---|---|
| nothing | `<state-dir>/events.log` (`/var/lib/packetframe/state/events.log` by default) |
| `event-log /path/to/events.log` | that file |
| `event-log off` | no event log |

`event-log-max <size>` bounds each file (default `10M`; accepts `K`/`M`/`G`, 64K–1G).

**On appliances whose root filesystem is reset by firmware upgrades, point `event-log` at persistent storage.** A log that is wiped with the firmware is gone exactly when you need it — the morning after an upgrade that went wrong. On UniFi OS that means a path under the data partition that survives upgrades rather than the default under `/var/lib`.

**Symlinks in the path.** The daemon writes as root, so it does not follow a symlink an unprivileged user could have planted. A symlinked *directory* in the path is followed only when root alone could have made it: the link is owned by root, and so is the directory holding it, which group and others cannot write. That covers an appliance whose persistent storage is itself a root-owned symlink — `/data` pointing into a storage mount, say — so `event-log /data/packetframe/events.log` works as written. The link's target is checked the same way, hop by hop, up to 8 links (a loop is refused). Any other symlink is refused, and the error on `packetframe status` says why (who owns the link or its directory, or that the directory is group/world-writable) — point `event-log` at the resolved path (`readlink -f`) instead. A symlink at the file itself (or at its `.1`) is never followed. The state files under `state-dir` keep the stricter rule: no symlink anywhere in their path.

Both directives are **restart-only**: the writer owns an open file. A reload that changes them logs a warning and keeps the current file until the next restart; `packetframe status` shows the file the daemon is actually writing.

## Reading it

```sh
sudo packetframe events                         # everything, oldest first
sudo packetframe events --since 12h             # 90s, 30m, 12h, 2d, 1w
sudo packetframe events --since 2026-09-27T06:00:00Z
sudo packetframe events --module vpp-offload    # daemon, vpp-offload, fast-path, guard, neigh-snoop, event-log
sudo packetframe events --json | jq .           # as stored, one object per line
packetframe events --file ./events.log          # a copy pulled off a router
```

It reads the rotated `.1` then the current file, so the output is continuous across a rotation; both are opened before either is read, and re-opened if a rotation lands between the two opens, so a generation is never skipped. Records are streamed and printed as they are read, so memory stays at one record whatever the file sizes; a line longer than 64 KiB is not a record and is skipped and counted. It works without the daemon running. Human output is one line per event: timestamp, level, module, kind, the `detail` sentence, then the remaining fields in brackets.

`packetframe status` ends with a section saying where the log is, how full it is, and — from the daemon's last health snapshot — how many events were written, dropped or lost, and the error if the daemon cannot write it. When a daemon has published a snapshot, the section describes the file that daemon is writing; if the config now names a different one (a restart-only edit, reloaded), that appears on its own line as `after restart: …`.

## Format

Newline-delimited JSON, one object per event:

```json
{"ts":"2026-09-27T06:12:03.412Z","module":"vpp-offload","event":"steering_up","level":"info","detail":"allowlisted traffic is diverted to VPP; the eBPF tier remains the failover"}
{"ts":"2026-09-27T06:14:40.007Z","module":"fast-path","event":"module_health","level":"warn","detail":"bgp-listener: session down","from":"healthy","to":"degraded"}
```

| Key | Meaning |
|---|---|
| `ts` | RFC 3339, UTC, millisecond precision — when the transition happened, not when it was written |
| `module` | The module the event is about; `daemon` for process-level events, `event-log` for the log's own |
| `event` | A stable, machine-readable kind (below) |
| `level` | `info`, `warn` or `error` |
| everything else | The event's fields: usually `detail` (a sentence), plus counts and reasons. String fields are capped at 1024 characters |

## Event kinds

Kinds are stable: scripts and alerts may key on them.

**Process (`module: daemon` unless noted)**

| Kind | When | Fields |
|---|---|---|
| `process_start` | `packetframe run` read its config | `version`, `pid`, `config` |
| `process_stop` | The daemon exits | `reason` (`signal`, `breaker`, `error`), `stage` and `detail` on error |
| `module_attached` | A module came up (`module`: that module) | `attachments` |
| `module_start_failed` | A degrading module did not come up and the daemon ran on without it | `stage`, `degraded`, `detail` |
| `circuit_breaker_tripped` | The breaker fired and every module is being detached | `detail` |
| `reconfigure_refused` | A SIGHUP's config was refused whole; nothing applied | `stage` (`parse`, `validate`), `detail` |
| `reconfigure_applied` | One module applied a SIGHUP's config (`module`: that module) | — |
| `reconfigure_failed` | One module did not (`module`: that module; the others did, nothing rolled back) | `detail` |
| `module_health` | A module's overall health changed and held for two polls (~10 s) (`module`: that module) | `from`, `to` (`healthy`, `degraded`, `unhealthy`, `unknown`), `detail` (the failing subsystems) |
| `detach` | `packetframe detach` finished, or a start cleared a gone daemon's pins as `detach --keep-vpp` would | `trigger` (`operator`, or `start`), `outcome`, `all`, `keep_vpp`, `vpp` (`kept`, `none` for `--keep-vpp` with no VPP configured or on record, `torn-down`, `teardown-failed`, `out-of-scope`), `route_ledger` (the fast-path route ledger: `kept`, `removed` by `--drop-ledger`, `absent`, `remove-failed`), `detail` on failure |

**vpp-offload**

| Kind | When | Fields |
|---|---|---|
| `steering_up` | Allowlisted traffic diverted to VPP | `detail` |
| `steering_down` | Traffic returned to the eBPF tier | `cause` (`unsteer`, `nothing-to-steer`) |
| `steering_restored` | An adopted VPP took the traffic back while the fallback was not ready | `detail` |
| `steer_failed` | A steer or restore-steer failed; repeats of the same failure are recorded once. With `rules_remain: true` the rollback left rules in the NIC and traffic matching them is still on VPP | `action`, `reason`, `rules_remain` |
| `steer_held` | The [first-steer hold](vpp-offload.md#the-first-steer-hold-vpp-caught-up-and-a-verify-that-covers-the-table) kept a steer that would divert more traffic onto VPP from the NIC. Not a failure: nothing was attempted and nothing changed — with `steered: true` the rules already installed keep forwarding and traffic stays on VPP; with `steered: false` traffic stays on the eBPF tier. The reason says what clears it; repeats of the same reason are recorded once | `reason`, `steered` |
| `unsteer_failed` | Steering could not be removed; the VF is withheld | `reason` |
| `verify_passed` / `verify_failed` / `verify_incomplete` | A verify finished | `outcome`, `seeded`, `may_steer`; a re-run of a stale verdict (one that failed only on what the table outgrew, or one the table has outgrown) carries `outcome`, `rerun: true` and `cause` instead, and decides nothing itself |
| `unresolvable_routes` | The set of named unresolvable routes changed (at most once a minute) | `ipv4`, `ipv6` (`<prefix> via <nexthop> [dev <device>] (<why>)`, `; `-separated, then `+K more`); `ipv6_accepted`, present only when an `unresolvable-accept6` names an unresolvable route: those routes, which `ipv6` leaves out. `info` instead of `warn` when they are all there is; `detail: none` once nothing is unresolvable, accepted or not |
| `ix_waiting_routes` | The unresolvable IPv4 routes [waiting on exchange members](vpp-offload.md#routes-waiting-on-an-exchange-member-unresolvable-ix) not heard from yet changed (at most once a minute). `info`: waiting blocks and degrades nothing | `routes` (how many wait), `nexthops` (`<nexthop> (<n> routes)`, most routes first, `; `-separated, then `+K more next hop(s)`); `detail: none` once nothing waits |
| `adoption_path` | How a start took over VPP's FIB | `path` (`preserved-ledger`, `readback`, `readback-deferred`, `fresh`), `routes` |
| `preserved_ledger_rejected` | The preserved route ledger was not used | `stage`: the check that refused it — at bring-up `untrusted`, `too-large`, `unreadable`, `corrupt`, `format-version`, `unremovable`, `process`, `token`, `interfaces`; later `seed`, `fingerprint`, `fingerprint-moved`, `verify` ([table](vpp-offload.md#what-a-keep-vpp-restart-costs-now-the-preserved-route-ledger)) — and `reason` |
| `ledger_preserved` | A preserving stop handed (or failed to hand) the ledger to the next start | `preserved`, `routes` or `reason`, `state` |
| `vpp_killed` | A VPP this daemon spawned died of a signal (warn) | `signal` (the signal it died of: `SIGABRT` for any VPP fault, since VPP's handler ends in `abort()`; `SIGKILL`, … for a kill), `vpp_signal` (the fault VPP's handler logged, `SIGSEGV`, `SIGBUS`, …, from its output; `none` if it logged none or there is no output), `core_dumped`, `pid`, `output` (its stdout and stderr, or `none (no diagnostics directory)`; [where things are](vpp-offload.md#vpp-died-of-a-signal-its-output-and-its-core)) |
| `vpp_restart` | One step of a `packetframe vpp restart` (warn when `refused`, `incomplete`, `superseded` or `failed`) | `request` (the id the command printed), `outcome` (`refused`, `begun`, `loaded`, `steered`, `incomplete`: the fresh VPP is up but its verify was incomplete, `superseded`: a newer restart replaced it (`superseded_by`), `failed`), `done` (the request's last event); `begun`: `was_steered`, `will_steer`, `old_pid`, `binary`, `api_check`, `stopped_ms`, `undead`; `loaded`/`steered`: `api_ms`, `ready_ms`, `steered_ms`; `refused`/`failed`: `detail`. Times from the request reaching the supervision loop; with IPv6 carried, `loaded`/`steered` are the IPv4 half and `v6_half_steered` the IPv6 one ([procedure](vpp-offload.md#vpp-upgrade-without-a-daemon-restart)) |
| `vpp_teardown` | The supervisor ordered VPP torn down | `cause`, `from_state`, `to_state`; with `cause: Wedged` also the evidence: `silent_ms`, `counted_ms`, `budget_ms`, `steered`, `unanswered_probes`, `last_probe_error`, `vpp_wait_ms`, `loop_gap_ms`, `stalls_excused` ([reading them](vpp-offload.md#a-teardown-with-causewedged)) |
| `handback_ready` / `handback_held_back` | The IPv6 hand-back path changed readiness; the v6 half of steering follows it | `detail` |
| `keep_queue0_fallback` | A port's driver refused an RSS-action keep rule or stored it without RSS, so that port's keeps deliver to PF queue 0. Once per port per daemon | `port`, `detail` (the driver's answer) |
| `kernel_path_dropping` | A steered port's kernel path started dropping frames (`dropping: true`), or stopped (`false`). At most one `true` per port every ten minutes | `port`, `dropping`, `drops_per_second`, `queue0_share`, `keep_form` |
| `kernel_queue_dead` | A steered port's kernel receive queues were found dead (warn, `dead: true`): they take no frames while the NIC drops every frame RSS hashes to them. `dead: false` when none is any more ([what to do](vpp-offload.md#dead-receive-queues-kernel-queues-dead)) | `port`, `dead`, `queues` |
| `kernel_queue_avoid` | PacketFrame took a steered port's dead receive queues out of its RSS table (info, `applied`), could not (warn, `failed`), finds frames still reaching them (warn, `leaking`), put the table back after a port re-open or on `packetframe detach` (info, `restored`; never on an unsteer or restart), could not put it back (warn, `restore_failed`), or found the table changed by something else and wrote nothing (info, `left`) ([what to do](vpp-offload.md#dead-receive-queues-kernel-queues-dead)) | `port`, `action`, `queues`, `detail` |
| `vpp_tx_count_negative` | A steered VPP's send queue reads a driver count below zero (warn), once per queue per VPP: the driver no longer bounds what it hands the queue, so a burst can overfill it and the NIC disable it ([what to do](vpp-offload.md#a-send-count-below-zero-vpp-send-count-below-zero)) | `interface`, `device`, `queue`, `count`, `size` |
| `resync_released` | An adopted resync's deferred diff ran. `door: quiet` when the route source loaded and went quiet; `door: seeded` when the [seeded-mirror door](vpp-offload.md#the-steered-diff-and-a-seeded-mirror) released it while the replay was still streaming | `door`, `path` (`preserved-ledger`, `readback`, `readback-deferred`), `steered`, `routes` (the mirror the walk read), `unchanged`, `upserts`, `replaces`, `additions`, `withdrawals` |
| `seeded_door_refused` | A steered seeded adoption's early diff would withdraw, replace or add more than 1% of one family's routes VPP holds, so the two ledgers disagree and the diff waits for the replay to go quiet (warn). Once per restart | `family` (`ipv4`, `ipv6`; `ipv4` when both are over), `adopted` (that family's), `withdrawals`, `replaces`, `additions`, `allowance` |
| `fresh_hold_released` | A fresh VPP's convergence stopped holding verify back. `door: authority` when the completeness authority confirmed the table; `door: seeded` when the [seeded fresh door](vpp-offload.md#a-fresh-vpp-and-a-seeded-mirror) released it over a whole route-ledger seed while the authority's only objection was upstreams still loading | `door`, `routes` (the mirror then), `load_ms` (from the fresh resync's start, the time VPP took to take the whole table), and where that time went: `vpp_main_cpu_ms` / `vpp_main_wait_ms` for VPP's main thread and `sender_cpu_ms` / `sender_wait_ms` for the daemon's sending thread, on CPU and runnable but waiting for one. A `*_cpu_ms` near `load_ms` names the side that was the limit; a large `*_wait_ms` a thread starved of CPU. `drain_ms`: of `load_ms`, the time the supervision thread spent in the drain that sends the routes, and `api_wait_ms` of that the time blocked waiting on VPP's replies; neither thread running nor waiting with `api_wait_ms` large reads as VPP's socket answering slowly, not a CPU limit. `source_wait_ms`: of `load_ms`, the time VPP already held everything the mirror did and the hold waited on the route source or its authority (a seed's replay, a feed still dumping); the rest is VPP's load itself. `authority_asked`: how many times the hold asked the completeness authority for a check before its interval, each time VPP held the whole mirror and the mirror had changed since the last ask. `v6_owed`: IPv6 routes not yet in VPP when the hold let go; under `v6 on` a fresh convergence finishes once IPv4 is in, and IPv6 keeps loading ([IPv4 first](vpp-offload.md#a-fresh-vpp-steers-ipv4-first-the-ipv6-half-follows-its-own-table)). `sender_core` and `sender_moved_ms` when the sending thread, starved of CPU, was moved onto VPP's main core, and how far into the load ([the core fence](vpp-offload.md#the-core-fence-during-a-fresh-load)) |
| `v6_half_held` | A steer went in with IPv4 only because a fresh VPP's IPv6 table is not in yet; the IPv6 half follows on its own ([IPv4 first](vpp-offload.md#a-fresh-vpp-steers-ipv4-first-the-ipv6-half-follows-its-own-table)). Only where a port carries `v6-divert` | `reason` (`loading`, `incomplete`, `mismatch`), `v6_installed` |
| `v6_table_ready` | The fresh VPP's IPv6 table is in and its check passed: the IPv6 half of steering may go in. A warning when `admitted: incomplete-grace` | `admitted` (`checked`, `resolved`: its last unresolvable routes resolved, `incomplete-grace`: let in after 10 minutes with routes still missing), `load_ms` (since the fresh resync began), `routes`, `incomplete` (routes missing: unresolvable, withheld, refused by VPP or link-local only) |
| `v6_table_failed` | The IPv6 table check found VPP disagreeing with the ledger (warn): the IPv6 half stays held until a VPP restart rebuilds the table. IPv4 is unaffected | `mismatches`, `routes` |
| `v6_half_steered` | The IPv6 half of steering followed IPv4 | `gap_ms` (from the IPv4-only steer) |
| `cores_fenced` | VPP was spawned, and every top-level cgroup but the daemon's own (`system.slice` under the packaged unit) was kept off its main and worker cores for the fresh load ([the core fence](vpp-offload.md#the-core-fence-during-a-fresh-load)) | `allowed` (the CPUs they were given), `vpp_cores`, `cgroups`, `threads_pinned` (self-pinned threads the release puts back) |
| `cores_released` | The core fence was let go and what it changed was put back. `reason`: `loaded` (VPP left Syncing with its table, IPv6 included), `vpp-down`, `deadline` (held 10 min), `shutdown`, or `stale` (a fence a daemon died holding, released at the next attach or `detach`) | `reason`, `held_ms`, `cgroups`, `threads_restored`, `threads_gone`, `sender_restored` (the sending thread has its own CPUs back), `failures` and `failed` (what could not be put back; the event is a warning then) |
| `nic_irqs_moved` | NIC queue IRQs that attach had moved off VPP's cores were found back on them (a port re-opened: a speed change, a udapi reconfig) and were moved off again ([IRQ affinity before attach](vpp-offload.md#irq-affinity-before-attach)). Checked every 2 s; reported at most once per 5 min, with everything moved since the last | `irqs`, `ifaces`, `vpp_cores` |
| `pf_mailbox_held` | A fresh VPP's attach pass opened devices, so the kernel PF rx-mode kicks were held until it was over and no PF-side message shared the NIC mailbox with VPP's buffer-pool setup ([the kernel PF waits for the attach pass](vpp-offload.md#the-kernel-pf-waits-for-the-attach-pass)). A warning when a step was slow enough to be a timed-out VF message and the kicks also waited out the kernel's relay of it | `ports` (kicked after it), `opened`, `held_ms`, `waited_ms`, `slowest_step`, `slowest_ms` |
| `port_waiting` | A member port is administratively down, so the driver takes no ntuple rule on it: its rule table, `steer-capacity` and steering wait until it comes up ([a port that is down](vpp-offload.md#a-member-port-that-is-administratively-down)). At start (`at: start`) or when it goes down later | `port`, `at` (at start only) |
| `port_in_service` | A waiting member port came up: `steer-capacity` is applied to it and the steering is planned again with it, from `Ready` or `Steered` | `port` |
| `port_reshaped` | A steering member's kernel bridge changed under it (it joined or left the bridge, or its VLANs or receive MACs moved): the steering is planned again once VPP holds what the plan diverts | `port` |

**fast-path**

| Kind | When | Fields |
|---|---|---|
| `wan_egress_repaired` | `wan-egress` put back policy rules that had disappeared from the kernel while the config was unchanged. At most one every five minutes; repairs in between are counted in the next one | `added`, `removed`, `suppressed`, `main_priority` |
| `route_ledger_preserved` | A clean stop wrote (or failed to write) the route mirror as the route ledger. Not emitted with `route-ledger off` or without a `route-source` | `preserved`; when true `routes_v4`, `routes_v6`, `advertisements`, `bytes`, `encode_ms`, `write_ms`, `attested` (the completeness authority vouched for the mirror written), and `unconfirmed_for_secs` when some routes had not been re-confirmed by a live session; when false `reason` |
| `route_ledger_seeded` | A start seeded the route mirror from the ledger, or a standby from its adopted replica | `routes_v4`, `routes_v6`, `advertisements`, `age_secs`, `writer_version`, `took_ms`, `attested` (its writer's authority vouched for it, under the authority this start runs), `origin` (`ledger`, or `replica`), `failed` when some prefixes could not be installed. [Seed timing](packetframe-fib.md#measuring-a-seed-under-traffic) adds `seed_chunk_ms` (wall time inside the chunks), `seed_cpu_ms` and `seed_wait_ms` (on CPU and runnable but waiting during those chunks, when available), and `seed_cpu_moves` (completed moves to quieter CPUs) |
| `route_ledger_replica_push` | `route-ledger-replica push`: the first push the standby kept, the first failure, and the first success after one (not every interval) | `ok`, `to`; when true `routes_v4`, `routes_v6`, `bytes`, `snapshot_ms`, `transfer_ms`, `attested`; when false `reason` (the standby's own reason when it rejected the push) |
| `route_ledger_replica_receive` | `route-ledger-replica listen`: the first push kept, and each change of rejection reason (warn) | `ok`; when true `routes_v4`, `routes_v6`, `age_secs`, `attested`, `skew_secs`; when false `reason` (`auth`, `connection`, `protocol`, `deadline`, `too-large`, `key`, `clock-skew`, `write`, or a seed refusal such as `too-old` or `identity`), `detail` |
| `route_ledger_replica_adoption` | Once per process, when the route source first connects: the standby seeded from its replica, or did not | `adopted`; when true `routes_v4`, `routes_v6`, `age_secs`, `attested`; when false `reason` (`mirror-not-empty`, `seeded-at-start`, `missing`, or a seed refusal), `detail` |
| `dry_run_released` | `dry-run until-seeded` let go: the route mirror was whole, and the fast path forwards from here ([dry-run until-seeded](packetframe-fib.md#dry-run-until-seeded)). `trigger: seed-whole` when a whole, attested route-ledger seed applied; otherwise `authority-attested` when the completeness authority first attested the mirror, or, with no authority, `initiation-complete` at the route source's first End-of-RIB | `trigger`, `held_ms` |
| `route_ledger_refused` | A start did not seed (warn for the faults, info for the expected outcomes); the mirror loads cold | `reason` (`missing`, `disabled`, `forwarding-mode`, `no-route-source`, `unreadable`, `unremovable`, `corrupt`, `format-version`, `identity`, `too-old`, `clock`, `peer-id`), `detail` |
| `route_ledger_reconciled` | The route source's first completed dump after a seed garbage-collected what it did not re-advertise | `gc_removed` |
| `feed_gc_held` | The route source's End-of-RIB arrived over routes from before its session while the FRR authority did not read every upstream loaded, so the GC is [held](packetframe-fib.md#the-gc-over-earlier-routes-waits-for-frrs-upstreams). Once per session that holds | `over` (`seed` for an unreconciled route-ledger seed, `earlier-session` after a reconnect), `unconfirmed` (over a seed: seeded advertisements not re-advertised yet), `detail` (why) |
| `feed_gc_released` | A held GC was let go; over a seed, `route_ledger_reconciled` follows | `over`, `trigger` (`upstreams-loaded`, `max-age`, `authority-silent`), `held_secs` |
| `neigh_resolver_restarted` | The neighbour resolver's loop exited, or made no progress for 30 s outside a wait on the FIB programmer, and the daemon replaced it (warn). The new loop re-reads the kernel and announces what the old one missed ([triage](packetframe-fib.md#symptom-nexthops-stuck-incomplete-while-the-kernel-neighbour-is-reachable)) | `cause` (`stalled`, `failed`, `returned`), `detail`, `restarts`, `ran_for_s`, `backoff_ms`; `silent_ms` with `stalled` |
| `nexthop_resolve_slow` | A next hop carrying routes has been unresolved for 30 s since it was registered (`cause: seed` from the route ledger, `new`) or lost (`lost`) (warn). Once per unresolved stretch; at most 16 an hour, the next hops with the most routes first ([reading it](packetframe-fib.md#slow-next-hops-in-the-event-log)) | `nexthop`, `routes`, `cause`, `waited_secs`, `reading`, `detail`; the programmer's `asked`, `queue_full`; the resolver's `served`, `kicked`, `suppressed`, `skipped`, `timed_out`, `no_route`, `probe_failed`, `cache_hit`, `first_served_secs` (when it served one); the kernel's `kernel_failed`, `kernel_gone` (on the probed device), `kernel` (the last read-back); `dev`, `link`, `carrier_changes` (when known); `slow_nexthops` |
| `nexthop_resolved_late` | A next hop `nexthop_resolve_slow` reported has resolved. None follows if its routes are withdrawn first or the daemon stops | the same fields over the whole stretch, without `slow_nexthops`, and `resolved_dev` |

**The log itself (`module: event-log`)**

| Kind | When | Fields |
|---|---|---|
| `events_dropped` | The queue was full; recorded ahead of the next event written | `count` |
| `event_log_recovered` | Writes succeed again after a failure | `lost`, `error` |

A restart reads as `route_ledger_preserved` and `ledger_preserved` (both written by the stopping daemon before it records its exit) → `process_stop` → `process_start` → `module_attached` … → `route_ledger_seeded` → `adoption_path` → `resync_released` (an adopted VPP's diff; `door: seeded` while the replay still streams) → `verify_passed` → `steering_up` (or `steering_restored`), then `route_ledger_reconciled` once the route source's replay finishes. A reboot over a whole seed reads `route_ledger_seeded` (`attested: true`) → `cores_fenced` → `pf_mailbox_held` → `adoption_path` (`fresh`) → `fresh_hold_released` (`door: seeded`) → `cores_released` (`reason: loaded`) → `verify_passed` → `steering_up`. Under `v6 on` with IPv6 still loading, `cores_released` waits for `v6_table_ready`, after `steering_up`; where a port carries `v6-divert`, `v6_half_held` follows `steering_up` and `v6_half_steered` follows `v6_table_ready`; with `feed_gc_held` wherever FRR's early End-of-RIB lands among them, and later `feed_gc_released` → `route_ledger_reconciled`. A next hop still unresolved 30 s into the seed adds `nexthop_resolve_slow` (`cause: seed`), and `nexthop_resolved_late` when it resolves. A bgpd restart under a running daemon reads `feed_gc_held` (`over: earlier-session`) → `feed_gc_released`. A crash loop reads as a column of `process_start` / `process_stop` pairs.

## Rotation and size

When the next line would take the file past `event-log-max`, it is renamed to `<file>.1` — replacing the previous `.1` — and a fresh file is started. At most two files exist, so the log never takes more than twice the bound. At a few hundred bytes an event and a few events an hour, the default 10 MiB holds months.

Whenever the writer opens the file — at start, after a rotation, when recovering from a write failure — each generation already over the bound (left by a larger `event-log-max`) is trimmed to its **newest** whole lines within it, streamed through a temp file and renamed over the original. The older lines were already outside what the bound promises; the newest are what the log is read for. So lowering `event-log-max` takes effect at the next restart rather than months later when the old file rotates out.

Each event is one `write(2)` as soon as it arrives; there is no fsync per event (flash wear). The file is synced once on a clean stop. A power cut can lose the last few seconds of events, and at worst tears the last line, which `packetframe events` skips and counts. A line torn by a failed write (ENOSPC part-way through) is **truncated away** when the file is next opened, so the next record starts on a line of its own instead of being welded to the fragment; the fragment was an event already counted as lost.

## When it cannot write

The event log can never block or fail the data plane or a module. Events go through a bounded in-memory queue to one writer thread; a full queue drops the event and counts it (`events_dropped`). A write that fails — disk full, permissions, a symlink where the file should be (refused, never followed), a symlinked directory root did not make (see [Where it is](#where-it-is)) — costs **one** `WARN` in the journal, the error on `packetframe status`, and nothing else. The writer retries every 30 s — on that schedule, whether or not new events arrive; while it is failing, events are counted as lost without touching the disk. When a write succeeds again it records `event_log_recovered` with how many events the outage cost, and logs that in the journal too.
