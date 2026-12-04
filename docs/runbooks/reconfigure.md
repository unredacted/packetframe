# Reconfigure (SIGHUP): operator guide (v0.2.4+)

What `packetframe reconfigure` and `systemctl reload packetframe` do, what's hot-reloadable, and what still needs a full restart. The wiring landed in v0.2.4; before that, the README's `systemctl reload packetframe` line was aspirational.

## Contents

- [Quick reference](#quick-reference)
- [What's hot-reloadable](#whats-hot-reloadable)
- [What requires a restart](#what-requires-a-restart)
- [How the handshake works](#how-the-handshake-works)
- [Error semantics](#error-semantics)
- [Operating under systemd](#operating-under-systemd)

## Quick reference

```sh
# Edit /etc/packetframe/packetframe.conf, then:
sudo packetframe reconfigure                # synchronous; exits non-zero on parse error
sudo systemctl reload packetframe           # equivalent; both end up sending SIGHUP

# Inspect the latest reconfigure result:
cat /var/lib/packetframe/state/last-reconfigure.timestamp
# OK <unix_ns>                              : config parsed + every module reconciled
# ERR parse: <message>                       : config didn't parse; daemon kept old config
# ERR module: <name>: <message>; ...         : at least one module's reconcile() failed
```

The CLI returns immediately on parse failure (exit non-zero, message on stderr). On success it polls the marker file for up to 5s and returns 0 once the daemon has acknowledged.

## What's hot-reloadable

These directives can be added, removed, or changed under SIGHUP without re-attaching XDP:

| Directive | Map(s) updated | Notes |
|---|---|---|
| `allow-prefix`, `allow-prefix6` | `ALLOW_V4`, `ALLOW_V6` | Delta diff vs in-kernel state |
| `block-prefix` | `BLOCK_V4` | v0.2.4+; wired up alongside reconfigure |
| `dry-run on/off` | `CFG.dry_run` | Single-byte write |
| `dry-run until-seeded` | `CFG.dry_run` | Held (1) until the route mirror has been whole once, then 0; a reload of the same file never holds again, and `on`/`off` win as before |
| `forwarding-mode {kernel-fib\|packetframe-fib\|compare}` | `CFG.flags` bits 3-4 | Atomic |
| `mss-clamp …` (all four grammars) | `MSS_CLAMP_V4/V6` + `MSS_CLAMP_BY_IFACE` + `CFG.mss_clamp_global` | v0.2.4+; value changes also pick up |
| `wan-egress …` | (none — kernel policy rules, `proto 199`) | Added, changed or removed; the keep set also follows `allow-prefix` and `local-prefix` edits. Reconciled before the reload returns; the outcome is on the `wan-egress` status row (see [packetframe-fib.md](packetframe-fib.md#wan-egress)) |
| (auto) VLAN-subif resolution | `VLAN_RESOLVE` | Re-scanned from `/proc/net/vlan/config` |
| (auto) Redirect devmap | `REDIRECT_DEVMAP` | Re-scanned from `/sys/class/net` |
| `log-level` | (none — userspace tracing filter) | v0.5.0+; applied before the module loop, so the reconcile it is on logs at the new level. **No effect while `RUST_LOG` is set** — see below |
| neigh-snoop `prefix`, `deny-mac`, `peer`, `seed-max-age`, `install-rate`, `table-max`, `coverage-interval`, `frr-gate` interval/remove-after, `rs-coverage-interval`, `rearm-failed` | (none — userspace engine state) | applied on the next engine tick; a `table-max` shrink evicts least-recently-seen entries |
| vpp-offload `steer`, per-port `direction`, `steer-direction`, `steer-exempt`, `v6-divert`, `steer-keep6` | NIC ntuple (MCAM) rules | applied as a steering reconcile, with no VPP restart and no resync; `packetframe reconfigure` reports whether the change took effect, was refused, or was withdrawn (see [vpp-offload.md](vpp-offload.md), "The canary ladder") |
| vpp-offload `drift-accept6` | (none — drift-scan state) | applied at the next drift scan |
| vpp-offload `unresolvable-accept6` | (none — `fib-v6` reporting state) | applied when the supervision loop next publishes status, without waiting on it |
| guard class rules (`arp-ns-ratelimit`, `bcast-mcast-ratelimit`, `lldp`, `foreign-src`: rates, burst, monitor↔enforce) | `GUARD_CFG` | no reattach; the module is experimental (see [guard.md](guard.md)) |
| flow-export `sample-rate`, `header-bytes`, `collector`, `privacy-local-prefix`, `flow-cache` | `SAMPLE_CFG`, `KSAMPLE_CFG`; VPP's `desired.conf` | `packetframe reconfigure` returns once the export worker runs the new values, fast-path's and the kernel sampler's both or neither, and fails, changing nothing, if it cannot; `systemctl reload` doesn't wait for that. VPP's plugin follows from its next `desired.conf` (see [flow-export.md](flow-export.md#rate-and-cost)) |

`log-level` is the one entry here that touches no BPF map: it swaps the
daemon's tracing filter in place. Raising to `debug` to watch a canary
steer or a route mirror converge, and dropping back after, is a reload
rather than a restart.

Two things to know about it:

- **`RUST_LOG` in the daemon's environment wins, for the life of the
  process.** Env beats file, which keeps per-module overrides like
  `RUST_LOG=info,packetframe_fast_path::fib::integrity=debug` working —
  no whole-process level can express those. A daemon started with
  `RUST_LOG` set logs a single line saying the config directive is being
  ignored, the first time it would have applied one; clearing the
  environment variable needs a restart, since only a restart re-reads it.
- **`log-level debug` on a forwarding box is loud.** It is a whole-process
  level, not a per-module one. Reload it back down when you are done
  rather than leaving it on.

Adds-before-removes ordering: a renamed prefix (remove + add of the same value) never has a window where neither exists.

## What requires a restart

These need a full daemon restart — and note that a plain `systemctl
restart packetframe` is **not sufficient**: bpffs pins survive SIGTERM
(SPEC §8.5) and PacketFrame never adopts pins from a prior invocation, so the
new process refuses startup and systemd crash-loops with the FIB
frozen. The working sequence is:

```sh
systemctl stop packetframe && packetframe detach --all && systemctl start packetframe
```

(~30–60 s slow-path window between detach and re-attach; the kernel
routing table carries traffic if your routing daemon exports to it.)
The directives that require it:

- **`attach` directives (interface added or removed).** XDP attach mutates kernel-side state and risks brief link bounce on some drivers (SPEC §11.8). The reconcile path explicitly logs a warning and skips attach-set changes; your delta does not silently apply.
- **`route-source` config (PacketFrame FIB only).** The RouteController's runtime is started at attach. Editing the BGP/BMP listener address or peer-AS requires bringing the runtime down and back up.
- **`circuit-breaker` thresholds.** The breaker sampler thread reads its config at thread start; it doesn't currently observe SIGHUP.
- **`local-prefix` / `local-prefix6` directives (PacketFrame FIB only).** The connected-fast-path resolver is similarly attach-time-bound. Both families are collected once at attach and handed to the resolver; editing either and reloading leaves the running set untouched with no warning.
- **`coalesce` (NIC interrupt coalescing).** Written to each attached NIC once at attach and reversed at detach from `<state-dir>/coalesce.json`. Unlike the silent entries in this list, a reload whose `coalesce` line differs from the running one is **refused by name** (the CLI exits non-zero with ``daemon rejected: fast-path: `coalesce` changed ...``), and fast-path applies nothing else from that reload.
- **`bpffs-root`, `state-dir`.** Used at module load only; baked into the running daemon's pin paths and the metrics file location.
- **vpp-offload: everything but the steering inputs, `drift-accept6` and `unresolvable-accept6`** — `port` membership, `cores`, `vlans`, `expected-routes`, `hugepages`, `steer-capacity`, `v6`, `loopback-address`/`loopback-address6`, `local-route`/`local-route6`, `require-table-complete`, `vpp-binary`. VPP fixes these at start; a reload that changes one is **refused by name**. On a steered box, the same-version restart that keeps VPP forwarding is `systemctl stop packetframe && packetframe detach --keep-vpp && systemctl start packetframe`, which itself refuses when the edit is one VPP cannot adopt across; see [vpp-offload.md](vpp-offload.md).
- **guard `interface` lines, neigh-snoop `bridge` lines (and `ix-mode`), `persist-dir`, and the `frr-gate` list names.** Attach-time bound.
- **flow-export `source-address` and `kernel-sample`.** The exporter's identity to its collectors, and filters attached at start. A reload that changes either is **refused by name**.
- **`fdb-pin`.** The pin chains and the FDB subscription live in the resolver, built at attach.
- **`event-log`, `event-log-max`.** The event log's writer owns its open file for the life of the process. A reload that changes either logs a `WARN` and keeps writing the old file; `packetframe status` names the file actually being written. See [`event-log.md`](event-log.md).

If you change one of these in the config and reload, the daemon keeps using the old value silently (with a `WARN`-level log line for attach-set changes). Restart is the only way through.

## How the handshake works

1. The daemon writes `/var/lib/packetframe/state/packetframe.pid` after attach succeeds and removes it on clean exit.
2. `packetframe reconfigure` (or systemd's `ExecReload=`) reads the PID file and cross-checks `/proc/<pid>/comm == "packetframe"` to defend against stale-PID-after-process-recycle.
3. The CLI snapshots the mtime of the ack-marker file (`last-reconfigure.timestamp`), then sends SIGHUP via `kill(2)`.
4. The daemon's signal loop catches SIGHUP, re-parses the config, and calls `Module::reconfigure()` on each loaded module. Per-module errors are logged but not fatal. Partial-update state is strictly better than halting mid-reconcile.
5. The daemon writes `OK <unix_ns>` (or `ERR <reason>`) to the marker file via write-then-rename.
6. The CLI polls every 100 ms for up to 5s. When the marker's mtime advances, it reads the body and exits accordingly.

If the daemon doesn't ack within 5s, the CLI exits with a "wedged daemon" message. In practice this only fires if the SIGHUP was lost (kernel signal queue full, extremely unlikely) or the reconcile path itself hangs (no observed cases).

## Error semantics

| CLI exit | Cause | Daemon state |
|---|---|---|
| 0 | `OK` marker observed | New config in effect |
| non-zero, `parse error: ...` on stderr | Config didn't parse | Daemon is **still running with the old config** |
| non-zero, `daemon rejected: <module>: ...` | At least one module's reconcile failed | Other modules reconciled; the failing module retains old map state |
| non-zero, `daemon not running` | PID file absent or stale | Operator action: start the daemon |
| non-zero, `daemon did not acknowledge ... within 5s` | SIGHUP delivered but no marker update | Investigate via `journalctl -u packetframe` |

The "old config preserved on parse error" semantics matter for operators editing live: a typo in the config does not take down the data plane.

## Operating under systemd

The shipped unit at `/lib/systemd/system/packetframe.service` (installed by the `.deb`) wires `ExecReload=/bin/kill -HUP $MAINPID` and `PIDFile=/var/lib/packetframe/state/packetframe.pid`. So:

```sh
sudo systemctl reload packetframe        # equivalent to `packetframe reconfigure`
journalctl -u packetframe --since '5min ago' | grep -i 'sighup\|reconfigure\|reconcile'
```

systemd's `reload` is fire-and-forget; it doesn't poll the ack marker. If you want exit-code-on-failure semantics for scripted use, prefer `packetframe reconfigure` directly.

The unit ships disabled by default (the `.deb` postinst does not auto-enable). After editing the config the first time you'll want:

```sh
sudo systemctl enable --now packetframe
```
