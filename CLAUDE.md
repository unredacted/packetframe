# CLAUDE.md

<!-- Maintainers: keep this short, it loads into every session. Module internals go in that module's own CLAUDE.md, procedures in docs/runbooks/. -->

## Project overview

PacketFrame is a modular data plane written in pure Rust (eBPF through aya + aya-ebpf). Its core module, **fast-path**, takes forwarded traffic for allowlisted prefixes off the kernel's conntrack/netfilter path via XDP ingress + `bpf_redirect_map`. Forwarding decisions pick between two modes: `kernel-fib` (`bpf_fib_lookup()`, the default and rollback path) or `packetframe-fib` (Option F: LPM-trie FIB populated from a userspace route source, with `FibProgrammer` + `NeighborResolver` under a tokio runtime). Two route-source implementations live in tree: `BgpListener` (passive iBGP, the production path, since bird 2.x/3.x does not implement RFC 9069 Loc-RIB BMP) and `BmpStation` (RFC 7854 + 9069, ready for emitters that ship Loc-RIB like FRR). The other modules are `vpp-offload` (steers allowlisted traffic into a VPP that mirrors fast-path's routes; fast-path stays the fallback), `neigh-snoop`, `guard` and `flow-export`; the status table in `README.md` says which are in production.

The design spec (`SPEC.md`) is deliberately **not** in the repo. Inline code comments cite section numbers ("SPEC.md §4.2") as breadcrumbs for reviewers who have the spec.

## Repo layout

- `crates/common/`: config parser (SPEC.md §6), `Module` trait (§3.2), §2.1 capability probes, PacketFrame FIB trait shapes (`fib/mod.rs`)
- `crates/cli/`: the `packetframe` binary (clap subcommands: `feasibility`, `run`, `detach`, `status`, `reconfigure`, `events`, `fib`, `probe`, `flow-export`, `sampler`, the VPP sampler's lab reader; `vpp`, VPP's statistics from its stats segment in `vpp-offload/src/statseg.rs`, and `vpp restart`)
- `crates/flow-encode/`: pure wire encoders for flow export (sFlow v5, NetFlow v9, IPFIX flows and PSAMP packet reports); no sockets or clocks. Used by the flow-export module and the dev-only `packetframe flow-synth` (`dev-tools` feature, off by default); collector evidence and the requirements it puts on the exporter in `docs/flow-export/collectors.md`
- `crates/modules/fast-path/`: fast-path module including the PacketFrame FIB control plane under `src/fib/`
- `crates/modules/vpp-offload/`: runs and supervises VPP, mirrors fast-path's routes into it over the binary API, and owns the NIC steering rules; Marvell OCTEON NICs only; runbook at `docs/runbooks/vpp-offload.md`
- `crates/modules/flow-export/`: sampled packets to flow collectors as sFlow v5 or IPFIX flow records, from the XDP, tc, VPP and kernel paths; internals in that directory's own `CLAUDE.md`, runbook at `docs/runbooks/flow-export.md`
- `crates/modules/guard/`: tc-egress frame policer (ARP/NS per-target rate limit, LLDP drop, foreign-src-MAC drop, bcast/mcast catch-all) for the IX-facing bridges; runbook at `docs/runbooks/guard.md`
- `crates/modules/neigh-snoop/`: passive ARP/ND neighbour snooper for the IX-facing bridges (receive-only AF_PACKET + cBPF, learns third-party pairs, installs NUD_STALE, persists per bridge, tracks bridges by name, `ix-mode` into fast-path's resolver, FRR next-hop gate feed); runbook at `docs/runbooks/neigh-snoop.md`
- `crates/modules/probe/`: one-shot XDP diagnostic behind `packetframe probe`; not a `Module`, never part of the daemon
- `crates/tools/vpp-api-codegen/`: generates vpp-offload's binary-API types from the vendored `.api.json`; the output is checked in and CI diffs it
- `crates/sampler-shm/`: the shared-memory protocol between PacketFrame and its VPP sampler plugin (flow export): `desired.conf` and `current` text formats, epoch-file layout, SPSC drop-on-full rings and a seqlocked status, all word-atomic; the Linux file operations (size-limited tmpfs check, epoch create/open/reclaim, locks); and the consumer side every reader shares (`coverage::assess`, `follow::Follower` across VPP restarts). Loom models in `tests/loom.rs` (`RUSTFLAGS="--cfg loom"`), two-process stress and root-only tmpfs tests run on CI's arm64 job
- `crates/vpp-plugins/`: the VPP sampler plugin. `pf-sampler-core` (workspace member) holds all its logic — selection, pool indices, the desired.conf → interfaces → status controller, the epoch-file driver — tested on any host; `pf-sampler` is the cdylib glue (node, features, barrier, process node, CLI), excluded from the workspace because it builds only against one VPP's headers, on `vpp-plugin` pinned by commit to the unredacted fork (upstream plus what upstream has not taken yet; the pin comment lists it). CI's `sampler plugin (arm64, VPP)` job builds it in bullseye against the SOURCE.json release and runs it in a real VPP (`pf-sampler/ci/smoke.sh`)
- `conf/example.conf`: reference config per SPEC.md §4.8
- `docs/runbooks/`: one per module or topic, most of them listed in the runbook table in `README.md`; `packetframe-fib.md` is the one for the PacketFrame FIB (healthy state, triage by symptom, cutover + rollback)
- `.github/workflows/`: `ci.yml` (fmt/clippy, one test build whose binaries the privileged native and qemu jobs run, 4× cross-build), `qemu-verifier.yml` (called by ci.yml: those binaries in 5.15 + 6.6 guests under KVM), `release.yml` (tag-triggered tarballs), `hardware-artifacts.yml` (per-main-push aarch64 test-binary + CLI bundle for on-router runs)
- `crates/modules/vpp-offload/vpp-api/`: vendored `.api.json` (the binary-API wire format) + `SOURCE.json`, the manifest of the release they came from. There is deliberately no separate pin file — the module is generic over VPPs (CRC handshake at attach), every fetch pointer derives from SOURCE.json, and CI byte-binds the bundle to its release. VPP for UniFi gateways is built by github.com/unredacted/vpp-unifi; bump procedure in that directory's README.md.

## Build & test

```sh
make test          # cargo test across the workspace
make build         # debug build, host target
make release       # release build, host target
make release-all   # release build for all 4 published targets (requires `cross`)
make lint          # cargo fmt --check + cargo clippy -D warnings
make fmt           # cargo fmt
```

CI runs all of the above plus cross-builds for `{aarch64,x86_64}-unknown-linux-{musl,gnu}`, and the privileged integration tests (`bpf_prog_test_run` fixtures, netns and pinned-map harnesses) both natively and in qemu guests on kernels 5.15 + 6.6. Those run from binaries `build` compiles once, never cargo in the guest; what runs where is the table in `.github/scripts/privileged-tests.sh`, and a new privileged test package goes there.

## How much to test

Run the tests of the crates you changed and `make lint` once each, then `make test` once at the end. Don't benchmark, and don't re-run tests that already passed on unchanged code, unless asked.

The exception is anything that can drop traffic: XDP and tc programs, FIB programming, steering, VPP attach and restart. Check those as much as they need, including the Linux-only tests in a Linux container, because on macOS `make test` and `make lint` skip that code.

## Platform constraints

Linux-only code (BPF syscalls, `/proc/config.gz`, `/proc/sys/...`, bpffs, netlink, PacketFrame FIB control plane) is gated behind `#[cfg(target_os = "linux")]`. Non-Linux hosts get `ENOSYS`-returning stubs so `cargo check`/`cargo test` succeed on macOS dev laptops. On macOS, `packetframe feasibility` correctly reports every BPF capability as **Fail**; that's expected behavior, not a bug to chase. Host macOS `cargo check` skips the Linux-only modules, so code can compile locally and still fail on Linux; CI's cross-builds catch that.

## Toolchain

Stable Rust is pinned only in root `rust-toolchain.toml`: CI reads it from there (`.github/actions/rust-stable-pin`) and Dependabot proposes the bumps. Each BPF crate (`crates/modules/*/bpf/`: fast-path, flow-export, guard, probe) has its own `rust-toolchain.toml` pinning the same nightly (aya-ebpf needs it), and `RUST_NIGHTLY` in the workflows repeats it: move them all together. `bpf-linker` is pinned in CI via `cargo install --locked bpf-linker@<version>`. The nightly and bpf-linker stay hand-pinned. Don't unpin any of these; aya has had breaking API changes across minor versions.

## Error handling

Validate at system boundaries (`bpf()` syscall, sysfs/procfs reads, config parse). Trust framework guarantees inside; no fallbacks for conditions that can't occur. No backwards-compat shims for hypothetical future states; change the code directly when requirements change.

## Spec tethering

Comments reference spec sections, they don't restate them. Don't paraphrase the spec in docstrings unless the spec is genuinely unclear on a point. "SPEC.md §4.4 step 9d" is better than a prose recap that will drift. Read the cited section when touching the cited code.

## Clippy policy

CI runs `cargo clippy --workspace --all-targets --all-features -- -D warnings`. Cross-platform casts that are no-ops on one target but load-bearing on another (e.g. `statfs.f_type as i64`: `i64` already on glibc Linux x86_64, but `u32` on macOS) need a targeted `#[allow(clippy::unnecessary_cast)]` with a comment explaining *why* the cast stays. The pattern is established in [crates/common/src/probe/mod.rs](crates/common/src/probe/mod.rs) and [crates/common/src/probe/bpf.rs](crates/common/src/probe/bpf.rs).

## PR workflow

One feature branch per slice. Commit messages explain **why**, not what the diff already shows. Every CI job must be green before asking for review. Amending unreviewed commits and `git push --force-with-lease` on a feature branch is fine pre-review; force-push to `main` is never fine. For multi-phase work the slicing lives in the plan file; keep PRs scoped to a single slice.

`CHANGELOG.md`'s section is published verbatim as the GitHub release notes, so a PR's entry is one line under its module with its PR link; mechanism, measurements and incident narrative go in the runbook and the PR description. The CHANGELOG and release notes never mention our lab, our gateways or any deployment: no "on the lab", test runs, route counts, port or bridge names from a rig, or dated incidents. A line says what changed and what an operator must know; where it was tested goes in the PR description. A release's section stays near 0.5.0's size and shape (the preamble of `CHANGELOG.md` says what that is), and `release.sh check` fails CI on a section over 20,000 bytes or a line over 800.

## Repo rules

- No site-specific addresses or names anywhere in the repo, commits or PRs: RFC 5737/3849 prefixes and `02:…` MACs only, and no gateway hostnames.
- A `packetframe status` health row is one short line, about 100 characters: the facts, and when it isn't healthy, what is wrong and the fix. Explanations go in the runbook.
- Docs about collectors, hosts and other third-party software are fine; deployment tooling for them (compose files, setup scripts, systemd drop-ins) stays out.
- Stage by explicit path, never `git add -A`: `dist/` often holds large downloaded bundles.

## Installing a VPP deb on a router

Follow vpp-unifi's README sequence exactly. A deb can ship `/etc/sysctl.d/80-vpp.conf` (upstream's does; current vpp-unifi builds remove it), and `VPP_INSTALL_SKIP_SYSCTL=1` does NOT remove it. Left in place it re-applies at every boot, and on a 64K-page kernel it asks for 512 GiB of hugepages, which has bricked a router. The install is not done until, before the next reboot, you have verified that the file is gone and that the `vpp.sysctl-hugepages` row of `packetframe feasibility` is not FAIL. Read the row: the summary line and exit code pass even when it fails.

## What not to change casually

- `SPEC.md` stays out of the repo; it's in `.gitignore`.
- License stays GPL-3.0-or-later, and its three surfaces must agree: `LICENSE` (GPLv3 text), the `Cargo.toml` workspace `license` field, the License section of `README.md`.
- The `Module` trait in [crates/common/src/module.rs](crates/common/src/module.rs) is the public contract for every future module (randomizer, ddos, sampler); breaking changes need a changelog note and coordinated updates.
- Counter indices in the `stats` map (§4.6) are append-only; renumbering breaks operator dashboards.
- Platform cfg gates: don't collapse the Linux-only/non-Linux split without also making the macOS dev loop still work.
- PacketFrame works with any VPP, never only vpp-unifi's builds. Nothing in PacketFrame may require a VPP from unredacted/vpp-unifi or check who built one: the binary API binds by CRC at attach, the CLI parsers read upstream's output, and the sampler plugin builds from source against any VPP's headers (`docs/runbooks/flow-export.md`, "Another VPP"). vpp-unifi depends on PacketFrame (its publish gate runs this repo's checks), never the reverse; CI here may test against its releases as one VPP among any.
