# Vendored VPP API definitions

The `.api.json` files here are the **wire-format source of truth** for
the vpp-offload binary-API codegen: `generated.rs` is produced from
them, and the transport's CRC handshake refuses, at attach time, any
VPP whose messages disagree with what they describe. The module is
generic over VPPs — it does not care who built the one on the router,
only that the CRCs match.

`SOURCE.json` is the provenance: the verbatim `manifest.json` of the
release this bundle was extracted from. Nothing here attests itself —
CI downloads that release's `vpp-api-json.tar.gz` and byte-compares
every vendored file against it (and `SOURCE.json` against the
release's manifest), so a half-done re-vendor cannot merge in either
direction. The whitelist of which files are vendored lives in the
codegen (`crates/tools/vpp-api-codegen`), which loads exact
`<name>.api.json` filenames and therefore ignores `SOURCE.json` and
this README.

Builds for our UniFi fleet publish from
[unredacted/vpp-unifi](https://github.com/unredacted/vpp-unifi); any
release that ships a `vpp-api-json.tar.gz` + `manifest.json` +
`SHA256SUMS` in the same shape would do.

## Version compatibility — what "works with" means

The version in `SOURCE.json` is the **attested** VPP: the one these
definitions verifiably came from. The **compatible** set is wider and
defined operationally: any VPP whose CRCs for the whitelisted messages
match — the handshake answers that per box, at attach, before a single
route is programmed. Two consequences that are easy to miss:

- **The whitelist is the contract, not the VPP release.** A new VPP
  can change a hundred messages this module never speaks and remain
  fully compatible; compatibility is defined over the ~89 messages the
  module actually uses. This is why the vendored bundle stays a small
  whitelist rather than the whole API surface — every vendored file
  widens what counts as a breaking change.
- **A few messages are optional** (`OPTIONAL_MESSAGES` in
  `src/vpp_api/transport.rs`): the `mss_clamp` plugin's, which only a
  configured `mss-clamp vlan` uses. A VPP without them, or with them in
  another shape, still attaches; the difference is reported by name only
  when a clamp is configured.
- **Incompatibility is loud and early, never adaptive.** One build of
  packetframe speaks exactly one wire format. There is no version
  negotiation and no "close enough": a mismatched CRC is refused by
  message name at attach, so an old packetframe against a new VPP (or
  vice versa) fails with a sentence naming the message, not with
  mis-encoded routes.

## When a new VPP version releases

Nothing moves on its own — pins are release tags, and the fleet keeps
running what it runs until someone performs the sequence below.
Adopting a new version has exactly two possible shapes, distinguished
by the `generated.rs` diff at step 3 of the re-vendor:

- **No wire drift** (diff empty): the bump is pure paperwork.
  Existing packetframe binaries already speak the new VPP — the
  handshake passes with either side upgraded first.
- **Wire drift** (diff shows moved fields / changed CRCs): the diff is
  the review surface — it shows exactly which messages changed shape.
  A new packetframe release is required, and existing binaries refuse
  the new VPP by name at attach until it ships.

Rollback in either direction is independent — old release tags stay
published, and VPP's cadence is deliberately decoupled from
packetframe's (this is why VPP was never bundled into packetframe's
.deb).

## The gate: no VPP is published that packetframe does not work with

vpp-unifi publishes a VPP only after packetframe has been checked
against it, in the same workflow run, before the publish job and
gating it. For each pin, on the debs it just built, against a
packetframe checkout (`main` unless the run names another ref):

- **The sampler plugin** builds and passes its live-VPP smoke test
  (`.github/actions/sampler-plugin` with `vpp-debs`: real packets
  through both feature arcs, reconfigure, a VPP restart, and a plugin
  for another VPP refused while VPP still starts).
- **The binary API** has not drifted (`.github/scripts/vpp-api-drift.sh`
  on the candidate's `vpp-api-json.tar.gz`): `generated.rs` regenerates
  byte-identical from it.
- **The CLI text** still parses (`.github/actions/vpp-cli-compat` with
  `vpp-debs`, running `.github/scripts/vpp-cli-compat.sh`). vpp-offload
  reads `show ip[6] fib summary` (keep-VPP adoption's fingerprint),
  `show errors`, `show ip neighbor-stats` and `show interface` over
  `cli_inband`, and a release can reword those with no API change. A
  scratch VPP is given routes in two tables and both families, glean and
  null-node traffic, and each parser must recover exactly what went in
  (`crates/modules/vpp-offload/tests/vpp_cli_compat.rs`, whose header
  lists every parse site; a new one goes there).

All three live here, so what "works with packetframe" means changes with
packetframe, not with a copy in vpp-unifi. A bump PR there (the weekly
watch's or a hand-made one) runs the same check with publishing off,
and its result is on the PR.

None of this makes packetframe depend on vpp-unifi: the dependency runs
only vpp-unifi → packetframe. This repo's CI runs the same three checks
on fd.io's own release packages (`vpp-fdio` in `.github/workflows/ci.yml`,
Ubuntu, arm64 and amd64, the release pinned by `FDIO_VPP` there), so a
VPP built by neither this repo nor vpp-unifi is checked on every PR.

When the candidate fails, packetframe is fixed first, on a branch:
the `vpp-plugin` pin for a header change (as v26.10 needed), or a
re-vendor for wire drift. Take the candidate's bundle from the failing
run's workflow artifact instead of a release (step 2 below, with
`gh run download <run> -R unredacted/vpp-unifi -n <tag>` in place of
`gh release download`, and that artifact's `manifest.json` as
`SOURCE.json`). Then dispatch vpp-unifi's build with
`packetframe-ref=<that branch>`: once the gate passes against it, the
release publishes, this repo's CI byte-binding passes, and the branch
can merge. Until then no gateway can be given that VPP from a release.

## Re-vendoring (a VPP version bump)

Order matters — the artifact must exist before this repo can bind to
it:

1. Bump the gateway pins in vpp-unifi (`pins/efg-bullseye.toml` and
   `pins/efg-trixie.toml`, together), merge; its CI builds, verifies
   and publishes the new tags (~45 min).
2. Here, from the repo root. A pin that builds a commit on a release's
   stable branch publishes `vpp-<ref>-<commit:9>-<platform>-...`; one
   that builds the bare tag publishes `vpp-<ref>-<platform>-...`:

   ```sh
   tag=vpp-<ref>-<commit:9>-<platform>-bullseye-arm64
   dir=$(mktemp -d)
   gh release download "$tag" -R unredacted/vpp-unifi -D "$dir" \
     -p vpp-api-json.tar.gz -p manifest.json -p SHA256SUMS
   (cd "$dir" && sha256sum -c SHA256SUMS --ignore-missing)
   mkdir "$dir/api" && tar xzf "$dir/vpp-api-json.tar.gz" -C "$dir/api"
   for f in crates/modules/vpp-offload/vpp-api/*.api.json; do
     cp "$(find "$dir/api" -name "$(basename "$f")")" "$f"
   done
   cp "$dir/manifest.json" crates/modules/vpp-offload/vpp-api/SOURCE.json
   cargo run -p packetframe-vpp-api-codegen -- \
     crates/modules/vpp-offload/vpp-api \
     crates/modules/vpp-offload/src/vpp_api/generated.rs
   ```

3. Commit all of it together. Read the `generated.rs` diff — a moved
   field is a wire-format change and deserves a look, not a rubber
   stamp. CI re-runs the byte-binding and the regenerate-and-diff.

## Vendoring one more file (same release)

Whitelisting a message whose definition lives in a file not vendored
yet (`ip6_nd.api.json` arrived this way, for
`sw_interface_ip6nd_ra_config`) is not a version bump: `SOURCE.json`
does not change. Take the file from the SAME release it names, so CI's
byte-binding still holds:

```sh
tag=$(jq -r '"vpp-\(.vpp_ref)\(if (.vpp_branch // "") != "" then "-" + .vpp_commit[0:9] else "" end)-\(.platform)-\(.distro|sub("^debian-";""))-\(.arch)"' \
  crates/modules/vpp-offload/vpp-api/SOURCE.json)
dir=$(mktemp -d)
gh release download "$tag" -R unredacted/vpp-unifi -D "$dir" \
  -p vpp-api-json.tar.gz -p SHA256SUMS
(cd "$dir" && grep ' vpp-api-json\.tar\.gz$' SHA256SUMS | sha256sum -c -)
mkdir "$dir/api" && tar xzf "$dir/vpp-api-json.tar.gz" -C "$dir/api"
cp "$(find "$dir/api" -name <name>.api.json)" crates/modules/vpp-offload/vpp-api/
```

then add `<name>` to the codegen's `FILES`, the messages to `MESSAGES`
(with the why, like every entry there), regenerate, and commit the
three together. Its `imports` must already be vendored, or the type
closure fails at codegen.

No cross-version adoption on routers: upgrading a box is
detach → install → attach (see `docs/runbooks/vpp-offload.md`).
