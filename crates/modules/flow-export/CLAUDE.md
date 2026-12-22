# flow-export

Turns sampled packets into sFlow v5 or IPFIX flow records for collectors. Runbook: `docs/runbooks/flow-export.md`.

**Inputs**

- fast-path's sampler: `SAMPLE_CFG` and the `SAMPLES` BPF ring buffer, read through `fast-path/src/sample_ring.rs`, plus its port registry. It is a ring buffer because UniFi's kernel lacks CONFIG_BPF_EVENTS, so `bpf_perf_event_output` fails there.
- VPP's sampler plugin, through sampler-shm (`vpp.rs`). It owns `desired.conf`, binds each generation to one VPP process's port snapshot from `common/src/sampler_ports.rs`, and reads a sample only through its own generation's binding.
- `kernel-sample`, this module's own tc-ingress sampler: BPF crate in `bpf/`, `kernel.rs`, records in `tc_links.rs`, guard's attach pattern.

**Output**

- `flows.rs` is the bounded flow cache; `ipfix_out.rs` writes per privacy profile. Origin ASes come from the `AsnTable` in `common/src/fib/asn.rs`, which fast-path's programmer fills.
- One sFlow data source per port. Pools come from `rx_packets` plus VPP's per-interface counts.
- A 100 ms worker (`pf-flow-export`, placed with the control plane) sits behind traits, so it runs against fakes on any host.

**Coverage and failure**

- Coverage is per port and path (`xdp`, `tc`, `vpp`, `kernel`), with per-collector submission rows. `common/src/flow_coverage.rs` also publishes it as the `FlowCoverage` handle for the planned DDoS mitigation: stale after 1 s, and it reports submission, never receipt.
- A failed start degrades rather than aborts (`REPORT_RESIDUAL` in the loader).
- `feasibility.rs` holds the advisory probes, including the plugin's `.vlib_plugin_registration` version, which CI's plugin job checks against dpkg.
- `packetframe flow-export interfaces` prints the ifIndex map for collectors.

**Tests**: the root end-to-end tests drive fast-path's real XDP program, the kernel sampler over veths, and a real sampler tmpfs with the test process standing in for VPP, into a local UDP collector.
