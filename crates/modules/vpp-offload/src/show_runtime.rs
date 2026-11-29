//! VPP's `show runtime` text, parsed.
//!
//! The per-node runtime counters (calls, vectors, clocks per node per
//! thread) are in the stats segment only when VPP starts with `statseg {
//! per-node-counters on }`, which PacketFrame's startup.conf does not set
//! (its collector walks every node on every thread every interval). So
//! `packetframe vpp runtime` reads them as text over `cli_inband`, the
//! one view that does: a read-only command on VPP's main thread, and the
//! only CLI text `packetframe vpp` parses.
//!
//! The layout, from VPP 26.10's `vlib/cli.c` (`show_node_runtime` and
//! `format_vlib_node_stats`): per thread, a `Thread <n> <name> (lcore
//! <core>)` line, a `Time …, <s> sec internal node vector rate <r>
//! loops/sec <l>` line (VPP's own recent window), a `vector rates in …`
//! line (averages since the last `clear runtime`), a column title, and
//! one row per node: name (cut at 30 characters and then run straight
//! into a quoted state for process nodes), state, then Calls, Vectors,
//! Suspends, Clocks (an average since the last clear) and Vectors/Call.
//! Rows are read from the right, five numbers, because the name and the
//! state are the part whose spacing varies.

use serde::Serialize;

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Thread {
    pub index: u32,
    pub name: String,
    pub core: Option<u32>,
    /// VPP's own recent figures (its "internal" window, 10 s by default).
    pub vector_rate: Option<f64>,
    pub loops_per_sec: Option<f64>,
    pub nodes: Vec<Node>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Node {
    pub name: String,
    pub calls: u64,
    pub vectors: u64,
    pub suspends: u64,
    /// Clocks per vector (or per call, for a node that took none), as an
    /// average since VPP started or its runtime was last cleared.
    pub clocks: f64,
}

/// Parse `show runtime`. Lines it does not recognise are skipped; a reply
/// with no `Thread` line parses to nothing, which the caller reports.
pub fn parse(text: &str) -> Vec<Thread> {
    let mut threads: Vec<Thread> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Thread ") {
            if let Some(th) = parse_thread_line(rest) {
                threads.push(th);
            }
            continue;
        }
        let Some(cur) = threads.last_mut() else {
            continue;
        };
        if t.starts_with("Time ") {
            let tok: Vec<&str> = t.split_whitespace().collect();
            for (i, w) in tok.iter().enumerate() {
                match *w {
                    "rate" => cur.vector_rate = tok.get(i + 1).and_then(|v| v.parse().ok()),
                    "loops/sec" => cur.loops_per_sec = tok.get(i + 1).and_then(|v| v.parse().ok()),
                    _ => {}
                }
            }
            continue;
        }
        if let Some(n) = parse_node_row(t) {
            cur.nodes.push(n);
        }
    }
    threads
}

/// `0 vpp_main (lcore 15)`
fn parse_thread_line(rest: &str) -> Option<Thread> {
    let mut tok = rest.split_whitespace();
    let index = tok.next()?.parse().ok()?;
    let name = tok.next()?.to_string();
    let core = rest
        .split("lcore ")
        .nth(1)
        .and_then(|s| s.trim_end_matches(')').trim().parse().ok());
    Some(Thread {
        index,
        name,
        core,
        ..Default::default()
    })
}

fn parse_node_row(t: &str) -> Option<Node> {
    let tok: Vec<&str> = t.split_whitespace().collect();
    if tok.len() < 6 {
        return None;
    }
    let n = tok.len();
    let calls = tok[n - 5].parse().ok()?;
    let vectors = tok[n - 4].parse().ok()?;
    let suspends = tok[n - 3].parse().ok()?;
    let clocks: f64 = tok[n - 2].parse().ok()?;
    tok[n - 1].parse::<f64>().ok()?;
    // A process node's state is quoted, and a name cut at 30 characters
    // runs straight into it: `dhcp6-pd-reply-publisher-proce"event wait"`.
    let name = tok[0].split('"').next().unwrap_or("").to_string();
    if name.is_empty() {
        return None;
    }
    Some(Node {
        name,
        calls,
        vectors,
        suspends,
        clocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed from VPP 26.10 on the reference hardware, with a worker
    /// section in the layout `format_vlib_node_stats` prints.
    pub const SAMPLE: &str = "\
Thread 0 vpp_main (lcore 15)
Time 3259.7, 10.000000 sec internal node vector rate 0.00 loops/sec 273401.19
  vector rates in 0.0000e0, out 0.0000e0, drop 0.0000e0, punt 0.0000e0
             Name                 State         Calls          Vectors        Suspends      Packet-Clocks   Vectors/Call
api-rx-from-ring               \"any wait\"                0               0           10322          5.77e3            0.00
dhcp6-pd-reply-publisher-proce\"event wait\"               0               0               1          1.03e2            0.00
pci/0002:04:00.1-process       \"any wait\"                1               0           12922          3.37e9            0.00
sasc-session-expiry            \"suspended\"               0               0            3247          6.24e2            0.00
    events pending,
startup-config-process        \"not started               1               0               1          1.99e3            0.00
---------------
Thread 1 vpp_wk_0 (lcore 16)
Time 3259.7, 10.000000 sec internal node vector rate 1.53 loops/sec 1371385.44
  vector rates in 1.2000e3, out 1.1000e3, drop 0.0000e0, punt 0.0000e0
             Name                 State         Calls          Vectors        Suspends      Packet-Clocks   Vectors/Call
ethernet-input                   active               4000            6120               0          4.10e1            1.53
ip4-lookup                       active               4000            6120               0          2.70e1            1.53
octeon0/0-rx                    polling         1230000000            6120               0          9.12e4            0.00
";

    #[test]
    fn parses_threads_and_nodes() {
        let t = parse(SAMPLE);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].name, "vpp_main");
        assert_eq!(t[0].core, Some(15));
        assert_eq!(t[0].loops_per_sec, Some(273401.19));
        assert_eq!(t[0].vector_rate, Some(0.0));
        let names: Vec<&str> = t[0].nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "api-rx-from-ring",
                "dhcp6-pd-reply-publisher-proce",
                "pci/0002:04:00.1-process",
                "sasc-session-expiry",
                "startup-config-process"
            ]
        );
        assert_eq!(t[0].nodes[2].clocks, 3.37e9);
        assert_eq!(t[1].index, 1);
        assert_eq!(t[1].core, Some(16));
        assert_eq!(t[1].vector_rate, Some(1.53));
        assert_eq!(
            t[1].nodes[2],
            Node {
                name: "octeon0/0-rx".into(),
                calls: 1_230_000_000,
                vectors: 6120,
                suspends: 0,
                clocks: 9.12e4,
            }
        );
    }

    #[test]
    fn nothing_recognisable_parses_to_nothing() {
        assert!(parse("unknown input `show runtim'\n").is_empty());
        assert!(parse("").is_empty());
    }
}
