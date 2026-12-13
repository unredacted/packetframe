#![cfg(all(target_os = "linux", feature = "fast-path"))]

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn invoke(command: &str, mode: &str) -> Output {
    // procfs can never satisfy the required bpffs check. The old loader
    // still ran the trial before looking at the result of that check.
    let mut child = Command::new(env!("CARGO_BIN_EXE_packetframe"))
        .args([command, "--config", "/dev/stdin"])
        .env("RUST_LOG", "debug")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.take().unwrap(),
        "global
  bpffs-root /proc/self
  state-dir /proc/self
  event-log off
module fast-path
  forwarding-mode packetframe-fib
  attach lo {mode}
  allow-prefix 192.0.2.0/24"
    )
    .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn only_explicit_feasibility_attempts_a_trial() {
    // The positive control must never have permission to attach to lo.
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    if !status
        .lines()
        .any(|line| line == "CapEff:\t0000000000000000")
    {
        eprintln!("run this test unprivileged");
        return;
    }
    for mode in ["generic", "native", "auto", "tc"] {
        let run = invoke("run", mode);
        let log = String::from_utf8_lossy(&run.stderr);
        assert_eq!(run.status.code(), Some(1), "{mode}: {log}");
        assert!(
            log.contains("required kernel capabilities missing") && log.contains("bpffs"),
            "{mode}: {log}"
        );
        assert!(!log.contains("starting XDP trial attach"), "{mode}: {log}");

        let check = invoke("feasibility", mode);
        let log = String::from_utf8_lossy(&check.stderr);
        assert_eq!(
            log.matches("starting XDP trial attach").count(),
            1,
            "{mode}: {log}"
        );
        let json: serde_json::Value = serde_json::from_slice(&check.stdout).unwrap();
        let rows = json["capabilities"].as_array().unwrap();
        let trial = rows
            .iter()
            .find(|row| row["name"] == "xdp.attach.lo")
            .unwrap();
        assert_eq!(trial["required"], false);
    }
}
