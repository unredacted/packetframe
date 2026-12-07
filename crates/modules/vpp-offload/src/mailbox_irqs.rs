//! The Marvell RVU mailbox interrupts, kept on VPP's main core.
//!
//! ## Why
//!
//! On an OCTEON (RVU) NIC every VF talks to the admin function (AF)
//! through mailboxes, and a VF's messages are relayed by its PF: VPP's
//! octeon driver opening a VF, allocating its queues and creating its
//! buffer pools is a burst of mailbox round trips, each with a 6 s
//! timeout in the relaying PF driver. The mailbox, FLR and ME
//! interrupts of the AF, the PFs and the kernel's own VFs are all
//! registered with the kernel's default mask, so they are delivered on
//! cpu0 — and so is the work they hand off. cpu0 is also where every
//! port's queue-0 IRQ lands, and while a fresh VPP loads, steering is
//! off and the whole transit load runs as XDP softirq on the control
//! cores.
//!
//! On the reference deployment (2026-12-07) that starved the mailbox:
//! every fresh VPP after a wedge logged `AF not responding to VF0
//! messages` on the PF relaying for the VF that owns VPP's shared NPA
//! (buffer pool) LF, the aura inits for a LATER port's queues failed
//! (`NPA_AQ_ENQ` -16, an SMMU fault, `Failed to get pool(N) context`),
//! and VPP brought that port up anyway: receive aura limit 0, send
//! queue full and never draining. Steering then sent the port's traffic
//! into it for 1 h 37 min. Which pools failed varied by restart.
//!
//! The lab reproduced it on demand by starving cpu0 alone during a
//! fresh start (a SCHED_FIFO busy loop): `AF not responding`, VPP's API
//! ready in 6–13 s instead of 2 s, and one restart in five lost the
//! second port's receive pool exactly as above. The same busy loop on
//! another CPU did nothing (0/5), and with these IRQs moved off cpu0 it
//! did nothing either (0/5).
//!
//! ## Where they go
//!
//! VPP's main core. It is the one CPU the IRQ guard keeps free of NIC
//! queue IRQs for as long as VPP runs, so no softirq lands there, and
//! the main thread is not a poll-mode thread: it shares the CPU with an
//! interrupt and a short kernel work item far more gracefully than a
//! worker would (`cores::CoreMap::main`). The mailbox traffic is tiny —
//! a few round trips a second in steady state, a burst at VF open.
//!
//! [`crate::cores`]'s queue-IRQ readers skip these IRQs, so neither the
//! attach-time clearing nor the IRQ guard moves them back off VPP's
//! cores; the guard re-pins them instead ([`crate::irq_guard`]).
//!
//! **Not restored on detach**, for the reason the attach-time queue IRQ
//! moves are not: the mask replaced was the kernel's default, and a
//! reboot re-spreads anyway.
//!
//! Everything here reads `/proc/irq` only: each IRQ's directory holds a
//! subdirectory named after every handler registered on it (`RVUAF
//! Mbox`, `RVUPF1_FLR0`, ...), which is how these are told apart from
//! queue IRQs (`eth4-rxtx-3`).

use std::path::Path;

use crate::cores::{format_cpu_list, parse_cpu_list};

/// Whether a handler name is one of the RVU mailbox family: an `RVU…`
/// name whose last word (after a space or an underscore) is `Mbox`,
/// `FLR` or `ME`, optionally numbered.
///
/// Matches what the AF and PF/VF drivers register: `RVUAF Mbox`,
/// `RVUAF FLR`, `RVUAF ME`, `RVUAFVF Mbox0`, `RVUAFVF FLR1`,
/// `RVUPF1_VF Mbox0`, `RVUPF1_FLR0`, `RVUPF1_ME0`, `RVUPFAF Mbox`,
/// `RVUVFAF Mbox`. Not the AF's error and RAS vectors (`NIX_AF_ERR_INT`,
/// `NPA_AF_RAS`), and not the queue vectors (`eth4-rxtx-3`).
pub fn is_mailbox_action(name: &str) -> bool {
    if !name.starts_with("RVU") {
        return false;
    }
    let Some(last) = name.rsplit([' ', '_']).next() else {
        return false;
    };
    let word = last.trim_end_matches(|c: char| c.is_ascii_digit());
    // The whole name must not be the word itself (`RVU` + digits).
    word != name && matches!(word, "Mbox" | "FLR" | "ME")
}

/// Whether `irq` carries an RVU mailbox handler, read off the handler
/// directories under `proc_irq/<irq>/`. An unreadable directory is
/// "no": the caller then treats the IRQ as it always has.
pub fn is_mailbox_irq(proc_irq: &Path, irq: u32) -> bool {
    let Ok(entries) = std::fs::read_dir(proc_irq.join(irq.to_string())) else {
        return false;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .any(|n| is_mailbox_action(&n))
}

/// Every IRQ under `proc_irq` that carries an RVU mailbox handler,
/// ascending. Empty on a host without an RVU NIC.
pub fn mailbox_irqs(proc_irq: &Path) -> Result<Vec<u32>, String> {
    let entries =
        std::fs::read_dir(proc_irq).map_err(|e| format!("read {}: {e}", proc_irq.display()))?;
    let mut irqs: Vec<u32> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse().ok()))
        .filter(|irq| is_mailbox_irq(proc_irq, *irq))
        .collect();
    irqs.sort_unstable();
    Ok(irqs)
}

/// What one [`pin`] pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// IRQs re-pinned, with the mask each held before.
    pub moved: Vec<(u32, String)>,
    /// IRQs already delivered on the core.
    pub already: usize,
    /// Writes the kernel refused, `"<irq>: <error>"`.
    pub refused: Vec<String>,
}

/// Where `irq` is delivered: `effective_affinity_list`, falling back to
/// `smp_affinity_list` on kernels without the first.
fn delivery(proc_irq: &Path, irq: u32) -> Option<Vec<u16>> {
    let dir = proc_irq.join(irq.to_string());
    let raw = std::fs::read_to_string(dir.join("effective_affinity_list"))
        .or_else(|_| std::fs::read_to_string(dir.join("smp_affinity_list")))
        .ok()?;
    parse_cpu_list(raw.trim()).ok()
}

/// Pin each of `irqs` onto `cpu` unless it is already delivered there.
/// Writes `smp_affinity_list` only; nothing else.
pub fn pin(proc_irq: &Path, irqs: &[u32], cpu: u16) -> Pinned {
    let mut out = Pinned::default();
    let target = format_cpu_list(&[cpu]);
    for &irq in irqs {
        if delivery(proc_irq, irq).is_some_and(|c| c == [cpu]) {
            out.already += 1;
            continue;
        }
        let path = proc_irq.join(irq.to_string()).join("smp_affinity_list");
        let was = std::fs::read_to_string(&path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        match std::fs::write(&path, format!("{target}\n")) {
            Ok(()) => out.moved.push((irq, was)),
            Err(e) => out.refused.push(format!("{irq}: {e}")),
        }
    }
    out
}

/// Move each of `irqs` delivered on one of `busy` onto `safe` (the
/// whole set, as one mask). For while VPP's main core is not known: the
/// IRQs then only stay off VPP's cores, as every release before this
/// placement left them.
pub fn evict(proc_irq: &Path, irqs: &[u32], busy: &[u16], safe: &[u16]) -> Pinned {
    let mut out = Pinned::default();
    if safe.is_empty() {
        return out;
    }
    let target = format_cpu_list(safe);
    for &irq in irqs {
        if !delivery(proc_irq, irq).is_some_and(|c| c.iter().any(|x| busy.contains(x))) {
            out.already += 1;
            continue;
        }
        let path = proc_irq.join(irq.to_string()).join("smp_affinity_list");
        let was = std::fs::read_to_string(&path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        match std::fs::write(&path, format!("{target}\n")) {
            Ok(()) => out.moved.push((irq, was)),
            Err(e) => out.refused.push(format!("{irq}: {e}")),
        }
    }
    out
}

/// Find the mailbox IRQs and pin them onto `cpu`, logging what moved.
/// Never an error: a host without these IRQs has nothing to do, and a
/// refused write leaves the IRQ where the kernel put it, which is how
/// every release before this one ran.
pub fn place(proc_irq: &Path, cpu: u16) -> Pinned {
    let irqs = match mailbox_irqs(proc_irq) {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "could not list IRQs; the NIC mailbox IRQs stay where they are");
            return Pinned::default();
        }
    };
    if irqs.is_empty() {
        return Pinned::default();
    }
    let p = pin(proc_irq, &irqs, cpu);
    if !p.moved.is_empty() {
        tracing::info!(
            irqs = p.moved.len(),
            cpu,
            "NIC mailbox/FLR IRQs pinned onto VPP's main core, off the softirq-loaded control \
             cores: a starved mailbox fails buffer-pool setup when a VF opens"
        );
    }
    if !p.refused.is_empty() {
        tracing::warn!(
            cpu,
            refused = %p.refused.join(", "),
            "the kernel refused to move some NIC mailbox IRQs onto VPP's main core; they stay \
             where they were"
        );
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn the_rvu_mailbox_family_is_recognised() {
        for n in [
            "RVUAF Mbox",
            "RVUAF FLR",
            "RVUAF ME",
            "RVUAFVF Mbox0",
            "RVUAFVF Mbox1",
            "RVUAFVF FLR1",
            "RVUAFVF ME0",
            "RVUPF1_VF Mbox0",
            "RVUPF1_FLR0",
            "RVUPF12_ME0",
            "RVUPFAF Mbox",
            "RVUVFAF Mbox",
        ] {
            assert!(is_mailbox_action(n), "{n}");
        }
    }

    #[test]
    fn queue_error_and_foreign_vectors_are_not() {
        for n in [
            "eth4-rxtx-3",
            "NIX_AF_ERR_INT",
            "NPA_AF_RVU_INT",
            "CPTAFPF Mbox",
            "cgx_fwi_0_0",
            "RVU",
            "RVUAF",
            "RVUAF RAS",
            "Mbox",
            "",
        ] {
            assert!(!is_mailbox_action(n), "{n}");
        }
    }

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(tag: &str) -> Self {
            let mut p = std::env::temp_dir();
            p.push(format!("pf-mbox-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn irq(&self, irq: u32, action: &str, eff: &str) {
            let d = self.0.join(irq.to_string());
            std::fs::create_dir_all(d.join(action)).unwrap();
            std::fs::write(d.join("effective_affinity_list"), format!("{eff}\n")).unwrap();
            std::fs::write(d.join("smp_affinity_list"), "0-17\n").unwrap();
        }

        fn mask(&self, irq: u32) -> String {
            std::fs::read_to_string(self.0.join(irq.to_string()).join("smp_affinity_list"))
                .unwrap()
                .trim()
                .to_string()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_mailbox_irqs_are_listed_and_pinned() {
        let fx = Fixture::new("pin");
        fx.irq(155, "RVUAF Mbox", "0");
        fx.irq(188, "RVUPF1_FLR0", "0");
        fx.irq(194, "RVUPFAF Mbox", "11");
        fx.irq(259, "eth4-rxtx-0", "0");
        fx.irq(166, "NIX_AF_ERR_INT", "0");
        // Not an IRQ directory.
        std::fs::write(fx.0.join("default_smp_affinity"), "3ffff\n").unwrap();

        assert_eq!(mailbox_irqs(&fx.0).unwrap(), vec![155, 188, 194]);
        assert!(is_mailbox_irq(&fx.0, 188));
        assert!(!is_mailbox_irq(&fx.0, 259));
        assert!(
            !is_mailbox_irq(&fx.0, 999),
            "a missing IRQ is not a mailbox one"
        );

        let p = place(&fx.0, 11);
        assert_eq!(
            p.moved,
            vec![(155, "0-17".to_string()), (188, "0-17".to_string())]
        );
        assert_eq!(p.already, 1, "194 already fires on the main core");
        assert!(p.refused.is_empty());
        assert_eq!(fx.mask(155), "11");
        assert_eq!(fx.mask(188), "11");
        assert_eq!(fx.mask(194), "0-17", "already placed: not rewritten");
        assert_eq!(fx.mask(259), "0-17", "a queue IRQ is not touched");
        assert_eq!(fx.mask(166), "0-17", "an AF error IRQ is not touched");
    }

    #[test]
    fn a_host_without_rvu_irqs_changes_nothing() {
        let fx = Fixture::new("none");
        fx.irq(40, "eth0-rx", "0");
        assert_eq!(place(&fx.0, 3), Pinned::default());
        assert_eq!(fx.mask(40), "0-17");
    }
}
