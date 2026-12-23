//! Both readers of the kernel's bridge VLAN tables, fast-path's
//! (`packetframe_common::bridge_vlan`) and this crate's
//! (`fdb::dump_port_vlans`), on a VLAN-filtering bridge with a port that
//! carries no VLAN. Kernels 5.9 to 5.18 (CI's 5.15 guest) report that port
//! with an empty `IFLA_AF_SPEC`, which must not cost the other ports their
//! VLANs.
//!
//! Needs root (`unshare`, `ip`, `bridge`).

#![cfg(target_os = "linux")]

use packetframe_common::bridge_vlan::dump_vlan_records;
use packetframe_vpp_offload::fdb::dump_port_vlans;

fn run(cmd: &str) {
    let mut words = cmd.split(' ');
    let st = std::process::Command::new(words.next().unwrap())
        .args(words)
        .status()
        .unwrap_or_else(|e| panic!("spawn `{cmd}`: {e}"));
    assert!(st.success(), "`{cmd}`");
}

#[test]
#[ignore = "needs root: unshare(CLONE_NEWNET), ip and bridge"]
fn a_port_without_vlans_leaves_the_other_ports_readable() {
    // On a thread of its own, whose namespace the commands inherit.
    std::thread::spawn(|| {
        // SAFETY: unshare affects only this thread's namespaces.
        let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(rc, 0, "unshare: {}", std::io::Error::last_os_error());
        run("ip link add pfbr0 type bridge vlan_filtering 1");
        // The empty port on both sides of the other one in the dump.
        for port in ["pfe0", "pfv0", "pfe1"] {
            run(&format!("ip link add {port} type dummy"));
            run(&format!("ip link set {port} master pfbr0"));
        }
        run("bridge vlan add dev pfv0 vid 100");
        for port in ["pfe0", "pfe1"] {
            run(&format!("bridge vlan del dev {port} vid 1"));
        }

        let records = dump_vlan_records().expect("fast-path's reader");
        let of = |dev: &str| -> Vec<(u16, bool, bool)> {
            let r = records.get(dev).map(Vec::as_slice).unwrap_or_default();
            r.iter().map(|r| (r.vid, r.pvid, r.untagged)).collect()
        };
        assert_eq!(of("pfv0"), [(1, true, true), (100, false, false)]);
        assert_eq!(of("pfbr0"), [(1, true, true)], "the bridge's own");
        assert_eq!(of("pfe0"), []);
        assert_eq!(of("pfe1"), []);

        let ports: Vec<(String, u16, bool)> = dump_port_vlans()
            .expect("vpp-offload's reader")
            .into_iter()
            .map(|e| (e.port, e.vid, e.untagged))
            .collect();
        assert_eq!(
            ports,
            [("pfv0".into(), 1, true), ("pfv0".into(), 100, false)]
        );
    })
    .join()
    .expect("netns test thread");
}
