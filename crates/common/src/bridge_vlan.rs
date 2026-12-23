//! Every bridge device's and bridge port's VLAN table, from one AF_BRIDGE
//! `RTM_GETLINK` dump with `RTEXT_FILTER_BRVLAN`: what `bridge vlan show`
//! prints. The rule the tables feed is
//! [`crate::topology::BridgeVlans`].

use std::collections::HashMap;
use std::io;

use netlink_packet_core::{
    DecodeError, Emitable as _, NetlinkDeserializable, NetlinkHeader, NetlinkMessage,
    NetlinkPayload, NlasIterator, ParseableParametrized as _, NLM_F_DUMP, NLM_F_REQUEST,
};
use netlink_packet_route::link::{
    AfSpecBridge, BridgeVlanInfoFlags, LinkAttribute, LinkExtentMask, LinkHeader, LinkMessage,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::nl::bound_recv;
use crate::topology::VlanRecord;

/// One device's answer to the dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeLink {
    pub name: String,
    /// A bridge's port, rather than a bridge, whose records are its own
    /// ("self") VLANs. The kernel names a bridge as its own master here.
    pub is_port: bool,
    /// Empty for a device that carries no VLAN.
    pub vlans: Vec<VlanRecord>,
}

/// One message of the dump, decoded as `netlink-packet-route` does but for
/// an empty `IFLA_AF_SPEC`, which is skipped. Kernels 5.9 to 5.18 send one
/// for a port that carries no VLAN, and 0.34 refuses it, which would fail
/// the dump for every other port too. 1.0 reads it as an empty list.
struct LinkAnswer(LinkMessage);

impl NetlinkDeserializable for LinkAnswer {
    type Error = DecodeError;

    fn deserialize(_: &NetlinkHeader, payload: &[u8]) -> Result<Self, DecodeError> {
        let mut link = LinkMessage::default();
        link.header = LinkHeader::parse(payload)?;
        for nla in NlasIterator::new(&payload[link.header.buffer_len()..]) {
            let nla = nla?;
            if nla.kind() == libc::IFLA_AF_SPEC && nla.value().is_empty() {
                continue;
            }
            link.attributes.push(LinkAttribute::parse_with_param(
                &nla,
                link.header.interface_family,
            )?);
        }
        Ok(Self(link))
    }
}

/// Every bridge's and bridge port's VLAN records, in the kernel's order. A
/// NIC whose driver answers the bridge dump too, alongside its bridge, is
/// there more than once.
///
/// Blocking: each receive is bounded (`crate::nl::RECV_BOUND`). The
/// socket is in the calling thread's network namespace.
pub fn dump_links() -> io::Result<Vec<BridgeLink>> {
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

    let mut socket = Socket::new(NETLINK_ROUTE)?;
    bound_recv(&socket)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;

    let mut link = LinkMessage::default();
    link.header.interface_family = AddressFamily::Bridge;
    link.attributes
        .push(LinkAttribute::ExtMask(vec![LinkExtentMask::Brvlan]));
    let mut msg = NetlinkMessage::from(RouteNetlinkMessage::GetLink(link));
    msg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    msg.header.sequence_number = 1;
    msg.finalize();
    let mut send_buf = vec![0u8; msg.header.length as usize];
    msg.serialize(&mut send_buf);
    socket.send(&send_buf, 0)?;

    let mut out = Vec::new();
    let mut recv_buf = vec![0u8; 64 * 1024];
    'dump: loop {
        let n = socket.recv(&mut &mut recv_buf[..], 0)?;
        let mut offset = 0usize;
        while offset < n {
            let pkt =
                NetlinkMessage::<LinkAnswer>::deserialize(&recv_buf[offset..n]).map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("netlink parse: {e}"))
                })?;
            let len = pkt.header.length as usize;
            if len == 0 {
                break;
            }
            match pkt.payload {
                NetlinkPayload::Done(_) => break 'dump,
                NetlinkPayload::Error(e) => return Err(e.to_io()),
                NetlinkPayload::InnerMessage(LinkAnswer(m)) => out.extend(bridge_link(&m)),
                _ => {}
            }
            offset += len;
        }
    }
    Ok(out)
}

fn bridge_link(m: &LinkMessage) -> Option<BridgeLink> {
    let mut name = None;
    let mut is_port = false;
    let mut vlans = Vec::new();
    for a in &m.attributes {
        match a {
            LinkAttribute::IfName(n) => name = Some(n.clone()),
            LinkAttribute::Controller(master) => is_port = *master != m.header.index,
            LinkAttribute::AfSpecBridge(specs) => {
                for spec in specs {
                    if let AfSpecBridge::VlanInfo(v) = spec {
                        vlans.push(VlanRecord {
                            vid: v.vid,
                            pvid: v.flags.contains(BridgeVlanInfoFlags::Pvid),
                            untagged: v.flags.contains(BridgeVlanInfoFlags::Untagged),
                            range_begin: v.flags.contains(BridgeVlanInfoFlags::RangeBegin),
                            range_end: v.flags.contains(BridgeVlanInfoFlags::RangeEnd),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    Some(BridgeLink {
        name: name?,
        is_port,
        vlans,
    })
}

/// [`dump_links`]' records by device name: a bridge port's own table, and
/// a bridge's "self" table (the VLANs it passes up to its own stack). A
/// device reported more than once has its records merged. A device with no
/// VLANs is absent.
pub fn dump_vlan_records() -> io::Result<HashMap<String, Vec<VlanRecord>>> {
    let mut out: HashMap<String, Vec<VlanRecord>> = HashMap::new();
    for link in dump_links()? {
        if !link.vlans.is_empty() {
            out.entry(link.name).or_default().extend(link.vlans);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dump needs no privilege, and a namespace with no bridge has no
    /// VLAN table to report.
    #[test]
    fn a_dump_reads_without_privilege() {
        let records = dump_vlan_records().unwrap();
        assert!(!records.contains_key("lo"));
    }

    /// A 5.15 kernel's answer for a port that carries no VLAN: its
    /// `IFLA_AF_SPEC` is a bare header.
    #[test]
    fn a_port_without_vlans_decodes() {
        let mut body = vec![0u8; 16]; // ifinfomsg
        body[0] = libc::AF_BRIDGE as u8;
        body[4..8].copy_from_slice(&7i32.to_ne_bytes());
        for (kind, value) in [
            (libc::IFLA_IFNAME, &b"lan\0"[..]),
            (libc::IFLA_MASTER, &3u32.to_ne_bytes()[..]),
            (libc::IFLA_AF_SPEC, &[][..]),
        ] {
            body.extend((4 + value.len() as u16).to_ne_bytes());
            body.extend(kind.to_ne_bytes());
            body.extend(value);
        }
        let mut msg = Vec::new(); // nlmsghdr
        msg.extend((16 + body.len() as u32).to_ne_bytes());
        msg.extend(libc::RTM_NEWLINK.to_ne_bytes());
        msg.extend([0u8; 10]); // flags, sequence, port
        msg.extend(body);

        let msg = NetlinkMessage::<LinkAnswer>::deserialize(&msg).unwrap();
        let NetlinkPayload::InnerMessage(LinkAnswer(m)) = msg.payload else {
            panic!("{:?}", msg.header);
        };
        let port = BridgeLink {
            name: "lan".into(),
            is_port: true,
            vlans: Vec::new(),
        };
        assert_eq!(bridge_link(&m), Some(port));
    }
}
