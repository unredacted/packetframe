//! Origin ASNs by prefix: what flow export fills a flow record's AS
//! fields from. The FibProgrammer publishes each prefix's origin as it
//! programs the prefix, from the LOCAL_PREF tier its nexthops come from;
//! flow export looks addresses up, longest match first.
//!
//! A routed prefix whose origin is unknown (a path ending in an AS set, a
//! route seeded from the ledger) is held as such, not left out: its
//! traffic is the route's, and a covering prefix's origin would name an
//! AS that did not originate it. AS 0 marks it; no route originates
//! there (RFC 7607).
//!
//! One hash map per prefix length. For IPv6, track populated lengths so
//! a lookup needn't walk all 129 maps to find the few in use.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

use super::IpPrefix;

#[derive(Debug)]
struct Tables {
    v4: Vec<HashMap<u32, u32>>,
    v6: Vec<HashMap<u128, u32>>,
    // Bit 128 - len is set exactly when v6[len] is nonempty. Counting
    // from the low bit visits /128 first and /0 last.
    v6_lengths: [u64; 3],
}

impl Tables {
    fn lookup_v6(&self, addr: u128) -> Option<u32> {
        for (word, mut lengths) in self.v6_lengths.into_iter().enumerate() {
            while lengths != 0 {
                let len = 128 - (word * 64 + lengths.trailing_zeros() as usize);
                if let Some(&asn) = self.v6[len].get(&mask_v6(addr, len)) {
                    return Some(asn);
                }
                lengths &= lengths - 1; // clear the lowest set bit
            }
        }
        None
    }
}

#[derive(Debug)]
pub struct AsnTable {
    inner: RwLock<Tables>,
}

impl Default for AsnTable {
    fn default() -> Self {
        Self::new()
    }
}

fn mask_v4(a: u32, len: usize) -> u32 {
    if len == 0 {
        0
    } else {
        a & (u32::MAX << (32 - len))
    }
}

fn mask_v6(a: u128, len: usize) -> u128 {
    if len == 0 {
        0
    } else {
        a & (u128::MAX << (128 - len))
    }
}

impl AsnTable {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Tables {
                v4: vec![HashMap::new(); 33],
                v6: vec![HashMap::new(); 129],
                v6_lengths: [0; 3],
            }),
        }
    }

    /// A routed prefix, and its origin AS if known.
    pub fn set(&self, prefix: IpPrefix, origin: Option<u32>) {
        self.write(prefix, Some(origin.unwrap_or(0)));
    }

    /// A prefix no longer routed: its addresses fall to a covering one.
    pub fn remove(&self, prefix: IpPrefix) {
        self.write(prefix, None);
    }

    fn write(&self, prefix: IpPrefix, value: Option<u32>) {
        let mut t = self.inner.write().unwrap_or_else(|e| e.into_inner());
        match prefix {
            IpPrefix::V4 { addr, prefix_len } => {
                let len = usize::from(prefix_len);
                let Some(m) = t.v4.get_mut(len) else { return };
                let key = mask_v4(u32::from_be_bytes(addr), len);
                match value {
                    Some(a) => m.insert(key, a),
                    None => m.remove(&key),
                };
            }
            IpPrefix::V6 { addr, prefix_len } => {
                let len = usize::from(prefix_len);
                let Some(m) = t.v6.get_mut(len) else { return };
                let key = mask_v6(u128::from_be_bytes(addr), len);
                let was_empty = m.is_empty();
                match value {
                    Some(a) => m.insert(key, a),
                    None => m.remove(&key),
                };
                if m.is_empty() != was_empty {
                    let bit = 128 - len;
                    t.v6_lengths[bit / 64] ^= 1 << (bit % 64);
                }
            }
        }
    }

    /// The origin AS of the longest routed prefix holding `ip`: `None`
    /// when nothing routes it, or that prefix's origin is unknown.
    pub fn lookup(&self, ip: IpAddr) -> Option<u32> {
        let t = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let longest = match ip {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                (0..=32)
                    .rev()
                    .filter(|&len| !t.v4[len].is_empty())
                    .find_map(|len| t.v4[len].get(&mask_v4(a, len)).copied())
            }
            IpAddr::V6(a) => t.lookup_v6(u128::from(a)),
        };
        longest.filter(|&asn| asn != 0)
    }

    /// Routed prefixes, with an origin or not.
    pub fn len(&self) -> usize {
        let t = self.inner.read().unwrap_or_else(|e| e.into_inner());
        t.v4.iter().map(HashMap::len).sum::<usize>() + t.v6.iter().map(HashMap::len).sum::<usize>()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    fn v4(a: [u8; 4], len: u8) -> IpPrefix {
        IpPrefix::V4 {
            addr: a,
            prefix_len: len,
        }
    }

    fn v6(a: Ipv6Addr, len: u8) -> IpPrefix {
        IpPrefix::V6 {
            addr: a.octets(),
            prefix_len: len,
        }
    }

    #[test]
    fn the_longest_prefix_with_an_origin_answers() {
        let t = AsnTable::new();
        t.set(v4([198, 51, 100, 0], 22), Some(64500));
        t.set(v4([198, 51, 100, 0], 24), Some(64501));
        t.set(v4([0, 0, 0, 0], 0), Some(64502));
        let at = |s: &str| t.lookup(s.parse().unwrap());
        assert_eq!(at("198.51.100.9"), Some(64501));
        assert_eq!(at("198.51.101.9"), Some(64500));
        assert_eq!(at("192.0.2.1"), Some(64502), "the default");
        t.remove(v4([198, 51, 100, 0], 24));
        assert_eq!(
            at("198.51.100.9"),
            Some(64500),
            "withdrawn: the covering one"
        );
        assert_eq!(t.len(), 2);
        assert_eq!(at("2001:db8::1"), None);
    }

    /// A routed prefix with no known origin answers for its addresses:
    /// the covering prefix's AS did not originate that route.
    #[test]
    fn a_routed_prefix_with_no_known_origin_is_not_its_cover() {
        let t = AsnTable::new();
        t.set(v4([198, 51, 100, 0], 22), Some(64500));
        t.set(v4([198, 51, 100, 0], 24), None);
        assert_eq!(t.lookup("198.51.100.9".parse().unwrap()), None);
        assert_eq!(
            t.lookup("198.51.101.9".parse().unwrap()),
            Some(64500),
            "outside it, the cover's"
        );
        assert_eq!(t.len(), 2);
        t.remove(v4([198, 51, 100, 0], 24));
        assert_eq!(t.lookup("198.51.100.9".parse().unwrap()), Some(64500));
    }

    #[test]
    fn v6_and_host_bits_set_in_the_prefix() {
        let t = AsnTable::new();
        t.set(v6("2001:db8::1".parse().unwrap(), 32), Some(64510));
        assert_eq!(t.lookup("2001:db8:ffff::1".parse().unwrap()), Some(64510));
        assert_eq!(t.lookup("2001:db9::1".parse().unwrap()), None);
        t.set(v4([1, 2, 3, 4], 40), Some(1));
        assert_eq!(t.len(), 1, "an impossible length is ignored");
    }

    #[test]
    fn v6_replacements_and_withdrawals_preserve_other_routes_at_the_same_length() {
        let t = AsnTable::new();
        let a: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        let b: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
        let at = |ip: Ipv6Addr| t.lookup(ip.into());
        t.set(v6(a, 0), Some(64500));
        t.set(v6(a, 48), Some(64501));
        t.set(v6(b, 48), Some(64502));
        t.set(v6(a, 48), None);
        assert_eq!(at(a), None, "unknown masks the default");
        assert_eq!(t.len(), 3);
        t.set(v6(a, 48), Some(64503));
        t.set(v6(a, 128), None);
        assert_eq!(at(a), None, "unknown host masks the /48");
        t.remove(v6(a, 128));
        assert_eq!(at(a), Some(64503));

        t.remove(v6("2001:db8:1::".parse().unwrap(), 48));
        t.remove(v6(a, 48));
        assert_eq!(at(a), Some(64500));
        assert_eq!(at(b), Some(64502));
        t.remove(v6(b, 48));
        t.remove(v6(b, 48));
        assert_eq!(at(b), Some(64500));
        t.set(v6(b, 48), Some(64504));
        t.set(v6(b, 129), Some(64505));
        t.remove(v6(b, 255));
        assert_eq!(at(b), Some(64504));
        assert_eq!(t.len(), 2);
    }

    #[test]
    fn every_v6_length_agrees_with_a_linear_longest_match() {
        let t = AsnTable::new();
        let a: Ipv6Addr = "2001:db8:abcd:1234::42".parse().unwrap();
        let mut routes: Vec<_> = (0..=128)
            .map(|len| {
                let origin = (len % 5 != 1).then_some(64512 + u32::from(len));
                (v6(a, len), origin)
            })
            .collect();
        // Publish out of order, then uncover every length in turn.
        let (short, long) = routes.split_at(64);
        for &(prefix, origin) in long.iter().chain(short) {
            t.set(prefix, origin);
        }
        t.set(v4([0; 4], 0), Some(64500));
        t.set(v4([192, 0, 2, 1], 32), None);
        loop {
            for ip in [
                a,
                "2001:db8:abcd::1".parse().unwrap(),
                Ipv6Addr::UNSPECIFIED,
            ] {
                let expected = routes
                    .iter()
                    .rev()
                    .find(|(p, _)| p.contains(ip.into()))
                    .and_then(|&(_, origin)| origin);
                assert_eq!(
                    t.lookup(ip.into()),
                    expected,
                    "{ip} with {} routes",
                    routes.len()
                );
            }
            assert_eq!(t.lookup([192, 0, 2, 1].into()), None);
            assert_eq!(t.lookup([192, 0, 2, 2].into()), Some(64500));
            assert_eq!(t.len(), routes.len() + 2);
            let Some((prefix, _)) = routes.pop() else {
                break;
            };
            t.remove(prefix);
        }
        // A stale bit would still give the right answer by probing an empty map.
        assert_eq!(t.inner.read().unwrap().v6_lengths, [0; 3]);
    }
}
