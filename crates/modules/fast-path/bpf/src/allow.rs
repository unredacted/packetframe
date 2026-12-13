//! Allowlist map layout, shared with the loader. A zero-initialised
//! selector always uses the trie, including before publication.

pub const V4: u32 = 0;
pub const V6: u32 = 1;
pub const TRIE: u8 = 0;
pub const EMPTY: u8 = 1;

/// Slots 2..=255 are immutable once published. Slot 2 stays zero for /0.
pub const FIRST: u8 = 2;

/// Network-order bytes in native words, so neither hook needs shifts or
/// byte swaps. IPv4 uses word zero. The loader masks out any host bits.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Prefix {
    pub network: [u32; 4],
    pub mask: [u32; 4],
}

#[cfg(any(target_arch = "bpf", test))]
impl Prefix {
    #[inline(always)]
    pub fn matches_v4(&self, ip: [u8; 4]) -> bool {
        u32::from_ne_bytes(ip) & self.mask[0] == self.network[0]
    }

    #[inline(always)]
    pub fn matches_v6(&self, ip: [u32; 4]) -> bool {
        // A single branch on the combined difference keeps the verifier
        // from forking on every word of both addresses.
        ((ip[0] & self.mask[0]) ^ self.network[0])
            | ((ip[1] & self.mask[1]) ^ self.network[1])
            | ((ip[2] & self.mask[2]) ^ self.network[2])
            | ((ip[3] & self.mask[3]) ^ self.network[3])
            == 0
    }
}

#[cfg(not(target_arch = "bpf"))]
impl Prefix {
    pub fn new(len: u32, addr: &[u8]) -> Self {
        let mut out = Self::default();
        for (i, chunk) in addr.as_chunks::<4>().0.iter().enumerate() {
            let bits = len.saturating_sub(32 * i as u32).min(32);
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0).to_be();
            out.mask[i] = mask;
            out.network[i] = u32::from_ne_bytes(*chunk) & mask;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetframe_common::config::{Ipv4Prefix, Ipv6Prefix};

    #[test]
    fn map_layout() {
        assert_eq!((V4, V6), (0, 1));
        assert_eq!((TRIE, EMPTY, FIRST), (0, 1, 2));
        assert_eq!(core::mem::size_of::<Prefix>(), 32);
        assert_eq!(Prefix::new(0, &[255; 16]), Prefix::default());
    }

    #[test]
    fn every_mask_and_every_one_bit_difference() {
        let v4 = 0xc000_02a5_u32;
        for len in 0..=32 {
            let p = Ipv4Prefix {
                addr: v4.into(),
                prefix_len: len,
            };
            let slot = Prefix::new(len.into(), &p.addr.octets());
            assert!(slot.matches_v4(p.network().octets()));
            for bit in 0..32 {
                let ip = v4 ^ (1 << bit);
                assert_eq!(
                    slot.matches_v4(ip.to_be_bytes()),
                    p.contains_addr(ip.into()),
                    "IPv4 /{len}, bit {bit}"
                );
            }
        }
        let v6 = 0x2001_0db8_abcd_0123_4567_89ab_cdef_fedc_u128;
        for len in 0..=128 {
            let p = Ipv6Prefix {
                addr: v6.into(),
                prefix_len: len,
            };
            let slot = Prefix::new(len.into(), &p.addr.octets());
            let words = |ip: u128| {
                let bytes = ip.to_be_bytes();
                core::array::from_fn(|i| u32::from_ne_bytes(bytes.as_chunks::<4>().0[i]))
            };
            assert!(slot.matches_v6(words(p.network().into())));
            for bit in 0..128 {
                let ip = v6 ^ (1 << bit);
                assert_eq!(
                    slot.matches_v6(words(ip)),
                    p.contains_addr(ip.into()),
                    "IPv6 /{len}, bit {bit}"
                );
            }
        }
    }
}
