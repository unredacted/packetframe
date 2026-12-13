//! Per-prefix advertisements and immutable nexthop lists for the FIB mirror.

use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;

use packetframe_common::fib::PeerId;

use super::types::{MAX_ECMP_PATHS, NEXTHOPS_CAP};

pub(super) type Nexthops = Arc<[IpAddr]>;

/// A direct-mapped cache shared by advertised and installed lists. One
/// slot per possible kernel nexthop bounds the cost even if every route
/// advertises a different list. A collision only loses sharing: compare
/// the full ordered slice (including duplicates) before reusing it.
///
/// The cache owns no kernel IDs. Eviction drops just its own reference,
/// so a queued write, failed withdrawal or live route keeps its copy.
pub(super) struct NexthopCache {
    hash: RandomState,
    slots: Vec<Option<Nexthops>>,
}

impl Default for NexthopCache {
    fn default() -> Self {
        Self {
            hash: RandomState::new(),
            slots: vec![None; NEXTHOPS_CAP as usize],
        }
    }
}

impl NexthopCache {
    pub(super) fn share(&mut self, ips: &[IpAddr]) -> Nexthops {
        // A union can exceed the installation limit. Never retain such
        // a list in the cache while the programmer unwinds the attempt.
        if ips.len() > MAX_ECMP_PATHS {
            return Arc::from(ips);
        }
        let index = self.hash.hash_one(ips) as usize % self.slots.len();
        let slot = &mut self.slots[index];
        if let Some(hit) = slot {
            if hit.as_ref() == ips {
                return Arc::clone(hit);
            }
        }
        let list = Arc::from(ips);
        *slot = Some(Arc::clone(&list));
        list
    }
}

type Key = (PeerId, Option<u32>);

/// Usually one or two paths, capped by the programmer at admission.
/// Keep the same (peer, path) order for origin selection and the ledger.
#[derive(Debug, Default)]
pub(super) struct Advertisements(Vec<(Key, Advertisement)>);

impl Advertisements {
    fn find(&self, key: &Key) -> Result<usize, usize> {
        self.0.binary_search_by_key(key, |(k, _)| *k)
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn get(&self, key: &Key) -> Option<&Advertisement> {
        self.find(key).ok().map(|i| &self.0[i].1)
    }

    pub(super) fn get_mut(&mut self, key: &Key) -> Option<&mut Advertisement> {
        self.find(key).ok().map(|i| &mut self.0[i].1)
    }

    pub(super) fn insert(&mut self, key: Key, adv: Advertisement) -> Option<Advertisement> {
        match self.find(&key) {
            Ok(i) => Some(std::mem::replace(&mut self.0[i].1, adv)),
            Err(i) => {
                // Vec's default first growth would reserve four paths
                // for every single-path prefix. Double from one instead.
                if self.0.len() == self.0.capacity() {
                    self.0.reserve_exact(self.0.len().max(1));
                }
                self.0.insert(i, (key, adv));
                None
            }
        }
    }

    pub(super) fn remove(&mut self, key: &Key) -> Option<Advertisement> {
        let i = self.find(key).ok()?;
        let (_, adv) = self.0.remove(i);
        self.trim();
        Some(adv)
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&Key, &Advertisement) -> bool) {
        self.0.retain(|(k, a)| keep(k, a));
        self.trim();
    }

    fn trim(&mut self) {
        // A wide route can lose many paths at once. Leave room for
        // flapping paths without retaining the high-water mark forever.
        let len = self.0.len();
        if len * 4 <= self.0.capacity() {
            self.0.shrink_to(len * 2);
        }
    }

    pub(super) fn iter(&self) -> std::slice::Iter<'_, (Key, Advertisement)> {
        self.0.iter()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (&Key, &mut Advertisement)> {
        self.0.iter_mut().map(|(k, a)| (&*k, a))
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &Key> {
        self.0.iter().map(|(k, _)| k)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Advertisement> {
        self.0.iter().map(|(_, a)| a)
    }

    pub(super) fn single_path(&self) -> Option<&Advertisement> {
        match self.0.as_slice() {
            [(_, a)] if a.nexthops.len() == 1 => Some(a),
            _ => None,
        }
    }
}

/// A single advertisement contributing to a prefix's FIB entry.
///
/// One `RouteEvent::Add` produces one `Advertisement`; the
/// per-advertisement nexthop set may be multi-element when the
/// source is the legacy multi-NH `RouteEvent::Add` shape (e.g.,
/// netlink-injected ECMP), but ADD-PATH sources emit one NH per
/// advertisement and let the per-prefix union recompose the ECMP
/// group.
///
/// `local_pref` carries the BGP LOCAL_PREF attribute when supplied
/// by the source. The per-prefix recompute filters the NH union to
/// the maximum local-pref tier across the prefix's advertisements,
/// so an operator-encoded preference (e.g., IX peers at LP 150 vs
/// transit at LP 100) survives ADD-PATH aggregation. `None` is
/// treated as RFC 4271's default of 100 for the comparison.
#[derive(Debug)]
pub(super) struct Advertisement {
    pub(super) nexthops: Nexthops,
    pub(super) local_pref: Option<u32>,
    /// The AS that originated it (`RouteEvent::Add`); `None` from a
    /// non-BGP source, a path ending in a set, and a seeded advertisement
    /// until its session announces it again (the ledger keeps no origin).
    pub(super) origin_asn: Option<u32>,
    /// Resync-reconcile bookkeeping: true when this advertisement
    /// was freshly Add'd (or refreshed) after the most recent
    /// Resync; false when it was inherited from a prior session and
    /// hasn't been re-announced. `InitiationComplete` GCs
    /// advertisements whose flag is still false; the prefix's FIB
    /// entry is then recomputed. Always true under a `local_arp` peer,
    /// which belongs to no session (`is_session_peer`).
    pub(super) seen_this_session: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        [192, 0, 2, n].into()
    }

    fn ad(n: u8) -> Advertisement {
        Advertisement {
            nexthops: Arc::from([ip(n)]),
            local_pref: None,
            origin_asn: None,
            seen_this_session: false,
        }
    }

    #[test]
    fn a_replay_replaces_only_the_exact_peer_and_path() {
        let mut ads = Advertisements::default();
        let p = PeerId(1);
        let q = PeerId(2);
        let keys = [(p, None), (p, Some(0)), (p, Some(u32::MAX)), (q, Some(0))];
        for &key in keys.iter().rev() {
            assert!(ads.insert(key, ad(1)).is_none());
        }
        assert_eq!(ads.len(), keys.len());
        assert!(ads.keys().copied().eq(keys));
        assert!(ads.single_path().is_none());
        assert!(ads.get(&(p, None)).is_some());
        let mut replay = ad(2);
        replay.seen_this_session = true;
        replay.origin_asn = Some(64500);
        replay.local_pref = Some(150);
        let seed = ads.insert((p, Some(0)), replay).unwrap();
        assert!(!seed.seen_this_session);
        assert_eq!(ads.values().filter(|a| a.seen_this_session).count(), 1);
        assert_eq!(ads.get_mut(&(p, Some(0))).unwrap().origin_asn, Some(64500));
        assert!(ads.remove(&(q, None)).is_none());
        ads.retain(|_, a| a.seen_this_session);
        let remaining = ads.single_path().unwrap();
        assert_eq!(remaining.local_pref, Some(150));
        assert_eq!(&*remaining.nexthops, &[ip(2)]);
        for (_, a) in ads.iter_mut() {
            a.seen_this_session = false;
        }
        assert!(!ads.remove(&(p, Some(0))).unwrap().seen_this_session);
        assert_eq!(ads.len(), 0);
    }

    #[test]
    fn wide_routes_release_capacity_and_preserve_order_on_demotion() {
        let mut ads = Advertisements::default();
        ads.insert((PeerId(2), None), ad(1));
        assert_eq!(ads.0.capacity(), 1);
        for path in (1..=255).rev() {
            ads.insert((PeerId(1), Some(path)), ad(2));
        }
        for path in 1..=240 {
            assert!(ads.remove(&(PeerId(1), Some(path))).is_some());
        }
        assert!(ads.0.capacity() <= 4 * ads.len());
        assert!(ads.iter().map(|(k, _)| k).is_sorted());
        ads.retain(|(p, _), _| *p != PeerId(1));
        assert!(ads.0.capacity() <= 2);
        assert_eq!(&*ads.single_path().unwrap().nexthops, &[ip(1)]);
        let mut multiple = ad(1);
        multiple.nexthops = Arc::from([ip(2), ip(1), ip(2)]);
        ads.insert((PeerId(2), None), multiple);
        assert!(ads.single_path().is_none());
    }

    #[test]
    fn eviction_is_safe_for_queued_writes_and_undeleted_routes() {
        let mut cache = NexthopCache::default();
        cache.slots.truncate(1); // force every distinct list to collide
        let installed = cache.share(&[ip(1), ip(2)]);
        let pending = cache.share(&[ip(1), ip(2)]);
        assert!(Arc::ptr_eq(&installed, &pending));
        let weak = Arc::downgrade(&installed);
        let reversed = cache.share(&[ip(2), ip(1)]);
        let repeated = cache.share(&[ip(1), ip(2), ip(1)]);
        assert_eq!(&*reversed, &[ip(2), ip(1)]);
        assert_eq!(&*repeated, &[ip(1), ip(2), ip(1)]);
        let wide = cache.share(&[ip(3); MAX_ECMP_PATHS + 1]);
        assert_eq!(Arc::strong_count(&wide), 1);
        drop(pending);
        assert_eq!(&*installed, &[ip(1), ip(2)]);
        drop(installed);
        assert!(weak.upgrade().is_none());
    }
}
