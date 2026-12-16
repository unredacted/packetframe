//! Exact membership of the source routes that survived resync filtering.
use super::RESYNC_WALK_SLICE;
use crate::sink::PrefixKey;
use std::collections::BTreeSet;

pub(super) struct SeenPrefixes {
    // RouteFeed visits keys in PrefixKey order. Append in blocks so even
    // a growing feed never has to copy all earlier keys in a single slice.
    blocks: Vec<Vec<PrefixKey>>,
    // RouteSource promises only its own order. Keep exceptions separately
    // so even a late inversion needs no sort or rebuild of earlier slices.
    unordered: BTreeSet<PrefixKey>,
    next: (usize, usize),
}

impl SeenPrefixes {
    pub(super) fn new(count: u64) -> Self {
        let capacity = count.min(RESYNC_WALK_SLICE as u64) as usize;
        Self {
            blocks: vec![Vec::with_capacity(capacity)],
            unordered: BTreeSet::new(),
            next: (0, 0),
        }
    }

    pub(super) fn insert(&mut self, key: PrefixKey) {
        let block = self.blocks.last_mut().unwrap();
        if block.last().is_some_and(|last| key < *last) {
            self.unordered.insert(key);
        } else if block.len() == RESYNC_WALK_SLICE {
            let mut block = Vec::with_capacity(RESYNC_WALK_SLICE);
            block.push(key);
            self.blocks.push(block);
        } else {
            block.push(key);
        }
    }

    /// Both the ledger and each pending queue usually ask for consecutive
    /// keys. The cursor is just a hint. Seek on a gap or restart (including
    /// between queues), so even one ledger key after a long source-only
    /// range costs at most logarithmic work.
    pub(super) fn contains(&mut self, key: &PrefixKey) -> bool {
        let (block, offset) = self.next;
        if self.blocks[block].get(offset) == Some(key) {
            self.next.1 += 1;
            return true;
        }
        let block = self
            .blocks
            .partition_point(|b| b.last().is_some_and(|k| k < key));
        if let Some(keys) = self.blocks.get(block) {
            if let Ok(i) = keys.binary_search(key) {
                self.next = (block, i + 1);
                return true;
            }
        }
        self.unordered.contains(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packetframe_common::fib::IpPrefix;

    #[test]
    fn growth_gaps_and_reverse_probes_match_exact_membership() {
        let key = |i: usize| {
            PrefixKey::from(IpPrefix::V4 {
                addr: (i as u32).to_be_bytes(),
                prefix_len: 32,
            })
        };
        let mut seen = SeenPrefixes::new(0);
        let end = 4 * RESYNC_WALK_SLICE + 2;
        for i in (0..end).step_by(2) {
            seen.insert(key(i));
        }
        seen.insert(key(1));
        seen.insert(key(end - 2));
        for i in (0..=end).chain((0..=end).rev()) {
            assert_eq!(seen.contains(&key(i)), i == 1 || (i < end && i % 2 == 0));
        }
        assert_eq!(
            SeenPrefixes::new(u64::MAX).blocks[0].capacity(),
            RESYNC_WALK_SLICE
        );
    }
}
