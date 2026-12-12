//! An offset-keyed cache of already-parsed [HiveCell]s, avoiding re-reading and re-parsing the
//! same bytes from disk on repeated key/value lookups within a [crate::reader::HiveFiles].
//!
//! Entries inserted via [CellCache::insert_fixed] (the cells of the first hive bin, loaded
//! eagerly when a hive is opened — including the root cell) are pinned and never evicted.
//! Entries inserted via [CellCache::insert] are a least-recently-used cache of at most
//! `max_entries` cells: inserting past that evicts the cell read longest ago. Every operation is
//! logarithmic in the cache size, and eviction depends only on the order of reads, never on time.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
};

use crate::cell::HiveCell;

pub struct CellCache {
    map: BTreeMap<u64, CachedCell>,
    /// The evictable entries by last use: tick -> offset. The first is the least recently used.
    recency: RefCell<BTreeMap<u64, u64>>,
    tick: Cell<u64>,
    max_entries: usize,
}

#[derive(Debug)]
pub struct CachedCell {
    pub cell: HiveCell,
    /// The tick of the last insert or read; meaningless for a pinned entry.
    last_used: Cell<u64>,
    pub fixed: bool,
}

impl CellCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            recency: RefCell::new(BTreeMap::new()),
            tick: Cell::new(0),
            max_entries: max_entries.max(1),
        }
    }

    fn next_tick(&self) -> u64 {
        let tick = self.tick.get() + 1;
        self.tick.set(tick);
        tick
    }

    /// Marks `cached` (at `offset`) as the most recently used.
    fn touch(&self, offset: u64, cached: &CachedCell) {
        if cached.fixed {
            return;
        }
        let tick = self.next_tick();
        let mut recency = self.recency.borrow_mut();
        recency.remove(&cached.last_used.get());
        recency.insert(tick, offset);
        cached.last_used.set(tick);
    }

    pub fn contains(&self, offset: u64) -> bool {
        self.map.contains_key(&offset)
    }

    pub fn get(&self, offset: u64) -> Option<&HiveCell> {
        let cached = self.map.get(&offset)?;
        self.touch(offset, cached);
        Some(&cached.cell)
    }

    /// The number of cached cells, pinned ones included.
    #[allow(unused)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn insert_fixed(&mut self, cell: HiveCell) {
        let offset = cell.offset();
        self.remove(offset);
        self.map.insert(
            offset,
            CachedCell {
                cell,
                last_used: Cell::new(0),
                fixed: true,
            },
        );
    }

    pub fn insert(&mut self, cell: HiveCell) {
        let offset = cell.offset();
        if let Some(existing) = self.map.get_mut(&offset) {
            // Already cached (pinned or not): keep its standing, refresh the cell.
            existing.cell = cell;
            let existing = &self.map[&offset];
            self.touch(offset, existing);
            return;
        }
        while self.recency.get_mut().len() >= self.max_entries {
            let Some((_, evicted)) = self.recency.get_mut().pop_first() else {
                break;
            };
            self.map.remove(&evicted);
        }
        let tick = self.next_tick();
        self.recency.get_mut().insert(tick, offset);
        self.map.insert(
            offset,
            CachedCell {
                cell,
                last_used: Cell::new(tick),
                fixed: false,
            },
        );
    }

    fn remove(&mut self, offset: u64) {
        if let Some(old) = self.map.remove(&offset) {
            if !old.fixed {
                self.recency.get_mut().remove(&old.last_used.get());
            }
        }
    }
}

#[cfg(test)]
mod tst {
    use super::*;
    use crate::cell::UnallocatedCell;

    fn cell_at(offset: u64) -> HiveCell {
        HiveCell::Unallocated(UnallocatedCell { offset, size: 0 })
    }

    #[test]
    fn fixed_entry_survives_repeated_eviction_even_when_never_accessed() {
        let mut cache = CellCache::new(1);
        cache.insert_fixed(cell_at(100));
        for offset in 1..6 {
            // max_entries=1 makes every insert() evict the previous evictable entry.
            cache.insert(cell_at(offset));
            assert!(
                cache.get(100).is_some(),
                "fixed entry was evicted after inserting offset {}",
                offset
            );
        }
    }

    #[test]
    fn the_least_recently_read_entry_is_evicted() {
        let mut cache = CellCache::new(4);
        for offset in 1..=4 {
            cache.insert(cell_at(offset));
        }
        cache.get(1);
        cache.get(3);
        // 2 was read longest ago, then 4.
        cache.insert(cell_at(5));
        assert!(
            !cache.contains(2),
            "the least recently used entry should have been evicted"
        );
        assert!(cache.contains(1) && cache.contains(3) && cache.contains(4) && cache.contains(5));
        cache.insert(cell_at(6));
        assert!(!cache.contains(4));
        assert!(cache.contains(1) && cache.contains(3) && cache.contains(5) && cache.contains(6));
    }

    #[test]
    fn the_cache_never_grows_past_its_bound() {
        // The old median-based clean compared an absolute counter with a distance: past the first
        // few thousand reads nothing was evicted, the cache grew without bound, and every insert
        // rescanned all of it.
        let mut cache = CellCache::new(100);
        cache.insert_fixed(cell_at(u64::MAX));
        for offset in 0..10_000 {
            cache.insert(cell_at(offset));
            cache.get(offset / 2);
        }
        assert_eq!(101, cache.len());
        assert!(cache.contains(u64::MAX));
        assert!(cache.contains(9_999));
    }

    #[test]
    fn reinserting_a_cached_offset_does_not_duplicate_it() {
        let mut cache = CellCache::new(2);
        cache.insert(cell_at(1));
        cache.insert(cell_at(1));
        cache.insert(cell_at(2));
        assert!(cache.contains(1) && cache.contains(2));
        assert_eq!(2, cache.len());
    }
}
