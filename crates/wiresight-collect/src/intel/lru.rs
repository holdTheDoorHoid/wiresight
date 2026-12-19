//! A small bounded least-recently-used map.
//!
//! Entries carry the tick of their last use. When the map grows past its
//! capacity the oldest tenth is dropped in one pass, so eviction costs
//! O(n log n) once every n/10 inserts instead of a linked list on every
//! access. Sizes here are a few thousand entries at most.

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug)]
pub(crate) struct Lru<K, V> {
    map: HashMap<K, (V, u64)>,
    capacity: usize,
    tick: u64,
}

impl<K: Eq + Hash + Clone, V> Lru<K, V> {
    pub(crate) fn new(capacity: usize) -> Self {
        Lru {
            map: HashMap::new(),
            capacity: capacity.max(1),
            tick: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    /// Change the bound, dropping the oldest entries if needed.
    pub(crate) fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity.max(1);
        self.shrink();
    }

    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// The value for `key`, marking it as recently used.
    pub(crate) fn get(&mut self, key: &K) -> Option<&V> {
        let tick = self.next_tick();
        match self.map.get_mut(key) {
            Some(entry) => {
                entry.1 = tick;
                Some(&entry.0)
            }
            None => None,
        }
    }

    /// The value for `key` without marking it as used.
    pub(crate) fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        let tick = self.next_tick();
        self.map.insert(key, (value, tick));
        if self.map.len() > self.capacity {
            self.shrink();
        }
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    pub(crate) fn clear(&mut self) {
        self.map.clear();
    }

    pub(crate) fn values(&self) -> impl Iterator<Item = &V> {
        self.map.values().map(|(v, _)| v)
    }

    /// Entries, oldest use first.
    pub(crate) fn iter_by_age(&self) -> Vec<(&K, &V)> {
        let mut all: Vec<_> = self.map.iter().map(|(k, (v, t))| (k, v, *t)).collect();
        all.sort_by_key(|e| e.2);
        all.into_iter().map(|(k, v, _)| (k, v)).collect()
    }

    fn shrink(&mut self) {
        if self.map.len() <= self.capacity {
            return;
        }
        // Drop down to 90% of capacity so the next few inserts are cheap.
        let target = self.capacity - self.capacity / 10;
        let mut ticks: Vec<u64> = self.map.values().map(|(_, t)| *t).collect();
        ticks.sort_unstable();
        let remove = self.map.len().saturating_sub(target);
        if let Some(&cutoff) = ticks.get(remove.saturating_sub(1)) {
            self.map.retain(|_, (_, t)| *t > cutoff);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_within_capacity_and_keeps_recent() {
        let mut lru = Lru::new(100);
        for i in 0..100u32 {
            lru.insert(i, i);
        }
        // Touch the first ten so they become the most recent.
        for i in 0..10u32 {
            assert_eq!(lru.get(&i), Some(&i));
        }
        lru.insert(1000, 1000);
        assert!(lru.len() <= 100);
        for i in 0..10u32 {
            assert!(lru.peek(&i).is_some(), "recently used {i} was evicted");
        }
        assert!(lru.peek(&1000).is_some());
        assert!(lru.peek(&10).is_none(), "oldest entry should go first");
        for i in 0..10_000u32 {
            lru.insert(i + 2000, i);
            assert!(lru.len() <= 100);
        }
    }

    #[test]
    fn shrinking_capacity_drops_oldest() {
        let mut lru = Lru::new(50);
        for i in 0..50u32 {
            lru.insert(i, ());
        }
        lru.set_capacity(10);
        assert!(lru.len() <= 10);
        assert!(lru.peek(&49).is_some());
        assert!(lru.peek(&0).is_none());
        let order: Vec<u32> = lru.iter_by_age().into_iter().map(|(k, _)| *k).collect();
        let mut sorted = order.clone();
        sorted.sort_unstable();
        assert_eq!(order, sorted);
    }
}
