use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    hash::Hash,
    time::{Duration, Instant},
};

// Entries have one fixed lifetime and cannot be refreshed or overwritten.
// Callers supply a monotonic time while holding their cache lock, so expiry
// order equals insertion order. Each queue entry is examined once at expiry.
pub(crate) struct ExpiringCache<K, V> {
    entries: HashMap<K, (Instant, V)>,
    expiry: VecDeque<(Instant, K)>,
    capacity: usize,
    lifetime: Duration,
}

impl<K: Copy + Eq + Hash, V> ExpiringCache<K, V> {
    pub(crate) fn new(capacity: usize, lifetime: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            expiry: VecDeque::new(),
            capacity,
            lifetime,
        }
    }

    pub(crate) fn prune(&mut self, now: Instant) {
        while self
            .expiry
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            let (_, key) = self.expiry.pop_front().expect("front exists");
            self.entries.remove(&key);
        }
    }

    pub(crate) fn insert(&mut self, key: K, value: V, now: Instant) -> bool {
        self.prune(now);
        if self.entries.len() >= self.capacity || self.lifetime.is_zero() {
            return false;
        }
        let Entry::Vacant(entry) = self.entries.entry(key) else {
            return false;
        };
        let expires = now + self.lifetime;
        debug_assert!(self.expiry.back().is_none_or(|(last, _)| *last <= expires));
        entry.insert((expires, value));
        self.expiry.push_back((expires, key));
        true
    }

    pub(crate) fn get_mut(&mut self, key: &K, now: Instant) -> Option<&mut V> {
        self.entries
            .get_mut(key)
            .filter(|(expiry, _)| *expiry > now)
            .map(|(_, value)| value)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn cache_refines_scan_model(
            capacity in 0usize..17, lifetime in 0u64..17,
            operations in prop::collection::vec((0u8..4, 0u8..24, 0u8..5, any::<u32>()), 0..300)
        ) {
            let epoch = Instant::now();
            let mut now = epoch;
            let mut cache = ExpiringCache::new(capacity, Duration::from_millis(lifetime));
            let mut model = HashMap::new();
            for (operation, key, advance, value) in operations {
                now += Duration::from_millis(advance.into());
                match operation {
                    0 => {
                        model.retain(|_, (expires, _)| *expires > now);
                        let expected = model.len() < capacity && lifetime != 0 && !model.contains_key(&key);
                        prop_assert_eq!(cache.insert(key, value, now), expected);
                        if expected {
                            model.insert(key, (now + Duration::from_millis(lifetime), value));
                        }
                    }
                    1 => {
                        let expected = model
                            .get(&key)
                            .filter(|(expires, _)| *expires > now)
                            .map(|(_, value)| *value);
                        prop_assert_eq!(cache.get_mut(&key, now).copied(), expected);
                    }
                    2 => {
                        cache.prune(now);
                        model.retain(|_, (expires, _)| *expires > now);
                    }
                    _ => {
                        if let Some(value) = cache.get_mut(&key, now) {
                            *value ^= 1;
                        }
                        if let Some((_, value)) = model.get_mut(&key).filter(|(expires, _)| *expires > now)
                        {
                            *value ^= 1;
                        }
                    }
                }
                prop_assert!(cache.len() <= capacity);
                prop_assert_eq!(cache.len(), model.len());
                prop_assert_eq!(cache.expiry.len(), cache.len());
                for key in 0..24 {
                    prop_assert_eq!(
                        cache.get_mut(&key, now).copied(),
                        model
                            .get(&key)
                            .filter(|(expires, _)| *expires > now)
                            .map(|(_, value)| *value)
                    );
                }
            }
        }
    }

    #[test]
    fn expiry_boundary_and_duplicate_never_extend_or_replace_a_live_entry() {
        let now = Instant::now();
        let mut cache = ExpiringCache::new(2, Duration::from_secs(1));
        assert!(cache.insert(1, 42, now));
        assert!(!cache.insert(1, 43, now + Duration::from_millis(500)));
        assert_eq!(
            cache.get_mut(&1, now + Duration::from_millis(999)),
            Some(&mut 42)
        );
        assert_eq!(cache.get_mut(&1, now + Duration::from_secs(1)), None);
        assert!(cache.insert(1, 44, now + Duration::from_secs(1)));
        assert_eq!(cache.expiry.len(), 1);
    }

    // Run explicitly with cargo test --release cache_maintenance_benchmark -- --ignored --nocapture.
    // Keep the old scan here as a reproducible baseline for the same live cache.
    #[test]
    #[ignore]
    fn cache_maintenance_benchmark() {
        use std::hint::black_box;
        for (size, iterations) in [(1024, 1024), (65536, 256)] {
            let mut old = HashMap::new();
            let mut new = ExpiringCache::new(size, Duration::from_secs(3600));
            let now = Instant::now();
            for key in 0..size {
                old.insert(key, now + Duration::from_secs(3600));
                assert!(new.insert(key, (), now));
            }
            let mut scans = Vec::new();
            let mut queues = Vec::new();
            for _ in 0..7 {
                let start = Instant::now();
                for _ in 0..iterations {
                    old.retain(|_, expiry| *expiry > Instant::now());
                    black_box(&old);
                }
                scans.push(start.elapsed().as_nanos() / iterations);
                let start = Instant::now();
                for _ in 0..iterations {
                    new.prune(Instant::now());
                    black_box(&new);
                }
                queues.push(start.elapsed().as_nanos() / iterations);
            }
            scans.sort();
            queues.sort();
            println!(
                "cache_size={size} scan_ns={} queue_ns={} speedup={:.1}",
                scans[3],
                queues[3],
                scans[3] as f64 / queues[3] as f64
            );
            assert_eq!(old.len(), new.len());
        }
    }
}
