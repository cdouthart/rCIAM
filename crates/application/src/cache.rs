use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
struct CacheEntry<V> {
    value: V,
    expires_at: Instant,
}

#[derive(Debug)]
struct CacheState<K, V> {
    entries: HashMap<K, CacheEntry<V>>,
    generation: u64,
}

/// Thread-safe in-memory cache with per-entry TTL and bounded capacity.
#[derive(Debug, Clone)]
pub struct TtlCache<K, V> {
    state: Arc<RwLock<CacheState<K, V>>>,
    ttl: Duration,
    max_entries: usize,
    topic: &'static str,
}

impl<K, V> TtlCache<K, V> {
    /// Creates a new `TtlCache` with the given `ttl` and `max_entries` capacity.
    #[must_use]
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self::with_topic(ttl, max_entries, "unspecified")
    }

    /// Creates a new `TtlCache` labeled with a low-cardinality Prometheus `topic`.
    #[must_use]
    pub fn with_topic(ttl: Duration, max_entries: usize, topic: &'static str) -> Self {
        Self {
            state: Arc::new(RwLock::new(CacheState {
                entries: HashMap::new(),
                generation: 0,
            })),
            ttl,
            max_entries,
            topic,
        }
    }

    /// Removes all entries from the cache.
    pub fn clear(&self) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
    }

    /// Captures the current invalidation generation before loading a cache miss.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .generation
    }
}

impl<K, V> TtlCache<K, V>
where
    K: Eq + Hash + Clone,
    V: Clone,
{
    /// Returns a cloned value for `key` if present and not expired.
    #[must_use]
    pub fn get(&self, key: &K) -> Option<V> {
        let now = Instant::now();
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let value = state
            .entries
            .get(key)
            .filter(|entry| entry.expires_at > now)
            .map(|entry| entry.value.clone());
        drop(state);
        let result_label = if value.is_some() { "hit" } else { "miss" };
        metrics::counter!(
            "rciam_cache_lookups_total",
            "topic" => self.topic,
            "result" => result_label,
        )
        .increment(1);
        tracing::debug!(
            cache = std::any::type_name::<V>(),
            topic = self.topic,
            hit = value.is_some(),
            "cache lookup"
        );
        value
    }

    /// Inserts or updates `key` with `value`, evicting expired or oldest entries if at capacity.
    pub fn insert(&self, key: K, value: V) {
        let generation = self.generation();
        self.insert_if_current(key, value, generation);
    }

    /// Inserts only if no invalidation occurred since the load began.
    pub fn insert_if_current(&self, key: K, value: V, generation: u64) {
        if self.max_entries == 0 || self.ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if state.generation != generation {
            return;
        }
        let map = &mut state.entries;
        if map.len() >= self.max_entries && !map.contains_key(&key) {
            map.retain(|_, entry| entry.expires_at > now);
            if map.len() >= self.max_entries
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, entry)| entry.expires_at)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + self.ttl,
            },
        );
    }

    /// Removes a single `key` from the cache if present.
    pub fn invalidate(&self, key: &K) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.entries.remove(key);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_get_returns_value_before_ttl() {
        let cache = TtlCache::new(Duration::from_secs(30), 16);
        cache.insert("k1".to_string(), 42_u32);
        assert_eq!(cache.get(&"k1".to_string()), Some(42));
        assert_eq!(cache.get(&"missing".to_string()), None);
    }

    #[test]
    fn get_returns_none_after_ttl_expires() {
        let cache = TtlCache::new(Duration::from_millis(15), 16);
        cache.insert("k1".to_string(), "val".to_string());
        assert_eq!(cache.get(&"k1".to_string()), Some("val".to_string()));
        std::thread::sleep(Duration::from_millis(25));
        assert_eq!(cache.get(&"k1".to_string()), None);
    }

    #[test]
    fn invalidate_removes_entry() {
        let cache = TtlCache::new(Duration::from_secs(30), 16);
        cache.insert("k1", 1);
        cache.insert("k2", 2);
        cache.invalidate(&"k1");
        assert_eq!(cache.get(&"k1"), None);
        assert_eq!(cache.get(&"k2"), Some(2));
    }

    #[test]
    fn clear_removes_all_entries() {
        let cache = TtlCache::new(Duration::from_secs(30), 16);
        cache.insert("k1", 1);
        cache.insert("k2", 2);
        cache.clear();
        assert_eq!(cache.get(&"k1"), None);
        assert_eq!(cache.get(&"k2"), None);
    }

    #[test]
    fn evicts_oldest_when_max_entries_reached() {
        let cache = TtlCache::new(Duration::from_secs(30), 2);
        cache.insert("k1", 1);
        std::thread::sleep(Duration::from_millis(5));
        cache.insert("k2", 2);
        std::thread::sleep(Duration::from_millis(5));
        cache.insert("k3", 3);

        assert_eq!(cache.get(&"k1"), None);
        assert_eq!(cache.get(&"k2"), Some(2));
        assert_eq!(cache.get(&"k3"), Some(3));
    }

    #[test]
    fn updating_existing_key_does_not_evict_when_at_capacity() {
        let cache = TtlCache::new(Duration::from_secs(30), 2);
        cache.insert("k1", 1);
        cache.insert("k2", 2);
        cache.insert("k1", 10);

        assert_eq!(cache.get(&"k1"), Some(10));
        assert_eq!(cache.get(&"k2"), Some(2));
    }

    #[test]
    fn zero_max_entries_stores_nothing() {
        let cache = TtlCache::new(Duration::from_secs(30), 0);
        cache.insert("k1", 1);
        assert_eq!(cache.get(&"k1"), None);
    }

    #[test]
    fn invalidation_rejects_an_in_flight_fill() {
        let cache = TtlCache::new(Duration::from_secs(30), 2);
        let generation = cache.generation();
        cache.invalidate(&"key");
        cache.insert_if_current("key", 1, generation);
        assert_eq!(cache.get(&"key"), None);

        let generation = cache.generation();
        cache.clear();
        cache.insert_if_current("key", 2, generation);
        assert_eq!(cache.get(&"key"), None);
    }
}
