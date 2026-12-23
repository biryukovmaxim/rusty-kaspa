//! Insert-once map from a key to the `u64` version registered under it, with
//! the id counter that hands those versions out.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::prelude::{Cache, CachePolicy, DB, DbKey, DbWriter, StoreError, StoreResult};
use crate::registry::DatabaseStorePrefixes;

/// Sentinel used until the allocator first reads the persisted ID markers.
const UNLOADED: u64 = u64::MAX;

/// Database namespaces of a version map: the entries and the id markers.
#[derive(Clone, Copy, Debug)]
pub struct VersionNamespaces {
    /// Key prefix byte of the entries' namespace: `prefix | key` to the version.
    pub entries: u8,
    /// Key prefix byte of the id-marker namespace: `prefix | id (u64 BE)`, one
    /// empty-valued marker per id whose batch committed.
    pub counter: u8,
}

impl VersionNamespaces {
    /// The conflict-zone pair, shared by the coloring store and the UMC tree:
    /// one id image must serve both.
    pub const CONFLICT_ZONES: VersionNamespaces = VersionNamespaces {
        entries: DatabaseStorePrefixes::DagKnightConflictZoneVersions as u8,
        counter: DatabaseStorePrefixes::DagKnightConflictZoneCounter as u8,
    };
}

/// Insert-once map from a key to the `u64` version registered under it: one
/// entry per key, `prefix | key` to the version as eight big-endian bytes.
///
/// Clones share the entry cache and the next ID to reserve. The first
/// reservation resumes after the highest durable marker. A caller makes an
/// ID durable by writing its marker in the same batch as the records it names.
/// Each ID has its own marker, so batches may commit out of reservation order.
///
/// Entries are immutable once registered. Reads cache committed entries.
/// When pruning entries, clear the cache after the deletion batch commits.
///
/// Keys that are equal must have equal bytes: the cache identifies a key by
/// `Hash` and `Eq`, the database by its bytes.
#[derive(Clone)]
pub struct VersionMap<K>
where
    K: Clone + std::hash::Hash + Eq + Send + Sync,
{
    /// Database holding the entries and the id markers.
    db: Arc<DB>,
    /// Database namespaces of the entries and the id markers.
    namespaces: VersionNamespaces,
    /// Bounded cache in front of the entries; holds nothing at capacity `0`.
    cache: Cache<K, u64>,
    /// Next ID to reserve, or `UNLOADED` until the first reservation reads the markers.
    next_version_id: Arc<AtomicU64>,
}

impl<K> VersionMap<K>
where
    K: Clone + std::hash::Hash + Eq + Send + Sync + AsRef<[u8]>,
{
    /// Map over `db` under `namespaces`, caching at most `cache_capacity` entries.
    pub fn new(db: Arc<DB>, namespaces: VersionNamespaces, cache_capacity: usize) -> Self {
        Self {
            db,
            namespaces,
            cache: Cache::new(CachePolicy::Count(cache_capacity)),
            next_version_id: Arc::new(AtomicU64::new(UNLOADED)),
        }
    }

    /// Version registered for `key`; `None` when no version claims it. A
    /// cached entry answers directly; any other key is read from the database
    /// and, when it has a version, enters the cache. A stored value that is
    /// not eight bytes is a `DataInconsistency`, never a missing key, and is
    /// not cached.
    pub fn get(&self, key: &K) -> StoreResult<Option<u64>> {
        if let Some(version) = self.cache.get(key) {
            return Ok(Some(version));
        }
        let Some(bytes) = self.db.get(DbKey::new(&[self.namespaces.entries], key.as_ref())).map_err(StoreError::DbError)? else {
            return Ok(None);
        };
        let value: [u8; 8] =
            bytes.try_into().map_err(|_| StoreError::DataInconsistency("version map entry must be 8 big-endian bytes".to_string()))?;
        let version = u64::from_be_bytes(value);
        self.cache.insert(key.clone(), version);
        Ok(Some(version))
    }

    /// Put the registration of `key` at the caller-supplied `version` and its
    /// id marker into `writer`. Nothing is visible until that batch commits,
    /// and the entry cache is not touched here: a registration enters the cache
    /// through its first read. The marker rides the same batch as the entry, so
    /// a crash cannot strand an entry without its marker, and markers being additive,
    /// no commit order regresses the markers a later map instance catches up from.
    pub fn stage_registration(&self, writer: &mut impl DbWriter, key: &K, version: u64) -> StoreResult<()> {
        self.stage_entry_write(writer, key, version)?;
        self.stage_id_marker_write(writer, version)
    }

    /// Put the entry of `key` at `version` into `writer`; nothing is visible until those writes commit.
    fn stage_entry_write(&self, writer: &mut impl DbWriter, key: &K, version: u64) -> StoreResult<()> {
        writer.put(DbKey::new(&[self.namespaces.entries], key.as_ref()), version.to_be_bytes()).map_err(StoreError::DbError)
    }

    /// Reserve the next id: initialize the counter from the durable markers on
    /// first use (the largest marked id plus one; an empty namespace counts
    /// from zero) and increment the shared in-memory counter. A reserved id whose batch never commits has neither marker nor
    /// entry, so its later re-issue is safe; uniqueness comes from the atomic
    /// increment alone.
    pub fn reserve(&self) -> StoreResult<u64> {
        if self.next_version_id.load(Ordering::Relaxed) == UNLOADED {
            let next = self.highest_marked_id()?.map_or(0, |id| id + 1);
            debug_assert!(next != UNLOADED, "the id space is exhausted");
            let _ = self.next_version_id.compare_exchange(UNLOADED, next, Ordering::Acquire, Ordering::Relaxed);
        }
        Ok(self.next_version_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Put the marker of `version` (an empty value) into `writer`, for an id no
    /// key is registered under: the batch that carries the marker makes the id durable.
    pub fn stage_id_marker_write(&self, writer: &mut impl DbWriter, version: u64) -> StoreResult<()> {
        writer.put(self.marker_key(version), [0u8; 0]).map_err(StoreError::DbError)
    }

    /// Delete the id marker of `version` into `writer`, for an id whose state
    /// a reclaim removed; an already-absent marker is a no-op.
    pub fn stage_id_marker_delete(&self, writer: &mut impl DbWriter, version: u64) -> StoreResult<()> {
        writer.delete(self.marker_key(version)).map_err(StoreError::DbError)
    }

    /// Largest id marked in the counter namespace: a backward seek from the
    /// top of the `counter | id (u64 BE)` key range, or `None` while no id is
    /// marked.
    fn highest_marked_id(&self) -> StoreResult<Option<u64>> {
        let mut seek = Vec::with_capacity(9);
        seek.push(self.namespaces.counter);
        seek.extend_from_slice(&u64::MAX.to_be_bytes());
        let mut iter = self.db.raw_iterator();
        iter.seek_for_prev(seek);
        if !iter.valid() {
            iter.status().map_err(StoreError::DbError)?;
            return Ok(None);
        }
        let Some(key_bytes) = iter.key() else { return Ok(None) };
        if key_bytes.first() != Some(&self.namespaces.counter) || key_bytes.len() != 9 {
            return Ok(None);
        }
        let id = u64::from_be_bytes(key_bytes[1..9].try_into().expect("nine-byte marker key"));
        Ok(Some(id))
    }

    /// Key of the id marker `counter | version (u64 BE)`.
    fn marker_key(&self, version: u64) -> DbKey {
        DbKey::new(&[self.namespaces.counter], version.to_be_bytes())
    }

    /// Stage deletion of registrations matching `key_prefix` and their ID markers.
    /// Returns each matched key without its namespace byte and its version ID.
    /// Clear the entry cache after the batch commits.
    pub fn stage_prefix_prune(&self, writer: &mut impl DbWriter, key_prefix: &[u8]) -> StoreResult<Vec<(Vec<u8>, u64)>> {
        let mut seek = Vec::with_capacity(1 + key_prefix.len());
        seek.push(self.namespaces.entries);
        seek.extend_from_slice(key_prefix);
        let mut pruned = Vec::new();
        let mut iter = self.db.raw_iterator();
        iter.seek(&seek);
        while iter.valid() {
            let Some(key_bytes) = iter.key() else { break };
            if !key_bytes.starts_with(&seek) {
                break;
            }
            let Some(value_bytes) = iter.value() else { break };
            let value: [u8; 8] = value_bytes
                .try_into()
                .map_err(|_| StoreError::DataInconsistency("version map entry must be 8 big-endian bytes".to_string()))?;
            let version = u64::from_be_bytes(value);
            writer.delete(key_bytes).map_err(StoreError::DbError)?;
            self.stage_id_marker_delete(writer, version)?;
            pruned.push((key_bytes[1..].to_vec(), version));
            iter.next();
        }
        iter.status().map_err(StoreError::DbError)?;
        drop(iter);
        Ok(pruned)
    }

    /// Drop every cached entry. Call it only after the batch that deleted the
    /// entries committed: a cache cleared before the commit can be refilled
    /// with rows the database still serves.
    pub fn clear_entry_cache(&self) {
        self.cache.remove_all();
    }

    /// Take the registration of `key` at `version` into the cache. Call it only
    /// after the batch that put the entry committed: a cached registration that
    /// was never committed would resolve a version that does not exist.
    ///
    /// Test introspection: production never fills the cache ahead of a read.
    #[cfg(any(test, feature = "test-util"))]
    pub fn write_through(&self, key: &K, version: u64) {
        self.cache.insert(key.clone(), version);
    }

    /// Whether `key` is in the cache. Test introspection: production code
    /// observes the cache through read and write behavior, never directly.
    #[cfg(any(test, feature = "test-util"))]
    pub fn is_cached(&self, key: &K) -> bool {
        self.cache.contains_key(key)
    }
}

#[cfg(test)]
mod tests;
