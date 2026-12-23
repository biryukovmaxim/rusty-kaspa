//! Insert-once map from a key to the `u64` version registered under it, with
//! the id counter that hands those versions out.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use crate::prelude::{Cache, CachePolicy, DB, DbKey, DbWriter, StoreError, StoreResult};
use crate::registry::DatabaseStorePrefixes;

mod id_allocation;

use id_allocation::UNLOADED;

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

    /// Delete every entry whose key starts with `key_prefix`, and the id marker
    /// of each version it held, from `writer`; returns the removed raw entry
    /// keys (namespace byte stripped) and their versions. Nothing becomes
    /// visible until the caller's batch commits; the entry cache is not touched.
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

    /// Put the entry of `key` at `version` into `writer`; nothing is visible until those writes commit.
    fn stage_entry_write(&self, writer: &mut impl DbWriter, key: &K, version: u64) -> StoreResult<()> {
        writer.put(DbKey::new(&[self.namespaces.entries], key.as_ref()), version.to_be_bytes()).map_err(StoreError::DbError)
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
