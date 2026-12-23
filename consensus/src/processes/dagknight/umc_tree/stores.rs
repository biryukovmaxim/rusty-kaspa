//! Bounded-memory UMC tree store with transparent DB fallback: the production
//! singleton across all k.
//!
//! A concrete struct (like `SmtStores`) shared as `Arc<CachedUmcTreeStore>`: the db
//! level is safe for concurrent use on its own, and the two bounded caches sit
//! behind one interior lock.
//!
//! The caches are filled by publishes only, never by reads, so a cached record
//! is always a committed one. Keys sort by version first and eviction drops the
//! lowest versions, whatever their k or coordinate; a miss is answered by the
//! database, so eviction only costs a read.
//!
//! The open builder's working buffer never enters the store, so eviction
//! cannot expose a partial state. Anchor entries live in a `VersionMap`
//! shared with the coloring store; a read refills that map's own cache.
//!
//! UMC vote states publish unanchored. Each carries its own id marker
//! and an existence key under its zone root, so the zone prune finds every
//! state the zone ever published by enumerating those keys; a superseded run
//! leaves with the zone exactly like the current one does.

use std::collections::HashSet;
use std::sync::Arc;

use kaspa_consensus_core::KType;
use kaspa_database::prelude::{DB, StoreResult, VersionMap};
use kaspa_hashes::Hash;
use parking_lot::Mutex;
use rocksdb::WriteBatch;

use super::api::{PublishedVersion, UmcTreeStore, UmcTreeStoreReader};
use super::db_store::DbUmcTreeStore;
use super::keys::{NodeKey, VersionKey};
use super::records::{NodeRecord, NodeRef, Score, ScoreWire, ValueWire, VersionMetadata};
use super::tree::{TreeVersionIds, UmcTree};
use super::umc_votes::{LatestVoteKey, UmcVoteState, UmcVoteStore};
use super::version_cache::VersionCache;
use crate::model::stores::conflict_zone_coloring::{ConflictZoneColoringKey, PrunedRegistration};

/// Entry-count capacities of the facade's caches.
#[derive(Clone, Copy, Debug)]
pub struct TreeCacheCapacities {
    /// Maximum cached node records.
    pub nodes: usize,
    /// Maximum cached version-metadata entries.
    pub metadata: usize,
}

impl TreeCacheCapacities {
    /// The production capacities.
    pub const PRODUCTION: TreeCacheCapacities = TreeCacheCapacities { nodes: 4096, metadata: 1024 };
}

/// Bounded-memory UMC tree store with DB fallback: the production singleton across all k.
pub struct CachedUmcTreeStore<T, S> {
    /// DB level answering every cache miss.
    db: DbUmcTreeStore<T, S>,
    /// Both bounded caches under one lock.
    caches: Mutex<Caches<T, S>>,
    /// The side rows and the existence keys of saved vote states.
    umc_votes: UmcVoteStore,
}

/// The facade's node-record and version-metadata caches, locked together.
struct Caches<T, S> {
    /// Node-record cache; a miss falls back to a DB point get.
    nodes: VersionCache<NodeKey, NodeRecord<T, S>>,
    /// Version-metadata cache; a miss falls back to a DB point get.
    versions: VersionCache<VersionKey, VersionMetadata>,
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> CachedUmcTreeStore<T, S> {
    /// Facade over `db` whose caches hold at most the entries of `capacities`,
    /// reading registrations from `anchors`.
    pub fn new(db: Arc<DB>, anchors: VersionMap<ConflictZoneColoringKey>, capacities: TreeCacheCapacities) -> Self {
        Self {
            db: DbUmcTreeStore::new(db.clone(), anchors),
            caches: Mutex::new(Caches {
                nodes: VersionCache::new(capacities.nodes),
                versions: VersionCache::new(capacities.metadata),
            }),
            umc_votes: UmcVoteStore::new(db),
        }
    }

    /// Start a working tree in partition `k` from scratch, or extending the
    /// published state named by `versions.inherited_version`, publishing at
    /// `versions.output_version`; panics on an unknown anchor version. The builder
    /// captures `k` and routes every query through it.
    pub fn open_tree(&self, k: KType, versions: TreeVersionIds) -> UmcTree<'_, T, S, Self> {
        UmcTree::open(self, k, versions)
    }

    /// Reserve the next id off the shared image, in memory only. The id
    /// becomes durable with the batch that publishes under it
    /// ([`Self::commit_vote`]); a reserved id nothing publishes under
    /// is handed out again after a restart.
    pub fn reserve_id(&self) -> StoreResult<u64> {
        self.db.reserve_id()
    }

    /// The side's latest saved vote state, or `None` when it has none.
    pub fn latest_vote(&self, key: &LatestVoteKey) -> StoreResult<Option<UmcVoteState<S>>> {
        self.umc_votes.get(key)
    }

    /// Commit `version` as the latest vote state for `key` in one
    /// batch with everything that makes it findable again: the id's marker, the
    /// side's row and the state's existence key. The id must come from
    /// [`Self::reserve_id`]. A failed batch exposes nothing, and a read that
    /// misses the caches before the cache is filled is answered by the database.
    pub fn commit_vote(
        &self,
        k: KType,
        version: PublishedVersion<T, S>,
        key: &LatestVoteKey,
        entry: &UmcVoteState<S>,
    ) -> StoreResult<u64> {
        let mut batch = WriteBatch::default();
        self.db.stage_id_marker_write(&mut batch, version.version)?;
        self.db.stage_version_write(&mut batch, k, &version)?;
        self.umc_votes.write_into(&mut batch, key, entry)?;
        self.db.write(batch)?;
        self.cache_committed_version(k, &version);
        Ok(version.version)
    }

    /// Stage deletion of the zone's vote states, ID markers, and vote index.
    /// Returns the removed states as `(k, version)` pairs.
    /// Nothing becomes visible until the caller's batch commits; pass the
    /// result to [`Self::forget_versions`] afterwards.
    pub fn stage_vote_deletes(&self, batch: &mut WriteBatch, root: Hash) -> StoreResult<Vec<(KType, u64)>> {
        let states = self.umc_votes.prune_rooted_into(batch, root)?;
        for &(k, version) in &states {
            self.db.stage_version_delete(batch, k, version)?;
            self.db.stage_id_marker_delete(batch, version)?;
        }
        Ok(states)
    }

    /// Cache the node records and metadata after their batch commits.
    fn cache_committed_version(&self, k: KType, version: &PublishedVersion<T, S>) {
        let mut caches = self.caches.lock();
        for (coordinate, record) in &version.records {
            caches.nodes.insert(NodeKey::new(self.db.node_prefix, version.version, k, coordinate.h, coordinate.j), record.clone());
        }
        caches.versions.insert(VersionKey::new(self.db.version_prefix, version.version, k), version.metadata.clone());
    }

    /// Stage deletion of node records and metadata for the pruned registrations. Records are deleted outright, not reference-counted: prune
    /// only states no surviving state extends. Nothing becomes visible until
    /// the caller's batch commits; call [`Self::forget_versions`] afterwards.
    pub fn stage_version_deletes(&self, batch: &mut WriteBatch, pruned: &[PrunedRegistration]) -> StoreResult<()> {
        for registration in pruned {
            self.db.stage_version_delete(batch, registration.key.k, registration.version)?;
        }
        Ok(())
    }

    /// Drop the given versions from both caches and clear the version map's entry
    /// cache. Only valid after the batch that removed them committed: called earlier,
    /// a read could refill a cache with rows the database still serves.
    pub fn forget_versions(&self, versions: impl IntoIterator<Item = u64>) {
        let dead: HashSet<u64> = versions.into_iter().collect();
        if dead.is_empty() {
            return;
        }
        let mut caches = self.caches.lock();
        caches.nodes.remove_versions(|key| dead.contains(&key.version()));
        caches.versions.remove_versions(|key| dead.contains(&key.version()));
        // The map cache is cleared wholesale rather than per key: it is bounded,
        // over-invalidation is safe, and per-key removal would need to
        // reconstruct key objects the prune scan already discarded.
        self.db.anchors.clear_entry_cache();
    }
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> UmcTreeStoreReader<T, S> for CachedUmcTreeStore<T, S> {
    fn version_id_for_anchor(&self, anchor_key: &ConflictZoneColoringKey) -> StoreResult<Option<u64>> {
        self.db.version_id_for_anchor(anchor_key)
    }

    fn get_node(&self, k: KType, node: NodeRef) -> StoreResult<Option<NodeRecord<T, S>>> {
        let key = NodeKey::new(self.db.node_prefix, node.version, k, node.h, node.j);
        if let Some(record) = self.caches.lock().nodes.get(&key) {
            return Ok(Some(record.clone()));
        }
        self.db.get_node(k, node)
    }

    fn metadata(&self, k: KType, version: u64) -> StoreResult<Option<VersionMetadata>> {
        let key = VersionKey::new(self.db.version_prefix, version, k);
        if let Some(metadata) = self.caches.lock().versions.get(&key) {
            return Ok(Some(metadata.clone()));
        }
        self.db.metadata(k, version)
    }
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> UmcTreeStore<T, S> for CachedUmcTreeStore<T, S> {
    #[cfg(test)]
    fn register_version(&self, key: ConflictZoneColoringKey) -> StoreResult<u64> {
        self.db.register_version(key)
    }

    #[cfg(test)]
    fn allocate_version_id(&self) -> StoreResult<u64> {
        self.db.allocate_version_id()
    }

    fn commit_version(&self, k: KType, version: PublishedVersion<T, S>) -> StoreResult<u64> {
        self.commit_version_with_batch(k, version, &mut WriteBatch::default())
    }

    fn commit_version_with_batch(&self, k: KType, version: PublishedVersion<T, S>, batch: &mut WriteBatch) -> StoreResult<u64> {
        // One commit for the state and whatever the caller staged with it: a
        // failed batch exposes none of it, and a read that misses the cache
        // before the cache is filled is answered by the database.
        self.db.stage_version_write(batch, k, &version)?;
        self.db.write(std::mem::take(batch))?;
        self.cache_committed_version(k, &version);
        Ok(version.version)
    }
}

#[cfg(test)]
mod tests;
