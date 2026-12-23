//! Versioned UMC segment tree storage: an ordinary binary min-tree with lazy
//! range additions, published as immutable k-partitioned records across storage
//! levels.
//!
//! Nodes are identified by level `h` and position `j`; a node covers the leaf
//! range `[j << h, (j+1) << h)`. Records are immutable once published and live
//! in byte-keyed stores: keys are fixed-width big-endian zerocopy structs
//! partitioned by k, so bytewise order equals numeric order, and version-major,
//! so the records of one version are one key range.
//!
//! The levels:
//!
//! * memory: an exact, unbounded store for tests, keyed as the database level;
//! * database ([`DbUmcTreeStore`]): rocksdb via the kaspa-database Stores API, fixed-layout zerocopy wire values;
//! * facade ([`CachedUmcTreeStore`]): bounded caches with transparent DB fallback,
//!   the production singleton across all k, which also keeps the saved
//!   vote states ([`UmcVoteState`]).
//!
//! The levels are generic over the leaf value `T` and the score arithmetic
//! `S`; the Dagknight UMC instantiates `T = Hash` and `S = SignedWork`.
//!
//! Read the voting behavior in `apply_events.rs`, the working-tree operations in
//! [SegmentTree], or the storage contract in [UmcTreeStore]. [UmcTree]
//! implements the working tree using the storage contract.

mod api;
mod apply_events;
mod cached_store;
mod db_store;
mod keys;
#[cfg(test)]
mod memory_store;
mod records;
mod segment_tree;
mod tree;
mod umc_votes;
mod version_cache;

pub use api::{PublishedVersion, UmcTreeStore, UmcTreeStoreReader};
pub use apply_events::{Arrival, VoteOutcome};
pub use cached_store::{CachedUmcTreeStore, TreeCacheCapacities};
pub use db_store::DbUmcTreeStore;
pub use keys::{NodeKey, VersionKey};
#[cfg(test)]
pub use memory_store::MemoryUmcTreeStore;
#[cfg(test)]
pub use records::collect_scores;
pub use records::{LeafScore, NodeCoordinate, NodeRecord, NodeRef, Score, ScoreWire, SignedWorkWire, ValueWire, VersionMetadata};
pub use segment_tree::SegmentTree;
pub use tree::{AncestryProbe, TreeVersionIds, UmcTree};
pub use umc_votes::{LatestVoteKey, UmcVoteState};

/// Test helpers for anchored states: the zone and block an anchor key names, the
/// key built from them, a one-leaf state published under a registered key, and
/// database rigs for code that publishes states, with or without a coloring
/// store beside the tree.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Arc;

    use kaspa_consensus_core::KType;
    use kaspa_database::create_temp_db;
    use kaspa_database::prelude::{CachePolicy, ConnBuilder, StoreResult, VersionMap, VersionNamespaces};
    use kaspa_database::utils::DbLifetime;
    use kaspa_hashes::Hash;

    use super::{CachedUmcTreeStore, SegmentTree, TreeCacheCapacities, TreeVersionIds, UmcTree, UmcTreeStore};
    use crate::model::stores::conflict_zone_coloring::{ConflictZoneColoringKey, DbConflictZoneColoringStore};
    use crate::processes::dagknight::umc_voting::SignedWork;

    /// The zone and the block an anchor key names, as `u64` words.
    pub(crate) struct AnchorInput {
        /// Word the zone's root hash is built from.
        pub(crate) root: u64,
        /// Word the point-of-view block hash is built from.
        pub(crate) pov: u64,
        /// Partition of the zone.
        pub(crate) k: KType,
    }

    /// Committed anchor key of block `pov` in the zone rooted at `root` at `k`.
    pub(crate) fn anchor_key(input: AnchorInput) -> ConflictZoneColoringKey {
        ConflictZoneColoringKey::new(Hash::from_u64_word(input.root), Hash::from_u64_word(input.pov), input.k, false)
    }

    /// Publish, from scratch in partition `k`, the one-leaf state a builder
    /// writes for a tree's first leaf (of value `0`) under `anchor`: register
    /// the key and publish at its id; returns that id.
    pub(crate) fn register<St: UmcTreeStore<u64, i64>>(store: &St, k: KType, anchor: ConflictZoneColoringKey) -> StoreResult<u64> {
        let output_version = store.register_version(anchor)?;
        let mut builder = UmcTree::open(store, k, TreeVersionIds { inherited_version: None, output_version });
        builder.append_leaf(0);
        builder.publish()
    }

    /// A UMC tree facade over its own temporary database and version map, with
    /// the production cache capacities. The caller drops the returned lifetime
    /// after everything built on the facade.
    pub(crate) fn test_facade() -> (DbLifetime, Arc<CachedUmcTreeStore<Hash, SignedWork>>) {
        let (lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let versions = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 16);
        (lt, Arc::new(CachedUmcTreeStore::new(db, versions, TreeCacheCapacities::PRODUCTION)))
    }

    /// A UMC tree facade and a committed coloring store over one temporary
    /// database and one version map: the production sharing of one id image,
    /// for rigs that both insert colorings and publish states. The caller drops
    /// the returned lifetime after everything built on the stores.
    pub(crate) fn test_facade_with_coloring()
    -> (DbLifetime, Arc<CachedUmcTreeStore<Hash, SignedWork>>, Arc<DbConflictZoneColoringStore>) {
        let (lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let versions = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 16);
        let coloring = Arc::new(DbConflictZoneColoringStore::new(db.clone(), CachePolicy::Count(16), versions.clone()));
        (lt, Arc::new(CachedUmcTreeStore::new(db, versions, TreeCacheCapacities::PRODUCTION)), coloring)
    }
}
