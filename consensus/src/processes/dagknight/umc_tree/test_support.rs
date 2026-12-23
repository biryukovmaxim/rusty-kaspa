//! Shared fixtures for registered UMC tree versions and their stores.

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
pub(crate) fn test_facade_with_coloring() -> (DbLifetime, Arc<CachedUmcTreeStore<Hash, SignedWork>>, Arc<DbConflictZoneColoringStore>)
{
    let (lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let versions = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 16);
    let coloring = Arc::new(DbConflictZoneColoringStore::new(db.clone(), CachePolicy::Count(16), versions.clone()));
    (lt, Arc::new(CachedUmcTreeStore::new(db, versions, TreeCacheCapacities::PRODUCTION)), coloring)
}
