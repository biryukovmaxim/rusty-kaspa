//! An exact, unbounded in-memory UMC tree store for tests, keyed exactly as
//! the database level keys records.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};

use kaspa_consensus_core::KType;
use kaspa_database::prelude::{StoreError, StoreResult};
use kaspa_database::registry::DatabaseStorePrefixes;
use parking_lot::Mutex;

use super::super::records::{NodeRecord, NodeRef, Score, VersionMetadata};
use super::super::versioned_umc_tree::{TreeVersionIds, UmcTree};
use super::keys::{NodeKey, VersionKey};
use super::store_api::{PublishedVersion, UmcTreeStore, UmcTreeStoreReader};
use super::version_cache::VersionCache;
use crate::model::stores::conflict_zone_coloring::ConflictZoneColoringKey;

/// Exact unbounded in-memory store, keyed as the database level keys records.
///
/// Reads never fail and nothing is ever evicted. Registration and id allocation
/// draw from the store's own id space, independent of any database.
pub struct TestMemoryUmcTreeStore<T, S> {
    /// Next id to hand out; ids are never reused.
    next_version_id: AtomicU64,
    /// Published node records keyed exactly as the database level keys them.
    nodes: Mutex<VersionCache<NodeKey, NodeRecord<T, S>>>,
    /// Published version metadata keyed exactly as the database level keys it.
    versions: Mutex<VersionCache<VersionKey, VersionMetadata>>,
    /// Registered version id of each anchor key.
    version_map: Mutex<HashMap<ConflictZoneColoringKey, u64>>,
}

impl<T, S> Default for TestMemoryUmcTreeStore<T, S> {
    fn default() -> Self {
        Self {
            next_version_id: AtomicU64::new(0),
            nodes: Mutex::new(VersionCache::new(usize::MAX)),
            versions: Mutex::new(VersionCache::new(usize::MAX)),
            version_map: Mutex::new(HashMap::new()),
        }
    }
}

impl<T: Clone, S: Score> TestMemoryUmcTreeStore<T, S> {
    /// Empty store with the id counter at zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Start a working tree in partition `k` from scratch, or extending the
    /// published state named by `versions.inherited_version`, publishing at
    /// `versions.output_version`; panics on an unknown anchor version.
    pub fn open_tree(&self, k: KType, versions: TreeVersionIds) -> UmcTree<'_, T, S, Self> {
        UmcTree::open(self, k, versions)
    }

    /// The next id off the store's own id space.
    fn next_id(&self) -> u64 {
        self.next_version_id.fetch_add(1, Ordering::Relaxed)
    }
}

impl<T: Clone, S: Score> UmcTreeStoreReader<T, S> for TestMemoryUmcTreeStore<T, S> {
    fn registered_version_id(&self, key: &ConflictZoneColoringKey) -> StoreResult<Option<u64>> {
        Ok(self.version_map.lock().get(key).copied())
    }

    fn get_node(&self, k: KType, node: NodeRef) -> StoreResult<Option<NodeRecord<T, S>>> {
        let key = NodeKey::new(DatabaseStorePrefixes::DagKnightUmcNodes.into(), node.version, k, node.h, node.j);
        Ok(self.nodes.lock().get(&key).cloned())
    }

    fn metadata(&self, k: KType, version: u64) -> StoreResult<Option<VersionMetadata>> {
        let key = VersionKey::new(DatabaseStorePrefixes::DagKnightUmcVersions.into(), version, k);
        Ok(self.versions.lock().get(&key).cloned())
    }
}

impl<T: Clone, S: Score> UmcTreeStore<T, S> for TestMemoryUmcTreeStore<T, S> {
    fn register_version(&self, key: ConflictZoneColoringKey) -> StoreResult<u64> {
        let mut version_map = self.version_map.lock();
        if let Some(&version) = version_map.get(&key) {
            return Ok(version);
        }
        let version = self.next_id();
        version_map.insert(key, version);
        Ok(version)
    }

    fn force_allocate_version_id(&self) -> StoreResult<u64> {
        Ok(self.next_id())
    }

    fn commit_version(&self, k: KType, published: PublishedVersion<T, S>) -> StoreResult<u64> {
        if self.metadata(k, published.version)?.is_some() {
            return Err(StoreError::KeyAlreadyExists(format!("umc version {} (k {k})", published.version)));
        }
        let node_prefix: u8 = DatabaseStorePrefixes::DagKnightUmcNodes.into();
        let mut nodes = self.nodes.lock();
        for (coordinate, record) in published.records.iter() {
            nodes.insert(NodeKey::new(node_prefix, published.version, k, coordinate.h, coordinate.j), record.clone());
        }
        self.versions
            .lock()
            .insert(VersionKey::new(DatabaseStorePrefixes::DagKnightUmcVersions.into(), published.version, k), published.metadata);
        Ok(published.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kaspa_database::prelude::StoreError;

    use super::super::super::SegmentTree;
    use super::super::super::test_support::{AnchorInput, anchor_key, register};

    /// The memory store keeps the first registration of a key: registering it
    /// again returns the same id without burning a new one, the state publishes
    /// at that id, and a second state at the same id is refused.
    #[test]
    fn publish_registers_anchor() {
        let store = TestMemoryUmcTreeStore::<u64, i64>::new();
        let key = anchor_key(AnchorInput { root: 1, pov: 2, k: 0 });
        assert_eq!(store.registered_version_id(&key).unwrap(), None);

        let registered = register(&store, 0, key.clone()).unwrap();
        assert_eq!(store.registered_version_id(&key).unwrap(), Some(registered));
        assert_eq!(store.minimum_score(0, registered).unwrap(), Some(0), "the key resolves to the state published at its id");
        assert_eq!(store.register_version(key.clone()).unwrap(), registered, "re-registering burns no id");
        // The edge guard: a second state built at the same id is refused. It
        // extends nothing: an id is single-use, so no real flow extends and
        // publishes at one id.
        let mut b = store.open_tree(0, TreeVersionIds { inherited_version: None, output_version: registered });
        b.append_leaf(7);
        let error = b.publish().unwrap_err();
        assert!(matches!(error, StoreError::KeyAlreadyExists(_)));
        assert_eq!(store.registered_version_id(&key).unwrap(), Some(registered), "the first registration stands");
        let other = anchor_key(AnchorInput { root: 1, pov: 3, k: 0 });
        assert_eq!(store.register_version(other).unwrap(), registered + 1, "ids keep increasing");
    }
}
