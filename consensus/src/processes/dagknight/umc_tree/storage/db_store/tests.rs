use std::collections::HashMap;

use super::*;
use kaspa_database::create_temp_db;
use kaspa_database::prelude::{ConnBuilder, DbKey, VersionNamespaces};
use kaspa_database::registry::DatabaseStorePrefixes;

use super::super::super::SegmentTree;
use super::super::super::records::{LeafScore, NodeCoordinate};
use super::super::super::test_support::{AnchorInput, anchor_key};
use super::super::super::versioned_umc_tree::{TreeVersionIds, UmcTree};

type Store = DbUmcTreeStore<u64, i64>;

/// Version map over `db` with the production namespaces, caching at most
/// `anchors` entries.
fn version_map(db: Arc<DB>, anchors: usize) -> VersionMap<ConflictZoneColoringKey> {
    VersionMap::new(db, VersionNamespaces::CONFLICT_ZONES, anchors)
}

fn make_store() -> (kaspa_database::utils::DbLifetime, Store) {
    let (lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    (lifetime, Store::new(db.clone(), version_map(db, 0)))
}

/// One published leaf plus an internal root carrying a pending addition,
/// self-referencing records at `version`.
fn sample_version(version: u64, value: u64) -> PublishedVersion<u64, i64> {
    let mut records = HashMap::new();
    records.insert(NodeCoordinate { h: 0, j: 0 }, NodeRecord::Leaf { minimum: 4, value });
    records.insert(
        NodeCoordinate { h: 1, j: 0 },
        NodeRecord::Internal {
            minimum: Some(4),
            pending_addition: -2,
            boundary: Some(value),
            left_version: Some(version),
            right_version: None,
        },
    );
    PublishedVersion {
        version,
        metadata: VersionMetadata { inherited_version: None, root_version: Some(version), root_height: 1, blue_count: 1 },
        records,
    }
}

fn leaf_scores(pairs: &[(u64, i64)]) -> Vec<LeafScore<u64, i64>> {
    pairs.iter().map(|&(value, score)| LeafScore { value, score }).collect()
}

/// Published records round-trip through the wire encoding and the key
/// layout: point reads, metadata and the default traversal methods.
#[test]
fn put_get_roundtrip() {
    let (_lt, store) = make_store();
    let version = store.force_allocate_version_id().unwrap();
    assert_eq!(version, 0, "the first allocation takes the first id");
    assert_eq!(store.commit_version(0, sample_version(version, 42)).unwrap(), version);

    let node = NodeRef { version, h: 0, j: 0 };
    assert!(matches!(store.get_node(0, node).unwrap(), Some(NodeRecord::Leaf { minimum: 4, value: 42 })));
    assert!(store.get_node(0, NodeRef { version: version + 9, h: 0, j: 0 }).unwrap().is_none());
    assert_eq!(store.metadata(0, version).unwrap().map(|m| m.blue_count), Some(1));
    assert!(store.metadata(0, version + 7).unwrap().is_none());
    assert_eq!(store.minimum_score(0, version).unwrap(), Some(4));
    assert_eq!(store.scores(0, version).unwrap(), leaf_scores(&[(42, 2)]));
}

/// Records of two versions at one coordinate stay distinct: each version
/// answers by its exact id, and the older stays readable after the newer
/// publishes.
#[test]
fn older_versions_stay_readable() {
    let (_lt, store) = make_store();
    let first = store.force_allocate_version_id().unwrap();
    store.commit_version(0, sample_version(first, 10)).unwrap();
    let second = store.force_allocate_version_id().unwrap();
    store.commit_version(0, sample_version(second, 11)).unwrap();
    assert_eq!(second, first + 1, "allocations take consecutive ids off the shared space");

    assert!(matches!(store.get_node(0, NodeRef { version: second, h: 0, j: 0 }).unwrap(), Some(NodeRecord::Leaf { value: 11, .. })));
    assert!(matches!(store.get_node(0, NodeRef { version: first, h: 0, j: 0 }).unwrap(), Some(NodeRecord::Leaf { value: 10, .. })));
    assert!(store.get_node(0, NodeRef { version: second, h: 5, j: 3 }).unwrap().is_none());
}

/// A version belongs to one partition: its records and metadata answer in
/// that k and read as absent in another.
#[test]
fn per_k_isolation() {
    let (_lt, store) = make_store();
    let v0 = store.force_allocate_version_id().unwrap();
    store.commit_version(0, sample_version(v0, 100)).unwrap();
    let v1 = store.force_allocate_version_id().unwrap();
    store.commit_version(1, sample_version(v1, 200)).unwrap();

    let r0 = store.get_node(0, NodeRef { version: v0, h: 0, j: 0 }).unwrap().unwrap();
    let r1 = store.get_node(1, NodeRef { version: v1, h: 0, j: 0 }).unwrap().unwrap();
    assert!(matches!(r0, NodeRecord::Leaf { value: 100, .. }));
    assert!(matches!(r1, NodeRecord::Leaf { value: 200, .. }));
    assert!(store.get_node(1, NodeRef { version: v0, h: 0, j: 0 }).unwrap().is_none(), "v0 published into k 0 only");
    assert!(store.get_node(0, NodeRef { version: v1, h: 0, j: 0 }).unwrap().is_none(), "v1 published into k 1 only");
    assert_eq!(store.metadata(1, v0).unwrap(), None);
    assert_eq!(store.metadata(0, v1).unwrap(), None);
}

/// A state published at an allocated id marks it in its own batch; a fresh
/// store instance resumes past every marked id.
#[test]
fn allocated_id_publish_resumes_from_markers() {
    let (lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let store = Store::new(db.clone(), version_map(db.clone(), 0));
    // Five registrations burn ids 0 through 4.
    for pov in 0..5u64 {
        store.register_version(anchor_key(AnchorInput { root: 1, pov, k: 0 })).unwrap();
    }
    let version = store.force_allocate_version_id().unwrap();
    assert_eq!(version, 5);
    assert_eq!(store.commit_version(0, sample_version(version, 1)).unwrap(), version);

    let counter: u8 = DatabaseStorePrefixes::DagKnightConflictZoneCounter.into();
    for id in 0..=5u64 {
        let mut marker = vec![counter];
        marker.extend_from_slice(&id.to_be_bytes());
        assert!(db.get(marker).unwrap().is_some(), "marker of id {id}");
    }
    // The in-memory image advanced past the published id.
    assert_eq!(store.register_version(anchor_key(AnchorInput { root: 1, pov: 5, k: 0 })).unwrap(), 6);
    drop(store);
    // A fresh instance resumes past every marked id.
    assert_eq!(
        Store::new(db.clone(), version_map(db, 0)).register_version(anchor_key(AnchorInput { root: 1, pov: 6, k: 0 })).unwrap(),
        7
    );
    drop(lt);
}

/// A value that fails wire decode surfaces as `DataInconsistency` naming
/// the record's key coordinates (k, h, j, version).
#[test]
fn decode_error_carries_key_context() {
    let (_lt, store) = make_store();
    let version = store.force_allocate_version_id().unwrap();
    store.commit_version(0, sample_version(version, 42)).unwrap();
    // Corrupt the leaf record value of (k 0, h 0, j 0, version 0) with an
    // invalid kind byte.
    let prefix: u8 = DatabaseStorePrefixes::DagKnightUmcNodes.into();
    let key = NodeKey::new(prefix, version, 0, 0, 0);
    store.db.put(key, [9u8; 8].as_slice()).unwrap();
    let error = store.get_node(0, NodeRef { version, h: 0, j: 0 }).unwrap_err();
    let StoreError::DataInconsistency(message) = &error else { panic!("expected DataInconsistency, got {error:?}") };
    assert!(
        message.contains("k 0") && message.contains("h 0") && message.contains("j 0") && message.contains("version 0"),
        "{message}"
    );
}

/// A state publishes under the id its registration reserved: the metadata
/// lives at `(k, id)`, `registered_version_id` agrees, and a second publication at
/// the id is refused with nothing written. Neither a publish nor its
/// rejection advances an id.
#[test]
fn publish_at_the_registered_id() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let key = anchor_key(AnchorInput { root: 1, pov: 2, k: 0 });
    let store = Store::new(db.clone(), version_map(db, 0));
    let id = store.register_version(key.clone()).unwrap();
    assert_eq!(id, 0);
    assert_eq!(store.commit_version(0, sample_version(id, 42)).unwrap(), id);
    assert_eq!(store.registered_version_id(&key).unwrap(), Some(id));
    assert_eq!(store.metadata(0, id).unwrap().map(|m| m.blue_count), Some(1));
    assert_eq!(store.scores(0, id).unwrap(), leaf_scores(&[(42, 2)]), "the key resolves to the state published at its id");
    assert_eq!(
        store.register_version(anchor_key(AnchorInput { root: 1, pov: 4, k: 0 })).unwrap(),
        id + 1,
        "the publish advanced no id"
    );

    // The store's edge guard: a second state at the same id is refused.
    let error = store.commit_version(0, sample_version(id, 43)).unwrap_err();
    assert!(matches!(error, StoreError::KeyAlreadyExists(_)));
    assert_eq!(store.scores(0, id).unwrap(), leaf_scores(&[(42, 2)]), "a rejected publish overwrites nothing");
    assert_eq!(
        store.register_version(anchor_key(AnchorInput { root: 1, pov: 5, k: 0 })).unwrap(),
        id + 2,
        "a rejected publish advances no id"
    );
}

/// An anchor entry whose value is not eight bytes is a data inconsistency,
/// never a missing key.
#[test]
fn malformed_anchor_value_reads_error() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let key = anchor_key(AnchorInput { root: 1, pov: 2, k: 0 });
    Store::new(db.clone(), version_map(db.clone(), 0)).register_version(key.clone()).unwrap();

    let prefix: u8 = DatabaseStorePrefixes::DagKnightConflictZoneVersions.into();
    db.put(DbKey::new(&[prefix], key.as_ref()), [0u8; 7].as_slice()).unwrap();
    // A fresh store bypasses the registering instance's cache.
    let error = Store::new(db.clone(), version_map(db, 0)).registered_version_id(&key).unwrap_err();
    assert!(matches!(error, StoreError::DataInconsistency(ref message) if message.contains("8 big-endian bytes")));
}

/// `prefix` followed by big-endian `suffix`.
fn key_prefix(prefix: u8, suffix: &[u8]) -> Vec<u8> {
    let mut key = vec![prefix];
    key.extend_from_slice(suffix);
    key
}

/// Number of raw database keys starting with `prefix`.
fn count_prefixed(db: &Arc<DB>, prefix: &[u8]) -> usize {
    let mut iter = db.raw_iterator();
    iter.seek(prefix);
    let mut count = 0;
    while iter.valid() {
        let Some(key) = iter.key() else { break };
        if !key.starts_with(prefix) {
            break;
        }
        count += 1;
        iter.next();
    }
    count
}

/// Key counts of the tree's two namespaces: node records and version
/// metadata.
fn tree_counts(db: &Arc<DB>) -> (usize, usize) {
    (
        count_prefixed(db, &[u8::from(DatabaseStorePrefixes::DagKnightUmcNodes)]),
        count_prefixed(db, &[u8::from(DatabaseStorePrefixes::DagKnightUmcVersions)]),
    )
}

/// Publish four leaves at `version`, extending `extends`.
fn publish_four_leaves(store: &Store, extends: Option<u64>, version: u64) {
    let mut b = UmcTree::open(store, 0, TreeVersionIds { inherited_version: extends, output_version: version });
    for value in 10..14u64 {
        b.append_leaf(value);
    }
    b.publish().unwrap();
}

/// Pruning one version deletes exactly its records and its metadata: a
/// later state at the same coordinates stays readable, and the pruned
/// version's registration stands. Nothing is deleted before the batch
/// commits.
#[test]
fn prune_version_deletes_records_and_metadata() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let key_older = anchor_key(AnchorInput { root: 1, pov: 1, k: 0 });
    let key_newer = anchor_key(AnchorInput { root: 1, pov: 2, k: 0 });
    let store = Store::new(db.clone(), version_map(db.clone(), 0));
    let id_older = store.register_version(key_older.clone()).unwrap();
    let id_newer = store.register_version(key_newer).unwrap();
    publish_four_leaves(&store, None, id_older);
    // The newer state rewrites every inherited record (its hole correction
    // touches all four leaves), so it owns its whole tree.
    let mut b = UmcTree::open(&store, 0, TreeVersionIds { inherited_version: Some(id_older), output_version: id_newer });
    b.append_leaf(14);
    b.correct_holes(&[0, 1, 2, 3, 4], 1);
    b.publish().unwrap();
    let nodes: u8 = DatabaseStorePrefixes::DagKnightUmcNodes.into();
    let own = key_prefix(nodes, &id_older.to_be_bytes());
    let own_records = count_prefixed(&db, &own);
    assert_eq!(own_records, 7, "four leaves, two internals and a root belong to the older state alone");
    let before = tree_counts(&db);

    let mut batch = WriteBatch::default();
    store.stage_version_delete(&mut batch, 0, id_older).unwrap();
    assert_eq!(tree_counts(&db), before, "nothing is deleted before the batch commits");
    db.write(batch).unwrap();

    assert_eq!(count_prefixed(&db, &own), 0, "the older version's records are gone");
    assert_eq!(tree_counts(&db), (before.0 - own_records, before.1 - 1), "nodes and metadata shrank by exactly the older state");

    // The newer state answers through a fresh store over the same database.
    let fresh = Store::new(db.clone(), version_map(db.clone(), 0));
    assert_eq!(fresh.scores(0, id_newer).unwrap(), leaf_scores(&[(10, 1), (11, 1), (12, 1), (13, 1), (14, 1)]));
    assert_eq!(fresh.minimum_score(0, id_newer).unwrap(), Some(1));
    assert!(fresh.metadata(0, id_older).unwrap().is_none(), "the older state's metadata is gone");
    assert_eq!(fresh.registered_version_id(&key_older).unwrap(), Some(id_older), "the prune touches no registration");
}

/// A version belongs to one partition: pruning it in its own k deletes its
/// records and metadata and leaves another k's version untouched.
#[test]
fn prune_version_spares_another_k() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let store = Store::new(db.clone(), version_map(db.clone(), 0));
    let v0 = store.force_allocate_version_id().unwrap();
    store.commit_version(0, sample_version(v0, 100)).unwrap();
    let v1 = store.force_allocate_version_id().unwrap();
    store.commit_version(1, sample_version(v1, 200)).unwrap();
    let before = tree_counts(&db);

    let mut batch = WriteBatch::default();
    store.stage_version_delete(&mut batch, 0, v0).unwrap();
    db.write(batch).unwrap();

    assert_eq!(tree_counts(&db), (before.0 - 2, before.1 - 1), "k 0's two records and its metadata left");
    assert!(store.get_node(0, NodeRef { version: v0, h: 0, j: 0 }).unwrap().is_none());
    assert!(store.metadata(0, v0).unwrap().is_none());
    assert!(matches!(store.get_node(1, NodeRef { version: v1, h: 0, j: 0 }).unwrap(), Some(NodeRecord::Leaf { value: 200, .. })));
    assert_eq!(store.metadata(1, v1).unwrap().map(|m| m.blue_count), Some(1), "k 1's version is untouched");
}

/// A registration whose state never published has nothing to reclaim: the
/// prune changes nothing in the tree namespaces and the registration stands.
#[test]
fn prune_version_of_an_unpublished_id_changes_nothing() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let key = anchor_key(AnchorInput { root: 1, pov: 1, k: 0 });
    let store = Store::new(db.clone(), version_map(db.clone(), 0));
    let id = store.register_version(key.clone()).unwrap();
    assert_eq!(tree_counts(&db), (0, 0));

    let mut batch = WriteBatch::default();
    store.stage_version_delete(&mut batch, 0, id).unwrap();
    db.write(batch).unwrap();

    assert_eq!(tree_counts(&db), (0, 0), "nothing in the tree namespaces changed");
    assert_eq!(store.registered_version_id(&key).unwrap(), Some(id), "the registration itself stands");
}
