use rocksdb::WriteBatch;

use super::{VersionMap, VersionNamespaces};
use crate::prelude::{BatchDbWriter, ConnBuilder, DB, DbKey, StoreError};
use crate::{create_temp_db, registry::DatabaseStorePrefixes};

/// Test key type: eight bytes, the big-endian image of a `u64`.
type Key = [u8; 8];

/// Eight-byte key of `n`.
fn key(n: u8) -> Key {
    (n as u64).to_be_bytes()
}

/// Eight-byte key `hi << 56 | lo`: keys of different `hi` differ in their
/// first byte, so a one-byte prefix selects a whole `hi` family.
fn prefixed(hi: u8, lo: u8) -> Key {
    ((u64::from(hi) << 56) | u64::from(lo)).to_be_bytes()
}

/// Commit `batch`.
fn commit(db: &DB, batch: WriteBatch) {
    db.write(batch).unwrap();
}

/// Commit the entry of `key` at `version`, with no id marker.
fn put(db: &DB, map: &VersionMap<Key>, key: &Key, version: u64) {
    let mut batch = WriteBatch::default();
    map.stage_entry_write(&mut BatchDbWriter::new(&mut batch), key, version).unwrap();
    commit(db, batch);
}

/// Register `key` the way a store inserts on its own: reserve an id, commit
/// the entry and its marker as one batch, then fill the cache. Returns the id.
fn register(db: &DB, map: &VersionMap<Key>, key: &Key) -> u64 {
    let version = map.reserve().unwrap();
    let mut batch = WriteBatch::default();
    map.stage_registration(&mut BatchDbWriter::new(&mut batch), key, version).unwrap();
    commit(db, batch);
    map.write_through(key, version);
    version
}

/// Raw id-marker key `counter | id (u64 BE)`.
fn marker(id: u64) -> Vec<u8> {
    let mut raw = vec![u8::from(DatabaseStorePrefixes::DagKnightConflictZoneCounter)];
    raw.extend_from_slice(&id.to_be_bytes());
    raw
}

/// Raw entry key `entries | key`.
fn entry(key: &Key) -> Vec<u8> {
    let mut raw = vec![u8::from(DatabaseStorePrefixes::DagKnightConflictZoneVersions)];
    raw.extend_from_slice(key);
    raw
}

/// The production pair names the registry's two conflict-zone namespaces.
#[test]
fn conflict_zone_namespaces_are_the_registry_pair() {
    let namespaces = VersionNamespaces::CONFLICT_ZONES;
    assert_eq!(namespaces.entries, u8::from(DatabaseStorePrefixes::DagKnightConflictZoneVersions));
    assert_eq!(namespaces.counter, u8::from(DatabaseStorePrefixes::DagKnightConflictZoneCounter));
    assert_ne!(namespaces.entries, namespaces.counter);
}

/// An entry is `prefix | key` to the version as eight big-endian bytes; a
/// map opened later over the same database, with or without a cache, reads
/// it, and an unknown key reads as absent.
#[test]
fn put_layout_and_restart() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    let version = 0x0102_0304_0506_0708;
    put(&db, &map, &key(1), version);

    assert_eq!(db.get(entry(&key(1))).unwrap().unwrap(), version.to_be_bytes());
    assert_eq!(map.get(&key(1)).unwrap(), Some(version));
    assert_eq!(map.get(&key(2)).unwrap(), None);
    assert_eq!(VersionMap::<Key>::new(db, VersionNamespaces::CONFLICT_ZONES, 0).get(&key(1)).unwrap(), Some(version));
}

/// A stored value that is not eight bytes is a data inconsistency, never a missing key.
#[test]
fn malformed_value_reads_error() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    put(&db, &map, &key(1), 1);
    db.put(DbKey::new(&[VersionNamespaces::CONFLICT_ZONES.entries], key(1)), [0u8; 7].as_slice()).unwrap();

    let error = map.get(&key(1)).unwrap_err();
    assert!(matches!(error, StoreError::DataInconsistency(ref message) if message.contains("8 big-endian bytes")));
}

/// The cache never exceeds its capacity. An entry it dropped is served by
/// the database and re-enters the cache, and so does an entry read after
/// the cache is emptied.
#[test]
fn cache_then_db_fallback_with_refill() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 2);
    let keys = [key(1), key(2), key(3)];
    for k in &keys {
        put(&db, &map, k, 7);
        map.write_through(k, 7);
    }
    assert_eq!(keys.iter().filter(|k| map.is_cached(k)).count(), 2, "the cache never exceeds its capacity");
    let evicted = keys.iter().find(|k| !map.is_cached(k)).unwrap();
    assert_eq!(map.get(evicted).unwrap(), Some(7), "an evicted entry is served by the database");
    assert!(map.is_cached(evicted), "a read refills the cache");
    assert_eq!(keys.iter().filter(|k| map.is_cached(k)).count(), 2, "a refill never exceeds the capacity");

    map.cache.remove_all();
    assert!(keys.iter().all(|k| !map.is_cached(k)));
    assert_eq!(map.get(&keys[0]).unwrap(), Some(7), "an empty cache changes no answer");
    assert!(map.is_cached(&keys[0]), "a read after the cache is emptied refills it");
}

/// A registration commits the entry and its id marker as one batch, and
/// the cache is filled only by the write-through after the commit.
#[test]
fn stage_registration_commits_entry_and_marker() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    assert!(!map.is_cached(&key(1)), "nothing is cached before any registration");

    assert_eq!(register(&db, &map, &key(1)), 0);
    assert_eq!(db.get(entry(&key(1))).unwrap().unwrap(), 0u64.to_be_bytes());
    assert!(db.get(marker(0)).unwrap().is_some_and(|value| value.is_empty()), "the id marker exists");
    assert!(map.is_cached(&key(1)), "the write-through after the commit fills the cache");
    assert_eq!(map.get(&key(1)).unwrap(), Some(0));

    assert_eq!(register(&db, &map, &key(2)), 1);
    assert!(db.get(marker(1)).unwrap().is_some(), "the second id is marked too");
    assert_eq!(db.get([VersionNamespaces::CONFLICT_ZONES.counter]).unwrap(), None, "no singleton counter key exists");
}

/// `stage_registration` rides the caller's batch for a given id: the entry and
/// its marker become durable with that batch's commit, and nothing is
/// cached by the map.
#[test]
fn stage_registration_rides_the_callers_batch() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    let mut batch = WriteBatch::default();
    map.stage_registration(&mut BatchDbWriter::new(&mut batch), &key(1), 0).unwrap();
    assert_eq!(map.get(&key(1)).unwrap(), None, "nothing is visible before the batch commits");
    assert_eq!(db.get(marker(0)).unwrap(), None);
    assert!(!map.is_cached(&key(1)), "the map caches nothing on its own");

    commit(&db, batch);
    assert_eq!(map.get(&key(1)).unwrap(), Some(0), "a read serves the committed entry");
    assert!(map.is_cached(&key(1)), "the answering read refills the cache");
    assert!(db.get(marker(0)).unwrap().is_some(), "the marker committed with the batch");
}

/// Clones are one storage: interleaved registrations through an original
/// and two clones hand out strictly increasing ids with no duplicates, and
/// every handed-out id is marked.
#[test]
fn clones_share_the_counter() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    let left = map.clone();
    let right = map.clone();
    // Macro arguments evaluate left to right, so the calls interleave as written.
    let ids = vec![
        register(&db, &map, &key(1)),
        register(&db, &left, &key(2)),
        register(&db, &right, &key(3)),
        register(&db, &left, &key(4)),
        register(&db, &map, &key(5)),
        register(&db, &right, &key(6)),
    ];
    assert_eq!(ids, vec![0, 1, 2, 3, 4, 5], "ids are strictly increasing with no duplicates");
    for &id in &ids {
        assert!(db.get(marker(id)).unwrap().is_some(), "marker of id {id}");
    }
    for (n, &id) in ids.iter().enumerate() {
        assert_eq!(map.get(&key(n as u8 + 1)).unwrap(), Some(id));
    }
}

/// A map opened later over the same database resumes from the persisted
/// markers (the next id is one past the largest marked); an untouched
/// database counts from zero.
#[test]
fn restart_continues_from_persisted_counter() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    {
        let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
        assert_eq!(register(&db, &map, &key(1)), 0, "an empty marker namespace counts from zero");
        assert_eq!(register(&db, &map, &key(2)), 1);
    }
    let reopened = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    assert_eq!(register(&db, &reopened, &key(3)), 2, "a fresh map resumes from the largest marked id");
}

/// A marker put rides its batch, marks an id no entry names, and moves the
/// durable image past it; a marker delete rides its batch the same way.
#[test]
fn id_marker_commits_with_its_batch() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    let mut batch = WriteBatch::default();
    assert_eq!(map.reserve().unwrap(), 0);
    map.stage_id_marker_write(&mut BatchDbWriter::new(&mut batch), 0).unwrap();
    assert_eq!(db.get(marker(0)).unwrap(), None, "nothing is durable before the batch commits");

    commit(&db, batch);
    assert!(db.get(marker(0)).unwrap().is_some_and(|value| value.is_empty()), "the marker committed with the batch");
    assert_eq!(map.get(&key(1)).unwrap(), None, "no entry was written");
    assert_eq!(register(&db, &map, &key(1)), 1, "the next registration continues past the marked id");

    // A map opened later resumes past the marked id, until a batch deletes the marker.
    let mut batch = WriteBatch::default();
    map.stage_id_marker_delete(&mut BatchDbWriter::new(&mut batch), 0).unwrap();
    assert!(db.get(marker(0)).unwrap().is_some(), "nothing is deleted before the batch commits");
    commit(&db, batch);
    assert_eq!(db.get(marker(0)).unwrap(), None, "the marker is gone");
    map.stage_id_marker_delete(&mut BatchDbWriter::new(&mut WriteBatch::default()), 9).unwrap();
}

/// A committed prune deletes the matching entries and their id markers and
/// returns exactly those registrations, while every entry and marker
/// outside the prefix survives.
#[test]
fn stage_prefix_prune_deletes_entries_and_markers() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    assert_eq!(register(&db, &map, &prefixed(0x01, 0x01)), 0);
    assert_eq!(register(&db, &map, &prefixed(0x01, 0x02)), 1);
    assert_eq!(register(&db, &map, &prefixed(0x02, 0x01)), 2);
    assert_eq!(register(&db, &map, &prefixed(0x02, 0x02)), 3);

    let mut batch = WriteBatch::default();
    let pruned = map.stage_prefix_prune(&mut BatchDbWriter::new(&mut batch), &[0x01]).unwrap();
    db.write(batch).unwrap();

    assert_eq!(
        pruned,
        vec![(prefixed(0x01, 0x01).to_vec(), 0), (prefixed(0x01, 0x02).to_vec(), 1)],
        "the prune returns exactly the matching registrations"
    );
    for pruned_key in [&prefixed(0x01, 0x01), &prefixed(0x01, 0x02)] {
        assert_eq!(db.get(entry(pruned_key)).unwrap(), None, "a pruned entry is gone");
    }
    for id in [0u64, 1] {
        assert_eq!(db.get(marker(id)).unwrap(), None, "a pruned id marker is gone");
    }
    for survivor in [&prefixed(0x02, 0x01), &prefixed(0x02, 0x02)] {
        assert!(db.get(entry(survivor)).unwrap().is_some(), "an entry outside the prefix survives");
    }
    for id in [2u64, 3] {
        assert!(db.get(marker(id)).unwrap().is_some(), "a marker outside the prefix survives");
    }
}

/// A prefix no key starts with prunes nothing: the returned vec is empty
/// and every entry and marker is still present after the commit.
#[test]
fn stage_prefix_prune_empty_prefix_returns_nothing() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    assert_eq!(register(&db, &map, &prefixed(0x01, 0x01)), 0);
    assert_eq!(register(&db, &map, &prefixed(0x02, 0x01)), 1);

    let mut batch = WriteBatch::default();
    let pruned = map.stage_prefix_prune(&mut BatchDbWriter::new(&mut batch), &[0x07]).unwrap();
    db.write(batch).unwrap();

    assert!(pruned.is_empty(), "a prefix no key starts with removes nothing");
    for survivor in [&prefixed(0x01, 0x01), &prefixed(0x02, 0x01)] {
        assert!(db.get(entry(survivor)).unwrap().is_some(), "every entry survives");
    }
    for id in [0u64, 1] {
        assert!(db.get(marker(id)).unwrap().is_some(), "every marker survives");
    }
}

/// A committed prune survives a restart: a fresh map resolves a survivor,
/// answers `None` for the pruned key, and resumes one past the largest
/// surviving marker.
#[test]
fn stage_prefix_prune_survives_restart() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    {
        let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
        assert_eq!(register(&db, &map, &prefixed(0x01, 0x01)), 0);
        assert_eq!(register(&db, &map, &prefixed(0x02, 0x01)), 1);
        assert_eq!(register(&db, &map, &prefixed(0x02, 0x02)), 2);
        let mut batch = WriteBatch::default();
        map.stage_prefix_prune(&mut BatchDbWriter::new(&mut batch), &[0x01]).unwrap();
        db.write(batch).unwrap();
    }

    let reopened = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    assert_eq!(reopened.get(&prefixed(0x01, 0x01)).unwrap(), None, "a pruned key resolves to nothing");
    assert_eq!(reopened.get(&prefixed(0x02, 0x01)).unwrap(), Some(1), "a survivor still resolves");
    assert_eq!(register(&db, &reopened, &prefixed(0x03, 0x01)), 3, "the next id is one past the largest surviving marker");
}

/// A cleared cache holds nothing and a later read is still answered from
/// the database.
#[test]
fn clear_entry_cache_drops_cached_entries() {
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let map = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 4);
    let keys = [key(0x11), key(0x21)];
    for k in &keys {
        register(&db, &map, k);
        assert!(map.is_cached(k), "a registration fills the cache");
    }

    map.clear_entry_cache();
    assert!(keys.iter().all(|k| !map.is_cached(k)), "a cleared cache holds nothing");
    assert!(map.get(&keys[0]).unwrap().is_some(), "a read after the clear is answered by the database");
    assert!(map.is_cached(&keys[0]), "the answering read refills the cache");
}
