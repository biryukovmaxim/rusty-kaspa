//! RocksDB-backed store of published UMC tree records.
//!
//! Decode failures carry the key coordinates and a missing key reads as `None`.
//! Publication commits one version as a single atomic batch; neither
//! registration nor id resolution happens here.

use std::marker::PhantomData;
use std::sync::Arc;

use rocksdb::WriteBatch;
use zerocopy::IntoBytes;

use kaspa_consensus_core::KType;
use kaspa_database::prelude::{BatchDbWriter, DB, DbWriter, StoreError, StoreResult, VersionMap};
use kaspa_database::registry::DatabaseStorePrefixes;

use super::super::records::{NodeRecord, NodeRef, Score, VersionMetadata};
use super::keys::{NodeKey, VersionKey};
use super::store_api::{PublishedVersion, UmcTreeStore, UmcTreeStoreReader};
use super::tree_encoding::{ScoreWire, ValueWire, decode_metadata, decode_node, encode_metadata, encode_node};
use crate::model::stores::conflict_zone_coloring::ConflictZoneColoringKey;

/// RocksDB-backed store of published UMC tree records, sharing the database
/// handle and anchor map of the owning consensus stores.
pub struct DbUmcTreeStore<T, S> {
    /// Database handle shared with the owning consensus stores.
    db: Arc<DB>,
    /// Key prefix byte of the node-records namespace.
    pub(crate) node_prefix: u8,
    /// Key prefix byte of the version-metadata namespace.
    pub(crate) version_prefix: u8,
    /// Map this store reads registrations from. Two live images over these
    /// namespaces must never both reserve.
    pub(crate) version_map: VersionMap<ConflictZoneColoringKey>,
    /// Placeholder tying the generic parameters to the store type. Uses a
    /// function pointer so the store owns no `T`/`S`: no drop glue and no
    /// drop-check interaction regardless of the type parameters.
    marker: PhantomData<fn() -> (T, S)>,
}

impl<T, S> DbUmcTreeStore<T, S> {
    /// Store over `db` with the UMC tree's node and version prefixes, reading
    /// registrations from the shared conflict-zone version map `version_map`.
    pub fn new(db: Arc<DB>, version_map: VersionMap<ConflictZoneColoringKey>) -> Self {
        Self {
            db,
            version_map,
            node_prefix: DatabaseStorePrefixes::DagKnightUmcNodes.into(),
            version_prefix: DatabaseStorePrefixes::DagKnightUmcVersions.into(),
            marker: PhantomData,
        }
    }

    /// Reserve the next id off the shared image, in memory only: nothing is durable
    /// until a batch carrying the id commits.
    pub(crate) fn reserve_id(&self) -> StoreResult<u64> {
        self.version_map.reserve()
    }

    /// Put the marker of `version` into `batch`: the batch that carries it
    /// makes the id durable.
    pub(crate) fn stage_id_marker_write(&self, batch: &mut WriteBatch, version: u64) -> StoreResult<()> {
        self.version_map.stage_id_marker_write(&mut BatchDbWriter::new(batch), version)
    }

    /// Delete the marker of `version` into `batch`; an already-absent marker is a no-op.
    pub(crate) fn stage_id_marker_delete(&self, batch: &mut WriteBatch, version: u64) -> StoreResult<()> {
        self.version_map.stage_id_marker_delete(&mut BatchDbWriter::new(batch), version)
    }

    /// Commit `batch`, whoever built it.
    pub(crate) fn write(&self, batch: WriteBatch) -> StoreResult<()> {
        self.db.write(batch).map_err(StoreError::DbError)
    }
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> DbUmcTreeStore<T, S> {
    /// Add the tree version's node records and metadata to `batch`. The
    /// caller commits the batch. A duplicate version ID in this partition
    /// returns `KeyAlreadyExists` without adding writes.
    pub(crate) fn stage_version_write(&self, batch: &mut WriteBatch, k: KType, published: &PublishedVersion<T, S>) -> StoreResult<()> {
        if self.metadata(k, published.version)?.is_some() {
            return Err(StoreError::KeyAlreadyExists(format!("umc version {} (k {k})", published.version)));
        }
        let mut writer = BatchDbWriter::new(batch);
        for (coordinate, record) in published.records.iter() {
            let key = NodeKey::new(self.node_prefix, published.version, k, coordinate.h, coordinate.j);
            writer.put(key, encode_node(record).as_bytes()).map_err(StoreError::DbError)?;
        }
        let vkey = VersionKey::new(self.version_prefix, published.version, k);
        writer.put(vkey, encode_metadata(&published.metadata).as_bytes()).map_err(StoreError::DbError)?;
        Ok(())
    }

    /// Stage deletion of the version's node records and metadata in `batch`.
    /// The node records occupy one key range.
    pub(crate) fn stage_version_delete(&self, batch: &mut WriteBatch, k: KType, version: u64) -> StoreResult<()> {
        debug_assert!(version < u64::MAX, "the exclusive range end must not wrap");
        let first = NodeKey::new(self.node_prefix, version, 0, 0, 0);
        let end = NodeKey::new(self.node_prefix, version + 1, 0, 0, 0);
        batch.delete_range(first.as_bytes(), end.as_bytes());
        BatchDbWriter::new(batch).delete(VersionKey::new(self.version_prefix, version, k)).map_err(StoreError::DbError)
    }
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> UmcTreeStoreReader<T, S> for DbUmcTreeStore<T, S> {
    fn registered_version_id(&self, key: &ConflictZoneColoringKey) -> StoreResult<Option<u64>> {
        self.version_map.get(key)
    }

    fn get_node(&self, k: KType, node: NodeRef) -> StoreResult<Option<NodeRecord<T, S>>> {
        let key = NodeKey::new(self.node_prefix, node.version, k, node.h, node.j);
        let Some(bytes) = self.db.get(key).map_err(StoreError::DbError)? else { return Ok(None) };
        let record = decode_node(&bytes).map_err(|e| {
            StoreError::DataInconsistency(format!(
                "umc node value at (k {k}, h {}, j {}, version {}): {e}",
                node.h, node.j, node.version
            ))
        })?;
        Ok(Some(record))
    }

    fn metadata(&self, k: KType, version: u64) -> StoreResult<Option<VersionMetadata>> {
        let key = VersionKey::new(self.version_prefix, version, k);
        let Some(bytes) = self.db.get(key).map_err(StoreError::DbError)? else { return Ok(None) };
        let metadata = decode_metadata(&bytes)
            .map_err(|e| StoreError::DataInconsistency(format!("umc version metadata at (k {k}, version {version}): {e}")))?;
        Ok(Some(metadata))
    }
}

impl<T: Clone + ValueWire, S: Score + ScoreWire> UmcTreeStore<T, S> for DbUmcTreeStore<T, S> {
    #[cfg(test)]
    fn register_version(&self, key: ConflictZoneColoringKey) -> StoreResult<u64> {
        // Idempotent at the store level: a key that is already registered
        // answers from the map instead of reserving again.
        if let Some(version) = self.version_map.get(&key)? {
            return Ok(version);
        }
        let version = self.version_map.reserve()?;
        let mut batch = WriteBatch::default();
        self.version_map.stage_registration(&mut BatchDbWriter::new(&mut batch), &key, version)?;
        self.db.write(batch)?;
        self.version_map.write_through(&key, version);
        Ok(version)
    }

    #[cfg(test)]
    fn force_allocate_version_id(&self) -> StoreResult<u64> {
        let version = self.version_map.reserve()?;
        let mut batch = WriteBatch::default();
        self.version_map.stage_id_marker_write(&mut BatchDbWriter::new(&mut batch), version)?;
        self.db.write(batch)?;
        Ok(version)
    }

    fn commit_version(&self, k: KType, published: PublishedVersion<T, S>) -> StoreResult<u64> {
        let mut batch = WriteBatch::default();
        self.stage_version_write(&mut batch, k, &published)?;
        self.db.write(batch)?;
        Ok(published.version)
    }
}

#[cfg(test)]
mod tests;
