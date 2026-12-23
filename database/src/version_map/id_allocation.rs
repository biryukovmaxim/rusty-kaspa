//! Version ID reservation and durable markers for a version map.

use std::sync::atomic::Ordering;

use super::VersionMap;
use crate::prelude::{DbKey, DbWriter, StoreError, StoreResult};

/// Value of the counter image before the first reservation reads the database.
pub(super) const UNLOADED: u64 = u64::MAX;

impl<K> VersionMap<K>
where
    K: Clone + std::hash::Hash + Eq + Send + Sync + AsRef<[u8]>,
{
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
}
