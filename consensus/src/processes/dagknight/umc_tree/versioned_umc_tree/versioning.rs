//! Opens and publishes working trees and handles copy-on-write record access.

use std::collections::HashMap;

use kaspa_consensus_core::KType;
use kaspa_database::prelude::StoreResult;

use super::super::records::{ChildSide, child_of, min_opt};
use super::UmcTree;
use crate::processes::dagknight::umc_tree::{
    NodeCoordinate, NodeRecord, NodeRef, PublishedVersion, Score, UmcTreeStore, VersionMetadata,
};

/// The version a UMC tree reads from and the version it writes.
pub struct TreeVersionIds {
    /// Existing version to inherit, or None to start with an empty tree.
    pub inherited_version: Option<u64>,
    /// Version ID to assign to this tree's new records.
    pub output_version: u64,
}

impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Open a builder over `store` in partition `k`: from scratch, or
    /// extending the published state named by `versions.inherited_version`, publishing at
    /// `versions.output_version`.
    ///
    /// Panics when `versions.inherited_version` names no published state of partition `k`
    /// (the builder expects inherited version metadata to exist) or when the backing store
    /// read fails.
    pub(crate) fn open(store: &'a St, k: KType, versions: TreeVersionIds) -> Self {
        let metadata = versions.inherited_version.map(|version| {
            store.metadata(k, version).expect("inherited version metadata read failed").expect("unknown inherited version")
        });
        let (root_height, blue_count, root) = match &metadata {
            None => (0, 0, None),
            Some(m) => (m.root_height, m.blue_count, m.root_version.map(|v| NodeRef { version: v, h: m.root_height, j: 0 })),
        };
        UmcTree {
            store,
            k,
            version: versions.output_version,
            inherited_version: versions.inherited_version,
            buffer: HashMap::new(),
            root,
            root_height,
            blue_count,
        }
    }

    /// Freeze the buffered records into the version to publish and close the
    /// builder. The caller publishes the result at the id passed at `open`.
    pub fn into_published_version(mut self) -> PublishedVersion<T, S> {
        let metadata = VersionMetadata {
            inherited_version: self.inherited_version,
            root_version: self.root.map(|root| root.version),
            root_height: self.root_height,
            blue_count: self.blue_count,
        };
        PublishedVersion { version: self.version, metadata, records: std::mem::take(&mut self.buffer) }
    }

    /// Publish the buffered records, close the builder, and return the version id,
    /// the one passed at `open`. Fails with `KeyAlreadyExists` when that id
    /// already names a published state of this `k`; no new state is exposed
    /// either way.
    pub fn publish(self) -> StoreResult<u64> {
        let k = self.k;
        self.store.commit_version(k, self.into_published_version())
    }

    pub(super) fn leaf_value(&self, node: NodeRef) -> T {
        let NodeRecord::Leaf { value, .. } = self.load(node) else { unreachable!("leaf expected") };
        value
    }

    /// Resolve both child references from a single parent record.
    pub(super) fn children(parent: NodeRef, record: &NodeRecord<T, S>) -> (Option<NodeRef>, Option<NodeRef>) {
        let NodeRecord::Internal { left_version, right_version, .. } = record else { unreachable!("internal node expected") };
        (child_of(parent, *left_version, ChildSide::Left), child_of(parent, *right_version, ChildSide::Right))
    }

    /// Save the parent with the updated children and their minimum. Any pending
    /// addition must already have been propagated to the children.
    pub(super) fn replace_children(
        &mut self,
        h: u16,
        j: u64,
        left: Option<NodeRef>,
        right: Option<NodeRef>,
        boundary: Option<T>,
    ) -> NodeRef {
        let record = NodeRecord::Internal {
            minimum: min_opt(self.minimum_of(left), self.minimum_of(right)),
            pending_addition: S::zero(),
            boundary,
            left_version: left.map(|child| child.version),
            right_version: right.map(|child| child.version),
        };
        self.write_node(h, j, record)
    }

    /// Record at `node`, owned: buffered ones clone out, published ones come from
    /// the store. Panics on a missing record (an internal invariant).
    pub(super) fn load(&self, node: NodeRef) -> NodeRecord<T, S> {
        if node.version == self.version {
            self.buffer.get(&NodeCoordinate { h: node.h, j: node.j }).expect("buffered record").clone()
        } else {
            self.store.get_node(self.k, node).expect("published record read failed").expect("published record")
        }
    }

    /// Copy-on-write edit: clone the record into the working buffer, apply `f`, return the fresh ref.
    pub(super) fn edit(&mut self, node: NodeRef, f: impl FnOnce(&mut NodeRecord<T, S>)) -> NodeRef {
        let mut record = self.load(node);
        f(&mut record);
        self.write_node(node.h, node.j, record)
    }

    /// Buffer a fresh record at a coordinate absent from the working tree.
    pub(super) fn create(&mut self, h: u16, j: u64, record: NodeRecord<T, S>) -> NodeRef {
        debug_assert!(!self.buffer.contains_key(&NodeCoordinate { h, j }), "coordinate already created");
        self.write_node(h, j, record)
    }

    fn write_node(&mut self, h: u16, j: u64, record: NodeRecord<T, S>) -> NodeRef {
        let node = NodeRef { version: self.version, h, j };
        self.buffer.insert(NodeCoordinate { h, j }, record);
        node
    }
}
