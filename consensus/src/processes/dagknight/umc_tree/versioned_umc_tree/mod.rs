//! The UMC tree algorithm: one mutable working tree over any
//! [`UmcTreeStore`].
//!
//! Tree operations follow child references. The versioning module resolves
//! those references and buffers updated nodes for publication.

use std::collections::HashMap;
use std::ops::Range;

use kaspa_consensus_core::KType;

use super::UmcTreeStore;
use super::records::{
    ChildSide::{Left, Right},
    NodeCoordinate, NodeRecord, NodeRef, Score, leaf_range, range_fully_contains, ranges_are_disjoint, split_range,
};
#[cfg(test)]
use super::records::{LeafScore, collect_scores};
use super::segment_tree_interface::SegmentTree;

mod versioning;
mod vote_processing;
pub use versioning::TreeVersionIds;
pub use vote_processing::{Arrival, VoteOutcome};

/// One mutable working tree over any `UmcTreeStore`: copies records on first
/// edit, buffers them, and publishes them as one immutable version.
///
/// Opening a tree reads its version metadata. Node records load on demand.
/// New records are buffered under the output version ID.
pub struct UmcTree<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> {
    /// Store the builder reads published records from and publishes into.
    store: &'a St,
    /// K-partition of every store query this builder issues.
    k: KType,
    /// Version id under which this builder's records will be published.
    version: u64,
    /// Published state this builder extends, or `None` for an initial state.
    inherited_version: Option<u64>,
    /// Copy-on-write buffer of records edited or created by this builder.
    buffer: HashMap<NodeCoordinate, NodeRecord<T, S>>,
    /// Working root; `None` while the tree is empty.
    root: Option<NodeRef>,
    /// Height of the working root.
    root_height: u16,
    /// Number of leaves appended so far, inherited ones included.
    blue_count: u64,
}

/// One reachability probe: the leaf value `leaf` tested for ancestry of the incoming `block`.
pub struct AncestryProbe<'a, T> {
    /// Candidate leaf value.
    pub leaf: &'a T,
    /// Incoming block under test.
    pub block: &'a T,
}

impl<T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> SegmentTree<T, S> for UmcTree<'_, T, S, St> {
    fn append_leaf(&mut self, value: T) {
        let i = self.blue_count;
        if i == 0 {
            self.root = Some(self.create(0, 0, NodeRecord::Leaf { minimum: S::zero(), value }));
            self.root_height = 0;
        } else {
            if i == 1u64 << self.root_height {
                self.grow_root();
            }
            let root = self.root.expect("grown tree has a root");
            self.root = Some(self.insert_leaf(Some(root), self.root_height, 0, i, &value));
        }
        self.blue_count += 1;
    }

    fn leaf_count(&self) -> u64 {
        self.blue_count
    }

    fn minimum_score(&self) -> Option<S> {
        self.minimum_of(self.root)
    }

    fn range_add(&mut self, range: Range<u64>, delta: S) {
        self.root = self.range_add_ref(self.root, &range, delta);
    }

    fn correct_holes(&mut self, holes: &[u64], delta: S) {
        if holes.is_empty() || delta.is_zero() {
            return;
        }
        let mut cursor = 0usize;
        self.root = self.visit_holes(self.root, holes, delta, &mut cursor);
        debug_assert_eq!(cursor, holes.len());
    }

    fn scan_leaves(&self, range: Range<u64>, f: &mut impl FnMut(u64, &T)) {
        self.scan_ref(self.root, &range, f);
    }
}

impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Index of the latest leaf that is a DAG ancestor of `x`, or `None` when no leaf qualifies. Read-only.
    ///
    /// Assumes the caller's blue set is a K-cluster: the ancestors of `x` form a prefix of the leaves with at most `k` holes, each within `2k-1` of the true answer.
    pub fn latest_blue_ancestor(&self, x: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> Option<u64> {
        if self.blue_count == 0 {
            return None;
        }
        let (last_ancestor, first_non_ancestor) = self.ancestor_bounds(x, is_ancestor);
        // A K-cluster can hide later ancestors within the next 2k leaves.
        let end = first_non_ancestor.saturating_add(2 * u64::from(self.k)).min(self.blue_count);
        self.last_ancestor_in(first_non_ancestor..end, x, is_ancestor).or(last_ancestor)
    }

    /// Find the last known ancestor and the first known non-ancestor.
    /// The leaf count serves as the upper bound until a non-ancestor is found.
    fn ancestor_bounds(&self, block: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> (Option<u64>, u64) {
        let mut last_ancestor = None;
        let mut first_non_ancestor = self.blue_count;
        let mut node = self.root.expect("populated tree has a root");
        let is_ancestor_of_block = |leaf: &T| is_ancestor(AncestryProbe { leaf, block });

        while last_ancestor.map_or(0, |index| index + 1) < first_non_ancestor {
            if node.h == 0 {
                if is_ancestor_of_block(&self.leaf_value(node)) {
                    last_ancestor = Some(node.j);
                } else {
                    first_non_ancestor = node.j;
                }
                break;
            }

            let record = self.load(node);
            let (left, right) = Self::children(node, &record);
            let (_, right_range) = split_range(&leaf_range(node.h, node.j));
            let right_start = right_range.start;
            if right_start >= self.blue_count {
                // The right half is empty.
                node = left.expect("populated left child");
                continue;
            }

            // The boundary is the last leaf of the populated left half.
            let boundary_index = right_start - 1;
            let NodeRecord::Internal { boundary, .. } = record else { unreachable!("internal node expected") };
            let boundary_leaf = boundary.as_ref().expect("full left half has a boundary leaf");
            node = if is_ancestor_of_block(boundary_leaf) {
                last_ancestor = Some(boundary_index);
                right
            } else {
                first_non_ancestor = boundary_index;
                left
            }
            .expect("populated child at an inner split");
        }
        (last_ancestor, first_non_ancestor)
    }

    /// Latest ancestor leaf in `range`, or `None` when the range holds none.
    fn last_ancestor_in(&self, range: Range<u64>, x: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> Option<u64> {
        let mut latest = None;
        self.scan_leaves(range, &mut |i, value| {
            if is_ancestor(AncestryProbe { leaf: value, block: x }) {
                latest = Some(i);
            }
        });
        latest
    }

    /// Nonancestor leaf indices inside the `2k-1` positions ending at `end`
    /// (exclusive); at `k == 0` the window is empty and nothing is scanned.
    fn holes_before(&self, end: u64, block: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> Vec<u64> {
        let start = end.saturating_sub((2 * u64::from(self.k)).saturating_sub(1));
        let mut holes = Vec::new();
        self.scan_leaves(start..end, &mut |i, leaf| {
            if !is_ancestor(AncestryProbe { leaf, block }) {
                holes.push(i);
            }
        });
        holes
    }

    /// Return the minimum score, or `None` for an empty subtree.
    fn minimum_of(&self, subtree: Option<NodeRef>) -> Option<S> {
        let node = subtree?;
        match self.load(node) {
            NodeRecord::Leaf { minimum, .. } => Some(minimum),
            NodeRecord::Internal { minimum, .. } => minimum,
        }
    }

    /// Add `delta` to the subtree if present. A zero delta is a no-op.
    fn add(&mut self, subtree: Option<NodeRef>, delta: S) -> Option<NodeRef> {
        let node = subtree?;
        if delta.is_zero() {
            return Some(node);
        }
        Some(self.edit(node, |n| match n {
            NodeRecord::Leaf { minimum, .. } => *minimum = *minimum + delta,
            NodeRecord::Internal { minimum, pending_addition, .. } => {
                *minimum = minimum.map(|m| m + delta);
                *pending_addition = *pending_addition + delta;
            }
        }))
    }

    /// Push earlier votes to the existing children before changing either subtree.
    /// Keep the boundary from the same record so the parent only needs one read.
    fn push_delta(&mut self, parent: NodeRef) -> (Option<NodeRef>, Option<NodeRef>, Option<T>) {
        let record = self.load(parent);
        let (left, right) = Self::children(parent, &record);
        let NodeRecord::Internal { pending_addition, boundary, .. } = record else { unreachable!("internal node expected") };
        if pending_addition.is_zero() {
            return (left, right, boundary);
        }
        (self.add(left, pending_addition), self.add(right, pending_addition), boundary)
    }

    /// Add `delta` to the leaves where `range` overlaps this subtree.
    ///
    /// Returns the subtree root after the update. An old-version node that
    /// changes is copied into the output version, so the returned reference
    /// can differ from the original subtree root. Unchanged subtrees keep their original reference.
    /// An absent subtree returns `None`.
    fn range_add_ref(&mut self, subtree: Option<NodeRef>, range: &Range<u64>, delta: S) -> Option<NodeRef> {
        let node = subtree?;
        let covered = leaf_range(node.h, node.j);
        if range.is_empty() || delta.is_zero() || ranges_are_disjoint(&covered, range) {
            return Some(node);
        }
        if range_fully_contains(range, &covered) {
            return self.add(Some(node), delta);
        }

        let (mut left, mut right, boundary) = self.push_delta(node);
        let (left_range, right_range) = split_range(&covered);
        if !ranges_are_disjoint(&left_range, range) {
            left = self.range_add_ref(left, range, delta);
        }
        if !ranges_are_disjoint(&right_range, range) {
            right = self.range_add_ref(right, range, delta);
        }
        Some(self.replace_children(node.h, node.j, left, right, boundary))
    }

    /// Apply `delta` at the sorted hole indices, advancing `cursor` as each is visited.
    fn visit_holes(&mut self, subtree: Option<NodeRef>, holes: &[u64], delta: S, cursor: &mut usize) -> Option<NodeRef> {
        let node = subtree?;
        let Some(&hole) = holes.get(*cursor) else {
            return Some(node);
        };
        let covered = leaf_range(node.h, node.j);
        if hole >= covered.end {
            return Some(node);
        }
        debug_assert!(covered.contains(&hole));
        if node.h == 0 {
            *cursor += 1;
            return self.add(Some(node), delta);
        }

        let (mut left, mut right, boundary) = self.push_delta(node);
        let (left_range, right_range) = split_range(&covered);
        if left_range.contains(&hole) {
            left = self.visit_holes(left, holes, delta, cursor);
        }
        if holes.get(*cursor).is_some_and(|next| right_range.contains(next)) {
            right = self.visit_holes(right, holes, delta, cursor);
        }
        Some(self.replace_children(node.h, node.j, left, right, boundary))
    }

    /// Visit the leaves in `range` from left to right, leaving pending additions in place.
    fn scan_ref(&self, subtree: Option<NodeRef>, range: &Range<u64>, f: &mut impl FnMut(u64, &T)) {
        let Some(node) = subtree else {
            return;
        };
        let covered = leaf_range(node.h, node.j);
        if range.is_empty() || ranges_are_disjoint(&covered, range) {
            return;
        }
        if node.h == 0 {
            f(node.j, &self.leaf_value(node));
            return;
        }
        let (left, right) = Self::children(node, &self.load(node));
        let (left_range, right_range) = split_range(&covered);
        if !ranges_are_disjoint(&left_range, range) {
            self.scan_ref(left, range, f);
        }
        if !ranges_are_disjoint(&right_range, range) {
            self.scan_ref(right, range, f);
        }
    }

    /// Return the value of the rightmost populated leaf.
    fn rightmost_value(&self, mut node: NodeRef) -> T {
        while node.h > 0 {
            let (left, right) = Self::children(node, &self.load(node));
            node = right.or(left).expect("internal node has a child");
        }
        self.leaf_value(node)
    }

    /// Migration to a bigger tree: wrap the full old root as the left child of a fresh root one level higher.
    ///
    /// The fresh root carries no pending addition, so the tags held below it
    /// cannot reach leaves populated after the migration.
    fn grow_root(&mut self) {
        let old = self.root.expect("full tree has a root");
        let boundary = self.rightmost_value(old);
        self.root_height += 1;
        self.root = Some(self.replace_children(self.root_height, 0, Some(old), None, Some(boundary)));
    }

    /// Insert leaf `i` (value `value`) under the node at `(h, j)`, creating the
    /// absent internals along the path; the boundary is set exactly when `i`
    /// lands at the left half's last position.
    fn insert_leaf(&mut self, existing_node: Option<NodeRef>, h: u16, j: u64, i: u64, value: &T) -> NodeRef {
        let covered = leaf_range(h, j);
        debug_assert!(covered.contains(&i));
        if h == 0 {
            debug_assert!(existing_node.is_none());
            return self.create(0, j, NodeRecord::Leaf { minimum: S::zero(), value: value.clone() });
        }
        let (mut left, mut right, mut boundary) = match existing_node {
            Some(node) => self.push_delta(node),
            None => (None, None, None),
        };
        let (left_range, _) = split_range(&covered);
        let (side, child) = if left_range.contains(&i) { (Left, &mut left) } else { (Right, &mut right) };
        *child = Some(self.insert_leaf(*child, h - 1, side.position(j), i, value));
        if i == left_range.end - 1 {
            boundary = Some(value.clone());
        }
        self.replace_children(h, j, left, right, boundary)
    }
}

#[cfg(test)]
impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Version id under which this builder's records will be published.
    /// Test scaffolding: callers chose the id before opening the builder.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Number of leaves appended so far, inherited ones included.
    /// Test scaffolding: production reads the blue count from a published state's metadata.
    pub fn blue_count(&self) -> u64 {
        self.blue_count
    }

    /// Materialize all leaf scores without editing records; costs O(n).
    /// Test scaffolding: production reads leaf scores of a published state through the store.
    pub fn scores(&self) -> Vec<LeafScore<T, S>> {
        collect_scores(self.root, |node| Ok(self.load(node))).expect("loads inside one builder are infallible")
    }
}

#[cfg(test)]
mod tests;
