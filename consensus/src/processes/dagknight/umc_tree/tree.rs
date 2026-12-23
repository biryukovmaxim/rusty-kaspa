//! The UMC tree algorithm: one mutable working tree over any
//! [`UmcTreeStore`].
//!
//! The builder copies records on first edit (path copying), buffers them keyed
//! by coordinate, and publishes them as one immutable version. Child references
//! select exact records; updating one branch cannot alter another.

use std::collections::HashMap;

use kaspa_consensus_core::KType;

use super::api::UmcTreeStore;
#[cfg(test)]
use super::records::{LeafScore, collect_scores};
use super::records::{NodeCoordinate, NodeRecord, NodeRef, Score, bounds, child_of, min_opt, split_index};
use super::segment_tree::SegmentTree;

mod versioning;
pub use versioning::TreeVersionIds;

/// One mutable working tree over any `UmcTreeStore`: copies records on first
/// edit, buffers them, and publishes them as one immutable version.
///
/// Reads through published records go to the store lazily; opening a tree loads its
/// version metadata. Publishing consumes the builder. The version id is the one passed
/// at `open`, so every record and reference the builder buffers already
/// carries the real published id.
pub struct UmcTree<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> {
    /// Store the builder reads published records from and publishes into.
    store: &'a St,
    /// K-partition of every store query this builder issues.
    k: KType,
    /// Version id under which this builder's records will be published.
    version: u64,
    /// Published state this builder extends, or `None` for an initial state.
    anchor_version: Option<u64>,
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

    fn range_add(&mut self, a: u64, b: u64, delta: S) {
        self.root = self.range_add_ref(self.root, a, b, delta);
    }

    fn correct_holes(&mut self, holes: &[u64], delta: S) {
        if holes.is_empty() || delta.is_zero() {
            return;
        }
        let mut cursor = 0usize;
        self.root = self.visit_holes(self.root, holes, delta, &mut cursor);
        debug_assert_eq!(cursor, holes.len());
    }

    fn scan_leaves(&self, a: u64, b: u64, f: &mut impl FnMut(u64, &T)) {
        self.scan_ref(self.root, a, b, f);
    }
}

impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Number of leaves appended so far, inherited ones included.
    /// Test scaffolding: production reads the blue count from a published state's metadata.
    #[cfg(test)]
    pub fn blue_count(&self) -> u64 {
        self.blue_count
    }

    /// Materialize all leaf scores without editing records; costs O(n).
    /// Test scaffolding: production reads leaf scores of a published state through the store.
    #[cfg(test)]
    pub fn scores(&self) -> Vec<LeafScore<T, S>> {
        collect_scores(self.root, |r| Ok(self.load(r))).expect("loads inside one builder are infallible")
    }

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
        self.last_ancestor_in(first_non_ancestor, end, x, is_ancestor).or(last_ancestor)
    }

    /// Find the last known ancestor and the first known non-ancestor.
    /// The leaf count serves as the upper bound until a non-ancestor is found.
    fn ancestor_bounds(&self, block: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> (Option<u64>, u64) {
        let mut last_ancestor = None;
        let mut first_non_ancestor = self.blue_count;
        let mut node = self.root.expect("populated tree has a root");
        let is_ancestor_of_block = |leaf: &T| is_ancestor(AncestryProbe { leaf, block });

        while last_ancestor.map_or(0, |index| index + 1) < first_non_ancestor {
            let (boundary, left_version, right_version) = match self.load(node) {
                NodeRecord::Leaf { value, .. } if node.h == 0 => {
                    if is_ancestor_of_block(&value) {
                        last_ancestor = Some(node.j);
                    } else {
                        first_non_ancestor = node.j;
                    }
                    break;
                }
                NodeRecord::Internal { boundary, left_version, right_version, .. } if node.h > 0 => {
                    (boundary, left_version, right_version)
                }
                _ => unreachable!("record type must match its node coordinate"),
            };

            let right_start = split_index(node.h, node.j);
            if right_start >= self.blue_count {
                // The right half is empty.
                node = child_of(node, left_version, 0).expect("populated left child");
                continue;
            }

            // The boundary is the last leaf of the populated left half.
            let boundary_index = right_start - 1;
            let boundary_leaf = boundary.as_ref().expect("full left half has a boundary leaf");
            let (child_version, side) = if is_ancestor_of_block(boundary_leaf) {
                last_ancestor = Some(boundary_index);
                (right_version, 1)
            } else {
                first_non_ancestor = boundary_index;
                (left_version, 0)
            };
            node = child_of(node, child_version, side).expect("populated child at an inner split");
        }
        (last_ancestor, first_non_ancestor)
    }

    /// Latest ancestor leaf in `[a, b)`, or `None` when the range holds none.
    fn last_ancestor_in(&self, a: u64, b: u64, x: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> Option<u64> {
        let mut latest = None;
        self.scan_leaves(a, b, &mut |i, value| {
            if is_ancestor(AncestryProbe { leaf: value, block: x }) {
                latest = Some(i);
            }
        });
        latest
    }

    /// Nonancestor leaf indices inside the `2k-1` positions ending at `end`
    /// (exclusive); at `k == 0` the window is empty and nothing is scanned.
    pub(super) fn holes_before(&self, end: u64, block: &T, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) -> Vec<u64> {
        let start = end.saturating_sub((2 * u64::from(self.k)).saturating_sub(1));
        let mut holes = Vec::new();
        self.scan_leaves(start, end, &mut |i, leaf| {
            if !is_ancestor(AncestryProbe { leaf, block }) {
                holes.push(i);
            }
        });
        holes
    }

    /// Minimum of the subtree at `r`; `None` when it has no leaves.
    fn minimum_of(&self, r: Option<NodeRef>) -> Option<S> {
        match r {
            None => None,
            Some(r) => match self.load(r) {
                NodeRecord::Leaf { minimum, .. } => Some(minimum),
                NodeRecord::Internal { minimum, .. } => minimum,
            },
        }
    }

    /// Add `delta` to the subtree at `r` if present; a zero delta is a no-op.
    fn add(&mut self, r: Option<NodeRef>, delta: S) -> Option<NodeRef> {
        let r = r?;
        if delta.is_zero() {
            return Some(r);
        }
        Some(self.edit(r, |n| match n {
            NodeRecord::Leaf { minimum, .. } => *minimum = *minimum + delta,
            NodeRecord::Internal { minimum, pending_addition, .. } => {
                *minimum = minimum.map(|m| m + delta);
                *pending_addition = *pending_addition + delta;
            }
        }))
    }

    /// Move an internal node's pending addition into its existing children; absent children stay absent.
    fn push_delta(&mut self, r: NodeRef) -> NodeRef {
        if r.h == 0 {
            return r;
        }
        let (delta, lv, rv) = match self.load(r) {
            NodeRecord::Internal { pending_addition, left_version, right_version, .. } => {
                (pending_addition, left_version, right_version)
            }
            _ => unreachable!("internal node expected"),
        };
        if delta.is_zero() {
            return r;
        }
        // Later leaves must not inherit votes from events before their insertion.
        let left = self.add(child_of(r, lv, 0), delta).map(|c| c.version);
        let right = self.add(child_of(r, rv, 1), delta).map(|c| c.version);
        self.edit(r, move |n| {
            let NodeRecord::Internal { pending_addition, left_version, right_version, .. } = n else {
                unreachable!("internal node expected")
            };
            *pending_addition = S::zero();
            *left_version = left;
            *right_version = right;
        })
    }

    /// Recompute an internal node's minimum from its children; requires a zero pending addition.
    fn pull(&mut self, r: NodeRef) -> NodeRef {
        let (lv, rv) = match self.load(r) {
            NodeRecord::Internal { pending_addition, left_version, right_version, .. } => {
                debug_assert!(pending_addition.is_zero());
                (left_version, right_version)
            }
            _ => unreachable!("internal node expected"),
        };
        let minimum = min_opt(self.minimum_of(child_of(r, lv, 0)), self.minimum_of(child_of(r, rv, 1)));
        self.edit(r, move |n| {
            let NodeRecord::Internal { minimum: m, .. } = n else { unreachable!("internal node expected") };
            *m = minimum;
        })
    }

    /// Recursive range addition of `delta` over `[a, b)` into the subtree at
    /// `r`. Returns the updated subtree ref, or `None` when the subtree is absent.
    fn range_add_ref(&mut self, r: Option<NodeRef>, a: u64, b: u64, delta: S) -> Option<NodeRef> {
        let r = r?;
        if a == b || delta.is_zero() {
            return Some(r);
        }
        let (lo, hi) = bounds(r);
        if b <= lo || hi <= a {
            return Some(r);
        }
        if a <= lo && hi <= b {
            return self.add(Some(r), delta);
        }
        let r = self.push_delta(r);
        let (lv, rv) = match self.load(r) {
            NodeRecord::Internal { left_version, right_version, .. } => (left_version, right_version),
            _ => unreachable!("internal node expected"),
        };
        let left = self.range_add_ref(child_of(r, lv, 0), a, b, delta);
        let right = self.range_add_ref(child_of(r, rv, 1), a, b, delta);
        let r = self.edit(r, move |n| {
            let NodeRecord::Internal { left_version, right_version, .. } = n else { unreachable!("internal node expected") };
            *left_version = left.map(|c| c.version);
            *right_version = right.map(|c| c.version);
        });
        Some(self.pull(r))
    }

    /// Recursive hole correction: add `delta` at each leaf of `holes` (sorted,
    /// duplicate-free) through one shared traversal. The shared `cursor`
    /// advances as holes are consumed; a subtree starting past the current hole
    /// is returned untouched.
    fn visit_holes(&mut self, r: Option<NodeRef>, holes: &[u64], delta: S, cursor: &mut usize) -> Option<NodeRef> {
        let r = r?;
        if *cursor == holes.len() {
            return Some(r);
        }
        let (lo, hi) = bounds(r);
        if holes[*cursor] >= hi {
            return Some(r);
        }
        debug_assert!(holes[*cursor] >= lo);
        if r.h == 0 {
            *cursor += 1;
            return self.add(Some(r), delta);
        }
        let r = self.push_delta(r);
        let (lv, rv) = match self.load(r) {
            NodeRecord::Internal { left_version, right_version, .. } => (left_version, right_version),
            _ => unreachable!("internal node expected"),
        };
        let left = self.visit_holes(child_of(r, lv, 0), holes, delta, cursor);
        let right = self.visit_holes(child_of(r, rv, 1), holes, delta, cursor);
        let r = self.edit(r, move |n| {
            let NodeRecord::Internal { left_version, right_version, .. } = n else { unreachable!("internal node expected") };
            *left_version = left.map(|c| c.version);
            *right_version = right.map(|c| c.version);
        });
        Some(self.pull(r))
    }

    /// Read-only hash traversal of the subtree at `r` restricted to `[a, b)`:
    /// visits `(leaf index, value)` pairs left to right without pushing lazy
    /// additions.
    fn scan_ref(&self, r: Option<NodeRef>, a: u64, b: u64, f: &mut impl FnMut(u64, &T)) {
        let r = match r {
            Some(r) if a < b => r,
            _ => return,
        };
        let (lo, hi) = bounds(r);
        if b <= lo || hi <= a {
            return;
        }
        match self.load(r) {
            // Hash-only traversal ignores lazy additions and never pushes.
            NodeRecord::Leaf { value, .. } => f(r.j, &value),
            NodeRecord::Internal { left_version, right_version, .. } => {
                self.scan_ref(child_of(r, left_version, 0), a, b, f);
                self.scan_ref(child_of(r, right_version, 1), a, b, f);
            }
        }
    }

    /// Value at the rightmost populated leaf of the subtree at `r`, owned.
    fn rightmost_value(&self, mut r: NodeRef) -> T {
        loop {
            if r.h == 0 {
                return match self.load(r) {
                    NodeRecord::Leaf { value, .. } => value,
                    NodeRecord::Internal { .. } => unreachable!("leaf expected"),
                };
            }
            let next = match self.load(r) {
                NodeRecord::Internal { left_version, right_version, .. } => {
                    child_of(r, right_version, 1).or_else(|| child_of(r, left_version, 0))
                }
                _ => unreachable!("internal node expected"),
            };
            r = next.expect("internal node has a child");
        }
    }

    /// Migration to a bigger tree: wrap the full old root as the left child of a fresh root one level higher.
    ///
    /// The fresh root carries no pending addition, so the tags held below it
    /// cannot reach leaves populated after the migration.
    fn grow_root(&mut self) {
        let old = self.root.expect("full tree has a root");
        let boundary = self.rightmost_value(old);
        let minimum = self.minimum_of(Some(old));
        self.root_height += 1;
        self.root = Some(self.create(
            self.root_height,
            0,
            NodeRecord::Internal {
                minimum,
                pending_addition: S::zero(),
                boundary: Some(boundary),
                left_version: Some(old.version),
                right_version: None,
            },
        ));
    }

    /// Insert leaf `i` (value `value`) under the node at `(h, j)`, creating the
    /// absent internals along the path; the boundary is set exactly when `i`
    /// lands at the left half's last position.
    fn insert_leaf(&mut self, r: Option<NodeRef>, h: u16, j: u64, i: u64, value: &T) -> NodeRef {
        debug_assert!((j << h) <= i && i < (j + 1) << h);
        if h == 0 {
            debug_assert!(r.is_none());
            return self.create(0, j, NodeRecord::Leaf { minimum: S::zero(), value: value.clone() });
        }
        let r = match r {
            Some(r) => r,
            None => self.create(
                h,
                j,
                NodeRecord::Internal {
                    minimum: None,
                    pending_addition: S::zero(),
                    boundary: None,
                    left_version: None,
                    right_version: None,
                },
            ),
        };
        // Push into existing children BEFORE creating the missing child.
        let r = self.push_delta(r);
        let split = split_index(h, j);
        let (lv, rv) = match self.load(r) {
            NodeRecord::Internal { left_version, right_version, .. } => (left_version, right_version),
            _ => unreachable!("internal node expected"),
        };
        let (left_side, child) = if i < split {
            (true, self.insert_leaf(child_of(r, lv, 0), h - 1, 2 * j, i, value))
        } else {
            (false, self.insert_leaf(child_of(r, rv, 1), h - 1, 2 * j + 1, i, value))
        };
        let is_boundary = i == split - 1;
        let child_version = child.version;
        let r = self.edit(r, move |n| {
            let NodeRecord::Internal { boundary, left_version, right_version, .. } = n else { unreachable!("internal node expected") };
            if left_side {
                *left_version = Some(child_version);
            } else {
                *right_version = Some(child_version);
            }
            if is_boundary {
                *boundary = Some(value.clone());
            }
        });
        self.pull(r)
    }
}

#[cfg(test)]
impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Version id under which this builder's records will be published.
    /// Test scaffolding: callers chose the id before opening the builder.
    pub fn version(&self) -> u64 {
        self.version
    }
}

#[cfg(test)]
mod tests;
