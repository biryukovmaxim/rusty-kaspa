//! UMC tree records, node coordinates, and traversal helpers.

use std::ops::{Neg, Range};

use num_traits::Zero;

#[cfg(test)]
use kaspa_database::prelude::StoreResult;

/// Score arithmetic of the tree: ordered, signed quantities supporting `+` and negation around a zero.
pub trait Score: Copy + Ord + Zero + Neg<Output = Self> {}

impl<T> Score for T where T: Copy + Ord + Zero + Neg<Output = Self> {}

/// Tree coordinate: level `h` and position `j`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct NodeCoordinate {
    /// Level above the leaves; `h == 0` is a leaf.
    pub h: u16,
    /// Position within the level; a node covers the leaf range `[j << h, (j+1) << h)`.
    pub j: u64,
}

/// Immutable handle to one node record: the version selects it, `h` and `j` give its geometry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NodeRef {
    /// Version whose publish wrote the referenced record.
    pub version: u64,
    /// Level above the leaves; `h == 0` is a leaf.
    pub h: u16,
    /// Position within the level.
    pub j: u64,
}

/// One blue leaf with its fully-resolved score.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LeafScore<T, S> {
    /// Leaf value (the block hash at the Dagknight instantiation).
    pub value: T,
    /// Effective score including pending additions held on strict ancestors.
    pub score: S,
}

/// One tree node. Internal records hold child versions only; geometry supplies child coordinates.
#[derive(Clone, Debug, PartialEq)]
pub enum NodeRecord<T, S> {
    Leaf {
        /// Minimum (and only) score of the leaf.
        minimum: S,
        /// Leaf value.
        value: T,
    },
    Internal {
        /// `None` while no leaf exists below this node (+infinity).
        minimum: Option<S>,
        /// Lazy addition owed to the whole subtree; pushed to children before they split.
        pending_addition: S,
        /// Value at the last position of the left half; `None` until that position arrives.
        boundary: Option<T>,
        /// Version of the left child at `(h-1, 2j)`, or `None` while absent.
        left_version: Option<u64>,
        /// Version of the right child at `(h-1, 2j+1)`, or `None` while absent.
        right_version: Option<u64>,
    },
}

/// Published-state metadata, one per version.
#[derive(Clone, Debug, PartialEq)]
pub struct VersionMetadata {
    /// Version this state extends, or `None` for an initial state.
    pub inherited_version: Option<u64>,
    /// Version of the root record, or `None` for an empty state.
    pub root_version: Option<u64>,
    /// Height of the root; `0` while the tree has at most one leaf.
    pub root_height: u16,
    /// Number of leaves, inherited ones included.
    pub blue_count: u64,
}

/// Half-open range of leaf indices covered by a node at this height and position.
#[inline]
pub(super) fn leaf_range(height: u16, position: u64) -> Range<u64> {
    (position << height)..((position + 1) << height)
}

/// Half-open ranges that only touch at a boundary are disjoint.
#[inline]
pub(super) fn ranges_are_disjoint(first: &Range<u64>, second: &Range<u64>) -> bool {
    first.end <= second.start || second.end <= first.start
}

/// Returns whether the outer range contains the entire inner range.
#[inline]
pub(super) fn range_fully_contains(outer: &Range<u64>, inner: &Range<u64>) -> bool {
    outer.start <= inner.start && inner.end <= outer.end
}

/// Split an internal node's leaf range into its left and right child ranges.
#[inline]
pub(super) fn split_range(range: &Range<u64>) -> (Range<u64>, Range<u64>) {
    debug_assert!(range.end - range.start > 1, "cannot split a leaf range");
    let midpoint = range.start.midpoint(range.end);
    (range.start..midpoint, midpoint..range.end)
}

#[derive(Clone, Copy)]
pub(super) enum ChildSide {
    Left,
    Right,
}

impl ChildSide {
    pub(super) fn position(self, parent_position: u64) -> u64 {
        match self {
            Self::Left => 2 * parent_position,
            Self::Right => 2 * parent_position + 1,
        }
    }
}

/// Return the requested child of an internal node, or `None` if absent.
#[inline]
pub(super) fn child_of(parent: NodeRef, version: Option<u64>, side: ChildSide) -> Option<NodeRef> {
    version.map(|version| NodeRef { version, h: parent.h - 1, j: side.position(parent.j) })
}

/// Minimum of two optional scores, where `None` is +infinity.
#[inline]
pub(crate) fn min_opt<S: Score>(a: Option<S>, b: Option<S>) -> Option<S> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(a), Some(b)) => Some(a.min(b)),
    }
}

/// Materialize leaf scores plus pending additions held on strict ancestors.
///
/// Walks the published tree rooted at `root` in leaf order, carrying each internal
/// node's pending addition down to its leaves. An absent root yields an empty vector.
/// `load` supplies an owned record per reference; a missing or failing load aborts
/// the walk with its error.
#[cfg(test)]
pub fn collect_scores<T: Clone, S: Score>(
    root: Option<NodeRef>,
    mut load: impl FnMut(NodeRef) -> StoreResult<NodeRecord<T, S>>,
) -> StoreResult<Vec<LeafScore<T, S>>> {
    /// Recursive worker carrying the accumulated pending addition `carry`.
    fn visit<T: Clone, S: Score>(
        load: &mut impl FnMut(NodeRef) -> StoreResult<NodeRecord<T, S>>,
        subtree: Option<NodeRef>,
        carry: S,
        out: &mut Vec<LeafScore<T, S>>,
    ) -> StoreResult<()> {
        let Some(node) = subtree else { return Ok(()) };
        match load(node)? {
            NodeRecord::Leaf { minimum, value } => out.push(LeafScore { value, score: minimum + carry }),
            NodeRecord::Internal { pending_addition, left_version, right_version, .. } => {
                let carry = carry + pending_addition;
                visit(load, child_of(node, left_version, ChildSide::Left), carry, out)?;
                visit(load, child_of(node, right_version, ChildSide::Right), carry, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(&mut load, root, S::zero(), &mut out)?;
    Ok(out)
}
