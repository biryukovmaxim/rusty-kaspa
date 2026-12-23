use std::ops::Range;

use super::records::Score;

/// Operations on the working segment tree used by the UMC voter.
pub trait SegmentTree<T, S: Score> {
    /// Append a leaf at the next index with a score of zero.
    fn append_leaf(&mut self, value: T);

    /// Return the number of populated leaves.
    fn leaf_count(&self) -> u64;

    /// Return the minimum leaf score, or None when the tree is empty.
    fn minimum_score(&self) -> Option<S>;

    /// Add the delta to the scores in the half-open `range`.
    fn range_add(&mut self, range: Range<u64>, delta: S);

    /// Add the delta at each listed index, in one traversal.
    /// Indices must be sorted and duplicate-free.
    fn correct_holes(&mut self, holes: &[u64], delta: S);

    /// Visit leaf indices and values in the half-open `range`, from left to right.
    fn scan_leaves(&self, range: Range<u64>, f: &mut impl FnMut(u64, &T));
}
