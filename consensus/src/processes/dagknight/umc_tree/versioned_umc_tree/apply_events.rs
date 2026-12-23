//! Applies work-weighted votes to a working tree. The tree provides leaf
//! order, ancestry lookups, and score updates.

use super::super::{Score, SegmentTree, UmcTreeStore};
use super::{AncestryProbe, UmcTree};

/// One supplied block arrival: the block itself, its color, and the work-weighted
/// vote it contributes to every blue ancestor's score.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Arrival<T, S> {
    /// The arriving block; a blue arrival appends it as the new leaf value.
    pub block: T,
    /// Supplied color: blue arrivals append a leaf and vote positively, red ones only vote.
    pub blue: bool,
    /// Weight added to (blue) or subtracted from (red) the score of each existing ancestor leaf.
    pub work: S,
}

/// Result of applying a run of arrivals: whether the final state passes the
/// UMC test at the applied `deficit`, and the root minimum the test rests on.
pub struct VoteOutcome<S> {
    /// Whether the state after the run passes the UMC test at `deficit`.
    pub accepted: bool,
    /// Root minimum of the state after the run, or `None` when it has no leaves.
    pub minimum: Option<S>,
}

impl<'a, T: Clone, S: Score, St: UmcTreeStore<T, S> + ?Sized> UmcTree<'a, T, S, St> {
    /// Apply a run of arrivals in order and return the final state's
    /// [`VoteOutcome`]: its qualification at `deficit` and the root minimum
    /// the test rests on.
    ///
    /// The run must be topologically ordered: each block already queryable
    /// through `is_ancestor` when it is applied.
    pub fn apply_events(
        &mut self,
        events: impl IntoIterator<Item = Arrival<T, S>>,
        deficit: S,
        is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool,
    ) -> VoteOutcome<S> {
        for arrival in events {
            self.apply_vote(arrival, is_ancestor);
        }
        let minimum = self.minimum_score();
        VoteOutcome { accepted: Self::meets_deficit(minimum, deficit), minimum }
    }

    /// Apply one supplied arrival: a blue arrival adds its work to every existing
    /// leaf and appends its own leaf at score zero; a red one subtracts its work
    /// from the leaves up to its latest blue ancestor; a red with no blue
    /// ancestor changes nothing.
    ///
    /// The blue set, the arrival included, must stay a K-cluster, and arrivals
    /// must come in topological order. Probes `is_ancestor` O(k + log n) times.
    pub fn apply_vote(&mut self, arrival: Arrival<T, S>, is_ancestor: &impl Fn(AncestryProbe<'_, T>) -> bool) {
        if arrival.blue {
            let n = self.leaf_count();
            let holes = self.holes_before(n, &arrival.block, is_ancestor);
            self.range_add(0..n, arrival.work);
            self.correct_holes(&holes, -arrival.work);
            self.append_leaf(arrival.block);
        } else if let Some(p) = self.latest_blue_ancestor(&arrival.block, is_ancestor) {
            // A red votes against exactly its blue ancestors: subtract its
            // work from the prefix through `p`, then re-credit the
            // non-ancestor holes scanned strictly below it (`p` itself is
            // an ancestor, so it stays penalized).
            let holes = self.holes_before(p, &arrival.block, is_ancestor);
            self.range_add(0..p + 1, -arrival.work);
            self.correct_holes(&holes, arrival.work);
        }
    }

    /// Whether the working state passes the UMC test at `deficit`: the root
    /// minimum is at least `-deficit`; a tree with no leaves qualifies vacuously.
    pub fn qualifies(&self, deficit: S) -> bool {
        Self::meets_deficit(self.minimum_score(), deficit)
    }

    /// The UMC test at `deficit` over an already-read root minimum.
    fn meets_deficit(minimum: Option<S>, deficit: S) -> bool {
        minimum.is_none_or(|m| m >= -deficit)
    }
}
