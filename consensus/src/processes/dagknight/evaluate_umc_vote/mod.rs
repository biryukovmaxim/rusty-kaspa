//! Tree-backed UMC voting.
//!
//! A vote builds its events from the virtual mergeset, resumes a saved tree
//! version, and applies only the events that still need to be counted. The
//! tree's minimum score determines whether the subgroup meets the deficit.

use std::sync::Arc;

use kaspa_consensus_core::{BlockHashMap, KType};
use kaspa_core::debug;
use kaspa_hashes::Hash;
use num_traits::Zero;

use crate::{
    model::{
        services::reachability::{MTReachabilityService, ReachabilityService},
        stores::{conflict_zone_coloring::ConflictZoneColoringKey, headers::HeaderStoreReader, reachability::ReachabilityStoreReader},
    },
    processes::{
        dagknight::{
            umc_tree::{
                AncestryProbe, Arrival, CachedUmcTreeStore, LatestVoteKey, TreeVersionIds, UmcTreeStoreReader, UmcVoteState,
                VoteOutcome,
            },
            umc_voting::{SignedWork, UmcVoter, UmcVotingContext, VoteResult, foreign_reds, merged_blues},
        },
        difficulty::calc_work,
    },
};

/// The vote's deficit parameter: `isqrt(k)` units of the conflict genesis's block work.
pub fn umc_deficit_work<O: HeaderStoreReader>(k: KType, conflict_genesis: Hash, headers: &Arc<O>) -> SignedWork {
    let bits = headers.get_bits(conflict_genesis).expect("conflict genesis header missing");
    SignedWork::from(calc_work(bits) * u64::from(k.isqrt()))
}

/// UMC voter over the UMC tree. Resumes the virtual selected anchor's published
/// state, applies the virtual mergeset over it, qualifies the working tree at
/// the deficit, and publishes the working tree as the side's vote state.
pub struct TreeUmcVoter<O: HeaderStoreReader, R: ReachabilityStoreReader + Clone> {
    /// Headers of the zone's blocks, for their work.
    headers_store: Arc<O>,
    /// Reachability behind the ancestry probes.
    reachability_service: MTReachabilityService<R>,
    /// The UMC tree the vote reads and publishes states through.
    store: Arc<CachedUmcTreeStore<Hash, SignedWork>>,
    /// Work the root minimum may fall short of.
    deficit: SignedWork,
}

impl<O: HeaderStoreReader, R: ReachabilityStoreReader + Clone> TreeUmcVoter<O, R> {
    /// Creates a voter over the given tree store, qualifying the working tree at `deficit`.
    pub fn new(
        headers_store: Arc<O>,
        reachability_service: MTReachabilityService<R>,
        store: Arc<CachedUmcTreeStore<Hash, SignedWork>>,
        deficit: SignedWork,
    ) -> Self {
        Self { headers_store, reachability_service, store, deficit }
    }
}

/// What a vote's run builds on, and the arrivals it still has to apply.
struct VoteResume {
    /// The reusable saved vote or the selected anchor's committed version.
    base_version: u64,
    /// Events to apply in order on top of the base version.
    remaining_events: Vec<Arrival<Hash, SignedWork>>,
}

impl<O: HeaderStoreReader, R: ReachabilityStoreReader + Clone> UmcVoter for TreeUmcVoter<O, R> {
    fn vote(&self, ctx: &UmcVotingContext<'_>) -> VoteResult {
        let work = |hash: Hash| SignedWork::from(calc_work(self.headers_store.get_bits(hash).expect("zone block header missing")));
        let events = self.zone_events(ctx, &work);
        let is_ancestor = |probe: AncestryProbe<'_, Hash>| self.reachability_service.is_dag_ancestor_of(*probe.leaf, *probe.block);
        let (accepted, minimum) = self.decide(ctx, &events, &is_ancestor);
        let root_minimum = minimum.unwrap_or_else(SignedWork::zero);

        debug!(
            "umc tree vote: k={} | deficit={} | accepted={} | root_minimum={} | voting_blocks={}",
            ctx.k,
            self.deficit,
            accepted,
            root_minimum,
            events.len()
        );

        VoteResult { root_minimum, accepted, voting_blocks: events.len() as u64 }
    }
}

impl<O: HeaderStoreReader, R: ReachabilityStoreReader + Clone> TreeUmcVoter<O, R> {
    /// The vote's arrival run, oldest first: the virtual mergeset's blues
    /// beyond the selected anchor and the reds of the sides the subgroup does
    /// not belong to.
    fn zone_events(&self, ctx: &UmcVotingContext<'_>, work: &impl Fn(Hash) -> SignedWork) -> Vec<Arrival<Hash, SignedWork>> {
        let mut events: Vec<Arrival<Hash, SignedWork>> = merged_blues(ctx.virtual_cd, work).collect();
        events.extend(foreign_reds(ctx.virtual_cd, ctx.subgroup[0], ctx.conflict_genesis, &self.reachability_service, work));
        events
    }

    /// Resolve the vote over `events`: build on what [`Self::resolve_vote_resume`]
    /// picks, apply the arrivals still missing and publish the result as the
    /// side's vote state whatever the deficit says. A pure repeat of the
    /// previous vote is answered from the published state. Returns the
    /// qualification and the root minimum it rests on.
    fn decide(
        &self,
        ctx: &UmcVotingContext<'_>,
        events: &[Arrival<Hash, SignedWork>],
        is_ancestor: &impl Fn(AncestryProbe<'_, Hash>) -> bool,
    ) -> (bool, Option<SignedWork>) {
        let tree = &self.store;
        let k = ctx.k;
        let selected_anchor = ctx.virtual_cd.selected_anchor;
        let committed_key = ConflictZoneColoringKey::new(ctx.conflict_genesis, selected_anchor, k, false);
        let committed = tree
            .registered_version_id(&committed_key)
            .expect("registered version lookup failed")
            .expect("the virtual selected anchor is a colored chain block, so it is registered");
        let nca = self.reachability_service.get_next_chain_ancestor(ctx.subgroup[0], ctx.conflict_genesis);
        let vote_key = LatestVoteKey::new(ctx.conflict_genesis, k, nca);
        let resume = self.resolve_vote_resume(tree, &vote_key, selected_anchor, events, committed);

        if resume.remaining_events.is_empty() {
            // A pure repeat of the previous vote: the published state answers.
            let accepted = tree.qualifies(k, resume.base_version, self.deficit).expect("saved vote qualification read failed");
            let minimum = tree.minimum_score(k, resume.base_version).expect("saved vote minimum read failed");
            (accepted, minimum)
        } else {
            // A fresh run, or a suffix on top of the previous one: publish at a
            // fresh unanchored id so the next vote for the side can extend it.
            let output_version = tree.reserve_id().expect("id reservation failed");
            let mut umc_tree = tree.open_tree(k, TreeVersionIds { inherited_version: Some(resume.base_version), output_version });
            let VoteOutcome { accepted, minimum } =
                umc_tree.apply_events(resume.remaining_events.iter().copied(), self.deficit, is_ancestor);
            let entry = UmcVoteState { id: output_version, selected_anchor, events: events.to_vec() };
            tree.commit_vote(k, umc_tree.into_published_version(), &vote_key, &entry).expect("vote commit failed");
            (accepted, minimum)
        }
    }

    /// Resume from the last saved vote when its events can be reused.
    /// Otherwise, start from the selected anchor's committed tree.
    ///
    /// A run extends the side's previous run when it selects the same parent,
    /// every arrival of the previous run is among its own arrivals with the same
    /// color, and no arrival new to the run is an ancestor of one already applied.
    /// Only the arrivals new to the run are applied, in the new run's order.
    ///
    /// That equals a from-scratch replay over the same arrivals. The combined
    /// order is topological, and in a topological order the scores do not depend
    /// on the arrangement of the leaves while the blue set stays a K-cluster: the
    /// builder repairs non-ancestor leaves within the last `2k-1` leaves, and a
    /// K-cluster keeps every arrival's incomparable leaves there whatever the leaf
    /// order. The ancestry condition covers what order alone does not: a block
    /// that was gray for the previous vote (own side, so never an arrival) can
    /// turn blue later while an arrival descending from it stays in the mergeset.
    fn resolve_vote_resume(
        &self,
        tree: &CachedUmcTreeStore<Hash, SignedWork>,
        vote_key: &LatestVoteKey,
        selected_anchor: Hash,
        events: &[Arrival<Hash, SignedWork>],
        committed: u64,
    ) -> VoteResume {
        let previous = tree.latest_vote(vote_key).expect("saved vote read failed");
        let Some(entry) = previous else {
            return VoteResume { base_version: committed, remaining_events: events.to_vec() };
        };
        // An arrival counts as applied only with the color the previous run gave
        // its block: a new block can turn a mergeset block red.
        let applied: BlockHashMap<bool> = entry.events.iter().map(|arrival| (arrival.block, arrival.blue)).collect();
        let arrivals: BlockHashMap<bool> = events.iter().map(|arrival| (arrival.block, arrival.blue)).collect();
        let remaining_events: Vec<Arrival<Hash, SignedWork>> =
            events.iter().copied().filter(|arrival| applied.get(&arrival.block) != Some(&arrival.blue)).collect();
        // Topological order: an arrival new to the run may not be an ancestor of
        // one the run already applied. Every new arrival is checked, red ones
        // too: a needless rebuild costs a replay, a wrong extension a vote.
        let keeps_order = remaining_events
            .iter()
            .all(|fresh| entry.events.iter().all(|old| !self.reachability_service.is_dag_ancestor_of(fresh.block, old.block)));
        if entry.selected_anchor != selected_anchor
            || !applied.iter().all(|(block, blue)| arrivals.get(block) == Some(blue))
            || !keeps_order
        {
            return VoteResume { base_version: committed, remaining_events: events.to_vec() };
        }
        VoteResume { base_version: entry.id, remaining_events }
    }
}

#[cfg(test)]
#[allow(clippy::arc_with_non_send_sync)]
mod tests;
