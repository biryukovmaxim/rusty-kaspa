//! The baseline UMC voter: the reference the tree vote is checked against in
//! tests. It is not wired into the executor.

use std::{collections::HashMap, sync::Arc};

use kaspa_consensus_core::BlueWorkType;
use kaspa_hashes::Hash;
use num_traits::Zero;

use crate::{
    model::{
        services::reachability::{MTReachabilityService, ReachabilityService},
        stores::{headers::HeaderStoreReader, reachability::ReachabilityStoreReader},
    },
    processes::{
        dagknight::umc_voting::{SignedWork, UmcVotingContext},
        difficulty::calc_work,
        ghostdag::ordering::SortableBlock,
    },
};

/// Baseline UMC cascade voter: naive reference implementation of paper Algorithm 6
/// (work-weighted). Each blue's vote is recomputed from scratch on every call:
///
///   `score(B) = sum of blue votes in B's future - red work in B's future + deficit`
///
/// The vote is `+work(B)` if the score is nonnegative and `-work(B)` otherwise.
///
/// Grays (red blocks that have the subgroup's next chain ancestor as a chain ancestor)
/// do not vote.
pub struct BaselineUmcVoter<O: HeaderStoreReader + 'static, R: ReachabilityStoreReader + Clone> {
    headers_store: Arc<O>,
    reachability_service: MTReachabilityService<R>,
}

impl<O: HeaderStoreReader + 'static, R: ReachabilityStoreReader + Clone> BaselineUmcVoter<O, R> {
    pub fn new(headers_store: Arc<O>, reachability_service: MTReachabilityService<R>) -> Self {
        Self { headers_store, reachability_service }
    }

    // TODO: Consider computing the decision directly from descendant work without running the cascade.
    pub fn vote(&self, ctx: &UmcVotingContext<'_>) -> bool {
        let conflict_genesis = ctx.conflict_genesis;
        let subgroup = ctx.subgroup;
        let virtual_cd = ctx.virtual_cd;
        let k = ctx.k;
        let coloring_reader = ctx.coloring_reader;

        let next_chain_ancestor_of_subgroup = self.reachability_service.get_next_chain_ancestor(subgroup[0], conflict_genesis);

        let mut blues = Vec::new();
        let mut reds = Vec::new();

        let mut curr_cd = Arc::new(virtual_cd.clone());
        loop {
            for &blue_block in curr_cd.blues.iter() {
                let blue_work = calc_work(self.headers_store.get_bits(blue_block).unwrap());
                let header_work = self.headers_store.get_header(blue_block).unwrap().blue_work;
                blues.push((blue_block, blue_work, header_work));
            }
            for &red_block in curr_cd.reds.iter() {
                let red_work = calc_work(self.headers_store.get_bits(red_block).unwrap());
                let header_work = self.headers_store.get_header(red_block).unwrap().blue_work;
                if !self.reachability_service.is_chain_ancestor_of(next_chain_ancestor_of_subgroup, red_block) {
                    reds.push((red_block, red_work, header_work));
                }
            }
            // The final coloring already includes conflict genesis as its first blue.
            if curr_cd.selected_anchor == conflict_genesis {
                break;
            }
            curr_cd = coloring_reader.get_coloring_data(curr_cd.selected_anchor);
        }

        // Deficit work = sqrt(k) * conflict_genesis_work
        let deficit_work =
            BlueWorkType::from_u64(u64::from(k.isqrt())) * calc_work(self.headers_store.get_bits(conflict_genesis).unwrap());

        let is_ancestor = |a: Hash, b: Hash| self.reachability_service.is_dag_ancestor_of(a, b);
        let helper = BaselineCascadeHelper::new(blues, reds, deficit_work, &is_ancestor);
        helper.compute_all_votes()
    }
}

/// Process blues from tips to past so each block's descendants vote first.
struct BaselineCascadeHelper<'a> {
    blues: Vec<(Hash, BlueWorkType, BlueWorkType)>,
    reds: Vec<(Hash, BlueWorkType, BlueWorkType)>,
    deficit: BlueWorkType,
    is_ancestor: &'a dyn Fn(Hash, Hash) -> bool,
}

impl<'a> BaselineCascadeHelper<'a> {
    fn new(
        blues: Vec<(Hash, BlueWorkType, BlueWorkType)>,
        reds: Vec<(Hash, BlueWorkType, BlueWorkType)>,
        deficit: BlueWorkType,
        is_ancestor: &'a dyn Fn(Hash, Hash) -> bool,
    ) -> Self {
        Self { blues, reds, deficit, is_ancestor }
    }

    fn compute_all_votes(&self) -> bool {
        use std::collections::BinaryHeap;

        let mut votes: HashMap<Hash, SignedWork> = HashMap::new();
        let mut block_work_map: HashMap<Hash, BlueWorkType> = HashMap::new();
        let mut heap: BinaryHeap<SortableBlock> = self
            .blues
            .iter()
            .map(|(hash, block_work, header_work)| {
                block_work_map.insert(*hash, *block_work);
                SortableBlock { hash: *hash, blue_work: *header_work }
            })
            .collect();

        while let Some(SortableBlock { hash: bh, .. }) = heap.pop() {
            let blue_work_signed = SignedWork::from(block_work_map[&bh]);

            // Only blues already processed (higher blue_work) can be in future of bh
            let future_blue_votes: SignedWork = votes
                .iter()
                .filter(|(other, _)| (self.is_ancestor)(bh, **other))
                .map(|(_, v)| *v)
                .fold(SignedWork::zero(), |acc, v| acc + v);

            let future_red_work: BlueWorkType =
                self.reds.iter().filter(|&&(rh, _, _)| (self.is_ancestor)(bh, rh)).map(|&(_, rw, _)| rw).sum();

            // score = future_blue_votes - future_red_work + deficit
            let score: SignedWork = future_blue_votes - SignedWork::from(future_red_work) + SignedWork::from(self.deficit);
            let v = if score >= SignedWork::zero() { blue_work_signed } else { SignedWork::zero() - blue_work_signed };

            votes.insert(bh, v);
        }

        votes.values().all(|&vote| vote >= SignedWork::zero())
    }
}

#[cfg(test)]
mod tests {
    use super::BaselineUmcVoter;
    use crate::processes::dagknight::umc_voting::test_fixtures::{Fixture, make_cd};

    #[test]
    fn test_baseline_voter_vote() {
        let fixture = Fixture::new();
        let voter = BaselineUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone());
        let ctx = fixture.context();

        assert!(voter.vote(&ctx), "zone should be accepted");
    }

    #[test]
    fn foreign_red_counts_when_the_virtual_anchor_is_conflict_genesis() {
        let fixture = Fixture::new();
        let voter = BaselineUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone());
        let root = fixture.conflict_genesis;
        let coloring = make_cd(root, vec![root], vec![12_u64.into()], 1);
        let mut ctx = fixture.context();
        ctx.virtual_cd = &coloring;
        assert!(!voter.vote(&ctx));
    }
}
