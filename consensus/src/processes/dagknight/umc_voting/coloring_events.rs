//! Convert conflict-zone coloring into work-weighted UMC voting events.

use kaspa_hashes::Hash;

use super::SignedWork;
use crate::{
    model::{
        services::reachability::{MTReachabilityService, ReachabilityService},
        stores::{conflict_zone_coloring::ColoringData, reachability::ReachabilityStoreReader},
    },
    processes::dagknight::umc_tree::Arrival,
};

/// The blues a coloring merges beyond its selected anchor, as positive arrivals.
pub(crate) fn merged_blues<'a>(
    cd: &'a ColoringData,
    work: &'a impl Fn(Hash) -> SignedWork,
) -> impl Iterator<Item = Arrival<Hash, SignedWork>> + 'a {
    cd.blues.iter().skip(1).map(move |&blue| Arrival { block: blue, blue: true, work: work(blue) })
}

/// Return negative voting events for mergeset reds outside the subgroup of `local_subgroup_block`.
///
/// The first block after `conflict_genesis` on the selected-parent chain to
/// `local_subgroup_block` identifies its subgroup. Reds in that subgroup are gray
/// for this vote and contribute no work.
pub(crate) fn foreign_reds<R: ReachabilityStoreReader + Clone>(
    cd: &ColoringData,
    local_subgroup_block: Hash,
    conflict_genesis: Hash,
    reachability: &MTReachabilityService<R>,
    work: &impl Fn(Hash) -> SignedWork,
) -> Vec<Arrival<Hash, SignedWork>> {
    if cd.reds.is_empty() {
        return Vec::new();
    }
    let local_subgroup_nca = reachability.get_next_chain_ancestor(local_subgroup_block, conflict_genesis);
    cd.reds
        .iter()
        .filter(|&red| !reachability.is_chain_ancestor_of(local_subgroup_nca, *red))
        .map(|&red| Arrival { block: red, blue: false, work: work(red) })
        .collect()
}
