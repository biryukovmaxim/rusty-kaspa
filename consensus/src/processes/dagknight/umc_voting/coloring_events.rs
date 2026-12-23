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

/// The blues a coloring merges beyond its selected parent, as positive arrivals.
pub(crate) fn merged_blues<'a>(
    cd: &'a ColoringData,
    work: &'a impl Fn(Hash) -> SignedWork,
) -> impl Iterator<Item = Arrival<Hash, SignedWork>> + 'a {
    cd.mergeset_blues.iter().skip(1).map(move |&blue| Arrival { block: blue, blue: true, work: work(blue) })
}

/// The reds of `cd` that vote against the side of `side_block`, as negative
/// arrivals.
///
/// A side roots at the next chain ancestor of its blocks above the conflict
/// genesis. A mergeset red of the own side is gray for that side and never
/// votes, so only the other sides' reds arrive.
pub(crate) fn foreign_reds<R: ReachabilityStoreReader + Clone>(
    cd: &ColoringData,
    side_block: Hash,
    conflict_genesis: Hash,
    reachability: &MTReachabilityService<R>,
    work: &impl Fn(Hash) -> SignedWork,
) -> Vec<Arrival<Hash, SignedWork>> {
    if cd.mergeset_reds.is_empty() {
        return Vec::new();
    }
    let own_side_root = reachability.get_next_chain_ancestor(side_block, conflict_genesis);
    cd.mergeset_reds
        .iter()
        .filter(|&red| !reachability.is_chain_ancestor_of(own_side_root, *red))
        .map(|&red| Arrival { block: red, blue: false, work: work(red) })
        .collect()
}
