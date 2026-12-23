//! [UmcTree] tracks a score for each blue block. The lowest score determines
//! whether a subgroup passes the UMC vote at the given deficit.
//!
//! [UmcTree::apply_events] processes block arrivals in order. Blue blocks add
//! work to their blue ancestors and become new leaves. Red blocks subtract
//! work from their blue ancestors. [SegmentTree] provides the leaf operations
//! and range updates used to maintain these scores.
//!
//! [TreeVersionIds] identifies the version to inherit, if any, and the version
//! to write. Updates reuse untouched nodes from the inherited version.
//! [UmcTree::into_published_version] collects the changes for [UmcTreeStore]
//! to commit. Production uses [CachedUmcTreeStore] backed by [DbUmcTreeStore].

mod records;
mod segment_tree_interface;
mod storage;
#[cfg(test)]
pub(crate) mod test_support;
mod versioned_umc_tree;

#[cfg(test)]
pub use records::collect_scores;
pub use records::{LeafScore, NodeCoordinate, NodeRecord, NodeRef, Score, VersionMetadata};
pub use segment_tree_interface::SegmentTree;
#[cfg(test)]
pub use storage::TestMemoryUmcTreeStore;
pub use storage::{CachedUmcTreeStore, DbUmcTreeStore, LatestVoteKey, NodeKey, TreeCacheCapacities, UmcVoteState, VersionKey};
pub use storage::{PublishedVersion, UmcTreeStore, UmcTreeStoreReader};
pub use storage::{ScoreWire, SignedWorkWire, ValueWire};
pub use versioned_umc_tree::{AncestryProbe, Arrival, TreeVersionIds, UmcTree, VoteOutcome};
