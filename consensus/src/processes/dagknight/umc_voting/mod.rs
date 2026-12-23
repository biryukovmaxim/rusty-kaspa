//! Shared UMC voting interface used by the DAGKnight protocol.
//!
//! Start with [UmcVoter], which evaluates an [UmcVotingContext] and returns a
//! [VoteResult]. The production implementation is the tree-backed voter.

use std::sync::Arc;

use kaspa_consensus_core::{BlueWorkType, KType};
use kaspa_hashes::Hash;
use kaspa_math::int::SignedInteger;

use crate::model::stores::conflict_zone_coloring::ColoringData;

mod coloring_events;
#[cfg(test)]
#[allow(clippy::arc_with_non_send_sync)]
pub mod test_fixtures;

pub(crate) use coloring_events::{foreign_reds, merged_blues};

/// Trait for UMC voting, isolating the voting strategy from the DAGKnight
/// executor for testability. Mirrors the `TieBreaker` trait in `tie_breaking.rs`.
pub trait UmcVoter {
    /// Runs UMC voting for the zone described by `ctx`.
    fn vote(&self, ctx: &UmcVotingContext<'_>) -> VoteResult;
}

/// Input to a single UMC voting call, shared by all `UmcVoter` implementations.
pub struct UmcVotingContext<'a> {
    /// The latest common chain ancestor of the zone (conflict genesis).
    pub conflict_genesis: Hash,
    /// Tips of the subgroup being evaluated (virtual block conditioned on these).
    pub subgroup: &'a [Hash],
    /// The k-coloring data of the virtual GD: head of the virtual GD chain.
    pub virtual_cd: &'a ColoringData,
    /// The rank `k` under test.
    pub k: KType,
    /// Read access to the virtual GD chain below `virtual_cd` towards `conflict_genesis`.
    pub coloring_reader: &'a dyn ColoringReader,
}

/// Result of evaluating a subgroup at a given rank.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteResult {
    /// Minimum score across the blue blocks in the evaluated zone.
    pub root_minimum: SignedWork,
    /// Whether the zone passed the UMC test at the deficit.
    pub accepted: bool,
    /// Number of voting events in the virtual mergeset.
    pub voting_blocks: u64,
}

/// Signed blue work: `SignedInteger<BlueWorkType>` with sign, used for UMC score
/// accumulation (Uint192-safe).
pub type SignedWork = SignedInteger<BlueWorkType>;

/// Read-only access to the k-coloring (`ColoringData`) of conflict-zone blocks.
/// Implemented by `ConflictZoneManager`; keeps UMC voters decoupled from the full
/// manager so they can be unit-tested with synthetic coloring chains.
pub trait ColoringReader {
    /// Returns the stored coloring data for a zone block.
    ///
    /// Zone data for every chain block between the virtual GD and the conflict genesis
    /// is guaranteed present by `fill_zone_data` + `k_colouring`; a missing entry is a bug.
    fn get_coloring_data(&self, hash: Hash) -> Arc<ColoringData>;
}
