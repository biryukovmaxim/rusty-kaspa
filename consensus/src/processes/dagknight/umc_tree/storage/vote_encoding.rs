//! Binary format of the latest saved vote for a conflict-zone side.

use kaspa_database::prelude::{StoreError, StoreResult};
use kaspa_hashes::Hash;
use zerocopy::{FromBytes, IntoBytes};

use super::super::Arrival;
use super::tree_encoding::ScoreWire;
use super::umc_votes::UmcVoteState;

/// Wire: `id (u64 BE) | selected_anchor (32) | events_len (u32) | events (block 32 | blue 1
/// | work wire each)`.
pub(super) fn encode<S: ScoreWire>(entry: &UmcVoteState<S>) -> Vec<u8> {
    let work_len = std::mem::size_of::<S::Wire>();
    let mut out = Vec::with_capacity(8 + kaspa_hashes::HASH_SIZE + 4 + (33 + work_len) * entry.events.len());
    out.extend_from_slice(&entry.id.to_be_bytes());
    out.extend_from_slice(entry.selected_anchor.as_slice());
    out.extend_from_slice(&(entry.events.len() as u32).to_be_bytes());
    for event in &entry.events {
        out.extend_from_slice(event.block.as_slice());
        out.push(u8::from(event.blue));
        out.extend_from_slice(event.work.to_wire().as_bytes());
    }
    out
}

/// Inverse of `encode`; a malformed row is a `DataInconsistency`.
pub(super) fn decode<S: ScoreWire>(bytes: &[u8]) -> StoreResult<UmcVoteState<S>> {
    let bad = || StoreError::DataInconsistency("malformed saved vote".to_string());
    let mut cursor = Cursor { bytes, at: 0 };
    let id = cursor.u64().ok_or_else(bad)?;
    let selected_anchor = cursor.hash().ok_or_else(bad)?;
    let events_len = cursor.u32().ok_or_else(bad)? as usize;
    // The wire length is untrusted: cap the pre-allocation by what the
    // remaining bytes can hold, so a corrupt row fails as DataInconsistency
    // instead of aborting on a huge allocation.
    let event_bytes = kaspa_hashes::HASH_SIZE + 1 + std::mem::size_of::<S::Wire>();
    let mut events = Vec::with_capacity(events_len.min(bytes.len() / event_bytes));
    for _ in 0..events_len {
        let block = cursor.hash().ok_or_else(bad)?;
        let blue = cursor.take(1).ok_or_else(bad)?[0] == 1;
        let work = S::Wire::read_from_bytes(cursor.take(std::mem::size_of::<S::Wire>()).ok_or_else(bad)?).map_err(|_| bad())?;
        events.push(Arrival { block, blue, work: S::from_wire(&work) });
    }
    Ok(UmcVoteState { id, selected_anchor, events })
}

/// Read cursor over a wire buffer.
struct Cursor<'a> {
    /// Remaining wire.
    bytes: &'a [u8],
    /// Read offset.
    at: usize,
}

impl Cursor<'_> {
    /// Next `n` bytes, advancing the cursor.
    fn take(&mut self, n: usize) -> Option<&'_ [u8]> {
        let slice = self.bytes.get(self.at..self.at + n)?;
        self.at += n;
        Some(slice)
    }

    /// Next `u32` big-endian.
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    /// Next `u64` big-endian.
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }

    /// Next 32-byte hash.
    fn hash(&mut self) -> Option<Hash> {
        Some(Hash::from_bytes(self.take(kaspa_hashes::HASH_SIZE)?.try_into().ok()?))
    }
}
