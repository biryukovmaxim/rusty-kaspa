use std::{
    collections::{BinaryHeap, VecDeque},
    sync::{Arc, OnceLock},
};

use dashmap::DashMap;
use parking_lot::RwLock;

use kaspa_consensus_core::{
    BlockHashSet, BlueWorkType, HashMapCustomHasher, KType,
    blockhash::{self, BlockHashes},
};
use kaspa_database::prelude::StoreError;
use kaspa_hashes::Hash;
use num_traits::Zero;
use rocksdb::WriteBatch;

use crate::{
    model::{
        services::reachability::{MTReachabilityService, ReachabilityService},
        stores::{
            conflict_zone_coloring::{
                ColoringData, ConflictZoneColoringKey, ConflictZoneColoringStore, ConflictZoneColoringStoreReader,
            },
            headers::HeaderStoreReader,
            reachability::ReachabilityStoreReader,
            relations::RelationsStoreReader,
        },
    },
    processes::{
        dagknight::{
            topology_iterator::TopologyIterator,
            umc_tree::{AncestryProbe, Arrival, PublishedVersion, TreeVersionIds, UmcTree, UmcTreeStore},
            umc_voting::{ColoringReader, SignedWork, foreign_reds, merged_blues},
        },
        difficulty::calc_work,
        ghostdag::ordering::SortableBlock,
        reachability::relations::FutureIntersectRelations,
    },
};

/// Granular lock key for k-colouring operations.
/// Uniquely identifies a zone's processing context by its conflict genesis,
/// k-value, and search type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KColouringLockKey {
    conflict_genesis: Hash,
    k: KType,
    free_search: bool,
}

impl KColouringLockKey {
    pub fn new(conflict_genesis: Hash, k: KType, free_search: bool) -> Self {
        Self { conflict_genesis, k, free_search }
    }

    pub fn conflict_genesis(&self) -> Hash {
        self.conflict_genesis
    }

    pub fn is_free_search(&self) -> bool {
        self.free_search
    }
}

// Global lock map for granular k-colouring synchronization.
static K_COLOURING_LOCKS: OnceLock<DashMap<KColouringLockKey, Arc<RwLock<()>>>> = OnceLock::new();

fn get_k_colouring_locks() -> &'static DashMap<KColouringLockKey, Arc<RwLock<()>>> {
    K_COLOURING_LOCKS.get_or_init(DashMap::new)
}

/// Cleans up unused locks from the global k-colouring lock map.
/// A lock is considered unused if its Arc strong count is 1 (only the map holds a reference).
fn cleanup_k_colouring_locks() {
    if let Some(locks) = K_COLOURING_LOCKS.get() {
        // TODO[DK]: Track average lock map size as part of metrics for later
        locks.retain(|_, v| Arc::strong_count(v) > 1);
    }
}

// START Copied from GD Manager
pub struct ConflictZoneManager<
    C: ConflictZoneColoringStore + ConflictZoneColoringStoreReader,
    O: HeaderStoreReader,
    D: RelationsStoreReader + Clone,
    R: ReachabilityStoreReader + Clone,
> {
    k: KType,
    root: Hash,
    free_search: bool,
    coloring_store: Arc<C>,
    headers_store: Arc<O>,
    relations_store: FutureIntersectRelations<D, MTReachabilityService<R>>,
    reachability_service: MTReachabilityService<R>,
    /// UMC tree store every committed coloring's state publishes through. Free
    /// search registers colorings only and holds none.
    tree_store: Option<Arc<dyn UmcTreeStore<Hash, SignedWork> + Send + Sync>>,
}

impl<
    C: ConflictZoneColoringStore + ConflictZoneColoringStoreReader,
    O: HeaderStoreReader,
    D: RelationsStoreReader + Clone,
    R: ReachabilityStoreReader + Clone,
> ConflictZoneManager<C, O, D, R>
{
    pub fn new(
        k: KType,
        root: Hash,
        coloring_store: Arc<C>,
        headers_store: Arc<O>,
        relations_store: FutureIntersectRelations<D, MTReachabilityService<R>>,
        reachability_service: MTReachabilityService<R>,
        tree_store: Arc<dyn UmcTreeStore<Hash, SignedWork> + Send + Sync>,
    ) -> Self {
        Self {
            k,
            root,
            free_search: false,
            coloring_store,
            headers_store,
            reachability_service,
            relations_store,
            tree_store: Some(tree_store),
        }
    }

    pub fn with_free_search(
        k: KType,
        root: Hash,
        coloring_store: Arc<C>,
        headers_store: Arc<O>,
        relations_store: FutureIntersectRelations<D, MTReachabilityService<R>>,
        reachability_service: MTReachabilityService<R>,
        free_search: bool,
    ) -> Self {
        Self { k, root, free_search, coloring_store, headers_store, reachability_service, relations_store, tree_store: None }
    }

    pub fn has(&self, pov_hash: Hash) -> bool {
        let key = self.get_key(pov_hash);

        self.coloring_store.has(key).unwrap()
    }

    /// Commit the coloring of an uncolored block, allocating the conflict's
    /// version id at this evaluation point. The store refuses a key that already has data.
    ///
    /// A committed manager publishes the block's UMC state under the same id
    /// in the same batch, so a colored block always has its state.
    /// A failed commit propagates: the coloring read cache takes the entry when it is staged.
    pub fn insert(&self, pov_hash: Hash, coloring: Arc<ColoringData>) -> Result<(), StoreError> {
        let key = self.get_key(pov_hash);
        let version = self.coloring_store.allocate_version()?;
        match &self.tree_store {
            Some(tree) => {
                let state = self.state_of(pov_hash, &coloring, version, tree.as_ref());
                let mut batch = WriteBatch::default();
                self.coloring_store.insert_into(&mut batch, key, coloring, version)?;
                tree.commit_version_with_batch(self.k, state, &mut batch)?;
                Ok(())
            }
            None => self.coloring_store.insert(key, coloring, version),
        }
    }

    /// The UMC state of a freshly colored block, to publish at `version`: the
    /// selected anchor's published state extended by the coloring's merged
    /// blues, the block itself, and the reds of the other subgroups.
    ///
    /// The root's selected anchor (ORIGIN) is never registered, so the root's
    /// state starts from scratch. The fill colors bottom-up, so every other
    /// selected anchor is colored, and its state published, before its
    /// dependents.
    fn state_of(
        &self,
        pov_hash: Hash,
        coloring: &ColoringData,
        version: u64,
        tree: &dyn UmcTreeStore<Hash, SignedWork>,
    ) -> PublishedVersion<Hash, SignedWork> {
        let inherited_version = tree.registered_version_id(&self.get_key(coloring.selected_anchor)).expect("anchor resolution failed");
        let is_ancestor = |probe: AncestryProbe<'_, Hash>| self.reachability_service.is_dag_ancestor_of(*probe.leaf, *probe.block);
        let mut umc_tree = UmcTree::open(tree, self.k, TreeVersionIds { inherited_version, output_version: version });
        umc_tree.apply_events(self.state_arrivals(pov_hash, coloring), SignedWork::zero(), &is_ancestor);
        umc_tree.into_published_version()
    }

    /// The arrivals that turn the selected anchor's state into `pov_hash`'s:
    /// the coloring's merged blues beyond the selected anchor, the block
    /// itself, and the reds of the subgroups the block does not belong to.
    fn state_arrivals(&self, pov_hash: Hash, coloring: &ColoringData) -> Vec<Arrival<Hash, SignedWork>> {
        let work = |hash: Hash| SignedWork::from(calc_work(self.headers_store.get_bits(hash).expect("zone block header missing")));
        let mut arrivals: Vec<Arrival<Hash, SignedWork>> = merged_blues(coloring, &work).collect();
        arrivals.push(Arrival { block: pov_hash, blue: true, work: work(pov_hash) });
        arrivals.extend(foreign_reds(coloring, pov_hash, self.root, &self.reachability_service, &work));
        arrivals
    }

    fn get_key(&self, pov_hash: Hash) -> ConflictZoneColoringKey {
        ConflictZoneColoringKey::new(self.root, pov_hash, self.k, self.free_search)
    }

    pub fn get_blue_score(&self, pov_hash: Hash) -> Result<u64, StoreError> {
        let key = self.get_key(pov_hash);

        Ok(self.coloring_store.get_data(key)?.blue_score)
    }

    pub fn get_blue_work(&self, pov_hash: Hash) -> Result<BlueWorkType, StoreError> {
        let key = self.get_key(pov_hash);

        Ok(self.coloring_store.get_data(key)?.blue_work)
    }

    pub fn get_selected_anchor(&self, pov_hash: Hash) -> Result<Hash, StoreError> {
        let key = self.get_key(pov_hash);

        Ok(self.coloring_store.get_data(key)?.selected_anchor)
    }

    pub fn get_data(&self, pov_hash: Hash) -> Result<Arc<ColoringData>, StoreError> {
        let key = self.get_key(pov_hash);

        self.coloring_store.get_data(key)
    }

    // ========================================================================
    // Diamond checkpoint-search coloring engine
    //
    // The work-weighted anchor search: a heap search over the frontier
    // expanding via parents, forming the open diamond + a bounded packet
    // (top `q` by topology key), and scoring `W(a) + Σ w(P)`. Two work-based
    // cutoffs prune the search with the guaranteed historical bound
    // `Δ = (k+1)·max_past_work`.
    // ========================================================================

    /// w(x) = individual PoW from the header bits.
    fn block_work(&self, x: Hash) -> BlueWorkType {
        calc_work(self.headers_store.get_bits(x).unwrap())
    }

    /// Agreement predicate (committed mode): `a` agrees with the NCA iff one is a chain
    /// ancestor of the other. Free mode, or `nca=None` (no NCA given): everything agrees.
    ///
    /// As a convenction, if `a` is the root/conflict genesis then we treat it as agreeing
    /// because indeed for this conflict zone it will agree with any NCA.
    fn agrees(&self, a: Hash, nca: Option<Hash>) -> bool {
        self.free_search
            || a == self.root
            || nca.is_none() // TODO[DK]: revisit need for this
            || nca.is_some_and(|n| self.reachability_service.is_chain_ancestor_of(n, a))
    }

    /// Reads a parent's coloring data with committed-mode fault semantics. A chain descendant of
    /// the root must carry a record: the committed fill colors exactly the root's chain
    /// descendant. So a missing one is a coloring fault: Halt rather than proceed with
    /// potentially faulty coloring.
    fn get_data_checked(&self, p: Hash) -> Option<Arc<ColoringData>> {
        match self.get_data(p) {
            Ok(d) => Some(d),
            Err(e) => {
                assert!(
                    !self.reachability_service.is_chain_ancestor_of(self.root, p),
                    "coloring fault: parent {p:?} is a chain descendant of the root but carries no coloring data ({e})"
                );
                None
            }
        }
    }

    /// The first `q` yields of the open diamond of `anchor` relative to the zone endpoint (or
    /// the whole zone below `tips` for a virtual endpoint), in descending topology order per the
    /// `SortableBlock` rule (ties by larger hash first). The open diamond is
    /// `Future(anchor) ∩ Past(endpoint)`; the endpoint's parents, or the tips for a virtual
    /// endpoint, lie inside `Past(endpoint)`, so they belong to the open diamond. Only the anchor
    /// itself is excluded.
    fn take_packet(&self, anchor: Hash, tips: &[Hash], q: usize) -> Vec<Hash> {
        let from = [anchor];
        let to = tips;

        // The diamond is Future(anchor) ∩ Past(B). What we have available is tips, which are parents of B.
        // The diamond is then Future(anchor) ∩ (Past(tips) u {tips})
        let base = TopologyIterator::new(&from, to, &*self.headers_store, &self.relations_store, &self.reachability_service).reverse();

        let packet: Vec<Hash> = base.filter(|x| *x != anchor).take(q).collect();
        assert!(packet.len() <= q, "take_packet must not exceed the requested packet size");
        packet
    }

    /// Runs the diamond anchor search as a two-level heap: an outer `max_heap` over
    /// candidate anchors keyed by the weight `W_k(a)` — the anchor's stored inclusive
    /// `ColoringData.blue_work`, ties by larger hash first (`SortableBlock`) — and an inner
    /// `SortableBlock` max-heap per anchor that emits the open-diamond packet in descending
    /// topology order. Two work-based cutoffs prune the search: a global break on the outer heap's
    /// peak, and a per-anchor expansion gate bounding `a`'s proper ancestors by `W_k(a) − w(a)`.
    /// The past-work bound from `past_work_bound` (the recorded parents' stored historical max
    /// work, plus the backfilled pasts of parents without data) caps every packet's work, so no
    /// full-past scan is needed up front. The heap starts with the frontier blocks carrying
    /// coloring data and expands each of them; only agreeing blocks are evaluated as anchors
    /// (diamond blocks need not agree), so an agreeing anchor behind a non-agreeing intermediary
    /// is still reached. Returns the winning anchor, its packet, and the bound, which the caller
    /// folds with the endpoint's own work into the record's historical max work.
    fn run_anchor_search(&self, q: usize, parents: &[Hash], nca: Option<Hash>) -> (Hash, Vec<Hash>, BlueWorkType) {
        // A single parent means we can just inherit from that
        if let [single] = parents {
            return (*single, vec![], self.past_work_bound(parents));
        }

        // Free search: use parents directly
        // Committed search: from the direct parents
        // - for agreeing parents, keep them
        // - for non-agreeing parents, walk back BFS until you find the first agreeing ancestor and keep those
        let frontier: Vec<Hash> = match nca {
            None => parents.to_vec(),
            Some(nca) => self.committed_frontier(parents, nca),
        };

        // The past-work bound: the max individual work over the target's past.
        let max_past_work = self.past_work_bound(parents);
        // How far in terms of work value we're allowed to look back for an anchor
        let gap_bound = Self::gap_bound(q, max_past_work);

        // This will immediately be replaced by the first candidate anchor
        let mut best_anchor = blockhash::ORIGIN;
        let mut best_packet = Vec::new();
        let mut best_value = BlueWorkType::ZERO;

        // Outer heap over the frontier blocks that carry coloring data, in SortableBlock order.
        // It's important that the reverse traversal here is based on the blue_work from the ColoringData
        // record, and not from the header since we're optimizing blue work along the coloring as well.
        let mut heap: BinaryHeap<SortableBlock> = BinaryHeap::new();
        let mut seen: BlockHashSet = BlockHashSet::new();
        for &tip in frontier.iter() {
            if let Some(d) = self.get_data_checked(tip)
                && seen.insert(tip)
            {
                heap.push(SortableBlock { hash: tip, blue_work: d.blue_work });
            }
        }

        while let Some(SortableBlock { hash: candidate_anchor, blue_work: peak_work }) = heap.pop() {
            // Global cutoff: even the best remaining candidate cannot beat the incumbent.
            if peak_work + gap_bound <= best_value {
                break;
            }
            // Only agreeing blocks are anchor candidates; non-agreeing blocks are
            // traversal-only (free mode / nca=None: everything agrees).
            if self.agrees(candidate_anchor, nca) {
                let candidate_blue_work = self.get_blue_work(candidate_anchor).unwrap();
                // Evaluate the candidate anchor: form the packet from its open diamond,
                // score W_k(candidate) + packet_work.
                // TODO[DK]: Revisit to optimize for later
                let packet = self.take_packet(candidate_anchor, parents, q);
                let packet_work: BlueWorkType = packet.iter().copied().map(|x| self.block_work(x)).sum();
                let value = candidate_blue_work + packet_work;
                if value > best_value {
                    best_anchor = candidate_anchor;
                    best_packet = packet;
                    best_value = value;
                }

                // Expansion gate: expanding `a` can only surface a's ancestors, whose best
                // possible score is bounded by `W_k(a) − w(a) + Δ` (a's strict past work plus
                // the packet bound). When that cannot beat the incumbent, skip `a`'s parent
                // walk; a full q-block packet does not end the search by itself.
                if candidate_blue_work - self.block_work(candidate_anchor) + gap_bound <= best_value {
                    continue;
                }
            }
            // Enqueue the block's parents. An agreeing parent is a candidate anchor. A
            // non-agreeing parent is traversal-only: walk it back to the first agreeing ancestor
            // of each branch, the same walk `committed_frontier` runs for the seeds, so an
            // agreeing anchor below a non-agreeing intermediary is still reached. Free search
            // agrees on everything, so the walk is a no-op there. A chain descendant of the root
            // keys on its stored W_k: a missing record is a coloring fault and `get_data_checked`
            // halts. A dataless side branch carries no W_k and is skipped.
            for &p in self.relations_store.get_parents(candidate_anchor).unwrap().iter() {
                let collected: Vec<Hash> = match nca {
                    None => vec![p],
                    Some(nca) if self.agrees(p, Some(nca)) => vec![p],
                    Some(nca) => self.committed_frontier(std::slice::from_ref(&p), nca),
                };
                for c in collected {
                    if let Some(d) = self.get_data_checked(c)
                        && seen.insert(c)
                    {
                        heap.push(SortableBlock { hash: c, blue_work: d.blue_work });
                    }
                }
            }
        }

        assert_ne!(best_anchor, blockhash::ORIGIN, "run_anchor_search must find a valid anchor");

        (best_anchor, best_packet, max_past_work)
    }

    /// Committed-mode frontier: the candidate seed set for the anchor search. Walks backward from
    /// the target's parents and collects the *stopping points* — on each branch the walk stops at
    /// the first block that agrees with the NCA, so a branch is never expanded past an agreeing
    /// block. A block that does not agree is traversal-only: its parents are walked but it is not
    /// collected, and a recordless block on the only path is walked through rather than dropped.
    fn committed_frontier(&self, parents: &[Hash], nca: Hash) -> Vec<Hash> {
        let mut frontier: Vec<Hash> = Vec::new();
        let mut seen: BlockHashSet = BlockHashSet::new();
        let mut stack: Vec<Hash> = parents.to_vec();
        // TODO[DK]: Consider bounding the walk
        while let Some(b) = stack.pop() {
            if !seen.insert(b) {
                continue;
            }
            if self.agrees(b, Some(nca)) {
                // Stopping point: the latest agreeing ancestor on this branch. Do not expand it.
                frontier.push(b);
            } else {
                // Traversal-only: walk back through it. A recordless block is walked, not collected.
                stack.extend(self.relations_store.get_parents(b).unwrap().iter());
            }
        }
        frontier
    }

    /// The past-work bound: the max individual work over the target's entire past. A
    /// parent that carries coloring data contributes its stored `historical_max_work` directly
    /// ("known"); a parent whose coloring was never calculated ("unknown") is backfilled instead of
    /// dropped, so the bound reflects the whole past, not just the recorded parents.
    fn past_work_bound(&self, parents: &[Hash]) -> BlueWorkType {
        let mut max_past_work = BlueWorkType::ZERO;
        let mut known: Vec<Hash> = Vec::new();
        let mut unknown: Vec<Hash> = Vec::new();
        for &p in parents {
            match self.get_data(p) {
                Ok(d) => {
                    known.push(p);
                    max_past_work = max_past_work.max(d.historical_max_work);
                }
                Err(_) => unknown.push(p),
            }
        }
        if unknown.is_empty() {
            return max_past_work;
        }
        max_past_work.max(self.unknown_past_work(&unknown, &known))
    }

    /// The max individual work over the part of the unknown set's past that lies outside the known
    /// parents' past. Walks backward from the unknown set towards the root and skips any block that
    /// is a DAG ancestor of a recorded parent: such a block's work is already bounded by that
    /// parent's stored historical max work, and every ancestor of it is too, so the branch is not
    /// expanded. The remaining blocks are unknown territory; their work is captured on demand. A
    /// seen set keeps a branch shared by two unknown parents from being walked twice.
    fn unknown_past_work(&self, unknown: &[Hash], known: &[Hash]) -> BlueWorkType {
        let mut max_work = BlueWorkType::ZERO;
        let mut seen: BlockHashSet = BlockHashSet::new();
        let mut stack: Vec<Hash> = unknown.to_vec();
        while let Some(x) = stack.pop() {
            if !seen.insert(x) {
                continue;
            }
            if self.reachability_service.is_dag_ancestor_of_any(x, &mut known.iter().copied()) {
                continue;
            }
            max_work = max_work.max(self.block_work(x));
            stack.extend(self.relations_store.get_parents(x).unwrap().iter());
        }
        max_work
    }

    /// The guaranteed search-cutoff bound `Δ = q · max_past_work`, where `max_past_work` is the
    /// max individual work in the target's past. Every packet block lies in that past, so
    /// `q · max_past_work` bounds every packet's work exactly; no ρ slack or envelope check is
    /// required.
    fn gap_bound(q: usize, max_past_work: BlueWorkType) -> BlueWorkType {
        max_past_work * q as u64
    }

    /// The diamond coloring's selected-anchor logic, fused with the record construction: runs
    /// the anchor search over the target's parents and colors the target with the winning
    /// anchor. In committed mode only anchors agreeing with `nca` are evaluated, but
    /// every parent is walked. `current_hash` is the block being colored; `None` for a virtual
    /// endpoint.
    pub fn find_selected_anchor(&self, parents: &[Hash], k: KType, nca: Option<Hash>, current_hash: Option<Hash>) -> ColoringData {
        assert!(!parents.is_empty(), "genesis must be added via a call to init");

        let q = (k + 1) as usize;

        // The search is fully lazy (two-level heap); it needs no up-front past materialization.
        // Free search (nca=None) considers every ancestor; committed search evaluates only
        // agreeing anchors while walking every parent. Both run the same full anchor search:
        // the free recurrence maximizes over all ancestor anchors, not just the max-work parent
        // (the one-parent shortcut is handled inside `run_anchor_search`). The search returns
        // its past-work bound alongside the anchor and packet; the record folds the endpoint's
        // own work into it for the stored historical max work.
        let (anchor, packet, past_historical_max_work) = self.run_anchor_search(q, parents, nca);
        self.diamond_coloring(parents, anchor, packet, current_hash, past_historical_max_work)
    }

    /// Applies the diamond coloring logic, producing a [`ColoringData`] record for the target.
    ///
    /// The anchor, its packet and the past-work bound are fixed by the caller
    /// ([`Self::find_selected_anchor`]); this partitions the target's past into blues/reds and
    /// stores the endpoint's historical max work. `current_hash` is the block being colored,
    /// `None` for a virtual endpoint.
    fn diamond_coloring(
        &self,
        parents: &[Hash],
        anchor: Hash,
        packet: Vec<Hash>,
        current_hash: Option<Hash>,
        past_historical_max_work: BlueWorkType,
    ) -> ColoringData {
        assert!(!parents.is_empty(), "genesis must be added via a call to init");

        // The target's past, in ascending topological order (preserves reds order). Bounded at
        // `self.root`: the pre-zone part cancels in the reds subtraction below.
        let from = [self.root];
        let to = parents;

        // Past(B) \ Past(anchor) \ {anchor}. Traversed in reverse (parent-seeded) so that
        // the anticone of anchor is included in the traversal
        let mergeset: Vec<Hash> =
            TopologyIterator::new(&from, to, &*self.headers_store, &self.relations_store, &self.reachability_service)
                .reverse()
                .skip_traversal(|&hash| self.reachability_service.is_dag_ancestor_of(hash, anchor))
                .collect();
        // Preserve consensus order of blues and reds. Packet and mergeset are assumed to beconstructed using reverse topological iteration.
        let blues = BlockHashes::new(std::iter::once(anchor).chain(packet.iter().rev().copied()).collect());

        let reds: Vec<Hash> = mergeset.iter().rev().copied().filter(|x| !blues.contains(x)).collect();

        let anchor_cd = self.get_data(anchor).unwrap();
        // Inclusive record semantics (reference `score`): the record covers the whole blue set.
        // The anchor's record is already inclusive, so add the packet's work and the endpoint's
        // own contribution — a real block adds itself (+1 score, +w(x) work); a virtual endpoint
        // contributes nothing beyond the anchor's set and the packet.
        let packet_work: BlueWorkType = packet.iter().copied().map(|x| self.block_work(x)).sum();
        let (own_score, own_work) = match current_hash {
            // For regular merging blocks
            Some(x) => (1_u64, self.block_work(x)),
            // For virtual
            None => (0_u64, BlueWorkType::ZERO),
        };
        let blue_score = anchor_cd.blue_score + packet.len() as u64 + own_score;
        let blue_work = anchor_cd.blue_work + packet_work + own_work;

        let historical_max_work = own_work.max(past_historical_max_work);

        ColoringData::new(blue_score, blue_work, anchor, BlockHashes::new(blues.to_vec()), BlockHashes::new(reds), historical_max_work)
    }

    pub fn is_free_search(&self) -> bool {
        self.free_search
    }

    pub fn init_root(&self) {
        if !self.has(self.root) {
            let cg_work = self.block_work(self.root);
            self.insert(
                self.root,
                Arc::new(ColoringData::new(
                    1,       // blue_score: |{root}| = 1 (the reference root record)
                    cg_work, // blue_work: W(root) = w(root), inclusive record semantics
                    blockhash::ORIGIN,
                    BlockHashes::new(vec![self.root]),
                    BlockHashes::new(Vec::new()),
                    cg_work, // Historical max work: the max work of any single block in the inclusive past of the current block. Set using max(own_work, max_past_work)
                )),
            )
            .unwrap();
        }
    }

    /// Walks backward from `tips` and collects the zone boundaries. An in-zone recorded block
    /// (a chain descendant of the root in committed mode, any recorded block in free mode) is a
    /// boundary: it is collected and the branch stops there. Every other block, recorded or not,
    /// in-zone or not, is walked through, so a boundary below an out-of-zone or recordless
    /// intermediary is still reached. The walk also returns every block it visited.
    pub fn find_last_known_tips(&self, tips: &[Hash]) -> (Vec<Hash>, BlockHashSet) {
        let mut visited = BlockHashSet::new();
        let mut queue: VecDeque<Hash> = VecDeque::from_iter(tips.iter().copied());

        let mut frontier = vec![];

        while let Some(curr) = queue.pop_front() {
            if !visited.insert(curr) {
                continue;
            }

            // We only care about blocks in the future of root
            if !self.reachability_service.is_dag_ancestor_of(self.root, curr) {
                continue;
            }

            // Stop and collect only at recorded blocks in the fill's scope
            // - free search accepts any block
            // - committed search will pass through non-chain descenendants of root
            let in_scope = self.free_search || self.reachability_service.is_chain_ancestor_of(self.root, curr);

            if self.has(curr) && in_scope {
                frontier.push(curr);
            } else {
                queue.extend(self.relations_store.get_parents(curr).unwrap().iter());
            }
        }

        (frontier, visited)
    }

    // Calculates the rank of the subgroup over the region: <root, tips>
    // root = conflict genesis
    // subgroup = the current subgroup
    // tips = all tips in this conflict. part of which is the subgroup
    //
    // CG-scoped: a single fill colors the whole zone (every chain descendant of the
    // conflict genesis). In committed search each block's next chain ancestor above the
    // root is computed per block and bounds its agreeing-parent set; the child expansion
    // gate is the conflict genesis itself, so both conflict sides are colored.
    //
    // Returns the conflict zone manager which gives access to the coloring data of the conflict zone
    pub fn fill_zone_data(&self, tips: &[Hash]) -> BlockHashSet {
        // Acquire lock for this zone fill
        let locks = get_k_colouring_locks();
        let lock_arc = locks
            .entry(KColouringLockKey::new(self.root, self.k, self.free_search))
            .or_insert_with(|| Arc::new(RwLock::new(())))
            .clone();
        let _guard = lock_arc.write();

        self.init_root();

        let (last_known_tips, visited_subdag) = self.find_last_known_tips(tips);

        TopologyIterator::new(&last_known_tips, tips, &*self.headers_store, &self.relations_store, &self.reachability_service)
            .skip_traversal(|&c: &Hash| {
                let is_ancestor = if self.free_search {
                    self.reachability_service.try_is_dag_ancestor_of(self.root, c).unwrap_or(false)
                } else {
                    self.reachability_service.try_is_chain_ancestor_of(self.root, c).unwrap_or(false)
                };
                !is_ancestor
            })
            .for_each(|current_hash| {
                if self.has(current_hash) {
                    return;
                }

                let parents = &self.relations_store.get_parents(current_hash).unwrap();

                // The block's own next chain ancestor above the root bounds its
                // agreeing-anchor set (per-block NCA) in committed mode. Free mode
                // applies no filter — the engine considers every ancestor.
                let nca = if self.free_search {
                    None
                } else {
                    let next_chain_ancestor_of_current = self.reachability_service.get_next_chain_ancestor(current_hash, self.root);
                    Some(next_chain_ancestor_of_current)
                };

                self.sanity_check(current_hash, parents, nca, tips, &last_known_tips);

                let current_gd = self.find_selected_anchor(parents, self.k, nca, Some(current_hash));

                self.insert(current_hash, Arc::new(current_gd)).unwrap();
            });

        // Opportunistically cleanup unused locks after zone fill
        cleanup_k_colouring_locks();

        visited_subdag
    }
    // END Copied from GD Manager

    /// Diagnostic sanity checks for a block being colored. These do not affect the coloring logic;
    /// they only catch processing errors (e.g. a missing parent's coloring data) early, with a
    /// detailed panic message for diagnosis.
    fn sanity_check(&self, current_hash: Hash, parents: &[Hash], nca: Option<Hash>, tips: &[Hash], last_known_tips: &[Hash]) {
        let candidates = parents.iter().copied().filter(|&a| self.agrees(a, nca)).collect::<Vec<_>>();
        assert!(
            !candidates.is_empty(),
            "Expected at least one agreeing anchor candidate | current: {:#?} | parents: {:#?}",
            current_hash,
            parents
        );

        // All anchor candidates on the chain path towards one of the tips must have coloring data;
        // finding one without it means an error in processing and must be diagnosed.
        if let Some(&parent) = candidates
            .iter()
            .find(|&&parent| !self.has(parent) && tips.iter().any(|&tip| self.reachability_service.is_chain_ancestor_of(parent, tip)))
        {
            last_known_tips.iter().filter(|&&lk_tip| self.reachability_service.is_dag_ancestor_of(parent, lk_tip)).for_each(
                |&lk_tip| {
                    println!(
                        "cg: {} | k: {} | fs: {} | parent {} is in the past of a last known tip {}",
                        self.root, self.k, self.free_search, parent, lk_tip
                    );
                },
            );
            panic!(
                "cg: {} | k: {} | fs: {} | last_known_tips: {:?} | Expected agreeing anchor candidate to have coloring data | current: {:#?} | missing_parent: {:#?} | curr_parents: {:#?} | tips: {:?}",
                self.root, self.k, self.free_search, last_known_tips, current_hash, parent, parents, tips
            );
        };

        if !candidates.iter().any(|&parent| self.has(parent)) {
            panic!(
                "cg: {} | k: {} | fs: {} | last_known_tips: {:?} | no agreeing anchor candidate with data | current: {:#?} | candidates: {:#?} | tips: {:?}",
                self.root, self.k, self.free_search, last_known_tips, current_hash, candidates, tips
            );
        }
    }
}

impl<
    C: ConflictZoneColoringStore + ConflictZoneColoringStoreReader,
    O: HeaderStoreReader,
    D: RelationsStoreReader + Clone,
    R: ReachabilityStoreReader + Clone,
> ColoringReader for ConflictZoneManager<C, O, D, R>
{
    fn get_coloring_data(&self, hash: Hash) -> Arc<ColoringData> {
        self.get_data(hash).expect("zone coloring data missing for a chain block that was filled")
    }
}

#[cfg(test)]
#[allow(clippy::arc_with_non_send_sync)]
mod tests {
    use super::*;
    use crate::model::stores::conflict_zone_coloring::DbConflictZoneColoringStore;
    use crate::model::stores::{
        conflict_zone_coloring::MemoryConflictZoneColoringStore, headers::MemoryHeaderStore, reachability::MemoryReachabilityStore,
        relations::MemoryRelationsStore,
    };
    use crate::processes::dagknight::stores::DagKnightStores;
    use crate::processes::dagknight::umc_tree::{
        LeafScore, TestMemoryUmcTreeStore, NodeRecord, NodeRef, TreeCacheCapacities, UmcTreeStore, UmcTreeStoreReader, CachedUmcTreeStore,
        VersionMetadata,
    };
    use crate::processes::dagknight::umc_voting::SignedWork;
    use crate::processes::reachability::tests::{DagBlock, DagBuilder};
    use itertools::Itertools;
    use kaspa_consensus_core::blockhash::{BlockHashExtensions, ORIGIN};
    use kaspa_consensus_core::header::Header;
    use kaspa_database::create_temp_db;
    use kaspa_database::prelude::{CachePolicy, ConnBuilder, DB, StoreResult, VersionMap, VersionNamespaces};
    use kaspa_database::utils::DbLifetime;
    use kaspa_math::Uint192;
    use num_traits::Zero;
    use parking_lot::RwLock;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::fs::File;
    use std::str::FromStr;

    #[test]
    fn test_k_colouring_lock_key_new() {
        let cg: Hash = 1_u64.into();
        let k = 5;

        let committed = KColouringLockKey::new(cg, k, false);
        assert_eq!(committed.conflict_genesis(), cg);
        assert!(!committed.is_free_search());

        let free = KColouringLockKey::new(cg, k, true);
        assert_eq!(free.conflict_genesis(), cg);
        assert!(free.is_free_search());
    }

    #[test]
    fn test_k_colouring_lock_key_equality() {
        let cg: Hash = 1_u64.into();
        let other_cg: Hash = 2_u64.into();
        let k1 = 5;
        let k2 = 10;

        let key1 = KColouringLockKey::new(cg, k1, false);
        let key2 = KColouringLockKey::new(cg, k1, false);
        assert_eq!(key1, key2);

        // Different CG should yield different keys
        let key3 = KColouringLockKey::new(other_cg, k1, false);
        assert_ne!(key1, key3);

        // Different K should yield different keys
        let key4 = KColouringLockKey::new(cg, k2, false);
        assert_ne!(key1, key4);

        // Free search key should differ from committed key with same CG and K
        let key5 = KColouringLockKey::new(cg, k1, true);
        assert_ne!(key1, key5);
    }

    #[test]
    fn test_get_k_colouring_locks_singleton() {
        let map1 = get_k_colouring_locks();
        let map2 = get_k_colouring_locks();
        assert!(std::ptr::eq(map1, map2), "get_k_colouring_locks should return the same singleton map");
    }

    #[test]
    fn test_cleanup_k_colouring_locks_removes_unused() {
        let map = get_k_colouring_locks();
        let key = KColouringLockKey::new(100_u64.into(), 5, false);
        let lock = Arc::new(RwLock::new(()));
        map.insert(key.clone(), lock.clone());

        assert!(map.contains_key(&key), "Key should exist in map");

        drop(lock); // Now only 1 strong ref remains (the one in the map)
        cleanup_k_colouring_locks();
        assert!(!map.contains_key(&key), "Unused lock should be cleaned up");
    }

    #[test]
    fn test_cleanup_k_colouring_locks_keeps_used() {
        let map = get_k_colouring_locks();
        let key = KColouringLockKey::new(200_u64.into(), 5, false);
        let lock = Arc::new(RwLock::new(()));
        map.insert(key.clone(), lock.clone());

        // Acquire the lock to simulate active usage
        let _guard = lock.read();
        assert!(map.contains_key(&key), "Key should exist in map");

        cleanup_k_colouring_locks();
        // Should still be present because `_guard` holds an active reference
        assert!(map.contains_key(&key), "Active lock should be preserved");

        drop(_guard);
        drop(lock); // Drop our reference so only the map's reference remains
        cleanup_k_colouring_locks();
        assert!(!map.contains_key(&key), "Lock should be cleaned up after all external references are dropped");
    }

    /// Test that `find_last_known_tips` correctly uses chain ancestry (committed)
    /// vs DAG ancestry (free_search) when traversing back from tips.
    ///
    /// DAG structure:
    ///
    ///         A <= B <= D <= F
    ///          \\          /
    ///            \\      /
    ///        Z <- C <= E <= W
    ///         \    \\      /
    ///          \    G    /
    ///           \    \  /
    ///            Y <= X
    ///
    /// Selected parents:
    /// - A: ORIGIN, B: A, D: B, Z: ORIGIN
    /// - C: A (agrees with A), E: C
    /// - Y: Z, X: Y (X's chain is X→Y→Z→ORIGIN, NOT through A)
    /// - F: D, W: E
    ///
    /// Parents:
    /// - A:[ORIGIN], B:[A], D:[B], F:[D,E]
    /// - Z:[ORIGIN], C:[A,Z], E:[C], W:[X,E]
    /// - G:[C]
    /// - Y:[Z], X:[Y,G]
    ///
    /// Chain ancestry from A: A→B→D, A→C→E, A→C→G
    /// X is NOT a chain descendant of A (its chain is X→Y→Z→ORIGIN)
    /// Y is NOT a DAG descendant of A (its only parents lead to ORIGIN)
    ///
    /// Records filled for: A, B, C, D, E, G, Y, Z, X
    /// F and W are tips (no records)
    ///
    /// TEST with tips = [F, W]:
    /// - free_search=false: find_last_known_tips returns [D, E, G]
    ///   (F→D,E; W→X,E. X is a recorded diamond: out of zone, so it is walked
    ///   through, not collected. G is recorded and in zone (A→C→G), and X is
    ///   the only connector to it, so G is collected as the boundary of that
    ///   branch. Y is pruned: not a DAG descendant of A.)
    /// - free_search=true: find_last_known_tips returns [D, E, X]
    ///   (no chain scoping: X has data and is a DAG ancestor of W, so X is
    ///   collected and stops the branch before G)
    #[test]
    fn test_find_last_known_tips_uses_correct_ancestry_type() {
        let hash_a: Hash = 1_u64.into(); // root
        let hash_b: Hash = 2_u64.into();
        let hash_d: Hash = 3_u64.into();
        let hash_z: Hash = 4_u64.into();
        let hash_c: Hash = 5_u64.into();
        let hash_e: Hash = 6_u64.into();
        let hash_g: Hash = 7_u64.into();
        let hash_y: Hash = 8_u64.into();
        let hash_x: Hash = 9_u64.into();
        let hash_f: Hash = 10_u64.into();
        let hash_w: Hash = 11_u64.into();

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map.clone()));
        let headers_store = Arc::new(MemoryHeaderStore::new());
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();

        // Build DAG
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::new(hash_a, vec![ORIGIN]));
            builder.add_block(DagBlock::new(hash_z, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(hash_b, vec![hash_a]), hash_a);
            builder.add_block_with_selected_parent(DagBlock::new(hash_c, vec![hash_a, hash_z]), hash_a);
            builder.add_block_with_selected_parent(DagBlock::new(hash_d, vec![hash_b]), hash_b);
            builder.add_block_with_selected_parent(DagBlock::new(hash_e, vec![hash_c]), hash_c);
            builder.add_block_with_selected_parent(DagBlock::new(hash_y, vec![hash_z]), hash_z);
            builder.add_block_with_selected_parent(DagBlock::new(hash_g, vec![hash_c]), hash_c);
            builder.add_block_with_selected_parent(DagBlock::new(hash_x, vec![hash_y, hash_g]), hash_y);
            builder.add_block_with_selected_parent(DagBlock::new(hash_f, vec![hash_d, hash_e]), hash_d); // Tip
            builder.add_block_with_selected_parent(DagBlock::new(hash_w, vec![hash_x, hash_e]), hash_e); // Tip

            // Insert headers with valid bits
            for (hash, parents) in [
                (hash_a, vec![]),
                (hash_b, vec![hash_a]),
                (hash_d, vec![hash_b]),
                (hash_z, vec![]),
                (hash_c, vec![hash_a, hash_z]),
                (hash_e, vec![hash_c]),
                (hash_y, vec![hash_z]),
                (hash_x, vec![hash_y, hash_g]),
                (hash_g, vec![hash_c]),
                (hash_f, vec![hash_d, hash_e]),
                (hash_w, vec![hash_x, hash_e]),
            ] {
                let mut header = Header::from_precomputed_hash(hash, parents);
                header.bits = 0x207fffff;
                headers_store.insert(Arc::new(header));
            }
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations.clone(), reachability_service.clone(), hash_a);

        // Create both managers sharing the same stores
        let tree_store = bare_tree();
        let manager_committed = ConflictZoneManager::new(
            0,
            hash_a,
            coloring_store.clone(),
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            tree_store.clone(),
        );

        let manager_free: ConflictZoneManager<_, _, _, _> = ConflictZoneManager::with_free_search(
            0,
            hash_a,
            coloring_store.clone(),
            headers_store.clone(),
            relations_service,
            reachability_service,
            true,
        );

        // Initialize root and fill records for all blocks except tips F and W
        manager_committed.init_root();
        manager_free.init_root();

        // Fill records for non-tip blocks
        for (hash, selected_parent) in [
            (hash_b, hash_a),
            (hash_d, hash_b),
            (hash_z, ORIGIN),
            (hash_c, hash_a),
            (hash_g, hash_c),
            (hash_e, hash_c),
            (hash_y, hash_z),
            (hash_x, hash_y),
        ] {
            let cd = ColoringData::new_with_selected_anchor(selected_parent, 0);
            manager_committed.insert(hash, Arc::new(cd.clone())).unwrap();
            manager_free.insert(hash, Arc::new(cd)).unwrap();
        }

        // Tips are F and W (no records yet)
        let tips = vec![hash_f, hash_w];

        // CG-scoped committed LKT: the walk prunes non-descendants of A, collects recorded
        // chain descendants, and walks through everything else. X is reached from W: recorded
        // but its chain goes through Z, not A, so it is out of zone and walked through. G,
        // recorded and in zone (A→C→G), lies below X, the only connector to it, and is
        // collected as the boundary of that branch.
        let (roots_committed, _) = manager_committed.find_last_known_tips(&tips);
        assert_eq!(roots_committed.len(), 3, "Committed LKT should find D, E and G");
        assert!(roots_committed.contains(&hash_d));
        assert!(roots_committed.contains(&hash_e));
        assert!(roots_committed.contains(&hash_g));
        assert!(!roots_committed.contains(&hash_x));

        // Free search LKT: no chain scoping, so X (recorded, DAG ancestor of W) is collected
        // and stops the branch before G.
        let (roots_free, _) = manager_free.find_last_known_tips(&tips);
        assert_eq!(roots_free.len(), 3, "Free search should find D, E, X");
        assert!(roots_free.contains(&hash_d));
        assert!(roots_free.contains(&hash_e));
        assert!(roots_free.contains(&hash_x));
    }

    /// Test demonstrating the key difference between free_search and committed search.
    ///
    /// DAG structure:
    ///
    ///        A (conflict genesis)
    ///       / \
    ///      B   Z
    ///      |   |
    ///      C   Y
    ///      | \ |
    ///      D   X
    ///
    ///
    /// The tips are [D, X].
    ///
    /// Committed search restricts X to agreeing anchors and selects Y.
    /// Free search also considers C, whose diamond scores higher.
    #[test]
    fn test_free_search_considers_non_agreeing_parents() {
        use crate::processes::reachability::tests::{DagBlock, DagBuilder};

        let hash_a: Hash = 1_u64.into(); // conflict genesis
        let hash_b: Hash = 2_u64.into();
        let hash_c: Hash = 3_u64.into();
        let hash_d: Hash = 4_u64.into();
        let hash_z: Hash = 5_u64.into();
        let hash_y: Hash = 6_u64.into();
        let hash_x: Hash = 7_u64.into();

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        let headers_store = Arc::new(MemoryHeaderStore::new());

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations_store = MemoryRelationsStore::new();

        // Build DAG for committed search
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations_store);
            builder.init();
            builder.add_block(DagBlock::new(hash_a, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(hash_b, vec![hash_a]), hash_a);
            builder.add_block_with_selected_parent(DagBlock::new(hash_c, vec![hash_b]), hash_b);
            builder.add_block_with_selected_parent(DagBlock::new(hash_d, vec![hash_c]), hash_c);
            builder.add_block_with_selected_parent(DagBlock::new(hash_z, vec![hash_a]), hash_a);
            builder.add_block_with_selected_parent(DagBlock::new(hash_y, vec![hash_z]), hash_z);
            builder.add_block_with_selected_parent(DagBlock::new(hash_x, vec![hash_y, hash_c]), hash_y);

            let insert_header_with_work =
                |hash: Hash, parents: Vec<Hash>, bits: u32, store: &Arc<MemoryHeaderStore>, blue_work: BlueWorkType| {
                    let mut header = Header::from_precomputed_hash(hash, parents);
                    header.bits = bits;
                    header.blue_work = blue_work;
                    store.insert(Arc::new(header));
                };

            insert_header_with_work(hash_a, vec![], 0x207fffff, &headers_store, 0.into());
            // Note the higher bits here to make this side have higher blue work, but not be the committed side
            insert_header_with_work(hash_b, vec![hash_a], 0x204fffff, &headers_store, 1.into());
            insert_header_with_work(hash_c, vec![hash_b], 0x207fffff, &headers_store, 3.into());
            insert_header_with_work(hash_d, vec![hash_b], 0x207fffff, &headers_store, 4.into());

            insert_header_with_work(hash_z, vec![hash_a], 0x207fffff, &headers_store, 1.into());
            insert_header_with_work(hash_y, vec![hash_z], 0x207fffff, &headers_store, 2.into());
            insert_header_with_work(hash_x, vec![hash_c, hash_y], 0x207fffff, &headers_store, 6.into());
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations_store.clone(), reachability_service.clone(), hash_a);

        // Create committed manager (free_search = false)
        let tree_store = bare_tree();
        let manager_committed = ConflictZoneManager::new(
            0,
            hash_a,
            coloring_store.clone(),
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            tree_store.clone(),
        );

        // Create free search manager (free_search = true)
        let manager_free: ConflictZoneManager<_, _, _, _> = ConflictZoneManager::with_free_search(
            0,
            hash_a,
            coloring_store,
            headers_store,
            relations_service,
            reachability_service,
            true,
        );
        assert!(manager_free.is_free_search(), "Manager should have free_search=true");

        // Pre-populate the store with blocks (simulating that they were already processed)
        // For committed search
        manager_committed.init_root();

        // Now fill zone data (single CG-scoped fill over all tips)
        let tips = vec![hash_x, hash_d];
        manager_committed.fill_zone_data(&tips);
        manager_free.fill_zone_data(&tips);

        let committed_anchor = manager_committed.get_selected_anchor(hash_x).unwrap();
        let free_anchor = manager_free.get_selected_anchor(hash_x).unwrap();

        // In committed search, X's NCA is Y, so only Y agrees — the diamond search anchors X at Y.
        assert_eq!(
            committed_anchor, hash_y,
            "In committed search, X's anchor must be Y (the only maximal parent agreeing with X's NCA)"
        );

        // In free search every maximal parent agrees; the diamond search scores C's open diamond
        // to X higher than Y's, so X anchors at C (even though C is not on X's committed chain).
        assert_eq!(
            free_anchor, hash_c,
            "In free search, X's anchor should be C (the diamond search finds C's open diamond to X scores higher than Y's)"
        );
    }

    /// Demonstrate how even when there is a single agreeing maximal parent, it's possible
    /// to choose an ancestor of that single agreeing maximal parent that scores higher
    /// than the agreeing parent itself.
    ///
    /// Topology (selected parents on the chain edges):
    ///
    /// ```text
    ///        g            <- conflict genesis (root)
    ///       / \
    ///      a   y
    ///     / \ /
    ///    b   z            <- z's parents are [a, y], selected parent y
    ///     \ /
    ///      c              <- c's parents are [b, z], selected parent b
    /// ```
    ///
    /// Chain: c -> b -> a -> g and z -> y -> g. C's NCA is therefore a, so only b agrees:
    /// `maximal == [b]` (len 1, shortcut fires) while `parents == [b, z]` (len 2).
    #[test]
    fn test_find_better_ancestor_when_one_agreeing_parent() {
        let g: Hash = 1_u64.into(); // conflict genesis
        let a: Hash = 2_u64.into();
        let y: Hash = 3_u64.into();
        let b: Hash = 4_u64.into();
        let z: Hash = 5_u64.into();
        let c: Hash = 6_u64.into();

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations_store = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations_store);
            builder.init();
            builder.add_block(DagBlock::new(g, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(a, vec![g]), g);
            builder.add_block_with_selected_parent(DagBlock::new(y, vec![g]), g);
            builder.add_block_with_selected_parent(DagBlock::new(b, vec![a]), a);
            builder.add_block_with_selected_parent(DagBlock::new(z, vec![a, y]), y);
            builder.add_block_with_selected_parent(DagBlock::new(c, vec![b, z]), b);
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            // Equal individual work for every block (same bits) so the comparison isolates the
            // packet effect: A's open diamond {B, Z} adds two blocks of work that B's empty
            // packet cannot match.
            let set_header = |hash: Hash, parents: Vec<Hash>| {
                let mut header = Header::from_precomputed_hash(hash, parents);
                header.bits = 0x207fffff;
                headers_store.insert(Arc::new(header));
            };
            set_header(g, vec![]);
            set_header(a, vec![g]);
            set_header(y, vec![g]);
            set_header(b, vec![a]);
            set_header(z, vec![a, y]);
            set_header(c, vec![b, z]);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations_store, reachability_service.clone(), g);

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        // Committed manager rooted at the conflict genesis g, k = 1 (so q = k + 1 = 2).
        let manager = ConflictZoneManager::new(
            1,
            g,
            coloring_store,
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            bare_tree(),
        );
        manager.init_root();
        manager.fill_zone_data(&[c]);

        // C's parents are B and Z; C's NCA is A, so only B agrees.
        let parents: Vec<Hash> = manager.relations_store.get_parents(c).unwrap().iter().copied().collect();
        assert_eq!(parents.len(), 2, "C must have two maximal parents");
        let nca = manager.reachability_service.get_next_chain_ancestor(c, manager.root);
        assert_eq!(nca, a, "C's NCA is A, the chain child of the conflict genesis on C's chain");

        // C has two maximal parents, so the shortcut (gated on parents.len() == 1) does not
        // fire. The search runs and anchors C at the deeper ancestor A — the single agreeing
        // parent B is no longer taken on faith — collecting the open diamond {B, Z}.
        let cd = manager.find_selected_anchor(&parents, 1, Some(nca), Some(c));
        assert_eq!(cd.selected_anchor, a, "the search anchors C at the deeper ancestor A, not the single agreeing parent B");
        // Equal individual work, so the tie is broken by the reverse-topological (larger-hash-first)
        // order: Z (5) precedes B (4). The record's blues are the anchor plus the packet reversed.
        assert_eq!(
            cd.blues.iter().copied().collect::<Vec<Hash>>(),
            vec![a, b, z],
            "C's blues are the anchor A plus the open diamond {{Z, B}}, ties broken larger-hash-first"
        );

        // But anchoring at A — reachable through B — collects the open diamond {B, Z} and scores
        // strictly higher. value(a) = W(a) + packet_work(a), scored exactly as the search does.
        let value_of = |anchor: Hash| -> BlueWorkType {
            let packet = manager.take_packet(anchor, &parents, 2);
            let packet_work: BlueWorkType = packet.iter().copied().map(|x| manager.block_work(x)).sum();
            manager.get_data(anchor).unwrap().blue_work + packet_work
        };
        let value_a = value_of(a);
        let value_b = value_of(b);
        assert!(value_a > value_b, "anchoring C at A (value {value_a}) must beat the shortcut's anchor B (value {value_b})");
    }

    /// (id, parents, blue_work, bits, blue_score, daa_score, selected_parent)
    type JsonTestBlock<SP = Hash> = (Hash, Vec<Hash>, Uint192, u32, u64, u64, SP);

    #[test]
    fn test_czm_lkt_correctness() {
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers_store = Arc::new(MemoryHeaderStore::new());

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map.clone()));

        let mut builder = DagBuilder::new(&mut reachability, &mut relations);
        builder.init();

        let mut add_block = |hash, parents: Vec<Hash>, blue_work, bits, blue_score, daa_score, selected_parent: Hash| -> Hash {
            let mut header = Header::from_precomputed_hash(hash, parents.clone());
            header.bits = bits;
            header.blue_work = blue_work;
            header.blue_score = blue_score;
            header.daa_score = daa_score;
            headers_store.insert(Arc::new(header));

            builder.add_block_with_selected_parent(DagBlock::new(hash, parents.clone()), selected_parent);
            hash
        };

        let json_filename = "test_conflict_lkt.json";
        let file = File::open(json_filename).expect("Unable to open JSON file");
        let json_data: serde_json::Value = serde_json::from_reader(file).expect("Unable to parse JSON");

        let tips: Vec<Hash> =
            json_data["tips"].as_array().unwrap().iter().map(|t| Hash::from_str(t.as_str().unwrap()).unwrap()).collect();

        let blocks = json_data["blocks"].as_array().expect("Blocks is not an array");

        let test_blocks: Vec<JsonTestBlock> = blocks
            .iter()
            .map(|block| {
                let id = Hash::from_str(block["id"].as_str().unwrap()).unwrap();
                let parents: Vec<Hash> = if block["parents"].as_array().map(|a| a.is_empty()).unwrap_or(false) {
                    vec![ORIGIN]
                } else {
                    block["parents"].as_array().unwrap().iter().map(|p| Hash::from_str(p.as_str().unwrap()).unwrap()).collect()
                };
                let blue_work = Uint192::from_u64(block["blue_work"].as_str().unwrap().parse::<u64>().unwrap());
                let bits = u32::from_str_radix(block["bits"].as_str().unwrap(), 16).unwrap();
                let blue_score = u64::from_str(block["blue_score"].as_str().unwrap()).unwrap();
                let daa_score = u64::from_str(block["daa_score"].as_str().unwrap()).unwrap();
                let selected_parent = if block["selected_parent"].is_null() {
                    ORIGIN
                } else {
                    Hash::from_str(block["selected_parent"].as_str().unwrap()).unwrap()
                };
                (id, parents, blue_work, bits, blue_score, daa_score, selected_parent)
            })
            .collect();

        let mut test_blocks = test_blocks;

        test_blocks.sort_by_key(|(_, _, blue_work, _, _, _, _)| *blue_work);

        for (hash, parents, blue_work, bits, blue_score, daa_score, selected_parent) in &test_blocks {
            add_block(*hash, parents.clone(), *blue_work, *bits, *blue_score, *daa_score, *selected_parent);
        }

        let conflict_genesis = Hash::from_str("057554b30009254cc93b2bbadc84d084b148edfe65d58a3b95476062c65b129d").unwrap();

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let fir_relations = FutureIntersectRelations::new(relations, reachability_service.clone(), conflict_genesis);

        let tree_store = bare_tree();
        let czm = ConflictZoneManager::new(
            1,
            conflict_genesis,
            coloring_store,
            headers_store.clone(),
            fir_relations,
            reachability_service,
            tree_store,
        );

        println!("lkt before fill: {:?}", czm.find_last_known_tips(&tips).0);
        czm.fill_zone_data(&tips);
        println!("lkt after fill: {:?}", czm.find_last_known_tips(&tips).0);
    }

    #[test]
    fn test_czm_lkt_correctness_2() {
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers_store = Arc::new(MemoryHeaderStore::new());

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map.clone()));

        let json_filename = "test_captured_k5.json";
        let file = File::open(json_filename).expect("Unable to open JSON file");
        let json_data: serde_json::Value = serde_json::from_reader(file).expect("Unable to parse JSON");

        let tips: Vec<Hash> =
            json_data["tips"].as_array().unwrap().iter().map(|t| Hash::from_str(t.as_str().unwrap()).unwrap()).collect();
        let conflict_genesis = Hash::from_str(json_data["conflict_genesis"].as_str().unwrap()).unwrap();

        // (id, parents, blue_work, bits, blue_score, daa_score, selected_parent)
        let mut test_blocks: Vec<JsonTestBlock<Option<Hash>>> = json_data["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|block| {
                let id = Hash::from_str(block["id"].as_str().unwrap()).unwrap();
                let parents: Vec<Hash> =
                    block["parents"].as_array().unwrap().iter().map(|p| Hash::from_str(p.as_str().unwrap()).unwrap()).collect();
                let blue_work = Uint192::from_u64(block["blue_work"].as_str().unwrap().parse::<u64>().unwrap());
                // bits may be "0x"-prefixed (captured zones) or bare hex
                let bits = u32::from_str_radix(block["bits"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
                let blue_score = u64::from_str(block["blue_score"].as_str().unwrap()).unwrap();
                let daa_score = u64::from_str(block["daa_score"].as_str().unwrap()).unwrap();
                let selected_parent = block["selected_parent"].as_str().map(|s| Hash::from_str(s).unwrap());
                (id, parents, blue_work, bits, blue_score, daa_score, selected_parent)
            })
            .collect();

        // Stand-in blocks for selected parents that are referenced but not in the file
        let known: HashSet<Hash> = test_blocks.iter().map(|(id, ..)| *id).collect();
        let mut external_sps: Vec<Hash> = vec![];
        for sp in test_blocks.iter().filter_map(|(_, _, _, _, _, _, sp)| *sp) {
            if !known.contains(&sp) && !external_sps.contains(&sp) {
                external_sps.push(sp);
            }
        }
        for sp in external_sps {
            // copy the header fields of the first block that references this SP
            let (bw, bits, blue_score, daa_score) = test_blocks
                .iter()
                .find(|(_, _, _, _, _, _, sp_ref)| sp_ref.as_ref() == Some(&sp))
                .map(|(_, _, bw, bits, bs, ds, _)| (*bw, *bits, *bs, *ds))
                .expect("stand-in should have a referrer");
            test_blocks.push((sp, vec![], bw, bits, blue_score, daa_score, None));
        }

        test_blocks.sort_by_key(|(_, _, blue_work, _, _, _, _)| *blue_work);

        let mut builder = DagBuilder::new(&mut reachability, &mut relations);
        builder.init();

        // Insert in topological order (a block only once all its parents are in)
        let mut remaining = test_blocks;
        let mut added: HashSet<Hash> = HashSet::new();
        while let Some(pos) = remaining.iter().position(|(_, parents, ..)| parents.iter().all(|p| p.is_origin() || added.contains(p)))
        {
            let (hash, mut parents, blue_work, bits, blue_score, daa_score, selected_parent) = remaining.remove(pos);
            if parents.is_empty() {
                parents.push(ORIGIN);
            }
            let chain_parent = match selected_parent {
                Some(sp) if parents.contains(&sp) => sp,
                Some(sp) => {
                    // SP filtered out of the zone's parent list: restore it
                    parents.push(sp);
                    sp
                }
                None if parents.len() == 1 => parents[0],
                None => parents.iter().max_by_key(|p| headers_store.get_header(**p).unwrap().blue_work).copied().unwrap(),
            };

            let mut header = Header::from_precomputed_hash(hash, parents.clone());
            header.bits = bits;
            header.blue_work = blue_work;
            header.blue_score = blue_score;
            header.daa_score = daa_score;
            headers_store.insert(Arc::new(header));

            builder.add_block_with_selected_parent(DagBlock::new(hash, parents), chain_parent);
            added.insert(hash);
        }
        assert!(remaining.is_empty(), "DAG is not acyclic: {remaining:?}");

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let fir_relations = FutureIntersectRelations::new(relations, reachability_service.clone(), conflict_genesis);

        let tree_store = bare_tree();
        let czm = ConflictZoneManager::new(
            5,
            conflict_genesis,
            coloring_store,
            headers_store.clone(),
            fir_relations,
            reachability_service,
            tree_store,
        );

        // The captured last-known tips; their LCA is the conflict genesis
        let lkt_tips: Vec<Hash> = [
            "7060636f8d0df73776bcb313bf1d82eaacb3e73019f992b160a8c399f8fc0668",
            "8e742298cd2c0b52fe3d15500ed22bb751fdbfbc3877004f63f5bb88b44d2f53",
            "ecff100eb4017c319a57536cdec0297cc4fcf0b62629cd704506eec7cdfbaf4f",
            "11b3b68baddf89943c302fed1d1a9cb6ab0a2ae6d977f68a67f74aee62caca34",
            "91015a3c99995f8eb65622833aba4ca8842604c28b5b5b1e714c03266f965020",
            "e834b5f79d3f9e626fb1c3dd773a7f2cf5a25268b5dfde61b6effcd9913e41f5",
            "320c2bd043a480994503b9d35abb85654e788a261d2f2c37dbb0184910f301fe",
            "57a75061912b083b0950b91fd517edd331b39148796254cfdfa1d76bcc6c5094",
        ]
        .iter()
        .map(|s| Hash::from_str(s).unwrap())
        .collect();

        let (lkt, zone) = lkt_snapshot(&czm, &lkt_tips, &tips);
        println!("lkt base: lkt={:?} zone={:?}", lkt, zone);

        // A single CG-scoped fill over all zone tips
        czm.fill_zone_data(&tips);
        let (lkt, zone) = lkt_snapshot(&czm, &lkt_tips, &tips);
        println!("lkt after all-tips fill: lkt={:?} zone={:?}", lkt, zone);
    }

    /// Inserts headers with the standard test bits for a list of (hash, parents) blocks.
    fn insert_test_headers(headers_store: &Arc<MemoryHeaderStore>, blocks: &[(Hash, Vec<Hash>)]) {
        for (hash, parents) in blocks {
            let mut header = Header::from_precomputed_hash(*hash, parents.clone());
            header.bits = 0x207fffff;
            headers_store.insert(Arc::new(header));
        }
    }

    /// A single CG-scoped committed fill colors the ENTIRE zone: every block that is a
    /// chain descendant of the conflict genesis (both conflict sides), not just the
    /// region of one subgroup's NCA. Cross-reference shape: side B (b -> b1) and side A
    /// (a -> a1 -> a2) with a1 cross-referencing b1.
    #[test]
    fn test_cg_scoped_fill_colors_whole_zone() {
        let r: Hash = 1_u64.into();
        let b: Hash = 2_u64.into();
        let b1: Hash = 3_u64.into();
        let a: Hash = 4_u64.into();
        let a1: Hash = 5_u64.into();
        let a2: Hash = 6_u64.into();

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));
        let headers_store = Arc::new(MemoryHeaderStore::new());
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();

        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::new(r, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(b, vec![r]), r);
            builder.add_block_with_selected_parent(DagBlock::new(a, vec![r]), r);
            builder.add_block_with_selected_parent(DagBlock::new(b1, vec![b]), b);
            builder.add_block_with_selected_parent(DagBlock::new(a1, vec![a, b1]), a);
            builder.add_block_with_selected_parent(DagBlock::new(a2, vec![a1]), a1);
        }
        insert_test_headers(
            &headers_store,
            &[(r, vec![ORIGIN]), (b, vec![r]), (b1, vec![b]), (a, vec![r]), (a1, vec![a, b1]), (a2, vec![a1])],
        );

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), r);

        let tree_store = bare_tree();
        let czm = ConflictZoneManager::new(0, r, coloring_store, headers_store, relations_service, reachability_service, tree_store);

        // One fill over all tips colors both sides (an NCA-scoped fill would have left
        // the other side's blocks uncolored).
        czm.fill_zone_data(&[b1, a2]);

        for block in [r, b, b1, a, a1, a2] {
            assert!(czm.has(block), "block {block:?} must be colored by the whole-zone fill");
        }
        // Anchor selection is per-block NCA: the cross-referencing a1 still anchors at a
        // (not b1), because only a agrees with a1's NCA in committed mode.
        assert_eq!(czm.get_selected_anchor(b1).unwrap(), b);
        assert_eq!(czm.get_selected_anchor(a1).unwrap(), a);
        assert_eq!(czm.get_selected_anchor(a2).unwrap(), a1);
    }

    fn lkt_snapshot<
        C: ConflictZoneColoringStore + ConflictZoneColoringStoreReader,
        O: HeaderStoreReader,
        D: RelationsStoreReader + Clone,
        R: ReachabilityStoreReader + Clone,
    >(
        czm: &ConflictZoneManager<C, O, D, R>,
        lkt_tips: &[Hash],
        zone_tips: &[Hash],
    ) -> (Vec<Hash>, Vec<Hash>) {
        (czm.find_last_known_tips(lkt_tips).0, czm.find_last_known_tips(zone_tips).0)
    }

    /// The DFS anchor search must select an optimal anchor: its value `W(a) + packet_work`
    /// equals the maximum over every candidate in the past (brute force), and its packet matches
    /// the recompute for the chosen anchor. Free mode (`nca = None`) so every candidate agrees.
    #[test]
    fn test_run_anchor_search_matches_bruteforce() {
        use crate::processes::reachability::tests::r#gen::generate_complex_dag;

        const K: KType = 3;
        let (genesis, blocks) = generate_complex_dag(0.4, 10.0, 40);

        let to_hash = |id: u64| Hash::from_u64_word(id);
        let genesis_hash = to_hash(genesis);

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(genesis_hash));
            for (id, parents) in &blocks {
                let hash = to_hash(*id);
                let parents_h: Vec<Hash> = parents.iter().copied().map(to_hash).collect();
                builder.add_block(DagBlock::new(hash, parents_h));
            }
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            let mut genesis_header = Header::from_precomputed_hash(genesis_hash, vec![]);
            genesis_header.bits = 0x207fffff;
            headers_store.insert(Arc::new(genesis_header));
            for (id, parents) in &blocks {
                let hash = to_hash(*id);
                let parents_h: Vec<Hash> = parents.iter().copied().map(to_hash).collect();
                let mut header = Header::from_precomputed_hash(hash, parents_h);
                header.bits = 0x207fffff;
                headers_store.insert(Arc::new(header));
            }
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations.clone(), reachability_service.clone(), genesis_hash);

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        let manager = ConflictZoneManager::new(
            K,
            genesis_hash,
            coloring_store.clone(),
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            bare_tree(),
        );
        manager.init_root();

        let tips: Vec<Hash> = blocks
            .iter()
            .map(|(id, _)| to_hash(*id))
            .filter(|hash| !blocks.iter().any(|(_, parents)| parents.iter().copied().map(to_hash).any(|p| &p == hash)))
            .collect();

        manager.fill_zone_data(&tips);

        // Pick a target block. The search is lazy; the past is materialized here only for the
        // brute-force comparison.
        let target = tips[0];
        let parents: Vec<Hash> = manager.relations_store.get_parents(target).unwrap().iter().copied().collect();
        let q = (K + 1) as usize;
        // The target's past (bounded at the zone root), for the brute-force comparison.
        let from = [manager.root];
        let past: Vec<Hash> =
            TopologyIterator::new(&from, &[target], &*manager.headers_store, &manager.relations_store, &manager.reachability_service)
                .filter(|x| *x != target)
                .collect();

        // Two-heap result (free mode: nca = None, so every candidate agrees).
        let (anchor, packet, _) = manager.run_anchor_search(q, &parents, None);

        // Brute force: the best value over every candidate in the past, on the scale
        // W_k(a) + packet work, where W_k(a) is the anchor's stored inclusive blue_work.
        let mut best_value = BlueWorkType::default();
        for &a in &past {
            let wa = manager.get_data(a).unwrap().blue_work;
            let packet = manager.take_packet(a, &parents, q);
            let packet_work: BlueWorkType = packet.iter().copied().map(|x| manager.block_work(x)).sum();
            best_value = best_value.max(wa + packet_work);
        }

        // The two-heap anchor must achieve the brute-force best value, and its packet must match recompute.
        let anchor_wa = manager.get_data(anchor).unwrap().blue_work;
        let anchor_packet_work: BlueWorkType = packet.iter().copied().map(|x| manager.block_work(x)).sum();
        assert_eq!(anchor_wa + anchor_packet_work, best_value, "two-heap anchor is not optimal");

        let expected_packet = manager.take_packet(anchor, &parents, q);
        assert_eq!(packet, expected_packet, "two-heap packet does not match recompute for the chosen anchor");
    }

    /// For any coloring, where B extends the coloring of A, the extended coloring must satisfy:
    /// - {blues ∩ reds} = ∅
    /// - {blues ∪ reds} = Past(B) \ Past(A) = Past(B) ∩ Antipast(A)
    /// - blues and reds are in consensus order
    ///
    /// This test exercises that required property. Random DAG is intentional to ensure the property
    /// is respected on any topology.
    #[test]
    fn test_coloring_partition_property() {
        use crate::processes::reachability::tests::r#gen::generate_complex_dag;

        const K: KType = 5;
        let (genesis, blocks) = generate_complex_dag(0.4, 10.0, 50);

        let to_hash = |id: u64| Hash::from_u64_word(id);
        let root = to_hash(genesis);

        let all_hashes: Vec<Hash> = std::iter::once(root).chain(blocks.iter().map(|(id, _)| to_hash(*id))).collect();

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));
        let headers_store = Arc::new(MemoryHeaderStore::new());
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();

        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(root));
            for (id, parents) in &blocks {
                let hash = to_hash(*id);
                let parents_h: Vec<Hash> = parents.iter().copied().map(to_hash).collect();
                builder.add_block(DagBlock::new(hash, parents_h));
            }
        }
        {
            let mut root_header = Header::from_precomputed_hash(root, vec![]);
            root_header.bits = 0x207fffff;
            root_header.blue_work = BlueWorkType::from_u64(genesis);
            headers_store.insert(Arc::new(root_header));
            for (id, parents) in &blocks {
                let hash = to_hash(*id);
                let parents_h: Vec<Hash> = parents.iter().copied().map(to_hash).collect();
                let mut header = Header::from_precomputed_hash(hash, parents_h);
                header.bits = 0x207fffff;
                header.blue_work = BlueWorkType::from_u64(*id);
                headers_store.insert(Arc::new(header));
            }
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations.clone(), reachability_service.clone(), root);

        let manager: ConflictZoneManager<_, _, _, _> = ConflictZoneManager::with_free_search(
            K,
            root,
            coloring_store,
            headers_store,
            relations_service,
            reachability_service.clone(),
            true,
        );

        // Tips = the zone blocks that are no other block's parent.
        let tips: Vec<Hash> = all_hashes
            .iter()
            .copied()
            .filter(|hash| !blocks.iter().any(|(_, parents)| parents.iter().copied().map(to_hash).any(|p| p == *hash)))
            .collect();
        assert!(!tips.is_empty(), "zone must have at least one tip");

        manager.fill_zone_data(&tips);

        // The zone: every block in the future of the root (inclusive).
        let zone: BlockHashSet = all_hashes.iter().copied().filter(|&x| reachability_service.is_dag_ancestor_of(root, x)).collect();
        assert_eq!(zone.len(), all_hashes.len(), "every generated block must lie in the zone");

        // Strict past of x, restricted to the zone.
        let past_of = |x: Hash| -> BlockHashSet {
            zone.iter().copied().filter(|&y| y != x && reachability_service.is_dag_ancestor_of(y, x)).collect()
        };

        for &b in &all_hashes {
            if b == root {
                continue; // The conflict genesis is the base case.
            }
            let cd = manager.get_data(b).unwrap_or_else(|e| panic!("block {b:?} must be colored: {e}"));
            let blues: BlockHashSet = cd.blues.iter().copied().collect();
            let reds: BlockHashSet = cd.reds.iter().copied().collect();
            let a = cd.selected_anchor;

            // 1. Disjointness: blues and reds never overlap.
            let overlap = &blues & &reds;
            assert!(overlap.is_empty(), "block {b:?} (anchor {a:?}): blues ∩ reds = {overlap:?}");

            // 2. Coverage: blues ∪ reds == Past(b) \ Past(a)  (= Past(b) ∩ Antipast(a)).
            let expected = &past_of(b) - &past_of(a);
            let actual = &blues | &reds;
            assert_eq!(
                actual,
                expected,
                "block {b:?} (anchor {a:?}): blues ∪ reds ≠ Past(b) \\ Past(a); missing {:?}, extra {:?}",
                &expected - &actual,
                &actual - &expected
            );

            // 3. Consensus Order: blues and reds are in consensus order
            cd.blues.iter().tuple_windows().for_each(|(&i, &j)| {
                assert!(
                    !reachability_service.is_dag_ancestor_of(j, i),
                    "BLUES | {j} is an unexpected ancestor of {i} | not in consensus order"
                );
            });
            cd.reds.iter().tuple_windows().for_each(|(&i, &j)| {
                assert!(
                    !reachability_service.is_dag_ancestor_of(j, i),
                    "REDS | {j} is an unexpected ancestor of {i} | not in consensus order"
                );
            });
        }
    }

    /// The open diamond of `anchor` relative to the target is yielded in descending topology
    /// order, pruning branches outside the anchor's future. Worked example:
    /// 1<-2<-3<-4<-5, 2<-6<-5; anchor 2, target 5.
    #[test]
    fn test_open_diamond_worked_example() {
        let to_hash = |id: u64| Hash::from_u64_word(id);
        let genesis = to_hash(1);
        let b2 = to_hash(2);
        let b3 = to_hash(3);
        let b4 = to_hash(4);
        let b5 = to_hash(5);
        let b6 = to_hash(6);

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(genesis));
            builder.add_block(DagBlock::new(b2, vec![genesis]));
            builder.add_block(DagBlock::new(b3, vec![b2]));
            builder.add_block(DagBlock::new(b4, vec![b3]));
            builder.add_block(DagBlock::new(b6, vec![b2]));
            builder.add_block(DagBlock::new(b5, vec![b4, b6]));
        }

        // Distinct topology keys so the descending-T order is unambiguous: 1->1, 2->2, 3->3, 4->4, 5->5, 6->6.
        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            let set_work = |h: Hash, w: u64, parents: Vec<Hash>| {
                let mut header = Header::from_precomputed_hash(h, parents);
                header.blue_work = BlueWorkType::from_u64(w);
                headers_store.insert(Arc::new(header));
            };
            set_work(genesis, 1, vec![]);
            set_work(b2, 2, vec![genesis]);
            set_work(b3, 3, vec![b2]);
            set_work(b4, 4, vec![b3]);
            set_work(b6, 6, vec![b2]);
            set_work(b5, 5, vec![b4, b6]);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), genesis);

        // Target 5's parents are [4, 6]. The open diamond of anchor 2 relative to target 5 is
        // D(2) = Future(2) ∩ Past(5) = {3, 4, 6}. Descending T: 6 (T=6), 4 (T=4), 3 (T=3).
        let from = [b2];
        let to = [b5];
        let iter = TopologyIterator::new(&from, &to, &*headers_store, &relations_service, &reachability_service)
            .reverse()
            .filter(|x| *x != b2 && *x != b5);
        let result: Vec<Hash> = iter.collect();
        assert_eq!(result, vec![b6, b4, b3]);
    }

    /// The open diamond excludes the anchor itself and prunes any branch that leaves the
    /// anchor's future: a block not a descendant of the anchor is skipped and its parents are not
    /// enqueued, so nothing above it is reached.
    #[test]
    fn test_open_diamond_excludes_anchor_and_prunes() {
        let to_hash = |id: u64| Hash::from_u64_word(id);
        let genesis = to_hash(1);
        let b2 = to_hash(2);
        let b3 = to_hash(3);
        let b4 = to_hash(4);
        let b5 = to_hash(5);
        let b6 = to_hash(6);

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(genesis));
            builder.add_block(DagBlock::new(b2, vec![genesis]));
            builder.add_block(DagBlock::new(b3, vec![b2]));
            builder.add_block(DagBlock::new(b4, vec![b3]));
            builder.add_block(DagBlock::new(b6, vec![b2]));
            builder.add_block(DagBlock::new(b5, vec![b4, b6]));
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            let set_work = |h: Hash, w: u64, parents: Vec<Hash>| {
                let mut header = Header::from_precomputed_hash(h, parents);
                header.blue_work = BlueWorkType::from_u64(w);
                headers_store.insert(Arc::new(header));
            };
            set_work(genesis, 1, vec![]);
            set_work(b2, 2, vec![genesis]);
            set_work(b3, 3, vec![b2]);
            set_work(b4, 4, vec![b3]);
            set_work(b6, 6, vec![b2]);
            set_work(b5, 5, vec![b4, b6]);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), genesis);

        // Anchor 3: D(3) = Future(3) ∩ Past(5) = {4}. The anchor 3 is excluded, and the side
        // branch 6 (not a descendant of 3) is pruned — its parent 2 is never reached.
        let from = [b3];
        let to = [b5];
        let iter = TopologyIterator::new(&from, &to, &*headers_store, &relations_service, &reachability_service)
            .reverse()
            .filter(|x| *x != b3 && *x != b5);
        let result: Vec<Hash> = iter.collect();
        assert_eq!(result, vec![b4]);
    }

    /// `take_packet` collects the first `q` yields of the open-diamond iterator, so a larger
    /// diamond is truncated to `q` members in descending-T order.
    #[test]
    fn test_take_packet_truncates_to_q() {
        let to_hash = |id: u64| Hash::from_u64_word(id);
        let genesis = to_hash(1);
        let b2 = to_hash(2);
        let b3 = to_hash(3);
        let b4 = to_hash(4);
        let b5 = to_hash(5);
        let b6 = to_hash(6);

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(genesis));
            builder.add_block(DagBlock::new(b2, vec![genesis]));
            builder.add_block(DagBlock::new(b3, vec![b2]));
            builder.add_block(DagBlock::new(b4, vec![b3]));
            builder.add_block(DagBlock::new(b6, vec![b2]));
            builder.add_block(DagBlock::new(b5, vec![b4, b6]));
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            let set_work = |h: Hash, w: u64, parents: Vec<Hash>| {
                let mut header = Header::from_precomputed_hash(h, parents);
                header.blue_work = BlueWorkType::from_u64(w);
                headers_store.insert(Arc::new(header));
            };
            set_work(genesis, 1, vec![]);
            set_work(b2, 2, vec![genesis]);
            set_work(b3, 3, vec![b2]);
            set_work(b4, 4, vec![b3]);
            set_work(b6, 6, vec![b2]);
            set_work(b5, 5, vec![b4, b6]);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), genesis);
        let manager = ConflictZoneManager::new(
            1,
            genesis,
            Arc::new(MemoryConflictZoneColoringStore::new(RefCell::new(HashMap::new()))),
            headers_store,
            relations_service,
            reachability_service,
            bare_tree(),
        );

        // D(2) = {3, 4, 6}; q = 1 keeps only the top by descending T = {6}.
        // `tips` is the endpoint's parents (b5's parents), matching production: the endpoint
        // itself would leak into the open diamond.
        let tips: Vec<Hash> = vec![b4, b6];
        let packet = manager.take_packet(b2, &tips, 1);
        assert_eq!(packet, vec![b6]);
    }

    /// Reproduction of the "Why cardinality saturation fails with work" counterexample
    /// (reference fixture `weighted_saturation`):
    ///
    /// ~~~text
    /// r(1) → h(3) → u(7), v(7)
    /// r(1) → s(4) → x(10)
    /// r(1) → t(4) → y(10)
    /// u,v,x,y → b(1)
    /// ~~~
    ///
    /// k = 1 (q = 2). The packet queue is ordered by accumulated strict-past chain work
    /// (`header.blue_work`): T(x)=T(y)=5 and T(u)=T(v)=4, so x, y precede u, v. The first
    /// saturated anchor is h (packet {u,v}, candidate work 19);
    /// cardinality saturation must not stop the search — the root wins later with packet
    /// {x,y} and candidate work 22. The guaranteed bound holds with u_b = 10 and Δ = 20.
    ///
    /// Convention: the engine's `ColoringData.blue_work(x)` is the inclusive `W_k(x)` — the
    /// total individual work of x's blue set, endpoint included — matching the reference record's
    /// `score` directly. A search candidate value equals the candidate work at b minus `w(b)` (a
    /// constant offset the search omits); candidates are ranked by the stored `W_k(a)`.
    ///
    /// Packet order within T ties: the reference emits the smaller block ID first (`(x, y)`),
    /// while `SortableBlock` emits the larger hash first (`[y, x]`) — the recorded deviation.
    /// The selected set and its work are identical.
    #[test]
    fn test_weighted_saturation_counterexample() {
        // Compact-bits encodings realizing the exact individual work values.
        // calc_work(bits) = floor(2^256 / (target + 1)); for exponent 32, target =
        // mantissa * 2^232, so work = floor(2^24 / mantissa). Work 1 needs target >= 2^255,
        // unreachable at exponent 32; exponent 33 with mantissa 40000 gives target =
        // 40000 * 2^240.
        const BITS_W1: u32 = (33 << 24) | 40000;
        const BITS_W3: u32 = (32 << 24) | 5000000;
        const BITS_W4: u32 = (32 << 24) | 4000000;
        const BITS_W7: u32 = (32 << 24) | 2300000;
        const BITS_W10: u32 = (32 << 24) | 1600000;
        assert_eq!(calc_work(BITS_W1), BlueWorkType::from_u64(1));
        assert_eq!(calc_work(BITS_W3), BlueWorkType::from_u64(3));
        assert_eq!(calc_work(BITS_W4), BlueWorkType::from_u64(4));
        assert_eq!(calc_work(BITS_W7), BlueWorkType::from_u64(7));
        assert_eq!(calc_work(BITS_W10), BlueWorkType::from_u64(10));

        const K: KType = 1;
        let h_of = |id: u64| Hash::from_u64_word(id);
        let (r, h, u, v, s, x, t, y, b) = (h_of(1), h_of(2), h_of(3), h_of(4), h_of(5), h_of(6), h_of(7), h_of(8), h_of(9));

        // (hash, parents, bits, header blue_work = accumulated strict-past work T).
        // T(r) = 0 (empty strict past); T(h)=T(s)=T(t)=1; T(u)=T(v)=4; T(x)=T(y)=5; T(b)=46.
        let blocks: [(Hash, Vec<Hash>, u32, u64); 9] = [
            (r, vec![], BITS_W1, 0),
            (h, vec![r], BITS_W3, 1),
            (u, vec![h], BITS_W7, 4),
            (v, vec![h], BITS_W7, 4),
            (s, vec![r], BITS_W4, 1),
            (x, vec![s], BITS_W10, 5),
            (t, vec![r], BITS_W4, 1),
            (y, vec![t], BITS_W10, 5),
            (b, vec![u, v, x, y], BITS_W1, 46),
        ];

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(r));
            builder.add_block(DagBlock::new(h, vec![r]));
            builder.add_block(DagBlock::new(u, vec![h]));
            builder.add_block(DagBlock::new(v, vec![h]));
            builder.add_block(DagBlock::new(s, vec![r]));
            builder.add_block(DagBlock::new(x, vec![s]));
            builder.add_block(DagBlock::new(t, vec![r]));
            builder.add_block(DagBlock::new(y, vec![t]));
            builder.add_block(DagBlock::new(b, vec![u, v, x, y]));
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        for (hash, parents, bits, topological_key) in blocks {
            let mut header = Header::from_precomputed_hash(hash, parents);
            header.bits = bits;
            header.blue_work = BlueWorkType::from_u64(topological_key);
            headers_store.insert(Arc::new(header));
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), r);
        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));
        let manager: ConflictZoneManager<_, _, _, _> = ConflictZoneManager::with_free_search(
            K,
            r,
            coloring_store,
            headers_store,
            relations_service,
            reachability_service.clone(),
            true,
        );

        manager.fill_zone_data(&[b]);

        // Coloring records. (block, anchor, engine blue_work, blue_score). The blue_work column
        // is the inclusive W and matches the reference fixture's `score` column exactly
        // (1, 4, 11, 11, 5, 15, 5, 15, 22); blue_score is the blue-set cardinality, endpoint
        // included.
        let records: [(Hash, Hash, u64, u64); 9] = [
            (r, ORIGIN, 1, 1),
            (h, r, 4, 2),
            (u, h, 11, 3),
            (v, h, 11, 3),
            (s, r, 5, 2),
            (x, s, 15, 3),
            (t, r, 5, 2),
            (y, t, 15, 3),
            (b, r, 22, 4),
        ];
        for &(hash, anchor, bw, bs) in &records {
            let cd = manager.get_data(hash).unwrap();
            assert_eq!(cd.selected_anchor, anchor, "selected anchor of {hash:?}");
            assert_eq!(cd.blue_work, BlueWorkType::from_u64(bw), "inclusive W_k of {hash:?} (= engine blue_work)");
            assert_eq!(cd.blue_score, bs, "blue-set cardinality of {hash:?}");
        }

        // H(x): max individual work in the inclusive past. The bound inputs at b:
        // u_b = max H(parents) = 10, hence Δ = q * u_b = 20.
        let h_max: [(Hash, u64); 9] = [(r, 1), (h, 3), (u, 7), (v, 7), (s, 4), (x, 10), (t, 4), (y, 10), (b, 10)];
        for &(hash, hm) in &h_max {
            assert_eq!(manager.get_data(hash).unwrap().historical_max_work, BlueWorkType::from_u64(hm), "H of {hash:?}");
        }

        // The expected table, row by row. (anchor, expected packet — ties by larger hash first,
        // engine candidate value = W_k(a) + packet work, candidate work at b = engine
        // value + w(b)).
        let tips: Vec<Hash> = vec![u, v, x, y];
        let wb = BlueWorkType::from_u64(1);
        let table: [(Hash, Vec<Hash>, u64, u64); 8] = [
            (x, vec![], 15, 16),
            (y, vec![], 15, 16),
            (u, vec![], 11, 12),
            (v, vec![], 11, 12),
            (s, vec![x], 15, 16),
            (t, vec![y], 15, 16),
            (h, vec![v, u], 18, 19), // first saturated anchor: q = 2 members
            (r, vec![y, x], 21, 22), // the later root wins
        ];
        for &(anchor, ref expected_packet, engine_value, candidate_at_b) in &table {
            let packet = manager.take_packet(anchor, &tips, 2);
            assert_eq!(packet.as_slice(), expected_packet.as_slice(), "packet of anchor {anchor:?}");
            let packet_work: BlueWorkType = packet.iter().copied().map(|p| manager.block_work(p)).sum();
            let value = manager.get_data(anchor).unwrap().blue_work + packet_work;
            assert_eq!(value, BlueWorkType::from_u64(engine_value), "engine candidate value at {anchor:?}");
            assert_eq!(value + wb, BlueWorkType::from_u64(candidate_at_b), "candidate work at b for anchor {anchor:?}");
            // Every packet obeys the guaranteed bound Δ = 20.
            assert!(packet_work <= BlueWorkType::from_u64(20), "packet work bound violated at {anchor:?}");
        }

        // The search itself (free mode, k = 1): the first saturated anchor h (candidate 19)
        // must not stop it — the root wins with packet {x, y} and candidate work 22.
        let cd = manager.find_selected_anchor(&tips, K, None, None);
        assert_eq!(cd.selected_anchor, r, "the later root must win with work 22, not the saturated anchor h");
        // The record's blues are the anchor plus the packet reversed: the packet {{x, y}} with T
        // ties by larger hash first yields blues [r, x, y].
        assert_eq!(cd.blues.iter().copied().collect::<Vec<Hash>>(), vec![r, x, y], "the search's blues for the target");

        // The packet flows into the coloring: blues = anchor + packet reversed (ascending).
        let cd_b = manager.get_data(b).unwrap();
        assert_eq!(cd_b.blues.iter().copied().collect::<Vec<Hash>>(), vec![r, x, y], "b's blues");
    }

    /// The anchor search must rank candidates by `W_k(a)` — the anchor's inclusive
    /// `ColoringData.blue_work`, i.e. inherited work PLUS the anchor's own individual work
    /// (maximize `W_k(a) + packet work`). Ranking by inherited work alone hides a heavy anchor's
    /// own work and picks a strictly lighter anchor.
    ///
    /// ~~~text
    /// r(1) → h(8)        r(1) → s(4)        h, s → b(11)
    /// ~~~
    ///
    /// k = 0 (q = 1). The optimal anchor for b is h: `W_k(h) = 9` with an empty open
    /// diamond, recorded W(b) = blue_work(b) = 9 + 11 = 20. Ranking by inherited work alone
    /// instead prefers r — packet {s} gives 0 + 4 = 4 > h's inherited 1 — recording
    /// W(b) = 1 + 4 + 11 = 16.
    #[test]
    fn test_anchor_search_ranks_by_inclusive_work() {
        // calc_work(bits): exponent 32 → work = floor(2^24 / mantissa); exponent 33 for work 1.
        // Mantissas avoid exact divisions: the `+1` in floor(2^256/(target+1)) drops exact
        // multiples (e.g. 2^21 would yield 7, not 8).
        const BITS_W1: u32 = (33 << 24) | 40000;
        const BITS_W8: u32 = (32 << 24) | 2097151;
        const BITS_W4: u32 = (32 << 24) | 4194303;
        const BITS_W11: u32 = (32 << 24) | 1525201;
        assert_eq!(calc_work(BITS_W1), BlueWorkType::from_u64(1));
        assert_eq!(calc_work(BITS_W8), BlueWorkType::from_u64(8));
        assert_eq!(calc_work(BITS_W4), BlueWorkType::from_u64(4));
        assert_eq!(calc_work(BITS_W11), BlueWorkType::from_u64(11));

        const K: KType = 0;
        let h_of = |id: u64| Hash::from_u64_word(id);
        let (r, h, s, b) = (h_of(0), h_of(1), h_of(2), h_of(3));

        // (hash, parents, bits, header blue_work = accumulated strict-past work T).
        // T(b) is irrelevant (the target is never a packet member).
        let blocks: [(Hash, Vec<Hash>, u32, u64); 4] =
            [(r, vec![], BITS_W1, 0), (h, vec![r], BITS_W8, 1), (s, vec![r], BITS_W4, 1), (b, vec![h, s], BITS_W11, 13)];

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::genesis(r));
            builder.add_block(DagBlock::new(h, vec![r]));
            builder.add_block(DagBlock::new(s, vec![r]));
            builder.add_block(DagBlock::new(b, vec![h, s]));
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        for (hash, parents, bits, topological_key) in blocks {
            let mut header = Header::from_precomputed_hash(hash, parents);
            header.bits = bits;
            header.blue_work = BlueWorkType::from_u64(topological_key);
            headers_store.insert(Arc::new(header));
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), r);
        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));
        let manager: ConflictZoneManager<_, _, _, _> = ConflictZoneManager::with_free_search(
            K,
            r,
            coloring_store,
            headers_store,
            relations_service,
            reachability_service.clone(),
            true,
        );

        manager.fill_zone_data(&[b]);

        // The record must carry b's full inclusive work: W(b) = W_k(h) + w(b) = 9 + 11 = 20.
        let cd = manager.get_data(b).unwrap();
        assert_eq!(cd.selected_anchor, h, "anchor h (W_k = 9) must beat r (W_k = 1) despite r's packet {s}");
        assert_eq!(cd.blue_work, BlueWorkType::from_u64(20), "blue_work(b) must be the inclusive W(b) = 20, not 16 via r");
        assert_eq!(cd.blue_score, 3, "blue set {{r, h, b}} has cardinality 3");
        assert_eq!(cd.blues.iter().copied().collect::<Vec<Hash>>(), vec![h], "b's blues = [h] (empty packet)");

        // Direct search check (free mode, k = 0).
        let cd_search = manager.find_selected_anchor(&[h, s], K, None, None);
        assert_eq!(cd_search.selected_anchor, h, "the heavy chain must win");
        assert_eq!(
            cd_search.blues.iter().copied().collect::<Vec<Hash>>(),
            vec![h],
            "h's open diamond to b is empty, so the blues are [h]"
        );
    }

    /// The single-parent shortcut must gate on `parents`, not on the agreeing count.
    /// With one agreeing parent among two maximal parents,
    /// the shortcut would anchor X at N with an empty packet ({c, N, X}); the rule
    /// gives anchor c with packet [y, N] ({c, y, N, X}).
    ///
    /// Topology (chain parents on the selected edges):
    ///
    /// ```text
    /// c ─┬─ N ──┐
    ///    └─ y ──┴─ X      parents [N, y], chain parent N, k = 1
    /// ```
    #[test]
    fn test_shortcut_requires_single_maximal_parent() {
        let c: Hash = 1_u64.into(); // conflict genesis
        let n: Hash = 2_u64.into();
        let y: Hash = 3_u64.into();
        let x: Hash = 4_u64.into();

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations_store = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations_store);
            builder.init();
            builder.add_block(DagBlock::new(c, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(n, vec![c]), c);
            builder.add_block_with_selected_parent(DagBlock::new(y, vec![c]), c);
            builder.add_block_with_selected_parent(DagBlock::new(x, vec![n, y]), n);
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            // Equal individual work (same bits) so the comparison isolates the packet effect:
            // c's open diamond {y, N} adds two blocks that N's empty packet cannot match.
            let set_header = |hash: Hash, parents: Vec<Hash>| {
                let mut header = Header::from_precomputed_hash(hash, parents);
                header.bits = 0x207fffff;
                headers_store.insert(Arc::new(header));
            };
            set_header(c, vec![]);
            set_header(n, vec![c]);
            set_header(y, vec![c]);
            set_header(x, vec![n, y]);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations_store, reachability_service.clone(), c);

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        // Committed manager rooted at the conflict genesis c, k = 1 (q = 2).
        let manager = ConflictZoneManager::new(
            1,
            c,
            coloring_store,
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            bare_tree(),
        );
        manager.init_root();
        manager.fill_zone_data(&[x]);

        // X's NCA is N: only N agrees (y's chain is c -> y), but y is still a maximal parent.
        let parents: Vec<Hash> = manager.relations_store.get_parents(x).unwrap().iter().copied().collect();
        let nca = manager.reachability_service.get_next_chain_ancestor(x, manager.root);
        assert_eq!(nca, n, "X's NCA is N");

        // The shortcut (single anchor, empty packet) is only valid for one maximal parent.
        // Here `parents.len() == 2`, so the search must run and anchor X at c.
        let cd = manager.find_selected_anchor(&parents, 1, Some(nca), Some(x));
        assert_eq!(cd.selected_anchor, c, "the search must anchor X at the deeper ancestor c, not the single agreeing parent N");
        // Equal individual work: the tie is broken by the reverse-topological (larger-hash-first)
        // order: y (3) precedes N (2). The record's blues are the anchor plus the packet reversed.
        assert_eq!(
            cd.blues.iter().copied().collect::<Vec<Hash>>(),
            vec![c, n, y],
            "X's blues are the anchor c plus the open diamond {{y, N}}, ties broken larger-hash-first"
        );
    }

    /// The packet-work cutoff bound must cover ALL maximal parents, not just the agreeing
    /// ones: packets are drawn from `parents`, so a non-agreeing parent's H must bound its
    /// packet work too.
    ///
    /// Topology (chain parents on the selected edges):
    ///
    /// ```text
    /// A ─┬─ N ─┬─ Y1 ──┐
    ///    │     └─ Y2 ──┼─ X
    ///    └─ B ──── C ──┘
    /// ```
    ///
    /// X: parents [Y1, Y2, C], chain parent Y1; C: parents [B, N], chain parent B; k = 0.
    /// X's NCA is N, so Y1 and Y2 agree while C does not. C carries the far higher work:
    /// anchoring at N collects the packet [C] and scores W_k(N) + w(C) = 12, strictly above
    /// any agreeing-parent anchor (W_k(Y1) = W_k(Y2) = 3, empty packets). A bound over the
    /// agreeing set only (Δ = q·max H(Y1, Y2) = 1) is too small: the expansion gate fires on
    /// Y1/Y2 before N is ever scored, and the search returns an empty packet; the committed
    /// coloring comes out smaller than the rule gives.
    #[test]
    fn test_cut_bound_covers_non_agreeing_maximal_parent() {
        let a: Hash = 1_u64.into(); // conflict genesis
        let n: Hash = 2_u64.into();
        let b: Hash = 3_u64.into();
        let y1: Hash = 4_u64.into();
        let y2: Hash = 5_u64.into();
        let c: Hash = 6_u64.into();
        let x: Hash = 7_u64.into();

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations_store = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations_store);
            builder.init();
            builder.add_block(DagBlock::new(a, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(n, vec![a]), a);
            builder.add_block_with_selected_parent(DagBlock::new(b, vec![a]), a);
            builder.add_block_with_selected_parent(DagBlock::new(y1, vec![n]), n);
            builder.add_block_with_selected_parent(DagBlock::new(y2, vec![n]), n);
            builder.add_block_with_selected_parent(DagBlock::new(c, vec![b, n]), b);
            builder.add_block_with_selected_parent(DagBlock::new(x, vec![y1, y2, c]), y1);
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            // Work 1 for every block except C, which carries the far higher work.
            const BITS_W1: u32 = (33 << 24) | 40000; // calc_work == 1
            const BITS_W10: u32 = (32 << 24) | 1600000; // calc_work == 10
            let set_header = |hash: Hash, parents: Vec<Hash>, bits: u32| {
                let mut header = Header::from_precomputed_hash(hash, parents);
                header.bits = bits;
                headers_store.insert(Arc::new(header));
            };
            set_header(a, vec![], BITS_W1);
            set_header(n, vec![a], BITS_W1);
            set_header(b, vec![a], BITS_W1);
            set_header(y1, vec![n], BITS_W1);
            set_header(y2, vec![n], BITS_W1);
            set_header(c, vec![b, n], BITS_W10);
            set_header(x, vec![y1, y2, c], BITS_W1);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations_store, reachability_service.clone(), a);

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        // Committed manager rooted at the conflict genesis A, k = 0 (q = 1).
        let manager = ConflictZoneManager::new(
            0,
            a,
            coloring_store,
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            bare_tree(),
        );
        manager.init_root();
        manager.fill_zone_data(&[x]);

        // X's NCA is N (the chain child of the conflict genesis on X's chain): Y1 and Y2
        // agree with it, C does not.
        let parents: Vec<Hash> = manager.relations_store.get_parents(x).unwrap().iter().copied().collect();
        let nca = manager.reachability_service.get_next_chain_ancestor(x, manager.root);
        assert_eq!(nca, n, "X's NCA is N");

        // The rule's optimum: anchor N with packet [C]. C lies in N's open diamond even
        // though C does not agree with X's NCA (diamond blocks need not agree).
        let cd = manager.find_selected_anchor(&parents, 0, Some(nca), Some(x));
        assert_eq!(
            cd.selected_anchor, n,
            "the search must anchor X at N: value(N) = W_k(N) + w(C) = 12 beats every agreeing-parent anchor"
        );
        assert_eq!(
            cd.blues.iter().copied().collect::<Vec<Hash>>(),
            vec![n, c],
            "N's open diamond to X yields C as its top-1 packet: blues [n, c]"
        );
    }

    /// The anchor walk must pass through non-agreeing intermediates. An agreeing anchor
    /// reachable only through a non-agreeing block is still a valid anchor; only *anchors*
    /// are restricted by agreement, while diamond blocks need not agree.
    ///
    /// Topology (chain parents on the selected edges):
    ///
    /// ```text
    /// c ─┬─ n ─┬─ Y ──────────┐
    ///    │     └─ H ──┐       ├─ X
    ///    └─ z ──────── m ─────┘
    /// ```
    ///
    /// X: parents [Y, m], chain parent Y; m: parents [H, z], chain parent z; k = 0.
    /// X's NCA is n, so Y agrees while m does not. H agrees with n but is a parent only of
    /// the non-agreeing m, so a walk that pushes only agreeing parents never considers it.
    /// Anchoring at H collects the packet [m] and scores W_k(H) + w(m) = 13, strictly above
    /// the best agreeing-parent anchor Y (W_k(Y) = 3, empty packet).
    #[test]
    fn test_anchor_walk_passes_through_non_agreeing_parent() {
        let r: Hash = 1_u64.into(); // conflict genesis
        let n: Hash = 2_u64.into();
        let z: Hash = 3_u64.into();
        let y: Hash = 4_u64.into();
        let h: Hash = 5_u64.into();
        let m: Hash = 6_u64.into();
        let x: Hash = 7_u64.into();

        let mut reachability = MemoryReachabilityStore::new();
        let mut relations_store = MemoryRelationsStore::new();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations_store);
            builder.init();
            builder.add_block(DagBlock::new(r, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(n, vec![r]), r);
            builder.add_block_with_selected_parent(DagBlock::new(z, vec![r]), r);
            builder.add_block_with_selected_parent(DagBlock::new(y, vec![n]), n);
            builder.add_block_with_selected_parent(DagBlock::new(h, vec![n]), n);
            builder.add_block_with_selected_parent(DagBlock::new(m, vec![h, z]), z);
            builder.add_block_with_selected_parent(DagBlock::new(x, vec![y, m]), y);
        }

        let headers_store = Arc::new(MemoryHeaderStore::new());
        {
            // Work 1 for every block except m, which carries the far higher work, so the
            // H-anchored optimum is unambiguous.
            const BITS_W1: u32 = (33 << 24) | 40000; // calc_work == 1
            const BITS_W10: u32 = (32 << 24) | 1600000; // calc_work == 10
            let set_header = |hash: Hash, parents: Vec<Hash>, bits: u32| {
                let mut header = Header::from_precomputed_hash(hash, parents);
                header.bits = bits;
                headers_store.insert(Arc::new(header));
            };
            set_header(r, vec![], BITS_W1);
            set_header(n, vec![r], BITS_W1);
            set_header(z, vec![r], BITS_W1);
            set_header(y, vec![n], BITS_W1);
            set_header(h, vec![n], BITS_W1);
            set_header(m, vec![h, z], BITS_W10);
            set_header(x, vec![y, m], BITS_W1);
        }

        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations_store, reachability_service.clone(), r);

        let dk_map = RefCell::new(HashMap::new());
        let coloring_store = Arc::new(MemoryConflictZoneColoringStore::new(dk_map));

        // Committed manager rooted at the conflict genesis, k = 0 (q = 1).
        let manager = ConflictZoneManager::new(
            0,
            r,
            coloring_store,
            headers_store.clone(),
            relations_service.clone(),
            reachability_service.clone(),
            bare_tree(),
        );
        manager.init_root();
        manager.fill_zone_data(&[x]);

        // X's NCA is n: Y agrees with it, m does not.
        let parents: Vec<Hash> = manager.relations_store.get_parents(x).unwrap().iter().copied().collect();
        let nca = manager.reachability_service.get_next_chain_ancestor(x, manager.root);
        assert_eq!(nca, n, "X's NCA is n");

        // The rule's optimum: anchor H with packet [m]. H agrees with X's NCA, and m is an
        // open-diamond block that need not agree.
        let cd = manager.find_selected_anchor(&parents, 0, Some(nca), Some(x));
        assert_eq!(
            cd.selected_anchor, h,
            "the search must anchor X at H: value(H) = W_k(H) + w(m) = 13 beats the agreeing-parent anchors"
        );
        assert_eq!(
            cd.blues.iter().copied().collect::<Vec<Hash>>(),
            vec![h, m],
            "H's open diamond to X yields m as its top-1 packet: blues [h, m]"
        );
    }

    // States at coloring time: the insert wrapper publishes each colored
    // block's UMC state under the id the coloring registration allocated, and
    // init_root publishes the genesis state the same way. The tests observe
    // the published states through the tree facade only; every expectation is
    // recomputed from the fixture DAG and the colorings, never from the
    // state-building path.

    /// A committed manager's tree store over nothing in particular, for tests
    /// that color blocks but never look at a UMC state.
    fn bare_tree() -> Arc<dyn UmcTreeStore<Hash, SignedWork> + Send + Sync> {
        Arc::new(TestMemoryUmcTreeStore::<Hash, SignedWork>::new())
    }

    /// The shared-id-image store rig for the state-building tests: one
    /// temporary database carries the conflict-zone coloring store and the UMC
    /// tree facade over one cloned version map, so a coloring insert's
    /// registration is the id the tree resolves and publishes at.
    struct ZoneStores {
        /// Shared database handle, for checks that read around the stores' caches.
        db: Arc<DB>,
        /// The conflict-zone coloring store over the rig's database.
        coloring_store: Arc<DbConflictZoneColoringStore>,
        /// The UMC tree facade over the rig's database.
        tree_store: Arc<CachedUmcTreeStore<Hash, SignedWork>>,
        /// Keeps the database alive; declared last so it drops after the stores
        /// that hold database references.
        _lt: DbLifetime,
    }

    /// The committed manager under test: DB coloring store and tree facade over
    /// the rig, memory stores for the DAG sides.
    type ZoneManager =
        ConflictZoneManager<DbConflictZoneColoringStore, MemoryHeaderStore, MemoryRelationsStore, MemoryReachabilityStore>;

    /// The shared-id-image rig: the coloring store and the tree facade over one temporary database.
    fn zone_stores() -> ZoneStores {
        let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let versions = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 16);
        let coloring_store = Arc::new(DbConflictZoneColoringStore::new(db.clone(), CachePolicy::Count(16), versions.clone()));
        let tree_store = Arc::new(CachedUmcTreeStore::new(db.clone(), versions, TreeCacheCapacities::PRODUCTION));
        ZoneStores { db, coloring_store, tree_store, _lt }
    }

    /// The committed manager under test, over the rig's stores.
    fn zone_manager(
        stores: &ZoneStores,
        k: KType,
        root: Hash,
        headers: &Arc<MemoryHeaderStore>,
        relations_service: FutureIntersectRelations<MemoryRelationsStore, MTReachabilityService<MemoryReachabilityStore>>,
        reachability_service: MTReachabilityService<MemoryReachabilityStore>,
    ) -> ZoneManager {
        ConflictZoneManager::new(
            k,
            root,
            stores.coloring_store.clone(),
            headers.clone(),
            relations_service,
            reachability_service,
            stores.tree_store.clone(),
        )
    }

    /// Inserts headers carrying the same bits for every block, so `calc_work`
    /// of the bits is one uniform per-block work, with explicit blue work for
    /// topological and selected-parent ordering.
    fn insert_weighted_headers(headers: &Arc<MemoryHeaderStore>, blocks: &[(Hash, Vec<Hash>, u64)]) {
        for (hash, parents, blue_work) in blocks {
            let mut header = Header::from_precomputed_hash(*hash, parents.clone());
            header.bits = 0x207fffff;
            header.blue_work = BlueWorkType::from_u64(*blue_work);
            headers.insert(Arc::new(header));
        }
    }

    /// The oracle-test zone: two chains off the genesis, merged by the tip.
    struct MergeZone {
        g: Hash,
        a: Hash,
        z: Hash,
        a1: Hash,
        z1: Hash,
        m: Hash,
    }

    /// Builds the merge zone:
    ///
    ///         g
    ///        / \
    ///        a   z
    ///        |   |
    ///        a1  z1
    ///         \ /
    ///          m
    fn build_merge_zone(
        reachability: &mut MemoryReachabilityStore,
        relations: &mut MemoryRelationsStore,
        headers: &Arc<MemoryHeaderStore>,
    ) -> MergeZone {
        let zone =
            MergeZone { g: 1_u64.into(), a: 2_u64.into(), z: 3_u64.into(), a1: 4_u64.into(), z1: 5_u64.into(), m: 6_u64.into() };
        {
            let mut builder = DagBuilder::new(reachability, relations);
            builder.init();
            builder.add_block(DagBlock::new(zone.g, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(zone.a, vec![zone.g]), zone.g);
            builder.add_block_with_selected_parent(DagBlock::new(zone.z, vec![zone.g]), zone.g);
            builder.add_block_with_selected_parent(DagBlock::new(zone.a1, vec![zone.a]), zone.a);
            builder.add_block_with_selected_parent(DagBlock::new(zone.z1, vec![zone.z]), zone.z);
            builder.add_block_with_selected_parent(DagBlock::new(zone.m, vec![zone.a1, zone.z1]), zone.z1);
        }
        insert_weighted_headers(
            headers,
            &[
                (zone.g, vec![], 0),
                (zone.a, vec![zone.g], 1),
                (zone.z, vec![zone.g], 2),
                (zone.a1, vec![zone.a], 3),
                (zone.z1, vec![zone.z], 4),
                (zone.m, vec![zone.a1, zone.z1], 8),
            ],
        );
        zone
    }

    /// The zone and the block whose state the oracle recomputes.
    struct OracleInput {
        /// The conflict genesis the zone roots at.
        root: Hash,
        /// The block whose published state the oracle recomputes.
        x: Hash,
    }

    /// The state the insert wrapper must publish for `x`, recomputed from the
    /// fixture DAG and the manager's colorings without touching the
    /// state-building path. The leaves are, in arrival order, the merged blues
    /// and the block of each coloring on `x`'s selected-parent chain from the
    /// root, starting from the genesis leaf. A leaf's score is the work of its
    /// blue strict descendants in the state's blue set minus the work of the
    /// voted reds (each coloring's reds that are not chain descendants of the
    /// block's own next chain ancestor above the root) that are its strict
    /// descendants. Every fixture block carries the same header bits, so every
    /// block's work is `unit_work`.
    fn oracle_state(
        manager: &ZoneManager,
        reachability: &MTReachabilityService<MemoryReachabilityStore>,
        zone: OracleInput,
        unit_work: SignedWork,
    ) -> Vec<LeafScore<Hash, SignedWork>> {
        let OracleInput { root, x } = zone;
        // The selected-parent chain from the root down to x: the order the
        // fill builds the states in.
        let mut chain = vec![x];
        let mut current = x;
        while current != root {
            current = manager.get_selected_anchor(current).unwrap();
            chain.push(current);
        }
        chain.reverse();

        let mut leaves: Vec<Hash> = Vec::new();
        let mut blue_set: BlockHashSet = BlockHashSet::new();
        let mut voted_reds: Vec<Hash> = Vec::new();
        for &block in &chain {
            let cd = manager.get_data(block).unwrap();
            if block == root {
                // The genesis state starts from scratch: its single leaf is
                // the root itself.
                leaves.push(root);
                blue_set.insert(root);
                continue;
            }
            for &blue in cd.blues.iter().skip(1) {
                leaves.push(blue);
                blue_set.insert(blue);
            }
            leaves.push(block);
            blue_set.insert(block);
            // Reds of the block's own subgroup are its grays and never vote.
            let local_subgroup_nca = reachability.get_next_chain_ancestor(block, root);
            let is_gray = |hash: Hash| reachability.is_chain_ancestor_of(local_subgroup_nca, hash);
            for &red in cd.reds.iter() {
                if !is_gray(red) {
                    voted_reds.push(red);
                }
            }
        }

        let mut scores = Vec::with_capacity(leaves.len());
        for &leaf in &leaves {
            let mut score = SignedWork::zero();
            for &blue in &blue_set {
                if blue != leaf && reachability.is_dag_ancestor_of(leaf, blue) {
                    score += unit_work;
                }
            }
            for &red in &voted_reds {
                if red != leaf && reachability.is_dag_ancestor_of(leaf, red) {
                    score = score - unit_work;
                }
            }
            scores.push(LeafScore { value: leaf, score });
        }
        scores
    }

    /// Every listed block's id resolves to a published state whose leaves and
    /// scores equal the recomputed oracle.
    fn assert_states_match_oracle(
        manager: &ZoneManager,
        reachability: &MTReachabilityService<MemoryReachabilityStore>,
        tree: &CachedUmcTreeStore<Hash, SignedWork>,
        root: Hash,
        k: KType,
        blocks: &[Hash],
        unit_work: SignedWork,
    ) {
        for &block in blocks {
            let key = ConflictZoneColoringKey::new(root, block, k, false);
            let version = tree.registered_version_id(&key).unwrap().unwrap_or_else(|| panic!("block {block:?}'s coloring registered no id"));
            assert!(tree.metadata(k, version).unwrap().is_some(), "block {block:?} published its state");
            let expected = oracle_state(manager, reachability, OracleInput { root, x: block }, unit_work);
            assert_eq!(tree.scores(k, version).unwrap(), expected, "state of block {block:?} at k {k}");
        }
    }

    /// Every colored block's id resolves and its published leaf scores equal
    /// the descendant-work oracle across k in {0, 1, 3}. Kills the index-0
    /// skip (a duplicated or dropped selected parent shifts the leaf list) and
    /// any off-by-one in the merged blue set.
    ///
    /// At k = 0 and k = 1 both a and a1 land red in m's coloring and both vote
    /// on the genesis leaf; at k = 3 they both merge blue, so m's state
    /// carries six leaves with z's branch incomparable to a's and the blue
    /// arrivals run through the hole-corrected path.
    #[test]
    fn test_state_builds_match_descendant_work_oracle_across_k() {
        for k in [0u16, 1, 3] {
            let stores = zone_stores();
            let mut reachability = MemoryReachabilityStore::new();
            let mut relations = MemoryRelationsStore::new();
            let headers = Arc::new(MemoryHeaderStore::new());
            let zone = build_merge_zone(&mut reachability, &mut relations, &headers);
            let blocks = vec![zone.g, zone.a, zone.z, zone.a1, zone.z1, zone.m];
            let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
            let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
            let manager = zone_manager(&stores, k, zone.g, &headers, relations_service, reachability_service.clone());

            manager.fill_zone_data(&[zone.m]);

            let unit_work = SignedWork::from(calc_work(0x207fffff));
            let tree = &stores.tree_store;
            assert_states_match_oracle(&manager, &reachability_service, tree, zone.g, k, &blocks, unit_work);
        }
    }

    /// The gray-filter zone: the tip merges its own subgroup's branch with the
    /// other subgroup's chain.
    struct GrayZone {
        g: Hash,
        a: Hash,
        z: Hash,
        e2: Hash,
        z1: Hash,
        c1: Hash,
        c3: Hash,
    }

    /// Builds the gray-filter zone (k = 0):
    ///
    ///          g
    ///         / \
    ///         a   z
    ///        / \   \
    ///       c1  e2  z1     (z1's parents are z and a)
    ///        \  |  /
    ///         \ | /
    ///           c3         (c3's parents are c1, e2 and z1)
    fn build_gray_zone(
        reachability: &mut MemoryReachabilityStore,
        relations: &mut MemoryRelationsStore,
        headers: &Arc<MemoryHeaderStore>,
    ) -> GrayZone {
        let zone = GrayZone {
            g: 1_u64.into(),
            a: 2_u64.into(),
            z: 3_u64.into(),
            e2: 4_u64.into(),
            z1: 5_u64.into(),
            c1: 6_u64.into(),
            c3: 7_u64.into(),
        };
        {
            let mut builder = DagBuilder::new(reachability, relations);
            builder.init();
            builder.add_block(DagBlock::new(zone.g, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(zone.a, vec![zone.g]), zone.g);
            builder.add_block_with_selected_parent(DagBlock::new(zone.z, vec![zone.g]), zone.g);
            builder.add_block_with_selected_parent(DagBlock::new(zone.e2, vec![zone.a]), zone.a);
            builder.add_block_with_selected_parent(DagBlock::new(zone.z1, vec![zone.z, zone.a]), zone.z);
            builder.add_block_with_selected_parent(DagBlock::new(zone.c1, vec![zone.a]), zone.a);
            builder.add_block_with_selected_parent(DagBlock::new(zone.c3, vec![zone.c1, zone.e2, zone.z1]), zone.c1);
        }
        insert_weighted_headers(
            headers,
            &[
                (zone.g, vec![], 0),
                (zone.a, vec![zone.g], 1),
                (zone.e2, vec![zone.a], 2),
                (zone.z, vec![zone.g], 3),
                (zone.z1, vec![zone.z, zone.a], 4),
                (zone.c1, vec![zone.a], 7),
                (zone.c3, vec![zone.c1, zone.e2, zone.z1], 8),
            ],
        );
        zone
    }

    /// The gray filter at fill time: a state build votes only the reds that
    /// are not chain descendants of the block's own next chain ancestor above
    /// the root. X's own-subgroup reds leave every score untouched, other-subgroup
    /// reds count. Kills the gray-filter sense (a flipped filter moves e2's
    /// vote in and z's and z1's out) and the nca source (any other bound
    /// block, the root or the selected parent included, classifies e2 or z1
    /// differently).
    ///
    /// In c3's coloring e2, z and z1 all land red, each incomparable with the
    /// selected parent c1. e2 is a chain descendant of a, c3's own next chain
    /// ancestor above g, so it is gray and must not vote; z and z1 sit on the
    /// other subgroup and must vote, z on the genesis leaf only, z1 on the
    /// genesis leaf and a.
    #[test]
    fn test_gray_filter_excludes_own_subgroup_reds_at_fill() {
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let zone = build_gray_zone(&mut reachability, &mut relations, &headers);
        let blocks = vec![zone.g, zone.a, zone.z, zone.e2, zone.z1, zone.c1, zone.c3];
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
        let manager = zone_manager(&stores, 0, zone.g, &headers, relations_service, reachability_service.clone());

        manager.fill_zone_data(&[zone.c3]);

        let unit_work = SignedWork::from(calc_work(0x207fffff));
        let tree = &stores.tree_store;
        assert_states_match_oracle(&manager, &reachability_service, tree, zone.g, 0, &blocks, unit_work);

        // The own-subgroup red is nowhere in the merged state: not leafed, and
        // its work absent from every score.
        let key = ConflictZoneColoringKey::new(zone.g, zone.c3, 0, false);
        let version = tree.registered_version_id(&key).unwrap().unwrap();
        let leaves: Vec<Hash> = tree.scores(0, version).unwrap().into_iter().map(|leaf| leaf.value).collect();
        assert_eq!(leaves, vec![zone.g, zone.a, zone.c1, zone.c3], "state(c3)'s leaves are its blue set");
        assert!(!leaves.contains(&zone.e2), "the own-subgroup red is not leafed");
    }

    /// A tree store that refuses every publish.
    struct RefusingTree;

    impl UmcTreeStoreReader<Hash, SignedWork> for RefusingTree {
        fn registered_version_id(&self, _anchor: &ConflictZoneColoringKey) -> StoreResult<Option<u64>> {
            Ok(None)
        }

        fn get_node(&self, _k: KType, _node: NodeRef) -> StoreResult<Option<NodeRecord<Hash, SignedWork>>> {
            Ok(None)
        }

        fn metadata(&self, _k: KType, _version: u64) -> StoreResult<Option<VersionMetadata>> {
            Ok(None)
        }
    }

    impl UmcTreeStore<Hash, SignedWork> for RefusingTree {
        fn register_version(&self, _key: ConflictZoneColoringKey) -> StoreResult<u64> {
            unimplemented!()
        }

        fn force_allocate_version_id(&self) -> StoreResult<u64> {
            unimplemented!()
        }

        fn commit_version(&self, _k: KType, _publish: PublishedVersion<Hash, SignedWork>) -> StoreResult<u64> {
            unimplemented!()
        }

        fn commit_version_with_batch(
            &self,
            _k: KType,
            _version: PublishedVersion<Hash, SignedWork>,
            _batch: &mut WriteBatch,
        ) -> StoreResult<u64> {
            Err(StoreError::KeyAlreadyExists("refused".to_string()))
        }
    }

    /// A refused state publish commits no coloring either: the two ride one
    /// batch, so nothing of a block whose state cannot publish is durable.
    /// The registering store's read cache already holds the staged coloring; a store over the same database with an empty cache sees neither the coloring nor its registration.
    #[test]
    fn test_a_refused_state_publish_commits_no_coloring() {
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let zone = build_merge_zone(&mut reachability, &mut relations, &headers);
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
        let manager = ConflictZoneManager::new(
            0,
            zone.g,
            stores.coloring_store.clone(),
            headers,
            relations_service,
            reachability_service,
            Arc::new(RefusingTree),
        );

        let root_coloring = Arc::new(ColoringData::new_with_selected_anchor(ORIGIN, 0));
        let error = manager.insert(zone.g, root_coloring.clone()).unwrap_err();
        assert!(matches!(error, StoreError::KeyAlreadyExists(_)));
        let key = ConflictZoneColoringKey::new(zone.g, zone.g, 0, false);
        let fresh =
            DbConflictZoneColoringStore::new(stores.db.clone(), CachePolicy::Count(16), stores.coloring_store.versions().clone());
        assert!(!fresh.has(key.clone()).unwrap(), "the coloring did not commit");
        assert!(fresh.get_data(key.clone()).is_err(), "the coloring does not read back");
        assert_eq!(fresh.versions().get(&key).unwrap(), None, "the registration did not commit");

        // The same insert over a store that publishes lands both.
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let zone = build_merge_zone(&mut reachability, &mut relations, &headers);
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
        let manager = zone_manager(&stores, 0, zone.g, &headers, relations_service, reachability_service);
        manager.insert(zone.g, root_coloring).unwrap();
        assert!(manager.has(zone.g));
        let id = stores.tree_store.registered_version_id(&key).unwrap().expect("the registration committed with the coloring");
        assert!(stores.tree_store.metadata(0, id).unwrap().is_some(), "the state committed with the coloring");
    }

    /// state(g) is the single genesis leaf with score zero, and an init_root
    /// re-visit burns no id and rebuilds nothing.
    #[test]
    fn test_init_root_state_revisit() {
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let g: Hash = 1_u64.into();
        {
            let mut builder = DagBuilder::new(&mut reachability, &mut relations);
            builder.init();
            builder.add_block(DagBlock::new(g, vec![ORIGIN]));
        }
        insert_weighted_headers(&headers, &[(g, vec![], 0)]);
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), g);
        let manager = zone_manager(&stores, 0, g, &headers, relations_service, reachability_service);

        manager.init_root();

        let key_g = ConflictZoneColoringKey::new(g, g, 0, false);
        let id_g = stores.tree_store.registered_version_id(&key_g).unwrap().expect("the genesis coloring registered an id");
        {
            let tree = &stores.tree_store;
            assert_eq!(
                tree.scores(0, id_g).unwrap(),
                vec![LeafScore { value: g, score: SignedWork::zero() }],
                "state(g) is the single genesis leaf at score zero"
            );
            assert_eq!(tree.metadata(0, id_g).unwrap().map(|metadata| metadata.blue_count), Some(1), "state(g) carries one leaf");
        }

        // A re-visit burns no id and rebuilds nothing: `init_root` colors the root once.
        let probe = stores.coloring_store.allocate_version().unwrap();
        manager.init_root();
        assert_eq!(stores.coloring_store.allocate_version().unwrap(), probe + 1, "a re-visit burns no id");
        assert_eq!(stores.tree_store.registered_version_id(&key_g).unwrap(), Some(id_g), "the genesis registration stands");
    }

    /// The zone for the deepest-chain gray bound: x colors directly above the
    /// genesis, and its merging parents sit outside the fill so they stay
    /// uncolored.
    struct AboveGenesisZone {
        g: Hash,
        w: Hash,
        y: Hash,
        z: Hash,
        x: Hash,
    }

    /// Builds the zone:
    ///
    ///     ORIGIN
    ///     /  \
    ///     g    w
    ///     | \  |
    ///     |  y    (y's parents are w and g; its chain parent is w)
    ///     | /
    ///     x       (x's parents are g and y; its chain parent is g)
    ///
    /// y and w are not chain descendants of g, so the fill never colors them
    /// and the genesis is x's only colored parent; x's chain parent is the
    /// genesis itself.
    fn build_above_genesis_zone(
        reachability: &mut MemoryReachabilityStore,
        relations: &mut MemoryRelationsStore,
        headers: &Arc<MemoryHeaderStore>,
    ) -> AboveGenesisZone {
        let zone = AboveGenesisZone { g: 1_u64.into(), w: 2_u64.into(), y: 3_u64.into(), z: 5_u64.into(), x: 4_u64.into() };
        {
            let mut builder = DagBuilder::new(reachability, relations);
            builder.init();
            builder.add_block(DagBlock::new(zone.g, vec![ORIGIN]));
            builder.add_block(DagBlock::new(zone.w, vec![ORIGIN]));
            builder.add_block_with_selected_parent(DagBlock::new(zone.z, vec![zone.g]), zone.g);
            builder.add_block_with_selected_parent(DagBlock::new(zone.y, vec![zone.w, zone.g]), zone.w);
            builder.add_block_with_selected_parent(DagBlock::new(zone.x, vec![zone.g, zone.y, zone.z]), zone.g);
        }
        insert_weighted_headers(
            headers,
            &[
                (zone.g, vec![], 0),
                (zone.w, vec![], 1),
                (zone.z, vec![zone.g], 1),
                (zone.y, vec![zone.w, zone.g], 2),
                (zone.x, vec![zone.g, zone.y, zone.z], 4),
            ],
        );
        zone
    }

    /// A block whose chain parent is the conflict genesis is its own gray
    /// bound: nothing in its past is a chain descendant of it, so every red of
    /// its coloring votes, and the bound lookup must not be fed the genesis as
    /// the descendant. Kills the nca-source row (block vs selected parent):
    /// sourcing the bound from the selected parent queries the genesis against
    /// itself, which is a bad query, and the build never publishes.
    #[test]
    fn test_gray_bound_of_a_block_directly_above_genesis_is_itself() {
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let zone = build_above_genesis_zone(&mut reachability, &mut relations, &headers);
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
        let manager = zone_manager(&stores, 0, zone.g, &headers, relations_service, reachability_service.clone());

        assert_eq!(
            reachability_service.get_next_chain_ancestor(zone.x, zone.g),
            zone.x,
            "a block directly above the genesis is its own gray bound"
        );

        manager.fill_zone_data(&[zone.x]);

        let coloring = manager.get_data(zone.x).unwrap();
        assert!(!coloring.reds.is_empty(), "the fixture must give x reds for the gray bound to matter");

        let unit_work = SignedWork::from(calc_work(0x207fffff));
        let tree = &stores.tree_store;
        assert_states_match_oracle(&manager, &reachability_service, tree, zone.g, 0, &[zone.g, zone.x], unit_work);
    }

    /// A pruned zone refills fresh: the whole-root prune through the DagKnight
    /// stores empties the zone's registrations and their tree records in one
    /// committed batch, and the forget empties the caches. Afterwards the
    /// manager no longer has the block, its re-insert registers a fresh
    /// strictly greater id and publishes a readable state under it, while the
    /// old id reads as never published.
    #[test]
    fn pruned_zone_refills_fresh() {
        let stores = zone_stores();
        let mut reachability = MemoryReachabilityStore::new();
        let mut relations = MemoryRelationsStore::new();
        let headers = Arc::new(MemoryHeaderStore::new());
        let zone = build_merge_zone(&mut reachability, &mut relations, &headers);
        let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
        let relations_service = FutureIntersectRelations::new(relations, reachability_service.clone(), zone.g);
        let manager = zone_manager(&stores, 0, zone.g, &headers, relations_service, reachability_service);

        manager.fill_zone_data(&[zone.m]);

        let pov = zone.a1;
        let key = ConflictZoneColoringKey::new(zone.g, pov, 0, false);
        let tree = &stores.tree_store;
        let old_id = tree.registered_version_id(&key).unwrap().expect("the fill registered the pov's id");
        assert!(tree.metadata(0, old_id).unwrap().is_some(), "the fill published the pov's state");

        // The pruning processor's rooted prune: one batch, one commit, then the
        // caches are forgotten.
        let dk = DagKnightStores::new(stores.coloring_store.clone(), stores.tree_store.clone());
        let mut batch = rocksdb::WriteBatch::default();
        let pruned = dk.prune_rooted_into(&mut batch, zone.g).unwrap();
        assert_eq!(pruned.registrations.len(), 6, "every registration of the zone's root is pruned");
        stores.db.write(batch).unwrap();
        dk.forget(&pruned);

        assert!(!manager.has(pov), "the pruned pov is gone");
        assert_eq!(tree.registered_version_id(&key).unwrap(), None, "the pruned key resolves to nothing");

        manager.insert(pov, Arc::new(ColoringData::new_with_selected_anchor(zone.a, 0))).unwrap();

        let new_id = tree.registered_version_id(&key).unwrap().expect("the re-insert registered a fresh id");
        assert!(new_id > old_id, "the fresh id is strictly greater than the pruned one");
        assert!(tree.metadata(0, new_id).unwrap().is_some(), "the re-insert published the pov's state");
        assert!(tree.minimum_score(0, new_id).unwrap().is_some(), "the fresh state answers minimum_score");
        assert_eq!(tree.metadata(0, old_id).unwrap(), None, "the old id resolves to nothing");
        assert!(
            matches!(tree.scores(0, old_id).unwrap_err(), StoreError::DataInconsistency(ref message) if message.contains("unknown umc version")),
            "the old id reads as never published"
        );
    }
}
