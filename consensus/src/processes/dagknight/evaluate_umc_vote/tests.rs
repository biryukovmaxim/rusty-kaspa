use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use kaspa_consensus_core::{BlueWorkType, KType, blockhash::ORIGIN, header::Header};
use kaspa_database::create_temp_db;
use kaspa_database::prelude::{CachePolicy, ConnBuilder, DB, VersionMap, VersionNamespaces};
use kaspa_database::registry::DatabaseStorePrefixes;
use kaspa_hashes::Hash;
use kaspa_math::Uint192;
use num_traits::Zero;
use parking_lot::RwLock;
use rocksdb::WriteBatch;

use super::super::umc_voting::test_fixtures::{Fixture, MemoryColoringReader, make_cd};
use super::super::umc_voting::{ColoringReader, SignedWork, UmcVoter, UmcVotingContext};
use super::{TreeUmcVoter, umc_deficit_work};
use crate::model::services::reachability::{MTReachabilityService, ReachabilityService};
use crate::model::stores::{
    conflict_zone_coloring::{ConflictZoneColoringKey, DbConflictZoneColoringStore},
    headers::MemoryHeaderStore,
    reachability::MemoryReachabilityStore,
    relations::MemoryRelationsStore,
};
use crate::processes::dagknight::stores::DagKnightStores;
use crate::processes::dagknight::umc_tree::SegmentTree;
use crate::processes::dagknight::umc_tree::{
    AncestryProbe, Arrival, CachedUmcTreeStore, LatestVoteKey, TestMemoryUmcTreeStore, TreeCacheCapacities, TreeVersionIds,
    UmcTreeStore, UmcTreeStoreReader, test_support::test_facade,
};
use crate::processes::difficulty::calc_work;
use crate::processes::reachability::tests::{DagBlock, DagBuilder};

/// The fixture zone (k = 0, deficit zero) is accepted from the tip's
/// published state: only the virtual mergeset's reds are applied, the tip
/// itself being a leaf of that state already.
#[test]
fn tree_vote_accepts_the_fixture_zone_from_the_tip_state() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    let voter = TreeUmcVoter::new(
        fixture.headers.clone(),
        fixture.reachability.clone(),
        rig.tree_store.clone(),
        umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers),
    );
    let result = voter.vote(&fixture.context());

    assert!(result.accepted, "the fixture zone qualifies at the k=0 deficit of zero");
    assert_eq!(result.voting_blocks, 6, "the virtual mergeset only: reds 12..17 vote");
    assert_eq!(result.root_minimum, SignedWork::zero(), "the tip leaf sits at zero and no leaf is below it");
}

/// The vote equals a from-scratch replay of the same events over an exact
/// memory store: the resumed tip state plus the virtual mergeset lands on
/// the tree the full replay lands on, in root minimum and qualification.
#[test]
fn tree_vote_matches_a_from_scratch_replay_of_the_zone_events() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    let result = voter.vote(&fixture.context());

    let store = TestMemoryUmcTreeStore::<Hash, SignedWork>::new();
    let probe = fixture.ancestry_probe();
    let output_version = store.force_allocate_version_id().unwrap();
    let mut builder = store.open_tree(fixture.k, TreeVersionIds { inherited_version: None, output_version });
    assert!(builder.apply_events(fixture.zone_events(), deficit, &probe).accepted, "the replayed zone qualifies at the deficit");
    let minimum = builder.minimum_score().expect("the replayed zone has leaves");
    assert_eq!(minimum, SignedWork::zero(), "hand-derived: the tip leaf sits at zero and no leaf below it");

    assert_eq!(result.root_minimum, minimum, "the vote's root minimum equals the replay's");
    assert_eq!(result.accepted, builder.qualifies(deficit), "the vote decides like the replay at the same deficit");
}

/// The state's `inherited_version`: the id it extends, or `None` from scratch.
fn inherited_version(store: &CachedUmcTreeStore<Hash, SignedWork>, k: KType, id: u64) -> Option<u64> {
    store.metadata(k, id).unwrap().expect("the state is published").inherited_version
}

/// `prefix` followed by `suffix`.
fn prefixed(prefix: u8, suffix: &[u8]) -> Vec<u8> {
    let mut key = vec![prefix];
    key.extend_from_slice(suffix);
    key
}

/// Number of raw database keys starting with `prefix`.
fn count_prefixed(db: &Arc<DB>, prefix: &[u8]) -> usize {
    let mut iter = db.raw_iterator();
    iter.seek(prefix);
    let mut count = 0;
    while iter.valid() {
        let Some(key) = iter.key() else { break };
        if !key.starts_with(prefix) {
            break;
        }
        count += 1;
        iter.next();
    }
    count
}

/// The vote's vote publication: exactly one unanchored state per fresh
/// run, nothing further on a pure repeat, the committed registrations
/// untouched, and the id durable with that publish.
#[test]
fn tree_vote_publishes_one_state_per_run() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let index = [u8::from(DatabaseStorePrefixes::DagKnightUmcVoteVersions)];
    let reserved = VersionMap::<ConflictZoneColoringKey>::new(rig.db.clone(), VersionNamespaces::CONFLICT_ZONES, 0).reserve().unwrap();
    assert_eq!(count_prefixed(&rig.db, &index), 0, "the rig published no vote state");

    let voter = TreeUmcVoter::new(
        fixture.headers.clone(),
        fixture.reachability.clone(),
        rig.tree_store.clone(),
        umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers),
    );
    let first = voter.vote(&fixture.context());
    assert!(first.accepted, "the vote answered");

    let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the vote published a saved vote");
    assert_eq!(entry.selected_anchor, fixture.virtual_cd.selected_anchor, "the entry names the run's selected anchor");
    assert_eq!(entry.events.len() as u64, first.voting_blocks, "the entry carries the run's whole event list");
    assert_eq!(entry.id, reserved, "the vote published at the id it reserved off the shared image");
    assert!(rig.tree_store.metadata(fixture.k, entry.id).unwrap().is_some(), "the vote state is published");
    assert_eq!(count_prefixed(&rig.db, &index), 1, "one existence key per vote state");
    let marker = prefixed(u8::from(DatabaseStorePrefixes::DagKnightConflictZoneCounter), &entry.id.to_be_bytes());
    assert!(rig.db.get(marker).unwrap().is_some(), "the id became durable with its publish");

    let repeat = voter.vote(&fixture.context());
    assert_eq!(repeat, first, "a pure repeat answers from the published state");
    let entry_after = rig.tree_store.latest_vote(&key).unwrap().expect("the entry stands");
    assert_eq!(entry_after.id, entry.id, "a pure repeat publishes nothing new");
    assert_eq!(count_prefixed(&rig.db, &index), 1, "a pure repeat leaves no second existence key");

    for &block in rig.chain.iter() {
        let id = rig.state_ids[&block];
        assert!(rig.tree_store.metadata(fixture.k, id).unwrap().is_some(), "state of block {block:?} stands");
    }
}

/// A blue arrival extends the previous run as a red one does: with the
/// selected anchor standing and one more blue in the virtual mergeset (a
/// fresh child of the tip), the second vote extends the first run's
/// published state and lands exactly on the from-scratch rebuild of the
/// grown run.
#[test]
fn tree_vote_extends_the_previous_run_on_a_new_blue() {
    let fixture = Fixture::new();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let new_blue: Hash = 101_u64.into();
    fixture.add_child(new_blue, fixture.virtual_cd.selected_anchor);
    let grown = {
        let reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
        Arc::new(make_cd(fixture.virtual_cd.selected_anchor, vec![fixture.virtual_cd.selected_anchor, new_blue], reds, 0))
    };
    let grown_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &grown,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };

    let incremental_rig = fixture.tree_rig();
    let incremental =
        TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), incremental_rig.tree_store.clone(), deficit);
    let first = incremental.vote(&fixture.context());
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let first_head = incremental_rig.tree_store.latest_vote(&key).unwrap().expect("the first run published").id;
    let second = incremental.vote(&grown_ctx);

    let fresh_rig = fixture.tree_rig();
    let fresh = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), fresh_rig.tree_store.clone(), deficit);
    let rebuilt = fresh.vote(&grown_ctx);

    assert_eq!(second.root_minimum, rebuilt.root_minimum, "the extension equals the from-scratch rebuild");
    assert_eq!(second.accepted, rebuilt.accepted, "the extension decides like the rebuild");
    assert_eq!(second.voting_blocks, first.voting_blocks + 1, "the grown run votes one more arrival");
    let entry = incremental_rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(entry.events.len() as u64, second.voting_blocks, "the entry carries the grown run");
    assert_eq!(
        inherited_version(&incremental_rig.tree_store, fixture.k, entry.id),
        Some(first_head),
        "the new blue extends the first run's head, not a rebuild"
    );
}

/// A new arrival that is an ancestor of one already applied is not an
/// extension. A block that was gray for the previous vote (own side, so
/// never an event) turns blue while a foreign red descending from it stays
/// in the mergeset: applying that blue after the red would lose the red's
/// vote on it. The vote rebuilds on the committed state, equals a vote that
/// never saw the first run, and charges the new blue for the red.
#[test]
fn tree_vote_rebuilds_when_a_new_arrival_is_an_ancestor_of_an_applied_one() {
    let fixture = Fixture::new();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let tip = fixture.virtual_cd.selected_anchor;
    let gray_turned_blue: Hash = 102_u64.into();
    let red_above_it: Hash = 103_u64.into();
    let red17: Hash = 17_u64.into();
    fixture.add_child(gray_turned_blue, tip);
    fixture.add_block(red_above_it, &[gray_turned_blue, red17], red17);
    let mut reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
    reds.extend([gray_turned_blue, red_above_it]);
    // Vote 1: the chain child of the tip is gray for this side; the red above it is foreign.
    let first_cd = Arc::new(make_cd(tip, vec![tip], reds.clone(), 0));
    // Vote 2, same selected anchor: the former gray is blue now, the red above it still foreign.
    let reds_now: Vec<Hash> = reds.iter().copied().filter(|red| *red != gray_turned_blue).collect();
    let second_cd = Arc::new(make_cd(tip, vec![tip, gray_turned_blue], reds_now, 0));
    let first_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &first_cd,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };
    let second_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &second_cd,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };

    let rig = fixture.tree_rig();
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    voter.vote(&first_ctx);
    let second = voter.vote(&second_ctx);

    let side = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let entry = rig.tree_store.latest_vote(&side).unwrap().expect("the side published its run");
    assert_eq!(
        inherited_version(&rig.tree_store, fixture.k, entry.id),
        Some(rig.state_ids[&tip]),
        "the run rebuilt on the committed state instead of extending the first vote"
    );
    // From scratch the red above the new blue votes on it.
    let unit = SignedWork::from(calc_work(0x207fffff));
    let scores = rig.tree_store.scores(fixture.k, entry.id).unwrap();
    assert_eq!(scores.iter().find(|leaf| leaf.value == gray_turned_blue).map(|leaf| leaf.score), Some(SignedWork::zero() - unit));
    assert_eq!(second.root_minimum, SignedWork::zero() - unit, "the new blue is the lowest leaf");
    assert!(!second.accepted, "a blue leaf below zero fails the zero deficit");

    let fresh_rig = fixture.tree_rig();
    let fresh = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), fresh_rig.tree_store.clone(), deficit);
    assert_eq!(second, fresh.vote(&second_ctx), "the rebuilt vote equals a vote that never saw the first run");
}

/// A block that changed color rebuilds the run: the same selected anchor
/// and the same blocks, one of them red where the previous run had it
/// blue, is not an extension, and the vote still equals the from-scratch
/// rebuild.
#[test]
fn tree_vote_rebuilds_when_an_arrival_changed_color() {
    let fixture = Fixture::new();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let moved: Hash = 17_u64.into();
    let blue_first = {
        let reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().filter(|red| *red != moved).collect();
        Arc::new(make_cd(fixture.virtual_cd.selected_anchor, vec![fixture.virtual_cd.selected_anchor, moved], reds, 0))
    };
    let original = fixture.context();
    let blue_first_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &blue_first,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };

    let rig = fixture.tree_rig();
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    voter.vote(&blue_first_ctx);
    let second = voter.vote(&original);
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(
        inherited_version(&rig.tree_store, fixture.k, entry.id),
        Some(rig.state_ids[&fixture.virtual_cd.selected_anchor]),
        "a changed color is not an extension: the run rebuilds on the committed state"
    );

    let fresh_rig = fixture.tree_rig();
    let fresh = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), fresh_rig.tree_store.clone(), deficit);
    assert_eq!(second, fresh.vote(&original), "the rebuilt vote equals a vote that never saw the other run");
}

/// Every vote state a zone ever published leaves with the zone,
/// replaced runs included. Three runs for one side (the selected anchor
/// moves away and back, so two runs are replaced) and the zone prune
/// through the DagKnight stores leave no record, metadata, marker, side row
/// or existence key of any of them.
#[test]
fn replaced_runs_leave_with_the_zone() {
    let fixture = Fixture::new();
    let (_lt, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let versions = VersionMap::new(db.clone(), VersionNamespaces::CONFLICT_ZONES, 16);
    let coloring = Arc::new(DbConflictZoneColoringStore::new(db.clone(), CachePolicy::Count(16), versions.clone()));
    let tree = Arc::new(CachedUmcTreeStore::new(db.clone(), versions, TreeCacheCapacities::PRODUCTION));
    let dk = DagKnightStores::new(coloring, tree.clone());
    let k = fixture.k;
    let root = fixture.conflict_genesis;
    // Committed states, published the way the manager publishes them.
    let mut state_ids: HashMap<Hash, u64> = HashMap::new();
    for &block in fixture.chain().iter() {
        let id = tree.register_version(ConflictZoneColoringKey::new(root, block, k, false)).unwrap();
        let extends = state_ids.get(&fixture.reader.get_coloring_data(block).selected_anchor).copied();
        let mut builder = tree.open_tree(k, TreeVersionIds { inherited_version: extends, output_version: id });
        builder.apply_events(fixture.block_arrivals(block), SignedWork::zero(), &fixture.ancestry_probe());
        builder.publish().unwrap();
        state_ids.insert(block, id);
    }
    let voter = TreeUmcVoter::new(
        fixture.headers.clone(),
        fixture.reachability.clone(),
        tree.clone(),
        umc_deficit_work(k, root, &fixture.headers),
    );
    let side = LatestVoteKey::new(root, k, fixture.nca());
    let moved: Hash = 10_u64.into();
    let other_virtual = Arc::new(make_cd(moved, vec![moved], fixture.virtual_cd.reds.iter().copied().collect(), 0));
    let other_ctx = UmcVotingContext {
        conflict_genesis: root,
        subgroup: &fixture.subgroup,
        virtual_cd: &other_virtual,
        k,
        coloring_reader: &fixture.reader,
    };

    let run_1 = voter.vote(&fixture.context());
    let head_1 = tree.latest_vote(&side).unwrap().unwrap().id;
    voter.vote(&other_ctx);
    let head_2 = tree.latest_vote(&side).unwrap().unwrap().id;
    // Back on the first selected anchor: a third run replaces the second.
    let run_3 = voter.vote(&fixture.context());
    let head_3 = tree.latest_vote(&side).unwrap().unwrap().id;
    assert!(head_1 < head_2 && head_2 < head_3, "each run takes a fresh id");
    assert_eq!(run_3, run_1, "the third run lands where the first did");

    let namespaces = [
        DatabaseStorePrefixes::DagKnightUmcNodes,
        DatabaseStorePrefixes::DagKnightUmcVersions,
        DatabaseStorePrefixes::DagKnightConflictZoneVersions,
        DatabaseStorePrefixes::DagKnightConflictZoneCounter,
        DatabaseStorePrefixes::DagKnightUmcVotes,
        DatabaseStorePrefixes::DagKnightUmcVoteVersions,
    ];
    for namespace in namespaces {
        assert!(count_prefixed(&db, &[u8::from(namespace)]) > 0, "the zone holds keys in {namespace:?} before the prune");
    }

    // The pruning processor's sequence: one batch, one commit, then the
    // caches are forgotten.
    let mut batch = WriteBatch::default();
    let pruned = dk.prune_rooted_into(&mut batch, root).unwrap();
    db.write(batch).unwrap();
    dk.forget(&pruned);

    assert_eq!(pruned.registrations.len(), fixture.chain().len(), "every committed registration of the zone is pruned");
    assert_eq!(pruned.vote_versions.iter().map(|(_, id)| *id).collect::<HashSet<_>>(), HashSet::from([head_1, head_2, head_3]));
    for namespace in namespaces {
        assert_eq!(count_prefixed(&db, &[u8::from(namespace)]), 0, "{namespace:?} is empty after the zone prune");
    }
    for id in [head_1, head_2, head_3] {
        assert!(tree.metadata(k, id).unwrap().is_none(), "vote state {id} is gone");
    }
    assert!(tree.latest_vote(&side).unwrap().is_none(), "the side row left with the zone");
}

/// The gray appended to the virtual mergeset grows the event run while the
/// selected anchor stands: the second vote must extend the first's published
/// state by the suffix alone and land exactly on the from-scratch rebuild of
/// the grown run. Kills the prefix validation: an extension without the
/// entry's exact event prefix double-applies, and a rebuild that ignores a
/// valid prefix wastes the run.
#[test]
fn tree_vote_extends_the_previous_run_on_a_growing_event_run() {
    let fixture = Fixture::new();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let new_red: Hash = 100_u64.into();
    fixture.add_child(new_red, 17_u64.into());
    let grown_virtual = {
        let mut reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
        reds.push(new_red);
        Arc::new(make_cd(fixture.virtual_cd.selected_anchor, fixture.virtual_cd.blues.iter().copied().collect(), reds, 0))
    };
    let grown_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &grown_virtual,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };

    let incremental_rig = fixture.tree_rig();
    let incremental =
        TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), incremental_rig.tree_store.clone(), deficit);
    let first = incremental.vote(&fixture.context());
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let first_head = incremental_rig.tree_store.latest_vote(&key).unwrap().expect("the first run published").id;
    let second = incremental.vote(&grown_ctx);

    let fresh_rig = fixture.tree_rig();
    let fresh = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), fresh_rig.tree_store.clone(), deficit);
    let rebuilt = fresh.vote(&grown_ctx);

    assert_eq!(second.root_minimum, rebuilt.root_minimum, "the extension equals the from-scratch rebuild");
    assert_eq!(second.accepted, rebuilt.accepted, "the extension decides like the rebuild");
    assert_eq!(second.voting_blocks, first.voting_blocks + 1, "the grown run votes one more arrival");

    let entry = incremental_rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(entry.events.len() as u64, second.voting_blocks, "the entry carries the grown run");
    assert_eq!(
        inherited_version(&incremental_rig.tree_store, fixture.k, entry.id),
        Some(first_head),
        "the suffix state extends the first run's head, not a rebuild"
    );
    let fresh_entry = fresh_rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(fresh_entry.events, entry.events, "both rigs describe the same run");
    assert_ne!(fresh_entry.id, entry.id, "the rigs published distinct states");
}

/// A failing deficit still stores the state, and the next vote extends it:
/// reuse never depends on the UMC outcome.
#[test]
fn tree_vote_stores_failing_states_and_extends_them() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    // Zero root minimum against a negative allowance: every leaf fails.
    let deficit = -SignedWork::from(calc_work(0x207fffff));
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    let first = voter.vote(&fixture.context());
    assert!(!first.accepted, "the fixture zone fails at the negative allowance");

    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let first_id = rig.tree_store.latest_vote(&key).unwrap().expect("the failing state is stored").id;

    let new_red: Hash = 100_u64.into();
    fixture.add_child(new_red, 17_u64.into());
    let grown_virtual = {
        let mut reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
        reds.push(new_red);
        Arc::new(make_cd(fixture.virtual_cd.selected_anchor, vec![fixture.virtual_cd.selected_anchor], reds, 0))
    };
    let grown_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &grown_virtual,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };
    voter.vote(&grown_ctx);
    let extended = rig.tree_store.latest_vote(&key).unwrap().expect("the entry stands");
    assert_ne!(extended.id, first_id, "the run after a failing state extends it");
    assert_eq!(
        inherited_version(&rig.tree_store, fixture.k, extended.id),
        Some(first_id),
        "the extension chains to the failing state"
    );
    assert_eq!(extended.events.len() as u64, 7, "the entry carries the grown run: six reds plus the appended one");
}

/// The sidecar is durable: a restarted voter validates the stored entry and
/// answers a pure repeat from the published state without publishing again.
/// Kills the in-memory fingerprint: a voter that lost its memory and rebuilds
/// anyway burns a state per restart.
#[test]
fn tree_vote_resumes_after_restart() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let first_voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    let first = first_voter.vote(&fixture.context());
    let head = rig.tree_store.latest_vote(&key).unwrap().expect("the first run published").id;
    drop(first_voter);

    let second_voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    let second = second_voter.vote(&fixture.context());
    assert_eq!(second, first, "the restarted voter answers identically");

    let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the entry stands");
    assert_eq!(entry.id, head, "the restart published nothing new: a rebuild would have taken a fresh id");
}

/// A different selected anchor is a different run: the entry is replaced,
/// never extended across runs.
#[test]
fn tree_vote_rebuilds_when_the_run_builds_on_another_selected_anchor() {
    let fixture = Fixture::new();
    let rig = fixture.tree_rig();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    voter.vote(&fixture.context());

    let selected_anchor: Hash = 10_u64.into();
    let other_anchor_virtual =
        Arc::new(make_cd(selected_anchor, vec![selected_anchor], fixture.virtual_cd.reds.iter().copied().collect(), 0));
    let other_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &other_anchor_virtual,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };
    voter.vote(&other_ctx);

    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());
    let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(entry.selected_anchor, selected_anchor, "the entry names the new run's selected anchor");
    assert_eq!(
        entry.events.len(),
        fixture.virtual_cd.reds.len(),
        "the other-parent run replaced the entry, it did not extend it"
    );
}

/// The contested-zone streak, end to end: the selected anchor stands while
/// arrival after arrival lands in the virtual mergeset, so every re-vote
/// extends the previous run's published state by its suffix alone. The root
/// minimum slips one work unit per arriving red until the zone fails the
/// deficit mid-streak (the failing run still chains), and a selected-parent
/// advance finally ends the streak with a rebuild from that parent's
/// committed state. The streak's last answer equals a from-scratch voter
/// that only ever saw the final mergeset.
/// Kills the streak reuse: a voter that rebuilds per arrival re-applies the
/// whole run at every evaluation and never chains heads, so a contested
/// zone pays quadratically and loses its failing runs' work.
#[test]
fn tree_vote_streak_of_arrivals_chains_suffixes_until_the_parent_moves() {
    let fixture = Fixture::new();
    let deficit = umc_deficit_work(fixture.k, fixture.conflict_genesis, &fixture.headers);
    let unit = SignedWork::from(calc_work(0x207fffff));
    let tip = fixture.virtual_cd.selected_anchor;
    let rig = fixture.tree_rig();
    let voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), rig.tree_store.clone(), deficit);
    let key = LatestVoteKey::new(fixture.conflict_genesis, fixture.k, fixture.nca());

    // The opening vote: the tip's committed state plus the six foreign
    // reds. Its published head is the streak's first link. The root
    // minimum sits at the newest leaf (zero); the red load lands on the
    // genesis leaf, the observable the streak steps below.
    let first = voter.vote(&fixture.context());
    assert!(first.accepted, "the fixture zone qualifies at the zero deficit");
    assert_eq!(first.root_minimum, SignedWork::zero(), "the newest leaf pins the root minimum");
    assert_eq!(first.voting_blocks, 6, "the virtual mergeset only: the six foreign reds");
    let genesis_leaf = |id: u64| {
        rig.tree_store
            .scores(fixture.k, id)
            .unwrap()
            .into_iter()
            .find(|leaf| leaf.value == fixture.conflict_genesis)
            .expect("the genesis leaf stands in every state")
            .score
    };
    let mut head = rig.tree_store.latest_vote(&key).unwrap().expect("the opening vote published").id;
    assert_eq!(
        inherited_version(&rig.tree_store, fixture.k, head),
        Some(rig.state_ids[&tip]),
        "the opening run extends the tip's committed state"
    );
    assert_eq!(
        genesis_leaf(head),
        fixture.expected_score() - unit,
        "the oracle score less the leaf's own vote: nine chain blues minus the six reds"
    );

    // Five arrivals on the standing parent: each adds one foreign red to
    // the mergeset beyond the tip, and the next vote applies only it.
    let mut expected_genesis = fixture.expected_score() - unit;
    // What a committed-only voter re-applies: the whole run, per evaluation.
    let mut re_applied = first.voting_blocks;
    // Five arrivals on the standing parent, each a fresh foreign red: a
    // chain hanging off the red 17.
    for i in 0..5u64 {
        fixture.add_child(Hash::from_u64_word(100 + i), Hash::from_u64_word(if i == 0 { 17 } else { 99 + i }));
    }
    let mut last = first;
    for step in 0..5u64 {
        let mut reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
        reds.extend((0..=step).map(|i| Hash::from_u64_word(100 + i)));
        let grown_virtual = Arc::new(make_cd(tip, vec![tip], reds, 0));
        let grown_ctx = UmcVotingContext {
            conflict_genesis: fixture.conflict_genesis,
            subgroup: &fixture.subgroup,
            virtual_cd: &grown_virtual,
            k: fixture.k,
            coloring_reader: &fixture.reader,
        };
        last = voter.vote(&grown_ctx);
        expected_genesis = expected_genesis - unit;

        let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the arrival's run published");
        assert!(entry.id > head, "each arrival takes a fresh head");
        assert_eq!(
            inherited_version(&rig.tree_store, fixture.k, entry.id),
            Some(head),
            "the arrival's state extends the previous head, not a rebuild"
        );
        assert_eq!(entry.events.len() as u64, 7 + step, "the entry carries the grown run");
        assert_eq!(last.voting_blocks, 7 + step, "the vote still reports the whole run");
        assert_eq!(genesis_leaf(entry.id), expected_genesis, "each red lands exactly once: the suffixes compose");
        // The root minimum sits at the newest leaf until the loaded
        // genesis leaf sinks below zero and takes over as the minimum.
        assert_eq!(
            last.root_minimum,
            std::cmp::min(SignedWork::zero(), expected_genesis),
            "the root minimum follows the loaded genesis leaf down"
        );
        assert_eq!(
            last.accepted,
            expected_genesis >= SignedWork::zero(),
            "the zone slips over the deficit once the genesis leaf goes negative, and the failing runs still chain"
        );
        head = entry.id;
        re_applied += last.voting_blocks;
    }
    // The streak applied each arrival once (eleven events total); a
    // committed-only voter re-applies the run per evaluation.
    assert_eq!(re_applied, 6 + 7 + 8 + 9 + 10 + 11, "the re-applied total grows quadratically with the streak");

    // A from-scratch voter that only ever saw the final mergeset answers
    // identically: the chained extensions composed into the same state.
    let fresh_rig = fixture.tree_rig();
    let fresh_voter = TreeUmcVoter::new(fixture.headers.clone(), fixture.reachability.clone(), fresh_rig.tree_store.clone(), deficit);
    let mut final_reds: Vec<Hash> = fixture.virtual_cd.reds.iter().copied().collect();
    final_reds.extend((0..5u64).map(|i| Hash::from_u64_word(100 + i)));
    let final_virtual = Arc::new(make_cd(tip, vec![tip], final_reds.clone(), 0));
    let fresh_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &final_virtual,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };
    let fresh = fresh_voter.vote(&fresh_ctx);
    assert_eq!(last.root_minimum, fresh.root_minimum, "the streak's final state equals the from-scratch rebuild");
    assert_eq!(last.accepted, fresh.accepted, "the streak's final decision equals the from-scratch rebuild");
    let fresh_entry = fresh_rig.tree_store.latest_vote(&key).unwrap().expect("the fresh voter published");
    assert_eq!(fresh_entry.events, rig.tree_store.latest_vote(&key).unwrap().expect("the streak entry stands").events);
    assert!(rig.tree_store.metadata(fixture.k, head).unwrap().is_some(), "the streak's states stay published");

    // The parent finally moves: a heavier same-side block becomes the
    // selected anchor, the entry misses, and the vote rebuilds from that
    // parent's committed state rather than the streak's head.
    let selected_anchor: Hash = 10_u64.into();
    let moved_virtual = Arc::new(make_cd(selected_anchor, vec![selected_anchor, tip], final_reds, 0));
    let moved_ctx = UmcVotingContext {
        conflict_genesis: fixture.conflict_genesis,
        subgroup: &fixture.subgroup,
        virtual_cd: &moved_virtual,
        k: fixture.k,
        coloring_reader: &fixture.reader,
    };
    voter.vote(&moved_ctx);
    let entry = rig.tree_store.latest_vote(&key).unwrap().expect("the side published its run");
    assert_eq!(entry.selected_anchor, selected_anchor, "the entry names the new selected anchor");
    assert_eq!(
        inherited_version(&rig.tree_store, fixture.k, entry.id),
        Some(rig.state_ids[&selected_anchor]),
        "the moved run rebuilds on the new parent's committed state, not on the streak's head"
    );
    assert_eq!(entry.events.len(), 12, "the tip's blue plus the eleven reds");
}

/// The deficit boundary at k = 4: umc_deficit_work is isqrt(4) units of the
/// genesis work, the zone's root minimum sits exactly at minus that, and
/// one SignedWork unit of allowance either side flips the acceptance. The
/// zone: a genesis leaf, the tip as its child, and three reds off the
/// genesis, so the genesis leaf lands at minus two units of work exactly.
#[test]
fn deficit_boundary_of_umc_deficit_work_flips_acceptance_at_k_four() {
    let g: Hash = 1_u64.into();
    let c: Hash = 2_u64.into();
    let r1: Hash = 3_u64.into();
    let r2: Hash = 4_u64.into();
    let r3: Hash = 5_u64.into();
    let k: KType = 4;

    let mut reachability = MemoryReachabilityStore::new();
    let mut relations = MemoryRelationsStore::new();
    {
        let mut builder = DagBuilder::new(&mut reachability, &mut relations);
        builder.init();
        builder.add_block(DagBlock::new(g, vec![ORIGIN]));
        builder.add_block_with_selected_parent(DagBlock::new(c, vec![g]), g);
        builder.add_block_with_selected_parent(DagBlock::new(r1, vec![g]), g);
        builder.add_block_with_selected_parent(DagBlock::new(r2, vec![g]), g);
        builder.add_block_with_selected_parent(DagBlock::new(r3, vec![g]), g);
    }
    let headers = Arc::new(MemoryHeaderStore::new());
    for (hash, parents, blue_work) in [(g, vec![], 0u64), (c, vec![g], 1), (r1, vec![g], 1), (r2, vec![g], 1), (r3, vec![g], 1)] {
        let mut header = Header::from_precomputed_hash(hash, parents);
        header.bits = 0x207fffff;
        header.blue_work = BlueWorkType::from_u64(blue_work);
        headers.insert(Arc::new(header));
    }
    let mut reader = MemoryColoringReader::default();
    reader.add(g, make_cd(ORIGIN, vec![], vec![], 0));
    reader.add(c, make_cd(g, vec![g], vec![], 1));

    let reachability_service = MTReachabilityService::new(Arc::new(RwLock::new(reachability)));
    let is_ancestor = |probe: AncestryProbe<'_, Hash>| reachability_service.is_dag_ancestor_of(*probe.leaf, *probe.block);

    let unit = SignedWork::from(calc_work(0x207fffff));
    let (_lifetime, tree_store) = test_facade();
    let publish = |extends: Option<u64>, block: Hash| {
        let id = tree_store.register_version(ConflictZoneColoringKey::new(g, block, k, false)).unwrap();
        let mut builder = tree_store.open_tree(k, TreeVersionIds { inherited_version: extends, output_version: id });
        builder.apply_vote(Arrival { block, blue: true, work: unit }, &is_ancestor);
        builder.publish().unwrap()
    };
    let id_g = publish(None, g);
    publish(Some(id_g), c);

    let virtual_cd = Arc::new(make_cd(c, vec![c], vec![r1, r2, r3], 2));
    let subgroup = vec![c];
    let ctx = UmcVotingContext { conflict_genesis: g, subgroup: &subgroup, virtual_cd: &virtual_cd, k, coloring_reader: &reader };
    let vote =
        |deficit: SignedWork| TreeUmcVoter::new(headers.clone(), reachability_service.clone(), tree_store.clone(), deficit).vote(&ctx);

    let deficit = umc_deficit_work(k, g, &headers);
    assert_eq!(deficit, SignedWork::from(calc_work(0x207fffff) * 2u64), "isqrt(4) is two units of the genesis work");

    let one_unit = SignedWork::from(Uint192::from_u64(1));
    let probe_result = vote(SignedWork::zero());
    assert!(!probe_result.accepted, "at zero allowance the zone is rejected");
    assert_eq!(
        probe_result.root_minimum,
        SignedWork::zero() - unit - unit,
        "the root minimum is minus two units of work: the genesis leaf carried the tip's work and paid three red votes"
    );

    let at_boundary = vote(deficit);
    assert!(!vote(deficit - one_unit).accepted, "one unit less allowance rejects the minimum at minus the deficit");
    assert!(at_boundary.accepted, "the root minimum sits exactly at minus the deficit");
    assert!(vote(deficit + one_unit).accepted, "one unit more allowance accepts it");
    assert_eq!(at_boundary.voting_blocks, 3, "the three reds vote; the virtual mergeset holds the tip alone");
}
