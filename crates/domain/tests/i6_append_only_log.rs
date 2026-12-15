//! I6 (append-only): the tree size never decreases, and every published root is consistent with every
//! earlier root (RFC 9162 consistency proof), and every leaf stays included. Random register and release
//! sequences through the two-phase append (`common/oplog.rs`), roots checked against the independent RFC 9162
//! reference (`common/rfc9162.rs`). Anchors: size strictly greater than the latest, nonce latest plus one
//! (D-09). Fixed seed (NFR-02).
//!
//! Expected API (frozen): `TagLog::{record_anchor, latest_anchor, replay, size, active_for}`,
//! `registry::{merkle_root, verify_consistency, verify_inclusion}`, `RegistryError::AnchorNotMonotonic`
//! (code `registry.anchor_not_monotonic`). Ruling: a rejected anchor changes nothing; a first anchor has
//! nonce 1 (latest nonce is 0 before the first, D-09).

#[path = "common/oplog.rs"]
mod oplog;
#[path = "common/rfc9162.rs"]
mod rfc;

use factorcheck_domain::events::{AggregateId, EventPayload};
use factorcheck_domain::registry::{verify_consistency, verify_inclusion, RegistryError, TagLog};
use factorcheck_domain::shared::{
    ConsistencyProof, Ed25519Signature, InclusionProof, Instant, KeyEpoch, Leaf, LeafIndex,
    MerkleRoot, NodeHash, TreeSize,
};
use oplog::{op_strategy, program, runner, tag, Outcome, Sim, TAGS};
use proptest::prelude::*;

fn nodes(hashes: &[rfc::Hash]) -> Vec<NodeHash> {
    hashes.iter().map(|h| NodeHash::from_bytes(*h)).collect()
}

fn size(n: usize) -> TreeSize {
    TreeSize::new(u64::try_from(n).expect("u64"))
}

#[test]
fn i6_size_never_decreases_and_every_root_is_consistent_with_every_earlier_root() {
    let strategy = proptest::collection::vec(op_strategy(), 1..40);
    runner(6, 64)
        .run(&strategy, |ops| {
            let mut sim = Sim::new();
            let mut previous = sim.log.size();
            for op in &ops {
                let outcome = sim.apply(op);
                let now = sim.log.size();
                prop_assert!(now >= previous, "size decreased");
                match outcome {
                    Outcome::Appended => prop_assert_eq!(now.get(), previous.get() + 1),
                    Outcome::Rejected => prop_assert_eq!(now, previous),
                }
                previous = now;
            }
            let hashes: Vec<rfc::Hash> = sim
                .leaves
                .iter()
                .map(|l| rfc::leaf_hash(&l.to_wire_bytes()))
                .collect();
            let n = hashes.len();
            prop_assert_eq!(sim.roots.len(), n + 1);
            for (k, root) in sim.roots.iter().enumerate() {
                prop_assert_eq!(
                    root.as_bytes(),
                    &rfc::mth(&hashes[..k]),
                    "root at size {}",
                    k
                );
            }
            for old in 1..=n {
                for new in old..=n {
                    let proof = ConsistencyProof {
                        old_size: size(old),
                        new_size: size(new),
                        path: nodes(&rfc::consistency_proof(old, &hashes[..new])),
                    };
                    prop_assert_eq!(
                        verify_consistency(&proof, &sim.roots[old], &sim.roots[new]),
                        Ok(()),
                        "{} -> {}",
                        old,
                        new
                    );
                }
            }
            for (i, leaf) in sim.leaves.iter().enumerate() {
                let proof = InclusionProof {
                    leaf_index: LeafIndex::new(u64::try_from(i).expect("u64")),
                    tree_size: size(n),
                    path: nodes(&rfc::inclusion_path(i, &hashes)),
                };
                let receipt = verify_inclusion(leaf, &proof, &sim.roots[n]).expect("inclusion");
                prop_assert_eq!(receipt.leaf_index(), proof.leaf_index);
            }
            // The aggregate is a pure function of the leaves (replay), so history cannot be rewritten
            // without changing a leaf hash and therefore every later root.
            let rebuilt = TagLog::replay(program(), &sim.leaves).expect("replay");
            for t in 0..TAGS {
                prop_assert_eq!(rebuilt.active_for(&tag(t)), sim.log.active_for(&tag(t)));
            }
            prop_assert_eq!(&rebuilt, &sim.log);
            Ok(())
        })
        .expect("property");
}

#[test]
fn i6_consistency_between_different_histories_is_rejected() {
    // Two logs that diverge at leaf 2 must not be consistent.
    let mut a = Sim::new();
    let mut b = Sim::new();
    for op in [oplog::Op::Register(0), oplog::Op::Register(1)] {
        a.apply(&op);
        b.apply(&op);
    }
    a.apply(&oplog::Op::Register(2));
    b.apply(&oplog::Op::Register(3));
    let hashes: Vec<rfc::Hash> = a
        .leaves
        .iter()
        .map(|l| rfc::leaf_hash(&l.to_wire_bytes()))
        .collect();
    let proof = ConsistencyProof {
        old_size: size(3),
        new_size: size(3),
        path: nodes(&rfc::consistency_proof(3, &hashes)),
    };
    assert_eq!(verify_consistency(&proof, &a.roots[3], &a.roots[3]), Ok(()));
    assert_eq!(
        verify_consistency(&proof, &b.roots[3], &a.roots[3]),
        Err(RegistryError::InvalidProof)
    );
    // Shrinking is not a valid consistency claim.
    let backwards = ConsistencyProof {
        old_size: size(3),
        new_size: size(2),
        path: Vec::new(),
    };
    assert_eq!(
        verify_consistency(&backwards, &a.roots[3], &a.roots[2]),
        Err(RegistryError::InvalidProof)
    );
}

fn log_with_leaves(n: u8) -> (TagLog, Vec<Leaf>) {
    let mut log = TagLog::new(program());
    let mut leaves = Vec::new();
    for i in 0..n {
        let leaf = Leaf::register(tag(i % 250), Ed25519Signature::from_bytes([i; 64]));
        let index = log.check_append(&leaf).expect("distinct tags");
        leaves.push(leaf);
        let hashes: Vec<NodeHash> = leaves.iter().map(Leaf::leaf_hash).collect();
        log.record_appended(
            &leaf,
            index,
            size(leaves.len()),
            factorcheck_domain::registry::merkle_root(&hashes),
            None,
            Instant::from_millis(1_700_000_000_000),
        )
        .expect("record");
    }
    (log, leaves)
}

fn anchor(log: &mut TagLog, sz: usize, nonce: u64) -> Result<(), RegistryError> {
    let events = log.record_anchor(
        KeyEpoch::new(1),
        size(sz),
        MerkleRoot::from_bytes([sz as u8; 32]),
        nonce,
        format!("0xtx{nonce}"),
        Instant::from_millis(1_700_000_001_000),
    )?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].aggregate(), &AggregateId::TagLog(program()));
    match events[0].payload() {
        EventPayload::AnchorPublished(e) => {
            assert_eq!(e.program_id, program());
            assert_eq!(e.epoch, KeyEpoch::new(1));
            assert_eq!(e.size, size(sz));
            assert_eq!(e.root, MerkleRoot::from_bytes([sz as u8; 32]));
            assert_eq!(e.nonce, nonce);
            assert_eq!(e.tx_ref, format!("0xtx{nonce}"));
        }
        other => panic!("unexpected event {other:?}"),
    }
    Ok(())
}

#[test]
fn i6_anchor_before_the_first_is_size_zero_nonce_zero() {
    let log = TagLog::new(program());
    assert_eq!(log.latest_anchor(), (TreeSize::new(0), 0));
}

#[test]
fn i6_anchor_size_must_strictly_increase_and_nonce_is_latest_plus_one() {
    let (mut log, _leaves) = log_with_leaves(8);
    // first anchor: nonce must be 1
    assert_eq!(
        anchor(&mut log, 3, 2),
        Err(RegistryError::AnchorNotMonotonic)
    );
    assert_eq!(
        anchor(&mut log, 3, 0),
        Err(RegistryError::AnchorNotMonotonic)
    );
    assert_eq!(
        log.latest_anchor(),
        (TreeSize::new(0), 0),
        "a rejected anchor changes nothing"
    );
    assert_eq!(anchor(&mut log, 3, 1), Ok(()));
    assert_eq!(log.latest_anchor(), (size(3), 1));
    // same size, smaller size
    assert_eq!(
        anchor(&mut log, 3, 2),
        Err(RegistryError::AnchorNotMonotonic)
    );
    assert_eq!(
        anchor(&mut log, 2, 2),
        Err(RegistryError::AnchorNotMonotonic)
    );
    // stale and skipped nonces
    assert_eq!(
        anchor(&mut log, 5, 1),
        Err(RegistryError::AnchorNotMonotonic)
    );
    assert_eq!(
        anchor(&mut log, 5, 3),
        Err(RegistryError::AnchorNotMonotonic)
    );
    assert_eq!(log.latest_anchor(), (size(3), 1));
    assert_eq!(anchor(&mut log, 5, 2), Ok(()));
    assert_eq!(anchor(&mut log, 8, 3), Ok(()));
    assert_eq!(log.latest_anchor(), (size(8), 3));
}

#[test]
fn i6_anchor_not_monotonic_has_a_stable_code() {
    assert_eq!(
        RegistryError::AnchorNotMonotonic.code(),
        "registry.anchor_not_monotonic"
    );
}
