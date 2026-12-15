//! FR-REG-10: anyone can recompute the active duplicates from the public leaves alone
//! (`factorcheck log audit`, D-31). `registry::audit(&[Leaf])` recomputes the size, the RFC 9162 root, the
//! number of active registrations and the tags with more than one active registration.
//!
//! Expected API (frozen): `audit(&[Leaf]) -> Result<AuditFindings, RegistryError>`, `AuditFindings
//! {size, root, active_registrations, duplicate_active_tags}`. Rulings: a log that holds two active
//! registrations for one tag is reported in `duplicate_active_tags` (ascending tag order, each tag once)
//! and is `Ok`, not an error: the audit exists to expose a faulty log (D-04). A release that references a
//! missing or non-register leaf is `Err(RegistryError::UnknownRegistration)`. The audit does not use `TagLog`
//! state and checks no signatures.

use factorcheck_domain::registry::{audit, merkle_root, AuditFindings, RegistryError};
use factorcheck_domain::shared::{
    Ed25519Signature, KeyEpoch, Leaf, LeafIndex, NodeHash, Tag, TreeSize,
};

fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

fn reg(t: u8, s: u8) -> Leaf {
    Leaf::register(tag(t), Ed25519Signature::from_bytes([s; 64]))
}

fn rel(t: u8, of: u64, s: u8) -> Leaf {
    Leaf::release(
        tag(t),
        LeafIndex::new(of),
        Ed25519Signature::from_bytes([s; 64]),
    )
}

fn root_of(leaves: &[Leaf]) -> factorcheck_domain::shared::MerkleRoot {
    let hashes: Vec<NodeHash> = leaves.iter().map(Leaf::leaf_hash).collect();
    merkle_root(&hashes)
}

#[test]
fn fr_reg_10_audit_of_an_empty_log() {
    let findings = audit(&[]).expect("audit");
    assert_eq!(
        findings,
        AuditFindings {
            size: TreeSize::new(0),
            root: root_of(&[]),
            active_registrations: 0,
            duplicate_active_tags: Vec::new(),
        }
    );
}

#[test]
fn fr_reg_10_audit_of_a_clean_log_counts_active_registrations_and_recomputes_the_root() {
    let leaves = [reg(1, 1), reg(2, 2), rel(1, 0, 3), reg(1, 4), reg(3, 5)];
    let findings = audit(&leaves).expect("audit");
    assert_eq!(findings.size, TreeSize::new(5));
    assert_eq!(findings.root, root_of(&leaves));
    assert_eq!(
        findings.active_registrations, 3,
        "tags 2, 1 (second registration) and 3"
    );
    assert!(findings.duplicate_active_tags.is_empty());
}

#[test]
fn fr_reg_10_audit_reports_tags_with_more_than_one_active_registration() {
    // A faulty log: tag 9 registered three times and tag 4 twice, with no releases; tag 7 clean.
    let leaves = [
        reg(9, 1),
        reg(7, 2),
        reg(4, 3),
        reg(9, 4),
        reg(4, 5),
        reg(9, 6),
    ];
    let findings = audit(&leaves).expect("audit of a faulty log still succeeds");
    assert_eq!(findings.size, TreeSize::new(6));
    assert_eq!(findings.root, root_of(&leaves));
    assert_eq!(findings.active_registrations, 6);
    assert_eq!(findings.duplicate_active_tags, vec![tag(4), tag(9)]);
}

#[test]
fn fr_reg_10_audit_ignores_released_registrations_when_looking_for_duplicates() {
    // tag 1 registered twice, but the first registration was released before the second.
    let leaves = [reg(1, 1), rel(1, 0, 2), reg(1, 3)];
    let findings = audit(&leaves).expect("audit");
    assert!(findings.duplicate_active_tags.is_empty());
    assert_eq!(findings.active_registrations, 1);
    // released after the duplicate appeared: still faulty at the time, but only one is active now
    let leaves = [reg(1, 1), reg(1, 2), rel(1, 0, 3)];
    let findings = audit(&leaves).expect("audit");
    assert!(findings.duplicate_active_tags.is_empty());
    assert_eq!(findings.active_registrations, 1);
}

#[test]
fn fr_reg_10_audit_rejects_a_release_of_a_missing_or_non_register_leaf() {
    assert_eq!(
        audit(&[rel(1, 0, 1)]).err(),
        Some(RegistryError::UnknownRegistration)
    );
    assert_eq!(
        audit(&[reg(1, 1), rel(1, 9, 2)]).err(),
        Some(RegistryError::UnknownRegistration)
    );
    assert_eq!(
        audit(&[reg(1, 1), rel(1, 0, 2), rel(1, 1, 3)]).err(),
        Some(RegistryError::UnknownRegistration),
        "a release leaf is not a register leaf"
    );
}

#[test]
fn fr_reg_10_audit_is_deterministic_and_depends_only_on_the_leaves() {
    let leaves = [reg(1, 1), reg(1, 2), reg(2, 3)];
    assert_eq!(audit(&leaves), audit(&leaves));
    let mut changed = leaves;
    changed[2] = reg(2, 4);
    let a = audit(&leaves).expect("a");
    let b = audit(&changed).expect("b");
    assert_ne!(
        a.root, b.root,
        "a different signature is a different leaf and a different root"
    );
    assert_eq!(a.duplicate_active_tags, b.duplicate_active_tags);
}
