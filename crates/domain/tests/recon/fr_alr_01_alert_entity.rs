//! FR-ALR-01, FR-ALR-02 (D-04, D-10, D-29): the Alert entity. `raise` stores what it is given; `consent` lets
//! only a recipient consent, once (`ConsentNotAllowed` otherwise). The two D-04 duplicate alert shapes carry
//! exactly the fields the SRS lists: (a) the rejected factor's own purchase ID, the tag, the winning leaf index,
//! an inclusion proof for that leaf and the tree size up to which no release leaf exists; (b) the winning
//! factor's tag, own leaf index and the attempt time. Identity of the counterparty is never part of either.

use crate::common::*;
use factorcheck_domain::reconciliation::{Alert, AlertContent, AlertKind, ReconciliationError};
use factorcheck_domain::shared::{AlertId, InclusionProof, Instant, LeafIndex, NodeHash, TreeSize};

fn alert_id(n: u8) -> AlertId {
    AlertId::from_bytes([n; 16])
}

fn proof() -> InclusionProof {
    InclusionProof {
        leaf_index: LeafIndex::new(4),
        tree_size: TreeSize::new(9),
        path: vec![
            NodeHash::from_bytes([0xa1; 32]),
            NodeHash::from_bytes([0xb2; 32]),
        ],
    }
}

fn rejected_content() -> AlertContent {
    AlertContent::DuplicateRejected {
        purchase_id: pid(2),
        tag: tag(1),
        winning_leaf_index: LeafIndex::new(4),
        inclusion_proof: proof(),
        no_release_through: TreeSize::new(9),
    }
}

fn winner_content() -> AlertContent {
    AlertContent::DuplicateWinner {
        tag: tag(1),
        leaf_index: LeafIndex::new(4),
        attempted_at: Instant::from_millis(1_800_000_000_500),
    }
}

fn raised_pair() -> (Alert, Alert) {
    let now = Instant::from_millis(1_800_000_001_000);
    let a = Alert::raise(
        alert_id(1),
        program(),
        who(2),
        rejected_content(),
        Some(alert_id(2)),
        now,
    );
    let b = Alert::raise(
        alert_id(2),
        program(),
        who(1),
        winner_content(),
        Some(alert_id(1)),
        now,
    );
    (a, b)
}

#[test]
fn fr_alr_01_raise_stores_what_it_is_given() {
    let (a, _) = raised_pair();
    assert_eq!(a.id(), &alert_id(1));
    assert_eq!(a.program_id(), &program());
    assert_eq!(a.recipient(), &who(2));
    assert_eq!(a.content(), &rejected_content());
    assert_eq!(a.raised_at(), Instant::from_millis(1_800_000_001_000));
    assert_eq!(a.counterparty_alert(), Some(&alert_id(2)));
    assert!(a.consented().is_empty());
}

#[test]
fn fr_alr_01_an_alert_without_a_counterparty_has_none() {
    let a = Alert::raise(
        alert_id(3),
        program(),
        who(5),
        AlertContent::RunCompleted,
        None,
        Instant::from_millis(0),
    );
    assert!(a.counterparty_alert().is_none());
}

#[test]
fn fr_alr_01_the_two_duplicate_alerts_are_linked_to_each_other() {
    let (a, b) = raised_pair();
    assert_eq!(a.counterparty_alert(), Some(b.id()));
    assert_eq!(b.counterparty_alert(), Some(a.id()));
}

#[test]
fn fr_alr_01_rejected_factor_alert_carries_its_purchase_tag_winning_leaf_proof_and_horizon() {
    let (a, _) = raised_pair();
    match a.content() {
        AlertContent::DuplicateRejected {
            purchase_id,
            tag: t,
            winning_leaf_index,
            inclusion_proof,
            no_release_through,
        } => {
            assert_eq!(*purchase_id, pid(2));
            assert_eq!(*t, tag(1));
            assert_eq!(*winning_leaf_index, LeafIndex::new(4));
            assert_eq!(inclusion_proof.leaf_index, *winning_leaf_index);
            assert_eq!(inclusion_proof.tree_size, TreeSize::new(9));
            assert_eq!(inclusion_proof.path.len(), 2);
            assert_eq!(*no_release_through, TreeSize::new(9));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_alr_01_winning_factor_alert_carries_the_tag_its_own_leaf_and_the_attempt_time() {
    let (_, b) = raised_pair();
    match b.content() {
        AlertContent::DuplicateWinner {
            tag: t,
            leaf_index,
            attempted_at,
        } => {
            assert_eq!(*t, tag(1));
            assert_eq!(*leaf_index, LeafIndex::new(4));
            assert_eq!(*attempted_at, Instant::from_millis(1_800_000_000_500));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_alr_02_supplier_duplicate_notice_has_no_factor_identity_or_proof() {
    // D-29: tag and attempt time only; the variant has no purchase ID, leaf index or proof field at all
    let c = AlertContent::DuplicateSupplier {
        tag: tag(1),
        attempted_at: Instant::from_millis(5),
    };
    let a = Alert::raise(
        alert_id(4),
        program(),
        who(SUPPLIER),
        c.clone(),
        None,
        Instant::from_millis(6),
    );
    assert_eq!(a.content(), &c);
    assert_eq!(c.kind(), AlertKind::DuplicateDetected);
}

#[test]
fn fr_alr_01_consent_is_recorded_per_alert_and_per_recipient() {
    let (mut a, mut b) = raised_pair();
    a.consent(&who(2)).expect("rejected factor consents");
    assert_eq!(a.consented(), &[who(2)]);
    assert!(b.consented().is_empty(), "the other alert is unaffected");
    b.consent(&who(1)).expect("winning factor consents");
    assert_eq!(b.consented(), &[who(1)]);
}

#[test]
fn fr_alr_01_only_the_recipient_may_consent() {
    let (mut a, _) = raised_pair();
    assert_eq!(
        a.consent(&who(1)),
        Err(ReconciliationError::ConsentNotAllowed)
    );
    assert_eq!(
        a.consent(&who(77)),
        Err(ReconciliationError::ConsentNotAllowed)
    );
    assert!(a.consented().is_empty());
}

#[test]
fn fr_alr_01_consenting_twice_is_not_allowed() {
    let (mut a, _) = raised_pair();
    a.consent(&who(2)).expect("first");
    assert_eq!(
        a.consent(&who(2)),
        Err(ReconciliationError::ConsentNotAllowed)
    );
    assert_eq!(a.consented(), &[who(2)]);
}

#[test]
fn fr_alr_01_every_content_variant_maps_to_its_alert_kind() {
    let c = pseudo(1);
    let bucket =
        factorcheck_domain::shared::RatioBucket::classify(100, &[500, 2000, 5000]).expect("bucket");
    let table = [
        (rejected_content(), AlertKind::DuplicateDetected),
        (winner_content(), AlertKind::DuplicateDetected),
        (
            AlertContent::DuplicateSupplier {
                tag: tag(1),
                attempted_at: Instant::from_millis(1),
            },
            AlertKind::DuplicateDetected,
        ),
        (
            AlertContent::OverAdvance {
                customer: c,
                purchase_ids: vec![],
                bucket,
            },
            AlertKind::OverAdvanceDetected,
        ),
        (
            AlertContent::RemittanceBreak {
                customer: c,
                purchase_ids: vec![],
                bucket,
            },
            AlertKind::RemittanceBreakDetected,
        ),
        (
            AlertContent::ConcentrationBreach {
                customer: c,
                purchase_ids: vec![],
                bucket,
            },
            AlertKind::ConcentrationLimitBreach,
        ),
        (
            AlertContent::RollForwardBreak {
                customer: c,
                bucket,
            },
            AlertKind::RollForwardBreakDetected,
        ),
        (
            AlertContent::EarlyRepayment {
                customer: c,
                purchase_ids: vec![],
            },
            AlertKind::EarlyRepaymentFlag,
        ),
        (
            AlertContent::RemittanceUnknown {
                customer: c,
                purchase_ids: vec![],
            },
            AlertKind::RemittanceUnknown,
        ),
        (
            AlertContent::SupplierNotice {
                kind: AlertKind::OverAdvanceDetected,
                customer: c,
                bucket: Some(bucket),
            },
            AlertKind::OverAdvanceDetected,
        ),
        (AlertContent::RunCompleted, AlertKind::RunCompleted),
    ];
    for (content, kind) in table {
        assert_eq!(content.kind(), kind, "{content:?}");
    }
}
