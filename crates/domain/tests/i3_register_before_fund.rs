//! I3 (register before fund), FR-FIN-04 (I2 then I3), NFR-11 lane L6c: a purchase becomes Active only after its
//! registration, as proven by a receipt built from a verified inclusion proof, is the one the purchase holds.
//! These tests fail if the invariant breaks: an activation from any state before Registered, with a receipt of
//! another tag or another leaf, or without a registration, must be refused and the purchase must not be Active.
//! Fixed seed (NFR-02).

use factorcheck_domain::financing::{
    ActivationInputs, BookExposure, FinancingError, Offer, Purchase, PurchaseState,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, EvidenceGrade, EvidenceId, EvidenceRef, FreshnessLimit,
    Instant, InvoiceKey, InvoiceSnapshot, InvoiceStatus, KeyEpoch, LeafIndex, MerkleRoot, Money,
    ParticipantId, ProgramId, ProgramTerms, PurchaseId, RegistrationReceipt, Tag, TreeSize,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const T0: i64 = 1_700_000_000_000;

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}
fn tag(b: u8, epoch: u32) -> Tag {
    Tag::new([b; 32], KeyEpoch::new(epoch))
}
fn receipt(tag_byte: u8, epoch: u32, leaf: u64, size: u64) -> RegistrationReceipt {
    RegistrationReceipt::from_verified(
        tag(tag_byte, epoch),
        LeafIndex::new(leaf),
        TreeSize::new(size),
        MerkleRoot::from_bytes([5; 32]),
    )
}
fn inputs() -> ActivationInputs {
    let terms = ProgramTerms::new(
        vec![InvoiceStatus::Approved],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(10_000).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("fresh"),
        usd(0),
    )
    .expect("terms");
    ActivationInputs {
        invoice: InvoiceSnapshot {
            program_id: ProgramId::from_bytes([1; 32]),
            invoice_key: InvoiceKey::from_bytes([2; 32]),
            customer: CustomerId::new(CustomerKind::Duns, "987654321").expect("customer"),
            status: InvoiceStatus::Approved,
            approved: Some(usd(1000)),
            paid: usd(0),
            paid_date: None,
            credited: usd(0),
            grade: EvidenceGrade::A,
            captured_at: Instant::from_millis(T0),
            evidence: vec![EvidenceId::from_bytes([9; 16])],
        },
        evidence: vec![EvidenceRef {
            id: EvidenceId::from_bytes([9; 16]),
            grade: EvidenceGrade::A,
            captured_at: Instant::from_millis(T0),
        }],
        terms,
        book: BookExposure {
            customer_outstanding: usd(1),
            factor_total_outstanding: usd(1),
        },
    }
}
fn offer() -> Offer {
    Offer {
        purchase_id: PurchaseId::from_bytes([4; 16]),
        program_id: ProgramId::from_bytes([1; 32]),
        factor: ParticipantId::from_bytes([3; 16]),
        invoice_key: InvoiceKey::from_bytes([2; 32]),
        face: usd(1000),
        requested_advance: usd(0),
        evidence: vec![EvidenceId::from_bytes([9; 16])],
    }
}
fn at() -> Instant {
    Instant::from_millis(T0)
}
fn verified() -> Purchase {
    let mut p = Purchase::submit(offer(), at()).expect("submit").0;
    p.mark_verified(at()).expect("verify");
    p
}
fn registered(tag_byte: u8, leaf: u64) -> Purchase {
    let mut p = verified();
    p.mark_registered(&receipt(tag_byte, 1, leaf, leaf + 1), at())
        .expect("register");
    p
}

#[test]
fn i3_a_purchase_activates_with_the_receipt_of_its_own_registration() {
    let mut p = registered(7, 3);
    p.activate(&receipt(7, 1, 3, 4), &inputs(), at())
        .expect("registered then activated");
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn i3_no_activation_before_the_registered_state() {
    let mut submitted = Purchase::submit(offer(), at()).expect("submit").0;
    assert_eq!(
        submitted.activate(&receipt(7, 1, 3, 4), &inputs(), at()),
        Err(FinancingError::InvalidTransition)
    );
    assert_ne!(submitted.state(), PurchaseState::Active);
    let mut v = verified();
    assert_eq!(
        v.activate(&receipt(7, 1, 3, 4), &inputs(), at()),
        Err(FinancingError::InvalidTransition)
    );
    assert_eq!(
        v.state(),
        PurchaseState::Verified,
        "refusal changes nothing"
    );
}

#[test]
fn i3_a_receipt_of_another_tag_epoch_or_leaf_never_activates() {
    for (name, rc) in [
        ("other tag", receipt(8, 1, 3, 4)),
        ("other epoch", receipt(7, 2, 3, 4)),
        ("other leaf", receipt(7, 1, 2, 4)),
    ] {
        let mut p = registered(7, 3);
        assert_eq!(
            p.activate(&rc, &inputs(), at()),
            Err(FinancingError::RegistrationMismatch),
            "{name}"
        );
        assert_eq!(p.state(), PurchaseState::Registered, "{name}");
    }
}

#[test]
fn i3_property_activation_happens_iff_the_receipt_is_the_registered_one() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 512,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[3; 32]),
    );
    let strategy = (
        any::<u8>(),
        1u32..4,
        0u64..1000,
        any::<u8>(),
        1u32..4,
        0u64..1000,
    );
    runner
        .run(&strategy, |(tb, te, tl, rb, re, rl)| {
            let mut p = Purchase::submit(offer(), at()).expect("submit").0;
            p.mark_verified(at()).expect("verify");
            p.mark_registered(&receipt(tb, te, tl, tl + 1), at())
                .expect("register");
            let result = p.activate(&receipt(rb, re, rl, rl + 1), &inputs(), at());
            let same = (tb, te, tl) == (rb, re, rl);
            if same {
                prop_assert!(result.is_ok());
                prop_assert_eq!(p.state(), PurchaseState::Active);
            } else {
                prop_assert_eq!(result, Err(FinancingError::RegistrationMismatch));
                prop_assert_eq!(p.state(), PurchaseState::Registered);
            }
            Ok(())
        })
        .expect("I3 property");
}
