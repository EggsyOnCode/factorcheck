//! FR-FIN-04, FR-FIN-08, I3, I4 through the registry stub in testkit: a receipt from the stub drives
//! `Purchase::mark_registered` and `Purchase::activate`; a duplicate tag cannot register, so a second purchase
//! never reaches Active; closing a purchase releases its registration so the tag is free again.

use factorcheck_domain::events::EventPayload;
use factorcheck_domain::financing::{
    ActivationInputs, BookExposure, CloseReason, FinancingError, Offer, Purchase, PurchaseState,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, EvidenceGrade, EvidenceId, EvidenceRef, FreshnessLimit,
    Instant, InvoiceKey, InvoiceSnapshot, InvoiceStatus, KeyEpoch, LeafIndex, Money, ParticipantId,
    ProgramId, ProgramTerms, PurchaseId, Tag,
};
use factorcheck_testkit::registry::{StubRegistry, StubRegistryError};

const T0: i64 = 1_700_000_000_000;

fn now() -> Instant {
    Instant::from_millis(T0)
}
fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}
fn tag(b: u8) -> Tag {
    Tag::new([b; 32], KeyEpoch::new(1))
}
fn offer(id: u8) -> Offer {
    Offer {
        purchase_id: PurchaseId::from_bytes([id; 16]),
        program_id: ProgramId::from_bytes([1; 32]),
        factor: ParticipantId::from_bytes([id; 16]),
        invoice_key: InvoiceKey::from_bytes([2; 32]),
        face: usd(10_000),
        requested_advance: usd(8000),
        evidence: vec![EvidenceId::from_bytes([9; 16])],
    }
}
fn inputs() -> ActivationInputs {
    ActivationInputs {
        invoice: InvoiceSnapshot {
            program_id: ProgramId::from_bytes([1; 32]),
            invoice_key: InvoiceKey::from_bytes([2; 32]),
            customer: CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
            status: InvoiceStatus::Approved,
            approved: Some(usd(10_000)),
            paid: usd(0),
            paid_date: None,
            credited: usd(0),
            grade: EvidenceGrade::A,
            captured_at: now(),
            evidence: vec![EvidenceId::from_bytes([9; 16])],
        },
        evidence: vec![EvidenceRef {
            id: EvidenceId::from_bytes([9; 16]),
            grade: EvidenceGrade::A,
            captured_at: now(),
        }],
        terms: ProgramTerms::new(
            vec![InvoiceStatus::Approved],
            EvidenceGrade::A,
            BasisPoints::new(8000).expect("bp"),
            BasisPoints::new(10_000).expect("bp"),
            5,
            FreshnessLimit::from_secs(86_400).expect("fresh"),
            usd(0),
        )
        .expect("terms"),
        book: BookExposure {
            customer_outstanding: usd(1000),
            factor_total_outstanding: usd(10_000),
        },
    }
}
fn verified(id: u8) -> Purchase {
    let mut p = Purchase::submit(offer(id), now()).expect("submit").0;
    p.mark_verified(now()).expect("verify");
    p
}

#[test]
fn fr_fin_04_stub_registry_receipt_drives_register_then_activate() {
    let mut reg = StubRegistry::new();
    let receipt = reg.register(tag(7)).expect("register");
    let mut p = verified(4);
    p.mark_registered(&receipt, now()).expect("registered");
    assert_eq!(p.state(), PurchaseState::Registered);
    p.activate(&receipt, &inputs(), now()).expect("activate");
    assert_eq!(p.state(), PurchaseState::Active);
    assert_eq!(p.registration(), Some(receipt.leaf_index()));
}

#[test]
fn fr_fin_04_i3_receipt_of_another_registration_does_not_fund() {
    let mut reg = StubRegistry::new();
    let mine = reg.register(tag(7)).expect("mine");
    let other = reg.register(tag(8)).expect("other");
    let mut p = verified(4);
    p.mark_registered(&mine, now()).expect("registered");
    assert_eq!(
        p.activate(&other, &inputs(), now()),
        Err(FinancingError::RegistrationMismatch)
    );
    assert_eq!(p.state(), PurchaseState::Registered);
}

#[test]
fn fr_fin_04_i4_second_factor_with_the_same_tag_never_registers_so_never_activates() {
    let mut reg = StubRegistry::new();
    let winner = reg.register(tag(7)).expect("winner");
    let size = reg.size();
    assert_eq!(
        reg.register(tag(7)),
        Err(StubRegistryError::Duplicate(winner.leaf_index()))
    );
    assert_eq!(
        reg.size(),
        size,
        "a rejected duplicate writes no leaf (D-04)"
    );
    let mut loser = verified(5);
    let events = loser
        .reject(
            factorcheck_domain::shared::RejectReason::DuplicateTag,
            now(),
        )
        .expect("reject");
    assert_eq!(loser.state(), PurchaseState::Rejected);
    assert!(
        matches!(events[0].payload(), EventPayload::PurchaseClosed(c) if c.registration.is_none())
    );
}

#[test]
fn fr_fin_08_purchase_closed_registration_releases_the_stub_leaf_and_frees_the_tag() {
    let mut reg = StubRegistry::new();
    let receipt = reg.register(tag(7)).expect("register");
    let mut p = verified(4);
    p.mark_registered(&receipt, now()).expect("registered");
    p.activate(&receipt, &inputs(), now()).expect("activate");
    let events = p.close(CloseReason::Defaulted, now()).expect("close");
    let leaf: LeafIndex = match events[0].payload() {
        EventPayload::PurchaseClosed(c) => c.registration.expect("registration to release"),
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(leaf, receipt.leaf_index());
    assert!(reg.is_active(&tag(7)));
    reg.release(leaf).expect("release");
    assert!(!reg.is_active(&tag(7)));
    reg.register(tag(7))
        .expect("tag is free again after release");
}

#[test]
fn fr_fin_04_stub_registry_assigns_sequential_leaves_and_sizes() {
    let mut reg = StubRegistry::new();
    for n in 0..5u8 {
        let r = reg.register(tag(n)).expect("register");
        assert_eq!(r.leaf_index(), LeafIndex::new(u64::from(n)));
        assert_eq!(r.tree_size().get(), u64::from(n) + 1);
    }
    assert_eq!(
        reg.release(LeafIndex::new(99)),
        Err(StubRegistryError::UnknownLeaf)
    );
    reg.release(LeafIndex::new(0)).expect("release");
    assert_eq!(
        reg.release(LeafIndex::new(0)),
        Err(StubRegistryError::UnknownLeaf)
    );
    assert_eq!(reg.size(), 6);
}
