//! I2, I3, FR-FIN-04, FR-FIN-05, SRS 9.3 "Funding gate": for random evidence grades, ages, statuses and
//! amounts a purchase activates if and only if I2 and I3 hold; and the advance rule (FR-FIN-05) matches an
//! independent integer reference. Fixed seed (NFR-02).
//!
//! Provisional (D-s2-l2a-1): the gate looks at the supplied evidence list and needs at least one item that is
//! both at or above the minimum grade and fresh (age <= freshness, inclusive).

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
const FRESH_SECS: u64 = 86_400;

fn runner(seed: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 1024,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}
fn tag(b: u8) -> Tag {
    Tag::new([b; 32], KeyEpoch::new(1))
}
fn receipt(tag_byte: u8, leaf: u64) -> RegistrationReceipt {
    RegistrationReceipt::from_verified(
        tag(tag_byte),
        LeafIndex::new(leaf),
        TreeSize::new(leaf + 1),
        MerkleRoot::from_bytes([5; 32]),
    )
}
fn grade_of(n: u8) -> EvidenceGrade {
    match n % 3 {
        0 => EvidenceGrade::C,
        1 => EvidenceGrade::B,
        _ => EvidenceGrade::A,
    }
}
fn status_of(n: u8) -> InvoiceStatus {
    [
        InvoiceStatus::Unknown,
        InvoiceStatus::Received,
        InvoiceStatus::Approved,
        InvoiceStatus::Scheduled,
        InvoiceStatus::PartiallyPaid,
        InvoiceStatus::Paid,
        InvoiceStatus::Rejected,
        InvoiceStatus::Credited,
    ][usize::from(n % 8)]
}
fn eligible() -> Vec<InvoiceStatus> {
    vec![InvoiceStatus::Approved, InvoiceStatus::Scheduled]
}
fn terms(min: EvidenceGrade, rate: u16) -> ProgramTerms {
    ProgramTerms::new(
        eligible(),
        min,
        BasisPoints::new(rate).expect("bp"),
        BasisPoints::new(10_000).expect("bp"),
        5,
        FreshnessLimit::from_secs(FRESH_SECS).expect("fresh"),
        usd(0),
    )
    .expect("terms")
}
fn snapshot(status: InvoiceStatus, approved: Option<i128>) -> InvoiceSnapshot {
    InvoiceSnapshot {
        program_id: ProgramId::from_bytes([1; 32]),
        invoice_key: InvoiceKey::from_bytes([2; 32]),
        customer: CustomerId::new(CustomerKind::Duns, "987654321").expect("customer"),
        status,
        approved: approved.map(usd),
        paid: usd(0),
        paid_date: None,
        credited: usd(0),
        grade: EvidenceGrade::A,
        captured_at: Instant::from_millis(T0),
        evidence: vec![EvidenceId::from_bytes([9; 16])],
    }
}
fn offer(face: i128, advance: i128) -> Offer {
    Offer {
        purchase_id: PurchaseId::from_bytes([4; 16]),
        program_id: ProgramId::from_bytes([1; 32]),
        factor: ParticipantId::from_bytes([3; 16]),
        invoice_key: InvoiceKey::from_bytes([2; 32]),
        face: usd(face),
        requested_advance: usd(advance),
        evidence: vec![EvidenceId::from_bytes([9; 16])],
    }
}
fn registered(face: i128, advance: i128) -> Purchase {
    let mut p = Purchase::submit(offer(face, advance), Instant::from_millis(T0))
        .expect("submit")
        .0;
    p.mark_verified(Instant::from_millis(T0)).expect("verify");
    p.mark_registered(&receipt(7, 3), Instant::from_millis(T0))
        .expect("register");
    p
}

#[test]
fn i2_i3_funding_gate_property_activates_iff_both_invariants_hold() {
    let strategy = (
        0u8..3,                 // evidence grade
        0u8..3,                 // minimum grade
        -1_000i64..=200_000,    // age in seconds (negative: captured in the future)
        0u8..8,                 // status
        1i128..=1_000_000,      // face
        -1_000i128..=1_000_000, // approved delta against face (approved = face + delta), may be unknown
        any::<bool>(),          // approved known
        any::<bool>(),          // receipt tag matches
        any::<bool>(),          // receipt leaf matches
    );
    runner(21)
        .run(
            &strategy,
            |(g, min, age_s, st, face, delta, known, tag_ok, leaf_ok)| {
                let evidence_grade = grade_of(g);
                let min_grade = grade_of(min);
                let status = status_of(st);
                let approved = if known {
                    Some((face + delta).max(0))
                } else {
                    None
                };
                let now = Instant::from_millis(T0 + age_s * 1000);
                let mut p = registered(face, 0);
                let inputs = ActivationInputs {
                    invoice: snapshot(status, approved),
                    evidence: vec![EvidenceRef {
                        id: EvidenceId::from_bytes([9; 16]),
                        grade: evidence_grade,
                        captured_at: Instant::from_millis(T0),
                    }],
                    terms: terms(min_grade, 8000),
                    book: BookExposure {
                        customer_outstanding: usd(1),
                        factor_total_outstanding: usd(1),
                    },
                };
                let rc = receipt(if tag_ok { 7 } else { 8 }, if leaf_ok { 3 } else { 4 });

                let grade_ok = evidence_grade >= min_grade;
                let fresh = age_s <= i64::try_from(FRESH_SECS).expect("fits");
                let status_ok = eligible().contains(&status);
                let amount_ok = approved.is_some_and(|a| a >= face);
                let i2 = grade_ok && fresh && status_ok && amount_ok;
                let i3 = tag_ok && leaf_ok;

                let before = p.clone();
                let result = p.activate(&rc, &inputs, now);
                if i2 && i3 {
                    prop_assert!(result.is_ok(), "{result:?}");
                    prop_assert_eq!(p.state(), PurchaseState::Active);
                } else {
                    let err = result.expect_err("must not activate");
                    prop_assert_eq!(p.state(), PurchaseState::Registered);
                    prop_assert_eq!(&p, &before);
                    if !i2 {
                        prop_assert!(
                            err != FinancingError::RegistrationMismatch,
                            "I2 is enforced before I3: {err:?}"
                        );
                        if grade_ok && status_ok && amount_ok && !fresh {
                            prop_assert_eq!(err, FinancingError::StaleEvidence);
                        }
                    } else {
                        prop_assert_eq!(err, FinancingError::RegistrationMismatch);
                    }
                }
                Ok(())
            },
        )
        .expect("funding gate property");
}

#[test]
fn i2_i3_funding_gate_never_activates_a_purchase_that_is_not_registered() {
    // I3: no activation without a registration; every earlier state refuses even with perfect inputs.
    let inputs = ActivationInputs {
        invoice: snapshot(InvoiceStatus::Approved, Some(1000)),
        evidence: vec![EvidenceRef {
            id: EvidenceId::from_bytes([9; 16]),
            grade: EvidenceGrade::A,
            captured_at: Instant::from_millis(T0),
        }],
        terms: terms(EvidenceGrade::A, 8000),
        book: BookExposure {
            customer_outstanding: usd(1),
            factor_total_outstanding: usd(1),
        },
    };
    let now = Instant::from_millis(T0);
    let mut offered = Purchase::submit(offer(1000, 0), now).expect("submit").0;
    assert_eq!(
        offered.activate(&receipt(7, 3), &inputs, now),
        Err(FinancingError::InvalidTransition)
    );
    offered.mark_verified(now).expect("verify");
    assert_eq!(
        offered.activate(&receipt(7, 3), &inputs, now),
        Err(FinancingError::InvalidTransition)
    );
    assert_eq!(offered.state(), PurchaseState::Verified);
}

#[test]
fn fr_fin_05_property_check_offer_accepts_advance_iff_not_above_face_times_rate_rounded_down() {
    let strategy = (
        1i128..=1_000_000_000_000,
        0u16..=10_000,
        0i128..=1_000_000_000_000,
    );
    runner(22)
        .run(&strategy, |(face, rate, advance)| {
            let now = Instant::from_millis(T0);
            let p = Purchase::submit(offer(face, advance), now)
                .expect("submit")
                .0;
            let inputs_invoice = snapshot(InvoiceStatus::Approved, Some(face));
            let ev = [EvidenceRef {
                id: EvidenceId::from_bytes([9; 16]),
                grade: EvidenceGrade::A,
                captured_at: Instant::from_millis(T0),
            }];
            let max = face * i128::from(rate) / 10_000;
            let result = p.check_offer(&inputs_invoice, &ev, &terms(EvidenceGrade::A, rate), now);
            if advance <= max {
                prop_assert_eq!(result, Ok(()));
            } else {
                prop_assert_eq!(result, Err(FinancingError::AdvanceExceedsRate));
            }
            Ok(())
        })
        .expect("advance property");
}

#[test]
fn fr_fin_06_property_activation_passes_iff_ceil_ratio_within_limit() {
    let strategy = (0i128..=1_000_000, 1i128..=1_000_000, 0u16..=10_000);
    runner(23)
        .run(&strategy, |(cust, extra, limit)| {
            let total = cust + extra; // total includes the customer's outstanding, so ratio <= 100%
            let now = Instant::from_millis(T0);
            let mut p = registered(1000, 0);
            let mut t = terms(EvidenceGrade::A, 8000);
            t = ProgramTerms::new(
                t.eligible_statuses().to_vec(),
                t.min_grade(),
                t.advance_rate(),
                BasisPoints::new(limit).expect("bp"),
                t.remittance_window_business_days(),
                t.freshness(),
                t.roll_forward_tolerance(),
            )
            .expect("terms");
            let inputs = ActivationInputs {
                invoice: snapshot(InvoiceStatus::Approved, Some(1000)),
                evidence: vec![EvidenceRef {
                    id: EvidenceId::from_bytes([9; 16]),
                    grade: EvidenceGrade::A,
                    captured_at: Instant::from_millis(T0),
                }],
                terms: t,
                book: BookExposure {
                    customer_outstanding: usd(cust),
                    factor_total_outstanding: usd(total),
                },
            };
            let ceil_bp = (cust * 10_000 + total - 1) / total;
            let result = p.activate(&receipt(7, 3), &inputs, now);
            if ceil_bp <= i128::from(limit) {
                prop_assert!(result.is_ok(), "{cust}/{total} limit {limit}: {result:?}");
            } else {
                prop_assert_eq!(
                    result.map(|_| ()),
                    Err(FinancingError::ConcentrationExceeded)
                );
                prop_assert_eq!(p.state(), PurchaseState::Registered);
            }
            Ok(())
        })
        .expect("concentration property");
}
