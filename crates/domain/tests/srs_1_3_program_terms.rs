//! SRS 1.3 Program terms, `ProgramTerms::new` (ownership table, L2a; D-06, D-11, D-32).
//!
//! Provisional (D-s2-l2a-4): `ProgramTerms::new` fails with `DomainError::InvalidValue` for an empty or
//! duplicated eligible set and for a zero remittance window; the stored eligible set is sorted by declaration
//! order of `InvoiceStatus` (Unknown, Received, Approved, Scheduled, PartiallyPaid, Paid, Rejected, Credited).

use factorcheck_domain::shared::{
    BasisPoints, DomainError, EvidenceGrade, FreshnessLimit, InvoiceStatus, Money, ProgramTerms,
};
use InvoiceStatus::{
    Approved, Credited, Paid, PartiallyPaid, Received, Rejected, Scheduled, Unknown,
};

fn build(statuses: Vec<InvoiceStatus>, window: u32) -> Result<ProgramTerms, DomainError> {
    ProgramTerms::new(
        statuses,
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(2500).expect("bp"),
        window,
        FreshnessLimit::from_secs(86_400).expect("fresh"),
        Money::usd(0).expect("money"),
    )
}

#[test]
fn srs_1_3_program_terms_new_exposes_every_field() {
    let terms = ProgramTerms::new(
        vec![Approved, Scheduled],
        EvidenceGrade::B,
        BasisPoints::new(8500).expect("bp"),
        BasisPoints::new(2500).expect("bp"),
        7,
        FreshnessLimit::from_secs(3600).expect("fresh"),
        Money::usd(25).expect("money"),
    )
    .expect("terms");
    assert_eq!(terms.eligible_statuses(), &[Approved, Scheduled]);
    assert_eq!(terms.min_grade(), EvidenceGrade::B);
    assert_eq!(terms.advance_rate().get(), 8500);
    assert_eq!(terms.concentration_limit().get(), 2500);
    assert_eq!(terms.remittance_window_business_days(), 7);
    assert_eq!(terms.freshness().secs(), 3600);
    assert_eq!(
        terms.roll_forward_tolerance(),
        Money::usd(25).expect("money")
    );
}

#[test]
fn srs_1_3_program_terms_new_rejects_an_empty_eligible_set() {
    assert_eq!(build(vec![], 5), Err(DomainError::InvalidValue));
}

#[test]
fn srs_1_3_program_terms_new_rejects_duplicate_statuses() {
    assert_eq!(
        build(vec![Approved, Approved], 5),
        Err(DomainError::InvalidValue)
    );
    assert_eq!(
        build(vec![Approved, Scheduled, Approved], 5),
        Err(DomainError::InvalidValue)
    );
}

#[test]
fn srs_1_3_program_terms_new_rejects_a_zero_remittance_window() {
    assert_eq!(build(vec![Approved], 0), Err(DomainError::InvalidValue));
    assert!(build(vec![Approved], 1).is_ok());
}

#[test]
fn srs_1_3_program_terms_new_sorts_eligible_statuses_in_declaration_order() {
    let terms = build(
        vec![
            Credited,
            Paid,
            Approved,
            Unknown,
            Rejected,
            Received,
            PartiallyPaid,
            Scheduled,
        ],
        5,
    )
    .expect("terms");
    assert_eq!(
        terms.eligible_statuses(),
        &[
            Unknown,
            Received,
            Approved,
            Scheduled,
            PartiallyPaid,
            Paid,
            Rejected,
            Credited
        ]
    );
}

#[test]
fn srs_1_3_program_terms_equality_ignores_the_input_order_of_statuses() {
    assert_eq!(
        build(vec![Scheduled, Approved], 5).expect("a"),
        build(vec![Approved, Scheduled], 5).expect("b")
    );
}

#[test]
fn srs_1_3_program_terms_boundary_values_are_accepted() {
    let max = ProgramTerms::new(
        vec![Approved],
        EvidenceGrade::C,
        BasisPoints::new(10_000).expect("bp"),
        BasisPoints::new(0).expect("bp"),
        u32::MAX,
        FreshnessLimit::from_secs(u64::MAX).expect("fresh"),
        Money::usd(i128::MAX).expect("money"),
    )
    .expect("terms");
    assert_eq!(max.advance_rate().get(), 10_000);
    assert_eq!(max.concentration_limit().get(), 0);
    assert_eq!(max.remittance_window_business_days(), u32::MAX);
}
