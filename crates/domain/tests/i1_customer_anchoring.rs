//! I1 (customer anchoring): an invoice exists only on evidence of grade >= B (`EvidenceGradeTooLow` below),
//! and no later fact can lower it. Property tests use a fixed seed (NFR-02) and also check the D-02 laws
//! (status never regresses silently, ignored facts change nothing, approved-unpaid is never negative).

use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::receivables::{CustomerFact, Invoice, ReceivablesError};
use factorcheck_domain::shared::{
    CustomerId, CustomerKind, EvidenceGrade, EvidenceId, EvidenceMethod, EvidenceRef, Instant,
    InvoiceKey, InvoiceStatus, Money, ProgramId, SourceType,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const T0: i64 = 1_700_000_000_000;

fn ev(n: u8, grade: EvidenceGrade, t: i64) -> EvidenceRef {
    EvidenceRef {
        id: EvidenceId::from_bytes([n; 16]),
        grade,
        captured_at: Instant::from_millis(t),
    }
}

fn open(e: &EvidenceRef) -> Result<Invoice, ReceivablesError> {
    Invoice::open(
        ProgramId::from_bytes([1; 32]),
        InvoiceKey::from_bytes([2; 32]),
        CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        e,
    )
}

fn runner(seed: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

fn grade_strategy() -> impl Strategy<Value = EvidenceGrade> {
    prop_oneof![
        Just(EvidenceGrade::A),
        Just(EvidenceGrade::B),
        Just(EvidenceGrade::C)
    ]
}

fn status_strategy() -> impl Strategy<Value = InvoiceStatus> {
    prop_oneof![
        Just(InvoiceStatus::Unknown),
        Just(InvoiceStatus::Received),
        Just(InvoiceStatus::Approved),
        Just(InvoiceStatus::Scheduled),
        Just(InvoiceStatus::PartiallyPaid),
        Just(InvoiceStatus::Paid),
    ]
}

#[test]
fn i1_open_table_by_grade() {
    for (grade, ok) in [
        (EvidenceGrade::A, true),
        (EvidenceGrade::B, true),
        (EvidenceGrade::C, false),
    ] {
        let r = open(&ev(1, grade, T0));
        assert_eq!(r.is_ok(), ok, "{grade:?}");
        if !ok {
            assert_eq!(r, Err(ReceivablesError::EvidenceGradeTooLow));
        }
    }
    assert_eq!(
        ReceivablesError::EvidenceGradeTooLow.code(),
        "receivables.evidence_grade_too_low"
    );
}

#[test]
fn i1_supplier_side_evidence_cannot_anchor_an_invoice() {
    // End to end with the grade matrix: every supplier, bank and factor-book source grades C and is refused.
    for method in [
        EvidenceMethod::ZkTlsPresentation,
        EvidenceMethod::EnclaveConnector,
        EvidenceMethod::SignedMessage,
        EvidenceMethod::Unverified,
    ] {
        for source in [
            SourceType::SupplierSystem,
            SourceType::Bank,
            SourceType::FactorBook,
        ] {
            let grade = assign_grade(method, source);
            assert_eq!(
                open(&ev(1, grade, T0)),
                Err(ReceivablesError::EvidenceGradeTooLow),
                "{method:?} {source:?}"
            );
        }
    }
    // Customer-side evidence, even without provenance, anchors.
    let g = assign_grade(EvidenceMethod::Unverified, SourceType::CustomerNetwork);
    assert!(open(&ev(1, g, T0)).is_ok());
}

#[test]
fn i1_property_open_succeeds_iff_grade_at_least_b() {
    let mut runner = runner(21);
    runner
        .run(&(grade_strategy(), 0i64..1_000_000_000), |(grade, t)| {
            let r = open(&ev(1, grade, T0 + t));
            prop_assert_eq!(r.is_ok(), grade >= EvidenceGrade::B);
            Ok(())
        })
        .expect("property");
}

#[derive(Debug, Clone)]
struct Step {
    status: InvoiceStatus,
    grade: EvidenceGrade,
    dt: i64,
    paid: i128,
}

fn step_strategy() -> impl Strategy<Value = Step> {
    (
        status_strategy(),
        grade_strategy(),
        0i64..10_000,
        0i128..20_000,
    )
        .prop_map(|(status, grade, dt, paid)| Step {
            status,
            grade,
            dt,
            paid,
        })
}

#[test]
fn i1_property_invoice_grade_stays_at_least_b_and_never_decreases() {
    let mut runner = runner(22);
    runner
        .run(
            &(
                prop_oneof![Just(EvidenceGrade::A), Just(EvidenceGrade::B)],
                proptest::collection::vec(step_strategy(), 0..24),
            ),
            |(first_grade, steps)| {
                let mut inv = open(&ev(1, first_grade, T0)).expect("open");
                let mut grade = inv.snapshot().grade;
                prop_assert!(grade >= EvidenceGrade::B);
                let mut t = T0;
                for (i, s) in steps.iter().enumerate() {
                    t += s.dt;
                    let e = ev(2 + i as u8, s.grade, t);
                    let fact = CustomerFact::Status {
                        status: s.status,
                        paid: Some(Money::usd(s.paid).expect("money")),
                        paid_date: None,
                    };
                    let _ = inv.apply_customer_fact(fact, &e, Instant::from_millis(t));
                    let now = inv.snapshot().grade;
                    prop_assert!(now >= EvidenceGrade::B);
                    prop_assert!(now >= grade);
                    grade = now;
                }
                Ok(())
            },
        )
        .expect("property");
}

#[test]
fn i1_property_errors_and_ignored_facts_change_nothing_and_status_never_regresses() {
    let mut runner = runner(23);
    runner
        .run(
            &proptest::collection::vec(step_strategy(), 0..24),
            |steps| {
                let mut inv = open(&ev(1, EvidenceGrade::A, T0)).expect("open");
                let mut t = T0;
                for (i, s) in steps.iter().enumerate() {
                    t += s.dt;
                    let before = inv.snapshot();
                    let e = ev(2 + i as u8, s.grade, t);
                    let fact = CustomerFact::Status {
                        status: s.status,
                        paid: None,
                        paid_date: None,
                    };
                    match inv.apply_customer_fact(fact, &e, Instant::from_millis(t)) {
                        Ok(events) if events.is_empty() => {
                            prop_assert_eq!(inv.snapshot(), before.clone());
                        }
                        Ok(events) => {
                            prop_assert_eq!(events.len(), 1);
                            let after = inv.snapshot().status.rank().expect("ranked only");
                            let prev = before.status.rank().expect("ranked only");
                            prop_assert!(after >= prev);
                        }
                        Err(ReceivablesError::StatusRegression) => {
                            prop_assert_eq!(inv.snapshot(), before.clone());
                            prop_assert!(s.status.rank() < before.status.rank());
                        }
                        Err(other) => prop_assert!(false, "unexpected {other:?}"),
                    }
                }
                Ok(())
            },
        )
        .expect("property");
}

#[test]
fn i1_property_approved_unpaid_is_never_negative() {
    let mut runner = runner(24);
    runner
        .run(
            &(
                0i128..50_000,
                proptest::collection::vec((0i128..60_000, 0i128..60_000), 0..8),
            ),
            |(approved, pays)| {
                let mut inv = open(&ev(1, EvidenceGrade::A, T0)).expect("open");
                let mut t = T0 + 1;
                inv.apply_customer_fact(
                    CustomerFact::Amounts {
                        original: Some(Money::usd(approved).expect("m")),
                        approved: Some(Money::usd(approved).expect("m")),
                    },
                    &ev(2, EvidenceGrade::A, t),
                    Instant::from_millis(t),
                )
                .expect("amounts");
                for (i, (paid, credit)) in pays.iter().enumerate() {
                    t += 1;
                    let _ = inv.apply_customer_fact(
                        CustomerFact::Status {
                            status: InvoiceStatus::PartiallyPaid,
                            paid: Some(Money::usd(*paid).expect("m")),
                            paid_date: None,
                        },
                        &ev(10 + i as u8, EvidenceGrade::A, t),
                        Instant::from_millis(t),
                    );
                    t += 1;
                    let _ = inv.apply_customer_fact(
                        CustomerFact::Credit {
                            amount: Money::usd(*credit).expect("m"),
                            credit_date: factorcheck_domain::shared::Date::from_ymd(2026, 3, 2)
                                .expect("date"),
                        },
                        &ev(100 + i as u8, EvidenceGrade::A, t),
                        Instant::from_millis(t),
                    );
                    let unpaid = inv
                        .approved_unpaid(Instant::from_millis(t))
                        .expect("approved_unpaid");
                    prop_assert!(unpaid.minor() >= 0);
                    prop_assert!(unpaid.minor() <= approved);
                }
                Ok(())
            },
        )
        .expect("property");
}
