//! FR-REC-06, FR-REC-09, FR-ALR-02, I7 (D-10, D-29, D-s3-l3c-2): the shape of `evaluate`'s result. One output
//! per participant that sent an input (supplier and every factor), ascending by recipient ID; an unaffected
//! recipient gets an empty `alerts` list ("run completed, no alerts"); outputs mirror run, program, period and
//! the simulated flag; a factor only ever sees its own purchase IDs and never a `SupplierNotice`; the supplier
//! only ever sees `SupplierNotice` and no purchase ID; customers appear by pseudonym.

use crate::common::*;
use factorcheck_domain::reconciliation::{evaluate, AlertContent};

fn over_advance_case() -> (
    factorcheck_domain::reconciliation::SupplierInput,
    Vec<factorcheck_domain::reconciliation::FactorInput>,
) {
    let s = supplier(vec![
        balanced(1, vec![invoice(1, 100)]),
        balanced(2, vec![invoice(2, 100)]),
    ]);
    let f3 = factor(3, vec![purchase(3, 1, 100, 300)]);
    let f1 = factor(1, vec![purchase(1, 2, 100, 100)]);
    (s, vec![f3, f1])
}

#[test]
fn fr_rec_06_one_output_per_participant_ascending_by_recipient() {
    let (s, factors) = over_advance_case();
    let out = run_ok(2, &s, &factors);
    let recipients: Vec<_> = out.iter().map(|o| o.recipient).collect();
    assert_eq!(recipients, vec![who(1), who(3), who(SUPPLIER)]);
}

#[test]
fn fr_rec_06_unaffected_participants_get_an_empty_alert_list() {
    let (s, factors) = over_advance_case();
    let out = run_ok(2, &s, &factors);
    assert!(alerts_of(&out, 1).is_empty());
    assert!(!alerts_of(&out, 3).is_empty());
}

#[test]
fn fr_rec_06_a_clean_run_gives_every_participant_an_empty_list() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let out = run_ok(
        1,
        &s,
        &[factor(1, vec![purchase(1, 1, 100, 100)]), factor(2, vec![])],
    );
    assert_eq!(out.len(), 3);
    assert_no_alerts(&out);
}

#[test]
fn fr_rec_06_a_run_without_factor_inputs_still_answers_the_supplier() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let out = run_ok(1, &s, &[]);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].recipient, who(SUPPLIER));
}

#[test]
fn fr_rec_06_outputs_mirror_run_program_and_period() {
    let (s, factors) = over_advance_case();
    for o in run_ok(2, &s, &factors) {
        assert_eq!(o.run_id, run_id());
        assert_eq!(o.program_id, program());
        assert_eq!(o.period, period());
    }
}

#[test]
fn fr_rec_09_the_simulated_flag_is_copied_to_every_output() {
    let (s, factors) = over_advance_case();
    for simulated in [false, true] {
        let out = evaluate(
            &FakeVerifier::default(),
            &params(),
            &tags(2),
            &s,
            &factors,
            simulated,
        )
        .expect("evaluate");
        assert_eq!(out.len(), 3);
        for o in &out {
            assert_eq!(o.simulated, simulated, "{:?}", o.recipient);
        }
    }
}

#[test]
fn fr_rec_06_customers_are_identified_by_pseudonym() {
    let (s, factors) = over_advance_case();
    let out = run_ok(2, &s, &factors);
    match single_alert(&out, 3) {
        AlertContent::OverAdvance { customer, .. } => {
            assert_eq!(*customer, pseudo(1));
            assert_ne!(customer.as_bytes(), &[1u8; 16]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn i7_a_factor_never_receives_a_supplier_notice_or_another_factors_purchase_id() {
    // customer 1 is over-advanced by factors 1 and 2 together; each only sees its own purchase
    let s = supplier(vec![balanced(1, vec![invoice(1, 100), invoice(2, 100)])]);
    let f1 = factor(1, vec![purchase(1, 1, 100, 150)]);
    let f2 = factor(2, vec![purchase(2, 2, 100, 150)]);
    let out = run_ok(2, &s, &[f1, f2]);
    for (me, other) in [(1u8, pid(2)), (2u8, pid(1))] {
        for a in alerts_of(&out, me) {
            match a {
                AlertContent::OverAdvance { purchase_ids, .. } => {
                    assert!(!purchase_ids.contains(&other), "factor {me} sees {other:?}");
                    assert_eq!(purchase_ids.len(), 1);
                }
                other_alert => panic!("factor {me}: unexpected {other_alert:?}"),
            }
        }
    }
}

#[test]
fn fr_alr_02_the_supplier_only_receives_notices_without_purchase_ids() {
    let (s, factors) = over_advance_case();
    let out = run_ok(2, &s, &factors);
    assert!(!alerts_of(&out, SUPPLIER).is_empty());
    for a in alerts_of(&out, SUPPLIER) {
        assert!(matches!(a, AlertContent::SupplierNotice { .. }), "{a:?}");
    }
}
