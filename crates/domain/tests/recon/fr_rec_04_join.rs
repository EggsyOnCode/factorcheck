//! FR-REC-04 (D-10; D-s3-l3c-3, amended by D-55): purchases join to customer-side invoices on the tag (the tag
//! map the enclave obtained for each supplier invoice key). A purchase whose tag matches no invoice is reported
//! as unmatched (`fr_rec_04_unmatched.rs`), not ignored. Inconsistent
//! inputs are `InvalidInput`: an invoice key without a tag, a purchase ID used twice, inputs of another run or
//! program.

use crate::common::*;
use factorcheck_domain::reconciliation::{evaluate, AlertContent, ReconciliationError};
use factorcheck_domain::shared::{KeyEpoch, Tag};

fn eval_with_tags(
    t: &std::collections::BTreeMap<factorcheck_domain::shared::InvoiceKey, Tag>,
    s: &factorcheck_domain::reconciliation::SupplierInput,
    f: &[factorcheck_domain::reconciliation::FactorInput],
) -> Result<Vec<factorcheck_domain::reconciliation::RunOutput>, ReconciliationError> {
    let (verifier, s) = honest(s);
    evaluate(&verifier, &params(), t, &s, f, false)
}

#[test]
fn fr_rec_04_purchase_joins_the_invoice_with_the_same_tag() {
    // customer 1 owns invoice 1, customer 2 owns invoice 2; the purchase carries the tag of invoice 2
    let s = supplier(vec![
        balanced(1, vec![invoice(1, 1000)]),
        balanced(2, vec![invoice(2, 100)]),
    ]);
    let f = factor(1, vec![purchase(1, 2, 100, 150)]);
    let out = run_ok(2, &s, &[f]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { customer, .. } => assert_eq!(*customer, pseudo(2)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_rec_04_a_purchase_with_an_unknown_tag_is_reported_as_unmatched() {
    // red-fix (D-55): was "ignored"; the purchase now reaches its factor as UnmatchedPurchase
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let f = factor(1, vec![purchase(1, 9, 5000, 5000)]);
    let out = run_ok(1, &s, &[f]);
    assert_eq!(
        single_alert(&out, 1),
        &AlertContent::UnmatchedPurchase {
            purchase_ids: vec![pid(1)]
        }
    );
    assert_eq!(
        single_alert(&out, SUPPLIER),
        &AlertContent::UnmatchedSupplier
    );
}

#[test]
fn fr_rec_04_the_key_epoch_is_part_of_the_tag() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let mut p = purchase(1, 1, 5000, 5000);
    p.tag = Tag::new(*tag(1).value(), KeyEpoch::new(2));
    // red-fix (D-55): a tag of another epoch never joins, and is now reported as unmatched
    let out = run_ok(1, &s, &[factor(1, vec![p])]);
    assert_eq!(
        single_alert(&out, 1),
        &AlertContent::UnmatchedPurchase {
            purchase_ids: vec![pid(1)]
        }
    );
}

#[test]
fn fr_rec_04_an_invoice_key_without_a_tag_is_invalid_input() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100), invoice(2, 100)])]);
    let result = eval_with_tags(&tags(1), &s, &[]);
    assert_eq!(result, Err(ReconciliationError::InvalidInput));
}

#[test]
fn fr_rec_04_a_purchase_id_used_twice_is_invalid_input() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100), invoice(2, 100)])]);
    let f1 = factor(1, vec![purchase(7, 1, 100, 100)]);
    let f2 = factor(2, vec![purchase(7, 2, 100, 100)]);
    assert_eq!(
        eval_with_tags(&tags(2), &s, &[f1, f2]),
        Err(ReconciliationError::InvalidInput)
    );
}

#[test]
fn fr_rec_04_a_factor_input_of_another_run_is_invalid_input() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let mut f = factor(1, vec![purchase(1, 1, 100, 100)]);
    f.run_id = factorcheck_domain::shared::RunId::from_bytes([9; 16]);
    assert_eq!(
        eval_with_tags(&tags(1), &s, &[f]),
        Err(ReconciliationError::InvalidInput)
    );
}

#[test]
fn fr_rec_04_a_factor_input_of_another_program_is_invalid_input() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100)])]);
    let mut f = factor(1, vec![purchase(1, 1, 100, 100)]);
    f.program_id = factorcheck_domain::shared::ProgramId::from_bytes([9; 32]);
    assert_eq!(
        eval_with_tags(&tags(1), &s, &[f]),
        Err(ReconciliationError::InvalidInput)
    );
}

#[test]
fn fr_rec_04_two_inputs_from_one_factor_are_invalid_input() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 100), invoice(2, 100)])]);
    let a = factor(1, vec![purchase(1, 1, 100, 100)]);
    let b = factor(1, vec![purchase(2, 2, 100, 100)]);
    assert_eq!(
        eval_with_tags(&tags(2), &s, &[a, b]),
        Err(ReconciliationError::InvalidInput)
    );
}
