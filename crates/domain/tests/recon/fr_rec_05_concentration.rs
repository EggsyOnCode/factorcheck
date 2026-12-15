//! FR-REC-05 program concentration (D-06, D-s3-l3c-2): a customer whose joined outstanding, summed over all
//! factors, exceeds `floor(total_outstanding * limit_bp / 10000)` of the program's joined outstanding breaches
//! the limit. Breach amount over the allowed amount gives the bucketed ratio `ceil(breach * 10000 / allowed)`.
//! Each factor with purchases on the customer gets ConcentrationBreach with its own IDs; the supplier gets a
//! SupplierNotice of kind ConcentrationLimitBreach.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind};
use factorcheck_domain::shared::BasisPoints;

fn limit(bp: u16) -> factorcheck_domain::reconciliation::RunParams {
    let mut p = params();
    p.concentration_limit = BasisPoints::new(bp).expect("bp");
    p
}

/// Customer 1 holds invoice 1 (700), customer 2 holds invoice 2 (300).
fn two_customers() -> factorcheck_domain::reconciliation::SupplierInput {
    supplier(vec![
        balanced(1, vec![invoice(1, 700)]),
        balanced(2, vec![invoice(2, 300)]),
    ])
}

#[test]
fn fr_rec_05_customer_above_the_limit_breaches_and_is_reported_with_a_bucket() {
    // total 1000, 50 % limit: allowed 500; customer 1 holds 700, breach 200, ceil(200 * 10000 / 500) = 4000 bp
    let f1 = factor(1, vec![purchase(1, 1, 700, 700)]);
    let f2 = factor(2, vec![purchase(2, 2, 300, 300)]);
    let out = run(&limit(5000), 2, &two_customers(), &[f1, f2]).expect("evaluate");
    match single_alert(&out, 1) {
        AlertContent::ConcentrationBreach {
            customer,
            purchase_ids,
            bucket,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
            assert_bucket(bucket, 2);
        }
        other => panic!("{other:?}"),
    }
    assert!(alerts_of(&out, 2).is_empty());
    match single_alert(&out, SUPPLIER) {
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket,
        } => {
            assert_eq!(*kind, AlertKind::ConcentrationLimitBreach);
            assert_eq!(*customer, pseudo(1));
            assert_bucket(&bucket.expect("bucket"), 2);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_rec_05_exactly_at_the_limit_is_not_a_breach() {
    // total 1000, limit 70 %: allowed 700, customer 1 holds exactly 700
    let f1 = factor(1, vec![purchase(1, 1, 700, 700)]);
    let f2 = factor(2, vec![purchase(2, 2, 300, 300)]);
    let out = run(&limit(7000), 2, &two_customers(), &[f1, f2]).expect("evaluate");
    assert_no_alerts(&out);
}

#[test]
fn fr_rec_05_one_unit_above_the_limit_is_a_breach() {
    // total 1000, limit 69.99 %: allowed floor(1000 * 6999 / 10000) = 699, customer 1 holds 700
    let f1 = factor(1, vec![purchase(1, 1, 700, 700)]);
    let f2 = factor(2, vec![purchase(2, 2, 300, 300)]);
    let out = run(&limit(6999), 2, &two_customers(), &[f1, f2]).expect("evaluate");
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::ConcentrationBreach { .. }
    ));
}

#[test]
fn fr_rec_05_concentration_adds_up_across_all_factors() {
    // customer 1 has invoices 1 and 3; factor 1 holds 400, factor 3 holds 300; customer 2 holds 300 at factor 2
    let s = supplier(vec![
        balanced(1, vec![invoice(1, 400), invoice(3, 300)]),
        balanced(2, vec![invoice(2, 300)]),
    ]);
    let f1 = factor(1, vec![purchase(1, 1, 400, 400)]);
    let f2 = factor(2, vec![purchase(2, 2, 300, 300)]);
    let f3 = factor(3, vec![purchase(3, 3, 300, 300)]);
    let out = run(&limit(5000), 3, &s, &[f1, f2, f3]).expect("evaluate");
    for (who_n, purchase_n) in [(1, 1), (3, 3)] {
        match single_alert(&out, who_n) {
            AlertContent::ConcentrationBreach { purchase_ids, .. } => {
                assert_eq!(purchase_ids, &vec![pid(purchase_n)]);
            }
            other => panic!("factor {who_n}: {other:?}"),
        }
    }
    assert!(alerts_of(&out, 2).is_empty());
}

#[test]
fn fr_rec_05_a_limit_of_one_whole_never_breaches() {
    let f1 = factor(1, vec![purchase(1, 1, 700, 700)]);
    assert_no_alerts(&run(&limit(10_000), 2, &two_customers(), &[f1]).expect("evaluate"));
}
