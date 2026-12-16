//! D-55 (FR-REC-04, FR-REC-05, FR-REC-06, FR-ALR-02, I7): a purchase whose tag (epoch included) equals the tag
//! of no usable supplier invoice is unmatched. Its owner, and nobody else, gets one
//! `AlertContent::UnmatchedPurchase { purchase_ids }` with its own purchase IDs ascending (no customer, no
//! bucket); the supplier gets one `AlertContent::UnmatchedSupplier` per run (no factor, ID or count); the
//! outstanding amount of unmatched purchases joins the program total of the concentration limit and no
//! customer's own outstanding. Expected strings are written by hand from `docs/wire/canonical-json.md`.

use crate::common::*;
use crate::fr_rec_10_determinism::{reversed, rich_case};
use factorcheck_domain::reconciliation::{
    evaluate, AlertContent, AlertKind, FactorInput, ReconciliationError, RunOutput,
};
use factorcheck_domain::shared::{BasisPoints, KeyEpoch, Tag};

fn unmatched(ids: &[u8]) -> AlertContent {
    AlertContent::UnmatchedPurchase {
        purchase_ids: ids.iter().map(|n| pid(*n)).collect(),
    }
}

fn text(out: &RunOutput) -> String {
    String::from_utf8(out.to_canonical_json()).expect("utf-8")
}

/// Customer 1 owns the usable invoice 1 (1000); invoice 2 exists in the tag map only.
fn base() -> factorcheck_domain::reconciliation::SupplierInput {
    supplier(vec![balanced(1, vec![invoice(1, 1000)])])
}

#[test]
fn fr_rec_04_a_purchase_of_an_omitted_invoice_is_reported_to_its_factor_only() {
    let f1 = factor(1, vec![purchase(1, 1, 100, 100)]);
    let f2 = factor(2, vec![purchase(2, 2, 70, 70)]);
    let out = run_ok(2, &base(), &[f1, f2]);
    assert!(
        alerts_of(&out, 1).is_empty(),
        "matched factor learns nothing"
    );
    assert_eq!(single_alert(&out, 2), &unmatched(&[2]));
    assert_eq!(
        single_alert(&out, SUPPLIER),
        &AlertContent::UnmatchedSupplier
    );
}

#[test]
fn fr_rec_04_every_way_of_matching_no_usable_invoice_is_unmatched() {
    // (label, supplier, purchase tag) for a purchase 7 of factor 1 on invoice 1 or on a foreign tag
    let other_epoch = Tag::new(*tag(1).value(), KeyEpoch::new(2));
    let cases: Vec<(&str, _, Tag)> = vec![
        ("omitted invoice", base(), tag(2)),
        ("tag of nothing", base(), tag(9)),
        ("tag of another epoch", base(), other_epoch),
        (
            "proof does not verify",
            supplier(vec![section(
                1,
                0,
                0,
                vec![with_evidence(
                    invoice(1, 1000),
                    vec![evidence(b"forged", true)],
                )],
            )]),
            tag(1),
        ),
        (
            "grade below the minimum",
            supplier(vec![section(
                1,
                0,
                0,
                vec![with_evidence(invoice(1, 1000), vec![evidence(b"C", true)])],
            )]),
            tag(1),
        ),
        (
            "no evidence at all",
            supplier(vec![section(
                1,
                0,
                0,
                vec![with_evidence(invoice(1, 1000), vec![])],
            )]),
            tag(1),
        ),
        ("no invoices at all", supplier(vec![]), tag(1)),
    ];
    for (label, s, t) in cases {
        let mut p = purchase(7, 1, 100, 100);
        p.tag = t;
        let out = run_ok(2, &s, &[factor(1, vec![p])]);
        assert_eq!(single_alert(&out, 1), &unmatched(&[7]), "{label}");
        assert_eq!(
            single_alert(&out, SUPPLIER),
            &AlertContent::UnmatchedSupplier,
            "{label}"
        );
    }
}

#[test]
fn fr_rec_04_a_proof_of_another_key_leaves_the_purchase_unmatched() {
    // the proof verifies but names invoice 9, so the entry for key 1 is not usable and tag(1) joins nothing
    // closing 0: no usable invoice, so I10 stays quiet and the unmatched notice is the only alert
    let (mut verifier, s) = honest(&supplier(vec![section(1, 0, 0, vec![invoice(1, 1000)])]));
    for facts in verifier.proven.values_mut() {
        facts.invoice_key = ikey(9);
    }
    let f = factor(1, vec![purchase(1, 1, 100, 100)]);
    let out = evaluate(&verifier, &params(), &tags(1), &s, &[f], false).expect("evaluate");
    assert_eq!(single_alert(&out, 1), &unmatched(&[1]));
    assert_eq!(
        single_alert(&out, SUPPLIER),
        &AlertContent::UnmatchedSupplier
    );
}

#[test]
fn fr_rec_06_unmatched_ids_are_ascending_in_one_alert_per_factor() {
    let f1 = factor(
        1,
        vec![
            purchase(9, 5, 10, 10),
            purchase(3, 6, 10, 10),
            purchase(6, 1, 10, 10), // matched
            purchase(4, 7, 10, 10),
        ],
    );
    let out = run_ok(1, &base(), &[f1]);
    let alerts = alerts_of(&out, 1);
    assert_eq!(alerts, &[unmatched(&[3, 4, 9])]);
}

#[test]
fn fr_rec_04_matched_and_unmatched_purchases_of_one_factor_are_reported_apart() {
    // purchase 1 over-advances customer 1 (2000 on 1000); purchase 2 is unmatched
    let f = factor(1, vec![purchase(1, 1, 2000, 2000), purchase(2, 2, 50, 50)]);
    let out = run_ok(2, &base(), &[f]);
    let alerts = alerts_of(&out, 1);
    assert_eq!(alerts.len(), 2, "{alerts:?}");
    assert!(alerts.contains(&unmatched(&[2])));
    let over = alerts
        .iter()
        .find_map(|a| match a {
            AlertContent::OverAdvance {
                customer,
                purchase_ids,
                bucket,
            } => Some((customer, purchase_ids, bucket)),
            _ => None,
        })
        .expect("over-advance");
    assert_eq!(*over.0, pseudo(1));
    assert_eq!(over.1, &vec![pid(1)]);
    // outstanding 2000 against approved-unpaid 1000: the unmatched 50 is in nobody's customer outstanding
    assert_bucket(over.2, 3);
}

#[test]
fn fr_rec_04_an_unmatched_purchase_with_nothing_outstanding_is_still_reported() {
    let f = factor(1, vec![purchase(1, 2, 100, 0)]);
    let out = run_ok(2, &base(), &[f]);
    assert_eq!(single_alert(&out, 1), &unmatched(&[1]));
}

#[test]
fn fr_rec_04_a_run_where_everything_matches_raises_no_unmatched_alert() {
    let (s, f) = rich_case();
    let (verifier, s) = honest(&s);
    let out = evaluate(&verifier, &params(), &tags(4), &s, &f, false).expect("evaluate");
    for o in &out {
        assert!(
            o.alerts
                .iter()
                .all(|a| a.kind() != AlertKind::UnmatchedPurchase),
            "{:?}",
            o.alerts
        );
    }
}

#[test]
fn fr_rec_04_invalid_input_stays_an_error_when_purchases_are_unmatched() {
    let f1 = factor(1, vec![purchase(7, 2, 10, 10)]);
    let f2 = factor(2, vec![purchase(7, 1, 10, 10)]);
    let (verifier, s) = honest(&base());
    assert_eq!(
        evaluate(&verifier, &params(), &tags(2), &s, &[f1, f2], false),
        Err(ReconciliationError::InvalidInput)
    );
    let mut other = factor(1, vec![purchase(1, 2, 10, 10)]);
    other.run_id = factorcheck_domain::shared::RunId::from_bytes([9; 16]);
    assert_eq!(
        evaluate(&verifier, &params(), &tags(2), &s, &[other], false),
        Err(ReconciliationError::InvalidInput)
    );
}

#[test]
fn fr_rec_04_no_factor_means_no_unmatched_alert() {
    assert_no_alerts(&run_ok(2, &base(), &[]));
}

// ---- FR-ALR-02, I7: the supplier notice -------------------------------------------------------------------

#[test]
fn fr_alr_02_the_supplier_gets_one_notice_per_run_however_many_factors_and_purchases() {
    let f1 = factor(1, vec![purchase(1, 2, 10, 10), purchase(2, 3, 10, 10)]);
    let f2 = factor(2, vec![purchase(3, 2, 10, 10)]);
    let f3 = factor(3, vec![purchase(4, 4, 10, 10)]);
    let out = run_ok(1, &base(), &[f1, f2, f3]);
    assert_eq!(
        alerts_of(&out, SUPPLIER),
        &[AlertContent::UnmatchedSupplier]
    );
}

#[test]
fn fr_alr_02_the_supplier_notice_does_not_change_with_the_number_of_unmatched_purchases() {
    let one = run_ok(1, &base(), &[factor(1, vec![purchase(1, 2, 10, 10)])]);
    let many = run_ok(
        1,
        &base(),
        &[
            factor(1, vec![purchase(1, 2, 10, 10), purchase(2, 3, 20, 20)]),
            factor(2, vec![purchase(3, 4, 30, 30)]),
        ],
    );
    assert_eq!(
        output_for(&one, SUPPLIER).to_canonical_json(),
        output_for(&many, SUPPLIER).to_canonical_json()
    );
}

#[test]
fn fr_alr_02_the_supplier_output_names_no_factor_and_no_purchase() {
    // ids distinct from the run id (01..) and program id (02..) that every output carries
    let f1 = factor(0x41, vec![purchase(0x51, 2, 10, 10)]);
    let f2 = factor(0x52, vec![purchase(0x53, 3, 10, 10)]);
    let out = run_ok(1, &base(), &[f1, f2]);
    let t = text(output_for(&out, SUPPLIER));
    assert!(t.contains("\"kind\":\"unmatched_purchase\""), "{t}");
    for hidden in [
        who(0x41).to_hex(),
        who(0x52).to_hex(),
        pid(0x51).to_hex(),
        pid(0x53).to_hex(),
    ] {
        assert!(!t.contains(&hidden), "{hidden} in {t}");
    }
}

#[test]
fn i7_the_unmatched_alert_of_a_factor_holds_only_its_own_purchase_ids() {
    // ids distinct from the run id (01..) and program id (02..) that every output carries
    let f1 = factor(1, vec![purchase(0x51, 2, 10, 10)]);
    let f2 = factor(2, vec![purchase(0x52, 3, 10, 10)]);
    let out = run_ok(1, &base(), &[f1, f2]);
    assert_eq!(alerts_of(&out, 1), &[unmatched(&[0x51])]);
    assert_eq!(alerts_of(&out, 2), &[unmatched(&[0x52])]);
    assert!(!text(output_for(&out, 1)).contains(&pid(0x52).to_hex()));
    assert!(!text(output_for(&out, 2)).contains(&pid(0x51).to_hex()));
}

#[test]
fn i7_an_unaffected_factor_output_is_the_same_whatever_others_have_unmatched() {
    let clean = factor(1, vec![purchase(1, 1, 10, 10)]);
    let without = run_ok(2, &base(), std::slice::from_ref(&clean));
    let with = run_ok(
        2,
        &base(),
        &[clean, factor(2, vec![purchase(2, 2, 10, 10)])],
    );
    assert_eq!(output_for(&without, 1), output_for(&with, 1));
}

// ---- FR-REC-06: wire form ------------------------------------------------------------------------------------

const RUN: &str = "01010101010101010101010101010101";
const PROGRAM: &str = "0202020202020202020202020202020202020202020202020202020202020202";

fn head(recipient: &str, alerts: &str) -> String {
    format!(
        "{{\"alerts\":[{alerts}],\"period\":{{\"end\":\"2026-03-31\",\"start\":\"2026-03-01\"}},\"program_id\":\"{PROGRAM}\",\"recipient\":\"{recipient}\",\"run_id\":\"{RUN}\",\"simulated\":false}}"
    )
}

#[test]
fn fr_rec_06_the_factor_alert_has_exactly_kind_and_purchase_ids() {
    let out = run_ok(
        1,
        &base(),
        &[factor(1, vec![purchase(9, 2, 1, 1), purchase(3, 3, 1, 1)])],
    );
    let alert = format!(
        "{{\"kind\":\"unmatched_purchase\",\"purchase_ids\":[\"{}\",\"{}\"]}}",
        "03".repeat(16),
        "09".repeat(16)
    );
    assert_eq!(text(output_for(&out, 1)), head(&"01".repeat(16), &alert));
}

#[test]
fn fr_rec_06_the_supplier_alert_has_exactly_kind_and_the_supplier_variant() {
    let out = run_ok(1, &base(), &[factor(1, vec![purchase(9, 2, 1, 1)])]);
    assert_eq!(
        text(output_for(&out, SUPPLIER)),
        head(
            &"64".repeat(16),
            "{\"kind\":\"unmatched_purchase\",\"variant\":\"supplier\"}"
        )
    );
}

#[test]
fn fr_rec_06_the_two_unmatched_contents_share_the_alert_kind() {
    assert_eq!(unmatched(&[1]).kind(), AlertKind::UnmatchedPurchase);
    assert_eq!(
        AlertContent::UnmatchedSupplier.kind(),
        AlertKind::UnmatchedPurchase
    );
    assert_eq!(AlertKind::UnmatchedPurchase.as_str(), "unmatched_purchase");
}

#[test]
fn fr_rec_10_runs_without_unmatched_purchases_keep_their_exact_bytes() {
    // digests of `rich_case` (every purchase matches) recorded before D-55; they must not change
    let (s, f) = rich_case();
    let (verifier, s) = honest(&s);
    let out = evaluate(&verifier, &params(), &tags(4), &s, &f, true).expect("evaluate");
    let want = [
        (
            1u8,
            "6616efe7c607cd827325d4cf9b921082216a31ca4aedde3ecf25bb16dba1e1db",
        ),
        (
            2,
            "5d22dde0fa36975bcd1c10b9805426370911fd496a2f9a48b567c375056f03db",
        ),
        (
            3,
            "36f68639774d329ff44517ce3639a2501f0dd8732e17d0914e2075012bdf3cad",
        ),
        (
            SUPPLIER,
            "84dab2fb99eb5f2954cae28e80a7e114157c82c58b7a21512a2da2d263a421e0",
        ),
    ];
    for (n, digest) in want {
        assert_eq!(
            output_for(&out, n).digest().to_hex(),
            digest,
            "participant {n}"
        );
    }
}

#[test]
fn fr_rec_10_unmatched_outputs_are_identical_across_runs_and_input_order() {
    let (mut s, mut f) = rich_case();
    f[0].purchases.push(purchase(60, 77, 40, 40));
    f[2].purchases.push(purchase(61, 78, 40, 40));
    f[2].purchases.push(purchase(62, 79, 40, 40));
    s.customers.remove(0); // customer 2 omitted: its purchases are unmatched too
    let go = |s: &factorcheck_domain::reconciliation::SupplierInput, f: &[FactorInput]| {
        let (verifier, s) = honest(s);
        evaluate(&verifier, &params(), &tags(4), &s, f, false).expect("evaluate")
    };
    let a = go(&s, &f);
    assert_eq!(a, go(&s, &f));
    let (rs, rf) = reversed(&s, &f);
    let b = go(&rs, &rf);
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.digest(), y.digest());
    }
    assert!(a.iter().any(|o| o
        .alerts
        .iter()
        .any(|x| x.kind() == AlertKind::UnmatchedPurchase)));
}

// ---- FR-REC-05: program total -------------------------------------------------------------------------------

fn limit(bp: u16) -> factorcheck_domain::reconciliation::RunParams {
    let mut p = params();
    p.concentration_limit = BasisPoints::new(bp).expect("bp");
    p
}

#[test]
fn fr_rec_05_the_program_total_includes_unmatched_outstanding() {
    // limit 50%: customer 1 has 600 outstanding; the unmatched purchase holds 400, so the program total is 1000,
    // allowed 500, over by 100: ratio 2000 bp, bucket 1. Without the unmatched amount the total would be 600,
    // allowed 300, ratio 10000 bp, bucket 3.
    let s = base();
    let f1 = factor(1, vec![purchase(1, 1, 600, 600)]);
    let f2 = factor(2, vec![purchase(2, 2, 400, 400)]);
    let (verifier, s) = honest(&s);
    let out = evaluate(&verifier, &limit(5000), &tags(2), &s, &[f1, f2], false).expect("evaluate");
    let breach = alerts_of(&out, 1)
        .iter()
        .find_map(|a| match a {
            AlertContent::ConcentrationBreach {
                customer,
                purchase_ids,
                bucket,
            } => Some((customer, purchase_ids, bucket)),
            _ => None,
        })
        .expect("concentration breach on customer 1");
    assert_eq!(*breach.0, pseudo(1));
    assert_eq!(breach.1, &vec![pid(1)]);
    assert_bucket(breach.2, 1);
    assert_eq!(alerts_of(&out, 2), &[unmatched(&[2])]);
}

#[test]
fn fr_rec_05_unmatched_outstanding_can_lift_the_allowed_amount_above_a_customer() {
    // 600 outstanding at 50%: alone it breaches (allowed 300); with 700 unmatched the total is 1300, allowed 650
    let f1 = factor(1, vec![purchase(1, 1, 600, 600)]);
    let f2 = factor(2, vec![purchase(2, 2, 700, 700)]);
    let (verifier, s) = honest(&base());
    let out = evaluate(&verifier, &limit(5000), &tags(2), &s, &[f1, f2], false).expect("evaluate");
    assert!(
        alerts_of(&out, 1).is_empty(),
        "no breach once the true total is counted: {:?}",
        alerts_of(&out, 1)
    );
    assert_eq!(
        alerts_of(&out, SUPPLIER),
        &[AlertContent::UnmatchedSupplier]
    );
}

#[test]
fn fr_rec_05_unmatched_outstanding_is_added_to_no_customers_outstanding() {
    // a huge unmatched amount must not make customer 1 look over-advanced or its roll-forward break
    let f1 = factor(1, vec![purchase(1, 1, 500, 500)]);
    let f2 = factor(2, vec![purchase(2, 2, 9_999_999, 9_999_999)]);
    let out = run_ok(2, &base(), &[f1, f2]);
    assert!(alerts_of(&out, 1).is_empty());
    assert_eq!(alerts_of(&out, 2), &[unmatched(&[2])]);
    assert_eq!(
        alerts_of(&out, SUPPLIER),
        &[AlertContent::UnmatchedSupplier]
    );
}

#[test]
fn fr_rec_05_unmatched_outstanding_sums_across_factors_without_a_customer() {
    // two factors, 300 each unmatched, customer 1 holds 400: total 1000, limit 30% allows 300 < 400
    let f1 = factor(1, vec![purchase(1, 1, 400, 400)]);
    let f2 = factor(2, vec![purchase(2, 2, 300, 300)]);
    let f3 = factor(3, vec![purchase(3, 3, 300, 300)]);
    let (verifier, s) = honest(&base());
    let out =
        evaluate(&verifier, &limit(3000), &tags(3), &s, &[f1, f2, f3], false).expect("evaluate");
    let breach = alerts_of(&out, 1)
        .iter()
        .find_map(|a| match a {
            AlertContent::ConcentrationBreach { bucket, .. } => Some(bucket),
            _ => None,
        })
        .expect("breach");
    // over by 100 of 300: ceil(3333.3) = 3334 bp, bucket 2
    assert_bucket(breach, 2);
}
