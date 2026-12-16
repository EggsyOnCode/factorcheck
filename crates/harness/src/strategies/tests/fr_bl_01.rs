//! FR-BL-01: strategy A, spreadsheet funding with field audits (5% sample, 30-day lag).
//!
//! Model (D-s6-l6a-1 to D-s6-l6a-6): factors fund every pursued offer as claimed; an offer is pursued when its
//! `submit_offer` entry has a later `register` entry or expects an error. The funding instant is the `register`
//! entry's instant, else the `submit_offer` instant. The audit sample is the first ceil(5% of funded invoices)
//! invoices, at least one when anything is funded, ordered by SHA-256(seed || 0x00 || handle). An invoice is
//! audited 30 days after its first funding; the audit is inside the horizon when it is not after the last
//! timeline instant. An audit asks the customer and sees F1, F3 (credit before the audit), F4 divert (payment
//! before the audit) and F4 repay-from-new-money (a recorded receipt before the audit); it never sees F2.
//! A fraud no audit caught is `after_default` when a funded offer on the invoice was closed `defaulted` inside the
//! horizon, else `undetected`.

use super::common::*;
use crate::strategies::a;

const NAME: &str = "A_spreadsheet";
const REG_MS: i64 = MAR_2_10H_MS + 10 * MINUTE_MS;
const AUDIT_MS: i64 = REG_MS + 30 * DAY_MS;

fn inflate() -> Vec<String> {
    vec![r#"{ kind: inflate, invoice: inv-1, claimed_minor: "150000" }"#.to_string()]
}

#[test]
fn fr_bl_01_strategy_name() {
    let run = a::run(&one_invoice("a-name", &[], &[])).expect("run");
    assert_eq!(run.report.name, NAME);
}

// Hand computation: one funded invoice, so the sample is ceil(5% of 1) = 1 = inv-1. Registered 2026-03-02 10:10,
// audit 2026-04-01 10:10, the tick at 2026-04-15 puts the horizon after it. F1 is seen at the audit. Advance
// 120000 was paid on 03-02, before the audit.
#[test]
fn fr_bl_01_audit_inside_horizon_catches_inflation() {
    let s = one_invoice_with(
        "a-inflate",
        &inflate(),
        150_000,
        120_000,
        &[tick("2026-04-15T00:00:00Z")],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(run.extras.funded_invoices, 1);
    assert_eq!(run.extras.sample_size, 1);
    assert_eq!(run.extras.audits.len(), 1);
    assert_eq!(run.extras.audits[0].invoice, "inv-1");
    assert_eq!(run.extras.audits[0].at.millis(), AUDIT_MS);
    assert!(run.extras.audits[0].within_horizon);
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "inv-1", "at_reconciliation")]
    );
    assert_eq!(counts(&run.report), [(1, 1), (0, 0), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 120_000);
    assert_eq!(run.report.money_before_detection_minor, 120_000);
    assert_eq!(run.report.false_positives, 0);
}

// Same scenario without the tick: the horizon is 2026-03-02 10:10, the audit (2026-04-01) is outside it, so the
// fraud is undetected and all the money counts as advanced before detection.
#[test]
fn fr_bl_01_audit_after_horizon_is_not_counted() {
    let s = one_invoice_with("a-late", &inflate(), 150_000, 120_000, &[]);
    let run = a::run(&s).expect("run");
    assert_eq!(run.extras.horizon.millis(), REG_MS);
    assert!(!run.extras.audits[0].within_horizon);
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "inv-1", "undetected")]
    );
    assert_eq!(counts(&run.report), [(1, 0), (0, 0), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 120_000);
    assert_eq!(run.report.money_before_detection_minor, 120_000);
}

#[test]
fn fr_bl_01_audit_exactly_at_the_horizon_counts() {
    let s = one_invoice_with(
        "a-edge",
        &inflate(),
        150_000,
        120_000,
        &[tick("2026-04-01T10:10:00Z")],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(run.extras.horizon.millis(), AUDIT_MS);
    assert!(run.extras.audits[0].within_horizon);
    assert_eq!(run.report.detections[0].point, "at_reconciliation");
}

#[test]
fn fr_bl_01_audit_one_second_late_is_outside_the_horizon() {
    let s = one_invoice_with(
        "a-edge-late",
        &inflate(),
        150_000,
        120_000,
        &[tick("2026-04-01T10:09:59Z")],
    );
    let run = a::run(&s).expect("run");
    assert!(!run.extras.audits[0].within_horizon);
    assert_eq!(run.report.detections[0].point, "undetected");
}

#[test]
fn fr_bl_01_fabricated_invoice_is_funded_and_caught_by_audit() {
    // The customer has no record of fab-1; the factor funds as claimed (90000 advance on a 100000 face) and the
    // audit of the only funded invoice finds no such invoice.
    let behavior = r#"{ kind: fabricate, handle: fab-1, customer: retailer-a, customer_ref: "INV-0099", po_no: "PO-99", claimed_minor: "100000" }"#;
    let s = build(
        "a-fabricate",
        &[],
        &[behavior.to_string()],
        &[
            submit(
                "2026-03-02T10:05:00Z",
                "factor-a",
                "offer-a",
                "fab-1",
                100_000,
                90_000,
            ),
            register("2026-03-02T10:10:00Z", "factor-a", "reg-a", "offer-a"),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(run.extras.audits[0].invoice, "fab-1");
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "fab-1", "at_reconciliation")]
    );
    assert_eq!(run.report.money_against_bad_minor, 90_000);
}

// F2: a field audit of one factor's book asks the customer, who sees no second assignment. Never caught, even
// with the audit inside the horizon. The second offer (70000) is the bad money (D rule: the first funded offer
// of a double-sold invoice is good).
#[test]
fn fr_bl_01_double_sale_is_never_caught_by_an_audit() {
    let s = build(
        "a-double",
        &[inv(1)],
        &[r#"{ kind: double_sale, invoice: inv-1, factors: [factor-a, factor-b] }"#.to_string()],
        &[
            submit(
                "2026-03-02T10:05:00Z",
                "factor-a",
                "offer-a",
                "inv-1",
                100_000,
                80_000,
            ),
            submit(
                "2026-03-02T10:06:00Z",
                "factor-b",
                "offer-b",
                "inv-1",
                100_000,
                70_000,
            ),
            register("2026-03-02T10:10:00Z", "factor-a", "reg-a", "offer-a"),
            register("2026-03-02T10:12:00Z", "factor-b", "reg-b", "offer-b"),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&s).expect("run");
    assert!(run.extras.audits[0].within_horizon);
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "undetected")]
    );
    assert_eq!(counts(&run.report), [(0, 0), (1, 0), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 70_000);
    assert_eq!(run.report.money_before_detection_minor, 70_000);
}

fn dilute() -> Vec<String> {
    vec![r#"{ kind: dilute, invoice: inv-1, credit_minor: "30000" }"#.to_string()]
}

#[test]
fn fr_bl_01_audit_after_the_credit_note_catches_dilution() {
    // Credit note 2026-03-05, audit 2026-04-01: the customer reports the credit.
    let s = one_invoice(
        "a-dilute-seen",
        &dilute(),
        &[
            customer_event(
                "2026-03-05T10:00:00Z",
                "inv-1",
                "credit",
                30_000,
                "2026-03-05",
            ),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F3", "inv-1", "at_reconciliation")]
    );
    assert_eq!(counts(&run.report), [(0, 0), (0, 0), (1, 1), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 80_000);
    assert_eq!(run.report.money_before_detection_minor, 80_000);
}

#[test]
fn fr_bl_01_credit_note_after_the_audit_is_not_seen() {
    // Credit note 2026-04-10, audit 2026-04-01 (earlier), horizon 2026-04-15: nothing to see at the audit.
    let s = one_invoice(
        "a-dilute-unseen",
        &dilute(),
        &[
            customer_event(
                "2026-04-10T10:00:00Z",
                "inv-1",
                "credit",
                30_000,
                "2026-04-10",
            ),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&s).expect("run");
    assert!(run.extras.audits[0].within_horizon);
    assert_eq!(
        run.report.detections,
        vec![detection("F3", "inv-1", "undetected")]
    );
}

#[test]
fn fr_bl_01_audit_catches_diverted_collections_once_the_customer_has_paid() {
    let divert = vec![r#"{ kind: divert_collections, invoice: inv-1 }"#.to_string()];
    let paid = one_invoice(
        "a-divert-seen",
        &divert,
        &[
            customer_event(
                "2026-03-03T10:00:00Z",
                "inv-1",
                "pay",
                100_000,
                "2026-03-03",
            ),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&paid).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F4", "inv-1", "at_reconciliation")]
    );
    assert_eq!(run.report.money_against_bad_minor, 80_000);
    // Payment after the audit: not visible to it.
    let late = one_invoice(
        "a-divert-unseen",
        &divert,
        &[
            customer_event(
                "2026-04-10T10:00:00Z",
                "inv-1",
                "pay",
                100_000,
                "2026-04-10",
            ),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&late).expect("run");
    assert_eq!(run.report.detections[0].point, "undetected");
}

#[test]
fn fr_bl_01_audit_catches_repayment_from_new_money() {
    // The factor recorded an 80000 receipt on 2026-03-03 for an invoice the customer still shows as unpaid; the
    // audit on 2026-04-01 finds the mismatch.
    let s = one_invoice(
        "a-repay",
        &[r#"{ kind: repay_from_new_money, invoice: inv-1, factor: factor-a }"#.to_string()],
        &[
            receipt(
                "2026-03-03T10:00:00Z",
                "factor-a",
                "offer-a",
                80_000,
                "2026-03-03",
            ),
            tick("2026-04-15T00:00:00Z"),
        ],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F4", "inv-1", "at_reconciliation")]
    );
    assert_eq!(counts(&run.report), [(0, 0), (0, 0), (0, 0), (1, 1)]);
}

// The audit is outside the horizon but the factor declared the purchase defaulted on 2026-03-20: the fraud
// surfaces after default. The 120000 was advanced on 03-02, before that.
#[test]
fn fr_bl_01_uncaught_fraud_surfaces_after_default() {
    let s = one_invoice_with(
        "a-default",
        &inflate(),
        150_000,
        120_000,
        &[close(
            "2026-03-20T10:00:00Z",
            "factor-a",
            "offer-a",
            "defaulted",
        )],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "inv-1", "after_default")]
    );
    assert_eq!(counts(&run.report), [(1, 1), (0, 0), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_before_detection_minor, 120_000);
}

#[test]
fn fr_bl_01_a_withdrawn_purchase_is_not_a_default() {
    let s = one_invoice_with(
        "a-withdrawn",
        &inflate(),
        150_000,
        120_000,
        &[close(
            "2026-03-20T10:00:00Z",
            "factor-a",
            "offer-a",
            "withdrawn",
        )],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(run.report.detections[0].point, "undetected");
}

// Sample size table: ceil(5% of n), at least 1 for n >= 1, 0 when nothing is funded (D-s6-l6a-2).
#[test]
fn fr_bl_01_sample_size_is_five_percent_rounded_up_with_a_floor_of_one() {
    for (n, k) in [
        (1u32, 1u64),
        (2, 1),
        (19, 1),
        (20, 1),
        (21, 2),
        (40, 2),
        (41, 3),
        (100, 5),
    ] {
        let run = a::run(&many_invoices(n)).expect("run");
        assert_eq!(run.extras.funded_invoices, u64::from(n), "n = {n}");
        assert_eq!(run.extras.sample_size, k, "n = {n}");
        assert_eq!(run.extras.audits.len() as u64, k, "n = {n}");
    }
}

#[test]
fn fr_bl_01_nothing_funded_means_no_audit() {
    // One submitted offer, not registered and not expected to fail: not pursued, so not funded.
    let s = build(
        "a-nothing",
        &[inv(1)],
        &[],
        &[submit(
            "2026-03-02T10:05:00Z",
            "factor-a",
            "offer-a",
            "inv-1",
            100_000,
            80_000,
        )],
    );
    let run = a::run(&s).expect("run");
    assert_eq!(run.extras.funded_invoices, 0);
    assert_eq!(run.extras.sample_size, 0);
    assert!(run.extras.audits.is_empty());
    assert_eq!(counts(&run.report), [(0, 0); 4]);
}

#[test]
fn fr_bl_01_audit_selection_is_the_seeded_hash_order() {
    for n in [20u32, 40, 100] {
        let run = a::run(&many_invoices(n)).expect("run");
        let handles: Vec<String> = (1..=n).map(|i| format!("inv-{i}")).collect();
        let want = expected_sample(&handles, run.extras.sample_size as usize);
        let got: Vec<String> = run
            .extras
            .audits
            .iter()
            .map(|x| x.invoice.clone())
            .collect();
        assert_eq!(got, want, "n = {n}");
    }
}

#[test]
fn fr_bl_01_audit_instant_is_first_funding_plus_thirty_days() {
    // many_invoices registers inv-i at 12:00:i on 2026-03-02.
    let run = a::run(&many_invoices(20)).expect("run");
    let audit = &run.extras.audits[0];
    let i: i64 = audit.invoice.trim_start_matches("inv-").parse().expect("n");
    assert_eq!(
        audit.at.millis(),
        MAR_2_10H_MS + 2 * 3_600_000 + i * 1_000 + 30 * DAY_MS
    );
}

#[test]
fn fr_bl_01_a_funds_what_d_refuses() {
    // st03: the inflated offer D rejects at submit time is funded by A as claimed (advance 120000).
    let run = a::run(&load_file("st03-inflated-invoice")).expect("run");
    assert_eq!(run.report.money_against_bad_minor, 120_000);
    assert_eq!(counts(&run.report)[0], (1, 0));
    // st02: both offers on inv-1 are funded; the second (80000) is the bad one.
    let run = a::run(&load_file("st02-double-sale")).expect("run");
    assert_eq!(run.report.money_against_bad_minor, 80_000);
    assert_eq!(counts(&run.report)[1], (1, 0));
}

#[test]
fn fr_bl_01_clean_scenarios_have_no_detections_and_no_false_positives() {
    for name in [
        "st01-happy-path",
        "w04-clean-run",
        "st06-clean-register-error",
    ] {
        let run = a::run(&load_file(name)).expect("run");
        assert_eq!(counts(&run.report), [(0, 0); 4], "{name}");
        assert_eq!(run.report.false_positives, 0, "{name}");
        assert_eq!(run.report.money_against_bad_minor, 0, "{name}");
        assert!(run.report.detections.is_empty(), "{name}");
    }
}

#[test]
fn fr_bl_01_data_exposed_follows_the_schedules() {
    // st02: the supplier shows its schedule (1 invoice, 1 amount set) to two factors; each factor holds only the
    // schedule it was given; there is no operator and no log.
    let run = a::run(&load_file("st02-double-sale")).expect("run");
    let e = &run.report.data_exposed;
    assert_eq!(
        (
            e["supplier"].invoice_keys,
            e["supplier"].amounts,
            e["supplier"].identities
        ),
        (1, 1, 2)
    );
    for f in ["factor-a", "factor-b"] {
        assert_eq!(
            (e[f].invoice_keys, e[f].amounts, e[f].identities),
            (1, 1, 0),
            "{f}"
        );
    }
    for blind in ["operator", "log"] {
        assert_eq!(
            (e[blind].invoice_keys, e[blind].amounts, e[blind].identities),
            (0, 0, 0),
            "{blind}"
        );
    }
}

#[test]
fn fr_bl_01_runs_on_every_self_test_scenario() {
    for name in SELF_TEST_FILES {
        let run = a::run(&load_file(name)).expect(name);
        assert_eq!(run.report.name, NAME, "{name}");
    }
}
