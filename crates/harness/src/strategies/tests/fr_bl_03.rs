//! FR-BL-03: strategy C, a single trusted registry operator.
//!
//! Model (D-s6-l6a-13 to D-s6-l6a-17): the operator receives every funding attempt with the invoice key, face,
//! advance and the factor's identity in clear. It refuses a second registration of a key it already holds (F2,
//! before funding) and an offer whose advance exceeds its own face (an over-advance in the reported totals; credited
//! to F1 when the invoice carries an F1 behaviour, a false positive on a clean invoice). It has no customer-side
//! proof and no reconciliation: it cannot see an inflated or fabricated face, a credit note or a payment, so F1
//! (other than a self-evident over-advance), F3 and F4 are missed, surfacing only after default. Every record the
//! operator receives counts as visible to it, refused ones included.

use super::common::*;
use crate::strategies::c;

const NAME: &str = "C_central_registry";

#[test]
fn fr_bl_03_strategy_name() {
    let run = c::run(&one_invoice("c-name", &[], &[])).expect("run");
    assert_eq!(run.report.name, NAME);
}

#[test]
fn fr_bl_03_duplicate_key_is_refused_before_funding() {
    let run = c::run(&load_file("st02-double-sale")).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "before_funding")]
    );
    assert_eq!(counts(&run.report), [(0, 0), (1, 1), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 0);
    assert_eq!(run.report.money_before_detection_minor, 0);
    assert_eq!(run.report.false_positives, 0);
}

#[test]
fn fr_bl_03_duplicate_check_uses_the_customer_normalization() {
    let invoices = [inv(1), inv_with(2, "inv-0001", "po 1")];
    let s = build(
        "c-normalization",
        &invoices,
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
                "inv-2",
                100_000,
                80_000,
            ),
            register("2026-03-02T10:10:00Z", "factor-a", "reg-a", "offer-a"),
            register("2026-03-02T10:11:00Z", "factor-b", "reg-b", "offer-b"),
        ],
    );
    let run = c::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "before_funding")]
    );
    assert_eq!(run.report.false_positives, 0);
    assert_eq!(run.report.money_against_bad_minor, 0);
}

// Without customer-side proof the operator cannot tell a true face from an inflated one: F1, F3 and F4 are missed.
#[test]
fn fr_bl_03_cannot_catch_f1_f3_f4() {
    for (name, fraud_index, money) in [
        ("st03-inflated-invoice", 0usize, 120_000i128),
        ("w01-f4-divert", 3, 80_000),
        ("w02-f3-dilute", 2, 80_000),
        ("w03-f4-early-repayment", 3, 80_000),
    ] {
        let run = c::run(&load_file(name)).expect(name);
        assert_eq!(counts(&run.report)[fraud_index], (1, 0), "{name}");
        assert_eq!(run.report.detections[0].point, "undetected", "{name}");
        assert_eq!(run.report.money_against_bad_minor, money, "{name}");
        assert_eq!(run.report.money_before_detection_minor, money, "{name}");
    }
}

#[test]
fn fr_bl_03_missed_fraud_surfaces_after_default() {
    let s = one_invoice_with(
        "c-default",
        &[r#"{ kind: inflate, invoice: inv-1, claimed_minor: "150000" }"#.to_string()],
        150_000,
        120_000,
        &[close(
            "2026-03-20T10:00:00Z",
            "factor-a",
            "offer-a",
            "defaulted",
        )],
    );
    let run = c::run(&s).expect("run");
    assert_eq!(run.report.detections[0].point, "after_default");
    assert_eq!(counts(&run.report)[0], (1, 1));
}

#[test]
fn fr_bl_03_over_advance_in_the_reported_totals_is_refused() {
    // Face 120000 reported, advance 130000: the operator sees the over-advance and refuses the registration.
    let s = one_invoice_with(
        "c-over",
        &[r#"{ kind: inflate, invoice: inv-1, claimed_minor: "120000" }"#.to_string()],
        120_000,
        130_000,
        &[],
    );
    let run = c::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "inv-1", "before_funding")]
    );
    assert_eq!(run.report.money_against_bad_minor, 0);
    assert_eq!(run.report.false_positives, 0);
    // The same refusal on a clean invoice is a false positive.
    let clean = one_invoice_with("c-over-clean", &[], 100_000, 130_000, &[]);
    let run = c::run(&clean).expect("run");
    assert_eq!(run.report.false_positives, 1);
    assert_eq!(run.report.money_against_bad_minor, 0);
}

#[test]
fn fr_bl_03_clean_invoice_offered_twice_is_a_false_positive() {
    let run = c::run(&load_file("st06-clean-register-error")).expect("run");
    assert_eq!(run.report.false_positives, 1);
    assert!(run.report.detections.is_empty());
}

// ---- records visible to a non-owner ----------------------------------------------------------------------

#[test]
fn fr_bl_03_operator_sees_every_record_it_received() {
    // st05: three registered offers (offer-4 is never pursued): three records, all visible to the operator.
    let run = c::run(&load_file("st05-bad-money")).expect("run");
    assert_eq!(run.extras.records_visible_to_non_owner, 3);
    assert_eq!(run.extras.visible_by_party["operator"], 3);
    assert_eq!(run.extras.visible_by_party["factor-a"], 0);
    assert_eq!(run.extras.visible_by_party["factor-b"], 0);
}

#[test]
fn fr_bl_03_refused_records_are_still_visible_to_the_operator() {
    // st02: the refused duplicate was received too: two records.
    let run = c::run(&load_file("st02-double-sale")).expect("run");
    assert_eq!(run.extras.records_visible_to_non_owner, 2);
}

#[test]
fn fr_bl_03_records_scale_with_the_book() {
    for n in [1u32, 7, 25] {
        let run = c::run(&many_invoices(n)).expect("run");
        assert_eq!(
            run.extras.records_visible_to_non_owner,
            u64::from(n),
            "n = {n}"
        );
    }
}

#[test]
fn fr_bl_03_data_exposed_is_the_whole_book_at_the_operator() {
    // st05: the operator holds 3 keys, 3 amount sets and 1 factor identity in clear.
    let run = c::run(&load_file("st05-bad-money")).expect("run");
    let e = &run.report.data_exposed;
    let t = |p: &str| (e[p].invoice_keys, e[p].amounts, e[p].identities);
    assert_eq!(t("operator"), (3, 3, 1));
    assert_eq!(t("log"), (0, 0, 0));
    assert_eq!(t("factor-a"), (3, 3, 0));
    assert_eq!(t("factor-b"), (0, 0, 0));
    assert_eq!(t("supplier"), (4, 4, 1));
    // st02: two factors registered, 1 distinct key, 2 amount sets (the refused one included).
    let run = c::run(&load_file("st02-double-sale")).expect("run");
    let e = &run.report.data_exposed;
    assert_eq!(
        (
            e["operator"].invoice_keys,
            e["operator"].amounts,
            e["operator"].identities
        ),
        (1, 2, 2)
    );
}

#[test]
fn fr_bl_03_runs_on_every_self_test_scenario() {
    for name in SELF_TEST_FILES {
        let run = c::run(&load_file(name)).expect(name);
        assert_eq!(run.report.name, NAME, "{name}");
        assert_eq!(
            run.extras.records_visible_to_non_owner, run.extras.visible_by_party["operator"],
            "{name}"
        );
    }
}

#[test]
fn fr_bl_03_runs_on_every_golden_scenario() {
    for path in golden_files() {
        let s = load_golden(&path);
        let run = c::run(&s).unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        assert_eq!(run, c::run(&s).expect("rerun"), "{}", path.display());
        let r = &run.report;
        assert_eq!(r.name, "C_central_registry");
        for (i, f) in r.frauds.iter().enumerate() {
            assert!(f.detected <= f.injected, "{} F{}", path.display(), i + 1);
        }
        assert!(r.money_against_bad_minor >= 0 && r.money_before_detection_minor >= 0);
        assert_eq!(
            run.extras.visible_by_party.get("operator"),
            Some(&run.extras.records_visible_to_non_owner),
            "{}",
            path.display()
        );
        assert!(
            r.data_exposed.contains_key("operator"),
            "{}",
            path.display()
        );
    }
}
