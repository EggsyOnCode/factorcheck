//! Property tests for I7 to I10 (FR-REC-05 to FR-REC-08, FR-REC-10, NFR-02). Random books are generated from a
//! seed with a fixed-seed proptest runner (deterministic, NFR-02) and compared with the brute-force reference in
//! `reference.rs`. Also: results are independent of input order, a factor's output does not depend on another
//! factor's receipts, no output leaks another party's data, and I10 conservation holds exactly when no fact is
//! withheld or altered.

use crate::common::*;
use crate::fr_rec_10_determinism::reversed;
use crate::reference::{actual, only, reference, Expected};
use factorcheck_domain::reconciliation::{
    AlertContent, CustomerSection, EvidenceItem, FactorInput, InvoiceEntry, PurchaseEntry,
    RunParams, SupplierInput,
};
use factorcheck_domain::shared::{BasisPoints, InvoiceStatus, KeyEpoch, Tag};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use std::collections::BTreeSet;

const CASES: u32 = 96;

fn runner(seed: u8) -> TestRunner {
    let config = Config {
        cases: CASES,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new_with_rng(
        config,
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

/// SplitMix64: a tiny deterministic generator for building a case from one seed.
struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn range(&mut self, lo: i128, hi: i128) -> i128 {
        lo + i128::from(self.below(u64::try_from(hi - lo + 1).expect("range")))
    }
}

struct Case {
    params: RunParams,
    count: u8,
    supplier: SupplierInput,
    factors: Vec<FactorInput>,
}

fn evidence_items(d: &mut Dice) -> Vec<EvidenceItem> {
    let reported = d.below(3) != 0;
    let mut items = vec![match d.below(10) {
        0 => evidence(b"C", reported),
        1 => evidence(b"forged", reported),
        2 => evidence(b"B", reported),
        _ => evidence(b"A", reported),
    }];
    if d.below(4) == 0 {
        items.push(evidence(b"A", d.below(2) == 0));
    }
    items
}

fn build(seed: u64) -> Case {
    let mut d = Dice(seed);
    let customers_n = 1 + d.below(3) as u8;
    let factors_n = 1 + d.below(3) as u8;
    let mut next_invoice = 0u8;
    let mut sections: Vec<CustomerSection> = Vec::new();
    let mut purchases: Vec<Vec<PurchaseEntry>> = vec![Vec::new(); usize::from(factors_n)];
    for c in 1..=customers_n {
        let mut invoices: Vec<InvoiceEntry> = Vec::new();
        let invoice_count = 1 + d.below(3);
        for _ in 0..invoice_count {
            next_invoice += 1;
            let n = next_invoice;
            let approved = d.range(50, 1000);
            let status = InvoiceStatus::ALL[d.below(8) as usize];
            let paid = match status {
                InvoiceStatus::Paid => approved,
                InvoiceStatus::PartiallyPaid => (approved / 2).max(1),
                _ if d.below(5) == 0 => d.range(0, approved),
                _ => 0,
            };
            let paid_date = if d.below(8) == 0 {
                None
            } else {
                Some(date(2026, 3, d.range(2, 30) as u8))
            };
            let credited = if d.below(5) == 0 {
                d.range(0, approved / 4)
            } else {
                0
            };
            let mut inv = invoice(n, approved);
            inv.status = status;
            inv.paid = usd(paid);
            inv.paid_date = paid_date;
            inv.credited = usd(credited);
            inv.evidence = evidence_items(&mut d);
            // a purchase against it
            let owner = d.below(u64::from(factors_n) + 1) as u8;
            if owner > 0 {
                let face = if d.below(4) == 0 {
                    approved / 2 + 1
                } else {
                    approved
                };
                let outstanding = d.range(0, approved * 3 / 2);
                let receipts = (0..d.below(3))
                    .map(|_| receipt(date(2026, 3, d.range(1, 31) as u8), d.range(0, approved)))
                    .collect();
                purchases[usize::from(owner - 1)]
                    .push(with_receipts(purchase(n, n, face, outstanding), receipts));
            }
            invoices.push(inv);
        }
        // closing: the value that conserves over the usable invoices, shifted a little most of the time
        let opening = d.range(0, 500);
        let usable_net: i128 = invoices
            .iter()
            .filter(|i| i.evidence.iter().any(|e| e.proof.as_slice() == b"A"))
            .map(|i| i.approved.map_or(0, |m| m.minor()) - i.paid.minor() - i.credited.minor())
            .sum();
        let delta = match d.below(5) {
            0 => 7,
            1 => -30,
            _ => 0,
        };
        let closing = (opening + usable_net + delta).max(0);
        sections.push(section(c, opening, closing, invoices));
    }
    // D-55: some purchases carry a tag no invoice has (unknown tag, or the right value in another epoch)
    for k in 0..d.below(3) as u8 {
        let owner = 1 + d.below(u64::from(factors_n)) as usize;
        let mut p = purchase(200 + k, 250 + k, d.range(1, 400), d.range(0, 400));
        if d.below(2) == 0 {
            p.tag = Tag::new(*tag(1 + k).value(), KeyEpoch::new(2));
        }
        purchases[owner - 1].push(p);
    }
    let mut p = params();
    p.remittance_window_business_days = 1 + d.below(6) as u32;
    p.holidays = (0..d.below(3))
        .map(|_| date(2026, 3, d.range(2, 28) as u8))
        .collect();
    p.roll_forward_tolerance = usd([0, 10, 25][d.below(3) as usize]);
    p.concentration_limit =
        BasisPoints::new([2500, 5000, 7500, 10_000][d.below(4) as usize]).expect("bp");
    Case {
        params: p,
        count: next_invoice,
        supplier: supplier(sections),
        factors: purchases
            .into_iter()
            .enumerate()
            .map(|(i, ps)| factor(u8::try_from(i + 1).expect("factor"), ps))
            .collect(),
    }
}

fn evaluate_case(c: &Case) -> Vec<factorcheck_domain::reconciliation::RunOutput> {
    run(&c.params, c.count, &c.supplier, &c.factors).expect("evaluate")
}

fn check_family(seed: u8, families: &'static [&'static str]) {
    runner(seed)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let want = only(
                &reference(&c.params, c.count, &c.supplier, &c.factors),
                families,
            );
            let got = only(&actual(&evaluate_case(&c)), families);
            prop_assert_eq!(got, want);
            Ok(())
        })
        .expect("property");
}

#[test]
fn i8_over_advance_matches_the_brute_force_reference() {
    check_family(1, &["over|", "notice:over_advance_detected"]);
}

#[test]
fn i9_remittance_unknown_and_early_repayment_match_the_brute_force_reference() {
    check_family(
        2,
        &["RemittanceBreak", "RemittanceUnknown", "EarlyRepayment"],
    );
}

#[test]
fn i10_roll_forward_matches_the_brute_force_reference() {
    check_family(3, &["roll|", "notice:roll_forward_break_detected"]);
}

#[test]
fn fr_rec_05_concentration_matches_the_brute_force_reference() {
    check_family(4, &["conc|", "notice:concentration_limit_breach"]);
}

#[test]
fn fr_rec_06_every_alert_of_a_random_run_matches_the_reference() {
    runner(5)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let want: Expected = reference(&c.params, c.count, &c.supplier, &c.factors);
            prop_assert_eq!(actual(&evaluate_case(&c)), want);
            Ok(())
        })
        .expect("property");
}

#[test]
fn i9_results_are_independent_of_input_order() {
    runner(6)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let (rs, rf) = reversed(&c.supplier, &c.factors);
            let a = evaluate_case(&c);
            let b = run(&c.params, c.count, &rs, &rf).expect("evaluate");
            prop_assert_eq!(a, b);
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_rec_10_digests_are_independent_of_input_order() {
    runner(7)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let (rs, rf) = reversed(&c.supplier, &c.factors);
            let a = evaluate_case(&c);
            let b = run(&c.params, c.count, &rs, &rf).expect("evaluate");
            let da: Vec<_> = a.iter().map(|o| o.digest()).collect();
            let db: Vec<_> = b.iter().map(|o| o.digest()).collect();
            prop_assert_eq!(da, db);
            Ok(())
        })
        .expect("property");
}

#[test]
fn i7_no_output_contains_another_partys_purchase_ids_or_a_notice_meant_for_someone_else() {
    runner(8)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let out = evaluate_case(&c);
            for f in &c.factors {
                let mine: BTreeSet<_> = f.purchases.iter().map(|p| p.purchase_id).collect();
                let n = f.participant.as_bytes()[0];
                for a in alerts_of(&out, n) {
                    match a {
                        AlertContent::OverAdvance { purchase_ids, .. }
                        | AlertContent::RemittanceBreak { purchase_ids, .. }
                        | AlertContent::ConcentrationBreach { purchase_ids, .. }
                        | AlertContent::EarlyRepayment { purchase_ids, .. }
                        | AlertContent::RemittanceUnknown { purchase_ids, .. } => {
                            prop_assert!(!purchase_ids.is_empty());
                            prop_assert!(purchase_ids.iter().all(|id| mine.contains(id)));
                        }
                        AlertContent::UnmatchedPurchase { purchase_ids } => {
                            // red-fix (D-55): a factor may also receive its own unmatched purchase IDs
                            prop_assert!(!purchase_ids.is_empty());
                            prop_assert!(purchase_ids.iter().all(|id| mine.contains(id)));
                            prop_assert!(purchase_ids.windows(2).all(|w| w[0] < w[1]));
                        }
                        AlertContent::RollForwardBreak { .. } => {}
                        other => prop_assert!(false, "factor {} got {:?}", n, other),
                    }
                }
            }
            for a in alerts_of(&out, SUPPLIER) {
                prop_assert!(
                    matches!(
                        a,
                        AlertContent::SupplierNotice { .. } | AlertContent::UnmatchedSupplier
                    ),
                    "{:?}",
                    a
                );
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn i7_a_factors_output_does_not_depend_on_another_factors_receipts() {
    runner(9)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let before = evaluate_case(&c);
            let mut changed = c.factors.clone();
            let last = changed.len() - 1;
            for p in &mut changed[last].purchases {
                p.receipts = vec![receipt(date(2026, 3, 3), 12_345)];
            }
            let after = run(&c.params, c.count, &c.supplier, &changed).expect("evaluate");
            for f in &c.factors[..last] {
                let n = f.participant.as_bytes()[0];
                prop_assert_eq!(output_for(&before, n), output_for(&after, n));
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn i10_conservation_holds_exactly_when_no_fact_is_withheld_or_altered() {
    runner(10)
        .run(&(any::<u64>(), 0usize..3), |(s, which)| {
            let mut c = build(s);
            c.params.roll_forward_tolerance = usd(0);
            // make every closing exactly conserving over the usable invoices
            for sec in &mut c.supplier.customers {
                let net: i128 = sec
                    .invoices
                    .iter()
                    .filter(|i| i.evidence.iter().any(|e| e.proof.as_slice() == b"A"))
                    .map(|i| i.approved.map_or(0, |m| m.minor()) - i.paid.minor() - i.credited.minor())
                    .sum();
                let closing = sec.opening_receivable.minor() + net;
                prop_assume!(closing >= 0);
                sec.closing_receivable = usd(closing);
            }
            let rolled = |out: &[factorcheck_domain::reconciliation::RunOutput]| {
                alerts_of(out, SUPPLIER)
                    .iter()
                    .filter(|a| {
                        matches!(a, AlertContent::SupplierNotice { kind, .. }
                            if *kind == factorcheck_domain::reconciliation::AlertKind::RollForwardBreakDetected)
                    })
                    .count()
            };
            prop_assert_eq!(rolled(&evaluate_case(&c)), 0);
            // withhold or alter one usable fact of the first customer; conservation must break exactly when its
            // net contribution is not zero
            let sec = &mut c.supplier.customers[0];
            let Some(idx) = sec
                .invoices
                .iter()
                .position(|i| i.evidence.iter().any(|e| e.proof.as_slice() == b"A"))
            else {
                return Ok(());
            };
            let net = |i: &InvoiceEntry| {
                i.approved.map_or(0, |m| m.minor()) - i.paid.minor() - i.credited.minor()
            };
            let delta = match which {
                0 => {
                    let removed = sec.invoices.remove(idx);
                    net(&removed)
                }
                1 => {
                    let before = net(&sec.invoices[idx]);
                    sec.invoices[idx].approved = Some(usd(sec.invoices[idx].approved.map_or(0, |m| m.minor()) + 13));
                    net(&sec.invoices[idx]) - before
                }
                _ => {
                    let before = net(&sec.invoices[idx]);
                    sec.invoices[idx].credited = usd(sec.invoices[idx].credited.minor() + 9);
                    net(&sec.invoices[idx]) - before
                }
            };
            // tags exist for all remaining keys, so the run is still valid; dropped invoices need no tag
            let out = run(&c.params, c.count, &c.supplier, &c.factors).expect("evaluate");
            let broke = rolled(&out) > 0;
            prop_assert_eq!(broke, delta != 0);
            Ok(())
        })
        .expect("property");
}

#[test]
fn i8_reference_matches_the_hand_derived_rich_case() {
    // Hand derivation (docs D-s3-l3c-2): factor 1: over-advance on customer 1 and the diverted payment break;
    // factor 2: over-advance, unknown status and early repayment on customer 2; factor 3: over-advance on
    // customer 2; supplier: five notices.
    let (s, f) = crate::fr_rec_10_determinism::rich_case();
    let got = reference(&params(), 4, &s, &f);
    let counts: Vec<usize> = [1u8, 2, 3, SUPPLIER].iter().map(|n| got[n].len()).collect();
    assert_eq!(counts, vec![2, 3, 1, 5]);
}

#[test]
fn i8_generator_reaches_every_alert_family() {
    let families = [
        "over|",
        "remit|",
        "unknown|",
        "early|",
        "roll|",
        "conc|",
        "unmatched|",
    ];
    let mut seen = [0usize; 7];
    for seed in 0..300u64 {
        let c = build(seed);
        let want = reference(&c.params, c.count, &c.supplier, &c.factors);
        let all: Vec<&String> = want.values().flatten().collect();
        for (i, f) in families.iter().enumerate() {
            if all.iter().any(|a| a.starts_with(f)) {
                seen[i] += 1;
            }
        }
    }
    for (i, n) in seen.iter().enumerate() {
        assert!(*n >= 10, "{} only in {n} of 300 cases", families[i]);
    }
}

#[test]
fn fr_rec_04_unmatched_purchases_match_the_brute_force_reference() {
    check_family(11, &["unmatched"]);
}

#[test]
fn fr_alr_02_the_supplier_is_told_once_and_only_when_a_purchase_is_unmatched() {
    runner(12)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let out = evaluate_case(&c);
            let tag_set: BTreeSet<_> = (1..=c.count).map(tag).collect();
            let any_unusable_or_foreign = actual(&out)
                .values()
                .flatten()
                .any(|a| a.starts_with("unmatched|"));
            let notices = alerts_of(&out, SUPPLIER)
                .iter()
                .filter(|a| matches!(a, AlertContent::UnmatchedSupplier))
                .count();
            prop_assert_eq!(notices, usize::from(any_unusable_or_foreign));
            // a factor with a purchase on a tag nobody has always gets the alert
            for f in &c.factors {
                if f.purchases.iter().any(|p| !tag_set.contains(&p.tag)) {
                    let n = f.participant.as_bytes()[0];
                    let hit = alerts_of(&out, n)
                        .iter()
                        .any(|a| matches!(a, AlertContent::UnmatchedPurchase { .. }));
                    prop_assert!(hit, "factor {} lost an unmatched alert", n);
                }
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn i7_a_factors_unmatched_alert_does_not_depend_on_another_factors_unmatched_purchases() {
    runner(13)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            prop_assume!(c.factors.len() > 1);
            let before = evaluate_case(&c);
            let mut changed = c.factors.clone();
            let last = changed.len() - 1;
            changed[last].purchases.push(purchase(230, 251, 77, 77));
            let after = run(&c.params, c.count, &c.supplier, &changed).expect("evaluate");
            let mine = |out: &[factorcheck_domain::reconciliation::RunOutput], n: u8| {
                alerts_of(out, n)
                    .iter()
                    .filter(|a| matches!(a, AlertContent::UnmatchedPurchase { .. }))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            for f in &c.factors[..last] {
                let n = f.participant.as_bytes()[0];
                prop_assert_eq!(mine(&before, n), mine(&after, n));
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_rec_05_adding_an_unmatched_purchase_never_creates_a_customer_alert_of_its_own() {
    // the unmatched outstanding joins the program total only: over-advance, remittance, roll-forward and
    // early-repayment alerts are exactly those of the run without it, and a concentration breach can only go away
    runner(14)
        .run(&any::<u64>(), |s| {
            let c = build(s);
            let before = actual(&evaluate_case(&c));
            let mut more = c.factors.clone();
            more[0].purchases.push(purchase(240, 252, 50, 5_000));
            let after = actual(&run(&c.params, c.count, &c.supplier, &more).expect("evaluate"));
            let strip = |e: &Expected| {
                only(
                    e,
                    &[
                        "over|",
                        "remit|",
                        "unknown|",
                        "early|",
                        "roll|",
                        "notice:over",
                        "notice:remit",
                        "notice:roll",
                        "notice:early",
                        "notice:remittance_unknown",
                    ],
                )
            };
            prop_assert_eq!(strip(&before), strip(&after));
            let conc = |e: &Expected| only(e, &["conc|"]).values().map(Vec::len).sum::<usize>();
            prop_assert!(conc(&after) <= conc(&before));
            Ok(())
        })
        .expect("property");
}
