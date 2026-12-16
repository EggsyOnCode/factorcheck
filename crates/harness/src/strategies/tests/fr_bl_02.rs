//! FR-BL-02: strategy B, salted-hash registry and the offline enumeration attack.
//!
//! Model (D-s6-l6a-7 to D-s6-l6a-12): one salt shared by the factors, derived from the scenario id; each funding
//! attempt registers SHA-256(salt || invoice key) with the same key derivation and normalization as FactorCheck.
//! A second registration of a digest already in the registry is refused (F2 caught before funding); amounts are
//! never checked and there is no customer-side proof, so F1, F3 and F4 are not caught except after default.
//! Enumeration: the attacker is the actor of the first `probe` entry (default: the first factor, 10000 guesses).
//! It holds the salt, learns the PO and reference formats from its own invoices of the customer (prefix, digits
//! and zero padding of the last digit run), and hashes the grid of PO ordinals 1..=s by reference ordinals 1..=s
//! with s = floor(sqrt(guesses)), so it really computes s*s digests and compares them with the registry digests
//! of other factors. success_bp = 10000 * recovered / victims (integer division), 0 without victims.

use super::common::*;
use crate::strategies::b;
use factorcheck_domain::receivables::derive_invoice_key;
use factorcheck_domain::shared::{CustomerId, CustomerInvoiceRef, CustomerKind, PoNumber};
use sha2::{Digest, Sha256};

const NAME: &str = "B_salted_hash";

fn timeline_for(offers: &[(&str, &str, &str, u32)]) -> Vec<String> {
    // (factor, offer id, invoice, minute); registered 10 minutes after the offer.
    let mut out = Vec::new();
    for (factor, offer, invoice, minute) in offers {
        out.push(submit(
            &format!("2026-03-02T10:{minute:02}:00Z"),
            factor,
            offer,
            invoice,
            100_000,
            80_000,
        ));
    }
    for (factor, offer, _, minute) in offers {
        out.push(register(
            &format!("2026-03-02T11:{minute:02}:00Z"),
            factor,
            &format!("reg-{offer}"),
            offer,
        ));
    }
    out
}

fn attack(invoices: &[Inv], offers: &[(&str, &str, &str, u32)], guesses: u64) -> b::Enumeration {
    let mut timeline = timeline_for(offers);
    timeline.push(probe("2026-03-02T12:30:00Z", "factor-a", guesses));
    let behavior = format!("{{ kind: enumerate, factor: factor-a, guesses: {guesses} }}");
    let s = build("b-attack", invoices, &[behavior], &timeline);
    b::run(&s).expect("run").extras.enumeration
}

#[test]
fn fr_bl_02_strategy_name() {
    let run = b::run(&one_invoice("b-name", &[], &[])).expect("run");
    assert_eq!(run.report.name, NAME);
}

#[test]
fn fr_bl_02_duplicate_key_is_refused_before_funding() {
    // st02: the second registration of the same key is refused; only offer-a is funded, so no bad money.
    let run = b::run(&load_file("st02-double-sale")).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "before_funding")]
    );
    assert_eq!(counts(&run.report), [(0, 0), (1, 1), (0, 0), (0, 0)]);
    assert_eq!(run.report.money_against_bad_minor, 0);
    assert_eq!(run.report.money_before_detection_minor, 0);
    assert_eq!(run.report.false_positives, 0);
    assert_eq!(run.extras.registry.len(), 1);
}

#[test]
fn fr_bl_02_renumbered_invoice_has_the_same_key() {
    // The supplier's own number is not a key input (FR-INV-04): the renumbered second offer hits the same digest.
    let s = build(
        "b-renumber",
        &[inv(1)],
        &[r#"{ kind: renumber, invoice: inv-1, supplier_number: "S-9" }"#.to_string()],
        &timeline_for(&[
            ("factor-a", "offer-a", "inv-1", 5),
            ("factor-b", "offer-b", "inv-1", 6),
        ]),
    );
    let run = b::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "before_funding")]
    );
    assert_eq!(run.report.money_against_bad_minor, 0);
}

#[test]
fn fr_bl_02_duplicate_check_uses_the_customer_normalization() {
    // inv-2 is the same customer invoice written differently ("inv-0001", "po 1"): the normalization profile
    // maps both references to "0001" and both POs to "PO1", so the digests collide and factor-b's registration is
    // refused. The refused key belongs to the double-sale subject inv-1, so it is no false positive.
    let invoices = [inv(1), inv_with(2, "inv-0001", "po 1")];
    let s = build(
        "b-normalization",
        &invoices,
        &[r#"{ kind: double_sale, invoice: inv-1, factors: [factor-a, factor-b] }"#.to_string()],
        &timeline_for(&[
            ("factor-a", "offer-a", "inv-1", 5),
            ("factor-b", "offer-b", "inv-2", 6),
        ]),
    );
    let run = b::run(&s).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F2", "inv-1", "before_funding")]
    );
    assert_eq!(run.report.false_positives, 0);
    assert_eq!(run.report.money_against_bad_minor, 0);
    assert_eq!(run.extras.registry.len(), 1);
}

#[test]
fn fr_bl_02_amounts_are_not_checked() {
    // st03: the inflated face is not compared with anything; funded as claimed, undetected.
    let run = b::run(&load_file("st03-inflated-invoice")).expect("run");
    assert_eq!(
        run.report.detections,
        vec![detection("F1", "inv-1", "undetected")]
    );
    assert_eq!(run.report.money_against_bad_minor, 120_000);
    assert_eq!(run.report.money_before_detection_minor, 120_000);
    // An advance above the face is not checked either.
    let s = one_invoice_with(
        "b-over",
        &[r#"{ kind: inflate, invoice: inv-1, claimed_minor: "120000" }"#.to_string()],
        120_000,
        130_000,
        &[],
    );
    let run = b::run(&s).expect("run");
    assert_eq!(run.report.detections[0].point, "undetected");
    assert_eq!(run.report.money_against_bad_minor, 130_000);
}

#[test]
fn fr_bl_02_no_reconciliation_means_f3_and_f4_are_missed() {
    for (name, fraud_index, money) in [
        ("w01-f4-divert", 3usize, 80_000i128),
        ("w02-f3-dilute", 2, 80_000),
        ("w03-f4-early-repayment", 3, 80_000),
    ] {
        let run = b::run(&load_file(name)).expect(name);
        let c = counts(&run.report);
        assert_eq!(c[fraud_index], (1, 0), "{name}");
        assert_eq!(run.report.detections[0].point, "undetected", "{name}");
        assert_eq!(run.report.money_against_bad_minor, money, "{name}");
        assert_eq!(run.report.money_before_detection_minor, money, "{name}");
    }
}

#[test]
fn fr_bl_02_missed_fraud_surfaces_after_default() {
    let s = one_invoice_with(
        "b-default",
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
    let run = b::run(&s).expect("run");
    assert_eq!(run.report.detections[0].point, "after_default");
    assert_eq!(counts(&run.report)[0], (1, 1));
}

#[test]
fn fr_bl_02_clean_invoice_offered_twice_is_a_false_positive() {
    // st06: no fraud declared, the second registration of the invoice is refused: an accusation on a clean invoice.
    let run = b::run(&load_file("st06-clean-register-error")).expect("run");
    assert_eq!(run.report.false_positives, 1);
    assert_eq!(run.report.money_against_bad_minor, 0);
    assert!(run.report.detections.is_empty());
}

#[test]
fn fr_bl_02_registry_holds_salted_digests_of_the_invoice_keys() {
    let run = b::run(&one_invoice("b-digest", &[], &[])).expect("run");
    let profiles = factorcheck_normalization_yaml::load_dir(
        &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/normalization"),
    )
    .expect("profiles");
    let profile = profiles.first().expect("retailer-a profile");
    let customer = CustomerId::new(CustomerKind::Ein, "123456789").expect("customer id");
    let key = derive_invoice_key(
        &customer,
        &profile
            .normalize_po(&PoNumber::new("PO-1").expect("po"))
            .expect("norm po"),
        &profile
            .normalize_ref(&CustomerInvoiceRef::new("INV-0001").expect("ref"))
            .expect("norm ref"),
    );
    let mut hasher = Sha256::new();
    hasher.update(run.extras.salt);
    hasher.update(key.as_bytes());
    let want: [u8; 32] = hasher.finalize().into();
    assert_eq!(run.extras.registry, vec![want]);
    // The registry never holds the bare key.
    assert_ne!(run.extras.registry[0], *key.as_bytes());
}

#[test]
fn fr_bl_02_salt_is_per_scenario_and_stable() {
    let one = b::run(&one_invoice("b-salt-1", &[], &[])).expect("run");
    let again = b::run(&one_invoice("b-salt-1", &[], &[])).expect("run");
    let other = b::run(&one_invoice("b-salt-2", &[], &[])).expect("run");
    assert_eq!(one.extras.salt, again.extras.salt);
    assert_ne!(one.extras.salt, other.extras.salt);
    assert_ne!(one.extras.registry, other.extras.registry);
}

// ---- enumeration attack ----------------------------------------------------------------------------------

const SEQ_OFFERS: [(&str, &str, &str, u32); 3] = [
    ("factor-a", "offer-1", "inv-1", 5),
    ("factor-b", "offer-2", "inv-2", 6),
    ("factor-b", "offer-3", "inv-3", 7),
];

// Hand computation: victims are factor-b's two keys (inv-2, inv-3); the attacker's own inv-1 gives it the formats
// "PO-<n>" and "INV-<nnnn>". guesses 10000 means a 100 x 100 grid (10000 digests) which contains (2,2) and
// (3,3): 2 of 2 recovered, 10000 bp.
#[test]
fn fr_bl_02_enumeration_recovers_sequential_references() {
    let e = attack(&[inv(1), inv(2), inv(3)], &SEQ_OFFERS, 10_000);
    assert_eq!(e.attacker, "factor-a");
    assert_eq!(e.guesses, 10_000);
    assert_eq!(e.candidates_tried, 10_000);
    assert_eq!(e.victims, 2);
    assert_eq!(e.recovered, 2);
    assert_eq!(e.success_bp, 10_000);
    assert_eq!(e.learned_by_owner.get("factor-b"), Some(&2));
    assert_eq!(e.learned_by_owner.len(), 1);
}

#[test]
fn fr_bl_02_enumeration_fails_on_non_sequential_references() {
    let invoices = [
        inv(1),
        inv_with(2, "K7Q-X91B", "PO-2"),
        inv_with(3, "ZZ-4410-A", "PO-3"),
    ];
    let e = attack(&invoices, &SEQ_OFFERS, 10_000);
    assert_eq!(e.candidates_tried, 10_000);
    assert_eq!(e.victims, 2);
    assert_eq!(e.recovered, 0);
    assert_eq!(e.success_bp, 0);
    assert!(e.learned_by_owner.is_empty());
}

// Two sequential victims and one random: 2 of 3 recovered, floor(10000 * 2 / 3) = 6666.
#[test]
fn fr_bl_02_enumeration_mixed_book_gives_a_partial_rate() {
    let invoices = [inv(1), inv(2), inv_with(3, "K7Q-X91B", "PO-3"), inv(4)];
    let offers = [
        ("factor-a", "offer-1", "inv-1", 5),
        ("factor-b", "offer-2", "inv-2", 6),
        ("factor-b", "offer-3", "inv-3", 7),
        ("factor-b", "offer-4", "inv-4", 8),
    ];
    let e = attack(&invoices, &offers, 10_000);
    assert_eq!(e.victims, 3);
    assert_eq!(e.recovered, 2);
    assert_eq!(e.success_bp, 6_666);
}

// guesses 4 means a 2 x 2 grid: only (2,2) is inside it, of the two victims. 5000 bp.
#[test]
fn fr_bl_02_enumeration_is_limited_by_the_guess_budget() {
    let invoices = [inv(1), inv(2), inv(3)];
    let e = attack(&invoices, &SEQ_OFFERS, 4);
    assert_eq!(e.candidates_tried, 4);
    assert_eq!(e.recovered, 1);
    assert_eq!(e.success_bp, 5_000);
    // guesses 10 means a 3 x 3 grid (floor sqrt): 9 digests, both victims inside it.
    let e = attack(&invoices, &SEQ_OFFERS, 10);
    assert_eq!(e.candidates_tried, 9);
    assert_eq!(e.recovered, 2);
    assert_eq!(e.success_bp, 10_000);
    // No guesses, no digests, nothing recovered.
    let e = attack(&invoices, &SEQ_OFFERS, 0);
    assert_eq!(e.candidates_tried, 0);
    assert_eq!(e.recovered, 0);
    assert_eq!(e.success_bp, 0);
}

#[test]
fn fr_bl_02_enumeration_uses_the_customer_normalization() {
    // The victim wrote its reference and PO in lower case ("inv-0005", "po-5"); normalization makes them match the
    // attacker's "INV-0005" / "PO-5" candidate.
    let invoices = [inv(1), inv(2), inv_with(5, "inv-0005", "po-5")];
    let offers = [
        ("factor-a", "offer-1", "inv-1", 5),
        ("factor-b", "offer-2", "inv-2", 6),
        ("factor-b", "offer-5", "inv-5", 7),
    ];
    let e = attack(&invoices, &offers, 10_000);
    assert_eq!(e.victims, 2);
    assert_eq!(e.recovered, 2);
}

#[test]
fn fr_bl_02_enumeration_without_other_books_has_no_victims() {
    let e = attack(&[inv(1)], &[("factor-a", "offer-1", "inv-1", 5)], 10_000);
    assert_eq!(e.victims, 0);
    assert_eq!(e.recovered, 0);
    assert_eq!(e.success_bp, 0);
}

#[test]
fn fr_bl_02_a_refused_duplicate_is_not_in_the_registry_to_learn_from() {
    // st02 has no scenario probe: the default attacker is the first factor with 10000 guesses; factor-b's refused
    // duplicate was never registered, so there is nothing to recover.
    let run = b::run(&load_file("st02-double-sale")).expect("run");
    let e = &run.extras.enumeration;
    assert_eq!(e.attacker, "factor-a");
    assert_eq!(e.guesses, 10_000);
    assert_eq!(e.candidates_tried, 10_000);
    assert_eq!(e.victims, 0);
    assert_eq!(e.success_bp, 0);
}

#[test]
fn fr_bl_02_scenario_probe_sets_attacker_and_budget() {
    // w06: factor-a probes with 1100 guesses, a 33 x 33 grid (floor sqrt 1100 = 33), 1089 digests.
    let run = b::run(&load_file("w06-enumeration-probe")).expect("run");
    let e = &run.extras.enumeration;
    assert_eq!(e.attacker, "factor-a");
    assert_eq!(e.guesses, 1_100);
    assert_eq!(e.candidates_tried, 1_089);
}

#[test]
fn fr_bl_02_data_exposed_shows_what_the_attacker_learned() {
    // Attacker factor-a: its own key plus 2 recovered keys; amounts only its own (a hash carries no amount);
    // identities: the one factor whose keys it learned (registry entries are attributed to the registrant).
    // factor-b: own two keys and amounts, learns nothing.
    let invoices = [inv(1), inv(2), inv(3)];
    let mut timeline = timeline_for(&SEQ_OFFERS);
    timeline.push(probe("2026-03-02T12:30:00Z", "factor-a", 10_000));
    let s = build("b-exposed", &invoices, &[], &timeline);
    let run = b::run(&s).expect("run");
    let e = &run.report.data_exposed;
    let t = |p: &str| (e[p].invoice_keys, e[p].amounts, e[p].identities);
    assert_eq!(t("factor-a"), (3, 1, 1));
    assert_eq!(t("factor-b"), (2, 2, 0));
    assert_eq!(t("supplier"), (3, 3, 2));
    assert_eq!(t("operator"), (0, 0, 0));
    assert_eq!(t("log"), (0, 0, 0));
}

#[test]
fn fr_bl_02_runs_on_every_self_test_scenario() {
    for name in SELF_TEST_FILES {
        let run = b::run(&load_file(name)).expect(name);
        assert_eq!(run.report.name, NAME, "{name}");
        assert!(run.extras.enumeration.success_bp <= 10_000, "{name}");
    }
}

/// An attacker holding INV-1101 (factor-a) and a victim at the given ordinal (factor-b), 10000 guesses.
fn neighbour_attack(victim_ordinal: u32) -> b::Enumeration {
    let own = inv_with(1, "INV-1101", "PO-1101");
    let victim = inv_with(
        2,
        &format!("INV-{victim_ordinal}"),
        &format!("PO-{victim_ordinal}"),
    );
    attack(
        &[own, victim],
        &[
            ("factor-a", "offer-a", "inv-1", 5),
            ("factor-b", "offer-b", "inv-2", 6),
        ],
        10_000,
    )
}

#[test]
fn fr_bl_02_attacker_recovers_the_next_invoice_above_the_small_grid() {
    // Ordinals 1101 and above are far beyond sqrt(10000) = 100: a grid anchored at 1 cannot reach them, a
    // competent attacker who learned the format from INV-1101 searches next to it.
    let e = neighbour_attack(1102);
    assert_eq!(e.victims, 1);
    assert_eq!(e.recovered, 1);
    assert!(e.success_bp > 0);
    assert_eq!(e.success_bp, 10_000);
    assert!(e.candidates_tried <= e.guesses);
    assert_eq!(e.learned_by_owner.get("factor-b"), Some(&1));
}

#[test]
fn fr_bl_02_attacker_recovers_a_victim_two_ordinals_away() {
    let e = neighbour_attack(1103);
    assert_eq!(e.recovered, 1);
    assert!(e.success_bp > 0);
    assert!(e.candidates_tried <= e.guesses);
}

#[test]
fn fr_bl_02_runs_on_every_golden_scenario() {
    let files = golden_files();
    assert_eq!(files.len(), 13, "s01 to s13");
    for path in files {
        let s = load_golden(&path);
        let run = b::run(&s).unwrap_or_else(|e| panic!("{}: {e:?}", path.display()));
        let again = b::run(&s).expect("rerun");
        assert_eq!(run, again, "{} is deterministic", path.display());
        let r = &run.report;
        assert_eq!(r.name, NAME);
        for (i, c) in r.frauds.iter().enumerate() {
            assert!(c.detected <= c.injected, "{} F{}", path.display(), i + 1);
        }
        assert!(r.money_against_bad_minor >= 0 && r.money_before_detection_minor >= 0);
        let e = &run.extras.enumeration;
        assert!(e.success_bp <= 10_000, "{}", path.display());
        assert!(e.recovered <= e.victims, "{}", path.display());
        assert!(e.candidates_tried <= e.guesses, "{}", path.display());
        assert_eq!(
            e.learned_by_owner.values().sum::<u64>(),
            e.recovered,
            "{}",
            path.display()
        );
    }
}

#[test]
fn fr_bl_02_s01_enumeration_rate_is_non_zero() {
    // s01: factor-a (the default attacker) holds INV-1101 and INV-1102; factor-b's INV-1103 is the neighbour.
    let path = golden_files().remove(0);
    assert!(path.to_string_lossy().contains("s01-"));
    let run = b::run(&load_golden(&path)).expect("run");
    let e = &run.extras.enumeration;
    assert_eq!(e.victims, 1);
    assert!(e.recovered >= 1);
    assert!(e.success_bp > 0);
}
