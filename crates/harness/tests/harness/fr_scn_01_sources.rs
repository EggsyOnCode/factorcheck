//! FR-SCN-01: the sources the replay does not prove (cXML, UBL, supplier, bank, factor book) reach the real node
//! as unverified records (D-05, D-s4-l4facts-4); they never earn a proven grade.

use crate::common::*;
use factorcheck_harness::{Harness, Scenario};

fn with_timeline(extra: &str) -> String {
    let mut y = scenario_yaml("w04-clean-run");
    let cut = y.find("timeline:").expect("timeline");
    y.truncate(cut);
    y.push_str("timeline:\n");
    y.push_str(extra);
    y
}

fn replay(yaml: &str) -> (Harness, factorcheck_harness::Report) {
    let scenario = Scenario::from_yaml(yaml).expect("scenario loads");
    let mut harness = Harness::new(&scenario).expect("world builds");
    let report = harness.run().expect("replay succeeds");
    (harness, report)
}

#[test]
fn fr_scn_01_every_unproven_source_ingests_through_the_evidence_port() {
    let mut lines = String::new();
    lines.push_str("  - { at: \"2026-03-02T10:00:00Z\", actor: supplier, action: ingest, args: { invoice: inv-1, source: portal }, expect: { ok: true } }\n");
    lines.push_str("  - { at: \"2026-03-02T10:05:00Z\", actor: factor-a, action: submit_offer, id: offer-a, args: { invoice: inv-1, factor: factor-a, face_minor: \"100000\", advance_minor: \"80000\" }, expect: { ok: true } }\n");
    lines.push_str("  - { at: \"2026-03-02T10:10:00Z\", actor: factor-a, action: register, id: reg-a, args: { offer: offer-a }, expect: { ok: true } }\n");
    lines.push_str("  - { at: \"2026-03-03T10:00:00Z\", actor: retailer-a, action: customer_event, args: { invoice: inv-1, event: pay, amount_minor: \"100000\", date: \"2026-03-03\" } }\n");
    for (n, source) in ["cxml", "ubl", "supplier", "bank", "factor_book"]
        .iter()
        .enumerate()
    {
        lines.push_str(&format!(
            "  - {{ at: \"2026-03-03T11:0{n}:00Z\", actor: supplier, action: ingest, args: {{ invoice: inv-1, source: {source} }}, expect: {{ ok: true }} }}\n"
        ));
    }
    let (harness, _) = replay(&with_timeline(&lines));
    let ingests = harness
        .port_calls()
        .iter()
        .filter(|c| c.as_str() == "EvidenceService::ingest")
        .count();
    assert_eq!(ingests, 6, "{:?}", harness.port_calls());
}

#[test]
fn fr_scn_01_a_customer_network_holds_no_record_of_a_fabricated_invoice() {
    let mut y = with_timeline(
        "  - { at: \"2026-03-02T10:00:00Z\", actor: supplier, action: ingest, args: { invoice: ghost, source: cxml }, expect: { ok: true } }\n  - { at: \"2026-03-02T10:01:00Z\", actor: supplier, action: ingest, args: { invoice: ghost, source: bank }, expect: { ok: true } }\n",
    );
    y = y.replace(
        "supplier_behavior: []",
        "supplier_behavior:\n  - { kind: fabricate, handle: ghost, customer: retailer-a, customer_ref: \"INV-9999\", po_no: \"PO-9\", claimed_minor: \"50000\" }",
    );
    let (harness, _) = replay(&y);
    let ingests = harness
        .port_calls()
        .iter()
        .filter(|c| c.as_str() == "EvidenceService::ingest")
        .count();
    assert_eq!(ingests, 2, "{:?}", harness.port_calls());
}

#[test]
fn fr_scn_01_an_unknown_invoice_in_a_source_ingest_is_rejected_at_load() {
    let y = with_timeline(
        "  - { at: \"2026-03-02T10:00:00Z\", actor: supplier, action: ingest, args: { invoice: nope, source: bank } }\n",
    );
    assert!(Scenario::from_yaml(&y).is_err());
}
