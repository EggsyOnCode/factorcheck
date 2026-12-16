//! FR-SCN-01 on the real node (D-s4-l4wire-1): the replay sends signed requests over real HTTP to an in-process
//! node, tags come from the real threshold VOPRF operators, zkTLS evidence goes through the real verifier, and
//! `operator_fault`, `probe` and `set_portal_tls` have real effects.

use crate::common::*;
use factorcheck_domain::shared::KeyEpoch;
use factorcheck_harness::{Harness, Scenario};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn replay(name: &str) -> (Harness, Value) {
    replay_yaml(&scenario_yaml(name))
}

fn replay_yaml(yaml: &str) -> (Harness, Value) {
    let scenario = Scenario::from_yaml(yaml).expect("scenario loads");
    let mut harness = Harness::new(&scenario).expect("world builds");
    let report = harness.run().expect("replay succeeds");
    let v = report_value(&report);
    (harness, v)
}

fn count(requests: &[String], method: &str, suffix: &str) -> usize {
    requests
        .iter()
        .filter(|r| r.starts_with(&format!("{method} /v1/")) && r.ends_with(suffix))
        .count()
}

#[test]
fn fr_scn_01_wire_requests_go_over_http_and_name_only_method_and_path() {
    let (harness, _) = replay("st01-happy-path");
    let requests = harness.http_requests();
    assert!(!requests.is_empty(), "the replay sent no HTTP request");
    for r in requests {
        let (method, path) = r.split_once(' ').unwrap_or_else(|| panic!("bad line {r}"));
        assert!(["GET", "POST"].contains(&method), "{r}");
        assert!(path.starts_with("/v1/"), "{r}");
        assert!(!r.contains("127.0.0.1") && !r.contains("localhost"), "{r}");
    }
    assert!(
        requests.iter().any(|r| r == "POST /v1/programs"),
        "{requests:?}"
    );
    assert!(
        requests.iter().any(|r| r == "POST /v1/participants"),
        "{requests:?}"
    );
}

#[test]
fn fr_scn_01_wire_every_use_case_entry_is_one_http_request() {
    let (harness, _) = replay("st02-double-sale");
    let requests = harness.http_requests();
    assert_eq!(count(requests, "POST", "/evidence"), 1, "{requests:?}");
    assert_eq!(count(requests, "POST", "/offers"), 2, "{requests:?}");
    assert_eq!(count(requests, "POST", "/intents"), 2, "{requests:?}");
    assert_eq!(
        count(requests, "POST", "/registrations"),
        2,
        "the rejected second registration is still sent: {requests:?}"
    );
}

#[test]
fn fr_scn_01_wire_receipts_close_and_runs_are_http_requests_too() {
    let (harness, _) = replay("w04-clean-run");
    let requests = harness.http_requests();
    assert_eq!(count(requests, "POST", "/receipts"), 1, "{requests:?}");
    assert_eq!(count(requests, "POST", "/runs"), 1, "{requests:?}");
    let (harness, _) = replay("st04-lifecycle");
    assert_eq!(count(harness.http_requests(), "POST", "/close"), 1);
}

#[test]
fn fr_scn_01_wire_tags_come_from_the_operators_not_the_sha256_stand_in() {
    let (harness, _) = replay("st01-happy-path");
    let tag = harness.tag_of("offer-a").expect("a tag was derived");
    assert_eq!(tag.epoch(), KeyEpoch::new(1));
    let key = harness.invoice_key("inv-1").expect("invoice key");
    let mut stand_in = Sha256::new();
    stand_in.update(b"factorcheck/harness/tag/v1");
    stand_in.update(KeyEpoch::new(1).get().to_be_bytes());
    stand_in.update(key.as_bytes());
    let stand_in: [u8; 32] = stand_in.finalize().into();
    assert_ne!(tag.value(), &stand_in, "D-s4-l4d-3 stand-in is removed");
    assert_ne!(tag.value(), &[0u8; 32]);
}

#[test]
fn fr_scn_01_wire_one_invoice_gives_one_tag_whichever_factor_registers() {
    let (harness, _) = replay("st02-double-sale");
    let a = harness.tag_of("offer-a").expect("tag a");
    let b = harness
        .tag_of("offer-b")
        .expect("tag b, derived before the duplicate was refused");
    assert_eq!(a, b);
    assert!(harness.tag_of("offer-unknown").is_none());
}

#[test]
fn fr_scn_01_wire_different_invoices_give_different_tags() {
    let (harness, _) = replay("st05-bad-money");
    let t1 = harness.tag_of("offer-1").expect("tag 1");
    let t2 = harness.tag_of("offer-2").expect("tag 2");
    let t3 = harness.tag_of("offer-3").expect("tag 3");
    assert!(t1 != t2 && t2 != t3 && t1 != t3);
}

#[test]
fn fr_scn_01_wire_tags_are_equal_across_runs() {
    let (a, _) = replay("st02-double-sale");
    let (b, _) = replay("st02-double-sale");
    assert_eq!(a.tag_of("offer-a"), b.tag_of("offer-a"));
    assert_eq!(a.invoice_key("inv-1"), b.invoice_key("inv-1"));
}

#[test]
fn fr_scn_01_wire_presentations_pass_the_real_verifier() {
    let (harness, _) = replay("st01-happy-path");
    assert!(
        harness.presentations_verified() >= 1,
        "ingest, offer and registration verify the zkTLS evidence of the invoice"
    );
}

#[test]
fn fr_scn_01_wire_tls_13_only_portal_gives_no_presentation_and_unsupported_tls() {
    // FR-ZK-04: ErrUnsupportedTls and the route-required message; nothing is verified, nothing funded.
    let (harness, v) = replay("w08-tls13-only-portal");
    assert_eq!(v["timeline"][0]["outcome"], "error");
    assert_eq!(v["timeline"][0]["code"], "source.unsupported_tls");
    assert_eq!(harness.presentations_verified(), 0);
    assert_eq!(harness.tree_size().get(), 0);
}

#[test]
fn fr_scn_01_wire_set_portal_tls_changes_what_the_next_ingest_sees() {
    let (harness, v) = replay("w07-portal-tls-downgrade");
    assert_eq!(v["timeline"][0]["outcome"], "ok");
    assert_eq!(v["timeline"][1]["action"], "set_portal_tls");
    assert_eq!(v["timeline"][1]["outcome"], "ok");
    assert_eq!(v["timeline"][2]["outcome"], "error");
    assert_eq!(v["timeline"][2]["code"], "source.unsupported_tls");
    assert!(
        harness.presentations_verified() >= 1,
        "the first ingest was real"
    );
}

#[test]
fn fr_scn_01_wire_stale_evidence_is_refused_through_the_injected_clock() {
    // Scenario 13: the portal proof was made on 2 March and the offer arrives on 4 March. The real node's
    // verifier measures freshness from the proof's own session time against the injected clock and refuses the
    // offer at submit_offer with verify.session_stale; nothing is relaxed. The later register then has no offer
    // to register, so activation never happens.
    let (harness, v) = replay("w09-stale-evidence");
    let entries = v["timeline"].as_array().expect("timeline");
    let offer = entries
        .iter()
        .find(|e| e["action"] == "submit_offer")
        .expect("submit_offer entry");
    assert_eq!(offer["outcome"], "error", "{offer}");
    assert_eq!(offer["code"], "verify.session_stale", "{offer}");
    assert_eq!(harness.tree_size().get(), 0, "activation refused");
}

#[test]
fn fr_scn_01_wire_fresh_evidence_within_24_hours_activates() {
    let (harness, v) = replay("st01-happy-path");
    assert_eq!(v["timeline"][2]["outcome"], "ok");
    assert_eq!(harness.tree_size().get(), 1);
}

#[test]
fn fr_scn_01_wire_equivocating_operator_is_discarded_and_the_tag_is_unchanged() {
    let faulty = scenario_yaml("w05-equivocating-operator");
    let honest: String = faulty
        .lines()
        .filter(|l| !l.contains("operator_fault"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (with_fault, v) = replay_yaml(&faulty);
    let (without, _) = replay_yaml(&honest);
    // I5: the DLEQ check fails for operator 2, its evaluation is discarded, two honest operators suffice.
    let events = with_fault.operator_events();
    assert!(
        events
            .iter()
            .any(|e| e.contains("operator-2") && e.contains("discarded")),
        "{events:?}"
    );
    assert!(without.operator_events().is_empty());
    assert_eq!(v["timeline"][3]["outcome"], "ok");
    assert_eq!(with_fault.tag_of("offer-a"), without.tag_of("offer-a"));
    assert!(with_fault.tag_of("offer-a").is_some());
    assert_eq!(with_fault.tree_size().get(), 1);
}

#[test]
fn fr_scn_01_wire_probe_exhausts_the_quota_and_writes_nothing() {
    // Scenario 11: 1 100 guessed references against 1 000 evaluations per hour (FR-REG-06). No other factor
    // registered anything here, so there is nothing to learn; recovery is measured in the l6d probe tests.
    let (harness, v) = replay("w06-enumeration-probe");
    let results = harness.probe_results();
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0].factor, "factor-a");
    assert_eq!(results[0].attempted, 1100);
    assert!(results[0].evaluated > 0, "{results:?}");
    assert!(results[0].evaluated <= 1000, "{results:?}");
    assert!(results[0].evaluated < results[0].attempted, "{results:?}");
    let d = strategy(&v, "D_factorcheck");
    for field in ["invoice_keys", "amounts", "identities"] {
        assert_eq!(d["data_exposed"]["operator"][field], 0, "{field}");
        assert_eq!(d["data_exposed"]["log"][field], 0, "{field}");
    }
    for fraud in ["F1", "F2", "F3", "F4"] {
        assert_eq!(d["frauds"][fraud]["injected"], 0, "a probe is not a fraud");
    }
}

#[test]
fn fr_scn_01_wire_schedule_run_is_marked_simulated() {
    let (_, v) = replay("w04-clean-run");
    let rows = v["timeline"].as_array().expect("timeline");
    let run = rows
        .iter()
        .find(|r| r["action"] == "schedule_run")
        .expect("run entry");
    assert_eq!(run["outcome"], "ok");
    assert_eq!(run["simulated"], true, "D-19");
    for row in rows.iter().filter(|r| r["action"] != "schedule_run") {
        assert!(row.get("simulated").is_none(), "{row}");
    }
}

#[test]
fn fr_scn_01_wire_all_wire_fixtures_load() {
    for name in [
        "w01-f4-divert",
        "w02-f3-dilute",
        "w03-f4-early-repayment",
        "w04-clean-run",
        "w05-equivocating-operator",
        "w06-enumeration-probe",
        "w07-portal-tls-downgrade",
        "w08-tls13-only-portal",
        "w09-stale-evidence",
    ] {
        Scenario::from_yaml(&scenario_yaml(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
