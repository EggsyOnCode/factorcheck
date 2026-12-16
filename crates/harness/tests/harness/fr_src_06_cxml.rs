//! L4cxml in the scenario harness (FR-SRC-06, FR-SRC-04, FR-REC-07, FR-SCN-01; D-47, D-s4-l4cxml-10): the harness
//! ingests `source: cxml` with a RECORDED presentation made at the scenario instant (real prover, real notary,
//! the mock cXML network over TLS 1.2, `scripts/record-presentations.sh` under faketime), so the node's real
//! verifier checks it against the injected clock and the evidence is grade A. Replay needs no prover.
//!
//! Expected behaviour:
//! - `record-presentations plan <scenario>...` prints, besides the six-field portal lines (unchanged), one line per
//!   cXML page: `cxml<TAB>at<TAB>ref<TAB>po<TAB>status<TAB>amount<TAB>paid` (seven fields, the first being the
//!   word `cxml`), and the script dispatches on it.
//! - `record-presentations record-cxml <dir> <at> <ref> <po> <status> <amount_minor> <paid_date|->` is `record`
//!   for a cXML network: it needs the system clock to read `at`, runs the real prover against the mock network
//!   serving the page `/documents/<ref>.xml`, and writes `page-<hash>.json`, the `SourceRecord`s of the page:
//!   an Invoice fact (original amount = `amount`, approved amount = `amount` when the status is approved) and,
//!   when the status is approved, paid or rejected, a Status fact; `CustomerNetwork`, `zk_tls_presentation`,
//!   `paid_status_reported` false.
//! - A cXML page never carries a Paid status (the network does not report it, D-47): the page of an invoice the
//!   customer has paid still shows `approved`, so a reconciliation sees an Unknown payment state.

use crate::common::*;
use factorcheck_harness::recorder::run;
use factorcheck_harness::{run_yaml, Harness, Scenario};
use serde_json::Value;
use std::path::PathBuf;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fr-src-06-cxml-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn replay(name: &str) -> (Harness, factorcheck_harness::Report) {
    let scenario = Scenario::from_yaml(&scenario_yaml(name)).expect("loads");
    let mut harness = Harness::new(&scenario).expect("world builds");
    let report = harness.run().expect("replay succeeds");
    (harness, report)
}

fn plan_lines(scenario: &str) -> Vec<String> {
    let file = scratch(&format!("plan-{scenario}")).with_extension("yaml");
    std::fs::write(&file, scenario_yaml(scenario)).expect("write");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_record-presentations"))
        .args(["plan", file.to_str().expect("utf8")])
        .output()
        .expect("spawn");
    let _ = std::fs::remove_file(&file);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8")
        .lines()
        .map(str::to_string)
        .collect()
}

// ---- the recorder --------------------------------------------------------------------------------------------

#[test]
fn fr_src_06_cxml_plan_lists_cxml_pages_with_their_own_marker_and_leaves_portal_lines_alone() {
    let cxml = plan_lines("st07-cxml-grade-a");
    assert!(!cxml.is_empty(), "the cXML ingest needs a recording");
    for line in &cxml {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields.len(), 7, "{line:?}");
        assert_eq!(fields[0], "cxml", "{line:?}");
        assert_eq!(fields[2], "INV-0001");
        assert_eq!(fields[3], "PO-1");
        assert_eq!(fields[4], "approved");
        assert_eq!(fields[5], "100000");
        assert_eq!(fields[6], "-");
    }
    let portal = plan_lines("st01-happy-path");
    assert!(!portal.is_empty());
    for line in &portal {
        assert_eq!(
            line.split('\t').count(),
            6,
            "portal lines keep their shape: {line:?}"
        );
        assert!(!line.starts_with("cxml"));
    }
}

#[test]
fn fr_src_06_cxml_plan_never_asks_for_a_paid_page_from_a_network_that_does_not_report_paid() {
    let lines = plan_lines("st08-cxml-never-paid");
    assert!(
        lines.len() >= 2,
        "the page at 10:00 and the page at 12 March: {lines:?}"
    );
    for line in &lines {
        let fields: Vec<&str> = line.split('\t').collect();
        assert_eq!(fields[0], "cxml");
        assert_ne!(fields[4], "paid", "{line:?}");
        assert_eq!(fields[6], "-", "{line:?}");
    }
}

#[test]
fn fr_src_06_cxml_record_cxml_runs_the_real_prover_and_writes_the_records() {
    let dir = scratch("record");
    let d = dir.to_str().expect("utf8");
    assert_eq!(run(&args(&["init", d])), 0);
    let mut recorded = false;
    for _ in 0..3 {
        let at = now_secs().to_string();
        if run(&args(&[
            "record-cxml",
            d,
            &at,
            "INV-0001",
            "PO-1",
            "approved",
            "100000",
            "-",
        ])) == 0
        {
            recorded = true;
            break;
        }
    }
    assert!(recorded, "record-cxml succeeded at the current second");
    assert!(dir.join("normalization").join("retailer-a@3.yaml").exists());
    let pages: Vec<String> = std::fs::read_dir(&dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("page-") && n.ends_with(".json"))
        .collect();
    assert_eq!(pages.len(), 1, "{pages:?}");
    let records: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(&pages[0])).expect("read"))
            .expect("json");
    let records = records.as_array().expect("array");
    assert_eq!(records.len(), 2, "an invoice fact and a status fact");
    for r in records {
        assert_eq!(r["evidence"]["method"], "zk_tls_presentation");
        assert_eq!(r["evidence"]["source_type"], "customer_network");
        assert_eq!(r["evidence"]["paid_status_reported"], false);
    }
    assert_eq!(records[0]["fact"]["original_amount"]["minor"], "100000");
    assert_eq!(records[0]["fact"]["approved_amount"]["minor"], "100000");
    let raw = std::fs::read_to_string(dir.join(&pages[0])).expect("read");
    for secret in ["Bearer", "SharedSecret", "Authorization"] {
        assert!(!raw.contains(secret), "{secret} in a recorded page");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fr_src_06_cxml_record_cxml_rejects_bad_fields_and_a_clock_that_is_not_the_instant() {
    let dir = scratch("bad");
    let d = dir.to_str().expect("utf8");
    assert_eq!(run(&args(&["record-cxml", d, "1", "INV-1"])), 1);
    assert_eq!(
        run(&args(&[
            "record-cxml",
            d,
            "x",
            "INV-1",
            "PO-1",
            "approved",
            "100",
            "-"
        ])),
        1
    );
    assert_eq!(
        run(&args(&[
            "record-cxml",
            d,
            "1772445600",
            "INV-1",
            "PO-1",
            "approved",
            "100000",
            "-"
        ])),
        1,
        "a system clock that does not read the instant is refused: run under faketime"
    );
    assert!(
        !dir.exists(),
        "nothing is written when the clock check fails"
    );
}

// ---- replay ---------------------------------------------------------------------------------------------------

#[test]
fn fr_src_06_cxml_a_cxml_ingest_with_a_recorded_presentation_is_grade_a_and_reaches_registration() {
    // st07: the same flow as st01 with the customer reached through the cXML network. The program asks for grade A
    // and the node's real verifier checks the recorded presentation against the injected clock.
    let (harness, report) = replay("st07-cxml-grade-a");
    assert_eq!(report.scenario_id(), "st07-cxml-grade-a");
    assert!(
        harness.presentations_verified() >= 1,
        "the cXML presentation passed the real verifier"
    );
    assert!(harness.purchase_id("offer-a").is_some());
    assert_eq!(
        harness.tree_size().get(),
        1,
        "an active purchase: the log grew by one leaf"
    );
    let v = report_value(&report);
    for entry in v["timeline"].as_array().expect("timeline") {
        assert_eq!(entry["outcome"], "ok", "{entry}");
    }
}

#[test]
fn fr_src_04_cxml_golden_9_a_network_that_never_reports_paid_gives_unknown_not_a_break() {
    let report = run_yaml(&scenario_yaml("st08-cxml-never-paid")).expect("replay");
    let v = report_value(&report);
    let d = strategy(&v, "D_factorcheck");
    let kinds: Vec<String> = d["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .map(|a| a["kind"].as_str().expect("kind").to_string())
        .collect();
    assert!(
        kinds.iter().any(|k| k == "remittance_unknown"),
        "Unknown is reported: {kinds:?}"
    );
    assert!(
        kinds.iter().all(|k| k != "remittance_break_detected"),
        "never a false break: {kinds:?}"
    );
    assert_eq!(
        d["frauds"]["F4"]["detected"], 0,
        "the diversion is invisible to a source that does not report payment, and the report says so"
    );
}

// ---- the recorded portal amounts ------------------------------------------------------------------------------

#[test]
fn fr_scn_01_recorded_faces_are_at_least_five_distinct_amounts_and_each_replays() {
    let mut faces = RECORDED_FACES.to_vec();
    faces.sort_unstable();
    faces.dedup();
    assert!(faces.len() >= 5, "{faces:?}");
    for face in faces {
        let report = run_yaml(&generated_yaml("faces-replay", face, 1, 1))
            .unwrap_or_else(|e| panic!("face {face}: {e:?}"));
        let v = report_value(&report);
        for entry in v["timeline"].as_array().expect("timeline") {
            assert_eq!(entry["outcome"], "ok", "face {face}: {entry}");
        }
    }
}
