//! Helpers of the golden scenarios of SRS 9.4 (S01 to S13): the scenario YAML and the golden JSON report live
//! under `testdata/scenarios`, the replay is the real node over HTTP (FR-SCN-01).

use crate::common::*;
use factorcheck_harness::{Harness, Report, Scenario};
use serde_json::Value;
use std::path::PathBuf;

/// The regeneration switch. Goldens are rewritten only when this variable is `1`, which only
/// `scripts/regenerate-goldens.sh --confirm` sets.
pub const UPDATE_ENV: &str = "FACTORCHECK_UPDATE_GOLDEN";

pub fn scenarios_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/scenarios")
}

pub fn golden_yaml(id: &str) -> String {
    let path = scenarios_dir().join(format!("{id}.yaml"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn golden_path(id: &str) -> PathBuf {
    scenarios_dir()
        .join("golden")
        .join(format!("{id}.report.json"))
}

/// One replay on the real node: the harness (for its direct accessors), the report and its JSON value.
pub fn replay_golden(id: &str) -> (Harness, Report, Value) {
    replay_text(&golden_yaml(id))
}

pub fn replay_text(yaml: &str) -> (Harness, Report, Value) {
    let scenario = Scenario::from_yaml(yaml).unwrap_or_else(|e| panic!("scenario loads: {e:?}"));
    let mut harness = Harness::new(&scenario).unwrap_or_else(|e| panic!("world builds: {e:?}"));
    let report = harness
        .run()
        .unwrap_or_else(|e| panic!("replay succeeds (every expect of the scenario holds): {e:?}"));
    let value = report_value(&report);
    (harness, report, value)
}

/// Runs the scenario twice and asserts the two reports are byte-identical and equal to the golden file
/// (FR-SCN-04). With `FACTORCHECK_UPDATE_GOLDEN=1` the golden is rewritten instead (explicit request only).
pub fn assert_golden_and_determinism(id: &str) {
    let yaml = golden_yaml(id);
    let first = replay_text(&yaml).1;
    let second = replay_text(&yaml).1;
    assert_eq!(
        first.to_json().as_bytes(),
        second.to_json().as_bytes(),
        "{id}: two runs differ"
    );
    assert_eq!(
        first.to_markdown().as_bytes(),
        second.to_markdown().as_bytes(),
        "{id}: two markdown renderings differ"
    );
    compare_with_golden(id, &first.to_json());
}

/// Compares a report JSON with the golden file of `id`, or rewrites the file when `FACTORCHECK_UPDATE_GOLDEN=1`
/// (explicit request only).
pub fn compare_with_golden(id: &str, json: &str) {
    let path = golden_path(id);
    if std::env::var(UPDATE_ENV).as_deref() == Ok("1") {
        std::fs::create_dir_all(path.parent().expect("golden dir")).expect("golden dir");
        std::fs::write(&path, json).expect("write golden");
        return;
    }
    let golden =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        json,
        golden,
        "{id}: the report differs from {}",
        path.display()
    );
}

pub fn rows(v: &Value) -> &Vec<Value> {
    v["timeline"].as_array().expect("timeline")
}

pub fn row(v: &Value, index: usize) -> &Value {
    &rows(v)[index]
}

/// `(recipient, kind)` of every alert of the FactorCheck strategy, in report order.
pub fn alerts(v: &Value) -> Vec<(String, String)> {
    strategy(v, "D_factorcheck")["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .map(|a| {
            (
                a["recipient"].as_str().expect("recipient").to_string(),
                a["kind"].as_str().expect("kind").to_string(),
            )
        })
        .collect()
}

pub fn has_alert(v: &Value, recipient: &str, kind: &str) -> bool {
    alerts(v).contains(&(recipient.to_string(), kind.to_string()))
}

pub fn d(v: &Value) -> &Value {
    strategy(v, "D_factorcheck")
}

/// The detections of the FactorCheck strategy as `(fraud, subject, point)`.
pub fn detections(v: &Value) -> Vec<(String, String, String)> {
    d(v)["detections"]
        .as_array()
        .expect("detections")
        .iter()
        .map(|x| {
            (
                x["fraud"].as_str().expect("fraud").to_string(),
                x["subject"].as_str().expect("subject").to_string(),
                x["point"].as_str().expect("point").to_string(),
            )
        })
        .collect()
}

pub fn no_frauds(v: &Value) {
    for f in ["F1", "F2", "F3", "F4"] {
        assert_eq!(d(v)["frauds"][f]["injected"], 0, "{f} injected");
        assert_eq!(d(v)["frauds"][f]["detected"], 0, "{f} detected");
    }
}

/// Seconds of an instant `2026-03-DDTHH:MM:SSZ` since the start of March 2026 (all golden scenarios are in
/// March 2026).
pub fn march_secs(at: &str) -> i64 {
    let day: i64 = at[8..10].parse().expect("day");
    let h: i64 = at[11..13].parse().expect("hour");
    let m: i64 = at[14..16].parse().expect("minute");
    let s: i64 = at[17..19].parse().expect("second");
    ((day * 24 + h) * 60 + m) * 60 + s
}

/// `at` of the timeline entry whose `id` is `entry`.
pub fn at_of(id: &str, entry: &str) -> String {
    let v = yaml_to_json(&golden_yaml(id));
    v["timeline"]
        .as_array()
        .expect("timeline")
        .iter()
        .find(|e| e["id"] == entry)
        .unwrap_or_else(|| panic!("{id}: no entry {entry}"))["at"]
        .as_str()
        .expect("at")
        .to_string()
}
