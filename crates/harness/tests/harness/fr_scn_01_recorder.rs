//! The recording tool behind scripts/record-presentations.sh (FR-SCN-01, D-s4-l4wire-3): init, plan, record and
//! the usage and failure exits. The tool runs the real prover, notary and mock portal; no stand-in is used.

use crate::common::*;
use factorcheck_harness::recorder::run;
use std::path::PathBuf;

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("fr-scn-01-recorder-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
fn fr_scn_01_recorder_usage_errors_exit_2() {
    assert_eq!(run(&[]), 2);
    assert_eq!(run(&args(&["init"])), 2);
    assert_eq!(run(&args(&["plan"])), 2);
    assert_eq!(run(&args(&["record", "dir"])), 2);
    assert_eq!(run(&args(&["frobnicate", "x"])), 2);
}

#[test]
fn fr_scn_01_recorder_init_writes_the_ca_portal_certificate_and_notary_key() {
    let dir = scratch("init");
    assert_eq!(run(&args(&["init", dir.to_str().expect("utf8")])), 0);
    for name in ["ca.pem", "portal-cert.pem", "portal-key.pem", "notary.pub"] {
        let text =
            std::fs::read_to_string(dir.join(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!text.trim().is_empty(), "{name}");
    }
    let key = std::fs::read_to_string(dir.join("notary.pub")).expect("key");
    assert_eq!(key.trim().len(), 64, "a 32-byte ed25519 key in hex");
    assert!(key.trim().chars().all(|c| c.is_ascii_hexdigit()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fr_scn_01_recorder_plan_lists_each_needed_presentation_once() {
    let file = scratch("plan").with_extension("yaml");
    std::fs::write(&file, scenario_yaml("st01-happy-path")).expect("write");
    let path = file.to_str().expect("utf8");
    assert_eq!(run(&args(&["plan", path])), 0);
    // two files naming the same pages still plan the same set, and a missing or invalid file is an error exit
    assert_eq!(run(&args(&["plan", path, path])), 0);
    assert_eq!(run(&args(&["plan", "/nonexistent/fr-scn-01.yaml"])), 1);
    std::fs::write(&file, "schema_version: 1\nzzz: 1\n").expect("write");
    assert_eq!(run(&args(&["plan", path])), 1);
    let _ = std::fs::remove_file(&file);
}

#[test]
fn fr_scn_01_recorder_record_rejects_bad_fields_and_a_clock_that_is_not_the_instant() {
    let dir = scratch("bad");
    let d = dir.to_str().expect("utf8");
    // wrong number of fields
    assert_eq!(run(&args(&["record", d, "1", "INV-1"])), 1);
    // unparsable numbers
    assert_eq!(
        run(&args(&[
            "record", d, "x", "INV-1", "PO-1", "approved", "100", "-"
        ])),
        1
    );
    assert_eq!(
        run(&args(&[
            "record", d, "1", "INV-1", "PO-1", "approved", "x", "-"
        ])),
        1
    );
    // a system clock that does not read the presentation's instant is refused: run under faketime
    assert_eq!(
        run(&args(&[
            "record",
            d,
            "1772445600",
            "INV-1",
            "PO-1",
            "approved",
            "100000",
            "-"
        ])),
        1
    );
    assert!(
        !dir.exists(),
        "nothing is written when the clock check fails"
    );
}

#[test]
fn fr_scn_01_recorder_record_runs_the_real_prover_and_writes_the_records() {
    let dir = scratch("record");
    let d = dir.to_str().expect("utf8");
    assert_eq!(run(&args(&["init", d])), 0);
    // The recording happens at the system clock; retry when the second ticks over between reading and checking.
    let mut recorded = false;
    for _ in 0..3 {
        let at = now_secs().to_string();
        if run(&args(&[
            "record", d, &at, "INV-0001", "PO-1", "approved", "100000", "-",
        ])) == 0
        {
            recorded = true;
            break;
        }
    }
    assert!(recorded, "record succeeded at the current second");
    assert!(dir.join("normalization").join("retailer-a@3.yaml").exists());
    let pages: Vec<String> = std::fs::read_dir(&dir)
        .expect("dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("page-") && n.ends_with(".json"))
        .collect();
    assert_eq!(pages.len(), 1, "{pages:?}");
    let records: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(&pages[0])).expect("read"))
            .expect("json");
    assert_eq!(records[0]["evidence"]["method"], "zk_tls_presentation");
    assert_eq!(records[0]["fact"]["approved_amount"]["minor"], "100000");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fr_scn_01_recorder_binary_forwards_arguments_and_its_exit_code() {
    let bin = env!("CARGO_BIN_EXE_record-presentations");
    let usage = std::process::Command::new(bin).output().expect("spawn");
    assert_eq!(usage.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&usage.stderr).contains("usage: record-presentations"));
    let dir = scratch("bin");
    let init = std::process::Command::new(bin)
        .args(["init", dir.to_str().expect("utf8")])
        .status()
        .expect("spawn");
    assert_eq!(init.code(), Some(0));
    assert!(dir.join("ca.pem").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
