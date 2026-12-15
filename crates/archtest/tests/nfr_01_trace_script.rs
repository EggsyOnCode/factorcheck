//! NFR-01 meta check and the `make trace` gate (plan: Make targets, S0a; M0 exit).
//!
//! Expected deliverable: `scripts/trace.sh` (bash, no dependencies beyond coreutils/awk/grep/sed).
//!   scripts/trace.sh --srs FILE --tests FILE --deferred FILE [--ignored FILE] [--report-only]
//!   --tests:    one test per line, either `name`, `path::to::name`, or cargo's `path::to::name: test`.
//!   --ignored:  same format, the tests that carry #[ignore] (from `cargo test -- --list --ignored`).
//!   --deferred: YAML, PROVISIONAL schema (D-32):
//!                 deferred:
//!                   - id: FR-ENC-01
//!                     reason: "..."
//!                     target_stage: 7
//! ID extraction from the SRS (defining positions only, prose mentions do not create IDs):
//!   * table rows whose first cell is `FR-<AREA>-<NN>`; table rows whose first cell is `NFR-<NN>`;
//!   * bullets `- I<n>.` (invariants, I1..I11);
//!   * numbered items `<n>. ` inside the section headed `### 9.4 Golden scenarios` (until the next heading);
//!     scenario n becomes ID `S<NN>` (zero padded to 2).
//!
//! A test covers an ID when its last `::` segment starts with the ID lowercased, `-` -> `_`, plus `_`
//! (FR-INV-02 -> `fr_inv_02_`, I1 -> `i1_` (so `i10_x` does NOT cover I1), S01 -> `s01_`, NFR-13 -> `nfr_13_`).
//!
//! Output, one line per ID in SRS order, then the summary:
//! ```text
//!   COVERED <ID> <first covering test, last segment, sorted>
//!   DEFERRED <ID> target_stage=<N>
//!   MISSING <ID>
//!   IGNORED-UNLISTED <test>          (an ignored test whose leading ID is not deferred)
//!   UNKNOWN-DEFERRED <ID>            (deferred entry naming an ID absent from the SRS)
//!   MALFORMED-DEFERRED <ID> <field>  (entry lacks reason or target_stage)
//!   SUMMARY covered=<a> deferred=<b> missing=<c> ignored_unlisted=<d>
//! ```
//! Exit: 0 iff missing=0, ignored_unlisted=0 and no UNKNOWN/MALFORMED. With --report-only, missing alone does
//! not fail (Stage 0 reports only); ignored_unlisted, UNKNOWN-DEFERRED and MALFORMED-DEFERRED always fail.
//! Makefile: `make trace` calls the script with --report-only (Stage 0), `make trace-strict` without it; the
//! script is fed by `cargo test --workspace -- --list` and `... --list --ignored`.
mod common;
use common::*;
use std::fs;
use std::path::PathBuf;

const SRS: &str = "\
# Fixture SRS

## 3.5 Invariants

- I1. Customer anchoring: a thing.
- I2. Funding gate: another thing.

## 4. Functional

| ID | Requirement |
| --- | --- |
| FR-INV-01 | Must do a thing, see also FR-INV-09 in prose. |
| FR-INV-02 | Must do another thing. |
| FR-ZK-06 | Interactive mode. |

## 8. NFR

| ID | Category | Requirement |
| --- | --- | --- |
| NFR-01 | Correctness | Props. |
| NFR-02 | Determinism | Same output. |

### 9.4 Golden scenarios

1. Clean program: nothing wrong.
2. Inflated invoice: rejected.

## 10. Later

1. This numbered item is not a scenario.
";

const DEFERRED_OK: &str = "\
deferred:
  - id: FR-ZK-06
    reason: \"interactive zkTLS deferred (D-16)\"
    target_stage: 6
";

struct Case {
    dir: PathBuf,
}
impl Case {
    fn new(tag: &str, tests: &str, deferred: &str, ignored: Option<&str>) -> Case {
        let dir = scratch_dir(&format!("trace-{tag}"));
        fs::write(dir.join("srs.md"), SRS).unwrap();
        fs::write(dir.join("tests.txt"), tests).unwrap();
        fs::write(dir.join("deferred.yaml"), deferred).unwrap();
        if let Some(i) = ignored {
            fs::write(dir.join("ignored.txt"), i).unwrap();
        }
        Case { dir }
    }
    fn run(&self, extra: &[&str]) -> (bool, String) {
        let d = |f: &str| self.dir.join(f).to_string_lossy().into_owned();
        let mut args = vec![
            "scripts/trace.sh".to_string(),
            "--srs".into(),
            d("srs.md"),
            "--tests".into(),
            d("tests.txt"),
            "--deferred".into(),
            d("deferred.yaml"),
        ];
        if self.dir.join("ignored.txt").exists() {
            args.push("--ignored".into());
            args.push(d("ignored.txt"));
        }
        args.extend(extra.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        run("bash", &refs)
    }
}

const SOME_TESTS: &str = "\
tests::fr_inv_01_accepts_valid_input: test
i1_anchoring_property
crate::module::s01_clean_program_has_no_alerts
nfr_01_invariants_have_proptests: test
i10_decoy_does_not_cover_i1_or_i2
";

#[test]
fn nfr_01_trace_reports_covered_missing_and_deferred_and_fails_on_missing() {
    let c = Case::new("mixed", SOME_TESTS, DEFERRED_OK, None);
    let (ok, out) = c.run(&[]);
    assert!(!ok, "missing IDs must fail the gate:\n{out}");
    for line in [
        "COVERED FR-INV-01 fr_inv_01_accepts_valid_input",
        "COVERED I1 i1_anchoring_property",
        "COVERED S01 s01_clean_program_has_no_alerts",
        "COVERED NFR-01 nfr_01_invariants_have_proptests",
        "DEFERRED FR-ZK-06 target_stage=6",
        "MISSING FR-INV-02",
        "MISSING I2",
        "MISSING NFR-02",
        "MISSING S02",
        "SUMMARY covered=4 deferred=1 missing=4 ignored_unlisted=0",
    ] {
        assert!(
            out.lines().any(|l| l.trim() == line),
            "expected line `{line}` in:\n{out}"
        );
    }
    assert!(
        !out.contains("FR-INV-09"),
        "prose mention must not create an ID:\n{out}"
    );
    assert!(
        !out.lines().any(|l| l.contains("S03")),
        "item outside 9.4 must not be a scenario:\n{out}"
    );
}

#[test]
fn nfr_01_trace_exit_zero_when_everything_is_covered_or_deferred() {
    let all = "\
fr_inv_01_a
fr_inv_02_b
i1_c
i2_d
nfr_01_e
nfr_02_f
s01_g
s02_h
";
    let (ok, out) = Case::new("all", all, DEFERRED_OK, None).run(&[]);
    assert!(ok, "{out}");
    assert!(
        out.contains("SUMMARY covered=8 deferred=1 missing=0 ignored_unlisted=0"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_decoy_prefix_does_not_cover() {
    let (_, out) = Case::new(
        "decoy",
        "i10_decoy\nfr_inv_011_decoy\nfr_inv_01\n",
        DEFERRED_OK,
        None,
    )
    .run(&[]);
    assert!(out.lines().any(|l| l.trim() == "MISSING I1"), "{out}");
    assert!(
        out.lines().any(|l| l.trim() == "MISSING FR-INV-01"),
        "name without trailing `_` suffix must not cover:\n{out}"
    );
}

#[test]
fn nfr_01_trace_report_only_reports_missing_but_exits_zero() {
    let c = Case::new("report", SOME_TESTS, DEFERRED_OK, None);
    let (ok, out) = c.run(&["--report-only"]);
    assert!(ok, "{out}");
    assert!(
        out.lines().any(|l| l.trim() == "MISSING FR-INV-02"),
        "{out}"
    );
    assert!(
        out.contains("SUMMARY covered=4 deferred=1 missing=4 ignored_unlisted=0"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_ignored_test_not_listed_as_deferred_fails() {
    let all = "fr_inv_01_a\nfr_inv_02_b\ni1_c\ni2_d\nnfr_01_e\nnfr_02_f\ns01_g\ns02_h\n";
    let c = Case::new("ign-bad", all, DEFERRED_OK, Some("nfr_01_e: test\n"));
    let (ok, out) = c.run(&[]);
    assert!(!ok, "{out}");
    assert!(
        out.lines().any(|l| l.trim() == "IGNORED-UNLISTED nfr_01_e"),
        "{out}"
    );
    // report-only does not excuse an unlisted ignore
    let (ok2, out2) = c.run(&["--report-only"]);
    assert!(!ok2, "{out2}");
}

#[test]
fn nfr_01_trace_ignored_test_whose_id_is_deferred_passes() {
    let all = "fr_inv_01_a\nfr_inv_02_b\ni1_c\ni2_d\nnfr_01_e\nnfr_02_f\ns01_g\ns02_h\nfr_zk_06_interactive_mode\n";
    let (ok, out) = Case::new(
        "ign-ok",
        all,
        DEFERRED_OK,
        Some("fr_zk_06_interactive_mode\n"),
    )
    .run(&[]);
    assert!(ok, "{out}");
    assert!(out.contains("ignored_unlisted=0"), "{out}");
}

#[test]
fn nfr_01_trace_deferred_entry_without_reason_or_stage_is_malformed() {
    let no_reason = "deferred:\n  - id: FR-ZK-06\n    target_stage: 6\n";
    let (ok, out) = Case::new("mal1", "", no_reason, None).run(&["--report-only"]);
    assert!(!ok, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == "MALFORMED-DEFERRED FR-ZK-06 reason"),
        "{out}"
    );
    let no_stage = "deferred:\n  - id: FR-ZK-06\n    reason: \"x\"\n";
    let (ok, out) = Case::new("mal2", "", no_stage, None).run(&["--report-only"]);
    assert!(!ok, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == "MALFORMED-DEFERRED FR-ZK-06 target_stage"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_deferred_entry_for_unknown_id_fails() {
    let d = "deferred:\n  - id: FR-XX-99\n    reason: \"x\"\n    target_stage: 7\n";
    let (ok, out) = Case::new("unk", "", d, None).run(&["--report-only"]);
    assert!(!ok, "{out}");
    assert!(
        out.lines().any(|l| l.trim() == "UNKNOWN-DEFERRED FR-XX-99"),
        "{out}"
    );
}

// ---- the real SRS: ID extraction is complete (74 FR + 15 NFR + 11 invariants + 13 scenarios = 113) --------

#[test]
fn nfr_01_trace_real_srs_has_113_ids_and_plan_deferrals_with_empty_test_list() {
    let dir = scratch_dir("trace-real");
    fs::write(dir.join("tests.txt"), "").unwrap();
    let root = workspace_root();
    let (ok, out) = run(
        "bash",
        &[
            "scripts/trace.sh",
            "--srs",
            root.join("docs/srs.md").to_str().unwrap(),
            "--tests",
            dir.join("tests.txt").to_str().unwrap(),
            "--deferred",
            root.join("docs/trace-deferred.yaml").to_str().unwrap(),
            "--report-only",
        ],
    );
    assert!(ok, "{out}");
    assert!(
        out.contains("SUMMARY covered=0 deferred=7 missing=106 ignored_unlisted=0"),
        "{out}"
    );
    for id in [
        "FR-ENC-01",
        "FR-ENC-02",
        "FR-ENC-03",
        "NFR-10",
        "FR-ZK-06",
        "FR-REC-02",
        "S06",
    ] {
        assert!(
            out.lines()
                .any(|l| l.starts_with(&format!("DEFERRED {id} target_stage="))),
            "{id} not deferred:\n{out}"
        );
    }
    // NFR-01 meta check: every invariant is an ID the report tracks
    for i in 1..=11 {
        let want = format!("MISSING I{i}");
        assert!(
            out.lines().any(|l| l.trim() == want),
            "{want} absent:\n{out}"
        );
    }
}

// ---- Makefile wiring ---------------------------------------------------------------------------

#[test]
fn nfr_01_make_trace_is_report_only_and_trace_strict_is_not() {
    let (ok, out) = run("make", &["-n", "trace"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("scripts/trace.sh") && out.contains("--report-only"),
        "{out}"
    );
    let (ok, out) = run("make", &["-n", "trace-strict"]);
    assert!(ok, "{out}");
    assert!(
        out.contains("scripts/trace.sh") && !out.contains("--report-only"),
        "{out}"
    );
}

// ---- Solidity test names (D-50 lane: FR-ANC-* are covered by forge tests) -------------------------------
//
// Expected deliverable: `scripts/trace.sh --sol-tests FILE` (optional, repeatable-free, one file). Each line is a
// Solidity test name, optionally with whitespace, a trailing `()`, or a `Contract.` / `Contract:` / `path:Contract:`
// qualifier (so both a grep of `function test*` names and `forge test --list` lines work). Lines whose name does not
// start with `test_`, `testFuzz_` or `testFail_` (file paths, contract names, helpers) are ignored. For matching,
// that prefix is stripped, then the usual rule applies (`test_fr_anc_01_x` covers FR-ANC-01, `testFuzz_fr_anc_03_y`
// covers FR-ANC-03, `test_fr_anc_011_x` covers nothing). The COVERED line reports the Solidity name as written
// (`COVERED FR-ANC-01 test_fr_anc_01_x`). Names in --tests are NOT prefix-stripped. `make trace` must feed the
// script a list produced from contracts/test (`forge test --list` or a grep of function names).

const ANC_SRS: &str = "\
# Fixture SRS

## 10.2 LogAnchor contract (FR-ANC)

| ID | Requirement |
| --- | --- |
| FR-ANC-01 | Store. |
| FR-ANC-02 | Reject smaller. |
| FR-ANC-03 | Fuzz. |
| FR-ANC-04 | Adapter. |
";

fn sol_case(tag: &str, tests: &str, sol: &str) -> (bool, String) {
    let dir = scratch_dir(&format!("trace-sol-{tag}"));
    fs::write(dir.join("srs.md"), ANC_SRS).unwrap();
    fs::write(dir.join("tests.txt"), tests).unwrap();
    fs::write(dir.join("sol.txt"), sol).unwrap();
    fs::write(dir.join("deferred.yaml"), "deferred:\n").unwrap();
    let d = |f: &str| dir.join(f).to_string_lossy().into_owned();
    run(
        "bash",
        &[
            "scripts/trace.sh",
            "--srs",
            &d("srs.md"),
            "--tests",
            &d("tests.txt"),
            "--sol-tests",
            &d("sol.txt"),
            "--deferred",
            &d("deferred.yaml"),
            "--report-only",
        ],
    )
}

#[test]
fn nfr_01_trace_sol_tests_cover_ids_through_test_and_testfuzz_prefixes() {
    let sol = "test_fr_anc_01_publish_two_of_three_stores_record\ntestFuzz_fr_anc_03_threshold_two_of_three\ntest_fr_anc_02_equal_size_rejected\n";
    let (ok, out) = sol_case("prefix", "", sol);
    assert!(ok, "{out}");
    for line in [
        "COVERED FR-ANC-01 test_fr_anc_01_publish_two_of_three_stores_record",
        "COVERED FR-ANC-02 test_fr_anc_02_equal_size_rejected",
        "COVERED FR-ANC-03 testFuzz_fr_anc_03_threshold_two_of_three",
        "MISSING FR-ANC-04",
        "SUMMARY covered=3 deferred=0 missing=1 ignored_unlisted=0",
    ] {
        assert!(
            out.lines().any(|l| l.trim() == line),
            "expected `{line}` in:\n{out}"
        );
    }
}

#[test]
fn nfr_01_trace_sol_tests_accept_forge_list_and_qualified_lines() {
    let sol = "\
test/FrAnc01.t.sol
  FrAnc01Test
    test_fr_anc_01_a
    testFuzz_fr_anc_03_b()
FrAnc02Test.test_fr_anc_02_c
test/FrAnc02.t.sol:FrAnc02Test:testFail_fr_anc_04_d
setUp
";
    let (ok, out) = sol_case("forge-list", "", sol);
    assert!(ok, "{out}");
    assert!(
        out.contains("SUMMARY covered=4 deferred=0 missing=0 ignored_unlisted=0"),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == "COVERED FR-ANC-03 testFuzz_fr_anc_03_b"),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == "COVERED FR-ANC-02 test_fr_anc_02_c"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_sol_tests_decoys_do_not_cover() {
    let sol = "test_fr_anc_011_x\ntestFuzz_fr_anc_02\nfr_anc_03_without_prefix\ntesting_fr_anc_01_x\nhelper_fr_anc_01_y\n";
    let (ok, out) = sol_case("decoy", "", sol);
    assert!(ok, "{out}");
    assert!(
        out.contains("SUMMARY covered=0 deferred=0 missing=4"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_test_prefix_is_not_stripped_for_rust_tests() {
    let (ok, out) = sol_case("rust-nostrip", "test_fr_anc_01_rust_named\n", "");
    assert!(ok, "{out}");
    assert!(
        out.lines().any(|l| l.trim() == "MISSING FR-ANC-01"),
        "{out}"
    );
}

#[test]
fn nfr_01_trace_sol_tests_missing_file_is_a_usage_error() {
    let dir = scratch_dir("trace-sol-nofile");
    fs::write(dir.join("srs.md"), ANC_SRS).unwrap();
    fs::write(dir.join("t.txt"), "").unwrap();
    fs::write(dir.join("d.yaml"), "deferred:\n").unwrap();
    let d = |f: &str| dir.join(f).to_string_lossy().into_owned();
    let (ok, out) = run(
        "bash",
        &[
            "scripts/trace.sh",
            "--srs",
            &d("srs.md"),
            "--tests",
            &d("t.txt"),
            "--deferred",
            &d("d.yaml"),
            "--sol-tests",
            &d("absent.txt"),
        ],
    );
    assert!(!ok, "{out}");
}

#[test]
fn nfr_01_trace_real_contract_tests_cover_fr_anc_01_to_03() {
    let root = workspace_root();
    let mut names = String::new();
    for e in fs::read_dir(root.join("contracts/test")).unwrap().flatten() {
        let t = fs::read_to_string(e.path()).unwrap();
        for w in t.split("function ").skip(1) {
            let n: String = w
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            names.push_str(&n);
            names.push('\n');
        }
    }
    let dir = scratch_dir("trace-sol-real");
    fs::write(dir.join("tests.txt"), "").unwrap();
    fs::write(dir.join("sol.txt"), names).unwrap();
    let (ok, out) = run(
        "bash",
        &[
            "scripts/trace.sh",
            "--srs",
            root.join("docs/srs.md").to_str().unwrap(),
            "--tests",
            dir.join("tests.txt").to_str().unwrap(),
            "--sol-tests",
            dir.join("sol.txt").to_str().unwrap(),
            "--deferred",
            root.join("docs/trace-deferred.yaml").to_str().unwrap(),
            "--report-only",
        ],
    );
    assert!(ok, "{out}");
    for id in ["FR-ANC-01", "FR-ANC-02", "FR-ANC-03", "FR-ANC-04"] {
        assert!(
            out.lines()
                .any(|l| l.starts_with(&format!("COVERED {id} test"))),
            "{id}:\n{out}"
        );
    }
}

#[test]
fn nfr_01_make_trace_feeds_solidity_test_names_to_the_script() {
    for target in ["trace", "trace-strict"] {
        let (ok, out) = run("make", &["-n", target]);
        assert!(ok, "{out}");
        assert!(
            out.contains("--sol-tests"),
            "make {target} must pass --sol-tests:\n{out}"
        );
        assert!(
            out.contains("forge test --list") || out.contains("contracts/test"),
            "make {target} must derive the list from contracts/test:\n{out}"
        );
    }
}
