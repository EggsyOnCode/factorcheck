//! NFR-15 / D-39: `scripts/coverage-scope.sh`, the computation behind the `make ci` coverage step, tested on
//! fixture llvm-cov JSON (no llvm-cov run). Chosen form: a bash script (python is not assumed; awk/sed/grep
//! and coreutils only).
//!
//! Scope file `docs/coverage-scope.yaml`:
//!   mode: lanes            # or whole_crate
//!   files:                 # `files: []` when empty
//!     - path: crates/domain/src/money.rs
//!       lane: L1a
//! Only the keys `mode` and `files` (top level) and `path` and `lane` (per entry, both required) are accepted;
//! any other key, an unknown mode, or a malformed document is exit 2 with a message naming the offender.
//!
//! CLI (cwd = workspace root; paths relative to it unless absolute):
//!   coverage-scope.sh mode     --scope FILE                       -> prints `lanes` or `whole_crate`
//!   coverage-scope.sh packages --scope FILE                       -> one line: `-p factorcheck-app -p
//!       factorcheck-domain [-p <pkg> ...]`, sorted by package name, unique; always app and domain plus the crate
//!       owning each listed file. Owner = the directory before `/src/` (crates/adapters/clock/src/x.rs ->
//!       factorcheck-clock, services/operator/src/x.rs -> factorcheck-operator, bin/factorcheck/src/x.rs ->
//!       factorcheck).
//!   coverage-scope.sh check    --scope FILE [--json FILE] [--root DIR] [--threshold N]
//!       --root defaults to the current directory (llvm-cov writes absolute filenames; the root prefix is stripped
//!       to match the scope paths), --threshold defaults to 90, --json is required only when files is non-empty.
//! Output of `check`, then exit code (0 pass, 1 coverage failure, 2 malformed scope or arguments):
//!   empty files: `coverage scope: no implemented files yet (D-39)`, exit 0
//!   per file:    `COVERAGE <path> <pct>% (<covered>/<total>)` with one decimal; covered*100 >= threshold*total passes
//!                `NO-SUCH-FILE <path>` when <root>/<path> does not exist (exit 1)
//!                `MISSING-FROM-REPORT <path>` when absent from the JSON, counted as 0% (exit 1)
//!   last line:   `SUMMARY files=<n> threshold=<N> result=PASS|FAIL`
//! Fixtures below never mix passing and failing listed files, so per-file versus aggregate thresholding is left
//! to the implementer (open question for the orchestrator); a NO-SUCH-FILE or MISSING-FROM-REPORT entry always
//! fails regardless.
mod common;
use common::*;
use std::fs;
use std::path::PathBuf;

struct Fx {
    dir: PathBuf,
}

impl Fx {
    fn new(
        tag: &str,
        scope: &str,
        files_present: &[&str],
        report: Option<&[(&str, u32, u32)]>,
    ) -> Fx {
        let dir = scratch_dir(&format!("covscope-{tag}"))
            .canonicalize()
            .unwrap();
        fs::write(dir.join("scope.yaml"), scope).unwrap();
        for f in files_present {
            let p = dir.join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "pub const A: u32 = 1;\n").unwrap();
        }
        if let Some(r) = report {
            fs::write(dir.join("llvm.json"), llvm_json(dir.to_str().unwrap(), r)).unwrap();
        }
        Fx { dir }
    }

    fn check(&self, with_json: bool) -> (bool, i32, String) {
        let mut args = vec![
            "scripts/coverage-scope.sh".to_string(),
            "check".into(),
            "--scope".into(),
            self.dir.join("scope.yaml").to_string_lossy().into_owned(),
            "--root".into(),
            self.dir.to_string_lossy().into_owned(),
        ];
        if with_json {
            args.push("--json".into());
            args.push(self.dir.join("llvm.json").to_string_lossy().into_owned());
        }
        exec(&args)
    }
}

fn exec(args: &[String]) -> (bool, i32, String) {
    let out = std::process::Command::new("bash")
        .args(args)
        .current_dir(workspace_root())
        .output()
        .expect("run bash");
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), out.status.code().unwrap_or(-1), s)
}

fn scope(files: &[&str]) -> String {
    if files.is_empty() {
        return "mode: lanes\nfiles: []\n".into();
    }
    let mut s = String::from("mode: lanes\nfiles:\n");
    for f in files {
        s.push_str(&format!("  - path: {f}\n    lane: L1a\n"));
    }
    s
}

const A: &str = "crates/domain/src/a.rs";
const B: &str = "crates/app/src/b.rs";

#[test]
fn nfr_15_scope_check_passes_when_every_listed_file_is_at_least_90() {
    let fx = Fx::new(
        "pass",
        &scope(&[A, B]),
        &[A, B],
        Some(&[(A, 95, 100), (B, 100, 100)]),
    );
    let (ok, code, out) = fx.check(true);
    assert!(ok && code == 0, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == format!("COVERAGE {A} 95.0% (95/100)")),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == format!("COVERAGE {B} 100.0% (100/100)")),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == "SUMMARY files=2 threshold=90 result=PASS"),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_fails_under_90_and_prints_the_per_file_figure() {
    let fx = Fx::new("fail", &scope(&[A]), &[A], Some(&[(A, 89, 100)]));
    let (ok, code, out) = fx.check(true);
    assert!(!ok && code == 1, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == format!("COVERAGE {A} 89.0% (89/100)")),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == "SUMMARY files=1 threshold=90 result=FAIL"),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_exactly_90_percent_passes() {
    let fx = Fx::new("exact", &scope(&[A]), &[A], Some(&[(A, 9, 10)]));
    let (ok, _c, out) = fx.check(true);
    assert!(ok, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == format!("COVERAGE {A} 90.0% (9/10)")),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_only_looks_at_listed_files() {
    // an unlisted file at 0% in the report must not matter
    let fx = Fx::new(
        "only-listed",
        &scope(&[A]),
        &[A],
        Some(&[(A, 100, 100), (B, 0, 50)]),
    );
    let (ok, _c, out) = fx.check(true);
    assert!(ok, "{out}");
    assert!(!out.contains(B), "{out}");
}

#[test]
fn nfr_15_scope_check_listed_file_absent_from_the_report_counts_as_zero_and_fails() {
    let fx = Fx::new("absent", &scope(&[A, B]), &[A, B], Some(&[(A, 100, 100)]));
    let (ok, code, out) = fx.check(true);
    assert!(!ok && code == 1, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == format!("MISSING-FROM-REPORT {B}")),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.trim() == "SUMMARY files=2 threshold=90 result=FAIL"),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_nonexistent_path_fails() {
    let fx = Fx::new("ghost", &scope(&[A]), &[], Some(&[(A, 100, 100)]));
    let (ok, code, out) = fx.check(true);
    assert!(!ok && code == 1, "{out}");
    assert!(
        out.lines().any(|l| l.trim() == format!("NO-SUCH-FILE {A}")),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_empty_files_prints_the_explicit_message_and_passes_without_json() {
    let fx = Fx::new("empty", &scope(&[]), &[], None);
    let (ok, code, out) = fx.check(false);
    assert!(ok && code == 0, "{out}");
    assert!(
        out.lines()
            .any(|l| l.trim() == "coverage scope: no implemented files yet (D-39)"),
        "{out}"
    );
}

#[test]
fn nfr_15_scope_check_rejects_unknown_mode_unknown_keys_and_incomplete_entries() {
    for (tag, text, needle) in [
        ("mode", "mode: sometimes\nfiles: []\n", "sometimes"),
        (
            "topkey",
            "mode: lanes\nfiles: []\nthreshold: 10\n",
            "threshold",
        ),
        (
            "entrykey",
            "mode: lanes\nfiles:\n  - path: crates/domain/src/a.rs\n    lane: L1a\n    owner: me\n",
            "owner",
        ),
        (
            "nolane",
            "mode: lanes\nfiles:\n  - path: crates/domain/src/a.rs\n",
            "lane",
        ),
        ("nomode", "files: []\n", "mode"),
        ("nofiles", "mode: lanes\n", "files"),
    ] {
        let fx = Fx::new(tag, text, &[A], Some(&[(A, 100, 100)]));
        let (ok, code, out) = fx.check(true);
        assert!(!ok && code == 2, "{tag}: exit {code}\n{out}");
        assert!(
            out.contains(needle),
            "{tag}: message must name `{needle}`:\n{out}"
        );
    }
}

#[test]
fn nfr_15_scope_mode_subcommand_reports_the_mode_and_rejects_unknown_ones() {
    let fx = Fx::new("mode-lanes", &scope(&[]), &[], None);
    let run_mode = |fx: &Fx| {
        exec(&[
            "scripts/coverage-scope.sh".into(),
            "mode".into(),
            "--scope".into(),
            fx.dir.join("scope.yaml").to_string_lossy().into_owned(),
        ])
    };
    let (ok, _c, out) = run_mode(&fx);
    assert!(ok && out.trim() == "lanes", "{out}");
    let fx = Fx::new("mode-whole", "mode: whole_crate\nfiles: []\n", &[], None);
    let (ok, _c, out) = run_mode(&fx);
    assert!(ok && out.trim() == "whole_crate", "{out}");
    let fx = Fx::new("mode-bad", "mode: maybe\nfiles: []\n", &[], None);
    let (ok, code, out) = run_mode(&fx);
    assert!(!ok && code == 2 && out.contains("maybe"), "{out}");
}

#[test]
fn nfr_15_scope_packages_subcommand_lists_domain_app_and_the_owners_of_listed_files() {
    let files = [
        "crates/domain/src/a.rs",
        "crates/adapters/clock/src/lib.rs",
        "services/operator/src/main.rs",
    ];
    let fx = Fx::new("pkgs", &scope(&files), &[], None);
    let (ok, _c, out) = exec(&[
        "scripts/coverage-scope.sh".into(),
        "packages".into(),
        "--scope".into(),
        fx.dir.join("scope.yaml").to_string_lossy().into_owned(),
    ]);
    assert!(ok, "{out}");
    assert_eq!(
        out.trim(),
        "-p factorcheck-app -p factorcheck-clock -p factorcheck-domain -p factorcheck-operator"
    );
}
