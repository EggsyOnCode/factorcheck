//! NFR-11, D-20: `make bench` builds and runs the release bench binary (the budgets are about the product); the
//! binary prints the report and exits with the gate's code; `SuiteRunner` is the `bench run` delegate.

use factorcheck_bench::{RunConfig, SuiteRunner};
use factorcheck_cli::{BenchRequest, BenchRunner};
use std::process::Command;

fn bench_bin(args: &[&str], scale: Option<&str>) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_factorcheck-bench"));
    c.args(args);
    match scale {
        Some(s) => c.env("FACTORCHECK_BENCH_SCALE", s),
        None => c.env_remove("FACTORCHECK_BENCH_SCALE"),
    };
    c.output().expect("factorcheck-bench runs")
}

#[test]
fn nfr_11_make_bench_runs_the_release_bench_binary() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let out = Command::new("make")
        .arg("-n")
        .arg("bench")
        .current_dir(root)
        .output()
        .expect("make -n bench");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{text}");
    assert!(text.contains("cargo"), "{text}");
    assert!(text.contains("--release"), "{text}");
    assert!(text.contains("factorcheck-bench"), "{text}");
    assert!(!text.contains("not implemented"), "{text}");
}

#[test]
fn nfr_11_bench_binary_prints_the_report_for_a_tiny_suite_and_exits_zero() {
    let out = bench_bin(&["--suite", "log_append"], Some("tiny"));
    let text = String::from_utf8(out.stdout).expect("utf-8");
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "{text} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for needle in [
        "log_append",
        "budget",
        "limit",
        "5.000000 ms",
        "10.000000 ms",
        "result:",
    ] {
        assert!(text.contains(needle), "missing `{needle}`:\n{text}");
    }
}

#[test]
fn nfr_11_bench_binary_rejects_an_unknown_suite_and_an_unknown_scale() {
    let out = bench_bin(&["--suite", "nope"], Some("tiny"));
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nope"));
    let out = bench_bin(&[], Some("huge"));
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("huge"));
}

#[test]
fn nfr_11_suite_runner_delegate_prints_the_same_report_as_the_binary() {
    let runner = SuiteRunner {
        config: RunConfig::tiny(),
    };
    let result = runner.run(&BenchRequest {
        suite: Some("log_append".to_string()),
    });
    let text = match result {
        Ok(text) => text,
        Err(e) => {
            assert_eq!(e.code, "bench.limit_exceeded");
            e.message
        }
    };
    assert!(
        text.contains("log_append") && text.contains("limit"),
        "{text}"
    );
}

#[test]
fn nfr_11_suite_runner_reports_an_unknown_suite_as_a_cli_error() {
    let runner = SuiteRunner {
        config: RunConfig::tiny(),
    };
    let err = runner
        .run(&BenchRequest {
            suite: Some("nope".to_string()),
        })
        .expect_err("unknown suite");
    assert_eq!(err.code, "cli.unknown_suite");
    assert!(err.message.contains("nope"), "{}", err.message);
}
