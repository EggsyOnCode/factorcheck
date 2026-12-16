//! FR-API-02: `scenario run <file>`, `prove` and `bench run` delegate through small traits (D-s4-l4c-1);
//! until the delegate lane lands the CLI answers `cli.not_implemented` with a non-zero exit.

use super::common::*;
use factorcheck_cli::{
    BenchRequest, BenchRunner, CliError, NotWired, ProveRequest, Prover, ScenarioReport,
    ScenarioRunner,
};

const SCENARIO: &str = "name: s01\nsteps: []\n";

fn report() -> ScenarioReport {
    ScenarioReport {
        json: "{\"scenario\":\"s01\"}".to_string(),
        markdown: "# s01\n".to_string(),
    }
}

#[test]
fn fr_api_02_cli_error_not_implemented_names_the_command() {
    let e = CliError::not_implemented("bench run");
    assert_eq!(e.code, "cli.not_implemented");
    assert!(e.message.contains("bench run"), "{}", e.message);
}

#[test]
fn fr_api_02_not_wired_delegates_return_not_implemented() {
    let s = ScenarioRunner::run(&NotWired, SCENARIO).expect_err("scenario");
    assert_eq!(s.code, "cli.not_implemented");
    assert!(s.message.contains("scenario"), "{}", s.message);
    let request = ProveRequest {
        adapter: "x".to_string(),
        args: args_map(&[]),
    };
    let p = NotWired.prove(&request).expect_err("prove");
    assert_eq!(p.code, "cli.not_implemented");
    assert!(p.message.contains("prove"), "{}", p.message);
    let b = BenchRunner::run(&NotWired, &BenchRequest { suite: None }).expect_err("bench");
    assert_eq!(b.code, "cli.not_implemented");
    assert!(b.message.contains("bench"), "{}", b.message);
}

#[test]
fn fr_api_02_scenario_run_reads_the_file_and_prints_the_json_report() {
    let file = tmp_file("scenario.yaml", SCENARIO);
    let mut stub = Stub::new();
    stub.scenario = Ok(report());
    let out = stub.run(&["scenario", "run", &file]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        out.stdout, "{\"scenario\":\"s01\"}\n",
        "the report JSON plus one LF"
    );
    assert_eq!(out.stderr, "");
    assert_eq!(stub.calls(), vec![Call::Scenario(SCENARIO.to_string())]);
}

#[test]
fn fr_api_02_scenario_run_markdown_flag_prints_the_markdown_rendering() {
    let file = tmp_file("scenario_md.yaml", SCENARIO);
    let mut stub = Stub::new();
    stub.scenario = Ok(report());
    let out = stub.run(&["scenario", "run", &file, "--markdown"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(out.stdout, "# s01\n");
}

#[test]
fn fr_api_02_scenario_run_is_deterministic() {
    let file = tmp_file("scenario_det.yaml", SCENARIO);
    let run = || {
        let mut stub = Stub::new();
        stub.scenario = Ok(report());
        stub.run(&["scenario", "run", &file])
    };
    assert_eq!(run(), run());
}

#[test]
fn fr_api_02_scenario_run_without_a_wired_harness_exits_non_zero() {
    let file = tmp_file("scenario_unwired.yaml", SCENARIO);
    let stub = Stub::new();
    let out = stub.run(&["scenario", "run", &file]);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "cli.not_implemented");
}

#[test]
fn fr_api_02_scenario_run_missing_file_is_an_io_error_and_the_runner_is_not_called() {
    let stub = Stub::new();
    let out = stub.run(&["scenario", "run", "/nonexistent/factorcheck/s01.yaml"]);
    assert_eq!(out.code, 1);
    assert_eq!(error_code(&out), "cli.io");
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_scenario_run_without_a_file_is_a_usage_error() {
    let stub = Stub::new();
    let out = stub.run(&["scenario", "run"]);
    assert_eq!(out.code, 2);
    assert_eq!(error_code(&out), "cli.usage");
}

#[test]
fn fr_api_02_scenario_failure_from_the_harness_keeps_its_code() {
    let file = tmp_file("scenario_fail.yaml", SCENARIO);
    let mut stub = Stub::new();
    stub.scenario = Err(CliError::new("scenario.assertion_failed", "step 3 failed"));
    let out = stub.run(&["scenario", "run", &file]);
    assert_eq!(out.code, 1);
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "scenario.assertion_failed");
}

#[test]
fn fr_api_02_prove_passes_the_adapter_and_ordered_args() {
    let mut stub = Stub::new();
    stub.prove = Ok("proof-ref-abc".to_string());
    let out = stub.run(&[
        "prove",
        "--adapter",
        "portal-demo",
        "--arg",
        "invoice=INV-1",
        "--arg",
        "a=b=c",
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(out.stdout, "proof-ref-abc\n");
    assert_eq!(
        stub.calls(),
        vec![Call::Prove(ProveRequest {
            adapter: "portal-demo".to_string(),
            args: args_map(&[("a", "b=c"), ("invoice", "INV-1")]),
        })],
        "args split at the first `=` and are ordered by key"
    );
}

#[test]
fn fr_api_02_prove_usage_errors() {
    let stub = Stub::new();
    for args in [
        vec!["prove"],
        vec!["prove", "--arg", "k=v"],
        vec!["prove", "--adapter", "x", "--arg", "novalue"],
    ] {
        let out = stub.run(&args);
        assert_eq!(out.code, 2, "{args:?}: {out:?}");
        assert_eq!(error_code(&out), "cli.usage", "{args:?}");
    }
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_prove_without_the_zktls_lane_exits_non_zero() {
    let stub = Stub::new();
    let out = stub.run(&["prove", "--adapter", "portal-demo"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "cli.not_implemented");
}

#[test]
fn fr_api_02_bench_run_passes_the_suite_and_prints_the_output() {
    let mut stub = Stub::new();
    stub.bench = Ok("bench-report".to_string());
    let out = stub.run(&["bench", "run", "--suite", "merkle"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(out.stdout, "bench-report\n");
    let out = stub.run(&["bench", "run"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        stub.calls(),
        vec![
            Call::Bench(BenchRequest {
                suite: Some("merkle".to_string())
            }),
            Call::Bench(BenchRequest { suite: None }),
        ]
    );
}

#[test]
fn fr_api_02_bench_run_before_stage_6_exits_non_zero() {
    let stub = Stub::new();
    let out = stub.run(&["bench", "run"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "cli.not_implemented");
}

#[test]
fn nfr_11_bench_run_with_a_limit_exceeded_exits_one_and_names_the_code() {
    // D-20: the bench delegate reports an exceeded 2x limit as an error; the CLI exits 1 with the error body
    // on stderr and nothing on stdout, so a caller cannot mistake it for a pass.
    let mut stub = Stub::new();
    stub.bench = Err(CliError::new(
        "bench.limit_exceeded",
        "log_append p99 over limit",
    ));
    let out = stub.run(&["bench", "run", "--suite", "log_append"]);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "bench.limit_exceeded");
    assert!(out.stderr.contains("log_append"), "{}", out.stderr);
}
