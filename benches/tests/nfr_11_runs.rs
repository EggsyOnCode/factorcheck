//! NFR-11, D-20: a tiny run of each benchmark against the real component. Each result says plainly what it
//! includes and excludes; the 100 000-purchase figure states whether it contains threshold tag derivation and
//! proof verification and reports both separately (never a single flattering number).

use factorcheck_bench::{
    budget_nanos, execute, run_log_append, run_offer_to_activation, run_reconciliation, run_suite,
    run_threshold_round, BenchError, Measurement, RunConfig,
};

fn cfg() -> RunConfig {
    RunConfig {
        label: "tiny".to_string(),
        offer_samples: 3,
        round_samples: 5,
        log_prefill_leaves: 2_000,
        log_samples: 20,
        recon_purchases: 300,
        recon_factors: 3,
        recon_suppliers: 5,
        recon_customers: 12,
        proof_verify_samples: 3,
    }
}

fn common(m: &Measurement, name: &str, metric: &str, samples: usize) {
    assert_eq!(m.name, name);
    assert_eq!(m.metric, metric);
    assert_eq!(m.samples, samples);
    assert_eq!(Some(m.budget_nanos), budget_nanos(name));
    assert!(
        m.measured_nanos > 0,
        "a real measurement, not a placeholder"
    );
    assert!(!m.includes.trim().is_empty() && !m.excludes.trim().is_empty());
    assert!(!m.scale.trim().is_empty());
}

fn has(text: &str, needle: &str) -> bool {
    text.to_lowercase().contains(&needle.to_lowercase())
}

fn value(m: &Measurement, label: &str) -> u64 {
    m.breakdown
        .iter()
        .find(|(l, _)| l == label)
        .unwrap_or_else(|| panic!("breakdown `{label}` in {:?}", m.breakdown))
        .1
}

#[test]
fn nfr_11_offer_to_activation_tiny_run_measures_the_composed_node_over_http() {
    let m = run_offer_to_activation(&cfg()).expect("offer to activation");
    common(&m, "offer_to_activation", "p99", 3);
    assert!(has(&m.includes, "http"), "{}", m.includes);
    assert!(has(&m.excludes, "zktls proving"), "{}", m.excludes);
    assert_eq!(
        value(&m, "activated"),
        3,
        "every timed offer reached Active"
    );
}

#[test]
fn nfr_11_threshold_round_tiny_run_uses_three_operators_on_loopback_with_dleq_checks() {
    let m = run_threshold_round(&cfg()).expect("threshold round");
    common(&m, "threshold_round", "p99", 5);
    assert!(has(&m.includes, "dleq"), "{}", m.includes);
    assert!(has(&m.includes, "loopback"), "{}", m.includes);
    assert_eq!(value(&m, "operators"), 3);
}

#[test]
fn nfr_11_log_append_tiny_run_prefills_the_real_log_before_timing() {
    let m = run_log_append(&cfg()).expect("log append");
    common(&m, "log_append", "p99", 20);
    assert!(m.scale.contains("2000"), "{}", m.scale);
    assert_eq!(value(&m, "leaves_before_timing"), 2_000);
    assert_eq!(value(&m, "leaves_after_timing"), 2_020);
}

#[test]
fn nfr_11_reconciliation_tiny_run_reports_engine_time_with_proofs_and_derivation_separately() {
    let m = run_reconciliation(&cfg()).expect("reconciliation");
    common(&m, "reconciliation", "total", 300);
    // The input is not tuned to be easy: all purchases, several factors, suppliers and customers.
    assert_eq!(value(&m, "purchases_reconciled"), 300);
    assert_eq!(value(&m, "factors"), 3);
    assert_eq!(value(&m, "suppliers"), 5);
    assert_eq!(value(&m, "customers"), 12);
    // Both costs a flattering single number would hide are reported, per unit.
    assert!(value(&m, "proof_verify_per_proof_nanos") > 0);
    assert!(value(&m, "tag_derivation_per_invoice_nanos") > 0);
    // The text says plainly what the headline figure contains.
    let text = format!("{} {}", m.includes, m.excludes);
    for needle in [
        "sealed",
        "tag derivation",
        "proof verification",
        "simulated enclave",
    ] {
        assert!(has(&text, needle), "`{needle}` in: {text}");
    }
    assert!(has(&m.excludes, "zktls proving"), "{}", m.excludes);
}

#[test]
fn nfr_11_run_suite_runs_one_suite_by_name_and_all_in_report_order() {
    let one = run_suite(&cfg(), Some("log_append")).expect("one suite");
    assert_eq!(one.len(), 1);
    assert_eq!(one[0].name, "log_append");
    assert_eq!(
        run_suite(&cfg(), Some("nope")),
        Err(BenchError::UnknownSuite("nope".to_string()))
    );
}

#[test]
fn nfr_11_run_suite_without_a_name_runs_all_four_in_order() {
    let all = run_suite(&cfg(), None).expect("all");
    let names: Vec<&str> = all.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "offer_to_activation",
            "threshold_round",
            "log_append",
            "reconciliation"
        ]
    );
}

#[test]
fn nfr_11_execute_returns_the_report_and_exit_code_two_for_a_bench_error() {
    let (text, code) = execute(&cfg(), Some("log_append"));
    assert!(
        text.contains("log_append") && text.contains("limit"),
        "{text}"
    );
    assert!(
        code == 0 || code == 1,
        "0 within limits, 1 when exceeded: {code}"
    );
    let (text, code) = execute(&cfg(), Some("nope"));
    assert_eq!(code, 2);
    assert!(text.contains("nope"), "{text}");
}
