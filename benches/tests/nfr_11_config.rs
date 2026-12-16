//! NFR-11, D-20: the full run is the NFR-11 case, not a shrunken one; scale selection by name.

use factorcheck_bench::{BenchError, RunConfig};

#[test]
fn nfr_11_full_config_is_the_nfr_11_case_with_a_realistic_spread() {
    let c = RunConfig::full();
    assert_eq!(c.label, "full");
    assert_eq!(c.log_prefill_leaves, 1_000_000, "append at 10^6 leaves");
    assert_eq!(
        c.recon_purchases, 100_000,
        "reconciliation over 100 000 purchases"
    );
    assert!(c.recon_factors >= 3, "several factors");
    assert_eq!(
        c.recon_suppliers, 1,
        "NFR-11: ONE reconciliation run over 100 000 purchases, not summed runs"
    );
    assert!(c.recon_customers >= 50, "many customers");
    assert!(c.offer_samples >= 200, "p99 needs at least 200 samples");
    assert!(c.round_samples >= 200, "p99 needs at least 200 samples");
    assert!(c.log_samples >= 1_000, "p99 of appends needs many samples");
    assert!(c.proof_verify_samples >= 10);
}

#[test]
fn nfr_11_tiny_config_is_small_and_labelled() {
    let c = RunConfig::tiny();
    assert_eq!(c.label, "tiny");
    assert!(c.log_prefill_leaves <= 10_000);
    assert!(c.recon_purchases <= 1_000);
    assert!(c.recon_factors >= 2 && c.recon_suppliers >= 2 && c.recon_customers >= 2);
    assert!(c.offer_samples >= 1 && c.round_samples >= 1 && c.log_samples >= 1);
}

#[test]
fn nfr_11_scale_names_select_the_config() {
    assert_eq!(RunConfig::from_scale(None), Ok(RunConfig::full()));
    assert_eq!(RunConfig::from_scale(Some("full")), Ok(RunConfig::full()));
    assert_eq!(RunConfig::from_scale(Some("tiny")), Ok(RunConfig::tiny()));
    assert_eq!(
        RunConfig::from_scale(Some("huge")),
        Err(BenchError::InvalidScale("huge".to_string()))
    );
}
