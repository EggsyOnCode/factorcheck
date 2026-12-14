//! NFR-02 determinism gate, Stage 0 skeleton. `make determinism` runs this test.
//!
//! Plan, Stage 0 gate: "make determinism (empty)". At Stage 0 there is nothing to compare, and this test says so
//! explicitly instead of passing silently: it asserts the registry of byte-for-byte comparisons exists and is
//! EMPTY. From Stage 3 (reconciliation engine) the first comparison is registered; that change MUST replace this
//! test through a `red-fix:` commit, which is the deliberate hand-off from "empty" to a real gate.
//!
//! Expected API of crate `factorcheck-testkit` (lib `factorcheck_testkit`):
//!   factorcheck_testkit::determinism::registered_comparisons() -> Vec<&'static str>   // names of run-twice comparisons
use factorcheck_testkit::determinism::registered_comparisons;

#[test]
fn nfr_02_determinism_gate_is_explicitly_empty_at_stage_0() {
    let n = registered_comparisons();
    eprintln!(
        "determinism gate: {} comparisons registered (Stage 0 gate is empty by plan)",
        n.len()
    );
    assert!(
        n.is_empty(),
        "Stage 0 determinism gate is intentionally empty (plan: `make determinism (empty)`); registering \
         {n:?} requires replacing this test via red-fix with the real run-twice comparison"
    );
}
