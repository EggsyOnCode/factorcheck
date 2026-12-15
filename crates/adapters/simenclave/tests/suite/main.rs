//! Lane L3c simulated-enclave adapter contract tests (FR-REC-01, FR-REC-04, FR-REC-06, FR-REC-09, FR-REC-10,
//! D-43, D-45): `SimEnclave` maps the engine onto the `ReconciliationEnclave` port. The fakes are shared with
//! the engine tests (a TEST-ONLY identity sealer and opener: the HPKE crate is pending, D-41).

mod common;
mod fr_rec_04_unmatched_port;
mod fr_rec_port;
