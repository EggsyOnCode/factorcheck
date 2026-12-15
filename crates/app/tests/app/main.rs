//! Application-layer tests (lane L4a, Stage 4): use cases over the in-memory adapters and test doubles.
//! One test crate so that the shared fixtures are compiled once (no per-file dead-code noise).

mod common;
mod fr_zk_03_facts_from_proof;
mod nfr_05_privacy_logs;
mod nfr_06_concurrency;
mod nfr_07_idempotency;
mod nfr_08_auditability_outbox;
mod nfr_12_metrics;
mod use_cases_evidence;
mod use_cases_financing;
mod use_cases_program;
mod use_cases_reconciliation;
mod use_cases_registry;
