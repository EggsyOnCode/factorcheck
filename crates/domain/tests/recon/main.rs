//! Lane L3c reconciliation engine tests (domain side): `evaluate` (I7 to I10, FR-REC-03 to FR-REC-10),
//! `RatioBucket::classify`, `InvoiceStatus::payment_state`, the run lifecycle, the alert entity and the canonical
//! JSON of `RunOutput`. Decisions D-s3-l3c-2 to D-s3-l3c-5 in docs/decisions.md fix the details the SRS leaves
//! open; each test file says which one it relies on.

mod common;
mod fr_alr_01_alert_entity;
mod fr_rec_01_run_lifecycle;
mod fr_rec_03_evidence;
mod fr_rec_03_proven_facts;
mod fr_rec_04_join;
mod fr_rec_04_unmatched;
mod fr_rec_05_concentration;
mod fr_rec_06_outputs;
mod fr_rec_06_ratio_bucket;
mod fr_rec_07_payment_state;
mod fr_rec_07_unknown;
mod fr_rec_08_early_repayment;
mod fr_rec_10_canonical_json;
mod fr_rec_10_determinism;
mod i10_roll_forward;
mod i7_i10_properties;
mod i8_over_advance;
mod i9_remittance;
mod reference;
