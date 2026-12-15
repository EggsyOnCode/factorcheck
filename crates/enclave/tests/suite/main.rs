//! Lane L3c enclave engine tests (FR-REC-01, FR-REC-03, FR-REC-04, FR-REC-06, FR-REC-09, FR-REC-10, I7; D-41,
//! D-43, D-44, D-45). Run against fakes: a TEST-ONLY identity sealer and opener (no HPKE crate before the user
//! confirms one, D-41), a threshold operator rig built from the `voprf` crate, and a fake evidence verifier.
//! Sealing tests assert the call contract (one ciphertext per recipient, `info` and AAD), never ciphertext bytes.

mod common;
mod fr_rec_01_sealed_inputs;
mod fr_rec_03_in_enclave_verification;
mod fr_rec_03_proven_facts;
mod fr_rec_04_tag_join;
mod fr_rec_04_unmatched;
mod fr_rec_06_hpke_engine;
mod fr_rec_06_outputs;
mod fr_rec_09_attestation;
mod fr_rec_09_hpke_no_fake_in_release;
mod fr_rec_09_hpke_sealing;
mod fr_rec_10_determinism;
