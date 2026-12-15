//! FR-ZK-05: presentations are stored content-addressed; the proof reference is the content hash (SHA-256 of
//! the presentation bytes).

use super::common::*;
use factorcheck_domain::shared::{EvidenceMethod, Instant, ProofRef};
use factorcheck_ports::verify::{EvidenceVerifier, ProofBlob};
use factorcheck_zktls::PresentationVerifier;
use sha2::{Digest, Sha256};

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn verified_ref(bytes: &[u8]) -> ProofRef {
    let blob = ProofBlob {
        method: EvidenceMethod::ZkTlsPresentation,
        bytes: bytes.to_vec(),
    };
    PresentationVerifier::new(core_mapping())
        .verify(
            &blob,
            &expectation(Instant::from_millis(now_ms()), &CORE_NAMES),
        )
        .expect("verifies")
        .proof_ref
}

#[test]
fn fr_zk_05_proof_ref_is_the_sha256_of_the_presentation_bytes() {
    let bytes = &p1().bytes;
    assert_eq!(verified_ref(bytes), ProofRef::from_bytes(sha(bytes)));
}

#[test]
fn fr_zk_05_the_same_presentation_always_has_the_same_reference() {
    let bytes = &p1().bytes;
    assert_eq!(verified_ref(bytes), verified_ref(bytes));
}
