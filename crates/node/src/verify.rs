//! Evidence verification, the attestation verifier and the operator proxy of the enclave (D-s4-l4node-5,
//! D-s4-l4node-8).

use crate::infra::ClockRef;
use crate::operators::HttpOperator;
use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::reconciliation::{EvidenceItem, EvidenceVerification, ReconciliationError};
use factorcheck_domain::shared::{
    Ed25519PublicKey, EvidenceGrade, EvidenceMethod, FreshnessLimit, Instant, KeyEpoch,
};
use factorcheck_enclave::{OperatorProxy, ProxyError, RunIntent};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, BlindedElement, Clock,
    EnclaveIntentToken, EvidenceVerifier, Expectation, OprfOperator, PortError, ProofBlob,
    VerifiedAttestation, VerifiedFacts, VerifyError,
};
use factorcheck_voprf_threshold::ShareEvaluation;
use factorcheck_zktls::PresentationVerifier;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

/// What one configured source needs to be verified: its zkTLS verifier and the expectations the application
/// does not know (host and disclosed field names come from the adapter YAML).
pub(crate) struct Route {
    pub verifier: PresentationVerifier,
    pub host: String,
    pub fields: Vec<String>,
}

/// An `EvidenceVerifier` that completes the `Expectation` per source (D-s4-l4node-5): the host, the field
/// names and the notary key come from configuration, the roots are the node's. It never relaxes a check: a
/// source without a route, a root that is not listed or another notary key fails verification.
pub(crate) struct RoutedVerifier {
    pub routes: BTreeMap<String, Route>,
    pub notary_key: Ed25519PublicKey,
}

impl EvidenceVerifier for RoutedVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        // Signed messages have no verifier yet (SRS 7.2); they fail until one exists.
        if proof.method != EvidenceMethod::ZkTlsPresentation {
            return Err(VerifyError::MalformedProof);
        }
        let route = self
            .routes
            .get(expect.source_id.as_str())
            .ok_or(VerifyError::ServerNameMismatch)?;
        let completed = Expectation {
            expected_host: Some(route.host.clone()),
            expected_fields: route.fields.clone(),
            notary_key: Some(self.notary_key),
            ..expect.clone()
        };
        route.verifier.verify(proof, &completed)
    }
}

/// In-enclave evidence verification with the same verifier and roots as the application (FR-REC-03, D-44).
pub(crate) struct EnclaveVerification {
    pub verifier: Arc<RoutedVerifier>,
    pub clock: ClockRef,
    pub freshness: FreshnessLimit,
}

impl EvidenceVerification for EnclaveVerification {
    fn verified_grade(&self, item: &EvidenceItem) -> Result<EvidenceGrade, ReconciliationError> {
        let proof = ProofBlob {
            method: item.method,
            bytes: item.proof.as_slice().to_vec(),
        };
        let expect = Expectation {
            source_id: item.source_id.clone(),
            source_type: item.source_type,
            expected_host: None,
            expected_fields: Vec::new(),
            notary_key: None,
            signer_key: None,
            now: self.clock.now(),
            freshness: self.freshness,
        };
        self.verifier
            .verify(&proof, &expect)
            .map(|_| assign_grade(item.method, item.source_type))
            .map_err(|_| ReconciliationError::InvalidInput)
    }
}

/// The attestation verifier of the operators for a node whose enclave is simulated until Stage 7: the real
/// verifier with simulated attestations accepted, and every Nitro document refused (no Nitro root is
/// configured, so none can chain).
pub(crate) struct SimulatedOnlyAttestation {
    inner: EnclaveAttestationVerifier,
}

impl SimulatedOnlyAttestation {
    /// `root_pem` is only needed to construct the verifier; a Nitro document never reaches it.
    pub(crate) fn new(root_pem: &str) -> Result<SimulatedOnlyAttestation, VerifyError> {
        let root = TrustedRoot::from_pem(root_pem)?;
        Ok(SimulatedOnlyAttestation {
            inner: EnclaveAttestationVerifier::new(VerifierConfig {
                root,
                pcrs: Pcrs {
                    pcr0: [0; 48],
                    pcr1: [0; 48],
                    pcr2: [0; 48],
                },
                accept_simulated_enclave: true,
            }),
        })
    }
}

impl AttestationVerifier for SimulatedOnlyAttestation {
    fn verify(
        &self,
        doc: &AttestationDoc,
        now: Instant,
    ) -> Result<VerifiedAttestation, VerifyError> {
        if doc.kind != AttestationKind::Simulated {
            return Err(VerifyError::AttestationChainInvalid);
        }
        self.inner.verify(doc, now)
    }
}

/// Relays the enclave's calls to the three operators over HTTP (D-10): the enclave verifies DLEQ and combines
/// itself, the proxy only carries the messages and adds the attestation document to the run intent.
pub(crate) struct HttpProxy {
    pub operators: [HttpOperator; 3],
    pub attestation: Arc<OnceLock<AttestationDoc>>,
}

fn proxy_error(error: PortError) -> ProxyError {
    match error {
        PortError::RateLimited => ProxyError::RateLimited,
        PortError::IntentRejected => ProxyError::IntentRejected,
        PortError::UnknownEpoch => ProxyError::UnknownEpoch,
        _ => ProxyError::Unavailable,
    }
}

impl HttpProxy {
    fn operator(&self, index: u8) -> Result<&HttpOperator, ProxyError> {
        usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.operators.get(i))
            .ok_or(ProxyError::Unavailable)
    }
}

impl OperatorProxy for HttpProxy {
    fn share_public_key(&self, operator: u8, epoch: KeyEpoch) -> Result<[u8; 32], ProxyError> {
        self.operator(operator)?
            .share_key(epoch)
            .map(|k| k.key)
            .map_err(proxy_error)
    }

    fn evaluate(
        &self,
        intent: &RunIntent,
        operator: u8,
        blinded: [u8; 32],
    ) -> Result<ShareEvaluation, ProxyError> {
        let token = EnclaveIntentToken {
            run_id: intent.run_id,
            declared_invoices: intent.declared_invoices,
            expiry: intent.expiry,
            nonce: intent.nonce,
            enclave_key: Ed25519PublicKey::from_bytes(intent.enclave_key),
            attestation: self
                .attestation
                .get()
                .cloned()
                .ok_or(ProxyError::Unavailable)?,
            signature: factorcheck_domain::shared::Ed25519Signature::from_bytes(intent.signature),
        };
        let (evaluated, proof) = self
            .operator(operator)?
            .evaluate_for_run(&token, &BlindedElement(blinded))
            .map_err(proxy_error)?;
        Ok(ShareEvaluation {
            operator,
            evaluated: evaluated.0,
            proof: proof.0,
        })
    }
}
