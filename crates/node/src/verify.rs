//! Evidence verification, the attestation verifier and the operator proxy of the enclave (D-s4-l4node-5,
//! D-s4-l4node-8).

use crate::infra::ClockRef;
use crate::operators::HttpOperator;
use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::receivables::{derive_invoice_key, NormalizationProfile};
use factorcheck_domain::reconciliation::{
    EvidenceItem, EvidenceVerification, ReconciliationError, VerifiedEvidence, VerifiedStatus,
};
use factorcheck_domain::shared::{
    CustomerId, Ed25519PublicKey, EvidenceMethod, FreshnessLimit, Instant, InvoiceKey, KeyEpoch,
    ProofRef, SourceType,
};
use factorcheck_enclave::{OperatorProxy, ProxyError, RunIntent};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, BlindedElement, CanonicalFact, Clock,
    EnclaveIntentToken, EvidenceVerifier, Expectation, OprfOperator, PortError, ProofBlob,
    VerifiedAttestation, VerifiedFacts, VerifyError,
};
use factorcheck_voprf_threshold::ShareEvaluation;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

/// What one configured source needs to be verified: its zkTLS verifier and the expectations the application
/// does not know (host and disclosed field names come from the adapter YAML).
pub(crate) struct Route {
    pub verifier: Box<dyn EvidenceVerifier + Send + Sync>,
    pub host: String,
    pub fields: Vec<String>,
    /// The source type of this source, from configuration (D-s4-l4enclavefacts-3): a claim of another type
    /// is rejected, and the grade is derived from this one.
    pub source_type: SourceType,
    /// Whether the source reports payment at all (D-47), from the adapter configuration.
    pub paid_status_reported: bool,
    /// A cXML network source also takes the same message with no presentation (`Unverified`, grade B,
    /// D-s4-l4cxml-9): nothing is proven, so no fact is taken from it; the grade is the domain's.
    pub accepts_unproven: bool,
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
        let unproven = proof.method == EvidenceMethod::Unverified;
        // Signed messages have no verifier yet (SRS 7.2); they fail until one exists.
        if proof.method != EvidenceMethod::ZkTlsPresentation && !unproven {
            return Err(VerifyError::MalformedProof);
        }
        let Some(route) = self.routes.get(expect.source_id.as_str()) else {
            // The supplier's own system has no customer route (FR-SRC-02, D-s4-l4e-6): its record is
            // Unverified, no fact is taken from it and the domain grades it C. Nothing else passes here.
            if unproven && expect.source_type == SourceType::SupplierSystem {
                return Ok(VerifiedFacts {
                    facts: Vec::new(),
                    captured_at: expect.now,
                    method: EvidenceMethod::Unverified,
                    proof_ref: ProofRef::from_bytes(Sha256::digest(&proof.bytes).into()),
                });
            }
            return Err(VerifyError::ServerNameMismatch);
        };
        if expect.source_type != route.source_type {
            return Err(VerifyError::ServerNameMismatch);
        }
        if unproven {
            if !route.accepts_unproven {
                return Err(VerifyError::MalformedProof);
            }
            return Ok(VerifiedFacts {
                facts: Vec::new(),
                captured_at: expect.now,
                method: EvidenceMethod::Unverified,
                proof_ref: ProofRef::from_bytes(Sha256::digest(&proof.bytes).into()),
            });
        }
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
/// It returns the facts the proof established, not only a grade (D-s4-l4enclavefacts-1).
pub(crate) struct EnclaveVerification {
    pub verifier: Arc<RoutedVerifier>,
    pub clock: ClockRef,
    pub freshness: FreshnessLimit,
    /// Normalization profiles as at ingest, for the invoice key derivation.
    pub profiles: BTreeMap<CustomerId, NormalizationProfile>,
}

impl EnclaveVerification {
    fn key_of(
        &self,
        customer: &CustomerId,
        po: &factorcheck_domain::shared::PoNumber,
        reference: &factorcheck_domain::shared::CustomerInvoiceRef,
    ) -> Result<InvoiceKey, ReconciliationError> {
        let profile = self
            .profiles
            .get(customer)
            .ok_or(ReconciliationError::InvalidInput)?;
        let invalid = |_| ReconciliationError::InvalidInput;
        Ok(derive_invoice_key(
            customer,
            &profile.normalize_po(po).map_err(invalid)?,
            &profile.normalize_ref(reference).map_err(invalid)?,
        ))
    }
}

impl EvidenceVerification for EnclaveVerification {
    fn verified_evidence(
        &self,
        item: &EvidenceItem,
    ) -> Result<VerifiedEvidence, ReconciliationError> {
        let invalid = |_| ReconciliationError::InvalidInput;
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
        let facts = self.verifier.verify(&proof, &expect).map_err(invalid)?;
        let route = self
            .verifier
            .routes
            .get(item.source_id.as_str())
            .ok_or(ReconciliationError::InvalidInput)?;
        let mut identity: Option<(CustomerId, InvoiceKey)> = None;
        let mut approved = None;
        let mut status = None;
        for fact in &facts.facts {
            let (customer, po, reference) = match fact {
                CanonicalFact::Invoice(f) => (&f.customer, &f.po_no, &f.customer_invoice_ref),
                CanonicalFact::Status(f) => (&f.customer, &f.po_no, &f.customer_invoice_ref),
                _ => continue,
            };
            let key = (*customer, self.key_of(customer, po, reference)?);
            if identity.is_some_and(|known| known != key) {
                return Err(ReconciliationError::InvalidInput);
            }
            identity = Some(key);
            let duplicate = match fact {
                CanonicalFact::Invoice(f) => approved.replace(f.approved_amount).is_some(),
                CanonicalFact::Status(f) => status
                    .replace(VerifiedStatus {
                        status: f.status,
                        paid: f.paid_amount,
                        paid_date: f.paid_date,
                    })
                    .is_some(),
                _ => false,
            };
            if duplicate {
                return Err(ReconciliationError::InvalidInput);
            }
        }
        let (customer, invoice_key) = identity.ok_or(ReconciliationError::InvalidInput)?;
        Ok(VerifiedEvidence {
            grade: assign_grade(item.method, route.source_type),
            captured_at: facts.captured_at,
            customer,
            invoice_key,
            paid_status_reported: route.paid_status_reported,
            approved: approved.flatten(),
            status,
        })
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
