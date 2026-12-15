//! Simulated enclave adapter: the in-process `ReconciliationEnclave` over `factorcheck_enclave::Engine`
//! (FR-REC-09, SRS 7.3).
#![forbid(unsafe_code)]

use factorcheck_domain::reconciliation::EvidenceVerification;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, HexBytes, Instant, Nonce, RunId,
};
use factorcheck_enclave::{
    EnclaveError, Engine, InputKind, Opener, OperatorProxy, ProxyError, Sealer,
};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, EnclaveIntentToken, PortError, ReconciliationEnclave,
    SealedInput, SealedInputKind, SealedOutput, SignedRecipientOutput, SignedRunOutput,
};
use rand_core::{CryptoRng, RngCore};
use std::sync::{Mutex, MutexGuard};

type Guard<'a, S, O, V, P, R> = MutexGuard<'a, Engine<S, O, V, P, R>>;

/// Maps an engine failure to the port error the callers act on.
fn port_error(error: EnclaveError) -> PortError {
    match error {
        EnclaveError::Decrypt | EnclaveError::TagDerivation => PortError::Integrity,
        EnclaveError::AlreadySubmitted => PortError::Conflict,
        EnclaveError::MalformedInput
        | EnclaveError::InputMismatch
        | EnclaveError::MissingSupplierInput
        | EnclaveError::NoRunIntent
        | EnclaveError::QuotaTooSmall
        | EnclaveError::Evaluation => PortError::InvalidArgument,
        EnclaveError::Operators(ProxyError::Unavailable) => PortError::Unavailable,
        EnclaveError::Operators(ProxyError::RateLimited) => PortError::RateLimited,
        EnclaveError::Operators(ProxyError::IntentRejected) => PortError::IntentRejected,
        EnclaveError::Operators(ProxyError::UnknownEpoch) => PortError::UnknownEpoch,
        EnclaveError::Seal => PortError::Internal,
    }
}

/// In-process simulated enclave (marks every output `simulated`, FR-REC-09).
pub struct SimEnclave<S, O, V, P, R> {
    engine: Mutex<Engine<S, O, V, P, R>>,
}

impl<S, O, V, P, R> SimEnclave<S, O, V, P, R> {
    /// Wraps an engine built in simulated mode.
    pub fn new(engine: Engine<S, O, V, P, R>) -> Self {
        SimEnclave {
            engine: Mutex::new(engine),
        }
    }
}

impl<S, O, V, P, R> SimEnclave<S, O, V, P, R> {
    fn engine(&self) -> Result<Guard<'_, S, O, V, P, R>, PortError> {
        self.engine.lock().map_err(|_| PortError::Internal)
    }
}

impl<S, O, V, P, R> ReconciliationEnclave for SimEnclave<S, O, V, P, R>
where
    S: Sealer,
    O: Opener,
    V: EvidenceVerification,
    P: OperatorProxy,
    R: RngCore + CryptoRng,
{
    fn attestation(&self) -> Result<AttestationDoc, PortError> {
        Ok(attestation_doc(&*self.engine()?))
    }

    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError> {
        if input.run_id != run {
            return Err(PortError::InvalidArgument);
        }
        let kind = match input.kind {
            SealedInputKind::FactorBook => InputKind::FactorBook,
            SealedInputKind::SupplierFacts => InputKind::SupplierFacts,
        };
        self.engine()?
            .submit(
                run,
                input.from,
                *input.reply_key.as_bytes(),
                kind,
                input.enc.as_slice(),
                input.ciphertext.as_slice(),
            )
            .map_err(port_error)
    }

    fn run_intent(
        &self,
        run: RunId,
        declared_invoices: u32,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<EnclaveIntentToken, PortError> {
        let mut engine = self.engine()?;
        let intent = engine
            .run_intent(run, declared_invoices, expiry, nonce)
            .map_err(port_error)?;
        Ok(EnclaveIntentToken {
            run_id: intent.run_id,
            declared_invoices: intent.declared_invoices,
            expiry: intent.expiry,
            nonce: intent.nonce,
            enclave_key: Ed25519PublicKey::from_bytes(intent.enclave_key),
            attestation: attestation_doc(&engine),
            signature: Ed25519Signature::from_bytes(intent.signature),
        })
    }

    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError> {
        let computed = self.engine()?.compute(run).map_err(port_error)?;
        Ok(SignedRunOutput {
            run_id: computed.run_id,
            signer: Ed25519PublicKey::from_bytes(computed.signer),
            simulated: computed.simulated,
            outputs: computed
                .outputs
                .into_iter()
                .map(|o| SignedRecipientOutput {
                    recipient: o.recipient,
                    sealed: SealedOutput {
                        enc: HexBytes::new(o.enc),
                        ciphertext: HexBytes::new(o.ciphertext),
                    },
                    digest: o.digest,
                    signature: Ed25519Signature::from_bytes(o.signature),
                })
                .collect(),
        })
    }
}

fn attestation_doc<S, O, V, P, R>(engine: &Engine<S, O, V, P, R>) -> AttestationDoc
where
    S: Sealer,
    O: Opener,
    V: EvidenceVerification,
    P: OperatorProxy,
    R: RngCore + CryptoRng,
{
    AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(engine.attestation_document()),
    }
}
