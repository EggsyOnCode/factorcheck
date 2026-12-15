//! Simulated enclave adapter: the in-process `ReconciliationEnclave` over `factorcheck_enclave::Engine`
//! (FR-REC-09, SRS 7.3). L3c API SKELETON written by the test author; bodies are `todo!`.
#![forbid(unsafe_code)]

use factorcheck_domain::reconciliation::EvidenceVerification;
use factorcheck_domain::shared::{Instant, Nonce, RunId};
use factorcheck_enclave::{Engine, Opener, OperatorProxy, Sealer};
use factorcheck_ports::{
    AttestationDoc, EnclaveIntentToken, PortError, ReconciliationEnclave, SealedInput,
    SignedRunOutput,
};
use rand_core::{CryptoRng, RngCore};
use std::sync::Mutex;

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

impl<S, O, V, P, R> ReconciliationEnclave for SimEnclave<S, O, V, P, R>
where
    S: Sealer,
    O: Opener,
    V: EvidenceVerification,
    P: OperatorProxy,
    R: RngCore + CryptoRng,
{
    fn attestation(&self) -> Result<AttestationDoc, PortError> {
        let _ = &self.engine;
        todo!("L3c: FR-REC-09")
    }

    fn submit(&self, _run: RunId, _input: SealedInput) -> Result<(), PortError> {
        todo!("L3c: FR-REC-01")
    }

    fn run_intent(
        &self,
        _run: RunId,
        _declared_invoices: u32,
        _expiry: Instant,
        _nonce: Nonce,
    ) -> Result<EnclaveIntentToken, PortError> {
        todo!("L3c: FR-REC-04, D-43")
    }

    fn compute(&self, _run: RunId) -> Result<SignedRunOutput, PortError> {
        todo!("L3c: FR-REC-06, FR-REC-09, FR-REC-10")
    }
}
