//! The use cases over HTTP: what the CLI uses against a running node (FR-API-02, FR-API-01).

use crate::NodeError;
use ed25519_dalek::SigningKey;
use factorcheck_app::{
    AlertView, AuditReport, ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService,
    EvidenceView, FinancingService, IngestSourceRecords, OpenRegistrationIntent, ProgramService,
    PurchaseView, ReconciliationService, RecordReceipt, Register, RegisterParticipant,
    RegistryService, RunView, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_domain::shared::{
    ConsistencyProof, EvidenceId, InclusionProof, LeafIndex, ParticipantId, ProgramId, PurchaseId,
    RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_ports::{AppError, AttestationDoc, Clock, IntentToken, SignedAnchor};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// Implements every driving port by sending signed requests to a node's HTTP API (`docs/api.md`). A command is
/// signed with the key of its `actor` (or `as_party`) from the keyring; an actor without a key fails with
/// `AppError::Unauthenticated` before anything is sent. An error response maps back to the `AppError` with the
/// same `code()`. Public log routes need no key.
pub struct RemoteServices {
    _private: (),
}

impl RemoteServices {
    /// A client for the API at `addr`. `clock` stamps requests; `nonce_seed` makes the request nonces
    /// deterministic (NFR-02).
    pub fn new(
        addr: SocketAddr,
        keyring: BTreeMap<ParticipantId, SigningKey>,
        clock: Arc<dyn Clock + Send + Sync>,
        nonce_seed: [u8; 32],
    ) -> RemoteServices {
        let _ = (addr, keyring, clock, nonce_seed);
        todo!("L4node: RemoteServices::new")
    }
}

/// Parses a keyring file: a JSON object `{"<participant id hex32>": "<ed25519 request-signing seed hex64>"}`.
pub fn keyring_from_json(text: &str) -> Result<BTreeMap<ParticipantId, SigningKey>, NodeError> {
    let _ = text;
    todo!("L4node: keyring_from_json")
}

impl ProgramService for RemoteServices {
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/programs")
    }
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/participants")
    }
}

impl EvidenceService for RemoteServices {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/programs/{{id}}/evidence")
    }
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        let _ = (id, as_party);
        todo!("L4node: GET /v1/evidence/{{id}}")
    }
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        let _ = (id, as_party);
        todo!("L4node: POST /v1/evidence/{{id}}/verify")
    }
}

impl FinancingService for RemoteServices {
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/programs/{{id}}/offers")
    }
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/purchases/{{id}}/receipts")
    }
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/purchases/{{id}}/close")
    }
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        let _ = (id, as_party);
        todo!("L4node: GET /v1/purchases/{{id}}")
    }
}

impl RegistryService for RemoteServices {
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/purchases/{{id}}/intents")
    }
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/purchases/{{id}}/registrations")
    }
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError> {
        let _ = (program, at);
        todo!("L4node: GET /v1/programs/{{id}}/log/audit")
    }
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        let _ = (program, index, size);
        todo!("L4node: GET /v1/programs/{{id}}/log/inclusion")
    }
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        let _ = (program, old, new);
        todo!("L4node: GET /v1/programs/{{id}}/log/consistency")
    }
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        let _ = program;
        todo!("L4node: GET /v1/programs/{{id}}/anchors/latest")
    }
}

impl ReconciliationService for RemoteServices {
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/programs/{{id}}/runs")
    }
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError> {
        let _ = (id, as_party);
        todo!("L4node: GET /v1/runs/{{id}}")
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        todo!("L4node: GET /v1/enclave/attestation")
    }
    fn submit_input(&self, cmd: SubmitSealedInput) -> Result<(), AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/runs/{{id}}/inputs")
    }
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        let _ = cmd;
        todo!("L4node: POST /v1/alerts/{{id}}/consent")
    }
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        let _ = as_party;
        todo!("L4node: GET /v1/alerts")
    }
}
