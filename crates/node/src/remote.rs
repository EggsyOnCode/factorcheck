//! The use cases over HTTP: what the CLI uses against a running node (FR-API-02, FR-API-01).

use crate::net::exchange;
use crate::signer::seed_entries;
use crate::NodeError;
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use factorcheck_app::{
    AlertView, AuditReport, ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService,
    EvidenceView, FinancingService, IngestSourceRecords, OpenRegistrationIntent, ProgramService,
    PurchaseView, ReconciliationService, RecordReceipt, Register, RegisterParticipant,
    RegistryService, RunView, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_domain::evidence::EvidenceError;
use factorcheck_domain::financing::FinancingError;
use factorcheck_domain::participants::ParticipantsError;
use factorcheck_domain::program::ProgramError;
use factorcheck_domain::receivables::ReceivablesError;
use factorcheck_domain::reconciliation::ReconciliationError;
use factorcheck_domain::registry::RegistryError;
use factorcheck_domain::shared::{
    ConsistencyProof, DomainError, EvidenceId, HexBytes, InclusionProof, Instant, LeafIndex,
    MerkleRoot, MoneyError, Nonce, ParticipantId, ProgramId, PurchaseId, RegistrationReceipt,
    RunId, TreeSize,
};
use factorcheck_http::request_signing_message;
use factorcheck_ports::{
    AnchorSignature, AppError, AttestationDoc, Clock, IntentToken, PortError, SignedAnchor,
    SourceError, VerifyError,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Implements every driving port by sending signed requests to a node's HTTP API (`docs/api.md`). A command is
/// signed with the key of its `actor` (or `as_party`) from the keyring; an actor without a key fails with
/// `AppError::Unauthenticated` before anything is sent. An error response maps back to the `AppError` with the
/// same `code()`. Public log routes need no key.
pub struct RemoteServices {
    addr: SocketAddr,
    keyring: BTreeMap<ParticipantId, SigningKey>,
    clock: Arc<dyn Clock + Send + Sync>,
    nonce_seed: [u8; 32],
    counter: AtomicU64,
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
        RemoteServices {
            addr,
            keyring,
            clock,
            nonce_seed,
            counter: AtomicU64::new(0),
        }
    }

    /// 16 fresh bytes, deterministic in (seed, call count).
    fn next_nonce(&self) -> [u8; 16] {
        let mut hasher = Sha256::new();
        hasher.update(self.nonce_seed);
        hasher.update(self.counter.fetch_add(1, Ordering::SeqCst).to_be_bytes());
        let digest = hasher.finalize();
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&digest[..16]);
        nonce
    }

    /// One request. With an `actor` it is signed with that actor's key from the keyring (a missing key fails
    /// before any connection); without one it is a public request. A POST carries an idempotency key.
    fn send(
        &self,
        actor: Option<ParticipantId>,
        method: &str,
        target: &str,
        body: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value, AppError> {
        let signing = match actor {
            Some(id) => Some((id, self.keyring.get(&id).ok_or(AppError::Unauthenticated)?)),
            None => None,
        };
        let bytes = body.map(|b| b.to_string()).unwrap_or_default();
        let mut headers = Vec::new();
        if !bytes.is_empty() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        if let Some((id, key)) = signing {
            let nonce = Nonce::from_bytes(self.next_nonce()).to_hex();
            let timestamp = self.clock.now().millis().to_string();
            let idempotency_key = match (method, idempotency_key) {
                ("POST", None) => Some(format!("auto-{nonce}")),
                (_, given) => given.map(str::to_string),
            };
            let message = request_signing_message(
                method,
                target,
                bytes.as_bytes(),
                &timestamp,
                &nonce,
                idempotency_key.as_deref(),
            );
            let signature = HexBytes::new(key.sign(&message).to_bytes().to_vec()).to_hex();
            headers.push(("X-FactorCheck-Participant".to_string(), id.to_hex()));
            headers.push(("X-FactorCheck-Timestamp".to_string(), timestamp));
            headers.push(("X-FactorCheck-Nonce".to_string(), nonce));
            headers.push(("X-FactorCheck-Signature".to_string(), signature));
            if let Some(key) = idempotency_key {
                headers.push(("Idempotency-Key".to_string(), key));
            }
        }
        let reply = exchange(self.addr, method, target, &headers, bytes.as_bytes())
            .map_err(|_| AppError::Port(PortError::Unavailable))?;
        let parsed: Value = if reply.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&reply.body).map_err(|_| AppError::Port(PortError::Integrity))?
        };
        if reply.status < 400 {
            return Ok(parsed);
        }
        Err(app_error(&parsed["error"]))
    }

    fn post(
        &self,
        actor: ParticipantId,
        target: &str,
        key: Option<&str>,
        body: Value,
    ) -> Result<Value, AppError> {
        self.send(Some(actor), "POST", target, Some(body), key)
    }

    fn get(&self, actor: Option<ParticipantId>, target: &str) -> Result<Value, AppError> {
        self.send(actor, "GET", target, None, None)
    }
}

/// Parses a typed value out of an answer; an answer of the wrong shape is an integrity failure.
fn typed<T: DeserializeOwned>(value: Value) -> Result<T, AppError> {
    serde_json::from_value(value).map_err(|_| AppError::Port(PortError::Integrity))
}

/// `answer[name]` as a typed value.
fn field<T: DeserializeOwned>(answer: &Value, name: &str) -> Result<T, AppError> {
    typed(answer[name].clone())
}

/// Every error the API can answer with, built with empty details: the lookup table behind [`app_error`].
fn all_errors() -> Vec<AppError> {
    let mut all = vec![
        AppError::Conflict,
        AppError::Unauthenticated,
        AppError::Forbidden,
        AppError::NotFound,
        AppError::IdempotencyKeyReuse,
        AppError::InvalidRequest,
    ];
    for e in [
        DomainError::InvalidCustomerId,
        DomainError::InvalidReference,
        DomainError::InvalidBasisPoints,
        DomainError::InvalidDate,
        DomainError::InvalidLength,
        DomainError::InvalidHex,
        DomainError::UnknownVariant,
        DomainError::InvalidValue,
    ] {
        all.push(AppError::Domain(e));
    }
    for e in [
        MoneyError::Negative,
        MoneyError::CurrencyMismatch,
        MoneyError::Overflow,
        MoneyError::DivisionByZero,
    ] {
        all.push(AppError::Domain(DomainError::Money(e)));
    }
    all.extend(
        [
            ReceivablesError::StatusRegression,
            ReceivablesError::InvoiceRejected,
            ReceivablesError::EvidenceGradeTooLow,
            ReceivablesError::CustomerMismatch,
            ReceivablesError::UnknownTransform,
            ReceivablesError::InvalidProfile,
            ReceivablesError::InvalidNormalizedReference,
        ]
        .map(AppError::Receivables),
    );
    all.push(AppError::Evidence(EvidenceError::InvalidTransition));
    all.extend(
        [
            FinancingError::AmountMismatch,
            FinancingError::IneligibleStatus,
            FinancingError::StaleEvidence,
            FinancingError::GradeBelowMinimum,
            FinancingError::AdvanceExceedsRate,
            FinancingError::ConcentrationExceeded,
            FinancingError::RegistrationMismatch,
            FinancingError::InvalidTransition,
            FinancingError::NotSettleable,
        ]
        .map(AppError::Financing),
    );
    all.extend(
        [
            RegistryError::UnknownRegistration,
            RegistryError::AlreadyReleased,
            RegistryError::ReleaseTagMismatch,
            RegistryError::EpochMismatch,
            RegistryError::InvalidProof,
            RegistryError::AnchorNotMonotonic,
            RegistryError::UniquenessViolated,
        ]
        .map(AppError::Registry),
    );
    all.extend(
        [
            ReconciliationError::InvalidTransition,
            ReconciliationError::InvalidInput,
            ReconciliationError::ConsentNotAllowed,
        ]
        .map(AppError::Reconciliation),
    );
    all.extend(
        [
            ProgramError::DuplicateMember,
            ProgramError::UnknownMember,
            ProgramError::PseudonymRoleMismatch,
        ]
        .map(AppError::Program),
    );
    all.push(AppError::Participants(
        ParticipantsError::AnchorAddressRoleMismatch,
    ));
    all.extend(
        [
            PortError::NotFound,
            PortError::Conflict,
            PortError::Unavailable,
            PortError::Timeout,
            PortError::Integrity,
            PortError::RateLimited,
            PortError::IntentRejected,
            PortError::UnknownEpoch,
            PortError::InvalidArgument,
            PortError::Internal,
        ]
        .map(AppError::Port),
    );
    let field = || String::new();
    all.extend(
        [
            SourceError::UnsupportedTls,
            SourceError::AmbiguousField { field: field() },
            SourceError::RejectedField { field: field() },
            SourceError::UnmappedStatus,
            SourceError::UnknownPeppolCode,
            SourceError::TooManyDecimals { field: field() },
            SourceError::Malformed,
            SourceError::UnsupportedSchemaVersion,
            SourceError::ConfigInvalid,
            SourceError::Unavailable,
        ]
        .map(AppError::Source),
    );
    all.extend(
        [
            VerifyError::MalformedProof,
            VerifyError::NotarySignatureInvalid,
            VerifyError::SignatureInvalid,
            VerifyError::ServerNameMismatch,
            VerifyError::SessionStale,
            VerifyError::FieldsMismatch,
            VerifyError::UnsupportedTls,
            VerifyError::AttestationChainInvalid,
            VerifyError::PcrMismatch,
            VerifyError::UserDataBindingMismatch,
            VerifyError::SimulatedNotAccepted,
            VerifyError::OutputSignatureInvalid,
        ]
        .map(AppError::Verify),
    );
    all
}

/// The `AppError` an error body stands for: same `code()`; the duplicate rejection keeps its details. A code
/// this client does not know is `port.internal`.
fn app_error(error: &Value) -> AppError {
    let code = error["code"].as_str().unwrap_or_default();
    if code == "registry.duplicate_registration" {
        let details = &error["details"];
        return AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(details["winning_leaf_index"].as_u64().unwrap_or(0)),
            tree_size: TreeSize::new(details["tree_size"].as_u64().unwrap_or(0)),
        });
    }
    all_errors()
        .into_iter()
        .find(|e| e.code() == code)
        .unwrap_or(AppError::Port(PortError::Internal))
}

/// Parses a keyring file: a JSON object `{"<participant id hex32>": "<ed25519 request-signing seed hex64>"}`.
pub fn keyring_from_json(text: &str) -> Result<BTreeMap<ParticipantId, SigningKey>, NodeError> {
    seed_entries(text, "keyring file", |_, seed| {
        SigningKey::from_bytes(&seed)
    })
}

impl ProgramService for RemoteServices {
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError> {
        let body = json!({"terms": cmd.terms, "key_epoch": cmd.key_epoch});
        let answer = self.post(
            cmd.actor,
            "/v1/programs",
            Some(cmd.idempotency_key.as_str()),
            body,
        )?;
        field(&answer, "program_id")
    }
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        let body = json!({
            "role": cmd.role,
            "label": cmd.label,
            "signing_key": cmd.signing_key,
            "pseudonym_key": cmd.pseudonym_key,
            "anchor_address": cmd.anchor_address.map(|a| HexBytes::new(a.to_vec()).to_hex()),
            "program_id": cmd.program_id,
        });
        let answer = self.post(
            cmd.actor,
            "/v1/participants",
            Some(cmd.idempotency_key.as_str()),
            body,
        )?;
        field(&answer, "participant_id")
    }
}

impl EvidenceService for RemoteServices {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        let target = format!("/v1/programs/{}/evidence", cmd.program_id.to_hex());
        let body = json!({"records": cmd.records});
        let answer = self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)?;
        field(&answer, "evidence_ids")
    }
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        typed(self.get(Some(as_party), &format!("/v1/evidence/{}", id.to_hex()))?)
    }
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        let target = format!("/v1/evidence/{}/verify", id.to_hex());
        typed(self.post(as_party, &target, None, json!({}))?)
    }
}

impl FinancingService for RemoteServices {
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        let target = format!("/v1/programs/{}/offers", cmd.program_id.to_hex());
        let body = json!({
            "factor": cmd.factor,
            "invoice_key": cmd.invoice_key,
            "face": cmd.face,
            "requested_advance": cmd.requested_advance,
            "evidence_ids": cmd.evidence_ids,
        });
        let answer = self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)?;
        field(&answer, "purchase_id")
    }
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError> {
        let target = format!("/v1/purchases/{}/receipts", cmd.purchase_id.to_hex());
        let body = json!({"date": cmd.date, "amount": cmd.amount});
        self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)
            .map(|_| ())
    }
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        let target = format!("/v1/purchases/{}/close", cmd.purchase_id.to_hex());
        let body = json!({"reason": cmd.reason});
        self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)
            .map(|_| ())
    }
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        typed(self.get(Some(as_party), &format!("/v1/purchases/{}", id.to_hex()))?)
    }
}

impl RegistryService for RemoteServices {
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        let target = format!("/v1/purchases/{}/intents", cmd.purchase_id.to_hex());
        let body = json!({"expiry": cmd.expiry, "nonce": cmd.nonce});
        let answer = self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)?;
        Ok(IntentToken {
            factor: field(&answer, "factor")?,
            purchase_id: field(&answer, "purchase_id")?,
            expiry: field::<Instant>(&answer, "expiry")?,
            nonce: field(&answer, "nonce")?,
            signature: field(&answer, "signature")?,
        })
    }
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        let target = format!("/v1/purchases/{}/registrations", cmd.purchase_id.to_hex());
        let answer = self.post(
            cmd.actor,
            &target,
            Some(cmd.idempotency_key.as_str()),
            json!({"tag": cmd.tag}),
        )?;
        typed(answer)
    }
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError> {
        let target = format!(
            "/v1/programs/{}/log/audit?size={}",
            program.to_hex(),
            at.get()
        );
        typed(self.get(None, &target)?)
    }
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        let target = format!(
            "/v1/programs/{}/log/inclusion?index={}&size={}",
            program.to_hex(),
            index.get(),
            size.get()
        );
        typed(self.get(None, &target)?)
    }
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        let target = format!(
            "/v1/programs/{}/log/consistency?old={}&new={}",
            program.to_hex(),
            old.get(),
            new.get()
        );
        typed(self.get(None, &target)?)
    }
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        let target = format!("/v1/programs/{}/anchors/latest", program.to_hex());
        let answer = self.get(None, &target)?;
        if answer.is_null() {
            return Ok(None);
        }
        let mut signatures = Vec::new();
        for s in answer["signatures"].as_array().into_iter().flatten() {
            signatures.push(AnchorSignature {
                signer: fixed(&s["signer"])?,
                signature: fixed(&s["signature"])?,
            });
        }
        Ok(Some(SignedAnchor {
            program_id: field(&answer, "program_id")?,
            epoch: field(&answer, "epoch")?,
            size: field(&answer, "size")?,
            root: field::<MerkleRoot>(&answer, "root")?,
            nonce: field(&answer, "nonce")?,
            signatures,
        }))
    }
}

/// A fixed-size byte array written as hexadecimal text.
fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], AppError> {
    value
        .as_str()
        .and_then(|s| HexBytes::from_hex(s).ok())
        .and_then(|b| <[u8; N]>::try_from(b.as_slice()).ok())
        .ok_or(AppError::Port(PortError::Integrity))
}

impl ReconciliationService for RemoteServices {
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError> {
        let target = format!("/v1/programs/{}/runs", cmd.program_id.to_hex());
        let answer = self.post(
            cmd.actor,
            &target,
            Some(cmd.idempotency_key.as_str()),
            json!({"period": cmd.period}),
        )?;
        field(&answer, "run_id")
    }
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError> {
        typed(self.get(Some(as_party), &format!("/v1/runs/{}", id.to_hex()))?)
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        typed(self.get(None, "/v1/enclave/attestation")?)
    }
    fn submit_input(&self, cmd: SubmitSealedInput) -> Result<(), AppError> {
        let target = format!("/v1/runs/{}/inputs", cmd.run_id.to_hex());
        let body = serde_json::to_value(&cmd.input).map_err(|_| AppError::InvalidRequest)?;
        self.post(cmd.actor, &target, Some(cmd.idempotency_key.as_str()), body)
            .map(|_| ())
    }
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        let target = format!("/v1/alerts/{}/consent", cmd.alert_id.to_hex());
        typed(self.post(
            cmd.actor,
            &target,
            Some(cmd.idempotency_key.as_str()),
            json!({}),
        )?)
    }
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        field(&self.get(Some(as_party), "/v1/alerts")?, "alerts")
    }
}
