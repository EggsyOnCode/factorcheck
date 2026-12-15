//! Command DTOs (SRS 7.1; D-14). Every command carries an `idempotency_key` (SRS 7.1, NFR-07, FR-API-03)
//! and the authenticated `actor` (NFR-09: a factor acts only on its own purchases; the HTTP adapter fills
//! `actor` from `X-FactorCheck-Participant` after verifying the signature, the CLI from its key file;
//! D-49.8). Fields are public: these are plain data, validated by the use case.

use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    AlertId, Date, Ed25519PublicKey, EvidenceId, Instant, InvoiceKey, KeyEpoch, Money, Nonce,
    ParticipantId, ParticipantRole, ProgramId, ProgramTerms, PurchaseId, RunId, Tag,
};
use factorcheck_ports::{SealedInput, SourceRecord};
use serde::{Deserialize, Serialize};

/// Creates a program with the actor as supplier (`ProgramService::create_program`, FR-API-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateProgram {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller; becomes the program's supplier.
    pub actor: ParticipantId,
    /// Program terms.
    pub terms: ProgramTerms,
    /// Current key epoch.
    pub key_epoch: KeyEpoch,
}

/// Registers a participant and optionally adds it to a program (`ProgramService::register_participant`,
/// FR-API-01, D-07). The `ParticipantId` is derived from `signing_key` (D-49.2), so the
/// request is self-authenticating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterParticipant {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller (equals the derived ID for a self-registration).
    pub actor: ParticipantId,
    /// Program to join, if any.
    pub program_id: Option<ProgramId>,
    /// Role.
    pub role: ParticipantRole,
    /// Display label.
    pub label: String,
    /// Ed25519 request-signing key (D-07, D-12). Authenticates API requests only.
    pub signing_key: Ed25519PublicKey,
    /// The factor's per-program pseudonym public key (D-49.17), required for a factor that joins a
    /// program and absent otherwise. Distinct from `signing_key`; the matching private key is held by the
    /// `Signer` adapter on the factor's node (D-42) and signs leaves and intents. The `FactorPseudonym` is
    /// derived from (program, participant) per `docs/wire/encoding.md`.
    pub pseudonym_key: Option<Ed25519PublicKey>,
    /// Operator anchor-signing address (D-09); operators only.
    pub anchor_address: Option<[u8; 20]>,
}

/// Ingests adapter output as evidence and customer facts (`EvidenceService::ingest`, FR-SRC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestSourceRecords {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller.
    pub actor: ParticipantId,
    /// Program the records belong to.
    pub program_id: ProgramId,
    /// Records with evidence drafts and raw proofs.
    pub records: Vec<SourceRecord>,
}

/// Supplier offers an invoice to one factor (`FinancingService::submit_offer`, FR-FIN-01, D-06). The key
/// is in clear, supplier to that factor only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitOffer {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: the supplier.
    pub actor: ParticipantId,
    /// Program.
    pub program_id: ProgramId,
    /// Factor the offer is addressed to.
    pub factor: ParticipantId,
    /// Invoice key (clear).
    pub invoice_key: InvoiceKey,
    /// Face amount.
    pub face: Money,
    /// Requested advance.
    pub requested_advance: Money,
    /// Evidence IDs attached (FR-FIN-01).
    pub evidence_ids: Vec<EvidenceId>,
}

/// Records a receipt at the factor (`FinancingService::record_receipt`, FR-FIN-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordReceipt {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: the owning factor.
    pub actor: ParticipantId,
    /// Purchase.
    pub purchase_id: PurchaseId,
    /// Receipt date.
    pub date: Date,
    /// Amount received.
    pub amount: Money,
}

/// `ClosePurchase { reason }` (`FinancingService::close`, SRS 7.1, D-14): withdraw, buy-back or default. The
/// use case builds the release leaf and obtains its signature from the `Signer` port after the registration's
/// leaf index is known (D-42); system-driven settlement does the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePurchase {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: the owning factor.
    pub actor: ParticipantId,
    /// Purchase.
    pub purchase_id: PurchaseId,
    /// Withdrawn, Repurchased or Defaulted.
    pub reason: CloseReason,
}

/// Opens a registration intent (`RegistryService::open_intent`, FR-REG-05, D-07, D-42). The use case
/// validates ownership, purchase state and `expiry <= now + 10 min`, records it for quota accounting and
/// obtains the signed token from the `Signer` port (the factor's node holds the pseudonym key, D-42). The
/// `nonce` is chosen by the client so that outcomes stay deterministic (NFR-02, D-49.11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenRegistrationIntent {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: the owning factor.
    pub actor: ParticipantId,
    /// Purchase the registration is for.
    pub purchase_id: PurchaseId,
    /// Intent expiry.
    pub expiry: Instant,
    /// Fresh nonce.
    pub nonce: Nonce,
}

/// Registers a tag for a purchase (`RegistryService::register`, FR-REG-04, FR-REG-07, D-04, D-30, D-42). The
/// factor client computed the tag with the operators; the use case builds the register leaf and obtains its
/// signature from the `Signer` port. A duplicate tag is rejected with
/// `AppError::Registry(DuplicateRegistration)` and no leaf is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// Idempotency key; a replay of a rejection returns the same rejection (D-30, NFR-07).
    pub idempotency_key: String,
    /// Authenticated caller: the owning factor.
    pub actor: ParticipantId,
    /// Purchase being registered.
    pub purchase_id: PurchaseId,
    /// Tag the operators produced for the purchase's invoice key (FR-REG-02, FR-REC-04).
    pub tag: Tag,
}

/// Schedules a reconciliation run (`ReconciliationService::schedule`, FR-REC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleRun {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller.
    pub actor: ParticipantId,
    /// Program.
    pub program_id: ProgramId,
    /// Period to reconcile.
    pub period: RunPeriod,
}

/// Submits a participant's sealed input to a run (`ReconciliationService::submit_input`, FR-REC-01,
/// D-10). Addition beyond SRS 7.1 required by FR-API-01 "reconciliation run" (D-49.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitSealedInput {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: a program participant.
    pub actor: ParticipantId,
    /// Run.
    pub run_id: RunId,
    /// HPKE-sealed input.
    pub input: SealedInput,
}

/// `ConsentToDisclose{alert_id}` (`ReconciliationService::consent`, D-10, FR-ALR-01): one factor's consent
/// to reveal its identity for a duplicate alert; identity is revealed only after both consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentToDisclose {
    /// Idempotency key.
    pub idempotency_key: String,
    /// Authenticated caller: the alert's recipient.
    pub actor: ParticipantId,
    /// Alert consented for.
    pub alert_id: AlertId,
}
