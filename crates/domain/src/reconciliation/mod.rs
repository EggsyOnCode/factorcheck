//! Reconciliation context: ReconciliationRun, Alert, run inputs and outputs, cross-factor checks (SRS 3.1,
//! 3.2, 5.2; FR-REC-01 to FR-REC-10, FR-ALR-01 to FR-ALR-03, I7 to I10; D-01, D-04, D-10, D-11, D-28,
//! D-29). Lane L3c implements; the enclave reuses these pure checks (SRS 6.1).
//!
//! The plaintext of a `SealedInput` is the canonical JSON (D-28) of [`FactorInput`] or [`SupplierInput`]
//! (`docs/wire/sealed-input.md`); the signed unit of an output is the canonical JSON of [`RunOutput`]
//! (`docs/wire/canonical-json.md`).

mod canon;
mod check;

use crate::events::{AggregateId, Event, EventPayload, ReconciliationPublished};
use crate::shared::{
    AlertId, BasisPoints, CustomerId, CustomerPseudonym, Date, DomainError, EvidenceGrade,
    EvidenceMethod, FactorPseudonym, HexBytes, InclusionProof, Instant, InvoiceKey, InvoiceStatus,
    LeafIndex, Money, MoneyError, ParticipantId, ProgramId, PurchaseId, RatioBucket, RunId,
    SourceId, SourceType, Tag, TreeSize,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Reconciliation errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReconciliationError {
    /// Transition not allowed from the current state (SRS 5.2, `ErrInvalidTransition`).
    #[error("invalid run transition")]
    InvalidTransition,
    /// Inputs are inconsistent (mixed currencies, unknown tag, duplicate purchase) (FR-REC-01, FR-REC-04).
    #[error("invalid reconciliation input")]
    InvalidInput,
    /// The party is not a recipient of this alert, or already consented (D-10).
    #[error("consent not allowed")]
    ConsentNotAllowed,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Money arithmetic failed.
    #[error(transparent)]
    Money(#[from] MoneyError),
}

impl ReconciliationError {
    /// Stable code, `reconciliation.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            ReconciliationError::InvalidTransition => "reconciliation.invalid_transition",
            ReconciliationError::InvalidInput => "reconciliation.invalid_input",
            ReconciliationError::ConsentNotAllowed => "reconciliation.consent_not_allowed",
            ReconciliationError::Domain(e) => e.code(),
            ReconciliationError::Money(e) => e.code(),
        }
    }
}

string_enum! {
    /// Reconciliation run states (SRS 5.2).
    pub enum RunState {
        /// Created for a period.
        Scheduled => "scheduled",
        /// Collecting sealed inputs.
        Collecting => "collecting",
        /// Enclave computing.
        Computing => "computing",
        /// Signed outputs published.
        Published => "published",
        /// Failed on attestation or input errors.
        Failed => "failed",
    }
}

string_enum! {
    /// Why a run failed (SRS 5.2 "Failed on attestation or input errors").
    pub enum RunFailure {
        /// Attestation did not verify (FR-REC-02, I11).
        AttestationInvalid => "attestation_invalid",
        /// Inputs missing at the deadline or malformed.
        InputsInvalid => "inputs_invalid",
        /// The enclave failed to compute.
        ComputeFailed => "compute_failed",
    }
}

/// Reconciliation period, inclusive calendar days.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RunPeriod {
    /// First day of the period.
    pub start: Date,
    /// Last day of the period.
    pub end: Date,
}

fixed_bytes! {
    /// SHA-256 over the canonical JSON of a `RunOutput` (FR-REC-10, D-10, D-28).
    #[derive(Debug)]
    ResultDigest, 32
}

/// ReconciliationRun aggregate: one per program per period (SRS 3.2). Holds the encrypted input references
/// and the result digest; the attestation and signed outputs live in the enclave port DTOs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationRun {
    id: RunId,
    program_id: ProgramId,
    period: RunPeriod,
    state: RunState,
    result_digest: Option<ResultDigest>,
    simulated: bool,
    failure: Option<RunFailure>,
    version: u64,
}

impl ReconciliationRun {
    /// New run in `Scheduled` (SRS 5.2).
    pub fn schedule(
        id: RunId,
        program_id: ProgramId,
        period: RunPeriod,
        _now: Instant,
    ) -> ReconciliationRun {
        ReconciliationRun {
            id,
            program_id,
            period,
            state: RunState::Scheduled,
            result_digest: None,
            simulated: false,
            failure: None,
            version: 0,
        }
    }

    /// Run identifier.
    pub fn id(&self) -> &RunId {
        &self.id
    }

    /// Owning program.
    pub fn program_id(&self) -> &ProgramId {
        &self.program_id
    }

    /// Period covered.
    pub fn period(&self) -> RunPeriod {
        self.period
    }

    /// Current state.
    pub fn state(&self) -> RunState {
        self.state
    }

    /// Digest of the published outputs.
    pub fn result_digest(&self) -> Option<&ResultDigest> {
        self.result_digest.as_ref()
    }

    /// True when computed in simulated mode (FR-REC-09).
    pub fn simulated(&self) -> bool {
        self.simulated
    }

    /// Failure reason when Failed.
    pub fn failure(&self) -> Option<RunFailure> {
        self.failure
    }

    /// Optimistic-concurrency version as loaded (NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Scheduled to Collecting at period end.
    pub fn start_collecting(&mut self, _now: Instant) -> Result<(), ReconciliationError> {
        self.transition(RunState::Scheduled, RunState::Collecting)
    }

    /// Collecting to Computing when all inputs or the deadline arrive.
    pub fn start_computing(&mut self, _now: Instant) -> Result<(), ReconciliationError> {
        self.transition(RunState::Collecting, RunState::Computing)
    }

    /// Computing to Published with the result digest; raises `ReconciliationPublished`.
    pub fn publish(
        &mut self,
        digest: ResultDigest,
        simulated: bool,
        now: Instant,
    ) -> Result<Vec<Event>, ReconciliationError> {
        self.transition(RunState::Computing, RunState::Published)?;
        self.result_digest = Some(digest);
        self.simulated = simulated;
        let payload = EventPayload::ReconciliationPublished(ReconciliationPublished {
            run_id: self.id,
            program_id: self.program_id,
            result_digest: *digest.as_bytes(),
            simulated,
        });
        Ok(vec![Event::new(
            AggregateId::Run(self.id),
            self.version,
            now,
            payload,
        )])
    }

    /// Any non-terminal state to Failed.
    pub fn fail(&mut self, reason: RunFailure, _now: Instant) -> Result<(), ReconciliationError> {
        match self.state {
            RunState::Scheduled | RunState::Collecting | RunState::Computing => {
                self.state = RunState::Failed;
                self.failure = Some(reason);
                Ok(())
            }
            RunState::Published | RunState::Failed => Err(ReconciliationError::InvalidTransition),
        }
    }

    fn transition(&mut self, from: RunState, to: RunState) -> Result<(), ReconciliationError> {
        if self.state != from {
            return Err(ReconciliationError::InvalidTransition);
        }
        self.state = to;
        Ok(())
    }
}

/// One receipt a factor recorded (FR-REC-01, I9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEntry {
    /// Date the factor received money.
    pub date: Date,
    /// Amount received.
    pub amount: Money,
}

/// One active purchase in a factor's book (FR-REC-01: tag, outstanding amount, receipts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseEntry {
    /// Purchase identifier.
    pub purchase_id: PurchaseId,
    /// Registered tag (the join key, FR-REC-04).
    pub tag: Tag,
    /// Face amount (denominator of the attributable amount, D-01).
    pub face: Money,
    /// Outstanding amount (I8, factor side, rounded up on comparison).
    pub outstanding: Money,
    /// Receipts recorded against the purchase.
    pub receipts: Vec<ReceiptEntry>,
}

/// Plaintext sealed input of one factor (FR-REC-01): its active purchases. A factor never sends another
/// factor's data (NFR-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorInput {
    /// Run the input belongs to.
    pub run_id: RunId,
    /// Program.
    pub program_id: ProgramId,
    /// Sending factor (also the output recipient).
    pub participant: ParticipantId,
    /// The factor's pseudonym in this program.
    pub factor: FactorPseudonym,
    /// Active purchases.
    pub purchases: Vec<PurchaseEntry>,
}

/// One evidence item re-verified inside the enclave (FR-REC-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// Source identifier.
    pub source_id: SourceId,
    /// Source type.
    pub source_type: SourceType,
    /// Method.
    pub method: EvidenceMethod,
    /// Capture time.
    pub captured_at: Instant,
    /// Whether the source reports payment at all (D-47). False for sources that do not reliably report
    /// Paid (cXML, FR-SRC-04): a status that would give `NotPaid` then gives `Unknown`.
    pub paid_status_reported: bool,
    /// Raw proof bytes: the TLSNotary presentation or the signed message, verified inside the enclave by the
    /// [`EvidenceVerification`] seam (D-44, FR-REC-03); the host never vouches for a grade.
    pub proof: HexBytes,
}

/// One invoice of the supplier's customer-side facts (FR-REC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvoiceEntry {
    /// Invoice key in clear to the enclave; it obtains the tag through the operator protocol (FR-REC-04).
    pub invoice_key: InvoiceKey,
    /// Customer-side status.
    pub status: InvoiceStatus,
    /// Customer-approved amount.
    pub approved: Option<Money>,
    /// Paid amount.
    pub paid: Money,
    /// Customer paid date, if known (I9 window start).
    pub paid_date: Option<Date>,
    /// Credited amount (I10).
    pub credited: Money,
    /// Evidence proofs the enclave verifies itself (FR-REC-03, D-44). There is no grade field in the
    /// input: the grade and the facts are the result of [`EvidenceVerification::verified_evidence`], and entries below the
    /// program minimum grade are ignored (FR-REC-03).
    pub evidence: Vec<EvidenceItem>,
}

/// Customer-side section of the supplier input (I8, I9, I10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerSection {
    /// Customer identity (never leaves the enclave; outputs use the pseudonym, D-01, D-10).
    pub customer: CustomerId,
    /// Opening receivables for the period (I10).
    pub opening_receivable: Money,
    /// Closing receivables for the period (I10).
    pub closing_receivable: Money,
    /// Invoices with customer-side facts.
    pub invoices: Vec<InvoiceEntry>,
}

fixed_bytes! {
    /// Per-program HMAC secret for customer pseudonyms (D-01, D-49.4). Hex on the wire inside the sealed
    /// input only; `Debug` is redacted (NFR-05).
    PseudonymSecret, 32
}

impl std::fmt::Debug for PseudonymSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PseudonymSecret(redacted)")
    }
}

/// Plaintext sealed input of the supplier (FR-REC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplierInput {
    /// Run the input belongs to.
    pub run_id: RunId,
    /// Program.
    pub program_id: ProgramId,
    /// Supplier (also the output recipient).
    pub participant: ParticipantId,
    /// Period covered.
    pub period: RunPeriod,
    /// Per-program secret for `CustomerPseudonym::derive` (D-49.4).
    pub pseudonym_secret: PseudonymSecret,
    /// Customers with their facts.
    pub customers: Vec<CustomerSection>,
}

/// Parameters of the checks (config keys of NFR-13, program terms D-06, D-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunParams {
    /// Minimum evidence grade for facts used (FR-REC-03).
    pub min_grade: EvidenceGrade,
    /// Remittance window in business days, end inclusive (I9, D-11).
    pub remittance_window_business_days: u32,
    /// Business-day holidays from the versioned calendar (D-11).
    pub holidays: Vec<Date>,
    /// Roll-forward tolerance (I10).
    pub roll_forward_tolerance: Money,
    /// Inclusive upper bounds of the disclosure buckets in bp (D-10).
    pub bucket_bounds_bp: Vec<u16>,
    /// Program-level concentration limit (FR-REC-05, D-06).
    pub concentration_limit: BasisPoints,
}

string_enum! {
    /// Alert types (SRS 3.4, FR-REC-05 to FR-REC-08, FR-ALR-01).
    pub enum AlertKind {
        /// A registration was rejected as a duplicate (FR-ALR-01).
        DuplicateDetected => "duplicate_detected",
        /// I8 violated.
        OverAdvanceDetected => "over_advance_detected",
        /// I9 violated.
        RemittanceBreakDetected => "remittance_break_detected",
        /// I10 violated.
        RollForwardBreakDetected => "roll_forward_break_detected",
        /// A factor receipt for an invoice the customer has not paid (FR-REC-08).
        EarlyRepaymentFlag => "early_repayment_flag",
        /// Program concentration limit exceeded (FR-REC-05).
        ConcentrationLimitBreach => "concentration_limit_breach",
        /// Payment state Unknown: reported as Unknown, never as a break (FR-REC-07).
        RemittanceUnknown => "remittance_unknown",
        /// D-55: a purchase that matches no usable supplier invoice.
        UnmatchedPurchase => "unmatched_purchase",
        /// "Run completed, no alerts" for an unaffected party (FR-REC-06).
        RunCompleted => "run_completed",
    }
}

/// Alert body per recipient and disclosure policy (FR-REC-06, FR-ALR-01, FR-ALR-02, D-04, D-10, D-29).
/// Each variant states exactly what that recipient may see; nothing else is ever included (I7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AlertContent {
    /// D-04 (a), to the rejected factor: its own purchase ID, the tag, the winning leaf index, an
    /// inclusion proof for that leaf at the current tree size, and the tree size up to which no release leaf
    /// for it exists.
    DuplicateRejected {
        /// The rejected factor's own purchase.
        purchase_id: PurchaseId,
        /// The duplicated tag.
        tag: Tag,
        /// Leaf index of the winning registration.
        winning_leaf_index: LeafIndex,
        /// Inclusion proof of the winning leaf at the current size.
        inclusion_proof: InclusionProof,
        /// Tree size up to which no release leaf for the winning registration exists.
        no_release_through: TreeSize,
    },
    /// D-04 (b), to the winning factor: the tag, its own leaf index and the time of the rejected attempt.
    DuplicateWinner {
        /// The duplicated tag.
        tag: Tag,
        /// The winner's own leaf index.
        leaf_index: LeafIndex,
        /// When the rejected append was attempted.
        attempted_at: Instant,
    },
    /// D-29, to the supplier: the tag and the attempt time; no factor identities, purchase IDs or proofs.
    DuplicateSupplier {
        /// The duplicated tag.
        tag: Tag,
        /// When the rejected append was attempted.
        attempted_at: Instant,
    },
    /// I8, to an affected factor: customer pseudonym, its own affected purchase IDs, bucketed ratio.
    OverAdvance {
        /// Customer pseudonym (D-01).
        customer: CustomerPseudonym,
        /// The recipient's own affected purchases.
        purchase_ids: Vec<PurchaseId>,
        /// Bucketed breach ratio (D-10).
        bucket: RatioBucket,
    },
    /// I9, to the owning factor.
    RemittanceBreak {
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// The recipient's own affected purchases.
        purchase_ids: Vec<PurchaseId>,
        /// Bucketed breach ratio.
        bucket: RatioBucket,
    },
    /// FR-REC-05 concentration, to an affected factor.
    ConcentrationBreach {
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// The recipient's own affected purchases.
        purchase_ids: Vec<PurchaseId>,
        /// Bucketed breach ratio.
        bucket: RatioBucket,
    },
    /// I10, to the supplier or an affected factor.
    RollForwardBreak {
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// Bucketed breach ratio.
        bucket: RatioBucket,
    },
    /// FR-REC-08, to the factor that received the repayment.
    EarlyRepayment {
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// The recipient's own purchases.
        purchase_ids: Vec<PurchaseId>,
    },
    /// FR-REC-07, to the owning factor: payment state Unknown, not a break.
    RemittanceUnknown {
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// The recipient's own purchases.
        purchase_ids: Vec<PurchaseId>,
    },
    /// D-55, to the owning factor: its own purchases that match no usable supplier invoice. No customer, no bucket.
    UnmatchedPurchase {
        /// The recipient's own purchases, ascending.
        purchase_ids: Vec<PurchaseId>,
    },
    /// D-55, to the supplier: some purchase is unmatched; no factor identity, purchase ID or count.
    UnmatchedSupplier,
    /// D-29, to the supplier: alert type, customer pseudonym and bucketed ratio only.
    SupplierNotice {
        /// The alert type being notified.
        kind: AlertKind,
        /// Customer pseudonym.
        customer: CustomerPseudonym,
        /// Bucketed ratio when the type has one.
        bucket: Option<RatioBucket>,
    },
    /// FR-REC-06: "run completed, no alerts".
    RunCompleted,
}

impl AlertContent {
    /// The alert type of this content.
    pub fn kind(&self) -> AlertKind {
        match self {
            AlertContent::DuplicateRejected { .. }
            | AlertContent::DuplicateWinner { .. }
            | AlertContent::DuplicateSupplier { .. } => AlertKind::DuplicateDetected,
            AlertContent::OverAdvance { .. } => AlertKind::OverAdvanceDetected,
            AlertContent::RemittanceBreak { .. } => AlertKind::RemittanceBreakDetected,
            AlertContent::ConcentrationBreach { .. } => AlertKind::ConcentrationLimitBreach,
            AlertContent::RollForwardBreak { .. } => AlertKind::RollForwardBreakDetected,
            AlertContent::EarlyRepayment { .. } => AlertKind::EarlyRepaymentFlag,
            AlertContent::RemittanceUnknown { .. } => AlertKind::RemittanceUnknown,
            AlertContent::UnmatchedPurchase { .. } | AlertContent::UnmatchedSupplier => {
                AlertKind::UnmatchedPurchase
            }
            AlertContent::SupplierNotice { kind, .. } => *kind,
            AlertContent::RunCompleted => AlertKind::RunCompleted,
        }
    }
}

string_enum! {
    /// Delivery status recorded append-only per alert (FR-ALR-03).
    pub enum DeliveryStatus {
        /// Recorded, not yet delivered.
        Pending => "pending",
        /// Delivered through the AlertSink.
        Delivered => "delivered",
        /// Delivery failed; retried on the next tick (D-14).
        Failed => "failed",
    }
}

/// Alert entity (SRS 3.1 Reconciliation, FR-ALR-03, D-10). Counterparty identity is revealed only when both
/// factors of a duplicate have consented (FR-ALR-01, D-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    id: AlertId,
    program_id: ProgramId,
    recipient: ParticipantId,
    content: AlertContent,
    raised_at: Instant,
    counterparty_alert: Option<AlertId>,
    consented: Vec<ParticipantId>,
}

impl Alert {
    /// Raises an alert for one recipient. `counterparty_alert` links the two alerts of one duplicate
    /// (D-04 (a) and (b)) so mutual consent can be evaluated.
    pub fn raise(
        id: AlertId,
        program_id: ProgramId,
        recipient: ParticipantId,
        content: AlertContent,
        counterparty_alert: Option<AlertId>,
        now: Instant,
    ) -> Alert {
        Alert {
            id,
            program_id,
            recipient,
            content,
            raised_at: now,
            counterparty_alert,
            consented: Vec::new(),
        }
    }

    /// Alert identifier.
    pub fn id(&self) -> &AlertId {
        &self.id
    }

    /// Program.
    pub fn program_id(&self) -> &ProgramId {
        &self.program_id
    }

    /// Recipient participant.
    pub fn recipient(&self) -> &ParticipantId {
        &self.recipient
    }

    /// Body.
    pub fn content(&self) -> &AlertContent {
        &self.content
    }

    /// When raised.
    pub fn raised_at(&self) -> Instant {
        self.raised_at
    }

    /// The paired alert of a duplicate, if any.
    pub fn counterparty_alert(&self) -> Option<&AlertId> {
        self.counterparty_alert.as_ref()
    }

    /// Participants that consented to disclose identity for this alert (D-10).
    pub fn consented(&self) -> &[ParticipantId] {
        &self.consented
    }

    /// `ConsentToDisclose{alert_id}` from `by`; only the recipient may consent (D-10).
    pub fn consent(&mut self, by: &ParticipantId) -> Result<(), ReconciliationError> {
        if by != &self.recipient || self.consented.contains(by) {
            return Err(ReconciliationError::ConsentNotAllowed);
        }
        self.consented.push(*by);
        Ok(())
    }
}

/// Signed unit of an output: what one recipient receives from a run (FR-REC-06, FR-REC-09, FR-REC-10).
/// Empty `alerts` means "run completed, no alerts".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunOutput {
    /// Run.
    pub run_id: RunId,
    /// Program.
    pub program_id: ProgramId,
    /// Period covered.
    pub period: RunPeriod,
    /// Recipient participant.
    pub recipient: ParticipantId,
    /// True when produced in simulated mode (FR-REC-09).
    pub simulated: bool,
    /// Alert bodies for this recipient only (I7).
    pub alerts: Vec<AlertContent>,
}

impl RunOutput {
    /// Canonical JSON bytes (D-28, `docs/wire/canonical-json.md`).
    pub fn to_canonical_json(&self) -> Vec<u8> {
        canon::output_json(self)
    }

    /// SHA-256 of [`RunOutput::to_canonical_json`] (D-10).
    pub fn digest(&self) -> ResultDigest {
        ResultDigest::from_bytes(Sha256::digest(self.to_canonical_json()).into())
    }
}

/// In-enclave evidence verification seam (D-44, FR-REC-03, I11). The enclave implements it with the
/// verification-only `tlsn-core` and `ed25519-dalek` crates; `evaluate` calls it for every [`EvidenceItem`] so
/// the grade is established inside the enclave, never taken from the host or the participant. Pure given its
/// inputs (the trust roots are fixed at construction).
pub trait EvidenceVerification {
    /// Verifies the item's presentation or signed message and returns everything the proof established:
    /// grade, capture time, customer, invoice key and the stated amounts and status (FR-SRC-02, D-05,
    /// D-s4-l4enclavefacts-1). An item that fails verification is an error and the engine ignores it.
    fn verified_evidence(
        &self,
        item: &EvidenceItem,
    ) -> Result<VerifiedEvidence, ReconciliationError>;
}

/// The status facts a verified item states (D-s4-l4enclavefacts-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedStatus {
    /// Customer-side status.
    pub status: InvoiceStatus,
    /// Paid amount, when stated.
    pub paid: Option<Money>,
    /// Customer paid date, when stated.
    pub paid_date: Option<Date>,
}

/// Everything one verified evidence item proved (D-s4-l4enclavefacts-1, FR-REC-03). The checks use these
/// values, never the ones the supplier typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedEvidence {
    /// Grade of the item (FR-SRC-02, D-05).
    pub grade: EvidenceGrade,
    /// Verified session or message time.
    pub captured_at: Instant,
    /// Customer derived from the verified facts.
    pub customer: CustomerId,
    /// Invoice key derived from the verified customer, PO and reference.
    pub invoice_key: InvoiceKey,
    /// Whether the source reports payment at all (D-47), from the source configuration.
    pub paid_status_reported: bool,
    /// Approved amount, when the item states it.
    pub approved: Option<Money>,
    /// Status facts, when the item states them.
    pub status: Option<VerifiedStatus>,
}

/// Runs I8, I9, I10, the early-repayment flag and the program concentration check over the joined inputs
/// and returns one output per recipient (FR-REC-05 to FR-REC-08, I7 to I10; D-01, D-11). Pure and
/// independent of input order (NFR-02). `tags` maps each supplier invoice key to the tag the enclave
/// obtained (FR-REC-04); `verifier` establishes each evidence grade inside the enclave (D-44) and entries
/// below `params.min_grade` are ignored (FR-REC-03). The returned plaintext outputs are sealed per recipient
/// by the enclave before leaving it (D-45).
pub fn evaluate(
    verifier: &dyn EvidenceVerification,
    params: &RunParams,
    tags: &BTreeMap<InvoiceKey, Tag>,
    supplier: &SupplierInput,
    factors: &[FactorInput],
    simulated: bool,
) -> Result<Vec<RunOutput>, ReconciliationError> {
    check::run(verifier, params, tags, supplier, factors, simulated)
}
