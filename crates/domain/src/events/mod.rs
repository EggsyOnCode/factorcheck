//! Domain events (SRS 3.4; D-04, D-14, D-30).
//!
//! Events are past-tense records with an event ID, aggregate ID, occurrence instant and payload. They are
//! returned by aggregate methods and by the application, written to the outbox inside the unit of work and
//! delivered after commit, in order, at least once (D-14); a domain method never dispatches. Identifiers
//! are derived deterministically (D-49.2, NFR-02).

use crate::shared::EVENT_ID_DOMAIN;
use crate::shared::{CustomerPseudonym, RejectReason};
use crate::shared::{
    EventId, EvidenceGrade, EvidenceId, EvidenceRejection, Instant, InvoiceKey, InvoiceStatus,
    KeyEpoch, LeafIndex, LeafType, MerkleRoot, Money, ParticipantId, ProgramId, PurchaseId,
    PurchaseOutcome, RatioBucket, RunId, Tag, TreeSize,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Which aggregate an event belongs to (SRS 3.4 "aggregate ID").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggregateId {
    /// An Invoice, identified by (program, invoice key) (FR-INV-01).
    Invoice {
        /// Owning program.
        program: ProgramId,
        /// Invoice key (clear, factor-local; never logged, NFR-05).
        key: InvoiceKey,
    },
    /// An EvidenceRecord.
    Evidence(EvidenceId),
    /// A Purchase.
    Purchase(PurchaseId),
    /// The TagLog of a program.
    TagLog(ProgramId),
    /// A ReconciliationRun.
    Run(RunId),
    /// A Program.
    Program(ProgramId),
}

/// Event envelope (SRS 3.4): ID, aggregate, instant, payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    id: EventId,
    aggregate: AggregateId,
    occurred_at: Instant,
    payload: EventPayload,
}

impl Event {
    /// Builds an envelope. The ID is derived as the first 16 bytes of
    /// `SHA-256(EVENT_ID_DOMAIN || aggregate || sequence || payload kind)`; `sequence` is the aggregate's
    /// version plus the index of the event in the batch, so replays and reruns give identical IDs (NFR-02).
    pub fn new(
        aggregate: AggregateId,
        sequence: u64,
        occurred_at: Instant,
        payload: EventPayload,
    ) -> Event {
        let mut hasher = Sha256::new();
        hasher.update(EVENT_ID_DOMAIN.as_bytes());
        match &aggregate {
            AggregateId::Invoice { program, key } => {
                hasher.update([0x01]);
                hasher.update(program.as_bytes());
                hasher.update(key.as_bytes());
            }
            AggregateId::Evidence(id) => {
                hasher.update([0x02]);
                hasher.update(id.as_bytes());
            }
            AggregateId::Purchase(id) => {
                hasher.update([0x03]);
                hasher.update(id.as_bytes());
            }
            AggregateId::TagLog(id) => {
                hasher.update([0x04]);
                hasher.update(id.as_bytes());
            }
            AggregateId::Run(id) => {
                hasher.update([0x05]);
                hasher.update(id.as_bytes());
            }
            AggregateId::Program(id) => {
                hasher.update([0x06]);
                hasher.update(id.as_bytes());
            }
        }
        hasher.update(sequence.to_be_bytes());
        hasher.update(payload.name().as_bytes());
        let digest = hasher.finalize();
        let mut id = [0u8; EventId::LEN];
        id.copy_from_slice(&digest[..EventId::LEN]);
        Event {
            id: EventId::from_bytes(id),
            aggregate,
            occurred_at,
            payload,
        }
    }

    /// Event identifier.
    pub fn id(&self) -> &EventId {
        &self.id
    }

    /// Owning aggregate.
    pub fn aggregate(&self) -> &AggregateId {
        &self.aggregate
    }

    /// When the event happened (a `now` passed in, never read from a clock).
    pub fn occurred_at(&self) -> Instant {
        self.occurred_at
    }

    /// The payload.
    pub fn payload(&self) -> &EventPayload {
        &self.payload
    }
}

/// Payload of every event in SRS 3.4, one variant per event name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventPayload {
    /// Receivables: a customer-side fact was accepted (consumed by Financing and Reconciliation).
    CustomerFactRecorded(CustomerFactRecorded),
    /// Evidence: verification succeeded (Financing moves the offer to Verified).
    EvidenceVerified(EvidenceVerified),
    /// Evidence: verification failed (Financing moves the offer to Rejected).
    EvidenceRejected(EvidenceRejected),
    /// Financing: an offer was submitted (Evidence verifies attachments).
    OfferSubmitted(OfferSubmitted),
    /// Registry: a register or release leaf was appended (Financing may activate).
    RegistrationAppended(RegistrationAppended),
    /// Registry: an append was rejected because the tag is already active (D-04, D-30).
    DuplicateDetected(DuplicateDetected),
    /// Financing: a purchase became Active (Reconciliation, Alerting).
    PurchaseActivated(PurchaseActivated),
    /// Financing: a purchase reached a terminal state (Registry releases the registration).
    PurchaseClosed(PurchaseClosed),
    /// Registry: an anchor was published on chain (audit trail).
    AnchorPublished(AnchorPublished),
    /// Reconciliation: a run published signed outputs (Alerting delivers).
    ReconciliationPublished(ReconciliationPublished),
    /// Reconciliation: I8 violated (Alerting).
    OverAdvanceDetected(OverAdvanceDetected),
    /// Reconciliation: I9 violated (Alerting).
    RemittanceBreakDetected(RemittanceBreakDetected),
    /// Reconciliation: I10 violated (Alerting).
    RollForwardBreakDetected(RollForwardBreakDetected),
}

impl EventPayload {
    /// Stable event name, the variant name in `UpperCamelCase`, for example `"DuplicateDetected"`.
    pub fn name(&self) -> &'static str {
        match self {
            EventPayload::CustomerFactRecorded(_) => "CustomerFactRecorded",
            EventPayload::EvidenceVerified(_) => "EvidenceVerified",
            EventPayload::EvidenceRejected(_) => "EvidenceRejected",
            EventPayload::OfferSubmitted(_) => "OfferSubmitted",
            EventPayload::RegistrationAppended(_) => "RegistrationAppended",
            EventPayload::DuplicateDetected(_) => "DuplicateDetected",
            EventPayload::PurchaseActivated(_) => "PurchaseActivated",
            EventPayload::PurchaseClosed(_) => "PurchaseClosed",
            EventPayload::AnchorPublished(_) => "AnchorPublished",
            EventPayload::ReconciliationPublished(_) => "ReconciliationPublished",
            EventPayload::OverAdvanceDetected(_) => "OverAdvanceDetected",
            EventPayload::RemittanceBreakDetected(_) => "RemittanceBreakDetected",
            EventPayload::RollForwardBreakDetected(_) => "RollForwardBreakDetected",
        }
    }
}

/// `CustomerFactRecorded` (Receivables; FR-INV-01, FR-INV-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerFactRecorded {
    /// Owning program.
    pub program_id: ProgramId,
    /// Invoice the fact applies to.
    pub invoice_key: InvoiceKey,
    /// Evidence behind the fact.
    pub evidence_id: EvidenceId,
    /// Grade of that evidence.
    pub grade: EvidenceGrade,
    /// Invoice status after applying the fact.
    pub status: InvoiceStatus,
}

/// `EvidenceVerified` (Evidence; FR-FIN-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerified {
    /// Verified record.
    pub evidence_id: EvidenceId,
    /// Grade assigned by the domain (FR-SRC-02).
    pub grade: EvidenceGrade,
}

/// `EvidenceRejected` (Evidence; FR-FIN-02, D-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRejected {
    /// Rejected record.
    pub evidence_id: EvidenceId,
    /// Why verification failed.
    pub reason: EvidenceRejection,
}

/// `OfferSubmitted` (Financing; FR-FIN-01). Carries no invoice key: the key travels point to point and is
/// never published (D-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfferSubmitted {
    /// New purchase.
    pub purchase_id: PurchaseId,
    /// Owning program.
    pub program_id: ProgramId,
    /// Factor the offer is addressed to.
    pub factor: ParticipantId,
    /// Evidence IDs attached to the offer (FR-FIN-01).
    pub evidence_ids: Vec<EvidenceId>,
}

/// `RegistrationAppended` (Registry; FR-REG-07, SRS 5.2 Registration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationAppended {
    /// Program whose log grew.
    pub program_id: ProgramId,
    /// Purchase that triggered the append, when known to the app (none for externally appended leaves).
    pub purchase_id: Option<PurchaseId>,
    /// Register or release.
    pub leaf_type: LeafType,
    /// Tag of the leaf.
    pub tag: Tag,
    /// Position assigned to the leaf.
    pub leaf_index: LeafIndex,
    /// Tree size after the append.
    pub tree_size: TreeSize,
    /// Root after the append.
    pub root: MerkleRoot,
}

/// `DuplicateDetected` (Registry; FR-REG-04, FR-ALR-01, D-04, D-30). One event per rejected append; no leaf
/// is written for the rejected registration, so the tree size and root are unchanged. The app builds it with
/// `now` from the Clock after the domain returned the registry error (D-30).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateDetected {
    /// Program whose log rejected the append.
    pub program_id: ProgramId,
    /// Leaf index of the winning (already active) registration (D-04).
    pub winning_leaf_index: LeafIndex,
    /// The duplicated tag.
    pub tag: Tag,
    /// The purchase whose registration was rejected (D-04).
    pub rejected_purchase_id: PurchaseId,
    /// When the rejected append was attempted (D-04; the winning factor receives this, FR-ALR-01 (b)).
    pub attempted_at: Instant,
    /// Tree size at rejection; unchanged by the rejection (D-04, scenarios 4 and 5).
    pub tree_size_at_rejection: TreeSize,
}

/// `PurchaseActivated` (Financing; I2, I3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseActivated {
    /// Activated purchase.
    pub purchase_id: PurchaseId,
    /// Owning program.
    pub program_id: ProgramId,
    /// Owning factor.
    pub factor: ParticipantId,
    /// Registered tag.
    pub tag: Tag,
    /// Face amount of the purchase.
    pub face: Money,
    /// Advance paid against it.
    pub advance: Money,
}

/// `PurchaseClosed` (Financing; FR-FIN-08, D-03). Raised for every terminal transition, including a
/// Rejected purchase without a registration, in which case `registration` is `None` and the registry
/// handler is a no-op (no release leaf).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseClosed {
    /// Closed purchase.
    pub purchase_id: PurchaseId,
    /// Owning program.
    pub program_id: ProgramId,
    /// Terminal state reached.
    pub outcome: PurchaseOutcome,
    /// Why a rejected purchase was rejected (D-06); `None` otherwise.
    pub reject_reason: Option<RejectReason>,
    /// Register leaf to release, when the purchase held a registration.
    pub registration: Option<LeafIndex>,
}

/// `AnchorPublished` (Registry; FR-REG-09, D-09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPublished {
    /// Program anchored.
    pub program_id: ProgramId,
    /// Key epoch of the anchor.
    pub epoch: KeyEpoch,
    /// Anchored tree size.
    pub size: TreeSize,
    /// Anchored root.
    pub root: MerkleRoot,
    /// Per-program nonce, latest plus one (D-09).
    pub nonce: u64,
    /// Transaction reference returned by the anchor adapter (hex of the tx hash).
    pub tx_ref: String,
}

/// `ReconciliationPublished` (Reconciliation; FR-REC-06, FR-REC-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationPublished {
    /// Published run.
    pub run_id: RunId,
    /// Owning program.
    pub program_id: ProgramId,
    /// SHA-256 over the canonical JSON of the outputs (D-10, D-28).
    pub result_digest: [u8; 32],
    /// True when produced in simulated mode (FR-REC-09).
    pub simulated: bool,
}

/// `OverAdvanceDetected` (Reconciliation; I8, FR-REC-05). Names the customer only by pseudonym (FR-REC-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverAdvanceDetected {
    /// Run that found it.
    pub run_id: RunId,
    /// Customer pseudonym (D-01).
    pub customer: CustomerPseudonym,
    /// Bucketed breach ratio (D-10).
    pub bucket: RatioBucket,
}

/// `RemittanceBreakDetected` (Reconciliation; I9, FR-REC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemittanceBreakDetected {
    /// Run that found it.
    pub run_id: RunId,
    /// Customer pseudonym.
    pub customer: CustomerPseudonym,
    /// Bucketed breach ratio.
    pub bucket: RatioBucket,
}

/// `RollForwardBreakDetected` (Reconciliation; I10, FR-REC-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollForwardBreakDetected {
    /// Run that found it.
    pub run_id: RunId,
    /// Customer pseudonym.
    pub customer: CustomerPseudonym,
    /// Bucketed breach ratio.
    pub bucket: RatioBucket,
}
