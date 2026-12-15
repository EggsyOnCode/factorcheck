//! View DTOs (SRS 7.1; D-14), minimal from the FRs. Views never contain another factor's amounts, invoice
//! keys or identity (I7).

use factorcheck_domain::evidence::EvidenceState;
use factorcheck_domain::financing::PurchaseState;
use factorcheck_domain::reconciliation::{
    AlertContent, AlertKind, DeliveryStatus, ResultDigest, RunPeriod, RunState,
};
use factorcheck_domain::registry::AuditFindings;
use factorcheck_domain::shared::{
    AlertId, EvidenceGrade, EvidenceId, EvidenceMethod, Instant, LeafIndex, Money, ParticipantId,
    ProgramId, ProofRef, PurchaseId, RejectReason, RunId, SourceType, Tag,
};
use factorcheck_ports::SignedRecipientOutput;
use serde::{Deserialize, Serialize};

/// Evidence record view (`EvidenceService::verify`, FR-API-01 "evidence upload and status").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceView {
    /// Record identifier.
    pub id: EvidenceId,
    /// State as evaluated at read time (lazy staleness, D-03).
    pub state: EvidenceState,
    /// Grade assigned by the domain (FR-SRC-02).
    pub grade: EvidenceGrade,
    /// Method.
    pub method: EvidenceMethod,
    /// Source type.
    pub source_type: SourceType,
    /// Capture time.
    pub captured_at: Instant,
    /// Content hash of the stored proof (FR-ZK-05).
    pub proof_ref: ProofRef,
}

/// Purchase view (`FinancingService::status`, FR-API-01 "purchase status"), visible to the owning factor
/// and the supplier only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurchaseView {
    /// Purchase identifier.
    pub id: PurchaseId,
    /// Program.
    pub program_id: ProgramId,
    /// Owning factor.
    pub factor: ParticipantId,
    /// State (SRS 5.1).
    pub state: PurchaseState,
    /// Face amount.
    pub face: Money,
    /// Advance amount.
    pub advance: Money,
    /// Stored rejection reason when Rejected (D-06).
    pub reject_reason: Option<RejectReason>,
    /// Registered tag, once registered.
    pub tag: Option<Tag>,
    /// Register leaf index, once registered.
    pub registration: Option<LeafIndex>,
}

/// Reconciliation run view for one party (`ReconciliationService::result`, FR-REC-06, FR-REC-10). Contains
/// only the caller's own signed output (I7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunView {
    /// Run.
    pub id: RunId,
    /// Program.
    pub program_id: ProgramId,
    /// Period.
    pub period: RunPeriod,
    /// State (SRS 5.2).
    pub state: RunState,
    /// True when computed in simulated mode (FR-REC-09).
    pub simulated: bool,
    /// Digest of the caller's output, once published.
    pub result_digest: Option<ResultDigest>,
    /// The caller's signed output, once published.
    pub output: Option<SignedRecipientOutput>,
}

/// Result of `RegistryService::audit` (FR-REG-10): what is recomputed from the public log alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditReport {
    /// Findings recomputed from the leaves.
    pub findings: AuditFindings,
    /// Number of anchors checked for consistency with the log (I6).
    pub anchors_checked: u64,
    /// True when every checked anchor is consistent with every earlier one (I6).
    pub anchors_consistent: bool,
}

/// Alert view for its recipient (FR-ALR-01 to FR-ALR-03, D-10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertView {
    /// Alert identifier.
    pub id: AlertId,
    /// Program.
    pub program_id: ProgramId,
    /// Alert type.
    pub kind: AlertKind,
    /// Body, restricted to what this recipient may see (D-04, D-29).
    pub content: AlertContent,
    /// When raised.
    pub raised_at: Instant,
    /// Latest delivery status (FR-ALR-03).
    pub delivery: Option<DeliveryStatus>,
    /// Counterparty identity, present only after both factors consented (D-10).
    pub counterparty: Option<ParticipantId>,
}
