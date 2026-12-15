//! Evidence context: EvidenceRecord (SRS 3.1, 3.2, 5.2; FR-SRC-01, FR-SRC-02, FR-ZK-05; D-03, D-05).

use crate::events::Event;
use crate::shared::{
    DomainError, EvidenceGrade, EvidenceId, EvidenceMethod, EvidenceRef, EvidenceRejection,
    FreshnessLimit, Instant, ProofRef, SourceId, SourceType,
};

/// Evidence errors (SRS 5.2).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// Transition not allowed from the current state (SRS 5.2, `ErrInvalidTransition`).
    #[error("invalid evidence transition")]
    InvalidTransition,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl EvidenceError {
    /// Stable code, `evidence.<variant>`.
    pub fn code(&self) -> &'static str {
        match self {
            EvidenceError::InvalidTransition => "evidence.invalid_transition",
            EvidenceError::Domain(e) => e.code(),
        }
    }
}

string_enum! {
    /// EvidenceRecord states (SRS 5.2, D-03). `Stale` is evaluated lazily from `captured_at`, `now` and the
    /// freshness limit; the scheduler tick persists it.
    pub enum EvidenceState {
        /// Awaiting verification.
        Pending => "pending",
        /// Verified.
        Verified => "verified",
        /// Verification failed.
        Rejected => "rejected",
        /// Verified but older than the freshness limit.
        Stale => "stale",
    }
}

/// The grade matrix (FR-SRC-02, D-05), a pure function: ZkTlsPresentation or EnclaveConnector over
/// CustomerPortal or CustomerNetwork gives A; SignedMessage (signature already verified) over a
/// customer-side source gives A; Unverified over a customer-side source gives B; SupplierSystem gives C;
/// Bank and FactorBook give C. Adapters never set the grade.
pub fn assign_grade(_method: EvidenceMethod, _source: SourceType) -> EvidenceGrade {
    todo!("L1b: FR-SRC-02 (D-05)")
}

/// EvidenceRecord aggregate (SRS 3.2, 5.2): source ID, method, grade, capture time and proof reference
/// (FR-SRC-01, FR-ZK-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    id: EvidenceId,
    source_id: SourceId,
    source_type: SourceType,
    method: EvidenceMethod,
    grade: EvidenceGrade,
    captured_at: Instant,
    proof_ref: ProofRef,
    state: EvidenceState,
    version: u64,
}

impl EvidenceRecord {
    /// Creates a Pending record; the grade comes from [`assign_grade`] (FR-SRC-02).
    pub fn ingest(
        _id: EvidenceId,
        _source_id: SourceId,
        _source_type: SourceType,
        _method: EvidenceMethod,
        _captured_at: Instant,
        _proof_ref: ProofRef,
    ) -> EvidenceRecord {
        todo!("L1b: FR-SRC-01, FR-SRC-02")
    }

    /// Record identifier.
    pub fn id(&self) -> &EvidenceId {
        &self.id
    }

    /// Source identifier.
    pub fn source_id(&self) -> &SourceId {
        &self.source_id
    }

    /// Source type.
    pub fn source_type(&self) -> SourceType {
        self.source_type
    }

    /// Evidence method.
    pub fn method(&self) -> EvidenceMethod {
        self.method
    }

    /// Grade assigned by the domain.
    pub fn grade(&self) -> EvidenceGrade {
        self.grade
    }

    /// When the fact was captured at its source.
    pub fn captured_at(&self) -> Instant {
        self.captured_at
    }

    /// Content hash of the stored proof (FR-ZK-05).
    pub fn proof_ref(&self) -> &ProofRef {
        &self.proof_ref
    }

    /// Stored state (not the lazily evaluated one; see [`EvidenceRecord::state_at`]).
    pub fn state(&self) -> EvidenceState {
        self.state
    }

    /// Optimistic-concurrency version as loaded (NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// State at `now`: a Verified record older than `limit` reads as `Stale` (D-03, lazy).
    pub fn state_at(&self, _now: Instant, _limit: FreshnessLimit) -> EvidenceState {
        todo!("L1b: SRS 5.2 (D-03)")
    }

    /// The summary other contexts use.
    pub fn evidence_ref(&self) -> EvidenceRef {
        EvidenceRef {
            id: self.id,
            grade: self.grade,
            captured_at: self.captured_at,
        }
    }

    /// Pending to Verified; raises `EvidenceVerified`.
    pub fn mark_verified(&mut self, _now: Instant) -> Result<Vec<Event>, EvidenceError> {
        todo!("L1b: SRS 5.2")
    }

    /// Pending to Rejected; raises `EvidenceRejected` (D-05: an invalid signature is rejected, not
    /// downgraded).
    pub fn mark_rejected(
        &mut self,
        _reason: EvidenceRejection,
        _now: Instant,
    ) -> Result<Vec<Event>, EvidenceError> {
        todo!("L1b: SRS 5.2 (D-05)")
    }

    /// Verified to Stale when older than the limit; persisted by the scheduler tick (D-03).
    pub fn mark_stale(
        &mut self,
        _now: Instant,
        _limit: FreshnessLimit,
    ) -> Result<(), EvidenceError> {
        todo!("L1b: SRS 5.2 (D-03)")
    }
}
