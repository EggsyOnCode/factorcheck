//! Error enums of the application boundary (SRS 6.4, 7.1; D-12, D-14, D-30).
//!
//! Every variant has a stable `code()`; codes are `<context>.<snake_case_variant>` and are the machine
//! identity of an error in every transport. `docs/api.md` maps codes to HTTP statuses. The duplicate
//! rejection is `RegistryError::DuplicateRegistration` (domain, D-30), reaching callers as
//! `AppError::Registry`, never as a `PortError`.

use factorcheck_domain::evidence::EvidenceError;
use factorcheck_domain::financing::FinancingError;
use factorcheck_domain::participants::ParticipantsError;
use factorcheck_domain::program::ProgramError;
use factorcheck_domain::receivables::ReceivablesError;
use factorcheck_domain::reconciliation::ReconciliationError;
use factorcheck_domain::registry::RegistryError;
use factorcheck_domain::shared::DomainError;

/// Infrastructure failure behind a driven port (SRS 7.2). Carries no free-form text: logs must not contain
/// keys, references or amounts (NFR-05); adapters log their own cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// The requested record does not exist.
    #[error("not found")]
    NotFound,
    /// Optimistic-concurrency version mismatch on save (NFR-06); the use case retries up to 3 times, then
    /// returns `AppError::Conflict`.
    #[error("version conflict")]
    Conflict,
    /// The backing service is unreachable or refused the request; retryable.
    #[error("unavailable")]
    Unavailable,
    /// The call exceeded its deadline; retryable.
    #[error("timeout")]
    Timeout,
    /// Stored or returned data violates an integrity rule (bad proof, root mismatch, corrupt record).
    #[error("integrity violation")]
    Integrity,
    /// The operator rejected an evaluation because the factor's quota is exhausted (FR-REG-06).
    #[error("rate limited")]
    RateLimited,
    /// The operator rejected an evaluation because the intent is invalid, expired or replayed (FR-REG-05).
    #[error("intent rejected")]
    IntentRejected,
    /// The requested key epoch is unknown to the operator (FR-REG-01).
    #[error("unknown key epoch")]
    UnknownEpoch,
    /// The adapter was given an argument it cannot serve (for example a size beyond the log).
    #[error("invalid argument")]
    InvalidArgument,
    /// Any other adapter failure.
    #[error("internal error")]
    Internal,
}

impl PortError {
    /// Stable code, `port.<variant>`.
    pub fn code(&self) -> &'static str {
        match self {
            PortError::NotFound => "port.not_found",
            PortError::Conflict => "port.conflict",
            PortError::Unavailable => "port.unavailable",
            PortError::Timeout => "port.timeout",
            PortError::Integrity => "port.integrity",
            PortError::RateLimited => "port.rate_limited",
            PortError::IntentRejected => "port.intent_rejected",
            PortError::UnknownEpoch => "port.unknown_epoch",
            PortError::InvalidArgument => "port.invalid_argument",
            PortError::Internal => "port.internal",
        }
    }
}

/// Source adapter failure (SRS 7.2, FR-SRC-10: a rejected or ambiguous field surfaces as an adapter error,
/// never a guess). Field names are schema names, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    /// The server negotiated only TLS 1.3 (FR-ZK-04, `ErrUnsupportedTls`); the use case reports that the
    /// e-invoicing or connector route is required.
    #[error("unsupported tls version")]
    UnsupportedTls,
    /// A field is ambiguous in the source (FR-SRC-10).
    #[error("ambiguous field")]
    AmbiguousField {
        /// Schema name of the field.
        field: String,
    },
    /// A field is present but rejected (FR-SRC-10).
    #[error("rejected field")]
    RejectedField {
        /// Schema name of the field.
        field: String,
    },
    /// A status string without an entry in the status map (D-05, FR-SRC-07).
    #[error("unmapped status")]
    UnmappedStatus,
    /// A Peppol Invoice Response code outside AB, IP, UQ, CA, RE, AP, PD (D-26).
    #[error("unknown peppol status code")]
    UnknownPeppolCode,
    /// An amount with more than 2 decimals (D-05, FR-SRC-07).
    #[error("amount has too many decimals")]
    TooManyDecimals {
        /// Schema name of the field.
        field: String,
    },
    /// The message or export cannot be parsed.
    #[error("malformed source data")]
    Malformed,
    /// A factor-book export with an unsupported `schema_version` (FR-SRC-09, D-05).
    #[error("unsupported schema version")]
    UnsupportedSchemaVersion,
    /// The adapter configuration is invalid (FR-SRC-07: validation failures stop startup).
    #[error("invalid adapter configuration")]
    ConfigInvalid,
    /// The upstream system or mock is unreachable.
    #[error("source unavailable")]
    Unavailable,
}

impl SourceError {
    /// Stable code, `source.<variant>`.
    pub fn code(&self) -> &'static str {
        match self {
            SourceError::UnsupportedTls => "source.unsupported_tls",
            SourceError::AmbiguousField { .. } => "source.ambiguous_field",
            SourceError::RejectedField { .. } => "source.rejected_field",
            SourceError::UnmappedStatus => "source.unmapped_status",
            SourceError::UnknownPeppolCode => "source.unknown_peppol_code",
            SourceError::TooManyDecimals { .. } => "source.too_many_decimals",
            SourceError::Malformed => "source.malformed",
            SourceError::UnsupportedSchemaVersion => "source.unsupported_schema_version",
            SourceError::ConfigInvalid => "source.config_invalid",
            SourceError::Unavailable => "source.unavailable",
        }
    }
}

/// Evidence or attestation verification failure (SRS 7.2; FR-ZK-03, FR-REC-02, I11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VerifyError {
    /// The proof cannot be parsed.
    #[error("malformed proof")]
    MalformedProof,
    /// Notary signature does not verify against the configured notary key (FR-ZK-03).
    #[error("notary signature invalid")]
    NotarySignatureInvalid,
    /// Signed-message signature invalid; never downgraded to grade B (D-05).
    #[error("signature invalid")]
    SignatureInvalid,
    /// Server name differs from the adapter's expected host (FR-ZK-03).
    #[error("server name mismatch")]
    ServerNameMismatch,
    /// Session older than the freshness limit (FR-ZK-03).
    #[error("session stale")]
    SessionStale,
    /// Disclosed fields differ from the field map (FR-ZK-03, FR-ZK-02).
    #[error("disclosed fields mismatch")]
    FieldsMismatch,
    /// The session used TLS 1.3 only (FR-ZK-04).
    #[error("unsupported tls version")]
    UnsupportedTls,
    /// Attestation certificate chain does not lead to the trusted root (FR-REC-02).
    #[error("attestation certificate chain invalid")]
    AttestationChainInvalid,
    /// PCR0 to PCR2 differ from the published measurement (FR-REC-02, I11).
    #[error("pcr mismatch")]
    PcrMismatch,
    /// The enclave public key is not bound in the attestation user data (FR-REC-02, FR-ENC-03).
    #[error("attestation user data binding mismatch")]
    UserDataBindingMismatch,
    /// A simulated attestation or output was presented and simulated mode is not accepted (FR-REC-09, I11).
    #[error("simulated attestation not accepted")]
    SimulatedNotAccepted,
    /// An enclave output signature does not verify (I11).
    #[error("output signature invalid")]
    OutputSignatureInvalid,
}

impl VerifyError {
    /// Stable code, `verify.<variant>`.
    pub fn code(&self) -> &'static str {
        match self {
            VerifyError::MalformedProof => "verify.malformed_proof",
            VerifyError::NotarySignatureInvalid => "verify.notary_signature_invalid",
            VerifyError::SignatureInvalid => "verify.signature_invalid",
            VerifyError::ServerNameMismatch => "verify.server_name_mismatch",
            VerifyError::SessionStale => "verify.session_stale",
            VerifyError::FieldsMismatch => "verify.fields_mismatch",
            VerifyError::UnsupportedTls => "verify.unsupported_tls",
            VerifyError::AttestationChainInvalid => "verify.attestation_chain_invalid",
            VerifyError::PcrMismatch => "verify.pcr_mismatch",
            VerifyError::UserDataBindingMismatch => "verify.user_data_binding_mismatch",
            VerifyError::SimulatedNotAccepted => "verify.simulated_not_accepted",
            VerifyError::OutputSignatureInvalid => "verify.output_signature_invalid",
        }
    }
}

/// Error of every use case and of `UnitOfWork::run` (SRS 7.1, D-14). Context and port errors convert with
/// `From`; `code()` delegates to the wrapped error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    /// Value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Receivables rule failed.
    #[error(transparent)]
    Receivables(#[from] ReceivablesError),
    /// Evidence rule failed.
    #[error(transparent)]
    Evidence(#[from] EvidenceError),
    /// Financing rule failed (`ErrAmountMismatch`, `ErrStaleEvidence`, ...).
    #[error(transparent)]
    Financing(#[from] FinancingError),
    /// Registry rule failed, including the duplicate rejection `ErrDuplicate` (D-30).
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// Reconciliation rule failed.
    #[error(transparent)]
    Reconciliation(#[from] ReconciliationError),
    /// Program rule failed.
    #[error(transparent)]
    Program(#[from] ProgramError),
    /// Participants rule failed.
    #[error(transparent)]
    Participants(#[from] ParticipantsError),
    /// Driven port failed.
    #[error(transparent)]
    Port(#[from] PortError),
    /// Source adapter failed (`ErrUnsupportedTls` among others).
    #[error(transparent)]
    Source(#[from] SourceError),
    /// Verification failed.
    #[error(transparent)]
    Verify(#[from] VerifyError),
    /// Optimistic-concurrency conflict persisted after 3 retries (NFR-06, `ErrConflict`).
    #[error("conflict")]
    Conflict,
    /// The caller is not authenticated (NFR-09).
    #[error("unauthenticated")]
    Unauthenticated,
    /// The caller is authenticated but may not act on this resource, for example a factor acting on
    /// another factor's purchase (NFR-09).
    #[error("forbidden")]
    Forbidden,
    /// The addressed aggregate or resource does not exist.
    #[error("not found")]
    NotFound,
    /// The same idempotency key was reused with a different request (NFR-07, FR-API-03).
    #[error("idempotency key reused with a different request")]
    IdempotencyKeyReuse,
    /// The request is structurally invalid before any domain rule applies.
    #[error("invalid request")]
    InvalidRequest,
}

impl AppError {
    /// Stable code: delegates to the wrapped error, or `app.<variant>` for application-native errors.
    pub fn code(&self) -> &'static str {
        match self {
            AppError::Domain(e) => e.code(),
            AppError::Receivables(e) => e.code(),
            AppError::Evidence(e) => e.code(),
            AppError::Financing(e) => e.code(),
            AppError::Registry(e) => e.code(),
            AppError::Reconciliation(e) => e.code(),
            AppError::Program(e) => e.code(),
            AppError::Participants(e) => e.code(),
            AppError::Port(e) => e.code(),
            AppError::Source(e) => e.code(),
            AppError::Verify(e) => e.code(),
            AppError::Conflict => "app.conflict",
            AppError::Unauthenticated => "app.unauthenticated",
            AppError::Forbidden => "app.forbidden",
            AppError::NotFound => "app.not_found",
            AppError::IdempotencyKeyReuse => "app.idempotency_key_reuse",
            AppError::InvalidRequest => "app.invalid_request",
        }
    }
}
