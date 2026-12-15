//! Receivables context: Invoice and NormalizationProfile (SRS 3.1, 3.2; FR-INV-01 to FR-INV-06, I1; D-02).
//!
//! Lane L1a implements `normalization` and key derivation (`NormalizationProfile`, `derive_invoice_key`);
//! lane L1b implements the `Invoice` aggregate. They may move items into submodules of this module
//! (`normalization`, `key`) and re-export them here at the same paths.

use crate::events::Event;
use crate::shared::{
    CustomerId, CustomerInvoiceRef, Date, DomainError, EvidenceRef, Instant, InvoiceKey,
    InvoiceSnapshot, Money, MoneyError, PoNumber, ProgramId,
};

/// Receivables errors (FR-INV-02, FR-INV-05, FR-INV-06, I1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReceivablesError {
    /// Status moved down the D-02 order without a credit note or rejection (FR-INV-06, `ErrStatusRegression`).
    #[error("status regression")]
    StatusRegression,
    /// An operation tried to change a Rejected invoice (D-02: Rejected is terminal).
    #[error("invoice is rejected")]
    InvoiceRejected,
    /// Evidence grade below B cannot anchor an invoice key (I1).
    #[error("evidence grade too low to anchor an invoice")]
    EvidenceGradeTooLow,
    /// A fact for a different customer than the invoice's.
    #[error("customer mismatch")]
    CustomerMismatch,
    /// A normalization profile with an unknown op or key (FR-INV-02: fails at load).
    #[error("unknown normalization transform")]
    UnknownTransform,
    /// A normalization profile that is structurally invalid (bad regex, wrong arguments).
    #[error("invalid normalization profile")]
    InvalidProfile,
    /// Normalization produced an empty or over-long reference.
    #[error("normalized reference invalid")]
    InvalidNormalizedReference,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Money arithmetic failed.
    #[error(transparent)]
    Money(#[from] MoneyError),
}

impl ReceivablesError {
    /// Stable code, `receivables.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            ReceivablesError::StatusRegression => "receivables.status_regression",
            ReceivablesError::InvoiceRejected => "receivables.invoice_rejected",
            ReceivablesError::EvidenceGradeTooLow => "receivables.evidence_grade_too_low",
            ReceivablesError::CustomerMismatch => "receivables.customer_mismatch",
            ReceivablesError::UnknownTransform => "receivables.unknown_transform",
            ReceivablesError::InvalidProfile => "receivables.invalid_profile",
            ReceivablesError::InvalidNormalizedReference => {
                "receivables.invalid_normalized_reference"
            }
            ReceivablesError::Domain(e) => e.code(),
            ReceivablesError::Money(e) => e.code(),
        }
    }
}

string_enum! {
    /// Normalization transform op (FR-INV-02, D-02). Any other op fails at load with `UnknownTransform`.
    pub enum TransformOp {
        /// Trim surrounding whitespace.
        Trim => "trim",
        /// Uppercase.
        Uppercase => "uppercase",
        /// Strip leading zeros.
        StripLeadingZeros => "strip_leading_zeros",
        /// Remove separators `- _ . / space` (D-02).
        RemoveSeparators => "remove_separators",
        /// Regex replace; Rust `regex` dialect, no look-around (D-02). See PROVISIONAL D-S0b-2: the `regex`
        /// crate is outside the domain allowlist.
        RegexReplace => "regex_replace",
    }
}

/// One ordered transform: an op and its string arguments (D-02 `{op, args}`; `regex_replace` takes
/// `[pattern, replacement]`, the others no arguments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transform {
    /// Which transform.
    pub op: TransformOp,
    /// Arguments in order.
    pub args: Vec<String>,
}

/// Version number of a normalization profile (D-02, file name `<customer-slug>@<version>.yaml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileVersion(u32);

impl ProfileVersion {
    /// Wraps a version; every u32 is valid.
    pub fn new(version: u32) -> ProfileVersion {
        ProfileVersion(version)
    }

    /// The version number.
    pub fn get(&self) -> u32 {
        self.0
    }
}

/// A reference or PO number after normalization by a profile (FR-INV-03: `norm(...)`). Constructed only by
/// the profile's normalize methods.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NormalizedRef(String);

impl NormalizedRef {
    /// The normalized text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Versioned per-customer normalization rules, shared by all participants (SRS 1.3, FR-INV-02, D-02).
/// YAML schema: `docs/wire/normalization-profile.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizationProfile {
    customer: CustomerId,
    version: ProfileVersion,
    transforms: Vec<Transform>,
}

impl NormalizationProfile {
    /// Validates the transform list (argument counts, regex compiles). Unknown ops cannot be expressed in
    /// `TransformOp`, so loaders map an unknown op to `ReceivablesError::UnknownTransform` (FR-INV-02).
    pub fn new(
        _customer: CustomerId,
        _version: ProfileVersion,
        _transforms: Vec<Transform>,
    ) -> Result<NormalizationProfile, ReceivablesError> {
        todo!("L1a: FR-INV-02 (D-02)")
    }

    /// Customer the profile applies to.
    pub fn customer(&self) -> &CustomerId {
        &self.customer
    }

    /// Profile version.
    pub fn version(&self) -> ProfileVersion {
        self.version
    }

    /// Ordered transforms.
    pub fn transforms(&self) -> &[Transform] {
        &self.transforms
    }

    /// `norm(po_no)` (FR-INV-03).
    pub fn normalize_po(&self, _po: &PoNumber) -> Result<NormalizedRef, ReceivablesError> {
        todo!("L1a: FR-INV-02 (D-02)")
    }

    /// `norm(customer_invoice_ref)` (FR-INV-03).
    pub fn normalize_ref(
        &self,
        _reference: &CustomerInvoiceRef,
    ) -> Result<NormalizedRef, ReceivablesError> {
        todo!("L1a: FR-INV-02 (D-02)")
    }
}

/// Pure invoice-key derivation (FR-INV-03, FR-INV-04):
/// `SHA-256("factorcheck/v1" || customer_id || 0x1f || norm(po) || 0x1f || norm(ref))` with `customer_id`
/// as `CustomerId::preimage_bytes` (D-02, D-31). The supplier's own invoice number is not an input
/// (FR-INV-04). Byte layout is PENDING D-36 in `docs/wire/invoice-key.md`; this signature is independent of
/// it.
pub fn derive_invoice_key(
    _customer: &CustomerId,
    _normalized_po: &NormalizedRef,
    _normalized_ref: &NormalizedRef,
) -> InvoiceKey {
    todo!("L1a: FR-INV-03 (PENDING D-36)")
}

/// One customer-side fact to apply to an Invoice (SRS 3.2 ApplyCustomerFact; FR-INV-05; D-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomerFact {
    /// Original and approved amounts as the customer shows them.
    Amounts {
        /// Invoice amount as issued.
        original: Option<Money>,
        /// Amount the customer approved.
        approved: Option<Money>,
    },
    /// Invoice and due dates.
    Dates {
        /// Invoice date.
        invoice_date: Date,
        /// Due date, if known.
        due_date: Option<Date>,
    },
    /// A status change, possibly with payment data.
    Status {
        /// New status.
        status: crate::shared::InvoiceStatus,
        /// Cumulative paid amount, if disclosed.
        paid: Option<Money>,
        /// Paid date, if disclosed.
        paid_date: Option<Date>,
    },
    /// A credit note (FR-INV-05): reduces approved-unpaid and is recorded with its evidence.
    Credit {
        /// Credited amount.
        amount: Money,
        /// Credit note date.
        credit_date: Date,
    },
}

/// Invoice aggregate: one per (program, invoice key) (FR-INV-01, SRS 3.2). Holds the latest customer-side
/// facts and the evidence IDs behind each. Saved with optimistic concurrency (NFR-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    program_id: ProgramId,
    key: InvoiceKey,
    customer: CustomerId,
    version: u64,
}

impl Invoice {
    /// Opens an invoice from its first fact's evidence. Fails with `EvidenceGradeTooLow` below grade B (I1).
    /// `version` starts at 0.
    pub fn open(
        _program_id: ProgramId,
        _key: InvoiceKey,
        _customer: CustomerId,
        _first_evidence: &EvidenceRef,
    ) -> Result<Invoice, ReceivablesError> {
        todo!("L1b: FR-INV-01, I1")
    }

    /// Program the invoice belongs to.
    pub fn program_id(&self) -> &ProgramId {
        &self.program_id
    }

    /// Invoice key.
    pub fn key(&self) -> &InvoiceKey {
        &self.key
    }

    /// Customer.
    pub fn customer(&self) -> &CustomerId {
        &self.customer
    }

    /// Optimistic-concurrency version as loaded (`save(expected_version)`, NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// `ApplyCustomerFact(fact, evidence)` (SRS 3.2, D-02). A lower-grade fact is ignored, an equal-grade
    /// fact applies only if `captured_at` is strictly newer (else ignored, no error): both return
    /// `Ok(vec![])`. A move down the D-02 order is `StatusRegression` unless via a credit note or rejection
    /// (FR-INV-06). Returns `CustomerFactRecorded` when applied.
    pub fn apply_customer_fact(
        &mut self,
        _fact: CustomerFact,
        _evidence: &EvidenceRef,
        _now: Instant,
    ) -> Result<Vec<Event>, ReceivablesError> {
        todo!("L1b: FR-INV-05, FR-INV-06 (D-02)")
    }

    /// `ApprovedUnpaid(at)`: approved - paid - credits, never negative (SRS 3.2).
    pub fn approved_unpaid(&self, _at: Instant) -> Result<Money, ReceivablesError> {
        todo!("L1b: SRS 3.2 ApprovedUnpaid")
    }

    /// Read-only view for Financing and Reconciliation.
    pub fn snapshot(&self) -> InvoiceSnapshot {
        todo!("L1b: FR-INV-01")
    }
}
