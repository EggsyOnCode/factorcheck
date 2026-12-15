//! Receivables context: Invoice and NormalizationProfile (SRS 3.1, 3.2; FR-INV-01 to FR-INV-06, I1; D-02).
//!
//! Lane L1a implements `normalization` and key derivation (`NormalizationProfile`, `derive_invoice_key`);
//! lane L1b implements the `Invoice` aggregate. They may move items into submodules of this module
//! (`normalization`, `key`) and re-export them here at the same paths.

use crate::events::{AggregateId, CustomerFactRecorded, Event, EventPayload};
use crate::shared::{
    CustomerId, CustomerInvoiceRef, Date, DomainError, EvidenceGrade, EvidenceId, EvidenceRef,
    Instant, InvoiceKey, InvoiceSnapshot, InvoiceStatus, Money, MoneyError, PoNumber, ProgramId,
};
use crate::shared::{INVOICE_KEY_DOMAIN, KEY_FIELD_SEPARATOR, MAX_REFERENCE_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
        /// Regex replace; Rust `regex` dialect, no look-around (D-02). Uses the `regex` crate, allowed in the
        /// domain by D-40.
        RegexReplace => "regex_replace",
    }
}

/// One ordered transform: an op and its string arguments (D-02 `{op, args}`; `regex_replace` takes
/// `[pattern, replacement]`, the others no arguments).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transform {
    /// Which transform.
    pub op: TransformOp,
    /// Arguments in order.
    pub args: Vec<String>,
}

/// Version number of a normalization profile (D-02, file name `<customer-slug>@<version>.yaml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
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

/// A compiled regular expression with value equality on its source pattern (D-40). `regex::Regex` has no
/// `PartialEq`; two compiled patterns are equal exactly when their source text is equal, which keeps
/// `NormalizationProfile: PartialEq` meaningful.
#[derive(Debug, Clone)]
pub struct CompiledPattern {
    source: String,
    compiled: regex::Regex,
}

impl CompiledPattern {
    /// Compiles `pattern` in the Rust `regex` dialect; a pattern that does not compile is
    /// `ReceivablesError::InvalidProfile` (FR-INV-02 "fail at load").
    pub fn compile(pattern: &str) -> Result<CompiledPattern, ReceivablesError> {
        let compiled = regex::Regex::new(pattern).map_err(|_| ReceivablesError::InvalidProfile)?;
        Ok(CompiledPattern {
            source: pattern.to_string(),
            compiled,
        })
    }

    /// The source pattern text.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The compiled regex.
    pub fn compiled(&self) -> &regex::Regex {
        &self.compiled
    }
}

impl PartialEq for CompiledPattern {
    fn eq(&self, other: &CompiledPattern) -> bool {
        self.source == other.source
    }
}

impl Eq for CompiledPattern {}

/// Wire form of a profile; deserialization re-runs [`NormalizationProfile::new`] (D-46).
#[derive(Serialize, Deserialize)]
struct NormalizationProfileWire {
    customer: CustomerId,
    version: ProfileVersion,
    transforms: Vec<Transform>,
}

/// Versioned per-customer normalization rules, shared by all participants (SRS 1.3, FR-INV-02, D-02).
/// YAML schema: `docs/wire/normalization-profile.md`. The YAML loader is the adapter
/// `crates/adapters/normalization-yaml` (D-49.18); it calls [`NormalizationProfile::new`], which compiles the
/// `regex_replace` patterns, so an invalid profile fails at load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "NormalizationProfileWire",
    into = "NormalizationProfileWire"
)]
pub struct NormalizationProfile {
    customer: CustomerId,
    version: ProfileVersion,
    transforms: Vec<Transform>,
    patterns: Vec<CompiledPattern>,
}

impl NormalizationProfile {
    /// Validates the transform list (argument counts, regex compiles). Unknown ops cannot be expressed in
    /// `TransformOp`, so loaders map an unknown op to `ReceivablesError::UnknownTransform` (FR-INV-02).
    pub fn new(
        customer: CustomerId,
        version: ProfileVersion,
        transforms: Vec<Transform>,
    ) -> Result<NormalizationProfile, ReceivablesError> {
        let mut patterns = Vec::new();
        for transform in &transforms {
            match transform.op {
                TransformOp::RegexReplace => match transform.args.as_slice() {
                    [pattern, _replacement] => patterns.push(CompiledPattern::compile(pattern)?),
                    _ => return Err(ReceivablesError::InvalidProfile),
                },
                _ if !transform.args.is_empty() => return Err(ReceivablesError::InvalidProfile),
                _ => {}
            }
        }
        Ok(NormalizationProfile {
            customer,
            version,
            transforms,
            patterns,
        })
    }

    /// Applies the transforms in order to `raw` and checks the result (FR-INV-02, D-48).
    fn normalize(&self, raw: &str) -> Result<NormalizedRef, ReceivablesError> {
        let mut text = raw.to_string();
        let mut patterns = self.patterns.iter();
        for transform in &self.transforms {
            text = match transform.op {
                TransformOp::Trim => text
                    .trim_matches(|c: char| c.is_ascii_whitespace())
                    .to_string(),
                TransformOp::Uppercase => text.to_ascii_uppercase(),
                TransformOp::StripLeadingZeros => {
                    let stripped = text.trim_start_matches('0');
                    if stripped.is_empty() && !text.is_empty() {
                        "0".to_string()
                    } else {
                        stripped.to_string()
                    }
                }
                TransformOp::RemoveSeparators => text
                    .chars()
                    .filter(|c| !matches!(c, '-' | '_' | '.' | '/' | ' '))
                    .collect(),
                TransformOp::RegexReplace => {
                    let pattern = patterns.next().ok_or(ReceivablesError::InvalidProfile)?;
                    let replacement = transform
                        .args
                        .get(1)
                        .ok_or(ReceivablesError::InvalidProfile)?;
                    pattern
                        .compiled()
                        .replace_all(&text, replacement.as_str())
                        .into_owned()
                }
            };
        }
        if text.is_empty() || text.len() > MAX_REFERENCE_BYTES {
            return Err(ReceivablesError::InvalidNormalizedReference);
        }
        Ok(NormalizedRef(text))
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

    /// Compiled patterns, one per `regex_replace` transform, in transform order (D-40).
    pub fn patterns(&self) -> &[CompiledPattern] {
        &self.patterns
    }

    /// `norm(po_no)` (FR-INV-03).
    pub fn normalize_po(&self, po: &PoNumber) -> Result<NormalizedRef, ReceivablesError> {
        self.normalize(po.as_str())
    }

    /// `norm(customer_invoice_ref)` (FR-INV-03).
    pub fn normalize_ref(
        &self,
        reference: &CustomerInvoiceRef,
    ) -> Result<NormalizedRef, ReceivablesError> {
        self.normalize(reference.as_str())
    }
}

/// Pure invoice-key derivation (FR-INV-03, FR-INV-04):
/// `SHA-256("factorcheck/v1" || customer_id || 0x1f || norm(po) || 0x1f || norm(ref))` with `customer_id`
/// as `CustomerId::preimage_bytes` (D-02, D-31). The supplier's own invoice number is not an input
/// (FR-INV-04). Byte layout is D-36 in `docs/wire/invoice-key.md`; this signature is independent of
/// it.
pub fn derive_invoice_key(
    customer: &CustomerId,
    normalized_po: &NormalizedRef,
    normalized_ref: &NormalizedRef,
) -> InvoiceKey {
    let mut hasher = Sha256::new();
    hasher.update(INVOICE_KEY_DOMAIN.as_bytes());
    hasher.update(customer.preimage_bytes());
    hasher.update([KEY_FIELD_SEPARATOR]);
    hasher.update(normalized_po.as_str().as_bytes());
    hasher.update([KEY_FIELD_SEPARATOR]);
    hasher.update(normalized_ref.as_str().as_bytes());
    InvoiceKey::from_bytes(hasher.finalize().into())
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
    status: InvoiceStatus,
    approved: Option<Money>,
    paid: Money,
    paid_date: Option<Date>,
    credited: Money,
    grade: EvidenceGrade,
    captured_at: Instant,
    evidence: Vec<EvidenceId>,
}

impl Invoice {
    /// Opens an invoice from its first fact's evidence. Fails with `EvidenceGradeTooLow` below grade B (I1).
    /// `version` starts at 0.
    pub fn open(
        program_id: ProgramId,
        key: InvoiceKey,
        customer: CustomerId,
        first_evidence: &EvidenceRef,
    ) -> Result<Invoice, ReceivablesError> {
        if first_evidence.grade < EvidenceGrade::B {
            return Err(ReceivablesError::EvidenceGradeTooLow);
        }
        Ok(Invoice {
            program_id,
            key,
            customer,
            version: 0,
            status: InvoiceStatus::Unknown,
            approved: None,
            paid: Money::usd(0)?,
            paid_date: None,
            credited: Money::usd(0)?,
            grade: first_evidence.grade,
            captured_at: first_evidence.captured_at,
            evidence: vec![first_evidence.id],
        })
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
        fact: CustomerFact,
        evidence: &EvidenceRef,
        now: Instant,
    ) -> Result<Vec<Event>, ReceivablesError> {
        let applies = evidence.grade > self.grade
            || (evidence.grade == self.grade && evidence.captured_at > self.captured_at);
        if !applies {
            return Ok(Vec::new());
        }
        if self.status == InvoiceStatus::Rejected {
            return Err(ReceivablesError::InvoiceRejected);
        }
        if let CustomerFact::Status { status, .. } = &fact {
            if let (Some(new), Some(cur)) = (status.rank(), self.status.rank()) {
                if new < cur {
                    return Err(ReceivablesError::StatusRegression);
                }
            }
        }
        let new_credited = match &fact {
            CustomerFact::Credit { amount, .. } => Some(self.credited.checked_add(amount)?),
            _ => None,
        };
        match fact {
            CustomerFact::Amounts {
                original: _,
                approved,
            } => {
                if approved.is_some() {
                    self.approved = approved;
                }
            }
            CustomerFact::Dates { .. } => {}
            CustomerFact::Status {
                status,
                paid,
                paid_date,
            } => {
                self.status = status;
                if let Some(paid) = paid {
                    self.paid = paid;
                }
                if paid_date.is_some() {
                    self.paid_date = paid_date;
                }
            }
            CustomerFact::Credit { .. } => {}
        }
        if let Some(credited) = new_credited {
            self.credited = credited;
        }
        if !self.evidence.contains(&evidence.id) {
            self.evidence.push(evidence.id);
        }
        self.grade = self.grade.max(evidence.grade);
        self.captured_at = self.captured_at.max(evidence.captured_at);
        Ok(vec![Event::new(
            AggregateId::Invoice {
                program: self.program_id,
                key: self.key,
            },
            self.version,
            now,
            EventPayload::CustomerFactRecorded(CustomerFactRecorded {
                program_id: self.program_id,
                invoice_key: self.key,
                evidence_id: evidence.id,
                grade: evidence.grade,
                status: self.status,
            }),
        )])
    }

    /// `ApprovedUnpaid(at)`: approved - paid - credits, never negative (SRS 3.2).
    pub fn approved_unpaid(&self, _at: Instant) -> Result<Money, ReceivablesError> {
        match &self.approved {
            None => Ok(Money::usd(0)?),
            Some(approved) => {
                let settled = self.paid.checked_add(&self.credited)?;
                Ok(approved.saturating_sub(&settled)?)
            }
        }
    }

    /// Read-only view for Financing and Reconciliation.
    pub fn snapshot(&self) -> InvoiceSnapshot {
        InvoiceSnapshot {
            program_id: self.program_id,
            invoice_key: self.key,
            customer: self.customer,
            status: self.status,
            approved: self.approved,
            paid: self.paid,
            paid_date: self.paid_date,
            credited: self.credited,
            grade: self.grade,
            captured_at: self.captured_at,
            evidence: self.evidence.clone(),
        }
    }
}

impl From<NormalizationProfile> for NormalizationProfileWire {
    fn from(profile: NormalizationProfile) -> NormalizationProfileWire {
        NormalizationProfileWire {
            customer: profile.customer,
            version: profile.version,
            transforms: profile.transforms,
        }
    }
}

impl TryFrom<NormalizationProfileWire> for NormalizationProfile {
    type Error = ReceivablesError;

    fn try_from(wire: NormalizationProfileWire) -> Result<NormalizationProfile, ReceivablesError> {
        NormalizationProfile::new(wire.customer, wire.version, wire.transforms)
    }
}
