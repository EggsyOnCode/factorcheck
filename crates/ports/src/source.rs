//! Source adapter port and canonical records (SRS 7.2, 7.3; FR-SRC-01 to FR-SRC-10; D-05, D-26).

use crate::error::SourceError;
use factorcheck_domain::shared::{
    ContentHash, CustomerId, CustomerInvoiceRef, Date, EvidenceMethod, HexBytes, Instant,
    InvoiceKey, InvoiceStatus, Money, PoNumber, ProofRef, PurchaseId, SourceId, SourceType,
};
use serde::{Deserialize, Serialize};

/// What to fetch from a source (SRS 7.2 `FetchScope`). Adapters turn it into requests or file reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchScope {
    /// Configured source (adapter) identifier.
    pub source_id: SourceId,
    /// Restrict to one customer, if the source is multi-customer.
    pub customer: Option<CustomerId>,
    /// Specific customer invoice references; empty means "everything the source offers".
    pub references: Vec<CustomerInvoiceRef>,
    /// Only records changed since this instant, if the source supports it.
    pub since: Option<Instant>,
}

/// One source adapter per source kind (SRS 7.2). Adapters apply no business rules (FR-SRC-10, SRS 7.3).
pub trait SourceAdapter {
    /// Fetches canonical records with evidence drafts (FR-SRC-01). `SourceError::UnsupportedTls` for a
    /// TLS 1.3-only portal (FR-ZK-04).
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError>;

    /// Whether this source reports payment at all (D-47, adapter config `paid_status_reported`). False for
    /// sources that do not reliably report Paid (cXML, FR-SRC-04): where such a source would give `NotPaid`,
    /// payment state is `Unknown`. Mirrored in every `EvidenceDraft` it produces.
    fn paid_status_reported(&self) -> bool;
}

/// Canonical record plus raw proof bytes (SRS 7.2 comment, D-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecord {
    /// The canonical fact.
    pub fact: CanonicalFact,
    /// How the fact is known. The grade is computed by the domain, never set here (FR-SRC-02).
    pub evidence: EvidenceDraft,
    /// Raw proof bytes (presentation, signed message, export row); stored content-addressed (FR-ZK-05).
    pub raw: HexBytes,
}

/// Evidence as an adapter reports it, before the domain assigns a grade (FR-SRC-01, FR-SRC-02, D-05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceDraft {
    /// Source identifier.
    pub source_id: SourceId,
    /// Source type.
    pub source_type: SourceType,
    /// Method.
    pub method: EvidenceMethod,
    /// Capture time at the source.
    pub captured_at: Instant,
    /// Content hash of `SourceRecord::raw` (FR-ZK-05).
    pub proof_ref: ProofRef,
    /// Whether the source reports payment (D-47); false means `NotPaid` becomes `Unknown`.
    pub paid_status_reported: bool,
}

/// Canonical facts an adapter can produce (D-05): `InvoiceFact`, `StatusFact`, `CreditFact`, `BankFlow`,
/// `FactorBookRow`. Amounts parse from decimal strings with at most 2 decimals (D-05, FR-SRC-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CanonicalFact {
    /// Invoice header facts (FR-SRC-03, FR-SRC-05).
    Invoice(InvoiceFact),
    /// Status and payment facts (FR-SRC-03, FR-SRC-04, FR-SRC-05, FR-SRC-07).
    Status(StatusFact),
    /// Credit note facts (FR-INV-05, FR-SRC-05).
    Credit(CreditFact),
    /// Bank inflow or outflow (FR-SRC-08).
    BankFlow(BankFlow),
    /// One row of a factor-book export (FR-SRC-09).
    FactorBookRow(FactorBookRow),
    /// Opening and closing receivables per customer and period, the input of I10 roll-forward conservation
    /// (FR-REC-05, FR-SRC-09).
    Receivables(ReceivablesFact),
}

/// `ReceivablesFact`: the customer's opening and closing receivables for a period (I10). Carried by the
/// factor-book export as `opening_receivable_minor` and `closing_receivable_minor` rows per customer and
/// by customer statements; it lands in `CustomerSection` of the supplier input (`docs/wire/factor-book.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceivablesFact {
    /// Customer.
    pub customer: CustomerId,
    /// First day of the period.
    pub period_start: Date,
    /// Last day of the period.
    pub period_end: Date,
    /// Receivables at the start of the period.
    pub opening: Money,
    /// Receivables at the end of the period.
    pub closing: Money,
}

/// `InvoiceFact` (D-05): customer-side invoice header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvoiceFact {
    /// Customer.
    pub customer: CustomerId,
    /// Customer invoice reference (raw; normalized only by a profile, FR-INV-02).
    pub customer_invoice_ref: CustomerInvoiceRef,
    /// PO number (raw).
    pub po_no: PoNumber,
    /// Invoice amount as issued.
    pub original_amount: Option<Money>,
    /// Customer-approved amount.
    pub approved_amount: Option<Money>,
    /// Invoice date.
    pub invoice_date: Option<Date>,
    /// Due date.
    pub due_date: Option<Date>,
}

/// `StatusFact` (D-05): status of an invoice, with payment data when disclosed. A missing Paid status is
/// `InvoiceStatus::Unknown` payment state, not unpaid (FR-SRC-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFact {
    /// Customer.
    pub customer: CustomerId,
    /// Customer invoice reference (raw).
    pub customer_invoice_ref: CustomerInvoiceRef,
    /// PO number (raw).
    pub po_no: PoNumber,
    /// Mapped status (status map, D-05; Peppol table, D-26).
    pub status: InvoiceStatus,
    /// Paid amount, when disclosed.
    pub paid_amount: Option<Money>,
    /// Paid date, when disclosed.
    pub paid_date: Option<Date>,
    /// SHA-256 of the raw `remit_to` string (D-05); never the string.
    pub remit_to_hash: Option<ContentHash>,
}

/// `CreditFact` (D-05): credit note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreditFact {
    /// Customer.
    pub customer: CustomerId,
    /// Customer invoice reference of the credited invoice (raw).
    pub customer_invoice_ref: CustomerInvoiceRef,
    /// PO number (raw).
    pub po_no: PoNumber,
    /// Credited amount.
    pub amount: Money,
    /// Credit note date.
    pub credit_date: Date,
}

/// Direction of a bank movement (FR-SRC-08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowDirection {
    /// Money into the collection account.
    Inflow,
    /// Money out of the collection account.
    Outflow,
}

/// `BankFlow` (D-05, FR-SRC-08): date, amount, counterparty hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BankFlow {
    /// Value date.
    pub date: Date,
    /// Amount.
    pub amount: Money,
    /// Inflow or outflow.
    pub direction: FlowDirection,
    /// SHA-256 of the raw counterparty string.
    pub counterparty_hash: ContentHash,
}

/// `FactorBookRow` (D-05, FR-SRC-09): schema version 1, columns `purchase_id, invoice_key_ref, face_minor,
/// outstanding_minor, receipt_date, receipt_minor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorBookRow {
    /// Purchase identifier.
    pub purchase_id: PurchaseId,
    /// Invoice key reference (hex of the invoice key; D-49.5).
    pub invoice_key_ref: InvoiceKey,
    /// Face amount.
    pub face: Money,
    /// Outstanding amount.
    pub outstanding: Money,
    /// Receipt date, if a receipt is on the row.
    pub receipt_date: Option<Date>,
    /// Receipt amount, if a receipt is on the row.
    pub receipt_amount: Option<Money>,
}
