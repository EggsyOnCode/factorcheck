//! Customer, invoice, tag and log value objects (SRS 3.3; D-01, D-02, FR-INV-03).

use super::{
    CustomerKind, DomainError, EvidenceGrade, EvidenceId, FreshnessLimit, Instant, InvoiceStatus,
    Money, ProgramId,
};
use std::fmt;

/// Customer (account debtor) identity: EIN or DUNS, 9 ASCII digits, no checksum (SRS 3.3, D-01). Equality
/// is on both kind and digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomerId {
    kind: CustomerKind,
    digits: [u8; 9],
}

impl CustomerId {
    /// `digits` must be exactly 9 ASCII digits; otherwise `InvalidCustomerId` (D-01).
    pub fn new(_kind: CustomerKind, _digits: &str) -> Result<CustomerId, DomainError> {
        todo!("L1a: SRS 3.3 CustomerId (D-01)")
    }

    /// Kind tag.
    pub fn kind(&self) -> CustomerKind {
        self.kind
    }

    /// The 9 ASCII digit bytes.
    pub fn digits(&self) -> &[u8; 9] {
        &self.digits
    }

    /// Key-preimage form: the ASCII kind byte (`E` or `D`) then the 9 digits, 10 bytes (FR-INV-03, D-02).
    pub fn preimage_bytes(&self) -> [u8; 10] {
        todo!("L1a: FR-INV-03 (D-02)")
    }
}

/// The invoice identifier as it appears in the customer's system, stored raw, 1 to 64 bytes (SRS 3.3).
/// Never the supplier's own number (FR-INV-04).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustomerInvoiceRef(String);

impl CustomerInvoiceRef {
    /// Non-empty and at most `MAX_REFERENCE_BYTES`; otherwise `InvalidReference`.
    pub fn new(_raw: &str) -> Result<CustomerInvoiceRef, DomainError> {
        todo!("L1a: SRS 3.3 CustomerInvoiceRef")
    }

    /// The raw text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Purchase order number, stored raw, 1 to 64 bytes (SRS 3.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PoNumber(String);

impl PoNumber {
    /// Non-empty and at most `MAX_REFERENCE_BYTES`; otherwise `InvalidReference`.
    pub fn new(_raw: &str) -> Result<PoNumber, DomainError> {
        todo!("L1a: SRS 3.3 PoNumber")
    }

    /// The raw text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fixed_bytes! {
    /// SHA-256 over the normalized (customer ID, PO number, customer invoice reference), FR-INV-03. Never
    /// leaves the factor in clear (SRS 1.3, D-06). `Debug` prints only the first 4 bytes (SRS 3.3, NFR-05).
    InvoiceKey, 32
}

impl fmt::Debug for InvoiceKey {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("L1a: SRS 3.3 InvoiceKey Debug prints only the first 4 bytes")
    }
}

fixed_bytes! {
    /// Merkle tree root, 32 bytes (SRS 3.3, FR-REG-08).
    #[derive(Debug)]
    MerkleRoot, 32
}

fixed_bytes! {
    /// Opaque 16-byte identifier assigned per program; maps to a factor only in the Participants context
    /// (SRS 3.3).
    #[derive(Debug)]
    FactorPseudonym, 16
}

fixed_bytes! {
    /// 16-byte per-program HMAC of a `CustomerId`; identifies a customer in alerts (SRS 3.3 as amended by
    /// D-01, FR-REC-06).
    #[derive(Debug)]
    CustomerPseudonym, 16
}

impl CustomerPseudonym {
    /// `HMAC-SHA256(program_secret, CUSTOMER_PSEUDONYM_DOMAIN || customer.preimage_bytes())` truncated to
    /// 16 bytes (D-01; PROVISIONAL D-S0b-5 fixes the construction). HMAC is built from `sha2` in the
    /// domain because the `hmac` crate is outside the domain allowlist (archtest rule 1).
    pub fn derive(_program_secret: &[u8; 32], _customer: &CustomerId) -> CustomerPseudonym {
        todo!("L1a: SRS 3.3 CustomerPseudonym (D-01)")
    }
}

/// VOPRF key epoch; every tag carries its epoch (SRS 1.3, FR-REG-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyEpoch(u32);

impl KeyEpoch {
    /// Wraps an epoch number; every u32 is valid.
    pub fn new(epoch: u32) -> KeyEpoch {
        KeyEpoch(epoch)
    }

    /// The epoch number.
    pub fn get(&self) -> u32 {
        self.0
    }
}

/// The VOPRF output over an invoice key (a pseudorandom 32 bytes) plus its key epoch (SRS 3.3). Log output
/// shows only a truncated prefix (NFR-05), so `Debug` prints the first 4 bytes and the epoch
/// (PROVISIONAL D-S0b-5).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag {
    value: [u8; 32],
    epoch: KeyEpoch,
}

impl Tag {
    /// Wraps a finalized VOPRF output; every 32-byte string is valid.
    pub fn new(value: [u8; 32], epoch: KeyEpoch) -> Tag {
        Tag { value, epoch }
    }

    /// The 32 VOPRF output bytes.
    pub fn value(&self) -> &[u8; 32] {
        &self.value
    }

    /// The key epoch.
    pub fn epoch(&self) -> KeyEpoch {
        self.epoch
    }
}

impl fmt::Debug for Tag {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!("L1a: NFR-05 Tag Debug prints a truncated prefix")
    }
}

/// Zero-based index of a leaf in the tag log (SRS 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeafIndex(u64);

impl LeafIndex {
    /// Wraps an index.
    pub fn new(index: u64) -> LeafIndex {
        LeafIndex(index)
    }

    /// The index.
    pub fn get(&self) -> u64 {
        self.0
    }
}

/// Number of leaves in the tag log (SRS 3.3, I6: never decreases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeSize(u64);

impl TreeSize {
    /// Wraps a size.
    pub fn new(size: u64) -> TreeSize {
        TreeSize(size)
    }

    /// The size.
    pub fn get(&self) -> u64 {
        self.0
    }
}

/// What a context needs to know about one EvidenceRecord without importing the Evidence context
/// (SRS 3.2 ApplyCustomerFact, I1, I2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRef {
    /// Evidence record identifier.
    pub id: EvidenceId,
    /// Grade computed by the domain (FR-SRC-02).
    pub grade: EvidenceGrade,
    /// When the fact was captured at its source.
    pub captured_at: Instant,
}

impl EvidenceRef {
    /// True when `now - captured_at <= limit` (D-03: staleness is a pure function of `captured_at`,
    /// `now` and the freshness limit; I2).
    pub fn is_fresh(&self, _now: Instant, _limit: FreshnessLimit) -> bool {
        todo!("L1b: I2 (D-03)")
    }
}

/// Read-only view of an Invoice for other contexts (FR-FIN-03, I2, FR-FIN-07, FR-REC-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceSnapshot {
    /// Owning program.
    pub program_id: ProgramId,
    /// Invoice key (clear, factor-local only; D-06).
    pub invoice_key: InvoiceKey,
    /// Customer (account debtor).
    pub customer: CustomerId,
    /// Latest customer-side status.
    pub status: InvoiceStatus,
    /// Customer-approved amount, if known.
    pub approved: Option<Money>,
    /// Amount the customer has paid so far.
    pub paid: Money,
    /// Total credited amount (FR-INV-05).
    pub credited: Money,
    /// Highest grade among stored facts.
    pub grade: EvidenceGrade,
    /// Capture time of the newest stored fact.
    pub captured_at: Instant,
    /// Evidence records behind the stored facts (FR-INV-01).
    pub evidence: Vec<EvidenceId>,
}
