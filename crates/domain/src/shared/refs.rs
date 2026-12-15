//! Customer, invoice, tag and log value objects (SRS 3.3; D-01, D-02, FR-INV-03).

use super::{
    CustomerKind, Date, DomainError, EvidenceGrade, EvidenceId, FreshnessLimit, Instant,
    InvoiceStatus, Money, ProgramId,
};
use super::{CUSTOMER_PSEUDONYM_DOMAIN, MAX_REFERENCE_BYTES};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;

/// Wire form of a customer ID: `{"kind": "ein", "digits": "123456789"}` (`docs/wire/encoding.md`).
#[derive(Serialize, Deserialize)]
struct CustomerIdWire {
    kind: CustomerKind,
    digits: String,
}

/// First 4 bytes as 8 lowercase hex characters: the only part of a key or tag that `Debug` and logs may
/// show (NFR-05, SRS 3.3). Data-only, no behaviour, so derived `Debug` elsewhere never panics.
fn hex_prefix(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(8);
    for byte in bytes.iter().take(4) {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Shared rule of `CustomerInvoiceRef` and `PoNumber`: 1 to `MAX_REFERENCE_BYTES` bytes, no byte below
/// 0x20 (D-48), so the 0x1f key separator cannot occur inside a component.
fn validate_reference(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty() || raw.len() > MAX_REFERENCE_BYTES || raw.bytes().any(|b| b < 0x20) {
        return Err(DomainError::InvalidReference);
    }
    Ok(())
}

/// Customer (account debtor) identity: EIN or DUNS, 9 ASCII digits, no checksum (SRS 3.3, D-01). Equality
/// is on both kind and digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "CustomerIdWire", into = "CustomerIdWire")]
pub struct CustomerId {
    kind: CustomerKind,
    digits: [u8; 9],
}

impl CustomerId {
    /// `digits` must be exactly 9 ASCII digits; otherwise `InvalidCustomerId` (D-01).
    pub fn new(kind: CustomerKind, digits: &str) -> Result<CustomerId, DomainError> {
        let bytes: [u8; 9] = digits
            .as_bytes()
            .try_into()
            .map_err(|_| DomainError::InvalidCustomerId)?;
        if !bytes.iter().all(u8::is_ascii_digit) {
            return Err(DomainError::InvalidCustomerId);
        }
        Ok(CustomerId {
            kind,
            digits: bytes,
        })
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
        let mut out = [0u8; 10];
        out[0] = match self.kind {
            CustomerKind::Ein => b'E',
            CustomerKind::Duns => b'D',
        };
        out[1..].copy_from_slice(&self.digits);
        out
    }
}

/// The invoice identifier as it appears in the customer's system, stored raw, 1 to 64 bytes (SRS 3.3).
/// Never the supplier's own number (FR-INV-04).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CustomerInvoiceRef(String);

impl CustomerInvoiceRef {
    /// Non-empty and at most `MAX_REFERENCE_BYTES`; otherwise `InvalidReference`.
    pub fn new(raw: &str) -> Result<CustomerInvoiceRef, DomainError> {
        validate_reference(raw)?;
        Ok(CustomerInvoiceRef(raw.to_string()))
    }

    /// The raw text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Purchase order number, stored raw, 1 to 64 bytes (SRS 3.3).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PoNumber(String);

impl PoNumber {
    /// Non-empty and at most `MAX_REFERENCE_BYTES`; otherwise `InvalidReference`.
    pub fn new(raw: &str) -> Result<PoNumber, DomainError> {
        validate_reference(raw)?;
        Ok(PoNumber(raw.to_string()))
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InvoiceKey({}..)", hex_prefix(self.as_bytes()))
    }
}

fixed_bytes! {
    /// The 32 VOPRF output bytes of a [`Tag`], hex on the wire (`docs/wire/encoding.md`).
    #[derive(Debug)]
    TagBytes, 32
}

/// Wire form of a tag: `{"value": "<64 hex>", "epoch": n}`; every 32-byte value is valid.
#[derive(Serialize, Deserialize)]
struct TagWire {
    value: TagBytes,
    epoch: KeyEpoch,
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
    /// 16 bytes (D-01). Uses the `hmac` crate with `sha2` (D-41), not a hand-rolled HMAC.
    pub fn derive(program_secret: &[u8; 32], customer: &CustomerId) -> CustomerPseudonym {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(program_secret)
            .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
        mac.update(CUSTOMER_PSEUDONYM_DOMAIN.as_bytes());
        mac.update(&customer.preimage_bytes());
        let full = mac.finalize().into_bytes();
        let mut out = [0u8; 16];
        out.copy_from_slice(&full[..16]);
        CustomerPseudonym::from_bytes(out)
    }
}

/// VOPRF key epoch; every tag carries its epoch (SRS 1.3, FR-REG-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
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
/// .
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "TagWire", into = "TagWire")]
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Tag({}.., epoch {})",
            hex_prefix(&self.value),
            self.epoch.get()
        )
    }
}

/// Zero-based index of a leaf in the tag log (SRS 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    pub fn is_fresh(&self, now: Instant, limit: FreshnessLimit) -> bool {
        let age = i128::from(now.millis()) - i128::from(self.captured_at.millis());
        age <= i128::from(limit.secs()) * 1000
    }
}

/// Read-only view of an Invoice for other contexts (FR-FIN-03, I2, FR-FIN-07, FR-REC-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Date the customer paid (the latest payment date), if any payment is known (FR-FIN-07, FR-REC-01).
    pub paid_date: Option<Date>,
    /// Total credited amount (FR-INV-05).
    pub credited: Money,
    /// Highest grade among stored facts.
    pub grade: EvidenceGrade,
    /// Capture time of the newest stored fact.
    pub captured_at: Instant,
    /// Evidence records behind the stored facts (FR-INV-01).
    pub evidence: Vec<EvidenceId>,
}

impl From<Tag> for TagWire {
    fn from(tag: Tag) -> TagWire {
        TagWire {
            value: TagBytes::from_bytes(tag.value),
            epoch: tag.epoch,
        }
    }
}

impl From<TagWire> for Tag {
    fn from(wire: TagWire) -> Tag {
        Tag::new(*wire.value.as_bytes(), wire.epoch)
    }
}

impl From<CustomerId> for CustomerIdWire {
    fn from(id: CustomerId) -> CustomerIdWire {
        CustomerIdWire {
            kind: id.kind,
            digits: id.digits.iter().map(|d| char::from(*d)).collect(),
        }
    }
}

impl TryFrom<CustomerIdWire> for CustomerId {
    type Error = DomainError;

    /// Deserialization goes through [`CustomerId::new`].
    fn try_from(wire: CustomerIdWire) -> Result<CustomerId, DomainError> {
        CustomerId::new(wire.kind, &wire.digits)
    }
}

impl From<CustomerInvoiceRef> for String {
    fn from(value: CustomerInvoiceRef) -> String {
        value.0
    }
}

impl TryFrom<String> for CustomerInvoiceRef {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<CustomerInvoiceRef, DomainError> {
        CustomerInvoiceRef::new(&raw)
    }
}

impl From<PoNumber> for String {
    fn from(value: PoNumber) -> String {
        value.0
    }
}

impl TryFrom<String> for PoNumber {
    type Error = DomainError;

    fn try_from(raw: String) -> Result<PoNumber, DomainError> {
        PoNumber::new(&raw)
    }
}
