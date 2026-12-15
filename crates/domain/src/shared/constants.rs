//! Domain-separation strings and fixed wire constants (D-31, D-07, D-09, D-10, D-12, D-28).
//!
//! Every string is ASCII, versioned and never reused across purposes. Changing one changes every vector
//! that uses it, so they are frozen. Byte-level uses are in `docs/wire/`.

/// Invoice-key preimage prefix (FR-INV-03, D-31; original text `"assay/v1"`).
pub const INVOICE_KEY_DOMAIN: &str = "factorcheck/v1";

/// Leaf signature prefix (FR-REG-07, D-07, D-31; original text `"assay/leaf/v1"`).
pub const LEAF_SIGNATURE_DOMAIN: &str = "factorcheck/leaf/v1";

/// Registration-intent signature prefix (FR-REG-05, D-07).
pub const INTENT_SIGNATURE_DOMAIN: &str = "factorcheck/intent/v1";

/// Enclave-principal intent signature prefix (FR-REC-04, D-43).
pub const ENCLAVE_INTENT_SIGNATURE_DOMAIN: &str = "factorcheck/intent-enclave/v1";

/// HTTP request signature prefix (NFR-09, D-12; docs/api.md).
pub const REQUEST_SIGNATURE_DOMAIN: &str = "factorcheck/request/v1";

/// Prefix of the enclave signature over a result digest (FR-REC-06, FR-REC-10, D-10, D-28).
pub const RUN_OUTPUT_SIGNATURE_DOMAIN: &str = "factorcheck/run-output/v1";

/// HPKE `info` string for sealed inputs (FR-REC-01, D-10).
pub const SEALED_INPUT_INFO: &str = "factorcheck/sealed-input/v1";

/// Key under which the per-program HMAC for `CustomerPseudonym` is domain-separated (SRS 3.3, D-01).
pub const CUSTOMER_PSEUDONYM_DOMAIN: &str = "factorcheck/pseudonym/customer/v1";

/// HPKE `info` for sealed run outputs (FR-REC-06, D-45).
pub const SEALED_OUTPUT_INFO: &str = "factorcheck/sealed-output/v1";

/// Prefix for deterministic identifier derivation (D-49.2; NFR-02, NFR-07).
pub const ID_DERIVATION_DOMAIN: &str = "factorcheck/id/v1";

/// Prefix for deterministic event identifier derivation (D-49.2; NFR-02).
pub const EVENT_ID_DOMAIN: &str = "factorcheck/event-id/v1";

/// Prefix of the message the enclave's attestation user data signs or hashes (FR-ENC-03, FR-REC-02).
pub const ATTESTATION_USER_DATA_DOMAIN: &str = "factorcheck/attestation/v1";

/// EIP-712 domain name of the LogAnchor contract (FR-ANC-01, D-09).
pub const ANCHOR_EIP712_NAME: &str = "FactorCheck LogAnchor";

/// EIP-712 domain version of the LogAnchor contract (D-09).
pub const ANCHOR_EIP712_VERSION: &str = "1";

/// EIP-712 primary type string of an anchor (FR-REG-09, D-09).
pub const ANCHOR_EIP712_TYPE: &str =
    "Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)";

/// RFC 9162 leaf hash prefix (FR-REG-07, FR-REG-08).
pub const MERKLE_LEAF_PREFIX: u8 = 0x00;

/// RFC 9162 interior node hash prefix (FR-REG-08).
pub const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Separator byte between invoice-key preimage fields (FR-INV-03).
pub const KEY_FIELD_SEPARATOR: u8 = 0x1f;

/// Maximum byte length of `CustomerInvoiceRef` and `PoNumber` (SRS 3.3).
pub const MAX_REFERENCE_BYTES: usize = 64;

/// Maximum lifetime of a registration intent in seconds (FR-REG-05).
pub const MAX_INTENT_LIFETIME_SECS: u64 = 600;

/// Basis points in one whole (SRS 1.4).
pub const BASIS_POINTS_MAX: u16 = 10_000;
