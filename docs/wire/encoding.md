# Value encodings (frozen, Stage 0)

Spec: SRS 1.4, 3.3; D-01, D-28. Applies to the HTTP API (`docs/api.md`), scenario reports, sealed-input
plaintext and canonical JSON (`docs/wire/canonical-json.md`).

| Domain type | JSON encoding |
| --- | --- |
| Fixed-size bytes (`ProgramId` 32, `ParticipantId` 16, `PurchaseId` 16, `EvidenceId` 16, `RunId` 16, `AlertId` 16, `EventId` 16, `InvoiceKey` 32, `MerkleRoot` 32, `NodeHash` 32, `ProofRef` 32, `FactorPseudonym` 16, `CustomerPseudonym` 16, `ResultDigest` 32, `Ed25519PublicKey` 32, `Ed25519Signature` 64, tag value 32, nonces) | lowercase hex string, twice the byte length; uppercase hex is accepted on input and rejected in canonical JSON |
| `Tag` | object `{"value": hex32, "epoch": integer}` |
| `Money` | object `{"currency": "USD", "minor": "<decimal integer string>"}`; `minor` is a string because it is an i128 (D-01), non-negative, no leading zeros, no sign |
| `BasisPoints`, `KeyEpoch`, `LeafIndex`, `TreeSize`, `ProfileVersion` | JSON integer |
| `Date` | string `YYYY-MM-DD` (proleptic Gregorian) |
| `Instant` | JSON integer, milliseconds since the Unix epoch, UTC |
| String enums (`EvidenceGrade`, `InvoiceStatus`, `PurchaseState`, ...) | the enum's `as_str()` string (`crates/domain`) |
| `CustomerId` | string: kind letter `E` or `D` followed by 9 digits, for example `E123456789` (the key-preimage form, D-02) |
| `RatioBucket` | object `{"index": integer, "upper_inclusive_bp": integer or absent for the open top bucket}` |
| Optional values | the member is omitted; `null` is never used |
| Lists | JSON arrays; each schema states the order (ascending by hex or by canonical bytes unless noted) |

There are no floating-point numbers anywhere (NFR-03). Integers are written in decimal without leading zeros,
sign `+`, exponent or fraction.

## Identifier derivation (D-49.2)

Identifiers are never random (NFR-02, NFR-07). The application derives them as the first N bytes of
`SHA-256(ID_DERIVATION_DOMAIN || kind || 0x00 || inputs)` where `ID_DERIVATION_DOMAIN` is `factorcheck/id/v1`,
`kind` is the ASCII name below and `inputs` is the concatenation shown:

| Identifier | kind | inputs | N |
| --- | --- | --- | --- |
| `ParticipantId` | `participant` | `signing_key` (32 bytes) | 16 |
| `ProgramId` | `program` | creator `ParticipantId` (16) `||` `idempotency_key` bytes | 32 |
| `PurchaseId` | `purchase` | `ProgramId` (32) `||` actor `ParticipantId` (16) `||` `idempotency_key` bytes | 16 |
| `EvidenceId` | `evidence` | `ProgramId` (32) `||` `ProofRef` (32) | 16 |
| `RunId` | `run` | `ProgramId` (32) `||` period start days `i32` big-endian `||` period end days `i32` big-endian | 16 |
| `FactorPseudonym` | `factor_pseudonym` | `ProgramId` (32) `||` factor `ParticipantId` (16) | 16 |
| `AlertId` | `alert` | `RunId` or `ProgramId` (as applicable) `||` recipient `ParticipantId` `||` alert canonical bytes | 16 |

`EventId` is derived in `Event::new` as the first 16 bytes of
`SHA-256(EVENT_ID_DOMAIN || aggregate id bytes || sequence u64 big-endian || payload name)` where `sequence` is
the aggregate version plus the event's index in the batch.

## Source records on the wire

`POST /v1/programs/{program_id}/evidence` takes `records`, a list of
`{"fact": <CanonicalFact>, "evidence": <EvidenceDraft>, "raw": "<hex>"}`. `CanonicalFact` is
`{"type": "invoice" | "status" | "credit" | "bank_flow" | "factor_book_row", ...fields}` with the field names of
the Rust structs in `crates/ports/src/source.rs` (`snake_case`), encoded per the table above.
`CanonicalFact` also has `"receivables"` (`ReceivablesFact`: `customer`, `period_start`, `period_end`, `opening`, `closing`; I10, `docs/wire/factor-book.md`).
`EvidenceDraft` has `source_id`, `source_type`, `method`, `captured_at`, `proof_ref`, `paid_status_reported` (D-47). The grade is never sent
(FR-SRC-02).

## Domain-separation strings

All are in `crates/domain/src/shared/constants.rs`; changing one changes every vector that uses it.

| Constant | Value | Used by |
| --- | --- | --- |
| `INVOICE_KEY_DOMAIN` | `factorcheck/v1` | invoice key (FR-INV-03) |
| `LEAF_SIGNATURE_DOMAIN` | `factorcheck/leaf/v1` | leaf signature (FR-REG-07) |
| `INTENT_SIGNATURE_DOMAIN` | `factorcheck/intent/v1` | registration intent (FR-REG-05) |
| `ENCLAVE_INTENT_SIGNATURE_DOMAIN` | `factorcheck/intent-enclave/v1` | enclave-principal intent (FR-REC-04, D-43) |
| `SEALED_OUTPUT_INFO` | `factorcheck/sealed-output/v1` | HPKE info of sealed run outputs (D-45) |
| `REQUEST_SIGNATURE_DOMAIN` | `factorcheck/request/v1` | HTTP request signature (NFR-09) |
| `RUN_OUTPUT_SIGNATURE_DOMAIN` | `factorcheck/run-output/v1` | enclave output signature (FR-REC-06) |
| `SEALED_INPUT_INFO` | `factorcheck/sealed-input/v1` | HPKE info (FR-REC-01) |
| `CUSTOMER_PSEUDONYM_DOMAIN` | `factorcheck/pseudonym/customer/v1` | customer pseudonym HMAC (D-01) |
| `ID_DERIVATION_DOMAIN` | `factorcheck/id/v1` | identifier derivation (above) |
| `EVENT_ID_DOMAIN` | `factorcheck/event-id/v1` | event identifier |
| `ATTESTATION_USER_DATA_DOMAIN` | `factorcheck/attestation/v1` | attestation user data (FR-REC-02) |
| `ANCHOR_EIP712_NAME`, `ANCHOR_EIP712_VERSION` | `FactorCheck LogAnchor`, `1` | EIP-712 domain (D-09) |

Customer pseudonym (D-41): `HMAC-SHA256(key = program_secret (32 bytes),
message = CUSTOMER_PSEUDONYM_DOMAIN || customer_id preimage (10 bytes))` truncated to the first 16 bytes, computed
with the `hmac` crate over `sha2` (D-41). The
program secret is created at program setup and held by the supplier node and the enclave only.
