# Sealed-input envelope and simulated attestation (frozen shape)

Spec: FR-REC-01, FR-REC-02, FR-REC-04, FR-REC-09, I7, I11; D-10, D-28. Rust: `SealedInput` in
`crates/ports/src/enclave.rs`, plaintext types in `crates/domain/src/reconciliation/mod.rs`.

## HPKE (RFC 9180), base mode

| Parameter | Value |
| --- | --- |
| KEM | DHKEM(X25519, HKDF-SHA256), id `0x0020` |
| KDF | HKDF-SHA256, id `0x0001` |
| AEAD | ChaCha20Poly1305, id `0x0003` |
| `info` | `"factorcheck/sealed-input/v1"` (`SEALED_INPUT_INFO`) |
| `aad` | `run_id` (16) `||` `from` participant id (16) `||` kind byte (`0x01` factor book, `0x02` supplier facts) |
| Recipient key | the enclave's X25519 public key from the attestation document |

The sender encrypts one plaintext per run. Exactly one HPKE crate is allowed, to be proposed by lane L3c
(`hpke` or `hpke-rs` with a libcrux or RustCrypto backend, audit status checked) and confirmed by the user
before any use (D-41); this file freezes the parameters only.

## Envelope (HTTP and `SealedInput`)

```json
{ "run_id": "<hex16>", "from": "<hex16>", "kind": "factor_book" | "supplier_facts",
  "reply_key": "<hex32>", "enc": "<hex32>", "ciphertext": "<hex>" }
```

`reply_key` is the X25519 public key the sender wants its output sealed to (D-45). Before sealing, the sender
verifies the enclave's attestation document with `AttestationVerifier` (I11).

## Sealed output (D-45)

`compute()` returns one entry per recipient, ascending by recipient ID. The enclave seals the canonical JSON of
that recipient's `RunOutput` to the recipient's `reply_key` with the same HPKE suite, `info =
"factorcheck/sealed-output/v1"` (`SEALED_OUTPUT_INFO`), `aad = run_id || recipient participant id`, inside the
enclave; the host only relays ciphertext (I7, NFR-05):

```json
{ "recipient": "<hex16>", "sealed": { "enc": "<hex32>", "ciphertext": "<hex>" },
  "digest": "<hex32>", "signature": "<hex64>" }
```

`digest` is SHA-256 of the plaintext canonical JSON and `signature` is ed25519 by the enclave key over
`RUN_OUTPUT_SIGNATURE_DOMAIN || digest`. The recipient decrypts, re-hashes and checks both
(`OutputVerifier`, I11).

## Plaintext

Canonical JSON (`docs/wire/canonical-json.md`) of `FactorInput` (kind `factor_book`) or `SupplierInput` (kind
`supplier_facts`), field names as in `crates/domain/src/reconciliation/mod.rs`, encodings as in
`docs/wire/encoding.md`. A factor sends only its own book (NFR-05). `InvoiceEntry` carries no grade (D-44): the
enclave verifies each `evidence` proof itself. Each evidence item carries `paid_status_reported` (D-47). `SupplierInput.pseudonym_secret` is hex32 (D-49.4).
Lists: `purchases` ascending by `purchase_id`; `customers` ascending by `customer`; `invoices` ascending by
`invoice_key`; `evidence` ascending by `proof` hash.

## Tag join (FR-REC-04, D-10, D-27)

The supplier's input carries invoice keys; the enclave obtains each tag through the operator protocol via the
host's vsock proxy, verifies each DLEQ proof itself and combines shares itself with `crates/voprf-threshold`.
The enclave then joins factor purchases to customer facts on the tag. The enclave is its own principal toward
the operators (D-43): `ReconciliationEnclave::run_intent` signs an `EnclaveIntentToken` with the attested key,
bound to the run and declaring the number of invoices (the per-run quota); operators verify the attestation
document before evaluating (`docs/wire/intent.md`).

## In-enclave verification (D-44)

The supplier input carries evidence proofs (TLSNotary presentations or signed messages), not grades. The enclave
verifies every proof itself through the `EvidenceVerification` seam of `evaluate()`, using the verification-only
`tlsn-core` and `ed25519-dalek` crates, and drops entries below the program minimum grade (FR-REC-03). A grade
claimed by a participant or the host does not exist in the input.

## Attestation document

- Nitro (`kind: nitro`): the raw COSE_Sign1 attestation document (CBOR, D-28). `user_data` is
  `"factorcheck/attestation/v1" || hpke_public_key (32) || signing_public_key (32)`; PCR0 to PCR2 are compared
  with the published measurement; the certificate chain leads to the AWS Nitro root (FR-REC-02).
- Simulated (`kind: simulated`, FR-REC-09, D-19): canonical JSON
  `{"hpke_public_key": hex32, "kind": "simulated", "signature": hex64, "signing_public_key": hex32}` where
  `signature` is ed25519 by `signing_public_key` over
  `"factorcheck/attestation/v1" || hpke_public_key || signing_public_key`. Verifiers reject it unless
  `accept_simulated_enclave` is configured (I11). D-49.12.
