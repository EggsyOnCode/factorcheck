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

The sender encrypts one plaintext per run. The HPKE crate is a new dependency outside the S0a crypto allowlist
and requires a decision before lane L3c (D-34); this file freezes the parameters only.

## Envelope (HTTP and `SealedInput`)

```json
{ "run_id": "<hex16>", "from": "<hex16>", "kind": "factor_book" | "supplier_facts",
  "enc": "<hex32>", "ciphertext": "<hex>" }
```

## Plaintext

Canonical JSON (`docs/wire/canonical-json.md`) of `FactorInput` (kind `factor_book`) or `SupplierInput` (kind
`supplier_facts`), field names as in `crates/domain/src/reconciliation/mod.rs`, encodings as in
`docs/wire/encoding.md`. A factor sends only its own book (NFR-05). `InvoiceEntry.verified_grade` must be
absent; any value is ignored. `SupplierInput.pseudonym_secret` is hex32 (PROVISIONAL D-S0b-7).
Lists: `purchases` ascending by `purchase_id`; `customers` ascending by `customer`; `invoices` ascending by
`invoice_key`; `evidence` ascending by `proof` hash.

## Tag join (FR-REC-04, D-10, D-27)

The supplier's input carries invoice keys; the enclave obtains each tag through the operator protocol via the
host's vsock proxy, verifies each DLEQ proof itself and combines shares itself with `crates/voprf-threshold`.
The enclave then joins factor purchases to customer facts on the tag.

## Attestation document

- Nitro (`kind: nitro`): the raw COSE_Sign1 attestation document (CBOR, D-28). `user_data` is
  `"factorcheck/attestation/v1" || hpke_public_key (32) || signing_public_key (32)`; PCR0 to PCR2 are compared
  with the published measurement; the certificate chain leads to the AWS Nitro root (FR-REC-02).
- Simulated (`kind: simulated`, FR-REC-09, D-19): canonical JSON
  `{"hpke_public_key": hex32, "kind": "simulated", "signature": hex64, "signing_public_key": hex32}` where
  `signature` is ed25519 by `signing_public_key` over
  `"factorcheck/attestation/v1" || hpke_public_key || signing_public_key`. Verifiers reject it unless
  `accept_simulated_enclave` is configured (I11). PROVISIONAL D-S0b-15.
