# FactorCheck HTTP API (frozen, Stage 0)

Spec: FR-API-01, FR-API-03, NFR-09, NFR-07; decisions D-12, D-14, D-30, D-31. Implemented by lane L4b over the
use cases of lane L4a (`crates/app/src/services.rs`). Value encodings (hex, money, dates, instants) are in
`docs/wire/encoding.md`; canonical JSON in `docs/wire/canonical-json.md`.

## 1. Conventions

- Base path `/v1`. JSON bodies, `Content-Type: application/json`, UTF-8.
- Every field name is `snake_case`. Unknown request fields are rejected with `app.invalid_request` (400).
- All identifiers, hashes, keys and signatures are lowercase hex strings (`docs/wire/encoding.md`).
- Success: 200 with a body, 201 for a created resource, 204 for no content. Failure: the error body below.
- Pagination is not part of the MVP; list endpoints return everything (D-20 scale).

## 2. Authentication and request signing (NFR-09, D-12, D-31)

Every request except the routes marked "public" and the operator routes (section 4) carries:

| Header | Value |
| --- | --- |
| `X-FactorCheck-Participant` | hex `ParticipantId` (16 bytes) of the caller |
| `X-FactorCheck-Timestamp` | request time, integer milliseconds since the Unix epoch, UTC |
| `X-FactorCheck-Nonce` | 16 random bytes as hex; unique per request |
| `X-FactorCheck-Signature` | ed25519 signature, 64 bytes as hex |
| `Idempotency-Key` | required on every mutating request (POST); any printable ASCII, 1 to 128 bytes |

The signature is ed25519 under the participant's registered key (`Participant::signing_key`) over the bytes
of this ASCII string (lines joined with a single LF, no trailing LF):

```text
factorcheck/request/v1
<METHOD>
<PATH-AND-QUERY>
<hex SHA-256 of the raw request body; of the empty string for a body-less request>
<X-FactorCheck-Timestamp value>
<X-FactorCheck-Nonce value>
<Idempotency-Key value, or the empty string when the header is absent>
```

The first line is `REQUEST_SIGNATURE_DOMAIN`. `METHOD` is upper case. `PATH-AND-QUERY` is exactly the request
target as sent, query included. The server rejects a request whose timestamp differs from its clock by more
than 5 minutes (plus or minus) with `app.unauthenticated`, and a nonce already seen for that participant inside
that window with `app.unauthenticated`. Unknown participant, bad signature or missing header: 401
`app.unauthenticated`. A valid signature for an action the participant may not perform (for example a factor
reading another factor's purchase): 403 `app.forbidden`.

`POST /v1/participants` is self-authenticating: the `ParticipantId` is derived from `signing_key`
(`docs/wire/encoding.md`, identifier derivation), and the request is verified against the key in its own body.

## 3. Idempotency (FR-API-03, NFR-07, D-12, D-30)

The `Idempotency-Key` header becomes the command's `idempotency_key`. The first request with a given
(participant, key) runs and its response is stored. A repeat with the same key and the same request hash
returns the stored status and body with the response header `Idempotent-Replay: true` and no new side effects,
including for log appends and for a rejected duplicate registration (D-30: same rejection, no leaf written).
The same key with a different request: 422 `app.idempotency_key_reuse`.

## 4. Routes

"Caller" is the authenticated participant. Request and response field lists follow the command and view types
in `crates/app/src/commands.rs` and `views.rs`.

### Program setup and participants

| Method and path | Use case | Body (request) | Success |
| --- | --- | --- | --- |
| `POST /v1/programs` | `ProgramService::create_program` | `terms`, `key_epoch` | 201 `{program_id}` |
| `POST /v1/participants` | `ProgramService::register_participant` | `role`, `label`, `signing_key`, optional `pseudonym_key` (factors joining a program, D-49.17), optional `anchor_address`, optional `program_id` | 201 `{participant_id}` |

### Evidence

| Method and path | Use case | Body | Success |
| --- | --- | --- | --- |
| `POST /v1/programs/{program_id}/evidence` | `EvidenceService::ingest` | `records` (source records, `docs/wire/encoding.md`) | 201 `{evidence_ids}` |
| `POST /v1/evidence/{evidence_id}/verify` | `EvidenceService::verify` | none | 200 `EvidenceView` |
| `GET /v1/evidence/{evidence_id}` | `EvidenceService::evidence` (read-only, D-49.20) | none | 200 `EvidenceView` |

### Financing

| Method and path | Use case | Body | Success |
| --- | --- | --- | --- |
| `POST /v1/programs/{program_id}/offers` | `FinancingService::submit_offer` | `factor`, `invoice_key`, `face`, `requested_advance`, `evidence_ids` | 201 `{purchase_id}` |
| `GET /v1/purchases/{purchase_id}` | `FinancingService::status` | none | 200 `PurchaseView` |
| `POST /v1/purchases/{purchase_id}/receipts` | `FinancingService::record_receipt` | `date`, `amount` | 204 |
| `POST /v1/purchases/{purchase_id}/close` | `FinancingService::close` | `reason` in `withdrawn`, `repurchased`, `defaulted` | 204 |

An offer rejected for `financing.amount_mismatch` or `financing.ineligible_status` still creates the purchase
in state `rejected` with its stored reason (D-06); the response is the error, and `GET` shows the purchase.

### Registry

| Method and path | Use case | Body | Success |
| --- | --- | --- | --- |
| `POST /v1/purchases/{purchase_id}/intents` | `RegistryService::open_intent` | `expiry`, `nonce` (the node signs through the `Signer` port, D-42) | 201 `IntentToken` |
| `POST /v1/purchases/{purchase_id}/registrations` | `RegistryService::register` | `tag` (`{value, epoch}`; the node builds and signs the 109-byte leaf through the `Signer` port, D-42, `docs/wire/leaf.md`) | 201 receipt `{tag, leaf_index, tree_size, root}` |
| `GET /v1/programs/{program_id}/log/head` | `TagLogStore::head` | none | 200 `{tree_size, root}` (public) |
| `GET /v1/programs/{program_id}/log/leaves?from=&to=` | `TagLogStore::leaves` | none | 200 `{leaves: [hex, ...]}` (public) |
| `GET /v1/programs/{program_id}/log/inclusion?index=&size=` | `RegistryService::inclusion` | none | 200 `{leaf_index, tree_size, path: [hex, ...]}` (public) |
| `GET /v1/programs/{program_id}/log/consistency?old=&new=` | `RegistryService::consistency` | none | 200 `{old_size, new_size, path: [hex, ...]}` (public) |
| `GET /v1/programs/{program_id}/log/audit?size=` | `RegistryService::audit(program, at)` | none | 200 `AuditReport` (public) |
| `GET /v1/programs/{program_id}/anchors/latest` | `RegistryService::latest_anchor` | none | 200 `SignedAnchor` or 204 (public) |

A duplicate tag returns 409 `registry.duplicate_registration` with
`details: {"winning_leaf_index": <u64>, "tree_size": <u64>}`; no leaf is written and the tree size is unchanged
(D-04). The log is public (FR-REG-10): the "public" routes need no signature headers.

### Reconciliation and alerts

| Method and path | Use case | Body | Success |
| --- | --- | --- | --- |
| `POST /v1/programs/{program_id}/runs` | `ReconciliationService::schedule` | `period` `{start, end}` | 201 `{run_id}` |
| `GET /v1/runs/{run_id}` | `ReconciliationService::result` | none | 200 `RunView` (caller's own output only, I7) |
| `POST /v1/runs/{run_id}/inputs` | `ReconciliationService::submit_input` | sealed input envelope (`docs/wire/sealed-input.md`) | 204 |
| `GET /v1/enclave/attestation` | `ReconciliationService::attestation` | none | 200 `{kind, document}` (public) |
| `GET /v1/alerts` | `ReconciliationService::alerts` | none | 200 `{alerts: [AlertView]}` (caller's alerts) |
| `POST /v1/alerts/{alert_id}/consent` | `ReconciliationService::consent` | none | 200 `AlertView` |

### Operator service (separate binary, `services/operator`; not signed by a participant)

The operator evaluate endpoint is authenticated by the signed intent, not a participant key (D-12). Intent
format and quota rules: `docs/wire/intent.md`.

| Method and path | Operation | Body | Success |
| --- | --- | --- | --- |
| `GET /v1/operator/keys/{epoch}` | `OprfOperator::share_key` | none | 200 `{operator, epoch, key}` |
| `POST /v1/operator/evaluate` | `OprfOperator::evaluate` | `intent`, `blinded` (hex, 32 bytes) | 200 `{evaluated, proof}` (hex, 32 and 64 bytes) |
| `POST /v1/operator/evaluate-run` | `OprfOperator::evaluate_for_run` | enclave `intent` (with attestation, D-43), `blinded` | 200 `{evaluated, proof}` |
| `POST /v1/operator/anchor-sign` | co-signing (FR-REG-09, lane L5b) | `program_id`, `epoch`, `size`, `root`, `nonce`, `consistency_proof` | 200 `{signer, signature}` |

### Operations

| Method and path | Purpose |
| --- | --- |
| `GET /v1/health` | liveness, 200 `{status: "ok"}` (public) |
| `GET /metrics` | Prometheus text exposition (public), names in `docs/wire/metrics.md` |

## 5. Error body (D-12, D-14)

```json
{ "error": { "code": "financing.stale_evidence", "message": "evidence is stale", "details": {} } }
```

`code` is the frozen `code()` of the error (`crates/domain`, `crates/ports/src/error.rs`) and is the only field
clients may match on. `message` is human-readable and never contains keys, references, amounts or credentials
(NFR-05). `details` is `{}` except where a route above says otherwise.

## 6. Transport mapping table (D-12)

The HTTP adapter maps `AppError::code()` to a status with this table. A code that is not in the table is a
bug: the adapter returns 500 `port.internal`. D-12 fixed statuses: ErrDuplicate 409, ErrStaleEvidence 422,
ErrAmountMismatch 422, ErrUnsupportedTls 422, ErrConflict 409, ErrInvalidTransition 409, authentication 401,
authorization 403. All other statuses are proposed in D-49.14 and confirmed.

| Code | HTTP | Meaning |
| --- | --- | --- |
| `program.duplicate_member` | 409 |  |
| `program.unknown_member` | 403 | Not a program member |
| `program.pseudonym_role_mismatch` | 422 |  |
| `evidence.invalid_transition` | 409 | ErrInvalidTransition (D-12) |
| `receivables.status_regression` | 409 | ErrStatusRegression (FR-INV-06) |
| `receivables.invoice_rejected` | 409 | Rejected is terminal (D-02) |
| `receivables.evidence_grade_too_low` | 422 | I1 |
| `receivables.customer_mismatch` | 422 |  |
| `receivables.unknown_transform` | 422 | FR-INV-02 |
| `receivables.invalid_profile` | 422 | FR-INV-02 |
| `receivables.invalid_normalized_reference` | 422 |  |
| `registry.duplicate_registration` | 409 | ErrDuplicate (D-12, D-30); body carries details |
| `registry.unknown_registration` | 404 |  |
| `registry.already_released` | 409 |  |
| `registry.release_tag_mismatch` | 422 |  |
| `registry.epoch_mismatch` | 422 |  |
| `registry.invalid_proof` | 422 | FR-REG-08 |
| `registry.anchor_not_monotonic` | 409 | I6, D-09 |
| `registry.uniqueness_violated` | 500 | I4 violated by stored log: integrity fault |
| `reconciliation.invalid_transition` | 409 | ErrInvalidTransition (D-12) |
| `reconciliation.invalid_input` | 422 |  |
| `reconciliation.consent_not_allowed` | 403 | D-10 |
| `participants.anchor_address_role_mismatch` | 422 |  |
| `financing.amount_mismatch` | 422 | ErrAmountMismatch (D-12) |
| `financing.ineligible_status` | 422 | ErrIneligibleStatus |
| `financing.stale_evidence` | 422 | ErrStaleEvidence (D-12) |
| `financing.grade_below_minimum` | 422 | I2 |
| `financing.advance_exceeds_rate` | 422 | FR-FIN-05 |
| `financing.concentration_exceeded` | 422 | FR-FIN-06 |
| `financing.registration_mismatch` | 409 | I3 |
| `financing.invalid_transition` | 409 | ErrInvalidTransition (D-12) |
| `financing.not_settleable` | 409 | FR-FIN-07 |
| `shared.money.negative` | 400 | Negative amount |
| `shared.money.currency_mismatch` | 422 | Currency mismatch |
| `shared.money.overflow` | 422 | Arithmetic overflow |
| `shared.money.division_by_zero` | 422 | Division by zero |
| `shared.invalid_customer_id` | 400 | Request value failed validation |
| `shared.invalid_reference` | 400 | Request value failed validation |
| `shared.invalid_basis_points` | 400 | Request value failed validation |
| `shared.invalid_date` | 400 | Request value failed validation |
| `shared.invalid_length` | 400 | Request value failed validation |
| `shared.invalid_hex` | 400 | Request value failed validation |
| `shared.unknown_variant` | 400 | Request value failed validation |
| `shared.invalid_value` | 400 | Request value failed validation |
| `port.not_found` | 404 |  |
| `port.conflict` | 409 | Surfaces as app.conflict after 3 retries (NFR-06) |
| `port.unavailable` | 503 | Retryable |
| `port.timeout` | 504 | Retryable |
| `port.integrity` | 500 | Integrity fault |
| `port.rate_limited` | 429 | FR-REG-06 |
| `port.intent_rejected` | 403 | FR-REG-05 |
| `port.unknown_epoch` | 422 |  |
| `port.invalid_argument` | 400 |  |
| `port.internal` | 500 |  |
| `source.unsupported_tls` | 422 | ErrUnsupportedTls (D-12, FR-ZK-04): use the e-invoicing or connector route |
| `source.ambiguous_field` | 422 | FR-SRC-10 |
| `source.rejected_field` | 422 | FR-SRC-10 |
| `source.unmapped_status` | 422 | D-05 |
| `source.unknown_peppol_code` | 422 | D-26 |
| `source.too_many_decimals` | 422 | D-05 |
| `source.malformed` | 422 |  |
| `source.unsupported_schema_version` | 422 | FR-SRC-09 |
| `source.config_invalid` | 500 | Server configuration |
| `source.unavailable` | 502 | Upstream unreachable |
| `verify.malformed_proof` | 422 |  |
| `verify.notary_signature_invalid` | 422 | FR-ZK-03 |
| `verify.signature_invalid` | 422 | D-05 |
| `verify.server_name_mismatch` | 422 | FR-ZK-03 |
| `verify.session_stale` | 422 | FR-ZK-03 |
| `verify.fields_mismatch` | 422 | FR-ZK-03 |
| `verify.unsupported_tls` | 422 | FR-ZK-04 |
| `verify.attestation_chain_invalid` | 422 | FR-REC-02 |
| `verify.pcr_mismatch` | 422 | FR-REC-02, I11 |
| `verify.user_data_binding_mismatch` | 422 | FR-REC-02 |
| `verify.simulated_not_accepted` | 422 | FR-REC-09, I11 |
| `verify.output_signature_invalid` | 422 | I11 |
| `app.conflict` | 409 | ErrConflict (D-12) |
| `app.unauthenticated` | 401 | NFR-09 |
| `app.forbidden` | 403 | NFR-09 |
| `app.not_found` | 404 |  |
| `app.idempotency_key_reuse` | 422 | NFR-07 |
| `app.invalid_request` | 400 |  |

Mapping from SRS error names to codes: `ErrDuplicate` is `registry.duplicate_registration` (domain registry
error, D-30, never a `PortError`); `ErrStaleEvidence` is `financing.stale_evidence`; `ErrAmountMismatch` is
`financing.amount_mismatch`; `ErrIneligibleStatus` is `financing.ineligible_status`; `ErrStatusRegression` is
`receivables.status_regression`; `ErrUnsupportedTls` is `source.unsupported_tls` (also
`verify.unsupported_tls`); `ErrConflict` is `app.conflict`; `ErrInvalidTransition` is
`financing.invalid_transition`, `evidence.invalid_transition` or `reconciliation.invalid_transition` by
aggregate.

## 7. CLI mapping (FR-API-02, D-31)

`factorcheck` exposes the same use cases plus `factorcheck prove`, `factorcheck log audit`,
`factorcheck enclave verify`, `factorcheck scenario run <file>` and `factorcheck bench run` (lane L4c). The CLI
calls the application services in process or this API over HTTP; it uses the same error codes.
