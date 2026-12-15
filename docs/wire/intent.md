# Registration intent encoding and operator evaluate (frozen shape)

Spec: FR-REG-05, FR-REG-06, I5; D-07, D-12. Rust: `IntentToken` in `crates/ports/src/oprf.rs`.

## Canonical encoding

Fixed-width binary, integers big-endian (same convention as the leaf, PENDING D-37):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 16 | `factor_pseudonym` |
| 16 | 16 | `purchase_id` |
| 32 | 8 | `expiry`, `i64` milliseconds since the Unix epoch, UTC |
| 40 | 16 | `nonce` |

Total 56 bytes. The signature is ed25519 by the factor's program pseudonym key over

```text
"factorcheck/intent/v1" (21 ASCII bytes, `INTENT_SIGNATURE_DOMAIN`) || the 56 bytes above
```

## Rules

- `expiry` is at most 10 minutes (`MAX_INTENT_LIFETIME_SECS`, config `intent_expiry_secs`) after the time the
  operator receives the request, and not in the past (FR-REG-05).
- The `nonce` is fresh per intent. An operator remembers (factor, nonce) until expiry. A repeat with the same
  blinded element returns the same evaluation and counts once; the same nonce with a different blinded element
  is rejected with `port.intent_rejected` (PROVISIONAL D-S0b-14).
- Quota (FR-REG-06, D-07): sliding 1-hour in-memory window per operator, per factor, default 1 000 units
  (`rate_limit` config). Each accepted evaluation counts one unit; an intent that expires without an append
  counts one unit, evaluated lazily. Exhausted quota: `port.rate_limited`. Operators log counts, never inputs.

## HTTP form

`POST /v1/operator/evaluate`

```json
{
  "intent": {
    "factor": "<hex16>", "purchase_id": "<hex16>", "expiry": 1767225600000,
    "nonce": "<hex16>", "signature": "<hex64>"
  },
  "blinded": "<hex32>"
}
```

Response `{ "evaluated": "<hex32>", "proof": "<hex64>" }`. The client verifies each operator's DLEQ proof against
that operator's share public key for the epoch (`GET /v1/operator/keys/{epoch}`) before combining (FR-REG-02,
I5). Group elements are 32-byte compressed ristretto255 points; the proof is `c || s`, two 32-byte scalars
(RFC 9497, ristretto255-SHA512 VOPRF mode).
