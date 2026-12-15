# Canonical JSON (frozen, Stage 0)

Spec: FR-REC-10, FR-SCN-04, FR-REC-06; D-10, D-13, D-28. Used for `RunOutput` and its digest, sealed-input
plaintext, and scenario reports (the report JSON is the golden).

## Rules (D-28)

1. UTF-8, no byte order mark, no insignificant whitespace, no trailing newline.
2. Objects: members sorted ascending by the UTF-8 byte order of the key; no duplicate keys.
3. Numbers: integers only, decimal, no leading zeros, no `+`, no `-0`, no fraction, no exponent. No floats.
4. Strings: UTF-8 written raw, except `"` as `\"`, `\` as `\\` and every code point below U+0020 as `\u00xx`
   with lowercase hex. `/` is not escaped. No other escapes. Non-ASCII is not escaped.
5. Literals `true` and `false` allowed; `null` is never used (optional members are omitted).
6. Arrays keep their order; each schema names the order. Arrays of alert objects are sorted ascending by the
   canonical bytes of each element; arrays of identifiers ascending by hex.
7. Value encodings (money as string, dates, hex) are those of `docs/wire/encoding.md`.

## `RunOutput` (FR-REC-06, FR-REC-09)

```json
{
  "alerts": [ { "kind": "over_advance_detected", "...": "per variant below" } ],
  "period": { "end": "2026-03-31", "start": "2026-03-01" },
  "program_id": "<hex32>",
  "recipient": "<hex16>",
  "run_id": "<hex16>",
  "simulated": false
}
```

An empty `alerts` array means "run completed, no alerts". Alert objects by `kind` (the `AlertKind` string; the
fields are exactly the `AlertContent` variant fields, no others, I7):

| `kind` | Extra members |
| --- | --- |
| `duplicate_detected` (rejected factor, D-04 a) | `variant: "rejected"`, `purchase_id`, `tag`, `winning_leaf_index`, `inclusion_proof` (`{leaf_index, path, tree_size}`), `no_release_through` |
| `duplicate_detected` (winning factor, D-04 b) | `variant: "winner"`, `tag`, `leaf_index`, `attempted_at` |
| `duplicate_detected` (supplier, D-29) | `variant: "supplier"`, `tag`, `attempted_at` |
| `over_advance_detected`, `remittance_break_detected`, `concentration_limit_breach` | `customer` (pseudonym hex16), `purchase_ids`, `bucket` |
| `roll_forward_break_detected` | `customer`, `bucket` |
| `early_repayment_flag`, `remittance_unknown` | `customer`, `purchase_ids` |
| `unmatched_purchase` (owning factor, D-55) | `purchase_ids` |
| `unmatched_purchase` (supplier, D-55) | `variant: "supplier"` |
| supplier notice (D-29) | `variant: "supplier"`, `customer`, optional `bucket` (kind is the notified type) |
| `run_completed` | none (never present together with other alerts) |

## Digest and signature (D-10, FR-REC-10)

```text
digest    = SHA-256( canonical JSON bytes of RunOutput )
signature = ed25519( enclave signing key,
                     "factorcheck/run-output/v1" (`RUN_OUTPUT_SIGNATURE_DOMAIN`) || digest )
```

The same inputs give a byte-identical digest (FR-REC-10); the signature is excluded from the digest. Simulated
mode signs with a development key and sets `"simulated": true`, and production verifiers reject it unless
`accept_simulated_enclave` is on (FR-REC-09, I11).

## Scenario report

The report (`testdata/scenarios/report.schema.json`) is serialised with these rules; two runs are
byte-identical (FR-SCN-04). A Markdown rendering is derived from it and carries no timestamps.
