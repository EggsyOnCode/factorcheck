# Factor-book export schema (frozen, Stage 0)

Spec: FR-SRC-09, FR-SRC-10; D-05. Rust: `FactorBookRow` in `crates/ports/src/source.rs`. Adapter: lane L1d
(`crates/adapters/src-factorbook`).

Schema version 1. Columns, in this order:

| Column | Type | Meaning |
| --- | --- | --- |
| `purchase_id` | hex, 32 characters | `PurchaseId` |
| `invoice_key_ref` | hex, 64 characters | `InvoiceKey` of the purchase (PROVISIONAL D-S0b-8) |
| `face_minor` | decimal integer | face amount in minor units, non-negative |
| `outstanding_minor` | decimal integer | outstanding amount in minor units, non-negative |
| `receipt_date` | `YYYY-MM-DD` or empty | receipt date; empty when the row has no receipt |
| `receipt_minor` | decimal integer or empty | receipt amount; empty exactly when `receipt_date` is empty |

CSV form: first line `# factorcheck-factor-book schema_version=1`, second line the header
`purchase_id,invoice_key_ref,face_minor,outstanding_minor,receipt_date,receipt_minor`, then one row per line,
comma separated, no quoting needed, `\n` line ends.

JSON form:

```json
{ "schema_version": 1,
  "rows": [ { "purchase_id": "...", "invoice_key_ref": "...", "face_minor": "100000",
              "outstanding_minor": "80000", "receipt_date": "2026-03-04", "receipt_minor": "20000" } ] }
```

(`*_minor` are decimal strings in JSON, as `Money.minor` is, `docs/wire/encoding.md`.)

An unsupported `schema_version`, an unknown column or key, a malformed value, or a half-filled receipt is an
adapter error (`source.unsupported_schema_version`, `source.malformed`, `source.rejected_field`); the adapter
never guesses (FR-SRC-10). Evidence for factor-book rows is source type `FactorBook`, grade C (D-05).
