# Factor-book export schema (frozen, Stage 0)

Spec: FR-SRC-09, FR-SRC-10; D-05. Rust: `FactorBookRow` in `crates/ports/src/source.rs`. Adapter: lane L1d
(`crates/adapters/src-factorbook`).

Schema version 1. Columns, in this order:

| Column | Type | Meaning |
| --- | --- | --- |
| `purchase_id` | hex, 32 characters | `PurchaseId` |
| `invoice_key_ref` | hex, 64 characters | `InvoiceKey` of the purchase (D-49.5) |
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

## Opening and closing receivables (I10)

Roll-forward conservation (I10) needs the customer's opening and closing receivables per period. They travel as
`ReceivablesFact` (`CanonicalFact::Receivables` in `crates/ports/src/source.rs`) and end up in
`CustomerSection.opening_receivable` and `closing_receivable` of the supplier input. The export carries them in
an optional second table, `receivables`:

| Column | Type | Meaning |
| --- | --- | --- |
| `customer_id` | `E` or `D` followed by 9 digits | the customer (`CustomerId` preimage form) |
| `period_start` | `YYYY-MM-DD` | first day of the period |
| `period_end` | `YYYY-MM-DD` | last day of the period |
| `opening_minor` | decimal integer | receivables at the start, non-negative |
| `closing_minor` | decimal integer | receivables at the end, non-negative |

CSV form: a separate file, first line `# factorcheck-receivables schema_version=1`, then the header
`customer_id,period_start,period_end,opening_minor,closing_minor`. JSON form: a `receivables` array next to
`rows` with the same names (`*_minor` as decimal strings). The same error rules apply. A period without a row
cannot be checked for I10 and the engine reports no roll-forward result for it, never a break.
