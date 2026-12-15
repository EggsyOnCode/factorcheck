# Mock bank export format (provisional, lane L1d)

Spec: FR-SRC-08, FR-SRC-10; D-05; decision D-s1-l1d-1 (PROVISIONAL: no bank format is specified in the SRS).
Rust: `BankFlow` in `crates/ports/src/source.rs`. Adapter: lane L1d (`crates/adapters/src-bank`). Producer: the
mock bank service (`services/mock-bank`, a later lane), which MUST write exactly this format.

Schema version 1, one CSV file. First line `# factorcheck-bank schema_version=1`, second line the header, then one
row per line, comma separated, no quoting, `\n` line ends, final newline optional, no blank lines.

| Column | Type | Meaning |
| --- | --- | --- |
| `date` | `YYYY-MM-DD` | value date |
| `amount_minor` | decimal integer | amount in USD minor units, non-negative, plain digits (no sign, point, exponent, space) |
| `direction` | `in` or `out` | `in` is an inflow into the collection account, `out` an outflow; nothing else is accepted |
| `counterparty_hash` | hex, 64 characters | SHA-256 of the raw counterparty string (never the string) |
| `reference` | text without `,` or line breaks | bank reference text; kept in the raw row, not in `BankFlow` |

Header: `date,amount_minor,direction,counterparty_hash,reference`.

Evidence: source type `Bank`, method `Unverified`, grade C (D-05); `raw` is the data line, `proof_ref` its SHA-256.

Errors (FR-SRC-10, never a guess): missing or garbled banner, missing or reordered header column, wrong cell count,
non-integer amount, bad date or hash, non-UTF-8 input: `source.malformed`. Version other than 1:
`source.unsupported_schema_version`. Header column outside the schema, `direction` other than `in` or `out`, negative
amount: `source.rejected_field` (field name only). One bad row fails the whole export. No business rule is applied
(zero amounts, repeated rows, unsorted dates pass through).
