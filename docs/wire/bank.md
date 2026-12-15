# Mock bank export (provisional, lane L1d)

Spec: FR-SRC-08, FR-SRC-10; decision D-s1-l1d-1 (PROVISIONAL). Rust: `BankFlow` in `crates/ports/src/source.rs`.
Adapter: `crates/adapters/src-bank`. Producer (later): `services/mock-bank`.

Schema version 1, CSV, `\n` line ends, no quoting. First line `# factorcheck-bank schema_version=1`, second line the
header, then one movement per line. The final newline is optional; blank lines are errors.

| Column | Type | Meaning |
| --- | --- | --- |
| `date` | `YYYY-MM-DD` | value date |
| `amount_minor` | decimal integer | amount in minor units, non-negative, no sign, point or exponent |
| `direction` | `in` or `out` | `in` = inflow, `out` = outflow; any other value is rejected |
| `counterparty_hash` | hex, 64 characters | SHA-256 of the raw counterparty string (never the string) |
| `reference` | text without comma or newline | free reference, carried only in the raw row |

Records: one `BankFlow` per row in file order. Evidence: source type `Bank`, method `Unverified`,
`paid_status_reported` false, `raw` the data line without newline, `proof_ref` its SHA-256.

Errors (never carry values): bad or missing banner, missing or reordered header column, wrong cell count,
non-integer or empty amount, bad date, bad hash, non-UTF-8, blank line: `source.malformed`; version other than 1:
`source.unsupported_schema_version`; unknown header column: `source.rejected_field` (column name); negative
amount: `source.rejected_field` (`amount_minor`); direction not `in`/`out`: `source.rejected_field` (`direction`).
One bad row fails the whole export. No business rules are applied (zero amounts, duplicates, any date pass).
