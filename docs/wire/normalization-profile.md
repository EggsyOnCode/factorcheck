# Normalization profile schema (frozen, Stage 0)

Spec: FR-INV-02, FR-INV-03; D-02. Rust: `NormalizationProfile`, `Transform`, `TransformOp` in
`crates/domain/src/receivables/mod.rs`. Loader: lane L1a. Files: `config/normalization/<customer-slug>@<version>.yaml`
(`<customer-slug>` matches `[a-z0-9-]+`, `<version>` is a positive integer).

```yaml
customer_id: "E123456789"     # kind letter E (EIN) or D (DUNS) + 9 digits
version: 3                    # positive integer; matches the file name
transforms:                   # ordered, applied first to last
  - op: trim
  - op: uppercase
  - op: strip_leading_zeros
  - op: remove_separators
  - op: regex_replace
    args: ["^INV", ""]        # [pattern, replacement]
```

Validation (all failures are load errors, FR-INV-02, D-02):

- Unknown top-level key, unknown key inside a transform, unknown `op`: `receivables.unknown_transform`
  (unknown `op`) or `receivables.invalid_profile` (anything else).
- `args` is absent or empty for every op except `regex_replace`, which requires exactly two strings.
- `customer_id` and `version` are required; `transforms` may be empty.

Semantics (D-48, D-40; the S0c vectors follow these):

| `op` | Effect on a string |
| --- | --- |
| `trim` | remove leading and trailing ASCII whitespace (space, tab, CR, LF, FF; other bytes unchanged) |
| `uppercase` | ASCII uppercase (`a` to `z` only; other bytes unchanged, Rust `str::to_ascii_uppercase`) |
| `strip_leading_zeros` | remove all leading `0`; an all-zero string becomes `0` |
| `remove_separators` | delete every character in `- _ . / ` and space (D-02) |
| `regex_replace` | replace every non-overlapping match (Rust `regex` dialect, no look-around, D-02, D-40) with the replacement; `$1` and `${name}` expand captures |

A result that is empty fails with `receivables.invalid_normalized_reference`. A raw reference or PO number containing a control character below `0x20` is rejected at construction with `shared.invalid_reference` (D-48), so the `0x1f` key separator cannot occur inside a component. The same profile applies to the
PO number and the customer invoice reference. Profile versions are pinned per customer in the program
(`Program::profile_versions`) and shared by all participants. The `regex` crate is allowed in the domain (D-40):
`NormalizationProfile` holds each compiled regex in a wrapper type that compares by its source pattern. The YAML
loader is the adapter `crates/adapters/normalization-yaml` (D-49.18), which calls the domain constructor so that an
invalid profile fails at load (FR-INV-02).
