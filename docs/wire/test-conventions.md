# Test names, ID grammar and `trace-deferred.yaml` (frozen, Stage 0)

Spec: SRS 4, 9, NFR-01; D-19, D-32; `scripts/trace.sh`, `make trace`.

## ID grammar

| Kind | Pattern | Examples |
| --- | --- | --- |
| Functional requirement | `FR-<AREA>-<NN>`, `<AREA>` in `INV SRC ZK FIN REG REC ALR API SCN ANC ENC BL`, `NN` two digits | `FR-REG-04` |
| Non-functional requirement | `NFR-<NN>` | `NFR-02` |
| Invariant | `I<N>`, `N` 1 to 11, no leading zero | `I4`, `I10` |
| Golden scenario | `S<NN>`, `NN` 01 to 13 | `S04` |

## Test names

A test function name starts with the ID lowercased, `-` replaced by `_`, then `_`, then a snake_case
description; the part after the ID states the behaviour.

| ID | Prefix | Example |
| --- | --- | --- |
| `FR-REG-04` | `fr_reg_04_` | `fr_reg_04_second_active_registration_raises_duplicate` |
| `NFR-02` | `nfr_02_` | `nfr_02_domain_has_no_hashmap` |
| `I4` | `i4_` | `i4_at_most_one_active_registration_per_tag` |
| `S04` | `s04_` | `s04_double_sale_tree_size_unchanged` |

`i1_` does not match `i10_`: prefixes include the trailing underscore. A test's last `::` path segment is what
counts (`scripts/trace.sh`), so module nesting is free. Property tests for invariants use `proptest` and the
`i<N>_` prefix. Tests for features are gated by cargo features `nitro` and `interactive-zktls` (D-19, D-16)
and, while deferred, are `#[ignore]` with the ID listed below.

## `docs/trace-deferred.yaml` schema (adopted from S0a, D-32)

```yaml
deferred:
  - id: FR-ENC-01            # an ID from the grammar above
    reason: "why it cannot be tested yet"   # non-empty string
    target_stage: 7          # integer stage number
```

Rules: every entry has all three keys; `id` is unique; `make ci` fails when an `#[ignore]` test's ID is not
listed; `make trace` counts a deferred ID as covered only when a matching test exists or the entry is listed.
The S0a schema is consistent with the plan and is frozen unchanged.
