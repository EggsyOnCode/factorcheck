# Configuration keys (frozen, Stage 0)

Spec: NFR-13, FR-REG-05, FR-REG-06, FR-REG-09, FR-REC-06, I2, I9, I10, FR-FIN-06; D-10, D-11, D-22, D-32.
Source of truth for the typed loader: `crates/config/src/lib.rs` (owned by S0a); this file documents it and
the cross-check is in the last section. One YAML file; every key optional; unknown keys rejected at every
level; validation at load (NFR-13).

| Key | Type | Default | Validation | Spec |
| --- | --- | --- | --- | --- |
| `evidence_freshness_secs` | integer | `86400` (24 h) | positive | I2, FR-FIN-04, D-03 |
| `remittance_window_business_days` | integer | `5` | positive | I9, D-11 |
| `rate_limit.max_requests` | integer | `1000` | positive | FR-REG-06 |
| `rate_limit.window_secs` | integer | `3600` | positive | FR-REG-06, D-07 |
| `anchor.period_secs` | integer | `600` (10 min) | positive | FR-REG-09 |
| `anchor.max_leaves` | integer | `1000` | positive | FR-REG-09 |
| `disclosure_buckets_bp` | list of integers | `[500, 2000, 5000]` | non-empty, strictly increasing, each at most 10000; values are inclusive upper bounds, the last bucket is everything above | FR-REC-06, D-10 |
| `roll_forward_tolerance` | integer, minor units | `0` | none | I10 |
| `min_grade` | `A`, `B` or `C` | `A` | enum | I2, D-22 |
| `intent_expiry_secs` | integer | `600` (10 min) | between 1 and 600 | FR-REG-05 |
| `concentration_limit.per_customer_bp` | integer, basis points | `10000` (non-binding) | at most 10000 | FR-FIN-06, D-06, D-32 |
| `features.interactive_zktls` | bool | `false` | none | FR-ZK-06, D-16 |
| `features.nitro` | bool | `false` | none | FR-ENC-*, D-19 |
| `features.dev_dealer` | bool | `false` | none | FR-REG-01, D-08 |
| `features.accept_simulated_enclave` | bool | `false` | none | FR-REC-09, I11 |

Example (all defaults, equivalent to an empty file):

```yaml
evidence_freshness_secs: 86400
remittance_window_business_days: 5
rate_limit: { max_requests: 1000, window_secs: 3600 }
anchor: { period_secs: 600, max_leaves: 1000 }
disclosure_buckets_bp: [500, 2000, 5000]
roll_forward_tolerance: 0
min_grade: A
intent_expiry_secs: 600
concentration_limit: { per_customer_bp: 10000 }
features: { interactive_zktls: false, nitro: false, dev_dealer: false, accept_simulated_enclave: false }
```

## Cross-check against `crates/config` and the plan's freeze list

Matches the plan exactly: freshness 24 h, `remittance_window_business_days` 5, rate limit 1 000 per hour, anchor
period 10 min or 1 000 leaves, disclosure buckets, roll-forward tolerance 0, `min_grade` A, intent expiry
10 min, `concentration_limit`, the four feature flags (simulated-enclave acceptance is
`features.accept_simulated_enclave`). No key in `crates/config` is missing from the plan and none is missing
from the code.

Differences worth knowing (none blocks the freeze; all reported to the orchestrator):

1. `concentration_limit.per_customer_bp` default is 10 000 (non-binding), chosen by S0a (D-32) because the SRS
   gives no number; the plan names the key without a default.
2. Feature names: config keys use underscores (`interactive_zktls`, `dev_dealer`), cargo features use hyphens
   (`interactive-zktls`, `dev-dealer`, plus `nitro`). They are the same switches.
3. `crates/config` defines its own `Grade` enum (`A`, `B`, `C`) because it may depend on no workspace crate
   (D-32); its strings equal `EvidenceGrade::as_str`. The composition root maps it to `EvidenceGrade`.
4. These keys are process-wide defaults. Per-program terms (`ProgramTerms`: eligible statuses, advance rate,
   concentration limit, remittance window, freshness, minimum grade, roll-forward tolerance) live in
   `config/programs/*.yaml`; `eligible_statuses` and `advance_rate` have no global key. `roll_forward_tolerance`
   is an integer of minor units here and `Money` in `ProgramTerms`.
5. The calendar directory, normalization directory and adapter directory are paths, not tunables, and are not
   config keys (`config/calendars/`, `config/normalization/`, `config/adapters/`).
