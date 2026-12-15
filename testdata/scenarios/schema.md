# Scenario YAML and report schema (frozen, Stage 0)

Spec: FR-SCN-01 to FR-SCN-04, FR-BL-05, FR-BL-06, SRS 9.4; D-13, D-21, D-28. Machine-readable forms:
`scenario.schema.json` and `report.schema.json` (JSON Schema draft 2020-12; the YAML scenario is validated as
its JSON equivalent). The Rust DTO of D-13 lives in `crates/harness`, which may derive serde (D-46). Harness lane: L4d. Files: `testdata/scenarios/<id>.yaml` with the golden `<id>.report.json` beside it.

## 1. Scenario file

Top-level keys (unknown keys fail at load):

| Key | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer `1` | schema version |
| `id` | string `[a-z0-9-]+` | for golden scenarios starts with `sNN-` (SRS 9.4), for example `s04-double-sale` |
| `title`, `description` | string | human text |
| `customers` | list | `{handle, customer_id, profile}`: `customer_id` as `E123456789`, `profile` as `<slug>@<version>` |
| `normalization_profiles` | list, optional | inline profiles, same schema as `docs/wire/normalization-profile.md`, for profiles with no file in `config/normalization/` |
| `program` | object | `{key_epoch, terms}`; `terms` has `eligible_statuses`, `min_grade`, `advance_rate_bp`, `concentration_limit_bp`, `remittance_window_business_days`, `evidence_freshness_secs`, `roll_forward_tolerance_minor` |
| `factors` | list | `{handle, label}`, at least one |
| `invoices` | list | customer-side truth (below) |
| `supplier_behavior` | list | frauds the supplier commits (below) |
| `timeline` | list | ordered entries `{at, actor, action, args}` (below) |
| `expect` | object, optional | scenario-level assertions (below) |

### `invoices` (customer-side truth, FR-SCN-02)

`{handle, customer, customer_ref, po_no, supplier_number, original_minor, approved_minor, status, paid_minor,
paid_date, route, tls}` where amounts are decimal strings of minor units, `status` an `InvoiceStatus` string,
`paid_date` `YYYY-MM-DD` (optional), `paid_status_reported` boolean (optional, default `true`; D-47: when `false` the
source never reports Paid, so where it would show `NotPaid` the payment state is `Unknown`; the harness sets it
`false` for every `cxml` route by default and golden scenario 9 relies on it), `route` one of `portal`, `cxml`, `ubl` (how the customer-side record is
reachable), `tls` `"1.2"` or `"1.3"` for portal routes. `supplier_number` is the supplier's own number and is
never a key input (FR-INV-04). Omitting an invoice from the truth while the supplier offers it models a
fabricated invoice (F1).

### `supplier_behavior`

List of `{kind, ...}` with `kind` one of:

| `kind` | Fraud | Members |
| --- | --- | --- |
| `inflate` | F1 | `invoice`, `claimed_minor` |
| `fabricate` | F1 | `handle`, `customer`, `customer_ref`, `po_no`, `claimed_minor` |
| `double_sale` | F2 | `invoice`, `factors` (two or more handles) |
| `renumber` | F2 | `invoice`, `supplier_number` (new own number; the customer reference is unchanged) |
| `dilute` | F3 | `invoice`, `credit_minor` (customer issues a credit note after funding) |
| `divert_collections` | F4 | `invoice` (the customer pays, the supplier does not forward) |
| `repay_from_new_money` | F4 | `invoice`, `factor` (repayment for an invoice the customer has not paid) |
| `enumerate` | probe | `factor`, `guesses` (integer, for example 10000) |

### `timeline` (D-13)

Each entry: `at` (UTC instant `YYYY-MM-DDTHH:MM:SSZ`, driven against the fake clock; entries are applied in
file order and `at` is non-decreasing), `actor` (`supplier`, a factor handle, a customer handle,
`operator-1` to `operator-3`, or `system`), `action`, `args` (object). Optional members: `id` (string handle for
later entries to reference) and `expect` (`{ok: true}` or `{error: "<code>"}` with a code from `docs/api.md`),
D-49.15.

| `action` | `args` | Use case |
| --- | --- | --- |
| `ingest` | `invoice` (handle), `source` (`portal`, `cxml`, `ubl`, `bank`, `factor_book`, `supplier`) | `EvidenceService::ingest` |
| `submit_offer` | `invoice`, `factor`, `face_minor`, `advance_minor` | `FinancingService::submit_offer` |
| `register` | `offer` (entry `id`) | open intent, blind and evaluate with operators, `RegistryService::register` |
| `record_receipt` | `offer`, `amount_minor`, `date` | `FinancingService::record_receipt` |
| `close_purchase` | `offer`, `reason` | `FinancingService::close` |
| `customer_event` | `invoice`, `event` in `approve`, `schedule`, `pay`, `partial_pay`, `credit`, `reject`, optional `amount_minor`, `date` | changes the customer-side truth |
| `tick` | none | `Scheduler::tick` |
| `schedule_run` | `period` `{start, end}` | `ReconciliationService::schedule` and compute |
| `operator_fault` | `operator` (1 to 3), `fault` = `equivocate` | scenario 10 |
| `probe` | `factor`, `guesses` | scenario 11 enumeration attempt |
| `set_portal_tls` | `invoice`, `tls` | scenario 12 |

### `expect`

`{tree_size_unchanged_after: [entry ids], alerts: [{kind, recipient}], purchase_states: {<offer id>: <state>},
detection: [{fraud, point}]}`. For scenarios 4 and 5 `tree_size_unchanged_after` is mandatory for the rejected
append (D-04).

## 2. Report (FR-SCN-03, FR-SCN-04, FR-BL-05)

Deterministic JSON per `docs/wire/canonical-json.md`, no timestamps; it is the golden. A Markdown rendering is
derived from it. Top-level: `schema_version` (1), `scenario` (the scenario `id`), `timeline`, `strategies`.

- `timeline`: per entry in order `{index, action, outcome, code?, tree_size?}` with `outcome` `ok` or `error`,
  `code` the error code on error, `tree_size` the tag-log size after the entry (FactorCheck strategy only).
- `strategies`: one object per strategy, ordered `A_spreadsheet`, `B_salted_hash`, `C_central_registry`,
  `D_factorcheck` (D-21: A to D). Each has:
  - `strategy`
  - `frauds`: for each of `F1`..`F4`, `{injected, detected}` integers
  - `detections`: list of `{fraud, subject, point}` sorted by (fraud, subject); `point` is one of
    `before_funding`, `at_reconciliation`, `after_default`, `undetected` (D-13 enum `BeforeFunding`,
    `AtReconciliation`, `AfterDefault`, `Undetected` in snake_case)
  - `false_positives`: integer
  - `money_advanced_against_bad_invoices_minor` and `money_advanced_before_detection_minor`: decimal strings
  - `data_exposed`: object keyed by party (`supplier`, factor handles, `operator`, `log`) of
    `{invoice_keys, amounts, identities}` integer counts (D-13)
  - strategy-specific members: `enumeration_success_bp` (B, integer basis points, no floats) and
    `records_visible_to_non_owner` (C)
- For strategy D with `alerts`: list of `{kind, recipient}` sorted by (recipient, kind).

Scenario 11 has a FactorCheck-only golden at M8; baseline columns are added at M10 without changing the
FactorCheck expectations (D-21). Scenario 6 records `"simulated": true` in its reconciliation entry until real
attestation exists (D-19).
