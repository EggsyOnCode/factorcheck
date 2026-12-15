# Metric names (frozen, Stage 0)

Spec: NFR-12; D-23, D-31. Prometheus text format at `GET /metrics`. Every name starts with `factorcheck_`
(originally `assay_`, D-31). Lane L4a registers them and has one test per metric asserting registration and
increment (D-23). Logs and labels never carry invoice keys, references, amounts or credentials (NFR-05): the
`factor` label is the first 4 bytes of the factor pseudonym as 8 hex characters, `reason` and `kind` labels are
the enum strings of the domain.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `factorcheck_offers_submitted_total` | counter | none | offers submitted (FR-FIN-01) |
| `factorcheck_offer_rejections_total` | counter | `reason` (`RejectReason` strings) | purchases rejected, by stored reason (D-06) |
| `factorcheck_purchases_activated_total` | counter | none | purchases that became Active |
| `factorcheck_duplicates_detected_total` | counter | none | rejected duplicate appends (D-04) |
| `factorcheck_registrations_appended_total` | counter | `leaf_type` (`register`, `release`) | leaves appended |
| `factorcheck_tag_log_size` | gauge | none | current tree size |
| `factorcheck_anchors_published_total` | counter | none | anchors published on chain |
| `factorcheck_anchor_lag_seconds` | gauge | none | seconds since the latest anchored root was current |
| `factorcheck_operator_evaluations_total` | counter | `factor` | evaluations per factor (FR-REG-06) |
| `factorcheck_operator_rate_limited_total` | counter | `factor` | evaluations refused over quota |
| `factorcheck_reconciliation_runs_total` | counter | `state` (`published`, `failed`) | finished runs |
| `factorcheck_reconciliation_run_duration_seconds` | histogram | none | run duration, buckets 0.01, 0.1, 1, 10, 60 |
| `factorcheck_alerts_raised_total` | counter | `kind` (`AlertKind` strings) | alerts raised |
| `factorcheck_alerts_delivered_total` | counter | `status` (`delivered`, `failed`) | delivery attempts |
| `factorcheck_outbox_pending` | gauge | none | events awaiting delivery (D-14) |
| `factorcheck_conflict_retries_total` | counter | none | optimistic-concurrency retries (NFR-06) |
| `factorcheck_idempotent_replays_total` | counter | none | stored responses replayed (NFR-07) |
| `factorcheck_http_requests_total` | counter | `method`, `route`, `status` | HTTP requests; `route` is the template, not the path |

OpenTelemetry traces use span names `factorcheck.<use_case>`; tests use a noop or stdout exporter (D-23).
