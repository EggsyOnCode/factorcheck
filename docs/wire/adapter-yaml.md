# Source adapter configuration schema (frozen, Stage 0)

Spec: FR-SRC-07, FR-ZK-01 to FR-ZK-04, SRS 7.4; D-05, D-15. Loader: lane L3b (`crates/adapters/src-portal`,
`config/adapters/*.yaml`). A portal is added by a YAML file only, with no code change (FR-SRC-07).

```yaml
adapter: retailer-a-portal            # SourceId (non-empty, at most 64 bytes)
kind: portal_zktls                    # the only kind frozen in Stage 0
host: supplier.retailer-a.example     # expected server name in the presentation (FR-ZK-03)
tls: "1.2"                            # "1.2" only; a TLS 1.3-only server yields source.unsupported_tls (FR-ZK-04)
request:
  method: GET
  path: /api/supplier/invoices/{customer_invoice_ref}
fields:                               # JSONPath-subset field map
  customer_invoice_ref: $.invoice.number
  po_no:                $.invoice.poNumber
  approved_amount:      $.invoice.approvedAmount      # decimal string -> Money, at most 2 decimals
  status:               $.invoice.status
  paid_amount:          $.invoice.payment.amount      # optional
  paid_date:            $.invoice.payment.date        # optional, YYYY-MM-DD
  remit_to:             $.invoice.payment.account     # optional; disclosed as SHA-256 only
status_map: { RCVD: Received, APPRV: Approved, SCHED: Scheduled, PART: PartiallyPaid, PD: Paid, REJ: Rejected }
paid_status_reported: true            # D-47: false for sources that do not reliably report Paid (cXML)
redact: ["*"]                         # the only supported value (D-05): everything not in fields
normalization_profile: retailer-a@3   # <customer-slug>@<version> (docs/wire/normalization-profile.md)
```

Rules:

- Required keys: `adapter`, `kind`, `host`, `tls`, `request`, `fields` (with `customer_invoice_ref`, `po_no`,
  `approved_amount`, `status`), `status_map`, `redact`, `normalization_profile`. `paid_status_reported` (boolean, default `true`; D-47) is optional. Optional: `paid_amount`,
  `paid_date`, `remit_to`.
- An unknown top-level key (or an unknown key in `request`, `fields`) fails at load, and a load failure stops
  startup (FR-SRC-07, D-05, NFR-13).
- JSONPath subset: `$` then `.name` child steps and `[n]` array indexes only; no filters, wildcards or
  recursion. A path matching zero or several nodes is `source.ambiguous_field` (FR-SRC-10).
- Amounts are decimal strings with at most 2 decimals, parsed to minor units; more decimals fail with
  `source.too_many_decimals` (D-05).
- A status string not in `status_map` fails with `source.unmapped_status` (D-05). `status_map` values are
  PascalCase `InvoiceStatus` names exactly as in SRS 7.4 (`Received`, `Approved`, `Scheduled`, `PartiallyPaid`,
  `Paid`, `Rejected`, `Credited`, `Unknown`; D-49.19), unlike the snake_case enum strings used elsewhere on the wire.
- `remit_to` is delivered as `SHA-256(raw string)` only (D-05); the raw string is never disclosed or stored.
- `{customer_invoice_ref}` in `path` is the only template variable; the request carries no other templating.
- The customer identity of the records comes from the referenced normalization profile's `customer_id`.
- The notary endpoint, notary public key and credentials are process configuration of the `zktls` adapter, not
  part of this file (credentials and cookies are never disclosed, FR-ZK-02; D-49.13).
- The same schema family is extended by `kind: cxml_network` (below) and `kind: ubl_ap` by a decision; Stage 0
  froze `portal_zktls` only.

## `kind: cxml_network` (lane L4cxml, D-s4-l4cxml-5)

A cXML network is proved over the supplier's authenticated TLS 1.2 session with the whole response body disclosed
(D-s4-l4cxml-1). Files live under `<adapters_dir>/cxml/` (the portal loader reads `<adapters_dir>/*.yaml` only);
loader `CxmlNetworkConfig` in `crates/adapters/src-cxml`.

```yaml
adapter: cxml-network
kind: cxml_network
host: cxml.test                       # expected server name (bare host name, no port)
tls: "1.2"
request:
  method: GET
  path: /documents/{customer_invoice_ref}.xml
disclosure: response                  # required; the only value: the whole response (status line, headers, body) is disclosed as one range from byte 0 (D-s4-l4cxml-14)
paid_status_reported: false           # optional, default false; true is refused (cXML does not report Paid, D-47)
normalization_profile: retailer-a@3
```

Rules: every key above except `paid_status_reported` is required; an unknown key fails at load; there is no
`fields`, `status_map` or `redact` (the parser maps statuses and the whole response is disclosed). The old value `body` (D-s4-l4cxml-1) is refused at load. A body that names
a credential element (`SharedSecret`, `DigitalSignature`, `CredentialMac`) is never proved and never accepted
(D-s4-l4cxml-2). A response with a header outside the allowlist (content-type, content-length, connection, date, server, cache-control, last-modified) is never proved and never accepted (D-s4-l4cxml-14). The facts come from the proven body bytes only.
