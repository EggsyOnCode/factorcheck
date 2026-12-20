# SRS: FactorCheck, confidential invoice verification for receivables finance

Dec 15, 2026 · @Farzan

> Conversion note: faithful Markdown conversion of `docs/SRS_Assay_confidential_invoice_verification.pdf` (27 pages). Requirement text is verbatim. Page headers and footers are dropped. Amendments are tagged in place as `[AMENDED D-xx]` once decisions are confirmed. Source defects are flagged `[TRUNCATED IN SOURCE PDF]` or `[SOURCE DEFECT]`.

> Rename note: the source PDF names the project Assay. Per D-31 (project rename, user request) this file uses "FactorCheck" and the lowercase identifier `factorcheck` throughout; prose occurrences are not tagged individually. Normative string changes (domain-separation tags, CLI name) are tagged `[AMENDED D-31]` with the original kept visible. Other amendments are tagged `[AMENDED D-xx]` and the original text stays visible. Decisions are in `docs/decisions.md`.

## 1. Introduction

This SRS specifies a Rust system that lets factors buying a supplier's invoices confidentially verify three things: each invoice exists and is approved in the customer's own accounts-payable system; no other factor has bought the same invoice; and the supplier's total factoring on each customer fits inside what that customer actually owes and has paid. Customer-side evidence comes from structured e-invoicing messages or zkTLS proofs; duplicates are found through a threshold VOPRF tag registry with a public append-only log; cross-factor totals are reconciled inside an attested enclave. The companion document Assay: project specification (now FactorCheck) gives the market, case and design rationale.

### 1.1 Purpose and audience

The primary reader is a coding agent implementing the system test-first. Requirements use MUST, SHOULD and MAY in their RFC 2119 sense. Every functional requirement has an ID (for example FR-REG-04) that tests MUST reference in their names.

### 1.2 Scope

The MVP delivers:

- A pure Rust domain core implementing invoices, evidence, purchases, registrations, the tag log and reconciliation checks.
- Application services exposing use cases through driving ports (HTTP API, CLI, scenario harness, scheduler).
- Driven ports with adapters for evidence sources, evidence verification, VOPRF evaluation, the tag log, anchoring, the reconciliation enclave, persistence, event bus and clock, each with an in-memory or local adapter so the whole system runs offline.
- Source adapters for cXML (SAP Business Network style), UBL 2.1 (Peppol / DBNAlliance style), a config-driven customer-portal zkTLS adapter, a collection-bank adapter and factor-book exports.
- Local services: three VOPRF operators, a TLSNotary notary, two mock customer portals, a mock cXML network, a mock UBL access point and a mock bank.
- A reconciliation engine that runs in an AWS Nitro Enclave and, identically, in a simulated-attestation mode on a laptop.
- A Solidity LogAnchor contract (Foundry) recording signed tag-log roots on a local chain and on Base Sepolia.
- A scenario harness that replays a synthetic First Brands-style program under four strategies (section 10), so every result is a comparison.

FactorCheck integrates only with data the supplier and factors can access themselves; it never contacts a customer. Nothing touches real portals, real e-invoicing networks or real money: all external systems are mocks with realistic data shapes.

### 1.3 Ubiquitous language

Every name below is used verbatim in code: types, modules, events and test names.

| Term | Meaning |
| --- | --- |
| Supplier | The seller of goods that issues invoices and sells them to factors. |
| Customer | The account debtor that owes an invoice and approves and pays it in its accounts-payable system. Never contacted by FactorCheck. |
| Factor | A financier that buys invoices from the supplier at a discount. |
| Program | One supplier's factoring arrangement with one or more factors, governed by program terms. |
| Program terms | Configuration: eligible statuses, minimum evidence grade, advance rate, concentration limits, remittance window, evidence freshness. |
| Invoice | The customer-side view of one invoice: customer, customer invoice reference, PO number, amounts, dates, status. |
| Customer invoice reference | The invoice identifier as it appears in the customer's system; distinct from the supplier's invoice number. |
| Normalization profile | Versioned, per-customer rules that canonicalize references and PO numbers. Shared by all participants. |
| Invoice key | SHA-256 over the normalized (customer ID, PO number, customer invoice reference). Never leaves the factor in clear. |
| Evidence | A record of how an invoice fact is known: source, method, grade, capture time, proof reference. |
| Evidence grade | A: customer-side record with proven provenance. B: customer-side record with weak provenance. C: supplier self-reported. |
| Presentation | A TLSNotary presentation: selectively disclosed fields from a notarized TLS session. |
| Source adapter | Code plus configuration that turns one external system's data into canonical records with evidence. |
| Offer | A supplier's proposal to sell one invoice to one factor, with evidence attached. |
| Purchase | A factor's ownership of one invoice, from offer to a terminal state. |
| Operator | One of three independent VOPRF key-share holders. |
| Key epoch | A version of the VOPRF public key; every tag carries its epoch. |
| Tag | The VOPRF output over an invoice key: a pseudorandom 32-byte value. |
| Registration | A factor's commitment that it is funding the invoice behind a tag. |
| Tag log | The append-only Merkle log of registrations (RFC 9162 tree hashing). |
| Anchor | A log root and size, signed by at least two operators, recorded on-chain. |
| Duplicate alert | Notice to the two factors whose active registrations share a tag. |
| Reconciliation run | One execution of the cross-factor checks inside the enclave. |
| Over-advance | Total outstanding purchased amount on a customer exceeding that customer's attested approved-unpaid amount. |
| Roll-forward break | Opening receivables + new approved invoices − payments − credits ≠ closing receivables. |
| Remittance break | A customer-paid invoice whose payment did not reach the owning factor within the remittance window. |
| Disclosure policy | Rules for what each output reveals to whom. |
| Enclave measurement | The PCR values identifying the exact reconciliation-engine build. |

### 1.4 Numeric and time conventions

- Money MUST be integer minor units in an i128 newtype (USD cents for the MVP). Floating point is forbidden in domain and app.
- Ratios, advance rates and limits are integer basis points (u16, 0–10 000).
- Rounding MUST favor detection: round attested customer-side amounts down and factor-side outstanding amounts up when comparing. **[AMENDED D-01]** Integer maths throughout. I8/I9 compare floor(customer-side) to ceil(factor-side). Bucket ratio = breach * 10000 / base rounded up, base = approved-unpaid. Attributable paid amount = paid * face / invoice_approved, integer, factor side rounded up.
- Calendar dates (invoice, due, paid) are a Date value object (days since 1970-01-01). Instants are UTC milliseconds in an Instant value object. Business-day arithmetic for remittance windows uses a US Federal Reserve holiday calendar from a versioned file. **[AMENDED D-11]** Remittance window default 5 business days from the customer paid date, end inclusive; calendar files `config/calendars/us-fed-<year>.yaml` (2025 to 2027).
- Domain code never reads the clock; the current instant is always passed in.

### 1.5 References

- Assay: project specification (now FactorCheck) (Farzan, Dec 2026): market, First Brands case, design rationale, trust assumptions.
- TLSNotary documentation and repository: MPC-TLS, notarization, presentations; TLS 1.2 support only (TLS 1.3 paused).
- RFC 9497, Oblivious Pseudorandom Functions Using Prime-Order Groups: VOPRF mode, ristretto255-SHA512 suite, DLEQ proofs.
- RFC 9162, Certificate Transparency 2.0: Merkle tree hashing, inclusion and consistency proofs.
- OASIS UBL 2.1 Invoice and CreditNote; Peppol BIS Billing 3.0 and Peppol Invoice Response (ApplicationResponse status codes).
- cXML reference: InvoiceDetailRequest, StatusUpdateRequest (InvoiceStatus), PaymentRemittanceRequest; SAP Business Network status behavior.
- DBNAlliance e-Invoice Exchange Framework (four-corner model, UBL-based).
- AWS Nitro Enclaves: attestation documents, PCRs, vsock; aws-nitro-enclaves-nsm-api.
- First Brands examiner's report (Apr 2026) as reported by GTR; Secured Finance Network analysis of non-notification factoring.

## 2. Problem context

In confidential (non-notification) factoring, the customer is not told its invoices were sold and keeps paying the supplier. Factors fund against invoice data the supplier controls. The customer's accounts-payable system holds the truth, but factors cannot reach it, and asking the customer would break the confidentiality the supplier is paying for.

### 2.1 The failures being prevented

| ID | Failure | First Brands evidence |
| --- | --- | --- |
| F1 | Fake or inflated invoices | Lenders funded against spreadsheets and did not see invoices; one invoice reportedly went from USD 179.84 to USD 9,271.25 |
| F2 | Same invoice sold to more than one factor | Investigation and indictment allege invoices factored more than once |
| F3 | Total factoring hidden from each factor | About USD 2.3 billion of factoring liabilities not previously known |
| F4 | Collections not forwarded to the factor | No direct payment structure; repayments funded by new factoring |

### 2.2 The FactorCheck principle

1. Anchor identity in the customer's record. An invoice is identified by the customer's reference, not the supplier's number.
2. Fund only on customer-side evidence. A purchase activates only with grade-A evidence (by default) that is fresh.
3. Register before funding. Every purchase appends a VOPRF tag to a public log first; a tag already active elsewhere blocks activation.
4. Reconcile across factors without pooling books. An attested enclave sums every factor's outstanding amounts against attested receivables and payments.
5. Disclose the minimum. Each output tells each party only what it needs to act on.

### 2.3 Honest framing

FactorCheck is an open-source portfolio project. It demonstrates zkTLS, a threshold VOPRF with verifiable proofs, a transparency log and an attested enclave on a real failure with real data shapes. It cannot see factors outside the program, cannot detect collusion between supplier and customer staff, and does not establish legal priority among creditors.

## 3. Domain model

The domain splits into four core contexts (Receivables, Evidence, Financing, Registry), one core computation context (Reconciliation), two supporting contexts (Program, Participants) and one anti-corruption layer for external sources. Aggregates are consistency boundaries: one transaction changes one aggregate; contexts react through domain events.

### 3.1 Bounded contexts

| Context | Type | Responsibility | Owns |
| --- | --- | --- | --- |
| Receivables | Core | Canonical invoices from the customer's point of view; normalization; invoice keys | Invoice, NormalizationProfile |
| Evidence | Core | Grading, freshness and verification outcomes for invoice facts | EvidenceRecord |
| Financing | Core | Offers and purchases; the funding gate; purchase lifecycle | Purchase |
| Registry | Core | Registrations, duplicate detection, the tag log and anchors | TagLog, Registration |
| Reconciliation | Core | Cross-factor checks and alerts, computed in the enclave | ReconciliationRun, Alert |
| Program | Supporting | Program terms and participant membership | Program |
| Participants | Supporting | Suppliers, customers, factors, operators and their keys | Participant |
| Source gateway | Anti-corruption layer | Maps cXML, UBL, portal JSON, bank and factor exports to canonical records | no aggregates; mappers only |

(The source PDF wraps "Anti-corruption layer" across lines as "Anti-corrupti / on layer"; rejoined here.)

### 3.2 Aggregates

**Invoice** (root; one per invoice key per program)

- Holds the latest customer-side facts: amounts (original, approved, paid), status, dates, credits, and the EvidenceRecord IDs behind each fact.
- ApplyCustomerFact(fact, evidence) accepts a fact only if its evidence grade is at least the stored one or newer at the same grade; facts never regress status except through a credit note or rejection. **[AMENDED D-02]** Status order Unknown < Received < Approved < Scheduled < PartiallyPaid < Paid; Rejected and Credited reachable from any status. A lower-grade fact is ignored; an equal-grade fact applies only if captured_at is strictly newer, else ignored with no error.
- ApprovedUnpaid(at) returns approved amount − paid amount − credits, never negative.

**Purchase** (root; one per factor per invoice offer)

- Created from an Offer with face amount, advance amount and attached evidence IDs.
- Lifecycle in section 5.1. Activate(registration_receipt, now) succeeds only if evidence is grade ≥ program minimum and fresh, and the registration is included in the log with no active duplicate.
- Records factor receipts (date, amount) for remittance checks.

**TagLog** (root; one per program)

- Append(registration) assigns a leaf index and returns the new size and root. **[AMENDED D-04, D-30]** A registration whose tag is already active is rejected and no leaf is written. Detection is in the domain TagLog aggregate (Append, ActiveFor), run by the app inside the per-program serialized append; the taglog adapter only stores leaves and serves proofs. Replaying a rejected append returns the same rejection.
- ActiveFor(tag) returns active registrations for a tag; at most one MUST exist (invariant I4).
- Release(leaf_index, reason) appends a release leaf; leaves are never modified or removed.
- Root(size), InclusionProof(index, size), ConsistencyProof(old, new) follow RFC 9162.

**ReconciliationRun** (root; one per program per period)

- States Scheduled → Collecting → Computing → Published (or Failed).
- Holds encrypted input references, the enclave attestation, the result digest and the alerts delivered.

**Program** (root): terms, participants, normalization profile versions, current key epoch.

### 3.3 Value objects

All value objects are immutable, validated in constructors returning Result<T, DomainError>, compared by value, and have no public fields.

| Value object | Definition |
| --- | --- |
| CustomerId | EIN (9 digits) or DUNS (9 digits) with a type tag; equality on both **[AMENDED D-01]** Stored as {kind: Ein|Duns, digits: [u8;9]}, digits only, no checksum. |
| CustomerInvoiceRef, PoNumber | Non-empty strings, ≤ 64 bytes, stored raw; normalized only through a NormalizationProfile |
| InvoiceKey | 32-byte SHA-256 digest; Debug prints only the first 4 bytes |
| Tag | 32-byte VOPRF output plus KeyEpoch |
| Money | i128 minor units with Currency (USD only in MVP); checked arithmetic **[AMENDED D-01]** Non-negative (MoneyError::Negative); currency mismatch is an error; signed deltas use a separate checked type. |
| BasisPoints | u16 in 0–10 000 |
| Date, Instant | Calendar day; UTC milliseconds |
| EvidenceGrade | Enum A, B, C with total order A > B > C |
| EvidenceMethod | Enum ZkTlsPresentation, EnclaveConnector, SignedMessage, Unverified |
| InvoiceStatus | Enum Received, Approved, Scheduled, PartiallyPaid, Paid, Rejected, Credited, Unknown |
| LeafIndex, TreeSize, MerkleRoot | u64, u64, 32 bytes |
| FactorPseudonym | Opaque 16-byte ID assigned per program; maps to a factor only in the Participants context |
| CustomerPseudonym | **[AMENDED D-01]** Added by amendment: 16-byte per-program HMAC of CustomerId; used in alerts (FR-REC-06) |

### 3.4 Domain events

| Event | Raised by | Consumed by |
| --- | --- | --- |
| CustomerFactRecorded | Receivables | Financing (re-check gates), Reconciliation (inputs) |
| EvidenceVerified / EvidenceRejected | Evidence | Financing (offer moves to Verified or Rejected) |
| OfferSubmitted | Financing | Evidence (verify attachments) |
| RegistrationAppended | Registry | Financing (may activate) |
| DuplicateDetected | Registry | Financing (reject later purchase), Alerting (notify both factors) **[AMENDED D-04]** One event per rejected append, carrying the winning leaf index, tag, rejected purchase ID, attempt instant and tree size at rejection; no leaf is written for the rejected registration. |
| PurchaseActivated | Financing | Reconciliation (outstanding), Alerting |
| PurchaseClosed | Financing | Registry (release registration) |
| AnchorPublished | Registry | Audit trail |
| ReconciliationPublished | Reconciliation | Alerting (deliver per disclosure policy) |
| OverAdvanceDetected, RemittanceBreakDetected, RollForwardBreakDetected | Reconciliation | Alerting |

Events are past-tense structs with event ID, aggregate ID, occurrence instant and payload. They are dispatched after the aggregate is persisted (outbox pattern), never from inside a domain method. **[AMENDED D-14]** Events are written to the outbox inside the UoW and delivered after commit in order; a failed handler leaves the event pending and is retried on the next tick (at-least-once, idempotent handlers).

### 3.5 Invariants

- I1. Customer anchoring: an invoice key is derived only from customer-side fields carried by evidence of grade ≥ B.
- I2. Funding gate: a Purchase becomes Active only with evidence of grade ≥ the program minimum (default A), captured within the freshness limit (default 24h), showing status in the eligible set and approved amount ≥ face amount.
- I3. Register before fund: a Purchase becomes Active only after its registration is included in the tag log at a size covered by a verified inclusion proof.
- I4. Uniqueness: for every tag, at most one registration is active at any log size.
- I5. Key consistency: every tag is accepted only with valid DLEQ proofs from at least two operators against the published share keys of its key epoch.
- I6. Append-only log: tree size never decreases, and each anchored root is consistent with every earlier anchored root (consistency proof).
- I7. Disclosure minimality: no output to a factor contains another factor's amounts, invoice keys or identity, except identity under mutual consent.
- I8. Over-advance: for each customer, the sum of active outstanding purchase amounts across all factors ≤ the customer's attested approved-unpaid amount; any violation produces an OverAdvanceDetected alert. **[AMENDED D-01]** Rounding per D-01.
- I9. Remittance: for each invoice with customer status Paid or PartiallyPaid, the owning factor's receipts within the remittance window ≥ the paid amount attributable to its purchase; otherwise a RemittanceBreakDetected alert. **[AMENDED D-11, D-01]** Payment state derives from status; attributable amount per D-01; window default 5 business days. **[AMENDED D-47]** A source that does not report payment yields Unknown, never a break.
- I10. Roll-forward conservation: per customer and period, opening + new approved − paid − credited = closing; a difference beyond tolerance (default 0) produces a RollForwardBreakDetected alert.
- I11. Attested outputs: reconciliation outputs are accepted only with an attestation document whose PCRs match the published enclave measurement (or the simulated-mode key, when explicitly enabled).

## 4. Functional requirements

Each requirement is testable as written. A test's name MUST start with its requirement ID, for example fr_reg_04_second_active_registration_raises_duplicate.

### 4.1 Receivables and invoice identity (FR-INV)

| ID | Requirement |
| --- | --- |
| FR-INV-01 | The system MUST maintain one Invoice per (program, invoice key), holding customer-side facts and their evidence IDs. |
| FR-INV-02 | Normalization profiles MUST be versioned YAML files keyed by customer ID, declaring ordered transforms (trim, uppercase, strip leading zeros, remove separators, regex replace). Unknown transforms MUST fail at load. **[AMENDED D-02]** Schema {customer_id, version, transforms: [{op, args}]}; ops trim, uppercase, strip_leading_zeros, remove_separators, regex_replace; separators `- _ . / space`; Rust `regex` crate dialect; file `config/normalization/<customer-slug>@<version>.yaml`; unknown op or key fails at load. **[AMENDED D-48]** `trim` and `uppercase` are ASCII-only; other bytes are unchanged. The loader lives in an adapter and calls the domain constructor, so invalid profiles fail at load. |
| FR-INV-03 | invoice_key = SHA-256("assay/v1" ‖ customer_id ‖ 0x1f ‖ norm(po_no) ‖ 0x1f ‖ norm(customer_invoice_ref)). Key derivation MUST be a pure function covered by test vectors. **[AMENDED D-31, D-02]** Original prefix `"assay/v1"`; now `"factorcheck/v1"`. `customer_id` is the ASCII kind byte (E or D) followed by 9 ASCII digits. Vectors are generated with the new string. **[AMENDED D-36, D-48]** Layout confirmed literally: "factorcheck/v1" ‖ customer_id ‖ 0x1f ‖ norm(po) ‖ 0x1f ‖ norm(ref), no length prefixes; control characters below 0x20 are rejected in PO numbers and references, so the layout is injective. |
| FR-INV-04 | The supplier's own invoice number MUST NOT be an input to the invoice key. |
| FR-INV-05 | Applying a credit note MUST reduce approved-unpaid and record the credit with its evidence. |
| FR-INV-06 | A status regression (for example Paid to Approved) without a credit note or rejection MUST be refused with ErrStatusRegression. **[AMENDED D-02]** Any move down the D-02 status order is a regression; Rejected is terminal. |

### 4.2 Evidence and source adapters (FR-SRC)

| ID | Requirement |
| --- | --- |
| FR-SRC-01 | Every canonical record produced by an adapter MUST carry an EvidenceRecord: source ID, method, grade, captured_at and proof reference. |
| FR-SRC-02 | Grade MUST be computed by the domain from method and source type, never set by an adapter: ZkTlsPresentation or EnclaveConnector over a customer-side source → A; SignedMessage from a customer-side network with a verified signature → A; customer-side message without provenance → B; supplier-side source → C. **[AMENDED D-05]** Source types CustomerPortal, CustomerNetwork, SupplierSystem, Bank, FactorBook. Unverified over a customer-side source is B; Bank and FactorBook are C unless stated; an invalid signature fails verification (EvidenceRejected) and is not downgraded. |
| FR-SRC-03 | The cXML adapter MUST ingest InvoiceDetailRequest (invoice facts) and StatusUpdateRequest with InvoiceStatus (approved, paid, rejected) and map them to canonical facts. |
| FR-SRC-04 | The cXML adapter MUST treat a missing Paid status as Unknown payment state, not unpaid, for remittance checks. **[AMENDED D-47]** Each source declares whether it reports payment (`paid_status_reported`); cXML declares false. |
| FR-SRC-05 | The UBL adapter MUST ingest UBL 2.1 Invoice and CreditNote and, where present, ApplicationResponse with Peppol Invoice Response status codes (AB, IP, UQ, CA, RE, AP, PD), mapping AP to Approved and PD to Paid. **[AMENDED D-05, D-26]** AB, IP, UQ, CA map to Received; RE to Rejected; AP to Approved; PD to Paid; an unrecognised code is an adapter error. |
| FR-SRC-06 | A structured message reaches grade A only when accompanied by a presentation over the supplier's authenticated session to the network or by an enclave connector fetch; otherwise grade B. |
| FR-SRC-07 | The portal adapter MUST be configuration-driven: request template, JSONPath field map, status map, redaction list and normalization profile reference. Adding a portal MUST NOT require code changes. **[AMENDED D-05]** More than 2 decimals in an amount or an unmapped status is an adapter error; unknown top-level YAML keys fail at load; `remit_to` is SHA-256 of the raw string; `redact: ["*"]` is the only supported value. |
| FR-SRC-08 | The bank adapter MUST produce inflow and outflow records (date, amount, counterparty hash) with evidence. |
| FR-SRC-09 | The factor-book adapter MUST ingest purchases, outstanding balances and receipts from CSV and JSON exports with a declared schema version. **[AMENDED D-05]** Schema version 1, columns purchase_id, invoice_key_ref, face_minor, outstanding_minor, receipt_date, receipt_minor. |
| FR-SRC-10 | Adapters MUST NOT apply business rules; a rejected or ambiguous field MUST surface as an adapter error, not a guess. |

### 4.3 zkTLS (FR-ZK)

| ID | Requirement |
| --- | --- |
| FR-ZK-01 | The supplier-side prover MUST notarize a TLS 1.2 session to a configured portal or network endpoint with the configured notary, using the pinned TLSNotary release. **[AMENDED D-15]** The M6 lane picks the latest tlsn release tag and records it as a PROVISIONAL decision. |
| FR-ZK-02 | The prover MUST build a presentation disclosing only the fields in the adapter's field map; all other bytes of request and response MUST stay committed and hidden. Credentials and cookies MUST never be disclosed. |
| FR-ZK-03 | Verification MUST check the notary signature against the configured notary key, the server name against the adapter's expected host, the session time against freshness, and the disclosed fields against the field map. |
| FR-ZK-04 | If the server negotiates only TLS 1.3, the adapter MUST fail with ErrUnsupportedTls and the use case MUST report that the e-invoicing or connector route is required. |
| FR-ZK-05 | Presentations MUST be stored content-addressed; the EvidenceRecord proof reference is the content hash. |
| FR-ZK-06 | An interactive mode, in which the funding factor acts as the TLSNotary verifier with no notary, SHOULD be supported behind a feature flag. **[AMENDED D-16]** Feature `interactive-zktls`, off by default, deferred (docs/trace-deferred.yaml). |

### 4.4 Financing (FR-FIN)

| ID | Requirement |
| --- | --- |
| FR-FIN-01 | A supplier MUST be able to submit an Offer to a factor: invoice key reference, face amount, requested advance, evidence IDs and an idempotency key. **[AMENDED D-06]** The invoice key travels in clear supplier to that factor only; never in the public log, to other factors, or in logs. |
| FR-FIN-02 | The factor's node MUST verify every attached evidence item before the purchase leaves Offered; any failure moves it to Rejected with the reason. |
| FR-FIN-03 | A Purchase MUST be rejected with ErrAmountMismatch if face amount > customer approved amount, and with ErrIneligibleStatus if status is outside program terms. **[AMENDED D-06]** The Purchase is created, then moved to Rejected with a stored reason code. |
| FR-FIN-04 | Activation MUST enforce invariants I2 and I3, in that order. **[AMENDED D-03]** Activate(receipt, now) is the Registered to Active transition; stale evidence at activation returns ErrStaleEvidence and leaves the purchase Registered. |
| FR-FIN-05 | Advance amount MUST not exceed face amount × advance rate (bp), rounded down. |
| FR-FIN-06 | Concentration limits MUST be checked per factor at activation against that factor's own book; cross-factor concentration is checked in reconciliation. **[AMENDED D-06]** Per-factor: customer outstanding / that factor total outstanding in bp, new purchase included; config `concentration_limit { per_customer_bp }`; program-level uses all factors. |
| FR-FIN-07 | A Purchase MUST move to Settled when customer-side Paid evidence exists and factor receipts cover the attributable amount; to Repurchased on a recorded buy-back; to Defaulted on declaration. **[AMENDED D-06]** Settled when status Paid and sum(receipts) >= attributable (D-01); partial payment does not settle; Repurchased and Defaulted via ClosePurchase { reason }. |
| FR-FIN-08 | Every terminal transition MUST raise PurchaseClosed so the registration is released. **[AMENDED D-03]** For a Rejected purchase with no registration PurchaseClosed is still raised and the registry handler is a no-op. |

### 4.5 Registry (FR-REG)

| ID | Requirement |
| --- | --- |
| FR-REG-01 | Three operator services MUST each hold one Shamir share of the VOPRF key (threshold 2-of-3) on ristretto255, and publish their share public keys per key epoch. **[AMENDED D-08]** Operators run the `voprf` crate server with the key share as key; share dealer is test-only under `services/operator/dev/` (feature `dev-dealer`). |
| FR-REG-02 | The factor client MUST blind the invoice key per RFC 9497, obtain evaluations from at least two operators, verify each operator's DLEQ proof against its share public key, and combine with Lagrange coefficients to finalize the tag. **[AMENDED D-08]** In-house code is bounded to Lagrange combination, Finalize hash over the combined element and, only if the crate lacks it, DLEQ verification, in `crates/voprf-threshold` (**[AMENDED D-27]**, original location `crates/adapters/voprf-client/src/threshold.rs`; re-exported by voprf-client); anything beyond halts the lane. |
| FR-REG-03 | For a single operator holding the whole key, the client and operator MUST produce outputs identical to the voprf crate's RFC 9497 VOPRF mode (test vectors), so the threshold composition is checked against a reference implementation. **[AMENDED D-08]** Gates: byte-for-byte match with the voprf crate for a whole key; RFC 9497 Appendix A vectors; 2-of-3 equals whole key; tampered evaluation fails. |
| FR-REG-04 | ~~Append MUST reject a registration whose tag already has an active registration, raising DuplicateDetected for both registrations; the later purchase cannot activate.~~ **[AMENDED D-04]** Append MUST reject a registration whose tag already has an active registration. No leaf is written. The rejection raises DuplicateDetected carrying the winning leaf index, and the later purchase cannot activate. |
| FR-REG-05 | Commit before query: operators MUST evaluate only when the request carries a signed registration intent (factor, purchase ID, expiry ≤ 10 min); intents that expire without an append count against the factor's quota. **[AMENDED D-07]** Intent = ed25519 signature over canonical {factor_pseudonym, purchase_id, expiry, nonce}. **[AMENDED D-43]** For the enclave principal, the intent is signed with the enclave key and bound to a run ID instead of a purchase ID. |
| FR-REG-06 | Operators MUST rate-limit evaluations per factor (default 1 000 per hour, configurable) and log counts, never inputs. **[AMENDED D-07]** Sliding 1h in-memory window per operator, reset on restart; expired unused intents count one unit, evaluated lazily. **[AMENDED D-43]** For an enclave run, the quota is the number of invoices declared for the run instead of the per-factor hourly limit. |
| FR-REG-07 | Leaves MUST contain only: tag, key epoch, leaf type (register or release), referenced leaf index for releases, and the registering factor's signature over the leaf under its program pseudonym key. No amounts, dates or identities. **[AMENDED D-07, D-31]** Wire form {tag[32], epoch u32, type u8, ref_index u64, sig[64]}; signature is ed25519 over `"factorcheck/leaf/v1"` (original prefix `"assay/leaf/v1"`) followed by the preceding fields; leaf hash 0x00 || leaf. **[AMENDED D-37, D-42]** `epoch` and `ref_index` are big-endian; type byte 0x01 = register, 0x02 = release. The signature is made through the `Signer` port with the factor's per-program pseudonym key (D-42), which is distinct from its participant key. |
| FR-REG-08 | The log MUST serve inclusion and consistency proofs per RFC 9162; clients MUST verify them before relying on any root. |
| FR-REG-09 | Every anchor period (default 10 min, or every 1 000 leaves), each operator MUST verify a consistency proof from the previous anchored root before co-signing (size, root, epoch); the anchor is published to LogAnchor once at least two operators have signed. **[AMENDED D-09]** Operators sign EIP-712 Anchor(programId, epoch, size, root, nonce) with separate secp256k1 anchor keys; nonce = latest + 1 per program. |
| FR-REG-10 | Any participant MUST be able to recompute active duplicates from the public log alone with the CLI (assay log audit). **[AMENDED D-31]** Original CLI name `assay log audit`; now `factorcheck log audit`. |

### 4.6 Reconciliation (FR-REC)

| ID | Requirement |
| --- | --- |
| FR-REC-01 | A run MUST collect, per program and period: each factor's active purchases (tag, outstanding amount, receipts) and the supplier's customer-side facts with evidence, each encrypted to the enclave's attested public key. **[AMENDED D-10]** Inputs sealed with HPKE (RFC 9180, X25519-HKDF-SHA256 / ChaCha20-Poly1305). |
| FR-REC-02 | Before sending inputs, each participant MUST verify the enclave's attestation document: certificate chain to the AWS Nitro root, PCR0–2 equal to the published measurement, and the enclave public key bound in user data. |
| FR-REC-03 | The enclave MUST verify every presentation and signed message inside the enclave and use only facts with grade ≥ the program minimum. |
| FR-REC-04 | Joining factor-side purchases to customer-side facts MUST use tags: the supplier submits invoice keys, and the enclave obtains their tags through the same operator protocol. **[AMENDED D-10, D-27]** The host proxies operator calls over vsock; the enclave verifies DLEQ and combines shares itself, using `crates/voprf-threshold`. **[AMENDED D-43]** The enclave is its own principal: it signs intents with its attested key, bound to a run ID; operators verify the attestation document (simulated key in sim mode) before evaluating. **[AMENDED D-55]** A purchase whose tag joins no usable supplier invoice MUST be reported as UnmatchedPurchase. |
| FR-REC-05 | The enclave MUST evaluate invariants I8, I9 and I10 per customer, plus program concentration limits across all factors. **[AMENDED D-55]** The program total includes the outstanding amount of unmatched purchases. |
| FR-REC-06 | Outputs MUST be signed by the enclave key and follow the disclosure policy: each affected factor receives the alert type, the customer pseudonym, its own affected purchase IDs and the size of the breach as a bucketed ratio (default buckets: 0–5%, 5–20%, 20–50%, > 50%). Unaffected factors receive only "run completed, no alerts". **[AMENDED D-01, D-10]** Buckets are [0,500], (500,2000], (2000,5000], >5000 bp, ratio rounded up; customer is identified by CustomerPseudonym; identity revealed only after ConsentToDisclose from both factors. **[AMENDED D-45]** The enclave seals each recipient's output to that recipient's key with HPKE inside the enclave; the host only relays ciphertext. **[AMENDED D-55]** An UnmatchedPurchase alert carries only the factor's own purchase IDs: no customer pseudonym and no bucket. |
| FR-REC-07 | A remittance check whose customer-side payment state is Unknown MUST report Unknown, not a break. **[AMENDED D-11]** Payment state derives from status. **[AMENDED D-47]** A source that does not reliably report Paid declares `paid_status_reported = false` and yields Unknown where it would otherwise yield NotPaid. |
| FR-REC-08 | A receipt at a factor for an invoice whose customer-side state is not Paid MUST raise an EarlyRepaymentFlag (repayment not funded by the customer). |
| FR-REC-09 | The simulated mode MUST run the identical engine binary logic, sign with a development key, and mark every output simulated: true; production verifiers MUST reject simulated outputs unless explicitly configured. |
| FR-REC-10 | Runs MUST be deterministic: the same inputs produce byte-identical signed result digests (excluding the signature). **[AMENDED D-10, D-28]** Digest SHA-256 over canonical JSON; ed25519 signature. |

### 4.7 Disclosure and alerts (FR-ALR)

| ID | Requirement |
| --- | --- |
| FR-ALR-01 | ~~A DuplicateDetected alert MUST give each of the two factors: its own purchase ID, the tag, both leaf indices and the order of registration. Counterparty identity MUST be revealed only if both factors opt in for that alert.~~ **[AMENDED D-04]** A DuplicateDetected alert MUST give: (a) the rejected factor: its own purchase ID, the tag, the winning leaf index, an inclusion proof for that leaf at the current tree size, and the tree size up to which no release leaf for it exists; (b) the winning factor: the tag, its own leaf index and the time of the rejected attempt. Counterparty identity MUST be revealed only if both factors opt in. |
| FR-ALR-02 | The supplier MUST receive duplicate and reconciliation alerts that concern it, without factor identities. **[AMENDED D-29]** Supplier receives alert type, customer pseudonym and bucketed ratio, no factor identity or purchase IDs. **[AMENDED D-55]** For unmatched purchases the supplier receives the alert type only, once per run. |
| FR-ALR-03 | Alerts MUST be delivered through the AlertSink port and recorded append-only with delivery status. |

### 4.8 Interfaces (FR-API)

| ID | Requirement |
| --- | --- |
| FR-API-01 | An HTTP JSON API MUST expose: program setup, participant registration, evidence upload and status, offer submit, purchase status, registration intent, operator evaluate, log proofs and anchors, reconciliation run and results, alerts. **[AMENDED D-12]** Routes under `/v1`; headers `X-FactorCheck-Participant` and `X-FactorCheck-Signature` (ed25519, +-5 min window); frozen in `docs/api.md`. [AMENDED D-31] original header names used the Assay prefix. |
| FR-API-02 | A CLI (assay) MUST expose the same use cases plus prove (run a portal or network adapter), log audit, enclave verify, scenario run <file> and bench run. **[AMENDED D-31]** Original CLI name `assay`; now `factorcheck` (`factorcheck prove`, `factorcheck log audit`, `factorcheck enclave verify`, `factorcheck scenario run <file>`, `factorcheck bench run`). |
| FR-API-03 | All mutating endpoints MUST be idempotent on the Idempotency-Key header. **[AMENDED D-12]** Replay returns the stored response with `Idempotent-Replay: true`. |

### 4.9 Scenario harness (FR-SCN)

| ID | Requirement |
| --- | --- |
| FR-SCN-01 | The harness MUST replay scenarios through the same application services, with mock portals, networks, bank and factor exports driven by the scenario file. |
| FR-SCN-02 | Scenarios MUST be declarative YAML: customers, normalization profiles, invoices (customer-side truth), supplier behavior (inflations, double sales, renumbering, diverted collections), factors, terms and a timeline. **[AMENDED D-13]** Schema frozen in `testdata/scenarios/schema.md`; timeline entries {at, actor, action, args}. |
| FR-SCN-03 | Output MUST include, per strategy (section 10): frauds detected by type F1–F4, detection point (before funding, at reconciliation, after default), false positives, money advanced against bad invoices, and data exposed per party. **[AMENDED D-13]** Detection point enum BeforeFunding, AtReconciliation, AfterDefault, Undetected; data exposed counted as invoice keys, amounts and identities visible per party. |
| FR-SCN-04 | Two runs of the same scenario MUST produce byte-identical reports. **[AMENDED D-13]** Report is deterministic JSON (the golden) plus a Markdown rendering, no timestamps. |

## 5. State machines and core workflows

Every transition is triggered by a command, a domain event or a scheduler tick, never by clock reads inside an aggregate. Invalid transitions return ErrInvalidTransition and change nothing.

### 5.1 Purchase

(figure transcribed) Purchase lifecycle · 9 states: Offered, Verified, Registered, Active, Rejected, Withdrawn, Repurchased, Defaulted, Settled.

| From | Trigger (edge label) | To |
| --- | --- | --- |
| Offered | evidence ok | Verified |
| Offered | evidence fails or stale | Rejected |
| Verified | tag appended | Registered |
| Verified | duplicate tag | Rejected |
| Registered | funded | Active |
| Registered | factor withdraws | Withdrawn |
| Active | buy-back | Repurchased |
| Active | default | Defaulted |
| Active | paid + remitted | Settled |

Figure note, verbatim: "Settled, Repurchased, Defaulted, Rejected and Withdrawn are terminal; their registrations are released." **[AMENDED D-03, D-04]** A duplicate-rejected purchase has no registration and no release leaf. Withdraw is allowed only from Registered. Stale evidence at activation leaves the purchase in Registered (see D-25: no auto-timeout).

Transcription note: edge labels sit beside, not on, the arrows in the figure. The Offered→Rejected and Verified→Rejected edges were assigned from arrow geometry; the label "evidence fails or stale" is placed at the left (Offered side) and "duplicate tag" at the right of the Verified→Rejected arrow.

### 5.2 Other state machines

| Aggregate | States | Transitions |
| --- | --- | --- |
| Registration (log leaves) | Active, Released | Active on append of a register leaf; Released on append of a release leaf referencing it. Never re-activated: re-financing after repurchase appends a new register leaf. |
| Evidence record | Pending, Verified, Rejected, Stale | Pending → Verified or Rejected on verification; Verified → Stale when older than the freshness limit. **[AMENDED D-03]** Stale is evaluated lazily from captured_at, now, freshness; the scheduler tick persists it. |
| Reconciliation run | Scheduled, Collecting, Computing, Published, Failed | Scheduled → Collecting at period end; → Computing when all inputs or the deadline arrive; → Published with signed outputs; → Failed on attestation or input errors. |
| Key epoch | Pending, Current, Retired | Defined for later rotation; the MVP uses one Current epoch. |

### 5.3 Workflow: a fraudulent quarter

1. Day 1: the supplier connects two customer portals, one cXML network account and its collection bank. Three factors join the program.
2. Day 3: the supplier offers invoice INV-7781 to Factor 1 at USD 9,271.25. The portal presentation shows USD 179.84 approved. FR-FIN-03 rejects the offer (F1).
3. Day 5: the supplier offers a genuine approved invoice to Factor 1, which registers its tag and funds. On Day 6 it offers the same invoice, renumbered on its side, to Factor 2. The customer reference is unchanged, so the tag is identical; the append fails with DuplicateDetected and both factors are alerted (F2).
4. Day 40: the customer issues credit notes on several funded invoices. The monthly reconciliation run finds outstanding purchases on that customer above its approved-unpaid amount and sends OverAdvanceDetected to the affected factors (F3).
5. Day 62: the customer pays invoices owned by Factor 3. No receipt reaches Factor 3 within five business days: RemittanceBreakDetected. Meanwhile Factor 2 receives a repayment for an invoice the customer has not paid: EarlyRepaymentFlag (F4).

## 6. Architecture

FactorCheck is a hexagonal (ports and adapters) Rust workspace. The domain crate holds every business rule; the app crate orchestrates use cases; adapter crates and services connect transports, cryptographic libraries and mock external systems through ports.

(figure transcribed) Hexagonal architecture · domain core, application layer, ports and adapters:

- Outer box: adapters (crates/adapters/*, services/*).
- Driving side (left), each pointing into app: HTTP (axum), CLI (clap), scenario harness, scheduler.
- Middle box: app (use cases) + ports (traits).
- Inner box: domain (std + allowlist), containing: receivables · evidence; financing · registry; reconciliation · program; shared value objects · events.
- Driven side (right), each reached from the domain/ports side: source adapters, zkTLS / notary, VOPRF operators, tag log + anchor, enclave host, store · bus · clock.

### 6.1 Layers

| Layer | Contains | May depend on |
| --- | --- | --- |
| domain | Aggregates, entities, value objects, events, errors, pure domain services (normalization, key derivation, reconciliation checks, RFC 9162 verification) | std plus allowlist: sha2, thiserror, regex (D-40), serde with derive (D-46), hmac (D-41). **[AMENDED D-40, D-46, D-41]** |
| ports | Driven-port traits and their DTOs | domain |
| app | Use cases (one module per command), unit of work, event handlers between contexts | domain, ports |
| adapters | HTTP, CLI, store, bus, clock, source adapters, zkTLS, VOPRF client, log, anchor, enclave host | app, ports, domain, third-party crates |
| enclave | Reconciliation engine binary for Nitro; reuses domain checks | domain, minimal crypto crates, verification-only tlsn-core and ed25519-dalek; no network except vsock. **[AMENDED D-44]** |
| services | Operator, notary, mock portals and networks, mock bank (separate binaries) | adapters, third-party crates |
| bin | Composition root: wiring, config, lifecycle | everything |

### 6.2 Repository layout

```text
assay/
  Cargo.toml                             # workspace
  crates/
    domain/                              # shared/, receivables/, evidence/, financing/,
                                         # registry/, reconciliation/, program/, events/
    ports/
    app/                         # one module per use case; handlers; uow
    adapters/
      http/ cli/ clock/ memstore/ membus/ alertsink/
      src-cxml/ src-ubl/ src-portal/ src-bank/ src-factorbook/
      zktls/                     # TLSNotary prover + presentation verifier
      voprf-client/              # blinding, DLEQ verify, Lagrange combine  [AMENDED D-27] Lagrange combine and Finalize live in crates/voprf-threshold
      taglog/                    # RFC 9162 tree, proofs, file-backed store
      normalization-yaml/        # **[AMENDED D-49.18]** loads normalization profile YAML, calls the domain constructor
      anchor-evm/                # alloy bindings to LogAnchor
      enclave-host/              # vsock client, attestation verification
    voprf-threshold/             # [AMENDED D-27] bounded threshold-combination code (D-08); re-exported by voprf-client; enclave may depend on it
    enclave/                     # reconciliation engine (Nitro EIF + sim mode)
    archtest/                    # dependency-rule test (cargo metadata)
    testkit/ harness/            # [AMENDED D-24] fixtures, builders, port contract suites (dev-dependency only); scenario runner and baselines
  services/
    operator/ notary/ mock-portal/ mock-cxml-network/ mock-ubl-ap/ mock-bank/
    operator/dev/                # [AMENDED D-08] test-only key dealer, feature `dev-dealer`
  bin/factorcheck/               # [AMENDED D-24, D-31] composition root and CLI main
  contracts/                     # Foundry: src/LogAnchor.sol, test/, script/
  config/
    adapters/                    # portal and network adapter configs (YAML)
    normalization/               # per-customer profiles (YAML, versioned)
    programs/                    # program terms
    calendars/                   # US Federal Reserve holidays
  testdata/
    scenarios/                   # golden scenarios (section 9.4)
    vectors/                     # RFC 9497, RFC 9162, key-derivation vectors
    cxml/ ubl/ portal/           # sample messages and responses
  docs/
    srs.md trust-assumptions.md enclave-measurement.md
```

### 6.3 Dependency rules

1. crates/domain MUST NOT depend on anything outside std and its allowlist. Context modules may use domain::shared and domain::events, never each other.
2. Contexts collaborate only through domain events handled in app (for example DuplicateDetected from Registry is handled by a Financing use case).
3. app MUST NOT depend on adapters; adapters are injected as trait objects or generics in bin.
4. crates/enclave MUST NOT depend on app, adapters or any networking crate other than the vsock transport. **[AMENDED D-27]** Allowlisted exception: the minimal crypto crate `crates/voprf-threshold`. **[AMENDED D-44]** `crates/enclave` may also depend on the verification-only crates `tlsn-core` and `ed25519-dalek` (FR-REC-03); the vsock transport crates (`vsock`, `tokio-vsock`) remain allowed; if `tlsn-core` pulls in a networking crate, the lane halts for the user.
5. crates/archtest MUST enforce rules 1 to 4 from cargo metadata and fail CI on any violation.

### 6.4 Code conventions

- Aggregates expose behavior methods, never setters. State changes return the events they raised: fn activate(&mut self, …) -> Result<Vec<Event>, DomainError>.
- Constructors validate; there is no Default for value objects whose zero value is invalid.
- Errors are enums per context with thiserror; adapters map them to transport codes.
- No unsafe in domain, app or enclave. No global mutable state. No async in domain.
- Secret material (operator key shares, enclave keys, portal credentials) lives in zeroize-on-drop types and is never Debug-printed or logged.
- No custom cryptographic primitives: only the threshold combination of RFC 9497 evaluations is composed in-house, and it is tested against the reference crate (FR-REG-03). **[AMENDED D-08]** Bounded exception: Lagrange combination, Finalize hash over the combined element and (only if the crate lacks it) DLEQ verification, in `threshold.rs`; blinding, evaluation and proof generation come from the `voprf` crate.

## 7. Ports and adapters

The core depends only on the traits below. Every driven port ships with an in-memory or local adapter in the MVP, so the full system runs and is tested without network access beyond localhost.

### 7.1 Driving ports (use cases)

```rust
pub trait ProgramService {
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError>;
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError>;
}
pub trait EvidenceService {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError>;
    fn verify(&self, id: EvidenceId) -> Result<EvidenceView, AppError>;
}
pub trait FinancingService {
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError>;
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError>;
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError>;
    fn status(&self, id: PurchaseId) -> Result<PurchaseView, AppError>;
}
pub trait RegistryService {
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError>;
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError>;
    fn audit(&self, at: TreeSize) -> Result<AuditReport, AppError>;
}
pub trait ReconciliationService {
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError>;
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError>;
}
pub trait Scheduler { fn tick(&self, now: Instant) -> Result<(), AppError>; }
```

Every command struct carries an idempotency_key: String. Services return domain errors (ErrDuplicate, ErrStaleEvidence, ErrAmountMismatch, ErrUnsupportedTls, …) that adapters map to transport codes. **[AMENDED D-14]** Stage 0 defines the command, view and DTO types minimally from the FRs; error enums per context plus AppError, each variant with a stable `code()` string; ClosePurchase { reason: Withdrawn | Repurchased | Defaulted }.

### 7.2 Driven ports (infrastructure)

```rust
pub trait Clock { fn now(&self) -> Instant; }

pub trait SourceAdapter {                       // one implementation per source kind
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError>;
}                                               // SourceRecord = canonical fact + raw proof bytes

pub trait EvidenceVerifier {                    // zkTLS presentations, signed messages
    fn verify(&self, proof: &ProofBlob, expect: &Expectation) -> Result<VerifiedFacts, VerifyError>;
}

pub trait OprfOperator {                        // one client per operator
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError>;
    fn evaluate(&self, intent: &IntentToken, blinded: &BlindedElement)
        -> Result<(EvaluatedElement, DleqProof), PortError>;
}

pub trait TagLogStore {
    fn append(&self, leaf: Leaf) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError>;
    fn inclusion(&self, i: LeafIndex, size: TreeSize) -> Result<InclusionProof, PortError>;
    fn consistency(&self, old: TreeSize, new: TreeSize) -> Result<ConsistencyProof, PortError>;
    fn leaves(&self, from: LeafIndex, to: LeafIndex) -> Result<Vec<Leaf>, PortError>;
}

pub trait Anchor {
    fn publish(&self, a: &SignedAnchor) -> Result<TxRef, PortError>;
    fn latest(&self) -> Result<Option<SignedAnchor>, PortError>;
}

pub trait ReconciliationEnclave {
    fn attestation(&self) -> Result<AttestationDoc, PortError>;
    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError>;
    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError>;
}

pub trait AlertSink { fn deliver(&self, to: ParticipantId, alert: &Alert) -> Result<(), PortError>; }

// Repositories: one per aggregate, optimistic concurrency by version.
pub trait InvoiceRepo  { /* load, save(expected_version) */ }
pub trait PurchaseRepo { /* load, save, by_program */ }
pub trait RunRepo      { /* load, save */ }
pub trait UnitOfWork   { fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError>   // [TRUNCATED IN SOURCE PDF]: line runs off the page after "Result<T, AppError", the closing ">" , any trailing "{ ... }" or ";" and "}" are not visible.
pub trait EventPublisher { fn publish(&self, events: &[Event]) -> Result<(), PortError>; }
```

[TRUNCATED IN SOURCE PDF] The UnitOfWork line above is cut at the right page margin. The text extraction ends the line at `-> Result<T, AppError>`; the rendered PDF page shows it cut after `Result<T, AppError` with a partial glyph. The trait body is not recoverable from the source. The visible text above is transcribed as seen. **[AMENDED D-14]** Completed as `pub trait UnitOfWork { fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError>; }`. `Tx` exposes typed repo accessors plus `outbox()` and `idempotency()`. The trait is generic, so the app takes it as a generic parameter. Stage 0 adds EvidenceRepo, ProgramRepo, ParticipantRepo, AlertLog, EventStore, IdempotencyStore.

### 7.3 Adapter catalog

Adapters MUST NOT contain business rules. Any decision that changes an outcome belongs in the domain or application layer.

| Port | MVP adapter | Later adapters |
| --- | --- | --- |
| Clock | systemclock, fakeclock | none |
| SourceAdapter | src-cxml, src-ubl, src-portal (config-driven), src-bank, src-factorbook against the mock services | Real SAP Business Network supplier API, DBNAlliance access point, real portals (with permission) |
| EvidenceVerifier | zktls (TLSNotary presentation verifier), signed-message verifier | Access-point signature schemes as they appear |
| OprfOperator | voprf-client over HTTP to three local operator services | Operators run by independent organizations |
| TagLogStore | taglog (file-backed RFC 9162 tree), in-memory variant | Replicated log with witness cosigning |
| Anchor | anchor-evm on Anvil and Base Sepolia; noop for unit tests | Mainnet L2 |
| ReconciliationEnclave | enclave-host over vsock to Nitro; simenclave in-process | Other TEEs (SEV-SNP, TDX) |
| AlertSink | recording sink, stdout, webhook | Email, secure messaging |
| Repositories, UnitOfWork | memstore | PostgreSQL (sqlx) |
| EventPublisher | membus (synchronous, ordered) | NATS or Kafka outbox relay |

### 7.4 Adapter configuration

A portal adapter is declared in YAML and loaded at startup; validation failures stop startup (FR-SRC-07).

```yaml
adapter: retailer-a-portal
kind: portal_zktls
host: supplier.retailer-a.example        # expected server name in the presentation
tls: "1.2"
request:
  method: GET
  path: /api/supplier/invoices/{customer_invoice_ref}
fields:
  customer_invoice_ref: $.invoice.number
  po_no:                $.invoice.poNumber
  approved_amount:      $.invoice.approvedAmount      # decimal string -> Money
  status:               $.invoice.status
  paid_amount:          $.invoice.payment.amount
  paid_date:            $.invoice.payment.date
  remit_to:             $.invoice.payment.account     # disclosed as SHA-256 only
status_map: { RCVD: Received, APPRV: Approved, SCHED: Scheduled, PART: PartiallyPaid, PD: Paid, REJ: Rejected }
redact: ["*"]                                       # everything not in fields
normalization_profile: retailer-a@3
```

## 8. Non-functional requirements

| ID | Category | Requirement |
| --- | --- | --- |
| NFR-01 | Correctness | Invariants I1–I11 MUST be enforced inside aggregates or domain services and verified by property-based tests on every CI run. |
| NFR-02 | Determinism | Given the same commands, ticks and adapter data, the system MUST produce identical state, events and reports. No HashMap iteration order, thread timing or clock reads may affect outcomes (use BTreeMap in domain). |
| NFR-03 | Precision | No floating point in domain, app or enclave. Checked i128 arithmetic; overflow returns an error, never wraps. |
| NFR-04 | Cryptographic hygiene | Only audited or reference crates (tlsn at a pinned tag, voprf, curve25519-dalek, sha2, ed25519-dalek, aws-nitro-enclaves-nsm-api). Secret comparisons in constant time. Key shares zeroized on drop. Randomness from OsRng only. **[AMENDED D-41]** The rule is an allowlist: the crates above plus `hmac` (domain, pseudonym HMAC), `alloy`, `k256`, `sha3` (adapters, D-09 anchors) and one HPKE crate proposed by lane L3c and confirmed by the user before use. |
| NFR-05 | Privacy | No component other than the enclave sees more than one factor's book. Logs MUST NOT contain invoice keys, references, amounts or credentials; only tags (truncated), IDs and counts. |
| NFR-06 | Concurrency | Aggregates are saved with optimistic concurrency; a conflict retries the whole use case up to 3 times, then fails with ErrConflict. Log appends are serialized per program. **[AMENDED D-14]** See outbox rule under 3.4. |
| NFR-07 | Idempotency | Repeating any command with the same idempotency key returns the original result with no new side effects, including log appends. |
| NFR-08 | Auditability | Every state change MUST be traceable to a command or tick through append-only stored events; the tag log and anchors make registry history publicly auditable. |
| NFR-09 | Security | API callers authenticate with per-participant ed25519 request signatures. A factor acts only on its own purchases; operators only evaluate with valid intents; the enclave accepts only sealed inputs from program participants. **[AMENDED D-12, D-31]** Header names per FR-API-01. |
| NFR-10 | Reproducible enclave | The enclave image MUST build reproducibly (pinned toolchain, locked dependencies, nitro-cli build); docs/enclave-measurement.md publishes PCR0–2 and how to reproduce them. |
| NFR-11 | Performance | Offer to activation (excluding zkTLS proving) under 50 ms p99 locally. One threshold evaluation round under 20 ms p99 on localhost. Log append under 5 ms p99 at 10^6 leaves. A reconciliation run over 100 000 purchases under 10 s in the enclave. **[AMENDED D-20]** `make bench` measures; budgets asserted at 2x slack, reported exactly; failure gates the owning stage, not `make ci`; the 100 000-purchase run is simenclave only. **[AMENDED D-57]** The reconciliation time (about 480 s measured) is a documented limit; the budget stays and is reported as missed; the stage gate is waived for this number only. |
| NFR-12 | Observability | Structured JSON logs (tracing) with request and aggregate IDs; Prometheus metrics for offers, rejections by reason, duplicates, log size, anchor lag, evaluation rates per factor and run durations; OpenTelemetry traces across use cases. **[AMENDED D-23, D-31]** Metric names frozen in Stage 0 with the prefix `factorcheck_`; one test per metric; OTel to noop or stdout exporter in tests. |
| NFR-13 | Configuration | All tunables (freshness, remittance window, rate limits, anchor period, disclosure buckets, feature flags) come from one typed config file with defaults and startup validation. **[AMENDED D-11]** Includes `remittance_window_business_days = 5`, `min_grade`, `concentration_limit`. |
| NFR-14 | Portability | Rust stable (MSRV pinned), Linux x86_64. The enclave is optional: every feature works in simulated mode without AWS. **[AMENDED D-15]** `rust-toolchain.toml` pins stable; the M0 lane records the version. |
| NFR-15 | Code quality | rustfmt, clippy -D warnings, cargo deny (licenses and advisories) clean; domain and app at ≥ 90% line coverage (cargo llvm-cov). **[AMENDED D-23]** Coverage gate applies to domain and app only; the cargo deny licence list is written in M0. |

## 9. Testing strategy

Development is strictly test-first: no production code is written without a failing test that requires it. Each test names the requirement or invariant it covers.

### 9.1 TDD workflow for the coding agent

1. Pick the next requirement in milestone order (section 11).
2. Write one failing test named after it (fr_fin_03_rejects_face_amount_above_customer_approved). Run it and confirm it fails for the expected reason.
3. Write the minimum code to pass. Run the whole crate.
4. Refactor with all tests green. Keep domain methods small and free of I/O.
5. Commit with the requirement ID in the message. Never commit a red suite.

### 9.2 Test layers

| Layer | Scope | Tools | Share |
| --- | --- | --- | --- |
| Domain unit | Value objects, aggregates, invariants, normalization, key derivation, checks | cargo test, table-driven tests | ~55% |
| Property-based | Invariants I1–I11 under random command sequences | proptest | ~10% |
| Vector tests | RFC 9497 VOPRF, RFC 9162 tree and proofs, key derivation, UBL and cXML parsing | Fixed vectors in testdata/vectors | ~5% |
| Application | Use cases with in-memory adapters and fakeclock | cargo test | ~15% |
| Adapter contract | One shared suite per port run against every adapter (memstore vs file-backed log; simenclave vs Nitro where available) | cargo test, feature flags | ~5% |
| Integration | Real TLSNotary prover, notary and verifier against mock portals; operators over HTTP; Foundry tests for LogAnchor | tlsn at pinned tag, forge test, Anvil | ~5% |
| Scenario (acceptance) | End-to-end programs through the HTTP API and the harness | Golden reports | ~5% |

### 9.3 Mandatory property tests

- Registry: for random sequences of register and release across factors, at most one active registration per tag exists after every step (I4), and every published root is consistent with all earlier ones (I6). **[AMENDED D-04]** Rejection of a duplicate register (no leaf written) is one of the expected outcomes.
- Threshold VOPRF: for random keys, shares and inputs, any 2 of 3 operators yield the same tag as the unsplit key; a tampered evaluation fails DLEQ verification (I5).
- Funding gate: for random evidence grades, ages, statuses and amounts, a purchase activates if and only if I2 and I3 hold.
- Reconciliation: for random books, over-advance and remittance results equal a brute-force reference computation; results are independent of input order (I8, I9, NFR-02).
- Roll-forward: for random fact streams, conservation holds exactly when no fact is withheld or altered (I10).
- Disclosure: for random runs, no output to factor X contains data derived only from factor Y's inputs (I7).

### 9.4 Golden scenarios

Each scenario is a YAML file under testdata/scenarios/ with a golden report. The MVP MUST include at least:

1. Clean program: all invoices genuine; no alerts; every purchase settles.
2. Inflated invoice: offered at USD 9,271.25, approved at USD 179.84; rejected at offer (F1).
3. Fabricated invoice: no customer record; only grade C evidence; ineligible (F1).
4. Double sale: the same invoice offered to two factors; the second registration raises DuplicateDetected (F2). **[AMENDED D-04]** The golden asserts the tree size is unchanged after the rejected append.
5. Renumbered double sale: the supplier changes its own invoice number; the customer reference is unchanged; still detected (F2). **[AMENDED D-04]** The golden asserts the tree size is unchanged after the rejected append.
6. Dilution after funding: credit notes push approved-unpaid below outstanding purchases; OverAdvanceDetected (F3).
7. Diverted collections: customer pays, supplier does not forward; RemittanceBreakDetected after five business days (F4).
8. Repayment from new money: a factor receives repayment for an invoice the customer has not paid; EarlyRepaymentFlag (F4).
9. Missing paid status: the customer never sends Paid; remittance result Unknown, no false break (FR-SRC-04).
10. Equivocating operator: one operator answers one factor with a different key; DLEQ verification fails and the evaluation is discarded (I5).
11. Enumeration attempt: a factor probes 10 000 guessed references; intents expire, quota exhausted, nothing learned; the plain-hash baseline leaks (section 10). **[AMENDED D-21]** The FactorCheck half passes at M8 with a FactorCheck-only golden; baseline columns are added at M10.
12. TLS 1.3-only portal: ErrUnsupportedTls; the same invoice verifies through the cXML route.
13. Stale evidence: evidence older than 24h at activation; activation refused.

### 9.5 Test doubles

Use real in-memory adapters and real local services wherever possible. Hand-written fakes are allowed for Clock, AlertSink and Anchor. Generated mocks are not allowed in domain tests. Cryptographic components are never faked in integration and scenario tests except the enclave attestation in simulated mode, which is explicit and marked.

## 10. Integrations and benchmark

The project proves the mechanism in three environments and measures it against today's alternatives on identical scenario inputs.

### 10.1 Test environments

| Environment | What it proves | Semantics available |
| --- | --- | --- |
| Local stack | The full mechanism end to end: adapters, zkTLS, operators, log, simulated enclave | All |
| Nitro enclave on EC2 | Real attestation, reproducible measurement, sealed inputs | Reconciliation with real attestation **[AMENDED D-19]** Deferred to Stage 7. |
| Anvil and Base Sepolia | Anchors are public and consistency-checked | LogAnchor publication and audit |
| Scenario harness with baselines | FactorCheck beats today's practice and simpler designs on the same cases | All, compared with strategies A to C **[AMENDED D-21]** Original text "strategies A to C"; strategies are A to D. |

### 10.2 LogAnchor contract (FR-ANC)

| ID | Requirement |
| --- | --- |
| FR-ANC-01 | LogAnchor MUST store (epoch, tree size, root, timestamp) per program, written only with valid secp256k1 signatures (ecrecover) from at least 2 of the 3 registered operator addresses. **[AMENDED D-09]** Call is (programId, epoch, size, root, nonce, signatures[]); operator addresses are constructor arguments, immutable. |
| FR-ANC-02 | LogAnchor MUST reject a tree size smaller than the latest anchored size. **[AMENDED D-09]** Original "smaller than the latest anchored size"; now the size MUST be strictly greater than the latest, equal is rejected. |
| FR-ANC-03 | Foundry tests MUST include fuzz tests for signature threshold, monotonic size and replay protection (nonce per program). |
| FR-ANC-04 | The Rust anchor-evm adapter MUST use alloy bindings generated from the contract ABI; deployment scripts MUST pin chain IDs and addresses for reproducibility. **[AMENDED D-17]** Anvil is the automated target; the Base Sepolia broadcast is a manual user step. |

### 10.3 Enclave deployment (FR-ENC)

| ID | Requirement |
| --- | --- |
| FR-ENC-01 | A build script MUST produce the enclave image file and print PCR0–2; CI MUST check that two clean builds produce identical PCRs. **[AMENDED D-19]** Deferred to Stage 7 (docs/trace-deferred.yaml). |
| FR-ENC-02 | The host MUST relay sealed inputs and outputs over vsock only; the enclave has no other I/O. **[AMENDED D-19]** Deferred to Stage 7 (docs/trace-deferred.yaml). |
| FR-ENC-03 | The enclave MUST generate its keypair at boot and bind the public key in the attestation document's user data. **[AMENDED D-19]** Deferred to Stage 7 (docs/trace-deferred.yaml). |
| FR-ENC-04 | assay enclave verify MUST let any participant verify an attestation document against published PCRs and the AWS Nitro root certificate. **[AMENDED D-31]** Original `assay enclave verify`; now `factorcheck enclave verify`. |

### 10.4 Baselines (FR-BL)

| ID | Strategy | Mechanism |
| --- | --- | --- |
| FR-BL-01 | A: spreadsheet funding (today) | Factors fund against supplier schedules; periodic field audits sample 5% of invoices with a 30-day lag |
| FR-BL-02 | B: salted-hash registry | Factors share a salt and register SHA-256(salt ‖ invoice key); the harness runs an offline enumeration attack over sequential references and reports what one factor learns about another's book |
| FR-BL-03 | C: central trusted registry | A single operator receives invoice keys and amounts in clear, detects duplicates and totals; reports the data exposed to the operator |
| FR-BL-04 | D: FactorCheck | The full mechanism through the same application services **[AMENDED D-31]** Original strategy name "D: Assay"; now "D: FactorCheck". |

| ID | Requirement |
| --- | --- |
| FR-BL-05 | Each strategy MUST report the FR-SCN-03 metrics plus: offline-enumeration success rate (B), records visible to any single non-owner party (C), and money advanced before detection. |
| FR-BL-06 | All strategies MUST consume identical scenario inputs, and runs MUST be deterministic (FR-SCN-04). The report MUST include one comparison table across strategies. |

## 11. Delivery plan

Eleven milestones, built inside-out: domain first, then cryptographic adapters, then services, enclave and benchmark. Each milestone ends with a green suite and a tagged commit; the agent MUST NOT start a milestone until the previous one meets its exit criteria. **[AMENDED D-18]** Milestones merge and are tagged in order (tags m0 to m10 at stage merges); lanes of different milestones may be built in parallel inside a stage branch once Stage 0 interfaces are frozen; a lane never starts before the lanes it depends on have exited.

1. M0. Skeleton. Workspace, crate layout (section 6), Foundry project, CI (fmt, clippy, deny, tests, coverage gate, forge test), config loader, fakeclock, archtest.
   Exit: empty crates compile; CI passes; dependency rules enforced.
2. M1. Value objects, normalization, keys. Money, Date, Instant, BasisPoints, identifiers; normalization profiles; key derivation.
   Exit: FR-INV-02 to 04 pass; key-derivation vectors pass; no floating point in domain.
3. M2. Receivables and Evidence. Invoice aggregate, customer facts, credits, grading, freshness; cXML and UBL adapters on sample files.
   Exit: FR-INV-01, 05, 06 and FR-SRC-01 to 05, 08 to 10 pass.
4. M3. Financing. Offers, purchases, funding gate (with registry stubbed), lifecycle, receipts, program terms.
   Exit: FR-FIN-01 to 08 pass; property test for I2 passes.
5. M4. Tag log. RFC 9162 tree, inclusion and consistency proofs, file-backed store, register and release leaves, duplicate detection.
   Exit: FR-REG-04, 07, 08, 10 pass; RFC 9162 vectors pass; property tests for I4 and I6 pass.
6. M5. Threshold VOPRF. Operator service, client blinding, DLEQ verification, Lagrange combination, intents and rate limits.
   Exit: FR-REG-01 to 03, 05, 06 pass; property test for I5 passes; golden scenario 10 passes.
7. M6. zkTLS. Mock portals and mock cXML network, TLSNotary prover, notary and presentation verifier, config-driven portal adapter, second portal from config only.
   Exit: FR-ZK-01 to 05 and FR-SRC-06, 07 pass; golden scenarios 2 and 12 pass.
8. M7. Reconciliation engine (simulated). Sealed inputs, in-engine verification, checks I8 to I10, early-repayment flag, disclosure policy, signed outputs.
   Exit: FR-REC-01, 03 to 10 and FR-ALR-01 to 03 pass; property tests for I7 to I10 pass.
9. M8. Application layer and interfaces. Use cases, unit of work, outbox, membus, scheduler, HTTP API, CLI, request signing, scenario harness.
   Exit: FR-API-01 to 03 and FR-SCN-01 to 04 pass; golden scenarios 1 to 13 pass end to end over HTTP.
10. M9. Nitro enclave and anchoring. Reproducible enclave build, attestation verification, vsock host; LogAnchor contract and adapter on Anvil and Base Sepolia.
    Exit: FR-REC-02, FR-ENC-01 to 04 and FR-ANC-01 to 04 pass; scenario 6 runs with real attestation. **[AMENDED D-19]** Split: M9a (LogAnchor, anchor-evm on Anvil, attestation verification against simulated documents) is gated now; M9b (real Nitro, FR-ENC-01 to 03, real-attestation part of FR-REC-02, scenario 6 with real attestation) is deferred.
11. M10. Baselines and report. Strategies A to C, enumeration attack, comparison report as Markdown with charts, write-up.
    Exit: FR-BL-01 to 06 pass; the report covers all golden scenarios across all four strategies.

After the MVP: PostgreSQL store, interactive zkTLS mode by default, key-epoch rotation, witness cosigning for the log, a second TEE backend, and a real e-invoicing sandbox integration.

## 12. Out of scope, risks and open questions

### 12.1 Out of scope for the MVP

- Real customer portals, real e-invoicing networks, real bank accounts and real money; all external systems are mocks.
- Contacting customers, notification factoring, and any change to customer systems.
- Legal priority among creditors, UCC filings and lien searches.
- Participant onboarding (KYB), operator governance and key-epoch rotation (the epoch field exists).
- Detecting collusion between supplier and customer staff.
- FHE and general-purpose zero-knowledge circuits (rationale in the project specification).

### 12.2 Risks

| Risk | Effect | Mitigation in this design |
| --- | --- | --- |
| TLSNotary API changes before 1.0 | Prover or verifier breaks | Pin a release tag; isolate behind EvidenceVerifier and the zktls adapter; integration tests on upgrade |
| TLS 1.3-only endpoints | Portal adapter cannot run | ErrUnsupportedTls and the e-invoicing or connector route (FR-ZK-04) |
| Threshold composition bug | Wrong or linkable tags | Single-key equivalence vectors against the voprf crate (FR-REG-03); property tests; no other custom crypto |
| Normalization mismatch | Missed duplicates or false alarms | Shared, versioned profiles; vector tests per profile; duplicate audit CLI |
| Enclave measurement drift | Participants refuse inputs | Reproducible builds checked in CI (FR-ENC-01); published PCRs |
| Customers that never send Paid | Remittance checks blind | Unknown state, not a break (FR-REC-07); bank evidence as a secondary signal |
| Factor under-reports its own outstanding | Over-advance understated | Against the factor's own interest; documented as a trust assumption |
| Registered purchase with stale evidence keeps blocking its tag **[AMENDED D-25]** | Tag is blocked for other factors until the supplier refreshes evidence or the factor withdraws | Accepted risk: no automatic timeout in the MVP; refresh or Withdraw (Registered to Withdrawn) |

### 12.3 Open questions

- Should the funding gate accept grade B evidence for low-value invoices below a program threshold, trading coverage for safety? **[AMENDED D-22]** Answer: No; the gate stays at the program minimum grade, no low-value exception.
- Should registration happen at offer time (stronger, but leaks offer volume to the log) or at funding time (the MVP default)? **[AMENDED D-22]** Answer: Funding time (MVP default); Verified to Registered happens in the funding flow before Activate.
- Is a 2-of-3 operator set the right demonstration, or should one operator be the enclave itself? **[AMENDED D-22]** Answer: 2-of-3; the enclave is not an operator.
- Should the bucketed breach ratio in FR-REC-06 be replaced with an exact figure when all affected factors consent? **[AMENDED D-22]** Answer: Bucketed ratio stays; no exact-figure path in the MVP.
- Which public UBL and cXML sample corpora are realistic enough to seed the scenario generator? **[AMENDED D-22]** Answer: Synthetic samples authored in testdata/, modelled on public OASIS UBL 2.1 and Peppol BIS examples; no downloads.
