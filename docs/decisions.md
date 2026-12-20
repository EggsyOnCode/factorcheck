# FactorCheck decision log

Format: one entry per decision. CONFIRMED means the user accepted it. PROVISIONAL means an agent made it and the user has not yet confirmed it. Amendments appear in `docs/srs.md` tagged `[AMENDED D-xx]`.

## Index: planner question to decision

| Q | D | Q | D | Q | D |
| --- | --- | --- | --- | --- | --- |
| Q1 | D-01 | Q16 | D-06 | Q31 | D-14 |
| Q2 | D-01 | Q17 | D-06 | Q32 | D-15 |
| Q3 | D-01 | Q18 | D-06 | Q33 | D-15 |
| Q4 | D-01 | Q19 | D-07 | Q34 | D-15 |
| Q5 | D-02 | Q20 | D-08 | Q35 | D-16 |
| Q6 | D-02 | Q21 | D-07 | Q36 | D-17 |
| Q7 | D-02 | Q22 | D-09 | Q37 | D-18 |
| Q8 | D-03 | Q23 | D-10 | Q38 | D-19 |
| Q9 | D-04 | Q24 | D-10 | Q39 | D-20 |
| Q10 | D-03 | Q25 | D-10 | Q40 | D-21 |
| Q11 | D-03 | Q26 | D-11 | Q41 | D-19 |
| Q12 | D-05 | Q27 | D-12 | Q42 | D-22 |
| Q13 | D-05 | Q28 | D-13 | Q43 | D-23 |
| Q14 | D-05 | Q29 | D-14 | Q44 | D-24 |
| Q15 | D-05 | Q30 | D-14 | Q45 | D-18 |
| user request | D-31 | S0a lane | D-32 to D-35, D-38 | S0b lane and user review | D-36, D-37, D-39 to D-49 |

D-25 to D-30 were raised while writing this log and were later CONFIRMED by the user. D-31 (project rename) is a CONFIRMED user request. D-32 to D-49 were confirmed by the user on 2026-12-15 (S0a and S0b lane decisions, consolidated here; the old lane-local `D-S0b-N` ids are mapped at the end of this file).

---

## D-01: Numeric rules, identifiers and value objects  (CONFIRMED)
Covers Q1, Q2, Q3, Q4.
Context: §1.4 rounding "favor detection" is undefined for ratios, buckets and attributable amounts (I8, I9, FR-FIN-05, FR-REC-06). FR-REC-06 uses a "customer pseudonym" that no value object defines. CustomerId (§3.3) equality "on both" and Money negativity are underspecified.
Decision:
- All ratio maths is integer. I8 and I9 compare `floor(customer-side)` to `ceil(factor-side)`. The bucket ratio is `breach * 10000 / base`, rounded up, with base = approved-unpaid (customer-side).
- `CustomerPseudonym` is a 16-byte per-program HMAC of CustomerId, a new value object.
- Attributable paid amount for a purchase = `paid * face / invoice_approved`, integer, factor side rounded up. One owning factor per invoice key at a time (I4).
- `CustomerId` is `{kind: Ein|Duns, digits: [u8;9]}`, digits only, no checksum validation.
- `Money` is non-negative (`MoneyError::Negative`). Signed deltas use a separate checked type where needed. A currency mismatch is an error.
Consequences: §1.4, §3.3 (adds CustomerPseudonym), FR-REC-06, I8, I9. Lane L1a owns the value objects. Stage 0 freezes the types.

## D-02: Invoice fact ordering, key encoding, normalization schema  (CONFIRMED)
Covers Q5, Q6, Q7.
Context: §3.2 ApplyCustomerFact, FR-INV-06 (status regression), FR-INV-02 (profiles), FR-INV-03 (key derivation byte encoding), I1.
Decision:
- Status order: Unknown < Received < Approved < Scheduled < PartiallyPaid < Paid. Rejected and Credited are reachable from any status. Moving down the order is `ErrStatusRegression` unless via credit note or rejection. Rejected is terminal.
- A lower-grade fact is silently ignored. An equal-grade fact applies only if its `captured_at` is strictly newer. An older one is ignored with no error.
- `customer_id` in the key preimage is an ASCII kind byte ('E' or 'D') followed by 9 ASCII digits. Stage 0 vectors freeze the digest. Vectors are produced by an independent reference script kept in the repo.
- Profile YAML schema `{customer_id, version, transforms: [{op, args}]}`. `op` is one of trim, uppercase, strip_leading_zeros, remove_separators, regex_replace. Separator set `- _ . / space`. Regex dialect is the Rust `regex` crate (no look-around). File name `config/normalization/<customer-slug>@<version>.yaml`. Unknown op or unknown key fails at load.
Consequences: §3.2, FR-INV-02, FR-INV-03, FR-INV-06; test vectors in `testdata/vectors/`.

## D-03: Purchase lifecycle details and evidence staleness  (CONFIRMED)
Covers Q8, Q10, Q11.
Context: §5.1 figure, FR-FIN-02, FR-FIN-04, FR-FIN-08, I2, I3, scenario 13, §5.2 Evidence record.
Decision:
- A Purchase rejected for a duplicate tag (Verified to Rejected) has no registration. `PurchaseClosed` is still raised; the registry handler is a no-op (no release leaf). The same holds for Rejected before any registration. See D-04 for what the duplicate rejection writes to the log.
- `Activate(receipt, now)` is the Registered to Active transition; "funded" is not a separate command. `Withdraw` is allowed only from Registered and releases the registration. Verified to Registered happens on RegistrationAppended for a non-duplicate.
- Stale evidence at activation (scenario 13) leaves the purchase in Registered and returns `ErrStaleEvidence`. It is not moved to Rejected.
- Evidence Stale is a pure function of `captured_at`, `now`, `freshness`, evaluated lazily at read and at activation. The stored state is updated by the scheduler tick. No clock reads in aggregates.
Consequences: §5.1, §5.2, FR-FIN-04, scenario 13. See D-25 (no auto-timeout, accepted risk).

## D-04: Duplicate registrations write no leaf  (CONFIRMED, user decision, replaces planner default)
Covers Q9.
Context: FR-REG-04 and FR-ALR-01 as written require "both leaf indices", which implies the rejected duplicate appears in the log. I4 says at most one registration is active per tag.
Decision (user): reject the append and write no leaf. Inactive "attempt" leaves would muddy I4 (every reader must filter them), leak a public signal of how often and when duplicate sales are tried, and are unnecessary: the loser computed the same tag, so the winning leaf plus an inclusion proof, and `factorcheck log audit` showing no later release leaf, prove the duplicate. A log operator cannot fake one to block a factor.
Amended text, used exactly:
> FR-REG-04. Append MUST reject a registration whose tag already has an active registration. No leaf is written. The rejection raises DuplicateDetected carrying the winning leaf index, and the later purchase cannot activate.
> FR-ALR-01. A DuplicateDetected alert MUST give:
> (a) the rejected factor: its own purchase ID, the tag, the winning leaf index, an inclusion proof for that leaf at the current tree size, and the tree size up to which no release leaf for it exists;
> (b) the winning factor: the tag, its own leaf index and the time of the rejected attempt.
> Counterparty identity MUST be revealed only if both factors opt in.
Consequences:
- Golden scenarios 4 and 5 must assert the tree size is unchanged after the rejected append.
- The register/release property test (§9.3) stays as written; rejection is one of its expected outcomes.
- Stage 0 freezes: the `DuplicateDetected` event payload (winning leaf index, tag, rejected purchase ID, attempt instant, tree size at rejection), the `Alert` DTO variants for (a) and (b), and the `TagLogStore::append` error (a registry error carrying the winning leaf index, not a leaf; detection lives in the domain per D-30, which supersedes the earlier `PortError` wording).
- §3.4 event row and the §9.3 Registry property bullet are annotated, not reworded.

## D-05: Evidence grading, source mappings and adapter DTOs  (CONFIRMED)
Covers Q12, Q13, Q14, Q15.
Context: FR-SRC-02, 03, 05, 06, 07, 08, 09, 10, §7.4, §3.3 EvidenceMethod.
Decision:
- Source types: `CustomerPortal | CustomerNetwork | SupplierSystem | Bank | FactorBook`.
- Grade A: ZkTlsPresentation or EnclaveConnector over CustomerPortal or CustomerNetwork; SignedMessage with a verified signature. Grade B: customer-side message without provenance (including Unverified over a customer-side source). Grade C: everything on SupplierSystem; Bank and FactorBook are C unless stated. An invalid signature fails verification (EvidenceRejected); it is not downgraded.
- Peppol codes: AB, IP, UQ, CA map to Received. RE maps to Rejected. AP maps to Approved. PD maps to Paid (pinned in D-26).
- `SourceRecord { fact: CanonicalFact, evidence: EvidenceDraft{source_id, method, captured_at, proof_ref}, raw: Vec<u8> }`. `CanonicalFact` variants: InvoiceFact, StatusFact, CreditFact, BankFlow, FactorBookRow. Factor-book schema `schema_version: 1`, columns `purchase_id, invoice_key_ref, face_minor, outstanding_minor, receipt_date, receipt_minor`.
- Portal config: more than 2 decimals in an amount, or an unmapped status, is an adapter error (FR-SRC-10). Unknown top-level YAML keys fail at load. `remit_to` is SHA-256 of the raw string. `redact: ["*"]` is the only supported value in the MVP.
Consequences: FR-SRC-02, 05, 07, 09; Stage 0 freezes the DTOs and YAML schema.

## D-06: Offer, rejection storage, concentration, settlement  (CONFIRMED)
Covers Q16, Q17, Q18.
Context: FR-FIN-01, 03, 06, 07, FR-REC-05, FR-SCN-03.
Decision:
- The Offer carries the invoice key in clear from supplier to that factor's node point to point. The key never appears in the public log, to other factors, or in logs.
- ErrAmountMismatch and ErrIneligibleStatus: the Purchase is created, then moved to Rejected with a stored reason code (needed for reporting).
- Per-factor concentration = customer outstanding / that factor's total outstanding in bp, with the new purchase included. Program-level (reconciliation) = customer outstanding across all factors / total across all factors. Both use the config `concentration_limit { per_customer_bp }`.
- Settled when customer status is Paid and `sum(receipts) >= attributable` (D-01 rounding). A partial payment does not settle. Repurchased and Defaulted use `ClosePurchase { reason }`.
Consequences: FR-FIN-01, 03, 06, 07.

## D-07: Registration intents, quota, leaf wire format  (CONFIRMED)
Covers Q19, Q21.
Context: FR-REG-05, 06, 07, 08, I5.
Decision:
- Intent: ed25519 signature over a canonical encoding of `{factor_pseudonym, purchase_id, expiry, nonce}`. Quota window is a sliding 1h in-memory counter per operator, reset on restart. An intent that expires without an append counts one quota unit, evaluated lazily.
- Leaf: canonical binary `{tag[32], epoch u32, type u8, ref_index u64 (0 for register), sig[64]}`. The signature is ed25519 over `"factorcheck/leaf/v1" || the preceding fields`. The pseudonym key is ed25519, registered through `register_participant`. Leaf hash is RFC 9162 `0x00 || leaf`.
Consequences: FR-REG-05, 06, 07, 08; Stage 0 freezes the wire formats and vectors.

## D-08: Threshold VOPRF boundary and halt rule  (CONFIRMED, user decision, replaces planner default)
Covers Q20.
Context: FR-REG-01 to 03, I5, §6.4 "no custom cryptographic primitives", NFR-04. The `voprf` crate has no threshold API. Its finalize verifies, unblinds and hashes in one call, but shares must be combined before the hash.
Decision (user): the lane stops before writing any RFC 9497 code, except one pre-approved bounded piece. Re-implementing RFC 9497 (blinding, evaluation, proofs) is beyond what §6.4 allows.
- Operator side: each operator runs the `voprf` crate's standard VOPRF server with its key share as the key (check for an externally supplied key constructor such as `VoprfServer::new_with_key`). Output and DLEQ proof come from the crate. Each proof is checked against that operator's share public key.
- Pre-approved boundary, all in `crates/adapters/voprf-client/src/threshold.rs`. **Location amended by D-27:** `crates/voprf-threshold/src/`, re-exported by `voprf-client`.
  - May be written in-house: Lagrange combination of ristretto255 points (curve25519-dalek); the RFC 9497 Finalize hash over the combined, unblinded element; DLEQ proof VERIFICATION only if the crate does not expose it separately.
  - Must come from libraries: blinding, operator evaluation, proof generation (voprf crate); all group and scalar arithmetic (curve25519-dalek); Shamir splitting in the test-only key dealer.
- Acceptance gates for the module: (1) whole key held by one operator gives a byte-for-byte match with the voprf crate (FR-REG-03); (2) RFC 9497 Appendix A ristretto255-SHA512 VOPRF vectors pass, covering finalize and in-house proof verification if written; (3) any 2 of 3 shares give the same tag as the whole key, and a tampered evaluation fails verification (I5 property test); (4) no unsafe; all secret-dependent arithmetic via dalek constant-time types.
- Anything outside the boundary (a prover, a new hash-to-group, a ciphersuite change) halts the lane for a user decision.
- Key dealer: `services/operator/dev/`, compiled only with a `dev-dealer` feature, prints a test-only warning. In real deployment no single party holds the whole key; DKG would replace the dealer and is out of scope alongside key rotation.
Consequences: narrows §6.2 (adds `services/operator/dev/`) and §6.4 (tagged `[AMENDED D-08]`). The lane brief for L2c carries the boundary and the halt rule. The location moved to `crates/voprf-threshold` under D-27; the boundary is unchanged.

## D-09: LogAnchor signing, nonce and size rule  (CONFIRMED)
Covers Q22.
Context: FR-REG-09, FR-ANC-01, 02, 03; operator VOPRF keys are ristretto255 but anchoring needs secp256k1.
Decision:
- Each operator has a separate secp256k1 anchor key. The signed digest is EIP-712 `Anchor(programId, epoch, size, root, nonce)`, nonce = latest nonce + 1 per program.
- Contract call `(bytes32 programId, epoch, size, root, nonce, signatures[])`. Operator addresses are constructor arguments and the set is immutable in the MVP.
- Size must be strictly greater than the latest anchored size; an equal size is rejected.
Consequences: FR-ANC-02 text is amended (`smaller` becomes `not strictly greater`). Stage 0 freezes the ABI and the EIP-712 type.

## D-10: Sealed input, tag join in the enclave, alert content, canonical form  (CONFIRMED)
Covers Q23, Q24, Q25.
Context: FR-REC-01, 04, 06, 09, 10, FR-ALR-01, 02, §6.3 rule 4, FR-SCN-04.
Decision:
- Sealed input is HPKE (RFC 9180, X25519-HKDF-SHA256 / ChaCha20-Poly1305) to the attested key. DTO `SealedInput` frozen in Stage 0.
- Tag join: the host proxies operator calls over the vsock channel. The enclave verifies DLEQ itself and combines shares itself. The combine code lives in `crates/voprf-threshold` (D-27).
- Mutual consent is a `ConsentToDisclose{alert_id}` command per factor, stored on the Alert. Identity is revealed only when both have consented.
- Disclosure buckets are `[0,500]`, `(500,2000]`, `(2000,5000]`, `>5000` bp.
- Result digest is SHA-256 over the canonical serialization; signature is ed25519. Serialization is canonical JSON (D-28). Supplier alert content is D-29.
Consequences: FR-REC-01, 04, 06, 10; FR-ALR-01, 02. Stage 0 freezes `SealedInput`, `RunOutput`, `Alert`.

## D-11: Remittance window, payment state, calendar  (CONFIRMED)
Covers Q26.
Context: I9, FR-REC-07, FR-SRC-04, scenarios 7 and 9, NFR-13.
Decision: Payment state derives from status (Paid or PartiallyPaid means known paid; Unknown means Unknown; anything else means not paid). Program-terms default `remittance_window_business_days = 5`, counted from the customer's paid date, window end inclusive. Calendar `config/calendars/us-fed-<year>.yaml`, versioned, committed, authored for 2025 to 2027.
Consequences: §1.4, I9, NFR-13 config key `remittance_window_business_days`.

## D-12: HTTP API surface and authentication  (CONFIRMED)
Covers Q27.
Context: FR-API-01, 03, NFR-09.
Decision: Stage 0 freezes `docs/api.md` (REST under `/v1`). Headers `X-FactorCheck-Participant` and `X-FactorCheck-Signature`, ed25519 over method, path, body hash, timestamp, nonce and Idempotency-Key, with a plus or minus 5 minute window. Error mapping: ErrDuplicate 409, ErrStaleEvidence 422, ErrAmountMismatch 422, ErrUnsupportedTls 422, ErrConflict 409, ErrInvalidTransition 409, auth 401 or 403. An idempotent replay returns the stored response with `Idempotent-Replay: true`. The operator evaluate endpoint is authenticated by the signed intent, not a participant key.
Consequences: FR-API-01, 03, NFR-09.

## D-13: Scenario YAML and report schemas  (CONFIRMED)
Covers Q28.
Context: FR-SCN-02, 03, 04, FR-BL-05.
Decision: Stage 0 freezes `testdata/scenarios/schema.md` and a Rust DTO. Timeline entries `{at: instant, actor, action, args}` driven against fakeclock. The report is deterministic JSON with a Markdown rendering and no timestamps; the JSON is the golden. Detection point enum `{BeforeFunding, AtReconciliation, AfterDefault, Undetected}`. Data exposed is counts of invoice keys, amounts and identities visible per party.
Consequences: FR-SCN-02, 03, 04.

## D-14: Ports, commands, errors, outbox  (CONFIRMED)
Covers Q29, Q30, Q31.
Context: §7.1, §7.2 (UnitOfWork truncated in the source PDF), NFR-06, 07, 08, §3.4 outbox.
Decision:
- `UnitOfWork::run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError>;` with `Tx` exposing typed repo accessors plus `outbox()` and `idempotency()`. The trait is generic so it is not object-safe; the app takes it as a generic parameter.
- Stage 0 adds `EvidenceRepo`, `ProgramRepo`, `ParticipantRepo`, `AlertLog`, `EventStore`, `IdempotencyStore`.
- Stage 0 defines the command, view and DTO types minimally from the FRs. Error enums per context via thiserror plus `AppError`, each variant with a stable `code()` string.
- `ClosePurchase { reason: Withdrawn | Repurchased | Defaulted }` covers withdraw, buy-back and default; release is driven by PurchaseClosed.
- Events go to the outbox inside the UoW, then are delivered after commit in order. A handler failure leaves the event pending and is retried on the next tick (at-least-once, idempotent handlers). A concurrency conflict retries the use case 3 times then ErrConflict.
Consequences: §7.1, §7.2, NFR-06, §3.4.

## D-15: Toolchain, TLSNotary tag, local certificates  (CONFIRMED)
Covers Q32, Q33, Q34.
Context: NFR-14, NFR-04, FR-ZK-01, 04, scenario 12.
Decision:
- `rust-toolchain.toml` pins stable (not nightly) with `rust-version` in the workspace manifest. The M0 lane picks the highest stable that satisfies the MSRVs of `tlsn`, `alloy` and `aws-nitro-enclaves-nsm-api` and records it. `foundry.toml` pins solc.
- The M6 lane picks the latest tlsn release tag, records it as a PROVISIONAL decision with the MSRV result, and isolates it behind `EvidenceVerifier`. If it does not build on stable, escalate before falling back.
- `make certs` generates a throwaway CA and leaf certs with rcgen into `target/` (git-ignored). Hostnames map to 127.0.0.1 through prover DNS override or SNI config, no /etc/hosts edits. Mock portals use rustls with a per-portal `tls_versions` setting (a TLS-1.3-only server for scenario 12).
Consequences: NFR-14, FR-ZK-01.

## D-16: FR-ZK-06 interactive mode deferred  (CONFIRMED)
Covers Q35.
Context: FR-ZK-06 is a SHOULD and belongs to no milestone.
Decision: Behind cargo feature `interactive-zktls`, off by default, in an optional late lane of Stage 3. Listed in `docs/trace-deferred.yaml`. Not required for the M6 exit.
Consequences: FR-ZK-06; `make trace` (D-19).

## D-17: Base Sepolia handling  (CONFIRMED)
Covers Q36.
Context: FR-ANC-04, §10.1.
Decision: Anvil (docker) is the only automated target. The Base Sepolia deploy script is written and tested against Anvil. The Sepolia broadcast is a manual user step with keys supplied through env, never in the repo. Pinned addresses go into `contracts/deployments/*.json` afterwards. Until then FR-ANC-04 is satisfied by Anvil (chain id 31337) with Base Sepolia (84532) address pending.
Consequences: FR-ANC-04; plan lane L5c is a user-run step.

## D-18: Milestone order versus parallel lanes; commit policy  (CONFIRMED)
Covers Q37, Q45.
Context: §11 "MUST NOT start a milestone until the previous one meets its exit criteria" conflicts with parallel lanes. Tagged commits per milestone need a commit policy.
Decision:
- Milestones merge in order and each exit is checked in order at the stage gate. Lanes from different milestones may be built in parallel inside a stage branch once Stage 0 froze their interfaces. A lane never starts before the lanes it depends on have exited.
- Tags `m0` to `m10` are applied at stage merges (several milestones per stage tag on one commit).
- Lane and stage subagents may commit freely on `stageN/*` worktree branches. Nothing merges to `main` without the user's review.
Consequences: §11 intro amended.

## D-19: Deferred Nitro items and traceability; M9 split  (CONFIRMED)
Covers Q38, Q41.
Context: Real Nitro testing is deferred, but `make trace` needs a test per ID. M9 exit requires "scenario 6 runs with real attestation".
Decision:
- `docs/trace-deferred.yaml` lists each deferred ID with reason and target stage: FR-ENC-01, FR-ENC-02, FR-ENC-03, FR-REC-02 (real-attestation part), FR-ZK-06, scenario 6 with real attestation.
- The test author still writes the test now, gated by cargo feature `nitro` (or `interactive-zktls`). `make trace` counts it covered only if the test exists and the ID is in the deferred file. `make ci` fails if any ignored test is not listed there.
- Simulable logic gets real tests now: attestation document parsing and verification (COSE parse, cert chain to a locally generated test root, PCR comparison, user-data binding) against a locally generated fake Nitro document. This covers FR-REC-02 (verification logic) and FR-ENC-04 now.
- Reproducible PCRs (FR-ENC-01), vsock on real hardware (FR-ENC-02) and the boot-time key (FR-ENC-03) stay deferred. For FR-ENC-02 the archtest dependency rule also covers the "no other I/O" property.
- M9 is split: M9a (LogAnchor, anchor-evm on Anvil, attestation verification on simulated documents) is gated now; M9b (real Nitro) is deferred. The M9 exit text is amended.
Consequences: §10.3, §11 M9, `make trace`.

## D-20: Performance budgets  (CONFIRMED)
Covers Q39.
Context: NFR-11.
Decision: `make bench` measures the NFR-11 numbers. Budgets are asserted at 2x slack and reported exactly. Failure gates the stage owning the component, not `make ci`. The 100 000-purchase benchmark runs in simenclave only.
Consequences: NFR-11.

## D-21: Strategies A to D; baseline goldens  (CONFIRMED)
Covers Q40.
Context: §10.1 says "strategies A to C" but there are four (A to D). Scenario 11 needs baselines built at M10, while M8 requires scenarios 1 to 13 to pass.
Decision: A to D is intended; the text is a typo. Scenario 11's FactorCheck half passes at M8, with an FactorCheck-only golden. M10 adds the A to C columns; the FactorCheck-only expectations must not change.
Consequences: §10.1, scenario 11.

## D-22: Section 12.3 open questions  (CONFIRMED)
Covers Q42.
Decision: (a) Grade B funding: no; the gate stays at program minimum grade (default A), `min_grade` config only. (b) Registration at funding time (MVP default); Verified to Registered happens during the funding flow before Activate. (c) 2-of-3 operators; the enclave is not an operator. (d) Bucketed ratio stays; no exact-figure consent path. (e) We author synthetic cXML and UBL samples in `testdata/` modelled on public OASIS UBL 2.1 and Peppol BIS examples, no downloads or vendor data.
Consequences: §12.3.

## D-23: Observability and quality gates  (CONFIRMED)
Covers Q43.
Context: NFR-12, NFR-15.
Decision: Metric names are frozen in Stage 0 and one test per metric asserts registration and increment. OTel is wired to a noop or stdout exporter in tests. The coverage gate (90% line, cargo llvm-cov) applies to `domain` and `app` only. The `cargo deny` allowed-licence list is written in M0; any exception is a decision.
Consequences: NFR-12, NFR-15.

## D-24: Layout additions  (CONFIRMED)
Covers Q44.
Context: §6.2 lacks a composition-root crate, shared test support, a harness crate, and the CLI main.
Decision: Add `bin/factorcheck` (composition root and CLI main), `crates/testkit` (fixtures, builders, port contract suites, fakes; dev-dependency only), `crates/harness` (scenario runner and baselines). archtest rules gain `testkit` as dev-only. `docs/trust-assumptions.md` gets a stub in M0; `docs/enclave-measurement.md` is written at M9b.
Consequences: §6.2 amended.

## D-31: Project rename: Assay to FactorCheck  (CONFIRMED, user request)
Covers: user request, no question number.
Context: the source PDF names the project Assay. The user renamed it.
Decision: prose name "FactorCheck"; identifiers lowercase `factorcheck`. CLI binary is `factorcheck` (`factorcheck log audit`, `factorcheck enclave verify`, `factorcheck scenario run`, `factorcheck bench run`, `factorcheck prove`). `bin/assay` becomes `bin/factorcheck`. Crate names, where prefixed, use `factorcheck-`. Normative strings change: invoice key preimage prefix `"assay/v1"` becomes `"factorcheck/v1"` (FR-INV-03); leaf signature prefix `"assay/leaf/v1"` becomes `"factorcheck/leaf/v1"` (D-07); HTTP headers `X-Assay-Participant` and `X-Assay-Signature` become `X-FactorCheck-Participant` and `X-FactorCheck-Signature` (D-12); any other `assay/...` domain-separation tag, route or metric prefix becomes `factorcheck/...` or `factorcheck_...`. Strategy D in the baselines is named FactorCheck. The companion document reference stays "Assay: project specification (now FactorCheck)". The repo directory name and the PDF filename are not renamed; the user will be asked separately.
Consequences: the key-derivation vectors and the leaf test vectors are generated with the new strings (D-02, D-07). Stage 0 freezes the new strings. `docs/srs.md` tags each normative string change individually and applies the rename to prose through a single note at the top. Earlier entries in this log were updated in place to the new names (their original Assay strings appear only here).

---

## D-25: Registered purchase with stale evidence  (CONFIRMED)
Context: D-03 leaves a purchase in Registered when evidence is stale at activation (scenario 13), but its registration stays active and blocks the tag for everyone. §5.1 has Rejected only from Offered or Verified.
Decision: no automatic timeout in the MVP. While Registered, the supplier refreshes the evidence and activation is re-run, or the factor withdraws (Registered to Withdrawn, releasing the registration). No new transition is added. The tag-blocking is an accepted risk.
Consequences: added to the §12.2 risk table in `docs/srs.md` as `[AMENDED D-25]`.

## D-26: Peppol status table  (CONFIRMED)
Context: D-05 (Q13) was worded loosely.
Decision: AB, IP, UQ, CA map to Received; RE to Rejected; AP to Approved; PD to Paid. CA stays non-approved. No code maps to Unknown. An unrecognised code is an adapter error (FR-SRC-10).
Consequences: FR-SRC-05; lane L1c.

## D-27: Threshold code lives in a minimal crate  (CONFIRMED)
Context: D-10 has the enclave combine operator shares and finalize tags (FR-REC-04). §6.3 rule 4 forbids `crates/enclave` from depending on adapters, but D-08 put the code in `crates/adapters/voprf-client/src/threshold.rs`.
Decision: the bounded code of D-08 moves to a new minimal crate `crates/voprf-threshold` (dependencies: voprf, curve25519-dalek, sha2), re-exported by `crates/adapters/voprf-client`. The enclave may depend on it. D-08's boundary, acceptance gates and halt rule apply unchanged to that crate.
Consequences: D-08 location is now `crates/voprf-threshold/src/` (replaces `.../voprf-client/src/threshold.rs`). §6.2 layout adds the crate. §6.3 rule 4 allowlists it. The archtest rules allow `enclave` to depend on `voprf-threshold` and on no workspace crate besides `domain` and the vsock transport. FR-REC-04 in lane L3c is unblocked.

## D-28: Canonical serialization  (CONFIRMED)
Context: Q25 left JSON versus CBOR open.
Decision: canonical JSON (sorted keys, UTF-8, integers only, no floats, no insignificant whitespace) for reports, `RunOutput` and result digests. CBOR is used only for attestation documents.
Consequences: D-10's digest rule is canonical JSON, SHA-256, ed25519 signature (FR-REC-10). Stage 0 freezes the canonical form.

## D-29: Supplier alert content  (CONFIRMED)
Context: FR-ALR-02.
Decision: the supplier receives alert type, customer pseudonym and bucketed ratio; no factor identities and no factor purchase IDs. For DuplicateDetected the supplier also receives the tag and the attempt time (no leaf proofs).
Consequences: FR-ALR-02, `Alert` DTO.

## D-30: Duplicate detection lives in the domain  (CONFIRMED, with change)
Context: D-04 needs a component to reject the append. Detection is a business rule (I4), and SRS 7.3 forbids business rules in adapters. The earlier provisional text put it in the `taglog` adapter.
Decision: detection lives in the domain `TagLog` aggregate (`Append` and `ActiveFor`), run by the app inside the per-program serialized append (NFR-06). The `taglog` adapter only stores leaves and serves proofs. The domain returns a registry error carrying the winning leaf index and the tree size at rejection; the app builds the DuplicateDetected event with `now` from the Clock. A replay of a rejected append (same idempotency key, NFR-07) returns the same rejection and writes no leaf. The winning factor receives the attempt time (D-04).
Consequences: the Stage 0 freeze item "`TagLogStore::append` error variant carrying the winning leaf index" (D-04) becomes a domain registry error; `TagLogStore` has no duplicate variant. Lanes L2b and L4a updated in `docs/plan.md`.

---

---

## D-32: Typed config lives in its own crate; defaults not fixed by the SRS; trace schema  (CONFIRMED, user, 2026-12-15)
Context: NFR-13 requires one typed config, but SRS 6.2 has no crate for it. The config must be usable by bin and adapters, and by app (which may not depend on adapters, rule 3). The plan names defaults for most keys but not `concentration_limit`, the rate-limit window, or the config units. S0a owns `docs/trace-deferred.yaml` and `scripts/trace.sh` while S0b owns the `trace-deferred.yaml` schema.
Decision:
- Typed config and loader live in `crates/config` (package `factorcheck-config`, depends on no workspace crate; layer: neither domain nor adapter). YAML format, one file, unknown keys rejected at every level, absent keys default, validation at load.
- Units and defaults: `evidence_freshness_secs` 86400; `remittance_window_business_days` 5; `rate_limit {max_requests 1000, window_secs 3600}`; `anchor {period_secs 600, max_leaves 1000}`; `disclosure_buckets_bp` [500, 2000, 5000] (inclusive upper bounds, D-10); `roll_forward_tolerance` 0; `min_grade` A; `intent_expiry_secs` 600 (validated <= 600 by FR-REG-05); `concentration_limit {per_customer_bp}` default 10000 (non-binding until a program sets it; SRS gives no number); `features {interactive_zktls, nitro, dev_dealer, accept_simulated_enclave}` all false.
- `docs/trace-deferred.yaml` schema until S0b freezes it: `deferred: [{id, reason, target_stage}]`. `make trace` is report-only at Stage 0 (prints MISSING, exits 0); `make trace-strict` fails on any MISSING. Scenario IDs are `S01..S13`; scenario 6 and FR-REC-02 are listed as deferred (real-attestation parts) per plan.
Consequences: NFR-13, FR-REG-05, D-10, D-11. S0b's "config key list" must match these keys. Rule 3 permits app -> config. Resolved by the user: `concentration_limit.per_customer_bp` default is **2500** (25 percent), changed from the earlier 10000; crate placement confirmed. `make trace` stays report-only at Stage 0 and `make trace-strict` fails on any MISSING.
Amendment (user): `concentration_limit.per_customer_bp` default = 2500.

## D-33: Clock adapters expose millisecond methods until the Clock port exists  (CONFIRMED, user, 2026-12-15)
Context: `adapters/clock` (systemclock, fakeclock) is owned by S0a but the `Clock` trait and `Instant` value object are frozen by S0b / L1a in parallel.
Decision: S0a clocks expose inherent `now_millis() -> i64` (UTC ms, SRS 1.4); `FakeClock` clones share one cell (`set_millis`, `advance_millis`, saturating). The `impl Clock` is added when `crates/ports` lands, without changing these methods.
Consequences: no Stage 0 frozen interface changes; S0b must keep `Clock::now(&self) -> Instant` (SRS 7.2).
Ownership: the `impl Clock` for the system and fake clocks is owned by lane L4a (or added earlier if trivial and allowed). Stage 0 (S0b) freezes `Clock::now(&self) -> Instant` in `crates/ports/src/clock.rs`; adapters expose `now_millis` until then.

## D-34: archtest rule set beyond SRS 6.3 text  (CONFIRMED, user, 2026-12-15)
Context: SRS 6.3 rules 1 to 4 are partly source-level or vague ("any networking crate", "allowlist"); D-24, D-27 and NFR-04 add checks.
Decision: archtest identifies layers by workspace-relative directory, checks: domain deps (normal {sha2, thiserror}; dev adds {proptest, testkit}); context modules not using each other (source scan of `crates/domain/src`, rule 1 second sentence and rule 2's static half); app has no adapter dependency of any kind directly, nor transitively over normal edges (tests reach adapters only through testkit); enclave workspace deps only {domain, voprf-threshold} (plus testkit as dev) and no networking crate transitively (vsock allowed); voprf-threshold deps only {voprf, curve25519-dalek, sha2}; testkit dev-only; crypto allowlist (NFR-04); no HashMap/HashSet in domain sources (NFR-02). Adding an allowed crate (for example the HPKE crate of D-10) is a decision that edits the allowlist.
Consequences: NFR-02, NFR-04, D-24, D-27.
Amendment: the crypto denylist described above is replaced by the allowlist in D-41.

## D-35: Toolchain and MSRV: stable 1.90.0, rust-version 1.90  (CONFIRMED, user, 2026-12-15)
Context: NFR-14 and D-15 ask the M0 lane to pin the highest stable Rust that satisfies the MSRVs of `tlsn`, `alloy` and `aws-nitro-enclaves-nsm-api`. None of those crates is a dependency yet, so their MSRVs cannot be checked at M0. The machine default is nightly, which is never used. `cargo-deny` 0.22.3 needs rustc 1.95, so `cargo-deny` 0.21.0 (supports 1.89) is the pinned CI version.
Decision: `rust-toolchain.toml` pins channel `1.90.0` (the installed stable) with components rustfmt, clippy and llvm-tools-preview; no extra targets (Linux x86_64 only). `[workspace.package] rust-version = "1.90"`, inherited by every member through `rust-version.workspace = true`. MSRV equals the pinned channel until the M6 lane records the tlsn MSRV result (D-15), which may raise the pin.
Consequences: NFR-14, NFR-15, D-15. Confirmed by the user: toolchain 1.90.0, MSRV 1.90. A later lane whose dependency needs a newer stable raises it through a new decision.

[AMENDED D-52] The pin is now stable `1.95.0` and `rust-version = "1.95"` (see D-52); the 1.90 values above are superseded.

## D-36: Invoice key preimage follows the SRS literally  (CONFIRMED, user, 2026-12-15)
Context: FR-INV-03 defines the key; the planner left byte layout open.
Decision: `InvoiceKey = SHA-256("factorcheck/v1" || customer_id || 0x1f || norm(po) || 0x1f || norm(ref))` with `customer_id` as the kind byte ('E' or 'D') plus 9 ASCII digits (D-02), `norm(po)` and `norm(ref)` the normalised UTF-8 bytes, and 0x1f the separator. No length prefixes. Control characters below 0x20 are rejected in PO numbers and references (D-48), so the separator cannot occur inside a component.
Consequences: FR-INV-03 `[AMENDED D-36]`; `docs/wire/invoice-key.md`; vectors lane produces the digests.

## D-37: Leaf encoding byte order and type codes  (CONFIRMED, user, 2026-12-15)
Decision: `key_epoch` and `ref_index` are big-endian. Leaf type byte 0x01 = register, 0x02 = release.
Consequences: FR-REG-07 `[AMENDED D-37]`; `docs/wire/leaf.md`; vectors lane.

## D-38: S0a gate behaviour on empty projects and YAML parser choice  (CONFIRMED, user, 2026-12-15)
Context: with no code yet, `cargo llvm-cov` exits 1 ("no coverage data found") for empty `domain` and `app`, and `forge test` exits 1 when the Foundry project has no tests. `serde_yaml` pulls in `unsafe-libyaml`, which fails `cargo deny` (RUSTSEC-2024-0449, unmaintained).
Decision: `make ci` makes both empty cases explicit: the coverage step prints that domain and app hold no code and passes only while their sources contain nothing but comments and blank lines, and applies the 90 percent line threshold otherwise; the forge step prints that `contracts/test` has no `*.t.sol` and passes only while none exists. `crates/config` parses YAML with `serde-saphyr` (safe Rust) instead of `serde_yaml`. `make bench` and `make certs` exit 1 with a message until their owning lanes (L6c, L3a) implement them; `make anvil` runs the `romangzz/anvil` image on 127.0.0.1:8545.
Consequences: NFR-15, D-23, D-32. No cargo-deny exception was added.
Resolved: `make ci` keeps `cargo clippy --workspace --all-targets -- -D warnings`; the test author fixed the lints in a `red-fix:` commit. A later S0a fix removed the SIGPIPE/pipefail false skip in the coverage gate no-code check (`fix(s0a): coverage gate no-code check without SIGPIPE`), so `make ci` now really runs coverage.

## D-39: Coverage gate is per lane until Stage 4  (CONFIRMED, user, 2026-12-15)
Context: NFR-15 asks for at least 90 percent line coverage on domain and app, but interfaces freeze with `todo!()` bodies and lanes land in parallel, so a whole-crate figure is meaningless until all lanes merge.
Decision: until the Stage 4 gate, a lane's exit gate requires at least 90 percent line coverage on the files that lane implemented (read from the `cargo llvm-cov --json` report). From the Stage 4 gate on, whole-crate at least 90 percent on `domain` and `app`. No coverage exclusions and no lint suppressions at any stage.
Consequences: NFR-15; `docs/plan.md` lane gates. `make ci` at Stage 0 fails the whole-crate coverage step while `todo!()` bodies exist; that is expected and is not a lane failure.

Clarification (orchestrator, 2026-12-15, pending user review): in `lanes` mode the 90% threshold applies to the aggregate over all listed files (sum covered × 100 ≥ 90 × sum total), matching whole-crate measurement; per-file figures are printed; a listed file missing from disk or from the report always fails. Mechanism: `scripts/coverage-scope.sh` and `docs/coverage-scope.yaml` (S0a, 2108dfa).

## D-40: `regex` is allowed in the domain  (CONFIRMED, user, 2026-12-15)
Decision: the `regex` crate (pinned, `default-features = false`, features limited to what `regex_replace` needs) is allowed in `crates/domain` for the normalization profile `regex_replace` op (D-02). The vectors lane adds regex cases to `testdata/vectors/`.
Consequences: SRS 6.1 `[AMENDED D-40]`; archtest allowlist (S0a lane). Resolves old D-S0b-2.

## D-41: Crypto crate allowlist replaces the denylist  (CONFIRMED, user, 2026-12-15)
Decision: the crypto rule is an allowlist. Allowed: the NFR-04 crates; `hmac` in the domain (customer pseudonym HMAC, replacing the hand-rolled HMAC of old D-S0b-5); `alloy`, `k256`, `sha3` in adapters (D-09 anchors); and exactly one HPKE crate, to be PROPOSED by lane L3c (candidates `hpke` or `hpke-rs` with a libcrux or RustCrypto backend, audit status checked) and confirmed by the user before any use. Everything else crypto-related stays denied.
Consequences: NFR-04 `[AMENDED D-41]`; archtest (S0a lane); `docs/plan.md` L3c. Resolves old D-S0b-5 and the crypto part of D-S0b-20.

CONFIRMED (user, 2026-12-15, lane s3-l3chpke): the HPKE crate is `hpke` (rozbb/rust-hpke), suite X25519 / HKDF-SHA256 / ChaCha20-Poly1305, allowed in `crates/enclave` only (no adapter allowance; participant-side opening uses the enclave crate's `HpkeOpener`). `x25519-dalek`, `chacha20poly1305` and `hkdf` are accepted only when reached through the `hpke` edge.

## D-42: A `Signer` port signs leaves and intents  (CONFIRMED, user, 2026-12-15)
Context: ed25519 signatures on register and release leaves (FR-REG-07) need the factor's per-program pseudonym key. Pre-signing is impossible because a release references the leaf index of the registration, which is unknown in advance.
Decision: a `Signer` driven port on the factor's node signs register and release leaves (and registration intents) with the factor's per-program pseudonym key. The adapter holds the key in a zeroize-on-drop type. Per-program pseudonym keys are separate from participant keys (see D-49.17).
Consequences: `crates/ports/src/signer.rs`; ClosePurchase and system-driven settlement obtain the release leaf signature through the port.

## D-43: The enclave is its own principal; per-run quota  (CONFIRMED, user, 2026-12-15)
Decision: the enclave signs intents with its attested key, bound to a run ID. Operators verify the attestation document (a simulated key in sim mode) before evaluating. The per-run quota is the number of invoices declared for the run, replacing the per-factor hourly limit for these intents.
Consequences: FR-REC-04, FR-REG-05, FR-REG-06 `[AMENDED D-43]`; `OpenEnclaveIntent` command and `AttestationVerifier` port.

## D-44: `crates/enclave` may use verification-only TLSNotary and ed25519 crates  (CONFIRMED, user, 2026-12-15)
Decision: `crates/enclave` may depend on verification-only `tlsn-core` and `ed25519-dalek` (FR-REC-03). The networking ban stays, except the vsock transport (`vsock`, `tokio-vsock`), which the enclave allowlist includes per SRS 6.3 rule 4. If `tlsn-core` pulls networking crates, the lane halts for the user.
Consequences: SRS 6.3 rule 4 `[AMENDED D-44]`; archtest (S0a lane).

## D-45: Per-recipient HPKE sealing happens inside the enclave  (CONFIRMED, user, 2026-12-15)
Decision: `compute()` seals each recipient's output to that recipient's key with HPKE inside the enclave. The host only relays ciphertext (I7, NFR-05). In-enclave evaluation verifies presentations and signed messages itself (no `verified_grade` flag trusted from the host).
Consequences: FR-REC-06 `[AMENDED D-45]`; `SignedRunOutput` entries carry sealed bodies; `evaluate()` takes presentations.

## D-46: serde (derive only) is allowed in domain, ports and app  (CONFIRMED, user, 2026-12-15)
Decision: `serde` with derive is allowed in `domain`, `ports` and `app`. Canonical JSON keeps its own small serializer (D-28). Value objects validate on deserialization (deserialize through the constructor, `try_from`).
Consequences: SRS 6.1 `[AMENDED D-46]`; archtest (S0a lane). Replaces old D-S0b-3.

## D-47: Sources declare whether they report payment  (CONFIRMED, user, 2026-12-15)
Decision: each source declares `paid_status_reported`. A source that does not reliably report Paid (cXML per FR-SRC-04) yields `Unknown` where it would otherwise yield `NotPaid`. The scenario schema gains `paid_status_reported`. This amends D-11 and enables golden scenario 9.
Consequences: I9, FR-REC-07, FR-SRC-04 `[AMENDED D-47]`; `testdata/scenarios/scenario.schema.json`.

## D-48: Normalization is ASCII-only  (CONFIRMED, user, 2026-12-15)
Decision: `trim` and `uppercase` are ASCII only (other bytes unchanged). Control characters below 0x20 in references and PO numbers are rejected (`shared.invalid_reference`). Replaces old D-S0b-16.
Consequences: FR-INV-02, FR-INV-03 `[AMENDED D-48]`; `docs/wire/normalization-profile.md`.

## D-49: S0b interface-freeze decisions  (CONFIRMED, user, 2026-12-15)
Each sub-item is confirmed as written by the user. The mapping column in the title gives the former lane-local id (D-S0b-N).

### D-49.1: Error code format; AppError lives in ports  (was D-S0b-1)
Context: D-14 asks for a stable `code()` per variant; `UnitOfWork::run` (ports) returns `AppError` while app depends on ports.
Decision: codes are `<context>.<snake_case_variant>` (`shared`, `receivables`, `evidence`, `financing`, `registry`, `reconciliation`, `program`, `participants`, `port`, `source`, `verify`, `app`); wrapped errors keep the inner code. `AppError`, `PortError`, `SourceError`, `VerifyError` are in `crates/ports/src/error.rs`; `crates/app` re-exports `AppError`. Context errors are in each context's `mod.rs`.
Consequences: `docs/api.md` section 6 table; D-12.

### D-49.2: Deterministic identifiers  (was D-S0b-4)
Context: NFR-02 and NFR-07 forbid random IDs in outcomes; IDs must be reproducible from commands.
Decision: all IDs are opaque fixed-size bytes; the application derives them as the first N bytes of `SHA-256("factorcheck/id/v1" || kind || 0x00 || inputs)` (table in `docs/wire/encoding.md`). `ParticipantId` derives from the signing key, which makes `POST /v1/participants` self-authenticating. `EventId` derives in `Event::new` from aggregate, sequence and payload name.
Consequences: `crates/domain/src/shared/ids.rs`, `events/mod.rs`, L4a.

### D-49.3: TagLog two-phase append; two extra TagLogStore methods  (was D-S0b-6)
Context: D-30 puts duplicate detection in the domain; the adapter owns the tree.
Decision: `TagLog::check_append` (pure) then `TagLogStore::append` then `TagLog::record_appended`; the aggregate is rebuilt with `TagLog::replay` from stored leaves. `TagLogStore` gains `head()` and `root_at(size)` beyond SRS 7.2 so the app can detect drift and verify proofs against a known root.

### D-49.4: Pseudonym secret travels in the supplier's sealed input  (was D-S0b-7)
Decision: `SupplierInput.pseudonym_secret` (32 bytes) lets the enclave derive `CustomerPseudonym`s (D-01). Alternative: a per-program secret provisioned to the enclave at setup.

### D-49.5: `invoice_key_ref` in the factor-book export is the hex `InvoiceKey`  (was D-S0b-8)
Context: D-05 names the column without its content.

### D-49.6: Anchor signatures ordered by ascending signer address  (was D-S0b-9)
Decision: `publish` requires `signatures[]` ordered by strictly ascending recovered address, rejecting duplicates cheaply (error `SignersNotAscending`); 65-byte `r||s||v`, low-s.

### D-49.7: `SignedRunOutput` is a bundle of per-recipient signed outputs  (was D-S0b-10)
Context: SRS 7.2 `compute` returns one `SignedRunOutput`, but I7 and FR-REC-06 give each party only its own section.
Decision: `SignedRunOutput{run_id, signer, simulated, outputs: Vec<SignedRecipientOutput>}`; each entry is a `RunOutput` for one recipient with its own digest and signature. The trait signature is unchanged.

### D-49.8: Driving ports carry the actor; extra methods for FR-API-01  (was D-S0b-11)
Decision: every command has `actor: ParticipantId` (authenticated by the transport, NFR-09); read methods `verify` and `status` take `as_party`. Added methods: `RegistryService::{inclusion, consistency, latest_anchor}`, `ReconciliationService::{attestation, submit_input, consent, alerts}`; added command `SubmitSealedInput`. SRS 7.1 methods and result types are otherwise literal.

### D-49.9: The factor client signs registration intents  (was D-S0b-12)
Context: ed25519 is outside the allowed dependencies of app; operators verify intents.
Decision: `OpenRegistrationIntent` carries `expiry`, `nonce` and the factor's signature; the use case validates ownership, purchase state and expiry bound, records the intent for quota accounting and returns the `IntentToken`. Likewise `Register` carries a signed `Leaf`; leaf signature verification is done by the taglog or CLI audit adapters and verifiers, not by the domain.

### D-49.10: JSON value encodings  (was D-S0b-13)
Decision: Money is `{"currency","minor"}` with `minor` a decimal string (i128); dates `YYYY-MM-DD`; instants integer milliseconds; bytes lowercase hex; optional members omitted, no `null` (`docs/wire/encoding.md`).

### D-49.11: Intent nonce and repeat semantics  (was D-S0b-14)
Decision: an operator remembers (factor, nonce) until expiry; a repeat with the same blinded element returns the same evaluation and counts once; a different blinded element is `port.intent_rejected`.

### D-49.12: Attestation user data and simulated document format  (was D-S0b-15)
Decision: Nitro `user_data = "factorcheck/attestation/v1" || hpke_public_key || signing_public_key`; simulated document is a canonical-JSON self-signed object (`docs/wire/sealed-input.md`).

### D-49.13: Notary configuration is outside the adapter YAML  (was D-S0b-17)
Decision: SRS 7.4's YAML has no notary key or endpoint; they are process configuration of the `zktls` adapter.

### D-49.14: HTTP statuses beyond D-12  (was D-S0b-18)
Decision: D-12 fixes only some statuses; the rest of the table in `docs/api.md` section 6 is proposed (for example validation 400, rate limit 429, unavailable 503).

### D-49.15: Optional `id` and `expect` on timeline entries; scenario fraud kinds  (was D-S0b-19)
Context: D-13 freezes `{at, actor, action, args}`.
Decision: two optional members, `id` (handle for later entries) and `expect` (`ok` or an error code), plus the `supplier_behavior` kinds and action list in `testdata/scenarios/schema.md`.

### D-49.16: Program scoping of ports  (new, replaces nothing)
Decision: every registry port method takes a `ProgramId`: `Anchor::latest(program)`, `RegistryService::audit(program, at)`, and `TagLogStore` methods take `program` as their first parameter (one store instance serves all programs; the adapter keeps one tree per program).

### D-49.17: Program pseudonym keys are separate from participant keys  (new)
Decision: a factor's per-program pseudonym key (FR-REG-07 "program pseudonym key") is a distinct `FactorPseudonym` identity, derived per (participant, program) and signed through the `Signer` port (D-42); participant keys authenticate API requests only. Derivation row in `docs/wire/encoding.md`.

### D-49.18: Normalization-profile YAML loader lives in an adapter  (new)
Decision: the loader is the new adapter crate `crates/adapters/normalization-yaml`, which parses YAML and calls the domain `NormalizationProfile::new` constructor so that invalid profiles fail at load (FR-INV-02).

### D-49.19: SRS 7.4 `status_map` values stay PascalCase  (new)
Decision: the adapter YAML `status_map` uses the PascalCase status names of SRS 7.4 (the earlier snake_case deviation is dropped). Wire enum text elsewhere stays snake_case.

### D-49.20: Evidence lookups are read-only  (new)
Decision: `GET /v1/evidence/<built-in function id>` uses a read-only `evidence(id, as_party)` method and not `verify`, which has side effects (records verification).

### D-49.21: Receivable totals travel with the facts  (new)
Decision: I10 ingestion carries opening and closing receivables in the factor book (`FactorBookSummary`), and `InvoiceSnapshot` carries `paid_date`.


---

## Superseded lane-local decisions

| Old id | Outcome |
| --- | --- |
| D-S0b-1, 4, 6 to 15, 17, 18, 19 | confirmed, now D-49.1 to D-49.15 (see D-49) |
| D-S0b-2 (regex in domain) | resolved by D-40 |
| D-S0b-3 (no serde) | superseded by D-46 |
| D-S0b-5 (hand-rolled HMAC, Tag Debug) | HMAC superseded by D-41 (`hmac` crate); Tag Debug is now a real data-only impl (first 4 bytes hex) |
| D-S0b-16 (Unicode normalization) | superseded by D-48 |
| D-S0b-20 (HPKE denylist) | resolved by D-41, D-44, D-45 |
| D-S0b-21 (numbering note) | resolved by this renumbering |


## Lane s1-l1a provisional decisions (PROVISIONAL, test author)

### D-s1-l1a-1: `FreshnessLimit::from_secs(0)` is invalid  (PROVISIONAL)
Context: SRS 3.3 and I2 leave the valid range of `FreshnessLimit` open; the constructor returns `Result`.
Decision: zero seconds is `DomainError::InvalidValue` (a zero limit makes every fact instantly stale); every positive `u64` is valid. Tests: `srs_3_3_freshness_limit_positive_seconds_valid_zero_invalid`.

### D-s1-l1a-2: Normalization YAML loader API  (PROVISIONAL)
Context: D-49.18 names the adapter but Stage 0 froze no function names.
Decision: `parse_profile(&str)`, `load_profile(&Path)` and `load_dir(&Path)` in `factorcheck_normalization_yaml`, each returning `Result<_, ReceivablesError>`; an unknown `op` is `UnknownTransform`, every other schema violation is `InvalidProfile`; `load_profile` enforces `<slug>@<version>.yaml` with slug `[a-z0-9-]+` and the version equal to the file's `version`; `load_dir` reads `*.yaml` in file-name order and stops at the first invalid file. `config/normalization/` must hold at least one valid profile.

### D-s1-l1a-3: Where L1a tests live  (PROVISIONAL)
Context: domain dev-dependencies are limited to `proptest` (NFR-04), so JSON tests and the vector file need other tools.
Decision: domain integration tests (`crates/domain/tests`) use only std, `proptest`, and the domain's own normal dependencies (`sha2`, `hmac`, `serde`'s value deserializers); the vector file is read with a small JSON reader inside the test. JSON wire-form tests live in `crates/testkit/tests/srs_3_3_wire_json.rs` (testkit gains `factorcheck-domain` and dev-dependency `serde_json`). Value-object tests without an FR ID use the prefixes `srs_3_3_`, `srs_1_4_`, `srs_3_4_`.

## Lane s1-l1a provisional decisions (PROVISIONAL, implementer)

### D-s1-l1a-4: `regex` crate Unicode feature turned off  (PROVISIONAL)
Context: D-40 asks for `default-features = false`; D-48 makes normalization ASCII-only.
Decision: the `regex` dependency of the domain uses only the `std` feature (the `unicode` feature is removed). Profile patterns therefore cannot use `\d`, `\w`, `\s`, `\b` or `(?i)`; write `[0-9]`, `[A-Za-z0-9_]`, explicit classes instead. Every pattern in the S0c vectors and tests uses explicit classes. Classes such as `[^a-z]` still compile in Unicode mode without the feature.

### D-s1-l1a-5: Event ID preimage layout  (PROVISIONAL)
Context: SRS 3.4 and D-49.2 say the ID is the first 16 bytes of `SHA-256(EVENT_ID_DOMAIN || aggregate || sequence || payload kind)` without fixing bytes.
Decision: preimage = `EVENT_ID_DOMAIN` ASCII bytes, then a one-byte aggregate variant tag, then the aggregate's identifier bytes, then `sequence` as 8 bytes big-endian, then `payload.name()` as ASCII bytes. Tags: `0x01` Invoice (program 32 bytes, then key 32 bytes), `0x02` Evidence (16), `0x03` Purchase (16), `0x04` TagLog (program, 32), `0x05` Run (16), `0x06` Program (32). `occurred_at` is not an input. The tag keeps `TagLog(p)` and `Program(p)` distinct.

### D-s1-l1a-6: Supported date range and `trim` set  (PROVISIONAL)
Decision: `Date` supports 0001-01-01 to 9999-12-31 (days -719 162 to 2 932 896); `from_days`, `from_ymd` and `Instant::date` outside it return `InvalidDate`. `trim` removes ASCII space, tab, CR, LF and FF (the set in `docs/wire/normalization-profile.md`); control characters cannot occur in raw input, so in practice only space matters.

### D-s1-l1b-1: Invoice fact comparison basis  (PROVISIONAL)
Context: D-02 compares a fact's grade and `captured_at` to "the stored" ones without saying which.
Decision: a fact is compared with the invoice's snapshot grade (highest stored) and snapshot `captured_at` (newest stored). Lower grade: ignored. Equal grade: applies only if strictly newer. Higher grade: applies even if older. Ignored facts return `Ok(vec![])` and change nothing (evidence list, version, snapshot). Checks run in this order: ignore rule, then Rejected-terminal (`InvoiceRejected`), then regression. `apply_customer_fact` does not bump `version` (the repository bumps it on save, NFR-06).
Consequences: tests in `crates/domain/tests/fr_inv_01_invoice_aggregate.rs`, `fr_inv_06_status_order.rs`.

### D-s1-l1b-2: Credit fact and Credited status  (PROVISIONAL)
Context: FR-INV-05 and D-02 do not say whether a `Credit` fact changes status.
Decision: a `CustomerFact::Credit` adds to `credited`, records its evidence, raises `CustomerFactRecorded` with the unchanged status, and is never a regression. Status `Credited` arrives only via a `Status` fact. A Rejected invoice refuses a credit with `InvoiceRejected`.
Consequences: `fr_inv_05_credit_note.rs`.

### D-s1-l1b-3: Amounts, ApprovedUnpaid and evidence state edge cases  (PROVISIONAL)
Decision: an `Amounts` fact with `None` leaves the known value. `approved_unpaid` is `approved - paid - credited` floored at zero, and zero when no approved amount is known; `at` does not change the result. A `Status` fact with `paid: Some` replaces the cumulative paid and `paid_date: Some` replaces the paid date. Evidence: `mark_stale` is `InvalidTransition` unless the record is Verified and strictly older than the limit (age equal to the limit is fresh); `state_at` leaves Pending, Rejected and stored Stale unchanged. `EvidenceRef::is_fresh` is true for a capture time in the future.
Consequences: `fr_inv_01_invoice_aggregate.rs`, `fr_src_01_evidence_record.rs`.
### D-s1-l1c-1: cXML and UBL adapter construction and mapping  (PROVISIONAL, lane L1c)
Context: the frozen `SourceAdapter` port fixes `fetch` and `paid_status_reported` only; constructors, input shape and the PO source for status facts are open.
Decision: `CxmlAdapter::new(CxmlConfig, Vec<Vec<u8>>)` and `UblAdapter::new(UblConfig, Vec<Vec<u8>>)` with `Config { source_id, customer, captured_at }` (no clock reads; customer comes from config, not from the documents). `fetch` parses the given documents in order; `FetchScope.references` filters by raw invoice ref, `FetchScope.customer` that differs from config yields no records, `since` is ignored. Evidence draft: `CustomerNetwork`, `Unverified` (grade stays with the domain, FR-SRC-02), `proof_ref` = SHA-256 of `raw`, `raw` = the whole document. `paid_status_reported`: false for cXML (D-47), true for UBL.
Consequences: tests in `crates/adapters/src-cxml/tests` and `src-ubl/tests`.

### D-s1-l1c-2: Status facts take their PO number from the invoice documents of the same batch  (PROVISIONAL, lane L1c)
Context: `StatusFact.po_no` is mandatory but cXML StatusUpdateRequest and Peppol ApplicationResponse carry no PO number.
Decision: the adapter joins the PO by exact raw invoice id against Invoice documents (InvoiceDetailRequest or UBL Invoice) in the same fetch. No matching invoice: `RejectedField{po_no}`. Same id with different POs: `AmbiguousField{po_no}`. No guessing (FR-SRC-10).
Consequences: callers pass invoice and status documents together.

### D-s1-l1c-3: cXML and UBL field paths and error mapping  (PROVISIONAL, lane L1c)
Decision: cXML invoice ref = `InvoiceDetailRequestHeader@invoiceID`, PO = `InvoiceDetailOrderInfo/OrderReference@orderID`, original amount = `InvoiceDetailSummary/GrossAmount/Money`, invoice date = date part of `@invoiceDate` (no timezone conversion), due date none; status = `InvoiceStatus@type` in {approved, paid, rejected} (other values `UnmappedStatus`), ref = `InvoiceStatus/InvoiceIDInfo@invoiceID`, paid amount = `PartialAmount/Money`, paid date = `PaymentInformation@paymentDate`. UBL invoice: `cbc:ID`, `cac:OrderReference/cbc:ID`, `cac:LegalMonetaryTotal/cbc:PayableAmount`, `cbc:IssueDate`, `cbc:DueDate`; credit note: credited ref = `cac:BillingReference/cac:InvoiceDocumentReference/cbc:ID`, amount = PayableAmount, date = IssueDate; ApplicationResponse: `cac:DocumentResponse/cac:Response/cbc:ResponseCode` (exact match, case sensitive) and `cac:DocumentReference/cbc:ID`; PD gives no paid amount or date. Missing element or wrong root or non-UBL namespace: `Malformed`; more than one candidate: `AmbiguousField`; non-USD currency, bad date or amount text: `RejectedField`; more than 2 decimals: `TooManyDecimals`; field names are the fact field names (`customer_invoice_ref`, `po_no`, `original_amount`, `amount`, `invoice_date`, `due_date`, `credit_date`, `paid_amount`, `paid_date`, `currency`, `response_code`). A DOCTYPE with an external SYSTEM id is accepted and never fetched; an internal subset with ENTITY declarations is `Malformed`.

### D-s1-l1c-4: Implementation choices of the cXML and UBL adapters  (PROVISIONAL, lane L1c)
Element text is used exactly as written (amounts, dates, ids and response codes are not trimmed), so a code of `" AP"` is `UnknownPeppolCode` and a padded amount is `RejectedField`. cXML payment fields (`PartialAmount`, `PaymentInformation@paymentDate`) are read only for `type="paid"`. A `PaymentInformation` without `paymentDate`, or a `Money` without its currency attribute, is `Malformed`. A `Request` that is empty or holds an element other than `InvoiceDetailRequest` or `StatusUpdateRequest` is `Malformed`. XML nesting deeper than 64 levels is `Malformed`. A PO conflict between invoice documents is reported only when a status or credit joins on that invoice id. The small XML tree and field parsers are duplicated in both adapter crates (`xml.rs`, `fields.rs`) because a shared crate lies outside the lane's owned paths; the two copies differ only in namespace matching and the amount attribute name (`currency` for cXML, `currencyID` for UBL).


### D-s1-l1d-1: Mock bank export format  (PROVISIONAL)
Context: FR-SRC-08 asks for bank inflow and outflow records; no export format is specified anywhere.
Decision: CSV with banner `# factorcheck-bank schema_version=1` and columns `date, amount_minor, direction (in|out), counterparty_hash (SHA-256 hex), reference`, defined in `docs/wire/bank.md`. The mock bank (later lane) produces it. Consequences: FR-SRC-08; lane L1d.

### D-s1-l1d-2: Evidence shape and paid_status_reported for bank and factor-book  (PROVISIONAL)
Decision: records from both adapters carry source type `Bank` or `FactorBook`, method `Unverified` (neither is a signed or notarized message; grade C by D-05), `captured_at` as given to the adapter, `proof_ref` = SHA-256 of `raw` (FR-ZK-05), `raw` = the exact data line (CSV) or the compact JSON of the row object (JSON). `paid_status_reported()` is false for both (they report no invoice status, so `NotPaid` becomes `Unknown`, D-47). Consequences: FR-SRC-01, FR-SRC-02, D-47.

### D-s1-l1d-3: Adapter construction and scope  (PROVISIONAL)
Decision: adapters are constructed from the export bytes (`BankAdapter::new(source_id, captured_at, bytes)`, `FactorBookAdapter::from_csv` / `from_json`) and `fetch` ignores `FetchScope` filters (customer, references, since): a file export has no such axes. Free `parse_*` functions expose the same parsing. Consequences: lane L1d.

### D-s1-l1d-4: Factor-book adapter API  (PROVISIONAL)
Decision: `parse_factor_book_csv`, `parse_receivables_csv`, `parse_factor_book_json` (rows, then receivables) return `Vec<SourceRecord>`; facts are `FactorBookRow` and `Receivables` (D-49.21). In JSON an absent receipt is omitted (null is malformed, `docs/wire/encoding.md`). Consequences: FR-SRC-09; lane L1d.

### D-s1-l1d-5: Error mapping for FR-SRC-10  (PROVISIONAL)
Decision: structural problems and unparsable values are `Malformed`; version != 1 is `UnsupportedSchemaVersion`; an unknown column or key, a negative amount, a half-filled receipt (the empty field is named), a period ending before it starts, and a bank direction other than in/out are `RejectedField` with the schema field name only. One bad row fails the whole export. No business rule is applied. Consequences: FR-SRC-10; lane L1d.

## D-s2-l2a-1: Funding-gate evidence rule  (PROVISIONAL)
Context: I2 and FR-FIN-04 say "evidence of grade >= minimum captured within the freshness limit" but `ActivationInputs` carries a list of `EvidenceRef`.
Decision: the gate needs at least one item in the supplied list that is both at or above the minimum grade and fresh (`EvidenceRef::is_fresh`, age <= limit inclusive). No item at or above the minimum grade: `GradeBelowMinimum`. Items at or above the minimum exist but none is fresh: `StaleEvidence`. An empty list is refused. `check_offer` applies the same grade rule to its evidence slice and does not check staleness (no stored reject reason maps to `StaleEvidence`).
Consequences: tests `fr_fin_03_*`, `fr_fin_04_*`, `i2_i3_funding_gate_*`.

## D-s2-l2a-2: Concentration ratio rounding  (PROVISIONAL)
Context: FR-FIN-06 and D-06 give ratio = customer outstanding / factor total in bp, without rounding; D-01 says "favor detection".
Decision: ratio_bp = ceil(customer * 10000 / total) with checked i128; `ConcentrationExceeded` when ratio_bp > `concentration_limit` (equal passes). Checked at activation after I2 and I3.
Consequences: `fr_fin_06_*`.

## D-s2-l2a-3: Order of offer-time checks and activation errors  (PROVISIONAL)
Decision: `check_offer` order is AmountMismatch (unknown approved counts as mismatch), IneligibleStatus, GradeBelowMinimum, AdvanceExceedsRate. At activation: I2 (amount, status, grade, staleness), then I3 (`RegistrationMismatch` when the receipt tag or leaf differs from the stored ones), then concentration. Every failing activation leaves the purchase Registered and unchanged.
Consequences: `fr_fin_03_*`, `fr_fin_04_i2_is_enforced_before_i3`.

## D-s2-l2a-4: ProgramTerms::new validation  (PROVISIONAL)
Decision: empty eligible set, duplicate statuses and a zero remittance window fail with `DomainError::InvalidValue`; eligible statuses are stored in `InvoiceStatus` declaration order.
Consequences: `srs_1_3_program_terms_*`.

## D-s2-l2a-5: Program aggregate rules  (PROVISIONAL)
Decision: `create` adds the supplier as first member (no pseudonym); a Factor needs both pseudonym and pseudonym key, other roles neither; re-adding a participant is `DuplicateMember`; failed calls change nothing; `pin_profile` records or replaces the version per customer; mutators do not bump `version` (the store does, NFR-06).
Consequences: `srs_3_2_program_*`, `fr_inv_02_program_*`.

## D-s2-l2a-6: Purchase transition table and settlement details  (PROVISIONAL)
Decision: allowed edges are exactly: mark_verified from Offered; reject from Offered or Verified; mark_registered from Verified; activate from Registered; record_receipt and try_settle from Active; close(Withdrawn) from Registered; close(Repurchased|Defaulted) from Active. Anything else is `InvalidTransition` and changes nothing. `mark_verified` and `mark_registered` raise no event of their own (RegistrationAppended is the registry's). Attributable = `paid.prorate(face, approved, Up)`; Settled needs status Paid and sum(receipts) >= attributable, else `NotSettleable`. `Purchase::advance()` is the requested advance; the FR-FIN-05 limit is enforced by `check_offer`.
Consequences: `srs_5_1_d03_transition_matrix_*`, `fr_fin_07_*`, `fr_fin_08_*`.
## D-s2-l2b-1: taglog adapter shape  (PROVISIONAL)
Context: the frozen `TagLogStore` port fixes the trait but not the adapter types; FR-REG-08 and the plan need an in-memory and a file-backed store behind one contract suite.
Decision: `crates/adapters/taglog` exports `MemTagLog::new()` and `FileTagLog::open(&Path) -> Result<FileTagLog, PortError>` (creates the directory; one append-only file per program; `Sync`; one instance serves every program, D-49.16). Normal dependencies are `factorcheck-domain` and `factorcheck-ports`; dev-dependencies `ed25519-dalek` and `sha2` (approved crypto, D-41). The test author committed a `todo!()` scaffold of these types in `src/lib.rs` so the contract tests compile.
Consequences: contract tests `crates/adapters/taglog/tests/fr_reg_08_taglog_contract.rs`; leaf signature verification with ed25519-dalek lives in the adapter test crate (domain has no ed25519, D-42).

## D-s2-l2b-2: TagLogStore and verifier error contract  (PROVISIONAL)
Context: the port doc names `PortError::InvalidArgument` "for example a size beyond the log" but leaves the edge cases open.
Decision: unknown program: head `(0, SHA-256(""))`. `InvalidArgument` for: inclusion with index >= size, size beyond the head or size 0; consistency with old 0, old > new or new beyond the head; `leaves(from, to)` with from > to or to > size; `root_at` beyond the head. `root_at(0)` is the empty root. A file with a partial trailing leaf fails `open` with `PortError::Integrity`. The domain verifiers (`verify_inclusion`, `verify_consistency`) return `RegistryError::InvalidProof` for every failure including old_size 0 and old > new. `Leaf::from_wire_bytes`: `DomainError::InvalidLength` for a length other than 109, `DomainError::InvalidValue` for a type byte other than 0x01 or 0x02. `audit` reports duplicate active tags (ascending, once each) as findings, and returns `UnknownRegistration` for a release of a missing or non-register leaf. `TagLog::replay` maps a duplicate active register to `UniquenessViolated`. `EpochMismatch` is not tested: the frozen aggregate has no current-epoch state.
Consequences: tests in `crates/domain/tests/fr_reg_*`, `i4_*`, `i6_*` and the adapter contract suite encode these rulings.

## D-s2-l2b-3: record_appended mismatch error and release check order  (PROVISIONAL)
Decision: `TagLog::record_appended` with an index or size that does not follow the aggregate's current size returns `RegistryError::Domain(DomainError::InvalidValue)` (the store drifted from the aggregate; the caller must `replay`). `check_append` for a release checks, in order: `UnknownRegistration`, `ReleaseTagMismatch`, `AlreadyReleased`. Rationale: FR-REG-04 and D-49 name these errors but no precedence; existence of the target is the precondition for the other two checks, and a tag mismatch is a stronger caller error than a repeat release.
### D-s2-l2c-1: voprf crate version, features and the DLEQ boundary  (PROVISIONAL)
Context: D-08 halts the lane if the `voprf` crate has no external-key constructor and allows in-house DLEQ verification only if the crate does not expose it.
Decision: `voprf` 0.5.0 (latest stable) with `default-features = false, features = ["ristretto255-ciphersuite"]` (this feature, not plain `ristretto255`, makes `Ristretto255` a `CipherSuite`: ID `ristretto255-SHA512`). The crate HAS `VoprfServer::new_with_key(&[u8])`, so no halt. `verify_proof` is crate-private, but `VoprfClient::finalize(input, evaluation, proof, pk)` verifies the DLEQ proof against the supplied `pk` and unblinds; the threshold crate calls it once per operator with that operator's share public key and discards the output, so no in-house verifier and no in-house prover are needed. The blind scalar for the combined unblinding is read from `VoprfClient::serialize()` (blind || blinded element, 64 bytes). The feature `danger` is a dev-dependency of `voprf-threshold` only (deterministic blinding to replay RFC 9497 Appendix A). Randomness-taking calls use the crate's `rand_core` 0.6 traits.
Consequences: in-house code in `crates/voprf-threshold` is exactly Lagrange coefficients at zero, the point combination, unblinding by the blind inverse, and the Finalize hash (`SHA-512(I2OSP(len(input),2) || input || I2OSP(32,2) || element || "Finalize")`). `voprf-threshold` takes no `rand_core` dependency (not on its allowlist); blinding is done by callers through `voprf::VoprfClient::blind`.
Open owner question (blocks `make ci`, not this lane's tests): `cargo deny check advisories` fails on the dependency tree of `voprf` 0.5.0: RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5, pulled by `elliptic-curve` 0.13, no fix available inside `voprf` 0.5) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3, AVX-512 backend only; affects 1.1.0 to 5.0.0, fixed in a later 5.x which `voprf` 0.5 cannot use). `ed25519-dalek` 2 also needs `curve25519-dalek` 4. Options: (a) keep stable `voprf` 0.5.0 and add reviewed `ignore` entries with reasons to `deny.toml` (the dalek issue affects only the AVX-512 backend; neither crate has a fixed version reachable here); (b) move to the pre-release `voprf` 0.6.0-pre.2 (`curve25519-dalek` 5, `elliptic-curve` 0.14, `rand_core` 0.10); the API changes. `deny.toml` is outside this lane's paths, so the user decides.

### D-s2-l2c-2: Public API of `crates/voprf-threshold` (the tests' expected API)  (PROVISIONAL)
Decision: byte-level API, no dependency on `ports`. `pub type Client = voprf::VoprfClient<voprf::Ristretto255>`; `pub struct ShareEvaluation { pub operator: u8, pub evaluated: [u8; 32], pub proof: [u8; 64] }` (Debug, Clone, PartialEq, Eq); opaque `VerifiedShare` with `operator() -> u8` that only `verify_share` can construct; `verify_share(input: &[u8], client: &Client, share: &ShareEvaluation, share_public_key: &[u8; 32]) -> Result<VerifiedShare, ThresholdError>`; `combine_and_finalize(input, client, shares: &[VerifiedShare], threshold: usize) -> Result<[u8; 64], ThresholdError>`; `lagrange_coefficients_at_zero(indices: &[u8]) -> Result<Vec<Scalar>, ThresholdError>`; `finalize_hash(input: &[u8], unblinded: &[u8; 32]) -> [u8; 64]`. `ThresholdError` variants: `ProofVerification`, `InsufficientShares`, `DuplicateOperator`, `InvalidEncoding`, `InvalidIndex` (index 0 is not an evaluation point). More than `threshold` shares are all used (the result is the same). Malformed bytes (point, proof) are `InvalidEncoding`; a valid but wrong evaluation or proof is `ProofVerification`.
Consequences: `crates/adapters/voprf-client` re-exports the whole module (`pub use factorcheck_voprf_threshold::*`).

### D-s2-l2c-3: The tag is the first 32 bytes of the VOPRF output  (PROVISIONAL)
Context: SRS 3.3 says a tag is a 32-byte VOPRF output; RFC 9497 ristretto255-SHA512 outputs 64 bytes.
Decision: `Tag::new(output[..32], epoch)`. Truncating a SHA-512 output keeps pseudorandomness.
Consequences: FR-REG-02 client; golden scenario tags.

### D-s2-l2c-4: Operator service shape, quota accounting and error mapping  (PROVISIONAL)
Context: `IntentToken` carries no program id and no epoch; the port is `&self`; FR-REG-06 says an intent that expires without an append counts one unit, but an operator is never told about appends.
Decision: library `factorcheck_operator` (the binary is a thin HTTP wrapper). `OperatorConfig { program, rate_limit_max (1000), rate_limit_window_secs (3600), intent_expiry_secs (600) }` built by `OperatorConfig::new(program)`; `Operator::new(config, epoch, share: KeyShare, keys: impl ParticipantKeys, clock: impl Clock, attestation: impl AttestationVerifier, rng: impl RngCore + CryptoRng)`; one epoch and one share per instance (`share_key` for any other epoch is `UnknownEpoch`); the intent signature is checked against `keys.pseudonym_key(&config.program, &intent.factor)` (unknown factor is `IntentRejected`). Check order: key lookup and signature, expiry (rejected when `expiry <= now` or `expiry > now + intent_expiry_secs`), replay, quota, blinded-element decoding (`InvalidArgument`) and evaluation. An accepted evaluation counts one unit in the sliding window (a unit leaves the window exactly `window` after it was counted); a replay of the same (factor, nonce, blinded) returns the cached evaluation and counts once; the same nonce with another blinded element is `IntentRejected`; rejected intents and quota refusals count nothing. The "expires without an append counts one unit" rule adds no second unit at the operator: the unit is taken when the intent is evaluated (an intent that is never presented never reaches the operator). Enclave intents (D-43): attestation verified first (any `VerifyError` is `IntentRejected`), `enclave_key` must equal the attested signing key, then signature, expiry, replay, and a per-run counter (not windowed) capped by the `declared_invoices` of the presented intent; `declared_invoices = 0` allows nothing. Observability: `usage(&FactorPseudonym) -> u32`, `run_usage(&RunId) -> u32`, and Prometheus counters `factorcheck_operator_evaluations_total{factor}` and `factorcheck_operator_rate_limited_total{factor}` (`docs/wire/metrics.md`); inputs never appear. HTTP behaviour lives in `http::handle(&Operator, method, path, body) -> HttpResponse { status: u16, body: String }` with the status mapping of `docs/api.md` (`port.intent_rejected` 403, `port.rate_limited` 429, `port.unknown_epoch` 422, `port.invalid_argument` 400).
Consequences: `KeyShare` is zeroize-on-drop (`ZeroizeOnDrop`), has no `Debug`, `KeyShare::from_bytes(OperatorIndex, [u8; 32])` rejects index 0, zero and non-canonical scalars, `public_key()` is the compressed ristretto255 point of the share. The dealer is `dealer::deal_2_of_3(&whole_key, &mut rng) -> Result<[KeyShare; 3], _>` plus `dealer::DEALER_WARNING` (contains "test-only" and "no single party"), compiled under `services/operator/dev/` only with feature `dev-dealer`; the operator's own tests turn it on through a self dev-dependency.

### D-s2-l2c-5: Client tag derivation in `crates/adapters/voprf-client`  (PROVISIONAL)
Decision: `derive_tag(invoice_key: &InvoiceKey, epoch: KeyEpoch, intent: Intent<'_>, operators: &[OperatorEndpoint<'_>], rng: &mut impl RngCore + CryptoRng) -> Result<DerivedTag, TagError>`. `Intent::{Factor(&IntentToken), Enclave(&EnclaveIntentToken)}` selects `evaluate` or `evaluate_for_run`; `OperatorEndpoint { operator: &dyn OprfOperator, published: SharePublicKey }` carries the pinned published share key (the client never trusts the key an operator returns during evaluation). The client blinds `invoice_key.as_bytes()` once, sends the same blinded element to every endpoint, verifies each evaluation with `verify_share` against `published.key`, and finalizes when at least `THRESHOLD = 2` verified. `DerivedTag { tag, used, discarded, failed }` lists operator indices in endpoint order: `discarded` failed DLEQ verification (scenario 10), `failed` returned a `PortError`. Fewer than 2 verified is `TagError::InsufficientShares { verified, discarded }`; no tag is ever returned in that case (I5).
Consequences: FR-REG-02, I5, scenario 10 component test (`services/operator/tests`, which dev-depends on `voprf-client`).

### D-s2-l2c-6: Operator binary is a std-only HTTP wrapper with env configuration  (PROVISIONAL)
Context: the lane needs a runnable operator but no HTTP framework is needed for five routes, and the real attestation verifier (lane L3d) and participant key source do not exist yet.
Decision: `services/operator/src/main.rs` serves `http::handle` over `std::net::TcpListener` (one connection at a time, no new dependency). It reads `FACTORCHECK_OPERATOR_{BIND,PROGRAM,EPOCH,INDEX,SHARE,FACTOR_KEYS}` from the environment, uses a static factor pseudonym key table, the system clock and `OsRng`, and refuses every enclave run intent until an `AttestationVerifier` implementation is wired in. `main.rs` is not in `docs/coverage-scope.yaml` (transport only).
Consequences: a production deployment replaces the static key table and the refuse-all verifier at composition time.

### D-s2-l2d-1: LogAnchor constructor and check order  (PROVISIONAL)
Decision: `constructor(address[3] memory operators_)`, stored as immutables and returned by `operators()` in constructor order. `publish` checks, in order: nonce equals latest+1 (`BadNonce`), size greater than latest (`SizeNotIncreasing`), at least 2 signatures (`TooFewSignatures(count, 2)`), then per signature in order: format (length 65, v 27/28, low-s, nonzero recovery, else `BadSignature(index)`), strictly ascending recovered address (`SignersNotAscending`), registry membership (`UnknownSigner`). Consequences: FR-ANC-01, FR-ANC-02, FR-ANC-03.

### D-s2-l2d-2: Deploy script  (PROVISIONAL)
Decision: `contracts/script/DeployLogAnchor.s.sol` defines `DeployLogAnchor is Script` with `deployTo(address[3])` (reverts `WrongChain` unless chain id is 31337 or 84532; never broadcasts) and `run()` (operators from env OPERATOR_0..2, same chain pin, wraps creation in broadcast). Base Sepolia address stays pending (D-17). Consequences: FR-ANC-04.

### D-s2-l2d-3: Script import shim  (PROVISIONAL)
Decision: `forge test` (forge 1.2) skips `*.s.sol` files not imported by a non-script file, so `getCode("DeployLogAnchor.s.sol:...")` found no artifact. `contracts/src/DeployLogAnchorImport.sol` imports the script to keep its artifact in the test build. It declares nothing. Consequences: FR-ANC-04 tests.

### D-50: Advisories RUSTSEC-2026-0387 and RUSTSEC-2026-0620  (CONFIRMED)
Decision (user, 2026-12-15): (1) RUSTSEC-2026-0387 (crypto-bigint 0.5.5 timing variability, reached via voprf -> elliptic-curve): lane L2c first tries voprf with `default-features = false` and only the ristretto255 ciphersuite to drop crypto-bigint; an ignore entry in deny.toml is the fallback only and is removed if L2c drops crypto-bigint. (2) RUSTSEC-2026-0620 (curve25519-dalek 4.1.3 AVX-512 backend scalar-multiplication bug; all versions 1.1 to 5.0 are covered): the AVX-512 backend needs nightly on 4.x and we pin stable 1.90.0 (D-35); voprf 0.5 and ed25519-dalek 2 require ^4, so no fixed version is reachable. deny.toml carries a scoped ignore with a justification citing D-50. (3) The archtest guard `nfr_04_d50_*` fails if the AVX-512/SIMD curve25519-dalek backend could be enabled (non-stable toolchain, RUSTFLAGS or `--cfg curve25519_dalek_backend` in Makefile, scripts, `.cargo/config*`, Cargo.toml or workflows, or an unstable backend feature). (4) `make trace` also reads Solidity test names from contracts/test (`test_fr_anc_01_x` covers FR-ANC-01). (5) contracts/lib/forge-std is upstream foundry-rs/forge-std v1.9.7, provenance in contracts/lib/FORGE_STD_PROVENANCE.md. L2c outcome: voprf 0.5 is already declared with `default-features = false` and only `ristretto255-ciphersuite`, but `elliptic-curve` (which pulls crypto-bigint 0.5.5) is an unconditional voprf dependency, so crypto-bigint is NOT dropped and the RUSTSEC-2026-0387 ignore stays. Consequences: NFR-04, NFR-15, NFR-01.

### D-s3-l3a-1: Portal page format  (PROVISIONAL)
Context: FR-SRC-06, FR-SRC-07 and FR-ZK-02 need a portal page the zkTLS lane (L3b) can prove and the config-driven adapter can map; the spec gives no format.
Decision: `docs/wire/portal.md`: `GET /api/invoices/{id}` JSON (compact, fixed key order, all string values) and `GET /invoices/{id}` HTML (`data-field` cells), authenticated with a bearer token or `session` cookie so there is a credential for the prover to hide. Fields: `invoice_id, status, amount, currency, customer_reference, due_date, remit_to`.
Consequences: FR-SRC-07 field map and redaction list; L3b may ask for changes through a decision.

### D-s3-l3a-2: Mock service shapes (library plus thin binary, std HTTP, plain HTTP for cXML, UBL and bank)  (PROVISIONAL)
Context: the lane note fixes no API for the mocks; the exit gate asks for local start on a configurable port and a contract suite each.
Decision: each service is a library (`Config`, `Server::start/addr/shutdown`, `Config::sample(port)`) plus a binary taking `--port <n>` that prints `listening <addr>` first. They bind 127.0.0.1 only and speak HTTP/1.1 with `Connection: close`. Only the portal has TLS (rustls); the cXML network, UBL access point and bank serve plain HTTP (their bytes are consumed by the adapters directly; the prover targets the portal, FR-ZK-01). The cXML and UBL mocks serve documents at `GET /documents` (JSON name list) and `GET /documents/{name}`; the bank serves `GET /statement`. Portal binary flags: `--tls-mode tls12|tls13|both --cert --key --token`. A second portal is another instance with another `Config`.
Consequences: lane L3b/L3c/L4d clients; the Stage 3 harness starts the mocks through the library.

### D-s3-l3a-3: rustls pinned below 0.23.48  (PROVISIONAL)
Context: rustls 0.23.48 and 0.23.49 deprecate `crypto::ring::default_provider`, `ClientConfig::builder` and `builder_with_protocol_versions` in favour of post-quantum providers (aws-lc-rs), and lint suppressions are banned; aws-lc-rs brings an OpenSSL-licensed component that `deny.toml` does not allow.
Decision: depend on `rustls >=0.23, <0.23.48` with `default-features = false, features = ["std", "ring", "tls12"]`; `Cargo.lock` holds 0.23.47. The implementer uses the same constraint for the portal; revisit when a non-deprecated ring path exists.
Consequences: NFR-04 (rustls only); `cargo deny check` accepts rustls 0.23.47 with `ring` (checked as a dev-dependency by the test author; the implementer re-checks it as a normal dependency with rcgen).

### D-s3-l3a-4: Test-author skeletons in the mock crates  (PROVISIONAL)
Context: tests in `services/mock-*/tests` need the lane's API to compile, and no frozen stub exists for it.
Decision: the test author committed signature-only skeletons (`src/lib.rs`, `src/certs.rs`, `src/bin/gen_certs.rs`, bodies `todo!()`) so the red tests fail on `todo!()` panics, not compile errors. The implementer replaces them. `gen-certs --out <dir>` is the certificate generator behind `scripts/certs.sh` (env `GEN_CERTS_BIN` overrides the binary, `CERTS_DIR` the output directory, default `target/certs`).
Consequences: none beyond the lane.

### D-s3-l3a-5: Shared HTTP core and sample values  (PROVISIONAL)
Context: four mock services need the same small std HTTP/1.1 server and the lane owns only its service paths.
Decision: the core lives in `services/mock-portal/src/http.rs` (public module `http`) and the other three mock crates include that file with `#[path]`, so no new crate or dependency edge is added. Binaries are one-line wrappers around `run` functions in the libraries. Sample portal invoice INV-1002 is `paid`, 980.00 USD, PO-78, same due date and remit_to as INV-1001. The 405 and 404 bodies are JSON (`method_not_allowed`, `not_found`); a 405 on a portal invoice route is answered before authentication.
Consequences: none beyond the lane.

### D-s3-l3a-6: Port binding robustness under parallel tests  (PROVISIONAL)
Context: contract tests take a free port from the kernel (`bind(0)`, drop, rebind) while sibling test threads fork and start services on port 0. A forking sibling keeps the just-closed listening socket alive until exec, so about one run in five failed with "address in use"; and a service on a kernel-ephemeral port can be hit by a client whose source port equals it (TCP self-connect), so a connect after shutdown "succeeded".
Decision: `Listener::start` with port 0 first tries pseudo-random ports in 20000..32000 (below the default ephemeral range) and falls back to the kernel's choice. A nonzero port retries `AddrInUse` for up to 200 ms and then fails loudly. Dropping a listener waits (bounded, 1 s) until the port refuses connections.
Consequences: none beyond the lane; tests unchanged.
### D-51: RustCrypto `p384` approved for attestation verification only  (CONFIRMED, user, 2026-12-15)
Context: FR-REC-02 and FR-ENC-04 require verifying the Nitro attestation document: COSE_Sign1 with ES384 and a P-384 certificate chain. `p384` is in the archtest crypto registry (D-41) and is not in the approved subset.
Decision: approve RustCrypto `p384` (with its `ecdsa` feature) ONLY for `crates/adapters/enclave-host` (attestation verification) and for `crates/testkit` (the fake Nitro document generator, test support, dev-only for every consumer). It stays rejected everywhere else (domain, ports, app, config, enclave, voprf-threshold, other adapters, services, bin). The archtest exception is scoped per crate directory, never global; `p384` stays in the registry and out of the approved subset, and a test proves it is still rejected elsewhere. CBOR, COSE and X.509 parsing crates (`ciborium`, `coset`, `x509-cert`, `der`) are not crypto primitives and are not in the registry; they must pass `cargo deny`.
Consequences: NFR-04, FR-REC-02, FR-ENC-04, I11; `crates/archtest/src/lib.rs` (scoped exception), `crates/archtest/tests/nfr_04_d51_p384_scope.rs`.

### D-s3-l3d-1: p384 in testkit is a normal edge  (PROVISIONAL)
Context: D-51 says "dev-dependency of `crates/testkit`", but the fake Nitro generator lives in `crates/testkit/src/nitro.rs`, and a library's own `src` cannot use its dev-dependencies. Enclave-host's tests reach the generator through testkit.
Decision: `p384` (and `x509-cert`, `ciborium`, `ed25519-dalek`, `sha2`) are ordinary dependencies of `crates/testkit`. Safe because testkit is dev-dependency-only for every consumer (archtest `TestkitDevOnly`), so `p384` never enters a shipped artifact through it. The archtest exception for testkit therefore covers every dependency kind.
Consequences: `crates/testkit/Cargo.toml`; archtest scoped list.

### D-s3-l3d-2: Attestation verification API and error mapping  (PROVISIONAL)
Context: the `AttestationVerifier` port is frozen; the adapter's own types are not, and the port lists five errors only.
Decision: module `factorcheck_enclave_host::attestation` exports `Pcrs { pcr0, pcr1, pcr2: [u8; 48] }` (`Pcrs::from_hex`), `TrustedRoot::{from_der, from_pem}`, `VerifierConfig { root, pcrs, accept_simulated_enclave }` and `EnclaveAttestationVerifier::new(config)` implementing `AttestationVerifier`. Unparseable input anywhere (CBOR, COSE shape, algorithm other than ES384, digest other than SHA384, certificate, PEM, hex, simulated JSON) is `MalformedProof`. A COSE signature that does not verify under the leaf key, a chain that does not lead to the configured root (the document's own `cabundle` is never a trust anchor), and a certificate outside its validity window at the caller's `now` are `AttestationChainInvalid`. A missing, short or long PCR0 to PCR2, or a value that differs, is `PcrMismatch`; PCR3 and above are ignored. `user_data` that is not exactly `"factorcheck/attestation/v1" || hpke (32) || signing (32)` is `UserDataBindingMismatch`. Check order: parse, chain and signature, PCRs, user data. Both tagged (CBOR tag 18) and untagged COSE_Sign1 are accepted (AWS emits untagged).
Consequences: lane L3d tests `crates/adapters/enclave-host/tests/attestation/`.

### D-s3-l3d-3: Simulated attestation verification  (PROVISIONAL)
Context: I11, FR-REC-09, `docs/wire/sealed-input.md`.
Decision: a document with `kind: simulated` is rejected with `SimulatedNotAccepted` unless `accept_simulated_enclave` is true, before any parsing. When accepted it must parse as the canonical-JSON object with exactly the four members, `"kind":"simulated"` and 32/32/64-byte hex values (else `MalformedProof`); the ed25519 self-signature by `signing_public_key` over the user-data bytes must verify, otherwise `UserDataBindingMismatch`. The result carries `kind: Simulated`. The flag never relaxes Nitro verification.
Consequences: lane L3d tests `simulated.rs`.

### D-s3-l3d-4: p384 without default features; COSE parsed with ciborium  (PROVISIONAL)
Context: `p384` default features include `ecdh`, which enables `elliptic-curve/hkdf`; `hkdf` is an unapproved crypto crate and archtest `ThresholdMinimal` then flags it under `voprf-threshold` (through `voprf` -> `elliptic-curve`, features are unified workspace-wide). `coset` is not in the offline registry and the COSE_Sign1 shape is four items.
Decision: `p384` is declared with `default-features = false` and `features = ["ecdsa", "std"]` in enclave-host (testkit adds `pkcs8`, `pem` for certificate building), which keeps `hkdf` out of the graph. COSE_Sign1 is decoded directly with `ciborium` (no `coset`); the Sig_structure is rebuilt and checked with ES384. Intermediates must carry BasicConstraints CA=true; certificates must use ecdsa-with-SHA384. This edits the `p384` line of `crates/testkit/Cargo.toml` (a manifest, no test code).
Consequences: FR-REC-02, NFR-04.

### D-s3-l3c-1: HPKE sealing behind `Sealer` and `Opener` traits, no HPKE crate yet  (PROVISIONAL)
Decision: D-41 (HPKE crate choice) is pending with the user and archtest rejects `hpke`, `hpke-rs`, `hpke-ng`, `chacha20poly1305`, `x25519-dalek` and `hkdf`. `crates/enclave` therefore defines `trait Sealer { seal(recipient_pk, info, aad, plaintext) -> Sealed{enc, ciphertext} }` and `trait Opener { open(info, aad, enc, ciphertext) -> plaintext }`. Both are required fields of `Parts`, so the engine has no default sealer and cannot run unsealed. Tests use a test-only identity sealer and an opener whose ciphertext embeds the AAD; they assert the call contract (one seal call per recipient, `recipient_pk` equal to the sender's `reply_key`, `info` = `factorcheck/sealed-output/v1`, `aad` = run || recipient; inputs opened with `factorcheck/sealed-input/v1` and `aad` = run || from || kind byte), never ciphertext bytes. Proposal for the user: RustCrypto `hpke` (rozbb/rust-hpke, RFC 9180, X25519-HKDF-SHA256 / HKDF-SHA256 / ChaCha20-Poly1305, no_std capable, supports the exact suite of D-10). Audit status: not verified in this lane (no network access); to be checked before adoption (RustSec entries, last release date, whether a formal audit exists). Alternative: `hpke-rs` with a libcrux backend (formally verified primitives, larger dependency surface). Adopting either requires adding the crate to the archtest enclave allowlist. Consequences: the real Sealer and Opener are a one-file change once D-41 is confirmed.

### D-s3-l3c-2: Reconciliation engine semantics  (PROVISIONAL)
Decision: (1) An invoice is usable iff at least one evidence item verifies (through `EvidenceVerification`, D-44) with grade at least `min_grade`; failed or low items are ignored and an unusable invoice is excluded from every check. `paid_status_reported` is true if any usable item reports payment (D-47). (2) approved_unpaid per invoice = max(0, approved - paid - credited), approved `None` counts as 0. (3) I8 is per customer: the sum of outstanding over the joined purchases against the sum of approved_unpaid; breach ratio = ceil(breach * 10000 / approved_unpaid) in basis points, a zero base gives the top bucket. (4) I9 for state Paid or PartiallyPaid: the window is [paid_date, paid_date + N business days], both ends inclusive, skipping weekends and holidays, and is checked only once window_end <= period.end; attributable = ceil(paid * face / approved); received = sum of receipts dated inside the window; a break occurs when received < attributable; the bucket per (factor, customer) is sum(shortfall) / sum(attributable) over the breaching purchases and the supplier notice uses the aggregate over all factors; Paid with `paid_date` None gives `RemittanceUnknown`. (5) State Unknown gives every joined purchase a factor `RemittanceUnknown` and a supplier notice without bucket. (6) State NotPaid with any receipt amount above zero gives `EarlyRepayment` and a supplier notice without bucket. (7) I10: computed = opening + sum(approved) - sum(paid) - sum(credited) over usable invoices (all listed invoices count as approved in the period); a break iff |computed - closing| > tolerance; bucket base is closing (zero gives the top bucket); factors with joined purchases on the customer get `RollForwardBreak`, the supplier a `SupplierNotice`. (8) Concentration: allowed = floor(program_joined_outstanding * limit_bp / 10000); breach iff customer outstanding > allowed; bucket = ceil(breach * 10000 / allowed), zero base gives the top bucket; factors get `ConcentrationBreach`, the supplier a notice. (9) I8 and I9 are independent, so one diverted payment can raise both. (10) The supplier always receives `SupplierNotice` for a breach (D-29), roll-forward included. (11) There is one output per participant that submitted input (supplier plus every factor), ascending by recipient; an unaffected recipient gets an empty alerts list ("run completed, no alerts"); `AlertContent::RunCompleted` stays encodable as `{"kind":"run_completed"}`. (12) `evaluate` returns alerts in a deterministic order. Consequences: the property tests carry an independent brute-force reference implementing exactly this text.

### D-s3-l3c-3: Join and InvalidInput rules  (PROVISIONAL)
Decision: Tags join purchases to supplier invoices by equality of `Tag` including its epoch. A purchase whose tag matches no invoice is ignored. **[AMENDED D-55]** It is reported as `UnmatchedPurchase` and counts in the program concentration total. `ReconciliationError::InvalidInput` is returned for: an invoice key missing from the tag map, a duplicate purchase id, a factor input whose run id or program id differs from the supplier input's, and two inputs from one factor. Consequences: a stale-epoch tag never joins, it is not an error.

### D-s3-l3c-4: `RatioBucket::classify` bounds  (PROVISIONAL)
Decision: bounds must be strictly increasing, otherwise `DomainError::InvalidValue`; an empty bound list gives one open bucket (index 0, upper `None`). A ratio equal to a bound belongs to the bucket that ends at that bound (upper bound inclusive); a ratio above the last bound falls in the open top bucket. Consequences: a zero base is mapped to the top bucket by the engine, not by `classify`.

### D-s3-l3c-5: Run lifecycle and canonical JSON details  (PROVISIONAL)
Decision: `ReconciliationRun` version is 0 at schedule and unchanged by transitions; `publish` emits exactly one `ReconciliationPublished` event via `Event::new(Run(id), version, now, payload)` (sequence = version + index). Canonical JSON follows `docs/wire/canonical-json.md` (sorted keys, no whitespace, integers only, optional members omitted, alert arrays sorted by canonical bytes, identifier arrays ascending by hex); the digest is SHA-256 of those bytes and the signature covers `RUN_OUTPUT_SIGNATURE_DOMAIN || digest`. Consequences: tests carry hand-written expected strings for every alert kind.

### D-s3-l3c-6: Crate layout for the simulated enclave  (PROVISIONAL)
Decision: archtest rule 4 forbids `crates/enclave` from depending on `crates/ports`, so the engine in `crates/enclave` uses enclave-local types and traits (`Engine`, `Parts`, `Sealer`, `Opener`, `OperatorProxy`, `RunIntent`) and the new adapter crate `crates/adapters/simenclave` (workspace member added) wraps it and implements the `ReconciliationEnclave` port with error mapping (Integrity for undecryptable input, Conflict for a second submission, InvalidArgument for malformed or mismatched input and missing supplier input). There is no separate simenclave binary. `crates/adapters/alertsink` hosts `RecordingSink`, `WriterSink`, `InMemoryAlertLog` and `dispatch`, so FR-ALR-03 is testable before memstore gains an `AlertLog`. Consequences: the tlsn-core proof check stays behind the `EvidenceVerification` trait (tlsn-core is not in the tree before L3b).

### D-s3-l3c-7: In-enclave JSON parsing  (PROVISIONAL)
Decision: `serde_json` is not on the archtest enclave allowlist, so the implementer must parse the sealed canonical JSON inputs with a small in-house parser (objects, arrays, strings, integers, booleans only, as canonical JSON permits). Recommendation for the user: consider adding `serde_json` to the enclave allowlist, which would remove that code. Consequences: the enclave tests build inputs with `serde_json` as a dev-dependency only.

### D-s3-l3c-8: Engine details left open by D-s3-l3c-1 to -7  (PROVISIONAL)
Decision: (1) A run that already has a computed result takes no further input: `submit` returns `AlreadySubmitted`, so the cached result stays the answer to the inputs it was computed from. (2) `run_intent` for a run replaces an earlier intent; `compute` before any state for the run exists is `NoRunIntent`. (3) The engine asks operators in configured order until `threshold` shares verify (per invoice key, one blinding per key reused for every operator asked); a share whose `operator` differs from the operator asked is discarded like a failed DLEQ. Too few verified: `TagDerivation` if any share was discarded, else `Operators(last proxy error)`. Derived tags are kept per run, so a retry after a sealing failure spends no operator quota. (4) The sealed-input parser accepts `null` for optional members (the test helper writes serde `None` as `null`) as well as omitted members, rejects floats, duplicate keys and nesting deeper than 32. (5) `SimEnclave` error mapping adds `TagDerivation -> Integrity`, `NoRunIntent, QuotaTooSmall, Evaluation -> InvalidArgument`, `Seal -> Internal`, `Operators(e)` to the same-named `PortError`. (6) `WriterSink` lines read `recipient=<hex> alert=<hex> kind=<alert type> content=<body variant>`. `InMemoryAlertLog::record_consent` maps an entity refusal to `PortError::InvalidArgument`.
Consequences: engine and adapter tests in `crates/enclave/tests`, `crates/adapters/simenclave/tests`, `crates/adapters/alertsink/tests`.

### D-s3-l3chpke-1: hpke pinned to 0.12.0 (PROVISIONAL)
Decision: `hpke = "=0.12.0"` with `default-features = false, features = ["alloc", "x25519"]` in `crates/enclave`. Newer releases (0.13 on rand_core 0.9, 0.15 on rand_core 0.10) do not match the `rand_core` 0.6 `RngCore + CryptoRng` types the engine and the Sealer tests use; 0.12 does, and its x25519-dalek 2 shares the existing curve25519-dalek 4 (D-50 handling unchanged). p256 is not pulled in. RFC 9180 A.2.1 vectors pass through injected ikm (derive_keypair and a fixed RNG), so the deterministic path is covered. Upgrade needs a rand_core bridge inside `HpkeSealer`; cargo deny is checked in this lane.
Consequences: `crates/enclave/Cargo.toml`, `crates/enclave/src/hpke_suite.rs`.

### D-s3-l3chpke-2: archtest accepts aes and aes-gcm below the hpke edge (PROVISIONAL)
Decision: hpke 0.12 depends unconditionally on `aes-gcm` (and `aes`); the enclave transitive rule therefore accepts `aes` and `aes-gcm` only when reached through `hpke`, like `x25519-dalek`, `chacha20poly1305` and `hkdf`. Direct use or any other path stays rejected. The AES code is linked but not used by our suite (ChaCha20-Poly1305 only).
Consequences: `crates/archtest/src/lib.rs` `HPKE_OWN_DEPS`.

### D-52: Toolchain and MSRV: stable 1.95.0, rust-version 1.95  (CONFIRMED, user, 2026-12-15)
Context: zkTLS uses TLSNotary v0.1.0-beta.1, whose mpz crates require rustc 1.95. D-35 pinned 1.90.0.
Decision: `rust-toolchain.toml` pins channel `1.95.0` (stable; amends D-35), workspace `rust-version = "1.95"`, CI sets `RUSTUP_TOOLCHAIN: 1.95.0`. Stays on stable, so D-50 (the AVX-512 backend needs nightly) still holds and the D-50 guard still rejects nightly. cargo-deny stays at 0.21.0.
Consequences: NFR-04, NFR-15, D-35, D-50.

### D-s4-l4a-1: Test-author scaffolds for App, AppDeps, MemStore, MemBus  (PROVISIONAL)
Decision: following the taglog precedent (D-s2-l2b-1), the test author commits `todo!()` scaffolds of `App<U>`, `AppDeps`, `MemStore`, `MemBus` and the `LogSink` port so the tests compile. The implementer may restructure internals but keeps the public names `App`, `AppDeps`, `App::new(uow, deps, config)`, `MemStore::new`, `MemBus::new`, `MemBus::subscribe`.
Consequences: `crates/app/src/app.rs`, `crates/adapters/memstore/src/lib.rs`, `crates/adapters/membus/src/lib.rs`.

### D-s4-l4a-2: Adapters reach the app tests only through testkit; per-factor signers  (PROVISIONAL)
Decision: archtest forbids any app edge to `crates/adapters/*`, dev-dependencies included, so app tests use memstore, membus and taglog through `factorcheck-testkit` re-exports. This edits `crates/testkit` (not owned by L4a): three normal dependencies and three `pub use` lines. `AppDeps.signers` is `BTreeMap<ParticipantId, Arc<dyn Signer>>`; every dyn dependency is `Send + Sync`.
Consequences: `crates/testkit/Cargo.toml`, `crates/testkit/src/lib.rs`.

### D-s4-l4a-3: Normalization profiles in AppDeps; offer and evidence behaviours  (PROVISIONAL)
Decision: `AppDeps.profiles` maps a customer to its `NormalizationProfile`, used to derive invoice keys at ingest. An offer whose advance exceeds face times the rate returns `Financing(AdvanceExceedsRate)` and stores no purchase. A draft `proof_ref` that is not the content hash gives `InvalidRequest` and stores nothing. A failed verification at offer rejects the purchase with `EvidenceFailed` and returns `Verify(e)`.

### D-s4-l4a-4: Activation, settlement, release and the retry rule  (PROVISIONAL)
Decision: activation happens inside `register`; stale evidence or a concentration breach commits the registration (purchase stays `Registered`) and returns `Err`. Settlement is system-driven on `tick`, not at `record_receipt`. `close` appends the release leaf itself through the `Signer`. Conflict retry is one initial attempt plus three retries; `ConflictRetries` increments per retry; exhaustion returns `AppError::Conflict`; non-conflict errors are not retried; a conflict after a leaf append must not write a second leaf.

### D-s4-l4a-5: MemStore version tracking and MemBus semantics  (PROVISIONAL)
Decision: domain aggregates always report version 0 and cannot be restored, so MemStore tracks stored versions itself: `save(x, expected)` compares against the version last observed by the transaction's `load` (or `expected` if it did not load); a new aggregate uses 0; a mismatch is `AppError::Port(PortError::Conflict)`. No store-wide lock is held during the closure. MemBus is synchronous and ordered; a subscriber error aborts `publish` and is returned, later events are not delivered.

### D-s4-l4a-6: Logging through a LogSink port  (PROVISIONAL)
Decision: `tracing` is not on the app allowlist, so the app logs through `LogSink` (`LogRecord{level, event, fields}`), event names `factorcheck.<use_case>`, fields from `request_id, program_id, aggregate_id, code, count, tag (at most 8 hex), tree_size`. OTel export is therefore not tested in this lane.

### D-s4-l4a-7: Alert content shape and consent  (PROVISIONAL)
Decision: duplicate alerts are `AlertContent::DuplicateRejected`, `DuplicateWinner`, `DuplicateSupplier` per D-29; `consent` reveals the counterparty only after both recipients consented; a non-recipient consent is `app.forbidden` or `reconciliation.consent_not_allowed`.

### D-s4-l4a-8: Anchor lag gauge  (PROVISIONAL)
Decision: `AnchorLagSeconds` is now minus the time of the oldest unanchored leaf, 0 when everything is anchored, refreshed on each tick.

### D-s4-l4a-9: Scheduler run lifecycle  (PROVISIONAL)
Decision: on tick a run moves Scheduled to Collecting after the period end, computes once all participants have submitted, publishes and emits `ReconciliationPublished`; an enclave failure sets `Failed` without failing the tick.

### D-s4-l4a-10: Metric scope and SHA-256 gap  (PROVISIONAL)
Decision: L4a emits 15 metrics; `OperatorEvaluations`, `OperatorRateLimited` (operator lane) and `HttpRequests` (http lane) are not emitted by the app. Deterministic ids (D-49.2) need SHA-256 but sha2 is not on the app allowlist: the implementer needs a private SHA-256 in the app or an approved allowlist or domain change. The domain `Participant::register` is still `todo!("L2a")` and must be implemented. Local toolchain note: installed stable is 1.90 against MSRV 1.95, so cargo needs `--ignore-rust-version`.

### D-s4-l4a-11: Event restamping; domain `Participant::register`; invoice-open timing  (PROVISIONAL)
Decision: aggregates load with version 0, so domain events of one aggregate would share ids. `App::emit` rebuilds each event with sequence = stored events of that aggregate + index in the batch. `Participant::register` was a `todo!("L2a")` that the app cannot run without; the implementer filled it minimally (operator iff an anchor address is given, else `AnchorAddressRoleMismatch`; version 0), a one-file edit outside the lane paths that L2a should confirm. `Invoice::open` takes the first evidence with captured_at one millisecond earlier, and facts of one batch with equal capture time are applied one millisecond apart, because `apply_customer_fact` ignores equal grade with equal time and the first facts would otherwise be dropped.

### D-s4-l4a-12: In-memory worklists, no listing ports  (PROVISIONAL)
Decision: the frozen ports list no programs, runs, evidence or purchase-to-program mapping. The app remembers what it created (programs, runs, evidence ids, purchase programs, sealed-input submitters) in private state and `tick` walks that. After a restart the worklist is empty until a listing port is added; a follow-up port change (post-freeze) is needed for a production deployment.

### D-s4-l4a-13: Ingest idempotency and delivery  (PROVISIONAL, AMENDED by D-s4-l4tight-1)
Decision: ingest is a batch re-pull. Its request hash covers actor, program and record count only (raw proofs of a re-pull differ in capture time), a same-key repeat returns the stored ids, is not counted in `IdempotentReplays`, and does not dispatch the outbox itself; every other use case dispatches pending outbox entries after commit and also after a failed attempt, and `tick` does too.

### D-s4-l4a-14: Private SHA-256, hand-rolled reply codec, no ed25519 in the app  (PROVISIONAL)
Decision: D-49.2 ids need SHA-256 but `sha2` is not on the app allowlist, so `hashing.rs` holds a private FIPS 180-4 SHA-256 (test vectors are exercised through the derived ids). The idempotency record stores a small hand-rolled encoding of the outcome (`codec.rs`) and the request hash is SHA-256 of the use-case name and the `Debug` form of the command. Leaf signatures come from the trusted `Signer` port and are not re-verified with ed25519 in the app, because the allowlist cannot be widened and `AppDeps` has no verifier port; the tests verify them independently.

### D-s4-l4a-15: Missing invoice, rejected advance, intents, anchors  (PROVISIONAL)
Decision: an offer naming an unknown invoice is `app.not_found`; `AdvanceExceedsRate` stores nothing (D-06 stores rejections for reject-reason errors only); `open_intent` records no quota (no port); `AnchorPublished` events are built by the app from `TagLog::latest_anchor` and the published anchor because `record_anchor` cannot be used after a replay; `ReconciliationRunDuration` observes the clock delta around the enclave call.

### D-s4-l4a-16: Exhausted-conflict register leaves its leaf, the retry reuses it  (PROVISIONAL)
Decision: D-49.3 fixes the order check_append, TagLog append, record_appended, and the tag log is not part of the unit of work, so after four conflicting attempts the first leaf stays (tree_size 1, no idempotency record). The app remembers the appended leaf per (actor, idempotency key, purchase) in private in-memory state (same style as D-s4-l4a-12), and the next attempt with the same key reuses it, skipping check_append and append, so the retry succeeds with that leaf and writes no second one (NFR-06, NFR-07). After a restart the memory is empty; a persisted record would need a post-freeze port.

## L4b provisional decisions (test author, Stage 4)

- D-s4-l4b-1 (PROVISIONAL). The HTTP adapter is transport-free like the operator service (D-s2-l2c-6): `Api::handle(HttpRequest) -> HttpResponse` over an `Arc<dyn Services>` plus the ports named in `Api::new`; a thin std server loop outside the tested surface. No web framework is added. The scaffold in `crates/adapters/http/src/lib.rs` fixes the public names; bodies are `todo!()` until the implementer.
- D-s4-l4b-2 (PROVISIONAL). The adapter keeps its own in-memory store of (participant, `Idempotency-Key`) to (request hash over method, target and body, stored status and body), because the app layer cannot tell a replay from a first run. Replays add `Idempotent-Replay: true` and increment `IdempotentReplays`; errors from the use case are stored too (D-30); authentication, parse and key-validation failures are not stored. The same key with another method, target or body is 422 `app.idempotency_key_reuse`. The app also stores outcomes (NFR-07), so a restart still yields the app-level replay.
- D-s4-l4b-3 (PROVISIONAL). Request-shape failures (malformed JSON, unknown or missing field, bad hex or number in path or query, missing or invalid `Idempotency-Key` on POST, sealed-input `run_id` differing from the path) are 400 `app.invalid_request`. An unknown route or method is 404 `app.not_found`; `/v1/operator/*` is not served by this adapter (404). A key-registry port failure is the mapped port code (503 for `port.unavailable`), never an accepted request.
- D-s4-l4b-4 (PROVISIONAL). Authentication order: signature headers present and well formed, participant known, timestamp within plus or minus 300000 ms inclusive of the injected clock, signature valid, then the (participant, nonce) pair inserted in `NonceCache` (a rejected signature does not burn the nonce), then idempotency, then routing to the use case with `actor` set to the header participant. `POST /v1/participants` verifies against the `signing_key` in its body and requires the header id to equal the derived id.
- D-s4-l4b-5 (PROVISIONAL). Unspecified response shapes: `SignedAnchor` renders `{program_id, epoch, size, root, nonce, signatures: [{signer: hex20, signature: hex65}]}`; `IntentToken` renders its fields as `{factor, purchase_id, expiry, nonce, signature}`; `leaves` entries are the hex of `Leaf::to_wire_bytes`, range `from` inclusive to `to` exclusive. The `HttpRequests` metric labels are `method`, `route` (template such as `/v1/purchases/{purchase_id}`, `unmatched` for no route) and `status`.
- D-s4-l4b-6 (PROVISIONAL, implementer). Details left open by D-s4-l4b-1 to 5: (a) responses that are 5xx or 429 (retryable or fault) and all 400 responses are not stored for replay, so a repeat runs again; other use case results, including 409 and 422, are stored (D-30); (b) the error `message` is the code with `.` and `_` replaced by spaces, so it can never echo request data (NFR-05); (c) a known path under the wrong method is 404, or 400 when an identifier segment is malformed; (d) the `method` metric label is `GET`, `POST` or `OTHER` to bound cardinality; (e) the thin std server loop is not part of this lane's tested surface and is not built here; the in-memory idempotency store is unbounded within one process; (f) no dependency was added (serde, serde_json, ed25519-dalek and sha2 were already in the manifest).

## D-s4-l4c-1: CLI shape, delegates and not-wired commands  (PROVISIONAL)
Context: FR-API-02 lists the commands but not their flags; `scenario run` belongs to the harness lane (L4d), `bench run` to Stage 6 (L6c) and `prove` to the zkTLS lane, none of which has landed.
Decision: `crates/adapters/cli` exposes `run(args, &Services) -> Outcome {code, stdout, stderr}`; `bin/factorcheck` is the composition root. Delegates are traits (`ScenarioRunner`, `Prover`, `BenchRunner`) with `NotWired` returning `CliError{code: "cli.not_implemented"}`; the CLI prints it as the docs/api.md section 5 error body and exits 1. Commands: `program create`, `participant register`, `evidence ingest|get|verify`, `offer submit`, `purchase receipt|close|status`, `registry intent|register|inclusion|consistency|anchor`, `run schedule|result|attestation|input`, `alert consent|list`, `log audit`, `enclave verify`, `scenario run <file> [--markdown]`, `prove --adapter A --arg k=v`, `bench run [--suite S]`. Body commands read the command DTO JSON (the HTTP body, unknown fields rejected with `app.invalid_request`) from `--file`; read commands take hex ids and `--as <participant>`.
Consequences: tests in `crates/adapters/cli/tests/cli`, `bin/factorcheck/tests`. When a delegate lane lands, the matching not-wired test is changed by the test author (`red-fix:`).

## D-s4-l4c-2: Output and exit-code contract  (PROVISIONAL)
Context: NFR-02 and NFR-03 require deterministic output; the CLI must also be scriptable.
Decision: success prints compact JSON with sorted object keys and one trailing LF (`serde_json::Value` rendering); a use case returning nothing prints `{}`; an absent optional (no anchor) prints `{}`, never `null`; `alert list` prints `{"alerts":[...]}`; `scenario run` prints the report JSON verbatim plus LF (or the Markdown with `--markdown`); `prove` and `bench run` print the delegate text plus LF. Failures print the error body on stderr plus LF and nothing on stdout. Exit codes: 0 success, 1 application, delegate, IO (`cli.io`) or input-parse (`app.invalid_request`) error, 2 usage (`cli.usage`), 3 `log audit` found a tag with more than one active registration.
Consequences: all CLI tests.

## D-s4-l4c-3: `log audit` and `enclave verify` inputs  (PROVISIONAL)
Context: FR-REG-10 requires the audit to recompute duplicates from the public log alone; FR-REC-02 verification needs the trust anchor and measurement.
Decision: `log audit --leaves <file>` takes a JSON array of lowercase-hex 109-byte leaf wire forms and calls the domain `registry::audit` without any service (the public log alone); `log audit --program <hex> --size <n>` instead calls `RegistryService::audit`. Exactly one source is allowed. `enclave verify --doc <file> --root <pem file> --pcr0/--pcr1/--pcr2 <hex> [--accept-simulated] [--now <ms>]` uses `factorcheck-enclave-host`'s `EnclaveAttestationVerifier`; `--now` defaults to the injected `Clock` (D-33); the verifier's error code is reported unchanged.
Consequences: the implementer adds `factorcheck-enclave-host` and `clap` (cargo deny must pass) to the CLI crate; the archtest adapter rules (D-34) must allow it or the implementer records a decision.

## D-s4-l4c-4: Unknown body fields are rejected by the CLI  (PROVISIONAL)
Context: D-s4-l4c-1 says unknown fields in a `--file` body are `app.invalid_request`, but the frozen command DTOs of `factorcheck-app` do not carry `deny_unknown_fields` and may not change.
Decision: the CLI parses the file as a JSON value, deserialises the command from it, serialises the command back and rejects the body when an input top-level key is absent from the serialised command. Nested unknown fields follow the DTO's own serde behaviour.
Consequences: an optional field that the DTO skips when `None` and that the caller sends as `null` is also rejected; none of the commands skips serialisation today.

## D-s4-l4c-5: Binary composition root without node state  (PROVISIONAL)
Context: no node composition (stores, signer, config) exists yet, so `bin/factorcheck` cannot build real use-case services. `log audit --leaves`, `enclave verify` and help need none.
Decision: `bin/factorcheck` wires a private `Detached` stand-in for the five driving ports whose every call returns `AppError::Port(PortError::Unavailable)` (`port.unavailable`, exit 1), a wall clock over `factorcheck-clock` for `--now`, and `NotWired` for scenario, prove and bench (`cli.not_implemented`, exit 1). When the node composition lands, only this file changes. The archtest allows the new `cli -> enclave-host` edge without change (adapters are only barred from `app`).
Consequences: `bin/factorcheck/src/main.rs` is not listed in `docs/coverage-scope.yaml` (it is wiring with no logic, exercised by the binary tests); `crates/adapters/cli/src/{lib,args,exec}.rs` are.
## D-s4-l4d-1 (PROVISIONAL): harness public API shape

Context: FR-SCN-01 to 04; the frozen schema fixes the files, not the Rust API.
Decision: `crates/harness` exposes `Scenario` (from_yaml, load, id, timeline_len, paid_status_reported), `ScenarioError {kind, message}` with kinds Syntax, UnknownKey, MissingKey, InvalidValue, UnknownHandle, OutOfOrder, `Harness` (new, run, app, program_id, participant_id, purchase_id, tree_size, now, port_calls), `HarnessError` (Scenario, Expectation{index, message}), `Report` (to_json canonical, to_markdown, scenario_id) and `run_scenario`/`run_yaml`. The test author scaffolded these with `todo!()` bodies; the implementer may add items and private state but keeps these names and semantics.
Consequences: tests in `crates/harness/tests/harness` compile against them.

## D-s4-l4d-2 (PROVISIONAL, AMENDED by D-s4-l4wire-1 and D-s4-l4wire-3 to -9): replay world and report contents

Context: FR-SCN-01, FR-SCN-03, FR-SCN-04.
Decision: the world is the real `App<MemStore>` with a fake clock set from timeline `at`, seeded randomness and test doubles for sources, bank, factor exports and zkTLS evidence (EvidenceVerifier port) until L3b lands. A timeline entry with no `expect` never fails the replay; its outcome (ok or error with code) goes to the report. A failed `expect` yields `HarnessError::Expectation{index}`, scenario-level failures use index = timeline length. Until L6a the report holds only `D_factorcheck` (strategies stay in A to D order). Fraud counts come from `supplier_behavior` (one detection entry per injected fraud, subject = invoice handle, `undetected` when not caught; `detected` counts entries not `undetected`). `data_exposed` lists supplier, every factor handle, `operator` and `log`; operator and log see no raw invoice keys, amounts or identities (zeros).
Consequences: red tests in fr_scn_03 and fr_scn_04 assume this.

## D-s4-l4d-3 (PROVISIONAL, AMENDED by D-s4-l4wire-1): tags, operators and actors in the replay world

Context: FR-SCN-01 says `register` opens an intent and blinds and evaluates with operators; the harness has no operator services yet (the voprf adapters are L3/L6 work).
Decision: the harness stands in for the operators' blind evaluation with `tag = SHA-256("factorcheck/harness/tag/v1" || key_epoch || invoice_key)`, so one invoice yields one tag whichever factor registers it and a second registration is a duplicate (D-30). `register` calls `RegistryService::register` only. Operators and `system` are not application participants: entries by `operator-N`, `system` or a customer handle run as the supplier where the port needs an actor (`ingest`, `schedule_run`); offer-bound entries (`register`, `record_receipt`, `close_purchase`) run as the offer's factor. Participant keys, pseudonym keys and ids come from a SplitMix64 generator seeded with the SHA-256 of the scenario id, so two builds of one scenario have equal ids. `operator_fault`, `probe` and `set_portal_tls` are accepted and validated by the loader and are no-ops in the replay (ok outcome, no port call) until L4e needs them. The zkTLS verifier double accepts every proof; TLS version is validated at load only (FR-ZK-04 is the portal adapter's).
Consequences: no ProgramService calls appear in `port_calls` (bootstrapping is not a timeline action).

## D-s4-l4d-4 (PROVISIONAL, AMENDED by D-s4-l4wire-1 and D-s4-l4e-7): `registered` in a scenario expectation, and fraud accounting

Context: `RegistryService::register` activates the purchase in the same call (FR-FIN-04, D-22), so a successfully registered purchase reads `active`, while the self-test scenarios write `registered`.
Decision: in `expect.purchase_states` the value `registered` is satisfied by the state `registered` or `active` (the purchase holds a registration); every other value must match exactly. Fraud counts come from `supplier_behavior` (one detection per injected fraud, `enumerate` is a probe and not counted): F1 `inflate` is `before_funding` when an offer on the invoice errors with `financing.amount_mismatch`, F1 `fabricate` when any offer on it errors, F2 `double_sale` and `renumber` when a registration on the invoice errors with `registry.duplicate_registration`; F3 and F4 stay `undetected` until the reconciliation lanes feed the harness. Money advanced against bad invoices is the advance of Active purchases on F1, F3 and F4 invoices, and of all but the first Active purchase on F2 invoices; it also fills `money_advanced_before_detection_minor` until reconciliation can detect later. A false positive is a fraud-class refusal of an invoice that is no fraud subject (amended by D-s4-l4e-7: `financing.amount_mismatch` or `registry.duplicate_registration`, or a fraud-type alert on it; a refusal the program terms require is not one). `data_exposed`: the supplier sees one key and one amount per invoice and the identity of each factor it offered to; a factor sees the keys and amounts of its own offers and no identities; `operator` and `log` are zeros. Alerts are read through `ReconciliationService::alerts` for the supplier and each factor after the replay. A `schedule_run` entry that succeeds carries `simulated: true` (D-19: the enclave is the simulated double).
Consequences: golden scenarios of L4e may refine detection accounting without changing the report schema.

### D-s3-l3b-2: Test-author skeletons and API of zktls, src-portal and the notary  (PROVISIONAL)
Context: the frozen ports name no zkTLS prover, notary, portal-config or JSONPath API, and the red tests need one to compile.
Decision: the test author committed `todo!()` skeletons that name no tlsn type. `factorcheck-zktls`: `TLSN_RELEASE`, `jsonpath::JsonPath::{parse, locate}`, `FactMapping::facts`, `ProverConfig`, `ProveRequest`, `Prover::{new, prove}`, `inspect`, `PresentationInfo`, `PresentationVerifier` (implements the frozen `EvidenceVerifier`). `factorcheck-src-portal`: `PortalConfig::{parse, load_dir, request_path, resolve_customer, fact_mapping}`, `PortalRuntime`, `PortalAdapter::new(config, runtime, Box<dyn Clock>)` (implements `SourceAdapter`). `factorcheck-notary`: `Config { port, signing_seed }`, `Server::{start, addr, public_key, shutdown}`, `run`, binary `factorcheck-notary --port <n> --seed-hex <hex>` (prints `listening <addr>` then `public_key <hex>`; exit code 2 for bad arguments). The prover and notary are synchronous facades (they own their tokio runtime). zktls depends on domain and ports only; src-portal depends on zktls. The implementer keeps these signatures; a needed change goes to the test author as `red-fix:`.
Consequences: tests in `crates/adapters/zktls/tests`, `crates/adapters/src-portal/tests`, `services/notary/tests`.

### D-s3-l3b-3: The notary signs with ed25519 through a custom tlsn attestation algorithm  (PROVISIONAL)
Context: the frozen `Expectation::notary_key` is an `Ed25519PublicKey` (D-07, D-12), but tlsn v0.1.0-beta.1 ships only secp256k1 and secp256r1 attestation signers.
Decision: tlsn's `SignerProvider` and `SignatureVerifier` accept custom algorithm ids (128 and above), so the notary registers an ed25519 signer (`ed25519-dalek`, approved by D-41) and the verifier an ed25519 verifier, and the frozen key type stays. `Server::public_key()` is the RFC 8032 key of `signing_seed`. If tlsn does not allow this, the lane halts for a decision (a secp256k1 notary key would change a frozen type).
Consequences: FR-ZK-03; `services/notary`, `crates/adapters/zktls`.

### D-s3-l3b-4: Fact mapping and verifier error shapes  (PROVISIONAL)
Context: SRS 7.4, FR-SRC-07 and D-05 name the rules (2 decimals, unmapped status, SHA-256 remit_to) but not the error variant for every failure.
Decision: `FactMapping::facts` returns `[Invoice, Status]`; a missing required field is `Malformed`; a present but unusable value (bad amount, date, empty reference or PO) is `RejectedField { field }`; more than 2 decimals (including trailing zeros) is `TooManyDecimals { field }`; a status text outside the status map is `UnmappedStatus` (case sensitive); a disclosed key outside the schema is `RejectedField`. `Invoice.approved_amount` carries the portal amount (the portal reports the customer-approved amount), `original_amount`, `invoice_date` and `due_date` stay `None`. `PresentationVerifier`: a proof whose claimed method is not `ZkTlsPresentation` is `MalformedProof`; `notary_key: None` is `NotarySignatureInvalid`; `expected_host: None` is `ServerNameMismatch`; fresh means age <= limit (the domain rule, `EvidenceRef::is_fresh`); `expected_fields` must equal the disclosed field names as a set, else `FieldsMismatch`.
Consequences: FR-SRC-07, FR-ZK-03.

### D-s3-l3b-5: Adapter config load errors and process configuration of the portal adapter  (PROVISIONAL)
Context: `docs/wire/adapter-yaml.md` fixes the keys but gives no error code for load failures, and has no currency or credential key.
Decision: every load failure (YAML syntax, unknown key, missing key, wrong value, bad JSONPath, bad profile reference) is `SourceError::ConfigInvalid`. `request.method` must be `GET`, `request.path` must start with `/` and may use only `{customer_invoice_ref}`; `host` is a bare server name (no scheme, port or slash); `adapter` is a `SourceId`; `normalization_profile` is `<slug>@<positive integer>` with slug `[a-z0-9-]+`; `status_map` values are PascalCase `InvoiceStatus` names. The reference is percent-encoded in the path (all bytes outside `A-Za-z0-9-._~`). Currency, notary endpoint and key, trusted roots, credentials and freshness are `PortalRuntime` (process configuration, D-49.13); the schema stays unchanged. The customer is the `customer_id` of the referenced profile file in `config/normalization`.
Consequences: FR-SRC-07; `crates/adapters/src-portal`, `config/adapters/portal-a.yaml` and `portal-b.yaml` (contract in `crates/adapters/src-portal/tests/portal/config.rs`).

### D-s3-l3b-6: Prover error mapping  (PROVISIONAL)
Decision: `Prover::prove` returns `UnsupportedTls` only when the server refuses TLS 1.2 (FR-ZK-04); a refused connection, unreachable notary, certificate that does not chain to the trusted roots or does not name the server, and a non-200 response are `Unavailable`; a field path matching nothing is `AmbiguousField { field }`. `PortalAdapter::fetch` with an empty `references` list returns no records without connecting; it proves each reference in order and verifies each presentation under the configured notary key before it returns facts.
Consequences: FR-ZK-01, FR-ZK-02, FR-ZK-04, FR-SRC-06.

### D-53: cargo-deny entries for the TLSNotary v0.1.0-beta.1 tree  (CONFIRMED, user, 2026-12-15)
Context: the pinned TLSNotary tree (D-15, D-s3-l3b-1) is git-sourced, carries two informational unmaintained advisories and several crates without a `license` field.
Decision: `deny.toml` gains, each marked `# D-53` and scoped to that tree: (a) advisory ignores for RUSTSEC-2025-0134 (rustls-pemfile 1.0.4, via tlsn-tls-core) and RUSTSEC-2025-0141 (bincode 1.3.3, via mpz and the tlsn wire format), both informational unmaintained notices reached only through the pinned tlsn tree; (b) `[[licenses.clarify]]` entries with expression `MIT OR Apache-2.0` for the git-sourced mpz-* crates, matrix-transpose, tlsn-attestation, tlsn-deap and futures-plex, citing the upstream statement that all crates of those repositories are licensed under either Apache-2.0 or MIT (the tlsn and mpz2 repositories hold no LICENSE file at the pinned revisions, so `license-files` is empty; tlsn-utils holds LICENSE-MIT and LICENSE-APACHE); (c) `[sources] allow-git` for exactly https://github.com/tlsnotary/tlsn, https://github.com/tlsnotary/mpz2, https://github.com/tlsnotary/tlsn-utils and https://github.com/tlsnotary/rs-merkle.git.
Consequences: NFR-04, NFR-15, `deny.toml`. Any other advisory or licence problem in that tree is a new decision (see D-s3-l3b-8).

### D-s3-l3b-8: licence CDLA-Permissive-2.0 of webpki-roots and webpki-root-certs  (RESOLVED by D-54)
Context: `cargo deny check` with D-53 applied passes advisories, bans and sources, and fails licences on exactly two crates, `webpki-roots 1.0.12` and `webpki-root-certs 1.0.12` (licence CDLA-Permissive-2.0, the Mozilla root-store data). Both are mandatory in the tlsn tree: `tlsn` depends on `webpki-roots` unconditionally and `tlsn-attestation` enables `tlsn-core/mozilla-certs` (`webpki-root-certs`); no feature of ours removes them.
Decision: not taken. CDLA-Permissive-2.0 is not on the D-23 allow list and D-53 does not cover it. The lane halted here for the user to either add `CDLA-Permissive-2.0` to the allow list (scoped option: a `[[licenses.exceptions]]` entry for those two crates only) or choose another route.
Consequences: lane L3b cannot pass `cargo deny` until decided.

### D-54: CDLA-Permissive-2.0 exceptions for webpki-roots and webpki-root-certs  (CONFIRMED, user, 2026-12-15)
Context: D-s3-l3b-8. Both crates are mandatory in the pinned tlsn tree and carry the Mozilla root-store data under CDLA-Permissive-2.0.
Decision: `deny.toml` allows CDLA-Permissive-2.0 through `[[licenses.exceptions]]` for `webpki-roots` and `webpki-root-certs` only, each marked `# D-54`. It is not added to the global allow list.
Consequences: NFR-04, NFR-15, `deny.toml`. Any other crate under that licence needs a new decision.

### D-55: Purchases that match no usable supplier invoice are reported  (CONFIRMED, user, 2026-12-16)
Context: D-s3-l3c-3 ignored a purchase whose tag joins no supplier invoice. A supplier that leaves a sold invoice out of its input, or whose proof for it is unusable (D-s4-l4enclavefacts-2 item 5), or a factor that registers a wrong tag, therefore removed the purchase from every check and nobody was told.
Decision (the user approved points 1 to 3; the field-level shapes under them are the orchestrator's):
1. A purchase in a factor's input is unmatched when its tag (epoch included) equals the tag of no usable invoice. The reason is not disclosed. Every factor with unmatched purchases receives one `AlertContent::UnmatchedPurchase { purchase_ids }` (`AlertKind::UnmatchedPurchase`, `"unmatched_purchase"`) holding its own purchase IDs only, ascending. It has no customer pseudonym and no bucket: the customer of an unmatched purchase is unknown to the enclave. The supplier receives one `AlertContent::UnmatchedSupplier` (same kind, `variant: "supplier"`) per run when any purchase is unmatched, without factor identity, purchase ID or count. A new variant is needed because `SupplierNotice` requires a customer.
2. The outstanding amount of unmatched purchases is added to the program total used for the program concentration limit (FR-REC-05). It is added to no customer's outstanding. The total is then the true program total: omitting one customer's invoices no longer makes the other customers look more concentrated. The larger total also raises the allowed amount, and the omitted customer's own concentration stays unmeasured; the alert of point 1 is what reports it.
3. Residual risk, documented in `docs/trust-assumptions.md` and not closed: a factor that deliberately registers a false tag still avoids the duplicate check.
Consequences: FR-REC-04, FR-REC-05, FR-REC-06, FR-ALR-02, I7; amends D-s3-l3c-3 and closes the open point of D-s4-l4enclavefacts-2 item 5; `docs/wire/canonical-json.md`. I8, I9, I10, FR-REC-07 and FR-REC-08 are unchanged.

### D-s3-l3b-9: zkTLS trust anchor is verifier configuration, never the presentation  (PROVISIONAL, orchestrator ruling 2026-12-15)
Context: an earlier plan had the presentation carry the root DER the prover trusted. A prover-supplied root lets a dishonest supplier create a CA, run a fake portal and prove any status.
Decision: the presentation envelope MUST NOT influence trust. `PresentationVerifier` takes its trusted root certificates from its own configuration as a required constructor input with no permissive default (an empty set rejects every presentation), and checks the server certificate chain and server name of the presentation against them, in addition to the notary signature against the configured notary key. A presentation made against a portal under a different CA is rejected (named test required). Finding from the TLSNotary v0.1.0-beta.1 source (crates/core/src/config/verifier.rs, crates/tlsn/src/verifier.rs): `VerifierConfig` requires a `root_store` (no default; build fails with MissingField) and the notary builds a `ServerCertVerifier` from it, so the notary attests the server chain only against the root store the notary operator configured, and only that it validated at the session time. It does not attest to anything relative to the FactorCheck verifier's roots, and a notary configured with a permissive store (for example `RootCertStore::mozilla()`) would sign sessions against any public CA. The presentation verifier therefore re-validates the disclosed certificate chain against its own roots and does not rely on the notary's store.
Consequences: FR-ZK-03, FR-ZK-04, `docs/trust-assumptions.md`. Requires a frozen-skeleton signature change of `PresentationVerifier::new` (test author red-fix): `new(FactMapping, trusted_roots_pem: &str)`.

### D-s3-l3b-1: TLSNotary pin and MSRV result  (PROVISIONAL)
Context: D-15 pins TLSNotary; D-52 moved the toolchain to stable 1.95.0 because the mpz crates need rustc 1.95.
Decision: `tlsn` is a git dependency pinned by exact tag, `tlsn = { git = "https://github.com/tlsnotary/tlsn", tag = "v0.1.0-beta.1" }` (commit 40a06956, "chore: release v0.1.0-beta.1"), in `crates/adapters/zktls` and `services/notary`; `factorcheck_zktls::TLSN_RELEASE` is `"v0.1.0-beta.1"`. MSRV result: the whole tlsn and mpz tree (tlsn edition 2024, mpz2 `rust-version = "1.95"`, tlsn `rust-toolchain.toml` 1.95.0) builds and its MPC-TLS sessions run on stable 1.95.0; stable 1.90 does not build it. The workspace `rust-version = "1.95"` (D-52) therefore stays. Only the `tlsn` crate is named; everything else of the tree arrives transitively (`tlsn::attestation`, `tlsn::webpki`, `tlsn::rangeset` are re-exports).
Consequences: NFR-04, D-15, D-52, D-53, D-54.

### D-s3-l3b-10: Presentation envelope, verifier checks and error mapping  (PROVISIONAL)
Context: a TLSNotary presentation reveals transcript bytes at committed ranges but does not say which schema field a range is; `VerifyError` has no chain-invalid variant (`AttestationChainInvalid` is the enclave attestation chain, FR-REC-02).
Decision: (a) the stored bytes are an envelope (bincode, fixed ints, strict, magic `FCZKTLS1`) holding the TLSNotary presentation and, per disclosed field, the revealed span (member key through the closing quote of the value) and the value range inside it. The envelope carries no root certificate and no trust input (D-s3-l3b-9). (b) The prover commits and reveals only those spans of the response; the request (including credentials), the status line, headers and every other value stay hidden (FR-ZK-02). (c) `PresentationVerifier::verify` checks in this order: method is `ZkTlsPresentation` (else `MalformedProof`), notary key configured and equal to the key of the presentation (else `NotarySignatureInvalid`), expected host configured (else `ServerNameMismatch`), the attestation signature, the server certificate chain and name against the verifier's own roots at the session time, and the stated name against the expected host (chain or name failure is `ServerNameMismatch`: the one existing variant for the server identity), freshness (`SessionStale` when age exceeds the limit), every span authenticated by the transcript proof and shaped `"key" : "value"` with `key` equal to the last member name of that field's JSONPath (an array-element path reveals the bare value), then `FieldsMismatch` unless the disclosed names equal `expected_fields` as a set. A fact-mapping error other than `Malformed` is `FieldsMismatch` (`Malformed` stays `MalformedProof`). (d) `inspect` verifies only the notary signature and reads session facts; it has no roots and so does not validate the chain, and the server name it returns is the one the presentation states. (e) Accepted limit: the binding between a field name and its place in the page is the last key name, not the full path; the full path is checked by the prover only.
Consequences: FR-ZK-02, FR-ZK-03, FR-ZK-05; `crates/adapters/zktls`.

### D-s3-l3b-11: Notary roots, prover limits and portal adapter error mapping  (PROVISIONAL)
Context: the test author asked how the notary must treat portal roots (D-s3-l3b-9); `Config` has only `port` and `signing_seed`.
Decision: the notary builds its `VerifierConfig` with an empty root store: nothing of the server identity is disclosed to it (the prover reveals no handshake in the MPC verify step), so it attests no chain, signs any session and restricts no portal CA, and `Config` is unchanged. Chain trust is the verifier's alone (D-s3-l3b-9, D-s3-l3b-10). The prover connects to the portal only after MPC preprocessing (portals drop idle sockets), limits a session to 4096 sent and 16384 received bytes, sends `Accept-Encoding: identity` and `Connection: close`, and rejects chunked or content-encoded responses as `Malformed`. A TLS 1.2-only ClientHello answered by a protocol_version alert is `UnsupportedTls`. `PortalAdapter` maps every `VerifyError` of its own presentation to `SourceError::Malformed` (the source answered but the data cannot be trusted; `Unavailable` is reserved for no answer). New direct dependencies: tokio, tokio-util, futures, bincode 1 (already ignored for RUSTSEC-2025-0141 by D-53), serde, serde-saphyr (src-portal), rustls-pki-types, ed25519-dalek (D-41); no archtest allowlist entry was needed.
Consequences: FR-ZK-01, FR-ZK-03, FR-ZK-04, FR-SRC-06; `services/notary`, `crates/adapters/zktls`, `crates/adapters/src-portal`.

### D-s3-l3b-12: archtest accepts hkdf below elliptic-curve  (PROVISIONAL)
Context: tlsn's p256 and k256 enable the `ecdh` feature of `elliptic-curve`, which feature unification turns on for the `elliptic-curve` that `voprf` uses; `hkdf` then appears below `voprf-threshold` and `enclave`. No code of ours uses it, and `hkdf` is already accepted below the `hpke` edge (D-s3-l3chpke-1).
Decision: `crates/archtest/src/lib.rs` `transitive_rule` accepts `hkdf` when it is reachable only through `hpke` or `elliptic-curve`; any other path to it stays a violation.
Consequences: NFR-04; archtest.

### D-s4-l4tidy-1: Cause and fix of the flaky fr_zk_01_notary_shutdown_closes_the_port  (PROVISIONAL)
Context: the test connected to the notary's address after `shutdown()` and required the connect to fail. Run 200 times in 24 parallel processes it failed 4 times with "port still accepting after shutdown".
Decision: reproduced and diagnosed with a temporary print of the connection's local and peer address (not self-connect: the peer was the notary's old address, answered by a different socket). Cause: after the notary releases its port, a parallel test or process that binds port 0 is handed the same number by the kernel, so the probe reached an unrelated listener; the notary was not at fault (its listener lives in the serve future that `shutdown` joins). The test now asserts the same thing with a probe that cannot be fooled by reuse: (1) a client connection held across `shutdown()` is closed by the notary (the protocol bytes the notary may have written are drained, then EOF or reset; a timeout fails), and (2) the port ends up refusing connections, polled for up to 10 s because a foreign listener that took the number is short-lived (a notary that kept its listener would answer for the whole window and fail). Nothing of the assertion is weakened: it still fails for a notary that keeps its port open or does not close its connections. Evidence: 1000 runs of the notary test binary in 32 parallel processes (each running its tests on 8 threads, with the other port-0 servers of the binary) gave 0 failures after the change, against 4 in 200 before. A new test, `fr_zk_01_notary_drop_without_shutdown_releases_the_port`, covers the Drop path.
Consequences: FR-ZK-01; `services/notary/tests`.

### D-s4-l4tidy-2: Which check rejects a presentation under a wrong CA, and how that is proven  (PROVISIONAL)
Context: L3b's verifier could not find a mutation that made `fr_zk_03_presentation_against_portal_under_a_different_ca_is_rejected` discriminate; it only asserted `is_err()` and "not NotarySignatureInvalid".
Decision: the rejection today is the certificate-chain check of the TLSNotary identity proof, which `PresentationVerifier::verify` maps to `ServerNameMismatch` (D-s3-l3b-10): the test's fixture has the right server name, a valid notary signature under the configured key and a fresh session, and the very same bytes verify (`fr_zk_03_wrong_ca_rejection_is_caused_by_the_chain_alone`, `fr_zk_03_trust_comes_only_from_the_verifier_roots_not_from_the_prover`) once the verifier's own roots include the other CA, so the chain is the only difference. No case was found in which production code accepts an untrusted chain, so no blocking bug. The test now pins `Err(ServerNameMismatch)` instead of any error. Mutation evidence (applied temporarily, reverted): a process-wide `static SEEN` that `Prover::new` appends its `trusted_root_pem` to and `PresentationVerifier::new` appends to its roots ("verifier takes roots from somewhere other than its own configuration"; the prover of `p_other` trusts both CAs) makes five tests fail: `fr_zk_03_presentation_against_portal_under_a_different_ca_is_rejected` (names it), `fr_zk_03_wrong_ca_rejection_is_caused_by_the_chain_alone`, `fr_zk_03_a_verifier_never_trusts_roots_it_was_not_given`, `fr_zk_03_trust_comes_only_from_the_verifier_roots_not_from_the_prover` and `fr_zk_03_empty_trusted_roots_rejects_all`. Mutations that merely swap in Mozilla roots or an empty store do not make a wrong CA verify (the wrong CA is in neither), which is why the earlier search found nothing to kill; they are caught by the positive tests (a trusted CA must verify). The verifier's identity failure and a plain name mismatch share one error variant, so which of the two fired is told apart only by the positive control, as above.
Consequences: FR-ZK-03; `crates/adapters/zktls/tests`.

### D-s4-l4tidy-3: Coverage of the L3b files and the regions left uncovered  (PROVISIONAL)
Context: exit gate asks 90 percent line coverage of ed25519.rs, jsonpath.rs, presentation.rs and services/notary/src/lib.rs, or a reason per uncovered region.
Decision: measured with `cargo llvm-cov -p factorcheck-zktls -p factorcheck-notary` after the new tests (before: ed25519 78.3, jsonpath 82.5, presentation 83.2, notary lib 83.8): jsonpath 100.0, presentation 91.9, notary lib 91.3, ed25519 82.6. Reasons for what remains: ed25519.rs, the four `Err` returns for a key of another algorithm, of the wrong length, off the curve, or a signature of the wrong length: `inspect` and `verify` compare the attestation key with the configured notary key first, and a notary key is always a valid 32-byte point (it is derived from a seed), so the signature verifier can only see a malformed key or signature if the TLSNotary decoder let one through; flipping any byte instead yields a decode error or `verify_strict` failure, which is covered. presentation.rs: the TLS 1.3 arm of `inspect` (the prover is TLS 1.2 only, FR-ZK-04), `empty_verifier` and its fallback (roots are cleared in `new` so the first branch always holds), the `attestation` error arm of `verify` (the same attestation was just verified by `inspect`), the `Step::Index` branch and the whitespace trimming of `value_text` (the mock portal serves compact objects, so no stored page has an array-element field or spaces around the colon; the jsonpath side of both is covered). services/notary/src/lib.rs: the successful `run` path (prints and parks forever, covered by the binary test in another process), the `from_std` failure of `serve`, and the certificate-binding arm for a non-1.2 session. The notary file is above 90 on its own; ed25519.rs is the stated exception, and the aggregate over listed files is what D-39 gates.
Consequences: NFR-15; docs/coverage-scope.yaml entries for these files are the implementer's.
### D-s4-l4node-1: node composition crate and its public surface  (PROVISIONAL)
Context: each part was tested in isolation; no composition exists (D-s4-l4c-5, D-s4-l4b-1). `bin/factorcheck` and `crates/harness` must share one.
Decision: new library crate `crates/node` (package `factorcheck-node`). The test author committed a scaffold with `todo!()` bodies (like D-s4-l4a-1); the public names used by `crates/node/tests` are the contract: `NodeConfig::{from_yaml_str, from_path, core, listen}`, `NodeRuntime {clock, signers, rng_seed, logs, warnings, base_dir}`, `Node::{start, api_addr, operator_addrs, stop_operator, derive_tag, fetch, source_ids, tick, delivered_alerts, status, shutdown}`, `NodeStatus`, `AnchorStatus::Unconfigured`, `NodeError` (codes `node.*`), `HttpOperator` (an `OprfOperator` over loopback HTTP), `RemoteServices` (all five driving ports over signed HTTP), `KeyringSigner`, `signers_from_json`, `keyring_from_json`. Clock, `Signer`s and the RNG seed are injected; the library reads no environment variable and no clock. The implementer may add modules, fields and dependencies but not change these names or signatures.
Consequences: FR-API-01, FR-API-02, NFR-09, FR-REG-01, FR-REG-02, FR-REG-05; archtest layer entry and `docs/coverage-scope.yaml` entries are the implementer's.

### D-s4-l4node-2: node configuration file  (PROVISIONAL)
Context: `docs/config-keys.md` covers process-wide keys only.
Decision: one YAML file, unknown keys rejected at every level: `listen` (loopback only, default `127.0.0.1:8080`); `core:` (exactly the keys of `crates/config`, validated by it; `core.features.dev_dealer` is the dev flag, `core.features.accept_simulated_enclave` accepts the simulated enclave); `adapters_dir`, `normalization_dir` (paths; relative ones resolve against `NodeRuntime::base_dir`); `zktls:` with REQUIRED `trusted_roots_pem_file` (an empty or unreadable file refuses to start, no permissive default, D-s3-l3b-9) and REQUIRED `notary_key` (hex32), `notary_addr` (required when `sources` is non-empty); `sources:` list of `{adapter, server_addr, currency, credentials_env}` where `credentials_env` names an environment variable holding a JSON array of `[header, value]` pairs read by the binary, never logged; `operators:` `{epoch, dev_dealer: {whole_key, seed}}` or `{epoch, shares: [{index, share} x3]}`; `signers_file` (JSON object participant id to pseudonym seed, used by `serve`); `scheduler.tick_millis` (0 disables the background tick; `Node::tick` is always available). `Debug` of the config prints no key material. An example lives at `config/node.example.yaml` with the dealer off.
Consequences: NFR-13, FR-REG-01, FR-ZK-03, D-08.

### D-s4-l4node-3: operators in the composition  (PROVISIONAL)
Context: `services/operator` is one process per operator with one share and one program in its config; `OperatorConfig::program` is fixed at construction while programs are created at runtime and `ProgramId` is derived by the app.
Decision: the node starts three real operator services (`factorcheck_operator::Operator` behind `factorcheck_operator::http::handle`, a std `TcpListener` loop each) on distinct loopback ports. Their `ParticipantKeys` resolve a factor pseudonym key from the node's own program and participant repositories across all programs (the pseudonym is derived per program, so it is unique), ignoring the placeholder `OperatorConfig::program`. Shares come from the test-only dealer only when `core.features.dev_dealer` is true (printing `DEALER_WARNING` through `NodeRuntime::warnings`), otherwise `NodeError::DevDealerNotEnabled`; or from three explicit shares, which need no flag and print no dealer warning. The factor client is `Node::derive_tag`: blind once, call the three operators through `HttpOperator`, verify DLEQ against the published share keys, combine through `factorcheck_voprf_client::derive_tag`. One operator down still yields the tag; two down is `NodeError::InsufficientOperators {available, required: 2}` and nothing is registered. The operators' clock is the injected clock; their rng is seeded from `rng_seed`.
Consequences: FR-REG-01, FR-REG-02, FR-REG-05, FR-REG-06, D-08.

### D-s4-l4node-4: HTTP server loop  (PROVISIONAL)
Decision: `factorcheck_http::Server` (std `TcpListener`, thread per connection, no framework): `Server::start(Arc<Api>, SocketAddr) -> io::Result<Server>`, `addr`, `shutdown`; non-loopback bind is `InvalidInput`; request bodies above `MAX_BODY_BYTES` (1 MiB) get 413 without being read; a malformed request line gets 400; every response has `Content-Length` and `Connection: close`. L4b's verifier found the idempotency check-then-run in `Api::serve` is not atomic; the concurrency test in `crates/node` (sixteen simultaneous requests, one key, one effect, identical answers) covers it and the implementer fixes it in the adapter if it fails (for example a per-key in-flight slot).
Consequences: FR-API-01, FR-API-03, NFR-07.

### D-s4-l4node-5: evidence verification in the composition  (PROVISIONAL)  [FINDING]
Context: `App::verify_record` builds the `Expectation` with `expected_host: None`, `expected_fields: []`, `notary_key: None`, so the real `PresentationVerifier` always fails (`NotarySignatureInvalid`). The zkTLS verifier needs per-source host, field names and the notary key, which are configuration, not app data.
Decision: the composition wraps the `EvidenceVerifier` port in a routed verifier that, by `expect.source_id`, selects the `PresentationVerifier` built from that source's adapter YAML (`FactMapping`) and the node's roots, and completes the `Expectation` (host, field names, notary key from `zktls.notary_key`) before delegating. It never relaxes a check: an unconfigured source, a presentation under a root that is not listed or a different notary key fails verification. This is a decorator at the frozen port, not a change to the app. No signed-message verifier exists yet (SRS 7.2 lists one): signed-message evidence fails with `verify.malformed_proof` until it lands; the node tests use real zkTLS evidence only.
Consequences: FR-ZK-03, FR-SRC-06, FR-SRC-07, D-s3-l3b-9.

### D-s4-l4node-6: binary and CLI against a node  (PROVISIONAL)
Decision: `factorcheck serve --config <file>` builds the node with `SystemClock`, signers from `signers_file`, an OS-seeded `rng_seed`, stderr as the warnings sink and the logs through a JSON line sink; its first stdout line is `factorcheck listening on <addr>` (printed only after the API and the operators accept connections). Startup failure prints the error body of `docs/api.md` section 5 on stderr with the `node.*` code and exits 1; a missing `--config` is `cli.usage` (exit 2); an unreadable config file is `node.io`. The use-case commands use `RemoteServices` when `FACTORCHECK_NODE=<addr>` is set, with `FACTORCHECK_KEYRING=<file>` (JSON object participant id to request-signing seed); without `FACTORCHECK_NODE` they answer `port.unavailable` as before; an unreachable node is `port.unavailable` naming the address; an actor with no key in the keyring is `app.unauthenticated` before anything is sent. The `crates/adapters/cli` command tree is unchanged: `serve` is handled by the binary before the CLI parses.
Consequences: FR-API-02, NFR-09.

### D-s4-l4node-7: factor client flow and what the app does not check  (PROVISIONAL)  [FINDING, non-blocking]
Context: `Register` carries the tag the factor's client computed (`commands.rs`, frozen); `register_uc` never checks that the tag came from the operators, and `open_intent_uc` records no intent for quota accounting (the operators' own window does it, FR-REG-06). FR-REG-02 puts blind, evaluate and combine in the factor client, so the app is not skipping a step the spec gives it; but a factor that registers a self-chosen tag bypasses duplicate detection for that purchase. This is a property of the frozen `Register` shape, reported for the orchestrator; it does not need a change for this lane.
Decision: the composition provides the factor client as `Node::derive_tag(&IntentToken, &InvoiceKey, KeyEpoch)`; the intent comes from `POST /v1/purchases/{id}/intents` (signed through the `Signer` port by the app), the tag goes back through `POST /v1/purchases/{id}/registrations`. The tests run exactly this sequence over HTTP.
Consequences: FR-REG-02, FR-REG-04, FR-REG-05.

### D-s4-l4node-8: enclave, HPKE and the missing production pieces  (PROVISIONAL)  [FINDING]
Context: `factorcheck_enclave::Engine` needs an `EvidenceVerification` and an `OperatorProxy`; only test doubles exist. HPKE sealing is real (`HpkeSealer`, `HpkeOpener`).
Decision: the composition provides, inside `crates/node`, an `OperatorProxy` over `HttpOperator` (relay only; the enclave verifies DLEQ and combines itself) and an `EvidenceVerification` that verifies presentations with the same zkTLS verifier and roots as the app and signed messages once a verifier exists; it never returns a grade it did not verify. The enclave runs in simulated mode through `SimEnclave` with `HpkeSealer`/`HpkeOpener` and keys derived from `rng_seed`; the node refuses to start with the simulated enclave unless `core.features.accept_simulated_enclave` is set (`NodeError::SimulatedEnclaveNotAccepted`, FR-REC-09, I11). The anchor publisher stays unconfigured (`AnchorStatus::Unconfigured`, 204 on the anchor route, announced at startup) until Stage 5.
Consequences: FR-REC-01, FR-REC-09, I11, D-41, D-44, D-45.

### D-s4-l4node-9: node test fixtures  (PROVISIONAL)
Decision: the tests share one notary and one TLS 1.2 mock portal per test binary, produce the real zkTLS evidence of INV-1001 once with the shipped `config/adapters/portal-a.yaml` and the same CA and notary key the node is configured with, and use an independently written `Signer` double for the factors (the `Signer` is injected by design, D-42). Nothing stands in for the real app, operators, voprf client, enclave, verifier or server. The hexadecimal request-signing client in `crates/node/tests/node/common/mod.rs` is written from `docs/api.md` section 2, not from `request_signing_message`.
Consequences: all lane IDs.

### D-s4-l4node-10: published share keys, dealer feature gate  (PROVISIONAL)
Decision: `Node::derive_tag` takes each operator's published share key from the configured `KeyShare::public_key()` (the node knows all three shares), not from a network fetch; a requested epoch other than `operators.epoch` is `NodeError::TagDerivation`. The dev dealer sits behind the cargo feature `dev-dealer` (the node's own tests and `bin/factorcheck` tests enable it through a self dev-dependency) in addition to the runtime flag `core.features.dev_dealer`; without the feature, dealer shares are `DevDealerNotEnabled`. `factorcheck_operator::dealer::deal_2_of_3` already prints the test-only warning itself, so with the dealer the warning appears twice (once from the operator crate, once in `NodeRuntime::warnings`).
Consequences: FR-REG-01, FR-REG-02, D-08.

### D-s4-l4node-11: credentials_env is read by the library  (PROVISIONAL)
Decision: `NodeRuntime` has no credentials field and the tests set the named variable in-process, so `Node::start` reads each source's `credentials_env` (a JSON array of `[header, value]` pairs) itself. Errors name the variable, never its value. This deviates from the text of D-s4-l4node-2 ("read by the binary").
Consequences: FR-API-01, NFR-05.

### D-s4-l4node-12: attestation verifier of the operators  (PROVISIONAL)
Decision: the operators verify the enclave with `EnclaveAttestationVerifier` wrapped so that only simulated documents pass (`accept_simulated_enclave: true`, zero PCRs, and every Nitro document refused with `verify.attestation_chain_invalid`). The verifier needs an X.509 root to be constructed; the first certificate of the zkTLS trust roots file is used and never reaches a Nitro chain. A real Nitro root is a Stage 7 setting.
Consequences: FR-REC-09, I11.

### D-s4-l4node-13: routed evidence verifier  (PROVISIONAL)
Decision: `App::verify_record` builds an `Expectation` with no host, no fields and no notary key, so the node wraps the `EvidenceVerifier` in a router that completes the expectation per `source_id` (host and disclosed field names from the adapter YAML, notary key from `zktls.notary_key`) and delegates to one `PresentationVerifier` per source built with the configured roots. A source without a route is `verify.server_name_mismatch`; a signed-message proof is `verify.malformed_proof` (D-5). The in-enclave verification uses the same router. Nothing is relaxed.
Consequences: FR-ZK-01, FR-REC-03.

### D-s4-l4node-14: operator key lookup and stores  (PROVISIONAL)
Decision: the operators resolve a factor pseudonym key through a store-backed `ParticipantKeys` over the same in-memory store as the app: the program named by the intent first, then every program that has an offer (found by scanning the event store). Nonce cache, raw proof store, Prometheus metrics and the unconfigured anchor are in-memory implementations in `crates/node` (no production versions existed). The anchor publisher is `AnchorStatus::Unconfigured`: announced at startup, `latest` is `None` (204), `publish` is `port.unavailable`.
Consequences: NFR-09, FR-REG-05, FR-REG-09.

### D-s4-l4node-15: port.unavailable names the node in the binary  (PROVISIONAL)
Decision: `AppError` carries no text, so `bin/factorcheck` rewrites the `message` of a `port.unavailable` error body to name the node address when `FACTORCHECK_NODE` is set. `FACTORCHECK_KEYRING` is a file path. The `crates/node` layer needs no archtest entry beyond the existing layout test (it stays green).
Consequences: FR-API-02.

### D-s4-l4node-16: server and idempotency hardening  (PROVISIONAL)
Decision: `Server::start_with` accepts any handler so the operators reuse the same HTTP/1.1 listener; bodies over 1 MiB are 413, `Transfer-Encoding` is 400, each connection has a thread and a 30 s read timeout. The idempotency check in `Api::serve` is now atomic per (participant, key): a per-key slot is locked across lookup, execution and store, so 16 concurrent requests with one key have one effect (FR-API-01). This edits `crates/adapters/http/src/lib.rs` (lane L4b file) minimally.
Consequences: FR-API-01, NFR-06.

### D-s4-l4afix-1: Ingest idempotency hash stays count-based  (PROVISIONAL)
Decision: the suspected second defect (hash over actor, program and record count only) is NOT a defect: D-s4-l4a-13 records it as deliberate, because raw proofs of a re-pull differ in capture time. It is left unchanged and no test pins a key-reuse error for equal-length batches. Residual gap against NFR-07 is reported, not fixed in this lane.

### D-s4-l4afix-2: Shared-proof batch returns one id per record  (PROVISIONAL)
Decision: records sharing one proof get the same evidence id; the returned vector keeps one entry per record (docs/api.md does not say otherwise). The evidence is stored once; every record's fact is applied; evidence stored by an earlier command is skipped entirely.

### D-s4-l4wire-1: harness on the real node, test-author scaffold and contract  (PROVISIONAL)
Context: lane s4-l4wire replays scenarios through `crates/node` (real HTTP, real operators, real zkTLS verifier) and supersedes the stand-ins of D-s4-l4d-2 to -4 (the implementer marks those entries amended).
Decision: the test author added scaffold accessors to `Harness` with `todo!()` bodies and `pub struct ProbeResult {factor, attempted, evaluated}`: `invoice_key(&str) -> Option<InvoiceKey>`, `tag_of(offer) -> Option<Tag>` (the tag the real operators gave the registration attempt, also when it was then rejected), `http_requests() -> &[String]` (lines `"<METHOD> <path>"`, no host, port or header), `presentations_verified() -> u64`, `operator_events() -> &[String]` (a line naming `operator-N` and `discarded` for an equivocation), `probe_results() -> &[ProbeResult]`. The private stand-in method was renamed `stand_in_tag` and dies with the stand-in. `Harness::app()` cannot survive (the app is behind the node); no test uses it. Self-tests were red-fixed: `tls: "1.3"` became `"1.2"` (a 1.3-only portal is ErrUnsupportedTls, FR-ZK-04) and st04 and st05 moved from the cXML route to the portal route because signed-message evidence has no verifier (D-s4-l4node-5); the D-47 loader tests derive their cXML variant from st04 by text replacement; proptest cases dropped from 16 to 4 because each case starts a node. New fixtures `w01` to `w09` in `crates/harness/tests/scenarios`.
Consequences: FR-SCN-01 to FR-SCN-04.

### D-s4-l4wire-2: `factorcheck scenario run` and `prove` contract  (PROVISIONAL)
Decision: `scenario run <file> [--markdown]` prints the report (stdout, exit 0); a load or expectation failure prints an error body with a code starting `scenario.` on stderr, exit 1, empty stdout. `prove --adapter <name>` takes `--arg` pairs `adapters_dir`, `portal_addr`, `notary_addr`, `roots_file`, `reference`, `credentials_env` (name of an env var with a JSON array of `[header, value]`); stdout is `{"adapter","server_name","presentation"(lowercase hex)}`; missing arguments are `cli.usage` (exit 2), an unknown adapter a `source.*` code (exit 1), a missing credentials variable names the variable only. Credentials are never printed.
Consequences: FR-SCN-01, FR-ZK-01, FR-ZK-02.
### D-s4-l4nodetests-1: the node never issues the enclave's run intent, so no run can compute  (PROVISIONAL)  [FINDING]
Context: FR-REC-03, FR-REC-04, D-43. `Engine::compute` needs a prior `run_intent` (`EnclaveError::NoRunIntent`), and the port documents `ReconciliationEnclave::run_intent` as the enclave's own intent for the operators. Nothing in `crates/app` or `crates/node` calls it (`grep run_intent` finds only the port, simenclave, the engine and the harness double), so on a real node every run that reaches `compute` ends `Failed` (observed: all inputs accepted with 204, `tick` leaves the run `failed`). The in-enclave verification tests of this lane (`fr_rec_03_node_enclave_route_*`) are red for this reason. With a throwaway wrapper in `crates/node/src/node.rs` (reverted) all of them pass, which also shows the rest of the route is right.
Decision: the composition wraps the `ReconciliationEnclave` it hands to `AppDeps` in a decorator that, in `compute(run)`, first calls `run_intent(run, declared_invoices, expiry, nonce)` and then `compute`. `expiry` is the node clock plus `core.intent_expiry_secs` minus a safety margin (the operators accept at most `intent_expiry_secs` ahead and refuse an expiry in the past), `nonce` comes from the seeded RNG (label `run-intent`), `declared_invoices` is the per-run quota; the host cannot count the invoices of a sealed input, so the quota is the operators' own per-window limit (`core.rate_limit.max_requests`). This is a change in `crates/node/src` only; no frozen interface moves. If the orchestrator prefers the app to call `run_intent` in `advance_run_uc`, that is a change to lane L4a's code and the decorator is then unnecessary.
Consequences: FR-REC-03, FR-REC-04, D-43; tests `fr_rec_03_node_enclave_route_*` of `crates/node/tests/node/fr_rec_03_node_enclave.rs`.

### D-s4-l4nodetests-2: what the in-enclave route can show  (PROVISIONAL)
Decision: `EnclaveVerification` maps every `VerifyError` to one ignored item (`ReconciliationError::InvalidInput`, and `usable_invoices` then drops the item), so the `verify.*` code is observable only through the application route (`POST /v1/evidence/{id}/verify`, 422 with the documented code). The in-enclave tests therefore assert the effect of a rejection: the I8 over-advance alert a factor receives in its own sealed output exists with genuine evidence and is absent for each rejected proof, and the run still completes (FR-REC-03). Both routes share one `RoutedVerifier`; the two sets of tests use the same rejection classes. The `proof.method != ZkTlsPresentation` guard of `RoutedVerifier` is an equivalent mutant: the zkTLS `PresentationVerifier` itself answers `verify.malformed_proof` for another method, so removing the guard changes no observable behaviour (defense in depth, kept).
Consequences: FR-ZK-03, FR-REC-03.

### D-s4-l4nodetests-3: coverage regions left uncovered, with reasons  (PROVISIONAL)
Decision: `bin/factorcheck/src/main.rs` lines of `StderrLogs` and the `Ok` arm of `serve` (the `println!` and the park loop) are reached only in a `serve` process, which runs until killed; a killed process does not flush its coverage counters, so they are exercised by tests but not counted. `crates/node/src/remote.rs` `latest_anchor` with `Some` (signature parsing) needs a configured anchor publisher, which this node does not have (D-s4-l4node-14: `AnchorStatus::Unconfigured`), and the `Integrity` answers for a body that is not JSON need a misbehaving server. Measured with the run-intent decorator of D-s4-l4nodetests-1 in place: verify.rs 92.9%, main.rs 91.6%, remote.rs 93.6%, rng.rs 100%.
Consequences: NFR-15 scope for lane s4-l4nodetests.

### D-s4-l4facts-t1: what the l4facts tests fix and what they leave to the implementer  (PROVISIONAL, test author)
Context: FR-ZK-03, FR-ZK-05, FR-SRC-01, FR-SRC-02, FR-INV-01, FR-FIN-03, I1, I2; fraud F1. `ingest_uc` applies the client-supplied `record.fact` with a grade from the claimed method and the claimed `captured_at` before any verification, and `verify_record` discards `VerifiedFacts`.
Decision: the tests fix the outcome, not the arrangement. (1) For `ZkTlsPresentation`, `EnclaveConnector` and `SignedMessage` the customer facts, the capture time and the grade of an invoice come only from `VerifiedFacts` of a successful verification; an invoice that exists has only verified evidence behind it. (2) A submitted fact (any field of `InvoiceFact`, `StatusFact`, `CreditFact`, including customer, reference and PO) that is not among the verified facts is refused with the existing code `verify.fields_mismatch` (HTTP 422, `AppError::Verify(VerifyError::FieldsMismatch)`), at ingest or at verify. (3) A submitted `captured_at` that differs from the verified one is either refused or replaced; the stored evidence and invoice capture time is the verified one, and the evidence goes stale by it (D-03). (4) Garbage or foreign proof bytes claiming a proof-carrying method open no invoice and change none, with no verify call at all; a proof that fails verification keeps its `verify.*` code (existing node tests keep ingest 201, verify 422). (5) `Unverified` keeps D-05 grading (B over a customer-side source, C otherwise) and its facts still take effect at ingest; it cannot meet a grade-A minimum. No new error code, no change to `crates/ports`.
Test infrastructure: `StubVerifier` of `crates/app/tests/app/common/doubles.rs` now returns, for a proof registered with `prove` (`World::records` and `shared_proof_records` register the genuine facts), exactly those facts and that capture time; an unregistered proof proves no facts. Existing evidence tests that read the invoice straight after ingest now verify first (red-fix, FR-INV-01, I1).
Consequences: tests `crates/app/tests/app/fr_zk_03_facts_from_proof.rs`, `crates/node/tests/node/fr_zk_03_node_facts.rs`. Out of this lane's paths and affected: `crates/harness` `AcceptingVerifier` returns no facts and `expect.now`, so golden scenarios that apply facts from evidence need it to return the facts and capture time of the proof.

### D-s4-l4facts-1: ingest verifies read-only and compares, facts are applied at verify and at offer  (PROVISIONAL)
Context: FR-ZK-03, FR-ZK-05, FR-SRC-01, FR-INV-01, FR-FIN-03, I1, I2; fraud F1. `ingest_uc` applied the client-supplied fact with the claimed grade and capture time before any verification, and `verify_record` discarded `VerifiedFacts`.
Decision: for ZkTlsPresentation, EnclaveConnector and SignedMessage, ingest stores the evidence Pending (SRS 5.2, ingest then verify is kept) but runs the `EvidenceVerifier` once, read-only. If the proof verifies, every submitted fact must be among `VerifiedFacts.facts`, otherwise the whole ingest is refused with the existing `verify.fields_mismatch` (422, nothing stored); the stored capture time is the verified one, not the claimed one. If the proof does not verify, the evidence is stored Pending with no effect on any invoice (ingest still answers 201, verify later answers the `verify.*` code and the record is Rejected). The facts applied to invoices are the verified facts (all of `VerifiedFacts.facts`), applied by `verify_record` (POST /verify) and inside `submit_offer`, with grade `assign_grade(method, source_type)` and the verified capture time. `submit_offer` verifies and applies pending evidence BEFORE `check_offer`; a failed verification rejects the purchase with `EvidenceFailed` as before. A lazily stale verified record at offer is a failed verification (`verify.session_stale`). Evidence of another program is `app.not_found` at offer (the evidence id is bound to the program), and only evidence behind the invoice counts for its grade check. A record whose stored capture time differs from the verified one is refused at verify (`verify.fields_mismatch`). Verify of a Rejected record answers 422 with the code its proof fails for. Method Unverified is unchanged (D-05, B over a customer-side source, C otherwise; its facts apply at ingest).
Consequences: FR-ZK-03, FR-SRC-01, FR-INV-01, FR-FIN-03, I1, I2. No new error code, `crates/ports` untouched.

### D-s4-l4facts-2: evidence to program lookup is in memory  (PROVISIONAL)
Decision: `EvidenceRecord` stores no program and the frozen ports have no lookup, so POST /verify (which carries no program) finds the program from the in-memory index written at ingest (same style as D-s4-l4a-12). After a restart, verifying a pending proof-carrying record answers `app.not_found` until it is ingested again; nothing is applied from a request in that case.
Consequences: FR-INV-01.

### D-s4-l4facts-3: facts of other evidence from the same source instant  (PROVISIONAL)
Decision: facts now arrive one evidence at a time, so the batch stamps of D-s4-l4a-11 no longer see the sibling facts. When an invoice already stores a capture time within 8 ms at or after the fact's own capture time, the fact is applied one millisecond after it (the same strictly-newer rule of D-02, stamp window 8 ms), so the status proof of an invoice captured at the same instant as its invoice proof still applies. A proof older than that never overrides a newer fact.
Consequences: FR-INV-01, D-02.

### D-s4-l4facts-4: what an Unverified proof can do today (report, unchanged)  (PROVISIONAL)
Decision: an Unverified customer-side record opens an invoice at ingest with grade B; an offer on it fails `financing.grade_below_minimum` under the default grade-A program; in a grade-B program `check_offer` passes and `verify_record` then answers `verify.malformed_proof` with the real RoutedVerifier (it verifies only ZkTlsPresentation), so the purchase ends Rejected. An Unverified proof never reaches an active purchase through verify.
Consequences: golden scenarios 9 and 12 need the cXML route.

### D-s4-l4facts-5: harness verifier returns the facts of the proof the mock source built  (PROVISIONAL)
Decision: `crates/harness` `AcceptingVerifier` is out of this lane's paths, but the new FR-ZK-03 comparison made every golden scenario with portal or cXML evidence fail with `verify.fields_mismatch`. The mock sources now register, per proof bytes, the fact the proof discloses and its session time; the verifier returns exactly those (an unregistered proof proves no facts). The verifier is still the harness double and the real verifier is not replaced by it for any test that asks for the real one.
Consequences: FR-ZK-03, golden scenarios.


### D-s4-l4enclavefacts-1: EvidenceVerification returns the proven facts, not only a grade  (PROVISIONAL)
Context: FR-REC-03 says the enclave uses only facts with sufficient grade. `EvidenceVerification::verified_grade` returned a grade, and `usable_invoices` then used the `InvoiceEntry` values the supplier typed; `crates/node/src/verify.rs` dropped the `VerifiedFacts` with `.map(|_| assign_grade(..))`. A supplier with genuine proofs could therefore misstate the approved amount, paid amount, paid date, status or payment reporting and suppress `OverAdvanceDetected`, `RemittanceBreakDetected` or `EarlyRepaymentFlag`. Orchestrator ruling: changing the domain trait is allowed for this defect; `crates/ports` does not change.
Decision (changed signatures, all in `factorcheck_domain::reconciliation`; the tests are written against exactly this):
- `EvidenceVerification::verified_grade(&self, &EvidenceItem) -> Result<EvidenceGrade, ReconciliationError>` is REPLACED by `verified_evidence(&self, &EvidenceItem) -> Result<VerifiedEvidence, ReconciliationError>`.
- new `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct VerifiedEvidence { pub grade: EvidenceGrade, pub captured_at: Instant, pub customer: CustomerId, pub invoice_key: InvoiceKey, pub paid_status_reported: bool, pub approved: Option<Money>, pub status: Option<VerifiedStatus> }`: everything the proof established; `captured_at` is the verified session or message time, `customer` and `invoice_key` are the ones derived from the verified customer, PO and reference with the customer's normalization profile (the same derivation as `derive_invoice_key` at ingest), `paid_status_reported` is the source's configuration (D-47).
- new `#[derive(Debug, Clone, Copy, PartialEq, Eq)] pub struct VerifiedStatus { pub status: InvoiceStatus, pub paid: Option<Money>, pub paid_date: Option<Date> }`.
- `evaluate`, `RunParams`, `InvoiceEntry`, `EvidenceItem` and every wire shape are unchanged. `EvidenceItem.paid_status_reported` stays on the wire but is ignored by the checks.
- Implementers of the trait change: `crates/node/src/verify.rs` (`EnclaveVerification`, which maps the `VerifiedFacts` of the routed verifier: `CanonicalFact::Invoice` gives `approved`, `CanonicalFact::Status` gives `status`, `paid_amount`, `paid_date`), and the test doubles (`FakeVerifier` in `crates/domain/tests/recon`, `TestVerifier` in `crates/enclave/tests/suite` and `crates/adapters/simenclave/tests/suite`).
Consequences: FR-REC-03, FR-SRC-02, I8, I9, FR-REC-07, FR-REC-08.

### D-s4-l4enclavefacts-2: how an InvoiceEntry is checked against its verified items  (PROVISIONAL)
Decision (the checks I8, I9, I10, FR-REC-07, FR-REC-08 and concentration use the PROVEN values; the entry's claims are used only as listed):
1. An evidence item is usable when it verifies, its grade is at least `min_grade`, and its verified `invoice_key` equals the entry's `invoice_key`. An entry with no usable item is dropped as before.
2. The invoice is attributed to the customer the usable items name (`VerifiedEvidence.customer`), not to the section it was filed in: the pseudonym of an alert is the proven customer's. Opening and closing receivables stay per claimed section (I10 inputs the supplier states).
3. Per field the value comes from the newest usable item (by VERIFIED `captured_at`, never the item's claimed time; order independent) that states it: `approved` from the newest item with `approved`; status, paid amount and paid date from the newest item with `status`. A field no usable item states is NOT taken from the claim: approved is 0, status is Unknown (payment state Unknown, FR-REC-07), paid is 0, paid date is absent (a Paid invoice without a proven date is Unknown, never a break). `paid_status_reported` comes from the item that gave the status. Items below the minimum grade state nothing.
4. `credited` has no source that proves it (the portal mapping has no credit field): the claimed amount is accepted, because a credit only lowers the open amount, which works against the supplier in I8. Residual risk: a supplier that understates a real credit; reported, not closed.
5. Where dropping is unavoidable: (a) no usable item (nothing proven); (b) the proven key differs from the entry's key: the tag of the proven key was never derived (tags come from the claimed keys), so the entry cannot be joined; the purchases on the proven key stay unjoined if no other entry carries it. Both drop the invoice; what then happens to purchases that match no usable invoice is the PENDING decision D-55 and is not implemented here.
Consequences: FR-REC-03, FR-SRC-02, I8, I9, I10, FR-REC-07, FR-REC-08.

### D-s4-l4enclavefacts-3: the source type comes from node configuration  (PROVISIONAL)
Decision: `RoutedVerifier` (crates/node/src/verify.rs) holds the source type of each route (a portal adapter is `SourceType::CustomerPortal`) and rejects an `Expectation` whose `source_type` differs with `VerifyError::ServerNameMismatch` (`verify.server_name_mismatch`, the code for a source the node has no matching route for). The grade is then derived from the configured type. Both routes use the one verifier, so the application route (`POST /v1/evidence/{id}/verify`) and the in-enclave route reject a different claim.
Consequences: FR-SRC-02, FR-ZK-03.

### D-s4-l4enclavefacts-4: declared_invoices and what the enclave can enforce  (PROVISIONAL)  [REPORT]
Context: D-43 defines `declared_invoices` as the number of invoices declared for the run; D-s4-l4nodetests-1 passes the operators' hourly request limit because the host cannot count the invoices of a sealed input.
Finding: the enclave can, without a ports change, because it decrypts the supplier input. `Engine::derive_tags` already counts the distinct invoice keys and refuses a run whose `declared_invoices` is below it (`EnclaveError::QuotaTooSmall`); `Engine::run_intent` could additionally sign the count from the decrypted supplier input (distinct keys) instead of the host's number whenever a supplier input is present, so that the operators see the true count and a host-supplied rate limit cannot widen or narrow it. That changes `run_intent` semantics that tests of lane L3c pin (`fr_rec_04_tag_join` asserts the passed value is signed and refused when too small), so it is NOT implemented in this lane and no test pins it; it needs an orchestrator ruling.

### D-s4-l4enclavefacts-5: node.rs wiring and tie-breaks  (PROVISIONAL)
Decision: `crates/node/src/node.rs` gets the minimal wiring the verifier needs outside the owned `verify.rs`: `Route` carries `source_type: SourceType::CustomerPortal` and the adapter's `paid_status_reported`, and `EnclaveVerification` gets a clone of the loaded normalization profiles. In `EnclaveVerification`, a proof whose Invoice or Status facts name different keys, that has two Invoice or two Status facts, or whose customer has no profile fails verification (the item is ignored). Engine tie-breaks for equal verified `captured_at` use the values, so the result never depends on item order. An invoice proven for a customer without a claimed section becomes a customer with opening and closing receivable 0.
Consequences: FR-REC-03, FR-SRC-02, I10.

### D-s4-l4wire-3: presentations are recorded once at the scenario instant under libfaketime  (PROVISIONAL)
Context: the proof's own session time must equal the scenario time, so the real `PresentationVerifier` can check freshness against the injected clock (TIME RULING; a December-2026 presentation under a March-2026 scenario clock, which would pass with a negative age, is rejected).
Decision: `scripts/record-presentations.sh` builds `record-presentations` (`crates/harness/src/bin`), then, for every distinct (reference, PO, status, amount, paid date, instant) that the scenarios in `crates/harness/tests/scenarios` need (`record-presentations plan`), runs the real prover, the real notary (seed `[7;32]`) and the mock portal under `TZ=UTC FAKETIME_DONT_FAKE_MONOTONIC=1 /usr/bin/faketime -f '<instant>'`: the wall clock is frozen at the scenario instant and the monotonic clock stays real, so the tlsn stack keeps working (verified with the real prover; the default `faketime` form ticks and reads the local zone, and the `@... x0` form stops `sleep`). The recorder refuses to run unless the system clock equals the instant. Output in `testdata/presentations`: `ca.pem`, `portal-cert.pem`, `portal-key.pem`, `notary.pub`, and `page-<hash>.json` (the `SourceRecord`s of one page). Replay needs no faketime: it reads the files (directory `FACTORCHECK_PRESENTATIONS` or `testdata/presentations` relative to the crate), starts a node whose zkTLS verifier trusts that CA and notary key, and the node's real verifier checks the proof against the injected clock. Only a TLS 1.3 portal and an invoice the customer does not have use the live prover at replay time (both end in `source.unsupported_tls` or `source.unavailable`, no presentation, so no clock is involved).
Consequences: FR-SCN-01, FR-ZK-03. Scenarios whose invoice amounts are generated at test time (the proptest generators of `fr_scn_03_metrics` and `fr_scn_04_determinism`) cannot have a recording; see the test_wrong report.

### D-s4-l4wire-4: world on the real node, explicit key shares, observed HTTP  (PROVISIONAL)
Decision: the world is `Node::start` with explicit Shamir shares (degree 1, x = 1, 2, 3, seeded) so the dev dealer is never enabled; `accept_simulated_enclave: true` because the enclave is the simulator (FR-REC-09). Every use-case call goes through `RemoteServices` signed over HTTP via a loopback forwarding proxy that records `"<METHOD> <path>"` (no host, port, query or header) so `http_requests()` is observed traffic and reports never carry an address. Tags come from the real operators through `factorcheck_voprf_client::derive_tag` over `HttpOperator` endpoints with the factor's real `KeyringSigner`; rng, identities and nonces are seeded from the scenario id. The node's configured source `server_addr` is a placeholder (the supplier side proves itself, so `node.fetch` is not used).
Consequences: FR-SCN-01, FR-SCN-04, D-08.

### D-s4-l4wire-5: what the mock portal can show, credits, paid view  (PROVISIONAL)
Decision: the mock portal has fixed fields (status, amount, due date, no payment fields) and the shipped `portal-a` adapter has none for paid amount or date. The harness adds the adapter `crates/harness/adapters/portal-a-paid.yaml` (same host and request) that reads `amount` as the paid amount and `due_date` as the payment date; a paid or partially paid invoice is shown through it. A credit note is modelled as a reduced approved amount in the next presentation (`amount = approved - credit`) and the Markdown report says so in a "Modelling notes" section; the JSON report schema is frozen and carries no note. Approved different from paid, and the `scheduled` status (no status-map entry), are not representable and give `source.unmapped_status`.
Consequences: FR-SCN-01 customer events; golden scenarios with credits report the modelling.

### D-s4-l4wire-6: reconciliation round trip, clock and fresh proofs  (PROVISIONAL)
Decision: `schedule_run` schedules over HTTP, fetches the attestation, and every participant seals its input (supplier `SupplierInput`, factors `FactorInput`) with `HpkeSealer` to the attested key and posts it; the node computes in simulated mode; each participant opens its own output with its reply key. The scheduler starts collecting only the day after the period end and the enclave verifies every proof against the clock at compute time, so a run scheduled earlier on its last day runs with the clock at the period close and the supplier proves again, from the recording made at that instant, where a portal proof would be older than the freshness limit then; the old proofs stay in the input. Factor `outstanding = max(0, advance - receipts)`. A run that does not publish is `reconciliation.invalid_input`. F3 is detected from an opened `over_advance_detected` alert naming a purchase on the invoice, F4 from `remittance_break_detected` or `early_repayment_flag`; the point is `at_reconciliation`, otherwise `undetected`. The report's alert list is the union of `GET /v1/alerts` per participant and the opened outputs. `simulated: true` marks only `schedule_run` rows.
Consequences: FR-SCN-01, FR-REC-01, FR-REC-06.

### D-s4-l4wire-7: probe against the operators' quota  (PROVISIONAL)
Decision: `probe` signs one intent per guess with the factor's `KeyringSigner` and derives the tag at the three real operators, counting the guesses evaluated; the operators' rate limit (1000 per 3600 s) refuses the rest. The operators find a pseudonym key only in programs that already hold an offer (`crates/node/src/infra.rs`, `known_programs`), so a probe in a program with no offer first has the supplier submit the offer a real probing factor would hold (not registered, no tree change). That limitation is a node issue: a member factor is refused by the operators until some offer exists in the program.
Consequences: FR-REG-06, scenario 11.

### D-s4-l4wire-8: non-portal sources and what scenarios 9 and 12 still need  (PROVISIONAL)  [AMENDED D-s4-l4cxml-8: no signed-message verifier is needed for the cXML half]
Decision: bank, factor book, supplier and cXML or UBL records are sent honestly as `EvidenceMethod::Unverified` (grade B on the customer side, D-05); no grade is faked. The cXML half of golden scenarios 9 and 12 needs (a) a signed-message evidence verifier for cXML in the node's `RoutedVerifier` (D-s4-l4node-5; today only `ZkTlsPresentation` verifies), (b) a cXML source adapter and a mock cXML network that produce signed messages with `paid_status_reported = false` (D-47), and (c) recordings or a signing key the replay can verify at the scenario instant. Until then those scenarios run their portal half only.
Consequences: golden scenarios 9 and 12, D-s4-l4facts-4.

### D-s4-l4wire-9: `factorcheck prove` runs the prover only  (PROVISIONAL)
Decision: the notary key is not a `prove` argument, so the delegate (`bin/factorcheck/src/delegates.rs`) runs the zkTLS prover with the adapter's request and prints `{"adapter","presentation","server_name"}`; verification is the node's (FR-ZK-03). A missing argument is `cli.usage` and the binary exits 2.
Consequences: FR-ZK-01.

### D-s4-l4wire-10: D-55 untouched  (PROVISIONAL)
Decision: nothing in this lane implements D-55 (reconciliation of purchases that match no usable supplier invoice, tag origin); the replay's sealed inputs list only invoices that have a portal proof.
Consequences: none.

### D-s4-l4wire-11: crates/harness/src/lib.rs not listed in coverage scope  (PROVISIONAL)
Decision: lib.rs holds only `mod` and `pub use` lines, no instrumented code, so llvm-cov omits it and scripts/coverage-scope.sh fails any listed file missing from the report. It is removed from docs/coverage-scope.yaml; every file with code stays listed (no exclusion of code).
Consequences: NFR-15.

## D-s5-l5a-1: anchor-evm public API  (PROVISIONAL)
Decision: `crates/adapters/anchor-evm` exports `EvmAnchor::connect(AnchorEvmConfig) -> Result<EvmAnchor, PortError>` (eager: checks the chain id and that the contract address holds code), `impl Anchor for EvmAnchor` (`Sync`, callable from any thread and from inside a tokio runtime of either flavour; the adapter owns its own runtime or thread), `AnchorEvmConfig { rpc_url, chain_id, contract: [u8;20], sender: SenderKey, receipt_timeout: Duration }`, `anchor_digest(chain_id, &contract, &AnchorProposal) -> [u8;32]`, `SenderKey::{from_hex, from_env, from_file}` (Debug never prints the key) and `Deployment::load(&Path) -> Result<Deployment{chain_id, address: Option<[u8;20]>}, PortError>`. The test author committed a `todo!()` scaffold of these in `src/lib.rs`. `TxRef` is `0x` plus 64 lowercase hex digits of the transaction hash.
Consequences: FR-ANC-04.

## D-s5-l5a-2: anchor-evm error mapping  (PROVISIONAL)
Decision (PortError carries no text, so the code is the signal): wrong chain id `InvalidArgument`; no contract code at the address `NotFound`; RPC unreachable `Unavailable`; receipt wait exceeded `Timeout`; contract `BadNonce` `Conflict`; `SizeNotIncreasing` `InvalidArgument`; `TooFewSignatures`, `UnknownSigner`, `SignersNotAscending`, `BadSignature` `Integrity`. Rejected publications leave chain state unchanged.
Consequences: FR-ANC-04.

## D-s5-l5a-3: publish after an RPC or receipt timeout  (PROVISIONAL)
Decision: `publish` returns only after the transaction is mined and successful. If the receipt does not arrive within `receipt_timeout` it returns `Timeout` (the transaction may still be mined). Retrying the same `SignedAnchor` is safe: if the chain already holds exactly that anchor as the latest of the program (epoch, size, root, nonce equal), `publish` sends nothing and returns `Ok(TxRef)` of the recording transaction found from the `AnchorPublished` log. Any other anchor with a used nonce stays `Conflict`, so a replay of an older anchor is rejected and only the identical latest anchor is idempotent. `latest` recovers the signatures from the calldata of that transaction (the contract stores no signatures).
Consequences: FR-ANC-04, I6.

## D-s5-l5a-4: deployment files  (PROVISIONAL)
Decision: `contracts/deployments/anvil.json` and `base-sepolia.json`, each `{"network","chain_id","contract":"LogAnchor","address"}`. Anvil: chain 31337, address `0x5FbDB2315678afecb367f032d93F642f64180aa3` (first contract of Anvil account 0 on the fixed mnemonic, reproduced by `contracts/script/DeployLogAnchor.s.sol`). Base Sepolia: chain 84532, `address: null` until the user-run broadcast (D-17). No other files, no key material.
Consequences: FR-ANC-04.

## D-s5-l5a-5: sender key configuration  (PROVISIONAL)
Decision: the sender key (gas only, never an operator key) is read by `SenderKey::from_env(var)` or `from_file(path)`; missing variable or file is `NotFound`, malformed hex or wrong length `InvalidArgument`. Tests use the public Anvil development keys only (marked as such in `tests/fr_anc_04/common.rs`); production source embeds no key.
Consequences: FR-ANC-04, NFR-05.

## D-s5-l5a-6: ABI file tied to the source  (PROVISIONAL)
Decision: the ABI is checked in as `crates/adapters/anchor-evm/abi/LogAnchor.json` (output of `forge inspect LogAnchor abi --json`); alloy `sol!` generates the bindings from that file; a test fails when it differs (order-insensitive) from a fresh forge build. alloy is added with `default-features = false` and only the features needed.
Consequences: FR-ANC-04, D-41.

## D-s5-l5a-7: implementation choices of the anchor-evm adapter  (PROVISIONAL)
Decision: (1) The adapter owns a one-worker tokio runtime; each call is spawned onto it and the caller blocks on a std channel, so it works from plain threads and inside `current_thread` and `multi_thread` runtimes. (2) Nonce management reads the pending transaction count on every send (alloy `SimpleNonceManager`) and send steps are serialised by a lock, because the caching manager strands later transactions after a reverted estimate. (3) An in-flight map keyed by (program, epoch, size, root, nonce) lets an immediate retry await the original transaction rather than resend; it is a cache only, the chain is the source of truth. (4) `latest` and the idempotency check find the `AnchorPublished` log with `eth_getLogs` from block 0 and recover signatures from the transaction calldata; a transaction that is not a direct `publish` call to the contract is `Integrity`. A public RPC that limits the log range would need a start block in the deployment file (not needed on Anvil; open for Base Sepolia). (5) A transaction mined with status 0 maps to `Conflict`; an unrecognised RPC error maps to `Unavailable`; plain RPC calls time out after 30 s with `Timeout`. (6) alloy features: provider-http, signer-local, sol-types, json-abi, json, network, rpc-types-eth, reqwest (plain; TLS via D-s5-l5a-8).
Consequences: FR-ANC-04, D-41.

## D-s5-l5a-8: cargo-deny advisory RUSTSEC-2024-0436 and TLS provider  (PROVISIONAL)
Decision: (1) `paste` 1.0.15 (unmaintained notice, no vulnerability) arrives through alloy `sol!` (syn-solidity). It is a proc-macro helper that runs at compile time only (evidence: `cargo tree -i paste` ends in `syn-solidity` -> `alloy-sol-macro-expander` -> `alloy-sol-macro`, all compile-time), so the notice is ignored in `deny.toml` with that reason. (2) alloy's `reqwest-rustls-tls` feature pulls rustls with aws-lc-rs next to the ring that the TLSNotary tree enables, and rustls then cannot pick a process default (the mock-portal TLS tests failed). The adapter therefore depends on reqwest with `rustls-no-provider`, keeping ring as the single provider (installed by `EvmAnchor::connect` unless the process already has a default); https RPC endpoints (Base Sepolia) use it.
Consequences: FR-ANC-04, NFR-15, D-41.

### D-s5-l5b-1: Operator anchor co-signing state and rules  (PROVISIONAL)
Context: `AnchorCoSigner::cosign` (frozen) receives only the `AnchorProposal`; FR-REG-09 says each operator verifies a consistency proof from the previous anchored root; the previous root must not come from the proposer.
Decision: each operator keeps its own persistent state (file at `anchor.state_dir`, one per operator, no key material) holding the last anchor it signed (program, epoch, size, root, nonce) and the chain id and contract it was written for, and reads its own copy of the tag log (a `TagLogStore`). On a request it (1) refuses a program or epoch other than its own, (2) recomputes the root at `size` from its own log and refuses a mismatch or a size its log has not reached, (3) refuses `size` that is not strictly greater than the last signed size and refuses a nonce other than last nonce + 1 (first anchor: nonce 1), (4) takes the consistency proof from its own log between its last signed (size, root) and the new one and verifies it (RFC 9162, domain verifier) against its own stored root, never against a root supplied by the proposer, and (5) records the new state durably before returning the signature. An identical repeat of the last signed proposal is answered again with the same (deterministic) signature. A first anchor has no previous state: it is accepted when the root equals the operator's own recomputation and nonce is 1 (trust on first use of its own log). A restart reloads the state; a missing file is a first run; an unreadable, truncated or foreign-domain (other chain id or contract) state file fails closed (`PortError::Integrity` at open), never a silent fresh start.
Consequences: tests `services/operator/tests/cosign`. The `consistency_proof` field of `docs/api.md` is optional and ignored by the operator (it obtains the proof itself). Open owner question: lost state file plus a different history lets an operator sign nonce 1 again; cross-checking `Anchor::latest` on restart would close it and is left to the user.

### D-s5-l5b-2: Nonce pinning and its liveness cost  (PROVISIONAL)
Decision: following the stage exit gate literally, an operator never signs two different roots for one nonce, even when the first signed anchor was never published. Consequence to review: if fewer than two operators signed nonce n for root R and new leaves arrive before the others return, the operators that signed refuse the new root at nonce n until the proposer asks again for (size, root) of R. The application proposes the current head, so this can stall anchoring until the chain advances. Tests (`fr_reg_09_cosign_never_signs_two_different_roots_for_one_nonce`) pin the strict rule; the exit-gate scenarios add no leaves between failed and later attempts. Open owner question: allow re-signing for a nonce the chain has not consumed once the chain shows nonce n unused and the operator reads it from the chain (needs a read-only chain handle in the operator).

### D-s5-l5b-3: Co-sign route answers and client  (PROVISIONAL)
Decision: `POST /v1/operator/anchor-sign` answers 200 `{signer, signature}` (hex, 20 and 65 bytes, `r || s || v`, v 27 or 28, low-s, EIP-712 digest of `docs/wire/anchor.md` for the operator's configured chain id and contract), 409 `port.integrity` for every refusal, 400 `port.invalid_argument` for a malformed body, 503 `port.unavailable` when no anchor signer is configured or the log cannot answer. The client `HttpCoSigner::new(addr, signer_address, timeout)` lives in `crates/adapters/voprf-client` (`AnchorCoSigner`), maps 409 to `Integrity`, transport failures and 5xx to `Unavailable`, a silent peer to `Timeout`, and rejects any answer whose signer differs from the configured address or whose signature is malformed with `Integrity`.

### D-s5-l5b-4: Co-sign route authentication  (PROVISIONAL)
Decision: the route needs no participant signature or intent. Reason: it carries no authority; the operator signs only what its own log and its own persistent state support, so a forged or replayed request can at most obtain a signature the operator would give anyone, over a root that is already public (FR-REG-10). Every operator endpoint of D-12 is authenticated by a signed intent that meters a quota; anchor signing has no quota to meter. Repeated identical requests are idempotent.

### D-s5-l5b-5: Node `anchor:` configuration and the no-chain case  (PROVISIONAL)
Decision: `anchor:` (strict keys, all required except `receipt_timeout_secs`): `rpc_url` (http or https), `chain_id`, `contract`, `sender_key` (gas payer), `state_dir`, and `operators` with exactly indexes 1, 2, 3 and a secp256k1 `key` each. Keys are distinct from each other, from the sender key and, when explicit shares are given, from the VOPRF shares (D-09: separate keys); errors name the key and never the value. Development keys come from this section only (the public Anvil keys in tests); there is no dealer-derived anchor key. The node connects at start and refuses to start on an unreachable chain, a chain id mismatch or an address without the contract; it never falls back to a no-op publisher. A configuration with no `anchor:` section keeps the current explicit no-chain behaviour: `AnchorStatus::Unconfigured` and the startup notice. A configured node reports any other `AnchorStatus` and prints no no-chain notice.
Consequences: tests `crates/node/tests/node/fr_reg_09_node_*.rs`. The HTTP flow produces one leaf per program (one invoice), so the node-level anchor tests anchor a log of size 1; the chain of several anchors is tested at the operator against a real tag log.

### D-s5-l5b-6: Implementation choices of the co-signer, state and node wiring  (PROVISIONAL)
Decision: (1) The operator's state file holds one record per program (the last anchor signed for it), so a node whose log holds several programs anchors all of them; the rules of D-s5-l5b-1 apply per program. Layout: magic, chain id, contract, record count, records sorted by program, keccak256 checksum; any other layout or a duplicate program fails closed. (2) A standalone operator is bound to its configured program (D-s5-l5b-1 step 1); an operator embedded in a node (`Operator::with_anchor_signer_for_all_programs`) is not, because the node's operators know no program (their `OperatorConfig` program is a placeholder); the log (an unknown program has no root, so `Integrity`) and the per-program state are the authority there. The epoch is still checked. (3) Each embedded operator keeps its state in `anchor.state_dir/operator-N-anchor.state` and reads the node's tag log through the `TagLogStore` port. (4) `anchor.receipt_timeout_secs` defaults to 120 and must be positive; the node waits 10 s for one operator's co-signature, then treats it as unavailable. (5) Parse errors of the node configuration are cut to their first line: the parser appends a snippet of the source, which can contain keys. (6) `factorcheck_anchors_published_total` and `factorcheck_anchor_lag_seconds` are rendered as 0 before their first update, so a lag alert never meets a missing series. (7) The standalone operator binary has no tag-log access and no anchor key wiring, so it answers 503 on the co-sign route; only node-embedded operators co-sign (the one-process composition of D-s4-l4node-1).
Consequences: FR-REG-09, I6, NFR-05.

### D-s5-l5c-1: Co-signing reads the chain and recovers after outages  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Context: D-s5-l5b-1 and D-s5-l5b-2 (both amended by this decision) required nonce = the operator's own last nonce + 1 and pinned one nonce to one root for ever. An operator that missed one anchor then refused all later ones, and if the publish failed after operators signed, a new leaf made the application (which proposes the current head at chain nonce + 1) propose a new root at the same nonce, which all signers refused permanently. The strict "never two roots for one nonce" wording came from the stage gate, not from the SRS.
Decision: each operator reads the chain's latest anchor through the existing `Anchor` port (`Anchor::latest`; no port change; `AnchorSigner::open` takes it as a fifth argument). To sign (program, epoch, size, root, nonce) it requires all of: (1) root equals its own log's root at size (size > 0, at most its own head); (2) chain view, read first on every request: nonce is the chain's latest nonce + 1 (1 when none), size is greater than the chain's latest size, epoch equals the chain's latest epoch, the chain's latest root equals its own log's root at that size, and an RFC 9162 consistency proof from the anchored (size, root) to (size, root) verifies; (3) own state: epoch equal, size at least the last size it signed for the program, the same root when equal, and a verified consistency proof from its own last signed (size, root) when greater. It persists the new state before answering; the stored size never decreases. A chain that cannot answer gives `Unavailable` and no signature. An identical repeat of the last signed (size, root) is answered again while the chain has not used the nonce, and refused once it has. The nonce-per-root pinning is dropped.
Why this is safe: the contract accepts exactly one anchor per nonce, and every root an operator signs lies on one append-only history of its own log that also extends what is anchored, so two roots signed for one nonce are prefixes of the same log and no split view can be anchored; an operator never signs two roots for one size. An old signature for an unpublished shorter root may still be published by someone; that anchor is valid and the next round continues from it (the chain is read on every request).
Limits: the operators of one node share the node's log object and RPC endpoint (D-s4-l4node-1), so independence of the operators needs separate deployment. A node restart with the in-memory log (no persistent store in the MVP) leaves the operators refusing until the log is rebuilt; that is correct behaviour. An operator with a lost state file is bound by the chain's latest anchor, checked against its own log, which closes the open question of D-s5-l5b-1. The route stays unauthenticated (D-s5-l5b-4): a caller can obtain only signatures the operator would give anyone, and can no longer pin an operator to a root.
Also: `Node::restart_operator(index)` restarts a stopped operator on the same address, reopening its signer from its state file with the node's log and chain (fault injection like `stop_operator`).
Consequences: FR-REG-09, FR-REG-08, I6.


### D-s4-l4unmatched-1: the enclave signs the distinct invoice count as declared_invoices  (CONFIRMED, user, 2026-12-20; was PROVISIONAL, orchestrator ruling on D-s4-l4enclavefacts-4)
Context: D-43 defines `declared_invoices` as the number of invoices declared for the run; the host cannot count the invoices of a sealed input, so the node passes the operators' hourly request limit (D-s4-l4nodetests-1).
Decision: when the supplier input of the run has been submitted, `Engine::run_intent` signs, as `declared_invoices`, the number of distinct invoice keys in that decrypted input (across all customer sections; a key listed twice counts once), whatever number the host passed. The host's number is an upper bound only: if it is smaller than the count, `compute` refuses with `EnclaveError::QuotaTooSmall` before any operator call (as today; `run_intent` itself still succeeds, so the existing `fr_rec_04_a_declared_quota_below_the_invoice_count_is_refused_before_any_call` is unchanged). With no supplier input present yet, the host's number is signed as before. The count is taken when `run_intent` is called (inputs are submitted first in every flow of the node and the harness). Tests that pin the host's number being signed with a supplier input present are red-fixed citing D-43 (none exist today besides the ones that pass equal numbers).
Consequences: FR-REC-04, D-43; `crates/enclave`, `crates/adapters/simenclave`; closes D-s4-l4enclavefacts-4.

### D-s4-l4unmatched-2: sink content names of the D-55 alerts  (PROVISIONAL)
Context: `adapters/alertsink` `content_name` names the body variant because the alert type alone cannot tell the bodies of one type apart.
Decision: the owning factor's `AlertContent::UnmatchedPurchase` is `unmatched_purchase`, the supplier's `AlertContent::UnmatchedSupplier` is `unmatched_supplier` (like `duplicate_supplier`); both have `kind` `unmatched_purchase`. The writer sink prints no purchase ID.
Consequences: FR-ALR-02, FR-ALR-03; `crates/adapters/alertsink`.

### D-s4-l4unmatched-3: scaffold of the D-55 enum extension and what the red tests pin  (PROVISIONAL)
Context: the tests must compile against the extended frozen enums, so the test author committed the D-55 shape (and nothing more).
Decision: `AlertKind::UnmatchedPurchase` (`"unmatched_purchase"`), `AlertContent::UnmatchedPurchase { purchase_ids: Vec<PurchaseId> }` and the unit variant `AlertContent::UnmatchedSupplier`, with `AlertContent::kind()` mapping both to `AlertKind::UnmatchedPurchase`. `canon.rs` and the alertsink `content_name` carry `todo!()` arms for the implementer. Canonical JSON follows `docs/wire/canonical-json.md`: factor `{"kind":"unmatched_purchase","purchase_ids":[...]}` (ids ascending, one alert per factor holding all its unmatched purchases), supplier `{"kind":"unmatched_purchase","variant":"supplier"}`, one per run when any purchase of any factor is unmatched. A purchase is unmatched when its tag equals the tag of no usable invoice (usable as in FR-REC-03: verified, grade at least the minimum, proven key equal to the entry key); a purchase on a tag that matches only an unusable invoice is unmatched. A factor with unmatched purchases gets the alert even when its outstanding amount is zero. The unmatched outstanding is added to the program total only; `InvalidInput` rules are unchanged. Runs without unmatched purchases keep their bytes (digests of `rich_case` and of the enclave standard scenario are pinned).
Consequences: FR-REC-04, FR-REC-05, FR-REC-06, FR-ALR-02, I7.

### D-s4-l4cxml-1: a cXML network is proved by disclosing the response body whole, never in part  (PROVISIONAL; AMENDED by D-s4-l4cxml-14, argument (3) and the residual-risk sentence are false)
Context: FR-SRC-06, FR-ZK-01 to FR-ZK-03. The JSON portal route discloses field spans, which is safe because each span is a self-contained `"key":"value"` pair checked against the field map. A cXML message is different: its meaning is the whole text (a second `InvoiceStatus`, another `OrderReference`, a comment, a CDATA section or a stray element changes what the disclosed part says), and a hidden range cannot be told from an absent one by the verifier.
Decision: the document route (`Prover::prove_document`, `DocumentVerifier`, crate `factorcheck-zktls`) reveals exactly ONE received range: the response body, from its first byte to the last byte of the received transcript, and NOTHING else: no request byte (so no `Authorization`, `Cookie`, session token or header name), no status line, no response header (a `Set-Cookie` cannot leak). The envelope is the existing one (magic `FCZKTLS1`) with zero field spans; a presentation with field spans is not a document. The verifier derives everything from the authenticated transcript: it accepts only a transcript whose authenticated received ranges are exactly one range that ends at the transcript length, whose bytes are the whole body, and whose sent ranges are empty; any other layout (a hole, a prefix, a suffix, extra bytes, any sent byte) is `VerifyError::FieldsMismatch`. Argument: (1) the prover is not trusted, so the layout is a property of the notarized transcript, not of anything the supplier says; (2) a hole or a prefix cannot reach the end of the transcript as ONE range, so it is rejected by shape; (3) a suffix (hidden start) would have to be a complete cXML document by itself, and the verifier parses the revealed bytes as one well-formed document whose root is `cXML` that starts at the first revealed byte and ends at the last, so a tail of a larger document is rejected as malformed, while a genuine network message contains no nested `cXML` root; (4) comments, CDATA and every element are visible to the parser, which ignores comments and CDATA exactly as it does for unproven messages, so nothing can be hidden from or smuggled past it; (5) nothing of the request is revealed, so the credential of the session is never in the presentation. Residual risk: none found for a network that is the trusted party of grade A; a network that echoes supplier-controlled text could in theory contain a nested document, which the single-root rule above rejects as it does any second root.
Consequences: tests `crates/adapters/zktls/tests/zktls/fr_zk_cxml.rs` (control plus nine attacks, built with a real adversarial prover signed by the real notary: `cxml_support.rs::evil`), `crates/adapters/src-cxml/tests`. FR-ZK-01 to FR-ZK-03, FR-SRC-06.

### D-s4-l4cxml-2: a body with a credential is never proved and never accepted  (PROVISIONAL)
Context: cXML headers may carry `SharedSecret`, `DigitalSignature` or `CredentialMac` (the three credential types of the cXML `Credential` element).
Decision: `CREDENTIAL_ELEMENTS = [SharedSecret, DigitalSignature, CredentialMac]`. A body that contains any of these names, matched as text, case-insensitively, anywhere (element in any namespace prefix, comment, CDATA, attribute), is refused by the prover with `SourceError::RejectedField { field: "credential" }` and no presentation is produced; the verifier rejects a presentation whose disclosed body contains one with `VerifyError::FieldsMismatch`, so a credential disclosed by a modified prover never becomes evidence. Over-refusal (a PO text that spells the name) is accepted as the safe side. The alternative of hiding the credential while disclosing the rest is rejected by D-s4-l4cxml-1: a hidden range is exactly what the verifier cannot judge.
Consequences: FR-ZK-02, FR-SRC-06; tests `fr_zk_02_cxml_*`, `fr_src_06_cxml_attack_a_credential_that_got_disclosed_*`.

### D-s4-l4cxml-3: document verifier error mapping  (PROVISIONAL)
Decision: `DocumentVerifier::verify` maps: bytes that are not a presentation `MalformedProof`; wrong notary key `NotarySignatureInvalid`; wrong host or a chain that does not reach the verifier's own roots (including an empty or unparsable root set) `ServerNameMismatch` (as D-s4-l4tidy-2); older than the freshness limit `SessionStale`; every disclosure-layout or credential violation and any field span `FieldsMismatch`. `CxmlPresentationVerifier` (crate `factorcheck-src-cxml`) adds: method other than ZkTlsPresentation `MalformedProof`; `expected_fields` non-empty `FieldsMismatch`; `notary_key == None` `NotarySignatureInvalid`; `expected_host == None` `ServerNameMismatch`; the parser's `Malformed` is `MalformedProof` and its other errors `FieldsMismatch` (the portal mapping).
Consequences: FR-ZK-03.

### D-s4-l4cxml-4: the mock cXML network over authenticated TLS  (PROVISIONAL)
Decision: `Server::start_tls(Config, factorcheck_mock_portal::Tls, token)` in `services/mock-cxml-network` (`Server::start` is unchanged, so the L3a tests are not touched). Every `/documents` route needs `Authorization: Bearer <token>` or `Cookie: session=<token>`, else 401 `{"error":"unauthorized"}`; `/health` is open; the token is never echoed; TLS versions follow `Tls::mode`; the certificate is valid for `cxml.test`; every document response has `Content-Length`. A network view of one invoice is a document named `<reference>.xml` (`GET /documents/INV-1001.xml`), so the adapter path template is `/documents/{customer_invoice_ref}.xml` and no routing code is added.
Consequences: FR-ZK-01, FR-SRC-06; `l4cxml_mock_tls.rs`.

### D-s4-l4cxml-5: `kind: cxml_network` adapter file  (PROVISIONAL)
Decision: keys `adapter`, `kind: cxml_network`, `host`, `tls: "1.2"`, `request {method: GET, path}`, `disclosure: body` (required, the only value), `paid_status_reported` (optional, default false; `true` is refused as ConfigInvalid because cXML does not reliably report Paid, D-47), `normalization_profile`. No `fields`, `status_map` or `redact` (the parser maps statuses, the whole body is disclosed); any unknown key fails at load. `CxmlNetworkConfig::{parse, load_dir, request_path, resolve_customer}` in `factorcheck-src-cxml` mirror `PortalConfig`. The shipped file is `config/adapters/cxml/cxml-network.yaml` (adapter `cxml-network`, host `cxml.test`, path `/documents/{customer_invoice_ref}.xml`, profile `retailer-a@3`); `docs/wire/adapter-yaml.md` gets a `cxml_network` section (implementer).
Consequences: FR-SRC-07 spirit, FR-SRC-04, D-47.

### D-s4-l4cxml-6: the customer's approval approves the gross amount  (PROVISIONAL)
Context: the L1c adapter maps an InvoiceDetailRequest to `original_amount` only, but an offer needs an approved amount (I2 `AmountMismatch`) and the enclave needs it (I8). cXML has no separate approved amount.
Decision: in the PROVEN route only (`CxmlPresentationVerifier`), when the same proven message carries an `InvoiceStatus` of type approved or paid for the invoice, the Invoice fact has `approved_amount = original_amount`; otherwise it is `None`. The unproven `CxmlAdapter` is unchanged (no red-fix of L1c tests). An unproven message therefore leaves the approved amount open.
Consequences: FR-SRC-03, FR-FIN-03, I8; tests `fr_src_06_cxml_verified_facts_*`, `fr_src_03_cxml_*`.

### D-s4-l4cxml-7: one invoice and at most one status per presentation; a status page alone is not evidence  (PROVISIONAL)
Context: "Invoice and status may come from two pages; each is then its own evidence item." A `StatusFact` needs the PO number, which a StatusUpdateRequest does not carry (it is joined from the invoice document, FR-SRC-03).
Decision: each presentation proves one message that holds exactly one Invoice and at most one Status for the same invoice; the verifier returns `[Invoice]` or `[Invoice, Status]`. A message with a status and no invoice (no PO to join), a status for another invoice, two statuses (a hidden-history ambiguity the enclave would drop, D-s4-l4enclavefacts-5) or two invoices is `FieldsMismatch`. Two pages are therefore two presentations of two network views that each repeat the invoice; a status-only page cannot be evidence. A view with no status yields no Status fact, which is the Unknown payment state (FR-SRC-04, FR-REC-07). Report: a network that serves status-only pages needs the PO in the status page or a join across presentations, which needs a ruling (not required for the exit gate).
Consequences: FR-SRC-03, FR-SRC-04, FR-REC-07.

### D-s4-l4cxml-8: no signed-message verifier is needed for cXML  (PROVISIONAL)
Decision: FR-SRC-06 gives grade A to a structured message only with a presentation over the supplier's authenticated session to the network (or an enclave connector). The cXML route therefore needs a zkTLS verifier, not a signed-message verifier: D-s4-l4wire-8 point (a) is amended. A cXML message without a presentation is `Unverified`, grade B (FR-SRC-02, D-05) and cannot reach an active purchase in a grade-A program.
Consequences: FR-SRC-06, FR-SRC-02; node tests `fr_src_06_node_cxml_the_same_message_without_a_presentation_*`.

### D-s4-l4cxml-9: node routing of a cXML source  (PROVISIONAL)
Decision: a `kind: cxml_network` file under `<adapters_dir>/cxml/` is loaded with `CxmlNetworkConfig::load_dir`; `PortalConfig::load_dir` keeps reading `<adapters_dir>/*.yaml` only (src-portal belongs to another lane and rejects other kinds), so a node whose adapters_dir has no `cxml/` directory behaves as before and an invalid cXML file stops startup. A configured cXML source routes `RoutedVerifier` to `CxmlPresentationVerifier` with source type CustomerNetwork, empty expected field names, the node's roots and notary key, and `paid_status_reported` from the file; `Node::fetch` runs `CxmlNetworkAdapter` (credentials from `credentials_env`, as for a portal). The application route and the in-enclave route use the same routed verifier (D-s4-l4node-13), so the claimed source type, the claimed `paid_status_reported` and the claimed grade are never trusted.
Consequences: FR-ZK-03, FR-REC-03, FR-REC-07; node tests `fr_src_06_node_cxml.rs`.

### D-s4-l4cxml-10: harness cXML source and recordings  (PROVISIONAL)
Decision: `source: cxml` ingests a recorded presentation made at the scenario instant (D-s4-l4wire-3) with the real prover against the mock cXML network; `record-presentations plan` marks cXML pages with a leading `cxml` field (seven fields, portal lines keep six), `record-presentations record-cxml` records one, and the script dispatches on the marker. A cXML page never carries Paid (the network does not report it), so scenario `st08-cxml-never-paid` (golden 9) shows Unknown and not a break. `st07-cxml-grade-a` is the grade-A flow. Five more portal amounts were recorded for the generated property tests (`faces-*.yaml`, one scenario each so `plan` lists them; `RECORDED_FACES` has six amounts); the eleven earlier recordings were left byte for byte as they were, and the recorder script was not re-run over them.
Consequences: FR-SCN-01, FR-SRC-04, FR-REC-07, NFR-02; the L4wire test `fr_scn_01_every_unproven_source_ingests_through_the_evidence_port` ingests `source: cxml` too and may need a `red-fix:` if the proven route changes its call count (reason: D-s4-l4cxml-10).

### D-s4-l4cxml-11: test-author scaffolds  (PROVISIONAL, test author)
Decision: like D-s4-l4a-1 and D-s4-l4node-1, the test author committed `todo!()` scaffolds so the tests compile: `crates/adapters/zktls/src/document.rs` (`DocumentRequest`, `Prover::prove_document`, `VerifiedDocument`, `DocumentVerifier`, `CREDENTIAL_ELEMENTS`), `crates/adapters/src-cxml/src/network.rs` (`CxmlNetworkConfig`, `CxmlNetworkRuntime`, `CxmlNetworkAdapter`, `CxmlPresentationVerifier`) and `Server::start_tls` in `services/mock-cxml-network`; dev-dependencies and the `factorcheck-mock-portal` dependency of the mock were added. The implementer may add modules, fields and dependencies but not change these names or signatures. The adversarial prover of the zkTLS tests copies the production session code and changes only what is revealed.
Consequences: lane L4cxml; coverage-scope entries are the implementer's (`document.rs`, `network.rs`, the mock, the node routing).

### D-s4-l4cxml-12: D-55 and frozen interfaces untouched  (PROVISIONAL)
Decision: nothing in this lane changes `crates/ports`, a frozen wire format or an error code; D-55 is not touched.
Consequences: none.

### D-s4-l4cxml-13: implementer choices  (PROVISIONAL)
Decision: (a) the document verifier no longer refuses a DOCTYPE internal subset itself; the src-cxml parser does (`Malformed`, so `MalformedProof`), which is what the test `fr_src_06_cxml_an_external_entity_in_a_proven_body_is_malformed` pins; the layout check (one range, whole body, one `cXML` root, no credential name) is unchanged, so no hidden or smuggled part can reach the parser. (b) `CxmlPresentationVerifier` reuses `CxmlAdapter::fetch` on the proven body, so unproven and proven routes have one parser, then applies D-s4-l4cxml-6 and D-s4-l4cxml-7. (c) The node keeps `Route.verifier` as a boxed `EvidenceVerifier`; a cXML source needs no currency but the `sources` entry keeps the key. (d) In the harness a `source: cxml` ingest is proved only for an invoice whose `route` is `cxml` and that the customer knows; for any other invoice it stays the unproven grade-B record, so the L4wire tests are untouched and no red-fix was needed. The cXML page shows the customer's approved gross amount and never Paid (a paid invoice still shows approved, D-47). (e) The two cXML recordings (`st07`, `st08`) were recorded with the script's commands under faketime without re-recording the portal pages, so every checked-in portal presentation is byte for byte as before.
Consequences: FR-SRC-06, FR-SRC-04, FR-ZK-03, FR-SCN-01.

### D-s4-l4cxml-14: a cXML network is proved by disclosing the WHOLE response from byte 0  (CONFIRMED, user, 2026-12-20; was PROVISIONAL, amends D-s4-l4cxml-1)
Context: the orchestrator found a design defect reading `DocumentVerifier::verify`. D-s4-l4cxml-1 revealed the response body as one range ending at the transcript end, and the verifier only checked that it parses as one well-formed cXML document and that the range does not start at 0. It cannot tell that the range starts at the real start of the body. Argument (3) of D-s4-l4cxml-1 and its "Residual risk: none found" are false: a genuine message can echo supplier-controlled text. If a `Comments` element holds a CDATA section (or an XML comment) with the text `<cXML ...>...a full forged approved invoice...<Request><X><Comments><![CDATA[`, whose open elements are chosen to match the closing tags that follow in the genuine message, a modified prover that reveals from that nested `<cXML` to the end shows one well-formed document with a forged amount and status under a genuine notary signature, and gets grade A. A fake HTTP head (`\r\n\r\n`, a Content-Length line, a status line) before the nested document does not help the verifier either. Tests: `l4cxml_nested.rs` (real presentations made with the adversarial prover `evil`, accepted by the code before this decision), `fr_src_06_cxml_attack_a_nested_forged_invoice_never_becomes_evidence` (forged facts at `CxmlPresentationVerifier` level).
Decision: (1) the presentation reveals the WHOLE received transcript as exactly one range from byte 0 to its end, and still no sent byte. (2) The verifier checks the HTTP framing itself from byte 0: the status line is exactly `HTTP/1.1 200` (reason phrase free), the head ends at the FIRST empty line, there is exactly one `Content-Length` whose value (digits only) equals the number of bytes after the head up to the transcript end, no `Transfer-Encoding` or `Content-Encoding` header (identity is not on the allowlist either, the most conservative reading), and only header names from the allowlist content-type, content-length, connection, date, server, cache-control, last-modified (ASCII case-insensitive); a space before the colon is refused. The body is what follows, and then all existing body checks apply. Anything else (a hole, a range that starts at 1 or at the body, a second response after the first, a hidden header) is `VerifyError::FieldsMismatch`. (3) The PROVER refuses to produce a presentation when the response has a header outside the allowlist (`SourceError::RejectedField { field: "header" }`), so a `Set-Cookie` can never be disclosed, and it keeps refusing credential elements in the body (D-s4-l4cxml-2). (4) The adapter key `disclosure: body` is replaced by `disclosure: response` (the only value; `body` is refused at load); `docs/wire/adapter-yaml.md` and the shipped file `config/adapters/cxml/cxml-network.yaml` are updated. (5) Only the cXML recordings (st07, st08) are re-recorded with `scripts/record-presentations.sh` under faketime; every portal recording stays byte for byte.
FR-ZK-02 and the user: FR-ZK-02 allows only the fields of the adapter's field map to be disclosed, and a cXML network has no field map. For a cXML network the declared disclosure is therefore the response as a whole (the adapter key says so: `disclosure: response`). This reading of FR-ZK-02 is for the user to confirm.
Why a smaller disclosure is unsafe: any disclosure that is not the whole transcript from byte 0 leaves the verifier unable to say where the genuine body starts and what precedes it. A range that starts inside the body can start inside supplier-echoed text (the nested-document forgery above); a hidden range cannot be told from an absent one; a prefix of the head cannot be checked for a second response. Only the whole transcript lets the verifier derive the framing itself from the first byte, so that the body start, the body length and the absence of trailing data are facts of the authenticated bytes, not claims of the prover. What the extra disclosure costs: the status line and the allowlisted headers are public in the presentation; the allowlist and the prover refusal make sure no secret is among them.
Residual risk: a network that echoes supplier text is trusted for the facts of its own message, as the trusted party of grade A; the proof says what the network sent, not that the echoed text is true. Limits of both zkTLS routes: `docs/trust-assumptions.md`, section "Limits of the two zkTLS routes".
Consequences: FR-SRC-06, FR-ZK-01, FR-ZK-02, FR-ZK-03. Red-fixed tests (they pinned "body alone is revealed" and "revealing more than the body is rejected"): `fr_zk_02_cxml_nothing_of_the_request_is_revealed_and_the_whole_response_is_revealed_from_byte_zero`, `fr_src_06_cxml_attack_revealing_a_request_is_rejected` (was `..._revealing_more_than_the_body_is_rejected`), the helper `body_range` (now the whole transcript) in `fr_zk_cxml.rs`, and `disclosure: response` in `fr_src_06_cxml_network.rs`. Test fixtures: `evil_prover.rs`, `forge_docs.rs`, `raw_net.rs`.

### D-s4-l4tight-1: Ingest request hash binds the content  (PROVISIONAL, orchestrator ruling; amends D-s4-l4a-13)
Decision: the ingest request hash covers the actor, the program and, for each record in order, the source id, source type, method and all facts. It does not cover captured_at, proof_ref, raw bytes or paid_status_reported, so a re-pull of the same facts with fresh proofs is the same request and returns the stored ids with no new side effects (not counted as an idempotent replay), while two different batches of equal length under one key give `app.idempotency_key_reuse` with no side effects.
Consequences: NFR-07, FR-API-03. Supersedes the "record count only" hash of D-s4-l4a-13.

### D-s4-l4tight-2: Operators decide by program membership  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: the node's key lookup finds a factor pseudonym key in every program the application has saved (SharedStore records each program saved through a committed transaction), not only in programs that hold an offer. The operator checks are unchanged: signature, expiry, nonce, per-factor quota of 1000 per 3600 s; a non-member, an unknown program, a forged signature, an expired intent and an over-quota factor are refused. An operator learns nothing extra (the answer is the same error or evaluation as before). The harness probe no longer submits an offer first (`make_program_known` removed). Amends D-s4-l4wire-7.
Consequences: FR-REG-06, FR-REG-05. Touches crates/node/src/node.rs by one line (SharedStore::new) beyond the owned list, needed because the store gained a field.

### D-s6-l6a-1: Baseline funding model, shared by A, B and C  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: A, B and C replay the same loaded scenario. An offer is pursued when its `submit_offer` entry has a later `register` entry or expects an error (the supplier tried to get it funded). Every pursued offer is a funding attempt at the instant of its `register` entry, else of its `submit_offer` entry. Attempts are processed in timeline order. A baseline has no customer-side evidence check, so a `submit_offer` D refuses for amount or fabrication is still a funding attempt. An offer that never reached `register` and expects no error is not pursued. Favours: neutral; it is what keeps A, B and C from looking safe merely because D's rejected offers never reached `register` in the scenario file.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-2: Strategy A audit sample size  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: The 5% sample is ceil(5 x n / 100) invoices of the n invoices with at least one funded offer, never fewer than 1 when n >= 1, 0 when nothing is funded. For n < 20 that is exactly one audited invoice (n = 1 audits it; n = 20 gives 1, n = 21 gives 2). Rounding down would give A no audit at all in every small scenario, a straw man. Favours: A. It is reported openly as `Extras.sample_size`, `funded_invoices` and the audited invoices.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-3: Strategy A deterministic selection  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: Invoices are ordered by SHA-256(`factorcheck/baseline-a/audit/v1` || 0x00 || handle) ascending, ties by handle; the first k are audited. The seed is a fixed constant, so the sample does not depend on input order or on a clock. Favours: neither.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-4: Strategy A audit timing and horizon  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: An invoice is audited 30 days after its first funding instant. The scenario horizon is the instant of the last timeline entry; an audit counts only when its instant is not after the horizon (equal counts). Every golden scenario is shorter than 30 days, so A catches nothing there by audit; that follows from the SRS lag and not from a modelling trick. Favours: D, by the SRS 30-day lag. A scenario that wants an audit to count adds a late `tick`.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-5: Strategy A: what an audit sees  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: An audit asks the customer about the sampled invoice at its audit instant. It sees F1 (inflated or fabricated: the customer record differs or is missing), F3 (a credit note issued before the audit), F4 divert (the customer paid before the audit while the factor was not remitted) and F4 repay-from-new-money (the factor recorded a receipt before the audit while the customer shows the invoice unpaid). It never sees F2: the customer does not learn that another factor holds the invoice, and the factors share nothing. Favours: D on F2; the other three are credited to A, which is more than a strict reading of the SRS demands.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-6: After-default detection (A, B, C)  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: A fraud no strategy mechanism caught is `after_default` when a funded offer on the invoice is closed with reason `defaulted` inside the horizon (the factor learns of the fraud when the purchase fails), at that instant; else `undetected`. `detected` counts every point except `undetected`, as for D. Favours: A, B, C slightly; D never needs it.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-7: Strategy B registry  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: The factors share one 32-byte salt derived from the scenario id. A funding attempt registers SHA-256(salt || invoice key) where the invoice key is derived exactly as for D (`derive_invoice_key` over the normalized PO and reference of the customer's profile), so a duplicate under different raw formatting collides. A digest already in the registry refuses the attempt: F2 caught `before_funding`, the offer is not funded. Amounts are never compared, there is no customer-side proof and no reconciliation: F1, F3, F4 are missed except after default (D-s6-l6a-6). Favours: B gets the same normalization as D.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-8: Strategy B attacker  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: The attack is run once per scenario by the actor of the first `probe` entry with its `guesses`; without a probe entry, by the first factor in the scenario with 10000 guesses (the example in the scenario schema). The attacker holds the salt and reads every digest in the registry. Favours: neutral.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-9: Strategy B attack candidates  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: The attacker learns the PO and reference formats of a customer from its own invoices of that customer: the text before the last digit run, the text after it and the zero-padded width of that run. It enumerates a grid of s PO ordinals by s reference ordinals, s = floor(sqrt(guesses / number of customers attacked)), centred on the ordinals of the attacker's own invoice of that customer (window start = ordinal - s/2, at least 1; fix round 2, the earlier grid anchored at 1 could not reach 4-digit references), hashes s x s candidates through the same normalization and key derivation with the salt, and looks each digest up in the registry. References that do not follow a format of the attacker's own invoices are not found. A real enumeration with a real success measurement. A wider search (a line search over reference only, a longer dictionary) is not modelled. Favours: B on non-sequential references, the attacker on sequential ones, which is the point of the measurement.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-10: Strategy B success rate  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: victims = number of distinct keys registered (accepted) by factors other than the attacker; recovered = victims whose digest a candidate matched; success_bp = 10000 x recovered / victims, integer division, 0 when there are no victims. `Enumeration` also reports `candidates_tried` (= s x s) and the recovered count per owning factor.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-11: Strategy B attribution  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: Registry entries are attributed to the registrant (needed to settle disputes), so an attacker that recovers a key also learns which factor holds it: identities exposed for the attacker = number of other factors whose keys it recovered. Disfavours B slightly; the alternative (anonymous registry) cannot resolve duplicates between factors.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-12: Strategy B data exposure  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: supplier and factors are counted as for D (own offers); for the attacker, invoice_keys also includes the recovered keys (a recovered hash is a key learned), amounts stay its own (a digest carries no amount), identities as in D-s6-l6a-11. `operator` and `log` are 0: the registry holds digests only.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-13: Strategy C registry  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: One operator receives, per funding attempt, the invoice key, face, advance and the factor identity in clear. A key it already holds is refused (F2 caught `before_funding`, offer not funded), with the same key derivation and normalization as D. The operator cannot see the customer side.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-14: Strategy C over-advance rule  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: An attempt whose advance exceeds its own reported face is refused as an over-advance in the reported totals. It is credited as F1 before funding when the invoice carries an F1 behaviour, and counts as a false positive on a clean invoice. No other totals check exists because the operator knows only what participants report.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-15: Strategy C detection coverage  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: C catches F2 duplicates and the self-evident over-advance of D-s6-l6a-14 and nothing else. F1 (an inflated or fabricated face that is internally consistent), F3 and F4 need the customer's record, payment or credit note, and C has "no customer-side proof" (FR-BL-03 gives it only what participants send). They surface only after default (D-s6-l6a-6). Favours: D, on the SRS definition of C.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-16: Strategy C records visible to a non-owner  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: Every record the operator receives is visible to it, refused attempts included (it receives them). The operator owns none, so `records_visible_to_non_owner` is its record count; `visible_by_party` lists `operator` and every factor, a factor seeing 0 records it does not own (a duplicate refusal tells it only that the key exists, not the record).
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-17: Strategy C data exposure  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: operator: invoice_keys = distinct keys received, amounts = records received (refused ones included), identities = distinct factors that sent a record; supplier and factors as for D (own offers); log 0.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-18: Metrics common to A, B, C  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: The metrics follow the definitions D uses: frauds injected per behaviour (enumerate is no fraud), detected = point other than `undetected`, money advanced against bad invoices = advances of funded offers on invoices carrying F1, F3, F4 behaviours plus, for F2, every funded offer after the first on the invoice; a refused attempt is not funded and is no bad money. Money advanced before detection = those advances funded at or before the detection instant of their fraud (all of it when undetected). False positives (orchestrator ruling): a refusal or alert on an invoice that carries no behaviour; a refusal required by program terms is not one. An invoice sharing a key with an F2 subject is treated as that subject. Baselines raise no alerts. Detections are sorted by (fraud, subject).
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-19: Strategy A data exposure  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: supplier and factors as for D (the schedule the supplier gives each factor); operator and log 0: spreadsheet funding has no operator and no log.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.

### D-s6-l6a-20: Strategy B attacker with no offers, several customers  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: the attacker learns one format pair (PO, reference) per customer from the first invoice it offered of that customer, and enumerates one s x s grid per such customer (`candidates_tried` is the sum, s x s for one customer). An attacker that offered nothing (w06) learns the formats from the supplier's schedule instead, the first invoice of each customer, so the measurement does not collapse to zero for lack of an example. A digit run is treated as zero-padded only when it starts with `0` and has two or more digits (`PO-10` renders as `PO-<n>` without padding, `INV-0001` as four digits). Favours: the attacker, hence conservative against B's privacy claims.
Consequences: FR-BL-02.

### D-s6-l6a-21: Baseline exposure and F2 bad money by key  (CONFIRMED, user, 2026-12-20; was PROVISIONAL)
Decision: supplier, factor and operator exposure count pursued offers (funding attempts), D-s6-l6a-1, and distinct invoice keys rather than handles, so two spellings of one invoice are one key. For F2 the "every funded offer after the first" rule groups funded offers by invoice key, not by handle, so a renumbered or differently written duplicate is bad money exactly as a same-handle duplicate is. Equal to D whenever a double sale uses one invoice handle.
Consequences: FR-BL-01 to FR-BL-03, FR-BL-05.


### D-s4-l4e-1: scenario 3 refusal code on the real node is verify.server_name_mismatch  (PROVISIONAL, REVERSED by D-s4-l4e-6)
Context: SRS 9.4 scenario 3 says "no customer record; only grade C evidence; ineligible". The expectation written from the SRS was `financing.grade_below_minimum`. The real node has verifier routes only for the configured customer sources (portal-a, portal-a-paid, cxml-network); evidence from the supplier's own system (source type SupplierSystem, grade C) has no route, so verification of that evidence fails with `verify.server_name_mismatch` before the grade check is reached (`crates/node/src/verify.rs`, RoutedVerifier).
Decision: the golden and the test assert `verify.server_name_mismatch` at `submit_offer`, F1 `before_funding`, tree size 0. The outcome required by the SRS (refused at offer, never registered, nothing funded) is unchanged; the node is stricter than the SRS, never looser. The grade-C-below-minimum path itself is covered below the HTTP layer (domain and app tests). Reported to the user as a gap: a node with a supplier-system source route would produce `financing.grade_below_minimum`.
Consequences: S03, FR-SRC-02, I1, I2.

### D-s4-l4e-2: scenario 7 also raises OverAdvanceDetected  (PROVISIONAL)
Context: scenario 7 narrates RemittanceBreakDetected. I8 as written compares outstanding purchases with the customer's approved-unpaid amount; once the customer has paid the invoice that amount is 0 while the factor's purchase is still outstanding, so the same run raises OverAdvanceDetected as well (factor and supplier), in addition to RemittanceBreakDetected.
Decision: the golden lists both alerts; the test asserts the RemittanceBreakDetected alert and F4 `at_reconciliation` (the SRS outcome) and records the extra alert. The code follows I8 literally, so the expectation was wrong, not the code.
Consequences: S07, I8, I9.

### D-s4-l4e-3: how the scenarios are modelled  (PROVISIONAL)
Decision: (a) scenario 5 uses two invoice records with the same customer reference and purchase order and different supplier numbers (`inv-1`, `inv-1r`, behaviour `renumber` on the copy); the test asserts that both records have one invoice key and one tag. (b) scenario 12 uses one portal record with `tls: "1.3"` and one cXML record (`route: cxml`) of the same customer reference and purchase order. (c) scenario 13 ingests at 10:00, offers at 09:00 the next day (23 hours old, fresh) and registers at 11:00 (25 hours old); registration appends its leaf and activation is refused with `financing.stale_evidence`, the purchase stays Registered (D-03, D-25), shown by a variant that withdraws it successfully. The harness counted the refused register as a false positive (D-s4-l4d metric definition, AMENDED by D-s4-l4e-7): golden `false_positives` is 0. (d) scenario 11 probes as factor B, while factor A holds the only registration; expected evaluated count is exactly the per-factor quota of 1000 (FR-REG-06). (e) Goldens live in `testdata/scenarios/golden/<id>.report.json`; `scripts/regenerate-goldens.sh --confirm` is the only way they are rewritten. (f) `scripts/record-presentations.sh` now plans over `testdata/scenarios/*.yaml` too; 26 new presentations were recorded with the existing CA and notary key, existing files untouched.
Consequences: S05, S11, S12, S13, FR-SCN-01 to FR-SCN-04.

### D-s4-l4e-4: running 10 000 guesses is slow; scenario 11 runs once per test binary  (PROVISIONAL)
Context: one replay of the 10 000-guess probe took about 1100 seconds in a debug build (about 110 ms per guess: signing plus an HTTP round trip to the operators), on a machine running other lanes. Under coverage it will be slower.
Decision: the guess count stays 10 000. The scenario 11 tests share one replay (`OnceLock`), and its golden is compared byte for byte with the file recorded by an earlier process, which is the cross-run identity check; the other twelve scenarios run twice in-process. Proposal for the implementer or integrator: speed up the harness probe without reducing the count (reuse connections, derive guesses on several threads), or move scenario 11 into its own `make` target run once per CI pipeline.
Consequences: S11, NFR-15, make ci duration.

### D-s4-l4e-5: one signed run intent authorizes up to declared_invoices evaluations  (CONFIRMED, user, 2026-12-20; was PROVISIONAL, orchestrator ruling)
Context: `Operator::evaluate_for_run` kept its replay cache per (run, nonce), so one run intent could evaluate one blinded element and every reconciliation with two or more distinct invoice keys failed with `reconciliation.invalid_input`. D-43 (CONFIRMED) sets the per-run quota to the number of declared invoices.
Decision: for the Run principal only, the replay cache key is (run, nonce, blinded element). An identical repeat returns the cached evaluation and counts nothing; each new element counts one unit against the run; beyond the limit the operator answers `RateLimited`. A run's limit is the smallest `declared_invoices` of any valid intent (attestation, signature and expiry checked) seen for that run, so a second intent for the same run can never raise the total, and an intent that fails validation never lowers it; a run total never exceeds that smallest declaration at the time a unit is added. The Factor principal is unchanged: one nonce, one element (a second element is `IntentRejected`), the hourly window applies. Every other check stays. Cache entries still expire with their intent. A holder of a run token can therefore use at most the declared number of evaluations, as D-43 intends.
Consequences: FR-REG-05, FR-REG-06, FR-REC-04, D-43, I5. Tests: services/operator `fr_reg_06_run_elements`, node `fr_reg_06_node_run_elements` (engine with real operators, composed node with 2 and 3 invoices). The red-fix of `fr_reg_05_enclave_intent_replay_...` follows from this entry.

### D-s4-l4e-6: supplier-system evidence is Unverified grade C; scenario 3 is refused for its grade  (CONFIRMED, user, 2026-12-20; was PROVISIONAL, orchestrator ruling; reverses D-s4-l4e-1)
Context: SRS scenario 3 says "only grade C evidence; ineligible" and FR-SRC-02 gives supplier-side sources grade C. The node had no verifier route for the supplier's own system, so that evidence failed with `verify.server_name_mismatch`; D-s4-l4e-1 bent the golden to that.
Decision: (a) the node's routed verifier accepts evidence of source type `SupplierSystem` with method `Unverified` under any source id that has no customer-source route, like the unproven cXML record of D-s4-l4cxml-9: no facts are taken from a proof (there is none), the grade is computed by the domain from method and source type (`assign_grade`, C), and a claimed grade is never read. (b) A claimed source type other than `SupplierSystem` under such an id (customer portal, customer network, bank, factor book), a method other than `Unverified` (a presentation or signed message has no route there), and `SupplierSystem` claimed under a configured customer source id are all refused as before (`verify.*`); a supplier record gains no higher grade and replaces no fact that better evidence proved (D-02, I1, I2). (c) An offer whose invoice does not exist and whose verified evidence is all below the program's minimum grade is refused with `financing.grade_below_minimum` (purchase Rejected, nothing registered) instead of `app.not_found`; an offer with no evidence, or with sufficient evidence for an unknown invoice, keeps its old answer. I1 is untouched: grade C anchors no invoice. Golden S03 is restored to the SRS expectation.
Consequences: FR-SRC-02, I1, I2, S03, `crates/node/src/verify.rs`, `crates/app` (financing_uc, only item (c)). Tests: node `fr_src_02_node_supplier_system`, harness S03 and `fp-grade-below-minimum`.

### D-s4-l4e-7: false positives count accusations of clean invoices only  (CONFIRMED, user, 2026-12-20; was PROVISIONAL, orchestrator ruling; amends D-s4-l4d-4 and D-s4-l4e-3 item c)
Decision: a false positive is a clean invoice that is accused: a fraud-type alert on it (`duplicate_detected`, `over_advance_detected`, `remittance_break_detected`, `early_repayment_flag`) or a fraud-class refusal of it. The fraud-class codes are `financing.amount_mismatch` and `registry.duplicate_registration`. A refusal the program terms require for another reason (`financing.stale_evidence`, `financing.grade_below_minimum`, `financing.advance_exceeds_rate`, `financing.ineligible_status`, `financing.concentration_exceeded`) is not a false positive. The harness keeps a separate count of such refusals outside the frozen report schema (an accessor on `Harness`). Golden S13 therefore has `false_positives` 0.
Consequences: FR-SCN-03, S13. Tests: `fr_scn_03_a_refusal_the_program_terms_require_is_not_a_false_positive`, S13.

### D-s4-l4e-8: scenario 1 verifies paid evidence after ingest  (PROVISIONAL, orchestrator ruling)
Decision: the replay does what a supplier client does: after it ingests the paid presentation it calls `EvidenceService::verify` on the new evidence so that the Paid status is applied and the tick can settle the purchase. The S01 golden is re-derived from the SRS (no alerts, every purchase settles): three registration leaves, then three release leaves (tree size 3 before the tick, 6 after); it keeps these values. Scenario 7 keeps the extra `OverAdvanceDetected` (I8 read literally, D-s4-l4e-2).
Consequences: S01, FR-SCN-01, `crates/harness`.

### D-s4-l4e-9: speed of the 10 000-guess replay  (PROVISIONAL, orchestrator ruling; refines D-s4-l4e-4)
Decision: the guess count stays 10 000, the output stays deterministic and the scenario is not skipped. Dependencies (crypto above all) are built optimized in the dev and test profiles through `[profile.dev.package."*"] opt-level` in the root `Cargo.toml`; workspace crates keep debug assertions and overflow checks. The probe may reuse HTTP connections. The gate is that one replay stays under 3 minutes (test `s11_enumeration_attempt_replays_within_the_ci_budget`); the implementer reports build time and S11 time before and after.
Consequences: S11, NFR-15, make ci duration.

### D-s4-l4e-10: run limit memory, and what the node verifies after a paid ingest  (PROVISIONAL)
Decision: (a) the operator's per-run counters (`runs`, `run_limits`, 20 bytes per run) are never reset: resetting them would let a later intent raise the total of a finished run. Replay-cache entries (`seen`, one per distinct element) expire with their intent. (b) The harness calls `EvidenceService::verify` after ingesting a paid zkTLS presentation (a proven record); unproven records (cXML message, UBL, bank, factor book, supplier system) are not verified at ingest, because verification of a source with no verifier route is refused by design.
Consequences: FR-REG-05, FR-REG-06, S01.

### D-s4-l4e-11: speed measurement  (PROVISIONAL)
Result: `[profile.dev.package."*"] opt-level = 2` takes one S11 replay from about 1100 s (D-s4-l4e-4, plain debug build) to about 30 s; the full harness suite takes 35 to 46 s. A full `cargo build --workspace --all-targets` with the profile, from a cold lane build dir, took 1 min 38 s (the before build time was not measured). Workspace crates keep debug assertions and overflow checks. The probe was not changed.
Consequences: S11, NFR-15.

### D-s6-l6c-1: bench crate, report shape, and the limit boundary  (PROVISIONAL)
Decision: the benchmarks live in the new workspace crate `benches/` (`factorcheck-bench`: a library plus the binary `factorcheck-bench`, which `make bench` runs with `--release`). Each number is a `Measurement` printed with its exact result, the NFR-11 budget, the 2x-slack limit, a PASS/SLACK/FAIL word, the case size, what it includes and excludes, and a breakdown. Being exactly at a limit does not exceed it (the gate fires on a result above the limit, "exceeded"); a result above the budget and at or under the limit prints SLACK. Percentiles are nearest-rank over integer nanoseconds (NFR-03: no floats). The reconciliation figure is the total engine time with sealed inputs in the simulated enclave; the per-proof verification time and the per-invoice threshold tag derivation time are reported next to it, never folded into one number.
Consequences: NFR-11, D-20, `make bench`, docs/bench.md.

### D-s6-l6c-2: `bench run` scale and error codes  (PROVISIONAL)
Decision: `factorcheck bench run [--suite NAME]` and `factorcheck-bench [--suite NAME]` run the full NFR-11 sizes unless `FACTORCHECK_BENCH_SCALE=tiny` is set (tests only; the report prints the scale label). Suites: `offer_to_activation`, `threshold_round`, `log_append`, `reconciliation`. An exceeded limit is the CLI error `bench.limit_exceeded` (exit 1, report in the message); an unknown suite is `cli.unknown_suite` (exit 1); the `factorcheck-bench` binary exits 2 for an unknown suite or scale and 1 for an exceeded limit.
Consequences: FR-API-02, NFR-11.

### D-s6-l6c-3: replay-cache scaling test  (PROVISIONAL)
Decision: the operator's replay cache is scanned in full on every evaluation (`state.seen.retain`); measured with 10 000 cached requests, 2 000 cached repeats take about 790 ms against about 80 ms with 10 cached requests. The test `nfr_11_a_cached_repeat_costs_the_same_with_10_000_remembered_requests_as_with_10` requires the larger case to stay under 2.5x the small one; replay, expiry and quota tests next to it pin the behaviour a fix must keep.
Consequences: NFR-11, FR-REG-05, FR-REG-06.

### D-s6-l6c-4: reconciliation benchmark prices proof verification separately  (PROVISIONAL)
Decision: the 100 000-purchase reconciliation runs the real enclave engine (`SimEnclave`, real HPKE sealing and opening, signed run intent, DLEQ-verified threshold tag derivation at three real operator services over loopback HTTP, the domain checks, signed and sealed outputs) on the sum of 10 supplier runs. Inside the engine the verification of an evidence item is a table lookup of the facts it proves, because 100 000 real zkTLS proofs cannot be made in reasonable time. The cost of one real `PresentationVerifier::verify` is measured on live-proven presentations (median of `proof_verify_samples`) and reported as `proof_verify_per_proof_nanos`, with `proof_verification_all_proofs_nanos` and `total_with_proof_verification_nanos` as projections; the headline number excludes it and says so. The expected tags of the purchases are computed from the dealt whole key (`voprf` evaluation), which equals the threshold result. The cost of tag derivation alone is measured by a separate run of bare invoices (`tag_derivation_per_invoice_nanos`). Nothing is loosened: the headline is compared with 10 s and 20 s as specified. Most conservative choice: the headline is what the real engine does; no number is hidden.
Note (lane L6d): D-s6-l6c-7 supersedes the phrase "sum of 10 supplier runs" above; the reconciliation benchmark no longer runs on a sum of 10 supplier runs, see D-s6-l6c-7.
Consequences: NFR-11, docs/bench.md.

### D-s6-l6c-5: log append and offer-to-activation compositions  (PROVISIONAL)
Decision: `log_append` times one registration's log work (domain `TagLog::check_append`, `MemTagLog::append`, recording the appended leaf) on a log prefilled to 10^6 leaves through the same path; the durable `FileTagLog` append (one `sync_data`) is reported next to it as `file_log_append_p99_nanos` on a smaller sample. `offer_to_activation` proves its presentations live before timing (zkTLS proving is excluded by NFR-11) and times ingest, offer (the node verifies the presentation), registration intent, threshold tag derivation over HTTP and the registration, to the purchase becoming Active, using the wall clock. `threshold_round` is one `derive_tag` over three HTTP operators with the published share keys fetched once and rotating factors to stay under the per-factor quota.
Consequences: NFR-11, docs/bench.md.

### D-s6-l6c-6: performance defects fixed in measured components  (PROVISIONAL)
Decision: three defects found by measurement were fixed without changing behaviour: the operator replay cache scanned every entry on each request (now an expiry-ordered index, D-s6-l6c-3); the tag log adapter rehashed every leaf on each append, head and proof (now stores subtree hashes, O(log n)); the reconciliation join compared every purchase with every invoice of every customer (now a per-customer tag index, same output order). The existing tests of each component pass unchanged.
Consequences: NFR-11, FR-REG-05, FR-REG-06, FR-REC-04.

### D-s6-l6c-7: reconciliation FAIL accepted as an open result; one run, not a split  (PROVISIONAL, orchestrator ruling)
Decision: the reconciliation number of NFR-11 (100 000 purchases against 10 s budget, 20 s limit) is measured far above its limit. The frozen operator wire is NOT changed and no concurrency is added to the enclave or the operator in this lane; the FAIL is reported honestly and `make bench` keeps exiting non-zero. Nothing is loosened, shrunk or hidden. The full case is now ONE run with one supplier and 100 000 purchases (NFR-11 says "a reconciliation run over 100 000 purchases"; a split into summed runs could hide a super-linear cost). The test `nfr_11_full_config_is_the_nfr_11_case_with_a_realistic_spread` asserts `recon_suppliers >= 10` and so contradicts the SRS wording; it is reported as test_wrong for a red-fix. `RunConfig::full()` has `recon_suppliers: 1`; the smoke scale keeps 2 to exercise the summing.
Candidate remedies, for the user to choose from (none done here): (a) RFC 9497 batched DLEQ proofs with a batch evaluate request: one proof per batch instead of per element, removes most of the verification cost and the per-request HTTP round trips; cost: changes the frozen wire format, the quota accounting (per element, not per request) and the replay key (per batch); (b) parallel derivation across threads: needs the operator not to hold its state lock during the VOPRF evaluation and the enclave to issue requests concurrently; cost: operator and enclave restructuring, care for quota and replay determinism; (c) a different budget for this number, which is a change of the SRS and D-20.
Consequences: NFR-11, D-20, docs/bench.md.

### D-s6-l6b-1: Comparison goldens are new files; M8 goldens untouched  (PROVISIONAL)
Decision: The four-strategy results are written to `testdata/scenarios/comparison/<id>.report.json`, one per scenario, for the 13 goldens and the supplementary scenario x01. The M8 goldens in `testdata/scenarios/golden` are not changed. In a comparison golden the timeline and the D block are the replay's own, so they are byte for byte the M8 golden's (D-21), and strategies A to C come from `strategies::{a,b,c}::run`. `docs/report.md` and the goldens are generated by `comparison-report write` (`make report`); `make report-check` fails with "stale" when either differs. Favours: neutral; it is the less surprising option and needs no change to a frozen golden.
Consequences: FR-BL-04, FR-BL-06, S11.

### D-s6-l6b-2: Report prose carries generated numbers only  (PROVISIONAL)
Decision: Every number in the report text is computed from the replay data at generation time (sums, audit counts, enumeration figures, counts of D's F3 and F4 detections by point); no benchmark timing is copied, `docs/bench.md` is linked instead. The sentence about D missing F3 in x01 is chosen from the data: if D detects every injected F3 the report says so instead. Scenario 11 is replayed once, and its probe figures for D come from that replay.
Consequences: FR-BL-06, S11.

### D-s6-l6d-1: shared enumeration candidate list, positions and the closest-first order  (PROVISIONAL)
Decision: strategy B's attacker and the FactorCheck probe use ONE candidate list, produced by `strategies::b::candidates(&Scenario, attacker, guesses) -> Result<Vec<Option<[u8; 32]>>, HarnessError>` (invoice keys in attack order, one slot per guess, `None` where a candidate does not normalize). The probe evaluates the list in that order through the real operators, derives each tag with the real `derive_tag` path, and looks the tag up in the leaves of the real public tag log; refused guesses are not looked up. A position is 1-based in that list. `Enumeration` gains `victim_positions` (sorted positions of the victim keys the list contains) and `closest_first_position` (position of the first victim key if the same candidates were sorted by |dPO| + |dRef| to the window centre, ties resolved in the attacker's favour, so the earliest possible position). `ProbeResult` gains `recovered`, `victims` (same definition as B, D-s6-l6a-10) and `success_bp`. The M8 golden of scenario 11 is unchanged (D-21). Quota hour of a position = ceil(position / quota), whole-list hours = ceil(list length / quota), k colluding factors take ceil(list length / (quota x k)) hours. Favours: the attacker (conservative against D).
Consequences: FR-BL-02, FR-REG-06, S11; tests `fr_bl_02_*`, `s11_text_*`.

### D-s6-l6d-2: audit odds, definition of the printed numbers  (PROVISIONAL)
Decision: over ALL k-subsets of the funded invoices (k = the sample size of strategy A), with the same `audit_sees` rule and the same audit instant (first funding + 30 days, inside the horizon), the report prints (a) how many injected frauds an audit could see at all, (b) the number of samples that contain at least one such fraud and its share in basis points (integer division), (c) the expected number of frauds found as a fraction in lowest terms and in basis points of the injected frauds (10000 x num / (den x injected), integer division). Neither the scenario nor the audit seed is changed. For x01 the hand computation is 6 of 8 visible, 111 of 231 samples (4805 bp), expected 6/11 (681 bp).
Consequences: FR-BL-05, FR-BL-06; tests `fr_bl_05_*`.

### D-s6-l6d-3: I8 facts of a run, charts, and wording tests  (PROVISIONAL)
Decision: `Harness::i8_facts() -> &[I8Fact]` gives, per `schedule_run` entry and customer, the factor-side outstanding and the approved-unpaid sum the enclave compares for I8; the report sentence explaining why D misses an F3 in x01 cites those numbers and says "within" only when outstanding <= approved unpaid. The report gets a `## Charts` section (after "Audit horizon") with mermaid `xychart-beta` blocks (frauds detected per strategy, money advanced against bad invoices per strategy, both over the 13 goldens, y-axis from 0) and a table with the same numbers. Tests parse fixed sentence shapes; they are written in the headers of the test files.
Consequences: FR-BL-06, S11; tests `fr_bl_06_*`.

### D-s6-l6d-4: implementation details of the fair probe and the report text  (PROVISIONAL)
Decision: (a) the probe skips a candidate that does not normalize (no evaluation, no quota use) and stores the tags it derived; the lookup in the public tag log (`GET .../log/leaves`, register leaves) and the count of victims (tags of accepted registrations by other factors) happen once at the end of the replay, so victims are defined exactly as in strategy B over the whole scenario. (b) The quota printed in the scenario 11 text is the measured number of evaluations the operators granted within the replay's one hour. (c) The text prints colluding factors for K = 2 and K = 10. (d) The F3 sentence cites the last I8 fact of the customer that carries a missed F3. (e) The I8 facts approximate the enclave's "usable invoices" by the invoices the supplier proves in that run; the test of the alerts of the replay checks the agreement. (f) The audit odds are computed combinatorially (binomials in checked u128), equal to the enumeration of all samples.
Consequences: FR-BL-02, FR-BL-05, FR-BL-06, S11.

### D-56: Portals whose pages repeat invoice fields are not grade A  (CONFIRMED, user, 2026-12-20)
Context: a JSON portal proof shows each mapped field as a `"key":"value"` span, but not where on the page it was, nor which page was requested (FR-ZK-02 hides the request). On a host whose pages repeat a mapped key (lists, history, nested objects) or echo supplier-written JSON, a modified prover can combine fields from different invoices under a genuine notary signature (docs/trust-assumptions.md).
Decision: such a portal is not configured as grade A until a proof can bind the fields to one invoice object. Only portals whose every page on that host is a flat single-invoice object with standard JSON escaping may be grade A. This is a rule for whoever writes a portal's adapter YAML: the code cannot detect it, because the risk lies in the host's other pages, which no proof shows.
Consequences: FR-ZK-02, FR-SRC-07, docs/trust-assumptions.md, README known limits.

### D-57: The 100 000-purchase reconciliation time is a documented limit  (CONFIRMED, user, 2026-12-20)
Context: NFR-11 budgets a reconciliation run over 100 000 purchases at 10 s in the enclave (D-20: 2x slack, failure gates the owning stage). The single run measures about 480 s (docs/bench.md). Nearly all of it is the per-invoice threshold tag derivation: for each supplier invoice the enclave blinds the key, asks two operators in turn over HTTP and verifies each DLEQ proof. About 1 ms per invoice is attributed (proof checks about 0.44 ms, operator evaluations about 0.32 ms, HTTP and blinding); the remaining 2 to 4 ms per invoice is not attributed. The remedies (RFC 9497 batched proofs, parallel derivation, D-s6-l6c-7) change the frozen operator protocol or the operators' quota handling.
Decision: the time is accepted as a documented limit of this version. The NFR-11 budget and the 2x limit are not changed: `make bench` keeps measuring against them, prints the result as FAIL and exits non-zero, so the gap stays visible. The stage gate of D-20 is waived for this one number only; the other three NFR-11 numbers stay gated. Supersedes the open part of D-s6-l6c-7.
Consequences: NFR-11, D-20, docs/bench.md, README, M10.
