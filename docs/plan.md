# FactorCheck build plan

Source: `docs/srs.md` (amended per `docs/decisions.md`). Workflow: `.claude/skills/spec-lane-build.md`. Project renamed from Assay to FactorCheck (D-31); the repo directory keeps its old name until the user decides otherwise.

Conventions:
- Branches: stage branch `stageN/main`, lane branches `stageN/<lane>` in git worktrees (D-18). Subagents commit freely on `stageN/*`. Nothing merges to `main` without user review.
- Roles per lane, in order: test author (`test:` commits, owns every test file), implementer (never edits tests), verifier. Test-integrity rule and `red-fix:` prefix per the skill.
- Test names start with the spec ID (`fr_reg_04_...`, `i4_...`, `s04_...` for golden scenarios).
- A lane may be empty of spec IDs (support lane). A frozen interface may not change; a needed change halts the lane and becomes a decision.
- D-25 to D-30 are CONFIRMED (no auto-timeout for stale Registered purchases; Peppol table; `crates/voprf-threshold`; canonical JSON; supplier alert content; duplicate detection in the domain). D-32 to D-49 are CONFIRMED (user, 2026-12-15): S0a and S0b decisions, coverage per lane (D-39), crate allowlists (D-40, D-41, D-44, D-46), signing and enclave principal (D-42, D-43, D-45), paid-status declaration (D-47), ASCII normalization (D-48). The only open item is the HPKE crate choice (D-41, proposed by L3c, confirmed by the user before use).

## Ownership fixes for items inside shared directories (D-49 review, B10)

`crates/domain/src/shared` is mostly L1a, but these items are implemented by other lanes (their `todo!` messages name the lane):

| Item | File | Owner |
| --- | --- | --- |
| `Leaf` (wire encoding, hash, signing bytes) | `shared/log.rs` | L2b |
| `InvoiceStatus::rank` | `shared/kinds.rs` | L1b |
| `InvoiceStatus::payment_state` | `shared/kinds.rs` | L3c |
| `RatioBucket::classify` | `shared/terms.rs` | L3c |
| `ProgramTerms::new` | `shared/terms.rs` | L2a |
| event payload bodies and `Event` envelope | `events/mod.rs` | L1a |
| evidence staleness check (I2) | `shared/refs.rs` | L1b |

## Make targets (all created in S0a)

| Target | Does |
| --- | --- |
| `make ci` | fmt, clippy `-D warnings`, `cargo deny`, all tests (nothing skipped; any `#[ignore]` not in `docs/trace-deferred.yaml` fails), coverage gate (D-39: until the Stage 4 gate, at least 90% line coverage on the files the lane implemented, read from the llvm-cov JSON; from the Stage 4 gate on, whole-crate at least 90% on domain and app; no exclusions), `forge test`, archtest |
| `make trace` | every ID in `docs/srs.md` (FR, NFR, I1 to I11, golden scenarios 1 to 13) has at least one test whose name starts with it, or is listed in `docs/trace-deferred.yaml` with a reason and target stage |
| `make determinism` | runs the scenario harness and the reconciliation engine twice, compares outputs byte for byte, and compares them with committed goldens |
| `make bench` | NFR-11 benchmarks; asserted at 2x slack, reported exactly (D-20) |
| `make certs` | generates a throwaway CA and leaf certs with rcgen into git-ignored `target/` (D-15) |
| `make anvil` | starts local Anvil (docker `romangzz/anvil`) for contract and anchor tests |

## Stage 0: M0 and the interface freeze

Branch `stage0/main`. Lanes S0a and S0b run in parallel; S0c is a side agent.

### S0a skeleton (M0)
- Spec IDs: NFR-01 (property-test meta check: each of I1 to I11 has a proptest by the stage in which it is owned), NFR-02 (determinism gate, BTreeMap rule), NFR-04 (crate allowlist and deny config enforced through archtest and `cargo deny`), NFR-13 (typed config loader with defaults and startup validation), NFR-14 (stable toolchain pin, Linux x86_64, MSRV recorded), NFR-15 (fmt, clippy, deny, coverage gate).
- Depends on: nothing.
- Owns: `Cargo.toml`, `rust-toolchain.toml`, `crates/*` empty crates, `crates/archtest`, `crates/testkit` skeleton, `crates/adapters/clock` (systemclock, fakeclock), config loader, `contracts/` Foundry project (`foundry.toml`, pinned solc), `Makefile`, CI workflow, `deny.toml`, `docs/trust-assumptions.md` stub, `docs/trace-deferred.yaml`, `scripts/trace.*`.
- Exit gate: M0 exit (empty crates compile; CI passes; dependency rules 1 to 4 enforced by archtest, with rule 4 allowlisting `crates/voprf-threshold` for `crates/enclave` and nothing else); `make trace` runs and reports IDs; MSRV and toolchain choice recorded as a decision.

### S0b interface freeze
- Spec IDs: none owned (it defines shapes for others).
- Depends on: S0a skeleton compiling.
- Owns: `crates/domain/src/shared`, `crates/domain/src/events`, `crates/ports`, `docs/api.md`, `testdata/scenarios/schema.md`, `contracts/src/ILogAnchor.sol`, wire-format docs under `docs/wire/`, config key list.
- Exit gate: everything compiles with `todo!()` bodies; each frozen item cites its spec IDs; tag `interfaces-frozen`; the user reviews the freeze list.

### S0c vectors (side agent)
- Brief limits: allowed sources RFC 9497 Appendix A, RFC 9162 and the public reference implementations; output only under `testdata/vectors/` with a manifest recording provenance; generated by an independent reference script kept in `scripts/vectors/`; stop and report if any vector set cannot be produced.
- Produces: RFC 9497 ristretto255-SHA512 VOPRF vectors, RFC 9162 tree and proof vectors, key-derivation vectors with the `"factorcheck/v1"` prefix and the D-02 customer_id encoding, leaf-signature vectors with `"factorcheck/leaf/v1"` (D-31).
- Exit gate: files and manifest committed; no spec IDs owned.

### Stage 0 freeze list
- Ports: every trait in SRS 7.1 and 7.2, with `UnitOfWork`/`Tx` completed (D-14), plus `EvidenceRepo`, `ProgramRepo`, `ParticipantRepo`, `AlertLog`, `EventStore`, `IdempotencyStore`, `Clock`.
- DTOs: commands and views (minimal from the FRs), `SourceRecord`/`CanonicalFact`/`EvidenceDraft`, `Leaf`, `InclusionProof`, `ConsistencyProof`, `IntentToken`, `Expectation`, `VerifiedFacts`, `SealedInput`, `RunOutput`/`SignedRunOutput`, `AttestationDoc`, `Alert` (variants for D-04 (a) and (b)), `SignedAnchor`, `ConsentToDisclose`, `ClosePurchase { reason }`.
- Value objects: SRS 3.3 plus `CustomerPseudonym` and ID types (ProgramId, ParticipantId, PurchaseId, EvidenceId, RunId).
- Events: the SRS 3.4 list with payloads and the envelope; `DuplicateDetected` payload per D-04 (winning leaf index, tag, rejected purchase ID, attempt instant, tree size at rejection).
- Error enums: per context, `AppError`, `PortError`, a registry domain error for duplicate rejection carrying the winning leaf index and tree size at rejection (D-30; no leaf, no `TagLogStore` duplicate variant), `SourceError`, `VerifyError`; stable `code()` strings; transport mapping table (D-12).
- Config keys with defaults: freshness 24h, `remittance_window_business_days` 5, rate limit 1 000 per hour, anchor period 10 min or 1 000 leaves, disclosure buckets, roll-forward tolerance 0, `min_grade` A, intent expiry 10 min, `concentration_limit`, feature flags (`interactive-zktls`, `nitro`, `dev-dealer`, simulated-enclave acceptance).
- Contract ABI: `LogAnchor` interface and EIP-712 `Anchor(programId, epoch, size, root, nonce)` type (D-09).
- Wire formats: leaf encoding and leaf hash, intent encoding, canonical JSON for reports and digests (D-28), sealed-input envelope (D-10), HTTP routes and signature headers `X-FactorCheck-*` (D-12, D-31), adapter YAML schema, normalization profile schema, factor-book schema, metric names with prefix `factorcheck_` (D-23).
- Schemas: scenario YAML schema, report JSON schema, `trace-deferred.yaml` schema, test-name convention and ID grammar.
- Domain-separation strings: `"factorcheck/v1"`, `"factorcheck/leaf/v1"`, any other `factorcheck/...` tag.

Stage 0 gate: `make ci`, `make trace` (skeleton), `make determinism` (empty), user review of the freeze.

## Stage 1: domain foundations (M1, M2)

Branch `stage1/main`. All lanes depend on `interfaces-frozen`.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L1a value objects, normalization, keys (M1) | FR-INV-02, FR-INV-03, FR-INV-04, NFR-03 | S0b, S0c | `crates/domain/src/shared` except the items listed in the ownership fixes below, `crates/domain/src/events` (payload struct bodies and `Event` envelope), `crates/domain/src/receivables/{normalization,key}`, `config/normalization/`, `crates/adapters/normalization-yaml` (D-49.18) | FR-INV-02 to 04 pass; key-derivation vectors pass; no floating point in domain (lint plus test); coverage 90%; verifier sign-off |
| L1b Invoice and Evidence aggregates (M2) | FR-INV-01, FR-INV-05, FR-INV-06, FR-SRC-01, FR-SRC-02, I1 | L1a | `crates/domain/src/{receivables,evidence}` | listed IDs pass; D-02 ordering and grading matrix (D-05) tested table-driven; property test for I1 |
| L1c cXML and UBL adapters (M2) | FR-SRC-03, FR-SRC-04, FR-SRC-05 | S0b, L1a | `crates/adapters/src-cxml`, `crates/adapters/src-ubl`, `testdata/cxml`, `testdata/ubl` (synthetic, D-22) | FR-SRC-03 to 05 pass on sample files; vectors for parsing pass; Peppol table per D-26 |
| L1d bank and factor-book adapters (M2) | FR-SRC-08, FR-SRC-09, FR-SRC-10 | S0b, L1a | `crates/adapters/src-bank`, `crates/adapters/src-factorbook` | listed IDs pass; ambiguous fields surface as adapter errors |

Stage gate: M1 and M2 exits in order, `make trace` for those IDs, `make ci`.

## Stage 2: financing, tag log, VOPRF, contract (M3, M4, M5, plus M9 contract pulled forward)

Branch `stage2/main`. L2a to L2d run in parallel.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L2a Financing (M3) | FR-FIN-01 to FR-FIN-08, I2, I3 | L1b | `crates/domain/src/{financing,program}`, registry stub in `crates/testkit` | FR-FIN-01 to 08 pass; funding-gate property test (I2 and I3 iff) passes; D-03 transitions covered; stale evidence leaves Registered |
| L2b Tag log (M4) | FR-REG-04, FR-REG-07, FR-REG-08, FR-REG-10 (core logic), I4, I6 | S0b, S0c | `crates/domain/src/registry`, `crates/adapters/taglog`, `testdata/vectors` consumers | FR-REG-04, 07, 08, 10 pass; RFC 9162 vectors pass; I4 and I6 property tests pass. Per D-04 and D-30: detection lives in the domain `TagLog` aggregate (`Append`, `ActiveFor`) and the `taglog` adapter only stores leaves and serves proofs (no business rules in adapters). A duplicate append returns the rejection with the winning leaf index, writes no leaf, and the tree size and root are unchanged; the register/release property test treats rejection as an expected outcome. Adapter contract suite runs on both the in-memory and file-backed log |
| L2c Threshold VOPRF (M5) | FR-REG-01, FR-REG-02, FR-REG-03, FR-REG-05, FR-REG-06, I5, golden scenario 10 (component level) | S0b, S0c | `services/operator` (including `dev/` dealer, feature `dev-dealer`), `crates/voprf-threshold`, `crates/adapters/voprf-client` (re-exports the threshold crate) | M5 exit; the four D-08 acceptance gates pass; scenario 10 component test (equivocating operator fails DLEQ, evaluation discarded) passes |
| L2d LogAnchor contract | FR-ANC-01, FR-ANC-02, FR-ANC-03 | S0b | `contracts/src`, `contracts/test`, `contracts/script` | `forge test` passes including fuzz tests for signature threshold, monotonic size (strictly greater, D-09) and nonce replay; deploy script pins chain id |

L2c brief, non-negotiable (D-08): stop before writing any RFC 9497 code except the pre-approved piece. Operators use the `voprf` crate server with the key share as key (check for `VoprfServer::new_with_key` or equivalent); output and proof come from the crate and each proof is checked against that operator's share public key. In-house code allowed only in the crate `crates/voprf-threshold` (D-27; `voprf-client` re-exports it): Lagrange combination of ristretto255 points, the RFC 9497 Finalize hash over the combined unblinded element, and DLEQ verification only if the crate does not expose it. Blinding, evaluation, proof generation and all group and scalar arithmetic come from the `voprf` and `curve25519-dalek` crates; Shamir splitting only in the test-only dealer. The module must meet: whole key gives byte-for-byte the voprf crate output (FR-REG-03); RFC 9497 Appendix A vectors pass; any 2 of 3 equals the whole key and a tampered evaluation fails (I5); no unsafe and constant-time dalek types. Anything outside (a prover, a new hash-to-group, a ciphersuite change) halts the lane for a user decision. Report if the crate has no external-key constructor. Deps of `voprf-threshold` are only voprf, curve25519-dalek and sha2.

Stage gate: M3, M4, M5 exits in order; `make ci`; `make trace`; `forge test`; `make anvil` for the contract tests.

## Stage 3: zkTLS and reconciliation (M6, M7)

Branch `stage3/main`. Lanes in parallel except where noted.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L3a mock services and certs (support) | none | S0b, L1c, L1d fixtures | `services/mock-portal`, `services/mock-cxml-network`, `services/mock-ubl-ap`, `services/mock-bank`, `make certs`, TLS 1.2-only and TLS 1.3-only portals | services start locally; `make certs` works with no /etc/hosts edits; contract suite for each mock |
| L3b zkTLS and portal adapter (M6) | FR-ZK-01 to FR-ZK-05, FR-SRC-06, FR-SRC-07, golden scenarios 2 and 12 (component level) | L3a, L1c | `crates/adapters/zktls`, `crates/adapters/src-portal`, `services/notary`, `config/adapters/` | M6 exit; second portal added from config only (no code change); tlsn tag and MSRV result recorded as a PROVISIONAL decision (D-15); scenario 2 and 12 component tests pass (12: ErrUnsupportedTls and same invoice via cXML route) |
| L3c Reconciliation engine, simulated (M7) | FR-REC-01, FR-REC-03, FR-REC-04, FR-REC-05, FR-REC-06, FR-REC-07, FR-REC-08, FR-REC-09, FR-REC-10, FR-ALR-01, FR-ALR-02, FR-ALR-03, I7, I8, I9, I10 | S0b, L1a, L1b, L2c (client) | `crates/enclave`, `crates/domain/src/reconciliation`, `crates/adapters/alertsink`, simenclave | M7 exit; property tests for I7 to I10 pass (brute-force reference, input-order independence); two runs give byte-identical digests. FR-REC-04 uses `crates/voprf-threshold` (D-27, unblocked); the enclave depends on it. FR-ALR-01 covers the D-04 alert shapes (a) and (b) with inclusion proof content. D-41: L3c also proposes the single HPKE crate (`hpke` or `hpke-rs` with a libcrux or RustCrypto backend, audit status checked) to the user and uses none before confirmation. D-45: per-recipient HPKE sealing inside the enclave; D-44: verification inside the enclave with verification-only `tlsn-core` and `ed25519-dalek`; D-43: the enclave signs intents bound to a run ID. Also owns `RatioBucket::classify` (`shared/terms.rs`) and `InvoiceStatus::payment_state` (`shared/kinds.rs`) |
| L3d Attestation verification | FR-REC-02 (verification logic), FR-ENC-04 (verification logic), I11 | S0b | `crates/adapters/enclave-host/src/attestation`, test fake-Nitro document generator in `crates/testkit` | COSE parse, cert chain to a local test root, PCR0 to 2 comparison, user-data key binding, simulated-key rejection unless configured, all pass against locally generated fake documents; real-hardware part of FR-REC-02 stays in `docs/trace-deferred.yaml` |
| L3e interactive zkTLS (optional, deferred) | FR-ZK-06 | L3b | feature `interactive-zktls` only | Not required for the M6 exit; ID stays in `trace-deferred.yaml` unless the user schedules it |

Stage gate: M6 and M7 exits in order; `make ci`; `make trace`; `make determinism` for engine outputs.

## Stage 4: application and interfaces (M8)

Branch `stage4/main`. L4a first; L4b, L4c, L4d in parallel; L4e last.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L4a Application layer | NFR-05, NFR-06, NFR-07, NFR-08, NFR-12 | Stages 1 to 3 | `crates/app`, `crates/adapters/{memstore,membus}`, scheduler, outbox | use cases, UoW, outbox with at-least-once delivery (D-14), 3-retry conflict handling, idempotency including log appends (the app runs the domain duplicate check inside the per-program serialized append; a replay of a rejected duplicate with the same idempotency key returns the same rejection and writes no leaf, D-30), logs contain no keys or amounts, metrics registered and incremented (one test each, D-23); domain and app coverage at least 90% |
| L4b HTTP API and signing | FR-API-01, FR-API-03, NFR-09 | L4a | `crates/adapters/http`, `docs/api.md` consumers | all endpoints per FR-API-01; per-participant ed25519 signatures; a factor acts only on its own purchases; idempotency replay header; error mapping table |
| L4c CLI | FR-API-02 | L4a | `crates/adapters/cli`, `bin/factorcheck` | `factorcheck` exposes the same use cases plus `prove`, `log audit`, `enclave verify`, `scenario run <file>`, `bench run`; `log audit` recomputes duplicates from the public log alone |
| L4d Scenario harness | FR-SCN-01, FR-SCN-02, FR-SCN-03, FR-SCN-04 | L4a, L3a | `crates/harness`, `testdata/scenarios/schema.md` consumers | harness replays through the same application services; report is deterministic JSON plus Markdown; two runs byte-identical |
| L4e Golden scenarios over HTTP | golden scenarios 1, 3, 4, 5, 6, 7, 8, 9, 11, 13 (scenarios 2, 10 and 12 are owned by L3b and L2c and re-run here without being owned) | L4b, L4d | `testdata/scenarios/*.yaml`, goldens | M8 exit: scenarios 1 to 13 pass end to end over HTTP. Scenarios 4 and 5 also assert tree size unchanged after the rejected append (D-04). Scenario 11 has a FactorCheck-only golden (D-21). The simulated attestation is marked simulated: true |

Stage gate: M8 exit; `make ci`; `make trace`; `make determinism`; user reviews any regenerated golden diff.

## Stage 5: anchoring (M9a)

Branch `stage5/main`.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L5a anchor-evm adapter | FR-ANC-04 | L2d, S0b | `crates/adapters/anchor-evm`, `contracts/deployments/`, deploy scripts | alloy bindings generated from the ABI; adapter contract suite passes against Anvil; chain ids pinned (31337 Anvil, 84532 Base Sepolia, address pending) |
| L5b anchor co-signing flow | FR-REG-09 | L2b, L2c, L5a, L4a | operator anchor signing, app anchor scheduler | each operator verifies a consistency proof before co-signing; publish once at least 2 signatures; anchor period 10 min or 1 000 leaves |
| L5c Base Sepolia deploy (manual) | none | L5a | user-run | User supplies funded key and RPC via env; broadcast; addresses recorded. Not a gate for the stage |

Stage gate: M9a exit (as amended by D-19), `make ci`, `make trace`, `make anvil` tests.

## Stage 6: baselines and report (M10)

Branch `stage6/main`.

| Lane | Spec IDs | Depends on | Owns | Exit gate |
| --- | --- | --- | --- | --- |
| L6a Strategies A, B, C | FR-BL-01, FR-BL-02, FR-BL-03, FR-BL-05 | L4d, L4e | `crates/harness/src/strategies`, enumeration attack | each strategy reports the FR-SCN-03 metrics plus enumeration success (B), records visible to a non-owner (C), money advanced before detection |
| L6b Comparison report | FR-BL-04, FR-BL-06 | L6a | `crates/harness/src/report`, `docs/report.md` generation | one comparison table across A to D; identical inputs for all strategies; byte-identical runs; M10 exit: report covers all golden scenarios across all four strategies; FactorCheck-only expectations from M8 unchanged |
| L6c Benchmarks | NFR-11 | L4a, L3c | `benches/`, `make bench` | measured and reported; budgets within 2x slack (D-20); 100 000-purchase run in simenclave |

Stage gate: M10 exit; `make ci`; `make trace`; `make determinism`; `make bench`.

## Stage 7: real Nitro (M9b), deferred

Requires an EC2 Nitro environment from the user. Not scheduled.

| Lane | Spec IDs | Exit gate |
| --- | --- | --- |
| L7 Nitro enclave | FR-ENC-01, FR-ENC-02, FR-ENC-03, NFR-10, real-hardware part of FR-REC-02, scenario 6 with real attestation, `docs/enclave-measurement.md` | two clean builds give identical PCRs; vsock-only I/O; boot-time key bound in user data; scenario 6 passes with real attestation |

Until then `docs/trace-deferred.yaml` lists FR-ENC-01, FR-ENC-02, FR-ENC-03, NFR-10, FR-ZK-06, FR-REC-02 (real-attestation part) and scenario 6 (real-attestation variant), each with reason and target stage. Their tests are written now behind cargo feature `nitro` or `interactive-zktls`.

## Critical path

S0a -> S0b (freeze) -> L1a -> L1b -> L2a -> L4a -> L4d -> L4e -> L6a -> L6b.

Near-critical: L3b (needs tlsn build on stable; risk) and L3c feed L4e. L2b and L2c feed L4e through L4a. Off the critical path: L1c, L1d, L2d, L3a, L3d, L5a to L5c, L6c.

## Sequencing note (D-18)

SRS section 11 forbids starting a milestone before the previous one exits. Per D-18 lanes of different milestones run in parallel inside a stage once Stage 0 froze their interfaces. Milestone exits are verified in order at each stage gate, milestones merge in order, and tags m0 to m10 are applied at stage merges.

## Coverage check

Every ID appears in exactly one owning lane or is listed as deferred. "Re-run" entries in the stage gates are not ownership.

| ID | Lane | ID | Lane |
| --- | --- | --- | --- |
| FR-INV-01 | L1b | FR-REC-01 | L3c |
| FR-INV-02 | L1a | FR-REC-02 | L3d (real part deferred, Stage 7) |
| FR-INV-03 | L1a | FR-REC-03 | L3c |
| FR-INV-04 | L1a | FR-REC-04 | L3c |
| FR-INV-05 | L1b | FR-REC-05 | L3c |
| FR-INV-06 | L1b | FR-REC-06 | L3c |
| FR-SRC-01 | L1b | FR-REC-07 | L3c |
| FR-SRC-02 | L1b | FR-REC-08 | L3c |
| FR-SRC-03 | L1c | FR-REC-09 | L3c |
| FR-SRC-04 | L1c | FR-REC-10 | L3c |
| FR-SRC-05 | L1c | FR-ALR-01 | L3c |
| FR-SRC-06 | L3b | FR-ALR-02 | L3c |
| FR-SRC-07 | L3b | FR-ALR-03 | L3c |
| FR-SRC-08 | L1d | FR-API-01 | L4b |
| FR-SRC-09 | L1d | FR-API-02 | L4c |
| FR-SRC-10 | L1d | FR-API-03 | L4b |
| FR-ZK-01 | L3b | FR-SCN-01 | L4d |
| FR-ZK-02 | L3b | FR-SCN-02 | L4d |
| FR-ZK-03 | L3b | FR-SCN-03 | L4d |
| FR-ZK-04 | L3b | FR-SCN-04 | L4d |
| FR-ZK-05 | L3b | FR-ANC-01 | L2d |
| FR-ZK-06 | deferred (L3e optional) | FR-ANC-02 | L2d |
| FR-FIN-01 | L2a | FR-ANC-03 | L2d |
| FR-FIN-02 | L2a | FR-ANC-04 | L5a |
| FR-FIN-03 | L2a | FR-ENC-01 | deferred (Stage 7) |
| FR-FIN-04 | L2a | FR-ENC-02 | deferred (Stage 7) |
| FR-FIN-05 | L2a | FR-ENC-03 | deferred (Stage 7) |
| FR-FIN-06 | L2a | FR-ENC-04 | L3d |
| FR-FIN-07 | L2a | FR-BL-01 | L6a |
| FR-FIN-08 | L2a | FR-BL-02 | L6a |
| FR-REG-01 | L2c | FR-BL-03 | L6a |
| FR-REG-02 | L2c | FR-BL-04 | L6b |
| FR-REG-03 | L2c | FR-BL-05 | L6a |
| FR-REG-04 | L2b | FR-BL-06 | L6b |
| FR-REG-05 | L2c | NFR-01 | S0a |
| FR-REG-06 | L2c | NFR-02 | S0a |
| FR-REG-07 | L2b | NFR-03 | L1a |
| FR-REG-08 | L2b | NFR-04 | S0a |
| FR-REG-09 | L5b | NFR-05 | L4a |
| FR-REG-10 | L2b | NFR-06 | L4a |
| I1 | L1b | NFR-07 | L4a |
| I2 | L2a | NFR-08 | L4a |
| I3 | L2a | NFR-09 | L4b |
| I4 | L2b | NFR-10 | deferred (Stage 7) |
| I5 | L2c | NFR-11 | L6c |
| I6 | L2b | NFR-12 | L4a |
| I7 | L3c | NFR-13 | S0a |
| I8 | L3c | NFR-14 | S0a |
| I9 | L3c | NFR-15 | S0a |
| I10 | L3c | Scenario 1 | L4e |
| I11 | L3d | Scenario 2 | L3b |
| Scenario 3 | L4e | Scenario 4 | L4e |
| Scenario 5 | L4e | Scenario 6 | L4e (real-attestation variant deferred) |
| Scenario 7 | L4e | Scenario 8 | L4e |
| Scenario 9 | L4e | Scenario 10 | L2c |
| Scenario 11 | L4e (baseline columns L6a) | Scenario 12 | L3b |
| Scenario 13 | L4e | | |

Totals: FR-INV 6, FR-SRC 10, FR-ZK 6, FR-FIN 8, FR-REG 10, FR-REC 10, FR-ALR 3, FR-API 3, FR-SCN 4, FR-ANC 4, FR-ENC 4, FR-BL 6, NFR 15, invariants 11, scenarios 13. Deferred: FR-ZK-06, FR-ENC-01, FR-ENC-02, FR-ENC-03, NFR-10, the real-attestation part of FR-REC-02, scenario 6 real-attestation variant.
