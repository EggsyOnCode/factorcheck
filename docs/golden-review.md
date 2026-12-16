# Golden review (lane L4E, SRS 9.4 scenarios S01 to S13)

For the user's morning review. The expectations (YAML, direct assertions, golden JSON) were written from the SRS
narrative and decisions first. Where the real replay differed, the decision (code or expectation wrong) is below.
Goldens: `testdata/scenarios/golden/<id>.report.json`. Scenarios: `testdata/scenarios/<id>.yaml`.

## Golden values changed to match the output (each with its spec reason)

| Scenario | Value | Expected from the SRS | Actual (now in golden) | Why the expectation was wrong |
| --- | --- | --- | --- | --- |
| S07 | alerts | `remittance_break_detected` for factor A and the supplier | those two plus `over_advance_detected` for factor A and the supplier | I8 read literally: approved-unpaid is 0 after the customer paid, the purchase is still outstanding (D-s4-l4e-2, kept by ruling). |

No other golden value is bent to the output. Reversed since the first version of this file:

- S03 `submit_offer` code is `financing.grade_below_minimum` again (SRS scenario 3, FR-SRC-02): the node accepts supplier-system evidence as Unverified grade C (D-s4-l4e-6 reverses D-s4-l4e-1).
- S13 `false_positives` is 0 (a stale-evidence refusal is a program term, not an accusation of a clean invoice, D-s4-l4e-7). It briefly held 1 under the old metric.
- S01 golden (three registration leaves then three release leaves, tree size 6 after the tick, no alerts) is derived from the SRS ("no alerts; every purchase settles"). One timeline value was corrected by hand: row 18 (schedule_run) tree_size 3 to 6, because the harness schedule_run calls node.tick(), which settles every verified-paid purchase, so the release leaves are appended during the run. The SRS does not fix the tree size on that row; final size and row 19 are unchanged.

## Defects the scenarios exposed (fixed in this lane)

- S01 over three invoices: `Operator::evaluate_for_run` kept its replay cache per (run, nonce), so one run intent evaluated one element and every run with two or more invoice keys failed with `reconciliation.invalid_input`. Fix per D-43 and D-s4-l4e-5: one run intent authorizes up to `declared_invoices` evaluations.
- S01 settlement: the replay never called `EvidenceService::verify` after the paid ingest, so the tick could not settle (D-s4-l4e-8).
- S03: no route for supplier-system evidence (D-s4-l4e-6).
- S13 metric (D-s4-l4e-7).
- S11 speed (D-s4-l4e-9).

## Plain summaries (what each scenario shows)

1. Clean program: three genuine invoices of one customer go to two factors, the customer pays, the factors receive the money, the run raises no alert and every purchase settles.
2. Inflated invoice: an invoice approved at USD 179.84 is offered at USD 9,271.25; the offer is refused with `financing.amount_mismatch`, nothing is registered, F1 is caught before funding.
3. Fabricated invoice: the customer has no record, only the supplier's own system (grade C) backs it; the offer is refused at submit_offer with `financing.grade_below_minimum`, nothing is registered, F1 caught before funding.
4. Double sale: factor B's registration of the same invoice is refused with `registry.duplicate_registration`; the log keeps one leaf (D-04); both factors and the supplier get a DuplicateDetected alert; F2 caught before funding.
5. Renumbered double sale: same as 4 with a copy of the invoice under a new supplier number; the customer reference is unchanged so the tag is identical and the log still does not grow.
6. Dilution after funding: a USD 1,200 credit note on a USD 4,000 invoice with USD 3,200 advanced; the simulated-enclave run raises OverAdvanceDetected (factor and supplier); F3 caught at reconciliation, USD 3,200 advanced against a bad invoice. Real attestation is deferred (docs/trace-deferred.yaml).
7. Diverted collections: the customer pays, the supplier does not forward; the run after the five business day window raises RemittanceBreakDetected (and OverAdvanceDetected, see above); F4 caught at reconciliation.
8. Repayment from new money: the factor receives USD 720 on an unpaid invoice; EarlyRepaymentFlag is raised; F4 caught at reconciliation.
9. Missing paid status (real cXML route): the cXML network never reports Paid; the run reports remittance Unknown (factor and supplier) and no break; no false positive.
10. Equivocating operator: operator 2 answers with another key; the factor's DLEQ check fails, that evaluation is discarded, the tag equals the honest tag and registration succeeds.
11. Enumeration attempt: factor B guesses 10 000 references; exactly 1 000 are evaluated, the rest refused; the quota slows guessing and does not stop it (1 000 evaluations per hour, so a patient or colluding attacker keeps going, and a key inside the evaluated prefix would be found; here the victim key lies beyond it, see docs/report.md); the operators and the log are shown no invoice, and the log keeps factor A's single leaf. FactorCheck-only golden (D-21). One replay took about 18 minutes in a plain debug build and takes about 30 seconds with optimized dependencies (D-s4-l4e-9, D-s4-l4e-11); the gate is under 3 minutes.
12. TLS 1.3-only portal: the portal ingest fails with `source.unsupported_tls`; the same invoice through the real cXML route is proven, offered and registered.
13. Stale evidence: evidence is 23 hours old at the offer (accepted) and 25 hours old at registration; the leaf is appended but activation is refused with `financing.stale_evidence`; the purchase stays Registered and can be withdrawn (D-03, D-25). The refusal is a program term, not an accusation of a clean invoice, so the golden shows `false_positives: 0` (D-s4-l4e-7).
