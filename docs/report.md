# FactorCheck comparison report

This report compares four ways of stopping a supplier from financing the same invoice, or a false invoice, through factoring companies, on the same simulated cases. A factor advances money against an invoice a customer owes; the frauds tested are F1 (an inflated or invented invoice), F2 (the same invoice sold twice), F3 (the invoice is diluted after funding, for example by a credit note) and F4 (the customer's payment is diverted or used to repay an earlier advance). Every number below is generated from the scenario files by one command, `make report`, and a test fails when this file is out of date.

## The four strategies

- A_spreadsheet: Each factor keeps its own records and audits a small sample of funded invoices thirty days after funding, with no sharing between factors and no check against the customer before money moves.
- B_salted_hash: Factors share one salt and register a salted hash of each invoice key in a common registry, which refuses a hash that is already there but never compares amounts or asks the customer.
- C_central_registry: One central operator receives every invoice key, amount and factor identity in clear and refuses duplicate keys, but it only knows what the participants report and has no customer-side proof.
- D_factorcheck: The full FactorCheck mechanism, in which threshold operators derive blinded tags so duplicates are caught without revealing invoices, customer-side evidence is verified before funding, and a sealed reconciliation compares advances with what the customer paid.

## Method and assumptions

All four strategies read the identical scenario file: the same invoices, offers, timeline and injected frauds. Strategy D is a replay of that file on the real node composition; strategies A, B and C are deterministic models run on the same loaded scenario, defined in docs/decisions.md (D-21, and D-s6-l6a-1 to D-s6-l6a-21 for the baselines). Runs are deterministic: no clock, no randomness and no floating point is used, so two runs give byte-identical files.

The scenarios were written to exercise the frauds, so the counts below show whether each mechanism can catch a given fraud, not how often frauds happen or how often each mechanism would catch them in the real world. A fraud counts as detected at the first point where a strategy caught it: before funding, at reconciliation, or after default. Money is in minor units and summed as integers. The D part of every golden is unchanged from the M8 goldens (D-21); the four-strategy results are stored beside them in testdata/scenarios/comparison.

Strategy A audits thirty days after funding (D-s6-l6a-4) and models a 5 percent sample rounded up (D-s6-l6a-2); the baselines get the benefit of the doubt where the decisions say so, for example B uses the same key normalization as D (D-s6-l6a-7) and A is credited with seeing F1, F3 and F4 in the audited invoice (D-s6-l6a-5).

## Overall comparison

Summed over the 13 golden scenarios; F cells are detected/injected.

| strategy | F1 detected/injected | F2 detected/injected | F3 detected/injected | F4 detected/injected | detected before funding | detected at reconciliation | detected after default | undetected | false positives | money advanced against bad invoices (minor) | money advanced before detection (minor) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A_spreadsheet | 0/2 | 0/2 | 0/1 | 0/2 | 0 | 0 | 0 | 7 | 0 | 2225760 | 2225760 |
| B_salted_hash | 0/2 | 2/2 | 0/1 | 0/2 | 2 | 0 | 0 | 5 | 0 | 1765700 | 1765700 |
| C_central_registry | 0/2 | 2/2 | 0/1 | 0/2 | 2 | 0 | 0 | 5 | 0 | 1765700 | 1765700 |
| D_factorcheck | 2/2 | 2/2 | 1/1 | 2/2 | 4 | 3 | 0 | 0 | 0 | 824000 | 824000 |

- A_spreadsheet: 0 of 7 injected frauds detected
- B_salted_hash: 2 of 7 injected frauds detected
- C_central_registry: 2 of 7 injected frauds detected
- D_factorcheck: 7 of 7 injected frauds detected

## Audit horizon

Strategy A audits a sampled invoice 30 days after its first funding (D-s6-l6a-4), and every golden scenario is shorter than 30 days. Inside the 13 goldens A_spreadsheet therefore cannot catch anything by audit, so its row above reflects the horizon of the scenarios and not only the strength of audits. The supplementary section below uses a longer scenario where an audit can happen.

A audits inside the run horizon: 0 of 13

## Charts

The charts show the same numbers as the overall comparison table, summed over the 13 golden scenarios. Each chart is followed by a table with its values.

```mermaid
xychart-beta
    title "Injected frauds detected per strategy over the 13 golden scenarios"
    x-axis ["A_spreadsheet", "B_salted_hash", "C_central_registry", "D_factorcheck"]
    y-axis "frauds detected" 0 --> 7
    bar [0, 2, 2, 7]
```

| strategy | injected frauds detected |
| --- | --- |
| A_spreadsheet | 0 |
| B_salted_hash | 2 |
| C_central_registry | 2 |
| D_factorcheck | 7 |

```mermaid
xychart-beta
    title "Money advanced against bad invoices per strategy over the 13 golden scenarios"
    x-axis ["A_spreadsheet", "B_salted_hash", "C_central_registry", "D_factorcheck"]
    y-axis "minor units" 0 --> 2225760
    bar [2225760, 1765700, 1765700, 824000]
```

| strategy | money advanced against bad invoices (minor) |
| --- | --- |
| A_spreadsheet | 2225760 |
| B_salted_hash | 1765700 |
| C_central_registry | 1765700 |
| D_factorcheck | 824000 |

## Per-scenario results

| scenario | strategy | F1 | F2 | F3 | F4 | false positives | money advanced against bad invoices (minor) | money advanced before detection (minor) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| s01-clean-program | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s01-clean-program | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s01-clean-program | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s01-clean-program | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s02-inflated-invoice | A_spreadsheet | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 741700 | 741700 |
| s02-inflated-invoice | B_salted_hash | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 741700 | 741700 |
| s02-inflated-invoice | C_central_registry | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 741700 | 741700 |
| s02-inflated-invoice | D_factorcheck | 1/1 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s03-fabricated-invoice | A_spreadsheet | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 200000 | 200000 |
| s03-fabricated-invoice | B_salted_hash | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 200000 | 200000 |
| s03-fabricated-invoice | C_central_registry | 0/1 | 0/0 | 0/0 | 0/0 | 0 | 200000 | 200000 |
| s03-fabricated-invoice | D_factorcheck | 1/1 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s04-double-sale | A_spreadsheet | 0/0 | 0/1 | 0/0 | 0/0 | 0 | 288000 | 288000 |
| s04-double-sale | B_salted_hash | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s04-double-sale | C_central_registry | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s04-double-sale | D_factorcheck | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s05-renumbered-double-sale | A_spreadsheet | 0/0 | 0/1 | 0/0 | 0/0 | 0 | 172060 | 172060 |
| s05-renumbered-double-sale | B_salted_hash | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s05-renumbered-double-sale | C_central_registry | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s05-renumbered-double-sale | D_factorcheck | 0/0 | 1/1 | 0/0 | 0/0 | 0 | 0 | 0 |
| s06-dilution-after-funding | A_spreadsheet | 0/0 | 0/0 | 0/1 | 0/0 | 0 | 320000 | 320000 |
| s06-dilution-after-funding | B_salted_hash | 0/0 | 0/0 | 0/1 | 0/0 | 0 | 320000 | 320000 |
| s06-dilution-after-funding | C_central_registry | 0/0 | 0/0 | 0/1 | 0/0 | 0 | 320000 | 320000 |
| s06-dilution-after-funding | D_factorcheck | 0/0 | 0/0 | 1/1 | 0/0 | 0 | 320000 | 320000 |
| s07-diverted-collections | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 432000 | 432000 |
| s07-diverted-collections | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 432000 | 432000 |
| s07-diverted-collections | C_central_registry | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 432000 | 432000 |
| s07-diverted-collections | D_factorcheck | 0/0 | 0/0 | 0/0 | 1/1 | 0 | 432000 | 432000 |
| s08-repayment-from-new-money | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 72000 | 72000 |
| s08-repayment-from-new-money | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 72000 | 72000 |
| s08-repayment-from-new-money | C_central_registry | 0/0 | 0/0 | 0/0 | 0/1 | 0 | 72000 | 72000 |
| s08-repayment-from-new-money | D_factorcheck | 0/0 | 0/0 | 0/0 | 1/1 | 0 | 72000 | 72000 |
| s09-missing-paid-status | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s09-missing-paid-status | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s09-missing-paid-status | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s09-missing-paid-status | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s10-equivocating-operator | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s10-equivocating-operator | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s10-equivocating-operator | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s10-equivocating-operator | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s11-enumeration-attempt | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s11-enumeration-attempt | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s11-enumeration-attempt | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s11-enumeration-attempt | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s12-tls13-portal-and-cxml | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s12-tls13-portal-and-cxml | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s12-tls13-portal-and-cxml | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s12-tls13-portal-and-cxml | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s13-stale-evidence | A_spreadsheet | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s13-stale-evidence | B_salted_hash | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s13-stale-evidence | C_central_registry | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |
| s13-stale-evidence | D_factorcheck | 0/0 | 0/0 | 0/0 | 0/0 | 0 | 0 | 0 |

## Scenario 11: enumeration attempt

In scenario 11 a factor tries to learn other factors' invoice keys by guessing. Against the salted-hash registry (B) the guesses are checked offline against the registry; against FactorCheck (D) every guess has to be evaluated by the operators, which refuse beyond a quota. Both attackers use the same candidate list in the same order, and D's guesses go through the real operators and are looked up in the real public tag log. B recovered 1 of 1 victim keys; D recovered 0 of 1 victim keys.

| strategy | guesses attempted | guesses evaluated | keys recovered | victim keys | success (basis points) |
| --- | --- | --- | --- | --- | --- |
| B_salted_hash | 10000 | 10000 | 1 | 1 | 10000 |
| D_factorcheck | 10000 | 1000 | 0 | 1 | 0 |

The quota slows guessing and does not stop it. The operators evaluated 1000 of the 10000 guesses in one hour and refused the rest, a quota of 1000 evaluations per hour. The first victim key lies at position 5051 of 10000 candidates, so a patient single factor would reach it in quota hour 6 and the whole list takes 10 hours. Several colluding factors multiply the rate: with 2 colluding factors the whole list takes 5 hours, and with 10 colluding factors the whole list takes 1 hour.

An attacker who tries the nearest candidates first could need far fewer guesses: in a closest-first order the first victim key would be at position 1, ordered by distance to the centre of the window with ties resolved in the attacker's favour.

The window of candidates is centred on the ordinals the attacker has seen. This attacker has no invoice of its own, so the window is centred using the supplier's schedule (D-s6-l6a-20), which is generous to the attacker for B and D alike.

The two attacks differ in kind. B is offline, unlimited and unseen: the attacker holds the salt, tries every candidate on its own machine, and nobody can see or count the guesses. D is online and bounded per hour: every guess is an evaluation at the operators, counted by the operators, who refuse past the quota. A guess that is right within the quota still tells the attacker that the key is registered, so the quota raises the cost of guessing and gives a chance to notice it; it does not make a guessable reference safe.

## Supplementary: long horizon

The scenario x01-long-horizon-mixed-frauds is longer than the 30 day audit lag and has 22 invoices carrying 8 injected frauds of all four classes, the rest clean, so a field audit of strategy A can fall inside the run. It is not one of the 13 goldens, was written for this comparison, and is replayed once. The table has the same columns as the overall comparison.

| strategy | F1 detected/injected | F2 detected/injected | F3 detected/injected | F4 detected/injected | detected before funding | detected at reconciliation | detected after default | undetected | false positives | money advanced against bad invoices (minor) | money advanced before detection (minor) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A_spreadsheet | 0/1 | 0/2 | 0/2 | 0/3 | 0 | 0 | 0 | 8 | 0 | 1652000 | 1652000 |
| B_salted_hash | 0/1 | 2/2 | 0/2 | 0/3 | 2 | 0 | 0 | 6 | 0 | 1360000 | 1360000 |
| C_central_registry | 0/1 | 2/2 | 0/2 | 0/3 | 2 | 0 | 0 | 6 | 0 | 1360000 | 1360000 |
| D_factorcheck | 1/1 | 2/2 | 0/2 | 3/3 | 3 | 3 | 0 | 2 | 0 | 800000 | 800000 |

- A_spreadsheet: 0 of 8 injected frauds detected
- B_salted_hash: 2 of 8 injected frauds detected
- C_central_registry: 2 of 8 injected frauds detected
- D_factorcheck: 6 of 8 injected frauds detected

A audits inside the run horizon: 2 of 2

A funded 22 invoices here and audits a sample of 2, so it detected 0 of 8 injected frauds: an audit only finds a fraud when a sampled invoice carries one.

Over every possible sample, not only the one drawn: an audit could see 6 of 8 injected frauds at all (a double sale, for example, is not visible to a field audit); of the 231 possible samples of 2 of 22 invoices, 111 find at least one fraud (4805 basis points), and the expected number found is 6/11 (681 basis points of the 8 injected frauds). The sample above is one of these samples, so its result is partly luck.

FactorCheck detected 0 of 2 F3 frauds here. In run-2 the factor-side outstanding of retailer-a was 1300000 minor units against 1433500 approved unpaid, so the customer's total stayed within the approved unpaid amount and the aggregate over-advance check (I8) raised no alert, while the dilution of one invoice is only visible against that invoice. The result is included although it is unflattering for D.

## Where FactorCheck does not do better

- F3 and F4 are caught only at reconciliation, after money was advanced: over the 13 goldens D detected 3 of them at reconciliation and 0 before funding, so for those frauds FactorCheck limits the loss and raises the alarm but does not prevent the first advance.
- FactorCheck depends on evidence sources: the customer-side check is only as good as the portal or cXML record it reads, and a stale or missing record (scenarios S09 and S13) is a case it must handle, not one it removes.
- Everything here is simulated: the enclave is simulated, the notary and portals are local mocks, state is in-memory, and the operators run in one process on one machine, so network faults, real attestation and persistence are not tested by this report.
- The scenarios are few and were written by the authors of the mechanism, so they can miss frauds nobody thought of.
- Scale is a separate result: the reconciliation benchmark of NFR-11, over a large number of purchases, misses its time budget by a wide margin. See docs/bench.md for the measured numbers; they are not repeated here because this report's tests cannot check them.
