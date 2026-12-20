# FactorCheck

Confidential invoice verification for receivables finance, written in Rust.

A supplier can sell its unpaid invoices to a financier (a *factor*) for cash today. FactorCheck lets several
competing factors who fund the same supplier check, without showing each other their books, that:

1. **The invoice is real.** It exists and is approved in the customer's own accounts-payable system.
2. **It has not been sold twice.** No other factor has already bought it.
3. **The totals add up.** What the factors have funded fits what each customer really owes and has paid.

> **Status: work in progress, not production software.** It has had no external security audit. Every external
> system (portals, e-invoicing networks, banks) is a local mock, and the enclave is simulated. Do not use it
> with real invoices, keys or money.

## Frauds it looks for

| | Fraud | Where it is caught |
|---|---|---|
| F1 | Fake or inflated invoice | Before funding: the claim must match facts proven from the customer's system |
| F2 | One invoice sold to two factors | Before funding: the second registration is rejected |
| F3 | Invoice value reduced after funding (credit notes) | At reconciliation |
| F4 | Customer payment diverted away from the factor | At reconciliation |

## How it works

```
 customer portal / cXML network
        |  TLS session, notarized (TLSNotary)
        v
 supplier --- proof ---> FactorCheck node ---> offer ---> factor
                                |                           |
                                |              blinded invoice key
                                |                           v
                                |                3 operators (any 2 make a tag)
                                |                           |
                                |                           v
                                |             append-only log of tags ---> LogAnchor contract
                                v
                 enclave: cross-factor reconciliation ---> private alerts per party
```

- **Evidence.** zkTLS proofs (TLSNotary) show what the customer's system said, without revealing the supplier's
  login. Facts are read from the verified proof, never from what the supplier claims.
- **Duplicate check.** Each invoice becomes a pseudorandom tag through a 2-of-3 threshold VOPRF (ristretto255).
  No single operator can compute a tag alone, and operators see only blinded values.
- **Public log.** Tags go into an RFC 9162 Merkle log that anyone can audit. It holds no amounts or identities.
- **Anchoring.** Each operator checks that the log only grew, then co-signs its root (EIP-712) for the `LogAnchor`
  Solidity contract.
- **Reconciliation.** Factor books and supplier data are sealed to an enclave (HPKE). Each party receives only the
  alerts meant for it.

## Results

FactorCheck was compared with three simpler approaches on 13 scenarios written to exercise these frauds. The counts
show what each approach *can* catch, not real-world rates.

| | Spreadsheets with audits | Shared salted hashes | Central registry | FactorCheck |
|---|---|---|---|---|
| Frauds caught, 13 scenarios | 0 of 7 | 2 of 7 | 2 of 7 | 7 of 7 |
| Frauds caught, one longer scenario | 0 of 8 | 2 of 8 | 2 of 8 | 6 of 8 |

The 13 scenarios are shorter than the 30-day audit delay, so audits could not catch anything there. The
[comparison report](docs/report.md) explains this, the two frauds FactorCheck missed, and where it does no better.

Three of the four speed targets are met. Reconciling 100 000 purchases is not: it takes about 8 minutes against a
10-second target. This is accepted as a known limit of this version ([D-57](docs/decisions.md)); see
[the benchmarks](docs/bench.md).

## Try it

You need Rust (rustup installs the pinned 1.95.0). The full test suite also needs
[Foundry](https://getfoundry.sh) 1.2.3.

```sh
git clone https://github.com/EggsyOnCode/factorcheck
cd factorcheck

# one invoice offered to two factors: the second registration is rejected
cargo run -p factorcheck -- scenario run testdata/scenarios/s04-double-sale.yaml
```

The command starts a real node, mock services and operators on your machine, plays the scenario over HTTP and prints
a JSON report. This is part of it:

```json
"detections": [{ "fraud": "F2", "point": "before_funding", "subject": "inv-1" }],
"money_advanced_before_detection_minor": "0"
```

The 13 golden scenarios are in `testdata/scenarios`, with a plain summary of each in
[docs/golden-review.md](docs/golden-review.md). Run
`cargo run -p factorcheck -- --help` for all commands. `config/node.example.yaml` documents the settings of
`factorcheck serve`.

## Tests

```sh
cargo test --workspace        # all Rust tests; some start a private Anvil chain
cd contracts && forge test    # Solidity tests
```

| Target | What it checks |
|---|---|
| `make ci` | Format, lint, dependency policy, tests, coverage, contracts, architecture rules. Also needs `cargo-llvm-cov` and `cargo-deny` 0.21.0 |
| `make trace` | Which requirements have a test |
| `make determinism` | The same inputs give byte-identical output |
| `make report` | Regenerates the comparison report |
| `make bench` | Measures the speed targets. It currently exits with an error because reconciliation misses its target |

## Progress

| Stage | Content | State |
|---|---|---|
| 0 to 3 | Interfaces, domain core, contract, evidence sources, zkTLS, operators, simulated enclave | Done |
| 4 | Composed node, HTTP API, scenario harness, 13 end-to-end golden scenarios | Done |
| 5 | On-chain anchoring with operator co-signing, on a local Anvil chain | Done |
| 6 | Comparison with three baseline approaches, benchmarks | Done. Reconciliation speed is a documented limit |
| 7 | Real AWS Nitro Enclave | Not started |

## Known limits

- The enclave is simulated, so it gives no hardware protection yet.
- Reconciliation is slow at scale: about 8 minutes for 100 000 purchases.
- Guessing invoice numbers is slowed, not prevented. Operators allow each factor 1 000 lookups an hour by default, and
  a correct guess reveals that the invoice is registered.
- An invoice reduced after funding can go unnoticed when the customer's other invoices cover the difference.
- The log and other state are kept in memory and are lost on restart.
- The three operators run inside one process. Real independence needs separate deployments.
- Nothing has been deployed to a public chain.
- A JSON portal proof shows field names and values, but not which page they came from. Portals whose pages list
  several invoices must not be configured as top-grade evidence (D-56).

[docs/trust-assumptions.md](docs/trust-assumptions.md) has the details.

## Repository layout

| Path | Content |
|---|---|
| `crates/domain` | Business rules, with no I/O |
| `crates/ports`, `crates/app` | Interfaces and use cases |
| `crates/adapters` | Evidence sources, zkTLS, log, HTTP, CLI, chain, enclave host |
| `crates/enclave` | Reconciliation engine |
| `crates/voprf-threshold` | Combining operator answers into a tag |
| `crates/node`, `bin/factorcheck` | The assembled node and the command line |
| `crates/harness` | Scenario runner |
| `services` | Operator, notary and mock external systems |
| `contracts` | `LogAnchor` (Foundry) |
| `testdata` | Test vectors and recorded proofs. The key in `testdata/presentations` is a throwaway test key |

## Documentation

- [Comparison report](docs/report.md) and [benchmarks](docs/bench.md)
- [Requirements (SRS)](docs/srs.md)
- [Decision log](docs/decisions.md): entries marked PROVISIONAL are still open for review
- [Build plan](docs/plan.md)
- [HTTP API](docs/api.md) and [wire formats](docs/wire)

The project was first called *Assay*, and some older documents still use that name.

## License

MIT. See [LICENSE](LICENSE).
