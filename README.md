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

## Try it

You need Rust (rustup installs the pinned 1.95.0). The full test suite also needs
[Foundry](https://getfoundry.sh) 1.2.3.

```sh
git clone https://github.com/EggsyOnCode/factorcheck
cd factorcheck

# one invoice offered to two factors: the second registration is rejected
cargo run -p factorcheck -- scenario run crates/harness/tests/scenarios/st02-double-sale.yaml
```

The command starts a real node, mock services and operators on your machine, plays the scenario over HTTP and prints
a JSON report. This is part of it:

```json
"detections": [{ "fraud": "F2", "point": "before_funding", "subject": "inv-1" }],
"money_advanced_before_detection_minor": "0"
```

Also try `st03-inflated-invoice.yaml` (F1) and `w02-f3-dilute.yaml` (F3) in the same folder. Run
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

## Progress

| Stage | Content | State |
|---|---|---|
| 0 to 3 | Interfaces, domain core, contract, evidence sources, zkTLS, operators, simulated enclave | Done |
| 4 | Composed node, HTTP API and scenario harness | Working |
| 4 | 13 end-to-end golden scenarios | In progress, on branch `stage4/l4e` |
| 5 | On-chain anchoring with operator co-signing, on a local Anvil chain | Done |
| 6 | Comparison with three baseline approaches, benchmarks | Not started |
| 7 | Real AWS Nitro Enclave | Not started |

## Known limits

- The enclave is simulated, so it gives no hardware protection yet.
- The log and other state are kept in memory and are lost on restart.
- The three operators run inside one process. Real independence needs separate deployments.
- Nothing has been deployed to a public chain.
- A JSON portal proof shows field names and values, but not which page they came from. Portals that list several
  invoices on one page are not safe as top-grade evidence.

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

- [Requirements (SRS)](docs/srs.md)
- [Decision log](docs/decisions.md): entries marked PROVISIONAL are still open for review
- [Build plan](docs/plan.md)
- [HTTP API](docs/api.md) and [wire formats](docs/wire)

The project was first called *Assay*, and some older documents still use that name.
