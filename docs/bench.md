# Benchmarks (NFR-11)

`make bench` (equivalently `factorcheck bench run`) measures the four NFR-11 numbers on the real components and
prints, for each, the exact result, the budget and the 2x limit (D-20). It exits 1 when a number is above its
limit, 0 otherwise. Exactly at the limit is not exceeded. All times are integer nanoseconds (no floats); the
percentile is nearest-rank.

Command: `RUSTUP_TOOLCHAIN=1.95.0 make bench` (runs `cargo run --release -p factorcheck-bench`).
One suite: `factorcheck-bench --suite log_append` or `factorcheck bench run --suite log_append`.
Smoke scale for tests: `FACTORCHECK_BENCH_SCALE=tiny` (never use it for a result).

Machine of the recorded results: 12th Gen Intel(R) Core(TM) i5-12450H, 12 hardware threads, Linux, release
build, run while other builds were using the same machine (load average about 12 on 12 threads), so the numbers
are pessimistic.

## The four numbers

| Number | Budget | 2x limit | Result (full scale) | Verdict |
| --- | --- | --- | --- | --- |
| `offer_to_activation` p99 | 50 ms | 100 ms | 17.77 ms; 30.28 ms (two runs) | PASS |
| `threshold_round` p99 | 20 ms | 40 ms | 5.48 ms; 6.04 ms | PASS |
| `log_append` p99 at 10^6 leaves | 5 ms | 10 ms | 0.0042 ms; 0.0055 ms | PASS |
| `reconciliation` over 100 000 purchases | 10 s | 20 s | 441.6 s; 330.7 s | FAIL (above 2x) |

### offer_to_activation (200 timed offers, 3 warm-up)

Everything over HTTP on loopback against the composed node with signed requests, three real operator services
and a real notary and mock portal: ingest of the zkTLS presentation, the offer (the node verifies the
presentation, maps its facts, grades it), the registration intent, the threshold tag derivation at three
operators with DLEQ verification, and the registration that appends the leaf and activates the purchase. The
presentations are proven live before timing: zkTLS proving is excluded. Share keys are fetched once. Each offer
is checked to end Active (`activated` equals the sample count).

### threshold_round (300 timed rounds)

One factor-side tag derivation: blinding, one evaluation request to each of the three operators over loopback
HTTP (intent signature, expiry, quota, replay checks, VOPRF evaluation with DLEQ proof), verification of the
proofs, 2-of-3 combination. Factors rotate to stay under the per-factor quota.

### log_append (log prefilled to 10^6 leaves, 2 000 timed appends)

One registration's log work on the in-memory tag log the node composes: domain duplicate check, append with
RFC 9162 subtree hashes and new root, domain record of the leaf. The durable file-backed log (one `sync_data` per
append) is reported next to it as `file_log_append_p99_nanos` (about 1 ms on this machine, bounded by the disk
sync, not by the log).

### reconciliation (100 000 purchases, simulated enclave)

The real enclave engine (`SimEnclave`, real HPKE, signed run intent) runs 10 supplier runs (the purchases are
split across them and the times summed) with 3 factors, 50 customers, about 129 000 evidence items with
realistically sized proof blobs, a mix of approved, paid (mostly fully remitted, some short, some unremitted),
scheduled and unmatched purchases. Per run the timed part is: opening and parsing every sealed input, the run
intent, tag derivation for every invoice through three real operator services over HTTP with DLEQ verification,
the reconciliation checks, and signing and sealing the outputs.

Two numbers are reported and must not be confused:

- the headline `reconciliation total`: the engine's real work, with evidence verification inside the engine
  replaced by a lookup of the facts each proof carries (100 000 live zkTLS proofs cannot be produced in
  reasonable time; D-s6-l6c-4);
- `proof_verify_per_proof_nanos`: the median cost of one real presentation verification on live-proven
  presentations, with `proof_verification_all_proofs_nanos` and `total_with_proof_verification_nanos` as
  projections for the proofs in the run.

The breakdown also gives `tag_derivation_per_invoice_nanos` (from a separate run of bare invoices),
`domain_checks_nanos`, `engine_nanos_per_purchase` and `alerts_produced`.

## Result: the reconciliation number is above its 2x limit

At full scale the reconciliation takes 441.6 s and 330.7 s in two runs against a 10 s budget and a 20 s limit. Nothing was loosened. The cause, from the breakdown:

- the engine derives the tag of every invoice by a full threshold derivation: one blind and sequential
  evaluation requests to the operators over HTTP, each answered with a DLEQ proof that the engine verifies
  (about 0.2 ms each), at about 3.2 ms per invoice, so about 323 s of the 442 s (first run) is tag derivation;
- 10 s for 100 000 purchases is 100 microseconds per purchase, which is below the cost of the two DLEQ
  verifications alone, so the budget cannot be met by a per-invoice, sequential derivation on one thread. It
  needs batching or parallel derivation, and per-invoice work at the operators (quota and replay checks) has to
  allow it. Changing the evaluation requests or their batching changes the frozen wire formats, so it is not done
  in this lane (reported to the planner).
- Not the cause, after fixes in this lane: the replay cache scan at the operator, the tag log rehash, and the
  quadratic purchase-to-invoice join in the domain check (3 000 purchases: 896 ms before, 26 ms after; at the full
  scale the checks take well under a second per run).

Real proof verification adds about 28 s for the 129 000 proofs in the run at the measured per-proof cost.

## Performance defects fixed on the way (behaviour unchanged)

- operator replay cache scanned every remembered request per request: now an expiry-ordered index;
- tag log rehashed every leaf per append: now keeps subtree hashes (O(log n));
- reconciliation join compared every purchase with every invoice: now a per-customer tag index.
