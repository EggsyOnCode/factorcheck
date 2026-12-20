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
| `reconciliation` over 100 000 purchases, ONE run | 10 s | 20 s | 463.3 s (one run); 441.6 s and 330.7 s (earlier, 10 runs of 10 000 summed) | FAIL (above 2x) |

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

The real enclave engine (`SimEnclave`, real HPKE, signed run intent) does ONE run with one supplier over all
100 000 purchases, as NFR-11 words it (a split into summed runs could hide a super-linear cost). The run has
3 factors, 50 customers, about 129 000 evidence items with realistically sized proof blobs (2 133 bytes), a mix of
approved, paid (mostly fully remitted, some short, some unremitted), scheduled and unmatched purchases. The
single run was possible: it takes about 463 s, below the 10 minute limit of a run intent, so no security limit
had to be worked around. The timed part is: opening and parsing every sealed input (about 623 MB), the run
intent, tag derivation for every invoice through three real operator services over HTTP with DLEQ verification,
the reconciliation checks, and signing and sealing the outputs. (`RunConfig` can still split into several runs
that are summed; the smoke scale does, the full case does not.)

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

The user accepted this as a documented limit of this version (D-57). The budget and the limit are unchanged, so
`make bench` still reports FAIL and exits non-zero for this number.

At full scale one run of 100 000 purchases takes 463.3 s against a 10 s budget and a 20 s limit: a FAIL, about
23 times the limit. Nothing was loosened, shrunk or hidden; `make bench` exits non-zero. The earlier split
measurement (10 supplier runs of 10 000 summed) gave 441.6 s and 330.7 s under different machine load. The
remedies and their costs are in D-s6-l6c-7; none is done in this lane.

Measured:

- the per-purchase cost is linear in the run size: 4.46 ms at 10 000 purchases, 4.77 ms at 30 000 and 4.63 ms
  at 100 000 (single runs, same machine), so the single run shows no super-linear component;
- tag derivation priced alone, on a separate run of 500 bare invoices: 2.9 ms per invoice in the full run, but
  4.7 ms and 4.75 ms in the 10 000 and 30 000 runs. This probe varies a lot with machine load, which is why the
  derivation cost is quoted as a range;
- the domain checks (I7 to I10) take 0.63 s of the 463 s;
- one real proof verification: 0.20 ms median, so 25.8 s for the 129 000 proofs, which the headline excludes
  (total with it: 489.2 s).

Inferred, not measured directly: with the derivation probe at 4.7 ms per invoice the derivation alone accounts for
about the whole per-purchase time (4.46 to 4.77 ms), so the run is dominated by the per-invoice threshold
derivation (a blind, sequential evaluation requests over HTTP and DLEQ verification per invoice, on one thread).
The report's `unattributed_nanos` (total minus the probe price times the purchases minus the domain checks) is
only as good as that probe: it is 174 s (about 1.7 ms per invoice) with the 2.9 ms probe of the full run and
about 0 with the 4.7 ms probe of the 10 000 run. It was not attributed further (no per-part timers inside the
engine), so about 1.7 ms per invoice of the full run is not attributed to a component.

10 s for 100 000 purchases is 100 microseconds per purchase. The two DLEQ verifications per invoice alone cost
more than that at the measured 0.2 ms each, so the budget is not reachable by sequential per-invoice derivation
(inference from the measured costs, not a claim that no design can meet it). Batching (RFC 9497 batched proofs)
or parallel derivation would address it; both need changes outside this lane's ownership (D-s6-l6c-7).

Fixed in this lane and not the cause: the replay cache scan at the operator, the tag log rehash and the
quadratic purchase-to-invoice join in the domain check (3 000 purchases: 896 ms before, 26 ms after).

## Performance defects fixed on the way (behaviour unchanged)

- operator replay cache scanned every remembered request per request: now an expiry-ordered index;
- tag log rehashed every leaf per append: now keeps subtree hashes (O(log n));
- reconciliation join compared every purchase with every invoice: now a per-customer tag index.
