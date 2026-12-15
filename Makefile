# FactorCheck gates (plan: Make targets, NFR-15, D-23). Every recipe fails loudly; nothing is skipped silently.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := ci

TRACE_DIR := target/trace

.PHONY: ci trace trace-strict determinism bench certs anvil

# NFR-15: fmt, clippy -D warnings, cargo deny, tests (nothing skipped), coverage gate on domain and app only,
# forge test, archtest, trace report. An #[ignore] test that is not in docs/trace-deferred.yaml fails `make trace`.
#
# Coverage (D-23): `cargo llvm-cov` exits 1 with "no coverage data found" when a crate has no executable code.
# While crates/domain and crates/app contain nothing but comments and blank lines the gate says so and passes
# explicitly; the moment either holds a line of code the 90 percent threshold applies and any failure fails CI.
#
# forge test (D-15): forge exits 1 when the project has no tests. While contracts/test holds no *.t.sol the gate
# says so and passes explicitly; once a test exists forge test runs unconditionally.
ci:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo deny check
	cargo test --workspace
	@rc=0; grep -rqvE --include='*.rs' '^[[:space:]]*(//.*)?$$' crates/domain/src crates/app/src || rc=$$?; if [ $$rc -eq 0 ]; then cargo llvm-cov -p factorcheck-domain -p factorcheck-app --fail-under-lines 90; elif [ $$rc -eq 1 ]; then echo "coverage gate: crates/domain and crates/app contain no code yet; nothing to measure, 90 percent threshold applies from the first line of code"; else echo "coverage gate: cannot scan crates/domain/src and crates/app/src (grep exit $$rc)" >&2; exit $$rc; fi
	cd contracts && if [ -n "$$(find test -name '*.t.sol')" ]; then forge test; else echo "forge test: contracts/test has no Solidity tests yet (LogAnchor lands in lane L2d); gate is empty by plan"; fi
	cargo test -p factorcheck-archtest
	make trace

# Stage 0: report only (D-32). Prints one line per ID and a SUMMARY.
trace: $(TRACE_DIR)/lists
	bash scripts/trace.sh --srs docs/srs.md --tests $(TRACE_DIR)/tests.txt --ignored $(TRACE_DIR)/ignored.txt --deferred docs/trace-deferred.yaml --report-only

trace-strict: $(TRACE_DIR)/lists
	bash scripts/trace.sh --srs docs/srs.md --tests $(TRACE_DIR)/tests.txt --ignored $(TRACE_DIR)/ignored.txt --deferred docs/trace-deferred.yaml

# Always regenerated: the test list must reflect the current tree.
.PHONY: $(TRACE_DIR)/lists
$(TRACE_DIR)/lists:
	mkdir -p $(TRACE_DIR)
	cargo test --workspace -q -- --list > $(TRACE_DIR)/all.txt
	grep -E ': test$$' $(TRACE_DIR)/all.txt > $(TRACE_DIR)/tests.txt
	cargo test --workspace -q -- --list --ignored > $(TRACE_DIR)/ignored-all.txt
	{ grep -E ': test$$' $(TRACE_DIR)/ignored-all.txt || true; } > $(TRACE_DIR)/ignored.txt

# NFR-02: Stage 0 gate is explicitly empty (see the test header); registered comparisons run from Stage 3.
determinism:
	cargo test -p factorcheck-testkit --test nfr_02_determinism_gate -- --nocapture

# Owned by later lanes; fail loudly until then.
bench:
	@echo "make bench: not implemented before lane L6c (NFR-11)" >&2; exit 1

certs:
	@echo "make certs: not implemented before lane L3a (D-15)" >&2; exit 1

anvil:
	docker run --rm -p 127.0.0.1:8545:8545 romangzz/anvil
