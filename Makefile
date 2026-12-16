# FactorCheck gates (plan: Make targets, NFR-15, D-23). Every recipe fails loudly; nothing is skipped silently.
SHELL := bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := ci

TRACE_DIR := target/trace

.PHONY: ci trace trace-strict determinism bench certs anvil report report-check

# NFR-15: fmt, clippy -D warnings, cargo deny, tests (nothing skipped), coverage gate on domain and app only,
# forge test, archtest, trace report. An #[ignore] test that is not in docs/trace-deferred.yaml fails `make trace`.
#
# Coverage (D-23, D-39): docs/coverage-scope.yaml picks the scope through scripts/coverage-scope.sh. `lanes` measures
# the listed files only (aggregate 90 percent; an empty list says so and skips llvm-cov); `whole_crate` measures
# domain and app. `cargo llvm-cov` exits 1 with "no coverage data found" on code-free crates, so whole_crate says
# so explicitly while both hold only comments and blank lines, and applies 90 percent from the first line of code.
# An unknown mode or key fails before anything is measured.
#
# forge test (D-15): forge exits 1 when the project has no tests. While contracts/test holds no *.t.sol the gate
# says so and passes explicitly; once a test exists forge test runs unconditionally.
ci:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	cargo deny check
	cargo test --workspace
	@mode="$$(bash scripts/coverage-scope.sh mode --scope docs/coverage-scope.yaml)" || exit $$?; \
	case "$$mode" in \
	whole_crate) rc=0; grep -rqvE --include='*.rs' '^[[:space:]]*(//.*)?$$' crates/domain/src crates/app/src || rc=$$?; if [ $$rc -eq 0 ]; then cargo llvm-cov -p factorcheck-domain -p factorcheck-app --fail-under-lines 90; elif [ $$rc -eq 1 ]; then echo "coverage gate: crates/domain and crates/app contain no code yet; nothing to measure, 90 percent threshold applies from the first line of code"; else echo "coverage gate: cannot scan crates/domain/src and crates/app/src (grep exit $$rc)" >&2; exit $$rc; fi ;; \
	lanes) if grep -qE '^[[:space:]]*-[[:space:]]+path:' docs/coverage-scope.yaml; then pkgs="$$(bash scripts/coverage-scope.sh packages --scope docs/coverage-scope.yaml)" || exit $$?; mkdir -p target/coverage; cargo llvm-cov $$pkgs --json --summary-only --output-path target/coverage/lanes.json; bash scripts/coverage-scope.sh check --scope docs/coverage-scope.yaml --json target/coverage/lanes.json; else bash scripts/coverage-scope.sh check --scope docs/coverage-scope.yaml; fi ;; \
	*) echo "coverage scope: unexpected mode $$mode" >&2; exit 2 ;; \
	esac
	cd contracts && if [ -n "$$(find test -name '*.t.sol')" ]; then forge test; else echo "forge test: contracts/test has no Solidity tests yet (LogAnchor lands in lane L2d); gate is empty by plan"; fi
	cargo test -p factorcheck-archtest
	make trace

# Stage 0: report only (D-32). Prints one line per ID and a SUMMARY.
trace: $(TRACE_DIR)/lists
	bash scripts/trace.sh --srs docs/srs.md --tests $(TRACE_DIR)/tests.txt --ignored $(TRACE_DIR)/ignored.txt --sol-tests $(TRACE_DIR)/sol-tests.txt --deferred docs/trace-deferred.yaml --report-only

trace-strict: $(TRACE_DIR)/lists
	bash scripts/trace.sh --srs docs/srs.md --tests $(TRACE_DIR)/tests.txt --ignored $(TRACE_DIR)/ignored.txt --sol-tests $(TRACE_DIR)/sol-tests.txt --deferred docs/trace-deferred.yaml

# Always regenerated: the test list must reflect the current tree.
.PHONY: $(TRACE_DIR)/lists
$(TRACE_DIR)/lists:
	mkdir -p $(TRACE_DIR)
	cargo test --workspace -q -- --list > $(TRACE_DIR)/all.txt
	grep -E ': test$$' $(TRACE_DIR)/all.txt > $(TRACE_DIR)/tests.txt
	cargo test --workspace -q -- --list --ignored > $(TRACE_DIR)/ignored-all.txt
	{ grep -E ': test$$' $(TRACE_DIR)/ignored-all.txt || true; } > $(TRACE_DIR)/ignored.txt
	{ grep -rhoE 'function (test|testFuzz|testFail)_[A-Za-z0-9_]*' contracts/test --include='*.sol' || true; } | sed 's/^function //' | sort -u > $(TRACE_DIR)/sol-tests.txt

# NFR-02: Stage 0 gate is explicitly empty (see the test header); registered comparisons run from Stage 3.
determinism:
	cargo test -p factorcheck-testkit --test nfr_02_determinism_gate -- --nocapture

# NFR-11: prints each number next to its budget and 2x limit; exits non-zero when a limit is exceeded.
# FACTORCHECK_BENCH_SCALE=tiny runs a small smoke version; the default is the full scale.
bench:
	cargo run --release -p factorcheck-bench

# FR-BL-06: regenerate docs/report.md and the comparison goldens; report-check fails when either is stale.
report:
	cargo run -p factorcheck-harness --bin comparison-report -- write --root .

report-check:
	cargo run -p factorcheck-harness --bin comparison-report -- check --root .

certs:
	bash scripts/certs.sh

anvil:
	docker run --rm -p 127.0.0.1:8545:8545 romangzz/anvil
