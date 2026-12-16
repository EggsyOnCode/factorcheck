//! `factorcheck-bench`: what `make bench` runs (NFR-11, D-20). Prints the report on stdout and exits non-zero
//! when a 2x-slack limit is exceeded.

fn main() {
    std::process::exit(factorcheck_bench::cli_main(
        std::env::args().skip(1).collect(),
    ));
}
