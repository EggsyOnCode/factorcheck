//! `comparison-report write|check`: generates or checks `docs/report.md` and the comparison goldens (FR-BL-06).

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::ExitCode::from(factorcheck_harness::report::comparison::run(&args))
}
