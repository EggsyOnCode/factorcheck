//! Records the zkTLS presentations the scenario replay uses (D-s4-l4wire-3). Run by
//! `scripts/record-presentations.sh` under `faketime`; see `factorcheck_harness::recorder`.

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::ExitCode::from(factorcheck_harness::recorder::run(&args))
}
