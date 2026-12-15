//! The clap command tree (FR-API-02, D-s4-l4c-1). Parsing only; execution is in `exec`.

use clap::{Arg, ArgAction, Command};

fn file() -> Arg {
    Arg::new("file")
        .long("file")
        .value_name("FILE")
        .required(true)
        .help("JSON command body (same fields as the HTTP request body)")
}

fn caller() -> Arg {
    Arg::new("as")
        .long("as")
        .value_name("PARTICIPANT")
        .required(true)
        .help("Calling participant id (32 hex characters)")
}

fn id(name: &'static str, help: &'static str) -> Arg {
    Arg::new(name).value_name(name).required(true).help(help)
}

fn number(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name("N")
        .required(true)
        .value_parser(clap::value_parser!(u64))
}

fn body(name: &'static str, about: &'static str) -> Command {
    Command::new(name).about(about).arg(file())
}

fn group(name: &'static str, about: &'static str, subs: Vec<Command>) -> Command {
    Command::new(name)
        .about(about)
        .subcommand_required(true)
        .subcommands(subs)
}

fn pcr(name: &'static str) -> Arg {
    Arg::new(name)
        .long(name)
        .value_name("HEX")
        .required(true)
        .help("Published enclave measurement, 96 hex characters")
}

fn commands() -> Vec<Command> {
    vec![
        group(
            "program",
            "Program setup",
            vec![body("create", "Create a program")],
        ),
        group(
            "participant",
            "Participants",
            vec![body("register", "Register a participant")],
        ),
        group(
            "evidence",
            "Evidence",
            vec![
                body("ingest", "Ingest source records"),
                Command::new("get")
                    .about("Read an evidence record")
                    .arg(id("evidence_id", "Evidence id"))
                    .arg(caller()),
                Command::new("verify")
                    .about("Verify an evidence record")
                    .arg(id("evidence_id", "Evidence id"))
                    .arg(caller()),
            ],
        ),
        group("offer", "Offers", vec![body("submit", "Submit an offer")]),
        group(
            "purchase",
            "Purchases",
            vec![
                body("receipt", "Record a receipt"),
                body("close", "Close a purchase"),
                Command::new("status")
                    .about("Show a purchase")
                    .arg(id("purchase_id", "Purchase id"))
                    .arg(caller()),
            ],
        ),
        group(
            "registry",
            "Registration log",
            vec![
                body("intent", "Open a registration intent"),
                body("register", "Register a tag"),
                Command::new("inclusion")
                    .about("Inclusion proof of a leaf")
                    .arg(id("program_id", "Program id (64 hex characters)"))
                    .arg(number("index"))
                    .arg(number("size")),
                Command::new("consistency")
                    .about("Consistency proof between two sizes")
                    .arg(id("program_id", "Program id (64 hex characters)"))
                    .arg(number("old"))
                    .arg(number("new")),
                Command::new("anchor")
                    .about("Latest signed anchor")
                    .arg(id("program_id", "Program id (64 hex characters)")),
            ],
        ),
        group(
            "run",
            "Reconciliation runs",
            vec![
                body("schedule", "Schedule a run"),
                Command::new("result")
                    .about("Show a run result")
                    .arg(id("run_id", "Run id"))
                    .arg(caller()),
                Command::new("attestation").about("Show the enclave attestation document"),
                body("input", "Submit a sealed input"),
            ],
        ),
        group(
            "alert",
            "Duplicate alerts",
            vec![
                body("consent", "Consent to disclose identity for an alert"),
                Command::new("list").about("List alerts").arg(caller()),
            ],
        ),
        group(
            "log",
            "Public registration log",
            vec![Command::new("audit")
                .about("Recompute active duplicates from the public log")
                .arg(
                    Arg::new("leaves")
                        .long("leaves")
                        .value_name("FILE")
                        .help("JSON array of 109-byte leaves as lowercase hex"),
                )
                .arg(
                    Arg::new("program")
                        .long("program")
                        .value_name("PROGRAM")
                        .help("Program id; audits through the registry service"),
                )
                .arg(
                    Arg::new("size")
                        .long("size")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64)),
                )],
        ),
        group(
            "enclave",
            "Enclave attestation",
            vec![Command::new("verify")
                .about("Verify an attestation document offline")
                .arg(
                    Arg::new("doc")
                        .long("doc")
                        .value_name("FILE")
                        .required(true)
                        .help("Attestation document JSON"),
                )
                .arg(
                    Arg::new("root")
                        .long("root")
                        .value_name("FILE")
                        .required(true)
                        .help("Trusted root certificate (PEM)"),
                )
                .arg(pcr("pcr0"))
                .arg(pcr("pcr1"))
                .arg(pcr("pcr2"))
                .arg(
                    Arg::new("accept-simulated")
                        .long("accept-simulated")
                        .action(ArgAction::SetTrue)
                        .help("Accept a simulated attestation (development only)"),
                )
                .arg(
                    Arg::new("now")
                        .long("now")
                        .value_name("MS")
                        .value_parser(clap::value_parser!(i64))
                        .help("Verification time in milliseconds since the Unix epoch"),
                )],
        ),
        group(
            "scenario",
            "Scenario harness",
            vec![Command::new("run")
                .about("Run a scenario file")
                .arg(id("file", "Scenario file"))
                .arg(
                    Arg::new("markdown")
                        .long("markdown")
                        .action(ArgAction::SetTrue)
                        .help("Print the Markdown report instead of JSON"),
                )],
        ),
        Command::new("prove")
            .about("Produce a proof with a portal or network adapter")
            .arg(
                Arg::new("adapter")
                    .long("adapter")
                    .value_name("NAME")
                    .required(true),
            )
            .arg(
                Arg::new("arg")
                    .long("arg")
                    .value_name("KEY=VALUE")
                    .action(ArgAction::Append),
            ),
        group(
            "bench",
            "Benchmarks",
            vec![Command::new("run")
                .about("Run a benchmark suite")
                .arg(Arg::new("suite").long("suite").value_name("NAME"))],
        ),
    ]
}

/// Every command as a space-separated path, for the root help.
fn listing(commands: &[Command]) -> String {
    let mut lines = String::from("Commands:\n");
    for command in commands {
        let subs: Vec<&Command> = command.get_subcommands().collect();
        if subs.is_empty() {
            lines.push_str(&format!("  {}\n", command.get_name()));
        }
        for sub in subs {
            lines.push_str(&format!("  {} {}\n", command.get_name(), sub.get_name()));
        }
    }
    lines
}

/// The whole command tree. The binary is named `factorcheck` (D-31).
pub(crate) fn command() -> Command {
    let commands = commands();
    let list = listing(&commands);
    Command::new("factorcheck")
        .about("FactorCheck command line")
        .subcommand_required(true)
        .subcommands(commands)
        .after_help(list)
}
