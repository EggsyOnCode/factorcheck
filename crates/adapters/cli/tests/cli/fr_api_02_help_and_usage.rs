//! FR-API-02: help lists every command; usage errors exit 2 with the error body on stderr.

use super::common::*;

const COMMANDS: [&str; 7] = [
    "prove",
    "log audit",
    "enclave verify",
    "scenario run",
    "bench run",
    "participant register",
    "registry inclusion",
];

#[test]
fn fr_api_02_help_lists_the_five_specific_commands_and_the_use_cases() {
    for args in [vec!["--help"], vec!["help"], vec!["-h"]] {
        let stub = Stub::new();
        let out = stub.run(&args);
        assert_eq!(out.code, 0, "{args:?}: {out:?}");
        assert_eq!(out.stderr, "");
        for command in COMMANDS {
            assert!(
                out.stdout.contains(command),
                "{args:?}: help names `{command}`:\n{}",
                out.stdout
            );
        }
        assert!(
            out.stdout.contains("factorcheck"),
            "the binary is named factorcheck (D-31)"
        );
        assert!(!out.stdout.contains("assay"), "the old name is gone (D-31)");
        assert_eq!(stub.calls(), Vec::new(), "help calls no service");
    }
}

#[test]
fn fr_api_02_no_arguments_is_a_usage_error() {
    let stub = Stub::new();
    let out = stub.run(&[]);
    assert_eq!(out.code, 2, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "cli.usage");
}

#[test]
fn fr_api_02_unknown_command_and_unknown_flag_are_usage_errors() {
    let stub = Stub::new();
    for args in [
        vec!["frobnicate"],
        vec!["log", "frobnicate"],
        vec!["log", "audit", "--frobnicate", "1"],
        vec!["scenario"],
        vec!["bench"],
        vec!["enclave"],
    ] {
        let out = stub.run(&args);
        assert_eq!(out.code, 2, "{args:?}: {out:?}");
        assert_eq!(out.stdout, "", "{args:?}");
        assert_eq!(error_code(&out), "cli.usage", "{args:?}");
    }
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_usage_errors_are_deterministic() {
    let a = Stub::new().run(&["frobnicate"]);
    let b = Stub::new().run(&["frobnicate"]);
    assert_eq!(a, b);
}
