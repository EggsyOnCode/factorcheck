//! FR-SCN-04 with real components: blinding, nonces, key shares and HPKE randomness come from the
//! scenario-seeded RNG; ports, addresses and wall-clock times never reach a report (D-s4-l4wire-1).

use crate::common::*;
use factorcheck_harness::{run_yaml, Harness, Scenario};
use regex::Regex;

const WIRE: [&str; 8] = [
    "w01-f4-divert",
    "w02-f3-dilute",
    "w03-f4-early-repayment",
    "w04-clean-run",
    "w05-equivocating-operator",
    "w07-portal-tls-downgrade",
    "w08-tls13-only-portal",
    "w09-stale-evidence",
];

#[test]
fn fr_scn_04_wire_two_runs_are_byte_identical() {
    for name in WIRE {
        let yaml = scenario_yaml(name);
        let a = run_yaml(&yaml).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let b = run_yaml(&yaml).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            a.to_json().as_bytes(),
            b.to_json().as_bytes(),
            "{name} json"
        );
        assert_eq!(
            a.to_markdown().as_bytes(),
            b.to_markdown().as_bytes(),
            "{name} markdown"
        );
    }
}

#[test]
fn fr_scn_04_wire_reports_hold_no_port_address_host_or_wall_clock_fact() {
    let leak =
        Regex::new(r"127\.0\.0\.1|localhost|0\.0\.0\.0|:[0-9]{4,5}\b|session_time|notary|\.test")
            .expect("regex");
    for name in [
        "st01-happy-path",
        "w01-f4-divert",
        "w05-equivocating-operator",
        "w08-tls13-only-portal",
    ] {
        let r = run_yaml(&scenario_yaml(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        for text in [r.to_json(), r.to_markdown()] {
            assert!(!leak.is_match(&text), "{name}: {:?}", leak.find(&text));
        }
    }
}

#[test]
fn fr_scn_04_wire_concurrent_runs_on_different_ports_give_equal_bytes() {
    let yaml = scenario_yaml("w01-f4-divert");
    let handles: Vec<_> = (0..3)
        .map(|_| {
            let y = yaml.clone();
            std::thread::spawn(move || run_yaml(&y).expect("run").to_json())
        })
        .collect();
    let outputs: Vec<String> = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .collect();
    assert!(outputs.windows(2).all(|w| w[0] == w[1]));
}

#[test]
fn fr_scn_04_wire_seeded_world_state_is_equal_across_runs() {
    let build = || {
        let s = Scenario::from_yaml(&scenario_yaml("st02-double-sale")).expect("load");
        let mut h = Harness::new(&s).expect("world");
        h.run().expect("run");
        (
            h.program_id(),
            h.participant_id("factor-a"),
            h.purchase_id("offer-a"),
            h.tag_of("offer-a"),
            h.http_requests().to_vec(),
            h.port_calls().to_vec(),
        )
    };
    assert_eq!(build(), build());
}

#[test]
fn fr_scn_04_wire_an_interleaved_run_with_another_node_changes_nothing() {
    let yaml = scenario_yaml("w02-f3-dilute");
    let first = run_yaml(&yaml).expect("run").to_json();
    run_yaml(&scenario_yaml("w04-clean-run")).expect("other run");
    assert_eq!(first, run_yaml(&yaml).expect("run").to_json());
}
