//! FR-SCN-04: two runs of the same scenario give byte-identical reports; no timestamps (NFR-02, NFR-03).

use crate::common::*;
use factorcheck_harness::{run_scenario, run_yaml, Scenario};
use proptest::prelude::*;

#[test]
fn fr_scn_04_two_runs_are_byte_identical_json_and_markdown() {
    for name in SELF_TESTS {
        let yaml = scenario_yaml(name);
        let a = run_yaml(&yaml).expect("first run");
        let b = run_yaml(&yaml).expect("second run");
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
        assert_eq!(a, b, "{name} report value");
    }
}

#[test]
fn fr_scn_04_rendering_the_same_report_twice_is_stable() {
    let r = run_yaml(&scenario_yaml("st01-happy-path")).expect("run");
    assert_eq!(r.to_json(), r.to_json());
    assert_eq!(r.to_markdown(), r.to_markdown());
}

#[test]
fn fr_scn_04_an_interleaved_other_run_changes_nothing() {
    let yaml = scenario_yaml("st02-double-sale");
    let first = run_yaml(&yaml).expect("run").to_json();
    run_yaml(&scenario_yaml("st04-lifecycle")).expect("other run");
    run_yaml(&scenario_yaml("st01-happy-path")).expect("other run");
    assert_eq!(first, run_yaml(&yaml).expect("run").to_json());
}

#[test]
fn fr_scn_04_concurrent_runs_are_byte_identical() {
    let yaml = scenario_yaml("st04-lifecycle");
    let handles: Vec<_> = (0..4)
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
fn fr_scn_04_run_scenario_on_a_loaded_scenario_is_repeatable() {
    let s = Scenario::from_yaml(&scenario_yaml("st02-double-sale")).expect("load");
    assert_eq!(
        run_scenario(&s).expect("run").to_json(),
        run_scenario(&s).expect("run").to_json()
    );
}

#[test]
fn fr_scn_04_json_is_canonical() {
    for name in SELF_TESTS {
        let json = run_yaml(&scenario_yaml(name)).expect("run").to_json();
        let value: serde_json::Value = serde_json::from_str(&json).expect("parses");
        // canonical() panics on null and on non-integer numbers (NFR-03).
        assert_eq!(
            canonical(&value),
            json,
            "{name}: sorted keys, no whitespace"
        );
        assert!(!json.ends_with('\n'));
    }
}

#[test]
fn fr_scn_04_report_contains_no_timestamps() {
    let instant = regex::Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}").expect("regex");
    for name in SELF_TESTS {
        let r = run_yaml(&scenario_yaml(name)).expect("run");
        assert!(
            !instant.is_match(&r.to_json()),
            "{name} json has a timestamp"
        );
        assert!(
            !instant.is_match(&r.to_markdown()),
            "{name} markdown has a timestamp"
        );
    }
}

#[test]
fn fr_scn_04_different_scenarios_give_different_reports() {
    let a = run_yaml(&scenario_yaml("st01-happy-path"))
        .expect("run")
        .to_json();
    let b = run_yaml(&scenario_yaml("st02-double-sale"))
        .expect("run")
        .to_json();
    assert_ne!(a, b);
}

#[test]
fn fr_scn_04_world_state_is_deterministic_across_runs() {
    let build = || {
        let s = Scenario::from_yaml(&scenario_yaml("st02-double-sale")).expect("load");
        let mut h = factorcheck_harness::Harness::new(&s).expect("world");
        h.run().expect("run");
        (
            h.program_id(),
            h.participant_id("factor-a"),
            h.purchase_id("offer-a"),
            h.tree_size(),
            h.port_calls().to_vec(),
        )
    };
    assert_eq!(
        build(),
        build(),
        "ids derive from the scenario and seeded randomness, never from ambient entropy"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4, failure_persistence: None, rng_seed: proptest::test_runner::RngSeed::Fixed(0xD373), ..ProptestConfig::default() })]

    #[test]
    fn fr_scn_04_generated_scenarios_replay_byte_identically(face in proptest::sample::select(RECORDED_FACES.to_vec()), factors in 1usize..=3, sold in 0usize..=3) {
        let yaml = generated_yaml("gen-4", face, sold, factors);
        let a = run_yaml(&yaml).expect("run");
        let b = run_yaml(&yaml).expect("run");
        prop_assert_eq!(a.to_json(), b.to_json());
        prop_assert_eq!(a.to_markdown(), b.to_markdown());
    }
}
