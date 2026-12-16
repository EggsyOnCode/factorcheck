//! FR-BL-02, FR-REG-06, S11 (lane L6d): the enumeration probe of FactorCheck uses the SAME candidate list, in the
//! SAME order, as strategy B's attacker, derives each evaluated guess's tag through the real operators and looks
//! it up in the real public tag log. The measurement must be able to fail: when the shared list reaches the
//! victim's key inside the operators' quota, the probe recovers it.
//!
//! Fixtures (`tests/scenarios/l6d-probe-*.yaml`): factor A registers one invoice (INV-2101, PO-2101); factor B has
//! no invoice, so its candidate window is centred on the supplier's schedule (D-s6-l6a-20), which here holds only
//! that invoice. A grid of s x s candidates, s = floor(sqrt(guesses)), PO ordinals outer, reference ordinals
//! inner, starts at (2101 - s/2, 2101 - s/2), so the victim key is at 1-based position
//! (s/2) * s + s/2 + 1: 991 for 2000 guesses (s = 44) and 1276 for 2500 guesses (s = 50).
//!
//! Expected API (new): `ProbeResult { recovered: u64, victims: u64, success_bp: u64, .. }` besides `attempted`
//! and `evaluated`; `strategies::b::Enumeration::victim_positions: Vec<u64>` (sorted 1-based positions in the
//! candidate list of the victim keys the list contains); `strategies::b::candidates(&Scenario, attacker, guesses)
//! -> Result<Vec<Option<[u8; 32]>>, HarnessError>`, the invoice keys in attack order (None: not derivable).

use crate::common::scenario_yaml;
use factorcheck_harness::strategies::b;
use factorcheck_harness::{Harness, ProbeResult, Scenario};

fn load(name: &str) -> Scenario {
    Scenario::from_yaml(&scenario_yaml(name)).expect("fixture loads")
}

fn probe(name: &str) -> ProbeResult {
    let scenario = load(name);
    let mut harness = Harness::new(&scenario).expect("world builds");
    harness.run().expect("fixture replays");
    let results = harness.probe_results();
    assert_eq!(results.len(), 1, "one probe entry");
    results[0].clone()
}

fn enumeration(name: &str) -> b::Enumeration {
    b::run(&load(name)).expect("B runs").extras.enumeration
}

#[test]
fn fr_bl_02_positive_control_a_key_inside_the_quota_is_recovered_by_the_probe() {
    let p = probe("l6d-probe-inside-quota");
    assert_eq!(p.factor, "factor-b");
    assert_eq!(p.attempted, 2000);
    assert_eq!(p.evaluated, 1000, "the quota refuses the rest");
    assert_eq!(p.victims, 1, "factor A registered one key");
    assert_eq!(
        p.recovered, 1,
        "an attacker who guesses right within the quota learns that the key is registered"
    );
    assert_eq!(p.success_bp, 10_000);
}

#[test]
fn fr_bl_02_a_key_beyond_the_quota_is_not_recovered_but_b_recovers_it_offline() {
    let p = probe("l6d-probe-beyond-quota");
    assert_eq!(p.attempted, 2500);
    assert_eq!(p.evaluated, 1000);
    assert_eq!(p.victims, 1);
    assert_eq!(p.recovered, 0, "position 1276 is past the 1000 evaluated");
    assert_eq!(p.success_bp, 0);
    let e = enumeration("l6d-probe-beyond-quota");
    assert_eq!((e.recovered, e.victims, e.success_bp), (1, 1, 10_000));
}

#[test]
fn fr_bl_02_b_reports_the_position_of_the_victim_key_in_its_candidate_list() {
    assert_eq!(
        enumeration("l6d-probe-inside-quota").victim_positions,
        vec![991]
    );
    assert_eq!(
        enumeration("l6d-probe-beyond-quota").victim_positions,
        vec![1276]
    );
}

#[test]
fn fr_bl_02_the_candidate_list_is_shared_and_has_the_attack_order() {
    let scenario = load("l6d-probe-inside-quota");
    let list = b::candidates(&scenario, "factor-b", 2000).expect("list");
    let e = enumeration("l6d-probe-inside-quota");
    assert_eq!(list.len() as u64, e.candidates_tried, "one slot per guess");
    assert_eq!(list.len(), 44 * 44);
    assert!(list.iter().all(Option::is_some), "all candidates derive");
    let mut distinct: Vec<_> = list.iter().flatten().collect();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), list.len(), "no candidate is tried twice");
    // The first candidate is the corner of the grid, the victim is where B says it is: the same list.
    let again = b::candidates(&scenario, "factor-b", 2000).expect("list");
    assert_eq!(list, again, "deterministic");
    let victim_slot = e.victim_positions[0] as usize - 1;
    let others = b::candidates(&load("l6d-probe-beyond-quota"), "factor-b", 2500).expect("list");
    assert_eq!(others.len(), 50 * 50);
    assert_ne!(
        list[victim_slot], list[0],
        "the victim key is not the first candidate"
    );
}

#[test]
fn fr_bl_02_probe_recovered_is_the_number_of_victim_keys_among_the_evaluated_prefix() {
    for name in ["l6d-probe-inside-quota", "l6d-probe-beyond-quota"] {
        let e = enumeration(name);
        let p = probe(name);
        let in_prefix = e
            .victim_positions
            .iter()
            .filter(|pos| **pos <= p.evaluated)
            .count() as u64;
        assert_eq!(p.recovered, in_prefix, "{name}");
        assert_eq!(
            p.victims, e.victims,
            "{name}: same definition of victims (D-s6-l6a-10)"
        );
        assert_eq!(
            p.success_bp,
            (10_000 * p.recovered).checked_div(p.victims).unwrap_or(0),
            "{name}: integer basis points"
        );
    }
}

#[test]
fn fr_bl_02_a_probe_with_no_victim_reports_zero_victims_and_zero_success() {
    // w06: the only registered key would be the probing factor's own; nothing was registered at all.
    let scenario = Scenario::from_yaml(&scenario_yaml("w06-enumeration-probe")).expect("loads");
    let mut harness = Harness::new(&scenario).expect("world builds");
    harness.run().expect("replays");
    let p = &harness.probe_results()[0];
    assert_eq!((p.victims, p.recovered, p.success_bp), (0, 0, 0));
}
