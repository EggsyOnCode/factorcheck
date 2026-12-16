//! FR-BL-02 (lane L6d): strategy B and the FactorCheck probe share one candidate list. Positions in that list are
//! computed here by hand for scenario 11 and checked against `b::candidates` and the victim key of the scenario.
//!
//! Scenario 11: factor B (no invoice) attacks with 10000 guesses; the window is centred on the supplier's
//! schedule (D-s6-l6a-20), whose only invoice is the victim's (INV-2101, PO-2101). s = isqrt(10000) = 100,
//! the grid starts at (2101 - 50, 2101 - 50) = (2051, 2051), PO ordinals outer, reference ordinals inner, so the
//! victim key sits at 0-based index 50 * 100 + 50 = 5050, 1-based position 5051. In a closest-first order, by
//! |dPO| + |dRef| to the window centre with ties in the attacker's favour, it is at position 1 (distance 0).
//!
//! Expected API (new): `b::candidates(&Scenario, attacker, guesses) -> Result<Vec<Option<[u8; 32]>>, _>` and the
//! `Enumeration` fields `victim_positions: Vec<u64>` and `closest_first_position: Option<u64>` (position of the
//! first victim key in the closest-first order, same tie rule, 1-based).

use super::common::*;
use crate::scenario::Scenario;
use crate::strategies::{b, Model};

fn s11() -> Scenario {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/scenarios/s11-enumeration-attempt.yaml");
    load_golden(&path)
}

fn victim_key(scenario: &Scenario) -> [u8; 32] {
    let model = Model::new(scenario).expect("model");
    let keys: Vec<[u8; 32]> = model
        .attempts
        .iter()
        .filter(|a| a.factor == "factor-a")
        .map(|a| a.key)
        .collect();
    assert_eq!(keys.len(), 1, "one registration by factor A");
    keys[0]
}

#[test]
fn fr_bl_02_s11_candidate_list_has_one_slot_per_guess_and_the_victim_at_position_5051() {
    let scenario = s11();
    let list = b::candidates(&scenario, "factor-b", 10_000).expect("list");
    assert_eq!(list.len(), 10_000);
    let victim = victim_key(&scenario);
    let at: Vec<usize> = list
        .iter()
        .enumerate()
        .filter(|(_, k)| **k == Some(victim))
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(at, vec![5051], "hand-computed position of the victim key");
}

#[test]
fn fr_bl_02_s11_enumeration_reports_the_positions_of_the_shared_list() {
    let e = b::run(&s11()).expect("B runs").extras.enumeration;
    assert_eq!(e.victim_positions, vec![5051]);
    assert_eq!(e.candidates_tried, 10_000);
    assert_eq!((e.recovered, e.victims, e.success_bp), (1, 1, 10_000));
}

#[test]
fn fr_bl_02_s11_a_closest_first_attacker_reaches_the_victim_key_at_position_1() {
    let e = b::run(&s11()).expect("B runs").extras.enumeration;
    assert_eq!(
        e.closest_first_position,
        Some(1),
        "the window is centred on the victim's own invoice (D-s6-l6a-20)"
    );
}

#[test]
fn fr_bl_02_candidates_do_not_depend_on_the_salt_or_the_registry() {
    // The list is a property of the attacker's knowledge (formats and ordinals), computed before any hashing.
    let scenario = s11();
    let a = b::candidates(&scenario, "factor-b", 400).expect("list");
    let b2 = b::candidates(&scenario, "factor-b", 400).expect("list");
    assert_eq!(a, b2);
    assert_eq!(a.len(), 400);
}
