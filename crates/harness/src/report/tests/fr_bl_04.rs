//! FR-BL-04: strategy D is the full mechanism through the same application services. In the comparison its
//! block is the FactorCheck replay, byte for byte unchanged from the M8 golden (D-21).

use super::common::*;
use serde_json::Value;

fn canon(value: &Value) -> String {
    // serde_json's default map is ordered by key, so this is canonical for integer-only data.
    serde_json::to_string(value).expect("json")
}

#[test]
fn fr_bl_04_d_part_of_every_comparison_golden_is_byte_for_byte_the_m8_golden() {
    for id in GOLDEN_IDS {
        let (_, comparison) = comparison_golden(id);
        let d = &comparison["strategies"][3];
        let m8 = m8_golden(id);
        let m8_d = m8["strategies"]
            .as_array()
            .and_then(|s| s.last())
            .unwrap_or_else(|| panic!("{id}: M8 golden has strategies"));
        assert_eq!(d["strategy"], "D_factorcheck", "{id}");
        assert_eq!(canon(d), canon(m8_d), "{id}: the D block changed (D-21)");
    }
}

#[test]
fn fr_bl_04_timeline_and_header_of_every_comparison_golden_equal_the_m8_golden() {
    for id in GOLDEN_IDS {
        let (_, comparison) = comparison_golden(id);
        let m8 = m8_golden(id);
        assert_eq!(comparison["scenario"], m8["scenario"], "{id}");
        assert_eq!(comparison["schema_version"], m8["schema_version"], "{id}");
        assert_eq!(
            canon(&comparison["timeline"]),
            canon(&m8["timeline"]),
            "{id}: the FactorCheck timeline changed"
        );
    }
}

#[test]
fn fr_bl_04_m8_goldens_still_end_with_the_factorcheck_block() {
    // The M8 goldens are kept (either as they were with only D, or with D last); D is never reordered.
    for id in GOLDEN_IDS {
        let m8 = m8_golden(id);
        let last = m8["strategies"]
            .as_array()
            .expect("strategies")
            .last()
            .expect("one");
        assert_eq!(last["strategy"], "D_factorcheck", "{id}");
    }
}

#[test]
fn fr_bl_04_supplementary_d_part_equals_a_fresh_replay_of_the_scenario() {
    let (_, comparison) = comparison_golden(SUPP_ID);
    assert_eq!(comparison["strategies"][3]["strategy"], "D_factorcheck");
    assert_eq!(
        canon(&comparison["strategies"][3]),
        canon(&supp_d_value()),
        "the D block of the supplementary golden differs from a replay"
    );
    let replay: Value = serde_json::from_str(&supp_replay().to_json()).expect("json");
    assert_eq!(canon(&comparison["timeline"]), canon(&replay["timeline"]));
}

#[test]
fn fr_bl_04_the_report_states_d_totals_equal_to_the_m8_goldens_summed() {
    let md = report_md();
    let table = single_table(&section(&md, "Overall comparison"), "overall");
    let row = table
        .rows
        .iter()
        .find(|r| r[0] == "D_factorcheck")
        .expect("a D row");
    let mut sum = Summary::default();
    for id in GOLDEN_IDS {
        sum.add(&Summary::of(&m8_golden(id)["strategies"][0]));
    }
    assert_eq!(row[1..].to_vec(), sum.overall_cells());
}

#[test]
fn fr_bl_04_d_is_the_same_mechanism_f1_f2_before_funding_in_the_supplementary_run() {
    // The supplementary scenario has an inflated invoice and two double sales; the real mechanism refuses all
    // three before any money moves.
    let d = Summary::of(&supp_d_value());
    assert_eq!(d.frauds[0], (1, 1), "F1");
    assert_eq!(d.frauds[1], (2, 2), "F2");
    assert!(d.before_funding >= 3);
}
