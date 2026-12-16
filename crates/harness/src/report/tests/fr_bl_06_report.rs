//! FR-BL-06: the generated `docs/report.md` holds one comparison table across the strategies, per-scenario rows
//! and a supplementary long-horizon section. Every number in it is checked against the independently computed
//! results (NFR-03: no floats).

use super::common::*;
use regex::Regex;

fn expected_rows(ids: &[&str]) -> Vec<(String, Summary)> {
    // (strategy, summed summary over `ids`)
    let mut sums = vec![Summary::default(); 4];
    for id in ids {
        for (i, v) in expected_strategies(id).iter().enumerate() {
            sums[i].add(&Summary::of(v));
        }
    }
    STRATEGIES.iter().map(|s| s.to_string()).zip(sums).collect()
}

#[test]
fn fr_bl_06_report_has_the_required_sections_in_order() {
    let h = headings(&report_md());
    let at = |name: &str| {
        h.iter()
            .position(|x| x == name)
            .unwrap_or_else(|| panic!("heading `{name}` missing; found {h:?}"))
    };
    let order = [
        "The four strategies",
        "Method and assumptions",
        "Overall comparison",
        "Audit horizon",
        "Per-scenario results",
        "Scenario 11: enumeration attempt",
        "Supplementary: long horizon",
        "Where FactorCheck does not do better",
    ];
    let positions: Vec<usize> = order.iter().map(|n| at(n)).collect();
    let mut sorted = positions.clone();
    sorted.sort();
    assert_eq!(positions, sorted, "sections in the documented order");
    assert_eq!(
        at("Audit horizon"),
        at("Overall comparison") + 1,
        "the audit horizon note sits right next to the table"
    );
}

#[test]
fn fr_bl_06_report_starts_with_a_title_and_a_plain_language_summary() {
    let md = report_md();
    assert_eq!(md.lines().next(), Some("# FactorCheck comparison report"));
    assert!(
        md.ends_with('\n') && !md.ends_with("\n\n"),
        "one trailing newline"
    );
    let intro: Vec<&str> = md
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("## "))
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert!(
        !intro.is_empty(),
        "an introduction before the first section"
    );
}

#[test]
fn fr_bl_06_the_four_strategies_are_each_described_in_one_sentence() {
    let lines = section(&report_md(), "The four strategies");
    for name in STRATEGIES {
        let line = lines
            .iter()
            .find(|l| l.starts_with(&format!("- {name}: ")))
            .unwrap_or_else(|| panic!("a `- {name}: ...` line"));
        let sentence = line[line.find(": ").expect("colon") + 2..].trim();
        assert!(sentence.ends_with('.'), "{name}: ends with a full stop");
        assert_eq!(
            sentence.matches(". ").count(),
            0,
            "{name}: one sentence, not several"
        );
        assert!(
            sentence.len() >= 30 && sentence.len() <= 300,
            "{name}: {sentence}"
        );
    }
}

#[test]
fn fr_bl_06_overall_table_has_the_documented_header_and_one_row_per_strategy_in_order() {
    let table = single_table(
        &section(&report_md(), "Overall comparison"),
        "overall comparison",
    );
    assert_eq!(table.header, strings(&OVERALL_HEADER));
    let names: Vec<&str> = table.rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(names, STRATEGIES.to_vec());
}

#[test]
fn fr_bl_06_overall_table_cells_equal_the_sums_over_the_13_golden_scenarios() {
    let table = single_table(
        &section(&report_md(), "Overall comparison"),
        "overall comparison",
    );
    for (row, (name, sum)) in table.rows.iter().zip(expected_rows(&GOLDEN_IDS)) {
        assert_eq!(row[0], name);
        assert_eq!(row[1..].to_vec(), sum.overall_cells(), "{name}");
    }
}

#[test]
fn fr_bl_06_overall_section_headline_lines_match_the_table() {
    let lines = section(&report_md(), "Overall comparison");
    for (name, sum) in expected_rows(&GOLDEN_IDS) {
        let got = capture(
            &lines,
            &format!(r"^- {name}: (\d+) of (\d+) injected frauds detected"),
        )
        .unwrap_or_else(|| panic!("headline line for {name}"));
        assert_eq!(
            got,
            vec![sum.detected().to_string(), sum.injected().to_string()]
        );
    }
}

#[test]
fn fr_bl_06_audit_horizon_section_states_the_lag_and_the_generated_audit_count() {
    let lines = section(&report_md(), "Audit horizon");
    let text = lines.join("\n");
    assert!(text.contains("30 days"), "names the 30 day audit lag");
    assert!(text.contains("A_spreadsheet"));
    let (inside, total) = expected_audits(&GOLDEN_IDS);
    let got = capture(&lines, r"A audits inside the run horizon: (\d+) of (\d+)")
        .expect("`A audits inside the run horizon: K of N` line");
    assert_eq!(got, vec![inside.to_string(), total.to_string()]);
    assert_eq!(inside, 0);
}

#[test]
fn fr_bl_06_per_scenario_table_has_one_row_per_scenario_and_strategy() {
    let table = single_table(
        &section(&report_md(), "Per-scenario results"),
        "per-scenario",
    );
    assert_eq!(table.header, strings(&PER_SCENARIO_HEADER));
    assert_eq!(table.rows.len(), 13 * 4);
    for (i, row) in table.rows.iter().enumerate() {
        assert_eq!(row[0], GOLDEN_IDS[i / 4], "row {i}: scenario order");
        assert_eq!(row[1], STRATEGIES[i % 4], "row {i}: strategy order");
    }
}

#[test]
fn fr_bl_06_per_scenario_cells_equal_the_independently_computed_results() {
    let table = single_table(
        &section(&report_md(), "Per-scenario results"),
        "per-scenario",
    );
    let mut rows = table.rows.iter();
    for id in GOLDEN_IDS {
        for (i, v) in expected_strategies(id).iter().enumerate() {
            let s = Summary::of(v);
            let row = rows.next().expect("row");
            let mut want = vec![id.to_string(), STRATEGIES[i].to_string()];
            want.extend(s.frauds.iter().map(|(d, n)| format!("{d}/{n}")));
            want.push(s.false_positives.to_string());
            want.push(s.money_against_bad.to_string());
            want.push(s.money_before_detection.to_string());
            assert_eq!(*row, want, "{id} {}", STRATEGIES[i]);
        }
    }
}

#[test]
fn fr_bl_06_supplementary_section_repeats_the_comparison_table_for_the_long_scenario() {
    let lines = section(&report_md(), "Supplementary: long horizon");
    assert!(lines.join("\n").contains(SUPP_ID), "names the scenario");
    let tabs = tables(&lines);
    let overall = tabs
        .iter()
        .find(|t| t.header == strings(&OVERALL_HEADER))
        .expect("the same comparison table");
    let names: Vec<&str> = overall.rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(names, STRATEGIES.to_vec());
    for (row, (name, sum)) in overall.rows.iter().zip(expected_rows(&[SUPP_ID])) {
        assert_eq!(row[1..].to_vec(), sum.overall_cells(), "{name}");
    }
}

#[test]
fn fr_bl_06_supplementary_section_states_the_audit_count_and_includes_d_even_when_unflattering() {
    let lines = section(&report_md(), "Supplementary: long horizon");
    let (inside, total) = expected_audits(&[SUPP_ID]);
    let got = capture(&lines, r"A audits inside the run horizon: (\d+) of (\d+)")
        .expect("audit count line");
    assert_eq!(got, vec![inside.to_string(), total.to_string()]);
    assert!(inside >= 1);
    let d = Summary::of(&supp_d_value());
    let headline = capture(
        &lines,
        r"^- D_factorcheck: (\d+) of (\d+) injected frauds detected",
    )
    .expect("D headline line");
    assert_eq!(
        headline,
        vec![d.detected().to_string(), d.injected().to_string()]
    );
    for name in STRATEGIES {
        assert!(
            capture(
                &lines,
                &format!(r"^- {name}: (\d+) of (\d+) injected frauds detected")
            )
            .is_some(),
            "headline line for {name}"
        );
    }
}

#[test]
fn fr_bl_06_the_report_explains_method_and_links_the_decisions() {
    let md = report_md();
    let method = section(&md, "Method and assumptions").join("\n");
    let lower = method.to_lowercase();
    for needle in [
        "written to exercise",
        "real-world",
        "identical",
        "deterministic",
        "docs/decisions.md",
        "d-21",
        "d-s6-l6a",
    ] {
        assert!(lower.contains(needle), "method section mentions `{needle}`");
    }
}

#[test]
fn fr_bl_06_the_report_says_where_factorcheck_does_not_do_better() {
    let md = report_md();
    let text = section(&md, "Where FactorCheck does not do better").join("\n");
    let lower = text.to_lowercase();
    for needle in [
        "f3 and f4",
        "reconciliation",
        "after money was advanced",
        "evidence source",
        "simulated",
        "in-memory",
        "one process",
        "nfr-11",
        "docs/bench.md",
    ] {
        assert!(lower.contains(needle), "limits section mentions `{needle}`");
    }
}

#[test]
fn fr_bl_06_the_report_copies_no_timing_it_cannot_check() {
    let md = report_md();
    let text = section(&md, "Where FactorCheck does not do better").join("\n");
    let timing = Regex::new(r"\d+\s?(ms|µs|us|s|sec|seconds|minutes|min|hours)\b").expect("re");
    assert!(
        !timing.is_match(&text),
        "no benchmark timing in prose; link docs/bench.md instead"
    );
}

#[test]
fn fr_bl_06_the_report_has_no_floats_and_no_percentages() {
    let md = report_md();
    assert!(!md.contains('%'), "integers and ratios as k/n only");
    let decimal = Regex::new(r"\d\.\d").expect("re");
    for line in md.lines().filter(|l| l.trim_start().starts_with('|')) {
        assert!(
            !decimal.is_match(line),
            "no decimal number in a table: {line}"
        );
    }
}

#[test]
fn fr_bl_06_the_report_contains_no_timestamp_and_no_machine_path() {
    let md = report_md();
    assert!(
        !Regex::new(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")
            .expect("re")
            .is_match(&md),
        "no timestamp"
    );
    assert!(!md.contains("/home/"), "no machine path");
}
