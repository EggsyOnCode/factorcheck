//! FR-BL-06, SRS M10 (lane L6d): the report is Markdown with charts. A `## Charts` section holds at least two
//! mermaid `xychart-beta` code blocks generated from the same data as the tables, each with a plain title, a
//! y-axis that starts at 0, and its numbers also present in a table of the same section.
//!
//! Chart 1: injected frauds detected per strategy over the 13 goldens (bars in strategy order A, B, C, D).
//! Chart 2: money advanced against bad invoices per strategy over the 13 goldens, in minor units.
//! Block shape:
//!   ```mermaid
//!   xychart-beta
//!       title "Plain title"
//!       x-axis ["A_spreadsheet", "B_salted_hash", "C_central_registry", "D_factorcheck"]
//!       y-axis "label" 0 --> MAX
//!       bar [v1, v2, v3, v4]
//!   ```
//! with MAX > 0 and MAX >= every bar value. The section comes after "Audit horizon".

use super::common::*;
use regex::Regex;

struct Chart {
    title: String,
    x: Vec<String>,
    y_min: i128,
    y_max: i128,
    bars: Vec<i128>,
}

fn charts() -> Vec<Chart> {
    let lines = section(&report_md(), "Charts");
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "```mermaid" {
            let body: Vec<&str> = lines[i + 1..]
                .iter()
                .map(|l| l.as_str())
                .take_while(|l| l.trim() != "```")
                .collect();
            assert!(
                lines.len() > i + 1 + body.len(),
                "the mermaid block is closed"
            );
            out.push(parse(&body));
            i += body.len() + 2;
        } else {
            i += 1;
        }
    }
    out
}

fn parse(body: &[&str]) -> Chart {
    assert_eq!(body[0].trim(), "xychart-beta", "an xychart-beta chart");
    let find = |pat: &str| -> Vec<String> {
        let re = Regex::new(pat).expect("pattern");
        let hits: Vec<_> = body
            .iter()
            .filter_map(|l| re.captures(l.trim()))
            .map(|c| c[1].to_string())
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "exactly one line matching `{pat}` in {body:?}"
        );
        hits
    };
    let title = find(r#"^title "([^"]+)"$"#).remove(0);
    let x: Vec<String> = find(r"^x-axis \[(.*)\]$")
        .remove(0)
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .collect();
    let y = Regex::new(r#"^y-axis "[^"]+" (-?\d+) --> (\d+)$"#).expect("pattern");
    let ys: Vec<_> = body.iter().filter_map(|l| y.captures(l.trim())).collect();
    assert_eq!(ys.len(), 1, "one y-axis line: `y-axis \"label\" 0 --> MAX`");
    let bars: Vec<i128> = find(r"^bar \[(.*)\]$")
        .remove(0)
        .split(',')
        .map(|s| s.trim().parse().expect("integer bar value"))
        .collect();
    Chart {
        title,
        x,
        y_min: ys[0][1].parse().expect("min"),
        y_max: ys[0][2].parse().expect("max"),
        bars,
    }
}

fn expected(strategy_summary: impl Fn(&Summary) -> i128) -> Vec<i128> {
    let mut sums = vec![Summary::default(); 4];
    for id in GOLDEN_IDS {
        for (i, v) in expected_strategies(id).iter().enumerate() {
            sums[i].add(&Summary::of(v));
        }
    }
    sums.iter().map(&strategy_summary).collect()
}

#[test]
fn fr_bl_06_the_report_has_a_charts_section_after_the_audit_horizon() {
    let h = headings(&report_md());
    let at = |n: &str| {
        h.iter()
            .position(|x| x == n)
            .unwrap_or_else(|| panic!("{n}: {h:?}"))
    };
    assert!(at("Charts") > at("Audit horizon"));
}

#[test]
fn fr_bl_06_there_are_at_least_two_charts_each_with_a_plain_title_and_an_axis_from_zero() {
    let cs = charts();
    assert!(
        cs.len() >= 2,
        "at least two mermaid charts, found {}",
        cs.len()
    );
    for c in &cs {
        assert!(!c.title.trim().is_empty() && !c.title.contains(['`', '*', '#', '%']));
        assert_eq!(c.y_min, 0, "the axis starts at 0: {}", c.title);
        assert!(c.y_max > 0, "{}", c.title);
        assert!(
            c.bars.iter().all(|b| *b >= 0 && *b <= c.y_max),
            "{}",
            c.title
        );
        assert_eq!(c.x.len(), c.bars.len(), "one bar per label: {}", c.title);
    }
}

#[test]
fn fr_bl_06_chart_of_frauds_detected_per_strategy_equals_the_totals_over_the_13_goldens() {
    let cs = charts();
    let want = expected(|s| i128::from(s.detected()));
    let c = cs
        .iter()
        .find(|c| c.bars == want)
        .unwrap_or_else(|| panic!("no chart with the detected totals {want:?}"));
    assert_eq!(c.x, STRATEGIES.map(String::from).to_vec());
    assert!(
        c.title.to_lowercase().contains("detected"),
        "plain title: {}",
        c.title
    );
}

#[test]
fn fr_bl_06_chart_of_money_against_bad_invoices_equals_the_sums_over_the_13_goldens() {
    let cs = charts();
    let want = expected(|s| s.money_against_bad);
    let c = cs
        .iter()
        .find(|c| c.bars == want)
        .unwrap_or_else(|| panic!("no chart with the money sums {want:?}"));
    assert_eq!(c.x, STRATEGIES.map(String::from).to_vec());
    assert!(
        c.title.to_lowercase().contains("money"),
        "plain title: {}",
        c.title
    );
}

#[test]
fn fr_bl_06_the_numbers_of_every_chart_are_also_in_a_table_of_the_charts_section() {
    let lines = section(&report_md(), "Charts");
    let tabs = tables(&lines);
    for c in charts() {
        let found = tabs.iter().any(|t| {
            t.rows.len() == c.x.len()
                && (1..t.header.len()).any(|col| {
                    t.rows
                        .iter()
                        .zip(c.x.iter().zip(c.bars.iter()))
                        .all(|(row, (name, v))| row[0] == *name && row[col] == v.to_string())
                })
        });
        assert!(found, "chart `{}` has its numbers in a table", c.title);
    }
}

#[test]
fn fr_bl_06_charts_come_from_the_same_data_as_the_overall_table() {
    let overall = single_table(
        &section(&report_md(), "Overall comparison"),
        "overall comparison",
    );
    let money_col = overall
        .header
        .iter()
        .position(|h| h == "money advanced against bad invoices (minor)")
        .expect("column");
    let from_table: Vec<i128> = overall
        .rows
        .iter()
        .map(|r| r[money_col].parse().expect("integer"))
        .collect();
    assert!(
        charts().iter().any(|c| c.bars == from_table),
        "a chart repeats the overall table's money column {from_table:?}"
    );
}
