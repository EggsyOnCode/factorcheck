//! Deterministic report (FR-SCN-03, FR-SCN-04, D-13).
//!
//! The report is plain data. `to_json` writes canonical JSON (`docs/wire/canonical-json.md`: object keys sorted
//! by their bytes, no whitespace, integers only, money as decimal strings, no `null`, no timestamps) and
//! `to_markdown` renders the same data; neither reads a clock or the environment.

use std::collections::BTreeMap;
use std::fmt::Write;

pub mod comparison;

/// One timeline entry of the report (schema `report.schema.json` `timeline`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TimelineRow {
    pub index: u64,
    pub action: String,
    pub code: Option<String>,
    pub tree_size: u64,
    pub simulated: bool,
}

/// `{injected, detected}` of one fraud class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FraudCounts {
    pub injected: u64,
    pub detected: u64,
}

/// One injected fraud and where it was caught.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Detection {
    pub fraud: &'static str,
    pub subject: String,
    pub point: &'static str,
}

/// What one party can see (D-13 `data_exposed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Exposure {
    pub invoice_keys: u64,
    pub amounts: u64,
    pub identities: u64,
}

/// The metrics of one strategy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StrategyReport {
    pub name: &'static str,
    pub frauds: [FraudCounts; 4],
    pub detections: Vec<Detection>,
    pub false_positives: u64,
    pub money_against_bad_minor: i128,
    pub money_before_detection_minor: i128,
    pub data_exposed: BTreeMap<String, Exposure>,
    /// `(recipient, kind)`, sorted.
    pub alerts: Vec<(String, String)>,
}

const FRAUD_NAMES: [&str; 4] = ["F1", "F2", "F3", "F4"];

/// The scenario report: JSON per `report.schema.json` (the golden) and a Markdown rendering derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub(crate) scenario: String,
    pub(crate) timeline: Vec<TimelineRow>,
    pub(crate) strategies: Vec<StrategyReport>,
    /// Modelling notes, Markdown only: the JSON schema is frozen.
    pub(crate) notes: Vec<String>,
}

/// A JSON value restricted to what canonical JSON allows. Objects are ordered maps, so keys come out sorted by
/// their bytes.
enum Json {
    Int(i128),
    Bool(bool),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

fn text(value: &str) -> Json {
    Json::Str(value.to_string())
}

fn object<const N: usize>(members: [(&'static str, Json); N]) -> Json {
    Json::Obj(
        members
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// Builder for objects whose member set depends on the data.
struct Members(BTreeMap<String, Json>);

impl Members {
    fn new() -> Members {
        Members(BTreeMap::new())
    }
    fn put(&mut self, key: &str, value: Json) {
        self.0.insert(key.to_string(), value);
    }
    fn into_json(self) -> Json {
        Json::Obj(self.0)
    }
}

fn int(value: u64) -> Json {
    Json::Int(i128::from(value))
}

fn write_json(value: &Json, out: &mut String) {
    match value {
        Json::Int(n) => out.push_str(&n.to_string()),
        Json::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Json::Str(s) => write_string(s, out),
        Json::Arr(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Json::Obj(map) => {
            out.push('{');
            for (i, (key, member)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_json(member, out);
            }
            out.push('}');
        }
    }
}

fn write_string(value: &str, out: &mut String) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

impl TimelineRow {
    fn json(&self) -> Json {
        let mut members = Members::new();
        members.put("index", int(self.index));
        members.put("action", text(&self.action));
        members.put(
            "outcome",
            text(if self.code.is_some() { "error" } else { "ok" }),
        );
        if let Some(code) = &self.code {
            members.put("code", text(code));
        }
        members.put("tree_size", int(self.tree_size));
        if self.simulated {
            members.put("simulated", Json::Bool(true));
        }
        members.into_json()
    }
}

impl StrategyReport {
    fn json(&self) -> Json {
        let mut frauds = Members::new();
        for (name, counts) in FRAUD_NAMES.iter().zip(self.frauds.iter()) {
            frauds.put(
                name,
                object([
                    ("injected", int(counts.injected)),
                    ("detected", int(counts.detected)),
                ]),
            );
        }
        let detections = self
            .detections
            .iter()
            .map(|d| {
                object([
                    ("fraud", text(d.fraud)),
                    ("subject", text(&d.subject)),
                    ("point", text(d.point)),
                ])
            })
            .collect();
        let mut exposed = Members::new();
        for (party, e) in &self.data_exposed {
            exposed.put(
                party,
                object([
                    ("invoice_keys", int(e.invoice_keys)),
                    ("amounts", int(e.amounts)),
                    ("identities", int(e.identities)),
                ]),
            );
        }
        let alerts = self
            .alerts
            .iter()
            .map(|(recipient, kind)| object([("kind", text(kind)), ("recipient", text(recipient))]))
            .collect();
        let mut members = Members::new();
        members.put("strategy", text(self.name));
        members.put("frauds", frauds.into_json());
        members.put("detections", Json::Arr(detections));
        members.put("false_positives", int(self.false_positives));
        members.put(
            "money_advanced_against_bad_invoices_minor",
            Json::Str(self.money_against_bad_minor.to_string()),
        );
        members.put(
            "money_advanced_before_detection_minor",
            Json::Str(self.money_before_detection_minor.to_string()),
        );
        members.put("data_exposed", exposed.into_json());
        members.put("alerts", Json::Arr(alerts));
        members.into_json()
    }
}

impl Report {
    /// Canonical JSON (`docs/wire/canonical-json.md`): sorted keys, no whitespace, no trailing newline, integers
    /// only, no `null`, no timestamps.
    pub fn to_json(&self) -> String {
        let timeline = self.timeline.iter().map(TimelineRow::json).collect();
        let strategies = self.strategies.iter().map(StrategyReport::json).collect();
        let root = object([
            ("schema_version", Json::Int(1)),
            ("scenario", text(&self.scenario)),
            ("timeline", Json::Arr(timeline)),
            ("strategies", Json::Arr(strategies)),
        ]);
        let mut out = String::new();
        write_json(&root, &mut out);
        out
    }

    /// Markdown rendering derived from the report only (no clock, no environment).
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "# {}", self.scenario);
        out.push_str("\n## Timeline\n\n| # | action | outcome | code | tree size |\n| --- | --- | --- | --- | --- |\n");
        for row in &self.timeline {
            let outcome = if row.code.is_some() { "error" } else { "ok" };
            let code = row.code.as_deref().unwrap_or("-");
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                row.index, row.action, outcome, code, row.tree_size
            );
        }
        if !self.notes.is_empty() {
            out.push_str("\n## Modelling notes\n\n");
            for note in &self.notes {
                let _ = writeln!(out, "- {note}");
            }
        }
        for s in &self.strategies {
            let _ = writeln!(out, "\n## Strategy {}\n", s.name);
            out.push_str("| fraud | injected | detected |\n| --- | --- | --- |\n");
            for (name, counts) in FRAUD_NAMES.iter().zip(s.frauds.iter()) {
                let _ = writeln!(
                    out,
                    "| {} | {} | {} |",
                    name, counts.injected, counts.detected
                );
            }
            out.push_str("\nDetections:\n\n");
            if s.detections.is_empty() {
                out.push_str("- none\n");
            }
            for d in &s.detections {
                let _ = writeln!(out, "- {} {}: {}", d.fraud, d.subject, d.point);
            }
            let _ = writeln!(out, "\n- false positives: {}", s.false_positives);
            let _ = writeln!(
                out,
                "- money advanced against bad invoices (minor units): {}",
                s.money_against_bad_minor
            );
            let _ = writeln!(
                out,
                "- money advanced before detection (minor units): {}",
                s.money_before_detection_minor
            );
            out.push_str("\nData exposed (invoice keys, amounts, identities):\n\n");
            for (party, e) in &s.data_exposed {
                let _ = writeln!(
                    out,
                    "- {}: {}, {}, {}",
                    party, e.invoice_keys, e.amounts, e.identities
                );
            }
            out.push_str("\nAlerts:\n\n");
            if s.alerts.is_empty() {
                out.push_str("- none\n");
            }
            for (recipient, kind) in &s.alerts {
                let _ = writeln!(out, "- {recipient}: {kind}");
            }
        }
        out
    }

    /// The scenario id.
    pub fn scenario_id(&self) -> &str {
        &self.scenario
    }
}

#[cfg(test)]
mod tests;
