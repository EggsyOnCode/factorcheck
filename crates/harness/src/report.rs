//! Deterministic report (FR-SCN-03, FR-SCN-04, D-13).

/// The scenario report: JSON per `report.schema.json` (the golden) and a Markdown rendering derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {}

impl Report {
    /// Canonical JSON (`docs/wire/canonical-json.md`): sorted keys, no whitespace, no trailing newline, integers
    /// only, no `null`, no timestamps.
    pub fn to_json(&self) -> String {
        todo!("L4d")
    }

    /// Markdown rendering derived from the report only (no clock, no environment).
    pub fn to_markdown(&self) -> String {
        todo!("L4d")
    }

    /// The scenario id.
    pub fn scenario_id(&self) -> &str {
        todo!("L4d")
    }
}
