//! Scenario YAML loader over the frozen schema `testdata/scenarios/schema.md` (FR-SCN-02, D-13).

use std::path::Path;

/// What is wrong with a scenario file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioErrorKind {
    /// Not parseable YAML, or a value of the wrong YAML type (for example a float for a minor-unit amount).
    Syntax,
    /// A key the schema does not define (unknown keys fail at load, schema.md section 1).
    UnknownKey,
    /// A required key is absent.
    MissingKey,
    /// A value outside its schema domain (pattern, enum, range, version, duplicate handle).
    InvalidValue,
    /// A timeline entry or expectation names an invoice, factor, customer, offer or actor that is not defined.
    UnknownHandle,
    /// Timeline `at` values decrease (entries are applied in file order and `at` is non-decreasing).
    OutOfOrder,
}

/// Load error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioError {
    pub kind: ScenarioErrorKind,
    pub message: String,
}

impl std::fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ScenarioError {}

/// A loaded, validated scenario (the D-13 DTO).
#[derive(Debug, Clone)]
pub struct Scenario {}

impl Scenario {
    /// Parses and validates a scenario document.
    pub fn from_yaml(_yaml: &str) -> Result<Scenario, ScenarioError> {
        todo!("L4d: YAML to DTO with deny_unknown_fields and semantic checks")
    }

    /// Reads a file and calls [`Scenario::from_yaml`].
    pub fn load(_path: &Path) -> Result<Scenario, ScenarioError> {
        todo!("L4d")
    }

    /// The scenario `id`.
    pub fn id(&self) -> &str {
        todo!("L4d")
    }

    /// Number of timeline entries.
    pub fn timeline_len(&self) -> usize {
        todo!("L4d")
    }

    /// Effective `paid_status_reported` of an invoice by handle: the explicit value, else `false` for a `cxml`
    /// route and `true` otherwise (D-47). `None` for an unknown handle.
    pub fn paid_status_reported(&self, _invoice: &str) -> Option<bool> {
        todo!("L4d")
    }
}
