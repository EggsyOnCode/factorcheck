//! Tests of the comparison report (FR-BL-04, FR-BL-06, S11), lane L6b.
//!
//! Expected values are computed here, independently of the generator: strategies A to C by running the strategy
//! functions, strategy D from the M8 golden (the 13 golden scenarios) or from one replay (the supplementary
//! scenario). The generated files (`docs/report.md`, the comparison goldens) are then compared with them.

mod common;
mod fr_bl_04;
mod fr_bl_05_odds;
mod fr_bl_06_charts;
mod fr_bl_06_goldens;
mod fr_bl_06_report;
mod fr_bl_06_text;
mod s11;
mod s11_text;
