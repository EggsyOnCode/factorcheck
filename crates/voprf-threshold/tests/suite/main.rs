//! Tests of `crates/voprf-threshold` (lane L2c): FR-REG-02, FR-REG-03 (the four D-08 acceptance gates), I5.
//! One test binary so the shared helpers in `common` are used by every module (no dead-code allowances).

mod common;
mod fr_reg_02_combine;
mod fr_reg_03_equivalence;
mod fr_reg_03_gates;
mod fr_reg_03_vectors;
mod i5_properties;
