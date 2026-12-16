//! Scenario harness tests (FR-SCN-01 to FR-SCN-04), one test binary to keep the build small.

mod common;
mod fr_bl_02_probe_fair;
mod fr_bl_06_generator;
mod fr_scn_01_recorder;
mod fr_scn_01_replay;
mod fr_scn_01_sources;
mod fr_scn_01_wire;
mod fr_scn_01_world;
mod fr_scn_02_loader;
mod fr_scn_03_metrics;
mod fr_scn_03_wire;
mod fr_scn_04_determinism;
mod fr_scn_04_wire;
mod fr_src_06_cxml;
mod golden;
mod golden_scenarios;
