//! Tests of `services/operator` (lane L2c): FR-REG-01, FR-REG-05, FR-REG-06, I5 and scenario 10 at
//! component level. One test binary so shared helpers in `common` are used everywhere.

mod common;
mod fr_reg_01_dealer_and_keys;
mod fr_reg_05_enclave_intents;
mod fr_reg_05_intents;
mod fr_reg_05_replay_cache_expiry;
mod fr_reg_06_enclave_quota;
mod fr_reg_06_rate_limit;
mod fr_reg_06_run_elements;
mod http_surface;
mod i5_properties;
mod nfr_11_replay_cache_scaling;
mod s10_equivocating_operator;
