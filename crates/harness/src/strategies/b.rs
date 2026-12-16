//! Strategy B, salted-hash registry with an offline enumeration attack (FR-BL-02).

use super::StrategyRun;
use crate::runner::HarnessError;
use crate::scenario::Scenario;
use std::collections::BTreeMap;

/// The enumeration attack, really executed by one factor holding the salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enumeration {
    pub attacker: String,
    pub guesses: u64,
    pub candidates_tried: u64,
    /// Distinct keys registered by factors other than the attacker.
    pub victims: u64,
    pub recovered: u64,
    /// `10000 * recovered / victims`, integer division, 0 when there are no victims.
    pub success_bp: u64,
    /// Recovered keys per owning factor.
    pub learned_by_owner: BTreeMap<String, u64>,
}

/// What strategy B measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    pub salt: [u8; 32],
    /// `SHA-256(salt || invoice key)` of every accepted registration, sorted.
    pub registry: Vec<[u8; 32]>,
    pub enumeration: Enumeration,
}

/// Runs strategy B on the scenario.
pub fn run(_scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    todo!("L6a: strategy B_salted_hash (FR-BL-02)")
}
