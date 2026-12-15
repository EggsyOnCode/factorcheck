//! Typed FactorCheck configuration (NFR-13, D-32).
//!
//! One YAML file, every key optional (defaults per the Stage 0 freeze list), unknown keys rejected at every
//! nesting level, validation at load.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Minimum evidence grade (D-05, D-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimit {
    pub max_requests: u32,
    pub window_secs: u64,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            max_requests: 1000,
            window_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Anchor {
    pub period_secs: u64,
    pub max_leaves: u64,
}

impl Default for Anchor {
    fn default() -> Self {
        Self {
            period_secs: 600,
            max_leaves: 1000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConcentrationLimit {
    pub per_customer_bp: u16,
}

impl Default for ConcentrationLimit {
    fn default() -> Self {
        Self {
            per_customer_bp: 10_000,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Features {
    pub interactive_zktls: bool,
    pub nitro: bool,
    pub dev_dealer: bool,
    pub accept_simulated_enclave: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub evidence_freshness_secs: u64,
    pub remittance_window_business_days: u32,
    pub rate_limit: RateLimit,
    pub anchor: Anchor,
    /// Inclusive upper bounds in basis points (D-10); the last bucket is everything above.
    pub disclosure_buckets_bp: Vec<u16>,
    /// Minor units.
    pub roll_forward_tolerance: u64,
    pub min_grade: Grade,
    pub intent_expiry_secs: u64,
    pub concentration_limit: ConcentrationLimit,
    pub features: Features,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            evidence_freshness_secs: 24 * 3600,
            remittance_window_business_days: 5,
            rate_limit: RateLimit::default(),
            anchor: Anchor::default(),
            disclosure_buckets_bp: vec![500, 2000, 5000],
            roll_forward_tolerance: 0,
            min_grade: Grade::A,
            intent_expiry_secs: 600,
            concentration_limit: ConcentrationLimit::default(),
            features: Features::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io(String),
    /// Syntax, unknown key or wrong type; the message names the key.
    Parse(String),
    /// `field` is the dotted path of the offending key.
    Invalid {
        field: String,
        reason: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(m) => write!(f, "config i/o error: {m}"),
            ConfigError::Parse(m) => write!(f, "config parse error: {m}"),
            ConfigError::Invalid { field, reason } => {
                write!(f, "invalid config value for `{field}`: {reason}")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

fn invalid(field: &str, reason: &str) -> ConfigError {
    ConfigError::Invalid {
        field: field.to_string(),
        reason: reason.to_string(),
    }
}

/// FR-REG-05: intent expiry is at most ten minutes.
const MAX_INTENT_EXPIRY_SECS: u64 = 600;
const MAX_BP: u16 = 10_000;

impl Config {
    /// Parse YAML; absent keys (also nested) take their defaults; the result is validated.
    pub fn from_yaml_str(text: &str) -> Result<Config, ConfigError> {
        let cfg = if text.trim().is_empty() {
            Config::default()
        } else {
            serde_saphyr::from_str::<Config>(text).map_err(|e| ConfigError::Parse(e.to_string()))?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn from_path(path: &Path) -> Result<Config, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError::Io(format!("{}: {e}", path.display())))?;
        Config::from_yaml_str(&text)
    }

    pub fn to_yaml_string(&self) -> String {
        serde_saphyr::to_string(self).expect("Config always serializes to YAML")
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.evidence_freshness_secs == 0 {
            return Err(invalid("evidence_freshness_secs", "must be positive"));
        }
        if self.remittance_window_business_days == 0 {
            return Err(invalid(
                "remittance_window_business_days",
                "must be positive",
            ));
        }
        if self.rate_limit.max_requests == 0 {
            return Err(invalid("rate_limit.max_requests", "must be positive"));
        }
        if self.rate_limit.window_secs == 0 {
            return Err(invalid("rate_limit.window_secs", "must be positive"));
        }
        if self.anchor.period_secs == 0 {
            return Err(invalid("anchor.period_secs", "must be positive"));
        }
        if self.anchor.max_leaves == 0 {
            return Err(invalid("anchor.max_leaves", "must be positive"));
        }
        if self.intent_expiry_secs == 0 || self.intent_expiry_secs > MAX_INTENT_EXPIRY_SECS {
            return Err(invalid(
                "intent_expiry_secs",
                "must be between 1 and 600 seconds (FR-REG-05)",
            ));
        }
        if self.concentration_limit.per_customer_bp > MAX_BP {
            return Err(invalid(
                "concentration_limit.per_customer_bp",
                "must be at most 10000 basis points",
            ));
        }
        let b = &self.disclosure_buckets_bp;
        if b.is_empty() || b.windows(2).any(|w| w[0] >= w[1]) || b.iter().any(|&x| x > MAX_BP) {
            return Err(invalid(
                "disclosure_buckets_bp",
                "must be non-empty, strictly increasing and at most 10000",
            ));
        }
        Ok(())
    }
}
