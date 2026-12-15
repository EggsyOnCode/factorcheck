//! Program terms, freshness and disclosure buckets (SRS 1.3, I2, FR-FIN-05, FR-FIN-06, FR-REC-06; D-01,
//! D-06, D-10, D-11).

use super::{BasisPoints, DomainError, EvidenceGrade, InvoiceStatus, Money};
use serde::{Deserialize, Serialize};

/// Wire form of [`ProgramTerms`]; deserialization re-runs [`ProgramTerms::new`] (D-46).
#[derive(Serialize, Deserialize)]
struct ProgramTermsWire {
    eligible_statuses: Vec<InvoiceStatus>,
    min_grade: EvidenceGrade,
    advance_rate: BasisPoints,
    concentration_limit: BasisPoints,
    remittance_window_business_days: u32,
    freshness: FreshnessLimit,
    roll_forward_tolerance: Money,
}

/// Evidence freshness limit in whole seconds, at least 1 (I2 default 24 h, D-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct FreshnessLimit {
    secs: u64,
}

impl FreshnessLimit {
    /// Fails with `InvalidValue` for zero.
    pub fn from_secs(secs: u64) -> Result<FreshnessLimit, DomainError> {
        if secs == 0 {
            return Err(DomainError::InvalidValue);
        }
        Ok(FreshnessLimit { secs })
    }

    /// Limit in seconds.
    pub fn secs(&self) -> u64 {
        self.secs
    }
}

/// Program terms: configuration governing one program (SRS 1.3; NFR-13 keys). Loaded from
/// `config/programs/*.yaml` by the composition root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ProgramTermsWire", into = "ProgramTermsWire")]
pub struct ProgramTerms {
    eligible_statuses: Vec<InvoiceStatus>,
    min_grade: EvidenceGrade,
    advance_rate: BasisPoints,
    concentration_limit: BasisPoints,
    remittance_window_business_days: u32,
    freshness: FreshnessLimit,
    roll_forward_tolerance: Money,
}

impl ProgramTerms {
    /// Validates: non-empty duplicate-free eligible set, window at least 1 business day (D-11).
    /// `eligible_statuses` is stored sorted by declaration order (deterministic, NFR-02).
    pub fn new(
        eligible_statuses: Vec<InvoiceStatus>,
        min_grade: EvidenceGrade,
        advance_rate: BasisPoints,
        concentration_limit: BasisPoints,
        remittance_window_business_days: u32,
        freshness: FreshnessLimit,
        roll_forward_tolerance: Money,
    ) -> Result<ProgramTerms, DomainError> {
        if eligible_statuses.is_empty() || remittance_window_business_days == 0 {
            return Err(DomainError::InvalidValue);
        }
        const ORDER: [InvoiceStatus; 8] = [
            InvoiceStatus::Unknown,
            InvoiceStatus::Received,
            InvoiceStatus::Approved,
            InvoiceStatus::Scheduled,
            InvoiceStatus::PartiallyPaid,
            InvoiceStatus::Paid,
            InvoiceStatus::Rejected,
            InvoiceStatus::Credited,
        ];
        let mut sorted = Vec::with_capacity(eligible_statuses.len());
        for status in ORDER {
            let n = eligible_statuses.iter().filter(|s| **s == status).count();
            if n > 1 {
                return Err(DomainError::InvalidValue);
            }
            if n == 1 {
                sorted.push(status);
            }
        }
        let eligible_statuses = sorted;
        Ok(ProgramTerms {
            eligible_statuses,
            min_grade,
            advance_rate,
            concentration_limit,
            remittance_window_business_days,
            freshness,
            roll_forward_tolerance,
        })
    }

    /// Statuses in which an invoice may be funded (I2).
    pub fn eligible_statuses(&self) -> &[InvoiceStatus] {
        &self.eligible_statuses
    }

    /// Minimum evidence grade, default A (I2, D-22).
    pub fn min_grade(&self) -> EvidenceGrade {
        self.min_grade
    }

    /// Advance rate in basis points (FR-FIN-05).
    pub fn advance_rate(&self) -> BasisPoints {
        self.advance_rate
    }

    /// `concentration_limit.per_customer_bp` (FR-FIN-06, D-06).
    pub fn concentration_limit(&self) -> BasisPoints {
        self.concentration_limit
    }

    /// Business days from the customer paid date, end inclusive; default 5 (D-11).
    pub fn remittance_window_business_days(&self) -> u32 {
        self.remittance_window_business_days
    }

    /// Evidence freshness limit, default 24 h (I2).
    pub fn freshness(&self) -> FreshnessLimit {
        self.freshness
    }

    /// Roll-forward tolerance in minor units, default 0 (I10).
    pub fn roll_forward_tolerance(&self) -> Money {
        self.roll_forward_tolerance
    }
}

/// Disclosed size of a breach: the index of a bucket of a bounded ratio (FR-REC-06, D-10). With the
/// default bounds `[500, 2000, 5000]` the buckets are `[0,500]`, `(500,2000]`, `(2000,5000]`, `>5000` bp,
/// indexes 0 to 3. The ratio is `breach * 10000 / base` rounded up (D-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RatioBucket {
    index: u8,
    upper_inclusive_bp: Option<u16>,
}

impl RatioBucket {
    /// Classifies a ratio in basis points against the configured inclusive upper bounds
    /// (`disclosure_buckets_bp`, strictly increasing, D-10). The last bucket has no upper bound.
    pub fn classify(ratio_bp: u128, bounds_bp: &[u16]) -> Result<RatioBucket, DomainError> {
        if bounds_bp.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(DomainError::InvalidValue);
        }
        let exceeded = bounds_bp
            .iter()
            .filter(|bound| ratio_bp > u128::from(**bound))
            .count();
        let index = u8::try_from(exceeded).map_err(|_| DomainError::InvalidValue)?;
        Ok(RatioBucket {
            index,
            upper_inclusive_bp: bounds_bp.get(exceeded).copied(),
        })
    }

    /// Zero-based bucket index.
    pub fn index(&self) -> u8 {
        self.index
    }

    /// Inclusive upper bound in basis points; `None` for the open top bucket.
    pub fn upper_inclusive_bp(&self) -> Option<u16> {
        self.upper_inclusive_bp
    }
}

impl From<FreshnessLimit> for u64 {
    fn from(value: FreshnessLimit) -> u64 {
        value.secs
    }
}

impl TryFrom<u64> for FreshnessLimit {
    type Error = DomainError;

    fn try_from(secs: u64) -> Result<FreshnessLimit, DomainError> {
        FreshnessLimit::from_secs(secs)
    }
}

impl From<ProgramTerms> for ProgramTermsWire {
    fn from(terms: ProgramTerms) -> ProgramTermsWire {
        ProgramTermsWire {
            eligible_statuses: terms.eligible_statuses,
            min_grade: terms.min_grade,
            advance_rate: terms.advance_rate,
            concentration_limit: terms.concentration_limit,
            remittance_window_business_days: terms.remittance_window_business_days,
            freshness: terms.freshness,
            roll_forward_tolerance: terms.roll_forward_tolerance,
        }
    }
}

impl TryFrom<ProgramTermsWire> for ProgramTerms {
    type Error = DomainError;

    fn try_from(wire: ProgramTermsWire) -> Result<ProgramTerms, DomainError> {
        ProgramTerms::new(
            wire.eligible_statuses,
            wire.min_grade,
            wire.advance_rate,
            wire.concentration_limit,
            wire.remittance_window_business_days,
            wire.freshness,
            wire.roll_forward_tolerance,
        )
    }
}
