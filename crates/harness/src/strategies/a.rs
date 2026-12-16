//! Strategy A, spreadsheet funding with field audits (FR-BL-01).

use super::{assemble, fraud_of, Model, Outcome, StrategyRun};
use crate::runner::{world_error, HarnessError};
use crate::scenario::{Action, Behavior, CustomerEvent, Scenario};
use factorcheck_domain::shared::Instant;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The fixed seed of the audit selection (D-s6-l6a-3).
const AUDIT_SEED: &[u8] = b"factorcheck/baseline-a/audit/v1";
/// Lag between the first funding of an invoice and its field audit (FR-BL-01).
const AUDIT_LAG_MS: u64 = 30 * 86_400_000;

/// One field audit of a sampled invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    pub invoice: String,
    /// First funding instant of the invoice plus 30 days.
    pub at: Instant,
    /// `at` is not after the scenario horizon (the instant of the last timeline entry).
    pub within_horizon: bool,
}

/// What strategy A measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    pub funded_invoices: u64,
    pub sample_size: u64,
    pub horizon: Instant,
    /// Sorted by invoice handle.
    pub audits: Vec<Audit>,
    /// Number of injected frauds in the scenario.
    pub injected_frauds: u64,
    /// For every funded invoice (sorted by handle), the injected frauds an audit of that invoice at first
    /// funding plus 30 days would see, `audit_sees` applied to every invoice and not only the sampled ones
    /// (FR-BL-05, D-s6-l6d-2). Frauds whose audit falls after the horizon count 0.
    pub visible_by_invoice: Vec<u64>,
}

/// Runs strategy A on the scenario.
pub fn run(scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    let model = Model::new(scenario)?;
    // Everything is funded as claimed (D-s6-l6a-1).
    let outcome = Outcome {
        funded: (0..model.attempts.len()).collect(),
        refused: Vec::new(),
    };
    let mut first_funding: BTreeMap<&str, Instant> = BTreeMap::new();
    for a in &model.attempts {
        first_funding.entry(a.invoice.as_str()).or_insert(a.at);
    }
    let funded_invoices = first_funding.len() as u64;
    let sample_size = if funded_invoices == 0 {
        0
    } else {
        (funded_invoices * 5).div_ceil(100).max(1)
    };
    let mut ranked: Vec<([u8; 32], &str)> = first_funding
        .keys()
        .map(|handle| {
            let mut hasher = Sha256::new();
            hasher.update(AUDIT_SEED);
            hasher.update([0u8]);
            hasher.update(handle.as_bytes());
            (hasher.finalize().into(), *handle)
        })
        .collect();
    ranked.sort();
    let mut audits = Vec::new();
    for (_, handle) in ranked.into_iter().take(sample_size as usize) {
        let at = first_funding[handle]
            .checked_add_millis(AUDIT_LAG_MS)
            .map_err(|e| world_error(format!("audit instant: {e:?}")))?;
        audits.push(Audit {
            invoice: handle.to_string(),
            at,
            within_horizon: at <= model.horizon,
        });
    }
    audits.sort_by(|x, y| x.invoice.cmp(&y.invoice));

    let mut audit_caught = BTreeMap::new();
    for (bi, behavior) in scenario.behaviors.iter().enumerate() {
        let Some((_, subject)) = fraud_of(behavior) else {
            continue;
        };
        let Some(audit) = audits
            .iter()
            .find(|x| x.within_horizon && x.invoice == subject)
        else {
            continue;
        };
        if audit_sees(&model, behavior, subject, audit.at) {
            audit_caught.insert(bi, audit.at);
        }
    }
    let mut visible: BTreeMap<&str, u64> = first_funding.keys().map(|h| (*h, 0)).collect();
    let mut injected_frauds = 0;
    for behavior in &scenario.behaviors {
        let Some((_, subject)) = fraud_of(behavior) else {
            continue;
        };
        injected_frauds += 1;
        let Some(first) = first_funding.get(subject) else {
            continue;
        };
        let at = first
            .checked_add_millis(AUDIT_LAG_MS)
            .map_err(|e| world_error(format!("audit instant: {e:?}")))?;
        if at <= model.horizon && audit_sees(&model, behavior, subject, at) {
            if let Some(count) = visible.get_mut(subject) {
                *count += 1;
            }
        }
    }
    let report = assemble(
        "A_spreadsheet",
        &model,
        &outcome,
        &audit_caught,
        model.base_exposure(),
    );
    Ok(StrategyRun {
        report,
        extras: Extras {
            funded_invoices,
            sample_size,
            horizon: model.horizon,
            audits,
            injected_frauds,
            visible_by_invoice: visible.into_values().collect(),
        },
    })
}

/// What an audit of `subject` at `at` finds out from the customer (D-s6-l6a-5).
fn audit_sees(model: &Model<'_>, behavior: &Behavior, subject: &str, at: Instant) -> bool {
    let entries = || model.scenario.timeline.iter().filter(move |e| e.at <= at);
    match behavior {
        Behavior::Inflate { .. } | Behavior::Fabricate { .. } => true,
        Behavior::Dilute { .. } => entries().any(|e| {
            matches!(&e.action, Action::CustomerEvent { invoice, event: CustomerEvent::Credit, .. } if invoice == subject)
        }),
        Behavior::Divert { .. } => entries().any(|e| {
            matches!(&e.action, Action::CustomerEvent { invoice, event: CustomerEvent::Pay | CustomerEvent::PartialPay, .. } if invoice == subject)
        }),
        Behavior::RepayFromNewMoney { .. } => entries().any(|e| match &e.action {
            Action::RecordReceipt { offer, .. } => model
                .attempts
                .iter()
                .any(|a| a.offer == *offer && a.invoice == subject),
            _ => false,
        }),
        Behavior::DoubleSale { .. } | Behavior::Renumber { .. } | Behavior::Enumerate => false,
    }
}
