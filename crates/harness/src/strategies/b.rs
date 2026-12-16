//! Strategy B, salted-hash registry with an offline enumeration attack (FR-BL-02).

use super::{assemble, Attempt, Model, Outcome, Refusal, StrategyRun};
use crate::runner::{world_error, HarnessError};
use crate::scenario::{Action, Scenario};
use factorcheck_domain::receivables::derive_invoice_key;
use factorcheck_domain::shared::{CustomerInvoiceRef, PoNumber};
use sha2::{Digest, Sha256};
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// Guess budget of the attacker when the scenario has no `probe` entry (the schema example, D-s6-l6a-8).
const DEFAULT_GUESSES: u64 = 10_000;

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
    /// Sorted 1-based positions, in the candidate list, of the victim keys the list contains (the first
    /// occurrence of each).
    pub victim_positions: Vec<u64>,
    /// 1-based position of the first victim key if the same candidates were ordered by |dPO| + |dRef| to the
    /// window centre, ties in the attacker's favour; `None` when the list holds no victim key.
    pub closest_first_position: Option<u64>,
}

/// What strategy B measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    pub salt: [u8; 32],
    /// `SHA-256(salt || invoice key)` of every accepted registration, sorted.
    pub registry: Vec<[u8; 32]>,
    pub enumeration: Enumeration,
}

/// `SHA-256(salt || key)`, the registry entry of an invoice key.
fn digest(salt: &[u8; 32], key: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(key);
    hasher.finalize().into()
}

/// A reference format learned from one example: text before the last digit run, the zero-padded width of the run
/// (0 when the run is not zero-padded) and the text after it (D-s6-l6a-9).
struct Template {
    /// The numeric value of the digit run of the example.
    ordinal: u64,
    prefix: String,
    width: usize,
    suffix: String,
}

impl Template {
    fn learn(example: &str) -> Option<Template> {
        let bytes = example.as_bytes();
        let end = bytes.iter().rposition(u8::is_ascii_digit)? + 1;
        let start = bytes[..end]
            .iter()
            .rposition(|b| !b.is_ascii_digit())
            .map_or(0, |p| p + 1);
        let padded = bytes[start] == b'0' && end - start > 1;
        Some(Template {
            ordinal: example[start..end].parse().ok()?,
            prefix: example[..start].to_string(),
            width: if padded { end - start } else { 0 },
            suffix: example[end..].to_string(),
        })
    }

    fn render(&self, ordinal: u64) -> String {
        format!(
            "{}{:0width$}{}",
            self.prefix,
            ordinal,
            self.suffix,
            width = self.width
        )
    }
}

/// One slot of the attacker's candidate list: the invoice key (None when the guessed reference does not
/// normalize) and its distance to the centre of its window (|dPO| + |dRef|, for the closest-first order).
struct Slot {
    key: Option<[u8; 32]>,
    distance: u64,
}

/// The attacker's candidate list in attack order (D-s6-l6d-1): a grid of PO ordinals (outer) by reference
/// ordinals (inner) centred on the ordinals it has seen, for every customer it has invoices of, with the guess
/// budget shared between the customers. One slot per guess. Independent of the salt and of the registry.
fn plan(model: &Model<'_>, attacker: &str, guesses: u64) -> Result<Vec<Slot>, HarnessError> {
    let mut customers = BTreeSet::new();
    // The invoices the attacker learns formats from: its own, else (it has no offers) the supplier's schedule.
    let own: Vec<&str> = model
        .attempts
        .iter()
        .filter(|a| a.factor == attacker)
        .map(|a| a.invoice.as_str())
        .collect();
    let examples: Vec<&str> = if own.is_empty() {
        model
            .scenario
            .invoices
            .iter()
            .map(|d| d.handle.as_str())
            .collect()
    } else {
        own
    };
    // The guess budget is shared by the customers the attacker attacks (one window each).
    let mut windows = Vec::new();
    let mut seen = BTreeSet::new();
    for handle in examples {
        let Some(def) = model.scenario.invoices.iter().find(|d| d.handle == handle) else {
            continue;
        };
        if seen.insert(def.customer.as_str()) {
            windows.push(handle);
        }
    }
    let side = (guesses / (windows.len().max(1) as u64)).isqrt();
    let mut slots = Vec::new();
    for handle in windows {
        let Some(def) = model.scenario.invoices.iter().find(|d| d.handle == handle) else {
            continue;
        };
        if !customers.insert(def.customer.as_str()) {
            continue;
        }
        let (Some(po), Some(reference)) = (
            Template::learn(&def.po_no),
            Template::learn(&def.customer_ref),
        ) else {
            continue;
        };
        let (customer, profile) = model
            .book
            .customer(&def.customer)
            .ok_or_else(|| world_error("invoice customer"))?;
        let po_start = po.ordinal.saturating_sub(side / 2).max(1);
        let ref_start = reference.ordinal.saturating_sub(side / 2).max(1);
        let pos: Vec<_> = (po_start..po_start + side)
            .map(|n| {
                let normalized = PoNumber::new(&po.render(n))
                    .ok()
                    .and_then(|p| profile.normalize_po(&p).ok());
                (n, normalized)
            })
            .collect();
        let refs: Vec<_> = (ref_start..ref_start + side)
            .map(|n| {
                let normalized = CustomerInvoiceRef::new(&reference.render(n))
                    .ok()
                    .and_then(|r| profile.normalize_ref(&r).ok());
                (n, normalized)
            })
            .collect();
        for (pn, p) in pos.iter() {
            for (rn, r) in refs.iter() {
                let distance = pn.abs_diff(po.ordinal) + rn.abs_diff(reference.ordinal);
                let key = match (p, r) {
                    (Some(p), Some(r)) => Some(*derive_invoice_key(customer, p, r).as_bytes()),
                    _ => None,
                };
                slots.push(Slot { key, distance });
            }
        }
    }
    Ok(slots)
}

/// The invoice keys the attacker of strategy B guesses, in attack order, one slot per guess (`None` where the
/// guessed references do not normalize). The FactorCheck probe evaluates this same list (D-s6-l6d-1).
pub fn candidates(
    scenario: &Scenario,
    attacker: &str,
    guesses: u64,
) -> Result<Vec<Option<[u8; 32]>>, HarnessError> {
    let model = Model::new(scenario)?;
    Ok(plan(&model, attacker, guesses)?
        .into_iter()
        .map(|s| s.key)
        .collect())
}

/// Runs the enumeration attack: the attacker holds the salt, sweeps the candidate list and looks each digest up
/// among the registrations of others.
fn enumerate(
    model: &Model<'_>,
    salt: &[u8; 32],
    registry: &BTreeMap<[u8; 32], usize>,
    attacker: &str,
    guesses: u64,
) -> Result<(Enumeration, BTreeSet<[u8; 32]>), HarnessError> {
    let others: BTreeMap<[u8; 32], &Attempt> = registry
        .iter()
        .map(|(d, i)| (*d, &model.attempts[*i]))
        .filter(|(_, a)| a.factor != attacker)
        .collect();
    let slots = plan(model, attacker, guesses)?;
    let mut learned: BTreeMap<[u8; 32], (&str, [u8; 32])> = BTreeMap::new();
    let mut positions: BTreeMap<[u8; 32], u64> = BTreeMap::new();
    let mut nearest: Option<u64> = None;
    for (i, slot) in slots.iter().enumerate() {
        let Some(key) = slot.key else {
            continue;
        };
        let d = digest(salt, &key);
        if let Some(victim) = others.get(&d) {
            learned.insert(d, (victim.factor.as_str(), key));
            positions.entry(d).or_insert(i as u64 + 1);
            nearest = Some(nearest.map_or(slot.distance, |n| n.min(slot.distance)));
        }
    }
    // Closest first, ties in the attacker's favour: every candidate strictly nearer comes before the victim.
    let closest_first_position =
        nearest.map(|n| 1 + slots.iter().filter(|s| s.distance < n).count() as u64);
    let mut victim_positions: Vec<u64> = positions.values().copied().collect();
    victim_positions.sort_unstable();
    let victims = others.len() as u64;
    let recovered = learned.len() as u64;
    let mut learned_by_owner: BTreeMap<String, u64> = BTreeMap::new();
    for (owner, _) in learned.values() {
        *learned_by_owner.entry((*owner).to_string()).or_insert(0) += 1;
    }
    let keys = learned.values().map(|(_, key)| *key).collect();
    Ok((
        Enumeration {
            attacker: attacker.to_string(),
            guesses,
            candidates_tried: slots.len() as u64,
            victims,
            recovered,
            success_bp: (10_000 * recovered).checked_div(victims).unwrap_or(0),
            learned_by_owner,
            victim_positions,
            closest_first_position,
        },
        keys,
    ))
}

/// Runs strategy B on the scenario.
pub fn run(scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    let model = Model::new(scenario)?;
    let mut hasher = Sha256::new();
    hasher.update(b"factorcheck/baseline-b/salt/v1");
    hasher.update([0u8]);
    hasher.update(scenario.id.as_bytes());
    let salt: [u8; 32] = hasher.finalize().into();

    let mut registry: BTreeMap<[u8; 32], usize> = BTreeMap::new();
    let mut outcome = Outcome::default();
    for (i, a) in model.attempts.iter().enumerate() {
        let d = digest(&salt, &a.key);
        if let Entry::Vacant(slot) = registry.entry(d) {
            slot.insert(i);
            outcome.funded.push(i);
        } else {
            outcome.refused.push((i, Refusal::Duplicate));
        }
    }

    let (attacker, guesses) = scenario
        .timeline
        .iter()
        .find_map(|e| match &e.action {
            Action::Probe { factor, guesses } => Some((factor.clone(), *guesses)),
            _ => None,
        })
        .or_else(|| {
            scenario
                .factors
                .first()
                .map(|f| (f.handle.clone(), DEFAULT_GUESSES))
        })
        .ok_or_else(|| world_error("strategy B needs a factor to attack from"))?;
    let (enumeration, recovered_keys) = enumerate(&model, &salt, &registry, &attacker, guesses)?;

    let mut exposure = model.base_exposure();
    if let Some(e) = exposure.get_mut(&attacker) {
        let own: BTreeSet<[u8; 32]> = model
            .attempts
            .iter()
            .filter(|a| a.factor == attacker)
            .map(|a| a.key)
            .collect();
        e.invoice_keys = own.union(&recovered_keys).count() as u64;
        e.identities = enumeration.learned_by_owner.len() as u64;
    }
    let report = assemble(
        "B_salted_hash",
        &model,
        &outcome,
        &BTreeMap::new(),
        exposure,
    );
    Ok(StrategyRun {
        report,
        extras: Extras {
            salt,
            registry: registry.keys().copied().collect(),
            enumeration,
        },
    })
}
