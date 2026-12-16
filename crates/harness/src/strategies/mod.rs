//! Baseline strategies A, B and C (FR-BL-01 to FR-BL-03, FR-BL-05; D-21), run on the same loaded scenario as
//! FactorCheck. Each `run` returns the FR-SCN-03 metrics as the report strategy type plus strategy-specific extras.
//! Lane L6b wires these into the comparison report.
//!
//! This module holds what the three baselines share (D-s6-l6a-1, D-s6-l6a-6, D-s6-l6a-18): the funding attempts
//! of a scenario, the invoice keys, and the metric assembly.

pub mod a;
pub mod b;
pub mod c;

use crate::report::{Detection, Exposure, FraudCounts, StrategyReport};
use crate::runner::{world_error, HarnessError};
use crate::scenario::{Action, Behavior, CustomerDef, EntryExpect, Scenario};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::receivables::{derive_invoice_key, NormalizationProfile};
use factorcheck_domain::shared::{CustomerId, CustomerInvoiceRef, CustomerKind, Instant, PoNumber};
use std::collections::{BTreeMap, BTreeSet};

/// A baseline run: the report strategy block and the strategy's extra measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyRun<E> {
    pub(crate) report: StrategyReport,
    pub extras: E,
}

/// One funding attempt (D-s6-l6a-1).
#[derive(Debug, Clone)]
pub(crate) struct Attempt {
    pub offer: String,
    pub invoice: String,
    pub factor: String,
    pub face: i128,
    pub advance: i128,
    pub at: Instant,
    pub key: [u8; 32],
}

/// Why a baseline refused an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Duplicate,
    OverAdvance,
}

/// What a baseline decided: indexes into `Model::attempts`.
#[derive(Debug, Default)]
pub(crate) struct Outcome {
    pub funded: Vec<usize>,
    pub refused: Vec<(usize, Refusal)>,
}

/// Customers with their normalization profiles, for key derivation exactly as the runner does it.
pub(crate) struct Book {
    customers: BTreeMap<String, (CustomerId, NormalizationProfile)>,
}

impl Book {
    fn new(scenario: &Scenario) -> Result<Book, HarnessError> {
        let mut customers = BTreeMap::new();
        for c in &scenario.customers {
            let kind = if c.kind_is_ein {
                CustomerKind::Ein
            } else {
                CustomerKind::Duns
            };
            let id = CustomerId::new(kind, &c.digits)
                .map_err(|e| world_error(format!("customer id: {e:?}")))?;
            let profile = parse_profile(scenario, c)?;
            customers.insert(c.handle.clone(), (id, profile));
        }
        Ok(Book { customers })
    }

    /// The invoice key of raw PO and reference text of a customer (FR-INV-02, FR-INV-03).
    pub(crate) fn key_of(
        &self,
        customer: &str,
        po: &str,
        reference: &str,
    ) -> Result<[u8; 32], HarnessError> {
        let (id, profile) = self
            .customers
            .get(customer)
            .ok_or_else(|| world_error("invoice customer"))?;
        let po = PoNumber::new(po).map_err(|e| world_error(format!("po_no: {e:?}")))?;
        let reference = CustomerInvoiceRef::new(reference)
            .map_err(|e| world_error(format!("customer_ref: {e:?}")))?;
        let norm = |r: Result<_, _>| r.map_err(|e| world_error(format!("normalization: {e:?}")));
        let key = derive_invoice_key(
            id,
            &norm(profile.normalize_po(&po))?,
            &norm(profile.normalize_ref(&reference))?,
        );
        Ok(*key.as_bytes())
    }

    /// The customer id and profile, for candidate generation.
    pub(crate) fn customer(&self, handle: &str) -> Option<&(CustomerId, NormalizationProfile)> {
        self.customers.get(handle)
    }
}

fn parse_profile(
    scenario: &Scenario,
    c: &CustomerDef,
) -> Result<NormalizationProfile, HarnessError> {
    let shipped = c.kind_is_ein && c.digits == "123456789" && c.version == 3;
    let text = if shipped {
        crate::fixtures::PROFILE.to_string()
    } else {
        let inline = scenario.profiles.iter().find(|p| {
            p.kind_is_ein == c.kind_is_ein && p.digits == c.digits && p.version == c.version
        });
        crate::world::profile_yaml(
            &format!("{}{}", if c.kind_is_ein { "E" } else { "D" }, c.digits),
            c.version,
            inline.map(|p| p.transforms.as_slice()).unwrap_or_default(),
        )
    };
    factorcheck_normalization_yaml::parse_profile(&text)
        .map_err(|e| world_error(format!("normalization profile: {e:?}")))
}

/// The scenario seen by a baseline: funding attempts in processing order, invoice keys, horizon and defaults.
pub(crate) struct Model<'a> {
    pub scenario: &'a Scenario,
    pub book: Book,
    pub attempts: Vec<Attempt>,
    /// Invoice handle to invoice key.
    pub keys: BTreeMap<String, [u8; 32]>,
    /// The instant of the last timeline entry.
    pub horizon: Instant,
    /// `(offer, instant)` of every `close_purchase` with reason `defaulted`.
    pub defaults: Vec<(String, Instant)>,
}

impl<'a> Model<'a> {
    pub(crate) fn new(scenario: &'a Scenario) -> Result<Model<'a>, HarnessError> {
        let book = Book::new(scenario)?;
        let mut keys = BTreeMap::new();
        for def in &scenario.invoices {
            keys.insert(
                def.handle.clone(),
                book.key_of(&def.customer, &def.po_no, &def.customer_ref)?,
            );
        }
        let horizon = scenario
            .timeline
            .iter()
            .map(|e| e.at)
            .max()
            .unwrap_or_else(|| Instant::from_millis(0));
        let mut pending: Vec<(usize, Attempt)> = Vec::new();
        for (i, entry) in scenario.timeline.iter().enumerate() {
            let Action::SubmitOffer {
                invoice,
                factor,
                face,
                advance,
            } = &entry.action
            else {
                continue;
            };
            let registered =
                entry.id.as_ref().and_then(|id| {
                    scenario.timeline.iter().enumerate().skip(i + 1).find(
                        |(_, e)| matches!(&e.action, Action::Register { offer } if offer == id),
                    )
                });
            let (order, at) = match registered {
                Some((j, e)) => (j, e.at),
                None if matches!(entry.expect, Some(EntryExpect::Error(_))) => (i, entry.at),
                None => continue,
            };
            let key = *keys
                .get(invoice)
                .ok_or_else(|| world_error("offer invoice"))?;
            pending.push((
                order,
                Attempt {
                    offer: entry.id.clone().unwrap_or_else(|| format!("#{i}")),
                    invoice: invoice.clone(),
                    factor: factor.clone(),
                    face: *face,
                    advance: *advance,
                    at,
                    key,
                },
            ));
        }
        pending.sort_by_key(|(order, _)| *order);
        let defaults = scenario
            .timeline
            .iter()
            .filter(|e| !matches!(e.expect, Some(EntryExpect::Error(_))))
            .filter_map(|e| match &e.action {
                Action::CloseOffer {
                    offer,
                    reason: CloseReason::Defaulted,
                } => Some((offer.clone(), e.at)),
                _ => None,
            })
            .collect();
        Ok(Model {
            scenario,
            book,
            attempts: pending.into_iter().map(|(_, a)| a).collect(),
            keys,
            horizon,
            defaults,
        })
    }

    /// Exposure as for D (D-s6-l6a-12, D-s6-l6a-19): the supplier shows its schedule, each factor holds its own
    /// offers; `operator` and `log` are empty.
    pub(crate) fn base_exposure(&self) -> BTreeMap<String, Exposure> {
        let mut out = BTreeMap::new();
        let invoices = self.scenario.invoices.len() as u64;
        let factors: BTreeSet<&str> = self.attempts.iter().map(|a| a.factor.as_str()).collect();
        out.insert(
            "supplier".to_string(),
            Exposure {
                invoice_keys: invoices,
                amounts: invoices,
                identities: factors.len() as u64,
            },
        );
        for f in &self.scenario.factors {
            let own: Vec<&Attempt> = self
                .attempts
                .iter()
                .filter(|a| a.factor == f.handle)
                .collect();
            let keys: BTreeSet<&[u8; 32]> = own.iter().map(|a| &a.key).collect();
            out.insert(
                f.handle.clone(),
                Exposure {
                    invoice_keys: keys.len() as u64,
                    amounts: own.len() as u64,
                    identities: 0,
                },
            );
        }
        for blind in ["operator", "log"] {
            out.insert(blind.to_string(), Exposure::default());
        }
        out
    }
}

/// The fraud class and subject invoice of a behavior; `None` for `enumerate`, which is no fraud.
pub(crate) fn fraud_of(behavior: &Behavior) -> Option<(&'static str, &str)> {
    match behavior {
        Behavior::Inflate { invoice, .. } => Some(("F1", invoice)),
        Behavior::Fabricate { handle } => Some(("F1", handle)),
        Behavior::DoubleSale { invoice } | Behavior::Renumber { invoice } => Some(("F2", invoice)),
        Behavior::Dilute { invoice } => Some(("F3", invoice)),
        Behavior::Divert { invoice } | Behavior::RepayFromNewMoney { invoice } => {
            Some(("F4", invoice))
        }
        Behavior::Enumerate => None,
    }
}

/// Builds the report block of a baseline from its decisions (D-s6-l6a-6, D-s6-l6a-18). `audit_caught` maps a
/// behavior index to the instant a mechanism of the strategy found it at reconciliation (strategy A only).
pub(crate) fn assemble(
    name: &'static str,
    model: &Model<'_>,
    outcome: &Outcome,
    audit_caught: &BTreeMap<usize, Instant>,
    data_exposed: BTreeMap<String, Exposure>,
) -> StrategyReport {
    let never = Instant::from_millis(i64::MAX);
    let funded: Vec<&Attempt> = outcome.funded.iter().map(|i| &model.attempts[*i]).collect();
    let mut detections = Vec::new();
    let mut frauds = [FraudCounts::default(); 4];
    // attempt offer -> latest detection instant among the frauds that make it bad
    let mut bad: BTreeMap<&str, (i128, Instant)> = BTreeMap::new();
    for (bi, behavior) in model.scenario.behaviors.iter().enumerate() {
        let Some((fraud, subject)) = fraud_of(behavior) else {
            continue;
        };
        let f2 = fraud == "F2";
        let subject_key = model.keys.get(subject);
        let refused_at = outcome
            .refused
            .iter()
            .map(|(i, why)| (&model.attempts[*i], why))
            .filter(|(a, why)| match why {
                Refusal::Duplicate => f2 && Some(&a.key) == subject_key,
                Refusal::OverAdvance => fraud == "F1" && a.invoice == subject,
            })
            .map(|(a, _)| a.at)
            .min();
        let on_subject: Vec<&Attempt> = funded
            .iter()
            .copied()
            .filter(|a| {
                if f2 {
                    Some(&a.key) == subject_key
                } else {
                    a.invoice == subject
                }
            })
            .collect();
        let defaulted_at = on_subject
            .iter()
            .filter_map(|a| {
                model
                    .defaults
                    .iter()
                    .filter(|(offer, _)| *offer == a.offer)
                    .map(|(_, at)| *at)
                    .min()
            })
            .min();
        let (point, detected_at) = if let Some(at) = refused_at {
            ("before_funding", at)
        } else if let Some(at) = audit_caught.get(&bi) {
            ("at_reconciliation", *at)
        } else if let Some(at) = defaulted_at {
            ("after_default", at)
        } else {
            ("undetected", never)
        };
        let slot = &mut frauds[usize::from(fraud.as_bytes()[1] - b'1')];
        slot.injected += 1;
        if point != "undetected" {
            slot.detected += 1;
        }
        detections.push(Detection {
            fraud,
            subject: subject.to_string(),
            point,
        });
        for a in on_subject.iter().skip(usize::from(f2)) {
            let entry = bad
                .entry(a.offer.as_str())
                .or_insert((a.advance, detected_at));
            entry.1 = entry.1.max(detected_at);
        }
    }
    detections.sort();
    let money_against_bad_minor = bad.values().map(|(advance, _)| *advance).sum();
    let money_before_detection_minor = funded
        .iter()
        .filter_map(|a| bad.get(a.offer.as_str()).map(|(adv, at)| (a, adv, at)))
        .filter(|(a, _, at)| a.at <= **at)
        .map(|(_, adv, _)| *adv)
        .sum();

    let accused_invoices: BTreeSet<&str> = model
        .scenario
        .behaviors
        .iter()
        .filter_map(fraud_of)
        .map(|(_, subject)| subject)
        .collect();
    let accused_keys: BTreeSet<&[u8; 32]> = model
        .scenario
        .behaviors
        .iter()
        .filter_map(fraud_of)
        .filter(|(fraud, _)| *fraud == "F2")
        .filter_map(|(_, subject)| model.keys.get(subject))
        .collect();
    let false_positives = outcome
        .refused
        .iter()
        .map(|(i, _)| &model.attempts[*i])
        .filter(|a| {
            !accused_invoices.contains(a.invoice.as_str()) && !accused_keys.contains(&a.key)
        })
        .count() as u64;

    StrategyReport {
        name,
        frauds,
        detections,
        false_positives,
        money_against_bad_minor,
        money_before_detection_minor,
        data_exposed,
        alerts: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
