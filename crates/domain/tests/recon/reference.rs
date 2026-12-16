//! Brute-force reference for the checks, written independently of the engine from D-01, D-11, D-47,
//! D-s3-l3c-2 and D-55 (a purchase that joins no usable invoice is reported to its factor, the supplier is told
//! once, and its outstanding amount joins the program total only): no shared helpers except the data types. Used by the property tests (I7 to I10).

use crate::common::*;
use factorcheck_domain::reconciliation::{
    AlertContent, AlertKind, FactorInput, InvoiceEntry, PurchaseEntry, RunParams, SupplierInput,
};
use factorcheck_domain::shared::{
    CustomerPseudonym, Date, EvidenceGrade, InvoiceStatus, PurchaseId,
};
use std::collections::BTreeMap;

/// Alert Debug strings per recipient participant number, each list sorted.
pub type Expected = BTreeMap<u8, Vec<String>>;

/// Index of the bucket for a ratio: the number of bounds the ratio exceeds (independent of `classify`).
fn classify(ratio: u128, bounds: &[u16]) -> u8 {
    u8::try_from(bounds.iter().filter(|b| ratio > u128::from(**b)).count()).expect("few bounds")
}

/// One-line description of an alert, bucket by index: what both sides of a comparison are reduced to.
pub fn describe(alert: &AlertContent) -> String {
    let ids = |v: &[PurchaseId]| {
        v.iter()
            .map(PurchaseId::to_hex)
            .collect::<Vec<_>>()
            .join(",")
    };
    match alert {
        AlertContent::OverAdvance {
            customer,
            purchase_ids,
            bucket,
        } => {
            format!(
                "over|{}|{}|{}",
                customer.to_hex(),
                ids(purchase_ids),
                bucket.index()
            )
        }
        AlertContent::RemittanceBreak {
            customer,
            purchase_ids,
            bucket,
        } => {
            format!(
                "remit|{}|{}|{}",
                customer.to_hex(),
                ids(purchase_ids),
                bucket.index()
            )
        }
        AlertContent::ConcentrationBreach {
            customer,
            purchase_ids,
            bucket,
        } => {
            format!(
                "conc|{}|{}|{}",
                customer.to_hex(),
                ids(purchase_ids),
                bucket.index()
            )
        }
        AlertContent::RollForwardBreak { customer, bucket } => {
            format!("roll|{}||{}", customer.to_hex(), bucket.index())
        }
        AlertContent::EarlyRepayment {
            customer,
            purchase_ids,
        } => {
            format!("early|{}|{}|", customer.to_hex(), ids(purchase_ids))
        }
        AlertContent::RemittanceUnknown {
            customer,
            purchase_ids,
        } => {
            format!("unknown|{}|{}|", customer.to_hex(), ids(purchase_ids))
        }
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket,
        } => format!(
            "notice:{}|{}||{}",
            kind.as_str(),
            customer.to_hex(),
            bucket.map_or(String::new(), |b| b.index().to_string())
        ),
        AlertContent::UnmatchedPurchase { purchase_ids } => {
            format!("unmatched|{}", ids(purchase_ids))
        }
        AlertContent::UnmatchedSupplier => "unmatched-supplier".to_string(),
        other => format!("other|{other:?}"),
    }
}

fn line(
    label: &str,
    customer: &CustomerPseudonym,
    ids: &[PurchaseId],
    bucket: Option<u8>,
) -> String {
    let ids = ids
        .iter()
        .map(PurchaseId::to_hex)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{label}|{}|{ids}|{}",
        customer.to_hex(),
        bucket.map_or(String::new(), |b| b.to_string())
    )
}

/// `ceil(num * 10000 / den)`; a zero base is the top of the scale.
fn ratio_bp(num: i128, den: i128) -> u128 {
    if den == 0 {
        return u128::MAX;
    }
    let n = u128::try_from(num).expect("non-negative") * 10_000;
    let d = u128::try_from(den).expect("positive");
    n / d + u128::from(n % d != 0)
}

fn grade_of(proof: &[u8]) -> Option<EvidenceGrade> {
    match proof {
        b"A" => Some(EvidenceGrade::A),
        b"B" => Some(EvidenceGrade::B),
        b"C" => Some(EvidenceGrade::C),
        _ => None,
    }
}

fn is_business_day(d: Date, holidays: &[Date]) -> bool {
    let weekday = (d.days() + 4).rem_euclid(7); // 0 = Sunday (1970-01-01 was a Thursday)
    weekday != 0 && weekday != 6 && !holidays.contains(&d)
}

fn add_business_days(start: Date, n: u32, holidays: &[Date]) -> Date {
    let mut d = start;
    let mut left = n;
    while left > 0 {
        d = Date::from_days(d.days() + 1).expect("date in range");
        if is_business_day(d, holidays) {
            left -= 1;
        }
    }
    d
}

#[derive(PartialEq, Clone, Copy)]
enum State {
    Paid,
    NotPaid,
    Unknown,
}

fn state_of(status: InvoiceStatus, reported: bool) -> State {
    match status {
        InvoiceStatus::Paid | InvoiceStatus::PartiallyPaid => State::Paid,
        InvoiceStatus::Unknown => State::Unknown,
        _ if reported => State::NotPaid,
        _ => State::Unknown,
    }
}

struct Joined<'a> {
    factor: u8,
    purchase: &'a PurchaseEntry,
    invoice: &'a InvoiceEntry,
    reported: bool,
}

fn participant_number(p: &factorcheck_domain::shared::ParticipantId) -> u8 {
    p.as_bytes()[0]
}

fn push(out: &mut Expected, who_n: u8, alert: String) {
    out.entry(who_n).or_default().push(alert);
}

fn sorted_ids(ids: &[PurchaseId]) -> Vec<PurchaseId> {
    let mut v = ids.to_vec();
    v.sort();
    v
}

pub fn reference(p: &RunParams, count: u8, s: &SupplierInput, factors: &[FactorInput]) -> Expected {
    let tag_of = tags(count);
    let supplier_n = participant_number(&s.participant);
    let mut out: Expected = BTreeMap::new();
    out.entry(supplier_n).or_default();
    for f in factors {
        out.entry(participant_number(&f.participant)).or_default();
    }

    // usable invoices per customer
    struct Cust<'a> {
        pseudonym: CustomerPseudonym,
        opening: i128,
        closing: i128,
        invoices: Vec<(&'a InvoiceEntry, bool)>,
    }
    let mut customers = Vec::new();
    for c in &s.customers {
        let mut invoices = Vec::new();
        for inv in &c.invoices {
            let usable: Vec<_> = inv
                .evidence
                .iter()
                .filter(|e| grade_of(e.proof.as_slice()).is_some_and(|g| g >= p.min_grade))
                .collect();
            if usable.is_empty() {
                continue;
            }
            invoices.push((inv, usable.iter().any(|e| e.paid_status_reported)));
        }
        customers.push(Cust {
            pseudonym: CustomerPseudonym::derive(&SECRET, &c.customer),
            opening: c.opening_receivable.minor(),
            closing: c.closing_receivable.minor(),
            invoices,
        });
    }

    // joins per customer
    let mut joined: Vec<Vec<Joined>> = Vec::new();
    for c in &customers {
        let mut j = Vec::new();
        for f in factors {
            for pu in &f.purchases {
                for (inv, reported) in &c.invoices {
                    if tag_of.get(&inv.invoice_key) == Some(&pu.tag) {
                        j.push(Joined {
                            factor: participant_number(&f.participant),
                            purchase: pu,
                            invoice: inv,
                            reported: *reported,
                        });
                    }
                }
            }
        }
        joined.push(j);
    }
    // D-55: a purchase that no usable invoice of any customer claims is unmatched
    let mut unmatched_outstanding: i128 = 0;
    let mut any_unmatched = false;
    for f in factors {
        let mut ids = Vec::new();
        for pu in &f.purchases {
            let claimed = joined
                .iter()
                .flatten()
                .any(|j| j.purchase.purchase_id == pu.purchase_id);
            if !claimed {
                ids.push(pu.purchase_id);
                unmatched_outstanding += pu.outstanding.minor();
            }
        }
        if !ids.is_empty() {
            any_unmatched = true;
            push(
                &mut out,
                participant_number(&f.participant),
                format!(
                    "unmatched|{}",
                    sorted_ids(&ids)
                        .iter()
                        .map(PurchaseId::to_hex)
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            );
        }
    }
    if any_unmatched {
        push(&mut out, supplier_n, "unmatched-supplier".to_string());
    }
    let program_outstanding: i128 = unmatched_outstanding
        + joined
            .iter()
            .flatten()
            .map(|j| j.purchase.outstanding.minor())
            .sum::<i128>();

    for (c, j) in customers.iter().zip(&joined) {
        let affected_factors: Vec<u8> = {
            let mut v: Vec<u8> = j.iter().map(|x| x.factor).collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let ids_of = |factor: u8, keep: &dyn Fn(&Joined) -> bool| -> Vec<PurchaseId> {
            sorted_ids(
                &j.iter()
                    .filter(|x| x.factor == factor && keep(x))
                    .map(|x| x.purchase.purchase_id)
                    .collect::<Vec<_>>(),
            )
        };
        let notice = |out: &mut Expected, kind: AlertKind, bucket: Option<u8>| {
            push(
                out,
                supplier_n,
                format!(
                    "notice:{}|{}||{}",
                    kind.as_str(),
                    c.pseudonym.to_hex(),
                    bucket.map_or(String::new(), |b| b.to_string())
                ),
            );
        };

        // I8
        let approved_unpaid: i128 = c
            .invoices
            .iter()
            .map(|(inv, _)| {
                let a = inv.approved.map_or(0, |m| m.minor());
                (a - inv.paid.minor() - inv.credited.minor()).max(0)
            })
            .sum();
        let outstanding: i128 = j.iter().map(|x| x.purchase.outstanding.minor()).sum();
        if outstanding > approved_unpaid {
            let bucket = classify(
                ratio_bp(outstanding - approved_unpaid, approved_unpaid),
                &p.bucket_bounds_bp,
            );
            for &f in &affected_factors {
                push(
                    &mut out,
                    f,
                    line("over", &c.pseudonym, &ids_of(f, &|_| true), Some(bucket)),
                );
            }
            notice(&mut out, AlertKind::OverAdvanceDetected, Some(bucket));
        }

        // I9, unknown and early repayment
        let mut break_short: BTreeMap<u8, (i128, i128, Vec<PurchaseId>)> = BTreeMap::new();
        let mut unknown: BTreeMap<u8, Vec<PurchaseId>> = BTreeMap::new();
        let mut early: BTreeMap<u8, Vec<PurchaseId>> = BTreeMap::new();
        for x in j {
            match state_of(x.invoice.status, x.reported) {
                State::Paid => match x.invoice.paid_date {
                    None => unknown
                        .entry(x.factor)
                        .or_default()
                        .push(x.purchase.purchase_id),
                    Some(paid_date) => {
                        let end = add_business_days(
                            paid_date,
                            p.remittance_window_business_days,
                            &p.holidays,
                        );
                        if end > s.period.end {
                            continue;
                        }
                        let approved = x.invoice.approved.map_or(0, |m| m.minor());
                        if approved == 0 {
                            continue;
                        }
                        let numerator = x.invoice.paid.minor() * x.purchase.face.minor();
                        let attributable =
                            numerator / approved + i128::from(numerator % approved != 0);
                        let received: i128 = x
                            .purchase
                            .receipts
                            .iter()
                            .filter(|r| r.date >= paid_date && r.date <= end)
                            .map(|r| r.amount.minor())
                            .sum();
                        if received < attributable {
                            let e = break_short.entry(x.factor).or_default();
                            e.0 += attributable - received;
                            e.1 += attributable;
                            e.2.push(x.purchase.purchase_id);
                        }
                    }
                },
                State::Unknown => unknown
                    .entry(x.factor)
                    .or_default()
                    .push(x.purchase.purchase_id),
                State::NotPaid => {
                    if x.purchase.receipts.iter().any(|r| r.amount.minor() > 0) {
                        early
                            .entry(x.factor)
                            .or_default()
                            .push(x.purchase.purchase_id);
                    }
                }
            }
        }
        if !break_short.is_empty() {
            for (f, (short, base, ids)) in &break_short {
                let bucket = classify(ratio_bp(*short, *base), &p.bucket_bounds_bp);
                push(
                    &mut out,
                    *f,
                    line("remit", &c.pseudonym, &sorted_ids(ids), Some(bucket)),
                );
            }
            let short: i128 = break_short.values().map(|v| v.0).sum();
            let base: i128 = break_short.values().map(|v| v.1).sum();
            let bucket = classify(ratio_bp(short, base), &p.bucket_bounds_bp);
            notice(&mut out, AlertKind::RemittanceBreakDetected, Some(bucket));
        }
        if !unknown.is_empty() {
            for (f, ids) in &unknown {
                push(
                    &mut out,
                    *f,
                    line("unknown", &c.pseudonym, &sorted_ids(ids), None),
                );
            }
            notice(&mut out, AlertKind::RemittanceUnknown, None);
        }
        if !early.is_empty() {
            for (f, ids) in &early {
                push(
                    &mut out,
                    *f,
                    line("early", &c.pseudonym, &sorted_ids(ids), None),
                );
            }
            notice(&mut out, AlertKind::EarlyRepaymentFlag, None);
        }

        // I10
        let net: i128 = c
            .invoices
            .iter()
            .map(|(inv, _)| {
                inv.approved.map_or(0, |m| m.minor()) - inv.paid.minor() - inv.credited.minor()
            })
            .sum();
        let computed = c.opening + net;
        let diff = (computed - c.closing).abs();
        if diff > p.roll_forward_tolerance.minor() {
            let bucket = classify(ratio_bp(diff, c.closing), &p.bucket_bounds_bp);
            for &f in &affected_factors {
                push(&mut out, f, line("roll", &c.pseudonym, &[], Some(bucket)));
            }
            notice(&mut out, AlertKind::RollForwardBreakDetected, Some(bucket));
        }

        // concentration
        let allowed = program_outstanding * i128::from(p.concentration_limit.get()) / 10_000;
        if outstanding > allowed {
            let bucket = classify(
                ratio_bp(outstanding - allowed, allowed),
                &p.bucket_bounds_bp,
            );
            for &f in &affected_factors {
                push(
                    &mut out,
                    f,
                    line("conc", &c.pseudonym, &ids_of(f, &|_| true), Some(bucket)),
                );
            }
            notice(&mut out, AlertKind::ConcentrationLimitBreach, Some(bucket));
        }
    }
    for v in out.values_mut() {
        v.sort();
    }
    out
}

/// The same shape taken from `evaluate`'s outputs.
pub fn actual(outputs: &[factorcheck_domain::reconciliation::RunOutput]) -> Expected {
    let mut m: Expected = BTreeMap::new();
    for o in outputs {
        let mut v: Vec<String> = o.alerts.iter().map(describe).collect();
        v.sort();
        m.insert(participant_number(&o.recipient), v);
    }
    m
}

/// Keeps only the alert families of one check, on both sides of a comparison.
pub fn only(expected: &Expected, families: &[&str]) -> Expected {
    expected
        .iter()
        .map(|(k, v)| {
            (
                *k,
                v.iter()
                    .filter(|s| families.iter().any(|f| s.starts_with(f)))
                    .cloned()
                    .collect(),
            )
        })
        .collect()
}
