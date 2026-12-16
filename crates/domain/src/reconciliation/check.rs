//! The reconciliation checks (I7 to I10, FR-REC-03 to FR-REC-08; D-01, D-11, D-29, D-47, D-s3-l3c-2,
//! D-s3-l3c-3). Pure: integer arithmetic only, `BTreeMap` for every keyed collection, output independent of
//! the order of the inputs.

use super::canon::alert_json;
use super::{
    AlertContent, AlertKind, EvidenceVerification, FactorInput, InvoiceEntry, PurchaseEntry,
    ReconciliationError, RunOutput, RunParams, SupplierInput, VerifiedEvidence,
};
use crate::shared::{
    CustomerId, CustomerPseudonym, Date, InvoiceKey, InvoiceStatus, Money, MoneyError,
    ParticipantId, PaymentState, PurchaseId, RatioBucket, Tag,
};
use std::collections::{BTreeMap, BTreeSet};

type Checked<T> = Result<T, ReconciliationError>;

fn overflow() -> ReconciliationError {
    ReconciliationError::Money(MoneyError::Overflow)
}

fn add(a: i128, b: i128) -> Checked<i128> {
    a.checked_add(b).ok_or_else(overflow)
}

fn sub(a: i128, b: i128) -> Checked<i128> {
    a.checked_sub(b).ok_or_else(overflow)
}

fn mul(a: i128, b: i128) -> Checked<i128> {
    a.checked_mul(b).ok_or_else(overflow)
}

/// `ceil(n / d)` for `n >= 0`, `d > 0`.
fn div_ceil(n: i128, d: i128) -> Checked<i128> {
    let q = n
        .checked_div(d)
        .ok_or(ReconciliationError::Money(MoneyError::DivisionByZero))?;
    let r = n
        .checked_rem(d)
        .ok_or(ReconciliationError::Money(MoneyError::DivisionByZero))?;
    if r > 0 {
        add(q, 1)
    } else {
        Ok(q)
    }
}

/// Breach ratio in basis points, `ceil(num * 10000 / den)` (D-01); a zero base is the top of the scale.
fn ratio_bp(num: i128, den: i128) -> Checked<u128> {
    if den <= 0 {
        return Ok(u128::MAX);
    }
    let scaled = mul(num.max(0), 10_000)?;
    u128::try_from(div_ceil(scaled, den)?).map_err(|_| overflow())
}

fn bucket_of(ratio: u128, params: &RunParams) -> Checked<RatioBucket> {
    Ok(RatioBucket::classify(ratio, &params.bucket_bounds_bp)?)
}

fn is_business_day(date: Date, holidays: &[Date]) -> bool {
    // 1970-01-01 was a Thursday; 0 is Sunday.
    let weekday = (i64::from(date.days()) + 4).rem_euclid(7);
    weekday != 0 && weekday != 6 && !holidays.contains(&date)
}

fn add_business_days(start: Date, count: u32, holidays: &[Date]) -> Checked<Date> {
    let mut day = start;
    let mut left = count;
    while left > 0 {
        let next = day.days().checked_add(1).ok_or_else(overflow)?;
        day = Date::from_days(next)?;
        if is_business_day(day, holidays) {
            left -= 1;
        }
    }
    Ok(day)
}

/// An invoice that passed evidence verification, with the PROVEN facts the checks use (FR-REC-03,
/// D-s4-l4enclavefacts-2). The supplier's typed values appear only as `credited`.
struct Usable {
    invoice_key: InvoiceKey,
    customer: CustomerId,
    approved: i128,
    status: InvoiceStatus,
    paid: i128,
    paid_date: Option<Date>,
    credited: i128,
    /// The item that gave the status reports payment (D-47).
    reported: bool,
}

struct Customer {
    pseudonym: CustomerPseudonym,
    opening: i128,
    closing: i128,
    invoices: Vec<Usable>,
}

/// A purchase joined to a usable invoice by tag.
struct Joined<'a> {
    factor: ParticipantId,
    purchase: &'a PurchaseEntry,
    invoice: &'a Usable,
}

#[derive(Default)]
struct Shortfall {
    short: i128,
    base: i128,
    ids: Vec<PurchaseId>,
}

fn sorted(mut ids: Vec<PurchaseId>) -> Vec<PurchaseId> {
    ids.sort();
    ids
}

fn amount(money: &Money) -> i128 {
    money.minor()
}

/// Rejects inconsistent inputs (D-s3-l3c-3).
fn validate(
    params: &RunParams,
    tags: &BTreeMap<InvoiceKey, Tag>,
    supplier: &SupplierInput,
    factors: &[FactorInput],
) -> Checked<()> {
    let currency = params.roll_forward_tolerance.currency();
    let mut participants = BTreeSet::new();
    participants.insert(supplier.participant);
    let mut purchases = BTreeSet::new();
    for factor in factors {
        if factor.run_id != supplier.run_id
            || factor.program_id != supplier.program_id
            || !participants.insert(factor.participant)
        {
            return Err(ReconciliationError::InvalidInput);
        }
        for purchase in &factor.purchases {
            if !purchases.insert(purchase.purchase_id)
                || purchase.face.currency() != currency
                || purchase.outstanding.currency() != currency
                || purchase
                    .receipts
                    .iter()
                    .any(|r| r.amount.currency() != currency)
            {
                return Err(ReconciliationError::InvalidInput);
            }
        }
    }
    for section in &supplier.customers {
        if section.opening_receivable.currency() != currency
            || section.closing_receivable.currency() != currency
        {
            return Err(ReconciliationError::InvalidInput);
        }
        for invoice in &section.invoices {
            let consistent = tags.contains_key(&invoice.invoice_key)
                && invoice.paid.currency() == currency
                && invoice.credited.currency() == currency
                && invoice
                    .approved
                    .as_ref()
                    .is_none_or(|m| m.currency() == currency);
            if !consistent {
                return Err(ReconciliationError::InvalidInput);
            }
        }
    }
    Ok(())
}

/// Verifies every evidence item and builds the proven view of each invoice with at least one usable item
/// (FR-REC-03, D-s4-l4enclavefacts-2). An item is usable when it verifies, has the minimum grade, names the
/// entry's invoice key and states amounts in the program currency. A failed verification ignores the item, not
/// the run. Per field the newest usable item (by verified capture time) that states it wins; ties are broken on
/// the values so the result does not depend on the order of the items.
fn usable_invoices(
    verifier: &dyn EvidenceVerification,
    params: &RunParams,
    invoices: &[InvoiceEntry],
) -> Vec<Usable> {
    let currency = params.roll_forward_tolerance.currency();
    let mut out = Vec::new();
    for invoice in invoices {
        let items: Vec<VerifiedEvidence> = invoice
            .evidence
            .iter()
            .filter_map(|item| verifier.verified_evidence(item).ok())
            .filter(|v| {
                v.grade >= params.min_grade
                    && v.invoice_key == invoice.invoice_key
                    && v.approved.is_none_or(|m| m.currency() == currency)
                    && v.status
                        .is_none_or(|s| s.paid.is_none_or(|m| m.currency() == currency))
            })
            .collect();
        let Some(newest) = items.iter().max_by_key(|v| (v.captured_at, v.customer)) else {
            continue;
        };
        let approved = items
            .iter()
            .filter(|v| v.approved.is_some())
            .max_by_key(|v| (v.captured_at, v.approved))
            .and_then(|v| v.approved);
        let status = items
            .iter()
            .filter_map(|v| v.status.map(|s| (v, s)))
            .max_by_key(|(v, s)| {
                (
                    v.captured_at,
                    s.status.as_str(),
                    s.paid,
                    s.paid_date,
                    v.paid_status_reported,
                )
            });
        let (state, paid, paid_date, reported) = match status {
            Some((v, s)) => (
                s.status,
                s.paid.as_ref().map_or(0, amount),
                s.paid_date,
                v.paid_status_reported,
            ),
            None => (InvoiceStatus::Unknown, 0, None, false),
        };
        out.push(Usable {
            invoice_key: invoice.invoice_key,
            customer: newest.customer,
            approved: approved.as_ref().map_or(0, amount),
            status: state,
            paid,
            paid_date,
            credited: amount(&invoice.credited),
            reported,
        });
    }
    out
}

struct Sink {
    by_recipient: BTreeMap<ParticipantId, Vec<AlertContent>>,
}

impl Sink {
    fn push(&mut self, recipient: ParticipantId, alert: AlertContent) {
        self.by_recipient.entry(recipient).or_default().push(alert);
    }
}

/// See [`super::evaluate`].
pub(super) fn run(
    verifier: &dyn EvidenceVerification,
    params: &RunParams,
    tags: &BTreeMap<InvoiceKey, Tag>,
    supplier: &SupplierInput,
    factors: &[FactorInput],
    simulated: bool,
) -> Checked<Vec<RunOutput>> {
    validate(params, tags, supplier, factors)?;

    // Invoices belong to the customer their proof names, not the section they were filed in (D-s4-l4enclavefacts-2):
    // an invoice stays in its section when that is its proven customer, else it moves to the first section of
    // that customer, else to a customer without a claimed section (opening and closing zero).
    let pseudonym_of =
        |c: &CustomerId| CustomerPseudonym::derive(supplier.pseudonym_secret.as_bytes(), c);
    let mut customers: Vec<Customer> = supplier
        .customers
        .iter()
        .map(|c| Customer {
            pseudonym: pseudonym_of(&c.customer),
            opening: amount(&c.opening_receivable),
            closing: amount(&c.closing_receivable),
            invoices: Vec::new(),
        })
        .collect();
    let mut extra: BTreeMap<CustomerId, Vec<Usable>> = BTreeMap::new();
    for (index, section) in supplier.customers.iter().enumerate() {
        for usable in usable_invoices(verifier, params, &section.invoices) {
            let home = if usable.customer == section.customer {
                Some(index)
            } else {
                supplier
                    .customers
                    .iter()
                    .position(|c| c.customer == usable.customer)
            };
            match home.and_then(|i| customers.get_mut(i)) {
                Some(customer) => customer.invoices.push(usable),
                None => extra.entry(usable.customer).or_default().push(usable),
            }
        }
    }
    for (customer, invoices) in extra {
        customers.push(Customer {
            pseudonym: pseudonym_of(&customer),
            opening: 0,
            closing: 0,
            invoices,
        });
    }

    let mut joins: Vec<Vec<Joined>> = Vec::new();
    for customer in &customers {
        // The customer's invoices by tag, in invoice order, so each purchase finds its invoices by lookup
        // instead of comparing against every invoice of the customer (NFR-11).
        let mut by_tag: BTreeMap<&Tag, Vec<&Usable>> = BTreeMap::new();
        for usable in &customer.invoices {
            if let Some(tag) = tags.get(&usable.invoice_key) {
                by_tag.entry(tag).or_default().push(usable);
            }
        }
        let mut joined = Vec::new();
        for factor in factors {
            for purchase in &factor.purchases {
                for usable in by_tag.get(&purchase.tag).into_iter().flatten() {
                    joined.push(Joined {
                        factor: factor.participant,
                        purchase,
                        invoice: usable,
                    });
                }
            }
        }
        joins.push(joined);
    }
    let mut program_outstanding = 0i128;
    let mut matched: BTreeSet<PurchaseId> = BTreeSet::new();
    for joined in joins.iter().flatten() {
        program_outstanding = add(program_outstanding, amount(&joined.purchase.outstanding))?;
        matched.insert(joined.purchase.purchase_id);
    }
    // D-55: a purchase joined to no usable invoice is unmatched. Its outstanding counts in the program total
    // only, never in a customer's outstanding.
    let mut unmatched: Vec<(ParticipantId, Vec<PurchaseId>)> = Vec::new();
    for factor in factors {
        let mut ids = Vec::new();
        for purchase in &factor.purchases {
            if !matched.contains(&purchase.purchase_id) {
                program_outstanding = add(program_outstanding, amount(&purchase.outstanding))?;
                ids.push(purchase.purchase_id);
            }
        }
        if !ids.is_empty() {
            unmatched.push((factor.participant, sorted(ids)));
        }
    }

    let mut sink = Sink {
        by_recipient: BTreeMap::new(),
    };
    sink.by_recipient.entry(supplier.participant).or_default();
    for factor in factors {
        sink.by_recipient.entry(factor.participant).or_default();
    }

    for (customer, joined) in customers.iter().zip(&joins) {
        check_customer(
            params,
            supplier,
            customer,
            joined,
            program_outstanding,
            &mut sink,
        )?;
    }

    if !unmatched.is_empty() {
        for (factor, purchase_ids) in unmatched {
            sink.push(factor, AlertContent::UnmatchedPurchase { purchase_ids });
        }
        sink.push(supplier.participant, AlertContent::UnmatchedSupplier);
    }

    Ok(sink
        .by_recipient
        .into_iter()
        .map(|(recipient, mut alerts)| {
            alerts.sort_by_cached_key(|a| alert_json(a).into_bytes());
            RunOutput {
                run_id: supplier.run_id,
                program_id: supplier.program_id,
                period: supplier.period,
                recipient,
                simulated,
                alerts,
            }
        })
        .collect())
}

fn check_customer(
    params: &RunParams,
    supplier: &SupplierInput,
    customer: &Customer,
    joined: &[Joined],
    program_outstanding: i128,
    sink: &mut Sink,
) -> Checked<()> {
    let supplier_id = supplier.participant;
    let pseudonym = customer.pseudonym;
    let affected: BTreeSet<ParticipantId> = joined.iter().map(|j| j.factor).collect();
    let ids_of = |factor: ParticipantId| -> Vec<PurchaseId> {
        sorted(
            joined
                .iter()
                .filter(|j| j.factor == factor)
                .map(|j| j.purchase.purchase_id)
                .collect(),
        )
    };
    let notice = |sink: &mut Sink, kind: AlertKind, bucket: Option<RatioBucket>| {
        sink.push(
            supplier_id,
            AlertContent::SupplierNotice {
                kind,
                customer: pseudonym,
                bucket,
            },
        );
    };

    let mut outstanding = 0i128;
    for j in joined {
        outstanding = add(outstanding, amount(&j.purchase.outstanding))?;
    }

    // I8: advanced amount against the customer-approved, unpaid amount.
    let mut approved_unpaid = 0i128;
    for usable in &customer.invoices {
        let open = sub(sub(usable.approved, usable.paid)?, usable.credited)?;
        approved_unpaid = add(approved_unpaid, open.max(0))?;
    }
    if outstanding > approved_unpaid {
        let bucket = bucket_of(
            ratio_bp(sub(outstanding, approved_unpaid)?, approved_unpaid)?,
            params,
        )?;
        for &factor in &affected {
            sink.push(
                factor,
                AlertContent::OverAdvance {
                    customer: pseudonym,
                    purchase_ids: ids_of(factor),
                    bucket,
                },
            );
        }
        notice(sink, AlertKind::OverAdvanceDetected, Some(bucket));
    }

    // I9, FR-REC-07, FR-REC-08: per joined purchase by payment state.
    let mut breaks: BTreeMap<ParticipantId, Shortfall> = BTreeMap::new();
    let mut unknown: BTreeMap<ParticipantId, Vec<PurchaseId>> = BTreeMap::new();
    let mut early: BTreeMap<ParticipantId, Vec<PurchaseId>> = BTreeMap::new();
    for j in joined {
        let id = j.purchase.purchase_id;
        match j.invoice.status.payment_state(j.invoice.reported) {
            PaymentState::Paid => match j.invoice.paid_date {
                None => unknown.entry(j.factor).or_default().push(id),
                Some(paid_date) => {
                    let end = add_business_days(
                        paid_date,
                        params.remittance_window_business_days,
                        &params.holidays,
                    )?;
                    let approved = j.invoice.approved;
                    if end > supplier.period.end || approved == 0 {
                        continue;
                    }
                    let attributable =
                        div_ceil(mul(j.invoice.paid, amount(&j.purchase.face))?, approved)?;
                    let mut received = 0i128;
                    for r in &j.purchase.receipts {
                        if r.date >= paid_date && r.date <= end {
                            received = add(received, amount(&r.amount))?;
                        }
                    }
                    if received < attributable {
                        let entry = breaks.entry(j.factor).or_default();
                        entry.short = add(entry.short, sub(attributable, received)?)?;
                        entry.base = add(entry.base, attributable)?;
                        entry.ids.push(id);
                    }
                }
            },
            PaymentState::Unknown => unknown.entry(j.factor).or_default().push(id),
            PaymentState::NotPaid => {
                if j.purchase.receipts.iter().any(|r| amount(&r.amount) > 0) {
                    early.entry(j.factor).or_default().push(id);
                }
            }
        }
    }
    if !breaks.is_empty() {
        let (mut short, mut base) = (0i128, 0i128);
        for (&factor, entry) in &breaks {
            let bucket = bucket_of(ratio_bp(entry.short, entry.base)?, params)?;
            sink.push(
                factor,
                AlertContent::RemittanceBreak {
                    customer: pseudonym,
                    purchase_ids: sorted(entry.ids.clone()),
                    bucket,
                },
            );
            short = add(short, entry.short)?;
            base = add(base, entry.base)?;
        }
        let bucket = bucket_of(ratio_bp(short, base)?, params)?;
        notice(sink, AlertKind::RemittanceBreakDetected, Some(bucket));
    }
    if !unknown.is_empty() {
        for (factor, ids) in unknown {
            sink.push(
                factor,
                AlertContent::RemittanceUnknown {
                    customer: pseudonym,
                    purchase_ids: sorted(ids),
                },
            );
        }
        notice(sink, AlertKind::RemittanceUnknown, None);
    }
    if !early.is_empty() {
        for (factor, ids) in early {
            sink.push(
                factor,
                AlertContent::EarlyRepayment {
                    customer: pseudonym,
                    purchase_ids: sorted(ids),
                },
            );
        }
        notice(sink, AlertKind::EarlyRepaymentFlag, None);
    }

    // I10: receivables roll-forward.
    let mut net = 0i128;
    for usable in &customer.invoices {
        net = add(
            net,
            sub(sub(usable.approved, usable.paid)?, usable.credited)?,
        )?;
    }
    let computed = add(customer.opening, net)?;
    let diff = sub(computed, customer.closing)?
        .checked_abs()
        .ok_or_else(overflow)?;
    if diff > amount(&params.roll_forward_tolerance) {
        let bucket = bucket_of(ratio_bp(diff, customer.closing)?, params)?;
        for &factor in &affected {
            sink.push(
                factor,
                AlertContent::RollForwardBreak {
                    customer: pseudonym,
                    bucket,
                },
            );
        }
        notice(sink, AlertKind::RollForwardBreakDetected, Some(bucket));
    }

    // FR-REC-05: program concentration limit.
    let allowed = mul(
        program_outstanding,
        i128::from(params.concentration_limit.get()),
    )? / 10_000;
    if outstanding > allowed {
        let bucket = bucket_of(ratio_bp(sub(outstanding, allowed)?, allowed)?, params)?;
        for &factor in &affected {
            sink.push(
                factor,
                AlertContent::ConcentrationBreach {
                    customer: pseudonym,
                    purchase_ids: ids_of(factor),
                    bucket,
                },
            );
        }
        notice(sink, AlertKind::ConcentrationLimitBreach, Some(bucket));
    }
    Ok(())
}
