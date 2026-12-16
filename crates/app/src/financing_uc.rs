//! Financing use cases: offers, receipts, closing, status and system-driven settlement (FR-FIN-01 to
//! FR-FIN-08, NFR-09; D-03, D-06, D-25; D-s4-l4a-3, D-s4-l4a-4).

use crate::app::App;
use crate::codec::request_hash;
use crate::commands::{ClosePurchase, RecordReceipt, SubmitOffer};
use crate::core::{participant, program, require_member, require_role, Spec};
use crate::hashing::derive;
use crate::registry_uc::Appended;
use crate::views::PurchaseView;
use factorcheck_domain::events::Event;
use factorcheck_domain::evidence::EvidenceState;
use factorcheck_domain::financing::{
    ActivationInputs, BookExposure, FinancingError, Offer, Purchase, PurchaseState,
};
use factorcheck_domain::program::Program;
use factorcheck_domain::shared::DomainError;
use factorcheck_domain::shared::{
    EvidenceRef, Instant, Money, ParticipantId, ParticipantRole, ProgramId, PurchaseId,
    RegistrationReceipt, RejectReason,
};
use factorcheck_ports::{AppError, Metric, Tx, UnitOfWork, VerifyError};
use std::cell::Cell;

impl<U: UnitOfWork> App<U> {
    pub(crate) fn submit_offer_uc(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        let spec = Spec {
            event: "factorcheck.submit_offer",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("submit_offer", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                require_role(tx, &cmd.actor, ParticipantRole::Supplier)?;
                let joined = program(tx, &cmd.program_id)?;
                require_member(&joined, &cmd.actor)?;
                let addressed = joined.members().get(&cmd.factor);
                if addressed.map(|m| m.role) != Some(ParticipantRole::Factor) {
                    return Err(AppError::InvalidRequest);
                }
                let id = PurchaseId::from_bytes(derive::<16>(
                    "purchase",
                    &[
                        cmd.program_id.as_bytes(),
                        cmd.actor.as_bytes(),
                        cmd.idempotency_key.as_bytes(),
                    ],
                ));
                fx.field("program_id", cmd.program_id.to_hex());
                fx.field("aggregate_id", id.to_hex());
                fx.purchases.push((id, cmd.program_id));
                let mut records = Vec::with_capacity(cmd.evidence_ids.len());
                for evidence_id in &cmd.evidence_ids {
                    let record = tx.evidence().load(evidence_id)?.ok_or(AppError::NotFound)?;
                    // Evidence is bound to the program it was ingested into (FR-ZK-05).
                    if *record.id()
                        != crate::evidence_uc::evidence_id(&cmd.program_id, record.proof_ref())
                    {
                        return Err(AppError::NotFound);
                    }
                    records.push(record);
                }
                let offer = Offer {
                    purchase_id: id,
                    program_id: cmd.program_id,
                    factor: cmd.factor,
                    invoice_key: cmd.invoice_key,
                    face: cmd.face,
                    requested_advance: cmd.requested_advance,
                    evidence: cmd.evidence_ids.clone(),
                };
                let (mut purchase, mut events) = Purchase::submit(offer, now)?;
                let mut failure: Option<AppError> = None;
                // FR-FIN-03, I1: pending evidence is verified and its proven facts applied BEFORE the offer is
                // checked, so the check reads only facts that come from verified proofs.
                for record in &mut records {
                    // A verified record older than the freshness limit is stale even before the tick persists it.
                    let outcome = match record.state_at(now, self.freshness()?) {
                        EvidenceState::Verified => continue,
                        EvidenceState::Stale => Err(VerifyError::SessionStale),
                        EvidenceState::Pending => {
                            let verified = self.verify_record(
                                tx,
                                Some(cmd.program_id),
                                record,
                                now,
                                &mut events,
                            )?;
                            tx.evidence().save(record, record.version())?;
                            verified
                        }
                        _ => Err(VerifyError::MalformedProof),
                    };
                    if let Err(error) = outcome {
                        events.extend(purchase.reject(RejectReason::EvidenceFailed, now)?);
                        fx.count(
                            Metric::OfferRejections,
                            &[("reason", RejectReason::EvidenceFailed.as_str())],
                        );
                        failure = Some(AppError::Verify(error));
                        break;
                    }
                }
                if failure.is_none() {
                    let Some(invoice) = tx.invoices().load(&cmd.program_id, &cmd.invoice_key)?
                    else {
                        // No invoice behind the offer. If the offer's own evidence is all below the
                        // program minimum (a supplier-system record, grade C), that is the refusal; grade C
                        // opens no invoice (I1, D-s4-l4e-6).
                        let minimum = joined.terms().min_grade();
                        if records.is_empty() || records.iter().any(|r| r.grade() >= minimum) {
                            return Err(AppError::NotFound);
                        }
                        let reason = RejectReason::GradeBelowMinimum;
                        events.extend(purchase.reject(reason, now)?);
                        fx.count(Metric::OfferRejections, &[("reason", reason.as_str())]);
                        tx.purchases().save(&purchase, 0)?;
                        self.emit(tx, events)?;
                        fx.count(Metric::OffersSubmitted, &[]);
                        return Ok(Err(AppError::Financing(FinancingError::GradeBelowMinimum)));
                    };
                    let snapshot = invoice.snapshot();
                    // Only evidence behind this invoice counts for it.
                    let refs: Vec<EvidenceRef> = records
                        .iter()
                        .filter(|r| snapshot.evidence.contains(r.id()))
                        .map(|r| r.evidence_ref())
                        .collect();
                    match purchase.check_offer(&snapshot, &refs, joined.terms(), now) {
                        Err(FinancingError::AdvanceExceedsRate) => {
                            return Err(AppError::Financing(FinancingError::AdvanceExceedsRate));
                        }
                        Err(error) => {
                            let reason = error
                                .reject_reason()
                                .ok_or(AppError::Financing(error.clone()))?;
                            events.extend(purchase.reject(reason, now)?);
                            fx.count(Metric::OfferRejections, &[("reason", reason.as_str())]);
                            failure = Some(AppError::Financing(error));
                        }
                        Ok(()) => events.extend(purchase.mark_verified(now)?),
                    }
                }
                tx.purchases().save(&purchase, 0)?;
                self.emit(tx, events)?;
                fx.count(Metric::OffersSubmitted, &[]);
                Ok(match failure {
                    Some(error) => Err(error),
                    None => Ok(id),
                })
            },
        )
    }

    pub(crate) fn record_receipt_uc(&self, cmd: RecordReceipt) -> Result<(), AppError> {
        let spec = Spec {
            event: "factorcheck.record_receipt",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("record_receipt", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let mut purchase = tx
                    .purchases()
                    .load(&cmd.purchase_id)?
                    .ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", cmd.purchase_id.to_hex());
                if *purchase.factor() != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                let events = purchase.record_receipt(cmd.date, cmd.amount, now)?;
                tx.purchases().save(&purchase, purchase.version())?;
                self.emit(tx, events)?;
                Ok(Ok(()))
            },
        )
    }

    pub(crate) fn close_uc(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        let program_id = self.program_of(&cmd.purchase_id);
        let spec = Spec {
            event: "factorcheck.close",
            request_id: Some(&cmd.idempotency_key),
            program: program_id,
            batch: false,
        };
        let hash = request_hash("close", &cmd);
        let memo: Cell<Option<Appended>> = Cell::new(None);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let mut purchase = tx
                    .purchases()
                    .load(&cmd.purchase_id)?
                    .ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", cmd.purchase_id.to_hex());
                fx.field("program_id", purchase.program_id().to_hex());
                if *purchase.factor() != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                let mut events = purchase.close(cmd.reason, now)?;
                events.extend(self.release(fx, &memo, &purchase, now)?);
                tx.purchases().save(&purchase, purchase.version())?;
                self.emit(tx, events)?;
                Ok(Ok(()))
            },
        )
    }

    /// Purchase status for the owning factor and the supplier only (NFR-09).
    pub(crate) fn status_uc(
        &self,
        id: PurchaseId,
        as_party: ParticipantId,
    ) -> Result<PurchaseView, AppError> {
        self.uow.run(|tx| {
            participant(tx, &as_party)?;
            let purchase = tx.purchases().load(&id)?.ok_or(AppError::NotFound)?;
            let joined = program(tx, purchase.program_id())?;
            let supplier = joined
                .members()
                .get(&as_party)
                .is_some_and(|m| m.role == ParticipantRole::Supplier);
            if *purchase.factor() != as_party && !supplier {
                return Err(AppError::Forbidden);
            }
            Ok(PurchaseView {
                id,
                program_id: *purchase.program_id(),
                factor: *purchase.factor(),
                state: purchase.state(),
                face: purchase.face(),
                advance: purchase.advance(),
                reject_reason: purchase.reject_reason(),
                tag: purchase.tag().copied(),
                registration: purchase.registration(),
            })
        })
    }

    /// What the funding gate reads at activation (I2, FR-FIN-04, FR-FIN-06): customer facts, evidence, terms
    /// and the factor's outstanding on the customer and in total, the purchase being activated included.
    pub(crate) fn activation_inputs(
        &self,
        tx: &mut dyn Tx,
        joined: &Program,
        purchase: &Purchase,
    ) -> Result<ActivationInputs, AppError> {
        let invoice = tx
            .invoices()
            .load(purchase.program_id(), purchase.invoice_key())?
            .ok_or(AppError::NotFound)?;
        let snapshot = invoice.snapshot();
        let mut evidence = Vec::new();
        for id in purchase.evidence() {
            if let Some(record) = tx.evidence().load(id)? {
                evidence.push(record.evidence_ref());
            }
        }
        let mut customer_outstanding = outstanding(purchase)?;
        let mut factor_total = customer_outstanding;
        for other in tx.purchases().by_program(purchase.program_id())? {
            if other.id() == purchase.id()
                || other.factor() != purchase.factor()
                || other.state() != PurchaseState::Active
            {
                continue;
            }
            let amount = outstanding(&other)?;
            factor_total = factor_total
                .checked_add(&amount)
                .map_err(DomainError::from)?;
            let same_customer = tx
                .invoices()
                .load(other.program_id(), other.invoice_key())?
                .is_some_and(|i| i.customer() == &snapshot.customer);
            if same_customer {
                customer_outstanding = customer_outstanding
                    .checked_add(&amount)
                    .map_err(DomainError::from)?;
            }
        }
        Ok(ActivationInputs {
            invoice: snapshot,
            evidence,
            terms: joined.terms().clone(),
            book: BookExposure {
                customer_outstanding,
                factor_total_outstanding: factor_total,
            },
        })
    }

    /// System-driven settlement of one Active purchase (FR-FIN-07, D-s4-l4a-4): settles when the customer's
    /// paid status and the factor's receipts allow it and releases the registration. `true` when settled.
    pub(crate) fn settle_uc(
        &self,
        program_id: ProgramId,
        id: PurchaseId,
        at: Instant,
    ) -> Result<bool, AppError> {
        let spec = Spec {
            event: "factorcheck.settle",
            request_id: None,
            program: Some(program_id),
            batch: false,
        };
        let memo: Cell<Option<Appended>> = Cell::new(None);
        self.transact_at(
            &spec,
            Some(at),
            |tx, fx, now| {
                let Some(mut purchase) = tx.purchases().load(&id)? else {
                    return Ok(false);
                };
                let Some(invoice) = tx
                    .invoices()
                    .load(purchase.program_id(), purchase.invoice_key())?
                else {
                    return Ok(false);
                };
                if purchase.state() != PurchaseState::Active {
                    return Ok(false);
                }
                let Ok(mut events) = purchase.try_settle(&invoice.snapshot(), now) else {
                    return Ok(false);
                };
                fx.field("aggregate_id", id.to_hex());
                fx.field("program_id", program_id.to_hex());
                events.extend(self.release(fx, &memo, &purchase, now)?);
                tx.purchases().save(&purchase, purchase.version())?;
                self.emit(tx, events)?;
                Ok(true)
            },
            |_| None,
        )
    }

    /// The activation attempt of `register` (FR-FIN-04): the events on success, the funding-gate failure
    /// otherwise, in which case the purchase stays Registered (D-03, D-25).
    pub(crate) fn try_activate(
        &self,
        tx: &mut dyn Tx,
        joined: &Program,
        purchase: &mut Purchase,
        receipt: &RegistrationReceipt,
        now: Instant,
    ) -> Result<Result<Vec<Event>, FinancingError>, AppError> {
        let inputs = self.activation_inputs(tx, joined, purchase)?;
        Ok(purchase.activate(receipt, &inputs, now))
    }
}

/// Face less what the factor already received, never negative.
fn outstanding(purchase: &Purchase) -> Result<Money, AppError> {
    let mut received = Money::usd(0).map_err(DomainError::from)?;
    for receipt in purchase.receipts() {
        received = received
            .checked_add(&receipt.amount)
            .map_err(DomainError::from)?;
    }
    Ok(purchase
        .face()
        .saturating_sub(&received)
        .map_err(DomainError::from)?)
}
