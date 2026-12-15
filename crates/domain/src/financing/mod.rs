//! Financing context: Offer and Purchase lifecycle, the funding gate (SRS 3.1, 3.2, 5.1; FR-FIN-01 to
//! FR-FIN-08, I2, I3; D-03, D-06, D-25).
//!
//! Lane L2a implements the aggregate and its checks.

use crate::events::{
    AggregateId, Event, EventPayload, OfferSubmitted, PurchaseActivated, PurchaseClosed,
};
use crate::shared::{
    Date, DomainError, EvidenceId, EvidenceRef, Instant, InvoiceKey, InvoiceSnapshot,
    InvoiceStatus, LeafIndex, Money, MoneyError, ParticipantId, ProgramId, ProgramTerms,
    PurchaseId, PurchaseOutcome, RegistrationReceipt, RejectReason, Rounding, Tag,
};

/// Financing errors. Variant names follow the SRS error names without the `Err` prefix.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FinancingError {
    /// Face amount above the customer's approved amount (FR-FIN-03, `ErrAmountMismatch`).
    #[error("face amount exceeds customer approved amount")]
    AmountMismatch,
    /// Status outside the program's eligible set (FR-FIN-03, `ErrIneligibleStatus`).
    #[error("invoice status is not eligible")]
    IneligibleStatus,
    /// Evidence older than the freshness limit at activation; the purchase stays Registered (FR-FIN-04,
    /// D-03, scenario 13, `ErrStaleEvidence`).
    #[error("evidence is stale")]
    StaleEvidence,
    /// Evidence grade below the program minimum (I2).
    #[error("evidence grade below program minimum")]
    GradeBelowMinimum,
    /// Requested advance above face times the advance rate, rounded down (FR-FIN-05).
    #[error("advance exceeds the advance rate")]
    AdvanceExceedsRate,
    /// Per-factor concentration limit exceeded (FR-FIN-06).
    #[error("concentration limit exceeded")]
    ConcentrationExceeded,
    /// The registration receipt does not belong to this purchase's tag (I3).
    #[error("registration receipt mismatch")]
    RegistrationMismatch,
    /// Transition not allowed from the current state (SRS 5.1, `ErrInvalidTransition`).
    #[error("invalid purchase transition")]
    InvalidTransition,
    /// Settlement conditions are not met (FR-FIN-07: partial payment does not settle).
    #[error("settlement conditions not met")]
    NotSettleable,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
    /// Money arithmetic failed.
    #[error(transparent)]
    Money(#[from] MoneyError),
}

impl FinancingError {
    /// Stable code, `financing.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            FinancingError::AmountMismatch => "financing.amount_mismatch",
            FinancingError::IneligibleStatus => "financing.ineligible_status",
            FinancingError::StaleEvidence => "financing.stale_evidence",
            FinancingError::GradeBelowMinimum => "financing.grade_below_minimum",
            FinancingError::AdvanceExceedsRate => "financing.advance_exceeds_rate",
            FinancingError::ConcentrationExceeded => "financing.concentration_exceeded",
            FinancingError::RegistrationMismatch => "financing.registration_mismatch",
            FinancingError::InvalidTransition => "financing.invalid_transition",
            FinancingError::NotSettleable => "financing.not_settleable",
            FinancingError::Domain(e) => e.code(),
            FinancingError::Money(e) => e.code(),
        }
    }

    /// The stored rejection reason (D-06) when this error is one of the offer-time rejections: the use case
    /// creates the Purchase, calls `Purchase::reject(reason, now)` and then returns the error. `None` for
    /// errors that do not reject (for example `StaleEvidence` at activation, which leaves the purchase
    /// Registered).
    pub fn reject_reason(&self) -> Option<RejectReason> {
        match self {
            FinancingError::AmountMismatch => Some(RejectReason::AmountMismatch),
            FinancingError::IneligibleStatus => Some(RejectReason::IneligibleStatus),
            FinancingError::GradeBelowMinimum => Some(RejectReason::GradeBelowMinimum),
            _ => None,
        }
    }
}

string_enum! {
    /// Purchase states (SRS 5.1). Settled, Repurchased, Defaulted, Rejected and Withdrawn are terminal.
    pub enum PurchaseState {
        /// Offer submitted, evidence not yet verified.
        Offered => "offered",
        /// Evidence verified, gates passed.
        Verified => "verified",
        /// Tag appended to the log (I3 holds); not yet funded.
        Registered => "registered",
        /// Funded.
        Active => "active",
        /// Rejected (evidence, amount, status or duplicate tag); terminal.
        Rejected => "rejected",
        /// Withdrawn by the factor from Registered (D-03); terminal.
        Withdrawn => "withdrawn",
        /// Bought back (D-06); terminal.
        Repurchased => "repurchased",
        /// Declared defaulted (D-06); terminal.
        Defaulted => "defaulted",
        /// Customer paid and the factor was remitted (FR-FIN-07); terminal.
        Settled => "settled",
    }
}

string_enum! {
    /// Reason of a `ClosePurchase` command (SRS 7.1, D-14). Settled is automatic (FR-FIN-07) and rejection
    /// is automatic (FR-FIN-02, FR-FIN-03, FR-REG-04), so neither appears here.
    pub enum CloseReason {
        /// Factor withdraws a Registered purchase (D-03).
        Withdrawn => "withdrawn",
        /// Recorded buy-back from Active (D-06).
        Repurchased => "repurchased",
        /// Default declared on an Active purchase (D-06).
        Defaulted => "defaulted",
    }
}

/// A receipt the factor recorded against a purchase (FR-FIN-07, I9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    /// Date the factor received the money.
    pub date: Date,
    /// Amount received.
    pub amount: Money,
}

/// The factor's own book position used by the concentration check at activation (FR-FIN-06, D-06):
/// concentration is `customer_outstanding / factor_total_outstanding` in basis points with the new purchase
/// already included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BookExposure {
    /// Outstanding of this factor on this customer, including the purchase being activated.
    pub customer_outstanding: Money,
    /// Outstanding of this factor across all customers, including the purchase being activated.
    pub factor_total_outstanding: Money,
}

/// Everything the funding gate reads at activation (I2, FR-FIN-04, FR-FIN-06); passed in so the aggregate
/// never reads a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationInputs {
    /// Customer-side facts of the invoice.
    pub invoice: InvoiceSnapshot,
    /// Evidence behind the offer, with grades and capture times.
    pub evidence: Vec<EvidenceRef>,
    /// Program terms.
    pub terms: ProgramTerms,
    /// The factor's book position.
    pub book: BookExposure,
}

/// A supplier's proposal to sell one invoice to one factor, with evidence attached (SRS 1.3, FR-FIN-01).
/// The invoice key is in clear here: it travels point to point to that factor only (D-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// Identifier of the purchase the offer creates (derived by the app, D-49.2).
    pub purchase_id: PurchaseId,
    /// Program the offer belongs to.
    pub program_id: ProgramId,
    /// Factor the offer is addressed to.
    pub factor: ParticipantId,
    /// Invoice key (clear).
    pub invoice_key: InvoiceKey,
    /// Face amount.
    pub face: Money,
    /// Requested advance (FR-FIN-05).
    pub requested_advance: Money,
    /// Attached evidence IDs.
    pub evidence: Vec<EvidenceId>,
}

/// Purchase aggregate: a factor's ownership of one invoice, from offer to a terminal state (SRS 3.2, 5.1).
/// Saved with optimistic concurrency (NFR-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Purchase {
    id: PurchaseId,
    program_id: ProgramId,
    factor: ParticipantId,
    invoice_key: InvoiceKey,
    face: Money,
    advance: Money,
    evidence: Vec<EvidenceId>,
    state: PurchaseState,
    reject_reason: Option<RejectReason>,
    tag: Option<Tag>,
    registration: Option<LeafIndex>,
    receipts: Vec<Receipt>,
    version: u64,
}

impl Purchase {
    /// Creates an Offered purchase from an Offer (FR-FIN-01); raises `OfferSubmitted`. The purchase exists
    /// even when it is then rejected for amount or status (D-06).
    pub fn submit(offer: Offer, now: Instant) -> Result<(Purchase, Vec<Event>), FinancingError> {
        let purchase = Purchase {
            id: offer.purchase_id,
            program_id: offer.program_id,
            factor: offer.factor,
            invoice_key: offer.invoice_key,
            face: offer.face,
            advance: offer.requested_advance,
            evidence: offer.evidence,
            state: PurchaseState::Offered,
            reject_reason: None,
            tag: None,
            registration: None,
            receipts: Vec::new(),
            version: 0,
        };
        let payload = EventPayload::OfferSubmitted(OfferSubmitted {
            purchase_id: purchase.id,
            program_id: purchase.program_id,
            factor: purchase.factor,
            evidence_ids: purchase.evidence.clone(),
        });
        let events = vec![purchase.event(0, now, payload)];
        Ok((purchase, events))
    }

    /// Purchase identifier.
    pub fn id(&self) -> &PurchaseId {
        &self.id
    }

    /// Owning program.
    pub fn program_id(&self) -> &ProgramId {
        &self.program_id
    }

    /// Owning factor.
    pub fn factor(&self) -> &ParticipantId {
        &self.factor
    }

    /// Invoice key (clear; factor-local, D-06).
    pub fn invoice_key(&self) -> &InvoiceKey {
        &self.invoice_key
    }

    /// Face amount.
    pub fn face(&self) -> Money {
        self.face
    }

    /// Advance amount.
    pub fn advance(&self) -> Money {
        self.advance
    }

    /// Attached evidence IDs.
    pub fn evidence(&self) -> &[EvidenceId] {
        &self.evidence
    }

    /// Current state.
    pub fn state(&self) -> PurchaseState {
        self.state
    }

    /// Stored rejection reason, when Rejected (D-06).
    pub fn reject_reason(&self) -> Option<RejectReason> {
        self.reject_reason
    }

    /// Registered tag, once registered.
    pub fn tag(&self) -> Option<&Tag> {
        self.tag.as_ref()
    }

    /// Register leaf held by this purchase, once registered.
    pub fn registration(&self) -> Option<LeafIndex> {
        self.registration
    }

    /// Receipts recorded so far.
    pub fn receipts(&self) -> &[Receipt] {
        &self.receipts
    }

    /// Optimistic-concurrency version as loaded (NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Offer-time checks without changing state: `AmountMismatch` if face exceeds the approved amount,
    /// `IneligibleStatus` outside the eligible set, `GradeBelowMinimum`, `AdvanceExceedsRate` (FR-FIN-03,
    /// FR-FIN-05, I2). On `Err` with [`FinancingError::reject_reason`] the use case calls [`Purchase::reject`].
    pub fn check_offer(
        &self,
        invoice: &InvoiceSnapshot,
        evidence: &[EvidenceRef],
        terms: &ProgramTerms,
        _now: Instant,
    ) -> Result<(), FinancingError> {
        Self::check_amount_status_grade(self.face, invoice, evidence, terms)?;
        let limit = self.face.mul_bp(terms.advance_rate(), Rounding::Down)?;
        if self.advance.minor() > limit.minor() {
            return Err(FinancingError::AdvanceExceedsRate);
        }
        Ok(())
    }

    /// Offered to Verified (SRS 5.1 "evidence ok").
    pub fn mark_verified(&mut self, now: Instant) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Offered])?;
        self.state = PurchaseState::Verified;
        let _ = now;
        Ok(Vec::new())
    }

    /// Offered or Verified to Rejected with a stored reason (D-06, D-03); raises `PurchaseClosed` with
    /// outcome Rejected and no registration (FR-FIN-08).
    pub fn reject(
        &mut self,
        reason: RejectReason,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Offered, PurchaseState::Verified])?;
        self.state = PurchaseState::Rejected;
        self.reject_reason = Some(reason);
        Ok(vec![self.closed_event(PurchaseOutcome::Rejected, now)])
    }

    /// Verified to Registered on a verified registration receipt (SRS 5.1 "tag appended", D-03, D-22).
    pub fn mark_registered(
        &mut self,
        receipt: &RegistrationReceipt,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Verified])?;
        self.tag = Some(*receipt.tag());
        self.registration = Some(receipt.leaf_index());
        self.state = PurchaseState::Registered;
        let _ = now;
        Ok(Vec::new())
    }

    /// `Activate(receipt, now)`: Registered to Active, enforcing I2 then I3 in that order (FR-FIN-04).
    /// `StaleEvidence` leaves the purchase Registered (D-03). Also checks FR-FIN-06 concentration. Raises
    /// `PurchaseActivated`.
    pub fn activate(
        &mut self,
        receipt: &RegistrationReceipt,
        inputs: &ActivationInputs,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Registered])?;
        // I2: amount, status, grade and freshness.
        Self::check_amount_status_grade(
            self.face,
            &inputs.invoice,
            &inputs.evidence,
            &inputs.terms,
        )?;
        let fresh = inputs.evidence.iter().any(|e| {
            e.grade >= inputs.terms.min_grade() && e.is_fresh(now, inputs.terms.freshness())
        });
        if !fresh {
            return Err(FinancingError::StaleEvidence);
        }
        // I3: the receipt must be the one this purchase holds.
        let (tag, leaf) = match (&self.tag, self.registration) {
            (Some(tag), Some(leaf)) => (*tag, leaf),
            _ => return Err(FinancingError::RegistrationMismatch),
        };
        if *receipt.tag() != tag || receipt.leaf_index() != leaf {
            return Err(FinancingError::RegistrationMismatch);
        }
        // FR-FIN-06: concentration, ratio rounded up (D-s2-l2a-2).
        let customer = inputs.book.customer_outstanding.minor();
        let total = inputs.book.factor_total_outstanding.minor();
        let ratio = if customer <= 0 {
            0
        } else if total <= 0 {
            return Err(FinancingError::ConcentrationExceeded);
        } else {
            let scaled = customer.checked_mul(10_000).ok_or(MoneyError::Overflow)?;
            let q = scaled / total;
            if scaled % total == 0 {
                q
            } else {
                q.checked_add(1).ok_or(MoneyError::Overflow)?
            }
        };
        if ratio > i128::from(inputs.terms.concentration_limit().get()) {
            return Err(FinancingError::ConcentrationExceeded);
        }
        self.state = PurchaseState::Active;
        let payload = EventPayload::PurchaseActivated(PurchaseActivated {
            purchase_id: self.id,
            program_id: self.program_id,
            factor: self.factor,
            tag,
            face: self.face,
            advance: self.advance,
        });
        Ok(vec![self.event(0, now, payload)])
    }

    /// Records a factor receipt (SRS 3.2 "records factor receipts", I9).
    pub fn record_receipt(
        &mut self,
        date: Date,
        amount: Money,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Active])?;
        let _ = now;
        self.receipts.push(Receipt { date, amount });
        Ok(Vec::new())
    }

    /// Active to Settled when customer status is Paid and `sum(receipts) >= attributable` (FR-FIN-07, D-06,
    /// D-01); a partial payment does not settle (`NotSettleable`). Raises `PurchaseClosed`.
    pub fn try_settle(
        &mut self,
        invoice: &InvoiceSnapshot,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        self.require(&[PurchaseState::Active])?;
        let approved = invoice.approved.ok_or(FinancingError::NotSettleable)?;
        if invoice.status != InvoiceStatus::Paid {
            return Err(FinancingError::NotSettleable);
        }
        let attributable = invoice.paid.prorate(&self.face, &approved, Rounding::Up)?;
        let mut received: i128 = 0;
        for r in &self.receipts {
            received = received
                .checked_add(r.amount.minor())
                .ok_or(MoneyError::Overflow)?;
        }
        if received < attributable.minor() {
            return Err(FinancingError::NotSettleable);
        }
        self.state = PurchaseState::Settled;
        Ok(vec![self.closed_event(PurchaseOutcome::Settled, now)])
    }

    /// `ClosePurchase{reason}` (D-14): Registered to Withdrawn, Active to Repurchased or Defaulted. Raises
    /// `PurchaseClosed` so the registry releases the registration (FR-FIN-08).
    pub fn close(
        &mut self,
        reason: CloseReason,
        now: Instant,
    ) -> Result<Vec<Event>, FinancingError> {
        let (from, state, outcome) = match reason {
            CloseReason::Withdrawn => (
                PurchaseState::Registered,
                PurchaseState::Withdrawn,
                PurchaseOutcome::Withdrawn,
            ),
            CloseReason::Repurchased => (
                PurchaseState::Active,
                PurchaseState::Repurchased,
                PurchaseOutcome::Repurchased,
            ),
            CloseReason::Defaulted => (
                PurchaseState::Active,
                PurchaseState::Defaulted,
                PurchaseOutcome::Defaulted,
            ),
        };
        self.require(&[from])?;
        self.state = state;
        Ok(vec![self.closed_event(outcome, now)])
    }

    /// Terminal outcome of a terminal state, `None` while the purchase is live.
    pub fn outcome(&self) -> Option<PurchaseOutcome> {
        match self.state {
            PurchaseState::Rejected => Some(PurchaseOutcome::Rejected),
            PurchaseState::Withdrawn => Some(PurchaseOutcome::Withdrawn),
            PurchaseState::Repurchased => Some(PurchaseOutcome::Repurchased),
            PurchaseState::Defaulted => Some(PurchaseOutcome::Defaulted),
            PurchaseState::Settled => Some(PurchaseOutcome::Settled),
            PurchaseState::Offered
            | PurchaseState::Verified
            | PurchaseState::Registered
            | PurchaseState::Active => None,
        }
    }

    fn require(&self, allowed: &[PurchaseState]) -> Result<(), FinancingError> {
        if allowed.contains(&self.state) {
            Ok(())
        } else {
            Err(FinancingError::InvalidTransition)
        }
    }

    fn event(&self, index: u64, now: Instant, payload: EventPayload) -> Event {
        Event::new(
            AggregateId::Purchase(self.id),
            self.version + index,
            now,
            payload,
        )
    }

    fn closed_event(&self, outcome: PurchaseOutcome, now: Instant) -> Event {
        let payload = EventPayload::PurchaseClosed(PurchaseClosed {
            purchase_id: self.id,
            program_id: self.program_id,
            outcome,
            reject_reason: self.reject_reason,
            registration: self.registration,
        });
        self.event(0, now, payload)
    }

    /// I2 and FR-FIN-03 shared rules (D-s2-l2a-1, D-s2-l2a-3): amount, status, grade.
    fn check_amount_status_grade(
        face: Money,
        invoice: &InvoiceSnapshot,
        evidence: &[EvidenceRef],
        terms: &ProgramTerms,
    ) -> Result<(), FinancingError> {
        match invoice.approved {
            Some(approved) if face.minor() <= approved.minor() => {}
            _ => return Err(FinancingError::AmountMismatch),
        }
        if !terms.eligible_statuses().contains(&invoice.status) {
            return Err(FinancingError::IneligibleStatus);
        }
        if !evidence.iter().any(|e| e.grade >= terms.min_grade()) {
            return Err(FinancingError::GradeBelowMinimum);
        }
        Ok(())
    }
}
