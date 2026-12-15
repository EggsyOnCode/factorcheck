//! Evidence use cases: ingest, view, verify (FR-SRC-01, FR-FIN-02, FR-ZK-05, I1, D-03, D-49.20; D-s4-l4a-3).

use crate::app::App;
use crate::codec::request_hash;
use crate::commands::IngestSourceRecords;
use crate::core::{participant, program, require_member, Spec};
use crate::hashing::{derive, sha256};
use crate::views::EvidenceView;
use factorcheck_domain::events::Event;
use factorcheck_domain::evidence::{EvidenceRecord, EvidenceState};
use factorcheck_domain::receivables::{derive_invoice_key, CustomerFact, Invoice};
use factorcheck_domain::shared::{
    EvidenceGrade, EvidenceId, EvidenceRef, EvidenceRejection, FreshnessLimit, Instant, InvoiceKey,
    ParticipantId, ProgramId,
};
use factorcheck_ports::{
    AppError, CanonicalFact, Expectation, ProofBlob, Tx, UnitOfWork, VerifyError,
};
use std::collections::BTreeMap;

/// The rejection reason stored for a failed verification; attestation errors cannot occur for evidence.
fn rejection_of(error: VerifyError) -> EvidenceRejection {
    match error {
        VerifyError::NotarySignatureInvalid => EvidenceRejection::NotarySignatureInvalid,
        VerifyError::SignatureInvalid => EvidenceRejection::SignatureInvalid,
        VerifyError::ServerNameMismatch => EvidenceRejection::ServerNameMismatch,
        VerifyError::SessionStale => EvidenceRejection::SessionStale,
        VerifyError::FieldsMismatch => EvidenceRejection::FieldsMismatch,
        VerifyError::UnsupportedTls => EvidenceRejection::UnsupportedTls,
        _ => EvidenceRejection::MalformedProof,
    }
}

/// Invoices touched by one ingest and the capture times already used for them.
#[derive(Default)]
struct Batch {
    invoices: BTreeMap<InvoiceKey, Invoice>,
    /// Invoice key to (raw capture time, effective capture time) of the last applied fact.
    applied: BTreeMap<InvoiceKey, (i64, i64)>,
    events: Vec<Event>,
}

impl<U: UnitOfWork> App<U> {
    pub(crate) fn freshness(&self) -> Result<FreshnessLimit, AppError> {
        Ok(FreshnessLimit::from_secs(
            self.config.evidence_freshness_secs,
        )?)
    }

    pub(crate) fn ingest_uc(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        let spec = Spec {
            event: "factorcheck.ingest",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: true,
        };
        let hash = request_hash("ingest", &(cmd.actor, cmd.program_id, cmd.records.len()));
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let joined = program(tx, &cmd.program_id)?;
                require_member(&joined, &cmd.actor)?;
                fx.field("program_id", cmd.program_id.to_hex());
                fx.field("count", cmd.records.len().to_string());
                // FR-ZK-05: the stored proof is content-addressed; a draft naming another hash is invalid.
                for record in &cmd.records {
                    if sha256(record.raw.as_slice()) != *record.evidence.proof_ref.as_bytes() {
                        return Err(AppError::InvalidRequest);
                    }
                }
                let mut batch = Batch::default();
                let mut created = BTreeMap::new();
                let mut ids = Vec::with_capacity(cmd.records.len());
                for record in &cmd.records {
                    let id = EvidenceId::from_bytes(derive::<16>(
                        "evidence",
                        &[
                            cmd.program_id.as_bytes(),
                            record.evidence.proof_ref.as_bytes(),
                        ],
                    ));
                    ids.push(id);
                    if let Some(shared) = created.get(&id) {
                        // FR-INV-01: a second record of one shared proof still applies its own fact.
                        self.apply_fact(
                            tx,
                            &cmd.program_id,
                            shared,
                            &record.fact,
                            now,
                            &mut batch,
                        )?;
                        continue;
                    }
                    if tx.evidence().load(&id)?.is_some() {
                        continue;
                    }
                    let stored = self.deps.proofs.put(&record.raw)?;
                    if stored != record.evidence.proof_ref {
                        return Err(AppError::Port(factorcheck_ports::PortError::Integrity));
                    }
                    let draft = &record.evidence;
                    let evidence = EvidenceRecord::ingest(
                        id,
                        draft.source_id.clone(),
                        draft.source_type,
                        draft.method,
                        draft.captured_at,
                        draft.proof_ref,
                    );
                    tx.evidence().save(&evidence, 0)?;
                    fx.evidence.push(id);
                    let evidence_ref = evidence.evidence_ref();
                    created.insert(id, evidence_ref);
                    self.apply_fact(
                        tx,
                        &cmd.program_id,
                        &evidence_ref,
                        &record.fact,
                        now,
                        &mut batch,
                    )?;
                }
                for invoice in batch.invoices.values() {
                    tx.invoices().save(invoice, invoice.version())?;
                }
                self.emit(tx, batch.events)?;
                Ok(Ok(ids))
            },
        )
    }

    /// Applies the customer-side facts of one canonical record to its invoice (FR-INV-01, FR-INV-05, D-02). An
    /// invoice opens only from evidence of grade B or better (I1); the facts of one batch that share a capture
    /// time are applied one millisecond apart so that the strictly-newer rule of D-02 does not drop the second
    /// of two facts from one source capture (D-s4-l4a-11).
    fn apply_fact(
        &self,
        tx: &mut dyn Tx,
        program_id: &ProgramId,
        evidence: &EvidenceRef,
        fact: &CanonicalFact,
        now: Instant,
        batch: &mut Batch,
    ) -> Result<(), AppError> {
        let (customer, po, reference, facts) = match fact {
            CanonicalFact::Invoice(f) => {
                let mut facts = Vec::new();
                if f.original_amount.is_some() || f.approved_amount.is_some() {
                    facts.push(CustomerFact::Amounts {
                        original: f.original_amount,
                        approved: f.approved_amount,
                    });
                }
                if let Some(invoice_date) = f.invoice_date {
                    facts.push(CustomerFact::Dates {
                        invoice_date,
                        due_date: f.due_date,
                    });
                }
                (&f.customer, &f.po_no, &f.customer_invoice_ref, facts)
            }
            CanonicalFact::Status(f) => (
                &f.customer,
                &f.po_no,
                &f.customer_invoice_ref,
                vec![CustomerFact::Status {
                    status: f.status,
                    paid: f.paid_amount,
                    paid_date: f.paid_date,
                }],
            ),
            CanonicalFact::Credit(f) => (
                &f.customer,
                &f.po_no,
                &f.customer_invoice_ref,
                vec![CustomerFact::Credit {
                    amount: f.amount,
                    credit_date: f.credit_date,
                }],
            ),
            _ => return Ok(()),
        };
        let profile = self
            .deps
            .profiles
            .get(customer)
            .ok_or(AppError::InvalidRequest)?;
        let key = derive_invoice_key(
            customer,
            &profile.normalize_po(po)?,
            &profile.normalize_ref(reference)?,
        );
        let raw = evidence.captured_at.millis();
        if let std::collections::btree_map::Entry::Vacant(slot) = batch.invoices.entry(key) {
            let invoice = match tx.invoices().load(program_id, &key)? {
                Some(existing) => existing,
                None if evidence.grade >= EvidenceGrade::B => {
                    let opening = EvidenceRef {
                        captured_at: Instant::from_millis(raw.saturating_sub(1)),
                        ..*evidence
                    };
                    Invoice::open(*program_id, key, *customer, &opening)?
                }
                None => return Ok(()),
            };
            slot.insert(invoice);
        }
        for fact in facts {
            let effective = match batch.applied.get(&key) {
                Some((previous_raw, used)) if *previous_raw == raw => used.saturating_add(1),
                _ => raw,
            };
            batch.applied.insert(key, (raw, effective));
            let stamped = EvidenceRef {
                captured_at: Instant::from_millis(effective),
                ..*evidence
            };
            if let Some(invoice) = batch.invoices.get_mut(&key) {
                batch
                    .events
                    .extend(invoice.apply_customer_fact(fact, &stamped, now)?);
            }
        }
        Ok(())
    }

    /// Verifies one stored record against its proof through the `EvidenceVerifier` port and records the
    /// outcome on the record. `Ok(Err(e))` is a failed verification (the record is then Rejected).
    pub(crate) fn verify_record(
        &self,
        record: &mut EvidenceRecord,
        now: Instant,
        events: &mut Vec<Event>,
    ) -> Result<Result<(), VerifyError>, AppError> {
        let bytes = self
            .deps
            .proofs
            .get(record.proof_ref())?
            .ok_or(AppError::NotFound)?;
        let proof = ProofBlob {
            method: record.method(),
            bytes: bytes.as_slice().to_vec(),
        };
        let expect = Expectation {
            source_id: record.source_id().clone(),
            source_type: record.source_type(),
            expected_host: None,
            expected_fields: Vec::new(),
            notary_key: None,
            signer_key: None,
            now,
            freshness: self.freshness()?,
        };
        match self.deps.verifier.verify(&proof, &expect) {
            Ok(_facts) => {
                events.extend(record.mark_verified(now)?);
                Ok(Ok(()))
            }
            Err(error) => {
                events.extend(record.mark_rejected(rejection_of(error), now)?);
                Ok(Err(error))
            }
        }
    }

    fn evidence_view(
        &self,
        record: &EvidenceRecord,
        now: Instant,
    ) -> Result<EvidenceView, AppError> {
        Ok(EvidenceView {
            id: *record.id(),
            state: record.state_at(now, self.freshness()?),
            grade: record.grade(),
            method: record.method(),
            source_type: record.source_type(),
            captured_at: record.captured_at(),
            proof_ref: *record.proof_ref(),
        })
    }

    pub(crate) fn evidence_uc(
        &self,
        id: EvidenceId,
        as_party: ParticipantId,
    ) -> Result<EvidenceView, AppError> {
        let now = self.now();
        let record = self.uow.run(|tx| {
            participant(tx, &as_party)?;
            tx.evidence().load(&id)?.ok_or(AppError::NotFound)
        })?;
        self.evidence_view(&record, now)
    }

    pub(crate) fn verify_uc(
        &self,
        id: EvidenceId,
        as_party: ParticipantId,
    ) -> Result<EvidenceView, AppError> {
        let spec = Spec {
            event: "factorcheck.verify",
            request_id: None,
            program: None,
            batch: false,
        };
        self.transact(
            &spec,
            |tx, fx, now| {
                participant(tx, &as_party)?;
                let mut record = tx.evidence().load(&id)?.ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", id.to_hex());
                let mut events = Vec::new();
                let mut failure = None;
                if record.state() == EvidenceState::Pending {
                    failure = self.verify_record(&mut record, now, &mut events)?.err();
                    tx.evidence().save(&record, record.version())?;
                    self.emit(tx, events)?;
                }
                match failure {
                    Some(error) => Ok(Err(AppError::Verify(error))),
                    None => Ok(Ok(self.evidence_view(&record, now)?)),
                }
            },
            |outcome| outcome.as_ref().err().map(AppError::code),
        )?
    }
}
