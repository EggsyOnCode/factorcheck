//! Evidence use cases: ingest, view, verify (FR-SRC-01, FR-FIN-02, FR-ZK-05, I1, D-03; D-s4-l4a-3).

use super::common::doubles::{derive, Proven};
use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::events::EventPayload;
use factorcheck_domain::evidence::EvidenceState;
use factorcheck_domain::shared::{
    EvidenceGrade, EvidenceId, EvidenceMethod, EvidenceRejection, InvoiceStatus, ParticipantId,
    ProgramId, ProofRef, SourceType,
};
use factorcheck_ports::{AppError, UnitOfWork, VerifyError};

fn evidence_id(w: &World, proof: &ProofRef) -> EvidenceId {
    EvidenceId::try_from_slice(&derive(
        "evidence",
        &[w.program.as_bytes(), proof.as_bytes()],
        16,
    ))
    .expect("evidence id")
}

#[test]
fn fr_src_01_ingest_returns_one_derived_evidence_id_per_record_in_order() {
    let w = World::new();
    let records = w.records(1, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    let expected: Vec<EvidenceId> = records
        .iter()
        .map(|r| evidence_id(&w, &r.evidence.proof_ref))
        .collect();
    let ids = w
        .try_ingest(
            1,
            InvoiceStatus::Approved,
            None,
            w.clock.millis() - HOUR_MS,
            "i1",
        )
        .expect("ingest");
    assert_eq!(
        ids, expected,
        "EvidenceId = H(evidence, program || proof_ref)[..16], record order (D-49.2)"
    );
    assert_eq!(ids.len(), 2);
}

#[test]
fn fr_src_01_ingest_stores_the_raw_proof_content_addressed() {
    let w = World::new();
    let records = w.records(1, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    w.try_ingest(
        1,
        InvoiceStatus::Approved,
        None,
        w.clock.millis() - HOUR_MS,
        "i1",
    )
    .expect("ingest");
    assert_eq!(w.proofs.len(), 2, "one stored blob per record (FR-ZK-05)");
    use factorcheck_ports::ProofStore;
    for r in &records {
        let got = w.proofs.get(&r.evidence.proof_ref).expect("get");
        assert_eq!(got, Some(r.raw.clone()));
    }
}

#[test]
fn fr_src_01_ingested_evidence_is_pending_with_the_grade_assigned_by_the_domain() {
    let w = World::new();
    let ids = w.ingest_invoice(1);
    let view = w.app.evidence(ids[0], w.supplier.id).expect("view");
    assert_eq!(view.id, ids[0]);
    assert_eq!(view.state, EvidenceState::Pending);
    assert_eq!(
        view.grade,
        EvidenceGrade::A,
        "customer portal + signed message is grade A (FR-SRC-02)"
    );
    assert_eq!(view.method, EvidenceMethod::SignedMessage);
    assert_eq!(view.source_type, SourceType::CustomerPortal);
    assert_eq!(view.captured_at, instant(w.clock.millis() - HOUR_MS));
}

#[test]
fn fr_src_01_the_draft_grade_is_never_taken_from_the_caller_a_bank_record_is_grade_c() {
    let w = World::new();
    let mut records = w.records(1, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    for r in &mut records {
        r.evidence.source_type = SourceType::Bank;
        r.evidence.method = EvidenceMethod::Unverified;
    }
    let ids = w
        .app
        .ingest(IngestSourceRecords {
            idempotency_key: "bank".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records,
        })
        .expect("ingest");
    let view = w.app.evidence(ids[0], w.supplier.id).expect("view");
    assert_eq!(view.grade, EvidenceGrade::C);
}

#[test]
fn i1_ingest_applies_customer_facts_to_the_invoice_keyed_by_the_profile_derived_key() {
    let w = World::new();
    let ids = w.ingest_invoice(7);
    // The facts of proof-carrying evidence take effect when it is verified (lane l4facts, I1, FR-INV-01).
    for outcome in w.verify_ids(&ids) {
        outcome.expect("verify");
    }
    let invoice = w
        .store
        .run(|tx| Ok(tx.invoices().load(&w.program, &invoice_key(7))?))
        .expect("tx")
        .expect("invoice exists under the key derived with the customer's profile (FR-INV-03)");
    let snap = invoice.snapshot();
    assert_eq!(snap.approved, Some(usd(APPROVED_MINOR)));
    assert_eq!(snap.status, InvoiceStatus::Approved);
    assert_eq!(snap.grade, EvidenceGrade::A);
    assert_eq!(snap.customer, customer());
    assert!(w.event_names().contains(&"CustomerFactRecorded"));
}

#[test]
fn fr_src_01_ingesting_the_same_proof_twice_dedupes_by_content() {
    let w = World::new();
    let captured = w.clock.millis() - HOUR_MS;
    let first = w
        .try_ingest(1, InvoiceStatus::Approved, None, captured, "a")
        .expect("first");
    let events_before = w.events().len();
    let second = w
        .try_ingest(1, InvoiceStatus::Approved, None, captured, "b")
        .expect("second");
    assert_eq!(first, second, "same content, same evidence ids (FR-ZK-05)");
    assert_eq!(w.proofs.len(), 2);
    assert_eq!(
        w.events().len(),
        events_before,
        "an equal fact at the same capture time changes nothing"
    );
}

#[test]
fn fr_src_01_ingest_requires_program_membership() {
    let w = World::new();
    let outsider = ParticipantId::from_bytes([0xab; 16]);
    let result = w.app.ingest(IngestSourceRecords {
        idempotency_key: "x".to_string(),
        actor: outsider,
        program_id: w.program,
        records: w.records(1, InvoiceStatus::Approved, None, w.clock.millis()),
    });
    assert!(
        matches!(code(&result), "app.forbidden" | "app.unauthenticated"),
        "a non-member (here also unregistered) may not ingest"
    );
}

#[test]
fn fr_src_01_ingest_into_an_unknown_program_is_not_found() {
    let w = World::new();
    let result = w.app.ingest(IngestSourceRecords {
        idempotency_key: "x".to_string(),
        actor: w.supplier.id,
        program_id: ProgramId::from_bytes([0x13; 32]),
        records: w.records(1, InvoiceStatus::Approved, None, w.clock.millis()),
    });
    assert_eq!(code(&result), "app.not_found");
}

#[test]
fn fr_zk_05_a_draft_whose_proof_ref_is_not_the_content_hash_is_invalid() {
    let w = World::new();
    let mut records = w.records(1, InvoiceStatus::Approved, None, w.clock.millis());
    records[0].evidence.proof_ref = ProofRef::from_bytes([0x55; 32]);
    let result = w.app.ingest(IngestSourceRecords {
        idempotency_key: "bad-ref".to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        records,
    });
    assert_eq!(code(&result), "app.invalid_request");
    assert_eq!(w.proofs.len(), 0, "nothing is stored for a rejected batch");
}

#[test]
fn fr_src_01_evidence_of_an_unknown_id_is_not_found() {
    let w = World::new();
    let result = w
        .app
        .evidence(EvidenceId::from_bytes([9; 16]), w.supplier.id);
    assert_eq!(code(&result), "app.not_found");
}

#[test]
fn fr_fin_02_verify_marks_the_record_verified_and_raises_evidence_verified() {
    let w = World::new();
    let ids = w.ingest_invoice(1);
    let at_ingest = w.verifier.calls();
    let view = w.app.verify(ids[0], w.f1.id).expect("verify");
    assert_eq!(view.state, EvidenceState::Verified);
    assert_eq!(
        w.verifier.calls(),
        at_ingest + 1,
        "the stored proof went through the EvidenceVerifier port"
    );
    let verified: Vec<_> = w
        .events()
        .into_iter()
        .filter(
            |e| matches!(e.payload(), EventPayload::EvidenceVerified(v) if v.evidence_id == ids[0]),
        )
        .collect();
    assert_eq!(verified.len(), 1);
    assert_eq!(
        w.app.evidence(ids[0], w.f1.id).expect("view").state,
        EvidenceState::Verified
    );
}

#[test]
fn fr_fin_02_verifying_twice_is_stable_and_raises_the_event_once() {
    let w = World::new();
    let ids = w.ingest_invoice(1);
    let a = w.app.verify(ids[0], w.f1.id).expect("first");
    let b = w.app.verify(ids[0], w.f1.id).expect("second");
    assert_eq!(a, b);
    let count = w
        .events()
        .iter()
        .filter(
            |e| matches!(e.payload(), EventPayload::EvidenceVerified(v) if v.evidence_id == ids[0]),
        )
        .count();
    assert_eq!(count, 1);
}

#[test]
fn fr_fin_02_failed_verification_rejects_the_record_and_reports_the_verify_error() {
    let w = World::new();
    let ids = w.ingest_invoice(1);
    w.verifier.fail_with(Some(VerifyError::MalformedProof));
    let result = w.app.verify(ids[0], w.f1.id);
    assert_eq!(result, Err(AppError::Verify(VerifyError::MalformedProof)));
    let view = w.app.evidence(ids[0], w.f1.id).expect("view");
    assert_eq!(
        view.state,
        EvidenceState::Rejected,
        "the outcome is recorded even though the call errs"
    );
    assert!(w.events().iter().any(|e| matches!(
        e.payload(),
        EventPayload::EvidenceRejected(r) if r.evidence_id == ids[0] && r.reason == EvidenceRejection::MalformedProof
    )));
}

#[test]
fn fr_fin_02_verify_of_an_unknown_record_is_not_found() {
    let w = World::new();
    let result = w.app.verify(EvidenceId::from_bytes([3; 16]), w.f1.id);
    assert_eq!(code(&result), "app.not_found");
}

#[test]
fn fr_src_01_evidence_staleness_is_lazy_at_read_and_persisted_by_the_tick() {
    let w = World::new();
    let ids = w.ingest_invoice(1);
    w.app.verify(ids[0], w.f1.id).expect("verify");
    w.clock.advance_secs(25 * 3600);
    let view = w.app.evidence(ids[0], w.f1.id).expect("view");
    assert_eq!(
        view.state,
        EvidenceState::Stale,
        "evaluated lazily from captured_at, now and the freshness limit"
    );
    let stored = |w: &World| {
        w.store
            .run(|tx| Ok(tx.evidence().load(&ids[0])?))
            .expect("tx")
            .expect("record")
            .state()
    };
    assert_eq!(
        stored(&w),
        EvidenceState::Verified,
        "reading does not write"
    );
    w.tick().expect("tick");
    assert_eq!(
        stored(&w),
        EvidenceState::Stale,
        "the scheduler tick persists the lazy state (D-03)"
    );
}

/// Two records (invoice fact, status fact) that share ONE proof, as the zkTLS portal adapter returns them
/// (FR-ZK-05, FR-SRC-06). `status_first` swaps the order of the two records.
fn shared_proof_records(w: &World, status_first: bool) -> Vec<factorcheck_ports::SourceRecord> {
    let mut records = w.records(5, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    records[1].raw = records[0].raw.clone();
    records[1].evidence = records[0].evidence.clone();
    // One presentation discloses both facts (FR-ZK-05, FR-SRC-06): the proof proves the pair.
    w.verifier.prove(
        records[0].raw.as_slice(),
        Proven {
            facts: vec![records[0].fact.clone(), records[1].fact.clone()],
            captured_at: records[0].evidence.captured_at,
            failure: None,
        },
    );
    if status_first {
        records.reverse();
    }
    records
}

fn ingest_shared(w: &World, key: &str, status_first: bool) -> Result<Vec<EvidenceId>, AppError> {
    let ids = w.app.ingest(IngestSourceRecords {
        idempotency_key: key.to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        records: shared_proof_records(w, status_first),
    })?;
    // The facts of proof-carrying evidence take effect when it is verified (lane l4facts, FR-INV-01); the
    // ingest-only assertions of this file (idempotent replay, one stored proof) are unaffected by verifying.
    for outcome in w.verify_ids(&ids) {
        outcome?;
    }
    Ok(ids)
}

fn invoice_five(w: &World) -> factorcheck_domain::receivables::Invoice {
    w.store
        .run(|tx| Ok(tx.invoices().load(&w.program, &invoice_key(5))?))
        .expect("tx")
        .expect("invoice exists")
}

fn assert_all_facts_applied(w: &World) {
    let snap = invoice_five(w).snapshot();
    assert_eq!(
        snap.status,
        InvoiceStatus::Approved,
        "the Status fact of the shared proof must be applied (FR-INV-01)"
    );
    assert_eq!(snap.approved, Some(usd(APPROVED_MINOR)));
}

#[test]
fn fr_inv_01_two_records_sharing_one_proof_apply_both_facts_invoice_first() {
    let w = World::new();
    ingest_shared(&w, "shared-1", false).expect("ingest");
    assert_all_facts_applied(&w);
}

#[test]
fn fr_inv_01_two_records_sharing_one_proof_apply_both_facts_status_first() {
    let w = World::new();
    ingest_shared(&w, "shared-1", true).expect("ingest");
    assert_all_facts_applied(&w);
}

#[test]
fn fr_zk_05_records_sharing_one_proof_store_the_evidence_once_and_return_one_id_per_record() {
    let w = World::new();
    let ids = w
        .app
        .ingest(IngestSourceRecords {
            idempotency_key: "shared-1".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records: shared_proof_records(&w, false),
        })
        .expect("ingest");
    assert_eq!(ids.len(), 2, "one entry per record as before");
    assert_eq!(ids[0], ids[1], "one proof, one evidence id");
    assert_eq!(w.proofs.len(), 1, "the proof is stored once");
    let view = w.app.evidence(ids[0], w.supplier.id).expect("view");
    assert_eq!(view.state, EvidenceState::Pending);
}

#[test]
fn fr_src_06_a_shared_proof_batch_replayed_under_the_same_key_has_no_further_effect() {
    let w = World::new();
    let first = ingest_shared(&w, "shared-1", false).expect("first");
    let events = w.events().len();
    let version = invoice_five(&w).version();
    let second = ingest_shared(&w, "shared-1", false).expect("replay");
    assert_eq!(first, second);
    assert_eq!(w.events().len(), events);
    assert_eq!(invoice_five(&w).version(), version);
    assert_eq!(w.proofs.len(), 1);
    assert_all_facts_applied(&w);
}

#[test]
fn fr_zk_05_reingesting_a_stored_proof_in_a_later_command_has_no_effect() {
    let w = World::new();
    let first = ingest_shared(&w, "shared-1", false).expect("first");
    let events = w.events().len();
    let version = invoice_five(&w).version();
    let second = ingest_shared(&w, "shared-2", false).expect("later command");
    assert_eq!(first, second);
    assert_eq!(
        w.events().len(),
        events,
        "evidence stored by an earlier command is skipped entirely"
    );
    assert_eq!(invoice_five(&w).version(), version);
    assert_eq!(w.proofs.len(), 1);
}
