//! Lane l4facts (Stage 4): facts come from the verified proof, never from the request (FR-ZK-03, FR-ZK-05,
//! FR-SRC-01, FR-SRC-02, FR-INV-01, FR-FIN-03, I1, I2; fraud F1 of SRS section 8).
//!
//! `ingest` receives `SourceRecord`s whose `fact` and `evidence` draft are chosen by the caller. For methods that
//! carry a proof the customer facts, the capture time and the grade of an invoice may take effect only after the
//! proof verified and only from `VerifiedFacts`; a submitted fact that differs from the verified ones is a
//! rejection (`verify.fields_mismatch`), never a silent correction. Each test below is written so that it holds
//! for either way of arranging this (verify at ingest, or apply at verify): it observes an `attempt` (ingest,
//! then verify of every returned id) and the stored invoice, never an intermediate step the design leaves open.
//! The verifier double returns, for a proof registered with `World::prove_records`, exactly the facts and capture
//! time of the genuine record; every test lies by changing the submitted record only, never the proof bytes.

use super::common::doubles::{sha256, Proven};
use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::evidence::EvidenceState;
use factorcheck_domain::receivables::{derive_invoice_key, Invoice};
use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, Date, EvidenceGrade, EvidenceId, EvidenceMethod,
    InvoiceKey, InvoiceStatus, PoNumber, ProofRef, SourceType,
};
use factorcheck_ports::{
    AppError, CanonicalFact, InvoiceFact, SourceRecord, StatusFact, UnitOfWork, VerifyError,
};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

/// Proven approved amount of the SRS F1 scenario (USD 179.84) and the amount the supplier claims (USD 9,271.25).
const PROVEN_MINOR: i128 = 17_984;
const CLAIMED_MINOR: i128 = 927_125;
/// The facts of one batch that share a capture time are stamped one millisecond apart (D-s4-l4a-11): an invoice
/// capture time may exceed the session time by this much, never by more.
const STAMP_MS: i64 = 5;

/// What one attacker request sequence did: the ingest, then a verify of every evidence id it returned.
struct Attempt {
    ingest: Result<Vec<EvidenceId>, AppError>,
    verifies: Vec<Result<EvidenceView, AppError>>,
}

impl Attempt {
    fn ids(&self) -> Vec<EvidenceId> {
        self.ingest.clone().unwrap_or_default()
    }

    /// The code of the first step that was refused, if any step was.
    fn rejection(&self) -> Option<&'static str> {
        if let Err(e) = &self.ingest {
            return Some(e.code());
        }
        self.verifies
            .iter()
            .find_map(|v| v.as_ref().err())
            .map(|e| e.code())
    }
}

fn attempt(w: &World, records: Vec<SourceRecord>, key: &str) -> Attempt {
    let ingest = w.app.ingest(IngestSourceRecords {
        idempotency_key: key.to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        records,
    });
    let verifies = match &ingest {
        Ok(ids) => w.verify_ids(ids),
        Err(_) => Vec::new(),
    };
    Attempt { ingest, verifies }
}

fn invoice(w: &World, key: &InvoiceKey) -> Option<Invoice> {
    w.store
        .run(|tx| Ok(tx.invoices().load(&w.program, key)?))
        .expect("tx")
}

fn key_of(reference: &str, po: &str) -> InvoiceKey {
    let p = profile();
    derive_invoice_key(
        &customer(),
        &p.normalize_po(&PoNumber::new(po).expect("po")).expect("po"),
        &p.normalize_ref(&CustomerInvoiceRef::new(reference).expect("ref"))
            .expect("ref"),
    )
}

/// The genuine records of fixture invoice `n` whose proof shows `approved` as the approved amount (the proof of
/// the invoice fact is registered with the verifier as proving exactly that amount).
fn genuine(w: &World, n: u32, approved: i128) -> Vec<SourceRecord> {
    let mut records = w.records(n, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    if let CanonicalFact::Invoice(f) = &mut records[0].fact {
        f.approved_amount = Some(usd(approved));
        f.original_amount = Some(usd(approved));
    }
    w.prove_records(&records);
    records
}

fn invoice_fact(record: &mut SourceRecord) -> &mut InvoiceFact {
    match &mut record.fact {
        CanonicalFact::Invoice(f) => f,
        other => panic!("not an invoice fact: {other:?}"),
    }
}

fn status_fact(record: &mut SourceRecord) -> &mut StatusFact {
    match &mut record.fact {
        CanonicalFact::Status(f) => f,
        other => panic!("not a status fact: {other:?}"),
    }
}

fn offer(
    w: &World,
    key: &str,
    n: u32,
    face: i128,
    ids: Vec<EvidenceId>,
) -> Result<factorcheck_domain::shared::PurchaseId, AppError> {
    let mut cmd = w.offer_cmd(key, &w.f1, n, ids);
    cmd.face = usd(face);
    cmd.requested_advance = usd(face * 8 / 10);
    w.app.submit_offer(cmd)
}

/// A stand-in id for an offer whose ingest was refused (so that no id exists): the offer must fail as well.
fn ids_or_unknown(a: &Attempt) -> Vec<EvidenceId> {
    let ids = a.ids();
    if ids.is_empty() {
        vec![EvidenceId::from_bytes([0x77; 16])]
    } else {
        ids
    }
}

// ---------------------------------------------------------------------------------------------------------
// FR-ZK-03, FR-FIN-03: the amount

#[test]
fn fr_fin_03_f1_an_offer_above_the_proven_approved_amount_is_never_accepted() {
    // SRS section 8 F1: the portal presentation proves USD 179.84, the supplier claims USD 9,271.25.
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    invoice_fact(&mut records[0]).approved_amount = Some(usd(CLAIMED_MINOR));
    invoice_fact(&mut records[0]).original_amount = Some(usd(CLAIMED_MINOR));
    let a = attempt(&w, records, "f1");
    let result = offer(&w, "f1-offer", 1, CLAIMED_MINOR, ids_or_unknown(&a));
    assert!(
        result.is_err(),
        "an offer of 9,271.25 over a proof of 179.84 must never be accepted, got {result:?}"
    );
    if let Some(invoice) = invoice(&w, &invoice_key(1)) {
        assert_ne!(
            invoice.snapshot().approved,
            Some(usd(CLAIMED_MINOR)),
            "the claimed amount never reaches the invoice"
        );
    }
}

#[test]
fn fr_zk_03_a_submitted_approved_amount_other_than_the_proven_one_is_a_fields_mismatch() {
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    invoice_fact(&mut records[0]).approved_amount = Some(usd(CLAIMED_MINOR));
    let a = attempt(&w, records, "amt");
    assert_eq!(
        a.rejection(),
        Some("verify.fields_mismatch"),
        "a submitted fact that differs from the verified one is a rejection, not a silent correction"
    );
    if let Some(invoice) = invoice(&w, &invoice_key(1)) {
        assert_ne!(invoice.snapshot().approved, Some(usd(CLAIMED_MINOR)));
    }
}

#[test]
fn fr_zk_03_a_submitted_original_amount_other_than_the_proven_one_is_a_fields_mismatch() {
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    invoice_fact(&mut records[0]).original_amount = Some(usd(CLAIMED_MINOR));
    let a = attempt(&w, records, "orig");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
}

#[test]
fn fr_zk_03_a_submitted_due_date_other_than_the_proven_one_is_a_fields_mismatch() {
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    invoice_fact(&mut records[0]).due_date = Some(Date::from_ymd(2030, 1, 1).expect("date"));
    let a = attempt(&w, records, "due");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
}

#[test]
fn fr_zk_03_the_honest_record_is_verified_and_its_proven_amount_reaches_the_invoice() {
    // Positive control of the attacks above: the same flow with the truthful record succeeds.
    let w = World::new();
    let a = attempt(&w, genuine(&w, 1, PROVEN_MINOR), "honest");
    assert_eq!(a.rejection(), None, "{:?}", a.ingest);
    let snap = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    assert_eq!(snap.approved, Some(usd(PROVEN_MINOR)));
    assert_eq!(snap.status, InvoiceStatus::Approved);
    assert_eq!(snap.grade, EvidenceGrade::A);
    let accepted = offer(&w, "honest-offer", 1, PROVEN_MINOR, a.ids());
    assert!(
        accepted.is_ok(),
        "the proven amount can be financed: {accepted:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------
// FR-ZK-03, FR-FIN-03: status, reference, customer, capture time

#[test]
fn fr_zk_03_a_submitted_status_other_than_the_proven_one_is_a_fields_mismatch() {
    // The proof shows Approved; the request claims Scheduled.
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    status_fact(&mut records[1]).status = InvoiceStatus::Scheduled;
    let a = attempt(&w, records, "status");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
    if let Some(invoice) = invoice(&w, &invoice_key(1)) {
        assert_ne!(invoice.snapshot().status, InvoiceStatus::Scheduled);
    }
}

#[test]
fn fr_fin_03_a_claimed_eligible_status_over_a_proof_of_an_ineligible_one_is_never_financed() {
    // The proof shows the invoice Paid (outside the program terms); the request claims Approved.
    let w = World::new();
    let mut records = w.records(
        1,
        InvoiceStatus::Paid,
        Some(PROVEN_MINOR),
        w.clock.millis() - HOUR_MS,
    );
    invoice_fact(&mut records[0]).approved_amount = Some(usd(PROVEN_MINOR));
    w.prove_records(&records);
    let mut claimed = records.clone();
    status_fact(&mut claimed[1]).status = InvoiceStatus::Approved;
    status_fact(&mut claimed[1]).paid_amount = None;
    status_fact(&mut claimed[1]).paid_date = None;
    let a = attempt(&w, claimed, "paid-as-approved");
    let result = offer(&w, "paid-offer", 1, PROVEN_MINOR, ids_or_unknown(&a));
    assert!(
        result.is_err(),
        "a paid invoice is not financeable: {result:?}"
    );
    if let Some(invoice) = invoice(&w, &invoice_key(1)) {
        assert_ne!(invoice.snapshot().status, InvoiceStatus::Approved);
    }
}

#[test]
fn fr_zk_03_a_submitted_reference_other_than_the_proven_one_is_rejected_and_opens_no_invoice() {
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    for record in &mut records {
        let reference = CustomerInvoiceRef::new("INV-999").expect("ref");
        match &mut record.fact {
            CanonicalFact::Invoice(f) => f.customer_invoice_ref = reference,
            CanonicalFact::Status(f) => f.customer_invoice_ref = reference,
            _ => {}
        }
    }
    let a = attempt(&w, records, "ref");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
    assert!(
        invoice(&w, &key_of("INV-999", "PO-1")).is_none(),
        "an invoice never opens under a key the proof does not carry (I1)"
    );
    let result = offer(&w, "ref-offer", 999, PROVEN_MINOR, ids_or_unknown(&a));
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn fr_zk_03_a_submitted_po_number_other_than_the_proven_one_is_rejected_and_opens_no_invoice() {
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    for record in &mut records {
        let po = PoNumber::new("PO-2").expect("po");
        match &mut record.fact {
            CanonicalFact::Invoice(f) => f.po_no = po,
            CanonicalFact::Status(f) => f.po_no = po,
            _ => {}
        }
    }
    let a = attempt(&w, records, "po");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
    assert!(invoice(&w, &key_of("INV-1", "PO-2")).is_none());
}

#[test]
fn fr_zk_03_a_submitted_customer_other_than_the_proven_one_is_rejected_and_opens_no_invoice() {
    // Holds on the current code only because no profile exists for the claimed customer; with the fix the
    // mismatch itself is the reason. Either way nothing may open under the claimed customer's key.
    let w = World::new();
    let other = CustomerId::new(CustomerKind::Ein, "987654321").expect("customer");
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    for record in &mut records {
        match &mut record.fact {
            CanonicalFact::Invoice(f) => f.customer = other,
            CanonicalFact::Status(f) => f.customer = other,
            _ => {}
        }
    }
    let a = attempt(&w, records, "customer");
    assert!(a.rejection().is_some(), "{:?}", a.ingest);
    let claimed_key = derive_invoice_key(
        &other,
        &profile()
            .normalize_po(&PoNumber::new("PO-1").expect("po"))
            .expect("po"),
        &profile()
            .normalize_ref(&CustomerInvoiceRef::new("INV-1").expect("ref"))
            .expect("ref"),
    );
    assert!(invoice(&w, &claimed_key).is_none());
    assert!(invoice(&w, &invoice_key(1)).is_none());
}

#[test]
fn fr_zk_03_a_submitted_capture_time_newer_than_the_session_never_becomes_the_stored_one() {
    // The proof's session is one hour old; the request claims it was captured now. If the record is accepted at
    // all, the stored capture time (evidence and invoice) is the verified one, so it goes stale on time (D-03).
    let w = World::new();
    let session = w.clock.millis() - HOUR_MS;
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    for record in &mut records {
        record.evidence.captured_at = instant(w.clock.millis());
    }
    let a = attempt(&w, records, "captured");
    for id in a.ids() {
        let view = w.app.evidence(id, w.supplier.id).expect("view");
        if view.state == EvidenceState::Verified {
            assert_eq!(
                view.captured_at,
                instant(session),
                "verified evidence carries the session time read from the proof"
            );
        }
    }
    if let Some(invoice) = invoice(&w, &invoice_key(1)) {
        assert!(invoice.snapshot().captured_at <= instant(session + STAMP_MS));
    }
    // 23.5 hours later the real session is 24.5 hours old (stale), the claimed capture time is 23.5 hours old.
    w.clock.advance_secs(23 * 3600 + 1800);
    for id in a.ids() {
        let view = w.app.evidence(id, w.supplier.id).expect("view");
        assert_ne!(
            view.state,
            EvidenceState::Verified,
            "the evidence must be stale by the session time, not fresh by the claimed one"
        );
    }
}

#[test]
fn fr_src_01_verified_evidence_stores_the_capture_time_the_verifier_read_from_the_proof() {
    let w = World::new();
    let session = w.clock.millis() - 5 * HOUR_MS;
    let mut records = w.records(1, InvoiceStatus::Approved, None, session);
    // The proof says the session was 5 hours ago; the draft is truthful here (control), then a later test lies.
    for record in &mut records {
        record.evidence.captured_at = instant(session);
    }
    w.prove_records(&records);
    let a = attempt(&w, records, "ok-time");
    assert_eq!(a.rejection(), None, "{:?}", a.ingest);
    for id in a.ids() {
        let view = w.app.evidence(id, w.supplier.id).expect("view");
        assert_eq!(view.state, EvidenceState::Verified);
        assert_eq!(view.captured_at, instant(session));
    }
    let stored = invoice(&w, &invoice_key(1))
        .expect("invoice")
        .snapshot()
        .captured_at;
    assert!(
        instant(session) <= stored && stored <= instant(session + STAMP_MS),
        "{stored:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------
// FR-INV-01, I1, I2, FR-SRC-02: nothing takes effect before verification, garbage never does

#[test]
fn fr_inv_01_an_invoice_exists_only_when_the_evidence_behind_it_is_verified() {
    // After ingest alone (no verify call) the invoice may exist only if its evidence is already verified.
    let w = World::new();
    let ids = w.ingest_invoice(1);
    if invoice(&w, &invoice_key(1)).is_some() {
        for id in ids {
            let view = w.app.evidence(id, w.supplier.id).expect("view");
            assert_eq!(
                view.state,
                EvidenceState::Verified,
                "an invoice must not be opened from evidence that is not verified (I1)"
            );
        }
    }
}

#[test]
fn i1_a_proof_that_fails_verification_opens_no_invoice() {
    for error in [
        VerifyError::MalformedProof,
        VerifyError::NotarySignatureInvalid,
        VerifyError::ServerNameMismatch,
        VerifyError::SessionStale,
        VerifyError::FieldsMismatch,
    ] {
        let w = World::new();
        let records = genuine(&w, 1, PROVEN_MINOR);
        for r in &records {
            w.verifier.prove(
                r.raw.as_slice(),
                Proven {
                    facts: Vec::new(),
                    captured_at: r.evidence.captured_at,
                    failure: Some(error),
                },
            );
        }
        let a = attempt(&w, records, "garbage");
        assert!(
            invoice(&w, &invoice_key(1)).is_none(),
            "{error:?}: no invoice from a proof that does not verify, before or after verification"
        );
        let result = offer(&w, "garbage-offer", 1, PROVEN_MINOR, ids_or_unknown(&a));
        assert!(result.is_err(), "{error:?}: {result:?}");
    }
}

#[test]
fn i2_a_garbage_proof_claiming_a_zktls_presentation_never_gives_an_invoice_grade_a_before_verify() {
    // The request claims ZkTlsPresentation over a customer portal (grade A by the matrix); the bytes are garbage.
    let w = World::new();
    let mut records = genuine(&w, 1, PROVEN_MINOR);
    for r in &mut records {
        r.evidence.method = EvidenceMethod::ZkTlsPresentation;
        r.evidence.source_type = SourceType::CustomerPortal;
        w.verifier.prove(
            r.raw.as_slice(),
            Proven {
                facts: Vec::new(),
                captured_at: r.evidence.captured_at,
                failure: Some(VerifyError::MalformedProof),
            },
        );
    }
    // No verify call at all: only the ingest happened.
    let ingest = w.app.ingest(IngestSourceRecords {
        idempotency_key: "garbage-zk".to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        records,
    });
    assert!(
        invoice(&w, &invoice_key(1)).is_none(),
        "an unverified claim of grade A opens no invoice and gives it no grade (I1, I2)"
    );
    let ids = ingest.unwrap_or_else(|_| vec![EvidenceId::from_bytes([0x77; 16])]);
    let result = offer(&w, "garbage-zk-offer", 1, PROVEN_MINOR, ids);
    assert!(
        result.is_err(),
        "a program with minimum grade A cannot finance it: {result:?}"
    );
}

#[test]
fn fr_inv_01_a_garbage_proof_cannot_change_an_invoice_that_verified_evidence_opened() {
    let w = World::new();
    let honest = attempt(&w, genuine(&w, 1, PROVEN_MINOR), "honest");
    assert_eq!(honest.rejection(), None);
    let before = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    // Garbage claiming a newer capture time and a higher amount, with no proof behind it.
    let mut lie = w.records(1, InvoiceStatus::Approved, None, w.clock.millis());
    for r in &mut lie {
        r.raw = factorcheck_domain::shared::HexBytes::new(
            format!("garbage-{}", r.raw.as_slice().len()).into_bytes(),
        );
        r.evidence.proof_ref = ProofRef::from_bytes(sha256(r.raw.as_slice()));
        r.evidence.method = EvidenceMethod::ZkTlsPresentation;
        w.verifier.prove(
            r.raw.as_slice(),
            Proven {
                facts: Vec::new(),
                captured_at: r.evidence.captured_at,
                failure: Some(VerifyError::MalformedProof),
            },
        );
    }
    invoice_fact(&mut lie[0]).approved_amount = Some(usd(CLAIMED_MINOR));
    // Only the ingest: not even a verify call.
    let _ = w.app.ingest(IngestSourceRecords {
        idempotency_key: "garbage".to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        records: lie,
    });
    let after = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    assert_eq!(
        after, before,
        "garbage evidence changed the invoice before verification"
    );
    let result = offer(&w, "garbage-offer", 1, CLAIMED_MINOR, honest.ids());
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn fr_inv_01_replaying_an_older_genuine_proof_with_a_newer_claimed_time_cannot_roll_the_invoice_back(
) {
    // Newer genuine proof: approved USD 800.00 (captured one hour ago). Older genuine proof: approved USD
    // 1,000.00 (captured ten hours ago), replayed with a claimed capture time of now.
    let w = World::new();
    let newer = genuine(&w, 1, 80_000);
    let a = attempt(&w, newer, "new");
    assert_eq!(a.rejection(), None);
    let mut older = w.records(
        1,
        InvoiceStatus::Approved,
        None,
        w.clock.millis() - 10 * HOUR_MS,
    );
    invoice_fact(&mut older[0]).approved_amount = Some(usd(100_000));
    invoice_fact(&mut older[0]).original_amount = Some(usd(100_000));
    // Distinct proof bytes (a different, older presentation), registered as proving the older amount.
    for r in &mut older {
        r.raw = factorcheck_domain::shared::HexBytes::new(
            format!("older-{}", r.raw.as_slice().len()).into_bytes(),
        );
        r.evidence.proof_ref = ProofRef::from_bytes(sha256(r.raw.as_slice()));
    }
    w.prove_records(&older);
    let mut replay = older.clone();
    for r in &mut replay {
        r.evidence.captured_at = instant(w.clock.millis());
    }
    let _ = attempt(&w, replay, "replay");
    let snap = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    assert_eq!(
        snap.approved,
        Some(usd(80_000)),
        "an old proof does not become the newest fact by claiming a newer capture time (D-02, D-03)"
    );
    let result = offer(&w, "replay-offer", 1, 100_000, a.ids());
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn fr_zk_05_a_lying_reingest_of_a_stored_proof_changes_nothing() {
    // The honest proof is stored and verified; the same proof is submitted again with a higher claimed amount.
    let w = World::new();
    let honest = attempt(&w, genuine(&w, 1, PROVEN_MINOR), "honest");
    assert_eq!(honest.rejection(), None);
    let before = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    let mut lie = genuine(&w, 1, PROVEN_MINOR);
    invoice_fact(&mut lie[0]).approved_amount = Some(usd(CLAIMED_MINOR));
    for r in &mut lie {
        r.evidence.captured_at = instant(w.clock.millis());
    }
    let _ = attempt(&w, lie, "lie-again");
    let after = invoice(&w, &invoice_key(1)).expect("invoice").snapshot();
    assert_eq!(after, before);
    let result = offer(&w, "lie-offer", 1, CLAIMED_MINOR, honest.ids());
    assert!(result.is_err(), "{result:?}");
}

#[test]
fn fr_zk_05_the_verifier_is_given_the_stored_content_addressed_proof_for_every_verification() {
    let w = World::new();
    let records = genuine(&w, 1, PROVEN_MINOR);
    let a = attempt(&w, records.clone(), "stored");
    assert_eq!(a.rejection(), None);
    assert!(
        w.verifier.calls() >= 1,
        "every evidence goes through the EvidenceVerifier port before its facts count"
    );
    use factorcheck_ports::ProofStore;
    for r in &records {
        assert_eq!(
            w.proofs.get(&r.evidence.proof_ref).expect("get"),
            Some(r.raw.clone())
        );
    }
}

#[test]
fn i1_a_mixed_batch_never_lets_a_lying_record_ride_on_an_honest_one() {
    // Invoice 1 is honest; invoice 2 claims an amount its proof does not show. The honest record may or may not
    // be applied (the batch is refused as a whole, or per record), but the lie never is.
    let w = World::new();
    let mut batch = genuine(&w, 1, PROVEN_MINOR);
    let mut second = genuine(&w, 2, PROVEN_MINOR);
    invoice_fact(&mut second[0]).approved_amount = Some(usd(CLAIMED_MINOR));
    batch.extend(second);
    let a = attempt(&w, batch, "mixed");
    assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
    if let Some(invoice) = invoice(&w, &invoice_key(2)) {
        assert_ne!(invoice.snapshot().approved, Some(usd(CLAIMED_MINOR)));
    }
    let result = offer(&w, "mixed-offer", 2, CLAIMED_MINOR, ids_or_unknown(&a));
    assert!(result.is_err(), "{result:?}");
}

// ---------------------------------------------------------------------------------------------------------
// FR-SRC-02: Unverified has no proof, D-05 grading stays (B over a customer-side source, C otherwise)

fn unverified(w: &World, n: u32, source: SourceType) -> Vec<SourceRecord> {
    let mut records = w.records(n, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS);
    for r in &mut records {
        r.evidence.method = EvidenceMethod::Unverified;
        r.evidence.source_type = source;
    }
    records
}

#[test]
fn fr_src_02_unverified_evidence_over_a_customer_side_source_is_grade_b_and_opens_the_invoice() {
    let w = World::new();
    let ids = w
        .app
        .ingest(IngestSourceRecords {
            idempotency_key: "u-b".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records: unverified(&w, 1, SourceType::CustomerNetwork),
        })
        .expect("ingest");
    assert_eq!(
        w.app.evidence(ids[0], w.supplier.id).expect("view").grade,
        EvidenceGrade::B
    );
    let snap = invoice(&w, &invoice_key(1))
        .expect(
            "D-05: customer-side evidence without a proof is grade B and anchors an invoice (I1)",
        )
        .snapshot();
    assert_eq!(snap.grade, EvidenceGrade::B);
    assert_eq!(snap.status, InvoiceStatus::Approved);
}

#[test]
fn fr_src_02_unverified_evidence_over_a_supplier_system_is_grade_c_and_opens_no_invoice() {
    let w = World::new();
    let ids = w
        .app
        .ingest(IngestSourceRecords {
            idempotency_key: "u-c".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records: unverified(&w, 1, SourceType::SupplierSystem),
        })
        .expect("ingest");
    assert_eq!(
        w.app.evidence(ids[0], w.supplier.id).expect("view").grade,
        EvidenceGrade::C
    );
    assert!(
        invoice(&w, &invoice_key(1)).is_none(),
        "I1: grade C anchors nothing"
    );
}

#[test]
fn i2_unverified_customer_side_evidence_cannot_meet_a_grade_a_minimum() {
    let w = World::new();
    let ids = w
        .app
        .ingest(IngestSourceRecords {
            idempotency_key: "u-b2".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records: unverified(&w, 1, SourceType::CustomerNetwork),
        })
        .expect("ingest");
    let result = offer(&w, "u-offer", 1, PROVEN_MINOR, ids);
    assert_eq!(code(&result), "financing.grade_below_minimum");
}

// ---------------------------------------------------------------------------------------------------------
// I1, I2 as properties: whatever single field of a genuine record is falsified, the lie never takes effect

#[test]
fn i1_property_no_falsified_field_of_a_genuine_record_ever_reaches_an_invoice() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 40,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x4C; 32]),
    );
    runner
        .run(
            &(0u8..6, 1i128..1_000_000, 1u8..4),
            |(kind, delta, which)| {
                let w = World::new();
                let mut records = genuine(&w, 1, PROVEN_MINOR);
                let lied_amount = usd(PROVEN_MINOR + delta);
                let lied_status = [
                    InvoiceStatus::Scheduled,
                    InvoiceStatus::PartiallyPaid,
                    InvoiceStatus::Paid,
                ][usize::from(which) - 1];
                match kind {
                    0 => invoice_fact(&mut records[0]).approved_amount = Some(lied_amount),
                    1 => status_fact(&mut records[1]).status = lied_status,
                    2 => {
                        let reference =
                            CustomerInvoiceRef::new(&format!("INV-{}", 1000 + delta)).expect("ref");
                        invoice_fact(&mut records[0]).customer_invoice_ref = reference.clone();
                        status_fact(&mut records[1]).customer_invoice_ref = reference;
                    }
                    3 => {
                        let po = PoNumber::new(&format!("PO-{}", 1000 + delta)).expect("po");
                        invoice_fact(&mut records[0]).po_no = po.clone();
                        status_fact(&mut records[1]).po_no = po;
                    }
                    4 => invoice_fact(&mut records[0]).original_amount = Some(lied_amount),
                    _ => {
                        for r in &mut records {
                            r.evidence.captured_at = instant(
                                r.evidence.captured_at.millis()
                                    + 1000
                                    + i64::try_from(delta).expect("small"),
                            );
                        }
                    }
                }
                let a = attempt(&w, records, "prop");
                if kind != 5 {
                    proptest::prop_assert_eq!(a.rejection(), Some("verify.fields_mismatch"));
                }
                let honest_key = invoice_key(1);
                if let Some(i) = invoice(&w, &honest_key) {
                    let snap = i.snapshot();
                    proptest::prop_assert_ne!(snap.approved, Some(lied_amount));
                    proptest::prop_assert_ne!(snap.status, lied_status);
                    proptest::prop_assert!(
                        snap.captured_at <= instant(w.clock.millis() - HOUR_MS + STAMP_MS),
                        "the stored capture time is never newer than the session"
                    );
                }
                let lied_ref_key = key_of(&format!("INV-{}", 1000 + delta), "PO-1");
                let lied_po_key = key_of("INV-1", &format!("PO-{}", 1000 + delta));
                proptest::prop_assert!(invoice(&w, &lied_ref_key).is_none());
                proptest::prop_assert!(invoice(&w, &lied_po_key).is_none());
                Ok(())
            },
        )
        .expect("no falsified field reaches an invoice");
}
