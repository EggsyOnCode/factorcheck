//! FR-REC-03 and FR-SRC-02 (D-s4-l4enclavefacts-1, -2): the checks use the facts the enclave's verifier PROVED,
//! never the values the supplier typed into its `InvoiceEntry`. A supplier that sends genuine proofs but misstates
//! the approved amount, the paid amount, the paid date, the status, the payment reporting, the customer or the key
//! cannot suppress `OverAdvanceDetected` (I8), `RemittanceBreakDetected` (I9) or `EarlyRepaymentFlag` (FR-REC-08);
//! facts no proof states are not taken from the claim in the direction that favours the supplier.
//!
//! Every test runs the same scenario twice: with an honest entry (the claim equals the proof) as the positive
//! control, which must show the alert, and with the misstated entry, whose output must be byte-identical.

use crate::common::*;
use factorcheck_domain::reconciliation::{
    evaluate, AlertContent, EvidenceItem, FactorInput, InvoiceEntry, RunOutput, VerifiedEvidence,
    VerifiedStatus,
};
use factorcheck_domain::shared::{Date, EvidenceGrade, Instant, InvoiceStatus};

const T0: i64 = 1_800_000_000_000;

fn at(offset_ms: i64) -> Instant {
    Instant::from_millis(T0 + offset_ms)
}

/// What the verifier proves for invoice `n` of customer 1: `status` is (status, paid, paid date).
fn proven(
    n: u8,
    approved: Option<i128>,
    status: Option<(InvoiceStatus, Option<i128>, Option<Date>)>,
) -> VerifiedEvidence {
    VerifiedEvidence {
        grade: EvidenceGrade::A,
        captured_at: at(0),
        customer: customer(1),
        invoice_key: ikey(n),
        paid_status_reported: true,
        approved: approved.map(usd),
        status: status.map(|(status, paid, paid_date)| VerifiedStatus {
            status,
            paid: paid.map(usd),
            paid_date,
        }),
    }
}

fn approved_status(approved: i128) -> VerifiedEvidence {
    proven(
        1,
        Some(approved),
        Some((InvoiceStatus::Approved, Some(0), None)),
    )
}

/// The supplier's entry for invoice 1: its claim, backed by the one proof `P`.
fn claim(
    approved: Option<i128>,
    status: InvoiceStatus,
    paid: i128,
    paid_date: Option<Date>,
) -> InvoiceEntry {
    InvoiceEntry {
        invoice_key: ikey(1),
        status,
        approved: approved.map(usd),
        paid: usd(paid),
        paid_date,
        credited: usd(0),
        evidence: vec![evidence(b"P", true)],
    }
}

fn eval_sections(
    sections: Vec<factorcheck_domain::reconciliation::CustomerSection>,
    items: Vec<(&[u8], VerifiedEvidence)>,
    count: u8,
    factors: &[FactorInput],
) -> Vec<RunOutput> {
    let verifier = FakeVerifier::proving(items);
    evaluate(
        &verifier,
        &params(),
        &tags(count),
        &supplier(sections),
        factors,
        false,
    )
    .expect("evaluate")
}

fn eval_one(
    entry: InvoiceEntry,
    proof: &VerifiedEvidence,
    factors: &[FactorInput],
) -> Vec<RunOutput> {
    eval_sections(
        vec![section(1, 0, 0, vec![entry])],
        vec![(b"P", *proof)],
        1,
        factors,
    )
}

fn bytes(out: &[RunOutput]) -> Vec<Vec<u8>> {
    out.iter().map(RunOutput::to_canonical_json).collect()
}

fn has(out: &[RunOutput], who_n: u8, pred: impl Fn(&AlertContent) -> bool) -> bool {
    alerts_of(out, who_n).iter().any(pred)
}

fn over(a: &AlertContent) -> bool {
    matches!(a, AlertContent::OverAdvance { .. })
}
fn remit(a: &AlertContent) -> bool {
    matches!(a, AlertContent::RemittanceBreak { .. })
}
fn early(a: &AlertContent) -> bool {
    matches!(a, AlertContent::EarlyRepayment { .. })
}
fn unknown(a: &AlertContent) -> bool {
    matches!(a, AlertContent::RemittanceUnknown { .. })
}

/// Honest control and misstated claim give the same bytes, and the control shows the alert.
fn assert_unsuppressed(
    honest_claim: InvoiceEntry,
    misstated: InvoiceEntry,
    proof: &VerifiedEvidence,
    factors: &[FactorInput],
    pred: impl Fn(&AlertContent) -> bool,
) {
    let control = eval_one(honest_claim, proof, factors);
    assert!(
        has(&control, 1, &pred),
        "control: {:?}",
        alerts_of(&control, 1)
    );
    let out = eval_one(misstated, proof, factors);
    assert!(
        has(&out, 1, &pred),
        "the misstated claim suppressed the alert: {:?}",
        alerts_of(&out, 1)
    );
    assert_eq!(bytes(&out), bytes(&control));
}

fn book(outstanding: i128) -> Vec<FactorInput> {
    vec![factor(1, vec![purchase(1, 1, 1000, outstanding)])]
}

fn book_with_receipt(outstanding: i128, day: u8, amount: i128) -> Vec<FactorInput> {
    vec![factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, outstanding),
            vec![receipt(date(2026, 3, day), amount)],
        )],
    )]
}

// ---- I8: approved amount, paid amount, credits ------------------------------------------------------------

#[test]
fn fr_rec_03_i8_an_inflated_approved_amount_cannot_suppress_over_advance() {
    let proof = approved_status(1000);
    assert_unsuppressed(
        claim(Some(1000), InvoiceStatus::Approved, 0, None),
        claim(Some(10_000), InvoiceStatus::Approved, 0, None),
        &proof,
        &book(2000),
        over,
    );
}

#[test]
fn fr_rec_03_i8_an_understated_paid_amount_cannot_suppress_over_advance() {
    // proven: 600 of 1000 paid on 2026-03-02, so 400 is open; 500 advanced. Claiming nothing paid opens 1000.
    let d = date(2026, 3, 2);
    let proof = proven(
        1,
        Some(1000),
        Some((InvoiceStatus::PartiallyPaid, Some(600), Some(d))),
    );
    let factors = book_with_receipt(500, 3, 600);
    assert_unsuppressed(
        claim(Some(1000), InvoiceStatus::PartiallyPaid, 600, Some(d)),
        claim(Some(1000), InvoiceStatus::PartiallyPaid, 0, Some(d)),
        &proof,
        &factors,
        over,
    );
}

#[test]
fn fr_rec_03_i8_an_approved_amount_no_proof_states_is_not_taken_from_the_claim() {
    // the proof discloses no approved amount: the entry's 10 000 is unproven, so the invoice has nothing approved
    let proof = proven(1, None, Some((InvoiceStatus::Approved, Some(0), None)));
    assert_unsuppressed(
        claim(None, InvoiceStatus::Approved, 0, None),
        claim(Some(10_000), InvoiceStatus::Approved, 0, None),
        &proof,
        &book(2000),
        over,
    );
}

#[test]
fn fr_rec_03_i8_a_claimed_credit_is_accepted_because_no_source_proves_credits_and_it_only_lowers_the_open_amount(
) {
    // D-s4-l4enclavefacts-2: credits are unprovable today; a claim that works against the supplier is accepted.
    // Approved 1000 proven, 600 credited claimed: 400 open against 500 advanced.
    let proof = approved_status(1000);
    let mut credited = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    credited.credited = usd(600);
    let out = eval_one(credited, &proof, &book(500));
    assert!(has(&out, 1, over), "{:?}", alerts_of(&out, 1));
}

// ---- I8: customer and key ----------------------------------------------------------------------------------

#[test]
fn fr_rec_03_i8_an_invoice_filed_under_another_customer_is_attributed_to_the_customer_its_proof_names(
) {
    // The proof is customer 1's; the supplier files the entry in customer 2's section. The alert still names
    // customer 1's pseudonym, exactly as for the correctly filed entry.
    let proof = approved_status(1000);
    let entry = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    let control = eval_sections(
        vec![section(1, 0, 0, vec![entry.clone()])],
        vec![(b"P", proof)],
        1,
        &book(2000),
    );
    let misfiled = eval_sections(
        vec![section(2, 0, 0, vec![entry])],
        vec![(b"P", proof)],
        1,
        &book(2000),
    );
    let pick = |out: &[RunOutput]| -> Vec<AlertContent> {
        alerts_of(out, 1)
            .iter()
            .filter(|a| over(a))
            .cloned()
            .collect()
    };
    assert_eq!(pick(&control).len(), 1);
    assert_eq!(pick(&misfiled), pick(&control));
    assert!(matches!(
        &pick(&misfiled)[0],
        AlertContent::OverAdvance { customer: c, .. } if *c == pseudo(1)
    ));
}

#[test]
fn fr_rec_03_i8_an_entry_whose_proof_is_for_another_invoice_key_does_not_count_its_claimed_values()
{
    // Entry A claims key 1 and 10 000 approved but carries the genuine proof of invoice 2 (approved 1000);
    // entry B is invoice 2 itself. A must neither add its claim to the approved amount nor count the proven 1000
    // a second time. Purchases are on invoice 2.
    let proof2 = proven(
        2,
        Some(1000),
        Some((InvoiceStatus::Approved, Some(0), None)),
    );
    let mut b = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    b.invoice_key = ikey(2);
    let a = claim(Some(10_000), InvoiceStatus::Approved, 0, None);
    let factors = vec![factor(1, vec![purchase(1, 2, 1000, 2000)])];
    let control = eval_sections(
        vec![section(1, 0, 0, vec![b.clone()])],
        vec![(b"P", proof2)],
        2,
        &factors,
    );
    assert!(has(&control, 1, over));
    let out = eval_sections(
        vec![section(1, 0, 0, vec![a, b])],
        vec![(b"P", proof2)],
        2,
        &factors,
    );
    let pick = |o: &[RunOutput]| -> Vec<AlertContent> {
        alerts_of(o, 1)
            .iter()
            .filter(|x| over(x))
            .cloned()
            .collect()
    };
    assert_eq!(pick(&out), pick(&control));
}

// ---- which proofs count --------------------------------------------------------------------------------------

#[test]
fn fr_rec_03_the_newest_verified_item_decides_by_its_verified_capture_time_in_any_order() {
    // Two genuine proofs of one invoice: approved 5000 captured earlier, approved 1000 captured later. The
    // supplier claims the old proof was captured last and lists the stale one last. 2000 advanced.
    let old = proven(
        1,
        Some(5000),
        Some((InvoiceStatus::Approved, Some(0), None)),
    );
    let mut new = approved_status(1000);
    new.captured_at = at(1000);
    for order in [[b"OLD", b"NEW"], [b"NEW", b"OLD"]] {
        let mut entry = claim(Some(1000), InvoiceStatus::Approved, 0, None);
        let mut items: Vec<EvidenceItem> = Vec::new();
        for proof in order {
            let mut item = evidence(proof, true);
            if proof == b"OLD" {
                item.captured_at = at(9_999_999);
            }
            items.push(item);
        }
        entry.evidence = items;
        let out = eval_sections(
            vec![section(1, 0, 0, vec![entry])],
            vec![(b"OLD", old), (b"NEW", new)],
            1,
            &book(2000),
        );
        assert!(has(&out, 1, over), "{order:?}: {:?}", alerts_of(&out, 1));
    }
}

#[test]
fn fr_rec_03_fr_src_02_an_item_below_the_minimum_grade_states_no_fact() {
    // Grade A proof: approved 1000. A newer grade C proof states approved 100 000: below the minimum, it proves
    // nothing for the checks even though it verifies.
    let a = approved_status(1000);
    let mut c = approved_status(100_000);
    c.grade = EvidenceGrade::C;
    c.captured_at = at(1000);
    let mut entry = claim(Some(100_000), InvoiceStatus::Approved, 0, None);
    entry.evidence = vec![evidence(b"A1", true), evidence(b"C1", true)];
    let out = eval_sections(
        vec![section(1, 0, 0, vec![entry])],
        vec![(b"A1", a), (b"C1", c)],
        1,
        &book(2000),
    );
    assert!(has(&out, 1, over), "{:?}", alerts_of(&out, 1));
}

// ---- I9: paid date, paid amount, status ------------------------------------------------------------------------

fn paid_proof(paid: i128, day: u8) -> VerifiedEvidence {
    proven(
        1,
        Some(1000),
        Some((InvoiceStatus::Paid, Some(paid), Some(date(2026, 3, day)))),
    )
}

#[test]
fn fr_rec_03_i9_a_late_paid_date_cannot_suppress_remittance_break() {
    // Proven paid 2026-03-02; the window ends 2026-03-09, inside the period. Claiming the 30th pushes the window
    // past the period end, where no break is evaluated.
    let proof = paid_proof(1000, 2);
    assert_unsuppressed(
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 2)),
        ),
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 30)),
        ),
        &proof,
        &book(1000),
        remit,
    );
}

#[test]
fn fr_rec_03_i9_an_understated_paid_amount_cannot_suppress_remittance_break() {
    // Proven paid 1000 of 1000; the factor received 500. Claiming 100 paid makes 500 received enough.
    let proof = paid_proof(1000, 2);
    assert_unsuppressed(
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 2)),
        ),
        claim(Some(1000), InvoiceStatus::Paid, 100, Some(date(2026, 3, 2))),
        &proof,
        &book_with_receipt(1000, 3, 500),
        remit,
    );
}

#[test]
fn fr_rec_03_i9_a_status_that_hides_payment_cannot_suppress_remittance_break() {
    let proof = paid_proof(1000, 2);
    assert_unsuppressed(
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 2)),
        ),
        claim(Some(1000), InvoiceStatus::Approved, 0, None),
        &proof,
        &book(1000),
        remit,
    );
}

#[test]
fn fr_rec_03_i9_a_paid_date_no_proof_states_is_not_taken_from_the_claim() {
    // The proof says Paid but discloses no date (the portal mapping has none): the payment state stays Unknown
    // and the claimed date opens no window (FR-REC-07: Unknown, never a break).
    let proof = proven(1, Some(1000), Some((InvoiceStatus::Paid, Some(1000), None)));
    let honest_claim = claim(Some(1000), InvoiceStatus::Paid, 1000, None);
    let misstated = claim(
        Some(1000),
        InvoiceStatus::Paid,
        1000,
        Some(date(2026, 3, 2)),
    );
    let control = eval_one(honest_claim, &proof, &book(1000));
    let out = eval_one(misstated, &proof, &book(1000));
    assert!(has(&control, 1, unknown));
    assert!(has(&out, 1, unknown), "{:?}", alerts_of(&out, 1));
    assert!(!has(&out, 1, remit));
    assert_eq!(bytes(&out), bytes(&control));
}

// ---- FR-REC-08 and FR-REC-07: early repayment, payment reporting ---------------------------------------------------

#[test]
fn fr_rec_03_fr_rec_08_a_claimed_payment_cannot_suppress_the_early_repayment_flag() {
    // Proven: approved, not paid. The factor already received 5. Claiming Paid in full turns the state to Paid.
    let proof = approved_status(1000);
    assert_unsuppressed(
        claim(Some(1000), InvoiceStatus::Approved, 0, None),
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 2)),
        ),
        &proof,
        &book_with_receipt(1000, 3, 5),
        early,
    );
}

#[test]
fn fr_rec_03_fr_rec_08_a_claimed_not_reported_flag_cannot_suppress_the_early_repayment_flag() {
    // The source reports payment (proven); the item's own paid_status_reported=false would turn NotPaid into Unknown.
    let proof = approved_status(1000);
    let honest_claim = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    let mut misstated = honest_claim.clone();
    misstated.evidence = vec![evidence(b"P", false)];
    assert_unsuppressed(
        honest_claim,
        misstated,
        &proof,
        &book_with_receipt(1000, 3, 5),
        early,
    );
}

#[test]
fn fr_rec_03_fr_rec_07_a_claimed_reported_flag_does_not_turn_unknown_into_not_paid() {
    // The source does not reliably report payment (proven): Approved gives Unknown, even though the item claims
    // paid_status_reported=true, so a factor receipt is no early-repayment flag.
    let mut proof = approved_status(1000);
    proof.paid_status_reported = false;
    let mut honest_claim = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    honest_claim.evidence = vec![evidence(b"P", false)];
    let misstated = claim(Some(1000), InvoiceStatus::Approved, 0, None);
    let factors = book_with_receipt(1000, 3, 5);
    let control = eval_one(honest_claim, &proof, &factors);
    let out = eval_one(misstated, &proof, &factors);
    assert!(has(&control, 1, unknown));
    assert!(!has(&control, 1, early));
    assert!(has(&out, 1, unknown), "{:?}", alerts_of(&out, 1));
    assert!(!has(&out, 1, early));
    assert_eq!(bytes(&out), bytes(&control));
}

#[test]
fn fr_rec_03_fr_rec_07_a_status_no_proof_states_is_unknown_whatever_the_claim() {
    // No status is proven. Claiming Paid with a date would give a break; claiming Approved would give an early
    // repayment flag. Both claims leave the state Unknown.
    let proof = proven(1, Some(1000), None);
    let factors = book_with_receipt(1000, 3, 5);
    let honest_claim = claim(Some(1000), InvoiceStatus::Unknown, 0, None);
    let control = eval_one(honest_claim, &proof, &factors);
    assert!(has(&control, 1, unknown));
    for misstated in [
        claim(
            Some(1000),
            InvoiceStatus::Paid,
            1000,
            Some(date(2026, 3, 2)),
        ),
        claim(Some(1000), InvoiceStatus::Approved, 0, None),
    ] {
        let out = eval_one(misstated, &proof, &factors);
        assert!(has(&out, 1, unknown), "{:?}", alerts_of(&out, 1));
        assert!(!has(&out, 1, remit) && !has(&out, 1, early));
        assert_eq!(bytes(&out), bytes(&control));
    }
}

// ---- the seam itself -----------------------------------------------------------------------------------------------

#[test]
fn fr_rec_03_honest_inputs_are_unchanged_by_the_proven_facts_seam() {
    // `run_ok` mirrors every entry into the verifier (common::honest); the same scenario with explicit proofs
    // gives the same bytes.
    let d = date(2026, 3, 2);
    let entry = claim(Some(1000), InvoiceStatus::Paid, 1000, Some(d));
    // The mirrored entry carries a proof `A`, which common::honest mirrors; the explicit one carries `P`.
    let mut mirrored_entry = entry.clone();
    mirrored_entry.evidence = vec![evidence(b"A", true)];
    let s = supplier(vec![section(1, 0, 0, vec![mirrored_entry])]);
    let factors = book_with_receipt(1000, 3, 500);
    let mirrored = run_ok(1, &s, &factors);
    let explicit = eval_one(entry, &paid_proof(1000, 2), &factors);
    assert_eq!(bytes(&mirrored), bytes(&explicit));
}
