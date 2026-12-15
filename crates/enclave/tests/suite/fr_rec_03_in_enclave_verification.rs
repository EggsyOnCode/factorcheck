//! FR-REC-03 (D-44): evidence is verified inside the engine through its own `EvidenceVerification`; the input has
//! no grade field, so a grade can only come from that verifier. Invoices whose evidence does not verify to the
//! minimum grade are ignored by the checks.

use crate::common::*;

fn alerts_for(w: &mut World, who_n: u8) -> usize {
    let computed = w.engine.compute(run_id()).expect("compute");
    let out = computed
        .outputs
        .iter()
        .find(|o| o.recipient == who(who_n))
        .expect("output");
    // the identity sealer keeps the plaintext readable: count alert objects by their `"kind"` members
    let text = String::from_utf8(out.ciphertext.clone()).expect("utf-8");
    text.matches("\"kind\":").count()
}

/// The alert kinds of one recipient's output, in order.
fn kinds_for(w: &mut World, who_n: u8) -> Vec<String> {
    let computed = w.engine.compute(run_id()).expect("compute");
    let out = computed
        .outputs
        .iter()
        .find(|o| o.recipient == who(who_n))
        .expect("output");
    let text = String::from_utf8(out.ciphertext.clone()).expect("utf-8");
    text.split("\"kind\":\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap_or("").to_string())
        .collect()
}

#[test]
fn fr_rec_03_every_evidence_proof_goes_through_the_engines_verifier() {
    let (mut w, _) = ready(true, 1);
    w.engine.compute(run_id()).expect("compute");
    let calls = w.verifier.calls.borrow();
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|c| c.starts_with(b"A:")), "{calls:?}");
    assert!(calls.len() >= 2, "both invoices carry a proof: {calls:?}");
}

#[test]
fn fr_rec_03_evidence_that_verifies_makes_the_over_advance_visible() {
    let (mut w, _) = ready(true, 1);
    assert_eq!(alerts_for(&mut w, 1), 1);
    assert_eq!(alerts_for(&mut w, 2), 0);
}

#[test]
fn fr_rec_03_when_the_verifier_rejects_every_proof_the_invoices_are_ignored() {
    let (mut w, _) = ready(true, 1);
    *w.verifier.reject_all.borrow_mut() = true;
    // red-fix (D-55): the purchases on the ignored invoices are reported as unmatched, nothing else is raised
    assert_eq!(kinds_for(&mut w, 1), vec!["unmatched_purchase"]);
    assert_eq!(kinds_for(&mut w, 2), vec!["unmatched_purchase"]);
}

#[test]
fn fr_rec_03_below_minimum_grade_evidence_is_ignored() {
    let rig = ProxyRig::new(1000);
    let mut s = scenario(&rig);
    for c in &mut s.supplier.customers {
        for inv in &mut c.invoices {
            let n = inv.invoice_key.as_bytes()[0];
            let approved = inv.approved.map_or(0, |m| m.minor());
            inv.evidence = vec![evidence(&proof(b'C', n, n, approved), true)];
        }
        c.closing_receivable = usd(0);
    }
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, &s);
    declare(&mut w, 2);
    // red-fix (D-55): the purchase on the below-grade invoice is reported as unmatched, nothing else is raised
    assert_eq!(kinds_for(&mut w, 1), vec!["unmatched_purchase"]);
}
