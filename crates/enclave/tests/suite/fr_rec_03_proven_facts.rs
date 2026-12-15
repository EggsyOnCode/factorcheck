//! FR-REC-03, I8, I9, FR-REC-08 through the engine (D-s4-l4enclavefacts-1, -2): the engine evaluates the facts its
//! own verifier proved, not the values in the supplier's sealed `InvoiceEntry`. A supplier whose proofs are genuine
//! but whose entry misstates the approved amount, the paid amount or date, or the status, gets exactly the output
//! of the honest entry: the over-advance, the remittance break and the early-repayment flag are not suppressed.
//! The test verifier (`common::proof`, `common::proof_paid`) proves an unpaid Approved invoice, or one paid in full
//! on a given March day, for the customer and key named in the proof.

use crate::common::*;
use factorcheck_domain::reconciliation::ReceiptEntry;
use factorcheck_domain::shared::InvoiceStatus;

/// The sealed plaintext of factor 1 and of the supplier after a full run of `s`.
fn outputs(s: &Scenario) -> (String, String) {
    let rig = ProxyRig::new(1000);
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, s);
    declare(&mut w, invoice_count(s));
    let computed = w.engine.compute(run_id()).expect("compute");
    let calls = w.sealer.calls.borrow();
    let text = |n: u8| -> String {
        let recipient = computed
            .outputs
            .iter()
            .find(|o| o.recipient == who(n))
            .expect("output")
            .recipient;
        let call = calls
            .iter()
            .find(|c| c.aad == output_aad(&run_id(), &recipient))
            .expect("seal call");
        String::from_utf8(call.plaintext.clone()).expect("utf-8")
    };
    (text(1), text(SUPPLIER))
}

/// The standard scenario with invoice 1 backed by `proof_bytes` and claimed as `edit` says; `receipt` is a 5 unit
/// receipt on 2026-03-03 on factor 1's purchase.
fn scenario_of(
    proof_bytes: Vec<u8>,
    receipt: bool,
    edit: impl Fn(&mut factorcheck_domain::reconciliation::InvoiceEntry),
) -> Scenario {
    let rig = ProxyRig::new(1000);
    let mut s = scenario(&rig);
    let inv = &mut s.supplier.customers[0].invoices[0];
    inv.evidence = vec![evidence(&proof_bytes, true)];
    edit(inv);
    if receipt {
        s.factor1.purchases[0].receipts = vec![ReceiptEntry {
            date: date(3),
            amount: usd(5),
        }];
    }
    s
}

fn assert_same_output(honest: &Scenario, misstated: &Scenario, needle: &str) {
    let (h_factor, h_supplier) = outputs(honest);
    assert!(
        h_factor.contains(needle),
        "control: factor 1 sees {needle}: {h_factor}"
    );
    let (m_factor, m_supplier) = outputs(misstated);
    assert!(
        m_factor.contains(needle),
        "the misstated entry suppressed {needle}: {m_factor}"
    );
    assert_eq!(m_factor, h_factor);
    assert_eq!(m_supplier, h_supplier);
}

#[test]
fn fr_rec_03_i8_enclave_an_inflated_approved_claim_cannot_suppress_over_advance() {
    // proof: invoice 1 approved 1000; factor 1 holds 1500 outstanding. The supplier claims 10 000.
    let p = proof(b'A', 1, 1, 1000);
    let honest = scenario_of(p.clone(), false, |_| {});
    let misstated = scenario_of(p, false, |inv| inv.approved = Some(usd(10_000)));
    assert_same_output(&honest, &misstated, "\"kind\":\"over_advance_detected\"");
}

#[test]
fn fr_rec_03_i8_enclave_an_understated_paid_claim_cannot_suppress_over_advance() {
    // proof: paid in full on the 2nd, so nothing is open; the supplier claims nothing paid (1000 open).
    let p = proof_paid(b'A', 1, 1, 1000, 2);
    let honest = scenario_of(p.clone(), false, |inv| {
        inv.status = InvoiceStatus::Paid;
        inv.paid = usd(1000);
        inv.paid_date = Some(date(2));
    });
    let misstated = scenario_of(p, false, |inv| {
        inv.status = InvoiceStatus::Approved;
        inv.paid = usd(0);
        inv.paid_date = None;
    });
    assert_same_output(&honest, &misstated, "\"kind\":\"over_advance_detected\"");
}

#[test]
fn fr_rec_03_i9_enclave_a_late_paid_date_claim_cannot_suppress_remittance_break() {
    // proof: paid in full on 2026-03-02, no receipt at factor 1. The claim moves the date to the 30th, whose
    // window ends after the period.
    let p = proof_paid(b'A', 1, 1, 1000, 2);
    let honest = scenario_of(p.clone(), false, |inv| {
        inv.status = InvoiceStatus::Paid;
        inv.paid = usd(1000);
        inv.paid_date = Some(date(2));
    });
    let misstated = scenario_of(p, false, |inv| {
        inv.status = InvoiceStatus::Paid;
        inv.paid = usd(1000);
        inv.paid_date = Some(date(30));
    });
    assert_same_output(
        &honest,
        &misstated,
        "\"kind\":\"remittance_break_detected\"",
    );
}

#[test]
fn fr_rec_03_i9_enclave_a_status_that_hides_payment_cannot_suppress_remittance_break() {
    let p = proof_paid(b'A', 1, 1, 1000, 2);
    let honest = scenario_of(p.clone(), false, |inv| {
        inv.status = InvoiceStatus::Paid;
        inv.paid = usd(1000);
        inv.paid_date = Some(date(2));
    });
    let misstated = scenario_of(p, false, |inv| {
        inv.status = InvoiceStatus::Approved;
        inv.paid = usd(0);
        inv.paid_date = None;
    });
    assert_same_output(
        &honest,
        &misstated,
        "\"kind\":\"remittance_break_detected\"",
    );
}

#[test]
fn fr_rec_03_fr_rec_08_enclave_a_claimed_payment_cannot_suppress_the_early_repayment_flag() {
    // proof: approved, unpaid, source reports payment. Factor 1 already received 5. The claim says Paid in full.
    let p = proof(b'A', 1, 1, 1000);
    let honest = scenario_of(p.clone(), true, |_| {});
    let misstated = scenario_of(p, true, |inv| {
        inv.status = InvoiceStatus::Paid;
        inv.paid = usd(1000);
        inv.paid_date = Some(date(2));
    });
    assert_same_output(&honest, &misstated, "\"kind\":\"early_repayment_flag\"");
}

#[test]
fn fr_rec_03_fr_rec_08_enclave_a_claimed_not_reported_flag_cannot_suppress_the_early_repayment_flag(
) {
    let p = proof(b'A', 1, 1, 1000);
    let honest = scenario_of(p.clone(), true, |_| {});
    let mut misstated = scenario_of(p.clone(), true, |_| {});
    misstated.supplier.customers[0].invoices[0].evidence = vec![evidence(&p, false)];
    assert_same_output(&honest, &misstated, "\"kind\":\"early_repayment_flag\"");
}

#[test]
fn fr_rec_03_enclave_an_entry_whose_proof_names_another_customer_is_attributed_to_the_proven_customer(
) {
    // proof: invoice 1 of customer 2 (approved 1000). The supplier files the entry in customer 1's section. The
    // over-advance factor 1 receives names the same customer as when the entry is filed under customer 2.
    let p = proof(b'A', 2, 1, 1000);
    let rig = ProxyRig::new(1000);
    let mut honest = scenario(&rig);
    honest.supplier.customers = vec![
        section(
            2,
            vec![{
                let mut i = invoice(1, 1000);
                i.evidence = vec![evidence(&p, true)];
                i
            }],
        ),
        section(1, vec![]),
    ];
    let mut misfiled = scenario(&rig);
    misfiled.supplier.customers = vec![
        section(
            1,
            vec![{
                let mut i = invoice(1, 1000);
                i.evidence = vec![evidence(&p, true)];
                i
            }],
        ),
        section(2, vec![]),
    ];
    let (h_factor, _) = outputs(&honest);
    let (m_factor, _) = outputs(&misfiled);
    let over_customer = |text: &str| -> String {
        let value: serde_json::Value = serde_json::from_str(text).expect("run output json");
        let alert = value["alerts"]
            .as_array()
            .expect("alerts")
            .iter()
            .find(|a| a["kind"] == "over_advance_detected")
            .expect("over advance present")
            .clone();
        alert["customer"].as_str().expect("customer").to_string()
    };
    assert_eq!(over_customer(&m_factor), over_customer(&h_factor));
}
