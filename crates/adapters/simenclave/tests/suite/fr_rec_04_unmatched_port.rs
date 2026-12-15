//! D-55 and D-s4-l4unmatched-1 through the `ReconciliationEnclave` port (FR-REC-04, FR-REC-06, FR-ALR-02, I7):
//! the sealed outputs carry the unmatched alerts to the owning factor and the one notice to the supplier, and
//! the intent token the port returns declares the number of distinct invoice keys of the supplier's input.

use crate::common::*;
use factorcheck_domain::shared::{HexBytes, HpkePublicKey, KeyEpoch, Tag};
use factorcheck_enclave::InputKind;
use factorcheck_ports::{
    PortError, ReconciliationEnclave, SealedInput, SealedInputKind, SignedRunOutput,
};
use factorcheck_simenclave::SimEnclave;
use sha2::{Digest, Sha256};

type Sim = SimEnclave<TestOnlyIdentitySealer, TestOnlyOpener, TestVerifier, ProxyRig, DetRng>;

fn sealed(from: u8, kind: InputKind, plaintext: &[u8]) -> SealedInput {
    let aad = input_aad(&run_id(), &who(from), kind);
    let (enc, ciphertext) = seal_input(&aad, plaintext);
    SealedInput {
        run_id: run_id(),
        from: who(from),
        reply_key: HpkePublicKey::from_bytes(reply_key(from)),
        kind: match kind {
            InputKind::FactorBook => SealedInputKind::FactorBook,
            InputKind::SupplierFacts => SealedInputKind::SupplierFacts,
        },
        enc: HexBytes::new(enc),
        ciphertext: HexBytes::new(ciphertext),
    }
}

fn submit_all(e: &Sim, s: &Scenario) {
    let supplier = sealed(
        SUPPLIER,
        InputKind::SupplierFacts,
        &canonical_bytes(&s.supplier),
    );
    e.submit(run_id(), supplier).expect("supplier");
    for (n, f) in [(1u8, &s.factor1), (2, &s.factor2)] {
        e.submit(
            run_id(),
            sealed(n, InputKind::FactorBook, &canonical_bytes(f)),
        )
        .expect("factor");
    }
}

fn plaintext(out: &SignedRunOutput, n: u8) -> String {
    let o = out
        .outputs
        .iter()
        .find(|o| o.recipient == who(n))
        .expect("output");
    let text = String::from_utf8(o.sealed.ciphertext.as_slice().to_vec()).expect("utf-8");
    let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
    assert_eq!(o.digest.as_bytes(), &digest, "digest is over the plaintext");
    text
}

fn run_port(mutate: impl Fn(&mut Scenario, &ProxyRig)) -> (Sim, Scenario, SignedRunOutput) {
    let rig = ProxyRig::new(1000);
    let mut s = scenario(&rig);
    mutate(&mut s, &rig);
    let e = SimEnclave::new(engine_with(true, 1, rig));
    submit_all(&e, &s);
    e.run_intent(run_id(), invoice_count(&s), expiry(), nonce(1))
        .expect("intent");
    let out = e.compute(run_id()).expect("compute");
    (e, s, out)
}

#[test]
fn fr_rec_04_the_port_output_reports_an_omitted_invoice_to_its_factor_and_notices_the_supplier() {
    let (_, _, out) = run_port(|s, _| s.supplier.customers.truncate(1));
    let f2 = plaintext(&out, 2);
    assert!(
        f2.contains(&format!(
            "\"alerts\":[{{\"kind\":\"unmatched_purchase\",\"purchase_ids\":[\"{}\"]}}]",
            "42".repeat(16)
        )),
        "{f2}"
    );
    let f1 = plaintext(&out, 1);
    assert!(!f1.contains("unmatched_purchase"), "{f1}");
    let supplier = plaintext(&out, SUPPLIER);
    assert!(
        supplier.contains("{\"kind\":\"unmatched_purchase\",\"variant\":\"supplier\"}"),
        "{supplier}"
    );
    assert!(!supplier.contains(&"42".repeat(16)));
}

#[test]
fn fr_rec_04_the_port_reports_wrong_tags_and_tags_of_another_epoch() {
    for tag in [
        Tag::new([0x99; 32], KeyEpoch::new(1)),
        Tag::new([0x99; 32], KeyEpoch::new(2)),
    ] {
        let (_, _, out) = run_port(|s, _| s.factor2.purchases[0].tag = tag);
        assert!(plaintext(&out, 2).contains("\"kind\":\"unmatched_purchase\""));
        assert!(!plaintext(&out, 1).contains("unmatched_purchase"));
        assert!(plaintext(&out, SUPPLIER).contains("\"variant\":\"supplier\""));
    }
}

#[test]
fn fr_rec_04_the_port_reports_a_purchase_whose_proof_is_unusable() {
    let (_, _, out) = run_port(|s, _| {
        s.supplier.customers[1].invoices[0].evidence = vec![evidence(b"junk", true)];
        s.supplier.customers[1].closing_receivable = usd(0);
    });
    assert!(plaintext(&out, 2).contains("\"kind\":\"unmatched_purchase\""));
}

#[test]
fn fr_rec_04_the_port_intent_token_declares_the_distinct_invoice_keys_of_the_supplier_input() {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let e: Sim = SimEnclave::new(engine_with(true, 1, rig));
    submit_all(&e, &s);
    let token = e
        .run_intent(run_id(), 50, expiry(), nonce(2))
        .expect("intent");
    assert_eq!(
        token.declared_invoices, 2,
        "the host's 50 is an upper bound only"
    );
    let engine_intent = factorcheck_enclave::RunIntent {
        run_id: token.run_id,
        declared_invoices: token.declared_invoices,
        expiry: token.expiry,
        nonce: token.nonce,
        enclave_key: *token.enclave_key.as_bytes(),
        signature: *token.signature.as_bytes(),
    };
    assert!(intent_signature_valid(&engine_intent));
}

#[test]
fn fr_rec_04_the_port_refuses_a_host_number_below_the_count() {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let e: Sim = SimEnclave::new(engine_with(true, 1, rig));
    submit_all(&e, &s);
    e.run_intent(run_id(), 1, expiry(), nonce(1))
        .expect("intent");
    assert_eq!(e.compute(run_id()), Err(PortError::InvalidArgument));
}
