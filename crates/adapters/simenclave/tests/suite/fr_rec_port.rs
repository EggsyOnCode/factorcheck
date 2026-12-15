//! The `ReconciliationEnclave` port over the simulated engine: DTO mapping, error mapping and ordering.

use crate::common::*;
use factorcheck_domain::shared::{HexBytes, HpkePublicKey, RunId};
use factorcheck_enclave::InputKind;
use factorcheck_ports::{
    AttestationKind, PortError, ReconciliationEnclave, SealedInput, SealedInputKind,
};
use factorcheck_simenclave::SimEnclave;

type Sim = SimEnclave<TestOnlyIdentitySealer, TestOnlyOpener, TestVerifier, ProxyRig, DetRng>;

fn sim(simulated: bool) -> (Sim, Scenario) {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    (SimEnclave::new(engine_with(simulated, 1, rig)), s)
}

fn sealed_input(run: RunId, from: u8, kind: InputKind, plaintext: &[u8]) -> SealedInput {
    let who_from = who(from);
    let aad = input_aad(&run, &who_from, kind);
    let (enc, ciphertext) = seal_input(&aad, plaintext);
    SealedInput {
        run_id: run,
        from: who_from,
        reply_key: HpkePublicKey::from_bytes(reply_key(from)),
        kind: match kind {
            InputKind::FactorBook => SealedInputKind::FactorBook,
            InputKind::SupplierFacts => SealedInputKind::SupplierFacts,
        },
        enc: HexBytes::new(enc),
        ciphertext: HexBytes::new(ciphertext),
    }
}

fn submit_all(enclave: &Sim, s: &Scenario) {
    enclave
        .submit(
            run_id(),
            sealed_input(
                run_id(),
                SUPPLIER,
                InputKind::SupplierFacts,
                &canonical_bytes(&s.supplier),
            ),
        )
        .expect("supplier");
    enclave
        .submit(
            run_id(),
            sealed_input(
                run_id(),
                1,
                InputKind::FactorBook,
                &canonical_bytes(&s.factor1),
            ),
        )
        .expect("factor 1");
    enclave
        .submit(
            run_id(),
            sealed_input(
                run_id(),
                2,
                InputKind::FactorBook,
                &canonical_bytes(&s.factor2),
            ),
        )
        .expect("factor 2");
}

#[test]
fn fr_rec_09_the_port_attestation_is_the_simulated_document() {
    let (enclave, _) = sim(true);
    let doc = enclave.attestation().expect("attestation");
    assert_eq!(doc.kind, AttestationKind::Simulated);
    let value: serde_json::Value = serde_json::from_slice(doc.document.as_slice()).expect("json");
    assert_eq!(value["kind"], "simulated");
    assert_eq!(canonical(&value).as_bytes(), doc.document.as_slice());
}

#[test]
fn fr_rec_01_submit_accepts_a_well_formed_sealed_input() {
    let (enclave, s) = sim(true);
    submit_all(&enclave, &s);
}

#[test]
fn fr_rec_01_a_second_submission_from_one_participant_is_a_conflict() {
    let (enclave, s) = sim(true);
    let input = sealed_input(
        run_id(),
        1,
        InputKind::FactorBook,
        &canonical_bytes(&s.factor1),
    );
    enclave.submit(run_id(), input.clone()).expect("first");
    assert_eq!(enclave.submit(run_id(), input), Err(PortError::Conflict));
}

#[test]
fn fr_rec_01_an_input_that_does_not_open_is_an_integrity_error() {
    let (enclave, s) = sim(true);
    let mut input = sealed_input(
        run_id(),
        1,
        InputKind::FactorBook,
        &canonical_bytes(&s.factor1),
    );
    input.from = who(2);
    assert_eq!(enclave.submit(run_id(), input), Err(PortError::Integrity));
}

#[test]
fn fr_rec_01_an_input_for_another_run_than_the_call_is_an_invalid_argument() {
    let (enclave, s) = sim(true);
    let other = RunId::from_bytes([9; 16]);
    let input = sealed_input(
        other,
        1,
        InputKind::FactorBook,
        &canonical_bytes(&s.factor1),
    );
    assert_eq!(
        enclave.submit(run_id(), input),
        Err(PortError::InvalidArgument)
    );
}

#[test]
fn fr_rec_01_a_malformed_plaintext_is_an_invalid_argument() {
    let (enclave, _) = sim(true);
    let input = sealed_input(run_id(), 1, InputKind::FactorBook, b"not json");
    assert_eq!(
        enclave.submit(run_id(), input),
        Err(PortError::InvalidArgument)
    );
}

#[test]
fn fr_rec_04_the_port_run_intent_is_the_enclaves_signed_token() {
    let (enclave, _) = sim(true);
    let token = enclave
        .run_intent(run_id(), 5, expiry(), nonce(4))
        .expect("token");
    assert_eq!(token.run_id, run_id());
    assert_eq!(token.declared_invoices, 5);
    assert_eq!(token.expiry, expiry());
    assert_eq!(token.nonce, nonce(4));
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
fn fr_rec_06_compute_maps_every_recipient_to_a_signed_sealed_output() {
    let (enclave, s) = sim(true);
    submit_all(&enclave, &s);
    enclave
        .run_intent(run_id(), invoice_count(&s), expiry(), nonce(1))
        .expect("intent");
    let out = enclave.compute(run_id()).expect("compute");
    assert_eq!(out.run_id, run_id());
    assert!(out.simulated);
    let recipients: Vec<_> = out.outputs.iter().map(|o| o.recipient).collect();
    assert_eq!(
        recipients,
        vec![who(1), who(2), who(SUPPLIER)],
        "ascending by recipient"
    );
    for o in &out.outputs {
        assert_eq!(
            o.sealed.enc.as_slice(),
            reply_key(o.recipient.as_bytes()[0]).as_slice()
        );
        assert!(!o.sealed.ciphertext.as_slice().is_empty());
        assert_eq!(o.signature.as_bytes().len(), 64);
    }
}

#[test]
fn fr_rec_09_a_non_simulated_engine_reports_simulated_false_through_the_port() {
    let (enclave, s) = sim(false);
    submit_all(&enclave, &s);
    enclave
        .run_intent(run_id(), invoice_count(&s), expiry(), nonce(1))
        .expect("intent");
    assert!(!enclave.compute(run_id()).expect("compute").simulated);
}

#[test]
fn fr_rec_04_compute_without_a_run_intent_is_an_error() {
    let (enclave, s) = sim(true);
    submit_all(&enclave, &s);
    assert!(enclave.compute(run_id()).is_err());
}

#[test]
fn fr_rec_10_the_port_result_is_identical_for_identical_inputs() {
    let (a, s) = sim(true);
    let (b, _) = sim(true);
    for e in [&a, &b] {
        submit_all(e, &s);
        e.run_intent(run_id(), invoice_count(&s), expiry(), nonce(1))
            .expect("intent");
    }
    assert_eq!(
        a.compute(run_id()).expect("a"),
        b.compute(run_id()).expect("b")
    );
}

#[test]
fn fr_rec_06_a_missing_supplier_input_is_an_invalid_argument() {
    let (enclave, s) = sim(true);
    enclave
        .submit(
            run_id(),
            sealed_input(
                run_id(),
                1,
                InputKind::FactorBook,
                &canonical_bytes(&s.factor1),
            ),
        )
        .expect("factor");
    enclave
        .run_intent(run_id(), 2, expiry(), nonce(1))
        .expect("intent");
    assert_eq!(enclave.compute(run_id()), Err(PortError::InvalidArgument));
}
