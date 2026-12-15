//! FR-REC-01 (D-10, D-41; `docs/wire/sealed-input.md`): sealed inputs are opened inside the engine with `info =
//! SEALED_INPUT_INFO` and `aad = run || from || kind byte`; the plaintext must be the canonical JSON of the
//! declared kind and name the same run and participant as the envelope; one submission per participant.

use crate::common::*;
use factorcheck_domain::shared::SEALED_INPUT_INFO;
use factorcheck_enclave::{EnclaveError, InputKind};

#[test]
fn fr_rec_01_inputs_are_opened_with_the_sealed_input_info_and_run_sender_kind_aad() {
    let mut w = world();
    let s = scenario(&w.rig);
    submit_scenario(&mut w, &s);
    let calls = w.opener.calls.borrow();
    assert_eq!(calls.len(), 3, "one open per submitted input: {calls:?}");
    for (info, _) in calls.iter() {
        assert_eq!(info.as_slice(), SEALED_INPUT_INFO.as_bytes());
    }
    let aads: Vec<&Vec<u8>> = calls.iter().map(|(_, a)| a).collect();
    assert!(aads.contains(&&input_aad(
        &run_id(),
        &who(SUPPLIER),
        InputKind::SupplierFacts
    )));
    assert!(aads.contains(&&input_aad(&run_id(), &who(1), InputKind::FactorBook)));
    assert!(aads.contains(&&input_aad(&run_id(), &who(2), InputKind::FactorBook)));
}

#[test]
fn fr_rec_01_an_input_sealed_for_another_sender_cannot_be_opened() {
    let mut w = world();
    let s = scenario(&w.rig);
    // sealed with participant 1's AAD, submitted as participant 2
    let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&s.factor1));
    let result = w.engine.submit(
        run_id(),
        who(2),
        reply_key(2),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::Decrypt));
}

#[test]
fn fr_rec_01_an_input_sealed_for_another_run_cannot_be_opened() {
    let mut w = world();
    let s = scenario(&w.rig);
    let other = factorcheck_domain::shared::RunId::from_bytes([9; 16]);
    let aad = input_aad(&other, &who(1), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&s.factor1));
    let result = w.engine.submit(
        run_id(),
        who(1),
        reply_key(1),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::Decrypt));
}

#[test]
fn fr_rec_01_the_declared_kind_is_bound_into_the_aad() {
    let mut w = world();
    let s = scenario(&w.rig);
    let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&s.factor1));
    let result = w.engine.submit(
        run_id(),
        who(1),
        reply_key(1),
        InputKind::SupplierFacts,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::Decrypt));
}

#[test]
fn fr_rec_01_a_foreign_enc_cannot_be_opened() {
    let mut w = world();
    let s = scenario(&w.rig);
    let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
    let (_, ciphertext) = seal_input(&aad, &canonical_bytes(&s.factor1));
    let result = w.engine.submit(
        run_id(),
        who(1),
        reply_key(1),
        InputKind::FactorBook,
        &[0u8; 32],
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::Decrypt));
}

#[test]
fn fr_rec_01_a_plaintext_naming_another_run_is_an_input_mismatch() {
    let mut w = world();
    let s = scenario(&w.rig);
    let mut f = s.factor1.clone();
    f.run_id = factorcheck_domain::shared::RunId::from_bytes([9; 16]);
    let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&f));
    let result = w.engine.submit(
        run_id(),
        who(1),
        reply_key(1),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::InputMismatch));
}

#[test]
fn fr_rec_01_a_plaintext_naming_another_participant_is_an_input_mismatch() {
    let mut w = world();
    let s = scenario(&w.rig);
    // factor 1's book submitted under participant 2's envelope: a factor may not send another's data (NFR-05)
    let aad = input_aad(&run_id(), &who(2), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&s.factor1));
    let result = w.engine.submit(
        run_id(),
        who(2),
        reply_key(2),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::InputMismatch));
}

#[test]
fn fr_rec_01_malformed_plaintext_is_rejected() {
    let mut w = world();
    for junk in [&b"not json"[..], b"{}", b"[]", b"{\"run_id\":1}"] {
        let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
        let (enc, ciphertext) = seal_input(&aad, junk);
        let result = w.engine.submit(
            run_id(),
            who(1),
            reply_key(1),
            InputKind::FactorBook,
            &enc,
            &ciphertext,
        );
        assert_eq!(result, Err(EnclaveError::MalformedInput), "{junk:?}");
    }
}

#[test]
fn fr_rec_01_a_supplier_book_declared_as_a_factor_book_is_malformed() {
    let mut w = world();
    let s = scenario(&w.rig);
    let aad = input_aad(&run_id(), &who(SUPPLIER), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(&s.supplier));
    let result = w.engine.submit(
        run_id(),
        who(SUPPLIER),
        reply_key(SUPPLIER),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    );
    assert_eq!(result, Err(EnclaveError::MalformedInput));
}

#[test]
fn fr_rec_01_a_second_submission_from_the_same_participant_is_rejected() {
    let mut w = world();
    let s = scenario(&w.rig);
    submit_factor(&mut w, &s.factor1).expect("first");
    assert_eq!(
        submit_factor(&mut w, &s.factor1),
        Err(EnclaveError::AlreadySubmitted)
    );
    submit_supplier(&mut w, &s.supplier).expect("first supplier");
    assert_eq!(
        submit_supplier(&mut w, &s.supplier),
        Err(EnclaveError::AlreadySubmitted)
    );
}

#[test]
fn fr_rec_01_a_rejected_input_does_not_consume_the_participants_slot() {
    let mut w = world();
    let s = scenario(&w.rig);
    let aad = input_aad(&run_id(), &who(1), InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, b"garbage");
    assert!(w
        .engine
        .submit(
            run_id(),
            who(1),
            reply_key(1),
            InputKind::FactorBook,
            &enc,
            &ciphertext
        )
        .is_err());
    submit_factor(&mut w, &s.factor1).expect("the good input still goes in");
}

#[test]
fn fr_rec_01_compute_needs_the_supplier_input() {
    let mut w = world();
    let s = scenario(&w.rig);
    submit_factor(&mut w, &s.factor1).expect("factor");
    declare(&mut w, 2);
    assert_eq!(
        w.engine.compute(run_id()),
        Err(EnclaveError::MissingSupplierInput)
    );
}

#[test]
fn fr_rec_01_compute_of_an_unknown_run_fails() {
    let mut w = world();
    declare(&mut w, 2);
    assert!(w
        .engine
        .compute(factorcheck_domain::shared::RunId::from_bytes([5; 16]))
        .is_err());
}
