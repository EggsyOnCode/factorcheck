//! FR-REC-04 (D-10, D-27, D-43): the enclave derives the tag of every supplier invoice key through the
//! operators, verifies each DLEQ proof itself and combines shares with `crates/voprf-threshold`; its run intent
//! is signed with its own key, bound to the run, and declares the per-run quota.

use crate::common::*;
use factorcheck_domain::shared::ENCLAVE_INTENT_SIGNATURE_DOMAIN;
use factorcheck_enclave::{EnclaveError, ProxyError};
use std::collections::BTreeSet;

fn digests(w: &mut World) -> Vec<[u8; 32]> {
    w.engine
        .compute(run_id())
        .expect("compute")
        .outputs
        .iter()
        .map(|o| *o.digest.as_bytes())
        .collect()
}

#[test]
fn fr_rec_04_tags_derived_through_the_operators_join_the_factor_books() {
    // the factor books carry tags the whole key gives; the over-advance only shows if the enclave derived
    // the same tags from the 2-of-3 shares
    let (mut w, s) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let expected = expected_outputs(&w, &s, true);
    let got: Vec<_> = computed
        .outputs
        .iter()
        .map(|o| *o.digest.as_bytes())
        .collect();
    let want: Vec<_> = expected.iter().map(|o| *o.digest().as_bytes()).collect();
    assert_eq!(got, want);
    assert!(
        !expected[0].alerts.is_empty(),
        "scenario sanity: factor 1 is over-advanced"
    );
}

#[test]
fn fr_rec_04_the_run_intent_is_signed_by_the_enclave_key_and_bound_to_the_run() {
    let mut w = world();
    let token = w
        .engine
        .run_intent(run_id(), 7, expiry(), nonce(3))
        .expect("run intent");
    assert_eq!(token.run_id, run_id());
    assert_eq!(token.declared_invoices, 7);
    assert_eq!(token.expiry, expiry());
    assert_eq!(token.nonce, nonce(3));
    assert_eq!(token.enclave_key, w.engine.signing_public_key());
    assert!(intent_signature_valid(&token));
    assert!(
        intent_message(&token).starts_with(ENCLAVE_INTENT_SIGNATURE_DOMAIN.as_bytes()),
        "message layout is the wire document's"
    );
}

#[test]
fn fr_rec_04_a_tampered_run_intent_does_not_verify() {
    let mut w = world();
    let token = w
        .engine
        .run_intent(run_id(), 7, expiry(), nonce(3))
        .expect("run intent");
    let mut other_run = token.clone();
    other_run.run_id = factorcheck_domain::shared::RunId::from_bytes([8; 16]);
    let mut other_quota = token.clone();
    other_quota.declared_invoices = 8;
    assert!(!intent_signature_valid(&other_run));
    assert!(!intent_signature_valid(&other_quota));
}

#[test]
fn fr_rec_04_compute_presents_the_declared_run_intent_to_every_operator_call() {
    let (mut w, _) = ready(true, 1);
    let token = w
        .engine
        .run_intent(run_id(), 2, expiry(), nonce(1))
        .expect("run intent");
    w.engine.compute(run_id()).expect("compute");
    let calls = w.rig.calls.borrow();
    assert!(!calls.is_empty());
    for c in calls.iter() {
        assert_eq!(c.intent.run_id, run_id());
        assert_eq!(c.intent.declared_invoices, 2);
        assert_eq!(c.intent.enclave_key, w.engine.signing_public_key());
        assert!(c.signature_valid);
        assert_eq!(c.intent, token);
    }
}

#[test]
fn fr_rec_04_compute_without_a_run_intent_fails() {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, &s);
    assert_eq!(w.engine.compute(run_id()), Err(EnclaveError::NoRunIntent));
    assert!(w.rig.calls.borrow().is_empty());
}

#[test]
fn fr_rec_04_each_invoice_key_is_blinded_once_per_contacted_operator_within_the_quota() {
    let (mut w, s) = ready(true, 1);
    w.engine.compute(run_id()).expect("compute");
    let calls = w.rig.calls.borrow();
    let operators: BTreeSet<u8> = calls.iter().map(|c| c.operator).collect();
    assert!(
        operators.len() >= 2,
        "threshold of 2 operators: {operators:?}"
    );
    for op in operators {
        let blinded: Vec<[u8; 32]> = calls
            .iter()
            .filter(|c| c.operator == op)
            .map(|c| c.blinded)
            .collect();
        assert_eq!(blinded.len(), invoice_count(&s) as usize, "operator {op}");
        let distinct: BTreeSet<_> = blinded.iter().collect();
        assert_eq!(
            distinct.len(),
            blinded.len(),
            "fresh blinding per invoice key"
        );
    }
}

#[test]
fn fr_rec_04_a_declared_quota_below_the_invoice_count_is_refused_before_any_call() {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, &s);
    declare(&mut w, 1);
    assert_eq!(w.engine.compute(run_id()), Err(EnclaveError::QuotaTooSmall));
    assert!(w.rig.calls.borrow().is_empty());
}

#[test]
fn fr_rec_04_an_unavailable_operator_is_replaced_by_the_next_one() {
    let (mut healthy, _) = ready(true, 1);
    let want = digests(&mut healthy);
    let (mut w, _) = ready(true, 1);
    w.rig.down.borrow_mut().push(1);
    assert_eq!(digests(&mut w), want);
}

#[test]
fn fr_rec_04_an_equivocating_operator_is_discarded_by_dleq_verification() {
    let (mut healthy, _) = ready(true, 1);
    let want = digests(&mut healthy);
    let (mut w, _) = ready(true, 1);
    w.rig.equivocating.borrow_mut().push(1);
    assert_eq!(
        digests(&mut w),
        want,
        "the tag still comes out right from the two honest shares"
    );
}

#[test]
fn fr_rec_04_too_few_verified_shares_fail_the_run_without_a_tag() {
    let (mut w, _) = ready(true, 1);
    w.rig.equivocating.borrow_mut().extend([1, 2]);
    assert_eq!(w.engine.compute(run_id()), Err(EnclaveError::TagDerivation));
}

#[test]
fn fr_rec_04_all_operators_down_is_an_operator_failure() {
    let (mut w, _) = ready(true, 1);
    w.rig.down.borrow_mut().extend([1, 2, 3]);
    assert_eq!(
        w.engine.compute(run_id()),
        Err(EnclaveError::Operators(ProxyError::Unavailable))
    );
}

#[test]
fn fr_rec_04_a_different_key_epoch_gives_different_tags_so_nothing_joins() {
    // the factor books carry tags of key epoch 1; an engine for epoch 2 finds the operators do not know it
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, &s);
    declare(&mut w, 2);
    let mut cfg = config(true);
    cfg.key_epoch = factorcheck_domain::shared::KeyEpoch::new(2);
    let mut other = factorcheck_enclave::Engine::new(
        cfg,
        enclave_key(),
        ENCLAVE_HPKE,
        factorcheck_enclave::Parts {
            sealer: w.sealer.clone(),
            opener: w.opener.clone(),
            verifier: w.verifier.clone(),
            proxy: w.rig.clone(),
            rng: DetRng(3),
        },
    );
    let aad = input_aad(
        &run_id(),
        &who(SUPPLIER),
        factorcheck_enclave::InputKind::SupplierFacts,
    );
    let (enc, ct) = seal_input(&aad, &canonical_bytes(&s.supplier));
    other
        .submit(
            run_id(),
            who(SUPPLIER),
            reply_key(SUPPLIER),
            factorcheck_enclave::InputKind::SupplierFacts,
            &enc,
            &ct,
        )
        .expect("supplier");
    other
        .run_intent(run_id(), 2, expiry(), nonce(1))
        .expect("intent");
    assert_eq!(
        other.compute(run_id()),
        Err(EnclaveError::Operators(ProxyError::UnknownEpoch))
    );
}
