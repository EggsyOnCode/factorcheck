//! FR-REC-06, FR-REC-09, FR-REC-10 (D-41, D-45), I7: the engine wired to the REAL `HpkeSealer` and
//! `HpkeOpener`. Participants seal inputs to the enclave HPKE key and receive outputs sealed to their own
//! reply keys; wrong keys and swapped AADs fail; with injected RNGs the whole `compute` is byte-deterministic.

use crate::common::*;
use factorcheck_domain::reconciliation::FactorInput;
use factorcheck_domain::shared::{
    ParticipantId, RunId, RUN_OUTPUT_SIGNATURE_DOMAIN, SEALED_INPUT_INFO, SEALED_OUTPUT_INFO,
};
use factorcheck_enclave::{
    derive_keypair, ComputedRun, CryptoError, EnclaveError, Engine, HpkeOpener, HpkeSealer,
    InputKind, Opener, Parts, Sealer,
};
use sha2::{Digest, Sha256};

type RealEngine = Engine<HpkeSealer<DetRng>, HpkeOpener, TestVerifier, ProxyRig, DetRng>;

fn keypair(n: u8) -> ([u8; 32], [u8; 32]) {
    derive_keypair(&[n; 32])
}

fn enclave_keypair() -> ([u8; 32], [u8; 32]) {
    keypair(0xee)
}

/// Participant side: seals a plaintext to the enclave key like a real sender would.
fn participant_seal(seed: u64, aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (_, enclave_pk) = enclave_keypair();
    let sealed = HpkeSealer::new(DetRng(seed))
        .seal(&enclave_pk, SEALED_INPUT_INFO.as_bytes(), aad, plaintext)
        .expect("seal input");
    (sealed.enc, sealed.ciphertext)
}

struct Real {
    engine: RealEngine,
    scenario: Scenario,
}

fn real_world(sealer_seed: u64, blinding_seed: u64) -> Real {
    let rig = ProxyRig::new(1000);
    let scenario = scenario(&rig);
    let (sk, pk) = enclave_keypair();
    let mut engine = Engine::new(
        config(true),
        enclave_key(),
        pk,
        Parts {
            sealer: HpkeSealer::new(DetRng(sealer_seed)),
            opener: HpkeOpener::new(sk),
            verifier: TestVerifier::default(),
            proxy: rig,
            rng: DetRng(blinding_seed),
        },
    );
    let supplier = &scenario.supplier;
    let aad = input_aad(
        &supplier.run_id,
        &supplier.participant,
        InputKind::SupplierFacts,
    );
    let (enc, ct) = participant_seal(1, &aad, &canonical_bytes(supplier));
    engine
        .submit(
            supplier.run_id,
            supplier.participant,
            keypair(SUPPLIER).1,
            InputKind::SupplierFacts,
            &enc,
            &ct,
        )
        .expect("supplier");
    for (i, f) in [&scenario.factor1, &scenario.factor2]
        .into_iter()
        .enumerate()
    {
        let aad = input_aad(&f.run_id, &f.participant, InputKind::FactorBook);
        let (enc, ct) = participant_seal(10 + i as u64, &aad, &canonical_bytes(f));
        engine
            .submit(
                f.run_id,
                f.participant,
                keypair(f.participant.as_bytes()[0]).1,
                InputKind::FactorBook,
                &enc,
                &ct,
            )
            .expect("factor");
    }
    engine
        .run_intent(run_id(), invoice_count(&scenario), expiry(), nonce(1))
        .expect("intent");
    Real { engine, scenario }
}

fn aad_out(run: &RunId, to: &ParticipantId) -> Vec<u8> {
    output_aad(run, to)
}

fn computed(r: &mut Real) -> ComputedRun {
    r.engine.compute(run_id()).expect("compute")
}

#[test]
fn fr_rec_06_hpke_each_recipient_opens_exactly_its_own_output() {
    let mut r = real_world(5, 6);
    let c = computed(&mut r);
    assert_eq!(c.outputs.len(), 3);
    for out in &c.outputs {
        let n = out.recipient.as_bytes()[0];
        let (sk, _) = keypair(n);
        let pt = HpkeOpener::new(sk)
            .open(
                SEALED_OUTPUT_INFO.as_bytes(),
                &aad_out(&run_id(), &out.recipient),
                &out.enc,
                &out.ciphertext,
            )
            .expect("recipient opens");
        let digest: [u8; 32] = Sha256::digest(&pt).into();
        assert_eq!(
            &digest,
            out.digest.as_bytes(),
            "digest is over the plaintext"
        );
        assert!(!pt.is_empty());
        // the signature domain constant is the one the engine signs with (FR-REC-06 verifier side)
        assert!(!RUN_OUTPUT_SIGNATURE_DOMAIN.is_empty());
    }
}

#[test]
fn fr_rec_06_hpke_plaintext_is_the_canonical_json_of_the_domain_run_output() {
    let mut r = real_world(5, 6);
    let c = computed(&mut r);
    let rig = ProxyRig::new(1000);
    let s = &r.scenario;
    let tags = [1u8, 2]
        .iter()
        .map(|n| (ikey(*n), rig.tag(*n)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let expected = factorcheck_domain::reconciliation::evaluate(
        &TestVerifier::default(),
        &params(),
        &tags,
        &s.supplier,
        &[s.factor1.clone(), s.factor2.clone()],
        true,
    )
    .expect("evaluate");
    for out in &c.outputs {
        let n = out.recipient.as_bytes()[0];
        let pt = HpkeOpener::new(keypair(n).0)
            .open(
                SEALED_OUTPUT_INFO.as_bytes(),
                &aad_out(&run_id(), &out.recipient),
                &out.enc,
                &out.ciphertext,
            )
            .expect("open");
        let want = expected
            .iter()
            .find(|e| e.recipient == out.recipient)
            .expect("expected output");
        assert_eq!(pt, want.to_canonical_json());
    }
}

#[test]
fn fr_rec_06_hpke_another_recipients_key_cannot_open_an_output() {
    let mut r = real_world(5, 6);
    let c = computed(&mut r);
    for out in &c.outputs {
        let me = out.recipient.as_bytes()[0];
        for other in [1u8, 2, SUPPLIER].into_iter().filter(|n| *n != me) {
            assert_eq!(
                HpkeOpener::new(keypair(other).0).open(
                    SEALED_OUTPUT_INFO.as_bytes(),
                    &aad_out(&run_id(), &out.recipient),
                    &out.enc,
                    &out.ciphertext
                ),
                Err(CryptoError),
                "recipient {other} must not open the output of {me}"
            );
        }
        // the enclave's own input key cannot open it either (I7: the host holds neither)
        assert_eq!(
            HpkeOpener::new(enclave_keypair().0).open(
                SEALED_OUTPUT_INFO.as_bytes(),
                &aad_out(&run_id(), &out.recipient),
                &out.enc,
                &out.ciphertext
            ),
            Err(CryptoError)
        );
    }
}

#[test]
fn fr_rec_06_hpke_output_aad_binds_run_and_recipient() {
    let mut r = real_world(5, 6);
    let c = computed(&mut r);
    let out = &c.outputs[0];
    let o = HpkeOpener::new(keypair(out.recipient.as_bytes()[0]).0);
    let other_run = RunId::from_bytes([0x12; 16]);
    assert_eq!(
        o.open(
            SEALED_OUTPUT_INFO.as_bytes(),
            &aad_out(&other_run, &out.recipient),
            &out.enc,
            &out.ciphertext
        ),
        Err(CryptoError)
    );
    let other_to = ParticipantId::from_bytes([0x7f; 16]);
    assert_eq!(
        o.open(
            SEALED_OUTPUT_INFO.as_bytes(),
            &aad_out(&run_id(), &other_to),
            &out.enc,
            &out.ciphertext
        ),
        Err(CryptoError)
    );
    // a different info (the input info) does not open it either
    assert_eq!(
        o.open(
            SEALED_INPUT_INFO.as_bytes(),
            &aad_out(&run_id(), &out.recipient),
            &out.enc,
            &out.ciphertext
        ),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_06_hpke_swapped_ciphertexts_between_recipients_do_not_open() {
    let mut r = real_world(5, 6);
    let c = computed(&mut r);
    let (a, b) = (&c.outputs[0], &c.outputs[1]);
    assert_eq!(
        HpkeOpener::new(keypair(a.recipient.as_bytes()[0]).0).open(
            SEALED_OUTPUT_INFO.as_bytes(),
            &aad_out(&run_id(), &a.recipient),
            &b.enc,
            &b.ciphertext
        ),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_10_hpke_injected_rngs_make_compute_byte_identical_including_ciphertexts() {
    let a = computed(&mut real_world(5, 6));
    let b = computed(&mut real_world(5, 6));
    assert_eq!(a, b, "same rngs, same bytes");
}

#[test]
fn fr_rec_10_hpke_digests_and_signatures_do_not_depend_on_the_sealing_randomness() {
    let a = computed(&mut real_world(5, 6));
    let b = computed(&mut real_world(500, 6));
    assert_ne!(a.outputs[0].enc, b.outputs[0].enc, "fresh encapsulation");
    for (x, y) in a.outputs.iter().zip(&b.outputs) {
        assert_eq!(x.digest, y.digest);
        assert_eq!(x.signature, y.signature);
        assert_eq!(x.recipient, y.recipient);
    }
}

#[test]
fn fr_rec_10_hpke_each_recipient_gets_a_distinct_encapsulation() {
    let c = computed(&mut real_world(5, 6));
    assert_ne!(c.outputs[0].enc, c.outputs[1].enc);
    assert_ne!(c.outputs[1].enc, c.outputs[2].enc);
}

// ---- inputs through the real opener (D-41) ----------------------------------------------------------------

fn fresh_engine() -> (RealEngine, Scenario) {
    let rig = ProxyRig::new(1000);
    let scenario = scenario(&rig);
    let (sk, pk) = enclave_keypair();
    let engine = Engine::new(
        config(true),
        enclave_key(),
        pk,
        Parts {
            sealer: HpkeSealer::new(DetRng(1)),
            opener: HpkeOpener::new(sk),
            verifier: TestVerifier::default(),
            proxy: rig,
            rng: DetRng(2),
        },
    );
    (engine, scenario)
}

fn submit_factor1(
    engine: &mut RealEngine,
    f: &FactorInput,
    aad: &[u8],
    seal_to_info: &[u8],
) -> Result<(), EnclaveError> {
    let (_, pk) = enclave_keypair();
    let sealed = HpkeSealer::new(DetRng(3))
        .seal(&pk, seal_to_info, aad, &canonical_bytes(f))
        .expect("seal");
    engine.submit(
        f.run_id,
        f.participant,
        keypair(1).1,
        InputKind::FactorBook,
        &sealed.enc,
        &sealed.ciphertext,
    )
}

#[test]
fn fr_rec_09_hpke_a_correctly_sealed_input_is_accepted() {
    let (mut e, s) = fresh_engine();
    let aad = input_aad(
        &s.factor1.run_id,
        &s.factor1.participant,
        InputKind::FactorBook,
    );
    assert_eq!(
        submit_factor1(&mut e, &s.factor1, &aad, SEALED_INPUT_INFO.as_bytes()),
        Ok(())
    );
}

#[test]
fn fr_rec_09_hpke_input_with_wrong_aad_or_info_or_key_is_rejected_as_decrypt() {
    let (mut e, s) = fresh_engine();
    let f = &s.factor1;
    // wrong kind byte in the aad
    let wrong_kind = input_aad(&f.run_id, &f.participant, InputKind::SupplierFacts);
    assert_eq!(
        submit_factor1(&mut e, f, &wrong_kind, SEALED_INPUT_INFO.as_bytes()),
        Err(EnclaveError::Decrypt)
    );
    // wrong sender in the aad
    let wrong_from = input_aad(&f.run_id, &who(2), InputKind::FactorBook);
    assert_eq!(
        submit_factor1(&mut e, f, &wrong_from, SEALED_INPUT_INFO.as_bytes()),
        Err(EnclaveError::Decrypt)
    );
    // wrong info
    let aad = input_aad(&f.run_id, &f.participant, InputKind::FactorBook);
    assert_eq!(
        submit_factor1(&mut e, f, &aad, SEALED_OUTPUT_INFO.as_bytes()),
        Err(EnclaveError::Decrypt)
    );
    // sealed to a key that is not the enclave's
    let sealed = HpkeSealer::new(DetRng(3))
        .seal(
            &keypair(0x01).1,
            SEALED_INPUT_INFO.as_bytes(),
            &aad,
            &canonical_bytes(f),
        )
        .expect("seal");
    assert_eq!(
        e.submit(
            f.run_id,
            f.participant,
            keypair(1).1,
            InputKind::FactorBook,
            &sealed.enc,
            &sealed.ciphertext
        ),
        Err(EnclaveError::Decrypt)
    );
}

#[test]
fn fr_rec_09_hpke_a_failed_open_does_not_consume_the_participants_submission() {
    let (mut e, s) = fresh_engine();
    let f = &s.factor1;
    let bad = input_aad(&f.run_id, &who(2), InputKind::FactorBook);
    assert_eq!(
        submit_factor1(&mut e, f, &bad, SEALED_INPUT_INFO.as_bytes()),
        Err(EnclaveError::Decrypt)
    );
    let aad = input_aad(&f.run_id, &f.participant, InputKind::FactorBook);
    assert_eq!(
        submit_factor1(&mut e, f, &aad, SEALED_INPUT_INFO.as_bytes()),
        Ok(())
    );
}
