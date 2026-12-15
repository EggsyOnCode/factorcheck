//! FR-REC-06, FR-REC-09, I7 (D-10, D-41, D-45): `compute` returns one signed output per recipient, ascending by
//! recipient id; the plaintext is the canonical JSON of the domain `RunOutput`; its SHA-256 is the digest and the
//! enclave key signs `RUN_OUTPUT_SIGNATURE_DOMAIN || digest`; each plaintext is sealed to the recipient's own
//! reply key through one sealing call with `info = SEALED_OUTPUT_INFO` and `aad = run || recipient`. The tests
//! assert the call contract, never ciphertext bytes (the HPKE crate is pending, D-41).

use crate::common::*;
use ed25519_dalek::{Signature, VerifyingKey};
use factorcheck_domain::shared::{RUN_OUTPUT_SIGNATURE_DOMAIN, SEALED_OUTPUT_INFO};
use factorcheck_enclave::EnclaveError;
use sha2::{Digest, Sha256};

#[test]
fn fr_rec_06_one_output_per_participant_ascending_by_recipient() {
    let (mut w, _) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let recipients: Vec<_> = computed.outputs.iter().map(|o| o.recipient).collect();
    assert_eq!(recipients, vec![who(1), who(2), who(SUPPLIER)]);
    assert_eq!(computed.run_id, run_id());
    assert_eq!(computed.signer, w.engine.signing_public_key());
}

#[test]
fn fr_rec_06_each_output_is_sealed_with_one_call_to_the_recipients_own_reply_key() {
    let (mut w, _) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let calls = w.sealer.calls.borrow();
    assert_eq!(
        calls.len(),
        3,
        "one ciphertext per recipient: {}",
        calls.len()
    );
    for out in &computed.outputs {
        let n = out.recipient.as_bytes()[0];
        let mine: Vec<_> = calls
            .iter()
            .filter(|c| c.recipient_pk == reply_key(n))
            .collect();
        assert_eq!(mine.len(), 1, "recipient {n}");
        assert_eq!(mine[0].info.as_slice(), SEALED_OUTPUT_INFO.as_bytes());
        assert_eq!(mine[0].aad, output_aad(&run_id(), &out.recipient));
    }
}

#[test]
fn fr_rec_06_the_sealed_plaintext_is_the_canonical_json_of_that_recipients_run_output() {
    let (mut w, s) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let expected = expected_outputs(&w, &s, true);
    assert_eq!(computed.outputs.len(), expected.len());
    let calls = w.sealer.calls.borrow();
    for (got, want) in computed.outputs.iter().zip(&expected) {
        assert_eq!(got.recipient, want.recipient);
        let call = calls
            .iter()
            .find(|c| c.aad == output_aad(&run_id(), &got.recipient))
            .expect("seal call");
        assert_eq!(call.plaintext, want.to_canonical_json());
    }
}

#[test]
fn fr_rec_06_what_leaves_the_enclave_is_the_sealed_output_and_not_the_plaintext_call() {
    // the host sees enc and ciphertext as returned by the sealer; the engine adds nothing readable on top
    let (mut w, _) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let calls = w.sealer.calls.borrow();
    for out in &computed.outputs {
        let call = calls
            .iter()
            .find(|c| c.aad == output_aad(&run_id(), &out.recipient))
            .expect("seal call");
        // identity sealer: enc is the recipient key, ciphertext the plaintext; the engine must relay both as is
        assert_eq!(out.enc, call.recipient_pk.to_vec());
        assert_eq!(out.ciphertext, call.plaintext);
    }
}

#[test]
fn fr_rec_10_the_digest_is_sha256_of_the_plaintext_and_the_enclave_key_signed_it() {
    let (mut w, _) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    let key = VerifyingKey::from_bytes(&computed.signer).expect("signer");
    let calls = w.sealer.calls.borrow();
    for out in &computed.outputs {
        let call = calls
            .iter()
            .find(|c| c.aad == output_aad(&run_id(), &out.recipient))
            .expect("seal call");
        let digest = Sha256::digest(&call.plaintext);
        assert_eq!(out.digest.as_bytes().as_slice(), digest.as_slice());
        let mut message = RUN_OUTPUT_SIGNATURE_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(out.digest.as_bytes());
        key.verify_strict(&message, &Signature::from_bytes(&out.signature))
            .expect("signature verifies");
        // the signature is bound to the domain prefix: the bare digest does not verify
        assert!(key
            .verify_strict(
                out.digest.as_bytes(),
                &Signature::from_bytes(&out.signature)
            )
            .is_err());
    }
}

#[test]
fn fr_rec_09_simulated_mode_marks_the_run_and_every_plaintext_output() {
    let (mut w, _) = ready(true, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    assert!(computed.simulated);
    for call in w.sealer.calls.borrow().iter() {
        let text = String::from_utf8(call.plaintext.clone()).expect("utf-8");
        assert!(text.contains("\"simulated\":true"), "{text}");
    }
}

#[test]
fn fr_rec_09_a_non_simulated_engine_says_so_in_every_output() {
    let (mut w, _) = ready(false, 1);
    let computed = w.engine.compute(run_id()).expect("compute");
    assert!(!computed.simulated);
    for call in w.sealer.calls.borrow().iter() {
        let text = String::from_utf8(call.plaintext.clone()).expect("utf-8");
        assert!(text.contains("\"simulated\":false"), "{text}");
    }
}

#[test]
fn fr_rec_09_the_simulated_flag_is_part_of_the_signed_digest() {
    let (mut sim, _) = ready(true, 1);
    let (mut real, _) = ready(false, 1);
    let a = sim.engine.compute(run_id()).expect("compute");
    let b = real.engine.compute(run_id()).expect("compute");
    for (x, y) in a.outputs.iter().zip(&b.outputs) {
        assert_ne!(x.digest, y.digest);
    }
}

#[test]
fn i7_each_plaintext_holds_only_its_own_recipients_data() {
    let (mut w, s) = ready(true, 1);
    w.engine.compute(run_id()).expect("compute");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let f1_ids: Vec<String> = s
        .factor1
        .purchases
        .iter()
        .map(|p| hex(p.purchase_id.as_bytes()))
        .collect();
    let f2_ids: Vec<String> = s
        .factor2
        .purchases
        .iter()
        .map(|p| hex(p.purchase_id.as_bytes()))
        .collect();
    let calls = w.sealer.calls.borrow();
    let plaintext_of = |n: u8| {
        let call = calls
            .iter()
            .find(|c| c.aad == output_aad(&run_id(), &who(n)))
            .expect("seal call");
        String::from_utf8(call.plaintext.clone()).expect("utf-8")
    };
    let p1 = plaintext_of(1);
    let p2 = plaintext_of(2);
    let ps = plaintext_of(SUPPLIER);
    for id in &f1_ids {
        assert!(p1.contains(id.as_str()), "factor 1 sees its own purchase");
        assert!(!p2.contains(id.as_str()) && !ps.contains(id.as_str()));
    }
    for id in &f2_ids {
        assert!(!p1.contains(id.as_str()) && !ps.contains(id.as_str()));
    }
    for n in [1u8, 2] {
        // no invoice key, factor pseudonym or other participant id appears in any output
        let invoice_hex = hex(ikey(n).as_bytes());
        for p in [&p1, &p2, &ps] {
            assert!(!p.contains(&invoice_hex));
        }
    }
    let others = |p: &String, ns: [u8; 2]| ns.iter().any(|n| p.contains(&hex(who(*n).as_bytes())));
    assert!(!others(&p1, [2, SUPPLIER]));
    assert!(!others(&p2, [1, SUPPLIER]));
    assert!(!others(&ps, [1, 2]));
}

#[test]
fn fr_rec_06_a_sealing_failure_fails_the_run_and_returns_nothing() {
    let (mut w, _) = ready(true, 1);
    *w.sealer.fail.borrow_mut() = true;
    assert_eq!(w.engine.compute(run_id()), Err(EnclaveError::Seal));
}
