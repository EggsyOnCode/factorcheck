//! I11, FR-REC-02: properties of the verifier over random keys, PCRs and byte flips. Fixed seeds (NFR-02).
use crate::common::*;
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{AttestationKind, AttestationVerifier, VerifyError};
use factorcheck_testkit::nitro::{bound_user_data, NitroDocSpec, PCR_LEN};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn runner(seed: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

fn pcr() -> impl Strategy<Value = [u8; PCR_LEN]> {
    proptest::collection::vec(any::<u8>(), PCR_LEN).prop_map(|v| {
        let mut a = [0u8; PCR_LEN];
        a.copy_from_slice(&v);
        a
    })
}

fn key32() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

#[test]
fn i11_a_matching_document_always_verifies_and_returns_exactly_the_bound_keys() {
    let pki = pki();
    runner(31)
        .run(
            &([pcr(), pcr(), pcr()], key32(), key32()),
            |(p, hpke, signing)| {
                let v = EnclaveAttestationVerifier::new(VerifierConfig {
                    root: TrustedRoot::from_der(pki.root_der()).unwrap(),
                    pcrs: Pcrs {
                        pcr0: p[0],
                        pcr1: p[1],
                        pcr2: p[2],
                    },
                    accept_simulated_enclave: false,
                });
                let doc = pki.document(&NitroDocSpec::new(p, &hpke, &signing));
                let got = v.verify(&nitro_doc(doc), now()).unwrap();
                prop_assert_eq!(got.kind, AttestationKind::Nitro);
                prop_assert_eq!(got.hpke_key.as_bytes(), &hpke);
                prop_assert_eq!(got.signing_key.as_bytes(), &signing);
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn i11_any_pcr_difference_in_pcr0_to_pcr2_is_a_pcr_mismatch() {
    let pki = pki();
    let v = verifier(&pki);
    runner(32)
        .run(
            &(pcr(), 0usize..3, 0usize..PCR_LEN, 1u8..=255),
            |(other, which, at, xor)| {
                let mut p = [PCR0, PCR1, PCR2];
                p[which] = other;
                if p[which][at] == [PCR0, PCR1, PCR2][which][at] {
                    p[which][at] ^= xor;
                }
                prop_assume!(p != [PCR0, PCR1, PCR2]);
                let doc = pki.document(&NitroDocSpec::new(p, &HPKE, &signing_pub()));
                prop_assert_eq!(
                    v.verify(&nitro_doc(doc), now()),
                    Err(VerifyError::PcrMismatch)
                );
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn i11_no_single_byte_corruption_ever_yields_different_keys() {
    let pki = pki();
    let v = verifier(&pki);
    let good = pki.document(&spec());
    let len = good.len();
    runner(33)
        .run(&(0usize..len, 1u8..=255), |(at, xor)| {
            let mut bytes = good.clone();
            bytes[at] ^= xor;
            match v.verify(&nitro_doc(bytes), now()) {
                Err(_) => {}
                Ok(got) => {
                    prop_assert_eq!(got.hpke_key.as_bytes(), &HPKE);
                    prop_assert_eq!(got.signing_key.as_bytes(), &signing_pub());
                }
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn i11_arbitrary_bytes_never_verify_and_never_panic() {
    let pki = pki();
    let v = verifier(&pki);
    runner(34)
        .run(&proptest::collection::vec(any::<u8>(), 0..512), |bytes| {
            for doc in [nitro_doc(bytes.clone()), simulated_doc(bytes.clone())] {
                prop_assert!(v.verify(&doc, now()).is_err());
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn i11_user_data_that_is_not_exactly_domain_hpke_signing_never_verifies() {
    let pki = pki();
    let v = verifier(&pki);
    runner(35)
        .run(&proptest::collection::vec(any::<u8>(), 0..160), |ud| {
            prop_assume!(ud != bound_user_data(&HPKE, &signing_pub()));
            let mut s = spec();
            s.user_data = Some(ud.clone());
            let r = v.verify(&nitro_doc(pki.document(&s)), now());
            // random bytes carry the domain prefix only with negligible probability; any success must be an
            // exact `domain || 32 || 32` encoding
            match r {
                Err(e) => prop_assert_eq!(e, VerifyError::UserDataBindingMismatch),
                Ok(_) => {
                    prop_assert!(ud.len() == 90 && ud.starts_with(b"factorcheck/attestation/v1"))
                }
            }
            Ok(())
        })
        .unwrap();
}
