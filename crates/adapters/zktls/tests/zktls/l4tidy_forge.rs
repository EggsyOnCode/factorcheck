//! Lane L4tidy: FR-ZK-03 verifier checks that need a hand-edited stored presentation (the envelope of
//! D-s3-l3b-10 is bincode with fixed ints: magic `FCZKTLS1`, the disclosed-field spans, the TLSNotary
//! presentation bytes), the notary signature byte flips, and the roots handling. The TLSNotary presentation
//! inside is left untouched, so the notary signature and the certificate chain still verify; only the part
//! FactorCheck adds is forged, and the verifier must reject every forgery with the variant stated here.

use super::common::*;
use factorcheck_domain::shared::{EvidenceMethod, Instant};
use factorcheck_ports::error::VerifyError;
use factorcheck_ports::verify::{EvidenceVerifier, ProofBlob, VerifiedFacts};
use factorcheck_zktls::{inspect, FactMapping, PresentationVerifier};

#[derive(Clone, Debug)]
struct Span {
    name: String,
    reveal_start: u32,
    reveal_end: u32,
    value_start: u32,
    value_end: u32,
}

fn take<'a>(bytes: &'a [u8], at: &mut usize, n: usize) -> &'a [u8] {
    let out = &bytes[*at..*at + n];
    *at += n;
    out
}

fn u64_at(bytes: &[u8], at: &mut usize) -> u64 {
    u64::from_le_bytes(take(bytes, at, 8).try_into().expect("8 bytes"))
}

fn u32_at(bytes: &[u8], at: &mut usize) -> u32 {
    u32::from_le_bytes(take(bytes, at, 4).try_into().expect("4 bytes"))
}

fn parse(bytes: &[u8]) -> (Vec<Span>, Vec<u8>) {
    let mut at = 0;
    assert_eq!(take(bytes, &mut at, 8), b"FCZKTLS1");
    let count = u64_at(bytes, &mut at);
    let mut spans = Vec::new();
    for _ in 0..count {
        let len = usize::try_from(u64_at(bytes, &mut at)).expect("len");
        let name = String::from_utf8(take(bytes, &mut at, len).to_vec()).expect("utf8");
        spans.push(Span {
            name,
            reveal_start: u32_at(bytes, &mut at),
            reveal_end: u32_at(bytes, &mut at),
            value_start: u32_at(bytes, &mut at),
            value_end: u32_at(bytes, &mut at),
        });
    }
    let len = usize::try_from(u64_at(bytes, &mut at)).expect("len");
    let presentation = take(bytes, &mut at, len).to_vec();
    assert_eq!(at, bytes.len(), "no trailing bytes");
    (spans, presentation)
}

fn build(spans: &[Span], presentation: &[u8]) -> Vec<u8> {
    let mut out = b"FCZKTLS1".to_vec();
    out.extend_from_slice(&(spans.len() as u64).to_le_bytes());
    for s in spans {
        out.extend_from_slice(&(s.name.len() as u64).to_le_bytes());
        out.extend_from_slice(s.name.as_bytes());
        for n in [s.reveal_start, s.reveal_end, s.value_start, s.value_end] {
            out.extend_from_slice(&n.to_le_bytes());
        }
    }
    out.extend_from_slice(&(presentation.len() as u64).to_le_bytes());
    out.extend_from_slice(presentation);
    out
}

fn forged(edit: impl FnOnce(&mut Vec<Span>)) -> Vec<u8> {
    let (mut spans, presentation) = parse(&p1().bytes);
    edit(&mut spans);
    build(&spans, &presentation)
}

fn index_of(spans: &[Span], name: &str) -> usize {
    spans.iter().position(|s| s.name == name).expect("span")
}

fn verify(
    mapping: FactMapping,
    bytes: &[u8],
    names: &[&str],
) -> Result<VerifiedFacts, VerifyError> {
    let proof = ProofBlob {
        method: EvidenceMethod::ZkTlsPresentation,
        bytes: bytes.to_vec(),
    };
    verifier(mapping).verify(&proof, &expectation(Instant::from_millis(now_ms()), names))
}

fn verify_core(bytes: &[u8]) -> Result<VerifiedFacts, VerifyError> {
    verify(core_mapping(), bytes, &CORE_NAMES)
}

#[test]
fn fr_zk_03_the_envelope_helper_round_trips_the_unforged_proof() {
    let (spans, presentation) = parse(&p1().bytes);
    assert_eq!(spans.len(), 4);
    assert_eq!(build(&spans, &presentation), p1().bytes);
    assert_eq!(
        verify_core(&p1().bytes).expect("verifies").facts,
        inv_1001_facts()
    );
}

#[test]
fn fr_zk_03_forged_span_geometry_is_malformed() {
    type Edit = fn(&mut Span);
    let cases: Vec<(&str, Edit)> = vec![
        ("empty reveal range", |s| s.reveal_end = s.reveal_start),
        ("reversed reveal range", |s| {
            std::mem::swap(&mut s.reveal_start, &mut s.reveal_end)
        }),
        ("reveal past the end of the transcript", |s| {
            s.reveal_end = u32::MAX
        }),
        ("reveal that starts in the unauthenticated part", |s| {
            s.reveal_start = 0
        }),
        ("value range before the revealed span", |s| {
            s.value_start = s.reveal_start.saturating_sub(1)
        }),
        ("value range reversed", |s| s.value_start = s.value_end + 1),
        ("value range past the revealed span", |s| {
            s.value_end = s.reveal_end + 1000
        }),
        ("value that swallows the closing quote", |s| {
            s.value_end = s.reveal_end
        }),
        ("value that is empty and bare", |s| {
            s.value_start = s.reveal_end;
            s.value_end = s.reveal_end
        }),
        ("value that stops one byte early", |s| s.value_end -= 1),
        ("value that starts one byte late", |s| s.value_start += 1),
        ("value that starts one byte early", |s| s.value_start -= 1),
    ];
    for (label, edit) in cases {
        for name in CORE_NAMES {
            let bytes = forged(|spans| {
                let i = index_of(spans, name);
                edit(&mut spans[i]);
            });
            assert_eq!(
                verify_core(&bytes),
                Err(VerifyError::MalformedProof),
                "{label} on {name}"
            );
        }
    }
}

#[test]
fn fr_zk_03_a_span_must_carry_the_key_of_its_field_path() {
    // Swap the names of two spans: each now claims the page position of the other field.
    let bytes = forged(|spans| {
        let a = index_of(spans, "customer_invoice_ref");
        let b = index_of(spans, "po_no");
        let name = spans[a].name.clone();
        spans[a].name = spans[b].name.clone();
        spans[b].name = name;
    });
    assert_eq!(verify_core(&bytes), Err(VerifyError::MalformedProof));
}

#[test]
fn fr_zk_03_a_field_disclosed_twice_is_malformed() {
    let bytes = forged(|spans| {
        let copy = spans[index_of(spans, "po_no")].clone();
        spans.push(copy);
    });
    assert_eq!(verify_core(&bytes), Err(VerifyError::MalformedProof));
}

#[test]
fn fr_zk_03_a_span_for_a_field_the_mapping_does_not_know_is_a_fields_mismatch() {
    let bytes = forged(|spans| spans[0].name = "bogus_field".to_string());
    assert_eq!(verify_core(&bytes), Err(VerifyError::FieldsMismatch));
}

#[test]
fn fr_zk_03_missing_a_required_fact_field_is_malformed() {
    // The remaining three spans match the three names the verifier is told to expect, so the set check passes
    // and the fact mapping itself reports the missing required field.
    let bytes = forged(|spans| {
        let i = index_of(spans, "status");
        spans.remove(i);
    });
    assert_eq!(
        verify(
            core_mapping(),
            &bytes,
            &["customer_invoice_ref", "po_no", "approved_amount"]
        ),
        Err(VerifyError::MalformedProof)
    );
}

#[test]
fn fr_zk_03_a_status_the_mapping_does_not_map_is_a_fields_mismatch() {
    let mut mapping = core_mapping();
    mapping.status_map.clear();
    assert_eq!(
        verify(mapping, &p1().bytes, &CORE_NAMES),
        Err(VerifyError::FieldsMismatch)
    );
}

#[test]
fn fr_zk_03_a_wrong_envelope_magic_or_trailing_bytes_are_malformed() {
    let mut magic = p1().bytes.clone();
    magic[0] ^= 0x01;
    assert_eq!(verify_core(&magic), Err(VerifyError::MalformedProof));
    let mut trailing = p1().bytes.clone();
    trailing.push(0);
    assert_eq!(verify_core(&trailing), Err(VerifyError::MalformedProof));
    // Valid envelope around bytes that are not a presentation.
    let (spans, _) = parse(&p1().bytes);
    assert_eq!(
        verify_core(&build(&spans, b"not a presentation")),
        Err(VerifyError::MalformedProof)
    );
}

#[test]
fn fr_zk_03_roots_that_parse_but_are_not_certificates_reject_everything() {
    // A PEM block with the right label and garbage inside parses as a root entry but cannot build a verifier;
    // the verifier must fall back to trusting nothing, never to a default root set.
    let garbage = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let both = format!("{garbage}{}", env().ca_pem);
    for roots in [garbage.to_string(), both] {
        let v = PresentationVerifier::new(core_mapping(), &roots);
        let out = v.verify(
            &ProofBlob {
                method: EvidenceMethod::ZkTlsPresentation,
                bytes: p1().bytes.clone(),
            },
            &expectation(Instant::from_millis(now_ms()), &CORE_NAMES),
        );
        assert!(out.is_err(), "unusable roots must not verify: {out:?}");
    }
}

#[test]
fn fr_zk_03_flipping_notary_signature_bytes_is_a_notary_signature_failure() {
    // The attestation signature is 64 bytes somewhere inside the presentation. Flip every byte in turn and
    // ask `inspect` (notary signature only) what it makes of it: some flips must be reported as an invalid
    // signature under the right key, none may verify as a different session.
    let key = env().notary_key;
    let good = inspect(&p1().bytes, &key).expect("inspects");
    let mut signature_failures = 0;
    for at in 0..p1().bytes.len() {
        let mut bytes = p1().bytes.clone();
        bytes[at] ^= 0x80;
        match inspect(&bytes, &key) {
            Err(VerifyError::NotarySignatureInvalid) => signature_failures += 1,
            Err(_) => {}
            Ok(info) => assert_eq!(info, good, "a flip at {at} changed the session unnoticed"),
        }
    }
    assert!(
        signature_failures >= 32,
        "only {signature_failures} byte flips were reported as a bad notary signature"
    );
}

#[test]
fn fr_zk_03_inspect_rejects_garbage_and_a_wrong_key() {
    let key = env().notary_key;
    assert_eq!(inspect(&[], &key), Err(VerifyError::MalformedProof));
    assert_eq!(inspect(b"FCZKTLS1", &key), Err(VerifyError::MalformedProof));
    let wrong = factorcheck_domain::shared::Ed25519PublicKey::from_bytes(
        ed25519_dalek::SigningKey::from_bytes(&OTHER_SEED)
            .verifying_key()
            .to_bytes(),
    );
    assert_eq!(
        inspect(&p1().bytes, &wrong),
        Err(VerifyError::NotarySignatureInvalid)
    );
    let info = inspect(&p1().bytes, &key).expect("inspects");
    assert_eq!(info.server_name, HOST);
    assert_eq!(info.tls_version, "1.2");
}
