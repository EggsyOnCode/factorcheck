//! FR-REC-09 / FR-REC-10 output sealing per D-45, FR-ENC-03 key contract, D-41 suite: the real
//! `HpkeSealer`/`HpkeOpener` (RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305).
//! RFC 9180 Appendix A.2.1 (base mode) is the deterministic known-answer test: the crate draws exactly 32 bytes
//! of ikm from the injected RNG for the ephemeral key, so a fixed RNG replays the vector.

use crate::common::DetRng;
use factorcheck_enclave::{
    derive_keypair, generate_keypair, CryptoError, HpkeOpener, HpkeSealer, Opener, Sealer,
};
use proptest::prelude::*;
use rand_core::{CryptoRng, RngCore};

pub fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

pub fn arr32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("32 bytes")
}

/// Replays fixed bytes, then zeros; used to inject a known ephemeral ikm.
pub struct FixedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl FixedRng {
    pub fn new(bytes: &[u8]) -> Self {
        FixedRng {
            bytes: bytes.to_vec(),
            pos: 0,
        }
    }
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for d in dest.iter_mut() {
            *d = self.bytes.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

const INFO: &[u8] = b"factorcheck/sealed-output/v1";

fn recipient(seed: u8) -> ([u8; 32], [u8; 32]) {
    derive_keypair(&[seed; 32])
}

fn sealer(seed: u64) -> HpkeSealer<DetRng> {
    HpkeSealer::new(DetRng(seed))
}

// ---- RFC 9180 A.2.1 known answer --------------------------------------------------------------------------

const RFC_INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const RFC_IKM_E: &str = "909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b";
const RFC_PK_EM: &str = "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a";
const RFC_IKM_R: &str = "1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df";
const RFC_PK_RM: &str = "4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a";
const RFC_SK_RM: &str = "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb";
const RFC_PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
// (sequence number, aad hex, ciphertext hex); only sequence 0 is reachable through single-shot sealing
const RFC_AAD0: &str = "436f756e742d30";
const RFC_CT0: &str =
    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28";

#[test]
fn fr_rec_09_hpke_rfc9180_a2_derive_keypair_matches_the_vector() {
    let (sk, pk) = derive_keypair(&arr32(RFC_IKM_R));
    assert_eq!(sk, arr32(RFC_SK_RM));
    assert_eq!(pk, arr32(RFC_PK_RM));
    let (_, pk_e) = derive_keypair(&arr32(RFC_IKM_E));
    assert_eq!(pk_e, arr32(RFC_PK_EM));
}

#[test]
fn fr_rec_09_hpke_rfc9180_a2_seal_with_injected_ikm_reproduces_enc_and_ciphertext() {
    let s = HpkeSealer::new(FixedRng::new(&unhex(RFC_IKM_E)));
    let sealed = s
        .seal(
            &arr32(RFC_PK_RM),
            &unhex(RFC_INFO),
            &unhex(RFC_AAD0),
            &unhex(RFC_PT),
        )
        .expect("seal");
    assert_eq!(sealed.enc, unhex(RFC_PK_EM));
    assert_eq!(sealed.ciphertext, unhex(RFC_CT0));
}

#[test]
fn fr_rec_09_hpke_rfc9180_a2_open_decrypts_the_vector() {
    let o = HpkeOpener::new(arr32(RFC_SK_RM));
    assert_eq!(o.public_key(), arr32(RFC_PK_RM));
    let pt = o
        .open(
            &unhex(RFC_INFO),
            &unhex(RFC_AAD0),
            &unhex(RFC_PK_EM),
            &unhex(RFC_CT0),
        )
        .expect("open");
    assert_eq!(pt, unhex(RFC_PT));
}

#[test]
fn fr_rec_09_hpke_rfc9180_a2_wrong_info_or_aad_fails_to_open_the_vector() {
    let o = HpkeOpener::new(arr32(RFC_SK_RM));
    let enc = unhex(RFC_PK_EM);
    let ct = unhex(RFC_CT0);
    assert_eq!(
        o.open(b"other info", &unhex(RFC_AAD0), &enc, &ct),
        Err(CryptoError)
    );
    assert_eq!(
        o.open(&unhex(RFC_INFO), b"Count-1", &enc, &ct),
        Err(CryptoError)
    );
}

// ---- round trip per recipient (D-45) ----------------------------------------------------------------------

#[test]
fn fr_rec_09_hpke_round_trip_per_recipient() {
    let s = sealer(1);
    for seed in 1u8..=5 {
        let (sk, pk) = recipient(seed);
        let o = HpkeOpener::new(sk);
        assert_eq!(o.public_key(), pk);
        let aad = [seed; 32];
        let pt = format!("output for recipient {seed}").into_bytes();
        let sealed = s.seal(&pk, INFO, &aad, &pt).expect("seal");
        assert_eq!(sealed.enc.len(), 32, "X25519 enc is 32 bytes");
        assert_eq!(sealed.ciphertext.len(), pt.len() + 16, "poly1305 tag");
        assert_ne!(&sealed.ciphertext[..pt.len()], &pt[..], "not plaintext");
        assert_eq!(o.open(INFO, &aad, &sealed.enc, &sealed.ciphertext), Ok(pt));
    }
}

#[test]
fn fr_rec_09_hpke_empty_plaintext_round_trips() {
    let (sk, pk) = recipient(2);
    let sealed = sealer(2).seal(&pk, INFO, b"aad", b"").expect("seal");
    assert_eq!(sealed.ciphertext.len(), 16);
    assert_eq!(
        HpkeOpener::new(sk).open(INFO, b"aad", &sealed.enc, &sealed.ciphertext),
        Ok(Vec::new())
    );
}

#[test]
fn fr_rec_09_hpke_wrong_recipient_key_fails_to_open() {
    let (_, pk) = recipient(1);
    let (other_sk, _) = recipient(2);
    let sealed = sealer(3).seal(&pk, INFO, b"aad", b"secret").expect("seal");
    assert_eq!(
        HpkeOpener::new(other_sk).open(INFO, b"aad", &sealed.enc, &sealed.ciphertext),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_09_hpke_aad_binding_run_and_recipient_tampering_fails_to_open() {
    let (sk, pk) = recipient(1);
    let o = HpkeOpener::new(sk);
    let run = [0x11u8; 16];
    let to = [0x01u8; 16];
    let mut aad = run.to_vec();
    aad.extend_from_slice(&to);
    let sealed = sealer(4).seal(&pk, INFO, &aad, b"secret").expect("seal");
    assert!(o.open(INFO, &aad, &sealed.enc, &sealed.ciphertext).is_ok());
    // another run
    let mut other_run = aad.clone();
    other_run[0] ^= 1;
    assert_eq!(
        o.open(INFO, &other_run, &sealed.enc, &sealed.ciphertext),
        Err(CryptoError)
    );
    // another recipient id
    let mut other_to = aad.clone();
    other_to[31] ^= 1;
    assert_eq!(
        o.open(INFO, &other_to, &sealed.enc, &sealed.ciphertext),
        Err(CryptoError)
    );
    // truncated and extended aad
    assert_eq!(
        o.open(INFO, &aad[..31], &sealed.enc, &sealed.ciphertext),
        Err(CryptoError)
    );
    let mut longer = aad.clone();
    longer.push(0);
    assert_eq!(
        o.open(INFO, &longer, &sealed.enc, &sealed.ciphertext),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_09_hpke_info_binding_a_different_info_fails_to_open() {
    let (sk, pk) = recipient(1);
    let sealed = sealer(5).seal(&pk, INFO, b"aad", b"secret").expect("seal");
    assert_eq!(
        HpkeOpener::new(sk).open(
            b"factorcheck/sealed-input/v1",
            b"aad",
            &sealed.enc,
            &sealed.ciphertext
        ),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_09_hpke_tampered_ciphertext_or_enc_fails_to_open() {
    let (sk, pk) = recipient(1);
    let o = HpkeOpener::new(sk);
    let sealed = sealer(6).seal(&pk, INFO, b"aad", b"secret").expect("seal");
    for i in 0..sealed.ciphertext.len() {
        let mut ct = sealed.ciphertext.clone();
        ct[i] ^= 0x80;
        assert_eq!(o.open(INFO, b"aad", &sealed.enc, &ct), Err(CryptoError));
    }
    let mut enc = sealed.enc.clone();
    enc[0] ^= 1;
    assert_eq!(
        o.open(INFO, b"aad", &enc, &sealed.ciphertext),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_09_hpke_malformed_lengths_fail_without_panicking() {
    let (sk, pk) = recipient(1);
    let o = HpkeOpener::new(sk);
    let sealed = sealer(7).seal(&pk, INFO, b"aad", b"secret").expect("seal");
    assert_eq!(
        o.open(INFO, b"aad", &[], &sealed.ciphertext),
        Err(CryptoError)
    );
    assert_eq!(
        o.open(INFO, b"aad", &sealed.enc[..31], &sealed.ciphertext),
        Err(CryptoError)
    );
    let mut long_enc = sealed.enc.clone();
    long_enc.push(0);
    assert_eq!(
        o.open(INFO, b"aad", &long_enc, &sealed.ciphertext),
        Err(CryptoError)
    );
    assert_eq!(o.open(INFO, b"aad", &sealed.enc, &[]), Err(CryptoError));
    assert_eq!(
        o.open(INFO, b"aad", &sealed.enc, &[0u8; 15]),
        Err(CryptoError)
    );
    assert_eq!(
        o.open(INFO, b"aad", &sealed.enc, &sealed.ciphertext[..16]),
        Err(CryptoError)
    );
}

#[test]
fn fr_rec_09_hpke_all_zero_recipient_key_is_rejected() {
    // a low-order point yields an all-zero DH output, which RFC 9180 requires to abort
    let s = sealer(8);
    assert_eq!(
        s.seal(&[0u8; 32], INFO, b"aad", b"secret"),
        Err(CryptoError)
    );
}

// ---- injected RNG: deterministic and fresh per call (FR-REC-10, NFR-02) -----------------------------------

#[test]
fn fr_rec_10_hpke_same_injected_rng_gives_byte_identical_seals() {
    let (_, pk) = recipient(1);
    let a = sealer(42).seal(&pk, INFO, b"aad", b"secret").expect("a");
    let b = sealer(42).seal(&pk, INFO, b"aad", b"secret").expect("b");
    assert_eq!(a, b);
}

#[test]
fn fr_rec_10_hpke_different_rng_state_or_repeated_calls_give_fresh_encapsulation() {
    let (_, pk) = recipient(1);
    let s = sealer(42);
    let first = s.seal(&pk, INFO, b"aad", b"secret").expect("first");
    let second = s.seal(&pk, INFO, b"aad", b"secret").expect("second");
    assert_ne!(first.enc, second.enc, "the rng advances between calls");
    assert_ne!(first.ciphertext, second.ciphertext);
    let other = sealer(43)
        .seal(&pk, INFO, b"aad", b"secret")
        .expect("other");
    assert_ne!(first.enc, other.enc);
}

#[test]
fn fr_rec_10_hpke_the_ephemeral_key_comes_only_from_the_injected_rng() {
    // the first 32 rng bytes are the ephemeral ikm, so enc is predictable from them
    let (_, pk) = recipient(1);
    let ikm = [0x5au8; 32];
    let sealed = HpkeSealer::new(FixedRng::new(&ikm))
        .seal(&pk, INFO, b"aad", b"x")
        .expect("seal");
    assert_eq!(sealed.enc, derive_keypair(&ikm).1.to_vec());
}

// ---- keys (FR-ENC-03: the enclave generates its keypair at boot) ------------------------------------------

#[test]
fn fr_enc_03_hpke_generate_keypair_is_deterministic_under_an_injected_rng_and_consistent() {
    let (sk1, pk1) = generate_keypair(&mut DetRng(9));
    let (sk2, pk2) = generate_keypair(&mut DetRng(9));
    assert_eq!((sk1, pk1), (sk2, pk2));
    assert_eq!(HpkeOpener::new(sk1).public_key(), pk1);
    let (sk3, _) = generate_keypair(&mut DetRng(10));
    assert_ne!(sk1, sk3);
}

#[test]
fn fr_enc_03_hpke_generate_keypair_consumes_32_bytes_of_ikm_through_derive_keypair() {
    let ikm = [0x33u8; 32];
    assert_eq!(
        generate_keypair(&mut FixedRng::new(&ikm)),
        derive_keypair(&ikm)
    );
}

#[test]
fn fr_enc_03_hpke_a_generated_key_opens_what_was_sealed_to_its_public_key() {
    let (sk, pk) = generate_keypair(&mut DetRng(77));
    let sealed = sealer(1).seal(&pk, INFO, b"a", b"hello").expect("seal");
    assert_eq!(
        HpkeOpener::new(sk).open(INFO, b"a", &sealed.enc, &sealed.ciphertext),
        Ok(b"hello".to_vec())
    );
}

// ---- properties (fixed config, NFR-02) --------------------------------------------------------------------

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        rng_algorithm: proptest::test_runner::RngAlgorithm::ChaCha,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn fr_rec_09_hpke_prop_round_trip_for_any_plaintext_and_aad(
        seed in any::<u64>(),
        ikm in proptest::array::uniform32(any::<u8>()),
        aad in proptest::collection::vec(any::<u8>(), 0..64),
        pt in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let (sk, pk) = derive_keypair(&ikm);
        let sealed = sealer(seed).seal(&pk, INFO, &aad, &pt).expect("seal");
        let o = HpkeOpener::new(sk);
        prop_assert_eq!(o.open(INFO, &aad, &sealed.enc, &sealed.ciphertext), Ok(pt.clone()));
        let mut bad = aad.clone();
        bad.push(1);
        prop_assert_eq!(o.open(INFO, &bad, &sealed.enc, &sealed.ciphertext), Err(CryptoError));
    }

    #[test]
    fn fr_rec_09_hpke_prop_any_single_bit_flip_in_the_ciphertext_fails(
        seed in any::<u64>(),
        pt in proptest::collection::vec(any::<u8>(), 1..64),
        flip in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let (sk, pk) = recipient(3);
        let sealed = sealer(seed).seal(&pk, INFO, b"aad", &pt).expect("seal");
        let mut ct = sealed.ciphertext.clone();
        let i = flip.index(ct.len());
        ct[i] ^= 1 << bit;
        prop_assert_eq!(HpkeOpener::new(sk).open(INFO, b"aad", &sealed.enc, &ct), Err(CryptoError));
    }

    #[test]
    fn fr_rec_10_hpke_prop_equal_rng_seeds_give_equal_bytes(
        seed in any::<u64>(),
        pt in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let (_, pk) = recipient(4);
        let a = sealer(seed).seal(&pk, INFO, b"aad", &pt).expect("a");
        let b = sealer(seed).seal(&pk, INFO, b"aad", &pt).expect("b");
        prop_assert_eq!(a, b);
    }
}
