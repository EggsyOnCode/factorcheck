//! Shared fixtures. Test-only Shamir splitting lives here (D-08: production Shamir is the dev dealer only).

use curve25519_dalek::scalar::Scalar;
use factorcheck_voprf_threshold::{Client, ShareEvaluation};
use rand_core::{CryptoRng, RngCore};
use voprf::{BlindedElement, Ristretto255, VoprfServer};

/// Deterministic generator for tests (NFR-02). `CryptoRng` marker is test-only.
pub struct DetRng(u64);

impl DetRng {
    pub fn new(seed: u64) -> DetRng {
        DetRng(seed)
    }
}

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

pub fn random_scalar(rng: &mut DetRng) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Shamir split with a degree `threshold - 1` polynomial; returns `(index, share)` for indices 1..=n.
pub fn shamir_split(
    secret: Scalar,
    threshold: usize,
    n: u8,
    rng: &mut DetRng,
) -> Vec<(u8, Scalar)> {
    let mut coefficients = vec![secret];
    for _ in 1..threshold {
        coefficients.push(random_scalar(rng));
    }
    (1..=n)
        .map(|x| {
            let xs = Scalar::from(u64::from(x));
            let mut acc = Scalar::ZERO;
            for c in coefficients.iter().rev() {
                acc = acc * xs + c;
            }
            (x, acc)
        })
        .collect()
}

pub fn server_for(key: &Scalar) -> VoprfServer<Ristretto255> {
    VoprfServer::<Ristretto255>::new_with_key(key.as_bytes()).expect("canonical non-zero scalar")
}

pub fn public_key_of(server: &VoprfServer<Ristretto255>) -> [u8; 32] {
    server.get_public_key().compress().to_bytes()
}

/// Blinds `input`; returns the client state and the 32-byte blinded element.
pub fn blind(input: &[u8], rng: &mut DetRng) -> (Client, [u8; 32]) {
    let result = Client::blind(input, rng).expect("blind");
    let bytes: [u8; 32] = result
        .message
        .serialize()
        .as_slice()
        .try_into()
        .expect("32 bytes");
    (result.state, bytes)
}

/// One operator's evaluation produced by the voprf crate server (operator index `operator`).
pub fn evaluate(
    operator: u8,
    server: &VoprfServer<Ristretto255>,
    blinded: &[u8; 32],
    rng: &mut DetRng,
) -> ShareEvaluation {
    let element = BlindedElement::<Ristretto255>::deserialize(blinded).expect("valid element");
    let result = server.blind_evaluate(rng, &element);
    ShareEvaluation {
        operator,
        evaluated: result
            .message
            .serialize()
            .as_slice()
            .try_into()
            .expect("32 bytes"),
        proof: result
            .proof
            .serialize()
            .as_slice()
            .try_into()
            .expect("64 bytes"),
    }
}

/// Reference output of the voprf crate for a whole key (single operator, standard VOPRF mode).
pub fn reference_output(
    input: &[u8],
    client: &Client,
    server: &VoprfServer<Ristretto255>,
    blinded: &[u8; 32],
    rng: &mut DetRng,
) -> [u8; 64] {
    let element = BlindedElement::<Ristretto255>::deserialize(blinded).expect("valid element");
    let result = server.blind_evaluate(rng, &element);
    let out = client
        .finalize(
            input,
            &result.message,
            &result.proof,
            server.get_public_key(),
        )
        .expect("reference finalize");
    out.as_slice().try_into().expect("64 bytes")
}

pub fn hex_decode(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "even hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

pub fn array64(bytes: &[u8]) -> [u8; 64] {
    bytes.try_into().expect("64 bytes")
}
