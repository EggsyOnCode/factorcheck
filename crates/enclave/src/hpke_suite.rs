//! Real HPKE sealing and opening (D-41, D-45): RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//! ChaCha20-Poly1305. Test-author scaffold: every body is `todo!()`, owned by lane s3-l3chpke.

use crate::{CryptoError, Opener, Sealed, Sealer};
use rand_core::{CryptoRng, RngCore};

/// Seals to a recipient X25519 public key; all encapsulation randomness comes from the injected RNG.
pub struct HpkeSealer<R> {
    _rng: R,
}

impl<R: RngCore + CryptoRng> HpkeSealer<R> {
    /// Builds a sealer over an injected RNG.
    pub fn new(rng: R) -> Self {
        let _ = rng;
        todo!("lane s3-l3chpke")
    }
}

impl<R: RngCore + CryptoRng> Sealer for HpkeSealer<R> {
    fn seal(
        &self,
        recipient_pk: &[u8; 32],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, CryptoError> {
        let _ = (recipient_pk, info, aad, plaintext);
        todo!("lane s3-l3chpke")
    }
}

/// Opens with an X25519 secret key (the enclave's for inputs, a participant's reply key for outputs).
pub struct HpkeOpener {
    _secret: [u8; 32],
}

impl HpkeOpener {
    /// Builds an opener over a 32-byte X25519 secret key.
    pub fn new(secret_key: [u8; 32]) -> Self {
        let _ = secret_key;
        todo!("lane s3-l3chpke")
    }

    /// The matching X25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        todo!("lane s3-l3chpke")
    }
}

impl Opener for HpkeOpener {
    fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = (info, aad, enc, ciphertext);
        todo!("lane s3-l3chpke")
    }
}

/// RFC 9180 `DeriveKeyPair` for DHKEM(X25519, HKDF-SHA256): `(secret_key, public_key)` from 32 bytes of ikm.
pub fn derive_keypair(ikm: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let _ = ikm;
    todo!("lane s3-l3chpke")
}

/// Generates a keypair by drawing 32 bytes of ikm from the injected RNG and calling [`derive_keypair`].
pub fn generate_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> ([u8; 32], [u8; 32]) {
    let _ = rng;
    todo!("lane s3-l3chpke")
}
