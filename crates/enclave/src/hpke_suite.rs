//! Real HPKE sealing and opening (D-41, D-45): RFC 9180 base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//! ChaCha20-Poly1305, through the `hpke` crate.

use crate::{CryptoError, Opener, Sealed, Sealer};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable};
use rand_core::{CryptoRng, RngCore};
use std::sync::Mutex;

type Kem = X25519HkdfSha256;
type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

/// Seals to a recipient X25519 public key; all encapsulation randomness comes from the injected RNG.
pub struct HpkeSealer<R> {
    rng: Mutex<R>,
}

impl<R: RngCore + CryptoRng> HpkeSealer<R> {
    /// Builds a sealer over an injected RNG.
    pub fn new(rng: R) -> Self {
        Self {
            rng: Mutex::new(rng),
        }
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
        let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient_pk).map_err(|_| CryptoError)?;
        let mut rng = self.rng.lock().unwrap_or_else(|e| e.into_inner());
        let (enc, ciphertext) = hpke::single_shot_seal::<Aead, Kdf, Kem, _>(
            &OpModeS::Base,
            &pk,
            info,
            plaintext,
            aad,
            &mut *rng,
        )
        .map_err(|_| CryptoError)?;
        Ok(Sealed {
            enc: enc.to_bytes().to_vec(),
            ciphertext,
        })
    }
}

/// Opens with an X25519 secret key (the enclave's for inputs, a participant's reply key for outputs).
pub struct HpkeOpener {
    secret: [u8; 32],
}

impl HpkeOpener {
    /// Builds an opener over a 32-byte X25519 secret key.
    pub fn new(secret_key: [u8; 32]) -> Self {
        Self { secret: secret_key }
    }

    /// The matching X25519 public key.
    pub fn public_key(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        if let Ok(sk) = <Kem as KemTrait>::PrivateKey::from_bytes(&self.secret) {
            out.copy_from_slice(&Kem::sk_to_pk(&sk).to_bytes());
        }
        out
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
        let sk =
            <Kem as KemTrait>::PrivateKey::from_bytes(&self.secret).map_err(|_| CryptoError)?;
        let enc = <Kem as KemTrait>::EncappedKey::from_bytes(enc).map_err(|_| CryptoError)?;
        hpke::single_shot_open::<Aead, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info, ciphertext, aad)
            .map_err(|_| CryptoError)
    }
}

/// RFC 9180 `DeriveKeyPair` for DHKEM(X25519, HKDF-SHA256): `(secret_key, public_key)` from 32 bytes of ikm.
pub fn derive_keypair(ikm: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let (sk, pk) = Kem::derive_keypair(ikm);
    let mut s = [0u8; 32];
    let mut p = [0u8; 32];
    s.copy_from_slice(&sk.to_bytes());
    p.copy_from_slice(&pk.to_bytes());
    (s, p)
}

/// Generates a keypair by drawing 32 bytes of ikm from the injected RNG and calling [`derive_keypair`].
pub fn generate_keypair<R: RngCore + CryptoRng>(rng: &mut R) -> ([u8; 32], [u8; 32]) {
    let mut ikm = [0u8; 32];
    rng.fill_bytes(&mut ikm);
    derive_keypair(&ikm)
}
