//! Attestation verification (FR-REC-02, FR-ENC-04, I11, D-s3-l3d-2, D-s3-l3d-3).
//!
//! `EnclaveAttestationVerifier` implements the `AttestationVerifier` port. It is a pure function of the
//! document, the configuration and the caller's `now`; it reads no clock and never panics on input.

mod nitro;
mod simulated;

use factorcheck_domain::shared::Instant;
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, VerifiedAttestation, VerifyError,
};
use x509_cert::der::{Decode, DecodePem, Encode};
use x509_cert::Certificate;

/// Length of a SHA-384 PCR value.
const PCR_LEN: usize = 48;

/// Domain prefix of the attestation user data (D-49.12).
pub(crate) const USER_DATA_DOMAIN: &[u8] = b"factorcheck/attestation/v1";

/// The published enclave measurement: PCR0 (image), PCR1 (kernel), PCR2 (application).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pcrs {
    /// PCR0.
    pub pcr0: [u8; PCR_LEN],
    /// PCR1.
    pub pcr1: [u8; PCR_LEN],
    /// PCR2.
    pub pcr2: [u8; PCR_LEN],
}

impl Pcrs {
    /// Parses the three published PCR values, each 96 hex characters.
    pub fn from_hex(pcr0: &str, pcr1: &str, pcr2: &str) -> Result<Pcrs, VerifyError> {
        let one = |text: &str| -> Result<[u8; PCR_LEN], VerifyError> {
            let bytes = decode_hex(text).ok_or(VerifyError::MalformedProof)?;
            bytes.try_into().map_err(|_| VerifyError::MalformedProof)
        };
        Ok(Pcrs {
            pcr0: one(pcr0)?,
            pcr1: one(pcr1)?,
            pcr2: one(pcr2)?,
        })
    }

    pub(crate) fn get(&self, index: u8) -> Option<&[u8; PCR_LEN]> {
        match index {
            0 => Some(&self.pcr0),
            1 => Some(&self.pcr1),
            2 => Some(&self.pcr2),
            _ => None,
        }
    }
}

/// Hex decoding of an even-length string of hex digits.
pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    b.chunks(2)
        .map(|p| Some(nibble(p[0])? << 4 | nibble(p[1])?))
        .collect()
}

/// The trust anchor: the published AWS Nitro root certificate (DER inside).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRoot {
    der: Vec<u8>,
}

impl TrustedRoot {
    /// Loads the root from DER.
    pub fn from_der(der: Vec<u8>) -> Result<TrustedRoot, VerifyError> {
        Certificate::from_der(&der).map_err(|_| VerifyError::MalformedProof)?;
        Ok(TrustedRoot { der })
    }

    /// Loads the root from PEM (as AWS publishes it).
    pub fn from_pem(pem: &str) -> Result<TrustedRoot, VerifyError> {
        let cert =
            Certificate::from_pem(pem.as_bytes()).map_err(|_| VerifyError::MalformedProof)?;
        let der = cert.to_der().map_err(|_| VerifyError::MalformedProof)?;
        Ok(TrustedRoot { der })
    }

    pub(crate) fn certificate(&self) -> Result<Certificate, VerifyError> {
        Certificate::from_der(&self.der).map_err(|_| VerifyError::MalformedProof)
    }
}

/// Verifier configuration (FR-REC-02, FR-REC-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierConfig {
    /// The only trust anchor.
    pub root: TrustedRoot,
    /// The published measurement PCR0 to PCR2 must equal.
    pub pcrs: Pcrs,
    /// Whether a simulated attestation is accepted (FR-REC-09, I11); false by default in production.
    pub accept_simulated_enclave: bool,
}

/// Verifies Nitro and (when configured) simulated attestation documents.
#[derive(Debug, Clone)]
pub struct EnclaveAttestationVerifier {
    config: VerifierConfig,
}

impl EnclaveAttestationVerifier {
    /// Builds a verifier from its configuration.
    pub fn new(config: VerifierConfig) -> Self {
        EnclaveAttestationVerifier { config }
    }
}

impl AttestationVerifier for EnclaveAttestationVerifier {
    fn verify(
        &self,
        doc: &AttestationDoc,
        now: Instant,
    ) -> Result<VerifiedAttestation, VerifyError> {
        match doc.kind {
            AttestationKind::Simulated => {
                if !self.config.accept_simulated_enclave {
                    return Err(VerifyError::SimulatedNotAccepted);
                }
                simulated::verify(doc.document.as_slice())
            }
            AttestationKind::Nitro => nitro::verify(&self.config, doc.document.as_slice(), now),
        }
    }
}
