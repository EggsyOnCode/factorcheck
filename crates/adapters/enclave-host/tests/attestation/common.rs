//! Shared fixtures for the attestation verifier tests (L3d). Test code only.
//!
//! Expected API of `factorcheck_enclave_host::attestation` (see the L3d red commit message):
//!   `Pcrs { pcr0, pcr1, pcr2: [u8; 48] }`, `TrustedRoot::{from_der, from_pem}`,
//!   `VerifierConfig { root, pcrs, accept_simulated_enclave }`, `EnclaveAttestationVerifier::new(config)`
//!   implementing `factorcheck_ports::AttestationVerifier`.

use factorcheck_domain::shared::{HexBytes, Instant};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, VerifiedAttestation, VerifyError,
};
use factorcheck_testkit::nitro::{FakeNitroPki, NitroDocSpec, PCR_LEN};

pub const PCR0: [u8; PCR_LEN] = [0x10; PCR_LEN];
pub const PCR1: [u8; PCR_LEN] = [0x20; PCR_LEN];
pub const PCR2: [u8; PCR_LEN] = [0x30; PCR_LEN];
pub const HPKE: [u8; 32] = [0xaa; 32];
pub const SIGNING_SEED: [u8; 32] = [0x55; 32];

/// 2027-01-15T00:00:00Z, inside the default fake PKI validity (2026 to 2036).
pub fn now() -> Instant {
    Instant::from_millis(1_800_000_000_000)
}

pub fn signing_pub() -> [u8; 32] {
    factorcheck_testkit::nitro::ed25519_public(&SIGNING_SEED)
}

pub fn pcrs() -> Pcrs {
    Pcrs {
        pcr0: PCR0,
        pcr1: PCR1,
        pcr2: PCR2,
    }
}

pub fn pki() -> FakeNitroPki {
    FakeNitroPki::new(42)
}

pub fn config(pki: &FakeNitroPki, accept_simulated_enclave: bool) -> VerifierConfig {
    VerifierConfig {
        root: TrustedRoot::from_der(pki.root_der()).expect("fake root parses"),
        pcrs: pcrs(),
        accept_simulated_enclave,
    }
}

pub fn verifier(pki: &FakeNitroPki) -> EnclaveAttestationVerifier {
    EnclaveAttestationVerifier::new(config(pki, false))
}

pub fn spec() -> NitroDocSpec {
    NitroDocSpec::new([PCR0, PCR1, PCR2], &HPKE, &signing_pub())
}

pub fn nitro_doc(bytes: Vec<u8>) -> AttestationDoc {
    AttestationDoc {
        kind: AttestationKind::Nitro,
        document: HexBytes::new(bytes),
    }
}

pub fn simulated_doc(bytes: Vec<u8>) -> AttestationDoc {
    AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(bytes),
    }
}

pub fn verify_nitro(
    v: &EnclaveAttestationVerifier,
    bytes: Vec<u8>,
) -> Result<VerifiedAttestation, VerifyError> {
    v.verify(&nitro_doc(bytes), now())
}
