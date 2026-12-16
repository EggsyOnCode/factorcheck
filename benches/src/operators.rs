//! Three real threshold VOPRF operators, each behind its own loopback HTTP server (the same service wiring the
//! node uses: `factorcheck_operator::http::handle` behind `factorcheck_http::Server`).

use crate::support::{setup, BenchRng, WallClock};
use crate::BenchError;
use curve25519_dalek::scalar::Scalar;
use factorcheck_domain::shared::{
    Ed25519PublicKey, FactorPseudonym, Instant, KeyEpoch, ParticipantId, ProgramId,
};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_http::{HttpRequest, HttpResponse, Server};
use factorcheck_operator::http::handle;
use factorcheck_operator::{KeyShare, Operator, OperatorConfig};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, OperatorIndex, ParticipantKeys,
    PortError, VerifiedAttestation, VerifyError,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

/// The test certificate authority of the repository's fixtures: the trust root the simulated attestation
/// verifier is built with (a Nitro document never reaches it).
pub(crate) const FIXTURE_ROOT_PEM: &str = include_str!("../../testdata/presentations/ca.pem");

/// The pseudonym keys of the factors the operators know.
#[derive(Clone, Default)]
pub(crate) struct BenchKeys(pub(crate) BTreeMap<[u8; 16], Ed25519PublicKey>);

impl ParticipantKeys for BenchKeys {
    fn signing_key(
        &self,
        _participant: &ParticipantId,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }

    fn pseudonym_key(
        &self,
        _program: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(self.0.get(factor.as_bytes()).copied())
    }
}

/// The real attestation verifier with simulated attestations accepted and every Nitro document refused.
pub(crate) struct SimulatedOnlyAttestation {
    inner: EnclaveAttestationVerifier,
}

impl SimulatedOnlyAttestation {
    pub(crate) fn new() -> Result<SimulatedOnlyAttestation, BenchError> {
        let root = TrustedRoot::from_pem(FIXTURE_ROOT_PEM)
            .map_err(|e| setup("attestation trust root", e))?;
        Ok(SimulatedOnlyAttestation {
            inner: EnclaveAttestationVerifier::new(VerifierConfig {
                root,
                pcrs: Pcrs {
                    pcr0: [0; 48],
                    pcr1: [0; 48],
                    pcr2: [0; 48],
                },
                accept_simulated_enclave: true,
            }),
        })
    }
}

impl AttestationVerifier for SimulatedOnlyAttestation {
    fn verify(
        &self,
        doc: &AttestationDoc,
        now: Instant,
    ) -> Result<VerifiedAttestation, VerifyError> {
        if doc.kind != AttestationKind::Simulated {
            return Err(VerifyError::AttestationChainInvalid);
        }
        self.inner.verify(doc, now)
    }
}

/// The whole key and its three degree-1 Shamir shares (x = 1, 2, 3) from a seeded secret scalar (the
/// operators' key shares). The whole key lets a benchmark compute the expected tag of an invoice directly.
pub(crate) fn deal(rng: &mut BenchRng) -> ([u8; 32], [[u8; 32]; 3]) {
    let secret = Scalar::from_bytes_mod_order(rng.bytes32());
    let slope = Scalar::from_bytes_mod_order(rng.bytes32());
    (
        secret.to_bytes(),
        [1u64, 2, 3].map(|x| (secret + slope * Scalar::from(x)).to_bytes()),
    )
}

/// Three running operators on loopback ports.
pub(crate) struct Operators {
    servers: Vec<Server>,
    pub(crate) addrs: [SocketAddr; 3],
    pub(crate) epoch: KeyEpoch,
}

impl Operators {
    pub(crate) fn start(
        keys: &BenchKeys,
        shares: &[[u8; 32]; 3],
        seed: u64,
    ) -> Result<Operators, BenchError> {
        let epoch = KeyEpoch::new(1);
        let mut servers: Vec<Server> = Vec::new();
        let mut addrs = Vec::new();
        for (i, scalar) in shares.iter().enumerate() {
            let index = u8::try_from(i + 1).map_err(|_| setup("operator index", i))?;
            let share = KeyShare::from_bytes(OperatorIndex(index), *scalar)
                .map_err(|e| setup("key share", e))?;
            let operator = Arc::new(Operator::new(
                OperatorConfig::new(ProgramId::from_bytes([0u8; 32])),
                epoch,
                share,
                keys.clone(),
                WallClock,
                SimulatedOnlyAttestation::new()?,
                BenchRng::new("operator", seed * 10 + u64::from(index)),
            ));
            let handler = Arc::new(move |request: HttpRequest| {
                let path = request.target.split('?').next().unwrap_or("");
                let answer = handle(operator.as_ref(), &request.method, path, &request.body);
                HttpResponse {
                    status: answer.status,
                    headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                    body: answer.body.into_bytes(),
                }
            });
            match Server::start_with(handler, SocketAddr::from(([127, 0, 0, 1], 0))) {
                Ok(server) => {
                    addrs.push(server.addr());
                    servers.push(server);
                }
                Err(error) => {
                    servers.into_iter().for_each(Server::shutdown);
                    return Err(setup("operator server", error.kind()));
                }
            }
        }
        let addrs: [SocketAddr; 3] = addrs
            .try_into()
            .map_err(|_| setup("operator addresses", "not three"))?;
        Ok(Operators {
            servers,
            addrs,
            epoch,
        })
    }
}

impl Drop for Operators {
    fn drop(&mut self) {
        self.servers.drain(..).for_each(Server::shutdown);
    }
}
