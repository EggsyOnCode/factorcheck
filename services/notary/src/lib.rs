//! Local TLSNotary notary service (lane L3b, FR-ZK-01, FR-ZK-03).
//!
//! Test-author skeleton (provisional D-s3-l3b-2): signatures only, bodies `todo!()`; the implementer replaces
//! them. The notary signs attestations with an ed25519 key derived from `signing_seed`, so the public key fits
//! the frozen `Expectation::notary_key: Ed25519PublicKey` (D-s3-l3b-3).

use std::net::SocketAddr;

/// Notary configuration (process configuration, D-49.13).
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// ed25519 seed (RFC 8032 private key bytes) of the attestation signing key.
    pub signing_seed: [u8; 32],
}

/// A running notary. Dropping it without `shutdown` must not leave the process hanging.
pub struct Server {
    _private: (),
}

impl Server {
    /// Binds 127.0.0.1 and serves TLSNotary sessions. `Err` for a taken port.
    pub fn start(_config: Config) -> std::io::Result<Server> {
        todo!("L3b: start the notary")
    }

    /// Bound address.
    pub fn addr(&self) -> SocketAddr {
        todo!("L3b: notary addr")
    }

    /// ed25519 public key (32 bytes) matching `Config::signing_seed`.
    pub fn public_key(&self) -> [u8; 32] {
        todo!("L3b: notary public key")
    }

    /// Stops the service; returns when the port refuses connections.
    pub fn shutdown(self) {
        todo!("L3b: notary shutdown")
    }
}

/// Binary entry: `factorcheck-notary --port <n> --seed-hex <64 hex chars>`. Prints `listening <addr>` then
/// `public_key <hex>` and serves until killed; exit code 2 for bad or missing arguments.
pub fn run(_args: &[String]) -> i32 {
    todo!("L3b: notary binary")
}
