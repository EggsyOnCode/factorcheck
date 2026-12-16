//! zkTLS adapter: TLSNotary prover and presentation verifier (lane L3b; FR-ZK-01 to FR-ZK-05, FR-SRC-06,
//! FR-SRC-07; D-15, D-44). The signatures follow the test-author skeleton of D-s3-l3b-2.

mod document;
mod ed25519;
mod envelope;
pub mod jsonpath;
mod mapping;
mod presentation;
mod prover;

pub use document::{DocumentRequest, DocumentVerifier, VerifiedDocument, CREDENTIAL_ELEMENTS};
pub use mapping::FactMapping;
pub use presentation::{inspect, PresentationInfo, PresentationVerifier};
pub use prover::{ProveRequest, Prover, ProverConfig};

/// The pinned TLSNotary release (D-s3-l3b-1, D-15, NFR-04).
pub const TLSN_RELEASE: &str = "v0.1.0-beta.1";
