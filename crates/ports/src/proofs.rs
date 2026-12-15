//! Content-addressed proof store (SRS 7.2; FR-ZK-05, FR-SRC-01; D-14).

use crate::error::PortError;
use factorcheck_domain::shared::{HexBytes, ProofRef};

/// Immutable blobs of raw proofs (presentations, signed messages, export files) keyed by the SHA-256 of their
/// bytes (FR-ZK-05). Separate from `Tx` on purpose: a blob is immutable and keyed by its content, so `put` is
/// idempotent and an orphan blob left by a rolled-back transaction is harmless. The `EvidenceRecord` holds
/// only the `ProofRef`.
pub trait ProofStore {
    /// Stores `bytes` and returns their `ProofRef`; storing the same bytes again returns the same reference.
    fn put(&self, bytes: &HexBytes) -> Result<ProofRef, PortError>;
    /// Loads the bytes of a reference; `None` if unknown. The adapter re-hashes on read and returns
    /// `PortError::Integrity` on a mismatch.
    fn get(&self, proof_ref: &ProofRef) -> Result<Option<HexBytes>, PortError>;
}
