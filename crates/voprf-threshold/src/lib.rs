//! Threshold VOPRF client side (FR-REG-02, FR-REG-03, D-08).
//!
//! Operators evaluate with the `voprf` crate's server and a Shamir share as key. This crate only holds the
//! three in-house pieces D-08 allows: DLEQ verification via the crate's client `finalize` (called once per
//! share, output discarded), Lagrange combination of ristretto255 points, and the RFC 9497 Finalize hash over
//! the combined unblinded element. All group and scalar arithmetic is `curve25519-dalek`.
#![forbid(unsafe_code)]

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use voprf::{EvaluationElement, Proof, Ristretto255};
use zeroize::Zeroize;

/// The VOPRF client state for ristretto255-SHA512 (blinding comes from the `voprf` crate).
pub type Client = voprf::VoprfClient<voprf::Ristretto255>;

/// Errors of the threshold combination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ThresholdError {
    /// The DLEQ proof did not verify against the operator's share public key.
    #[error("DLEQ proof verification failed")]
    ProofVerification,
    /// Fewer verified shares than the threshold.
    #[error("insufficient verified shares")]
    InsufficientShares,
    /// The same operator index appeared twice.
    #[error("duplicate operator index")]
    DuplicateOperator,
    /// A point, scalar or proof did not decode.
    #[error("invalid encoding")]
    InvalidEncoding,
    /// Operator index 0 is not a valid share index.
    #[error("invalid operator index")]
    InvalidIndex,
}

/// One operator's response: evaluated element and DLEQ proof (wire form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareEvaluation {
    /// Operator index (1-based Shamir x coordinate).
    pub operator: u8,
    /// Compressed evaluated element.
    pub evaluated: [u8; 32],
    /// Serialized DLEQ proof.
    pub proof: [u8; 64],
}

/// An evaluation whose proof verified against the operator's share public key. Only `verify_share` builds it.
#[derive(Debug, Clone)]
pub struct VerifiedShare {
    operator: u8,
    element: RistrettoPoint,
}

impl VerifiedShare {
    /// The operator that produced this share.
    pub fn operator(&self) -> u8 {
        self.operator
    }
}

/// Verifies `evaluation` against `share_pk` (the operator's published share public key).
pub fn verify_share(
    input: &[u8],
    client: &Client,
    evaluation: &ShareEvaluation,
    share_pk: &[u8; 32],
) -> Result<VerifiedShare, ThresholdError> {
    if evaluation.operator == 0 {
        return Err(ThresholdError::InvalidIndex);
    }
    let pk = CompressedRistretto(*share_pk)
        .decompress()
        .ok_or(ThresholdError::InvalidEncoding)?;
    let element = CompressedRistretto(evaluation.evaluated)
        .decompress()
        .ok_or(ThresholdError::InvalidEncoding)?;
    let message = EvaluationElement::<Ristretto255>::deserialize(&evaluation.evaluated)
        .map_err(|_| ThresholdError::InvalidEncoding)?;
    let proof = Proof::<Ristretto255>::deserialize(&evaluation.proof)
        .map_err(|_| ThresholdError::InvalidEncoding)?;
    client
        .finalize(input, &message, &proof, pk)
        .map_err(|e| match e {
            voprf::Error::ProofVerification => ThresholdError::ProofVerification,
            _ => ThresholdError::InvalidEncoding,
        })?;
    Ok(VerifiedShare {
        operator: evaluation.operator,
        element,
    })
}

/// Lagrange coefficients at zero for the given distinct, non-zero operator indices.
pub fn lagrange_coefficients_at_zero(indices: &[u8]) -> Result<Vec<Scalar>, ThresholdError> {
    if indices.is_empty() {
        return Err(ThresholdError::InsufficientShares);
    }
    if indices.contains(&0) {
        return Err(ThresholdError::InvalidIndex);
    }
    for (i, a) in indices.iter().enumerate() {
        if indices[..i].contains(a) {
            return Err(ThresholdError::DuplicateOperator);
        }
    }
    let xs: Vec<Scalar> = indices
        .iter()
        .map(|&i| Scalar::from(u64::from(i)))
        .collect();
    Ok(xs
        .iter()
        .enumerate()
        .map(|(i, xi)| {
            let mut num = Scalar::ONE;
            let mut den = Scalar::ONE;
            for (j, xj) in xs.iter().enumerate() {
                if i != j {
                    num *= xj;
                    den *= xj - xi;
                }
            }
            num * den.invert()
        })
        .collect())
}

/// RFC 9497 Finalize over an unblinded element:
/// `SHA-512(I2OSP(len(input),2) || input || I2OSP(32,2) || element || "Finalize")`.
pub fn finalize_hash(input: &[u8], unblinded: &[u8; 32]) -> [u8; 64] {
    let mut hasher = Sha512::new();
    // Inputs longer than u16::MAX are rejected upstream by the voprf crate's blinding; saturate defensively.
    let len = u16::try_from(input.len()).unwrap_or(u16::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(input);
    hasher.update(32u16.to_be_bytes());
    hasher.update(unblinded);
    hasher.update(b"Finalize");
    hasher.finalize().into()
}

/// Combines at least `threshold` verified shares and finalizes the PRF output.
pub fn combine_and_finalize(
    input: &[u8],
    client: &Client,
    shares: &[VerifiedShare],
    threshold: usize,
) -> Result<[u8; 64], ThresholdError> {
    if threshold == 0 {
        return Err(ThresholdError::InsufficientShares);
    }
    let indices: Vec<u8> = shares.iter().map(VerifiedShare::operator).collect();
    for (i, a) in indices.iter().enumerate() {
        if indices[..i].iter().any(|b| bool::from(a.ct_eq(b))) {
            return Err(ThresholdError::DuplicateOperator);
        }
    }
    if shares.len() < threshold {
        return Err(ThresholdError::InsufficientShares);
    }
    let lambdas = lagrange_coefficients_at_zero(&indices)?;
    let combined: RistrettoPoint = shares
        .iter()
        .zip(&lambdas)
        .map(|(s, l)| s.element * l)
        .sum();
    let mut serialized = client.serialize();
    let mut blind_bytes = [0u8; 32];
    blind_bytes.copy_from_slice(&serialized[..32]);
    serialized.as_mut_slice().zeroize();
    let blind: Option<Scalar> = Scalar::from_canonical_bytes(blind_bytes).into();
    blind_bytes.zeroize();
    let blind = blind.ok_or(ThresholdError::InvalidEncoding)?;
    let unblinded = (combined * blind.invert()).compress().to_bytes();
    Ok(finalize_hash(input, &unblinded))
}
