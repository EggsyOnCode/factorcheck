//! Factor and enclave side of the threshold VOPRF (FR-REG-02, FR-REG-03, I5, D-08).
//!
//! The invoice key is blinded once with the `voprf` crate, the blinded element goes to every operator, each
//! evaluation is verified against that operator's *published* share public key, failures are discarded, and the
//! surviving evaluations (at least [`THRESHOLD`]) are combined and finalized by `factorcheck-voprf-threshold`.
#![forbid(unsafe_code)]

mod cosigner;

pub use cosigner::HttpCoSigner;
pub use factorcheck_voprf_threshold::*;

use factorcheck_domain::shared::{InvoiceKey, KeyEpoch, Tag};
use factorcheck_ports::{
    BlindedElement, EnclaveIntentToken, IntentToken, OperatorIndex, OprfOperator, SharePublicKey,
};
use rand_core::{CryptoRng, RngCore};

/// Operators needed to derive a tag (2 of 3, FR-REG-01).
pub const THRESHOLD: usize = 2;

/// An operator together with the share public key published for it (FR-REG-01).
pub struct OperatorEndpoint<'a> {
    /// The operator to call.
    pub operator: &'a dyn OprfOperator,
    /// Its published share key; proofs are verified against this, never against what the operator returns.
    pub published: SharePublicKey,
}

/// The principal's intent for the evaluation.
#[derive(Debug, Clone, Copy)]
pub enum Intent<'a> {
    /// A factor's registration intent (FR-REG-05).
    Factor(&'a IntentToken),
    /// An enclave run intent (D-43).
    Enclave(&'a EnclaveIntentToken),
}

/// A derived tag and which operators contributed.
#[derive(Debug)]
pub struct DerivedTag {
    /// The tag (first 32 bytes of the PRF output, D-s2-l2c-3).
    pub tag: Tag,
    /// Operators whose evaluations verified and were combined, in endpoint order.
    pub used: Vec<OperatorIndex>,
    /// Operators whose evaluation failed DLEQ verification (discarded, I5).
    pub discarded: Vec<OperatorIndex>,
    /// Operators that returned a port error.
    pub failed: Vec<OperatorIndex>,
}

/// Why no tag could be derived.
#[derive(Debug)]
pub enum TagError {
    /// Fewer than [`THRESHOLD`] evaluations verified.
    InsufficientShares {
        /// Number of evaluations that verified.
        verified: usize,
        /// Operators whose evaluation failed DLEQ verification.
        discarded: Vec<OperatorIndex>,
    },
    /// The invoice key could not be blinded.
    Blind,
}

/// Derives the tag of `invoice_key` for `epoch` from the operators.
pub fn derive_tag<R: RngCore + CryptoRng>(
    invoice_key: &InvoiceKey,
    epoch: KeyEpoch,
    intent: Intent<'_>,
    endpoints: &[OperatorEndpoint<'_>],
    rng: &mut R,
) -> Result<DerivedTag, TagError> {
    let input = invoice_key.as_bytes();
    let blinded = Client::blind(input, rng).map_err(|_| TagError::Blind)?;
    let wire: [u8; 32] = blinded
        .message
        .serialize()
        .as_slice()
        .try_into()
        .map_err(|_| TagError::Blind)?;
    let blinded_element = BlindedElement(wire);

    let mut verified = Vec::new();
    let mut used = Vec::new();
    let mut discarded = Vec::new();
    let mut failed = Vec::new();
    for endpoint in endpoints {
        let index = endpoint.published.operator;
        let answer = match intent {
            Intent::Factor(token) => endpoint.operator.evaluate(token, &blinded_element),
            Intent::Enclave(token) => endpoint.operator.evaluate_for_run(token, &blinded_element),
        };
        let Ok((evaluated, proof)) = answer else {
            failed.push(index);
            continue;
        };
        let evaluation = ShareEvaluation {
            operator: index.0,
            evaluated: evaluated.0,
            proof: proof.0,
        };
        match verify_share(input, &blinded.state, &evaluation, &endpoint.published.key) {
            Ok(share) => {
                verified.push(share);
                used.push(index);
            }
            Err(_) => discarded.push(index),
        }
    }
    if verified.len() < THRESHOLD {
        return Err(TagError::InsufficientShares {
            verified: verified.len(),
            discarded,
        });
    }
    let output =
        combine_and_finalize(input, &blinded.state, &verified, THRESHOLD).map_err(|_| {
            TagError::InsufficientShares {
                verified: verified.len(),
                discarded: discarded.clone(),
            }
        })?;
    let mut value = [0u8; 32];
    value.copy_from_slice(&output[..32]);
    Ok(DerivedTag {
        tag: Tag::new(value, epoch),
        used,
        discarded,
        failed,
    })
}
