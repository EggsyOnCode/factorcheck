//! The operator's key share (FR-REG-01): a ristretto255 scalar, zeroized on drop, never printed.

use curve25519_dalek::scalar::Scalar;
use factorcheck_ports::OperatorIndex;
use voprf::{Ristretto255, VoprfServer};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Why a share was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyShareError {
    /// Operator index 0 is not an evaluation point.
    ZeroIndex,
    /// The scalar is zero or not in canonical form.
    InvalidScalar,
}

/// One operator's share of the PRF key (secret); never printable by design (NFR-04, NFR-05).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyShare {
    #[zeroize(skip)]
    index: u8,
    scalar: [u8; 32],
}

impl KeyShare {
    /// Wraps a canonical, non-zero scalar for operator `index` (1 to 255).
    pub fn from_bytes(index: OperatorIndex, scalar: [u8; 32]) -> Result<KeyShare, KeyShareError> {
        if index.0 == 0 {
            return Err(KeyShareError::ZeroIndex);
        }
        let parsed: Option<Scalar> = Scalar::from_canonical_bytes(scalar).into();
        match parsed {
            Some(s) if s != Scalar::ZERO => Ok(KeyShare {
                index: index.0,
                scalar,
            }),
            _ => Err(KeyShareError::InvalidScalar),
        }
    }

    /// The operator index (Lagrange evaluation point).
    pub fn index(&self) -> OperatorIndex {
        OperatorIndex(self.index)
    }

    /// Compressed ristretto255 public key of the share.
    pub fn public_key(&self) -> [u8; 32] {
        self.server().get_public_key().compress().to_bytes()
    }

    /// The voprf crate server with this share as its key; blinding evaluation and proofs come from the crate.
    pub(crate) fn server(&self) -> VoprfServer<Ristretto255> {
        // The scalar was validated in `from_bytes`, so the crate accepts it.
        VoprfServer::<Ristretto255>::new_with_key(&self.scalar)
            .unwrap_or_else(|_| unreachable!("share validated at construction"))
    }
}
