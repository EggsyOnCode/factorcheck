//! Test-only key dealer (D-08): splits a whole PRF key into three Shamir shares (2-of-3). Real deployments never
//! hold the whole key in one place; this module exists only so tests and local demos can build operators.
//! Compiled only with the `dev-dealer` feature, never in a deployment build.

use crate::{KeyShare, KeyShareError};
use curve25519_dalek::scalar::Scalar;
use factorcheck_ports::OperatorIndex;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Printed to stderr on every dealing.
pub const DEALER_WARNING: &str =
    "WARNING: the dev dealer is test-only. It holds the whole key in one process; \
in a real deployment no single party ever holds the whole key.";

/// Deals a degree-1 polynomial `s(x) = secret + slope * x` at x = 1, 2, 3.
pub fn deal_2_of_3<R: RngCore + CryptoRng + ?Sized>(
    whole_key: &[u8; 32],
    rng: &mut R,
) -> Result<[KeyShare; 3], KeyShareError> {
    eprintln!("{DEALER_WARNING}");
    let secret: Option<Scalar> = Scalar::from_canonical_bytes(*whole_key).into();
    let secret = match secret {
        Some(s) if s != Scalar::ZERO => s,
        _ => return Err(KeyShareError::InvalidScalar),
    };
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let slope = Scalar::from_bytes_mod_order_wide(&wide);
    wide.zeroize();
    let share = |x: u8| {
        let value = secret + slope * Scalar::from(u64::from(x));
        KeyShare::from_bytes(OperatorIndex(x), value.to_bytes())
    };
    Ok([share(1)?, share(2)?, share(3)?])
}
