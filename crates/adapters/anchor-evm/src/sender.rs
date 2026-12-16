//! The transaction sender key: pays gas only, is never an operator anchor key, is never printed.

use std::path::Path;

use alloy::primitives::B256;
use alloy::signers::local::PrivateKeySigner;
use factorcheck_ports::PortError;

/// Transaction sender key (pays gas only; NOT an operator anchor key). `Debug` never prints the key.
pub struct SenderKey(PrivateKeySigner);

impl SenderKey {
    /// Parses 64 hex digits, optional `0x`, surrounding whitespace ignored.
    pub fn from_hex(text: &str) -> Result<SenderKey, PortError> {
        let t = text.trim();
        let digits = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        let bytes =
            alloy::primitives::hex::decode(digits).map_err(|_| PortError::InvalidArgument)?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| PortError::InvalidArgument)?;
        PrivateKeySigner::from_bytes(&B256::from(arr))
            .map(SenderKey)
            .map_err(|_| PortError::InvalidArgument)
    }

    /// Reads the key from the environment variable `var`.
    pub fn from_env(var: &str) -> Result<SenderKey, PortError> {
        match std::env::var(var) {
            Ok(v) => SenderKey::from_hex(&v),
            Err(std::env::VarError::NotPresent) => Err(PortError::NotFound),
            Err(std::env::VarError::NotUnicode(_)) => Err(PortError::InvalidArgument),
        }
    }

    /// Reads the key from a file holding the hex key.
    pub fn from_file(path: &Path) -> Result<SenderKey, PortError> {
        SenderKey::from_hex(&crate::read_text(path)?)
    }

    pub(crate) fn signer(&self) -> PrivateKeySigner {
        self.0.clone()
    }
}

impl std::fmt::Debug for SenderKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SenderKey(<redacted>)")
    }
}
