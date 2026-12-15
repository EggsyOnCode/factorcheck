//! Pinned deployments (`contracts/deployments/*.json`).

use std::path::Path;

use factorcheck_ports::PortError;
use serde_json::Value;

/// A pinned deployment (`contracts/deployments/*.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployment {
    /// Chain id.
    pub chain_id: u64,
    /// Contract address, `None` while pending.
    pub address: Option<[u8; 20]>,
}

impl Deployment {
    /// Loads a deployment file.
    pub fn load(path: &Path) -> Result<Deployment, PortError> {
        let text = crate::read_text(path)?;
        let v: Value = serde_json::from_str(&text).map_err(|_| PortError::InvalidArgument)?;
        let chain_id = v
            .get("chain_id")
            .and_then(Value::as_u64)
            .ok_or(PortError::InvalidArgument)?;
        let address = match v.get("address") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(parse_address(s)?),
            Some(_) => return Err(PortError::InvalidArgument),
        };
        Ok(Deployment { chain_id, address })
    }
}

fn parse_address(s: &str) -> Result<[u8; 20], PortError> {
    let digits = s.strip_prefix("0x").ok_or(PortError::InvalidArgument)?;
    let bytes = alloy::primitives::hex::decode(digits).map_err(|_| PortError::InvalidArgument)?;
    bytes.try_into().map_err(|_| PortError::InvalidArgument)
}
