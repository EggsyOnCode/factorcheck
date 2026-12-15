//! `anchor-evm`: the `Anchor` port on an EVM chain through alloy (FR-ANC-04, D-09, D-17).
//!
//! Scaffold committed by the test author so the tests compile; every body is `todo!()` and is owned by lane
//! L5a (implementer). PROVISIONAL API, see the red tests in `tests/` for the contract.

use std::path::Path;
use std::time::Duration;

use factorcheck_domain::shared::ProgramId;
use factorcheck_ports::{Anchor, AnchorProposal, PortError, SignedAnchor, TxRef};

/// Transaction sender key (pays gas only; NOT an operator anchor key). `Debug` never prints the key.
pub struct SenderKey(());

impl SenderKey {
    /// Parses 64 hex digits, optional `0x`, surrounding whitespace ignored.
    pub fn from_hex(_text: &str) -> Result<SenderKey, PortError> {
        todo!("L5a")
    }
    /// Reads the key from the environment variable `var`.
    pub fn from_env(_var: &str) -> Result<SenderKey, PortError> {
        todo!("L5a")
    }
    /// Reads the key from a file holding the hex key.
    pub fn from_file(_path: &Path) -> Result<SenderKey, PortError> {
        todo!("L5a")
    }
}

impl std::fmt::Debug for SenderKey {
    fn fmt(&self, _f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        todo!("L5a")
    }
}

/// Adapter configuration.
#[derive(Debug)]
pub struct AnchorEvmConfig {
    /// JSON-RPC HTTP endpoint.
    pub rpc_url: String,
    /// Chain id the adapter is pinned to (31337 Anvil, 84532 Base Sepolia).
    pub chain_id: u64,
    /// LogAnchor address.
    pub contract: [u8; 20],
    /// Gas payer key.
    pub sender: SenderKey,
    /// How long `publish` waits for the receipt before `PortError::Timeout`.
    pub receipt_timeout: Duration,
}

/// The EVM anchor adapter.
pub struct EvmAnchor(());

impl EvmAnchor {
    /// Connects and verifies chain id and contract code.
    pub fn connect(_cfg: AnchorEvmConfig) -> Result<EvmAnchor, PortError> {
        todo!("L5a")
    }
}

impl Anchor for EvmAnchor {
    fn publish(&self, _a: &SignedAnchor) -> Result<TxRef, PortError> {
        todo!("L5a")
    }
    fn latest(&self, _program: &ProgramId) -> Result<Option<SignedAnchor>, PortError> {
        todo!("L5a")
    }
}

/// EIP-712 digest of an anchor for the domain (chain id, contract), as `LogAnchor.anchorDigest`.
pub fn anchor_digest(_chain_id: u64, _contract: &[u8; 20], _p: &AnchorProposal) -> [u8; 32] {
    todo!("L5a")
}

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
    pub fn load(_path: &Path) -> Result<Deployment, PortError> {
        todo!("L5a")
    }
}
