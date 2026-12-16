//! Node configuration file (D-s4-l4node-1 to -3). Opaque to callers: parse it, hand it to `Node::start`.

use crate::NodeError;
use factorcheck_config::Config;
use serde::Deserialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Where the operators' key shares come from.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ShareSource {
    /// The test-only dealer splits `whole_key` (D-08); needs `core.features.dev_dealer`.
    Dealer { whole_key: [u8; 32], seed: [u8; 32] },
    /// Three explicit shares for operators 1, 2 and 3.
    Shares([[u8; 32]; 3]),
}

/// One configured source adapter.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SourceConfig {
    pub adapter: String,
    pub server_addr: SocketAddr,
    pub currency: String,
    pub credentials_env: String,
}

/// The on-chain anchoring section (`anchor:`, FR-REG-09). Keys are held zeroized and never printed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AnchorConfig {
    pub rpc_url: String,
    pub chain_id: u64,
    pub contract: [u8; 20],
    pub sender_key: Zeroizing<[u8; 32]>,
    pub state_dir: PathBuf,
    pub receipt_timeout_secs: u64,
    /// Anchor keys of operators 1, 2 and 3.
    pub operator_keys: [Zeroizing<[u8; 32]>; 3],
}

/// The parsed and validated node configuration. Unknown keys are rejected at every level; paths are kept as
/// written and resolved against `NodeRuntime::base_dir` by `Node::start`. `Debug` never prints key material.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeConfig {
    core: Config,
    listen_text: String,
    pub(crate) listen: SocketAddr,
    pub(crate) adapters_dir: Option<PathBuf>,
    pub(crate) normalization_dir: Option<PathBuf>,
    pub(crate) roots_file: PathBuf,
    pub(crate) notary_key: [u8; 32],
    pub(crate) notary_addr: Option<SocketAddr>,
    pub(crate) sources: Vec<SourceConfig>,
    pub(crate) epoch: u32,
    pub(crate) shares: ShareSource,
    signers_file: Option<PathBuf>,
    pub(crate) tick_millis: u64,
    pub(crate) anchor: Option<AnchorConfig>,
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    listen: Option<String>,
    #[serde(default)]
    core: Config,
    adapters_dir: Option<String>,
    normalization_dir: Option<String>,
    zktls: RawZktls,
    #[serde(default)]
    sources: Vec<RawSource>,
    operators: RawOperators,
    signers_file: Option<String>,
    #[serde(default)]
    scheduler: RawScheduler,
    anchor: Option<RawAnchor>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZktls {
    trusted_roots_pem_file: String,
    notary_key: String,
    notary_addr: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    adapter: String,
    server_addr: String,
    currency: String,
    credentials_env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOperators {
    epoch: u32,
    dev_dealer: Option<RawDealer>,
    shares: Option<Vec<RawShare>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDealer {
    whole_key: String,
    seed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShare {
    index: u8,
    share: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAnchor {
    rpc_url: String,
    chain_id: u64,
    contract: String,
    sender_key: String,
    state_dir: String,
    receipt_timeout_secs: Option<u64>,
    operators: Vec<RawAnchorOperator>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAnchorOperator {
    index: u8,
    key: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawScheduler {
    #[serde(default)]
    tick_millis: u64,
}

fn invalid(key: &str, reason: &str) -> NodeError {
    NodeError::Config(format!("{key}: {reason}"))
}

/// A 32-byte value written as 64 hexadecimal characters; the error names the key, never the value.
fn hex32(key: &str, text: &str) -> Result<[u8; 32], NodeError> {
    let raw = text.as_bytes();
    if raw.len() != 64 {
        return Err(invalid(key, "must be 64 hexadecimal characters (32 bytes)"));
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(raw.chunks_exact(2)) {
        match (digit(pair[0]), digit(pair[1])) {
            (Some(hi), Some(lo)) => *byte = hi << 4 | lo,
            _ => return Err(invalid(key, "must be hexadecimal")),
        }
    }
    Ok(out)
}

fn address(key: &str, text: &str) -> Result<SocketAddr, NodeError> {
    text.parse()
        .map_err(|_| invalid(key, "must be an address such as 127.0.0.1:8080"))
}

fn shares_of(raw: &RawOperators) -> Result<ShareSource, NodeError> {
    match (&raw.dev_dealer, &raw.shares) {
        (Some(_), Some(_)) => Err(invalid(
            "operators",
            "give either dev_dealer or shares, not both",
        )),
        (None, None) => Err(invalid("operators", "needs dev_dealer or shares")),
        (Some(dealer), None) => Ok(ShareSource::Dealer {
            whole_key: hex32("operators.dev_dealer.whole_key", &dealer.whole_key)?,
            seed: hex32("operators.dev_dealer.seed", &dealer.seed)?,
        }),
        (None, Some(list)) => {
            let indices: Vec<u8> = list.iter().map(|s| s.index).collect();
            if indices != [1, 2, 3] {
                return Err(invalid(
                    "operators.shares",
                    "exactly three shares with index 1, 2 and 3 are required",
                ));
            }
            let mut shares = [[0u8; 32]; 3];
            for (slot, share) in shares.iter_mut().zip(list) {
                *slot = hex32("operators.shares.share", &share.share)?;
            }
            Ok(ShareSource::Shares(shares))
        }
    }
}

/// `0x`-prefixed or bare hexadecimal of exactly `N` bytes; the error names the key, never the value.
fn hex_n<const N: usize>(key: &str, text: &str) -> Result<[u8; N], NodeError> {
    let digits = text.trim();
    let digits = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .unwrap_or(digits)
        .as_bytes();
    if digits.len() != 2 * N {
        return Err(invalid(key, "has the wrong length"));
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => *byte = hi << 4 | lo,
            _ => return Err(invalid(key, "must be hexadecimal")),
        }
    }
    Ok(out)
}

/// Validates the `anchor:` section: every key required, three distinct operator keys, a sender key that is
/// none of them, and no operator key equal to a key share (separate keys, D-09).
fn anchor_of(raw: RawAnchor, shares: &ShareSource) -> Result<AnchorConfig, NodeError> {
    if !(raw.rpc_url.starts_with("http://") || raw.rpc_url.starts_with("https://")) {
        return Err(invalid("anchor.rpc_url", "must be an http or https URL"));
    }
    if raw.chain_id == 0 {
        return Err(invalid("anchor.chain_id", "must be positive"));
    }
    let timeout = raw.receipt_timeout_secs.unwrap_or(120);
    if timeout == 0 {
        return Err(invalid("anchor.receipt_timeout_secs", "must be positive"));
    }
    let indices: Vec<u8> = raw.operators.iter().map(|o| o.index).collect();
    if indices != [1, 2, 3] {
        return Err(invalid(
            "anchor.operators",
            "exactly three keys with index 1, 2 and 3 are required",
        ));
    }
    let mut keys = [[0u8; 32]; 3];
    for (slot, operator) in keys.iter_mut().zip(&raw.operators) {
        *slot = hex_n::<32>("anchor.operators.key", &operator.key)?;
    }
    let sender = Zeroizing::new(hex_n::<32>("anchor.sender_key", &raw.sender_key)?);
    let distinct = keys[0] != keys[1] && keys[0] != keys[2] && keys[1] != keys[2];
    if !distinct {
        return Err(invalid(
            "anchor.operators.key",
            "the three keys must differ",
        ));
    }
    if keys.contains(&sender) {
        return Err(invalid(
            "anchor.sender_key",
            "must not be an operator anchor key",
        ));
    }
    if let ShareSource::Shares(list) = shares {
        if list.iter().any(|share| keys.contains(share)) {
            return Err(invalid(
                "anchor.operators.key",
                "an anchor key must not be a key share",
            ));
        }
    }
    Ok(AnchorConfig {
        contract: hex_n::<20>("anchor.contract", &raw.contract)?,
        rpc_url: raw.rpc_url,
        chain_id: raw.chain_id,
        sender_key: sender,
        state_dir: PathBuf::from(raw.state_dir),
        receipt_timeout_secs: timeout,
        operator_keys: keys.map(Zeroizing::new),
    })
}

impl NodeConfig {
    /// Parses and validates a node configuration (schema in D-s4-l4node-2). Does not touch the file system:
    /// referenced files are read by `Node::start`.
    pub fn from_yaml_str(text: &str) -> Result<NodeConfig, NodeError> {
        // Only the first line of a parse error: the rest is a snippet of the source, which may hold keys.
        let raw: Raw = serde_saphyr::from_str(text).map_err(|e| {
            NodeError::Config(e.to_string().lines().next().unwrap_or_default().to_string())
        })?;
        raw.core
            .validate()
            .map_err(|e| NodeError::Config(e.to_string()))?;
        let listen_text = raw.listen.unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let listen = address("listen", &listen_text)?;
        if !listen.ip().is_loopback() {
            return Err(invalid("listen", "the node listens on loopback only"));
        }
        let notary_addr = raw
            .zktls
            .notary_addr
            .as_deref()
            .map(|a| address("zktls.notary_addr", a))
            .transpose()?;
        let mut sources = Vec::new();
        for source in raw.sources {
            sources.push(SourceConfig {
                server_addr: address("sources.server_addr", &source.server_addr)?,
                adapter: source.adapter,
                currency: source.currency,
                credentials_env: source.credentials_env,
            });
        }
        if !sources.is_empty() && notary_addr.is_none() {
            return Err(invalid(
                "zktls.notary_addr",
                "required when sources are configured",
            ));
        }
        if !sources.is_empty() && raw.adapters_dir.is_none() {
            return Err(invalid(
                "adapters_dir",
                "required when sources are configured",
            ));
        }
        let shares = shares_of(&raw.operators)?;
        let anchor = raw.anchor.map(|a| anchor_of(a, &shares)).transpose()?;
        Ok(NodeConfig {
            anchor,
            shares,
            epoch: raw.operators.epoch,
            core: raw.core,
            listen_text,
            listen,
            adapters_dir: raw.adapters_dir.map(PathBuf::from),
            normalization_dir: raw.normalization_dir.map(PathBuf::from),
            roots_file: PathBuf::from(raw.zktls.trusted_roots_pem_file),
            notary_key: hex32("zktls.notary_key", &raw.zktls.notary_key)?,
            notary_addr,
            sources,
            signers_file: raw.signers_file.map(PathBuf::from),
            tick_millis: raw.scheduler.tick_millis,
        })
    }

    /// Reads and parses a node configuration file.
    pub fn from_path(path: &Path) -> Result<NodeConfig, NodeError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| NodeError::Io(format!("{}: {}", path.display(), e.kind())))?;
        NodeConfig::from_yaml_str(&text)
    }

    /// The embedded process-wide settings (`core:` section, `docs/config-keys.md`).
    pub fn core(&self) -> &Config {
        &self.core
    }

    /// The `listen` address as written.
    pub fn listen(&self) -> &str {
        &self.listen_text
    }

    /// The `signers_file` path as written, if any (used by `factorcheck serve`, relative to the config file).
    pub fn signers_file(&self) -> Option<&Path> {
        self.signers_file.as_deref()
    }
}
