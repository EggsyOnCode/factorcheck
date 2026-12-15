//! Node configuration file (D-s4-l4node-1 to -3). Opaque to callers: parse it, hand it to `Node::start`.

use crate::NodeError;
use factorcheck_config::Config;
use std::path::Path;

/// The parsed and validated node configuration. Unknown keys are rejected at every level; paths are kept as
/// written and resolved against `NodeRuntime::base_dir` by `Node::start`. `Debug` never prints key material.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeConfig {
    core: Config,
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig").finish_non_exhaustive()
    }
}

impl NodeConfig {
    /// Parses and validates a node configuration (schema in D-s4-l4node-2). Does not touch the file system:
    /// referenced files are read by `Node::start`.
    pub fn from_yaml_str(text: &str) -> Result<NodeConfig, NodeError> {
        let _ = text;
        todo!("L4node: parse the node configuration, reject unknown keys, require zktls roots and notary key")
    }

    /// Reads and parses a node configuration file.
    pub fn from_path(path: &Path) -> Result<NodeConfig, NodeError> {
        let _ = path;
        todo!("L4node: read the file and call from_yaml_str")
    }

    /// The embedded process-wide settings (`core:` section, `docs/config-keys.md`).
    pub fn core(&self) -> &Config {
        &self.core
    }

    /// The `listen` address as written.
    pub fn listen(&self) -> &str {
        todo!("L4node: listen address")
    }
}
