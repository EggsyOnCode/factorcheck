//! Node composition (lane L4node, Stage 4): builds a running FactorCheck node from configuration.
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4node-1): the shapes below are what the red tests compile against; every
//! behavioural body is `todo!()`. The implementer replaces the bodies, may add modules, fields and private
//! state, and may add dependencies, but keeps the public names and signatures used by `tests/`.
//!
//! One library entry point, [`Node::start`], wires the real application over memstore, membus and the taglog
//! adapter, three real operator services over loopback HTTP, the voprf client, the simulated enclave with real
//! HPKE, the zkTLS verifier and the source adapters, and serves the HTTP API on loopback. `bin/factorcheck`
//! and `crates/harness` both use it; Clock, Signer and the RNG seed are injected through [`NodeRuntime`].
#![forbid(unsafe_code)]

mod config;
mod error;
mod node;
mod operators;
mod remote;
mod signer;

pub use config::NodeConfig;
pub use error::NodeError;
pub use node::{AnchorStatus, Node, NodeRuntime, NodeStatus};
pub use operators::HttpOperator;
pub use remote::{keyring_from_json, RemoteServices};
pub use signer::{signers_from_json, KeyringSigner};
