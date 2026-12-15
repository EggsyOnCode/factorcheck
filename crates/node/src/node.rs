//! The running node.

use crate::{NodeConfig, NodeError};
use factorcheck_app::LogSink;
use factorcheck_domain::reconciliation::Alert;
use factorcheck_domain::shared::{InvoiceKey, KeyEpoch, ParticipantId, Tag};
use factorcheck_ports::{
    AppError, Clock, FetchScope, IntentToken, Signer, SourceError, SourceRecord,
};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

/// Everything injected into a node (nothing here is read from the environment by the library).
pub struct NodeRuntime {
    /// The only time source (D-33): the app, the API, the operators and the enclave all read it.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The factors' nodes: one `Signer` per factor, keyed by `ParticipantId` (D-42).
    pub signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>,
    /// Seed of every random choice the node makes (blinding, operator nonces, enclave and HPKE keys). Equal
    /// seeds, clocks and inputs give equal observable output (NFR-02).
    pub rng_seed: [u8; 32],
    /// Structured logs of the application (NFR-12, NFR-05).
    pub logs: Arc<dyn LogSink + Send + Sync>,
    /// Where startup warnings go (the test-only dealer warning, simulated-enclave notice, anchor status);
    /// `bin/factorcheck` passes stderr.
    pub warnings: Box<dyn Write + Send>,
    /// Directory against which relative paths of the configuration are resolved.
    pub base_dir: PathBuf,
}

/// State of the anchor publisher (FR-REG-09, Stage 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorStatus {
    /// No anchor publisher is configured; the node says so at startup and in [`NodeStatus`].
    Unconfigured,
}

/// A snapshot of what the node is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    /// Where the HTTP API listens.
    pub api_addr: SocketAddr,
    /// Operator services currently answering (0 to 3).
    pub operators_up: usize,
    /// True when the key shares came from the test-only dealer.
    pub dev_dealer: bool,
    /// True: this node always runs the simulated enclave until Stage 7.
    pub simulated_enclave: bool,
    /// Anchor publisher state.
    pub anchor: AnchorStatus,
}

/// A running node: the HTTP API and three operator services bound to loopback ports.
pub struct Node {
    _private: (),
}

impl Node {
    /// Builds and starts the node from `config` (the single library entry point of the composition).
    pub fn start(config: NodeConfig, runtime: NodeRuntime) -> Result<Node, NodeError> {
        let _ = (config, runtime);
        todo!("L4node: compose the app, operators, voprf client, enclave, verifiers, sources, outbox and server")
    }

    /// Address of the HTTP API (loopback).
    pub fn api_addr(&self) -> SocketAddr {
        todo!("L4node: api address")
    }

    /// Addresses of operators 1, 2 and 3 (loopback), in index order.
    pub fn operator_addrs(&self) -> [SocketAddr; 3] {
        todo!("L4node: operator addresses")
    }

    /// Stops operator `index` (1 to 3): its listener closes and connections to it are refused. Returns false for
    /// an unknown or already stopped operator. Fault injection for the "one operator down" behaviour.
    pub fn stop_operator(&self, index: u8) -> bool {
        let _ = index;
        todo!("L4node: stop an operator")
    }

    /// The factor client of FR-REG-02: blinds `invoice_key` once, sends the blinded element with the signed
    /// `intent` to every operator over HTTP, verifies each DLEQ proof against that operator's published share
    /// key, and combines at least two evaluations into the tag for `epoch`. The same invoice key gives the
    /// same tag whichever two or three operators answer.
    pub fn derive_tag(
        &self,
        intent: &IntentToken,
        invoice_key: &InvoiceKey,
        epoch: KeyEpoch,
    ) -> Result<Tag, NodeError> {
        let _ = (intent, invoice_key, epoch);
        todo!("L4node: derive_tag through voprf-client and the HTTP operator clients")
    }

    /// Fetches records from the source adapter configured for `scope.source_id` (the adapter name of
    /// `config/adapters/*.yaml`): the source adapters are routed by that name. An unconfigured source is
    /// `SourceError::ConfigInvalid`. The records carry real zkTLS evidence for portal sources.
    pub fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        let _ = scope;
        todo!("L4node: source adapters by route")
    }

    /// Names of the configured sources, sorted.
    pub fn source_ids(&self) -> Vec<String> {
        todo!("L4node: configured source names")
    }

    /// Runs one scheduler tick at the injected clock's now (staleness, settlement, runs, anchors, outbox).
    pub fn tick(&self) -> Result<(), AppError> {
        todo!("L4node: scheduler tick")
    }

    /// Alerts the alert sink has delivered so far, with their recipients.
    pub fn delivered_alerts(&self) -> Vec<(ParticipantId, Alert)> {
        todo!("L4node: delivered alerts")
    }

    /// A snapshot of the running node.
    pub fn status(&self) -> NodeStatus {
        todo!("L4node: status")
    }

    /// Stops the API, the operators and the scheduler and joins their threads.
    pub fn shutdown(self) {
        todo!("L4node: shutdown")
    }
}
