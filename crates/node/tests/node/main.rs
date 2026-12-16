//! Lane L4node red tests: the node composition and its HTTP server over a real TCP socket (FR-API-01,
//! FR-API-02, NFR-09, FR-REG-01, FR-REG-02, FR-REG-05; D-s4-l4node-1 to -9). Every test drives the real
//! composition: the real `App` over memstore, membus and the taglog adapter, three real operator services over
//! loopback HTTP with the voprf client, the simulated enclave with real HPKE, the zkTLS presentation verifier
//! and the portal source adapter. Only the clock, the factor signers and the RNG seed are injected.

mod anchor_chain;
mod common;
mod fr_api_01_node_config;
mod fr_api_01_node_idempotency;
mod fr_api_01_node_server;
mod fr_api_02_node_remote;
mod fr_api_02_node_remote_lifecycle;
mod fr_rec_03_node_enclave;
mod fr_rec_04_node_unmatched;
mod fr_reg_01_node;
mod fr_reg_02_node;
mod fr_reg_05_node;
mod fr_reg_06_node_membership;
mod fr_reg_06_node_run_elements;
mod fr_reg_09_node_anchor;
mod fr_reg_09_node_anchor_config;
mod fr_reg_09_node_cosign_http;
mod fr_reg_09_node_recovery;
mod fr_src_02_node_source_type;
mod fr_src_02_node_supplier_system;
mod fr_src_06_node_cxml;
mod fr_zk_03_node_facts;
mod fr_zk_03_node_verify;
mod nfr_07_node_ingest_key;
mod nfr_09_node;
