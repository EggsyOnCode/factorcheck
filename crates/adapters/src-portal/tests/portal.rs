//! Lane L3b, config-driven portal adapter (FR-SRC-06, FR-SRC-07, FR-ZK-05 at adapter level; golden scenarios 2 and
//! 12 at component level; provisional D-s3-l3b-*).
//!
//! Expected API of `factorcheck_src_portal` (the test author committed a `todo!()` skeleton):
//!   `PortalConfig { adapter, host, method, path, fields, status_map, paid_status_reported, normalization_profile }`
//!   with `parse(&str)`, `load_dir(&Path)`, `request_path(&CustomerInvoiceRef)`, `resolve_customer(&Path)`,
//!   `fact_mapping(CustomerId, Currency)`; `PortalRuntime { customer, currency, server_addr, credentials, freshness,
//!   notary_addr, notary_key, trusted_root_pem }`; `PortalAdapter::new(config, runtime, Box<dyn Clock>)`
//!   implementing the frozen `SourceAdapter`. One fetch per `FetchScope::references` entry, in order; each yields
//!   an `Invoice` record then a `Status` record sharing one presentation (`raw`, `proof_ref`).
//! Needs `config/adapters/portal-a.yaml` and `config/adapters/portal-b.yaml` (shipped by the lane; contract in
//! `portal/config.rs`), the notary and the mock portals in-process.

#[path = "portal/adapter.rs"]
mod adapter;
#[path = "portal/common.rs"]
mod common;
#[path = "portal/config.rs"]
mod config;
#[path = "portal/scenarios.rs"]
mod scenarios;
