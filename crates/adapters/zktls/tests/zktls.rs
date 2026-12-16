//! Lane L3b, zkTLS adapter (FR-ZK-01 to FR-ZK-05, FR-SRC-07 fact mapping; D-15, D-44; provisional D-s3-l3b-*).
//!
//! Expected API of `factorcheck_zktls` (provisional D-s3-l3b-2; the test author committed a `todo!()` skeleton):
//!   `TLSN_RELEASE`, `jsonpath::JsonPath::{parse, locate}`, `FactMapping { customer, currency, fields,
//!   status_map }` with `facts(&BTreeMap<String,String>) -> Result<Vec<CanonicalFact>, SourceError>`,
//!   `ProverConfig { notary_addr, trusted_root_pem }`, `ProveRequest { server_name, server_addr, method, path,
//!   credentials, fields }`, `Prover::{new, prove}`, `inspect(bytes, &Ed25519PublicKey)`, `PresentationInfo`,
//!   `PresentationVerifier::new(FactMapping, trusted_roots_pem: &str)` (roots are required, an empty set rejects
//!   everything, D-s3-l3b-9) implementing the frozen `EvidenceVerifier`.
//! Needs the notary (`factorcheck_notary`) and the mock portal (`factorcheck_mock_portal`) in-process; sessions
//! are real MPC-TLS and slow in debug builds, so the shared presentation is produced once per binary.

#[path = "zktls/common.rs"]
mod common;
#[path = "zktls/cxml_support.rs"]
mod cxml_support;
#[path = "zktls/evil_prover.rs"]
mod evil_prover;
#[path = "zktls/forge_docs.rs"]
mod forge_docs;
#[path = "zktls/fr_zk_01.rs"]
mod fr_zk_01;
#[path = "zktls/fr_zk_02.rs"]
mod fr_zk_02;
#[path = "zktls/fr_zk_03.rs"]
mod fr_zk_03;
#[path = "zktls/fr_zk_04.rs"]
mod fr_zk_04;
#[path = "zktls/fr_zk_05.rs"]
mod fr_zk_05;
#[path = "zktls/fr_zk_cxml.rs"]
mod fr_zk_cxml;
#[path = "zktls/jsonpath.rs"]
mod jsonpath;
#[path = "zktls/l4cxml_nested.rs"]
mod l4cxml_nested;
#[path = "zktls/l4tidy_forge.rs"]
mod l4tidy_forge;
#[path = "zktls/l4tidy_jsonpath.rs"]
mod l4tidy_jsonpath;
#[path = "zktls/mapping.rs"]
mod mapping;
#[path = "zktls/raw_net.rs"]
mod raw_net;
