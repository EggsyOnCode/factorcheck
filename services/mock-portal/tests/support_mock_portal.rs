//! Support lane L3a for FR-SRC-06, FR-SRC-07 and FR-ZK-01 to FR-ZK-05: mock customer portals, local test CA and
//! the TLS 1.2-only and TLS 1.3-only portals. Page format: `docs/wire/portal.md` (provisional D-s3-l3a-1).
//!
//! Expected API of `factorcheck_mock_portal` (provisional, D-s3-l3a-2):
//!   `Invoice { invoice_id, status, amount, currency, customer_reference, due_date, remit_to }` (all `String`),
//!   `sample_invoices()`, `render_json(&Invoice)`, `render_html(&Invoice)`,
//!   `TlsMode { Tls12Only, Tls13Only, Both }`, `Tls { mode, cert_pem, key_pem }`,
//!   `Config { port, token, invoices, tls: Option<Tls> }`, `Config::sample(port)`,
//!   `Server::start(Config) -> io::Result<Server>` (Err for unusable TLS material or a taken port),
//!   `.addr()`, `.shutdown()`; `certs::{Ca, ServerCert, CertError, DEFAULT_NAMES, write_all}`.
//! Binaries: `factorcheck-mock-portal --port <n> [--token <t>] [--tls-mode tls12|tls13|both --cert <pem>
//! --key <pem>]` prints `listening <addr>` first and serves the sample invoices; `gen-certs --out <dir>` writes
//! `ca.pem`, `server.pem`, `server.key` for `certs::DEFAULT_NAMES` and exits 0 (non-zero without `--out`).

#[path = "support_mock_portal/certs.rs"]
mod certs;
mod common;
#[path = "support_mock_portal/pages.rs"]
mod pages;
#[path = "support_mock_portal/script.rs"]
mod script;
#[path = "support_mock_portal/tls.rs"]
mod tls;
