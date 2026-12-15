//! HTTP adapter of FactorCheck (FR-API-01, FR-API-03, NFR-09; D-12, D-30, D-31; `docs/api.md`).
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4b-1): the shapes below are what the red tests compile against; every body is
//! `todo!()`. Lane L4b's implementer replaces the bodies, may add modules and private state, and keeps the
//! public names `HttpRequest`, `HttpResponse`, `Services`, `MetricsExposition`, `Api`, `Api::new`,
//! `Api::handle`, `request_signing_message` and `status_for_code`.
//!
//! Transport-free like `factorcheck_operator::http::handle` (D-s2-l2c-6): `Api::handle` turns one request into
//! one response; a thin server loop (std `TcpListener`, no framework) lives outside the tested surface.

use factorcheck_app::{
    EvidenceService, FinancingService, ProgramService, ReconciliationService, RegistryService,
};
use factorcheck_ports::{Clock, MetricsSink, NonceCache, ParticipantKeys, TagLogStore};
use std::sync::Arc;

/// One HTTP request as the transport hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method as sent (`GET`, `POST`, ...).
    pub method: String,
    /// Request target as sent: path and query, for example `/v1/programs/ab/log/head?x=1`.
    pub target: String,
    /// Header name and value pairs; names are matched case-insensitively.
    pub headers: Vec<(String, String)>,
    /// Raw body bytes.
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// First header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code.
    pub status: u16,
    /// Header name and value pairs.
    pub headers: Vec<(String, String)>,
    /// Body bytes (JSON, or Prometheus text for `/metrics`; empty for 204).
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// First header with this name (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Every driving port the API serves; implemented by `factorcheck_app::App`.
pub trait Services:
    ProgramService
    + EvidenceService
    + FinancingService
    + RegistryService
    + ReconciliationService
    + Send
    + Sync
{
}

impl<T> Services for T where
    T: ProgramService
        + EvidenceService
        + FinancingService
        + RegistryService
        + ReconciliationService
        + Send
        + Sync
{
}

/// Source of the Prometheus text served at `GET /metrics` (`docs/wire/metrics.md`).
pub trait MetricsExposition: Send + Sync {
    /// Text exposition of every metric.
    fn render(&self) -> String;
}

/// The HTTP API over the use cases.
pub struct Api {}

impl Api {
    /// Builds the API. `keys` resolves request-signing keys (NFR-09); `tag_log` serves the public log routes;
    /// `clock` is the only time source (D-33); `nonces` remembers (participant, nonce) for the signature window;
    /// `metrics` receives `HttpRequests`/`IdempotentReplays`.
    pub fn new(
        services: Arc<dyn Services>,
        keys: Arc<dyn ParticipantKeys + Send + Sync>,
        tag_log: Arc<dyn TagLogStore + Send + Sync>,
        clock: Arc<dyn Clock + Send + Sync>,
        nonces: Arc<dyn NonceCache + Send + Sync>,
        metrics: Arc<dyn MetricsSink + Send + Sync>,
        exposition: Arc<dyn MetricsExposition>,
    ) -> Api {
        let _ = (services, keys, tag_log, clock, nonces, metrics, exposition);
        todo!("L4b")
    }

    /// Authenticates, checks idempotency, routes, calls the use case and maps the result (`docs/api.md`).
    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let _ = request;
        todo!("L4b")
    }
}

/// The exact bytes a client signs (`docs/api.md` section 2): `REQUEST_SIGNATURE_DOMAIN`, method, target,
/// hex SHA-256 of the body, timestamp, nonce and idempotency key (empty when absent), joined by LF, no
/// trailing LF.
pub fn request_signing_message(
    method: &str,
    target: &str,
    body: &[u8],
    timestamp: &str,
    nonce: &str,
    idempotency_key: Option<&str>,
) -> Vec<u8> {
    let _ = (method, target, body, timestamp, nonce, idempotency_key);
    todo!("L4b")
}

/// The transport mapping table of `docs/api.md` section 6: HTTP status of an error code, `None` for a code
/// that is not in the table (the adapter then answers 500 `port.internal`).
pub fn status_for_code(code: &str) -> Option<u16> {
    let _ = code;
    todo!("L4b")
}
