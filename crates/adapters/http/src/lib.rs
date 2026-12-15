//! HTTP adapter of FactorCheck (FR-API-01, FR-API-03, NFR-09; D-12, D-30, D-31; `docs/api.md`).
//!
//! Transport-free like `factorcheck_operator::http::handle` (D-s2-l2c-6): `Api::handle` turns one request into
//! one response; a thin server loop (std `TcpListener`, no framework) lives outside the tested surface.

use factorcheck_app::{
    EvidenceService, FinancingService, ProgramService, ReconciliationService, RegistryService,
};
use factorcheck_domain::shared::REQUEST_SIGNATURE_DOMAIN;
use factorcheck_ports::{
    AppError, Clock, Metric, MetricsSink, NonceCache, ParticipantKeys, TagLogStore,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

mod auth;
mod dispatch;
mod errors;
mod routes;
mod server;

use auth::{authenticate, hex, KeySource};
use dispatch::{Call, Fail, Outcome, Params, RegisterParticipantBody};
use errors::{error_response, json_response};
use routes::{resolve, Resolution, RouteDef, RouteId};

pub use errors::status_for_code;
pub use server::{Handler, Server, MAX_BODY_BYTES};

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

/// A stored response of a first-time mutating request (FR-API-03).
struct Stored {
    request_hash: [u8; 32],
    response: HttpResponse,
}

/// The per-key slot of the idempotency table: empty until the first request of the key stores its response.
type Slot = Arc<Mutex<Option<Stored>>>;

/// The HTTP API over the use cases.
pub struct Api {
    services: Arc<dyn Services>,
    keys: Arc<dyn ParticipantKeys + Send + Sync>,
    tag_log: Arc<dyn TagLogStore + Send + Sync>,
    clock: Arc<dyn Clock + Send + Sync>,
    nonces: Arc<dyn NonceCache + Send + Sync>,
    metrics: Arc<dyn MetricsSink + Send + Sync>,
    exposition: Arc<dyn MetricsExposition>,
    /// (participant, idempotency key) to a slot holding the first request's hash and response (D-s4-l4b-2).
    /// A request holds its slot's lock from the lookup to the store, so concurrent requests with one key run
    /// the use case once and the others replay its stored response (D-s4-l4node-4).
    idempotency: Mutex<BTreeMap<([u8; 16], String), Slot>>,
}

/// Hash of what makes two requests "the same" for idempotency: method, target and body, length-delimited.
fn request_hash(req: &HttpRequest) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [req.method.as_bytes(), req.target.as_bytes(), &req.body] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// 1 to 128 printable ASCII bytes.
fn valid_idempotency_key(key: &str) -> bool {
    (1..=128).contains(&key.len()) && key.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Retryable or server-side failures are not stored: a repeat must be able to run again.
fn storable(status: u16) -> bool {
    status < 500 && status != 429
}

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
        Api {
            services,
            keys,
            tag_log,
            clock,
            nonces,
            metrics,
            exposition,
            idempotency: Mutex::new(BTreeMap::new()),
        }
    }

    /// Authenticates, checks idempotency, routes, calls the use case and maps the result (`docs/api.md`).
    pub fn handle(&self, request: HttpRequest) -> HttpResponse {
        let (path, query) = request
            .target
            .split_once('?')
            .unwrap_or((request.target.as_str(), ""));
        let (template, response) = match resolve(&request.method, path) {
            Resolution::NoPath => ("unmatched", error_response(&AppError::NotFound)),
            Resolution::WrongMethod(params) => {
                let err = if dispatch::ids_valid(&params) {
                    AppError::NotFound
                } else {
                    AppError::InvalidRequest
                };
                ("unmatched", error_response(&err))
            }
            Resolution::Found(def, params) => (
                def.template,
                self.serve(def, Params(params), &request, query),
            ),
        };
        let method = match request.method.as_str() {
            m @ ("GET" | "POST") => m,
            _ => "OTHER",
        };
        let status = response.status.to_string();
        self.metrics.increment(
            Metric::HttpRequests,
            &[("method", method), ("route", template), ("status", &status)],
            1,
        );
        response
    }

    fn serve(
        &self,
        def: &RouteDef,
        params: Params,
        req: &HttpRequest,
        query: &str,
    ) -> HttpResponse {
        if def.public {
            return self.finish(self.public(def.id, &params, query));
        }
        let keys = if def.id == RouteId::RegisterParticipant {
            match serde_json::from_slice::<RegisterParticipantBody>(&req.body) {
                Ok(b) => KeySource::Body(b.signing_key),
                Err(_) => return error_response(&AppError::Unauthenticated),
            }
        } else {
            KeySource::Registry(self.keys.as_ref())
        };
        let actor = match authenticate(req, keys, self.clock.as_ref(), self.nonces.as_ref()) {
            Ok(actor) => actor,
            Err(e) => return error_response(&e),
        };
        let mut key = "";
        if def.method == "POST" {
            key = req.header("Idempotency-Key").unwrap_or("");
            if !valid_idempotency_key(key) {
                return error_response(&AppError::InvalidRequest);
            }
            let hash = request_hash(req);
            let slot = self.slot((*actor.as_bytes(), key.to_string()));
            let mut stored = slot.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(first) = stored.as_ref() {
                if first.request_hash != hash {
                    return error_response(&AppError::IdempotencyKeyReuse);
                }
                self.metrics.increment(Metric::IdempotentReplays, &[], 1);
                let mut response = first.response.clone();
                response
                    .headers
                    .push(("Idempotent-Replay".to_string(), "true".to_string()));
                return response;
            }
            let call = Call {
                services: self.services.as_ref(),
                actor,
                key,
                params,
                raw_body: &req.body,
            };
            let response = self.finish(dispatch::run_protected(def.id, &call));
            if storable(response.status) && response.status != 400 {
                *stored = Some(Stored {
                    request_hash: hash,
                    response: response.clone(),
                });
            }
            return response;
        }
        let call = Call {
            services: self.services.as_ref(),
            actor,
            key,
            params,
            raw_body: &req.body,
        };
        self.finish(dispatch::run_protected(def.id, &call))
    }

    fn public(&self, id: RouteId, params: &Params, query: &str) -> Result<Outcome, Fail> {
        if id == RouteId::Metrics {
            return Ok(Outcome {
                status: 200,
                body: None,
            });
        }
        dispatch::run_public(
            id,
            self.services.as_ref(),
            self.tag_log.as_ref(),
            params,
            query,
        )
    }

    /// Renders an outcome; `/metrics` is the one plain-text body.
    fn finish(&self, result: Result<Outcome, Fail>) -> HttpResponse {
        match result {
            Ok(Outcome { status, body: None }) if status == 200 => HttpResponse {
                status,
                headers: vec![(
                    "Content-Type".to_string(),
                    "text/plain; version=0.0.4; charset=utf-8".to_string(),
                )],
                body: self.exposition.render().into_bytes(),
            },
            Ok(Outcome { status, body: None }) => HttpResponse {
                status,
                headers: Vec::new(),
                body: Vec::new(),
            },
            Ok(Outcome {
                status,
                body: Some(value),
            }) => json_response(status, &value),
            Err(Fail::Invalid) => error_response(&AppError::InvalidRequest),
            Err(Fail::App(e)) => error_response(&e),
        }
    }

    fn slot(&self, key: ([u8; 16], String)) -> Slot {
        let mut map = self.idempotency.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(key).or_default().clone()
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
    let digest = hex(&Sha256::digest(body));
    [
        REQUEST_SIGNATURE_DOMAIN,
        method,
        target,
        &digest,
        timestamp,
        nonce,
        idempotency_key.unwrap_or(""),
    ]
    .join("\n")
    .into_bytes()
}
