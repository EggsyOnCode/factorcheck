//! Lane L4b red tests: HTTP API and request signing (FR-API-01, FR-API-03, NFR-09; D-12, D-30, D-31;
//! `docs/api.md`). The `Api` is driven through `Api::handle` with a scripted fake of the driving ports.

mod common;
mod fr_api_01_errors;
mod fr_api_01_props;
mod fr_api_01_routes;
mod fr_api_01_server;
mod fr_api_03_idempotency;
mod nfr_09_auth;
