//! Test support for FactorCheck (D-24). Dev-dependency only.

pub mod determinism;
pub mod nitro;
pub mod registry;

/// In-memory adapters re-exported for application tests (D-s4-l4a-2): `app` may not depend on adapters, but
/// tests reach them through this crate (D-34).
pub use factorcheck_membus as membus;
pub use factorcheck_memstore as memstore;
pub use factorcheck_taglog as taglog;
