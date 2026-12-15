//! FactorCheck ports: driven-port traits and their DTOs (SRS 7.2, 6.1; D-14; interface freeze S0b).
//!
//! Depends on `factorcheck-domain` only (plus `thiserror`). Nothing here has behaviour except `code()`
//! tables and accessors, which are data. A lane may add items but may not change a frozen signature,
//! variant list or error code. Plain-data DTOs derive serde (D-46); raw crypto byte arrays stay plain
//! arrays and are mapped by adapters. Wire forms are specified in `docs/wire/`.
//!
//! `Clock` adapters (`crates/adapters/clock`, D-33): add `impl Clock for SystemClock` and
//! `impl Clock for FakeClock` returning `Instant::from_millis(self.now_millis())` and a dependency on this
//! crate; owned by S0a or L4a, not S0b.

pub mod alert;
pub mod clock;
pub mod enclave;
pub mod error;
pub mod keys;
pub mod log;
pub mod metrics;
pub mod oprf;
pub mod proofs;
pub mod signer;
pub mod source;
pub mod store;
pub mod verify;

pub use alert::*;
pub use clock::*;
pub use enclave::*;
pub use error::*;
pub use keys::*;
pub use log::*;
pub use metrics::*;
pub use oprf::*;
pub use proofs::*;
pub use signer::*;
pub use source::*;
pub use store::*;
pub use verify::*;
