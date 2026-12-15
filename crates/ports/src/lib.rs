//! FactorCheck ports: driven-port traits and their DTOs (SRS 7.2, 6.1; D-14; interface freeze S0b).
//!
//! Depends on `factorcheck-domain` only (plus `thiserror`). Nothing here has behaviour except `code()`
//! tables and accessors, which are data. A lane may add items but may not change a frozen signature,
//! variant list or error code. DTOs carry no serde derives (ports may not take more dependencies than
//! `thiserror`); wire forms are specified in `docs/wire/` and mapped by adapters (PROVISIONAL D-S0b-3).
//!
//! `Clock` adapters (`crates/adapters/clock`, D-33): add `impl Clock for SystemClock` and
//! `impl Clock for FakeClock` returning `Instant::from_millis(self.now_millis())` and a dependency on this
//! crate; owned by S0a or L4a, not S0b.

pub mod alert;
pub mod clock;
pub mod enclave;
pub mod error;
pub mod log;
pub mod oprf;
pub mod source;
pub mod store;
pub mod verify;

pub use alert::*;
pub use clock::*;
pub use enclave::*;
pub use error::*;
pub use log::*;
pub use oprf::*;
pub use source::*;
pub use store::*;
pub use verify::*;
