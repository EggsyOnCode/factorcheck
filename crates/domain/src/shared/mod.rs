//! Shared value objects, identifiers, constants and errors (SRS 3.3, D-01, D-02, D-05, D-07, D-31).
//!
//! Lane L1a implements every `todo!` here (plan: L1a owns `crates/domain/src/shared`).

mod constants;
mod error;
mod hex;
mod ids;
mod kinds;
mod log;
mod money;
mod refs;
mod terms;
mod time;

pub use constants::*;
pub use error::*;
pub(crate) use hex::*;
pub use ids::*;
pub use kinds::*;
pub use log::*;
pub use money::*;
pub use refs::*;
pub use terms::*;
pub use time::*;
