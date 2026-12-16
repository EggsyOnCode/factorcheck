//! Threshold VOPRF operator (FR-REG-01, FR-REG-05, FR-REG-06, D-07, D-08, D-43).
//!
//! The business rules live here as testable functions; `main.rs` is a thin HTTP wrapper.
#![forbid(unsafe_code)]

mod anchor;
mod operator;
mod share;

pub mod http;

#[cfg(feature = "dev-dealer")]
#[path = "../dev/mod.rs"]
pub mod dealer;

pub use anchor::{anchor_digest, AnchorKey, AnchorSigner};
pub use operator::{Operator, OperatorConfig};
pub use share::{KeyShare, KeyShareError};
