//! FactorCheck application layer: driving ports, commands and views (SRS 6.1, 7.1; D-12, D-14;
//! interface freeze S0b).
//!
//! Stage 0 freezes only the shapes: the driving-port traits in [`services`], the command DTOs in
//! [`commands`] and the view DTOs in [`views`]. Use cases, the unit-of-work retry loop, the outbox
//! dispatcher and the scheduler are lane L4a's; they add modules (one per use case) next to these.
//!
//! Depends on `factorcheck-domain` and `factorcheck-ports` only (SRS 6.3 rule 3: never on adapters).

pub mod app;
mod codec;
pub mod commands;
mod core;
mod evidence_uc;
mod financing_uc;
mod hashing;
mod program_uc;
mod reconciliation_uc;
mod registry_uc;
mod scheduler;
pub mod services;
pub mod telemetry;
pub mod views;

pub use app::*;
pub use commands::*;
pub use factorcheck_ports::AppError;
pub use services::*;
pub use telemetry::*;
pub use views::*;
