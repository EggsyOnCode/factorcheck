//! In-memory repositories, unit of work, event store, outbox, idempotency store and alert log (SRS 7.3
//! `memstore`; NFR-06, NFR-07, NFR-08; D-14, D-s4-l4a-5).
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4a-1): the types below exist so that the red tests compile. Every body is
//! `todo!()`; lane L4a's implementer replaces this file with the real adapter and may restructure it freely
//! as long as the public names used by the tests stay (`MemStore::new`, `Clone`, `UnitOfWork`).

use factorcheck_ports::{AppError, Tx, UnitOfWork};

/// Handle to one in-memory database; clones share the same state (D-s4-l4a-5).
#[derive(Debug, Clone, Default)]
pub struct MemStore {}

impl MemStore {
    /// An empty store.
    pub fn new() -> MemStore {
        todo!("L4a: memstore, D-14")
    }
}

impl UnitOfWork for MemStore {
    fn run<T>(&self, _f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError> {
        todo!("L4a: memstore unit of work, NFR-06, D-14")
    }
}
