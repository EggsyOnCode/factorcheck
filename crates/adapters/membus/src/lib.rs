//! Synchronous, ordered in-process event bus (SRS 7.3 `membus`; NFR-08; D-14, D-s4-l4a-5).
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4a-1): bodies are `todo!()`; lane L4a's implementer replaces them.

use factorcheck_domain::events::Event;
use factorcheck_ports::{EventPublisher, PortError};

/// A subscriber: called once per event, in publish order. An `Err` aborts the publish call (D-s4-l4a-5).
pub type Handler = Box<dyn Fn(&Event) -> Result<(), PortError> + Send + Sync>;

/// In-process bus; clones share subscribers.
#[derive(Clone, Default)]
pub struct MemBus {}

impl MemBus {
    /// A bus without subscribers.
    pub fn new() -> MemBus {
        todo!("L4a: membus, SRS 7.3")
    }

    /// Adds a subscriber after the existing ones.
    pub fn subscribe(&self, _handler: Handler) {
        todo!("L4a: membus, SRS 7.3")
    }
}

impl EventPublisher for MemBus {
    fn publish(&self, _events: &[Event]) -> Result<(), PortError> {
        todo!("L4a: membus publish, D-14")
    }
}
