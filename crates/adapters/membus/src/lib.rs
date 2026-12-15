//! Synchronous, ordered in-process event bus (SRS 7.3 `membus`; NFR-08; D-14, D-s4-l4a-5).

use factorcheck_domain::events::Event;
use factorcheck_ports::{EventPublisher, PortError};
use std::sync::{Arc, Mutex};

/// A subscriber: called once per event, in publish order. An `Err` aborts the publish call (D-s4-l4a-5).
pub type Handler = Box<dyn Fn(&Event) -> Result<(), PortError> + Send + Sync>;

/// In-process bus; clones share subscribers.
#[derive(Clone, Default)]
pub struct MemBus {
    handlers: Arc<Mutex<Vec<Arc<Handler>>>>,
}

impl MemBus {
    /// A bus without subscribers.
    pub fn new() -> MemBus {
        MemBus::default()
    }

    /// Adds a subscriber after the existing ones.
    pub fn subscribe(&self, handler: Handler) {
        if let Ok(mut handlers) = self.handlers.lock() {
            handlers.push(Arc::new(handler));
        }
    }
}

impl EventPublisher for MemBus {
    /// Delivers each event to every subscriber, in subscription order, before the next event. The first
    /// error stops the batch and is returned, so later events are not delivered (D-14, D-s4-l4a-5).
    fn publish(&self, events: &[Event]) -> Result<(), PortError> {
        // Handlers run outside the lock so that a handler may subscribe or publish without deadlocking.
        let handlers: Vec<Arc<Handler>> = self
            .handlers
            .lock()
            .map_err(|_| PortError::Internal)?
            .clone();
        for event in events {
            for handler in &handlers {
                handler(event)?;
            }
        }
        Ok(())
    }
}
