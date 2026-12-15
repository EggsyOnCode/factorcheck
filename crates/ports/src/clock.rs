//! Clock port (SRS 7.2, 7.3; NFR-02; D-33).

use factorcheck_domain::shared::Instant;

/// The only source of the current instant outside the domain (SRS 1.4: "Domain code never reads the
/// clock"). Adapters: `SystemClock`, `FakeClock` (SRS 7.3). The use case reads it and passes `now` into
/// aggregates.
pub trait Clock {
    /// Current UTC instant.
    fn now(&self) -> Instant;
}
