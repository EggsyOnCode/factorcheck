//! Clock adapters (SRS 7.3 `systemclock`, `fakeclock`; NFR-02, D-33).
//!
//! Instants are UTC milliseconds (SRS 1.4). The `Clock` port trait lands with `crates/ports` (S0b); until
//! then both clocks expose inherent `now_millis`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock time.
#[derive(Debug, Clone, Default)]
pub struct SystemClock;

impl SystemClock {
    pub fn new() -> Self {
        SystemClock
    }

    pub fn now_millis(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        }
    }
}

/// Deterministic clock for tests; clones share one time cell.
#[derive(Debug, Clone)]
pub struct FakeClock {
    millis: Arc<AtomicI64>,
}

impl FakeClock {
    pub fn new(start_millis: i64) -> Self {
        FakeClock {
            millis: Arc::new(AtomicI64::new(start_millis)),
        }
    }

    pub fn now_millis(&self) -> i64 {
        self.millis.load(Ordering::SeqCst)
    }

    pub fn set_millis(&self, t: i64) {
        self.millis.store(t, Ordering::SeqCst);
    }

    /// Adds `delta`, saturating at `i64::MAX`.
    pub fn advance_millis(&self, delta: u64) {
        let delta = i64::try_from(delta).unwrap_or(i64::MAX);
        // The closure always returns Some, so fetch_update cannot fail.
        let _ = self
            .millis
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_add(delta))
            });
    }
}
