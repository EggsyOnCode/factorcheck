//! NFR-02 (fixed clocks in tests, domain never reads the clock) - clock adapters, SRS 7.3 `systemclock`/`fakeclock`.
//!
//! Expected API of crate `factorcheck-clock` (lib `factorcheck_clock`). The `Clock` port trait is owned by the
//! S0b freeze (crates/ports) and does not exist yet, so S0a exposes inherent methods on UTC milliseconds
//! (SRS 1.4: Instant = UTC ms); the trait impls are added when ports lands (D-33, PROVISIONAL).
//!   SystemClock::new() -> SystemClock (Debug, Clone, Default); now_millis(&self) -> i64
//!   FakeClock::new(start_millis: i64) -> FakeClock (Debug, Clone); now_millis(&self) -> i64;
//!     set_millis(&self, t: i64); advance_millis(&self, delta: u64);  both take &self: clones share one time cell.
//!   FakeClock::advance_millis saturates at i64::MAX rather than wrapping or panicking.
use factorcheck_clock::{FakeClock, SystemClock};

#[test]
fn nfr_02_systemclock_is_after_2024_and_non_decreasing() {
    let c = SystemClock::new();
    let a = c.now_millis();
    let b = c.now_millis();
    assert!(
        a >= 1_704_067_200_000,
        "system clock before 2024-01-01 UTC: {a}"
    );
    assert!(b >= a, "system clock went backwards: {a} -> {b}");
}

#[test]
fn nfr_02_systemclock_tracks_wall_time_within_a_second() {
    let c = SystemClock::new();
    let std_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!((c.now_millis() - std_ms).abs() < 1000);
}

#[test]
fn nfr_02_fakeclock_returns_the_start_value_and_never_moves_on_its_own() {
    let c = FakeClock::new(1_000);
    assert_eq!(c.now_millis(), 1_000);
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(c.now_millis(), 1_000);
}

#[test]
fn nfr_02_fakeclock_advance_adds_and_zero_is_a_no_op() {
    let c = FakeClock::new(1_000);
    c.advance_millis(250);
    assert_eq!(c.now_millis(), 1_250);
    c.advance_millis(0);
    assert_eq!(c.now_millis(), 1_250);
    c.advance_millis(24 * 3600 * 1000);
    assert_eq!(c.now_millis(), 1_250 + 86_400_000);
}

#[test]
fn nfr_02_fakeclock_set_overrides_including_going_backwards() {
    let c = FakeClock::new(5_000);
    c.set_millis(9_000);
    assert_eq!(c.now_millis(), 9_000);
    c.set_millis(100);
    assert_eq!(c.now_millis(), 100);
}

#[test]
fn nfr_02_fakeclock_clones_share_time() {
    let a = FakeClock::new(0);
    let b = a.clone();
    a.advance_millis(42);
    assert_eq!(b.now_millis(), 42);
    b.set_millis(7);
    assert_eq!(a.now_millis(), 7);
}

#[test]
fn nfr_02_fakeclock_advance_saturates_instead_of_wrapping() {
    let c = FakeClock::new(i64::MAX - 1);
    c.advance_millis(10);
    assert_eq!(c.now_millis(), i64::MAX);
}
