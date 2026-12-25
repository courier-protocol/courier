//! Time values for the state machines.
//!
//! The protocol logic never reads a clock. The caller passes an [`Instant`] with every event.
//! An `Instant` counts milliseconds on a monotonic clock with an arbitrary origin. A device
//! counts time of operation (Section 3.3); a reboot continues from stored values, not from the
//! clock.

/// Milliseconds on a monotonic clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(pub u64);

/// A span in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Duration(pub u64);

impl Duration {
    pub const ZERO: Duration = Duration(0);
    pub const fn from_millis(ms: u64) -> Self {
        Duration(ms)
    }
    pub const fn from_secs(s: u64) -> Self {
        Duration(s.saturating_mul(1000))
    }
    pub const fn from_mins(m: u64) -> Self {
        Duration::from_secs(m.saturating_mul(60))
    }
    pub const fn from_hours(h: u64) -> Self {
        Duration::from_secs(h.saturating_mul(3600))
    }
    pub const fn as_millis(self) -> u64 {
        self.0
    }
    pub const fn as_secs(self) -> u64 {
        self.0 / 1000
    }
}

impl Instant {
    pub const ZERO: Instant = Instant(0);
    pub const fn from_millis(ms: u64) -> Self {
        Instant(ms)
    }
    pub const fn as_millis(self) -> u64 {
        self.0
    }
    /// `self + d`, saturating.
    pub const fn plus(self, d: Duration) -> Instant {
        Instant(self.0.saturating_add(d.0))
    }
    /// Time from `earlier` to `self`. Zero if `earlier` is later.
    pub const fn since(self, earlier: Instant) -> Duration {
        Duration(self.0.saturating_sub(earlier.0))
    }
    /// True if `self` is at or after `deadline`.
    pub const fn reached(self, deadline: Instant) -> bool {
        self.0 >= deadline.0
    }
}

impl core::ops::Add<Duration> for Instant {
    type Output = Instant;
    fn add(self, d: Duration) -> Instant {
        self.plus(d)
    }
}

/// The earlier of two optional deadlines.
pub fn earliest(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if x <= y { x } else { y }),
        (x, None) => x,
        (None, y) => y,
    }
}
