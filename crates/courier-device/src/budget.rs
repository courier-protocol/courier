//! Connection budget (Section 4.6).

use courier_core::consts::{CONN_BUDGET_IDLE_FLOOR, CONN_BUDGET_MAX, CONN_BUDGET_REFILL};
use courier_core::time::Instant;

/// Tokens for accepted connections. One token returns every 5 minutes, up to 12.
///
/// SPEC-GAP: Section 4.6 does not say if the budget survives a reboot. It starts full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Budget {
    tokens: u8,
    /// `None` while the budget is full.
    refill_at: Option<Instant>,
}

impl Budget {
    pub const fn full() -> Self {
        Budget {
            tokens: CONN_BUDGET_MAX,
            refill_at: None,
        }
    }

    pub fn tokens(&self) -> u8 {
        self.tokens
    }

    pub fn next_refill(&self) -> Option<Instant> {
        self.refill_at
    }

    pub fn advance(&mut self, now: Instant) {
        while let Some(t) = self.refill_at.filter(|t| now.reached(*t)) {
            self.tokens += 1;
            self.refill_at = (self.tokens < CONN_BUDGET_MAX).then(|| t + CONN_BUDGET_REFILL);
        }
    }

    /// True if the device accepts a connection. `ready`: an uplink is QUEUED.
    pub fn allows(&self, ready: bool) -> bool {
        self.tokens > if ready { 0 } else { CONN_BUDGET_IDLE_FLOOR }
    }

    pub fn take(&mut self, now: Instant) {
        self.tokens = self.tokens.saturating_sub(1);
        self.refill_at.get_or_insert(now + CONN_BUDGET_REFILL);
    }

    /// Returns the token of a session in which the device verified something.
    pub fn give_back(&mut self) {
        if self.tokens < CONN_BUDGET_MAX {
            self.tokens += 1;
        }
        if self.tokens == CONN_BUDGET_MAX {
            self.refill_at = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use courier_core::time::Duration;

    #[test]
    fn drains_refills_and_keeps_the_reserve() {
        let t0 = Instant::from_millis(1000);
        let mut b = Budget::full();
        for left in (0..12).rev() {
            assert!(b.allows(true));
            assert_eq!(b.allows(false), left >= 6, "{left}");
            b.take(t0);
            assert_eq!(b.tokens(), left);
        }
        assert!(!b.allows(true));
        b.advance(t0 + Duration::from_millis(299_999));
        assert_eq!(b.tokens(), 0);
        b.advance(t0 + Duration::from_mins(5));
        assert_eq!(b.tokens(), 1);
        assert!(b.allows(true) && !b.allows(false));
        b.advance(t0 + Duration::from_hours(9));
        assert_eq!((b.tokens(), b.next_refill()), (12, None));
    }

    #[test]
    fn returned_token_never_exceeds_the_maximum() {
        let mut b = Budget::full();
        b.take(Instant::ZERO);
        b.give_back();
        assert_eq!(b, Budget::full());
        b.give_back();
        assert_eq!(b, Budget::full());
        // The refill timer runs on while the budget is not full.
        b.take(Instant::ZERO);
        b.take(Instant::ZERO);
        b.give_back();
        assert_eq!(b.next_refill(), Some(Instant::ZERO + CONN_BUDGET_REFILL));
    }
}
