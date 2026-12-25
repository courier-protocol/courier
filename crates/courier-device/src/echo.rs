//! Echo values for the freshness of downlink requests (Section 5.5, [RFC9175]).
//!
//! A value is 8 random bytes. The device keeps the values that it issued in RAM, so a reboot
//! makes all of them invalid, as Section 5.5 requires.

use courier_core::consts::DOWNLINK_REQUESTS_OPEN_MAX;
use courier_core::time::{Duration, Instant};
use rand_core::{CryptoRng, RngCore};

pub(crate) const ECHO_LEN: usize = 8;
/// One value per request that the server can have open (Section 5.3).
const PER_BINDING: usize = DOWNLINK_REQUESTS_OPEN_MAX as usize;

#[derive(Clone, Copy, Debug)]
struct Issued {
    value: [u8; ECHO_LEN],
    at: Instant,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct EchoStore {
    issued: [Option<Issued>; PER_BINDING],
}

impl EchoStore {
    /// Creates a value. It replaces the oldest one.
    pub fn issue<R: RngCore + CryptoRng>(&mut self, now: Instant, rng: &mut R) -> [u8; ECHO_LEN] {
        let mut value = [0u8; ECHO_LEN];
        rng.fill_bytes(&mut value);
        // An empty place sorts first.
        if let Some(slot) = self.issued.iter_mut().min_by_key(|e| e.map(|e| e.at)) {
            *slot = Some(Issued { value, at: now });
        }
        value
    }

    /// True if the device issued `value` at most `lifetime` ago.
    pub fn is_valid(&self, now: Instant, value: Option<&[u8]>, lifetime: Duration) -> bool {
        let Some(value) = value else { return false };
        self.issued
            .iter()
            .flatten()
            .any(|e| courier_security::ct_eq(&e.value, value) && now.since(e.at) <= lifetime)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn lifetime_eviction_and_foreign_values() {
        let mut s = EchoStore::default();
        let t0 = Instant::from_millis(77);
        let life = Duration::from_secs(30);
        assert!(!s.is_valid(t0, None, life));
        assert!(!s.is_valid(t0, Some(&[]), life));
        let v = s.issue(t0, &mut OsRng);
        assert!(s.is_valid(t0, Some(&v), life));
        assert!(!s.is_valid(t0, Some(&v[..7]), life));
        assert!(s.is_valid(t0 + life, Some(&v), life));
        assert!(!s.is_valid(t0 + life + Duration::from_millis(1), Some(&v), life));
        // The lifetime belongs to the resource, not to the value.
        assert!(s.is_valid(
            t0 + Duration::from_hours(24),
            Some(&v),
            Duration::from_hours(24)
        ));
        for i in 1..=4 {
            assert!(s.is_valid(t0, Some(&v), life), "{i}");
            s.issue(t0 + Duration::from_millis(i), &mut OsRng);
        }
        assert!(
            !s.is_valid(t0, Some(&v), life),
            "the oldest value made room"
        );
    }
}
