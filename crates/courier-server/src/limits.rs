//! Limits against abuse (Sections 6.6 and 8.3).

use crate::SourcePrefix;
use courier_core::consts as c;
use courier_core::time::{Duration, Instant};
use std::collections::HashMap;
use std::net::IpAddr;

/// Limits of the server. The defaults are the values of Section 9 where the specification gives
/// one. The other values are choices of this implementation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Largest sync body in bytes. Values below 65536 count as 65536 (Section 6.3).
    pub sync_body_bytes: usize,
    /// Sync requests that one source can send at once, and the refill per minute. A source is an
    /// IPv4 address or an IPv6 /64.
    pub sync_burst: u32,
    pub syncs_per_minute: u32,
    /// Sources in the table of the rate limit.
    pub sources: usize,
    /// Largest sum of downlink message bytes in one response, whatever budget the gateway sends.
    pub downlink_bytes: u32,
    /// Largest encoded size of the downlinks of one response, with tags.
    pub response_bytes: usize,
    /// Unprotected handshakes and combined requests that the server verifies per sync. The
    /// others get status 1.
    pub handshakes_per_sync: u32,
    /// Pending sessions of unprotected handshakes per source prefix and in total.
    pub sessions_per_prefix: usize,
    pub sessions_total: usize,
    /// Pending key update sessions per device.
    pub key_updates_per_device: usize,
    /// Completed handshakes per device in 96 h.
    pub handshakes_per_device: usize,
    /// Failed combined requests per session: per source prefix and hour, and in total. The total
    /// is never above 2^20.
    pub failed_combined_per_prefix_hour: u32,
    pub failed_combined_total: u32,
    /// Stored responses per device. A new request above the limit gets status 1.
    pub responses_per_device: usize,
    /// Abandoned downlink requests per device whose response the server still recognizes.
    pub abandoned_per_device: usize,
    /// Open wait requests (Section 6.8) in total and per source prefix.
    pub waits_total: usize,
    pub waits_per_prefix: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            sync_body_bytes: c::SYNC_BODY_MIN_ACCEPTED,
            sync_burst: 120,
            syncs_per_minute: 600,
            sources: 65_536,
            downlink_bytes: 65_536,
            response_bytes: 131_072,
            handshakes_per_sync: 64,
            sessions_per_prefix: c::SERVER_PENDING_PER_PREFIX,
            sessions_total: 100_000,
            key_updates_per_device: 4,
            handshakes_per_device: 16,
            failed_combined_per_prefix_hour: c::FAILED_COMBINED_PER_PREFIX_HOUR,
            failed_combined_total: c::FAILED_COMBINED_TOTAL,
            responses_per_device: 4096,
            abandoned_per_device: 32,
            waits_total: 2048,
            waits_per_prefix: 32,
        }
    }
}

/// Token bucket per source.
#[derive(Debug, Default)]
pub(crate) struct RateLimit {
    /// Source -> (milli-tokens, time of the value).
    buckets: HashMap<IpAddr, (u64, Instant)>,
}

const MINUTE_MS: u64 = 60_000;

fn source_key(source: IpAddr) -> IpAddr {
    match source.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & !(u64::MAX as u128)).into()),
        v4 => v4,
    }
}

impl RateLimit {
    /// Takes one token. `Err` gives the time in seconds until the next token.
    pub fn take(&mut self, now: Instant, source: IpAddr, limits: &Limits) -> Result<(), u32> {
        let full = limits.sync_burst.max(1) as u64 * 1000;
        let rate = limits.syncs_per_minute.max(1) as u64;
        let refill =
            |(tokens, at): (u64, Instant)| {
                // tokens per minute x ms / 60,000 = milli-tokens x 1000 / 60,000
                full.min(tokens.saturating_add(
                    now.since(at).as_millis().saturating_mul(rate) * 1000 / MINUTE_MS,
                ))
            };
        let key = source_key(source);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= limits.sources.max(1) {
            // A full bucket carries no information.
            self.buckets.retain(|_, b| refill(*b) < full);
            if self.buckets.len() >= limits.sources.max(1) {
                return Err(((1000 * MINUTE_MS / rate).div_ceil(1000 * 1000)) as u32);
            }
        }
        let tokens = refill(self.buckets.get(&key).copied().unwrap_or((full, now)));
        if tokens < 1000 {
            // The stored time stays, so that short intervals are not rounded away.
            return Err(((1000 - tokens) * MINUTE_MS / rate)
                .div_ceil(1000 * 1000)
                .max(1) as u32);
        }
        self.buckets.insert(key, (tokens - 1000, now));
        Ok(())
    }
}

/// Failed combined requests of one session in the last hour (Section 8.3).
#[derive(Clone, Debug, Default)]
pub(crate) struct RecentFailures(Vec<(SourcePrefix, Instant)>);

const HOUR: Duration = Duration::from_hours(1);
/// Entries per session. An attacker with more prefixes only weakens a SHOULD limit; the total
/// limit does not depend on this list.
const RECENT_MAX: usize = 1024;

impl RecentFailures {
    pub fn count(&self, now: Instant, prefix: SourcePrefix) -> u32 {
        self.0
            .iter()
            .filter(|(p, at)| *p == prefix && !now.reached(*at + HOUR))
            .count() as u32
    }
    pub fn add(&mut self, now: Instant, prefix: SourcePrefix) {
        self.0.retain(|(_, at)| !now.reached(*at + HOUR));
        if self.0.len() >= RECENT_MAX {
            self.0.remove(0);
        }
        self.0.push((prefix, now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rate_limit_burst_refill_and_sources() {
        let l = Limits {
            sync_burst: 3,
            syncs_per_minute: 6,
            sources: 2,
            ..Default::default()
        };
        let mut r = RateLimit::default();
        let a = ip("192.0.2.1");
        for _ in 0..3 {
            assert_eq!(r.take(t(0), a, &l), Ok(()));
        }
        assert_eq!(r.take(t(0), a, &l), Err(10));
        assert_eq!(r.take(t(4_000), a, &l), Err(6));
        assert_eq!(r.take(t(9_999), a, &l), Err(1));
        assert_eq!(r.take(t(10_000), a, &l), Ok(()));
        assert_eq!(r.take(t(10_001), a, &l), Err(10));
        // The mapped form is the same source, another address is not.
        assert!(r.take(t(10_001), ip("::ffff:192.0.2.1"), &l).is_err());
        assert_eq!(r.take(t(10_001), ip("2001:db8::1"), &l), Ok(()));
        // The same /64 shares a bucket: 3 tokens in total.
        assert_eq!(r.take(t(10_001), ip("2001:db8::2"), &l), Ok(()));
        assert_eq!(r.take(t(10_001), ip("2001:db8::3"), &l), Ok(()));
        assert!(r.take(t(10_001), ip("2001:db8::4"), &l).is_err());
        // The table is full. A new source waits until a bucket is full again.
        assert_eq!(r.take(t(10_001), ip("198.51.100.1"), &l), Err(10));
        assert_eq!(r.take(t(60_000), ip("198.51.100.1"), &l), Ok(()));
        assert_eq!(r.buckets.len(), 1);
    }

    #[test]
    fn recent_failures_expire_after_one_hour() {
        let (p, q) = (SourcePrefix::V4([1, 2, 3]), SourcePrefix::V4([1, 2, 4]));
        let mut f = RecentFailures::default();
        f.add(t(0), p);
        f.add(t(1000), p);
        f.add(t(1000), q);
        assert_eq!((f.count(t(1000), p), f.count(t(1000), q)), (2, 1));
        assert_eq!(f.count(t(3_599_999), p), 2);
        assert_eq!(f.count(t(3_600_000), p), 1);
        assert_eq!(f.count(t(3_601_000), p), 0);
        for i in 0..2000u64 {
            f.add(t(4_000_000 + i), p);
        }
        assert_eq!(f.0.len(), RECENT_MAX);
    }
}
