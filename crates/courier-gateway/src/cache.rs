//! Message cache of the gateway (Section 6.7): uplinks and downlinks, separated by server name.
//!
//! Every key contains the `server-name`. No function returns an entry of another name.

use courier_core::cbor::ServerName;
use courier_core::consts::{
    CACHE_SHARE_PER_NAME_PERCENT, CACHE_SHARE_UNCHECKED_PERCENT, DOWNLINK_SENDS_PER_EID,
    GATEWAY_UPLINK_TTL, TAGS_PER_DOWNLINK_MAX,
};
use courier_core::ids::Eid;
use courier_core::time::{earliest, Duration, Instant};
use std::collections::BTreeMap;

pub(crate) type MsgId = [u8; 8];
type Key = (ServerName, MsgId);

/// Bytes that an entry counts in addition to its message and tags.
pub(crate) const ENTRY_OVERHEAD: usize = 128;
/// Most EIDs for which a downlink keeps a delivery record. No further EID receives it. The
/// value covers all 98 tags and 30 other EIDs that offered the uplink of a response.
const DELIVERIES_MAX: usize = 128;
/// Most uplink identifiers that one stored response answers.
const RESPONSE_TO_MAX: usize = 8;

#[derive(Clone, Debug)]
pub(crate) struct Uplink {
    pub eid: Eid,
    pub msg: Vec<u8>,
    pub received: Instant,
    /// Age at `received`. Not zero for an entry from non-volatile memory.
    pub prior_age: Duration,
    pub seq: u64,
    /// The gateway sends the uplink at this time.
    pub ready_at: Instant,
    /// The uplink waits only for further uplinks of its session. It can go earlier.
    pub collecting: bool,
    /// Number of `keep` results (status 1).
    pub kept: u32,
    /// The uplink was in a rejected request. It goes in a request of its own (Section 6.4).
    pub solo: bool,
    pub in_flight: Option<crate::RequestId>,
}

impl Uplink {
    fn size(&self) -> usize {
        self.msg.len() + ENTRY_OVERHEAD
    }
    fn expires(&self) -> Instant {
        let left = GATEWAY_UPLINK_TTL
            .as_millis()
            .saturating_sub(self.prior_age.as_millis());
        self.received.plus(Duration::from_millis(left))
    }
    pub fn age(&self, now: Instant) -> Duration {
        let ms = self
            .prior_age
            .as_millis()
            .saturating_add(now.since(self.received).as_millis());
        Duration::from_millis(ms)
    }
}

/// What the gateway did with a downlink for one EID (as advertised).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Delivery {
    pub sent: u8,
    /// Connections that the downlink caused.
    pub wakes: u8,
    pub acked: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Downlink {
    pub msg: Vec<u8>,
    pub tags: Vec<[u8; 8]>,
    pub wake: bool,
    pub response_to: Vec<MsgId>,
    pub expires: Instant,
    /// Order of the first receipt.
    pub seq: u64,
    pub deliveries: BTreeMap<Eid, Delivery>,
}

impl Downlink {
    fn size(&self) -> usize {
        self.msg.len() + ENTRY_OVERHEAD + 8 * self.tags.len()
    }
    /// The limit of 3 deliveries per EID is not reached.
    pub fn sendable(&self, eid: &Eid) -> bool {
        match self.deliveries.get(eid) {
            Some(d) => d.sent < DOWNLINK_SENDS_PER_EID,
            None => self.deliveries.len() < DELIVERIES_MAX,
        }
    }
    /// The downlink is a reason to connect to a device with this EID (Sections 4.6, 6.4).
    ///
    /// SPEC-GAP: Section 6.4 limits deliveries per EID, not connections. A device that never
    /// accepts the downlink would be woken every 60 s until the TTL ends. The limit of 3
    /// applies to the connections as well.
    pub fn wakes(&self, eid: &Eid) -> bool {
        let d = self.deliveries.get(eid).copied().unwrap_or_default();
        self.wake && self.sendable(eid) && !d.acked && d.wakes < DOWNLINK_SENDS_PER_EID
    }
    pub fn delivery(&mut self, eid: Eid) -> &mut Delivery {
        self.deliveries.entry(eid).or_default()
    }
}

pub(crate) struct Cache {
    limit: usize,
    used: usize,
    usage: BTreeMap<ServerName, usize>,
    uplinks: BTreeMap<Key, Uplink>,
    downlinks: BTreeMap<Key, Downlink>,
    seq: u64,
    /// No entry expires before this time.
    next_expiry: Option<Instant>,
}

fn range(name: &ServerName) -> std::ops::RangeInclusive<Key> {
    (name.clone(), [0; 8])..=(name.clone(), [0xff; 8])
}

impl Cache {
    pub fn new(limit: usize) -> Self {
        Cache {
            limit,
            used: 0,
            usage: BTreeMap::new(),
            uplinks: BTreeMap::new(),
            downlinks: BTreeMap::new(),
            seq: 0,
            next_expiry: None,
        }
    }

    pub fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
    /// Number of the newest entry.
    pub fn last_seq(&self) -> u64 {
        self.seq
    }
    pub fn next_expiry(&self) -> Option<Instant> {
        self.next_expiry
    }
    /// Share of one `server-name` in bytes.
    pub fn name_share(&self) -> usize {
        percent(self.limit, CACHE_SHARE_PER_NAME_PERCENT)
    }

    pub fn uplink(&self, name: &ServerName, id: &MsgId) -> Option<&Uplink> {
        self.uplinks.get(&(name.clone(), *id))
    }
    pub fn uplink_mut(&mut self, name: &ServerName, id: &MsgId) -> Option<&mut Uplink> {
        self.uplinks.get_mut(&(name.clone(), *id))
    }
    pub fn uplinks_of(&self, name: &ServerName) -> impl Iterator<Item = (&MsgId, &Uplink)> {
        self.uplinks.range(range(name)).map(|((_, id), u)| (id, u))
    }
    pub fn uplinks(&self) -> impl Iterator<Item = (&ServerName, &MsgId, &Uplink)> {
        self.uplinks.iter().map(|((n, id), u)| (n, id, u))
    }
    pub fn downlinks_of(&self, name: &ServerName) -> impl Iterator<Item = (&MsgId, &Downlink)> {
        self.downlinks
            .range(range(name))
            .map(|((_, id), d)| (id, d))
    }
    pub fn downlinks(&self) -> impl Iterator<Item = (&ServerName, &MsgId, &Downlink)> {
        self.downlinks.iter().map(|((n, id), d)| (n, id, d))
    }
    pub fn downlinks_mut(&mut self) -> impl Iterator<Item = (&ServerName, &mut Downlink)> {
        self.downlinks.iter_mut().map(|((n, _), d)| (n, d))
    }
    pub fn downlink_mut(&mut self, name: &ServerName, id: &MsgId) -> Option<&mut Downlink> {
        self.downlinks.get_mut(&(name.clone(), *id))
    }

    pub fn remove_uplink(&mut self, name: &ServerName, id: &MsgId) -> Option<Uplink> {
        let u = self.uplinks.remove(&(name.clone(), *id))?;
        self.release(name, u.size());
        Some(u)
    }
    pub fn remove_downlink(&mut self, name: &ServerName, id: &MsgId) -> Option<Downlink> {
        let d = self.downlinks.remove(&(name.clone(), *id))?;
        self.release(name, d.size());
        Some(d)
    }

    fn release(&mut self, name: &ServerName, size: usize) {
        self.used = self.used.saturating_sub(size);
        if let Some(u) = self.usage.get_mut(name) {
            *u = u.saturating_sub(size);
            if *u == 0 {
                self.usage.remove(name);
            }
        }
    }
    fn account(&mut self, name: &ServerName, size: usize, expires: Instant) {
        self.used += size;
        *self.usage.entry(name.clone()).or_insert(0) += size;
        self.next_expiry = earliest(self.next_expiry, Some(expires));
    }

    /// Removes the entries whose TTL ended.
    pub fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_none_or(|t| !now.reached(t)) {
            return;
        }
        let up: Vec<Key> = self
            .uplinks
            .iter()
            .filter(|(_, u)| now.reached(u.expires()))
            .map(|(k, _)| k.clone())
            .collect();
        for (n, id) in up {
            self.remove_uplink(&n, &id);
        }
        let down: Vec<Key> = self
            .downlinks
            .iter()
            .filter(|(_, d)| now.reached(d.expires))
            .map(|(k, _)| k.clone())
            .collect();
        for (n, id) in down {
            self.remove_downlink(&n, &id);
        }
        let u = self.uplinks.values().map(Uplink::expires).min();
        let d = self.downlinks.values().map(|d| d.expires).min();
        self.next_expiry = earliest(u, d);
    }

    /// Stores an uplink. Returns `false` if there is no room. The gateway then sends NACK.
    /// `passed` tells if a name has a cached success of the consent check.
    pub fn insert_uplink(
        &mut self,
        name: &ServerName,
        id: MsgId,
        u: Uplink,
        passed: impl Fn(&ServerName) -> bool,
    ) -> bool {
        if !self.make_room(name, u.size(), passed) {
            return false;
        }
        self.account(name, u.size(), u.expires());
        self.uplinks.insert((name.clone(), id), u);
        true
    }

    /// Stores a downlink, or adds the tags of a further copy to the stored one. The delivery
    /// records stay, so a further copy does not reset the limit of 3 deliveries per EID.
    pub fn insert_downlink(
        &mut self,
        name: &ServerName,
        id: MsgId,
        mut d: Downlink,
        passed: impl Fn(&ServerName) -> bool,
    ) -> bool {
        if let Some(old) = self.remove_downlink(name, &id) {
            merge(&mut d.tags, old.tags, TAGS_PER_DOWNLINK_MAX);
            merge(&mut d.response_to, old.response_to, RESPONSE_TO_MAX);
            d.wake |= old.wake;
            d.expires = d.expires.max(old.expires);
            d.seq = old.seq;
            d.deliveries = old.deliveries;
        }
        if !self.make_room(name, d.size(), passed) {
            return false;
        }
        self.account(name, d.size(), d.expires);
        self.downlinks.insert((name.clone(), id), d);
        true
    }

    /// Makes room for `size` bytes of `name` within the shares of Section 6.7.
    ///
    /// SPEC-GAP: Section 6.7 defines what happens when the cache is full, not when a share is
    /// full. An acknowledged uplink is not removed for that: the oldest downlinks of the same
    /// name go first, because their server still holds them. Then the new entry is refused.
    fn make_room(
        &mut self,
        name: &ServerName,
        size: usize,
        passed: impl Fn(&ServerName) -> bool,
    ) -> bool {
        loop {
            let own = self.usage.get(name).copied().unwrap_or(0);
            let unchecked: usize = self
                .usage
                .iter()
                .filter(|(n, _)| !passed(n))
                .map(|(_, u)| u)
                .sum();
            let fits = own + size <= self.name_share()
                && (passed(name)
                    || unchecked + size <= percent(self.limit, CACHE_SHARE_UNCHECKED_PERCENT));
            if fits {
                break;
            }
            let oldest = self
                .downlinks_of(name)
                .min_by_key(|(_, d)| d.seq)
                .map(|(id, _)| *id);
            match oldest {
                Some(id) => self.remove_downlink(name, &id),
                None => return false,
            };
        }
        while self.used + size > self.limit {
            if !self.evict_oldest_of_largest() {
                return false;
            }
        }
        true
    }

    fn evict_oldest_of_largest(&mut self) -> bool {
        let Some(name) = self
            .usage
            .iter()
            .max_by_key(|(_, u)| **u)
            .map(|(n, _)| n.clone())
        else {
            return false;
        };
        let up = self
            .uplinks_of(&name)
            .min_by_key(|(_, u)| u.seq)
            .map(|(id, u)| (u.seq, *id));
        let down = self
            .downlinks_of(&name)
            .min_by_key(|(_, d)| d.seq)
            .map(|(id, d)| (d.seq, *id));
        match (up, down) {
            (Some((us, _)), Some((ds, id))) if ds < us => {
                self.remove_downlink(&name, &id).is_some()
            }
            (Some((_, id)), _) => self.remove_uplink(&name, &id).is_some(),
            (None, Some((_, id))) => self.remove_downlink(&name, &id).is_some(),
            (None, None) => false,
        }
    }

    /// Recomputes the accounting from the entries. Tests compare it with the running values.
    #[cfg(test)]
    pub fn check(&self) {
        let mut usage: BTreeMap<ServerName, usize> = BTreeMap::new();
        for ((n, _), u) in &self.uplinks {
            *usage.entry(n.clone()).or_default() += u.size();
        }
        for ((n, _), d) in &self.downlinks {
            *usage.entry(n.clone()).or_default() += d.size();
            assert!(d.tags.len() <= TAGS_PER_DOWNLINK_MAX && d.deliveries.len() <= DELIVERIES_MAX);
            assert!(d
                .deliveries
                .values()
                .all(|v| v.sent <= DOWNLINK_SENDS_PER_EID));
        }
        assert_eq!(usage, self.usage);
        assert_eq!(usage.values().sum::<usize>(), self.used);
        assert!(self.used <= self.limit);
        assert!(usage.values().all(|u| *u <= self.name_share()));
    }
}

/// `new` keeps its order and gets the values of `old` that it does not contain, up to `max`.
fn merge(new: &mut Vec<[u8; 8]>, old: Vec<[u8; 8]>, max: usize) {
    for v in old {
        if new.len() >= max {
            break;
        }
        if !new.contains(&v) {
            new.push(v);
        }
    }
}

fn percent(n: usize, p: u32) -> usize {
    (n as u128 * u128::from(p) / 100) as usize
}

/// Delay after the k-th failure: `first` x 2^(k-1), at most `max`.
pub(crate) fn doubling(first: Duration, k: u32, max: Duration) -> Duration {
    let factor = 1u64 << k.saturating_sub(1).min(20);
    Duration::from_millis(first.as_millis().saturating_mul(factor)).min(max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> ServerName {
        ServerName::new(s).unwrap()
    }
    fn up(c: &mut Cache, now: Instant, len: usize) -> Uplink {
        Uplink {
            eid: Eid::full([1; 8]),
            msg: vec![7; len],
            received: now,
            prior_age: Duration::ZERO,
            seq: c.next_seq(),
            ready_at: now,
            collecting: false,
            kept: 0,
            solo: false,
            in_flight: None,
        }
    }
    fn down(c: &mut Cache, expires: Instant, len: usize) -> Downlink {
        Downlink {
            msg: vec![8; len],
            tags: vec![[1; 8]],
            wake: true,
            response_to: vec![],
            expires,
            seq: c.next_seq(),
            deliveries: BTreeMap::new(),
        }
    }
    const T0: Instant = Instant(0);
    fn id(i: u32) -> MsgId {
        let mut m = [0; 8];
        m[..4].copy_from_slice(&i.to_be_bytes());
        m
    }

    #[test]
    fn share_of_one_name() {
        // 25 % of 8000 = 2000 bytes = 10 entries of 200 bytes.
        let mut c = Cache::new(8000);
        for i in 0..10 {
            let u = up(&mut c, T0, 72);
            assert!(c.insert_uplink(&n("a.example"), id(i), u, |_| true));
        }
        let u = up(&mut c, T0, 72);
        assert!(!c.insert_uplink(&n("a.example"), id(10), u.clone(), |_| true));
        assert_eq!(c.uplinks_of(&n("a.example")).count(), 10);
        // Another name still has its own share.
        assert!(c.insert_uplink(&n("b.example"), id(10), u, |_| true));
        c.check();
    }

    #[test]
    fn share_of_unchecked_names_is_common() {
        // 10 % of 8000 = 800 bytes = 4 entries, over all unchecked names.
        let mut c = Cache::new(8000);
        let passed = |x: &ServerName| x.as_str() == "ok.example";
        for i in 0..4 {
            let u = up(&mut c, T0, 72);
            assert!(c.insert_uplink(&n(&format!("x{i}.example")), id(i), u, passed));
        }
        let u = up(&mut c, T0, 72);
        assert!(!c.insert_uplink(&n("y.example"), id(9), u.clone(), passed));
        assert!(c.insert_uplink(&n("ok.example"), id(9), u, passed));
        c.check();
    }

    /// The share is 10 %, not 9 or 11: of 20000 bytes exactly 10 entries of 200 bytes fit.
    #[test]
    fn share_of_unchecked_names_is_10_percent() {
        let mut c = Cache::new(20_000);
        for i in 0..10 {
            let u = up(&mut c, T0, 72);
            assert!(
                c.insert_uplink(&n(&format!("x{i}.example")), id(i), u, |_| false),
                "{i}"
            );
        }
        let u = up(&mut c, T0, 72);
        assert!(!c.insert_uplink(&n("y.example"), id(99), u, |_| false));
        c.check();
    }

    #[test]
    fn full_cache_evicts_the_oldest_of_the_largest_share() {
        let mut c = Cache::new(8000);
        // b, c, d, e use 1800 to 2000 bytes; a is the largest with 2000 and has the oldest entry.
        for (k, name) in ["a.example", "b.example", "c.example", "d.example"]
            .iter()
            .enumerate()
        {
            for i in 0..10 - (k > 0) as u32 {
                let u = up(&mut c, T0, 72);
                assert!(c.insert_uplink(&n(name), id(i), u, |_| true));
            }
        }
        assert_eq!(c.used, 7400);
        for i in 0..3 {
            let u = up(&mut c, T0, 72);
            assert!(c.insert_uplink(&n("e.example"), id(i), u, |_| true));
        }
        assert_eq!(c.used, 8000);
        let u = up(&mut c, T0, 72);
        assert!(c.insert_uplink(&n("e.example"), id(3), u, |_| true));
        assert!(c.uplink(&n("a.example"), &id(0)).is_none());
        assert!(c.uplink(&n("a.example"), &id(1)).is_some());
        assert_eq!(c.uplinks().count(), 40);
        c.check();
    }

    #[test]
    fn downlinks_give_way_to_uplinks_of_the_same_name() {
        let mut c = Cache::new(8000);
        for i in 0..9 {
            let d = down(&mut c, Instant(99), 72);
            assert!(c.insert_downlink(&n("a.example"), id(i), d, |_| true));
        }
        let u = up(&mut c, T0, 200);
        assert!(c.insert_uplink(&n("a.example"), id(100), u, |_| true));
        assert!(c.downlink_mut(&n("a.example"), &id(0)).is_none());
        assert!(c.downlink_mut(&n("a.example"), &id(1)).is_some());
        c.check();
    }

    #[test]
    fn expiry() {
        let mut c = Cache::new(100_000);
        let ttl = GATEWAY_UPLINK_TTL.as_millis();
        let u = up(&mut c, Instant(5), 72);
        c.insert_uplink(&n("a.example"), id(0), u, |_| true);
        let d = down(&mut c, Instant(1000), 72);
        c.insert_downlink(&n("a.example"), id(0), d, |_| true);
        assert_eq!(c.next_expiry(), Some(Instant(1000)));
        c.expire(Instant(999));
        assert_eq!(c.downlinks().count(), 1);
        c.expire(Instant(1000));
        assert_eq!((c.downlinks().count(), c.uplinks().count()), (0, 1));
        assert_eq!(c.next_expiry(), Some(Instant(5 + ttl)));
        c.expire(Instant(4 + ttl));
        assert_eq!(c.uplinks().count(), 1);
        c.expire(Instant(5 + ttl));
        assert_eq!((c.uplinks().count(), c.used, c.next_expiry()), (0, 0, None));
        c.check();
    }

    #[test]
    fn copy_of_a_downlink_keeps_its_delivery_records() {
        let mut c = Cache::new(100_000);
        let e = Eid::short([3; 6]);
        let d = down(&mut c, Instant(1000), 72);
        c.insert_downlink(&n("a.example"), id(0), d, |_| true);
        let first = c.downlink_mut(&n("a.example"), &id(0)).unwrap();
        first.delivery(e).sent = 3;
        let seq = first.seq;
        assert!(!first.sendable(&e) && !first.wakes(&e) && first.wakes(&Eid::short([4; 6])));
        let mut d = down(&mut c, Instant(500), 72);
        d.tags = (0..98u8).map(|i| [i + 2; 8]).collect();
        d.wake = false;
        c.insert_downlink(&n("a.example"), id(0), d, |_| true);
        let m = c.downlink_mut(&n("a.example"), &id(0)).unwrap();
        assert_eq!(
            (m.tags.len(), m.wake, m.expires, m.seq),
            (98, true, Instant(1000), seq)
        );
        assert!(!m.sendable(&e));
        c.check();
        // The number of delivery records is bounded.
        let m = c.downlink_mut(&n("a.example"), &id(0)).unwrap();
        for i in 0..200u8 {
            let e = Eid::short([i; 6]);
            if m.sendable(&e) {
                m.delivery(e).sent += 1;
            }
        }
        assert_eq!(m.deliveries.len(), DELIVERIES_MAX);
    }

    #[test]
    fn names_are_separate_and_doubling_is_bounded() {
        let mut c = Cache::new(100_000);
        let u = up(&mut c, T0, 10);
        c.insert_uplink(&n("a.example"), id(1), u, |_| true);
        assert!(c.uplink(&n("b.example"), &id(1)).is_none());
        assert!(c.remove_uplink(&n("b.example"), &id(1)).is_none());
        assert_eq!(c.uplinks_of(&n("b.example")).count(), 0);
        let f = |k| doubling(Duration(60), k, Duration(500)).as_millis();
        assert_eq!(
            [f(0), f(1), f(2), f(3), f(4), f(5), f(u32::MAX)],
            [60, 60, 120, 240, 480, 500, 500]
        );
    }
}
