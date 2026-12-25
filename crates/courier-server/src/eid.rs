//! EID window of the server and search index over all devices (Section 3.3).

use courier_core::consts::{EID_WINDOW_HIGH_MARGIN, EID_WINDOW_LOW_MARGIN, EID_WINDOW_MAX};
use courier_core::ids::Eid;
use courier_core::time::{Duration, Instant};
use courier_security::{ContextSet, SetId};
use std::collections::{HashMap, VecDeque};

/// `kid_I` of a device.
pub(crate) type DevKey = [u8; 8];

// 1.02 x t / 900 s = 51 x t_ms / 45,000,000.
const RATE_NUM: u64 = 51;
const RATE_DEN: u64 = 45_000_000;

/// The evidence of one binding.
///
/// `n_high` is a maximum over all evidence of `n_e + ceil(rate x (now - t_e)) + 32`. All terms
/// grow at the same rate, so the piece with the largest `n_e - rate x t_e` gives the maximum at
/// every later time. One piece is therefore sufficient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub low: u32,
    pub best_n: u32,
    pub best_t: Instant,
}

impl Evidence {
    pub fn new(n: u32, t: Instant) -> Self {
        Evidence {
            low: n,
            best_n: n,
            best_t: t,
        }
    }

    /// Adds a piece. It can only raise the window. Returns `true` if something changed.
    pub fn add(&mut self, n: u32, t: Instant) -> bool {
        let rank = |n: u32, t: Instant| {
            n as i128 * RATE_DEN as i128 - t.as_millis() as i128 * RATE_NUM as i128
        };
        let before = *self;
        self.low = self.low.max(n);
        if rank(n, t) > rank(self.best_n, self.best_t) {
            (self.best_n, self.best_t) = (n, t);
        }
        *self != before
    }

    fn steps(&self, now: Instant) -> u64 {
        let dt = now.since(self.best_t).as_millis() as u128;
        u64::try_from((dt * RATE_NUM as u128).div_ceil(RATE_DEN as u128)).unwrap_or(u64::MAX)
    }

    /// Lowest and highest counter value that the server resolves. At most 4096 values: the
    /// lower edge rises when the window would be larger.
    pub fn window(&self, now: Instant) -> (u32, u32) {
        let high = (self.best_n as u64)
            .saturating_add(self.steps(now))
            .saturating_add(EID_WINDOW_HIGH_MARGIN as u64);
        let high = u32::try_from(high).unwrap_or(u32::MAX);
        let low = self
            .low
            .saturating_sub(EID_WINDOW_LOW_MARGIN)
            .max(high.saturating_sub(EID_WINDOW_MAX - 1));
        (low, high)
    }

    /// The next time at which the window changes without new evidence.
    pub fn next_change(&self, now: Instant) -> Instant {
        self.best_t + Duration::from_millis(self.steps(now).saturating_mul(RATE_DEN) / RATE_NUM + 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    pub device: DevKey,
    pub set: SetId,
    pub n: u32,
}

/// EIDs of one context set, for the counter values `first..`.
#[derive(Debug)]
pub(crate) struct Cover {
    set: SetId,
    first: u32,
    eids: VecDeque<Eid>,
}

/// All EIDs inside the windows of all devices.
#[derive(Debug, Default)]
pub(crate) struct EidIndex {
    // By the first 6 bytes, so that both advertised forms use one map.
    map: HashMap<[u8; 6], Vec<(Match, Eid)>>,
}

fn prefix(eid: &Eid) -> [u8; 6] {
    let mut p = [0; 6];
    p.copy_from_slice(&eid.as_slice()[..6]);
    p
}

impl EidIndex {
    /// All counter values whose EID has the advertised form `eid`.
    pub fn resolve(&self, eid: &Eid) -> Vec<Match> {
        let found = self.map.get(&prefix(eid)).into_iter().flatten();
        found
            .filter(|(_, full)| full.matches_advertised(eid))
            .map(|(m, _)| *m)
            .collect()
    }

    fn add(&mut self, m: Match, eid: Eid) {
        self.map.entry(prefix(&eid)).or_default().push((m, eid));
    }

    fn remove(&mut self, m: Match, eid: &Eid) {
        if let Some(v) = self.map.get_mut(&prefix(eid)) {
            v.retain(|(x, _)| *x != m);
            if v.is_empty() {
                self.map.remove(&prefix(eid));
            }
        }
    }

    fn clear(&mut self, device: DevKey, cover: &Cover) {
        for (k, eid) in cover.eids.iter().enumerate() {
            self.remove(
                Match {
                    device,
                    set: cover.set,
                    n: cover.first + k as u32,
                },
                eid,
            );
        }
    }

    /// Makes `covers` equal to `window` under each of `sets`. A moved window costs one HMAC per
    /// new value and set.
    pub fn update<'a>(
        &mut self,
        device: DevKey,
        covers: &mut Vec<Cover>,
        sets: impl Iterator<Item = (SetId, &'a ContextSet)>,
        window: Option<(u32, u32)>,
    ) {
        let mut old = std::mem::take(covers);
        if let Some((low, high)) = window {
            for (set, keys) in sets {
                let mut c = match old.iter().position(|c| c.set == set) {
                    Some(i) => old.swap_remove(i),
                    None => Cover {
                        set,
                        first: low,
                        eids: VecDeque::new(),
                    },
                };
                let end = c.first as u64 + c.eids.len() as u64;
                if low < c.first || low as u64 > end || (high as u64) + 1 < end {
                    self.clear(device, &c);
                    c = Cover {
                        set,
                        first: low,
                        eids: VecDeque::new(),
                    };
                }
                while c.first < low {
                    if let Some(eid) = c.eids.pop_front() {
                        self.remove(
                            Match {
                                device,
                                set,
                                n: c.first,
                            },
                            &eid,
                        );
                    }
                    c.first += 1;
                }
                for n in c.first as u64 + c.eids.len() as u64..=high as u64 {
                    let n = n as u32;
                    let eid = keys.eid(n);
                    self.add(Match { device, set, n }, eid);
                    c.eids.push_back(eid);
                }
                covers.push(c);
            }
        }
        for c in &old {
            self.clear(device, c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: u64 = 900_000;
    fn t(ms: u64) -> Instant {
        Instant::from_millis(ms)
    }

    #[test]
    fn window_formula() {
        let e = Evidence::new(1000, t(5 * P));
        assert_eq!(e.window(t(5 * P)), (904, 1032));
        // ceil(1.02 x 1 ms / 900 s) = 1, ceil(1.02 x 50) = 51, one ms more gives 52.
        assert_eq!(e.window(t(5 * P + 1)), (904, 1033));
        assert_eq!(e.window(t(55 * P)), (904, 1000 + 51 + 32));
        assert_eq!(e.window(t(55 * P + 1)), (904, 1000 + 52 + 32));
        // Before the evidence, and at the ends of the number range.
        assert_eq!(e.window(t(0)), (904, 1032));
        assert_eq!(Evidence::new(3, t(0)).window(t(0)), (0, 35));
        assert_eq!(
            Evidence::new(u32::MAX, t(0)).window(t(u64::MAX)).1,
            u32::MAX
        );
    }

    #[test]
    fn evidence_only_raises() {
        let mut e = Evidence::new(1000, t(0));
        let now = t(20 * P);
        let before = e.window(now);
        // An old counter value that arrives now does not move the window.
        assert!(!e.add(990, now));
        assert_eq!(e.window(now), before);
        // A value that is newer than n_low but behind the clock raises only the lower edge.
        assert!(e.add(1010, now));
        assert_eq!(e.window(now), (before.0 + 10, before.1));
        // A value ahead of the clock (reboot) raises both.
        assert!(e.add(1040, now));
        assert_eq!(e.window(now), (944, 1072));
    }

    /// The single stored piece gives the maximum over all evidence at every later time.
    #[test]
    fn best_piece_equals_maximum_over_all() {
        let all = [
            (100u32, 0u64),
            (104, 3 * P),
            (103, 3 * P + 5),
            (140, 9 * P),
            (141, 40 * P),
            (199, 60 * P + 7),
        ];
        let mut e = Evidence::new(all[0].0, t(all[0].1));
        for (i, (n, at)) in all.iter().enumerate() {
            e.add(*n, t(*at));
            for later in [0, 1, P / 2, P, 7 * P + 3, 400 * P] {
                let now = at + later;
                let max = all[..=i]
                    .iter()
                    .map(|(n, at)| *n as u64 + (51 * (now - at)).div_ceil(45_000_000) + 32)
                    .max();
                assert_eq!(Some(e.window(t(now)).1 as u64), max);
            }
        }
    }

    #[test]
    fn window_has_at_most_4096_values() {
        let e = Evidence::new(10_000, t(0));
        let (lo, hi) = e.window(t(3900 * P));
        assert_eq!(hi, 10_000 + 3978 + 32);
        assert_eq!(hi - lo, 4095);
        assert!(lo > 10_000 - 96);
    }

    #[test]
    fn next_change_is_exact() {
        let e = Evidence::new(7, t(123));
        let mut now = t(123);
        for _ in 0..200 {
            let next = e.next_change(now);
            assert!(next > now);
            assert_eq!(
                e.window(t(next.as_millis() - 1)),
                e.window(t(now.as_millis().max(124).min(next.as_millis() - 1)))
            );
            assert!(e.window(next).1 > e.window(now).1);
            now = next;
        }
    }

    #[test]
    fn index_follows_the_window() {
        let a = ContextSet::from_prk_exporter(&[1; 32]).unwrap();
        let b = ContextSet::from_prk_exporter(&[2; 32]).unwrap();
        let dev = [9; 8];
        let mut ix = EidIndex::default();
        let mut covers = Vec::new();
        let sets = |both: bool| {
            [(SetId(0), &a), (SetId(1), &b)]
                .into_iter()
                .take(1 + both as usize)
        };
        let check = |ix: &EidIndex, set: u32, keys: &ContextSet, lo: u32, hi: u32| {
            for n in lo.saturating_sub(3)..hi + 3 {
                let found = ix.resolve(&keys.eid(n));
                let short = ix.resolve(&keys.eid(n).truncated());
                let want = Match {
                    device: dev,
                    set: SetId(set),
                    n,
                };
                assert_eq!(
                    found,
                    if (lo..=hi).contains(&n) {
                        vec![want]
                    } else {
                        vec![]
                    },
                    "{n}"
                );
                assert_eq!(found, short);
            }
        };
        // Growth, shift, a jump, a second set, and a step back.
        for (lo, hi) in [
            (4, 132),
            (4, 133),
            (20, 150),
            (900, 1030),
            (1031, 1040),
            (1030, 1032),
        ] {
            ix.update(dev, &mut covers, sets(false), Some((lo, hi)));
            check(&ix, 0, &a, lo, hi);
            assert_eq!(ix.map.len(), (hi - lo + 1) as usize);
        }
        ix.update(dev, &mut covers, sets(true), Some((1030, 1040)));
        check(&ix, 0, &a, 1030, 1040);
        check(&ix, 1, &b, 1030, 1040);
        ix.update(
            dev,
            &mut covers,
            [(SetId(1), &b)].into_iter(),
            Some((1030, 1040)),
        );
        assert!(ix.resolve(&a.eid(1035)).is_empty());
        check(&ix, 1, &b, 1030, 1040);
        ix.update(dev, &mut covers, sets(true), None);
        assert!(ix.map.is_empty() && covers.is_empty());
        // The end of the counter range does not overflow.
        ix.update(
            dev,
            &mut covers,
            sets(false),
            Some((u32::MAX - 2, u32::MAX)),
        );
        assert_eq!(ix.resolve(&a.eid(u32::MAX)).len(), 1);
        ix.update(
            dev,
            &mut covers,
            sets(false),
            Some((u32::MAX - 1, u32::MAX)),
        );
        assert_eq!(ix.map.len(), 2);
    }
}
