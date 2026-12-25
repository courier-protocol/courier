//! Counts events in a sliding window of one hour, for the rate limits of Sections 4.6 and 6.1.

use courier_core::time::{Duration, Instant};
use std::collections::VecDeque;

const HOUR: Duration = Duration::from_hours(1);

/// The events of the last hour, each with a key. The callers bound the number of events.
#[derive(Clone, Debug)]
pub(crate) struct HourWindow<K>(VecDeque<(Instant, K)>);

impl<K: PartialEq> HourWindow<K> {
    pub fn new() -> Self {
        HourWindow(VecDeque::new())
    }
    pub fn record(&mut self, now: Instant, key: K) {
        self.prune(now);
        self.0.push_back((now, key));
    }
    pub fn prune(&mut self, now: Instant) {
        while self.0.front().is_some_and(|(t, _)| now.since(*t) >= HOUR) {
            self.0.pop_front();
        }
    }
    fn live(&self, now: Instant) -> impl Iterator<Item = &(Instant, K)> {
        self.0.iter().filter(move |(t, _)| now.since(*t) < HOUR)
    }
    pub fn count(&self, now: Instant) -> usize {
        self.live(now).count()
    }
    pub fn count_key(&self, now: Instant, key: &K) -> usize {
        self.live(now).filter(|(_, k)| k == key).count()
    }
    pub fn distinct(&self, now: Instant) -> usize {
        let live: Vec<&K> = self.live(now).map(|(_, k)| k).collect();
        live.iter()
            .enumerate()
            .filter(|(i, k)| !live[..*i].contains(k))
            .count()
    }
    /// The time at which the oldest event with a matching key leaves the window.
    pub fn next_free(&self, now: Instant, matches: impl Fn(&K) -> bool) -> Option<Instant> {
        self.live(now)
            .find(|(_, k)| matches(k))
            .map(|(t, _)| t.plus(HOUR))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_slides() {
        let mut w = HourWindow::new();
        let t = |s: u64| Instant::from_millis(s * 1000);
        w.record(t(0), 'a');
        w.record(t(10), 'b');
        w.record(t(20), 'a');
        assert_eq!(
            (w.count(t(20)), w.count_key(t(20), &'a'), w.distinct(t(20))),
            (3, 2, 2)
        );
        assert_eq!(w.next_free(t(20), |_| true), Some(t(3600)));
        assert_eq!(w.next_free(t(20), |k| *k == 'b'), Some(t(3610)));
        assert_eq!(w.count(Instant::from_millis(3_599_999)), 3);
        assert_eq!((w.count(t(3600)), w.count_key(t(3600), &'a')), (2, 1));
        assert_eq!(w.next_free(t(3620), |_| true), None);
        w.prune(t(3615));
        assert_eq!(w.0.len(), 1);
    }
}
