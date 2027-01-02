//! State per `server-name`: consent check (Section 6.1) and sync (Sections 6.2 to 6.4).

use crate::cache::doubling;
use crate::{NetError, RequestId};
use courier_core::consts::{
    CONSENT_FAILURE_FIRST, CONSENT_FAILURE_MAX, CONSENT_VALIDITY_MAX_S, CONSENT_VALIDITY_MIN_S,
    SIGHTING_INTERVAL_DEFAULT_S, SYNC_RETRY_FIRST, SYNC_RETRY_MAX, WAIT_RETRY_FIRST,
    WAIT_RETRY_MAX, WAIT_SPACING,
};
use courier_core::ids::Eid;
use courier_core::time::{Duration, Instant};
use std::collections::{BTreeMap, BTreeSet};

/// Shortest sighting interval that the gateway uses. SPEC-GAP: key 3 of the sync response has
/// no lower bound. With 0 every advertisement would cause a sync. A longer interval than the
/// server asks for conforms to Section 6.2.
pub(crate) const SIGHTING_INTERVAL_MIN: Duration = Duration::from_secs(60);
/// Longest time that `Retry-After` can stop the syncs. After it all cached uplinks are expired.
const RETRY_AFTER_MAX_S: u32 = 86_400;

/// Sighting of one EID towards one server.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SightingState {
    pub reported: Option<Instant>,
    /// The sighting waits for a sync until this time.
    pub pending: Option<Instant>,
    pub solo: bool,
    /// Reception of the last sighting with location that went to this server for this EID.
    pub located: Option<Instant>,
}

/// Wait request towards one server (Section 6.8).
#[derive(Debug, Default)]
pub(crate) struct Wait {
    /// The open request and its EIDs.
    pub open: Option<RequestId>,
    pub eids: BTreeSet<Eid>,
    /// A request has to start: an EID is new, or the last request ended.
    pub due: bool,
    /// No start before this time.
    pub not_before: Option<Instant>,
    pub failures: u32,
    /// The server asked for the delay. A new Internet connection does not end it.
    pub overloaded: bool,
}

impl Wait {
    pub fn ended(&mut self) {
        self.open = None;
        self.eids.clear();
        self.due = true;
    }

    /// `random` spreads the gateways after a fault of the server: 0 to `u32::MAX` adds up to one
    /// half to the time of the server, and is a factor of 0.5 to 1.5 for the own time.
    pub fn failed(&mut self, now: Instant, error: &NetError, random: u32) {
        let part = |ms: u64| (u128::from(ms) * u128::from(random) / u128::from(u32::MAX)) as u64;
        let ms = match error {
            NetError::Overloaded {
                retry_after_s: Some(s),
            } => {
                self.overloaded = true;
                let ms = u64::from((*s).clamp(1, RETRY_AFTER_MAX_S)) * 1000;
                ms + part(ms / 2)
            }
            _ => {
                self.failures = self.failures.saturating_add(1);
                let ms = doubling(WAIT_RETRY_FIRST, self.failures, WAIT_RETRY_MAX).as_millis();
                ms / 2 + part(ms)
            }
        };
        let until = now.plus(Duration::from_millis(ms));
        self.not_before = Some(self.not_before.map_or(until, |t| t.max(until)));
    }
}

pub(crate) struct Server {
    pub hint: [u8; 4],
    pub last_used: Instant,
    /// The server offers blobs (key 3 of `consent`).
    pub blobs: bool,
    /// The server offers wait requests (key 4 of `consent`).
    pub waits: bool,
    pub wait: Wait,
    /// Cached success of the consent check.
    pub passed_until: Option<Instant>,
    /// The name passed a check before. It is no new name.
    pub ever_passed: bool,
    pub failures: u32,
    /// Cached failure.
    pub failed_until: Option<Instant>,
    /// Next attempt after a check that ended because the gateway was offline.
    pub retry_at: Option<Instant>,
    pub checking: Option<RequestId>,
    /// A device presented the name and no check ran since.
    pub learned: bool,

    pub interval: Duration,
    pub backoff: Option<Instant>,
    /// The server asked for the delay. A new Internet connection does not end it.
    pub overloaded: bool,
    pub sync_failures: u32,
    pub in_flight: usize,
    /// Most items per request after HTTP 413.
    pub item_limit: Option<usize>,
    pub sightings: BTreeMap<Eid, SightingState>,
}

impl Server {
    pub fn new(hint: [u8; 4], now: Instant) -> Self {
        Server {
            hint,
            last_used: now,
            blobs: false,
            waits: false,
            wait: Wait::default(),
            passed_until: None,
            ever_passed: false,
            failures: 0,
            failed_until: None,
            retry_at: None,
            checking: None,
            learned: false,
            interval: Duration::from_secs(u64::from(SIGHTING_INTERVAL_DEFAULT_S)),
            backoff: None,
            overloaded: false,
            sync_failures: 0,
            in_flight: 0,
            item_limit: None,
            sightings: BTreeMap::new(),
        }
    }

    pub fn passed(&self, now: Instant) -> bool {
        self.passed_until.is_some_and(|t| !now.reached(t))
    }
    pub fn failed(&self, now: Instant) -> bool {
        self.failed_until.is_some_and(|t| !now.reached(t))
    }
    pub fn backing_off(&self, now: Instant) -> bool {
        self.backoff.is_some_and(|t| !now.reached(t))
    }

    pub fn check_passed(&mut self, now: Instant, validity_s: u32, blobs: bool, waits: bool) {
        self.blobs = blobs;
        self.waits = waits;
        self.wait.due = true;
        let v = validity_s.clamp(CONSENT_VALIDITY_MIN_S, CONSENT_VALIDITY_MAX_S);
        self.passed_until = Some(now.plus(Duration::from_secs(u64::from(v))));
        self.ever_passed = true;
        self.failures = 0;
        self.failed_until = None;
        self.retry_at = None;
        self.last_used = now;
    }

    pub fn check_failed(&mut self, now: Instant) {
        self.passed_until = None;
        self.failures = self.failures.saturating_add(1);
        self.failed_until = Some(now.plus(doubling(
            CONSENT_FAILURE_FIRST,
            self.failures,
            CONSENT_FAILURE_MAX,
        )));
    }

    /// The check gave no statement about the name, because the gateway was offline.
    pub fn check_offline(&mut self, now: Instant) {
        self.retry_at = Some(now.plus(SYNC_RETRY_FIRST));
    }

    pub fn sync_ok(&mut self) {
        self.backoff = None;
        self.overloaded = false;
        self.sync_failures = 0;
        self.item_limit = self
            .item_limit
            .map(|l| l.saturating_mul(2))
            .filter(|l| *l < 1024);
    }

    /// Delay after a failure (table of Section 6.4).
    pub fn sync_failed(&mut self, now: Instant, error: &NetError) {
        let delay = match error {
            NetError::Overloaded { retry_after_s } => {
                self.overloaded = true;
                let s = retry_after_s.map_or(SYNC_RETRY_FIRST.as_secs() as u32, |s| {
                    s.clamp(1, RETRY_AFTER_MAX_S)
                });
                Duration::from_secs(u64::from(s))
            }
            _ => {
                self.overloaded &= self.backing_off(now);
                self.sync_failures = self.sync_failures.saturating_add(1);
                doubling(SYNC_RETRY_FIRST, self.sync_failures, SYNC_RETRY_MAX)
            }
        };
        let until = now.plus(delay);
        // Several requests can run at the same time. The longest delay counts.
        self.backoff = Some(self.backoff.map_or(until, |b| b.max(until)));
    }

    /// The gateway has a new Internet connection.
    pub fn came_online(&mut self, now: Instant) {
        self.retry_at = None;
        self.wait.due = true;
        if !self.wait.overloaded {
            self.wait.failures = 0;
            let soon = now.plus(WAIT_SPACING);
            self.wait.not_before = self.wait.not_before.map(|t| t.min(soon));
        }
        if !self.overloaded {
            self.backoff = None;
            self.sync_failures = 0;
        }
    }

    /// Records that the gateway heard an EID. The sighting is due after `collect` if the server
    /// does not know the EID or its interval ended (Section 6.2).
    pub fn sight(&mut self, eid: Eid, now: Instant, collect: Duration) {
        let interval = self.interval;
        let s = self.sightings.entry(eid).or_default();
        if s.pending.is_none() && s.reported.is_none_or(|t| now.since(t) >= interval) {
            s.pending = Some(now.plus(collect));
        }
    }
    /// A sighting with location is due, also inside the interval (Section 6.2).
    pub fn sight_located(&mut self, eid: Eid, due: Instant) {
        let s = self.sightings.entry(eid).or_default();
        s.pending = Some(s.pending.map_or(due, |t| t.min(due)));
    }
    pub fn reported(&mut self, eid: Eid, now: Instant) {
        let located = self.sightings.get(&eid).and_then(|s| s.located);
        self.sightings.insert(
            eid,
            SightingState {
                reported: Some(now),
                pending: None,
                solo: false,
                located,
            },
        );
    }
}
