//! Table of the handshake sessions with the limits of Section 8.3.

use crate::limits::{Limits, RecentFailures};
use crate::record::{Owner, Session, SessionState};
use crate::SourcePrefix;
use courier_core::consts::{RESPONSE_CACHE_RETENTION, SERVER_PENDING_SESSION};
use courier_core::time::Instant;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub(crate) use crate::store::SessionKey;

#[derive(Debug)]
pub(crate) struct Entry {
    pub session: Session,
    pub recent: RecentFailures,
    /// Number of failures in the stored record. It is never below the real number.
    pub stored_failures: u32,
}

#[derive(Debug, Default)]
pub(crate) struct Sessions {
    map: HashMap<SessionKey, Entry>,
    by_c_r: HashMap<[u8; 4], SessionKey>,
    /// Pending sessions of unprotected handshakes, oldest first.
    by_prefix: BTreeMap<SourcePrefix, BTreeSet<(Instant, SessionKey)>>,
    /// (number of pending sessions, prefix).
    largest: BTreeSet<(usize, SourcePrefix)>,
    pending_unprotected: usize,
    expiry: BTreeSet<(Instant, SessionKey)>,
    last_created: Instant,
}

/// A session without a verified combined request lives 96 h from its creation. The record of a
/// verified combined request lives 96 h from its processing (Section 5.4).
fn deadline(s: &Session) -> Instant {
    match s.state {
        SessionState::Pending { .. } => s.created + SERVER_PENDING_SESSION,
        SessionState::Complete { at, .. } => at + RESPONSE_CACHE_RETENTION,
    }
}

impl Sessions {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn get(&self, key: &SessionKey) -> Option<&Entry> {
        self.map.get(key)
    }
    pub fn get_mut(&mut self, key: &SessionKey) -> Option<&mut Entry> {
        self.map.get_mut(key)
    }
    pub fn find(&self, c_r: &[u8]) -> Option<SessionKey> {
        self.by_c_r.get(c_r).copied()
    }

    /// Creation time of a new session. The order rule compares creation times, so two sessions
    /// never have the same one.
    pub fn creation_time(&self, now: Instant) -> Instant {
        now.max(Instant::from_millis(
            self.last_created.as_millis().saturating_add(1),
        ))
    }

    fn count(
        &mut self,
        prefix: SourcePrefix,
        f: impl FnOnce(&mut BTreeSet<(Instant, SessionKey)>) -> bool,
        up: bool,
    ) {
        let set = self.by_prefix.entry(prefix).or_default();
        let before = set.len();
        let changed = f(set);
        let after = set.len();
        if after == 0 {
            self.by_prefix.remove(&prefix);
        }
        if changed {
            self.largest.remove(&(before, prefix));
            if after > 0 {
                self.largest.insert((after, prefix));
            }
            self.pending_unprotected = if up {
                self.pending_unprotected + 1
            } else {
                self.pending_unprotected - 1
            };
        }
    }

    pub fn insert(&mut self, key: SessionKey, session: Session) {
        self.remove(&key);
        self.last_created = self.last_created.max(session.created);
        self.by_c_r.insert(session.c_r, key);
        self.expiry.insert((deadline(&session), key));
        if let (Owner::Prefix(p), SessionState::Pending { .. }) = (session.owner, &session.state) {
            let created = session.created;
            self.count(p, |s| s.insert((created, key)), true);
        }
        let stored_failures = match session.state {
            SessionState::Pending { failures, .. } => failures,
            SessionState::Complete { .. } => 0,
        };
        self.map.insert(
            key,
            Entry {
                session,
                recent: RecentFailures::default(),
                stored_failures,
            },
        );
    }

    pub fn remove(&mut self, key: &SessionKey) -> Option<Session> {
        let session = self.map.remove(key)?.session;
        self.by_c_r.remove(&session.c_r);
        self.expiry.remove(&(deadline(&session), *key));
        if let (Owner::Prefix(p), SessionState::Pending { .. }) = (session.owner, &session.state) {
            self.count(p, |s| s.remove(&(session.created, *key)), false);
        }
        Some(session)
    }

    /// Sessions to remove before one more session from `prefix` fits the limits.
    pub fn evict_for(&mut self, prefix: SourcePrefix, limits: &Limits) -> Vec<SessionKey> {
        let mut out = Vec::new();
        loop {
            let own = self
                .by_prefix
                .get(&prefix)
                .filter(|s| s.len() >= limits.sessions_per_prefix.max(1));
            let full = self.pending_unprotected >= limits.sessions_total.max(1);
            let from = own.or_else(|| {
                let (_, p) = self.largest.last().filter(|_| full)?;
                self.by_prefix.get(p)
            });
            let Some((_, key)) = from.and_then(|s| s.first().copied()) else {
                return out;
            };
            self.remove(&key);
            out.push(key);
        }
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.expiry.first().map(|(at, _)| *at)
    }

    pub fn expired(&self, now: Instant) -> Vec<SessionKey> {
        self.expiry
            .iter()
            .take_while(|(at, _)| now.reached(*at))
            .map(|(_, k)| *k)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(created: u64, n: u32, prefix: u8) -> Session {
        Session {
            created: Instant::from_millis(created),
            c_r: n.to_be_bytes(),
            message_2: vec![],
            owner: Owner::Prefix(SourcePrefix::V4([prefix, 0, 0])),
            state: pending(),
        }
    }
    fn pending() -> SessionState {
        use courier_security::edhoc::ResponderSession;
        let mut b = [0u8; ResponderSession::LEN];
        b[96] = 1;
        SessionState::Pending {
            edhoc: ResponderSession::from_bytes(&b).unwrap(),
            failures: 0,
        }
    }
    fn key(n: u32) -> SessionKey {
        let mut k = [0; 32];
        k[..4].copy_from_slice(&n.to_be_bytes());
        SessionKey {
            device: None,
            message_1: k,
        }
    }

    #[test]
    fn eviction_order() {
        let l = Limits {
            sessions_per_prefix: 3,
            sessions_total: 5,
            ..Default::default()
        };
        let mut s = Sessions::default();
        let (p, q, r) = (
            SourcePrefix::V4([1, 0, 0]),
            SourcePrefix::V4([2, 0, 0]),
            SourcePrefix::V4([3, 0, 0]),
        );
        for (n, prefix) in [(1, 2), (2, 1), (3, 1), (4, 1)] {
            s.insert(key(n), session(n as u64, n, prefix));
        }
        // Prefix limit: the oldest session of this prefix goes, not the oldest of all.
        assert_eq!(s.evict_for(p, &l), vec![key(2)]);
        assert_eq!(s.find(&2u32.to_be_bytes()), None);
        s.insert(key(5), session(5, 5, 1));
        assert!(s.evict_for(q, &l).is_empty());
        s.insert(key(6), session(6, 6, 2));
        // Total limit: the oldest session of the prefix with the most sessions.
        assert_eq!(s.pending_unprotected, 5);
        assert_eq!(s.evict_for(r, &l), vec![key(3)]);
        s.insert(key(7), session(7, 7, 3));
        assert_eq!((s.len(), s.pending_unprotected), (5, 5));
        // Completed sessions and key updates do not count.
        let mut done = s.remove(&key(4)).unwrap();
        done.state = SessionState::Complete {
            device: [0; 8],
            at: Instant::ZERO,
            req_hash: [0; 32],
            code: 0,
            rest: vec![],
        };
        s.insert(key(4), done);
        s.insert(
            key(8),
            Session {
                owner: Owner::KeyUpdate([1; 8]),
                ..session(8, 8, 1)
            },
        );
        assert_eq!((s.len(), s.pending_unprotected), (6, 4));
        assert!(s.evict_for(r, &l).is_empty());
        for n in 1..9 {
            s.remove(&key(n));
        }
        assert!(
            s.by_prefix.is_empty()
                && s.largest.is_empty()
                && s.by_c_r.is_empty()
                && s.expiry.is_empty()
        );
        assert_eq!(s.pending_unprotected, 0);
    }

    #[test]
    fn creation_times_increase() {
        let mut s = Sessions::default();
        let now = Instant::from_millis(10);
        assert_eq!(s.creation_time(now), now);
        s.insert(key(1), session(10, 1, 1));
        assert_eq!(s.creation_time(now), Instant::from_millis(11));
        // Also after the session is gone, and when the clock steps back.
        s.remove(&key(1));
        assert_eq!(s.creation_time(Instant::ZERO), Instant::from_millis(11));
    }

    #[test]
    fn expiry() {
        let mut s = Sessions::default();
        s.insert(key(1), session(10, 1, 1));
        let end = Instant::from_millis(10 + 96 * 3_600_000);
        assert_eq!(s.next_deadline(), Some(end));
        assert!(s
            .expired(Instant::from_millis(end.as_millis() - 1))
            .is_empty());
        assert_eq!(s.expired(end), vec![key(1)]);
    }
}
