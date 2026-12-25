//! Blob transfer (Sections 7.2, 7.3 and 7.5). Active with the feature `blob` and
//! [`Config::blob`](crate::Config::blob).
//!
//! The gateway verifies the map against the `blob-id` and each block against the map before it
//! stores or sends them. It sends one unit at a time and waits for
//! [`Event::WritesDone`](crate::Event::WritesDone), so messages keep their priority.

use courier_core::blob::{blob_id, verify_block};
use courier_core::cbor::ServerName;
use courier_core::consts::*;
use courier_core::time::{Duration, Instant};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Blob cache, separate from the message cache (Section 7.5).
pub(crate) const CACHE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const SHARE_BYTES: usize = 2 * 1024 * 1024;
const RETENTION: Duration = Duration::from_hours(7 * 24);
const HOUR: Duration = Duration::from_hours(1);
/// Blocks per range request.
const BLOCKS_PER_REQUEST: u32 = 8;
/// Blobs that the gateway fetches in advance or completes without a session.
const BACKGROUND_MAX: usize = 16;
/// Units that a BLOB-WANT can name: the map and 256 blocks.
const UNITS_MAX: u32 = BLOB_MAX / BLOB_BLOCK + 1;
const MAP_MAX: usize = (BLOB_MAX / BLOB_BLOCK) as usize * BLOB_HASH_LEN;

pub(crate) type Key = (ServerName, [u8; 16]);

/// What a session waits for.
#[derive(Debug)]
pub(crate) struct Want {
    pub key: Key,
    pub units: VecDeque<u32>,
    /// The gateway told the device that units follow.
    pub announced: bool,
    /// The gateway told the device that a fetch is in progress.
    pub fetching: bool,
}

/// Units of a BLOB-WANT. Units that no blob can have are left out.
pub(crate) fn wanted_units(first: u16, bitmap: &[u8]) -> VecDeque<u32> {
    (0..bitmap.len() as u32 * 8)
        .filter(|i| bitmap[*i as usize / 8] & (0x80 >> (i % 8)) != 0)
        .map(|i| u32::from(first) + i)
        .filter(|u| *u < UNITS_MAX)
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    Map,
    /// Blocks from `first` on.
    Blocks {
        first: u32,
        count: u32,
    },
}

#[derive(Default)]
struct Blob {
    map: Vec<u8>,
    blocks: BTreeMap<u32, Vec<u8>>,
    last_used: Instant,
}

impl Blob {
    fn bytes(&self) -> usize {
        self.map.len() + self.blocks.values().map(Vec::len).sum::<usize>()
    }
    fn count(&self) -> u32 {
        (self.map.len() / BLOB_HASH_LEN) as u32
    }
}

#[derive(Default)]
pub(crate) struct Blobs {
    cache: BTreeMap<Key, Blob>,
    /// Blobs with a running request.
    pub fetching: BTreeSet<Key>,
    pub background: BTreeSet<Key>,
    /// Requested bytes and failed requests of the last hour.
    fetched: VecDeque<(Instant, ServerName, u32)>,
    failed: VecDeque<(Instant, ServerName)>,
}

impl Blobs {
    pub fn unit(&mut self, key: &Key, unit: u32, now: Instant) -> Option<&[u8]> {
        let b = self.cache.get_mut(key)?;
        let data = match unit.checked_sub(1) {
            None => &b.map,
            Some(i) => b.blocks.get(&i)?,
        };
        b.last_used = now;
        Some(data)
    }

    pub fn has(&self, key: &Key, unit: u32) -> bool {
        self.cache
            .get(key)
            .is_some_and(|b| match unit.checked_sub(1) {
                None => true,
                Some(i) => b.blocks.contains_key(&i),
            })
    }

    /// False if the map shows that the blob has no such unit.
    pub fn can_exist(&self, key: &Key, unit: u32) -> bool {
        self.cache.get(key).is_none_or(|b| unit <= b.count())
    }

    /// The next request for `unit` or, without a unit, for the first missing part.
    pub fn missing(&self, key: &Key, unit: Option<u32>) -> Option<Part> {
        let Some(b) = self.cache.get(key) else {
            return Some(Part::Map);
        };
        let first = match unit {
            Some(u) => u.checked_sub(1)?,
            None => (0..b.count()).find(|i| !b.blocks.contains_key(i))?,
        };
        let count = (first..b.count().min(first + BLOCKS_PER_REQUEST))
            .take_while(|i| !b.blocks.contains_key(i))
            .count() as u32;
        (count > 0).then_some(Part::Blocks { first, count })
    }

    /// The hourly limits of a name allow a request.
    pub fn may_fetch(&self, name: &ServerName, part: Part, now: Instant) -> bool {
        let recent = |t: &Instant| now.since(*t) < HOUR;
        let bytes: u64 = self
            .fetched
            .iter()
            .filter(|(t, n, _)| recent(t) && n == name)
            .map(|(_, _, b)| u64::from(*b))
            .sum();
        bytes + u64::from(size_of(part)) <= u64::from(BLOB_FETCH_BYTES_PER_HOUR)
            && self.usable(name, now)
    }

    /// The name did not use up its failed requests.
    pub fn usable(&self, name: &ServerName, now: Instant) -> bool {
        let failed = self
            .failed
            .iter()
            .filter(|(t, n)| now.since(*t) < HOUR && n == name);
        failed.count() < BLOB_FAILED_REQUESTS_PER_HOUR as usize
    }

    pub fn requested(&mut self, key: &Key, part: Part, now: Instant) {
        self.fetching.insert(key.clone());
        self.fetched.push_back((now, key.0.clone(), size_of(part)));
    }

    pub fn failed(&mut self, name: &ServerName, now: Instant) {
        self.failed.push_back((now, name.clone()));
    }

    /// Verifies and stores the answer to a request. Returns `false` if any part of it is wrong.
    /// Verified blocks before the wrong one stay.
    pub fn received(&mut self, key: &Key, part: Part, data: Vec<u8>, now: Instant) -> bool {
        match part {
            Part::Map => {
                let ok = !data.is_empty()
                    && data.len() <= MAP_MAX
                    && data.len().is_multiple_of(BLOB_HASH_LEN)
                    && blob_id(&data) == key.1;
                if ok {
                    let b = self.cache.entry(key.clone()).or_default();
                    b.map = data;
                    b.last_used = now;
                }
                ok && self.make_room(key)
            }
            Part::Blocks { first, count } => {
                let Some(b) = self.cache.get_mut(key) else {
                    return false;
                };
                b.last_used = now;
                let mut chunks = data.chunks(BLOB_BLOCK as usize);
                let ok = (first..first + count).all(|i| {
                    // Only the last block of a blob can be shorter.
                    let full = |c: &&[u8]| c.len() == BLOB_BLOCK as usize || i + 1 == b.count();
                    match chunks.next().filter(full) {
                        Some(c) if verify_block(&b.map, i, c) => {
                            b.blocks.insert(i, c.to_vec());
                            true
                        }
                        _ => false,
                    }
                });
                self.make_room(key) && ok
            }
        }
    }

    /// Removes the least recently used blobs until the limits hold. `false` if `keep` itself is
    /// above the share of its name; it is then removed.
    fn make_room(&mut self, keep: &Key) -> bool {
        for (share, max) in [(true, SHARE_BYTES), (false, CACHE_BYTES)] {
            loop {
                let group = || {
                    self.cache
                        .iter()
                        .filter(|((n, _), _)| !share || *n == keep.0)
                };
                if group().map(|(_, b)| b.bytes()).sum::<usize>() <= max {
                    break;
                }
                let old = group()
                    .filter(|(k, _)| *k != keep)
                    .min_by_key(|(_, b)| b.last_used)
                    .map(|(k, _)| k.clone());
                let found = old.is_some();
                self.cache.remove(&old.unwrap_or_else(|| keep.clone()));
                if !found {
                    return false;
                }
            }
        }
        true
    }

    pub fn fetch_in_background(&mut self, key: Key) {
        if self.background.len() < BACKGROUND_MAX && self.missing(&key, None).is_some() {
            self.background.insert(key);
        }
    }

    pub fn housekeeping(&mut self, now: Instant) {
        self.cache.retain(|_, b| now.since(b.last_used) < RETENTION);
        self.fetched.retain(|(t, ..)| now.since(*t) < HOUR);
        self.failed.retain(|(t, _)| now.since(*t) < HOUR);
    }

    #[cfg(all(test, feature = "blob"))]
    pub fn bytes(&self) -> usize {
        self.cache.values().map(Blob::bytes).sum()
    }
}

fn size_of(part: Part) -> u32 {
    match part {
        Part::Map => MAP_MAX as u32,
        Part::Blocks { count, .. } => count * BLOB_BLOCK,
    }
}
