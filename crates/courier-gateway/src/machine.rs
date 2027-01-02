//! The gateway state machine.

use crate::blob::{self, Blobs, Part, Want};
use crate::cache::{doubling, Cache, Downlink, MsgId, Uplink};
use crate::server::{Server, SIGHTING_INTERVAL_MIN};
use crate::session::{Entry, FollowUp, Offered, Session, OFFERED_MAX};
use crate::window::HourWindow;
use crate::{
    Action, BleAddr, Config, ConnId, Event, Fix, NetError, NetRequest, NetResponse, NetResult,
    RequestId, SavedDownlink, SavedName, SavedUplink, Snapshot, Tap,
};
use courier_core::adv::{self, AdvPayload, Profile};
use courier_core::cbor::{Info, ServerName};
use courier_core::consts::*;
use courier_core::frame::{
    Frame, Reassembly, BLOB_STATE_FETCHING, BLOB_STATE_NOT_AVAILABLE, BLOB_STATE_REFUSED,
    BLOB_STATE_UNITS_FOLLOW, NACK_BUSY, NACK_NOT_SERVED,
};
use courier_core::ids::{msg_id, Eid};
use courier_core::sync::{
    Location, Near, Sighting, SyncRequest, SyncResponse, UpStatus, WaitRequest,
};
use courier_core::time::{earliest, Duration, Instant};
use rand_core::RngCore;
use std::collections::BTreeMap;

// Limits of this implementation. The specification gives no value for them.

/// Heard EIDs in memory.
pub(crate) const HEARD_MAX: usize = 4096;
/// Time for which the gateway keeps a heard EID. The server resolves an EID up to 24 h after
/// the newest evidence (Section 3.3).
const HEARD_FOR: Duration = Duration::from_hours(24);
const KNOWN_HINTS_MAX: usize = 4096;
/// Names that passed no check. At most 10 new names per hour fail, and a failure stays for at
/// most 48 h, so failed names cannot fill the table.
pub(crate) const UNCHECKED_NAMES_MAX: usize = 512;
pub(crate) const PASSED_NAMES_MAX: usize = 1024;
/// Syncs to one server at the same time.
const SYNCS_PER_SERVER: usize = 4;
/// A request without a result from the transport ends after this time.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Time for the connection to the server and the answer, in addition to [`WAIT_TIME`].
const WAIT_MARGIN: Duration = Duration::from_secs(20);
/// Open wait requests to all servers. Each one is a connection.
pub(crate) const WAITS_MAX: usize = 64;
/// A connection attempt without a result from the driver ends after this time.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Pause after a failed connection attempt to the same address.
pub(crate) const CONNECT_RETRY: Duration = Duration::from_secs(5);
const HOUSEKEEPING: Duration = Duration::from_secs(60);
/// Upper bounds of the encoded sizes in a sync request, for the limit of 65536 bytes.
const BODY_FIXED: usize = 64;
const BODY_PER_UPLINK: usize = 32;
const BODY_PER_SIGHTING: usize = 48;
/// The same for an EID and a held message in a wait request.
const BODY_PER_NEAR: usize = 16;
const BODY_PER_HELD: usize = 9;

/// A position with the time of its measurement in milliseconds. The time can be before the origin
/// of the clock.
#[derive(Clone, Copy)]
struct Position {
    location: Location,
    measured: i64,
}

impl Position {
    fn new(fix: Fix, now: Instant) -> Self {
        let ms = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        Position {
            location: fix.location,
            measured: ms(now.as_millis()) - ms(fix.age.as_millis()),
        }
    }

    /// True if at most `max` lies between the measurement and `t`.
    fn fits(&self, t: Instant, max: Option<Duration>) -> bool {
        let t = i64::try_from(t.as_millis()).unwrap_or(i64::MAX);
        max.is_none_or(|m| t.abs_diff(self.measured) <= m.as_millis())
    }
}

/// A position together with the reception of the EID that it belongs to.
#[derive(Clone, Copy)]
struct Attached {
    position: Position,
    received: Instant,
    rssi: Option<i16>,
}

/// Precision of the location for one server (Section 6.3).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Precision {
    None,
    Coarse,
    Exact,
}

/// An EID that the scanner received.
struct Heard {
    profile: Profile,
    hint: [u8; 4],
    last_seen: Instant,
    /// The last advertisement, if it was connectable.
    reach: Option<(BleAddr, AdvPayload)>,
    rssi: Option<i16>,
    /// The latest reception with a position. A later reception without one does not change it.
    attached: Option<Attached>,
    /// A session read `info`, and nobody asked for a position since. It is of use until this time.
    ask_until: Option<Instant>,
    /// Names that the gateway read from the `info` of the device with this EID. Only these
    /// servers get RSSI and location (Section 6.2).
    info_names: Vec<ServerName>,
    /// EID as in `info`, if a session read it.
    info_eid: Option<Eid>,
}

impl Heard {
    /// Connects a position with the last reception. `None` keeps an earlier one.
    fn attach(&mut self, position: Option<Position>) {
        if let Some(position) = position {
            self.attached = Some(Attached {
                position,
                received: self.last_seen,
                rssi: self.rssi,
            });
        }
    }

    fn is_attached_to_last(&self) -> bool {
        self.attached.is_some_and(|a| a.received == self.last_seen)
    }
}

struct Attempt {
    /// The device sent a wake advertisement. `hint` and `eid` are not known yet.
    wake: bool,
    rssi: Option<i16>,
    profile: Profile,
    hint: [u8; 4],
    eid: Eid,
    deadline: Instant,
}

/// Hold-down of one EID (Section 4.6).
struct Hold {
    until: Instant,
    /// Downlinks with a higher number arrived after the session.
    seq: u64,
}

enum Kind {
    Consent {
        new: bool,
    },
    Sync {
        uplinks: Vec<MsgId>,
        sightings: Vec<Eid>,
        /// The sightings with location.
        located: Vec<Eid>,
        budget: usize,
    },
    Wait {
        budget: usize,
    },
    Blob {
        id: [u8; 16],
        part: Part,
    },
}

struct Request {
    name: ServerName,
    kind: Kind,
    deadline: Instant,
}

/// The gateway state machine.
///
/// The machine starts offline. The driver sends [`Event::Online`] when Internet access exists.
pub struct Gateway<R: RngCore> {
    config: Config,
    rng: R,
    now: Instant,
    online: bool,
    position: Option<Position>,
    pub(crate) cache: Cache,
    pub(crate) servers: BTreeMap<ServerName, Server>,
    sessions: BTreeMap<ConnId, Session>,
    connecting: BTreeMap<BleAddr, Attempt>,
    connect_retry: BTreeMap<BleAddr, Instant>,
    heard: BTreeMap<Eid, Heard>,
    holds: BTreeMap<Eid, Hold>,
    /// Hints of the names in valid `info` messages, with the time of the last one.
    known_hints: BTreeMap<[u8; 4], Instant>,
    unknown_connects: HourWindow<(Profile, [u8; 4])>,
    /// Sessions after a wake advertisement in which the gateway accepted no uplink.
    wake_useless: HourWindow<()>,
    new_checks: HourWindow<()>,
    new_failed: HourWindow<()>,
    new_domains: HourWindow<String>,
    requests: BTreeMap<RequestId, Request>,
    next_request: u64,
    /// Wait requests that the transport has to end.
    cancelled: Vec<RequestId>,
    /// New downlinks. The gateway connects at once if it heard their device just now.
    arrived: Vec<(ServerName, MsgId)>,
    pub(crate) blobs: Blobs,
    housekeeping_at: Instant,
    tap: Option<Box<dyn Tap>>,
}

impl<R: RngCore> Gateway<R> {
    /// `rng` selects among waiting names (Section 6.1). It needs no cryptographic quality.
    pub fn new(config: Config, rng: R) -> Self {
        Gateway {
            cache: Cache::new(config.cache_bytes),
            config,
            rng,
            now: Instant::ZERO,
            online: false,
            position: None,
            servers: BTreeMap::new(),
            sessions: BTreeMap::new(),
            connecting: BTreeMap::new(),
            connect_retry: BTreeMap::new(),
            heard: BTreeMap::new(),
            holds: BTreeMap::new(),
            known_hints: BTreeMap::new(),
            unknown_connects: HourWindow::new(),
            wake_useless: HourWindow::new(),
            new_checks: HourWindow::new(),
            new_failed: HourWindow::new(),
            new_domains: HourWindow::new(),
            requests: BTreeMap::new(),
            next_request: 0,
            cancelled: Vec::new(),
            arrived: Vec::new(),
            blobs: Blobs::default(),
            housekeeping_at: Instant::ZERO,
            tap: None,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn rng_mut(&mut self) -> &mut R {
        &mut self.rng
    }

    /// Installs or removes the observer. Returns the previous one.
    pub fn set_tap(&mut self, tap: Option<Box<dyn Tap>>) -> Option<Box<dyn Tap>> {
        std::mem::replace(&mut self.tap, tap)
    }

    /// Handles one event and appends the resulting actions to `out`. A `now` before the time of
    /// an earlier event counts as the time of that event.
    pub fn handle(&mut self, now: Instant, event: Event<'_>, out: &mut Vec<Action>) {
        if let Some(tap) = &mut self.tap {
            tap.event(now, &event);
        }
        let old = out.len();
        self.handle_event(now, event, out);
        if let Some(tap) = &mut self.tap {
            out[old..].iter().for_each(|a| tap.action(now, a));
        }
    }

    fn handle_event(&mut self, now: Instant, event: Event<'_>, out: &mut Vec<Action>) {
        self.now = self.now.max(now);
        let now = self.now;
        self.cache.expire(now);
        self.housekeeping(now);
        match event {
            Event::Tick => {}
            Event::Advertisement {
                addr,
                data,
                rssi,
                connectable,
            } => self.on_advertisement(addr, data, rssi, connectable, now, out),
            Event::Connected {
                addr,
                conn,
                att_mtu,
            } => self.on_connected(addr, conn, att_mtu, now, out),
            Event::ConnectFailed { addr } => {
                if self.connecting.remove(&addr).is_some() {
                    self.connect_retry.insert(addr, now.plus(CONNECT_RETRY));
                }
            }
            Event::MtuChanged { conn, att_mtu } => {
                if let Some(s) = self.sessions.get_mut(&conn) {
                    s.att_mtu = att_mtu;
                }
            }
            Event::Frame { conn, data } => self.on_frame(conn, data, now, out),
            Event::WritesDone { conn } => {
                if let Some(s) = self.sessions.get_mut(&conn) {
                    s.writing = false;
                }
            }
            Event::Disconnected { conn } => self.end_session(conn, now),
            Event::Online(online) => {
                if online && !self.online {
                    self.servers.values_mut().for_each(|s| s.came_online(now));
                }
                if !online {
                    let names: Vec<ServerName> = self.servers.keys().cloned().collect();
                    names.iter().for_each(|n| self.cancel_wait(n));
                }
                self.online = online;
            }
            Event::PrepareOffline { carry_time_s } => self.prepare_offline(carry_time_s, now),
            Event::Net { id, result } => self.on_net(id, result, now),
            Event::Position(p) => self.on_position(p, now),
        }
        self.advance(now, out);
        // A downlink with TTL 0 lives only for the sessions that are open now.
        self.cache.expire(now);
    }

    /// The next time at which the machine needs [`Event::Tick`].
    pub fn next_deadline(&self) -> Option<Instant> {
        let now = self.now;
        let mut t = self.cache.next_expiry();
        let mut add = |x: Option<Instant>| t = earliest(t, x);
        for s in self.sessions.values() {
            add(Some(s.deadline()));
            if let FollowUp::Due(due) = s.follow_up {
                add(Some(due));
            }
            if s.has_info() && self.awaiting(s, now) {
                add(s.wait_at());
            }
        }
        add(self.connecting.values().map(|a| a.deadline).min());
        add(self.requests.values().map(|r| r.deadline).min());
        if self.online {
            for (name, s) in &self.servers {
                add(self.next_sync(name, s, now));
            }
            add(self.next_check(now));
            add(self.next_wait(now));
        }
        t
    }

    // --- Non-volatile memory (Section 6.7) ----------------------------------------------------

    /// Content of the caches for non-volatile memory.
    pub fn snapshot(&self, now: Instant) -> Snapshot {
        let now = self.now.max(now);
        let mut ups: Vec<_> = self.cache.uplinks().collect();
        ups.sort_by_key(|(_, _, u)| u.seq);
        let mut downs: Vec<_> = self.cache.downlinks().collect();
        downs.sort_by_key(|(_, _, d)| d.seq);
        Snapshot {
            names: self
                .servers
                .iter()
                .filter(|(_, s)| s.passed(now))
                .filter_map(|(n, s)| {
                    Some(SavedName {
                        name: n.clone(),
                        blobs: s.blobs,
                        waits: s.waits,
                        valid_for: s.passed_until?.since(now),
                    })
                })
                .collect(),
            uplinks: ups
                .into_iter()
                .map(|(n, _, u)| SavedUplink {
                    name: n.clone(),
                    eid: u.eid,
                    age: u.age(now),
                    msg: u.msg.clone(),
                })
                .collect(),
            downlinks: downs
                .into_iter()
                .map(|(n, _, d)| SavedDownlink {
                    name: n.clone(),
                    tags: d.tags.clone(),
                    msg: d.msg.clone(),
                    valid_for: d.expires.since(now),
                    wake: d.wake,
                    response_to: d.response_to.clone(),
                    deliveries: d
                        .deliveries
                        .iter()
                        .map(|(e, v)| (*e, v.sent, v.acked))
                        .collect(),
                })
                .collect(),
        }
    }

    /// Adds saved content after a restart, before the first event. `off_for` is the time since
    /// [`Gateway::snapshot`]. If the driver does not know it, it passes an upper bound; a
    /// value of 24 h drops all messages. The limits of Section 6.7 apply.
    pub fn restore(&mut self, now: Instant, saved: Snapshot, off_for: Duration) {
        self.now = self.now.max(now);
        let now = self.now;
        let left = |d: Duration| Duration::from_millis(d.0.saturating_sub(off_for.0));
        for n in saved.names {
            let valid =
                left(n.valid_for).min(Duration::from_secs(u64::from(CONSENT_VALIDITY_MAX_S)));
            if valid == Duration::ZERO || self.servers.contains_key(&n.name) {
                continue;
            }
            let hint = n.name.hint();
            self.known_hints.insert(hint, now);
            let mut s = Server::new(hint, now);
            s.passed_until = Some(now.plus(valid));
            s.blobs = n.blobs;
            s.waits = n.waits;
            s.wait.due = true;
            s.ever_passed = true;
            self.servers.insert(n.name.clone(), s);
            self.limit_passed_names(&n.name);
        }
        for u in saved.uplinks {
            let age = Duration(u.age.0.saturating_add(off_for.0));
            if age >= GATEWAY_UPLINK_TTL || !valid_len(&u.msg) || !self.ensure_server(&u.name, now)
            {
                continue;
            }
            self.store_uplink(&u.name, u.eid, u.msg, now, age);
        }
        for d in saved.downlinks {
            let valid = left(d.valid_for).min(Duration::from_secs(u64::from(DOWNLINK_TTL_MAX_S)));
            if valid == Duration::ZERO || !valid_len(&d.msg) {
                continue;
            }
            let id = msg_id(&d.msg);
            let mut item = Downlink {
                seq: self.cache.next_seq(),
                msg: d.msg,
                tags: d.tags.into_iter().take(TAGS_PER_DOWNLINK_MAX).collect(),
                wake: d.wake,
                response_to: d.response_to,
                expires: now.plus(valid),
                deliveries: BTreeMap::new(),
            };
            for (eid, sent, acked) in d.deliveries {
                if item.sendable(&eid) {
                    let v = item.delivery(eid);
                    v.sent = sent.min(DOWNLINK_SENDS_PER_EID);
                    v.acked = acked;
                }
            }
            let servers = &self.servers;
            self.cache
                .insert_downlink(&d.name, id, item, |n| passed(servers, n, now));
        }
    }

    // --- Scanning and connections (Sections 4.1, 4.6) -----------------------------------------

    fn on_advertisement(
        &mut self,
        addr: BleAddr,
        data: &[u8],
        rssi: Option<i16>,
        connectable: bool,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some((profile, p)) = adv::parse(data) else {
            if connectable && adv::is_wake(data) && self.wants_wake(addr, now) {
                self.connecting.insert(
                    addr,
                    Attempt {
                        wake: true,
                        rssi,
                        profile: Profile::L,
                        hint: [0; 4],
                        eid: Eid::full([0; 8]).truncated(),
                        deadline: now.plus(CONNECT_TIMEOUT),
                    },
                );
                out.push(Action::Connect { addr });
            }
            return;
        };
        if !self.config.profiles.contains(&profile) {
            return;
        }
        self.hear(p.eid, profile, p.hint, rssi, now);
        if let Some(h) = self.heard.get_mut(&p.eid) {
            h.reach = connectable.then_some((addr, p));
        }
        let collect = self.config.collect_sightings.min(SYNC_SIGHTING_COLLECT);
        for s in self.servers.values_mut() {
            if s.ever_passed && !s.failed(now) && p.hint_matches(profile, &s.hint) {
                s.sight(p.eid, now, collect);
            }
        }
        if connectable {
            self.connect(addr, profile, &p, now, out);
        }
    }

    /// Connects to the sender of an advertisement if the rules of Section 4.6 permit it.
    fn connect(
        &mut self,
        addr: BleAddr,
        profile: Profile,
        p: &AdvPayload,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        if !self.wants_connection(addr, profile, p, now) {
            return;
        }
        self.connecting.insert(
            addr,
            Attempt {
                wake: false,
                rssi: self.heard.get(&p.eid).and_then(|h| h.rssi),
                profile,
                hint: p.hint,
                eid: p.eid,
                deadline: now.plus(CONNECT_TIMEOUT),
            },
        );
        out.push(Action::Connect { addr });
    }

    /// The rules of Section 4.6 for a wake advertisement. It names neither the server nor the
    /// device, so only the address, the connections and the useless sessions count.
    fn wants_wake(&mut self, addr: BleAddr, now: Instant) -> bool {
        self.wake_useless.prune(now);
        self.config.wake
            && self.sessions.len() + self.connecting.len() < self.config.max_connections
            && !self.connecting.contains_key(&addr)
            && !self.sessions.values().any(|s| s.addr == addr)
            && self
                .connect_retry
                .get(&addr)
                .is_none_or(|t| now.reached(*t))
            && self.wake_useless.count_key(now, &()) < WAKE_USELESS_PER_HOUR as usize
    }

    fn hear(&mut self, eid: Eid, profile: Profile, hint: [u8; 4], rssi: Option<i16>, now: Instant) {
        if !self.heard.contains_key(&eid) && self.heard.len() >= HEARD_MAX {
            if let Some(old) = self
                .heard
                .iter()
                .min_by_key(|(_, h)| h.last_seen)
                .map(|(e, _)| *e)
            {
                self.forget_eid(&old);
            }
        }
        let position = self
            .position
            .filter(|p| p.fits(now, self.config.location_max_age));
        let h = self.heard.entry(eid).or_insert_with(|| Heard {
            profile,
            hint,
            last_seen: now,
            reach: None,
            rssi,
            attached: None,
            ask_until: None,
            info_names: Vec::new(),
            info_eid: None,
        });
        h.last_seen = now;
        h.rssi = rssi;
        h.attach(position);
        if self.config.wait {
            for s in self.servers.values_mut() {
                let fits = hint[..profile.hint_len()] == s.hint[..profile.hint_len()];
                s.wait.due |= fits && !s.wait.eids.contains(&eid);
            }
        }
        self.owe_location(&eid, now, SYNC_SIGHTING_COLLECT);
    }

    // --- Location (Sections 6.2, 6.3) ---------------------------------------------------------

    fn precision(&self, name: &ServerName) -> Precision {
        let c = &self.config;
        if !c.send_location {
            Precision::None
        } else if !c.coarse_location || c.exact_location_for.contains(name) {
            Precision::Exact
        } else {
            Precision::Coarse
        }
    }

    /// Reception and location that a sighting of this EID carries to this server. The location of
    /// an earlier reception goes only to a server that got none for this EID since then.
    fn location_for(&self, eid: &Eid, name: &ServerName) -> Option<(Attached, Location)> {
        let h = self.heard.get(eid)?;
        let a = h
            .attached
            .filter(|a| h.is_attached_to_last() || self.is_owed(eid, name, a.received))?;
        if !h.info_names.contains(name) {
            return None;
        }
        let location = usable_location(a.position.location, self.precision(name))?;
        Some((a, location))
    }

    /// The server got no location for this EID in the interval of key 3, and a location can go to
    /// it.
    fn unlocated(&self, eid: &Eid, name: &ServerName) -> bool {
        self.precision(name) != Precision::None
            && self.servers.get(name).is_some_and(|s| {
                let last = s.sightings.get(eid).and_then(|x| x.located);
                !s.failed(self.now) && last.is_none_or(|t| self.now.since(t) >= s.interval)
            })
    }

    /// As `unlocated`, for the location of this reception. The server does not get it twice.
    fn is_owed(&self, eid: &Eid, name: &ServerName, received: Instant) -> bool {
        let last = self
            .servers
            .get(name)
            .and_then(|s| s.sightings.get(eid)?.located);
        self.unlocated(eid, name) && last.is_none_or(|t| received > t)
    }

    /// Makes the sighting of an EID due for each server that did not get its location in the
    /// interval.
    fn owe_location(&mut self, eid: &Eid, now: Instant, after: Duration) {
        let names = self.heard.get(eid).map(|h| h.info_names.clone());
        for name in names.unwrap_or_default() {
            let owed = |a: Attached| self.is_owed(eid, &name, a.received);
            if self.location_for(eid, &name).is_some_and(|(a, _)| owed(a)) {
                if let Some(s) = self.servers.get_mut(&name) {
                    s.sight_located(*eid, now.plus(after));
                }
            }
        }
    }

    fn on_position(&mut self, fix: Option<Fix>, now: Instant) {
        self.position = fix.map(|f| Position::new(f, now));
        let Some(p) = self.position else {
            self.heard.values_mut().for_each(|h| h.attached = None);
            return;
        };
        let max = self.config.location_max_age;
        let mut near = Vec::new();
        for (eid, h) in &mut self.heard {
            if p.fits(h.last_seen, max) {
                h.attach(Some(p));
                h.ask_until = None;
                near.push(*eid);
            }
        }
        for eid in near {
            self.owe_location(&eid, now, Duration::ZERO);
        }
    }

    /// True if a position measured now would add a location to a sighting that is owed. The
    /// machine asks once per session: the driver MUST read one position now.
    pub fn take_position_request(&mut self) -> bool {
        let wanted = self.wants_position();
        if wanted {
            // The position serves all devices whose session was just now.
            self.heard.values_mut().for_each(|h| h.ask_until = None);
        }
        wanted
    }

    pub(crate) fn wants_position(&self) -> bool {
        let Some(max) = self.config.location_max_age else {
            return false;
        };
        self.heard.iter().any(|(eid, h)| {
            h.ask_until.is_some_and(|t| self.now <= t)
                && self.now.since(h.last_seen) <= max
                && h.info_names.iter().any(|n| self.unlocated(eid, n))
        })
    }

    fn forget_eid(&mut self, eid: &Eid) {
        self.heard.remove(eid);
        for s in self.servers.values_mut() {
            s.sightings.remove(eid);
        }
    }

    /// The rules of Section 4.6. Records the connection if it is one for an unknown hint.
    fn wants_connection(
        &mut self,
        addr: BleAddr,
        profile: Profile,
        p: &AdvPayload,
        now: Instant,
    ) -> bool {
        if p.flags.claim && !self.config.claim_tool {
            return false;
        }
        if self.sessions.len() + self.connecting.len() >= self.config.max_connections
            || self.connecting.contains_key(&addr)
            || self.connecting.values().any(|a| a.eid == p.eid)
            || self
                .sessions
                .values()
                .any(|s| s.addr == addr || s.adv_eids().contains(&p.eid))
            || self
                .connect_retry
                .get(&addr)
                .is_some_and(|t| !now.reached(*t))
        {
            return false;
        }
        if let Some(h) = self.holds.get(&p.eid) {
            let new = |d: &Downlink| d.seq > h.seq && d.sendable(&p.eid);
            if !now.reached(h.until) && !self.any_downlink_for(profile, &p.hint, &p.eid, new) {
                return false;
            }
        }
        if p.flags.claim {
            return true;
        }
        // SPEC-GAP: Section 6.4 limits a downlink to devices that list the name in `info`. A
        // wake flag counts only if the advertised hint fits that name, so a server cannot cause
        // connections to devices of another server.
        if self.any_downlink_for(profile, &p.hint, &p.eid, |d| d.wakes(&p.eid)) {
            return true;
        }
        if p.flags.blob_wanted && self.can_serve_blobs(profile, p, now) {
            return true;
        }
        if self.hint_known(profile, &p.hint) {
            return p.flags.data_ready && self.can_take_uplink(profile, p, now);
        }
        // SPEC-GAP: with DATA_READY = 1 and an unknown hint, the first and the last condition
        // of Section 4.6 both match. The limits for unknown hints apply in every case.
        let key = (profile, p.hint);
        let w = &mut self.unknown_connects;
        w.prune(now);
        let same = w.count_key(now, &key);
        if same >= UNKNOWN_HINT_CONNECTS_PER_HOUR as usize
            || (same == 0 && w.distinct(now) >= UNKNOWN_HINTS_PER_HOUR as usize)
        {
            return false;
        }
        w.record(now, key);
        true
    }

    fn hint_known(&self, profile: Profile, hint: &[u8; 4]) -> bool {
        let (mut lo, mut hi) = (*hint, *hint);
        lo[profile.hint_len()..].fill(0);
        hi[profile.hint_len()..].fill(0xff);
        self.known_hints.range(lo..=hi).next().is_some()
    }

    /// SPEC-GAP: Section 4.6 refuses the connection if every cached name of the hint has a
    /// failed consent check. A node that presents a failing name with the hint of a genuine
    /// server uses this to stop connections to devices of that server (about 2^24 hashes for
    /// Profile L). The code follows the text. ARCHITECTURE.md, Section 9, gap 47 proposes a
    /// change.
    fn can_take_uplink(&self, profile: Profile, p: &AdvPayload, now: Instant) -> bool {
        let mut names = self
            .servers
            .values()
            .filter(|s| p.hint_matches(profile, &s.hint))
            .peekable();
        let all_failed = names.peek().is_some() && names.all(|s| s.failed(now));
        !all_failed && self.uplinks_of_eid(&p.eid) < GATEWAY_UPLINKS_PER_EID
    }

    fn uplinks_of_eid(&self, adv_eid: &Eid) -> usize {
        self.cache
            .uplinks()
            .filter(|(_, _, u)| u.eid.matches_advertised(adv_eid))
            .count()
    }

    /// True if a stored downlink for this advertised EID fulfils `f`.
    fn any_downlink_for(
        &self,
        profile: Profile,
        hint: &[u8; 4],
        eid: &Eid,
        f: impl Fn(&Downlink) -> bool,
    ) -> bool {
        if self.cache.downlinks().next().is_none() {
            return false;
        }
        let tags = self.tags_of(eid);
        self.cache.downlinks().any(|(name, _, d)| {
            d.tags.iter().any(|t| tags.contains(t)) && f(d) && hint_fits(profile, hint, name)
        })
    }

    fn tags_of(&self, eid: &Eid) -> [[u8; 8]; 2] {
        let long = self.heard.get(eid).and_then(|h| h.info_eid).unwrap_or(*eid);
        [eid.tag(), long.tag()]
    }

    fn on_connected(
        &mut self,
        addr: BleAddr,
        conn: ConnId,
        att_mtu: u16,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(a) = self.connecting.remove(&addr) else {
            out.push(Action::Disconnect { conn });
            return;
        };
        self.end_session(conn, now);
        let tags = self.tags_of(&a.eid);
        for (name, d) in self.cache.downlinks_mut() {
            if d.wakes(&a.eid)
                && d.tags.iter().any(|t| tags.contains(t))
                && hint_fits(a.profile, &a.hint, name)
            {
                d.delivery(a.eid).wakes += 1;
            }
        }
        let mut s = Session::new(conn, addr, a.profile, a.hint, a.eid, att_mtu, now);
        s.wake = a.wake.then_some(a.rssi);
        self.sessions.insert(conn, s);
    }

    fn end_session(&mut self, conn: ConnId, now: Instant) {
        let Some(s) = self.sessions.remove(&conn) else {
            return;
        };
        self.stop_collecting(&s.offered, &s.entries, now);
        if s.wake.is_some() {
            // The advertisement has no EID for the hold-down, so the address takes its place.
            self.connect_retry.insert(s.addr, now.plus(HOLD_DOWN));
            if s.accepted == 0 {
                self.wake_useless.record(now, ());
            }
        }
        let seq = self.cache.last_seq();
        // SPEC-GAP: Section 4.6 defines the hold-down for "a device with the same EID". A
        // device with several entries shows several EIDs. The hold-down covers all of them.
        for eid in s.adv_eids() {
            self.holds.insert(
                eid,
                Hold {
                    until: now.plus(HOLD_DOWN),
                    seq,
                },
            );
        }
    }

    fn disconnect(&mut self, conn: ConnId, now: Instant, out: &mut Vec<Action>) {
        self.end_session(conn, now);
        out.push(Action::Disconnect { conn });
    }

    /// No further uplink of the session is expected: the sync starts now.
    fn stop_collecting(&mut self, offered: &[Offered], entries: &[Entry], now: Instant) {
        for o in offered {
            if let Some(u) = self.cache.uplink_mut(&entries[o.entry].name, &o.id) {
                if u.collecting {
                    u.collecting = false;
                    u.ready_at = now;
                }
            }
        }
    }

    // --- Frames (Sections 4.2 to 4.4) ---------------------------------------------------------

    fn on_frame(&mut self, conn: ConnId, data: &[u8], now: Instant, out: &mut Vec<Action>) {
        let Ok(frame) = Frame::parse(data) else {
            return;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        match frame {
            Frame::MsgFirst { .. } | Frame::MsgNext { .. } => {
                s.void_ends();
                match s.rx.push(&frame, MSG_MAX) {
                    Reassembly::Complete { entry, num } => {
                        let msg = s.rx.message().map(<[u8]>::to_vec);
                        s.rx.reset();
                        if let Some(msg) = msg {
                            self.on_message(conn, entry, num, msg, now, out);
                        }
                    }
                    Reassembly::Discarded => match frame {
                        // SPEC-GAP: Section 4.3 lets the gateway discard an uplink above 1152
                        // or below 4 bytes and does not say if it answers. Without NACK the
                        // device would wait until its time limit.
                        Frame::MsgFirst { num, length, .. } if length as usize > MSG_MAX => {
                            if s.has_info() {
                                s.nack(num, NACK_BUSY, now, out);
                            } else {
                                self.disconnect(conn, now, out);
                            }
                        }
                        _ => {}
                    },
                    Reassembly::Pending => {}
                }
            }
            Frame::Ack { num } => {
                if let Some(i) = s.unacked.iter().position(|(n, ..)| *n == num) {
                    let (_, name, id, eid) = s.unacked.remove(i);
                    s.dirty |= s.more_to_write;
                    if let Some(d) = self.cache.downlink_mut(&name, &id) {
                        d.delivery(eid).acked = true;
                    }
                }
            }
            Frame::End if s.has_info() => {
                s.on_device_end(now);
                let (offered, entries) = (s.offered.clone(), s.entries.clone());
                self.stop_collecting(&offered, &entries, now);
            }
            Frame::BlobWant {
                entry,
                blob_id,
                first,
                bitmap,
            } if s.has_info() => {
                s.void_ends();
                // A new BLOB-WANT replaces the previous one (Section 7.3).
                s.want = None;
                let served =
                    cfg!(feature = "blob") && self.config.blob && s.att_mtu >= ATT_MTU_BLOB_MIN;
                let name = s.entries.get(entry as usize).map(|e| e.name.clone());
                match name.filter(|_| served) {
                    Some(name) => {
                        s.blob = true;
                        s.want = Some(Want {
                            key: (name, blob_id),
                            units: blob::wanted_units(first, bitmap),
                            announced: false,
                            fetching: false,
                        });
                    }
                    None => s.blob_status(blob_id, BLOB_STATE_REFUSED, out),
                }
            }
            // Frames of the other direction, unknown frames, and frames before `info`.
            _ => {}
        }
    }

    fn on_message(
        &mut self,
        conn: ConnId,
        entry: u8,
        num: u8,
        msg: Vec<u8>,
        now: Instant,
        out: &mut Vec<Action>,
    ) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !s.has_info() {
            if entry != ENTRY_INFO || !self.on_info(conn, num, &msg, now, out) {
                self.disconnect(conn, now, out);
            }
            return;
        }
        // This also covers 254 (a second `info`) and 255 (local claim), which the gateway never
        // forwards.
        let Some(e) = s.entries.get(entry as usize).cloned() else {
            s.nack(num, NACK_NOT_SERVED, now, out);
            return;
        };
        if !valid_len(&msg) {
            s.nack(num, NACK_BUSY, now, out);
            return;
        }
        let id = msg_id(&msg);
        let offer = Offered {
            entry: entry as usize,
            id,
        };
        let seen = s
            .offered
            .iter()
            .any(|o| o.entry == offer.entry && o.id == id);
        if !seen && s.offered.len() < OFFERED_MAX {
            s.offered.push(offer);
            // A stored response to this uplink can exist (key 5 of Section 6.4).
            s.dirty = true;
        }
        let full = s.accepted >= GATEWAY_UPLINKS_PER_SESSION;
        let refusal = if self.servers.get(&e.name).is_some_and(|s| s.failed(now)) {
            Some(NACK_NOT_SERVED)
        } else if full {
            Some(NACK_BUSY)
        } else if self.cache.uplink(&e.name, &id).is_some() {
            // An identical message for the same server is stored once (Section 6.5, rule 4).
            None
        } else if self.uplinks_of_eid(&e.adv_eid) >= GATEWAY_UPLINKS_PER_EID
            || !self.ensure_server(&e.name, now)
            || !self.store_uplink(&e.name, e.eid, msg, now, Duration::ZERO)
        {
            Some(NACK_BUSY)
        } else {
            None
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        match refusal {
            Some(reason) => s.nack(num, reason, now, out),
            None => {
                s.accepted += 1;
                s.ack(num, now, out);
            }
        }
    }

    fn store_uplink(
        &mut self,
        name: &ServerName,
        eid: Eid,
        msg: Vec<u8>,
        now: Instant,
        prior_age: Duration,
    ) -> bool {
        let id = msg_id(&msg);
        let u = Uplink {
            eid,
            msg,
            received: now,
            prior_age,
            seq: self.cache.next_seq(),
            ready_at: now.plus(SYNC_UPLINK_COLLECT),
            collecting: true,
            kept: 0,
            solo: false,
            in_flight: None,
        };
        let servers = &self.servers;
        self.cache
            .insert_uplink(name, id, u, |n| passed(servers, n, now))
    }

    /// Validates `info`. Returns `false` if the gateway MUST disconnect.
    fn on_info(
        &mut self,
        conn: ConnId,
        num: u8,
        msg: &[u8],
        now: Instant,
        out: &mut Vec<Action>,
    ) -> bool {
        let Ok(info) = Info::decode(msg) else {
            return false;
        };
        let Some(s) = self.sessions.get_mut(&conn) else {
            return false;
        };
        // A wake advertisement has no hint and no EID to compare. The first entry takes their place.
        let wake = s.wake;
        if let (Some(_), Some(e)) = (wake, info.entries.first()) {
            s.hint = e.name.hint();
            s.eid = Entry::new(e.name.clone(), e.eid, s.profile).adv_eid;
        } else if info
            .find_advertised(&s.hint[..s.profile.hint_len()], &s.eid)
            .is_none()
        {
            return false;
        }
        s.entries = info
            .entries
            .iter()
            .map(|e| Entry::new(e.name.clone(), e.eid, s.profile))
            .collect();
        s.max_msg = (info.max_msg as usize).min(MSG_MAX);
        s.dirty = true;
        let (advertised, profile) = (s.eid, s.profile);
        s.ack(num, now, out);
        let entries = s.entries.clone();
        // The scanner heard at most the EID of one entry. The session shows that the device with
        // all entries is here, so the signal strength of the advertisement belongs to each one.
        let rssi = wake.unwrap_or_else(|| self.heard.get(&advertised).and_then(|h| h.rssi));
        let max_age = self.config.location_max_age;
        for e in entries {
            let hint = e.name.hint();
            if !self.known_hints.contains_key(&hint) && self.known_hints.len() >= KNOWN_HINTS_MAX {
                let old = self
                    .known_hints
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(h, _)| *h);
                old.map(|h| self.known_hints.remove(&h));
            }
            self.known_hints.insert(hint, now);
            if wake.is_some() || e.adv_eid != advertised {
                self.hear(e.adv_eid, profile, hint, rssi, now);
            }
            if let Some(h) = self.heard.get_mut(&e.adv_eid) {
                if !h.info_names.contains(&e.name) && h.info_names.len() < INFO_ENTRIES_MAX {
                    h.info_names.push(e.name.clone());
                }
                h.info_eid = Some(e.eid);
                h.ask_until = max_age
                    .filter(|_| !h.is_attached_to_last())
                    .map(|m| now.plus(m));
            }
            if self.ensure_server(&e.name, now) {
                if let Some(s) = self.servers.get_mut(&e.name) {
                    s.last_used = now;
                    s.learned |= !s.passed(now) && !s.failed(now);
                }
            }
            self.owe_location(&e.adv_eid, now, SYNC_SIGHTING_COLLECT);
        }
        true
    }

    // --- Names (Section 6.1) ------------------------------------------------------------------

    /// Creates the record of a name. Returns `false` if the table of unchecked names is full.
    fn ensure_server(&mut self, name: &ServerName, now: Instant) -> bool {
        if self.servers.contains_key(name) {
            return true;
        }
        if self.servers.values().filter(|s| !s.ever_passed).count() >= UNCHECKED_NAMES_MAX {
            // A name in its failure time stays, because the failure cache is a MUST.
            let old = self
                .servers
                .iter()
                .filter(|(n, s)| {
                    !s.ever_passed
                        && !s.failed(now)
                        && s.checking.is_none()
                        && self.cache.uplinks_of(n).next().is_none()
                })
                .min_by_key(|(_, s)| s.last_used)
                .map(|(n, _)| n.clone());
            match old {
                Some(n) => self.servers.remove(&n),
                None => return false,
            };
        }
        self.servers
            .insert(name.clone(), Server::new(name.hint(), now));
        true
    }

    /// Keeps at most 4 passed names per hint. `new` passed the check now and stays.
    fn limit_passed_names(&mut self, new: &ServerName) {
        let hint = new.hint();
        for (same_hint, max) in [(true, NAMES_PER_HINT), (false, PASSED_NAMES_MAX)] {
            loop {
                let group = || {
                    self.servers
                        .iter()
                        .filter(|(_, s)| s.ever_passed && (!same_hint || s.hint == hint))
                };
                if group().count() <= max {
                    break;
                }
                let old = group()
                    .filter(|(n, s)| *n != new && s.in_flight == 0 && s.checking.is_none())
                    .min_by_key(|(_, s)| s.last_used)
                    .map(|(n, s)| (n.clone(), s.hint, s.last_used));
                let Some((n, h, used)) = old else { break };
                self.cancel_wait(&n);
                self.servers.remove(&n);
                if self.cache.uplinks_of(&n).next().is_some() {
                    // The stored uplinks need a new check, as for a new name.
                    self.servers.insert(n, Server::new(h, used));
                }
            }
        }
    }

    fn wants_check(&self, name: &ServerName, s: &Server, now: Instant) -> bool {
        !s.passed(now)
            && s.checking.is_none()
            && (s.learned
                || self.cache.uplinks_of(name).next().is_some()
                || (s.ever_passed && s.sightings.values().any(|x| x.pending.is_some()))
                || (s.ever_passed && self.config.wait && s.waits && s.wait.due))
    }

    fn domain(&self, name: &ServerName) -> Option<String> {
        self.config
            .registrable_domain
            .and_then(|f| f(name.as_str()))
            .map(str::to_owned)
    }

    /// The new checks that can still run now.
    fn new_checks_left(&self, now: Instant) -> bool {
        let running = self
            .requests
            .values()
            .filter(|r| matches!(r.kind, Kind::Consent { new: true }))
            .count();
        self.new_checks.count(now) < CONSENT_NEW_TOTAL_PER_HOUR as usize
            && self.new_failed.count(now) + running < CONSENT_NEW_FAILED_PER_HOUR as usize
    }

    fn domain_free(&self, name: &ServerName, now: Instant) -> bool {
        self.domain(name).is_none_or(|d| {
            self.new_domains.count_key(now, &d) < CONSENT_NEW_PER_DOMAIN_PER_HOUR as usize
        })
    }

    fn run_checks(&mut self, now: Instant, out: &mut Vec<Action>) {
        if !self.online {
            return;
        }
        let ready = |s: &Server| !s.failed(now) && s.retry_at.is_none_or(|t| now.reached(t));
        let (known, mut new): (Vec<_>, Vec<_>) = self
            .servers
            .iter()
            .filter(|(n, s)| ready(s) && self.wants_check(n, s, now))
            .map(|(n, s)| (n.clone(), s.ever_passed))
            .partition(|(_, ever)| *ever);
        for (name, _) in known {
            self.start_check(name, false, now, out);
        }
        while !new.is_empty() && self.new_checks_left(now) {
            let i = self.rng.next_u32() as usize % new.len();
            let (name, _) = new.swap_remove(i);
            if self.domain_free(&name, now) {
                self.start_check(name, true, now, out);
            }
        }
    }

    fn start_check(&mut self, name: ServerName, new: bool, now: Instant, out: &mut Vec<Action>) {
        if new {
            self.new_checks.record(now, ());
            if let Some(d) = self.domain(&name) {
                self.new_domains.record(now, d);
            }
        }
        let id = self.new_request(name.clone(), Kind::Consent { new }, now);
        if let Some(s) = self.servers.get_mut(&name) {
            s.checking = Some(id);
            s.learned = false;
        }
        out.push(Action::Net {
            id,
            request: NetRequest::Consent { name },
        });
    }

    fn next_check(&self, now: Instant) -> Option<Instant> {
        let mut t = None;
        for (name, s) in &self.servers {
            if !self.wants_check(name, s, now) {
                continue;
            }
            let blocked = s.failed_until.max(s.retry_at).filter(|t| !now.reached(*t));
            if blocked.is_some() {
                t = earliest(t, blocked);
            } else if !s.ever_passed {
                // Blocked by a limit. A running check ends with an event.
                t = earliest(t, self.new_checks.next_free(now, |_| true));
                t = earliest(t, self.new_failed.next_free(now, |_| true));
            }
        }
        t
    }

    fn on_consent(&mut self, name: &ServerName, new: bool, result: NetResult, now: Instant) {
        let online = self.online;
        let Some(s) = self.servers.get_mut(name) else {
            return;
        };
        s.checking = None;
        match result {
            Ok(NetResponse::Consent(c)) if c.accepts(name) => {
                s.check_passed(now, c.validity_secs(), c.blobs, c.wait);
                let collect = self.config.collect_sightings.min(SYNC_SIGHTING_COLLECT);
                for (eid, h) in &self.heard {
                    if hint_fits(h.profile, &h.hint, name) {
                        s.sight(*eid, now, collect);
                    }
                }
                if !c.wait {
                    self.cancel_wait(name);
                }
                self.limit_passed_names(name);
            }
            // SPEC-GAP: Section 6.1 caches every failure. Without Internet access the check
            // says nothing about the name, so no failure is cached. The attempt still counts
            // for the limit of 30 checks per hour.
            Err(NetError::Offline) => s.check_offline(now),
            Err(_) if !online => s.check_offline(now),
            _ => {
                s.check_failed(now);
                self.cancel_wait(name);
                if new {
                    self.new_failed.record(now, ());
                }
            }
        }
    }

    // --- Sync (Sections 6.2 to 6.5) -----------------------------------------------------------

    fn new_request(&mut self, name: ServerName, kind: Kind, now: Instant) -> RequestId {
        self.next_request += 1;
        let id = RequestId(self.next_request);
        self.requests.insert(
            id,
            Request {
                name,
                kind,
                deadline: now.plus(REQUEST_TIMEOUT),
            },
        );
        id
    }

    fn prepare_offline(&mut self, carry_time_s: u32, now: Instant) {
        // SPEC-GAP: Section 6.2 allows a sync "before it goes offline" and limits the repetition
        // of a sighting to the interval of key 3. Section 6.6 gives tags only for EIDs in the
        // same request. The gateway therefore repeats the sightings once for this event.
        self.config.carry_time_s = carry_time_s;
        for s in self.servers.values_mut().filter(|s| s.ever_passed) {
            for (eid, h) in &self.heard {
                if h.hint[..h.profile.hint_len()] == s.hint[..h.profile.hint_len()] {
                    s.sightings.entry(*eid).or_default().pending = Some(now);
                }
            }
        }
    }

    /// Next time at which a sync to the server starts. `None` if nothing waits, or if it waits
    /// for the end of a running request or for a consent check.
    fn next_sync(&self, name: &ServerName, s: &Server, now: Instant) -> Option<Instant> {
        if !s.passed(now) || s.in_flight >= SYNCS_PER_SERVER {
            return None;
        }
        let ups = self
            .cache
            .uplinks_of(name)
            .filter(|(_, u)| u.in_flight.is_none());
        let t = earliest(
            ups.map(|(_, u)| u.ready_at).min(),
            s.sightings.values().filter_map(|x| x.pending).min(),
        );
        t.map(|t| s.backoff.map_or(t, |b| b.max(t)))
            .filter(|t| !now.reached(*t))
    }

    fn run_syncs(&mut self, now: Instant, out: &mut Vec<Action>) {
        if !self.online {
            return;
        }
        let names: Vec<ServerName> = self
            .servers
            .iter()
            .filter(|(_, s)| s.passed(now))
            .map(|(n, _)| n.clone())
            .collect();
        for name in names {
            while let Some((uplinks, sightings)) = self.next_batch(&name, now) {
                self.start_sync(&name, uplinks, sightings, now, out);
            }
        }
    }

    /// Selects the items of the next sync request to `name`.
    fn next_batch(&self, name: &ServerName, now: Instant) -> Option<(Vec<MsgId>, Vec<Eid>)> {
        let s = self.servers.get(name)?;
        if s.backing_off(now) || s.in_flight >= SYNCS_PER_SERVER {
            return None;
        }
        let mut ups: Vec<(&MsgId, &Uplink)> = self
            .cache
            .uplinks_of(name)
            .filter(|(_, u)| u.in_flight.is_none() && (u.collecting || now.reached(u.ready_at)))
            .collect();
        ups.sort_by_key(|(_, u)| u.seq);
        let due = ups.iter().any(|(_, u)| now.reached(u.ready_at))
            || s.sightings
                .values()
                .any(|x| x.pending.is_some_and(|t| now.reached(t)));
        if !due {
            return None;
        }
        // Items of a rejected request go one by one. The consent check runs between them.
        let solo_up = ups.iter().find(|(_, u)| u.solo).map(|(id, _)| **id);
        let solo_eid = s
            .sightings
            .iter()
            .find(|(_, x)| x.solo && x.pending.is_some())
            .map(|(e, _)| *e);
        if solo_up.is_some() || solo_eid.is_some() {
            return (s.in_flight == 0).then(|| match solo_up {
                Some(id) => (vec![id], vec![]),
                None => (vec![], solo_eid.into_iter().collect()),
            });
        }
        let mut items = s.item_limit.unwrap_or(usize::MAX);
        let mut room = SYNC_BODY_MIN_ACCEPTED - BODY_FIXED;
        let (mut uplinks, mut eids, mut sightings) = (Vec::new(), Vec::new(), Vec::new());
        for (id, u) in ups {
            let size = u.msg.len() + BODY_PER_UPLINK;
            if items == 0 || size > room {
                break;
            }
            items -= 1;
            room -= size;
            uplinks.push(*id);
            eids.push(u.eid);
        }
        for (eid, _) in s.sightings.iter().filter(|(_, x)| x.pending.is_some()) {
            if items == 0 || BODY_PER_SIGHTING > room {
                break;
            }
            // The uplink replaces the sighting of its EID, unless the sighting has a location
            // (Section 6.3).
            if !eids.iter().any(|e: &Eid| e.matches_advertised(eid))
                || self.location_for(eid, name).is_some()
            {
                items -= 1;
                room -= BODY_PER_SIGHTING;
                sightings.push(*eid);
            }
        }
        Some((uplinks, sightings))
    }

    fn start_sync(
        &mut self,
        name: &ServerName,
        uplinks: Vec<MsgId>,
        sightings: Vec<Eid>,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> Option<RequestId> {
        let budget = (SYNC_DOWNLINK_BUDGET_DEFAULT as usize).min(self.cache.name_share());
        let carry = self.config.carry_time_s.min(CARRY_TIME_MAX_S);
        let mut body = SyncRequest {
            downlink_budget: (budget < SYNC_DOWNLINK_BUDGET_DEFAULT as usize)
                .then_some(budget as u32),
            carry_time: (carry > 0).then_some(carry),
            ..SyncRequest::default()
        };
        let mut located = Vec::new();
        let mut reported = Vec::new();
        for eid in &sightings {
            let Some(h) = self.heard.get(eid) else {
                continue;
            };
            let from_info = h.info_names.contains(name);
            let location = self.location_for(eid, name);
            let (received, rssi) =
                location.map_or((h.last_seen, h.rssi), |(a, _)| (a.received, a.rssi));
            located.extend(location.map(|(a, _)| (*eid, a.received)));
            // After the location of an earlier reception the server still needs the last one. The
            // interval then begins at the earlier reception.
            let last = received == h.last_seen;
            reported.push((*eid, if last { now } else { received }));
            body.sightings.push(Sighting {
                eid: *eid,
                age: Some(secs(now.since(received))),
                rssi: rssi.filter(|_| from_info),
                location: location.map(|(_, l)| l),
            });
        }
        let id = self.new_request(
            name.clone(),
            Kind::Sync {
                uplinks: uplinks.clone(),
                sightings: sightings.clone(),
                located: located.iter().map(|(eid, _)| *eid).collect(),
                budget,
            },
            now,
        );
        // A sighting with location that did not fit into this request goes with the next one.
        let waiting: Vec<Eid> = uplinks
            .iter()
            .filter_map(|m| Some(self.cache.uplink(name, m)?.eid))
            .flat_map(|eid| [eid, eid.truncated()])
            .filter(|eid| {
                !sightings.contains(eid)
                    && self.unlocated(eid, name)
                    && self.location_for(eid, name).is_some()
            })
            .collect();
        let s = self.servers.get_mut(name)?;
        s.in_flight += 1;
        s.last_used = now;
        for (eid, at) in reported {
            s.reported(eid, at);
        }
        for (eid, received) in located {
            s.sightings.entry(eid).or_default().located = Some(received);
        }
        for m in &uplinks {
            let Some(u) = self.cache.uplink_mut(name, m) else {
                continue;
            };
            u.in_flight = Some(id);
            u.collecting = false;
            body.uplinks.push(courier_core::sync::Uplink {
                eid: u.eid,
                age: Some(secs(u.age(now))),
                msg: u.msg.clone(),
            });
            // The request is evidence of this EID for the server, like a sighting.
            for eid in [u.eid, u.eid.truncated()] {
                let has = waiting.contains(&eid) || sightings.contains(&eid);
                if self.heard.contains_key(&eid) && !has {
                    s.reported(eid, now);
                }
            }
        }
        out.push(Action::Net {
            id,
            request: NetRequest::Sync {
                name: name.clone(),
                body,
            },
        });
        Some(id)
    }

    fn on_net(&mut self, id: RequestId, result: NetResult, now: Instant) {
        // A result after the time limit, or for an unknown request, has no effect.
        let Some(r) = self.requests.remove(&id) else {
            return;
        };
        match r.kind {
            Kind::Blob { id, part } => self.on_blob((r.name, id), part, result, now),
            Kind::Consent { new } => self.on_consent(&r.name, new, result, now),
            Kind::Wait { budget } => self.on_wait(&r.name, budget, result, now),
            Kind::Sync {
                uplinks,
                sightings,
                located,
                budget,
            } => {
                if let Some(s) = self.servers.get_mut(&r.name) {
                    s.in_flight = s.in_flight.saturating_sub(1);
                }
                for m in &uplinks {
                    if let Some(u) = self.cache.uplink_mut(&r.name, m) {
                        if u.in_flight == Some(id) {
                            u.in_flight = None;
                            u.ready_at = now;
                        }
                    }
                }
                match result {
                    Ok(NetResponse::Sync(resp)) => {
                        self.on_sync_response(&r.name, &uplinks, budget, resp, now)
                    }
                    Ok(_) => {
                        let e = NetError::Failed;
                        self.on_sync_error(&r.name, uplinks, sightings, &located, e, now)
                    }
                    Err(e) => self.on_sync_error(&r.name, uplinks, sightings, &located, e, now),
                }
                for s in self.sessions.values_mut() {
                    if s.follow_up == FollowUp::InFlight(id) {
                        s.follow_up_done(now, SYNC_AFTER_STATUS2);
                    }
                }
            }
        }
    }

    /// The table of Section 6.4 for every status other than 200.
    fn on_sync_error(
        &mut self,
        name: &ServerName,
        uplinks: Vec<MsgId>,
        sightings: Vec<Eid>,
        located: &[Eid],
        error: NetError,
        now: Instant,
    ) {
        let items = uplinks.len() + sightings.len();
        let Some(s) = self.servers.get_mut(name) else {
            return;
        };
        let mut solo = false;
        match error {
            NetError::Rejected => {
                s.passed_until = None;
                if items <= 1 {
                    for m in &uplinks {
                        self.cache.remove_uplink(name, m);
                    }
                    return;
                }
                solo = true;
            }
            NetError::TooLarge if items > 1 => s.item_limit = Some(items / 2),
            // SPEC-GAP: Section 6.4 gives "split the request" for 413 and no rule for a single
            // item. It is kept and sent again later, as after a failure.
            _ => s.sync_failed(now, &error),
        }
        for eid in sightings {
            if self.heard.contains_key(&eid) {
                let x = s.sightings.entry(eid).or_default();
                x.pending = Some(now);
                x.solo |= solo;
                x.located = x.located.filter(|_| !located.contains(&eid));
            }
        }
        if solo {
            for m in &uplinks {
                if let Some(u) = self.cache.uplink_mut(name, m) {
                    u.solo = true;
                }
            }
        }
    }

    fn on_sync_response(
        &mut self,
        name: &ServerName,
        uplinks: &[MsgId],
        budget: usize,
        resp: SyncResponse,
        now: Instant,
    ) {
        if let Some(s) = self.servers.get_mut(name) {
            s.sync_ok();
            s.interval = Duration::from_secs(u64::from(resp.sighting_interval_secs()))
                .max(SIGHTING_INTERVAL_MIN);
        }
        for m in uplinks {
            // An uplink without a result stays, as with status 1.
            let status = resp
                .results
                .iter()
                .find(|r| r.msg_id == *m)
                .map_or(UpStatus::Keep, |r| r.status);
            match status {
                UpStatus::Done => {
                    self.cache.remove_uplink(name, m);
                }
                UpStatus::Keep => {
                    if let Some(u) = self.cache.uplink_mut(name, m) {
                        // SPEC-GAP: status 1 has no retry time. The gateway uses the times of a
                        // failed sync: 60 s, doubling up to 1 h.
                        u.kept = u.kept.saturating_add(1);
                        u.ready_at = now.plus(doubling(SYNC_RETRY_FIRST, u.kept, SYNC_RETRY_MAX));
                        u.solo = false;
                    }
                }
                UpStatus::ResponseFollows => {
                    self.cache.remove_uplink(name, m);
                    for s in self.sessions.values_mut() {
                        let o = s
                            .offered
                            .iter()
                            .find(|o| o.id == *m && s.entries[o.entry].name == *name)
                            .cloned();
                        if let Some(o) = o {
                            s.announce(o, now.plus(SYNC_AFTER_STATUS2));
                        }
                    }
                }
            }
        }
        if self.offers_blobs() {
            // Section 7.5: the gateway MAY fetch a named blob in advance.
            for h in resp.blob_hints {
                self.blobs.fetch_in_background((name.clone(), h.blob_id));
            }
        }
        self.store_downlinks(name, budget, resp.downlinks, now);
    }

    /// Stores the downlinks of a response. Returns the number that the gateway now holds.
    fn store_downlinks(
        &mut self,
        name: &ServerName,
        budget: usize,
        downlinks: Vec<courier_core::sync::Downlink>,
        now: Instant,
    ) -> usize {
        let (mut room, mut held) = (budget, 0);
        for d in downlinks {
            // The transport can deliver values that the CBOR decoder would refuse.
            if !valid_len(&d.msg) || d.tags.is_empty() || d.tags.len() > TAGS_PER_DOWNLINK_MAX {
                continue;
            }
            // SPEC-GAP: Section 6.3 gives no rule for a server that exceeds the budget of
            // key 3. The gateway drops the rest of the response.
            let Some(left) = room.checked_sub(d.msg.len()) else {
                log::debug!("downlinks above the budget dropped");
                break;
            };
            room = left;
            let ttl = Duration::from_secs(u64::from(d.ttl.min(DOWNLINK_TTL_MAX_S)));
            let id = msg_id(&d.msg);
            let item = Downlink {
                msg: d.msg,
                tags: d.tags,
                wake: d.wake,
                response_to: d.response_to.into_iter().collect(),
                expires: now.plus(ttl),
                seq: self.cache.next_seq(),
                deliveries: BTreeMap::new(),
            };
            let servers = &self.servers;
            let stored = self
                .cache
                .insert_downlink(name, id, item, |n| passed(servers, n, now));
            if stored && ttl > Duration::ZERO {
                held += 1;
                if self.config.wait {
                    self.arrived.push((name.clone(), id));
                }
            }
        }
        for s in self.sessions.values_mut() {
            s.dirty |= s.entries.iter().any(|e| e.name == *name);
        }
        held
    }

    // --- Wait (Section 6.8) -------------------------------------------------------------------

    /// Ends the open wait request to a server. Its result has no effect.
    fn cancel_wait(&mut self, name: &ServerName) {
        if let Some(s) = self.servers.get_mut(name) {
            if let Some(id) = s.wait.open {
                s.wait.ended();
                self.requests.remove(&id);
                self.cancelled.push(id);
            }
        }
    }

    /// Time of the next start. `None` if nothing is due, or if an event has to come first.
    fn next_wait(&self, now: Instant) -> Option<Instant> {
        self.servers
            .values()
            .filter(|s| self.config.wait && s.waits && s.wait.due && s.passed(now))
            .filter_map(|s| s.wait.not_before)
            .filter(|t| !now.reached(*t))
            .min()
    }

    fn run_waits(&mut self, now: Instant, out: &mut Vec<Action>) {
        let mut starts = Vec::new();
        if self.config.wait && self.online {
            let due: Vec<ServerName> = self
                .servers
                .iter()
                .filter(|(_, s)| s.waits && s.wait.due && s.passed(now))
                .filter(|(_, s)| s.wait.not_before.is_none_or(|t| now.reached(t)))
                .map(|(n, _)| n.clone())
                .collect();
            for name in due {
                self.start_wait(&name, now, &mut starts);
            }
        }
        // The old request first: a server never sees two of one gateway.
        out.extend(self.cancelled.drain(..).map(|id| Action::Cancel { id }));
        out.append(&mut starts);
    }

    fn start_wait(&mut self, name: &ServerName, now: Instant, out: &mut Vec<Action>) {
        let mut eids: Vec<(Instant, Eid)> = self
            .heard
            .iter()
            .filter(|(_, h)| now.since(h.last_seen) < WAIT_HEARD)
            .filter(|(_, h)| hint_fits(h.profile, &h.hint, name))
            .map(|(e, h)| (h.last_seen, *e))
            .collect();
        eids.sort_by(|a, b| b.cmp(a));
        eids.truncate(WAIT_NEAR_MAX);
        self.cancel_wait(name);
        let open = self
            .requests
            .values()
            .filter(|r| matches!(r.kind, Kind::Wait { .. }))
            .count();
        let Some(s) = self.servers.get_mut(name) else {
            return;
        };
        if eids.is_empty() {
            // The next advertisement of a device makes a request due again.
            s.wait.due = false;
            return;
        }
        if open >= WAITS_MAX {
            return;
        }

        // Key 5 marks a response. The server gives it only to a sync.
        let mut held: Vec<(u64, MsgId, &[[u8; 8]])> = self
            .cache
            .downlinks_of(name)
            .filter(|(_, d)| d.response_to.is_empty())
            .map(|(id, d)| (d.seq, *id, &d.tags[..]))
            .collect();
        held.sort_by_key(|h| core::cmp::Reverse(h.0));
        let mut room = SYNC_BODY_MIN_ACCEPTED - BODY_FIXED;
        let mut near = Vec::new();
        for (_, eid) in eids {
            let tags = if held.is_empty() {
                [[0; 8]; 2]
            } else {
                self.tags_of(&eid)
            };
            let of_eid = held
                .iter()
                .filter(|(_, _, t)| t.iter().any(|t| tags.contains(t)))
                .map(|(_, id, _)| *id)
                .take(WAIT_HELD_MAX);
            let n = Near {
                eid,
                held: of_eid.collect(),
            };
            let size = BODY_PER_NEAR + BODY_PER_HELD * n.held.len();
            let Some(left) = room.checked_sub(size) else {
                break;
            };
            room = left;
            near.push(n);
        }
        let budget = (SYNC_DOWNLINK_BUDGET_DEFAULT as usize).min(self.cache.name_share());
        let set = near.iter().map(|n| n.eid).collect();
        let body = WaitRequest {
            near,
            downlink_budget: (budget < SYNC_DOWNLINK_BUDGET_DEFAULT as usize)
                .then_some(budget as u32),
        };
        let id = self.new_request(name.clone(), Kind::Wait { budget }, now);
        if let Some(r) = self.requests.get_mut(&id) {
            r.deadline = now.plus(WAIT_TIME).plus(WAIT_MARGIN);
        }
        if let Some(s) = self.servers.get_mut(name) {
            s.last_used = now;
            s.wait.open = Some(id);
            s.wait.eids = set;
            s.wait.due = false;
            s.wait.not_before = Some(now.plus(WAIT_SPACING));
        }
        out.push(Action::Net {
            id,
            request: NetRequest::Wait {
                name: name.clone(),
                body,
            },
        });
    }

    fn on_wait(&mut self, name: &ServerName, budget: usize, result: NetResult, now: Instant) {
        let random = self.rng.next_u32();
        if let Some(s) = self.servers.get_mut(name) {
            s.wait.ended();
        }
        let error = match result {
            Ok(NetResponse::Sync(r)) => {
                let empty = r.downlinks.is_empty();
                // An answer that the gateway cannot store would come again at once.
                let held = self.store_downlinks(name, budget, r.downlinks, now);
                (!empty && held == 0).then_some(NetError::Failed)
            }
            Ok(_) => Some(NetError::Failed),
            Err(e) => Some(e),
        };
        if let Some(s) = self.servers.get_mut(name) {
            match error {
                None => (s.wait.failures, s.wait.overloaded) = (0, false),
                Some(e) => s.wait.failed(now, &e, random),
            }
        }
    }

    /// Connects for new downlinks to devices that the gateway heard in the last 60 s, without a
    /// further advertisement (Section 4.6).
    fn connect_for_arrived(&mut self, now: Instant, out: &mut Vec<Action>) {
        if self.arrived.is_empty() {
            return;
        }
        let arrived = std::mem::take(&mut self.arrived);
        let near: Vec<(Instant, Eid, [[u8; 8]; 2])> = self
            .heard
            .iter()
            .filter(|(_, h)| h.reach.is_some() && now.since(h.last_seen) < WAIT_HEARD)
            .map(|(e, h)| (h.last_seen, *e, self.tags_of(e)))
            .collect();
        for (name, id) in arrived {
            let Some((_, d)) = self.cache.downlinks_of(&name).find(|(i, _)| **i == id) else {
                continue;
            };
            // A device that changed its address answers only at the last one.
            let last = near
                .iter()
                .filter(|(_, e, tags)| d.wakes(e) && d.tags.iter().any(|t| tags.contains(t)))
                .max_by_key(|(t, ..)| *t);
            let Some((profile, (addr, p))) = last
                .and_then(|(_, e, _)| self.heard.get(e).map(|h| (h.profile, h.reach)))
                .and_then(|(profile, reach)| Some((profile, reach?)))
            else {
                continue;
            };
            if hint_fits(profile, &p.hint, &name) {
                self.connect(addr, profile, &p, now, out);
            }
        }
    }

    // --- Time ---------------------------------------------------------------------------------

    fn housekeeping(&mut self, now: Instant) {
        if !now.reached(self.housekeeping_at) {
            return;
        }
        self.housekeeping_at = now.plus(HOUSEKEEPING);
        self.blobs.housekeeping(now);
        let old: Vec<Eid> = self
            .heard
            .iter()
            .filter(|(_, h)| now.since(h.last_seen) >= HEARD_FOR)
            .map(|(e, _)| *e)
            .collect();
        for e in old {
            self.forget_eid(&e);
        }
        self.holds.retain(|_, h| !now.reached(h.until));
        self.connect_retry.retain(|_, t| !now.reached(*t));
        self.unknown_connects.prune(now);
        self.new_checks.prune(now);
        self.new_failed.prune(now);
        self.new_domains.prune(now);
        // The failure count of a name stays for 24 h after the failure time, so that a further
        // failure doubles the time.
        let cache = &self.cache;
        self.servers.retain(|n, s| {
            s.ever_passed
                || s.learned
                || s.checking.is_some()
                || s.failed_until
                    .is_some_and(|t| !now.reached(t.plus(CONSENT_FAILURE_MAX)))
                || cache.uplinks_of(n).next().is_some()
        });
    }

    fn advance(&mut self, now: Instant, out: &mut Vec<Action>) {
        let ended: Vec<ConnId> = self
            .sessions
            .values()
            .filter(|s| now.reached(s.deadline()))
            .map(|s| s.conn)
            .collect();
        for conn in ended {
            self.disconnect(conn, now, out);
        }
        let stale: Vec<BleAddr> = self
            .connecting
            .iter()
            .filter(|(_, a)| now.reached(a.deadline))
            .map(|(addr, _)| *addr)
            .collect();
        for addr in stale {
            self.connecting.remove(&addr);
            self.connect_retry.insert(addr, now.plus(CONNECT_RETRY));
        }
        let late: Vec<RequestId> = self
            .requests
            .iter()
            .filter(|(_, r)| now.reached(r.deadline))
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            if let Some(Kind::Wait { .. }) = self.requests.get(&id).map(|r| &r.kind) {
                self.cancelled.push(id);
            }
            self.on_net(id, Err(NetError::Failed), now);
        }
        self.run_follow_ups(now, out);
        self.run_checks(now, out);
        self.run_syncs(now, out);
        self.run_waits(now, out);
        self.connect_for_arrived(now, out);
        let conns: Vec<ConnId> = self.sessions.keys().copied().collect();
        for conn in conns {
            self.deliver(conn, now, out);
            self.serve_blob(conn, now, out);
            self.wait_or_end(conn, now, out);
        }
        self.run_background_fetches(now, out);
    }

    // --- Blob transfer (Section 7) --------------------------------------------------------

    fn offers_blobs(&self) -> bool {
        cfg!(feature = "blob") && self.config.blob
    }

    /// A server of this hint offers blobs, and the gateway did not reach the limit of failed
    /// requests.
    fn can_serve_blobs(&self, profile: Profile, p: &AdvPayload, now: Instant) -> bool {
        self.offers_blobs()
            && self.servers.iter().any(|(n, s)| {
                s.passed(now)
                    && s.blobs
                    && p.hint_matches(profile, &s.hint)
                    && self.blobs.usable(n, now)
            })
    }

    /// Sends the next verified unit of a session, or requests it.
    fn serve_blob(&mut self, conn: ConnId, now: Instant, out: &mut Vec<Action>) {
        let Some(s) = self.sessions.get_mut(&conn).filter(|s| !s.writing) else {
            return;
        };
        let Some(want) = s.want.as_mut() else { return };
        let (key, blobs) = (want.key.clone(), &mut self.blobs);
        want.units.retain(|u| blobs.can_exist(&key, *u));
        let ready = want.units.iter().position(|u| blobs.has(&key, *u));
        if let Some(unit) = ready.and_then(|i| want.units.remove(i)) {
            let first = !std::mem::replace(&mut want.announced, true);
            if want.units.is_empty() {
                s.want = None;
            }
            if first {
                s.blob_status(key.1, BLOB_STATE_UNITS_FOLLOW, out);
            }
            if let Some(data) = blobs.unit(&key, unit, now) {
                s.send_unit(unit, data, out);
            }
            return;
        }
        let told = std::mem::replace(&mut want.fetching, true);
        let state = match want.units.front().copied() {
            // The blob has none of the requested units.
            None => BLOB_STATE_NOT_AVAILABLE,
            Some(unit) => match self.fetch_blob(&key, Some(unit), now, out) {
                Ok(()) if told => return,
                Ok(()) => BLOB_STATE_FETCHING,
                Err(state) => state,
            },
        };
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.blob_status(key.1, state, out);
            if state != BLOB_STATE_FETCHING {
                s.want = None;
            }
        }
    }

    /// Requests the part of a blob that contains `unit`, or the first missing part. At most one
    /// request runs per blob. The error is the state for BLOB-STATUS.
    fn fetch_blob(
        &mut self,
        key: &blob::Key,
        unit: Option<u32>,
        now: Instant,
        out: &mut Vec<Action>,
    ) -> Result<(), u8> {
        if self.blobs.fetching.contains(key) {
            return Ok(());
        }
        let server = self
            .servers
            .get(&key.0)
            .filter(|s| s.passed(now) && s.blobs);
        if !self.online || server.is_none_or(|s| s.backing_off(now)) {
            return Err(BLOB_STATE_NOT_AVAILABLE);
        }
        let Some(part) = self.blobs.missing(key, unit) else {
            return Err(BLOB_STATE_NOT_AVAILABLE);
        };
        if !self.blobs.may_fetch(&key.0, part, now) {
            return Err(BLOB_STATE_REFUSED);
        }
        self.blobs.requested(key, part, now);
        let (name, blob_id) = key.clone();
        let id = self.new_request(name.clone(), Kind::Blob { id: blob_id, part }, now);
        let request = match part {
            Part::Map => NetRequest::BlobMap { name, blob_id },
            Part::Blocks { first, count } => NetRequest::BlobData {
                name,
                blob_id,
                offset: first * BLOB_BLOCK,
                len: count * BLOB_BLOCK,
            },
        };
        out.push(Action::Net { id, request });
        Ok(())
    }

    fn on_blob(&mut self, key: blob::Key, part: Part, result: NetResult, now: Instant) {
        self.blobs.fetching.remove(&key);
        let ok = match result {
            Ok(NetResponse::Blob(data)) => self.blobs.received(&key, part, data, now),
            Err(NetError::Offline) => return self.drop_blob_wants(&key),
            _ => false,
        };
        if ok {
            // Devices of one product usually request the same blob (Section 7.5).
            self.blobs.fetch_in_background(key);
        } else {
            log::debug!("blob request failed");
            self.blobs.failed(&key.0, now);
            self.drop_blob_wants(&key);
        }
    }

    /// The units are not available now. The sessions get state 2 with the next step.
    fn drop_blob_wants(&mut self, key: &blob::Key) {
        self.blobs.background.remove(key);
        for s in self.sessions.values_mut() {
            if let Some(w) = s.want.as_mut().filter(|w| w.key == *key) {
                let blobs = &self.blobs;
                w.units.retain(|u| blobs.has(key, *u));
            }
        }
    }

    fn run_background_fetches(&mut self, now: Instant, out: &mut Vec<Action>) {
        for key in self.blobs.background.clone() {
            // The parts for a session come first. They use the same request slot.
            if self.blobs.missing(&key, None).is_none()
                || self.fetch_blob(&key, None, now, out).is_err()
            {
                self.blobs.background.remove(&key);
            }
        }
    }

    /// Asks again for an announced response (status 2).
    fn run_follow_ups(&mut self, now: Instant, out: &mut Vec<Action>) {
        let due: Vec<(ConnId, Profile, Entry)> = self
            .sessions
            .values()
            .filter(|s| matches!(s.follow_up, FollowUp::Due(t) if now.reached(t)))
            .filter_map(|s| {
                Some((
                    s.conn,
                    s.profile,
                    s.entries.get(s.announced.first()?.entry)?.clone(),
                ))
            })
            .collect();
        for (conn, profile, e) in due {
            let possible = self.online
                && self.servers.get(&e.name).is_some_and(|s| {
                    s.passed(now) && !s.backing_off(now) && s.in_flight < SYNCS_PER_SERVER
                });
            let mut id = None;
            if possible {
                // The connection shows that the device is here. The scanner can have missed the
                // EID of an entry that was not advertised.
                let rssi = self.heard.get(&e.adv_eid).and_then(|h| h.rssi);
                self.hear(e.adv_eid, profile, e.name.hint(), rssi, now);
                if let Some(h) = self.heard.get_mut(&e.adv_eid) {
                    h.info_eid = Some(e.eid);
                    if !h.info_names.contains(&e.name) && h.info_names.len() < INFO_ENTRIES_MAX {
                        h.info_names.push(e.name.clone());
                    }
                }
                id = self.start_sync(&e.name, vec![], vec![e.adv_eid], now, out);
            }
            if let Some(s) = self.sessions.get_mut(&conn) {
                s.follow_ups += 1;
                match id {
                    Some(id) => s.follow_up = FollowUp::InFlight(id),
                    None => s.follow_up_done(now, SYNC_AFTER_STATUS2),
                }
            }
        }
    }

    /// Writes the stored downlinks for the device of a session (Section 6.4).
    fn deliver(&mut self, conn: ConnId, now: Instant, out: &mut Vec<Action>) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if !s.has_info() || !s.dirty {
            return;
        }
        s.dirty = false;
        s.more_to_write = false;
        let mut found: Vec<(u64, usize, MsgId)> = Vec::new();
        for (i, e) in s.entries.iter().enumerate() {
            for (id, d) in self.cache.downlinks_of(&e.name) {
                let target = d.tags.iter().any(|t| e.tags.contains(t))
                    || s.offered
                        .iter()
                        .any(|o| o.entry == i && d.response_to.contains(&o.id));
                if target
                    && d.sendable(&e.adv_eid)
                    && !s.sent.iter().any(|(n, m)| *n == e.name && m == id)
                    && !found
                        .iter()
                        .any(|(_, j, m)| s.entries[*j].name == e.name && m == id)
                {
                    found.push((d.seq, i, *id));
                }
            }
        }
        found.sort();
        for (_, i, id) in found {
            let e = s.entries[i].clone();
            let Some(d) = self.cache.downlink_mut(&e.name, &id) else {
                continue;
            };
            if d.msg.len() > s.max_msg {
                // The device cannot take the message. It is no further reason to connect.
                d.delivery(e.adv_eid).wakes = DOWNLINK_SENDS_PER_EID;
                continue;
            }
            if s.window_full() {
                s.more_to_write = true;
                break;
            }
            let Some(num) = s.send(&d.msg, i as u8, now, out) else {
                continue;
            };
            d.delivery(e.adv_eid).sent += 1;
            s.announced.retain(|o| !d.response_to.contains(&o.id));
            if s.announced.is_empty() && matches!(s.follow_up, FollowUp::Due(_)) {
                s.follow_up = FollowUp::None;
            }
            s.sent.push((e.name.clone(), id));
            s.unacked.push((num, e.name, id, e.adv_eid));
        }
    }

    /// True while the result of a server for this session is expected soon.
    ///
    /// SPEC-GAP: rule 3 of Section 4.4 holds END back only while a sync with an uplink of the
    /// session is outstanding. Rule 4 allows WAIT after status 2, which needs an open session.
    /// The gateway therefore also holds END back during the consent check before the sync, for
    /// the 100 ms of Section 6.2, and until the two syncs after status 2 ended.
    fn awaiting(&self, s: &Session, now: Instant) -> bool {
        self.online
            && (s.follow_up != FollowUp::None
                || s.offered.iter().any(|o| {
                    let name = &s.entries[o.entry].name;
                    let (Some(u), Some(v)) =
                        (self.cache.uplink(name, &o.id), self.servers.get(name))
                    else {
                        return false;
                    };
                    let soon = now.plus(SYNC_UPLINK_COLLECT).reached(u.ready_at);
                    u.in_flight.is_some()
                        || v.checking.is_some()
                        || (v.passed(now) && !v.backing_off(now) && soon)
                }))
    }

    fn wait_or_end(&mut self, conn: ConnId, now: Instant, out: &mut Vec<Action>) {
        let Some(s) = self.sessions.get(&conn) else {
            return;
        };
        if !s.has_info() {
            return;
        }
        let awaiting = self.awaiting(s, now);
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        if awaiting {
            if s.wait_at().is_some_and(|t| now.reached(t)) {
                s.wait(out);
            }
        } else if s.device_end && !s.gateway_end && !s.more_to_write {
            s.end(now, out);
        }
    }
}

fn passed(servers: &BTreeMap<ServerName, Server>, name: &ServerName, now: Instant) -> bool {
    servers.get(name).is_some_and(|s| s.passed(now))
}

fn hint_fits(profile: Profile, advertised: &[u8; 4], name: &ServerName) -> bool {
    let n = profile.hint_len();
    advertised[..n] == name.hint()[..n]
}

fn valid_len(msg: &[u8]) -> bool {
    (MSG_MIN..=MSG_MAX).contains(&msg.len())
}

fn secs(d: Duration) -> u32 {
    u32::try_from(d.as_secs()).unwrap_or(u32::MAX)
}

/// Position in the form that a sighting carries. Coarse coordinates are multiples of 1e-2 degrees.
/// The accuracy would describe the exact position, so the coarse form has it only above 1000 m,
/// rounded up to a multiple of 1000.
fn usable_location(l: Location, precision: Precision) -> Option<Location> {
    if l.lat.unsigned_abs() > 900_000 || l.lon.unsigned_abs() > 1_800_000 {
        return None;
    }
    let round = |v: i32| (v + 50 * v.signum()) / 100 * 100;
    match precision {
        Precision::None => None,
        Precision::Exact => Some(Location {
            accuracy: l.accuracy.map(|a| a.max(1)),
            ..l
        }),
        Precision::Coarse => Some(Location {
            lat: round(l.lat),
            lon: round(l.lon),
            accuracy: l
                .accuracy
                .filter(|a| *a > 1000)
                .map(|a| a.div_ceil(1000).min(u32::MAX / 1000) * 1000),
        }),
    }
}

#[cfg(test)]
impl<R: RngCore> Gateway<R> {
    /// Checks the bounds of all tables.
    pub(crate) fn check_invariants(&self) {
        self.cache.check();
        assert!(self.heard.len() <= HEARD_MAX);
        assert!(self.sessions.len() + self.connecting.len() <= self.config.max_connections);
        assert!(self.servers.values().filter(|s| !s.ever_passed).count() <= UNCHECKED_NAMES_MAX);
        assert!(self.new_checks.count(self.now) <= 30 && self.new_failed.count(self.now) <= 10);
        assert!(self.known_hints.len() <= KNOWN_HINTS_MAX);
        for s in self.servers.values() {
            assert!(s.sightings.keys().all(|e| self.heard.contains_key(e)));
            let running = self
                .requests
                .iter()
                .filter(|(_, r)| matches!(r.kind, Kind::Sync { .. }))
                .filter(|(_, r)| {
                    self.servers
                        .get(&r.name)
                        .is_some_and(|x| std::ptr::eq(x, s))
                })
                .count();
            assert_eq!(running, s.in_flight);
            if let Some(id) = s.wait.open {
                let r = &self.requests[&id];
                assert!(matches!(r.kind, Kind::Wait { .. }) && self.online && s.waits);
                assert!(!s.wait.eids.is_empty());
            }
        }
        let open = |r: &&Request| matches!(r.kind, Kind::Wait { .. });
        let waits = self.requests.values().filter(open).count();
        let of_servers = self.servers.values().filter(|s| s.wait.open.is_some());
        assert_eq!(waits, of_servers.count());
        assert!(waits <= WAITS_MAX && self.cancelled.is_empty() && self.arrived.is_empty());
        if let Some(t) = self.next_deadline() {
            assert!(t > self.now, "deadline {t:?} is not after {:?}", self.now);
        }
    }
    /// Marks the hint of a name as known.
    #[cfg(feature = "blob")]
    pub(crate) fn known_for_test(&mut self, name: &str) {
        let name = ServerName::new(name).expect("name");
        self.known_hints.insert(name.hint(), self.now);
    }
    pub(crate) fn session_count(&self) -> usize {
        self.sessions.len()
    }
}
