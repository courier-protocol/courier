//! The server state machine.

use crate::eid::{Cover, DevKey, EidIndex, Evidence, Match};
use crate::limits::RateLimit;
use crate::record::{
    decode_uplink, encode_uplink, Late, Owner, Profile, Request, Retained, Session, SessionState,
};
use crate::session::{SessionKey, Sessions};
use crate::store::{Db, DbFailed, Key, MemoryStore, Op, Store, TransactFailed, Value};
use crate::{
    AppResponse, Config, Consent, DeviceId, DeviceStatus, DownlinkResult, Error, Handler, Identity,
    RequestHandle, SendOptions, Sighting, SourcePrefix, SyncReply, SyncRequest, SyncResponse, Tap,
    UplinkHandle, UplinkReply, UplinkRequest,
};
use courier_core::cbor::{CtlDown, CtlUp, HomeRecord};
use courier_core::coap::{self, Body, BodyBuilder, Message};
use courier_core::consts as c;
use courier_core::ids::{msg_id, sha256, Eid};
use courier_core::sync::{Downlink, UpResult, UpStatus, Uplink};
use courier_core::time::{earliest, Duration, Instant};
use courier_security::cred;
use courier_security::edhoc::{EdhocError, IdCred, ResponderSession, MESSAGE_MAX};
use courier_security::index::DownlinkKind;
use courier_security::oscore::{check_plaintext, OscoreError};
use courier_security::server::{ProcessedUplink, Received, Role, ServerContexts, ServerError};
use courier_security::ticket::verify_combined;
use courier_security::{transport, ResponseTicket, SetId};
use rand_core::{CryptoRng, RngCore};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::Infallible;
use std::net::IpAddr;
use zeroize::Zeroizing;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
#[path = "wait.rs"]
mod wait;
pub use wait::{WaitId, WaitReply};

/// Buffer for a message of 1152 bytes and the overhead of the OSCORE layer.
const BUF: usize = c::MSG_MAX + 128;
/// `Retry-After` when the storage fails.
const STORE_RETRY_S: u32 = 60;
/// Repetitions of one downlink request with a new Echo value. A device whose Echo lifetime is
/// shorter than the delay of the gateways would otherwise cause an endless exchange.
const ECHO_REPEATS_MAX: u8 = 3;
/// Longest Echo value ([RFC9175] Section 2.2.1).
const ECHO_MAX: usize = 40;

const CODE_UNAVAILABLE: u8 = 0xa3; // 5.03

/// Index of a message: context set and index.
type Slot = (SetId, u32);

struct Device {
    profile: Profile,
    contexts: ServerContexts,
    /// The contexts record as the store holds it, or will hold it after the backlog.
    stored: Option<Value>,
    /// Uplinks in the response cache of `contexts`.
    processed: BTreeSet<Slot>,
    /// Uplinks whose response the application gives later.
    tickets: BTreeMap<Slot, ([u8; 8], ResponseTicket)>,
    late: BTreeMap<Slot, Late>,
    requests: BTreeMap<Slot, Request>,
    /// Key update sessions and completed handshakes.
    sessions: BTreeSet<SessionKey>,
    /// Entries of this device in the search indexes and timer lists.
    kids: BTreeMap<Slot, [u8; c::KID_LEN]>,
    covers: Vec<Cover>,
    timer: Option<Instant>,
    eid_timer: Option<Instant>,
}

impl Device {
    fn new(profile: Profile) -> Self {
        Device {
            profile,
            contexts: ServerContexts::new(),
            stored: None,
            processed: BTreeSet::new(),
            tickets: BTreeMap::new(),
            late: BTreeMap::new(),
            requests: BTreeMap::new(),
            sessions: BTreeSet::new(),
            kids: BTreeMap::new(),
            covers: Vec::new(),
            timer: None,
            eid_timer: None,
        }
    }

    /// Largest message that the server may send (Section 5.1).
    fn message_limit(&self) -> usize {
        message_limit(self.profile.max_msg)
    }

    /// The write of a processed request took effect. `ended` are the uplinks of a PREV that the
    /// request replaced.
    fn recorded(&mut self, slot: Slot, state: Option<Value>, ended: &[Slot]) {
        self.stored = state;
        self.processed.insert(slot);
        if ended.iter().any(|(set, _)| !self.has_set(*set)) {
            self.processed.retain(|s| !ended.contains(s));
        }
    }

    fn has_set(&self, id: SetId) -> bool {
        self.contexts.key_sets().any(|(s, _)| s == id)
    }

    /// Stored responses under one set, in the form that survives the deletion of the set.
    ///
    /// Section 5.4 keeps a response for 96 h after the request. A set can end earlier: PREV ends
    /// 96 h after the change and can process a request until then.
    fn retained(&self, key: DevKey, set: impl Fn(SetId) -> bool) -> Vec<([u8; 32], Retained)> {
        let of_set = self.processed.iter().filter(|(s, _)| set(*s));
        of_set
            .filter_map(|(s, i)| {
                let p = self.contexts.processed(*s, *i)?;
                let (code, rest) = p.response.clone()?;
                Some((
                    p.req_hash,
                    Retained {
                        device: key,
                        until: p.processed_at + c::RESPONSE_CACHE_RETENTION,
                        code,
                        rest,
                    },
                ))
            })
            .collect()
    }
}

/// The limit of a `ctl-up`: 512 bytes without a value, and never above 1152.
fn message_limit(max_msg: Option<u32>) -> usize {
    (max_msg.unwrap_or(0) as usize).clamp(c::DEVICE_MSG_LIMIT_MIN, c::MSG_MAX)
}

fn contexts_ops(key: DevKey, stored: &Option<Value>, state: &[u8]) -> Vec<Op> {
    let key = Key::Contexts(key);
    vec![
        Op::Expect {
            key,
            value: stored.clone(),
        },
        Op::Put {
            key,
            value: Zeroizing::new(state.to_vec()),
        },
    ]
}

fn uplink_key(device: DevKey, (set, index): Slot) -> Key {
    Key::Uplink {
        device,
        set: set.0,
        index,
    }
}

/// The record of a processed request, with its response if one exists.
fn uplink_op(key: DevKey, contexts: &ServerContexts, slot: Slot) -> Option<Op> {
    let record = contexts.processed(slot.0, slot.1)?;
    Some(Op::Put {
        key: uplink_key(key, slot),
        value: encode_uplink(record, None),
    })
}

/// Protects the response to a request and puts it into the cache. `None` if it does not fit into
/// a message. The caller writes it with [`uplink_op`] before it sends it.
fn seal(
    dev: &mut Device,
    ticket: &mut ResponseTicket,
    response: &AppResponse,
    token: &[u8],
) -> Option<Vec<u8>> {
    let limit = dev.message_limit();
    let mut out = [0u8; BUF];
    let contexts = &mut dev.contexts;
    let n = respond_with(response, limit, token.len(), |code, body| {
        contexts.respond(ticket, code, body, &mut out).ok()
    })?;
    Some(out[..n].to_vec())
}

fn retained_ops(list: &[([u8; 32], Retained)]) -> impl Iterator<Item = Op> + '_ {
    list.iter().map(|(h, r)| Op::Put {
        key: Key::Retained(*h),
        value: r.encode(),
    })
}

/// Length of a protected message: header, token, OSCORE option, marker, inner code, inner
/// options and payload, tag.
fn protected_len(token: usize, option: usize, inner: &Body<'_>) -> usize {
    let payload = inner.payload().len();
    2 + token + option + 1 + 1 + inner.options_raw().len() + payload + (payload > 0) as usize + 8
}
/// Encoded OSCORE option of a request: header and 9 bytes. In a response it is empty.
const OPTION_REQUEST: usize = 10;
const OPTION_RESPONSE: usize = 1;

fn with_token(code: u8, token: &[u8], rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; 2 + token.len() + rest.len()];
    coap::assemble(&mut out, code, token, rest).ok()?;
    Some(out)
}

/// The same options and payload with this Echo value (Section 5.5, step 2).
fn with_echo(inner: &[u8], echo: &[u8]) -> Option<Vec<u8>> {
    let body = Body::parse(inner).ok()?;
    let mut options: Vec<_> = body
        .options()
        .filter(|(n, _)| *n != coap::OPT_ECHO)
        .collect();
    let at = options.partition_point(|(n, _)| *n < coap::OPT_ECHO);
    options.insert(at, (coap::OPT_ECHO, echo));
    let mut out = vec![0; inner.len() + echo.len() + 16];
    let n = options
        .into_iter()
        .fold(BodyBuilder::new(&mut out), |b, (n, v)| b.option(n, v))
        .payload(body.payload())
        .ok()?;
    out.truncate(n);
    Some(out)
}

/// True if a request has a critical option that the resource does not know ([RFC7252]
/// Section 5.4.1).
/// Uplinks with a panic of the application that the server remembers.
const PANICS_MAX: usize = 64;

/// The response to an uplink that the application cannot process.
fn failed() -> AppResponse {
    AppResponse {
        code: coap::CODE_INTERNAL_ERROR,
        body: Vec::new(),
    }
}

fn unknown_critical(body: &Body<'_>) -> bool {
    body.options()
        .any(|(n, _)| n % 2 == 1 && n != coap::OPT_URI_PATH)
}

/// What the server does with one uplink of a sync request.
enum Outcome {
    /// Status 1.
    Keep,
    /// Status 0 without a downlink: rejected, or no response exists.
    Done,
    /// Status 2.
    Later,
    /// Status 0 with this response.
    Answer(Vec<u8>),
    /// Status 0 with an unprotected 4.01.
    Hint(Vec<u8>),
}

/// The sync response with its size limits.
struct Reply {
    body: SyncResponse,
    budget: usize,
    room: usize,
    size: usize,
    max_size: usize,
}

impl Reply {
    fn new(budget: usize, max_size: usize) -> Reply {
        Reply {
            body: SyncResponse::default(),
            budget,
            room: budget,
            size: 0,
            max_size,
        }
    }

    fn push(&mut self, d: Downlink) -> bool {
        // Upper bounds of the encoding: 9 bytes per tag and 32 bytes for the other fields.
        let size = 32 + 9 * d.tags.len() + d.msg.len();
        if d.msg.len() > self.room || self.size + size > self.max_size {
            return false;
        }
        self.room -= d.msg.len();
        self.size += size;
        self.body.downlinks.push(d);
        true
    }
}

/// The server state machine. `S` is the durable storage.
pub struct Server<R: RngCore + CryptoRng, S: Store = MemoryStore> {
    config: Config,
    identity: Identity,
    rng: R,
    db: Db<S>,
    /// The storage failed. The server refuses sync requests and tries again at this time.
    retry_at: Option<Instant>,
    /// A call works on the state. Still true at the next call: the last one ended with a panic.
    busy: bool,
    /// The store confirmed in this sync that the memory is the present state.
    current: bool,
    /// The uplink that the transactional application processes now.
    working: Option<UplinkHandle>,
    /// Uplinks during which the application ended with a panic, one item per panic.
    panics: Vec<UplinkHandle>,
    /// Uplinks of a transactional application whose write had an unknown result.
    uncertain: Vec<UplinkHandle>,
    /// Those of them that the store has.
    committed: Vec<UplinkHandle>,
    devices: BTreeMap<DevKey, Device>,
    sessions: Sessions,
    retained: HashMap<[u8; 32], Retained>,
    retained_expiry: BTreeSet<(Instant, [u8; 32])>,
    /// Uplink `kid` values that a device can use now, with one list item per index. Two devices
    /// or two sets of one device can have the same value.
    kids: HashMap<[u8; c::KID_LEN], Vec<DevKey>>,
    eids: EidIndex,
    /// Downlink requests by handle and by token.
    handles: HashMap<u64, (DevKey, Slot)>,
    tokens: HashMap<[u8; c::SERVER_TOKEN_LEN], (DevKey, Slot)>,
    timers: BTreeSet<(Instant, DevKey)>,
    eid_timers: BTreeSet<(Instant, DevKey)>,
    /// Devices whose profile record is older than the memory.
    dirty: BTreeSet<DevKey>,
    /// Requests whose context set was deleted, until the application knows.
    lost: Vec<RequestHandle>,
    rate: RateLimit,
    waits: wait::Waits,
    #[cfg(feature = "blob")]
    pub(crate) blobs: BTreeMap<[u8; 16], crate::blob::Blob>,
    tap: Option<Box<dyn Tap>>,
}

impl<R: RngCore + CryptoRng> Server<R> {
    /// A server with an empty [`MemoryStore`].
    pub fn new(config: Config, identity: Identity, rng: R) -> Self {
        Server::empty(config, identity, rng, MemoryStore::new())
    }
}

impl<R: RngCore + CryptoRng, S: Store> Server<R, S> {
    fn empty(config: Config, identity: Identity, rng: R, store: S) -> Self {
        Server {
            config,
            identity,
            rng,
            db: Db::new(store),
            retry_at: None,
            busy: false,
            current: false,
            working: None,
            panics: Vec::new(),
            uncertain: Vec::new(),
            committed: Vec::new(),
            devices: BTreeMap::new(),
            sessions: Sessions::default(),
            retained: HashMap::new(),
            retained_expiry: BTreeSet::new(),
            kids: HashMap::new(),
            eids: EidIndex::default(),
            handles: HashMap::new(),
            tokens: HashMap::new(),
            timers: BTreeSet::new(),
            eid_timers: BTreeSet::new(),
            dirty: BTreeSet::new(),
            lost: Vec::new(),
            rate: RateLimit::default(),
            waits: wait::Waits::default(),
            #[cfg(feature = "blob")]
            blobs: BTreeMap::new(),
            tap: None,
        }
    }

    /// Opens a server with the newest state in `store`. `now` in all functions continues over a
    /// restart, for example Unix time.
    pub fn open(config: Config, identity: Identity, rng: R, store: S) -> Result<Self, Error> {
        check_identity(&identity)?;
        let mut s = Self::empty(config, identity, rng, store);
        s.load().map_err(|_| Error::Storage)?;
        Ok(s)
    }

    /// Opens a server with a store that is not the newest state, for example a restored backup.
    /// It deletes all contexts, handshake sessions and requests, and keeps the credentials and
    /// settings of the devices. The devices recover (Sections 8.4, 8.5).
    pub fn open_backup(
        config: Config,
        identity: Identity,
        rng: R,
        mut store: S,
    ) -> Result<Self, Error> {
        let records = store.load().map_err(|_| Error::Storage)?;
        let old = records.iter().filter(|(k, _)| !matches!(k, Key::Device(_)));
        let ops: Vec<_> = old.map(|(key, _)| Op::Delete { key: *key }).collect();
        store.commit(&ops).map_err(|_| Error::Storage)?;
        Self::open(config, identity, rng, store)
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
    pub fn identity(&self) -> &Identity {
        &self.identity
    }
    pub fn rng_mut(&mut self) -> &mut R {
        &mut self.rng
    }
    pub fn store(&self) -> &S {
        &self.db.store
    }
    pub fn into_store(self) -> S {
        self.db.store
    }

    /// Replaces the key and credential for new handshakes. The devices need a home record with
    /// the new `CRED_R` first (Section 8.6).
    pub fn set_identity(&mut self, identity: Identity) -> Result<(), Error> {
        check_identity(&identity)?;
        self.identity = identity;
        Ok(())
    }

    /// Body of `GET /.well-known/courier` (Section 6.1).
    pub fn consent(&self) -> Consent {
        Consent {
            versions: vec![courier_core::VERSION as u64],
            name: self.config.name.clone(),
            validity: Some(self.config.consent_validity_s),
            blobs: cfg!(feature = "blob") && self.config.blobs,
            wait: self.config.wait,
        }
    }

    // --- Storage ---------------------------------------------------------------------------

    fn load(&mut self) -> Result<(), DbFailed> {
        let records = self.db.reload()?;
        // A ticket exists once. It stays valid if the store still holds its request without a
        // response.
        let tickets: Vec<_> = std::mem::take(&mut self.devices)
            .into_iter()
            .flat_map(|(id, dev)| dev.tickets.into_iter().map(move |(slot, t)| (id, slot, t)))
            .collect();
        self.sessions = Sessions::default();
        self.retained.clear();
        self.retained_expiry.clear();
        self.kids.clear();
        self.eids = EidIndex::default();
        self.handles.clear();
        self.tokens.clear();
        self.timers.clear();
        self.eid_timers.clear();
        self.dirty.clear();

        let mut fix = Vec::new();
        let mut uplinks: HashMap<DevKey, Vec<(ProcessedUplink, Option<Late>)>> = HashMap::new();
        for (key, value) in &records {
            match key {
                Key::Device(id) => {
                    // Without the profile the server cannot know the device. The operator has to
                    // repair the store.
                    let profile = Profile::decode(value).ok_or(DbFailed).inspect_err(|_| {
                        log::error!("a device record is malformed");
                    })?;
                    self.devices.insert(*id, Device::new(profile));
                }
                Key::Uplink { device, set, index } => match decode_uplink(*set, *index, value) {
                    Some(u) => uplinks.entry(*device).or_default().push(u),
                    None => fix.push(Op::Delete { key: *key }),
                },
                _ => {}
            }
        }
        for (key, value) in &records {
            if let Key::Contexts(id) = key {
                let list = uplinks.remove(id).unwrap_or_default();
                let restored = ServerContexts::restore(value, list.iter().map(|(u, _)| u.clone()));
                let (Some(dev), Some(contexts)) = (self.devices.get_mut(id), restored) else {
                    // Section 8.4: without a valid state the server deletes the contexts, and the
                    // device recovers.
                    log::error!("deleted a malformed contexts record");
                    fix.push(Op::Delete { key: *key });
                    fix.extend(list.iter().map(|(u, _)| Op::Delete {
                        key: uplink_key(*id, (u.set, u.index)),
                    }));
                    continue;
                };
                dev.contexts = contexts;
                dev.stored = Some(value.clone());
                for (u, late) in list {
                    let slot = (u.set, u.index);
                    if dev.contexts.processed(u.set, u.index).is_none() {
                        fix.push(Op::Delete {
                            key: uplink_key(*id, slot),
                        });
                        continue;
                    }
                    dev.processed.insert(slot);
                    if let Some(late) = late {
                        dev.late.insert(slot, late);
                    }
                }
            }
        }
        fix.extend(uplinks.iter().flat_map(|(id, l)| {
            l.iter().map(|(u, _)| Op::Delete {
                key: uplink_key(*id, (u.set, u.index)),
            })
        }));
        for (key, value) in &records {
            let ok = match key {
                Key::Session(id) => match Session::decode(value) {
                    Some(s) if s.owner.key_device() != id.device => false,
                    Some(s) => {
                        let known = s.device().is_none_or(|d| match self.devices.get_mut(&d) {
                            Some(dev) => dev.sessions.insert(*id),
                            None => false,
                        });
                        if known {
                            self.sessions.insert(*id, s);
                        }
                        known
                    }
                    None => false,
                },
                Key::Retained(hash) => match Retained::decode(value) {
                    Some(r) => {
                        self.retained_expiry.insert((r.until, *hash));
                        self.retained.insert(*hash, r);
                        true
                    }
                    None => false,
                },
                Key::Request(handle) => match Request::decode(*handle, value) {
                    Some((id, set, index, q)) => match self.devices.get_mut(&id) {
                        Some(dev)
                            if dev.contexts.open_requests().any(|o| o == (set, index))
                                || (q.abandoned && dev.has_set(set)) =>
                        {
                            self.handles.insert(*handle, (id, (set, index)));
                            self.tokens.insert(q.token, (id, (set, index)));
                            dev.requests.insert((set, index), q);
                            true
                        }
                        _ => false,
                    },
                    None => false,
                },
                _ => true,
            };
            if !ok {
                fix.push(Op::Delete { key: *key });
            }
        }
        for (id, slot, t) in tickets {
            let Some(dev) = self.devices.get_mut(&id) else {
                continue;
            };
            let waits = dev.contexts.processed(slot.0, slot.1);
            if waits.is_some_and(|p| p.response.is_none() && p.req_hash == *t.1.req_hash()) {
                dev.tickets.insert(slot, t);
            }
        }
        // A crash between the reservation of an index and the record of the request leaves an
        // open index without bytes. Nothing was sent, so the index stays unused.
        let ids: Vec<DevKey> = self.devices.keys().copied().collect();
        for id in ids {
            if let Some(dev) = self.devices.get_mut(&id) {
                let open: Vec<Slot> = dev.contexts.open_requests().collect();
                for slot in open.into_iter().filter(|s| !dev.requests.contains_key(s)) {
                    dev.contexts.abandon(slot.0, slot.1);
                }
            }
            fix.extend(self.save_contexts(id));
            self.reindex_contexts(id);
            // The EID index needs the time. The next sync builds it.
            self.schedule_eids(id, Some(Instant::ZERO));
        }
        for h in std::mem::take(&mut self.uncertain) {
            let dev = self.devices.get(&h.device);
            if dev.is_some_and(|d| d.contexts.processed(SetId(h.set), h.index).is_some()) {
                self.committed.push(h);
            }
        }
        self.db.queue(fix);
        Ok(())
    }

    fn after_panic(&mut self) {
        if std::mem::take(&mut self.busy) {
            log::error!("the last call ended with a panic; the server loads its state again");
            self.db.stale = true;
            if let Some(h) = self.working.take() {
                if self.panics.len() >= PANICS_MAX {
                    self.panics.remove(0);
                }
                self.panics.push(h);
            }
        }
    }

    /// Loads the state again after a conflict and writes the backlog. `false`: the storage is not
    /// usable, and the server must not process anything.
    fn ready(&mut self, now: Option<Instant>) -> bool {
        self.after_panic();
        let ok = (!self.db.stale || self.load().is_ok()) && self.db.flush().is_ok();
        if ok {
            self.retry_at = None;
        } else if let Some(now) = now {
            self.retry_at = Some(now + Duration::from_secs(1));
        }
        ok
    }

    /// Writes for a change of the contexts that needs no write before it takes effect.
    fn save_contexts(&mut self, key: DevKey) -> Vec<Op> {
        let Some(dev) = self.devices.get_mut(&key) else {
            return Vec::new();
        };
        let state: Value = Zeroizing::new(dev.contexts.to_bytes());
        if dev.stored.as_ref() == Some(&state)
            || (dev.stored.is_none() && dev.contexts.key_sets().next().is_none())
        {
            return Vec::new();
        }
        let ops = contexts_ops(key, &dev.stored, &state);
        dev.stored = Some(state);
        ops
    }

    fn write_dirty(&mut self) {
        let mut ops = Vec::new();
        for key in std::mem::take(&mut self.dirty) {
            if let Some(dev) = self.devices.get(&key) {
                ops.push(Op::Put {
                    key: Key::Device(key),
                    value: dev.profile.encode(),
                });
            }
        }
        self.db.queue(ops);
    }

    // --- Search indexes --------------------------------------------------------------------

    /// Brings everything that depends on the context sets up to date: the `kid` index, the timer
    /// and the records of deleted sets.
    fn reindex_contexts(&mut self, key: DevKey) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        // Only a new index needs the computation of its `kid`.
        let mut old = std::mem::take(&mut dev.kids);
        for slot in dev.contexts.accepted_uplinks() {
            if let Some(kid) = old.remove(&slot) {
                dev.kids.insert(slot, kid);
            } else if let Some(kid) = dev.contexts.uplink_kid(slot.0, slot.1) {
                if dev.kids.insert(slot, kid).is_none() {
                    self.kids.entry(kid).or_default().push(key);
                }
            }
        }
        for kid in old.values() {
            if let Some(v) = self.kids.get_mut(kid) {
                if let Some(i) = v.iter().position(|d| *d == key) {
                    v.swap_remove(i);
                }
                if v.is_empty() {
                    self.kids.remove(kid);
                }
            }
        }

        let timer = dev.contexts.next_deadline();
        if let Some(t) = dev.timer {
            self.timers.remove(&(t, key));
        }
        if let Some(t) = timer {
            self.timers.insert((t, key));
        }
        dev.timer = timer;

        let sets: BTreeSet<SetId> = dev.contexts.key_sets().map(|(s, _)| s).collect();
        dev.tickets.retain(|(s, _), _| sets.contains(s));
        dev.late.retain(|(s, _), _| sets.contains(s));
        let gone: Vec<Slot> = dev
            .requests
            .keys()
            .filter(|(s, _)| !sets.contains(s))
            .copied()
            .collect();
        let mut ops = Vec::new();
        for slot in gone {
            if let Some(q) = self.take_request(key, slot) {
                ops.push(Op::Delete {
                    key: Key::Request(q.handle),
                });
                if !q.abandoned {
                    self.lost.push(RequestHandle(q.handle));
                }
            }
        }
        self.db.queue(ops);
    }

    fn schedule_eids(&mut self, key: DevKey, at: Option<Instant>) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        if let Some(t) = dev.eid_timer {
            self.eid_timers.remove(&(t, key));
        }
        if let Some(t) = at {
            self.eid_timers.insert((t, key));
        }
        dev.eid_timer = at;
    }

    fn reindex_eids(&mut self, now: Instant, key: DevKey) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        let evidence = dev.profile.evidence;
        self.eids.update(
            key,
            &mut dev.covers,
            dev.contexts.key_sets(),
            evidence.map(|e| e.window(now)),
        );
        self.schedule_eids(key, evidence.map(|e| e.next_change(now)));
    }

    /// Moves the EID windows to the present time.
    fn refresh_eids(&mut self, now: Instant) {
        while let Some((_, key)) = self
            .eid_timers
            .first()
            .copied()
            .filter(|(at, _)| now.reached(*at))
        {
            self.reindex_eids(now, key);
        }
    }

    fn reindex(&mut self, now: Instant, key: DevKey) {
        self.reindex_contexts(key);
        self.reindex_eids(now, key);
    }

    fn add_evidence(&mut self, now: Instant, key: DevKey, n: u32) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        let changed = match &mut dev.profile.evidence {
            Some(e) => e.add(n, now),
            none => {
                *none = Some(Evidence::new(n, now));
                true
            }
        };
        if changed {
            self.dirty.insert(key);
            self.reindex_eids(now, key);
        }
    }

    /// Uses the reported EID of a verified new uplink. If the window does not contain it, the
    /// server searches up to `n_low + 4096` once (Section 3.3).
    fn uplink_eid(&mut self, now: Instant, key: DevKey, eid: &Eid) {
        let found = self.eids.resolve(eid);
        if found.iter().any(|m| m.device != key) {
            return; // The EID of another device. The sync handles it as a sighting.
        }
        let n = found.iter().map(|m| m.n).max().or_else(|| {
            let dev = self.devices.get(&key)?;
            let low = dev.profile.evidence?.low;
            let range = low.saturating_sub(c::EID_WINDOW_LOW_MARGIN)
                ..=low.saturating_add(c::EID_SEARCH_AHEAD);
            dev.contexts
                .key_sets()
                .find_map(|(_, keys)| range.clone().find(|n| keys.eid(*n).matches_advertised(eid)))
        });
        if let Some(n) = n {
            self.add_evidence(now, key, n);
        }
    }

    // --- Devices ---------------------------------------------------------------------------

    /// Adds a device by its `CRED_I` (Section 8.1). The same credential can be added again.
    pub fn add_device(&mut self, cred_i: &[u8]) -> Result<DeviceId, Error> {
        let info = cred::parse(cred_i).map_err(|_| Error::Credential)?;
        let key: DevKey = info
            .kid
            .as_slice()
            .try_into()
            .map_err(|_| Error::Credential)?;
        if !self.ready(None) {
            return Err(Error::Storage);
        }
        let id = DeviceId(key.to_vec());
        if let Some(dev) = self.devices.get(&key) {
            // `kid_I` identifies a device. A second credential with the same value is refused.
            return if dev.profile.cred_i == cred_i {
                Ok(id)
            } else {
                Err(Error::Credential)
            };
        }
        let profile = Profile::new(cred_i.to_vec());
        let record = Key::Device(key);
        self.db
            .commit(vec![
                Op::Expect {
                    key: record,
                    value: None,
                },
                Op::Put {
                    key: record,
                    value: profile.encode(),
                },
            ])
            .map_err(|_| Error::Storage)?;
        self.devices.insert(key, Device::new(profile));
        Ok(id)
    }

    /// Revokes a device: removes its credential, its context sets, its handshakes and its
    /// requests. The application gets no result for the requests.
    pub fn remove_device(&mut self, device: &DeviceId) -> Result<(), Error> {
        let key = self.device_key(device)?;
        let Some(dev) = self.devices.get(&key) else {
            return Err(Error::UnknownDevice);
        };
        let hashes: Vec<_> = self
            .retained
            .iter()
            .filter(|(_, r)| r.device == key)
            .map(|(h, _)| *h)
            .collect();
        let mut keys = vec![Key::Device(key), Key::Contexts(key)];
        keys.extend(dev.processed.iter().map(|s| uplink_key(key, *s)));
        keys.extend(dev.sessions.iter().map(|s| Key::Session(*s)));
        keys.extend(dev.requests.values().map(|q| Key::Request(q.handle)));
        keys.extend(hashes.iter().map(|h| Key::Retained(*h)));
        self.db
            .commit(keys.into_iter().map(|key| Op::Delete { key }).collect())
            .map_err(|_| Error::Storage)?;

        for h in hashes {
            self.forget_retained(&h);
        }
        if let Some(dev) = self.devices.get_mut(&key) {
            dev.contexts = ServerContexts::new();
            dev.profile.evidence = None;
            for s in std::mem::take(&mut dev.sessions) {
                self.sessions.remove(&s);
            }
            for q in std::mem::take(&mut dev.requests).into_values() {
                self.handles.remove(&q.handle);
                self.tokens.remove(&q.token);
            }
        }
        self.reindex(Instant::ZERO, key);
        self.dirty.remove(&key);
        self.devices.remove(&key);
        Ok(())
    }

    pub fn device_status(&self, device: &DeviceId) -> Result<DeviceStatus, Error> {
        let dev = self
            .devices
            .get(&to_key(device)?)
            .ok_or(Error::UnknownDevice)?;
        Ok(DeviceStatus {
            has_context: dev.contexts.set(Role::Cur).is_some(),
            open_requests: dev.contexts.open_requests().count(),
            message_limit: dev.message_limit(),
            home_version: dev.profile.home_version,
        })
    }

    /// Setting of a device for offline delivery with tags (Section 6.6): the longest time in
    /// seconds that the tags cover. 0 disables the path, `None` uses the default of the server.
    pub fn set_offline_cover(
        &mut self,
        device: &DeviceId,
        cover_s: Option<u32>,
    ) -> Result<(), Error> {
        self.edit_profile(device, |p| p.offline_cover_s = cover_s)
    }

    /// Sets the home record that the device should adopt (Section 8.6), or removes it. The
    /// server puts it into its responses to control requests until the device reports the
    /// version. [`Server::send_control`] sends it at once.
    pub fn set_home_record(
        &mut self,
        device: &DeviceId,
        home: Option<HomeRecord>,
    ) -> Result<(), Error> {
        let key = self.device_key(device)?;
        if let Some(h) = &home {
            if h.cred_r.is_empty() || h.cred_r.iter().any(|c| cred::parse(c).is_err()) {
                return Err(Error::Credential);
            }
            if self
                .devices
                .get(&key)
                .and_then(|d| d.profile.home_version)
                .is_some_and(|v| h.version <= v)
            {
                return Err(Error::OldHomeRecord);
            }
        }
        self.edit_profile(device, |p| p.home = home)
    }

    fn edit_profile(
        &mut self,
        device: &DeviceId,
        f: impl FnOnce(&mut Profile),
    ) -> Result<(), Error> {
        let key = self.device_key(device)?;
        let Some(dev) = self.devices.get_mut(&key) else {
            return Err(Error::UnknownDevice);
        };
        let mut profile = dev.profile.clone();
        f(&mut profile);
        self.db
            .commit(vec![Op::Put {
                key: Key::Device(key),
                value: profile.encode(),
            }])
            .map_err(|_| Error::Storage)?;
        dev.profile = profile;
        Ok(())
    }

    /// The key of a known device, with a usable storage.
    fn device_key(&mut self, device: &DeviceId) -> Result<DevKey, Error> {
        let key = to_key(device)?;
        if !self.ready(None) {
            return Err(Error::Storage);
        }
        self.devices
            .contains_key(&key)
            .then_some(key)
            .ok_or(Error::UnknownDevice)
    }

    // --- Sync ------------------------------------------------------------------------------

    /// Installs or removes the observer. Returns the previous one.
    pub fn set_tap(&mut self, tap: Option<Box<dyn Tap>>) -> Option<Box<dyn Tap>> {
        std::mem::replace(&mut self.tap, tap)
    }

    /// Handles the body of one sync request from `source` (Sections 6.2 to 6.6).
    pub fn sync<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        source: IpAddr,
        body: &[u8],
        app: &mut A,
    ) -> SyncReply {
        // Before the checks that can end the call early.
        self.after_panic();
        let reply = self.handle_sync(now, source, body, app);
        self.busy = false;
        if let Some(tap) = &mut self.tap {
            tap.sync(now, source, body, &reply);
        }
        reply
    }

    fn handle_sync<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        source: IpAddr,
        body: &[u8],
        app: &mut A,
    ) -> SyncReply {
        if let Err(retry_after_s) = self.rate.take(now, source, &self.config.limits) {
            return SyncReply::Overloaded { retry_after_s };
        }
        if body.len()
            > self
                .config
                .limits
                .sync_body_bytes
                .max(c::SYNC_BODY_MIN_ACCEPTED)
        {
            return SyncReply::TooLarge;
        }
        let Ok(request) = SyncRequest::decode(body) else {
            return SyncReply::Rejected;
        };
        self.tick(now, app);
        if self.retry_at.is_some() {
            return SyncReply::Overloaded {
                retry_after_s: STORE_RETRY_S,
            };
        }
        self.busy = true;
        self.current = false;
        self.refresh_eids(now);

        let prefix = SourcePrefix::from(source);
        let budget = request
            .downlink_budget()
            .min(self.config.limits.downlink_bytes) as usize;
        let mut reply = Reply::new(budget, self.config.limits.response_bytes);
        reply.body.sighting_interval = Some(self.config.sighting_interval_s);
        let mut handshakes = self.config.limits.handshakes_per_sync;
        for u in &request.uplinks {
            let id = msg_id(&u.msg);
            let status = self.uplink_status(now, prefix, u, id, &mut handshakes, &mut reply, app);
            reply.body.results.push(UpResult { msg_id: id, status });
        }
        self.sightings(now, prefix, &request, &mut reply, app);
        self.write_dirty();
        self.report_lost(now, app);
        SyncReply::Ok(reply.body)
    }

    #[allow(clippy::too_many_arguments)]
    fn uplink_status<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        u: &Uplink,
        id: [u8; 8],
        handshakes: &mut u32,
        reply: &mut Reply,
        app: &mut A,
    ) -> UpStatus {
        // Status 1 states that the server did not look at the uplink. This is the case while a
        // response might not fit any more. The gateway sends the uplink again.
        if reply.room < reply.budget.min(c::MSG_MAX) || self.db.stale {
            return UpStatus::Keep;
        }
        let (msg, wake) = match self.uplink(now, prefix, u, handshakes, app) {
            Outcome::Keep => return UpStatus::Keep,
            Outcome::Done => return UpStatus::Done,
            Outcome::Later => return UpStatus::ResponseFollows,
            Outcome::Answer(msg) => (msg, true),
            Outcome::Hint(msg) => (msg, false),
        };
        // The record of the request and the response are durable before the response leaves.
        if self.db.flush().is_err() {
            return UpStatus::Keep;
        }
        let tag = u.eid.tag();
        if reply
            .body
            .downlinks
            .iter()
            .any(|d| d.response_to == Some(id) && d.tags == [tag])
        {
            return UpStatus::Done; // The same uplink twice in one request.
        }
        if msg.len() > reply.budget {
            // SPEC-GAP: Section 6.3 gives no least value for the budget. A response that never
            // fits stays in the cache for a copy that arrives through another gateway.
            return UpStatus::ResponseFollows;
        }
        // No tag of another EID (Section 6.6).
        let d = Downlink {
            tags: vec![tag],
            msg,
            ttl: c::DOWNLINK_TTL_MAX_S,
            wake,
            response_to: Some(id),
        };
        if reply.push(d) {
            UpStatus::Done
        } else {
            UpStatus::Keep
        }
    }

    fn uplink<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        u: &Uplink,
        handshakes: &mut u32,
        app: &mut A,
    ) -> Outcome {
        let Ok(msg) = Message::parse(&u.msg) else {
            return Outcome::Done;
        };
        if coap::is_response(msg.code) {
            self.downlink_response(now, &msg, app);
            return Outcome::Done;
        }
        if !coap::is_request(msg.code) {
            return Outcome::Done;
        }
        if transport::is_combined(&msg) {
            self.combined(now, prefix, &msg, handshakes)
        } else if msg.oscore_option().is_some() {
            self.protected(now, u, &msg, app)
        } else if msg.body.has_option(coap::OPT_EDHOC) {
            Outcome::Done
        } else {
            self.message_1(now, prefix, &msg, handshakes)
        }
    }

    // --- Handshake -------------------------------------------------------------------------

    fn create_session(
        &mut self,
        now: Instant,
        message_1: &[u8],
        owner: Owner,
    ) -> Result<Session, EdhocError> {
        let mut c_r = [0u8; c::C_R_LEN];
        loop {
            self.rng.fill_bytes(&mut c_r);
            if self.sessions.find(&c_r).is_none() {
                break;
            }
        }
        let mut m2 = [0u8; MESSAGE_MAX];
        let private = self.identity.static_key.private_bytes();
        let (edhoc, n) = ResponderSession::start(
            &mut self.rng,
            message_1,
            private,
            &self.identity.cred_r,
            false,
            c_r,
            &mut m2,
        )?;
        Ok(Session {
            created: self.sessions.creation_time(now),
            c_r,
            message_2: m2[..n].to_vec(),
            owner,
            state: SessionState::Pending { edhoc, failures: 0 },
        })
    }

    /// Adds a pending session. The stored record starts with the first reservation of failures.
    fn insert_session(&mut self, key: SessionKey, session: Session) -> Op {
        self.sessions.insert(key, session);
        self.reserve_failures(&key).unwrap_or(Op::Delete {
            key: Key::Session(key),
        })
    }

    fn failure_limit(&self) -> u32 {
        self.config
            .limits
            .failed_combined_total
            .clamp(1, c::FAILED_COMBINED_TOTAL)
    }

    /// The limit of 2^20 failures holds also over a restart. The server does not write each
    /// failure. It stores a reserved number, like an index reservation. A restart counts the
    /// rest of the reservation as failures.
    fn reserve_failures(&mut self, key: &SessionKey) -> Option<Op> {
        let step = (self.failure_limit() / 1024).max(1);
        let e = self.sessions.get_mut(key)?;
        let SessionState::Pending { edhoc, failures } = &e.session.state else {
            return None;
        };
        let reserved = failures.saturating_add(step);
        let state = SessionState::Pending {
            edhoc: edhoc.clone(),
            failures: reserved,
        };
        let record = Session {
            state,
            ..e.session.clone()
        };
        e.stored_failures = reserved;
        Some(Op::Put {
            key: Key::Session(*key),
            value: record.encode(),
        })
    }

    /// `message_1` of an unprotected handshake (Section 8.3).
    fn message_1(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        msg: &Message<'_>,
        handshakes: &mut u32,
    ) -> Outcome {
        let Ok(m1) = transport::parse_message_1_body(msg.code, &msg.body) else {
            return Outcome::Done;
        };
        let key = SessionKey {
            device: None,
            message_1: sha256(m1),
        };
        if self.sessions.get(&key).is_none() {
            if *handshakes == 0 {
                return Outcome::Keep;
            }
            *handshakes -= 1;
            let session = match self.create_session(now, m1, Owner::Prefix(prefix)) {
                Ok(s) => s,
                Err(EdhocError::Credential) => {
                    log::error!("the credential of the server is not valid");
                    return Outcome::Keep;
                }
                Err(_) => return Outcome::Done,
            };
            let evicted = self.sessions.evict_for(prefix, &self.config.limits);
            let mut ops: Vec<_> = evicted
                .into_iter()
                .map(|k| Op::Delete {
                    key: Key::Session(k),
                })
                .collect();
            ops.push(self.insert_session(key, session));
            self.db.queue(ops);
        }
        let Some(session) = self.sessions.get(&key).map(|e| &e.session) else {
            return Outcome::Done;
        };
        let mut out = [0u8; MESSAGE_MAX + 32];
        match transport::message_2_response(msg.token, &session.message_2, &mut out) {
            Ok(n) => Outcome::Answer(out[..n].to_vec()),
            Err(_) => Outcome::Done,
        }
    }

    /// `message_1` of a key update: the payload of a verified request of `device` (Section 8.5).
    /// Returns the response.
    fn key_update(
        &mut self,
        now: Instant,
        device: DevKey,
        code: u8,
        body: &Body<'_>,
        ops: &mut Vec<Op>,
    ) -> AppResponse {
        let fail = |code| AppResponse {
            code,
            body: Vec::new(),
        };
        if code != coap::CODE_POST {
            return fail(coap::CODE_METHOD_NOT_ALLOWED);
        }
        if unknown_critical(body) {
            return fail(coap::CODE_BAD_OPTION);
        }
        let Ok(m1) = transport::parse_message_1_body(code, body) else {
            return fail(coap::CODE_BAD_REQUEST);
        };
        // The key contains the device. A copy of this `message_1` in an unprotected handshake
        // or in the key update of another device is another session.
        let key = SessionKey {
            device: Some(device),
            message_1: sha256(m1),
        };
        if self.sessions.get(&key).is_none() {
            let session = match self.create_session(now, m1, Owner::KeyUpdate(device)) {
                Ok(s) => s,
                Err(EdhocError::Credential) => {
                    log::error!("the credential of the server is not valid");
                    return fail(CODE_UNAVAILABLE);
                }
                Err(_) => return fail(coap::CODE_BAD_REQUEST),
            };
            let mut old = self.pending_key_updates(device);
            let keep = self.config.limits.key_updates_per_device.max(1) - 1;
            old.truncate(old.len().saturating_sub(keep));
            ops.extend(old.iter().map(|(_, k)| self.delete_session(device, k)));
            if let Some(dev) = self.devices.get_mut(&device) {
                dev.sessions.insert(key);
            }
            ops.push(self.insert_session(key, session));
        }
        let mut out = [0u8; MESSAGE_MAX + 32];
        match self.sessions.get(&key).map(|e| &e.session) {
            Some(s) if s.owner == Owner::KeyUpdate(device) => {
                match transport::message_2_body(&s.message_2, &mut out) {
                    Ok(n) => AppResponse {
                        code: coap::CODE_CHANGED,
                        body: out[..n].to_vec(),
                    },
                    Err(_) => fail(coap::CODE_INTERNAL_ERROR),
                }
            }
            _ => fail(coap::CODE_BAD_REQUEST),
        }
    }

    /// Pending key update sessions of a device, oldest first.
    fn pending_key_updates(&self, device: DevKey) -> Vec<(Instant, SessionKey)> {
        let keys = self
            .devices
            .get(&device)
            .into_iter()
            .flat_map(|d| &d.sessions);
        let mut list: Vec<_> = keys
            .filter_map(|k| {
                let s = &self.sessions.get(k)?.session;
                matches!(s.state, SessionState::Pending { .. }).then_some((s.created, *k))
            })
            .collect();
        list.sort_unstable();
        list
    }

    fn delete_session(&mut self, device: DevKey, key: &SessionKey) -> Op {
        self.sessions.remove(key);
        if let Some(dev) = self.devices.get_mut(&device) {
            dev.sessions.remove(key);
        }
        Op::Delete {
            key: Key::Session(*key),
        }
    }

    /// The combined request (Section 8.3).
    fn combined(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        msg: &Message<'_>,
        handshakes: &mut u32,
    ) -> Outcome {
        let Ok(parts) = transport::split_combined(msg) else {
            return Outcome::Done;
        };
        let Some(session_key) = self.sessions.find(parts.c_r) else {
            return Outcome::Done;
        };
        let failure_limit = self.failure_limit();
        let Some(entry) = self.sessions.get(&session_key) else {
            return Outcome::Done;
        };
        let failures = match &entry.session.state {
            // Section 5.4, with C_R in place of the index.
            SessionState::Complete {
                req_hash,
                code,
                rest,
                ..
            } => {
                return match msg.req_hash() {
                    Some(h) if h == *req_hash => {
                        with_token(*code, msg.token, rest).map_or(Outcome::Done, Outcome::Answer)
                    }
                    _ => Outcome::Done,
                };
            }
            SessionState::Pending { failures, .. } => *failures,
        };
        if failures >= failure_limit {
            // Only after a restart that used up the reservation.
            self.end_session(&session_key);
            return Outcome::Done;
        }
        // Status 1: the server does not look at the request. A genuine copy in a gateway next to
        // an attacker gets a new chance.
        if *handshakes == 0
            || entry.recent.count(now, prefix)
                >= self.config.limits.failed_combined_per_prefix_hour.max(1)
        {
            return Outcome::Keep;
        }
        *handshakes -= 1;
        if failures >= entry.stored_failures {
            let op = self.reserve_failures(&session_key);
            if self.db.commit(op.into_iter().collect()).is_err() {
                return Outcome::Keep;
            }
        }

        let (mut work, mut plain) = ([0u8; BUF], [0u8; BUF]);
        let Some(entry) = self.sessions.get_mut(&session_key) else {
            return Outcome::Done;
        };
        let (owner, created) = (entry.session.owner, entry.session.created);
        let SessionState::Pending { edhoc, failures } = &mut entry.session.state else {
            return Outcome::Done;
        };
        let devices = &self.devices;
        let lookup = |id: IdCred<'_>| {
            // Only `kid`. The credential by value belongs to the local claim (Section 8.2).
            let IdCred::Kid(kid) = id else { return None };
            let kid: DevKey = kid.try_into().ok()?;
            if matches!(owner, Owner::KeyUpdate(d) if d != kid) {
                return None;
            }
            heapless::Vec::from_slice(&devices.get(&kid)?.profile.cred_i).ok()
        };
        let verified = verify_combined(edhoc, &mut self.rng, msg, lookup, &mut work, &mut plain);
        let (handshake, request, mut ticket) = match verified {
            Ok(v) => v,
            Err(_) => {
                *failures += 1;
                let end = *failures >= failure_limit;
                entry.recent.add(now, prefix);
                if end {
                    self.end_session(&session_key);
                }
                return Outcome::Done;
            }
        };
        let kid = cred::parse(&handshake.peer_cred).ok().map(|i| i.kid);
        let Some(key) = kid.and_then(|k| DevKey::try_from(k.as_slice()).ok()) else {
            return Outcome::Done;
        };
        let Some(dev) = self.devices.get(&key) else {
            return Outcome::Done;
        };
        let complete = |k: &&SessionKey| {
            self.sessions
                .get(k)
                .is_some_and(|e| matches!(e.session.state, SessionState::Complete { .. }))
        };
        if dev.sessions.iter().filter(complete).count()
            >= self.config.limits.handshakes_per_device.max(1)
        {
            return Outcome::Keep;
        }

        // The server prepares the response before the commit, so one transaction holds the
        // context set, the record of the request and its response. If the transaction fails, the
        // response never leaves this function.
        let (response, ctl) = control(&dev.profile, request.code, &request.body);
        let limit = ctl
            .as_ref()
            .map_or(dev.message_limit(), |c| message_limit(c.max_msg));
        let mut out = [0u8; BUF];
        let Some(n) = protect_response(&mut ticket, &response, limit, msg.token.len(), &mut out)
        else {
            return Outcome::Done;
        };
        let answer = out[..n].to_vec();
        let Ok((code, _, rest)) = coap::split(&answer) else {
            return Outcome::Done;
        };
        let Some(session) = self.sessions.get(&session_key).map(|e| e.session.clone()) else {
            return Outcome::Done;
        };
        let done = Session {
            state: SessionState::Complete {
                device: key,
                at: now,
                req_hash: *ticket.req_hash(),
                code,
                rest: rest.to_vec(),
            },
            ..session
        };
        // The older key updates of this device end with the new NEXT.
        let mut older = self.pending_key_updates(key);
        older.retain(|(at, k)| *at < created && *k != session_key);
        let mut ops = vec![Op::Put {
            key: Key::Session(session_key),
            value: done.encode(),
        }];
        ops.extend(older.iter().map(|(_, k)| Op::Delete {
            key: Key::Session(*k),
        }));

        let Some(dev) = self.devices.get_mut(&key) else {
            return Outcome::Done;
        };
        let (db, stored) = (&mut self.db, &mut dev.stored);
        let installed = dev.contexts.install_next(&handshake, created, |commit| {
            let mut all = contexts_ops(key, stored, commit.state);
            all.append(&mut ops);
            db.commit(all)?;
            *stored = Some(Zeroizing::new(commit.state.to_vec()));
            Ok::<_, DbFailed>(())
        });
        match installed {
            Ok(_) => {}
            Err(ServerError::Storage(_)) => return Outcome::Keep,
            Err(ServerError::StaleSession) => {
                self.end_session(&session_key);
                return Outcome::Done;
            }
            Err(_) => return Outcome::Done,
        }
        #[cfg(feature = "keylog")]
        if let Some(tap) = &mut self.tap {
            tap.context_set(
                now,
                &crate::KeyExport {
                    message_1_hash: &session_key.message_1,
                    device: &key,
                    c_i: &handshake.c_i,
                    c_r: &handshake.c_r,
                    keys: &handshake.keys,
                },
            );
        }
        for (_, k) in &older {
            self.delete_session(key, k);
        }
        self.sessions.insert(session_key, done);
        if let Some(dev) = self.devices.get_mut(&key) {
            dev.sessions.insert(session_key);
        }
        self.apply_control(now, key, ctl.as_ref());
        self.reindex(now, key);
        Outcome::Answer(answer)
    }

    fn end_session(&mut self, key: &SessionKey) {
        let owner = self.sessions.get(key).map(|e| e.session.owner);
        let op = match owner {
            Some(Owner::KeyUpdate(d)) => self.delete_session(d, key),
            _ => {
                self.sessions.remove(key);
                Op::Delete {
                    key: Key::Session(*key),
                }
            }
        };
        self.db.queue(vec![op]);
    }

    /// Takes over the values of a verified `ctl-up`.
    fn apply_control(&mut self, now: Instant, key: DevKey, ctl: Option<&CtlUp>) {
        let (Some(ctl), Some(dev)) = (ctl, self.devices.get_mut(&key)) else {
            return;
        };
        let p = &mut dev.profile;
        if (p.max_msg, p.home_version) != (ctl.max_msg, Some(ctl.home_version)) {
            (p.max_msg, p.home_version) = (ctl.max_msg, Some(ctl.home_version));
            self.dirty.insert(key);
        }
        self.add_evidence(now, key, ctl.n);
    }

    // --- Uplink requests -------------------------------------------------------------------

    /// A request under a derived context (Section 5.4).
    fn protected<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        u: &Uplink,
        msg: &Message<'_>,
        app: &mut A,
    ) -> Outcome {
        if let Some(r) = msg.req_hash().and_then(|h| self.retained.get(&h)) {
            return with_token(r.code, msg.token, &r.rest).map_or(Outcome::Done, Outcome::Answer);
        }
        let kid: [u8; c::KID_LEN] = match msg.oscore_option() {
            Some([0x09, 0x00, kid @ ..]) => match kid.try_into() {
                Ok(k) => k,
                Err(_) => return Outcome::Done,
            },
            _ => return Outcome::Done,
        };
        let Some(mut candidates) = self.kids.get(&kid).cloned() else {
            // SPEC-GAP: Section 8.5 lets the server send an unprotected 4.01 when it finds no
            // context. A `kid` can also be unknown because its index left the window of 64. The
            // server cannot tell the cases apart. The device limits the effect (24 h rule). An
            // index inside the window that is processed stays in the search index, so its copies
            // are discarded without a response (Section 5.4, step 2).
            //
            // The answer can end an uplink of the device, so it needs the present state.
            if self.config.unknown_context_hint && !self.current {
                self.current = self.db.is_current();
                if !self.current {
                    return Outcome::Keep;
                }
            }
            let hint = self
                .config
                .unknown_context_hint
                .then(|| with_token(coap::CODE_UNAUTHORIZED, msg.token, &[]));
            return hint.flatten().map_or(Outcome::Done, Outcome::Hint);
        };
        // Two contexts can have the same `kid`. The server tries each of them (Section 8.4).
        candidates.sort_unstable();
        candidates.dedup();
        candidates
            .into_iter()
            .find_map(|key| self.receive(now, key, u, msg, app))
            .unwrap_or(Outcome::Done)
    }

    /// `None` if the request does not belong to this device.
    fn receive<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        key: DevKey,
        u: &Uplink,
        msg: &Message<'_>,
        app: &mut A,
    ) -> Option<Outcome> {
        let dev = self.devices.get_mut(&key)?;
        let next = dev.contexts.set(Role::Next).map(|(id, _)| id);
        let prev = dev.contexts.set(Role::Prev).map(|(id, _)| id);
        // If the request activates NEXT, the present PREV ends.
        let ending = match (next, prev) {
            (Some(_), Some(p)) => dev.retained(key, |s| s == p),
            _ => Vec::new(),
        };
        let ending_slots: Vec<Slot> = dev
            .processed
            .iter()
            .filter(|(s, _)| next.is_some() && Some(*s) == prev)
            .copied()
            .collect();
        let limit = self.config.limits.responses_per_device.max(1);
        let stored = dev.processed.len();
        let (mut work, mut plain, mut out) = ([0u8; BUF], [0u8; BUF], [0u8; BUF]);
        // The steps of the contexts. They are written later, together with the response.
        let mut ops = Vec::new();
        let mut new_state = None;
        let mut undo = None;
        let before = &dev.stored;
        let received = dev.contexts.receive_request_undoable(
            now,
            msg,
            &mut work,
            &mut plain,
            &mut out,
            |commit| {
                ops = contexts_ops(key, before, commit.state);
                if commit.uplink.is_some_and(|p| Some(p.set) == next) {
                    ops.extend(retained_ops(&ending));
                    ops.extend(ending_slots.iter().map(|s| Op::Delete {
                        key: uplink_key(key, *s),
                    }));
                }
                new_state = Some(Zeroizing::new(commit.state.to_vec()));
                Ok::<_, Infallible>(())
            },
            &mut undo,
        );
        let (mut ticket, request) = match received {
            Ok(Received::Process {
                ticket, request, ..
            }) => (ticket, request),
            Ok(Received::Answer { len }) => return Some(Outcome::Answer(out[..len].to_vec())),
            Ok(Received::Pending) => {
                let hash = msg.req_hash()?;
                // Without a ticket the response was lost in a restart. No response follows.
                let waits = dev.tickets.values().any(|(_, t)| *t.req_hash() == hash);
                return Some(if waits { Outcome::Later } else { Outcome::Done });
            }
            Ok(Received::Discard(_)) => return None,
            Err(e) => {
                log::debug!("uplink request refused: {e:?}");
                // A verified request with a malformed content is processed, without a response. The
                // decryption builds the content again from its options, so today it cannot fail.
                let Some(undo) = undo else {
                    return Some(Outcome::Done);
                };
                let slot = undo.slot();
                ops.extend(uplink_op(key, &dev.contexts, slot));
                if self.db.commit(ops).is_err() {
                    dev.contexts.undo(undo);
                    return Some(Outcome::Keep);
                }
                dev.recorded(slot, new_state, &ending_slots);
                if Some(slot.0) == next {
                    self.keep_retained(ending);
                }
                self.reindex(now, key);
                return Some(Outcome::Done);
            }
        };
        let (slot, undo) = (ticket.origin()?, undo?);
        let activated = Some(slot.0) == next;

        let own =
            request.body.path_is(&c::CTL_URI_PATH) || request.body.path_is(&c::EDHOC_URI_PATH);
        if own || !coap::is_request(request.code) {
            // Room of its own: a device whose cache is full can still recover and take a home
            // record.
            if stored >= limit + c::UPLINK_INDEX_WINDOW as usize {
                dev.contexts.undo(undo);
                return Some(Outcome::Keep);
            }
            let mut release = false;
            let response = if request.body.path_is(&c::CTL_URI_PATH) {
                let (response, ctl) = control(&dev.profile, request.code, &request.body);
                release = ctl.as_ref().is_some_and(|c| c.release);
                self.apply_control(now, key, ctl.as_ref());
                response
            } else if request.body.path_is(&c::EDHOC_URI_PATH) {
                self.key_update(now, key, request.code, &request.body, &mut ops)
            } else {
                AppResponse {
                    code: coap::CODE_BAD_REQUEST,
                    body: Vec::new(),
                }
            };
            self.uplink_eid(now, key, &u.eid);
            let dev = self.devices.get_mut(&key)?;
            let sealed = seal(dev, &mut ticket, &response, msg.token);
            ops.extend(uplink_op(key, &dev.contexts, slot));
            dev.recorded(slot, new_state, &ending_slots);
            if activated {
                self.keep_retained(ending);
            }
            let lost = self.lost.len();
            let cur = self.devices.get(&key)?.contexts.set(Role::Cur);
            if release && cur.is_some_and(|(id, _)| id == slot.0) {
                ops.extend(self.release_device(now, key));
            }
            if self.db.commit(ops).is_err() {
                // The memory is ahead of the storage, in more than the contexts. The server
                // sends nothing and loads its state again before the next sync.
                self.db.stale = true;
                self.lost.truncate(lost);
                return Some(Outcome::Keep);
            }
            self.reindex(now, key);
            return Some(sealed.map_or(Outcome::Done, Outcome::Answer));
        }

        let device = DeviceId(key.to_vec());
        if stored >= limit || !app.admits(now, &device) {
            dev.contexts.undo(undo);
            return Some(Outcome::Keep);
        }
        let handle = UplinkHandle {
            device: key,
            set: slot.0 .0,
            index: slot.1,
        };
        let request = UplinkRequest {
            device: &device,
            code: request.code,
            body: request.body,
        };
        if !app.transactional() {
            // The record first, so that the application gets the request at most once. The
            // response follows in a second write.
            ops.extend(uplink_op(key, &dev.contexts, slot));
            if self.db.commit(ops).is_err() {
                dev.contexts.undo(undo);
                return Some(Outcome::Keep);
            }
            dev.recorded(slot, new_state, &ending_slots);
            if activated {
                self.keep_retained(ending);
            }
            let reply = app.uplink(now, request, handle, None);
            let reply = reply.unwrap_or(UplinkReply::Now(failed()));
            let dev = self.devices.get_mut(&key)?;
            let outcome = match reply {
                UplinkReply::Later => {
                    dev.tickets.insert(slot, (msg_id(&u.msg), ticket));
                    Outcome::Later
                }
                UplinkReply::Now(r) => {
                    let sealed = seal(dev, &mut ticket, &r, msg.token);
                    let op = uplink_op(key, &dev.contexts, slot);
                    self.db.queue(op.into_iter().collect());
                    sealed.map_or(Outcome::Done, Outcome::Answer)
                }
            };
            self.uplink_eid(now, key, &u.eid);
            self.reindex(now, key);
            return Some(outcome);
        }
        // One transaction: the writes of the application, the record of the request and the
        // response. The response leaves the server only after `Ok`. The steps contain an `Expect`
        // on the contexts record, so at most one transaction per index succeeds, and no index
        // protects two responses that somebody can see (Section 5.4).
        //
        // A second panic for one uplink ends it, so that it does not cause a load of the store
        // with every copy.
        let ended = self.panics.iter().filter(|h| **h == handle).count() >= 2;
        self.working = Some(handle);
        let done = self.db.transact(|tx| {
            let reply = if ended {
                UplinkReply::Now(failed())
            } else {
                app.uplink(now, request, handle, Some(tx)).ok()?
            };
            let sealed = match reply {
                UplinkReply::Later => None,
                UplinkReply::Now(r) => Some(seal(dev, &mut ticket, &r, msg.token)),
            };
            ops.extend(uplink_op(key, &dev.contexts, slot));
            Some((ops, sealed))
        });
        self.working = None;
        let sealed = match done {
            Ok(sealed) => sealed,
            Err(e) => {
                dev.contexts.undo(undo);
                if e == TransactFailed::Unknown && !self.uncertain.contains(&handle) {
                    self.uncertain.push(handle);
                }
                if e == TransactFailed::Unknown {
                    self.retry_at = Some(now + Duration::from_secs(1));
                }
                return Some(Outcome::Keep);
            }
        };
        self.uncertain.retain(|h| *h != handle);
        dev.recorded(slot, new_state, &ending_slots);
        let outcome = match sealed {
            None => {
                dev.tickets.insert(slot, (msg_id(&u.msg), ticket));
                Outcome::Later
            }
            Some(Some(m)) => Outcome::Answer(m),
            Some(None) => Outcome::Done,
        };
        if activated {
            self.keep_retained(ending);
        }
        if ended {
            log::error!("the application panicked twice for one uplink; the response is 5.00");
            self.panics.retain(|h| *h != handle);
        } else {
            app.uplink_done(now, handle);
        }
        self.uplink_eid(now, key, &u.eid);
        self.reindex(now, key);
        Some(outcome)
    }

    /// Gives the response to an uplink for which the application returned [`UplinkReply::Later`].
    /// The server puts it into the next sync response for a sighting of the device, and into
    /// every response to a copy of the uplink (Section 6.6).
    pub fn respond(
        &mut self,
        now: Instant,
        uplink: UplinkHandle,
        response: AppResponse,
    ) -> Result<(), Error> {
        if !self.ready(Some(now)) {
            return Err(Error::Storage);
        }
        self.busy = true;
        let result = self.respond_ready(uplink, &response);
        self.busy = false;
        result
    }

    fn respond_ready(&mut self, uplink: UplinkHandle, response: &AppResponse) -> Result<(), Error> {
        let slot = (SetId(uplink.set), uplink.index);
        let dev = self
            .devices
            .get_mut(&uplink.device)
            .ok_or(Error::UnknownDevice)?;
        let (msg_id, mut ticket) = dev.tickets.remove(&slot).ok_or(Error::UnknownRequest)?;
        // The sealed message carries the token of the first copy.
        let mut ops = Vec::new();
        let token_max = [0u8; 8];
        let msg = seal(dev, &mut ticket, response, &token_max).ok_or(Error::UnknownRequest)?;
        let token = coap::split(&msg).map_err(|_| Error::Format)?.1.to_vec();
        let late = Late { msg_id, token };
        let dev = self
            .devices
            .get_mut(&uplink.device)
            .ok_or(Error::UnknownDevice)?;
        if let Some(record) = dev.contexts.processed(slot.0, slot.1) {
            ops = vec![Op::Put {
                key: uplink_key(uplink.device, slot),
                value: encode_uplink(record, Some(&late)),
            }];
        }
        dev.late.insert(slot, late);
        self.db.queue(ops);
        Ok(())
    }

    fn keep_retained(&mut self, list: Vec<([u8; 32], Retained)>) {
        for (hash, r) in list {
            self.retained_expiry.insert((r.until, hash));
            self.retained.insert(hash, r);
        }
    }

    fn forget_retained(&mut self, hash: &[u8; 32]) {
        if let Some(r) = self.retained.remove(hash) {
            self.retained_expiry.remove(&(r.until, *hash));
        }
    }

    /// Deletes the context sets of a device that released its binding, and keeps the stored
    /// responses (Section 8.6).
    ///
    /// NEXT stays: the device can have bound itself to this server again, for example under a
    /// second name of the server, and it has not used the new set yet. If NEXT comes from a key
    /// update that the device did not complete, it ends after 96 h.
    ///
    /// SPEC-GAP: a gateway can hold a `release` back until the device has bound itself to this
    /// server again. The caller therefore ignores a `release` under PREV. PREV ends after 96 h
    /// without it. The text covers no such case.
    fn release_device(&mut self, now: Instant, key: DevKey) -> Vec<Op> {
        let pending = self.pending_key_updates(key);
        let mut ops: Vec<_> = pending
            .iter()
            .map(|(_, k)| self.delete_session(key, k))
            .collect();
        let Some(dev) = self.devices.get_mut(&key) else {
            return ops;
        };
        let next = dev.contexts.set(Role::Next).map(|(id, _)| id);
        let ends = |s: SetId| Some(s) != next;
        let kept = dev.retained(key, ends);
        ops.extend(retained_ops(&kept));
        dev.processed.retain(|s| {
            if ends(s.0) {
                ops.push(Op::Delete {
                    key: uplink_key(key, *s),
                });
            }
            !ends(s.0)
        });
        dev.tickets.retain(|(s, _), _| !ends(*s));
        dev.late.retain(|(s, _), _| !ends(*s));
        // Without NEXT the set numbers start again. No request may refer to an old one.
        let slots: Vec<Slot> = dev
            .requests
            .keys()
            .filter(|(s, _)| ends(*s))
            .copied()
            .collect();
        if next.is_some() {
            dev.contexts.keep_only_next(now);
            ops.extend(self.save_contexts(key));
        } else {
            dev.contexts = ServerContexts::new();
            ops.push(Op::Expect {
                key: Key::Contexts(key),
                value: dev.stored.take(),
            });
            ops.push(Op::Delete {
                key: Key::Contexts(key),
            });
        }
        for slot in slots {
            if let Some(q) = self.take_request(key, slot) {
                ops.push(Op::Delete {
                    key: Key::Request(q.handle),
                });
                if !q.abandoned {
                    self.lost.push(RequestHandle(q.handle));
                }
            }
        }
        self.keep_retained(kept);
        ops
    }

    // --- Downlink requests -----------------------------------------------------------------

    fn take_request(&mut self, key: DevKey, slot: Slot) -> Option<Request> {
        let q = self.devices.get_mut(&key)?.requests.remove(&slot)?;
        self.handles.remove(&q.handle);
        self.tokens.remove(&q.token);
        Some(q)
    }

    /// Releases a request to a device (Sections 5.3, 8.4). `inner` holds the options and
    /// payload that OSCORE protects.
    pub fn send_request(
        &mut self,
        now: Instant,
        device: &DeviceId,
        code: u8,
        inner: &[u8],
        options: SendOptions,
    ) -> Result<RequestHandle, Error> {
        if !coap::is_request(code) {
            return Err(Error::Format);
        }
        self.start_request(
            now,
            device,
            code,
            inner.to_vec(),
            options,
            DownlinkKind::Normal,
            false,
        )
    }

    /// Sends a control request (Section 5.6). It carries the home record of
    /// [`Server::set_home_record`] if the device did not report its version yet. With `rekey` the
    /// device starts a key update (Section 8.5). Without both it only asks for a `ctl-up`.
    pub fn send_control(
        &mut self,
        now: Instant,
        device: &DeviceId,
        rekey: bool,
        options: SendOptions,
    ) -> Result<RequestHandle, Error> {
        let key = self.device_key(device)?;
        let profile = &self.devices.get(&key).ok_or(Error::UnknownDevice)?.profile;
        let home = profile
            .home
            .clone()
            .filter(|h| profile.home_version.is_none_or(|v| h.version > v));
        let (mut ctl, mut inner) = ([0u8; BUF], [0u8; BUF]);
        let n = CtlDown {
            rekey,
            home,
            claim_code: None,
        }
        .encode(&mut ctl)
        .map_err(|_| Error::TooLarge)?;
        let n = transport::control_body(&ctl[..n], &mut inner).map_err(|_| Error::TooLarge)?;
        let kind = if rekey {
            DownlinkKind::Rekey
        } else {
            DownlinkKind::Normal
        };
        self.start_request(
            now,
            device,
            coap::CODE_POST,
            inner[..n].to_vec(),
            options,
            kind,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_request(
        &mut self,
        now: Instant,
        device: &DeviceId,
        code: u8,
        inner: Vec<u8>,
        options: SendOptions,
        kind: DownlinkKind,
        control: bool,
    ) -> Result<RequestHandle, Error> {
        if !self.ready(Some(now)) {
            return Err(Error::Storage);
        }
        let key = self.device_key(device)?;
        let handle = loop {
            let h = self.rng.next_u64();
            if !self.handles.contains_key(&h) {
                break h;
            }
        };
        let q = Request {
            handle,
            token: [0; 8],
            code,
            inner,
            msg: Vec::new(),
            ttl_s: options.ttl_s.min(c::DOWNLINK_TTL_MAX_S),
            wake: options.wake,
            control,
            abandoned: false,
            echoes: 0,
            copies: Vec::new(),
        };
        self.busy = true;
        let result = self.protect_request(key, q, kind);
        self.busy = false;
        result.map(|()| RequestHandle(handle))
    }

    fn protect_request(
        &mut self,
        key: DevKey,
        mut q: Request,
        kind: DownlinkKind,
    ) -> Result<(), Error> {
        q.token = loop {
            let mut t = [0u8; c::SERVER_TOKEN_LEN];
            self.rng.fill_bytes(&mut t);
            if !self.tokens.contains_key(&t) {
                break t;
            }
        };
        let dev = self.devices.get_mut(&key).ok_or(Error::UnknownDevice)?;
        let inner = Body::parse(&q.inner).map_err(|_| Error::Format)?;
        check_plaintext(&inner).map_err(|_| Error::Format)?;
        if protected_len(q.token.len(), OPTION_REQUEST, &inner) > dev.message_limit() {
            return Err(Error::TooLarge);
        }
        let open = dev.contexts.open_requests().count();
        let mut out = [0u8; BUF];
        let (db, stored) = (&mut self.db, &mut dev.stored);
        let sent =
            dev.contexts
                .protect_request(kind, &q.token, q.code, &inner, &mut out, |commit| {
                    db.commit(contexts_ops(key, stored, commit.state))?;
                    *stored = Some(Zeroizing::new(commit.state.to_vec()));
                    Ok::<_, DbFailed>(())
                });
        let sent = sent.map_err(|e| match e {
            ServerError::Storage(_) => Error::Storage,
            ServerError::NoContext => Error::NoContext,
            ServerError::Window if open > 0 => Error::TooManyOpen,
            ServerError::Window | ServerError::Exhausted => Error::IndexWindow,
            ServerError::Oscore(OscoreError::Space) => Error::TooLarge,
            _ => Error::Format,
        })?;
        q.msg = out[..sent.len].to_vec();
        let slot = (sent.set, sent.index);
        let record = Op::Put {
            key: Key::Request(q.handle),
            value: q.encode(key, slot.0, slot.1),
        };
        self.handles.insert(q.handle, (key, slot));
        self.tokens.insert(q.token, (key, slot));
        dev.requests.insert(slot, q);
        self.waits.released(key, slot);
        // No sync response leaves the server before the backlog is written.
        self.db.queue(vec![record]);
        Ok(())
    }

    /// Abandons a downlink request (Section 6.6). The server stops its distribution. The device
    /// can still execute it until it processed a request with a higher index.
    pub fn abandon(&mut self, now: Instant, handle: RequestHandle) -> Result<(), Error> {
        if !self.ready(Some(now)) {
            return Err(Error::Storage);
        }
        let (key, slot) = *self.handles.get(&handle.0).ok_or(Error::UnknownRequest)?;
        let dev = self.devices.get_mut(&key).ok_or(Error::UnknownRequest)?;
        let q = dev
            .requests
            .get_mut(&slot)
            .filter(|q| !q.abandoned)
            .ok_or(Error::UnknownRequest)?;
        q.abandoned = true;
        dev.contexts.abandon(slot.0, slot.1);
        let mut ops = vec![Op::Put {
            key: Key::Request(handle.0),
            value: q.encode(key, slot.0, slot.1),
        }];
        // The record stays, because a late response still raises A (Section 8.4).
        let mut old: Vec<Slot> = dev
            .requests
            .iter()
            .filter(|(_, q)| q.abandoned)
            .map(|(s, _)| *s)
            .collect();
        old.truncate(
            old.len()
                .saturating_sub(self.config.limits.abandoned_per_device),
        );
        for s in old {
            ops.extend(self.take_request(key, s).map(|q| Op::Delete {
                key: Key::Request(q.handle),
            }));
        }
        ops.extend(self.save_contexts(key));
        self.db.queue(ops);
        Ok(())
    }

    /// A response to a downlink request. The server finds the request by the token.
    fn downlink_response<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        msg: &Message<'_>,
        app: &mut A,
    ) {
        let token: Option<[u8; 8]> = msg.token.try_into().ok();
        let Some((key, slot)) = token.and_then(|t| self.tokens.get(&t)).copied() else {
            return;
        };
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        let (mut work, mut plain) = ([0u8; BUF], [0u8; BUF]);
        let Ok(response) = dev
            .contexts
            .verify_response(slot.0, slot.1, msg, &mut work, &mut plain)
        else {
            return;
        };
        let Some(q) = self.take_request(key, slot) else {
            return;
        };
        let handle = q.handle;

        let echo = response
            .body
            .option(coap::OPT_ECHO)
            .filter(|e| !e.is_empty() && e.len() <= ECHO_MAX);
        if let (coap::CODE_UNAUTHORIZED, Some(echo)) = (response.code, echo) {
            if !q.abandoned && !q.control && q.echoes < ECHO_REPEATS_MAX {
                if let Some(inner) = with_echo(&q.inner, echo) {
                    let again = Request {
                        inner,
                        echoes: q.echoes + 1,
                        copies: Vec::new(),
                        ..q.clone()
                    };
                    if self
                        .protect_request(key, again, DownlinkKind::Normal)
                        .is_ok()
                    {
                        return;
                    }
                }
            }
        }
        if q.control && response.code == coap::CODE_CHANGED {
            if let Ok(ctl) = CtlUp::decode(response.body.payload()) {
                // SPEC-GAP: Section 3.3 lists only the `ctl-up` of a request as evidence for the
                // EID window. The counter value of a response is not used.
                if let Some(dev) = self.devices.get_mut(&key) {
                    let p = &mut dev.profile;
                    (p.max_msg, p.home_version) = (ctl.max_msg, Some(ctl.home_version));
                    self.dirty.insert(key);
                }
            }
        }
        let mut ops = self.save_contexts(key);
        ops.push(Op::Delete {
            key: Key::Request(handle),
        });
        self.db.queue(ops);
        let result = DownlinkResult::Response {
            code: response.code,
            body: response.body,
        };
        app.downlink_done(now, RequestHandle(handle), result);
    }

    // --- Distribution ----------------------------------------------------------------------

    /// Handles all reported EIDs: evidence, reports to the application, and the pending
    /// downlinks of the devices that they resolve to (Section 6.6).
    fn sightings<A: Handler<S::Tx>>(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        request: &SyncRequest,
        reply: &mut Reply,
        app: &mut A,
    ) {
        // The EID of an uplink counts like a sighting. The gateway omits the sighting for it.
        let from_uplinks = request.uplinks.iter().map(|u| Sighting {
            eid: u.eid,
            age: u.age,
            rssi: None,
            location: None,
        });
        let mut seen = BTreeSet::new();
        let mut near: Vec<(DevKey, Vec<(Match, Sighting)>)> = Vec::new();
        let mut position: HashMap<DevKey, usize> = HashMap::new();
        let mut unclear = BTreeSet::new();
        for s in request.sightings.iter().cloned().chain(from_uplinks) {
            if !seen.insert(s.eid) {
                continue;
            }
            let found = self.eids.resolve(&s.eid);
            // The 6 bytes of Profile L can match two devices. Then the EID is no evidence.
            let one = found.iter().all(|m| m.device == found[0].device);
            for m in found {
                if one {
                    self.add_evidence(now, m.device, m.n);
                    app.sighting(now, &DeviceId(m.device.to_vec()), &s);
                } else {
                    unclear.insert(m.device);
                }
                let at = *position.entry(m.device).or_insert_with(|| {
                    near.push((m.device, Vec::new()));
                    near.len() - 1
                });
                near[at].1.push((m, s.clone()));
            }
        }
        if self.db.flush().is_err() {
            return;
        }
        let carry = request.carry_time_secs();
        for (key, list) in near {
            let carry = if unclear.contains(&key) { 0 } else { carry };
            self.deliver(now, prefix, key, &list, carry, reply);
        }
    }

    fn deliver(
        &mut self,
        now: Instant,
        prefix: SourcePrefix,
        key: DevKey,
        near: &[(Match, Sighting)],
        carry_s: u32,
        reply: &mut Reply,
    ) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        let mut tags: Vec<[u8; 8]> = Vec::new();
        for (_, s) in near {
            let t = s.eid.tag();
            if !tags.contains(&t) && tags.len() < c::TAGS_PER_DOWNLINK_MAX {
                tags.push(t);
            }
        }
        let mut ops = Vec::new();

        let late: Vec<(Slot, Late)> = dev.late.iter().map(|(s, l)| (*s, l.clone())).collect();
        for (slot, l) in late {
            let Some(p) = dev.contexts.processed(slot.0, slot.1) else {
                continue;
            };
            let Some(msg) = p
                .response
                .as_ref()
                .and_then(|(code, rest)| with_token(*code, &l.token, rest))
            else {
                continue;
            };
            let d = Downlink {
                tags: tags.clone(),
                msg,
                ttl: c::DOWNLINK_TTL_MAX_S,
                wake: true,
                response_to: Some(l.msg_id),
            };
            // A copy of the uplink in the same request already got the response.
            let given = reply
                .body
                .downlinks
                .iter()
                .any(|x| x.response_to == Some(l.msg_id));
            if given || reply.push(d) {
                ops.push(Op::Put {
                    key: uplink_key(key, slot),
                    value: encode_uplink(p, None),
                });
                dev.late.remove(&slot);
            }
        }

        // Tags of later EIDs for a gateway that delivers without Internet access.
        let default = if self.config.offline_delivery_default {
            c::CARRY_TIME_MAX_S
        } else {
            0
        };
        let allowed = dev.profile.offline_cover_s.unwrap_or(default);
        let mut later = tags.clone();
        let wanted = carry_s > 0 && allowed > 0 && dev.requests.values().any(|q| !q.abandoned);
        if let (true, Some((m, s))) = (wanted, near.iter().max_by_key(|(m, _)| m.n)) {
            // SPEC-GAP: no rule for an unknown age (null). It counts as 0, which gives fewer tags.
            let cover = s.age.unwrap_or(0).saturating_add(carry_s).min(allowed);
            let last =
                m.n.saturating_add(cover.div_ceil(c::EID_ROTATION.as_secs() as u32))
                    .saturating_add(2);
            if let Some((_, keys)) = dev.contexts.key_sets().find(|(id, _)| *id == m.set) {
                for n in m.n..=last {
                    if later.len() >= c::TAGS_PER_DOWNLINK_MAX {
                        break;
                    }
                    let eid = keys.eid(n);
                    let t = if s.eid.len() == 6 {
                        eid.truncated().tag()
                    } else {
                        eid.tag()
                    };
                    if !later.contains(&t) {
                        later.push(t);
                    }
                }
            }
        }
        for ((set, index), q) in dev.requests.iter_mut().filter(|(_, q)| !q.abandoned) {
            q.copies
                .retain(|(at, _)| !now.reached(*at + c::OFFLINE_COPIES_WINDOW));
            let from_here = q.copies.iter().filter(|(_, p)| *p == prefix).count();
            let with_later = later.len() > tags.len()
                && q.copies.len() < c::OFFLINE_COPIES_PER_MESSAGE as usize
                && from_here < c::OFFLINE_COPIES_PER_PREFIX as usize;
            let tags = if with_later { &later } else { &tags };
            let d = Downlink {
                tags: tags.clone(),
                msg: q.msg.clone(),
                ttl: q.ttl_s,
                wake: q.wake,
                response_to: None,
            };
            let given = reply.push(d);
            if given {
                self.waits.given(now, key, (*set, *index));
            }
            if given && with_later {
                q.copies.push((now, prefix));
                ops.push(Op::Put {
                    key: Key::Request(q.handle),
                    value: q.encode(key, *set, *index),
                });
            }
        }
        self.db.queue(ops);
    }

    // --- Time ------------------------------------------------------------------------------

    /// Runs the timers: retention of responses, sessions and PREV (Sections 5.4, 8.3, 8.5).
    pub fn tick<A: Handler<S::Tx>>(&mut self, now: Instant, app: &mut A) {
        // Only the store knows if these writes took effect.
        self.db.stale |= !self.uncertain.is_empty();
        if !self.ready(Some(now)) {
            return;
        }
        self.busy = true;
        self.run_timers(now, app);
        self.busy = false;
    }

    /// The state in memory can be half changed, for example after a panic in a function of this
    /// type. The next call loads it from the store again.
    pub fn distrust_memory(&mut self) {
        self.db.stale = true;
    }

    /// Reports the uplinks whose write took effect although the store reported an error.
    fn report_committed<A: Handler<S::Tx>>(&mut self, now: Instant, app: &mut A) {
        for h in std::mem::take(&mut self.committed) {
            app.uplink_done(now, h);
        }
    }

    fn run_timers<A: Handler<S::Tx>>(&mut self, now: Instant, app: &mut A) {
        self.report_committed(now, app);
        let mut ops = Vec::new();
        for k in self.sessions.expired(now) {
            let device = self.sessions.remove(&k).and_then(|s| s.device());
            if let Some(dev) = device.and_then(|d| self.devices.get_mut(&d)) {
                dev.sessions.remove(&k);
            }
            ops.push(Op::Delete {
                key: Key::Session(k),
            });
        }
        while let Some((_, hash)) = self
            .retained_expiry
            .first()
            .copied()
            .filter(|(at, _)| now.reached(*at))
        {
            self.retained_expiry.pop_first();
            self.retained.remove(&hash);
            ops.push(Op::Delete {
                key: Key::Retained(hash),
            });
        }
        self.db.queue(ops);
        let due: Vec<DevKey> = self
            .timers
            .iter()
            .take_while(|(at, _)| now.reached(*at))
            .map(|(_, k)| *k)
            .collect();
        for key in due {
            self.expire(now, key);
        }
        self.report_lost(now, app);
    }

    fn expire(&mut self, now: Instant, key: DevKey) {
        let Some(dev) = self.devices.get_mut(&key) else {
            return;
        };
        let prev = dev.contexts.set(Role::Prev).map(|(id, _)| id);
        let mut kept = dev.retained(key, |s| Some(s) == prev);
        dev.contexts.expire(now);
        if prev.is_some_and(|p| dev.has_set(p)) {
            kept.clear();
        }
        kept.retain(|(_, r)| !now.reached(r.until));
        let mut ops: Vec<Op> = retained_ops(&kept).collect();
        let contexts = &dev.contexts;
        dev.processed.retain(|slot| {
            let live = contexts.processed(slot.0, slot.1).is_some();
            if !live {
                dev.tickets.remove(slot);
                dev.late.remove(slot);
                ops.push(Op::Delete {
                    key: uplink_key(key, *slot),
                });
            }
            live
        });
        self.keep_retained(kept);
        ops.extend(self.save_contexts(key));
        self.db.queue(ops);
        self.reindex(now, key);
    }

    fn report_lost<A: Handler<S::Tx>>(&mut self, now: Instant, app: &mut A) {
        for h in std::mem::take(&mut self.lost) {
            app.downlink_done(now, h, DownlinkResult::ContextDeleted);
        }
    }

    /// The next time at which the machine needs [`Server::tick`].
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.retry_at.is_some() {
            return self.retry_at;
        }
        if !self.lost.is_empty() {
            return Some(Instant::ZERO);
        }
        let retained = self.retained_expiry.first().map(|(at, _)| *at);
        let device = self.timers.first().map(|(at, _)| *at);
        let next = earliest(earliest(retained, device), self.sessions.next_deadline());
        earliest(next, self.waits.next_deadline())
    }
}

fn to_key(device: &DeviceId) -> Result<DevKey, Error> {
    device
        .0
        .as_slice()
        .try_into()
        .map_err(|_| Error::UnknownDevice)
}

fn check_identity(i: &Identity) -> Result<(), Error> {
    let info = cred::parse(&i.cred_r).map_err(|_| Error::Credential)?;
    // `kid_R` has 1 byte (Section 8.1).
    if info.kid.len() != 1 || info.public_x != i.static_key.public_x {
        return Err(Error::Credential);
    }
    Ok(())
}

/// The control resource (Section 5.6). Returns the response and the content of a valid request.
fn control(profile: &Profile, code: u8, body: &Body<'_>) -> (AppResponse, Option<CtlUp>) {
    let fail = |code| {
        (
            AppResponse {
                code,
                body: Vec::new(),
            },
            None,
        )
    };
    if !body.path_is(&c::CTL_URI_PATH) {
        // Only the combined request can come here with another path.
        return fail(coap::CODE_NOT_FOUND);
    }
    if code != coap::CODE_POST {
        return fail(coap::CODE_METHOD_NOT_ALLOWED);
    }
    if unknown_critical(body) {
        return fail(coap::CODE_BAD_OPTION);
    }
    if body.option_uint(coap::OPT_CONTENT_FORMAT) != Some(coap::CF_CBOR as u32) {
        return fail(coap::CODE_UNSUPPORTED_FORMAT);
    }
    let Ok(ctl) = CtlUp::decode(body.payload()) else {
        return fail(coap::CODE_BAD_REQUEST);
    };
    let home = profile
        .home
        .clone()
        .filter(|h| h.version > ctl.home_version);
    // The limit of this `ctl-up` is the newest one.
    let limit = message_limit(ctl.max_msg);
    let encode = |home: Option<HomeRecord>| {
        let (mut b, mut out) = ([0u8; BUF], vec![0u8; BUF]);
        let n = CtlDown {
            rekey: false,
            home,
            claim_code: None,
        }
        .encode(&mut b)
        .ok()?;
        let n = BodyBuilder::new(&mut out)
            .option_uint(coap::OPT_CONTENT_FORMAT, coap::CF_CBOR as u32)
            .payload(&b[..n])
            .ok()?;
        out.truncate(n);
        let fits = Body::parse(&out).is_ok_and(|b| protected_len(8, OPTION_RESPONSE, &b) <= limit);
        fits.then_some(out)
    };
    // A home record that does not fit is left out. `send_control` reports the error.
    let body = encode(home).or_else(|| encode(None)).unwrap_or_default();
    (
        AppResponse {
            code: coap::CODE_CHANGED,
            body,
        },
        Some(ctl),
    )
}

/// Calls `f` with the response, or with an empty 5.00 if the response is malformed, does not fit
/// the limit of the device, or `f` refuses it.
fn respond_with(
    response: &AppResponse,
    limit: usize,
    token: usize,
    mut f: impl FnMut(u8, &Body<'_>) -> Option<usize>,
) -> Option<usize> {
    let body = Body::parse(&response.body).ok();
    let body = body.filter(|b| {
        coap::is_response(response.code) && protected_len(token, OPTION_RESPONSE, b) <= limit
    });
    body.and_then(|b| f(response.code, &b)).or_else(|| {
        log::warn!("a response cannot be sent and is replaced by 5.00");
        f(coap::CODE_INTERNAL_ERROR, &Body::EMPTY)
    })
}

fn protect_response(
    ticket: &mut ResponseTicket,
    response: &AppResponse,
    limit: usize,
    token: usize,
    out: &mut [u8],
) -> Option<usize> {
    respond_with(response, limit, token, |code, body| {
        ticket.respond(code, body, out).ok()
    })
}
