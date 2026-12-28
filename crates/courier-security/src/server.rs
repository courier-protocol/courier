//! Context sets of one device in the server (Sections 5.3, 5.4, 8.3 to 8.5). Feature `alloc`.
//!
//! [`ServerContexts`] holds NEXT, CUR and PREV with their windows, the downlink indexes and the
//! response cache. It does no I/O. Every function that needs a durable write takes a `persist`
//! closure and calls it with a [`Commit`] before the change takes effect. The server writes all
//! parts of one `Commit` in one transaction. If the closure fails, nothing changed.
//!
//! **Several instances.** Section 5.4 demands one atomic test and record per context. An
//! instance that shares a database compares [`Commit::previous`] with the stored state inside
//! the transaction and fails the closure if they differ.
//!
//! `now` is a time that continues after a restart of the server, for example Unix time.

use crate::edhoc::{Handshake, CONN_ID_MAX};
use crate::index::{DownlinkIndexes, DownlinkKind, IndexError, IndexState, UplinkWindow};
use crate::keys::{ContextSet, Direction, SetId};
use crate::oscore::{
    check_plaintext, finish_plain, protect_space, OscoreContext, OscoreError, Plain,
    OUTER_REQUEST_CODE,
};
use crate::ticket::{seal, ResponseTicket, TicketError};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use courier_core::coap::{self, Body, CoapError, Message};
use courier_core::consts::{
    DOWNLINK_REQUESTS_OPEN_MAX, KID_LEN, PREV_RETENTION, RESPONSE_CACHE_RETENTION,
};
use courier_core::time::{earliest, Instant};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerError<E> {
    /// The `persist` closure failed. Nothing changed.
    Storage(E),
    /// The session of the handshake is not newer than NEXT or CUR (Section 8.3). The server
    /// deletes the session and sends no response.
    StaleSession,
    /// No CUR exists. The server protects downlinks only after a verified uplink with an index.
    NoContext,
    /// 4 downlink requests of the binding are open (Section 5.3), or the index rules of
    /// Section 8.4 allow no index.
    Window,
    Exhausted,
    /// The set was deleted, or never assigned this index.
    UnknownRequest,
    Format,
    Oscore(OscoreError),
    Ticket(TicketError),
}

impl<E> From<IndexError<E>> for ServerError<E> {
    fn from(e: IndexError<E>) -> Self {
        match e {
            IndexError::Window => ServerError::Window,
            IndexError::Exhausted => ServerError::Exhausted,
            IndexError::Storage(e) => ServerError::Storage(e),
        }
    }
}

impl<E> From<OscoreError> for ServerError<E> {
    fn from(e: OscoreError) -> Self {
        ServerError::Oscore(e)
    }
}

/// Role of a context set (Section 8.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Next = 0,
    Cur = 1,
    Prev = 2,
}

/// Why an uplink request got no response (Section 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discard {
    Format,
    /// The `kid` belongs to no index of this device. Another device can have the same `kid`.
    UnknownKid,
    Verify,
    OtherContent,
}

/// Result of [`ServerContexts::receive_request`].
#[derive(Debug)]
pub enum Received<'p> {
    /// A verified request, recorded as processed. The server processes it once and calls
    /// [`ServerContexts::respond`] once. `activated` is true if the request was the first
    /// indexed uplink of NEXT, which is now CUR.
    Process {
        ticket: ResponseTicket,
        request: Plain<'p>,
        activated: bool,
    },
    /// A copy. `len` bytes of the stored response with the token of the copy are in `out`.
    Answer {
        len: usize,
    },
    /// A copy of a request whose response does not exist yet (status 2 in Section 6.4), or was
    /// lost in a restart.
    Pending,
    Discard(Discard),
}

/// A processed uplink request with its response, for the store of the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessedUplink {
    pub set: SetId,
    pub index: u32,
    pub req_hash: [u8; 32],
    pub processed_at: Instant,
    /// Outer code, and outer options and payload without the token.
    pub response: Option<(u8, Vec<u8>)>,
}

/// One durable write. The parts belong together.
#[derive(Debug)]
pub struct Commit<'a> {
    /// The complete new state without the processed uplinks. Contains keys.
    pub state: &'a [u8],
    /// The state that this commit replaces.
    pub previous: &'a [u8],
    /// The uplink that this commit records as processed.
    pub uplink: Option<&'a ProcessedUplink>,
}

/// A protected downlink request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectedDownlink {
    pub set: SetId,
    pub index: u32,
    pub len: usize,
}

/// The state before one processed request, for [`ServerContexts::undo`]. Contains keys, which
/// are erased on drop.
#[derive(Debug)]
pub struct Undo {
    state: State,
    slot: (SetId, u32),
    /// Processed uplinks of a PREV that the request ended.
    ended: Vec<ProcessedUplink>,
}

impl Undo {
    /// Set and index of the request.
    pub fn slot(&self) -> (SetId, u32) {
        self.slot
    }
}

#[derive(Clone, Debug)]
struct ServerSet {
    id: SetId,
    keys: ContextSet,
    /// Creation time of the handshake session, for the order rule of Section 8.3.
    session_created: Instant,
    up: UplinkWindow,
    down: DownlinkIndexes,
}

const SET_LEN: usize = 4 + ContextSet::LEN + 8 + UplinkWindow::LEN + DownlinkIndexes::LEN;
const STATE_FORMAT: u8 = 1;
/// Length of the stored state without processed uplinks.
pub const STATE_LEN: usize = 1 + 4 + 8 + 3 * (1 + SET_LEN);

#[derive(Clone, Debug, Default)]
struct State {
    /// NEXT, CUR, PREV.
    sets: [Option<ServerSet>; 3],
    counter: u32,
    prev_since: Instant,
}

/// Key bytes that are erased after use.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl State {
    fn to_bytes(&self) -> Secret {
        // The capacity is exact, so the vector does not move and leaves no copy of the keys.
        let mut b = Vec::with_capacity(STATE_LEN);
        b.push(STATE_FORMAT);
        b.extend_from_slice(&self.counter.to_le_bytes());
        b.extend_from_slice(&self.prev_since.as_millis().to_le_bytes());
        for s in &self.sets {
            match s {
                None => b.extend_from_slice(&[0u8; 1 + SET_LEN]),
                Some(s) => {
                    b.push(1);
                    b.extend_from_slice(&s.id.0.to_le_bytes());
                    let mut k = s.keys.to_bytes();
                    b.extend_from_slice(&k);
                    k.zeroize();
                    b.extend_from_slice(&s.session_created.as_millis().to_le_bytes());
                    b.extend_from_slice(&s.up.to_bytes());
                    b.extend_from_slice(&s.down.to_bytes());
                }
            }
        }
        Secret(b)
    }

    fn from_bytes(b: &[u8]) -> Option<State> {
        if b.len() != STATE_LEN || b[0] != STATE_FORMAT {
            return None;
        }
        let mut r = Reader(&b[1..]);
        let counter = u32::from_le_bytes(r.take()?);
        let prev_since = Instant::from_millis(u64::from_le_bytes(r.take()?));
        let mut sets = [None, None, None];
        for s in &mut sets {
            let [present] = r.take::<1>()?;
            let id = SetId(u32::from_le_bytes(r.take()?));
            let mut k = r.take::<{ ContextSet::LEN }>()?;
            let keys = ContextSet::from_bytes(&k);
            k.zeroize();
            let session_created = Instant::from_millis(u64::from_le_bytes(r.take()?));
            let (up, down) = (r.take()?, r.take()?);
            match present {
                0 => {}
                1 if id.0 < counter => {
                    *s = Some(ServerSet {
                        id,
                        keys,
                        session_created,
                        up: UplinkWindow::from_bytes(&up)?,
                        down: DownlinkIndexes::from_bytes(&down)?,
                    })
                }
                _ => return None,
            }
        }
        Some(State {
            sets,
            counter,
            prev_since,
        })
    }

    fn by_id(&self, id: SetId) -> Option<usize> {
        self.sets
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.id == id))
    }

    fn has(&self, id: SetId) -> bool {
        self.by_id(id).is_some()
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, tail) = self.0.split_at_checked(N)?;
        self.0 = tail;
        head.try_into().ok()
    }
}

/// Context sets of one device.
#[derive(Clone, Debug, Default)]
pub struct ServerContexts {
    state: State,
    /// Processed uplinks per set and index. An entry lives for 96 h also when its index left the
    /// window (Section 5.4).
    processed: BTreeMap<(SetId, u32), ProcessedUplink>,
}

impl ServerContexts {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stored state without the processed uplinks: the initial value of [`Commit::previous`].
    /// Contains keys.
    pub fn to_bytes(&self) -> Vec<u8> {
        core::mem::take(&mut self.state.to_bytes().0)
    }

    /// Restores the state and the processed uplinks. `None` if the state is malformed; the
    /// server then deletes the contexts, and the device recovers (Section 8.4).
    ///
    /// The source MUST be the newest commit. A backup is not: a server that is restored from a
    /// backup deletes its contexts.
    pub fn restore(
        state: &[u8],
        processed: impl IntoIterator<Item = ProcessedUplink>,
    ) -> Option<Self> {
        let state = State::from_bytes(state)?;
        let processed = processed
            .into_iter()
            .filter(|p| state.has(p.set))
            .map(|p| ((p.set, p.index), p))
            .collect();
        Some(ServerContexts { state, processed })
    }

    fn commit<E>(
        &mut self,
        new: State,
        uplink: Option<ProcessedUplink>,
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
    ) -> Result<(), ServerError<E>> {
        self.replace(new, uplink, persist).map(|_| ())
    }

    /// Returns the replaced state and the processed uplinks of sets that ended.
    fn replace<E>(
        &mut self,
        new: State,
        uplink: Option<ProcessedUplink>,
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
    ) -> Result<(State, Vec<ProcessedUplink>), ServerError<E>> {
        let (state, previous) = (new.to_bytes(), self.state.to_bytes());
        persist(&Commit {
            state: &state.0,
            previous: &previous.0,
            uplink: uplink.as_ref(),
        })
        .map_err(ServerError::Storage)?;
        let old = core::mem::replace(&mut self.state, new);
        if let Some(u) = uplink {
            self.processed.insert((u.set, u.index), u);
        }
        let mut ended = Vec::new();
        for id in old.sets.iter().flatten().map(|s| s.id) {
            if !self.state.has(id) {
                let slots = (id, 0)..=(id, u32::MAX);
                let list: Vec<_> = self.processed.range(slots).map(|(k, _)| *k).collect();
                ended.extend(list.iter().filter_map(|k| self.processed.remove(k)));
            }
        }
        Ok((old, ended))
    }

    /// Takes a processed request back: the memory is then as before
    /// [`Self::receive_request_undoable`]. For a server whose durable write failed after it
    /// protected the response.
    ///
    /// The caller MUST NOT have sent the response, and MUST NOT send it later: the next copy of
    /// the request gets a new response under the same key and nonce (Section 5.4). No other
    /// function of this value may run between the request and this call.
    pub fn undo(&mut self, u: Undo) {
        self.processed.remove(&u.slot);
        self.processed
            .extend(u.ended.into_iter().map(|p| ((p.set, p.index), p)));
        self.state = u.state;
    }

    /// The set with a role.
    pub fn set(&self, role: Role) -> Option<(SetId, &ContextSet)> {
        self.state.sets[role as usize]
            .as_ref()
            .map(|s| (s.id, &s.keys))
    }

    /// Keys of all sets. The server resolves EIDs under each of them (Section 8.5).
    pub fn key_sets(&self) -> impl Iterator<Item = (SetId, &ContextSet)> {
        self.state.sets.iter().flatten().map(|s| (s.id, &s.keys))
    }

    /// Set and index of all requests that [`Self::receive_request`] can answer or process. The
    /// server builds its search index over all devices from the `kid` values of them
    /// ([`Self::uplink_kid`]). The list changes with every commit, the `kid` of an index does
    /// not.
    ///
    /// The list also has the indexes of the window that are processed and have no stored
    /// response any more. [`Self::receive_request`] discards a request under such an index
    /// (Section 5.4, step 2). The server must find the device for it: a request whose `kid` it
    /// does not find can get the unprotected 4.01 of Section 8.5.
    pub fn accepted_uplinks(&self) -> impl Iterator<Item = (SetId, u32)> + '_ {
        self.state.sets.iter().flatten().flat_map(move |s| {
            let cached = self
                .processed
                .range((s.id, 0)..=(s.id, u32::MAX))
                .map(|((_, i), _)| *i);
            let spent =
                s.up.processed()
                    .filter(move |i| !self.processed.contains_key(&(s.id, *i)));
            cached
                .chain(s.up.accepted())
                .chain(spent)
                .map(|i| (s.id, i))
        })
    }

    /// The `kid` of an uplink index. `None` if the set does not exist.
    pub fn uplink_kid(&self, set: SetId, index: u32) -> Option<[u8; KID_LEN]> {
        let (_, keys) = self.key_sets().find(|(id, _)| *id == set)?;
        Some(keys.kid(Direction::Uplink, index))
    }

    // --- Handshake -------------------------------------------------------------------------

    /// Stores the set of a verified combined request as NEXT, under the order rule of
    /// Section 8.3. `session_created` is the creation time of the handshake session.
    ///
    /// The server records the combined request as processed in the same transaction as the
    /// [`Commit`].
    pub fn install_next<E>(
        &mut self,
        handshake: &Handshake,
        session_created: Instant,
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
    ) -> Result<SetId, ServerError<E>> {
        let newer = |s: &Option<ServerSet>| {
            s.as_ref()
                .is_none_or(|s| session_created > s.session_created)
        };
        let [next, cur, _] = &self.state.sets;
        if !newer(next) || !newer(cur) {
            return Err(ServerError::StaleSession);
        }
        let mut new = self.state.clone();
        let id = SetId(new.counter);
        if new.sets.iter().skip(1).all(Option::is_none) {
            // The device came back with a new handshake. An earlier release has no effect on it.
            new.prev_since = Instant::ZERO;
        }
        new.counter = new.counter.checked_add(1).ok_or(ServerError::Exhausted)?;
        new.sets[Role::Next as usize] = Some(ServerSet {
            id,
            keys: handshake.keys.clone(),
            session_created,
            up: UplinkWindow::new(),
            down: DownlinkIndexes::new(),
        });
        self.commit(new, None, persist)?;
        Ok(id)
    }

    // --- Uplink requests -------------------------------------------------------------------

    /// Handles a protected uplink request in the order of Section 5.4. `work` and `plain` need
    /// the length of the message plus 16 bytes, `out` the length of the stored response.
    ///
    /// The first verified request under NEXT makes NEXT the new CUR, in the same commit.
    pub fn receive_request<'p, E>(
        &mut self,
        now: Instant,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
        out: &mut [u8],
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
    ) -> Result<Received<'p>, ServerError<E>> {
        self.receive_request_undoable(now, msg, work, plain, out, persist, &mut None)
    }

    /// As [`Self::receive_request`], for a server that writes the record of the request together
    /// with the response. `undo` gets a value if the function recorded the request, also if it
    /// then returns an error because the content is malformed.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_request_undoable<'p, E>(
        &mut self,
        now: Instant,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
        out: &mut [u8],
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
        undo: &mut Option<Undo>,
    ) -> Result<Received<'p>, ServerError<E>> {
        let (Some(option), Some(req_hash)) = (msg.oscore_option(), msg.req_hash()) else {
            return Ok(Received::Discard(Discard::Format));
        };
        let kid = match option {
            [0x09, 0x00, kid @ ..] if kid.len() == KID_LEN => kid,
            _ => return Ok(Received::Discard(Discard::Format)),
        };
        let mut reason = Discard::UnknownKid;
        let mut verified = None;
        'search: for (role, set) in self.state.sets.iter().enumerate() {
            let Some(set) = set else { continue };
            for ((_, index), p) in self.processed.range((set.id, 0)..=(set.id, u32::MAX)) {
                if set.keys.kid(Direction::Uplink, *index) != kid {
                    continue;
                }
                if p.req_hash != req_hash {
                    reason = Discard::OtherContent;
                    continue;
                }
                let Some((code, rest)) = &p.response else {
                    return Ok(Received::Pending);
                };
                let len = coap::assemble(out, *code, msg.token, rest)
                    .map_err(|_| ServerError::Oscore(OscoreError::Space))?;
                return Ok(Received::Answer { len });
            }
            for index in set
                .up
                .accepted()
                .filter(|i| set.keys.kid(Direction::Uplink, *i) == kid)
            {
                let ctx = OscoreContext::derived(&set.keys, Direction::Uplink, index);
                match ctx.open_request(option, msg.body.payload(), work, plain) {
                    Ok(copied) => {
                        verified = Some((role, set.id, index, ctx, copied));
                        break 'search;
                    }
                    Err(OscoreError::Space) => return Err(ServerError::Oscore(OscoreError::Space)),
                    Err(_) => reason = Discard::Verify,
                }
            }
        }
        let Some((role, id, index, ctx, copied)) = verified else {
            return Ok(Received::Discard(reason));
        };

        let ticket = ResponseTicket::new(ctx, msg.token, req_hash, Some((id, index)))
            .map_err(|_: CoapError| ServerError::Format)?;
        let mut new = self.state.clone();
        let recorded = new.sets[role]
            .as_mut()
            .is_some_and(|s| s.up.state(index) == IndexState::New && s.up.record(index));
        if !recorded {
            return Err(ServerError::UnknownRequest);
        }
        let activated = role == Role::Next as usize;
        if activated {
            // An older PREV is deleted (Section 8.5).
            let [next, cur, _] = core::mem::take(&mut new.sets);
            new.sets = [None, next, cur];
            new.prev_since = now;
        }
        let uplink = ProcessedUplink {
            set: id,
            index,
            req_hash,
            processed_at: now,
            response: None,
        };
        let (state, ended) = self.replace(new, Some(uplink), persist)?;
        *undo = Some(Undo {
            state,
            slot: (id, index),
            ended,
        });
        Ok(Received::Process {
            ticket,
            request: finish_plain(copied, plain)?,
            activated,
        })
    }

    /// Protects the one response to a request from [`Received::Process`], stores it for copies
    /// and writes the message to `out`. The server writes [`Self::processed`] of this request to
    /// its store before it sends the message.
    pub fn respond(
        &mut self,
        ticket: &mut ResponseTicket,
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
    ) -> Result<usize, TicketError> {
        let len = ticket.respond(code, inner, out)?;
        let entry = ticket.origin.and_then(|key| self.processed.get_mut(&key));
        if let (Some(p), Ok((code, _, rest))) = (entry, coap::split(&out[..len])) {
            p.response = Some((code, rest.to_vec()));
        }
        Ok(len)
    }

    /// A processed uplink with its stored response.
    pub fn processed(&self, set: SetId, index: u32) -> Option<&ProcessedUplink> {
        self.processed.get(&(set, index))
    }

    // --- Downlink requests -----------------------------------------------------------------

    /// Assigns an index and protects a downlink request under CUR. The server releases the bytes
    /// only after the function returned `Ok`.
    pub fn protect_request<E>(
        &mut self,
        kind: DownlinkKind,
        token: &[u8],
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
        persist: impl FnOnce(&Commit<'_>) -> Result<(), E>,
    ) -> Result<ProtectedDownlink, ServerError<E>> {
        check_plaintext(inner)?;
        if token.len() > crate::ticket::TOKEN_MAX {
            return Err(ServerError::Format);
        }
        if out.len() < 2 + token.len() + protect_space(inner) {
            return Err(ServerError::Oscore(OscoreError::Space));
        }
        // The limit of 4 counts the requests of the binding, also those under PREV.
        if self.open_requests().count() >= DOWNLINK_REQUESTS_OPEN_MAX as usize {
            return Err(ServerError::Window);
        }
        let mut new = self.state.clone();
        let cur = new.sets[Role::Cur as usize]
            .as_mut()
            .ok_or(ServerError::NoContext)?;
        let id = cur.id;
        let index = cur
            .down
            .assign(kind, |_| Ok::<(), core::convert::Infallible>(()))
            .map_err(|e| match e {
                IndexError::Exhausted => ServerError::Exhausted,
                _ => ServerError::Window,
            })?;
        let ctx = OscoreContext::derived(&cur.keys, Direction::Downlink, index);
        self.commit(new, None, persist)?;
        let len = seal(out, OUTER_REQUEST_CODE, token, |rest| {
            ctx.protect_request(code, inner, rest)
        })?;
        Ok(ProtectedDownlink {
            set: id,
            index,
            len,
        })
    }

    /// Verifies the response to a downlink request. The server finds the request by its token.
    /// Success completes the request (Section 5.3), also if it was abandoned. A response 4.09
    /// means that the device did not execute the request (Section 5.5).
    ///
    /// The server SHOULD store [`Self::to_bytes`] afterwards. An older state only keeps the
    /// request open.
    pub fn verify_response<'p>(
        &mut self,
        set: SetId,
        index: u32,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
    ) -> Result<Plain<'p>, ServerError<core::convert::Infallible>> {
        let set = self
            .set_mut(set)
            .filter(|s| s.down.is_assigned(index))
            .ok_or(ServerError::UnknownRequest)?;
        let option = msg.oscore_option().ok_or(ServerError::Format)?;
        let ctx = OscoreContext::derived(&set.keys, Direction::Downlink, index);
        let response = ctx.unprotect_response(option, msg.body.payload(), work, plain)?;
        set.down.complete(index);
        Ok(response)
    }

    /// Abandons a downlink request (Section 6.6). Returns `true` if it was open.
    pub fn abandon(&mut self, set: SetId, index: u32) -> bool {
        self.set_mut(set).is_some_and(|s| s.down.abandon(index))
    }

    /// Downlink requests that are neither complete nor abandoned.
    pub fn open_requests(&self) -> impl Iterator<Item = (SetId, u32)> + '_ {
        self.state
            .sets
            .iter()
            .flatten()
            .flat_map(|s| s.down.open().iter().map(|i| (s.id, *i)))
    }

    fn set_mut(&mut self, id: SetId) -> Option<&mut ServerSet> {
        let i = self.state.by_id(id)?;
        self.state.sets[i].as_mut()
    }

    // --- Time ------------------------------------------------------------------------------

    /// Deletes CUR and PREV with their processed uplinks, and keeps NEXT and the counter of the sets.
    /// For a device that releases its binding while NEXT exists (Section 8.6). [`Self::expire`]
    /// deletes NEXT 96 h after `now` if the device does not use it until then.
    ///
    /// The server stores [`Self::to_bytes`] afterwards. The open downlink requests of the deleted
    /// sets end.
    pub fn keep_only_next(&mut self, now: Instant) {
        self.state.sets[Role::Cur as usize] = None;
        self.state.sets[Role::Prev as usize] = None;
        self.state.prev_since = now;
        let state = &self.state;
        self.processed.retain(|(set, _), _| state.has(*set));
    }

    /// The time at which a NEXT ends that stayed alone after [`Self::keep_only_next`]. The NEXT of
    /// the first handshake of a device has no such time: there `prev_since` is zero.
    fn lone_next_ends(&self) -> Option<Instant> {
        let [next, cur, prev] = &self.state.sets;
        let alone = next.is_some() && cur.is_none() && prev.is_none();
        (alone && self.state.prev_since != Instant::ZERO)
            .then_some(self.state.prev_since + PREV_RETENTION)
    }

    /// Deletes PREV 96 h after the change and stored responses 96 h after their request. Returns
    /// `true` if something changed. The server then stores [`Self::to_bytes`] and deletes the
    /// processed uplinks that [`Self::processed`] no longer returns.
    ///
    /// Open downlink requests under a deleted PREV end. The caller compares
    /// [`Self::open_requests`] before and after.
    pub fn expire(&mut self, now: Instant) -> bool {
        let before = self.processed.len();
        let drop_next = self.lone_next_ends().is_some_and(|t| now.reached(t));
        if drop_next {
            self.state.sets[Role::Next as usize] = None;
            self.state.prev_since = Instant::ZERO;
        }
        let prev = &mut self.state.sets[Role::Prev as usize];
        let drop_prev = prev.is_some() && now.reached(self.state.prev_since + PREV_RETENTION);
        if drop_prev {
            *prev = None;
        }
        let state = &self.state;
        self.processed.retain(|(set, _), p| {
            state.has(*set) && !now.reached(p.processed_at + RESPONSE_CACHE_RETENTION)
        });
        drop_next || drop_prev || self.processed.len() != before
    }

    /// The next time at which [`Self::expire`] has work.
    pub fn next_deadline(&self) -> Option<Instant> {
        let prev = self.state.sets[Role::Prev as usize]
            .as_ref()
            .map(|_| self.state.prev_since + PREV_RETENTION);
        let cached = self
            .processed
            .values()
            .map(|p| p.processed_at + RESPONSE_CACHE_RETENTION)
            .min();
        earliest(earliest(prev, self.lone_next_ends()), cached)
    }
}

const _: () = assert!(CONN_ID_MAX >= courier_core::consts::C_R_LEN);
