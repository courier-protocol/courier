//! Context sets of one binding in the device (Sections 5.3 to 5.5, 8.4, 8.5).
//!
//! [`DeviceContexts`] holds CUR, NEXT and PREV with their indexes and the response cache for
//! downlink requests. It writes to a [`Storage`]. Every function first writes and then uses, so
//! a power loss at any moment leaves a state from which [`DeviceContexts::load`] continues:
//!
//! - No uplink index protects two different messages.
//! - No downlink request is executed twice, and no context protects two responses.
//! - A key update is either complete or did not happen. It takes effect with one record.
//!
//! If a function returns [`DeviceError::Storage`], the write can have happened or not, and the
//! caller cannot know which. The state in RAM is then the state before the call. Continuing is
//! safe for the indexes, because nothing left the function.
//!
//! **Time.** `now` is a time of operation that continues after a reboot and never goes back,
//! for example [`crate::index::EidCounter::operation_time`]. A clock that starts at 0 after a
//! reboot is wrong here, because the retention times of 96 h and 30 days are stored.
//!
//! SPEC-GAP: Sections 5.4 and 8.5 give retention times but no clock that survives a reboot. Time
//! of operation does not count the time without power, and the EID counter jumps ahead by up to
//! 4 h per reboot. A retention time can therefore be longer or shorter than 96 h.

use crate::edhoc::{Handshake, CONN_ID_MAX};
use crate::index::{DownlinkWindow, IndexError, IndexState, UplinkClass, UplinkIndexes};
use crate::keys::{ContextSet, Direction, SetId};
use crate::oscore::{
    check_plaintext, finish_plain, protect_space, OscoreContext, OscoreError, Plain,
    OUTER_REQUEST_CODE,
};
use crate::ticket::{seal, ResponseTicket, TicketError};
use courier_core::coap::{self, Body, CoapError, Message, CODE_CONFLICT};
use courier_core::consts::{
    DEVICE_RESPONSE_CACHE_SLOTS, KEY_UPDATE_INTERVAL, KID_LEN, PREV_RETENTION,
    RESPONSE_CACHE_RETENTION,
};
use courier_core::io::{Area, Storage, StorageKey};
use courier_core::time::{earliest, Instant};
use zeroize::Zeroize;

/// Record identifiers that one binding uses in [`Area::Context`] and in [`Area::ResponseCache`],
/// from its `base` on.
pub const STORAGE_IDS: u32 = 16;

const SLOTS: usize = 3;
const NO_SLOT: u8 = 0xff;
const RECORD_FORMAT: u8 = 1;
const ROLES_LEN: usize = 1 + 3 * 5 + 4 + 8 + 8;
const KEYS_LEN: usize = 4 + ContextSet::LEN + 2 * (1 + CONN_ID_MAX);
const DOWN_LEN: usize = DownlinkWindow::LEN + DEVICE_RESPONSE_CACHE_SLOTS * CacheEntry::LEN;
/// Bytes of a stored response in front of its options and payload: `req-hash` and code.
const BODY_HEAD: usize = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceError<E> {
    /// The storage failed. Nothing was sent, executed or activated.
    Storage(E),
    /// A stored record is missing or malformed. The device cannot guarantee the index rules. It
    /// deletes the contexts with [`DeviceContexts::delete`] and recovers (Section 8.4).
    Corrupt,
    /// No context set has the role that the function needs.
    NoContext,
    /// The set was deleted, or never sent this index.
    UnknownRequest,
    /// No uplink index is free (Section 8.4). The uplink waits unprotected.
    Window,
    /// The indexes of the set are used up. The binding needs a key update.
    Exhausted,
    /// The message is no OSCORE response, or its token is malformed.
    Format,
    Oscore(OscoreError),
    Ticket(TicketError),
}

impl<E> From<IndexError<E>> for DeviceError<E> {
    fn from(e: IndexError<E>) -> Self {
        match e {
            IndexError::Window => DeviceError::Window,
            IndexError::Exhausted => DeviceError::Exhausted,
            IndexError::Storage(e) => DeviceError::Storage(e),
        }
    }
}

impl<E> From<OscoreError> for DeviceError<E> {
    fn from(e: OscoreError) -> Self {
        DeviceError::Oscore(e)
    }
}

/// Why a downlink request got no response (Section 5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discard {
    /// No OSCORE option in the form of Section 8.4.
    Format,
    /// The `kid` belongs to no index that the device accepts.
    UnknownKid,
    /// The verification failed. The context stays unused.
    Verify,
    /// The request was processed, and the copy has another content.
    OtherContent,
    /// The request was processed, and no response is stored.
    NoResponse,
}

/// Result of [`DeviceContexts::receive_request`].
#[derive(Debug)]
pub enum Received<'p> {
    /// A verified request that the device executes. It is recorded as processed. The caller
    /// executes it and calls [`DeviceContexts::respond`] once.
    Execute {
        ticket: ResponseTicket,
        request: Plain<'p>,
    },
    /// `len` bytes of the response are in `out`. The device executes nothing. `conflict` marks
    /// the first answer 4.09 to a request out of order (Section 5.5); otherwise the bytes are
    /// the stored response to a copy.
    Answer {
        len: usize,
        conflict: bool,
    },
    Discard(Discard),
}

/// Result of [`DeviceContexts::respond`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Responded {
    /// Length of the message in `out`. The caller sends it.
    pub len: usize,
    /// False if the storage failed. Later copies of the request then get no response.
    pub stored: bool,
}

/// A protected uplink request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectedUplink {
    /// Set and index. The caller stores both with the bytes of the uplink.
    pub set: SetId,
    pub index: u32,
    pub len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CacheEntry {
    index: u32,
    req_hash: [u8; 32],
    expires: Instant,
}

impl CacheEntry {
    const LEN: usize = 1 + 4 + 32 + 8;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct DownState {
    window: DownlinkWindow,
    cache: [Option<CacheEntry>; DEVICE_RESPONSE_CACHE_SLOTS],
}

impl DownState {
    fn to_bytes(&self) -> [u8; DOWN_LEN] {
        let mut b = [0u8; DOWN_LEN];
        b[..DownlinkWindow::LEN].copy_from_slice(&self.window.to_bytes());
        for (e, r) in self.cache.iter().zip(
            b[DownlinkWindow::LEN..]
                .as_chunks_mut::<{ CacheEntry::LEN }>()
                .0,
        ) {
            if let Some(e) = e {
                r[0] = 1;
                r[1..5].copy_from_slice(&e.index.to_le_bytes());
                r[5..37].copy_from_slice(&e.req_hash);
                r[37..].copy_from_slice(&e.expires.as_millis().to_le_bytes());
            }
        }
        b
    }

    fn from_bytes(b: &[u8; DOWN_LEN]) -> Option<Self> {
        let mut w = [0u8; DownlinkWindow::LEN];
        w.copy_from_slice(&b[..DownlinkWindow::LEN]);
        let mut s = DownState {
            window: DownlinkWindow::from_bytes(&w)?,
            cache: Default::default(),
        };
        for (e, r) in s.cache.iter_mut().zip(
            b[DownlinkWindow::LEN..]
                .as_chunks::<{ CacheEntry::LEN }>()
                .0,
        ) {
            match r[0] {
                0 => {}
                1 => {
                    let mut req_hash = [0u8; 32];
                    req_hash.copy_from_slice(&r[5..37]);
                    let entry = CacheEntry {
                        index: u32_at(r, 1),
                        req_hash,
                        expires: Instant::from_millis(u64_at(r, 37)),
                    };
                    // Every cached request was processed.
                    if s.window.top() < Some(entry.index) {
                        return None;
                    }
                    *e = Some(entry);
                }
                _ => return None,
            }
        }
        Some(s)
    }

    /// Cache slot of the request with this `kid`.
    fn cached(&self, keys: &ContextSet, kid: &[u8]) -> Option<(usize, CacheEntry)> {
        self.cache
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.map(|e| (i, e)))
            .find(|(_, e)| keys.kid(Direction::Downlink, e.index) == kid)
    }

    /// Records a request. The entry with the lowest index makes room, so the cache holds the 4
    /// highest processed indexes (Section 5.4). Returns the cache slot.
    fn record(&mut self, entry: CacheEntry) -> Option<usize> {
        if !self.window.record(entry.index) {
            return None;
        }
        // An empty slot sorts below every index.
        let slot = (0..self.cache.len()).min_by_key(|i| self.cache[*i].map(|e| e.index))?;
        self.cache[slot] = Some(entry);
        Some(slot)
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    let mut v = [0u8; 4];
    v.copy_from_slice(&b[at..at + 4]);
    u32::from_le_bytes(v)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

/// One context set in the device.
#[derive(Clone, Debug)]
struct DeviceSet {
    id: SetId,
    keys: ContextSet,
    c_i: heapless::Vec<u8, CONN_ID_MAX>,
    c_r: heapless::Vec<u8, CONN_ID_MAX>,
    up: UplinkIndexes,
    down: DownState,
}

impl DeviceSet {
    fn keys_record(&self) -> [u8; KEYS_LEN] {
        let mut b = [0u8; KEYS_LEN];
        b[..4].copy_from_slice(&self.id.0.to_le_bytes());
        let mut keys = self.keys.to_bytes();
        b[4..4 + ContextSet::LEN].copy_from_slice(&keys);
        keys.zeroize();
        for (id, r) in [&self.c_i, &self.c_r].iter().zip(
            b[4 + ContextSet::LEN..]
                .as_chunks_mut::<{ 1 + CONN_ID_MAX }>()
                .0,
        ) {
            r[0] = id.len() as u8;
            r[1..1 + id.len()].copy_from_slice(id);
        }
        b
    }

    fn from_records(
        k: &[u8; KEYS_LEN],
        up: &[u8; UplinkIndexes::LEN],
        down: &[u8; DOWN_LEN],
    ) -> Option<Self> {
        let mut keys = [0u8; ContextSet::LEN];
        keys.copy_from_slice(&k[4..4 + ContextSet::LEN]);
        let set = ContextSet::from_bytes(&keys);
        keys.zeroize();
        let id = |at: usize| {
            let r = &k[at..at + 1 + CONN_ID_MAX];
            heapless::Vec::from_slice(r[1..].get(..r[0] as usize)?).ok()
        };
        Some(DeviceSet {
            id: SetId(u32_at(k, 0)),
            keys: set,
            c_i: id(4 + ContextSet::LEN)?,
            c_r: id(4 + ContextSet::LEN + 1 + CONN_ID_MAX)?,
            up: UplinkIndexes::from_bytes(up)?,
            down: DownState::from_bytes(down)?,
        })
    }

    fn base(&self) -> Result<OscoreContext, OscoreError> {
        OscoreContext::base(&self.keys, &self.c_i, &self.c_r)
    }
}

/// The record that decides which slot has which role. One write of it completes a key update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Roles {
    cur: Option<(u8, SetId)>,
    next: Option<(u8, SetId)>,
    prev: Option<(u8, SetId)>,
    /// Number of the next set.
    counter: u32,
    cur_since: Instant,
    prev_since: Instant,
}

impl Roles {
    const EMPTY: Roles = Roles {
        cur: None,
        next: None,
        prev: None,
        counter: 0,
        cur_since: Instant::ZERO,
        prev_since: Instant::ZERO,
    };

    fn to_bytes(self) -> [u8; ROLES_LEN] {
        let mut b = [0u8; ROLES_LEN];
        b[0] = RECORD_FORMAT;
        for (r, role) in b[1..16]
            .as_chunks_mut::<5>()
            .0
            .iter_mut()
            .zip([self.cur, self.next, self.prev])
        {
            r[0] = NO_SLOT;
            if let Some((slot, id)) = role {
                r[0] = slot;
                r[1..].copy_from_slice(&id.0.to_le_bytes());
            }
        }
        b[16..20].copy_from_slice(&self.counter.to_le_bytes());
        b[20..28].copy_from_slice(&self.cur_since.as_millis().to_le_bytes());
        b[28..].copy_from_slice(&self.prev_since.as_millis().to_le_bytes());
        b
    }

    fn from_bytes(b: &[u8; ROLES_LEN]) -> Option<Self> {
        if b[0] != RECORD_FORMAT {
            return None;
        }
        let role = |at: usize| match b[at] {
            NO_SLOT => Some(None),
            s if (s as usize) < SLOTS => Some(Some((s, SetId(u32_at(b, at + 1))))),
            _ => None,
        };
        let r = Roles {
            cur: role(1)?,
            next: role(6)?,
            prev: role(11)?,
            counter: u32_at(b, 16),
            cur_since: Instant::from_millis(u64_at(b, 20)),
            prev_since: Instant::from_millis(u64_at(b, 28)),
        };
        // One slot has one role.
        let mut used = [false; SLOTS];
        for (s, id) in [r.cur, r.next, r.prev].into_iter().flatten() {
            if core::mem::replace(&mut used[s as usize], true) || id.0 >= r.counter {
                return None;
            }
        }
        Some(r)
    }

    fn slot_of(&self, slot: u8) -> Option<SetId> {
        [self.cur, self.next, self.prev]
            .into_iter()
            .flatten()
            .find(|(s, _)| *s == slot)
            .map(|(_, id)| id)
    }
}

#[derive(Clone, Copy)]
enum Part {
    Keys = 0,
    Up = 1,
    Down = 2,
}

/// Context sets of one binding.
#[derive(Debug)]
pub struct DeviceContexts {
    base: u32,
    roles: Roles,
    slots: [Option<DeviceSet>; SLOTS],
}

impl DeviceContexts {
    /// Creates the empty state of a new binding. Uses the record identifiers from `base` to
    /// `base + STORAGE_IDS - 1`.
    pub fn create<S: Storage>(base: u32, storage: &mut S) -> Result<Self, DeviceError<S::Error>> {
        let c = DeviceContexts {
            base,
            roles: Roles::EMPTY,
            slots: [None, None, None],
        };
        c.store_roles(&c.roles, storage)?;
        Ok(c)
    }

    /// Restores the state after a reboot. `None` if the binding has no state.
    ///
    /// All reserved uplink indexes count as used. The function also removes the keys of a set
    /// that a power loss left without a role.
    pub fn load<S: Storage>(
        base: u32,
        storage: &mut S,
    ) -> Result<Option<Self>, DeviceError<S::Error>> {
        let Some(b) = load_exact::<ROLES_LEN, S>(storage, Self::roles_key(base))? else {
            return Ok(None);
        };
        let roles = Roles::from_bytes(&b).ok_or(DeviceError::Corrupt)?;
        let mut c = DeviceContexts {
            base,
            roles,
            slots: [None, None, None],
        };
        for slot in 0..SLOTS as u8 {
            let keys = load_exact::<KEYS_LEN, S>(storage, c.key(slot, Part::Keys));
            match roles.slot_of(slot) {
                Some(id) => {
                    let mut k = keys?.ok_or(DeviceError::Corrupt)?;
                    // A missing index record MUST NOT become a fresh state.
                    let up =
                        load_exact(storage, c.key(slot, Part::Up))?.ok_or(DeviceError::Corrupt)?;
                    let down = load_exact(storage, c.key(slot, Part::Down))?
                        .ok_or(DeviceError::Corrupt)?;
                    let set = DeviceSet::from_records(&k, &up, &down).filter(|s| s.id == id);
                    k.zeroize();
                    c.slots[slot as usize] = Some(set.ok_or(DeviceError::Corrupt)?);
                }
                // The state is valid without this removal. A failure is not an error here.
                None if !matches!(keys, Ok(None)) => c.clear_slot(slot, storage),
                None => {}
            }
        }
        Ok(Some(c))
    }

    /// Deletes all context sets, for example after [`DeviceError::Corrupt`] or when the binding
    /// is deleted (Section 8.6).
    pub fn delete<S: Storage>(base: u32, storage: &mut S) -> Result<(), S::Error> {
        storage.remove(Self::roles_key(base))?;
        for id in 1..STORAGE_IDS {
            storage.remove(StorageKey {
                area: Area::Context,
                id: base + id,
            })?;
        }
        for id in 0..STORAGE_IDS {
            storage.remove(StorageKey {
                area: Area::ResponseCache,
                id: base + id,
            })?;
        }
        Ok(())
    }

    fn roles_key(base: u32) -> StorageKey {
        StorageKey {
            area: Area::Context,
            id: base,
        }
    }
    fn key(&self, slot: u8, part: Part) -> StorageKey {
        StorageKey {
            area: Area::Context,
            id: self.base + 1 + slot as u32 * 3 + part as u32,
        }
    }
    fn body_key(&self, slot: u8, entry: usize) -> StorageKey {
        let id = self.base + slot as u32 * DEVICE_RESPONSE_CACHE_SLOTS as u32 + entry as u32;
        StorageKey {
            area: Area::ResponseCache,
            id,
        }
    }

    fn store_roles<S: Storage>(
        &self,
        roles: &Roles,
        storage: &mut S,
    ) -> Result<(), DeviceError<S::Error>> {
        storage
            .store(Self::roles_key(self.base), &roles.to_bytes())
            .map_err(DeviceError::Storage)
    }

    /// Removes the records of a slot without a role. Failures have no effect on the protocol:
    /// `load` tries again.
    fn clear_slot<S: Storage>(&mut self, slot: u8, storage: &mut S) {
        self.slots[slot as usize] = None;
        for part in [Part::Up, Part::Down] {
            let _ = storage.remove(self.key(slot, part));
        }
        for e in 0..DEVICE_RESPONSE_CACHE_SLOTS {
            let _ = storage.remove(self.body_key(slot, e));
        }
        // The keys go last. `load` finds the slot by them.
        let _ = storage.remove(self.key(slot, Part::Keys));
    }

    fn set(&self, role: Option<(u8, SetId)>) -> Option<&DeviceSet> {
        self.slots[role?.0 as usize].as_ref()
    }
    fn slot_by_id(&self, id: SetId) -> Option<u8> {
        [self.roles.cur, self.roles.prev]
            .into_iter()
            .flatten()
            .find(|(_, i)| *i == id)
            .map(|(s, _)| s)
    }

    /// The active set. The binding has an active context if it is `Some`.
    pub fn current(&self) -> Option<SetId> {
        self.roles.cur.map(|(_, id)| id)
    }
    /// The set of a handshake whose combined request has no verified response yet.
    pub fn pending(&self) -> Option<SetId> {
        self.roles.next.map(|(_, id)| id)
    }
    pub fn previous(&self) -> Option<SetId> {
        self.roles.prev.map(|(_, id)| id)
    }
    /// Keys of the active set, for `EID(n)` (Section 3.3).
    pub fn current_keys(&self) -> Option<&ContextSet> {
        self.set(self.roles.cur).map(|s| &s.keys)
    }

    // --- Key update ------------------------------------------------------------------------

    /// True if the binding needs a key update because of its age or its indexes, and may start
    /// one: an active set exists, no handshake is pending and no PREV exists (Section 8.5).
    pub fn key_update_due(&self, now: Instant) -> bool {
        self.may_start_key_update()
            && (now.reached(self.roles.cur_since + KEY_UPDATE_INTERVAL)
                || self.set(self.roles.cur).is_some_and(|s| s.up.near_end()))
    }

    /// True if a key update can start now, for example after a `rekey` of the server.
    pub fn may_start_key_update(&self) -> bool {
        self.roles.cur.is_some() && self.roles.next.is_none() && self.roles.prev.is_none()
    }

    /// Stores the set of a handshake as NEXT and replaces an older NEXT.
    ///
    /// The caller creates the combined request with [`Handshake::base_context`]. It calls this
    /// function, then stores the bytes of the combined request, and only then sends them. After
    /// a power loss before the bytes are stored, nothing was sent under the base context, and
    /// the device can process `message_2` again.
    pub fn install_pending<S: Storage>(
        &mut self,
        handshake: &Handshake,
        storage: &mut S,
    ) -> Result<SetId, DeviceError<S::Error>> {
        self.drop_pending(storage)?;
        let used = |s: &u8| self.roles.slot_of(*s).is_none();
        // CUR and PREV use at most two of the three slots.
        let slot = (0..SLOTS as u8).find(used).ok_or(DeviceError::Corrupt)?;
        let id = SetId(self.roles.counter);
        let set = DeviceSet {
            id,
            keys: handshake.keys.clone(),
            c_i: handshake.c_i.clone(),
            c_r: handshake.c_r.clone(),
            up: UplinkIndexes::new(),
            down: DownState::default(),
        };
        // The slot has no role until the last write.
        let mut k = set.keys_record();
        let stored = storage.store(self.key(slot, Part::Keys), &k);
        k.zeroize();
        stored.map_err(DeviceError::Storage)?;
        storage
            .store(self.key(slot, Part::Up), &set.up.to_bytes())
            .map_err(DeviceError::Storage)?;
        storage
            .store(self.key(slot, Part::Down), &set.down.to_bytes())
            .map_err(DeviceError::Storage)?;
        let counter = self
            .roles
            .counter
            .checked_add(1)
            .ok_or(DeviceError::Exhausted)?;
        let roles = Roles {
            next: Some((slot, id)),
            counter,
            ..self.roles
        };
        self.store_roles(&roles, storage)?;
        self.roles = roles;
        self.slots[slot as usize] = Some(set);
        Ok(id)
    }

    /// Deletes NEXT, for example when the handshake session ends after 72 h (Section 8.3).
    pub fn drop_pending<S: Storage>(
        &mut self,
        storage: &mut S,
    ) -> Result<(), DeviceError<S::Error>> {
        if let Some((slot, _)) = self.roles.next {
            let roles = Roles {
                next: None,
                ..self.roles
            };
            self.store_roles(&roles, storage)?;
            self.roles = roles;
            self.clear_slot(slot, storage);
        }
        Ok(())
    }

    /// Verifies the response to the combined request and activates NEXT (Section 8.5): NEXT
    /// becomes CUR, the old CUR becomes PREV and an older PREV is deleted. The caller then queues
    /// a control request under the new set (Section 8.2, step 3).
    ///
    /// The caller finds the response by its token. If the verification fails, nothing changes.
    pub fn complete_handshake<'p, S: Storage>(
        &mut self,
        now: Instant,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
        storage: &mut S,
    ) -> Result<Plain<'p>, DeviceError<S::Error>> {
        let next = self.set(self.roles.next).ok_or(DeviceError::NoContext)?;
        let option = msg.oscore_option().ok_or(DeviceError::Format)?;
        let response = next
            .base()?
            .unprotect_response(option, msg.body.payload(), work, plain)?;
        let old_prev = self.roles.prev;
        let roles = Roles {
            cur: self.roles.next,
            next: None,
            // A first handshake has no CUR. An existing PREV without CUR cannot occur.
            prev: self.roles.cur,
            counter: self.roles.counter,
            cur_since: now,
            prev_since: now,
        };
        self.store_roles(&roles, storage)?;
        self.roles = roles;
        if let Some((slot, _)) = old_prev {
            self.clear_slot(slot, storage);
        }
        Ok(response)
    }

    // --- Uplink requests -------------------------------------------------------------------

    /// True if CUR exists and has a free uplink index for this class (Section 8.4).
    pub fn can_protect(&self, class: UplinkClass) -> bool {
        self.roles
            .cur
            .and_then(|(slot, _)| self.slots[slot as usize].as_ref())
            .is_some_and(|s| s.up.can_assign(class))
    }

    /// Assigns an index and protects an uplink request under CUR. Writes the complete message to
    /// `out`. The index is reserved in the storage before the function returns.
    ///
    /// The caller stores the bytes, the set and the index, and offers the same bytes every time
    /// (Section 4.5).
    #[allow(clippy::too_many_arguments)]
    pub fn protect_request<S: Storage>(
        &mut self,
        class: UplinkClass,
        token: &[u8],
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
        storage: &mut S,
    ) -> Result<ProtectedUplink, DeviceError<S::Error>> {
        let (slot, id) = self.roles.cur.ok_or(DeviceError::NoContext)?;
        // Checks that do not depend on the index come first, so that they do not use one up.
        check_plaintext(inner)?;
        if token.len() > crate::ticket::TOKEN_MAX {
            return Err(DeviceError::Format);
        }
        if out.len() < 2 + token.len() + protect_space(inner) {
            return Err(DeviceError::Oscore(OscoreError::Space));
        }
        let key = self.key(slot, Part::Up);
        let set = self.slots[slot as usize]
            .as_mut()
            .ok_or(DeviceError::Corrupt)?;
        let index = set.up.assign(class, |r| storage.store(key, r))?;
        let ctx = OscoreContext::derived(&set.keys, Direction::Uplink, index);
        let len = seal(out, OUTER_REQUEST_CODE, token, |rest| {
            ctx.protect_request(code, inner, rest)
        })?;
        Ok(ProtectedUplink {
            set: id,
            index,
            len,
        })
    }

    /// Verifies the response to an uplink request. The caller finds the request by the token.
    /// Success completes the uplink (Section 5.2). If the verification fails, nothing changes.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_response<'p, S: Storage>(
        &mut self,
        set: SetId,
        index: u32,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
        storage: &mut S,
    ) -> Result<Plain<'p>, DeviceError<S::Error>> {
        let slot = self.slot_by_id(set).ok_or(DeviceError::UnknownRequest)?;
        let key = self.key(slot, Part::Up);
        let set = self.slots[slot as usize]
            .as_mut()
            .ok_or(DeviceError::Corrupt)?;
        if set.up.highest() < Some(index) {
            return Err(DeviceError::UnknownRequest);
        }
        let option = msg.oscore_option().ok_or(DeviceError::Format)?;
        let ctx = OscoreContext::derived(&set.keys, Direction::Uplink, index);
        let response = ctx.unprotect_response(option, msg.body.payload(), work, plain)?;
        // The response is verified. A failed write of U only makes the window smaller after a
        // reboot, so it does not reject the response.
        let _ = set.up.complete(index, |r| storage.store(key, r));
        Ok(response)
    }

    /// True if an uplink is EXPIRED, because its set is deleted or its index left the window
    /// (Section 8.4).
    pub fn uplink_expired(&self, set: SetId, index: u32) -> bool {
        match self
            .slot_by_id(set)
            .and_then(|s| self.slots[s as usize].as_ref())
        {
            Some(s) => s.up.is_expired(index),
            None => true,
        }
    }

    // --- Downlink requests -----------------------------------------------------------------

    /// Handles a protected downlink request in the order of Section 5.4 and applies the order
    /// rule of Section 5.5.
    ///
    /// `work` and `out` need the message limit of the device, `plain` the length of the message.
    /// On an error the request is not executed; the server offers it again.
    ///
    /// SPEC-GAP: the order rule compares indexes, and each context set has its own indexes. After
    /// a key update a gateway could deliver an old request under PREV after a newer one under
    /// CUR. The device answers a new request under PREV with 4.09 as soon as it processed a
    /// request under CUR. The server sends the content again under CUR if it is still wanted.
    pub fn receive_request<'p, S: Storage>(
        &mut self,
        now: Instant,
        msg: &Message<'_>,
        work: &mut [u8],
        plain: &'p mut [u8],
        out: &mut [u8],
        storage: &mut S,
    ) -> Result<Received<'p>, DeviceError<S::Error>> {
        let (Some(option), Some(req_hash)) = (msg.oscore_option(), msg.req_hash()) else {
            return Ok(Received::Discard(Discard::Format));
        };
        let kid = match option {
            [0x09, 0x00, kid @ ..] if kid.len() == KID_LEN => kid,
            _ => return Ok(Received::Discard(Discard::Format)),
        };

        let mut reason = Discard::UnknownKid;
        let mut verified = None;
        // The derived contexts of two indexes can have the same `kid`. Every match is tried.
        'search: for (role, is_prev) in [(self.roles.cur, false), (self.roles.prev, true)] {
            let Some((slot, _)) = role else { continue };
            let Some(set) = self.slots[slot as usize].as_ref() else {
                continue;
            };
            if let Some((entry, e)) = set.down.cached(&set.keys, kid) {
                if e.req_hash != req_hash {
                    reason = Discard::OtherContent;
                } else if let Some(len) =
                    self.stored_response(now, slot, entry, &e, msg.token, work, out, storage)?
                {
                    return Ok(Received::Answer {
                        len,
                        conflict: false,
                    });
                } else {
                    return Ok(Received::Discard(Discard::NoResponse));
                }
            }
            for index in set
                .down
                .window
                .accepted()
                .filter(|i| set.keys.kid(Direction::Downlink, *i) == kid)
            {
                let ctx = OscoreContext::derived(&set.keys, Direction::Downlink, index);
                match ctx.open_request(option, msg.body.payload(), work, plain) {
                    Ok(copied) => {
                        verified = Some((slot, is_prev, index, ctx, copied));
                        break 'search;
                    }
                    Err(OscoreError::Space) => return Err(DeviceError::Oscore(OscoreError::Space)),
                    Err(_) => reason = Discard::Verify,
                }
            }
        }
        let Some((slot, is_prev, index, ctx, copied)) = verified else {
            return Ok(Received::Discard(reason));
        };

        // Record first, then use (Section 5.4, step 3).
        let newer_done = is_prev
            && self
                .set(self.roles.cur)
                .is_some_and(|c| c.down.window.top().is_some());
        let key = self.key(slot, Part::Down);
        let set = self.slots[slot as usize]
            .as_mut()
            .ok_or(DeviceError::Corrupt)?;
        let in_order = set.down.window.state(index) == IndexState::New && !newer_done;
        let mut ticket = ResponseTicket::new(ctx, msg.token, req_hash, Some((set.id, index)))
            .map_err(|_: CoapError| DeviceError::Format)?;
        let mut down = set.down.clone();
        down.record(CacheEntry {
            index,
            req_hash,
            expires: now + RESPONSE_CACHE_RETENTION,
        })
        .ok_or(DeviceError::Corrupt)?;
        storage
            .store(key, &down.to_bytes())
            .map_err(DeviceError::Storage)?;
        set.down = down;

        if in_order {
            Ok(Received::Execute {
                ticket,
                request: finish_plain(copied, plain)?,
            })
        } else {
            let r = self.respond(&mut ticket, CODE_CONFLICT, &Body::EMPTY, out, storage)?;
            Ok(Received::Answer {
                len: r.len,
                conflict: true,
            })
        }
    }

    /// Loads the stored response of a cache entry and writes it with the token of the copy.
    #[allow(clippy::too_many_arguments)]
    fn stored_response<S: Storage>(
        &self,
        now: Instant,
        slot: u8,
        entry: usize,
        e: &CacheEntry,
        token: &[u8],
        work: &mut [u8],
        out: &mut [u8],
        storage: &mut S,
    ) -> Result<Option<usize>, DeviceError<S::Error>> {
        if now.reached(e.expires) {
            return Ok(None);
        }
        let Some(n) = storage
            .load(self.body_key(slot, entry), work)
            .map_err(DeviceError::Storage)?
        else {
            return Ok(None);
        };
        // The record can belong to an older request, if a power loss came before the response of
        // this one was stored.
        match work.get(..n) {
            Some(r) if n > BODY_HEAD && r[..32] == e.req_hash => {
                coap::assemble(out, r[32], token, &r[BODY_HEAD..])
                    .map(Some)
                    .map_err(|_| DeviceError::Oscore(OscoreError::Space))
            }
            _ => Ok(None),
        }
    }

    /// Protects the one response to a request from [`Received::Execute`], stores it for copies
    /// and writes the message to `out`. `out` needs 31 bytes more than the message.
    pub fn respond<S: Storage>(
        &mut self,
        ticket: &mut ResponseTicket,
        code: u8,
        inner: &Body<'_>,
        out: &mut [u8],
        storage: &mut S,
    ) -> Result<Responded, DeviceError<S::Error>> {
        let len = ticket
            .respond(code, inner, out)
            .map_err(DeviceError::Ticket)?;
        let place = ticket.origin.and_then(|(set, index)| {
            let slot = self.slot_by_id(set)?;
            let cache = &self.slots[slot as usize].as_ref()?.down.cache;
            let entry = cache.iter().position(|e| {
                e.is_some_and(|e| e.index == index && e.req_hash == ticket.req_hash)
            })?;
            Some((slot, entry))
        });
        let Some((slot, entry)) = place else {
            return Ok(Responded { len, stored: false });
        };
        // Record: req-hash, code, options and payload. The message moves to the right in `out`
        // for the write and back after it, which saves a second message buffer.
        let head = 2 + out[0] as usize;
        let rest = len - head;
        let mut first = [0u8; 2 + crate::ticket::TOKEN_MAX];
        first[..head].copy_from_slice(&out[..head]);
        let stored = if out.len() >= BODY_HEAD + rest {
            out.copy_within(head..len, BODY_HEAD);
            out[..32].copy_from_slice(&ticket.req_hash);
            out[32] = first[1];
            let ok = storage
                .store(self.body_key(slot, entry), &out[..BODY_HEAD + rest])
                .is_ok();
            out.copy_within(BODY_HEAD..BODY_HEAD + rest, head);
            out[..head].copy_from_slice(&first[..head]);
            ok
        } else {
            false
        };
        Ok(Responded { len, stored })
    }

    // --- Time ------------------------------------------------------------------------------

    /// Deletes PREV and stored responses after 96 h (Sections 5.4, 8.5). The record that a
    /// request was processed stays.
    pub fn expire<S: Storage>(
        &mut self,
        now: Instant,
        storage: &mut S,
    ) -> Result<(), DeviceError<S::Error>> {
        if let Some((slot, _)) = self.roles.prev {
            if now.reached(self.roles.prev_since + PREV_RETENTION) {
                let roles = Roles {
                    prev: None,
                    ..self.roles
                };
                self.store_roles(&roles, storage)?;
                self.roles = roles;
                self.clear_slot(slot, storage);
            }
        }
        for slot in 0..SLOTS as u8 {
            for entry in 0..DEVICE_RESPONSE_CACHE_SLOTS {
                let cached = self.slots[slot as usize]
                    .as_ref()
                    .and_then(|s| s.down.cache[entry]);
                if cached.is_some_and(|e| now.reached(e.expires) && e.expires != Instant::ZERO) {
                    storage
                        .remove(self.body_key(slot, entry))
                        .map_err(DeviceError::Storage)?;
                    let key = self.key(slot, Part::Down);
                    if let Some(set) = self.slots[slot as usize].as_mut() {
                        // Time 0 marks a deleted response.
                        let mut down = set.down.clone();
                        if let Some(e) = down.cache[entry].as_mut() {
                            e.expires = Instant::ZERO;
                        }
                        storage
                            .store(key, &down.to_bytes())
                            .map_err(DeviceError::Storage)?;
                        set.down = down;
                    }
                }
            }
        }
        Ok(())
    }

    /// The next time at which [`Self::expire`] or a key update has work.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut d = self
            .roles
            .prev
            .map(|_| self.roles.prev_since + PREV_RETENTION);
        if self.may_start_key_update() {
            d = earliest(d, Some(self.roles.cur_since + KEY_UPDATE_INTERVAL));
        }
        for e in self
            .slots
            .iter()
            .flatten()
            .flat_map(|s| s.down.cache.iter())
            .flatten()
        {
            if e.expires != Instant::ZERO {
                d = earliest(d, Some(e.expires));
            }
        }
        d
    }
}

fn load_exact<const N: usize, S: Storage>(
    storage: &mut S,
    key: StorageKey,
) -> Result<Option<[u8; N]>, DeviceError<S::Error>> {
    let mut b = [0u8; N];
    match storage.load(key, &mut b).map_err(DeviceError::Storage)? {
        None => Ok(None),
        Some(n) if n == N => Ok(Some(b)),
        Some(_) => Err(DeviceError::Corrupt),
    }
}
