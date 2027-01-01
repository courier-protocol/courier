//! The state machine behind [`crate::Device`]: time, restore, sessions, advertising and
//! deadlines. The handshake, the downlinks and the local claim are in their own modules.

use crate::binding::{ctx_base, load_record, Binding, Handshaking, Meta, Recovered};
use crate::budget::Budget;
use crate::claim::Claim;
use crate::queue::{
    proto_slot, proto_slots, Content, Kind, Queue, State, Uplink, CONTROLS, HEAD, SLOTS, TOKEN,
};
use crate::session::{Entry, Sent, Session, ADV_SETS, ENTRIES};
use crate::{
    limits, Application, BindingEvent, BindingId, Config, DeviceState, Error, Identity, UplinkId,
    UplinkResult,
};
use courier_core::adv::{self, AdvFlags, AdvPayload, Profile};
use courier_core::cbor::{CtlUp, HomeRecord, Info, InfoEntry};
use courier_core::coap::{Body, CODE_POST};
use courier_core::consts::*;
use courier_core::frame::Frame;
use courier_core::io::{Advertising, Area, BlePeripheral, Storage, StorageKey};
use courier_core::time::{earliest, Duration, Instant};
use courier_security::cred::{self, StaticKey};
use courier_security::device::{DeviceContexts, DeviceError};
use courier_security::index::{EidCounter, UplinkClass};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Working buffers: a message of 1152 bytes, the record head, and what `courier-security` needs
/// in addition for a stored response.
pub(crate) const BUF: usize = MSG_MAX + 64;
/// Wait before the device tries a failed write or driver call again.
const RETRY: Duration = Duration::from_secs(60);
/// Pause between two calls of `DeviceContexts::expire` while a key update is due.
const CONTEXT_PAUSE: Duration = Duration::from_hours(1);
const DRIVER_RETRY: Duration = Duration::from_secs(10);
/// The time of the last verified response is written at most once per this period.
const VERIFIED_GRANULARITY: Duration = Duration::from_hours(1);
/// Silence after which the device stores each change of the count of acknowledged uplinks.
const ACK_COUNT_STORED_AFTER: Duration = Duration::from_hours(24);
/// Identifier of the home record of an unfinished local claim in [`Area::Binding`].
const CLAIM_INTENT: u32 = 0x100;

pub(crate) const COUNTER_KEY: StorageKey = StorageKey {
    area: Area::EidCounter,
    id: 0,
};
const IDENTITY_KEY: StorageKey = StorageKey {
    area: Area::Identity,
    id: 0,
};
const INTENT_KEY: StorageKey = StorageKey {
    area: Area::Binding,
    id: CLAIM_INTENT,
};

pub(crate) struct Io<'x, B, A> {
    pub ble: &'x mut B,
    pub app: &'x mut A,
}

pub(crate) struct Buffers {
    pub a: [u8; BUF],
    pub b: [u8; BUF],
    pub c: [u8; BUF],
}

/// The EID counter and its period (Section 3.3).
#[derive(Debug)]
struct EidClock {
    counter: EidCounter,
    period_start: Instant,
    /// The reservation of the next values failed. The EID stays until this time.
    retry: Option<Instant>,
}

impl EidClock {
    fn next(&self) -> Instant {
        self.retry.unwrap_or(self.period_start + EID_ROTATION)
    }
}

/// What the device advertises.
#[derive(Debug, Default)]
struct Advertiser {
    /// The counter value of the current address and of every advertised `EID(n)`. It follows the
    /// counter at the next advertisement after a session.
    n: Option<u32>,
    /// Sets that the driver accepted. `None`: unknown.
    active: Option<heapless::Vec<Advertising, ADV_SETS>>,
    entries: heapless::Vec<Entry, ENTRIES>,
    ready_since: Option<Instant>,
    retry: Option<Instant>,
}

pub(crate) struct Core<S, R> {
    pub config: Config,
    pub storage: S,
    pub rng: R,
    /// Uptime of the current event.
    pub now: Instant,
    pub identity: Option<Identity>,
    clock: Option<EidClock>,
    pub bindings: [Option<Binding>; limits::BINDINGS],
    pub queue: Queue,
    pub session: Option<Session>,
    session_no: u32,
    pub budget: Budget,
    pub claim: Option<Claim>,
    adv: Advertiser,
    pub buf: Buffers,
    /// The state in RAM is valid.
    pub loaded: bool,
    /// Time of operation at the last load of the state.
    started: Instant,
    reload_at: Option<Instant>,
    /// The caller changed the state without an event.
    dirty: bool,
    /// No new handshake before this uptime, after a failed write.
    pub handshake_retry: Instant,
    #[cfg(feature = "blob")]
    pub blob: crate::blob::BlobState,
    #[cfg(feature = "fw-update")]
    pub fw: crate::fw::FwRecord,
}

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    pub fn new(config: Config, storage: S, rng: R) -> Self {
        Core {
            config,
            storage,
            rng,
            now: Instant::ZERO,
            identity: None,
            clock: None,
            bindings: [const { None }; limits::BINDINGS],
            queue: Queue::new(),
            session: None,
            session_no: 0,
            budget: Budget::full(),
            claim: None,
            adv: Advertiser::default(),
            buf: Buffers {
                a: [0; BUF],
                b: [0; BUF],
                c: [0; BUF],
            },
            loaded: false,
            started: Instant::ZERO,
            reload_at: None,
            dirty: false,
            handshake_retry: Instant::ZERO,
            #[cfg(feature = "blob")]
            blob: crate::blob::BlobState::new(),
            #[cfg(feature = "fw-update")]
            fw: crate::fw::FwRecord::default(),
        }
    }

    // --- Provisioning ----------------------------------------------------------------------

    pub fn provision_identity(&mut self, id: &Identity) -> Result<(), Error> {
        let info = cred::parse(&id.cred_i).map_err(|_| Error::Invalid)?;
        if info.kid.len() != KID_I_LEN || info.public_x != id.static_key.public_x {
            return Err(Error::Invalid);
        }
        // The counter record comes first. A device with an identity and without a counter record
        // does not start.
        let mut c = [0u8; EidCounter::LEN];
        if self
            .storage
            .load(COUNTER_KEY, &mut c)
            .map_err(|_| Error::Storage)?
            .is_none()
        {
            let storage = &mut self.storage;
            EidCounter::provision(|b| storage.store(COUNTER_KEY, b)).map_err(|_| Error::Storage)?;
        }
        let mut b = [0u8; 32 + 32 + 1 + cred::CRED_MAX];
        b[..32].copy_from_slice(id.static_key.private_bytes());
        b[32..64].copy_from_slice(&id.claim_code_hash);
        b[64] = id.claim_permission as u8;
        let n = 65 + id.cred_i.len();
        b[65..n].copy_from_slice(&id.cred_i);
        let r = self.storage.store(IDENTITY_KEY, &b[..n]);
        b.zeroize();
        r.map_err(|_| Error::Storage)?;
        self.loaded = false;
        self.reload_at = Some(self.now);
        Ok(())
    }

    pub fn provision_binding(
        &mut self,
        now: Instant,
        home: &HomeRecord,
    ) -> Result<BindingId, Error> {
        if !self.loaded {
            self.now = now;
            self.restore().map_err(|_| Error::Storage)?;
        }
        if self.identity.is_none() || !usable(home) {
            return Err(Error::Invalid);
        }
        if self.binding_with_name(home).is_some() {
            return Err(Error::Invalid);
        }
        let b = self.free_binding().ok_or(Error::NoFreeBinding)?;
        let meta = Meta::new(self.op());
        self.create_binding(b, home.clone(), meta)
            .map_err(|_| Error::Storage)?;
        self.dirty = true;
        Ok(BindingId(b as u8))
    }

    fn load_identity(&mut self) -> Result<Option<Identity>, ()> {
        let mut b = [0u8; 32 + 32 + 1 + cred::CRED_MAX];
        let n = match self.storage.load(IDENTITY_KEY, &mut b).map_err(|_| ())? {
            None => return Ok(None),
            Some(n) if n > 65 && n <= b.len() => n,
            Some(_) => return Err(()),
        };
        let mut private = [0u8; 32];
        private.copy_from_slice(&b[..32]);
        let mut claim_code_hash = [0u8; 32];
        claim_code_hash.copy_from_slice(&b[32..64]);
        let id = StaticKey::from_private(&private)
            .map_err(|_| ())
            .and_then(|static_key| {
                let cred_i = heapless::Vec::from_slice(&b[65..n]).map_err(|_| ())?;
                Ok(Identity {
                    static_key,
                    cred_i,
                    claim_code_hash,
                    claim_permission: b[64] == 1,
                })
            });
        private.zeroize();
        b.zeroize();
        id.map(Some)
    }

    // --- Boot ------------------------------------------------------------------------------

    /// Handles a reboot: only the storage survives.
    pub fn boot<B: BlePeripheral, A: Application>(&mut self, now: Instant, io: &mut Io<'_, B, A>) {
        self.now = now;
        self.session = None;
        self.budget = Budget::full();
        self.claim = None;
        self.adv = Advertiser::default();
        self.handshake_retry = Instant::ZERO;
        #[cfg(feature = "blob")]
        {
            self.blob = crate::blob::BlobState::new();
        }
        self.reload(io);
    }

    fn reload<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        match self.restore() {
            Ok(()) => {
                self.reload_at = None;
                // Section 3.3: a control request on each binding with an active context.
                for b in 0..limits::BINDINGS {
                    if self.bindings[b].as_ref().is_some_and(Binding::is_active) {
                        self.queue_control(b);
                    }
                }
            }
            Err(()) => {
                // The device must not use an EID or index that it cannot reserve.
                self.loaded = false;
                self.reload_at = Some(self.now + DRIVER_RETRY);
                let _ = io.ble.advertise(&[]);
            }
        }
    }

    /// Loads the state from the storage. The EID counter comes last: every restore skips up to
    /// 16 counter values.
    fn restore(&mut self) -> Result<(), ()> {
        self.loaded = false;
        self.clock = None;
        self.identity = self.load_identity()?;
        self.bindings = [const { None }; limits::BINDINGS];
        self.queue = Queue::new();
        if self.identity.is_none() {
            self.loaded = true;
            return Ok(());
        }

        let intent = self.load_intent()?;
        #[cfg(feature = "blob")]
        let claimed = intent.is_some();
        let mut lost_contexts = [false; limits::BINDINGS];
        if intent.is_none() {
            self.queue = Queue::load(&mut self.storage, &mut self.buf.a).map_err(|_| ())?;
            for (b, lost) in lost_contexts.iter_mut().enumerate() {
                let Some((home, meta)) = load_record(b, &mut self.storage).map_err(|_| ())? else {
                    continue;
                };
                let ctx = match DeviceContexts::load(ctx_base(b), &mut self.storage) {
                    Ok(Some(c)) => c,
                    Err(DeviceError::Storage(_)) => return Err(()),
                    // Loss of state (Section 8.4): the device deletes the contexts. The binding
                    // has no active context and starts an unprotected handshake.
                    Ok(None) | Err(_) => {
                        *lost = true;
                        self.new_contexts(b)?
                    }
                };
                let mut binding = Binding::new(home, meta, ctx);
                binding.recovered = Recovered::load(b, &mut self.storage);
                self.bindings[b] = Some(binding);
            }
        }

        let mut c = [0u8; EidCounter::LEN];
        if self.storage.load(COUNTER_KEY, &mut c).map_err(|_| ())? != Some(EidCounter::LEN) {
            // SPEC-GAP: the specification does not cover the loss of this record. Starting at 0
            // would repeat EIDs and move the time of operation back. The device does not start.
            return Err(());
        }
        let storage = &mut self.storage;
        let counter = EidCounter::restore(&c, |b| storage.store(COUNTER_KEY, b)).map_err(|_| ())?;
        self.clock = Some(EidClock {
            counter,
            period_start: self.now,
            retry: None,
        });
        self.started = self.op();

        if let Some(home) = intent {
            self.finish_claim(home)?;
        }
        for (b, lost) in lost_contexts.into_iter().enumerate() {
            self.repair(b, lost);
        }
        self.drop_orphans();
        #[cfg(feature = "blob")]
        self.restore_blob()?;
        #[cfg(feature = "fw-update")]
        self.restore_fw()?;
        #[cfg(feature = "blob")]
        if claimed {
            // The transfers belong to the servers that the claim removed.
            for b in 0..limits::BINDINGS {
                self.forget_blob_of(b);
            }
        }
        self.loaded = true;
        self.reload_at = None;
        self.dirty = true;
        Ok(())
    }

    fn new_contexts(&mut self, b: usize) -> Result<DeviceContexts, ()> {
        DeviceContexts::delete(ctx_base(b), &mut self.storage).map_err(|_| ())?;
        DeviceContexts::create(ctx_base(b), &mut self.storage).map_err(|_| ())
    }

    /// Brings the records of one binding to a common state. A power loss can come between two
    /// writes.
    fn repair(&mut self, b: usize, lost_contexts: bool) {
        let op = self.op();
        let slot = proto_slot(b, Kind::Handshake, 0);
        let Some(binding) = self.bindings[b].as_mut() else {
            for s in 0..SLOTS {
                if self.queue.get(s).is_some_and(|u| u.binding as usize == b) {
                    self.queue.remove(s, &mut self.storage);
                }
            }
            return;
        };
        // The record is up to one period old. A later time is the safe one: it delays a recovery.
        let v = &mut binding.meta.last_verified;
        *v = (*v).max((*v + VERIFIED_GRANULARITY).min(op));
        if lost_contexts {
            for s in 0..SLOTS {
                let old = |u: &Uplink| {
                    u.binding as usize == b
                        && (u.content != Content::Plain || u.kind == Kind::Handshake)
                };
                if self.queue.get(s).is_some_and(old) {
                    self.queue.remove(s, &mut self.storage);
                }
            }
        }
        let hs = Handshaking::load(b, &mut self.storage).ok().flatten();
        let content = self.queue.get(slot).map(|u| u.content);
        let good = match (&hs, content) {
            (Some(_), Some(Content::Combined)) => binding.ctx.pending().is_some(),
            (Some(h), Some(c)) => h.session.is_some() && h.unprotected == (c == Content::Message1),
            _ => false,
        };
        if let (Some(mut h), true) = (hs, good) {
            if content == Some(Content::Combined) && h.session.take().is_some() {
                let _ = h.store(b, &mut self.storage);
            }
            if let Some(u) = self.queue.get_mut(slot) {
                u.expires = h.created + HANDSHAKE_LIFETIME;
            }
            binding.hs = Some(h);
        } else {
            self.end_handshake(b);
        }
    }

    /// Resolves changes of server that a power loss interrupted (Section 8.6).
    fn drop_orphans(&mut self) {
        for b in 0..limits::BINDINGS {
            let Some(old) = self.bindings[b].as_ref().and_then(|x| x.meta.created_by) else {
                continue;
            };
            match self
                .bindings
                .get(old as usize)
                .and_then(Option::as_ref)
                .map(|o| o.meta.moving)
            {
                // The old binding adopted the record.
                Some(Some(m)) if m.to as usize == b => {}
                // The old binding is deleted: the change is complete.
                None => {
                    if let Some(x) = self.bindings[b].as_mut() {
                        x.meta.created_by = None;
                        let _ = x.store(b, &mut self.storage);
                    }
                }
                // The new binding was written, the old one did not adopt the record yet.
                Some(_) => {
                    let _ = self.delete_binding(b, &mut |_| {});
                }
            }
        }
    }

    // --- Local claim: replacement of all bindings (Section 8.7) ----------------------------

    fn load_intent(&mut self) -> Result<Option<HomeRecord>, ()> {
        let n = self
            .storage
            .load(INTENT_KEY, &mut self.buf.a)
            .map_err(|_| ())?;
        Ok(n.and_then(|n| self.buf.a.get(..n))
            .and_then(|b| HomeRecord::decode(b).ok()))
    }

    /// Deletes all bindings and creates one from the record. The intent record makes the step
    /// complete after a power loss: a device without a binding could not advertise.
    pub fn replace_all_bindings<A: Application>(&mut self, home: &HomeRecord, app: &mut A) -> bool {
        if !usable(home) {
            return false;
        }
        let Ok(n) = home.encode(&mut self.buf.a) else {
            return false;
        };
        if self.storage.store(INTENT_KEY, &self.buf.a[..n]).is_err() {
            return false;
        }
        for b in 0..limits::BINDINGS {
            let deleted = self.bindings[b].is_some();
            let _ = self.delete_binding(b, &mut |id| app.uplink_done(id, UplinkResult::Expired));
            if deleted {
                self.bindings[b] = None;
                app.binding_event(BindingId(b as u8), BindingEvent::Deleted);
            }
        }
        if self.finish_claim(home.clone()).is_err() {
            // The intent is stored. The restore completes the claim.
            self.loaded = false;
            self.reload_at = Some(self.now + DRIVER_RETRY);
        } else {
            app.binding_event(BindingId(0), BindingEvent::Created);
        }
        true
    }

    fn finish_claim(&mut self, home: HomeRecord) -> Result<(), ()> {
        for b in 0..limits::BINDINGS {
            self.storage
                .remove(crate::binding::binding_key(b))
                .map_err(|_| ())?;
        }
        for s in 0..SLOTS {
            self.queue.purge(s, &mut self.storage).map_err(|_| ())?;
        }
        for b in 1..limits::BINDINGS {
            Recovered::remove(b, &mut self.storage).map_err(|_| ())?;
            DeviceContexts::delete(ctx_base(b), &mut self.storage).map_err(|_| ())?;
            Handshaking::remove(b, &mut self.storage);
        }
        let meta = Meta::new(self.op());
        self.create_binding(0, home, meta)?;
        self.storage.remove(INTENT_KEY).map_err(|_| ())
    }

    // --- Bindings --------------------------------------------------------------------------

    pub fn free_binding(&self) -> Option<usize> {
        self.bindings.iter().position(Option::is_none)
    }

    pub fn binding_with_name(&self, home: &HomeRecord) -> Option<usize> {
        self.bindings
            .iter()
            .position(|b| b.as_ref().is_some_and(|b| b.home.name == home.name))
    }

    /// Creates a binding without contexts. The next event starts its handshake.
    pub fn create_binding(&mut self, b: usize, home: HomeRecord, meta: Meta) -> Result<(), ()> {
        let ctx = self.new_contexts(b)?;
        Handshaking::remove(b, &mut self.storage);
        for s in proto_slots(b) {
            self.queue.purge(s, &mut self.storage).map_err(|_| ())?;
        }
        // `delete_binding` does not stop when the removal of an uplink record fails. Such a
        // record must not become an uplink of the new binding: its content was written for
        // another server. Every slot without an uplink of another binding is erased, and a
        // failure stops the creation.
        for s in 0..SLOTS {
            if self.queue.get(s).is_none_or(|u| u.binding as usize == b) {
                self.queue.purge(s, &mut self.storage).map_err(|_| ())?;
            }
        }
        let mut binding = Binding::new(home, meta, ctx);
        binding.store(b, &mut self.storage)?;
        self.bindings[b] = Some(binding);
        Ok(())
    }

    /// Deletes a binding with its contexts and uplinks. `expired` gets the application uplinks.
    /// The binding record goes first: contexts without a binding have no effect.
    pub fn delete_binding(
        &mut self,
        b: usize,
        expired: &mut dyn FnMut(UplinkId),
    ) -> Result<(), ()> {
        self.storage
            .remove(crate::binding::binding_key(b))
            .map_err(|_| ())?;
        self.bindings[b] = None;
        for s in 0..SLOTS {
            if self.queue.get(s).is_some_and(|u| u.binding as usize == b) {
                if let Some(u) = self
                    .queue
                    .remove(s, &mut self.storage)
                    .filter(|u| u.kind == Kind::App)
                {
                    expired(UplinkId(u.uid));
                }
            }
        }
        Handshaking::remove(b, &mut self.storage);
        let _ = Recovered::remove(b, &mut self.storage);
        let _ = DeviceContexts::delete(ctx_base(b), &mut self.storage);
        if let Some(s) = self.session.as_mut() {
            s.forget_binding(b as u8);
        }
        for x in 0..limits::BINDINGS {
            if let Some(o) = self.bindings[x]
                .as_mut()
                .filter(|o| o.meta.created_by == Some(b as u8))
            {
                o.meta.created_by = None;
                let _ = o.store(x, &mut self.storage);
            }
        }
        #[cfg(feature = "blob")]
        self.forget_blob_of(b);
        Ok(())
    }

    pub fn delete_and_report<A: Application>(&mut self, b: usize, app: &mut A) -> Result<(), ()> {
        self.delete_binding(b, &mut |id| app.uplink_done(id, UplinkResult::Expired))?;
        app.binding_event(BindingId(b as u8), BindingEvent::Deleted);
        Ok(())
    }

    // --- Time ------------------------------------------------------------------------------

    /// Time of operation (see `courier_security::device`). It continues after a reboot and is
    /// the base of all stored times.
    pub fn op(&self) -> Instant {
        match &self.clock {
            Some(c) => c.counter.operation_time(self.now.since(c.period_start)),
            None => self.now,
        }
    }

    pub fn n(&self) -> Option<u32> {
        self.clock.as_ref().map(|c| c.counter.n())
    }

    /// Sets the time of an event and advances the EID counter.
    fn advance(&mut self, now: Instant) {
        self.now = self.now.max(now);
        self.budget.advance(self.now);
        let Some(c) = self.clock.as_mut() else { return };
        while self.now.reached(c.next()) {
            let storage = &mut self.storage;
            match c.counter.advance(|b| storage.store(COUNTER_KEY, b)) {
                Ok(_) => {
                    c.period_start = c.period_start + EID_ROTATION;
                    c.retry = None;
                }
                Err(_) => c.retry = Some(self.now + RETRY),
            }
        }
    }

    /// The caller changed the state between two events.
    #[cfg(feature = "blob")]
    pub fn touch(&mut self) {
        self.dirty = true;
    }

    /// First part of every event. Returns false if the device has no valid state.
    pub fn begin<B: BlePeripheral, A: Application>(
        &mut self,
        now: Instant,
        io: &mut Io<'_, B, A>,
    ) -> bool {
        self.advance(now);
        self.dirty = false;
        if self.reload_at.is_some_and(|t| self.now.reached(t)) {
            self.reload(io);
        }
        if !self.loaded {
            return false;
        }
        if self.session.as_ref().is_some_and(|s| s.timed_out(self.now)) {
            self.close_session(io);
        }
        self.close_claim_window(io);
        true
    }

    /// Last part of every event.
    pub fn finish<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if self.loaded {
            self.maintain(io);
            self.settle(io);
        }
        if self.loaded {
            self.update_advertising(io.ble);
        } else {
            // A write failed in the middle of a change. The restore needs a device without session.
            self.close_session(io);
        }
    }

    fn maintain<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if self.clock.is_none() {
            return;
        }
        let op = self.op();
        self.queue.requeue_due(op, &mut self.storage);
        self.expire_uplinks(op, io.app);
        for b in 0..limits::BINDINGS {
            if let Some(x) = self.bindings[b].as_mut() {
                // A failure leaves the state valid. The deadline comes again.
                let _ = x.ctx.expire(op, &mut self.storage);
                self.maintain_handshake(b, op);
                self.maintain_control(b, op);
                self.maintain_change_of_server(b, op, io.app);
            }
        }
        #[cfg(feature = "blob")]
        self.maintain_blob(io.app);
        #[cfg(feature = "fw-update")]
        self.maintain_fw(op, io.app);
    }

    /// QUEUED and HANDED-OFF to EXPIRED: the lifetime ended or the index left the window. The
    /// handshake session decides about its uplink (Section 8.3).
    fn expire_uplinks<A: Application>(&mut self, op: Instant, app: &mut A) {
        for s in 0..SLOTS {
            let Some(u) = self.queue.get(s) else { continue };
            let left_window = match (u.content, self.bindings[u.binding as usize].as_ref()) {
                (Content::Protected { set, index }, Some(b)) => b.ctx.uplink_expired(set, index),
                (_, None) => true,
                _ => false,
            };
            if left_window || (u.kind != Kind::Handshake && op.reached(u.expires)) {
                self.expire_uplink(s, app);
            }
        }
    }

    pub fn expire_uplink<A: Application>(&mut self, slot: usize, app: &mut A) {
        if let Some(u) = self
            .queue
            .remove(slot, &mut self.storage)
            .filter(|u| u.kind == Kind::App)
        {
            app.uplink_done(UplinkId(u.uid), UplinkResult::Expired);
        }
    }

    // --- Control requests (Sections 3.3, 5.6) ----------------------------------------------

    /// Queues a control request. A request that is not protected yet serves the purpose, because
    /// the device writes `ctl-up` directly before the first offer.
    pub fn queue_control(&mut self, b: usize) {
        let queued = self.try_queue_control(b);
        if let Some(x) = self.bindings[b].as_mut() {
            x.control_missing = !queued;
        }
    }

    fn try_queue_control(&mut self, b: usize) -> bool {
        let slots = [0, 1].map(|n| proto_slot(b, Kind::Control, n));
        const { assert!(CONTROLS == 2) };
        let waiting = |u: &Uplink| u.content == Content::Plain;
        for s in slots {
            if self.queue.get(s).is_some_and(waiting) {
                if let Some(u) = self.queue.get_mut(s) {
                    u.state = State::Queued;
                }
                return true;
            }
        }
        // If both places are in use, the older request makes room for the newer one.
        let slot = slots
            .into_iter()
            .min_by_key(|s| self.queue.get(*s).map(|u| u.uid))
            .unwrap_or(slots[0]);
        self.queue_plain(slot, b, CODE_POST, 0)
    }

    /// Queues an uplink whose inner options and payload are in `buf.c` from [`HEAD`] on.
    pub fn queue_plain(&mut self, slot: usize, b: usize, code: u8, len: usize) -> bool {
        self.queue_until(slot, b, code, len, self.op() + UPLINK_LIFETIME)
            .is_some()
    }

    pub fn queue_until(
        &mut self,
        slot: usize,
        b: usize,
        code: u8,
        len: usize,
        expires: Instant,
    ) -> Option<u32> {
        let u = Uplink::new(slot, b, code, Content::Plain, [0; TOKEN], expires);
        self.queue
            .put(slot, u, &mut self.buf.c[..HEAD + len], &mut self.storage)
            .ok()
    }

    fn control_pending(&self, b: usize) -> bool {
        [0, 1]
            .iter()
            .any(|n| self.queue.get(proto_slot(b, Kind::Control, *n)).is_some())
    }

    fn maintain_control(&mut self, b: usize, op: Instant) {
        let Some(x) = self.bindings[b].as_ref() else {
            return;
        };
        let silent =
            op.reached(x.meta.last_verified + self.control_interval()) && !self.control_pending(b);
        // The device ignores the response to an uplink that it deleted. After 56 such uplinks no
        // application uplink gets an index. The response to a control request opens the window.
        let blocked = !x.ctx.can_protect(UplinkClass::Application)
            && x.ctx.can_protect(UplinkClass::Protocol)
            && !self.control_pending(b)
            && self.queue.iter().any(|(_, u)| {
                u.binding as usize == b && u.kind == Kind::App && u.content == Content::Plain
            });
        if x.is_active() && (x.control_missing || silent || blocked) {
            self.queue_control(b);
        }
    }

    pub(crate) fn control_interval(&self) -> Duration {
        self.config
            .control_interval
            .clamp(CONTROL_IDLE_INTERVAL, CONTROL_IDLE_INTERVAL_MAX)
    }

    /// True if a 4.01 starts a recovery (Section 8.5). `verified`: time of the last verified
    /// response.
    ///
    /// The time of operation is up to 4 h ahead after each start, because the device does not
    /// know how long it was off. So `T_401` counts only in the present run. The estimate counts
    /// for the maximum of 24 h, so that a device that starts often recovers too.
    pub(crate) fn silent_for_401(&self, verified: Instant) -> bool {
        let t_401 = self
            .config
            .recovery_after_401
            .clamp(RECOVERY_AFTER_401_MIN, RECOVERY_AFTER_401_MAX);
        let op = self.op();
        op.since(verified.max(self.started)) >= t_401
            || op.since(verified) >= RECOVERY_AFTER_401_MAX
    }

    /// `ctl-up` of a binding at this moment.
    pub fn ctl_up(&self, b: usize) -> CtlUp {
        CtlUp {
            n: self.n().unwrap_or(0),
            home_version: self.bindings[b].as_ref().map_or(0, |x| x.home.version),
            max_msg: max_msg_field(),
            ..CtlUp::default()
        }
    }

    // --- Application uplinks ---------------------------------------------------------------

    pub fn send(
        &mut self,
        now: Instant,
        binding: BindingId,
        code: u8,
        inner: &Body<'_>,
        lifetime: Option<Duration>,
    ) -> Result<UplinkId, Error> {
        if !self.loaded || self.clock.is_none() {
            return Err(Error::Storage);
        }
        self.advance(now);
        let b = binding.0 as usize;
        if self.bindings.get(b).and_then(Option::as_ref).is_none() {
            return Err(Error::NoBinding);
        }
        let lifetime = lifetime.unwrap_or(UPLINK_LIFETIME);
        if !courier_core::coap::is_request(code)
            || lifetime > UPLINK_LIFETIME
            || lifetime == Duration::ZERO
            || courier_security::oscore::check_plaintext(inner).is_err()
        {
            return Err(Error::Invalid);
        }
        if 2 + TOKEN + courier_security::oscore::protect_space(inner) > MSG_MAX {
            return Err(Error::TooLarge);
        }
        let slot = self.queue.free_app_slot().ok_or(Error::QueueFull)?;
        let n = write_body(inner, &mut self.buf.c[HEAD..]);
        let expires = self.op() + lifetime;
        let uid = self
            .queue_until(slot, b, code, n, expires)
            .ok_or(Error::Storage)?;
        self.dirty = true;
        Ok(UplinkId(uid))
    }

    /// Two random bytes that no open request uses (Section 5.1).
    pub fn new_token(&mut self) -> [u8; TOKEN] {
        loop {
            let mut t = [0u8; TOKEN];
            self.rng.fill_bytes(&mut t);
            // At most SLOTS + 1 of 65536 values are in use, so the loop ends.
            if !self.queue.token_in_use(&t)
                && !self.claim.as_ref().is_some_and(|c| c.uses_token(&t))
            {
                return t;
            }
        }
    }

    // --- Session ---------------------------------------------------------------------------

    pub fn connected<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        // The driver lost the end of the previous session.
        self.end_session();
        let claim = self.claim.is_some();
        if !self.is_connectable() || self.adv.entries.is_empty() {
            // The connection crossed the change to ADV_NONCONN_IND. It takes no token.
            let mut s = Session::new(self.now, heapless::Vec::new(), claim, false);
            s.close(self.now, io.ble);
            self.session = Some(s);
            return;
        }
        if !claim {
            self.budget.take(self.now);
        }
        self.session_no = self.session_no.wrapping_add(1);
        self.session = Some(Session::new(
            self.now,
            self.adv.entries.clone(),
            claim,
            !claim,
        ));
    }

    pub fn close_session<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if let Some(s) = self.session.as_mut() {
            s.close(self.now, io.ble);
        }
    }

    /// The gateway enabled notifications: the device sends `info` (Section 4.4, rule 1).
    pub fn notifications_enabled<B: BlePeripheral, A: Application>(
        &mut self,
        att_mtu: u16,
        io: &mut Io<'_, B, A>,
    ) {
        let Some(s) = self.session.as_mut().filter(|s| s.is_open() && !s.enabled) else {
            return;
        };
        s.enable(self.now, att_mtu);
        let mut entries = heapless::Vec::new();
        for e in &s.entries {
            // All advertised entries are listed. The device does not know which advertisement the
            // gateway received.
            let Some(b) = self.bindings[e.binding as usize].as_ref() else {
                continue;
            };
            let _ = entries.push(InfoEntry {
                name: b.home.name.clone(),
                eid: e.eid,
            });
        }
        let info = Info {
            entries,
            max_msg: limits::MAX_MSG as u32,
            blob: cfg!(feature = "blob") && self.config.blob,
            claim: s.claim,
        };
        match info.encode(&mut self.buf.c) {
            Ok(n) => {
                s.send(self.now, ENTRY_INFO, &self.buf.c[..n], Sent::Info, io.ble);
            }
            Err(_) => s.close(self.now, io.ble),
        }
        if self.session.as_ref().is_some_and(|s| s.claim) {
            self.start_claim_handshake(io);
        }
    }

    pub fn mtu_changed(&mut self, att_mtu: u16) {
        if let Some(s) = self.session.as_mut() {
            s.mtu = att_mtu;
        }
    }

    /// Handles a CTRL or BLOB frame.
    pub fn on_frame<B: BlePeripheral, A: Application>(
        &mut self,
        f: &Frame<'_>,
        io: &mut Io<'_, B, A>,
    ) {
        let now = self.now;
        let Some(s) = self.session.as_mut() else {
            return;
        };
        match *f {
            Frame::Ack { num } => {
                if let Some(what) = s.settled(num) {
                    s.active(now);
                    self.on_settled(what, true);
                }
            }
            Frame::Nack { num, .. } => {
                // SPEC-GAP: Section 4.3 sends the same reaction for every reason. The reason has
                // no effect.
                if let Some(what) = s.settled(num) {
                    s.active(now);
                    self.on_settled(what, false);
                }
            }
            Frame::End => s.received_end(),
            Frame::Wait { seconds } => s.wait(seconds),
            #[cfg(feature = "blob")]
            Frame::BlobStatus { blob_id, state } => self.on_blob_status(&blob_id, state),
            #[cfg(feature = "blob")]
            Frame::BlobData { unit, offset, data } => self.on_blob_data(unit, offset, data, io),
            _ => {}
        }
        #[cfg(not(feature = "blob"))]
        let _ = io;
    }

    fn on_settled(&mut self, what: Sent, ack: bool) {
        let Sent::Uplink { slot, uid } = what else {
            return;
        };
        let op = self.op();
        let Some(u) = self.queue.get_mut(slot).filter(|u| u.uid == uid) else {
            return;
        };
        let first_ack = ack && !u.acked;
        u.acked |= ack;
        let b = u.binding as usize;
        // An ACK of a HANDED-OFF uplink does not change k and does not restart the timer.
        if u.is_queued() {
            self.queue
                .hand_off(slot, op, &mut self.rng, &mut self.storage);
        }
        if let Some(x) = self.bindings[b]
            .as_mut()
            .filter(|x| first_ack && x.is_active())
        {
            // SPEC-GAP: Section 8.5 counts "20 uplinks that got an ACK". An uplink counts once,
            // also if several gateways sent an ACK for it.
            x.meta.acked = x.meta.acked.saturating_add(1);
            // The count matters only after a long silence. Before that a loss in a reboot has no
            // effect, and the device saves the write.
            if op.since(x.meta.last_verified) >= ACK_COUNT_STORED_AFTER {
                let _ = x.store(b, &mut self.storage);
            }
        }
    }

    /// The connection ended while the device had no valid state.
    pub fn forget_session(&mut self) {
        self.session = None;
        self.claim = None;
        #[cfg(feature = "blob")]
        self.end_blob_session();
    }

    /// The connection ended for any reason.
    pub fn end_session(&mut self) {
        let Some(s) = self.session.take() else { return };
        let op = self.op();
        for (_, what) in s.unsettled() {
            if let Sent::Uplink { slot, uid } = *what {
                if self
                    .queue
                    .get(slot)
                    .is_some_and(|u| u.uid == uid && u.is_queued())
                {
                    self.queue
                        .hand_off(slot, op, &mut self.rng, &mut self.storage);
                }
            }
        }
        if s.verified && s.paid {
            self.budget.give_back();
        }
        #[cfg(feature = "blob")]
        self.end_blob_session();
        if s.claim {
            self.end_claim_session();
        }
        // The device enters READY again, so the intervals of Section 4.1 start again.
        self.adv.ready_since = None;
        self.adv.active = None;
    }

    /// The next uplink for the session (Section 4.4, rule 1): QUEUED uplinks, then up to 8
    /// HANDED-OFF uplinks that the device offered last more than 60 s ago, the oldest first.
    fn next_offer(&self) -> Option<usize> {
        let s = self.session.as_ref()?;
        self.queue
            .iter()
            .filter(|(_, u)| u.session != self.session_no && self.is_offerable(u))
            .filter(|(_, u)| s.entry_for(u.binding, false).is_some())
            .filter_map(|(slot, u)| match u.state {
                State::Queued => Some(((0, u.kind, u.uid), slot)),
                State::HandedOff { .. } => {
                    let old = u
                        .last_offer
                        .is_none_or(|t| self.now.since(t) > REOFFER_HANDED_OFF_MIN_AGE);
                    (old && s.reoffers < REOFFER_HANDED_OFF_MAX)
                        .then_some(((1, Kind::Handshake, u.uid), slot))
                }
            })
            .min()
            .map(|(_, slot)| slot)
    }

    /// True if the device can send the uplink now.
    ///
    /// SPEC-GAP: an application uplink without an active context or without a free index "waits
    /// unprotected in the device" (Section 8.4). Section 4.5 gives it no state. It does not
    /// count as QUEUED for `DATA_READY`, because a connection cannot carry it.
    fn is_offerable(&self, u: &Uplink) -> bool {
        if u.content != Content::Plain {
            return true;
        }
        self.bindings[u.binding as usize]
            .as_ref()
            .is_some_and(|b| b.is_active() && b.ctx.can_protect(class_of(u.kind)))
    }

    /// Protects the uplink if needed and loads its message to `buf.c` from [`HEAD`] on. Returns
    /// the end of the message.
    fn prepare(&mut self, slot: usize) -> Option<usize> {
        let u = *self.queue.get(slot)?;
        if u.content != Content::Plain {
            return self
                .queue
                .load_body(slot, &mut self.buf.c, &mut self.storage);
        }
        let end = match u.kind {
            Kind::Control | Kind::Release => {
                let ctl = CtlUp {
                    release: u.kind == Kind::Release,
                    ..self.ctl_up(u.binding as usize)
                };
                let mut p = [0u8; CtlUp::MAX_LEN];
                let n = ctl.encode(&mut p).ok()?;
                HEAD + courier_security::transport::control_body(&p[..n], &mut self.buf.a[HEAD..])
                    .ok()?
            }
            _ => self
                .queue
                .load_body(slot, &mut self.buf.a, &mut self.storage)?,
        };
        let token = self.new_token();
        let binding = self.bindings[u.binding as usize].as_mut()?;
        let inner = Body::parse(&self.buf.a[HEAD..end]).ok()?;
        let class = class_of(u.kind);
        let out = &mut self.buf.c[HEAD..];
        match binding
            .ctx
            .protect_request(class, &token, u.code, &inner, out, &mut self.storage)
        {
            Ok(p) => {
                let end = HEAD + p.len;
                // The bytes are durable before the first offer: the device offers them again.
                let (record, storage) = (&mut self.buf.c[..end], &mut self.storage);
                self.queue
                    .set_protected(slot, p.set, p.index, token, record, storage)
                    .ok()?;
                Some(end)
            }
            Err(_) => None,
        }
    }

    /// Offers uplinks and sends END when nothing is left to send. Disconnects when the exchange
    /// is complete (Section 4.4, rules 1, 2 and 4).
    fn settle<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        let active = |s: &Session| s.is_open() && s.enabled;
        if !self.session.as_ref().is_some_and(active) {
            return;
        }
        let claim = self.session.as_ref().is_some_and(|s| s.claim);
        while !claim
            && self
                .session
                .as_ref()
                .is_some_and(|s| s.is_open() && s.can_offer_uplink())
        {
            let Some(slot) = self.next_offer() else { break };
            let session_no = self.session_no;
            if let Some(u) = self.queue.get_mut(slot) {
                u.session = session_no;
            }
            let Some(end) = self.prepare(slot) else {
                continue;
            };
            let (Some(u), Some(s)) = (self.queue.get_mut(slot), self.session.as_mut()) else {
                break;
            };
            let unprotected = matches!(u.content, Content::Message1 | Content::Combined);
            let Some(entry) = s.entry_for(u.binding, unprotected) else {
                continue;
            };
            u.last_offer = Some(self.now);
            s.reoffers += !u.is_queued() as usize;
            s.send(
                self.now,
                entry,
                &self.buf.c[HEAD..end],
                Sent::Uplink { slot, uid: u.uid },
                io.ble,
            );
        }

        let more = !claim && self.next_offer().is_some();
        let blob_active = self.blob_active();
        let now = self.now;
        let Some(s) = self.session.as_mut().filter(|s| s.is_open()) else {
            return;
        };
        if !more && !blob_active && !s.own_end && !s.receiving {
            s.own_end = s.send_ctrl(now, &Frame::End, io.ble);
        }
        #[cfg(feature = "blob")]
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.is_open() && s.own_end && !s.claim)
        {
            self.request_units(io);
        }
        let blob_active = self.blob_active();
        let Some(s) = self.session.as_mut().filter(|s| s.is_open()) else {
            return;
        };
        if s.own_end && (s.peer_end || s.end_when_settled) && s.all_settled() && !blob_active {
            s.close(now, io.ble);
        }
    }

    #[cfg(not(feature = "blob"))]
    fn blob_active(&self) -> bool {
        false
    }

    // --- Verified responses ----------------------------------------------------------------

    /// The device verified a response on this binding.
    pub fn response_verified(&mut self, b: usize) {
        let op = self.op();
        for (_, u) in self
            .queue
            .iter_mut()
            .filter(|(_, u)| u.binding as usize == b)
        {
            u.acked = false;
        }
        if let Some(s) = self.session.as_mut() {
            s.verified = true;
        }
        if let Some(x) = self.bindings[b].as_mut() {
            x.meta.last_verified = op;
            x.meta.acked = 0;
            x.recover = false;
            if op.since(x.stored_verified) >= VERIFIED_GRANULARITY {
                let _ = x.store(b, &mut self.storage);
            }
        }
        #[cfg(feature = "fw-update")]
        self.fw_server_contact(b);
    }

    // --- Advertising (Sections 3.3, 4.1, 4.5) ----------------------------------------------

    /// True if an uplink is QUEUED that a connection can carry.
    fn is_ready(&self) -> bool {
        self.queue
            .iter()
            .any(|(_, u)| u.is_queued() && self.is_offerable(u))
    }

    pub fn state(&self) -> DeviceState {
        if self.session.is_some() {
            DeviceState::Connected
        } else if self.is_ready() {
            DeviceState::Ready
        } else if self.queue.iter().next().is_some() {
            DeviceState::Waiting
        } else {
            DeviceState::Idle
        }
    }

    fn is_connectable(&self) -> bool {
        self.claim.is_some() || self.budget.allows(self.is_ready())
    }

    /// Entries under the counter value `n` (Sections 4.1, 4.2).
    fn entries(&self, n: u32) -> heapless::Vec<Entry, ENTRIES> {
        let mut v = heapless::Vec::new();
        let form = |e: courier_core::ids::Eid| {
            if self.config.profile == Profile::L {
                e.truncated()
            } else {
                e
            }
        };
        for (i, b) in self.bindings.iter().enumerate() {
            let Some(b) = b else { continue };
            if let Some(k) = b.ctx.current_keys() {
                let _ = v.push(Entry {
                    binding: i as u8,
                    hs: false,
                    eid: form(k.eid(n)),
                });
            }
            if let Some(h) = b.hs.as_ref().filter(|h| h.unprotected) {
                let _ = v.push(Entry {
                    binding: i as u8,
                    hs: true,
                    eid: form(h.eid),
                });
            }
        }
        v
    }

    fn interval_us(&self) -> u32 {
        let idle = self
            .config
            .adv_interval_idle_us
            .clamp(ADV_INTERVAL_IDLE_MIN_US, ADV_INTERVAL_IDLE_MAX_US);
        match self.adv.ready_since.map(|t| self.now.since(t)) {
            None => idle,
            Some(d) if d < ADV_READY_FAST_FOR => ADV_INTERVAL_READY_FAST_US.min(idle),
            Some(d) if d < ADV_READY_MID_UNTIL => ADV_INTERVAL_READY_MID_US.min(idle),
            Some(_) => ADV_INTERVAL_READY_SLOW_US.min(idle),
        }
    }

    fn update_advertising<B: BlePeripheral>(&mut self, ble: &mut B) {
        let ready = self.session.is_none() && self.is_ready();
        self.adv.ready_since = if ready {
            self.adv.ready_since.or(Some(self.now))
        } else {
            None
        };
        if self.session.is_some() {
            if self.adv.active.as_ref().is_none_or(|a| !a.is_empty()) && ble.advertise(&[]).is_ok()
            {
                self.adv.active = Some(heapless::Vec::new());
            }
            return;
        }
        let Some(n) = self.n() else { return };
        if self.adv.retry.is_some_and(|t| !self.now.reached(t)) {
            return;
        }
        self.adv.retry = None;
        if self.adv.n != Some(n) {
            // The address and every EID(n) change at the same moment. A controller cannot change
            // the address while it advertises. If the change fails, the device advertises
            // nothing: a new EID under the old address would link both.
            self.adv.active = None;
            if ble.advertise(&[]).is_err() || ble.rotate_address().is_err() {
                self.adv.retry = Some(self.now + DRIVER_RETRY);
                self.adv.entries.clear();
                return;
            }
            self.adv.n = Some(n);
        }
        let entries = self.entries(n);
        let connectable = self.is_connectable();
        let interval_us = self.interval_us();
        let mut sets: heapless::Vec<Advertising, ADV_SETS> = heapless::Vec::new();
        let mut wake = false;
        for e in &entries {
            let Some(b) = self.bindings[e.binding as usize].as_ref() else {
                continue;
            };
            let unprotected =
                |u: &Uplink| matches!(u.content, Content::Message1 | Content::Combined);
            let has_hs_entry = b.hs.as_ref().is_some_and(|h| h.unprotected);
            let flags = AdvFlags {
                claim: self.claim.is_some(),
                blob_wanted: self.blob_wanted(),
                data_ready: self.queue.iter().any(|(_, u)| {
                    u.binding == e.binding
                        && u.is_queued()
                        && self.is_offerable(u)
                        && e.hs == (has_hs_entry && unprotected(u))
                }),
                ..AdvFlags::v1()
            };
            wake |= flags.data_ready;
            let mut a = Advertising {
                data: [0; 31],
                len: 0,
                connectable,
                interval_us,
            };
            let p = AdvPayload::new(self.config.profile, flags, b.home.name.hint(), e.eid);
            a.len = adv::encode(self.config.profile, &p, &mut a.data) as u8;
            let _ = sets.push(a);
        }
        // Profile S has the UUID list in every advertisement.
        if wake && connectable && self.claim.is_none() && self.config.profile == Profile::L {
            let mut data = [0; 31];
            let len = adv::encode_wake(&mut data) as u8;
            let _ = sets.push(Advertising {
                data,
                len,
                connectable,
                interval_us,
            });
        }
        self.adv.entries = entries;
        if self.adv.active.as_ref() != Some(&sets) {
            if ble.advertise(&sets).is_ok() {
                self.adv.active = Some(sets);
            } else {
                self.adv.active = None;
                self.adv.retry = Some(self.now + DRIVER_RETRY);
            }
        }
    }

    #[cfg(not(feature = "blob"))]
    fn blob_wanted(&self) -> bool {
        false
    }

    // --- Deadlines -------------------------------------------------------------------------

    /// Uptime of a time of operation. A deadline that is due already did not succeed in the last
    /// event, for example because of the storage. It comes again after a pause.
    fn background(&self, at: Instant) -> Option<Instant> {
        let left = at.since(self.op());
        Some(self.now + if left == Duration::ZERO { RETRY } else { left })
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        if self.dirty {
            return Some(self.now);
        }
        if !self.loaded {
            return self.reload_at;
        }
        let clock = self.clock.as_ref()?;
        let mut d = Some(clock.next());
        if let Some(s) = &self.session {
            d = earliest(d, Some(s.deadline()));
        } else {
            d = earliest(d, self.budget.next_refill());
            d = earliest(d, self.adv.retry);
            if let Some(t) = self.adv.ready_since {
                let steps = [t + ADV_READY_FAST_FOR, t + ADV_READY_MID_UNTIL];
                d = earliest(d, steps.into_iter().find(|s| !self.now.reached(*s)));
            }
        }
        d = earliest(d, self.claim.as_ref().map(|c| c.until));
        for (_, u) in self.queue.iter() {
            if let State::HandedOff { until } = u.state {
                d = earliest(d, self.background(until));
            }
            if u.kind != Kind::Handshake {
                d = earliest(d, self.background(u.expires));
            }
        }
        for (b, x) in self.bindings.iter().enumerate() {
            let Some(x) = x else { continue };
            // A due time is the one of a key update that runs or that the server refused.
            let op = self.op();
            let pause = |t: Instant| if op.reached(t) { op + CONTEXT_PAUSE } else { t };
            d = earliest(
                d,
                x.ctx
                    .next_deadline()
                    .and_then(|t| self.background(pause(t))),
            );
            if x.control_missing {
                d = earliest(d, self.background(op));
            }
            d = earliest(
                d,
                self.handshake_deadline(b).and_then(|t| self.background(t)),
            );
            if x.is_active() && !self.control_pending(b) {
                d = earliest(
                    d,
                    self.background(x.meta.last_verified + self.control_interval()),
                );
            }
            if let Some(m) = x.meta.moving {
                d = earliest(d, self.background(m.started + SERVER_CHANGE_TIMEOUT));
            }
        }
        #[cfg(feature = "blob")]
        {
            d = earliest(d, self.blob_deadline());
        }
        #[cfg(feature = "fw-update")]
        {
            d = earliest(d, self.fw_deadline().and_then(|t| self.background(t)));
        }
        d
    }
}

/// Only handshake and control messages use the indexes above U + 56 (Section 8.4).
fn class_of(kind: Kind) -> UplinkClass {
    match kind {
        Kind::App | Kind::Firmware => UplinkClass::Application,
        Kind::Handshake | Kind::Control | Kind::Release => UplinkClass::Protocol,
    }
}

/// Key 4 of `ctl-up`: absent for the default of 512.
pub(crate) fn max_msg_field() -> Option<u32> {
    (limits::MAX_MSG != DEVICE_MSG_LIMIT_MIN).then_some(limits::MAX_MSG as u32)
}

/// Writes encoded options and payload. The caller checked the size.
pub(crate) fn write_body(inner: &Body<'_>, out: &mut [u8]) -> usize {
    let (o, p) = (inner.options_raw(), inner.payload());
    out[..o.len()].copy_from_slice(o);
    if p.is_empty() {
        return o.len();
    }
    out[o.len()] = 0xff;
    let end = o.len() + 1 + p.len();
    out[o.len() + 1..end].copy_from_slice(p);
    end
}

/// True if the device can use every `CRED_R` of a home record.
///
/// SPEC-GAP: Section 5.6 does not say what the device does with a record that has an unusable
/// credential. Adopting it could leave the binding without a server that the device accepts, so
/// the device ignores the record.
pub(crate) fn usable(home: &HomeRecord) -> bool {
    !home.cred_r.is_empty() && home.cred_r.iter().all(|c| cred::parse(c).is_ok())
}
