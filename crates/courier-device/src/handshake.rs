//! Handshake, key update and recovery in the device (Sections 8.2, 8.3, 8.5).
//!
//! `message_1` and the combined request use one place of the uplink queue. The write that stores
//! the combined request replaces `message_1`, so `message_1` is complete at the same moment
//! (Section 4.5), and no second `message_3` can follow.

use crate::binding::Handshaking;
use crate::machine::{Core, Io};
use crate::queue::{proto_slot, Content, Kind, Uplink, HEAD, TOKEN};
use crate::{limits, Application, BindingEvent, BindingId};
use courier_core::cbor::{CtlDown, CtlUp};
use courier_core::coap::{Body, Message, CODE_CHANGED, CODE_POST};
use courier_core::consts::*;
use courier_core::ids;
use courier_core::io::{BlePeripheral, Storage};
use courier_core::time::{earliest, Duration, Instant};
use courier_security::device::DeviceError;
use courier_security::edhoc::{Accept, Handshake, InitiatorSession, MESSAGE_MAX};
use courier_security::transport;
use rand_core::{CryptoRng, RngCore};

/// Wait before a new key update after the server refused one in a protected response.
///
/// SPEC-GAP: Section 8.5 does not say what the device does when the protected response to
/// `message_1` is no valid `message_2`. The exchange is complete, so the same `message_1` gets no
/// other response. The device ends the handshake session and tries again after this time.
const KEY_UPDATE_REFUSED: Duration = Duration::from_hours(24);
const HANDSHAKE_RETRY: Duration = Duration::from_secs(60);

/// Result of a received `message_2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Message2 {
    /// The combined request is stored and QUEUED.
    Done,
    /// The verification failed. The session is unchanged.
    Bad,
    /// A write failed. The session is unchanged and can process `message_2` again.
    Storage,
}

impl<S: Storage, R: RngCore + CryptoRng> Core<S, R> {
    /// Recovery conditions of Section 8.5, without the limit of one per 24 h.
    ///
    /// SPEC-GAP: a binding has one handshake session (Section 8.3). Section 8.5 does not say if a
    /// recovery replaces the session of a key update that gets no answer. The device waits until
    /// that session ends, which takes up to 72 h.
    fn recovery_wanted(&self, b: usize, op: Instant) -> bool {
        self.bindings[b].as_ref().is_some_and(|x| {
            x.is_active()
                && (x.recover
                    || (x.meta.acked >= RECOVERY_ACKED_UPLINKS
                        && op.since(x.meta.last_verified) >= RECOVERY_SILENCE))
        })
    }

    /// The combined request entered HANDED-OFF 3 times and 24 h passed since the first time.
    fn replaceable_from(&self, b: usize) -> Option<Instant> {
        self.queue
            .get(proto_slot(b, Kind::Handshake, 0))
            .filter(|u| u.content == Content::Combined && u.k >= HANDSHAKE_REPLACE_OFFERS)
            .map(|u| u.first_handed_off + HANDSHAKE_REPLACE_AFTER)
    }

    pub fn maintain_handshake(&mut self, b: usize, op: Instant) {
        let uplink = self.queue.get(proto_slot(b, Kind::Handshake, 0)).is_some();
        let replaceable = self.replaceable_from(b).is_some_and(|t| op.reached(t));
        let Some(x) = self.bindings[b].as_ref() else {
            return;
        };
        // Whether the session ended, and the kind of the next one if the old one had no result.
        if let Some(h) = &x.hs {
            if uplink && !op.reached(h.created + HANDSHAKE_LIFETIME) && !replaceable {
                return;
            }
            let key_update = !h.unprotected;
            let replace_recovery = replaceable && h.unprotected && x.is_active();
            self.end_handshake(b);
            if let Some(x) = self.bindings[b].as_mut() {
                // The reason for the handshake still exists.
                x.meta.rekey |= key_update;
                x.recover |= replace_recovery;
            }
        }

        if !self.now.reached(self.handshake_retry) {
            return;
        }
        let recover = self.recovery_wanted(b, op);
        let Some(x) = self.bindings[b].as_ref() else {
            return;
        };
        let may_recover = x
            .meta
            .last_recovery
            .is_none_or(|t| op.reached(t + RECOVERY_MIN_INTERVAL));
        let unprotected = if !x.is_active() || (recover && may_recover) {
            true
        } else if x.ctx.may_start_key_update()
            && op.reached(x.no_key_update_until)
            && (x.meta.rekey || x.ctx.key_update_due(op))
        {
            false
        } else {
            return;
        };
        if self.start_handshake(b, unprotected, op).is_err() {
            self.end_handshake(b);
            self.handshake_retry = self.now + HANDSHAKE_RETRY;
        }
    }

    /// Time of operation at which [`Self::maintain_handshake`] has work.
    pub fn handshake_deadline(&self, b: usize) -> Option<Instant> {
        let op = self.op();
        let x = self.bindings[b].as_ref()?;
        if let Some(h) = &x.hs {
            return earliest(
                Some(h.created + HANDSHAKE_LIFETIME),
                self.replaceable_from(b),
            );
        }
        if !x.is_active() {
            return Some(op);
        }
        let mut d = None;
        if x.recover || x.meta.acked >= RECOVERY_ACKED_UPLINKS {
            let silence = if x.recover {
                op
            } else {
                x.meta.last_verified + RECOVERY_SILENCE
            };
            d = Some(
                x.meta
                    .last_recovery
                    .map_or(silence, |t| silence.max(t + RECOVERY_MIN_INTERVAL)),
            );
        }
        if x.ctx.may_start_key_update() && (x.meta.rekey || x.ctx.key_update_due(op)) {
            d = earliest(d, Some(op.max(x.no_key_update_until)));
        }
        d
    }

    /// Deletes the handshake session with its uplink and NEXT.
    pub fn end_handshake(&mut self, b: usize) {
        self.queue
            .remove(proto_slot(b, Kind::Handshake, 0), &mut self.storage);
        if let Some(x) = self.bindings[b].as_mut() {
            x.hs = None;
            // A set without its combined request has no effect. The next handshake replaces it.
            let _ = x.ctx.drop_pending(&mut self.storage);
        }
        Handshaking::remove(b, &mut self.storage);
    }

    /// `C_I` that no other handshake session of the device uses (Section 8.2). A device with one
    /// session uses 0.
    pub fn free_c_i(&self) -> i8 {
        let used = |c: i8| {
            self.bindings
                .iter()
                .flatten()
                .any(|b| b.hs.as_ref().is_some_and(|h| h.c_i == c))
                || self.claim.as_ref().is_some_and(|k| k.uses_c_i(c))
        };
        (0..=limits::BINDINGS as i8)
            .find(|c| !used(*c))
            .unwrap_or(0)
    }

    fn start_handshake(&mut self, b: usize, unprotected: bool, op: Instant) -> Result<(), ()> {
        let c_i = self.free_c_i();
        let mut m1 = [0u8; MESSAGE_MAX];
        let (session, n) = InitiatorSession::start(&mut self.rng, c_i, &mut m1).map_err(|_| ())?;
        let m1 = &m1[..n];
        let hs = Handshaking {
            created: op,
            unprotected,
            eid: ids::eid_hs(m1),
            c_i,
            session: Some(session),
        };

        // The binding record first: it limits recoveries to one per 24 h.
        let x = self.bindings[b].as_mut().ok_or(())?;
        let mut meta = x.meta;
        meta.rekey = false;
        if unprotected && x.is_active() {
            meta.last_recovery = Some(op);
        }
        if meta != x.meta {
            let old = core::mem::replace(&mut x.meta, meta);
            if x.store(b, &mut self.storage).is_err() {
                x.meta = old;
                return Err(());
            }
        }
        hs.store(b, &mut self.storage).map_err(|_| ())?;

        let expires = op + HANDSHAKE_LIFETIME;
        let slot = proto_slot(b, Kind::Handshake, 0);
        let (content, token, n) = if unprotected {
            let token = self.new_token();
            let n = transport::message_1_request(&token, m1, &mut self.buf.c[HEAD..])
                .map_err(|_| ())?;
            (Content::Message1, token, n)
        } else {
            // A key update sends message_1 under CUR like every other uplink (Section 8.5).
            (
                Content::Plain,
                [0; TOKEN],
                transport::message_1_body(m1, &mut self.buf.c[HEAD..]).map_err(|_| ())?,
            )
        };
        let u = Uplink::new(slot, b, CODE_POST, content, token, expires);
        self.queue
            .put(slot, u, &mut self.buf.c[..HEAD + n], &mut self.storage)
            .map_err(|_| ())?;
        if let Some(x) = self.bindings[b].as_mut() {
            x.recover = false;
            x.hs = Some(hs);
        }
        Ok(())
    }

    /// Verifies `message_2` against the pinned `CRED_R` and stores the combined request
    /// (Sections 8.2, 8.3).
    pub fn process_message_2(&mut self, b: usize, message_2: &[u8]) -> Message2 {
        let slot = proto_slot(b, Kind::Handshake, 0);
        let ctl = self.ctl_up(b);
        let token = self.new_token();
        let (Some(x), Some(id)) = (self.bindings[b].as_mut(), self.identity.as_ref()) else {
            return Message2::Bad;
        };
        let Some(hs) = x.hs.as_mut() else {
            return Message2::Bad;
        };
        let Some(session) = hs.session.as_ref() else {
            return Message2::Bad;
        };

        let mut pinned: heapless::Vec<&[u8], 2> = heapless::Vec::new();
        for c in &x.home.cred_r {
            let _ = pinned.push(c.as_slice());
        }
        let mut m3 = [0u8; MESSAGE_MAX];
        let private = id.static_key.private_bytes();
        let accept = Accept::Pinned(&pinned);
        let Ok((result, n)) = session.process_message_2(
            &mut self.rng,
            message_2,
            private,
            &id.cred_i,
            false,
            accept,
            &mut m3,
        ) else {
            return Message2::Bad;
        };
        // Order: NEXT, then the combined request, then the offer (`install_pending`).
        if x.ctx.install_pending(&result, &mut self.storage).is_err() {
            return Message2::Storage;
        }
        let Some(len) = combined_request(&result, &token, &ctl, &m3[..n], &mut self.buf.c[HEAD..])
        else {
            return Message2::Storage;
        };
        let expires = hs.created + HANDSHAKE_LIFETIME;
        let u = Uplink::new(slot, b, CODE_POST, Content::Combined, token, expires);
        if self
            .queue
            .put(slot, u, &mut self.buf.c[..HEAD + len], &mut self.storage)
            .is_err()
        {
            // Nothing was sent, also if the write took effect.
            return Message2::Storage;
        }
        hs.session = None;
        // If this write fails, the restore deletes the ephemeral key.
        let _ = hs.store(b, &mut self.storage);
        if let Some(s) = self.session.as_mut() {
            s.verified = true;
        }
        Message2::Done
    }

    /// Handles a response that arrived as `message_2`. `protected`: the response to a key update
    /// request, which the device verified under CUR.
    pub fn on_message_2<B: BlePeripheral, A: Application>(
        &mut self,
        b: usize,
        message_2: &[u8],
        protected: bool,
        io: &mut Io<'_, B, A>,
    ) {
        match self.process_message_2(b, message_2) {
            Message2::Done | Message2::Storage => {}
            Message2::Bad if protected => self.key_update_refused(b),
            Message2::Bad => self.count_bad_message_2(io),
        }
    }

    pub fn key_update_refused(&mut self, b: usize) {
        self.end_handshake(b);
        let until = self.op() + KEY_UPDATE_REFUSED;
        if let Some(x) = self.bindings[b].as_mut() {
            x.meta.rekey = true;
            x.no_key_update_until = until;
        }
    }

    /// After 2 failures in one BLE session the device disconnects (Section 8.3).
    pub fn count_bad_message_2<B: BlePeripheral, A: Application>(&mut self, io: &mut Io<'_, B, A>) {
        if let Some(s) = self.session.as_mut() {
            s.bad_message_2 += 1;
            if s.bad_message_2 >= BAD_MESSAGE_2_PER_SESSION {
                s.close(self.now, io.ble);
            }
        }
    }

    /// Verifies the response to the combined request. Success activates the new context set.
    pub fn on_combined_response<B: BlePeripheral, A: Application>(
        &mut self,
        b: usize,
        msg: &Message<'_>,
        io: &mut Io<'_, B, A>,
    ) {
        let op = self.op();
        let Some(x) = self.bindings[b].as_mut() else {
            return;
        };
        let recovery = x.hs.as_ref().is_some_and(|h| h.unprotected);
        let done =
            x.ctx
                .complete_handshake(op, msg, &mut self.buf.b, &mut self.buf.a, &mut self.storage);
        let ctl = match done {
            Ok(plain) => parse_ctl_down(plain.code, &plain.body),
            // The verification or the write failed. The combined request stays in the queue.
            Err(DeviceError::Storage(_)) | Err(_) => return,
        };
        if recovery && x.ctx.previous().is_some() {
            x.set_recovered(b, &mut self.storage);
        }
        self.end_handshake(b);
        self.response_verified(b);
        // Section 8.2, step 3: a control request under the new context set.
        self.queue_control(b);
        io.app
            .binding_event(BindingId(b as u8), BindingEvent::ContextActive);
        if let Some(ctl) = ctl {
            self.apply_ctl_down(b, &ctl, io.app);
        }
    }
}

/// Builds the combined request with a control request under the base context (Section 8.2).
pub(crate) fn combined_request(
    result: &Handshake,
    token: &[u8],
    ctl: &CtlUp,
    message_3: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let mut c = [0u8; CtlUp::MAX_LEN];
    let n = ctl.encode(&mut c).ok()?;
    let mut inner = [0u8; 96];
    let n = transport::control_body(&c[..n], &mut inner).ok()?;
    let mut protected = [0u8; 160];
    let base = result.base_context().ok()?;
    let n = base
        .protect_request(CODE_POST, &Body::parse(&inner[..n]).ok()?, &mut protected)
        .ok()?;
    transport::combined_request(token, message_3, &protected[..n], out).ok()
}

/// `ctl-down` of a response. Another code or a malformed payload has no effect: the exchange is
/// complete in any case.
pub(crate) fn parse_ctl_down(code: u8, body: &Body<'_>) -> Option<CtlDown> {
    (code == CODE_CHANGED)
        .then(|| CtlDown::decode(body.payload()).ok())
        .flatten()
}
